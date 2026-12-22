package csidriver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	// DefaultProbeTimeout bounds filesystem and quota probes so a hung NFS
	// mount cannot block kubelet indefinitely.
	DefaultProbeTimeout = 5 * time.Second

	// DefaultCapacityCacheTTL is the short cache window used by GetCapacity to
	// keep kube-scheduler polling from hammering Qumulo Core.
	DefaultCapacityCacheTTL = 10 * time.Second

	// DefaultReservePercent leaves headroom on Qumulo capacity reported to the
	// scheduler so a full cluster does not fail writes.
	DefaultReservePercent = 5.0

	// DefaultVolumeHealthTTL bounds how long a volume-health sample may remain
	// exported without being refreshed.
	DefaultVolumeHealthTTL = 15 * time.Minute

	defaultHealthWarningThreshold  = 0.85
	defaultHealthCriticalThreshold = 0.95
	defaultHealthExceededThreshold = 1.00

	defaultMaxTrackedNamespaces = 1000
	defaultMaxTrackedVolumes    = 10000
	defaultMaxCapacityCacheSize = 256
	defaultMaxConcurrentProbes  = 32
	showbackOtherNamespace      = "_other"
	showbackOtherTier           = "other"
	showbackDefaultTier         = "default"

	tibBytes = float64(uint64(1) << 40)
)

var (
	errProbeSaturated   = errors.New("probe executor is saturated")
	errProbeInFlight    = errors.New("filesystem probe is already in flight for mount")
	errVolumeNotMounted = errors.New("path is not a mount point")
)

// ---------------------------------------------------------------------------
// Bounded probe executor
// ---------------------------------------------------------------------------

// ProbeExecutor bounds the number of in-flight blocking OS probes in the
// process. A timed-out probe remains charged against the limit until its
// underlying call actually returns, so a hard NFS outage cannot create an
// unbounded set of blocked goroutines/threads. Filesystem probes additionally
// serialize per mount ID to avoid stacking work on one hung mount.
type ProbeExecutor struct {
	limit int

	mu       sync.Mutex
	active   int
	inFlight map[string]bool
	rejected uint64
}

// NewProbeExecutor returns an executor with the supplied concurrency bound.
func NewProbeExecutor(limit int) *ProbeExecutor {
	if limit <= 0 {
		limit = defaultMaxConcurrentProbes
	}
	return &ProbeExecutor{limit: limit, inFlight: map[string]bool{}}
}

var globalProbeExecutor = NewProbeExecutor(defaultMaxConcurrentProbes)

func (e *ProbeExecutor) effectiveLimit() int {
	if e == nil || e.limit <= 0 {
		return defaultMaxConcurrentProbes
	}
	return e.limit
}

func (e *ProbeExecutor) acquire(key string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.inFlight == nil {
		e.inFlight = map[string]bool{}
	}
	if key != "" && e.inFlight[key] {
		e.rejected++
		return errProbeInFlight
	}
	if e.active >= e.effectiveLimit() {
		e.rejected++
		return errProbeSaturated
	}
	e.active++
	if key != "" {
		e.inFlight[key] = true
	}
	return nil
}

func (e *ProbeExecutor) release(key string) {
	e.mu.Lock()
	if e.active > 0 {
		e.active--
	}
	if key != "" {
		delete(e.inFlight, key)
	}
	e.mu.Unlock()
}

// Active returns the number of probes currently charged against the bound,
// including timed-out probes whose underlying call has not returned yet.
func (e *ProbeExecutor) Active() int {
	if e == nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.active
}

// Rejected returns the number of probes rejected because the executor was
// saturated or the mount already had an in-flight probe.
func (e *ProbeExecutor) Rejected() uint64 {
	if e == nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rejected
}

func runBoundedProbe[T any](executor *ProbeExecutor, ctx context.Context, timeout time.Duration, key string, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	if executor == nil {
		executor = globalProbeExecutor
	}
	if err := executor.acquire(key); err != nil {
		return zero, err
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type outcome struct {
		value T
		err   error
	}
	ch := make(chan outcome, 1)
	go func() {
		var result outcome
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					result = outcome{err: fmt.Errorf("probe panic: %v", recovered)}
				}
			}()
			result.value, result.err = fn(pctx)
		}()
		// Publish the result only after releasing the per-mount key. A caller
		// that receives a completed probe must be able to start its next probe
		// immediately without racing this goroutine's deferred bookkeeping.
		executor.release(key)
		ch <- result
	}()
	select {
	case res := <-ch:
		return res.value, res.err
	case <-pctx.Done():
		// Give cooperative probes one short, bounded chance to publish their
		// cancellation result. This closes the deadline-versus-result race
		// without weakening the hard bound for an actually stuck NFS syscall:
		// the key and concurrency slot remain charged until fn really returns.
		grace := time.NewTimer(50 * time.Millisecond)
		defer grace.Stop()
		select {
		case res := <-ch:
			return res.value, res.err
		case <-grace.C:
			return zero, pctx.Err()
		}
	}
}

// probeWithTimeout runs fn under the process-wide bounded executor and
// abandons waiting at the deadline. The work remains charged against the bound
// until fn actually exits.
func probeWithTimeout[T any](ctx context.Context, timeout time.Duration, fn func(context.Context) (T, error)) (T, error) {
	return runBoundedProbe(globalProbeExecutor, ctx, timeout, "", fn)
}

func probeWithTimeoutKey[T any](ctx context.Context, timeout time.Duration, key string, fn func(context.Context) (T, error)) (T, error) {
	return runBoundedProbe(globalProbeExecutor, ctx, timeout, key, fn)
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "timed out") || strings.Contains(msg, "timeout")
}

func isStaleOrUnmountedError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ESTALE) || errors.Is(err, syscall.ENOTCONN) ||
		errors.Is(err, syscall.ENODEV) || errors.Is(err, syscall.EIO) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, token := range []string{
		"stale file handle", "stale mount", "stale nfs", "stale",
		"not mounted", "unmounted", "no longer mounted",
		"transport endpoint is not connected",
	} {
		if strings.Contains(msg, token) {
			return true
		}
	}
	return false
}

func describeStatsProbeError(op string, err error) string {
	switch {
	case isTimeoutError(err):
		return fmt.Sprintf("%s timed out: %v", op, err)
	case isStaleOrUnmountedError(err):
		return fmt.Sprintf("%s failed due to stale or unmounted filesystem: %v", op, err)
	default:
		return fmt.Sprintf("%s failed: %v", op, err)
	}
}

// ---------------------------------------------------------------------------
// Filesystem stats and volume stats (NodeGetVolumeStats)
// ---------------------------------------------------------------------------

// MountHealth describes mount-level reachability for a published volume path.
type MountHealth struct {
	Mounted   bool
	Reachable bool
	Stale     bool
	Message   string
}

// Healthy reports whether the mount is present, reachable and not stale.
func (m MountHealth) Healthy() bool {
	return m.Mounted && m.Reachable && !m.Stale
}

// FSUsage is the raw filesystem usage reported by a probe. Values are uint64
// because statfs fields are unsigned; conversion to CSI int64 is clamped.
type FSUsage struct {
	TotalBytes      uint64
	UsedBytes       uint64
	AvailableBytes  uint64
	TotalInodes     uint64
	UsedInodes      uint64
	AvailableInodes uint64
}

// FSStatsProbe abstracts OS statfs/stat calls so tests can simulate a healthy,
// stale, unmounted, or hung NFS mount.
type FSStatsProbe interface {
	ProbeMount(ctx context.Context, targetPath string) (MountHealth, error)
	StatFS(ctx context.Context, targetPath string) (FSUsage, error)
}

// FSStatsProbeFunc adapts function values to FSStatsProbe.
type FSStatsProbeFunc struct {
	ProbeMountFunc func(ctx context.Context, targetPath string) (MountHealth, error)
	StatFSFunc     func(ctx context.Context, targetPath string) (FSUsage, error)
}

func (f FSStatsProbeFunc) ProbeMount(ctx context.Context, targetPath string) (MountHealth, error) {
	if f.ProbeMountFunc == nil {
		return MountHealth{}, nil
	}
	return f.ProbeMountFunc(ctx, targetPath)
}

func (f FSStatsProbeFunc) StatFS(ctx context.Context, targetPath string) (FSUsage, error) {
	if f.StatFSFunc == nil {
		return FSUsage{}, nil
	}
	return f.StatFSFunc(ctx, targetPath)
}

// MountLookup resolves the exact mount record for a target path.
type MountLookup interface {
	Lookup(ctx context.Context, target string) (mountRecord, bool, error)
}

// MountLookupFunc adapts a function value to MountLookup.
type MountLookupFunc func(ctx context.Context, target string) (mountRecord, bool, error)

func (f MountLookupFunc) Lookup(ctx context.Context, target string) (mountRecord, bool, error) {
	return f(ctx, target)
}

// QuotaStats is directory-quota usage for a volume. When Enabled is true the
// bytes figures describe that volume's quota rather than the whole cluster.
type QuotaStats struct {
	Enabled     bool
	LimitBytes  uint64
	UsedBytes   uint64
	LimitInodes uint64
	UsedInodes  uint64
}

// QuotaStatsProbe optionally resolves a volume's Qumulo directory quota.
type QuotaStatsProbe interface {
	ProbeQuota(ctx context.Context, volumeID, targetPath string) (QuotaStats, error)
}

// QuotaStatsProbeFunc adapts a function value to QuotaStatsProbe.
type QuotaStatsProbeFunc func(ctx context.Context, volumeID, targetPath string) (QuotaStats, error)

func (f QuotaStatsProbeFunc) ProbeQuota(ctx context.Context, volumeID, targetPath string) (QuotaStats, error) {
	return f(ctx, volumeID, targetPath)
}

// VolumeCondition is an internal health convenience shape. CSI v1.13 removed
// VolumeCondition from NodeGetVolumeStatsResponse; health is reported through
// NodeGetVolumeHealth and stats failures are returned as non-OK gRPC errors.
type VolumeCondition struct {
	Abnormal bool   `json:"abnormal"`
	Message  string `json:"message,omitempty"`
}

// ToCSIHealth converts a condition into the CSI v1.13 VolumeHealth message.
func (c *VolumeCondition) ToCSIHealth(volumeID string) *csi.VolumeHealth {
	h := &csi.VolumeHealth{VolumeId: volumeID}
	if c == nil || !c.Abnormal {
		return h
	}
	msg := c.Message
	if msg == "" {
		msg = "volume is abnormal"
	}
	h.HealthStatuses = append(h.HealthStatuses, &csi.VolumeHealth_VolumeHealthEntry{
		Status:  csi.VolumeHealthErrorType_INACCESSIBLE,
		Reason:  "VolumeAbnormal",
		Message: msg,
	})
	return h
}

// VolumeConditionFromStatsResponse is retained for compatibility. CSI v1.13
// no longer carries a volume condition in NodeGetVolumeStatsResponse, so this
// returns nil for responses produced by this package.
func VolumeConditionFromStatsResponse(resp *csi.NodeGetVolumeStatsResponse) *VolumeCondition {
	if resp == nil {
		return nil
	}
	raw := resp.ProtoReflect().GetUnknown()
	if len(raw) == 0 {
		return nil
	}
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return nil
		}
		raw = raw[n:]
		if num == 2 && typ == protowire.BytesType {
			return &VolumeCondition{Abnormal: true}
		}
		skip := protowire.ConsumeFieldValue(num, typ, raw)
		if skip < 0 {
			return nil
		}
		raw = raw[skip:]
	}
	return nil
}

// VolumeStatsProvider serves NodeGetVolumeStats with bounded probe timeouts,
// verified mount ownership, and optional directory-quota overrides.
type VolumeStatsProvider struct {
	FSProbe      FSStatsProbe
	QuotaProbe   QuotaStatsProbe
	ProbeTimeout time.Duration

	// KubeletRoot is the local kubelet root under which published and staged
	// mounts must live. When zero, Config.KubeletRoot or the standard kubelet
	// root is used.
	KubeletRoot string
	// Config configures signed volume-handle decoding for ownership checks.
	Config *Config
	// Mounts resolves exact mount records. It defaults to the platform mounter.
	Mounts MountLookup
	// VolumeResolver decodes a requested volume ID. When nil and Config is set,
	// the signed handle decoder is used.
	VolumeResolver func(volumeID string) (volumeHandle, error)
	// ResolveVolumeHandle is an alias for VolumeResolver.
	ResolveVolumeHandle func(volumeID string) (volumeHandle, error)
	// QuotaRequired overrides whether a volume is quota-managed. When nil, the
	// decoded volume handle decides (or true when no handle is available).
	QuotaRequired func(volumeID string) bool
	// ProbeExecutor overrides the process-wide bounded probe executor.
	ProbeExecutor *ProbeExecutor
}

// NewVolumeStatsProvider creates a provider using the supplied probe, or the
// default OS statfs probe when probe is nil.
func NewVolumeStatsProvider(probe FSStatsProbe) *VolumeStatsProvider {
	if probe == nil {
		probe = NewDefaultFSStatsProbe()
	}
	return &VolumeStatsProvider{
		FSProbe:      probe,
		ProbeTimeout: DefaultProbeTimeout,
	}
}

// WithQuotaProbe sets the optional directory quota probe.
func (p *VolumeStatsProvider) WithQuotaProbe(q QuotaStatsProbe) *VolumeStatsProvider {
	if p != nil {
		p.QuotaProbe = q
	}
	return p
}

// WithTimeout sets the per-probe timeout.
func (p *VolumeStatsProvider) WithTimeout(d time.Duration) *VolumeStatsProvider {
	if p != nil {
		p.ProbeTimeout = d
	}
	return p
}

// WithKubeletRoot sets the kubelet root used for volume-path verification.
func (p *VolumeStatsProvider) WithKubeletRoot(root string) *VolumeStatsProvider {
	if p != nil {
		p.KubeletRoot = root
	}
	return p
}

// WithConfig configures signed volume-handle decoding for ownership checks.
func (p *VolumeStatsProvider) WithConfig(cfg Config) *VolumeStatsProvider {
	if p != nil {
		copied := cfg
		p.Config = &copied
	}
	return p
}

// WithMountLookup overrides exact mount discovery.
func (p *VolumeStatsProvider) WithMountLookup(lookup MountLookup) *VolumeStatsProvider {
	if p != nil {
		p.Mounts = lookup
	}
	return p
}

// WithVolumeResolver overrides volume handle decoding for ownership checks.
func (p *VolumeStatsProvider) WithVolumeResolver(fn func(volumeID string) (volumeHandle, error)) *VolumeStatsProvider {
	if p != nil {
		p.VolumeResolver = fn
	}
	return p
}

// WithQuotaRequired overrides whether a volume is quota-managed.
func (p *VolumeStatsProvider) WithQuotaRequired(fn func(volumeID string) bool) *VolumeStatsProvider {
	if p != nil {
		p.QuotaRequired = fn
	}
	return p
}

// WithProbeExecutor overrides the bounded probe executor.
func (p *VolumeStatsProvider) WithProbeExecutor(executor *ProbeExecutor) *VolumeStatsProvider {
	if p != nil {
		p.ProbeExecutor = executor
	}
	return p
}

func (p *VolumeStatsProvider) timeout() time.Duration {
	if p != nil && p.ProbeTimeout > 0 {
		return p.ProbeTimeout
	}
	return DefaultProbeTimeout
}

func (p *VolumeStatsProvider) executor() *ProbeExecutor {
	if p != nil && p.ProbeExecutor != nil {
		return p.ProbeExecutor
	}
	return globalProbeExecutor
}

func (p *VolumeStatsProvider) mountLookup() MountLookup {
	if p != nil && p.Mounts != nil {
		return p.Mounts
	}
	return newPlatformMounter()
}

func (p *VolumeStatsProvider) kubeletRoot() string {
	if p != nil && strings.TrimSpace(p.KubeletRoot) != "" {
		return p.KubeletRoot
	}
	if p != nil && p.Config != nil && strings.TrimSpace(p.Config.KubeletRoot) != "" {
		return p.Config.KubeletRoot
	}
	return "/var/lib/kubelet"
}

func (p *VolumeStatsProvider) resolveHandle(volumeID string) (volumeHandle, bool, error) {
	if p != nil {
		resolver := p.VolumeResolver
		if resolver == nil {
			resolver = p.ResolveVolumeHandle
		}
		if resolver != nil {
			h, err := resolver(volumeID)
			return h, true, err
		}
		if p.Config != nil {
			cfg := *p.Config
			h, err := decodeNodeVolumeHandle(volumeID, nil, cfg)
			return h, true, err
		}
	}
	return volumeHandle{}, false, nil
}

func (p *VolumeStatsProvider) verifyMount(ctx context.Context, volumeID, volumePath string) (mountRecord, volumeHandle, bool, error) {
	if err := validateStatsVolumePath(p.kubeletRoot(), volumePath); err != nil {
		return mountRecord{}, volumeHandle{}, false, status.Error(codes.InvalidArgument, err.Error())
	}
	record, mounted, err := p.mountLookup().Lookup(ctx, volumePath)
	if err != nil {
		if os.IsNotExist(err) {
			return mountRecord{}, volumeHandle{}, false, status.Errorf(codes.NotFound, "volume path %q does not exist", volumePath)
		}
		return mountRecord{}, volumeHandle{}, false, status.Errorf(codes.Unavailable, "lookup mount for %q: %v", volumePath, err)
	}
	if !mounted {
		return mountRecord{}, volumeHandle{}, false, status.Errorf(codes.NotFound, "volume %q is not mounted at %q", volumeID, volumePath)
	}
	h, hasHandle, err := p.resolveHandle(volumeID)
	if err != nil {
		return mountRecord{}, volumeHandle{}, false, status.Errorf(codes.NotFound, "volume %q is not present at %q", volumeID, volumePath)
	}
	if hasHandle {
		if err := validateMountedVolumeIdentity(h, record); err != nil {
			return mountRecord{}, volumeHandle{}, false, status.Errorf(codes.NotFound, "volume %q is not the mount at %q", volumeID, volumePath)
		}
	}
	return record, h, hasHandle, nil
}

func sameMountInstance(a, b mountRecord) bool {
	if a.MountID != "" || b.MountID != "" {
		return a.MountID == b.MountID
	}
	return a.Source == b.Source && a.FSType == b.FSType && a.Root == b.Root
}

func (p *VolumeStatsProvider) reverifyMount(ctx context.Context, volumeID, volumePath string, previous mountRecord) error {
	current, _, _, err := p.verifyMount(ctx, volumeID, volumePath)
	if err != nil {
		return err
	}
	if !sameMountInstance(previous, current) {
		return status.Errorf(codes.NotFound, "volume %q mount at %q changed", volumeID, volumePath)
	}
	return nil
}

func (p *VolumeStatsProvider) quotaManaged(volumeID string, h volumeHandle, hasHandle bool) bool {
	if p != nil && p.QuotaRequired != nil {
		return p.QuotaRequired(volumeID)
	}
	if hasHandle {
		return h.QuotaEnabled
	}
	return true
}

func statsProbeStatus(op string, err error) error {
	if err == nil {
		return nil
	}
	switch {
	case os.IsNotExist(err) || errors.Is(err, errVolumeNotMounted):
		return status.Errorf(codes.NotFound, "%s: %v", op, err)
	case errors.Is(err, context.Canceled):
		return status.Errorf(codes.Canceled, "%s canceled: %v", op, err)
	case errors.Is(err, errProbeSaturated), errors.Is(err, errProbeInFlight):
		return status.Errorf(codes.Unavailable, "%s unavailable: %v", op, err)
	case isTimeoutError(err):
		return status.Errorf(codes.Unavailable, "%s: %s", op, describeStatsProbeError(op, err))
	case isStaleOrUnmountedError(err):
		return status.Errorf(codes.Unavailable, "%s: %s", op, describeStatsProbeError(op, err))
	default:
		return status.Errorf(codes.Internal, "%s failed: %v", op, err)
	}
}

// NodeGetVolumeStats implements csi.NodeServer's NodeGetVolumeStats RPC.
func (p *VolumeStatsProvider) NodeGetVolumeStats(ctx context.Context, req *csi.NodeGetVolumeStatsRequest) (*csi.NodeGetVolumeStatsResponse, error) {
	resp, _, err := p.NodeGetVolumeStatsWithCondition(ctx, req)
	return resp, err
}

// NodeGetVolumeStatsWithCondition returns the CSI response and an internal
// healthy condition on success. Failures are returned as non-OK gRPC statuses;
// CSI v1.13 reports adverse health through NodeGetVolumeHealth rather than a
// condition embedded in the stats response.
func (p *VolumeStatsProvider) NodeGetVolumeStatsWithCondition(ctx context.Context, req *csi.NodeGetVolumeStatsRequest) (*csi.NodeGetVolumeStatsResponse, *VolumeCondition, error) {
	if req == nil {
		return nil, nil, status.Error(codes.InvalidArgument, "request is required")
	}
	volumeID := req.GetVolumeId()
	if strings.TrimSpace(volumeID) == "" || strings.ContainsAny(volumeID, "\x00\r\n") {
		return nil, nil, status.Error(codes.InvalidArgument, "volume ID is required and must not contain control characters")
	}
	volumePath := req.GetVolumePath()
	if err := validateVolumeStatsPath(volumePath); err != nil {
		return nil, nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if p == nil {
		p = NewVolumeStatsProvider(nil)
	}
	timeout := p.timeout()
	executor := p.executor()

	record, h, hasHandle, err := p.verifyMount(ctx, volumeID, volumePath)
	if err != nil {
		return nil, nil, err
	}

	probe := p.FSProbe
	if probe == nil {
		probe = NewDefaultFSStatsProbe()
	}
	mountKey := record.MountID
	if mountKey == "" {
		mountKey = volumePath
	}

	mountHealth, err := runBoundedProbe(executor, ctx, timeout, mountKey, func(c context.Context) (MountHealth, error) {
		return probe.ProbeMount(c, volumePath)
	})
	if err != nil {
		return nil, nil, statsProbeStatus("probe mount", err)
	}
	if !mountHealth.Healthy() {
		msg := mountHealth.Message
		if msg == "" {
			switch {
			case mountHealth.Stale:
				msg = "volume mount is stale"
			case !mountHealth.Mounted:
				msg = "volume is not mounted"
			default:
				msg = "volume mount is unreachable"
			}
		}
		if !mountHealth.Mounted && !mountHealth.Stale {
			return nil, nil, status.Error(codes.NotFound, msg)
		}
		return nil, nil, status.Error(codes.Unavailable, msg)
	}
	if err := p.reverifyMount(ctx, volumeID, volumePath, record); err != nil {
		return nil, nil, err
	}

	usage, err := runBoundedProbe(executor, ctx, timeout, mountKey, func(c context.Context) (FSUsage, error) {
		return probe.StatFS(c, volumePath)
	})
	if err != nil {
		return nil, nil, statsProbeStatus("statfs volume", err)
	}
	if err := p.reverifyMount(ctx, volumeID, volumePath, record); err != nil {
		return nil, nil, err
	}

	if p.QuotaProbe != nil && p.quotaManaged(volumeID, h, hasHandle) {
		quota, qerr := runBoundedProbe(executor, ctx, timeout, "quota:"+volumeID, func(c context.Context) (QuotaStats, error) {
			return p.QuotaProbe.ProbeQuota(c, volumeID, volumePath)
		})
		if qerr != nil {
			return nil, nil, statsProbeStatus("probe quota", qerr)
		}
		// A successful probe that reports Enabled=false is proof quota is
		// disabled, so filesystem-only stats are authoritative. A failed
		// lookup above is never silently replaced with filesystem stats.
		applyQuotaUsage(&usage, quota)
	}

	bytesUsage := makeVolumeUsage(usage.TotalBytes, usage.UsedBytes, usage.AvailableBytes, csi.VolumeUsage_BYTES)
	inodesUsage := makeVolumeUsage(usage.TotalInodes, usage.UsedInodes, usage.AvailableInodes, csi.VolumeUsage_INODES)
	resp := &csi.NodeGetVolumeStatsResponse{Usage: []*csi.VolumeUsage{bytesUsage, inodesUsage}}
	return resp, &VolumeCondition{Abnormal: false}, nil
}

func applyQuotaUsage(usage *FSUsage, quota QuotaStats) {
	if usage == nil || !quota.Enabled {
		return
	}
	if quota.LimitBytes > 0 {
		headroom := uint64(0)
		if quota.UsedBytes < quota.LimitBytes {
			headroom = quota.LimitBytes - quota.UsedBytes
		}
		usage.TotalBytes = quota.LimitBytes
		usage.UsedBytes = quota.UsedBytes
		if usage.UsedBytes > usage.TotalBytes {
			usage.UsedBytes = usage.TotalBytes
		}
		if headroom < usage.AvailableBytes {
			usage.AvailableBytes = headroom
		}
	}
	if quota.LimitInodes > 0 {
		headroom := uint64(0)
		if quota.UsedInodes < quota.LimitInodes {
			headroom = quota.LimitInodes - quota.UsedInodes
		}
		usage.TotalInodes = quota.LimitInodes
		usage.UsedInodes = quota.UsedInodes
		if usage.UsedInodes > usage.TotalInodes {
			usage.UsedInodes = usage.TotalInodes
		}
		if headroom < usage.AvailableInodes {
			usage.AvailableInodes = headroom
		}
	}
}

func validateVolumeStatsPath(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("volume path is required")
	}
	if strings.Contains(path, "\x00") || strings.ContainsAny(path, "\r\n") {
		return errors.New("volume path must not contain null or control characters")
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("volume path %q must be absolute", path)
	}
	if filepath.Clean(path) != path {
		return fmt.Errorf("volume path %q must be clean", path)
	}
	for _, part := range strings.Split(path, string(filepath.Separator)) {
		if part == ".." {
			return fmt.Errorf("volume path %q must not contain parent traversal", path)
		}
	}
	return nil
}

func validateStatsVolumePath(root, volumePath string) error {
	if err := validateVolumeStatsPath(volumePath); err != nil {
		return err
	}
	root = strings.TrimSpace(root)
	if root == "" {
		return errors.New("kubelet root is required")
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return fmt.Errorf("kubelet root %q must be a clean absolute path", root)
	}
	if strings.ContainsAny(root, "\x00\r\n") {
		return fmt.Errorf("kubelet root %q must not contain control characters", root)
	}
	for _, part := range strings.Split(root, string(filepath.Separator)) {
		if part == ".." {
			return fmt.Errorf("kubelet root %q must not contain parent traversal", root)
		}
	}
	rel, err := filepath.Rel(root, volumePath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("volume path %q is outside kubelet root %q", volumePath, root)
	}
	return nil
}

func makeVolumeUsage(total, used, available uint64, unit csi.VolumeUsage_Unit) *csi.VolumeUsage {
	t := clampUint64ToInt64(total)
	u := clampUint64ToInt64(used)
	a := clampUint64ToInt64(available)
	if u > t {
		u = t
	}
	if a > t {
		a = t
	}
	return &csi.VolumeUsage{Total: t, Used: u, Available: a, Unit: unit}
}

func clampUint64ToInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

func safeMulUint64(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if hi != 0 {
		return math.MaxUint64
	}
	return lo
}

func saturatingAddUint64(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}

func saturatingAddInt(a, b int) int {
	if b > 0 && a > math.MaxInt-b {
		return math.MaxInt
	}
	if b < 0 && a < math.MinInt-b {
		return math.MinInt
	}
	return a + b
}

// ---------------------------------------------------------------------------
// Default OS probe and statfs arithmetic
// ---------------------------------------------------------------------------

// defaultFSStatsProbe implements FSStatsProbe using mountinfo for discovery
// and Linux statfs for usage.
type defaultFSStatsProbe struct{}

// NewDefaultFSStatsProbe returns the OS-backed filesystem stats probe.
func NewDefaultFSStatsProbe() FSStatsProbe {
	return defaultFSStatsProbe{}
}

func (defaultFSStatsProbe) ProbeMount(ctx context.Context, targetPath string) (MountHealth, error) {
	if err := ctx.Err(); err != nil {
		return MountHealth{}, err
	}
	record, mounted, err := newPlatformMounter().Lookup(ctx, targetPath)
	if err != nil {
		return MountHealth{}, err
	}
	if !mounted {
		return MountHealth{Mounted: false, Reachable: false, Message: "volume is not mounted"}, nil
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(targetPath, &st); err != nil {
		if isStaleOrUnmountedError(err) {
			return MountHealth{Mounted: true, Reachable: false, Stale: true, Message: describeStatsProbeError("probe mount", err)}, nil
		}
		return MountHealth{Mounted: true, Reachable: false, Message: describeStatsProbeError("probe mount", err)}, err
	}
	if err := ctx.Err(); err != nil {
		return MountHealth{}, err
	}
	after, stillMounted, err := newPlatformMounter().Lookup(ctx, targetPath)
	if err != nil {
		return MountHealth{}, err
	}
	if !stillMounted || !sameMountInstance(record, after) {
		return MountHealth{Mounted: false, Reachable: false, Message: "volume is not mounted"}, nil
	}
	return MountHealth{Mounted: true, Reachable: true}, nil
}

func (defaultFSStatsProbe) StatFS(ctx context.Context, targetPath string) (FSUsage, error) {
	if err := ctx.Err(); err != nil {
		return FSUsage{}, err
	}
	record, mounted, err := newPlatformMounter().Lookup(ctx, targetPath)
	if err != nil {
		return FSUsage{}, err
	}
	if !mounted {
		return FSUsage{}, fmt.Errorf("%w: %q: %w", errVolumeNotMounted, targetPath, os.ErrNotExist)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(targetPath, &st); err != nil {
		return FSUsage{}, err
	}
	if err := ctx.Err(); err != nil {
		return FSUsage{}, err
	}
	after, stillMounted, err := newPlatformMounter().Lookup(ctx, targetPath)
	if err != nil {
		return FSUsage{}, err
	}
	if !stillMounted || !sameMountInstance(record, after) {
		return FSUsage{}, fmt.Errorf("%w: %q: %w", errVolumeNotMounted, targetPath, os.ErrNotExist)
	}
	blockSize := uint64(0)
	if st.Bsize > 0 {
		blockSize = uint64(st.Bsize)
	}
	return computeFSUsage(uint64(st.Blocks), uint64(st.Bfree), uint64(st.Bavail), uint64(st.Files), uint64(st.Ffree), blockSize), nil
}

// computeFSUsage converts statfs counters to byte and inode totals. Used
// blocks are subtracted before multiplying so two separately saturated
// products cannot erase a representable used-byte difference.
func computeFSUsage(blocks, bfree, bavail, files, ffree, blockSize uint64) FSUsage {
	if bfree > blocks {
		bfree = blocks
	}
	if bavail > blocks {
		bavail = blocks
	}
	usedBlocks := blocks - bfree
	totalBytes := safeMulUint64(blocks, blockSize)
	usedBytes := safeMulUint64(usedBlocks, blockSize)
	if usedBytes > totalBytes {
		usedBytes = totalBytes
	}
	availBytes := safeMulUint64(bavail, blockSize)
	if availBytes > totalBytes {
		availBytes = totalBytes
	}
	if ffree > files {
		ffree = files
	}
	usedInodes := files - ffree
	return FSUsage{
		TotalBytes:      totalBytes,
		UsedBytes:       usedBytes,
		AvailableBytes:  availBytes,
		TotalInodes:     files,
		UsedInodes:      usedInodes,
		AvailableInodes: ffree,
	}
}

// ---------------------------------------------------------------------------
// Cluster capacity (GetCapacity)
// ---------------------------------------------------------------------------

// ClusterCapacity is the raw capacity reported by a ClusterCapacityProbe.
type ClusterCapacity struct {
	TotalBytes uint64
	FreeBytes  uint64
	UsedBytes  uint64
	// UsedBytesSet distinguishes known zero usage from an omitted value. The
	// zero value preserves the legacy inference used by existing probes.
	UsedBytesSet   bool
	MaxVolumeBytes uint64
}

// ClusterCapacityProbe resolves current cluster capacity for a topology key.
type ClusterCapacityProbe interface {
	GetClusterCapacity(ctx context.Context, topologyKey string) (ClusterCapacity, error)
}

// ClusterCapacityProbeFunc adapts a function value to ClusterCapacityProbe.
type ClusterCapacityProbeFunc func(ctx context.Context, topologyKey string) (ClusterCapacity, error)

func (f ClusterCapacityProbeFunc) GetClusterCapacity(ctx context.Context, topologyKey string) (ClusterCapacity, error) {
	return f(ctx, topologyKey)
}

type capacityCacheEntry struct {
	result    capacityResult
	expiresAt time.Time
}

type capacityResult struct {
	available int64
	maximum   int64
	minimum   int64
	hasMax    bool
	hasMin    bool
}

type capacityFlight struct {
	done   chan struct{}
	result capacityResult
	err    error
}

// CapacityReporter serves GetCapacity with headroom reservation, size caps,
// overflow-safe arithmetic, a bounded short TTL cache, and in-flight
// deduplication. When Config (or Cfg) is set, requests are validated with the
// same provisioner parameter and capability rules used by CreateVolume.
type CapacityReporter struct {
	Probe           ClusterCapacityProbe
	ReservePercent  float64
	MinVolumeBytes  uint64
	MaxVolumeBytes  uint64
	CacheTTL        time.Duration
	MaxCacheEntries int
	ProbeTimeout    time.Duration
	Now             func() time.Time
	Config          *Config
	// Cfg is an alias for Config.
	Cfg *Config

	mu       sync.Mutex
	cache    map[string]capacityCacheEntry
	inflight map[string]*capacityFlight
}

// NewCapacityReporter creates a reporter with default 5% reserve and 10s cache.
func NewCapacityReporter(probe ClusterCapacityProbe) *CapacityReporter {
	return &CapacityReporter{
		Probe:          probe,
		ReservePercent: DefaultReservePercent,
		CacheTTL:       DefaultCapacityCacheTTL,
		Now:            time.Now,
		cache:          map[string]capacityCacheEntry{},
		inflight:       map[string]*capacityFlight{},
	}
}

type capacitySelection struct {
	zeroCapacity     bool
	topologyKey      string
	selectorKey      string
	probeKey         string
	topologySegments map[string]string
	options          volumeOptions
	hasOptions       bool
}

func (r *CapacityReporter) config() *Config {
	if r == nil {
		return nil
	}
	if r.Config != nil {
		return r.Config
	}
	return r.Cfg
}

func (r *CapacityReporter) probeTimeout() time.Duration {
	if r != nil && r.ProbeTimeout > 0 {
		return r.ProbeTimeout
	}
	return DefaultProbeTimeout
}

func (r *CapacityReporter) maxCacheEntries() int {
	if r != nil && r.MaxCacheEntries > 0 {
		return r.MaxCacheEntries
	}
	return defaultMaxCapacityCacheSize
}

func topologyKeyFromSegments(segments map[string]string) (string, error) {
	if len(segments) == 0 {
		return "", nil
	}
	keys := make([]string, 0, len(segments))
	for k := range segments {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		v := segments[k]
		if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" ||
			strings.ContainsAny(k+v, "\x00\r\n") || !utf8.ValidString(k+v) {
			return "", fmt.Errorf("accessible topology contains an invalid segment")
		}
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, ","), nil
}

func topologyKeyFromRequest(req *csi.GetCapacityRequest) string {
	if req == nil {
		return ""
	}
	key, err := topologyKeyFromSegments(req.GetAccessibleTopology().GetSegments())
	if err != nil {
		return ""
	}
	return key
}

func (r *CapacityReporter) selectCapacityRequest(req *csi.GetCapacityRequest) (capacitySelection, error) {
	var selection capacitySelection
	if req == nil {
		req = &csi.GetCapacityRequest{}
	}
	topologyKey, err := topologyKeyFromSegments(req.GetAccessibleTopology().GetSegments())
	if err != nil {
		return selection, status.Error(codes.InvalidArgument, err.Error())
	}
	selection.topologyKey = topologyKey
	selection.topologySegments = cloneStringMap(req.GetAccessibleTopology().GetSegments())

	caps := req.GetVolumeCapabilities()
	for _, capability := range caps {
		if capability != nil && capability.GetBlock() != nil {
			selection.zeroCapacity = true
			return selection, nil
		}
	}

	hasSelectors := len(req.GetParameters()) > 0 || len(caps) > 0
	if !hasSelectors {
		selection.selectorKey = "topology=" + topologyKey
		selection.probeKey = topologyKey
		return selection, nil
	}

	cfg := Config{}
	if configured := r.config(); configured != nil {
		cfg = *configured
	}
	opts, err := parseVolumeOptions(cfg, "capacity-probe", req.GetParameters())
	if err != nil {
		return selection, status.Error(codes.InvalidArgument, err.Error())
	}
	selection.options = opts
	selection.hasOptions = true
	if len(caps) > 0 {
		if err := validateVolumeCapabilities(opts.Protocol, caps); err != nil {
			return selection, status.Error(codes.InvalidArgument, err.Error())
		}
	}

	paramKeys := make([]string, 0, len(req.GetParameters()))
	for key := range req.GetParameters() {
		paramKeys = append(paramKeys, key)
	}
	sort.Strings(paramKeys)
	var parameterParts []string
	for _, key := range paramKeys {
		value := strings.TrimSpace(req.GetParameters()[key])
		switch key {
		case "protocol", "endpoint", "nfsVersion",
			"allowAllHosts", "quotaEnabled", "deleteData",
			"nfsRequirePrivilegedPort", "nfsRootSquash",
			"smbRequireEncryption", "smbAccessBasedEnumeration", "allowAllSMBUsers":
			value = strings.ToLower(value)
		case "allowedNetworks":
			networks := splitList(value)
			sort.Strings(networks)
			value = strings.Join(networks, ",")
		}
		parameterParts = append(parameterParts, key+"="+value)
	}
	parts := []string{
		"topology=" + topologyKey,
		"protocol=" + string(opts.Protocol),
		"endpoint=" + strings.ToLower(strings.TrimSpace(opts.Endpoint)),
		"restPort=" + opts.RESTPort,
		"nfsVersion=" + opts.NFSVersion,
		"parameters=" + strings.Join(parameterParts, ","),
	}
	selection.selectorKey = strings.Join(parts, "\x00")
	selection.probeKey = selection.selectorKey
	return selection, nil
}

func (r *CapacityReporter) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *CapacityReporter) pruneCacheLocked(now time.Time, ttl time.Duration) {
	if ttl > 0 {
		for key, entry := range r.cache {
			if !now.Before(entry.expiresAt) {
				delete(r.cache, key)
			}
		}
	}
	limit := r.maxCacheEntries()
	if len(r.cache) <= limit {
		return
	}
	type keyExpiry struct {
		key       string
		expiresAt time.Time
	}
	entries := make([]keyExpiry, 0, len(r.cache))
	for key, entry := range r.cache {
		entries = append(entries, keyExpiry{key: key, expiresAt: entry.expiresAt})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].expiresAt.Equal(entries[j].expiresAt) {
			return entries[i].key < entries[j].key
		}
		return entries[i].expiresAt.Before(entries[j].expiresAt)
	})
	for i := 0; i < len(entries)-limit; i++ {
		delete(r.cache, entries[i].key)
	}
}

// GetCapacity implements csi.ControllerServer's GetCapacity RPC.
func (r *CapacityReporter) GetCapacity(ctx context.Context, req *csi.GetCapacityRequest) (*csi.GetCapacityResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	selection, err := r.selectCapacityRequest(req)
	if err != nil {
		return nil, err
	}
	if selection.zeroCapacity {
		return &csi.GetCapacityResponse{AvailableCapacity: 0}, nil
	}
	if r == nil || r.Probe == nil {
		return nil, status.Error(codes.Unavailable, "cluster capacity probe is not configured")
	}

	key := fmt.Sprintf("capacity\x00%s\x00%.6f\x00%d\x00%d", selection.selectorKey, r.ReservePercent, r.MinVolumeBytes, r.MaxVolumeBytes)

	r.mu.Lock()
	if r.cache == nil {
		r.cache = map[string]capacityCacheEntry{}
	}
	if r.inflight == nil {
		r.inflight = map[string]*capacityFlight{}
	}
	ttl := r.CacheTTL
	if ttl == 0 {
		ttl = DefaultCapacityCacheTTL
	}
	now := r.now()
	r.pruneCacheLocked(now, ttl)
	if ttl > 0 {
		if entry, ok := r.cache[key]; ok && now.Before(entry.expiresAt) {
			res := entry.result
			r.mu.Unlock()
			return res.response(), nil
		}
	}
	if flight, ok := r.inflight[key]; ok {
		r.mu.Unlock()
		return waitCapacityFlight(ctx, flight)
	}
	flight := &capacityFlight{done: make(chan struct{})}
	r.inflight[key] = flight
	r.mu.Unlock()

	go r.runCapacityFlight(ctx, key, selection, flight, ttl)
	return waitCapacityFlight(ctx, flight)
}

func waitCapacityFlight(ctx context.Context, flight *capacityFlight) (*csi.GetCapacityResponse, error) {
	select {
	case <-flight.done:
		if flight.err != nil {
			return nil, flight.err
		}
		return flight.result.response(), nil
	case <-ctx.Done():
		return nil, status.FromContextError(ctx.Err()).Err()
	}
}

func (r *CapacityReporter) runCapacityFlight(parent context.Context, key string, selection capacitySelection, flight *capacityFlight, ttl time.Duration) {
	var result capacityResult
	var err error
	defer func() {
		if recovered := recover(); recovered != nil {
			err = status.Errorf(codes.Internal, "cluster capacity probe panicked: %v", recovered)
		}
		r.mu.Lock()
		flight.result = result
		flight.err = err
		if err == nil && ttl > 0 {
			if r.cache == nil {
				r.cache = map[string]capacityCacheEntry{}
			}
			now := r.now()
			r.cache[key] = capacityCacheEntry{result: result, expiresAt: now.Add(ttl)}
			r.pruneCacheLocked(now, ttl)
		}
		if r.inflight != nil && r.inflight[key] == flight {
			delete(r.inflight, key)
		}
		close(flight.done)
		r.mu.Unlock()
	}()

	// The shared probe runs under a reporter-owned deadline, never the first
	// caller's cancellation/deadline. Waiters cancel independently.
	probeCtx, cancel := context.WithTimeout(context.WithoutCancel(parent), r.probeTimeout())
	defer cancel()
	var cap ClusterCapacity
	var perr error
	if probe, ok := r.Probe.(interface {
		GetClusterCapacityForSelection(context.Context, capacitySelection) (ClusterCapacity, error)
	}); ok {
		cap, perr = probe.GetClusterCapacityForSelection(probeCtx, selection)
	} else {
		cap, perr = r.Probe.GetClusterCapacity(probeCtx, selection.probeKey)
	}
	if perr == nil {
		result = r.compute(cap)
	} else {
		switch {
		case errors.Is(perr, context.Canceled):
			err = status.Error(codes.Canceled, "cluster capacity probe canceled")
		case errors.Is(perr, context.DeadlineExceeded):
			err = status.Error(codes.DeadlineExceeded, "cluster capacity probe timed out")
		default:
			err = status.Errorf(codes.Unavailable, "cluster capacity probe failed: %v", perr)
		}
	}
}

func (r *CapacityReporter) compute(cap ClusterCapacity) capacityResult {
	total := cap.TotalBytes
	free := cap.FreeBytes
	if free > total {
		free = total
	}
	used := cap.UsedBytes
	if used > total {
		used = total
	}
	if used == 0 && free < total && !cap.UsedBytesSet {
		used = total - free
	}
	reserve := reserveBytes(total, r.ReservePercent)
	usable := total - reserve
	var available uint64
	if used < usable {
		available = usable - used
	}
	if free < available {
		available = free
	}

	maxVolume := available
	if cap.MaxVolumeBytes > 0 && cap.MaxVolumeBytes < maxVolume {
		maxVolume = cap.MaxVolumeBytes
	}
	if r.MaxVolumeBytes > 0 && r.MaxVolumeBytes < maxVolume {
		maxVolume = r.MaxVolumeBytes
	}
	minVolume := r.MinVolumeBytes

	res := capacityResult{
		available: clampUint64ToInt64(available),
		maximum:   clampUint64ToInt64(maxVolume),
		minimum:   clampUint64ToInt64(minVolume),
		hasMax:    maxVolume > 0 || r.MaxVolumeBytes > 0 || cap.MaxVolumeBytes > 0,
		hasMin:    minVolume > 0,
	}
	if res.available < 0 {
		res.available = 0
	}
	return res
}

func (r capacityResult) response() *csi.GetCapacityResponse {
	resp := &csi.GetCapacityResponse{AvailableCapacity: r.available}
	if resp.AvailableCapacity < 0 {
		resp.AvailableCapacity = 0
	}
	if r.hasMax {
		resp.MaximumVolumeSize = wrapperspb.Int64(r.maximum)
	}
	if r.hasMin {
		resp.MinimumVolumeSize = wrapperspb.Int64(r.minimum)
	}
	return resp
}

// reserveBytes computes total * percent / 100 without floating-point overflow.
func reserveBytes(total uint64, percent float64) uint64 {
	if total == 0 || math.IsNaN(percent) || percent <= 0 {
		return 0
	}
	if math.IsInf(percent, 1) || percent >= 100 {
		return total
	}
	bps := uint64(math.Round(percent * 100))
	if bps > 10000 {
		bps = 10000
	}
	reserve := (total/10000)*bps + ((total%10000)*bps)/10000
	if reserve > total {
		reserve = total
	}
	return reserve
}

// ---------------------------------------------------------------------------
// Volume health monitoring
// ---------------------------------------------------------------------------

// VolumeHealthState is the evaluated health state of a volume.
type VolumeHealthState string

const (
	VolumeHealthHealthy  VolumeHealthState = "Healthy"
	VolumeHealthWarning  VolumeHealthState = "Warning"
	VolumeHealthCritical VolumeHealthState = "Critical"
	VolumeHealthAbnormal VolumeHealthState = "Abnormal"
)

// Convenience aliases.
const (
	HealthStateHealthy  = VolumeHealthHealthy
	HealthStateWarning  = VolumeHealthWarning
	HealthStateCritical = VolumeHealthCritical
	HealthStateAbnormal = VolumeHealthAbnormal
)

// BackendDirectoryProbe checks whether a volume's backend directory exists.
type BackendDirectoryProbe interface {
	DirectoryExists(ctx context.Context, path string) (bool, error)
}

// BackendDirectoryProbeFunc adapts a function value to BackendDirectoryProbe.
type BackendDirectoryProbeFunc func(ctx context.Context, path string) (bool, error)

func (f BackendDirectoryProbeFunc) DirectoryExists(ctx context.Context, path string) (bool, error) {
	return f(ctx, path)
}

// ExportPresenceProbe checks whether a volume's NFS export or SMB share exists.
type ExportPresenceProbe interface {
	ExportExists(ctx context.Context, name string) (bool, error)
}

// ProtocolExportPresenceProbe resolves an export or share with an explicit
// protocol lookup so dual-protocol volumes verify every configured endpoint.
type ProtocolExportPresenceProbe interface {
	ExportExistsForProtocol(ctx context.Context, proto protocol, name string) (bool, error)
}

// ExportPresenceProbeFunc adapts a function value to ExportPresenceProbe.
type ExportPresenceProbeFunc func(ctx context.Context, name string) (bool, error)

func (f ExportPresenceProbeFunc) ExportExists(ctx context.Context, name string) (bool, error) {
	return f(ctx, name)
}

// ProtocolExportPresenceProbeFunc adapts a function value to
// ProtocolExportPresenceProbe.
type ProtocolExportPresenceProbeFunc func(ctx context.Context, proto protocol, name string) (bool, error)

func (f ProtocolExportPresenceProbeFunc) ExportExists(ctx context.Context, name string) (bool, error) {
	return f(ctx, protocolNFS, name)
}

func (f ProtocolExportPresenceProbeFunc) ExportExistsForProtocol(ctx context.Context, proto protocol, name string) (bool, error) {
	return f(ctx, proto, name)
}

// VolumeHealthTarget describes the volume inputs to evaluate.
type VolumeHealthTarget struct {
	VolumeID    string
	Namespace   string
	MountPath   string
	BackendPath string
	ExportName  string
	ShareName   string
	QuotaBytes  uint64
	UsedBytes   uint64
}

// VolumeHealthReport is the result of evaluating a volume's health.
type VolumeHealthReport struct {
	VolumeID         string            `json:"volume_id"`
	Namespace        string            `json:"namespace,omitempty"`
	State            VolumeHealthState `json:"state"`
	Abnormal         bool              `json:"abnormal"`
	Message          string            `json:"message"`
	Reason           string            `json:"reason,omitempty"`
	QuotaUtilization float64           `json:"quota_utilization"`
	CheckedAt        time.Time         `json:"checked_at"`
}

// ToVolumeCondition converts the report into a VolumeCondition.
func (r VolumeHealthReport) ToVolumeCondition() *VolumeCondition {
	return &VolumeCondition{
		Abnormal: r.Abnormal || r.State == VolumeHealthAbnormal,
		Message:  r.Message,
	}
}

// Condition is an alias for ToVolumeCondition.
func (r VolumeHealthReport) Condition() *VolumeCondition {
	return r.ToVolumeCondition()
}

// ToCSIHealth converts the report into a CSI v1.13 VolumeHealth message.
func (r VolumeHealthReport) ToCSIHealth() *csi.VolumeHealth {
	health := &csi.VolumeHealth{VolumeId: r.VolumeID}
	if r.State == VolumeHealthHealthy && !r.Abnormal {
		return health
	}
	status := csi.VolumeHealthErrorType_DEGRADED
	if r.Abnormal || r.State == VolumeHealthAbnormal {
		status = csi.VolumeHealthErrorType_INACCESSIBLE
	}
	reason := r.Reason
	if reason == "" {
		reason = string(r.State)
	}
	health.HealthStatuses = append(health.HealthStatuses, &csi.VolumeHealth_VolumeHealthEntry{
		Status:  status,
		Reason:  reason,
		Message: r.Message,
	})
	return health
}

// VolumeHealthMonitor evaluates mount, backend directory, export/share, and
// quota health for volumes.
type VolumeHealthMonitor struct {
	FSProbe           FSStatsProbe
	BackendProbe      BackendDirectoryProbe
	ExportProbe       ExportPresenceProbe
	ProbeTimeout      time.Duration
	WarningThreshold  float64
	CriticalThreshold float64
	ExceededThreshold float64
	Now               func() time.Time
	Executor          *ProbeExecutor
}

// NewVolumeHealthMonitor creates a monitor with the standard thresholds
// (Warning 0.85, Critical 0.95, Exceeded 1.00).
func NewVolumeHealthMonitor(fsProbe FSStatsProbe) *VolumeHealthMonitor {
	return &VolumeHealthMonitor{
		FSProbe:           fsProbe,
		ProbeTimeout:      DefaultProbeTimeout,
		WarningThreshold:  defaultHealthWarningThreshold,
		CriticalThreshold: defaultHealthCriticalThreshold,
		ExceededThreshold: defaultHealthExceededThreshold,
		Now:               time.Now,
	}
}

func (m *VolumeHealthMonitor) now() time.Time {
	if m != nil && m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *VolumeHealthMonitor) executor() *ProbeExecutor {
	if m != nil && m.Executor != nil {
		return m.Executor
	}
	return globalProbeExecutor
}

// Evaluate produces a health report. Probe errors become Abnormal reports
// rather than hard failures.
func (m *VolumeHealthMonitor) Evaluate(ctx context.Context, target VolumeHealthTarget) VolumeHealthReport {
	if ctx == nil {
		ctx = context.Background()
	}
	if m == nil {
		m = NewVolumeHealthMonitor(nil)
	}
	timeout := m.ProbeTimeout
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	warning := m.WarningThreshold
	if warning <= 0 {
		warning = defaultHealthWarningThreshold
	}
	critical := m.CriticalThreshold
	if critical <= 0 {
		critical = defaultHealthCriticalThreshold
	}
	if critical < warning {
		critical = warning
	}
	exceeded := m.ExceededThreshold
	if exceeded <= 0 {
		exceeded = defaultHealthExceededThreshold
	}
	if exceeded < critical {
		exceeded = critical
	}

	report := VolumeHealthReport{
		VolumeID:  target.VolumeID,
		Namespace: target.Namespace,
		State:     VolumeHealthHealthy,
		CheckedAt: m.now().UTC(),
	}
	var issues []string
	abnormal := false
	reason := ""
	addStructuralIssue := func(reasonCode, message string) {
		abnormal = true
		if reason == "" {
			reason = reasonCode
		}
		issues = append(issues, message)
	}

	if target.MountPath != "" {
		probe := m.FSProbe
		if probe == nil {
			probe = NewDefaultFSStatsProbe()
		}
		mountKey := target.MountPath
		if record, mounted, lookupErr := newPlatformMounter().Lookup(ctx, target.MountPath); lookupErr == nil && mounted && record.MountID != "" {
			mountKey = record.MountID
		}
		health, err := runBoundedProbe(m.executor(), ctx, timeout, mountKey, func(c context.Context) (MountHealth, error) {
			return probe.ProbeMount(c, target.MountPath)
		})
		switch {
		case err != nil:
			addStructuralIssue("MountUnreachable", describeStatsProbeError("probe mount", err))
		case !health.Healthy():
			msg := health.Message
			if msg == "" {
				if health.Stale {
					msg = "volume mount is stale"
				} else if !health.Mounted {
					msg = "volume is not mounted"
				} else {
					msg = "volume mount is unreachable"
				}
			}
			addStructuralIssue("MountUnhealthy", msg)
		}
	}

	if target.BackendPath != "" {
		var exists bool
		var err error
		if m.BackendProbe != nil {
			exists, err = probeWithTimeout(ctx, timeout, func(c context.Context) (bool, error) {
				return m.BackendProbe.DirectoryExists(c, target.BackendPath)
			})
		} else {
			exists, err = probeWithTimeout(ctx, timeout, func(c context.Context) (bool, error) {
				info, statErr := os.Stat(target.BackendPath)
				if statErr != nil {
					return false, statErr
				}
				return info.IsDir(), nil
			})
		}
		if err != nil {
			addStructuralIssue("BackendDirectoryUnavailable", fmt.Sprintf("backend directory check failed: %v", err))
		} else if !exists {
			addStructuralIssue("BackendDirectoryMissing", fmt.Sprintf("backend directory %q does not exist", target.BackendPath))
		}
	}

	type exportCheck struct {
		proto protocol
		name  string
		kind  string
	}
	var checks []exportCheck
	if target.ExportName != "" {
		checks = append(checks, exportCheck{proto: protocolNFS, name: target.ExportName, kind: "NFS export"})
	}
	if target.ShareName != "" {
		checks = append(checks, exportCheck{proto: protocolSMB, name: target.ShareName, kind: "SMB share"})
	}
	for _, check := range checks {
		if m.ExportProbe == nil {
			addStructuralIssue("ExportProbeUnavailable", fmt.Sprintf("%s %q cannot be verified: export presence probe is unavailable", check.kind, check.name))
			continue
		}
		var exists bool
		var err error
		if protocolProbe, ok := m.ExportProbe.(ProtocolExportPresenceProbe); ok {
			exists, err = probeWithTimeout(ctx, timeout, func(c context.Context) (bool, error) {
				return protocolProbe.ExportExistsForProtocol(c, check.proto, check.name)
			})
		} else {
			exists, err = probeWithTimeout(ctx, timeout, func(c context.Context) (bool, error) {
				return m.ExportProbe.ExportExists(c, check.name)
			})
		}
		if err != nil {
			addStructuralIssue("ExportCheckFailed", fmt.Sprintf("%s %q check failed: %v", check.kind, check.name, err))
		} else if !exists {
			addStructuralIssue("ExportMissing", fmt.Sprintf("%s %q is missing", check.kind, check.name))
		}
	}

	quotaState := VolumeHealthHealthy
	quotaAbnormal := false
	quotaReason := ""
	if target.QuotaBytes > 0 {
		report.QuotaUtilization = float64(target.UsedBytes) / float64(target.QuotaBytes)
		util := report.QuotaUtilization
		switch {
		case util >= exceeded:
			quotaState = VolumeHealthAbnormal
			quotaAbnormal = true
			quotaReason = "QuotaExceeded"
			issues = append(issues, fmt.Sprintf("quota exceeded at %.1f%% utilization", util*100))
		case util >= critical:
			quotaState = VolumeHealthCritical
			quotaReason = "QuotaCritical"
			issues = append(issues, fmt.Sprintf("quota critically full at %.1f%% utilization", util*100))
		case util >= warning:
			quotaState = VolumeHealthWarning
			quotaReason = "QuotaWarning"
			issues = append(issues, fmt.Sprintf("quota utilization %.1f%% exceeds warning threshold", util*100))
		}
	}

	if abnormal {
		report.State = VolumeHealthAbnormal
		report.Abnormal = true
		report.Reason = reason
		report.Message = strings.Join(issues, "; ")
		return report
	}
	if quotaState != VolumeHealthHealthy {
		report.State = quotaState
		report.Abnormal = quotaAbnormal
		report.Reason = quotaReason
		report.Message = strings.Join(issues, "; ")
		return report
	}
	report.Message = "volume is healthy"
	return report
}

// Check is an alias for Evaluate.
func (m *VolumeHealthMonitor) Check(ctx context.Context, target VolumeHealthTarget) VolumeHealthReport {
	return m.Evaluate(ctx, target)
}

// CheckVolumeHealth is an alias for Evaluate.
func (m *VolumeHealthMonitor) CheckVolumeHealth(ctx context.Context, target VolumeHealthTarget) VolumeHealthReport {
	return m.Evaluate(ctx, target)
}

// ---------------------------------------------------------------------------
// Per-namespace capacity economics and showback metrics
// ---------------------------------------------------------------------------

var (
	showbackNamespaceRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	showbackTierRE      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
)

var (
	ErrInvalidShowbackNamespace = errors.New("csidriver: invalid showback namespace label")
	ErrInvalidShowbackTier      = errors.New("csidriver: invalid showback storage tier label")
	ErrInvalidShowbackRecord    = errors.New("csidriver: invalid showback record")
)

// ShowbackRecord is the per-namespace (and optional tier/storage class)
// capacity accounting record.
type ShowbackRecord struct {
	Namespace            string  `json:"namespace"`
	Tier                 string  `json:"tier,omitempty"`
	StorageClass         string  `json:"storage_class,omitempty"`
	QuotaBytes           uint64  `json:"quota_bytes"`
	UsedBytes            uint64  `json:"used_bytes"`
	SnapshotBytes        uint64  `json:"snapshot_bytes"`
	VolumeCount          int     `json:"volume_count"`
	DualProtocolCount    int     `json:"dual_protocol_count"`
	MonthlyRatePerTiBUSD float64 `json:"monthly_rate_per_tib_usd"`
}

// ShowbackTierSummary is a per-tier component of a namespace chargeback report.
type ShowbackTierSummary struct {
	Tier                    string  `json:"tier"`
	StorageClass            string  `json:"storage_class,omitempty"`
	QuotaBytes              uint64  `json:"quota_bytes"`
	UsedBytes               uint64  `json:"used_bytes"`
	SnapshotBytes           uint64  `json:"snapshot_bytes"`
	VolumeCount             int     `json:"volume_count"`
	DualProtocolCount       int     `json:"dual_protocol_count"`
	MonthlyRatePerTiBUSD    float64 `json:"monthly_rate_per_tib_usd"`
	EstimatedMonthlyCostUSD float64 `json:"estimated_monthly_cost_usd"`
}

// ShowbackSummary is the operator-facing chargeback/showback report for one
// namespace, aggregated across storage tiers.
type ShowbackSummary struct {
	Namespace               string                `json:"namespace"`
	QuotaBytes              uint64                `json:"quota_bytes"`
	UsedBytes               uint64                `json:"used_bytes"`
	SnapshotBytes           uint64                `json:"snapshot_bytes"`
	VolumeCount             int                   `json:"volume_count"`
	DualProtocolCount       int                   `json:"dual_protocol_count"`
	MonthlyRatePerTiBUSD    float64               `json:"monthly_rate_per_tib_usd"`
	EstimatedMonthlyCostUSD float64               `json:"estimated_monthly_cost_usd"`
	Tiers                   []ShowbackTierSummary `json:"tiers,omitempty"`
	GeneratedAt             time.Time             `json:"generated_at"`
}

type showbackEntry struct {
	record    ShowbackRecord
	updatedAt time.Time
}

type healthEntry struct {
	abnormal  bool
	updatedAt time.Time
	label     string
}

type showbackKey struct {
	namespace string
	tier      string
}

// ShowbackCollector is a thread-safe prometheus.Collector with bounded
// namespace/volume cardinality and explicit stale-series cleanup.
type ShowbackCollector struct {
	MaxTrackedNamespaces int
	MaxTrackedVolumes    int
	HealthTTL            time.Duration
	Now                  func() time.Time

	mu                   sync.RWMutex
	records              map[showbackKey]showbackEntry
	overflow             map[showbackKey]showbackEntry
	health               map[string]healthEntry // key: namespace + "\x00" + volumeID
	healthNamespaces     map[string]int         // actual namespace -> retained volume count
	healthNamespaceLabel map[string]string      // actual namespace -> exported label
	healthLabels         map[string]int         // exported label -> actual namespace count
}

// NewShowbackCollector creates a collector with the given cardinality cap.
func NewShowbackCollector(maxTrackedNamespaces int) *ShowbackCollector {
	if maxTrackedNamespaces <= 0 {
		maxTrackedNamespaces = defaultMaxTrackedNamespaces
	}
	return &ShowbackCollector{
		MaxTrackedNamespaces: maxTrackedNamespaces,
		MaxTrackedVolumes:    defaultMaxTrackedVolumes,
		HealthTTL:            DefaultVolumeHealthTTL,
		Now:                  time.Now,
		records:              map[showbackKey]showbackEntry{},
		overflow:             map[showbackKey]showbackEntry{},
		health:               map[string]healthEntry{},
		healthNamespaces:     map[string]int{},
		healthNamespaceLabel: map[string]string{},
		healthLabels:         map[string]int{},
	}
}

func (c *ShowbackCollector) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *ShowbackCollector) healthTTL() time.Duration {
	if c != nil && c.HealthTTL > 0 {
		return c.HealthTTL
	}
	return DefaultVolumeHealthTTL
}

func (c *ShowbackCollector) maxTrackedVolumes() int {
	if c != nil && c.MaxTrackedVolumes > 0 {
		return c.MaxTrackedVolumes
	}
	return defaultMaxTrackedVolumes
}

func normalizeShowbackTier(tier string) (string, error) {
	tier = strings.TrimSpace(tier)
	if tier == "" {
		return showbackDefaultTier, nil
	}
	if !showbackTierRE.MatchString(tier) {
		return "", fmt.Errorf("%w: %q", ErrInvalidShowbackTier, tier)
	}
	return tier, nil
}

func validateShowbackNamespace(namespace string) error {
	if !showbackNamespaceRE.MatchString(namespace) {
		return fmt.Errorf("%w: %q", ErrInvalidShowbackNamespace, namespace)
	}
	return nil
}

func validateShowbackRecord(rec ShowbackRecord) (ShowbackRecord, error) {
	if err := validateShowbackNamespace(rec.Namespace); err != nil {
		return rec, err
	}
	tier, err := normalizeShowbackTier(rec.Tier)
	if err != nil {
		return rec, err
	}
	if rec.VolumeCount < 0 || rec.DualProtocolCount < 0 {
		return rec, fmt.Errorf("%w: counts must not be negative", ErrInvalidShowbackRecord)
	}
	if math.IsNaN(rec.MonthlyRatePerTiBUSD) || math.IsInf(rec.MonthlyRatePerTiBUSD, 0) || rec.MonthlyRatePerTiBUSD < 0 {
		return rec, fmt.Errorf("%w: monthly rate must be finite and non-negative", ErrInvalidShowbackRecord)
	}
	if _, ok := checkedMonthlyCost(rec.UsedBytes, rec.MonthlyRatePerTiBUSD); !ok {
		return rec, fmt.Errorf("%w: computed monthly cost is not finite", ErrInvalidShowbackRecord)
	}
	rec.Tier = tier
	return rec, nil
}

func checkedMonthlyCost(usedBytes uint64, ratePerTiBUSD float64) (float64, bool) {
	if math.IsNaN(ratePerTiBUSD) || math.IsInf(ratePerTiBUSD, 0) || ratePerTiBUSD < 0 {
		return 0, false
	}
	if usedBytes == 0 || ratePerTiBUSD == 0 {
		return 0, true
	}
	cost := (float64(usedBytes) / tibBytes) * ratePerTiBUSD
	if math.IsNaN(cost) || math.IsInf(cost, 0) {
		return 0, false
	}
	return cost, true
}

// EstimatedMonthlyCostUSD computes the monthly cost of used capacity at the
// supplied USD-per-TiB rate. Results are always finite.
func EstimatedMonthlyCostUSD(usedBytes uint64, ratePerTiBUSD float64) float64 {
	if usedBytes == 0 || ratePerTiBUSD <= 0 || math.IsNaN(ratePerTiBUSD) || math.IsInf(ratePerTiBUSD, 0) {
		return 0
	}
	cost, ok := checkedMonthlyCost(usedBytes, ratePerTiBUSD)
	if !ok {
		return math.MaxFloat64
	}
	return cost
}

func recordMonthlyCost(rec ShowbackRecord) float64 {
	return EstimatedMonthlyCostUSD(rec.UsedBytes, rec.MonthlyRatePerTiBUSD)
}

func finiteRate(rate float64) float64 {
	if math.IsNaN(rate) || rate < 0 {
		return 0
	}
	if math.IsInf(rate, 1) {
		return math.MaxFloat64
	}
	return rate
}

func finiteAddFloat(a, b float64) float64 {
	if math.IsNaN(a) || math.IsNaN(b) || math.IsInf(a, 0) || math.IsInf(b, 0) {
		return math.MaxFloat64
	}
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	if a > math.MaxFloat64-b {
		return math.MaxFloat64
	}
	sum := a + b
	if math.IsInf(sum, 0) {
		return math.MaxFloat64
	}
	return sum
}

// combineWeightedRate computes a weighted average in scaled units so finite
// rates and finite weights cannot overflow through a raw bytes*rate product.
func combineWeightedRate(rateA, weightA, rateB, weightB float64) float64 {
	rateA = finiteRate(rateA)
	rateB = finiteRate(rateB)
	if weightA <= 0 || math.IsNaN(weightA) {
		return rateB
	}
	if weightB <= 0 || math.IsNaN(weightB) {
		return rateA
	}
	scale := math.Max(weightA, weightB)
	if math.IsInf(scale, 0) {
		scale = math.MaxFloat64
	}
	if scale <= 0 || math.IsNaN(scale) {
		return math.MaxFloat64
	}
	wa := weightA / scale
	wb := weightB / scale
	denom := wa + wb
	if denom <= 0 || math.IsNaN(denom) || math.IsInf(denom, 0) {
		return math.MaxFloat64
	}
	fracA := wa / denom
	fracB := wb / denom
	sum := rateA*fracA + rateB*fracB
	if !math.IsNaN(sum) && !math.IsInf(sum, 0) {
		return finiteRate(sum)
	}
	hi := math.Max(rateA, rateB)
	if hi <= 0 || math.IsInf(hi, 0) {
		return finiteRate(hi)
	}
	scaled := (rateA/hi)*fracA + (rateB/hi)*fracB
	if math.IsNaN(scaled) || math.IsInf(scaled, 0) {
		return hi
	}
	return finiteRate(scaled * hi)
}

func (c *ShowbackCollector) maxTracked() int {
	if c.MaxTrackedNamespaces <= 0 {
		return defaultMaxTrackedNamespaces
	}
	return c.MaxTrackedNamespaces
}

func overflowShowbackKey() showbackKey {
	return showbackKey{namespace: showbackOtherNamespace, tier: showbackOtherTier}
}

func (c *ShowbackCollector) trackedCountLocked() int {
	count := 0
	for key := range c.records {
		if key == overflowShowbackKey() {
			continue
		}
		count++
	}
	return count
}

// rebuildOverflowLocked atomically replaces the reserved "_other" series from
// the current complete accounting snapshot of overflowed records.
func (c *ShowbackCollector) rebuildOverflowLocked(now time.Time) {
	overflowKey := overflowShowbackKey()
	if len(c.overflow) == 0 {
		delete(c.records, overflowKey)
		return
	}
	keys := make([]showbackKey, 0, len(c.overflow))
	for key := range c.overflow {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].namespace != keys[j].namespace {
			return keys[i].namespace < keys[j].namespace
		}
		return keys[i].tier < keys[j].tier
	})

	agg := ShowbackRecord{Namespace: showbackOtherNamespace, Tier: showbackOtherTier}
	var weightedRate float64
	var totalWeight float64
	var maxZeroWeightRate float64
	var storageClass string
	var haveStorageClass bool
	storageClassMismatch := false
	for _, key := range keys {
		rec := c.overflow[key].record
		agg.QuotaBytes = saturatingAddUint64(agg.QuotaBytes, rec.QuotaBytes)
		agg.UsedBytes = saturatingAddUint64(agg.UsedBytes, rec.UsedBytes)
		agg.SnapshotBytes = saturatingAddUint64(agg.SnapshotBytes, rec.SnapshotBytes)
		agg.VolumeCount = saturatingAddInt(agg.VolumeCount, rec.VolumeCount)
		agg.DualProtocolCount = saturatingAddInt(agg.DualProtocolCount, rec.DualProtocolCount)
		if rec.MonthlyRatePerTiBUSD > maxZeroWeightRate {
			maxZeroWeightRate = rec.MonthlyRatePerTiBUSD
		}
		if weight := float64(rec.UsedBytes); weight > 0 {
			weightedRate = combineWeightedRate(weightedRate, totalWeight, rec.MonthlyRatePerTiBUSD, weight)
			totalWeight += weight
		}
		if !haveStorageClass {
			storageClass, haveStorageClass = rec.StorageClass, true
		} else if storageClass != rec.StorageClass {
			storageClassMismatch = true
		}
	}
	if mismatch := storageClassMismatch; !mismatch {
		agg.StorageClass = storageClass
	}
	if totalWeight > 0 {
		agg.MonthlyRatePerTiBUSD = finiteRate(weightedRate)
	} else {
		agg.MonthlyRatePerTiBUSD = finiteRate(maxZeroWeightRate)
	}
	c.records[overflowKey] = showbackEntry{record: agg, updatedAt: now}
}

// Update inserts or replaces a namespace record. Overflow past
// MaxTrackedNamespaces is accounted in the complete internal snapshot and the
// reserved "_other" series is recomputed atomically from that snapshot.
func (c *ShowbackCollector) Update(rec ShowbackRecord) error {
	if c == nil {
		return errors.New("csidriver: nil showback collector")
	}
	rec, err := validateShowbackRecord(rec)
	if err != nil {
		return err
	}
	key := showbackKey{namespace: rec.Namespace, tier: rec.Tier}
	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.records == nil {
		c.records = map[showbackKey]showbackEntry{}
	}
	if c.overflow == nil {
		c.overflow = map[showbackKey]showbackEntry{}
	}
	if _, exists := c.overflow[key]; exists {
		c.overflow[key] = showbackEntry{record: rec, updatedAt: now}
		c.rebuildOverflowLocked(now)
		return nil
	}
	if _, exists := c.records[key]; !exists && c.trackedCountLocked() >= c.maxTracked() {
		c.overflow[key] = showbackEntry{record: rec, updatedAt: now}
		c.rebuildOverflowLocked(now)
		return nil
	}
	c.records[key] = showbackEntry{record: rec, updatedAt: now}
	return nil
}

// SetNamespaceUsage is an alias for Update.
func (c *ShowbackCollector) SetNamespaceUsage(rec ShowbackRecord) error {
	return c.Update(rec)
}

// RecordUsage is an alias for Update.
func (c *ShowbackCollector) RecordUsage(rec ShowbackRecord) error {
	return c.Update(rec)
}

func mergeOverflowRecord(existing, incoming ShowbackRecord) ShowbackRecord {
	merged := existing
	newUsed := saturatingAddUint64(existing.UsedBytes, incoming.UsedBytes)
	merged.QuotaBytes = saturatingAddUint64(existing.QuotaBytes, incoming.QuotaBytes)
	merged.SnapshotBytes = saturatingAddUint64(existing.SnapshotBytes, incoming.SnapshotBytes)
	merged.VolumeCount = saturatingAddInt(existing.VolumeCount, incoming.VolumeCount)
	merged.DualProtocolCount = saturatingAddInt(existing.DualProtocolCount, incoming.DualProtocolCount)
	if existing.StorageClass != incoming.StorageClass {
		merged.StorageClass = ""
	}
	if newUsed == 0 {
		merged.MonthlyRatePerTiBUSD = finiteRate(math.Max(finiteRate(existing.MonthlyRatePerTiBUSD), finiteRate(incoming.MonthlyRatePerTiBUSD)))
	} else {
		merged.MonthlyRatePerTiBUSD = combineWeightedRate(
			existing.MonthlyRatePerTiBUSD, float64(existing.UsedBytes),
			incoming.MonthlyRatePerTiBUSD, float64(incoming.UsedBytes),
		)
	}
	merged.UsedBytes = newUsed
	return merged
}

func healthKey(namespace, volumeID string) string {
	return namespace + "\x00" + volumeID
}

func splitHealthKey(key string) (namespace, volumeID string, ok bool) {
	namespace, volumeID, found := strings.Cut(key, "\x00")
	if !found || namespace == "" || volumeID == "" {
		return "", "", false
	}
	return namespace, volumeID, true
}

func (c *ShowbackCollector) ensureHealthLocked() {
	if c.health == nil {
		c.health = map[string]healthEntry{}
	}
	if c.healthNamespaces != nil && c.healthNamespaceLabel != nil && c.healthLabels != nil {
		return
	}
	c.healthNamespaces = map[string]int{}
	c.healthNamespaceLabel = map[string]string{}
	c.healthLabels = map[string]int{}
	for key, entry := range c.health {
		namespace, _, ok := splitHealthKey(key)
		if !ok {
			continue
		}
		label := entry.label
		if label == "" {
			label = namespace
			entry.label = label
			c.health[key] = entry
		}
		if _, exists := c.healthNamespaceLabel[namespace]; !exists {
			c.healthNamespaceLabel[namespace] = label
			c.healthLabels[label]++
		}
		c.healthNamespaces[namespace]++
	}
}

func (c *ShowbackCollector) deleteHealthKeyLocked(key string) {
	entry, ok := c.health[key]
	if !ok {
		return
	}
	delete(c.health, key)
	namespace, _, valid := splitHealthKey(key)
	if !valid || c.healthNamespaces == nil {
		return
	}
	count := c.healthNamespaces[namespace] - 1
	if count > 0 {
		c.healthNamespaces[namespace] = count
		return
	}
	delete(c.healthNamespaces, namespace)
	if c.healthNamespaceLabel != nil {
		label := c.healthNamespaceLabel[namespace]
		if label == "" {
			label = entry.label
		}
		delete(c.healthNamespaceLabel, namespace)
		if c.healthLabels != nil && label != "" {
			left := c.healthLabels[label] - 1
			if left <= 0 {
				delete(c.healthLabels, label)
			} else {
				c.healthLabels[label] = left
			}
		}
	}
}

func (c *ShowbackCollector) exportedNamespaceCountLocked() int {
	namespaces := make(map[string]struct{}, len(c.healthLabels)+len(c.records))
	overflowKey := overflowShowbackKey()
	for key := range c.records {
		if key != overflowKey && key.namespace != showbackOtherNamespace {
			namespaces[key.namespace] = struct{}{}
		}
	}
	for label := range c.healthLabels {
		if label != showbackOtherNamespace {
			namespaces[label] = struct{}{}
		}
	}
	return len(namespaces)
}

func (c *ShowbackCollector) recordNamespaceExistsLocked(namespace string) bool {
	overflowKey := overflowShowbackKey()
	for key := range c.records {
		if key != overflowKey && key.namespace == namespace {
			return true
		}
	}
	return false
}

func (c *ShowbackCollector) pruneHealthLocked(now time.Time) {
	ttl := c.healthTTL()
	cutoff := now.Add(-ttl)
	for key, entry := range c.health {
		if entry.updatedAt.Before(cutoff) {
			c.deleteHealthKeyLocked(key)
		}
	}
}

func (c *ShowbackCollector) evictOldestHealthLocked() {
	oldestKey := ""
	var oldest time.Time
	for key, entry := range c.health {
		if oldestKey == "" || entry.updatedAt.Before(oldest) || (entry.updatedAt.Equal(oldest) && key < oldestKey) {
			oldestKey = key
			oldest = entry.updatedAt
		}
	}
	if oldestKey != "" {
		c.deleteHealthKeyLocked(oldestKey)
	}
}

// RemoveNamespace removes all tier records and volume health series for a
// namespace.
func (c *ShowbackCollector) RemoveNamespace(namespace string) {
	if c == nil {
		return
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ensureHealthLocked()
	overflowKey := overflowShowbackKey()
	for key := range c.records {
		if key != overflowKey && key.namespace == namespace {
			delete(c.records, key)
		}
	}
	for key := range c.overflow {
		if key.namespace == namespace {
			delete(c.overflow, key)
		}
	}
	c.rebuildOverflowLocked(now)
	prefix := namespace + "\x00"
	for key := range c.health {
		if strings.HasPrefix(key, prefix) {
			c.deleteHealthKeyLocked(key)
		}
	}
}

// RemoveNamespaceTier removes one (namespace, tier) series.
func (c *ShowbackCollector) RemoveNamespaceTier(namespace, tier string) {
	if c == nil {
		return
	}
	if normalized, err := normalizeShowbackTier(tier); err == nil {
		tier = normalized
	}
	now := c.now()
	key := showbackKey{namespace: namespace, tier: tier}
	c.mu.Lock()
	delete(c.records, key)
	delete(c.overflow, key)
	c.rebuildOverflowLocked(now)
	c.mu.Unlock()
}

// Reset clears all tracked records and health series.
func (c *ShowbackCollector) Reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.records = map[showbackKey]showbackEntry{}
	c.overflow = map[showbackKey]showbackEntry{}
	c.health = map[string]healthEntry{}
	c.healthNamespaces = map[string]int{}
	c.healthNamespaceLabel = map[string]string{}
	c.healthLabels = map[string]int{}
	c.mu.Unlock()
}

// RemoveStale removes namespace records and health series not updated within
// maxAge and returns the number of removed series.
func (c *ShowbackCollector) RemoveStale(maxAge time.Duration) int {
	if c == nil || maxAge <= 0 {
		return 0
	}
	now := c.now()
	cutoff := now.Add(-maxAge)
	removed := 0
	c.mu.Lock()
	defer c.mu.Unlock()
	overflowKey := overflowShowbackKey()
	for key, entry := range c.records {
		if key == overflowKey {
			continue
		}
		if entry.updatedAt.Before(cutoff) {
			delete(c.records, key)
			removed++
		}
	}
	for key, entry := range c.overflow {
		if entry.updatedAt.Before(cutoff) {
			delete(c.overflow, key)
			removed++
		}
	}
	c.rebuildOverflowLocked(now)
	c.ensureHealthLocked()
	for key, entry := range c.health {
		if entry.updatedAt.Before(cutoff) {
			c.deleteHealthKeyLocked(key)
			removed++
		}
	}
	return removed
}

// SetVolumeHealth records the abnormal health state for one volume.
func (c *ShowbackCollector) SetVolumeHealth(namespace, volumeID string, abnormal bool) error {
	if c == nil {
		return errors.New("csidriver: nil showback collector")
	}
	if err := validateShowbackNamespace(namespace); err != nil {
		return err
	}
	if !utf8.ValidString(volumeID) || strings.TrimSpace(volumeID) == "" ||
		strings.ContainsAny(volumeID, "\x00\r\n") || strings.IndexFunc(volumeID, unicode.IsControl) >= 0 ||
		len(volumeID) > 4096 {
		return fmt.Errorf("%w: volume ID must be a valid non-empty UTF-8 string without control characters", ErrInvalidShowbackRecord)
	}
	now := c.now()
	key := healthKey(namespace, volumeID)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ensureHealthLocked()
	c.pruneHealthLocked(now)
	if entry, exists := c.health[key]; exists {
		entry.abnormal = abnormal
		entry.updatedAt = now
		c.health[key] = entry
		return nil
	}
	if len(c.health) >= c.maxTrackedVolumes() {
		c.evictOldestHealthLocked()
	}
	label, exists := c.healthNamespaceLabel[namespace]
	if !exists {
		if c.recordNamespaceExistsLocked(namespace) || c.exportedNamespaceCountLocked() < c.maxTracked() {
			label = namespace
		} else {
			label = showbackOtherNamespace
		}
		c.healthNamespaceLabel[namespace] = label
		c.healthLabels[label]++
	}
	c.healthNamespaces[namespace]++
	c.health[key] = healthEntry{abnormal: abnormal, updatedAt: now, label: label}
	return nil
}

// ApplyHealthReport updates the volume health metric from a health report.
func (c *ShowbackCollector) ApplyHealthReport(report VolumeHealthReport) error {
	if report.Namespace == "" {
		return nil
	}
	return c.SetVolumeHealth(report.Namespace, report.VolumeID, report.Abnormal || report.State == VolumeHealthAbnormal)
}

// RemoveVolume removes one volume health series.
func (c *ShowbackCollector) RemoveVolume(namespace, volumeID string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.ensureHealthLocked()
	c.deleteHealthKeyLocked(healthKey(namespace, volumeID))
	c.mu.Unlock()
}

// ShowbackSummary returns an aggregated chargeback summary for a namespace.
func (c *ShowbackCollector) ShowbackSummary(namespace string) ShowbackSummary {
	summary := ShowbackSummary{Namespace: namespace, GeneratedAt: c.now().UTC()}
	if c == nil {
		return summary
	}
	c.mu.RLock()
	var weightedRate float64
	var weightedRateWeight float64
	var fallbackRate float64
	var fallbackCount int
	for key, entry := range c.records {
		if key.namespace != namespace {
			continue
		}
		rec := entry.record
		cost := recordMonthlyCost(rec)
		summary.QuotaBytes = saturatingAddUint64(summary.QuotaBytes, rec.QuotaBytes)
		summary.UsedBytes = saturatingAddUint64(summary.UsedBytes, rec.UsedBytes)
		summary.SnapshotBytes = saturatingAddUint64(summary.SnapshotBytes, rec.SnapshotBytes)
		summary.VolumeCount = saturatingAddInt(summary.VolumeCount, rec.VolumeCount)
		summary.DualProtocolCount = saturatingAddInt(summary.DualProtocolCount, rec.DualProtocolCount)
		summary.EstimatedMonthlyCostUSD = finiteAddFloat(summary.EstimatedMonthlyCostUSD, cost)
		if weight := float64(rec.UsedBytes); weight > 0 {
			weightedRate = combineWeightedRate(weightedRate, weightedRateWeight, rec.MonthlyRatePerTiBUSD, weight)
			weightedRateWeight += weight
		}
		fallbackRate = combineWeightedRate(fallbackRate, float64(fallbackCount), rec.MonthlyRatePerTiBUSD, 1)
		fallbackCount++
		summary.Tiers = append(summary.Tiers, ShowbackTierSummary{
			Tier:                    rec.Tier,
			StorageClass:            rec.StorageClass,
			QuotaBytes:              rec.QuotaBytes,
			UsedBytes:               rec.UsedBytes,
			SnapshotBytes:           rec.SnapshotBytes,
			VolumeCount:             rec.VolumeCount,
			DualProtocolCount:       rec.DualProtocolCount,
			MonthlyRatePerTiBUSD:    rec.MonthlyRatePerTiBUSD,
			EstimatedMonthlyCostUSD: cost,
		})
	}
	c.mu.RUnlock()
	if weightedRateWeight > 0 {
		summary.MonthlyRatePerTiBUSD = finiteRate(weightedRate)
	} else if fallbackCount > 0 {
		summary.MonthlyRatePerTiBUSD = finiteRate(fallbackRate)
	}
	sort.Slice(summary.Tiers, func(i, j int) bool {
		if summary.Tiers[i].Tier != summary.Tiers[j].Tier {
			return summary.Tiers[i].Tier < summary.Tiers[j].Tier
		}
		return summary.Tiers[i].StorageClass < summary.Tiers[j].StorageClass
	})
	return summary
}

// ShowbackSummaryJSON renders the namespace summary as JSON for reports.
func (c *ShowbackCollector) ShowbackSummaryJSON(namespace string) ([]byte, error) {
	return json.MarshalIndent(c.ShowbackSummary(namespace), "", "  ")
}

// AllSummaries returns summaries for every tracked namespace, sorted by name.
func (c *ShowbackCollector) AllSummaries() []ShowbackSummary {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	seen := map[string]struct{}{}
	for key := range c.records {
		seen[key.namespace] = struct{}{}
	}
	c.mu.RUnlock()
	namespaces := make([]string, 0, len(seen))
	for ns := range seen {
		namespaces = append(namespaces, ns)
	}
	sort.Strings(namespaces)
	out := make([]ShowbackSummary, 0, len(namespaces))
	for _, ns := range namespaces {
		out = append(out, c.ShowbackSummary(ns))
	}
	return out
}

var (
	descNamespaceQuotaBytes = prometheus.NewDesc(
		"qumulo_namespace_quota_bytes",
		"Provisioned quota bytes per namespace and storage tier.",
		[]string{"namespace", "tier"}, nil,
	)
	descNamespaceUsedBytes = prometheus.NewDesc(
		"qumulo_namespace_used_bytes",
		"Used bytes per namespace and storage tier.",
		[]string{"namespace", "tier"}, nil,
	)
	descNamespaceSnapshotBytes = prometheus.NewDesc(
		"qumulo_namespace_snapshot_bytes",
		"Snapshot bytes per namespace and storage tier.",
		[]string{"namespace", "tier"}, nil,
	)
	descNamespaceVolumes = prometheus.NewDesc(
		"qumulo_namespace_volumes",
		"Provisioned volume count per namespace and storage tier.",
		[]string{"namespace", "tier"}, nil,
	)
	descNamespaceDualProtocol = prometheus.NewDesc(
		"qumulo_namespace_dual_protocol_datasets",
		"Dual-protocol NFS+SMB datasets per namespace and storage tier.",
		[]string{"namespace", "tier"}, nil,
	)
	descNamespaceMonthlyCost = prometheus.NewDesc(
		"qumulo_namespace_estimated_monthly_cost_usd",
		"Estimated monthly cost in USD per namespace and storage tier.",
		[]string{"namespace", "tier"}, nil,
	)
	descVolumeHealthAbnormal = prometheus.NewDesc(
		"qumulo_volume_health_abnormal",
		"Count of currently abnormal volumes per namespace.",
		[]string{"namespace"}, nil,
	)
)

// Describe implements prometheus.Collector.
func (c *ShowbackCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descNamespaceQuotaBytes
	ch <- descNamespaceUsedBytes
	ch <- descNamespaceSnapshotBytes
	ch <- descNamespaceVolumes
	ch <- descNamespaceDualProtocol
	ch <- descNamespaceMonthlyCost
	ch <- descVolumeHealthAbnormal
}

func emitConstGauge(ch chan<- prometheus.Metric, desc *prometheus.Desc, value float64, labelValues ...string) {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return
	}
	metric, err := prometheus.NewConstMetric(desc, prometheus.GaugeValue, value, labelValues...)
	if err == nil {
		ch <- metric
	}
}

// Collect implements prometheus.Collector.
func (c *ShowbackCollector) Collect(ch chan<- prometheus.Metric) {
	if c == nil {
		return
	}
	now := c.now()
	c.mu.Lock()
	c.pruneHealthLocked(now)
	records := make([]ShowbackRecord, 0, len(c.records))
	for _, entry := range c.records {
		records = append(records, entry.record)
	}
	healthCounts := map[string]float64{}
	for key, entry := range c.health {
		namespace, _, ok := splitHealthKey(key)
		if !ok {
			continue
		}
		label := entry.label
		if label == "" {
			label = namespace
		}
		if _, exists := healthCounts[label]; !exists {
			healthCounts[label] = 0
		}
		if entry.abnormal {
			healthCounts[label]++
		}
	}
	c.mu.Unlock()

	sort.Slice(records, func(i, j int) bool {
		if records[i].Namespace != records[j].Namespace {
			return records[i].Namespace < records[j].Namespace
		}
		return records[i].Tier < records[j].Tier
	})
	for _, rec := range records {
		emitConstGauge(ch, descNamespaceQuotaBytes, float64(rec.QuotaBytes), rec.Namespace, rec.Tier)
		emitConstGauge(ch, descNamespaceUsedBytes, float64(rec.UsedBytes), rec.Namespace, rec.Tier)
		emitConstGauge(ch, descNamespaceSnapshotBytes, float64(rec.SnapshotBytes), rec.Namespace, rec.Tier)
		emitConstGauge(ch, descNamespaceVolumes, float64(rec.VolumeCount), rec.Namespace, rec.Tier)
		emitConstGauge(ch, descNamespaceDualProtocol, float64(rec.DualProtocolCount), rec.Namespace, rec.Tier)
		emitConstGauge(ch, descNamespaceMonthlyCost, recordMonthlyCost(rec), rec.Namespace, rec.Tier)
	}
	namespaces := make([]string, 0, len(healthCounts))
	for namespace := range healthCounts {
		namespaces = append(namespaces, namespace)
	}
	sort.Strings(namespaces)
	for _, namespace := range namespaces {
		emitConstGauge(ch, descVolumeHealthAbnormal, healthCounts[namespace], namespace)
	}
}

// Register registers the collector with reg. Duplicate registration is
// treated as success so callers never panic during process wiring.
func (c *ShowbackCollector) Register(reg prometheus.Registerer) error {
	if reg == nil {
		return errors.New("csidriver: nil prometheus registerer")
	}
	if err := reg.Register(c); err != nil {
		var already prometheus.AlreadyRegisteredError
		if errors.As(err, &already) {
			return nil
		}
		return err
	}
	return nil
}

// MustRegister is a panic-free alias for Register.
func (c *ShowbackCollector) MustRegister(reg prometheus.Registerer) error {
	return c.Register(reg)
}

// ---------------------------------------------------------------------------
// Driver/component wiring helpers for the CSI RPCs and metrics registry
// ---------------------------------------------------------------------------

type driverCapacityState struct {
	probe    ClusterCapacityProbe
	reporter *CapacityReporter
}

var (
	driverCapacityProbes sync.Map // map[*Driver]*driverCapacityState
	driverShowbacks      sync.Map // map[*Driver]*ShowbackCollector
)

// SetClusterCapacityProbe configures the cluster capacity probe used by the
// driver's GetCapacity implementation. The reporter (with its cache and
// single-flight state) is created once and reused across RPCs.
func (d *Driver) SetClusterCapacityProbe(probe ClusterCapacityProbe) {
	if d == nil {
		return
	}
	if probe == nil {
		driverCapacityProbes.Delete(d)
		return
	}
	cfg := d.cfg
	reporter := NewCapacityReporter(probe)
	reporter.Config = &cfg
	reporter.ReservePercent = DefaultReservePercent
	reporter.CacheTTL = DefaultCapacityCacheTTL
	reporter.Now = time.Now
	driverCapacityProbes.Store(d, &driverCapacityState{probe: probe, reporter: reporter})
}

// WithClusterCapacityProbe configures and returns the driver.
func (d *Driver) WithClusterCapacityProbe(probe ClusterCapacityProbe) *Driver {
	d.SetClusterCapacityProbe(probe)
	return d
}

func (d *Driver) clusterCapacityState() *driverCapacityState {
	if d == nil {
		return nil
	}
	if state, ok := driverCapacityProbes.Load(d); ok {
		return state.(*driverCapacityState)
	}
	return nil
}

func (d *Driver) clusterCapacityProbe() ClusterCapacityProbe {
	state := d.clusterCapacityState()
	if state == nil {
		return nil
	}
	return state.probe
}

func (d *Driver) capacityProbeEnabled() bool {
	return d.clusterCapacityProbe() != nil
}

// GetCapacity implements csi.ControllerServer's GetCapacity RPC using the same
// parameter/capability validation as CreateVolume. Without a configured probe
// it validates the request and returns Unavailable; GET_CAPACITY is only
// advertised when a probe is configured.
func (d *Driver) GetCapacity(ctx context.Context, req *csi.GetCapacityRequest) (*csi.GetCapacityResponse, error) {
	if d == nil || !d.controllerEnabled() {
		return nil, status.Error(codes.Unimplemented, "controller service is disabled")
	}
	if state := d.clusterCapacityState(); state != nil && state.reporter != nil {
		return state.reporter.GetCapacity(ctx, req)
	}
	cfg := d.cfg
	reporter := &CapacityReporter{
		ReservePercent: DefaultReservePercent,
		CacheTTL:       DefaultCapacityCacheTTL,
		Now:            time.Now,
		Config:         &cfg,
	}
	return reporter.GetCapacity(ctx, req)
}

func (d *Driver) volumeStatsProvider() *VolumeStatsProvider {
	cfg := d.cfg
	var mounts MountLookup
	if d.mounter != nil {
		mounts = d.mounter
	}
	return &VolumeStatsProvider{
		FSProbe:      NewDefaultFSStatsProbe(),
		ProbeTimeout: DefaultProbeTimeout,
		KubeletRoot:  cfg.KubeletRoot,
		Config:       &cfg,
		Mounts:       mounts,
	}
}

// NodeGetVolumeStats implements csi.NodeServer's NodeGetVolumeStats RPC.
func (d *Driver) NodeGetVolumeStats(ctx context.Context, req *csi.NodeGetVolumeStatsRequest) (*csi.NodeGetVolumeStatsResponse, error) {
	if d == nil || !d.nodeEnabled() {
		return nil, status.Error(codes.Unimplemented, "node service is disabled")
	}
	return d.volumeStatsProvider().NodeGetVolumeStats(ctx, req)
}

// NodeGetVolumeHealth implements the CSI v1.13 NodeGetVolumeHealth RPC.
func (d *Driver) NodeGetVolumeHealth(ctx context.Context, req *csi.NodeGetVolumeHealthRequest) (*csi.NodeGetVolumeHealthResponse, error) {
	if d == nil || !d.nodeEnabled() {
		return nil, status.Error(codes.Unimplemented, "node service is disabled")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	volumeID := req.GetVolumeId()
	if strings.TrimSpace(volumeID) == "" || strings.ContainsAny(volumeID, "\x00\r\n") {
		return nil, status.Error(codes.InvalidArgument, "volume ID is required and must not contain control characters")
	}
	volumePath := req.GetVolumePublishPath()
	if volumePath == "" {
		volumePath = req.GetStagingTargetPath()
	}
	if volumePath == "" {
		return nil, status.Error(codes.InvalidArgument, "volume publish or staging path is required")
	}
	if err := validateVolumeStatsPath(volumePath); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if ctx == nil {
		ctx = context.Background()
	}
	provider := d.volumeStatsProvider()
	record, _, _, err := provider.verifyMount(ctx, volumeID, volumePath)
	if err != nil {
		return nil, err
	}
	timeout := provider.timeout()
	probe := provider.FSProbe
	if probe == nil {
		probe = NewDefaultFSStatsProbe()
	}
	mountKey := record.MountID
	if mountKey == "" {
		mountKey = volumePath
	}
	report := VolumeHealthReport{
		VolumeID:  volumeID,
		State:     VolumeHealthHealthy,
		CheckedAt: time.Now().UTC(),
		Message:   "volume is healthy",
	}
	health, probeErr := runBoundedProbe(provider.executor(), ctx, timeout, mountKey, func(c context.Context) (MountHealth, error) {
		return probe.ProbeMount(c, volumePath)
	})
	switch {
	case probeErr != nil:
		report.State = VolumeHealthAbnormal
		report.Abnormal = true
		report.Reason = "MountUnreachable"
		report.Message = describeStatsProbeError("probe mount", probeErr)
	case !health.Healthy():
		report.State = VolumeHealthAbnormal
		report.Abnormal = true
		report.Reason = "MountUnhealthy"
		report.Message = health.Message
		if report.Message == "" {
			report.Message = "volume mount is unhealthy"
		}
	}
	return &csi.NodeGetVolumeHealthResponse{VolumeHealth: report.ToCSIHealth()}, nil
}

// NodeGetStorageHealth implements the CSI v1.13 NodeGetStorageHealth RPC. The
// per-volume health RPC carries the driver's mount-level health view, so this
// aggregate response reports no adverse backend health.
func (d *Driver) NodeGetStorageHealth(ctx context.Context, req *csi.NodeGetStorageHealthRequest) (*csi.NodeGetStorageHealthResponse, error) {
	if d == nil || !d.nodeEnabled() {
		return nil, status.Error(codes.Unimplemented, "node service is disabled")
	}
	return &csi.NodeGetStorageHealthResponse{}, nil
}

// ShowbackCollector returns the driver's showback collector, creating and
// registering it in the driver metrics registry on first use.
func (d *Driver) ShowbackCollector() *ShowbackCollector {
	if d == nil {
		return nil
	}
	if existing, ok := driverShowbacks.Load(d); ok {
		return existing.(*ShowbackCollector)
	}
	collector := NewShowbackCollector(defaultMaxTrackedNamespaces)
	if d.metrics != nil && d.metrics.registry != nil {
		_ = collector.Register(d.metrics.registry)
	}
	actual, _ := driverShowbacks.LoadOrStore(d, collector)
	return actual.(*ShowbackCollector)
}
