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

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"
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

	defaultHealthWarningThreshold  = 0.85
	defaultHealthCriticalThreshold = 0.95
	defaultHealthExceededThreshold = 1.00

	defaultMaxTrackedNamespaces = 1000
	showbackOtherNamespace      = "_other"
	showbackOtherTier           = "other"
	showbackDefaultTier         = "default"

	tibBytes = float64(uint64(1) << 40)
)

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

// VolumeCondition is the CSI volume condition shape (abnormal/message). CSI
// spec v1.13 removed VolumeCondition from NodeGetVolumeStatsResponse, so this
// package exposes the condition explicitly and also encodes it compatibly in
// NodeGetVolumeStatsResponse's legacy field 2 for older consumers.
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

const volumeConditionFieldNumber = 2

func encodeStatsVolumeCondition(c *VolumeCondition) protoreflect.RawFields {
	if c == nil {
		return nil
	}
	var inner []byte
	if c.Abnormal {
		inner = protowire.AppendTag(inner, 1, protowire.VarintType)
		inner = protowire.AppendVarint(inner, 1)
	}
	if c.Message != "" {
		inner = protowire.AppendTag(inner, 2, protowire.BytesType)
		inner = protowire.AppendString(inner, c.Message)
	}
	var raw []byte
	raw = protowire.AppendTag(raw, volumeConditionFieldNumber, protowire.BytesType)
	raw = protowire.AppendBytes(raw, inner)
	return raw
}

func attachStatsVolumeCondition(resp *csi.NodeGetVolumeStatsResponse, c *VolumeCondition) {
	if resp == nil || c == nil {
		return
	}
	resp.ProtoReflect().SetUnknown(encodeStatsVolumeCondition(c))
}

// VolumeConditionFromStatsResponse extracts the condition attached to a
// NodeGetVolumeStatsResponse. It returns nil when no condition is present.
func VolumeConditionFromStatsResponse(resp *csi.NodeGetVolumeStatsResponse) *VolumeCondition {
	if resp == nil {
		return nil
	}
	raw := resp.ProtoReflect().GetUnknown()
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return nil
		}
		raw = raw[n:]
		if num == volumeConditionFieldNumber && typ == protowire.BytesType {
			inner, m := protowire.ConsumeBytes(raw)
			if m < 0 {
				return nil
			}
			c := &VolumeCondition{}
			for len(inner) > 0 {
				fnum, ftyp, fn := protowire.ConsumeTag(inner)
				if fn < 0 {
					return c
				}
				inner = inner[fn:]
				switch {
				case fnum == 1 && ftyp == protowire.VarintType:
					v, vn := protowire.ConsumeVarint(inner)
					if vn < 0 {
						return c
					}
					c.Abnormal = v != 0
					inner = inner[vn:]
				case fnum == 2 && ftyp == protowire.BytesType:
					b, bn := protowire.ConsumeString(inner)
					if bn < 0 {
						return c
					}
					c.Message = b
					inner = inner[bn:]
				default:
					skip := protowire.ConsumeFieldValue(fnum, ftyp, inner)
					if skip < 0 {
						return c
					}
					inner = inner[skip:]
				}
			}
			return c
		}
		skip := protowire.ConsumeFieldValue(num, typ, raw)
		if skip < 0 {
			return nil
		}
		raw = raw[skip:]
	}
	return nil
}

// VolumeStatsProvider serves NodeGetVolumeStats with bounded probe timeouts and
// optional directory-quota overrides.
type VolumeStatsProvider struct {
	FSProbe      FSStatsProbe
	QuotaProbe   QuotaStatsProbe
	ProbeTimeout time.Duration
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

// NodeGetVolumeStats implements csi.NodeServer's NodeGetVolumeStats RPC.
func (p *VolumeStatsProvider) NodeGetVolumeStats(ctx context.Context, req *csi.NodeGetVolumeStatsRequest) (*csi.NodeGetVolumeStatsResponse, error) {
	resp, _, err := p.NodeGetVolumeStatsWithCondition(ctx, req)
	return resp, err
}

// NodeGetVolumeStatsWithCondition returns both the CSI response and the
// structured volume condition. Abnormal conditions are returned as a clean
// response with Abnormal=true rather than blocking or crashing kubelet.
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
	timeout := p.ProbeTimeout
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}

	// Verify the path exists with the same bounded timeout used for probes so
	// a hung NFS lookup cannot block the RPC either.
	if _, err := probeWithTimeout(ctx, timeout, func(c context.Context) (struct{}, error) {
		_, statErr := os.Stat(volumePath)
		return struct{}{}, statErr
	}); err != nil {
		if os.IsNotExist(err) {
			return nil, nil, status.Errorf(codes.NotFound, "volume path %q does not exist", volumePath)
		}
		if isTimeoutError(err) || isStaleOrUnmountedError(err) {
			cond := &VolumeCondition{Abnormal: true, Message: describeStatsProbeError("stat volume path", err)}
			resp := &csi.NodeGetVolumeStatsResponse{}
			attachStatsVolumeCondition(resp, cond)
			return resp, cond, nil
		}
		return nil, nil, status.Errorf(codes.Internal, "stat volume path: %v", err)
	}

	probe := p.FSProbe
	if probe == nil {
		probe = NewDefaultFSStatsProbe()
	}

	mountHealth, err := probeWithTimeout(ctx, timeout, func(c context.Context) (MountHealth, error) {
		return probe.ProbeMount(c, volumePath)
	})
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, status.Errorf(codes.NotFound, "volume path %q does not exist", volumePath)
		}
		if isTimeoutError(err) || isStaleOrUnmountedError(err) {
			cond := &VolumeCondition{Abnormal: true, Message: describeStatsProbeError("probe mount", err)}
			resp := &csi.NodeGetVolumeStatsResponse{}
			attachStatsVolumeCondition(resp, cond)
			return resp, cond, nil
		}
		cond := &VolumeCondition{Abnormal: true, Message: describeStatsProbeError("probe mount", err)}
		resp := &csi.NodeGetVolumeStatsResponse{}
		attachStatsVolumeCondition(resp, cond)
		return resp, cond, nil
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
		cond := &VolumeCondition{Abnormal: true, Message: msg}
		resp := &csi.NodeGetVolumeStatsResponse{}
		attachStatsVolumeCondition(resp, cond)
		return resp, cond, nil
	}

	usage, err := probeWithTimeout(ctx, timeout, func(c context.Context) (FSUsage, error) {
		return probe.StatFS(c, volumePath)
	})
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, status.Errorf(codes.NotFound, "volume path %q does not exist", volumePath)
		}
		if isTimeoutError(err) || isStaleOrUnmountedError(err) {
			cond := &VolumeCondition{Abnormal: true, Message: describeStatsProbeError("statfs volume", err)}
			resp := &csi.NodeGetVolumeStatsResponse{}
			attachStatsVolumeCondition(resp, cond)
			return resp, cond, nil
		}
		cond := &VolumeCondition{Abnormal: true, Message: describeStatsProbeError("statfs volume", err)}
		resp := &csi.NodeGetVolumeStatsResponse{}
		attachStatsVolumeCondition(resp, cond)
		return resp, cond, nil
	}

	if p.QuotaProbe != nil {
		quota, qerr := probeWithTimeout(ctx, timeout, func(c context.Context) (QuotaStats, error) {
			return p.QuotaProbe.ProbeQuota(c, volumeID, volumePath)
		})
		if qerr == nil && quota.Enabled && quota.LimitBytes > 0 {
			usage.TotalBytes = quota.LimitBytes
			usage.UsedBytes = quota.UsedBytes
			if quota.UsedBytes >= quota.LimitBytes {
				usage.AvailableBytes = 0
			} else {
				usage.AvailableBytes = quota.LimitBytes - quota.UsedBytes
			}
			if quota.LimitInodes > 0 {
				usage.TotalInodes = quota.LimitInodes
				usage.UsedInodes = quota.UsedInodes
				if quota.UsedInodes >= quota.LimitInodes {
					usage.AvailableInodes = 0
				} else {
					usage.AvailableInodes = quota.LimitInodes - quota.UsedInodes
				}
			}
		} else if qerr != nil && (isTimeoutError(qerr) || isStaleOrUnmountedError(qerr)) {
			// A hung quota lookup must also not block kubelet.
			cond := &VolumeCondition{Abnormal: true, Message: describeStatsProbeError("probe quota", qerr)}
			resp := &csi.NodeGetVolumeStatsResponse{}
			attachStatsVolumeCondition(resp, cond)
			return resp, cond, nil
		}
		// Non-fatal quota errors fall back to the statfs view.
	}

	bytesUsage := makeVolumeUsage(usage.TotalBytes, usage.UsedBytes, usage.AvailableBytes, csi.VolumeUsage_BYTES)
	inodesUsage := makeVolumeUsage(usage.TotalInodes, usage.UsedInodes, usage.AvailableInodes, csi.VolumeUsage_INODES)
	resp := &csi.NodeGetVolumeStatsResponse{Usage: []*csi.VolumeUsage{bytesUsage, inodesUsage}}
	cond := &VolumeCondition{Abnormal: false}
	attachStatsVolumeCondition(resp, cond)
	return resp, cond, nil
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

// probeWithTimeout runs fn in a goroutine and abandons it when timeout expires.
// The result channel is buffered so an abandoned probe can exit without a leak
// once its context-aware blocking call returns.
func probeWithTimeout[T any](ctx context.Context, timeout time.Duration, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type outcome struct {
		value T
		err   error
	}
	ch := make(chan outcome, 1)
	go func() {
		v, err := fn(pctx)
		ch <- outcome{value: v, err: err}
	}()
	select {
	case res := <-ch:
		return res.value, res.err
	case <-pctx.Done():
		return zero, pctx.Err()
	}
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

// defaultFSStatsProbe implements FSStatsProbe using the OS statfs syscall.
type defaultFSStatsProbe struct{}

// NewDefaultFSStatsProbe returns the OS-backed filesystem stats probe.
func NewDefaultFSStatsProbe() FSStatsProbe {
	return defaultFSStatsProbe{}
}

func (defaultFSStatsProbe) ProbeMount(ctx context.Context, targetPath string) (MountHealth, error) {
	if err := ctx.Err(); err != nil {
		return MountHealth{}, err
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(targetPath, &st); err != nil {
		return MountHealth{}, err
	}
	return MountHealth{Mounted: true, Reachable: true}, nil
}

func (defaultFSStatsProbe) StatFS(ctx context.Context, targetPath string) (FSUsage, error) {
	if err := ctx.Err(); err != nil {
		return FSUsage{}, err
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(targetPath, &st); err != nil {
		return FSUsage{}, err
	}
	blockSize := uint64(0)
	if st.Bsize > 0 {
		blockSize = uint64(st.Bsize)
	}
	blocks := st.Blocks
	bfree := st.Bfree
	if bfree > blocks {
		bfree = blocks
	}
	bavail := st.Bavail
	if bavail > blocks {
		bavail = blocks
	}
	totalBytes := safeMulUint64(blocks, blockSize)
	freeBytes := safeMulUint64(bfree, blockSize)
	availBytes := safeMulUint64(bavail, blockSize)
	if freeBytes > totalBytes {
		freeBytes = totalBytes
	}
	if availBytes > totalBytes {
		availBytes = totalBytes
	}
	usedBytes := totalBytes - freeBytes

	totalInodes := st.Files
	freeInodes := st.Ffree
	if freeInodes > totalInodes {
		freeInodes = totalInodes
	}
	usedInodes := totalInodes - freeInodes
	return FSUsage{
		TotalBytes:      totalBytes,
		UsedBytes:       usedBytes,
		AvailableBytes:  availBytes,
		TotalInodes:     totalInodes,
		UsedInodes:      usedInodes,
		AvailableInodes: freeInodes,
	}, nil
}

// ---------------------------------------------------------------------------
// Cluster capacity (GetCapacity)
// ---------------------------------------------------------------------------

// ClusterCapacity is the raw capacity reported by a ClusterCapacityProbe.
type ClusterCapacity struct {
	TotalBytes     uint64
	FreeBytes      uint64
	UsedBytes      uint64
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
// overflow-safe arithmetic, a short TTL cache, and in-flight deduplication.
type CapacityReporter struct {
	Probe          ClusterCapacityProbe
	ReservePercent float64
	MinVolumeBytes uint64
	MaxVolumeBytes uint64
	CacheTTL       time.Duration
	Now            func() time.Time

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

// GetCapacity implements csi.ControllerServer's GetCapacity RPC.
func (r *CapacityReporter) GetCapacity(ctx context.Context, req *csi.GetCapacityRequest) (*csi.GetCapacityResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	for _, capability := range req.GetVolumeCapabilities() {
		if capability != nil && capability.GetBlock() != nil {
			return &csi.GetCapacityResponse{AvailableCapacity: 0}, nil
		}
	}
	if r == nil || r.Probe == nil {
		return nil, status.Error(codes.Unavailable, "cluster capacity probe is not configured")
	}

	topologyKey := topologyKeyFromRequest(req)
	key := fmt.Sprintf("capacity\x00%s\x00%.6f\x00%d\x00%d", topologyKey, r.ReservePercent, r.MinVolumeBytes, r.MaxVolumeBytes)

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
	if ttl > 0 {
		if entry, ok := r.cache[key]; ok && now.Before(entry.expiresAt) {
			res := entry.result
			r.mu.Unlock()
			return res.response(), nil
		}
	}
	if flight, ok := r.inflight[key]; ok {
		r.mu.Unlock()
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
	flight := &capacityFlight{done: make(chan struct{})}
	r.inflight[key] = flight
	r.mu.Unlock()

	cap, err := r.Probe.GetClusterCapacity(ctx, topologyKey)
	var result capacityResult
	if err == nil {
		result = r.compute(cap)
	} else {
		if errors.Is(err, context.Canceled) {
			err = status.Error(codes.Canceled, "cluster capacity probe canceled")
		} else if errors.Is(err, context.DeadlineExceeded) {
			err = status.Error(codes.DeadlineExceeded, "cluster capacity probe timed out")
		} else {
			err = status.Errorf(codes.Unavailable, "cluster capacity probe failed: %v", err)
		}
	}

	r.mu.Lock()
	flight.result = result
	flight.err = err
	if err == nil && ttl > 0 {
		r.cache[key] = capacityCacheEntry{result: result, expiresAt: r.now().Add(ttl)}
	}
	delete(r.inflight, key)
	close(flight.done)
	r.mu.Unlock()

	if err != nil {
		return nil, err
	}
	return result.response(), nil
}

func (r *CapacityReporter) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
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
	if used == 0 && free < total {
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

func topologyKeyFromRequest(req *csi.GetCapacityRequest) string {
	if req == nil {
		return ""
	}
	segments := req.GetAccessibleTopology().GetSegments()
	if len(segments) == 0 {
		return ""
	}
	keys := make([]string, 0, len(segments))
	for k := range segments {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+segments[k])
	}
	return strings.Join(parts, ",")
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

// ExportPresenceProbeFunc adapts a function value to ExportPresenceProbe.
type ExportPresenceProbeFunc func(ctx context.Context, name string) (bool, error)

func (f ExportPresenceProbeFunc) ExportExists(ctx context.Context, name string) (bool, error) {
	return f(ctx, name)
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
		health, err := probeWithTimeout(ctx, timeout, func(c context.Context) (MountHealth, error) {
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

	exportName := target.ExportName
	if exportName == "" {
		exportName = target.ShareName
	}
	if exportName != "" && m.ExportProbe != nil {
		exists, err := probeWithTimeout(ctx, timeout, func(c context.Context) (bool, error) {
			return m.ExportProbe.ExportExists(c, exportName)
		})
		if err != nil {
			addStructuralIssue("ExportCheckFailed", fmt.Sprintf("export/share check failed: %v", err))
		} else if !exists {
			addStructuralIssue("ExportMissing", fmt.Sprintf("export/share %q is missing", exportName))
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
}

type showbackKey struct {
	namespace string
	tier      string
}

// ShowbackCollector is a thread-safe prometheus.Collector with bounded
// namespace cardinality and explicit stale-series cleanup.
type ShowbackCollector struct {
	MaxTrackedNamespaces int
	Now                  func() time.Time

	mu      sync.RWMutex
	records map[showbackKey]showbackEntry
	health  map[string]healthEntry // key: namespace + "\x00" + volumeID
}

// NewShowbackCollector creates a collector with the given cardinality cap.
func NewShowbackCollector(maxTrackedNamespaces int) *ShowbackCollector {
	if maxTrackedNamespaces <= 0 {
		maxTrackedNamespaces = defaultMaxTrackedNamespaces
	}
	return &ShowbackCollector{
		MaxTrackedNamespaces: maxTrackedNamespaces,
		Now:                  time.Now,
		records:              map[showbackKey]showbackEntry{},
		health:               map[string]healthEntry{},
	}
}

func (c *ShowbackCollector) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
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
	rec.Tier = tier
	return rec, nil
}

// EstimatedMonthlyCostUSD computes the monthly cost of used capacity at the
// supplied USD-per-TiB rate.
func EstimatedMonthlyCostUSD(usedBytes uint64, ratePerTiBUSD float64) float64 {
	if usedBytes == 0 || ratePerTiBUSD <= 0 || math.IsNaN(ratePerTiBUSD) || math.IsInf(ratePerTiBUSD, 0) {
		return 0
	}
	return (float64(usedBytes) / tibBytes) * ratePerTiBUSD
}

func recordMonthlyCost(rec ShowbackRecord) float64 {
	return EstimatedMonthlyCostUSD(rec.UsedBytes, rec.MonthlyRatePerTiBUSD)
}

// Update inserts or replaces a namespace record. Overflow past
// MaxTrackedNamespaces is aggregated into the reserved "_other" series so
// Prometheus cardinality remains bounded.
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
	_, exists := c.records[key]
	if !exists && len(c.records) >= c.maxTracked() {
		overflowKey := showbackKey{namespace: showbackOtherNamespace, tier: showbackOtherTier}
		overflowRec := rec
		overflowRec.Namespace = showbackOtherNamespace
		overflowRec.Tier = showbackOtherTier
		if prev, ok := c.records[overflowKey]; ok {
			c.records[overflowKey] = showbackEntry{
				record:    mergeOverflowRecord(prev.record, overflowRec),
				updatedAt: now,
			}
		} else {
			c.records[overflowKey] = showbackEntry{record: overflowRec, updatedAt: now}
		}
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

func (c *ShowbackCollector) maxTracked() int {
	if c.MaxTrackedNamespaces <= 0 {
		return defaultMaxTrackedNamespaces
	}
	return c.MaxTrackedNamespaces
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
		// With no usage weight, keep the maximum configured rate.
		if incoming.MonthlyRatePerTiBUSD > merged.MonthlyRatePerTiBUSD {
			merged.MonthlyRatePerTiBUSD = incoming.MonthlyRatePerTiBUSD
		}
	} else {
		existingCost := float64(existing.UsedBytes) * existing.MonthlyRatePerTiBUSD
		incomingCost := float64(incoming.UsedBytes) * incoming.MonthlyRatePerTiBUSD
		merged.MonthlyRatePerTiBUSD = (existingCost + incomingCost) / float64(newUsed)
	}
	merged.UsedBytes = newUsed
	return merged
}

// RemoveNamespace removes all tier records and volume health series for a
// namespace.
func (c *ShowbackCollector) RemoveNamespace(namespace string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for key := range c.records {
		if key.namespace == namespace {
			delete(c.records, key)
		}
	}
	prefix := namespace + "\x00"
	for key := range c.health {
		if strings.HasPrefix(key, prefix) {
			delete(c.health, key)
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
	c.mu.Lock()
	delete(c.records, showbackKey{namespace: namespace, tier: tier})
	c.mu.Unlock()
}

// Reset clears all tracked records and health series.
func (c *ShowbackCollector) Reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.records = map[showbackKey]showbackEntry{}
	c.health = map[string]healthEntry{}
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
	for key, entry := range c.records {
		if entry.updatedAt.Before(cutoff) {
			delete(c.records, key)
			removed++
		}
	}
	for key, entry := range c.health {
		if entry.updatedAt.Before(cutoff) {
			delete(c.health, key)
			removed++
		}
	}
	return removed
}

// SetVolumeHealth records the abnormal health gauge for one volume.
func (c *ShowbackCollector) SetVolumeHealth(namespace, volumeID string, abnormal bool) error {
	if c == nil {
		return errors.New("csidriver: nil showback collector")
	}
	if err := validateShowbackNamespace(namespace); err != nil {
		return err
	}
	if strings.TrimSpace(volumeID) == "" || strings.ContainsAny(volumeID, "\x00\r\n") {
		return fmt.Errorf("%w: volume ID is required", ErrInvalidShowbackRecord)
	}
	c.mu.Lock()
	if c.health == nil {
		c.health = map[string]healthEntry{}
	}
	c.health[namespace+"\x00"+volumeID] = healthEntry{abnormal: abnormal, updatedAt: c.now()}
	c.mu.Unlock()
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
	delete(c.health, namespace+"\x00"+volumeID)
	c.mu.Unlock()
}

// ShowbackSummary returns an aggregated chargeback summary for a namespace.
func (c *ShowbackCollector) ShowbackSummary(namespace string) ShowbackSummary {
	summary := ShowbackSummary{Namespace: namespace, GeneratedAt: c.now().UTC()}
	if c == nil {
		return summary
	}
	c.mu.RLock()
	var weightedRateNumerator float64
	var weightedRateDenominator float64
	var rateSum float64
	var rateCount int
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
		summary.EstimatedMonthlyCostUSD += cost
		weightedRateNumerator += float64(rec.UsedBytes) * rec.MonthlyRatePerTiBUSD
		weightedRateDenominator += float64(rec.UsedBytes)
		rateSum += rec.MonthlyRatePerTiBUSD
		rateCount++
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
	if weightedRateDenominator > 0 {
		summary.MonthlyRatePerTiBUSD = weightedRateNumerator / weightedRateDenominator
	} else if rateCount > 0 {
		summary.MonthlyRatePerTiBUSD = rateSum / float64(rateCount)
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
		"Whether a volume is currently abnormal (1=abnormal, 0=healthy).",
		[]string{"namespace", "volume_id"}, nil,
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

// Collect implements prometheus.Collector.
func (c *ShowbackCollector) Collect(ch chan<- prometheus.Metric) {
	if c == nil {
		return
	}
	c.mu.RLock()
	records := make([]ShowbackRecord, 0, len(c.records))
	for _, entry := range c.records {
		records = append(records, entry.record)
	}
	type healthSample struct {
		namespace string
		volumeID  string
		abnormal  bool
	}
	health := make([]healthSample, 0, len(c.health))
	for key, entry := range c.health {
		parts := strings.SplitN(key, "\x00", 2)
		if len(parts) != 2 {
			continue
		}
		health = append(health, healthSample{namespace: parts[0], volumeID: parts[1], abnormal: entry.abnormal})
	}
	c.mu.RUnlock()

	for _, rec := range records {
		ch <- prometheus.MustNewConstMetric(descNamespaceQuotaBytes, prometheus.GaugeValue, float64(rec.QuotaBytes), rec.Namespace, rec.Tier)
		ch <- prometheus.MustNewConstMetric(descNamespaceUsedBytes, prometheus.GaugeValue, float64(rec.UsedBytes), rec.Namespace, rec.Tier)
		ch <- prometheus.MustNewConstMetric(descNamespaceSnapshotBytes, prometheus.GaugeValue, float64(rec.SnapshotBytes), rec.Namespace, rec.Tier)
		ch <- prometheus.MustNewConstMetric(descNamespaceVolumes, prometheus.GaugeValue, float64(rec.VolumeCount), rec.Namespace, rec.Tier)
		ch <- prometheus.MustNewConstMetric(descNamespaceDualProtocol, prometheus.GaugeValue, float64(rec.DualProtocolCount), rec.Namespace, rec.Tier)
		ch <- prometheus.MustNewConstMetric(descNamespaceMonthlyCost, prometheus.GaugeValue, recordMonthlyCost(rec), rec.Namespace, rec.Tier)
	}
	for _, sample := range health {
		value := 0.0
		if sample.abnormal {
			value = 1.0
		}
		ch <- prometheus.MustNewConstMetric(descVolumeHealthAbnormal, prometheus.GaugeValue, value, sample.namespace, sample.volumeID)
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
