package csidriver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
)

var (
	// ErrNoHealthyFloatingIP is returned when every configured floating IP is
	// currently in an unhealthy cooldown window.
	ErrNoHealthyFloatingIP = errors.New("no healthy floating IP available")
	// ErrInvalidFloatingIP indicates an address was not a valid, usable
	// floating IP address.
	ErrInvalidFloatingIP = errors.New("invalid floating IP address")
	// ErrFloatingIPNotFound indicates the requested address is not part of the
	// selector's configured pool.
	ErrFloatingIPNotFound = errors.New("floating IP is not configured")

	// ErrInvalidFloatingIPConfig indicates the selector was configured without
	// any usable addresses.
	ErrInvalidFloatingIPConfig = errors.New("floating IP pool is empty")

	// ErrStageBusy is returned when an attempt is made to unstage a mount that
	// still has active publish targets bound to it.
	ErrStageBusy = errors.New("staging mount still has active publish targets")
	// ErrStageNotMounted is returned when a publish target is bound to a
	// staging mount that does not exist.
	ErrStageNotMounted = errors.New("staging mount is not mounted")
	// ErrStageOwnershipConflict is returned when a staging path is already
	// owned by a different volume.
	ErrStageOwnershipConflict = errors.New("staging path is owned by a different volume")
	// ErrStageMountChanged indicates the physical mount at a staging path no
	// longer matches the mount identity previously verified by the manager.
	ErrStageMountChanged = errors.New("staging mount identity changed")
	// ErrStageUnverified indicates mountinfo did not confirm a driver-owned
	// mount for a staging or publish target.
	ErrStageUnverified = errors.New("mount is not a verified driver-owned mount")

	// ErrInvalidUnmountTarget is returned for an unsafe or malformed unmount
	// target path.
	ErrInvalidUnmountTarget = errors.New("invalid unmount target path")
	// ErrUnmountFailed is returned when every permitted unmount escalation step
	// failed to detach or verify the target.
	ErrUnmountFailed = errors.New("unmount failed")
	// ErrUnmountTargetChanged indicates the mount at the target path changed
	// identity during the unmount escalation.
	ErrUnmountTargetChanged = errors.New("unmount target mount identity changed")
	// ErrUnmountInProgress indicates an earlier supervised unmount helper for
	// the same target is still unresolved, so the path must not be reused.
	ErrUnmountInProgress = errors.New("unmount helper is still unresolved for target")
)

// ---------------------------------------------------------------------------
// FloatingIPSelector
// ---------------------------------------------------------------------------

// FloatingIPConfig configures a FloatingIPSelector. Address validation is
// strict by default: unspecified, multicast and loopback addresses must be
// explicitly allowed.
type FloatingIPConfig struct {
	Addresses        []string
	AllowLoopback    bool
	AllowUnspecified bool
	AllowMulticast   bool
	// SelectionFile optionally persists per-volume selections to shared
	// storage so controller/node restarts reuse the recorded mount source.
	SelectionFile string
}

// Aliases kept for callers that prefer an options-style name.
type FloatingIPSelectorConfig = FloatingIPConfig
type FloatingIPSelectorOptions = FloatingIPConfig
type FloatingIPOptions = FloatingIPConfig

// FloatingIPSelectorOption is a functional option for configuring a
// FloatingIPSelector.
type FloatingIPSelectorOption func(*FloatingIPConfig)

// WithAllowLoopback permits loopback addresses in the floating IP pool.
func WithAllowLoopback() FloatingIPSelectorOption {
	return func(c *FloatingIPConfig) { c.AllowLoopback = true }
}

// WithAllowUnspecified permits unspecified (0.0.0.0/::) addresses.
func WithAllowUnspecified() FloatingIPSelectorOption {
	return func(c *FloatingIPConfig) { c.AllowUnspecified = true }
}

// WithAllowMulticast permits multicast addresses.
func WithAllowMulticast() FloatingIPSelectorOption {
	return func(c *FloatingIPConfig) { c.AllowMulticast = true }
}

// WithFloatingIPSelectionFile persists selected addresses to path so a
// restart keeps using the address an existing volume was mounted from.
func WithFloatingIPSelectionFile(path string) FloatingIPSelectorOption {
	return func(c *FloatingIPConfig) { c.SelectionFile = path }
}

type floatingIPEntry struct {
	ip             string
	addr           netip.Addr
	unhealthyUntil time.Time
}

// FloatingIPStatus describes one configured floating IP at a snapshot point in
// time.
type FloatingIPStatus struct {
	IP             string
	Addr           netip.Addr
	Healthy        bool
	Unhealthy      bool
	UnhealthyUntil time.Time
}

// FloatingIPSnapshot is a point-in-time view of the selector pool.
type FloatingIPSnapshot struct {
	Total     int
	Active    int
	Healthy   int
	Unhealthy int
	At        time.Time
	IPs       []FloatingIPStatus
}

// FloatingIPSelector selects a deterministic floating IP for a volume or
// volume+node pair and fails over around unhealthy addresses.
type FloatingIPSelector struct {
	mu            sync.RWMutex
	ips           []floatingIPEntry
	index         map[string]int
	allowLoop     bool
	allowUnsp     bool
	allowMcast    bool
	selections    map[string]string
	selectionFile string
}

// NewFloatingIPSelector validates and deduplicates the configured floating IP
// pool. Options may be FloatingIPConfig, *FloatingIPConfig,
// FloatingIPSelectorOption, or func(*FloatingIPConfig).
func NewFloatingIPSelector(addresses []string, opts ...any) (*FloatingIPSelector, error) {
	cfg := FloatingIPConfig{}
	for _, raw := range opts {
		switch o := raw.(type) {
		case nil:
		case FloatingIPConfig:
			cfg.AllowLoopback = cfg.AllowLoopback || o.AllowLoopback
			cfg.AllowUnspecified = cfg.AllowUnspecified || o.AllowUnspecified
			cfg.AllowMulticast = cfg.AllowMulticast || o.AllowMulticast
			if cfg.SelectionFile == "" {
				cfg.SelectionFile = o.SelectionFile
			}
			if len(addresses) == 0 && len(o.Addresses) > 0 {
				addresses = append([]string(nil), o.Addresses...)
			}
		case *FloatingIPConfig:
			if o != nil {
				cfg.AllowLoopback = cfg.AllowLoopback || o.AllowLoopback
				cfg.AllowUnspecified = cfg.AllowUnspecified || o.AllowUnspecified
				cfg.AllowMulticast = cfg.AllowMulticast || o.AllowMulticast
				if cfg.SelectionFile == "" {
					cfg.SelectionFile = o.SelectionFile
				}
				if len(addresses) == 0 && len(o.Addresses) > 0 {
					addresses = append([]string(nil), o.Addresses...)
				}
			}
		case FloatingIPSelectorOption:
			o(&cfg)
		case func(*FloatingIPConfig):
			o(&cfg)
		case bool:
			// A leading bool opts into loopback for compatibility with simple
			// "allowLoopback" callers.
			cfg.AllowLoopback = o
		default:
			return nil, fmt.Errorf("%w: unsupported selector option %T", ErrInvalidFloatingIP, raw)
		}
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("%w: no addresses configured", ErrInvalidFloatingIPConfig)
	}
	selector := &FloatingIPSelector{
		index:         map[string]int{},
		allowLoop:     cfg.AllowLoopback,
		allowUnsp:     cfg.AllowUnspecified,
		allowMcast:    cfg.AllowMulticast,
		selections:    map[string]string{},
		selectionFile: cfg.SelectionFile,
	}
	for _, raw := range addresses {
		if raw == "" || strings.TrimSpace(raw) != raw {
			return nil, fmt.Errorf("%w: %q", ErrInvalidFloatingIP, raw)
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: %q", ErrInvalidFloatingIP, raw)
		}
		if addr.Zone() != "" {
			return nil, fmt.Errorf("%w: zoned address %q is not permitted", ErrInvalidFloatingIP, raw)
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() && !cfg.AllowUnspecified {
			return nil, fmt.Errorf("%w: unspecified address %q is not permitted", ErrInvalidFloatingIP, raw)
		}
		if addr.IsMulticast() && !cfg.AllowMulticast {
			return nil, fmt.Errorf("%w: multicast address %q is not permitted", ErrInvalidFloatingIP, raw)
		}
		if addr.IsLoopback() && !cfg.AllowLoopback {
			return nil, fmt.Errorf("%w: loopback address %q is not permitted", ErrInvalidFloatingIP, raw)
		}
		canonical := addr.String()
		if _, exists := selector.index[canonical]; exists {
			continue
		}
		selector.index[canonical] = len(selector.ips)
		selector.ips = append(selector.ips, floatingIPEntry{ip: canonical, addr: addr})
	}
	if len(selector.ips) == 0 {
		return nil, ErrInvalidFloatingIPConfig
	}
	if selector.selectionFile != "" {
		if err := selector.loadSelectionsLocked(); err != nil {
			return nil, err
		}
	}
	return selector, nil
}

func (s *FloatingIPSelector) selectionKey(volumeID, nodeID string) string {
	if nodeID == "" {
		return volumeID
	}
	return volumeID + "\x00" + nodeID
}

func (s *FloatingIPSelector) loadSelectionsLocked() error {
	raw, err := os.ReadFile(s.selectionFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("load floating IP selections: %w", err)
	}
	if len(raw) == 0 {
		return nil
	}
	var persisted map[string]string
	if err := json.Unmarshal(raw, &persisted); err != nil {
		return fmt.Errorf("decode floating IP selections: %w", err)
	}
	for key, ip := range persisted {
		canonical, err := canonicalFloatingIP(ip)
		if err != nil {
			continue
		}
		if _, ok := s.index[canonical]; ok {
			s.selections[key] = canonical
		}
	}
	return nil
}

func (s *FloatingIPSelector) persistSelectionsLocked() error {
	if s.selectionFile == "" {
		return nil
	}
	dir := filepath.Dir(s.selectionFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create floating IP selection directory: %w", err)
	}
	raw, err := json.Marshal(s.selections)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".floating-ip-selections-*")
	if err != nil {
		return fmt.Errorf("create floating IP selection temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.selectionFile); err != nil {
		return fmt.Errorf("persist floating IP selections: %w", err)
	}
	cleanup = false
	return nil
}

func canonicalFloatingIP(value any) (string, error) {
	var raw string
	switch v := value.(type) {
	case string:
		raw = v
	case netip.Addr:
		if v.Zone() != "" {
			return "", fmt.Errorf("%w: zoned address", ErrInvalidFloatingIP)
		}
		return v.Unmap().String(), nil
	case netip.Prefix:
		if v.Addr().Zone() != "" {
			return "", fmt.Errorf("%w: zoned address", ErrInvalidFloatingIP)
		}
		return v.Addr().Unmap().String(), nil
	default:
		return "", fmt.Errorf("%w: unsupported address type %T", ErrInvalidFloatingIP, value)
	}
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("%w: %q", ErrInvalidFloatingIP, raw)
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return "", fmt.Errorf("%w: %q", ErrInvalidFloatingIP, raw)
	}
	return addr.Unmap().String(), nil
}

func floatingIPHealthyAt(entry floatingIPEntry, now time.Time) bool {
	return entry.unhealthyUntil.IsZero() || !now.Before(entry.unhealthyUntil)
}

func floatingIPScore(volumeID, nodeID, ip string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(volumeID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(nodeID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(ip))
	x := h.Sum64()
	// SplitMix64 finalizer gives independent-looking scores across adjacent
	// pool addresses so rendezvous failover spreads displaced volumes.
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

// Select returns a healthy IP for volumeID (optionally scoped by nodeID) using
// the current wall clock. Arguments after volumeID may be a nodeID string
// and/or a time.Time.
func (s *FloatingIPSelector) Select(volumeID string, args ...any) (string, error) {
	nodeID := ""
	now := time.Now()
	for _, raw := range args {
		switch v := raw.(type) {
		case nil:
		case string:
			nodeID = v
		case time.Time:
			now = v
		default:
			return "", fmt.Errorf("%w: unsupported select argument %T", ErrNoHealthyFloatingIP, raw)
		}
	}
	return s.SelectAt(now, volumeID, nodeID)
}

// SelectAt is Select with an explicit clock, making cooldown behavior
// deterministic for callers and tests. Selection uses rendezvous hashing over
// the currently healthy addresses: an unaffected placement stays on the same
// IP when another IP fails, while displaced volumes spread across survivors.
func (s *FloatingIPSelector) SelectAt(now time.Time, volumeID string, nodeID ...string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ips) == 0 {
		return "", ErrNoHealthyFloatingIP
	}
	scopeNode := ""
	if len(nodeID) > 0 {
		scopeNode = nodeID[0]
	}
	key := s.selectionKey(volumeID, scopeNode)
	if s.selections == nil {
		s.selections = map[string]string{}
	}
	if selected, ok := s.selections[key]; ok {
		if _, configured := s.index[selected]; configured {
			// An existing mount keeps its recorded address: health changes
			// must not silently move an already mounted volume to a new IP.
			return selected, nil
		}
		delete(s.selections, key)
	}
	bestIP := ""
	bestScore := uint64(0)
	found := false
	for _, entry := range s.ips {
		if !floatingIPHealthyAt(entry, now) {
			continue
		}
		score := floatingIPScore(volumeID, scopeNode, entry.ip)
		if !found || score > bestScore || (score == bestScore && entry.ip < bestIP) {
			bestIP = entry.ip
			bestScore = score
			found = true
		}
	}
	if !found {
		return "", ErrNoHealthyFloatingIP
	}
	if s.selectionFile != "" {
		// Only durable selections represent published/existing mounts. A
		// tentative in-memory rendezvous result must remain free to fail over.
		s.selections[key] = bestIP
		if err := s.persistSelectionsLocked(); err != nil {
			delete(s.selections, key)
			return "", err
		}
	}
	return bestIP, nil
}

// SelectedIP returns the persisted/live selection for a volume, if any.
func (s *FloatingIPSelector) SelectedIP(volumeID string, nodeID ...string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	scopeNode := ""
	if len(nodeID) > 0 {
		scopeNode = nodeID[0]
	}
	selected, ok := s.selections[s.selectionKey(volumeID, scopeNode)]
	if !ok {
		return "", false
	}
	if _, configured := s.index[selected]; !configured {
		return "", false
	}
	return selected, true
}

// RecordSelection persists the address already used by an existing mount.
// Any configured pool address is accepted for an existing mount even if it is
// currently unhealthy or differs from a new rendezvous selection.
func (s *FloatingIPSelector) RecordSelection(volumeID, nodeID, ip string) error {
	canonical, err := canonicalFloatingIP(ip)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.index[canonical]; !ok {
		return fmt.Errorf("%w: %s", ErrFloatingIPNotFound, canonical)
	}
	if s.selections == nil {
		s.selections = map[string]string{}
	}
	key := s.selectionKey(volumeID, nodeID)
	previous, had := s.selections[key]
	s.selections[key] = canonical
	if err := s.persistSelectionsLocked(); err != nil {
		if had {
			s.selections[key] = previous
		} else {
			delete(s.selections, key)
		}
		return err
	}
	return nil
}

// AcceptsExistingMountSource validates that source (an NFS mount source such
// as "addr:/export" or a bare address) uses any configured floating IP. It is
// intentionally broader than the current rendezvous selection so an existing
// mount remains valid after health or selection changes.
func (s *FloatingIPSelector) AcceptsExistingMountSource(source string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	host := strings.TrimSpace(source)
	if strings.HasPrefix(host, "[") {
		if end := strings.Index(host, "]"); end > 1 {
			host = host[1:end]
		}
	} else if strings.Count(host, ":") == 1 {
		host = host[:strings.Index(host, ":")]
	} else if idx := strings.Index(host, ":/"); idx >= 0 {
		host = host[:idx]
	}
	canonical, err := canonicalFloatingIP(host)
	if err != nil {
		return false
	}
	_, ok := s.index[canonical]
	return ok
}

// MarkUnhealthy puts ip in cooldown until now+cooldown. When the cooldown
// elapses the IP is automatically eligible again.
func (s *FloatingIPSelector) MarkUnhealthy(ip any, now time.Time, cooldown time.Duration) error {
	canonical, err := canonicalFloatingIP(ip)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.index[canonical]
	if !ok {
		return fmt.Errorf("%w: %s", ErrFloatingIPNotFound, canonical)
	}
	s.ips[idx].unhealthyUntil = now.Add(cooldown)
	return nil
}

// MarkHealthy immediately clears any unhealthy cooldown for ip.
func (s *FloatingIPSelector) MarkHealthy(ip any) error {
	canonical, err := canonicalFloatingIP(ip)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.index[canonical]
	if !ok {
		return fmt.Errorf("%w: %s", ErrFloatingIPNotFound, canonical)
	}
	s.ips[idx].unhealthyUntil = time.Time{}
	return nil
}

// Snapshot returns a consistent view of the pool's health counts and per-IP
// status. An optional now argument overrides the wall clock.
func (s *FloatingIPSelector) Snapshot(nowArgs ...time.Time) FloatingIPSnapshot {
	now := time.Now()
	if len(nowArgs) > 0 {
		now = nowArgs[0]
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap := FloatingIPSnapshot{
		Total: len(s.ips),
		At:    now,
		IPs:   make([]FloatingIPStatus, 0, len(s.ips)),
	}
	for _, entry := range s.ips {
		healthy := floatingIPHealthyAt(entry, now)
		status := FloatingIPStatus{
			IP:             entry.ip,
			Addr:           entry.addr,
			Healthy:        healthy,
			Unhealthy:      !healthy,
			UnhealthyUntil: entry.unhealthyUntil,
		}
		if healthy {
			snap.Healthy++
			snap.Active++
		} else {
			snap.Unhealthy++
		}
		snap.IPs = append(snap.IPs, status)
	}
	return snap
}

// Stats is an alias for Snapshot.
func (s *FloatingIPSelector) Stats(nowArgs ...time.Time) FloatingIPSnapshot {
	return s.Snapshot(nowArgs...)
}

// Counts returns the active, healthy and unhealthy IP counts.
func (s *FloatingIPSelector) Counts(nowArgs ...time.Time) (active, healthy, unhealthy int) {
	snap := s.Snapshot(nowArgs...)
	return snap.Active, snap.Healthy, snap.Unhealthy
}

// Addresses returns the deduplicated configured IPs in pool order.
func (s *FloatingIPSelector) Addresses() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.ips))
	for _, entry := range s.ips {
		out = append(out, entry.ip)
	}
	return out
}

// ---------------------------------------------------------------------------
// Workload I/O profiles and NFS mount option construction
// ---------------------------------------------------------------------------

// WorkloadProfile names a pre-tuned NFS client option set.
type WorkloadProfile string

const (
	WorkloadProfileDefault         WorkloadProfile = "default"
	WorkloadProfileTrainingRead    WorkloadProfile = "training-read"
	WorkloadProfileCheckpointWrite WorkloadProfile = "checkpoint-write"
	WorkloadProfileSmallFile       WorkloadProfile = "small-file"

	// Short aliases.
	ProfileDefault         = WorkloadProfileDefault
	ProfileTrainingRead    = WorkloadProfileTrainingRead
	ProfileCheckpointWrite = WorkloadProfileCheckpointWrite
	ProfileSmallFile       = WorkloadProfileSmallFile
)

// NFSv3NConnectPolicy controls how BuildNFSMountOptions treats nconnect when
// the target protocol is NFSv3.
type NFSv3NConnectPolicy int

const (
	// NFSv3NConnectOmit removes nconnect for NFSv3. This is the default.
	NFSv3NConnectOmit NFSv3NConnectPolicy = iota
	// NFSv3NConnectReject fails option construction if nconnect is requested
	// for NFSv3.
	NFSv3NConnectReject
)

// NFSMountOptionsConfig configures BuildNFSMountOptions.
type NFSMountOptionsConfig struct {
	Profile               WorkloadProfile
	NFSVersion            string
	NConnect              int
	Overrides             []string
	ExtraOptions          []string
	ReadOnly              bool
	NFSv3NConnectPolicy   NFSv3NConnectPolicy
	RejectNConnectOnv3    bool
	RejectNConnectOnNFSv3 bool
}

// Aliases for callers that use request/params nomenclature.
type NFSMountOptionsRequest = NFSMountOptionsConfig
type NFSMountOptionsParams = NFSMountOptionsConfig

const (
	// nfsRetransmitSetting is shared by every profile so the options the
	// driver mounts with always satisfy validateExistingMount's verifier
	// (timeo=600, retrans=2) in mount.go.
	nfsRetransmitSetting = "2"
)

var workloadProfiles = map[WorkloadProfile][]string{
	WorkloadProfileDefault: {
		"nconnect=4", "hard", "timeo=600", "retrans=" + nfsRetransmitSetting, "noatime", "nodev", "nosuid",
	},
	WorkloadProfileTrainingRead: {
		"nconnect=8", "rsize=1048576", "wsize=1048576", "ac", "actimeo=60",
		"noatime", "hard", "nodev", "nosuid",
	},
	WorkloadProfileCheckpointWrite: {
		"nconnect=8", "rsize=1048576", "wsize=1048576", "noatime", "hard",
		"timeo=600", "retrans=" + nfsRetransmitSetting, "nodev", "nosuid",
	},
	WorkloadProfileSmallFile: {
		"nconnect=4", "lookupcache=all", "ac", "actimeo=30", "noatime",
		"nodiratime", "hard", "nodev", "nosuid",
	},
}

// ProfileOptions returns a copy of the profile's baseline options before
// version-specific and user-supplied processing.
func ProfileOptions(profile WorkloadProfile) ([]string, error) {
	normalized := WorkloadProfile(strings.ToLower(strings.TrimSpace(string(profile))))
	if normalized == "" {
		normalized = WorkloadProfileDefault
	}
	base, ok := workloadProfiles[normalized]
	if !ok {
		return nil, fmt.Errorf("unknown workload profile %q", profile)
	}
	return append([]string(nil), base...), nil
}

func looksLikeNFSVersion(value string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	switch v {
	case "3", "4", "4.0", "4.1", "4.2", "nfs3", "nfs4", "nfsv3", "nfsv4", "nfsv4.0", "nfsv4.1", "nfsv4.2":
		return true
	}
	return false
}

func isNFSv3(version string) bool {
	v := strings.ToLower(strings.TrimSpace(version))
	return v == "3" || v == "nfs3" || v == "nfsv3"
}

func nfsVersionSupportsNConnect(version string) bool {
	v := strings.ToLower(strings.TrimSpace(version))
	if v == "" {
		return true
	}
	if isNFSv3(v) || v == "4.0" || v == "nfs4.0" || v == "nfsv4.0" {
		return false
	}
	return true
}

func cloneNFSMountOptionsConfig(cfg NFSMountOptionsConfig) NFSMountOptionsConfig {
	cfg.Overrides = append([]string(nil), cfg.Overrides...)
	cfg.ExtraOptions = append([]string(nil), cfg.ExtraOptions...)
	return cfg
}

// BuildNFSMountOptions returns a deterministic, sorted, deduplicated option
// slice for the requested workload profile.
//
// The first argument may be a WorkloadProfile, a string, or an
// NFSMountOptionsConfig. Additional arguments may include an NFS version
// string, an nconnect int, a []string of overrides, a bool (read-only), or an
// NFSMountOptionsConfig/*NFSMountOptionsConfig.
func BuildNFSMountOptions(profileArg any, args ...any) ([]string, error) {
	cfg := NFSMountOptionsConfig{}
	switch p := profileArg.(type) {
	case WorkloadProfile:
		cfg.Profile = p
	case string:
		cfg.Profile = WorkloadProfile(p)
	case NFSMountOptionsConfig:
		cfg = cloneNFSMountOptionsConfig(p)
	case *NFSMountOptionsConfig:
		if p != nil {
			cfg = cloneNFSMountOptionsConfig(*p)
		}
	case nil:
		cfg.Profile = WorkloadProfileDefault
	default:
		return nil, fmt.Errorf("unsupported workload profile argument %T", profileArg)
	}

	for _, raw := range args {
		switch a := raw.(type) {
		case nil:
		case string:
			if cfg.NFSVersion == "" && looksLikeNFSVersion(a) {
				cfg.NFSVersion = a
			} else {
				cfg.Overrides = append(cfg.Overrides, a)
			}
		case WorkloadProfile:
			if cfg.Profile == "" {
				cfg.Profile = a
			}
		case int:
			cfg.NConnect = a
		case int32:
			cfg.NConnect = int(a)
		case int64:
			cfg.NConnect = int(a)
		case uint:
			cfg.NConnect = int(a)
		case uint64:
			cfg.NConnect = int(a)
		case bool:
			cfg.ReadOnly = a
		case []string:
			cfg.Overrides = append(cfg.Overrides, a...)
		case []any:
			for _, item := range a {
				s, ok := item.(string)
				if !ok {
					return nil, fmt.Errorf("unsupported override element %T", item)
				}
				cfg.Overrides = append(cfg.Overrides, s)
			}
		case NFSMountOptionsConfig:
			cfg = cloneNFSMountOptionsConfig(a)
		case *NFSMountOptionsConfig:
			if a != nil {
				cfg = cloneNFSMountOptionsConfig(*a)
			}
		default:
			return nil, fmt.Errorf("unsupported NFS mount option argument %T", raw)
		}
	}

	normalized := WorkloadProfile(strings.ToLower(strings.TrimSpace(string(cfg.Profile))))
	if normalized == "" {
		normalized = WorkloadProfileDefault
	}
	base, ok := workloadProfiles[normalized]
	if !ok {
		return nil, fmt.Errorf("unknown workload profile %q", cfg.Profile)
	}

	options := map[string]string{} // key -> full token; flags use empty value
	setOption := func(token string, override bool) error {
		key, _, _ := strings.Cut(token, "=")
		key = strings.ToLower(key)
		if existing, exists := options[key]; exists && existing != token {
			if !override {
				return fmt.Errorf("mount option %q is specified with conflicting values", key)
			}
		}
		options[key] = token
		return nil
	}
	for _, token := range base {
		if err := setOption(token, false); err != nil {
			return nil, err
		}
	}

	if cfg.NConnect != 0 {
		if err := ValidateNConnect(cfg.NConnect); err != nil {
			return nil, err
		}
		options["nconnect"] = "nconnect=" + strconv.Itoa(cfg.NConnect)
	} else if cfg.NConnect < 0 {
		return nil, fmt.Errorf("nconnect must be between 1 and 16")
	}

	// Always build the effective override list in a fresh slice so concurrent
	// callers sharing a config or backing array cannot overwrite each other.
	extras := make([]string, 0, len(cfg.Overrides)+len(cfg.ExtraOptions))
	extras = append(extras, cfg.Overrides...)
	extras = append(extras, cfg.ExtraOptions...)
	seenOverride := map[string]string{}
	for _, token := range extras {
		normalizedToken, key, value, hasValue, err := sanitizeNFSMountOptionToken(token)
		if err != nil {
			return nil, err
		}
		if key == "nconnect" {
			n, err := parseNConnectValue(value, hasValue)
			if err != nil {
				return nil, err
			}
			cfg.NConnect = n
			normalizedToken = "nconnect=" + strconv.Itoa(n)
		}
		if previous, ok := seenOverride[key]; ok && previous != normalizedToken {
			return nil, fmt.Errorf("mount option %q is specified with conflicting values", key)
		}
		seenOverride[key] = normalizedToken
		options[key] = normalizedToken
	}

	// Normalize and enforce nconnect support policy.
	version := strings.TrimSpace(cfg.NFSVersion)
	rejectV3 := cfg.RejectNConnectOnv3 || cfg.RejectNConnectOnNFSv3 ||
		cfg.NFSv3NConnectPolicy == NFSv3NConnectReject
	if !nfsVersionSupportsNConnect(version) {
		if _, exists := options["nconnect"]; exists {
			if rejectV3 {
				return nil, fmt.Errorf("nconnect is not supported for NFSv3")
			}
			delete(options, "nconnect")
		}
	} else if _, exists := options["nconnect"]; !exists {
		options["nconnect"] = "nconnect=4"
	}

	// Transport and locking are driver controlled by protocol version. NFSv3
	// file locking needs rpc.statd/rpcbind, which container hosts rarely run,
	// so the driver always selects nolock for v3 and never permits callers to
	// override locking or transport options.
	if isNFSv3(version) {
		options["nolock"] = "nolock"
	} else {
		delete(options, "nolock")
	}

	// Security baseline is always driver controlled.
	options["nodev"] = "nodev"
	options["nosuid"] = "nosuid"
	if cfg.ReadOnly {
		delete(options, "rw")
		options["ro"] = "ro"
	}

	for key := range options {
		if opposite, ok := nfsContradictoryFlags[key]; ok {
			if _, exists := options[opposite]; exists {
				return nil, fmt.Errorf("mount options %q and %q are contradictory", key, opposite)
			}
		}
	}

	out := make([]string, 0, len(options))
	for _, token := range options {
		out = append(out, token)
	}
	sort.Strings(out)
	return out, nil
}

// ValidateNConnect validates the Linux NFS nconnect range.
func ValidateNConnect(n int) error {
	if n < 1 || n > 16 {
		return fmt.Errorf("nconnect must be between 1 and 16, got %d", n)
	}
	return nil
}

func parseNConnectValue(value string, hasValue bool) (int, error) {
	if !hasValue || value == "" || len(value) > 2 ||
		(len(value) > 1 && value[0] == '0') ||
		strings.Trim(value, "0123456789") != "" {
		return 0, fmt.Errorf("nconnect must be an integer between 1 and 16")
	}
	n, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("nconnect must be an integer between 1 and 16")
	}
	if err := ValidateNConnect(n); err != nil {
		return 0, err
	}
	return n, nil
}

var nfsControlledOptionKeys = map[string]bool{
	"sec": true, "security": true, "xprtsec": true,
	"nosuid": true, "suid": true,
	"nodev": true, "dev": true,
	"ro": true, "rw": true,
	"soft": true, "softerr": true, "softreval": true, "nosoftreval": true,
	"bg": true, "background": true, "nofail": true,
	"users": true, "owner": true, "group": true,
	"bind": true, "move": true, "remount": true, "sloppy": true,
	"addr": true, "ip": true, "mountaddr": true, "mounthost": true, "clientaddr": true,
	"port": true, "mountport": true, "nfsprog": true, "mountprog": true,
	"vers": true, "version": true, "nfsvers": true, "mountvers": true, "minorversion": true,
	"proto": true, "protocol": true, "mountproto": true,
	"tcp": true, "tcp6": true, "udp": true, "udp6": true, "rdma": true, "rdma6": true,
	"lock": true, "nolock": true,
	"cred": true, "creds": true, "credential": true, "credentials": true,
	"credfile": true, "credentialsfile": true,
	"user": true, "username": true, "pass": true, "password": true,
	"pass2": true, "password2": true, "domain": true, "dom": true,
	"workgroup": true, "unc": true, "source": true, "prefixpath": true,
	"prepath": true, "timeo": true, "retrans": true,
}

var nfsAllowedOptionKeys = map[string]bool{
	"nconnect": true, "rsize": true, "wsize": true, "actimeo": true,
	"lookupcache": true,
	"acregmin":    true, "acregmax": true, "acdirmin": true, "acdirmax": true,
	"noatime": true, "atime": true, "nodiratime": true,
	"hard":   true,
	"noexec": true, "exec": true, "sync": true, "async": true,
}

var nfsFlagOptionKeys = map[string]bool{
	"noatime": true, "atime": true, "nodiratime": true,
	"hard":   true,
	"noexec": true, "exec": true, "sync": true, "async": true,
}

var nfsContradictoryFlags = map[string]string{
	"ac": "noac", "noac": "ac",
	"atime": "noatime", "noatime": "atime",
	"diratime": "nodiratime", "nodiratime": "diratime",
	"exec": "noexec", "noexec": "exec",
	"sync": "async", "async": "sync",
	"hard": "soft", "soft": "hard",
	"lock": "nolock", "nolock": "lock",
}

func sanitizeNFSMountOptionToken(token string) (normalized, key, value string, hasValue bool, err error) {
	if token == "" {
		return "", "", "", false, fmt.Errorf("mount option must not be empty")
	}
	if strings.TrimSpace(token) != token {
		return "", "", "", false, fmt.Errorf("mount option contains surrounding whitespace")
	}
	for _, r := range token {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return "", "", "", false, fmt.Errorf("mount option contains a control character")
		}
		if unicode.IsSpace(r) {
			return "", "", "", false, fmt.Errorf("mount option contains whitespace")
		}
	}
	if strings.Contains(token, ",") {
		return "", "", "", false, fmt.Errorf("mount option must not contain a comma")
	}
	if strings.ContainsAny(token, "`;|&$(){}[]<>!\\\"'*?~") {
		return "", "", "", false, fmt.Errorf("mount option contains a shell metacharacter")
	}
	rawKey, rawValue, found := strings.Cut(token, "=")
	key, err = mountOptionKey(token)
	if err != nil {
		return "", "", "", false, err
	}
	if key == "" || strings.HasPrefix(rawKey, "-") {
		return "", "", "", false, fmt.Errorf("mount option has an invalid key")
	}
	if strings.Contains(rawKey, " ") {
		return "", "", "", false, fmt.Errorf("mount option has an invalid key")
	}
	if found {
		if strings.Contains(rawValue, "=") {
			return "", "", "", false, fmt.Errorf("mount option value contains '='")
		}
		value = rawValue
		hasValue = true
	}
	if nfsControlledOptionKeys[key] {
		return "", "", "", false, fmt.Errorf("mount option %q is controlled by the Qumulo CSI driver", key)
	}
	if !nfsAllowedOptionKeys[key] {
		return "", "", "", false, fmt.Errorf("mount option %q is not permitted", key)
	}
	if hasValue {
		if value == "" {
			return "", "", "", false, fmt.Errorf("mount option %q requires a value", key)
		}
		for _, r := range value {
			if !isSafeMountOptionValueRune(r) {
				return "", "", "", false, fmt.Errorf("mount option %q has an unsafe value", key)
			}
		}
	}
	if nfsFlagOptionKeys[key] {
		if found {
			return "", "", "", false, fmt.Errorf("mount option %q does not take a value", key)
		}
	} else if !hasValue || value == "" {
		return "", "", "", false, fmt.Errorf("mount option %q requires a value", key)
	}
	switch key {
	case "nconnect":
		if _, err := parseNConnectValue(value, hasValue); err != nil {
			return "", "", "", false, err
		}
	case "rsize", "wsize", "actimeo", "acregmin", "acregmax", "acdirmin", "acdirmax":
		if !hasValue || !isDecimalDigits(value) || value == "" {
			return "", "", "", false, fmt.Errorf("mount option %q requires a numeric value", key)
		}
	case "lookupcache":
		if value != "all" && value != "positive" && value != "none" {
			return "", "", "", false, fmt.Errorf("mount option %q has an invalid value", key)
		}
	}
	if !found {
		normalized = key
	} else {
		normalized = key + "=" + value
	}
	return normalized, key, value, found, nil
}

func isDecimalDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isSafeMountOptionValueRune(r rune) bool {
	if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
		(r >= '0' && r <= '9') {
		return true
	}
	switch r {
	case '_', '-', '.', '/', ':', '+':
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// StageMountManager
// ---------------------------------------------------------------------------

// MountInfo is an exported alias for the mount table record used by the
// staging and unmount components.
type MountInfo = mountRecord

// MountInspector looks up the topmost mount at target in the kernel mount
// table. platformMounter implements this interface on Linux.
type MountInspector interface {
	Lookup(context.Context, string) (mountRecord, bool, error)
}

type mountLookupFunc func(context.Context, string) (mountRecord, bool, error)

func (f mountLookupFunc) Lookup(ctx context.Context, target string) (mountRecord, bool, error) {
	return f(ctx, target)
}

// StageMountManagerConfig configures optional mountinfo verification and
// ownership checks for StageMountManager.
type StageMountManagerConfig struct {
	KubeletRoot     string
	Inspector       MountInspector
	MountInspector  MountInspector
	Mounter         MountInspector
	Lookup          func(context.Context, string) (mountRecord, bool, error)
	MountLookup     func(context.Context, string) (mountRecord, bool, error)
	SourceForVolume func(string) (string, error)
	AllowedFSTypes  []string
}

// StageMountManagerOption is a functional option for NewStageMountManager.
type StageMountManagerOption func(*StageMountManagerConfig)

// WithStageMountInspector configures the mountinfo source used to verify
// physical staging mounts.
func WithStageMountInspector(inspector MountInspector) StageMountManagerOption {
	return func(c *StageMountManagerConfig) {
		if inspector != nil {
			c.Inspector = inspector
		}
	}
}

// WithStageMountLookup configures a mountinfo lookup function.
func WithStageMountLookup(fn func(context.Context, string) (mountRecord, bool, error)) StageMountManagerOption {
	return func(c *StageMountManagerConfig) {
		if fn != nil {
			c.Lookup = fn
		}
	}
}

// WithStageKubeletRoot requires staging paths to be symlink-safe paths beneath
// root.
func WithStageKubeletRoot(root string) StageMountManagerOption {
	return func(c *StageMountManagerConfig) { c.KubeletRoot = root }
}

// WithStageSourceResolver maps a volume ID to the exact NFS source or SMB
// share that the driver mounts for that volume.
func WithStageSourceResolver(fn func(string) (string, error)) StageMountManagerOption {
	return func(c *StageMountManagerConfig) { c.SourceForVolume = fn }
}

type stageOpKind int

const (
	stageOpMount stageOpKind = iota
	stageOpUnmount
)

type stageOp struct {
	kind stageOpKind
	done chan struct{}
	err  error
}

type stagedMount struct {
	volumeID    string
	stagingPath string
	mountID     string
	source      string
	fstype      string
	mounted     bool
	busy        bool
	current     *stageOp
	publishes   map[string]int
}

// StageMountSnapshot summarizes a staging mount entry.
type StageMountSnapshot struct {
	VolumeID       string
	StagingPath    string
	MountID        string
	Mounted        bool
	PublishRefs    int
	PublishTargets map[string]int
}

// StageMountManager maintains ref-counted shared staging mounts for a node.
// Entries are keyed by canonical staging path, not by request identity, so a
// second volume cannot claim an already-used physical staging path.
type StageMountManager struct {
	mu                sync.Mutex
	mounts            map[string]*stagedMount
	cfg               StageMountManagerConfig
	inspector         MountInspector
	explicitInspector bool
}

// NewStageMountManager returns an empty staging mount manager. Optional
// arguments may include StageMountManagerConfig, *StageMountManagerConfig,
// StageMountManagerOption, MountInspector, a mountinfo lookup func, or a
// volume-to-source resolver.
func NewStageMountManager(args ...any) *StageMountManager {
	cfg := StageMountManagerConfig{}
	for _, raw := range args {
		switch v := raw.(type) {
		case nil:
		case StageMountManagerConfig:
			cfg = mergeStageMountManagerConfig(cfg, v)
		case *StageMountManagerConfig:
			if v != nil {
				cfg = mergeStageMountManagerConfig(cfg, *v)
			}
		case StageMountManagerOption:
			if v != nil {
				v(&cfg)
			}
		case MountInspector:
			cfg.Inspector = v
		case func(context.Context, string) (mountRecord, bool, error):
			cfg.Lookup = v
		case func(string) (string, error):
			cfg.SourceForVolume = v
		}
	}
	inspector := cfg.Inspector
	if inspector == nil {
		inspector = cfg.MountInspector
	}
	if inspector == nil {
		inspector = cfg.Mounter
	}
	lookupFn := cfg.Lookup
	if lookupFn == nil {
		lookupFn = cfg.MountLookup
	}
	if inspector == nil && lookupFn != nil {
		inspector = mountLookupFunc(lookupFn)
	}
	explicit := inspector != nil
	if inspector == nil {
		inspector = newPlatformMounter()
	}
	cfg.AllowedFSTypes = append([]string(nil), cfg.AllowedFSTypes...)
	return &StageMountManager{
		mounts:            map[string]*stagedMount{},
		cfg:               cfg,
		inspector:         inspector,
		explicitInspector: explicit,
	}
}

func mergeStageMountManagerConfig(base, overlay StageMountManagerConfig) StageMountManagerConfig {
	if overlay.KubeletRoot != "" {
		base.KubeletRoot = overlay.KubeletRoot
	}
	if overlay.Inspector != nil {
		base.Inspector = overlay.Inspector
	}
	if overlay.MountInspector != nil {
		base.MountInspector = overlay.MountInspector
	}
	if overlay.Mounter != nil {
		base.Mounter = overlay.Mounter
	}
	if overlay.Lookup != nil {
		base.Lookup = overlay.Lookup
	}
	if overlay.MountLookup != nil {
		base.MountLookup = overlay.MountLookup
	}
	if overlay.SourceForVolume != nil {
		base.SourceForVolume = overlay.SourceForVolume
	}
	if len(overlay.AllowedFSTypes) > 0 {
		base.AllowedFSTypes = append([]string(nil), overlay.AllowedFSTypes...)
	}
	return base
}

func validateMountKeyFields(volumeID, stagingPath string) error {
	if strings.TrimSpace(volumeID) == "" {
		return fmt.Errorf("volume ID is required")
	}
	if strings.TrimSpace(stagingPath) == "" {
		return fmt.Errorf("staging path is required")
	}
	if strings.ContainsAny(volumeID+stagingPath, "\x00\r\n") {
		return fmt.Errorf("volume ID and staging path must not contain control characters")
	}
	return nil
}

func validatePublishFields(volumeID, stagingPath, targetPath string) error {
	if err := validateMountKeyFields(volumeID, stagingPath); err != nil {
		return err
	}
	if strings.TrimSpace(targetPath) == "" {
		return fmt.Errorf("publish target path is required")
	}
	if strings.ContainsAny(targetPath, "\x00\r\n") {
		return fmt.Errorf("publish target path must not contain control characters")
	}
	return nil
}

func canonicalStagePath(stagingPath string) (string, error) {
	if !filepath.IsAbs(stagingPath) {
		return "", fmt.Errorf("staging path must be absolute")
	}
	cleaned := filepath.Clean(stagingPath)
	if cleaned == "/" {
		return "", fmt.Errorf("staging path must not be the filesystem root")
	}
	return cleaned, nil
}

func canonicalPublishTarget(targetPath string) string {
	if filepath.IsAbs(targetPath) {
		return filepath.Clean(targetPath)
	}
	return targetPath
}

func runStageCallback(ctx context.Context, fn func(context.Context) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("mount callback panicked: %v", r)
		}
	}()
	return fn(ctx)
}

func (m *StageMountManager) lookupStageMount(ctx context.Context, target string) (mountRecord, bool, error) {
	if m.inspector == nil {
		return mountRecord{}, false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	} else {
		ctx = context.WithoutCancel(ctx)
	}
	return m.inspector.Lookup(ctx, target)
}

func (m *StageMountManager) verifyStageMount(record mountRecord, volumeID, expectedMountID string) error {
	if strings.TrimSpace(record.MountID) == "" {
		return fmt.Errorf("%w: mountinfo record has no mount ID", ErrStageUnverified)
	}
	if expectedMountID != "" && record.MountID != expectedMountID {
		return fmt.Errorf("%w: mount ID changed from %s to %s", ErrStageMountChanged, expectedMountID, record.MountID)
	}
	fstype := strings.ToLower(strings.TrimSpace(record.FSType))
	allowed := false
	if len(m.cfg.AllowedFSTypes) == 0 {
		allowed = fstype == "nfs" || fstype == "nfs4" || fstype == "cifs"
	} else {
		for _, candidate := range m.cfg.AllowedFSTypes {
			if strings.EqualFold(strings.TrimSpace(candidate), fstype) {
				allowed = true
				break
			}
		}
	}
	if !allowed {
		return fmt.Errorf("%w: filesystem type %q is not driver owned", ErrStageUnverified, record.FSType)
	}
	if record.Root != "/" {
		return fmt.Errorf("%w: filesystem root %q is not an export root", ErrStageUnverified, record.Root)
	}
	source := strings.TrimSpace(record.Source)
	if source == "" {
		return fmt.Errorf("%w: mount source is empty", ErrStageUnverified)
	}
	if m.cfg.SourceForVolume != nil {
		expected, err := m.cfg.SourceForVolume(volumeID)
		if err != nil {
			return err
		}
		expected = strings.TrimSpace(expected)
		if expected == "" {
			return fmt.Errorf("%w: no expected mount source for volume", ErrStageUnverified)
		}
		if fstype == "cifs" {
			if !strings.EqualFold(strings.TrimRight(source, "/"), strings.TrimRight(expected, "/")) {
				return fmt.Errorf("%w: staging path is mounted from an unexpected source", ErrStageOwnershipConflict)
			}
		} else if source != expected {
			return fmt.Errorf("%w: staging path is mounted from an unexpected source", ErrStageOwnershipConflict)
		}
	}
	return nil
}

// Stage ensures the shared staging mount exists. mountFn is invoked at most
// once for a given physical staging path; concurrent and subsequent calls share
// the resulting mount without remounting. Kernel mountinfo is reconciled after
// the callback so a helper that returns an error after committing the mount is
// treated as mounted rather than leaking an untracked mount.
func (m *StageMountManager) Stage(ctx context.Context, volumeID, stagingPath string, mountFn func(context.Context) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateMountKeyFields(volumeID, stagingPath); err != nil {
		return err
	}
	if mountFn == nil {
		return fmt.Errorf("mount function is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	canonical, err := canonicalStagePath(stagingPath)
	if err != nil {
		return err
	}
	if m.cfg.KubeletRoot != "" {
		if err := validateTargetPath(m.cfg.KubeletRoot, canonical); err != nil {
			return err
		}
	}

	for {
		m.mu.Lock()
		if m.mounts == nil {
			m.mounts = map[string]*stagedMount{}
		}
		state := m.mounts[canonical]
		if state != nil && state.volumeID != volumeID {
			m.mu.Unlock()
			return fmt.Errorf("%w: %q is owned by a different volume", ErrStageOwnershipConflict, canonical)
		}
		if state != nil && state.busy {
			op := state.current
			m.mu.Unlock()
			if op == nil {
				continue
			}
			select {
			case <-op.done:
				if op.err != nil {
					return op.err
				}
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if state != nil && state.mounted {
			// Legacy callback-only state created without a verified mountinfo
			// record keeps the historical idempotent behavior.
			if state.mountID == "" && !m.explicitInspector {
				m.mu.Unlock()
				return nil
			}
			record, mounted, lookupErr := m.lookupStageMount(ctx, canonical)
			if lookupErr != nil {
				m.mu.Unlock()
				return lookupErr
			}
			if mounted {
				if err := m.verifyStageMount(record, volumeID, state.mountID); err != nil {
					m.mu.Unlock()
					return err
				}
				if state.mountID == "" {
					state.mountID = record.MountID
				}
				state.source = record.Source
				state.fstype = record.FSType
				m.mu.Unlock()
				return nil
			}
			// Kernel says the mount is gone; discard the stale in-memory state.
			delete(m.mounts, canonical)
			state = nil
		}
		if state != nil && !state.mounted {
			delete(m.mounts, canonical)
			state = nil
		}
		if state == nil {
			// Reconcile kernel state before mounting: a mount committed by a
			// previous process or an errored helper must be adopted or rejected,
			// never remounted or claimed by a second volume.
			record, mounted, lookupErr := m.lookupStageMount(ctx, canonical)
			if lookupErr != nil {
				m.mu.Unlock()
				return lookupErr
			}
			if mounted {
				if err := m.verifyStageMount(record, volumeID, ""); err != nil {
					m.mu.Unlock()
					return err
				}
				state = &stagedMount{
					volumeID:    volumeID,
					stagingPath: canonical,
					mountID:     record.MountID,
					source:      record.Source,
					fstype:      record.FSType,
					mounted:     true,
					publishes:   map[string]int{},
				}
				m.mounts[canonical] = state
				m.mu.Unlock()
				return nil
			}
			op := &stageOp{kind: stageOpMount, done: make(chan struct{})}
			state = &stagedMount{
				volumeID:    volumeID,
				stagingPath: canonical,
				busy:        true,
				current:     op,
				publishes:   map[string]int{},
			}
			m.mounts[canonical] = state
			m.mu.Unlock()

			callbackErr := runStageCallback(ctx, mountFn)
			record, mounted, lookupErr = m.lookupStageMount(ctx, canonical)

			var resultErr error
			mountedVerified := false
			switch {
			case lookupErr != nil:
				if callbackErr != nil {
					resultErr = fmt.Errorf("%v (mount reconciliation failed: %v)", callbackErr, lookupErr)
				} else {
					resultErr = lookupErr
				}
			case mounted:
				if verifyErr := m.verifyStageMount(record, volumeID, ""); verifyErr != nil {
					resultErr = verifyErr
					if callbackErr != nil && !errors.Is(verifyErr, ErrStageOwnershipConflict) {
						resultErr = fmt.Errorf("%v (mount callback: %v)", verifyErr, callbackErr)
					}
				} else {
					mountedVerified = true
				}
			case callbackErr != nil:
				resultErr = callbackErr
			case m.explicitInspector:
				resultErr = fmt.Errorf("%w: mount did not appear in mountinfo for %q", ErrStageUnverified, canonical)
			default:
				// Compatibility mode for callback-only callers that have not
				// supplied a mountinfo inspector.
				mountedVerified = true
			}

			m.mu.Lock()
			state.busy = false
			state.current = nil
			if mountedVerified {
				state.mounted = true
				if mounted {
					state.mountID = record.MountID
					state.source = record.Source
					state.fstype = record.FSType
				}
				op.err = nil
				resultErr = nil
			} else {
				state.mounted = false
				op.err = resultErr
				if m.mounts[canonical] == state {
					delete(m.mounts, canonical)
				}
			}
			close(op.done)
			m.mu.Unlock()
			return resultErr
		}
		m.mu.Unlock()
	}
}

// BindPublish idempotently binds a publish target to an already staged mount.
// Repeated CSI publish retries for the same target do not add extra references.
func (m *StageMountManager) BindPublish(volumeID, stagingPath, targetPath string) error {
	if err := validatePublishFields(volumeID, stagingPath, targetPath); err != nil {
		return err
	}
	canonical, err := canonicalStagePath(stagingPath)
	if err != nil {
		return err
	}
	target := canonicalPublishTarget(targetPath)
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.mounts[canonical]
	if state == nil {
		// After a node-plugin restart in-memory stage state is empty even
		// though the physical staging mount is still present. Adopt it only
		// after mountinfo verifies it is a driver-owned mount for this volume.
		record, mounted, lookupErr := m.lookupStageMount(context.Background(), canonical)
		if lookupErr != nil {
			return lookupErr
		}
		if !mounted {
			return ErrStageNotMounted
		}
		if err := m.verifyStageMount(record, volumeID, ""); err != nil {
			return err
		}
		state = &stagedMount{
			volumeID:    volumeID,
			stagingPath: canonical,
			mountID:     record.MountID,
			source:      record.Source,
			fstype:      record.FSType,
			mounted:     true,
			publishes:   map[string]int{},
		}
		m.mounts[canonical] = state
	}
	if !state.mounted || state.busy {
		return ErrStageNotMounted
	}
	if state.volumeID != volumeID {
		return fmt.Errorf("%w: %q is owned by a different volume", ErrStageOwnershipConflict, canonical)
	}
	if state.publishes == nil {
		state.publishes = map[string]int{}
	}
	state.publishes[target] = 1
	return nil
}

// ReservePublish is an alias for BindPublish used before issuing the target
// mount. RollbackPublish removes the reservation when the target bind fails.
func (m *StageMountManager) ReservePublish(volumeID, stagingPath, targetPath string) error {
	return m.BindPublish(volumeID, stagingPath, targetPath)
}

// RollbackPublish removes a publish reservation after a failed target bind.
func (m *StageMountManager) RollbackPublish(volumeID, stagingPath, targetPath string) error {
	return m.UnbindPublish(volumeID, stagingPath, targetPath)
}

// Publish reserves targetPath and invokes bindFn. The reservation is rolled
// back if bindFn fails or the context is canceled.
func (m *StageMountManager) Publish(ctx context.Context, volumeID, stagingPath, targetPath string, bindFn func(context.Context) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if bindFn == nil {
		return fmt.Errorf("bind function is required")
	}
	if err := m.BindPublish(volumeID, stagingPath, targetPath); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		_ = m.UnbindPublish(volumeID, stagingPath, targetPath)
		return err
	}
	if err := runStageCallback(ctx, bindFn); err != nil {
		_ = m.UnbindPublish(volumeID, stagingPath, targetPath)
		return err
	}
	return nil
}

// UnbindPublish removes a publish target binding. It is idempotent when the
// mount or target is already absent.
func (m *StageMountManager) UnbindPublish(volumeID, stagingPath, targetPath string) error {
	if err := validatePublishFields(volumeID, stagingPath, targetPath); err != nil {
		return err
	}
	canonical, err := canonicalStagePath(stagingPath)
	if err != nil {
		return err
	}
	target := canonicalPublishTarget(targetPath)
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.mounts[canonical]
	if state == nil {
		return nil
	}
	if state.volumeID != volumeID {
		return fmt.Errorf("%w: %q is owned by a different volume", ErrStageOwnershipConflict, canonical)
	}
	if _, exists := state.publishes[target]; !exists {
		return nil
	}
	record, mounted, lookupErr := m.lookupStageMount(context.Background(), target)
	if lookupErr != nil {
		return lookupErr
	}
	if mounted {
		return fmt.Errorf("%w: publish target %q is still mounted (mount ID %s)", ErrStageMountChanged, target, record.MountID)
	}
	delete(state.publishes, target)
	return nil
}

// Unpublish detaches targetPath with detachFn and removes its staging binding
// only after mountinfo confirms the target is no longer mounted.
func (m *StageMountManager) Unpublish(ctx context.Context, volumeID, stagingPath, targetPath string, detachFn func(context.Context) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if detachFn == nil {
		return fmt.Errorf("detach function is required")
	}
	if err := validatePublishFields(volumeID, stagingPath, targetPath); err != nil {
		return err
	}
	if _, err := canonicalStagePath(stagingPath); err != nil {
		return err
	}
	target := canonicalPublishTarget(targetPath)
	callbackErr := runStageCallback(ctx, detachFn)
	record, mounted, lookupErr := m.lookupStageMount(ctx, target)
	if lookupErr != nil {
		if callbackErr != nil {
			return fmt.Errorf("%v (target reconciliation failed: %v)", callbackErr, lookupErr)
		}
		return lookupErr
	}
	if mounted {
		if callbackErr != nil {
			return fmt.Errorf("%w: target %q remains mounted (mount ID %s): %v", ErrStageMountChanged, target, record.MountID, callbackErr)
		}
		return fmt.Errorf("%w: target %q remains mounted (mount ID %s)", ErrStageMountChanged, target, record.MountID)
	}
	if !m.explicitInspector && callbackErr != nil {
		return callbackErr
	}
	return m.UnbindPublish(volumeID, stagingPath, targetPath)
}

// Unstage unmounts the shared staging mount once no publish targets remain
// bound. It returns ErrStageBusy instead of unmounting while targets are
// bound unless force is true. It is idempotent when already unstaged and
// reconciles kernel mount state after a restart before reporting success.
func (m *StageMountManager) Unstage(ctx context.Context, volumeID, stagingPath string, unmountFn func(context.Context) error, force ...bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateMountKeyFields(volumeID, stagingPath); err != nil {
		return err
	}
	forced := len(force) > 0 && force[0]
	canonical, err := canonicalStagePath(stagingPath)
	if err != nil {
		return err
	}
	if m.cfg.KubeletRoot != "" {
		if err := validateTargetPath(m.cfg.KubeletRoot, canonical); err != nil {
			return err
		}
	}

	for {
		m.mu.Lock()
		if m.mounts == nil {
			m.mounts = map[string]*stagedMount{}
		}
		state := m.mounts[canonical]
		if state != nil && state.volumeID != volumeID {
			m.mu.Unlock()
			return fmt.Errorf("%w: %q is owned by a different volume", ErrStageOwnershipConflict, canonical)
		}
		if state != nil && state.busy {
			op := state.current
			m.mu.Unlock()
			if op == nil {
				continue
			}
			select {
			case <-op.done:
				if op.err != nil {
					return op.err
				}
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}

		legacyState := state != nil && state.mounted && state.mountID == "" && !m.explicitInspector
		if state == nil || (state.mounted && !legacyState) {
			record, mounted, lookupErr := m.lookupStageMount(ctx, canonical)
			if lookupErr != nil {
				m.mu.Unlock()
				return lookupErr
			}
			if state == nil {
				if !mounted {
					m.mu.Unlock()
					return nil
				}
				if err := m.verifyStageMount(record, volumeID, ""); err != nil {
					m.mu.Unlock()
					return err
				}
				state = &stagedMount{
					volumeID:    volumeID,
					stagingPath: canonical,
					mountID:     record.MountID,
					source:      record.Source,
					fstype:      record.FSType,
					mounted:     true,
					publishes:   map[string]int{},
				}
				m.mounts[canonical] = state
			} else {
				if !mounted {
					delete(m.mounts, canonical)
					m.mu.Unlock()
					return nil
				}
				if err := m.verifyStageMount(record, volumeID, state.mountID); err != nil {
					m.mu.Unlock()
					return err
				}
				if state.mountID == "" {
					state.mountID = record.MountID
				}
				state.source = record.Source
				state.fstype = record.FSType
			}
		} else if state != nil && !state.mounted {
			delete(m.mounts, canonical)
			m.mu.Unlock()
			return nil
		}

		if len(state.publishes) > 0 && !forced {
			m.mu.Unlock()
			return ErrStageBusy
		}
		if unmountFn == nil {
			m.mu.Unlock()
			return fmt.Errorf("unmount function is required")
		}
		if err := ctx.Err(); err != nil {
			m.mu.Unlock()
			return err
		}
		expectedMountID := state.mountID
		op := &stageOp{kind: stageOpUnmount, done: make(chan struct{})}
		state.busy = true
		state.current = op
		m.mu.Unlock()

		callbackErr := runStageCallback(ctx, unmountFn)
		detached := false
		var resultErr error
		if legacyState {
			if callbackErr == nil {
				detached = true
			} else {
				resultErr = callbackErr
			}
		} else {
			record, mounted, lookupErr := m.lookupStageMount(ctx, canonical)
			switch {
			case lookupErr != nil:
				if callbackErr != nil {
					resultErr = fmt.Errorf("%v (mount reconciliation failed: %v)", callbackErr, lookupErr)
				} else {
					resultErr = lookupErr
				}
			case mounted:
				if verifyErr := m.verifyStageMount(record, volumeID, expectedMountID); verifyErr != nil {
					resultErr = verifyErr
				} else if callbackErr != nil {
					resultErr = callbackErr
				} else {
					resultErr = fmt.Errorf("%w: %q remains mounted", ErrStageMountChanged, canonical)
				}
			default:
				detached = true
			}
		}

		m.mu.Lock()
		state.busy = false
		state.current = nil
		if detached {
			delete(m.mounts, canonical)
			state.mounted = false
			state.publishes = map[string]int{}
			op.err = nil
			close(op.done)
			m.mu.Unlock()
			return nil
		}
		state.mounted = true
		op.err = resultErr
		close(op.done)
		m.mu.Unlock()
		return resultErr
	}
}

// IsStaged reports whether the staging key currently has a mounted state.
func (m *StageMountManager) IsStaged(volumeID, stagingPath string) bool {
	if err := validateMountKeyFields(volumeID, stagingPath); err != nil {
		return false
	}
	canonical, err := canonicalStagePath(stagingPath)
	if err != nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.mounts[canonical]
	return state != nil && state.volumeID == volumeID && state.mounted && !state.busy
}

// PublishCount returns the number of active publish targets bound to a
// staging key.
func (m *StageMountManager) PublishCount(volumeID, stagingPath string) int {
	if err := validateMountKeyFields(volumeID, stagingPath); err != nil {
		return 0
	}
	canonical, err := canonicalStagePath(stagingPath)
	if err != nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if state := m.mounts[canonical]; state != nil && state.volumeID == volumeID {
		return len(state.publishes)
	}
	return 0
}

// StageSnapshot returns a deterministic snapshot of all staging mount entries.
func (m *StageMountManager) StageSnapshot() []StageMountSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	paths := make([]string, 0, len(m.mounts))
	for path := range m.mounts {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	out := make([]StageMountSnapshot, 0, len(paths))
	for _, path := range paths {
		state := m.mounts[path]
		targets := make(map[string]int, len(state.publishes))
		for target, count := range state.publishes {
			targets[target] = count
		}
		out = append(out, StageMountSnapshot{
			VolumeID:       state.volumeID,
			StagingPath:    path,
			MountID:        state.mountID,
			Mounted:        state.mounted,
			PublishRefs:    len(state.publishes),
			PublishTargets: targets,
		})
	}
	return out
}

// ---------------------------------------------------------------------------
// NodePublishLimiter
// ---------------------------------------------------------------------------

// DefaultNodePublishMaxConcurrent is the default per-node concurrency cap for
// NodePublishVolume and NodeStageVolume operations.
const DefaultNodePublishMaxConcurrent = 8

// NodePublishLimiterConfig configures a NodePublishLimiter.
type NodePublishLimiterConfig struct {
	MaxConcurrent int
}

// NodePublishLimiterStats reports current limiter activity.
type NodePublishLimiterStats struct {
	Active        int
	Queued        int
	MaxConcurrent int
	Volumes       int
}

type nodeVolumeGate struct {
	token chan struct{}
	refs  int
}

// NodePublishLimiter bounds concurrent per-node publish/stage operations while
// serializing operations for the same volume.
type NodePublishLimiter struct {
	max     int
	sem     chan struct{}
	mu      sync.Mutex
	active  int
	queued  int
	volumes map[string]*nodeVolumeGate
}

// NewNodePublishLimiter constructs a limiter with a default cap of 8. The
// argument may be an int, a NodePublishLimiterConfig, *NodePublishLimiterConfig
// or omitted.
func NewNodePublishLimiter(args ...any) *NodePublishLimiter {
	maxConcurrent := DefaultNodePublishMaxConcurrent
	for _, raw := range args {
		switch v := raw.(type) {
		case nil:
		case int:
			if v > 0 {
				maxConcurrent = v
			}
		case int32:
			if v > 0 {
				maxConcurrent = int(v)
			}
		case int64:
			if v > 0 {
				maxConcurrent = int(v)
			}
		case NodePublishLimiterConfig:
			if v.MaxConcurrent > 0 {
				maxConcurrent = v.MaxConcurrent
			}
		case *NodePublishLimiterConfig:
			if v != nil && v.MaxConcurrent > 0 {
				maxConcurrent = v.MaxConcurrent
			}
		}
	}
	return &NodePublishLimiter{
		max:     maxConcurrent,
		sem:     make(chan struct{}, maxConcurrent),
		volumes: map[string]*nodeVolumeGate{},
	}
}

// Acquire acquires both the per-volume serialization lock and a global
// concurrency slot. The returned release function must be called exactly once
// (or at most once; repeated calls are ignored).
func (l *NodePublishLimiter) Acquire(ctx context.Context, volumeID string) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Lazy initialization under mu for callers using a zero value.
	l.mu.Lock()
	l.ensureInitLocked()
	gate := l.volumes[volumeID]
	if gate == nil {
		gate = &nodeVolumeGate{token: make(chan struct{}, 1)}
		gate.token <- struct{}{}
		l.volumes[volumeID] = gate
	}
	gate.refs++
	l.queued++
	l.mu.Unlock()

	// Acquire the per-volume lock first so waiting on a busy volume never
	// holds a global concurrency slot.
	select {
	case <-gate.token:
		l.mu.Lock()
		l.queued--
		l.mu.Unlock()
	case <-ctx.Done():
		l.mu.Lock()
		l.queued--
		gate.refs--
		if gate.refs == 0 && l.volumes[volumeID] == gate {
			delete(l.volumes, volumeID)
		}
		l.mu.Unlock()
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		l.releaseVolumeGate(volumeID, gate)
		return nil, err
	}

	l.mu.Lock()
	l.queued++
	l.mu.Unlock()
	select {
	case l.sem <- struct{}{}:
		l.mu.Lock()
		l.queued--
		l.active++
		l.mu.Unlock()
	case <-ctx.Done():
		l.mu.Lock()
		l.queued--
		l.mu.Unlock()
		l.releaseVolumeGate(volumeID, gate)
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		<-l.sem
		l.mu.Lock()
		l.active--
		l.mu.Unlock()
		l.releaseVolumeGate(volumeID, gate)
		return nil, err
	}

	var once sync.Once
	release := func() {
		once.Do(func() {
			<-l.sem
			l.mu.Lock()
			l.active--
			l.mu.Unlock()
			l.releaseVolumeGate(volumeID, gate)
		})
	}
	return release, nil
}

func (l *NodePublishLimiter) ensureInitLocked() {
	if l.max <= 0 {
		l.max = DefaultNodePublishMaxConcurrent
	}
	if l.sem == nil {
		l.sem = make(chan struct{}, l.max)
	}
	if l.volumes == nil {
		l.volumes = map[string]*nodeVolumeGate{}
	}
}

func (l *NodePublishLimiter) releaseVolumeGate(volumeID string, gate *nodeVolumeGate) {
	// Return the token so a waiter (if any) can acquire it.
	gate.token <- struct{}{}
	l.mu.Lock()
	gate.refs--
	if gate.refs == 0 && l.volumes[volumeID] == gate {
		delete(l.volumes, volumeID)
	}
	l.mu.Unlock()
}

// Do runs fn while holding the limiter slot and per-volume lock.
func (l *NodePublishLimiter) Do(ctx context.Context, volumeID string, fn func() error) error {
	release, err := l.Acquire(ctx, volumeID)
	if err != nil {
		return err
	}
	defer release()
	return fn()
}

// Stats returns an atomic snapshot of limiter activity.
func (l *NodePublishLimiter) Stats() NodePublishLimiterStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	max := l.max
	if max <= 0 {
		max = DefaultNodePublishMaxConcurrent
	}
	return NodePublishLimiterStats{
		Active:        l.active,
		Queued:        l.queued,
		MaxConcurrent: max,
		Volumes:       len(l.volumes),
	}
}

// Snapshot is an alias for Stats.
func (l *NodePublishLimiter) Snapshot() NodePublishLimiterStats { return l.Stats() }

// Active returns the number of active operations.
func (l *NodePublishLimiter) Active() int { return l.Stats().Active }

// Queued returns the number of queued acquisitions.
func (l *NodePublishLimiter) Queued() int { return l.Stats().Queued }

// MaxConcurrent returns the configured concurrency cap.
func (l *NodePublishLimiter) MaxConcurrent() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.max <= 0 {
		return DefaultNodePublishMaxConcurrent
	}
	return l.max
}

// ---------------------------------------------------------------------------
// UnmountLadder
// ---------------------------------------------------------------------------

// UnmountExecutor abstracts the platform-specific unmount primitives used by
// UnmountLadder.
type UnmountExecutor interface {
	UnmountNormal(ctx context.Context, target string) error
	UnmountForce(ctx context.Context, target string) error
	UnmountLazy(ctx context.Context, target string) error
	IsMounted(ctx context.Context, target string) (bool, error)
}

// UnmountMountInspector is an alias for MountInspector used by UnmountLadder.
type UnmountMountInspector = MountInspector

// UnmountLadderConfig configures an UnmountLadder.
type UnmountLadderConfig struct {
	Executor          UnmountExecutor
	NormalTimeout     time.Duration
	ForceTimeout      time.Duration
	LazyTimeout       time.Duration
	AllowLazyFallback bool
	KubeletRoot       string
	TargetRoot        string
	Inspector         MountInspector
	MountInspector    MountInspector
	Mounter           MountInspector
	Lookup            func(context.Context, string) (mountRecord, bool, error)
	MountLookup       func(context.Context, string) (mountRecord, bool, error)
	ExpectedSource    string
	SourcePrefix      string
	ExpectedMountID   string
	// PublishReferences reports the number of still-active publish targets
	// referencing the unmount target (or its staging source). Escalation past
	// normal unmount is refused while it returns > 0.
	PublishReferences func(target string) int
	// OtherPublishReferences is a boolean alias for the same guard.
	OtherPublishReferences func(target string) bool
}

// UnmountLadderOptions is an alias for UnmountLadderConfig.
type UnmountLadderOptions = UnmountLadderConfig

// UnmountResult describes the outcome of an escalating unmount.
type UnmountResult struct {
	Target       string
	MountID      string
	Stage        string
	LazyDetached bool
	Attempts     int
}

// UnmountStats contains atomic counters for unmount outcomes.
type UnmountStats struct {
	Normal uint64
	Force  uint64
	Lazy   uint64
	Failed uint64
}

// UnmountAttemptStatus describes a supervised unmount helper that has not
// returned yet. While any attempt for a target is unresolved the path must not
// be reused because the earlier helper can still act on it.
type UnmountAttemptStatus struct {
	Target  string
	MountID string
	Stage   string
	Started time.Time
}

const (
	UnmountStageNormal = "normal"
	UnmountStageForce  = "force"
	UnmountStageLazy   = "lazy"
	UnmountStageFailed = "failed"

	defaultUnmountTimeout    = 5 * time.Second
	defaultUnmountKubeletDir = "/var/lib/kubelet"
)

// UnmountLadderOption is a functional option for an UnmountLadder.
type UnmountLadderOption func(*UnmountLadder)

// WithUnmountTimeouts sets the per-stage timeouts.
func WithUnmountTimeouts(normal, force, lazy time.Duration) UnmountLadderOption {
	return func(l *UnmountLadder) {
		if normal > 0 {
			l.normalTimeout = normal
		}
		if force > 0 {
			l.forceTimeout = force
		}
		if lazy > 0 {
			l.lazyTimeout = lazy
		}
	}
}

// WithAllowLazyFallback controls whether lazy unmount is allowed as the final
// escalation step.
func WithAllowLazyFallback(allow bool) UnmountLadderOption {
	return func(l *UnmountLadder) { l.allowLazyFallback = allow }
}

// WithUnmountExecutor sets the executor.
func WithUnmountExecutor(executor UnmountExecutor) UnmountLadderOption {
	return func(l *UnmountLadder) {
		if executor != nil {
			l.executor = executor
		}
	}
}

// WithUnmountKubeletRoot requires unmount targets to be symlink-safe paths
// beneath root.
func WithUnmountKubeletRoot(root string) UnmountLadderOption {
	return func(l *UnmountLadder) {
		if root != "" {
			l.kubeletRoot = root
		}
	}
}

// WithUnmountInspector sets the mountinfo source used to verify the physical
// mount identity before every escalation step.
func WithUnmountInspector(inspector MountInspector) UnmountLadderOption {
	return func(l *UnmountLadder) {
		if inspector != nil {
			l.inspector = inspector
			l.explicitInspector = true
		}
	}
}

// WithUnmountMountLookup sets a mountinfo lookup function.
func WithUnmountMountLookup(fn func(context.Context, string) (mountRecord, bool, error)) UnmountLadderOption {
	return func(l *UnmountLadder) {
		if fn != nil {
			l.inspector = mountLookupFunc(fn)
			l.explicitInspector = true
		}
	}
}

// WithUnmountExpectedSource requires the verified NFS mount source to equal
// source.
func WithUnmountExpectedSource(source string) UnmountLadderOption {
	return func(l *UnmountLadder) { l.expectedSource = source }
}

// WithUnmountSourcePrefix requires the verified NFS mount source to have the
// given prefix.
func WithUnmountSourcePrefix(prefix string) UnmountLadderOption {
	return func(l *UnmountLadder) { l.sourcePrefix = prefix }
}

// WithUnmountExpectedMountID requires the verified mountinfo mount ID to equal
// id.
func WithUnmountExpectedMountID(id string) UnmountLadderOption {
	return func(l *UnmountLadder) { l.expectedMountID = id }
}

// WithUnmountPublishReferences prevents escalation while other publish
// references still exist for the target.
func WithUnmountPublishReferences(fn func(target string) int) UnmountLadderOption {
	return func(l *UnmountLadder) { l.publishRefs = fn }
}

// WithUnmountOtherPublishReferences prevents escalation while fn reports any
// other publish reference for the target.
func WithUnmountOtherPublishReferences(fn func(target string) bool) UnmountLadderOption {
	return func(l *UnmountLadder) {
		if fn != nil {
			l.publishRefs = func(target string) int {
				if fn(target) {
					return 1
				}
				return 0
			}
		}
	}
}

type unmountTargetGate struct {
	token chan struct{}
	refs  int
}

type unresolvedUnmountAttempt struct {
	target  string
	mountID string
	stage   string
	started time.Time
}

// UnmountLadder escalates normal, force, and optionally lazy unmounts while
// recording outcome counters atomically. Each attempt is supervised so a hung
// kernel helper cannot block escalation or the RPC deadline, and mountinfo is
// revalidated before every escalation step.
type UnmountLadder struct {
	executor          UnmountExecutor
	normalTimeout     time.Duration
	forceTimeout      time.Duration
	lazyTimeout       time.Duration
	allowLazyFallback bool

	kubeletRoot       string
	inspector         MountInspector
	explicitInspector bool
	expectedSource    string
	sourcePrefix      string
	expectedMountID   string

	targetMu sync.Mutex
	targets  map[string]*unmountTargetGate

	publishRefs func(string) int

	attemptMu  sync.Mutex
	unresolved map[*unresolvedUnmountAttempt]struct{}

	normalCount atomic.Int64
	forceCount  atomic.Int64
	lazyCount   atomic.Int64
	failedCount atomic.Int64
}

// NewUnmountLadder constructs an UnmountLadder. Arguments may be an
// UnmountExecutor, an UnmountLadderConfig/*UnmountLadderConfig,
// UnmountLadderOption values, timeout durations (in normal, force, lazy order)
// and a bool for AllowLazyFallback.
func NewUnmountLadder(args ...any) *UnmountLadder {
	l := &UnmountLadder{
		normalTimeout: defaultUnmountTimeout,
		forceTimeout:  defaultUnmountTimeout,
		lazyTimeout:   defaultUnmountTimeout,
		kubeletRoot:   defaultUnmountKubeletDir,
		targets:       map[string]*unmountTargetGate{},
		unresolved:    map[*unresolvedUnmountAttempt]struct{}{},
	}
	applyConfig := func(v UnmountLadderConfig) {
		if v.Executor != nil {
			l.executor = v.Executor
		}
		if v.NormalTimeout > 0 {
			l.normalTimeout = v.NormalTimeout
		}
		if v.ForceTimeout > 0 {
			l.forceTimeout = v.ForceTimeout
		}
		if v.LazyTimeout > 0 {
			l.lazyTimeout = v.LazyTimeout
		}
		l.allowLazyFallback = v.AllowLazyFallback
		if v.KubeletRoot != "" {
			l.kubeletRoot = v.KubeletRoot
		}
		if v.TargetRoot != "" {
			l.kubeletRoot = v.TargetRoot
		}
		if v.Inspector != nil {
			l.inspector = v.Inspector
			l.explicitInspector = true
		}
		if v.MountInspector != nil {
			l.inspector = v.MountInspector
			l.explicitInspector = true
		}
		if v.Mounter != nil {
			l.inspector = v.Mounter
			l.explicitInspector = true
		}
		if v.Lookup != nil {
			l.inspector = mountLookupFunc(v.Lookup)
			l.explicitInspector = true
		}
		if v.MountLookup != nil {
			l.inspector = mountLookupFunc(v.MountLookup)
			l.explicitInspector = true
		}
		if v.ExpectedSource != "" {
			l.expectedSource = v.ExpectedSource
		}
		if v.SourcePrefix != "" {
			l.sourcePrefix = v.SourcePrefix
		}
		if v.ExpectedMountID != "" {
			l.expectedMountID = v.ExpectedMountID
		}
		if v.PublishReferences != nil {
			l.publishRefs = v.PublishReferences
		}
		if v.OtherPublishReferences != nil {
			l.publishRefs = func(target string) int {
				if v.OtherPublishReferences(target) {
					return 1
				}
				return 0
			}
		}
	}
	timeoutsSet := 0
	for _, raw := range args {
		switch v := raw.(type) {
		case nil:
		case UnmountExecutor:
			l.executor = v
		case UnmountLadderConfig:
			applyConfig(v)
		case *UnmountLadderConfig:
			if v != nil {
				applyConfig(*v)
			}
		case UnmountLadderOption:
			if v != nil {
				v(l)
			}
		case MountInspector:
			l.inspector = v
			l.explicitInspector = true
		case func(context.Context, string) (mountRecord, bool, error):
			l.inspector = mountLookupFunc(v)
			l.explicitInspector = true
		case time.Duration:
			switch timeoutsSet {
			case 0:
				if v > 0 {
					l.normalTimeout = v
				}
			case 1:
				if v > 0 {
					l.forceTimeout = v
				}
			case 2:
				if v > 0 {
					l.lazyTimeout = v
				}
			}
			if timeoutsSet < 3 {
				timeoutsSet++
			}
		case bool:
			l.allowLazyFallback = v
		}
	}
	if l.normalTimeout <= 0 {
		l.normalTimeout = defaultUnmountTimeout
	}
	if l.forceTimeout <= 0 {
		l.forceTimeout = defaultUnmountTimeout
	}
	if l.lazyTimeout <= 0 {
		l.lazyTimeout = defaultUnmountTimeout
	}
	if l.kubeletRoot == "" {
		l.kubeletRoot = defaultUnmountKubeletDir
	}
	if l.inspector == nil && l.executor != nil {
		if inspector, ok := l.executor.(MountInspector); ok {
			l.inspector = inspector
			l.explicitInspector = true
		} else if inspector, ok := l.executor.(interface {
			InspectMount(context.Context, string) (mountRecord, bool, error)
		}); ok {
			l.inspector = mountLookupFunc(inspector.InspectMount)
			l.explicitInspector = true
		} else if inspector, ok := l.executor.(interface {
			MountInfo(context.Context, string) (mountRecord, bool, error)
		}); ok {
			l.inspector = mountLookupFunc(inspector.MountInfo)
			l.explicitInspector = true
		}
	}
	if l.inspector == nil {
		// The platform mounter reads /proc/self/mountinfo on Linux without
		// touching the mounted filesystem.
		l.inspector = newPlatformMounter()
	}
	return l
}

func validateUnmountTarget(target string) error {
	return validateUnmountTargetWithinRoot(defaultUnmountKubeletDir, target)
}

func validateUnmountTargetWithinRoot(root, target string) error {
	if target == "" || strings.TrimSpace(target) != target {
		return fmt.Errorf("%w: target path is required", ErrInvalidUnmountTarget)
	}
	if strings.ContainsAny(target, "\x00\r\n") {
		return fmt.Errorf("%w: target path contains a control character", ErrInvalidUnmountTarget)
	}
	if !strings.HasPrefix(target, "/") {
		return fmt.Errorf("%w: %q must be absolute", ErrInvalidUnmountTarget, target)
	}
	if target == "/" {
		return fmt.Errorf("%w: refusing to unmount root", ErrInvalidUnmountTarget)
	}
	for _, component := range strings.Split(target, "/") {
		if component == ".." {
			return fmt.Errorf("%w: %q must not contain '..'", ErrInvalidUnmountTarget, target)
		}
	}
	cleaned := cleanUnmountPath(target)
	if cleaned != target {
		return fmt.Errorf("%w: %q must be a clean path", ErrInvalidUnmountTarget, target)
	}
	if root == "" {
		root = defaultUnmountKubeletDir
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return fmt.Errorf("%w: kubelet root %q is invalid", ErrInvalidUnmountTarget, root)
	}
	if err := rejectExistingSymlinkComponents(string(filepath.Separator), strings.TrimPrefix(root, string(filepath.Separator))); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidUnmountTarget, err)
	}
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%w: %q is outside kubelet root %q", ErrInvalidUnmountTarget, target, root)
	}
	components := strings.Split(rel, string(filepath.Separator))
	parentRel := ""
	if len(components) > 1 {
		parentRel = filepath.Join(components[:len(components)-1]...)
	}
	if parentRel != "" && parentRel != "." {
		if err := rejectExistingSymlinkComponents(root, parentRel); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidUnmountTarget, err)
		}
	}
	// Check the leaf without resolving into a possibly hung NFS mount: read
	// the local parent directory entry instead of Lstat-ing the target itself.
	parentDir := filepath.Dir(target)
	entries, readErr := os.ReadDir(parentDir)
	if readErr == nil {
		leaf := filepath.Base(target)
		for _, entry := range entries {
			if entry.Name() != leaf {
				continue
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: target path contains symlink component %q", ErrInvalidUnmountTarget, target)
			}
			break
		}
	} else if !os.IsNotExist(readErr) {
		return fmt.Errorf("%w: inspect target path: %v", ErrInvalidUnmountTarget, readErr)
	}
	return nil
}

func cleanUnmountPath(target string) string {
	// filepath.Clean is platform-aware; on Linux it matches POSIX. Keeping the
	// helper small makes the validation intent clear.
	for len(target) > 1 && strings.HasSuffix(target, "/") {
		target = strings.TrimSuffix(target, "/")
	}
	parts := strings.Split(target, "/")
	stack := make([]string, 0, len(parts))
	for _, part := range parts {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		default:
			stack = append(stack, part)
		}
	}
	return "/" + strings.Join(stack, "/")
}

func (l *UnmountLadder) withTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		timeout = defaultUnmountTimeout
	}
	return context.WithTimeout(ctx, timeout)
}

func (l *UnmountLadder) lockTarget(ctx context.Context, target string) (func(), error) {
	l.targetMu.Lock()
	if l.targets == nil {
		l.targets = map[string]*unmountTargetGate{}
	}
	gate := l.targets[target]
	if gate == nil {
		gate = &unmountTargetGate{token: make(chan struct{}, 1)}
		gate.token <- struct{}{}
		l.targets[target] = gate
	}
	gate.refs++
	l.targetMu.Unlock()

	release := func() {
		gate.token <- struct{}{}
		l.targetMu.Lock()
		gate.refs--
		if gate.refs == 0 && l.targets[target] == gate {
			delete(l.targets, target)
		}
		l.targetMu.Unlock()
	}
	select {
	case <-gate.token:
		return release, nil
	case <-ctx.Done():
		l.targetMu.Lock()
		gate.refs--
		if gate.refs == 0 && l.targets[target] == gate {
			delete(l.targets, target)
		}
		l.targetMu.Unlock()
		return nil, ctx.Err()
	}
}

func (l *UnmountLadder) trackAttemptStart(attempt *unresolvedUnmountAttempt) {
	l.attemptMu.Lock()
	if l.unresolved == nil {
		l.unresolved = map[*unresolvedUnmountAttempt]struct{}{}
	}
	l.unresolved[attempt] = struct{}{}
	l.attemptMu.Unlock()
}

func (l *UnmountLadder) trackAttemptDone(attempt *unresolvedUnmountAttempt) {
	l.attemptMu.Lock()
	delete(l.unresolved, attempt)
	l.attemptMu.Unlock()
}

// HasUnresolvedAttempt reports whether a supervised helper for target may
// still be running.
func (l *UnmountLadder) HasUnresolvedAttempt(target string) bool {
	cleaned := target
	if filepath.IsAbs(target) {
		cleaned = filepath.Clean(target)
	}
	l.attemptMu.Lock()
	defer l.attemptMu.Unlock()
	for attempt := range l.unresolved {
		if attempt.target == target || attempt.target == cleaned {
			return true
		}
	}
	return false
}

// TargetBlocked is an alias for HasUnresolvedAttempt.
func (l *UnmountLadder) TargetBlocked(target string) bool {
	return l.HasUnresolvedAttempt(target)
}

// UnresolvedAttempts returns a deterministic snapshot of unresolved helpers.
func (l *UnmountLadder) UnresolvedAttempts() []UnmountAttemptStatus {
	l.attemptMu.Lock()
	defer l.attemptMu.Unlock()
	out := make([]UnmountAttemptStatus, 0, len(l.unresolved))
	for attempt := range l.unresolved {
		out = append(out, UnmountAttemptStatus{
			Target:  attempt.target,
			MountID: attempt.mountID,
			Stage:   attempt.stage,
			Started: attempt.started,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		if out[i].MountID != out[j].MountID {
			return out[i].MountID < out[j].MountID
		}
		if out[i].Stage != out[j].Stage {
			return out[i].Stage < out[j].Stage
		}
		return out[i].Started.Before(out[j].Started)
	})
	return out
}

// UnresolvedAttemptCount returns the number of supervised helpers that have
// not returned yet.
func (l *UnmountLadder) UnresolvedAttemptCount() int {
	l.attemptMu.Lock()
	defer l.attemptMu.Unlock()
	return len(l.unresolved)
}

func (l *UnmountLadder) legacyIsMounted(ctx context.Context, target string) (bool, error) {
	if l.executor == nil {
		return false, fmt.Errorf("%w: no unmount executor configured", ErrUnmountFailed)
	}
	checkCtx, cancel := l.withTimeout(ctx, l.normalTimeout)
	defer cancel()
	type result struct {
		mounted bool
		err     error
	}
	done := make(chan result, 1)
	go func() {
		mounted, err := l.executor.IsMounted(checkCtx, target)
		done <- result{mounted: mounted, err: err}
	}()
	select {
	case res := <-done:
		return res.mounted, res.err
	case <-checkCtx.Done():
		return false, checkCtx.Err()
	}
}

func (l *UnmountLadder) inspectTarget(ctx context.Context, target string) (bool, *mountRecord, error) {
	if l.inspector != nil {
		lookupCtx := context.WithoutCancel(ctx)
		record, mounted, err := l.inspector.Lookup(lookupCtx, target)
		if err == nil {
			if mounted {
				return true, &record, nil
			}
			if l.explicitInspector {
				return false, nil, nil
			}
			legacyMounted, legacyErr := l.legacyIsMounted(ctx, target)
			if legacyErr != nil {
				return false, nil, legacyErr
			}
			return legacyMounted, nil, nil
		}
		if l.explicitInspector {
			return false, nil, err
		}
		legacyMounted, legacyErr := l.legacyIsMounted(ctx, target)
		if legacyErr != nil {
			return false, nil, err
		}
		return legacyMounted, nil, nil
	}
	legacyMounted, err := l.legacyIsMounted(ctx, target)
	return legacyMounted, nil, err
}

func (l *UnmountLadder) verifyOwnedMount(record mountRecord, target string) error {
	if strings.TrimSpace(record.MountID) == "" {
		return fmt.Errorf("%w: mountinfo has no mount ID for %s", ErrInvalidUnmountTarget, target)
	}
	fstype := strings.ToLower(strings.TrimSpace(record.FSType))
	if fstype != "nfs" && fstype != "nfs4" {
		return fmt.Errorf("%w: %s is mounted as %q, not a driver-owned NFS mount", ErrInvalidUnmountTarget, target, record.FSType)
	}
	if record.Root != "/" {
		return fmt.Errorf("%w: %s exposes filesystem subtree %q", ErrInvalidUnmountTarget, target, record.Root)
	}
	source := strings.TrimSpace(record.Source)
	if source == "" || strings.HasPrefix(source, "/") || !strings.Contains(source, ":") {
		return fmt.Errorf("%w: %s has a non-NFS source", ErrInvalidUnmountTarget, target)
	}
	if l.expectedSource != "" && source != l.expectedSource {
		return fmt.Errorf("%w: %s is mounted from unexpected source", ErrInvalidUnmountTarget, target)
	}
	if l.sourcePrefix != "" && !strings.HasPrefix(source, l.sourcePrefix) {
		return fmt.Errorf("%w: %s is mounted from unexpected source", ErrInvalidUnmountTarget, target)
	}
	if l.expectedMountID != "" && record.MountID != l.expectedMountID {
		return fmt.Errorf("%w: %s mount ID %s does not match expected %s", ErrUnmountTargetChanged, target, record.MountID, l.expectedMountID)
	}
	return nil
}

func (l *UnmountLadder) verifySameMount(record, initial mountRecord, target string) error {
	if err := l.verifyOwnedMount(record, target); err != nil {
		return err
	}
	if record.MountID != initial.MountID {
		return fmt.Errorf("%w: %s mount ID changed from %s to %s", ErrUnmountTargetChanged, target, initial.MountID, record.MountID)
	}
	if record.Source != initial.Source ||
		!strings.EqualFold(strings.TrimSpace(record.FSType), strings.TrimSpace(initial.FSType)) ||
		record.Root != initial.Root {
		return fmt.Errorf("%w: %s mount identity changed", ErrUnmountTargetChanged, target)
	}
	return nil
}

func runUnmountCallback(ctx context.Context, fn func(context.Context) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("unmount helper panicked: %v", r)
		}
	}()
	return fn(ctx)
}

// unmountErrorAllowsEscalation reports whether a failed unmount attempt
// indicates a timed-out or unreachable-server condition where escalation
// (force/lazy) is justified. Local errors such as EBUSY or EPERM are never
// escalated blindly.
func unmountErrorAllowsEscalation(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	for _, target := range []error{syscall.ETIMEDOUT, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.ENETDOWN, syscall.EHOSTDOWN} {
		if errors.Is(err, target) {
			return true
		}
	}
	message := strings.ToLower(err.Error())
	for _, token := range []string{"timed out", "timeout", "unreachable", "no route to host", "connection refused"} {
		if strings.Contains(message, token) {
			return true
		}
	}
	return false
}

func (l *UnmountLadder) runSupervisedAttempt(ctx context.Context, target, mountID, stage string, timeout time.Duration, fn func(context.Context) error) error {
	attemptCtx, cancel := l.withTimeout(ctx, timeout)
	defer cancel()
	attempt := &unresolvedUnmountAttempt{
		target:  target,
		mountID: mountID,
		stage:   stage,
		started: time.Now(),
	}
	l.trackAttemptStart(attempt)
	done := make(chan error, 1)
	go func() {
		err := runUnmountCallback(attemptCtx, fn)
		l.trackAttemptDone(attempt)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-attemptCtx.Done():
		cancel()
		if ctx.Err() == nil {
			// Give cooperative helpers a brief chance to observe cancellation
			// so their tracking entry clears before the next escalation.
			select {
			case err := <-done:
				return err
			case <-time.After(time.Millisecond):
			}
		}
		select {
		case err := <-done:
			return err
		default:
		}
		return attemptCtx.Err()
	}
}

func (l *UnmountLadder) recordStageSuccess(result *UnmountResult, stage string) {
	result.Stage = stage
	switch stage {
	case UnmountStageNormal:
		l.normalCount.Add(1)
	case UnmountStageForce:
		l.forceCount.Add(1)
	case UnmountStageLazy:
		l.lazyCount.Add(1)
		result.LazyDetached = true
	}
}

// Unmount runs the escalating unmount ladder for target. It validates that the
// target is a symlink-safe path beneath the configured kubelet root, verifies
// from mountinfo that the mount is a driver-owned NFS mount before issuing any
// helper, serializes operations per target, rechecks the mount ID before each
// escalation, supervises hung helpers, and verifies detach after lazy unmount.
func (l *UnmountLadder) Unmount(ctx context.Context, target string) (UnmountResult, error) {
	if err := validateUnmountTargetWithinRoot(l.kubeletRoot, target); err != nil {
		return UnmountResult{Target: target, Stage: UnmountStageFailed}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	result := UnmountResult{Target: target}
	if l.executor == nil {
		l.failedCount.Add(1)
		result.Stage = UnmountStageFailed
		return result, fmt.Errorf("%w: no unmount executor configured", ErrUnmountFailed)
	}
	unlockTarget, err := l.lockTarget(ctx, target)
	if err != nil {
		l.failedCount.Add(1)
		result.Stage = UnmountStageFailed
		return result, fmt.Errorf("%w: %w", ErrUnmountFailed, err)
	}
	defer unlockTarget()

	if err := ctx.Err(); err != nil {
		l.failedCount.Add(1)
		result.Stage = UnmountStageFailed
		return result, fmt.Errorf("%w: %w", ErrUnmountFailed, err)
	}
	if l.HasUnresolvedAttempt(target) {
		l.failedCount.Add(1)
		result.Stage = UnmountStageFailed
		return result, fmt.Errorf("%w: %s: %w", ErrUnmountFailed, target, ErrUnmountInProgress)
	}

	mounted, record, err := l.inspectTarget(ctx, target)
	if err != nil {
		l.failedCount.Add(1)
		result.Stage = UnmountStageFailed
		return result, fmt.Errorf("%w: inspect mountinfo: %v", ErrUnmountFailed, err)
	}
	if !mounted {
		l.normalCount.Add(1)
		result.Stage = UnmountStageNormal
		return result, nil
	}
	var expectedRecord mountRecord
	haveRecord := false
	if record != nil {
		if err := l.verifyOwnedMount(*record, target); err != nil {
			l.failedCount.Add(1)
			result.Stage = UnmountStageFailed
			return result, err
		}
		expectedRecord = *record
		haveRecord = true
		result.MountID = record.MountID
	}

	type unmountStage struct {
		name    string
		timeout time.Duration
		run     func(context.Context, string) error
	}
	stages := []unmountStage{
		{name: UnmountStageNormal, timeout: l.normalTimeout, run: l.executor.UnmountNormal},
		{name: UnmountStageForce, timeout: l.forceTimeout, run: l.executor.UnmountForce},
	}
	if l.allowLazyFallback {
		stages = append(stages, unmountStage{name: UnmountStageLazy, timeout: l.lazyTimeout, run: l.executor.UnmountLazy})
	}

	var normalErr, forceErr, lazyErr error
	var previousErr error
	for i, stage := range stages {
		// Revalidate the path before every escalation so a symlink swapped in
		// between attempts cannot redirect force or lazy detach.
		if err := validateUnmountTargetWithinRoot(l.kubeletRoot, target); err != nil {
			l.failedCount.Add(1)
			result.Stage = UnmountStageFailed
			return result, err
		}
		if i > 0 {
			if ctxErr := ctx.Err(); ctxErr != nil {
				l.failedCount.Add(1)
				result.Stage = UnmountStageFailed
				return result, fmt.Errorf("%w: %w", ErrUnmountFailed, ctxErr)
			}
			mounted, current, inspectErr := l.inspectTarget(ctx, target)
			if inspectErr != nil {
				l.failedCount.Add(1)
				result.Stage = UnmountStageFailed
				return result, fmt.Errorf("%w: recheck mountinfo before %s unmount: %v", ErrUnmountFailed, stage.name, inspectErr)
			}
			if !mounted {
				l.recordStageSuccess(&result, stages[i-1].name)
				return result, nil
			}
			if haveRecord && current != nil {
				if err := l.verifySameMount(*current, expectedRecord, target); err != nil {
					l.failedCount.Add(1)
					result.Stage = UnmountStageFailed
					return result, err
				}
			} else if current != nil {
				if err := l.verifyOwnedMount(*current, target); err != nil {
					l.failedCount.Add(1)
					result.Stage = UnmountStageFailed
					return result, err
				}
				expectedRecord = *current
				haveRecord = true
				result.MountID = current.MountID
			}
			if l.publishRefs != nil && l.publishRefs(target) > 0 {
				l.failedCount.Add(1)
				result.Stage = UnmountStageFailed
				return result, fmt.Errorf("%w: refusing to escalate to %s for %s while other publish references exist", ErrUnmountFailed, stage.name, target)
			}
			if !unmountErrorAllowsEscalation(previousErr) {
				l.failedCount.Add(1)
				result.Stage = UnmountStageFailed
				return result, fmt.Errorf("%w: %s failed for %s (%v); refusing to escalate to %s", ErrUnmountFailed, stages[i-1].name, target, previousErr, stage.name)
			}
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			l.failedCount.Add(1)
			result.Stage = UnmountStageFailed
			return result, fmt.Errorf("%w: %w", ErrUnmountFailed, ctxErr)
		}
		expectedID := ""
		if haveRecord {
			expectedID = expectedRecord.MountID
		}
		result.Attempts++
		stageFn := stage.run
		attemptErr := l.runSupervisedAttempt(ctx, target, expectedID, stage.name, stage.timeout, func(attemptCtx context.Context) error {
			return stageFn(attemptCtx, target)
		})
		previousErr = attemptErr
		switch stage.name {
		case UnmountStageNormal:
			normalErr = attemptErr
		case UnmountStageForce:
			forceErr = attemptErr
		case UnmountStageLazy:
			lazyErr = attemptErr
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			l.failedCount.Add(1)
			result.Stage = UnmountStageFailed
			return result, fmt.Errorf("%w: %w", ErrUnmountFailed, ctxErr)
		}

		mountedAfter, current, inspectErr := l.inspectTarget(ctx, target)
		if inspectErr != nil {
			l.failedCount.Add(1)
			result.Stage = UnmountStageFailed
			return result, fmt.Errorf("%w: verify detach after %s unmount: %v", ErrUnmountFailed, stage.name, inspectErr)
		}
		if !mountedAfter {
			l.recordStageSuccess(&result, stage.name)
			return result, nil
		}
		if haveRecord && current != nil {
			if err := l.verifySameMount(*current, expectedRecord, target); err != nil {
				l.failedCount.Add(1)
				result.Stage = UnmountStageFailed
				return result, err
			}
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			l.failedCount.Add(1)
			result.Stage = UnmountStageFailed
			return result, fmt.Errorf("%w: %w", ErrUnmountFailed, ctxErr)
		}
	}

	l.failedCount.Add(1)
	result.Stage = UnmountStageFailed
	if l.allowLazyFallback {
		return result, fmt.Errorf("%w: %s remains mounted after normal (%v), force (%v), and lazy (%v) unmount attempts",
			ErrUnmountFailed, target, normalErr, forceErr, lazyErr)
	}
	return result, fmt.Errorf("%w: %s remains mounted after normal (%v) and force (%v) unmount attempts",
		ErrUnmountFailed, target, normalErr, forceErr)
}

// Stats returns the unmount outcome counters.
func (l *UnmountLadder) Stats() UnmountStats {
	return UnmountStats{
		Normal: uint64(l.normalCount.Load()),
		Force:  uint64(l.forceCount.Load()),
		Lazy:   uint64(l.lazyCount.Load()),
		Failed: uint64(l.failedCount.Load()),
	}
}

// Counters is an alias for Stats.
func (l *UnmountLadder) Counters() UnmountStats { return l.Stats() }
