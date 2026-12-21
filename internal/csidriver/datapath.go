package csidriver

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

	// ErrInvalidUnmountTarget is returned for an unsafe or malformed unmount
	// target path.
	ErrInvalidUnmountTarget = errors.New("invalid unmount target path")
	// ErrUnmountFailed is returned when every permitted unmount escalation step
	// failed to detach or verify the target.
	ErrUnmountFailed = errors.New("unmount failed")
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
	mu         sync.RWMutex
	ips        []floatingIPEntry
	index      map[string]int
	allowLoop  bool
	allowUnsp  bool
	allowMcast bool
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
			if len(addresses) == 0 && len(o.Addresses) > 0 {
				addresses = append([]string(nil), o.Addresses...)
			}
		case *FloatingIPConfig:
			if o != nil {
				cfg.AllowLoopback = cfg.AllowLoopback || o.AllowLoopback
				cfg.AllowUnspecified = cfg.AllowUnspecified || o.AllowUnspecified
				cfg.AllowMulticast = cfg.AllowMulticast || o.AllowMulticast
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
		index:      map[string]int{},
		allowLoop:  cfg.AllowLoopback,
		allowUnsp:  cfg.AllowUnspecified,
		allowMcast: cfg.AllowMulticast,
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
	return selector, nil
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

func (s *FloatingIPSelector) hashIndex(volumeID, nodeID string) int {
	h := fnv.New64a()
	_, _ = h.Write([]byte(volumeID))
	if nodeID != "" {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(nodeID))
	}
	return int(h.Sum64() % uint64(len(s.ips)))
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
// deterministic for callers and tests.
func (s *FloatingIPSelector) SelectAt(now time.Time, volumeID string, nodeID ...string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.ips) == 0 {
		return "", ErrNoHealthyFloatingIP
	}
	scopeNode := ""
	if len(nodeID) > 0 {
		scopeNode = nodeID[0]
	}
	start := s.hashIndex(volumeID, scopeNode)
	n := len(s.ips)
	for offset := 0; offset < n; offset++ {
		idx := (start + offset) % n
		if floatingIPHealthyAt(s.ips[idx], now) {
			return s.ips[idx].ip, nil
		}
	}
	return "", ErrNoHealthyFloatingIP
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

var workloadProfiles = map[WorkloadProfile][]string{
	WorkloadProfileDefault: {
		"nconnect=4", "hard", "timeo=600", "retrans=3", "noatime", "nodev", "nosuid",
	},
	WorkloadProfileTrainingRead: {
		"nconnect=8", "rsize=1048576", "wsize=1048576", "ac", "actimeo=60",
		"noatime", "hard", "nodev", "nosuid",
	},
	WorkloadProfileCheckpointWrite: {
		"nconnect=8", "rsize=1048576", "wsize=1048576", "noatime", "hard",
		"timeo=600", "retrans=3", "nodev", "nosuid",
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
		cfg = p
	case *NFSMountOptionsConfig:
		if p != nil {
			cfg = *p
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
			cfg = a
		case *NFSMountOptionsConfig:
			if a != nil {
				cfg = *a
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

	// Security baseline is always driver controlled.
	options["nodev"] = "nodev"
	options["nosuid"] = "nosuid"
	if cfg.ReadOnly {
		delete(options, "rw")
		options["ro"] = "ro"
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
	"soft": true, "softerr": true, "softreval": true,
	"bg": true, "background": true, "nofail": true,
	"users": true, "owner": true, "group": true,
	"bind": true, "move": true, "remount": true, "sloppy": true,
	"addr": true, "ip": true, "mountaddr": true, "mounthost": true,
	"cred": true, "creds": true, "credential": true, "credentials": true,
	"credfile": true, "credentialsfile": true,
	"user": true, "username": true, "pass": true, "password": true,
	"pass2": true, "password2": true, "domain": true, "dom": true,
	"workgroup": true, "unc": true, "source": true, "prefixpath": true,
	"prepath": true, "timeo": true, "retrans": true,
}

var nfsAllowedOptionKeys = map[string]bool{
	"nconnect": true, "rsize": true, "wsize": true, "actimeo": true,
	"lookupcache": true, "cache": true,
	"acregmin": true, "acregmax": true, "acdirmin": true, "acdirmax": true,
	"proto": true, "protocol": true,
	"noatime": true, "atime": true, "nodiratime": true, "diratime": true,
	"hard": true, "ac": true, "noac": true, "nolock": true, "lock": true,
	"noexec": true, "exec": true,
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
	switch key {
	case "nconnect":
		if _, err := parseNConnectValue(value, hasValue); err != nil {
			return "", "", "", false, err
		}
	case "rsize", "wsize", "actimeo", "lookupcache", "cache", "acregmin", "acregmax", "acdirmin", "acdirmax", "rsize_max":
		if key == "rsize" || key == "wsize" || key == "actimeo" || key == "acregmin" || key == "acregmax" || key == "acdirmin" || key == "acdirmax" {
			if !hasValue || !isDecimalDigits(value) || value == "" {
				return "", "", "", false, fmt.Errorf("mount option %q requires a numeric value", key)
			}
		} else if !hasValue {
			return "", "", "", false, fmt.Errorf("mount option %q requires a value", key)
		}
		if key == "lookupcache" && value != "all" && value != "positive" && value != "none" && value != "pos" {
			return "", "", "", false, fmt.Errorf("mount option %q has an invalid value", key)
		}
		if key == "cache" && value != "strict" && value != "none" && value != "loose" {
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

type stageKey struct {
	volumeID    string
	stagingPath string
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
	key         stageKey
	mounted     bool
	busy        bool
	current     *stageOp
	publishes   map[string]int
	publishRefs int
}

// StageMountSnapshot summarizes a staging mount entry.
type StageMountSnapshot struct {
	VolumeID       string
	StagingPath    string
	Mounted        bool
	PublishRefs    int
	PublishTargets map[string]int
}

// StageMountManager maintains ref-counted shared staging mounts for a node.
type StageMountManager struct {
	mu     sync.Mutex
	mounts map[stageKey]*stagedMount
}

// NewStageMountManager returns an empty staging mount manager.
func NewStageMountManager() *StageMountManager {
	return &StageMountManager{mounts: map[stageKey]*stagedMount{}}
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

func runStageCallback(ctx context.Context, fn func(context.Context) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("mount callback panicked: %v", r)
		}
	}()
	return fn(ctx)
}

// Stage ensures the shared staging mount exists. mountFn is invoked exactly
// once on the first successful call; concurrent and subsequent calls share the
// resulting mount without remounting.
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
	key := stageKey{volumeID: volumeID, stagingPath: stagingPath}

	for {
		m.mu.Lock()
		if m.mounts == nil {
			m.mounts = map[stageKey]*stagedMount{}
		}
		state := m.mounts[key]
		if state == nil {
			op := &stageOp{kind: stageOpMount, done: make(chan struct{})}
			state = &stagedMount{
				key:       key,
				busy:      true,
				current:   op,
				publishes: map[string]int{},
			}
			m.mounts[key] = state
			m.mu.Unlock()

			err := runStageCallback(ctx, mountFn)

			m.mu.Lock()
			state.busy = false
			state.current = nil
			op.err = err
			if err != nil {
				state.mounted = false
				if m.mounts[key] == state {
					delete(m.mounts, key)
				}
			} else {
				state.mounted = true
			}
			close(op.done)
			m.mu.Unlock()
			return err
		}
		if state.busy {
			op := state.current
			m.mu.Unlock()
			if op == nil {
				continue
			}
			select {
			case <-op.done:
				if op.kind == stageOpMount && op.err != nil {
					return op.err
				}
				if op.kind == stageOpUnmount && op.err != nil {
					return op.err
				}
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if state.mounted {
			m.mu.Unlock()
			return nil
		}
		delete(m.mounts, key)
		m.mu.Unlock()
	}
}

// BindPublish atomically binds a publish target to an already staged mount.
func (m *StageMountManager) BindPublish(volumeID, stagingPath, targetPath string) error {
	if err := validatePublishFields(volumeID, stagingPath, targetPath); err != nil {
		return err
	}
	key := stageKey{volumeID: volumeID, stagingPath: stagingPath}
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.mounts[key]
	if state == nil || !state.mounted || state.busy {
		return ErrStageNotMounted
	}
	if state.publishes == nil {
		state.publishes = map[string]int{}
	}
	state.publishes[targetPath]++
	state.publishRefs++
	return nil
}

// UnbindPublish removes one reference for a publish target. It is idempotent
// when the mount or target is already absent.
func (m *StageMountManager) UnbindPublish(volumeID, stagingPath, targetPath string) error {
	if err := validatePublishFields(volumeID, stagingPath, targetPath); err != nil {
		return err
	}
	key := stageKey{volumeID: volumeID, stagingPath: stagingPath}
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.mounts[key]
	if state == nil {
		return nil
	}
	count := state.publishes[targetPath]
	if count <= 0 {
		return nil
	}
	count--
	if count == 0 {
		delete(state.publishes, targetPath)
	} else {
		state.publishes[targetPath] = count
	}
	if state.publishRefs > 0 {
		state.publishRefs--
	}
	return nil
}

// Unstage unmounts the shared staging mount once no publish targets remain
// bound. It returns ErrStageBusy instead of unmounting while targets are
// bound unless force is true. It is idempotent when already unstaged.
func (m *StageMountManager) Unstage(ctx context.Context, volumeID, stagingPath string, unmountFn func(context.Context) error, force ...bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateMountKeyFields(volumeID, stagingPath); err != nil {
		return err
	}
	forced := len(force) > 0 && force[0]
	key := stageKey{volumeID: volumeID, stagingPath: stagingPath}

	for {
		m.mu.Lock()
		state := m.mounts[key]
		if state == nil {
			m.mu.Unlock()
			return nil
		}
		if state.busy {
			op := state.current
			m.mu.Unlock()
			if op == nil {
				continue
			}
			select {
			case <-op.done:
				if op.kind == stageOpUnmount && op.err != nil {
					return op.err
				}
				if op.kind == stageOpMount && op.err != nil {
					continue
				}
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if !state.mounted {
			delete(m.mounts, key)
			m.mu.Unlock()
			return nil
		}
		if state.publishRefs > 0 && !forced {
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
		op := &stageOp{kind: stageOpUnmount, done: make(chan struct{})}
		state.busy = true
		state.current = op
		m.mu.Unlock()

		err := runStageCallback(ctx, unmountFn)

		m.mu.Lock()
		state.busy = false
		state.current = nil
		op.err = err
		if err != nil {
			close(op.done)
			m.mu.Unlock()
			return err
		}
		state.mounted = false
		state.publishes = map[string]int{}
		state.publishRefs = 0
		if m.mounts[key] == state {
			delete(m.mounts, key)
		}
		close(op.done)
		m.mu.Unlock()
		return nil
	}
}

// IsStaged reports whether the staging key currently has a mounted state.
func (m *StageMountManager) IsStaged(volumeID, stagingPath string) bool {
	key := stageKey{volumeID: volumeID, stagingPath: stagingPath}
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.mounts[key]
	return state != nil && state.mounted && !state.busy
}

// PublishCount returns the number of active publish references for a staging
// key.
func (m *StageMountManager) PublishCount(volumeID, stagingPath string) int {
	key := stageKey{volumeID: volumeID, stagingPath: stagingPath}
	m.mu.Lock()
	defer m.mu.Unlock()
	if state := m.mounts[key]; state != nil {
		return state.publishRefs
	}
	return 0
}

// StageSnapshot returns a deterministic snapshot of all staging mount entries.
func (m *StageMountManager) StageSnapshot() []StageMountSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]stageKey, 0, len(m.mounts))
	for key := range m.mounts {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].volumeID == keys[j].volumeID {
			return keys[i].stagingPath < keys[j].stagingPath
		}
		return keys[i].volumeID < keys[j].volumeID
	})
	out := make([]StageMountSnapshot, 0, len(keys))
	for _, key := range keys {
		state := m.mounts[key]
		targets := make(map[string]int, len(state.publishes))
		for target, count := range state.publishes {
			targets[target] = count
		}
		out = append(out, StageMountSnapshot{
			VolumeID:       key.volumeID,
			StagingPath:    key.stagingPath,
			Mounted:        state.mounted,
			PublishRefs:    state.publishRefs,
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

// UnmountLadderConfig configures an UnmountLadder.
type UnmountLadderConfig struct {
	Executor          UnmountExecutor
	NormalTimeout     time.Duration
	ForceTimeout      time.Duration
	LazyTimeout       time.Duration
	AllowLazyFallback bool
}

// UnmountLadderOptions is an alias for UnmountLadderConfig.
type UnmountLadderOptions = UnmountLadderConfig

// UnmountResult describes the outcome of an escalating unmount.
type UnmountResult struct {
	Target       string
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

const (
	UnmountStageNormal = "normal"
	UnmountStageForce  = "force"
	UnmountStageLazy   = "lazy"
	UnmountStageFailed = "failed"

	defaultUnmountTimeout = 5 * time.Second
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

// UnmountLadder escalates normal, force, and optionally lazy unmounts while
// recording outcome counters atomically.
type UnmountLadder struct {
	executor          UnmountExecutor
	normalTimeout     time.Duration
	forceTimeout      time.Duration
	lazyTimeout       time.Duration
	allowLazyFallback bool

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
	}
	timeoutsSet := 0
	for _, raw := range args {
		switch v := raw.(type) {
		case nil:
		case UnmountExecutor:
			l.executor = v
		case UnmountLadderConfig:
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
		case *UnmountLadderConfig:
			if v != nil {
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
			}
		case UnmountLadderOption:
			v(l)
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
	return l
}

func validateUnmountTarget(target string) error {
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

func (l *UnmountLadder) isMounted(ctx context.Context, target string, timeout time.Duration) (bool, error) {
	checkCtx, cancel := l.withTimeout(ctx, timeout)
	defer cancel()
	return l.executor.IsMounted(checkCtx, target)
}

// Unmount runs the escalating unmount ladder for target.
func (l *UnmountLadder) Unmount(ctx context.Context, target string) (UnmountResult, error) {
	if err := validateUnmountTarget(target); err != nil {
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

	var normalErr error
	normalCtx, cancel := l.withTimeout(ctx, l.normalTimeout)
	result.Attempts++
	normalErr = l.executor.UnmountNormal(normalCtx, target)
	cancel()
	mounted, mountErr := l.isMounted(ctx, target, l.normalTimeout)
	if mountErr == nil && !mounted {
		l.normalCount.Add(1)
		result.Stage = UnmountStageNormal
		return result, nil
	}

	result.Attempts++
	forceCtx, forceCancel := l.withTimeout(ctx, l.forceTimeout)
	forceErr := l.executor.UnmountForce(forceCtx, target)
	forceCancel()
	mounted, mountErr = l.isMounted(ctx, target, l.forceTimeout)
	if mountErr == nil && !mounted {
		l.forceCount.Add(1)
		result.Stage = UnmountStageForce
		return result, nil
	}

	if !l.allowLazyFallback {
		l.failedCount.Add(1)
		result.Stage = UnmountStageFailed
		return result, fmt.Errorf("%w: %s remains mounted after normal (%v) and force (%v) unmount attempts",
			ErrUnmountFailed, target, normalErr, forceErr)
	}

	result.Attempts++
	lazyCtx, lazyCancel := l.withTimeout(ctx, l.lazyTimeout)
	lazyErr := l.executor.UnmountLazy(lazyCtx, target)
	lazyCancel()
	if lazyErr != nil {
		l.failedCount.Add(1)
		result.Stage = UnmountStageFailed
		return result, fmt.Errorf("%w: lazy unmount of %s failed: %v (normal: %v, force: %v)",
			ErrUnmountFailed, target, lazyErr, normalErr, forceErr)
	}
	l.lazyCount.Add(1)
	result.Stage = UnmountStageLazy
	result.LazyDetached = true
	return result, nil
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
