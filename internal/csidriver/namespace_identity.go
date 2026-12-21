package csidriver

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// Sentinel errors returned by the namespace identity and identity mapping
// helpers. Callers should compare with errors.Is.
var (
	ErrReservedID              = errors.New("csidriver: reserved UID/GID")
	ErrInvalidIdentityMode     = errors.New("csidriver: invalid directory mode")
	ErrWorldWritableMode       = errors.New("csidriver: world-writable directory mode is not allowed")
	ErrWorldAccessMode         = errors.New("csidriver: world-accessible directory mode is not allowed")
	ErrCrossNamespaceGID       = errors.New("csidriver: cross-namespace GID is not allowed")
	ErrInvalidNamespaceName    = errors.New("csidriver: invalid Kubernetes namespace name")
	ErrInvalidVolumeMountGroup = errors.New("csidriver: invalid volume mount group")
	ErrInvalidExternalIdentity = errors.New("csidriver: invalid external identity mapping")
	ErrInvalidADSID            = errors.New("csidriver: invalid Active Directory SID")
	ErrIdentityMappingFailed   = errors.New("csidriver: external identity mapping failed")
	ErrIdentityRangeExhausted  = errors.New("csidriver: namespace identity ID range exhausted")
)

const (
	// DefaultMinAllowedID protects root (0) and system service IDs.
	DefaultMinAllowedID uint32 = 1000

	DefaultNamespaceBaseUID uint32 = 100000
	DefaultNamespaceMaxUID  uint32 = 199999
	DefaultNamespaceBaseGID uint32 = 100000
	DefaultNamespaceMaxGID  uint32 = 199999

	// DefaultDirectoryMode is group-readable/writable and owner-only writable.
	// SetGIDDirectoryMode enables group inheritance on newly created children.
	DefaultDirectoryMode = "0770"
	SetGIDDirectoryMode  = "2770"
	DefaultFileMode      = "0660"
)

const (
	maxModeValue        = 0o7777
	otherWriteBit       = 0o002
	otherAllBits        = 0o007
	namespaceNameRegexp = `^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`
)

var (
	kubeNamespaceRE = regexp.MustCompile(namespaceNameRegexp)
	adSIDRE         = regexp.MustCompile(`^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$`)
	realmOrADDomain = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$`)
	prefixRE        = regexp.MustCompile(`^[A-Za-z0-9._-]*$`)
)

// NamespaceOverride statically pins identity fields for one namespace. UID and
// GID must either both be omitted (zero) or both be explicitly set to values at
// or above MinAllowedID. A partial override that leaves one of them zero is
// rejected as a reserved-ID attempt.
type NamespaceOverride struct {
	AuthID                  string
	UID                     uint32
	GID                     uint32
	DefaultMode             string
	AllowedSupplementalGIDs []uint32
	KerberosPrincipal       string
	ADDomain                string
	ADAccountName           string
	ADGroupSID              string
}

// NamespaceIdentityConfig configures NamespaceIdentityResolver.
type NamespaceIdentityConfig struct {
	// BaseUID/MaxUID and BaseGID/MaxGID describe the inclusive allocation range.
	// Leaving both limits of a pair at zero selects the default 100000..199999.
	BaseUID uint32
	MaxUID  uint32
	BaseGID uint32
	MaxGID  uint32

	// MinAllowedID is the lowest permitted POSIX ID. Zero selects 1000. Root
	// (0) is always rejected even if a smaller MinAllowedID is configured.
	MinAllowedID uint32

	// SetGID selects the 2770 default directory mode instead of 0770.
	SetGID bool
	// DefaultMode optionally overrides the derived default directory mode.
	DefaultMode string
	// DisallowWorldAccess rejects any other-read/write/execute permission bits.
	DisallowWorldAccess bool
	// AllowLegacyWorldWritable permits world-writable modes explicitly. It does
	// not override DisallowWorldAccess.
	AllowLegacyWorldWritable bool

	// Overrides optionally pins identities for specific namespaces.
	Overrides map[string]NamespaceOverride
	// Mapper optionally supplies Kerberos/AD identity fields at resolution time.
	// Static override fields take precedence over mapper fields.
	Mapper ExternalIdentityMapper
}

// MountIdentityPlan is the node-side ownership and mount-option plan for a
// CSI volume. It is safe to persist or use concurrently because all fields
// are values or freshly allocated slices.
type MountIdentityPlan struct {
	Namespace              string
	UID                    uint32
	GID                    uint32
	DirectoryMode          string
	FileMode               string
	QumuloIdentity         qumulo.Identity
	NFSSecFlavor           string
	NFSMountOptions        []string
	SMBMountOptions        []string
	ApplyOwnershipOnCreate bool
	TenantIdentity         policy.TenantIdentity
}

// NFSMountOptionString returns the NFS options joined in mount-helper format.
func (p MountIdentityPlan) NFSMountOptionString() string {
	return strings.Join(p.NFSMountOptions, ",")
}

// SMBMountOptionString returns the SMB options joined in mount-helper format.
func (p MountIdentityPlan) SMBMountOptionString() string {
	return strings.Join(p.SMBMountOptions, ",")
}

// NamespaceIdentityResolver deterministically allocates isolated POSIX and
// Qumulo identities per Kubernetes namespace. It is safe for concurrent use.
type NamespaceIdentityResolver struct {
	cfg              NamespaceIdentityConfig
	defaultMode      string
	overrides        map[string]NamespaceOverride
	supplementalGIDs map[string]map[uint32]struct{}
	mapper           ExternalIdentityMapper
	mu               sync.Mutex
	allocations      map[string]*namespaceAllocation
	usedUID          map[uint32]string
	usedGID          map[uint32]string
	usedAuthID       map[string]string
}

type namespaceAllocation struct {
	identity         policy.TenantIdentity
	supplementalGIDs map[uint32]struct{}
}

// NewNamespaceIdentityResolver validates cfg and returns a resolver ready for
// concurrent use.
func NewNamespaceIdentityResolver(cfg NamespaceIdentityConfig) (*NamespaceIdentityResolver, error) {
	normalized, defaultMode, supplemental, err := normalizeNamespaceIdentityConfig(cfg)
	if err != nil {
		return nil, err
	}
	r := &NamespaceIdentityResolver{
		cfg:              normalized,
		defaultMode:      defaultMode,
		overrides:        normalized.Overrides,
		supplementalGIDs: supplemental,
		mapper:           normalized.Mapper,
		allocations:      make(map[string]*namespaceAllocation),
		usedUID:          make(map[uint32]string),
		usedGID:          make(map[uint32]string),
		usedAuthID:       make(map[string]string),
	}
	// Reserve static overrides before any derived allocation so hash-probed
	// derived IDs can never collide with administrator-pinned identities.
	for namespace, override := range normalized.Overrides {
		if override.UID != 0 {
			r.usedUID[override.UID] = namespace
			r.usedGID[override.GID] = namespace
		}
		if override.AuthID != "" {
			r.usedAuthID[override.AuthID] = namespace
		}
	}
	return r, nil
}

func normalizeNamespaceIdentityConfig(cfg NamespaceIdentityConfig) (NamespaceIdentityConfig, string, map[string]map[uint32]struct{}, error) {
	if cfg.BaseUID == 0 && cfg.MaxUID == 0 {
		cfg.BaseUID = DefaultNamespaceBaseUID
		cfg.MaxUID = DefaultNamespaceMaxUID
	}
	if cfg.BaseGID == 0 && cfg.MaxGID == 0 {
		cfg.BaseGID = DefaultNamespaceBaseGID
		cfg.MaxGID = DefaultNamespaceMaxGID
	}
	if cfg.MinAllowedID == 0 {
		cfg.MinAllowedID = DefaultMinAllowedID
	}
	if cfg.MinAllowedID < 1 || cfg.MinAllowedID == math.MaxUint32 {
		return cfg, "", nil, fmt.Errorf("%w: MinAllowedID %d is invalid", ErrReservedID, cfg.MinAllowedID)
	}
	if err := validateRange("UID", cfg.BaseUID, cfg.MaxUID, cfg.MinAllowedID); err != nil {
		return cfg, "", nil, err
	}
	if err := validateRange("GID", cfg.BaseGID, cfg.MaxGID, cfg.MinAllowedID); err != nil {
		return cfg, "", nil, err
	}

	mode := cfg.DefaultMode
	if mode == "" {
		if cfg.SetGID {
			mode = SetGIDDirectoryMode
		} else {
			mode = DefaultDirectoryMode
		}
	}
	canonicalDefault, err := canonicalizeDirectoryMode(mode, cfg.DisallowWorldAccess, cfg.AllowLegacyWorldWritable)
	if err != nil {
		return cfg, "", nil, err
	}
	cfg.DefaultMode = canonicalDefault

	overrides := make(map[string]NamespaceOverride, len(cfg.Overrides))
	supplemental := make(map[string]map[uint32]struct{}, len(cfg.Overrides))
	seenUID := make(map[uint32]string, len(cfg.Overrides))
	seenGID := make(map[uint32]string, len(cfg.Overrides))
	seenAuthID := make(map[string]string, len(cfg.Overrides))

	namespaces := make([]string, 0, len(cfg.Overrides))
	for namespace := range cfg.Overrides {
		namespaces = append(namespaces, namespace)
	}
	sort.Strings(namespaces)

	for _, namespace := range namespaces {
		override := cfg.Overrides[namespace]
		if err := validateNamespaceName(namespace); err != nil {
			return cfg, "", nil, err
		}
		// Both zero means inherit derived IDs. Any other combination must
		// provide a complete, non-reserved UID/GID pair.
		if override.UID != 0 || override.GID != 0 {
			if override.UID == 0 || override.GID == 0 {
				return cfg, "", nil, fmt.Errorf("%w: namespace %q override must set both UID and GID above %d",
					ErrReservedID, namespace, cfg.MinAllowedID)
			}
			if err := validateReservedID("override UID", override.UID, cfg.MinAllowedID); err != nil {
				return cfg, "", nil, err
			}
			if err := validateReservedID("override GID", override.GID, cfg.MinAllowedID); err != nil {
				return cfg, "", nil, err
			}
			if previous, ok := seenUID[override.UID]; ok {
				return cfg, "", nil, fmt.Errorf("namespace identity collision: UID %d configured for both %q and %q", override.UID, previous, namespace)
			}
			if previous, ok := seenGID[override.GID]; ok {
				return cfg, "", nil, fmt.Errorf("namespace identity collision: GID %d configured for both %q and %q", override.GID, previous, namespace)
			}
			seenUID[override.UID] = namespace
			seenGID[override.GID] = namespace
		}

		if override.AuthID != "" {
			if err := validateIdentityString("AuthID", override.AuthID); err != nil {
				return cfg, "", nil, err
			}
			if previous, ok := seenAuthID[override.AuthID]; ok {
				return cfg, "", nil, fmt.Errorf("namespace identity collision: AuthID %q configured for both %q and %q", override.AuthID, previous, namespace)
			}
			seenAuthID[override.AuthID] = namespace
		}
		if override.DefaultMode != "" {
			canonical, err := canonicalizeDirectoryMode(override.DefaultMode, cfg.DisallowWorldAccess, cfg.AllowLegacyWorldWritable)
			if err != nil {
				return cfg, "", nil, fmt.Errorf("namespace %q: %w", namespace, err)
			}
			override.DefaultMode = canonical
		}
		for _, field := range []struct {
			name  string
			value string
		}{
			{"KerberosPrincipal", override.KerberosPrincipal},
			{"ADDomain", override.ADDomain},
			{"ADAccountName", override.ADAccountName},
		} {
			if field.value != "" {
				if err := validateIdentityString(field.name, field.value); err != nil {
					return cfg, "", nil, fmt.Errorf("namespace %q: %w", namespace, err)
				}
			}
		}
		if override.ADGroupSID != "" {
			if err := ValidateADGroupSID(override.ADGroupSID); err != nil {
				return cfg, "", nil, fmt.Errorf("namespace %q: %w", namespace, err)
			}
		}

		gidSet := make(map[uint32]struct{}, len(override.AllowedSupplementalGIDs))
		for _, gid := range override.AllowedSupplementalGIDs {
			if err := validateReservedID("supplemental GID", gid, cfg.MinAllowedID); err != nil {
				return cfg, "", nil, fmt.Errorf("namespace %q: %w", namespace, err)
			}
			gidSet[gid] = struct{}{}
		}
		override.AllowedSupplementalGIDs = append([]uint32(nil), override.AllowedSupplementalGIDs...)
		overrides[namespace] = override
		supplemental[namespace] = gidSet
	}
	cfg.Overrides = overrides
	return cfg, canonicalDefault, supplemental, nil
}

func validateRange(kind string, base, maximum, minAllowed uint32) error {
	if base == 0 || maximum == 0 {
		return fmt.Errorf("%w: %s range must be explicitly set on both ends", ErrReservedID, kind)
	}
	if err := validateReservedID(kind+" base", base, minAllowed); err != nil {
		return err
	}
	if maximum < base {
		return fmt.Errorf("%s range maximum %d is below base %d", kind, maximum, base)
	}
	if err := validateReservedID(kind+" maximum", maximum, minAllowed); err != nil {
		return err
	}
	return nil
}

func validateReservedID(kind string, id, minAllowed uint32) error {
	if id == 0 {
		return fmt.Errorf("%w: %s must not be root (0)", ErrReservedID, kind)
	}
	if id < minAllowed {
		return fmt.Errorf("%w: %s %d is below minimum allowed ID %d", ErrReservedID, kind, id, minAllowed)
	}
	return nil
}

func canonicalizeDirectoryMode(mode string, disallowWorldAccess, allowLegacyWorldWritable bool) (string, error) {
	if mode == "" || len(mode) > 4 {
		return "", fmt.Errorf("%w: %q", ErrInvalidIdentityMode, mode)
	}
	for i := 0; i < len(mode); i++ {
		if mode[i] < '0' || mode[i] > '7' {
			return "", fmt.Errorf("%w: %q is not octal", ErrInvalidIdentityMode, mode)
		}
	}
	value, err := strconv.ParseUint(mode, 8, 32)
	if err != nil || value > maxModeValue {
		return "", fmt.Errorf("%w: %q", ErrInvalidIdentityMode, mode)
	}
	canonical := fmt.Sprintf("%04o", value)
	if value&otherWriteBit != 0 && !allowLegacyWorldWritable {
		return "", fmt.Errorf("%w: mode %q has other-write permission", ErrWorldWritableMode, canonical)
	}
	if disallowWorldAccess && value&otherAllBits != 0 {
		return "", fmt.Errorf("%w: mode %q grants permissions to other", ErrWorldAccessMode, canonical)
	}
	return canonical, nil
}

func validateNamespaceName(namespace string) error {
	if len(namespace) == 0 || len(namespace) > 63 || !kubeNamespaceRE.MatchString(namespace) {
		return fmt.Errorf("%w: %q must be a lowercase DNS label (RFC 1123)", ErrInvalidNamespaceName, namespace)
	}
	return nil
}

func validateIdentityString(field, value string) error {
	if len(value) > 512 {
		return fmt.Errorf("%w: %s is too long", ErrInvalidExternalIdentity, field)
	}
	for _, r := range value {
		if r <= 0x20 || r == 0x7f || r == '\u0085' || r == '\u00a0' {
			return fmt.Errorf("%w: %s contains whitespace or a control character", ErrInvalidExternalIdentity, field)
		}
		switch r {
		case '*', '?', '/', '\x00':
			return fmt.Errorf("%w: %s contains a forbidden character", ErrInvalidExternalIdentity, field)
		}
	}
	return nil
}

// ValidateADGroupSID validates a strict Active Directory domain group SID in
// the form S-1-5-21-<d>-<d>-<d>-<rid>.
func ValidateADGroupSID(sid string) error {
	if !adSIDRE.MatchString(sid) {
		return fmt.Errorf("%w: %q must match S-1-5-21-<d>-<d>-<d>-<rid>", ErrInvalidADSID, sid)
	}
	parts := strings.Split(sid, "-")
	for _, part := range parts[4:] {
		if _, err := strconv.ParseUint(part, 10, 32); err != nil {
			return fmt.Errorf("%w: component %q is not a uint32", ErrInvalidADSID, part)
		}
	}
	return nil
}

// ResolveNamespace returns the deterministic identity for namespace. Repeated
// and concurrent calls for the same namespace return the same UID, GID, and
// AuthID.
func (r *NamespaceIdentityResolver) ResolveNamespace(ctx context.Context, namespace string) (*policy.TenantIdentity, error) {
	identity, _, err := r.resolveIdentity(ctx, namespace)
	if err != nil {
		return nil, err
	}
	return identity, nil
}

func (r *NamespaceIdentityResolver) resolveIdentity(ctx context.Context, namespace string) (*policy.TenantIdentity, map[uint32]struct{}, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := validateNamespaceName(namespace); err != nil {
		return nil, nil, err
	}

	var mapping *ExternalIdentityMapping
	if r.mapper != nil {
		var err error
		mapping, err = r.mapper.MapNamespace(ctx, namespace)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve external identity for namespace %q: %w", namespace, err)
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if mapping != nil {
			if err := validateExternalIdentityMapping(namespace, mapping); err != nil {
				return nil, nil, err
			}
		}
	}

	r.mu.Lock()
	allocation, err := r.resolveAllocationLocked(namespace)
	r.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}

	identity := allocation.identity
	if mapping != nil {
		// Static override fields win; the mapper only fills missing fields.
		if identity.KerberosPrincipal == "" {
			identity.KerberosPrincipal = mapping.KerberosPrincipal
		}
		if identity.ADDomain == "" {
			identity.ADDomain = mapping.ADDomain
		}
		if identity.ADAccountName == "" {
			identity.ADAccountName = mapping.ADAccountName
		}
		if identity.ADGroupSID == "" {
			if mapping.ADGroupSID != "" {
				identity.ADGroupSID = mapping.ADGroupSID
			} else {
				identity.ADGroupSID = mapping.QumuloIdentity.SID
			}
		}
		if identity.ADAccountName == "" && mapping.QumuloIdentity.Name != "" {
			identity.ADAccountName = mapping.QumuloIdentity.Name
		}
		if identity.ADGroupSID != "" {
			if err := ValidateADGroupSID(identity.ADGroupSID); err != nil {
				return nil, nil, fmt.Errorf("namespace %q: %w", namespace, err)
			}
		}
	}
	supplemental := make(map[uint32]struct{}, len(allocation.supplementalGIDs))
	for gid := range allocation.supplementalGIDs {
		supplemental[gid] = struct{}{}
	}
	return &identity, supplemental, nil
}

func validateExternalIdentityMapping(namespace string, mapping *ExternalIdentityMapping) error {
	if mapping.Namespace != "" && mapping.Namespace != namespace {
		return fmt.Errorf("%w: mapper returned namespace %q for %q", ErrInvalidExternalIdentity, mapping.Namespace, namespace)
	}
	for field, value := range map[string]string{
		"KerberosPrincipal": mapping.KerberosPrincipal,
		"ADDomain":          mapping.ADDomain,
		"ADAccountName":     mapping.ADAccountName,
	} {
		if value != "" {
			if err := validateIdentityString(field, value); err != nil {
				return err
			}
		}
	}
	sid := mapping.ADGroupSID
	if sid == "" {
		sid = mapping.QumuloIdentity.SID
	}
	if sid != "" {
		if err := ValidateADGroupSID(sid); err != nil {
			return err
		}
	}
	if mapping.QumuloIdentity.Name != "" {
		if err := validateIdentityString("QumuloIdentity.Name", mapping.QumuloIdentity.Name); err != nil {
			return err
		}
	}
	return nil
}

func (r *NamespaceIdentityResolver) resolveAllocationLocked(namespace string) (*namespaceAllocation, error) {
	if allocation, ok := r.allocations[namespace]; ok {
		return allocation, nil
	}
	override, hasOverride := r.overrides[namespace]
	identity := policy.TenantIdentity{Namespace: namespace}

	var uid, gid uint32
	var err error
	if hasOverride && override.UID != 0 {
		if err := validateReservedID("override UID", override.UID, r.cfg.MinAllowedID); err != nil {
			return nil, err
		}
		if err := validateReservedID("override GID", override.GID, r.cfg.MinAllowedID); err != nil {
			return nil, err
		}
		if owner, ok := r.usedUID[override.UID]; ok && owner != namespace {
			return nil, fmt.Errorf("namespace identity collision: UID %d already owned by %q", override.UID, owner)
		}
		if owner, ok := r.usedGID[override.GID]; ok && owner != namespace {
			return nil, fmt.Errorf("namespace identity collision: GID %d already owned by %q", override.GID, owner)
		}
		uid, gid = override.UID, override.GID
	} else {
		uid, err = r.allocateIDLocked("uid", namespace, r.cfg.BaseUID, r.cfg.MaxUID, r.usedUID)
		if err != nil {
			return nil, err
		}
		gid, err = r.allocateIDLocked("gid", namespace, r.cfg.BaseGID, r.cfg.MaxGID, r.usedGID)
		if err != nil {
			return nil, err
		}
	}
	if err := validateReservedID("UID", uid, r.cfg.MinAllowedID); err != nil {
		return nil, err
	}
	if err := validateReservedID("GID", gid, r.cfg.MinAllowedID); err != nil {
		return nil, err
	}

	authID := ""
	if hasOverride {
		authID = override.AuthID
	}
	if authID == "" {
		authID, err = r.allocateAuthIDLocked(namespace, "ns:"+namespace)
		if err != nil {
			return nil, err
		}
	} else {
		if owner, ok := r.usedAuthID[authID]; ok && owner != namespace {
			return nil, fmt.Errorf("namespace identity collision: AuthID %q already owned by %q", authID, owner)
		}
		r.usedAuthID[authID] = namespace
	}

	mode := r.defaultMode
	if hasOverride && override.DefaultMode != "" {
		mode = override.DefaultMode
	}
	identity.AuthID = authID
	identity.UID = uid
	identity.GID = gid
	identity.DefaultMode = mode
	if hasOverride {
		identity.KerberosPrincipal = override.KerberosPrincipal
		identity.ADDomain = override.ADDomain
		identity.ADAccountName = override.ADAccountName
		identity.ADGroupSID = override.ADGroupSID
	}

	allocation := &namespaceAllocation{
		identity:         identity,
		supplementalGIDs: make(map[uint32]struct{}, len(r.supplementalGIDs[namespace])),
	}
	for gid := range r.supplementalGIDs[namespace] {
		allocation.supplementalGIDs[gid] = struct{}{}
	}
	r.allocations[namespace] = allocation
	return allocation, nil
}

func (r *NamespaceIdentityResolver) allocateIDLocked(domain, namespace string, base, maximum uint32, used map[uint32]string) (uint32, error) {
	size := uint64(maximum) - uint64(base) + 1
	sum := sha256.Sum256([]byte(domain + "\x00" + namespace))
	offset := binary.BigEndian.Uint64(sum[:8]) % size
	for probe := uint64(0); probe < size; probe++ {
		candidate := uint32(uint64(base) + (offset+probe)%size)
		if candidate == 0 || candidate < r.cfg.MinAllowedID {
			continue
		}
		if _, taken := used[candidate]; taken {
			continue
		}
		used[candidate] = namespace
		return candidate, nil
	}
	return 0, fmt.Errorf("%w: %s range %d..%d for namespace %q", ErrIdentityRangeExhausted, domain, base, maximum, namespace)
}

func (r *NamespaceIdentityResolver) allocateAuthIDLocked(namespace, base string) (string, error) {
	candidate := base
	for attempt := 0; attempt < 1<<20; attempt++ {
		if owner, taken := r.usedAuthID[candidate]; !taken || owner == namespace {
			if err := validateIdentityString("AuthID", candidate); err != nil {
				return "", err
			}
			r.usedAuthID[candidate] = namespace
			return candidate, nil
		}
		sum := sha256.Sum256([]byte(fmt.Sprintf("authid\x00%s\x00%d", namespace, attempt)))
		candidate = base + ":" + hex.EncodeToString(sum[:4])
	}
	return "", fmt.Errorf("could not allocate a unique AuthID for namespace %q", namespace)
}

// ResolveVolumeMountGroup resolves CSI VOLUME_MOUNT_GROUP for a namespace and
// protocol into an ownership and mount-option plan. An empty volumeMountGroup
// falls back to the namespace's assigned GID. A non-empty value must be a
// strict base-10 uint32 at or above MinAllowedID and must either equal the
// namespace GID or be explicitly listed in AllowedSupplementalGIDs.
func (r *NamespaceIdentityResolver) ResolveVolumeMountGroup(ctx context.Context, namespace, volumeMountGroup string, protocol protocol) (*MountIdentityPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch protocol {
	case protocolNFS, protocolSMB:
	default:
		return nil, fmt.Errorf("unsupported volume protocol %q", protocol)
	}

	identity, supplemental, err := r.resolveIdentity(ctx, namespace)
	if err != nil {
		return nil, err
	}
	effectiveGID := identity.GID
	if volumeMountGroup != "" {
		requested, err := parseVolumeMountGroup(volumeMountGroup, r.cfg.MinAllowedID)
		if err != nil {
			return nil, err
		}
		if requested != identity.GID {
			if _, allowed := supplemental[requested]; !allowed {
				return nil, fmt.Errorf("%w: namespace %q owns GID %d and may not use requested GID %d",
					ErrCrossNamespaceGID, namespace, identity.GID, requested)
			}
		}
		effectiveGID = requested
	}

	mode := identity.DefaultMode
	if mode == "" {
		mode = r.defaultMode
	}
	canonicalMode, err := canonicalizeDirectoryMode(mode, r.cfg.DisallowWorldAccess, r.cfg.AllowLegacyWorldWritable)
	if err != nil {
		return nil, err
	}
	// Runtime reserved-ID defense in depth: a corrupted or externally supplied
	// identity must never produce root/system ownership.
	if err := validateReservedID("UID", identity.UID, r.cfg.MinAllowedID); err != nil {
		return nil, err
	}
	if err := validateReservedID("GID", effectiveGID, r.cfg.MinAllowedID); err != nil {
		return nil, err
	}

	secFlavor := "sys"
	if identity.KerberosPrincipal != "" {
		secFlavor = "krb5p"
	}
	nfsOptions := []string{
		"vers=4.1",
		"sec=" + secFlavor,
		"hard",
		"timeo=600",
		"retrans=2",
		"nodev",
		"nosuid",
	}
	smbOptions := []string{
		fmt.Sprintf("uid=%d", identity.UID),
		fmt.Sprintf("gid=%d", effectiveGID),
		"dir_mode=" + canonicalMode,
		"file_mode=" + DefaultFileMode,
		"vers=3.1.1",
		"nodev",
		"nosuid",
	}

	plan := &MountIdentityPlan{
		Namespace:              namespace,
		UID:                    identity.UID,
		GID:                    effectiveGID,
		DirectoryMode:          canonicalMode,
		FileMode:               DefaultFileMode,
		QumuloIdentity:         buildQumuloIdentity(*identity, effectiveGID),
		NFSSecFlavor:           secFlavor,
		NFSMountOptions:        nfsOptions,
		SMBMountOptions:        smbOptions,
		ApplyOwnershipOnCreate: true,
		TenantIdentity:         *identity,
	}
	return plan, nil
}

func parseVolumeMountGroup(value string, minAllowed uint32) (uint32, error) {
	if value == "" {
		return 0, fmt.Errorf("%w: empty volume mount group", ErrInvalidVolumeMountGroup)
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, fmt.Errorf("%w: %q must be a base-10 uint32 without whitespace or sign", ErrInvalidVolumeMountGroup, value)
		}
	}
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: %q is not a uint32", ErrInvalidVolumeMountGroup, value)
	}
	gid := uint32(parsed)
	if gid == 0 || gid < minAllowed {
		return 0, fmt.Errorf("%w: %w: volume mount group %d is below minimum allowed ID %d",
			ErrInvalidVolumeMountGroup, ErrReservedID, gid, minAllowed)
	}
	return gid, nil
}

func buildQumuloIdentity(identity policy.TenantIdentity, effectiveGID uint32) qumulo.Identity {
	if identity.ADAccountName != "" || identity.ADGroupSID != "" {
		return qumulo.Identity{
			Domain: "ACTIVE_DIRECTORY",
			Name:   identity.ADAccountName,
			SID:    identity.ADGroupSID,
		}
	}
	uid := int(identity.UID)
	gid := int(effectiveGID)
	return qumulo.Identity{
		AuthID: identity.AuthID,
		UID:    &uid,
		GID:    &gid,
	}
}

// CSIDriverFSGroupPolicy returns the CSIDriver fsGroupPolicy value. "File"
// enables kubelet fsGroup/VOLUME_MOUNT_GROUP ownership management; "None" is
// the legacy behavior.
func CSIDriverFSGroupPolicy(enabled bool) string {
	if enabled {
		return "File"
	}
	return "None"
}

// NodeCapabilitiesAdvertisingVolumeMountGroup returns the NodeGetCapabilities
// entries that advertise CSI VOLUME_MOUNT_GROUP support.
func NodeCapabilitiesAdvertisingVolumeMountGroup() []*csi.NodeServiceCapability {
	return []*csi.NodeServiceCapability{
		{
			Type: &csi.NodeServiceCapability_Rpc{
				Rpc: &csi.NodeServiceCapability_RPC{
					Type: csi.NodeServiceCapability_RPC_VOLUME_MOUNT_GROUP,
				},
			},
		},
	}
}

// ExternalIdentityMapping is the Kerberos/AD identity material returned by an
// ExternalIdentityMapper.
type ExternalIdentityMapping struct {
	Namespace         string
	KerberosPrincipal string
	ADDomain          string
	ADAccountName     string
	ADGroupSID        string
	QumuloIdentity    qumulo.Identity
}

// ExternalIdentityMapper maps a Kubernetes namespace to an external
// Kerberos/AD identity.
type ExternalIdentityMapper interface {
	MapNamespace(ctx context.Context, namespace string) (*ExternalIdentityMapping, error)
}

// CachedIdentityMapper is a concurrency-safe, TTL-cached wrapper around an
// ExternalIdentityMapper. When Required is true backend errors fail closed;
// when false they yield a nil mapping so the caller can fall back to local
// namespace identity.
type CachedIdentityMapper struct {
	// Inner is the backend mapper. TTL is the positive cache lifetime.
	// Required makes backend errors fail closed; when false errors yield a nil
	// mapping so callers can fall back to local namespace identity.
	Inner    ExternalIdentityMapper
	TTL      time.Duration
	Required bool

	now func() time.Time

	mu      sync.Mutex
	entries map[string]identityCacheEntry
}

type identityCacheEntry struct {
	mapping *ExternalIdentityMapping
	expires time.Time
}

// NewCachedIdentityMapper wraps inner with a positive TTL cache. A nil inner
// mapper returns an error from MapNamespace when Required is true.
func NewCachedIdentityMapper(inner ExternalIdentityMapper, ttl time.Duration, required bool) *CachedIdentityMapper {
	return &CachedIdentityMapper{
		Inner:    inner,
		TTL:      ttl,
		Required: required,
		now:      time.Now,
		entries:  make(map[string]identityCacheEntry),
	}
}

func (c *CachedIdentityMapper) MapNamespace(ctx context.Context, namespace string) (*ExternalIdentityMapping, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateNamespaceName(namespace); err != nil {
		return nil, err
	}
	clock := c.now
	if clock == nil {
		clock = time.Now
	}

	now := clock()
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]identityCacheEntry)
	}
	if entry, ok := c.entries[namespace]; ok {
		if now.Before(entry.expires) {
			mapping := cloneIdentityMapping(entry.mapping)
			c.mu.Unlock()
			return mapping, nil
		}
		delete(c.entries, namespace)
	}
	c.mu.Unlock()

	if c.Inner == nil {
		return nil, c.mappingError(namespace, fmt.Errorf("external identity mapper is not configured"))
	}
	mapping, err := c.Inner.MapNamespace(ctx, namespace)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if err != nil {
		return nil, c.mappingError(namespace, err)
	}
	if mapping == nil {
		if c.Required {
			return nil, fmt.Errorf("%w for namespace %q: mapper returned no identity", ErrIdentityMappingFailed, namespace)
		}
		return nil, nil
	}
	if err := validateExternalIdentityMapping(namespace, mapping); err != nil {
		return nil, c.mappingError(namespace, err)
	}

	stored := cloneIdentityMapping(mapping)
	c.mu.Lock()
	if c.TTL > 0 {
		c.entries[namespace] = identityCacheEntry{mapping: stored, expires: clock().Add(c.TTL)}
	}
	c.mu.Unlock()
	return cloneIdentityMapping(stored), nil
}

func (c *CachedIdentityMapper) mappingError(namespace string, err error) error {
	if c.Required {
		return fmt.Errorf("%w for namespace %q: %w", ErrIdentityMappingFailed, namespace, err)
	}
	return nil
}

func cloneIdentityMapping(in *ExternalIdentityMapping) *ExternalIdentityMapping {
	if in == nil {
		return nil
	}
	out := *in
	if in.QumuloIdentity.UID != nil {
		uid := *in.QumuloIdentity.UID
		out.QumuloIdentity.UID = &uid
	}
	if in.QumuloIdentity.GID != nil {
		gid := *in.QumuloIdentity.GID
		out.QumuloIdentity.GID = &gid
	}
	return &out
}

// KerberosADMapperConfig configures the built-in Kerberos/Active Directory
// mapping hook.
type KerberosADMapperConfig struct {
	// Realm is the Kerberos realm appended to <prefix><namespace>@<REALM>.
	Realm string
	// Prefix is prepended to the namespace in both account and principal names.
	Prefix string
	// Domain is the AD domain used in <DOMAIN>\<prefix><namespace>.
	Domain string
	// GroupSID optionally pins the AD group SID. When non-empty it must be a
	// strict S-1-5-21-<d>-<d>-<d>-<rid> SID.
	GroupSID string
}

// KerberosADMapper implements ExternalIdentityMapper by formatting
// deterministic Kerberos principals and Active Directory account/group refs.
type KerberosADMapper struct {
	Realm    string
	Prefix   string
	Domain   string
	GroupSID string
}

// NewKerberosADMapper validates cfg and returns a KerberosADMapper.
func NewKerberosADMapper(cfg KerberosADMapperConfig) (*KerberosADMapper, error) {
	m := &KerberosADMapper{
		Realm:    cfg.Realm,
		Prefix:   cfg.Prefix,
		Domain:   cfg.Domain,
		GroupSID: cfg.GroupSID,
	}
	if err := m.validate(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *KerberosADMapper) validate() error {
	if m.Realm == "" || len(m.Realm) > 253 || !realmOrADDomain.MatchString(m.Realm) || strings.Contains(m.Realm, "..") {
		return fmt.Errorf("%w: Kerberos realm %q is invalid", ErrInvalidExternalIdentity, m.Realm)
	}
	if !prefixRE.MatchString(m.Prefix) || len(m.Prefix) > 128 {
		return fmt.Errorf("%w: identity prefix %q contains invalid characters", ErrInvalidExternalIdentity, m.Prefix)
	}
	if m.Domain == "" || len(m.Domain) > 253 || !realmOrADDomain.MatchString(m.Domain) || strings.Contains(m.Domain, "..") {
		return fmt.Errorf("%w: AD domain %q is invalid", ErrInvalidExternalIdentity, m.Domain)
	}
	if m.GroupSID != "" {
		if err := ValidateADGroupSID(m.GroupSID); err != nil {
			return err
		}
	}
	return nil
}

// MapNamespace formats the namespace's Kerberos principal, AD account, and
// Qumulo ACTIVE_DIRECTORY identity. Namespace names are strictly validated as
// Kubernetes DNS labels before any string interpolation.
func (m *KerberosADMapper) MapNamespace(ctx context.Context, namespace string) (*ExternalIdentityMapping, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateNamespaceName(namespace); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("%w: mapper is nil", ErrInvalidExternalIdentity)
	}
	if err := m.validate(); err != nil {
		return nil, err
	}
	account := m.Domain + `\` + m.Prefix + namespace
	principal := m.Prefix + namespace + "@" + m.Realm
	return &ExternalIdentityMapping{
		Namespace:         namespace,
		KerberosPrincipal: principal,
		ADDomain:          m.Domain,
		ADAccountName:     account,
		ADGroupSID:        m.GroupSID,
		QumuloIdentity: qumulo.Identity{
			Domain: "ACTIVE_DIRECTORY",
			Name:   account,
			SID:    m.GroupSID,
		},
	}, nil
}
