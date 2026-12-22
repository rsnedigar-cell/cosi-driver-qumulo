package csidriver

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// Sentinel errors returned by the namespace identity and identity mapping
// helpers. Callers should compare with errors.Is.
var (
	ErrReservedID                  = errors.New("csidriver: reserved UID/GID")
	ErrInvalidIdentityMode         = errors.New("csidriver: invalid directory mode")
	ErrWorldWritableMode           = errors.New("csidriver: world-writable directory mode is not allowed")
	ErrWorldAccessMode             = errors.New("csidriver: world-accessible directory mode is not allowed")
	ErrCrossNamespaceGID           = errors.New("csidriver: cross-namespace GID is not allowed")
	ErrInvalidNamespaceName        = errors.New("csidriver: invalid Kubernetes namespace name")
	ErrInvalidNamespaceUID         = errors.New("csidriver: invalid Kubernetes namespace UID")
	ErrInvalidVolumeMountGroup     = errors.New("csidriver: invalid volume mount group")
	ErrInvalidExternalIdentity     = errors.New("csidriver: invalid external identity mapping")
	ErrInvalidADSID                = errors.New("csidriver: invalid Active Directory SID")
	ErrIdentityMappingFailed       = errors.New("csidriver: external identity mapping failed")
	ErrIdentityMappingStale        = errors.New("csidriver: stale external identity mapping")
	ErrIdentityRangeExhausted      = errors.New("csidriver: namespace identity ID range exhausted")
	ErrNamespaceUIDRequired        = errors.New("csidriver: Kubernetes namespace UID is required")
	ErrNamespaceRetired            = errors.New("csidriver: namespace identity is retired but not reclaimed")
	ErrAuthIDInvalid               = errors.New("csidriver: AuthID is not a canonical Core local identity")
	ErrAuthIDUnavailable           = errors.New("csidriver: canonical Core AuthID could not be provisioned")
	ErrADTrusteeConflict           = errors.New("csidriver: AD trustee is already assigned to another namespace")
	ErrNFSKerberosRequired         = errors.New("csidriver: NFS requires an authenticated Kerberos identity (sec=krb5p)")
	ErrInsecureNFSIdentity         = errors.New("csidriver: AUTH_SYS is not allowed for this isolated NFS workload")
	ErrMountPlanMismatch           = errors.New("csidriver: mount identity plan does not match the authoritative namespace identity")
	ErrIdentityRegistryCorrupt     = errors.New("csidriver: namespace identity registry is corrupt")
	ErrIdentityRegistryUnavailable = errors.New("csidriver: namespace identity registry is unavailable")
)

const (
	// DefaultMinAllowedID protects root (0) and system service IDs.
	DefaultMinAllowedID uint32 = 1000

	DefaultNamespaceBaseUID uint32 = 100000
	DefaultNamespaceMaxUID  uint32 = 199999
	DefaultNamespaceBaseGID uint32 = 100000
	DefaultNamespaceMaxGID  uint32 = 199999

	// Driver-managed fallback Core local AuthID range. Production deployments
	// should provide a CoreIdentityProvisioner so namespaces receive an actual
	// Core user's immutable canonical AuthID; these values are still canonical
	// decimal AuthIDs and are persisted/reserved transactionally.
	DefaultNamespaceAuthIDBase uint64 = 1 << 40
	DefaultNamespaceAuthIDMax  uint64 = (1 << 40) + (1 << 24) - 1

	// DefaultDirectoryMode is group-readable/writable and owner-only writable.
	// SetGIDDirectoryMode enables group inheritance on newly created children.
	DefaultDirectoryMode = "0770"
	SetGIDDirectoryMode  = "2770"
	DefaultFileMode      = "0660"

	namespaceRegistryStateActive  = "active"
	namespaceRegistryStateRetired = "retired"

	namespaceRegistryFileVersion = 1
	legacyNamespaceUIDPrefix     = "legacy-name:"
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
	ADGroupName             string
	ADGroupSID              string
	ADUserSID               string
}

// SharedGroupPolicy explicitly authorizes a supplemental GID to overlap a GID
// reserved by another namespace (or a primary GID owned by an explicitly named
// peer). Members are identified by namespace name or Kubernetes namespace UID.
type SharedGroupPolicy struct {
	GID           uint32
	Namespaces    []string
	NamespaceUIDs []string
}

// SharedADTrusteePolicy explicitly authorizes one AD user/group trustee to be
// shared between the listed namespaces. A static trustee is rejected for every
// other configuration.
type SharedADTrusteePolicy struct {
	Domain        string
	Name          string
	SID           string
	Namespaces    []string
	NamespaceUIDs []string
}

// AuthSysWorkloadRequest is supplied when admitting a workload onto an
// explicitly supported AUTH_SYS NFS class.
type AuthSysWorkloadRequest struct {
	Namespace        string
	NamespaceUID     string
	ClientAddress    string
	VolumeMountGroup string
}

// AuthSysAdmission optionally performs deployment-specific admission checks
// (for example verifying the pod is pinned to a dedicated trusted node pool)
// in addition to the built-in client segregation and namespace ID checks.
type AuthSysAdmission interface {
	AdmitAuthSysWorkload(ctx context.Context, req AuthSysWorkloadRequest) error
}

// NFSIsolationVerifier verifies that the server-side NFS export policy rejects
// AUTH_SYS on the access path for an isolated namespace.
type NFSIsolationVerifier interface {
	VerifyNFSRejectsAuthSys(ctx context.Context, namespace, namespaceUID string) error
}

// ADIdentityVerifier resolves a canonical AD trustee name to its SID so the
// resolver can prove the declared name and SID agree.
type ADIdentityVerifier interface {
	ResolveIdentitySID(ctx context.Context, domain, name string) (string, error)
}

// CoreIdentityRequest describes the namespace identity to resolve or provision
// as a Core local user. AuthID is set only when pinned by configuration.
type CoreIdentityRequest struct {
	ClusterID         string
	Namespace         string
	NamespaceUID      string
	UID               uint32
	GID               uint32
	AuthID            string
	KerberosPrincipal string
	ADDomain          string
	ADAccountName     string
	ADGroupName       string
	ADGroupSID        string
}

// CoreIdentityProvisioner resolves or provisions an actual Core local user and
// returns its canonical immutable AuthID plus POSIX ownership. The resolver
// verifies the returned identity (canonical AuthID, UID/GID match, no external
// domain/SID mixing) before persisting it in the durable registry.
type CoreIdentityProvisioner interface {
	EnsureNamespaceIdentity(ctx context.Context, req CoreIdentityRequest) (*qumulo.Identity, error)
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

	// ClusterID scopes durable allocation records to one Qumulo cluster.
	// Empty selects "default".
	ClusterID string

	// Registry is the shared durable allocation registry. All replicas serving
	// the same cluster must share one registry (for example a FileIdentityRegistry
	// on shared storage or a Kubernetes-backed implementation). A nil registry
	// creates a process-local MemoryIdentityRegistry.
	Registry NamespaceIdentityRegistry

	// NamespaceUIDs optionally maps namespace names to Kubernetes UIDs for
	// callers using the legacy name-only ResolveNamespace API. New callers must
	// use ResolveNamespaceWithUID / ResolveVolumeMountGroupWithUID so namespace
	// deletion and recreation cannot inherit an old identity.
	NamespaceUIDs map[string]string

	// SharedGroups explicitly authorizes supplemental GID overlaps.
	SharedGroups []SharedGroupPolicy
	// SharedADTrustees explicitly authorizes shared AD trustees.
	SharedADTrustees []SharedADTrusteePolicy

	// ADVerifier resolves declared AD names to SIDs. When an AD group/user SID
	// is declared, a verifier is required and must return the same SID.
	ADVerifier ADIdentityVerifier

	// IdentityProvisioner resolves or provisions the canonical Core local user
	// and its immutable AuthID. When nil, the resolver allocates a deterministic
	// canonical decimal AuthID reserved in the registry but marks the plan
	// AuthIDProvisioned=false. When RequireCoreProvisioner is true a missing
	// provisioner fails closed.
	IdentityProvisioner    CoreIdentityProvisioner
	RequireCoreProvisioner bool

	// AllowAuthSys opts into the explicitly supported AUTH_SYS NFS class.
	// It is disabled by default; all isolated NFS mounts require sec=krb5p.
	AllowAuthSys          bool
	AuthSysNamespaces     []string
	AuthSysNamespaceUIDs  []string
	AuthSysTrustedClients []string
	AuthSysAdmission      AuthSysAdmission
	// NFSIsolationVerifier verifies server-side NFS exports reject AUTH_SYS.
	NFSIsolationVerifier NFSIsolationVerifier
}

// MountIdentityPlan is the node-side ownership and mount-option plan for a
// CSI volume. It is safe to persist or use concurrently because all fields
// are values or freshly allocated slices.
type MountIdentityPlan struct {
	Namespace              string
	NamespaceUID           string
	ClusterID              string
	VolumeID               string
	UID                    uint32
	GID                    uint32
	DirectoryMode          string
	FileMode               string
	QumuloIdentity         qumulo.Identity
	ADUser                 qumulo.Identity
	ADGroup                qumulo.Identity
	SMBTrustee             qumulo.Identity
	NFSSecFlavor           string
	NFSMountOptions        []string
	SMBMountOptions        []string
	ApplyOwnershipOnCreate bool
	AuthIDProvisioned      bool
	RequestedMountGroup    string
	AuthSysAuthorized      bool
	AuthSysTrustedClients  []string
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

// ValidateMountIdentityPlan verifies internal consistency of a plan before a
// node uses it. In particular it refuses an unauthenticated AUTH_SYS NFS plan
// and any owner/group or AuthID substitution.
func (p MountIdentityPlan) ValidateMountIdentityPlan(protocol protocol) error {
	if err := validateNamespaceName(p.Namespace); err != nil {
		return err
	}
	if err := validateNamespaceUID(p.NamespaceUID); err != nil {
		return err
	}
	if err := validateReservedID("plan UID", p.UID, DefaultMinAllowedID); err != nil {
		return err
	}
	if err := validateReservedID("plan GID", p.GID, DefaultMinAllowedID); err != nil {
		return err
	}
	if p.RequestedMountGroup != "" {
		requested, err := parseVolumeMountGroup(p.RequestedMountGroup, DefaultMinAllowedID)
		if err != nil {
			return err
		}
		if requested != p.GID {
			return fmt.Errorf("%w: requested mount group %d does not match plan GID %d", ErrCrossNamespaceGID, requested, p.GID)
		}
	}
	if p.DirectoryMode == "" {
		return fmt.Errorf("%w: plan directory mode is empty", ErrInvalidIdentityMode)
	}
	if canonical, err := canonicalizeDirectoryMode(p.DirectoryMode, false, false); err != nil {
		return err
	} else if canonical != p.DirectoryMode {
		return fmt.Errorf("%w: non-canonical plan directory mode %q", ErrInvalidIdentityMode, p.DirectoryMode)
	}
	if p.QumuloIdentity.AuthID != p.TenantIdentity.AuthID {
		return fmt.Errorf("%w: Qumulo AuthID does not match tenant AuthID", ErrMountPlanMismatch)
	}
	if err := validateCanonicalAuthID(p.QumuloIdentity.AuthID); err != nil {
		return err
	}
	if p.QumuloIdentity.UID == nil || uint32(*p.QumuloIdentity.UID) != p.UID ||
		p.QumuloIdentity.GID == nil || uint32(*p.QumuloIdentity.GID) != p.GID {
		return fmt.Errorf("%w: Qumulo POSIX ownership does not match plan UID/GID", ErrMountPlanMismatch)
	}
	// Never allow buildQumuloIdentity-style user/group mixing.
	if p.QumuloIdentity.Name != "" || p.QumuloIdentity.SID != "" || p.QumuloIdentity.Domain != "" {
		return fmt.Errorf("%w: Qumulo primary identity mixes external user/group fields", ErrMountPlanMismatch)
	}
	if p.ADGroup.SID != "" && p.ADGroup.SID == p.ADUser.SID && p.ADUser.SID != "" {
		return fmt.Errorf("%w: AD user and group identities are not separate", ErrADTrusteeConflict)
	}
	if p.ADGroup.Name != "" && p.ADUser.Name != "" && strings.EqualFold(p.ADGroup.Name, p.ADUser.Name) {
		return fmt.Errorf("%w: AD user and group names are not separate", ErrADTrusteeConflict)
	}
	if protocol == protocolNFS {
		switch p.NFSSecFlavor {
		case "krb5p":
			if !hasString(p.NFSMountOptions, "sec=krb5p") {
				return fmt.Errorf("%w: Kerberos NFS plan missing sec=krb5p", ErrNFSKerberosRequired)
			}
		case "sys":
			if !p.AuthSysAuthorized {
				return fmt.Errorf("%w: AUTH_SYS NFS plan is not authorized", ErrInsecureNFSIdentity)
			}
			if len(p.AuthSysTrustedClients) == 0 {
				return fmt.Errorf("%w: AUTH_SYS plan has no trusted client segregation", ErrInsecureNFSIdentity)
			}
			if p.GID != p.TenantIdentity.GID {
				return fmt.Errorf("%w: AUTH_SYS cannot use a shared supplemental GID", ErrInsecureNFSIdentity)
			}
		default:
			return fmt.Errorf("%w: NFS plan sec flavor %q is not authenticated", ErrNFSKerberosRequired, p.NFSSecFlavor)
		}
	}
	return nil
}

// NamespaceIdentityRecord is one transactional durable allocation keyed by
// ClusterID + NamespaceUID. Retired records remain in the registry and keep
// every ID, AuthID, and AD trustee reserved until explicitly reclaimed.
type NamespaceIdentityRecord struct {
	ClusterID         string   `json:"cluster_id"`
	NamespaceUID      string   `json:"namespace_uid"`
	Namespace         string   `json:"namespace"`
	UID               uint32   `json:"uid"`
	GID               uint32   `json:"gid"`
	AuthID            string   `json:"auth_id"`
	AuthIDProvisioned bool     `json:"auth_id_provisioned,omitempty"`
	SupplementalGIDs  []uint32 `json:"supplemental_gids,omitempty"`
	DefaultMode       string   `json:"default_mode,omitempty"`
	KerberosPrincipal string   `json:"kerberos_principal,omitempty"`
	ADDomain          string   `json:"ad_domain,omitempty"`
	ADAccountName     string   `json:"ad_account_name,omitempty"`
	ADUserSID         string   `json:"ad_user_sid,omitempty"`
	ADGroupName       string   `json:"ad_group_name,omitempty"`
	ADGroupSID        string   `json:"ad_group_sid,omitempty"`
	State             string   `json:"state"`
	Revision          uint64   `json:"revision"`
}

func cloneNamespaceIdentityRecord(in NamespaceIdentityRecord) NamespaceIdentityRecord {
	out := in
	if in.SupplementalGIDs != nil {
		out.SupplementalGIDs = append([]uint32(nil), in.SupplementalGIDs...)
	}
	return out
}

// NamespaceIdentityTx is a transactional working copy scoped to one cluster.
// Put/Delete changes are committed atomically only if the Transact callback
// returns nil.
type NamespaceIdentityTx interface {
	Get(namespaceUID string) (NamespaceIdentityRecord, bool)
	List() []NamespaceIdentityRecord
	Put(record NamespaceIdentityRecord) error
	Delete(namespaceUID string) error
}

// NamespaceIdentityRegistry is a shared transactional allocation registry.
// Implementations must serialize transactions for the same cluster across
// replicas and must not persist changes from a failed transaction.
type NamespaceIdentityRegistry interface {
	Transact(ctx context.Context, cluster string, fn func(NamespaceIdentityTx) error) error
}

type namespaceRegistryTx struct {
	cluster string
	records map[string]NamespaceIdentityRecord
	dirty   bool
}

func newNamespaceRegistryTx(cluster string, records map[string]NamespaceIdentityRecord) *namespaceRegistryTx {
	out := make(map[string]NamespaceIdentityRecord, len(records))
	for uid, rec := range records {
		out[uid] = cloneNamespaceIdentityRecord(rec)
	}
	return &namespaceRegistryTx{cluster: cluster, records: out}
}

func (t *namespaceRegistryTx) Get(namespaceUID string) (NamespaceIdentityRecord, bool) {
	rec, ok := t.records[namespaceUID]
	if !ok {
		return NamespaceIdentityRecord{}, false
	}
	return cloneNamespaceIdentityRecord(rec), true
}

func (t *namespaceRegistryTx) List() []NamespaceIdentityRecord {
	keys := make([]string, 0, len(t.records))
	for uid := range t.records {
		keys = append(keys, uid)
	}
	sort.Strings(keys)
	out := make([]NamespaceIdentityRecord, 0, len(keys))
	for _, uid := range keys {
		out = append(out, cloneNamespaceIdentityRecord(t.records[uid]))
	}
	return out
}

func (t *namespaceRegistryTx) Put(record NamespaceIdentityRecord) error {
	if err := validateNamespaceUID(record.NamespaceUID); err != nil {
		return err
	}
	if record.ClusterID == "" {
		record.ClusterID = t.cluster
	}
	if record.ClusterID != t.cluster {
		return fmt.Errorf("%w: record cluster %q does not match transaction cluster %q", ErrIdentityRegistryCorrupt, record.ClusterID, t.cluster)
	}
	if record.State != namespaceRegistryStateActive && record.State != namespaceRegistryStateRetired {
		return fmt.Errorf("%w: record state %q is invalid", ErrIdentityRegistryCorrupt, record.State)
	}
	t.records[record.NamespaceUID] = cloneNamespaceIdentityRecord(record)
	t.dirty = true
	return nil
}

func (t *namespaceRegistryTx) Delete(namespaceUID string) error {
	if _, ok := t.records[namespaceUID]; !ok {
		return fmt.Errorf("%w: namespace UID %q is not allocated", ErrNamespaceRetired, namespaceUID)
	}
	delete(t.records, namespaceUID)
	t.dirty = true
	return nil
}

// MemoryIdentityRegistry is a concurrency-safe transactional registry shared
// by all resolvers passed to it. It is process-local; use FileIdentityRegistry
// or another durable implementation for replicas/restarts.
type MemoryIdentityRegistry struct {
	mu       sync.Mutex
	clusters map[string]map[string]NamespaceIdentityRecord
}

// NewMemoryIdentityRegistry returns an empty in-memory transactional registry.
func NewMemoryIdentityRegistry() *MemoryIdentityRegistry {
	return &MemoryIdentityRegistry{clusters: make(map[string]map[string]NamespaceIdentityRecord)}
}

func (m *MemoryIdentityRegistry) Transact(ctx context.Context, cluster string, fn func(NamespaceIdentityTx) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if fn == nil {
		return fmt.Errorf("%w: nil transaction callback", ErrIdentityRegistryUnavailable)
	}
	if err := validateClusterID(cluster); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clusters == nil {
		m.clusters = make(map[string]map[string]NamespaceIdentityRecord)
	}
	tx := newNamespaceRegistryTx(cluster, m.clusters[cluster])
	if err := fn(tx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if tx.dirty {
		m.clusters[cluster] = tx.records
	}
	return nil
}

// FileIdentityRegistry is a durable transactional registry backed by an
// atomically replaced JSON file. A lock file guards read-modify-write
// transactions across processes sharing the same path. No credentials or
// secrets are stored, only numeric identity bindings and namespace metadata.
type FileIdentityRegistry struct {
	path string
	mu   sync.Mutex
}

type namespaceRegistryFile struct {
	Version  int                                           `json:"version"`
	Clusters map[string]map[string]NamespaceIdentityRecord `json:"clusters"`
}

// NewFileIdentityRegistry validates path and returns a durable registry.
func NewFileIdentityRegistry(path string) (*FileIdentityRegistry, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("%w: registry path is required", ErrIdentityRegistryUnavailable)
	}
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		abs, err := filepath.Abs(clean)
		if err != nil {
			return nil, fmt.Errorf("%w: resolve registry path: %v", ErrIdentityRegistryUnavailable, err)
		}
		clean = abs
	}
	return &FileIdentityRegistry{path: clean}, nil
}

func (f *FileIdentityRegistry) Transact(ctx context.Context, cluster string, fn func(NamespaceIdentityTx) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if fn == nil {
		return fmt.Errorf("%w: nil transaction callback", ErrIdentityRegistryUnavailable)
	}
	if err := validateClusterID(cluster); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	dir := filepath.Dir(f.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("%w: create registry directory: %v", ErrIdentityRegistryUnavailable, err)
	}
	lock, err := os.OpenFile(f.path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("%w: open registry lock: %v", ErrIdentityRegistryUnavailable, err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("%w: lock registry: %v", ErrIdentityRegistryUnavailable, err)
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }()
	if err := ctx.Err(); err != nil {
		return err
	}

	payload := namespaceRegistryFile{
		Version:  namespaceRegistryFileVersion,
		Clusters: make(map[string]map[string]NamespaceIdentityRecord),
	}
	raw, err := os.ReadFile(f.path)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("%w: read registry: %v", ErrIdentityRegistryUnavailable, err)
		}
	} else if strings.TrimSpace(string(raw)) != "" {
		if err := json.Unmarshal(raw, &payload); err != nil {
			return fmt.Errorf("%w: decode registry: %v", ErrIdentityRegistryCorrupt, err)
		}
		if payload.Version != namespaceRegistryFileVersion {
			return fmt.Errorf("%w: unsupported registry version %d", ErrIdentityRegistryCorrupt, payload.Version)
		}
		if payload.Clusters == nil {
			payload.Clusters = make(map[string]map[string]NamespaceIdentityRecord)
		}
		for uid, rec := range payload.Clusters[cluster] {
			if rec.NamespaceUID != uid {
				return fmt.Errorf("%w: registry key %q does not match record namespace UID %q", ErrIdentityRegistryCorrupt, uid, rec.NamespaceUID)
			}
		}
	}

	tx := newNamespaceRegistryTx(cluster, payload.Clusters[cluster])
	if err := fn(tx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !tx.dirty {
		return nil
	}
	payload.Clusters[cluster] = tx.records
	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("%w: encode registry: %v", ErrIdentityRegistryUnavailable, err)
	}
	encoded = append(encoded, '\n')
	tmp, err := os.CreateTemp(dir, ".namespace-identity-*.tmp")
	if err != nil {
		return fmt.Errorf("%w: create registry temp file: %v", ErrIdentityRegistryUnavailable, err)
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
		return fmt.Errorf("%w: chmod registry temp file: %v", ErrIdentityRegistryUnavailable, err)
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: write registry temp file: %v", ErrIdentityRegistryUnavailable, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: sync registry temp file: %v", ErrIdentityRegistryUnavailable, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("%w: close registry temp file: %v", ErrIdentityRegistryUnavailable, err)
	}
	if err := os.Rename(tmpName, f.path); err != nil {
		return fmt.Errorf("%w: replace registry: %v", ErrIdentityRegistryUnavailable, err)
	}
	cleanup = false
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// NamespaceIdentityResolver deterministically allocates isolated POSIX and
// Qumulo identities per Kubernetes namespace UID. It is safe for concurrent use
// and coordinates through the configured transactional registry.
type NamespaceIdentityResolver struct {
	cfg              NamespaceIdentityConfig
	defaultMode      string
	overrides        map[string]NamespaceOverride
	supplementalGIDs map[string]map[uint32]struct{}
	mapper           ExternalIdentityMapper
	registry         NamespaceIdentityRegistry
	clusterID        string

	mu          sync.Mutex
	allocations map[string]*namespaceAllocation
	usedUID     map[uint32]string
	usedGID     map[uint32]string
	usedAuthID  map[string]string
}

type namespaceAllocation struct {
	identity          policy.TenantIdentity
	supplementalGIDs  map[uint32]struct{}
	namespaceUID      string
	clusterID         string
	authIDProvisioned bool
	ADGroupName       string
	ADUserSID         string
}

// NewNamespaceIdentityResolver validates cfg and returns a resolver ready for
// concurrent use.
func NewNamespaceIdentityResolver(cfg NamespaceIdentityConfig) (*NamespaceIdentityResolver, error) {
	normalized, defaultMode, supplemental, err := normalizeNamespaceIdentityConfig(cfg)
	if err != nil {
		return nil, err
	}
	registry := normalized.Registry
	if registry == nil {
		return nil, fmt.Errorf("%w: a durable shared identity registry is required; a nil registry is not silently replaced with process-local memory", ErrIdentityRegistryUnavailable)
	}
	r := &NamespaceIdentityResolver{
		cfg:              normalized,
		defaultMode:      defaultMode,
		overrides:        normalized.Overrides,
		supplementalGIDs: supplemental,
		mapper:           normalized.Mapper,
		registry:         registry,
		clusterID:        normalized.ClusterID,
		allocations:      make(map[string]*namespaceAllocation),
		usedUID:          make(map[uint32]string),
		usedGID:          make(map[uint32]string),
		usedAuthID:       make(map[string]string),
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
	if cfg.MinAllowedID < 1 || cfg.MinAllowedID >= math.MaxUint32 {
		return cfg, "", nil, fmt.Errorf("%w: MinAllowedID %d is invalid", ErrReservedID, cfg.MinAllowedID)
	}
	if err := validateRange("UID", cfg.BaseUID, cfg.MaxUID, cfg.MinAllowedID); err != nil {
		return cfg, "", nil, err
	}
	if err := validateRange("GID", cfg.BaseGID, cfg.MaxGID, cfg.MinAllowedID); err != nil {
		return cfg, "", nil, err
	}
	if strings.TrimSpace(cfg.ClusterID) == "" {
		cfg.ClusterID = "default"
	}
	if err := validateClusterID(cfg.ClusterID); err != nil {
		return cfg, "", nil, err
	}
	if cfg.RequireCoreProvisioner && cfg.IdentityProvisioner == nil {
		return cfg, "", nil, fmt.Errorf("%w: RequireCoreProvisioner requires IdentityProvisioner", ErrAuthIDUnavailable)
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
			if err := validateCanonicalAuthID(override.AuthID); err != nil {
				return cfg, "", nil, fmt.Errorf("namespace %q: %w", namespace, err)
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
			{"ADGroupName", override.ADGroupName},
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
			if override.ADGroupName == "" {
				return cfg, "", nil, fmt.Errorf("namespace %q: %w: ADGroupSID requires ADGroupName for verification", namespace, ErrInvalidExternalIdentity)
			}
		}
		if override.ADUserSID != "" {
			if err := ValidateADGroupSID(override.ADUserSID); err != nil {
				return cfg, "", nil, fmt.Errorf("namespace %q: %w", namespace, err)
			}
			if override.ADAccountName == "" {
				return cfg, "", nil, fmt.Errorf("namespace %q: %w: ADUserSID requires ADAccountName for verification", namespace, ErrInvalidExternalIdentity)
			}
		}
		if override.ADAccountName != "" && override.ADGroupName != "" && strings.EqualFold(override.ADAccountName, override.ADGroupName) {
			return cfg, "", nil, fmt.Errorf("namespace %q: %w: AD user and group names must be distinct", namespace, ErrInvalidExternalIdentity)
		}
		if override.ADUserSID != "" && override.ADGroupSID != "" && strings.EqualFold(override.ADUserSID, override.ADGroupSID) {
			return cfg, "", nil, fmt.Errorf("namespace %q: %w: AD user and group SIDs must be distinct", namespace, ErrInvalidExternalIdentity)
		}

		gidSet := make(map[uint32]struct{}, len(override.AllowedSupplementalGIDs))
		for _, gid := range override.AllowedSupplementalGIDs {
			if err := validateReservedID("supplemental GID", gid, cfg.MinAllowedID); err != nil {
				return cfg, "", nil, fmt.Errorf("namespace %q: %w", namespace, err)
			}
			gidSet[gid] = struct{}{}
		}
		canonicalGIDs := make([]uint32, 0, len(gidSet))
		for gid := range gidSet {
			canonicalGIDs = append(canonicalGIDs, gid)
		}
		sort.Slice(canonicalGIDs, func(i, j int) bool { return canonicalGIDs[i] < canonicalGIDs[j] })
		override.AllowedSupplementalGIDs = canonicalGIDs
		overrides[namespace] = override
		supplemental[namespace] = gidSet
	}
	cfg.Overrides = overrides

	if err := validateNamespaceUIDMap(cfg.NamespaceUIDs); err != nil {
		return cfg, "", nil, err
	}
	if err := validateSharedGroupPolicies(cfg.SharedGroups, cfg.MinAllowedID); err != nil {
		return cfg, "", nil, err
	}
	if err := validateSharedADPolicies(cfg.SharedADTrustees); err != nil {
		return cfg, "", nil, err
	}
	if err := validateAuthSysConfig(cfg); err != nil {
		return cfg, "", nil, err
	}
	return cfg, canonicalDefault, supplemental, nil
}

func validateClusterID(cluster string) error {
	if cluster == "" || len(cluster) > 253 || strings.TrimSpace(cluster) != cluster {
		return fmt.Errorf("%w: cluster ID %q is invalid", ErrInvalidExternalIdentity, cluster)
	}
	for _, r := range cluster {
		if r <= 0x20 || r == 0x7f || r == '/' || r == '\\' || r == 0 {
			return fmt.Errorf("%w: cluster ID %q contains an invalid character", ErrInvalidExternalIdentity, cluster)
		}
	}
	return nil
}

func validateNamespaceUIDMap(m map[string]string) error {
	for namespace, uid := range m {
		if err := validateNamespaceName(namespace); err != nil {
			return err
		}
		if err := validateNamespaceUID(uid); err != nil {
			return fmt.Errorf("namespace %q: %w", namespace, err)
		}
	}
	return nil
}

func validateSharedGroupPolicies(policies []SharedGroupPolicy, minAllowed uint32) error {
	seen := make(map[uint32]struct{}, len(policies))
	for i, p := range policies {
		if err := validateReservedID("shared group GID", p.GID, minAllowed); err != nil {
			return fmt.Errorf("shared group policy %d: %w", i, err)
		}
		if _, dup := seen[p.GID]; dup {
			return fmt.Errorf("shared group policy %d: duplicate GID %d policy", i, p.GID)
		}
		seen[p.GID] = struct{}{}
		if len(p.Namespaces)+len(p.NamespaceUIDs) < 2 {
			return fmt.Errorf("shared group policy %d: at least two authorized namespaces are required", i)
		}
		for _, ns := range p.Namespaces {
			if err := validateNamespaceName(ns); err != nil {
				return fmt.Errorf("shared group policy %d: %w", i, err)
			}
		}
		for _, uid := range p.NamespaceUIDs {
			if err := validateNamespaceUID(uid); err != nil {
				return fmt.Errorf("shared group policy %d: %w", i, err)
			}
		}
	}
	return nil
}

func validateSharedADPolicies(policies []SharedADTrusteePolicy) error {
	for i, p := range policies {
		if p.Domain == "" || len(p.Domain) > 253 || !realmOrADDomain.MatchString(p.Domain) || strings.Contains(p.Domain, "..") {
			return fmt.Errorf("shared AD trustee policy %d: AD domain %q is invalid", i, p.Domain)
		}
		if p.Name == "" && p.SID == "" {
			return fmt.Errorf("shared AD trustee policy %d: one of Name or SID is required", i)
		}
		if p.Name != "" {
			if err := validateIdentityString("shared AD trustee name", p.Name); err != nil {
				return fmt.Errorf("shared AD trustee policy %d: %w", i, err)
			}
		}
		if p.SID != "" {
			if err := ValidateADGroupSID(p.SID); err != nil {
				return fmt.Errorf("shared AD trustee policy %d: %w", i, err)
			}
		}
		if len(p.Namespaces)+len(p.NamespaceUIDs) < 2 {
			return fmt.Errorf("shared AD trustee policy %d: at least two authorized namespaces are required", i)
		}
		for _, ns := range p.Namespaces {
			if err := validateNamespaceName(ns); err != nil {
				return fmt.Errorf("shared AD trustee policy %d: %w", i, err)
			}
		}
		for _, uid := range p.NamespaceUIDs {
			if err := validateNamespaceUID(uid); err != nil {
				return fmt.Errorf("shared AD trustee policy %d: %w", i, err)
			}
		}
	}
	return nil
}

func validateAuthSysConfig(cfg NamespaceIdentityConfig) error {
	if !cfg.AllowAuthSys {
		if len(cfg.AuthSysNamespaces) > 0 || len(cfg.AuthSysNamespaceUIDs) > 0 || len(cfg.AuthSysTrustedClients) > 0 || cfg.AuthSysAdmission != nil {
			return fmt.Errorf("%w: AUTH_SYS options require AllowAuthSys=true", ErrInsecureNFSIdentity)
		}
		return nil
	}
	if len(cfg.AuthSysNamespaces) == 0 && len(cfg.AuthSysNamespaceUIDs) == 0 {
		return fmt.Errorf("%w: AUTH_SYS requires an explicit namespace allowlist", ErrInsecureNFSIdentity)
	}
	for _, ns := range cfg.AuthSysNamespaces {
		if err := validateNamespaceName(ns); err != nil {
			return fmt.Errorf("AUTH_SYS allowlist: %w", err)
		}
	}
	for _, uid := range cfg.AuthSysNamespaceUIDs {
		if err := validateNamespaceUID(uid); err != nil {
			return fmt.Errorf("AUTH_SYS allowlist: %w", err)
		}
	}
	if len(cfg.AuthSysTrustedClients) == 0 {
		return fmt.Errorf("%w: AUTH_SYS requires explicit trusted client segregation", ErrInsecureNFSIdentity)
	}
	seen := make(map[string]struct{}, len(cfg.AuthSysTrustedClients))
	for _, c := range cfg.AuthSysTrustedClients {
		canonical, err := validateTrustedClient(c)
		if err != nil {
			return fmt.Errorf("%w: AUTH_SYS trusted client %q: %v", ErrInsecureNFSIdentity, c, err)
		}
		if _, dup := seen[canonical]; dup {
			return fmt.Errorf("%w: duplicate AUTH_SYS trusted client %q", ErrInsecureNFSIdentity, c)
		}
		seen[canonical] = struct{}{}
	}
	return nil
}

func validateTrustedClient(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || value == "*" {
		return "", fmt.Errorf("trusted client must be an explicit IP or CIDR")
	}
	if strings.Contains(value, "/") {
		ip, ipNet, err := net.ParseCIDR(value)
		if err != nil || ip == nil || ipNet == nil {
			return "", fmt.Errorf("invalid CIDR")
		}
		ones, bits := ipNet.Mask.Size()
		if ones == 0 || bits == 0 || ip.IsUnspecified() {
			return "", fmt.Errorf("trusted client CIDR must not cover all addresses")
		}
		if !ip.Equal(ipNet.IP) {
			return "", fmt.Errorf("CIDR must be in canonical network form")
		}
		return ipNet.String(), nil
	}
	ip := net.ParseIP(value)
	if ip == nil || ip.IsUnspecified() {
		return "", fmt.Errorf("invalid IP address")
	}
	return ip.String(), nil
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
	if id == math.MaxUint32 {
		return fmt.Errorf("%w: %s %d is the all-ones unchanged-ID sentinel", ErrReservedID, kind, id)
	}
	if id < minAllowed {
		return fmt.Errorf("%w: %s %d is below minimum allowed ID %d", ErrReservedID, kind, id, minAllowed)
	}
	return nil
}

func validateCanonicalAuthID(value string) error {
	if value == "" {
		return fmt.Errorf("%w: empty AuthID", ErrAuthIDInvalid)
	}
	if err := validateIdentityString("AuthID", value); err != nil {
		return fmt.Errorf("%w: %v", ErrAuthIDInvalid, err)
	}
	if len(value) > 1 && value[0] == '0' {
		return fmt.Errorf("%w: AuthID %q has a leading zero", ErrAuthIDInvalid, value)
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return fmt.Errorf("%w: AuthID %q is not a canonical decimal Core local identity", ErrAuthIDInvalid, value)
		}
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil || parsed == 0 {
		return fmt.Errorf("%w: AuthID %q is not a positive uint64 Core local identity", ErrAuthIDInvalid, value)
	}
	return nil
}

func validateNamespaceUID(uid string) error {
	if uid == "" || len(uid) > 128 || strings.TrimSpace(uid) != uid {
		return fmt.Errorf("%w: %q must be a non-empty Kubernetes UID", ErrInvalidNamespaceUID, uid)
	}
	for _, r := range uid {
		if r <= 0x20 || r == 0x7f || r == 0 || r == '*' || r == '?' {
			return fmt.Errorf("%w: %q contains an invalid character", ErrInvalidNamespaceUID, uid)
		}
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

func legacyNamespaceUID(namespace string) string {
	return legacyNamespaceUIDPrefix + namespace
}

func (r *NamespaceIdentityResolver) namespaceUIDForName(namespace string) string {
	if uid := r.cfg.NamespaceUIDs[namespace]; uid != "" {
		return uid
	}
	return legacyNamespaceUID(namespace)
}

// allocateIDLocked preserves the legacy helper contract for package tests: it
// finds a candidate without touching used until one is available, then reserves
// only that candidate.
func (r *NamespaceIdentityResolver) allocateIDLocked(domain, namespace string, base, maximum uint32, used map[uint32]string) (uint32, error) {
	reserved := make(map[uint32]struct{}, len(used))
	for id := range used {
		reserved[id] = struct{}{}
	}
	candidate, err := findAvailableID(domain, r.clusterID, legacyNamespaceUID(namespace), base, maximum, r.cfg.MinAllowedID, reserved)
	if err != nil {
		return 0, err
	}
	used[candidate] = namespace
	return candidate, nil
}

func (r *NamespaceIdentityResolver) allocateAuthIDLocked(namespace, base string) (string, error) {
	if base != "" {
		if err := validateCanonicalAuthID(base); err == nil {
			if owner, taken := r.usedAuthID[base]; !taken || owner == namespace {
				r.usedAuthID[base] = namespace
				return base, nil
			}
		}
	}
	used := make(map[uint64]struct{}, len(r.usedAuthID))
	for authID := range r.usedAuthID {
		if n, err := strconv.ParseUint(authID, 10, 64); err == nil {
			used[n] = struct{}{}
		}
	}
	candidate, err := findAvailableAuthID(r.clusterID, legacyNamespaceUID(namespace), used)
	if err != nil {
		return "", err
	}
	r.usedAuthID[candidate] = namespace
	return candidate, nil
}

func (r *NamespaceIdentityResolver) resolveAllocationLocked(namespace string) (*namespaceAllocation, error) {
	return r.resolveIdentityDetailed(context.Background(), namespace, legacyNamespaceUID(namespace))
}

// ResolveNamespace returns the deterministic identity for namespace using the
// configured NamespaceUIDs mapping or a legacy name-keyed fallback. New callers
// handling namespace deletion/recreation must use ResolveNamespaceWithUID.
func (r *NamespaceIdentityResolver) ResolveNamespace(ctx context.Context, namespace string) (*policy.TenantIdentity, error) {
	identity, _, err := r.resolveIdentity(ctx, namespace)
	if err != nil {
		return nil, err
	}
	return identity, nil
}

// ResolveNamespaceWithUID resolves the durable identity keyed by the cluster
// and Kubernetes namespace UID. A new namespace incarnation (new UID, even with
// the same name) gets a new allocation; a retired UID fails closed until it is
// explicitly reclaimed.
func (r *NamespaceIdentityResolver) ResolveNamespaceWithUID(ctx context.Context, namespace, namespaceUID string) (*policy.TenantIdentity, error) {
	alloc, err := r.resolveIdentityDetailed(ctx, namespace, namespaceUID)
	if err != nil {
		return nil, err
	}
	identity := alloc.identity
	return &identity, nil
}

// ResolveNamespaceForUID is an alias for ResolveNamespaceWithUID.
func (r *NamespaceIdentityResolver) ResolveNamespaceForUID(ctx context.Context, namespace, namespaceUID string) (*policy.TenantIdentity, error) {
	return r.ResolveNamespaceWithUID(ctx, namespace, namespaceUID)
}

func (r *NamespaceIdentityResolver) resolveIdentity(ctx context.Context, namespace string) (*policy.TenantIdentity, map[uint32]struct{}, error) {
	alloc, err := r.resolveIdentityDetailed(ctx, namespace, r.namespaceUIDForName(namespace))
	if err != nil {
		return nil, nil, err
	}
	identity := alloc.identity
	supplemental := make(map[uint32]struct{}, len(alloc.supplementalGIDs))
	for gid := range alloc.supplementalGIDs {
		supplemental[gid] = struct{}{}
	}
	return &identity, supplemental, nil
}

func (r *NamespaceIdentityResolver) resolveIdentityDetailed(ctx context.Context, namespace, namespaceUID string) (*namespaceAllocation, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateNamespaceName(namespace); err != nil {
		return nil, err
	}
	if namespaceUID == "" {
		return nil, fmt.Errorf("%w: namespace %q has no Kubernetes UID", ErrNamespaceUIDRequired, namespace)
	}
	if err := validateNamespaceUID(namespaceUID); err != nil {
		return nil, err
	}

	var mapping *ExternalIdentityMapping
	if r.mapper != nil {
		var err error
		if uidMapper, ok := r.mapper.(interface {
			MapNamespaceUID(context.Context, string, string) (*ExternalIdentityMapping, error)
		}); ok {
			mapping, err = uidMapper.MapNamespaceUID(ctx, namespace, namespaceUID)
		} else {
			mapping, err = r.mapper.MapNamespace(ctx, namespace)
		}
		if err != nil {
			return nil, fmt.Errorf("resolve external identity for namespace %q: %w", namespace, err)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if mapping != nil {
			if err := validateExternalIdentityMapping(namespace, mapping); err != nil {
				return nil, err
			}
		}
	}

	override, hasOverride := r.overrides[namespace]
	incoming := mergeADFields(override, hasOverride, mapping)
	if err := r.validateAndVerifyADFields(ctx, namespace, &incoming); err != nil {
		return nil, err
	}

	var supplementalDesired []uint32
	if hasOverride {
		supplementalDesired = append([]uint32(nil), override.AllowedSupplementalGIDs...)
	}
	var modeDesired string
	if hasOverride && override.DefaultMode != "" {
		modeDesired = override.DefaultMode
	}

	var result *namespaceAllocation
	err := r.registry.Transact(ctx, r.clusterID, func(tx NamespaceIdentityTx) error {
		existing, exists := tx.Get(namespaceUID)
		if exists {
			if existing.Namespace != namespace {
				return fmt.Errorf("%w: namespace UID %q is already bound to namespace %q", ErrInvalidExternalIdentity, namespaceUID, existing.Namespace)
			}
			if existing.State == namespaceRegistryStateRetired {
				return fmt.Errorf("%w: namespace %q UID %q is retired; reclaim it only after storage and ACLs are gone", ErrNamespaceRetired, namespace, namespaceUID)
			}
			if existing.State != namespaceRegistryStateActive {
				return fmt.Errorf("%w: invalid state %q", ErrIdentityRegistryCorrupt, existing.State)
			}
			updated := cloneNamespaceIdentityRecord(existing)
			if hasOverride {
				updated.SupplementalGIDs = append([]uint32(nil), supplementalDesired...)
			}
			if modeDesired != "" {
				updated.DefaultMode = modeDesired
			}
			if mapping != nil || hasOverrideADFields(override, hasOverride) {
				updated.KerberosPrincipal = incoming.KerberosPrincipal
				updated.ADDomain = incoming.ADDomain
				updated.ADAccountName = incoming.ADAccountName
				updated.ADUserSID = incoming.ADUserSID
				updated.ADGroupName = incoming.ADGroupName
				updated.ADGroupSID = incoming.ADGroupSID
			}
			if err := r.validateAllocationRecord(updated, existing.NamespaceUID); err != nil {
				return err
			}
			if err := validateMappingAgainstRecord(mapping, updated); err != nil {
				return err
			}
			if err := r.validateSupplementalReservations(tx, updated); err != nil {
				return err
			}
			if err := r.validateADCollisions(tx, updated); err != nil {
				return err
			}
			if r.cfg.IdentityProvisioner != nil && !updated.AuthIDProvisioned {
				newAuthID, err := r.provisionAuthID(ctx, updated, updated.AuthID)
				if err != nil {
					return err
				}
				if newAuthID != updated.AuthID {
					if owner, ok := findAuthIDOwner(tx.List(), newAuthID, updated.NamespaceUID); ok {
						return fmt.Errorf("%w: AuthID %q already owned by namespace %q", ErrAuthIDInvalid, newAuthID, owner)
					}
					updated.AuthID = newAuthID
				}
				updated.AuthIDProvisioned = true
			}
			if recordsChanged(existing, updated) {
				updated.Revision = existing.Revision + 1
				if err := tx.Put(updated); err != nil {
					return err
				}
			}
			result = allocationFromRecord(updated)
			return nil
		}

		record := NamespaceIdentityRecord{
			ClusterID:         r.clusterID,
			NamespaceUID:      namespaceUID,
			Namespace:         namespace,
			SupplementalGIDs:  append([]uint32(nil), supplementalDesired...),
			DefaultMode:       r.defaultMode,
			KerberosPrincipal: incoming.KerberosPrincipal,
			ADDomain:          incoming.ADDomain,
			ADAccountName:     incoming.ADAccountName,
			ADUserSID:         incoming.ADUserSID,
			ADGroupName:       incoming.ADGroupName,
			ADGroupSID:        incoming.ADGroupSID,
			State:             namespaceRegistryStateActive,
			Revision:          1,
		}
		if modeDesired != "" {
			record.DefaultMode = modeDesired
		}
		// Validate all reservations and find all IDs before mutating the
		// transaction working copy. Any failure leaves the registry untouched.
		if err := r.validateConfiguredSupplementalConflicts(record); err != nil {
			return err
		}
		if err := r.validateSupplementalReservations(tx, record); err != nil {
			return err
		}
		if err := r.validateADCollisions(tx, record); err != nil {
			return err
		}
		if hasOverride && override.UID != 0 {
			if owner, ok := findUIDOwner(tx.List(), override.UID, namespaceUID); ok {
				return fmt.Errorf("namespace identity collision: UID %d already owned by %q", override.UID, owner)
			}
			for otherNamespace, gids := range r.supplementalGIDs {
				if otherNamespace == namespace {
					continue
				}
				if _, ok := gids[override.GID]; ok && !r.sharedGIDAuthorized(override.GID, namespace, namespaceUID, otherNamespace, r.namespaceUIDForName(otherNamespace)) {
					return fmt.Errorf("%w: GID %d is reserved as a supplemental GID for namespace %q",
						ErrCrossNamespaceGID, override.GID, otherNamespace)
				}
			}
			if owner, ok := findGIDOwner(tx.List(), override.GID, namespaceUID); ok {
				// A primary GID can only collide with another namespace's
				// supplemental reservation when an explicit shared policy
				// authorizes both namespaces and no other namespace owns it as
				// its primary GID.
				allowed := false
				for _, existing := range tx.List() {
					if existing.NamespaceUID == namespaceUID || existing.Namespace != owner {
						continue
					}
					if existing.GID == override.GID {
						return fmt.Errorf("%w: GID %d is already the primary GID of %q", ErrCrossNamespaceGID, override.GID, owner)
					}
					for _, sg := range existing.SupplementalGIDs {
						if sg == override.GID && r.sharedGIDAuthorized(override.GID, namespace, namespaceUID, existing.Namespace, existing.NamespaceUID) {
							allowed = true
						}
					}
				}
				if !allowed {
					return fmt.Errorf("%w: GID %d already owned by %q", ErrCrossNamespaceGID, override.GID, owner)
				}
			}
			record.UID = override.UID
			record.GID = override.GID
		} else {
			reservedUID := collectReservedUIDs(tx.List())
			uid, err := findAvailableID("uid", r.clusterID, namespaceUID, r.cfg.BaseUID, r.cfg.MaxUID, r.cfg.MinAllowedID, reservedUID)
			if err != nil {
				return err
			}
			reservedGID := collectReservedGIDs(tx.List())
			for gid := range r.configuredSupplementalGIDs() {
				reservedGID[gid] = struct{}{}
			}
			gid, err := findAvailableID("gid", r.clusterID, namespaceUID, r.cfg.BaseGID, r.cfg.MaxGID, r.cfg.MinAllowedID, reservedGID)
			if err != nil {
				return err
			}
			record.UID = uid
			record.GID = gid
		}

		if hasOverride && override.AuthID != "" {
			if err := validateCanonicalAuthID(override.AuthID); err != nil {
				return err
			}
			if owner, ok := findAuthIDOwner(tx.List(), override.AuthID, namespaceUID); ok {
				return fmt.Errorf("namespace identity collision: AuthID %q already owned by %q", override.AuthID, owner)
			}
			record.AuthID = override.AuthID
		}
		if r.cfg.RequireCoreProvisioner && r.cfg.IdentityProvisioner == nil {
			return ErrAuthIDUnavailable
		}
		if r.cfg.IdentityProvisioner != nil {
			authID, err := r.provisionAuthID(ctx, record, record.AuthID)
			if err != nil {
				return err
			}
			if owner, ok := findAuthIDOwner(tx.List(), authID, namespaceUID); ok {
				return fmt.Errorf("namespace identity collision: AuthID %q already owned by %q", authID, owner)
			}
			record.AuthID = authID
			record.AuthIDProvisioned = true
		} else if record.AuthID == "" {
			used := make(map[uint64]struct{})
			for _, rec := range tx.List() {
				if n, err := strconv.ParseUint(rec.AuthID, 10, 64); err == nil {
					used[n] = struct{}{}
				}
			}
			authID, err := findAvailableAuthID(r.clusterID, namespaceUID, used)
			if err != nil {
				return err
			}
			record.AuthID = authID
			record.AuthIDProvisioned = false
		}
		if err := validateCanonicalAuthID(record.AuthID); err != nil {
			return err
		}
		if owner, ok := findAuthIDOwner(tx.List(), record.AuthID, namespaceUID); ok {
			return fmt.Errorf("namespace identity collision: AuthID %q already owned by %q", record.AuthID, owner)
		}
		if err := validateMappingAgainstRecord(mapping, record); err != nil {
			return err
		}
		if err := r.validateAllocationRecord(record, ""); err != nil {
			return err
		}
		if err := tx.Put(record); err != nil {
			return err
		}
		result = allocationFromRecord(record)
		return nil
	})
	if err != nil {
		return nil, err
	}
	r.observeCommittedAllocation(result)
	return result, nil
}

func (r *NamespaceIdentityResolver) validateAllocationRecord(record NamespaceIdentityRecord, selfUID string) error {
	if err := validateReservedID("UID", record.UID, r.cfg.MinAllowedID); err != nil {
		return err
	}
	if err := validateReservedID("GID", record.GID, r.cfg.MinAllowedID); err != nil {
		return err
	}
	if err := validateCanonicalAuthID(record.AuthID); err != nil {
		return err
	}
	canonicalMode, err := canonicalizeDirectoryMode(record.DefaultMode, r.cfg.DisallowWorldAccess, r.cfg.AllowLegacyWorldWritable)
	if err != nil {
		return err
	}
	if canonicalMode != record.DefaultMode {
		return fmt.Errorf("%w: non-canonical stored directory mode %q", ErrInvalidIdentityMode, record.DefaultMode)
	}
	for _, gid := range record.SupplementalGIDs {
		if err := validateReservedID("supplemental GID", gid, r.cfg.MinAllowedID); err != nil {
			return err
		}
		if gid == record.GID {
			return fmt.Errorf("%w: namespace %q supplemental GID %d duplicates its primary GID", ErrReservedID, record.Namespace, gid)
		}
	}
	if err := validateMergedADRecord(record); err != nil {
		return err
	}
	_ = selfUID
	return nil
}

func validateMergedADRecord(record NamespaceIdentityRecord) error {
	if record.ADGroupSID != "" {
		if err := ValidateADGroupSID(record.ADGroupSID); err != nil {
			return err
		}
		if record.ADGroupName == "" {
			return fmt.Errorf("%w: ADGroupSID requires ADGroupName", ErrInvalidExternalIdentity)
		}
	}
	if record.ADUserSID != "" {
		if err := ValidateADGroupSID(record.ADUserSID); err != nil {
			return err
		}
		if record.ADAccountName == "" {
			return fmt.Errorf("%w: ADUserSID requires ADAccountName", ErrInvalidExternalIdentity)
		}
	}
	if record.ADAccountName != "" && record.ADGroupName != "" && strings.EqualFold(record.ADAccountName, record.ADGroupName) {
		return fmt.Errorf("%w: AD user and group names must be distinct", ErrInvalidExternalIdentity)
	}
	if record.ADUserSID != "" && record.ADGroupSID != "" && strings.EqualFold(record.ADUserSID, record.ADGroupSID) {
		return fmt.Errorf("%w: AD user and group SIDs must be distinct", ErrInvalidExternalIdentity)
	}
	return nil
}

func recordsChanged(a, b NamespaceIdentityRecord) bool {
	return a.UID != b.UID || a.GID != b.GID || a.AuthID != b.AuthID ||
		a.AuthIDProvisioned != b.AuthIDProvisioned || a.DefaultMode != b.DefaultMode ||
		a.KerberosPrincipal != b.KerberosPrincipal || a.ADDomain != b.ADDomain ||
		a.ADAccountName != b.ADAccountName || a.ADUserSID != b.ADUserSID ||
		a.ADGroupName != b.ADGroupName || a.ADGroupSID != b.ADGroupSID ||
		!equalUint32Slices(a.SupplementalGIDs, b.SupplementalGIDs) ||
		a.State != b.State
}

func equalUint32Slices(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func allocationFromRecord(record NamespaceIdentityRecord) *namespaceAllocation {
	identity := policy.TenantIdentity{
		Namespace:         record.Namespace,
		AuthID:            record.AuthID,
		UID:               record.UID,
		GID:               record.GID,
		DefaultMode:       record.DefaultMode,
		KerberosPrincipal: record.KerberosPrincipal,
		ADDomain:          record.ADDomain,
		ADAccountName:     record.ADAccountName,
		ADGroupSID:        record.ADGroupSID,
	}
	supp := make(map[uint32]struct{}, len(record.SupplementalGIDs))
	for _, gid := range record.SupplementalGIDs {
		supp[gid] = struct{}{}
	}
	return &namespaceAllocation{
		identity:          identity,
		supplementalGIDs:  supp,
		namespaceUID:      record.NamespaceUID,
		clusterID:         record.ClusterID,
		authIDProvisioned: record.AuthIDProvisioned,
		ADGroupName:       record.ADGroupName,
		ADUserSID:         record.ADUserSID,
	}
}

func (r *NamespaceIdentityResolver) observeCommittedAllocation(alloc *namespaceAllocation) {
	if alloc == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.allocations[alloc.namespaceUID] = alloc
	r.usedUID[alloc.identity.UID] = alloc.namespaceUID
	r.usedGID[alloc.identity.GID] = alloc.namespaceUID
	for gid := range alloc.supplementalGIDs {
		if _, ok := r.usedGID[gid]; !ok {
			r.usedGID[gid] = alloc.namespaceUID
		}
	}
	r.usedAuthID[alloc.identity.AuthID] = alloc.namespaceUID
}

func (r *NamespaceIdentityResolver) forgetLocalAllocation(record NamespaceIdentityRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.allocations, record.NamespaceUID)
	if r.usedUID[record.UID] == record.NamespaceUID {
		delete(r.usedUID, record.UID)
	}
	if r.usedGID[record.GID] == record.NamespaceUID {
		delete(r.usedGID, record.GID)
	}
	for _, gid := range record.SupplementalGIDs {
		if r.usedGID[gid] == record.NamespaceUID {
			delete(r.usedGID, gid)
		}
	}
	if r.usedAuthID[record.AuthID] == record.NamespaceUID {
		delete(r.usedAuthID, record.AuthID)
	}
}

func collectReservedUIDs(records []NamespaceIdentityRecord) map[uint32]struct{} {
	out := make(map[uint32]struct{}, len(records))
	for _, rec := range records {
		out[rec.UID] = struct{}{}
	}
	return out
}

func collectReservedGIDs(records []NamespaceIdentityRecord) map[uint32]struct{} {
	out := make(map[uint32]struct{}, len(records))
	for _, rec := range records {
		out[rec.GID] = struct{}{}
		for _, gid := range rec.SupplementalGIDs {
			out[gid] = struct{}{}
		}
	}
	return out
}

func findUIDOwner(records []NamespaceIdentityRecord, uid uint32, exceptUID string) (string, bool) {
	for _, rec := range records {
		if rec.NamespaceUID == exceptUID {
			continue
		}
		if rec.UID == uid {
			return rec.Namespace, true
		}
	}
	return "", false
}

func findGIDOwner(records []NamespaceIdentityRecord, gid uint32, exceptUID string) (string, bool) {
	for _, rec := range records {
		if rec.NamespaceUID == exceptUID {
			continue
		}
		if rec.GID == gid {
			return rec.Namespace, true
		}
		for _, sg := range rec.SupplementalGIDs {
			if sg == gid {
				return rec.Namespace, true
			}
		}
	}
	return "", false
}

func findAuthIDOwner(records []NamespaceIdentityRecord, authID, exceptUID string) (string, bool) {
	for _, rec := range records {
		if rec.NamespaceUID == exceptUID {
			continue
		}
		if rec.AuthID == authID {
			return rec.Namespace, true
		}
	}
	return "", false
}

func findAvailableID(domain, cluster, namespaceUID string, base, maximum, minAllowed uint32, reserved map[uint32]struct{}) (uint32, error) {
	if maximum < base {
		return 0, fmt.Errorf("%w: %s range %d..%d for namespace %q", ErrIdentityRangeExhausted, domain, base, maximum, namespaceUID)
	}
	size := uint64(maximum) - uint64(base) + 1
	// Deterministic per-namespace permutation of the range: the home slot
	// comes from the identity hash and the secondary stride is coprime to the
	// range size so probing visits every slot without the adjacent-ID bias of
	// linear probing. Chosen allocations are persisted in the transactional
	// registry, so a retry or restart reuses the committed ID.
	sum := sha256.Sum256([]byte(domain + "\x00" + cluster + "\x00" + namespaceUID))
	offset := binary.BigEndian.Uint64(sum[:8]) % size
	stride := uint64(1)
	if size > 1 {
		stride = 1 + (offset % (size - 1))
		for gcdUint64(stride, size) != 1 {
			stride++
			if stride >= size {
				stride = 1
			}
		}
	}
	for probe := uint64(0); probe < size; probe++ {
		candidate := uint32(uint64(base) + (offset+probe*stride)%size)
		if validateReservedID(domain, candidate, minAllowed) != nil {
			continue
		}
		if _, taken := reserved[candidate]; taken {
			continue
		}
		return candidate, nil
	}
	return 0, fmt.Errorf("%w: %s range %d..%d for namespace %q", ErrIdentityRangeExhausted, domain, base, maximum, namespaceUID)
}

func gcdUint64(a, b uint64) uint64 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func findAvailableAuthID(cluster, namespaceUID string, used map[uint64]struct{}) (string, error) {
	size := DefaultNamespaceAuthIDMax - DefaultNamespaceAuthIDBase + 1
	sum := sha256.Sum256([]byte("authid\x00" + cluster + "\x00" + namespaceUID))
	offset := binary.BigEndian.Uint64(sum[:8]) % size
	stride := uint64(1)
	if size > 1 {
		stride = 1 + (offset % (size - 1))
		for gcdUint64(stride, size) != 1 {
			stride++
			if stride >= size {
				stride = 1
			}
		}
	}
	for probe := uint64(0); probe < size; probe++ {
		candidate := DefaultNamespaceAuthIDBase + (offset+probe*stride)%size
		if candidate == 0 || candidate == math.MaxUint64 {
			continue
		}
		if _, taken := used[candidate]; taken {
			continue
		}
		return strconv.FormatUint(candidate, 10), nil
	}
	return "", fmt.Errorf("%w: no AuthID available for namespace UID %q", ErrIdentityRangeExhausted, namespaceUID)
}

func (r *NamespaceIdentityResolver) configuredSupplementalGIDs() map[uint32]struct{} {
	out := make(map[uint32]struct{})
	for _, gids := range r.supplementalGIDs {
		for gid := range gids {
			out[gid] = struct{}{}
		}
	}
	return out
}

func (r *NamespaceIdentityResolver) validateConfiguredSupplementalConflicts(record NamespaceIdentityRecord) error {
	for _, gid := range record.SupplementalGIDs {
		for otherNamespace, gids := range r.supplementalGIDs {
			if otherNamespace == record.Namespace {
				continue
			}
			if _, ok := gids[gid]; ok && !r.sharedGIDAuthorized(gid, record.Namespace, record.NamespaceUID, otherNamespace, r.namespaceUIDForName(otherNamespace)) {
				return fmt.Errorf("%w: namespace %q supplemental GID %d is also configured for namespace %q without a shared-group policy",
					ErrCrossNamespaceGID, record.Namespace, gid, otherNamespace)
			}
		}
	}
	return nil
}

func validateMappingAgainstRecord(mapping *ExternalIdentityMapping, record NamespaceIdentityRecord) error {
	if mapping == nil {
		return nil
	}
	q := mapping.QumuloIdentity
	if q.UID != nil {
		if *q.UID < 0 || uint32(*q.UID) != record.UID {
			return fmt.Errorf("namespace %q: %w: mapping Qumulo UID %d does not match canonical UID %d",
				record.Namespace, ErrInvalidExternalIdentity, *q.UID, record.UID)
		}
	}
	if q.GID != nil {
		if *q.GID < 0 || uint32(*q.GID) != record.GID {
			return fmt.Errorf("namespace %q: %w: mapping Qumulo GID %d does not match canonical GID %d",
				record.Namespace, ErrInvalidExternalIdentity, *q.GID, record.GID)
		}
	}
	if q.AuthID != "" && q.AuthID != record.AuthID {
		return fmt.Errorf("namespace %q: %w: mapping AuthID %q does not match canonical AuthID %q",
			record.Namespace, ErrInvalidExternalIdentity, q.AuthID, record.AuthID)
	}
	return nil
}

func (r *NamespaceIdentityResolver) validateSupplementalReservations(tx NamespaceIdentityTx, record NamespaceIdentityRecord) error {
	for _, gid := range record.SupplementalGIDs {
		if err := validateReservedID("supplemental GID", gid, r.cfg.MinAllowedID); err != nil {
			return err
		}
		if gid == record.GID {
			return fmt.Errorf("%w: namespace %q supplemental GID %d duplicates its primary GID", ErrReservedID, record.Namespace, gid)
		}
		for _, existing := range tx.List() {
			if existing.NamespaceUID == record.NamespaceUID {
				continue
			}
			collides := existing.GID == gid
			if !collides {
				for _, existingGID := range existing.SupplementalGIDs {
					if existingGID == gid {
						collides = true
						break
					}
				}
			}
			if !collides {
				continue
			}
			if !r.sharedGIDAuthorized(gid, record.Namespace, record.NamespaceUID, existing.Namespace, existing.NamespaceUID) {
				return fmt.Errorf("%w: namespace %q supplemental GID %d is already reserved by namespace %q",
					ErrCrossNamespaceGID, record.Namespace, gid, existing.Namespace)
			}
		}
	}
	return nil
}

func (r *NamespaceIdentityResolver) sharedGIDAuthorized(gid uint32, nsA, uidA, nsB, uidB string) bool {
	for _, p := range r.cfg.SharedGroups {
		if p.GID != gid {
			continue
		}
		if sharedPolicyMember(p.Namespaces, p.NamespaceUIDs, nsA, uidA) &&
			sharedPolicyMember(p.Namespaces, p.NamespaceUIDs, nsB, uidB) {
			return true
		}
	}
	return false
}

func sharedPolicyMember(namespaces, uids []string, namespace, uid string) bool {
	for _, ns := range namespaces {
		if ns == namespace {
			return true
		}
	}
	for _, candidate := range uids {
		if candidate == uid {
			return true
		}
	}
	return false
}

type adTrusteeRef struct {
	kind   string
	domain string
	name   string
	sid    string
}

func adRefsFromRecord(rec NamespaceIdentityRecord) []adTrusteeRef {
	var refs []adTrusteeRef
	if rec.ADAccountName != "" || rec.ADUserSID != "" {
		refs = append(refs, adTrusteeRef{kind: "user", domain: rec.ADDomain, name: rec.ADAccountName, sid: rec.ADUserSID})
	}
	if rec.ADGroupName != "" || rec.ADGroupSID != "" {
		refs = append(refs, adTrusteeRef{kind: "group", domain: rec.ADDomain, name: rec.ADGroupName, sid: rec.ADGroupSID})
	}
	return refs
}

func (r *NamespaceIdentityResolver) validateADCollisions(tx NamespaceIdentityTx, record NamespaceIdentityRecord) error {
	newRefs := adRefsFromRecord(record)
	if len(newRefs) == 0 {
		return nil
	}
	// Keep user and group separate within one namespace too.
	if len(newRefs) == 2 {
		a, b := newRefs[0], newRefs[1]
		if a.sid != "" && b.sid != "" && strings.EqualFold(a.sid, b.sid) {
			return fmt.Errorf("%w: namespace %q user and group SIDs are identical", ErrADTrusteeConflict, record.Namespace)
		}
		if a.name != "" && b.name != "" && strings.EqualFold(a.name, b.name) {
			return fmt.Errorf("%w: namespace %q user and group names are identical", ErrADTrusteeConflict, record.Namespace)
		}
	}
	for _, existing := range tx.List() {
		if existing.NamespaceUID == record.NamespaceUID {
			continue
		}
		oldRefs := adRefsFromRecord(existing)
		for _, nr := range newRefs {
			for _, or := range oldRefs {
				collides := (nr.sid != "" && or.sid != "" && strings.EqualFold(nr.sid, or.sid)) ||
					(nr.name != "" && or.name != "" && strings.EqualFold(nr.name, or.name))
				if !collides {
					continue
				}
				if nr.kind != or.kind {
					return fmt.Errorf("%w: AD %s %q/%q collides with namespace %q %s identity",
						ErrADTrusteeConflict, nr.kind, nr.name, nr.sid, existing.Namespace, or.kind)
				}
				if !r.sharedADTrusteeAuthorized(nr, or, record.Namespace, record.NamespaceUID, existing.Namespace, existing.NamespaceUID) {
					return fmt.Errorf("%w: AD %s %q/%q is already assigned to namespace %q",
						ErrADTrusteeConflict, nr.kind, nr.name, nr.sid, existing.Namespace)
				}
			}
		}
	}
	return nil
}

func (r *NamespaceIdentityResolver) sharedADTrusteeAuthorized(a, b adTrusteeRef, nsA, uidA, nsB, uidB string) bool {
	for _, p := range r.cfg.SharedADTrustees {
		if !sharedPolicyMember(p.Namespaces, p.NamespaceUIDs, nsA, uidA) ||
			!sharedPolicyMember(p.Namespaces, p.NamespaceUIDs, nsB, uidB) {
			continue
		}
		if sharedADPolicyMatches(p, a) && sharedADPolicyMatches(p, b) {
			return true
		}
	}
	return false
}

func sharedADPolicyMatches(p SharedADTrusteePolicy, ref adTrusteeRef) bool {
	if p.SID == "" && p.Name == "" {
		return false
	}
	if p.Domain != "" && ref.domain != "" && !strings.EqualFold(p.Domain, ref.domain) {
		return false
	}
	if p.SID != "" && (ref.sid == "" || !strings.EqualFold(p.SID, ref.sid)) {
		return false
	}
	if p.Name != "" {
		policyName := p.Name
		if p.Domain != "" && !strings.Contains(policyName, `\`) {
			policyName = p.Domain + `\` + policyName
		}
		if ref.name == "" {
			return false
		}
		if !strings.EqualFold(policyName, ref.name) && !strings.EqualFold(p.Name, ref.name) {
			return false
		}
	}
	return true
}

type adIdentityFields struct {
	KerberosPrincipal string
	ADDomain          string
	ADAccountName     string
	ADUserSID         string
	ADGroupName       string
	ADGroupSID        string
}

func hasOverrideADFields(override NamespaceOverride, hasOverride bool) bool {
	if !hasOverride {
		return false
	}
	return override.KerberosPrincipal != "" || override.ADDomain != "" ||
		override.ADAccountName != "" || override.ADUserSID != "" ||
		override.ADGroupName != "" || override.ADGroupSID != ""
}

func mergeADFields(override NamespaceOverride, hasOverride bool, mapping *ExternalIdentityMapping) adIdentityFields {
	var out adIdentityFields
	if hasOverride {
		out.KerberosPrincipal = override.KerberosPrincipal
		out.ADDomain = override.ADDomain
		out.ADAccountName = override.ADAccountName
		out.ADUserSID = override.ADUserSID
		out.ADGroupName = override.ADGroupName
		out.ADGroupSID = override.ADGroupSID
	}
	if mapping != nil {
		if out.KerberosPrincipal == "" {
			out.KerberosPrincipal = mapping.KerberosPrincipal
		}
		if out.ADDomain == "" {
			out.ADDomain = mapping.ADDomain
		}
		if out.ADAccountName == "" {
			out.ADAccountName = mapping.ADAccountName
		}
		if out.ADGroupName == "" {
			out.ADGroupName = mapping.ADGroupName
		}
		if out.ADGroupSID == "" {
			out.ADGroupSID = mapping.ADGroupSID
		}
		if out.ADUserSID == "" {
			out.ADUserSID = mapping.ADUserSID
		}
		if out.ADAccountName == "" && mapping.QumuloIdentity.Name != "" {
			out.ADAccountName = mapping.QumuloIdentity.Name
		}
		if out.ADUserSID == "" && mapping.QumuloIdentity.SID != "" &&
			!strings.EqualFold(mapping.QumuloIdentity.SID, out.ADGroupSID) {
			out.ADUserSID = mapping.QumuloIdentity.SID
		}
	}
	return out
}

func (r *NamespaceIdentityResolver) validateAndVerifyADFields(ctx context.Context, namespace string, fields *adIdentityFields) error {
	for field, value := range map[string]string{
		"KerberosPrincipal": fields.KerberosPrincipal,
		"ADDomain":          fields.ADDomain,
		"ADAccountName":     fields.ADAccountName,
		"ADGroupName":       fields.ADGroupName,
	} {
		if value != "" {
			if err := validateIdentityString(field, value); err != nil {
				return fmt.Errorf("namespace %q: %w", namespace, err)
			}
		}
	}
	if fields.ADGroupSID != "" {
		if err := ValidateADGroupSID(fields.ADGroupSID); err != nil {
			return fmt.Errorf("namespace %q: %w", namespace, err)
		}
	}
	if fields.ADUserSID != "" {
		if err := ValidateADGroupSID(fields.ADUserSID); err != nil {
			return fmt.Errorf("namespace %q: %w", namespace, err)
		}
	}
	if fields.ADGroupSID != "" && fields.ADGroupName == "" {
		return fmt.Errorf("namespace %q: %w: ADGroupSID requires ADGroupName", namespace, ErrInvalidExternalIdentity)
	}
	if fields.ADUserSID != "" && fields.ADAccountName == "" {
		return fmt.Errorf("namespace %q: %w: ADUserSID requires ADAccountName", namespace, ErrInvalidExternalIdentity)
	}
	if fields.ADAccountName != "" && fields.ADGroupName != "" && strings.EqualFold(fields.ADAccountName, fields.ADGroupName) {
		return fmt.Errorf("namespace %q: %w: AD user and group names must be separate", namespace, ErrInvalidExternalIdentity)
	}
	if fields.ADUserSID != "" && fields.ADGroupSID != "" && strings.EqualFold(fields.ADUserSID, fields.ADGroupSID) {
		return fmt.Errorf("namespace %q: %w: AD user and group SIDs must be separate", namespace, ErrInvalidExternalIdentity)
	}
	if fields.ADDomain == "" && (fields.ADAccountName != "" || fields.ADGroupName != "" || fields.ADGroupSID != "" || fields.ADUserSID != "") {
		return fmt.Errorf("namespace %q: %w: AD identities require ADDomain", namespace, ErrInvalidExternalIdentity)
	}
	if r.cfg.ADVerifier != nil {
		if fields.ADGroupName != "" {
			resolved, err := r.cfg.ADVerifier.ResolveIdentitySID(ctx, fields.ADDomain, fields.ADGroupName)
			if err != nil {
				return fmt.Errorf("namespace %q: %w: verify AD group %q: %v", namespace, ErrInvalidExternalIdentity, fields.ADGroupName, err)
			}
			if err := ValidateADGroupSID(resolved); err != nil {
				return fmt.Errorf("namespace %q: %w: %v", namespace, ErrInvalidExternalIdentity, err)
			}
			if fields.ADGroupSID != "" && !strings.EqualFold(resolved, fields.ADGroupSID) {
				return fmt.Errorf("namespace %q: %w: AD group %q resolves to %q, not declared %q",
					namespace, ErrInvalidExternalIdentity, fields.ADGroupName, resolved, fields.ADGroupSID)
			}
			if fields.ADGroupSID == "" {
				fields.ADGroupSID = resolved
			}
		}
		if fields.ADAccountName != "" {
			resolved, err := r.cfg.ADVerifier.ResolveIdentitySID(ctx, fields.ADDomain, fields.ADAccountName)
			if err != nil {
				return fmt.Errorf("namespace %q: %w: verify AD user %q: %v", namespace, ErrInvalidExternalIdentity, fields.ADAccountName, err)
			}
			if err := ValidateADGroupSID(resolved); err != nil {
				return fmt.Errorf("namespace %q: %w: %v", namespace, ErrInvalidExternalIdentity, err)
			}
			if fields.ADUserSID != "" && !strings.EqualFold(resolved, fields.ADUserSID) {
				return fmt.Errorf("namespace %q: %w: AD user %q resolves to %q, not declared %q",
					namespace, ErrInvalidExternalIdentity, fields.ADAccountName, resolved, fields.ADUserSID)
			}
			if fields.ADUserSID == "" {
				fields.ADUserSID = resolved
			}
		}
	} else if fields.ADGroupSID != "" || fields.ADUserSID != "" {
		return fmt.Errorf("namespace %q: %w: AD SID cannot be verified without ADVerifier", namespace, ErrInvalidExternalIdentity)
	}
	return nil
}

func (r *NamespaceIdentityResolver) provisionAuthID(ctx context.Context, record NamespaceIdentityRecord, pinned string) (string, error) {
	if r.cfg.IdentityProvisioner == nil {
		if pinned != "" {
			if err := validateCanonicalAuthID(pinned); err != nil {
				return "", err
			}
			return pinned, nil
		}
		return "", ErrAuthIDUnavailable
	}
	if pinned != "" {
		if err := validateCanonicalAuthID(pinned); err != nil {
			return "", err
		}
	}
	identity, err := r.cfg.IdentityProvisioner.EnsureNamespaceIdentity(ctx, CoreIdentityRequest{
		ClusterID:         record.ClusterID,
		Namespace:         record.Namespace,
		NamespaceUID:      record.NamespaceUID,
		UID:               record.UID,
		GID:               record.GID,
		AuthID:            pinned,
		KerberosPrincipal: record.KerberosPrincipal,
		ADDomain:          record.ADDomain,
		ADAccountName:     record.ADAccountName,
		ADGroupName:       record.ADGroupName,
		ADGroupSID:        record.ADGroupSID,
	})
	if err != nil {
		return "", fmt.Errorf("%w for namespace %q: %v", ErrAuthIDUnavailable, record.Namespace, err)
	}
	if identity == nil {
		return "", fmt.Errorf("%w for namespace %q: provisioner returned no identity", ErrAuthIDUnavailable, record.Namespace)
	}
	if err := validateCanonicalAuthID(identity.AuthID); err != nil {
		return "", fmt.Errorf("%w for namespace %q: %v", ErrAuthIDUnavailable, record.Namespace, err)
	}
	if pinned != "" && identity.AuthID != pinned {
		return "", fmt.Errorf("%w for namespace %q: provisioner returned AuthID %q, want pinned %q",
			ErrAuthIDUnavailable, record.Namespace, identity.AuthID, pinned)
	}
	if identity.Domain != "" && identity.Domain != "LOCAL" {
		return "", fmt.Errorf("%w for namespace %q: local provisioner returned domain %q", ErrAuthIDUnavailable, record.Namespace, identity.Domain)
	}
	if identity.SID != "" {
		return "", fmt.Errorf("%w for namespace %q: local provisioner returned AD SID %q", ErrAuthIDUnavailable, record.Namespace, identity.SID)
	}
	if identity.UID != nil && uint32(*identity.UID) != record.UID {
		return "", fmt.Errorf("%w for namespace %q: provisioner UID %d does not match allocated UID %d",
			ErrAuthIDUnavailable, record.Namespace, *identity.UID, record.UID)
	}
	if identity.GID != nil && uint32(*identity.GID) != record.GID {
		return "", fmt.Errorf("%w for namespace %q: provisioner GID %d does not match allocated GID %d",
			ErrAuthIDUnavailable, record.Namespace, *identity.GID, record.GID)
	}
	if identity.Name != "" {
		if err := validateIdentityString("provisioner name", identity.Name); err != nil {
			return "", fmt.Errorf("%w for namespace %q: %v", ErrAuthIDUnavailable, record.Namespace, err)
		}
	}
	return identity.AuthID, nil
}

// RetireNamespace marks a namespace UID retired. Its UID, GID, supplemental
// GIDs, AuthID, and AD trustees stay reserved until ReclaimNamespace proves
// storage and ACLs have been reclaimed.
func (r *NamespaceIdentityResolver) RetireNamespace(ctx context.Context, namespaceUID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateNamespaceUID(namespaceUID); err != nil {
		return err
	}
	var retired NamespaceIdentityRecord
	err := r.registry.Transact(ctx, r.clusterID, func(tx NamespaceIdentityTx) error {
		record, ok := tx.Get(namespaceUID)
		if !ok {
			return fmt.Errorf("%w: namespace UID %q is not allocated", ErrNamespaceRetired, namespaceUID)
		}
		if record.State == namespaceRegistryStateRetired {
			retired = record
			return nil
		}
		record.State = namespaceRegistryStateRetired
		record.Revision++
		if err := tx.Put(record); err != nil {
			return err
		}
		retired = record
		return nil
	})
	if err != nil {
		return err
	}
	_ = retired
	return nil
}

// ReclaimNamespace deletes a retired allocation only after the caller has
// reclaimed the namespace's storage and ACLs. Active allocations must be
// retired first. Deleted IDs become available for future allocations.
func (r *NamespaceIdentityResolver) ReclaimNamespace(ctx context.Context, namespaceUID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateNamespaceUID(namespaceUID); err != nil {
		return err
	}
	var reclaimed NamespaceIdentityRecord
	err := r.registry.Transact(ctx, r.clusterID, func(tx NamespaceIdentityTx) error {
		record, ok := tx.Get(namespaceUID)
		if !ok {
			return fmt.Errorf("%w: namespace UID %q is not allocated", ErrNamespaceRetired, namespaceUID)
		}
		if record.State != namespaceRegistryStateRetired {
			return fmt.Errorf("%w: namespace UID %q must be retired before reclamation", ErrNamespaceRetired, namespaceUID)
		}
		reclaimed = record
		return tx.Delete(namespaceUID)
	})
	if err != nil {
		return err
	}
	r.forgetLocalAllocation(reclaimed)
	return nil
}

// ResolveVolumeMountGroup resolves CSI VOLUME_MOUNT_GROUP for a namespace and
// protocol into an ownership and mount-option plan. An empty volumeMountGroup
// falls back to the namespace's assigned GID. A non-empty value must be a
// strict base-10 uint32 at or above MinAllowedID and must either equal the
// namespace GID or be explicitly listed in AllowedSupplementalGIDs and
// authorized in the registry.
func (r *NamespaceIdentityResolver) ResolveVolumeMountGroup(ctx context.Context, namespace, volumeMountGroup string, protocol protocol) (*MountIdentityPlan, error) {
	return r.resolveVolumeMountGroup(ctx, namespace, r.namespaceUIDForName(namespace), "", volumeMountGroup, protocol)
}

// ResolveVolumeMountGroupWithUID resolves a mount plan keyed by the durable
// Kubernetes namespace UID.
func (r *NamespaceIdentityResolver) ResolveVolumeMountGroupWithUID(ctx context.Context, namespace, namespaceUID, volumeMountGroup string, protocol protocol) (*MountIdentityPlan, error) {
	return r.resolveVolumeMountGroup(ctx, namespace, namespaceUID, "", volumeMountGroup, protocol)
}

// ResolveVolumeMountGroupForUID is an alias for ResolveVolumeMountGroupWithUID.
func (r *NamespaceIdentityResolver) ResolveVolumeMountGroupForUID(ctx context.Context, namespace, namespaceUID, volumeMountGroup string, protocol protocol) (*MountIdentityPlan, error) {
	return r.ResolveVolumeMountGroupWithUID(ctx, namespace, namespaceUID, volumeMountGroup, protocol)
}

// ResolveVolumeMountGroupForVolume binds the resolved plan to a signed CSI
// volume ID so the node can replay/verify the same namespace UID and identity
// before applying VOLUME_MOUNT_GROUP.
func (r *NamespaceIdentityResolver) ResolveVolumeMountGroupForVolume(ctx context.Context, namespace, namespaceUID, volumeID, volumeMountGroup string, protocol protocol) (*MountIdentityPlan, error) {
	if strings.TrimSpace(volumeID) == "" {
		return nil, fmt.Errorf("%w: volume ID is required", ErrInvalidExternalIdentity)
	}
	return r.resolveVolumeMountGroup(ctx, namespace, namespaceUID, volumeID, volumeMountGroup, protocol)
}

func (r *NamespaceIdentityResolver) resolveVolumeMountGroup(ctx context.Context, namespace, namespaceUID, volumeID, volumeMountGroup string, protocol protocol) (*MountIdentityPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if namespaceUID == "" {
		namespaceUID = r.namespaceUIDForName(namespace)
	}
	switch protocol {
	case protocolNFS, protocolSMB:
	default:
		return nil, fmt.Errorf("unsupported volume protocol %q", protocol)
	}

	alloc, err := r.resolveIdentityDetailed(ctx, namespace, namespaceUID)
	if err != nil {
		return nil, err
	}
	identity := alloc.identity
	effectiveGID := identity.GID
	requestedGroup := ""
	if volumeMountGroup != "" {
		requested, err := parseVolumeMountGroup(volumeMountGroup, r.cfg.MinAllowedID)
		if err != nil {
			return nil, err
		}
		if requested != identity.GID {
			if _, allowed := alloc.supplementalGIDs[requested]; !allowed {
				return nil, fmt.Errorf("%w: namespace %q owns GID %d and may not use requested GID %d",
					ErrCrossNamespaceGID, namespace, identity.GID, requested)
			}
		}
		effectiveGID = requested
		requestedGroup = volumeMountGroup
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
	// identity must never produce root/system ownership or the all-ones sentinel.
	if err := validateReservedID("UID", identity.UID, r.cfg.MinAllowedID); err != nil {
		return nil, err
	}
	if err := validateReservedID("GID", effectiveGID, r.cfg.MinAllowedID); err != nil {
		return nil, err
	}
	if err := validateCanonicalAuthID(identity.AuthID); err != nil {
		return nil, err
	}

	authSysAuthorized := r.authSysNamespaceAllowed(namespace, namespaceUID)
	secFlavor := ""
	switch {
	case identity.KerberosPrincipal != "":
		secFlavor = "krb5p"
	case authSysAuthorized:
		if effectiveGID != identity.GID {
			return nil, fmt.Errorf("%w: AUTH_SYS namespace %q may not use shared supplemental GID %d",
				ErrInsecureNFSIdentity, namespace, effectiveGID)
		}
		secFlavor = "sys"
	case protocol == protocolNFS:
		return nil, fmt.Errorf("%w: namespace %q has no Kerberos principal and AUTH_SYS is not enabled",
			ErrNFSKerberosRequired, namespace)
	}
	if protocol == protocolNFS && secFlavor == "krb5p" && r.cfg.NFSIsolationVerifier != nil {
		if err := r.cfg.NFSIsolationVerifier.VerifyNFSRejectsAuthSys(ctx, namespace, namespaceUID); err != nil {
			return nil, fmt.Errorf("%w: verify NFS export rejects AUTH_SYS for namespace %q: %v",
				ErrNFSKerberosRequired, namespace, err)
		}
	}

	var nfsOptions []string
	if secFlavor != "" {
		nfsOptions = []string{
			"vers=4.1",
			"sec=" + secFlavor,
			"hard",
			"timeo=600",
			"retrans=2",
			"nodev",
			"nosuid",
		}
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

	localIdentity := buildQumuloIdentity(identity, effectiveGID)
	adUser, adGroup := buildADIdentities(identity, alloc.ADGroupName, alloc.ADUserSID)
	smbTrustee := localIdentity
	if adGroup.Name != "" || adGroup.SID != "" {
		smbTrustee = adGroup
	}
	var trustedClients []string
	if authSysAuthorized {
		trustedClients = append([]string(nil), r.cfg.AuthSysTrustedClients...)
	}
	plan := &MountIdentityPlan{
		Namespace:              namespace,
		NamespaceUID:           namespaceUID,
		ClusterID:              r.clusterID,
		VolumeID:               volumeID,
		UID:                    identity.UID,
		GID:                    effectiveGID,
		DirectoryMode:          canonicalMode,
		FileMode:               DefaultFileMode,
		QumuloIdentity:         localIdentity,
		ADUser:                 adUser,
		ADGroup:                adGroup,
		SMBTrustee:             smbTrustee,
		NFSSecFlavor:           secFlavor,
		NFSMountOptions:        nfsOptions,
		SMBMountOptions:        smbOptions,
		ApplyOwnershipOnCreate: true,
		AuthIDProvisioned:      alloc.authIDProvisioned,
		RequestedMountGroup:    requestedGroup,
		AuthSysAuthorized:      authSysAuthorized && secFlavor == "sys",
		AuthSysTrustedClients:  trustedClients,
		TenantIdentity:         identity,
	}
	if err := plan.ValidateMountIdentityPlan(protocol); err != nil {
		return nil, err
	}
	return plan, nil
}

func (r *NamespaceIdentityResolver) authSysNamespaceAllowed(namespace, namespaceUID string) bool {
	if !r.cfg.AllowAuthSys || len(r.cfg.AuthSysTrustedClients) == 0 {
		return false
	}
	for _, ns := range r.cfg.AuthSysNamespaces {
		if ns == namespace {
			return true
		}
	}
	for _, uid := range r.cfg.AuthSysNamespaceUIDs {
		if uid == namespaceUID {
			return true
		}
	}
	return false
}

// AdmitAuthSysWorkload enforces trusted-client segregation, namespace UID and
// ID restrictions, and optional deployment admission before a workload may use
// an AUTH_SYS NFS mount.
func (r *NamespaceIdentityResolver) AdmitAuthSysWorkload(ctx context.Context, req AuthSysWorkloadRequest) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !r.cfg.AllowAuthSys {
		return fmt.Errorf("%w: AUTH_SYS class is disabled", ErrInsecureNFSIdentity)
	}
	if err := validateNamespaceName(req.Namespace); err != nil {
		return err
	}
	uid := req.NamespaceUID
	if uid == "" {
		uid = r.namespaceUIDForName(req.Namespace)
	}
	if err := validateNamespaceUID(uid); err != nil {
		return err
	}
	if !r.authSysNamespaceAllowed(req.Namespace, uid) {
		return fmt.Errorf("%w: namespace %q UID %q is not in the AUTH_SYS allowlist", ErrInsecureNFSIdentity, req.Namespace, uid)
	}
	if err := trustedClientAllowed(req.ClientAddress, r.cfg.AuthSysTrustedClients); err != nil {
		return fmt.Errorf("%w: %v", ErrInsecureNFSIdentity, err)
	}
	alloc, err := r.resolveIdentityDetailed(ctx, req.Namespace, uid)
	if err != nil {
		return err
	}
	if req.VolumeMountGroup != "" {
		requested, err := parseVolumeMountGroup(req.VolumeMountGroup, r.cfg.MinAllowedID)
		if err != nil {
			return err
		}
		if requested != alloc.identity.GID {
			return fmt.Errorf("%w: AUTH_SYS workload requested GID %d, namespace primary GID is %d",
				ErrInsecureNFSIdentity, requested, alloc.identity.GID)
		}
	}
	if r.cfg.AuthSysAdmission != nil {
		if err := r.cfg.AuthSysAdmission.AdmitAuthSysWorkload(ctx, req); err != nil {
			return fmt.Errorf("%w: AUTH_SYS workload admission rejected: %v", ErrInsecureNFSIdentity, err)
		}
	}
	return nil
}

func trustedClientAllowed(client string, allowlist []string) error {
	client = strings.TrimSpace(client)
	if client == "" {
		return fmt.Errorf("client address is required")
	}
	host := client
	if h, _, err := net.SplitHostPort(client); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return fmt.Errorf("client address %q is not an IP address", client)
	}
	for _, allowed := range allowlist {
		allowed = strings.TrimSpace(allowed)
		if strings.Contains(allowed, "/") {
			_, ipNet, err := net.ParseCIDR(allowed)
			if err == nil && ipNet.Contains(ip) {
				return nil
			}
			continue
		}
		if allowedIP := net.ParseIP(allowed); allowedIP != nil && allowedIP.Equal(ip) {
			return nil
		}
	}
	return fmt.Errorf("client %q is not in the trusted AUTH_SYS client list", client)
}

// VerifyMountIdentityPlan re-resolves the authoritative durable identity and
// rejects a forged, altered, or stale plan before publish/replay.
func (r *NamespaceIdentityResolver) VerifyMountIdentityPlan(ctx context.Context, plan *MountIdentityPlan, protocol protocol) error {
	if plan == nil {
		return fmt.Errorf("%w: nil mount identity plan", ErrMountPlanMismatch)
	}
	if err := plan.ValidateMountIdentityPlan(protocol); err != nil {
		return err
	}
	if plan.ClusterID != "" && plan.ClusterID != r.clusterID {
		return fmt.Errorf("%w: plan cluster %q does not match resolver cluster %q", ErrMountPlanMismatch, plan.ClusterID, r.clusterID)
	}
	expected, err := r.resolveVolumeMountGroup(ctx, plan.Namespace, plan.NamespaceUID, plan.VolumeID, plan.RequestedMountGroup, protocol)
	if err != nil {
		return err
	}
	if expected.NamespaceUID != plan.NamespaceUID || expected.UID != plan.UID || expected.GID != plan.GID ||
		expected.DirectoryMode != plan.DirectoryMode || expected.FileMode != plan.FileMode ||
		expected.TenantIdentity.AuthID != plan.TenantIdentity.AuthID ||
		expected.TenantIdentity.KerberosPrincipal != plan.TenantIdentity.KerberosPrincipal ||
		expected.TenantIdentity.ADDomain != plan.TenantIdentity.ADDomain ||
		expected.TenantIdentity.ADAccountName != plan.TenantIdentity.ADAccountName ||
		expected.TenantIdentity.ADGroupSID != plan.TenantIdentity.ADGroupSID ||
		expected.NFSSecFlavor != plan.NFSSecFlavor ||
		!equalStringSlices(expected.NFSMountOptions, plan.NFSMountOptions) ||
		!equalStringSlices(expected.SMBMountOptions, plan.SMBMountOptions) ||
		!equalStringSlices(expected.AuthSysTrustedClients, plan.AuthSysTrustedClients) ||
		!equalQumuloIdentity(expected.QumuloIdentity, plan.QumuloIdentity) ||
		!equalQumuloIdentity(expected.ADUser, plan.ADUser) ||
		!equalQumuloIdentity(expected.ADGroup, plan.ADGroup) ||
		!equalQumuloIdentity(expected.SMBTrustee, plan.SMBTrustee) ||
		expected.AuthSysAuthorized != plan.AuthSysAuthorized ||
		expected.RequestedMountGroup != plan.RequestedMountGroup ||
		expected.VolumeID != plan.VolumeID {
		return fmt.Errorf("%w: mount identity plan was altered or is stale", ErrMountPlanMismatch)
	}
	return nil
}

// VerifyMountIdentityPlanForVolume also proves the plan is bound to the exact
// signed volume ID supplied by the caller before replaying ownership/mounts.
func (r *NamespaceIdentityResolver) VerifyMountIdentityPlanForVolume(ctx context.Context, plan *MountIdentityPlan, volumeID string, protocol protocol) error {
	if strings.TrimSpace(volumeID) == "" {
		return fmt.Errorf("%w: volume ID is required", ErrInvalidExternalIdentity)
	}
	if plan == nil || plan.VolumeID != volumeID {
		return fmt.Errorf("%w: plan is bound to a different volume ID", ErrMountPlanMismatch)
	}
	return r.VerifyMountIdentityPlan(ctx, plan, protocol)
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalQumuloIdentity(a, b qumulo.Identity) bool {
	if a.Domain != b.Domain || a.AuthID != b.AuthID || a.SID != b.SID || a.Name != b.Name {
		return false
	}
	if (a.UID == nil) != (b.UID == nil) || (a.UID != nil && *a.UID != *b.UID) {
		return false
	}
	if (a.GID == nil) != (b.GID == nil) || (a.GID != nil && *a.GID != *b.GID) {
		return false
	}
	return true
}

func hasString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// parseVolumeMountGroup parses a strict base-10 CSI VOLUME_MOUNT_GROUP and
// rejects root, below-minimum IDs, and the all-ones unchanged-ID sentinel.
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
	if err := validateReservedID("volume mount group", gid, minAllowed); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrInvalidVolumeMountGroup, err)
	}
	return gid, nil
}

// buildQumuloIdentity builds the local POSIX/Core identity only. It never
// mixes an AD user name with an AD group SID; those live in separate plan
// fields (ADUser and ADGroup).
func buildQumuloIdentity(identity policy.TenantIdentity, effectiveGID uint32) qumulo.Identity {
	uid := int(identity.UID)
	gid := int(effectiveGID)
	return qumulo.Identity{
		AuthID: identity.AuthID,
		UID:    &uid,
		GID:    &gid,
	}
}

func buildADIdentities(identity policy.TenantIdentity, groupName, userSID string) (qumulo.Identity, qumulo.Identity) {
	var user, group qumulo.Identity
	if identity.ADAccountName != "" || userSID != "" {
		user = qumulo.Identity{
			Domain: "ACTIVE_DIRECTORY",
			Name:   identity.ADAccountName,
			SID:    userSID,
		}
	}
	if groupName != "" || identity.ADGroupSID != "" {
		group = qumulo.Identity{
			Domain: "ACTIVE_DIRECTORY",
			Name:   groupName,
			SID:    identity.ADGroupSID,
		}
	}
	return user, group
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
// ExternalIdentityMapper. User and group trustees are represented separately.
type ExternalIdentityMapping struct {
	Namespace         string
	KerberosPrincipal string
	ADDomain          string
	ADAccountName     string
	ADUserSID         string
	ADGroupName       string
	ADGroupSID        string
	QumuloIdentity    qumulo.Identity
}

// ExternalIdentityMapper maps a Kubernetes namespace to an external
// Kerberos/AD identity.
type ExternalIdentityMapper interface {
	MapNamespace(ctx context.Context, namespace string) (*ExternalIdentityMapping, error)
}

func qumuloIdentityEmpty(id qumulo.Identity) bool {
	return id.Domain == "" && id.AuthID == "" && id.SID == "" && id.Name == "" && id.UID == nil && id.GID == nil
}

func validateExternalIdentityMapping(namespace string, mapping *ExternalIdentityMapping) error {
	if mapping == nil {
		return fmt.Errorf("%w: nil mapping", ErrInvalidExternalIdentity)
	}
	if mapping.Namespace != "" && mapping.Namespace != namespace {
		return fmt.Errorf("%w: mapper returned namespace %q for %q", ErrInvalidExternalIdentity, mapping.Namespace, namespace)
	}
	for field, value := range map[string]string{
		"KerberosPrincipal": mapping.KerberosPrincipal,
		"ADDomain":          mapping.ADDomain,
		"ADAccountName":     mapping.ADAccountName,
		"ADGroupName":       mapping.ADGroupName,
	} {
		if value != "" {
			if err := validateIdentityString(field, value); err != nil {
				return err
			}
		}
	}
	if mapping.ADGroupSID != "" {
		if err := ValidateADGroupSID(mapping.ADGroupSID); err != nil {
			return err
		}
	}
	if mapping.ADUserSID != "" {
		if err := ValidateADGroupSID(mapping.ADUserSID); err != nil {
			return err
		}
	}
	if mapping.ADGroupSID != "" && mapping.ADGroupName == "" {
		return fmt.Errorf("%w: ADGroupSID requires ADGroupName", ErrInvalidExternalIdentity)
	}
	if mapping.ADUserSID != "" && mapping.ADAccountName == "" {
		return fmt.Errorf("%w: ADUserSID requires ADAccountName", ErrInvalidExternalIdentity)
	}
	if mapping.ADAccountName != "" && mapping.ADGroupName != "" && strings.EqualFold(mapping.ADAccountName, mapping.ADGroupName) {
		return fmt.Errorf("%w: AD user and group names must be separate", ErrInvalidExternalIdentity)
	}
	if mapping.ADUserSID != "" && mapping.ADGroupSID != "" && strings.EqualFold(mapping.ADUserSID, mapping.ADGroupSID) {
		return fmt.Errorf("%w: AD user and group SIDs must be separate", ErrInvalidExternalIdentity)
	}
	q := mapping.QumuloIdentity
	for field, value := range map[string]string{
		"QumuloIdentity.Domain": q.Domain,
		"QumuloIdentity.Name":   q.Name,
		"QumuloIdentity.SID":    q.SID,
		"QumuloIdentity.AuthID": q.AuthID,
	} {
		if value != "" {
			if err := validateIdentityString(field, value); err != nil {
				return err
			}
		}
	}
	if q.AuthID != "" {
		if err := validateCanonicalAuthID(q.AuthID); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidExternalIdentity, err)
		}
	}
	if q.SID != "" {
		if err := ValidateADGroupSID(q.SID); err != nil {
			return err
		}
	}
	if q.Name != "" && mapping.ADAccountName != "" && !strings.EqualFold(q.Name, mapping.ADAccountName) {
		return fmt.Errorf("%w: QumuloIdentity.Name %q disagrees with ADAccountName %q", ErrInvalidExternalIdentity, q.Name, mapping.ADAccountName)
	}
	if q.Name != "" && mapping.ADGroupName != "" && strings.EqualFold(q.Name, mapping.ADGroupName) {
		return fmt.Errorf("%w: QumuloIdentity.Name uses the AD group name as a user identity", ErrInvalidExternalIdentity)
	}
	if q.SID != "" && mapping.ADGroupSID != "" && strings.EqualFold(q.SID, mapping.ADGroupSID) {
		return fmt.Errorf("%w: QumuloIdentity.SID mixes the AD group SID into the user identity", ErrInvalidExternalIdentity)
	}
	if q.SID != "" && mapping.ADUserSID != "" && !strings.EqualFold(q.SID, mapping.ADUserSID) {
		return fmt.Errorf("%w: QumuloIdentity.SID disagrees with ADUserSID", ErrInvalidExternalIdentity)
	}
	if mapping.KerberosPrincipal == "" && mapping.ADDomain == "" && mapping.ADAccountName == "" &&
		mapping.ADUserSID == "" && mapping.ADGroupName == "" && mapping.ADGroupSID == "" &&
		qumuloIdentityEmpty(q) {
		return fmt.Errorf("%w: mapper returned an empty mapping", ErrInvalidExternalIdentity)
	}
	return nil
}

func requiredIdentityPresent(mapping *ExternalIdentityMapping) bool {
	if mapping == nil {
		return false
	}
	return mapping.KerberosPrincipal != "" || mapping.ADAccountName != "" ||
		mapping.ADGroupName != "" || mapping.ADGroupSID != "" ||
		mapping.ADUserSID != "" || mapping.ADDomain != "" ||
		mapping.QumuloIdentity.AuthID != "" || mapping.QumuloIdentity.Name != ""
}

// CachedIdentityMapper is a concurrency-safe, TTL-cached wrapper around an
// ExternalIdentityMapper. Lookups are coalesced per namespace key and updates
// are revision-checked so a slow old lookup can never overwrite a newer
// authoritative mapping. When Required is true backend errors and incomplete
// mappings fail closed; when false they yield a nil mapping.
type CachedIdentityMapper struct {
	// Inner is the backend mapper. TTL is the positive cache lifetime.
	// Required makes backend errors fail closed; when false errors yield a nil
	// mapping so callers can fall back to local namespace identity.
	Inner    ExternalIdentityMapper
	TTL      time.Duration
	Required bool

	now func() time.Time

	mu        sync.Mutex
	entries   map[string]identityCacheEntry
	inflight  map[string]*identityLookup
	revisions map[string]uint64
}

type identityCacheEntry struct {
	mapping  *ExternalIdentityMapping
	expires  time.Time
	revision uint64
}

type identityLookup struct {
	done      chan struct{}
	revision  uint64
	namespace string
	mapping   *ExternalIdentityMapping
	err       error
}

// NewCachedIdentityMapper wraps inner with a positive TTL cache. A nil inner
// mapper returns an error from MapNamespace when Required is true.
func NewCachedIdentityMapper(inner ExternalIdentityMapper, ttl time.Duration, required bool) *CachedIdentityMapper {
	return &CachedIdentityMapper{
		Inner:     inner,
		TTL:       ttl,
		Required:  required,
		now:       time.Now,
		entries:   make(map[string]identityCacheEntry),
		inflight:  make(map[string]*identityLookup),
		revisions: make(map[string]uint64),
	}
}

func (c *CachedIdentityMapper) cacheKey(namespace, namespaceUID string) string {
	if namespaceUID != "" {
		return "uid:" + namespace + "\x00" + namespaceUID
	}
	return "name:" + namespace
}

// MapNamespace returns the cached or freshly mapped identity for namespace.
func (c *CachedIdentityMapper) MapNamespace(ctx context.Context, namespace string) (*ExternalIdentityMapping, error) {
	return c.mapNamespaceKey(ctx, namespace, c.cacheKey(namespace, ""))
}

// MapNamespaceUID coalesces and caches by namespace UID as well as name so a
// recreated namespace with a new UID cannot reuse a stale mapping.
func (c *CachedIdentityMapper) MapNamespaceUID(ctx context.Context, namespace, namespaceUID string) (*ExternalIdentityMapping, error) {
	if err := validateNamespaceUID(namespaceUID); err != nil {
		return nil, err
	}
	return c.mapNamespaceKey(ctx, namespace, c.cacheKey(namespace, namespaceUID))
}

// InvalidateNamespace advances the authoritative revision for namespace and
// drops cached/in-flight mappings for every key representing that namespace.
func (c *CachedIdentityMapper) InvalidateNamespace(namespace string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]identityCacheEntry)
	}
	if c.inflight == nil {
		c.inflight = make(map[string]*identityLookup)
	}
	if c.revisions == nil {
		c.revisions = make(map[string]uint64)
	}
	keys := map[string]struct{}{c.cacheKey(namespace, ""): {}}
	for key, entry := range c.entries {
		if entry.mapping != nil && entry.mapping.Namespace == namespace {
			keys[key] = struct{}{}
		}
	}
	for key, lookup := range c.inflight {
		if lookup.namespace == namespace {
			keys[key] = struct{}{}
		}
	}
	for key := range keys {
		c.revisions[key]++
		delete(c.entries, key)
		delete(c.inflight, key)
	}
}

// InvalidateNamespaceUID invalidates only the mapping keyed by namespace UID.
func (c *CachedIdentityMapper) InvalidateNamespaceUID(namespace, namespaceUID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revisions == nil {
		c.revisions = make(map[string]uint64)
	}
	key := c.cacheKey(namespace, namespaceUID)
	c.revisions[key]++
	delete(c.entries, key)
	delete(c.inflight, key)
}

func (c *CachedIdentityMapper) mapNamespaceKey(ctx context.Context, namespace, key string) (*ExternalIdentityMapping, error) {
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

	for attempt := 0; attempt < 4; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		now := clock()
		c.mu.Lock()
		if c.entries == nil {
			c.entries = make(map[string]identityCacheEntry)
		}
		if c.inflight == nil {
			c.inflight = make(map[string]*identityLookup)
		}
		if c.revisions == nil {
			c.revisions = make(map[string]uint64)
		}
		if entry, ok := c.entries[key]; ok {
			if now.Before(entry.expires) && entry.revision == c.revisions[key] {
				mapping := cloneIdentityMapping(entry.mapping)
				c.mu.Unlock()
				return mapping, nil
			}
			delete(c.entries, key)
		}
		rev := c.revisions[key]
		if lookup := c.inflight[key]; lookup != nil {
			c.mu.Unlock()
			select {
			case <-lookup.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			c.mu.Lock()
			currentRev := c.revisions[key]
			mapping := cloneIdentityMapping(lookup.mapping)
			err := lookup.err
			lookupRev := lookup.revision
			c.mu.Unlock()
			if currentRev != lookupRev {
				continue
			}
			return mapping, err
		}
		lookup := &identityLookup{done: make(chan struct{}), revision: rev, namespace: namespace}
		c.inflight[key] = lookup
		c.mu.Unlock()

		var result *ExternalIdentityMapping
		var resultErr error
		cacheable := false
		if c.Inner == nil {
			resultErr = c.mappingError(namespace, fmt.Errorf("external identity mapper is not configured"))
		} else {
			mapping, err := c.Inner.MapNamespace(ctx, namespace)
			switch {
			case ctx.Err() != nil:
				resultErr = ctx.Err()
			case err != nil:
				resultErr = c.mappingError(namespace, err)
			case mapping == nil:
				if c.Required {
					resultErr = fmt.Errorf("%w for namespace %q: mapper returned no identity", ErrIdentityMappingFailed, namespace)
				}
			default:
				if err := validateExternalIdentityMapping(namespace, mapping); err != nil {
					resultErr = c.mappingError(namespace, err)
				} else if c.Required && !requiredIdentityPresent(mapping) {
					resultErr = c.mappingError(namespace, fmt.Errorf("%w for namespace %q: mapping is incomplete", ErrInvalidExternalIdentity, namespace))
				} else {
					result = cloneIdentityMapping(mapping)
					cacheable = true
				}
			}
		}

		c.mu.Lock()
		if c.inflight[key] == lookup {
			delete(c.inflight, key)
		}
		stale := c.revisions[key] != rev
		if resultErr == nil && result != nil && cacheable && c.TTL > 0 && !stale {
			c.entries[key] = identityCacheEntry{
				mapping:  cloneIdentityMapping(result),
				expires:  clock().Add(c.TTL),
				revision: rev,
			}
		}
		lookup.mapping = cloneIdentityMapping(result)
		lookup.err = resultErr
		close(lookup.done)
		c.mu.Unlock()

		if stale {
			// The authoritative mapping changed while this lookup was in
			// flight. Discard the old result and resolve against the new
			// revision instead of overwriting it.
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			continue
		}
		return cloneIdentityMapping(result), resultErr
	}
	if c.Required {
		return nil, fmt.Errorf("%w for namespace %q: %v", ErrIdentityMappingFailed, namespace, ErrIdentityMappingStale)
	}
	return nil, nil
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
	// Prefix is prepended to the namespace in account, group, and principal names.
	Prefix string
	// Domain is the AD domain used in <DOMAIN>\<prefix><namespace>.
	Domain string
	// GroupSID is intentionally forbidden. A single static group SID would make
	// every namespace share one ACL trustee. Use Verifier to resolve a distinct,
	// verified SID for each namespace's own group name instead.
	GroupSID string
	// Verifier resolves each namespace's distinct canonical AD user/group name
	// to its SID. The mapper verifies the SID is unique per namespace.
	Verifier ADIdentityVerifier
}

// KerberosADMapper implements ExternalIdentityMapper by formatting
// deterministic per-namespace Kerberos principals and distinct Active
// Directory user/group refs.
type KerberosADMapper struct {
	Realm    string
	Prefix   string
	Domain   string
	GroupSID string
	Verifier ADIdentityVerifier

	mu         sync.Mutex
	seenGroups map[string]string
	seenUsers  map[string]string
}

// NewKerberosADMapper validates cfg and returns a KerberosADMapper.
func NewKerberosADMapper(cfg KerberosADMapperConfig) (*KerberosADMapper, error) {
	m := &KerberosADMapper{
		Realm:    cfg.Realm,
		Prefix:   cfg.Prefix,
		Domain:   cfg.Domain,
		GroupSID: cfg.GroupSID,
		Verifier: cfg.Verifier,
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
		return fmt.Errorf("%w: static GroupSID %q is forbidden because it would share one AD trustee across namespaces; use per-namespace verifier resolution",
			ErrInvalidExternalIdentity, m.GroupSID)
	}
	return nil
}

// MapNamespace formats one namespace's Kerberos principal, AD user account,
// and distinct AD group trustee. The AD user and group are separate identities;
// no group SID is attached to the user identity. Repeated calls for another
// namespace with the same resolved trustee are rejected.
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
	accountShort := m.Prefix + namespace
	groupShort := accountShort + "-group"
	account := m.Domain + `\` + accountShort
	groupName := m.Domain + `\` + groupShort
	principal := accountShort + "@" + m.Realm

	var groupSID, userSID string
	if m.Verifier != nil {
		var err error
		groupSID, err = m.Verifier.ResolveIdentitySID(ctx, m.Domain, groupName)
		if err != nil {
			return nil, fmt.Errorf("%w: resolve AD group %q: %v", ErrInvalidExternalIdentity, groupName, err)
		}
		if err := ValidateADGroupSID(groupSID); err != nil {
			return nil, err
		}
		userSID, err = m.Verifier.ResolveIdentitySID(ctx, m.Domain, account)
		if err != nil {
			return nil, fmt.Errorf("%w: resolve AD user %q: %v", ErrInvalidExternalIdentity, account, err)
		}
		if err := ValidateADGroupSID(userSID); err != nil {
			return nil, err
		}
		if strings.EqualFold(groupSID, userSID) {
			return nil, fmt.Errorf("%w: namespace %q resolved identical AD user and group SIDs", ErrADTrusteeConflict, namespace)
		}
	}

	m.mu.Lock()
	if m.seenGroups == nil {
		m.seenGroups = make(map[string]string)
	}
	if m.seenUsers == nil {
		m.seenUsers = make(map[string]string)
	}
	for _, key := range []string{groupName, groupSID} {
		if key == "" {
			continue
		}
		key = strings.ToLower(key)
		if owner, ok := m.seenGroups[key]; ok && owner != namespace {
			m.mu.Unlock()
			return nil, fmt.Errorf("%w: AD group %q/%q already mapped to namespace %q", ErrADTrusteeConflict, groupName, groupSID, owner)
		}
	}
	for _, key := range []string{account, userSID} {
		if key == "" {
			continue
		}
		key = strings.ToLower(key)
		if owner, ok := m.seenUsers[key]; ok && owner != namespace {
			m.mu.Unlock()
			return nil, fmt.Errorf("%w: AD user %q/%q already mapped to namespace %q", ErrADTrusteeConflict, account, userSID, owner)
		}
		if owner, ok := m.seenGroups[key]; ok && owner != namespace {
			m.mu.Unlock()
			return nil, fmt.Errorf("%w: AD user identity collides with group trustee mapped to namespace %q", ErrADTrusteeConflict, owner)
		}
	}
	for _, key := range []string{groupName, groupSID} {
		if key == "" {
			continue
		}
		key = strings.ToLower(key)
		if owner, ok := m.seenUsers[key]; ok && owner != namespace {
			m.mu.Unlock()
			return nil, fmt.Errorf("%w: AD group identity collides with user trustee mapped to namespace %q", ErrADTrusteeConflict, owner)
		}
	}
	m.seenGroups[strings.ToLower(groupName)] = namespace
	m.seenUsers[strings.ToLower(account)] = namespace
	if groupSID != "" {
		m.seenGroups[strings.ToLower(groupSID)] = namespace
	}
	if userSID != "" {
		m.seenUsers[strings.ToLower(userSID)] = namespace
	}
	m.mu.Unlock()

	return &ExternalIdentityMapping{
		Namespace:         namespace,
		KerberosPrincipal: principal,
		ADDomain:          m.Domain,
		ADAccountName:     account,
		ADUserSID:         userSID,
		ADGroupName:       groupName,
		ADGroupSID:        groupSID,
		QumuloIdentity: qumulo.Identity{
			Domain: "ACTIVE_DIRECTORY",
			Name:   account,
			// No SID here: the group SID belongs only to ADGroup, and the user
			// identity is verified separately via ADUserSID.
		},
	}, nil
}
