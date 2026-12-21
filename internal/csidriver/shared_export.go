package csidriver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// Shared-subdirectory provisioning mode: instead of creating one NFS export
// (or SMB share) per PV, the driver ensures a single shared export/share at
// a configured base path and gives every PV its own subdirectory
// (basePath/<subdirName>) with its own Qumulo directory quota.
//
// Isolation boundary: every PV gets its own quota, lifecycle record and mount
// source rooted at its own subdirectory. MountSpec and signed volume handles
// include that child path for both NFS and SMB; publishing the common parent
// as a workload root is never required or accepted. Network restrictions on
// the shared parent remain a second, independent layer of access control.
//
// Every destructive or quota-changing operation first proves ownership: the
// subdirectory must be a direct child of the base path, its immutable
// directory ID must match the caller's handle, and the marker file stamped
// at provision time must name that exact directory, base path and shared
// export. A directory without a matching marker is never adopted, expanded
// or deleted (fail closed), mirroring the per-PV export mode's rule that an
// unclaimed directory is never taken over. The shared parent export/share
// and the base directory itself are never deleted or modified by
// per-subdirectory operations; the backend interface deliberately exposes
// no export/share delete at all.
//
// Provisioning is two-phase (see publishSharedMarker): a pending marker is
// written first and only the exclusive creation of the canonical published
// marker transitions the directory to published. Concurrent retries never
// adopt a pending directory, and rollback re-verifies that the directory
// is still unpublished before any tree-delete, aborting if a publication
// landed meanwhile (its response may simply have been lost).
//
// Shared roots must be disjoint: a base path that overlaps any other
// registered export/share backing path is refused, and a subdirectory
// tree-delete is refused while any export/share is rooted at or below the
// subdirectory. Both checks fail closed on listing errors.

var (
	errSharedSubdirUnowned = errors.New("shared subdirectory ownership marker is missing or does not match")
	errSharedSubdirInvalid = errors.New("invalid shared subdirectory name or path")
	// errSharedMarkerMissing distinguishes "no marker file yet" (a racing
	// provisioner may still be stamping it) from a present-but-wrong
	// marker, which is always a hard refusal.
	errSharedMarkerMissing = errors.New("shared subdirectory marker file is absent")
	// errSharedDeletionRecordMissing distinguishes "no controller deletion
	// record" (a bare 404 must leave quotas untouched) from a present but
	// mismatched record, which is a hard refusal.
	errSharedDeletionRecordMissing = errors.New("shared subdirectory deletion record is absent")
)

const (
	// Ownership records live in a controller-owned metadata directory under
	// the shared base, never inside a workload PV tree (where a workload
	// could delete or forge the marker).
	sharedSubdirMetadataDirName = ".qumulo-csi-shared-metadata"
	sharedSubdirMarkerSuffix    = ".json"
	// sharedSubdirMarkerName is kept as the logical marker filename stem for
	// validation/error compatibility; actual markers are stored at
	// <basePath>/.qumulo-csi-shared-metadata/<directoryID>.json.
	sharedSubdirMarkerName    = sharedSubdirMetadataDirName + sharedSubdirMarkerSuffix
	sharedSubdirMarkerVersion = 1
	// Marker lifecycle states. A marker with no state is a legacy
	// pre-two-phase marker and is treated as published.
	sharedMarkerStatePending   = "pending"
	sharedMarkerStatePublished = "published"
	// Controller-owned deletion records live outside every workload tree,
	// in this metadata directory directly under the shared base. A record
	// authorizes quota cleanup for one exact directory ID after the
	// directory itself is already gone; without one a 404 leaves quotas
	// untouched (see DeleteSubdir).
	sharedDeletionRecordDirName = ".qumulo-csi-shared-deletions"
	sharedDeletionRecordVersion = 1
	maxSharedSubdirMarker       = 64 << 10
	// A concurrent provisioner that loses the mkdir race can observe the
	// winner's directory before its published marker lands (only a pending
	// marker exists yet). Settle polls briefly for the canonical marker to
	// appear and verify, so same-name retries converge without weakening
	// the unowned-directory refusal (which still fails closed once the
	// window passes; a pending-only directory is never adopted).
	sharedMarkerPollAttempts = 200
	sharedMarkerPollInterval = 5 * time.Millisecond
)

// SharedExportBackend is the narrow set of Qumulo operations the shared-
// subdirectory manager needs. *qumulo.Connection satisfies every method
// except EnsureQuotaAtLeast's monotonic wrapper semantics and quota delete,
// so production code should use SharedExportBackendForConnection, which
// adapts a Connection (adding ETag compare-and-swap quota growth and quota
// delete). Implementations must report a missing object as a
// *qumulo.APIError for which IsNotFound is true, and a create conflict as
// one for which IsAlreadyExists is true; the manager relies on those to
// distinguish "absent, create it" from a real failure.
//
// EnsureQuotaAtLeast implementations MUST enforce EnsureQuotaAtLeast
// semantics: never shrink an existing limit, using an ETag/If-Match
// compare-and-swap retry loop (as *qumulo.Connection.EnsureQuotaAtLeast
// does), so a concurrent older, smaller expansion can never overwrite a
// newer, larger committed limit. There is deliberately no exact
// quota-set operation on this interface.
//
// Note what is absent: there is no export/share delete and no
// export/share patch. Per-subdirectory code can therefore never remove or
// retarget the shared parent, even if handed a stale or forged volume.
type SharedExportBackend interface {
	EnsureDirectory(ctx context.Context, fsPath, mode string) (*qumulo.FileAttributes, error)
	CreateDirectory(ctx context.Context, parent, name string) (*qumulo.FileAttributes, error)
	FileAttributes(ctx context.Context, fsPath string) (*qumulo.FileAttributes, error)
	CreateFile(ctx context.Context, parent, name string) (*qumulo.FileAttributes, error)
	WriteFileData(ctx context.Context, id string, data []byte) error
	ReadFileRange(ctx context.Context, id, snapshotID string, offset, length int64) ([]byte, error)
	TreeDelete(ctx context.Context, fileID string) error

	GetNFSExport(ctx context.Context, ref string) (*qumulo.NFSExport, error)
	CreateNFSExport(ctx context.Context, req qumulo.NFSExportRequest, allowFSPathCreate bool) (*qumulo.NFSExport, error)
	ListNFSExports(ctx context.Context) ([]qumulo.NFSExport, error)
	GetSMBShare(ctx context.Context, ref string) (*qumulo.SMBShare, error)
	CreateSMBShare(ctx context.Context, req qumulo.SMBShareRequest, allowFSPathCreate bool) (*qumulo.SMBShare, error)
	ListSMBShares(ctx context.Context) ([]qumulo.SMBShare, error)

	GetQuota(ctx context.Context, fileID string) (*qumulo.Quota, error)
	EnsureQuotaAtLeast(ctx context.Context, fileID string, limit int64) (int64, error)
	DeleteQuota(ctx context.Context, fileID string) error
	// SetDirectoryMode applies the configured POSIX mode to a provisioned
	// subdirectory after mkdir.
	SetDirectoryMode(ctx context.Context, fsPath, mode string) error
}

// SharedSubdirConfig carries the cluster-level defaults for shared-
// subdirectory provisioning. A zero field falls back as documented on the
// field; per-request overrides live on ProvisionSubdirRequest and
// SharedExportOptions.
type SharedSubdirConfig struct {
	// BasePath is the filesystem directory every PV subdirectory lives
	// under and the path the single shared export/share targets. It must
	// be a clean, absolute, non-root path. Per-request BasePath values
	// override it, but never mid-flight for an existing volume: the
	// marker binds each subdirectory to the base it was created under.
	BasePath string
	// Protocol is the default protocol when a request does not state one.
	// Empty means NFS.
	Protocol protocol
	// Server is the Qumulo data server placed in mount sources. It is
	// optional: node staging that knows its data server from its own
	// configuration can combine it with SharedMountSpec.ExportPath or
	// ShareName instead.
	Server                    string
	NFSExportPath             string
	SMBShareName              string
	AllowedNetworks           []string
	AllowAllHosts             bool
	DirectoryMode             string
	NFSRequirePrivilegedPort  bool
	NFSRootSquash             bool
	NFSAnonymousUID           string
	NFSAnonymousGID           string
	SMBTrustee                qumulo.Identity
	SMBAllowAllUsers          bool
	SMBRequireEncryption      bool
	SMBAccessBasedEnumeration bool
}

// SharedExportOptions overrides SharedSubdirConfig for one
// EnsureSharedExport call. Zero fields inherit from the config, except
// AllowedNetworks (nil inherits, non-nil replaces, including empty) and
// AllowAllHosts (nil inherits). Boolean feature flags can only be enabled
// by an override, never disabled relative to the config.
type SharedExportOptions struct {
	ExportPath      string
	ShareName       string
	Description     string
	AllowedNetworks []string
	AllowAllHosts   *bool

	NFSRequirePrivilegedPort bool
	NFSRootSquash            bool
	NFSAnonymousUID          string
	NFSAnonymousGID          string

	SMBTrustee                qumulo.Identity
	SMBAllowAllUsers          bool
	SMBRequireEncryption      bool
	SMBAccessBasedEnumeration bool

	DirectoryMode string
}

// SharedExport identifies the single shared NFS export or SMB share every
// subdirectory under one base path is reached through.
type SharedExport struct {
	ID           string
	Protocol     protocol
	BasePath     string
	ExportPath   string // NFS only
	ShareName    string // SMB only
	ResourceName string // ExportPath for NFS, ShareName for SMB
}

// SharedExportID returns the stable Qumulo ID of the shared export/share.
func (e SharedExport) SharedExportID() string { return e.ID }

// ProvisionSubdirRequest asks for one PV subdirectory under a base path.
type ProvisionSubdirRequest struct {
	// VolumeName is the CSI/PV name and the subdirectory's identity. When
	// SubdirName is empty the subdirectory name is derived from it with
	// volumeResourceName, so CreateVolume retries map to the same path.
	VolumeName string
	// SubdirName optionally pins the subdirectory name directly. It must
	// be a single path component (see validateSharedSubdirName).
	SubdirName string
	// BasePath overrides the manager config base for this request.
	BasePath string
	// Protocol overrides the manager config protocol for this request.
	Protocol protocol
	// Server overrides the config server recorded for MountSpec.
	Server string
	// CapacityBytes is the requested per-subdirectory quota. Zero uses
	// the driver's default volume size.
	CapacityBytes int64
	// QuotaBytes is an alias for CapacityBytes, accepted so callers that
	// think in quotas do not need a second spelling. Setting both to
	// different non-zero values is an error.
	QuotaBytes int64
}

// SharedSubdirVolume is the durable identity of one provisioned PV
// subdirectory. Everything needed to expand, delete or mount it later is
// carried here and re-verified against Core state before any mutation.
type SharedSubdirVolume struct {
	Protocol       protocol
	VolumeName     string
	Server         string
	BasePath       string
	ExportPath     string // NFS shared export path; empty for SMB
	ShareName      string // SMB shared share name; empty for NFS
	SubdirName     string
	FullPath       string
	DirectoryID    string
	SharedExportID string
	QuotaBytes     int64
}

// SharedMountSpec is what node staging needs for one subdirectory volume:
// Source already names exactly this PV's child and is mounted directly.
// RelativePath is a POSIX relative path with no leading slash and is the
// validated SubdirName, useful for independent remote-identity checks.
type SharedMountSpec struct {
	Protocol protocol
	// Source is the isolated per-PVC mount source. ParentSource is retained
	// only for diagnostics and legacy staging code; it must never be published
	// as a workload root.
	Source         string
	ParentSource   string
	ExportPath     string
	ShareName      string
	RelativePath   string
	SubdirName     string
	FullPath       string
	BasePath       string
	SharedExportID string
	DirectoryID    string
}

// SharedSubdirManager provisions and manages PV subdirectories under one
// shared export/share. It is safe for concurrent use: it holds no mutable
// state beyond its immutable config, and all cluster state lives in Core.
type SharedSubdirManager struct {
	backend SharedExportBackend
	cfg     SharedSubdirConfig
}

// NewSharedSubdirManager validates cfg and binds it to backend.
func NewSharedSubdirManager(backend SharedExportBackend, cfg SharedSubdirConfig) (*SharedSubdirManager, error) {
	if backend == nil {
		return nil, fmt.Errorf("shared subdirectory backend is required")
	}
	if cfg.BasePath != "" {
		clean, err := validateSharedBasePath(cfg.BasePath)
		if err != nil {
			return nil, err
		}
		cfg.BasePath = clean
	}
	if cfg.Protocol != "" && cfg.Protocol != protocolNFS && cfg.Protocol != protocolSMB {
		return nil, fmt.Errorf("shared subdirectory protocol %q must be %q or %q", cfg.Protocol, protocolNFS, protocolSMB)
	}
	if cfg.NFSExportPath != "" {
		if _, err := validatedVolumePath("shared NFS export path", cfg.NFSExportPath, true); err != nil {
			return nil, err
		}
	}
	if cfg.SMBShareName != "" {
		if err := validateSharedShareName(cfg.SMBShareName); err != nil {
			return nil, err
		}
	}
	if cfg.DirectoryMode != "" && !modePattern.MatchString(cfg.DirectoryMode) {
		return nil, fmt.Errorf("shared subdirectory directoryMode %q must be a four-digit octal mode", cfg.DirectoryMode)
	}
	if cfg.Server != "" {
		if err := validateDataServer(cfg.Server); err != nil {
			return nil, fmt.Errorf("shared subdirectory server: %w", err)
		}
	}
	cfg.AllowedNetworks = append([]string(nil), cfg.AllowedNetworks...)
	return &SharedSubdirManager{backend: backend, cfg: cfg}, nil
}

// Config returns a copy of the manager's configuration.
func (m *SharedSubdirManager) Config() SharedSubdirConfig {
	cfg := m.cfg
	cfg.AllowedNetworks = append([]string(nil), m.cfg.AllowedNetworks...)
	return cfg
}

// NewSharedSubdirManagerForConnection builds a manager backed by a live
// Qumulo connection via SharedExportBackendForConnection.
func NewSharedSubdirManagerForConnection(conn *qumulo.Connection, cfg SharedSubdirConfig) (*SharedSubdirManager, error) {
	if conn == nil {
		return nil, fmt.Errorf("qumulo connection is required")
	}
	return NewSharedSubdirManager(SharedExportBackendForConnection(conn), cfg)
}

// SharedExportBackendForConnection adapts a *qumulo.Connection to
// SharedExportBackend. The connection supplies every operation except a
// quota delete, which the adapter composes as a DELETE on the quota
// endpoint; quota growth delegates to Connection.EnsureQuotaAtLeast,
// whose ETag/If-Match compare-and-swap retry loop provides the monotonic
// (never-shrink) semantics the manager requires.
func SharedExportBackendForConnection(conn *qumulo.Connection) SharedExportBackend {
	return &qumuloConnectionSharedBackend{conn: conn}
}

type qumuloConnectionSharedBackend struct {
	conn *qumulo.Connection
}

var _ SharedExportBackend = (*qumuloConnectionSharedBackend)(nil)

func (b *qumuloConnectionSharedBackend) EnsureDirectory(ctx context.Context, fsPath, mode string) (*qumulo.FileAttributes, error) {
	return b.conn.EnsureDirectory(ctx, fsPath, mode)
}

func (b *qumuloConnectionSharedBackend) CreateDirectory(ctx context.Context, parent, name string) (*qumulo.FileAttributes, error) {
	return b.conn.CreateDirectory(ctx, parent, name)
}

func (b *qumuloConnectionSharedBackend) SetDirectoryMode(ctx context.Context, fsPath, mode string) error {
	return b.conn.PatchFileMode(ctx, fsPath, mode)
}

func (b *qumuloConnectionSharedBackend) FileAttributes(ctx context.Context, fsPath string) (*qumulo.FileAttributes, error) {
	return b.conn.FileAttributes(ctx, fsPath)
}

func (b *qumuloConnectionSharedBackend) CreateFile(ctx context.Context, parent, name string) (*qumulo.FileAttributes, error) {
	return b.conn.CreateFile(ctx, parent, name)
}

func (b *qumuloConnectionSharedBackend) WriteFileData(ctx context.Context, id string, data []byte) error {
	return b.conn.WriteFileData(ctx, id, data)
}

func (b *qumuloConnectionSharedBackend) ReadFileRange(ctx context.Context, id, snapshotID string, offset, length int64) ([]byte, error) {
	return b.conn.ReadFileRange(ctx, id, snapshotID, offset, length)
}

func (b *qumuloConnectionSharedBackend) TreeDelete(ctx context.Context, fileID string) error {
	return b.conn.TreeDelete(ctx, fileID)
}

func (b *qumuloConnectionSharedBackend) GetNFSExport(ctx context.Context, ref string) (*qumulo.NFSExport, error) {
	return b.conn.GetNFSExport(ctx, ref)
}

func (b *qumuloConnectionSharedBackend) CreateNFSExport(ctx context.Context, req qumulo.NFSExportRequest, allowFSPathCreate bool) (*qumulo.NFSExport, error) {
	return b.conn.CreateNFSExport(ctx, req, allowFSPathCreate)
}

func (b *qumuloConnectionSharedBackend) ListNFSExports(ctx context.Context) ([]qumulo.NFSExport, error) {
	return b.conn.ListNFSExports(ctx)
}

func (b *qumuloConnectionSharedBackend) GetSMBShare(ctx context.Context, ref string) (*qumulo.SMBShare, error) {
	return b.conn.GetSMBShare(ctx, ref)
}

func (b *qumuloConnectionSharedBackend) CreateSMBShare(ctx context.Context, req qumulo.SMBShareRequest, allowFSPathCreate bool) (*qumulo.SMBShare, error) {
	return b.conn.CreateSMBShare(ctx, req, allowFSPathCreate)
}

func (b *qumuloConnectionSharedBackend) ListSMBShares(ctx context.Context) ([]qumulo.SMBShare, error) {
	return b.conn.ListSMBShares(ctx, false)
}

func (b *qumuloConnectionSharedBackend) GetQuota(ctx context.Context, fileID string) (*qumulo.Quota, error) {
	return b.conn.GetQuota(ctx, fileID)
}

// EnsureQuotaAtLeast delegates to Connection.EnsureQuotaAtLeast, whose
// read / ETag-conditional-write retry loop creates or grows the quota and
// never shrinks it: an older smaller expansion that loses the
// compare-and-swap race re-reads and observes the larger committed limit
// instead of overwriting it.
func (b *qumuloConnectionSharedBackend) EnsureQuotaAtLeast(ctx context.Context, fileID string, limit int64) (int64, error) {
	if fileID == "" || limit < 0 {
		return 0, fmt.Errorf("quota requires a file ID and non-negative limit")
	}
	return b.conn.EnsureQuotaAtLeast(ctx, fileID, limit)
}

// DeleteQuota removes a directory quota. A missing quota is success so
// DeleteSubdir retries after a partially completed deletion can finish.
func (b *qumuloConnectionSharedBackend) DeleteQuota(ctx context.Context, fileID string) error {
	if strings.TrimSpace(fileID) == "" {
		return fmt.Errorf("quota file ID is required")
	}
	_, err := b.conn.DoJSON(ctx, http.MethodDelete, "/v1/files/quotas/"+url.PathEscape(fileID), nil, nil, nil, nil)
	if err != nil {
		if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
			return nil
		}
		return err
	}
	return nil
}

func sharedNotFound(err error) bool {
	api, ok := qumulo.AsAPIError(err)
	return ok && api.IsNotFound()
}

func sharedAlreadyExists(err error) bool {
	api, ok := qumulo.AsAPIError(err)
	return ok && api.IsAlreadyExists()
}

// cleanSharedFSPath normalizes a backed filesystem path for overlap
// comparisons. An empty path cleans to "" (never overlaps anything).
func cleanSharedFSPath(p string) string {
	if p == "" {
		return ""
	}
	clean := path.Clean(p)
	if clean == "." {
		return ""
	}
	return clean
}

// sharedPathsOverlap reports whether two filesystem paths are equal or one
// is an ancestor of the other. Shared roots must be disjoint under this
// relation: an export rooted anywhere inside another export's tree (or
// vice versa) makes a later tree-delete of one root destroy the other
// root's backing data.
func sharedPathsOverlap(a, b string) bool {
	a, b = cleanSharedFSPath(a), cleanSharedFSPath(b)
	if a == "" || b == "" {
		return false
	}
	return sharedPathWithin(a, b) || sharedPathWithin(b, a)
}

// sharedPathEqualOrDescendant reports whether p equals ancestor or lies
// strictly below it. The shared parent export targets an ancestor of every
// PV subdirectory (allowed); an export rooted at or below a PV
// subdirectory blocks that subdirectory's tree-delete.
func sharedPathEqualOrDescendant(p, ancestor string) bool {
	p, ancestor = cleanSharedFSPath(p), cleanSharedFSPath(ancestor)
	if p == "" || ancestor == "" {
		return false
	}
	return sharedPathWithin(p, ancestor)
}

// sharedPathWithin reports whether cleaned p equals cleaned ancestor or
// lies strictly below it, treating the root as ancestor of every absolute
// path.
func sharedPathWithin(p, ancestor string) bool {
	if ancestor == "/" {
		return strings.HasPrefix(p, "/")
	}
	return p == ancestor || strings.HasPrefix(p, ancestor+"/")
}

func sameSharedStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	as := append([]string(nil), a...)
	bs := append([]string(nil), b...)
	slices.Sort(as)
	slices.Sort(bs)
	return slices.Equal(as, bs)
}

func sameSharedRights(a, b []qumulo.SMBRight) bool {
	if len(a) != len(b) {
		return false
	}
	as := make([]string, len(a))
	for i, r := range a {
		as[i] = string(r)
	}
	bs := make([]string, len(b))
	for i, r := range b {
		bs[i] = string(r)
	}
	return sameSharedStringSet(as, bs)
}

func newSharedOwnerToken() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate shared subdirectory owner token: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

// validateSharedBasePath accepts only a clean, absolute, non-root path
// that does not overlap the driver's private restore/snapshot state — the
// same rules parseVolumeOptions applies to a volume basePath.
func validateSharedBasePath(value string) (string, error) {
	clean, err := validatedVolumePath("shared basePath", value, false)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errSharedSubdirInvalid, err)
	}
	for _, component := range strings.Split(clean, "/") {
		if strings.HasPrefix(component, ".csi-restore-") || strings.HasPrefix(component, ".csi-snapshot-") ||
			component == sharedSubdirMetadataDirName || component == sharedDeletionRecordDirName {
			return "", fmt.Errorf("%w: shared basePath %q overlaps private CSI state", errSharedSubdirInvalid, value)
		}
	}
	return clean, nil
}

func (m *SharedSubdirManager) sharedDirectoryMode() string {
	return firstNonEmpty(m.cfg.DirectoryMode, "0777")
}

func sharedSubdirMetadataDir(basePath string) string {
	return path.Join(basePath, sharedSubdirMetadataDirName)
}

func sharedSubdirMarkerPath(basePath, directoryID string) (string, error) {
	if !validFileIDToken(directoryID) {
		return "", fmt.Errorf("%w: directory ID %q is invalid for a marker path", errSharedSubdirInvalid, directoryID)
	}
	return path.Join(sharedSubdirMetadataDir(basePath), directoryID+sharedSubdirMarkerSuffix), nil
}

// validateSharedSubdirName accepts exactly one safe path component: it can
// never escape the base directory (no separators, no "." / "..", no
// absolute form), never name driver-private state (no leading dot), and
// never carry control characters or trailing dots/spaces that filesystems
// silently fold.
func validateSharedSubdirName(name string) error {
	if name == "" || len(name) > 255 || name != strings.TrimSpace(name) {
		return fmt.Errorf("%w: subdirectory name %q must be a single non-empty path component", errSharedSubdirInvalid, name)
	}
	if name == "." || name == ".." || strings.HasPrefix(name, ".") {
		return fmt.Errorf("%w: subdirectory name %q must not be a dot component or hidden name", errSharedSubdirInvalid, name)
	}
	if strings.ContainsAny(name, "/\\") || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: subdirectory name %q contains a path separator or control character", errSharedSubdirInvalid, name)
	}
	if path.Base(name) != name || path.Clean(name) != name {
		return fmt.Errorf("%w: subdirectory name %q is not a single clean path component", errSharedSubdirInvalid, name)
	}
	if strings.TrimRight(name, ". ") != name {
		return fmt.Errorf("%w: subdirectory name %q must not end with a dot or space", errSharedSubdirInvalid, name)
	}
	return nil
}

func validateSharedShareName(name string) error {
	if name == "" || name != strings.TrimSpace(name) || name == "." || name == ".." ||
		strings.ContainsAny(name, "/\\") || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: SMB share name %q must be a single non-empty component without separators", errSharedSubdirInvalid, name)
	}
	return nil
}

func sharedExportDescription(proto protocol, basePath string) string {
	return fmt.Sprintf("Managed by %s; shared-subdir; protocol=%s; base=%s", DefaultDriverName, proto, basePath)
}

func isZeroSharedIdentity(id qumulo.Identity) bool {
	return id.Domain == "" && id.AuthID == "" && id.SID == "" && id.Name == "" && id.UID == nil && id.GID == nil
}

// EnsureSharedExport idempotently ensures the single shared export (NFS)
// or share (SMB) for basePath exists. The first caller creates it; every
// later caller — including a concurrent creator that loses the create
// race — observes the same resource and returns it. An existing resource
// is returned as-is after proving it targets exactly basePath and that
// its effective access policy (host restrictions, read-only and identity
// settings, SMB encryption) still matches the requested policy: it is
// never patched, retargeted or replaced, so a compatible operator-created
// shared export at the right path keeps working, while an incompatible
// one is refused with a conflict error. A same-name resource targeting
// a different filesystem path is likewise a hard conflict. The base path
// must additionally be disjoint from every other registered export/share
// root (see checkDisjointSharedBase); any overlap fails closed.
func (m *SharedSubdirManager) EnsureSharedExport(ctx context.Context, proto protocol, basePath string, opts SharedExportOptions) (SharedExport, error) {
	if m == nil || m.backend == nil {
		return SharedExport{}, fmt.Errorf("shared subdirectory manager is not configured")
	}
	if ctx == nil {
		return SharedExport{}, fmt.Errorf("context is required")
	}
	if proto != protocolNFS && proto != protocolSMB {
		return SharedExport{}, fmt.Errorf("%w: protocol %q must be %q or %q", errSharedSubdirInvalid, proto, protocolNFS, protocolSMB)
	}
	basePath, err := validateSharedBasePath(basePath)
	if err != nil {
		return SharedExport{}, err
	}
	networks := m.cfg.AllowedNetworks
	if opts.AllowedNetworks != nil {
		networks = opts.AllowedNetworks
	}
	allowAll := m.cfg.AllowAllHosts
	if opts.AllowAllHosts != nil {
		allowAll = *opts.AllowAllHosts
	}
	if !allowAll && len(networks) == 0 {
		return SharedExport{}, fmt.Errorf("shared %s export at %q requires allowedNetworks, or an explicit allowAllHosts=true", proto, basePath)
	}
	description := opts.Description
	if description == "" {
		description = sharedExportDescription(proto, basePath)
	}

	switch proto {
	case protocolNFS:
		exportPath := firstNonEmpty(opts.ExportPath, m.cfg.NFSExportPath, basePath)
		if _, err := validatedVolumePath("shared NFS export path", exportPath, true); err != nil {
			return SharedExport{}, fmt.Errorf("%w: %v", errSharedSubdirInvalid, err)
		}
		desired := m.sharedNFSRequest(basePath, exportPath, description, networks, allowAll, opts)
		desiredRestriction := desired.Restrictions[0]
		// Fail closed: the base must be disjoint from every other
		// registered export/share root before we reuse or create
		// anything (the one exported root being ensured is exempt).
		if err := m.checkDisjointSharedBase(ctx, proto, basePath, exportPath, ""); err != nil {
			return SharedExport{}, err
		}
		current, err := m.backend.GetNFSExport(ctx, exportPath)
		if err == nil && current != nil {
			return sharedNFSExportForBase(current, proto, basePath, exportPath, desiredRestriction)
		}
		if err != nil && !sharedNotFound(err) {
			return SharedExport{}, err
		}
		// Absent: make the base directory exist, then create exactly once.
		// A racing creator surfaces as AlreadyExists and is reconciled by
		// the authoritative re-read below.
		if _, err := m.backend.EnsureDirectory(ctx, basePath, ""); err != nil {
			return SharedExport{}, fmt.Errorf("ensure shared base directory %q: %w", basePath, err)
		}
		created, err := m.backend.CreateNFSExport(ctx, desired, false)
		if err == nil {
			if created == nil || created.ID == "" {
				return SharedExport{}, fmt.Errorf("creating shared NFS export %q returned no identity", exportPath)
			}
			return sharedNFSExportForBase(created, proto, basePath, exportPath, desiredRestriction)
		}
		if !sharedAlreadyExists(err) {
			return SharedExport{}, err
		}
		current, getErr := m.backend.GetNFSExport(ctx, exportPath)
		if getErr != nil {
			return SharedExport{}, fmt.Errorf("reconcile shared NFS export %q after create conflict: %w (create error: %v)", exportPath, getErr, err)
		}
		return sharedNFSExportForBase(current, proto, basePath, exportPath, desiredRestriction)

	default: // protocolSMB
		shareName := firstNonEmpty(opts.ShareName, m.cfg.SMBShareName)
		if shareName == "" {
			shareName = volumeResourceName(basePath)
		}
		if err := validateSharedShareName(shareName); err != nil {
			return SharedExport{}, err
		}
		desired, err := m.sharedSMBRequest(basePath, shareName, description, networks, allowAll, opts)
		if err != nil {
			return SharedExport{}, err
		}
		// Fail closed on disjointness exactly as in the NFS branch.
		if err := m.checkDisjointSharedBase(ctx, proto, basePath, "", shareName); err != nil {
			return SharedExport{}, err
		}
		current, err := m.backend.GetSMBShare(ctx, shareName)
		if err == nil && current != nil {
			return sharedSMBForBase(current, proto, basePath, shareName, desired)
		}
		if err != nil && !sharedNotFound(err) {
			return SharedExport{}, err
		}
		if _, err := m.backend.EnsureDirectory(ctx, basePath, ""); err != nil {
			return SharedExport{}, fmt.Errorf("ensure shared base directory %q: %w", basePath, err)
		}
		created, err := m.backend.CreateSMBShare(ctx, desired, false)
		if err == nil {
			if created == nil || created.ID == "" {
				return SharedExport{}, fmt.Errorf("creating shared SMB share %q returned no identity", shareName)
			}
			return sharedSMBForBase(created, proto, basePath, shareName, desired)
		}
		if !sharedAlreadyExists(err) {
			return SharedExport{}, err
		}
		current, getErr := m.backend.GetSMBShare(ctx, shareName)
		if getErr != nil {
			return SharedExport{}, fmt.Errorf("reconcile shared SMB share %q after create conflict: %w (create error: %v)", shareName, getErr, err)
		}
		return sharedSMBForBase(current, proto, basePath, shareName, desired)
	}
}

func sharedNFSExportForBase(current *qumulo.NFSExport, proto protocol, basePath, exportPath string, desired qumulo.NFSRestriction) (SharedExport, error) {
	if current == nil || current.ID == "" {
		return SharedExport{}, fmt.Errorf("shared NFS export %q returned no identity", exportPath)
	}
	if current.ExportPath != exportPath {
		return SharedExport{}, fmt.Errorf("%w: NFS export %q resolved to %q", errVolumeIdentityChanged, exportPath, current.ExportPath)
	}
	if current.FSPath != basePath {
		return SharedExport{}, fmt.Errorf("%w: NFS export %q targets %q, refusing to retarget it to shared base %q", errVolumeConflict, exportPath, current.FSPath, basePath)
	}
	if err := verifySharedNFSExportPolicy(current, desired); err != nil {
		return SharedExport{}, err
	}
	return SharedExport{ID: current.ID, Protocol: proto, BasePath: basePath, ExportPath: exportPath, ResourceName: exportPath}, nil
}

func sharedSMBForBase(current *qumulo.SMBShare, proto protocol, basePath, shareName string, desired qumulo.SMBShareRequest) (SharedExport, error) {
	if current == nil || current.ID == "" {
		return SharedExport{}, fmt.Errorf("shared SMB share %q returned no identity", shareName)
	}
	if current.ShareName != shareName {
		return SharedExport{}, fmt.Errorf("%w: SMB share %q resolved to %q", errVolumeIdentityChanged, shareName, current.ShareName)
	}
	if current.FSPath != basePath {
		return SharedExport{}, fmt.Errorf("%w: SMB share %q targets %q, refusing to retarget it to shared base %q", errVolumeConflict, shareName, current.FSPath, basePath)
	}
	if err := verifySharedSMBSharePolicy(current, desired); err != nil {
		return SharedExport{}, err
	}
	return SharedExport{ID: current.ID, Protocol: proto, BasePath: basePath, ShareName: shareName, ResourceName: shareName}, nil
}

// verifySharedNFSExportPolicy proves an existing (or race-won) NFS export's
// effective restrictions still match the requested policy. An export may
// carry additional restrictions for other host groups; the restriction
// governing exactly the requested hosts must match on read-only-ness,
// privileged-port requirement, authentication mode and user mapping
// (including root-squash target identities). Anything else is refused:
// reusing a looser export would silently widen the trust boundary the
// shared mode relies on.
func verifySharedNFSExportPolicy(current *qumulo.NFSExport, desired qumulo.NFSRestriction) error {
	mismatch := func(format string, args ...any) error {
		return fmt.Errorf("%w: existing NFS export %q access policy mismatch: %s", errVolumeConflict, current.ExportPath, fmt.Sprintf(format, args...))
	}
	if len(current.Restrictions) == 0 {
		return mismatch("export carries no host restrictions")
	}
	var effective *qumulo.NFSRestriction
	for i := range current.Restrictions {
		if sameSharedStringSet(current.Restrictions[i].HostRestrictions, desired.HostRestrictions) {
			effective = &current.Restrictions[i]
			break
		}
	}
	if effective == nil {
		return mismatch("no restriction governs the requested hosts %v", desired.HostRestrictions)
	}
	if effective.ReadOnly != desired.ReadOnly {
		return mismatch("restriction for hosts %v is read-only=%t, requested %t", desired.HostRestrictions, effective.ReadOnly, desired.ReadOnly)
	}
	if effective.RequirePrivilegedPort != desired.RequirePrivilegedPort {
		return mismatch("restriction for hosts %v requires privileged port=%t, requested %t", desired.HostRestrictions, effective.RequirePrivilegedPort, desired.RequirePrivilegedPort)
	}
	auth := effective.RequiredAuthenticationMode
	if auth == "" {
		auth = qumulo.NFSAuthNone
	}
	if auth != desired.RequiredAuthenticationMode {
		return mismatch("restriction for hosts %v requires authentication %q, requested %q", desired.HostRestrictions, auth, desired.RequiredAuthenticationMode)
	}
	if effective.UserMapping != desired.UserMapping {
		return mismatch("restriction for hosts %v maps users as %q, requested %q", desired.HostRestrictions, effective.UserMapping, desired.UserMapping)
	}
	if desired.UserMapping == qumulo.NFSMapRoot {
		if !sameSharedNFSIdentity(effective.MapToUser, desired.MapToUser) || !sameSharedNFSIdentity(effective.MapToGroup, desired.MapToGroup) {
			return mismatch("restriction for hosts %v root-squash target identities differ from the requested policy", desired.HostRestrictions)
		}
	}
	return nil
}

func sameSharedNFSIdentity(a, b *qumulo.NFSIdentity) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.IDType == b.IDType && a.IDValue == b.IDValue
}

// verifySharedSMBSharePolicy proves an existing (or race-won) SMB share's
// effective policy still matches the requested one: encryption and
// access-based-enumeration requirements, the network permission governing
// exactly the requested address ranges with exactly the requested rights
// (and no DENIED entry overriding them), and an ALLOWED identity
// permission for the requested trustee with exactly the requested rights.
// Create-mode fields are checked only when Core reports them. Mismatches
// are refused rather than silently adopting a looser share.
func verifySharedSMBSharePolicy(current *qumulo.SMBShare, desired qumulo.SMBShareRequest) error {
	mismatch := func(format string, args ...any) error {
		return fmt.Errorf("%w: existing SMB share %q access policy mismatch: %s", errVolumeConflict, current.ShareName, fmt.Sprintf(format, args...))
	}
	if current.RequireEncryption != desired.RequireEncryption {
		return mismatch("requireEncryption=%t, requested %t", current.RequireEncryption, desired.RequireEncryption)
	}
	if current.AccessBasedEnumerationEnabled != desired.AccessBasedEnumerationEnabled {
		return mismatch("accessBasedEnumerationEnabled=%t, requested %t", current.AccessBasedEnumerationEnabled, desired.AccessBasedEnumerationEnabled)
	}
	if len(desired.NetworkPermissions) == 0 || len(desired.Permissions) == 0 {
		return mismatch("requested policy is incomplete")
	}
	desiredNet := desired.NetworkPermissions[0]
	netOK := false
	for _, perm := range current.NetworkPermissions {
		if !sameSharedStringSet(perm.AddressRanges, desiredNet.AddressRanges) {
			continue
		}
		if perm.Type == qumulo.SMBPermissionDenied && len(perm.Rights) > 0 {
			return mismatch("a DENIED network permission overrides the requested ranges %v", desiredNet.AddressRanges)
		}
		if perm.Type == qumulo.SMBPermissionAllowed && sameSharedRights(perm.Rights, desiredNet.Rights) {
			netOK = true
		}
	}
	if !netOK {
		return mismatch("no ALLOWED network permission for the requested ranges %v with rights %v", desiredNet.AddressRanges, desiredNet.Rights)
	}
	desiredPerm := desired.Permissions[0]
	permOK := false
	for _, perm := range current.Permissions {
		if perm.Type == qumulo.SMBPermissionAllowed && sameSharedRights(perm.Rights, desiredPerm.Rights) && sharedIdentityMatches(desiredPerm.Trustee, perm.Trustee) {
			permOK = true
			break
		}
	}
	if !permOK {
		return mismatch("no ALLOWED identity permission for the requested trustee with rights %v", desiredPerm.Rights)
	}
	if current.DefaultFileCreateMode != "" && desired.DefaultFileCreateMode != "" && current.DefaultFileCreateMode != desired.DefaultFileCreateMode {
		return mismatch("defaultFileCreateMode=%q, requested %q", current.DefaultFileCreateMode, desired.DefaultFileCreateMode)
	}
	if current.DefaultDirectoryCreateMode != "" && desired.DefaultDirectoryCreateMode != "" && current.DefaultDirectoryCreateMode != desired.DefaultDirectoryCreateMode {
		return mismatch("defaultDirectoryCreateMode=%q, requested %q", current.DefaultDirectoryCreateMode, desired.DefaultDirectoryCreateMode)
	}
	if current.BytesPerSector != "" && desired.BytesPerSector != "" && current.BytesPerSector != desired.BytesPerSector {
		return mismatch("bytesPerSector=%q, requested %q", current.BytesPerSector, desired.BytesPerSector)
	}
	return nil
}

// sharedIdentityMatches reports whether every populated field of the
// requested trustee is reflected in the trustee Core reports. Core may
// resolve additional fields (e.g. a display name) on read; those are
// tolerated, but any field the request pins must match exactly
// (case-insensitively for domain/name/SID).
func sharedIdentityMatches(want, got qumulo.Identity) bool {
	if want.AuthID != "" && want.AuthID != got.AuthID {
		return false
	}
	if want.SID != "" && !strings.EqualFold(want.SID, got.SID) {
		return false
	}
	if want.Domain != "" && !strings.EqualFold(want.Domain, got.Domain) {
		return false
	}
	if want.Name != "" && !strings.EqualFold(want.Name, got.Name) {
		return false
	}
	if want.UID != nil && (got.UID == nil || *want.UID != *got.UID) {
		return false
	}
	if want.GID != nil && (got.GID == nil || *want.GID != *got.GID) {
		return false
	}
	return true
}

// checkDisjointSharedBase lists every registered NFS export and SMB share
// and refuses basePath when it overlaps (equals, is an ancestor of, or is
// a descendant of) any backing path other than the very export/share this
// call is ensuring. Overlapping roots would let a later tree-delete of
// one root destroy another root's live backing data. Listing failures
// fail closed.
func (m *SharedSubdirManager) checkDisjointSharedBase(ctx context.Context, proto protocol, basePath, exportPath, shareName string) error {
	exports, err := m.backend.ListNFSExports(ctx)
	if err != nil {
		return fmt.Errorf("list NFS exports to verify disjoint shared base %q: %w", basePath, err)
	}
	for _, export := range exports {
		fsPath := cleanSharedFSPath(export.FSPath)
		if fsPath == "" {
			continue
		}
		if proto == protocolNFS && export.ExportPath == exportPath && fsPath == basePath {
			continue // the shared export being ensured
		}
		if sharedPathsOverlap(fsPath, basePath) {
			return fmt.Errorf("%w: shared base %q overlaps NFS export %q rooted at %q; shared roots must be disjoint", errVolumeConflict, basePath, export.ExportPath, export.FSPath)
		}
	}
	shares, err := m.backend.ListSMBShares(ctx)
	if err != nil {
		return fmt.Errorf("list SMB shares to verify disjoint shared base %q: %w", basePath, err)
	}
	for _, share := range shares {
		fsPath := cleanSharedFSPath(share.FSPath)
		if fsPath == "" {
			continue
		}
		if proto == protocolSMB && share.ShareName == shareName && fsPath == basePath {
			continue // the shared share being ensured
		}
		if sharedPathsOverlap(fsPath, basePath) {
			return fmt.Errorf("%w: shared base %q overlaps SMB share %q rooted at %q; shared roots must be disjoint", errVolumeConflict, basePath, share.ShareName, share.FSPath)
		}
	}
	return nil
}

// assertNoNestedExportOverSubdir fails closed when any registered NFS
// export or SMB share is rooted at or below fullPath. Such a nested root
// would be destroyed by tree-deleting the subdirectory, so deletion is
// refused until the nested export/share is removed deliberately. The
// shared parent export (rooted at an ancestor) never triggers this.
func (m *SharedSubdirManager) assertNoNestedExportOverSubdir(ctx context.Context, fullPath string) error {
	exports, err := m.backend.ListNFSExports(ctx)
	if err != nil {
		return fmt.Errorf("list NFS exports before deleting %q: %w", fullPath, err)
	}
	for _, export := range exports {
		if sharedPathEqualOrDescendant(export.FSPath, fullPath) {
			return fmt.Errorf("%w: refusing to delete %q: NFS export %q is rooted at %q inside it", errVolumeConflict, fullPath, export.ExportPath, export.FSPath)
		}
	}
	shares, err := m.backend.ListSMBShares(ctx)
	if err != nil {
		return fmt.Errorf("list SMB shares before deleting %q: %w", fullPath, err)
	}
	for _, share := range shares {
		if sharedPathEqualOrDescendant(share.FSPath, fullPath) {
			return fmt.Errorf("%w: refusing to delete %q: SMB share %q is rooted at %q inside it", errVolumeConflict, fullPath, share.ShareName, share.FSPath)
		}
	}
	return nil
}

func (m *SharedSubdirManager) sharedNFSRequest(basePath, exportPath, description string, networks []string, allowAll bool, opts SharedExportOptions) qumulo.NFSExportRequest {
	hosts := append([]string(nil), networks...)
	if allowAll {
		hosts = []string{}
	}
	rootSquash := m.cfg.NFSRootSquash || opts.NFSRootSquash
	restriction := qumulo.NFSRestriction{
		HostRestrictions:           hosts,
		RequirePrivilegedPort:      m.cfg.NFSRequirePrivilegedPort || opts.NFSRequirePrivilegedPort,
		ReadOnly:                   false,
		RequiredAuthenticationMode: qumulo.NFSAuthNone,
		UserMapping:                qumulo.NFSMapNone,
	}
	if rootSquash {
		uid := firstNonEmpty(opts.NFSAnonymousUID, m.cfg.NFSAnonymousUID, "65534")
		gid := firstNonEmpty(opts.NFSAnonymousGID, m.cfg.NFSAnonymousGID, "65534")
		restriction.UserMapping = qumulo.NFSMapRoot
		restriction.MapToUser = &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityUID, IDValue: uid}
		restriction.MapToGroup = &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityGID, IDValue: gid}
	}
	return qumulo.NFSExportRequest{
		ExportPath:   exportPath,
		FSPath:       basePath,
		Description:  description,
		Restrictions: []qumulo.NFSRestriction{restriction},
	}
}

func (m *SharedSubdirManager) sharedSMBRequest(basePath, shareName, description string, networks []string, allowAll bool, opts SharedExportOptions) (qumulo.SMBShareRequest, error) {
	trustee := m.cfg.SMBTrustee
	if !isZeroSharedIdentity(opts.SMBTrustee) {
		trustee = opts.SMBTrustee
	}
	if isZeroSharedIdentity(trustee) {
		if !m.cfg.SMBAllowAllUsers && !opts.SMBAllowAllUsers {
			return qumulo.SMBShareRequest{}, fmt.Errorf("shared SMB share %q requires a trustee (config SMBTrustee) or explicit allowAllSMBUsers", shareName)
		}
		trustee = qumulo.Identity{Domain: "WORLD", Name: "Everyone"}
	}
	shareRights := []qumulo.SMBRight{qumulo.SMBRightRead, qumulo.SMBRightWrite}
	ranges := []string{}
	if !allowAll {
		ranges = append([]string(nil), networks...)
	}
	mode := firstNonEmpty(opts.DirectoryMode, m.cfg.DirectoryMode, "0777")
	return qumulo.SMBShareRequest{
		ShareName:   shareName,
		FSPath:      basePath,
		Description: description,
		Permissions: []qumulo.SMBSharePermission{{
			Type:    qumulo.SMBPermissionAllowed,
			Trustee: trustee,
			Rights:  shareRights,
		}},
		NetworkPermissions: []qumulo.SMBNetworkPermission{{
			Type:          qumulo.SMBPermissionAllowed,
			AddressRanges: ranges,
			Rights:        append([]qumulo.SMBRight(nil), shareRights...),
		}},
		AccessBasedEnumerationEnabled: m.cfg.SMBAccessBasedEnumeration || opts.SMBAccessBasedEnumeration,
		DefaultFileCreateMode:         "0666",
		DefaultDirectoryCreateMode:    mode,
		BytesPerSector:                "512",
		RequireEncryption:             m.cfg.SMBRequireEncryption || opts.SMBRequireEncryption,
	}, nil
}

// sharedSubdirMarker is the ownership record stamped inside every
// provisioned subdirectory. It binds the subdirectory's immutable
// directory ID to the base path, shared export identity and volume name
// that created it, so later expand/delete operations fail closed on any
// mismatch instead of guessing from a path.
//
// Provisioning writes it in two phases: first a pending marker (state
// "pending", under the pending marker name, carrying a per-attempt owner
// token), then the canonical published marker. Only a published marker
// under the canonical name confers ownership; a pending marker never does.
// Legacy markers written before two-phase provisioning carry no state and
// are treated as published.
type sharedSubdirMarker struct {
	Version        int    `json:"version"`
	State          string `json:"state,omitempty"`
	OwnerToken     string `json:"ownerToken,omitempty"`
	VolumeName     string `json:"volumeName"`
	SubdirName     string `json:"subdirName"`
	BasePath       string `json:"basePath"`
	FullPath       string `json:"fullPath"`
	DirectoryID    string `json:"directoryID"`
	Protocol       string `json:"protocol"`
	SharedExportID string `json:"sharedExportID"`
	QuotaBytes     int64  `json:"quotaBytes"`
}

type sharedMarkerExpectation struct {
	basePath       string
	fullPath       string
	subdirName     string
	directoryID    string
	volumeName     string // empty skips the check
	sharedExportID string // empty skips the check
	proto          protocol
	ownerToken     string // empty skips the check
	allowPending   bool   // pending-file read-back only; canonical markers must be published
}

func verifySharedMarker(marker sharedSubdirMarker, want sharedMarkerExpectation) error {
	if marker.Version != sharedSubdirMarkerVersion {
		return fmt.Errorf("%w: %w: marker version %d is not supported", errVolumeConflict, errSharedSubdirUnowned, marker.Version)
	}
	switch marker.State {
	case "", sharedMarkerStatePublished:
		// Published ("" is a legacy pre-two-phase marker).
	case sharedMarkerStatePending:
		if !want.allowPending {
			return fmt.Errorf("%w: %w: marker for directory %q is still pending, not published", errVolumeConflict, errSharedSubdirUnowned, marker.DirectoryID)
		}
	default:
		return fmt.Errorf("%w: %w: marker state %q is not recognized", errVolumeConflict, errSharedSubdirUnowned, marker.State)
	}
	if want.ownerToken != "" && marker.OwnerToken != want.ownerToken {
		return fmt.Errorf("%w: %w: marker owner token does not match the publishing attempt", errVolumeConflict, errSharedSubdirUnowned)
	}
	if marker.DirectoryID != want.directoryID || !validFileIDToken(marker.DirectoryID) {
		return fmt.Errorf("%w: marker directory %q does not match expected directory %q", errVolumeIdentityChanged, marker.DirectoryID, want.directoryID)
	}
	if marker.BasePath != want.basePath || marker.FullPath != want.fullPath || marker.SubdirName != want.subdirName {
		return fmt.Errorf("%w: %w: marker names %q under %q, expected %q under %q",
			errVolumeConflict, errSharedSubdirUnowned, marker.FullPath, marker.BasePath, want.fullPath, want.basePath)
	}
	if want.volumeName != "" && marker.VolumeName != want.volumeName {
		return fmt.Errorf("%w: %w: marker volume %q does not match %q", errVolumeConflict, errSharedSubdirUnowned, marker.VolumeName, want.volumeName)
	}
	if want.sharedExportID != "" && marker.SharedExportID != want.sharedExportID {
		return fmt.Errorf("%w: %w: marker shared export %q does not match %q", errVolumeConflict, errSharedSubdirUnowned, marker.SharedExportID, want.sharedExportID)
	}
	if want.proto != "" && marker.Protocol != string(want.proto) {
		return fmt.Errorf("%w: %w: marker protocol %q does not match %q", errVolumeConflict, errSharedSubdirUnowned, marker.Protocol, want.proto)
	}
	return nil
}

func (m *SharedSubdirManager) readSharedMarker(ctx context.Context, basePath, directoryID string) (sharedSubdirMarker, error) {
	markerPath, err := sharedSubdirMarkerPath(basePath, directoryID)
	if err != nil {
		return sharedSubdirMarker{}, err
	}
	return m.readSharedMarkerAt(ctx, markerPath)
}

func (m *SharedSubdirManager) readSharedMarkerAt(ctx context.Context, markerPath string) (sharedSubdirMarker, error) {
	attrs, err := m.backend.FileAttributes(ctx, markerPath)
	if err != nil {
		if sharedNotFound(err) {
			return sharedSubdirMarker{}, fmt.Errorf("%w: %w: %w: no marker at %q", errVolumeConflict, errSharedSubdirUnowned, errSharedMarkerMissing, markerPath)
		}
		return sharedSubdirMarker{}, err
	}
	if attrs == nil || attrs.ID == "" || (attrs.Type != "" && attrs.Type != qumulo.FileTypeFile) {
		return sharedSubdirMarker{}, fmt.Errorf("%w: %w: marker at %q is not a readable file", errVolumeConflict, errSharedSubdirUnowned, markerPath)
	}
	size, err := strconv.ParseInt(strings.TrimSpace(attrs.Size), 10, 64)
	if err != nil || size <= 0 || size > maxSharedSubdirMarker {
		return sharedSubdirMarker{}, fmt.Errorf("%w: %w: marker at %q has invalid size %q", errVolumeConflict, errSharedSubdirUnowned, markerPath, attrs.Size)
	}
	raw, err := m.backend.ReadFileRange(ctx, attrs.ID, "", 0, size)
	if err != nil {
		return sharedSubdirMarker{}, fmt.Errorf("read shared subdirectory marker %q: %w", markerPath, err)
	}
	if int64(len(raw)) != size {
		return sharedSubdirMarker{}, fmt.Errorf("%w: %w: marker at %q read %d of %d bytes", errVolumeConflict, errSharedSubdirUnowned, markerPath, len(raw), size)
	}
	var marker sharedSubdirMarker
	if err := json.Unmarshal(raw, &marker); err != nil {
		return sharedSubdirMarker{}, fmt.Errorf("%w: %w: marker at %q is malformed: %v", errVolumeConflict, errSharedSubdirUnowned, markerPath, err)
	}
	return marker, nil
}

// publishSharedMarker durably transitions a freshly created subdirectory
// from pending to published ownership:
//
//  1. A pending marker (per-attempt owner token, state "pending") is
//     created exclusively under the pending marker name and verified by
//     read-back. Its presence alone never confers ownership: readers only
//     ever read the canonical marker, so concurrent retries cannot adopt
//     a pending directory.
//  2. Publication is the exclusive creation of the canonical marker name —
//     the single atomic transition. Only the mkdir winner (the attempt
//     holding the owner token) ever reaches this step. The published
//     content is then written and verified by read-back before success is
//     reported; a canonical marker that exists but does not yet verify is
//     an in-flight publication, which settle polls briefly for.
//
// Any failure returns an error whose outcome may be ambiguous (a response
// can be lost after Core commits). Callers MUST NOT blindly tree-delete on
// such an error: they must run rollbackUnpublishedSubdir, which re-proves
// the directory is still unpublished before deleting and aborts when a
// publication has in fact landed.
func (m *SharedSubdirManager) publishSharedMarker(ctx context.Context, basePath string, marker sharedSubdirMarker) error {
	token, err := newSharedOwnerToken()
	if err != nil {
		return err
	}
	canonicalPath, err := sharedSubdirMarkerPath(basePath, marker.DirectoryID)
	if err != nil {
		return err
	}
	pendingPath := canonicalPath + ".pending"
	metadataDir := sharedSubdirMetadataDir(basePath)
	if _, err := m.backend.EnsureDirectory(ctx, metadataDir, "0700"); err != nil {
		return fmt.Errorf("ensure shared subdirectory metadata directory %q: %w", metadataDir, err)
	}
	expectation := func(state string) sharedMarkerExpectation {
		return sharedMarkerExpectation{
			basePath:       marker.BasePath,
			fullPath:       marker.FullPath,
			subdirName:     marker.SubdirName,
			directoryID:    marker.DirectoryID,
			volumeName:     marker.VolumeName,
			sharedExportID: marker.SharedExportID,
			proto:          protocol(marker.Protocol),
			ownerToken:     token,
			allowPending:   state == sharedMarkerStatePending,
		}
	}

	// Phase 1: pending marker, exclusively created and verified.
	pending := marker
	pending.State = sharedMarkerStatePending
	pending.OwnerToken = token
	pendingAttrs, err := m.createAndWriteSharedMarker(ctx, pendingPath, pending)
	if err != nil {
		return err
	}
	gotPending, err := m.readSharedMarkerAt(ctx, pendingPath)
	if err != nil {
		return err
	}
	if err := verifySharedMarker(gotPending, expectation(sharedMarkerStatePending)); err != nil {
		return err
	}

	// Phase 2: the atomic publish transition — exclusive creation of the
	// canonical marker name.
	published := marker
	published.State = sharedMarkerStatePublished
	published.OwnerToken = token
	raw, err := json.Marshal(published)
	if err != nil {
		return fmt.Errorf("encode shared subdirectory marker: %w", err)
	}
	canonicalAttrs, err := m.backend.CreateFile(ctx, metadataDir, path.Base(canonicalPath))
	if err != nil {
		if sharedAlreadyExists(err) {
			// Another attempt (or a committed-but-unacknowledged earlier
			// publish) already claimed the canonical name. Publication is
			// done iff the canonical marker verifies as ours; otherwise
			// fail — rollback will observe the canonical marker and abort.
			got, readErr := m.readSharedMarker(ctx, basePath, marker.DirectoryID)
			if readErr == nil && verifySharedMarker(got, expectation(sharedMarkerStatePublished)) == nil {
				return nil
			}
		}
		return fmt.Errorf("publish shared subdirectory marker in %q: %w", basePath, err)
	}
	if canonicalAttrs == nil || canonicalAttrs.ID == "" {
		return fmt.Errorf("publishing shared subdirectory marker in %q returned no identity", basePath)
	}
	if err := m.backend.WriteFileData(ctx, canonicalAttrs.ID, raw); err != nil {
		// Ambiguous: Core may have committed the write. The caller must
		// rollback through rollbackUnpublishedSubdir, which aborts when
		// the canonical marker is present.
		return fmt.Errorf("write published shared subdirectory marker in %q: %w", basePath, err)
	}
	got, err := m.readSharedMarker(ctx, basePath, marker.DirectoryID)
	if err != nil {
		return err
	}
	if err := verifySharedMarker(got, expectation(sharedMarkerStatePublished)); err != nil {
		return err
	}
	// Best-effort removal of the pending marker; a residue is harmless
	// because only the canonical marker confers ownership.
	if pendingAttrs != nil && pendingAttrs.ID != "" {
		removeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		_ = m.backend.TreeDelete(removeCtx, pendingAttrs.ID)
		cancel()
	}
	return nil
}

func (m *SharedSubdirManager) createAndWriteSharedMarker(ctx context.Context, markerPath string, marker sharedSubdirMarker) (*qumulo.FileAttributes, error) {
	raw, err := json.Marshal(marker)
	if err != nil {
		return nil, fmt.Errorf("encode shared subdirectory marker: %w", err)
	}
	parent, name := path.Dir(markerPath), path.Base(markerPath)
	attrs, err := m.backend.CreateFile(ctx, parent, name)
	if err != nil {
		return nil, fmt.Errorf("create shared subdirectory marker %q in %q: %w", name, parent, err)
	}
	if attrs == nil || attrs.ID == "" {
		return nil, fmt.Errorf("creating shared subdirectory marker %q in %q returned no identity", name, parent)
	}
	if err := m.backend.WriteFileData(ctx, attrs.ID, raw); err != nil {
		return nil, fmt.Errorf("write shared subdirectory marker %q in %q: %w", name, parent, err)
	}
	return attrs, nil
}

// ensureSharedQuota brings the directory's quota to at least capacity and
// returns the resulting limit. It delegates to the backend's
// EnsureQuotaAtLeast, whose ETag/If-Match compare-and-swap retry loop
// (Connection.EnsureQuotaAtLeast in production) guarantees monotonicity:
// an older, smaller expansion that loses the race re-reads and observes
// the newer, larger committed limit instead of overwriting it, so
// concurrent expansions and out-of-order retries can never shrink a
// quota. A zero capacity means "no quota requested": the current limit
// (if any) is reported unchanged.
func (m *SharedSubdirManager) ensureSharedQuota(ctx context.Context, directoryID string, capacity int64) (int64, error) {
	if capacity <= 0 {
		current, err := m.backend.GetQuota(ctx, directoryID)
		if err == nil {
			if current == nil {
				return 0, fmt.Errorf("quota for directory %q returned no record", directoryID)
			}
			return current.Limit, nil
		}
		if sharedNotFound(err) {
			return 0, nil
		}
		return 0, err
	}
	result, err := m.backend.EnsureQuotaAtLeast(ctx, directoryID, capacity)
	if err != nil {
		return 0, fmt.Errorf("ensure quota at least %d for directory %q: %w", capacity, directoryID, err)
	}
	if result < capacity {
		return 0, fmt.Errorf("quota backend returned limit %d below requested %d for directory %q, refusing to report a shrink", result, capacity, directoryID)
	}
	return result, nil
}

func (m *SharedSubdirManager) resolveProvision(req ProvisionSubdirRequest) (basePath, subdirName, fullPath, volumeName string, proto protocol, capacity int64, server string, err error) {
	basePath = req.BasePath
	if basePath == "" {
		basePath = m.cfg.BasePath
	}
	if basePath == "" {
		return "", "", "", "", "", 0, "", fmt.Errorf("%w: shared basePath is required (request or config)", errSharedSubdirInvalid)
	}
	basePath, err = validateSharedBasePath(basePath)
	if err != nil {
		return "", "", "", "", "", 0, "", err
	}

	volumeName = firstNonEmpty(req.VolumeName, req.SubdirName)
	subdirName = req.SubdirName
	if subdirName == "" {
		if req.VolumeName == "" {
			return "", "", "", "", "", 0, "", fmt.Errorf("%w: volume name or subdirectory name is required", errSharedSubdirInvalid)
		}
		subdirName = volumeResourceName(req.VolumeName)
	}
	if err := validateSharedSubdirName(subdirName); err != nil {
		return "", "", "", "", "", 0, "", err
	}
	if volumeName == "" {
		volumeName = subdirName
	}
	fullPath = path.Join(basePath, subdirName)
	if fullPath == basePath || path.Dir(fullPath) != basePath || !strings.HasPrefix(fullPath, basePath+"/") {
		return "", "", "", "", "", 0, "", fmt.Errorf("%w: subdirectory path %q escapes base %q", errSharedSubdirInvalid, fullPath, basePath)
	}

	proto = req.Protocol
	if proto == "" {
		proto = m.cfg.Protocol
	}
	if proto == "" {
		proto = protocolNFS
	}
	if proto != protocolNFS && proto != protocolSMB {
		return "", "", "", "", "", 0, "", fmt.Errorf("%w: protocol %q must be %q or %q", errSharedSubdirInvalid, proto, protocolNFS, protocolSMB)
	}

	capacity = req.CapacityBytes
	if req.QuotaBytes != 0 {
		if capacity != 0 && capacity != req.QuotaBytes {
			return "", "", "", "", "", 0, "", fmt.Errorf("%w: capacityBytes %d and quotaBytes %d disagree", errSharedSubdirInvalid, capacity, req.QuotaBytes)
		}
		capacity = req.QuotaBytes
	}
	if capacity < 0 {
		return "", "", "", "", "", 0, "", fmt.Errorf("%w: capacity must not be negative", errSharedSubdirInvalid)
	}
	if capacity == 0 {
		capacity = defaultVolumeBytes
	}

	server = firstNonEmpty(req.Server, m.cfg.Server)
	return basePath, subdirName, fullPath, volumeName, proto, capacity, server, nil
}

func buildSharedVolume(shared SharedExport, server, volumeName, subdirName, fullPath, directoryID string, quotaBytes int64) SharedSubdirVolume {
	vol := SharedSubdirVolume{
		Protocol:       shared.Protocol,
		VolumeName:     volumeName,
		Server:         server,
		BasePath:       shared.BasePath,
		ExportPath:     shared.ExportPath,
		ShareName:      shared.ShareName,
		SubdirName:     subdirName,
		FullPath:       fullPath,
		DirectoryID:    directoryID,
		SharedExportID: shared.ID,
		QuotaBytes:     quotaBytes,
	}
	return vol
}

// ProvisionSubdir creates (or, on a same-name retry, re-validates) one PV
// subdirectory under the shared export. All validation — name traversal,
// base path, capacity, protocol — happens before any cluster mutation, so
// a rejected request creates nothing at all. The shared export is ensured
// first and then reused by every later PV; only the subdirectory creation
// is new per volume.
//
// Idempotency: if the subdirectory already exists with a valid marker for
// this volume name, the same directory is returned and its quota is raised
// to at least the requested capacity (never lowered). An existing
// subdirectory without a matching marker is refused, never adopted: the
// caller must remove the foreign directory deliberately before retrying.
func (m *SharedSubdirManager) ProvisionSubdir(ctx context.Context, req ProvisionSubdirRequest) (SharedSubdirVolume, error) {
	if m == nil || m.backend == nil {
		return SharedSubdirVolume{}, fmt.Errorf("shared subdirectory manager is not configured")
	}
	if ctx == nil {
		return SharedSubdirVolume{}, fmt.Errorf("context is required")
	}
	basePath, subdirName, fullPath, volumeName, proto, capacity, server, err := m.resolveProvision(req)
	if err != nil {
		return SharedSubdirVolume{}, err
	}

	shared, err := m.EnsureSharedExport(ctx, proto, basePath, SharedExportOptions{})
	if err != nil {
		return SharedSubdirVolume{}, err
	}

	// Existing subdirectory: adopt only through a matching marker.
	attrs, err := m.backend.FileAttributes(ctx, fullPath)
	if err == nil && attrs != nil {
		return m.settleExistingSubdir(ctx, shared, server, volumeName, subdirName, basePath, fullPath, capacity)
	}
	if err != nil && !sharedNotFound(err) {
		return SharedSubdirVolume{}, err
	}

	created, createErr := m.backend.CreateDirectory(ctx, basePath, subdirName)
	if createErr != nil {
		if sharedAlreadyExists(createErr) {
			// A concurrent provisioner (or a lost create response) won the
			// mkdir. Reconcile through the marker exactly like a retry;
			// settle polls briefly for the winner's marker to land.
			return m.settleExistingSubdir(ctx, shared, server, volumeName, subdirName, basePath, fullPath, capacity)
		}
		return SharedSubdirVolume{}, fmt.Errorf("create shared subdirectory %q: %w", fullPath, createErr)
	}
	if created == nil || created.ID == "" {
		return SharedSubdirVolume{}, fmt.Errorf("creating shared subdirectory %q returned no identity", fullPath)
	}
	if created.Type != "" && created.Type != qumulo.FileTypeDirectory {
		return SharedSubdirVolume{}, fmt.Errorf("%w: created path %q is not a directory", errVolumeIdentityChanged, fullPath)
	}

	if err := m.backend.SetDirectoryMode(ctx, fullPath, m.sharedDirectoryMode()); err != nil {
		m.rollbackUnpublishedSubdir(ctx, basePath, fullPath, created.ID)
		return SharedSubdirVolume{}, fmt.Errorf("set shared subdirectory mode on %q: %w", fullPath, err)
	}
	marker := sharedSubdirMarker{
		Version:        sharedSubdirMarkerVersion,
		VolumeName:     volumeName,
		SubdirName:     subdirName,
		BasePath:       basePath,
		FullPath:       fullPath,
		DirectoryID:    created.ID,
		Protocol:       string(proto),
		SharedExportID: shared.ID,
		QuotaBytes:     capacity,
	}
	if err := m.publishSharedMarker(ctx, basePath, marker); err != nil {
		// The publish outcome may be ambiguous: a committed write whose
		// response was lost looks exactly like a failure. Roll back only
		// after re-proving the directory is still unpublished — a
		// concurrent retry may already have adopted a directory whose
		// publication landed, and live PV data must never be tree-deleted
		// from under it. (See rollbackUnpublishedSubdir.)
		m.rollbackUnpublishedSubdir(ctx, basePath, fullPath, created.ID)
		return SharedSubdirVolume{}, err
	}
	quota, err := m.ensureSharedQuota(ctx, created.ID, capacity)
	if err != nil {
		// The marker is published; a retry re-enters through
		// settleExistingSubdir and repairs the quota.
		return SharedSubdirVolume{}, err
	}
	return buildSharedVolume(shared, server, volumeName, subdirName, fullPath, created.ID, quota), nil
}

// rollbackUnpublishedSubdir removes a just-created subdirectory only when
// it is provably still unpublished. It re-reads the directory by immutable
// ID and probes for the canonical published marker: present (in any form,
// even unverifiable) means a publication landed or is in flight, so the
// rollback aborts and the directory — possibly already adopted by a
// concurrent retry — is left untouched for settleExistingSubdir to repair.
// Any doubt (unreadable identity, listing failure, a nested export inside
// the directory) also aborts; a wedged unpublished directory is recoverable
// by an operator, deleted live PV data is not. Only a clean "still
// unpublished" verdict tree-deletes, by immutable ID, never by path.
func (m *SharedSubdirManager) rollbackUnpublishedSubdir(ctx context.Context, basePath, fullPath, directoryID string) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()

	attrs, err := m.backend.FileAttributes(cleanupCtx, directoryID)
	if err != nil {
		if sharedNotFound(err) {
			return // already gone; nothing to roll back
		}
		return // fail closed: cannot prove identity, leave the directory
	}
	if attrs == nil || attrs.ID != directoryID {
		return
	}
	markerPath, markerPathErr := sharedSubdirMarkerPath(basePath, directoryID)
	if markerPathErr != nil {
		return
	}
	if _, err := m.backend.FileAttributes(cleanupCtx, markerPath); err == nil {
		return // published (or publication in flight): abort rollback
	} else if !sharedNotFound(err) {
		return // unreadable: fail closed
	}
	if err := m.assertNoNestedExportOverSubdir(cleanupCtx, fullPath); err != nil {
		return // nested root appeared inside the pending directory: abort
	}
	_ = m.backend.TreeDelete(cleanupCtx, directoryID)
}

// settleExistingSubdir validates an existing subdirectory against its
// marker and the caller's identity, then ensures its quota. It is the only
// path by which a pre-existing directory can be returned as a volume.
// Only the canonical published marker is ever read here, so a directory
// with merely a pending marker (a racing provisioner mid-publish, or a
// crashed attempt) is never adopted. While the canonical marker is
// missing or not yet verifiable (publication in flight) it polls briefly;
// a marker that verifies but names a different volume/export/directory,
// a changed directory identity, or a vanished directory fails immediately,
// and a directory that stays unpublished past the poll window is refused
// as unowned rather than guessed at.
func (m *SharedSubdirManager) settleExistingSubdir(ctx context.Context, shared SharedExport, server, volumeName, subdirName, basePath, fullPath string, capacity int64) (SharedSubdirVolume, error) {
	for attempt := 0; ; attempt++ {
		attrs, err := m.backend.FileAttributes(ctx, fullPath)
		if err != nil {
			return SharedSubdirVolume{}, err
		}
		if attrs == nil || attrs.ID == "" {
			return SharedSubdirVolume{}, fmt.Errorf("%w: existing path %q returned no identity", errVolumeIdentityChanged, fullPath)
		}
		if attrs.Type != "" && attrs.Type != qumulo.FileTypeDirectory {
			return SharedSubdirVolume{}, fmt.Errorf("%w: existing path %q is not a directory", errVolumeIdentityChanged, fullPath)
		}
		marker, err := m.readSharedMarker(ctx, basePath, attrs.ID)
		if err != nil {
			// Missing or not-yet-verifiable canonical marker: a racing
			// provisioner may be mid-publish (pending marker written,
			// canonical write in flight). Poll briefly; adoption happens
			// only once the published marker verifies below — never on a
			// pending marker. After the window the directory is refused
			// as unowned (the returned error preserves that wrapping).
			if attempt >= sharedMarkerPollAttempts {
				return SharedSubdirVolume{}, err
			}
			timer := time.NewTimer(sharedMarkerPollInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return SharedSubdirVolume{}, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		if err := verifySharedMarker(marker, sharedMarkerExpectation{
			basePath:       shared.BasePath,
			fullPath:       fullPath,
			subdirName:     subdirName,
			directoryID:    attrs.ID,
			volumeName:     volumeName,
			sharedExportID: shared.ID,
			proto:          shared.Protocol,
		}); err != nil {
			return SharedSubdirVolume{}, err
		}
		if err := m.backend.SetDirectoryMode(ctx, fullPath, m.sharedDirectoryMode()); err != nil {
			return SharedSubdirVolume{}, fmt.Errorf("set shared subdirectory mode on %q: %w", fullPath, err)
		}
		quota, err := m.ensureSharedQuota(ctx, attrs.ID, capacity)
		if err != nil {
			return SharedSubdirVolume{}, err
		}
		return buildSharedVolume(shared, server, volumeName, subdirName, fullPath, attrs.ID, quota), nil
	}
}

// validateSharedVolumePath proves vol names one direct-child subdirectory
// of its base and returns the cleaned components. It is the guard that
// keeps expand/delete from ever aiming at the shared base itself, a
// nested path, or anything outside the base.
func validateSharedVolumePath(vol SharedSubdirVolume) (basePath, subdirName, fullPath string, err error) {
	basePath, err = validateSharedBasePath(vol.BasePath)
	if err != nil {
		return "", "", "", err
	}
	subdirName = vol.SubdirName
	if subdirName == "" && vol.FullPath != "" {
		subdirName = path.Base(vol.FullPath)
	}
	if err := validateSharedSubdirName(subdirName); err != nil {
		return "", "", "", err
	}
	fullPath = path.Join(basePath, subdirName)
	if vol.FullPath != "" && vol.FullPath != fullPath {
		if clean, cleanErr := validatedVolumePath("shared subdirectory path", vol.FullPath, false); cleanErr != nil || clean != fullPath {
			return "", "", "", fmt.Errorf("%w: subdirectory path %q is not %q under base %q", errSharedSubdirInvalid, vol.FullPath, fullPath, basePath)
		}
	}
	if vol.DirectoryID != "" && !validFileIDToken(vol.DirectoryID) {
		return "", "", "", fmt.Errorf("%w: directory ID %q is invalid", errSharedSubdirInvalid, vol.DirectoryID)
	}
	return basePath, subdirName, fullPath, nil
}

// verifyOwnedSubdir stats fullPath, requires the exact directory ID, reads
// the marker and verifies it against the expectation. It mutates nothing;
// callers use it as the gate before expand/delete so a foreign or replaced
// directory is refused with its data and quota untouched.
func (m *SharedSubdirManager) verifyOwnedSubdir(ctx context.Context, want sharedMarkerExpectation) (*qumulo.FileAttributes, error) {
	attrs, err := m.backend.FileAttributes(ctx, want.fullPath)
	if err != nil {
		return nil, err
	}
	if attrs == nil || attrs.ID == "" {
		return nil, fmt.Errorf("%w: path %q returned no identity", errVolumeIdentityChanged, want.fullPath)
	}
	if attrs.Type != "" && attrs.Type != qumulo.FileTypeDirectory {
		return nil, fmt.Errorf("%w: path %q is not a directory", errVolumeIdentityChanged, want.fullPath)
	}
	if attrs.ID != want.directoryID {
		return nil, fmt.Errorf("%w: directory identity changed: path %q is %q, expected %q", errVolumeIdentityChanged, want.fullPath, attrs.ID, want.directoryID)
	}
	marker, err := m.readSharedMarker(ctx, want.basePath, attrs.ID)
	if err != nil {
		return nil, err
	}
	if err := verifySharedMarker(marker, want); err != nil {
		return nil, err
	}
	return attrs, nil
}

// ExpandSubdir grows (never shrinks) the quota of one subdirectory. It
// stats fullPath, requires the exact directoryID, verifies the ownership
// marker, and only then touches the quota — and only that subdirectory's
// quota. The result is the resulting limit, which is the pre-existing
// limit when it already meets or exceeds newBytes.
//
// fullPath must be a direct child of the configured base path when one is
// configured; otherwise its parent is taken as the base and still required
// to match the marker's base. Expanding the shared base directory itself
// or any nested path is refused.
func (m *SharedSubdirManager) ExpandSubdir(ctx context.Context, fullPath, directoryID string, newBytes int64) (int64, error) {
	if m == nil || m.backend == nil {
		return 0, fmt.Errorf("shared subdirectory manager is not configured")
	}
	if ctx == nil {
		return 0, fmt.Errorf("context is required")
	}
	if newBytes <= 0 {
		return 0, fmt.Errorf("%w: new capacity %d must be positive", errSharedSubdirInvalid, newBytes)
	}
	if !validFileIDToken(directoryID) {
		return 0, fmt.Errorf("%w: directory ID %q is invalid", errSharedSubdirInvalid, directoryID)
	}
	clean, err := validatedVolumePath("shared subdirectory path", fullPath, false)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", errSharedSubdirInvalid, err)
	}
	subdirName := path.Base(clean)
	if err := validateSharedSubdirName(subdirName); err != nil {
		return 0, err
	}
	basePath := path.Dir(clean)
	if m.cfg.BasePath != "" {
		if basePath != m.cfg.BasePath {
			return 0, fmt.Errorf("%w: path %q is not a direct subdirectory of shared base %q", errSharedSubdirInvalid, clean, m.cfg.BasePath)
		}
	} else if _, err := validateSharedBasePath(basePath); err != nil {
		return 0, err
	}

	_, err = m.verifyOwnedSubdir(ctx, sharedMarkerExpectation{
		basePath:    basePath,
		fullPath:    clean,
		subdirName:  subdirName,
		directoryID: directoryID,
	})
	if err != nil {
		return 0, err
	}
	return m.ensureSharedQuota(ctx, directoryID, newBytes)
}

// DeleteSubdir removes one PV's subdirectory — and nothing else. It first
// proves, by stat and marker read, that fullPath is still the exact direct
// child directory named by vol with vol.DirectoryID; any mismatch (or a
// missing marker on a directory that still exists) refuses the deletion
// with the foreign data and quota untouched. With deleteData true it then
// fails closed while any registered export/share is rooted at or inside
// the subdirectory (tree-deleting would destroy that nested root's
// backing data). Only after ownership is proven does it durably write a
// controller-owned deletion record (see PrepareSubdirDeletion), then
// delete the subdirectory's quota and, when deleteData is true,
// tree-delete the subdirectory by its immutable directory ID. With
// deleteData false the directory and its data are kept and only the quota
// is removed, matching the per-PV mode's deleteData=false semantics.
//
// The shared export/share, the base directory and every sibling
// subdirectory are never touched: the backend exposes no way to delete
// them, and the tree-delete is addressed by the subdirectory's ID, never
// by path, so a replacement directory at the same path cannot be caught
// by a stale handle.
//
// A missing path (404) is a no-op success so CSI retries converge — but
// it must not delete an arbitrary quota: quota cleanup on the 404 path
// happens only when a deletion record stored outside the workload tree
// authorizes cleanup for this exact directory ID. Without such a record
// (never existed, forged handle, record lost) the quota is left untouched.
func (m *SharedSubdirManager) DeleteSubdir(ctx context.Context, vol SharedSubdirVolume, deleteData bool) error {
	if m == nil || m.backend == nil {
		return fmt.Errorf("shared subdirectory manager is not configured")
	}
	if ctx == nil {
		return fmt.Errorf("context is required")
	}
	basePath, subdirName, fullPath, err := validateSharedVolumePath(vol)
	if err != nil {
		return err
	}
	if vol.DirectoryID == "" {
		return fmt.Errorf("%w: directory ID is required to delete a shared subdirectory", errSharedSubdirInvalid)
	}

	attrs, err := m.backend.FileAttributes(ctx, fullPath)
	if err != nil {
		if sharedNotFound(err) {
			// Already deleted (or never existed): a no-op success. The
			// orphaned quota is removed only when a controller deletion
			// record authorizes it for this exact directory ID.
			return m.cleanupQuotaWithDeletionRecord(ctx, vol, basePath, fullPath)
		}
		return err
	}
	if attrs == nil || attrs.ID == "" {
		return fmt.Errorf("%w: path %q returned no identity", errVolumeIdentityChanged, fullPath)
	}
	if attrs.ID != vol.DirectoryID {
		return fmt.Errorf("%w: refusing to delete %q: directory identity changed to %q", errVolumeIdentityChanged, fullPath, attrs.ID)
	}
	if attrs.Type != "" && attrs.Type != qumulo.FileTypeDirectory {
		return fmt.Errorf("%w: refusing to delete %q: not a directory", errVolumeIdentityChanged, fullPath)
	}
	marker, err := m.readSharedMarker(ctx, basePath, vol.DirectoryID)
	if err != nil {
		return err
	}
	if err := verifySharedMarker(marker, sharedMarkerExpectation{
		basePath:       basePath,
		fullPath:       fullPath,
		subdirName:     subdirName,
		directoryID:    vol.DirectoryID,
		volumeName:     vol.VolumeName,
		sharedExportID: vol.SharedExportID,
		proto:          vol.Protocol,
	}); err != nil {
		return err
	}

	// Fail closed before touching quota or data: a registered export or
	// share rooted at or below this subdirectory would lose its backing
	// data to the tree-delete below.
	if deleteData {
		if err := m.assertNoNestedExportOverSubdir(ctx, fullPath); err != nil {
			return err
		}
	}

	// Ownership is proven. Durably record the deletion intent outside the
	// workload tree before mutating anything, so a retry that finds the
	// directory already gone (404) may finish the quota cleanup — and
	// only then. If the record cannot be written, refuse: no quota or
	// data has been touched yet.
	if err := m.writeSharedDeletionRecord(ctx, vol, basePath, subdirName, fullPath); err != nil {
		return err
	}

	// Quota first: if this fails we have lost no data and a retry still
	// finds the marker. Tree-delete is addressed by immutable ID.
	if err := m.deleteSharedQuota(ctx, vol.DirectoryID); err != nil {
		return err
	}
	if !deleteData {
		m.removeSharedDeletionRecord(ctx, basePath, vol.DirectoryID)
		return nil
	}
	if err := m.backend.TreeDelete(ctx, vol.DirectoryID); err != nil {
		if sharedNotFound(err) {
			m.removeSharedDeletionRecord(ctx, basePath, vol.DirectoryID)
			return nil
		}
		return fmt.Errorf("tree-delete shared subdirectory %q: %w", fullPath, err)
	}
	// Prove our directory is gone. A different directory now at the same
	// path is not ours and is left alone.
	after, err := m.backend.FileAttributes(ctx, fullPath)
	if err == nil && after != nil && after.ID == vol.DirectoryID {
		return fmt.Errorf("tree-delete of shared subdirectory %q (id %q) could not be verified", fullPath, vol.DirectoryID)
	}
	if err != nil && !sharedNotFound(err) {
		return err
	}
	m.removeSharedDeletionRecord(ctx, basePath, vol.DirectoryID)
	return nil
}

func (m *SharedSubdirManager) deleteSharedQuota(ctx context.Context, directoryID string) error {
	if err := m.backend.DeleteQuota(ctx, directoryID); err != nil {
		if sharedNotFound(err) {
			return nil
		}
		return fmt.Errorf("delete quota for shared subdirectory %q: %w", directoryID, err)
	}
	return nil
}

// sharedDeletionRecord is the controller-owned authorization stored
// outside the workload tree (under <base>/.qumulo-csi-shared-deletions/)
// for one exact subdirectory deletion. It lets a DeleteSubdir retry that
// finds the directory already gone finish the quota cleanup, while a
// bare 404 — a forged handle or a directory that never existed — cannot
// talk the driver into deleting an arbitrary quota.
type sharedDeletionRecord struct {
	Version        int    `json:"version"`
	DirectoryID    string `json:"directoryID"`
	BasePath       string `json:"basePath"`
	FullPath       string `json:"fullPath"`
	SubdirName     string `json:"subdirName"`
	VolumeName     string `json:"volumeName,omitempty"`
	SharedExportID string `json:"sharedExportID,omitempty"`
	Protocol       string `json:"protocol,omitempty"`
}

func sharedDeletionRecordPath(basePath, directoryID string) string {
	return path.Join(basePath, sharedDeletionRecordDirName, directoryID+".json")
}

// PrepareSubdirDeletion durably records the controller's intent to delete
// vol in the metadata directory under its base path. DeleteSubdir writes
// the same record internally once ownership is proven; controllers may
// also call this explicitly before deleting data by other means. The
// record authorizes quota cleanup for exactly vol.DirectoryID on a later
// DeleteSubdir that finds the directory gone.
func (m *SharedSubdirManager) PrepareSubdirDeletion(ctx context.Context, vol SharedSubdirVolume) error {
	if m == nil || m.backend == nil {
		return fmt.Errorf("shared subdirectory manager is not configured")
	}
	if ctx == nil {
		return fmt.Errorf("context is required")
	}
	basePath, subdirName, fullPath, err := validateSharedVolumePath(vol)
	if err != nil {
		return err
	}
	if vol.DirectoryID == "" {
		return fmt.Errorf("%w: directory ID is required to record a shared subdirectory deletion", errSharedSubdirInvalid)
	}
	return m.writeSharedDeletionRecord(ctx, vol, basePath, subdirName, fullPath)
}

func (m *SharedSubdirManager) writeSharedDeletionRecord(ctx context.Context, vol SharedSubdirVolume, basePath, subdirName, fullPath string) error {
	record := sharedDeletionRecord{
		Version:        sharedDeletionRecordVersion,
		DirectoryID:    vol.DirectoryID,
		BasePath:       basePath,
		FullPath:       fullPath,
		SubdirName:     subdirName,
		VolumeName:     vol.VolumeName,
		SharedExportID: vol.SharedExportID,
		Protocol:       string(vol.Protocol),
	}
	recordDir := path.Join(basePath, sharedDeletionRecordDirName)
	if _, err := m.backend.EnsureDirectory(ctx, recordDir, ""); err != nil {
		return fmt.Errorf("ensure shared deletion record directory %q: %w", recordDir, err)
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode shared deletion record: %w", err)
	}
	recordName := vol.DirectoryID + ".json"
	attrs, err := m.backend.CreateFile(ctx, recordDir, recordName)
	if err != nil {
		if !sharedAlreadyExists(err) {
			return fmt.Errorf("create shared deletion record in %q: %w", recordDir, err)
		}
		// A prior attempt already recorded this deletion. Adopt its file
		// only when it names the exact same directory; a mismatched
		// record is a hard refusal, never an overwrite.
		existing, readErr := m.readSharedDeletionRecord(ctx, basePath, vol.DirectoryID)
		if readErr != nil {
			return readErr
		}
		if err := verifySharedDeletionRecord(existing, vol, basePath, subdirName, fullPath); err != nil {
			return err
		}
		existingAttrs, getErr := m.backend.FileAttributes(ctx, sharedDeletionRecordPath(basePath, vol.DirectoryID))
		if getErr != nil {
			return getErr
		}
		if existingAttrs == nil || existingAttrs.ID == "" {
			return fmt.Errorf("shared deletion record for directory %q returned no identity", vol.DirectoryID)
		}
		attrs = existingAttrs
	}
	if attrs == nil || attrs.ID == "" {
		return fmt.Errorf("creating shared deletion record in %q returned no identity", recordDir)
	}
	if err := m.backend.WriteFileData(ctx, attrs.ID, raw); err != nil {
		return fmt.Errorf("write shared deletion record in %q: %w", recordDir, err)
	}
	got, err := m.readSharedDeletionRecord(ctx, basePath, vol.DirectoryID)
	if err != nil {
		return err
	}
	return verifySharedDeletionRecord(got, vol, basePath, subdirName, fullPath)
}

func verifySharedDeletionRecord(record sharedDeletionRecord, vol SharedSubdirVolume, basePath, subdirName, fullPath string) error {
	if record.Version != sharedDeletionRecordVersion {
		return fmt.Errorf("%w: %w: deletion record version %d is not supported", errVolumeConflict, errSharedSubdirUnowned, record.Version)
	}
	if record.DirectoryID != vol.DirectoryID || record.BasePath != basePath || record.FullPath != fullPath || record.SubdirName != subdirName {
		return fmt.Errorf("%w: %w: deletion record names directory %q at %q, expected %q at %q",
			errVolumeConflict, errSharedSubdirUnowned, record.DirectoryID, record.FullPath, vol.DirectoryID, fullPath)
	}
	if record.VolumeName != "" && vol.VolumeName != "" && record.VolumeName != vol.VolumeName {
		return fmt.Errorf("%w: %w: deletion record volume %q does not match %q", errVolumeConflict, errSharedSubdirUnowned, record.VolumeName, vol.VolumeName)
	}
	if record.SharedExportID != "" && vol.SharedExportID != "" && record.SharedExportID != vol.SharedExportID {
		return fmt.Errorf("%w: %w: deletion record shared export %q does not match %q", errVolumeConflict, errSharedSubdirUnowned, record.SharedExportID, vol.SharedExportID)
	}
	if record.Protocol != "" && vol.Protocol != "" && record.Protocol != string(vol.Protocol) {
		return fmt.Errorf("%w: %w: deletion record protocol %q does not match %q", errVolumeConflict, errSharedSubdirUnowned, record.Protocol, vol.Protocol)
	}
	return nil
}

func (m *SharedSubdirManager) readSharedDeletionRecord(ctx context.Context, basePath, directoryID string) (sharedDeletionRecord, error) {
	recordPath := sharedDeletionRecordPath(basePath, directoryID)
	attrs, err := m.backend.FileAttributes(ctx, recordPath)
	if err != nil {
		if sharedNotFound(err) {
			return sharedDeletionRecord{}, fmt.Errorf("%w: %w: no deletion record at %q", errSharedDeletionRecordMissing, errSharedSubdirUnowned, recordPath)
		}
		return sharedDeletionRecord{}, err
	}
	if attrs == nil || attrs.ID == "" || (attrs.Type != "" && attrs.Type != qumulo.FileTypeFile) {
		return sharedDeletionRecord{}, fmt.Errorf("%w: %w: deletion record at %q is not a readable file", errVolumeConflict, errSharedSubdirUnowned, recordPath)
	}
	size, err := strconv.ParseInt(strings.TrimSpace(attrs.Size), 10, 64)
	if err != nil || size <= 0 || size > maxSharedSubdirMarker {
		return sharedDeletionRecord{}, fmt.Errorf("%w: %w: deletion record at %q has invalid size %q", errVolumeConflict, errSharedSubdirUnowned, recordPath, attrs.Size)
	}
	raw, err := m.backend.ReadFileRange(ctx, attrs.ID, "", 0, size)
	if err != nil {
		return sharedDeletionRecord{}, fmt.Errorf("read shared deletion record %q: %w", recordPath, err)
	}
	if int64(len(raw)) != size {
		return sharedDeletionRecord{}, fmt.Errorf("%w: %w: deletion record at %q read %d of %d bytes", errVolumeConflict, errSharedSubdirUnowned, recordPath, len(raw), size)
	}
	var record sharedDeletionRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return sharedDeletionRecord{}, fmt.Errorf("%w: %w: deletion record at %q is malformed: %v", errVolumeConflict, errSharedSubdirUnowned, recordPath, err)
	}
	return record, nil
}

// cleanupQuotaWithDeletionRecord handles DeleteSubdir's 404 path. Without
// a deletion record it is a pure no-op (quotas untouched). With a valid
// record for exactly this directory it finishes the quota cleanup a
// prior delete attempt started, then best-effort removes the record. A
// present-but-mismatched record fails closed with the quota untouched.
func (m *SharedSubdirManager) cleanupQuotaWithDeletionRecord(ctx context.Context, vol SharedSubdirVolume, basePath, fullPath string) error {
	record, err := m.readSharedDeletionRecord(ctx, basePath, vol.DirectoryID)
	if err != nil {
		if errors.Is(err, errSharedDeletionRecordMissing) {
			return nil
		}
		return err
	}
	subdirName := path.Base(fullPath)
	if err := verifySharedDeletionRecord(record, vol, basePath, subdirName, fullPath); err != nil {
		return err
	}
	if err := m.deleteSharedQuota(ctx, vol.DirectoryID); err != nil {
		return err
	}
	m.removeSharedDeletionRecord(ctx, basePath, vol.DirectoryID)
	return nil
}

// removeSharedDeletionRecord best-effort deletes one deletion record file
// by ID. Failures are ignored: a leftover record authorizes only its own
// exact directory ID, and a later authorized cleanup retries removal.
func (m *SharedSubdirManager) removeSharedDeletionRecord(ctx context.Context, basePath, directoryID string) {
	removeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	attrs, err := m.backend.FileAttributes(removeCtx, sharedDeletionRecordPath(basePath, directoryID))
	if err != nil || attrs == nil || attrs.ID == "" {
		return
	}
	_ = m.backend.TreeDelete(removeCtx, attrs.ID)
}

// MountSpec returns an isolated per-PVC mount source for vol. NFS uses
// <server>:<exportPath>/<subdirName>; SMB uses //<server>/<share>/<subdirName>.
// ParentSource records the common parent only for diagnostics. RelativePath is
// retained for callers that also verify the remote directory identity, but no
// caller needs to mount the parent and bind it into place.
func MountSpec(vol SharedSubdirVolume) (SharedMountSpec, error) {
	basePath, subdirName, fullPath, err := validateSharedVolumePath(vol)
	if err != nil {
		return SharedMountSpec{}, err
	}
	spec := SharedMountSpec{
		Protocol:       vol.Protocol,
		ExportPath:     vol.ExportPath,
		ShareName:      vol.ShareName,
		RelativePath:   subdirName,
		SubdirName:     subdirName,
		FullPath:       fullPath,
		BasePath:       basePath,
		SharedExportID: vol.SharedExportID,
		DirectoryID:    vol.DirectoryID,
	}
	server := strings.Trim(vol.Server, "[]")
	if ip := net.ParseIP(server); ip != nil && strings.Contains(server, ":") {
		server = "[" + server + "]"
	}
	switch vol.Protocol {
	case protocolNFS:
		if vol.ExportPath == "" {
			return SharedMountSpec{}, fmt.Errorf("%w: NFS shared volume %q has no export path", errSharedSubdirInvalid, fullPath)
		}
		if _, err := validatedVolumePath("shared NFS export path", vol.ExportPath, true); err != nil {
			return SharedMountSpec{}, fmt.Errorf("%w: %v", errSharedSubdirInvalid, err)
		}
		isolatedPath := path.Join(vol.ExportPath, subdirName)
		if server != "" {
			spec.ParentSource = server + ":" + vol.ExportPath
			spec.Source = server + ":" + isolatedPath
		} else {
			spec.ParentSource = vol.ExportPath
			spec.Source = isolatedPath
		}
	case protocolSMB:
		if err := validateSharedShareName(vol.ShareName); err != nil {
			return SharedMountSpec{}, err
		}
		if server != "" {
			spec.ParentSource = "//" + server + "/" + vol.ShareName
			spec.Source = spec.ParentSource + "/" + subdirName
		} else {
			spec.ParentSource = vol.ShareName
			spec.Source = vol.ShareName + "/" + subdirName
		}
	default:
		return SharedMountSpec{}, fmt.Errorf("%w: protocol %q must be %q or %q", errSharedSubdirInvalid, vol.Protocol, protocolNFS, protocolSMB)
	}
	return spec, nil
}

// MountSpec is the manager-bound form of MountSpec; the computation needs
// no cluster state, so it simply validates and formats vol.
func (m *SharedSubdirManager) MountSpec(vol SharedSubdirVolume) (SharedMountSpec, error) {
	return MountSpec(vol)
}
