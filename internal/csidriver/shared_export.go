package csidriver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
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
// Isolation boundary, stated plainly: subdirectories isolate capacity (via
// per-directory quotas) and lifecycle (delete touches only the PV's own
// subdirectory), but every workload that can mount the shared export can
// also see sibling subdirectories. Network restrictions on the shared
// export/share are therefore the trust boundary; do not use this mode to
// isolate mutually untrusted tenants from each other.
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

var (
	errSharedSubdirUnowned = errors.New("shared subdirectory ownership marker is missing or does not match")
	errSharedSubdirInvalid = errors.New("invalid shared subdirectory name or path")
	// errSharedMarkerMissing distinguishes "no marker file yet" (a racing
	// provisioner may still be stamping it) from a present-but-wrong
	// marker, which is always a hard refusal.
	errSharedMarkerMissing = errors.New("shared subdirectory marker file is absent")
)

const (
	sharedSubdirMarkerName    = ".qumulo-csi-shared-subdir.json"
	sharedSubdirMarkerVersion = 1
	maxSharedSubdirMarker     = 64 << 10
	// A concurrent provisioner that loses the mkdir race can observe the
	// winner's directory before its marker lands. Settle polls only for
	// the missing-marker case, briefly, so same-name retries converge
	// without weakening the unowned-directory refusal (which still fails
	// closed once the window passes).
	sharedMarkerPollAttempts = 200
	sharedMarkerPollInterval = 5 * time.Millisecond
)

// SharedExportBackend is the narrow set of Qumulo operations the shared-
// subdirectory manager needs. *qumulo.Connection satisfies every method
// except the quota set/delete pair, so production code should use
// SharedExportBackendForConnection, which adapts a Connection (adding exact
// quota set and quota delete). Implementations must report a missing
// object as a *qumulo.APIError for which IsNotFound is true, and a create
// conflict as one for which IsAlreadyExists is true; the manager relies on
// those to distinguish "absent, create it" from a real failure.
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
	GetSMBShare(ctx context.Context, ref string) (*qumulo.SMBShare, error)
	CreateSMBShare(ctx context.Context, req qumulo.SMBShareRequest, allowFSPathCreate bool) (*qumulo.SMBShare, error)

	GetQuota(ctx context.Context, fileID string) (*qumulo.Quota, error)
	SetQuota(ctx context.Context, fileID string, limit int64) error
	DeleteQuota(ctx context.Context, fileID string) error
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
// mount Source (the shared export or share) at the staging path, then
// bind-mount RelativePath inside that mount (or chroot/narrow to it) to
// expose exactly this PV's subdirectory. RelativePath is a POSIX relative
// path with no leading slash and is the validated SubdirName.
type SharedMountSpec struct {
	Protocol       protocol
	Source         string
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
// SharedExportBackend. The connection supplies every operation except an
// exact quota set and a quota delete, which the adapter composes from
// GetQuota/CreateQuota/UpdateQuota and a DELETE on the quota endpoint.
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

func (b *qumuloConnectionSharedBackend) GetSMBShare(ctx context.Context, ref string) (*qumulo.SMBShare, error) {
	return b.conn.GetSMBShare(ctx, ref)
}

func (b *qumuloConnectionSharedBackend) CreateSMBShare(ctx context.Context, req qumulo.SMBShareRequest, allowFSPathCreate bool) (*qumulo.SMBShare, error) {
	return b.conn.CreateSMBShare(ctx, req, allowFSPathCreate)
}

func (b *qumuloConnectionSharedBackend) GetQuota(ctx context.Context, fileID string) (*qumulo.Quota, error) {
	return b.conn.GetQuota(ctx, fileID)
}

// SetQuota sets the exact limit: create when absent, update when present
// with a different value, no-op when already exact.
func (b *qumuloConnectionSharedBackend) SetQuota(ctx context.Context, fileID string, limit int64) error {
	if fileID == "" || limit < 0 {
		return fmt.Errorf("quota requires a file ID and non-negative limit")
	}
	current, err := b.conn.GetQuota(ctx, fileID)
	if err == nil {
		if current.Limit == limit {
			return nil
		}
		return b.conn.UpdateQuota(ctx, fileID, limit)
	}
	if api, ok := qumulo.AsAPIError(err); !ok || !api.IsNotFound() {
		return err
	}
	return b.conn.CreateQuota(ctx, fileID, limit)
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

// validateSharedBasePath accepts only a clean, absolute, non-root path
// that does not overlap the driver's private restore/snapshot state — the
// same rules parseVolumeOptions applies to a volume basePath.
func validateSharedBasePath(value string) (string, error) {
	clean, err := validatedVolumePath("shared basePath", value, false)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errSharedSubdirInvalid, err)
	}
	for _, component := range strings.Split(clean, "/") {
		if strings.HasPrefix(component, ".csi-restore-") || strings.HasPrefix(component, ".csi-snapshot-") || component == sharedSubdirMarkerName {
			return "", fmt.Errorf("%w: shared basePath %q overlaps private CSI state", errSharedSubdirInvalid, value)
		}
	}
	return clean, nil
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
// is returned as-is after proving it targets exactly basePath: it is
// never patched, retargeted or replaced, so an operator-created shared
// export at the right path keeps working. A same-name resource targeting
// a different filesystem path is a hard conflict.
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
		current, err := m.backend.GetNFSExport(ctx, exportPath)
		if err == nil && current != nil {
			return sharedNFSExportForBase(current, proto, basePath, exportPath)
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
		created, err := m.backend.CreateNFSExport(ctx, m.sharedNFSRequest(basePath, exportPath, description, networks, allowAll, opts), false)
		if err == nil {
			if created == nil || created.ID == "" {
				return SharedExport{}, fmt.Errorf("creating shared NFS export %q returned no identity", exportPath)
			}
			return sharedNFSExportForBase(created, proto, basePath, exportPath)
		}
		if !sharedAlreadyExists(err) {
			return SharedExport{}, err
		}
		current, getErr := m.backend.GetNFSExport(ctx, exportPath)
		if getErr != nil {
			return SharedExport{}, fmt.Errorf("reconcile shared NFS export %q after create conflict: %w (create error: %v)", exportPath, getErr, err)
		}
		return sharedNFSExportForBase(current, proto, basePath, exportPath)

	default: // protocolSMB
		shareName := firstNonEmpty(opts.ShareName, m.cfg.SMBShareName)
		if shareName == "" {
			shareName = volumeResourceName(basePath)
		}
		if err := validateSharedShareName(shareName); err != nil {
			return SharedExport{}, err
		}
		current, err := m.backend.GetSMBShare(ctx, shareName)
		if err == nil && current != nil {
			return sharedSMBForBase(current, proto, basePath, shareName)
		}
		if err != nil && !sharedNotFound(err) {
			return SharedExport{}, err
		}
		if _, err := m.backend.EnsureDirectory(ctx, basePath, ""); err != nil {
			return SharedExport{}, fmt.Errorf("ensure shared base directory %q: %w", basePath, err)
		}
		smbReq, err := m.sharedSMBRequest(basePath, shareName, description, networks, allowAll, opts)
		if err != nil {
			return SharedExport{}, err
		}
		created, err := m.backend.CreateSMBShare(ctx, smbReq, false)
		if err == nil {
			if created == nil || created.ID == "" {
				return SharedExport{}, fmt.Errorf("creating shared SMB share %q returned no identity", shareName)
			}
			return sharedSMBForBase(created, proto, basePath, shareName)
		}
		if !sharedAlreadyExists(err) {
			return SharedExport{}, err
		}
		current, getErr := m.backend.GetSMBShare(ctx, shareName)
		if getErr != nil {
			return SharedExport{}, fmt.Errorf("reconcile shared SMB share %q after create conflict: %w (create error: %v)", shareName, getErr, err)
		}
		return sharedSMBForBase(current, proto, basePath, shareName)
	}
}

func sharedNFSExportForBase(current *qumulo.NFSExport, proto protocol, basePath, exportPath string) (SharedExport, error) {
	if current == nil || current.ID == "" {
		return SharedExport{}, fmt.Errorf("shared NFS export %q returned no identity", exportPath)
	}
	if current.ExportPath != exportPath {
		return SharedExport{}, fmt.Errorf("%w: NFS export %q resolved to %q", errVolumeIdentityChanged, exportPath, current.ExportPath)
	}
	if current.FSPath != basePath {
		return SharedExport{}, fmt.Errorf("%w: NFS export %q targets %q, refusing to retarget it to shared base %q", errVolumeConflict, exportPath, current.FSPath, basePath)
	}
	return SharedExport{ID: current.ID, Protocol: proto, BasePath: basePath, ExportPath: exportPath, ResourceName: exportPath}, nil
}

func sharedSMBForBase(current *qumulo.SMBShare, proto protocol, basePath, shareName string) (SharedExport, error) {
	if current == nil || current.ID == "" {
		return SharedExport{}, fmt.Errorf("shared SMB share %q returned no identity", shareName)
	}
	if current.ShareName != shareName {
		return SharedExport{}, fmt.Errorf("%w: SMB share %q resolved to %q", errVolumeIdentityChanged, shareName, current.ShareName)
	}
	if current.FSPath != basePath {
		return SharedExport{}, fmt.Errorf("%w: SMB share %q targets %q, refusing to retarget it to shared base %q", errVolumeConflict, shareName, current.FSPath, basePath)
	}
	return SharedExport{ID: current.ID, Protocol: proto, BasePath: basePath, ShareName: shareName, ResourceName: shareName}, nil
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
type sharedSubdirMarker struct {
	Version        int    `json:"version"`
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
}

func verifySharedMarker(marker sharedSubdirMarker, want sharedMarkerExpectation) error {
	if marker.Version != sharedSubdirMarkerVersion {
		return fmt.Errorf("%w: %w: marker version %d is not supported", errVolumeConflict, errSharedSubdirUnowned, marker.Version)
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

func (m *SharedSubdirManager) readSharedMarker(ctx context.Context, fullPath string) (sharedSubdirMarker, error) {
	markerPath := path.Join(fullPath, sharedSubdirMarkerName)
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

func (m *SharedSubdirManager) stampSharedMarker(ctx context.Context, fullPath string, marker sharedSubdirMarker) error {
	raw, err := json.Marshal(marker)
	if err != nil {
		return fmt.Errorf("encode shared subdirectory marker: %w", err)
	}
	attrs, err := m.backend.CreateFile(ctx, fullPath, sharedSubdirMarkerName)
	if err != nil {
		return fmt.Errorf("create shared subdirectory marker in %q: %w", fullPath, err)
	}
	if attrs == nil || attrs.ID == "" {
		return fmt.Errorf("creating shared subdirectory marker in %q returned no identity", fullPath)
	}
	if err := m.backend.WriteFileData(ctx, attrs.ID, raw); err != nil {
		return fmt.Errorf("write shared subdirectory marker in %q: %w", fullPath, err)
	}
	got, err := m.readSharedMarker(ctx, fullPath)
	if err != nil {
		return err
	}
	return verifySharedMarker(got, sharedMarkerExpectation{
		basePath:       marker.BasePath,
		fullPath:       marker.FullPath,
		subdirName:     marker.SubdirName,
		directoryID:    marker.DirectoryID,
		volumeName:     marker.VolumeName,
		sharedExportID: marker.SharedExportID,
		proto:          protocol(marker.Protocol),
	})
}

// ensureSharedQuota brings the directory's quota to at least capacity and
// returns the resulting limit. It never shrinks an existing quota, which
// keeps concurrent CreateVolume retries and a racing ControllerExpandVolume
// safe. A zero capacity means "no quota requested": the current limit (if
// any) is reported unchanged.
func (m *SharedSubdirManager) ensureSharedQuota(ctx context.Context, directoryID string, capacity int64) (int64, error) {
	current, err := m.backend.GetQuota(ctx, directoryID)
	if err == nil {
		if current == nil {
			return 0, fmt.Errorf("quota for directory %q returned no record", directoryID)
		}
		if capacity <= 0 || current.Limit >= capacity {
			return current.Limit, nil
		}
		if err := m.backend.SetQuota(ctx, directoryID, capacity); err != nil {
			return 0, fmt.Errorf("grow quota for directory %q: %w", directoryID, err)
		}
		return capacity, nil
	}
	if !sharedNotFound(err) {
		return 0, err
	}
	if capacity <= 0 {
		return 0, nil
	}
	if err := m.backend.SetQuota(ctx, directoryID, capacity); err != nil {
		return 0, fmt.Errorf("set quota for directory %q: %w", directoryID, err)
	}
	return capacity, nil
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
		return m.settleExistingSubdir(ctx, shared, server, volumeName, subdirName, fullPath, capacity)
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
			return m.settleExistingSubdir(ctx, shared, server, volumeName, subdirName, fullPath, capacity)
		}
		return SharedSubdirVolume{}, fmt.Errorf("create shared subdirectory %q: %w", fullPath, createErr)
	}
	if created == nil || created.ID == "" {
		return SharedSubdirVolume{}, fmt.Errorf("creating shared subdirectory %q returned no identity", fullPath)
	}
	if created.Type != "" && created.Type != qumulo.FileTypeDirectory {
		return SharedSubdirVolume{}, fmt.Errorf("%w: created path %q is not a directory", errVolumeIdentityChanged, fullPath)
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
	if err := m.stampSharedMarker(ctx, fullPath, marker); err != nil {
		// Ownership was never published, so the just-created directory is
		// still ours alone: remove it by immutable ID (never by path) so a
		// retry can start clean instead of tripping over an unowned dir.
		m.cleanupUnclaimedSubdir(ctx, created.ID)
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

func (m *SharedSubdirManager) cleanupUnclaimedSubdir(ctx context.Context, directoryID string) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_ = m.backend.TreeDelete(cleanupCtx, directoryID)
}

// settleExistingSubdir validates an existing subdirectory against its
// marker and the caller's identity, then ensures its quota. It is the only
// path by which a pre-existing directory can be returned as a volume. When
// the marker file is simply absent it polls briefly (a racing provisioner
// may be about to stamp it); a present-but-wrong marker, a changed
// directory identity, or a vanished directory fails immediately.
func (m *SharedSubdirManager) settleExistingSubdir(ctx context.Context, shared SharedExport, server, volumeName, subdirName, fullPath string, capacity int64) (SharedSubdirVolume, error) {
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
		marker, err := m.readSharedMarker(ctx, fullPath)
		if err != nil {
			if !errors.Is(err, errSharedMarkerMissing) || attempt >= sharedMarkerPollAttempts {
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
	marker, err := m.readSharedMarker(ctx, want.fullPath)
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
// with the foreign data and quota untouched. It then deletes the
// subdirectory's quota and, when deleteData is true, tree-deletes the
// subdirectory by its immutable directory ID. With deleteData false the
// directory and its data are kept and only the quota is removed, matching
// the per-PV mode's deleteData=false semantics.
//
// The shared export/share, the base directory and every sibling
// subdirectory are never touched: the backend exposes no way to delete
// them, and the tree-delete is addressed by the subdirectory's ID, never
// by path, so a replacement directory at the same path cannot be caught
// by a stale handle. Deleting an already-deleted volume is a no-op
// success (its quota cleanup is still attempted) so CSI retries converge.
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
			// Already deleted (or never existed): finish the quota
			// half of a prior attempt and report success.
			return m.deleteSharedQuota(ctx, vol.DirectoryID)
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
	marker, err := m.readSharedMarker(ctx, fullPath)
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

	// Quota first: if this fails we have lost no data and a retry still
	// finds the marker. Tree-delete is addressed by immutable ID.
	if err := m.deleteSharedQuota(ctx, vol.DirectoryID); err != nil {
		return err
	}
	if !deleteData {
		return nil
	}
	if err := m.backend.TreeDelete(ctx, vol.DirectoryID); err != nil {
		if sharedNotFound(err) {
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

// MountSpec returns the mount source and in-export relative path for vol.
// For NFS the source is "<server>:<exportPath>" when the volume carries a
// server, otherwise the bare export path; for SMB it is
// "//<server>/<shareName>" or the bare share name. RelativePath is the
// subdirectory name: node staging mounts the shared export once and then
// bind-mounts <staging>/<RelativePath> as the PV's root.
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
		if server != "" {
			spec.Source = server + ":" + vol.ExportPath
		} else {
			spec.Source = vol.ExportPath
		}
	case protocolSMB:
		if err := validateSharedShareName(vol.ShareName); err != nil {
			return SharedMountSpec{}, err
		}
		if server != "" {
			spec.Source = "//" + server + "/" + vol.ShareName
		} else {
			spec.Source = vol.ShareName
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
