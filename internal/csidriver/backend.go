package csidriver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

var (
	errSourceDeleting        = fmt.Errorf("%w: exact volume deletion claim observed", errVolumeNotFound)
	errVolumeConflict        = errors.New("volume name is already in use with different parameters")
	errVolumeNotFound        = errors.New("volume no longer exists")
	errVolumeIdentityChanged = errors.New("volume resource identity changed")
	errVolumeResourceMissing = errors.New("volume resource is missing before deletion was claimed")
	errSnapshotsPresent      = errors.New("volume has driver-created snapshots; delete VolumeSnapshot objects first")
	errSnapshotsUnsupported  = errors.New("Qumulo Core does not support directory snapshots")
	errSnapshotNotFound      = errors.New("snapshot does not exist")
	errSnapshotIdentity      = errors.New("snapshot identity does not match the signed snapshot ID")
	errSnapshotDeleting      = errors.New("snapshot deletion is in progress")
	errRestoreIncomplete     = errors.New("snapshot restore could not be verified as complete")
	errRestoreCapacity       = errors.New("requested capacity is smaller than the snapshot contents")
	errRestoreUnsupported    = errors.New("snapshot contains an entry that cannot be restored")
	// errRestoreOwnershipLost stops a restore job whose pending claim was
	// taken over by another controller, or whose ownership lease could not
	// be renewed in time. Nothing is deleted; a retry re-evaluates the claim.
	errRestoreOwnershipLost = errors.New("snapshot restore no longer owns its pending claim")
)

// The pending suffix is used in private lease filenames and is recognized
// in preview-build protocol descriptions solely for compatibility. Never
// resume a preview restore that already exposes its pending directory.
const restoreClaimPendingSuffix = "; restore=pending"

// A pending claim that a restore job is working on additionally names the
// job's owner token and a lease sequence number; a claim released by a
// failed job keeps the sequence number:
//
//	<managed description>; restore=pending                          (new, lease 0)
//	<managed description>; restore=pending; owner=<token>; lease=<n> (owned)
//	<managed description>; restore=pending; lease=<n>                (released)
//
// Every ownership change (takeover, renewal, release, publish, cleanup) is
// a no-clobber rename of the exact private state file. Every
// takeover, renewal and release increments the sequence number, so at most
// one controller replica owns a pending claim at a time and no claim state
// ever repeats. See restore_owner.go.
const (
	restoreClaimOwnerField = "; owner="
	restoreClaimLeaseField = "; lease="
)

// restoreClaimState is the parsed state of a restore claim.
type restoreClaimState struct {
	// Published reports the plain managed claim of a verified restore.
	Published bool
	Winner    string // immutable directory ID selected for installation
	// Owner is the owning job's token; empty for an unowned pending claim.
	Owner string
	// Lease increases with every takeover, renewal and release.
	Lease uint64
}

func (s restoreClaimState) String() string {
	switch {
	case s.Published:
		return "published"
	case s.Owner == "":
		return "pending lease=" + strconv.FormatUint(s.Lease, 10)
	default:
		return "pending owner=" + s.Owner + " lease=" + strconv.FormatUint(s.Lease, 10)
	}
}

// restoreClaimTail is the description suffix after the managed description.
func (s restoreClaimState) tail() string {
	switch {
	case s.Published:
		return ""
	case s.Owner == "" && s.Lease == 0:
		return restoreClaimPendingSuffix
	case s.Owner == "":
		return restoreClaimPendingSuffix + restoreClaimLeaseField + strconv.FormatUint(s.Lease, 10)
	default:
		return restoreClaimPendingSuffix + restoreClaimOwnerField + s.Owner + restoreClaimLeaseField + strconv.FormatUint(s.Lease, 10)
	}
}

func restoreClaimDescription(h volumeHandle, s restoreClaimState) string {
	return managedDescriptionForHandle(h) + s.tail()
}

// parseRestoreClaimTail parses the suffix that follows "; directory=<id>".
// Only the exact canonical forms are accepted.
func parseRestoreClaimTail(tail string) (restoreClaimState, bool) {
	if tail == "" {
		return restoreClaimState{Published: true}, true
	}
	rest, ok := strings.CutPrefix(tail, restoreClaimPendingSuffix)
	if !ok {
		return restoreClaimState{}, false
	}
	if rest == "" {
		return restoreClaimState{}, true
	}
	owner := ""
	if after, owned := strings.CutPrefix(rest, restoreClaimOwnerField); owned {
		var found bool
		if owner, rest, found = strings.Cut(after, restoreClaimLeaseField); !found || !validRestoreOwnerToken(owner) {
			return restoreClaimState{}, false
		}
	} else if rest, ok = strings.CutPrefix(rest, restoreClaimLeaseField); !ok {
		return restoreClaimState{}, false
	}
	n, err := strconv.ParseUint(rest, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != rest || (owner == "" && n == 0) {
		return restoreClaimState{}, false
	}
	return restoreClaimState{Owner: owner, Lease: n}, true
}

func validRestoreOwnerToken(token string) bool {
	return len(token) >= 8 && len(token) <= 64 && isLowerHex(token, len(token))
}

type storageResource struct {
	ID   string
	Name string
	Path string
}

type storageBackend interface {
	EnsureVersion(context.Context, string) (string, error)
	ProbeVersion(context.Context) (string, error)
	CheckVolume(context.Context, *volumeOptions) error
	EnsureOwnedDirectory(context.Context, string, string) (*qumulo.FileAttributes, error)
	SetDirectoryMode(context.Context, string, string, string) (*qumulo.FileAttributes, error)
	EnsureDirectory(context.Context, string, string) (*qumulo.FileAttributes, error)
	EnsureQuota(context.Context, string, int64) (int64, error)
	EnsureNFS(context.Context, volumeOptions) (storageResource, error)
	EnsureSMB(context.Context, volumeOptions) (storageResource, error)
	ValidateVolume(context.Context, volumeHandle) error
	PrepareVolumeDeletion(context.Context, volumeHandle) error
	DeleteVolumeResource(context.Context, volumeHandle, bool) error
	FileAttributes(context.Context, string) (*qumulo.FileAttributes, error)
	TreeDelete(context.Context, string) error
	EnsureSnapshotFeature(context.Context) error
	CreateSnapshot(context.Context, string, string) (*qumulo.Snapshot, error)
	// DecideSnapshot arbitrates publication against compensating deletion.
	DecideSnapshot(ctx context.Context, h volumeHandle, snapshotID string, discard bool) error
	// ListSnapshots lists snapshots of one source directory, or of every
	// source when the ID is empty. An error never means "no snapshots".
	ListSnapshots(context.Context, string) ([]qumulo.Snapshot, error)
	GetSnapshot(context.Context, string) (*qumulo.Snapshot, error)
	DeleteSnapshot(context.Context, string) error
	HasDriverSnapshots(context.Context, string) (bool, error)
	// SnapshotAggregates returns the aggregates of a directory tree as of a
	// snapshot: its capacity (to reject undersized restores) and its symlink
	// and special-file counts (to reject unrestorable trees) before staging.
	SnapshotAggregates(ctx context.Context, directoryID, snapshotID string) (restoreAggregates, error)
	BeginRestore(context.Context, volumeOptions) (volumeHandle, error)
	NewRestoreAttempt(context.Context, volumeHandle) (*qumulo.FileAttributes, error)
	InstallRestore(context.Context, volumeHandle, string) (*qumulo.FileAttributes, error)
	SealRestore(context.Context, volumeHandle) error
	CleanupRestoreStaging(context.Context, volumeHandle) error
	// RestoreSnapshot copies a snapshot tree into an owned, pending restore
	// destination with bounded memory and verification. Every destination
	// write first passes req.Gate when it is set.
	RestoreSnapshot(context.Context, restoreRequest) error
	// RestoreClaim is ValidateVolume for a restore claim in any state; it
	// reports whether the claim is published or pending, and its owner.
	RestoreClaim(context.Context, volumeHandle) (restoreClaimState, error)
	// TransitionRestoreClaim conditionally moves a pending restore claim from
	// one exact state to another, including publishing it.
	TransitionRestoreClaim(ctx context.Context, h volumeHandle, from, to restoreClaimState) error
	// PrepareRestoreCleanup conditionally turns an exact pending restore
	// state into the per-handle deletion claim. It refuses published claims.
	PrepareRestoreCleanup(ctx context.Context, h volumeHandle, from restoreClaimState) error
}

type directoryIdentityBackend interface {
	SetDirectoryIdentity(context.Context, string, string, MountIdentityPlan) (*qumulo.FileAttributes, error)
}

type qumuloBackend struct {
	conn    *qumulo.Connection
	metrics *csiMetrics
}

func (b *qumuloBackend) EnsureVersion(ctx context.Context, floor string) (string, error) {
	return b.conn.EnsureVersion(ctx, floor)
}

func (b *qumuloBackend) ProbeVersion(ctx context.Context) (string, error) {
	return b.conn.ProbeVersion(ctx)
}

func (b *qumuloBackend) EnsureDirectory(ctx context.Context, fsPath, mode string) (*qumulo.FileAttributes, error) {
	return b.conn.EnsureDirectory(ctx, fsPath, mode)
}

// An unclaimed final directory is never adopted, including after an
// ambiguous POST. Only a successful create can establish the first claim.
func (b *qumuloBackend) EnsureOwnedDirectory(ctx context.Context, fsPath, expectedID string) (*qumulo.FileAttributes, error) {
	if expectedID != "" {
		attrs, err := b.conn.FileAttributes(ctx, fsPath)
		if err != nil || attrs == nil || attrs.ID != expectedID {
			return nil, fmt.Errorf("%w: claimed directory identity changed", errVolumeConflict)
		}
		return attrs, nil
	}
	parent := path.Dir(fsPath)
	if _, err := b.conn.EnsureDirectory(ctx, parent, ""); err != nil {
		return nil, err
	}
	attrs, err := b.conn.CreateDirectory(ctx, parent, path.Base(fsPath))
	if err != nil {
		return nil, fmt.Errorf("%w: cannot establish exclusive ownership of directory: %v", errVolumeConflict, err)
	}
	return attrs, nil
}

// EnsurePendingDirectory only reuses an ID recorded after a successful create.
func (b *qumuloBackend) EnsurePendingDirectory(ctx context.Context, fsPath, id string) (*qumulo.FileAttributes, error) {
	attrs, err := b.conn.FileAttributes(ctx, fsPath)
	if err != nil {
		if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
			return b.EnsureOwnedDirectory(ctx, fsPath, "")
		}
		return nil, err
	}
	if attrs == nil || attrs.ID != id {
		return nil, fmt.Errorf("%w: pending directory identity changed", errVolumeConflict)
	}
	return attrs, nil
}

// CleanupUnclaimedDirectory never recursively deletes or follows a path that
// may now refer to a different object. A claim or uncertain read prevents it.
func (b *qumuloBackend) CleanupUnclaimedDirectory(ctx context.Context, opts volumeOptions, id string) (bool, error) {
	check := opts
	check.OriginalDirectoryID = ""
	if err := b.CheckVolume(ctx, &check); err != nil {
		return false, err
	}
	if check.OriginalDirectoryID != "" {
		return false, nil
	}
	_, err := b.conn.DoJSON(ctx, http.MethodDelete, "/v1/files/"+url.PathEscape(id), nil, nil, nil, nil)
	if err != nil {
		if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
			return true, nil
		}
		return false, err
	}
	return true, nil
}

func (b *qumuloBackend) SetDirectoryMode(ctx context.Context, fsPath, id, mode string) (*qumulo.FileAttributes, error) {
	attrs, err := b.conn.FileAttributes(ctx, fsPath)
	if err != nil || attrs == nil || attrs.ID != id {
		return nil, fmt.Errorf("%w: directory identity changed before setting mode", errVolumeIdentityChanged)
	}
	if attrs.Mode != mode {
		_, err = b.conn.DoJSON(ctx, http.MethodPatch, "/v1/files/"+url.PathEscape(id)+"/info/attributes", nil, nil, map[string]string{"mode": mode}, nil)
		if err != nil {
			return nil, err
		}
	}
	return b.conn.FileAttributes(ctx, fsPath)
}

// SetDirectoryIdentity applies the resolved namespace plan only after the
// volume's export/share claim has been won. Synthetic, unprovisioned AuthIDs
// are never sent as owners; numeric UID/GID is the safe fallback.
func (b *qumuloBackend) SetDirectoryIdentity(ctx context.Context, fsPath, id string, plan MountIdentityPlan) (*qumulo.FileAttributes, error) {
	attrs, err := b.conn.FileAttributes(ctx, fsPath)
	if err != nil || attrs == nil || attrs.ID != id {
		return nil, fmt.Errorf("%w: directory identity changed before setting namespace ownership", errVolumeIdentityChanged)
	}
	owner := strconv.FormatUint(uint64(plan.UID), 10)
	if plan.AuthIDProvisioned && plan.QumuloIdentity.AuthID != "" {
		owner = plan.QumuloIdentity.AuthID
	}
	group := strconv.FormatUint(uint64(plan.GID), 10)
	body := map[string]string{"mode": plan.DirectoryMode, "owner": owner, "group": group}
	if attrs.Mode != body["mode"] || attrs.Owner != owner || attrs.Group != group {
		if _, err := b.conn.DoJSON(ctx, http.MethodPatch, "/v1/files/"+url.PathEscape(id)+"/info/attributes", nil, nil, body, nil); err != nil {
			return nil, err
		}
	}
	attrs, err = b.conn.FileAttributes(ctx, fsPath)
	if err != nil {
		return nil, err
	}
	if attrs == nil || attrs.ID != id || attrs.Mode != plan.DirectoryMode ||
		(attrs.Owner != "" && attrs.Owner != owner) || (attrs.Group != "" && attrs.Group != group) {
		return nil, fmt.Errorf("%w: live directory namespace ownership or mode differs after update", errVolumeIdentityChanged)
	}
	return attrs, nil
}

// CheckVolume enforces CSI's name-idempotency rule before creating a
// directory or quota. A request cannot reuse a name for another protocol,
// export prefix, or backing directory.
func (b *qumuloBackend) CheckVolume(ctx context.Context, opts *volumeOptions) error {
	opts.RestorePending, opts.LegacyPending = false, false
	description, err := managedDescription(*opts)
	if err != nil {
		return err
	}
	found := false
	exports, err := b.conn.ListNFSExports(ctx)
	if err != nil {
		return err
	}
	for _, export := range exports {
		if opts.ContentSource != nil && restoreOverlap(opts.FSPath, export.FSPath) {
			return fmt.Errorf("%w: restore overlaps an existing NFS export", errVolumeConflict)
		}
		managedName := managedVolumeName(export.Description)
		if managedName != opts.ResourceName && export.ExportPath != opts.NFSExportPath && export.FSPath != opts.FSPath {
			continue
		}
		if opts.Protocol != protocolNFS || export.ExportPath != opts.NFSExportPath || export.FSPath != opts.FSPath || !strings.HasPrefix(export.Description, description+"; directory=") {
			return fmt.Errorf("%w: NFS export %q targets %q", errVolumeConflict, export.ExportPath, export.FSPath)
		}
		if err := applyClaimState(opts, strings.TrimPrefix(export.Description, description+"; directory=")); err != nil {
			return err
		}
		found = true
	}

	shares, err := b.conn.ListSMBShares(ctx, false)
	if err != nil {
		return err
	}
	for _, share := range shares {
		if opts.ContentSource != nil && restoreOverlap(opts.FSPath, share.FSPath) {
			return fmt.Errorf("%w: restore overlaps an existing SMB share", errVolumeConflict)
		}
		managedName := managedVolumeName(share.Description)
		if managedName != opts.ResourceName && share.ShareName != opts.ResourceName && share.FSPath != opts.FSPath {
			continue
		}
		if opts.Protocol != protocolSMB || share.ShareName != opts.ResourceName || share.FSPath != opts.FSPath || !strings.HasPrefix(share.Description, description+"; directory=") {
			return fmt.Errorf("%w: SMB share %q targets %q", errVolumeConflict, share.ShareName, share.FSPath)
		}
		if err := applyClaimState(opts, strings.TrimPrefix(share.Description, description+"; directory=")); err != nil {
			return err
		}
		found = true
	}
	if !found {
		root, err := b.conn.FileAttributes(ctx, stagingPath(opts.FSPath))
		if err != nil {
			if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
				return nil
			}
			return err
		}
		if opts.ContentSource == nil || !validFileIDToken(root.ID) {
			return fmt.Errorf("%w: name reserved by restore staging", errVolumeConflict)
		}
		opts.OriginalDirectoryID = root.ID
		opts.RestorePending = true
		return nil
	}

	// An existing share/export makes this a retry. Its immutable marker includes
	// the original capacity range, while its backing object must still be the
	// same directory. A missing/undersized quota can be repaired after a partial
	// create; a later ControllerExpandVolume does not change the marker.
	attrs, err := b.conn.FileAttributes(ctx, opts.FSPath)
	if err != nil {
		return fmt.Errorf("%w: existing volume backing directory is unavailable: %v", errVolumeConflict, err)
	}
	if attrs == nil || opts.OriginalDirectoryID == "" || attrs.ID != opts.OriginalDirectoryID {
		return fmt.Errorf("%w: existing volume backing directory identity changed", errVolumeConflict)
	}
	return nil
}

// applyClaimState parses the "<directory ID>[; restore=pending[; owner=…;
// lease=…]]" tail of a matching managed description. Any other tail is an
// unknown claim state and is treated as a conflict rather than adopted.
func applyClaimState(opts *volumeOptions, tail string) error {
	directoryID, stateTail := tail, ""
	if i := strings.Index(tail, ";"); i >= 0 {
		directoryID, stateTail = tail[:i], tail[i:]
	}
	state, ok := parseRestoreClaimTail(stateTail)
	if directoryID == "" || !ok {
		return fmt.Errorf("%w: existing claim has an unrecognized state", errVolumeConflict)
	}
	pending := !state.Published
	if pending && opts.ContentSource == nil {
		return fmt.Errorf("%w: existing claim is an unfinished snapshot restore", errVolumeConflict)
	}
	opts.OriginalDirectoryID = directoryID
	opts.RestorePending = pending
	opts.LegacyPending = pending
	return nil
}

// isPendingClaimVariant reports whether current is the pending claim
// description base (an unowned "; restore=pending" description) or the same
// claim owned by a restore job.
func isPendingClaimVariant(current, base string) bool {
	prefix, ok := strings.CutSuffix(base, restoreClaimPendingSuffix)
	if !ok {
		return false
	}
	tail, ok := strings.CutPrefix(current, prefix)
	if !ok {
		return false
	}
	state, ok := parseRestoreClaimTail(tail)
	return ok && !state.Published
}

func (b *qumuloBackend) EnsureQuota(ctx context.Context, fileID string, limit int64) (int64, error) {
	return b.conn.EnsureQuotaAtLeast(ctx, fileID, limit)
}

func (b *qumuloBackend) GetQuota(ctx context.Context, fileID string) (*qumulo.Quota, error) {
	return b.conn.GetQuota(ctx, fileID)
}

func (b *qumuloBackend) EnsureNFS(ctx context.Context, opts volumeOptions) (storageResource, error) {
	description, err := claimDescription(opts)
	if err != nil {
		return storageResource{}, err
	}
	hosts := append([]string(nil), opts.AllowedNetworks...)
	if opts.AllowAllHosts {
		hosts = []string{}
	}
	desired := qumulo.NFSExportRequest{
		ExportPath:  opts.NFSExportPath,
		FSPath:      opts.FSPath,
		Description: description,
		Restrictions: []qumulo.NFSRestriction{{
			HostRestrictions:           hosts,
			RequirePrivilegedPort:      opts.NFSRequirePrivileged,
			ReadOnly:                   false,
			RequiredAuthenticationMode: qumulo.NFSAuthNone,
			UserMapping:                qumulo.NFSMapNone,
		}},
	}
	if opts.NFSRootSquash {
		desired.Restrictions[0].UserMapping = qumulo.NFSMapRoot
		desired.Restrictions[0].MapToUser = &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityUID, IDValue: opts.NFSAnonymousUID}
		desired.Restrictions[0].MapToGroup = &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityGID, IDValue: opts.NFSAnonymousGID}
	}
	if plan := opts.Identity; plan != nil {
		restriction := &desired.Restrictions[0]
		if plan.NFSSecFlavor == "krb5p" {
			restriction.RequiredAuthenticationMode = qumulo.NFSAuthKRB5P
		} else {
			restriction.RequiredAuthenticationMode = qumulo.NFSAuthNone
		}
		restriction.UserMapping = qumulo.NFSMapAll
		restriction.MapToUser = &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityUID, IDValue: strconv.FormatUint(uint64(plan.UID), 10)}
		restriction.MapToGroup = &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityGID, IDValue: strconv.FormatUint(uint64(plan.GID), 10)}
		if plan.AuthSysAuthorized && len(plan.AuthSysTrustedClients) > 0 {
			restriction.HostRestrictions = append([]string(nil), plan.AuthSysTrustedClients...)
		}
	}
	for attempt := 0; ; attempt++ {
		export, _, err := b.conn.ClaimNFSExport(ctx, desired, false)
		if err == nil {
			return storageResource{ID: export.ID, Name: export.ExportPath, Path: export.FSPath}, nil
		}
		if !errors.Is(err, qumulo.ErrResourceClaimConflict) {
			return storageResource{}, err
		}
		// A pending restore claim may carry a restore job's owner and lease.
		// Reassert it unchanged; ownership itself is never changed here.
		if opts.RestorePending && attempt < 3 {
			current, getErr := b.conn.GetNFSExport(ctx, desired.ExportPath)
			if getErr == nil && current != nil && current.Description != desired.Description && isPendingClaimVariant(current.Description, description) {
				desired.Description = current.Description
				continue
			}
		}
		return storageResource{}, fmt.Errorf("%w: %v", errVolumeConflict, err)
	}
}

func (b *qumuloBackend) EnsureSMB(ctx context.Context, opts volumeOptions) (storageResource, error) {
	description, err := claimDescription(opts)
	if err != nil {
		return storageResource{}, err
	}
	// Read+Write only: CHANGE_PERMISSIONS would let any pod holding the
	// share credentials rewrite the share's security descriptor.
	shareRights := []qumulo.SMBRight{qumulo.SMBRightRead, qumulo.SMBRightWrite}
	// Always send an explicit network-permission entry. An empty address
	// range means "all addresses" under Qumulo's model, while omitting the
	// field entirely leaves the outcome to server defaults.
	networkPermissions := []qumulo.SMBNetworkPermission{{
		Type:          qumulo.SMBPermissionAllowed,
		AddressRanges: []string{},
		Rights:        append([]qumulo.SMBRight(nil), shareRights...),
	}}
	if !opts.AllowAllHosts {
		networkPermissions[0].AddressRanges = append([]string(nil), opts.AllowedNetworks...)
	}
	fileMode := opts.SMBFileMode
	if fileMode == "" {
		fileMode = "0666"
	}
	shareDirectoryMode := opts.DirectoryMode
	if opts.Identity != nil {
		if parsed, err := strconv.ParseUint(opts.DirectoryMode, 8, 32); err == nil {
			// SMB create modes accept only permission bits; setgid is applied to
			// the filesystem directory itself, not emitted in this share field.
			shareDirectoryMode = fmt.Sprintf("%04o", parsed&0o777)
		}
	}
	desired := qumulo.SMBShareRequest{
		ShareName:   opts.ResourceName,
		FSPath:      opts.FSPath,
		Description: description,
		Permissions: []qumulo.SMBSharePermission{{
			Type:    qumulo.SMBPermissionAllowed,
			Trustee: opts.SMBTrustee,
			Rights:  shareRights,
		}},
		NetworkPermissions:            networkPermissions,
		AccessBasedEnumerationEnabled: opts.SMBAccessBasedEnum,
		DefaultFileCreateMode:         fileMode,
		DefaultDirectoryCreateMode:    shareDirectoryMode,
		BytesPerSector:                "512",
		RequireEncryption:             opts.SMBRequireEncryption,
	}
	for attempt := 0; ; attempt++ {
		share, _, err := b.conn.ClaimSMBShare(ctx, desired, false)
		if err == nil {
			return storageResource{ID: share.ID, Name: share.ShareName, Path: share.FSPath}, nil
		}
		if !errors.Is(err, qumulo.ErrResourceClaimConflict) {
			return storageResource{}, err
		}
		if opts.RestorePending && attempt < 3 {
			current, getErr := b.conn.GetSMBShare(ctx, desired.ShareName)
			if getErr == nil && current != nil && current.Description != desired.Description && isPendingClaimVariant(current.Description, description) {
				desired.Description = current.Description
				continue
			}
		}
		return storageResource{}, fmt.Errorf("%w: %v", errVolumeConflict, err)
	}
}

// ValidateVolume proves that both immutable parts named by a signed CSI
// handle still exist: the backing directory and its NFS export or SMB share.
// Looking up by the durable resource ID and then comparing every identity
// field prevents a deleted-and-recreated object from satisfying a stale
// handle merely because it reused the same path or display name.
func (b *qumuloBackend) ValidateVolume(ctx context.Context, h volumeHandle) error {
	if h.MountPath != "" {
		return b.validateSharedVolume(ctx, h)
	}
	return b.validateVolumeClaim(ctx, h, managedDescriptionForHandle(h))
}

// RestoreClaim proves the same identities as ValidateVolume and returns the
// restore state of the claim: published, unowned pending, or owned pending.
// Any other description (including a deletion claim) is errVolumeNotFound.
func (b *qumuloBackend) RestoreClaim(ctx context.Context, h volumeHandle) (restoreClaimState, error) {
	if h.ResourceID == "" {
		return b.privateState(ctx, h)
	}
	description, err := b.readVolumeClaim(ctx, h)
	if err != nil {
		return restoreClaimState{}, err
	}
	tail, ok := strings.CutPrefix(description, managedDescriptionForHandle(h))
	if !ok {
		return restoreClaimState{}, fmt.Errorf("%w: ownership marker changed", errVolumeNotFound)
	}
	state, ok := parseRestoreClaimTail(tail)
	if !ok {
		return restoreClaimState{}, fmt.Errorf("%w: ownership marker changed", errVolumeNotFound)
	}
	return state, nil
}

func (b *qumuloBackend) validateVolumeClaim(ctx context.Context, h volumeHandle, expectedDescription string) error {
	description, err := b.readVolumeClaim(ctx, h)
	if err != nil {
		return err
	}
	if description != expectedDescription {
		return fmt.Errorf("%w: %s ownership marker changed", errVolumeNotFound, protocolResourceName(h.Protocol))
	}
	return nil
}

func protocolResourceName(p protocol) string {
	if p == protocolSMB {
		return "SMB share"
	}
	return "NFS export"
}

// readVolumeClaim proves the backing directory and the exact export/share of
// a signed handle and returns the resource's claim description. A deletion
// claim is reported as errVolumeNotFound.
func (b *qumuloBackend) readVolumeClaim(ctx context.Context, h volumeHandle) (string, error) {
	attrs, err := b.conn.FileAttributes(ctx, h.FSPath)
	if err != nil {
		return "", err
	}
	if attrs == nil || attrs.ID != h.DirectoryID {
		return "", fmt.Errorf("%w: backing directory identity changed", errVolumeNotFound)
	}

	var description string
	switch h.Protocol {
	case protocolNFS:
		export, err := b.conn.GetNFSExport(ctx, h.ResourceID)
		if err != nil {
			return "", err
		}
		if export == nil || export.ID != h.ResourceID || export.ExportPath != h.ResourceName || export.FSPath != h.FSPath {
			return "", fmt.Errorf("%w: NFS export identity changed", errVolumeNotFound)
		}
		description = export.Description
	case protocolSMB:
		share, err := b.conn.GetSMBShare(ctx, h.ResourceID)
		if err != nil {
			return "", err
		}
		if share == nil || share.ID != h.ResourceID || share.ShareName != h.ResourceName || share.FSPath != h.FSPath {
			return "", fmt.Errorf("%w: SMB share identity changed", errVolumeNotFound)
		}
		description = share.Description
	default:
		return "", fmt.Errorf("%w: unsupported volume protocol", errVolumeNotFound)
	}
	if description == volumeDeletionDescription(h) {
		return "", errSourceDeleting
	}
	return description, nil
}

// PrepareVolumeDeletion atomically turns the exact signed export/share into
// a durable deletion claim. Keeping that claim in Core until tree-delete has
// completed prevents a concurrent same-name CreateVolume from reusing the
// still-existing directory and having it removed by the older DeleteVolume.
func (b *qumuloBackend) PrepareVolumeDeletion(ctx context.Context, h volumeHandle) error {
	return b.transitionClaim(ctx, h, managedDescriptionForHandle(h), volumeDeletionDescription(h), "claim")
}

// TransitionRestoreClaim conditionally rewrites a restore claim from one
// exact state to another (take over, renew, release or publish). Reaching the
// target state already is success, so a lost response is safe to retry; any
// third state is refused with errVolumeIdentityChanged without writing.
func (b *qumuloBackend) TransitionRestoreClaim(ctx context.Context, h volumeHandle, from, to restoreClaimState) error {
	if h.ResourceID == "" {
		if from.Published || (to.Published && !validFileIDToken(to.Winner)) || (!to.Published && to.Lease <= from.Lease) {
			return errVolumeIdentityChanged
		}
		return b.changePrivateState(ctx, h, from, stateFile(to))
	}
	if from.Published {
		return fmt.Errorf("%w: a published restore claim cannot change owner", errVolumeIdentityChanged)
	}
	return b.transitionClaim(ctx, h, restoreClaimDescription(h, from), restoreClaimDescription(h, to), "restore")
}

// PrepareRestoreCleanup claims an unfinished restore for deletion. Because
// the transition is conditional on the exact pending state (including its
// owner) and the resource ETag, a published claim, or one another replica
// has taken over, can never be claimed here.
func (b *qumuloBackend) PrepareRestoreCleanup(ctx context.Context, h volumeHandle, from restoreClaimState) error {
	if h.ResourceID == "" {
		return b.changePrivateState(ctx, h, from, "discard")
	}
	if from.Published {
		return fmt.Errorf("%w: refusing to clean up a published restore", errVolumeIdentityChanged)
	}
	return b.transitionClaim(ctx, h, restoreClaimDescription(h, from), volumeDeletionDescription(h), "restore_cleanup")
}

// transitionClaim conditionally rewrites the description of the exact signed
// export/share from one claim state to another. Reaching the target state
// already is success; any third state is refused without writing.
func (b *qumuloBackend) transitionClaim(ctx context.Context, h volumeHandle, from, to, metric string) error {
	for attempt := 0; attempt < 3; attempt++ {
		switch h.Protocol {
		case protocolNFS:
			export, err := b.conn.GetNFSExport(ctx, h.ResourceID)
			if err != nil {
				return deletionClaimReadError(err, "NFS export")
			}
			if export == nil || export.ID != h.ResourceID || export.ExportPath != h.ResourceName || export.FSPath != h.FSPath {
				return fmt.Errorf("%w: refusing to claim a renamed or retargeted NFS export", errVolumeIdentityChanged)
			}
			if export.Description == to {
				return nil
			}
			if export.Description != from {
				return fmt.Errorf("%w: NFS export ownership marker changed; refusing to overwrite it", errVolumeIdentityChanged)
			}
			if !usableCSIETag(export.ETag) {
				return fmt.Errorf("%w: NFS export has no usable ETag", qumulo.ErrConditionalWriteUnavailable)
			}
			_, err = b.conn.PatchNFSExport(ctx, h.ResourceID, qumulo.PatchNFSExportRequest{Description: &to}, qumulo.NFSExportWriteOptions{IfMatch: export.ETag})
			if retry, failed := classifyDeletionClaimWriteError(err); failed != nil {
				return failed
			} else if retry {
				b.recordRetry(metric + "_nfs")
				continue
			}
			return nil
		case protocolSMB:
			share, err := b.conn.GetSMBShare(ctx, h.ResourceID)
			if err != nil {
				return deletionClaimReadError(err, "SMB share")
			}
			if share == nil || share.ID != h.ResourceID || share.ShareName != h.ResourceName || share.FSPath != h.FSPath {
				return fmt.Errorf("%w: refusing to claim a renamed or retargeted SMB share", errVolumeIdentityChanged)
			}
			if share.Description == to {
				return nil
			}
			if share.Description != from {
				return fmt.Errorf("%w: SMB share ownership marker changed; refusing to overwrite it", errVolumeIdentityChanged)
			}
			if !usableCSIETag(share.ETag) {
				return fmt.Errorf("%w: SMB share has no usable ETag", qumulo.ErrConditionalWriteUnavailable)
			}
			_, err = b.conn.PatchSMBShare(ctx, h.ResourceID, qumulo.PatchSMBShareRequest{Description: &to}, qumulo.SMBShareWriteOptions{IfMatch: share.ETag})
			if retry, failed := classifyDeletionClaimWriteError(err); failed != nil {
				return failed
			} else if retry {
				b.recordRetry(metric + "_smb")
				continue
			}
			return nil
		default:
			return fmt.Errorf("%w: unsupported volume protocol", errVolumeIdentityChanged)
		}
	}
	return fmt.Errorf("transition volume claim: %w during concurrent modification", errVolumeIdentityChanged)
}

func deletionClaimReadError(err error, resource string) error {
	if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
		return fmt.Errorf("%w: %s", errVolumeResourceMissing, resource)
	}
	return err
}

func classifyDeletionClaimWriteError(err error) (retry bool, failed error) {
	if err == nil {
		return false, nil
	}
	api, ok := qumulo.AsAPIError(err)
	if !ok {
		return false, err
	}
	if api.StatusCode == http.StatusPreconditionFailed {
		return true, nil
	}
	if api.IsNotFound() {
		return false, fmt.Errorf("%w: volume resource disappeared while claiming deletion", errVolumeIdentityChanged)
	}
	return false, err
}

const volumeDeletionDescriptionPrefix = "Deletion in progress by " + DefaultDriverName + "; token="

func volumeDeletionDescription(h volumeHandle) string {
	sum := sha256.Sum256([]byte(string(h.Protocol) + "\x00" + h.ResourceID + "\x00" + h.DirectoryID + "\x00" + h.FSPath + "\x00" + h.SpecFingerprint))
	return volumeDeletionDescriptionPrefix + hex.EncodeToString(sum[:16])
}

func restorePendingDescription(h volumeHandle) string {
	return restoreClaimDescription(h, restoreClaimState{})
}

func managedDescriptionForHandle(h volumeHandle) string {
	description := fmt.Sprintf("Managed by %s; volume=%s; spec=%s", DefaultDriverName, path.Base(h.FSPath), h.SpecFingerprint)
	if h.BoundDirectory {
		description += "; directory=" + h.DirectoryID
	}
	return description
}

// DeleteVolumeResource conditionally removes only the exact export/share
// captured in the signed handle. A missing resource is success so a retry can
// continue a prior data deletion, while a renamed or retargeted resource is
// never deleted through a stale handle.
func (b *qumuloBackend) DeleteVolumeResource(ctx context.Context, h volumeHandle, requireDeletionClaim bool) error {
	expectedDescription := managedDescriptionForHandle(h)
	if requireDeletionClaim {
		expectedDescription = volumeDeletionDescription(h)
	}
	for attempt := 0; attempt < 3; attempt++ {
		var etag string
		switch h.Protocol {
		case protocolNFS:
			export, err := b.conn.GetNFSExport(ctx, h.ResourceID)
			if err != nil {
				if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
					return nil
				}
				return err
			}
			if export == nil || export.ID != h.ResourceID || export.ExportPath != h.ResourceName || export.FSPath != h.FSPath {
				return fmt.Errorf("%w: refusing to delete a renamed or retargeted NFS export", errVolumeIdentityChanged)
			}
			if export.Description != expectedDescription {
				return fmt.Errorf("%w: refusing to delete an NFS export whose ownership marker changed", errVolumeIdentityChanged)
			}
			if !usableCSIETag(export.ETag) {
				return fmt.Errorf("%w: NFS export has no usable ETag", qumulo.ErrConditionalWriteUnavailable)
			}
			etag = export.ETag
			if err := b.conn.DeleteNFSExport(ctx, h.ResourceID, etag); err != nil {
				if retry, done := classifyConditionalDeleteError(err); done {
					return nil
				} else if retry {
					b.recordRetry("delete_nfs")
					continue
				}
				return err
			}
		case protocolSMB:
			share, err := b.conn.GetSMBShare(ctx, h.ResourceID)
			if err != nil {
				if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
					return nil
				}
				return err
			}
			if share == nil || share.ID != h.ResourceID || share.ShareName != h.ResourceName || share.FSPath != h.FSPath {
				return fmt.Errorf("%w: refusing to delete a renamed or retargeted SMB share", errVolumeIdentityChanged)
			}
			if share.Description != expectedDescription {
				return fmt.Errorf("%w: refusing to delete an SMB share whose ownership marker changed", errVolumeIdentityChanged)
			}
			if !usableCSIETag(share.ETag) {
				return fmt.Errorf("%w: SMB share has no usable ETag", qumulo.ErrConditionalWriteUnavailable)
			}
			etag = share.ETag
			if err := b.conn.DeleteSMBShare(ctx, h.ResourceID, etag); err != nil {
				if retry, done := classifyConditionalDeleteError(err); done {
					return nil
				} else if retry {
					b.recordRetry("delete_smb")
					continue
				}
				return err
			}
		default:
			return fmt.Errorf("%w: unsupported volume protocol", errVolumeIdentityChanged)
		}
		return nil
	}
	return fmt.Errorf("delete volume resource: %w during concurrent modification", errVolumeIdentityChanged)
}

func (b *qumuloBackend) recordRetry(operation string) {
	if b.metrics != nil {
		b.metrics.retries.WithLabelValues(operation).Inc()
	}
}

func classifyConditionalDeleteError(err error) (retry, done bool) {
	api, ok := qumulo.AsAPIError(err)
	if !ok {
		return false, false
	}
	if api.IsNotFound() {
		return false, true
	}
	return api.StatusCode == http.StatusPreconditionFailed, false
}

func (b *qumuloBackend) FileAttributes(ctx context.Context, fsPath string) (*qumulo.FileAttributes, error) {
	return b.conn.FileAttributes(ctx, fsPath)
}

func (b *qumuloBackend) TreeDelete(ctx context.Context, fileID string) error {
	return b.conn.TreeDelete(ctx, fileID)
}

func (b *qumuloBackend) EnsureSnapshotFeature(ctx context.Context) error {
	version, err := b.conn.EnsureVersion(ctx, "")
	if err != nil {
		return err
	}
	ok, min, err := qumulo.Supports(version, qumulo.FeatureSnapshots)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w (requires Core %s+)", errSnapshotsUnsupported, min)
	}
	return nil
}

const (
	snapshotDecisionPrefix          = ".csi-snapshot-"
	snapshotPublicationSchema       = 1
	snapshotPublicationMaxRecordLen = 64 << 10
)

// snapshotPublication is the durable publication record stored inside the
// committed regular-file decision beside the source directory. The file
// itself is the atomic publish/discard arbiter (snapshot_decision.go); the
// record binds that proof to the exact source volume and snapshot identity.
type snapshotPublication struct {
	Version           int    `json:"version"`
	SnapshotID        string `json:"snapshot_id"`
	SourceDirectoryID string `json:"source_directory_id"`
	NameSuffix        string `json:"name_suffix"`
	SourceVolumeID    string `json:"source_volume_id"`
}

// snapshotDecisionPath is the driver-owned decision entry beside the source
// directory. A regular file commits publication; a directory commits
// compensating deletion.
func snapshotDecisionPath(sourceFSPath, directoryID, snapshotID string) string {
	return path.Join(path.Dir(sourceFSPath), snapshotDecisionPrefix+directoryID+"-"+snapshotID)
}

// RecordSnapshotPublication persists the source volume identity inside the
// already-committed publication decision file and verifies the durable bytes.
// ListSnapshots requires this record, so an unpublished or compensating
// snapshot (missing file, or a directory) can never be listed.
func (b *qumuloBackend) RecordSnapshotPublication(ctx context.Context, h volumeHandle, snap *qumulo.Snapshot, sourceVolumeID string) error {
	if snap == nil || snap.ID <= 0 || !validSnapshotNumber(snap.IDString()) || !validFileIDToken(h.DirectoryID) ||
		snap.SourceFileID != h.DirectoryID || strings.TrimSpace(sourceVolumeID) == "" {
		return fmt.Errorf("%w: snapshot publication identity is invalid", errSnapshotIdentity)
	}
	marker := snapshotDecisionPath(h.FSPath, h.DirectoryID, snap.IDString())
	attrs, err := b.conn.FileAttributes(ctx, marker)
	if err != nil {
		return fmt.Errorf("snapshot publication proof unavailable: %w", err)
	}
	if attrs == nil || attrs.ID == "" || attrs.Type != qumulo.FileTypeFile || (attrs.Path != "" && path.Clean(attrs.Path) != marker) {
		return fmt.Errorf("%w: snapshot publication proof is not a committed file", errSnapshotIdentity)
	}
	record := snapshotPublication{
		Version:           snapshotPublicationSchema,
		SnapshotID:        snap.IDString(),
		SourceDirectoryID: snap.SourceFileID,
		NameSuffix:        snap.NameSuffix(),
		SourceVolumeID:    sourceVolumeID,
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode snapshot publication record: %w", err)
	}
	if len(raw) == 0 || len(raw) > snapshotPublicationMaxRecordLen {
		return fmt.Errorf("%w: snapshot publication record is too large", errSnapshotIdentity)
	}
	if err := b.conn.WriteFileData(ctx, attrs.ID, raw); err != nil {
		return fmt.Errorf("persist snapshot publication record: %w", err)
	}
	got, err := b.conn.ReadFileRange(ctx, attrs.ID, "", 0, int64(len(raw)))
	if err != nil {
		return fmt.Errorf("verify snapshot publication record: %w", err)
	}
	if string(got) != string(raw) {
		return fmt.Errorf("%w: snapshot publication record verification failed", errSnapshotIdentity)
	}
	return nil
}

// SnapshotPublications returns durable publication records for the supplied
// snapshots. Snapshots without a committed file marker or a valid matching
// record are omitted (unpublished or compensating); an inability to inspect
// records is an error, never proof of absence.
func (b *qumuloBackend) SnapshotPublications(ctx context.Context, snapshots []qumulo.Snapshot) (map[string]snapshotPublication, error) {
	out := make(map[string]snapshotPublication)
	type directoryPath struct {
		path    string
		missing bool
	}
	dirs := make(map[string]directoryPath)
	for i := range snapshots {
		snap := &snapshots[i]
		if snap.ID <= 0 || !validFileIDToken(snap.SourceFileID) {
			continue
		}
		dir, known := dirs[snap.SourceFileID]
		if !known {
			attrs, err := b.conn.FileAttributesByID(ctx, snap.SourceFileID)
			if err != nil {
				if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
					dir = directoryPath{missing: true}
				} else {
					return nil, fmt.Errorf("locate snapshot source directory: %w", err)
				}
			} else if attrs == nil || attrs.ID != snap.SourceFileID || attrs.Type != qumulo.FileTypeDirectory ||
				strings.TrimSpace(attrs.Path) == "" || !strings.HasPrefix(attrs.Path, "/") {
				return nil, fmt.Errorf("%w: snapshot source directory identity unavailable", errSnapshotIdentity)
			} else {
				dir = directoryPath{path: attrs.Path}
			}
			dirs[snap.SourceFileID] = dir
		}
		if dir.missing {
			continue
		}
		marker := snapshotDecisionPath(dir.path, snap.SourceFileID, snap.IDString())
		attrs, err := b.conn.FileAttributes(ctx, marker)
		if err != nil {
			if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
				continue
			}
			return nil, fmt.Errorf("inspect snapshot publication proof: %w", err)
		}
		if attrs == nil || attrs.ID == "" || attrs.Type != qumulo.FileTypeFile {
			// A directory is a compensating deletion decision; anything else
			// is not publication proof.
			continue
		}
		size, err := strconv.ParseInt(strings.TrimSpace(attrs.Size), 10, 64)
		if err != nil || size <= 0 || size > snapshotPublicationMaxRecordLen {
			continue
		}
		raw, err := b.conn.ReadFileRange(ctx, attrs.ID, "", 0, size)
		if err != nil {
			if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
				continue
			}
			return nil, fmt.Errorf("read snapshot publication record: %w", err)
		}
		var record snapshotPublication
		if err := json.Unmarshal(raw, &record); err != nil {
			continue
		}
		if record.Version != snapshotPublicationSchema || record.SnapshotID != snap.IDString() ||
			record.SourceDirectoryID != snap.SourceFileID || record.NameSuffix != snap.NameSuffix() ||
			strings.TrimSpace(record.SourceVolumeID) == "" {
			continue
		}
		out[snap.IDString()] = record
	}
	return out, nil
}

func (b *qumuloBackend) CreateSnapshot(ctx context.Context, directoryID, suffix string) (*qumulo.Snapshot, error) {
	return b.conn.CreateSnapshot(ctx, directoryID, suffix)
}

func (b *qumuloBackend) ListSnapshots(ctx context.Context, directoryID string) ([]qumulo.Snapshot, error) {
	return b.conn.ListSnapshots(ctx, directoryID)
}

func (b *qumuloBackend) GetSnapshot(ctx context.Context, id string) (*qumulo.Snapshot, error) {
	return b.conn.GetSnapshot(ctx, id)
}

// DeleteSnapshot only submits the deletion. Core accepts it (202) before the
// snapshot disappears; the CSI layer (waitSnapshotGone) owns the single,
// bounded wait so that its Aborted "still in progress" answer is reachable.
func (b *qumuloBackend) DeleteSnapshot(ctx context.Context, id string) error {
	if !validSnapshotNumber(id) {
		return fmt.Errorf("invalid snapshot id %q", id)
	}
	if _, err := b.conn.DoJSON(ctx, http.MethodDelete, "/v3/snapshots/"+url.PathEscape(id), nil, nil, nil, nil); err != nil {
		if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
			return nil
		}
		return err
	}
	return nil
}

func (b *qumuloBackend) HasDriverSnapshots(ctx context.Context, directoryID string) (bool, error) {
	return b.conn.HasDriverSnapshots(ctx, directoryID)
}

func (b *qumuloBackend) SnapshotAggregates(ctx context.Context, directoryID, snapshotID string) (restoreAggregates, error) {
	return (&qumuloRestoreFS{conn: b.conn}).aggregates(ctx, directoryID, snapshotID)
}

func (b *qumuloBackend) RestoreSnapshot(ctx context.Context, req restoreRequest) error {
	var fs restoreFS = &qumuloRestoreFS{conn: b.conn}
	if req.Gate != nil {
		fs = fencedRestoreFS{restoreFS: fs, gate: req.Gate}
	}
	return restoreSnapshotTree(ctx, fs, req, defaultRestoreLimits())
}

// contentSourceSpec is the canonical volume content source bound into the
// immutable volume specification.
type contentSourceSpec struct {
	Kind              string `json:"kind"`
	Version           int    `json:"version"`
	Endpoint          string `json:"endpoint"`
	RESTPort          string `json:"restPort"`
	SnapshotID        string `json:"snapshotID"`
	SourceDirectoryID string `json:"sourceDirectoryID"`
	NameSuffix        string `json:"nameSuffix"`
	ArrayID           string `json:"arrayID,omitempty"`
	TenantID          string `json:"tenantID,omitempty"`
}

type immutableVolumeSpec struct {
	RequestName          string          `json:"requestName"`
	Parameters           []string        `json:"parameters,omitempty"`
	Protocol             protocol        `json:"protocol"`
	Endpoint             string          `json:"endpoint"`
	Server               string          `json:"server"`
	RESTPort             string          `json:"restPort"`
	FSPath               string          `json:"fsPath"`
	ResourceName         string          `json:"resourceName"`
	MountPath            string          `json:"mountPath,omitempty"`
	SharedResourceName   string          `json:"sharedResourceName,omitempty"`
	DirectoryMode        string          `json:"directoryMode"`
	AllowedNetworks      []string        `json:"allowedNetworks"`
	AllowAllHosts        bool            `json:"allowAllHosts"`
	QuotaEnabled         bool            `json:"quotaEnabled"`
	DeleteData           bool            `json:"deleteData"`
	NFSExportPath        string          `json:"nfsExportPath,omitempty"`
	NFSRequirePrivileged bool            `json:"nfsRequirePrivileged,omitempty"`
	NFSVersion           string          `json:"nfsVersion,omitempty"`
	NFSRootSquash        bool            `json:"nfsRootSquash,omitempty"`
	NFSAnonymousUID      string          `json:"nfsAnonymousUID,omitempty"`
	NFSAnonymousGID      string          `json:"nfsAnonymousGID,omitempty"`
	SMBRequireEncryption bool            `json:"smbRequireEncryption,omitempty"`
	SMBAccessBasedEnum   bool            `json:"smbAccessBasedEnumeration,omitempty"`
	SMBAllowAllUsers     bool            `json:"smbAllowAllUsers,omitempty"`
	SMBTrustee           qumulo.Identity `json:"smbTrustee,omitempty"`
	Namespace            string          `json:"namespace,omitempty"`
	NamespaceUID         string          `json:"namespaceUID,omitempty"`
	IdentityUID          uint32          `json:"identityUID,omitempty"`
	IdentityGID          uint32          `json:"identityGID,omitempty"`
	IdentityAuthID       string          `json:"identityAuthID,omitempty"`
	NFSSecFlavor         string          `json:"nfsSecFlavor,omitempty"`
	SMBFileMode          string          `json:"smbFileMode,omitempty"`
	InitialCapacity      int64           `json:"initialCapacity"`
	InitialCapacityLimit int64           `json:"initialCapacityLimit,omitempty"`
	// ContentSource is omitted for plain volumes so their fingerprint, and
	// therefore every existing claim marker and handle, is unchanged.
	ContentSource *contentSourceSpec `json:"contentSource,omitempty"`
}

func volumeSpecFingerprint(opts volumeOptions) (string, error) {
	networks := append([]string(nil), opts.AllowedNetworks...)
	sort.Strings(networks)
	spec := immutableVolumeSpec{
		RequestName: opts.RequestName, Parameters: canonicalMapEntries(opts.Parameters),
		Protocol: opts.Protocol, Endpoint: strings.ToLower(endpointHost(opts.Endpoint)), Server: strings.ToLower(strings.Trim(opts.Server, "[]")),
		RESTPort: opts.RESTPort, FSPath: opts.FSPath, ResourceName: opts.ResourceName,
		MountPath: opts.MountPath, SharedResourceName: opts.SharedResourceName, DirectoryMode: opts.DirectoryMode,
		AllowedNetworks: networks, AllowAllHosts: opts.AllowAllHosts, QuotaEnabled: opts.QuotaEnabled, DeleteData: opts.DeleteData,
		Namespace: opts.Namespace, NamespaceUID: opts.NamespaceUID,
		InitialCapacity: opts.RequestedCapacity, InitialCapacityLimit: opts.CapacityLimit,
		ContentSource: opts.ContentSource,
	}
	if plan := opts.Identity; plan != nil {
		spec.IdentityUID, spec.IdentityGID, spec.NFSSecFlavor = plan.UID, plan.GID, plan.NFSSecFlavor
		if plan.AuthIDProvisioned {
			spec.IdentityAuthID = plan.QumuloIdentity.AuthID
		}
	}
	if opts.Protocol == protocolNFS {
		spec.NFSExportPath, spec.NFSRequirePrivileged, spec.NFSVersion = opts.NFSExportPath, opts.NFSRequirePrivileged, opts.NFSVersion
		spec.NFSRootSquash, spec.NFSAnonymousUID, spec.NFSAnonymousGID = opts.NFSRootSquash, opts.NFSAnonymousUID, opts.NFSAnonymousGID
	} else {
		spec.SMBRequireEncryption, spec.SMBAccessBasedEnum = opts.SMBRequireEncryption, opts.SMBAccessBasedEnum
		spec.SMBAllowAllUsers, spec.SMBTrustee, spec.SMBFileMode = opts.SMBAllowAllUsers, opts.SMBTrustee, opts.SMBFileMode
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		return "", fmt.Errorf("encode immutable volume specification: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func managedDescription(opts volumeOptions) (string, error) {
	fingerprint, err := volumeSpecFingerprint(opts)
	if err != nil {
		return "", err
	}
	description := fmt.Sprintf("Managed by %s; volume=%s; spec=%s", DefaultDriverName, opts.ResourceName, fingerprint)
	if opts.OriginalDirectoryID != "" {
		description += "; directory=" + opts.OriginalDirectoryID
	}
	return description, nil
}

// claimDescription is the description written when establishing or
// re-establishing a claim: the managed description plus the pending marker
// while a restore is unverified.
func claimDescription(opts volumeOptions) (string, error) {
	description, err := managedDescription(opts)
	if err != nil {
		return "", err
	}
	if opts.RestorePending {
		if opts.ContentSource == nil || opts.OriginalDirectoryID == "" {
			return "", fmt.Errorf("a pending restore claim requires a content source and directory")
		}
		description += restoreClaimPendingSuffix
	}
	return description, nil
}

func managedVolumeName(description string) string {
	prefix := "Managed by " + DefaultDriverName + "; volume="
	if !strings.HasPrefix(description, prefix) {
		return ""
	}
	rest := strings.TrimPrefix(description, prefix)
	name, _, _ := strings.Cut(rest, ";")
	return name
}

func usableCSIETag(etag string) bool {
	etag = strings.TrimSpace(etag)
	return etag != "" && !strings.HasPrefix(etag, "W/")
}
