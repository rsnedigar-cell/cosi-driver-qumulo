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
	"strings"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

var (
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
)

// restoreClaimPendingSuffix marks a CreateVolume claim whose restored content
// has not been verified. It is appended to the immutable managed description
// so the export/share remains the single durable claim for the request; the
// claim is atomically rewritten to the plain managed description only after
// the copy has been verified. A handle is never returned while it is present.
const restoreClaimPendingSuffix = "; restore=pending"

type storageResource struct {
	ID   string
	Name string
	Path string
}

type storageBackend interface {
	EnsureVersion(context.Context, string) (string, error)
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
	// ListSnapshots lists snapshots of one source directory, or of every
	// source when the ID is empty. An error never means "no snapshots".
	ListSnapshots(context.Context, string) ([]qumulo.Snapshot, error)
	GetSnapshot(context.Context, string) (*qumulo.Snapshot, error)
	DeleteSnapshot(context.Context, string) error
	HasDriverSnapshots(context.Context, string) (bool, error)
	// SnapshotUsage returns the capacity consumed by a directory tree as of
	// a snapshot, used to reject undersized restores before copying.
	SnapshotUsage(ctx context.Context, directoryID, snapshotID string) (int64, error)
	// RestoreSnapshot copies a snapshot tree into an owned, pending restore
	// destination with bounded memory and verification.
	RestoreSnapshot(context.Context, restoreRequest) error
	// ValidateRestoreStaging is ValidateVolume for a pending restore claim.
	ValidateRestoreStaging(context.Context, volumeHandle) error
	// CompleteRestore conditionally publishes a verified restore by turning
	// its pending claim into the plain managed claim.
	CompleteRestore(context.Context, volumeHandle) error
	// PrepareRestoreCleanup conditionally turns a still-pending restore claim
	// into the per-handle deletion claim. It refuses completed claims.
	PrepareRestoreCleanup(context.Context, volumeHandle) error
}

type qumuloBackend struct {
	conn    *qumulo.Connection
	metrics *csiMetrics
}

func (b *qumuloBackend) EnsureVersion(ctx context.Context, floor string) (string, error) {
	return b.conn.EnsureVersion(ctx, floor)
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

// CheckVolume enforces CSI's name-idempotency rule before creating a
// directory or quota. A request cannot reuse a name for another protocol,
// export prefix, or backing directory.
func (b *qumuloBackend) CheckVolume(ctx context.Context, opts *volumeOptions) error {
	opts.RestorePending = false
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

// applyClaimState parses the "<directory ID>[; restore=pending]" tail of a
// matching managed description. Any other tail is an unknown claim state and
// is treated as a conflict rather than adopted.
func applyClaimState(opts *volumeOptions, tail string) error {
	directoryID, pending := strings.CutSuffix(tail, restoreClaimPendingSuffix)
	if directoryID == "" || strings.Contains(directoryID, ";") {
		return fmt.Errorf("%w: existing claim has an unrecognized state", errVolumeConflict)
	}
	if pending && opts.ContentSource == nil {
		return fmt.Errorf("%w: existing claim is an unfinished snapshot restore", errVolumeConflict)
	}
	opts.OriginalDirectoryID = directoryID
	opts.RestorePending = pending
	return nil
}

func (b *qumuloBackend) EnsureQuota(ctx context.Context, fileID string, limit int64) (int64, error) {
	return b.conn.EnsureQuotaAtLeast(ctx, fileID, limit)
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
	export, _, err := b.conn.ClaimNFSExport(ctx, desired, false)
	if err != nil {
		if errors.Is(err, qumulo.ErrResourceClaimConflict) {
			return storageResource{}, fmt.Errorf("%w: %v", errVolumeConflict, err)
		}
		return storageResource{}, err
	}
	return storageResource{ID: export.ID, Name: export.ExportPath, Path: export.FSPath}, nil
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
		DefaultFileCreateMode:         "0666",
		DefaultDirectoryCreateMode:    opts.DirectoryMode,
		BytesPerSector:                "512",
		RequireEncryption:             opts.SMBRequireEncryption,
	}
	share, _, err := b.conn.ClaimSMBShare(ctx, desired, false)
	if err != nil {
		if errors.Is(err, qumulo.ErrResourceClaimConflict) {
			return storageResource{}, fmt.Errorf("%w: %v", errVolumeConflict, err)
		}
		return storageResource{}, err
	}
	return storageResource{ID: share.ID, Name: share.ShareName, Path: share.FSPath}, nil
}

// ValidateVolume proves that both immutable parts named by a signed CSI
// handle still exist: the backing directory and its NFS export or SMB share.
// Looking up by the durable resource ID and then comparing every identity
// field prevents a deleted-and-recreated object from satisfying a stale
// handle merely because it reused the same path or display name.
func (b *qumuloBackend) ValidateVolume(ctx context.Context, h volumeHandle) error {
	return b.validateVolumeClaim(ctx, h, managedDescriptionForHandle(h))
}

// ValidateRestoreStaging proves the same identities as ValidateVolume for a
// claim that is still marked as an unfinished restore.
func (b *qumuloBackend) ValidateRestoreStaging(ctx context.Context, h volumeHandle) error {
	return b.validateVolumeClaim(ctx, h, restorePendingDescription(h))
}

func (b *qumuloBackend) validateVolumeClaim(ctx context.Context, h volumeHandle, expectedDescription string) error {
	attrs, err := b.conn.FileAttributes(ctx, h.FSPath)
	if err != nil {
		return err
	}
	if attrs == nil || attrs.ID != h.DirectoryID {
		return fmt.Errorf("%w: backing directory identity changed", errVolumeNotFound)
	}

	switch h.Protocol {
	case protocolNFS:
		export, err := b.conn.GetNFSExport(ctx, h.ResourceID)
		if err != nil {
			return err
		}
		if export == nil || export.ID != h.ResourceID || export.ExportPath != h.ResourceName || export.FSPath != h.FSPath {
			return fmt.Errorf("%w: NFS export identity changed", errVolumeNotFound)
		}
		if export.Description == volumeDeletionDescription(h) {
			return fmt.Errorf("%w: NFS export deletion is in progress", errVolumeNotFound)
		}
		if export.Description != expectedDescription {
			return fmt.Errorf("%w: NFS export ownership marker changed", errVolumeNotFound)
		}
	case protocolSMB:
		share, err := b.conn.GetSMBShare(ctx, h.ResourceID)
		if err != nil {
			return err
		}
		if share == nil || share.ID != h.ResourceID || share.ShareName != h.ResourceName || share.FSPath != h.FSPath {
			return fmt.Errorf("%w: SMB share identity changed", errVolumeNotFound)
		}
		if share.Description == volumeDeletionDescription(h) {
			return fmt.Errorf("%w: SMB share deletion is in progress", errVolumeNotFound)
		}
		if share.Description != expectedDescription {
			return fmt.Errorf("%w: SMB share ownership marker changed", errVolumeNotFound)
		}
	default:
		return fmt.Errorf("%w: unsupported volume protocol", errVolumeNotFound)
	}
	return nil
}

// PrepareVolumeDeletion atomically turns the exact signed export/share into
// a durable deletion claim. Keeping that claim in Core until tree-delete has
// completed prevents a concurrent same-name CreateVolume from reusing the
// still-existing directory and having it removed by the older DeleteVolume.
func (b *qumuloBackend) PrepareVolumeDeletion(ctx context.Context, h volumeHandle) error {
	return b.transitionClaim(ctx, h, managedDescriptionForHandle(h), volumeDeletionDescription(h), "claim")
}

// CompleteRestore publishes a verified restore. A claim that is already in
// the published state is success, so a lost response is safe to retry.
func (b *qumuloBackend) CompleteRestore(ctx context.Context, h volumeHandle) error {
	return b.transitionClaim(ctx, h, restorePendingDescription(h), managedDescriptionForHandle(h), "restore")
}

// PrepareRestoreCleanup claims an unfinished restore for deletion. Because
// the transition is conditional on the pending marker and the resource ETag,
// a completed (published) or foreign claim can never be claimed here.
func (b *qumuloBackend) PrepareRestoreCleanup(ctx context.Context, h volumeHandle) error {
	return b.transitionClaim(ctx, h, restorePendingDescription(h), volumeDeletionDescription(h), "restore_cleanup")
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
	return managedDescriptionForHandle(h) + restoreClaimPendingSuffix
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

func (b *qumuloBackend) CreateSnapshot(ctx context.Context, directoryID, suffix string) (*qumulo.Snapshot, error) {
	return b.conn.CreateSnapshot(ctx, directoryID, suffix)
}

func (b *qumuloBackend) ListSnapshots(ctx context.Context, directoryID string) ([]qumulo.Snapshot, error) {
	return b.conn.ListSnapshots(ctx, directoryID)
}

func (b *qumuloBackend) GetSnapshot(ctx context.Context, id string) (*qumulo.Snapshot, error) {
	return b.conn.GetSnapshot(ctx, id)
}

func (b *qumuloBackend) DeleteSnapshot(ctx context.Context, id string) error {
	return b.conn.DeleteSnapshot(ctx, id)
}

func (b *qumuloBackend) HasDriverSnapshots(ctx context.Context, directoryID string) (bool, error) {
	return b.conn.HasDriverSnapshots(ctx, directoryID)
}

func (b *qumuloBackend) SnapshotUsage(ctx context.Context, directoryID, snapshotID string) (int64, error) {
	return (&qumuloRestoreFS{conn: b.conn}).usage(ctx, directoryID, snapshotID)
}

func (b *qumuloBackend) RestoreSnapshot(ctx context.Context, req restoreRequest) error {
	return restoreSnapshotTree(ctx, &qumuloRestoreFS{conn: b.conn}, req, defaultRestoreLimits())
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
		RESTPort: opts.RESTPort, FSPath: opts.FSPath, ResourceName: opts.ResourceName, DirectoryMode: opts.DirectoryMode,
		AllowedNetworks: networks, AllowAllHosts: opts.AllowAllHosts, QuotaEnabled: opts.QuotaEnabled, DeleteData: opts.DeleteData,
		InitialCapacity: opts.RequestedCapacity, InitialCapacityLimit: opts.CapacityLimit,
		ContentSource: opts.ContentSource,
	}
	if opts.Protocol == protocolNFS {
		spec.NFSExportPath, spec.NFSRequirePrivileged, spec.NFSVersion = opts.NFSExportPath, opts.NFSRequirePrivileged, opts.NFSVersion
		spec.NFSRootSquash, spec.NFSAnonymousUID, spec.NFSAnonymousGID = opts.NFSRootSquash, opts.NFSAnonymousUID, opts.NFSAnonymousGID
	} else {
		spec.SMBRequireEncryption, spec.SMBAccessBasedEnum = opts.SMBRequireEncryption, opts.SMBAccessBasedEnum
		spec.SMBAllowAllUsers, spec.SMBTrustee = opts.SMBAllowAllUsers, opts.SMBTrustee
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
