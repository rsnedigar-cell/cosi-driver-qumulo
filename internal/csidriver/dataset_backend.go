package csidriver

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/dataset"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// datasetResourceMetadata contains facts established by a successful live
// write in this process. It is deliberately not treated as durable ownership
// proof after restart: unknown metadata fails closed instead of adopting a
// same-named foreign resource.
type datasetResourceMetadata struct {
	identity   policy.TenantIdentity
	accessMode string
	rootFileID string
}

type qumuloDatasetBackend struct {
	conn            *qumulo.Connection
	allowedNetworks []string
	mu              sync.RWMutex
	metadata        map[string]datasetResourceMetadata
}

func newQumuloDatasetBackend(conn *qumulo.Connection, allowedNetworks ...[]string) *qumuloDatasetBackend {
	if conn == nil {
		return nil
	}
	var networks []string
	if len(allowedNetworks) > 0 {
		networks = append([]string(nil), allowedNetworks[0]...)
	}
	return &qumuloDatasetBackend{conn: conn, allowedNetworks: networks, metadata: map[string]datasetResourceMetadata{}}
}

func datasetBackendError(err error) error {
	if err == nil {
		return nil
	}
	if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
		return fmt.Errorf("%w: %v", dataset.ErrNotFound, err)
	}
	return err
}

func datasetMetadataUnavailable(kind, target string) error {
	return fmt.Errorf("%w: %s %q has no verified identity metadata from this driver incarnation", dataset.ErrBackendUnavailable, kind, target)
}

func (b *qumuloDatasetBackend) metadataKey(kind, target string) string {
	return kind + "\x00" + target
}

func (b *qumuloDatasetBackend) setMetadata(kind, target string, metadata datasetResourceMetadata) {
	b.mu.Lock()
	b.metadata[b.metadataKey(kind, target)] = metadata
	b.mu.Unlock()
}

func (b *qumuloDatasetBackend) getMetadata(kind, target string) (datasetResourceMetadata, error) {
	b.mu.RLock()
	metadata, ok := b.metadata[b.metadataKey(kind, target)]
	b.mu.RUnlock()
	if !ok {
		return datasetResourceMetadata{}, datasetMetadataUnavailable(kind, target)
	}
	return metadata, nil
}

func (b *qumuloDatasetBackend) clearMetadata(kind, target string) {
	b.mu.Lock()
	delete(b.metadata, b.metadataKey(kind, target))
	b.mu.Unlock()
}

func (b *qumuloDatasetBackend) EnsureDirectory(ctx context.Context, fsPath, mode string, uid, gid uint32, authID string) (string, error) {
	attrs, err := b.conn.FileAttributes(ctx, fsPath)
	if err == nil {
		if _, metaErr := b.getMetadata("directory", attrs.ID); metaErr != nil {
			return "", metaErr
		}
	} else {
		api, ok := qumulo.AsAPIError(err)
		if !ok || !api.IsNotFound() {
			return "", datasetBackendError(err)
		}
		attrs, err = b.conn.EnsureDirectory(ctx, fsPath, mode)
		if err != nil {
			return "", datasetBackendError(err)
		}
	}
	if attrs == nil || attrs.ID == "" {
		return "", fmt.Errorf("%w: Qumulo returned no directory identity", dataset.ErrBackendUnavailable)
	}
	if err := b.SetPermissions(ctx, attrs.ID, mode, uid, gid, authID); err != nil {
		return "", err
	}
	return attrs.ID, nil
}

func (b *qumuloDatasetBackend) GetDirectory(ctx context.Context, fsPath string) (*dataset.DirectoryState, error) {
	attrs, err := b.conn.FileAttributes(ctx, fsPath)
	if err != nil {
		return nil, datasetBackendError(err)
	}
	if attrs == nil || attrs.ID == "" {
		return nil, fmt.Errorf("%w: directory has no stable file ID", dataset.ErrBackendUnavailable)
	}
	metadata, err := b.getMetadata("directory", attrs.ID)
	if err != nil {
		return nil, err
	}
	if metadata.rootFileID != "" && metadata.rootFileID != attrs.ID {
		return nil, fmt.Errorf("%w: directory identity changed", dataset.ErrBackendUnavailable)
	}
	return &dataset.DirectoryState{
		Path: fsPath, FileID: attrs.ID, Mode: attrs.Mode,
		UID: metadata.identity.UID, GID: metadata.identity.GID, AuthID: metadata.identity.AuthID,
	}, nil
}

func (b *qumuloDatasetBackend) SetPermissions(ctx context.Context, fileID, mode string, uid, gid uint32, authID string) error {
	if fileID == "" || mode == "" {
		return fmt.Errorf("directory file ID and mode are required")
	}
	owner := authID
	if owner == "" {
		owner = strconv.FormatUint(uint64(uid), 10)
	}
	body := map[string]string{"mode": mode, "owner": owner, "group": strconv.FormatUint(uint64(gid), 10)}
	_, err := b.conn.DoJSON(ctx, http.MethodPatch, "/v1/files/"+url.PathEscape(fileID)+"/info/attributes", nil, nil, body, nil)
	if err != nil {
		return datasetBackendError(err)
	}
	attrs, err := b.conn.FileAttributesByID(ctx, fileID)
	if err != nil {
		return datasetBackendError(err)
	}
	if attrs == nil || attrs.ID != fileID || attrs.Mode != mode || (attrs.Owner != "" && attrs.Owner != owner) || (attrs.Group != "" && attrs.Group != body["group"]) {
		return fmt.Errorf("%w: live directory ownership or mode differs after update", dataset.ErrBackendUnavailable)
	}
	b.setMetadata("directory", fileID, datasetResourceMetadata{
		identity: policy.TenantIdentity{UID: uid, GID: gid, AuthID: authID}, rootFileID: fileID,
	})
	return nil
}

func (b *qumuloDatasetBackend) EnsureQuota(ctx context.Context, fileID string, limitBytes int64) error {
	if limitBytes < 0 {
		return fmt.Errorf("dataset quota cannot be negative")
	}
	if _, err := b.conn.EnsureQuotaAtLeast(ctx, fileID, limitBytes); err != nil {
		return datasetBackendError(err)
	}
	return nil
}

func (b *qumuloDatasetBackend) GetQuota(ctx context.Context, fileID string) (*dataset.QuotaState, error) {
	quota, err := b.conn.GetQuota(ctx, fileID)
	if err != nil {
		return nil, datasetBackendError(err)
	}
	if quota == nil {
		return nil, dataset.ErrNotFound
	}
	return &dataset.QuotaState{FileID: fileID, LimitBytes: quota.Limit}, nil
}

func (b *qumuloDatasetBackend) DeleteQuota(ctx context.Context, fileID string) error {
	_, err := b.conn.DoJSON(ctx, http.MethodDelete, "/v1/files/quotas/"+url.PathEscape(fileID), nil, nil, nil, nil)
	if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
		return nil
	}
	return datasetBackendError(err)
}

func (b *qumuloDatasetBackend) AttachSnapshotPolicy(context.Context, string, string) error {
	return fmt.Errorf("%w: this Core REST client has no verified directory snapshot-policy attachment helper", dataset.ErrBackendUnavailable)
}

func (b *qumuloDatasetBackend) GetSnapshotPolicy(context.Context, string) (*dataset.SnapshotPolicyState, error) {
	return nil, dataset.ErrNotFound
}

func (b *qumuloDatasetBackend) DetachSnapshotPolicy(context.Context, string, string) error {
	return dataset.ErrNotFound
}

func (b *qumuloDatasetBackend) EnsureBucket(ctx context.Context, bucketName, fsPath, accessMode string, identity policy.TenantIdentity) error {
	created := false
	bucket, err := b.conn.GetBucket(ctx, bucketName)
	if err != nil {
		api, ok := qumulo.AsAPIError(err)
		if !ok || !api.IsNotFound() {
			return datasetBackendError(err)
		}
		create := true
		bucket, err = b.conn.CreateBucket(ctx, qumulo.CreateBucketRequest{Name: bucketName, Path: fsPath, CreateFSPath: &create, Private: qumuloBoolPtr(true)})
		if err != nil {
			return datasetBackendError(err)
		}
		created = true
	}
	if bucket == nil || bucket.Name != bucketName || bucket.Path != fsPath || bucket.AnonymousAccessEnabled {
		return fmt.Errorf("%w: live bucket root or privacy differs", dataset.ErrBackendUnavailable)
	}
	attrs, err := b.conn.FileAttributes(ctx, fsPath)
	if err != nil || attrs == nil || attrs.ID == "" {
		return datasetBackendError(err)
	}
	if existing, metaErr := b.getMetadata("bucket", bucketName); metaErr == nil {
		if existing.rootFileID != attrs.ID || existing.identity != identity || existing.accessMode != accessMode {
			return fmt.Errorf("%w: bucket identity or root changed", dataset.ErrBackendUnavailable)
		}
	} else if !created {
		return metaErr
	}
	b.setMetadata("bucket", bucketName, datasetResourceMetadata{identity: identity, accessMode: accessMode, rootFileID: attrs.ID})
	return nil
}

func qumuloBoolPtr(value bool) *bool { return &value }

func (b *qumuloDatasetBackend) GetBucket(ctx context.Context, bucketName string) (*dataset.BucketState, error) {
	bucket, err := b.conn.GetBucket(ctx, bucketName)
	if err != nil {
		return nil, datasetBackendError(err)
	}
	metadata, err := b.getMetadata("bucket", bucketName)
	if err != nil {
		return nil, err
	}
	if bucket == nil || bucket.Path == "" || bucket.AnonymousAccessEnabled {
		return nil, fmt.Errorf("%w: bucket root or privacy cannot be verified", dataset.ErrBackendUnavailable)
	}
	return &dataset.BucketState{
		BucketName: bucketName, FSPath: bucket.Path, AccessMode: metadata.accessMode,
		Identity: metadata.identity, ResourceID: bucketName, RootFileID: metadata.rootFileID,
	}, nil
}

func (b *qumuloDatasetBackend) DeleteBucket(ctx context.Context, bucketName string) error {
	if err := b.conn.DeleteBucket(ctx, bucketName, false); err != nil {
		if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
			b.clearMetadata("bucket", bucketName)
			return nil
		}
		return datasetBackendError(err)
	}
	b.clearMetadata("bucket", bucketName)
	return nil
}

func (b *qumuloDatasetBackend) nfsRequest(exportPath, fsPath string, identity policy.TenantIdentity) (qumulo.NFSExportRequest, error) {
	if len(b.allowedNetworks) == 0 {
		return qumulo.NFSExportRequest{}, fmt.Errorf("%w: dataset NFS requires QUMULO_CSI_ALLOWED_NETWORKS", dataset.ErrBackendUnavailable)
	}
	if strings.TrimSpace(identity.KerberosPrincipal) == "" {
		return qumulo.NFSExportRequest{}, fmt.Errorf("%w: dataset NFS requires an authenticated Kerberos identity", dataset.ErrBackendUnavailable)
	}
	return qumulo.NFSExportRequest{
		ExportPath: exportPath, FSPath: fsPath, Description: "qumulo-csi-dataset",
		Restrictions: []qumulo.NFSRestriction{{
			HostRestrictions: append([]string(nil), b.allowedNetworks...), RequirePrivilegedPort: true,
			ReadOnly: false, RequiredAuthenticationMode: qumulo.NFSAuthKRB5P, UserMapping: qumulo.NFSMapAll,
			MapToUser:  &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityUID, IDValue: strconv.FormatUint(uint64(identity.UID), 10)},
			MapToGroup: &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityGID, IDValue: strconv.FormatUint(uint64(identity.GID), 10)},
		}},
	}, nil
}

func (b *qumuloDatasetBackend) EnsureNFSExport(ctx context.Context, exportPath, fsPath string, identity policy.TenantIdentity) error {
	req, err := b.nfsRequest(exportPath, fsPath, identity)
	if err != nil {
		return err
	}
	export, err := b.conn.GetNFSExport(ctx, exportPath)
	if err != nil {
		api, ok := qumulo.AsAPIError(err)
		if !ok || !api.IsNotFound() {
			return datasetBackendError(err)
		}
		export, err = b.conn.CreateNFSExport(ctx, req, false)
	} else {
		if _, metaErr := b.getMetadata("nfs", exportPath); metaErr != nil {
			return metaErr
		}
		if export == nil || export.FSPath != fsPath {
			return fmt.Errorf("%w: NFS export root differs", dataset.ErrBackendUnavailable)
		}
		export, err = b.conn.ReplaceNFSExport(ctx, export.ID, req, qumulo.NFSExportWriteOptions{IfMatch: export.ETag})
	}
	if err != nil {
		return datasetBackendError(err)
	}
	attrs, err := b.conn.FileAttributes(ctx, fsPath)
	if err != nil || attrs == nil || attrs.ID == "" || export == nil || export.ID == "" {
		return datasetBackendError(err)
	}
	b.setMetadata("nfs", exportPath, datasetResourceMetadata{identity: identity, accessMode: "rw", rootFileID: attrs.ID})
	return nil
}

func (b *qumuloDatasetBackend) GetNFSExport(ctx context.Context, exportPath string) (*dataset.NFSExportState, error) {
	export, err := b.conn.GetNFSExport(ctx, exportPath)
	if err != nil {
		return nil, datasetBackendError(err)
	}
	metadata, err := b.getMetadata("nfs", exportPath)
	if err != nil {
		return nil, err
	}
	if export == nil || export.ID == "" || export.Description != "qumulo-csi-dataset" {
		return nil, fmt.Errorf("%w: NFS export ownership cannot be verified", dataset.ErrBackendUnavailable)
	}
	return &dataset.NFSExportState{
		ExportPath: exportPath, FSPath: export.FSPath, Identity: metadata.identity,
		AccessMode: metadata.accessMode, ResourceID: export.ID, RootFileID: metadata.rootFileID,
	}, nil
}

func (b *qumuloDatasetBackend) DeleteNFSExport(ctx context.Context, exportPath string) error {
	export, err := b.conn.GetNFSExport(ctx, exportPath)
	if err != nil {
		if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
			b.clearMetadata("nfs", exportPath)
			return nil
		}
		return datasetBackendError(err)
	}
	if export == nil || export.ID == "" || export.Description != "qumulo-csi-dataset" {
		return fmt.Errorf("%w: refusing to delete an unowned NFS export", dataset.ErrBackendUnavailable)
	}
	if err := b.conn.DeleteNFSExport(ctx, export.ID, export.ETag); err != nil {
		return datasetBackendError(err)
	}
	b.clearMetadata("nfs", exportPath)
	return nil
}

func (b *qumuloDatasetBackend) smbRequest(shareName, fsPath string, identity policy.TenantIdentity) (qumulo.SMBShareRequest, error) {
	if len(b.allowedNetworks) == 0 {
		return qumulo.SMBShareRequest{}, fmt.Errorf("%w: dataset SMB requires QUMULO_CSI_ALLOWED_NETWORKS", dataset.ErrBackendUnavailable)
	}
	mode := identity.DefaultMode
	if mode == "" {
		mode = DefaultDirectoryMode
	}
	return qumulo.SMBShareRequest{
		ShareName: shareName, FSPath: fsPath, Description: "qumulo-csi-dataset",
		Permissions:                   []qumulo.SMBSharePermission{{Type: qumulo.SMBPermissionAllowed, Trustee: qumulo.Identity{AuthID: identity.AuthID}, Rights: []qumulo.SMBRight{qumulo.SMBRightAll}}},
		NetworkPermissions:            []qumulo.SMBNetworkPermission{{Type: qumulo.SMBPermissionAllowed, AddressRanges: append([]string(nil), b.allowedNetworks...), Rights: []qumulo.SMBRight{qumulo.SMBRightRead, qumulo.SMBRightWrite}}},
		AccessBasedEnumerationEnabled: true, DefaultFileCreateMode: DefaultFileMode,
		DefaultDirectoryCreateMode: mode, RequireEncryption: true,
	}, nil
}

func (b *qumuloDatasetBackend) EnsureSMBShare(ctx context.Context, shareName, fsPath string, identity policy.TenantIdentity) error {
	if identity.AuthID == "" {
		return fmt.Errorf("%w: dataset SMB requires a canonical AuthID", dataset.ErrBackendUnavailable)
	}
	req, err := b.smbRequest(shareName, fsPath, identity)
	if err != nil {
		return err
	}
	share, err := b.conn.GetSMBShare(ctx, shareName)
	if err != nil {
		api, ok := qumulo.AsAPIError(err)
		if !ok || !api.IsNotFound() {
			return datasetBackendError(err)
		}
		share, err = b.conn.CreateSMBShare(ctx, req, false)
	} else {
		if _, metaErr := b.getMetadata("smb", shareName); metaErr != nil {
			return metaErr
		}
		if share == nil || share.FSPath != fsPath {
			return fmt.Errorf("%w: SMB share root differs", dataset.ErrBackendUnavailable)
		}
		share, err = b.conn.ReplaceSMBShare(ctx, share.IDOrName(), req, qumulo.SMBShareWriteOptions{IfMatch: share.ETag})
	}
	if err != nil {
		return datasetBackendError(err)
	}
	attrs, err := b.conn.FileAttributes(ctx, fsPath)
	if err != nil || attrs == nil || attrs.ID == "" || share == nil || share.IDOrName() == "" {
		return datasetBackendError(err)
	}
	b.setMetadata("smb", shareName, datasetResourceMetadata{identity: identity, accessMode: "rw", rootFileID: attrs.ID})
	return nil
}

func (b *qumuloDatasetBackend) GetSMBShare(ctx context.Context, shareName string) (*dataset.SMBShareState, error) {
	share, err := b.conn.GetSMBShare(ctx, shareName)
	if err != nil {
		return nil, datasetBackendError(err)
	}
	metadata, err := b.getMetadata("smb", shareName)
	if err != nil {
		return nil, err
	}
	if share == nil || share.IDOrName() == "" || share.Description != "qumulo-csi-dataset" || !share.RequireEncryption {
		return nil, fmt.Errorf("%w: SMB share ownership or security cannot be verified", dataset.ErrBackendUnavailable)
	}
	return &dataset.SMBShareState{
		ShareName: shareName, FSPath: share.FSPath, Identity: metadata.identity,
		AccessMode: metadata.accessMode, ResourceID: share.IDOrName(), RootFileID: metadata.rootFileID,
	}, nil
}

func (b *qumuloDatasetBackend) DeleteSMBShare(ctx context.Context, shareName string) error {
	share, err := b.conn.GetSMBShare(ctx, shareName)
	if err != nil {
		if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
			b.clearMetadata("smb", shareName)
			return nil
		}
		return datasetBackendError(err)
	}
	if share == nil || share.IDOrName() == "" || share.Description != "qumulo-csi-dataset" {
		return fmt.Errorf("%w: refusing to delete an unowned SMB share", dataset.ErrBackendUnavailable)
	}
	if err := b.conn.DeleteSMBShare(ctx, share.IDOrName(), share.ETag); err != nil {
		return datasetBackendError(err)
	}
	b.clearMetadata("smb", shareName)
	return nil
}

func (b *qumuloDatasetBackend) DeleteDirectory(ctx context.Context, fileID string) error {
	if err := b.conn.TreeDelete(ctx, fileID); err != nil {
		return datasetBackendError(err)
	}
	b.clearMetadata("directory", fileID)
	return nil
}

var _ dataset.DatasetBackend = (*qumuloDatasetBackend)(nil)
