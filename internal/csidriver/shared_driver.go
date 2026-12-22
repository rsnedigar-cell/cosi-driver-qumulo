package csidriver

import (
	"context"
	"fmt"
	"path"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// sharedVolumeStorageBackend is implemented by the production Qumulo backend.
// Keeping it separate from storageBackend lets existing test and embedding
// backends retain their behavior unless shared-subdir mode is explicitly used.
type sharedVolumeStorageBackend interface {
	ProvisionSharedVolume(context.Context, volumeOptions) (SharedSubdirVolume, error)
	DeleteSharedVolume(context.Context, volumeHandle, bool) error
}

func sharedManagerConfigForOptions(opts volumeOptions) SharedSubdirConfig {
	return SharedSubdirConfig{
		BasePath: path.Dir(opts.FSPath), Protocol: opts.Protocol, Server: opts.Server,
		NFSExportPath: opts.NFSExportPath, SMBShareName: opts.SharedResourceName,
		AllowedNetworks: append([]string(nil), opts.AllowedNetworks...), AllowAllHosts: opts.AllowAllHosts,
		DirectoryMode:            opts.DirectoryMode,
		NFSRequirePrivilegedPort: opts.NFSRequirePrivileged, NFSRootSquash: opts.NFSRootSquash,
		NFSAnonymousUID: opts.NFSAnonymousUID, NFSAnonymousGID: opts.NFSAnonymousGID,
		SMBTrustee: opts.SMBTrustee, SMBAllowAllUsers: opts.SMBAllowAllUsers,
		SMBRequireEncryption: opts.SMBRequireEncryption, SMBAccessBasedEnumeration: opts.SMBAccessBasedEnum,
	}
}

func (b *qumuloBackend) ProvisionSharedVolume(ctx context.Context, opts volumeOptions) (SharedSubdirVolume, error) {
	if opts.MountPath == "" {
		return SharedSubdirVolume{}, fmt.Errorf("shared provisioning requires a per-PVC mount path")
	}
	manager, err := NewSharedSubdirManagerForConnection(b.conn, sharedManagerConfigForOptions(opts))
	if err != nil {
		return SharedSubdirVolume{}, err
	}
	return manager.ProvisionSubdir(ctx, ProvisionSubdirRequest{
		VolumeName: opts.RequestName, SubdirName: opts.MountPath, BasePath: path.Dir(opts.FSPath),
		Protocol: opts.Protocol, Server: opts.Server, CapacityBytes: opts.RequestedCapacity,
	})
}

func sharedVolumeFromHandle(h volumeHandle) SharedSubdirVolume {
	vol := SharedSubdirVolume{
		Protocol: h.Protocol, Server: h.Server, BasePath: path.Dir(h.FSPath),
		SubdirName: h.MountPath, FullPath: h.FSPath, DirectoryID: h.DirectoryID,
		SharedExportID: h.ResourceID,
	}
	if h.Protocol == protocolSMB {
		vol.ShareName = h.ResourceName
	} else {
		vol.ExportPath = h.ResourceName
	}
	return vol
}

func (b *qumuloBackend) DeleteSharedVolume(ctx context.Context, h volumeHandle, deleteData bool) error {
	vol := sharedVolumeFromHandle(h)
	manager, err := NewSharedSubdirManagerForConnection(b.conn, SharedSubdirConfig{BasePath: vol.BasePath, Protocol: h.Protocol})
	if err != nil {
		return err
	}
	return manager.DeleteSubdir(ctx, vol, deleteData)
}

func (b *qumuloBackend) validateSharedVolume(ctx context.Context, h volumeHandle) error {
	vol := sharedVolumeFromHandle(h)
	manager, err := NewSharedSubdirManagerForConnection(b.conn, SharedSubdirConfig{BasePath: vol.BasePath, Protocol: h.Protocol})
	if err != nil {
		return err
	}
	return manager.ValidateSubdir(ctx, vol)
}

// ValidateSubdir proves the shared parent identity and the exact per-PVC
// marker without creating, patching or deleting anything.
func (m *SharedSubdirManager) ValidateSubdir(ctx context.Context, vol SharedSubdirVolume) error {
	if m == nil || m.backend == nil {
		return fmt.Errorf("shared subdirectory manager is not configured")
	}
	basePath, subdirName, fullPath, err := validateSharedVolumePath(vol)
	if err != nil {
		return err
	}
	switch vol.Protocol {
	case protocolNFS:
		export, err := m.backend.GetNFSExport(ctx, vol.ExportPath)
		if err != nil {
			return err
		}
		if export == nil || export.ID != vol.SharedExportID || export.ExportPath != vol.ExportPath || export.FSPath != basePath {
			return fmt.Errorf("%w: shared NFS parent identity changed", errVolumeIdentityChanged)
		}
	case protocolSMB:
		share, err := m.backend.GetSMBShare(ctx, vol.ShareName)
		if err != nil {
			return err
		}
		if share == nil || share.ID != vol.SharedExportID || share.ShareName != vol.ShareName || share.FSPath != basePath {
			return fmt.Errorf("%w: shared SMB parent identity changed", errVolumeIdentityChanged)
		}
	default:
		return fmt.Errorf("%w: unsupported shared protocol %q", errSharedSubdirInvalid, vol.Protocol)
	}
	_, err = m.verifyOwnedSubdir(ctx, sharedMarkerExpectation{
		basePath: basePath, fullPath: fullPath, subdirName: subdirName,
		directoryID: vol.DirectoryID, sharedExportID: vol.SharedExportID, proto: vol.Protocol,
	})
	return err
}

func (d *Driver) createSharedVolume(ctx context.Context, backend storageBackend, opts volumeOptions, capacity int64) (*csi.CreateVolumeResponse, error) {
	shared, ok := backend.(sharedVolumeStorageBackend)
	if !ok {
		return nil, status.Error(codes.FailedPrecondition, "storage backend does not support shared-subdirectory volumes")
	}
	vol, err := shared.ProvisionSharedVolume(ctx, opts)
	if err != nil {
		return nil, toGRPCError(err)
	}
	if opts.QuotaEnabled && vol.QuotaBytes < capacity {
		return nil, status.Error(codes.FailedPrecondition, "shared backend returned less than the requested per-PVC quota")
	}
	if vol.DirectoryID == "" || vol.SharedExportID == "" || vol.SubdirName != opts.MountPath || vol.FullPath != opts.FSPath {
		return nil, status.Error(codes.FailedPrecondition, "shared backend returned an inconsistent per-PVC identity")
	}
	fingerprint, err := volumeSpecFingerprint(opts)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	namespace, namespaceUID := opts.handleNamespace()
	h := volumeHandle{
		Protocol: opts.Protocol, Endpoint: opts.Endpoint, RESTPort: opts.RESTPort, Server: opts.Server,
		FSPath: vol.FullPath, DirectoryID: vol.DirectoryID, ResourceID: vol.SharedExportID,
		ResourceName: firstNonEmpty(vol.ExportPath, vol.ShareName), MountPath: vol.SubdirName,
		SpecFingerprint: fingerprint, QuotaEnabled: opts.QuotaEnabled, DeleteData: opts.DeleteData,
		NFSVersion: opts.NFSVersion, SMBEncrypted: opts.SMBRequireEncryption,
		ArrayID: opts.ArrayID, TenantID: opts.TenantID,
		Namespace: namespace, NamespaceUID: namespaceUID, BoundDirectory: true,
	}
	if err := backend.ValidateVolume(ctx, h); err != nil {
		return nil, toGRPCError(err)
	}
	volumeID, issued := d.recordedVolumeHandleID(h)
	if volumeID != "" {
		h = issued
	} else {
		volumeID, err = h.encode(d.cfg.HandleKey)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		d.rememberVolumeHandleID(h, volumeID)
	}
	usedBytes := d.showbackVolumeUsage(ctx, backend, vol.DirectoryID)
	d.recordShowbackVolume(volumeID, namespace, vol.QuotaBytes, usedBytes)
	return &csi.CreateVolumeResponse{Volume: &csi.Volume{
		VolumeId: volumeID, CapacityBytes: vol.QuotaBytes, VolumeContext: volumeContextForHandle(h),
	}}, nil
}
