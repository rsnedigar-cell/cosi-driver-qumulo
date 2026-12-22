package csidriver

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type sharedDriverFakeBackend struct {
	*fakeBackend
	provisionCalls int
	deleteCalls    int
	deletedData    *bool
}

func (b *sharedDriverFakeBackend) ProvisionSharedVolume(_ context.Context, opts volumeOptions) (SharedSubdirVolume, error) {
	b.provisionCalls++
	return SharedSubdirVolume{
		Protocol: opts.Protocol, VolumeName: opts.RequestName, Server: opts.Server,
		BasePath: filepath.ToSlash(filepath.Dir(opts.FSPath)), SubdirName: opts.MountPath, FullPath: opts.FSPath,
		DirectoryID: "shared-dir-1", SharedExportID: "shared-parent-1", QuotaBytes: opts.RequestedCapacity,
		ExportPath: map[bool]string{true: opts.NFSExportPath}[opts.Protocol == protocolNFS],
		ShareName:  map[bool]string{true: opts.SharedResourceName}[opts.Protocol == protocolSMB],
	}, nil
}

func (b *sharedDriverFakeBackend) DeleteSharedVolume(_ context.Context, _ volumeHandle, deleteData bool) error {
	b.deleteCalls++
	b.deletedData = new(bool)
	*b.deletedData = deleteData
	return nil
}

type sharedMountFakeMounter struct{ fakeMounter }

func (m *sharedMountFakeMounter) Mount(ctx context.Context, source, target, fsType string, options []string) error {
	if err := m.fakeMounter.Mount(ctx, source, target, fsType, options); err != nil {
		return err
	}
	if fsType == "nfs" || fsType == "nfs4" {
		if index := strings.LastIndex(source, "/"); index >= 0 {
			m.record.Root = "/" + source[index+1:]
		}
	}
	return nil
}

func TestSharedVolumePublishesOnlyPerPVCDirectory(t *testing.T) {
	for _, proto := range []protocol{protocolNFS, protocolSMB} {
		t.Run(string(proto), func(t *testing.T) {
			root := secureTempDir(t)
			cfg := snapshotTestConfig()
			cfg.Mode, cfg.NodeID = "all", "node-a"
			cfg.KubeletRoot, cfg.StateDir = root, root
			cfg.Address = "unix://" + filepath.Join(root, "csi.sock")
			backend := &sharedDriverFakeBackend{fakeBackend: &fakeBackend{}}
			d := New(cfg, nil)
			d.connector = storageBackendConnector{backend: backend}
			mounter := &sharedMountFakeMounter{}
			d.mounter = mounter
			params := map[string]string{
				"protocol": string(proto), "provisioningMode": "shared-subdir", "allowedNetworks": "192.0.2.0/24",
				"directoryMode": "0770",
			}
			secrets := map[string]string(nil)
			if proto == protocolSMB {
				params["allowAllSMBUsers"] = "true"
				secrets = map[string]string{"username": "placeholder-user", "password": "placeholder-password"}
			}
			created, err := d.CreateVolume(context.Background(), &csi.CreateVolumeRequest{
				Name: "pvc-isolated", Parameters: params, Secrets: secrets,
				CapacityRange:      &csi.CapacityRange{RequiredBytes: 1 << 30},
				VolumeCapabilities: []*csi.VolumeCapability{mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER)},
			})
			if err != nil {
				t.Fatal(err)
			}
			h, err := decodeVolumeHandle(created.GetVolume().GetVolumeId(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if h.MountPath == "" || strings.HasSuffix(mountSource(h), h.ResourceName) {
				t.Fatalf("shared handle did not bind an isolated child: %+v source=%q", h, mountSource(h))
			}
			if proto == protocolNFS && mountSource(h) != cfg.DataServer+":"+h.ResourceName+"/"+h.MountPath {
				t.Fatalf("NFS source=%q", mountSource(h))
			}
			if proto == protocolSMB && mountSource(h) != "//"+cfg.DataServer+"/"+h.ResourceName+"/"+h.MountPath {
				t.Fatalf("SMB source=%q", mountSource(h))
			}
			target := filepath.Join(root, "pods", "pod-a", "volumes", "pvc-isolated")
			published, err := d.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
				VolumeId: created.GetVolume().GetVolumeId(), TargetPath: target, VolumeContext: created.GetVolume().GetVolumeContext(),
				VolumeCapability: mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER), Secrets: secrets,
			})
			if err != nil || published == nil {
				t.Fatalf("NodePublishVolume: resp=%v err=%v", published, err)
			}
			if mounter.mountSource != mountSource(h) || mounter.mountSource == cfg.DataServer+":"+h.ResourceName {
				t.Fatalf("published parent or wrong source: %q", mounter.mountSource)
			}
			if _, err := d.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: created.GetVolume().GetVolumeId()}); err != nil {
				t.Fatal(err)
			}
			if backend.deleteCalls != 1 || backend.deletedRef != "" {
				t.Fatalf("shared delete used per-parent deletion: shared=%d parent=%q", backend.deleteCalls, backend.deletedRef)
			}
		})
	}
}

func TestSharedRestoreNeverFallsBackToParent(t *testing.T) {
	cfg := snapshotTestConfig()
	backend := &sharedDriverFakeBackend{fakeBackend: &fakeBackend{}}
	d := New(cfg, nil)
	d.connector = storageBackendConnector{backend: backend}
	source := snapshotHandle{Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, SnapshotID: "7", SourceDirectory: "dir-1", NameSuffix: snapshotNameSuffix("source")}
	snapshotID, err := source.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	req := restoreRequestFor("shared-restore", snapshotID, map[string]string{
		"protocol": "nfs", "provisioningMode": "shared-subdir", "allowedNetworks": "192.0.2.0/24",
	})
	_, err = d.CreateVolume(context.Background(), req)
	if status.Code(err) != codes.FailedPrecondition || backend.provisionCalls != 0 {
		t.Fatalf("shared restore error=%v provisions=%d, want fail-closed before mutation", err, backend.provisionCalls)
	}
}
