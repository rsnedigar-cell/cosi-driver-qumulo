package csidriver

import (
	"context"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

type identityDirectoryBackend struct {
	*fakeBackend
	calls []string
	plan  MountIdentityPlan
}

func (b *identityDirectoryBackend) EnsureSMB(ctx context.Context, opts volumeOptions) (storageResource, error) {
	b.calls = append(b.calls, "claim")
	return b.fakeBackend.EnsureSMB(ctx, opts)
}

func (b *identityDirectoryBackend) SetDirectoryIdentity(ctx context.Context, fsPath, id string, plan MountIdentityPlan) (*qumulo.FileAttributes, error) {
	b.calls = append(b.calls, "identity")
	b.plan = plan
	attrs, err := b.fakeBackend.SetDirectoryMode(ctx, fsPath, id, plan.DirectoryMode)
	if attrs != nil {
		attrs.Owner = strconv.FormatUint(uint64(plan.UID), 10)
		attrs.Group = strconv.FormatUint(uint64(plan.GID), 10)
	}
	return attrs, err
}

func TestNamespaceIdentityAppliesDirectoryAndSMBMountGroup(t *testing.T) {
	resolver, err := NewNamespaceIdentityResolver(NamespaceIdentityConfig{
		Registry:      NewMemoryIdentityRegistry(),
		NamespaceUIDs: map[string]string{"team-a": "uid-team-a"},
		Overrides: map[string]NamespaceOverride{
			"team-a": {UID: 130000, GID: 130001, DefaultMode: "0770"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	backend := &identityDirectoryBackend{fakeBackend: &fakeBackend{}}
	controller, err := NewWithEnterpriseOptions(enterpriseTestConfig(), nil, EnterpriseOptions{IdentityResolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	controller.connector = storageBackendConnector{backend: backend}
	req := enterpriseCreateRequest()
	req.Parameters["protocol"] = "smb"
	req.Parameters["allowAllSMBUsers"] = "true" // parse-time legacy default; the resolver replaces its trustee.
	req.Parameters["csi.storage.k8s.io/pvc/namespaceUID"] = "uid-team-a"
	created, err := controller.CreateVolume(context.Background(), req)
	if err != nil {
		t.Fatalf("CreateVolume with namespace identity: %v", err)
	}
	if got := strings.Join(backend.calls, ","); got != "claim,identity" {
		t.Fatalf("claim/identity order = %s, want claim,identity", got)
	}
	if backend.plan.UID != 130000 || backend.plan.GID != 130001 || backend.plan.DirectoryMode != "0770" {
		t.Fatalf("applied directory plan = %+v", backend.plan)
	}
	h, err := decodeVolumeHandle(created.GetVolume().GetVolumeId(), controller.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if h.Namespace != "team-a" || h.NamespaceUID != "uid-team-a" {
		t.Fatalf("signed namespace binding = %q/%q", h.Namespace, h.NamespaceUID)
	}
	if created.GetVolume().GetVolumeContext()["csi.storage.k8s.io/pvc/namespaceUID"] != "uid-team-a" {
		t.Fatalf("namespace UID missing from volume context: %v", created.GetVolume().GetVolumeContext())
	}

	root := secureTempDir(t)
	nodeCfg := Config{
		Name: DefaultDriverName, Version: "test", Mode: "node", NodeID: "node-a",
		Endpoint: controller.cfg.Endpoint, DataServer: controller.cfg.DataServer, RESTPort: controller.cfg.RESTPort,
		KubeletRoot: root, StateDir: filepath.Join(root, "state"), HandleKey: testHandleKey,
	}
	node, err := NewWithEnterpriseOptions(nodeCfg, nil, EnterpriseOptions{IdentityResolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	mounter := &fakeMounter{}
	node.mounter = mounter
	publish := func(group string) *csi.NodePublishVolumeRequest {
		capability := mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER)
		capability.GetMount().VolumeMountGroup = group
		return &csi.NodePublishVolumeRequest{
			VolumeId: created.GetVolume().GetVolumeId(), TargetPath: filepath.Join(root, "pods", "pod-a", "target"),
			VolumeCapability: capability, VolumeContext: created.GetVolume().GetVolumeContext(),
			Secrets: map[string]string{"username": "placeholder-user", "password": "placeholder-password"},
		}
	}
	if _, err := node.NodePublishVolume(context.Background(), publish("130099")); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("foreign volume mount group code=%s err=%v, want InvalidArgument", status.Code(err), err)
	}
	if mounter.mountSource != "" {
		t.Fatal("foreign volume mount group reached the mount helper")
	}
	if _, err := node.NodePublishVolume(context.Background(), publish("130001")); err != nil {
		t.Fatalf("NodePublishVolume with resolved mount group: %v", err)
	}
	options := optionMap(mounter.options)
	for key, want := range map[string]string{"uid": "130000", "gid": "130001", "dir_mode": "0770", "file_mode": "0660"} {
		if options[key] != want {
			t.Fatalf("mount option %s=%q, want %q (all options %v)", key, options[key], want, mounter.options)
		}
	}
	if _, err := node.NodePublishVolume(context.Background(), publish("130001")); err != nil {
		t.Fatalf("idempotent identity publish retry: %v", err)
	}
	caps, err := node.NodeGetCapabilities(context.Background(), &csi.NodeGetCapabilitiesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	foundGroup := false
	for _, capability := range caps.GetCapabilities() {
		foundGroup = foundGroup || capability.GetRpc().GetType() == csi.NodeServiceCapability_RPC_VOLUME_MOUNT_GROUP
	}
	if !foundGroup {
		t.Fatal("identity-enabled node did not advertise VOLUME_MOUNT_GROUP")
	}
	legacy, err := New(nodeCfg, nil).NodeGetCapabilities(context.Background(), &csi.NodeGetCapabilitiesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, capability := range legacy.GetCapabilities() {
		if capability.GetRpc().GetType() == csi.NodeServiceCapability_RPC_VOLUME_MOUNT_GROUP {
			t.Fatal("legacy node unexpectedly advertised VOLUME_MOUNT_GROUP")
		}
	}
}

func TestNamespaceIdentityNFSMountUsesResolvedSecurityAndVersion(t *testing.T) {
	resolver, err := NewNamespaceIdentityResolver(NamespaceIdentityConfig{
		Registry:      NewMemoryIdentityRegistry(),
		NamespaceUIDs: map[string]string{"team-nfs": "uid-team-nfs"},
		Overrides: map[string]NamespaceOverride{
			"team-nfs": {UID: 131000, GID: 131001, KerberosPrincipal: "nfs-user@EXAMPLE.COM"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	root := secureTempDir(t)
	cfg := Config{
		Name: DefaultDriverName, Version: "test", Mode: "node", NodeID: "node-a",
		Endpoint: "q.example", DataServer: "q-data.example", RESTPort: "8000",
		KubeletRoot: root, StateDir: root, HandleKey: testHandleKey,
	}
	h := volumeHandle{
		Protocol: protocolNFS, Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, Server: cfg.DataServer,
		FSPath: "/vol/nfs/a", DirectoryID: "dir-a", ResourceID: "export-a", ResourceName: "/exports/a",
		SpecFingerprint: testSpecFingerprint, NFSVersion: "3", Namespace: "team-nfs", NamespaceUID: "uid-team-nfs",
	}
	volumeID, err := h.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	node, err := NewWithEnterpriseOptions(cfg, nil, EnterpriseOptions{IdentityResolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	mounter := &fakeMounter{}
	node.mounter = mounter
	capability := mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER)
	capability.GetMount().VolumeMountGroup = "131001"
	if _, err := node.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
		VolumeId: volumeID, TargetPath: filepath.Join(root, "pods", "pod-a", "target"), VolumeCapability: capability,
	}); err != nil {
		t.Fatalf("NFS NodePublishVolume: %v", err)
	}
	for _, option := range []string{"sec=krb5p", "vers=3", "nolock"} {
		if !slices.Contains(mounter.options, option) {
			t.Fatalf("NFS options %v missing %q", mounter.options, option)
		}
	}
	if got := optionMap(mounter.options)["gid"]; got != "" {
		t.Fatalf("unexpected NFS gid mount option %q", got)
	}
	if _, err := node.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
		VolumeId: volumeID, TargetPath: filepath.Join(root, "pods", "pod-a", "target"), VolumeCapability: capability,
	}); err != nil {
		t.Fatalf("NFS identity publish retry: %v", err)
	}
}
