package csidriver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestVolumeHandleKeyRotationAndTampering(t *testing.T) {
	clearHandleKeyIDHints()
	t.Cleanup(clearHandleKeyIDHints)
	old := []byte(strings.Repeat("o", 32))
	current := []byte(strings.Repeat("n", 32))
	h := volumeHandle{Protocol: protocolNFS, Endpoint: "q.example", RESTPort: "8000", Server: "q.example", FSPath: "/vol/a", DirectoryID: "d", ResourceID: "r", ResourceName: "/exports/a", SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1"}
	legacy, err := h.encode(old)
	if err != nil {
		t.Fatal(err)
	}
	rotated := Config{HandleKey: current, HandleVerificationKeys: [][]byte{old}, Endpoint: "q.example", RESTPort: "8000", DataServer: "q.example"}
	if got, err := decodeVolumeHandle(legacy, rotated); err != nil || got.DirectoryID != h.DirectoryID {
		t.Fatalf("old handle after rotation: %v", err)
	}
	newID, err := h.encode(current)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeVolumeHandle(newID, rotated); err != nil {
		t.Fatal(err)
	}
	rotated.HandleVerificationKeys = nil
	if _, err := decodeVolumeHandle(legacy, rotated); err == nil {
		t.Fatal("retired key accepted")
	}
	if _, err := decodeVolumeHandle(newID+"x", rotated); err == nil {
		t.Fatal("tampered handle accepted")
	}
}

func TestDualKeyRotationWithKeyIDs(t *testing.T) {
	clearHandleKeyIDHints()
	t.Cleanup(clearHandleKeyIDHints)
	oldKey := []byte(strings.Repeat("o", 32))
	activeKey := []byte(strings.Repeat("n", 32))
	h := volumeHandle{Protocol: protocolNFS, Endpoint: "q.example", RESTPort: "8000", Server: "q-data.example", FSPath: "/vol/a", DirectoryID: "d", ResourceID: "r", ResourceName: "/exports/a", SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1"}
	oldID, err := h.encode(oldKey, "old-key")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(oldID, "qv1:old-key.") {
		t.Fatalf("key ID metadata missing from new handle: %q", oldID)
	}
	// Legacy handles issued before key IDs existed carry no metadata.
	legacyID, err := h.encode(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		HandleKey: activeKey, HandleKeyID: "active-key",
		PreviousHandleKey: oldKey, PreviousHandleKeyID: "old-key",
		Endpoint: "q.example", RESTPort: "8000", DataServer: "q-data.example",
	}
	if got, err := decodeVolumeHandle(oldID, cfg); err != nil || got.DirectoryID != h.DirectoryID {
		t.Fatalf("keyed old handle after rotation: %v", err)
	}
	if got, err := decodeVolumeHandle(legacyID, cfg); err != nil || got.DirectoryID != h.DirectoryID {
		t.Fatalf("legacy handle after rotation: %v", err)
	}
	newID, err := h.encode(activeKey, "active-key")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(newID, "qv1:active-key.") {
		t.Fatalf("active key ID metadata missing: %q", newID)
	}
	if _, err := decodeVolumeHandle(newID, cfg); err != nil {
		t.Fatalf("new handle signed by active key: %v", err)
	}
	// The signing key is active-only: a handle signed with the active key
	// must not verify once that key is removed, even if the old key remains.
	activeOnly := Config{HandleKey: activeKey, HandleKeyID: "active-key", PreviousHandleKey: oldKey, PreviousHandleKeyID: "old-key", Endpoint: "q.example", RESTPort: "8000", DataServer: "q-data.example"}
	if _, err := decodeVolumeHandle(newID, activeOnly); err != nil {
		t.Fatal(err)
	}
	noActive := activeOnly
	noActive.HandleKey, noActive.HandleKeyID = nil, ""
	if _, err := decodeVolumeHandle(newID, noActive); err == nil {
		t.Fatal("handle signed by active key verified with previous key alone")
	}
	// Retiring the previous key rejects old handles.
	retired := cfg
	retired.PreviousHandleKey = nil
	if _, err := decodeVolumeHandle(oldID, retired); err == nil {
		t.Fatal("handle signed by retired previous key accepted")
	}
	if _, err := decodeVolumeHandle(legacyID, retired); err == nil {
		t.Fatal("legacy handle signed by retired previous key accepted")
	}
	// Tampering with the payload, signature, or key ID metadata fails.
	tamper := func(raw string) string {
		if strings.HasSuffix(raw, "A") {
			return raw[:len(raw)-1] + "B"
		}
		return raw[:len(raw)-1] + "A"
	}
	if _, err := decodeVolumeHandle(tamper(newID), cfg); err == nil {
		t.Fatal("tampered signature accepted")
	}
	tamperedKeyID := strings.Replace(newID, "qv1:active-key.", "qv1:old-key.", 1)
	if _, err := decodeVolumeHandle(tamperedKeyID, cfg); err == nil {
		t.Fatal("tampered key ID metadata accepted")
	}
	invalidKeyID := strings.Replace(newID, "qv1:active-key.", "qv1:bad id.", 1)
	if _, err := decodeVolumeHandle(invalidKeyID, cfg); err == nil {
		t.Fatal("unsafe key ID metadata accepted")
	}
}

func TestDualKeyRotationSnapshotHandles(t *testing.T) {
	clearHandleKeyIDHints()
	t.Cleanup(clearHandleKeyIDHints)
	oldKey := []byte(strings.Repeat("o", 32))
	activeKey := []byte(strings.Repeat("n", 32))
	h := snapshotHandle{Endpoint: "q.example", RESTPort: "8000", SnapshotID: "42", SourceDirectory: "file-1", NameSuffix: snapshotNameSuffix("snap-a")}
	oldID, err := h.encode(oldKey, "old-key")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(oldID, ".old-key.") {
		t.Fatalf("snapshot key ID metadata missing: %q", oldID)
	}
	legacyID, err := h.encode(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(legacyID, "old-key") {
		t.Fatalf("legacy snapshot ID gained key metadata: %q", legacyID)
	}
	cfg := Config{
		HandleKey: activeKey, HandleKeyID: "active-key",
		PreviousHandleKey: oldKey, PreviousHandleKeyID: "old-key",
		Endpoint: "q.example", RESTPort: "8000", DataServer: "q.example",
	}
	for _, id := range []string{oldID, legacyID} {
		if got, err := decodeSnapshotHandle(id, cfg); err != nil || got.SnapshotID != h.SnapshotID {
			t.Fatalf("old snapshot after rotation: %v", err)
		}
	}
	newID, err := h.encode(activeKey, "active-key")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeSnapshotHandle(newID, cfg); err != nil || got.NameSuffix != h.NameSuffix {
		t.Fatalf("new snapshot handle: %v", err)
	}
	retired := cfg
	retired.PreviousHandleKey = nil
	if _, err := decodeSnapshotHandle(oldID, retired); err == nil {
		t.Fatal("retired previous snapshot key accepted")
	}
	if _, err := decodeSnapshotHandle(newID, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeSnapshotHandle(newID[:len(newID)-1]+"x", cfg); err == nil {
		t.Fatal("tampered snapshot handle accepted")
	}
}

func TestSnapshotLegacyQS2AndQS1WithoutKeyIDVerifyUnderDualKeyConfig(t *testing.T) {
	clearHandleKeyIDHints()
	t.Cleanup(clearHandleKeyIDHints)
	oldKey := []byte(strings.Repeat("o", 32))
	activeKey := []byte(strings.Repeat("n", 32))
	cfg := Config{
		HandleKey: activeKey, HandleKeyID: "active-key",
		PreviousHandleKey: oldKey, PreviousHandleKeyID: "old-key",
		Endpoint: "q.example", RESTPort: "8000", DataServer: "q.example",
	}
	qs2, err := snapshotHandle{Endpoint: "q.example", RESTPort: "8000", SnapshotID: "7", SourceDirectory: "9", NameSuffix: snapshotNameSuffix("s")}.encode(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeSnapshotHandle(qs2, cfg); err != nil {
		t.Fatalf("legacy qs2 handle rejected: %v", err)
	}
	qs1, err := snapshotHandle{Endpoint: "q.example", RESTPort: "8000", SnapshotID: "7", SourceDirectory: "9", SourceFSPath: "/k8s-volumes/nfs/v", NameSuffix: "csi-0123456789abcdef"}.encodeLegacy(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeSnapshotHandle(qs1, cfg); err != nil || got.SourceFSPath != "/k8s-volumes/nfs/v" {
		t.Fatalf("legacy qs1 handle rejected: %v", err)
	}
	// A legacy verification key configured without an ID still verifies a
	// keyed handle from the rotation window.
	legacyConfig := Config{
		HandleKey: activeKey, HandleKeyID: "active-key",
		HandleVerificationKeys: [][]byte{oldKey},
		Endpoint:               "q.example", RESTPort: "8000", DataServer: "q.example",
	}
	keyed, err := snapshotHandle{Endpoint: "q.example", RESTPort: "8000", SnapshotID: "7", SourceDirectory: "9", NameSuffix: snapshotNameSuffix("s")}.encode(oldKey, "old-key")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeSnapshotHandle(keyed, legacyConfig); err != nil {
		t.Fatalf("keyed handle not verified by legacy previous key: %v", err)
	}
}

func TestNodeModeServesWithoutHandleKey(t *testing.T) {
	clearHandleKeyIDHints()
	t.Cleanup(clearHandleKeyIDHints)
	root := secureTempDir(t)
	cfg := Config{
		Name: DefaultDriverName, Version: "test", Mode: "node", NodeID: "node-a",
		Endpoint: "q.example", DataServer: "q-data.example", RESTPort: "8000",
		Address:     "unix://" + filepath.Join(root, "csi.sock"),
		KubeletRoot: root, StateDir: filepath.Join(root, "state"),
	}
	if len(cfg.HandleKey) != 0 {
		t.Fatal("test config unexpectedly has a handle key")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("keyless node config rejected: %v", err)
	}
	h := volumeHandle{Protocol: protocolNFS, Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, Server: cfg.DataServer, FSPath: "/vol/a", DirectoryID: "dir-a", ResourceID: "export-id-a", ResourceName: "/exports/a", SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1"}
	volumeID, err := h.encode(testHandleKey)
	if err != nil {
		t.Fatal(err)
	}
	// Decoding in keyless node mode still validates schema, path, protocol
	// and the endpoint/data-server trust boundary.
	if got, err := decodeVolumeHandle(volumeID, cfg); err != nil || got.ResourceName != h.ResourceName {
		t.Fatalf("keyless node decode failed: %+v %v", got, err)
	}
	if _, err := decodeVolumeHandle(volumeID, Config{Mode: "controller", Endpoint: cfg.Endpoint, DataServer: cfg.DataServer, RESTPort: cfg.RESTPort}); err == nil {
		t.Fatal("controller accepted unsigned handle without a key")
	}
	bad := h
	bad.FSPath = "/vol/../escape"
	rawPayload, err := json.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	badPayload := base64.RawURLEncoding.EncodeToString(rawPayload)
	badID := volumeHandlePrefix + badPayload + "." + signVolumeHandle(badPayload, testHandleKey)
	if _, err := decodeVolumeHandle(badID, cfg); err == nil {
		t.Fatal("keyless node accepted unsafe volume path")
	}
	wrongEndpoint := Config{Mode: "node", Endpoint: "evil.example", DataServer: cfg.DataServer, RESTPort: cfg.RESTPort}
	if _, err := decodeVolumeHandle(volumeID, wrongEndpoint); err == nil {
		t.Fatal("keyless node accepted handle bound to another endpoint")
	}

	target := filepath.Join(root, "pods", "pod-a", "volumes", "target")
	staging := filepath.Join(root, "pods", "pod-a", "volumes", "staging")
	mounter := &fakeMounter{}
	d := New(cfg, nil)
	d.mounter = mounter
	if _, err := d.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
		VolumeId: volumeID, StagingTargetPath: staging,
		VolumeCapability: mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER),
	}); err != nil {
		t.Fatalf("keyless NodeStageVolume: %v", err)
	}
	if _, err := d.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
		VolumeId: volumeID, TargetPath: target,
		VolumeCapability: mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER),
	}); err != nil {
		t.Fatalf("keyless NodePublishVolume: %v", err)
	}
	if mounter.mountSource != "q-data.example:/exports/a" || mounter.fsType != "nfs4" {
		t.Fatalf("unexpected keyless mount: source=%q fsType=%q", mounter.mountSource, mounter.fsType)
	}
	if _, err := d.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{
		VolumeId: volumeID, TargetPath: target,
	}); err != nil {
		t.Fatalf("keyless NodeUnpublishVolume: %v", err)
	}
	if _, err := d.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{
		VolumeId: volumeID, StagingTargetPath: staging,
	}); err != nil {
		t.Fatalf("keyless NodeUnstageVolume: %v", err)
	}
	// A node pod with a key still verifies strictly and rejects tampering.
	cfg.HandleKey = testHandleKey
	d2 := New(cfg, nil)
	d2.mounter = &fakeMounter{}
	if _, err := d2.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
		VolumeId: volumeID[:len(volumeID)-1] + "x", TargetPath: target,
		VolumeCapability: mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER),
	}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("node with key accepted tampered handle: %v", err)
	}
	if _, err := d2.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
		VolumeId: volumeID, TargetPath: target,
		VolumeCapability: mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER),
	}); err != nil {
		t.Fatalf("node with legacy key failed to verify handle: %v", err)
	}
}

func TestNodeModeKeylessUsesVolumeContextSafely(t *testing.T) {
	root := secureTempDir(t)
	cfg := Config{
		Name: DefaultDriverName, Version: "test", Mode: "node", NodeID: "node-a",
		Endpoint: "q.example", DataServer: "q-data.example", RESTPort: "8000",
		KubeletRoot: root, StateDir: root,
	}
	target := filepath.Join(root, "pods", "pod-a", "volumes", "target")
	volumeContext := map[string]string{
		"protocol": "nfs", "server": "q-data.example", "exportPath": "/exports/a", "nfsVersion": "4.1",
	}
	m := &fakeMounter{}
	d := New(cfg, nil)
	d.mounter = m
	if _, err := d.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
		VolumeId: "pv-a", TargetPath: target,
		VolumeContext:    volumeContext,
		VolumeCapability: mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER),
	}); err != nil {
		t.Fatalf("keyless volume context publish: %v", err)
	}
	if m.mountSource != "q-data.example:/exports/a" {
		t.Fatalf("unexpected mount source %q", m.mountSource)
	}
	badContext := map[string]string{"protocol": "nfs", "server": "q-data.example", "exportPath": "/exports/../etc", "nfsVersion": "4.1"}
	if _, err := d.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
		VolumeId: "pv-b", TargetPath: filepath.Join(root, "pods", "pod-b", "volumes", "target"),
		VolumeContext:    badContext,
		VolumeCapability: mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER),
	}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("unsafe volume context accepted: %v", err)
	}
}
