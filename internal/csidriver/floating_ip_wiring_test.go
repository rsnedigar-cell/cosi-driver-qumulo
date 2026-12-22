package csidriver

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
)

func TestFloatingIPNodeConfigAndHandleTrustPool(t *testing.T) {
	t.Setenv("QUMULO_CSI_MODE", "node")
	t.Setenv("QUMULO_ENDPOINT", "q.example")
	t.Setenv("NODE_ID", "node-a")
	t.Setenv("QUMULO_CSI_FLOATING_IPS", "192.0.2.10,192.0.2.11")
	cfg := ConfigFromEnv("test")
	cfg.HandleKey = testHandleKey
	if err := cfg.Validate(); err != nil {
		t.Fatalf("node floating-IP config: %v", err)
	}
	if len(cfg.FloatingIPs) != 2 {
		t.Fatalf("node discarded floating-IP pool: %v", cfg.FloatingIPs)
	}
	h := volumeHandle{
		Protocol: protocolNFS, Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, Server: "192.0.2.10",
		FSPath: "/vol/nfs/a", DirectoryID: "dir-a", ResourceID: "export-a", ResourceName: "/exports/a",
		SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1",
	}
	volumeID, err := h.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeVolumeHandle(volumeID, cfg); err != nil {
		t.Fatalf("configured floating-IP handle rejected: %v", err)
	}
	h.Server = "192.0.2.99"
	outsideID, err := h.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeVolumeHandle(outsideID, cfg); err == nil {
		t.Fatal("handle outside configured floating-IP pool was accepted")
	}
}

func TestFloatingIPFreshPublicationRecordedAfterVerification(t *testing.T) {
	root := secureTempDir(t)
	cfg := Config{
		Name: DefaultDriverName, Version: "test", Mode: "node", NodeID: "node-a",
		Endpoint: "q.example", DataServer: "q-data.example", RESTPort: "8000",
		FloatingIPs: []string{"192.0.2.10", "192.0.2.11"},
		KubeletRoot: root, StateDir: root, HandleKey: testHandleKey,
	}
	h := volumeHandle{
		Protocol: protocolNFS, Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, Server: "192.0.2.10",
		FSPath: "/vol/nfs/a", DirectoryID: "dir-a", ResourceID: "export-a", ResourceName: "/exports/a",
		SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1",
	}
	volumeID, err := h.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	d := New(cfg, nil)
	mounter := &fakeMounter{}
	d.mounter = mounter
	if _, err := d.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
		VolumeId: volumeID, TargetPath: filepath.Join(root, "pods", "pod-a", "target"),
		VolumeCapability: mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER),
	}); err != nil {
		t.Fatalf("NodePublishVolume: %v", err)
	}
	selected, found := d.floatingIPs.SelectedIP(volumeID, cfg.NodeID)
	if !found || selected != h.Server {
		t.Fatalf("verified publication selection = %q found=%t, want %q", selected, found, h.Server)
	}
	if err := d.floatingIPs.MarkUnhealthy(h.Server, time.Now(), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := d.verifyFloatingIPHandle(h); err != nil {
		t.Fatalf("existing publication stopped being accepted after health change: %v", err)
	}
}
