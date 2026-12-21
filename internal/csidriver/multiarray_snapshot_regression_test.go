package csidriver

import (
	"context"
	"strings"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func multiArraySnapshotTestConfig() Config {
	cfg := snapshotTestConfig()
	cfg.Address = DefaultControllerAddr
	cfg.MultiArrayEnabled = true
	cfg.Endpoint = "https://array-a.example.com"
	cfg.DataServer = "data-a.example.com"
	cfg.TrustedArrays = []TrustedArray{
		{ArrayID: "array-a", Endpoint: "https://array-a.example.com", RESTPort: "8000", DataServers: []string{"data-a.example.com"}, Tenants: []string{"team-a"}},
		{ArrayID: "array-b", Endpoint: "https://array-b.example.com", RESTPort: "8000", DataServers: []string{"data-b.example.com"}, Tenants: []string{"team-b"}},
	}
	return cfg
}

func TestMultiArraySnapshotV3RoundTripAndCollisionResistance(t *testing.T) {
	cfg := multiArraySnapshotTestConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	base := snapshotHandle{SnapshotID: "42", SourceDirectory: "dir-1", NameSuffix: snapshotNameSuffix("same-name")}
	var ids []string
	for i, array := range cfg.TrustedArrays {
		h := base
		h.Endpoint, h.RESTPort = array.Endpoint, array.RESTPort
		h.ArrayID, h.TenantID = array.ArrayID, array.Tenants[0]
		encoded, err := h.encode(cfg.HandleKey)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(encoded, snapshotHandleV3Prefix) {
			t.Fatalf("snapshot ID %q is not qs3", encoded)
		}
		decoded, err := decodeSnapshotHandle(encoded, cfg)
		if err != nil {
			t.Fatalf("decode array %d: %v", i, err)
		}
		if decoded.ArrayID != h.ArrayID || decoded.TenantID != h.TenantID || !sameEndpoint(decoded.Endpoint, h.Endpoint) || decoded.RESTPort != h.RESTPort {
			t.Fatalf("decoded wrong array: got %+v want %+v", decoded, h)
		}
		ids = append(ids, encoded)
	}
	if ids[0] == ids[1] {
		t.Fatal("identical Core snapshot identities on different arrays produced the same CSI ID")
	}
}

func TestCreateSnapshotIncludesArrayIdentity(t *testing.T) {
	cfg := multiArraySnapshotTestConfig()
	d := New(cfg, nil)
	backend := &fakeBackend{}
	d.connector = fakeConnector{backend: backend}
	h := volumeHandle{
		Protocol: protocolNFS, Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, Server: cfg.DataServer,
		FSPath: "/k8s-volumes/nfs/pvc-a", DirectoryID: "dir-a", ResourceID: "export-a", ResourceName: "/exports/a",
		SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1", ArrayID: "array-a", TenantID: "team-a", BoundDirectory: true,
	}
	volumeID, err := h.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := d.CreateSnapshot(context.Background(), &csi.CreateSnapshotRequest{Name: "array-scoped", SourceVolumeId: volumeID})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeSnapshotHandle(resp.GetSnapshot().GetSnapshotId(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.ArrayID != "array-a" || decoded.TenantID != "team-a" || !sameEndpoint(decoded.Endpoint, cfg.Endpoint) {
		t.Fatalf("CreateSnapshot lost array identity: %+v", decoded)
	}
}

func TestMultiArrayRestoreCannotCrossArray(t *testing.T) {
	cfg := multiArraySnapshotTestConfig()
	d := New(cfg, nil)
	backend := &fakeBackend{}
	d.connector = fakeConnector{backend: backend}
	h := snapshotHandle{
		Endpoint: cfg.TrustedArrays[0].Endpoint, RESTPort: "8000", SnapshotID: "42", SourceDirectory: "dir-a",
		NameSuffix: snapshotNameSuffix("source"), ArrayID: "array-a", TenantID: "team-a",
	}
	snapshotID, err := h.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	req := restoreRequestFor("cross-array", snapshotID, map[string]string{
		"protocol": "nfs", "allowedNetworks": "192.0.2.0/24", "endpoint": cfg.TrustedArrays[1].Endpoint,
		"csi.storage.k8s.io/pvc/namespace": "team-b",
	})
	_, err = d.CreateVolume(context.Background(), req)
	if status.Code(err) != codes.InvalidArgument || backend.directory != "" {
		t.Fatalf("cross-array restore error=%v directory=%q, want rejection before mutation", err, backend.directory)
	}
}

func TestTamperedQS3DeleteIsNotTreatedAsUnknown(t *testing.T) {
	cfg := multiArraySnapshotTestConfig()
	d := New(cfg, nil)
	d.connector = fakeConnector{backend: &fakeBackend{}}
	_, err := d.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: snapshotHandleV3Prefix + "tampered"})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("tampered qs3 delete error=%v, want InvalidArgument", err)
	}
}
