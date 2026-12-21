package csidriver

import (
	"context"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
)

func TestDeleteUnknownForeignIDsAreIdempotent(t *testing.T) {
	d := New(Config{
		Name: DefaultDriverName, Mode: "controller", Endpoint: "qumulo.example.com",
		DataServer: "qumulo.example.com", RESTPort: DefaultRESTPort, HandleKey: testHandleKey,
	}, nil)

	// No connector is installed: proving these IDs do not cause a backend
	// connection is part of the regression. Missing IDs remain malformed CSI
	// requests, while non-empty foreign opaque IDs are already absent.
	if _, err := d.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: "foreign-volume-id"}); err != nil {
		t.Fatalf("DeleteVolume(foreign ID): %v", err)
	}
	if _, err := d.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: "foreign-snapshot-id"}); err != nil {
		t.Fatalf("DeleteSnapshot(foreign ID): %v", err)
	}
	if _, err := d.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{}); err == nil {
		t.Fatal("DeleteVolume accepted a missing required ID")
	}
	if _, err := d.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{}); err == nil {
		t.Fatal("DeleteSnapshot accepted a missing required ID")
	}
}
