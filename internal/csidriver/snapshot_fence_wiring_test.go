package csidriver

import (
	"context"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func snapshotFenceWiringDriver(t *testing.T) (*Driver, *fakeBackend, *MemoryFenceStore) {
	t.Helper()
	store := NewTestMemoryFenceStore()
	d, err := NewWithEnterpriseOptions(snapshotTestConfig(), nil, EnterpriseOptions{SnapshotFenceStore: store})
	if err != nil {
		t.Fatal(err)
	}
	backend := &fakeBackend{attrs: &qumulo.FileAttributes{ID: "file-1", Path: "/k8s-volumes/nfs/vol"}}
	d.connector = fakeConnector{backend: backend}
	d.snapshotDeletePoll, d.snapshotDeleteWait = testSnapshotPollInterval()
	return d, backend, store
}

func testSnapshotPollInterval() (poll, wait time.Duration) {
	return time.Millisecond, 20 * time.Millisecond
}

func TestSnapshotFenceBlocksVolumeDeletionUntilSnapshotHoldReleased(t *testing.T) {
	d, backend, _ := snapshotFenceWiringDriver(t)
	volID := createTestVolume(t, d)
	h, err := decodeVolumeHandle(volID, d.cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := withSnapshotFenceBackend(context.Background(), backend)
	const holder = "snapshot-holder"
	if err := d.snapshotFences.AcquireSnapshotFence(ctx, h.DirectoryID, holder); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: volID}); status.Code(err) != codes.Aborted {
		t.Fatalf("DeleteVolume with active snapshot fence code=%s err=%v, want Aborted", status.Code(err), err)
	}
	if backend.treeDelete != "" || backend.preparedRef != "" {
		t.Fatalf("volume deletion mutated backend under snapshot fence: tree=%q prepared=%q", backend.treeDelete, backend.preparedRef)
	}
	if err := d.snapshotFences.ReleaseSnapshotFence(ctx, h.DirectoryID, holder); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: volID}); err != nil {
		t.Fatalf("DeleteVolume after releasing snapshot fence: %v", err)
	}
	if backend.treeDelete != h.DirectoryID {
		t.Fatalf("tree delete = %q, want %q", backend.treeDelete, h.DirectoryID)
	}
}

func TestVolumeDeletionFenceBlocksSnapshotCreation(t *testing.T) {
	d, backend, _ := snapshotFenceWiringDriver(t)
	volID := createTestVolume(t, d)
	h, err := decodeVolumeHandle(volID, d.cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := withSnapshotFenceBackend(context.Background(), backend)
	owner := snapshotDeletionOwner(volID)
	if err := d.snapshotFences.BeginVolumeDeletion(ctx, h.DirectoryID, owner); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.snapshotFences.CompleteVolumeDeletion(context.Background(), h.DirectoryID, owner, true); err != nil {
			t.Errorf("release deletion fence: %v", err)
		}
	}()
	if _, err := d.CreateSnapshot(context.Background(), &csi.CreateSnapshotRequest{Name: "blocked", SourceVolumeId: volID}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("CreateSnapshot during deletion code=%s err=%v, want FailedPrecondition", status.Code(err), err)
	}
	if len(backend.snapshots) != 0 {
		t.Fatal("snapshot was created under a volume deletion fence")
	}
}

func TestSnapshotReservationFinalizesAndDeleteSnapshotReleasesIt(t *testing.T) {
	d, backend, _ := snapshotFenceWiringDriver(t)
	volID := createTestVolume(t, d)
	req := &csi.CreateSnapshotRequest{Name: "reserved-name", SourceVolumeId: volID}
	first, err := d.CreateSnapshot(context.Background(), req)
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	second, err := d.CreateSnapshot(context.Background(), req)
	if err != nil {
		t.Fatalf("CreateSnapshot retry: %v", err)
	}
	if first.GetSnapshot().GetSnapshotId() != second.GetSnapshot().GetSnapshotId() || len(backend.snapshots) != 1 {
		t.Fatalf("snapshot retry duplicated Core state: first=%q second=%q count=%d", first.GetSnapshot().GetSnapshotId(), second.GetSnapshot().GetSnapshotId(), len(backend.snapshots))
	}
	reservation, found, err := d.snapshotFences.GetReservation(context.Background(), req.Name)
	if err != nil || !found || reservation.SnapshotID != "1" {
		t.Fatalf("finalized reservation = %+v found=%t err=%v", reservation, found, err)
	}
	if _, err := d.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: volID}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("DeleteVolume with finalized snapshot code=%s err=%v, want FailedPrecondition", status.Code(err), err)
	}
	if _, err := d.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: first.GetSnapshot().GetSnapshotId()}); err != nil {
		t.Fatalf("DeleteSnapshot: %v", err)
	}
	if _, found, err := d.snapshotFences.GetReservation(context.Background(), req.Name); err != nil || found {
		t.Fatalf("snapshot reservation remained after confirmed deletion: found=%t err=%v", found, err)
	}
	if _, err := d.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: volID}); err != nil {
		t.Fatalf("DeleteVolume after snapshot reservation release: %v", err)
	}
}
