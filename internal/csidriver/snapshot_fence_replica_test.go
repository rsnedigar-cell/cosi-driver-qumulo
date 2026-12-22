package csidriver

import (
	"context"
	"errors"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// The default chart runs two controller replicas, each with its own emptyDir
// state directory, and every CSI sidecar elects its own leader. These tests
// model that layout: two drivers, two private file fence stores, one array.

// snapshotLookupErrorBackend fails exact snapshot lookups while listings keep
// working, so a test can tell "the array did not answer" from "it is gone".
type snapshotLookupErrorBackend struct {
	*fakeBackend
	err error
}

func (b *snapshotLookupErrorBackend) GetSnapshot(context.Context, string) (*qumulo.Snapshot, error) {
	return nil, b.err
}

type replicaTestConnector struct{ backend storageBackend }

func (c replicaTestConnector) Connect(context.Context, string, string, map[string]string) (storageBackend, error) {
	return c.backend, nil
}

func snapshotReplica(t *testing.T, backend storageBackend) *Driver {
	t.Helper()
	cfg := snapshotTestConfig()
	cfg.StateDir = secureTempDir(t)
	d, err := NewWithEnterpriseOptions(cfg, nil, EnterpriseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if d.snapshotFences == nil {
		t.Fatal("a controller with a state directory did not create its snapshot fence store")
	}
	d.connector = replicaTestConnector{backend: backend}
	d.snapshotDeletePoll, d.snapshotDeleteWait = testSnapshotPollInterval()
	return d
}

// staleReservationReplicas returns two replicas and a volume whose snapshot was
// created through replica A, which therefore holds the finalized reservation.
func staleReservationReplicas(t *testing.T) (a, b *Driver, backend *fakeBackend, volID, snapID string) {
	t.Helper()
	backend = &fakeBackend{attrs: &qumulo.FileAttributes{ID: "file-1", Path: "/k8s-volumes/nfs/vol"}}
	a, b = snapshotReplica(t, backend), snapshotReplica(t, backend)
	volID = createTestVolume(t, a)
	snapID = createTestSnapshot(t, a, "cross-replica", volID)
	requireFinalizedReservation(t, a, "cross-replica")
	if _, found, err := b.snapshotFences.GetReservation(context.Background(), "cross-replica"); err != nil || found {
		t.Fatalf("replicas unexpectedly share fence state: found=%t err=%v", found, err)
	}
	return a, b, backend, volID, snapID
}

func requireFinalizedReservation(t *testing.T, d *Driver, name string) {
	t.Helper()
	reservation, found, err := d.snapshotFences.GetReservation(context.Background(), name)
	if err != nil || !found || reservation.SnapshotID == "" {
		t.Fatalf("reservation %q = %+v found=%t err=%v, want it finalized", name, reservation, found, err)
	}
}

func requireVolumeUntouched(t *testing.T, backend *fakeBackend) {
	t.Helper()
	if backend.treeDelete != "" || backend.preparedRef != "" || backend.deletedRef != "" {
		t.Fatalf("refused DeleteVolume changed the array: tree=%q prepared=%q resource=%q", backend.treeDelete, backend.preparedRef, backend.deletedRef)
	}
}

// Replica A created the snapshot and replica B deleted it, so A still holds a
// finalized reservation B could not see. The array confirms the snapshot is
// gone: DeleteVolume on A must succeed and drop the stale record.
func TestDeleteVolumeReleasesReservationForSnapshotDeletedByAnotherReplica(t *testing.T) {
	a, b, backend, volID, snapID := staleReservationReplicas(t)
	h, err := decodeVolumeHandle(volID, a.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: snapID}); err != nil {
		t.Fatalf("DeleteSnapshot on replica B: %v", err)
	}
	if len(backend.snapshots) != 0 {
		t.Fatal("snapshot still exists on the array after DeleteSnapshot")
	}
	requireFinalizedReservation(t, a, "cross-replica")

	if _, err := a.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: volID}); err != nil {
		t.Fatalf("DeleteVolume on replica A with a stale reservation: %v", err)
	}
	if backend.treeDelete != h.DirectoryID || backend.deletedRef == "" {
		t.Fatalf("volume was not deleted: tree=%q resource=%q", backend.treeDelete, backend.deletedRef)
	}
	if _, found, err := a.snapshotFences.GetReservation(context.Background(), "cross-replica"); err != nil || found {
		t.Fatalf("stale reservation survived reconciliation: found=%t err=%v", found, err)
	}
}

// The array still has the snapshot, including while Core is only part way
// through deleting it. The reservation is accurate: refuse and keep it.
func TestDeleteVolumeKeepsReservationWhileSnapshotExistsOnArray(t *testing.T) {
	for _, tc := range []struct {
		name     string
		inDelete bool
	}{
		{name: "present"},
		{name: "deletion in progress", inDelete: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, backend, volID, _ := staleReservationReplicas(t)
			backend.snapshots[0].InDelete = tc.inDelete
			for replica, d := range map[string]*Driver{"creating": a, "other": b} {
				_, err := d.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: volID})
				if status.Code(err) != codes.FailedPrecondition {
					t.Fatalf("DeleteVolume on the %s replica code=%s err=%v, want FailedPrecondition", replica, status.Code(err), err)
				}
			}
			requireVolumeUntouched(t, backend)
			requireFinalizedReservation(t, a, "cross-replica")
			if len(backend.snapshots) != 1 {
				t.Fatalf("refused DeleteVolume removed the snapshot: %d left", len(backend.snapshots))
			}
		})
	}
}

// An array that cannot answer proves nothing. Even though the listing no
// longer shows the snapshot, the reservation must keep blocking.
func TestDeleteVolumeFailsClosedWhenReservationLookupFails(t *testing.T) {
	a, b, backend, volID, snapID := staleReservationReplicas(t)
	if _, err := b.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: snapID}); err != nil {
		t.Fatalf("DeleteSnapshot on replica B: %v", err)
	}
	for _, tc := range []struct {
		name string
		err  error
		want codes.Code
	}{
		{name: "array unavailable", err: &qumulo.APIError{StatusCode: 503}, want: codes.Unavailable},
		{name: "access denied", err: &qumulo.APIError{StatusCode: 403}, want: codes.PermissionDenied},
		{name: "unclassified", err: errors.New("connection reset"), want: codes.Internal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a.connector = replicaTestConnector{backend: &snapshotLookupErrorBackend{fakeBackend: backend, err: tc.err}}
			_, err := a.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: volID})
			if status.Code(err) != tc.want {
				t.Fatalf("DeleteVolume code=%s err=%v, want %s", status.Code(err), err, tc.want)
			}
			requireVolumeUntouched(t, backend)
			requireFinalizedReservation(t, a, "cross-replica")
		})
	}

	// The same retry succeeds once the array answers.
	a.connector = replicaTestConnector{backend: backend}
	if _, err := a.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: volID}); err != nil {
		t.Fatalf("DeleteVolume after the array recovered: %v", err)
	}
}

// Releasing a stale reservation must not hide a different snapshot of the same
// volume: only the record the array disowns is dropped.
func TestDeleteVolumeReconcilesEachReservationSeparately(t *testing.T) {
	a, b, backend, volID, staleID := staleReservationReplicas(t)
	createTestSnapshot(t, a, "still-here", volID)
	if _, err := b.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: staleID}); err != nil {
		t.Fatalf("DeleteSnapshot on replica B: %v", err)
	}
	if _, err := a.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: volID}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("DeleteVolume code=%s err=%v, want FailedPrecondition", status.Code(err), err)
	}
	requireVolumeUntouched(t, backend)
	requireFinalizedReservation(t, a, "still-here")
	if _, found, err := a.snapshotFences.GetReservation(context.Background(), "cross-replica"); err != nil || found {
		t.Fatalf("stale reservation survived reconciliation: found=%t err=%v", found, err)
	}
}

// A reservation for another volume is none of this deletion's business.
func TestDeleteVolumeLeavesOtherVolumesReservationsAlone(t *testing.T) {
	a, _, backend, volID, _ := staleReservationReplicas(t)
	ctx := context.Background()
	if _, err := a.snapshotFences.ReserveSnapshotName(ctx, "other-volume", "file-2", "other-owner"); err != nil {
		t.Fatal(err)
	}
	if err := a.snapshotFences.FinalizeReservation(ctx, "other-volume", "other-owner", "4242"); err != nil {
		t.Fatal(err)
	}
	backend.snapshots = nil
	if _, err := a.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: volID}); err != nil {
		t.Fatalf("DeleteVolume: %v", err)
	}
	requireFinalizedReservation(t, a, "other-volume")
}
