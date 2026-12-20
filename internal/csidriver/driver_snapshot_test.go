package csidriver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func snapshotTestConfig() Config {
	return Config{
		Name: DefaultDriverName, Version: "test", Mode: "controller",
		Endpoint: "q.example", DataServer: "q.example", RESTPort: "8000",
		BasePath: "/k8s-volumes", HandleKey: testHandleKey, SnapshotsEnabled: true,
	}
}

func snapshotTestDriver(t *testing.T) (*Driver, *fakeBackend, Config) {
	t.Helper()
	cfg := snapshotTestConfig()
	backend := &fakeBackend{attrs: &qumulo.FileAttributes{ID: "file-1", Path: "/k8s-volumes/nfs/vol"}}
	d := New(cfg, nil)
	d.connector = fakeConnector{backend: backend}
	d.snapshotDeletePoll = time.Millisecond
	d.snapshotDeleteWait = 20 * time.Millisecond
	return d, backend, cfg
}

func createTestVolume(t *testing.T, d *Driver) string {
	t.Helper()
	resp, err := d.CreateVolume(context.Background(), &csi.CreateVolumeRequest{
		Name:               "pvc-snap-src",
		CapacityRange:      &csi.CapacityRange{RequiredBytes: 1 << 30},
		VolumeCapabilities: []*csi.VolumeCapability{mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER)},
		Parameters:         map[string]string{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return resp.GetVolume().GetVolumeId()
}

func createTestSnapshot(t *testing.T, d *Driver, name, volID string) string {
	t.Helper()
	resp, err := d.CreateSnapshot(context.Background(), &csi.CreateSnapshotRequest{Name: name, SourceVolumeId: volID})
	if err != nil {
		t.Fatal(err)
	}
	return resp.GetSnapshot().GetSnapshotId()
}

// resetVolumeClaim makes the fake forget the source volume's claim so the
// next CreateVolume models a different, new volume.
func resetVolumeClaim(b *fakeBackend) {
	b.spec, b.claimedID, b.resource, b.restorePending = "", "", storageResource{}, false
	b.restoreOwner, b.restoreLease, b.restoreDeleting = "", 0, false
	b.treeDelete, b.deletedRef, b.preparedRef, b.cleanupPrepared = "", "", "", ""
}

func restoreRequestFor(name, snapID string, params map[string]string) *csi.CreateVolumeRequest {
	if params == nil {
		params = map[string]string{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8"}
	}
	req := &csi.CreateVolumeRequest{
		Name:               name,
		CapacityRange:      &csi.CapacityRange{RequiredBytes: 1 << 30},
		VolumeCapabilities: []*csi.VolumeCapability{mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER)},
		Parameters:         params,
	}
	if snapID != "" {
		req.VolumeContentSource = &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
			Snapshot: &csi.VolumeContentSource_SnapshotSource{SnapshotId: snapID},
		}}
	}
	return req
}

func assertNoDestinationDeletion(t *testing.T, b *fakeBackend) {
	t.Helper()
	if b.treeDelete != "" || b.deletedRef != "" || b.preparedRef != "" || b.cleanupPrepared != "" {
		t.Fatalf("destination was claimed or deleted: tree=%q resource=%q prepared=%q cleanup=%q", b.treeDelete, b.deletedRef, b.preparedRef, b.cleanupPrepared)
	}
}

func hasControllerCapability(resp *csi.ControllerGetCapabilitiesResponse, kind csi.ControllerServiceCapability_RPC_Type) bool {
	for _, cap := range resp.GetCapabilities() {
		if cap.GetRpc().GetType() == kind {
			return true
		}
	}
	return false
}

func TestSnapshotCapabilitiesAreGatedConsistently(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled=%v", enabled), func(t *testing.T) {
			cfg := snapshotTestConfig()
			cfg.SnapshotsEnabled = enabled
			d := New(cfg, nil)
			resp, err := d.ControllerGetCapabilities(context.Background(), &csi.ControllerGetCapabilitiesRequest{})
			if err != nil {
				t.Fatal(err)
			}
			if hasControllerCapability(resp, csi.ControllerServiceCapability_RPC_CREATE_DELETE_SNAPSHOT) != enabled {
				t.Fatalf("CREATE_DELETE_SNAPSHOT advertised=%v with snapshots enabled=%v", !enabled, enabled)
			}
			// ListSnapshots is implemented with durable publication records,
			// but driver.go still owns capability advertisement and does not
			// advertise LIST_SNAPSHOTS yet.
			if hasControllerCapability(resp, csi.ControllerServiceCapability_RPC_LIST_SNAPSHOTS) != enabled {
				t.Fatalf("LIST_SNAPSHOTS advertised=%v with snapshots enabled=%v", !enabled, enabled)
			}
			for _, kind := range []csi.ControllerServiceCapability_RPC_Type{
				csi.ControllerServiceCapability_RPC_CREATE_DELETE_VOLUME,
				csi.ControllerServiceCapability_RPC_EXPAND_VOLUME,
			} {
				if !hasControllerCapability(resp, kind) {
					t.Fatalf("capability %s missing", kind)
				}
			}
			plugin, err := d.GetPluginCapabilities(context.Background(), &csi.GetPluginCapabilitiesRequest{})
			if err != nil || len(plugin.GetCapabilities()) != 2 {
				t.Fatalf("plugin capabilities changed: %v %v", plugin, err)
			}
		})
	}
}

func TestSnapshotsDisabledGatesCreateListRestoreButNotDelete(t *testing.T) {
	d, backend, cfg := snapshotTestDriver(t)
	volID := createTestVolume(t, d)
	snapID := createTestSnapshot(t, d, "snap-1", volID)

	cfg.SnapshotsEnabled = false
	off := New(cfg, nil)
	off.connector = fakeConnector{backend: backend}
	off.snapshotDeletePoll, off.snapshotDeleteWait = time.Millisecond, 20*time.Millisecond
	if _, err := off.CreateSnapshot(context.Background(), &csi.CreateSnapshotRequest{Name: "snap-2", SourceVolumeId: volID}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("CreateSnapshot while disabled: %v", err)
	}
	if _, err := off.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("ListSnapshots while disabled: %v", err)
	}
	resetVolumeClaim(backend)
	if _, err := off.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("restore while disabled: %v", err)
	}
	if backend.restoreCallCount() != 0 {
		t.Fatal("restore ran while disabled")
	}
	// Snapshots taken while enabled can still be removed after disabling.
	if _, err := off.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: snapID}); err != nil {
		t.Fatalf("DeleteSnapshot while disabled: %v", err)
	}
	if len(backend.snapshots) != 0 {
		t.Fatal("snapshot was not deleted")
	}
}

func TestDeleteVolumeDoesNotCallSnapshotAPIsWhenDisabled(t *testing.T) {
	denied := &qumulo.APIError{StatusCode: 403, ErrorClass: qumulo.ErrClassAuthNotAuthorized}
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled=%v", enabled), func(t *testing.T) {
			d, backend, _ := snapshotTestDriver(t)
			d.cfg.SnapshotsEnabled = enabled
			volID := createTestVolume(t, d)
			backend.snapshotListErr = denied
			_, err := d.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: volID})
			if enabled {
				// A failed listing is not proof that no snapshots exist.
				if status.Code(err) != codes.PermissionDenied || backend.treeDelete != "" {
					t.Fatalf("code=%s tree=%q err=%v", status.Code(err), backend.treeDelete, err)
				}
				return
			}
			if err != nil || backend.treeDelete != "file-1" {
				t.Fatalf("ordinary deletion depended on snapshot privileges: tree=%q err=%v", backend.treeDelete, err)
			}
		})
	}
}

func TestCreateSnapshotIdempotentCompactAndSigned(t *testing.T) {
	d, backend, cfg := snapshotTestDriver(t)
	volID := createTestVolume(t, d)
	req := &csi.CreateSnapshotRequest{Name: "snap-1", SourceVolumeId: volID}
	first, err := d.CreateSnapshot(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	id := first.GetSnapshot().GetSnapshotId()
	if !strings.HasPrefix(id, snapshotHandleV2Prefix) || len(id) > maxCSIIdentifierBytes {
		t.Fatalf("snapshot ID %q (%d bytes) is not a compact qs2 ID", id, len(id))
	}
	if !first.GetSnapshot().GetReadyToUse() || first.GetSnapshot().GetSizeBytes() != 0 || first.GetSnapshot().GetSourceVolumeId() != volID {
		t.Fatalf("unexpected snapshot: %#v", first.GetSnapshot())
	}
	if got := first.GetSnapshot().GetCreationTime().AsTime(); !got.Equal(time.Date(2026, 8, 17, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("creation time %v is not Core's timestamp", got)
	}
	h, err := decodeSnapshotHandle(id, cfg)
	if err != nil || h.SourceDirectory != "file-1" || h.SnapshotID != "1" {
		t.Fatalf("decoded %+v err=%v", h, err)
	}
	second, err := d.CreateSnapshot(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if id != second.GetSnapshot().GetSnapshotId() || !first.GetSnapshot().GetCreationTime().AsTime().Equal(second.GetSnapshot().GetCreationTime().AsTime()) {
		t.Fatal("idempotent retry returned a different snapshot")
	}
	if len(backend.snapshots) != 1 {
		t.Fatalf("created %d snapshots, want 1", len(backend.snapshots))
	}
}

func TestCreateSnapshotReservesNameAcrossSourceVolumes(t *testing.T) {
	d, backend, cfg := snapshotTestDriver(t)
	volA := createTestVolume(t, d)
	createTestSnapshot(t, d, "snap-1", volA)
	hA, err := decodeVolumeHandle(volA, cfg)
	if err != nil {
		t.Fatal(err)
	}
	hB := hA
	hB.DirectoryID, hB.FSPath = "file-2", "/k8s-volumes/nfs/other"
	volB, err := hB.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.CreateSnapshot(context.Background(), &csi.CreateSnapshotRequest{Name: "snap-1", SourceVolumeId: volB})
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("same name on another source: code=%s err=%v", status.Code(err), err)
	}
	if len(backend.snapshots) != 1 {
		t.Fatal("a conflicting snapshot was created")
	}
}

func TestCreateSnapshotRejectsUnknownClassParameters(t *testing.T) {
	d, backend, _ := snapshotTestDriver(t)
	volID := createTestVolume(t, d)
	_, err := d.CreateSnapshot(context.Background(), &csi.CreateSnapshotRequest{Name: "s", SourceVolumeId: volID, Parameters: map[string]string{"retention": "7d"}})
	if status.Code(err) != codes.InvalidArgument || len(backend.snapshots) != 0 {
		t.Fatalf("unknown parameter: code=%s err=%v", status.Code(err), err)
	}
	if _, err := d.CreateSnapshot(context.Background(), &csi.CreateSnapshotRequest{Name: "s", SourceVolumeId: volID, Parameters: map[string]string{
		"csi.storage.k8s.io/volumesnapshot/name": "s", "csi.storage.k8s.io/volumesnapshotcontent/name": "c",
	}}); err != nil {
		t.Fatalf("sidecar metadata rejected: %v", err)
	}
}

func TestCreateSnapshotRejectsDeletingAndInvalidTimestamps(t *testing.T) {
	d, backend, _ := snapshotTestDriver(t)
	volID := createTestVolume(t, d)
	deleting := fakeSnapshot(40, "file-1", snapshotNameSuffix("snap-del"))
	deleting.InDelete = true
	backend.snapshots = append(backend.snapshots, deleting)
	if _, err := d.CreateSnapshot(context.Background(), &csi.CreateSnapshotRequest{Name: "snap-del", SourceVolumeId: volID}); status.Code(err) != codes.Aborted {
		t.Fatalf("in-delete snapshot: code=%s err=%v", status.Code(err), err)
	}
	if len(backend.snapshots) != 1 {
		t.Fatal("a replacement was created while the old snapshot was deleting")
	}
	bad := fakeSnapshot(41, "file-1", snapshotNameSuffix("snap-bad"))
	bad.Timestamp = "not-a-time"
	backend.snapshots = append(backend.snapshots, bad)
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := d.CreateSnapshot(context.Background(), &csi.CreateSnapshotRequest{Name: "snap-bad", SourceVolumeId: volID}); status.Code(err) != codes.Internal {
			t.Fatalf("invalid timestamp attempt %d: code=%s err=%v", attempt, status.Code(err), err)
		}
	}
}

func TestCreateSnapshotErrorMapping(t *testing.T) {
	d, backend, _ := snapshotTestDriver(t)
	if _, err := d.CreateSnapshot(context.Background(), &csi.CreateSnapshotRequest{Name: "s", SourceVolumeId: "qv1:not-a-handle.sig"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("tampered volume: %v", err)
	}
	volID := createTestVolume(t, d)
	backend.snapshotListErr = &qumulo.APIError{StatusCode: 503}
	if _, err := d.CreateSnapshot(context.Background(), &csi.CreateSnapshotRequest{Name: "s", SourceVolumeId: volID}); status.Code(err) != codes.Unavailable || len(backend.snapshots) != 0 {
		t.Fatalf("failed listing treated as absence: code=%s err=%v", status.Code(err), err)
	}
	backend.snapshotListErr = nil
	backend.validateErr = errVolumeNotFound
	if _, err := d.CreateSnapshot(context.Background(), &csi.CreateSnapshotRequest{Name: "s", SourceVolumeId: volID}); status.Code(err) != codes.NotFound {
		t.Fatalf("source gone: %v", err)
	}
}

// postCreateDeletionBackend reports the source volume as claimed for
// deletion after the snapshot was created (a DeleteVolume on another
// controller won the race).
type postCreateDeletionBackend struct {
	*fakeBackend
	validations int
}

func (b *postCreateDeletionBackend) ValidateVolume(ctx context.Context, h volumeHandle) error {
	b.validations++
	if b.validations > 1 {
		return errSourceDeleting
	}
	return b.fakeBackend.ValidateVolume(ctx, h)
}

func TestCreateSnapshotRemovesSnapshotOfVolumeClaimedForDeletion(t *testing.T) {
	d, backend, _ := snapshotTestDriver(t)
	volID := createTestVolume(t, d)
	racing := &postCreateDeletionBackend{fakeBackend: backend}
	d.connector = storageBackendConnector{backend: racing}
	_, err := d.CreateSnapshot(context.Background(), &csi.CreateSnapshotRequest{Name: "snap-1", SourceVolumeId: volID})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("code=%s err=%v", status.Code(err), err)
	}
	if len(backend.snapshots) != 0 || len(backend.deletedSnapshots) != 1 {
		t.Fatalf("snapshot of a volume being deleted was kept: %v", backend.deletedSnapshots)
	}
}

func TestDeleteSnapshotSemantics(t *testing.T) {
	t.Run("idempotent and tamper-closed", func(t *testing.T) {
		d, backend, _ := snapshotTestDriver(t)
		volID := createTestVolume(t, d)
		snapID := createTestSnapshot(t, d, "snap-1", volID)
		for attempt := 0; attempt < 2; attempt++ {
			if _, err := d.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: snapID}); err != nil {
				t.Fatalf("attempt %d: %v", attempt, err)
			}
		}
		if len(backend.snapshots) != 0 || len(backend.deletedSnapshots) != 1 {
			t.Fatalf("deleted=%v remaining=%d", backend.deletedSnapshots, len(backend.snapshots))
		}
		tampered := snapID[:len(snapID)-2] + "xx"
		if _, err := d.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: tampered}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("tampered: %v", err)
		}
		if _, err := d.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: "qs2:0.file-1." + strings.Repeat("a", 32) + ".sig"}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("forged: %v", err)
		}
	})
	t.Run("identity mismatch is refused", func(t *testing.T) {
		d, backend, _ := snapshotTestDriver(t)
		volID := createTestVolume(t, d)
		snapID := createTestSnapshot(t, d, "snap-1", volID)
		backend.snapshots[0].SourceFileID = "someone-else"
		if _, err := d.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: snapID}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("code=%s err=%v", status.Code(err), err)
		}
		if len(backend.deletedSnapshots) != 0 {
			t.Fatal("a snapshot that no longer matches the signed ID was deleted")
		}
	})
	t.Run("accepted deletion is polled to completion", func(t *testing.T) {
		d, backend, _ := snapshotTestDriver(t)
		volID := createTestVolume(t, d)
		snapID := createTestSnapshot(t, d, "snap-1", volID)
		backend.deleteSnapshotLeavesInDelete = true
		if _, err := d.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: snapID}); status.Code(err) != codes.Aborted {
			t.Fatalf("in-progress deletion reported as done: %v", err)
		}
		// The retry does not issue another DELETE while in_delete is set.
		if _, err := d.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: snapID}); status.Code(err) != codes.Aborted || len(backend.deletedSnapshots) != 1 {
			t.Fatalf("retry: deletes=%v err=%v", backend.deletedSnapshots, err)
		}
		// While in_delete the volume deletion guard still holds.
		if _, err := d.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: volID}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("volume deleted while a snapshot was still being deleted: %v", err)
		}
		backend.snapshots = nil
		if _, err := d.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: snapID}); err != nil {
			t.Fatalf("completed deletion: %v", err)
		}
	})
	t.Run("legacy qs1 and rotated keys", func(t *testing.T) {
		d, backend, cfg := snapshotTestDriver(t)
		volID := createTestVolume(t, d)
		createTestSnapshot(t, d, "snap-1", volID)
		snap := backend.snapshots[0]
		legacy, err := snapshotHandle{Endpoint: "q.example", RESTPort: "8000", SnapshotID: snap.IDString(), SourceDirectory: "file-1", SourceFSPath: "/k8s-volumes/nfs/vol", NameSuffix: snap.NameSuffix()}.encodeLegacy(cfg.HandleKey)
		if err != nil {
			t.Fatal(err)
		}
		rotated := cfg
		rotated.HandleKey = []byte(strings.Repeat("n", 32))
		rotated.HandleVerificationKeys = [][]byte{cfg.HandleKey}
		d2 := New(rotated, nil)
		d2.connector = fakeConnector{backend: backend}
		d2.snapshotDeletePoll, d2.snapshotDeleteWait = time.Millisecond, 20*time.Millisecond
		if _, err := d2.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: legacy}); err != nil {
			t.Fatalf("legacy ID signed by a retained key: %v", err)
		}
		if len(backend.snapshots) != 0 {
			t.Fatal("legacy snapshot was not deleted")
		}
	})
}

// recheckBackend reports no snapshots on the first check and one on the
// recheck under the deletion claim.
type recheckBackend struct {
	*fakeBackend
	checks int
}

func (b *recheckBackend) HasDriverSnapshots(ctx context.Context, dir string) (bool, error) {
	b.checks++
	return b.checks > 1, nil
}

func TestDeleteVolumeRechecksSnapshotsUnderDeletionClaim(t *testing.T) {
	d, backend, _ := snapshotTestDriver(t)
	volID := createTestVolume(t, d)
	racing := &recheckBackend{fakeBackend: backend}
	d.connector = storageBackendConnector{backend: racing}
	_, err := d.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: volID})
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "VolumeSnapshot") {
		t.Fatalf("code=%s err=%v", status.Code(err), err)
	}
	if racing.checks != 2 || backend.preparedRef == "" || backend.treeDelete != "" {
		t.Fatalf("checks=%d prepared=%q tree=%q", racing.checks, backend.preparedRef, backend.treeDelete)
	}
}

func TestDeleteVolumeBlockedByDriverSnapshot(t *testing.T) {
	d, backend, _ := snapshotTestDriver(t)
	volID := createTestVolume(t, d)
	snapID := createTestSnapshot(t, d, "snap-1", volID)
	_, err := d.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: volID})
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "VolumeSnapshot") {
		t.Fatalf("code=%s err=%v", status.Code(err), err)
	}
	if backend.treeDelete != "" {
		t.Fatal("data was deleted while a snapshot existed")
	}
	if _, err := d.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: snapID}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: volID}); err != nil {
		t.Fatal(err)
	}
}

// --- Restore (CreateVolume from snapshot) retry safety ---

func restoreFixture(t *testing.T) (*Driver, *fakeBackend, string) {
	t.Helper()
	d, backend, _ := snapshotTestDriver(t)
	volID := createTestVolume(t, d)
	snapID := createTestSnapshot(t, d, "snap-1", volID)
	resetVolumeClaim(backend)
	return d, backend, snapID
}

func TestRestoreIdenticalRetryAfterSuccessDoesNotCopyAgain(t *testing.T) {
	d, backend, snapID := restoreFixture(t)
	req := restoreRequestFor("pvc-restore", snapID, nil)
	first, err := d.CreateVolume(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if backend.restoreCallCount() != 1 || backend.completed != 1 || backend.restorePending {
		t.Fatalf("restore calls=%d completed=%d pending=%v", backend.restoreCallCount(), backend.completed, backend.restorePending)
	}
	if first.GetVolume().GetContentSource().GetSnapshot().GetSnapshotId() != snapID {
		t.Fatal("restored volume omitted its content source")
	}
	second, err := d.CreateVolume(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if second.GetVolume().GetVolumeId() != first.GetVolume().GetVolumeId() {
		t.Fatal("identical retry returned a different volume")
	}
	if backend.restoreCallCount() != 1 {
		t.Fatalf("identical retry copied again (%d copies)", backend.restoreCallCount())
	}
	assertNoDestinationDeletion(t, backend)
}

func TestRestoreLostResponseAfterCompletionDoesNotRereadVanishedSource(t *testing.T) {
	d, backend, snapID := restoreFixture(t)
	req := restoreRequestFor("pvc-restore", snapID, nil)
	first, err := d.CreateVolume(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	// The response was lost and the snapshot was deleted before the retry.
	backend.snapshots = nil
	backend.snapshotFeature = errors.New("snapshot APIs must not be called for a completed restore")
	second, err := d.CreateVolume(context.Background(), req)
	if err != nil {
		t.Fatalf("completed restore retry: %v", err)
	}
	if second.GetVolume().GetVolumeId() != first.GetVolume().GetVolumeId() || backend.restoreCallCount() != 1 {
		t.Fatal("completed restore was not returned unchanged")
	}
	assertNoDestinationDeletion(t, backend)
}

func TestRestoreCancellationDuringCopyKeepsClaimAndJoinsJob(t *testing.T) {
	d, backend, snapID := restoreFixture(t)
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	backend.restoreHook = func(ctx context.Context, _ restoreRequest) error {
		once.Do(func() { close(started) })
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	req := restoreRequestFor("pvc-restore", snapID, nil)
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := d.CreateVolume(ctx, req)
		errCh <- err
	}()
	<-started
	cancel()
	if err := <-errCh; status.Code(err) != codes.Canceled {
		t.Fatalf("cancelled restore: %v", err)
	}
	if !backend.restorePending {
		t.Fatal("pending claim was not kept after cancellation")
	}
	assertNoDestinationDeletion(t, backend)
	close(release)
	if _, err := d.CreateVolume(context.Background(), req); err != nil {
		t.Fatalf("retry after cancellation: %v", err)
	}
	if backend.restoreCallCount() != 1 || backend.restorePending {
		t.Fatalf("retry did not join the running copy: calls=%d pending=%v", backend.restoreCallCount(), backend.restorePending)
	}
	assertNoDestinationDeletion(t, backend)
}

func TestRestoreChangedOrEmptySourceConflicts(t *testing.T) {
	d, backend, snap1 := restoreFixture(t)
	backend.spec, backend.claimedID, backend.resource = "", "", storageResource{}
	// A second snapshot of the same source volume.
	srcVol := ""
	{
		h := volumeHandle{Protocol: protocolNFS, Endpoint: "q.example", RESTPort: "8000", Server: "q.example", FSPath: "/k8s-volumes/nfs/vol",
			DirectoryID: "file-1", ResourceID: "nfs-1", ResourceName: "/k8s/claim", SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1", BoundDirectory: true}
		var err error
		if srcVol, err = h.encode(testHandleKey); err != nil {
			t.Fatal(err)
		}
	}
	snap2 := createTestSnapshot(t, d, "snap-2", srcVol)
	resetVolumeClaim(backend)
	if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snap1, nil)); err != nil {
		t.Fatal(err)
	}
	for name, req := range map[string]*csi.CreateVolumeRequest{
		"changed source": restoreRequestFor("pvc-restore", snap2, nil),
		"empty source":   restoreRequestFor("pvc-restore", "", nil),
	} {
		if _, err := d.CreateVolume(context.Background(), req); status.Code(err) != codes.AlreadyExists {
			t.Fatalf("%s: code=%s err=%v", name, status.Code(err), err)
		}
	}
	if backend.restoreCallCount() != 1 {
		t.Fatalf("conflicting request copied (%d copies)", backend.restoreCallCount())
	}
	assertNoDestinationDeletion(t, backend)
}

func TestRestoreFingerprintBindsSourceAndKeepsPlainVolumesCompatible(t *testing.T) {
	cfg := Config{Endpoint: "q.example", DataServer: "q.example", RESTPort: "8000", BasePath: "/k8s-volumes"}
	opts, err := parseVolumeOptions(cfg, "pvc-golden", map[string]string{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	opts.RequestedCapacity = 1 << 30
	plain, err := volumeSpecFingerprint(opts)
	if err != nil {
		t.Fatal(err)
	}
	// Golden value computed before content sources were added to the
	// specification: existing claim markers and handles stay valid.
	if plain != "5c91b48d744c2dda3c3262c900e0c80ea0d0cc3003edd3ad00da816d09303f50" {
		t.Fatalf("plain volume fingerprint changed: %s", plain)
	}
	a := snapshotHandle{Endpoint: "Q.example", RESTPort: "8000", SnapshotID: "5", SourceDirectory: "file-1", NameSuffix: snapshotNameSuffix("a")}
	opts.ContentSource = a.sourceSpec()
	withA, _ := volumeSpecFingerprint(opts)
	legacy := a
	legacy.SourceFSPath, legacy.Endpoint = "/k8s-volumes/nfs/vol", "q.example"
	opts.ContentSource = legacy.sourceSpec()
	withLegacy, _ := volumeSpecFingerprint(opts)
	b := a
	b.SnapshotID = "6"
	opts.ContentSource = b.sourceSpec()
	withB, _ := volumeSpecFingerprint(opts)
	if withA == plain || withA == withB || withA != withLegacy {
		t.Fatalf("source binding: plain=%s a=%s legacy=%s b=%s", plain, withA, withLegacy, withB)
	}
}

func TestRestoreCopyFailureKeepsDestination(t *testing.T) {
	for _, deleteData := range []string{"true", "false"} {
		t.Run("deleteData="+deleteData, func(t *testing.T) {
			d, backend, snapID := restoreFixture(t)
			params := map[string]string{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "deleteData": deleteData}
			backend.copyErr = &qumulo.APIError{StatusCode: 500, Description: "copy exploded"}
			_, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, params))
			if status.Code(err) != codes.Unavailable {
				t.Fatalf("code=%s err=%v", status.Code(err), err)
			}
			if !backend.restorePending {
				t.Fatal("pending claim was not preserved")
			}
			assertNoDestinationDeletion(t, backend)
			backend.copyErr = nil
			if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, params)); err != nil {
				t.Fatalf("retry: %v", err)
			}
			if backend.restoreCallCount() != 2 || backend.restorePending || backend.completed != 1 {
				t.Fatalf("calls=%d pending=%v completed=%d", backend.restoreCallCount(), backend.restorePending, backend.completed)
			}
			assertNoDestinationDeletion(t, backend)
		})
	}
}

type failingQuotaBackend struct{ *fakeBackend }

func (b failingQuotaBackend) EnsureQuota(context.Context, string, int64) (int64, error) {
	return 0, &qumulo.APIError{StatusCode: 500, Description: "quota service unavailable"}
}

func TestRestoreQuotaFailuresKeepDestination(t *testing.T) {
	for _, deleteData := range []string{"true", "false"} {
		t.Run("deleteData="+deleteData, func(t *testing.T) {
			d, backend, snapID := restoreFixture(t)
			params := map[string]string{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "deleteData": deleteData}
			d.connector = storageBackendConnector{backend: failingQuotaBackend{backend}}
			if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, params)); status.Code(err) != codes.Unavailable {
				t.Fatalf("quota setup failure: %v", err)
			}
			assertNoDestinationDeletion(t, backend)
			d.connector = fakeConnector{backend: backend}
			// Quota exhaustion while copying is a retryable copy failure.
			backend.copyErr = &qumulo.APIError{StatusCode: 507, ErrorClass: "fs_quota_exceeded_error"}
			if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, params)); err == nil {
				t.Fatal("expected quota exhaustion")
			}
			if !backend.restorePending {
				t.Fatal("pending claim was not preserved")
			}
			assertNoDestinationDeletion(t, backend)
		})
	}
}

func TestRestoreUndersizedCapacityRejectedBeforeMutation(t *testing.T) {
	d, backend, snapID := restoreFixture(t)
	backend.directory = ""
	backend.snapshotUsage = 2 << 30
	_, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil))
	if status.Code(err) != codes.OutOfRange {
		t.Fatalf("code=%s err=%v", status.Code(err), err)
	}
	if backend.directory != "" || backend.spec != "" || backend.restoreCallCount() != 0 {
		t.Fatalf("undersized restore mutated the backend: dir=%q spec=%q", backend.directory, backend.spec)
	}
}

func TestRestoreSourceValidationErrors(t *testing.T) {
	t.Run("in_delete", func(t *testing.T) {
		d, backend, snapID := restoreFixture(t)
		backend.snapshots[0].InDelete = true
		if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); status.Code(err) != codes.NotFound {
			t.Fatalf("code=%s err=%v", status.Code(err), err)
		}
		if backend.spec != "" {
			t.Fatal("claim created for a deleting snapshot")
		}
	})
	t.Run("identity mismatch", func(t *testing.T) {
		d, backend, snapID := restoreFixture(t)
		backend.snapshots[0].SourceFileID = "elsewhere"
		if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("code=%s err=%v", status.Code(err), err)
		}
	})
	t.Run("missing", func(t *testing.T) {
		d, backend, snapID := restoreFixture(t)
		backend.snapshots = nil
		if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); status.Code(err) != codes.NotFound {
			t.Fatalf("code=%s err=%v", status.Code(err), err)
		}
	})
	t.Run("tampered", func(t *testing.T) {
		d, _, snapID := restoreFixture(t)
		tampered := snapID[:len(snapID)-2] + "zz"
		if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", tampered, nil)); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("code=%s err=%v", status.Code(err), err)
		}
	})
}

func TestRestorePermanentFailureCleansOnlyPendingStagingWithDeleteData(t *testing.T) {
	for _, deleteData := range []bool{true, false} {
		t.Run(fmt.Sprintf("deleteData=%v", deleteData), func(t *testing.T) {
			d, backend, snapID := restoreFixture(t)
			params := map[string]string{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "deleteData": fmt.Sprint(deleteData)}
			backend.copyErr = fmt.Errorf("%w: /data/link is a symlink", errRestoreUnsupported)
			_, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, params))
			if status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("code=%s err=%v", status.Code(err), err)
			}
			if !deleteData {
				assertNoDestinationDeletion(t, backend)
				return
			}
			if backend.cleanupPrepared == "" || backend.treeDelete != "file-1" || backend.deletedRef == "" {
				t.Fatalf("pending staging was not cleaned: prepared=%q tree=%q resource=%q", backend.cleanupPrepared, backend.treeDelete, backend.deletedRef)
			}
		})
	}
}

func TestRestoreSourceDeletedWhilePendingCleansStaging(t *testing.T) {
	d, backend, snapID := restoreFixture(t)
	backend.copyErr = &qumulo.APIError{StatusCode: 500}
	if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); err == nil {
		t.Fatal("expected transient failure")
	}
	assertNoDestinationDeletion(t, backend)
	backend.copyErr = nil
	backend.snapshots = nil
	if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); status.Code(err) != codes.NotFound {
		t.Fatalf("code=%s err=%v", status.Code(err), err)
	}
	if backend.cleanupPrepared == "" || backend.treeDelete == "" {
		t.Fatal("unrecoverable pending staging was not cleaned")
	}
}

func TestAbandonRestoreNeverDeletesPublishedOrUnclaimedTarget(t *testing.T) {
	d, backend, snapID := restoreFixture(t)
	if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); err != nil {
		t.Fatal(err)
	}
	h := volumeHandle{Protocol: protocolNFS, ResourceID: backend.resource.ID, DirectoryID: "file-1", FSPath: "/k8s-volumes/nfs/x"}
	// Even with the state the last owner held, a published claim is refused.
	d.abandonRestore(context.Background(), backend, h, volumeOptions{DeleteData: true}, restoreClaimState{Owner: d.restoreOwnerToken(), Lease: 1}, errRestoreUnsupported)
	assertNoDestinationDeletion(t, backend)

	// A pending claim owned by another replica is refused too.
	owned := restoreClaimState{Owner: d.restoreOwnerToken(), Lease: 7}
	backend.restorePending, backend.restoreOwner, backend.restoreLease = true, "0123456789abcdef", 7
	d.abandonRestore(context.Background(), backend, h, volumeOptions{DeleteData: true}, owned, errRestoreUnsupported)
	assertNoDestinationDeletion(t, backend)

	// A tree-delete failure keeps the deletion marker: the resource (and its
	// marker) is not deleted afterwards.
	backend.restoreOwner = owned.Owner
	failing := &treeDeleteFailBackend{fakeBackend: backend}
	d.abandonRestore(context.Background(), failing, h, volumeOptions{DeleteData: true}, owned, errRestoreUnsupported)
	if backend.cleanupPrepared == "" || backend.deletedRef != "" {
		t.Fatalf("recovery marker discarded after failed tree delete: resource=%q", backend.deletedRef)
	}
}

type treeDeleteFailBackend struct{ *fakeBackend }

func (b *treeDeleteFailBackend) TreeDelete(context.Context, string) error {
	return &qumulo.APIError{StatusCode: 500}
}

func TestRestorePublishFailureRetriesWithoutRecopy(t *testing.T) {
	d, backend, snapID := restoreFixture(t)
	backend.completeErr = &qumulo.APIError{StatusCode: 503}
	if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); status.Code(err) != codes.Unavailable {
		t.Fatalf("publish failure: %v", err)
	}
	backend.completeErr = nil
	if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); err != nil {
		t.Fatal(err)
	}
	if backend.restoreCallCount() != 1 || backend.completed != 1 {
		t.Fatalf("calls=%d completed=%d", backend.restoreCallCount(), backend.completed)
	}
	assertNoDestinationDeletion(t, backend)
}

func TestRestoreRequestCarriesBoundIdentityAndCapacity(t *testing.T) {
	d, backend, snapID := restoreFixture(t)
	if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); err != nil {
		t.Fatal(err)
	}
	got := backend.restoreRequests[0]
	if got.SnapshotID != "1" || got.SourceDirectoryID != "file-1" || got.DestinationID != "file-1" || got.CapacityLimit != 1<<30 || !strings.HasPrefix(got.DestinationPath, "/k8s-volumes/nfs/") {
		t.Fatalf("restore request %+v", got)
	}
}

func TestPlainCreateRejectsUnfinishedRestoreClaim(t *testing.T) {
	d, backend, _ := restoreFixture(t)
	opts := volumeOptions{RestorePending: true}
	if err := applyClaimState(&opts, "dir-1"+restoreClaimPendingSuffix); !errors.Is(err, errVolumeConflict) {
		t.Fatalf("plain request adopted a pending restore: %v", err)
	}
	opts.ContentSource = &contentSourceSpec{Kind: "snapshot"}
	if err := applyClaimState(&opts, "dir-1"+restoreClaimPendingSuffix); err != nil || !opts.RestorePending || opts.OriginalDirectoryID != "dir-1" {
		t.Fatalf("pending state: %+v err=%v", opts, err)
	}
	if err := applyClaimState(&opts, "dir-1; restore=weird"); !errors.Is(err, errVolumeConflict) {
		t.Fatalf("unknown claim state adopted: %v", err)
	}
	if err := applyClaimState(&opts, "dir-1"); err != nil || opts.RestorePending {
		t.Fatalf("published state: %+v err=%v", opts, err)
	}
	_ = d
	_ = backend
}

// --- ListSnapshots ---

func listSnapshotsFixture(t *testing.T) (*Driver, *fakeBackend, Config, string, string, string) {
	t.Helper()
	d, backend, cfg := snapshotTestDriver(t)
	volID := createTestVolume(t, d)
	s1 := createTestSnapshot(t, d, "snap-1", volID)
	s2 := createTestSnapshot(t, d, "snap-2", volID)
	return d, backend, cfg, volID, s1, s2
}

func TestListSnapshotsRequiresSnapshotsEnabled(t *testing.T) {
	d, _, _, _, _, _ := listSnapshotsFixture(t)
	d.cfg.SnapshotsEnabled = false
	if _, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("disabled: code=%s err=%v", status.Code(err), err)
	}
}

func TestListSnapshotsAll(t *testing.T) {
	d, backend, _, volID, s1, s2 := listSnapshotsFixture(t)
	// Foreign, legacy-format, deleting and invalid-timestamp snapshots are
	// never listed.
	backend.snapshots = append(backend.snapshots,
		fakeSnapshot(90, "file-1", "manual-backup"),
		fakeSnapshot(91, "file-1", "csi-0123456789abcdef"),
	)
	deleting := fakeSnapshot(92, "file-1", snapshotNameSuffix("snap-3"))
	deleting.InDelete = true
	backend.snapshots = append(backend.snapshots, deleting)
	badTime := fakeSnapshot(93, "file-1", snapshotNameSuffix("snap-4"))
	badTime.Timestamp = "not-a-time"
	backend.snapshots = append(backend.snapshots, badTime)

	resp, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	entries := resp.GetEntries()
	if len(entries) != 2 || entries[0].GetSnapshot().GetSnapshotId() != s1 || entries[1].GetSnapshot().GetSnapshotId() != s2 {
		t.Fatalf("unfiltered list: %v", entries)
	}
	for _, entry := range entries {
		snap := entry.GetSnapshot()
		if !snap.GetReadyToUse() || snap.GetCreationTime() == nil || snap.GetSizeBytes() != 0 {
			t.Fatalf("incomplete entry: %#v", snap)
		}
		if snap.GetSourceVolumeId() != volID {
			t.Fatalf("unfiltered entry source_volume_id=%q, want %q", snap.GetSourceVolumeId(), volID)
		}
	}
}

func TestListSnapshotsFilterBySourceVolume(t *testing.T) {
	d, _, cfg, volID, s1, s2 := listSnapshotsFixture(t)
	resp, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{SourceVolumeId: volID})
	if err != nil {
		t.Fatal(err)
	}
	entries := resp.GetEntries()
	if len(entries) != 2 {
		t.Fatalf("entries=%d, want 2", len(entries))
	}
	for i, want := range []string{s1, s2} {
		snap := entries[i].GetSnapshot()
		if snap.GetSnapshotId() != want || snap.GetSourceVolumeId() != volID {
			t.Fatalf("entry %d: id=%q source=%q, want id=%q source=%q", i, snap.GetSnapshotId(), snap.GetSourceVolumeId(), want, volID)
		}
		h, err := decodeSnapshotHandle(snap.GetSnapshotId(), cfg)
		if err != nil || h.SourceDirectory != "file-1" {
			t.Fatalf("entry %d decoded %+v err=%v", i, h, err)
		}
	}
}

func TestListSnapshotsFilterBySnapshotID(t *testing.T) {
	d, _, _, volID, _, s2 := listSnapshotsFixture(t)
	for _, req := range []*csi.ListSnapshotsRequest{
		{SnapshotId: s2},
		{SnapshotId: s2, SourceVolumeId: volID},
	} {
		resp, err := d.ListSnapshots(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		entries := resp.GetEntries()
		if len(entries) != 1 {
			t.Fatalf("%+v: entries=%d, want 1", req, len(entries))
		}
		snap := entries[0].GetSnapshot()
		if snap.GetSnapshotId() != s2 || !snap.GetReadyToUse() || snap.GetCreationTime() == nil {
			t.Fatalf("%+v: unexpected entry %#v", req, snap)
		}
		if snap.GetSourceVolumeId() != volID {
			t.Fatalf("%+v: source=%q, want %q", req, snap.GetSourceVolumeId(), volID)
		}
	}
}

func TestListSnapshotsNotFoundAndInvalidFiltersAreEmpty(t *testing.T) {
	d, backend, cfg, _, s1, _ := listSnapshotsFixture(t)
	missing, err := (snapshotHandle{
		Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, SnapshotID: "999",
		SourceDirectory: "file-1", NameSuffix: snapshotNameSuffix("missing"),
	}).encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	otherVolume := volumeHandle{
		Protocol: protocolNFS, Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, Server: cfg.DataServer,
		FSPath: "/k8s-volumes/nfs/other", DirectoryID: "file-2", ResourceID: "nfs-2",
		ResourceName: "/k8s/other", SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1", BoundDirectory: true,
	}
	otherID, err := otherVolume.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, req := range map[string]*csi.ListSnapshotsRequest{
		"missing snapshot":         {SnapshotId: missing},
		"tampered snapshot":        {SnapshotId: s1[:len(s1)-2] + "zz"},
		"malformed snapshot":       {SnapshotId: "does-not-exist"},
		"forged source volume":     {SourceVolumeId: "qv1:forged.sig"},
		"mismatched source volume": {SnapshotId: s1, SourceVolumeId: otherID},
	} {
		resp, err := d.ListSnapshots(context.Background(), req)
		if err != nil || len(resp.GetEntries()) != 0 {
			t.Fatalf("%s: entries=%v err=%v", name, resp.GetEntries(), err)
		}
	}
	// A snapshot that disappeared after being listed is simply absent.
	backend.snapshots = backend.snapshots[1:]
	resp, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{SnapshotId: s1})
	if err != nil || len(resp.GetEntries()) != 0 {
		t.Fatalf("deleted snapshot: entries=%v err=%v", resp.GetEntries(), err)
	}
}

func TestListSnapshotsPagination(t *testing.T) {
	d, _, _, volID, s1, s2 := listSnapshotsFixture(t)
	s3 := createTestSnapshot(t, d, "snap-3", volID)

	page1, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{MaxEntries: 1})
	if err != nil || len(page1.GetEntries()) != 1 || page1.GetEntries()[0].GetSnapshot().GetSnapshotId() != s1 || page1.GetNextToken() == "" {
		t.Fatalf("page 1: %v err=%v", page1, err)
	}
	page2, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{MaxEntries: 1, StartingToken: page1.GetNextToken()})
	if err != nil || len(page2.GetEntries()) != 1 || page2.GetEntries()[0].GetSnapshot().GetSnapshotId() != s2 || page2.GetNextToken() == "" {
		t.Fatalf("page 2: %v err=%v", page2, err)
	}
	page3, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{MaxEntries: 1, StartingToken: page2.GetNextToken()})
	if err != nil || len(page3.GetEntries()) != 1 || page3.GetEntries()[0].GetSnapshot().GetSnapshotId() != s3 || page3.GetNextToken() != "" {
		t.Fatalf("page 3: %v err=%v", page3, err)
	}
	all, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{MaxEntries: 10})
	if err != nil || len(all.GetEntries()) != 3 || all.GetNextToken() != "" {
		t.Fatalf("single page: %v err=%v", all, err)
	}
	for _, token := range []string{"bogus", "0", "-1"} {
		if _, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{StartingToken: token}); status.Code(err) != codes.Aborted {
			t.Fatalf("token %q: code=%s err=%v", token, status.Code(err), err)
		}
	}
	if _, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{MaxEntries: -1}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("negative max entries: %v", err)
	}
}

func TestListSnapshotsOmitsUnpublishedAndCompensatingSnapshots(t *testing.T) {
	d, backend, cfg, volID, s1, s2 := listSnapshotsFixture(t)
	handleFor := func(snap *qumulo.Snapshot) string {
		t.Helper()
		id, err := snapshotHandle{
			Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, SnapshotID: snap.IDString(),
			SourceDirectory: snap.SourceFileID, NameSuffix: snap.NameSuffix(),
		}.encode(cfg.HandleKey)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	// A driver-shaped name alone is not publication proof.
	unpublished := fakeSnapshot(3, "file-1", snapshotNameSuffix("unpublished"))
	backend.snapshots = append(backend.snapshots, unpublished)
	// A compensating deletion decision is a directory, not a published record.
	compensating := fakeSnapshot(4, "file-1", snapshotNameSuffix("compensating"))
	backend.snapshots = append(backend.snapshots, compensating)
	backend.restoreMu.Lock()
	if backend.snapshotDecisions == nil {
		backend.snapshotDecisions = make(map[string]bool)
	}
	backend.snapshotDecisions[compensating.IDString()] = true
	backend.restoreMu.Unlock()
	// A record that names another directory is not valid publication proof.
	forged := fakeSnapshot(5, "file-1", snapshotNameSuffix("forged"))
	backend.snapshots = append(backend.snapshots, forged)
	fakeSnapshotPublications.Store(fakeSnapshotPublicationKey{backend: backend, snapshotID: forged.IDString()}, snapshotPublication{
		Version: snapshotPublicationSchema, SnapshotID: forged.IDString(), SourceDirectoryID: forged.SourceFileID,
		NameSuffix: forged.NameSuffix(), SourceVolumeID: "qv1:forged.signature",
	})

	for name, req := range map[string]*csi.ListSnapshotsRequest{
		"unfiltered":   {},
		"by source":    {SourceVolumeId: volID},
		"by id":        {SnapshotId: s2},
		"by id+source": {SnapshotId: s2, SourceVolumeId: volID},
	} {
		resp, err := d.ListSnapshots(context.Background(), req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		entries := resp.GetEntries()
		if name == "by id" || name == "by id+source" {
			if len(entries) != 1 || entries[0].GetSnapshot().GetSnapshotId() != s2 ||
				entries[0].GetSnapshot().GetSourceVolumeId() != volID {
				t.Fatalf("%s: entries=%v", name, entries)
			}
			continue
		}
		if len(entries) != 2 || entries[0].GetSnapshot().GetSnapshotId() != s1 ||
			entries[1].GetSnapshot().GetSnapshotId() != s2 {
			t.Fatalf("%s: entries=%v", name, entries)
		}
		for _, entry := range entries {
			if entry.GetSnapshot().GetSourceVolumeId() != volID {
				t.Fatalf("%s: source_volume_id=%q, want %q", name, entry.GetSnapshot().GetSourceVolumeId(), volID)
			}
		}
	}
	for name, snap := range map[string]*qumulo.Snapshot{
		"unpublished":  unpublished,
		"compensating": compensating,
		"forged":       forged,
	} {
		resp, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{SnapshotId: handleFor(snap)})
		if err != nil || len(resp.GetEntries()) != 0 {
			t.Fatalf("%s snapshot ID-only query: entries=%v err=%v", name, resp.GetEntries(), err)
		}
		resp, err = d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{SourceVolumeId: volID})
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range resp.GetEntries() {
			if entry.GetSnapshot().GetSnapshotId() == handleFor(snap) {
				t.Fatalf("%s snapshot was listed by source filter", name)
			}
		}
	}
}

func TestListSnapshotsPaginationSkipsUnpublishedAndFiltersBySource(t *testing.T) {
	d, backend, cfg := snapshotTestDriver(t)
	volA := createTestVolume(t, d)
	s1 := createTestSnapshot(t, d, "snap-1", volA)
	// Interleave a valid-looking unpublished snapshot between published IDs.
	unpublished := fakeSnapshot(2, "file-1", snapshotNameSuffix("hidden"))
	backend.snapshots = append(backend.snapshots, unpublished)
	backend.snapshotSeq = 2
	s2 := createTestSnapshot(t, d, "snap-2", volA)
	s3 := createTestSnapshot(t, d, "snap-3", volA)

	hA, err := decodeVolumeHandle(volA, cfg)
	if err != nil {
		t.Fatal(err)
	}
	hB := hA
	hB.DirectoryID, hB.FSPath = "file-2", "/k8s-volumes/nfs/other"
	hB.ResourceID, hB.ResourceName = "nfs-2", "/k8s/other"
	volB, err := hB.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	sB := createTestSnapshot(t, d, "snap-b", volB)

	page1, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{SourceVolumeId: volA, MaxEntries: 1})
	if err != nil || len(page1.GetEntries()) != 1 || page1.GetEntries()[0].GetSnapshot().GetSnapshotId() != s1 ||
		page1.GetNextToken() != "1" {
		t.Fatalf("filtered page 1: %v err=%v", page1, err)
	}
	page2, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{SourceVolumeId: volA, MaxEntries: 1, StartingToken: page1.GetNextToken()})
	if err != nil || len(page2.GetEntries()) != 1 || page2.GetEntries()[0].GetSnapshot().GetSnapshotId() != s2 ||
		page2.GetNextToken() != "3" {
		t.Fatalf("filtered page 2: %v err=%v", page2, err)
	}
	page3, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{SourceVolumeId: volA, MaxEntries: 1, StartingToken: page2.GetNextToken()})
	if err != nil || len(page3.GetEntries()) != 1 || page3.GetEntries()[0].GetSnapshot().GetSnapshotId() != s3 ||
		page3.GetNextToken() != "" {
		t.Fatalf("filtered page 3: %v err=%v", page3, err)
	}
	filteredB, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{SourceVolumeId: volB})
	if err != nil || len(filteredB.GetEntries()) != 1 {
		t.Fatalf("source B: %v err=%v", filteredB, err)
	}
	if snap := filteredB.GetEntries()[0].GetSnapshot(); snap.GetSnapshotId() != sB || snap.GetSourceVolumeId() != volB {
		t.Fatalf("source B entry: %#v", snap)
	}
	all, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{MaxEntries: 10})
	if err != nil || len(all.GetEntries()) != 4 {
		t.Fatalf("all published: %v err=%v", all, err)
	}
	for _, entry := range all.GetEntries() {
		if entry.GetSnapshot().GetSourceVolumeId() == "" {
			t.Fatalf("unfiltered entry missing source_volume_id: %#v", entry.GetSnapshot())
		}
	}
}

func TestListSnapshotsQumuloBackendRequiresCommittedPublicationRecord(t *testing.T) {
	f := newSharedFake(t)
	d := f.replica()
	src, err := f.create(d, "pvc-src", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	srcHandle := src.GetVolume().GetVolumeId()
	srcVolume, err := decodeVolumeHandle(srcHandle, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	published := f.snapshot(d, "snap-1", srcHandle)
	// A snapshot created directly in Core has the right name shape but no
	// durable publication decision record.
	if _, err := f.conn.CreateSnapshot(context.Background(), srcVolume.DirectoryID, snapshotNameSuffix("unpublished")); err != nil {
		t.Fatal(err)
	}
	resp, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{Secrets: f.secrets})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.GetEntries()) != 1 {
		t.Fatalf("entries=%v, want only the published snapshot", resp.GetEntries())
	}
	entry := resp.GetEntries()[0].GetSnapshot()
	if entry.GetSnapshotId() != published || entry.GetSourceVolumeId() != srcHandle {
		t.Fatalf("published entry: %#v", entry)
	}
	byID, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{SnapshotId: published, Secrets: f.secrets})
	if err != nil || len(byID.GetEntries()) != 1 || byID.GetEntries()[0].GetSnapshot().GetSourceVolumeId() != srcHandle {
		t.Fatalf("SnapshotId-only query: %v err=%v", byID, err)
	}
}

func TestListSnapshotsBackendFailureIsNotAnEmptyList(t *testing.T) {
	d, backend, _, _, _, _ := listSnapshotsFixture(t)
	backend.snapshotListErr = &qumulo.APIError{StatusCode: 503}
	if _, err := d.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("failed listing reported as empty: code=%s err=%v", status.Code(err), err)
	}
}

type fakeSnapshotPublicationKey struct {
	backend    *fakeBackend
	snapshotID string
}

var fakeSnapshotPublications sync.Map

func (f *fakeBackend) SnapshotPublications(_ context.Context, snapshots []qumulo.Snapshot) (map[string]snapshotPublication, error) {
	out := make(map[string]snapshotPublication)
	for i := range snapshots {
		snap := &snapshots[i]
		value, ok := fakeSnapshotPublications.Load(fakeSnapshotPublicationKey{backend: f, snapshotID: snap.IDString()})
		if !ok {
			continue
		}
		pub, ok := value.(snapshotPublication)
		if !ok || pub.Version != snapshotPublicationSchema || pub.SnapshotID != snap.IDString() ||
			pub.SourceDirectoryID != snap.SourceFileID || pub.NameSuffix != snap.NameSuffix() ||
			strings.TrimSpace(pub.SourceVolumeID) == "" {
			continue
		}
		f.restoreMu.Lock()
		discarded := f.snapshotDecisions[snap.IDString()]
		f.restoreMu.Unlock()
		if discarded {
			continue
		}
		out[snap.IDString()] = pub
	}
	return out, nil
}

func (f *fakeBackend) RecordSnapshotPublication(_ context.Context, _ volumeHandle, snap *qumulo.Snapshot, sourceVolumeID string) error {
	if snap == nil || snap.ID <= 0 || strings.TrimSpace(sourceVolumeID) == "" {
		return errSnapshotIdentity
	}
	f.restoreMu.Lock()
	discarded := f.snapshotDecisions[snap.IDString()]
	f.restoreMu.Unlock()
	if discarded {
		return errSnapshotIdentity
	}
	fakeSnapshotPublications.Store(fakeSnapshotPublicationKey{backend: f, snapshotID: snap.IDString()}, snapshotPublication{
		Version:           snapshotPublicationSchema,
		SnapshotID:        snap.IDString(),
		SourceDirectoryID: snap.SourceFileID,
		NameSuffix:        snap.NameSuffix(),
		SourceVolumeID:    sourceVolumeID,
	})
	return nil
}

func (f *fakeBackend) DecideSnapshot(_ context.Context, _ volumeHandle, id string, discard bool) error {
	f.restoreMu.Lock()
	defer f.restoreMu.Unlock()
	if f.snapshotDecisions == nil {
		f.snapshotDecisions = make(map[string]bool)
	}
	if previous, ok := f.snapshotDecisions[id]; ok && (previous || discard) {
		return errSnapshotIdentity
	}
	f.snapshotDecisions[id] = discard
	return nil
}
