package csidriver

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestFileFenceStoreSharedCASAndPersistence(t *testing.T) {
	dir := t.TempDir()
	storeA, err := NewFileFenceStore(dir)
	if err != nil {
		t.Fatalf("NewFileFenceStore A: %v", err)
	}
	storeB, err := NewFileFenceStore(dir)
	if err != nil {
		t.Fatalf("NewFileFenceStore B: %v", err)
	}
	now := time.Date(2026, 8, 9, 10, 11, 12, 0, time.UTC)
	mgA := NewSnapshotFenceManagerWithOptions(storeA, SnapshotFenceManagerOptions{LeaseTTL: time.Minute, Now: func() time.Time { return now }})
	mgB := NewSnapshotFenceManagerWithOptions(storeB, SnapshotFenceManagerOptions{LeaseTTL: time.Minute, Now: func() time.Time { return now }})
	ctx := context.Background()

	res, err := mgA.ReserveSnapshotName(ctx, "snap-a", "dir-1", "owner-a")
	if err != nil {
		t.Fatalf("ReserveSnapshotName A: %v", err)
	}
	if _, err := mgB.ReserveSnapshotName(ctx, "snap-a", "dir-1", "owner-b"); !errors.Is(err, ErrSnapshotInProgress) {
		t.Fatalf("second replica reservation error = %v, want ErrSnapshotInProgress", err)
	}
	if err := mgA.FinalizeReservation(ctx, "snap-a", res.OwnerID, "123"); err != nil {
		t.Fatalf("FinalizeReservation: %v", err)
	}
	gotB, ok, err := mgB.GetReservation(ctx, "snap-a")
	if err != nil || !ok || gotB.SnapshotID != "123" {
		t.Fatalf("replica B reservation = %+v ok=%v err=%v", gotB, ok, err)
	}
	snaps, err := storeB.ListVolumeSnapshots(ctx, "", "dir-1")
	if err != nil || len(snaps) != 1 || snaps[0].ID != 123 {
		t.Fatalf("ListVolumeSnapshots = %+v err=%v", snaps, err)
	}
	if err := mgB.AcquireSnapshotFence(ctx, "dir-1", "holder-b"); err != nil {
		t.Fatalf("AcquireSnapshotFence: %v", err)
	}
	if err := mgA.BeginVolumeDeletion(ctx, "dir-1", "delete-a"); !errors.Is(err, ErrVolumeSnapshotInProgress) {
		t.Fatalf("BeginVolumeDeletion with snapshot fence = %v, want ErrVolumeSnapshotInProgress", err)
	}

	// A fresh store instance after "restart" still sees the durable records.
	storeC, err := NewFileFenceStore(dir)
	if err != nil {
		t.Fatalf("NewFileFenceStore C: %v", err)
	}
	raw, found, err := storeC.Read(ctx, snapshotReservationKey("", "snap-a"))
	if err != nil || !found {
		t.Fatalf("Read persisted reservation found=%v err=%v", found, err)
	}
	var persisted SnapshotReservation
	if err := json.Unmarshal(raw, &persisted); err != nil || persisted.SnapshotID != "123" {
		t.Fatalf("persisted reservation = %+v err=%v", persisted, err)
	}

	// Concurrent CAS on one key must let exactly one writer win.
	if err := storeC.CreateExclusive(ctx, "cas-key", []byte("v1")); err != nil {
		t.Fatalf("CreateExclusive: %v", err)
	}
	if err := storeA.CreateExclusive(ctx, "cas-key", []byte("v2")); !errors.Is(err, ErrFenceAlreadyExists) {
		t.Fatalf("duplicate CreateExclusive = %v, want ErrFenceAlreadyExists", err)
	}
	if err := storeA.UpdateIfMatch(ctx, "cas-key", []byte("wrong"), []byte("v2")); !errors.Is(err, ErrFenceCASConflict) {
		t.Fatalf("stale UpdateIfMatch = %v, want ErrFenceCASConflict", err)
	}
	if err := storeA.UpdateIfMatch(ctx, "cas-key", []byte("v1"), []byte("v2")); err != nil {
		t.Fatalf("UpdateIfMatch: %v", err)
	}
	if err := storeB.UpdateIfMatch(ctx, "cas-key", []byte("v1"), []byte("v3")); !errors.Is(err, ErrFenceCASConflict) {
		t.Fatalf("cross-instance stale UpdateIfMatch = %v, want ErrFenceCASConflict", err)
	}
}

func TestSnapshotFenceManagerRefusesUnmarkedMemoryStore(t *testing.T) {
	store := NewMemoryFenceStore()
	mgr := NewSnapshotFenceManager(store)
	if _, err := mgr.ReserveSnapshotName(context.Background(), "snap", "dir", "owner"); err == nil {
		t.Fatal("SnapshotFenceManager accepted an unmarked in-memory store")
	}
	// Explicitly test-marked stores remain usable.
	mgr = NewSnapshotFenceManager(NewTestMemoryFenceStore())
	if _, err := mgr.ReserveSnapshotName(context.Background(), "snap", "dir", "owner"); err != nil {
		t.Fatalf("test-marked memory store rejected: %v", err)
	}
}

func TestFileCheckpointStoreSharedCASAndPersistence(t *testing.T) {
	dir := t.TempDir()
	storeA, err := NewFileCheckpointStore(dir)
	if err != nil {
		t.Fatalf("NewFileCheckpointStore A: %v", err)
	}
	storeB, err := NewFileCheckpointStore(dir)
	if err != nil {
		t.Fatalf("NewFileCheckpointStore B: %v", err)
	}
	ctx := context.Background()
	cp := &RestoreCheckpoint{
		RestoreID: "restore-1", SnapshotID: "snap-1", SourceDirID: "src",
		DestDirID: "dst", VerifyMode: VerifyModeChecksum,
		CompletedFiles: map[string]string{"src-1": "dst-1"},
		UpdatedAt:      time.Now().UTC(),
	}
	if err := storeA.SaveCheckpoint(ctx, cp); err != nil {
		t.Fatalf("SaveCheckpoint create: %v", err)
	}
	if cp.Generation == "" || cp.Revision != 1 {
		t.Fatalf("create assigned generation=%q revision=%d", cp.Generation, cp.Revision)
	}
	loadedB, err := storeB.LoadCheckpoint(ctx, "restore-1")
	if err != nil || loadedB == nil || loadedB.Revision != 1 || loadedB.CompletedFiles["src-1"] != "dst-1" {
		t.Fatalf("replica B load = %+v err=%v", loadedB, err)
	}
	// Concurrent update using the same revision: exactly one succeeds.
	nextA := cloneRestoreCheckpoint(loadedB)
	nextA.CompletedFiles["src-1"] = "dst-a"
	nextB := cloneRestoreCheckpoint(loadedB)
	nextB.CompletedFiles["src-1"] = "dst-b"
	if err := storeA.SaveCheckpoint(ctx, nextA); err != nil {
		t.Fatalf("storeA update: %v", err)
	}
	if err := storeB.SaveCheckpoint(ctx, nextB); !errors.Is(err, ErrCheckpointConflict) {
		t.Fatalf("storeB stale update = %v, want ErrCheckpointConflict", err)
	}
	// Recreate instance after restart.
	storeC, err := NewFileCheckpointStore(dir)
	if err != nil {
		t.Fatalf("NewFileCheckpointStore C: %v", err)
	}
	loadedC, err := storeC.LoadCheckpoint(ctx, "restore-1")
	if err != nil || loadedC == nil || loadedC.Revision != 2 || loadedC.CompletedFiles["src-1"] != "dst-a" {
		t.Fatalf("restart load = %+v err=%v", loadedC, err)
	}
	if err := storeC.DeleteCheckpoint(ctx, "restore-1", loadedC.Generation, loadedC.Revision+1); !errors.Is(err, ErrCheckpointConflict) {
		t.Fatalf("stale guarded delete = %v, want ErrCheckpointConflict", err)
	}
	if err := storeC.DeleteCheckpoint(ctx, "restore-1", loadedC.Generation, loadedC.Revision); err != nil {
		t.Fatalf("guarded delete: %v", err)
	}
	if got, err := storeA.LoadCheckpoint(ctx, "restore-1"); err != nil || got != nil {
		t.Fatalf("load after delete = %+v err=%v", got, err)
	}
}

func TestCheckpointEngineRefusesUnmarkedMemoryStore(t *testing.T) {
	store := NewMemoryCheckpointStore()
	engine := NewCheckpointedRestoreEngine(store, newCheckpointTestFS(), CheckpointedRestoreConfig{})
	if engine.Store != nil {
		t.Fatal("engine accepted an unmarked in-memory checkpoint store")
	}
	if _, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{}); err == nil {
		t.Fatal("engine with refused store succeeded")
	}
}
