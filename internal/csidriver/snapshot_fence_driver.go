package csidriver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

type snapshotFenceBackendKey struct{}

func withSnapshotFenceBackend(ctx context.Context, backend storageBackend) context.Context {
	return context.WithValue(ctx, snapshotFenceBackendKey{}, backend)
}

// driverSnapshotFenceStore combines durable reservation state with the exact
// backend selected by the signed volume handle. The backend travels in the
// operation context so concurrent multi-array requests never share a mutable
// lister or credentials.
type driverSnapshotFenceStore struct {
	SnapshotFenceStore
}

func (s *driverSnapshotFenceStore) ListVolumeSnapshots(ctx context.Context, arrayID, dirID string) ([]qumulo.Snapshot, error) {
	stored, err := s.SnapshotFenceStore.ListVolumeSnapshots(ctx, arrayID, dirID)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]qumulo.Snapshot, len(stored))
	for _, snap := range stored {
		if snap.SourceFileID == dirID && strings.HasPrefix(snap.NameSuffix(), qumuloSnapshotPrefix) {
			byID[snap.IDString()] = snap
		}
	}
	backend, _ := ctx.Value(snapshotFenceBackendKey{}).(storageBackend)
	if backend == nil {
		return stored, nil
	}
	live, err := backend.ListSnapshots(ctx, dirID)
	if err != nil {
		return nil, err
	}
	for _, snap := range live {
		if snap.SourceFileID == dirID && strings.HasPrefix(snap.NameSuffix(), qumuloSnapshotPrefix) {
			byID[snap.IDString()] = snap
		}
	}
	out := make([]qumulo.Snapshot, 0, len(byID))
	for _, snap := range byID {
		out = append(out, snap)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func snapshotDeletionOwner(volumeID string) string {
	sum := sha256.Sum256([]byte(volumeID))
	return "delete-" + hex.EncodeToString(sum[:16])
}

type volumeDeletionFence struct {
	manager *SnapshotFenceManager
	dirID   string
	owner   string
	cancel  context.CancelFunc
	stop    chan struct{}
	done    chan struct{}

	mu       sync.Mutex
	renewErr error
}

// reconcileFinalizedReservations releases the finalized reservations on dirID
// whose snapshot the array no longer has. Each CSI sidecar elects its own
// leader, so one controller replica can create a snapshot and another delete
// it. With per-pod state (the chart default) the deleting replica cannot see
// the creator's record, and without this step the creator would refuse
// DeleteVolume until its pod was replaced.
//
// The array decides. Only its not-found answer for the exact snapshot ID
// releases a record. A snapshot that still exists, even one Core is already
// deleting, keeps it, and a failed lookup proves nothing and fails the call.
// Releasing a record never permits a deletion by itself: the live listings in
// CheckVolumeDeletionAllowed and deleteVolume still have to come back empty.
//
// fences must be the view of the array that backend talks to. Another array's
// not-found answer says nothing about this one's snapshots, even when the
// directory and snapshot IDs are the same.
func (d *Driver) reconcileFinalizedReservations(ctx context.Context, fences *SnapshotFenceManager, backend storageBackend, dirID string) error {
	reservations, err := fences.reservations(ctx)
	if err != nil {
		return FenceErrorToGRPC(err)
	}
	for _, reservation := range reservations {
		if reservation.OwnerID == "" || !reservation.finalizedFor(fences.arrayID, dirID) {
			continue
		}
		_, err = backend.GetSnapshot(ctx, reservation.SnapshotID)
		if err == nil {
			continue
		}
		if !isSnapshotNotFound(err) {
			return toGRPCError(fmt.Errorf("cannot prove reserved snapshot %s is gone: %w", reservation.SnapshotID, err))
		}
		if err := fences.ReleaseReservation(ctx, reservation.SnapshotName, reservation.OwnerID); err != nil {
			return FenceErrorToGRPC(err)
		}
		d.log.Info("released a stale snapshot reservation; the array no longer has the snapshot", "snapshot", reservation.SnapshotName, "id", reservation.SnapshotID, "directory", dirID, "array", fences.arrayID)
	}
	return nil
}

// beginVolumeDeletion takes the deletion fence and renews it for the whole
// operation. The fence arbitrates between controllers that share a fence
// store. With per-pod state that is a single replica, and the array checks in
// deleteVolume and createSnapshot are what order operations across replicas.
// The deterministic owner lets a retry or journal reconciler resume a
// non-terminal tree deletion instead of wedging it behind a fresh,
// unrecoverable owner token. backend must be connected to h's array.
func (d *Driver) beginVolumeDeletion(ctx context.Context, backend storageBackend, h volumeHandle, volumeID string) (context.Context, *volumeDeletionFence, error) {
	fences, dirID := d.snapshotFences.ForArray(h.ArrayID), h.DirectoryID
	if fences == nil {
		return ctx, nil, nil
	}
	ctx = withSnapshotFenceBackend(ctx, backend)
	owner := snapshotDeletionOwner(volumeID)
	if err := d.reconcileFinalizedReservations(ctx, fences, backend, dirID); err != nil {
		return ctx, nil, err
	}
	if err := fences.CheckVolumeDeletionAllowed(ctx, dirID, d.cfg.SnapshotsEnabled); err != nil {
		return ctx, nil, FenceErrorToGRPC(err)
	}
	if err := fences.BeginVolumeDeletion(ctx, dirID, owner); err != nil {
		return ctx, nil, FenceErrorToGRPC(err)
	}
	opCtx, cancel := context.WithCancel(ctx)
	fence := &volumeDeletionFence{
		manager: fences,
		dirID:   dirID,
		owner:   owner,
		cancel:  cancel,
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	go fence.heartbeat(opCtx)
	return opCtx, fence, nil
}

func (f *volumeDeletionFence) heartbeat(ctx context.Context) {
	defer close(f.done)
	interval := f.manager.ttl() / 3
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-f.stop:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		renewCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), interval+time.Second)
		err := f.manager.RenewVolumeDeletion(renewCtx, f.dirID, f.owner)
		cancel()
		if err != nil {
			f.mu.Lock()
			if f.renewErr == nil {
				f.renewErr = err
			}
			f.mu.Unlock()
			f.cancel()
			return
		}
	}
}

// finish stops renewal before completing the fence. An operation that never
// started tree deletion can release on any outcome. Once tree deletion starts,
// only its confirmed terminal result permits release; otherwise the durable
// claim remains active for the same-owner retry.
func (f *volumeDeletionFence) finish(treeDeleteStarted, treeDeleteTerminal bool) error {
	close(f.stop)
	f.cancel()
	<-f.done
	terminal := !treeDeleteStarted || treeDeleteTerminal
	completeCtx, cancel := context.WithTimeout(context.Background(), journalFinalizeTimeout)
	completeErr := f.manager.CompleteVolumeDeletion(completeCtx, f.dirID, f.owner, terminal)
	cancel()
	f.mu.Lock()
	renewErr := f.renewErr
	f.mu.Unlock()
	if renewErr != nil {
		return fmt.Errorf("%w: deletion fence renewal failed: %v", ErrFenceOwnershipLost, renewErr)
	}
	return completeErr
}
