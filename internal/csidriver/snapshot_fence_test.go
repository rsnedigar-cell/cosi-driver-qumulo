package csidriver

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// fenceFakeClock is a mutex-guarded controllable clock for lease tests.
type fenceFakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFenceFakeClock() *fenceFakeClock {
	return &fenceFakeClock{t: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)}
}

func (c *fenceFakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fenceFakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newFenceTestManager(store SnapshotFenceStore) *SnapshotFenceManager {
	return NewSnapshotFenceManagerWithOptions(store, SnapshotFenceManagerOptions{LeaseTTL: time.Minute})
}

func fenceMustNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func fenceMustErrIs(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("error = %v, want errors.Is(..., %v)", err, target)
	}
}

// failingListStore fails ListVolumeSnapshots to prove the deletion
// guard fails closed instead of treating the error as "no snapshots".
type failingListStore struct {
	*MemoryFenceStore
}

func (failingListStore) ListVolumeSnapshots(context.Context, string, string) ([]qumulo.Snapshot, error) {
	return nil, errors.New("core listing unavailable")
}

// TestReserveSnapshotNameConcurrentRace is the core exactly-one-winner
// proof: 10 goroutines racing one name produce exactly one reservation,
// everyone else gets the retryable in-progress error. After the winner
// finalizes, a second wave all observe the same finalized snapshot ID
// and mint nothing; a different source volume gets AlreadyExists.
func TestReserveSnapshotNameConcurrentRace(t *testing.T) {
	ctx := context.Background()
	store := NewTestMemoryFenceStore()
	mgr := newFenceTestManager(store)

	const racers = 10
	type outcome struct {
		res SnapshotReservation
		err error
	}
	runWave := func(wave string) []outcome {
		out := make([]outcome, racers)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				res, err := mgr.ReserveSnapshotName(ctx, "snap-race", "file-1", fmt.Sprintf("owner-%s-%d", wave, i))
				out[i] = outcome{res: res, err: err}
			}(i)
		}
		close(start)
		wg.Wait()
		return out
	}

	// Wave 1: nobody has finalized yet, so exactly one goroutine wins
	// the in-flight reservation and the rest see InProgress.
	wave1 := runWave("first")
	winner := SnapshotReservation{}
	wins := 0
	for i, o := range wave1 {
		switch {
		case o.err == nil:
			wins++
			winner = o.res
			if o.res.SnapshotID != "" {
				t.Fatalf("wave1[%d]: winner returned snapshot ID %q before finalizing", i, o.res.SnapshotID)
			}
		case errors.Is(o.err, ErrSnapshotInProgress):
		default:
			t.Fatalf("wave1[%d]: error = %v, want nil (winner) or ErrSnapshotInProgress", i, o.err)
		}
	}
	if wins != 1 {
		t.Fatalf("wave1: %d winners, want exactly 1", wins)
	}
	if winner.SnapshotSuffix != snapshotNameSuffix("snap-race") {
		t.Fatalf("winner suffix = %q, want %q", winner.SnapshotSuffix, snapshotNameSuffix("snap-race"))
	}
	if winner.CreatedAt.IsZero() || !winner.LeaseUntil.After(winner.CreatedAt) {
		t.Fatalf("winner lease not set: created=%v until=%v", winner.CreatedAt, winner.LeaseUntil)
	}
	records, err := store.ListPrefix(ctx, snapshotReservationKeyPrefix)
	fenceMustNoErr(t, err)
	if len(records) != 1 {
		t.Fatalf("stored reservations = %d, want exactly 1", len(records))
	}

	// A different source volume loses while the claim is in flight.
	_, err = mgr.ReserveSnapshotName(ctx, "snap-race", "file-2", "owner-other")
	fenceMustErrIs(t, err, ErrSnapshotNameConflict)
	if code := FenceErrorToGRPC(err); status.Code(code) != codes.AlreadyExists {
		t.Fatalf("conflict gRPC code = %s, want AlreadyExists", status.Code(code))
	}

	// The winner's own retry returns its in-flight reservation.
	again, err := mgr.ReserveSnapshotName(ctx, "snap-race", "file-1", winner.OwnerID)
	fenceMustNoErr(t, err)
	if again.OwnerID != winner.OwnerID || again.SnapshotID != "" {
		t.Fatalf("own retry = %+v, want in-flight reservation of %q", again, winner.OwnerID)
	}

	// Finalize, then wave 2: everyone on the same source gets the exact
	// same finalized snapshot ID and nobody mints a new claim.
	fenceMustNoErr(t, mgr.FinalizeReservation(ctx, "snap-race", winner.OwnerID, "42"))
	wave2 := runWave("second")
	for i, o := range wave2 {
		if o.err != nil {
			t.Fatalf("wave2[%d]: error = %v, want finalized reservation", i, o.err)
		}
		if o.res.SnapshotID != "42" {
			t.Fatalf("wave2[%d]: snapshot ID = %q, want exactly %q", i, o.res.SnapshotID, "42")
		}
		if o.res.OwnerID != winner.OwnerID {
			t.Fatalf("wave2[%d]: owner = %q, want original winner %q", i, o.res.OwnerID, winner.OwnerID)
		}
	}
	records, err = store.ListPrefix(ctx, snapshotReservationKeyPrefix)
	fenceMustNoErr(t, err)
	if len(records) != 1 {
		t.Fatalf("after wave2: stored reservations = %d, want exactly 1", len(records))
	}

	// Finalized also conflicts for a different source.
	_, err = mgr.ReserveSnapshotName(ctx, "snap-race", "file-2", "owner-other-2")
	fenceMustErrIs(t, err, ErrSnapshotNameConflict)
}

func TestExpiredReservationTakeoverViaCAS(t *testing.T) {
	ctx := context.Background()
	clock := newFenceFakeClock()
	mgr := NewSnapshotFenceManagerWithOptions(NewTestMemoryFenceStore(), SnapshotFenceManagerOptions{
		LeaseTTL: time.Minute,
		Now:      clock.now,
	})

	res, err := mgr.ReserveSnapshotName(ctx, "snap-exp", "file-1", "owner-a")
	fenceMustNoErr(t, err)
	if res.LeaseUntil != clock.now().Add(time.Minute) {
		t.Fatalf("lease until = %v, want %v", res.LeaseUntil, clock.now().Add(time.Minute))
	}

	// An active lease cannot be taken over, same source...
	_, err = mgr.ReserveSnapshotName(ctx, "snap-exp", "file-1", "owner-b")
	fenceMustErrIs(t, err, ErrSnapshotInProgress)
	// ...nor by another source.
	_, err = mgr.ReserveSnapshotName(ctx, "snap-exp", "file-2", "owner-b")
	fenceMustErrIs(t, err, ErrSnapshotNameConflict)

	// After the lease expires, CAS takeover hands the name to owner-b
	// with a fresh lease; the old owner can no longer finalize.
	clock.advance(2 * time.Minute)
	taken, err := mgr.ReserveSnapshotName(ctx, "snap-exp", "file-1", "owner-b")
	fenceMustNoErr(t, err)
	if taken.OwnerID != "owner-b" || taken.SnapshotID != "" {
		t.Fatalf("takeover = %+v, want owner-b in-flight reservation", taken)
	}
	if !taken.LeaseUntil.After(clock.now()) {
		t.Fatalf("takeover lease until %v is not in the future (now %v)", taken.LeaseUntil, clock.now())
	}
	fenceMustErrIs(t, mgr.FinalizeReservation(ctx, "snap-exp", "owner-a", "7"), ErrFenceOwnershipLost)
	fenceMustNoErr(t, mgr.FinalizeReservation(ctx, "snap-exp", "owner-b", "7"))
	final, err := mgr.ReserveSnapshotName(ctx, "snap-exp", "file-1", "owner-c")
	fenceMustNoErr(t, err)
	if final.SnapshotID != "7" {
		t.Fatalf("finalized reserve returned snapshot %q, want exactly %q", final.SnapshotID, "7")
	}

	// A finalized reservation is never taken over, even after its
	// original lease time passes.
	clock.advance(24 * time.Hour)
	final, err = mgr.ReserveSnapshotName(ctx, "snap-exp", "file-1", "owner-d")
	fenceMustNoErr(t, err)
	if final.SnapshotID != "7" {
		t.Fatalf("expired-lease finalized reserve returned %q, want %q", final.SnapshotID, "7")
	}
	_, err = mgr.ReserveSnapshotName(ctx, "snap-exp", "file-2", "owner-d")
	fenceMustErrIs(t, err, ErrSnapshotNameConflict)

	// Expired unfinalized claims are also reclaimable by a different
	// source (the previous attempt never produced a Core snapshot).
	_, err = mgr.ReserveSnapshotName(ctx, "snap-exp-2", "file-1", "owner-a")
	fenceMustNoErr(t, err)
	clock.advance(2 * time.Minute)
	cross, err := mgr.ReserveSnapshotName(ctx, "snap-exp-2", "file-2", "owner-b")
	fenceMustNoErr(t, err)
	if cross.SourceVolumeDirID != "file-2" || cross.OwnerID != "owner-b" {
		t.Fatalf("cross-source takeover = %+v, want file-2/owner-b", cross)
	}
	_, err = mgr.ReserveSnapshotName(ctx, "snap-exp-2", "file-1", "owner-a")
	fenceMustErrIs(t, err, ErrSnapshotNameConflict)
}

func TestExpiredReservationTakeoverRace(t *testing.T) {
	ctx := context.Background()
	clock := newFenceFakeClock()
	mgr := NewSnapshotFenceManagerWithOptions(NewTestMemoryFenceStore(), SnapshotFenceManagerOptions{
		LeaseTTL: time.Minute,
		Now:      clock.now,
	})
	_, err := mgr.ReserveSnapshotName(ctx, "snap-takeover-race", "file-1", "stale-owner")
	fenceMustNoErr(t, err)
	clock.advance(2 * time.Minute)

	const racers = 8
	var wins atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, err := mgr.ReserveSnapshotName(ctx, "snap-takeover-race", "file-1", fmt.Sprintf("contender-%d", i))
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, ErrSnapshotInProgress):
			default:
				t.Errorf("contender %d: error = %v, want nil or ErrSnapshotInProgress", i, err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if got := wins.Load(); got != 1 {
		t.Fatalf("takeover winners = %d, want exactly 1", got)
	}
}

func TestFinalizeAndReleaseReservation(t *testing.T) {
	ctx := context.Background()
	mgr := newFenceTestManager(NewTestMemoryFenceStore())

	_, err := mgr.ReserveSnapshotName(ctx, "snap-fr", "file-1", "owner-a")
	fenceMustNoErr(t, err)

	// Wrong owner cannot finalize or release.
	fenceMustErrIs(t, mgr.FinalizeReservation(ctx, "snap-fr", "owner-b", "9"), ErrFenceOwnershipLost)
	fenceMustErrIs(t, mgr.ReleaseReservation(ctx, "snap-fr", "owner-b"), ErrFenceOwnershipLost)
	// Empty snapshot ID is invalid.
	fenceMustErrIs(t, mgr.FinalizeReservation(ctx, "snap-fr", "owner-a", ""), ErrFenceInvalidArgument)
	// Unknown reservation cannot be finalized...
	fenceMustErrIs(t, mgr.FinalizeReservation(ctx, "snap-missing", "owner-a", "9"), ErrFenceNotFound)
	// ...but releasing an unknown name is an idempotent no-op.
	fenceMustNoErr(t, mgr.ReleaseReservation(ctx, "snap-missing", "owner-a"))

	fenceMustNoErr(t, mgr.FinalizeReservation(ctx, "snap-fr", "owner-a", "9"))
	// Idempotent finalize with the same ID; a different ID conflicts.
	fenceMustNoErr(t, mgr.FinalizeReservation(ctx, "snap-fr", "owner-a", "9"))
	fenceMustErrIs(t, mgr.FinalizeReservation(ctx, "snap-fr", "owner-a", "10"), ErrSnapshotNameConflict)

	got, found, err := mgr.GetReservation(ctx, "snap-fr")
	fenceMustNoErr(t, err)
	if !found || got.SnapshotID != "9" || got.OwnerID != "owner-a" {
		t.Fatalf("GetReservation = %+v found=%v, want finalized snapshot 9", got, found)
	}

	// Release frees the name completely: even another source may claim
	// it, and the released record is invisible to readers.
	fenceMustNoErr(t, mgr.ReleaseReservation(ctx, "snap-fr", "owner-a"))
	fenceMustNoErr(t, mgr.ReleaseReservation(ctx, "snap-fr", "owner-a")) // idempotent
	if _, found, err := mgr.GetReservation(ctx, "snap-fr"); err != nil || found {
		t.Fatalf("after release: found=%v err=%v, want absent", found, err)
	}
	res, err := mgr.ReserveSnapshotName(ctx, "snap-fr", "file-2", "owner-b")
	fenceMustNoErr(t, err)
	if res.SourceVolumeDirID != "file-2" || res.SnapshotID != "" {
		t.Fatalf("reclaim after release = %+v, want fresh file-2 claim", res)
	}
	// The previous owner lost everything.
	fenceMustErrIs(t, mgr.FinalizeReservation(ctx, "snap-fr", "owner-a", "9"), ErrFenceOwnershipLost)
}

func TestSnapshotFenceBlocksVolumeDeletion(t *testing.T) {
	ctx := context.Background()
	mgr := newFenceTestManager(NewTestMemoryFenceStore())

	fenceMustNoErr(t, mgr.AcquireSnapshotFence(ctx, "file-1", "snap-owner"))
	fenceMustErrIs(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter"), ErrVolumeSnapshotInProgress)
	fenceMustNoErr(t, mgr.ReleaseSnapshotFence(ctx, "file-1", "snap-owner"))
	// Idempotent release of a gone hold.
	fenceMustNoErr(t, mgr.ReleaseSnapshotFence(ctx, "file-1", "snap-owner"))

	fenceMustNoErr(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter"))
	// Idempotent for the same deleter; another deleter is refused...
	fenceMustNoErr(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter"))
	fenceMustErrIs(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter-2"), ErrVolumeSnapshotInProgress)
	// ...and new snapshot attempts fail closed while deleting.
	fenceMustErrIs(t, mgr.AcquireSnapshotFence(ctx, "file-1", "snap-owner-2"), ErrSourceVolumeDeleting)
	// A non-owner cannot clear the deletion fence.
	fenceMustErrIs(t, mgr.ReleaseVolumeDeletion(ctx, "file-1", "deleter-2"), ErrFenceOwnershipLost)

	fenceMustNoErr(t, mgr.ReleaseVolumeDeletion(ctx, "file-1", "deleter"))
	fenceMustNoErr(t, mgr.ReleaseVolumeDeletion(ctx, "file-1", "deleter")) // idempotent
	fenceMustNoErr(t, mgr.AcquireSnapshotFence(ctx, "file-1", "snap-owner-2"))
	fenceMustNoErr(t, mgr.ReleaseSnapshotFence(ctx, "file-1", "snap-owner-2"))
}

func TestBeginVolumeDeletionBlockedByReservation(t *testing.T) {
	ctx := context.Background()
	mgr := newFenceTestManager(NewTestMemoryFenceStore())

	// A reservation alone (no fence acquired yet by its owner) blocks
	// deletion: the CAS on the fence record cannot see it, so Begin
	// must scan reservations too.
	_, err := mgr.ReserveSnapshotName(ctx, "snap-pending", "file-1", "owner-a")
	fenceMustNoErr(t, err)
	fenceMustErrIs(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter"), ErrVolumeSnapshotInProgress)

	fenceMustNoErr(t, mgr.ReleaseReservation(ctx, "snap-pending", "owner-a"))
	fenceMustNoErr(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter"))
	fenceMustNoErr(t, mgr.ReleaseVolumeDeletion(ctx, "file-1", "deleter"))
}

func TestCreateSnapshotVsDeleteVolumeFenceRace(t *testing.T) {
	ctx := context.Background()
	mgr := newFenceTestManager(NewTestMemoryFenceStore())

	// Phase A: a live snapshot fence blocks DeleteVolume's fence.
	fenceMustNoErr(t, mgr.AcquireSnapshotFence(ctx, "file-race", "creator"))
	fenceMustErrIs(t, mgr.BeginVolumeDeletion(ctx, "file-race", "deleter"), ErrVolumeSnapshotInProgress)
	fenceMustNoErr(t, mgr.ReleaseSnapshotFence(ctx, "file-race", "creator"))

	// Phase B: while deletion is fenced, every concurrent snapshot
	// attempt fails closed with ErrSourceVolumeDeleting.
	fenceMustNoErr(t, mgr.BeginVolumeDeletion(ctx, "file-race", "deleter"))
	const racers = 10
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			if err := mgr.AcquireSnapshotFence(ctx, "file-race", fmt.Sprintf("creator-%d", i)); !errors.Is(err, ErrSourceVolumeDeleting) {
				t.Errorf("acquire during deletion: error = %v, want ErrSourceVolumeDeleting", err)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	// Phase C: after release, shared snapshot fences are all granted
	// concurrently and jointly block deletion until every hold ends.
	fenceMustNoErr(t, mgr.ReleaseVolumeDeletion(ctx, "file-race", "deleter"))
	var acquired atomic.Int32
	start = make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			owner := fmt.Sprintf("creator-%d", i)
			if err := mgr.AcquireSnapshotFence(ctx, "file-race", owner); err != nil {
				t.Errorf("shared acquire %d: %v", i, err)
				return
			}
			acquired.Add(1)
		}(i)
	}
	close(start)
	wg.Wait()
	if got := acquired.Load(); got != racers {
		t.Fatalf("shared acquires = %d, want %d", got, racers)
	}
	fenceMustErrIs(t, mgr.BeginVolumeDeletion(ctx, "file-race", "deleter"), ErrVolumeSnapshotInProgress)
	for i := 0; i < racers; i++ {
		fenceMustNoErr(t, mgr.ReleaseSnapshotFence(ctx, "file-race", fmt.Sprintf("creator-%d", i)))
	}
	fenceMustNoErr(t, mgr.BeginVolumeDeletion(ctx, "file-race", "deleter"))
	fenceMustNoErr(t, mgr.ReleaseVolumeDeletion(ctx, "file-race", "deleter"))
}

func TestExpiredFencesDoNotBlockDeletion(t *testing.T) {
	ctx := context.Background()
	clock := newFenceFakeClock()
	mgr := NewSnapshotFenceManagerWithOptions(NewTestMemoryFenceStore(), SnapshotFenceManagerOptions{
		LeaseTTL: time.Minute,
		Now:      clock.now,
	})

	// An expired snapshot hold no longer blocks deletion.
	fenceMustNoErr(t, mgr.AcquireSnapshotFence(ctx, "file-1", "stale-creator"))
	clock.advance(2 * time.Minute)
	fenceMustNoErr(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter"))
	fenceMustErrIs(t, mgr.AcquireSnapshotFence(ctx, "file-1", "creator"), ErrSourceVolumeDeleting)

	// An expired deletion claim can be reclaimed by a new creator.
	clock.advance(2 * time.Minute)
	fenceMustNoErr(t, mgr.AcquireSnapshotFence(ctx, "file-1", "creator"))
	fenceMustNoErr(t, mgr.ReleaseSnapshotFence(ctx, "file-1", "creator"))
}

// TestCheckVolumeDeletionAllowedDisableResilient is the headline
// guard test: with snapshotsEnabled=false the deletion check STILL
// blocks on (a) driver snapshots, (b) active fences, and (c)
// unfinalized reservations, and succeeds only once all are cleared.
func TestCheckVolumeDeletionAllowedDisableResilient(t *testing.T) {
	ctx := context.Background()
	store := NewTestMemoryFenceStore()
	mgr := newFenceTestManager(store)
	check := func(enabled bool) error {
		return mgr.CheckVolumeDeletionAllowed(ctx, "file-1", enabled)
	}

	// Nothing exists: allowed either way.
	fenceMustNoErr(t, check(false))
	fenceMustNoErr(t, check(true))

	// (a) A driver-managed snapshot blocks even when disabled.
	store.AddVolumeSnapshot(qumulo.Snapshot{
		ID: 11, Name: "11-" + snapshotNameSuffix("snap-existing"), SourceFileID: "file-1",
	})
	fenceMustErrIs(t, check(false), ErrVolumeHasSnapshots)
	fenceMustErrIs(t, check(true), ErrVolumeHasSnapshots)
	// A snapshot on another directory does not block this one…
	store.AddVolumeSnapshot(qumulo.Snapshot{
		ID: 12, Name: "12-" + snapshotNameSuffix("snap-other"), SourceFileID: "file-2",
	})
	fenceMustErrIs(t, check(false), ErrVolumeHasSnapshots)
	if err := mgr.CheckVolumeDeletionAllowed(ctx, "file-2", false); !errors.Is(err, ErrVolumeHasSnapshots) {
		t.Fatalf("file-2 check = %v, want ErrVolumeHasSnapshots", err)
	}
	// …and a non-driver snapshot on this directory is ignored by the
	// store listing (but must not mask the driver snapshot).
	store.AddVolumeSnapshot(qumulo.Snapshot{ID: 13, Name: "13-manual-backup", SourceFileID: "file-1"})
	if !store.RemoveVolumeSnapshot("file-1", "11") {
		t.Fatal("expected to remove seeded driver snapshot 11")
	}
	fenceMustNoErr(t, check(false)) // only the manual snapshot remains

	// (b) An active snapshot fence blocks even when disabled.
	fenceMustNoErr(t, mgr.AcquireSnapshotFence(ctx, "file-1", "creator"))
	fenceMustErrIs(t, check(false), ErrVolumeSnapshotInProgress)
	fenceMustErrIs(t, check(true), ErrVolumeSnapshotInProgress)
	fenceMustNoErr(t, mgr.ReleaseSnapshotFence(ctx, "file-1", "creator"))
	fenceMustNoErr(t, check(false))

	// (c) An unfinalized reservation blocks even when disabled.
	if _, err := mgr.ReserveSnapshotName(ctx, "snap-guard", "file-1", "owner-a"); err != nil {
		t.Fatal(err)
	}
	fenceMustErrIs(t, check(false), ErrVolumeSnapshotInProgress)
	fenceMustErrIs(t, check(true), ErrVolumeSnapshotInProgress)

	// Finalizing turns the block into "has snapshots" (a real Core
	// snapshot now exists), still regardless of the flag.
	fenceMustNoErr(t, mgr.FinalizeReservation(ctx, "snap-guard", "owner-a", "21"))
	fenceMustErrIs(t, check(false), ErrVolumeHasSnapshots)

	// Releasing the finalized reservation (after Core deletion in the
	// real flow) clears the last blocker: deletion is allowed again.
	fenceMustNoErr(t, mgr.ReleaseReservation(ctx, "snap-guard", "owner-a"))
	fenceMustNoErr(t, check(false))
	fenceMustNoErr(t, check(true))
}

func TestCheckVolumeDeletionAllowedExpiredReservationStillBlocks(t *testing.T) {
	ctx := context.Background()
	clock := newFenceFakeClock()
	mgr := NewSnapshotFenceManagerWithOptions(NewTestMemoryFenceStore(), SnapshotFenceManagerOptions{
		LeaseTTL: time.Minute,
		Now:      clock.now,
	})
	if _, err := mgr.ReserveSnapshotName(ctx, "snap-stale", "file-1", "owner-a"); err != nil {
		t.Fatal(err)
	}
	// Fail closed: an expired-but-unfinalized reservation may belong
	// to a paused creator; deletion stays blocked until the claim is
	// released or taken over and resolved.
	clock.advance(24 * time.Hour)
	fenceMustErrIs(t, mgr.CheckVolumeDeletionAllowed(ctx, "file-1", false), ErrVolumeSnapshotInProgress)
	fenceMustNoErr(t, mgr.ReleaseReservation(ctx, "snap-stale", "owner-a"))
	fenceMustNoErr(t, mgr.CheckVolumeDeletionAllowed(ctx, "file-1", false))
}

func TestCheckVolumeDeletionAllowedFailsClosedOnStoreError(t *testing.T) {
	mgr := NewSnapshotFenceManager(failingListStore{MemoryFenceStore: NewTestMemoryFenceStore()})
	err := mgr.CheckVolumeDeletionAllowed(context.Background(), "file-1", false)
	if err == nil {
		t.Fatal("store error must fail closed, got nil")
	}
	if errors.Is(err, ErrVolumeHasSnapshots) || errors.Is(err, ErrVolumeSnapshotInProgress) {
		t.Fatalf("store error misreported as a sentinel: %v", err)
	}
}

func TestFenceStatePersistence(t *testing.T) {
	ctx := context.Background()
	clock := newFenceFakeClock()
	mgr := NewSnapshotFenceManagerWithOptions(NewTestMemoryFenceStore(), SnapshotFenceManagerOptions{
		LeaseTTL: time.Minute,
		Now:      clock.now,
	})
	state := func() SnapshotFenceState {
		rec, _, found, err := mgr.readFence(ctx, "file-1")
		fenceMustNoErr(t, err)
		if !found {
			return ""
		}
		return rec.effectiveState(clock.now())
	}
	if got := state(); got != "" {
		t.Fatalf("initial state = %q, want no record", got)
	}
	fenceMustNoErr(t, mgr.AcquireSnapshotFence(ctx, "file-1", "creator"))
	if got := state(); got != FenceStateSnapshotting {
		t.Fatalf("during snapshot: state = %q, want %q", got, FenceStateSnapshotting)
	}
	fenceMustNoErr(t, mgr.ReleaseSnapshotFence(ctx, "file-1", "creator"))
	if got := state(); got != FenceStateActive {
		t.Fatalf("after release: state = %q, want %q", got, FenceStateActive)
	}
	fenceMustNoErr(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter"))
	if got := state(); got != FenceStateDeleting {
		t.Fatalf("during deletion: state = %q, want %q", got, FenceStateDeleting)
	}
	// The check ignores the caller's own deletion fence.
	fenceMustNoErr(t, mgr.CheckVolumeDeletionAllowed(ctx, "file-1", false))
	fenceMustNoErr(t, mgr.ReleaseVolumeDeletion(ctx, "file-1", "deleter"))
	if got := state(); got != FenceStateActive {
		t.Fatalf("after deletion release: state = %q, want %q", got, FenceStateActive)
	}
}

func TestMemoryFenceStoreAtomicity(t *testing.T) {
	ctx := context.Background()
	store := NewTestMemoryFenceStore()

	// CreateExclusive admits exactly one writer under a race.
	const racers = 10
	var wins atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			err := store.CreateExclusive(ctx, "key", []byte("v"+strconv.Itoa(i)))
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, ErrFenceAlreadyExists):
			default:
				t.Errorf("CreateExclusive: %v", err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if got := wins.Load(); got != 1 {
		t.Fatalf("CreateExclusive winners = %d, want exactly 1", got)
	}

	// CAS: wrong expected fails, right expected swaps, missing key is
	// NotFound.
	fenceMustErrIs(t, store.UpdateIfMatch(ctx, "key", []byte("nope"), []byte("x")), ErrFenceCASConflict)
	fenceMustErrIs(t, store.UpdateIfMatch(ctx, "missing", []byte("x"), []byte("y")), ErrFenceNotFound)
	current, found, err := store.Read(ctx, "key")
	fenceMustNoErr(t, err)
	if !found {
		t.Fatal("key missing after create")
	}
	fenceMustNoErr(t, store.UpdateIfMatch(ctx, "key", current, []byte("final")))

	// Returned/stored bytes are copies: caller mutation cannot corrupt
	// the store.
	leaked, _, err := store.Read(ctx, "key")
	fenceMustNoErr(t, err)
	leaked[0] = 'X'
	reread, _, err := store.Read(ctx, "key")
	fenceMustNoErr(t, err)
	if string(reread) != "final" {
		t.Fatalf("store corrupted by caller mutation: %q", reread)
	}

	// ListPrefix filters; Delete is idempotent.
	fenceMustNoErr(t, store.CreateExclusive(ctx, "other/key", []byte("1")))
	prefixed, err := store.ListPrefix(ctx, "other/")
	fenceMustNoErr(t, err)
	if len(prefixed) != 1 {
		t.Fatalf("ListPrefix returned %d entries, want 1", len(prefixed))
	}
	fenceMustNoErr(t, store.Delete(ctx, "other/key"))
	fenceMustNoErr(t, store.Delete(ctx, "other/key"))
	if _, found, err := store.Read(ctx, "other/key"); err != nil || found {
		t.Fatalf("after delete: found=%v err=%v", found, err)
	}

	// A cancelled context is honored.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := store.CreateExclusive(cancelled, "k2", []byte("v")); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled CreateExclusive error = %v, want context.Canceled", err)
	}
}

func TestSnapshotFenceValidation(t *testing.T) {
	ctx := context.Background()
	mgr := newFenceTestManager(NewTestMemoryFenceStore())

	if _, err := mgr.ReserveSnapshotName(ctx, "", "file-1", "owner"); !errors.Is(err, ErrFenceInvalidArgument) {
		t.Fatalf("empty name reserve: %v", err)
	}
	if _, err := mgr.ReserveSnapshotName(ctx, "snap", "", "owner"); !errors.Is(err, ErrFenceInvalidArgument) {
		t.Fatalf("empty dir reserve: %v", err)
	}
	if _, err := mgr.ReserveSnapshotName(ctx, "snap", "file-1", ""); !errors.Is(err, ErrFenceInvalidArgument) {
		t.Fatalf("empty owner reserve: %v", err)
	}
	if err := mgr.AcquireSnapshotFence(ctx, "", "owner"); !errors.Is(err, ErrFenceInvalidArgument) {
		t.Fatalf("empty dir acquire: %v", err)
	}
	if err := mgr.BeginVolumeDeletion(ctx, "file-1", ""); !errors.Is(err, ErrFenceInvalidArgument) {
		t.Fatalf("empty owner begin deletion: %v", err)
	}
	if err := mgr.CheckVolumeDeletionAllowed(ctx, "", false); !errors.Is(err, ErrFenceInvalidArgument) {
		t.Fatalf("empty dir check: %v", err)
	}
	// A nil store is an argument error, never a panic.
	nilMgr := NewSnapshotFenceManager(nil)
	if _, err := nilMgr.ReserveSnapshotName(ctx, "snap", "file-1", "owner"); err == nil {
		t.Fatal("nil store reserve must error")
	}
	if err := nilMgr.CheckVolumeDeletionAllowed(ctx, "file-1", false); err == nil {
		t.Fatal("nil store check must error (fail closed)")
	}
}

func TestFenceErrorToGRPCMapping(t *testing.T) {
	cases := []struct {
		err  error
		code codes.Code
	}{
		{fmt.Errorf("%w: retry", ErrSnapshotInProgress), codes.Aborted},
		{ErrSnapshotNameConflict, codes.AlreadyExists},
		{ErrSourceVolumeDeleting, codes.FailedPrecondition},
		{ErrVolumeSnapshotInProgress, codes.Aborted},
		{ErrVolumeHasSnapshots, codes.FailedPrecondition},
		{ErrFenceNotFound, codes.NotFound},
		{ErrFenceInvalidArgument, codes.InvalidArgument},
		{ErrFenceOwnershipLost, codes.Aborted},
		{ErrVolumeDeletionNotTerminal, codes.Aborted},
		{errors.New("boom"), codes.Internal},
	}
	for _, tc := range cases {
		if got := status.Code(FenceErrorToGRPC(tc.err)); got != tc.code {
			t.Errorf("FenceErrorToGRPC(%v): code = %s, want %s", tc.err, got, tc.code)
		}
	}
	if err := FenceErrorToGRPC(nil); err != nil {
		t.Fatalf("nil mapping = %v, want nil", err)
	}
	// Pre-existing gRPC errors pass through untouched.
	g := status.Error(codes.Unavailable, "downstream")
	if err := FenceErrorToGRPC(g); status.Code(err) != codes.Unavailable {
		t.Fatalf("passthrough code = %s, want Unavailable", status.Code(err))
	}
}

// snapshotAppearingFenceStore seeds a Core snapshot the instant the
// deleting fence is first persisted, simulating a snapshot created in
// the gap between BeginVolumeDeletion's pre-fence checks and its fence
// transition.
type snapshotAppearingFenceStore struct {
	*MemoryFenceStore
	dirID  string
	snap   qumulo.Snapshot
	seeded bool
}

func (s *snapshotAppearingFenceStore) seedAfterFenceWrite(key string, err error) {
	if err != nil || s.seeded || key != volumeFenceKey("", s.dirID) {
		return
	}
	s.seeded = true
	s.AddVolumeSnapshot(s.snap)
}

func (s *snapshotAppearingFenceStore) CreateExclusive(ctx context.Context, key string, value []byte) error {
	err := s.MemoryFenceStore.CreateExclusive(ctx, key, value)
	s.seedAfterFenceWrite(key, err)
	return err
}

func (s *snapshotAppearingFenceStore) UpdateIfMatch(ctx context.Context, key string, expected, replacement []byte) error {
	err := s.MemoryFenceStore.UpdateIfMatch(ctx, key, expected, replacement)
	s.seedAfterFenceWrite(key, err)
	return err
}

// TestBeginVolumeDeletionCatchesSnapshotAppearingUnderFence proves the
// final ListVolumeSnapshots check runs under the deleting fence: a
// snapshot created right before BeginVolumeDeletion, or appearing in
// the gap as the fence transitions, is caught, the fence is released,
// and deletion can proceed once the snapshot is gone.
func TestBeginVolumeDeletionCatchesSnapshotAppearingUnderFence(t *testing.T) {
	ctx := context.Background()

	t.Run("seeded before begin", func(t *testing.T) {
		store := NewTestMemoryFenceStore()
		mgr := newFenceTestManager(store)
		store.AddVolumeSnapshot(qumulo.Snapshot{
			ID: 31, Name: "31-" + snapshotNameSuffix("snap-gap"), SourceFileID: "file-1",
		})
		fenceMustErrIs(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter"), ErrVolumeHasSnapshots)
		// The deletion fence was released, not leaked.
		fenceMustNoErr(t, mgr.AcquireSnapshotFence(ctx, "file-1", "creator"))
		fenceMustNoErr(t, mgr.ReleaseSnapshotFence(ctx, "file-1", "creator"))
		if !store.RemoveVolumeSnapshot("file-1", "31") {
			t.Fatal("expected to remove seeded driver snapshot 31")
		}
		fenceMustNoErr(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter"))
		fenceMustNoErr(t, mgr.ReleaseVolumeDeletion(ctx, "file-1", "deleter"))
	})

	t.Run("appears in gap at fence transition", func(t *testing.T) {
		inner := NewTestMemoryFenceStore()
		store := &snapshotAppearingFenceStore{
			MemoryFenceStore: inner,
			dirID:            "file-1",
			snap: qumulo.Snapshot{
				ID: 32, Name: "32-" + snapshotNameSuffix("snap-gap-2"), SourceFileID: "file-1",
			},
		}
		mgr := newFenceTestManager(store)
		fenceMustErrIs(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter"), ErrVolumeHasSnapshots)
		if !store.seeded {
			t.Fatal("gap snapshot was never seeded; test did not exercise the gap")
		}
		fenceMustNoErr(t, mgr.AcquireSnapshotFence(ctx, "file-1", "creator"))
		fenceMustNoErr(t, mgr.ReleaseSnapshotFence(ctx, "file-1", "creator"))
		if !inner.RemoveVolumeSnapshot("file-1", "32") {
			t.Fatal("expected to remove seeded driver snapshot 32")
		}
		fenceMustNoErr(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter"))
		fenceMustNoErr(t, mgr.ReleaseVolumeDeletion(ctx, "file-1", "deleter"))
	})
}

func TestBeginVolumeDeletionFailsClosedOnSnapshotListError(t *testing.T) {
	ctx := context.Background()
	mgr := NewSnapshotFenceManager(failingListStore{MemoryFenceStore: NewTestMemoryFenceStore()})
	err := mgr.BeginVolumeDeletion(ctx, "file-1", "deleter")
	if err == nil {
		t.Fatal("listing error under the deletion fence must fail closed, got nil")
	}
	if errors.Is(err, ErrVolumeHasSnapshots) {
		t.Fatalf("listing error misreported as snapshots present: %v", err)
	}
	// The fence was released on failure, so a snapshot fence can be taken.
	fenceMustNoErr(t, mgr.AcquireSnapshotFence(ctx, "file-1", "creator"))
	fenceMustNoErr(t, mgr.ReleaseSnapshotFence(ctx, "file-1", "creator"))
}

// TestExpiredReservationTakeoverReconcilesCoreSnapshot proves an
// expired unfinalized reservation is reconciled against Core before
// takeover: a timed-out POST that did commit is finalized and returned
// to a same-source caller, and rejected (without overwriting the
// claim) for a different source volume.
func TestExpiredReservationTakeoverReconcilesCoreSnapshot(t *testing.T) {
	ctx := context.Background()
	clock := newFenceFakeClock()
	store := NewTestMemoryFenceStore()
	mgr := NewSnapshotFenceManagerWithOptions(store, SnapshotFenceManagerOptions{
		LeaseTTL: time.Minute,
		Now:      clock.now,
	})

	// Same source: owner-a's POST timed out client-side but committed
	// in Core (snapshot 99) without finalizing the reservation.
	if _, err := mgr.ReserveSnapshotName(ctx, "snap-reconcile", "file-1", "owner-a"); err != nil {
		t.Fatal(err)
	}
	_, err := mgr.ReserveSnapshotName(ctx, "snap-reconcile", "file-1", "owner-b")
	fenceMustErrIs(t, err, ErrSnapshotInProgress) // active lease: no takeover yet
	store.AddVolumeSnapshot(qumulo.Snapshot{
		ID: 99, Name: "99-" + snapshotNameSuffix("snap-reconcile"), SourceFileID: "file-1",
	})
	clock.advance(2 * time.Minute)
	reconciled, err := mgr.ReserveSnapshotName(ctx, "snap-reconcile", "file-1", "owner-b")
	fenceMustNoErr(t, err)
	if reconciled.SnapshotID != "99" || reconciled.OwnerID != "owner-a" || reconciled.SourceVolumeDirID != "file-1" {
		t.Fatalf("reconciled reservation = %+v, want finalized snapshot 99 of owner-a on file-1", reconciled)
	}
	// The original owner finalizing with the true ID is idempotent; a
	// different ID conflicts with the reconciled outcome.
	fenceMustNoErr(t, mgr.FinalizeReservation(ctx, "snap-reconcile", "owner-a", "99"))
	fenceMustErrIs(t, mgr.FinalizeReservation(ctx, "snap-reconcile", "owner-b", "100"), ErrSnapshotNameConflict)

	// Different source: the committed snapshot (100) belongs to file-1,
	// so a file-2 caller is rejected and the claim is not overwritten.
	if _, err := mgr.ReserveSnapshotName(ctx, "snap-reconcile-x", "file-1", "owner-a"); err != nil {
		t.Fatal(err)
	}
	store.AddVolumeSnapshot(qumulo.Snapshot{
		ID: 100, Name: "100-" + snapshotNameSuffix("snap-reconcile-x"), SourceFileID: "file-1",
	})
	clock.advance(2 * time.Minute)
	_, err = mgr.ReserveSnapshotName(ctx, "snap-reconcile-x", "file-2", "owner-b")
	fenceMustErrIs(t, err, ErrSnapshotNameConflict)
	got, found, err := mgr.GetReservation(ctx, "snap-reconcile-x")
	fenceMustNoErr(t, err)
	if !found || got.SourceVolumeDirID != "file-1" || got.OwnerID != "owner-a" || got.SnapshotID != "100" {
		t.Fatalf("stored reservation after cross-source reconcile = %+v found=%v, want finalized file-1/owner-a/100", got, found)
	}
	// A same-source caller now receives the finalized outcome.
	again, err := mgr.ReserveSnapshotName(ctx, "snap-reconcile-x", "file-1", "owner-c")
	fenceMustNoErr(t, err)
	if again.SnapshotID != "100" {
		t.Fatalf("same-source reserve after reconcile returned snapshot %q, want exactly %q", again.SnapshotID, "100")
	}
}

func TestExpiredReservationTakeoverFailsClosedOnListError(t *testing.T) {
	ctx := context.Background()
	clock := newFenceFakeClock()
	mgr := NewSnapshotFenceManagerWithOptions(failingListStore{MemoryFenceStore: NewTestMemoryFenceStore()}, SnapshotFenceManagerOptions{
		LeaseTTL: time.Minute,
		Now:      clock.now,
	})
	if _, err := mgr.ReserveSnapshotName(ctx, "snap-closed", "file-1", "owner-a"); err != nil {
		t.Fatal(err)
	}
	clock.advance(2 * time.Minute)
	if _, err := mgr.ReserveSnapshotName(ctx, "snap-closed", "file-1", "owner-b"); err == nil {
		t.Fatal("takeover without a Core reconciliation proof must fail closed, got nil")
	}
	// The claim was neither taken over nor finalized.
	got, found, err := mgr.GetReservation(ctx, "snap-closed")
	fenceMustNoErr(t, err)
	if !found || got.OwnerID != "owner-a" || got.SnapshotID != "" {
		t.Fatalf("reservation after failed reconcile = %+v found=%v, want untouched owner-a claim", got, found)
	}
}

// TestRenewAndCompleteVolumeDeletionClaimPersistence proves the
// deletion claim can be renewed by its owner, survives lease expiry
// while its asynchronous tree-delete is non-terminal, and is released
// only by a terminal complete.
func TestRenewAndCompleteVolumeDeletionClaimPersistence(t *testing.T) {
	ctx := context.Background()
	clock := newFenceFakeClock()
	mgr := NewSnapshotFenceManagerWithOptions(NewTestMemoryFenceStore(), SnapshotFenceManagerOptions{
		LeaseTTL: time.Minute,
		Now:      clock.now,
	})

	fenceMustNoErr(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter"))
	// Only the owning deleter may renew or complete.
	fenceMustErrIs(t, mgr.RenewVolumeDeletion(ctx, "file-1", "other"), ErrFenceOwnershipLost)
	fenceMustErrIs(t, mgr.CompleteVolumeDeletion(ctx, "file-1", "other", true), ErrFenceOwnershipLost)

	// Renewal extends the claim past its original lease.
	clock.advance(30 * time.Second)
	fenceMustNoErr(t, mgr.RenewVolumeDeletion(ctx, "file-1", "deleter"))
	clock.advance(45 * time.Second) // past the original lease, within the renewed one
	fenceMustErrIs(t, mgr.AcquireSnapshotFence(ctx, "file-1", "creator"), ErrSourceVolumeDeleting)
	fenceMustErrIs(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter-2"), ErrVolumeSnapshotInProgress)
	fenceMustNoErr(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter")) // idempotent same owner

	// A non-terminal complete refuses release and keeps the claim
	// non-reclaimable even after the lease lapses.
	fenceMustNoErr(t, mgr.CompleteVolumeDeletion(ctx, "file-1", "deleter", false))
	clock.advance(24 * time.Hour)
	rec, _, found, err := mgr.readFence(ctx, "file-1")
	fenceMustNoErr(t, err)
	if !found || rec.effectiveState(clock.now()) != FenceStateDeleting {
		t.Fatalf("state after lease expiry with active tree-delete = %v found=%v, want deleting", rec.effectiveState(clock.now()), found)
	}
	fenceMustErrIs(t, mgr.AcquireSnapshotFence(ctx, "file-1", "creator"), ErrSourceVolumeDeleting)
	fenceMustErrIs(t, mgr.BeginVolumeDeletion(ctx, "file-1", "deleter-2"), ErrVolumeSnapshotInProgress)
	fenceMustErrIs(t, mgr.ReleaseVolumeDeletion(ctx, "file-1", "deleter"), ErrVolumeDeletionNotTerminal)
	// The owner can still renew the persisted claim.
	fenceMustNoErr(t, mgr.RenewVolumeDeletion(ctx, "file-1", "deleter"))
	fenceMustErrIs(t, mgr.CompleteVolumeDeletion(ctx, "file-1", "other", true), ErrFenceOwnershipLost)
	fenceMustErrIs(t, mgr.AcquireSnapshotFence(ctx, "file-1", "creator"), ErrSourceVolumeDeleting)

	// Only the terminal complete releases the claim.
	fenceMustNoErr(t, mgr.CompleteVolumeDeletion(ctx, "file-1", "deleter", true))
	fenceMustNoErr(t, mgr.AcquireSnapshotFence(ctx, "file-1", "creator"))
	fenceMustNoErr(t, mgr.ReleaseSnapshotFence(ctx, "file-1", "creator"))
	// Terminal completion and release stay idempotent afterwards.
	fenceMustNoErr(t, mgr.CompleteVolumeDeletion(ctx, "file-1", "deleter", true))
	fenceMustNoErr(t, mgr.ReleaseVolumeDeletion(ctx, "file-1", "deleter"))
	fenceMustErrIs(t, mgr.RenewVolumeDeletion(ctx, "file-1", "deleter"), ErrFenceOwnershipLost)

	// Argument validation mirrors the other fence entry points.
	if err := mgr.RenewVolumeDeletion(ctx, "", "deleter"); !errors.Is(err, ErrFenceInvalidArgument) {
		t.Fatalf("renew with empty dir: %v", err)
	}
	if err := mgr.CompleteVolumeDeletion(ctx, "file-1", "", true); !errors.Is(err, ErrFenceInvalidArgument) {
		t.Fatalf("complete with empty owner: %v", err)
	}
}
