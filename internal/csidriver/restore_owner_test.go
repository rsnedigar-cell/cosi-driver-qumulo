package csidriver

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// Two-controller tests for restore claim ownership (restore_owner.go). Each
// test runs two Driver instances ("replicas") with their own owner tokens
// against one shared backend.

func setRestoreTiming(lease, renew, window time.Duration, drivers ...*Driver) {
	for _, d := range drivers {
		d.restoreLeaseDuration, d.restoreRenewInterval, d.restoreWriteWindow = lease, renew, window
	}
}

const (
	testLease  = time.Second
	testRenew  = 50 * time.Millisecond
	testWindow = 500 * time.Millisecond
)

func twoReplicaRestoreFixture(t *testing.T) (a, b *Driver, backend *fakeBackend, snapID string) {
	t.Helper()
	a, backend, snapID = restoreFixture(t)
	b = New(snapshotTestConfig(), nil)
	b.connector = fakeConnector{backend: backend}
	setRestoreTiming(testLease, testRenew, testWindow, a, b)
	if a.restoreOwnerToken() == b.restoreOwnerToken() {
		t.Fatal("replicas share an owner token")
	}
	return a, b, backend, snapID
}

func runningRestoreJob(t *testing.T, d *Driver) *restoreJob {
	t.Helper()
	d.restoreMu.Lock()
	defer d.restoreMu.Unlock()
	for _, job := range d.restores {
		return job
	}
	t.Fatal("no restore job")
	return nil
}

func waitJob(t *testing.T, job *restoreJob) {
	t.Helper()
	select {
	case <-job.done:
	case <-time.After(10 * time.Second):
		t.Fatal("restore job did not finish")
	}
}

// blockingRestoreHook blocks the first restore until release is closed,
// honouring cancellation and the write gate like the real engine; later
// restores complete at once.
func blockingRestoreHook(started chan<- struct{}, release <-chan struct{}) func(context.Context, restoreRequest) error {
	var calls atomic.Int32
	return func(ctx context.Context, req restoreRequest) error {
		if calls.Add(1) > 1 {
			return nil
		}
		close(started)
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			if req.Gate != nil {
				if err := req.Gate(); err != nil {
					return err
				}
			}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
			}
		}
	}
}

// startDetachedRestore starts a restore on d and returns once its job is
// copying and the RPC that started it has ended (provisioner timeout).
func startDetachedRestore(t *testing.T, d *Driver, snapID string, started <-chan struct{}) *restoreJob {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := d.CreateVolume(ctx, restoreRequestFor("pvc-restore", snapID, nil))
		errCh <- err
	}()
	<-started
	job := runningRestoreJob(t, d)
	cancel()
	if err := <-errCh; status.Code(err) != codes.Canceled {
		t.Fatalf("detached RPC: %v", err)
	}
	return job
}

// Replica A's job is alive and renewing its claim. Replica B, now receiving
// the provisioner's retries, must neither copy nor publish however long it
// retries; once A finishes, A publishes and B returns the same volume.
func TestRestoreLiveOwnerIsNeverTakenOver(t *testing.T) {
	a, b, backend, snapID := twoReplicaRestoreFixture(t)
	started, release := make(chan struct{}), make(chan struct{})
	backend.restoreHook = blockingRestoreHook(started, release)
	jobA := startDetachedRestore(t, a, snapID, started)

	deadline := time.Now().Add(3 * testLease)
	for time.Now().Before(deadline) {
		if _, err := b.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); status.Code(err) != codes.Aborted {
			t.Fatalf("replica B against a live owner: %v", err)
		}
		time.Sleep(testRenew)
	}
	if n := backend.restoreCallCount(); n != 1 {
		t.Fatalf("replica B copied while A owned the claim (%d restores)", n)
	}
	pending, owner, lease, _ := backend.restoreClaimSnapshot()
	if !pending || owner != a.restoreOwnerToken() || lease < 3 {
		t.Fatalf("claim pending=%v owner=%q lease=%d; want A's renewed lease", pending, owner, lease)
	}

	close(release)
	waitJob(t, jobA)
	if jobA.err != nil {
		t.Fatalf("A's job: %v", jobA.err)
	}
	if pending, _, _, completed := backend.restoreClaimSnapshot(); pending || completed != 1 {
		t.Fatalf("A's finished job did not publish: pending=%v completed=%d", pending, completed)
	}
	first, err := b.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil))
	if err != nil {
		t.Fatalf("replica B after A published: %v", err)
	}
	again, err := a.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil))
	if err != nil || again.GetVolume().GetVolumeId() != first.GetVolume().GetVolumeId() {
		t.Fatalf("replica A after publishing: %v", err)
	}
	if backend.restoreCallCount() != 1 {
		t.Fatalf("published restore copied again (%d restores)", backend.restoreCallCount())
	}
	assertNoDestinationDeletion(t, backend)
}

// A claim owned by a replica that died is taken over, but only after this
// replica has seen the identical owned state, unchanged, for the lease.
func TestRestoreDeadOwnerIsTakenOverAfterLease(t *testing.T) {
	a, b, backend, snapID := twoReplicaRestoreFixture(t)
	backend.copyErr = &qumulo.APIError{StatusCode: 503}
	if _, err := a.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); status.Code(err) != codes.Unavailable {
		t.Fatalf("first attempt: %v", err)
	}
	backend.copyErr = nil
	// A crashed replica's claim: owned, never renewed again.
	backend.restoreMu.Lock()
	backend.restoreOwner, backend.restoreLease = "deadbeefdeadbeef", 9
	backend.restoreMu.Unlock()

	start := time.Now()
	for i := 0; i < 2; i++ {
		if _, err := b.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); status.Code(err) != codes.Aborted {
			t.Fatalf("takeover before the lease expired: %v", err)
		}
	}
	if backend.restoreCallCount() != 1 {
		t.Fatal("copied before taking the claim over")
	}
	var err error
	for time.Since(start) < 5*testLease {
		if _, err = b.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); status.Code(err) != codes.Aborted {
			break
		}
		time.Sleep(testRenew)
	}
	if err != nil {
		t.Fatalf("takeover after lease expiry: %v", err)
	}
	if time.Since(start) < testLease {
		t.Fatalf("claim taken over after %s, before the %s lease", time.Since(start), testLease)
	}
	backend.restoreMu.Lock()
	transitions := append([]string(nil), backend.transitions...)
	backend.restoreMu.Unlock()
	want := "pending owner=deadbeefdeadbeef lease=9 -> pending owner=" + b.restoreOwnerToken() + " lease=10"
	found := false
	for _, tr := range transitions {
		found = found || tr == want
	}
	if !found || backend.restoreCallCount() != 2 {
		t.Fatalf("transitions %v, restores %d", transitions, backend.restoreCallCount())
	}
	assertNoDestinationDeletion(t, backend)
}

// A job that fails transiently releases its claim (all its requests have
// returned), so a restarted controller resumes at once and never waits for
// the lease.
func TestRestoreFailedJobReleasesClaimForImmediateResume(t *testing.T) {
	a, b, backend, snapID := twoReplicaRestoreFixture(t)
	backend.copyErr = &qumulo.APIError{StatusCode: 503}
	if _, err := a.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); status.Code(err) != codes.Unavailable {
		t.Fatalf("first attempt: %v", err)
	}
	pending, owner, lease, _ := backend.restoreClaimSnapshot()
	if !pending || owner != "" || lease != 2 {
		t.Fatalf("failed job left pending=%v owner=%q lease=%d, want released at lease 2", pending, owner, lease)
	}
	backend.copyErr = nil
	if _, err := b.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); err != nil {
		t.Fatalf("restarted controller did not resume at once: %v", err)
	}
	assertNoDestinationDeletion(t, backend)
}

// renewFailBackend makes one replica's lease renewals fail (a partition
// between that replica and Core), leaving its other calls working.
type renewFailBackend struct {
	*fakeBackend
	failRenew atomic.Bool
}

func (b *renewFailBackend) TransitionRestoreClaim(ctx context.Context, h volumeHandle, from, to restoreClaimState) error {
	if b.failRenew.Load() && from.Owner != "" && from.Owner == to.Owner {
		return &qumulo.APIError{StatusCode: 503, Description: "partitioned"}
	}
	return b.fakeBackend.TransitionRestoreClaim(ctx, h, from, to)
}

// Replica A is cut off and cannot renew. Its job closes its write gate and
// stops by itself before the lease expires; B then takes over, restores and
// publishes. A deletes nothing, never publishes its stale result, and a later
// retry on A returns the volume B published.
func TestRestoreStaleOwnerStopsBeforeTakeover(t *testing.T) {
	a, b, backend, snapID := twoReplicaRestoreFixture(t)
	partitioned := &renewFailBackend{fakeBackend: backend}
	a.connector = storageBackendConnector{backend: partitioned}
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	backend.restoreHook = blockingRestoreHook(started, release)
	jobA := startDetachedRestore(t, a, snapID, started)
	partitioned.failRenew.Store(true)

	waitJob(t, jobA)
	if !errors.Is(jobA.err, errRestoreOwnershipLost) {
		t.Fatalf("A's job after losing its lease: %v", jobA.err)
	}
	stoppedAt := time.Now()
	var err error
	for time.Since(stoppedAt) < 5*testLease {
		if _, err = b.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); status.Code(err) != codes.Aborted {
			break
		}
		time.Sleep(testRenew)
	}
	if err != nil {
		t.Fatalf("replica B takeover: %v", err)
	}
	if pending, _, _, completed := backend.restoreClaimSnapshot(); pending || completed != 1 {
		t.Fatalf("B did not publish: pending=%v completed=%d", pending, completed)
	}
	if _, err := a.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); err != nil {
		t.Fatalf("replica A after B published: %v", err)
	}
	if backend.restoreCallCount() != 2 {
		t.Fatalf("restores=%d, want A's abandoned one and B's", backend.restoreCallCount())
	}
	assertNoDestinationDeletion(t, backend)
}

// If the claim is taken over while A's job still runs (A was partitioned
// for longer than the lease and then came back), A's next renewal notices,
// cancels the job and drops its result: nothing is published or deleted by
// A, and its cached result never answers a retry.
func TestRestoreTakeoverStopsRunningJobAndDropsItsResult(t *testing.T) {
	a, b, backend, snapID := twoReplicaRestoreFixture(t)
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	backend.restoreHook = blockingRestoreHook(started, release)
	jobA := startDetachedRestore(t, a, snapID, started)

	backend.restoreMu.Lock()
	backend.restoreOwner, backend.restoreLease = b.restoreOwnerToken(), backend.restoreLease+100
	backend.restoreMu.Unlock()
	waitJob(t, jobA)
	if !errors.Is(jobA.err, errRestoreOwnershipLost) {
		t.Fatalf("A's job after a takeover: %v", jobA.err)
	}
	a.restoreMu.Lock()
	kept := len(a.restores)
	a.restoreMu.Unlock()
	if kept != 0 {
		t.Fatal("a lost job's result was kept")
	}
	// B (alive) owns the claim: A must not take it back or publish.
	if _, err := a.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); status.Code(err) != codes.Aborted {
		t.Fatalf("replica A against B's claim: %v", err)
	}
	if pending, owner, _, completed := backend.restoreClaimSnapshot(); !pending || owner != b.restoreOwnerToken() || completed != 0 {
		t.Fatalf("claim pending=%v owner=%q completed=%d", pending, owner, completed)
	}
	assertNoDestinationDeletion(t, backend)
}

// A verified copy whose publish failed is published by a retry without
// copying again, but never once another replica has taken the claim over.
func TestRestoreVerifiedCopyIsNotPublishedAfterTakeover(t *testing.T) {
	a, b, backend, snapID := twoReplicaRestoreFixture(t)
	backend.completeErr = &qumulo.APIError{StatusCode: 503}
	if _, err := a.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); status.Code(err) != codes.Unavailable {
		t.Fatalf("publish failure: %v", err)
	}
	backend.completeErr = nil
	backend.restoreMu.Lock()
	backend.restoreOwner, backend.restoreLease = b.restoreOwnerToken(), backend.restoreLease+1
	backend.restoreMu.Unlock()
	if _, err := a.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, nil)); status.Code(err) != codes.Aborted {
		t.Fatalf("stale verified copy after a takeover: %v", err)
	}
	if _, _, _, completed := backend.restoreClaimSnapshot(); completed != 0 {
		t.Fatal("a stale verified copy was published over another replica's claim")
	}
	assertNoDestinationDeletion(t, backend)
}

type orderedTreeDeleteBackend struct {
	*fakeBackend
	jobExited *atomic.Bool
	order     chan string
}

func (b *orderedTreeDeleteBackend) TreeDelete(ctx context.Context, id string) error {
	if !b.jobExited.Load() {
		b.order <- "tree-delete while the restore job was still running"
	}
	return b.fakeBackend.TreeDelete(ctx, id)
}

// NB2: when the source becomes unusable while this process's own job is
// still copying, the job is cancelled and joined before staging is deleted.
func TestRestoreSourceFailureStopsOwnJobBeforeDiscard(t *testing.T) {
	a, _, backend, snapID := twoReplicaRestoreFixture(t)
	var exited atomic.Bool
	started := make(chan struct{})
	backend.restoreHook = func(ctx context.Context, _ restoreRequest) error {
		close(started)
		<-ctx.Done()
		time.Sleep(20 * time.Millisecond) // a slow in-flight request
		exited.Store(true)
		return ctx.Err()
	}
	ordered := &orderedTreeDeleteBackend{fakeBackend: backend, jobExited: &exited, order: make(chan string, 1)}
	a.connector = storageBackendConnector{backend: ordered}
	params := map[string]string{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "deleteData": "true"}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := a.CreateVolume(ctx, restoreRequestFor("pvc-restore", snapID, params))
		errCh <- err
	}()
	<-started
	cancel()
	<-errCh
	backend.snapshots = nil // the source snapshot was deleted
	if _, err := a.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, params)); status.Code(err) != codes.NotFound {
		t.Fatalf("restore of a deleted snapshot: %v", err)
	}
	select {
	case problem := <-ordered.order:
		t.Fatal(problem)
	default:
	}
	if !exited.Load() || backend.treeDelete == "" {
		t.Fatalf("job exited=%v tree-delete=%q", exited.Load(), backend.treeDelete)
	}
}

// Residual of item 03: a permanent failure is answered from memory for the
// identical specification instead of re-staging, re-copying and re-deleting
// on every provisioner retry.
func TestRestorePermanentFailureIsNotRestagedOnRetry(t *testing.T) {
	for _, deleteData := range []bool{true, false} {
		t.Run(fmt.Sprintf("deleteData=%v", deleteData), func(t *testing.T) {
			d, backend, snapID := restoreFixture(t)
			params := map[string]string{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "deleteData": fmt.Sprint(deleteData)}
			backend.copyErr = fmt.Errorf("%w: /data/x has an unsupported name", errRestoreUnsupported)
			for i := 0; i < 3; i++ {
				if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, params)); status.Code(err) != codes.FailedPrecondition {
					t.Fatalf("attempt %d: %v", i, err)
				}
			}
			if backend.restoreCallCount() != 1 {
				t.Fatalf("permanent failure re-copied %d times", backend.restoreCallCount())
			}
			// A different specification is not answered from memory.
			backend.copyErr = nil
			resetVolumeClaim(backend)
			other := restoreRequestFor("pvc-restore", snapID, params)
			other.CapacityRange.RequiredBytes = 2 << 30
			if _, err := d.CreateVolume(context.Background(), other); err != nil {
				t.Fatalf("different specification: %v", err)
			}
		})
	}
}

// NB1: symlinks and special files reported by /aggregates/ fail the restore
// before any claim, directory or copy exists, with and without a quota.
func TestRestoreRejectsSpecialFilesBeforeStaging(t *testing.T) {
	for _, quota := range []string{"true", "false"} {
		t.Run("quotaEnabled="+quota, func(t *testing.T) {
			d, backend, snapID := restoreFixture(t)
			backend.directory = ""
			backend.snapshotSpecials = 2
			params := map[string]string{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "quotaEnabled": quota}
			if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, params)); status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("snapshot with symlinks: %v", err)
			}
			if backend.directory != "" || backend.spec != "" || backend.restoreCallCount() != 0 {
				t.Fatalf("special files were rejected only after staging: dir=%q spec=%q", backend.directory, backend.spec)
			}
		})
	}
}

type aggregatesFailBackend struct{ *fakeBackend }

func (aggregatesFailBackend) SnapshotAggregates(context.Context, string, string) (restoreAggregates, error) {
	return restoreAggregates{}, &qumulo.APIError{StatusCode: 404, ErrorClass: qumulo.ErrClassRESTNotFound}
}

// Without a quota the aggregates are only an early check: when Core cannot
// serve them the restore proceeds (the copy still rejects special files);
// with a quota they are required.
func TestRestoreAggregatesAreOptionalOnlyWithoutQuota(t *testing.T) {
	d, backend, snapID := restoreFixture(t)
	d.connector = storageBackendConnector{backend: aggregatesFailBackend{backend}}
	if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-quota", snapID, nil)); status.Code(err) != codes.NotFound {
		t.Fatalf("quota restore without aggregates: %v", err)
	}
	params := map[string]string{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "quotaEnabled": "false"}
	if _, err := d.CreateVolume(context.Background(), restoreRequestFor("pvc-restore", snapID, params)); err != nil {
		t.Fatalf("restore without quota or aggregates: %v", err)
	}
}

func TestRestoreLeaseTimingFallsBackToSafeDefaults(t *testing.T) {
	d := New(snapshotTestConfig(), nil)
	for _, bad := range [][3]time.Duration{{0, 1, 2}, {3, 2, 1}, {3, 1, 3}, {3, 2, 2}} {
		setRestoreTiming(bad[0], bad[1], bad[2], d)
		if got := d.restoreTiming(); got != (restoreLeaseTiming{lease: defaultRestoreLeaseDuration, renew: defaultRestoreRenewInterval, window: defaultRestoreWriteWindow}) {
			t.Fatalf("timing %v accepted as %+v", bad, got)
		}
	}
	// The lease must outlast the write window by more than the REST
	// client's 30s request timeout, so a fenced writer's last request has
	// finished before any takeover.
	if defaultRestoreLeaseDuration-defaultRestoreWriteWindow <= 30*time.Second {
		t.Fatal("default lease leaves no margin for an in-flight request")
	}
}
