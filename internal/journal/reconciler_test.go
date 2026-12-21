package journal

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReconcilerSkipsActiveLeaseAndTransitionsExpiredIntents(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)

	put := func(id string, state OperationState, lease time.Time) {
		rec := testRecord(id, state)
		rec.LeaseUntil = lease
		if err := store.PutIntent(ctx, rec); err != nil {
			t.Fatalf("PutIntent(%s): %v", id, err)
		}
	}
	put("active", StatePending, now.Add(time.Minute))
	put("expired-pending", StatePending, now.Add(-time.Second))
	put("expired-committing", StateCommitting, now.Add(-time.Second))
	put("expired-rolling-back", StateRollingBack, now.Add(-time.Second))

	var handled sync.Map
	handler := func(_ context.Context, rec IntentRecord) (ReconcileAction, error) {
		handled.Store(rec.ID, true)
		if rec.State == StateRollingBack {
			return ActionRolledBack, nil
		}
		return ActionCommitted, nil
	}

	r := NewOrphanReconciler(store, ReconcilerConfig{
		PollInterval:     time.Millisecond,
		LeaseGracePeriod: 0,
		MaxConcurrency:   3,
	})
	r.now = func() time.Time { return now }
	if err := r.RegisterHandler(OpCreateBucket, handler); err != nil {
		t.Fatalf("RegisterHandler: %v", err)
	}
	if err := r.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	if _, ok := handled.Load("active"); ok {
		t.Fatal("handler was invoked for an intent with an active lease")
	}
	checkState := func(id string, want OperationState) {
		t.Helper()
		rec, err := store.GetIntent(ctx, id)
		if err != nil {
			t.Fatalf("GetIntent(%s): %v", id, err)
		}
		if rec.State != want {
			t.Fatalf("intent %s state = %s, want %s", id, rec.State, want)
		}
	}
	checkState("active", StatePending)
	checkState("expired-pending", StateCommitted)
	checkState("expired-committing", StateCommitted)
	checkState("expired-rolling-back", StateRolledBack)

	stats := r.Stats()
	if stats.Scanned != 4 || stats.Resumed != 2 || stats.RolledBack != 1 || stats.Failed != 0 || stats.Conflicts != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestReconcilerLeaseGracePeriod(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	now := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	for _, tc := range []struct {
		id    string
		lease time.Time
	}{
		{id: "recently-expired", lease: now.Add(-5 * time.Second)},
		{id: "grace-expired", lease: now.Add(-2 * time.Minute)},
	} {
		rec := testRecord(tc.id, StatePending)
		rec.LeaseUntil = tc.lease
		if err := store.PutIntent(ctx, rec); err != nil {
			t.Fatalf("PutIntent(%s): %v", tc.id, err)
		}
	}
	var handledMu sync.Mutex
	handled := map[string]bool{}
	r := NewOrphanReconciler(store, ReconcilerConfig{
		PollInterval:     time.Millisecond,
		LeaseGracePeriod: time.Minute,
		MaxConcurrency:   1,
	})
	r.now = func() time.Time { return now }
	if err := r.RegisterHandler(OpCreateBucket, func(_ context.Context, rec IntentRecord) (ReconcileAction, error) {
		handledMu.Lock()
		handled[rec.ID] = true
		handledMu.Unlock()
		return ActionCommitted, nil
	}); err != nil {
		t.Fatalf("RegisterHandler: %v", err)
	}
	if err := r.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	handledMu.Lock()
	defer handledMu.Unlock()
	if handled["recently-expired"] {
		t.Fatal("intent inside lease grace period should not be reconciled")
	}
	if !handled["grace-expired"] {
		t.Fatal("intent past lease plus grace period should be reconciled")
	}
}

func TestReconcilerTerminalFailureAndRetry(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	now := time.Now()
	for _, id := range []string{"fail", "retry", "unhandled"} {
		rec := testRecord(id, StatePending)
		rec.LeaseUntil = now.Add(-time.Second)
		if id == "unhandled" {
			rec.Kind = OpGrantAccess
		}
		if err := store.PutIntent(ctx, rec); err != nil {
			t.Fatalf("PutIntent(%s): %v", id, err)
		}
	}
	r := NewOrphanReconciler(store, ReconcilerConfig{MaxConcurrency: 3})
	r.now = func() time.Time { return now }
	if err := r.RegisterHandler(OpCreateBucket, func(_ context.Context, rec IntentRecord) (ReconcileAction, error) {
		switch rec.ID {
		case "fail":
			return ActionFailed, errors.New("terminal failure")
		case "retry":
			return ActionRetry, errors.New("transient failure")
		default:
			return ActionCommitted, nil
		}
	}); err != nil {
		t.Fatalf("RegisterHandler: %v", err)
	}
	if err := r.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	failed, err := store.GetIntent(ctx, "fail")
	if err != nil {
		t.Fatalf("GetIntent(fail): %v", err)
	}
	if failed.State != StateFailed || failed.LastError != "terminal failure" || failed.Attempt != 2 {
		t.Fatalf("unexpected failed record: %+v", failed)
	}
	retried, err := store.GetIntent(ctx, "retry")
	if err != nil {
		t.Fatalf("GetIntent(retry): %v", err)
	}
	if retried.State != StatePending || retried.LastError != "transient failure" || retried.Attempt != 2 {
		t.Fatalf("unexpected retried record: %+v", retried)
	}
	unhandled, err := store.GetIntent(ctx, "unhandled")
	if err != nil {
		t.Fatalf("GetIntent(unhandled): %v", err)
	}
	if unhandled.State != StatePending || unhandled.Attempt != 0 {
		t.Fatalf("unhandled record changed: %+v", unhandled)
	}

	stats := r.Stats()
	if stats.Scanned != 3 || stats.Failed != 1 || stats.Resumed != 0 || stats.RolledBack != 0 || stats.Conflicts != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

type barrierListMemoryStore struct {
	*MemoryStore
	mu    sync.Mutex
	cond  *sync.Cond
	count int
}

func newBarrierListMemoryStore() *barrierListMemoryStore {
	b := &barrierListMemoryStore{MemoryStore: NewMemoryStore()}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *barrierListMemoryStore) ListPending(ctx context.Context) ([]IntentRecord, error) {
	records, err := b.MemoryStore.ListPending(ctx)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.count++
	if b.count < 2 {
		for b.count < 2 {
			b.cond.Wait()
		}
	} else {
		b.cond.Broadcast()
	}
	b.mu.Unlock()
	return records, nil
}

func TestReconcilerConcurrentReconcilersCASConflict(t *testing.T) {
	ctx := context.Background()
	store := newBarrierListMemoryStore()
	now := time.Now()
	rec := testRecord("race-1", StatePending)
	rec.LeaseUntil = now.Add(-time.Second)
	if err := store.PutIntent(ctx, rec); err != nil {
		t.Fatalf("PutIntent: %v", err)
	}

	var calls atomic.Int64
	handler := func(_ context.Context, _ IntentRecord) (ReconcileAction, error) {
		calls.Add(1)
		return ActionCommitted, nil
	}
	newReconciler := func() *OrphanReconciler {
		r := NewOrphanReconciler(store, ReconcilerConfig{MaxConcurrency: 1})
		r.now = func() time.Time { return now }
		if err := r.RegisterHandler(OpCreateBucket, handler); err != nil {
			t.Fatalf("RegisterHandler: %v", err)
		}
		return r
	}
	r1, r2 := newReconciler(), newReconciler()

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, r := range []*OrphanReconciler{r1, r2} {
		wg.Add(1)
		go func(r *OrphanReconciler) {
			defer wg.Done()
			errs <- r.RunOnce(ctx)
		}(r)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("RunOnce: %v", err)
		}
	}

	final, err := store.GetIntent(ctx, "race-1")
	if err != nil {
		t.Fatalf("GetIntent: %v", err)
	}
	if final.State != StateCommitted || final.Attempt != 2 {
		t.Fatalf("expected a single claim plus commit transition, got %+v", final)
	}
	stats1, stats2 := r1.Stats(), r2.Stats()
	if stats1.Resumed+stats2.Resumed != 1 {
		t.Fatalf("committed transitions = %d, want 1 (%+v, %+v)", stats1.Resumed+stats2.Resumed, stats1, stats2)
	}
	if stats1.Conflicts+stats2.Conflicts != 1 {
		t.Fatalf("CAS conflicts = %d, want 1 (%+v, %+v)", stats1.Conflicts+stats2.Conflicts, stats1, stats2)
	}
	if calls.Load() != 1 {
		t.Fatalf("handler calls = %d, want exactly 1 after atomic lease claim", calls.Load())
	}
}

func TestReconcilerRespectsMaxConcurrency(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	store := NewMemoryStore()
	now := time.Now()
	for i := 0; i < 6; i++ {
		id := "rec-" + string(rune('a'+i))
		rec := testRecord(id, StatePending)
		rec.LeaseUntil = now.Add(-time.Second)
		if err := store.PutIntent(ctx, rec); err != nil {
			t.Fatalf("PutIntent(%s): %v", id, err)
		}
	}

	var active atomic.Int64
	var maxActive atomic.Int64
	started := make(chan struct{}, 6)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() {
		releaseOnce.Do(func() { close(release) })
	}
	defer releaseAll()

	r := NewOrphanReconciler(store, ReconcilerConfig{MaxConcurrency: 2})
	r.now = func() time.Time { return now }
	if err := r.RegisterHandler(OpCreateBucket, func(_ context.Context, _ IntentRecord) (ReconcileAction, error) {
		cur := active.Add(1)
		for {
			old := maxActive.Load()
			if cur <= old || maxActive.CompareAndSwap(old, cur) {
				break
			}
		}
		started <- struct{}{}
		<-release
		active.Add(-1)
		return ActionCommitted, nil
	}); err != nil {
		t.Fatalf("RegisterHandler: %v", err)
	}

	errCh := make(chan error, 1)
	go func() { errCh <- r.RunOnce(ctx) }()

	waitStarted := func() {
		t.Helper()
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("timed out waiting for handler to start")
		}
	}
	waitStarted()
	waitStarted()
	select {
	case <-started:
		t.Fatal("more than MaxConcurrency handlers started concurrently")
	case <-time.After(50 * time.Millisecond):
	}
	releaseAll()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("RunOnce: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for RunOnce to finish")
	}
	if got := maxActive.Load(); got != 2 {
		t.Fatalf("max concurrent handlers = %d, want 2", got)
	}
	stats := r.Stats()
	if stats.Resumed != 6 || stats.Scanned != 6 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestReconcilerStartExitsCleanlyOnCancel(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	now := time.Now()
	rec := testRecord("start-1", StatePending)
	rec.LeaseUntil = now.Add(-time.Second)
	if err := store.PutIntent(ctx, rec); err != nil {
		t.Fatalf("PutIntent: %v", err)
	}
	called := make(chan struct{}, 1)
	r := NewOrphanReconciler(store, ReconcilerConfig{
		PollInterval:     5 * time.Millisecond,
		LeaseGracePeriod: 0,
		MaxConcurrency:   1,
	})
	r.now = func() time.Time { return now }
	if err := r.RegisterHandler(OpCreateBucket, func(_ context.Context, _ IntentRecord) (ReconcileAction, error) {
		select {
		case called <- struct{}{}:
		default:
		}
		return ActionCommitted, nil
	}); err != nil {
		t.Fatalf("RegisterHandler: %v", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- r.Start(runCtx) }()

	select {
	case <-called:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("Start did not invoke handler")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		got, err := store.GetIntent(ctx, "start-1")
		if err == nil && got.State == StateCommitted {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("intent was not committed by Start: rec=%+v err=%v", got, err)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned %v on cancellation, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not exit after context cancellation")
	}

	// Starting with an already-canceled context also exits cleanly.
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if err := r.Start(canceledCtx); err != nil {
		t.Fatalf("Start on canceled context returned %v, want nil", err)
	}
}

func TestReconcilerClaimsLeaseBeforeHandler(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	now := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	rec := testRecord("claim-1", StatePending)
	rec.LeaseUntil = now.Add(-time.Second)
	rec.OwnerID = "old-owner"
	if err := store.PutIntent(ctx, rec); err != nil {
		t.Fatalf("PutIntent: %v", err)
	}

	var checked atomic.Bool
	r := NewOrphanReconciler(store, ReconcilerConfig{MaxConcurrency: 1, LeaseDuration: time.Minute})
	r.now = func() time.Time { return now }
	if err := r.RegisterHandler(OpCreateBucket, func(_ context.Context, claimed IntentRecord) (ReconcileAction, error) {
		stored, err := store.GetIntent(ctx, claimed.ID)
		if err != nil {
			return ActionFailed, err
		}
		if claimed.Attempt != 1 || claimed.OwnerID == "old-owner" || claimed.OwnerID == "" {
			t.Errorf("handler received unclaimed record: %+v", claimed)
		}
		if !claimed.LeaseUntil.Equal(now.Add(time.Minute)) {
			t.Errorf("claimed LeaseUntil = %v, want %v", claimed.LeaseUntil, now.Add(time.Minute))
		}
		if stored.Attempt != 1 || stored.OwnerID != claimed.OwnerID {
			t.Errorf("store did not durably claim before handler: %+v", stored)
		}
		checked.Store(true)
		return ActionCommitted, nil
	}); err != nil {
		t.Fatalf("RegisterHandler: %v", err)
	}
	if err := r.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if !checked.Load() {
		t.Fatal("handler did not run")
	}
	final, err := store.GetIntent(ctx, "claim-1")
	if err != nil {
		t.Fatalf("GetIntent: %v", err)
	}
	if final.State != StateCommitted || final.Attempt != 2 {
		t.Fatalf("unexpected final record: %+v", final)
	}
}

type renewFailingStore struct {
	*MemoryStore
	failConflict bool
}

func (s *renewFailingStore) RenewLease(ctx context.Context, id string, expectedState OperationState, expectedAttempt int, ownerID string, leaseUntil time.Time) (IntentRecord, error) {
	if s.failConflict {
		return IntentRecord{}, ErrStateConflict
	}
	return IntentRecord{}, errors.New("transient renew failure")
}

func TestReconcilerBoundsHandlerByLeaseWhenRenewalFails(t *testing.T) {
	ctx := context.Background()
	base := NewMemoryStore()
	store := &renewFailingStore{MemoryStore: base}
	now := time.Now()
	rec := testRecord("lease-bound", StatePending)
	rec.LeaseUntil = now.Add(-time.Second)
	if err := store.PutIntent(ctx, rec); err != nil {
		t.Fatalf("PutIntent: %v", err)
	}
	ctxSeen := make(chan struct{}, 1)
	r := NewOrphanReconciler(store, ReconcilerConfig{
		PollInterval:      time.Millisecond,
		LeaseDuration:     30 * time.Millisecond,
		MaxConcurrency:    1,
		BackoffBase:       time.Millisecond,
		TerminalRetention: time.Hour,
	})
	r.now = func() time.Time { return now }
	if err := r.RegisterHandler(OpCreateBucket, func(handlerCtx context.Context, _ IntentRecord) (ReconcileAction, error) {
		<-handlerCtx.Done()
		ctxSeen <- struct{}{}
		return ActionCommitted, nil
	}); err != nil {
		t.Fatalf("RegisterHandler: %v", err)
	}
	start := time.Now()
	if err := r.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("RunOnce did not bound handler by lease: elapsed=%s", elapsed)
	}
	select {
	case <-ctxSeen:
	case <-time.After(time.Second):
		t.Fatal("handler context was not canceled at lease expiry")
	}
	final, err := base.GetIntent(ctx, "lease-bound")
	if err != nil {
		t.Fatalf("GetIntent: %v", err)
	}
	if final.State != StatePending || final.Attempt != 1 {
		t.Fatalf("expired-lease handler result was written back: %+v", final)
	}
	if r.Stats().Resumed != 0 {
		t.Fatalf("expired-lease handler counted as resumed: %+v", r.Stats())
	}
}

func TestReconcilerHeartbeatRenewsLeaseDuringLongHandler(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	now := time.Now()
	rec := testRecord("long-handler", StatePending)
	rec.LeaseUntil = now.Add(-time.Second)
	if err := store.PutIntent(ctx, rec); err != nil {
		t.Fatalf("PutIntent: %v", err)
	}
	r := NewOrphanReconciler(store, ReconcilerConfig{
		PollInterval:      time.Millisecond,
		LeaseDuration:     40 * time.Millisecond,
		MaxConcurrency:    1,
		TerminalRetention: time.Hour,
	})
	renewed := false
	if err := r.RegisterHandler(OpCreateBucket, func(_ context.Context, rec IntentRecord) (ReconcileAction, error) {
		initialLease := rec.LeaseUntil
		time.Sleep(120 * time.Millisecond)
		stored, err := store.GetIntent(ctx, rec.ID)
		if err == nil && stored.LeaseUntil.After(initialLease) && stored.Attempt == rec.Attempt {
			renewed = true
		}
		return ActionCommitted, nil
	}); err != nil {
		t.Fatalf("RegisterHandler: %v", err)
	}
	if err := r.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if !renewed {
		t.Fatal("lease was not renewed during a long-running handler")
	}
	final, err := store.GetIntent(ctx, "long-handler")
	if err != nil {
		t.Fatalf("GetIntent: %v", err)
	}
	if final.State != StateCommitted || final.Attempt != 2 {
		t.Fatalf("final record = %+v, want committed after renewed lease", final)
	}
}

func TestReconcilerStaleOwnerCannotCompleteAfterTakeover(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	now := time.Now()
	rec := testRecord("takeover", StatePending)
	rec.LeaseUntil = now.Add(-time.Second)
	if err := store.PutIntent(ctx, rec); err != nil {
		t.Fatalf("PutIntent: %v", err)
	}
	claimed1, err := store.ClaimIntent(ctx, "takeover", StatePending, rec.Attempt, "owner-1", now.Add(time.Millisecond))
	if err != nil {
		t.Fatalf("ClaimIntent owner1: %v", err)
	}
	claimed2, err := store.ClaimIntent(ctx, "takeover", StatePending, claimed1.Attempt, "owner-2", now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ClaimIntent owner2: %v", err)
	}
	if _, err := store.UpdateStateFenced(ctx, "takeover", StatePending, StateCommitted, "late winner", claimed1.Attempt, claimed1.OwnerID, time.Time{}); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("stale owner UpdateStateFenced error = %v, want ErrStateConflict", err)
	}
	if _, err := store.RenewLease(ctx, "takeover", StatePending, claimed1.Attempt, claimed1.OwnerID, now.Add(time.Hour)); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("stale owner RenewLease error = %v, want ErrStateConflict", err)
	}
	if _, err := store.UpdateStateFenced(ctx, "takeover", StatePending, StateFailed, "new owner failed", claimed2.Attempt, claimed2.OwnerID, time.Time{}); err != nil {
		t.Fatalf("new owner UpdateStateFenced: %v", err)
	}
	final, err := store.GetIntent(ctx, "takeover")
	if err != nil {
		t.Fatalf("GetIntent: %v", err)
	}
	if final.State != StateFailed || final.OwnerID != "owner-2" {
		t.Fatalf("final record = %+v", final)
	}
}

type flakyListStore struct {
	*MemoryStore
	mu       sync.Mutex
	failures int
	calls    int
}

func (s *flakyListStore) ListPending(ctx context.Context) ([]IntentRecord, error) {
	s.mu.Lock()
	s.calls++
	if s.failures > 0 {
		s.failures--
		s.mu.Unlock()
		return nil, errors.New("transient list failure")
	}
	s.mu.Unlock()
	return s.MemoryStore.ListPending(ctx)
}

func TestReconcilerStartLogsAndContinuesOnTransientErrors(t *testing.T) {
	ctx := context.Background()
	base := NewMemoryStore()
	store := &flakyListStore{MemoryStore: base, failures: 2}
	now := time.Now()
	rec := testRecord("start-flaky", StatePending)
	rec.LeaseUntil = now.Add(-time.Second)
	if err := base.PutIntent(ctx, rec); err != nil {
		t.Fatalf("PutIntent: %v", err)
	}
	r := NewOrphanReconciler(store, ReconcilerConfig{
		PollInterval:      time.Millisecond,
		LeaseGracePeriod:  0,
		MaxConcurrency:    1,
		BackoffBase:       2 * time.Millisecond,
		MaxBackoff:        10 * time.Millisecond,
		TerminalRetention: time.Hour,
	})
	r.now = func() time.Time { return now }
	if err := r.RegisterHandler(OpCreateBucket, func(context.Context, IntentRecord) (ReconcileAction, error) {
		return ActionCommitted, nil
	}); err != nil {
		t.Fatalf("RegisterHandler: %v", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- r.Start(runCtx) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		got, err := base.GetIntent(ctx, "start-flaky")
		if err == nil && got.State == StateCommitted {
			break
		}
		select {
		case err := <-errCh:
			cancel()
			t.Fatalf("Start exited on transient error: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("Start did not reconcile after transient errors: rec=%+v err=%v", got, err)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned %v on cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not exit after cancellation")
	}
	store.mu.Lock()
	calls := store.calls
	store.mu.Unlock()
	if calls < 3 {
		t.Fatalf("ListPending calls = %d, want at least 3 (two failures + success)", calls)
	}
}

func TestReconcilerAttemptCapBackoffAndTerminalGC(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	now := time.Date(2026, 6, 7, 8, 9, 10, 0, time.UTC)

	capped := testRecord("capped", StatePending)
	capped.Attempt = 3
	capped.OwnerID = "owner-old"
	capped.LeaseUntil = now.Add(-time.Minute)
	if err := store.PutIntent(ctx, capped); err != nil {
		t.Fatalf("PutIntent capped: %v", err)
	}
	expired := testRecord("old-terminal", StateCommitted)
	expired.UpdatedAt = now.Add(-2 * time.Hour)
	if err := store.PutIntent(ctx, expired); err != nil {
		t.Fatalf("PutIntent terminal: %v", err)
	}
	freshTerminal := testRecord("fresh-terminal", StateFailed)
	freshTerminal.UpdatedAt = now.Add(-time.Minute)
	if err := store.PutIntent(ctx, freshTerminal); err != nil {
		t.Fatalf("PutIntent fresh terminal: %v", err)
	}
	retryRec := testRecord("retry-backoff", StatePending)
	retryRec.LeaseUntil = now.Add(-time.Minute)
	if err := store.PutIntent(ctx, retryRec); err != nil {
		t.Fatalf("PutIntent retry: %v", err)
	}

	var calls int
	var mu sync.Mutex
	r := NewOrphanReconciler(store, ReconcilerConfig{
		PollInterval:      time.Millisecond,
		LeaseDuration:     10 * time.Millisecond,
		MaxConcurrency:    4,
		MaxAttempts:       3,
		BackoffBase:       10 * time.Second,
		MaxBackoff:        time.Minute,
		TerminalRetention: time.Hour,
	})
	r.now = func() time.Time { return now }
	if err := r.RegisterHandler(OpCreateBucket, func(_ context.Context, rec IntentRecord) (ReconcileAction, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		if rec.ID == "retry-backoff" {
			return ActionRetry, errors.New("retry later")
		}
		return ActionCommitted, nil
	}); err != nil {
		t.Fatalf("RegisterHandler: %v", err)
	}
	if err := r.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if got, err := store.GetIntent(ctx, "capped"); err != nil || got.State != StateFailed || !strings.Contains(got.LastError, "attempt limit") {
		t.Fatalf("attempt-capped record = %+v err=%v", got, err)
	}
	if _, err := store.GetIntent(ctx, "old-terminal"); !errors.Is(err, ErrIntentNotFound) {
		t.Fatalf("old terminal record was not garbage-collected: err=%v", err)
	}
	if got, err := store.GetIntent(ctx, "fresh-terminal"); err != nil || got.State != StateFailed {
		t.Fatalf("fresh terminal record removed: %+v err=%v", got, err)
	}
	retried, err := store.GetIntent(ctx, "retry-backoff")
	if err != nil {
		t.Fatalf("GetIntent retry: %v", err)
	}
	if retried.State != StatePending || retried.Attempt != 2 || retried.NextAttemptAt.IsZero() {
		t.Fatalf("retry record = %+v", retried)
	}
	mu.Lock()
	firstCalls := calls
	mu.Unlock()
	if firstCalls != 1 {
		t.Fatalf("handler calls = %d, want 1", firstCalls)
	}

	// Lease has expired but backoff has not: the handler must not run yet.
	now = now.Add(5 * time.Second)
	if err := r.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce during backoff: %v", err)
	}
	mu.Lock()
	if calls != 1 {
		mu.Unlock()
		t.Fatalf("handler ran during backoff: calls=%d", calls)
	}
	mu.Unlock()

	// After the backoff window the retry runs again.
	now = now.Add(6 * time.Second)
	if err := r.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce after backoff: %v", err)
	}
	mu.Lock()
	if calls != 2 {
		mu.Unlock()
		t.Fatalf("handler did not run after backoff: calls=%d", calls)
	}
	mu.Unlock()
}

func TestReconcilerIsolatesCorruptRecordsAndStartContinues(t *testing.T) {
	ctx := context.Background()
	client := newMockFileClient()
	store := NewFileStore(client, "/cosi/journal")
	now := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	rec := testRecord("live-1", StatePending)
	rec.LeaseUntil = now.Add(-time.Second)
	if err := store.PutIntent(ctx, rec); err != nil {
		t.Fatalf("PutIntent: %v", err)
	}
	client.putRaw("/cosi/journal/empty.json", []byte{})
	client.putRaw("/cosi/journal/corrupt.json", []byte(`{not-json`))
	client.putRaw("/cosi/journal/forged.json", []byte(`{"id":"other","kind":"create_bucket","state":"pending"}`))

	var calls atomic.Int64
	r := NewOrphanReconciler(store, ReconcilerConfig{
		PollInterval:   2 * time.Millisecond,
		MaxConcurrency: 1,
	})
	r.now = func() time.Time { return now }
	if err := r.RegisterHandler(OpCreateBucket, func(_ context.Context, rec IntentRecord) (ReconcileAction, error) {
		calls.Add(1)
		return ActionCommitted, nil
	}); err != nil {
		t.Fatalf("RegisterHandler: %v", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- r.Start(runCtx) }()
	defer cancel()

	deadline := time.Now().Add(2 * time.Second)
	for {
		got, err := store.GetIntent(ctx, "live-1")
		if err == nil && got.State == StateCommitted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("corrupt records prevented reconciliation: rec=%+v err=%v", got, err)
		}
		time.Sleep(time.Millisecond)
	}
	stats := r.Stats()
	if stats.Corrupt < 3 {
		t.Fatalf("Corrupt = %d, want at least 3", stats.Corrupt)
	}
	corruptSet := map[string]bool{}
	for _, name := range stats.CorruptFiles {
		corruptSet[name] = true
	}
	for _, want := range []string{"empty.json", "corrupt.json", "forged.json"} {
		if !corruptSet[want] {
			t.Fatalf("CorruptFiles = %v, missing %q", stats.CorruptFiles, want)
		}
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned %v after cancellation, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not exit after cancellation")
	}
	if calls.Load() != 1 {
		t.Fatalf("handler calls = %d, want 1", calls.Load())
	}
}
