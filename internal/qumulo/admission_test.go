package qumulo

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAdmissionConcurrencyCap(t *testing.T) {
	a := NewAdmissionController(AdmissionConfig{
		MaxConcurrent: 2,
		MaxQueue:      10,
		WaitTimeout:   time.Second,
	})
	ctx := context.Background()
	rel1, err := a.Acquire(ctx, "array-a")
	if err != nil {
		t.Fatalf("acquire 1: %v", err)
	}
	rel2, err := a.Acquire(ctx, "array-a")
	if err != nil {
		t.Fatalf("acquire 2: %v", err)
	}

	acquired := make(chan func(), 1)
	go func() {
		rel, err := a.Acquire(ctx, "array-a")
		if err != nil {
			t.Errorf("acquire 3: %v", err)
			acquired <- nil
			return
		}
		acquired <- rel
	}()
	// Third caller must remain queued while two slots are active.
	waitUntil(t, time.Second, func() bool { return a.Stats().Queued == 1 })
	select {
	case <-acquired:
		t.Fatal("third caller acquired beyond concurrency cap")
	case <-time.After(20 * time.Millisecond):
	}
	stats := a.Stats()
	if stats.Active != 2 || stats.Queued != 1 {
		t.Fatalf("stats = %+v, want active=2 queued=1", stats)
	}

	rel1()
	select {
	case rel3 := <-acquired:
		if rel3 == nil {
			t.Fatal("third acquire failed")
		}
		rel3()
	case <-time.After(time.Second):
		t.Fatal("third caller not granted after release")
	}
	rel2()

	waitUntil(t, time.Second, func() bool {
		s := a.Stats()
		return s.Active == 0 && s.Queued == 0 && s.Completed == 3
	})
}

func TestAdmissionPerArrayIsolation(t *testing.T) {
	a := NewAdmissionController(AdmissionConfig{
		MaxConcurrent: 1,
		MaxQueue:      1,
		WaitTimeout:   time.Second,
	})
	ctx := context.Background()
	relA, err := a.Acquire(ctx, "array-a")
	if err != nil {
		t.Fatalf("acquire array-a: %v", err)
	}
	defer relA()

	relB, err := a.Acquire(ctx, "array-b")
	if err != nil {
		t.Fatalf("acquire array-b should not block on array-a: %v", err)
	}
	relB()
}

func TestAdmissionFIFOFairness(t *testing.T) {
	a := NewAdmissionController(AdmissionConfig{
		MaxConcurrent: 1,
		MaxQueue:      8,
		WaitTimeout:   time.Second,
	})
	ctx := context.Background()
	initial, err := a.Acquire(ctx, "array-a")
	if err != nil {
		t.Fatalf("initial acquire: %v", err)
	}

	const waiters = 5
	order := make(chan int, waiters)
	var wg sync.WaitGroup
	for i := 1; i <= waiters; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			rel, err := a.Acquire(ctx, "array-a")
			if err != nil {
				t.Errorf("waiter %d: %v", id, err)
				return
			}
			order <- id
			rel()
		}(i)
		// Ensure each waiter is enqueued before the next one starts so the
		// expected FIFO order is unambiguous.
		waitUntil(t, time.Second, func() bool { return a.Stats().Queued == i })
	}

	initial()
	got := make([]int, 0, waiters)
	deadline := time.After(2 * time.Second)
	for len(got) < waiters {
		select {
		case id := <-order:
			got = append(got, id)
		case <-deadline:
			t.Fatalf("timed out waiting for waiters, got order %v", got)
		}
	}
	wg.Wait()
	for i, id := range got {
		if id != i+1 {
			t.Fatalf("FIFO order = %v, want [1 2 3 4 5]", got)
		}
	}
	waitUntil(t, time.Second, func() bool {
		s := a.Stats()
		return s.Active == 0 && s.Queued == 0 && s.Completed == waiters+1
	})
}

func TestAdmissionQueueFull(t *testing.T) {
	a := NewAdmissionController(AdmissionConfig{
		MaxConcurrent: 1,
		MaxQueue:      2,
		WaitTimeout:   time.Second,
	})
	ctx := context.Background()
	initial, err := a.Acquire(ctx, "array-a")
	if err != nil {
		t.Fatalf("initial acquire: %v", err)
	}

	waitCtx, cancelWait := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, err := a.Acquire(waitCtx, "array-a")
			if rel != nil {
				rel()
			}
			errs <- err
		}()
	}
	waitUntil(t, time.Second, func() bool { return a.Stats().Queued == 2 })

	if _, err := a.Acquire(ctx, "array-a"); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("over-capacity error = %v, want ErrQueueFull", err)
	}
	if got := a.Stats().Rejected; got != 1 {
		t.Fatalf("Rejected = %d, want 1", got)
	}

	cancelWait()
	wg.Wait()
	close(errs)
	for err := range errs {
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("queued waiter error = %v, want context.Canceled", err)
		}
	}
	initial()
	waitUntil(t, time.Second, func() bool { return a.Stats().Active == 0 })
}

func TestAdmissionWaitTimeout(t *testing.T) {
	a := NewAdmissionController(AdmissionConfig{
		MaxConcurrent: 1,
		MaxQueue:      1,
		WaitTimeout:   30 * time.Millisecond,
	})
	ctx := context.Background()
	initial, err := a.Acquire(ctx, "array-a")
	if err != nil {
		t.Fatalf("initial acquire: %v", err)
	}
	defer initial()

	start := time.Now()
	_, err = a.Acquire(ctx, "array-a")
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrAdmissionTimeout) {
		t.Fatalf("timed-out Acquire error = %v, want context.DeadlineExceeded/ErrAdmissionTimeout", err)
	}
	if elapsed < 15*time.Millisecond {
		t.Fatalf("Acquire returned too early: %s", elapsed)
	}
	stats := a.Stats()
	if stats.Queued != 0 || stats.Rejected != 1 {
		t.Fatalf("stats after timeout = %+v, want queued=0 rejected=1", stats)
	}
}

func TestAdmissionCanceledContextBeforeAcquire(t *testing.T) {
	a := NewAdmissionController(AdmissionConfig{MaxConcurrent: 1, MaxQueue: 1})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.Acquire(ctx, "array-a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Acquire with canceled ctx = %v, want context.Canceled", err)
	}
}

func TestAdmissionDoReleasesOnErrorAndPanic(t *testing.T) {
	a := NewAdmissionController(AdmissionConfig{
		MaxConcurrent: 1,
		MaxQueue:      1,
		WaitTimeout:   time.Second,
	})
	ctx := context.Background()
	boom := errors.New("boom")
	if err := a.Do(ctx, "array-a", func() error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("Do error = %v, want boom", err)
	}
	if err := a.Do(ctx, "array-a", func(context.Context) error { return nil }); err != nil {
		t.Fatalf("Do success error = %v", err)
	}
	func() {
		defer func() { _ = recover() }()
		_ = a.Do(ctx, "array-a", func() error { panic("boom") })
	}()
	if stats := a.Stats(); stats.Active != 0 || stats.Completed != 3 {
		t.Fatalf("stats = %+v, want active=0 completed=3", stats)
	}
}

func TestAdmissionConcurrentStress(t *testing.T) {
	const (
		maxConcurrent = 3
		goroutines    = 40
		iterations    = 25
	)
	a := NewAdmissionController(AdmissionConfig{
		MaxConcurrent: maxConcurrent,
		MaxQueue:      100,
		WaitTimeout:   2 * time.Second,
	})

	var (
		active    atomic.Int32
		peak      atomic.Int32
		completed atomic.Int64
		wg        sync.WaitGroup
	)
	ctx := context.Background()
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				err := a.Do(ctx, "array-a", func() error {
					n := active.Add(1)
					for {
						p := peak.Load()
						if n <= p || peak.CompareAndSwap(p, n) {
							break
						}
					}
					time.Sleep(50 * time.Microsecond)
					active.Add(-1)
					completed.Add(1)
					return nil
				})
				if err != nil {
					t.Errorf("goroutine %d iteration %d: %v", id, i, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	if peak.Load() > maxConcurrent {
		t.Fatalf("observed peak concurrency %d, exceeds cap %d", peak.Load(), maxConcurrent)
	}
	if completed.Load() != goroutines*iterations {
		t.Fatalf("completed = %d, want %d", completed.Load(), goroutines*iterations)
	}
	stats := a.Stats()
	if stats.Active != 0 || stats.Queued != 0 {
		t.Fatalf("final stats = %+v, want active=0 queued=0", stats)
	}
	if stats.Completed != uint64(goroutines*iterations) {
		t.Fatalf("stats.Completed = %d, want %d", stats.Completed, goroutines*iterations)
	}
	if stats.Rejected != 0 {
		t.Fatalf("stats.Rejected = %d, want 0", stats.Rejected)
	}
}

func TestAdmissionEvictsIdleLimiters(t *testing.T) {
	a := NewAdmissionController(AdmissionConfig{
		MaxConcurrent: 1,
		MaxQueue:      1,
		WaitTimeout:   time.Second,
	})
	ctx := context.Background()
	arraysLen := func() int {
		a.mu.Lock()
		defer a.mu.Unlock()
		return len(a.arrays)
	}

	rel, err := a.Acquire(ctx, "array-a")
	if err != nil {
		t.Fatalf("acquire active: %v", err)
	}
	if got := arraysLen(); got != 1 {
		t.Fatalf("arrays len = %d while active, want 1", got)
	}

	acquired := make(chan func(), 1)
	waiterDone := make(chan error, 1)
	go func() {
		relWaiter, err := a.Acquire(ctx, "array-a")
		if err != nil {
			waiterDone <- err
			return
		}
		acquired <- relWaiter
		waiterDone <- nil
	}()
	waitUntil(t, time.Second, func() bool { return a.Stats().Queued == 1 })
	if got := arraysLen(); got != 1 {
		t.Fatalf("arrays len = %d with active+queued, want 1", got)
	}

	// A queue-full rejection must not leak a ref on the existing limiter.
	if _, err := a.Acquire(ctx, "array-a"); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("over-capacity error = %v, want ErrQueueFull", err)
	}
	if got := arraysLen(); got != 1 {
		t.Fatalf("arrays len = %d after queue-full rejection, want 1", got)
	}

	// Releasing the active slot hands it to the queued caller on the same
	// limiter, which must remain mapped until that caller also releases.
	rel()
	var relWaiter func()
	select {
	case relWaiter = <-acquired:
	case err := <-waiterDone:
		t.Fatalf("queued waiter failed: %v", err)
	case <-time.After(time.Second):
		t.Fatal("queued waiter was not granted the slot")
	}
	if got := arraysLen(); got != 1 {
		t.Fatalf("arrays len = %d while waiter active, want 1", got)
	}
	relWaiter()
	if err := <-waiterDone; err != nil {
		t.Fatalf("waiter error = %v", err)
	}

	waitUntil(t, time.Second, func() bool {
		s := a.Stats()
		return s.Active == 0 && s.Queued == 0 && arraysLen() == 0
	})
	if got := arraysLen(); got != 0 {
		t.Fatalf("arrays len = %d after work drained, want 0", got)
	}

	// A fresh acquire for the same array after eviction starts a clean limiter
	// and is evicted again once released.
	rel, err = a.Acquire(ctx, "array-a")
	if err != nil {
		t.Fatalf("reacquire after eviction: %v", err)
	}
	if got := arraysLen(); got != 1 {
		t.Fatalf("arrays len = %d after reacquire, want 1", got)
	}
	rel()
	waitUntil(t, time.Second, func() bool { return arraysLen() == 0 })

	// Canceled waiters also relinquish their ref and allow eviction.
	rel, err = a.Acquire(ctx, "array-b")
	if err != nil {
		t.Fatalf("acquire array-b: %v", err)
	}
	waitCtx, cancel := context.WithCancel(ctx)
	canceledErr := make(chan error, 1)
	go func() {
		_, err := a.Acquire(waitCtx, "array-b")
		canceledErr <- err
	}()
	waitUntil(t, time.Second, func() bool { return a.Stats().Queued == 1 })
	cancel()
	if err := <-canceledErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled waiter error = %v, want context.Canceled", err)
	}
	if got := arraysLen(); got != 1 {
		t.Fatalf("arrays len = %d while array-b active, want 1", got)
	}
	rel()
	waitUntil(t, time.Second, func() bool { return arraysLen() == 0 })
}
