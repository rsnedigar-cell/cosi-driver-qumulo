package qumulo

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock() *testClock {
	return &testClock{t: time.Unix(1_700_000_000, 0)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("condition not met within %s", timeout)
}

func TestInventoryCacheSingleflightCoalescesTenCallers(t *testing.T) {
	cfg := CacheConfig{TTL: time.Minute, MaxEntries: 16}
	c := newInventoryCacheWithClock[string](cfg, newTestClock().Now)

	var (
		calls   atomic.Int32
		started = make(chan struct{})
		finish  = make(chan struct{})
	)
	loader := func(ctx context.Context) (string, error) {
		calls.Add(1)
		close(started)
		<-finish
		return "shared-value", nil
	}

	const callers = 10
	results := make([]string, callers)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = c.GetOrLoad(context.Background(), "exports", loader)
		}(i)
	}
	<-started
	// Wait until every caller has observed a miss / joined the flight.
	waitUntil(t, time.Second, func() bool {
		s := c.Stats()
		return s.Misses == callers && s.Coalesced == callers-1
	})
	close(finish)
	wg.Wait()

	for i := 0; i < callers; i++ {
		if errs[i] != nil {
			t.Fatalf("caller %d error = %v", i, errs[i])
		}
		if results[i] != "shared-value" {
			t.Fatalf("caller %d result = %q", i, results[i])
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("loader calls = %d, want 1", got)
	}
	stats := c.Stats()
	if stats.Misses != callers || stats.Coalesced != callers-1 || stats.Hits != 0 {
		t.Fatalf("stats = %+v, want misses=%d coalesced=%d hits=0", stats, callers, callers-1)
	}

	// A following call is served from cache without invoking the loader.
	got, err := c.GetOrLoad(context.Background(), "exports", loader)
	if err != nil || got != "shared-value" {
		t.Fatalf("cached get = %q, %v", got, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("loader calls after cached get = %d, want 1", calls.Load())
	}
	if c.Stats().Hits != 1 {
		t.Fatalf("hits = %d, want 1", c.Stats().Hits)
	}
}

func TestInventoryCacheCallerCancelDoesNotAbortSharedFlight(t *testing.T) {
	c := newInventoryCacheWithClock[string](CacheConfig{TTL: time.Minute, MaxEntries: 4}, newTestClock().Now)

	var (
		calls   atomic.Int32
		finish  = make(chan struct{})
		started = make(chan struct{})
	)
	loader := func(ctx context.Context) (string, error) {
		calls.Add(1)
		close(started)
		<-finish
		return "completed", nil
	}

	firstCtx, cancelFirst := context.WithCancel(context.Background())
	defer cancelFirst()
	firstErr := make(chan error, 1)
	go func() {
		_, err := c.GetOrLoad(firstCtx, "users", loader)
		firstErr <- err
	}()
	<-started

	secondResult := make(chan string, 1)
	secondErr := make(chan error, 1)
	go func() {
		v, err := c.GetOrLoad(context.Background(), "users", loader)
		secondResult <- v
		secondErr <- err
	}()
	waitUntil(t, time.Second, func() bool { return c.Stats().Coalesced == 1 })

	cancelFirst()
	select {
	case err := <-firstErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled caller error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled caller did not return promptly")
	}

	// The shared load must still finish for the remaining caller.
	close(finish)
	select {
	case v := <-secondResult:
		if v != "completed" {
			t.Fatalf("second result = %q", v)
		}
	case <-time.After(time.Second):
		t.Fatal("second caller did not receive result")
	}
	if err := <-secondErr; err != nil {
		t.Fatalf("second caller error = %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("loader calls = %d, want 1", calls.Load())
	}
	if v, ok := c.Get("users"); !ok || v != "completed" {
		t.Fatalf("cached value = %q, %v; want completed, true", v, ok)
	}
}

func TestInventoryCacheTTLExpiry(t *testing.T) {
	clock := newTestClock()
	c := newInventoryCacheWithClock[string](CacheConfig{TTL: 10 * time.Second, MaxEntries: 4}, clock.Now)

	var calls atomic.Int32
	loader := func() (string, error) {
		n := calls.Add(1)
		return "v" + string(rune('0'+n)), nil
	}
	if v, err := c.GetOrLoad(context.Background(), "buckets", loader); err != nil || v != "v1" {
		t.Fatalf("first load = %q, %v", v, err)
	}
	if v, err := c.GetOrLoad(context.Background(), "buckets", loader); err != nil || v != "v1" {
		t.Fatalf("cached load = %q, %v", v, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}

	clock.Advance(10 * time.Second)
	if v, err := c.GetOrLoad(context.Background(), "buckets", loader); err != nil || v != "v2" {
		t.Fatalf("post-expiry load = %q, %v", v, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls after expiry = %d, want 2", calls.Load())
	}

	// Direct Get also observes expiry.
	c.Set("other", "x")
	if v, ok := c.Get("other"); !ok || v != "x" {
		t.Fatalf("Get(other) = %q, %v", v, ok)
	}
	clock.Advance(11 * time.Second)
	if v, ok := c.Get("other"); ok || v != "" {
		t.Fatalf("expired Get(other) = %q, %v; want zero, false", v, ok)
	}
}

func TestInventoryCacheInvalidationHooks(t *testing.T) {
	clock := newTestClock()
	c := newInventoryCacheWithClock[string](CacheConfig{TTL: time.Hour, MaxEntries: 16}, clock.Now)
	c.Set("export/a", "a")
	c.Set("export/b", "b")
	c.Set("bucket/c", "c")

	c.Invalidate("export/a")
	if _, ok := c.Get("export/a"); ok {
		t.Fatal("export/a still present after Invalidate")
	}
	if v, ok := c.Get("export/b"); !ok || v != "b" {
		t.Fatalf("export/b = %q, %v", v, ok)
	}

	c.InvalidatePrefix("export/")
	if _, ok := c.Get("export/b"); ok {
		t.Fatal("export/b still present after InvalidatePrefix")
	}
	if v, ok := c.Get("bucket/c"); !ok || v != "c" {
		t.Fatalf("bucket/c = %q, %v", v, ok)
	}

	c.Clear()
	if _, ok := c.Get("bucket/c"); ok {
		t.Fatal("bucket/c still present after Clear")
	}
	if got := len(c.entries); got != 0 {
		t.Fatalf("entries len = %d, want 0", got)
	}
}

func TestInventoryCacheInvalidateDetachesInflight(t *testing.T) {
	c := newInventoryCacheWithClock[string](CacheConfig{TTL: time.Hour, MaxEntries: 4}, newTestClock().Now)

	started := make(chan struct{})
	release := make(chan struct{})
	loader := func(context.Context) (string, error) {
		close(started)
		<-release
		return "stale", nil
	}
	done := make(chan error, 1)
	go func() {
		_, err := c.GetOrLoad(context.Background(), "key", loader)
		done <- err
	}()
	<-started
	c.Invalidate("key")
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("inflight load error = %v", err)
	}
	if _, ok := c.Get("key"); ok {
		t.Fatal("invalidated inflight result repopulated cache")
	}
}

func TestInventoryCacheBoundedEviction(t *testing.T) {
	clock := newTestClock()
	c := newInventoryCacheWithClock[int](CacheConfig{TTL: time.Hour, MaxEntries: 3}, clock.Now)

	c.Set("k1", 1)
	c.Set("k2", 2)
	c.Set("k3", 3)
	// Touch k1 so k2 becomes the least recently used.
	if v, ok := c.Get("k1"); !ok || v != 1 {
		t.Fatalf("Get(k1) = %d, %v", v, ok)
	}
	c.Set("k4", 4)

	if _, ok := c.Get("k2"); ok {
		t.Fatal("k2 should have been evicted")
	}
	for _, key := range []string{"k1", "k3", "k4"} {
		if _, ok := c.Get(key); !ok {
			t.Fatalf("%s should remain cached", key)
		}
	}
	if got := len(c.entries); got != 3 {
		t.Fatalf("entries len = %d, want 3", got)
	}
	if ev := c.Stats().Evictions; ev != 1 {
		t.Fatalf("Evictions = %d, want 1", ev)
	}
}

func TestInventoryCacheConcurrentMixedAccess(t *testing.T) {
	c := NewInventoryCache[string](CacheConfig{TTL: time.Minute, MaxEntries: 8})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				key := string(rune('a' + (id+j)%10))
				_, err := c.GetOrLoad(context.Background(), key, func(context.Context) (string, error) {
					return key, nil
				})
				if err != nil {
					t.Errorf("GetOrLoad error = %v", err)
					return
				}
				c.Get(key)
				if j%10 == 0 {
					c.Invalidate(key)
				}
				if j%17 == 0 {
					c.InvalidatePrefix("a")
				}
				c.Stats()
			}
		}(i)
	}
	wg.Wait()
	if got := len(c.entries); got > 8 {
		t.Fatalf("entries len = %d, exceeds MaxEntries", got)
	}
}

func (c *InventoryCache[T]) flightCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.flights)
}

func TestInventoryCacheRejectsAlreadyCanceledContext(t *testing.T) {
	c := newInventoryCacheWithClock[string](CacheConfig{TTL: time.Minute, MaxEntries: 4}, newTestClock().Now)

	var calls atomic.Int32
	loader := func(context.Context) (string, error) {
		calls.Add(1)
		return "value", nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	got, err := c.GetOrLoad(ctx, "exports", loader)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("GetOrLoad error = %v, want context.Canceled", err)
	}
	if got != "" {
		t.Fatalf("GetOrLoad value = %q, want zero", got)
	}
	if calls.Load() != 0 {
		t.Fatalf("loader calls = %d, want 0", calls.Load())
	}
	if n := c.flightCount(); n != 0 {
		t.Fatalf("flights = %d, want 0", n)
	}
	if _, ok := c.Get("exports"); ok {
		t.Fatal("canceled caller populated cache")
	}
}

func TestInventoryCacheFlightTimeoutRetiresFlight(t *testing.T) {
	c := newInventoryCacheWithClock[string](CacheConfig{
		TTL:           time.Minute,
		MaxEntries:    4,
		FlightTimeout: 25 * time.Millisecond,
	}, newTestClock().Now)

	started := make(chan struct{})
	release := make(chan struct{})
	blockingLoader := func(context.Context) (string, error) {
		close(started)
		<-release
		return "too-late", nil
	}

	type result struct {
		value string
		err   error
	}
	done := make(chan result, 1)
	go func() {
		v, err := c.GetOrLoad(context.Background(), "exports", blockingLoader)
		done <- result{value: v, err: err}
	}()
	<-started

	select {
	case res := <-done:
		if !errors.Is(res.err, context.DeadlineExceeded) {
			t.Fatalf("timed-out flight error = %v, want context.DeadlineExceeded", res.err)
		}
		if res.value != "" {
			t.Fatalf("timed-out flight value = %q, want zero", res.value)
		}
	case <-time.After(time.Second):
		t.Fatal("flight did not retire at FlightTimeout")
	}

	if n := c.flightCount(); n != 0 {
		t.Fatalf("flights = %d, want 0 after timeout", n)
	}
	if _, ok := c.Get("exports"); ok {
		t.Fatal("timed-out flight populated cache")
	}

	// The key is reusable immediately after the flight times out.
	v, err := c.GetOrLoad(context.Background(), "exports", func() (string, error) {
		return "fresh", nil
	})
	if err != nil || v != "fresh" {
		t.Fatalf("post-timeout load = %q, %v; want fresh, nil", v, err)
	}

	// Let the abandoned loader goroutine finish cleanly.
	close(release)
	waitUntil(t, time.Second, func() bool { return c.flightCount() == 0 })
}

func TestInventoryCachePanickingLoaderReleasesAllWaiters(t *testing.T) {
	c := newInventoryCacheWithClock[string](CacheConfig{
		TTL:           time.Minute,
		MaxEntries:    4,
		FlightTimeout: time.Second,
	}, newTestClock().Now)

	started := make(chan struct{})
	release := make(chan struct{})
	panickingLoader := func(context.Context) (string, error) {
		close(started)
		<-release
		panic("loader exploded")
	}

	const callers = 4
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		go func() {
			_, err := c.GetOrLoad(context.Background(), "exports", panickingLoader)
			errs <- err
		}()
	}
	<-started
	waitUntil(t, time.Second, func() bool { return c.Stats().Coalesced == callers-1 })
	close(release)

	for i := 0; i < callers; i++ {
		select {
		case err := <-errs:
			if err == nil || !strings.Contains(err.Error(), "panic") {
				t.Fatalf("panicking loader error = %v, want panic error", err)
			}
		case <-time.After(time.Second):
			t.Fatalf("waiter %d was not released after loader panic", i)
		}
	}

	if n := c.flightCount(); n != 0 {
		t.Fatalf("flights = %d, want 0 after panic", n)
	}
	if _, ok := c.Get("exports"); ok {
		t.Fatal("panicking loader populated cache")
	}

	v, err := c.GetOrLoad(context.Background(), "exports", func() (string, error) {
		return "recovered", nil
	})
	if err != nil || v != "recovered" {
		t.Fatalf("post-panic load = %q, %v; want recovered, nil", v, err)
	}
}
