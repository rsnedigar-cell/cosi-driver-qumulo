package qumulo

import (
	"container/list"
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

// CacheStats is a snapshot of an InventoryCache's counters.
type CacheStats struct {
	Hits      uint64
	Misses    uint64
	Coalesced uint64
	Evictions uint64
}

type inventoryCacheEntry[T any] struct {
	value     T
	expiresAt time.Time
	lruElem   *list.Element
}

type inventoryCacheFlight[T any] struct {
	done  chan struct{}
	value T
	err   error
}

// InventoryCache is a bounded, TTL-expiring, thread-safe cache with
// singleflight coalescing of concurrent loads for the same key.
//
// The zero value is not usable; construct one with NewInventoryCache.
type InventoryCache[T any] struct {
	mu      sync.Mutex
	cfg     CacheConfig
	now     func() time.Time
	entries map[string]*inventoryCacheEntry[T]
	lru     *list.List
	flights map[string]*inventoryCacheFlight[T]
	stats   CacheStats
}

// NewInventoryCache constructs an InventoryCache using the supplied config.
// A non-positive TTL disables expiration; a non-positive MaxEntries disables
// the entry bound.
func NewInventoryCache[T any](cfg CacheConfig) *InventoryCache[T] {
	return newInventoryCacheWithClock[T](cfg, time.Now)
}

func newInventoryCacheWithClock[T any](cfg CacheConfig, now func() time.Time) *InventoryCache[T] {
	if cfg.FlightTimeout <= 0 {
		cfg.FlightTimeout = 30 * time.Second
	}
	if now == nil {
		now = time.Now
	}
	return &InventoryCache[T]{
		cfg:     cfg,
		now:     now,
		entries: make(map[string]*inventoryCacheEntry[T]),
		lru:     list.New(),
		flights: make(map[string]*inventoryCacheFlight[T]),
	}
}

func (c *InventoryCache[T]) expiredLocked(ent *inventoryCacheEntry[T]) bool {
	if c.cfg.TTL <= 0 || ent.expiresAt.IsZero() {
		return false
	}
	return !c.now().Before(ent.expiresAt)
}

func (c *InventoryCache[T]) removeEntryLocked(key string, ent *inventoryCacheEntry[T]) {
	if ent == nil {
		return
	}
	if ent.lruElem != nil {
		c.lru.Remove(ent.lruElem)
		ent.lruElem = nil
	}
	delete(c.entries, key)
}

func (c *InventoryCache[T]) storeLocked(key string, value T) {
	if old, ok := c.entries[key]; ok {
		c.removeEntryLocked(key, old)
	}
	ent := &inventoryCacheEntry[T]{value: value}
	if c.cfg.TTL > 0 {
		ent.expiresAt = c.now().Add(c.cfg.TTL)
	}
	ent.lruElem = c.lru.PushFront(key)
	c.entries[key] = ent

	if c.cfg.MaxEntries <= 0 {
		return
	}
	for len(c.entries) > c.cfg.MaxEntries {
		back := c.lru.Back()
		if back == nil {
			break
		}
		evictKey, ok := back.Value.(string)
		if !ok {
			c.lru.Remove(back)
			continue
		}
		if ev := c.entries[evictKey]; ev != nil {
			c.removeEntryLocked(evictKey, ev)
		} else {
			c.lru.Remove(back)
		}
		c.stats.Evictions++
	}
}

// Get returns a cached value if present and unexpired.
func (c *InventoryCache[T]) Get(key string) (T, bool) {
	var zero T
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[key]
	if !ok {
		c.stats.Misses++
		return zero, false
	}
	if c.expiredLocked(ent) {
		c.removeEntryLocked(key, ent)
		c.stats.Misses++
		return zero, false
	}
	c.lru.MoveToFront(ent.lruElem)
	c.stats.Hits++
	return ent.value, true
}

// Set stores a value directly, evicting the least-recently-used entry if the
// cache exceeds MaxEntries.
func (c *InventoryCache[T]) Set(key string, value T) {
	c.mu.Lock()
	c.storeLocked(key, value)
	c.mu.Unlock()
}

// Put is an alias for Set.
func (c *InventoryCache[T]) Put(key string, value T) {
	c.Set(key, value)
}

// GetOrLoad returns a cached value for key or invokes loader to populate it.
// Concurrent callers for the same key share a single loader invocation. A
// caller's context cancellation only cancels that caller's wait; the shared
// load continues for other waiters under its own bounded FlightTimeout (and
// populates the cache only if it succeeds before that timeout).
//
// loader may be either func(context.Context) (T, error) or func() (T, error).
func (c *InventoryCache[T]) GetOrLoad(ctx context.Context, key string, loader any) (T, error) {
	var zero T
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	load, err := adaptCacheLoader[T](loader)
	if err != nil {
		return zero, err
	}

	c.mu.Lock()
	if ent, ok := c.entries[key]; ok {
		if !c.expiredLocked(ent) {
			c.lru.MoveToFront(ent.lruElem)
			c.stats.Hits++
			val := ent.value
			c.mu.Unlock()
			return val, nil
		}
		c.removeEntryLocked(key, ent)
	}
	c.stats.Misses++
	if fl, ok := c.flights[key]; ok {
		c.stats.Coalesced++
		c.mu.Unlock()
		return waitCacheFlight(ctx, fl)
	}
	fl := &inventoryCacheFlight[T]{done: make(chan struct{})}
	c.flights[key] = fl
	c.mu.Unlock()

	// The shared flight is detached from the first caller's cancellation and
	// bounded by its own timeout so one caller giving up (or abandoning the
	// request without a deadline) cannot leak a flight or strand waiters.
	flightCtx, cancel := context.WithTimeout(context.Background(), c.cfg.FlightTimeout)
	go func() {
		defer cancel()
		c.runFlight(key, fl, flightCtx, load)
	}()

	return waitCacheFlight(ctx, fl)
}

type cacheFlightResult[T any] struct {
	value T
	err   error
}

func (c *InventoryCache[T]) runFlight(key string, fl *inventoryCacheFlight[T], ctx context.Context, load func(context.Context) (T, error)) {
	var (
		val T
		err error
	)
	defer func() {
		if r := recover(); r != nil {
			var zero T
			val = zero
			err = fmt.Errorf("qumulo: cache loader panic: %v", r)
		}
		c.mu.Lock()
		if c.flights[key] == fl {
			delete(c.flights, key)
			if err == nil {
				c.storeLocked(key, val)
			}
		}
		fl.value = val
		fl.err = err
		c.mu.Unlock()
		close(fl.done)
	}()

	results := make(chan cacheFlightResult[T], 1)
	go func() {
		var res cacheFlightResult[T]
		defer func() {
			if r := recover(); r != nil {
				var zero T
				res = cacheFlightResult[T]{value: zero, err: fmt.Errorf("qumulo: cache loader panic: %v", r)}
			}
			results <- res
		}()
		res.value, res.err = load(ctx)
	}()

	select {
	case res := <-results:
		val, err = res.value, res.err
	case <-ctx.Done():
		err = ctx.Err()
	}
}

func waitCacheFlight[T any](ctx context.Context, fl *inventoryCacheFlight[T]) (T, error) {
	var zero T
	select {
	case <-fl.done:
		return fl.value, fl.err
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}

func adaptCacheLoader[T any](loader any) (func(context.Context) (T, error), error) {
	switch fn := loader.(type) {
	case func(context.Context) (T, error):
		if fn == nil {
			return nil, fmt.Errorf("qumulo: nil cache loader")
		}
		return fn, nil
	case func() (T, error):
		if fn == nil {
			return nil, fmt.Errorf("qumulo: nil cache loader")
		}
		return func(context.Context) (T, error) { return fn() }, nil
	default:
		return nil, fmt.Errorf("qumulo: unsupported cache loader type %T", loader)
	}
}

// Invalidate removes a single key and detaches any in-flight load for it so
// its result cannot repopulate the cache after this call.
func (c *InventoryCache[T]) Invalidate(key string) {
	c.mu.Lock()
	if ent, ok := c.entries[key]; ok {
		c.removeEntryLocked(key, ent)
	}
	delete(c.flights, key)
	c.mu.Unlock()
}

// InvalidatePrefix removes all entries whose keys start with prefix and
// detaches matching in-flight loads.
func (c *InventoryCache[T]) InvalidatePrefix(prefix string) {
	c.mu.Lock()
	for key, ent := range c.entries {
		if strings.HasPrefix(key, prefix) {
			c.removeEntryLocked(key, ent)
		}
	}
	for key := range c.flights {
		if strings.HasPrefix(key, prefix) {
			delete(c.flights, key)
		}
	}
	c.mu.Unlock()
}

// Clear removes all cached entries and detaches all in-flight loads.
func (c *InventoryCache[T]) Clear() {
	c.mu.Lock()
	c.entries = make(map[string]*inventoryCacheEntry[T])
	c.lru = list.New()
	c.flights = make(map[string]*inventoryCacheFlight[T])
	c.mu.Unlock()
}

// Stats returns a snapshot of cache counters.
func (c *InventoryCache[T]) Stats() CacheStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}
