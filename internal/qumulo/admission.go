package qumulo

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// ErrQueueFull is returned when an array's admission queue is at capacity.
var ErrQueueFull = errors.New("qumulo: admission queue is full")

// ErrAdmissionTimeout is returned when waiting for an admission slot exceeds
// WaitTimeout. It wraps context.DeadlineExceeded for errors.Is compatibility.
var ErrAdmissionTimeout = fmt.Errorf("qumulo: admission wait timed out: %w", context.DeadlineExceeded)

// AdmissionStats is a snapshot of admission-controller activity.
type AdmissionStats struct {
	Active    int
	Queued    int
	Rejected  uint64
	Completed uint64
}

type admissionWaiter struct {
	ready chan struct{}
}

type arrayLimiter struct {
	mu            sync.Mutex
	active        int
	waiters       []*admissionWaiter
	maxConcurrent int
	maxQueue      int
	waitTimeout   time.Duration

	// key and refs are guarded by AdmissionController.mu. refs counts active
	// and queued callers so the controller can evict an idle limiter from the
	// arrays map without ever creating a second limiter for the same array.
	key  string
	refs int
}

// AdmissionController enforces per-array concurrency caps and a fair FIFO
// waiting queue.
type AdmissionController struct {
	cfg       AdmissionConfig
	mu        sync.Mutex
	arrays    map[string]*arrayLimiter
	rejected  atomic.Uint64
	completed atomic.Uint64
}

// NewAdmissionController constructs an AdmissionController.
func NewAdmissionController(cfg AdmissionConfig) *AdmissionController {
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = 1
	}
	if cfg.MaxQueue < 0 {
		cfg.MaxQueue = 0
	}
	return &AdmissionController{
		cfg:    cfg,
		arrays: make(map[string]*arrayLimiter),
	}
}

// limiter returns the array's limiter and increments its caller refcount.
// The caller must pair this with dropLimiterRef once it is no longer active
// or queued.
func (c *AdmissionController) limiter(arrayKey string) *arrayLimiter {
	c.mu.Lock()
	defer c.mu.Unlock()
	l, ok := c.arrays[arrayKey]
	if !ok {
		l = &arrayLimiter{
			key:           arrayKey,
			maxConcurrent: c.cfg.MaxConcurrent,
			maxQueue:      c.cfg.MaxQueue,
			waitTimeout:   c.cfg.WaitTimeout,
		}
		c.arrays[arrayKey] = l
	}
	l.refs++
	return l
}

func (c *AdmissionController) dropLimiterRef(l *arrayLimiter) {
	c.mu.Lock()
	if l.refs > 0 {
		l.refs--
	}
	if l.refs == 0 && c.arrays[l.key] == l {
		delete(c.arrays, l.key)
	}
	c.mu.Unlock()
}

// Acquire reserves a concurrency slot for arrayKey. It blocks in FIFO order
// while at capacity, returning ErrQueueFull if the queue is full, the
// caller's context error if canceled, or context.DeadlineExceeded if
// WaitTimeout elapses. The returned release function must be called once.
func (c *AdmissionController) Acquire(ctx context.Context, arrayKey string) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		c.rejected.Add(1)
		return nil, err
	}
	l := c.limiter(arrayKey)

	l.mu.Lock()
	if l.active < l.maxConcurrent && len(l.waiters) == 0 {
		l.active++
		l.mu.Unlock()
		return c.releaseFunc(l), nil
	}
	if len(l.waiters) >= l.maxQueue {
		l.mu.Unlock()
		c.dropLimiterRef(l)
		c.rejected.Add(1)
		return nil, ErrQueueFull
	}
	w := &admissionWaiter{ready: make(chan struct{})}
	l.waiters = append(l.waiters, w)
	l.mu.Unlock()

	var (
		timer     *time.Timer
		timeoutCh <-chan time.Time
	)
	if l.waitTimeout > 0 {
		timer = time.NewTimer(l.waitTimeout)
		timeoutCh = timer.C
		defer timer.Stop()
	}

	select {
	case <-w.ready:
		if err := ctx.Err(); err != nil {
			c.release(l)
			c.rejected.Add(1)
			return nil, err
		}
		return c.releaseFunc(l), nil
	case <-ctx.Done():
		if !l.cancelWaiter(w) {
			// The slot was already handed off to us; pass it along.
			c.release(l)
		} else {
			c.dropLimiterRef(l)
		}
		c.rejected.Add(1)
		return nil, ctx.Err()
	case <-timeoutCh:
		if !l.cancelWaiter(w) {
			c.release(l)
		} else {
			c.dropLimiterRef(l)
		}
		c.rejected.Add(1)
		return nil, ErrAdmissionTimeout
	}
}

func (c *AdmissionController) releaseFunc(l *arrayLimiter) func() {
	var once sync.Once
	return func() {
		once.Do(func() { c.release(l) })
	}
}

func (c *AdmissionController) release(l *arrayLimiter) {
	l.mu.Lock()
	if l.active > 0 {
		l.active--
	}
	if len(l.waiters) > 0 {
		w := l.waiters[0]
		l.waiters[0] = nil
		l.waiters = l.waiters[1:]
		l.active++
		close(w.ready)
	}
	l.mu.Unlock()
	c.completed.Add(1)
	c.dropLimiterRef(l)
}

func (l *arrayLimiter) cancelWaiter(target *admissionWaiter) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, w := range l.waiters {
		if w == target {
			copy(l.waiters[i:], l.waiters[i+1:])
			l.waiters[len(l.waiters)-1] = nil
			l.waiters = l.waiters[:len(l.waiters)-1]
			return true
		}
	}
	return false
}

// Do acquires a slot for arrayKey, runs fn, and releases the slot. fn may be
// either func() error or func(context.Context) error.
func (c *AdmissionController) Do(ctx context.Context, arrayKey string, fn any) error {
	call, err := adaptAdmissionFunc(ctx, fn)
	if err != nil {
		return err
	}
	release, err := c.Acquire(ctx, arrayKey)
	if err != nil {
		return err
	}
	defer release()
	if ctx == nil {
		ctx = context.Background()
	}
	return call(ctx)
}

func adaptAdmissionFunc(ctx context.Context, fn any) (func(context.Context) error, error) {
	switch f := fn.(type) {
	case func() error:
		if f == nil {
			return nil, fmt.Errorf("qumulo: nil admission function")
		}
		return func(context.Context) error { return f() }, nil
	case func(context.Context) error:
		if f == nil {
			return nil, fmt.Errorf("qumulo: nil admission function")
		}
		return f, nil
	default:
		return nil, fmt.Errorf("qumulo: unsupported admission function type %T", fn)
	}
}

// Stats returns an aggregate snapshot across all arrays. Active includes
// slots handed off to woken waiters; Queued counts callers still waiting.
func (c *AdmissionController) Stats() AdmissionStats {
	c.mu.Lock()
	limiters := make([]*arrayLimiter, 0, len(c.arrays))
	for _, l := range c.arrays {
		limiters = append(limiters, l)
	}
	c.mu.Unlock()

	var stats AdmissionStats
	for _, l := range limiters {
		l.mu.Lock()
		stats.Active += l.active
		stats.Queued += len(l.waiters)
		l.mu.Unlock()
	}
	stats.Rejected = c.rejected.Load()
	stats.Completed = c.completed.Load()
	return stats
}
