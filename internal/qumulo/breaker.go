package qumulo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sync"
	"time"
)

// ErrCircuitOpen is returned when a circuit breaker is open and refusing
// calls.
var ErrCircuitOpen = errors.New("qumulo: circuit breaker is open")

// CircuitBreaker is a thread-safe, per-array circuit breaker.
type CircuitBreaker struct {
	mu     sync.Mutex
	cfg    BreakerConfig
	now    func() time.Time
	state  BreakerState
	gen    uint64
	fails  int
	opened time.Time
	probes int
}

// NewCircuitBreaker constructs a closed breaker with the supplied config.
func NewCircuitBreaker(cfg BreakerConfig) *CircuitBreaker {
	return NewCircuitBreakerWithClock(cfg, time.Now)
}

// NewCircuitBreakerWithClock constructs a breaker with an injectable clock,
// primarily for deterministic tests.
func NewCircuitBreakerWithClock(cfg BreakerConfig, now func() time.Time) *CircuitBreaker {
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = 5
	}
	if cfg.ResetTimeout <= 0 {
		cfg.ResetTimeout = 30 * time.Second
	}
	if cfg.HalfOpenMaxCalls <= 0 {
		cfg.HalfOpenMaxCalls = 1
	}
	if now == nil {
		now = time.Now
	}
	return &CircuitBreaker{
		cfg:   cfg,
		now:   now,
		state: BreakerClosed,
	}
}

// State returns the current breaker state, transitioning an expired Open
// breaker to HalfOpen.
func (b *CircuitBreaker) State() BreakerState {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state == BreakerOpen && b.now().Sub(b.opened) >= b.cfg.ResetTimeout {
		b.toHalfOpenLocked()
	}
	return b.state
}

func (b *CircuitBreaker) toHalfOpenLocked() {
	b.state = BreakerHalfOpen
	b.gen++
	b.probes = 0
	b.fails = 0
}

func (b *CircuitBreaker) tripOpenLocked() {
	b.state = BreakerOpen
	b.gen++
	b.fails = 0
	b.probes = 0
	b.opened = b.now()
}

func (b *CircuitBreaker) admit() (gen uint64, probe bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state == BreakerOpen {
		if b.now().Sub(b.opened) < b.cfg.ResetTimeout {
			return 0, false, ErrCircuitOpen
		}
		b.toHalfOpenLocked()
	}
	if b.state == BreakerHalfOpen {
		if b.probes >= b.cfg.HalfOpenMaxCalls {
			return 0, false, ErrCircuitOpen
		}
		b.probes++
		return b.gen, true, nil
	}
	return b.gen, false, nil
}

// Execute runs fn through the breaker. fn may be either func() error or
// func(context.Context) error.
//
// Only transport/network failures, HTTP 5xx, and HTTP 429 count as breaker
// failures. Client 4xx responses, context cancellation/deadlines, and local
// admission errors never trip the breaker.
func (b *CircuitBreaker) Execute(ctx context.Context, fn any) (err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	call, err := adaptBreakerFunc(ctx, fn)
	if err != nil {
		return err
	}
	// Reject already-canceled callers before consuming a half-open slot or
	// recording any outcome.
	if err := ctx.Err(); err != nil {
		return err
	}

	gen, probe, err := b.admit()
	if err != nil {
		return err
	}
	defer func() {
		if r := recover(); r != nil {
			b.record(gen, probe, ctx, &breakerPanicError{recovered: r})
			panic(r)
		}
		b.record(gen, probe, ctx, err)
	}()

	err = call(ctx)
	return err
}

type breakerPanicError struct {
	recovered any
}

func (e *breakerPanicError) Error() string {
	return fmt.Sprintf("qumulo: breaker function panic: %v", e.recovered)
}

func (b *CircuitBreaker) record(gen uint64, probe bool, ctx context.Context, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if gen != b.gen {
		// This call was admitted before a state transition; its outcome must
		// not affect the new state.
		return
	}

	if err == nil {
		if probe && b.state == BreakerHalfOpen {
			b.state = BreakerClosed
			b.gen++
			b.fails = 0
			b.probes = 0
			return
		}
		if b.state == BreakerClosed {
			b.fails = 0
		}
		return
	}

	if !shouldTripBreaker(ctx, err) {
		if probe && b.state == BreakerHalfOpen && b.probes > 0 {
			b.probes--
		}
		return
	}

	if probe {
		if b.state == BreakerHalfOpen {
			b.tripOpenLocked()
		}
		return
	}
	if b.state == BreakerClosed {
		b.fails++
		if b.fails >= b.cfg.FailureThreshold {
			b.tripOpenLocked()
		}
	}
}

// shouldTripBreaker classifies whether err indicates an unhealthy backend.
// Only HTTP 429/5xx API errors, typed network/transport errors (including
// net.Error timeouts), and panicking operations count. Local/caller errors
// and client 4xx API errors never trip the breaker. Cancellation or deadline
// errors are ignored only when the caller's own context has ended; a network
// timeout observed while the caller context is still live is a backend
// failure even though net/http timeouts match context.DeadlineExceeded.
func shouldTripBreaker(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrQueueFull) ||
		errors.Is(err, ErrAdmissionTimeout) ||
		errors.Is(err, ErrCircuitOpen) {
		return false
	}
	var panicErr *breakerPanicError
	if errors.As(err, &panicErr) {
		return true
	}
	if ctx != nil && ctx.Err() != nil {
		// The caller canceled or its deadline ended; this outcome says
		// nothing about backend health.
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	if api, ok := AsAPIError(err); ok {
		if api == nil {
			return false
		}
		return api.IsRetryableServer()
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return true
	}
	if errors.As(err, &netErr) {
		return true
	}
	return false
}

func adaptBreakerFunc(ctx context.Context, fn any) (func(context.Context) error, error) {
	switch f := fn.(type) {
	case func() error:
		if f == nil {
			return nil, fmt.Errorf("qumulo: nil breaker function")
		}
		return func(context.Context) error { return f() }, nil
	case func(context.Context) error:
		if f == nil {
			return nil, fmt.Errorf("qumulo: nil breaker function")
		}
		return f, nil
	default:
		return nil, fmt.Errorf("qumulo: unsupported breaker function type %T", fn)
	}
}
