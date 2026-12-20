package qumulo

import (
	"context"
	"errors"
	"fmt"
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
// failures. Client 4xx responses and context.Canceled never trip the breaker.
func (b *CircuitBreaker) Execute(ctx context.Context, fn any) error {
	call, err := adaptBreakerFunc(ctx, fn)
	if err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	gen, probe, err := b.admit()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		b.record(gen, probe, err)
		return err
	}

	callErr := call(ctx)
	b.record(gen, probe, callErr)
	return callErr
}

func (b *CircuitBreaker) record(gen uint64, probe bool, err error) {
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

	if !shouldTripBreaker(err) {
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
// 4xx client errors (other than 429) and context cancellation do not count.
func shouldTripBreaker(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, ErrCircuitOpen) {
		return false
	}
	if api, ok := AsAPIError(err); ok {
		if api == nil {
			return false
		}
		return api.IsRetryableServer()
	}
	// Anything else that is not an API error or cancellation is treated as a
	// transport/network failure (including deadlines and wrapped dial errors).
	return true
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
