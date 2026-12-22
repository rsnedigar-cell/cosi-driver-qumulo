package qumulo

import "time"

// CacheConfig tunes the per-array inventory cache and singleflight coalescing.
type CacheConfig struct {
	TTL           time.Duration
	MaxEntries    int
	FlightTimeout time.Duration
}

// BreakerState represents the state of a per-array circuit breaker.
type BreakerState string

const (
	BreakerClosed   BreakerState = "closed"
	BreakerOpen     BreakerState = "open"
	BreakerHalfOpen BreakerState = "half_open"
)

// BreakerConfig tunes the per-array circuit breaker.
type BreakerConfig struct {
	FailureThreshold int
	ResetTimeout     time.Duration
	HalfOpenMaxCalls int
}

// AdmissionConfig tunes per-array concurrency admission and queueing.
type AdmissionConfig struct {
	MaxConcurrent int
	MaxQueue      int
	WaitTimeout   time.Duration
}
