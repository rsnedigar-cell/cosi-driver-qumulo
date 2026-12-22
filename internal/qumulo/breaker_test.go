package qumulo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

func TestCircuitBreakerClosedOpenHalfOpenClosedTransitions(t *testing.T) {
	clock := newTestClock()
	b := NewCircuitBreakerWithClock(BreakerConfig{
		FailureThreshold: 2,
		ResetTimeout:     10 * time.Second,
		HalfOpenMaxCalls: 1,
	}, clock.Now)

	boom := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection reset by peer")}
	if b.State() != BreakerClosed {
		t.Fatalf("initial state = %s, want closed", b.State())
	}
	for i := 0; i < 2; i++ {
		if err := b.Execute(context.Background(), func() error { return boom }); !errors.Is(err, boom) {
			t.Fatalf("failure %d returned %v", i, err)
		}
	}
	if b.State() != BreakerOpen {
		t.Fatalf("state after threshold failures = %s, want open", b.State())
	}

	called := false
	if err := b.Execute(context.Background(), func() error { called = true; return nil }); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("open Execute error = %v, want ErrCircuitOpen", err)
	}
	if called {
		t.Fatal("function ran while breaker open")
	}

	clock.Advance(10 * time.Second)
	if b.State() != BreakerHalfOpen {
		t.Fatalf("state after reset timeout = %s, want half_open", b.State())
	}
	if err := b.Execute(context.Background(), func() error { return nil }); err != nil {
		t.Fatalf("half-open probe error = %v", err)
	}
	if b.State() != BreakerClosed {
		t.Fatalf("state after successful probe = %s, want closed", b.State())
	}

	// Closing resets the failure counter, so a single new failure stays closed.
	if err := b.Execute(context.Background(), func() error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("closed failure error = %v", err)
	}
	if b.State() != BreakerClosed {
		t.Fatalf("state after one fresh failure = %s, want closed", b.State())
	}
}

func TestCircuitBreakerClientErrorsDoNotTrip(t *testing.T) {
	clock := newTestClock()
	b := NewCircuitBreakerWithClock(BreakerConfig{
		FailureThreshold: 2,
		ResetTimeout:     time.Second,
		HalfOpenMaxCalls: 1,
	}, clock.Now)

	clientErrs := []error{
		&APIError{StatusCode: http.StatusBadRequest, ErrorClass: ErrClassRESTInvalidRequest},
		&APIError{StatusCode: http.StatusUnauthorized, ErrorClass: ErrClassAuthInvalidCreds},
		&APIError{StatusCode: http.StatusForbidden, ErrorClass: ErrClassAuthNotAuthorized},
		&APIError{StatusCode: http.StatusNotFound, ErrorClass: ErrClassRESTNotFound},
		&APIError{StatusCode: http.StatusConflict, ErrorClass: ErrClassFSEntryExists},
		&APIError{StatusCode: http.StatusPreconditionFailed, ErrorClass: ErrClassRESTPrecondition},
		fmt.Errorf("wrapped: %w", &APIError{StatusCode: http.StatusNotFound, ErrorClass: ErrClassS3BucketNotFound}),
		context.Canceled,
		fmt.Errorf("request canceled: %w", context.Canceled),
		ErrQueueFull,
		fmt.Errorf("admission rejected: %w", ErrQueueFull),
		ErrAdmissionTimeout,
		errors.New("caller-side validation failure"),
	}
	for _, target := range clientErrs {
		for i := 0; i < 5; i++ {
			err := b.Execute(context.Background(), func() error { return target })
			if !errors.Is(err, target) {
				t.Fatalf("Execute(%v) error = %v", target, err)
			}
			if b.State() != BreakerClosed {
				t.Fatalf("state = %s after %v (iteration %d), want closed", b.State(), target, i)
			}
		}
	}
}

func TestCircuitBreakerServerAndNetworkErrorsTrip(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"http400-free-500", &APIError{StatusCode: http.StatusInternalServerError, ErrorClass: "internal"}},
		{"http503", &APIError{StatusCode: http.StatusServiceUnavailable}},
		{"http429", &APIError{StatusCode: http.StatusTooManyRequests}},
		{"wrapped503", fmt.Errorf("list exports: %w", &APIError{StatusCode: http.StatusServiceUnavailable})},
		{"net-error", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}},
		{"wrapped-net", fmt.Errorf("http request: %w", &net.OpError{Op: "read", Net: "tcp", Err: io.ErrUnexpectedEOF})},
		{"eof", io.EOF},
		{"url-error", &url.Error{Op: "Get", URL: "https://example.invalid", Err: errors.New("broken pipe")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := newTestClock()
			b := NewCircuitBreakerWithClock(BreakerConfig{
				FailureThreshold: 2,
				ResetTimeout:     5 * time.Second,
				HalfOpenMaxCalls: 1,
			}, clock.Now)
			for i := 0; i < 2; i++ {
				if err := b.Execute(context.Background(), func() error { return tc.err }); !errors.Is(err, tc.err) {
					t.Fatalf("failure %d error = %v, want original", i, err)
				}
			}
			if b.State() != BreakerOpen {
				t.Fatalf("state = %s, want open", b.State())
			}
			if err := b.Execute(context.Background(), func() error { return nil }); !errors.Is(err, ErrCircuitOpen) {
				t.Fatalf("open Execute error = %v, want ErrCircuitOpen", err)
			}
		})
	}
}

func TestCircuitBreakerHalfOpenProbeLimitAndReopen(t *testing.T) {
	clock := newTestClock()
	b := NewCircuitBreakerWithClock(BreakerConfig{
		FailureThreshold: 1,
		ResetTimeout:     5 * time.Second,
		HalfOpenMaxCalls: 2,
	}, clock.Now)

	boom := &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset")}
	if err := b.Execute(context.Background(), func() error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("trip error = %v", err)
	}
	if b.State() != BreakerOpen {
		t.Fatalf("state = %s, want open", b.State())
	}
	clock.Advance(5 * time.Second)

	started1 := make(chan struct{})
	release1 := make(chan struct{})
	started2 := make(chan struct{})
	release2 := make(chan struct{})
	errc1 := make(chan error, 1)
	errc2 := make(chan error, 1)

	go func() {
		errc1 <- b.Execute(context.Background(), func() error {
			close(started1)
			<-release1
			return boom
		})
	}()
	<-started1

	go func() {
		errc2 <- b.Execute(context.Background(), func() error {
			close(started2)
			<-release2
			return nil
		})
	}()
	<-started2

	// Both probe slots are occupied; a third call is rejected.
	if err := b.Execute(context.Background(), func() error { return nil }); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("third half-open call error = %v, want ErrCircuitOpen", err)
	}

	// First probe failure reopens immediately.
	close(release1)
	if err := <-errc1; !errors.Is(err, boom) {
		t.Fatalf("probe 1 error = %v", err)
	}
	if b.State() != BreakerOpen {
		t.Fatalf("state after failed probe = %s, want open", b.State())
	}

	// The second probe was admitted in the old generation; its success must
	// not close the newly reopened breaker.
	close(release2)
	if err := <-errc2; err != nil {
		t.Fatalf("probe 2 error = %v", err)
	}
	if b.State() != BreakerOpen {
		t.Fatalf("stale probe success closed breaker: state = %s", b.State())
	}

	// After another reset timeout a successful probe closes it.
	clock.Advance(5 * time.Second)
	if err := b.Execute(context.Background(), func() error { return nil }); err != nil {
		t.Fatalf("fresh probe error = %v", err)
	}
	if b.State() != BreakerClosed {
		t.Fatalf("state = %s, want closed", b.State())
	}
}

func TestCircuitBreakerHalfOpenProbeCanceledDoesNotReopen(t *testing.T) {
	clock := newTestClock()
	b := NewCircuitBreakerWithClock(BreakerConfig{
		FailureThreshold: 1,
		ResetTimeout:     time.Second,
		HalfOpenMaxCalls: 1,
	}, clock.Now)
	boom := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("transport failed")}
	_ = b.Execute(context.Background(), func() error { return boom })
	clock.Advance(time.Second)

	// A canceled probe is ignored (neither closes nor reopens), freeing the
	// probe slot for a subsequent real probe.
	if err := b.Execute(context.Background(), func() error { return context.Canceled }); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled probe error = %v", err)
	}
	if b.State() != BreakerHalfOpen {
		t.Fatalf("state after canceled probe = %s, want half_open", b.State())
	}
	if err := b.Execute(context.Background(), func() error { return nil }); err != nil {
		t.Fatalf("real probe error = %v", err)
	}
	if b.State() != BreakerClosed {
		t.Fatalf("state = %s, want closed", b.State())
	}
}

func TestCircuitBreakerConcurrentClosedCalls(t *testing.T) {
	clock := newTestClock()
	b := NewCircuitBreakerWithClock(BreakerConfig{
		FailureThreshold: 100,
		ResetTimeout:     time.Second,
		HalfOpenMaxCalls: 1,
	}, clock.Now)

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				wantClientErr := (id+j)%7 == 0
				err := b.Execute(context.Background(), func(context.Context) error {
					if wantClientErr {
						return &APIError{StatusCode: http.StatusNotFound}
					}
					return nil
				})
				var api *APIError
				if wantClientErr {
					if !errors.As(err, &api) || api.StatusCode != http.StatusNotFound {
						t.Errorf("unexpected client error: %v", err)
						return
					}
				} else if err != nil {
					t.Errorf("unexpected error: %v", err)
					return
				}
				b.State()
			}
		}(i)
	}
	wg.Wait()
	if b.State() != BreakerClosed {
		t.Fatalf("state = %s, want closed", b.State())
	}
}

func TestCircuitBreakerCanceledContextDoesNotConsumeHalfOpenSlot(t *testing.T) {
	clock := newTestClock()
	b := NewCircuitBreakerWithClock(BreakerConfig{
		FailureThreshold: 1,
		ResetTimeout:     time.Second,
		HalfOpenMaxCalls: 1,
	}, clock.Now)
	boom := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	if err := b.Execute(context.Background(), func() error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("trip error = %v", err)
	}
	clock.Advance(time.Second)
	if b.State() != BreakerHalfOpen {
		t.Fatalf("state after reset timeout = %s, want half_open", b.State())
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	if err := b.Execute(ctx, func() error { called = true; return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Execute error = %v, want context.Canceled", err)
	}
	if called {
		t.Fatal("fn ran for already-canceled context")
	}
	if b.State() != BreakerHalfOpen {
		t.Fatalf("state after canceled caller = %s, want half_open", b.State())
	}
	// The canceled caller must not have consumed the single half-open probe.
	if err := b.Execute(context.Background(), func() error { return nil }); err != nil {
		t.Fatalf("real probe error = %v", err)
	}
	if b.State() != BreakerClosed {
		t.Fatalf("state after real probe = %s, want closed", b.State())
	}
}

func TestCircuitBreakerRealClientResponseTimeoutTrips(t *testing.T) {
	// A TLS server that accepts the connection but never answers before the
	// client timeout. Go's net/http timeout error matches
	// context.DeadlineExceeded, which previously bypassed shouldTripBreaker.
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(300 * time.Millisecond):
		}
	}))
	defer server.Close()

	conn, err := NewConnection(DialConfig{
		Endpoint:    server.URL,
		Credentials: Credentials{Token: "test-token"},
		TLS:         TLSConfig{InsecureSkipVerify: true},
		Timeout:     40 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewConnection: %v", err)
	}
	b := NewCircuitBreaker(BreakerConfig{FailureThreshold: 1, ResetTimeout: time.Minute})
	ctx := context.Background()
	err = b.Execute(ctx, func() error {
		_, callErr := conn.DoJSON(ctx, http.MethodPost, "/v1/test", nil, nil, map[string]string{"a": "b"}, nil)
		return callErr
	})
	if err == nil {
		t.Fatal("expected client timeout error")
	}
	wrapped := fmt.Errorf("client timeout: %w", err)
	var netErr net.Error
	if !errors.As(wrapped, &netErr) || !netErr.Timeout() {
		t.Fatalf("error %v (%T) is not a net timeout: %v", err, err, errors.As(err, &netErr))
	}
	if b.State() != BreakerOpen {
		t.Fatalf("state after live client timeout = %s, want open", b.State())
	}
}

func TestCircuitBreakerCallerDeadlineDoesNotTrip(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(200 * time.Millisecond):
		}
	}))
	defer server.Close()

	conn, err := NewConnection(DialConfig{
		Endpoint:    server.URL,
		Credentials: Credentials{Token: "test-token"},
		TLS:         TLSConfig{InsecureSkipVerify: true},
		Timeout:     2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewConnection: %v", err)
	}
	b := NewCircuitBreaker(BreakerConfig{FailureThreshold: 1, ResetTimeout: time.Minute})
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	err = b.Execute(ctx, func() error {
		_, callErr := conn.DoJSON(ctx, http.MethodPost, "/v1/test", nil, nil, map[string]string{"a": "b"}, nil)
		return callErr
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want caller deadline exceeded", err)
	}
	if b.State() != BreakerClosed {
		t.Fatalf("state after caller deadline = %s, want closed", b.State())
	}
}

func TestCircuitBreakerPanickingHalfOpenProbeRecovers(t *testing.T) {
	clock := newTestClock()
	b := NewCircuitBreakerWithClock(BreakerConfig{
		FailureThreshold: 1,
		ResetTimeout:     time.Second,
		HalfOpenMaxCalls: 1,
	}, clock.Now)
	boom := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	if err := b.Execute(context.Background(), func() error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("trip error = %v", err)
	}
	clock.Advance(time.Second)
	if b.State() != BreakerHalfOpen {
		t.Fatalf("state after reset timeout = %s, want half_open", b.State())
	}

	panicVal := "probe exploded"
	func() {
		defer func() {
			if got := recover(); got != panicVal {
				t.Fatalf("recovered panic = %v, want %v", got, panicVal)
			}
		}()
		_ = b.Execute(context.Background(), func() error { panic(panicVal) })
	}()
	if b.State() != BreakerOpen {
		t.Fatalf("state after panicking probe = %s, want open", b.State())
	}

	// The breaker must recover after another reset timeout rather than being
	// permanently stranded in half_open.
	clock.Advance(time.Second)
	if err := b.Execute(context.Background(), func() error { return nil }); err != nil {
		t.Fatalf("recovery probe error = %v", err)
	}
	if b.State() != BreakerClosed {
		t.Fatalf("state after recovery probe = %s, want closed", b.State())
	}
}
