package driver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func TestReflectionDisabledByDefault(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		s := grpc.NewServer()
		registered := registerReflection(s, enabled)
		_, v1 := s.GetServiceInfo()["grpc.reflection.v1.ServerReflection"]
		_, v1alpha := s.GetServiceInfo()["grpc.reflection.v1alpha.ServerReflection"]
		if registered != enabled || (v1 || v1alpha) != enabled {
			t.Fatalf("enabled=%v: registered=%v v1=%v v1alpha=%v", enabled, registered, v1, v1alpha)
		}
		s.Stop()
	}
}

func getPath(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

func TestReadyz_HealthyWithoutLeaderOrProbe(t *testing.T) {
	checker := NewReadinessChecker(ReadinessOptions{})
	rec := httptest.NewRecorder()
	checker.Handler()(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ok") {
		t.Fatalf("healthy readyz = %d %q, want 200 ok", rec.Code, rec.Body.String())
	}
}

func TestReadyz_LeaderGate(t *testing.T) {
	var leader atomic.Bool
	checker := NewReadinessChecker(ReadinessOptions{LeaderRequired: true, IsLeader: leader.Load})

	rec := httptest.NewRecorder()
	checker.Handler()(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "not leader") {
		t.Fatalf("non-leader readyz = %d %q, want 503 not leader", rec.Code, rec.Body.String())
	}

	leader.Store(true)
	rec = httptest.NewRecorder()
	checker.Handler()(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("leader readyz = %d %q, want 200", rec.Code, rec.Body.String())
	}
}

func TestReadyz_ProbeFailureIsUnhealthy(t *testing.T) {
	checker := NewReadinessChecker(ReadinessOptions{
		Probe: func(context.Context) error { return errors.New("dial tcp: connection refused (secret detail)") },
	})
	rec := httptest.NewRecorder()
	checker.Handler()(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "cluster unreachable") {
		t.Fatalf("unreachable readyz = %d %q, want 503 cluster unreachable", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "secret detail") {
		t.Fatal("readyz must not echo probe error detail")
	}
}

func TestReadyz_ProbeResultIsCachedWithTTL(t *testing.T) {
	var mu atomic.Int64 // current fake time, unix nano
	base := time.Unix(1_700_000_000, 0)
	mu.Store(base.UnixNano())
	now := func() time.Time { return time.Unix(0, mu.Load()) }

	var calls atomic.Int32
	var fail atomic.Bool
	checker := NewReadinessChecker(ReadinessOptions{
		Probe: func(context.Context) error {
			calls.Add(1)
			if fail.Load() {
				return errors.New("down")
			}
			return nil
		},
		CacheTTL: 5 * time.Second,
		Now:      now,
	})
	hit := func() int {
		rec := httptest.NewRecorder()
		checker.Handler()(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		return rec.Code
	}

	if hit() != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("first probe: calls=%d want 1", calls.Load())
	}
	// Within TTL, even a now-failing cluster must not be re-probed: kubelet
	// hits are served from cache and never flood Core.
	fail.Store(true)
	mu.Store(base.Add(4 * time.Second).UnixNano())
	if hit() != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("cached probe within TTL: calls=%d want 1 (cached success)", calls.Load())
	}
	// After TTL expiry the failure is observed exactly once...
	mu.Store(base.Add(6 * time.Second).UnixNano())
	if hit() != http.StatusServiceUnavailable || calls.Load() != 2 {
		t.Fatalf("expired probe: calls=%d want 2 (fresh failure)", calls.Load())
	}
	// ...and that failure is itself cached until the next window.
	fail.Store(false)
	mu.Store(base.Add(8 * time.Second).UnixNano())
	if hit() != http.StatusServiceUnavailable || calls.Load() != 2 {
		t.Fatalf("cached failure within TTL: calls=%d want 2", calls.Load())
	}
	mu.Store(base.Add(12 * time.Second).UnixNano())
	if hit() != http.StatusOK || calls.Load() != 3 {
		t.Fatalf("probe after second TTL: calls=%d want 3", calls.Load())
	}
}

func TestReadyz_ShutdownTransition(t *testing.T) {
	checker := NewReadinessChecker(ReadinessOptions{})
	if ready, reason := checker.Check(context.Background()); !ready || reason != "ok" {
		t.Fatalf("before shutdown: ready=%v reason=%q", ready, reason)
	}
	checker.MarkShuttingDown()
	if ready, reason := checker.Check(context.Background()); ready || reason != "shutting down" {
		t.Fatalf("after shutdown: ready=%v reason=%q, want 503 shutting down", ready, reason)
	}
	rec := httptest.NewRecorder()
	checker.Handler()(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != "shutting down" {
		t.Fatalf("handler after shutdown = %d %q", rec.Code, rec.Body.String())
	}
	// Shutdown wins over leader+probe state.
	leaderChecker := NewReadinessChecker(ReadinessOptions{
		LeaderRequired: true,
		IsLeader:       func() bool { return true },
		Probe:          func(context.Context) error { return nil },
	})
	leaderChecker.MarkShuttingDown()
	if ready, reason := leaderChecker.Check(context.Background()); ready || reason != "shutting down" {
		t.Fatalf("leader+shutting down: ready=%v reason=%q", ready, reason)
	}
}

func TestReadyz_ServedAlongsideHealthzAndMetrics(t *testing.T) {
	mux := newHTTPMux(NewReadinessChecker(ReadinessOptions{}))
	for path, want := range map[string]int{
		"/healthz": http.StatusOK,
		"/readyz":  http.StatusOK,
		"/metrics": http.StatusOK,
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want {
			t.Fatalf("%s = %d, want %d", path, rec.Code, want)
		}
	}
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := lis.Addr().String()
	_ = lis.Close()
	return addr
}

func TestListenAndServe_ReadyzLifecycle(t *testing.T) {
	d := New(config.Driver{}, nil, discardLogger(), NewTestMetrics())
	checker := NewReadinessChecker(ReadinessOptions{})
	grpcAddr := freeTCPAddr(t)
	metricsAddr := freeTCPAddr(t)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- ListenAndServeWithOptions(ctx, "tcp://"+grpcAddr, metricsAddr, d, discardLogger(), ServerOptions{Readiness: checker})
	}()

	base := "http://" + metricsAddr
	deadline := time.Now().Add(5 * time.Second)
	for {
		// The HTTP server may not be listening yet on the first polls;
		// connection-refused is retryable here, not fatal.
		resp, err := http.Get(base + "/readyz")
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				if string(body) != "ok" {
					t.Fatalf("readyz body=%q, want ok", string(body))
				}
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("readyz never became healthy (last err=%v)", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if code, _ := getPath(t, base+"/healthz"); code != http.StatusOK {
		t.Fatalf("healthz=%d, want 200", code)
	}
	if code, _ := getPath(t, base+"/metrics"); code != http.StatusOK {
		t.Fatalf("metrics=%d, want 200", code)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ListenAndServe after cancel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ListenAndServe did not return after cancel")
	}
	if !checker.IsShuttingDown() {
		t.Fatal("checker must latch shutting-down when the server stops")
	}
}

func counterValue(t *testing.T, c prometheus.Counter) float64 {
	t.Helper()
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

const apiMethod = "/cosi.v1a1.Provisioner/DriverCreateBucket"

func TestAPIErrorMetric_IncrementsViaInterceptorOnToStatusError(t *testing.T) {
	m := NewTestMetrics()
	apiErr := fmt.Errorf("get bucket: %w", &qumulo.APIError{
		StatusCode:  http.StatusNotFound,
		ErrorClass:  qumulo.ErrClassS3BucketNotFound,
		Description: "no such bucket",
	})
	interceptor := m.UnaryInterceptor(nil)
	handler := func(context.Context, any) (any, error) { return nil, toStatus(apiErr) }
	_, err := interceptor(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: apiMethod}, handler)
	if status.Code(err) != codes.NotFound {
		t.Fatalf("code=%s, want NotFound", status.Code(err))
	}
	got := counterValue(t, m.qumuloClass.WithLabelValues(apiMethod, qumulo.ErrClassS3BucketNotFound, "404"))
	if got != 1 {
		t.Fatalf("qumulo_cosi_api_errors_total=%v, want 1", got)
	}
	// Second identical failure increments again (once per RPC, not per probe).
	_, _ = interceptor(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: apiMethod}, handler)
	if got := counterValue(t, m.qumuloClass.WithLabelValues(apiMethod, qumulo.ErrClassS3BucketNotFound, "404")); got != 2 {
		t.Fatalf("after retry metric=%v, want 2", got)
	}
}

func TestAPIErrorMetric_IncrementsOnRawAPIErrorAndObserveAPIError(t *testing.T) {
	m := NewTestMetrics()
	raw := fmt.Errorf("wrapped: %w", &qumulo.APIError{StatusCode: http.StatusUnauthorized, ErrorClass: qumulo.ErrClassAuthInvalidCreds})
	interceptor := m.UnaryInterceptor(nil)
	handler := func(context.Context, any) (any, error) { return nil, raw }
	_, _ = interceptor(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: apiMethod}, handler)
	if got := counterValue(t, m.qumuloClass.WithLabelValues(apiMethod, qumulo.ErrClassAuthInvalidCreds, "401")); got != 1 {
		t.Fatalf("raw API error metric=%v, want 1", got)
	}

	m.ObserveAPIError(raw, "/other/Method")
	if got := counterValue(t, m.qumuloClass.WithLabelValues("/other/Method", qumulo.ErrClassAuthInvalidCreds, "401")); got != 1 {
		t.Fatalf("ObserveAPIError metric=%v, want 1", got)
	}
}

func TestAPIErrorMetric_DoesNotIncrementForNonAPIError(t *testing.T) {
	m := NewTestMetrics()
	interceptor := m.UnaryInterceptor(nil)
	handler := func(context.Context, any) (any, error) { return nil, errors.New("boom") }
	_, _ = interceptor(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: apiMethod}, handler)
	// (WithLabelValues materializes the series at zero; the assertion is
	// that no increment happened for this combination.)
	if got := counterValue(t, m.qumuloClass.WithLabelValues(apiMethod, "unknown", "0")); got != 0 {
		t.Fatalf("non-API error must not increment, got %v", got)
	}
	m.ObserveAPIError(errors.New("boom"), apiMethod)
	m.ObserveAPIError(nil, apiMethod)
	if got := counterValue(t, m.qumuloClass.WithLabelValues(apiMethod, "unknown", "0")); got != 0 {
		t.Fatalf("ObserveAPIError(non-API) must be a no-op, got %v", got)
	}
}

func TestAPIErrorMetric_LabelsAreBounded(t *testing.T) {
	m := NewTestMetrics()
	// Unknown class + impossible status collapse to bounded labels.
	weird := &qumulo.APIError{StatusCode: 9999, ErrorClass: "totally_unexpected_class_with_secret_text"}
	m.ObserveAPIError(weird, apiMethod)
	if got := counterValue(t, m.qumuloClass.WithLabelValues(apiMethod, "unknown", "0")); got != 1 {
		t.Fatalf("bounded metric=%v, want 1", got)
	}
	// Empty class is derived from status, as the client does when parsing.
	m.ObserveAPIError(&qumulo.APIError{StatusCode: http.StatusNotFound}, apiMethod)
	if got := counterValue(t, m.qumuloClass.WithLabelValues(apiMethod, qumulo.ErrClassRESTNotFound, "404")); got != 1 {
		t.Fatalf("derived-class metric=%v, want 1", got)
	}
	// Empty method collapses to "unknown" instead of creating new series.
	m.ObserveAPIError(&qumulo.APIError{StatusCode: http.StatusBadRequest, ErrorClass: qumulo.ErrClassRESTInvalidRequest}, "")
	if got := counterValue(t, m.qumuloClass.WithLabelValues("unknown", qumulo.ErrClassRESTInvalidRequest, "400")); got != 1 {
		t.Fatalf("empty-method metric=%v, want 1", got)
	}
}

// blockingGracefulServer stands in for a grpc.Server whose graceful drain
// is stuck on an in-flight RPC: GracefulStop blocks until the test releases
// it, Stop only records that the forced path was taken.
type blockingGracefulServer struct {
	release   chan struct{}
	stopped   atomic.Bool
	graceDone atomic.Bool
}

func (f *blockingGracefulServer) GracefulStop() {
	<-f.release
	f.graceDone.Store(true)
}

func (f *blockingGracefulServer) Stop() { f.stopped.Store(true) }

func TestStopGRPCServer_BoundsGracefulStopWhenRPCStuck(t *testing.T) {
	fake := &blockingGracefulServer{release: make(chan struct{})}
	// Let the leaked graceful goroutine finish once the assertions pass.
	defer close(fake.release)

	start := time.Now()
	stopGRPCServer(fake, 150*time.Millisecond)
	elapsed := time.Since(start)

	if !fake.stopped.Load() {
		t.Fatal("bounded stop did not fall back to Stop()")
	}
	if fake.graceDone.Load() {
		t.Fatal("stopGRPCServer waited for the stuck GracefulStop instead of bounding it")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("bounded stop took %s, want it bounded near the timeout", elapsed)
	}
}

func TestStopGRPCServer_GracefulReturnsPromptlyWhenIdle(t *testing.T) {
	fake := &blockingGracefulServer{release: make(chan struct{})}
	close(fake.release) // GracefulStop returns immediately, as with no stuck RPCs.

	start := time.Now()
	stopGRPCServer(fake, 5*time.Second)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("idle graceful stop took %s, want prompt return", elapsed)
	}
	if fake.stopped.Load() {
		t.Fatal("idle graceful stop must not force Stop()")
	}
}

// blockingIdentityServer is a COSI Identity server whose only RPC blocks
// until its context is cancelled, standing in for a mutation stuck on a
// backend call when leadership is lost.
type blockingIdentityServer struct {
	cosi.UnimplementedIdentityServer
	entered atomic.Bool
}

func (f *blockingIdentityServer) DriverGetInfo(ctx context.Context, _ *cosi.DriverGetInfoRequest) (*cosi.DriverGetInfoResponse, error) {
	f.entered.Store(true)
	<-ctx.Done()
	return nil, ctx.Err()
}

// A real gRPC server with a handler stuck in flight (the Lease-loss shape):
// the bounded stop must force the server closed at the timeout instead of
// waiting for the handler, and the stuck call must fail.
func TestStopGRPCServer_RealServerHangingRPCIsForcedClosed(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler := &blockingIdentityServer{}
	s := grpc.NewServer()
	cosi.RegisterIdentityServer(s, handler)
	serveDone := make(chan error, 1)
	go func() { serveDone <- s.Serve(lis) }()

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	callDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := cosi.NewIdentityClient(conn).DriverGetInfo(ctx, &cosi.DriverGetInfoRequest{})
		callDone <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !handler.entered.Load() {
		if time.Now().After(deadline) {
			t.Fatal("hanging RPC never entered the handler")
		}
		time.Sleep(10 * time.Millisecond)
	}

	start := time.Now()
	stopGRPCServer(s, 200*time.Millisecond)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("stop with a hanging RPC took %s, want the 200ms bound to force it closed", elapsed)
	}
	select {
	case err := <-callDone:
		if err == nil {
			t.Fatal("hanging RPC succeeded after forced stop, want an error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("hanging RPC did not fail after forced stop")
	}
	select {
	case <-serveDone:
	case <-time.After(3 * time.Second):
		t.Fatal("grpc Serve did not return after forced stop")
	}
}

func TestListenAndServe_CancelWithShortGracefulTimeoutReturnsPromptly(t *testing.T) {
	d := New(config.Driver{}, nil, discardLogger(), NewTestMetrics())
	checker := NewReadinessChecker(ReadinessOptions{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- ListenAndServeWithOptions(ctx, "tcp://"+freeTCPAddr(t), "", d, discardLogger(), ServerOptions{
			Readiness:           checker,
			GracefulStopTimeout: 200 * time.Millisecond,
		})
	}()
	time.Sleep(150 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ListenAndServe after cancel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ListenAndServe did not return promptly after cancel with a short graceful timeout")
	}
	if !checker.IsShuttingDown() {
		t.Fatal("checker must latch shutting-down on cancel")
	}
}

func TestToStatus_PreservesAPIErrorForInterceptor(t *testing.T) {
	apiErr := fmt.Errorf("x: %w", &qumulo.APIError{StatusCode: http.StatusServiceUnavailable, ErrorClass: "", Description: "down"})
	converted := toStatus(apiErr)
	if _, ok := qumulo.AsAPIError(converted); !ok {
		t.Fatal("toStatus must preserve *qumulo.APIError in the chain so the interceptor can count it")
	}
	if status.Code(converted) != codes.Unavailable {
		t.Fatalf("code=%s, want Unavailable", status.Code(converted))
	}
	// Double conversion (as happens when a helper returns toStatus and the
	// caller wraps it) keeps both the code and the typed API error.
	twice := toStatus(fmt.Errorf("outer: %w", converted))
	if _, ok := qumulo.AsAPIError(twice); !ok {
		t.Fatal("double-converted error lost the API error")
	}
	if status.Code(twice) != codes.Unavailable {
		t.Fatalf("double-converted code=%s, want Unavailable", status.Code(twice))
	}
}
