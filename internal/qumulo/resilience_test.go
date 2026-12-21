package qumulo

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func clearRESTResilienceEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		EnvRESTEnableCache,
		EnvRESTCacheTTL,
		EnvRESTEnableBreaker,
		EnvRESTEnableAdmission,
	} {
		t.Setenv(key, "")
	}
}

func TestRESTResilienceEnvDefaultsOffAndOptIn(t *testing.T) {
	clearRESTResilienceEnv(t)
	conn, err := NewConnection(DialConfig{
		Endpoint:    "https://qumulo.example.com:8000",
		Credentials: Credentials{Token: "token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := conn.CacheStats(); ok {
		t.Fatal("cache unexpectedly enabled by default")
	}
	if _, ok := conn.BreakerState(); ok {
		t.Fatal("breaker unexpectedly enabled by default")
	}
	if _, ok := conn.AdmissionStats(); ok {
		t.Fatal("admission unexpectedly enabled by default")
	}

	t.Setenv(EnvRESTEnableCache, "true")
	t.Setenv(EnvRESTCacheTTL, "2s")
	t.Setenv(EnvRESTEnableBreaker, "true")
	t.Setenv(EnvRESTEnableAdmission, "true")
	conn, err = NewConnection(DialConfig{
		Endpoint:    "https://qumulo.example.com:8000",
		Credentials: Credentials{Token: "token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if conn.cache == nil || conn.breaker == nil || conn.admission == nil {
		t.Fatalf("env opt-ins not applied: cache=%v breaker=%v admission=%v", conn.cache, conn.breaker, conn.admission)
	}
	if conn.cache.cfg.TTL != 2*time.Second {
		t.Fatalf("cache TTL = %s, want 2s", conn.cache.cfg.TTL)
	}

	t.Setenv(EnvRESTEnableCache, "not-a-bool")
	if _, err := NewConnection(DialConfig{
		Endpoint:    "https://qumulo.example.com:8000",
		Credentials: Credentials{Token: "token"},
	}); err == nil {
		t.Fatal("invalid boolean env unexpectedly accepted")
	}
	clearRESTResilienceEnv(t)
	t.Setenv(EnvRESTCacheTTL, "-1s")
	if _, err := NewConnection(DialConfig{
		Endpoint:    "https://qumulo.example.com:8000",
		Credentials: Credentials{Token: "token"},
	}); err == nil {
		t.Fatal("non-positive cache TTL env unexpectedly accepted")
	}
}

func TestRESTSafeGETCacheAndWriteInvalidation(t *testing.T) {
	clearRESTResilienceEnv(t)
	var listCalls, writeCalls, versionCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/s3/buckets/":
			listCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"entries":[{"name":"b"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/s3/buckets/":
			writeCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"name":"created"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/version":
			versionCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"revision_id":"7.11.0"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	conn, err := NewConnection(DialConfig{
		Endpoint:    srv.URL,
		Credentials: Credentials{Token: "token"},
		EnableCache: true,
		Cache:       CacheConfig{TTL: time.Minute, MaxEntries: 16},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	var out struct {
		Entries []struct {
			Name string `json:"name"`
		} `json:"entries"`
	}
	for i := 0; i < 2; i++ {
		if _, err := conn.DoJSON(ctx, http.MethodGet, "/v1/s3/buckets/", nil, nil, nil, &out); err != nil {
			t.Fatal(err)
		}
	}
	if got := listCalls.Load(); got != 1 {
		t.Fatalf("GET cache missed: calls = %d, want 1", got)
	}
	if len(out.Entries) != 1 || out.Entries[0].Name != "b" {
		t.Fatalf("decoded cached response = %+v", out)
	}
	var created map[string]any
	if _, err := conn.DoJSON(ctx, http.MethodPost, "/v1/s3/buckets/", nil, nil, map[string]any{"name": "b2"}, &created); err != nil {
		t.Fatal(err)
	}
	if writeCalls.Load() != 1 {
		t.Fatalf("write calls = %d, want 1", writeCalls.Load())
	}
	if _, err := conn.DoJSON(ctx, http.MethodGet, "/v1/s3/buckets/", nil, nil, nil, &out); err != nil {
		t.Fatal(err)
	}
	if got := listCalls.Load(); got != 2 {
		t.Fatalf("write did not invalidate cache: calls = %d, want 2", got)
	}

	// Version probes must stay live even when the inventory cache is on.
	for i := 0; i < 2; i++ {
		var v map[string]string
		if _, err := conn.DoJSON(ctx, http.MethodGet, "/v1/version", nil, nil, nil, &v); err != nil {
			t.Fatal(err)
		}
	}
	if got := versionCalls.Load(); got != 2 {
		t.Fatalf("version GET was cached: calls = %d, want 2", got)
	}
	if stats, ok := conn.CacheStats(); !ok || stats.Hits == 0 {
		t.Fatalf("cache stats = %+v ok=%v, want at least one hit", stats, ok)
	}
}

func TestRESTBreakerTripsOn5xxAndFailsFast(t *testing.T) {
	clearRESTResilienceEnv(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error_class":"internal_error","description":"down"}`))
	}))
	defer srv.Close()

	conn, err := NewConnection(DialConfig{
		Endpoint:      srv.URL,
		Credentials:   Credentials{Token: "token"},
		EnableBreaker: true,
		Breaker:       BreakerConfig{FailureThreshold: 1, ResetTimeout: time.Minute},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := conn.DoJSON(ctx, http.MethodPost, "/v1/s3/buckets/", nil, nil, map[string]any{"name": "x"}, nil); err == nil {
		t.Fatal("expected first call to fail")
	}
	if state, ok := conn.BreakerState(); !ok || state != BreakerOpen {
		t.Fatalf("breaker state = %v ok=%v, want open", state, ok)
	}
	callsBefore := calls.Load()
	if _, err := conn.DoJSON(ctx, http.MethodPost, "/v1/s3/buckets/", nil, nil, map[string]any{"name": "x"}, nil); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("open breaker error = %v, want ErrCircuitOpen", err)
	}
	if calls.Load() != callsBefore {
		t.Fatalf("request reached server while breaker open: calls %d -> %d", callsBefore, calls.Load())
	}
}

func TestRESTAdmissionBoundsConcurrentRequests(t *testing.T) {
	clearRESTResilienceEnv(t)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	conn, err := NewConnection(DialConfig{
		Endpoint:        srv.URL,
		Credentials:     Credentials{Token: "token"},
		EnableAdmission: true,
		Admission: AdmissionConfig{
			MaxConcurrent: 1,
			MaxQueue:      0,
			WaitTimeout:   time.Second,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	firstDone := make(chan error, 1)
	go func() {
		_, err := conn.DoJSON(ctx, http.MethodPost, "/v1/s3/buckets/", nil, nil, map[string]any{"name": "one"}, nil)
		firstDone <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first request did not reach server")
	}
	if _, err := conn.DoJSON(ctx, http.MethodPost, "/v1/s3/buckets/", nil, nil, map[string]any{"name": "two"}, nil); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("second concurrent request error = %v, want ErrQueueFull", err)
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first request error = %v", err)
	}
	stats, ok := conn.AdmissionStats()
	if !ok || stats.Active != 0 || stats.Rejected == 0 || stats.Completed == 0 {
		t.Fatalf("admission stats = %+v ok=%v", stats, ok)
	}
}
