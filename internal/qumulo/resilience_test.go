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
		"QUMULO_POLICY_IF_MATCH_VERIFIED",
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

func TestPolicyIfMatchVerifiedEnvPropagatesToEveryConnection(t *testing.T) {
	clearRESTResilienceEnv(t)
	t.Setenv("QUMULO_POLICY_IF_MATCH_VERIFIED", "true")
	conn, err := NewConnection(DialConfig{
		Endpoint:    "https://qumulo.example.com:8000",
		Credentials: Credentials{Token: "token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !conn.policyIfMatchVerified {
		t.Fatal("QUMULO_POLICY_IF_MATCH_VERIFIED did not reach the connection CAS gate")
	}
	t.Setenv("QUMULO_POLICY_IF_MATCH_VERIFIED", "not-a-bool")
	if _, err := NewConnection(DialConfig{
		Endpoint:    "https://qumulo.example.com:8000",
		Credentials: Credentials{Token: "token"},
	}); err == nil {
		t.Fatal("malformed If-Match qualification env was silently ignored")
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

func TestRESTCacheBypassesStrictConsistencyReads(t *testing.T) {
	clearRESTResilienceEnv(t)
	strictPaths := []string{
		"/v2/nfs/exports/",
		"/v2/nfs/exports/17",
		"/v3/nfs/exports/",
		"/v2/smb/shares/",
		"/v3/snapshots/",
		"/v3/snapshots/snapshot-1",
		"/v1/files/quotas/42",
		"/v1/s3/access-keys/",
		"/v1/users/",
		"/v1/groups/",
		"/v1/files/42/info/attributes",
		"/v1/files/42/data",
		"/v1/s3/buckets/example/policy",
		"/v1/s3/buckets/example",
		"/v1/version",
	}
	for _, pth := range strictPaths {
		if cacheableGET(http.MethodGet, pth, "application/json", nil) {
			t.Errorf("strict-consistency path %q is cacheable", pth)
		}
	}
	if !cacheableGET(http.MethodGet, "/v1/s3/buckets/", "application/json", nil) {
		t.Fatal("S3 bucket collection lost its inventory cache")
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if cacheableGET(method, "/v1/s3/buckets/", "application/json", nil) {
			t.Errorf("mutating method %s is cacheable", method)
		}
	}
}

func TestRESTStrictConsistencyReadsAlwaysReachCore(t *testing.T) {
	clearRESTResilienceEnv(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"entries":[]}`))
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
	for _, pth := range []string{"/v2/nfs/exports/", "/v3/snapshots/", "/v1/files/quotas/42", "/v1/s3/access-keys/"} {
		for i := 0; i < 2; i++ {
			var out map[string]any
			if _, err := conn.DoJSON(context.Background(), http.MethodGet, pth, nil, nil, nil, &out); err != nil {
				t.Fatalf("GET %s: %v", pth, err)
			}
		}
	}
	if got := calls.Load(); got != 8 {
		t.Fatalf("strict reads reached Core %d times, want 8 (no cache hits)", got)
	}
}

func TestRESTBucketOwnershipLookupBypassesInventoryCache(t *testing.T) {
	clearRESTResilienceEnv(t)
	var listCalls, directCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/s3/buckets/b":
			directCalls.Add(1)
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte(`{"error_class":"rest_invalid_request_error","description":"direct lookup unsupported"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/s3/buckets/":
			call := listCalls.Add(1)
			path := "/datasets/original"
			if call > 1 {
				path = "/datasets/replacement"
			}
			_, _ = w.Write([]byte(`{"buckets":[{"name":"b","path":"` + path + `"}]}`))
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
	first, err := conn.GetBucket(context.Background(), "b")
	if err != nil {
		t.Fatal(err)
	}
	second, err := conn.GetBucket(context.Background(), "b")
	if err != nil {
		t.Fatal(err)
	}
	if first.Path != "/datasets/original" || second.Path != "/datasets/replacement" {
		t.Fatalf("ownership lookups used stale inventory: first=%+v second=%+v", first, second)
	}
	if got := listCalls.Load(); got != 2 {
		t.Fatalf("authoritative bucket-list calls = %d, want 2", got)
	}
	if got := directCalls.Load(); got != 2 {
		t.Fatalf("direct bucket probes = %d, want 2", got)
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
