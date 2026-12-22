package qumulo

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Rotating any credential or TLS input must change the cache key, or the
// driver would keep using a stale cached connection after a rotation.
func TestCacheKeyRotation(t *testing.T) {
	base := CacheKey("q.example", "8000", Credentials{Token: "t1", Username: "u", Password: "p1"}, []byte("ca-1"), false)
	variants := []string{
		CacheKey("q.example", "8000", Credentials{Token: "t2", Username: "u", Password: "p1"}, []byte("ca-1"), false),
		CacheKey("q.example", "8000", Credentials{Token: "t1", Username: "u", Password: "p2"}, []byte("ca-1"), false),
		CacheKey("q.example", "8000", Credentials{Token: "t1", Username: "u2", Password: "p1"}, []byte("ca-1"), false),
		CacheKey("q.example", "8000", Credentials{Token: "t1", Username: "u", Password: "p1"}, []byte("ca-2"), false),
		CacheKey("q.example", "8000", Credentials{Token: "t1", Username: "u", Password: "p1"}, []byte("ca-1"), true),
		CacheKey("q2.example", "8000", Credentials{Token: "t1", Username: "u", Password: "p1"}, []byte("ca-1"), false),
	}
	seen := map[string]bool{base: true}
	for i, v := range variants {
		if seen[v] {
			t.Fatalf("variant %d collided with a previous key", i)
		}
		seen[v] = true
	}
	// Same inputs must be stable.
	if base != CacheKey("q.example", "8000", Credentials{Token: "t1", Username: "u", Password: "p1"}, []byte("ca-1"), false) {
		t.Fatal("cache key not deterministic")
	}
}

func TestNewConnectionRejectsUnsafeEndpointShapes(t *testing.T) {
	for _, endpoint := range []string{
		"http://qumulo.example.com:8000",
		"https://user:password@qumulo.example.com:8000",
		"https://qumulo.example.com:8000/unexpected/path",
		"https://qumulo.example.com:0",
	} {
		if _, err := NewConnection(DialConfig{Endpoint: endpoint, Credentials: Credentials{Token: "token"}}); err == nil {
			t.Errorf("NewConnection(%q) unexpectedly succeeded", endpoint)
		}
	}
}

func TestDoJSONDoesNotReplayPOSTAfterServerError(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error_class":"internal_error","description":"ambiguous"}`))
	}))
	t.Cleanup(srv.Close)

	conn, err := NewConnection(DialConfig{
		Endpoint:    srv.URL,
		Credentials: Credentials{Token: "token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.DoJSON(context.Background(), http.MethodPost, "/resource", nil, nil, map[string]string{"name": "one"}, nil)
	if err == nil {
		t.Fatal("expected POST failure")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("ambiguous POST was replayed %d times; want one attempt", got)
	}
}

func TestDoJSONDoesNotReplayDELETEAfterServerError(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error_class":"internal_error","description":"ambiguous delete"}`))
	}))
	t.Cleanup(srv.Close)

	conn, err := NewConnection(DialConfig{
		Endpoint:    srv.URL,
		Credentials: Credentials{Token: "token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.DoJSON(context.Background(), http.MethodDelete, "/resource/by-name", nil, nil, nil, nil)
	if err == nil {
		t.Fatal("expected DELETE failure")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("ambiguous DELETE was replayed %d times; want one attempt", got)
	}
}

func TestDoJSONStillRetriesReplaySafeMethod(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error_class":"internal_error","description":"retry"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)

	conn, err := NewConnection(DialConfig{
		Endpoint:    srv.URL,
		Credentials: Credentials{Token: "token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		OK bool `json:"ok"`
	}
	if _, err := conn.DoJSON(context.Background(), http.MethodGet, "/resource", nil, nil, nil, &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || calls.Load() != 2 {
		t.Fatalf("safe retry result: ok=%v calls=%d", out.OK, calls.Load())
	}
}

func TestDoJSONReplaysPOSTOnceAfterRelogin(t *testing.T) {
	var resourceCalls atomic.Int32
	var loginCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/session/login":
			loginCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"bearer_token":"fresh"}`))
		case "/resource":
			resourceCalls.Add(1)
			if r.Header.Get("Authorization") != "Bearer fresh" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error_class":"auth_invalid_credentials_error"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	conn, err := NewConnection(DialConfig{
		Endpoint: srv.URL,
		Credentials: Credentials{
			Token: "stale", Username: "admin", Password: "password",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		OK bool `json:"ok"`
	}
	if _, err := conn.DoJSON(context.Background(), http.MethodPost, "/resource", nil, nil, map[string]string{"name": "one"}, &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || resourceCalls.Load() != 2 || loginCalls.Load() != 1 {
		t.Fatalf("reauthenticated POST: ok=%v resourceCalls=%d loginCalls=%d", out.OK, resourceCalls.Load(), loginCalls.Load())
	}
}

// The driver talks to a single cluster from many concurrent goroutines.
// Go's default MaxIdleConnsPerHost (2) would churn a fresh TCP+TLS
// connection for nearly every concurrent provisioning RPC; the transport
// must pool idle connections instead.
func TestNewConnectionTransportPooling(t *testing.T) {
	conn, err := NewConnection(DialConfig{
		Endpoint:    "https://qumulo.example.com:8000",
		Credentials: Credentials{Token: "token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := conn.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T, want *http.Transport", conn.http.Transport)
	}
	if tr.MaxIdleConns != 64 {
		t.Errorf("MaxIdleConns = %d, want 64", tr.MaxIdleConns)
	}
	if tr.MaxIdleConnsPerHost != 32 {
		t.Errorf("MaxIdleConnsPerHost = %d, want 32 (Go default is 2)", tr.MaxIdleConnsPerHost)
	}
	if tr.IdleConnTimeout != 90*time.Second {
		t.Errorf("IdleConnTimeout = %v, want 90s", tr.IdleConnTimeout)
	}
}

func TestNewConnectionIPv6Endpoints(t *testing.T) {
	cases := []struct {
		endpoint, restPort string
		wantBase, wantHost string
		wantPort           string
	}{
		// Bare IPv6 literal; the configured/default port is supplied
		// afterwards and the host is bracketed by JoinHostPort.
		{"2001:db8::1", "", "https://[2001:db8::1]:8000", "2001:db8::1", "8000"},
		{"2001:db8::1", "8443", "https://[2001:db8::1]:8443", "2001:db8::1", "8443"},
		// Bracketed literal without a port.
		{"[2001:db8::1]", "", "https://[2001:db8::1]:8000", "2001:db8::1", "8000"},
		// Bracketed literal with a port; the explicit port wins over the
		// configured RESTPort, as it always has.
		{"[2001:db8::1]:9443", "8000", "https://[2001:db8::1]:9443", "2001:db8::1", "9443"},
		// Scheme-qualified spellings of the same endpoints.
		{"https://2001:db8::1", "", "https://[2001:db8::1]:8000", "2001:db8::1", "8000"},
		{"https://[2001:db8::1]", "", "https://[2001:db8::1]:8000", "2001:db8::1", "8000"},
		{"https://[2001:db8::1]:8000", "", "https://[2001:db8::1]:8000", "2001:db8::1", "8000"},
		{"https://[2001:db8::1]:8443", "8000", "https://[2001:db8::1]:8443", "2001:db8::1", "8443"},
		// Loopback literals, including the HTTP-is-loopback-only path.
		{"::1", "", "https://[::1]:8000", "::1", "8000"},
		{"[::1]:8000", "", "https://[::1]:8000", "::1", "8000"},
		{"http://[::1]:8123", "", "http://[::1]:8123", "::1", "8123"},
		{"http://::1", "8123", "http://[::1]:8123", "::1", "8123"},
		// Non-IPv6 endpoints are untouched.
		{"qumulo.example.com", "", "https://qumulo.example.com:8000", "qumulo.example.com", "8000"},
		{"192.0.2.10:8443", "", "https://192.0.2.10:8443", "192.0.2.10", "8443"},
	}
	for _, tc := range cases {
		conn, err := NewConnection(DialConfig{
			Endpoint:    tc.endpoint,
			RESTPort:    tc.restPort,
			Credentials: Credentials{Token: "token"},
		})
		if err != nil {
			t.Errorf("NewConnection(%q, restPort %q): %v", tc.endpoint, tc.restPort, err)
			continue
		}
		if got := conn.BaseURL(); got != tc.wantBase {
			t.Errorf("NewConnection(%q).BaseURL() = %q, want %q", tc.endpoint, got, tc.wantBase)
		}
		if got := conn.EndpointHost(); got != tc.wantHost {
			t.Errorf("NewConnection(%q).EndpointHost() = %q, want %q", tc.endpoint, got, tc.wantHost)
		}
		if got := conn.RESTPort(); got != tc.wantPort {
			t.Errorf("NewConnection(%q).RESTPort() = %q, want %q", tc.endpoint, got, tc.wantPort)
		}
		// The canonical URL must re-parse to the same bare hostname; the
		// malformed unbracketed spelling "https://2001:db8::1:8000"
		// would not (its hostname/port split lands in the wrong place).
		u, err := url.Parse(conn.BaseURL())
		if err != nil {
			t.Errorf("BaseURL %q does not re-parse: %v", conn.BaseURL(), err)
			continue
		}
		if u.Hostname() != tc.wantHost || u.Port() != tc.wantPort {
			t.Errorf("BaseURL %q re-parses to host %q port %q, want %q:%q", conn.BaseURL(), u.Hostname(), u.Port(), tc.wantHost, tc.wantPort)
		}
		if strings.Contains(conn.BaseURL(), "://2001:") || strings.Contains(conn.BaseURL(), "://::1") {
			t.Errorf("BaseURL %q has an unbracketed IPv6 authority", conn.BaseURL())
		}
	}
}

func TestNewConnectionIPv6ZoneEndpoint(t *testing.T) {
	// A zone is written "%25" in URL host syntax and "%" in the bare host
	// form; either way the connection must come up bracketed with the
	// zone preserved on the hostname. (Exact BaseURL spelling of the
	// zone separator is url.URL's business, so assert the stable parts.)
	for _, endpoint := range []string{"[fe80::1%25eth0]:8000", "fe80::1%eth0"} {
		conn, err := NewConnection(DialConfig{
			Endpoint:    endpoint,
			Credentials: Credentials{Token: "token"},
		})
		if err != nil {
			t.Fatalf("NewConnection(%q): %v", endpoint, err)
		}
		if got := conn.EndpointHost(); !strings.HasPrefix(got, "fe80::1%") {
			t.Errorf("NewConnection(%q).EndpointHost() = %q, want fe80::1 with zone", endpoint, got)
		}
		if got := conn.RESTPort(); got != "8000" {
			t.Errorf("NewConnection(%q).RESTPort() = %q, want 8000", endpoint, got)
		}
		if got := conn.BaseURL(); !strings.Contains(got, "[fe80::1") || !strings.HasSuffix(got, ":8000") {
			t.Errorf("NewConnection(%q).BaseURL() = %q, want bracketed fe80 authority on :8000", endpoint, got)
		}
	}
}

func TestNewConnectionRejectsIPv6EndpointShapes(t *testing.T) {
	for _, endpoint := range []string{
		// Plain HTTP to a non-loopback IPv6 host stays rejected after
		// bracketing, in both spellings.
		"http://2001:db8::1",
		"http://[2001:db8::1]:8000",
		// Credentials in the authority stay rejected, bare or bracketed.
		"https://user:password@[2001:db8::1]:8000",
		"https://user:password@2001:db8::1",
		// Port zero is invalid however the host is spelled.
		"https://[2001:db8::1]:0",
		"https://[2001:db8::1]:8000/unexpected/path",
	} {
		if _, err := NewConnection(DialConfig{Endpoint: endpoint, Credentials: Credentials{Token: "token"}}); err == nil {
			t.Errorf("NewConnection(%q) unexpectedly succeeded", endpoint)
		}
	}
}

func TestDoJSONDoesNotFollowRedirectsOrLeakAuthorization(t *testing.T) {
	var targetHits atomic.Int32
	var targetAuth atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if r.Header.Get("Authorization") != "" {
			targetAuth.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(target.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer redirect-test-token" {
			t.Errorf("origin request missing auth header: %q", r.Header.Get("Authorization"))
		}
		http.Redirect(w, r, target.URL+"/redirected", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	conn, err := NewConnection(DialConfig{Endpoint: srv.URL, Credentials: Credentials{Token: "redirect-test-token"}})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		OK bool `json:"ok"`
	}
	if _, err := conn.DoJSON(context.Background(), http.MethodGet, "/resource", nil, nil, nil, &out); err == nil {
		t.Fatal("3xx response was treated as success")
	}
	if out.OK {
		t.Fatal("redirect target body was decoded")
	}
	if targetHits.Load() != 0 || targetAuth.Load() {
		t.Fatalf("redirect target was contacted: hits=%d auth=%v", targetHits.Load(), targetAuth.Load())
	}
	if conn.http.CheckRedirect == nil {
		t.Fatal("http client has no redirect guard")
	}
}

func TestLoginRedirectDoesNotFollowOrReplayCredentials(t *testing.T) {
	var targetHits atomic.Int32
	var targetAuth atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if r.Header.Get("Authorization") != "" {
			targetAuth.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"bearer_token":"redirected"}`))
	}))
	t.Cleanup(target.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/session/login" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, target.URL+"/v1/session/login", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)
	conn, err := NewConnection(DialConfig{
		Endpoint:    srv.URL,
		Credentials: Credentials{Username: "test-user", Password: "test-password"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.DoJSON(context.Background(), http.MethodGet, "/resource", nil, nil, nil, nil); err == nil {
		t.Fatal("redirected login unexpectedly succeeded")
	}
	if targetHits.Load() != 0 || targetAuth.Load() {
		t.Fatalf("login redirect target was contacted: hits=%d auth=%v", targetHits.Load(), targetAuth.Load())
	}
}

func TestDefaultUserAgentDerivedFromBuildVersion(t *testing.T) {
	old := DriverVersion
	t.Cleanup(func() { DriverVersion = old })
	var gotUA atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA.Store(r.Header.Get("User-Agent"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)

	DriverVersion = "9.8.7-test"
	conn, err := NewConnection(DialConfig{Endpoint: srv.URL, Credentials: Credentials{Token: "token"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.DoJSON(context.Background(), http.MethodGet, "/v1/version", nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := gotUA.Load().(string); got != "cosi-driver-qumulo/9.8.7-test" {
		t.Fatalf("User-Agent = %q", got)
	}
	DriverVersion = ""
	conn, err = NewConnection(DialConfig{Endpoint: srv.URL, Credentials: Credentials{Token: "token"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.DoJSON(context.Background(), http.MethodGet, "/v1/version", nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	got := gotUA.Load().(string)
	if !strings.HasPrefix(got, "cosi-driver-qumulo/") || got == "cosi-driver-qumulo/0.2.0" || got == "cosi-driver-qumulo/" {
		t.Fatalf("derived User-Agent = %q", got)
	}
}

func TestDedicatedGrantKeyHelpers(t *testing.T) {
	conn, err := NewConnection(DialConfig{Endpoint: "https://qumulo.example.com:8000", Credentials: Credentials{Token: "token"}})
	if err != nil {
		t.Fatal(err)
	}
	if conn.HasDedicatedGrantKey() {
		t.Fatal("missing grant.key reported present")
	}
	if err := conn.ValidateDedicatedGrantKey(); !errors.Is(err, ErrGrantRecord) {
		t.Fatalf("missing grant.key err=%v", err)
	}
	short, err := NewConnection(DialConfig{Endpoint: "https://qumulo.example.com:8000", Credentials: Credentials{Token: "token", GrantKey: strings.Repeat("g", 31)}})
	if err != nil {
		t.Fatal(err)
	}
	if !short.HasDedicatedGrantKey() || !errors.Is(short.ValidateDedicatedGrantKey(), ErrGrantRecord) {
		t.Fatal("short grant.key was accepted")
	}
	okConn, err := NewConnection(DialConfig{Endpoint: "https://qumulo.example.com:8000", Credentials: Credentials{Token: "token", GrantKey: strings.Repeat("g", 32)}})
	if err != nil {
		t.Fatal(err)
	}
	if !okConn.HasDedicatedGrantKey() || okConn.ValidateDedicatedGrantKey() != nil {
		t.Fatal("valid grant.key rejected")
	}
}
