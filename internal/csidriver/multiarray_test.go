package csidriver

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

const (
	multiArrayTestToken    = "tok-secret-0123456789abcdef"
	multiArrayTestPassword = "pass-secret-0123456789"
	multiArrayTestUsername = "alice-secret-user"
)

func clearQumuloEnv(t *testing.T) {
	t.Helper()
	t.Setenv("QUMULO_TOKEN", "")
	t.Setenv("QUMULO_USERNAME", "")
	t.Setenv("QUMULO_PASSWORD", "")
}

func mustParseArrayTarget(t *testing.T, secrets, params map[string]string, defaults Config) ArrayTarget {
	t.Helper()
	target, err := ParseArrayTarget(secrets, params, defaults)
	if err != nil {
		t.Fatalf("ParseArrayTarget(%v, %v) error: %v", keysOf(secrets), keysOf(params), err)
	}
	return target
}

func keysOf(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func assertNoSecret(t *testing.T, context, text string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(text, secret) {
			t.Fatalf("%s leaked a secret value: %q", context, text)
		}
	}
}

func TestParseArrayTargetTokenFromSecrets(t *testing.T) {
	clearQumuloEnv(t)
	target := mustParseArrayTarget(t,
		map[string]string{"qumuloToken": multiArrayTestToken},
		map[string]string{"endpoint": "array-a.example", "restPort": "8443"},
		Config{Endpoint: "default.example", RESTPort: "8000"},
	)
	if target.Endpoint != "https://array-a.example" || target.Host != "array-a.example" {
		t.Fatalf("unexpected endpoint: %#v", target.String())
	}
	if target.RESTPort != "8443" {
		t.Fatalf("unexpected REST port %q", target.RESTPort)
	}
	if target.Token != multiArrayTestToken || !target.Credentials.HasToken() {
		t.Fatal("token credential was not carried into the target")
	}
	if target.InsecureSkipTLSVerify {
		t.Fatal("insecure flag defaulted to true")
	}
	assertNoSecret(t, "String()", target.String(), multiArrayTestToken)
	assertNoSecret(t, "CacheKey()", target.CacheKey(), multiArrayTestToken)
	if !strings.Contains(target.String(), "Auth:token") {
		t.Fatalf("String() should describe the auth kind without the secret: %s", target.String())
	}
}

func TestParseArrayTargetUsernamePassword(t *testing.T) {
	clearQumuloEnv(t)
	target := mustParseArrayTarget(t,
		map[string]string{"qumuloUsername": multiArrayTestUsername, "qumuloPassword": multiArrayTestPassword},
		nil,
		Config{Endpoint: "array-b.example", RESTPort: "8000"},
	)
	if target.Username != multiArrayTestUsername || target.Password != multiArrayTestPassword {
		t.Fatal("username/password credentials were not carried into the target")
	}
	assertNoSecret(t, "String()", target.String(), multiArrayTestPassword, multiArrayTestUsername)
	if !strings.Contains(target.String(), "Auth:username/password") {
		t.Fatalf("String() should describe the auth kind: %s", target.String())
	}
}

func TestParseArrayTargetRejectsInvalidCredentialShapes(t *testing.T) {
	clearQumuloEnv(t)
	defaults := Config{Endpoint: "array-a.example", RESTPort: "8000"}
	cases := []struct {
		name    string
		secrets map[string]string
		want    string
	}{
		{
			name: "token plus username/password",
			secrets: map[string]string{
				"qumuloToken": multiArrayTestToken, "qumuloUsername": multiArrayTestUsername, "qumuloPassword": multiArrayTestPassword,
			},
			want: "cannot combine",
		},
		{name: "token plus username only", secrets: map[string]string{"qumuloToken": multiArrayTestToken, "qumuloUsername": multiArrayTestUsername}, want: "both be present"},
		{name: "username only", secrets: map[string]string{"qumuloUsername": multiArrayTestUsername}, want: "both be present"},
		{name: "password only", secrets: map[string]string{"qumuloPassword": multiArrayTestPassword}, want: "both be present"},
		{name: "token present but empty", secrets: map[string]string{"qumuloToken": "  "}, want: "present but empty"},
		{name: "empty username beside token", secrets: map[string]string{"qumuloToken": multiArrayTestToken, "qumuloUsername": ""}, want: "present but empty"},
		{name: "empty CA beside token", secrets: map[string]string{"qumuloToken": multiArrayTestToken, "ca.crt": ""}, want: "present but empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseArrayTarget(tc.secrets, nil, defaults)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ParseArrayTarget() error = %v, want substring %q", err, tc.want)
			}
			assertNoSecret(t, "error", err.Error(), multiArrayTestToken, multiArrayTestPassword, multiArrayTestUsername)
		})
	}
}

func TestParseArrayTargetIPv6FormsCanonicalize(t *testing.T) {
	clearQumuloEnv(t)
	defaults := Config{RESTPort: "8000"}
	secrets := map[string]string{"qumuloToken": multiArrayTestToken}
	cases := []struct {
		name         string
		endpoint     string
		wantHost     string
		wantEndpoint string
		wantPort     string
	}{
		{name: "bare IPv6", endpoint: "2001:db8::1", wantHost: "2001:db8::1", wantEndpoint: "https://[2001:db8::1]", wantPort: "8000"},
		{name: "bracketed IPv6", endpoint: "[2001:db8::1]", wantHost: "2001:db8::1", wantEndpoint: "https://[2001:db8::1]", wantPort: "8000"},
		{name: "https bracketed IPv6", endpoint: "https://[2001:db8::1]", wantHost: "2001:db8::1", wantEndpoint: "https://[2001:db8::1]", wantPort: "8000"},
		{name: "https bracketed IPv6 with port", endpoint: "https://[2001:db8::1]:8443", wantHost: "2001:db8::1", wantEndpoint: "https://[2001:db8::1]", wantPort: "8443"},
		{name: "bracketed IPv6 with port", endpoint: "[2001:db8::1]:8443", wantHost: "2001:db8::1", wantEndpoint: "https://[2001:db8::1]", wantPort: "8443"},
		{name: "expanded IPv6", endpoint: "2001:0db8:0000:0000:0000:ff00:0042:8329", wantHost: "2001:db8::ff00:42:8329", wantEndpoint: "https://[2001:db8::ff00:42:8329]", wantPort: "8000"},
		{name: "uppercase hostname", endpoint: "ARRAY-A.EXAMPLE", wantHost: "array-a.example", wantEndpoint: "https://array-a.example", wantPort: "8000"},
	}
	var bareKey string
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := mustParseArrayTarget(t, secrets, map[string]string{"endpoint": tc.endpoint}, defaults)
			if target.Host != tc.wantHost || target.Endpoint != tc.wantEndpoint || target.RESTPort != tc.wantPort {
				t.Fatalf("endpoint form %q resolved to %s host=%q port=%q, want endpoint=%q host=%q port=%q",
					tc.endpoint, target.Endpoint, target.Host, target.RESTPort, tc.wantEndpoint, tc.wantHost, tc.wantPort)
			}
			if tc.name == "bare IPv6" {
				bareKey = target.CacheKey()
			}
			if strings.HasPrefix(tc.endpoint, "2001:db8::1") || strings.HasPrefix(tc.endpoint, "[2001:db8::1]") || strings.HasPrefix(tc.endpoint, "https://[2001:db8::1]") {
				if tc.wantPort == "8000" && bareKey != "" && target.CacheKey() != bareKey {
					t.Fatalf("equivalent IPv6 spellings produced different cache keys: %q vs %q", target.CacheKey(), bareKey)
				}
			}
		})
	}

	// An explicit restPort parameter wins over a port embedded in the endpoint.
	target := mustParseArrayTarget(t, secrets, map[string]string{"endpoint": "https://[2001:db8::1]:8443", "restPort": "9000"}, defaults)
	if target.RESTPort != "9000" {
		t.Fatalf("explicit restPort did not win over embedded port: %q", target.RESTPort)
	}
}

func TestParseArrayTargetFallbackToDefaults(t *testing.T) {
	t.Run("environment credentials and default endpoint", func(t *testing.T) {
		t.Setenv("QUMULO_TOKEN", multiArrayTestToken)
		t.Setenv("QUMULO_USERNAME", "")
		t.Setenv("QUMULO_PASSWORD", "")
		target := mustParseArrayTarget(t, nil, nil, Config{
			Endpoint: "default.example", RESTPort: "8000", InsecureSkipTLSVerify: true,
		})
		if target.Endpoint != "https://default.example" || target.Token != multiArrayTestToken {
			t.Fatalf("defaults were not applied: %s", target.String())
		}
		if !target.InsecureSkipTLSVerify {
			t.Fatal("default insecureSkipTLSVerify was not applied")
		}
		// An explicit parameter overrides the default insecure flag.
		target = mustParseArrayTarget(t, nil, map[string]string{"insecureSkipTLSVerify": "false"}, Config{
			Endpoint: "default.example", RESTPort: "8000", InsecureSkipTLSVerify: true,
		})
		if target.InsecureSkipTLSVerify {
			t.Fatal("parameter insecureSkipTLSVerify=false did not override the default")
		}
		// The same endpoint spelled differently still counts as the
		// default array for credential fallback.
		target = mustParseArrayTarget(t, nil, map[string]string{"endpoint": "DEFAULT.example:8000"}, Config{
			Endpoint: "default.example", RESTPort: "8000",
		})
		if target.Token != multiArrayTestToken {
			t.Fatal("default-array fallback did not apply to an equivalent endpoint spelling")
		}
	})

	t.Run("configured credentials are not sent to another array", func(t *testing.T) {
		t.Setenv("QUMULO_TOKEN", multiArrayTestToken)
		t.Setenv("QUMULO_USERNAME", "")
		t.Setenv("QUMULO_PASSWORD", "")
		_, err := ParseArrayTarget(nil, map[string]string{"endpoint": "other.example"}, Config{
			Endpoint: "default.example", RESTPort: "8000",
		})
		if err == nil || !strings.Contains(err.Error(), "credentials are missing for this array") {
			t.Fatalf("cross-array fallback error = %v", err)
		}
		assertNoSecret(t, "error", err.Error(), multiArrayTestToken)
	})

	t.Run("mounted directory credentials", func(t *testing.T) {
		clearQumuloEnv(t)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "token"), []byte("dir-token-0123456789"), 0o600); err != nil {
			t.Fatal(err)
		}
		target := mustParseArrayTarget(t, nil, nil, Config{
			Endpoint: "default.example", RESTPort: "8000", CredentialsDir: dir,
		})
		if target.Token != "dir-token-0123456789" {
			t.Fatal("mounted directory token was not used as the fallback credential")
		}
		assertNoSecret(t, "String()", target.String(), "dir-token-0123456789")
	})

	t.Run("no credentials anywhere", func(t *testing.T) {
		clearQumuloEnv(t)
		_, err := ParseArrayTarget(nil, nil, Config{Endpoint: "default.example", RESTPort: "8000"})
		if err == nil || !strings.Contains(err.Error(), "credentials are missing") {
			t.Fatalf("missing-credentials error = %v", err)
		}
	})
}

func TestParseArrayTargetCAHandling(t *testing.T) {
	clearQumuloEnv(t)
	const caPEM = "-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----"
	defaults := Config{Endpoint: "array-a.example", RESTPort: "8000"}

	target := mustParseArrayTarget(t,
		map[string]string{"qumuloToken": multiArrayTestToken, "ca.crt": caPEM},
		nil, defaults)
	if string(target.CACert) != caPEM {
		t.Fatalf("request CA was not carried: %q", target.CACert)
	}
	assertNoSecret(t, "String()", target.String(), multiArrayTestToken, caPEM, "Zm9v")

	target = mustParseArrayTarget(t,
		map[string]string{"qumuloToken": multiArrayTestToken},
		map[string]string{"caCert": caPEM}, defaults)
	if string(target.CACert) != caPEM {
		t.Fatal("parameter caCert was not used when the Secret carried no CA")
	}

	// A CA alone must not silently select configured credentials (here an
	// environment token): request trust and credentials travel as a unit.
	t.Setenv("QUMULO_TOKEN", multiArrayTestToken)
	if _, err := ParseArrayTarget(map[string]string{"ca.crt": caPEM}, nil, defaults); err == nil || !strings.Contains(err.Error(), "CA alone") {
		t.Fatalf("CA-alone error = %v", err)
	}
}

func TestParseArrayTargetErrorsDoNotLeakSecrets(t *testing.T) {
	clearQumuloEnv(t)
	defaults := Config{Endpoint: "array-a.example", RESTPort: "8000"}
	tokenSecret := map[string]string{"qumuloToken": multiArrayTestToken}
	const endpointPassword = "endpoint-pass-secret"

	cases := []struct {
		name    string
		params  map[string]string
		secrets map[string]string
	}{
		{name: "endpoint with userinfo", params: map[string]string{"endpoint": "https://user:" + endpointPassword + "@array-a.example"}, secrets: tokenSecret},
		{name: "endpoint with path", params: map[string]string{"endpoint": "https://array-a.example/extra"}, secrets: tokenSecret},
		{name: "http endpoint", params: map[string]string{"endpoint": "http://array-a.example"}, secrets: tokenSecret},
		{name: "invalid restPort", params: map[string]string{"endpoint": "array-a.example", "restPort": "eight-thousand"}, secrets: tokenSecret},
		{name: "invalid insecure flag", params: map[string]string{"endpoint": "array-a.example", "insecureSkipTLSVerify": "maybe"}, secrets: tokenSecret},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseArrayTarget(tc.secrets, tc.params, defaults)
			if err == nil {
				t.Fatal("expected an error")
			}
			assertNoSecret(t, "error", err.Error(), multiArrayTestToken, endpointPassword, "user:")
		})
	}
}

func TestArrayTargetStringGoStringAndJSONAreRedacted(t *testing.T) {
	clearQumuloEnv(t)
	target := mustParseArrayTarget(t,
		map[string]string{"qumuloUsername": multiArrayTestUsername, "qumuloPassword": multiArrayTestPassword},
		nil, Config{Endpoint: "array-a.example", RESTPort: "8000"})

	renderings := map[string]string{
		"String()":    target.String(),
		"%v":          fmt.Sprintf("%v", target),
		"%#v":         fmt.Sprintf("%#v", target),
		"pointer %#v": fmt.Sprintf("%#v", &target),
		"MarshalJSON": "",
	}
	raw, err := json.Marshal(target)
	if err != nil {
		t.Fatal(err)
	}
	renderings["MarshalJSON"] = string(raw)
	for name, rendered := range renderings {
		assertNoSecret(t, name, rendered, multiArrayTestPassword, multiArrayTestUsername)
	}

	// Even a hand-built target whose endpoint embeds userinfo must render
	// without the embedded secret, and equivalent IPv6 spellings must
	// share a cache key before any normalization by the resolver.
	manual := ArrayTarget{
		Endpoint:    "https://user:endpoint-pass-secret@array-a.example",
		RESTPort:    "8000",
		Credentials: qumulo.Credentials{Token: multiArrayTestToken},
	}
	assertNoSecret(t, "manual String()", manual.String(), "endpoint-pass-secret", multiArrayTestToken, "user:")
	manualJSON, err := json.Marshal(manual)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecret(t, "manual MarshalJSON", string(manualJSON), "endpoint-pass-secret", multiArrayTestToken, "user:")
	assertNoSecret(t, "manual CacheKey()", manual.CacheKey(), "endpoint-pass-secret", multiArrayTestToken, "user:")

	bare := ArrayTarget{Endpoint: "2001:db8::1", RESTPort: "08000", Credentials: qumulo.Credentials{Token: multiArrayTestToken}}
	bracketed := ArrayTarget{Endpoint: "https://[2001:db8::1]", RESTPort: "8000", Credentials: qumulo.Credentials{Token: multiArrayTestToken}}
	if bare.CacheKey() != bracketed.CacheKey() {
		t.Fatalf("manual IPv6 cache keys differ: %q vs %q", bare.CacheKey(), bracketed.CacheKey())
	}
}

// countingDialFunc builds real connections (no network I/O happens at
// construction) and records every dial so pooling is deterministic. CA
// material is dropped for the fake dial only; the pool key still separates
// targets by their CA because the fingerprint is computed from the target.
type countingDialFunc struct {
	calls atomic.Int64
}

func (d *countingDialFunc) dial(target ArrayTarget) (*qumulo.Connection, error) {
	d.calls.Add(1)
	cfg := target.DialConfig()
	cfg.TLS.CABundlePEM = nil
	cfg.TLS.InsecureSkipVerify = false
	return qumulo.NewConnection(cfg)
}

func (d *countingDialFunc) count() int64 { return d.calls.Load() }

func poolTarget(t *testing.T, endpoint, token string) ArrayTarget {
	t.Helper()
	return mustParseArrayTarget(t,
		map[string]string{"qumuloToken": token},
		map[string]string{"endpoint": endpoint},
		Config{RESTPort: "8000"})
}

func TestMultiArrayPoolReusesSameTargetAndSeparatesDifferences(t *testing.T) {
	clearQumuloEnv(t)
	dial := &countingDialFunc{}
	resolver := NewMultiArrayResolver(Config{}, WithDialFunc(dial.dial), WithMaxConnections(16), WithIdleTTL(time.Hour))

	a1 := poolTarget(t, "array-a.example", "token-a")
	a2 := poolTarget(t, "array-a.example", "token-a")
	bCreds := poolTarget(t, "array-a.example", "token-b")
	bEndpoint := poolTarget(t, "array-b.example", "token-a")

	connA1, err := resolver.ConnectionFor(a1)
	if err != nil {
		t.Fatal(err)
	}
	connA2, err := resolver.ConnectionFor(a2)
	if err != nil {
		t.Fatal(err)
	}
	if connA1 != connA2 || dial.count() != 1 {
		t.Fatalf("identical targets did not reuse one pooled connection (same=%v dials=%d)", connA1 == connA2, dial.count())
	}

	connBCreds, err := resolver.ConnectionFor(bCreds)
	if err != nil {
		t.Fatal(err)
	}
	connBEndpoint, err := resolver.ConnectionFor(bEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	if connBCreds == connA1 || connBEndpoint == connA1 || connBCreds == connBEndpoint {
		t.Fatal("different credentials or endpoints must not share a pooled connection")
	}
	if dial.count() != 3 || resolver.Len() != 3 {
		t.Fatalf("dial count = %d pooled = %d, want 3/3", dial.count(), resolver.Len())
	}
}

func TestMultiArrayPoolSeparatesByCAAndTLSFlag(t *testing.T) {
	clearQumuloEnv(t)
	dial := &countingDialFunc{}
	resolver := NewMultiArrayResolver(Config{}, WithDialFunc(dial.dial), WithMaxConnections(16), WithIdleTTL(time.Hour))

	plain := mustParseArrayTarget(t, map[string]string{"qumuloToken": multiArrayTestToken},
		map[string]string{"endpoint": "array-a.example"}, Config{RESTPort: "8000"})
	withCA := mustParseArrayTarget(t, map[string]string{"qumuloToken": multiArrayTestToken, "ca.crt": "ca-one"},
		map[string]string{"endpoint": "array-a.example"}, Config{RESTPort: "8000"})
	insecure := mustParseArrayTarget(t, map[string]string{"qumuloToken": multiArrayTestToken},
		map[string]string{"endpoint": "array-a.example", "insecureSkipTLSVerify": "true"}, Config{RESTPort: "8000"})

	conns := map[string]*qumulo.Connection{}
	for name, target := range map[string]ArrayTarget{"plain": plain, "ca": withCA, "insecure": insecure} {
		conn, err := resolver.ConnectionFor(target)
		if err != nil {
			t.Fatal(err)
		}
		conns[name] = conn
	}
	if conns["plain"] == conns["ca"] || conns["plain"] == conns["insecure"] || conns["ca"] == conns["insecure"] {
		t.Fatal("CA or TLS-flag differences must produce separate pooled connections")
	}
	if dial.count() != 3 {
		t.Fatalf("dial count = %d, want 3", dial.count())
	}
	// Re-requesting the plain target reuses its connection.
	again, err := resolver.ConnectionFor(plain)
	if err != nil {
		t.Fatal(err)
	}
	if again != conns["plain"] || dial.count() != 3 {
		t.Fatal("plain target was not reused after CA/insecure variants were pooled")
	}
}

func TestMultiArrayPoolIPv6SpellingsShareConnection(t *testing.T) {
	clearQumuloEnv(t)
	dial := &countingDialFunc{}
	resolver := NewMultiArrayResolver(Config{}, WithDialFunc(dial.dial))

	bare := poolTarget(t, "2001:db8::1", multiArrayTestToken)
	bracketed := poolTarget(t, "https://[2001:db8::1]", multiArrayTestToken)
	manual := ArrayTarget{
		Endpoint:    "[2001:db8::1]",
		Credentials: qumulo.Credentials{Token: multiArrayTestToken},
	}

	c1, err := resolver.ConnectionFor(bare)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := resolver.ConnectionFor(bracketed)
	if err != nil {
		t.Fatal(err)
	}
	c3, err := resolver.ConnectionFor(manual)
	if err != nil {
		t.Fatal(err)
	}
	if c1 != c2 || c1 != c3 || dial.count() != 1 {
		t.Fatalf("IPv6 spelling variants did not share one connection (dials=%d)", dial.count())
	}
}

func TestMultiArrayPoolBoundedLRUEviction(t *testing.T) {
	clearQumuloEnv(t)
	dial := &countingDialFunc{}
	resolver := NewMultiArrayResolver(Config{},
		WithDialFunc(dial.dial), WithMaxConnections(2), WithIdleTTL(time.Hour))

	targetA := poolTarget(t, "array-a.example", multiArrayTestToken)
	targetB := poolTarget(t, "array-b.example", multiArrayTestToken)
	targetC := poolTarget(t, "array-c.example", multiArrayTestToken)

	connA, err := resolver.ConnectionFor(targetA)
	if err != nil {
		t.Fatal(err)
	}
	connB, err := resolver.ConnectionFor(targetB)
	if err != nil {
		t.Fatal(err)
	}
	// Refresh A so B becomes least recently used, then inserting C must
	// evict B (not A).
	if got, err := resolver.ConnectionFor(targetA); err != nil || got != connA {
		t.Fatalf("refresh of A failed: %v", err)
	}
	connC, err := resolver.ConnectionFor(targetC)
	if err != nil {
		t.Fatal(err)
	}
	if resolver.Len() != 2 {
		t.Fatalf("pool size = %d, want bound 2", resolver.Len())
	}
	if got, err := resolver.ConnectionFor(targetA); err != nil || got != connA {
		t.Fatal("A was evicted instead of LRU B")
	}
	if got, err := resolver.ConnectionFor(targetC); err != nil || got != connC {
		t.Fatal("C was evicted unexpectedly")
	}
	if dial.count() != 3 {
		t.Fatalf("dial count = %d, want 3 (no redials yet)", dial.count())
	}
	// B was evicted, so asking again redials a fresh connection.
	connB2, err := resolver.ConnectionFor(targetB)
	if err != nil {
		t.Fatal(err)
	}
	if connB2 == connB || dial.count() != 4 {
		t.Fatalf("evicted B did not redial (dials=%d)", dial.count())
	}
}

// fakeClock is a mutex-guarded clock for deterministic idle-TTL tests.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func TestMultiArrayPoolIdleTTLEviction(t *testing.T) {
	clearQumuloEnv(t)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	dial := &countingDialFunc{}
	resolver := NewMultiArrayResolver(Config{},
		WithDialFunc(dial.dial), WithMaxConnections(16), WithIdleTTL(100*time.Millisecond), WithNowFunc(clock.now))

	target := poolTarget(t, "array-a.example", multiArrayTestToken)
	first, err := resolver.ConnectionFor(target)
	if err != nil {
		t.Fatal(err)
	}

	// Within the TTL the connection is reused and its idle clock restarts.
	clock.advance(50 * time.Millisecond)
	again, err := resolver.ConnectionFor(target)
	if err != nil {
		t.Fatal(err)
	}
	if again != first || dial.count() != 1 {
		t.Fatal("connection idle less than the TTL was not reused")
	}

	// After more than the TTL since last use, the next access evicts and
	// redials.
	clock.advance(150 * time.Millisecond)
	fresh, err := resolver.ConnectionFor(target)
	if err != nil {
		t.Fatal(err)
	}
	if fresh == first || dial.count() != 2 {
		t.Fatalf("idle-expired connection was reused (dials=%d)", dial.count())
	}

	// Explicit eviction reports what it dropped.
	clock.advance(200 * time.Millisecond)
	if removed := resolver.EvictIdle(); removed != 1 || resolver.Len() != 0 {
		t.Fatalf("EvictIdle removed %d with %d pooled, want 1/0", removed, resolver.Len())
	}
	if removed := resolver.EvictIdle(); removed != 0 {
		t.Fatalf("second EvictIdle removed %d, want 0", removed)
	}
}

func TestMultiArrayPoolConcurrentAccess(t *testing.T) {
	clearQumuloEnv(t)
	dial := &countingDialFunc{}
	resolver := NewMultiArrayResolver(Config{},
		WithDialFunc(dial.dial), WithMaxConnections(16), WithIdleTTL(time.Hour))

	targets := []ArrayTarget{
		poolTarget(t, "array-a.example", "token-a"),
		poolTarget(t, "array-b.example", "token-b"),
		poolTarget(t, "array-a.example", "token-c"),
		poolTarget(t, "[2001:db8::5]", "token-a"),
	}
	keys := make([]string, len(targets))
	for i, target := range targets {
		keys[i] = target.CacheKey()
	}

	const goroutines = 32
	const iterations = 25
	var wg sync.WaitGroup
	var mu sync.Mutex
	seen := map[string]*qumulo.Connection{}
	var failures []error
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				idx := (g + i) % len(targets)
				conn, err := resolver.ConnectionFor(targets[idx])
				if err != nil {
					mu.Lock()
					failures = append(failures, err)
					mu.Unlock()
					return
				}
				mu.Lock()
				if existing, ok := seen[keys[idx]]; ok && existing != conn {
					failures = append(failures, fmt.Errorf("target %d returned two different connections", idx))
				}
				seen[keys[idx]] = conn
				mu.Unlock()
				_ = resolver.Len() // exercise concurrent pool reads
			}
		}(g)
	}
	wg.Wait()
	if len(failures) > 0 {
		t.Fatalf("concurrent ConnectionFor failures: %v", failures[0])
	}
	if dial.count() != int64(len(targets)) {
		t.Fatalf("dial count = %d, want exactly %d (one per distinct target)", dial.count(), len(targets))
	}
	if resolver.Len() != len(targets) {
		t.Fatalf("pooled = %d, want %d", resolver.Len(), len(targets))
	}
}

func TestMultiArrayPoolDialPanicOrNilBecomesError(t *testing.T) {
	clearQumuloEnv(t)
	target := poolTarget(t, "array-a.example", multiArrayTestToken)

	panicky := NewMultiArrayResolver(Config{}, WithDialFunc(func(ArrayTarget) (*qumulo.Connection, error) {
		panic("boom-" + multiArrayTestToken)
	}))
	for i := 0; i < 2; i++ {
		_, err := panicky.ConnectionFor(target)
		if err == nil {
			t.Fatal("panicking dial did not become an error")
		}
		assertNoSecret(t, "panic error", err.Error(), "boom-", multiArrayTestToken)
	}
	if panicky.Len() != 0 {
		t.Fatalf("panicking dial left %d pooled connections", panicky.Len())
	}

	nilly := NewMultiArrayResolver(Config{}, WithDialFunc(func(ArrayTarget) (*qumulo.Connection, error) {
		return nil, nil
	}))
	if _, err := nilly.ConnectionFor(target); err == nil {
		t.Fatal("(nil, nil) dial did not become an error")
	}
	if nilly.Len() != 0 {
		t.Fatalf("(nil, nil) dial left %d pooled connections", nilly.Len())
	}
}

func TestMultiArrayResolverZeroValueAndDefaultDial(t *testing.T) {
	clearQumuloEnv(t)
	// Zero-value-style resolver (struct literal, lazy pool init) with the
	// default dial: NewConnection performs no network I/O.
	resolver := &MultiArrayResolver{Defaults: Config{Endpoint: "zero.example", RESTPort: "8000"}}
	conn, err := resolver.Connection(map[string]string{"qumuloToken": multiArrayTestToken}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if conn.EndpointHost() != "zero.example" || conn.RESTPort() != "8000" {
		t.Fatalf("default dial connected to %s:%s", conn.EndpointHost(), conn.RESTPort())
	}
	again, err := resolver.Connection(map[string]string{"qumuloToken": multiArrayTestToken}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if again != conn {
		t.Fatal("zero-value resolver did not reuse its pooled connection")
	}
}

func TestMultiArrayResolverConnectionFromSecretsAndParams(t *testing.T) {
	clearQumuloEnv(t)
	dial := &countingDialFunc{}
	resolver := NewMultiArrayResolverWithOptions(
		Config{Endpoint: "default.example", RESTPort: "8000"},
		MultiArrayResolverOptions{MaxConnections: 4, IdleTTL: time.Hour, DialFunc: dial.dial},
	)
	conn, err := resolver.Connection(
		map[string]string{"qumuloToken": multiArrayTestToken},
		map[string]string{"endpoint": "array-z.example", "restPort": "8443"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if conn.EndpointHost() != "array-z.example" || conn.RESTPort() != "8443" {
		t.Fatalf("connection dialed %s:%s, want array-z.example:8443", conn.EndpointHost(), conn.RESTPort())
	}
	target, err := resolver.ResolveTarget(map[string]string{"qumuloToken": multiArrayTestToken}, map[string]string{"endpoint": "array-z.example", "restPort": "8443"})
	if err != nil {
		t.Fatal(err)
	}
	again, err := resolver.ConnectionFor(target)
	if err != nil {
		t.Fatal(err)
	}
	if again != conn || dial.count() != 1 {
		t.Fatal("Connection and ConnectionFor did not share the pool entry")
	}
}
