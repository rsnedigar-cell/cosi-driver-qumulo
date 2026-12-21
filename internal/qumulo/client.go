package qumulo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultTimeout    = 30 * time.Second
	maxRetries        = 5
	retryBase         = 200 * time.Millisecond
	retryMax          = 5 * time.Second
	defaultRESTPort   = "8000"
	headerAuth        = "Authorization"
	headerContentType = "Content-Type"
	headerIfMatch     = "If-Match"
	headerETag        = "ETag"
)

// DriverVersion overrides the version component of the default REST
// User-Agent. Shipped entrypoints set it from their injected build version;
// when empty it is derived from the module build info.
var DriverVersion = ""

// defaultUserAgent derives the REST User-Agent from the build version so it
// does not drift from the shipped binary.
func defaultUserAgent() string {
	version := strings.TrimSpace(DriverVersion)
	if version == "" {
		if info, ok := debug.ReadBuildInfo(); ok {
			if v := strings.TrimSpace(info.Main.Version); v != "" && v != "(devel)" {
				version = strings.TrimPrefix(v, "v")
			}
		}
	}
	if version == "" {
		version = "dev"
	}
	return "cosi-driver-qumulo/" + version
}

// Credentials authenticates the driver to the Qumulo REST API.
type Credentials struct {
	Token    string `json:"-"`
	Username string `json:"username,omitempty"`
	Password string `json:"-"`
	GrantKey string `json:"-"` // optional, independent COSI replay encryption material
}

// String deliberately exposes only credential presence, never secret bytes.
// It also protects accidental structured-log formatting of a Credentials value.
func (c Credentials) String() string {
	redact := func(value string) string {
		if value == "" {
			return ""
		}
		return redactedCredential
	}
	return fmt.Sprintf("{Token:%s Username:%q Password:%s GrantKey:%s}", redact(c.Token), c.Username, redact(c.Password), redact(c.GrantKey))
}

// GoString protects %#v formatting as well as %v/%s formatting.
func (c Credentials) GoString() string { return c.String() }

func (c Credentials) HasToken() bool { return strings.TrimSpace(c.Token) != "" }
func (c Credentials) HasPassword() bool {
	return strings.TrimSpace(c.Username) != "" && strings.TrimSpace(c.Password) != ""
}

// TLSConfig is per-connection TLS. Never mutates http.DefaultTransport.
type TLSConfig struct {
	InsecureSkipVerify bool
	CABundlePEM        []byte
	ServerName         string
}

// DialConfig identifies a cluster connection.
type DialConfig struct {
	Endpoint    string
	RESTPort    string
	Credentials Credentials
	TLS         TLSConfig
	UserAgent   string
	Timeout     time.Duration
	Logger      *slog.Logger
	// PolicyIfMatchVerified means the operator tested stale-write rejection
	// on this Core build. An ETag alone does not establish enforcement. When
	// false, NewConnection also honors QUMULO_POLICY_IF_MATCH_VERIFIED so CSI
	// and COSI connection paths share the same opt-in and journal CAS gate.
	PolicyIfMatchVerified bool
	// AllowUnconditionalPolicyWrites permits bucket-policy mutations when Core
	// supplies no ETag or ignores If-Match. It is safe only when this process
	// is the single coordinated writer of driver-managed bucket policies (one
	// leader-elected replica and no external policy editors). Leave false to
	// fail closed.
	AllowUnconditionalPolicyWrites bool

	// Optional REST resilience. Every field defaults to disabled so existing
	// DialConfig literals keep the historical behaviour. When left zero,
	// NewConnection also reads the QUMULO_REST_* environment switches.
	EnableCache     bool
	Cache           CacheConfig
	EnableBreaker   bool
	Breaker         BreakerConfig
	EnableAdmission bool
	Admission       AdmissionConfig
}

// Connection is a concurrent-safe Qumulo REST client.
type Connection struct {
	baseURL     *url.URL
	http        *http.Client
	creds       Credentials
	ua          string
	log         *slog.Logger
	timeout     time.Duration
	mu          sync.Mutex
	bearer      string
	loginFlight *loginCall
	version     string
	s3settings  *S3Settings

	// allowUnconditionalPolicyWrites mirrors DialConfig; see there.
	policyIfMatchVerified          bool
	allowUnconditionalPolicyWrites bool
	// policyValidatorsIneffective is set once Core is observed accepting a
	// conditional policy write without changing the ETag, i.e. If-Match cannot
	// detect concurrent writers. Later mutations then require the opt-in.
	policyValidatorsIneffective bool

	// Optional REST resilience components; nil means disabled.
	cache     *InventoryCache[cachedGETResponse]
	breaker   *CircuitBreaker
	admission *AdmissionController
}

type loginCall struct {
	done chan struct{}
	err  error
}

// NewConnection dials a cluster. TLS is verified by default.
func NewConnection(cfg DialConfig) (result *Connection, err error) {
	// Endpoint parser, trust, and environment errors are outward-facing too.
	// Keep one final scrub at the constructor boundary so an uncommon error
	// branch cannot echo a credential-bearing endpoint or malformed secret.
	defer func() { err = RedactError(err) }()
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, fmt.Errorf("qumulo endpoint is required")
	}
	if !cfg.Credentials.HasToken() && !cfg.Credentials.HasPassword() {
		return nil, fmt.Errorf("qumulo credentials: provide an access token or username/password")
	}
	cfg, err = applyRESTResilienceEnv(cfg)
	if err != nil {
		return nil, err
	}
	resilience, err := newRESTResilience(cfg)
	if err != nil {
		return nil, err
	}
	port := cfg.RESTPort
	if port == "" {
		port = defaultRESTPort
	}
	raw := bracketBareIPv6Endpoint(strings.TrimSpace(cfg.Endpoint))
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse endpoint: %w", RedactError(err))
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("qumulo endpoint has no hostname")
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("qumulo endpoint must not contain credentials, a path, query, or fragment")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		ip := net.ParseIP(u.Hostname())
		loopback := strings.EqualFold(u.Hostname(), "localhost") || ip != nil && ip.IsLoopback()
		if !strings.EqualFold(u.Scheme, "http") || !loopback {
			return nil, fmt.Errorf("qumulo endpoint must use HTTPS (HTTP is allowed only for loopback tests)")
		}
	}
	effectivePort := u.Port()
	if effectivePort == "" {
		effectivePort = port
	}
	portNumber, err := strconv.ParseUint(effectivePort, 10, 16)
	if err != nil || portNumber == 0 {
		return nil, fmt.Errorf("invalid Qumulo REST port %q", effectivePort)
	}
	// Always rebuild the authority with JoinHostPort from the bare hostname,
	// whether or not the endpoint spelled out a port. u.Hostname() strips
	// IPv6 brackets, and JoinHostPort restores exactly one pair of them, so
	// bare ("2001:db8::1"), bracketed ("[2001:db8::1]") and bracketed with
	// port ("[2001:db8::1]:8443") endpoints all canonicalize to the same
	// bracketed host:port instead of ever producing "2001:db8::1:8000".
	u.Host = net.JoinHostPort(u.Hostname(), effectivePort)
	u.Path = ""
	u.RawQuery = ""
	u.Fragment = ""

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.TLS.InsecureSkipVerify, //nolint:gosec // explicit escape hatch
		ServerName:         cfg.TLS.ServerName,
	}
	if len(cfg.TLS.CABundlePEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.TLS.CABundlePEM) {
			return nil, fmt.Errorf("failed to parse CA bundle PEM")
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.TLS.InsecureSkipVerify {
		lg := cfg.Logger
		if lg == nil {
			lg = slog.Default()
		}
		lg.Warn("qumulo TLS verification is DISABLED (insecureSkipTLSVerify=true); this is a security risk")
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	// Pool aggressively for concurrent provisioning: Go's default
	// MaxIdleConnsPerHost (2) would churn a fresh TCP+TLS connection for
	// nearly every concurrent RPC to the single Qumulo cluster.
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       tlsCfg,
	}
	ua := cfg.UserAgent
	if ua == "" {
		ua = defaultUserAgent()
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		// Never follow redirects: every REST request carries the bearer
		// token, and Go would replay a redirectable request (including the
		// login body) to an arbitrary target. Treat 3xx as an error instead.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	c := &Connection{
		baseURL:                        u,
		http:                           client,
		creds:                          cfg.Credentials,
		ua:                             ua,
		log:                            log,
		timeout:                        timeout,
		policyIfMatchVerified:          cfg.PolicyIfMatchVerified,
		allowUnconditionalPolicyWrites: cfg.AllowUnconditionalPolicyWrites,
		cache:                          resilience.cache,
		breaker:                        resilience.breaker,
		admission:                      resilience.admission,
	}
	if cfg.Credentials.HasToken() {
		c.bearer = strings.TrimSpace(cfg.Credentials.Token)
	}
	return c, nil
}

// bracketBareIPv6Endpoint brackets a bare IPv6 literal in the authority of
// an endpoint so net/url can parse it. url.Parse rejects (or misreads) an
// unbracketed authority with more than one colon, e.g. "2001:db8::1" or
// "https://2001:db8::1". An authority already bracketed, a hostname, an
// IPv4 literal, and a "host:port" pair (at most one colon) pass through
// unchanged. A bare IPv6 literal cannot carry a port — the trailing colon
// group is part of the address — so the whole multi-colon token is the
// host and NewConnection supplies the port afterwards. A zone separator in
// a bare literal is written "%25" as URL host syntax requires.
func bracketBareIPv6Endpoint(raw string) string {
	prefix, rest := "", raw
	if i := strings.Index(raw, "://"); i >= 0 {
		// Keep the scheme spelling, separator included, untouched.
		prefix, rest = raw[:i+len("://")], raw[i+len("://"):]
	}
	authority, suffix := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority, suffix = rest[:i], rest[i:]
	}
	userinfo, hostport := "", authority
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		userinfo, hostport = authority[:i+1], authority[i+1:]
	}
	if strings.HasPrefix(hostport, "[") || strings.Count(hostport, ":") <= 1 {
		return raw
	}
	if i := strings.Index(hostport, "%"); i >= 0 && !strings.HasPrefix(hostport[i:], "%25") {
		hostport = hostport[:i] + "%25" + hostport[i+1:]
	}
	return prefix + userinfo + "[" + hostport + "]" + suffix
}

func (c *Connection) EndpointHost() string { return c.baseURL.Hostname() }
func (c *Connection) RESTPort() string     { return c.baseURL.Port() }
func (c *Connection) BaseURL() string      { return c.baseURL.String() }

// HasDedicatedGrantKey reports whether the connection was configured with a
// grant.key independent of the Qumulo REST credential.
func (c *Connection) HasDedicatedGrantKey() bool {
	return c != nil && strings.TrimSpace(c.creds.GrantKey) != ""
}

// ValidateDedicatedGrantKey checks the dedicated grant.key used to wrap COSI
// grant replay records without falling back to the REST credential.
func (c *Connection) ValidateDedicatedGrantKey() error {
	if c == nil || strings.TrimSpace(c.creds.GrantKey) == "" {
		return fmt.Errorf("%w: dedicated grant.key is missing", ErrGrantRecord)
	}
	if len(c.creds.GrantKey) < 32 {
		return fmt.Errorf("%w: grant.key must contain at least 32 bytes", ErrGrantRecord)
	}
	return nil
}

// DedicatedGrantKey returns a defensive copy of the validated dedicated
// grant.key material for hardened grant stores and rotation records.
func (c *Connection) DedicatedGrantKey() ([]byte, error) {
	if err := c.ValidateDedicatedGrantKey(); err != nil {
		return nil, err
	}
	return []byte(c.creds.GrantKey), nil
}

// DoJSON performs a JSON REST call with retry, context, and 401 re-login.
//
// Automatic retries are limited to operations whose request can be replayed
// without creating a second resource or acting on a name that may have been
// reused. In particular, POST and DELETE are never replayed after a transport
// error or a 5xx response: either can mean that Core committed the request but
// the client did not receive the response. The higher-level driver reconciles
// those ambiguous outcomes on the next COSI RPC, where it can re-check durable
// identity before acting again. A 401 is the sole exception because the
// rejected request was not authorized; one replay after refreshing the
// session is safe.
func (c *Connection) DoJSON(ctx context.Context, method, pth string, query url.Values, headers http.Header, in, out any) (http.Header, error) {
	return c.doJSON(ctx, true, method, pth, query, headers, in, out)
}

// doJSONStrict bypasses the inventory cache for an ownership, CAS, or other
// read-after-write decision. Mutations still invalidate the cache through the
// same path, but no cached response can satisfy the request itself.
func (c *Connection) doJSONStrict(ctx context.Context, method, pth string, query url.Values, headers http.Header, in, out any) (http.Header, error) {
	return c.doJSON(ctx, false, method, pth, query, headers, in, out)
}

func (c *Connection) doJSON(ctx context.Context, allowCache bool, method, pth string, query url.Values, headers http.Header, in, out any) (result http.Header, err error) {
	defer func() { err = RedactError(err) }()
	var body []byte
	if in != nil {
		body, err = json.Marshal(in)
		if err != nil {
			return nil, fmt.Errorf("marshal request: %w", RedactError(err))
		}
	}
	return c.doRequestWithCachePolicy(ctx, allowCache, method, pth, query, headers, body, "application/json", out)
}

// doRequest also carries opaque encrypted file data. Only the response
// decoder and media type differ from ordinary JSON API requests. Journal file
// reads and writes always use strict consistency.
func (c *Connection) doRequest(ctx context.Context, method, pth string, query url.Values, headers http.Header, body []byte, mediaType string, out any) (result http.Header, err error) {
	defer func() { err = RedactError(err) }()
	return c.doRequestWithCachePolicy(ctx, false, method, pth, query, headers, body, mediaType, out)
}

func (c *Connection) doRequestWithCachePolicy(ctx context.Context, allowCache bool, method, pth string, query url.Values, headers http.Header, body []byte, mediaType string, out any) (http.Header, error) {
	if c.cache != nil {
		if allowCache && cacheableGET(method, pth, mediaType, body) {
			key := requestCacheKey(method, pth, query, headers)
			cached, err := c.cache.GetOrLoad(ctx, key, func(loadCtx context.Context) (cachedGETResponse, error) {
				hdr, respBody, err := c.executeWithResilience(loadCtx, method, pth, query, headers, body, mediaType)
				if err != nil {
					return cachedGETResponse{}, err
				}
				return cachedGETResponse{header: cloneHeader(hdr), body: append([]byte(nil), respBody...)}, nil
			})
			if err != nil {
				return nil, err
			}
			return decodeRESTResponse(cloneHeader(cached.header), cached.body, pth, mediaType, out)
		}
		if isMutatingMethod(method) {
			// Invalidate before and after a write so a concurrent GET cannot
			// leave stale data behind even if the write fails ambiguously.
			c.cache.Clear()
			defer c.cache.Clear()
		}
	}
	hdr, respBody, err := c.executeWithResilience(ctx, method, pth, query, headers, body, mediaType)
	if err != nil {
		return hdr, err
	}
	return decodeRESTResponse(hdr, respBody, pth, mediaType, out)
}

func (c *Connection) executeRequest(ctx context.Context, method, pth string, query url.Values, headers http.Header, body []byte, mediaType string) (http.Header, []byte, error) {
	u := *c.baseURL
	// File refs are a single segment with slashes percent-encoded
	// (`/v1/files/%2Fk8s-buckets%2Fname/info/attributes`). Set Path +
	// RawPath so url.URL.String() does not turn %2F into %252F.
	if unesc, err := url.PathUnescape(pth); err == nil && unesc != pth {
		if !strings.HasPrefix(unesc, "/") {
			unesc = "/" + unesc
			pth = "/" + pth
		}
		u.Path = unesc
		u.RawPath = pth
	} else {
		u.Path = pth
		if !strings.HasPrefix(u.Path, "/") {
			u.Path = "/" + u.Path
		}
	}
	if query != nil {
		u.RawQuery = query.Encode()
	}

	var lastErr error
	relogged := false
	retryable := replaySafeMethod(method)
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			if err := sleepBackoff(ctx, attempt); err != nil {
				return nil, nil, err
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
		if err != nil {
			return nil, nil, RedactError(err)
		}
		// Core's file data PUT consumes octets but returns JSON. Only
		// a data GET returns the raw contents of the file.
		accept := "application/json"
		if method == http.MethodGet {
			accept = mediaType
		}
		req.Header.Set("Accept", accept)
		req.Header.Set("User-Agent", c.ua)
		if body != nil {
			req.Header.Set(headerContentType, mediaType)
		}
		for k, vs := range headers {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		if err := c.authorize(ctx, req); err != nil {
			return nil, nil, err
		}

		resp, err := c.http.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			lastErr = fmt.Errorf("qumulo request: %w", RedactError(err))
			c.log.Debug("qumulo transport error", "method", method, "path", pth, "err", RedactError(err), "attempt", attempt)
			if !retryable {
				return nil, nil, lastErr
			}
			continue
		}
		var respBody []byte
		if accept == "application/octet-stream" && resp.StatusCode < 400 {
			// A transport error after a partial read must never count as
			// verified bytes, even if the prefix has the expected length.
			respBody, err = io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
			_ = resp.Body.Close()
			if err != nil {
				return resp.Header, nil, fmt.Errorf("read file data: %w", RedactError(err))
			}
			if len(respBody) > 1<<20 || resp.StatusCode != http.StatusOK {
				return resp.Header, nil, fmt.Errorf("invalid file data response")
			}
		} else {
			var readErr error
			respBody, readErr = readBody(resp)
			_ = resp.Body.Close()
			if readErr != nil && resp.StatusCode < 400 {
				// Never decode a truncated or unreadable success body.
				return resp.Header, nil, fmt.Errorf("qumulo response from %s: %w", RedactSensitiveText(pth), RedactError(readErr))
			}
		}

		switch {
		case resp.StatusCode == http.StatusUnauthorized && c.creds.HasPassword() && !relogged:
			if err := c.relogin(ctx); err != nil {
				return resp.Header, nil, err
			}
			// A 401 is known not to have committed the request, so even a POST
			// may be replayed once after refreshing the session.
			relogged = true
			lastErr = parseAPIError(resp.StatusCode, respBody)
			continue
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			lastErr = parseAPIError(resp.StatusCode, respBody)
			c.log.Debug("qumulo retryable status", "status", resp.StatusCode, "class", lastErr.(*APIError).ErrorClass, "attempt", attempt)
			if !retryable {
				return resp.Header, nil, lastErr
			}
			continue
		case resp.StatusCode >= 400:
			return resp.Header, nil, parseAPIError(resp.StatusCode, respBody)
		case resp.StatusCode >= 300:
			return resp.Header, nil, parseAPIError(resp.StatusCode, respBody)
		default:
			return resp.Header, respBody, nil
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("qumulo request failed after retries")
	}
	return nil, nil, lastErr
}

// replaySafeMethod reflects the semantics of the Qumulo calls made by this
// client. PATCH calls only assign concrete values (mode, versioning, or lock
// configuration), so replaying them is idempotent even though generic HTTP
// PATCH is not necessarily so. DELETE is deliberately single-attempt: an
// ambiguous name-based delete must return to the caller so it can verify that
// the target name has not been reused before trying again.
func replaySafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions,
		http.MethodPut, http.MethodPatch:
		return true
	default:
		return false
	}
}

type pageMetadata struct {
	Next *string `json:"next"`
}

// nextPageAfter extracts the opaque continuation token from the URI returned
// in paging.next. Qumulo's API deliberately exposes the next page as a URI so
// clients do not depend on the token format. We consume only its `after`
// parameter and continue against the original endpoint; a server-supplied
// host or path is never followed.
func nextPageAfter(next *string, seen map[string]struct{}) (after string, hasNext bool, err error) {
	if next == nil {
		return "", false, nil
	}
	nextURI := strings.TrimSpace(*next)
	if nextURI == "" {
		return "", false, nil
	}
	u, err := url.Parse(nextURI)
	if err != nil {
		return "", false, fmt.Errorf("parse paging.next URI: %w", RedactError(err))
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", false, fmt.Errorf("parse paging.next query: %w", RedactError(err))
	}
	after = query.Get("after")
	if after == "" {
		return "", false, fmt.Errorf("paging.next URI has no after cursor")
	}
	if _, duplicate := seen[after]; duplicate {
		return "", false, fmt.Errorf("pagination made no progress: repeated after cursor")
	}
	seen[after] = struct{}{}
	return after, true, nil
}

func (c *Connection) authorize(ctx context.Context, req *http.Request) error {
	c.mu.Lock()
	tok := c.bearer
	c.mu.Unlock()
	if tok == "" {
		if err := c.relogin(ctx); err != nil {
			return err
		}
		c.mu.Lock()
		tok = c.bearer
		c.mu.Unlock()
	}
	if tok != "" {
		req.Header.Set(headerAuth, "Bearer "+tok)
	}
	return nil
}

func (c *Connection) relogin(ctx context.Context) error {
	if !c.creds.HasPassword() {
		return &APIError{StatusCode: http.StatusUnauthorized, ErrorClass: ErrClassAuthInvalidCreds, Description: "access token rejected and no username/password configured for re-login"}
	}
	c.mu.Lock()
	if c.loginFlight != nil {
		wait := c.loginFlight
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-wait.done:
			return wait.err
		}
	}
	flight := &loginCall{done: make(chan struct{})}
	c.loginFlight = flight
	c.mu.Unlock()

	err := c.doLogin(ctx)
	c.mu.Lock()
	flight.err = err
	close(flight.done)
	c.loginFlight = nil
	c.mu.Unlock()
	return err
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type loginResponse struct {
	BearerToken string `json:"bearer_token"`
}

func (c *Connection) doLogin(ctx context.Context) error {
	var out loginResponse
	// Login itself must not recurse into authorize.
	u := *c.baseURL
	u.Path = "/v1/session/login"
	body, err := json.Marshal(loginRequest{Username: c.creds.Username, Password: c.creds.Password})
	if err != nil {
		return fmt.Errorf("marshal login: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return RedactError(err)
	}
	req.Header.Set(headerContentType, "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.ua)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("login: %w", RedactError(err))
	}
	b, readErr := readBody(resp)
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return parseAPIError(resp.StatusCode, b)
	}
	if readErr != nil {
		return fmt.Errorf("login: %w", RedactError(readErr))
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return fmt.Errorf("decode login: %w", RedactError(err))
	}
	if out.BearerToken == "" {
		return fmt.Errorf("login returned empty bearer_token")
	}
	c.mu.Lock()
	c.bearer = out.BearerToken
	c.mu.Unlock()
	c.log.Info("qumulo session login succeeded", "endpoint", c.baseURL.Host, "user", c.creds.Username)
	return nil
}

func sleepBackoff(ctx context.Context, attempt int) error {
	d := retryBase * time.Duration(1<<uint(attempt-1))
	if d > retryMax {
		d = retryMax
	}
	// jitter ±30%
	j := time.Duration(rand.Int63n(int64(d/3)+1)) - d/6
	d += j
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Cache is an LRU of Connections keyed by endpoint+credential fingerprint.
type Cache struct {
	mu      sync.Mutex
	max     int
	entries map[string]*cacheEntry
}

type cacheEntry struct {
	conn *Connection
	seen time.Time
}

func NewCache(max int) *Cache {
	if max <= 0 {
		max = 16
	}
	return &Cache{max: max, entries: make(map[string]*cacheEntry)}
}

// CacheKey fingerprints everything that affects how a connection dials and
// authenticates. Rotating a password or CA bundle, or flipping TLS
// verification, must change the key so the driver stops using a stale
// cached connection.
func CacheKey(endpoint, restPort string, creds Credentials, caBundle []byte, insecureSkipVerify bool) string {
	insecure := "verify"
	if insecureSkipVerify {
		insecure = "insecure"
	}
	caSum := sha256.Sum256(caBundle)
	h := sha256.Sum256([]byte(strings.Join([]string{
		endpoint,
		restPort,
		creds.Token,
		creds.Username,
		creds.Password,
		creds.GrantKey,
		hex.EncodeToString(caSum[:]),
		insecure,
	}, "\x00")))
	return hex.EncodeToString(h[:])
}

func (c *Cache) Get(key string, dial func() (*Connection, error)) (*Connection, error) {
	c.mu.Lock()
	if e, ok := c.entries[key]; ok {
		e.seen = time.Now()
		conn := e.conn
		c.mu.Unlock()
		return conn, nil
	}
	c.mu.Unlock()
	conn, err := dial()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[key]; ok {
		return e.conn, nil
	}
	if len(c.entries) >= c.max {
		var oldest string
		var t time.Time
		for k, e := range c.entries {
			if oldest == "" || e.seen.Before(t) {
				oldest, t = k, e.seen
			}
		}
		delete(c.entries, oldest)
	}
	c.entries[key] = &cacheEntry{conn: conn, seen: time.Now()}
	return conn, nil
}

// LoadCABundle reads a PEM file if path is non-empty.
func LoadCABundle(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	return os.ReadFile(path)
}
