package qumulo

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Opt-in REST resilience switches. They are read by NewConnection when the
// corresponding DialConfig fields are left at their zero values, which lets
// both shipped binaries enable them from the environment without changing
// csidriver's DialConfig literals. With nothing set all features stay off and
// behaviour is byte-for-byte the pre-resilience request path.
const (
	EnvRESTEnableCache     = "QUMULO_REST_ENABLE_CACHE"
	EnvRESTCacheTTL        = "QUMULO_REST_CACHE_TTL"
	EnvRESTEnableBreaker   = "QUMULO_REST_ENABLE_BREAKER"
	EnvRESTEnableAdmission = "QUMULO_REST_ENABLE_ADMISSION"

	defaultRESTCacheTTL           = 5 * time.Second
	defaultRESTCacheMaxEntries    = 1024
	defaultRESTCacheFlightTimeout = 30 * time.Second
	defaultAdmissionMaxConcurrent = 16
	defaultAdmissionMaxQueue      = 128
	defaultAdmissionWaitTimeout   = 30 * time.Second
)

// cachedGETResponse is the raw successful answer of a safe GET request. Only
// complete 2xx/3xx-free responses are stored, and only JSON GETs without a
// request body are eligible.
type cachedGETResponse struct {
	header http.Header
	body   []byte
}

func parseEnvBoolStrict(key string) (bool, bool, error) {
	raw, ok := os.LookupEnv(key)
	if !ok {
		return false, false, nil
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false, false, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, true, fmt.Errorf("%s=%q is not a boolean (use true or false)", key, raw)
	}
	return v, true, nil
}

// applyRESTResilienceEnv fills unset DialConfig resilience fields from the
// environment and applies safe bounds for enabled features. The If-Match
// qualification switch lives here as well so every connection path (including
// CSI, whose Config predates the journal store) can propagate the same opt-in.
func applyRESTResilienceEnv(cfg DialConfig) (DialConfig, error) {
	if !cfg.PolicyIfMatchVerified {
		v, _, err := parseEnvBoolStrict("QUMULO_POLICY_IF_MATCH_VERIFIED")
		if err != nil {
			return cfg, err
		}
		cfg.PolicyIfMatchVerified = v
	}
	if !cfg.EnableCache {
		v, _, err := parseEnvBoolStrict(EnvRESTEnableCache)
		if err != nil {
			return cfg, err
		}
		cfg.EnableCache = v
	}
	if cfg.Cache.TTL <= 0 {
		if raw := strings.TrimSpace(os.Getenv(EnvRESTCacheTTL)); raw != "" {
			d, err := time.ParseDuration(raw)
			if err != nil || d <= 0 {
				return cfg, fmt.Errorf("%s=%q must be a positive duration (e.g. 5s)", EnvRESTCacheTTL, raw)
			}
			cfg.Cache.TTL = d
		}
	}
	if !cfg.EnableBreaker {
		v, _, err := parseEnvBoolStrict(EnvRESTEnableBreaker)
		if err != nil {
			return cfg, err
		}
		cfg.EnableBreaker = v
	}
	if !cfg.EnableAdmission {
		v, _, err := parseEnvBoolStrict(EnvRESTEnableAdmission)
		if err != nil {
			return cfg, err
		}
		cfg.EnableAdmission = v
	}

	if cfg.EnableCache {
		if cfg.Cache.TTL <= 0 {
			cfg.Cache.TTL = defaultRESTCacheTTL
		}
		if cfg.Cache.MaxEntries <= 0 {
			cfg.Cache.MaxEntries = defaultRESTCacheMaxEntries
		}
		if cfg.Cache.FlightTimeout <= 0 {
			cfg.Cache.FlightTimeout = defaultRESTCacheFlightTimeout
		}
	}
	if cfg.EnableAdmission && cfg.Admission == (AdmissionConfig{}) {
		cfg.Admission = AdmissionConfig{
			MaxConcurrent: defaultAdmissionMaxConcurrent,
			MaxQueue:      defaultAdmissionMaxQueue,
			WaitTimeout:   defaultAdmissionWaitTimeout,
		}
	}
	return cfg, nil
}

type restResilience struct {
	cache     *InventoryCache[cachedGETResponse]
	breaker   *CircuitBreaker
	admission *AdmissionController
}

func newRESTResilience(cfg DialConfig) (*restResilience, error) {
	rt := &restResilience{}
	if cfg.EnableCache {
		rt.cache = NewInventoryCache[cachedGETResponse](cfg.Cache)
	}
	if cfg.EnableBreaker {
		rt.breaker = NewCircuitBreaker(cfg.Breaker)
	}
	if cfg.EnableAdmission {
		rt.admission = NewAdmissionController(cfg.Admission)
	}
	return rt, nil
}

// cacheableGET restricts caching to the S3 bucket collection, whose entries
// are inventory rather than a conditional-write or ownership decision. All
// other reads deliberately bypass the cache. In particular, exports, shares,
// snapshots, quotas, access grants, users, file attributes/journal records and
// policies require strict consistency: returning an earlier response could
// adopt a replacement resource, revoke the wrong key, or lose a CAS update.
// Mutating requests still clear this small cache before and after the write,
// including detached in-flight collection loads.
func cacheableGET(method, pth, mediaType string, body []byte) bool {
	if method != http.MethodGet || mediaType != "application/json" || len(body) != 0 {
		return false
	}
	clean := "/" + strings.TrimLeft(pth, "/")
	return clean == "/v1/s3/buckets/"
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func requestCacheKey(method, pth string, query url.Values, headers http.Header) string {
	var b strings.Builder
	b.WriteString(method)
	b.WriteByte(' ')
	b.WriteString(pth)
	if len(query) > 0 {
		b.WriteByte('?')
		b.WriteString(query.Encode())
	}
	if len(headers) > 0 {
		keys := make([]string, 0, len(headers))
		for k := range headers {
			keys = append(keys, http.CanonicalHeaderKey(k))
		}
		sort.Strings(keys)
		for _, k := range keys {
			for _, v := range headers[k] {
				b.WriteByte('\n')
				b.WriteString(k)
				b.WriteByte(':')
				b.WriteString(v)
			}
		}
	}
	return b.String()
}

func cloneHeader(h http.Header) http.Header {
	if h == nil {
		return nil
	}
	out := make(http.Header, len(h))
	for k, vs := range h {
		out[k] = append([]string(nil), vs...)
	}
	return out
}

// executeWithResilience runs one logical REST request through the optional
// per-array admission controller and circuit breaker.
func (c *Connection) executeWithResilience(ctx context.Context, method, pth string, query url.Values, headers http.Header, body []byte, mediaType string) (http.Header, []byte, error) {
	run := func(ctx context.Context) (http.Header, []byte, error) {
		hdr, out, err := c.executeWithBreaker(ctx, method, pth, query, headers, body, mediaType)
		return hdr, out, err
	}
	if c.admission == nil {
		return run(ctx)
	}
	var (
		hdr http.Header
		out []byte
	)
	err := c.admission.Do(ctx, c.ClusterKey(), func(callCtx context.Context) error {
		var err error
		hdr, out, err = run(callCtx)
		return err
	})
	return hdr, out, err
}

func (c *Connection) executeWithBreaker(ctx context.Context, method, pth string, query url.Values, headers http.Header, body []byte, mediaType string) (http.Header, []byte, error) {
	if c.breaker == nil {
		return c.executeRequest(ctx, method, pth, query, headers, body, mediaType)
	}
	var (
		hdr http.Header
		out []byte
	)
	err := c.breaker.Execute(ctx, func(callCtx context.Context) error {
		var err error
		hdr, out, err = c.executeRequest(callCtx, method, pth, query, headers, body, mediaType)
		return err
	})
	return hdr, out, err
}

func decodeRESTResponse(headers http.Header, body []byte, pth, mediaType string, out any) (http.Header, error) {
	if mediaType == "application/octet-stream" {
		if raw, ok := out.(*[]byte); ok {
			*raw = append([]byte(nil), body...)
			return headers, nil
		}
	}
	if out != nil && len(body) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			return headers, fmt.Errorf("decode response from %s: %w", RedactSensitiveText(pth), RedactError(err))
		}
	}
	return headers, nil
}

// CacheStats returns the inventory cache counters when caching is enabled.
func (c *Connection) CacheStats() (CacheStats, bool) {
	if c == nil || c.cache == nil {
		return CacheStats{}, false
	}
	return c.cache.Stats(), true
}

// BreakerState returns the circuit breaker state when the breaker is enabled.
func (c *Connection) BreakerState() (BreakerState, bool) {
	if c == nil || c.breaker == nil {
		return "", false
	}
	return c.breaker.State(), true
}

// AdmissionStats returns the admission controller counters when enabled.
func (c *Connection) AdmissionStats() (AdmissionStats, bool) {
	if c == nil || c.admission == nil {
		return AdmissionStats{}, false
	}
	return c.admission.Stats(), true
}
