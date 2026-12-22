package csidriver

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// Default bounds for the multi-array connection pool. They mirror the
// single-array connector cache (16 connections) so migrating a deployment
// to per-request arrays does not change its connection footprint unless the
// operator opts in.
const (
	DefaultMaxArrayConnections    = 16
	DefaultArrayConnectionIdleTTL = 5 * time.Minute
)

// ArrayTarget is a resolved Qumulo array: where to talk, on which REST
// port, with which credentials and TLS trust. It is the value produced by
// ParseArrayTarget from one CSI RPC's secrets/parameters.
type ArrayTarget struct {
	// ArrayID is the stable operator-assigned identity used in handles and
	// coordination state. It never changes during credential rotation.
	ArrayID string
	// DataServer is the authorized data-plane host for this target, when known.
	DataServer string
	// PolicyIfMatchVerified propagates the operator's conditional-write
	// qualification to remote journal/CAS connections.
	PolicyIfMatchVerified bool
	// Endpoint is the normalized https URL of the array host with no port,
	// userinfo, path, query or fragment (for example
	// "https://qumulo.example" or "https://[2001:db8::1]"). Bare and
	// bracketed IPv6 spellings canonicalize to the same value.
	Endpoint string
	// Host is the bare canonical host (lowercase hostname, canonical IP
	// literal, no brackets, no port).
	Host string
	// RESTPort is the normalized decimal REST port ("8000" when neither
	// the endpoint, the request, nor the defaults spelled one out).
	RESTPort string
	// Credentials authenticates to this array: either a token or a
	// username/password pair, never both.
	qumulo.Credentials
	// CACert is the PEM CA bundle used to verify this array. It may be
	// empty when the system roots (or InsecureSkipTLSVerify) apply.
	CACert []byte
	// InsecureSkipTLSVerify disables TLS verification for this array only.
	InsecureSkipTLSVerify bool
}

// NormalizedEndpoint returns the canonical endpoint URL (no port), which is
// also how ArrayTarget.Endpoint is stored.
func (t ArrayTarget) NormalizedEndpoint() string { return t.Endpoint }

// URL returns the full base URL including the REST port.
func (t ArrayTarget) URL() string {
	host := t.Host
	if host == "" {
		host = endpointHost(t.Endpoint)
	}
	if t.RESTPort == "" {
		return t.Endpoint
	}
	return "https://" + net.JoinHostPort(host, t.RESTPort)
}

// BaseURL is an alias for URL.
func (t ArrayTarget) BaseURL() string { return t.URL() }

// CABundlePEM returns a copy of the CA bundle.
func (t ArrayTarget) CABundlePEM() []byte {
	return append([]byte(nil), t.CACert...)
}

// CredentialFingerprint is the SHA-256 fingerprint of everything that
// changes how a connection authenticates or verifies TLS: credentials, CA
// bundle and the insecure flag. Rotating any of them changes the
// fingerprint (and therefore the pool key) so a stale connection is never
// reused under new trust material. It is a one-way hash; raw secrets never
// appear in it.
func (t ArrayTarget) CredentialFingerprint() string {
	return credentialFingerprint(t.Credentials, t.CACert, t.InsecureSkipTLSVerify)
}

func credentialFingerprint(creds qumulo.Credentials, caBundle []byte, insecure bool) string {
	caSum := sha256.Sum256(bytes.TrimSpace(caBundle))
	insecureStr := "verify"
	if insecure {
		insecureStr = "insecure"
	}
	// Secret values are trimmed when parsed from a request Secret (see
	// firstValue), so trim here too: a hand-built target and its parsed
	// twin must fingerprint identically.
	h := sha256.Sum256([]byte(strings.Join([]string{
		strings.TrimSpace(creds.Token),
		strings.TrimSpace(creds.Username),
		strings.TrimSpace(creds.Password),
		strings.TrimSpace(creds.GrantKey),
		hex.EncodeToString(caSum[:]),
		insecureStr,
	}, "\x00")))
	return hex.EncodeToString(h[:])
}

// safeArrayHost extracts the bare canonical host from a target for display
// and keying purposes. Scheme, userinfo, path, query and port are stripped
// first, so a hand-built target whose endpoint embeds credentials can
// never leak them through String, MarshalJSON or CacheKey. It returns ""
// when no valid host can be extracted.
func safeArrayHost(t ArrayTarget) string {
	raw := strings.TrimSpace(t.Endpoint)
	if raw == "" {
		raw = strings.TrimSpace(t.Host)
	}
	if raw == "" {
		return ""
	}
	if i := strings.Index(raw, "://"); i >= 0 {
		raw = raw[i+len("://"):]
	}
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	if i := strings.LastIndex(raw, "@"); i >= 0 {
		raw = raw[i+1:]
	}
	host, err := canonicalArrayHost(endpointHost(raw))
	if err != nil {
		return ""
	}
	return host
}

func (t ArrayTarget) normalizedCacheEndpoint() string {
	if host := safeArrayHost(t); host != "" {
		return "https://" + arrayURLHost(host)
	}
	return strings.TrimSpace(t.Endpoint)
}

// CacheKey is the pool key: normalized endpoint, REST port and credential
// fingerprint. Two ArrayTargets with the same key are interchangeable for
// dialing; any difference in array, port, credentials, CA or TLS policy
// produces a different key because those inputs feed the fingerprint and
// the endpoint/port parts respectively.
func (t ArrayTarget) CacheKey() string {
	port := t.RESTPort
	if normalized, err := normalizeArrayPort(port); err == nil {
		port = normalized
	} else {
		port = strings.TrimSpace(port)
	}
	return t.normalizedCacheEndpoint() + "\x00" + port + "\x00" + t.CredentialFingerprint() + "\x00" + strconv.FormatBool(t.PolicyIfMatchVerified)
}

// DialConfig converts the target to a qumulo.DialConfig. The endpoint
// carries no port; RESTPort is applied by the client, which rebuilds the
// authority with net.JoinHostPort so IPv6 hosts stay bracketed correctly.
func (t ArrayTarget) DialConfig() qumulo.DialConfig {
	return qumulo.DialConfig{
		Endpoint:    t.Endpoint,
		RESTPort:    t.RESTPort,
		Credentials: t.Credentials,
		TLS: qumulo.TLSConfig{
			InsecureSkipVerify: t.InsecureSkipTLSVerify,
			CABundlePEM:        t.CABundlePEM(),
		},
		PolicyIfMatchVerified: t.PolicyIfMatchVerified,
	}
}

// authKind describes the credential shape without revealing any secret.
func (t ArrayTarget) authKind() string {
	switch {
	case t.Credentials.HasToken():
		return "token"
	case t.Credentials.HasPassword():
		return "username/password"
	default:
		return "none"
	}
}

// String returns a redacted representation safe for logs. Token, password
// and CA material never appear, and the endpoint is shown only as its
// canonical host URL so userinfo embedded in a hand-built endpoint cannot
// leak either.
func (t ArrayTarget) String() string {
	endpoint := "<invalid endpoint>"
	if host := safeArrayHost(t); host != "" {
		endpoint = "https://" + arrayURLHost(host)
	}
	port := "<invalid>"
	if normalized, err := normalizeArrayPort(t.RESTPort); err == nil {
		port = normalized
	}
	return fmt.Sprintf("ArrayTarget{Endpoint:%s RESTPort:%s Auth:%s InsecureSkipTLSVerify:%t}",
		endpoint, port, t.authKind(), t.InsecureSkipTLSVerify)
}

// GoString returns a redacted Go-syntax representation so %#v formatting
// cannot bypass String and dump the embedded credentials.
func (t ArrayTarget) GoString() string { return t.String() }

// MarshalJSON redacts credentials and the CA bundle so an ArrayTarget can
// never leak a secret through incidental JSON logging.
func (t ArrayTarget) MarshalJSON() ([]byte, error) {
	host := safeArrayHost(t)
	endpoint := ""
	if host != "" {
		endpoint = "https://" + arrayURLHost(host)
	}
	port := ""
	if normalized, err := normalizeArrayPort(t.RESTPort); err == nil {
		port = normalized
	}
	return json.Marshal(struct {
		Endpoint              string `json:"endpoint"`
		Host                  string `json:"host"`
		RESTPort              string `json:"restPort"`
		Auth                  string `json:"auth"`
		InsecureSkipTLSVerify bool   `json:"insecureSkipTLSVerify"`
	}{endpoint, host, port, t.authKind(), t.InsecureSkipTLSVerify})
}

// Secret/parameter key aliases. Credentials (except the CA bundle, which is
// public) are read only from the secrets map: StorageClass parameters end
// up in PV objects and logs, so they must never carry tokens or passwords.
var (
	arrayTokenKeys    = []string{"qumuloToken", "token", "accessToken"}
	arrayUsernameKeys = []string{"qumuloUsername", "username", "user"}
	arrayPasswordKeys = []string{"qumuloPassword", "password"}
	arrayCAKeys       = []string{"ca.crt", "ca.pem", "caCert", "caBundle", "caBundlePEM", "ca-cert"}
	arrayEndpointKeys = []string{"endpoint", "qumuloEndpoint"}
	arrayPortKeys     = []string{"restPort", "qumuloRestPort"}
	arrayInsecureKeys = []string{"insecureSkipTLSVerify", "insecureSkipTlsVerify"}
)

// ParseArrayTarget resolves one array target from a CSI RPC's secrets and
// StorageClass parameters, falling back to the driver defaults per field:
//
//   - endpoint: params, then secrets, then defaults.Endpoint. Bare IPv6
//     ("2001:db8::1"), bracketed ("[2001:db8::1]") and URL
//     ("https://[2001:db8::1]:8443") spellings all canonicalize to the same
//     normalized endpoint and port.
//   - restPort: explicit params/secrets restPort, then a port embedded in
//     the endpoint, then defaults.RESTPort, then DefaultRESTPort.
//   - credentials: token or username/password from secrets (never both,
//     and never from parameters). A CA bundle alone is rejected rather
//     than combined with configured credentials, matching the existing
//     controller connector: an incomplete per-RPC Secret must not replace
//     the trust root used to transmit a more privileged fallback token.
//     With no request material at all, configured credentials (mounted
//     directory, then environment) are used as a unit with the configured
//     CA -- but only for the default array itself; a different per-request
//     array must carry its own Secret, so configured credentials are never
//     transmitted to a server they do not belong to.
//   - caCert: secrets first, then parameters (a CA is public), then the
//     configured CA file/directory.
//   - insecureSkipTLSVerify: params, then secrets, then defaults.
//
// Authority binding: when a Secret carries its own credentials alongside an
// endpoint or a restPort, those credentials are bound to that authority.
// StorageClass parameters may restate the same canonical endpoint/port, but
// any parameter that would redirect them to a different host or a different
// pinned port is rejected, so a less-trusted parameter source cannot steer
// Secret credentials to another array. A component the Secret does not pin
// (for example a port, when the Secret names only a host) remains selectable
// by parameters. A token-only Secret pins nothing and keeps the historical
// behaviour of taking the endpoint from parameters.
//
// Fallback TLS policy: driver-default (fallback) credentials -- mounted
// directory, then environment -- must never be sent over unverified TLS at a
// per-request caller's say-so. insecureSkipTLSVerify=true from parameters,
// or from a Secret that carries no credentials of its own, is rejected when
// the credentials in use are the fallback ones; only the driver's own
// configured default (defaults.InsecureSkipTLSVerify, with no per-request
// override) may select unverified TLS for them. A Secret carrying its own
// credentials may set insecureSkipTLSVerify=true for its own authority.
//
// No error returned here ever contains a token, password, username, CA
// content, or userinfo embedded in an endpoint.
func ParseArrayTarget(secrets map[string]string, params map[string]string, defaults Config) (ArrayTarget, error) {
	// Present-but-empty values for keys we consume are operator errors,
	// not "absent": silently falling back could dial the wrong array with
	// configured (more privileged) credentials.
	for _, group := range [][]string{
		arrayTokenKeys, arrayUsernameKeys, arrayPasswordKeys, arrayCAKeys,
		arrayEndpointKeys, arrayPortKeys, arrayInsecureKeys,
	} {
		for _, key := range group {
			if value, ok := secrets[key]; ok && strings.TrimSpace(value) == "" {
				return ArrayTarget{}, fmt.Errorf("request Secret key %q is present but empty", key)
			}
		}
	}
	for _, group := range [][]string{
		arrayEndpointKeys, arrayPortKeys, arrayInsecureKeys, arrayCAKeys,
	} {
		for _, key := range group {
			if value, ok := params[key]; ok && strings.TrimSpace(value) == "" {
				return ArrayTarget{}, fmt.Errorf("parameter key %q is present but empty", key)
			}
		}
	}
	if err := rejectRestrictedArrayParameters(params); err != nil {
		return ArrayTarget{}, err
	}

	secretCreds := secretHasOwnCredentials(secrets)
	if !secretCreds {
		for _, group := range [][]string{arrayEndpointKeys, arrayPortKeys, arrayInsecureKeys} {
			for _, key := range group {
				if _, ok := secrets[key]; ok {
					return ArrayTarget{}, fmt.Errorf("request Secret key %q requires credentials in the same Secret", key)
				}
			}
		}
	}

	// Bind Secret credentials to the authority the Secret itself named.
	pinnedPort, err := validateSecretAuthorityBinding(secrets, nil)
	if err != nil {
		return ArrayTarget{}, err
	}

	// Endpoint, port, insecure flag and CA material are accepted only from
	// the request Secret that carries the credentials, or from driver
	// configuration. StorageClass parameters never select or weaken them.
	endpointRaw := ""
	if secretCreds {
		endpointRaw = firstValue(secrets, arrayEndpointKeys...)
	}
	if endpointRaw == "" {
		endpointRaw = strings.TrimSpace(defaults.Endpoint)
	}
	if endpointRaw == "" {
		return ArrayTarget{}, fmt.Errorf("Qumulo endpoint is required")
	}

	explicitPort := ""
	if secretCreds {
		explicitPort = firstValue(secrets, arrayPortKeys...)
	}
	var explicitPortNorm string
	if explicitPort != "" {
		port, err := normalizeArrayPort(explicitPort)
		if err != nil {
			return ArrayTarget{}, err
		}
		explicitPortNorm = port
	}

	fallbackPort := strings.TrimSpace(defaults.RESTPort)
	embeddedOrFallback, err := arrayResolvedPort(endpointRaw, fallbackPort)
	if err != nil {
		return ArrayTarget{}, err
	}
	host, err := canonicalArrayHost(endpointHost(endpointRaw))
	if err != nil {
		return ArrayTarget{}, err
	}
	restPort := embeddedOrFallback
	if explicitPortNorm != "" {
		restPort = explicitPortNorm
	}
	if pinnedPort != "" {
		restPort = pinnedPort
	}

	insecure, err := arrayInsecureFlag(params, secrets, defaults)
	if err != nil {
		return ArrayTarget{}, err
	}

	creds, caBundle, err := arrayCredentials(secrets, params, defaults, "https://"+arrayURLHost(host), restPort)
	if err != nil {
		return ArrayTarget{}, err
	}

	target := ArrayTarget{
		Endpoint:              "https://" + arrayURLHost(host),
		Host:                  host,
		RESTPort:              restPort,
		Credentials:           creds,
		CACert:                append([]byte(nil), bytes.TrimSpace(caBundle)...),
		InsecureSkipTLSVerify: insecure,
		PolicyIfMatchVerified: defaults.PolicyIfMatchVerified,
	}
	if defaults.MultiArrayEnabled {
		array, err := defaults.authorizeArrayTarget(target)
		if err != nil {
			return ArrayTarget{}, err
		}
		target.ArrayID = array.ArrayID
	}
	return target, nil
}

// rejectRestrictedArrayParameters rejects StorageClass parameters that try to
// supply authority or TLS-trust fields. These must come from a request Secret
// carrying credentials or from driver configuration; parameters end up in PVs
// and are a less-trusted source.
func rejectRestrictedArrayParameters(params map[string]string) error {
	for _, group := range [][]string{arrayEndpointKeys, arrayPortKeys, arrayInsecureKeys, arrayCAKeys} {
		for _, key := range group {
			if _, ok := params[key]; ok {
				return fmt.Errorf("parameter %q is not accepted; supply endpoint, port, CA and TLS verification settings in the request Secret or driver configuration", key)
			}
		}
	}
	return nil
}

// secretHasOwnCredentials reports whether the Secret carries credential
// material of its own (a token, or username/password material -- completeness
// is validated by arrayCredentials). Present-but-empty values have already
// been rejected by ParseArrayTarget before this is consulted for binding, and
// arrayCredentials has validated the shape before it is consulted for the
// fallback-TLS rule.
func secretHasOwnCredentials(secrets map[string]string) bool {
	return firstValue(secrets, arrayTokenKeys...) != "" ||
		firstValue(secrets, arrayUsernameKeys...) != "" ||
		firstValue(secrets, arrayPasswordKeys...) != ""
}

// validateSecretAuthorityBinding enforces the authority binding described on
// ParseArrayTarget and returns the port the Secret pinned ("" when it pinned
// none). Errors never quote endpoint or port values from either source.
func validateSecretAuthorityBinding(secrets, params map[string]string) (string, error) {
	if !secretHasOwnCredentials(secrets) {
		return "", nil
	}
	secretEndpoint := firstValue(secrets, arrayEndpointKeys...)
	secretPort := firstValue(secrets, arrayPortKeys...)
	if secretEndpoint == "" && secretPort == "" {
		return "", nil
	}
	paramsEndpoint := firstValue(params, arrayEndpointKeys...)
	paramsPort := firstValue(params, arrayPortKeys...)

	pinnedPort := ""
	if secretPort != "" {
		port, err := normalizeArrayPort(secretPort)
		if err != nil {
			return "", err
		}
		pinnedPort = port
	} else if secretEndpoint != "" {
		embedded, exists, err := arrayEndpointEmbeddedPort(secretEndpoint)
		if err != nil {
			return "", err
		}
		if exists {
			pinnedPort = embedded
		}
	}

	if secretEndpoint != "" && paramsEndpoint != "" {
		secretHost, err := canonicalArrayHost(endpointHost(secretEndpoint))
		if err != nil {
			return "", err
		}
		paramsHost, err := canonicalArrayHost(endpointHost(paramsEndpoint))
		if err != nil {
			return "", err
		}
		if secretHost != paramsHost {
			return "", fmt.Errorf("parameter endpoint conflicts with the endpoint bound to the credentials in the request Secret")
		}
	}
	if pinnedPort != "" {
		if paramsPort != "" {
			port, err := normalizeArrayPort(paramsPort)
			if err != nil {
				return "", err
			}
			if port != pinnedPort {
				return "", fmt.Errorf("parameter restPort conflicts with the port bound to the credentials in the request Secret")
			}
		}
		if paramsEndpoint != "" {
			embedded, exists, err := arrayEndpointEmbeddedPort(paramsEndpoint)
			if err != nil {
				return "", err
			}
			if exists && embedded != pinnedPort {
				return "", fmt.Errorf("parameter restPort conflicts with the port bound to the credentials in the request Secret")
			}
		}
	}
	return pinnedPort, nil
}

// arrayEndpointEmbeddedPort extracts an explicitly embedded port from an
// endpoint spelling, reporting whether one was present. Bare IPv6 spellings
// (which contain colons but no port) correctly report none. Userinfo-bearing
// authorities report none here; the main resolution path rejects them as
// invalid endpoints rather than trusting a port parsed out of credentials.
func arrayEndpointEmbeddedPort(raw string) (string, bool, error) {
	authority := strings.TrimSpace(raw)
	if i := strings.Index(authority, "://"); i >= 0 {
		authority = authority[i+len("://"):]
	}
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority = authority[:i]
	}
	if authority == "" || strings.Contains(authority, "@") {
		return "", false, nil
	}
	_, port, err := net.SplitHostPort(bracketBareIPv6Host(authority))
	if err != nil || port == "" {
		return "", false, nil
	}
	normalized, err := normalizeArrayPort(port)
	if err != nil {
		return "", false, err
	}
	return normalized, true, nil
}

// normalizeArrayTarget canonicalizes a manually constructed ArrayTarget the
// same way ParseArrayTarget would, so pool keys are stable regardless of
// which spelling the caller used. Credential contents are passed through
// (trimmed like secret values) without inventing fallbacks.
func normalizeArrayTarget(target ArrayTarget) (ArrayTarget, error) {
	raw := strings.TrimSpace(target.Endpoint)
	if raw == "" && strings.TrimSpace(target.Host) != "" {
		raw = strings.TrimSpace(target.Host)
	}
	if raw == "" {
		return ArrayTarget{}, fmt.Errorf("Qumulo endpoint is required")
	}
	embeddedOrFallback, err := arrayResolvedPort(raw, strings.TrimSpace(target.RESTPort))
	if err != nil {
		return ArrayTarget{}, err
	}
	hostValue := target.Host
	if hostValue == "" {
		hostValue = endpointHost(raw)
	} else if !sameEndpoint(raw, hostValue) && target.Endpoint != "" {
		// Both Endpoint and Host were set and disagree; the endpoint is
		// authoritative because it may carry an embedded port.
		hostValue = endpointHost(raw)
	}
	host, err := canonicalArrayHost(hostValue)
	if err != nil {
		return ArrayTarget{}, err
	}
	port, err := normalizeArrayPort(embeddedOrFallback)
	if err != nil {
		return ArrayTarget{}, err
	}
	if strings.TrimSpace(target.RESTPort) != "" {
		port, err = normalizeArrayPort(target.RESTPort)
		if err != nil {
			return ArrayTarget{}, err
		}
	}
	creds := target.Credentials
	creds.Token = strings.TrimSpace(creds.Token)
	creds.Username = strings.TrimSpace(creds.Username)
	creds.Password = strings.TrimSpace(creds.Password)
	if creds.HasToken() && (creds.Username != "" || creds.Password != "") {
		return ArrayTarget{}, fmt.Errorf("cannot combine a Qumulo token with username/password")
	}
	if (creds.Username == "") != (creds.Password == "") {
		return ArrayTarget{}, fmt.Errorf("Qumulo username and password must either both be present or both be absent")
	}
	return ArrayTarget{
		ArrayID: target.ArrayID, DataServer: target.DataServer,
		Endpoint:              "https://" + arrayURLHost(host),
		Host:                  host,
		RESTPort:              port,
		Credentials:           creds,
		CACert:                append([]byte(nil), bytes.TrimSpace(target.CACert)...),
		InsecureSkipTLSVerify: target.InsecureSkipTLSVerify,
		PolicyIfMatchVerified: target.PolicyIfMatchVerified,
	}, nil
}

// arrayResolvedPort validates an endpoint (HTTPS, no userinfo, path,
// query or fragment) via configuredRESTPort and returns the normalized
// port: one embedded in the endpoint if present, else the fallback, else
// the default. configuredRESTPort's error quotes the raw endpoint --
// which may carry userinfo secrets -- so it is never propagated; a retry
// with a known-good fallback distinguishes an invalid fallback port from
// an invalid endpoint without echoing either value.
func arrayResolvedPort(rawEndpoint, fallback string) (string, error) {
	port, err := configuredRESTPort(rawEndpoint, fallback)
	if err != nil {
		if _, retryErr := configuredRESTPort(rawEndpoint, DefaultRESTPort); retryErr == nil {
			return "", fmt.Errorf("Qumulo REST port must be a numeric TCP port from 1 through 65535")
		}
		return "", fmt.Errorf("invalid Qumulo endpoint")
	}
	return normalizeArrayPort(port)
}

func normalizeArrayPort(raw string) (string, error) {
	n, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 16)
	if err != nil || n == 0 {
		return "", fmt.Errorf("Qumulo REST port must be a numeric TCP port from 1 through 65535")
	}
	return strconv.FormatUint(n, 10), nil
}

// canonicalArrayHost lowercases hostnames, canonicalizes IP literals
// (compressing IPv6, stripping brackets) and strips a trailing dot so
// equivalent spellings share a pool key.
func canonicalArrayHost(raw string) (string, error) {
	host := strings.Trim(strings.TrimSpace(raw), "[]")
	if host == "" {
		return "", fmt.Errorf("invalid Qumulo endpoint")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	// Reuse the data-server validation (hostname shape) but replace its
	// error, which quotes the value, with our generic one.
	if err := validateDataServer(host); err != nil {
		return "", fmt.Errorf("invalid Qumulo endpoint")
	}
	return strings.TrimSuffix(strings.ToLower(host), "."), nil
}

func arrayURLHost(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func arrayInsecureFlag(_ map[string]string, secrets map[string]string, defaults Config) (bool, error) {
	if secretHasOwnCredentials(secrets) {
		raw := firstValue(secrets, arrayInsecureKeys...)
		if raw != "" {
			value, err := strconv.ParseBool(raw)
			if err != nil {
				return false, fmt.Errorf("request Secret insecureSkipTLSVerify is not a valid boolean")
			}
			return value, nil
		}
	}
	return defaults.InsecureSkipTLSVerify, nil
}

// pickArraySecret returns the trimmed value for an alias group, whether any
// alias was present, and an error (naming keys only, never values) when the
// aliases disagree.
func pickArraySecret(values map[string]string, keys []string) (string, bool, error) {
	value, found := "", false
	for _, key := range keys {
		v, ok := values[key]
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if v == "" {
			return "", true, fmt.Errorf("key %q is present but empty", key)
		}
		if found && v != value {
			return "", true, fmt.Errorf("conflicting values for equivalent keys")
		}
		value, found = v, true
	}
	return value, found, nil
}

// arrayCredentials applies the connector's atomic-unit rule (see
// qumuloConnector.controllerAuth) to the multi-array inputs: request
// credentials and a request CA travel together, a CA alone never selects
// configured credentials, and with no request material the configured
// credentials (mounted directory, then environment) are used -- but only
// for the default array itself. Configured credentials belong to
// defaults.Endpoint, so falling back to them for a different per-request
// array would transmit them to a server they were never meant for; a
// non-default array must carry its own Secret. (When no default endpoint
// is configured at all, the configured credentials are simply the
// driver-level credentials and may fall back.) The configured CA bundle,
// by contrast, may still serve as trust root for request credentials on
// another array: a wrong root fails the TLS handshake closed before any
// credential is sent.
func arrayCredentials(secrets map[string]string, params map[string]string, defaults Config, resolvedEndpoint, resolvedPort string) (qumulo.Credentials, []byte, error) {
	token, tokenPresent, err := pickArraySecret(secrets, arrayTokenKeys)
	if err != nil {
		return qumulo.Credentials{}, nil, fmt.Errorf("request Secret: %w", err)
	}
	username, usernamePresent, err := pickArraySecret(secrets, arrayUsernameKeys)
	if err != nil {
		return qumulo.Credentials{}, nil, fmt.Errorf("request Secret: %w", err)
	}
	password, passwordPresent, err := pickArraySecret(secrets, arrayPasswordKeys)
	if err != nil {
		return qumulo.Credentials{}, nil, fmt.Errorf("request Secret: %w", err)
	}
	requestCA, caPresent, err := pickArraySecret(secrets, arrayCAKeys)
	if err != nil {
		return qumulo.Credentials{}, nil, fmt.Errorf("request Secret: %w", err)
	}
	if caPresent && !secretHasOwnCredentials(secrets) {
		return qumulo.Credentials{}, nil, fmt.Errorf("request Secret CA requires credentials in the same Secret; driver-configured credentials use the driver CA")
	}
	if usernamePresent != passwordPresent {
		return qumulo.Credentials{}, nil, fmt.Errorf("request Secret username and password must either both be present or both be absent")
	}
	if tokenPresent && (usernamePresent || passwordPresent) {
		return qumulo.Credentials{}, nil, fmt.Errorf("request Secret cannot combine a Qumulo token with username/password")
	}
	requestCreds := qumulo.Credentials{Token: token, Username: username, Password: password}
	if tokenPresent || usernamePresent || passwordPresent || caPresent {
		if !requestCreds.HasToken() && !requestCreds.HasPassword() {
			return qumulo.Credentials{}, nil, fmt.Errorf("request Secret must contain a token or both Qumulo username and password; a CA alone cannot select configured credentials")
		}
		var ca []byte
		if caPresent {
			ca = []byte(requestCA)
		} else {
			ca, err = arrayConfiguredCA(defaults)
			if err != nil {
				return qumulo.Credentials{}, nil, err
			}
		}
		return requestCreds, ca, nil
	}

	// No request material: configured credentials and CA as one unit, but
	// only for the default array (see the function comment).
	if !arrayDefaultsAllowCredentialFallback(defaults, resolvedEndpoint, resolvedPort) {
		return qumulo.Credentials{}, nil, fmt.Errorf("Qumulo credentials are missing for this array: provide a token or username/password in the request Secret")
	}
	configuredCA, err := arrayConfiguredCA(defaults)
	if err != nil {
		return qumulo.Credentials{}, nil, err
	}
	creds, mountedMaterial, err := credentialsFromDir(defaults.CredentialsDir)
	if err != nil {
		return qumulo.Credentials{}, nil, err
	}
	if mountedMaterial {
		return creds, configuredCA, nil
	}
	creds = qumulo.Credentials{
		Token:    strings.TrimSpace(os.Getenv("QUMULO_TOKEN")),
		Username: strings.TrimSpace(os.Getenv("QUMULO_USERNAME")),
		Password: strings.TrimSpace(os.Getenv("QUMULO_PASSWORD")),
	}
	hasToken := creds.HasToken()
	hasUsername := creds.Username != ""
	hasPassword := creds.Password != ""
	if hasUsername != hasPassword {
		return qumulo.Credentials{}, nil, fmt.Errorf("QUMULO_USERNAME and QUMULO_PASSWORD must either both be set or both be unset")
	}
	if hasToken && (hasUsername || hasPassword) {
		return qumulo.Credentials{}, nil, fmt.Errorf("environment credentials cannot combine QUMULO_TOKEN with QUMULO_USERNAME/QUMULO_PASSWORD")
	}
	if !creds.HasToken() && !creds.HasPassword() {
		return qumulo.Credentials{}, nil, fmt.Errorf("Qumulo credentials are missing: provide a token or username/password in the request Secret or configure driver credentials")
	}
	return creds, configuredCA, nil
}

// arrayDefaultsAllowCredentialFallback reports whether the configured
// (mounted-directory / environment) credentials may be used for the
// resolved endpoint: only when no default endpoint is configured, or when
// the resolved endpoint and port are the default array itself.
func arrayDefaultsAllowCredentialFallback(defaults Config, resolvedEndpoint, resolvedPort string) bool {
	if strings.TrimSpace(defaults.Endpoint) == "" {
		return true
	}
	if !sameEndpoint(resolvedEndpoint, defaults.Endpoint) {
		return false
	}
	defaultsPort, err := arrayResolvedPort(defaults.Endpoint, strings.TrimSpace(defaults.RESTPort))
	if err != nil {
		return false
	}
	return defaultsPort == resolvedPort
}

// arrayConfiguredCA loads the driver-configured CA bundle (explicit file,
// else CredentialsDir/ca.crt), exactly as the single-array connector does.
func arrayConfiguredCA(defaults Config) ([]byte, error) {
	connector := &qumuloConnector{cfg: defaults}
	return connector.configuredCA()
}

// DialFunc dials a connection for a resolved target. The default is
// qumulo.NewConnection over ArrayTarget.DialConfig; tests inject a counting
// fake so pooling behavior is deterministic without a Qumulo array.
type DialFunc func(ArrayTarget) (*qumulo.Connection, error)

// CloseFunc releases a pooled connection's idle transports when its entry
// leaves the pool (LRU or idle-TTL eviction, Clear, or a generation-stale
// dial discarded at insertion time). Implementations must only close idle
// connections -- the Connection value must remain usable for new requests --
// and must be safe for concurrent use. When nil, the resolver defaults to
// calling CloseIdleConnections on any connection that exposes it (see
// defaultCloseConnection).
type CloseFunc func(*qumulo.Connection)

// MultiArrayResolverOptions carries construction-time pool settings.
type MultiArrayResolverOptions struct {
	// MaxConnections bounds pooled connections (LRU eviction beyond it).
	// Zero means DefaultMaxArrayConnections.
	MaxConnections int
	// IdleTTL evicts connections idle longer than this on the next pool
	// access (or explicit EvictIdle). Zero means
	// DefaultArrayConnectionIdleTTL.
	IdleTTL time.Duration
	// DialFunc overrides connection establishment. Nil means the default
	// qumulo dial.
	DialFunc DialFunc
	// CloseFunc releases idle transports when a pooled connection is
	// evicted or cleared. Nil means the default idle-close behaviour (see
	// CloseFunc).
	CloseFunc CloseFunc
	// Now is the pool clock. Nil means time.Now. Tests inject a fake clock
	// to drive idle eviction deterministically.
	Now func() time.Time
	// Logger and UserAgent are applied to default-dialed connections.
	Logger    *slog.Logger
	UserAgent string
}

// MultiArrayResolver resolves per-request array targets and pools their
// connections in a thread-safe bounded cache keyed by (normalizedEndpoint,
// RESTPort, credentialFingerprint). The exported fields may be set at
// construction (struct literal or options) and must not be mutated while
// the resolver is in use.
type MultiArrayResolver struct {
	Defaults       Config
	MaxConnections int
	IdleTTL        time.Duration
	DialFunc       DialFunc
	// CloseFunc is invoked for every connection leaving the pool. Nil
	// means the default idle-close behaviour (see CloseFunc).
	CloseFunc CloseFunc
	Now       func() time.Time
	Logger    *slog.Logger
	UserAgent string

	mu       sync.Mutex
	entries  map[string]*arrayPoolEntry
	lru      *list.List // front = most recently used, back = LRU
	inflight map[string]*arrayInflightCall
	// poolGen is a monotonic generation counter incremented by Clear.
	// A dial that started before a Clear captures the old generation and
	// must not repopulate the cleared pool when it completes (see
	// ConnectionFor). Guarded by mu.
	poolGen uint64
}

type arrayPoolEntry struct {
	key      string
	conn     *qumulo.Connection
	lastUsed time.Time
	element  *list.Element
}

type arrayInflightCall struct {
	done chan struct{}
	conn *qumulo.Connection
	err  error
}

// MultiArrayResolverOption mutates a resolver at construction time.
type MultiArrayResolverOption func(*MultiArrayResolver)

// WithMaxConnections sets the pool bound (LRU eviction beyond it).
func WithMaxConnections(n int) MultiArrayResolverOption {
	return func(r *MultiArrayResolver) { r.MaxConnections = n }
}

// WithIdleTTL sets the idle-eviction TTL for pooled connections.
func WithIdleTTL(d time.Duration) MultiArrayResolverOption {
	return func(r *MultiArrayResolver) { r.IdleTTL = d }
}

// WithDialFunc sets the connection dial function (see DialFunc).
func WithDialFunc(f DialFunc) MultiArrayResolverOption {
	return func(r *MultiArrayResolver) { r.DialFunc = f }
}

// WithCloseFunc sets the idle-close hook invoked when a pooled connection
// is evicted or cleared (see CloseFunc).
func WithCloseFunc(f CloseFunc) MultiArrayResolverOption {
	return func(r *MultiArrayResolver) { r.CloseFunc = f }
}

// WithNowFunc sets the pool clock, primarily for deterministic tests.
func WithNowFunc(f func() time.Time) MultiArrayResolverOption {
	return func(r *MultiArrayResolver) { r.Now = f }
}

// WithLogger sets the logger applied to default-dialed connections.
func WithLogger(log *slog.Logger) MultiArrayResolverOption {
	return func(r *MultiArrayResolver) { r.Logger = log }
}

// WithUserAgent sets the user agent applied to default-dialed connections.
func WithUserAgent(ua string) MultiArrayResolverOption {
	return func(r *MultiArrayResolver) { r.UserAgent = ua }
}

// NewMultiArrayResolver builds a resolver for the given driver defaults.
func NewMultiArrayResolver(defaults Config, opts ...MultiArrayResolverOption) *MultiArrayResolver {
	r := &MultiArrayResolver{Defaults: defaults}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r
}

// NewMultiArrayResolverWithOptions builds a resolver from an options struct.
func NewMultiArrayResolverWithOptions(defaults Config, opts MultiArrayResolverOptions) *MultiArrayResolver {
	return &MultiArrayResolver{
		Defaults:       defaults,
		MaxConnections: opts.MaxConnections,
		IdleTTL:        opts.IdleTTL,
		DialFunc:       opts.DialFunc,
		CloseFunc:      opts.CloseFunc,
		Now:            opts.Now,
		Logger:         opts.Logger,
		UserAgent:      opts.UserAgent,
	}
}

func (r *MultiArrayResolver) effectiveMax() int {
	if r.MaxConnections > 0 {
		return r.MaxConnections
	}
	return DefaultMaxArrayConnections
}

func (r *MultiArrayResolver) effectiveIdleTTL() time.Duration {
	if r.IdleTTL > 0 {
		return r.IdleTTL
	}
	return DefaultArrayConnectionIdleTTL
}

func (r *MultiArrayResolver) nowTime() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *MultiArrayResolver) effectiveDialFunc() DialFunc {
	if r.DialFunc != nil {
		return r.DialFunc
	}
	return func(target ArrayTarget) (*qumulo.Connection, error) {
		cfg := target.DialConfig()
		if r.UserAgent != "" {
			cfg.UserAgent = r.UserAgent
		} else if strings.TrimSpace(r.Defaults.Version) != "" {
			cfg.UserAgent = "qumulo-csi-driver/" + strings.TrimSpace(r.Defaults.Version)
		} else {
			cfg.UserAgent = "qumulo-csi-driver/multi-array"
		}
		cfg.Logger = r.Logger
		return qumulo.NewConnection(cfg)
	}
}

// dial runs the effective DialFunc, converting a panic (which would
// otherwise strand singleflight waiters) and a (nil, nil) return into
// errors. Panic values are deliberately not included in the error: a
// careless DialFunc could embed secrets in one.
func (r *MultiArrayResolver) dial(target ArrayTarget) (conn *qumulo.Connection, err error) {
	defer func() {
		if recover() != nil {
			conn, err = nil, fmt.Errorf("connection dial panicked")
		}
	}()
	conn, err = r.effectiveDialFunc()(target)
	if err == nil && conn == nil {
		err = fmt.Errorf("connection dial returned no connection")
	}
	return conn, err
}

// defaultCloseConnection is the nil-CloseFunc behaviour: close idle HTTP
// connections on any connection exposing CloseIdleConnections. The
// underlying *http.Transport lives inside qumulo.Connection and is not
// reachable from this package, so today this is a no-op for default-dialed
// connections and becomes effective automatically if qumulo.Connection ever
// exposes that method; callers needing transport-level cleanup for their own
// dialed connections supply CloseFunc instead.
func defaultCloseConnection(conn *qumulo.Connection) {
	if conn == nil {
		return
	}
	if closer, ok := any(conn).(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// closeConnection runs the effective close hook for one evicted connection,
// converting a panic into a no-op so a careless hook cannot strand pool
// callers (the same reasoning as dial's panic recovery). Callers invoke it
// after releasing mu and after the entry has been removed from the pool, so
// hooks never run under the lock and each removed connection is closed once.
func (r *MultiArrayResolver) closeConnection(conn *qumulo.Connection) {
	if conn == nil {
		return
	}
	defer func() { _ = recover() }()
	if r.CloseFunc != nil {
		r.CloseFunc(conn)
		return
	}
	defaultCloseConnection(conn)
}

func (r *MultiArrayResolver) closeConnections(conns []*qumulo.Connection) {
	for _, conn := range conns {
		r.closeConnection(conn)
	}
}

func (r *MultiArrayResolver) ensureInitLocked() {
	if r.entries == nil {
		r.entries = make(map[string]*arrayPoolEntry)
	}
	if r.inflight == nil {
		r.inflight = make(map[string]*arrayInflightCall)
	}
	if r.lru == nil {
		r.lru = list.New()
	}
}

// ResolveTarget parses an ArrayTarget using the resolver's defaults.
func (r *MultiArrayResolver) ResolveTarget(secrets map[string]string, params map[string]string) (ArrayTarget, error) {
	if r == nil {
		return ArrayTarget{}, fmt.Errorf("multi-array resolver is unavailable")
	}
	return ParseArrayTarget(secrets, params, r.Defaults)
}

// ResolveArrayTarget is an alias for ResolveTarget.
func (r *MultiArrayResolver) ResolveArrayTarget(secrets map[string]string, params map[string]string) (ArrayTarget, error) {
	return r.ResolveTarget(secrets, params)
}

// Connection resolves secrets+params to a target and returns its pooled
// connection, dialing only on a pool miss.
func (r *MultiArrayResolver) Connection(secrets map[string]string, params map[string]string) (*qumulo.Connection, error) {
	target, err := r.ResolveTarget(secrets, params)
	if err != nil {
		return nil, err
	}
	return r.ConnectionFor(target)
}

// Connect is an alias for Connection.
func (r *MultiArrayResolver) Connect(secrets map[string]string, params map[string]string) (*qumulo.Connection, error) {
	return r.Connection(secrets, params)
}

// ConnectionFor returns the pooled connection for a target, reusing the
// existing connection for an identical (normalizedEndpoint, RESTPort,
// credentialFingerprint) key and dialing (once, even under concurrency)
// otherwise. Expired-idle entries are evicted first; inserting beyond
// MaxConnections evicts the least recently used entry. Every connection
// leaving the pool this way has its idle transports closed via the CloseFunc
// hook (after the pool lock is released).
//
// Generation guard: the leader captures poolGen before dialing. If Clear ran
// while the dial was in flight, the generation has moved on and the freshly
// dialed connection is stale with respect to the cleared pool: its idle
// connections are closed and it is NOT inserted, so a pre-Clear dial can
// never repopulate a cleared pool. The in-flight caller still receives the
// connection it dialed; singleflight waiters loop and dial afresh under the
// new generation, and the next caller after them reuses the newly inserted
// entry.
func (r *MultiArrayResolver) ConnectionFor(target ArrayTarget) (*qumulo.Connection, error) {
	if r == nil {
		return nil, fmt.Errorf("multi-array resolver is unavailable")
	}
	normalized, err := normalizeArrayTarget(target)
	if err != nil {
		return nil, err
	}
	if r.Defaults.MultiArrayEnabled {
		array, err := r.Defaults.authorizeArrayTarget(normalized)
		if err != nil {
			return nil, err
		}
		normalized.ArrayID = array.ArrayID
		normalized.PolicyIfMatchVerified = r.Defaults.PolicyIfMatchVerified
	}
	key := normalized.CacheKey()

	for {
		r.mu.Lock()
		r.ensureInitLocked()
		evicted := r.evictIdleLocked(r.nowTime())
		if entry, ok := r.entries[key]; ok {
			entry.lastUsed = r.nowTime()
			r.lru.MoveToFront(entry.element)
			conn := entry.conn
			r.mu.Unlock()
			r.closeConnections(evicted)
			return conn, nil
		}
		if call, ok := r.inflight[key]; ok {
			done := call.done
			r.mu.Unlock()
			r.closeConnections(evicted)
			<-done
			// The leader published conn/err before closing done; loop to
			// return the pooled entry (refreshing LRU) or retry after a
			// dial failure instead of handing out a stale snapshot.
			if call.err != nil {
				return nil, call.err
			}
			continue
		}
		call := &arrayInflightCall{done: make(chan struct{})}
		r.inflight[key] = call
		genAtDial := r.poolGen
		r.mu.Unlock()
		r.closeConnections(evicted)

		conn, dialErr := r.dial(normalized)

		r.mu.Lock()
		delete(r.inflight, key)
		call.conn, call.err = conn, dialErr
		var toClose []*qumulo.Connection
		if dialErr == nil && conn != nil {
			toClose = append(toClose, r.evictIdleLocked(r.nowTime())...)
			if genAtDial != r.poolGen {
				// Clear() ran during the dial: close idle connections on
				// the stale connection and do not insert it into the pool.
				toClose = append(toClose, conn)
			} else if _, exists := r.entries[key]; !exists {
				entry := &arrayPoolEntry{key: key, conn: conn, lastUsed: r.nowTime()}
				entry.element = r.lru.PushFront(entry)
				r.entries[key] = entry
				toClose = append(toClose, r.evictLRULocked()...)
			}
		}
		close(call.done)
		r.mu.Unlock()
		r.closeConnections(toClose)
		return conn, dialErr
	}
}

// GetConnection is an alias for ConnectionFor.
func (r *MultiArrayResolver) GetConnection(target ArrayTarget) (*qumulo.Connection, error) {
	return r.ConnectionFor(target)
}

// ConnectionForContext resolves and pools a connection; the context is
// accepted for call-site symmetry with CSI RPCs. Connection establishment
// with qumulo.NewConnection does not perform network I/O, so the context is
// not used to cancel a dial.
func (r *MultiArrayResolver) ConnectionForContext(_ context.Context, secrets map[string]string, params map[string]string) (*qumulo.Connection, error) {
	return r.Connection(secrets, params)
}

// evictIdleLocked removes every entry idle longer than the TTL and returns
// the evicted connections for the caller to idle-close after unlocking.
func (r *MultiArrayResolver) evictIdleLocked(now time.Time) []*qumulo.Connection {
	ttl := r.effectiveIdleTTL()
	if ttl <= 0 {
		return nil
	}
	var evicted []*qumulo.Connection
	for key, entry := range r.entries {
		if now.Sub(entry.lastUsed) > ttl {
			if conn := r.removeLocked(key); conn != nil {
				evicted = append(evicted, conn)
			}
		}
	}
	return evicted
}

// evictLRULocked removes least-recently-used entries until the pool is
// within bounds and returns the evicted connections for idle-closing.
func (r *MultiArrayResolver) evictLRULocked() []*qumulo.Connection {
	var evicted []*qumulo.Connection
	for len(r.entries) > r.effectiveMax() {
		back := r.lru.Back()
		if back == nil {
			return evicted
		}
		entry, _ := back.Value.(*arrayPoolEntry)
		if entry == nil {
			r.lru.Remove(back)
			continue
		}
		if conn := r.removeLocked(entry.key); conn != nil {
			evicted = append(evicted, conn)
		}
	}
	return evicted
}

// removeLocked deletes one entry and returns its connection (nil when the
// key was absent). The caller owns idle-closing the returned connection.
func (r *MultiArrayResolver) removeLocked(key string) *qumulo.Connection {
	entry, ok := r.entries[key]
	if !ok {
		return nil
	}
	if entry.element != nil {
		r.lru.Remove(entry.element)
	}
	delete(r.entries, key)
	return entry.conn
}

// EvictIdle drops every connection idle longer than IdleTTL, idle-closes
// each dropped connection, and reports how many were removed. ConnectionFor
// also evicts lazily on each call.
func (r *MultiArrayResolver) EvictIdle() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	r.ensureInitLocked()
	evicted := r.evictIdleLocked(r.nowTime())
	r.mu.Unlock()
	r.closeConnections(evicted)
	return len(evicted)
}

// Prune is an alias for EvictIdle.
func (r *MultiArrayResolver) Prune() int { return r.EvictIdle() }

// Len reports the number of currently pooled connections.
func (r *MultiArrayResolver) Len() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.entries)
}

// PoolLen is an alias for Len.
func (r *MultiArrayResolver) PoolLen() int { return r.Len() }

// Clear drops every pooled connection, idle-closes each one, and advances
// the pool generation so any dial still in flight from before the Clear
// cannot repopulate the pool when it completes (see ConnectionFor).
func (r *MultiArrayResolver) Clear() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.ensureInitLocked()
	cleared := make([]*qumulo.Connection, 0, len(r.entries))
	for _, entry := range r.entries {
		cleared = append(cleared, entry.conn)
	}
	r.entries = make(map[string]*arrayPoolEntry)
	r.lru.Init()
	r.poolGen++
	r.mu.Unlock()
	r.closeConnections(cleared)
}
