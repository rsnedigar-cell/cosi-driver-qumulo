package policy

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	pathpkg "path"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// RoleGovernanceBypassAdmin is retained for compatibility with policy
	// documents. Qumulo's documented S3 Object Lock implementation supports
	// COMPLIANCE mode only, so GOVERNANCE bypass is never honored.
	RoleGovernanceBypassAdmin = "governance-bypass-admin"
	// RoleLegalHoldAdmin may lift an active legal hold.
	RoleLegalHoldAdmin = "legal-hold-admin"
)

// ErrGuardrailDenied is wrapped by guardrail denials.
var ErrGuardrailDenied = errors.New("guardrail denied")

// Violation describes one failed guardrail check.
type Violation struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Decision is the result of evaluating a provision request.
type Decision struct {
	Allowed        bool        `json:"allowed"`
	Violations     []Violation `json:"violations,omitempty"`
	OperationID    string      `json:"operation_id,omitempty"`
	PolicyRevision uint64      `json:"policy_revision,omitempty"`
}

// AuthenticatedTenant is the authenticated, canonical identity supplied by
// the control plane for an operation. Dataset bindings and transitions never
// infer tenant ownership from caller-controlled strings alone.
type AuthenticatedTenant struct {
	Namespace         string
	NamespaceUID      string
	Identity          TenantIdentity
	CorePrincipal     string
	LiveProtocolRoots map[string]string
}

type authenticatedTenantContextKey struct{}

// WithAuthenticatedTenant attaches authenticated tenant identity to ctx.
func WithAuthenticatedTenant(ctx context.Context, auth AuthenticatedTenant) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	cp := auth
	cp.Identity = cloneTenantIdentity(auth.Identity)
	if auth.LiveProtocolRoots != nil {
		cp.LiveProtocolRoots = make(map[string]string, len(auth.LiveProtocolRoots))
		for k, v := range auth.LiveProtocolRoots {
			cp.LiveProtocolRoots[k] = v
		}
	}
	return context.WithValue(ctx, authenticatedTenantContextKey{}, cp)
}

// AuthenticatedTenantFromContext returns the authenticated tenant from ctx.
func AuthenticatedTenantFromContext(ctx context.Context) (AuthenticatedTenant, bool) {
	if ctx == nil {
		return AuthenticatedTenant{}, false
	}
	auth, ok := ctx.Value(authenticatedTenantContextKey{}).(AuthenticatedTenant)
	if !ok {
		return AuthenticatedTenant{}, false
	}
	auth.Identity = cloneTenantIdentity(auth.Identity)
	if auth.LiveProtocolRoots != nil {
		roots := make(map[string]string, len(auth.LiveProtocolRoots))
		for k, v := range auth.LiveProtocolRoots {
			roots[k] = v
		}
		auth.LiveProtocolRoots = roots
	}
	return auth, true
}

// BackendCapabilities describes the verified capabilities of the Core
// backend connection performing an operation.
type BackendCapabilities struct {
	ObjectLock          bool `json:"object_lock"`
	Versioning          bool `json:"versioning"`
	ComplianceRetention bool `json:"compliance_retention"`
	LegalHold           bool `json:"legal_hold"`
	FilesystemRetention bool `json:"filesystem_retention"`
	DatasetBindingLock  bool `json:"dataset_binding_lock"`
}

func defaultBackendCapabilities() BackendCapabilities {
	// Unknown/unprobed capabilities default closed: compliance features must
	// be explicitly confirmed by the backend probe.
	return BackendCapabilities{
		ObjectLock:          false,
		Versioning:          false,
		ComplianceRetention: false,
		LegalHold:           false,
		FilesystemRetention: false,
		DatasetBindingLock:  false,
	}
}

func intersectBackendCapabilities(probed, requested BackendCapabilities) BackendCapabilities {
	return BackendCapabilities{
		ObjectLock:          probed.ObjectLock && requested.ObjectLock,
		Versioning:          probed.Versioning && requested.Versioning,
		ComplianceRetention: probed.ComplianceRetention && requested.ComplianceRetention,
		LegalHold:           probed.LegalHold && requested.LegalHold,
		FilesystemRetention: probed.FilesystemRetention && requested.FilesystemRetention,
		DatasetBindingLock:  probed.DatasetBindingLock && requested.DatasetBindingLock,
	}
}

// ProvisionRequest captures the tenant provisioning facts evaluated by
// GuardrailEngine.
type ProvisionRequest struct {
	Namespace               string         `json:"namespace"`
	EndpointURL             string         `json:"endpoint_url"`
	TLSVersion              string         `json:"tls_version"`
	NegotiatedTLSVersion    string         `json:"negotiated_tls_version,omitempty"`
	InsecureSkipVerify      bool           `json:"insecure_skip_verify"`
	FSPath                  string         `json:"fs_path"`
	QuotaBytes              int64          `json:"quota_bytes"`
	CurrentTenantQuotaBytes int64          `json:"current_tenant_quota_bytes"`
	DirectoryMode           os.FileMode    `json:"directory_mode"`
	DedicatedGrantKey       bool           `json:"dedicated_grant_key"`
	ObjectLock              ObjectLockSpec `json:"object_lock"`
	Protocols               []string       `json:"protocols,omitempty"`
	IdentityAligned         bool           `json:"identity_aligned"`
	Actor                   string         `json:"actor,omitempty"`

	DatasetID                 string               `json:"dataset_id,omitempty"`
	AccessMode                string               `json:"access_mode,omitempty"`
	NamespaceUID              string               `json:"namespace_uid,omitempty"`
	AuthNamespace             string               `json:"-"`
	AuthenticatedIdentity     *TenantIdentity      `json:"-"`
	AuthenticatedNamespaceUID string               `json:"-"`
	CorePrincipal             string               `json:"core_principal,omitempty"`
	LiveProtocolRoots         map[string]string    `json:"-"`
	BackendCapabilities       *BackendCapabilities `json:"-"`
	Versioning                string               `json:"versioning,omitempty"`
	ObjectLockVerified        bool                 `json:"object_lock_verified,omitempty"`
	resolvedCapabilities      *BackendCapabilities `json:"-"`
	bindingActive             bool                 `json:"-"`
	normalizedBinding         *DatasetBindingSpec  `json:"-"`
	bindingViolations         []Violation          `json:"-"`
	bindingIdentityOK         bool                 `json:"-"`
}

func cloneTenantIdentity(id TenantIdentity) TenantIdentity {
	return id
}

// ObjectLockState is an authoritative backend response for the exact object
// version being mutated. Missing fields are never interpreted as "unlocked".
type ObjectLockState struct {
	Authoritative    bool
	ObjectVersion    string
	LockEnabled      bool
	Mode             ObjectLockMode
	RetainUntil      time.Time
	RetainUntilKnown bool
	LegalHoldActive  bool
	LegalHoldKnown   bool
}

// ObjectLockAuthoritativeState is an authoritative backend view used when
// changing bucket/object lock configuration.
type ObjectLockAuthoritativeState struct {
	Authoritative    bool
	Current          ObjectLockSpec
	RetainUntil      time.Time
	RetainUntilKnown bool
	LegalHoldActive  bool
	LegalHoldKnown   bool
}

// QuotaReservation identifies a quota reservation held by the engine.
type QuotaReservation struct {
	Tenant  string `json:"tenant"`
	Dataset string `json:"dataset"`
	Bytes   int64  `json:"bytes"`
}

// MutationAuthorization is returned by mutation-boundary authorization calls
// so the caller can audit the actual operation outcome with the same
// operation id and policy revision.
type MutationAuthorization struct {
	Allowed        bool   `json:"allowed"`
	OperationID    string `json:"operation_id"`
	PolicyRevision uint64 `json:"policy_revision"`
}

// BuiltinProfile returns a built-in enterprise compliance profile by name.
// "worm" is an alias for "sec-17a-4".
func BuiltinProfile(name string) (ComplianceProfile, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "standard":
		return ComplianceProfile{
			Name:                      "standard",
			RequireTLS:                true,
			MinTLSVersion:             "1.2",
			DisallowWorldWritableMode: true,
		}, true
	case "restricted":
		return ComplianceProfile{
			Name:                         "restricted",
			RequireTLS:                   true,
			MinTLSVersion:                "1.3",
			DisallowWorldWritableMode:    true,
			RequireDedicatedGrantKey:     true,
			RequireDualProtocolAlignment: true,
			RequireSignedAudit:           true,
			AuditFailClosed:              true,
		}, true
	case "hipaa":
		return ComplianceProfile{
			Name:                      "hipaa",
			RequireTLS:                true,
			MinTLSVersion:             "1.3",
			DisallowWorldWritableMode: true,
			RequireDedicatedGrantKey:  true,
			RequireSignedAudit:        true,
			AuditFailClosed:           true,
			ObjectLock: ObjectLockSpec{
				Enabled:          true,
				Mode:             ObjectLockModeCompliance,
				MinRetentionDays: 365,
				LegalHoldAllowed: true,
			},
		}, true
	case "sec-17a-4", "worm":
		return ComplianceProfile{
			Name:                      "sec-17a-4",
			RequireTLS:                true,
			MinTLSVersion:             "1.3",
			DisallowWorldWritableMode: true,
			RequireDedicatedGrantKey:  true,
			RequireSignedAudit:        true,
			AuditFailClosed:           true,
			ObjectLock: ObjectLockSpec{
				Enabled:          true,
				Mode:             ObjectLockModeCompliance,
				MinRetentionDays: 2555,
				LegalHoldAllowed: true,
			},
		}, true
	default:
		return ComplianceProfile{}, false
	}
}

// GuardrailEngine evaluates policy-as-code tenant guardrails with a
// default-deny profile binding model.
type GuardrailEngine struct {
	mu             sync.RWMutex
	profiles       map[string]ComplianceProfile
	bindings       map[string]string
	defaultProfile string
	audit          *AuditLogger
	revision       uint64
	capabilities   BackendCapabilities
	now            func() time.Time
	clockExplicit  bool

	quotaMu      sync.Mutex
	reservations map[string]map[string]int64
}

// NewGuardrailEngine creates an empty engine with default-deny behavior.
func NewGuardrailEngine() *GuardrailEngine {
	return &GuardrailEngine{
		profiles:     make(map[string]ComplianceProfile),
		bindings:     make(map[string]string),
		capabilities: defaultBackendCapabilities(),
		now:          time.Now,
		reservations: make(map[string]map[string]int64),
	}
}

// SetClock configures the trusted clock used for audit timestamps,
// transition authorization, and mutation-boundary checks.
func (e *GuardrailEngine) SetClock(now func() time.Time) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if now == nil {
		e.now = time.Now
		e.clockExplicit = false
		return
	}
	e.now = now
	e.clockExplicit = true
}

func (e *GuardrailEngine) trustedNow() time.Time {
	if e == nil {
		return time.Now().UTC()
	}
	e.mu.RLock()
	now := e.now
	e.mu.RUnlock()
	if now == nil {
		now = time.Now
	}
	return now().UTC()
}

// SetBackendCapabilities records the capabilities of the Core backend used to
// evaluate object-lock classes.
func (e *GuardrailEngine) SetBackendCapabilities(caps BackendCapabilities) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.capabilities = caps
	e.revision++
	e.mu.Unlock()
}

// BackendCapabilities returns the active backend capability set.
func (e *GuardrailEngine) BackendCapabilities() BackendCapabilities {
	if e == nil {
		return BackendCapabilities{}
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.capabilities
}

// Revision returns the monotonically increasing policy revision.
func (e *GuardrailEngine) Revision() uint64 {
	if e == nil {
		return 0
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.revision
}

func validateProfilePath(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("allowed base path cannot be empty")
	}
	if strings.IndexByte(raw, 0) >= 0 {
		return "", fmt.Errorf("allowed base path contains a null byte")
	}
	if !strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("allowed base path %q must be absolute", raw)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("allowed base path %q contains '..' traversal segments", raw)
		}
	}
	clean := pathpkg.Clean(raw)
	if clean == "." || !strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("allowed base path %q is not canonical", raw)
	}
	return clean, nil
}

func validateObjectLockProfile(spec ObjectLockSpec) error {
	if spec.Mode != "" && spec.Mode != ObjectLockModeCompliance {
		return fmt.Errorf("object lock mode %q is not supported; Qumulo Object Lock supports COMPLIANCE only", spec.Mode)
	}
	if spec.MinRetentionDays < 0 || spec.MaxRetentionDays < 0 || spec.DefaultDays < 0 {
		return fmt.Errorf("object lock retention days cannot be negative")
	}
	if spec.MinRetentionDays > 0 && spec.MaxRetentionDays > 0 && spec.MinRetentionDays > spec.MaxRetentionDays {
		return fmt.Errorf("object lock minimum retention %d exceeds maximum %d", spec.MinRetentionDays, spec.MaxRetentionDays)
	}
	if spec.DefaultDays > 0 && spec.MinRetentionDays > 0 && spec.DefaultDays < spec.MinRetentionDays {
		return fmt.Errorf("object lock default retention %d is below minimum %d", spec.DefaultDays, spec.MinRetentionDays)
	}
	if spec.DefaultDays > 0 && spec.MaxRetentionDays > 0 && spec.DefaultDays > spec.MaxRetentionDays {
		return fmt.Errorf("object lock default retention %d exceeds maximum %d", spec.DefaultDays, spec.MaxRetentionDays)
	}
	if spec.Enabled && spec.Mode != ObjectLockModeCompliance {
		return fmt.Errorf("enabled object lock requires COMPLIANCE mode")
	}
	return nil
}

func validateAndNormalizeProfile(profile ComplianceProfile) (ComplianceProfile, error) {
	profile.Name = strings.TrimSpace(profile.Name)
	if profile.Name == "" || strings.IndexByte(profile.Name, 0) >= 0 {
		return ComplianceProfile{}, fmt.Errorf("compliance profile requires a non-empty name")
	}
	if profile.MinTLSVersion != "" {
		if _, _, ok := parseTLSVersion(profile.MinTLSVersion); !ok {
			return ComplianceProfile{}, fmt.Errorf("invalid profile minimum TLS version %q", profile.MinTLSVersion)
		}
		if !tlsVersionSupported(profile.MinTLSVersion) {
			return ComplianceProfile{}, fmt.Errorf("unsupported profile minimum TLS version %q", profile.MinTLSVersion)
		}
	}
	if profile.MinQuotaBytes < 0 || profile.MaxQuotaBytes < 0 || profile.MaxTenantAggregateQuotaBytes < 0 {
		return ComplianceProfile{}, fmt.Errorf("quota bounds cannot be negative")
	}
	if profile.MinQuotaBytes > 0 && profile.MaxQuotaBytes > 0 && profile.MinQuotaBytes > profile.MaxQuotaBytes {
		return ComplianceProfile{}, fmt.Errorf("minimum quota %d exceeds maximum quota %d", profile.MinQuotaBytes, profile.MaxQuotaBytes)
	}
	if profile.MaxTenantAggregateQuotaBytes > 0 && profile.MinQuotaBytes > profile.MaxTenantAggregateQuotaBytes {
		return ComplianceProfile{}, fmt.Errorf("minimum quota %d exceeds maximum tenant aggregate %d", profile.MinQuotaBytes, profile.MaxTenantAggregateQuotaBytes)
	}
	if err := validateObjectLockProfile(profile.ObjectLock); err != nil {
		return ComplianceProfile{}, fmt.Errorf("invalid profile object lock: %w", err)
	}
	paths := make([]string, 0, len(profile.AllowedBasePaths))
	seen := make(map[string]struct{}, len(profile.AllowedBasePaths))
	for _, raw := range profile.AllowedBasePaths {
		clean, err := validateProfilePath(raw)
		if err != nil {
			return ComplianceProfile{}, err
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		paths = append(paths, clean)
	}
	profile.AllowedBasePaths = paths
	profile.ObjectLock.LegalHoldActive = false
	return profile, nil
}

// RegisterProfile registers or replaces a compliance profile after validating
// and canonicalizing every policy setting.
func (e *GuardrailEngine) RegisterProfile(profile ComplianceProfile) error {
	if e == nil {
		return fmt.Errorf("nil guardrail engine")
	}
	normalized, err := validateAndNormalizeProfile(profile)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.profiles == nil {
		e.profiles = make(map[string]ComplianceProfile)
	}
	e.profiles[normalized.Name] = normalized
	e.revision++
	return nil
}

// BindNamespace binds a tenant namespace to a registered profile.
func (e *GuardrailEngine) BindNamespace(namespace, profileName string) error {
	if e == nil {
		return fmt.Errorf("nil guardrail engine")
	}
	if namespace == "" {
		return fmt.Errorf("namespace is required")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.profiles[profileName]; !ok {
		return fmt.Errorf("compliance profile %q is not registered", profileName)
	}
	if e.bindings == nil {
		e.bindings = make(map[string]string)
	}
	e.bindings[namespace] = profileName
	e.revision++
	return nil
}

// SetDefaultProfile sets the fallback profile for unbound namespaces. An
// empty name clears the default and restores default-deny behavior.
func (e *GuardrailEngine) SetDefaultProfile(profileName string) error {
	if e == nil {
		return fmt.Errorf("nil guardrail engine")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if profileName != "" {
		if _, ok := e.profiles[profileName]; !ok {
			return fmt.Errorf("compliance profile %q is not registered", profileName)
		}
	}
	e.defaultProfile = profileName
	e.revision++
	return nil
}

// AttachAuditLogger enables signed audit emission for all evaluations.
func (e *GuardrailEngine) AttachAuditLogger(logger *AuditLogger) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.audit = logger
	e.mu.Unlock()
}

// SetAuditLogger is an alias for AttachAuditLogger.
func (e *GuardrailEngine) SetAuditLogger(logger *AuditLogger) {
	e.AttachAuditLogger(logger)
}

func (e *GuardrailEngine) auditLogger() *AuditLogger {
	if e == nil {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.audit
}

func (e *GuardrailEngine) resolveProfile(namespace string) (ComplianceProfile, string, bool) {
	if e == nil {
		return ComplianceProfile{}, "", false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	name := ""
	if bound, ok := e.bindings[namespace]; ok && bound != "" {
		name = bound
	} else if e.defaultProfile != "" {
		name = e.defaultProfile
	}
	if name == "" {
		return ComplianceProfile{}, "", false
	}
	profile, ok := e.profiles[name]
	if !ok {
		return ComplianceProfile{}, name, false
	}
	profile.AllowedBasePaths = append([]string(nil), profile.AllowedBasePaths...)
	return profile, name, true
}

func (e *GuardrailEngine) resolveSnapshot(namespace string) (ComplianceProfile, string, bool, uint64, BackendCapabilities) {
	if e == nil {
		return ComplianceProfile{}, "", false, 0, BackendCapabilities{}
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	name := ""
	if bound, ok := e.bindings[namespace]; ok && bound != "" {
		name = bound
	} else if e.defaultProfile != "" {
		name = e.defaultProfile
	}
	if name == "" {
		return ComplianceProfile{}, "", false, e.revision, e.capabilities
	}
	profile, ok := e.profiles[name]
	if !ok {
		return ComplianceProfile{}, name, false, e.revision, e.capabilities
	}
	profile.AllowedBasePaths = append([]string(nil), profile.AllowedBasePaths...)
	return profile, name, true, e.revision, e.capabilities
}

func (e *GuardrailEngine) transitionFailClosedFor(namespace string) bool {
	profile, _, ok := e.resolveProfile(namespace)
	if !ok {
		return false
	}
	return profile.AuditFailClosed || profile.RequireSignedAudit
}

func parseTLSVersion(version string) (int, int, bool) {
	v := strings.ToLower(strings.TrimSpace(version))
	if v == "" {
		return 0, 0, false
	}
	v = strings.TrimPrefix(v, "tlsv")
	v = strings.TrimPrefix(v, "tls")
	v = strings.TrimPrefix(v, "v")
	parts := strings.Split(v, ".")
	if len(parts) != 2 {
		return 0, 0, false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || major < 0 || minor < 0 {
		return 0, 0, false
	}
	return major, minor, true
}

func tlsVersionSupported(version string) bool {
	major, minor, ok := parseTLSVersion(version)
	if !ok || major != 1 {
		return false
	}
	return minor == 2 || minor == 3
}

func tlsAtLeast(got, min string) bool {
	gmaj, gmin, gok := parseTLSVersion(got)
	mmaj, mmin, mok := parseTLSVersion(min)
	if !gok || !mok {
		return false
	}
	if gmaj != mmaj {
		return gmaj > mmaj
	}
	return gmin >= mmin
}

func validateEndpointURL(endpoint string) ([]Violation, bool) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return []Violation{{Code: "tls_endpoint_required", Message: "endpoint URL is required"}}, false
	}
	u, err := url.Parse(endpoint)
	if err != nil || u == nil || u.Scheme == "" || u.Opaque != "" {
		return []Violation{{Code: "tls_endpoint_invalid", Message: "endpoint URL is invalid"}}, false
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return []Violation{{Code: "tls_https_required", Message: "endpoint URL must use https"}}, false
	}
	if u.Host == "" || u.Hostname() == "" {
		return []Violation{{Code: "tls_endpoint_invalid", Message: "https endpoint requires a host authority"}}, false
	}
	if u.User != nil {
		return []Violation{{Code: "tls_endpoint_invalid", Message: "endpoint URL must not contain user information"}}, false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return []Violation{{Code: "tls_endpoint_invalid", Message: fmt.Sprintf("invalid endpoint port %q", port)}}, false
		}
	}
	return nil, true
}

func validateTLS(profile ComplianceProfile, req ProvisionRequest) []Violation {
	var out []Violation
	if !profile.RequireTLS && profile.MinTLSVersion == "" {
		return out
	}
	if violations, ok := validateEndpointURL(req.EndpointURL); !ok {
		out = append(out, violations...)
	}
	if req.InsecureSkipVerify {
		out = append(out, Violation{Code: "tls_insecure_skip_verify", Message: "TLS certificate verification cannot be disabled"})
	}
	minVersion := profile.MinTLSVersion
	if minVersion == "" {
		minVersion = "1.2"
	}
	if _, _, ok := parseTLSVersion(minVersion); !ok {
		out = append(out, Violation{Code: "tls_profile_invalid", Message: fmt.Sprintf("invalid profile minimum TLS version %q", minVersion)})
	} else if !tlsVersionSupported(minVersion) {
		out = append(out, Violation{Code: "tls_profile_invalid", Message: fmt.Sprintf("unsupported profile minimum TLS version %q", minVersion)})
	} else if req.TLSVersion == "" {
		out = append(out, Violation{Code: "tls_version_required", Message: "TLS version is required"})
	} else if _, _, ok := parseTLSVersion(req.TLSVersion); !ok {
		out = append(out, Violation{Code: "tls_version_invalid", Message: fmt.Sprintf("invalid TLS version %q", req.TLSVersion)})
	} else if !tlsVersionSupported(req.TLSVersion) {
		out = append(out, Violation{Code: "tls_version_unsupported", Message: fmt.Sprintf("TLS version %q is not supported (supported: 1.2, 1.3)", req.TLSVersion)})
	} else if !tlsAtLeast(req.TLSVersion, minVersion) {
		out = append(out, Violation{Code: "tls_version_too_low", Message: fmt.Sprintf("TLS version %q is below required %q", req.TLSVersion, minVersion)})
	}
	if req.NegotiatedTLSVersion != "" {
		if _, _, ok := parseTLSVersion(req.NegotiatedTLSVersion); !ok {
			out = append(out, Violation{Code: "tls_negotiated_invalid", Message: fmt.Sprintf("invalid negotiated TLS version %q", req.NegotiatedTLSVersion)})
		} else if !tlsVersionSupported(req.NegotiatedTLSVersion) {
			out = append(out, Violation{Code: "tls_negotiated_unsupported", Message: fmt.Sprintf("negotiated TLS version %q is not supported (supported: 1.2, 1.3)", req.NegotiatedTLSVersion)})
		} else if tlsAtLeast(minVersion, "1.2") && !tlsAtLeast(req.NegotiatedTLSVersion, minVersion) {
			out = append(out, Violation{Code: "tls_negotiated_too_low", Message: fmt.Sprintf("negotiated TLS version %q is below required %q", req.NegotiatedTLSVersion, minVersion)})
		}
	}
	return out
}

func validateFSPath(profile ComplianceProfile, req ProvisionRequest) []Violation {
	var out []Violation
	p := req.FSPath
	switch {
	case p == "":
		out = append(out, Violation{Code: "fspath_required", Message: "filesystem path is required"})
		return out
	case strings.IndexByte(p, 0) >= 0:
		out = append(out, Violation{Code: "fspath_null_byte", Message: "filesystem path contains a null byte"})
		return out
	case !strings.HasPrefix(p, "/"):
		out = append(out, Violation{Code: "fspath_relative", Message: "filesystem path must be absolute"})
		return out
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			out = append(out, Violation{Code: "fspath_traversal", Message: "filesystem path must not contain '..' traversal segments"})
			return out
		}
	}
	clean := pathpkg.Clean(p)
	if len(profile.AllowedBasePaths) > 0 {
		matched := false
		for _, raw := range profile.AllowedBasePaths {
			base, err := validateProfilePath(raw)
			if err != nil {
				out = append(out, Violation{Code: "fspath_profile_invalid_base", Message: err.Error()})
				return out
			}
			if base == "/" {
				matched = true
				break
			}
			if clean == base || strings.HasPrefix(clean, base+"/") {
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, Violation{Code: "fspath_outside_allowed_base", Message: fmt.Sprintf("path %q is outside allowed base paths", req.FSPath)})
		}
	}
	return out
}

func validateQuota(profile ComplianceProfile, req ProvisionRequest) []Violation {
	var out []Violation
	if req.QuotaBytes <= 0 {
		out = append(out, Violation{Code: "quota_nonpositive", Message: "quota bytes must be positive"})
	}
	if profile.MinQuotaBytes > 0 && req.QuotaBytes < profile.MinQuotaBytes {
		out = append(out, Violation{Code: "quota_below_minimum", Message: fmt.Sprintf("quota %d is below minimum %d", req.QuotaBytes, profile.MinQuotaBytes)})
	}
	if profile.MaxQuotaBytes > 0 && req.QuotaBytes > profile.MaxQuotaBytes {
		out = append(out, Violation{Code: "quota_above_maximum", Message: fmt.Sprintf("quota %d exceeds maximum %d", req.QuotaBytes, profile.MaxQuotaBytes)})
	}
	if req.CurrentTenantQuotaBytes < 0 {
		out = append(out, Violation{Code: "tenant_quota_negative", Message: "current tenant quota cannot be negative"})
	}
	if profile.MaxTenantAggregateQuotaBytes > 0 && req.QuotaBytes > 0 {
		if req.CurrentTenantQuotaBytes >= 0 && req.CurrentTenantQuotaBytes > math.MaxInt64-req.QuotaBytes {
			out = append(out, Violation{Code: "tenant_quota_overflow", Message: "tenant aggregate quota addition overflows int64"})
		} else if req.CurrentTenantQuotaBytes >= 0 && req.CurrentTenantQuotaBytes+req.QuotaBytes > profile.MaxTenantAggregateQuotaBytes {
			out = append(out, Violation{Code: "tenant_quota_aggregate_exceeded", Message: fmt.Sprintf("tenant aggregate quota %d exceeds maximum %d", req.CurrentTenantQuotaBytes+req.QuotaBytes, profile.MaxTenantAggregateQuotaBytes)})
		}
	}
	return out
}

func validateModeAndKeys(profile ComplianceProfile, req ProvisionRequest) []Violation {
	var out []Violation
	if req.DirectoryMode > 0o7777 {
		out = append(out, Violation{Code: "mode_invalid", Message: fmt.Sprintf("directory mode %#o is invalid", uint32(req.DirectoryMode))})
	}
	if profile.DisallowWorldWritableMode && req.DirectoryMode&0o002 != 0 {
		out = append(out, Violation{Code: "mode_world_writable", Message: fmt.Sprintf("directory mode %04o is world-writable", uint32(req.DirectoryMode))})
	}
	if profile.RequireDedicatedGrantKey && !req.DedicatedGrantKey {
		out = append(out, Violation{Code: "dedicated_grant_key_required", Message: "a dedicated grant key is required"})
	}
	return out
}

func canonicalProtocolSlice(protocols []string) []string {
	seen := make(map[string]struct{}, 3)
	for _, raw := range protocols {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		seen[p] = struct{}{}
	}
	if len(seen) == 0 {
		return nil
	}
	order := []string{"s3", "nfs", "smb"}
	out := make([]string, 0, len(seen))
	for _, p := range order {
		if _, ok := seen[p]; ok {
			out = append(out, p)
		}
	}
	for p := range seen {
		found := false
		for _, q := range order {
			if p == q {
				found = true
				break
			}
		}
		if !found {
			out = append(out, p)
		}
	}
	return out
}

func hasMultipleProtocols(protocols []string) bool {
	seen := make(map[string]struct{}, len(protocols))
	for _, p := range protocols {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		seen[p] = struct{}{}
	}
	return len(seen) > 1
}

func validateProtocolNames(protocols []string) []Violation {
	var out []Violation
	for _, raw := range protocols {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		switch p {
		case "s3", "nfs", "smb":
		default:
			out = append(out, Violation{Code: "protocol_unsupported", Message: fmt.Sprintf("unsupported protocol %q", raw)})
		}
	}
	return out
}

func validateProtocolAlignment(profile ComplianceProfile, req ProvisionRequest) []Violation {
	var out []Violation
	aligned := req.IdentityAligned
	if req.bindingActive {
		aligned = req.bindingIdentityOK
	}
	if profile.RequireDualProtocolAlignment && hasMultipleProtocols(req.Protocols) && !aligned {
		out = append(out, Violation{Code: "dual_protocol_identity_unaligned", Message: "dual-protocol datasets require aligned tenant identities"})
	}
	return out
}

func objectLockModeRank(mode ObjectLockMode) int {
	switch mode {
	case ObjectLockModeNone:
		return 0
	case ObjectLockModeGovernance:
		return 1
	case ObjectLockModeCompliance:
		return 2
	default:
		return -1
	}
}

func objectLockModeSupported(mode ObjectLockMode) bool {
	return mode == ObjectLockModeCompliance
}

// effectiveRetentionDays returns the enforced retention floor/default. A
// maximum ceiling is not an enforced retention period and never satisfies a
// WORM minimum.
func effectiveRetentionDays(spec ObjectLockSpec) int {
	if spec.DefaultDays > 0 {
		return spec.DefaultDays
	}
	if spec.MinRetentionDays > 0 {
		return spec.MinRetentionDays
	}
	return 0
}

func validateObjectLock(profile ComplianceProfile, lock ObjectLockSpec, caps ...BackendCapabilities) []Violation {
	backend := defaultBackendCapabilities()
	if len(caps) > 0 {
		backend = caps[0]
	}
	req := ProvisionRequest{
		Protocols:  []string{"s3"},
		Versioning: "Enabled",
		ObjectLock: lock,
	}
	if len(caps) > 0 {
		req.BackendCapabilities = &backend
	}
	return validateObjectLockForRequest(profile, req, backend)
}

func validateObjectLockForRequest(profile ComplianceProfile, req ProvisionRequest, caps BackendCapabilities) []Violation {
	var out []Violation
	lock := req.ObjectLock
	required := profile.ObjectLock

	if required.Enabled && required.Mode != ObjectLockModeCompliance {
		out = append(out, Violation{Code: "profile_object_lock_unsupported", Message: fmt.Sprintf("profile object lock mode %q is unsupported; only COMPLIANCE is supported", required.Mode)})
	}
	if lock.Mode != "" && !objectLockModeSupported(lock.Mode) {
		if required.Enabled && required.Mode == ObjectLockModeCompliance && lock.Enabled &&
			objectLockModeRank(lock.Mode) >= 0 && objectLockModeRank(lock.Mode) < objectLockModeRank(required.Mode) {
			out = append(out, Violation{Code: "object_lock_downgraded", Message: fmt.Sprintf("object lock mode %q is weaker than required %q", lock.Mode, required.Mode)})
		}
		out = append(out, Violation{Code: "object_lock_mode_unsupported", Message: fmt.Sprintf("object lock mode %q is unsupported; Qumulo Object Lock supports COMPLIANCE only", lock.Mode)})
	}
	if lock.MinRetentionDays < 0 || lock.MaxRetentionDays < 0 || lock.DefaultDays < 0 {
		out = append(out, Violation{Code: "object_lock_invalid_retention", Message: "object lock retention days cannot be negative"})
	}
	if lock.MinRetentionDays > 0 && lock.MaxRetentionDays > 0 && lock.MinRetentionDays > lock.MaxRetentionDays {
		out = append(out, Violation{Code: "object_lock_invalid_retention_range", Message: "object lock minimum retention exceeds maximum retention"})
	}
	if lock.DefaultDays > 0 && lock.MinRetentionDays > 0 && lock.DefaultDays < lock.MinRetentionDays {
		out = append(out, Violation{Code: "object_lock_invalid_retention_range", Message: "object lock default retention is below minimum retention"})
	}
	if lock.DefaultDays > 0 && lock.MaxRetentionDays > 0 && lock.DefaultDays > lock.MaxRetentionDays {
		out = append(out, Violation{Code: "object_lock_invalid_retention_range", Message: "object lock default retention exceeds maximum retention"})
	}
	if lock.Enabled && lock.LegalHoldActive && !lock.LegalHoldAllowed {
		out = append(out, Violation{Code: "object_lock_legal_hold_not_allowed", Message: "legal hold is not allowed for this object lock class"})
	}

	if required.Enabled {
		if !lock.Enabled {
			out = append(out, Violation{Code: "object_lock_required", Message: "object lock/protection must be enabled"})
			return out
		}
		if lock.Mode == "" || objectLockModeRank(lock.Mode) < 0 {
			out = append(out, Violation{Code: "object_lock_invalid_mode", Message: fmt.Sprintf("invalid object lock mode %q", lock.Mode)})
		}
		if lock.DefaultDays <= 0 && lock.MinRetentionDays <= 0 {
			out = append(out, Violation{Code: "object_lock_default_required", Message: "object lock requires an enforced default retention or mandatory per-write minimum"})
		}
		pmin := required.MinRetentionDays
		pmax := required.MaxRetentionDays
		if pmin > 0 || pmax > 0 || required.DefaultDays > 0 {
			fields := []struct {
				name string
				days int
			}{
				{"min_retention_days", lock.MinRetentionDays},
				{"max_retention_days", lock.MaxRetentionDays},
				{"default_days", lock.DefaultDays},
			}
			for _, f := range fields {
				if f.days <= 0 {
					continue
				}
				if pmin > 0 && f.days < pmin {
					out = append(out, Violation{Code: "object_lock_retention_below_minimum", Message: fmt.Sprintf("%s %d is below profile minimum %d", f.name, f.days, pmin)})
				}
				if pmax > 0 && f.days > pmax {
					out = append(out, Violation{Code: "object_lock_retention_above_maximum", Message: fmt.Sprintf("%s %d exceeds profile maximum %d", f.name, f.days, pmax)})
				}
				if required.DefaultDays > 0 && f.days < required.DefaultDays {
					out = append(out, Violation{Code: "object_lock_retention_below_minimum", Message: fmt.Sprintf("%s %d is below profile default %d", f.name, f.days, required.DefaultDays)})
				}
			}
		}
	} else if lock.Enabled {
		if lock.DefaultDays <= 0 && lock.MinRetentionDays <= 0 {
			out = append(out, Violation{Code: "object_lock_default_required", Message: "enabled object lock requires an enforced default retention or mandatory per-write minimum"})
		}
	}

	if lock.Enabled || required.Enabled {
		if !caps.ObjectLock {
			out = append(out, Violation{Code: "object_lock_backend_unsupported", Message: "backend does not support Object Lock"})
		}
		if !caps.Versioning {
			out = append(out, Violation{Code: "object_lock_versioning_unsupported", Message: "backend does not support bucket versioning required for Object Lock"})
		}
		if !caps.ComplianceRetention {
			out = append(out, Violation{Code: "object_lock_retention_unsupported", Message: "backend cannot enforce COMPLIANCE retention"})
		}
		if (lock.LegalHoldAllowed || lock.LegalHoldActive || required.LegalHoldAllowed || required.LegalHoldActive) && !caps.LegalHold {
			out = append(out, Violation{Code: "object_lock_legal_hold_unsupported", Message: "backend cannot enforce legal hold"})
		}
		protocols := canonicalProtocolSlice(req.Protocols)
		hasS3 := false
		hasRWX := false
		for _, p := range protocols {
			switch p {
			case "s3":
				hasS3 = true
			case "nfs", "smb":
				hasRWX = true
			}
		}
		if hasRWX && !caps.FilesystemRetention {
			out = append(out, Violation{Code: "object_lock_rwx_unsupported", Message: "writable NFS/SMB ingestion cannot enforce S3 Object Lock retention"})
		}
		if !hasS3 && !(hasRWX && caps.FilesystemRetention) {
			out = append(out, Violation{Code: "object_lock_requires_s3", Message: "Object Lock requires an S3 ingestion path with enforced retention"})
		}
		if req.bindingActive {
			out = append(out, Violation{Code: "object_lock_dataset_unsupported", Message: "dataset binding spec/backend cannot carry or verify retention, legal hold, or versioning"})
		}
		if req.Versioning != "" && !strings.EqualFold(strings.TrimSpace(req.Versioning), "Enabled") {
			out = append(out, Violation{Code: "object_lock_versioning_required", Message: fmt.Sprintf("versioning %q cannot support Object Lock; versioning must be Enabled", req.Versioning)})
		}
	}
	return out
}

func validateProvision(profile ComplianceProfile, req ProvisionRequest) []Violation {
	var out []Violation
	out = append(out, req.bindingViolations...)
	if req.bindingActive {
		bindingViolations, _ := validateBindingIdentity(req)
		out = append(out, bindingViolations...)
	}
	out = append(out, validateAuthenticatedProvision(req)...)
	if req.Namespace == "" {
		out = append(out, Violation{Code: "namespace_required", Message: "namespace is required"})
	}
	out = append(out, validateProtocolNames(req.Protocols)...)
	out = append(out, validateTLS(profile, req)...)
	out = append(out, validateFSPath(profile, req)...)
	out = append(out, validateQuota(profile, req)...)
	out = append(out, validateModeAndKeys(profile, req)...)
	out = append(out, validateProtocolAlignment(profile, req)...)
	caps := defaultBackendCapabilities()
	if req.resolvedCapabilities != nil {
		caps = *req.resolvedCapabilities
	} else if req.BackendCapabilities != nil {
		caps = intersectBackendCapabilities(caps, *req.BackendCapabilities)
	}
	out = append(out, validateObjectLockForRequest(profile, req, caps)...)
	return out
}

func protocolLabel(protocols []string) string {
	seen := canonicalProtocolSlice(protocols)
	switch len(seen) {
	case 0:
		return "admin"
	case 1:
		return seen[0]
	default:
		return "dual"
	}
}

func protocolSetMetadata(protocols []string) string {
	return strings.Join(canonicalProtocolSlice(protocols), ",")
}

func violationsReason(violations []Violation) string {
	if len(violations) == 0 {
		return ""
	}
	parts := make([]string, 0, len(violations))
	for _, v := range violations {
		if v.Code != "" {
			parts = append(parts, v.Code)
		} else {
			parts = append(parts, v.Message)
		}
	}
	return strings.Join(parts, ",")
}

func provisionActor(req ProvisionRequest) string {
	if strings.TrimSpace(req.Actor) != "" {
		return req.Actor
	}
	return "provisioner"
}

func (e *GuardrailEngine) emitProvisionAudit(ctx context.Context, audit *AuditLogger, profile *ComplianceProfile, req ProvisionRequest, decision Decision, revision uint64) error {
	if audit == nil {
		return nil
	}
	outcome := AuditOutcomeDeny
	if decision.Allowed {
		outcome = AuditOutcomeAllow
	}
	meta := map[string]string{
		"quota_bytes":              strconv.FormatInt(req.QuotaBytes, 10),
		"current_tenant_quota":     strconv.FormatInt(req.CurrentTenantQuotaBytes, 10),
		"tls_version":              req.TLSVersion,
		"insecure_skip_verify":     strconv.FormatBool(req.InsecureSkipVerify),
		"dedicated_grant_key":      strconv.FormatBool(req.DedicatedGrantKey),
		"identity_aligned":         strconv.FormatBool(req.IdentityAligned),
		"directory_mode":           fmt.Sprintf("%04o", uint32(req.DirectoryMode)),
		"object_lock_enabled":      strconv.FormatBool(req.ObjectLock.Enabled),
		"object_lock_mode":         string(req.ObjectLock.Mode),
		"object_lock_default_days": strconv.Itoa(req.ObjectLock.DefaultDays),
		"object_lock_verified":     strconv.FormatBool(req.ObjectLockVerified),
		"protocols":                protocolSetMetadata(req.Protocols),
		"policy_revision":          strconv.FormatUint(revision, 10),
		"phase":                    "decision",
	}
	if req.DatasetID != "" {
		meta["dataset_id"] = req.DatasetID
	}
	if req.Versioning != "" {
		meta["versioning"] = req.Versioning
	}
	if profile != nil {
		meta["profile"] = profile.Name
	}
	event := AuditEvent{
		Timestamp: e.trustedNow(),
		Actor:     provisionActor(req),
		Namespace: req.Namespace,
		Action:    "provision",
		Resource:  req.FSPath,
		Protocol:  protocolLabel(req.Protocols),
		Outcome:   outcome,
		Reason:    violationsReason(decision.Violations),
		Metadata:  meta,
	}
	if decision.OperationID != "" {
		event.EventID = decision.OperationID
	}
	return audit.Emit(ctx, event)
}

func mergeAuthenticatedContext(ctx context.Context, req ProvisionRequest) ProvisionRequest {
	req = cloneProvisionRequest(req)
	if auth, ok := AuthenticatedTenantFromContext(ctx); ok {
		if req.AuthenticatedIdentity == nil {
			id := cloneTenantIdentity(auth.Identity)
			req.AuthenticatedIdentity = &id
		}
		if req.AuthNamespace == "" {
			req.AuthNamespace = auth.Namespace
			if req.AuthNamespace == "" {
				req.AuthNamespace = auth.Identity.Namespace
			}
		}
		if req.AuthenticatedNamespaceUID == "" {
			req.AuthenticatedNamespaceUID = auth.NamespaceUID
		}
		if req.NamespaceUID == "" {
			req.NamespaceUID = auth.NamespaceUID
		}
		if req.CorePrincipal == "" {
			req.CorePrincipal = auth.CorePrincipal
		}
		if req.LiveProtocolRoots == nil && auth.LiveProtocolRoots != nil {
			req.LiveProtocolRoots = make(map[string]string, len(auth.LiveProtocolRoots))
			for k, v := range auth.LiveProtocolRoots {
				req.LiveProtocolRoots[k] = v
			}
		}
	}
	return req
}

func cloneProvisionRequest(req ProvisionRequest) ProvisionRequest {
	out := req
	if req.Protocols != nil {
		out.Protocols = append([]string(nil), req.Protocols...)
	}
	if req.AuthenticatedIdentity != nil {
		id := cloneTenantIdentity(*req.AuthenticatedIdentity)
		out.AuthenticatedIdentity = &id
	}
	if req.LiveProtocolRoots != nil {
		out.LiveProtocolRoots = make(map[string]string, len(req.LiveProtocolRoots))
		for k, v := range req.LiveProtocolRoots {
			out.LiveProtocolRoots[k] = v
		}
	}
	if req.BackendCapabilities != nil {
		caps := *req.BackendCapabilities
		out.BackendCapabilities = &caps
	}
	if req.resolvedCapabilities != nil {
		caps := *req.resolvedCapabilities
		out.resolvedCapabilities = &caps
	}
	if req.normalizedBinding != nil {
		b := cloneDatasetBinding(*req.normalizedBinding)
		out.normalizedBinding = &b
	}
	if req.bindingViolations != nil {
		out.bindingViolations = append([]Violation(nil), req.bindingViolations...)
	}
	return out
}

func reservationTenant(req ProvisionRequest) string {
	if req.AuthNamespace != "" {
		return req.AuthNamespace
	}
	if req.AuthenticatedIdentity != nil && req.AuthenticatedIdentity.Namespace != "" {
		return req.AuthenticatedIdentity.Namespace
	}
	return req.Namespace
}

func reservationDataset(req ProvisionRequest) string {
	if req.DatasetID != "" {
		return req.DatasetID
	}
	if req.FSPath == "" {
		return ""
	}
	if clean := pathpkg.Clean(req.FSPath); strings.HasPrefix(req.FSPath, "/") {
		return clean
	}
	return req.FSPath
}

func (e *GuardrailEngine) reserveQuota(profile ComplianceProfile, req ProvisionRequest) ([]Violation, func()) {
	if e == nil {
		return nil, func() {}
	}
	tenant := reservationTenant(req)
	dataset := reservationDataset(req)
	if tenant == "" || dataset == "" {
		return nil, func() {}
	}
	e.quotaMu.Lock()
	if e.reservations == nil {
		e.reservations = make(map[string]map[string]int64)
	}
	tenantRes := e.reservations[tenant]
	if tenantRes == nil {
		tenantRes = make(map[string]int64)
		e.reservations[tenant] = tenantRes
	}
	var out []Violation
	if profile.MaxTenantAggregateQuotaBytes > 0 && req.QuotaBytes > 0 && req.CurrentTenantQuotaBytes >= 0 {
		other := int64(0)
		overflow := false
		for ds, bytes := range tenantRes {
			if ds == dataset {
				continue
			}
			if bytes > math.MaxInt64-other {
				overflow = true
				break
			}
			other += bytes
		}
		total := req.CurrentTenantQuotaBytes
		if !overflow && other > math.MaxInt64-total {
			overflow = true
		} else if !overflow {
			total += other
		}
		if overflow || total > math.MaxInt64-req.QuotaBytes {
			out = append(out, Violation{Code: "tenant_quota_overflow", Message: "tenant aggregate quota addition overflows int64"})
		} else if total+req.QuotaBytes > profile.MaxTenantAggregateQuotaBytes {
			out = append(out, Violation{Code: "tenant_quota_aggregate_exceeded", Message: fmt.Sprintf("tenant aggregate quota %d exceeds maximum %d", total+req.QuotaBytes, profile.MaxTenantAggregateQuotaBytes)})
		}
	}
	if len(out) > 0 {
		e.quotaMu.Unlock()
		return out, func() {}
	}
	previous, hadPrevious := tenantRes[dataset]
	oldReservation := previous
	tenantRes[dataset] = req.QuotaBytes
	e.quotaMu.Unlock()
	undo := func() {
		e.quotaMu.Lock()
		defer e.quotaMu.Unlock()
		tr := e.reservations[tenant]
		if tr == nil {
			return
		}
		if hadPrevious {
			tr[dataset] = oldReservation
		} else {
			delete(tr, dataset)
		}
	}
	return nil, undo
}

// PendingQuotaBytes returns the sum of active quota reservations for tenant.
func (e *GuardrailEngine) PendingQuotaBytes(tenant string) int64 {
	if e == nil {
		return 0
	}
	e.quotaMu.Lock()
	defer e.quotaMu.Unlock()
	var total int64
	for _, bytes := range e.reservations[tenant] {
		total += bytes
	}
	return total
}

// ReservationFor returns the active reservation for tenant/dataset.
func (e *GuardrailEngine) ReservationFor(tenant, dataset string) (int64, bool) {
	if e == nil {
		return 0, false
	}
	e.quotaMu.Lock()
	defer e.quotaMu.Unlock()
	tr := e.reservations[tenant]
	if tr == nil {
		return 0, false
	}
	v, ok := tr[dataset]
	return v, ok
}

// ReleaseQuotaReservation reconciles and removes a reservation after
// provisioning fails, is rolled back, or is committed to durable usage.
func (e *GuardrailEngine) ReleaseQuotaReservation(tenant, dataset string) bool {
	if e == nil {
		return false
	}
	e.quotaMu.Lock()
	defer e.quotaMu.Unlock()
	tr := e.reservations[tenant]
	if tr == nil {
		return false
	}
	if _, ok := tr[dataset]; !ok {
		return false
	}
	delete(tr, dataset)
	if len(tr) == 0 {
		delete(e.reservations, tenant)
	}
	return true
}

// CommitQuotaReservation reconciles a reservation after provisioning
// succeeded and the caller's durable usage now includes the new quota.
func (e *GuardrailEngine) CommitQuotaReservation(tenant, dataset string) bool {
	return e.ReleaseQuotaReservation(tenant, dataset)
}

// EvaluateProvision evaluates all guardrails for a tenant provisioning
// request. Unbound namespaces without a default profile fail closed. Allowed
// decisions atomically reserve tenant aggregate quota for the authenticated
// tenant and dataset before returning.
func (e *GuardrailEngine) EvaluateProvision(ctx context.Context, req ProvisionRequest) Decision {
	req = mergeAuthenticatedContext(ctx, req)
	profile, _, found, revision, engineCaps := e.resolveSnapshot(reservationTenant(req))
	opID := req.DatasetID
	if opID != "" {
		opID = opID + ":" + strconv.FormatUint(revision, 10) + ":" + newAuditEventID(revision)
	} else {
		opID = newAuditEventID(revision)
	}
	caps := engineCaps
	if req.BackendCapabilities != nil {
		// A request may narrow but never widen the probed capabilities.
		caps = intersectBackendCapabilities(engineCaps, *req.BackendCapabilities)
	}
	req.resolvedCapabilities = &caps
	req.bindingIdentityOK = false
	if req.bindingActive && req.normalizedBinding != nil {
		_, req.bindingIdentityOK = validateBindingIdentity(req)
	}

	var decision Decision
	decision.OperationID = opID
	decision.PolicyRevision = revision
	if !found {
		decision = Decision{
			Allowed: false,
			Violations: []Violation{{
				Code:    "profile_unbound",
				Message: fmt.Sprintf("namespace %q has no bound compliance profile", reservationTenant(req)),
			}},
			OperationID:    opID,
			PolicyRevision: revision,
		}
		audit := e.auditLogger()
		if audit != nil {
			if err := e.emitProvisionAudit(ctx, audit, nil, req, decision, revision); err != nil {
				decision.Violations = append(decision.Violations, Violation{Code: "audit_emit_failed", Message: err.Error()})
			}
		}
		return decision
	}

	violations := validateProvision(profile, req)
	var undoReservation func() = func() {}
	reserved := false
	if len(violations) == 0 {
		extra, undo := e.reserveQuota(profile, req)
		violations = append(violations, extra...)
		if len(violations) == 0 {
			undoReservation = undo
			reserved = true
		}
	}
	decision = Decision{Allowed: len(violations) == 0, Violations: violations, OperationID: opID, PolicyRevision: revision}

	audit := e.auditLogger()
	requireAudit := profile.RequireSignedAudit || profile.AuditFailClosed
	if requireAudit {
		if audit == nil {
			decision.Allowed = false
			decision.Violations = append(decision.Violations, Violation{Code: "audit_required", Message: "compliance profile requires signed audit but no audit logger is attached"})
		} else if err := audit.Ready(); err != nil {
			decision.Allowed = false
			decision.Violations = append(decision.Violations, Violation{Code: "audit_unavailable", Message: fmt.Sprintf("signed audit logger is not ready: %v", err)})
		}
	}
	if audit != nil {
		if err := e.emitProvisionAudit(ctx, audit, &profile, req, decision, revision); err != nil && requireAudit {
			decision.Allowed = false
			decision.Violations = append(decision.Violations, Violation{
				Code:    "audit_emit_failed",
				Message: fmt.Sprintf("audit emission failed under fail-closed profile: %v", err),
			})
		}
	}
	if !decision.Allowed && reserved {
		undoReservation()
	}
	return decision
}

// RecordProvisionOutcome audits the actual outcome of a previously authorized
// provision operation, carrying the same operation id and policy revision.
func (e *GuardrailEngine) RecordProvisionOutcome(ctx context.Context, decision Decision, req ProvisionRequest, opErr error) error {
	protocol := protocolLabel(req.Protocols)
	return e.RecordMutationOutcome(ctx, MutationAuthorization{
		Allowed:        decision.Allowed,
		OperationID:    decision.OperationID,
		PolicyRevision: decision.PolicyRevision,
	}, req.Namespace, provisionActor(req), "provision", req.FSPath, protocol, opErr)
}

// RecordMutationOutcome emits a signed outcome event for an authorized or
// denied mutation. If the tenant's profile requires signed audit, a missing
// logger or failed append returns an error.
func (e *GuardrailEngine) RecordMutationOutcome(ctx context.Context, auth MutationAuthorization, tenant, actor, action, resource, protocol string, opErr error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	profile, profileName, found := e.resolveProfile(tenant)
	if tenant == "" {
		if ctxAuth, ok := AuthenticatedTenantFromContext(ctx); ok && ctxAuth.Namespace != "" {
			tenant = ctxAuth.Namespace
			profile, profileName, found = e.resolveProfile(tenant)
		}
	}
	requireAudit := found && (profile.RequireSignedAudit || profile.AuditFailClosed)
	audit := e.auditLogger()
	if requireAudit {
		if audit == nil {
			return denyf("signed audit is required for tenant %q", tenant)
		}
		if err := audit.Ready(); err != nil {
			return denyf("signed audit is not ready: %v", err)
		}
	}
	if audit == nil {
		return nil
	}
	outcome := AuditOutcomeAllow
	reason := ""
	if opErr != nil {
		outcome = AuditOutcomeError
		reason = opErr.Error()
		if errors.Is(opErr, ErrGuardrailDenied) {
			outcome = AuditOutcomeDeny
		}
	}
	if protocol == "" {
		protocol = "admin"
	}
	if actor == "" {
		actor = "system"
	}
	eventID := auth.OperationID
	if eventID == "" {
		eventID = newAuditEventID(e.Revision())
	}
	eventID += ":outcome"
	meta := map[string]string{
		"phase":           "outcome",
		"policy_revision": strconv.FormatUint(auth.PolicyRevision, 10),
		"operation_id":    auth.OperationID,
	}
	if found {
		meta["profile"] = profileName
	}
	emitErr := audit.Emit(ctx, AuditEvent{
		EventID:   eventID,
		Timestamp: e.trustedNow(),
		Actor:     actor,
		Namespace: tenant,
		Action:    action,
		Resource:  resource,
		Protocol:  protocol,
		Outcome:   outcome,
		Reason:    reason,
		Metadata:  meta,
	})
	if emitErr != nil {
		if requireAudit {
			return fmt.Errorf("audit outcome emission failed under fail-closed profile: %w", emitErr)
		}
		return emitErr
	}
	return nil
}

// CanonicalCorePrincipal returns the canonical Qumulo Core principal string
// for an immutable AuthID.
func CanonicalCorePrincipal(authID string) string {
	return "auth_id:" + authID
}

func validateDatasetID(id string) error {
	if id == "" {
		return fmt.Errorf("dataset id is empty")
	}
	if len(id) > 253 {
		return fmt.Errorf("dataset id too long")
	}
	if id == "." || id == ".." || strings.Contains(id, "..") && strings.ContainsAny(id, "/\\") {
		return fmt.Errorf("invalid dataset id %q", id)
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return fmt.Errorf("invalid character %q in dataset id", r)
	}
	return nil
}

func canonicalBindingPath(p string) (string, error) {
	if p == "" {
		return "", fmt.Errorf("path is empty")
	}
	if strings.IndexByte(p, 0) >= 0 {
		return "", fmt.Errorf("path contains NUL byte")
	}
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("path %q must be absolute", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path %q contains .. traversal", p)
		}
	}
	clean := pathpkg.Clean(p)
	if clean == "." || !strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("path %q is not canonical", p)
	}
	return clean, nil
}

func normalizeBindingMode(m string) (string, uint32, error) {
	m = strings.TrimSpace(m)
	if strings.HasPrefix(m, "0o") || strings.HasPrefix(m, "0O") {
		m = m[2:]
	}
	if m == "" {
		m = "0770"
	}
	v, err := strconv.ParseUint(m, 8, 32)
	if err != nil || v > 0o7777 {
		return "", 0, fmt.Errorf("invalid file mode %q", m)
	}
	return fmt.Sprintf("%04o", v), uint32(v), nil
}

func normalizeBindingProtocols(in []string) ([]string, error) {
	seen := make(map[string]bool, 3)
	for _, raw := range in {
		p := strings.ToLower(strings.TrimSpace(raw))
		switch p {
		case "s3", "nfs", "smb":
			seen[p] = true
		default:
			return nil, fmt.Errorf("unsupported protocol %q", raw)
		}
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("at least one protocol is required")
	}
	order := []string{"s3", "nfs", "smb"}
	out := make([]string, 0, len(seen))
	for _, p := range order {
		if seen[p] {
			out = append(out, p)
		}
	}
	return out, nil
}

func validateBindingObjectName(kind, name string) error {
	if name == "" {
		return fmt.Errorf("%s is empty", kind)
	}
	if len(name) > 255 {
		return fmt.Errorf("%s too long", kind)
	}
	if name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return fmt.Errorf("invalid %s %q", kind, name)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s %q contains control characters", kind, name)
		}
	}
	return nil
}

// NormalizeDatasetBindingSpec validates and canonicalizes a binding spec with
// the same normalization rules the dataset binder consumes. The returned
// value owns its slice data and is immutable with respect to the input.
func NormalizeDatasetBindingSpec(spec DatasetBindingSpec) (DatasetBindingSpec, error) {
	norm := spec
	if err := validateDatasetID(spec.DatasetID); err != nil {
		return norm, err
	}
	fsPath, err := canonicalBindingPath(spec.FSPath)
	if err != nil {
		return norm, err
	}
	norm.FSPath = fsPath
	protocols, err := normalizeBindingProtocols(spec.Protocols)
	if err != nil {
		return norm, err
	}
	norm.Protocols = protocols
	if spec.QuotaBytes <= 0 {
		return norm, fmt.Errorf("quota bytes must be positive")
	}
	if spec.Identity.UID == 0 || spec.Identity.GID == 0 {
		return norm, fmt.Errorf("root uid/gid is not allowed (uid=%d gid=%d)", spec.Identity.UID, spec.Identity.GID)
	}
	mode, _, err := normalizeBindingMode(spec.Identity.DefaultMode)
	if err != nil {
		return norm, err
	}
	norm.Identity.DefaultMode = mode
	accessMode, err := NormalizeMode(spec.AccessMode)
	if err != nil {
		return norm, err
	}
	if actions, err := ActionsFor(accessMode); err != nil || len(actions) == 0 {
		return norm, fmt.Errorf("cannot derive S3 actions for access mode %q", spec.AccessMode)
	}
	norm.AccessMode = accessMode
	has := make(map[string]bool, len(protocols))
	for _, p := range protocols {
		has[p] = true
	}
	if has["s3"] {
		if err := validateBindingObjectName("bucket name", spec.BucketName); err != nil {
			return norm, err
		}
		norm.BucketName = spec.BucketName
	} else {
		norm.BucketName = ""
	}
	if has["nfs"] {
		if spec.NFSExportPath == "" {
			return norm, fmt.Errorf("nfs export path is required for nfs")
		}
		exportPath, err := canonicalBindingPath(spec.NFSExportPath)
		if err != nil {
			return norm, fmt.Errorf("invalid nfs export path: %v", err)
		}
		norm.NFSExportPath = exportPath
	} else {
		norm.NFSExportPath = ""
	}
	if has["smb"] {
		if err := validateBindingObjectName("smb share name", spec.SMBShareName); err != nil {
			return norm, err
		}
		norm.SMBShareName = spec.SMBShareName
	} else {
		norm.SMBShareName = ""
	}
	if has["s3"] && (has["nfs"] || has["smb"]) {
		if strings.TrimSpace(spec.Identity.AuthID) == "" {
			return norm, fmt.Errorf("dual-protocol bindings require a non-empty identity auth_id")
		}
	}
	return cloneDatasetBinding(norm), nil
}

func cloneDatasetBinding(spec DatasetBindingSpec) DatasetBindingSpec {
	out := spec
	out.Protocols = append([]string(nil), spec.Protocols...)
	return out
}

func validateAuthenticatedProvision(req ProvisionRequest) []Violation {
	var out []Violation
	if req.AuthenticatedIdentity != nil {
		auth := *req.AuthenticatedIdentity
		if auth.Namespace != "" && req.Namespace != "" && auth.Namespace != req.Namespace {
			out = append(out, Violation{Code: "identity_namespace_mismatch", Message: fmt.Sprintf("authenticated identity namespace %q does not match request namespace %q", auth.Namespace, req.Namespace)})
		}
		if req.AuthNamespace != "" && req.Namespace != "" && req.AuthNamespace != req.Namespace {
			out = append(out, Violation{Code: "identity_namespace_mismatch", Message: fmt.Sprintf("authenticated namespace %q does not match request namespace %q", req.AuthNamespace, req.Namespace)})
		}
		if req.NamespaceUID != "" && req.AuthenticatedNamespaceUID != "" && req.NamespaceUID != req.AuthenticatedNamespaceUID {
			out = append(out, Violation{Code: "identity_namespace_uid_mismatch", Message: "namespace UID does not match authenticated namespace state"})
		}
		if req.CorePrincipal != "" && auth.AuthID != "" && req.CorePrincipal != CanonicalCorePrincipal(auth.AuthID) {
			out = append(out, Violation{Code: "identity_core_principal_mismatch", Message: fmt.Sprintf("core principal %q is not canonical for auth id %q", req.CorePrincipal, auth.AuthID)})
		}
	}
	if req.AuthNamespace != "" && req.Namespace != "" && req.AuthNamespace != req.Namespace {
		out = append(out, Violation{Code: "identity_namespace_mismatch", Message: fmt.Sprintf("authenticated namespace %q does not match request namespace %q", req.AuthNamespace, req.Namespace)})
	}
	return out
}

func validateBindingIdentity(req ProvisionRequest) ([]Violation, bool) {
	var out []Violation
	if req.normalizedBinding == nil {
		out = append(out, Violation{Code: "dataset_binding_invalid", Message: "dataset binding was not normalized"})
		return out, false
	}
	binding := *req.normalizedBinding
	authPresent := req.AuthenticatedIdentity != nil || req.AuthNamespace != "" || req.AuthenticatedNamespaceUID != ""
	if !authPresent {
		out = append(out, Violation{Code: "dataset_identity_unverified", Message: "dataset binding requires authenticated tenant identity state"})
		return out, false
	}
	authNamespace := req.AuthNamespace
	if authNamespace == "" && req.AuthenticatedIdentity != nil {
		authNamespace = req.AuthenticatedIdentity.Namespace
	}
	if authNamespace == "" || authNamespace != binding.Identity.Namespace {
		out = append(out, Violation{Code: "dataset_namespace_mismatch", Message: fmt.Sprintf("authenticated namespace %q does not match binding identity namespace %q", authNamespace, binding.Identity.Namespace)})
	}
	if req.Namespace != binding.Identity.Namespace {
		out = append(out, Violation{Code: "dataset_namespace_mismatch", Message: fmt.Sprintf("request namespace %q does not match binding identity namespace %q", req.Namespace, binding.Identity.Namespace)})
	}
	identityOK := true
	if req.AuthenticatedIdentity == nil {
		out = append(out, Violation{Code: "dataset_identity_unverified", Message: "dataset binding requires authenticated canonical identity"})
		identityOK = false
	} else {
		auth := *req.AuthenticatedIdentity
		if auth.Namespace == "" {
			auth.Namespace = authNamespace
		}
		want := binding.Identity
		authMode, _, modeErr := normalizeBindingMode(auth.DefaultMode)
		if auth.Namespace != want.Namespace ||
			auth.AuthID != want.AuthID ||
			auth.UID != want.UID ||
			auth.GID != want.GID ||
			modeErr != nil || authMode != want.DefaultMode {
			out = append(out, Violation{Code: "dataset_identity_mismatch", Message: "authenticated tenant identity does not match the normalized dataset binding identity"})
			identityOK = false
		}
	}
	if req.NamespaceUID != "" {
		if req.AuthenticatedNamespaceUID == "" || req.NamespaceUID != req.AuthenticatedNamespaceUID {
			out = append(out, Violation{Code: "dataset_namespace_uid_mismatch", Message: "namespace UID does not match authenticated namespace state"})
			identityOK = false
		}
	}
	if req.AuthenticatedNamespaceUID != "" && req.NamespaceUID != "" && req.AuthenticatedNamespaceUID != req.NamespaceUID {
		out = append(out, Violation{Code: "dataset_namespace_uid_mismatch", Message: "namespace UID mismatch between request and authenticated state"})
		identityOK = false
	}
	expectedPrincipal := CanonicalCorePrincipal(binding.Identity.AuthID)
	if binding.Identity.AuthID == "" || req.CorePrincipal == "" {
		out = append(out, Violation{Code: "dataset_core_principal_missing", Message: "canonical Core principal is required to verify dataset alignment"})
		identityOK = false
	} else if req.CorePrincipal != expectedPrincipal {
		out = append(out, Violation{Code: "dataset_core_principal_mismatch", Message: fmt.Sprintf("Core principal %q does not match canonical %q", req.CorePrincipal, expectedPrincipal)})
		identityOK = false
	}
	rootsOK := len(req.LiveProtocolRoots) > 0
	for _, proto := range binding.Protocols {
		root, ok := req.LiveProtocolRoots[proto]
		if !ok || root == "" {
			out = append(out, Violation{Code: "dataset_protocol_root_missing", Message: fmt.Sprintf("live protocol root for %q is missing", proto)})
			rootsOK = false
			continue
		}
		clean, err := canonicalBindingPath(root)
		if err != nil || clean != binding.FSPath {
			out = append(out, Violation{Code: "dataset_protocol_root_mismatch", Message: fmt.Sprintf("live %s root %q does not match dataset path %q", proto, root, binding.FSPath)})
			rootsOK = false
		}
	}
	aligned := len(out) == 0 && identityOK && rootsOK
	return out, aligned
}

// RequestFromDatasetBinding overlays a normalized, immutable DatasetBindingSpec
// onto a base provisioning request. Conflicts between the base namespace and
// the binding identity are recorded as denials rather than silently retaining
// one tenant's request under another tenant's profile.
func RequestFromDatasetBinding(binding DatasetBindingSpec, base ProvisionRequest) ProvisionRequest {
	req := cloneProvisionRequest(base)
	req.bindingViolations = nil
	req.bindingActive = true
	req.normalizedBinding = nil
	req.bindingIdentityOK = false
	req.IdentityAligned = false

	if base.Namespace != "" && binding.Identity.Namespace != "" && base.Namespace != binding.Identity.Namespace {
		req.bindingViolations = append(req.bindingViolations, Violation{
			Code:    "dataset_namespace_mismatch",
			Message: fmt.Sprintf("base request namespace %q disagrees with binding identity namespace %q", base.Namespace, binding.Identity.Namespace),
		})
	}
	if binding.Identity.Namespace == "" {
		req.bindingViolations = append(req.bindingViolations, Violation{
			Code:    "dataset_binding_invalid",
			Message: "dataset binding identity requires a namespace",
		})
	}
	req.Namespace = binding.Identity.Namespace

	norm, err := NormalizeDatasetBindingSpec(binding)
	if err != nil {
		req.bindingViolations = append(req.bindingViolations, Violation{
			Code:    "dataset_binding_invalid",
			Message: err.Error(),
		})
		// Do not allow base fields to fill in a malformed binding.
		req.FSPath = ""
		req.QuotaBytes = 0
		req.Protocols = nil
		req.DirectoryMode = 0
		req.DatasetID = ""
		req.AccessMode = ""
		return req
	}
	req.bindingViolations = append(req.bindingViolations, base.bindingViolations...)
	bindingCopy := cloneDatasetBinding(norm)
	req.normalizedBinding = &bindingCopy
	req.DatasetID = norm.DatasetID
	req.FSPath = norm.FSPath
	req.QuotaBytes = norm.QuotaBytes
	req.Protocols = append([]string(nil), norm.Protocols...)
	req.AccessMode = norm.AccessMode
	if parsed, err := strconv.ParseUint(strings.TrimPrefix(norm.Identity.DefaultMode, "0o"), 8, 32); err == nil {
		req.DirectoryMode = os.FileMode(parsed)
	}
	return req
}

// EvaluateDatasetBinding evaluates a dual-protocol DatasetBindingSpec using
// the guardrails of the namespace resolved from the binding identity.
func (e *GuardrailEngine) EvaluateDatasetBinding(ctx context.Context, binding DatasetBindingSpec, base ProvisionRequest) Decision {
	return e.EvaluateProvision(ctx, RequestFromDatasetBinding(binding, base))
}

func retentionShortened(current, proposed ObjectLockSpec) bool {
	curEff := effectiveRetentionDays(current)
	propEff := effectiveRetentionDays(proposed)
	if propEff < curEff {
		return true
	}
	if current.MinRetentionDays > 0 && (proposed.MinRetentionDays <= 0 || proposed.MinRetentionDays < current.MinRetentionDays) {
		return true
	}
	if current.DefaultDays > 0 && (proposed.DefaultDays <= 0 || proposed.DefaultDays < current.DefaultDays) {
		return true
	}
	if current.MaxRetentionDays > 0 && (proposed.MaxRetentionDays <= 0 || proposed.MaxRetentionDays < current.MaxRetentionDays) {
		return true
	}
	return false
}

func denyf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrGuardrailDenied, fmt.Sprintf(format, args...))
}

func validateRetentionSpec(spec ObjectLockSpec, requireEnforced bool) error {
	if !spec.Enabled {
		return nil
	}
	if !objectLockModeSupported(spec.Mode) {
		return fmt.Errorf("unsupported object lock mode %q; only COMPLIANCE is supported", spec.Mode)
	}
	if spec.MinRetentionDays < 0 || spec.MaxRetentionDays < 0 || spec.DefaultDays < 0 {
		return fmt.Errorf("retention days cannot be negative")
	}
	if requireEnforced && spec.DefaultDays <= 0 && spec.MinRetentionDays <= 0 {
		return fmt.Errorf("object lock requires an enforced default or mandatory per-write minimum retention")
	}
	if spec.MinRetentionDays > 0 && spec.MaxRetentionDays > 0 && spec.MinRetentionDays > spec.MaxRetentionDays {
		return fmt.Errorf("minimum retention exceeds maximum retention")
	}
	if spec.DefaultDays > 0 && spec.MinRetentionDays > 0 && spec.DefaultDays < spec.MinRetentionDays {
		return fmt.Errorf("default retention is below minimum retention")
	}
	if spec.DefaultDays > 0 && spec.MaxRetentionDays > 0 && spec.DefaultDays > spec.MaxRetentionDays {
		return fmt.Errorf("default retention exceeds maximum retention")
	}
	return nil
}

func checkRetentionChange(current, proposed ObjectLockSpec, actorRole string) error {
	if current.Enabled {
		if !objectLockModeSupported(current.Mode) {
			return denyf("current object lock mode %q is unsupported; only COMPLIANCE is supported", current.Mode)
		}
	}
	if proposed.Enabled && !objectLockModeSupported(proposed.Mode) {
		return denyf("proposed object lock mode %q is unsupported; only COMPLIANCE is supported", proposed.Mode)
	}
	if !current.Enabled {
		if proposed.Enabled {
			if err := validateRetentionSpec(proposed, true); err != nil {
				return denyf("%v", err)
			}
		}
		return nil
	}
	// Qumulo's documented Object Lock implementation supports COMPLIANCE only.
	if current.Mode != ObjectLockModeCompliance {
		return denyf("unsupported current object lock mode %q", current.Mode)
	}
	if !proposed.Enabled || proposed.Mode != ObjectLockModeCompliance {
		return denyf("COMPLIANCE object lock cannot be disabled or downgraded (actor %q)", actorRole)
	}
	if current.LegalHoldActive && !proposed.LegalHoldActive {
		return denyf("active legal hold must be lifted through legal-hold-admin")
	}
	if err := validateRetentionSpec(proposed, true); err != nil {
		return denyf("%v", err)
	}
	if retentionShortened(current, proposed) {
		return denyf("COMPLIANCE object lock retention cannot be shortened or removed (actor %q)", actorRole)
	}
	if current.DefaultDays > 0 && proposed.DefaultDays == 0 {
		return denyf("required default retention cannot be removed (actor %q)", actorRole)
	}
	if current.MinRetentionDays > 0 && proposed.MinRetentionDays == 0 {
		return denyf("required minimum retention cannot be removed (actor %q)", actorRole)
	}
	return nil
}

func checkRetentionChangeAgainstState(current, proposed ObjectLockSpec, state ObjectLockAuthoritativeState, actorRole string) error {
	if !state.Authoritative {
		return denyf("authoritative object lock state is required before changing retention")
	}
	if !state.LegalHoldKnown {
		return denyf("authoritative legal hold state is unknown")
	}
	if state.Current != current {
		return denyf("requested current retention state does not match authoritative backend state")
	}
	if state.Current.LegalHoldActive != state.LegalHoldActive {
		return denyf("authoritative legal hold state contradicts authoritative lock configuration")
	}
	if state.LegalHoldActive && !proposed.LegalHoldActive {
		return denyf("active legal hold must be lifted through legal-hold-admin")
	}
	if state.RetainUntilKnown && !state.RetainUntil.IsZero() && proposed.Enabled {
		// Existing locked objects keep their retain-until date; a policy change
		// must not silently shorten an active retention ceiling.
		_ = state.RetainUntil
	}
	return checkRetentionChange(current, proposed, actorRole)
}

func checkDeletion(lock ObjectLockSpec, retentionUntil, now time.Time, actorRole string) error {
	if lock.LegalHoldActive {
		return denyf("object is under legal hold; lift it as %s before deletion", RoleLegalHoldAdmin)
	}
	if !lock.Enabled {
		if lock.Mode != "" || !retentionUntil.IsZero() {
			return denyf("object lock state is inconsistent or unknown")
		}
		return nil
	}
	if !objectLockModeSupported(lock.Mode) {
		return denyf("unsupported or unknown object lock mode %q; refusing deletion", lock.Mode)
	}
	if retentionUntil.IsZero() {
		return denyf("authoritative retain-until time is missing; refusing deletion")
	}
	if now.IsZero() {
		return denyf("trusted clock is required to evaluate retention; refusing deletion")
	}
	if now.Before(retentionUntil) {
		return denyf("COMPLIANCE retention lock prevents deletion until %s", retentionUntil.UTC().Format(time.RFC3339))
	}
	return nil
}

func checkAuthoritativeDeletion(state ObjectLockState, objectVersion string, now time.Time, actorRole string) error {
	if !state.Authoritative {
		return denyf("authoritative object lock state is required for deletion")
	}
	if objectVersion == "" || state.ObjectVersion == "" || state.ObjectVersion != objectVersion {
		return denyf("object lock state does not match the exact object version %q", objectVersion)
	}
	if !state.LegalHoldKnown {
		return denyf("legal hold state is unknown; refusing deletion")
	}
	if state.LegalHoldActive {
		return denyf("object is under legal hold; lift it as %s before deletion", RoleLegalHoldAdmin)
	}
	if !state.LockEnabled {
		if state.Mode != "" && state.Mode != ObjectLockModeNone {
			return denyf("object lock state is inconsistent or unknown")
		}
		if state.RetainUntilKnown && !state.RetainUntil.IsZero() {
			return denyf("object lock state is inconsistent: retention time present without lock")
		}
		return nil
	}
	if !objectLockModeSupported(state.Mode) {
		return denyf("unsupported or unknown object lock mode %q; refusing deletion", state.Mode)
	}
	if !state.RetainUntilKnown || state.RetainUntil.IsZero() {
		return denyf("authoritative retain-until time is missing; refusing deletion")
	}
	if now.IsZero() {
		return denyf("trusted clock is required to evaluate retention; refusing deletion")
	}
	if now.Before(state.RetainUntil) {
		return denyf("COMPLIANCE retention lock prevents deletion until %s", state.RetainUntil.UTC().Format(time.RFC3339))
	}
	return nil
}

func checkLegalHoldChange(spec ObjectLockSpec, setActive bool, actorRole string) error {
	if !spec.Enabled || !objectLockModeSupported(spec.Mode) {
		return denyf("legal hold requires an enabled COMPLIANCE object lock class")
	}
	if !spec.LegalHoldAllowed {
		return denyf("legal hold is not allowed for this object lock class")
	}
	if !setActive && spec.LegalHoldActive && actorRole != RoleLegalHoldAdmin {
		return denyf("clearing an active legal hold requires %s", RoleLegalHoldAdmin)
	}
	return nil
}

type transitionConfig struct {
	ctx           context.Context
	tenant        string
	actor         string
	resource      string
	objectVersion string
	operationID   string
	protocol      string
	explicit      bool
}

// TransitionOption customizes transition evaluation with authenticated
// tenant, actor, and resource context.
type TransitionOption func(*transitionConfig)

// WithTransitionTenant sets the authenticated tenant for a transition.
func WithTransitionTenant(tenant string) TransitionOption {
	return func(c *transitionConfig) {
		c.tenant = tenant
		c.explicit = true
	}
}

// WithTransitionActor sets the authenticated actor for a transition.
func WithTransitionActor(actor string) TransitionOption {
	return func(c *transitionConfig) { c.actor = actor }
}

// WithTransitionResource sets the resource for a transition audit event.
func WithTransitionResource(resource string) TransitionOption {
	return func(c *transitionConfig) { c.resource = resource }
}

// WithTransitionContext supplies the parent context for transition audit.
func WithTransitionContext(ctx context.Context) TransitionOption {
	return func(c *transitionConfig) { c.ctx = ctx }
}

func (e *GuardrailEngine) evaluateTransition(cfg transitionConfig, action, defaultResource string, guardErr error) error {
	if cfg.ctx == nil {
		cfg.ctx = context.Background()
	}
	if cfg.tenant == "" {
		if auth, ok := AuthenticatedTenantFromContext(cfg.ctx); ok && auth.Namespace != "" {
			cfg.tenant = auth.Namespace
			cfg.explicit = true
			if cfg.actor == "" {
				cfg.actor = auth.Identity.AuthID
			}
		}
	}
	profile, profileName, found := e.resolveProfile(cfg.tenant)
	if !found && cfg.explicit {
		if guardErr == nil {
			guardErr = denyf("tenant %q has no bound compliance profile", cfg.tenant)
		}
		profile = ComplianceProfile{}
	} else if !found && e != nil {
		e.mu.RLock()
		hasProfiles := len(e.profiles) > 0
		e.mu.RUnlock()
		if hasProfiles && guardErr == nil {
			guardErr = denyf("unbound tenant cannot evaluate transition without a bound profile")
		}
	}
	requireAudit := found && (profile.RequireSignedAudit || profile.AuditFailClosed)
	if !cfg.explicit && cfg.tenant == "" && e != nil {
		e.mu.RLock()
		for _, p := range e.profiles {
			if p.RequireSignedAudit || p.AuditFailClosed {
				requireAudit = true
				break
			}
		}
		e.mu.RUnlock()
	}
	audit := e.auditLogger()
	if requireAudit {
		if audit == nil {
			denyErr := denyf("signed audit is required by tenant %q profile %q", cfg.tenant, profileName)
			if guardErr != nil {
				return errors.Join(guardErr, denyErr)
			}
			return denyErr
		}
		if err := audit.Ready(); err != nil {
			denyErr := denyf("signed audit is not ready: %v", err)
			if guardErr != nil {
				return errors.Join(guardErr, denyErr)
			}
			return denyErr
		}
	}
	resource := cfg.resource
	if resource == "" {
		resource = defaultResource
	}
	if audit == nil {
		return guardErr
	}
	outcome := AuditOutcomeAllow
	reason := ""
	if guardErr != nil {
		outcome = AuditOutcomeDeny
		reason = guardErr.Error()
	}
	eventID := cfg.operationID
	if eventID == "" {
		// Every evaluation gets a unique ID so deleting/retrying the same
		// object version cannot alias or overwrite an earlier audit event.
		eventID = newAuditEventID(e.Revision())
	}
	meta := map[string]string{
		"phase":           "decision",
		"policy_revision": strconv.FormatUint(e.Revision(), 10),
	}
	if found {
		meta["profile"] = profileName
	}
	if cfg.objectVersion != "" {
		meta["object_version"] = cfg.objectVersion
	}
	emitErr := audit.Emit(cfg.ctx, AuditEvent{
		EventID:   eventID,
		Timestamp: e.trustedNow(),
		Actor:     cfg.actor,
		Namespace: cfg.tenant,
		Action:    action,
		Resource:  resource,
		Protocol:  protocolLabel([]string{cfg.protocol}),
		Outcome:   outcome,
		Reason:    reason,
		Metadata:  meta,
	})
	if emitErr != nil && requireAudit {
		auditErr := fmt.Errorf("audit emission failed under fail-closed profile: %w", emitErr)
		if guardErr != nil {
			return errors.Join(guardErr, auditErr)
		}
		return auditErr
	}
	return guardErr
}

func applyTransitionOptions(opts []TransitionOption) transitionConfig {
	cfg := transitionConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// EvaluateRetentionChange enforces object-lock retention immutability and
// governance bypass rules. Authenticated tenant, actor, and resource may be
// supplied through TransitionOptions.
func (e *GuardrailEngine) EvaluateRetentionChange(current, proposed ObjectLockSpec, actorRole string, opts ...TransitionOption) error {
	cfg := applyTransitionOptions(opts)
	err := checkRetentionChange(current, proposed, actorRole)
	if cfg.actor == "" {
		cfg.actor = actorRole
	}
	resource := cfg.resource
	if resource == "" {
		resource = fmt.Sprintf("object-lock:%s->%s", current.Mode, proposed.Mode)
	}
	return e.evaluateTransition(cfg, "retention_change", resource, err)
}

// EvaluateRetentionChangeFor evaluates a retention change with explicit
// authenticated tenant context and checks the resulting policy against
// authoritative backend state.
func (e *GuardrailEngine) EvaluateRetentionChangeFor(ctx context.Context, tenant, actor, resource, actorRole string, current ObjectLockSpec, state ObjectLockAuthoritativeState, proposed ObjectLockSpec) error {
	cfg := transitionConfig{ctx: ctx, tenant: tenant, actor: actor, resource: resource, explicit: true}
	err := checkRetentionChangeAgainstState(current, proposed, state, actorRole)
	if actor == "" {
		cfg.actor = actorRole
	}
	if resource == "" {
		resource = fmt.Sprintf("object-lock:%s->%s", current.Mode, proposed.Mode)
		cfg.resource = resource
	}
	return e.evaluateTransition(cfg, "retention_change", resource, err)
}

// EvaluateDeletion enforces legal-hold and retention deletion guards for a
// legacy ObjectLockSpec response. Unknown modes and missing retain-until in
// compliance mode fail closed.
func (e *GuardrailEngine) EvaluateDeletion(lock ObjectLockSpec, retentionUntil, now time.Time, actorRole string, opts ...TransitionOption) error {
	cfg := applyTransitionOptions(opts)
	effectiveNow := now
	if e != nil {
		e.mu.RLock()
		explicit := e.clockExplicit
		clock := e.now
		e.mu.RUnlock()
		if explicit || effectiveNow.IsZero() {
			if clock == nil {
				clock = time.Now
			}
			effectiveNow = clock().UTC()
		}
	}
	if effectiveNow.IsZero() {
		effectiveNow = time.Now().UTC()
	}
	err := checkDeletion(lock, retentionUntil, effectiveNow, actorRole)
	if cfg.actor == "" {
		cfg.actor = actorRole
	}
	resource := cfg.resource
	if resource == "" {
		resource = fmt.Sprintf("object-lock:%s", lock.Mode)
	}
	return e.evaluateTransition(cfg, "deletion", resource, err)
}

// EvaluateDeletionState enforces deletion preconditions against an explicit,
// authoritative object-version lock state using the engine's trusted clock.
func (e *GuardrailEngine) evaluateDeletionState(ctx context.Context, tenant, actor, resource, objectVersion string, state ObjectLockState, actorRole, opID string) error {
	cfg := transitionConfig{
		ctx:           ctx,
		tenant:        tenant,
		actor:         actor,
		resource:      resource,
		objectVersion: objectVersion,
		operationID:   opID,
		explicit:      true,
	}
	if cfg.actor == "" {
		cfg.actor = actorRole
	}
	if cfg.resource == "" {
		cfg.resource = fmt.Sprintf("object-lock:%s", state.Mode)
	}
	err := checkAuthoritativeDeletion(state, objectVersion, e.trustedNow(), actorRole)
	return e.evaluateTransition(cfg, "deletion", cfg.resource, err)
}

// EvaluateDeletionState enforces deletion preconditions against an explicit,
// authoritative object-version lock state using the engine's trusted clock.
func (e *GuardrailEngine) EvaluateDeletionState(ctx context.Context, tenant, actor, resource, objectVersion string, state ObjectLockState, actorRole string) error {
	return e.evaluateDeletionState(ctx, tenant, actor, resource, objectVersion, state, actorRole, "")
}

// AuthorizeDeletion returns an operation-scoped authorization for a deletion
// at the mutation boundary, enforcing the authoritative lock precondition and
// emitting the signed authorization decision.
func (e *GuardrailEngine) AuthorizeDeletion(ctx context.Context, tenant, actor, resource, objectVersion string, state ObjectLockState, actorRole string) (MutationAuthorization, error) {
	opID := newAuditEventID(e.Revision())
	err := e.evaluateDeletionState(ctx, tenant, actor, resource, objectVersion, state, actorRole, opID)
	list := MutationAuthorization{
		Allowed:        err == nil,
		OperationID:    opID,
		PolicyRevision: e.Revision(),
	}
	if err != nil {
		return list, err
	}
	return list, nil
}

// EvaluateLegalHoldChange enforces legal-hold authorization rules.
func (e *GuardrailEngine) EvaluateLegalHoldChange(spec ObjectLockSpec, setActive bool, actorRole string, opts ...TransitionOption) error {
	cfg := applyTransitionOptions(opts)
	err := checkLegalHoldChange(spec, setActive, actorRole)
	if cfg.actor == "" {
		cfg.actor = actorRole
	}
	resource := cfg.resource
	if resource == "" {
		resource = fmt.Sprintf("legal-hold:%t", setActive)
	}
	return e.evaluateTransition(cfg, "legal_hold_change", resource, err)
}

// EvaluateLegalHoldChangeFor evaluates a legal-hold transition with explicit
// authenticated tenant context.
func (e *GuardrailEngine) EvaluateLegalHoldChangeFor(ctx context.Context, tenant, actor, resource, actorRole string, spec ObjectLockSpec, setActive bool) error {
	cfg := transitionConfig{ctx: ctx, tenant: tenant, actor: actor, resource: resource, explicit: true}
	if cfg.actor == "" {
		cfg.actor = actorRole
	}
	if cfg.resource == "" {
		cfg.resource = fmt.Sprintf("legal-hold:%t", setActive)
	}
	err := checkLegalHoldChange(spec, setActive, actorRole)
	return e.evaluateTransition(cfg, "legal_hold_change", cfg.resource, err)
}
