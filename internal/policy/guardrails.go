package policy

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	pathpkg "path"
	"strconv"
	"strings"
	"sync"
	"time"

	"os"
)

const (
	// RoleGovernanceBypassAdmin may bypass GOVERNANCE-mode retention guards.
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
	Allowed    bool        `json:"allowed"`
	Violations []Violation `json:"violations,omitempty"`
}

// ProvisionRequest captures the tenant provisioning facts evaluated by
// GuardrailEngine.
type ProvisionRequest struct {
	Namespace               string         `json:"namespace"`
	EndpointURL             string         `json:"endpoint_url"`
	TLSVersion              string         `json:"tls_version"`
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
}

// NewGuardrailEngine creates an empty engine with default-deny behavior.
func NewGuardrailEngine() *GuardrailEngine {
	return &GuardrailEngine{
		profiles: make(map[string]ComplianceProfile),
		bindings: make(map[string]string),
	}
}

// RegisterProfile registers or replaces a compliance profile.
func (e *GuardrailEngine) RegisterProfile(profile ComplianceProfile) error {
	if e == nil {
		return fmt.Errorf("nil guardrail engine")
	}
	if strings.TrimSpace(profile.Name) == "" {
		return fmt.Errorf("compliance profile requires a non-empty name")
	}
	profile.AllowedBasePaths = append([]string(nil), profile.AllowedBasePaths...)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.profiles == nil {
		e.profiles = make(map[string]ComplianceProfile)
	}
	e.profiles[profile.Name] = profile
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

// provisionProfile is used by dataset-binding helpers to resolve the profile
// and audit flags in the same way as EvaluateProvision.
func (e *GuardrailEngine) transitionFailClosed() bool {
	if e == nil {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.defaultProfile != "" {
		if p, ok := e.profiles[e.defaultProfile]; ok {
			return p.AuditFailClosed
		}
	}
	if len(e.profiles) == 1 {
		for _, p := range e.profiles {
			return p.AuditFailClosed
		}
	}
	return false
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

func validateTLS(profile ComplianceProfile, req ProvisionRequest) []Violation {
	var out []Violation
	if !profile.RequireTLS && profile.MinTLSVersion == "" {
		return out
	}
	endpoint := strings.TrimSpace(req.EndpointURL)
	if endpoint == "" {
		out = append(out, Violation{Code: "tls_endpoint_required", Message: "endpoint URL is required"})
	} else if u, err := url.Parse(endpoint); err != nil || u == nil || u.Scheme == "" {
		out = append(out, Violation{Code: "tls_endpoint_invalid", Message: "endpoint URL is invalid"})
	} else if !strings.EqualFold(u.Scheme, "https") {
		out = append(out, Violation{Code: "tls_https_required", Message: "endpoint URL must use https"})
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
	} else if req.TLSVersion == "" {
		out = append(out, Violation{Code: "tls_version_required", Message: "TLS version is required"})
	} else if _, _, ok := parseTLSVersion(req.TLSVersion); !ok {
		out = append(out, Violation{Code: "tls_version_invalid", Message: fmt.Sprintf("invalid TLS version %q", req.TLSVersion)})
	} else if !tlsAtLeast(req.TLSVersion, minVersion) {
		out = append(out, Violation{Code: "tls_version_too_low", Message: fmt.Sprintf("TLS version %q is below required %q", req.TLSVersion, minVersion)})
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
			if raw == "" || strings.IndexByte(raw, 0) >= 0 || !strings.HasPrefix(raw, "/") {
				continue
			}
			base := pathpkg.Clean(raw)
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
	if profile.DisallowWorldWritableMode && req.DirectoryMode&0o002 != 0 {
		out = append(out, Violation{Code: "mode_world_writable", Message: fmt.Sprintf("directory mode %04o is world-writable", uint32(req.DirectoryMode))})
	}
	if profile.RequireDedicatedGrantKey && !req.DedicatedGrantKey {
		out = append(out, Violation{Code: "dedicated_grant_key_required", Message: "a dedicated grant key is required"})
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

func validateProtocolAlignment(profile ComplianceProfile, req ProvisionRequest) []Violation {
	var out []Violation
	if profile.RequireDualProtocolAlignment && hasMultipleProtocols(req.Protocols) && !req.IdentityAligned {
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

func effectiveRetentionDays(spec ObjectLockSpec) int {
	if spec.DefaultDays > 0 {
		return spec.DefaultDays
	}
	if spec.MinRetentionDays > 0 {
		return spec.MinRetentionDays
	}
	if spec.MaxRetentionDays > 0 {
		return spec.MaxRetentionDays
	}
	return 0
}

func validateObjectLock(profile ComplianceProfile, lock ObjectLockSpec) []Violation {
	var out []Violation
	required := profile.ObjectLock
	if !required.Enabled {
		if lock.Enabled && objectLockModeRank(lock.Mode) < 1 {
			out = append(out, Violation{Code: "object_lock_invalid_mode", Message: fmt.Sprintf("invalid object lock mode %q", lock.Mode)})
		}
		if lock.Enabled && lock.MinRetentionDays > 0 && lock.MaxRetentionDays > 0 && lock.MinRetentionDays > lock.MaxRetentionDays {
			out = append(out, Violation{Code: "object_lock_invalid_retention_range", Message: "object lock minimum retention exceeds maximum retention"})
		}
		return out
	}
	if !lock.Enabled {
		out = append(out, Violation{Code: "object_lock_required", Message: "object lock/protection must be enabled"})
		return out
	}
	rank := objectLockModeRank(lock.Mode)
	if rank < 1 {
		out = append(out, Violation{Code: "object_lock_invalid_mode", Message: fmt.Sprintf("invalid object lock mode %q", lock.Mode)})
	}
	requiredRank := objectLockModeRank(required.Mode)
	if requiredRank < 0 {
		out = append(out, Violation{Code: "profile_object_lock_invalid", Message: fmt.Sprintf("profile has invalid object lock mode %q", required.Mode)})
		return out
	}
	if rank >= 1 && rank < requiredRank {
		out = append(out, Violation{Code: "object_lock_downgraded", Message: fmt.Sprintf("object lock mode %q is weaker than required %q", lock.Mode, required.Mode)})
	}
	if lock.MinRetentionDays > 0 && lock.MaxRetentionDays > 0 && lock.MinRetentionDays > lock.MaxRetentionDays {
		out = append(out, Violation{Code: "object_lock_invalid_retention_range", Message: "object lock minimum retention exceeds maximum retention"})
	}
	pmin := required.MinRetentionDays
	pmax := required.MaxRetentionDays
	eff := effectiveRetentionDays(lock)
	if pmin > 0 && eff < pmin {
		out = append(out, Violation{Code: "object_lock_retention_below_minimum", Message: fmt.Sprintf("retention %d days is below profile minimum %d", eff, pmin)})
	}
	if pmax > 0 && eff > pmax {
		out = append(out, Violation{Code: "object_lock_retention_above_maximum", Message: fmt.Sprintf("retention %d days exceeds profile maximum %d", eff, pmax)})
	}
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
	}
	return out
}

func validateProvision(profile ComplianceProfile, req ProvisionRequest) []Violation {
	var out []Violation
	if req.Namespace == "" {
		out = append(out, Violation{Code: "namespace_required", Message: "namespace is required"})
	}
	out = append(out, validateTLS(profile, req)...)
	out = append(out, validateFSPath(profile, req)...)
	out = append(out, validateQuota(profile, req)...)
	out = append(out, validateModeAndKeys(profile, req)...)
	out = append(out, validateProtocolAlignment(profile, req)...)
	out = append(out, validateObjectLock(profile, req.ObjectLock)...)
	return out
}

func protocolLabel(protocols []string) string {
	seen := make([]string, 0, len(protocols))
	have := make(map[string]struct{}, len(protocols))
	for _, p := range protocols {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if _, ok := have[p]; ok {
			continue
		}
		have[p] = struct{}{}
		seen = append(seen, p)
	}
	if len(seen) == 0 {
		return "admin"
	}
	return strings.Join(seen, ",")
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

func (e *GuardrailEngine) emitProvisionAudit(ctx context.Context, audit *AuditLogger, profile *ComplianceProfile, req ProvisionRequest, decision Decision) error {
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
	}
	if profile != nil {
		meta["profile"] = profile.Name
	}
	return audit.Emit(ctx, AuditEvent{
		Timestamp: time.Now().UTC(),
		Actor:     provisionActor(req),
		Namespace: req.Namespace,
		Action:    "provision",
		Resource:  req.FSPath,
		Protocol:  protocolLabel(req.Protocols),
		Outcome:   outcome,
		Reason:    violationsReason(decision.Violations),
		Metadata:  meta,
	})
}

// EvaluateProvision evaluates all guardrails for a tenant provisioning
// request. Unbound namespaces without a default profile fail closed.
func (e *GuardrailEngine) EvaluateProvision(ctx context.Context, req ProvisionRequest) Decision {
	profile, _, ok := e.resolveProfile(req.Namespace)
	var decision Decision
	if !ok {
		decision = Decision{
			Allowed: false,
			Violations: []Violation{{
				Code:    "profile_unbound",
				Message: fmt.Sprintf("namespace %q has no bound compliance profile", req.Namespace),
			}},
		}
		audit := e.auditLogger()
		if audit != nil {
			if err := e.emitProvisionAudit(ctx, audit, nil, req, decision); err != nil {
				decision.Violations = append(decision.Violations, Violation{Code: "audit_emit_failed", Message: err.Error()})
			}
		}
		return decision
	}
	violations := validateProvision(profile, req)
	decision = Decision{Allowed: len(violations) == 0, Violations: violations}
	audit := e.auditLogger()
	if audit != nil {
		if err := e.emitProvisionAudit(ctx, audit, &profile, req, decision); err != nil && profile.AuditFailClosed {
			decision.Allowed = false
			decision.Violations = append(decision.Violations, Violation{
				Code:    "audit_emit_failed",
				Message: fmt.Sprintf("audit emission failed under fail-closed profile: %v", err),
			})
		}
	}
	return decision
}

// RequestFromDatasetBinding overlays a DatasetBindingSpec onto a base
// provisioning request so dataset bindings can reuse the same guardrails.
func RequestFromDatasetBinding(binding DatasetBindingSpec, base ProvisionRequest) ProvisionRequest {
	req := base
	if req.Namespace == "" {
		req.Namespace = binding.Identity.Namespace
	}
	if binding.FSPath != "" {
		req.FSPath = binding.FSPath
	}
	if binding.QuotaBytes != 0 {
		req.QuotaBytes = binding.QuotaBytes
	}
	if len(binding.Protocols) > 0 {
		req.Protocols = append([]string(nil), binding.Protocols...)
	}
	if modeText := strings.TrimSpace(binding.Identity.DefaultMode); modeText != "" {
		if parsed, err := strconv.ParseUint(modeText, 8, 32); err == nil {
			req.DirectoryMode = os.FileMode(parsed)
		}
	}
	if strings.TrimSpace(binding.Identity.AuthID) != "" {
		req.IdentityAligned = true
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
	if current.MinRetentionDays > 0 && proposed.MinRetentionDays > 0 && proposed.MinRetentionDays < current.MinRetentionDays {
		return true
	}
	if current.MaxRetentionDays > 0 && proposed.MaxRetentionDays > 0 && proposed.MaxRetentionDays < current.MaxRetentionDays {
		return true
	}
	if current.DefaultDays > 0 && proposed.DefaultDays > 0 && proposed.DefaultDays < current.DefaultDays {
		return true
	}
	return false
}

func denyf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrGuardrailDenied, fmt.Sprintf(format, args...))
}

func checkRetentionChange(current, proposed ObjectLockSpec, actorRole string) error {
	if !current.Enabled {
		if proposed.Enabled && objectLockModeRank(proposed.Mode) < 1 {
			return denyf("invalid proposed object lock mode %q", proposed.Mode)
		}
		if proposed.MinRetentionDays > 0 && proposed.MaxRetentionDays > 0 && proposed.MinRetentionDays > proposed.MaxRetentionDays {
			return denyf("minimum retention exceeds maximum retention")
		}
		return nil
	}
	switch current.Mode {
	case ObjectLockModeCompliance:
		if !proposed.Enabled || proposed.Mode != ObjectLockModeCompliance {
			return denyf("COMPLIANCE object lock cannot be disabled or downgraded (actor %q)", actorRole)
		}
		if current.LegalHoldActive && !proposed.LegalHoldActive {
			return denyf("active legal hold must be lifted through legal-hold-admin")
		}
		if retentionShortened(current, proposed) {
			return denyf("COMPLIANCE object lock retention cannot be shortened (actor %q)", actorRole)
		}
		return nil
	case ObjectLockModeGovernance:
		bypass := actorRole == RoleGovernanceBypassAdmin
		if current.LegalHoldActive && !proposed.LegalHoldActive {
			return denyf("active legal hold must be lifted through %s", RoleLegalHoldAdmin)
		}
		if !proposed.Enabled {
			if !bypass {
				return denyf("GOVERNANCE object lock disable requires %s", RoleGovernanceBypassAdmin)
			}
			return nil
		}
		if objectLockModeRank(proposed.Mode) < 1 {
			return denyf("invalid proposed object lock mode %q", proposed.Mode)
		}
		if retentionShortened(current, proposed) && !bypass {
			return denyf("GOVERNANCE object lock shortening requires %s", RoleGovernanceBypassAdmin)
		}
		return nil
	default:
		if objectLockModeRank(current.Mode) < 0 {
			return denyf("invalid current object lock mode %q", current.Mode)
		}
		if proposed.Enabled && objectLockModeRank(proposed.Mode) < 1 {
			return denyf("invalid proposed object lock mode %q", proposed.Mode)
		}
		if proposed.MinRetentionDays > 0 && proposed.MaxRetentionDays > 0 && proposed.MinRetentionDays > proposed.MaxRetentionDays {
			return denyf("minimum retention exceeds maximum retention")
		}
		return nil
	}
}

func checkDeletion(lock ObjectLockSpec, retentionUntil, now time.Time, actorRole string) error {
	if lock.LegalHoldActive {
		return denyf("object is under legal hold; lift it as %s before deletion", RoleLegalHoldAdmin)
	}
	switch lock.Mode {
	case ObjectLockModeCompliance:
		if now.Before(retentionUntil) {
			return denyf("COMPLIANCE retention lock prevents deletion until %s", retentionUntil.UTC().Format(time.RFC3339))
		}
	case ObjectLockModeGovernance:
		if now.Before(retentionUntil) && actorRole != RoleGovernanceBypassAdmin {
			return denyf("GOVERNANCE retention lock prevents deletion until %s", retentionUntil.UTC().Format(time.RFC3339))
		}
	}
	return nil
}

func checkLegalHoldChange(spec ObjectLockSpec, setActive bool, actorRole string) error {
	if !spec.LegalHoldAllowed {
		return denyf("legal hold is not allowed for this object lock class")
	}
	if !setActive && spec.LegalHoldActive && actorRole != RoleLegalHoldAdmin {
		return denyf("clearing an active legal hold requires %s", RoleLegalHoldAdmin)
	}
	return nil
}

func (e *GuardrailEngine) emitTransitionAudit(ctx context.Context, action, actor, resource string, err error) error {
	audit := e.auditLogger()
	if audit == nil {
		return err
	}
	outcome := AuditOutcomeAllow
	reason := ""
	if err != nil {
		outcome = AuditOutcomeDeny
		reason = err.Error()
	}
	emitErr := audit.Emit(ctx, AuditEvent{
		Timestamp: time.Now().UTC(),
		Actor:     actor,
		Action:    action,
		Resource:  resource,
		Protocol:  "admin",
		Outcome:   outcome,
		Reason:    reason,
	})
	if emitErr != nil && e.transitionFailClosed() {
		auditErr := fmt.Errorf("audit emission failed under fail-closed profile: %w", emitErr)
		if err != nil {
			return errors.Join(err, auditErr)
		}
		return auditErr
	}
	return err
}

// EvaluateRetentionChange enforces object-lock retention immutability and
// governance bypass rules.
func (e *GuardrailEngine) EvaluateRetentionChange(current, proposed ObjectLockSpec, actorRole string) error {
	err := checkRetentionChange(current, proposed, actorRole)
	resource := fmt.Sprintf("object-lock:%s->%s", current.Mode, proposed.Mode)
	return e.emitTransitionAudit(context.Background(), "retention_change", actorRole, resource, err)
}

// EvaluateDeletion enforces legal-hold and retention deletion guards.
func (e *GuardrailEngine) EvaluateDeletion(lock ObjectLockSpec, retentionUntil, now time.Time, actorRole string) error {
	err := checkDeletion(lock, retentionUntil, now, actorRole)
	resource := fmt.Sprintf("object-lock:%s", lock.Mode)
	return e.emitTransitionAudit(context.Background(), "deletion", actorRole, resource, err)
}

// EvaluateLegalHoldChange enforces legal-hold authorization rules.
func (e *GuardrailEngine) EvaluateLegalHoldChange(spec ObjectLockSpec, setActive bool, actorRole string) error {
	err := checkLegalHoldChange(spec, setActive, actorRole)
	resource := fmt.Sprintf("legal-hold:%t", setActive)
	return e.emitTransitionAudit(context.Background(), "legal_hold_change", actorRole, resource, err)
}
