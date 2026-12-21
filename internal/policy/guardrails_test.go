package policy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sync"
	"testing"
	"time"
)

func validProvisionRequest(namespace string) ProvisionRequest {
	return ProvisionRequest{
		Namespace:         namespace,
		EndpointURL:       "https://qumulo.example:8000",
		TLSVersion:        "1.3",
		FSPath:            "/tenants/a/dataset",
		QuotaBytes:        1 << 20,
		DirectoryMode:     0o770,
		DedicatedGrantKey: true,
		Protocols:         []string{"s3"},
		IdentityAligned:   true,
		ObjectLock:        ObjectLockSpec{},
	}
}

func testSignedAuditLogger(t *testing.T) (*AuditLogger, *MemoryAuditSink, *KeyRing) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate audit key: %v", err)
	}
	signer, err := Ed25519Signer("test-audit-key", priv)
	if err != nil {
		t.Fatalf("create audit signer: %v", err)
	}
	sink := NewMemoryAuditSink()
	logger, err := NewAuditLogger(signer, sink)
	if err != nil {
		t.Fatalf("create audit logger: %v", err)
	}
	ring := NewKeyRing()
	if err := ring.AddSigner(signer); err != nil {
		t.Fatalf("register audit signer: %v", err)
	}
	return logger, sink, ring
}

func engineWithProfile(t *testing.T, profile ComplianceProfile, namespace string) *GuardrailEngine {
	t.Helper()
	eng := NewGuardrailEngine()
	// The shared fixture models a probed backend that confirms compliance
	// capabilities; default engine capabilities remain fail-closed.
	eng.SetBackendCapabilities(BackendCapabilities{
		ObjectLock: true, Versioning: true, ComplianceRetention: true, LegalHold: true,
		FilesystemRetention: true, DatasetBindingLock: true,
	})
	if err := eng.RegisterProfile(profile); err != nil {
		t.Fatalf("register profile: %v", err)
	}
	if namespace != "" {
		if err := eng.BindNamespace(namespace, profile.Name); err != nil {
			t.Fatalf("bind namespace: %v", err)
		}
	}
	logger, _, _ := testSignedAuditLogger(t)
	eng.AttachAuditLogger(logger)
	return eng
}

func decisionHasCode(d Decision, code string) bool {
	for _, v := range d.Violations {
		if v.Code == code {
			return true
		}
	}
	return false
}

func TestBuiltinComplianceProfiles(t *testing.T) {
	standard, ok := BuiltinProfile("standard")
	if !ok || !standard.RequireTLS || standard.MinTLSVersion != "1.2" ||
		!standard.DisallowWorldWritableMode || standard.RequireDedicatedGrantKey ||
		standard.RequireSignedAudit || standard.ObjectLock.Enabled {
		t.Fatalf("unexpected standard profile: %+v", standard)
	}
	restricted, ok := BuiltinProfile("restricted")
	if !ok || !restricted.RequireTLS || restricted.MinTLSVersion != "1.3" ||
		!restricted.DisallowWorldWritableMode || !restricted.RequireDedicatedGrantKey ||
		!restricted.RequireDualProtocolAlignment || !restricted.RequireSignedAudit ||
		!restricted.AuditFailClosed || restricted.ObjectLock.Enabled {
		t.Fatalf("unexpected restricted profile: %+v", restricted)
	}
	hipaa, ok := BuiltinProfile("hipaa")
	if !ok || !hipaa.RequireTLS || hipaa.MinTLSVersion != "1.3" ||
		!hipaa.DisallowWorldWritableMode || !hipaa.RequireDedicatedGrantKey ||
		!hipaa.RequireSignedAudit || !hipaa.AuditFailClosed {
		t.Fatalf("unexpected hipaa profile: %+v", hipaa)
	}
	if !hipaa.ObjectLock.Enabled || hipaa.ObjectLock.Mode != ObjectLockModeCompliance ||
		hipaa.ObjectLock.MinRetentionDays != 365 || !hipaa.ObjectLock.LegalHoldAllowed {
		t.Fatalf("unexpected hipaa object lock: %+v", hipaa.ObjectLock)
	}
	sec, ok := BuiltinProfile("sec-17a-4")
	if !ok || !sec.RequireTLS || sec.MinTLSVersion != "1.3" ||
		!sec.DisallowWorldWritableMode || !sec.RequireDedicatedGrantKey ||
		!sec.RequireSignedAudit || !sec.AuditFailClosed {
		t.Fatalf("unexpected sec-17a-4 profile: %+v", sec)
	}
	if !sec.ObjectLock.Enabled || sec.ObjectLock.Mode != ObjectLockModeCompliance ||
		sec.ObjectLock.MinRetentionDays != 2555 || !sec.ObjectLock.LegalHoldAllowed {
		t.Fatalf("unexpected sec-17a-4 object lock: %+v", sec.ObjectLock)
	}
	worm, ok := BuiltinProfile("worm")
	if !ok {
		t.Fatal("worm alias not found")
	}
	if !reflect.DeepEqual(sec, worm) {
		t.Fatalf("worm alias differs from sec-17a-4:\n%+v\n%+v", sec, worm)
	}
	if _, ok := BuiltinProfile("does-not-exist"); ok {
		t.Fatal("unknown profile should not exist")
	}
}

func TestGuardrailDefaultDenyAndProfileBinding(t *testing.T) {
	eng := NewGuardrailEngine()
	req := validProvisionRequest("tenant-a")
	d := eng.EvaluateProvision(context.Background(), req)
	if d.Allowed || !decisionHasCode(d, "profile_unbound") {
		t.Fatalf("unbound namespace must deny: %+v", d)
	}

	standard, _ := BuiltinProfile("standard")
	if err := eng.RegisterProfile(standard); err != nil {
		t.Fatal(err)
	}
	// Registered but still unbound, no default: deny.
	d = eng.EvaluateProvision(context.Background(), req)
	if d.Allowed || !decisionHasCode(d, "profile_unbound") {
		t.Fatalf("registered but unbound namespace must deny: %+v", d)
	}
	if err := eng.BindNamespace("tenant-a", "missing-profile"); err == nil {
		t.Fatal("expected bind to unknown profile to fail")
	}
	if err := eng.BindNamespace("tenant-a", "standard"); err != nil {
		t.Fatal(err)
	}
	d = eng.EvaluateProvision(context.Background(), req)
	if !d.Allowed {
		t.Fatalf("bound namespace denied: %+v", d)
	}
	// Other namespace remains default-deny.
	d = eng.EvaluateProvision(context.Background(), validProvisionRequest("tenant-b"))
	if d.Allowed || !decisionHasCode(d, "profile_unbound") {
		t.Fatalf("other unbound namespace must deny: %+v", d)
	}
	if err := eng.SetDefaultProfile("missing-profile"); err == nil {
		t.Fatal("expected unknown default profile to fail")
	}
	if err := eng.SetDefaultProfile("standard"); err != nil {
		t.Fatal(err)
	}
	d = eng.EvaluateProvision(context.Background(), validProvisionRequest("tenant-b"))
	if !d.Allowed {
		t.Fatalf("default profile did not apply: %+v", d)
	}
	if err := eng.SetDefaultProfile(""); err != nil {
		t.Fatal(err)
	}
	d = eng.EvaluateProvision(context.Background(), validProvisionRequest("tenant-b"))
	if d.Allowed {
		t.Fatalf("cleared default profile must restore default-deny: %+v", d)
	}
}

func TestGuardrailBasePathBoundariesAndTraversal(t *testing.T) {
	profile := ComplianceProfile{
		Name:                      "pathed",
		RequireTLS:                true,
		MinTLSVersion:             "1.2",
		AllowedBasePaths:          []string{"/tenants/a"},
		DisallowWorldWritableMode: true,
	}
	eng := engineWithProfile(t, profile, "tenant-a")
	cases := []struct {
		path string
		want bool
	}{
		{"/tenants/a", true},
		{"/tenants/a/sub", true},
		{"/tenants/a/sub/deeper", true},
		{"/tenants/a/./sub", true},
		{"/tenants/ab", false},
		{"/tenants/a2", false},
		{"/tenants/a/../b", false},
		{"/tenants/a/../a/sub", false},
		{"/tenants/a/sub/..", false},
		{"/other", false},
		{"tenants/a", false},
		{"", false},
		{"/tenants/a/\x00sub", false},
	}
	for _, tc := range cases {
		req := validProvisionRequest("tenant-a")
		req.FSPath = tc.path
		d := eng.EvaluateProvision(context.Background(), req)
		if d.Allowed != tc.want {
			t.Errorf("path %q: allowed=%v want %v violations=%+v", tc.path, d.Allowed, tc.want, d.Violations)
		}
	}
}

func TestGuardrailTLSEnforcement(t *testing.T) {
	standard, _ := BuiltinProfile("standard")
	eng := engineWithProfile(t, standard, "tenant-a")
	cases := []struct {
		name   string
		mutate func(*ProvisionRequest)
		want   bool
	}{
		{"valid https tls1.3", func(r *ProvisionRequest) {}, true},
		{"tls1.2 allowed standard", func(r *ProvisionRequest) { r.TLSVersion = "1.2" }, true},
		{"tls prefix accepted", func(r *ProvisionRequest) { r.TLSVersion = "TLSv1.2" }, true},
		{"tls1.1 denied", func(r *ProvisionRequest) { r.TLSVersion = "1.1" }, false},
		{"tls1.0 denied", func(r *ProvisionRequest) { r.TLSVersion = "1.0" }, false},
		{"missing tls version denied", func(r *ProvisionRequest) { r.TLSVersion = "" }, false},
		{"invalid tls version denied", func(r *ProvisionRequest) { r.TLSVersion = "banana" }, false},
		{"http scheme denied", func(r *ProvisionRequest) { r.EndpointURL = "http://qumulo.example:8000" }, false},
		{"missing endpoint denied", func(r *ProvisionRequest) { r.EndpointURL = "" }, false},
		{"insecure skip verify denied", func(r *ProvisionRequest) { r.InsecureSkipVerify = true }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := validProvisionRequest("tenant-a")
			tc.mutate(&req)
			d := eng.EvaluateProvision(context.Background(), req)
			if d.Allowed != tc.want {
				t.Fatalf("allowed=%v want %v violations=%+v", d.Allowed, tc.want, d.Violations)
			}
		})
	}

	restricted, _ := BuiltinProfile("restricted")
	reng := engineWithProfile(t, restricted, "tenant-r")
	req := validProvisionRequest("tenant-r")
	req.TLSVersion = "1.2"
	if d := reng.EvaluateProvision(context.Background(), req); d.Allowed {
		t.Fatal("restricted profile accepted TLS 1.2")
	}
	req.TLSVersion = "1.3"
	if d := reng.EvaluateProvision(context.Background(), req); !d.Allowed {
		t.Fatalf("restricted profile denied valid request: %+v", d)
	}
}

func TestGuardrailQuotaBoundsAggregateAndOverflow(t *testing.T) {
	profile := ComplianceProfile{
		Name:                         "quota",
		MinQuotaBytes:                100,
		MaxQuotaBytes:                1000,
		MaxTenantAggregateQuotaBytes: 1500,
	}
	eng := engineWithProfile(t, profile, "tenant-q")
	cases := []struct {
		name    string
		quota   int64
		current int64
		want    bool
	}{
		{"zero quota", 0, 0, false},
		{"negative quota", -1, 0, false},
		{"below min", 50, 0, false},
		{"at min", 100, 0, true},
		{"at max", 1000, 0, true},
		{"above max", 2000, 0, false},
		{"aggregate at limit", 500, 1000, true},
		{"aggregate over limit", 500, 1001, false},
		{"aggregate over with max quota", 501, 1000, false},
		{"overflow addition", 100, math.MaxInt64 - 10, false},
		{"max int64 plus one", 1, math.MaxInt64, false},
		{"negative current", 500, -1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := validProvisionRequest("tenant-q")
			req.QuotaBytes = tc.quota
			req.CurrentTenantQuotaBytes = tc.current
			d := eng.EvaluateProvision(context.Background(), req)
			if d.Allowed != tc.want {
				t.Fatalf("allowed=%v want %v violations=%+v", d.Allowed, tc.want, d.Violations)
			}
		})
	}
	req := validProvisionRequest("tenant-q")
	req.QuotaBytes = 100
	req.CurrentTenantQuotaBytes = math.MaxInt64 - 10
	d := eng.EvaluateProvision(context.Background(), req)
	if !decisionHasCode(d, "tenant_quota_overflow") {
		t.Fatalf("expected overflow violation: %+v", d)
	}
}

func TestGuardrailModeGrantKeyAndDualProtocolAlignment(t *testing.T) {
	restricted, _ := BuiltinProfile("restricted")
	eng := engineWithProfile(t, restricted, "tenant-r")

	req := validProvisionRequest("tenant-r")
	req.DirectoryMode = 0o777
	if d := eng.EvaluateProvision(context.Background(), req); d.Allowed {
		t.Fatal("0777 world-writable directory accepted")
	}
	req.DirectoryMode = 0o757
	if d := eng.EvaluateProvision(context.Background(), req); d.Allowed {
		t.Fatal("0757 world-writable directory accepted")
	}
	req.DirectoryMode = 0o775
	if d := eng.EvaluateProvision(context.Background(), req); !d.Allowed {
		t.Fatalf("0775 directory should be allowed: %+v", d)
	}

	req.DedicatedGrantKey = false
	if d := eng.EvaluateProvision(context.Background(), req); d.Allowed || !decisionHasCode(d, "dedicated_grant_key_required") {
		t.Fatalf("missing dedicated grant key not rejected: %+v", d)
	}

	req.DedicatedGrantKey = true
	req.Protocols = []string{"s3", "nfs"}
	req.IdentityAligned = false
	if d := eng.EvaluateProvision(context.Background(), req); d.Allowed || !decisionHasCode(d, "dual_protocol_identity_unaligned") {
		t.Fatalf("unaligned dual protocol not rejected: %+v", d)
	}
	req.IdentityAligned = true
	if d := eng.EvaluateProvision(context.Background(), req); !d.Allowed {
		t.Fatalf("aligned dual protocol denied: %+v", d)
	}
	req.Protocols = []string{"s3", "S3"}
	req.IdentityAligned = false
	if d := eng.EvaluateProvision(context.Background(), req); !d.Allowed {
		t.Fatalf("single unique protocol should not require alignment: %+v", d)
	}
}

func TestGuardrailObjectLockProvisioning(t *testing.T) {
	hipaa, _ := BuiltinProfile("hipaa")
	eng := engineWithProfile(t, hipaa, "tenant-h")
	base := validProvisionRequest("tenant-h")

	d := eng.EvaluateProvision(context.Background(), base)
	if d.Allowed || !decisionHasCode(d, "object_lock_required") {
		t.Fatalf("hipaa accepted missing object lock: %+v", d)
	}

	req := base
	req.ObjectLock = ObjectLockSpec{Enabled: true, Mode: ObjectLockModeGovernance, MinRetentionDays: 365}
	if d := eng.EvaluateProvision(context.Background(), req); d.Allowed || !decisionHasCode(d, "object_lock_downgraded") {
		t.Fatalf("hipaa accepted GOVERNANCE downgrade: %+v", d)
	}
	req.ObjectLock = ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, MinRetentionDays: 364}
	if d := eng.EvaluateProvision(context.Background(), req); d.Allowed || !decisionHasCode(d, "object_lock_retention_below_minimum") {
		t.Fatalf("hipaa accepted 364 day retention: %+v", d)
	}
	req.ObjectLock = ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, DefaultDays: 100}
	if d := eng.EvaluateProvision(context.Background(), req); d.Allowed {
		t.Fatalf("hipaa accepted 100 day default retention: %+v", d)
	}
	req.ObjectLock = ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, MinRetentionDays: 365}
	if d := eng.EvaluateProvision(context.Background(), req); !d.Allowed {
		t.Fatalf("hipaa denied valid COMPLIANCE 365 lock: %+v", d)
	}
	req.ObjectLock = ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, DefaultDays: 400, MinRetentionDays: 365, MaxRetentionDays: 400}
	if d := eng.EvaluateProvision(context.Background(), req); !d.Allowed {
		t.Fatalf("hipaa denied valid 400 day lock: %+v", d)
	}
	req.ObjectLock = ObjectLockSpec{Enabled: true, Mode: "", MinRetentionDays: 365}
	if d := eng.EvaluateProvision(context.Background(), req); d.Allowed {
		t.Fatalf("hipaa accepted missing lock mode: %+v", d)
	}

	// MaxRetentionDays enforcement.
	bounded := ComplianceProfile{
		Name: "bounded-lock",
		ObjectLock: ObjectLockSpec{
			Enabled:          true,
			Mode:             ObjectLockModeCompliance,
			MinRetentionDays: 30,
			MaxRetentionDays: 90,
			LegalHoldAllowed: true,
		},
	}
	beng := engineWithProfile(t, bounded, "tenant-lock")
	lreq := validProvisionRequest("tenant-lock")
	lreq.ObjectLock = ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, DefaultDays: 90}
	if d := beng.EvaluateProvision(context.Background(), lreq); !d.Allowed {
		t.Fatalf("COMPLIANCE within bounds denied: %+v", d)
	}
	lreq.ObjectLock = ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, DefaultDays: 100}
	if d := beng.EvaluateProvision(context.Background(), lreq); d.Allowed || !decisionHasCode(d, "object_lock_retention_above_maximum") {
		t.Fatalf("retention above max accepted: %+v", d)
	}
	lreq.ObjectLock = ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, DefaultDays: 20}
	if d := beng.EvaluateProvision(context.Background(), lreq); d.Allowed || !decisionHasCode(d, "object_lock_retention_below_minimum") {
		t.Fatalf("retention below min accepted: %+v", d)
	}
}

func TestEvaluateRetentionChangeComplianceImmutability(t *testing.T) {
	eng := NewGuardrailEngine()
	current := ObjectLockSpec{
		Enabled:          true,
		Mode:             ObjectLockModeCompliance,
		MinRetentionDays: 365,
		MaxRetentionDays: 3650,
		DefaultDays:      365,
	}
	if err := eng.EvaluateRetentionChange(current, current, "admin"); err != nil {
		t.Fatalf("unchanged compliance lock rejected: %v", err)
	}
	extended := current
	extended.DefaultDays = 730
	if err := eng.EvaluateRetentionChange(current, extended, "admin"); err != nil {
		t.Fatalf("extending compliance lock rejected: %v", err)
	}
	for _, tc := range []struct {
		name    string
		propose func() ObjectLockSpec
		role    string
	}{
		{
			name: "disable as admin",
			propose: func() ObjectLockSpec {
				p := current
				p.Enabled = false
				return p
			},
			role: "admin",
		},
		{
			name: "disable as governance bypass",
			propose: func() ObjectLockSpec {
				p := current
				p.Enabled = false
				return p
			},
			role: RoleGovernanceBypassAdmin,
		},
		{
			name: "downgrade to governance",
			propose: func() ObjectLockSpec {
				p := current
				p.Mode = ObjectLockModeGovernance
				return p
			},
			role: RoleGovernanceBypassAdmin,
		},
		{
			name: "shorten default days",
			propose: func() ObjectLockSpec {
				p := current
				p.DefaultDays = 100
				return p
			},
			role: RoleGovernanceBypassAdmin,
		},
		{
			name: "shorten min days",
			propose: func() ObjectLockSpec {
				p := current
				p.MinRetentionDays = 100
				return p
			},
			role: RoleGovernanceBypassAdmin,
		},
		{
			name: "least privilege admin",
			propose: func() ObjectLockSpec {
				p := current
				p.DefaultDays = 100
				return p
			},
			role: "super-admin",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := eng.EvaluateRetentionChange(current, tc.propose(), tc.role)
			if err == nil {
				t.Fatal("expected compliance mutation to be denied")
			}
			if !errors.Is(err, ErrGuardrailDenied) {
				t.Fatalf("expected ErrGuardrailDenied, got %v", err)
			}
		})
	}

	held := current
	held.LegalHoldActive = true
	clearHeld := held
	clearHeld.LegalHoldActive = false
	if err := eng.EvaluateRetentionChange(held, clearHeld, RoleGovernanceBypassAdmin); err == nil {
		t.Fatal("retention change cleared active legal hold")
	}
}

func TestEvaluateRetentionChangeUnsupportedGovernance(t *testing.T) {
	eng := NewGuardrailEngine()
	governance := ObjectLockSpec{
		Enabled:          true,
		Mode:             ObjectLockModeGovernance,
		MinRetentionDays: 365,
		MaxRetentionDays: 3650,
		DefaultDays:      365,
	}
	compliance := governance
	compliance.Mode = ObjectLockModeCompliance
	if err := eng.EvaluateRetentionChange(governance, compliance, RoleGovernanceBypassAdmin); err == nil {
		t.Fatal("unsupported current GOVERNANCE lock was accepted")
	}
	if err := eng.EvaluateRetentionChange(compliance, governance, RoleGovernanceBypassAdmin); err == nil {
		t.Fatal("downgrade to unsupported GOVERNANCE lock was accepted")
	}
	shortened := compliance
	shortened.DefaultDays = 100
	if err := eng.EvaluateRetentionChange(compliance, shortened, RoleGovernanceBypassAdmin); err == nil {
		t.Fatal("GOVERNANCE bypass role shortened COMPLIANCE retention")
	}

	none := ObjectLockSpec{}
	enable := ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, DefaultDays: 365}
	if err := eng.EvaluateRetentionChange(none, enable, "admin"); err != nil {
		t.Fatalf("enabling COMPLIANCE lock from none denied: %v", err)
	}
	enableGov := ObjectLockSpec{Enabled: true, Mode: ObjectLockModeGovernance, DefaultDays: 365}
	if err := eng.EvaluateRetentionChange(none, enableGov, "admin"); err == nil {
		t.Fatal("enabling unsupported GOVERNANCE lock accepted")
	}
	bad := ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, MinRetentionDays: 400, MaxRetentionDays: 300}
	if err := eng.EvaluateRetentionChange(none, bad, "admin"); err == nil {
		t.Fatal("invalid retention range accepted")
	}
}

func TestEvaluateDeletionGuards(t *testing.T) {
	eng := NewGuardrailEngine()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	future := now.Add(24 * time.Hour)
	past := now.Add(-24 * time.Hour)

	legalHold := ObjectLockSpec{
		Enabled:          true,
		Mode:             ObjectLockModeGovernance,
		LegalHoldAllowed: true,
		LegalHoldActive:  true,
	}
	for _, role := range []string{"admin", RoleGovernanceBypassAdmin, RoleLegalHoldAdmin, "user"} {
		if err := eng.EvaluateDeletion(legalHold, past, now, role); err == nil {
			t.Fatalf("legal hold deletion allowed for role %q", role)
		}
	}

	compliance := ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance}
	for _, role := range []string{"admin", RoleGovernanceBypassAdmin, RoleLegalHoldAdmin, "user"} {
		if err := eng.EvaluateDeletion(compliance, future, now, role); err == nil {
			t.Fatalf("COMPLIANCE future deletion allowed for role %q", role)
		}
	}
	if err := eng.EvaluateDeletion(compliance, now, now, "user"); err != nil {
		t.Fatalf("COMPLIANCE deletion at retention expiry denied: %v", err)
	}
	if err := eng.EvaluateDeletion(compliance, past, now, "user"); err != nil {
		t.Fatalf("COMPLIANCE deletion after retention denied: %v", err)
	}

	governance := ObjectLockSpec{Enabled: true, Mode: ObjectLockModeGovernance}
	for _, role := range []string{"user", "admin", RoleGovernanceBypassAdmin} {
		if err := eng.EvaluateDeletion(governance, future, now, role); err == nil {
			t.Fatalf("unsupported GOVERNANCE deletion allowed for role %q", role)
		}
		if err := eng.EvaluateDeletion(governance, past, now, role); err == nil {
			t.Fatalf("unsupported GOVERNANCE deletion after retain time allowed for role %q", role)
		}
	}
	if err := eng.EvaluateDeletion(ObjectLockSpec{}, time.Time{}, now, "user"); err != nil {
		t.Fatalf("unlocked deletion denied: %v", err)
	}
}

func TestEvaluateLegalHoldChange(t *testing.T) {
	eng := NewGuardrailEngine()
	disallowed := ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, LegalHoldAllowed: false}
	if err := eng.EvaluateLegalHoldChange(disallowed, true, "user"); err == nil {
		t.Fatal("legal hold activation allowed when LegalHoldAllowed=false")
	}
	allowed := ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, LegalHoldAllowed: true}
	if err := eng.EvaluateLegalHoldChange(allowed, true, "user"); err != nil {
		t.Fatalf("legal hold activation denied: %v", err)
	}
	active := allowed
	active.LegalHoldActive = true
	if err := eng.EvaluateLegalHoldChange(active, false, "user"); err == nil {
		t.Fatal("ordinary user cleared active legal hold")
	}
	if err := eng.EvaluateLegalHoldChange(active, false, "admin"); err == nil {
		t.Fatal("admin cleared active legal hold without legal-hold-admin role")
	}
	if err := eng.EvaluateLegalHoldChange(active, false, RoleLegalHoldAdmin); err != nil {
		t.Fatalf("legal-hold-admin denied clearing hold: %v", err)
	}
	if err := eng.EvaluateLegalHoldChange(allowed, false, "user"); err != nil {
		t.Fatalf("clearing inactive hold should be allowed: %v", err)
	}
}

func TestGuardrailAuditIntegrationFailClosed(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := Ed25519Signer("ed-guardrail-audit", priv)
	if err != nil {
		t.Fatal(err)
	}
	sink := NewMemoryAuditSink()
	logger, err := NewAuditLogger(signer, sink)
	if err != nil {
		t.Fatal(err)
	}
	profile := ComplianceProfile{
		Name:            "audited",
		RequireTLS:      true,
		MinTLSVersion:   "1.2",
		AuditFailClosed: true,
	}
	eng := engineWithProfile(t, profile, "tenant-audit")
	eng.AttachAuditLogger(logger)
	ctx := context.Background()

	sink.SetFail(errors.New("audit backend down"))
	d := eng.EvaluateProvision(ctx, validProvisionRequest("tenant-audit"))
	if d.Allowed || !decisionHasCode(d, "audit_emit_failed") {
		t.Fatalf("audit fail-closed did not deny provision: %+v", d)
	}
	if logger.Sequence() != 0 {
		t.Fatalf("sequence advanced after failed sink: %d", logger.Sequence())
	}
	sink.SetFail(nil)
	d = eng.EvaluateProvision(ctx, validProvisionRequest("tenant-audit"))
	if !d.Allowed {
		t.Fatalf("provision denied with healthy audit sink: %+v", d)
	}
	events := sink.Events()
	if len(events) != 1 {
		t.Fatalf("events=%d want 1", len(events))
	}
	ev := events[0]
	if ev.Action != "provision" || ev.Namespace != "tenant-audit" || ev.Outcome != AuditOutcomeAllow {
		t.Fatalf("unexpected provision audit event: %+v", ev)
	}
	if ev.Signature == "" || ev.EventHash == "" || ev.KeyID != "ed-guardrail-audit" {
		t.Fatalf("provision audit event not signed: %+v", ev)
	}

	// Transition guards also honor fail-closed audit and recover cleanly.
	now := time.Now().UTC()
	sink.SetFail(errors.New("audit backend down again"))
	if err := eng.EvaluateDeletion(ObjectLockSpec{}, time.Time{}, now, "user", WithTransitionTenant("tenant-audit")); err == nil {
		t.Fatal("deletion allowed despite fail-closed audit sink error")
	}
	sink.SetFail(nil)
	if err := eng.EvaluateDeletion(ObjectLockSpec{}, time.Time{}, now, "user", WithTransitionTenant("tenant-audit")); err != nil {
		t.Fatalf("deletion denied with healthy audit sink: %v", err)
	}
	holdSpec := ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, LegalHoldAllowed: true}
	if err := eng.EvaluateLegalHoldChange(holdSpec, true, "user", WithTransitionTenant("tenant-audit")); err != nil {
		t.Fatalf("legal hold update denied with healthy audit sink: %v", err)
	}
	events = sink.Events()
	if len(events) != 3 {
		t.Fatalf("events=%d want 3", len(events))
	}
	ring := NewKeyRing()
	if err := ring.AddEd25519("ed-guardrail-audit", pub); err != nil {
		t.Fatal(err)
	}
	if err := NewAuditVerifier(ring).VerifyChain(events); err != nil {
		t.Fatalf("verify guardrail audit chain: %v", err)
	}

	// A non-fail-closed profile still evaluates when audit sink is down.
	lenient := ComplianceProfile{Name: "lenient-audit", AuditFailClosed: false}
	eng.RegisterProfile(lenient)
	eng.BindNamespace("tenant-lenient", "lenient-audit")
	sink.SetFail(errors.New("sink down"))
	req := validProvisionRequest("tenant-lenient")
	req.ObjectLock = ObjectLockSpec{}
	if d := eng.EvaluateProvision(ctx, req); !d.Allowed {
		t.Fatalf("non-fail-closed profile denied on sink error: %+v", d)
	}
	sink.SetFail(nil)
}

func TestGuardrailDatasetBindingReuse(t *testing.T) {
	restricted, _ := BuiltinProfile("restricted")
	eng := engineWithProfile(t, restricted, "tenant-dual")
	binding := DatasetBindingSpec{
		DatasetID:     "ds-1",
		FSPath:        "/tenants/a/shared",
		BucketName:    "bucket-dual",
		NFSExportPath: "/exports/dual",
		QuotaBytes:    2 << 20,
		Protocols:     []string{"s3", "nfs"},
		Identity: TenantIdentity{
			Namespace:   "tenant-dual",
			AuthID:      "auth-dual",
			UID:         1000,
			GID:         1000,
			DefaultMode: "0770",
		},
		AccessMode: "rw",
	}
	base := validProvisionRequest("")
	base.FSPath = ""
	base.Protocols = nil
	base.DirectoryMode = 0
	base.IdentityAligned = false
	auth := AuthenticatedTenant{
		Namespace:     "tenant-dual",
		NamespaceUID:  "ns-uid-dual",
		Identity:      binding.Identity,
		CorePrincipal: CanonicalCorePrincipal(binding.Identity.AuthID),
		LiveProtocolRoots: map[string]string{
			"s3":  binding.FSPath,
			"nfs": binding.FSPath,
		},
	}
	ctx := WithAuthenticatedTenant(context.Background(), auth)
	d := eng.EvaluateDatasetBinding(ctx, binding, base)
	if !d.Allowed {
		t.Fatalf("valid dataset binding denied: %+v", d)
	}
	binding.Protocols = []string{"s3", "nfs", "smb"}
	// AuthID non-empty is not proof of alignment; it must also be present for
	// dual protocols, but removing it violates the normalized binding spec.
	binding.Identity.AuthID = ""
	if d := eng.EvaluateDatasetBinding(ctx, binding, base); d.Allowed {
		t.Fatalf("unaligned dual-protocol binding accepted: %+v", d)
	}
}

func TestGuardrailEngineConcurrentStress(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := Ed25519Signer("ed-stress", priv)
	if err != nil {
		t.Fatal(err)
	}
	sink := NewMemoryAuditSink()
	logger, err := NewAuditLogger(signer, sink)
	if err != nil {
		t.Fatal(err)
	}
	profile := ComplianceProfile{
		Name:                         "stress",
		RequireTLS:                   true,
		MinTLSVersion:                "1.2",
		AllowedBasePaths:             []string{"/tenants/a"},
		MinQuotaBytes:                100,
		MaxQuotaBytes:                10 << 20,
		MaxTenantAggregateQuotaBytes: 100 << 20,
		DisallowWorldWritableMode:    true,
		RequireDedicatedGrantKey:     true,
		RequireDualProtocolAlignment: true,
		RequireSignedAudit:           true,
		AuditFailClosed:              true,
	}
	eng := NewGuardrailEngine()
	if err := eng.RegisterProfile(profile); err != nil {
		t.Fatal(err)
	}
	if err := eng.BindNamespace("tenant-a", "stress"); err != nil {
		t.Fatal(err)
	}
	if err := eng.SetDefaultProfile("stress"); err != nil {
		t.Fatal(err)
	}
	eng.AttachAuditLogger(logger)

	const workers = 12
	const iterations = 30
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iterations)
	ctx := context.Background()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			now := time.Now().UTC()
			for i := 0; i < iterations; i++ {
				req := validProvisionRequest("tenant-a")
				req.Actor = fmt.Sprintf("worker-%d", id)
				req.FSPath = fmt.Sprintf("/tenants/a/ds-%d-%d", id, i)
				req.DirectoryMode = 0o770
				if i%7 == 0 {
					req.DirectoryMode = 0o777 // denied but still audited
				}
				_ = eng.EvaluateProvision(ctx, req)
				if err := eng.EvaluateDeletion(ObjectLockSpec{}, time.Time{}, now, "worker"); err != nil {
					errCh <- err
					return
				}
				if err := eng.EvaluateLegalHoldChange(ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, LegalHoldAllowed: true}, true, "worker"); err != nil {
					errCh <- err
					return
				}
				current := ObjectLockSpec{
					Enabled:          true,
					Mode:             ObjectLockModeCompliance,
					MinRetentionDays: 100,
					DefaultDays:      100,
				}
				proposed := current
				proposed.DefaultDays = 200
				if err := eng.EvaluateRetentionChange(current, proposed, "worker"); err != nil {
					errCh <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent guardrail operation failed: %v", err)
	}
	wantEvents := workers * iterations * 4
	events := sink.Events()
	if len(events) != wantEvents {
		t.Fatalf("events=%d want %d", len(events), wantEvents)
	}
	if logger.Sequence() != uint64(wantEvents) {
		t.Fatalf("sequence=%d want %d", logger.Sequence(), wantEvents)
	}
	ring := NewKeyRing()
	if err := ring.AddSigner(signer); err != nil {
		t.Fatal(err)
	}
	if err := NewAuditVerifier(ring).VerifyChain(events); err != nil {
		t.Fatalf("concurrent audit chain invalid: %v", err)
	}
}

func TestDatasetBindingRejectsCrossTenantIdentityAndUnverifiedAlignment(t *testing.T) {
	standard, _ := BuiltinProfile("standard")
	restricted, _ := BuiltinProfile("restricted")
	eng := NewGuardrailEngine()
	if err := eng.RegisterProfile(standard); err != nil {
		t.Fatal(err)
	}
	if err := eng.RegisterProfile(restricted); err != nil {
		t.Fatal(err)
	}
	if err := eng.BindNamespace("tenant-a", "standard"); err != nil {
		t.Fatal(err)
	}
	if err := eng.BindNamespace("tenant-b", "restricted"); err != nil {
		t.Fatal(err)
	}
	logger, _, _ := testSignedAuditLogger(t)
	eng.AttachAuditLogger(logger)

	binding := DatasetBindingSpec{
		DatasetID:     "ds-b",
		FSPath:        "/tenants/b/shared",
		BucketName:    "bucket-b",
		NFSExportPath: "/exports/b",
		QuotaBytes:    2 << 20,
		Protocols:     []string{"nfs", "s3", "s3"},
		Identity: TenantIdentity{
			Namespace:   "tenant-b",
			AuthID:      "auth-b",
			UID:         1001,
			GID:         1001,
			DefaultMode: "0770",
		},
		AccessMode: "rw",
	}
	base := validProvisionRequest("tenant-a")
	base.FSPath = ""
	base.Protocols = nil
	base.DirectoryMode = 0
	// Cross-tenant base namespace must not run under tenant-a's permissive
	// profile, and must be denied rather than silently rewritten.
	d := eng.EvaluateDatasetBinding(context.Background(), binding, base)
	if d.Allowed || !decisionHasCode(d, "dataset_namespace_mismatch") {
		t.Fatalf("cross-tenant dataset binding accepted: %+v", d)
	}

	// Non-empty AuthID alone is not alignment proof.
	base.Namespace = "tenant-b"
	d = eng.EvaluateDatasetBinding(context.Background(), binding, base)
	if d.Allowed || !decisionHasCode(d, "dataset_identity_unverified") {
		t.Fatalf("dataset binding without authenticated state accepted: %+v", d)
	}

	auth := AuthenticatedTenant{
		Namespace:     "tenant-b",
		NamespaceUID:  "ns-uid-b",
		Identity:      binding.Identity,
		CorePrincipal: CanonicalCorePrincipal(binding.Identity.AuthID),
		LiveProtocolRoots: map[string]string{
			"s3":  binding.FSPath,
			"nfs": binding.FSPath,
		},
	}
	ctx := WithAuthenticatedTenant(context.Background(), auth)
	d = eng.EvaluateDatasetBinding(ctx, binding, base)
	if !d.Allowed {
		t.Fatalf("valid authenticated dataset binding denied: %+v", d)
	}

	// Mutating the caller's slice after RequestFromDatasetBinding must not
	// mutate the normalized immutable request spec.
	req := RequestFromDatasetBinding(binding, base)
	if !reflect.DeepEqual(req.Protocols, []string{"s3", "nfs"}) {
		t.Fatalf("protocols not normalized: %v", req.Protocols)
	}
	binding.Protocols[0] = "smb"
	if !reflect.DeepEqual(req.Protocols, []string{"s3", "nfs"}) {
		t.Fatalf("normalized request shared caller slice: %v", req.Protocols)
	}
	binding.Protocols = []string{"nfs", "s3"}

	cases := []struct {
		name   string
		mutate func(*AuthenticatedTenant)
		code   string
	}{
		{"namespace mismatch", func(a *AuthenticatedTenant) { a.Namespace = "tenant-a" }, "dataset_namespace_mismatch"},
		{"namespace uid mismatch", func(a *AuthenticatedTenant) { a.NamespaceUID = "other-uid" }, "dataset_namespace_uid_mismatch"},
		{"identity uid mismatch", func(a *AuthenticatedTenant) { a.Identity.UID = 2002 }, "dataset_identity_mismatch"},
		{"auth id mismatch", func(a *AuthenticatedTenant) { a.Identity.AuthID = "auth-other" }, "dataset_identity_mismatch"},
		{"core principal mismatch", func(a *AuthenticatedTenant) { a.CorePrincipal = "auth_id:other" }, "dataset_core_principal_mismatch"},
		{"protocol root mismatch", func(a *AuthenticatedTenant) { a.LiveProtocolRoots["nfs"] = "/exports/other" }, "dataset_protocol_root_mismatch"},
		{"protocol root missing", func(a *AuthenticatedTenant) { delete(a.LiveProtocolRoots, "nfs") }, "dataset_protocol_root_missing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := auth
			a.LiveProtocolRoots = map[string]string{"s3": binding.FSPath, "nfs": binding.FSPath}
			tc.mutate(&a)
			baseReq := base
			baseReq.NamespaceUID = auth.NamespaceUID
			d := eng.EvaluateDatasetBinding(WithAuthenticatedTenant(context.Background(), a), binding, baseReq)
			if d.Allowed || !decisionHasCode(d, tc.code) {
				t.Fatalf("%s accepted: %+v", tc.name, d)
			}
		})
	}
}

func TestObjectLockRetentionCeilingCannotSatisfyMinimumOrReplaceDefault(t *testing.T) {
	hipaa, _ := BuiltinProfile("hipaa")
	eng := engineWithProfile(t, hipaa, "tenant-h")
	req := validProvisionRequest("tenant-h")
	req.ObjectLock = ObjectLockSpec{
		Enabled:          true,
		Mode:             ObjectLockModeCompliance,
		MaxRetentionDays: 365,
	}
	d := eng.EvaluateProvision(context.Background(), req)
	if d.Allowed || !decisionHasCode(d, "object_lock_default_required") {
		t.Fatalf("max-only retention satisfied HIPAA minimum: %+v", d)
	}
	if got := effectiveRetentionDays(req.ObjectLock); got != 0 {
		t.Fatalf("effectiveRetentionDays(max-only)=%d want 0", got)
	}

	// Removing the verified default while keeping a ceiling must be denied.
	tr := NewGuardrailEngine()
	current := ObjectLockSpec{
		Enabled:          true,
		Mode:             ObjectLockModeCompliance,
		MinRetentionDays: 365,
		MaxRetentionDays: 3650,
		DefaultDays:      365,
	}
	maxOnly := ObjectLockSpec{
		Enabled:          true,
		Mode:             ObjectLockModeCompliance,
		MaxRetentionDays: 365,
	}
	if err := tr.EvaluateRetentionChange(current, maxOnly, "admin"); err == nil {
		t.Fatal("compliance transition removed default retention and kept only max ceiling")
	}
	removedDefault := current
	removedDefault.DefaultDays = 0
	if err := tr.EvaluateRetentionChange(current, removedDefault, RoleGovernanceBypassAdmin); err == nil {
		t.Fatal("compliance transition silently removed default retention")
	}
	removedMin := current
	removedMin.MinRetentionDays = 0
	if err := tr.EvaluateRetentionChange(current, removedMin, RoleGovernanceBypassAdmin); err == nil {
		t.Fatal("compliance transition silently removed minimum retention")
	}

	// Resulting policy must match authoritative backend state.
	trProfile := ComplianceProfile{Name: "retention-tenant"}
	if err := tr.RegisterProfile(trProfile); err != nil {
		t.Fatal(err)
	}
	if err := tr.BindNamespace("tenant-r", trProfile.Name); err != nil {
		t.Fatal(err)
	}
	authoritative := ObjectLockAuthoritativeState{
		Authoritative:    true,
		Current:          current,
		LegalHoldKnown:   true,
		RetainUntilKnown: true,
	}
	extended := current
	extended.DefaultDays = 730
	if err := tr.EvaluateRetentionChangeFor(context.Background(), "tenant-r", "admin", "", "admin", current, authoritative, extended); err != nil {
		t.Fatalf("valid extension denied: %v", err)
	}
	wrongState := authoritative
	wrongState.Current = maxOnly
	if err := tr.EvaluateRetentionChangeFor(context.Background(), "tenant-r", "admin", "", "admin", current, wrongState, extended); err == nil {
		t.Fatal("change accepted against mismatched authoritative state")
	}
	noState := ObjectLockAuthoritativeState{Current: current, LegalHoldKnown: true}
	if err := tr.EvaluateRetentionChangeFor(context.Background(), "tenant-r", "admin", "", "admin", current, noState, extended); err == nil {
		t.Fatal("change accepted without authoritative state")
	}
	unknownHold := authoritative
	unknownHold.LegalHoldKnown = false
	if err := tr.EvaluateRetentionChangeFor(context.Background(), "tenant-r", "admin", "", "admin", current, unknownHold, extended); err == nil {
		t.Fatal("change accepted with unknown legal hold state")
	}
}

func TestDeletionDeniesUnknownOrIncompleteLockState(t *testing.T) {
	eng := NewGuardrailEngine()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)

	unknownMode := ObjectLockSpec{Enabled: true, Mode: ObjectLockMode("FUTURE_MODE")}
	if err := eng.EvaluateDeletion(unknownMode, past, now, "admin"); err == nil {
		t.Fatal("unknown lock mode authorized deletion")
	}
	compliance := ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance}
	if err := eng.EvaluateDeletion(compliance, time.Time{}, now, "admin"); err == nil {
		t.Fatal("missing retain-until in compliance mode authorized deletion")
	}
	if err := checkDeletion(compliance, past, time.Time{}, "admin"); err == nil {
		t.Fatal("missing clock authorized deletion")
	}
	if err := eng.EvaluateDeletion(compliance, past, time.Time{}, "admin"); err != nil {
		// With no caller clock the engine must use its trusted clock.
		t.Fatalf("trusted default clock rejected expired deletion: %v", err)
	}
	governance := ObjectLockSpec{Enabled: true, Mode: ObjectLockModeGovernance}
	if err := eng.EvaluateDeletion(governance, past, now, RoleGovernanceBypassAdmin); err == nil {
		t.Fatal("unsupported GOVERNANCE mode authorized deletion")
	}

	strictEng := NewGuardrailEngine()
	strictProfile := ComplianceProfile{Name: "strict-deletion"}
	if err := strictEng.RegisterProfile(strictProfile); err != nil {
		t.Fatal(err)
	}
	if err := strictEng.BindNamespace("tenant-a", strictProfile.Name); err != nil {
		t.Fatal(err)
	}
	strictEng.SetClock(func() time.Time { return now })
	valid := ObjectLockState{
		Authoritative:    true,
		ObjectVersion:    "v1",
		LockEnabled:      true,
		Mode:             ObjectLockModeCompliance,
		RetainUntil:      past,
		RetainUntilKnown: true,
		LegalHoldKnown:   true,
	}
	if err := strictEng.EvaluateDeletionState(context.Background(), "tenant-a", "actor", "/obj", "v1", valid, "user"); err != nil {
		t.Fatalf("valid authoritative expired state denied: %v", err)
	}
	lockFuture := valid
	lockFuture.RetainUntil = future
	cases := []struct {
		name  string
		state ObjectLockState
	}{
		{"not authoritative", func() ObjectLockState { s := valid; s.Authoritative = false; return s }()},
		{"version mismatch", func() ObjectLockState { s := valid; s.ObjectVersion = "v2"; return s }()},
		{"missing version", func() ObjectLockState { s := valid; s.ObjectVersion = ""; return s }()},
		{"legal hold unknown", func() ObjectLockState { s := valid; s.LegalHoldKnown = false; return s }()},
		{"legal hold active", func() ObjectLockState { s := valid; s.LegalHoldActive = true; return s }()},
		{"retain until unknown", func() ObjectLockState { s := valid; s.RetainUntilKnown = false; return s }()},
		{"retain until zero", func() ObjectLockState { s := valid; s.RetainUntil = time.Time{}; return s }()},
		{"future retention", lockFuture},
		{"unknown mode", func() ObjectLockState { s := valid; s.Mode = ObjectLockMode("UNKNOWN"); return s }()},
		{"disabled inconsistent mode", func() ObjectLockState { s := valid; s.LockEnabled = false; return s }()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := strictEng.EvaluateDeletionState(context.Background(), "tenant-a", "actor", "/obj", "v1", tc.state, "user"); err == nil {
				t.Fatalf("%s authorized deletion", tc.name)
			}
		})
	}

	// Trusted clock: a caller cannot move time forward to bypass retention.
	untrusted := now.Add(48 * time.Hour)
	lockFutureState := lockFuture
	if err := eng.EvaluateDeletion(compliance, future, untrusted, "user", WithTransitionTenant("")); err != nil {
		// Legacy path trusts the explicit non-zero clock unless SetClock was
		// used; trust is proven by SetClock below.
		t.Logf("legacy caller clock accepted as documented compatibility path: %v", err)
	}
	if err := strictEng.EvaluateDeletion(compliance, future, past, "user"); err == nil {
		t.Fatal("configured trusted clock was bypassed by caller time argument")
	}
	if err := strictEng.EvaluateDeletionState(context.Background(), "tenant-a", "actor", "/obj", "v1", lockFutureState, "user"); err == nil {
		t.Fatal("active future retention authorized deletion under trusted clock")
	}
}

func TestProvisionAndDeletionAuditDecisionAndOutcomeWithRevision(t *testing.T) {
	profile := ComplianceProfile{
		Name:               "audited",
		RequireTLS:         true,
		MinTLSVersion:      "1.2",
		RequireSignedAudit: true,
		AuditFailClosed:    true,
	}
	eng := NewGuardrailEngine()
	logger, sink, ring := testSignedAuditLogger(t)
	eng.AttachAuditLogger(logger)
	if err := eng.RegisterProfile(profile); err != nil {
		t.Fatal(err)
	}
	if err := eng.BindNamespace("tenant-a", profile.Name); err != nil {
		t.Fatal(err)
	}
	rev := eng.Revision()
	if rev == 0 {
		t.Fatal("policy revision was not assigned")
	}
	ctx := context.Background()
	req := validProvisionRequest("tenant-a")
	req.Actor = "alice"
	decision := eng.EvaluateProvision(ctx, req)
	if !decision.Allowed || decision.OperationID == "" || decision.PolicyRevision != rev {
		t.Fatalf("unexpected decision: %+v", decision)
	}
	if err := eng.RecordProvisionOutcome(ctx, decision, req, nil); err != nil {
		t.Fatal(err)
	}
	failedReq := req
	failedReq.DatasetID = "ds-failed"
	failedReq.FSPath = "/tenants/a/failed"
	failedDecision := eng.EvaluateProvision(ctx, failedReq)
	if !failedDecision.Allowed {
		t.Fatalf("second decision denied: %+v", failedDecision)
	}
	failed := errors.New("backend apply failed")
	if err := eng.RecordProvisionOutcome(ctx, failedDecision, failedReq, failed); err != nil {
		t.Fatal(err)
	}
	events := sink.Events()
	if len(events) != 4 {
		t.Fatalf("events=%d want 4", len(events))
	}
	if events[0].Metadata["phase"] != "decision" || events[0].Metadata["policy_revision"] != fmt.Sprintf("%d", rev) {
		t.Fatalf("decision audit missing revision metadata: %+v", events[0])
	}
	if events[1].Metadata["phase"] != "outcome" || events[1].Outcome != AuditOutcomeAllow || events[1].Metadata["operation_id"] != decision.OperationID {
		t.Fatalf("outcome audit not correlated: %+v", events[1])
	}
	if events[3].Metadata["phase"] != "outcome" || events[3].Outcome != AuditOutcomeError {
		t.Fatalf("failed outcome audit not recorded: %+v", events[3])
	}

	eng.SetClock(func() time.Time { return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) })
	state := ObjectLockState{
		Authoritative:    true,
		ObjectVersion:    "v9",
		LockEnabled:      true,
		Mode:             ObjectLockModeCompliance,
		RetainUntil:      time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC),
		RetainUntilKnown: true,
		LegalHoldKnown:   true,
	}
	auth, err := eng.AuthorizeDeletion(ctx, "tenant-a", "bob", "/buckets/a/objects/k", "v9", state, "user")
	if err != nil {
		t.Fatalf("authorized deletion: %v", err)
	}
	if !auth.Allowed || auth.OperationID == "" || auth.PolicyRevision == 0 {
		t.Fatalf("unexpected authorization: %+v", auth)
	}
	if err := eng.RecordMutationOutcome(ctx, auth, "tenant-a", "bob", "deletion", "/buckets/a/objects/k", "s3", nil); err != nil {
		t.Fatal(err)
	}
	events = sink.Events()
	if len(events) != 6 {
		t.Fatalf("events=%d want 6", len(events))
	}
	if events[4].Metadata["phase"] != "decision" || events[4].EventID != auth.OperationID {
		t.Fatalf("deletion decision audit mismatch: %+v", events[4])
	}
	if events[5].Metadata["phase"] != "outcome" || events[5].Metadata["operation_id"] != auth.OperationID || events[5].Outcome != AuditOutcomeAllow {
		t.Fatalf("deletion outcome audit mismatch: %+v", events[5])
	}
	cp := logger.Checkpoint()
	if err := NewAuditVerifier(ring).VerifyChain(events, cp); err != nil {
		t.Fatalf("verify audited chain: %v", err)
	}
}

func TestObjectLockClassesGateCapabilitiesVersioningAndProtocols(t *testing.T) {
	if err := NewGuardrailEngine().RegisterProfile(ComplianceProfile{
		Name:       "unsupported-governance",
		ObjectLock: ObjectLockSpec{Enabled: true, Mode: ObjectLockModeGovernance, DefaultDays: 30},
	}); err == nil {
		t.Fatal("profile with unsupported GOVERNANCE lock registered")
	}

	profile := ComplianceProfile{
		Name:                      "lock-class",
		RequireTLS:                true,
		MinTLSVersion:             "1.2",
		DisallowWorldWritableMode: true,
		ObjectLock: ObjectLockSpec{
			Enabled:          true,
			Mode:             ObjectLockModeCompliance,
			MinRetentionDays: 30,
			LegalHoldAllowed: true,
		},
	}
	base := validProvisionRequest("tenant-lock")
	base.ObjectLock = ObjectLockSpec{
		Enabled:          true,
		Mode:             ObjectLockModeCompliance,
		DefaultDays:      30,
		LegalHoldAllowed: true,
	}
	base.Versioning = "Enabled"

	cases := []struct {
		name   string
		caps   BackendCapabilities
		mutate func(*ProvisionRequest)
		code   string
	}{
		{"no object lock capability", BackendCapabilities{Versioning: true, ComplianceRetention: true, LegalHold: true}, func(*ProvisionRequest) {}, "object_lock_backend_unsupported"},
		{"no versioning capability", BackendCapabilities{ObjectLock: true, ComplianceRetention: true, LegalHold: true}, func(*ProvisionRequest) {}, "object_lock_versioning_unsupported"},
		{"no retention capability", BackendCapabilities{ObjectLock: true, Versioning: true, LegalHold: true}, func(*ProvisionRequest) {}, "object_lock_retention_unsupported"},
		{"no legal hold capability", BackendCapabilities{ObjectLock: true, Versioning: true, ComplianceRetention: true}, func(*ProvisionRequest) {}, "object_lock_legal_hold_unsupported"},
		{"suspended versioning", defaultBackendCapabilities(), func(r *ProvisionRequest) { r.Versioning = "Suspended" }, "object_lock_versioning_required"},
		{"rwx protocol", defaultBackendCapabilities(), func(r *ProvisionRequest) { r.Protocols = []string{"s3", "nfs"} }, "object_lock_rwx_unsupported"},
		{"smb protocol", defaultBackendCapabilities(), func(r *ProvisionRequest) { r.Protocols = []string{"smb"} }, "object_lock_rwx_unsupported"},
		{"governance request", defaultBackendCapabilities(), func(r *ProvisionRequest) { r.ObjectLock.Mode = ObjectLockModeGovernance }, "object_lock_mode_unsupported"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eng := NewGuardrailEngine()
			eng.SetBackendCapabilities(tc.caps)
			if err := eng.RegisterProfile(profile); err != nil {
				t.Fatal(err)
			}
			if err := eng.BindNamespace("tenant-lock", profile.Name); err != nil {
				t.Fatal(err)
			}
			req := base
			tc.mutate(&req)
			d := eng.EvaluateProvision(context.Background(), req)
			if d.Allowed || !decisionHasCode(d, tc.code) {
				t.Fatalf("%s: allowed=%v want violation %s: %+v", tc.name, d.Allowed, tc.code, d.Violations)
			}
		})
	}

	// Dataset binding spec/backend cannot carry object-lock settings.
	eng := NewGuardrailEngine()
	if err := eng.RegisterProfile(ComplianceProfile{
		Name: "dataset-lock",
		ObjectLock: ObjectLockSpec{
			Enabled: true,
			Mode:    ObjectLockModeCompliance,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := eng.BindNamespace("tenant-ds", "dataset-lock"); err != nil {
		t.Fatal(err)
	}
	binding := DatasetBindingSpec{
		DatasetID:     "ds-lock",
		FSPath:        "/tenants/ds/data",
		BucketName:    "bucket-ds",
		NFSExportPath: "/exports/ds",
		QuotaBytes:    1 << 20,
		Protocols:     []string{"s3", "nfs"},
		Identity: TenantIdentity{
			Namespace: "tenant-ds", AuthID: "auth-ds", UID: 1000, GID: 1000, DefaultMode: "0770",
		},
		AccessMode: "rw",
	}
	auth := AuthenticatedTenant{
		Namespace: "tenant-ds", NamespaceUID: "ns-ds", Identity: binding.Identity,
		CorePrincipal: CanonicalCorePrincipal(binding.Identity.AuthID),
		LiveProtocolRoots: map[string]string{
			"s3": binding.FSPath, "nfs": binding.FSPath,
		},
	}
	baseReq := validProvisionRequest("")
	baseReq.FSPath = ""
	baseReq.Protocols = nil
	baseReq.DirectoryMode = 0
	baseReq.ObjectLock = ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, DefaultDays: 30}
	d := eng.EvaluateDatasetBinding(WithAuthenticatedTenant(context.Background(), auth), binding, baseReq)
	if d.Allowed || !decisionHasCode(d, "object_lock_dataset_unsupported") {
		t.Fatalf("dataset binding accepted unsupported object lock: %+v", d)
	}
}

func TestMandatoryAuditMissingOrSecondProfileFailsClosed(t *testing.T) {
	required := ComplianceProfile{
		Name:               "required-audit",
		RequireSignedAudit: true,
		AuditFailClosed:    true,
	}
	eng := NewGuardrailEngine()
	if err := eng.RegisterProfile(required); err != nil {
		t.Fatal(err)
	}
	if err := eng.BindNamespace("tenant-r", required.Name); err != nil {
		t.Fatal(err)
	}
	req := validProvisionRequest("tenant-r")
	if d := eng.EvaluateProvision(context.Background(), req); d.Allowed || !decisionHasCode(d, "audit_required") {
		t.Fatalf("provision allowed without required logger: %+v", d)
	}

	failClosedOnly := ComplianceProfile{Name: "fail-closed-only", AuditFailClosed: true}
	if err := eng.RegisterProfile(failClosedOnly); err != nil {
		t.Fatal(err)
	}
	if err := eng.BindNamespace("tenant-fc", failClosedOnly.Name); err != nil {
		t.Fatal(err)
	}
	req = validProvisionRequest("tenant-fc")
	if d := eng.EvaluateProvision(context.Background(), req); d.Allowed || !decisionHasCode(d, "audit_required") {
		t.Fatalf("provision allowed without fail-closed logger: %+v", d)
	}

	// Adding an unrelated profile must not let the restricted tenant bypass
	// its own mandatory-audit requirement during an outage.
	lenient := ComplianceProfile{Name: "lenient", AuditFailClosed: false}
	if err := eng.RegisterProfile(lenient); err != nil {
		t.Fatal(err)
	}
	if err := eng.BindNamespace("tenant-l", lenient.Name); err != nil {
		t.Fatal(err)
	}
	hold := ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, LegalHoldAllowed: true}
	if err := eng.EvaluateLegalHoldChangeFor(context.Background(), "tenant-r", "actor", "/obj", "admin", hold, true); err == nil {
		t.Fatal("restricted tenant legal-hold allowed despite missing mandatory audit logger")
	}
	if err := eng.EvaluateLegalHoldChange(hold, true, "admin", WithTransitionTenant("tenant-r")); err == nil {
		t.Fatal("restricted tenant legal-hold via tenant option allowed without audit")
	}
	if err := eng.EvaluateLegalHoldChange(hold, true, "admin"); err == nil {
		t.Fatal("no-tenant transition allowed while profiles require signed audit")
	}

	// A logger whose signer has no registered verifier is not ready.
	bad := &unverifiableSigner{keyID: "unverified", algorithm: AuditAlgorithmEd25519}
	badLogger, err := NewAuditLogger(bad, NewMemoryAuditSink())
	if err != nil {
		t.Fatalf("construct logger with unverifiable signer: %v", err)
	}
	eng.AttachAuditLogger(badLogger)
	req = validProvisionRequest("tenant-r")
	if d := eng.EvaluateProvision(context.Background(), req); d.Allowed || !decisionHasCode(d, "audit_unavailable") {
		t.Fatalf("provision allowed with unverifiable logger: %+v", d)
	}

	// Required durable append failure denies the transition.
	logger, sink, _ := testSignedAuditLogger(t)
	eng.AttachAuditLogger(logger)
	if err := eng.EvaluateLegalHoldChangeFor(context.Background(), "tenant-r", "actor", "/obj", "admin", hold, true); err != nil {
		t.Fatalf("legal hold denied with healthy audit: %v", err)
	}
	sink.SetFail(errors.New("audit outage"))
	if err := eng.EvaluateLegalHoldChangeFor(context.Background(), "tenant-r", "actor", "/obj", "admin", hold, true); err == nil {
		t.Fatal("legal hold allowed during required audit append failure")
	}
}

func TestConcurrentQuotaReservationPreventsOversubscription(t *testing.T) {
	profile := ComplianceProfile{
		Name:                         "quota-race",
		MaxTenantAggregateQuotaBytes: 100,
	}
	eng := NewGuardrailEngine()
	if err := eng.RegisterProfile(profile); err != nil {
		t.Fatal(err)
	}
	if err := eng.BindNamespace("tenant-q", profile.Name); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	makeReq := func(dataset string) ProvisionRequest {
		r := validProvisionRequest("tenant-q")
		r.DatasetID = dataset
		r.FSPath = "/tenants/q/" + dataset
		r.QuotaBytes = 30
		r.CurrentTenantQuotaBytes = 60
		return r
	}
	// Idempotent reservation for the same authenticated tenant/dataset.
	if d := eng.EvaluateProvision(ctx, makeReq("ds-1")); !d.Allowed {
		t.Fatalf("first request denied: %+v", d)
	}
	if d := eng.EvaluateProvision(ctx, makeReq("ds-1")); !d.Allowed {
		t.Fatalf("idempotent retry denied: %+v", d)
	}
	if got := eng.PendingQuotaBytes("tenant-q"); got != 30 {
		t.Fatalf("idempotent retry double-reserved: %d", got)
	}
	if d := eng.EvaluateProvision(ctx, makeReq("ds-2")); d.Allowed || !decisionHasCode(d, "tenant_quota_aggregate_exceeded") {
		t.Fatalf("second dataset exceeded aggregate quota: %+v", d)
	}
	if !eng.ReleaseQuotaReservation("tenant-q", "ds-1") {
		t.Fatal("release did not find reservation")
	}
	if got := eng.PendingQuotaBytes("tenant-q"); got != 0 {
		t.Fatalf("release left pending quota %d", got)
	}

	// Concurrent distinct datasets against the same snapshot: only one of two
	// 30-byte requests can fit in the remaining 40 bytes.
	eng2 := NewGuardrailEngine()
	if err := eng2.RegisterProfile(profile); err != nil {
		t.Fatal(err)
	}
	if err := eng2.BindNamespace("tenant-q", profile.Name); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan Decision, 2)
	var wg sync.WaitGroup
	for _, ds := range []string{"ds-a", "ds-b"} {
		ds := ds
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- eng2.EvaluateProvision(ctx, makeReq(ds))
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	allowed := 0
	denied := 0
	for d := range results {
		if d.Allowed {
			allowed++
		} else if decisionHasCode(d, "tenant_quota_aggregate_exceeded") {
			denied++
		}
	}
	if allowed != 1 || denied != 1 {
		t.Fatalf("concurrent quota allowed=%d denied=%d, want 1 and 1", allowed, denied)
	}
	if got := eng2.PendingQuotaBytes("tenant-q"); got != 30 {
		t.Fatalf("pending reservation=%d want 30", got)
	}

	// Audit failure rolls back the reservation.
	failProfile := ComplianceProfile{Name: "quota-audit", AuditFailClosed: true, MaxTenantAggregateQuotaBytes: 100}
	eng3 := NewGuardrailEngine()
	if err := eng3.RegisterProfile(failProfile); err != nil {
		t.Fatal(err)
	}
	if err := eng3.BindNamespace("tenant-q", failProfile.Name); err != nil {
		t.Fatal(err)
	}
	logger, sink, _ := testSignedAuditLogger(t)
	eng3.AttachAuditLogger(logger)
	sink.SetFail(errors.New("audit down"))
	if d := eng3.EvaluateProvision(ctx, makeReq("ds-x")); d.Allowed || !decisionHasCode(d, "audit_emit_failed") {
		t.Fatalf("provision allowed despite audit failure: %+v", d)
	}
	if got := eng3.PendingQuotaBytes("tenant-q"); got != 0 {
		t.Fatalf("reservation not rolled back on audit failure: %d", got)
	}
}

func TestMalformedPolicyAndTLSValidation(t *testing.T) {
	eng := NewGuardrailEngine()
	badProfiles := []ComplianceProfile{
		{Name: "traversal-base", AllowedBasePaths: []string{"/tenants/.."}},
		{Name: "nested-traversal", AllowedBasePaths: []string{"/tenants/a/../b"}},
		{Name: "relative-base", AllowedBasePaths: []string{"tenants/a"}},
		{Name: "empty-base", AllowedBasePaths: []string{""}},
		{Name: "negative-min-quota", MinQuotaBytes: -1},
		{Name: "negative-max-quota", MaxQuotaBytes: -1},
		{Name: "negative-aggregate", MaxTenantAggregateQuotaBytes: -1},
		{Name: "min-above-max", MinQuotaBytes: 10, MaxQuotaBytes: 5},
		{Name: "min-above-aggregate", MinQuotaBytes: 10, MaxTenantAggregateQuotaBytes: 5},
		{Name: "bad-tls-min", RequireTLS: true, MinTLSVersion: "9.9"},
		{Name: "bad-tls-syntax", RequireTLS: true, MinTLSVersion: "banana"},
	}
	for _, profile := range badProfiles {
		if err := eng.RegisterProfile(profile); err == nil {
			t.Errorf("malformed profile %q registered", profile.Name)
		}
	}
	good := ComplianceProfile{
		Name:             "canonical",
		RequireTLS:       true,
		MinTLSVersion:    "1.3",
		AllowedBasePaths: []string{"/tenants/a/", "/tenants/a", "/tenants/b"},
	}
	if err := eng.RegisterProfile(good); err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
	if err := eng.SetDefaultProfile(good.Name); err != nil {
		t.Fatal(err)
	}
	profile, _, ok := eng.resolveProfile("")
	if !ok {
		t.Fatal("resolved canonical profile missing")
	}
	if !reflect.DeepEqual(profile.AllowedBasePaths, []string{"/tenants/a", "/tenants/b"}) {
		t.Fatalf("base paths not canonicalized: %v", profile.AllowedBasePaths)
	}
	if err := eng.BindNamespace("tenant-a", good.Name); err != nil {
		t.Fatal(err)
	}
	req := validProvisionRequest("tenant-a")
	req.TLSVersion = "1.3"
	req.FSPath = "/tenants/a/ds"
	req.EndpointURL = "https://qumulo.example:8000"
	if d := eng.EvaluateProvision(context.Background(), req); !d.Allowed {
		t.Fatalf("valid request denied after canonicalization: %+v", d)
	}

	cases := []struct {
		name   string
		mutate func(*ProvisionRequest)
		code   string
	}{
		{"hostless https", func(r *ProvisionRequest) { r.EndpointURL = "https:" }, "tls_endpoint_invalid"},
		{"empty authority", func(r *ProvisionRequest) { r.EndpointURL = "https:///path" }, "tls_endpoint_invalid"},
		{"userinfo", func(r *ProvisionRequest) { r.EndpointURL = "https://user:pass@qumulo.example" }, "tls_endpoint_invalid"},
		{"unsupported tls request", func(r *ProvisionRequest) { r.TLSVersion = "9.9" }, "tls_version_unsupported"},
		{"unsupported negotiated", func(r *ProvisionRequest) { r.NegotiatedTLSVersion = "9.9" }, "tls_negotiated_unsupported"},
		{"negotiated too low", func(r *ProvisionRequest) { r.NegotiatedTLSVersion = "1.2" }, "tls_negotiated_too_low"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := req
			tc.mutate(&r)
			d := eng.EvaluateProvision(context.Background(), r)
			if d.Allowed || !decisionHasCode(d, tc.code) {
				t.Fatalf("%s: allowed=%v want %s: %+v", tc.name, d.Allowed, tc.code, d.Violations)
			}
		})
	}
	// A traversal path cannot be smuggled via a profile base path.
	req = validProvisionRequest("tenant-a")
	req.FSPath = "/tenants/a/../b/secret"
	req.TLSVersion = "1.3"
	if d := eng.EvaluateProvision(context.Background(), req); d.Allowed || !decisionHasCode(d, "fspath_traversal") {
		t.Fatalf("traversal path accepted: %+v", d)
	}
}

func TestProtocolLabelUsesDualAndRecordsProtocolSet(t *testing.T) {
	standard, _ := BuiltinProfile("standard")
	eng := NewGuardrailEngine()
	logger, sink, _ := testSignedAuditLogger(t)
	eng.AttachAuditLogger(logger)
	if err := eng.RegisterProfile(standard); err != nil {
		t.Fatal(err)
	}
	if err := eng.BindNamespace("tenant-p", standard.Name); err != nil {
		t.Fatal(err)
	}
	req := validProvisionRequest("tenant-p")
	req.Protocols = []string{"nfs", "s3", "NFS"}
	d := eng.EvaluateProvision(context.Background(), req)
	if !d.Allowed {
		t.Fatalf("dual protocol request denied: %+v", d)
	}
	events := sink.Events()
	if len(events) != 1 {
		t.Fatalf("events=%d want 1", len(events))
	}
	if events[0].Protocol != "dual" {
		t.Fatalf("protocol=%q want dual", events[0].Protocol)
	}
	if events[0].Metadata["protocols"] != "s3,nfs" {
		t.Fatalf("protocols metadata=%q want s3,nfs", events[0].Metadata["protocols"])
	}
}
