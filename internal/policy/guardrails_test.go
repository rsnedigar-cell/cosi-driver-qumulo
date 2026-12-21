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

func engineWithProfile(t *testing.T, profile ComplianceProfile, namespace string) *GuardrailEngine {
	t.Helper()
	eng := NewGuardrailEngine()
	if err := eng.RegisterProfile(profile); err != nil {
		t.Fatalf("register profile: %v", err)
	}
	if namespace != "" {
		if err := eng.BindNamespace(namespace, profile.Name); err != nil {
			t.Fatalf("bind namespace: %v", err)
		}
	}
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
			Mode:             ObjectLockModeGovernance,
			MinRetentionDays: 30,
			MaxRetentionDays: 90,
			LegalHoldAllowed: true,
		},
	}
	beng := engineWithProfile(t, bounded, "tenant-lock")
	lreq := validProvisionRequest("tenant-lock")
	lreq.ObjectLock = ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, DefaultDays: 90}
	if d := beng.EvaluateProvision(context.Background(), lreq); !d.Allowed {
		t.Fatalf("upgrade to COMPLIANCE within bounds denied: %+v", d)
	}
	lreq.ObjectLock = ObjectLockSpec{Enabled: true, Mode: ObjectLockModeGovernance, DefaultDays: 100}
	if d := beng.EvaluateProvision(context.Background(), lreq); d.Allowed || !decisionHasCode(d, "object_lock_retention_above_maximum") {
		t.Fatalf("retention above max accepted: %+v", d)
	}
	lreq.ObjectLock = ObjectLockSpec{Enabled: true, Mode: ObjectLockModeGovernance, DefaultDays: 20}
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

func TestEvaluateRetentionChangeGovernanceBypass(t *testing.T) {
	eng := NewGuardrailEngine()
	current := ObjectLockSpec{
		Enabled:          true,
		Mode:             ObjectLockModeGovernance,
		MinRetentionDays: 365,
		MaxRetentionDays: 3650,
		DefaultDays:      365,
	}
	shortened := current
	shortened.DefaultDays = 100
	if err := eng.EvaluateRetentionChange(current, shortened, "admin"); err == nil {
		t.Fatal("ordinary admin shortened GOVERNANCE retention")
	}
	if err := eng.EvaluateRetentionChange(current, shortened, RoleGovernanceBypassAdmin); err != nil {
		t.Fatalf("governance bypass role denied shortening: %v", err)
	}
	disabled := current
	disabled.Enabled = false
	if err := eng.EvaluateRetentionChange(current, disabled, "admin"); err == nil {
		t.Fatal("ordinary admin disabled GOVERNANCE retention")
	}
	if err := eng.EvaluateRetentionChange(current, disabled, RoleGovernanceBypassAdmin); err != nil {
		t.Fatalf("governance bypass role denied disable: %v", err)
	}
	extended := current
	extended.DefaultDays = 730
	if err := eng.EvaluateRetentionChange(current, extended, "admin"); err != nil {
		t.Fatalf("extending GOVERNANCE retention denied: %v", err)
	}
	upgraded := current
	upgraded.Mode = ObjectLockModeCompliance
	if err := eng.EvaluateRetentionChange(current, upgraded, "admin"); err != nil {
		t.Fatalf("upgrading GOVERNANCE to COMPLIANCE denied: %v", err)
	}
	upgradeShorten := current
	upgradeShorten.Mode = ObjectLockModeCompliance
	upgradeShorten.DefaultDays = 100
	if err := eng.EvaluateRetentionChange(current, upgradeShorten, "admin"); err == nil {
		t.Fatal("upgrade shortened retention without bypass role")
	}

	none := ObjectLockSpec{}
	enable := ObjectLockSpec{Enabled: true, Mode: ObjectLockModeGovernance, DefaultDays: 365}
	if err := eng.EvaluateRetentionChange(none, enable, "admin"); err != nil {
		t.Fatalf("enabling lock from none denied: %v", err)
	}
	bad := ObjectLockSpec{Enabled: true, Mode: ObjectLockModeGovernance, MinRetentionDays: 400, MaxRetentionDays: 300}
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
	if err := eng.EvaluateDeletion(governance, future, now, "user"); err == nil {
		t.Fatal("GOVERNANCE future deletion allowed for user")
	}
	if err := eng.EvaluateDeletion(governance, future, now, "admin"); err == nil {
		t.Fatal("GOVERNANCE future deletion allowed for admin")
	}
	if err := eng.EvaluateDeletion(governance, future, now, RoleGovernanceBypassAdmin); err != nil {
		t.Fatalf("GOVERNANCE bypass deletion denied: %v", err)
	}
	if err := eng.EvaluateDeletion(governance, past, now, "user"); err != nil {
		t.Fatalf("GOVERNANCE deletion after retention denied: %v", err)
	}
	if err := eng.EvaluateDeletion(ObjectLockSpec{}, future, now, "user"); err != nil {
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
	if err := eng.EvaluateDeletion(ObjectLockSpec{}, time.Time{}, now, "user"); err == nil {
		t.Fatal("deletion allowed despite fail-closed audit sink error")
	}
	sink.SetFail(nil)
	if err := eng.EvaluateDeletion(ObjectLockSpec{}, time.Time{}, now, "user"); err != nil {
		t.Fatalf("deletion denied with healthy audit sink: %v", err)
	}
	if err := eng.EvaluateLegalHoldChange(ObjectLockSpec{LegalHoldAllowed: true}, true, "user"); err != nil {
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
		DatasetID:  "ds-1",
		FSPath:     "/tenants/a/shared",
		QuotaBytes: 2 << 20,
		Protocols:  []string{"s3", "nfs"},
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
	d := eng.EvaluateDatasetBinding(context.Background(), binding, base)
	if !d.Allowed {
		t.Fatalf("valid dataset binding denied: %+v", d)
	}
	binding.Protocols = []string{"s3", "nfs", "smb"}
	// AuthID non-empty aligns identity in helper; remove it to test denial.
	binding.Identity.AuthID = ""
	if d := eng.EvaluateDatasetBinding(context.Background(), binding, base); d.Allowed {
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
				if err := eng.EvaluateLegalHoldChange(ObjectLockSpec{LegalHoldAllowed: true}, true, "worker"); err != nil {
					errCh <- err
					return
				}
				current := ObjectLockSpec{
					Enabled:          true,
					Mode:             ObjectLockModeGovernance,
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
