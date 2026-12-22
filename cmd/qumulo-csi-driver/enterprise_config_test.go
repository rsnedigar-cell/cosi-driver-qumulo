package main

import (
	"flag"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/csidriver"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/observability"
)

func clearCSIEnterpriseEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		envCSIEnableJournal,
		envCSIJournalRemoteDir,
		envCSIEnableDataset,
		envCSIEnableGuardrails,
		envCSIGuardrailProfile,
		envCSIEnableAudit,
		envCSIAuditDir,
		envCSIAuditFile,
		envCSIAuditSigningKeyFile,
		envCSIEnableTracing,
		envCSITraceExporter,
		envCSIEnableShowback,
		envCSIFloatingIPs,
		envCSIEnableMultiArray,
		envPolicyIfMatchVerified,
		observability.EnvOTLPTracesEndpoint,
		observability.EnvOTLPEndpoint,
	} {
		t.Setenv(key, "")
	}
}

func TestCSIEnterpriseConfigDefaultsOff(t *testing.T) {
	clearCSIEnterpriseEnv(t)
	cfg := csiEnterpriseConfigFromEnv()
	if err := cfg.validate(false); err != nil {
		t.Fatal(err)
	}
	if cfg.enableJournal || cfg.enableDataset || cfg.enableGuardrails || cfg.enableAudit ||
		cfg.enableTracing || cfg.enableShowback || cfg.enableMultiArray || cfg.policyIfMatchVerified {
		t.Fatalf("CSI enterprise opt-ins must default off: %+v", cfg)
	}
	if cfg.journalRemoteDir != "" || cfg.otlpEndpoint != "" || len(cfg.floatingIPs) != 0 {
		t.Fatalf("CSI enterprise values must default empty: %+v", cfg)
	}
}

func TestCSIEnterpriseConfigReadsEnvironment(t *testing.T) {
	clearCSIEnterpriseEnv(t)
	for key, value := range map[string]string{
		envCSIEnableJournal:           "true",
		envCSIJournalRemoteDir:        "/var/lib/csi-journal",
		envCSIEnableDataset:           "true",
		envCSIEnableGuardrails:        "true",
		envCSIGuardrailProfile:        "restricted",
		envCSIEnableAudit:             "true",
		envCSIAuditFile:               "/var/lib/qumulo-csi/audit/events.jsonl",
		envCSIAuditSigningKeyFile:     "/var/lib/qumulo-csi/audit/signing.key",
		envCSIEnableTracing:           "true",
		envCSITraceExporter:           "OTLP",
		envCSIEnableShowback:          "true",
		envCSIFloatingIPs:             "192.0.2.10, 2001:db8::10",
		envCSIEnableMultiArray:        "true",
		envPolicyIfMatchVerified:      "true",
		observability.EnvOTLPEndpoint: "https://otel.example.com",
	} {
		t.Setenv(key, value)
	}
	cfg := csiEnterpriseConfigFromEnv()
	if err := cfg.validate(false); err != nil {
		t.Fatal(err)
	}
	if !cfg.enableJournal || cfg.journalRemoteDir != "/var/lib/csi-journal" ||
		!cfg.enableDataset || !cfg.enableGuardrails || cfg.guardrailProfile != "restricted" ||
		!cfg.enableAudit || !cfg.enableTracing || cfg.traceExporter != "otlp" ||
		!cfg.enableShowback || !cfg.enableMultiArray || !cfg.policyIfMatchVerified {
		t.Fatalf("CSI enterprise environment not applied: %+v", cfg)
	}
	if cfg.otlpEndpoint != "https://otel.example.com" || len(cfg.floatingIPs) != 2 ||
		cfg.floatingIPs[0] != "192.0.2.10" || cfg.floatingIPs[1] != "2001:db8::10" {
		t.Fatalf("CSI OTLP/floating-IP environment not applied: %+v", cfg)
	}
}

func TestCSIEnterpriseConfigFlagsOverrideEnvironment(t *testing.T) {
	clearCSIEnterpriseEnv(t)
	t.Setenv(envCSIEnableJournal, "false")
	t.Setenv(envCSIEnableTracing, "true")
	t.Setenv(envCSITraceExporter, "otlp")
	t.Setenv(observability.EnvOTLPEndpoint, "https://env-otel.example.com")
	cfg := csiEnterpriseConfigFromEnv()
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfg.bindFlags(fs)
	if err := fs.Parse([]string{
		"--enable-journal",
		"--journal-remote-dir", "/journal",
		"--trace-exporter", "otlp",
		"--otlp-endpoint", "https://flag-otel.example.com",
		"--floating-ips", "198.51.100.20",
		"--policy-if-match-verified",
	}); err != nil {
		t.Fatal(err)
	}
	if err := cfg.validate(false); err != nil {
		t.Fatal(err)
	}
	if !cfg.enableJournal || cfg.journalRemoteDir != "/journal" || cfg.otlpEndpoint != "https://flag-otel.example.com" ||
		!cfg.policyIfMatchVerified || len(cfg.floatingIPs) != 1 || cfg.floatingIPs[0] != "198.51.100.20" {
		t.Fatalf("CSI enterprise flags not applied: %+v", cfg)
	}
}

func TestCSIFloatingIPsFlagReachesTheDriver(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  string
		args []string
		want []string
	}{
		{name: "unset"},
		{name: "environment", env: "192.0.2.10, 2001:db8::10", want: []string{"192.0.2.10", "2001:db8::10"}},
		{name: "flag", args: []string{"--floating-ips", "198.51.100.20,198.51.100.21"}, want: []string{"198.51.100.20", "198.51.100.21"}},
		{name: "flag over environment", env: "192.0.2.10", args: []string{"--floating-ips=198.51.100.20"}, want: []string{"198.51.100.20"}},
		{name: "empty flag over environment", env: "192.0.2.10", args: []string{"--floating-ips="}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearCSIEnterpriseEnv(t)
			t.Setenv(envCSIFloatingIPs, tc.env)
			enterprise := csiEnterpriseConfigFromEnv()
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			enterprise.bindFlags(fs)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			if err := enterprise.validate(false); err != nil {
				t.Fatal(err)
			}
			cfg := csidriver.ConfigFromEnv("test")
			enterprise.applyTo(&cfg)
			if !slices.Equal(cfg.FloatingIPs, tc.want) {
				t.Fatalf("driver floating IPs = %v, want %v", cfg.FloatingIPs, tc.want)
			}
		})
	}
}

func TestCSIEnterpriseConfigRejectsUnsafeOrMalformedSettings(t *testing.T) {
	tests := []struct {
		name  string
		env   map[string]string
		allow bool
		want  string
	}{
		{name: "invalid boolean", env: map[string]string{envCSIEnableJournal: "sometimes"}, want: envCSIEnableJournal},
		{name: "invalid floating IP", env: map[string]string{envCSIFloatingIPs: "not-an-ip"}, want: envCSIFloatingIPs},
		{name: "multi array unverified handles", env: map[string]string{envCSIEnableMultiArray: "true"}, allow: true, want: "QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES"},
		{name: "otlp missing endpoint", env: map[string]string{envCSIEnableTracing: "true", envCSITraceExporter: "otlp"}, want: observability.EnvOTLPEndpoint},
		{name: "invalid audit path", env: map[string]string{envCSIEnableAudit: "true", envCSIAuditFile: "relative", envCSIAuditSigningKeyFile: "/key"}, want: envCSIAuditFile},
		{name: "invalid journal path", env: map[string]string{envCSIJournalRemoteDir: "/journal/../other"}, want: envCSIJournalRemoteDir},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearCSIEnterpriseEnv(t)
			for key, value := range tc.env {
				t.Setenv(key, value)
			}
			cfg := csiEnterpriseConfigFromEnv()
			err := cfg.validate(tc.allow)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validate error = %v, want mention of %s", err, tc.want)
			}
		})
	}
}

func TestCSIEnterpriseConfigAuditDirAndFileAlias(t *testing.T) {
	clearCSIEnterpriseEnv(t)
	t.Setenv(envCSIEnableAudit, "true")
	t.Setenv(envCSIAuditDir, "/var/lib/qumulo-csi/audit")
	t.Setenv(envCSIAuditSigningKeyFile, "/etc/qumulo/audit.key")
	cfg := csiEnterpriseConfigFromEnv()
	if err := cfg.validate(false); err != nil {
		t.Fatalf("QUMULO_CSI_AUDIT_DIR should validate: %v", err)
	}
	if cfg.auditFile != "/var/lib/qumulo-csi/audit" {
		t.Fatalf("auditFile = %q", cfg.auditFile)
	}

	// Conflicting AUDIT_DIR and AUDIT_FILE must fail closed.
	t.Setenv(envCSIAuditFile, "/var/lib/qumulo-csi/other-audit")
	conflict := csiEnterpriseConfigFromEnv()
	if err := conflict.validate(false); err == nil || !strings.Contains(err.Error(), "conflicting") {
		t.Fatalf("expected conflict error, got %v", err)
	}
}
