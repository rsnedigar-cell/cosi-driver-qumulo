package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func clearEnterpriseEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		EnvEnableGrantRotation,
		EnvGrantRotationStateDir,
		EnvGrantRotationInterval,
		EnvGrantSecretFileDir,
		EnvEnableGuardrails,
		EnvGuardrailProfile,
		EnvEnableAudit,
		EnvAuditFile,
		EnvAuditSigningKeyFile,
		EnvEnableTracing,
		EnvTraceExporter,
	} {
		t.Setenv(key, "")
	}
}

func TestEnterpriseConfigDefaultsOff(t *testing.T) {
	clearEnterpriseEnv(t)
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.EnableGrantRotation || cfg.EnableGuardrails || cfg.EnableAudit || cfg.EnableTracing {
		t.Fatalf("enterprise features must default off: %+v", cfg)
	}
	if cfg.GrantRotationInterval != DefaultGrantRotationInterval {
		t.Fatalf("grant rotation interval = %s, want %s", cfg.GrantRotationInterval, DefaultGrantRotationInterval)
	}
	if cfg.GrantRotationStateDir != "" || cfg.GrantSecretFileDir != "" ||
		cfg.GuardrailProfile != "" || cfg.AuditFile != "" || cfg.AuditSigningKeyFile != "" || cfg.TraceExporter != "" {
		t.Fatalf("enterprise config paths must default empty: %+v", cfg)
	}
}

func TestEnterpriseConfigReadsEnv(t *testing.T) {
	clearEnterpriseEnv(t)
	t.Setenv(EnvEnableGrantRotation, "true")
	t.Setenv(EnvGrantRotationStateDir, "/var/lib/cosi/rotation")
	t.Setenv(EnvGrantRotationInterval, "6h")
	t.Setenv(EnvGrantSecretFileDir, "/var/lib/cosi/grants")
	t.Setenv(EnvEnableGuardrails, "true")
	t.Setenv(EnvGuardrailProfile, "restricted")
	t.Setenv(EnvEnableAudit, "true")
	t.Setenv(EnvAuditFile, "/var/log/cosi/audit.jsonl")
	t.Setenv(EnvAuditSigningKeyFile, "/etc/cosi/audit.key")
	t.Setenv(EnvEnableTracing, "true")
	t.Setenv(EnvTraceExporter, "OTLP")
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.EnableGrantRotation || cfg.GrantRotationStateDir != "/var/lib/cosi/rotation" ||
		cfg.GrantRotationInterval != 6*time.Hour ||
		cfg.GrantSecretFileDir != "/var/lib/cosi/grants" || !cfg.EnableGuardrails ||
		cfg.GuardrailProfile != "restricted" || !cfg.EnableAudit ||
		cfg.AuditFile != "/var/log/cosi/audit.jsonl" || cfg.AuditSigningKeyFile != "/etc/cosi/audit.key" ||
		!cfg.EnableTracing || cfg.TraceExporter != "otlp" {
		t.Fatalf("enterprise env not applied: %+v", cfg)
	}
}

func TestEnterpriseConfigRejectsInvalidEnabledSettings(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"bad bool", map[string]string{EnvEnableAudit: "on"}, EnvEnableAudit},
		{"grant rotation missing dir", map[string]string{EnvEnableGrantRotation: "true"}, EnvGrantRotationStateDir},
		{"grant rotation invalid interval", map[string]string{EnvGrantRotationInterval: "often"}, EnvGrantRotationInterval},
		{"guardrail unknown profile", map[string]string{EnvEnableGuardrails: "true", EnvGuardrailProfile: "made-up"}, EnvGuardrailProfile},
		{"audit missing file", map[string]string{EnvEnableAudit: "true", EnvAuditSigningKeyFile: "/key"}, EnvAuditFile},
		{"audit missing key file", map[string]string{EnvEnableAudit: "true", EnvAuditFile: "/audit"}, EnvAuditSigningKeyFile},
		{"tracing bad exporter", map[string]string{EnvEnableTracing: "true", EnvTraceExporter: "jaeger"}, EnvTraceExporter},
		{"control char path", map[string]string{EnvGrantSecretFileDir: "/tmp/a\nb"}, EnvGrantSecretFileDir},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearEnterpriseEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			_, err := LoadFromEnv()
			if !errors.Is(err, ErrInvalidDriverConfig) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("LoadFromEnv error = %v, want ErrInvalidDriverConfig mentioning %s", err, tc.want)
			}
		})
	}
}
