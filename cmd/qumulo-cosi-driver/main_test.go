package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
)

func setSwitchEnv(t *testing.T, kv map[string]string) {
	t.Helper()
	for _, key := range []string{
		config.EnvAllowUnconditionalPolicyWrites,
		config.EnvAllowTokenPasswordOverlap,
		config.EnvCredentialsSecretName,
		config.EnvCredentialsSecretNamespace,
		config.EnvInsecureTLS,
		config.EnvEnableGRPCReflection,
	} {
		t.Setenv(key, kv[key])
	}
}

// The env var names are the contract with the Helm chart and Kustomize base;
// they must reach the driver configuration unchanged.
func TestLoadConfigReadsPackagedEnv(t *testing.T) {
	setSwitchEnv(t, map[string]string{
		"QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES": "true",
		"QUMULO_ALLOW_TOKEN_PASSWORD_OVERLAP":      "true",
		"QUMULO_CREDENTIALS_SECRET_NAME":           "qumulo-cosi-creds",
		"QUMULO_CREDENTIALS_SECRET_NAMESPACE":      "qumulo-admin",
	})
	cfg, _, err := loadConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AllowUnconditionalPolicyWrites || !cfg.AllowTokenPasswordOverlap ||
		cfg.CredentialsSecretName != "qumulo-cosi-creds" || cfg.CredentialsSecretNamespace != "qumulo-admin" {
		t.Fatalf("packaged env not applied: %+v", cfg)
	}
}

func TestLoadConfigDefaultsAreFailClosed(t *testing.T) {
	setSwitchEnv(t, nil)
	cfg, _, err := loadConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AllowUnconditionalPolicyWrites || cfg.AllowTokenPasswordOverlap || cfg.CredentialsSecretName != "" {
		t.Fatalf("opt-ins must default off: %+v", cfg)
	}
}

func TestLoadConfigFlagsOverrideEnv(t *testing.T) {
	setSwitchEnv(t, map[string]string{
		"QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES": "true",
		"QUMULO_CREDENTIALS_SECRET_NAME":           "env-creds",
	})
	cfg, verbosity, err := loadConfig([]string{
		"--allow-unconditional-policy-writes=false",
		"--allow-token-password-overlap",
		"--credentials-secret-name", " flag-creds ",
		"--credentials-secret-namespace", "ns-a",
		"-v", "2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AllowUnconditionalPolicyWrites || !cfg.AllowTokenPasswordOverlap || cfg.CredentialsSecretName != "flag-creds" || cfg.CredentialsSecretNamespace != "ns-a" || verbosity != 2 {
		t.Fatalf("flags not applied: %+v v=%d", cfg, verbosity)
	}
}

func TestLoadConfigRejectsInvalidSwitches(t *testing.T) {
	setSwitchEnv(t, map[string]string{"QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES": "on"})
	if _, _, err := loadConfig(nil); !errors.Is(err, config.ErrInvalidDriverConfig) || !strings.Contains(err.Error(), config.EnvAllowUnconditionalPolicyWrites) {
		t.Fatalf("malformed opt-in must fail startup, got %v", err)
	}
	setSwitchEnv(t, nil)
	if _, _, err := loadConfig([]string{"--credentials-secret-name", "Bad_Name"}); !errors.Is(err, config.ErrInvalidDriverConfig) {
		t.Fatalf("invalid Secret name from a flag must fail startup, got %v", err)
	}
	if _, _, err := loadConfig([]string{"--no-such-flag"}); err == nil {
		t.Fatal("unknown flag must fail")
	}
}
