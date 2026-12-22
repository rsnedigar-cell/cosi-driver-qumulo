package config

import (
	"errors"
	"strings"
	"testing"
)

func TestLoadFromEnvRequireDedicatedGrantKey(t *testing.T) {
	t.Setenv(EnvRequireDedicatedGrantKey, "true")
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv strict grant key: %v", err)
	}
	if !cfg.RequireDedicatedGrantKey {
		t.Fatal("RequireDedicatedGrantKey not set from env")
	}
	t.Setenv(EnvRequireDedicatedGrantKey, "not-a-bool")
	if _, err := LoadFromEnv(); !errors.Is(err, ErrInvalidDriverConfig) || !strings.Contains(err.Error(), EnvRequireDedicatedGrantKey) {
		t.Fatalf("malformed strict grant key env error=%v", err)
	}
}
