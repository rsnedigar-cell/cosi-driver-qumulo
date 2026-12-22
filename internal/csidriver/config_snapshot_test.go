package csidriver

import (
	"strings"
	"testing"
	"time"
)

func validControllerConfig() Config {
	return Config{
		Name: DefaultDriverName, Mode: "controller", Address: DefaultControllerAddr,
		Endpoint: "q.example", RESTPort: "8000", BasePath: "/k8s-volumes", HandleKey: testHandleKey,
	}
}

func TestSnapshotConfigFromEnv(t *testing.T) {
	t.Setenv("QUMULO_CSI_MODE", "controller")
	t.Setenv("QUMULO_ENDPOINT", "q.example")
	cfg := ConfigFromEnv("test")
	if cfg.SnapshotsEnabled || cfg.RestoreTimeout != DefaultRestoreTimeout {
		t.Fatalf("defaults: enabled=%v timeout=%s", cfg.SnapshotsEnabled, cfg.RestoreTimeout)
	}
	t.Setenv("QUMULO_CSI_SNAPSHOTS_ENABLED", "true")
	t.Setenv("QUMULO_CSI_RESTORE_TIMEOUT", "45m")
	cfg = ConfigFromEnv("test")
	if !cfg.SnapshotsEnabled || cfg.RestoreTimeout != 45*time.Minute {
		t.Fatalf("enabled=%v timeout=%s", cfg.SnapshotsEnabled, cfg.RestoreTimeout)
	}
	// Nodes never serve controller snapshot RPCs.
	t.Setenv("QUMULO_CSI_MODE", "node")
	if ConfigFromEnv("test").SnapshotsEnabled {
		t.Fatal("node mode enabled snapshots")
	}
}

func TestSnapshotConfigRejectsInvalidValues(t *testing.T) {
	for key, value := range map[string]string{
		"QUMULO_CSI_SNAPSHOTS_ENABLED": "yes please",
		"QUMULO_CSI_RESTORE_TIMEOUT":   "forever",
	} {
		t.Run(key, func(t *testing.T) {
			t.Setenv("QUMULO_CSI_MODE", "controller")
			t.Setenv(key, value)
			cfg := ConfigFromEnv("test")
			cfg.Address, cfg.Endpoint, cfg.HandleKey = DefaultControllerAddr, "q.example", testHandleKey
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("invalid %s=%q accepted: %v", key, value, err)
			}
		})
	}
	cfg := validControllerConfig()
	cfg.RestoreTimeout = time.Second
	if err := cfg.Validate(); err == nil {
		t.Fatal("restore timeout below one minute accepted")
	}
	cfg = validControllerConfig()
	if err := cfg.Validate(); err != nil || cfg.RestoreTimeout != DefaultRestoreTimeout {
		t.Fatalf("zero timeout not defaulted: %s err=%v", cfg.RestoreTimeout, err)
	}
}
