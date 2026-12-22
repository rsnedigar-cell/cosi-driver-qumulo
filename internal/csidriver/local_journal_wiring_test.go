package csidriver

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/journal"
)

func TestLocalJournalConfigOptIn(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	t.Setenv("QUMULO_CSI_MODE", "controller")
	t.Setenv("QUMULO_ENDPOINT", "qumulo.example.com")
	t.Setenv("QUMULO_CSI_ENABLE_JOURNAL", "true")
	t.Setenv("QUMULO_CSI_STATE_DIR", stateDir)
	cfg := ConfigFromEnv("test")
	cfg.HandleKey = testHandleKey
	if !cfg.JournalEnabled {
		t.Fatal("QUMULO_CSI_ENABLE_JOURNAL=true did not enable local journaling")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid local journal config: %v", err)
	}

	t.Setenv("QUMULO_CSI_ENABLE_JOURNAL", "not-a-boolean")
	invalid := ConfigFromEnv("test")
	invalid.HandleKey = testHandleKey
	if err := invalid.Validate(); err == nil {
		t.Fatal("invalid journal toggle was accepted")
	}
}

func TestLocalJournalWiringRecoversAcrossDriverRestart(t *testing.T) {
	cfg := enterpriseTestConfig()
	cfg.StateDir = t.TempDir()
	cfg.JournalEnabled = true

	first, err := NewWithEnterpriseOptions(cfg, nil, EnterpriseOptions{})
	if err != nil {
		t.Fatalf("construct local-journal driver: %v", err)
	}
	store, ok := first.JournalStore().(*journal.LocalStore)
	if !ok || first.enterprise.journalReconciler == nil {
		t.Fatalf("local journal wiring store=%T reconciler=%p", first.JournalStore(), first.enterprise.journalReconciler)
	}
	req := enterpriseCreateRequest()
	metadata, id, err := first.journalMetadata(req)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Minute)
	if err := store.PutIntent(context.Background(), journal.IntentRecord{
		ID: id, Kind: journal.OpCreateVolume, State: journal.StatePending,
		ResourceKey: req.Name, Metadata: metadata, CreatedAt: old, UpdatedAt: old,
	}); err != nil {
		t.Fatalf("seed orphaned local intent: %v", err)
	}

	restarted, err := NewWithEnterpriseOptions(cfg, nil, EnterpriseOptions{})
	if err != nil {
		t.Fatalf("construct restarted local-journal driver: %v", err)
	}
	backend := &fakeBackend{}
	restarted.connector = storageBackendConnector{backend: backend}
	if err := restarted.InitializeEnterprise(context.Background()); err != nil {
		t.Fatalf("recover local journal: %v", err)
	}
	rec, err := restarted.JournalStore().GetIntent(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != journal.StateCommitted || backend.directory == "" {
		t.Fatalf("local orphan was not replayed: state=%s directory=%q", rec.State, backend.directory)
	}

	disabled := enterpriseTestConfig()
	disabledDriver, err := NewWithEnterpriseOptions(disabled, nil, EnterpriseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if disabledDriver.JournalStore() != nil || disabledDriver.enterprise.journalReconciler != nil {
		t.Fatal("default configuration enabled local journaling")
	}
}
