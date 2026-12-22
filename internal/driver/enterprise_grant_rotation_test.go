package driver

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func enterpriseRotationRequest(now time.Time) EnsureInitialKeyRequest {
	return EnsureInitialKeyRequest{
		GrantID:     "grant-1",
		ClusterID:   "cluster-a",
		TenantID:    "cosi",
		BucketID:    "bucket-1",
		Owner:       qumulo.Identity{AuthID: "auth-1", Name: "user-1"},
		GracePeriod: time.Hour,
		Now:         now,
	}
}

func TestProductionGrantRotationSchedulesAndRecoversDurableState(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	root := filepath.Join(t.TempDir(), "rotation")
	store, err := NewRestrictedFilesystemGrantStore(root, "cluster-a", d2TestGrantKey())
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeRotationKeys()
	mgr := NewRotationManager(store, fake, "cluster-a", time.Hour)

	initial, err := rotatedGrantForDelivery(ctx, mgr, enterpriseRotationRequest(t0), time.Hour)
	if err != nil {
		t.Fatalf("initial delivery: %v", err)
	}
	initialID := initial.Primary.AccessKeyID
	replayed, err := rotatedGrantForDelivery(ctx, mgr, enterpriseRotationRequest(t0.Add(30*time.Minute)), time.Hour)
	if err != nil {
		t.Fatalf("idempotent replay: %v", err)
	}
	if replayed.Primary.AccessKeyID != initialID || len(fake.createdIDs()) != 1 {
		t.Fatalf("replay rotated before the interval: initial=%q replay=%q created=%v", initialID, replayed.Primary.AccessKeyID, fake.createdIDs())
	}

	rotated, err := rotatedGrantForDelivery(ctx, mgr, enterpriseRotationRequest(t0.Add(2*time.Hour)), time.Hour)
	if err != nil {
		t.Fatalf("scheduled rotation: %v", err)
	}
	rotatedID := rotated.Primary.AccessKeyID
	if rotatedID == initialID || rotated.Secondary == nil || rotated.Secondary.AccessKeyID != initialID {
		t.Fatalf("production path did not use BeginRotation: %+v", rotated)
	}
	if rotated.DeliveryPending || !fake.has(initialID) || !fake.has(rotatedID) || fake.keyCount() != 2 {
		t.Fatalf("scheduled rotation did not preserve overlapping credentials: %+v keys=%d", rotated, fake.keyCount())
	}

	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("rotation directory mode = %04o, want 0700", info.Mode().Perm())
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) == 0 {
		t.Fatalf("durable rotation records missing: entries=%v err=%v", entries, err)
	}
	for _, entry := range entries {
		info, statErr := entry.Info()
		if statErr != nil {
			t.Fatal(statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("rotation state file %s mode = %04o, want 0600", entry.Name(), info.Mode().Perm())
		}
		raw, readErr := os.ReadFile(filepath.Join(root, entry.Name()))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if bytes.Contains(raw, []byte(initial.Primary.SecretAccessKey)) || bytes.Contains(raw, []byte(rotated.Primary.SecretAccessKey)) {
			t.Fatalf("rotation state stored a credential in plaintext: %s", entry.Name())
		}
	}

	// Constructing new store and manager instances exercises the same recovery
	// path as a process restart. It must replay, not rotate or revoke again.
	restartedStore, err := NewRestrictedFilesystemGrantStore(root, "cluster-a", d2TestGrantKey())
	if err != nil {
		t.Fatal(err)
	}
	restarted := NewRotationManager(restartedStore, fake, "cluster-a", time.Hour)
	afterRestart, err := rotatedGrantForDelivery(ctx, restarted, enterpriseRotationRequest(t0.Add(2*time.Hour+time.Minute)), time.Hour)
	if err != nil {
		t.Fatalf("restart replay: %v", err)
	}
	if afterRestart.Primary.AccessKeyID != rotatedID || fake.keyCount() != 2 || !fake.has(initialID) || !fake.has(rotatedID) {
		t.Fatalf("restart changed active credentials: primary=%q keys=%d", afterRestart.Primary.AccessKeyID, fake.keyCount())
	}
}

func TestProductionGrantRotationRecoversInterruptedDelivery(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	store, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeRotationKeys()
	mgr := NewRotationManager(store, fake, "cluster-a", time.Hour)
	initial, err := rotatedGrantForDelivery(ctx, mgr, enterpriseRotationRequest(t0), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := mgr.BeginRotation(ctx, "grant-1", t0.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !pending.DeliveryPending {
		t.Fatal("test requires an interrupted, unconfirmed rotation")
	}

	restarted := NewRotationManager(store, fake, "cluster-a", time.Hour)
	recovered, err := rotatedGrantForDelivery(ctx, restarted, enterpriseRotationRequest(t0.Add(2*time.Hour+time.Minute)), time.Hour)
	if err != nil {
		t.Fatalf("recover interrupted rotation: %v", err)
	}
	if recovered.Primary.AccessKeyID != pending.Primary.AccessKeyID || recovered.DeliveryPending {
		t.Fatalf("interrupted primary was not recovered and confirmed: %+v", recovered)
	}
	if !fake.has(initial.Primary.AccessKeyID) || !fake.has(pending.Primary.AccessKeyID) || fake.keyCount() != 2 {
		t.Fatalf("interrupted rotation invalidated a delivered or active key: keys=%d", fake.keyCount())
	}
}

func TestEnsureInitialKeyFailsClosedWhenRotationStateIsLost(t *testing.T) {
	ctx := context.Background()
	store, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeRotationKeys()
	owner := qumulo.Identity{AuthID: "auth-1", Name: "user-1"}
	delivered, err := fake.CreateAccessKey(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewRotationManager(store, fake, "cluster-a", time.Hour)
	rec, err := mgr.EnsureInitialKey(ctx, enterpriseRotationRequest(time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)))
	if !errors.Is(err, ErrGrantRotationStateLost) || rec != nil {
		t.Fatalf("missing-state initialization = (%+v, %v), want ErrGrantRotationStateLost", rec, err)
	}
	if !fake.has(delivered.AccessKeyID) || len(fake.deleteCalls) != 0 || len(fake.createdIDs()) != 1 {
		t.Fatalf("missing state invalidated an already-delivered key: created=%v deletes=%v", fake.createdIDs(), fake.deleteCalls)
	}
	if _, _, loadErr := store.LoadGrantRecord(ctx, "grant-1"); !errors.Is(loadErr, ErrGrantRecordNotFound) {
		t.Fatalf("failed-closed initialization wrote replacement state: %v", loadErr)
	}
}
