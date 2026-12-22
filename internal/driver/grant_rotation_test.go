package driver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func d2TestGrantKey() DedicatedGrantKey {
	// 32 distinct-ish deterministic bytes; clearly fixture material only.
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i*7 + 3)
	}
	return DedicatedGrantKey(key)
}

func TestDedicatedGrantKeyValidation(t *testing.T) {
	tests := []struct {
		name    string
		key     []byte
		wantErr bool
	}{
		{"missing/empty", nil, true},
		{"empty slice", []byte{}, true},
		{"short 31 bytes", bytes.Repeat([]byte{0x11, 0x22, 0x33, 0x44}, 8)[:31], true},
		{"all identical", bytes.Repeat([]byte{'a'}, 32), true},
		{"repeated short pattern", bytes.Repeat([]byte("abcd"), 8), true},
		{"placeholder repeated", bytes.Repeat([]byte("changeme"), 4), true},
		{"valid 32 bytes", []byte("0123456789abcdef0123456789abcdef"), false},
		{"valid 64 bytes", append([]byte("0123456789abcdef0123456789abcdef"), []byte("fedcba9876543210fedcba9876543210")...), false},
		{"valid binary", func() []byte {
			b := make([]byte, 32)
			for i := range b {
				b[i] = byte(i + 1)
			}
			return b
		}(), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateDedicatedGrantKey(tc.key)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateDedicatedGrantKey() error = %v, wantErr %v", err, tc.wantErr)
			}
			if err != nil && !errors.Is(err, ErrGrantKeyInvalid) {
				t.Fatalf("error %v does not wrap ErrGrantKeyInvalid", err)
			}
		})
	}

	// Store construction must reject missing, short, and low-entropy keys.
	badProviders := []struct {
		name string
		p    GrantKeyProvider
	}{
		{"nil provider", nil},
		{"empty provider", GrantKeyProviderFunc(func() ([]byte, error) { return nil, nil })},
		{"invalid provider error", GrantKeyProviderFunc(func() ([]byte, error) { return nil, errors.New("absent") })},
		{"short key", GrantKeyProviderFunc(func() ([]byte, error) { return []byte("too-short"), nil })},
		{"low entropy", GrantKeyProviderFunc(func() ([]byte, error) { return bytes.Repeat([]byte{0}, 32), nil })},
	}
	for _, tc := range badProviders {
		t.Run("constructor rejects "+tc.name, func(t *testing.T) {
			if _, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster", tc.p); err == nil || !errors.Is(err, ErrGrantKeyInvalid) {
				t.Fatalf("NewSecretGrantStore error = %v, want ErrGrantKeyInvalid", err)
			}
			if _, err := NewRestrictedFilesystemGrantStore(filepath.Join(t.TempDir(), "g"), "cluster", tc.p); err == nil || !errors.Is(err, ErrGrantKeyInvalid) {
				t.Fatalf("NewRestrictedFilesystemGrantStore error = %v, want ErrGrantKeyInvalid", err)
			}
		})
	}

	// A dedicated key requirement must not silently fall back to credentials.
	t.Run("no REST fallback when dedicated key required", func(t *testing.T) {
		fallback := []byte("rest-token-or-password-fallback-must-not-be-used")
		if _, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster", nil, WithLegacyGrantKeyFallback(fallback)); err == nil || !errors.Is(err, ErrGrantKeyInvalid) {
			t.Fatalf("NewSecretGrantStore error = %v, want ErrGrantKeyInvalid", err)
		}
		if _, err := NewRestrictedFilesystemGrantStore(filepath.Join(t.TempDir(), "g"), "cluster", nil, WithLegacyGrantKeyFallback(fallback)); err == nil || !errors.Is(err, ErrGrantKeyInvalid) {
			t.Fatalf("NewRestrictedFilesystemGrantStore error = %v, want ErrGrantKeyInvalid", err)
		}
		// Explicit opt-out allows the legacy derivation path.
		if _, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster", nil,
			WithRequireDedicatedGrantKey(false), WithLegacyGrantKeyFallback(fallback)); err != nil {
			t.Fatalf("explicit legacy fallback rejected: %v", err)
		}
	})

	t.Run("valid key accepted", func(t *testing.T) {
		if _, err := NewDedicatedGrantKey([]byte(d2TestGrantKey())); err != nil {
			t.Fatalf("NewDedicatedGrantKey valid key rejected: %v", err)
		}
		if _, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster", d2TestGrantKey()); err != nil {
			t.Fatalf("NewSecretGrantStore valid key rejected: %v", err)
		}
	})
}

func TestGrantEnvelopeV2RejectsTamperTruncationWrongAADAndDowngrade(t *testing.T) {
	key := []byte(d2TestGrantKey())
	plain := []byte(`{"grant_id":"grant-1","revision":7}`)
	env, err := SealGrantEnvelopeV2(key, "cluster-a", "grant-1", plain)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(env, []byte(grantEnvelopeMagic)) {
		t.Fatal("envelope missing v2 magic")
	}
	if bytes.Contains(env, plain) {
		t.Fatal("envelope leaked plaintext")
	}
	got, err := OpenGrantEnvelopeV2(key, "cluster-a", "grant-1", env)
	if err != nil {
		t.Fatalf("round-trip Open: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("round-trip plaintext = %q, want %q", got, plain)
	}

	reject := func(name string, e []byte, clusterID, grantID string) {
		t.Helper()
		_, err := OpenGrantEnvelopeV2(key, clusterID, grantID, e)
		if err == nil {
			t.Fatalf("%s: Open unexpectedly succeeded", name)
		}
		if !errors.Is(err, ErrGrantRecordIntegrity) {
			t.Fatalf("%s: error %v does not wrap ErrGrantRecordIntegrity", name, err)
		}
		if !errors.Is(err, qumulo.ErrGrantRecord) {
			t.Fatalf("%s: error %v does not wrap qumulo.ErrGrantRecord", name, err)
		}
	}

	tampered := append([]byte(nil), env...)
	tampered[len(tampered)-1] ^= 0x01
	reject("tampered tag", tampered, "cluster-a", "grant-1")

	tamperedMid := append([]byte(nil), env...)
	tamperedMid[len(grantEnvelopeMagic)+5] ^= 0x80
	reject("tampered ciphertext", tamperedMid, "cluster-a", "grant-1")

	reject("truncated half", env[:len(env)/2], "cluster-a", "grant-1")
	reject("truncated tail", env[:len(env)-1], "cluster-a", "grant-1")
	reject("header only", env[:len(grantEnvelopeMagic)], "cluster-a", "grant-1")
	reject("wrong grant ID AAD", env, "cluster-a", "grant-2")
	reject("wrong cluster ID AAD", env, "cluster-b", "grant-1")

	downgradedMagic := append([]byte("QGR1\x00"), env[len(grantEnvelopeMagic):]...)
	reject("downgraded magic", downgradedMagic, "cluster-a", "grant-1")
	reject("legacy v1 blob", []byte(`{"access_key_id":"legacy"}`), "cluster-a", "grant-1")
	reject("empty envelope", nil, "cluster-a", "grant-1")

	// Wrong key material must fail authentication as well.
	otherKey := make([]byte, 32)
	for i := range otherKey {
		otherKey[i] = byte(i + 101)
	}
	if _, err := OpenGrantEnvelopeV2(otherKey, "cluster-a", "grant-1", env); !errors.Is(err, ErrGrantRecordIntegrity) {
		t.Fatalf("wrong key error = %v, want ErrGrantRecordIntegrity", err)
	}
}

func TestSecretGrantStoreCASRoundTripAndStaleRevision(t *testing.T) {
	ctx := context.Background()
	backend := NewMemorySecretBackend()
	store, err := NewSecretGrantStore(backend, "cluster-a", d2TestGrantKey())
	if err != nil {
		t.Fatal(err)
	}
	first := []byte(`{"record":"first","secret_marker":"never-plaintext-on-backend"}`)
	rev1, err := store.SaveGrantRecord(ctx, "grant-1", first, 0)
	if err != nil {
		t.Fatalf("create save: %v", err)
	}
	if rev1 == 0 {
		t.Fatal("expected non-zero revision")
	}
	raw, backendRev, err := backend.GetSecret(ctx, store.backendKey("grant-1"))
	if err != nil {
		t.Fatalf("backend get: %v", err)
	}
	if backendRev != rev1 {
		t.Fatalf("backend revision = %d, want %d", backendRev, rev1)
	}
	if !bytes.HasPrefix(raw, []byte(grantEnvelopeMagic)) {
		t.Fatal("backend did not store a v2 envelope")
	}
	if bytes.Contains(raw, []byte("never-plaintext-on-backend")) {
		t.Fatal("backend stored plaintext record")
	}

	loaded, loadedRev, err := store.LoadGrantRecord(ctx, "grant-1")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !bytes.Equal(loaded, first) || loadedRev != rev1 {
		t.Fatalf("load = (%q, %d), want (%q, %d)", loaded, loadedRev, first, rev1)
	}

	// Create-only CAS and stale/unknown revisions must be rejected.
	if _, err := store.SaveGrantRecord(ctx, "grant-1", []byte("other"), 0); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("duplicate create error = %v, want ErrRevisionConflict", err)
	}
	if _, err := store.SaveGrantRecord(ctx, "grant-1", []byte("other"), rev1+99); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("stale revision error = %v, want ErrRevisionConflict", err)
	}

	second := []byte(`{"record":"second"}`)
	rev2, err := store.SaveGrantRecord(ctx, "grant-1", second, rev1)
	if err != nil {
		t.Fatalf("update save: %v", err)
	}
	if rev2 <= rev1 {
		t.Fatalf("revision did not advance: %d -> %d", rev1, rev2)
	}
	loaded, loadedRev, err = store.LoadGrantRecord(ctx, "grant-1")
	if err != nil || !bytes.Equal(loaded, second) || loadedRev != rev2 {
		t.Fatalf("load after update = (%q, %d, %v), want (%q, %d, nil)", loaded, loadedRev, err, second, rev2)
	}

	// Stale delete must not remove the record.
	if err := store.DeleteGrantRecord(ctx, "grant-1", rev1); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("stale delete error = %v, want ErrRevisionConflict", err)
	}
	if _, _, err := store.LoadGrantRecord(ctx, "grant-1"); err != nil {
		t.Fatalf("record disappeared after stale delete: %v", err)
	}
	if err := store.DeleteGrantRecord(ctx, "grant-1", rev2); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, _, err := store.LoadGrantRecord(ctx, "grant-1"); !errors.Is(err, ErrGrantRecordNotFound) {
		t.Fatalf("load after delete error = %v, want ErrGrantRecordNotFound", err)
	}
	// Deleting an absent record is idempotent through the store.
	if err := store.DeleteGrantRecord(ctx, "grant-1", 0); err != nil {
		t.Fatalf("idempotent delete: %v", err)
	}

	// A tampered backend value fails closed with an integrity error.
	if _, err := store.SaveGrantRecord(ctx, "grant-2", first, 0); err != nil {
		t.Fatal(err)
	}
	raw, rev, err := backend.GetSecret(ctx, store.backendKey("grant-2"))
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0x01
	if _, err := backend.PutSecret(ctx, store.backendKey("grant-2"), raw, rev); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.LoadGrantRecord(ctx, "grant-2"); !errors.Is(err, ErrGrantRecordIntegrity) {
		t.Fatalf("tampered backend load error = %v, want ErrGrantRecordIntegrity", err)
	}
}

func TestRestrictedFilesystemGrantStoreModesAndCAS(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "grants")
	store, err := NewRestrictedFilesystemGrantStore(root, "cluster-a", d2TestGrantKey())
	if err != nil {
		t.Fatal(err)
	}
	first := []byte(`{"record":"first"}`)
	rev1, err := store.SaveGrantRecord(ctx, "grant-1", first, 0)
	if err != nil {
		t.Fatalf("create save: %v", err)
	}
	dirInfo, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := dirInfo.Mode().Perm(); got != 0700 {
		t.Fatalf("grant dir mode = %04o, want 0700", got)
	}
	path := filepath.Join(root, "grant-1.grant.v2")
	fileInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fileInfo.Mode().Perm(); got != 0600 {
		t.Fatalf("grant file mode = %04o, want 0600", got)
	}
	got, rev, err := store.LoadGrantRecord(ctx, "grant-1")
	if err != nil || !bytes.Equal(got, first) || rev != rev1 {
		t.Fatalf("load = (%q, %d, %v), want (%q, %d, nil)", got, rev, err, first, rev1)
	}

	// CAS update with correct revision works; stale revision is rejected.
	second := []byte(`{"record":"second"}`)
	rev2, err := store.SaveGrantRecord(ctx, "grant-1", second, rev1)
	if err != nil {
		t.Fatalf("update save: %v", err)
	}
	if rev2 <= rev1 {
		t.Fatalf("revision did not advance: %d -> %d", rev1, rev2)
	}
	if _, err := store.SaveGrantRecord(ctx, "grant-1", []byte("stale"), rev1); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("stale update error = %v, want ErrRevisionConflict", err)
	}

	// Reject permissive file modes on both read and write.
	for _, mode := range []os.FileMode{0644, 0640, 0660, 0604, 0000} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.LoadGrantRecord(ctx, "grant-1"); !errors.Is(err, ErrGrantPermissions) {
			t.Fatalf("file mode %04o: load error = %v, want ErrGrantPermissions", mode, err)
		}
		if _, err := store.SaveGrantRecord(ctx, "grant-1", []byte("overwrite"), rev2); !errors.Is(err, ErrGrantPermissions) {
			t.Fatalf("file mode %04o: save error = %v, want ErrGrantPermissions", mode, err)
		}
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}

	// Reject permissive directory modes on both read and write.
	for _, mode := range []os.FileMode{0755, 0750, 0705, 0777} {
		if err := os.Chmod(root, mode); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.LoadGrantRecord(ctx, "grant-1"); !errors.Is(err, ErrGrantPermissions) {
			t.Fatalf("dir mode %04o: load error = %v, want ErrGrantPermissions", mode, err)
		}
		if _, err := store.SaveGrantRecord(ctx, "grant-1", []byte("overwrite"), rev2); !errors.Is(err, ErrGrantPermissions) {
			t.Fatalf("dir mode %04o: save error = %v, want ErrGrantPermissions", mode, err)
		}
	}
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	// Restrictive modes succeed again.
	got, rev, err = store.LoadGrantRecord(ctx, "grant-1")
	if err != nil || !bytes.Equal(got, second) || rev != rev2 {
		t.Fatalf("load after restoring modes = (%q, %d, %v)", got, rev, err)
	}

	// Pre-existing permissive root is rejected on write.
	permissiveRoot := filepath.Join(t.TempDir(), "permissive")
	if err := os.Mkdir(permissiveRoot, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(permissiveRoot, 0755); err != nil {
		t.Fatal(err)
	}
	permissiveStore, err := NewRestrictedFilesystemGrantStore(permissiveRoot, "cluster-a", d2TestGrantKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := permissiveStore.SaveGrantRecord(ctx, "grant-1", []byte("x"), 0); !errors.Is(err, ErrGrantPermissions) {
		t.Fatalf("permissive root save error = %v, want ErrGrantPermissions", err)
	}

	// Corrupt/truncated records fail closed and are never overwritten.
	if err := os.WriteFile(path, []byte("truncated"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.LoadGrantRecord(ctx, "grant-1"); !errors.Is(err, ErrGrantRecordIntegrity) {
		t.Fatalf("corrupt load error = %v, want ErrGrantRecordIntegrity", err)
	}
	if _, err := store.SaveGrantRecord(ctx, "grant-1", []byte("replace"), rev2); !errors.Is(err, ErrGrantRecordIntegrity) {
		t.Fatalf("corrupt overwrite error = %v, want ErrGrantRecordIntegrity", err)
	}

	// Missing record and missing root are reported as not found.
	if _, _, err := store.LoadGrantRecord(ctx, "missing"); !errors.Is(err, ErrGrantRecordNotFound) {
		t.Fatalf("missing load error = %v, want ErrGrantRecordNotFound", err)
	}
	missingStore, err := NewRestrictedFilesystemGrantStore(filepath.Join(t.TempDir(), "absent"), "cluster-a", d2TestGrantKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := missingStore.LoadGrantRecord(ctx, "missing"); !errors.Is(err, ErrGrantRecordNotFound) {
		t.Fatalf("missing root load error = %v, want ErrGrantRecordNotFound", err)
	}
}

type fakeRotationKeys struct {
	mu          sync.Mutex
	seq         int
	keys        map[string]qumulo.AccessKey
	created     []string
	deleteCalls []string
	deleteErrs  map[string]error
	createErr   error
}

func newFakeRotationKeys() *fakeRotationKeys {
	return &fakeRotationKeys{
		keys:       make(map[string]qumulo.AccessKey),
		deleteErrs: make(map[string]error),
	}
}

func (f *fakeRotationKeys) CreateAccessKey(_ context.Context, owner qumulo.Identity) (*qumulo.AccessKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return nil, f.createErr
	}
	f.seq++
	id := fmt.Sprintf("AKIAFIXTURE%04d", f.seq)
	k := qumulo.AccessKey{
		AccessKeyID:     id,
		SecretAccessKey: fmt.Sprintf("fixture-secret-%04d", f.seq),
		Owner:           owner,
		CreationTime:    "2026-01-01T00:00:00Z",
	}
	f.keys[id] = k
	f.created = append(f.created, id)
	copyK := k
	return &copyK, nil
}

func (f *fakeRotationKeys) DeleteAccessKey(_ context.Context, accessKeyID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteCalls = append(f.deleteCalls, accessKeyID)
	if err := f.deleteErrs[accessKeyID]; err != nil {
		return err
	}
	if _, ok := f.keys[accessKeyID]; !ok {
		return &qumulo.APIError{
			StatusCode:  404,
			ErrorClass:  qumulo.ErrClassRESTNotFound,
			Description: "access key not found",
		}
	}
	delete(f.keys, accessKeyID)
	return nil
}

func (f *fakeRotationKeys) ListAccessKeys(_ context.Context, _ string) ([]qumulo.AccessKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]qumulo.AccessKey, 0, len(f.keys))
	for _, k := range f.keys {
		out = append(out, k)
	}
	return out, nil
}

func (f *fakeRotationKeys) setDeleteError(id string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		delete(f.deleteErrs, id)
		return
	}
	f.deleteErrs[id] = err
}

func (f *fakeRotationKeys) keyCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.keys)
}

func (f *fakeRotationKeys) has(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.keys[id]
	return ok
}

func (f *fakeRotationKeys) forgetKey(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.keys, id)
}

func (f *fakeRotationKeys) createdIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.created...)
}

func d2NewRotationFixture(t *testing.T) (*RotationManager, *fakeRotationKeys, *SecretGrantStore, context.Context) {
	t.Helper()
	ctx := context.Background()
	store, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeRotationKeys()
	mgr := NewRotationManager(store, fake, "cluster-a", time.Hour)
	return mgr, fake, store, ctx
}

func d2EnsureInitial(t *testing.T, ctx context.Context, mgr *RotationManager, now time.Time) *GrantRotationRecord {
	t.Helper()
	rec, err := mgr.EnsureInitialKey(ctx, EnsureInitialKeyRequest{
		GrantID:     "grant-1",
		ClusterID:   "cluster-a",
		BucketID:    "bucket-1",
		Owner:       qumulo.Identity{AuthID: "auth-1", Name: "user-1"},
		GracePeriod: time.Hour,
		Now:         now,
	})
	if err != nil {
		t.Fatalf("EnsureInitialKey: %v", err)
	}
	return rec
}

func TestRotationManagerOverlappingLifecycle(t *testing.T) {
	mgr, fake, store, ctx := d2NewRotationFixture(t)
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	grace := time.Hour

	// Initial key creation and idempotent replay.
	initial := d2EnsureInitial(t, ctx, mgr, t0)
	if initial.Primary == nil || initial.Secondary != nil {
		t.Fatalf("unexpected initial record: %+v", initial)
	}
	if initial.Primary.State != KeyStateActive || !initial.Primary.ExpiresAt.IsZero() {
		t.Fatalf("initial primary state/expiry = %q/%s, want active/zero", initial.Primary.State, initial.Primary.ExpiresAt)
	}
	if initial.Generation != 1 || initial.Revision != 1 {
		t.Fatalf("initial generation/revision = %d/%d, want 1/1", initial.Generation, initial.Revision)
	}
	if fake.keyCount() != 1 {
		t.Fatalf("key count after initial = %d, want 1", fake.keyCount())
	}
	replayed, err := mgr.EnsureInitialKey(ctx, EnsureInitialKeyRequest{
		GrantID:   "grant-1",
		ClusterID: "cluster-a",
		BucketID:  "bucket-1",
		Owner:     qumulo.Identity{AuthID: "auth-1", Name: "user-1"},
		Now:       t0.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("replayed EnsureInitialKey: %v", err)
	}
	if replayed.Primary.AccessKeyID != initial.Primary.AccessKeyID || replayed.Primary.SecretAccessKey != initial.Primary.SecretAccessKey {
		t.Fatal("EnsureInitialKey replay changed the primary key")
	}
	if fake.keyCount() != 1 || len(fake.createdIDs()) != 1 {
		t.Fatalf("EnsureInitialKey replay minted a duplicate key: keys=%d created=%v", fake.keyCount(), fake.createdIDs())
	}

	// First rotation: two keys are active during the grace window.
	rotateAt := t0.Add(time.Minute)
	rotated, err := mgr.BeginRotation(ctx, "grant-1", rotateAt)
	if err != nil {
		t.Fatalf("BeginRotation: %v", err)
	}
	if rotated.Primary == nil || rotated.Secondary == nil {
		t.Fatalf("rotation did not produce primary+secondary: %+v", rotated)
	}
	if rotated.Primary.AccessKeyID == initial.Primary.AccessKeyID {
		t.Fatal("rotation did not mint a new primary")
	}
	if rotated.Secondary.AccessKeyID != initial.Primary.AccessKeyID {
		t.Fatalf("secondary ID = %q, want former primary %q", rotated.Secondary.AccessKeyID, initial.Primary.AccessKeyID)
	}
	if rotated.Secondary.State != KeyStateDraining {
		t.Fatalf("secondary state = %q, want draining", rotated.Secondary.State)
	}
	wantExpiry := rotateAt.Add(grace)
	if rotated.Generation != 2 || rotated.Revision != 2 {
		t.Fatalf("rotation generation/revision = %d/%d, want 2/2", rotated.Generation, rotated.Revision)
	}
	if fake.keyCount() != 2 || !fake.has(initial.Primary.AccessKeyID) || !fake.has(rotated.Primary.AccessKeyID) {
		t.Fatalf("expected two active keys during grace window, fake keys=%d", fake.keyCount())
	}
	if !rotated.DeliveryPending || !rotated.Secondary.ExpiresAt.IsZero() {
		t.Fatalf("retirement interval started before credential delivery confirmation: %+v", rotated.Secondary)
	}
	confirmed, err := mgr.ConfirmCredentialDelivery(ctx, "grant-1", rotated.Primary.AccessKeyID, rotateAt)
	if err != nil {
		t.Fatalf("ConfirmCredentialDelivery: %v", err)
	}
	if !confirmed.Secondary.ExpiresAt.Equal(wantExpiry) {
		t.Fatalf("confirmed secondary expiry = %s, want %s", confirmed.Secondary.ExpiresAt, wantExpiry)
	}
	rotated = confirmed

	// A second rotation during the grace window must be blocked.
	beforeGraceEnd := rotateAt.Add(grace / 2)
	blocked, err := mgr.BeginRotation(ctx, "grant-1", beforeGraceEnd)
	if !errors.Is(err, ErrRotationInProgress) {
		t.Fatalf("second BeginRotation error = %v, want ErrRotationInProgress", err)
	}
	if blocked == nil || blocked.Primary.AccessKeyID != rotated.Primary.AccessKeyID || blocked.Secondary == nil {
		t.Fatalf("blocked BeginRotation returned unexpected record: %+v", blocked)
	}
	if fake.keyCount() != 2 || len(fake.createdIDs()) != 2 {
		t.Fatalf("blocked BeginRotation leaked a key: keys=%d created=%v", fake.keyCount(), fake.createdIDs())
	}

	// Reaping before expiry is a no-op.
	earlyReap, err := mgr.ReapExpiredSecondary(ctx, "grant-1", beforeGraceEnd)
	if err != nil {
		t.Fatalf("early ReapExpiredSecondary: %v", err)
	}
	if earlyReap.Secondary == nil || earlyReap.Secondary.AccessKeyID != initial.Primary.AccessKeyID {
		t.Fatalf("early reap cleared secondary: %+v", earlyReap)
	}
	if !fake.has(initial.Primary.AccessKeyID) {
		t.Fatal("early reap deleted the secondary key")
	}

	// After the grace window the secondary is revoked and cleared.
	afterGrace := wantExpiry.Add(time.Second)
	reaped, err := mgr.ReapExpiredSecondary(ctx, "grant-1", afterGrace)
	if err != nil {
		t.Fatalf("ReapExpiredSecondary: %v", err)
	}
	if reaped.Secondary != nil {
		t.Fatalf("reaped record still has secondary: %+v", reaped.Secondary)
	}
	if reaped.Revision != rotated.Revision+1 {
		t.Fatalf("reap revision = %d, want %d", reaped.Revision, rotated.Revision+1)
	}
	if fake.has(initial.Primary.AccessKeyID) {
		t.Fatal("expired secondary key was not revoked on the backend")
	}
	if !fake.has(rotated.Primary.AccessKeyID) || fake.keyCount() != 1 {
		t.Fatalf("reap damaged primary key: keys=%d", fake.keyCount())
	}
	persisted, _, err := store.LoadGrantRecord(ctx, "grant-1")
	if err != nil {
		t.Fatalf("load after reap: %v", err)
	}
	persistedRec, err := mgr.decodeRecord("grant-1", persisted)
	if err != nil || persistedRec.Secondary != nil {
		t.Fatalf("persisted record after reap = %+v, err=%v", persistedRec, err)
	}

	// A subsequent rotation succeeds and uses the previous primary as the new
	// draining secondary.
	nextAt := afterGrace.Add(time.Minute)
	next, err := mgr.BeginRotation(ctx, "grant-1", nextAt)
	if err != nil {
		t.Fatalf("subsequent BeginRotation: %v", err)
	}
	if next.Primary.AccessKeyID == rotated.Primary.AccessKeyID || next.Secondary == nil || next.Secondary.AccessKeyID != rotated.Primary.AccessKeyID {
		t.Fatalf("subsequent rotation record unexpected: %+v", next)
	}
	if next.Generation != 3 || next.Revision != reaped.Revision+1 {
		t.Fatalf("subsequent generation/revision = %d/%d, want 3/%d", next.Generation, next.Revision, reaped.Revision+1)
	}
	if fake.keyCount() != 2 || !fake.has(rotated.Primary.AccessKeyID) || !fake.has(next.Primary.AccessKeyID) {
		t.Fatalf("subsequent rotation keys unexpected: count=%d", fake.keyCount())
	}
}

func TestRotationManagerForceReapExpired(t *testing.T) {
	mgr, fake, _, ctx := d2NewRotationFixture(t)
	t0 := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	initial := d2EnsureInitial(t, ctx, mgr, t0)
	rotated, err := mgr.BeginRotation(ctx, "grant-1", t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	rotated, err = mgr.ConfirmCredentialDelivery(ctx, "grant-1", rotated.Primary.AccessKeyID, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	expiredAt := rotated.Secondary.ExpiresAt.Add(time.Second)

	// Expired secondary without ForceReapExpired is still blocked.
	mgr.ForceReapExpired = false
	if _, err := mgr.BeginRotation(ctx, "grant-1", expiredAt); !errors.Is(err, ErrRotationInProgress) {
		t.Fatalf("expired rotation without force error = %v, want ErrRotationInProgress", err)
	}
	if fake.keyCount() != 2 || len(fake.createdIDs()) != 2 {
		t.Fatalf("blocked expired rotation changed keys: count=%d created=%v", fake.keyCount(), fake.createdIDs())
	}

	// Force also cannot bypass an unexpired grace window.
	mgr.ForceReapExpired = true
	if _, err := mgr.BeginRotation(ctx, "grant-1", rotated.Primary.ActivatedAt.Add(time.Minute)); !errors.Is(err, ErrRotationInProgress) {
		t.Fatalf("unexpired forced rotation error = %v, want ErrRotationInProgress", err)
	}

	next, err := mgr.BeginRotation(ctx, "grant-1", expiredAt)
	if err != nil {
		t.Fatalf("forced expired rotation: %v", err)
	}
	if fake.has(initial.Primary.AccessKeyID) {
		t.Fatal("forced rotation did not revoke expired secondary")
	}
	if !fake.has(rotated.Primary.AccessKeyID) || !fake.has(next.Primary.AccessKeyID) {
		t.Fatal("forced rotation lost a required key")
	}
	if next.Secondary == nil || next.Secondary.AccessKeyID != rotated.Primary.AccessKeyID {
		t.Fatalf("forced rotation secondary = %+v, want %s", next.Secondary, rotated.Primary.AccessKeyID)
	}
	if fake.keyCount() != 2 {
		t.Fatalf("key count after forced rotation = %d, want 2", fake.keyCount())
	}
}

type faultGrantStore struct {
	GrantRecordStore
	mu      sync.Mutex
	saveErr error
}

func (s *faultGrantStore) SaveGrantRecord(ctx context.Context, grantID string, data []byte, expectedRevision uint64) (uint64, error) {
	s.mu.Lock()
	err := s.saveErr
	s.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return s.GrantRecordStore.SaveGrantRecord(ctx, grantID, data, expectedRevision)
}

func (s *faultGrantStore) setSaveErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saveErr = err
}

type finalSaveFaultStore struct {
	GrantRecordStore
	mu      sync.Mutex
	intent  bool
	saveErr error
	calls   int
}

func isPendingMintPayload(data []byte) bool {
	var rec GrantRotationRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return false
	}
	return rec.PendingMint != nil
}

func (s *finalSaveFaultStore) SaveGrantRecord(ctx context.Context, grantID string, data []byte, expectedRevision uint64) (uint64, error) {
	s.mu.Lock()
	s.calls++
	fail := s.saveErr != nil
	if s.intent {
		fail = fail && isPendingMintPayload(data)
	} else {
		fail = fail && !isPendingMintPayload(data)
	}
	err := s.saveErr
	s.mu.Unlock()
	if fail {
		return 0, err
	}
	return s.GrantRecordStore.SaveGrantRecord(ctx, grantID, data, expectedRevision)
}

func TestRotationManagerRollbackOnPersistFailureRevokesNewKey(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		intent bool
		err    error
	}{
		{"intent persist failure mints nothing", true, errors.New("injected intent persist failure")},
		{"final persist failure rolls back new key", false, errors.New("injected final persist failure")},
		{"final CAS conflict rolls back new key", false, fmt.Errorf("%w: injected stale revision", ErrRevisionConflict)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			baseStore, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
			if err != nil {
				t.Fatal(err)
			}
			fake := newFakeRotationKeys()
			initialMgr := NewRotationManager(baseStore, fake, "cluster-a", time.Hour)
			t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
			initial := d2EnsureInitial(t, ctx, initialMgr, t0)

			faulty := &finalSaveFaultStore{GrantRecordStore: baseStore, intent: tc.intent, saveErr: tc.err}
			mgr := NewRotationManager(faulty, fake, "cluster-a", time.Hour)
			mgr.ForceReapExpired = true

			_, err = mgr.BeginRotation(ctx, "grant-1", t0.Add(time.Minute))
			if err == nil {
				t.Fatal("BeginRotation unexpectedly succeeded with failing persist")
			}
			if !tc.intent && strings.Contains(tc.name, "CAS conflict") && !errors.Is(err, ErrRevisionConflict) {
				t.Fatalf("error %v does not wrap ErrRevisionConflict", err)
			}

			created := fake.createdIDs()
			if tc.intent {
				if len(created) != 1 {
					t.Fatalf("created keys = %v, want only the initial key when intent persist fails", created)
				}
				if fake.keyCount() != 1 || !fake.has(initial.Primary.AccessKeyID) {
					t.Fatalf("intent failure changed keys: %d", fake.keyCount())
				}
			} else {
				if len(created) != 2 {
					t.Fatalf("created keys = %v, want initial + one rolled-back candidate", created)
				}
				rolledBackID := created[1]
				if fake.has(rolledBackID) {
					t.Fatalf("newly minted key %s leaked after persist failure", rolledBackID)
				}
				if fake.keyCount() != 1 || !fake.has(initial.Primary.AccessKeyID) {
					t.Fatalf("existing primary damaged by rollback: keys=%d", fake.keyCount())
				}
			}

			// Durable record remains the original one-key state.
			data, _, err := baseStore.LoadGrantRecord(ctx, "grant-1")
			if err != nil {
				t.Fatal(err)
			}
			rec, err := mgr.decodeRecord("grant-1", data)
			if err != nil {
				t.Fatal(err)
			}
			if rec.Primary.AccessKeyID != initial.Primary.AccessKeyID || rec.Secondary != nil || rec.Generation != 1 || rec.Revision != 1 {
				t.Fatalf("record changed despite failed persist: %+v", rec)
			}
			// A later retry reconciles any fenced intent left by the failure
			// and completes a normal rotation.
			retryMgr := NewRotationManager(baseStore, fake, "cluster-a", time.Hour)
			if _, err := retryMgr.BeginRotation(ctx, "grant-1", t0.Add(2*time.Minute)); err != nil {
				t.Fatalf("retry BeginRotation after failed persist: %v", err)
			}
		})
	}
}

func TestRotationManagerFailClosedOnDeleteErrors(t *testing.T) {
	ctx := context.Background()
	t.Run("reap keeps secondary on ambiguous delete error", func(t *testing.T) {
		mgr, fake, store, _ := d2NewRotationFixture(t)
		t0 := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
		initial := d2EnsureInitial(t, ctx, mgr, t0)
		rotated, err := mgr.BeginRotation(ctx, "grant-1", t0.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		rotated, err = mgr.ConfirmCredentialDelivery(ctx, "grant-1", rotated.Primary.AccessKeyID, t0.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		ambiguous := errors.New("backend timeout while deleting key")
		fake.setDeleteError(initial.Primary.AccessKeyID, ambiguous)
		afterGrace := rotated.Secondary.ExpiresAt.Add(time.Second)
		if _, err := mgr.ReapExpiredSecondary(ctx, "grant-1", afterGrace); err == nil || !errors.Is(err, ambiguous) {
			t.Fatalf("ReapExpiredSecondary error = %v, want wrapped ambiguous error", err)
		}
		// Secondary must remain persisted so a retry can revoke it.
		data, _, err := store.LoadGrantRecord(ctx, "grant-1")
		if err != nil {
			t.Fatal(err)
		}
		rec, err := mgr.decodeRecord("grant-1", data)
		if err != nil {
			t.Fatal(err)
		}
		if rec.Secondary == nil || rec.Secondary.AccessKeyID != initial.Primary.AccessKeyID {
			t.Fatalf("secondary was dropped despite delete failure: %+v", rec)
		}
		if !fake.has(initial.Primary.AccessKeyID) {
			t.Fatal("test fake unexpectedly lost secondary key")
		}
		// Clearing the backend error lets a later reconcile finish revocation.
		fake.setDeleteError(initial.Primary.AccessKeyID, nil)
		reaped, err := mgr.ReapExpiredSecondary(ctx, "grant-1", afterGrace)
		if err != nil {
			t.Fatalf("retry ReapExpiredSecondary: %v", err)
		}
		if reaped.Secondary != nil || fake.has(initial.Primary.AccessKeyID) {
			t.Fatal("retry reap did not revoke and clear secondary")
		}
		if !fake.has(rotated.Primary.AccessKeyID) {
			t.Fatal("retry reap damaged primary key")
		}
	})

	t.Run("revoke all keeps record on ambiguous delete error", func(t *testing.T) {
		mgr, fake, store, _ := d2NewRotationFixture(t)
		t0 := time.Date(2026, 4, 2, 0, 0, 0, 0, time.UTC)
		initial := d2EnsureInitial(t, ctx, mgr, t0)
		rotated, err := mgr.BeginRotation(ctx, "grant-1", t0.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		ambiguous := errors.New("ambiguous delete failure")
		fake.setDeleteError(initial.Primary.AccessKeyID, ambiguous)
		err = mgr.RevokeAll(ctx, "grant-1")
		if err == nil || !errors.Is(err, ambiguous) {
			t.Fatalf("RevokeAll error = %v, want wrapped ambiguous error", err)
		}
		if _, _, loadErr := store.LoadGrantRecord(ctx, "grant-1"); loadErr != nil {
			t.Fatalf("grant record deleted before both keys confirmed revoked: %v", loadErr)
		}
		if !fake.has(initial.Primary.AccessKeyID) {
			t.Fatal("failed secondary key disappeared from fake")
		}
		// Primary revocation was still attempted and confirmed.
		if fake.has(rotated.Primary.AccessKeyID) {
			t.Fatal("primary key was not revoked while continuing after secondary failure")
		}
		// The durable Revoking tombstone blocks replay of the deleted primary
		// after a partial revoke.
		if rec, replayErr := mgr.EnsureInitialKey(ctx, EnsureInitialKeyRequest{
			GrantID: "grant-1", ClusterID: "cluster-a", BucketID: "bucket-1",
			Owner: qumulo.Identity{AuthID: "auth-1", Name: "user-1"}, GracePeriod: time.Hour, Now: t0.Add(time.Minute),
		}); replayErr == nil || rec != nil {
			t.Fatalf("EnsureInitialKey replayed partially revoked grant: (%+v, %v)", rec, replayErr)
		}
		fake.setDeleteError(initial.Primary.AccessKeyID, nil)
		if err := mgr.RevokeAll(ctx, "grant-1"); err != nil {
			t.Fatalf("retry RevokeAll: %v", err)
		}
		if fake.keyCount() != 0 {
			t.Fatalf("keys remain after retry RevokeAll: %d", fake.keyCount())
		}
		if _, _, err := store.LoadGrantRecord(ctx, "grant-1"); !errors.Is(err, ErrGrantRecordNotFound) {
			t.Fatalf("record remains after RevokeAll: %v", err)
		}
		// Retry after record deletion is idempotent.
		if err := mgr.RevokeAll(ctx, "grant-1"); err != nil {
			t.Fatalf("idempotent RevokeAll: %v", err)
		}
	})

	t.Run("revoke all treats NotFound as already revoked", func(t *testing.T) {
		mgr, fake, store, _ := d2NewRotationFixture(t)
		t0 := time.Date(2026, 4, 3, 0, 0, 0, 0, time.UTC)
		initial := d2EnsureInitial(t, ctx, mgr, t0)
		if _, err := mgr.BeginRotation(ctx, "grant-1", t0.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		fake.forgetKey(initial.Primary.AccessKeyID)
		fake.setDeleteError(initial.Primary.AccessKeyID, &qumulo.APIError{
			StatusCode:  404,
			ErrorClass:  qumulo.ErrClassRESTNotFound,
			Description: "already gone",
		})
		if err := mgr.RevokeAll(ctx, "grant-1"); err != nil {
			t.Fatalf("RevokeAll with NotFound key: %v", err)
		}
		if fake.keyCount() != 0 {
			t.Fatalf("keys remain after RevokeAll: %d", fake.keyCount())
		}
		if _, _, err := store.LoadGrantRecord(ctx, "grant-1"); !errors.Is(err, ErrGrantRecordNotFound) {
			t.Fatalf("record remains after RevokeAll: %v", err)
		}
	})
}

type corruptingGrantStore struct {
	GrantRecordStore
}

func (s *corruptingGrantStore) SaveGrantRecord(ctx context.Context, grantID string, data []byte, expectedRevision uint64) (uint64, error) {
	// Persist a different payload than requested to simulate a backend that
	// acknowledges but silently corrupts/truncates a write.
	corrupted := append(append([]byte(nil), data...), []byte("-corrupt")...)
	return s.GrantRecordStore.SaveGrantRecord(ctx, grantID, corrupted, expectedRevision)
}

type hookSaveStore struct {
	GrantRecordStore
	afterSave func()
}

func (s *hookSaveStore) SaveGrantRecord(ctx context.Context, grantID string, data []byte, expectedRevision uint64) (uint64, error) {
	rev, err := s.GrantRecordStore.SaveGrantRecord(ctx, grantID, data, expectedRevision)
	if err == nil && s.afterSave != nil {
		s.afterSave()
	}
	return rev, err
}

// legacySnapshotAdapter exposes a restricted filesystem legacy store as the
// revision-aware snapshot reader and cleaner used by migration.
type legacySnapshotAdapter struct {
	store   *RestrictedFilesystemGrantStore
	binding LegacyGrantBinding
}

func (a *legacySnapshotAdapter) ReadLegacyGrantRecord(ctx context.Context, grantID string) ([]byte, error) {
	return a.store.ReadLegacyGrantRecord(ctx, grantID)
}

func (a *legacySnapshotAdapter) ReadLegacyGrantRecordRevision(ctx context.Context, grantID string) ([]byte, uint64, error) {
	return a.store.ReadLegacyGrantRecordRevision(ctx, grantID)
}

func (a *legacySnapshotAdapter) ReadLegacyGrantSnapshot(ctx context.Context, grantID string) (LegacyGrantSnapshot, error) {
	data, rev, err := a.store.LoadGrantRecord(ctx, grantID)
	if err != nil {
		return LegacyGrantSnapshot{}, err
	}
	return LegacyGrantSnapshot{Data: data, Revision: rev, Binding: a.binding}, nil
}

func (a *legacySnapshotAdapter) DeleteLegacyGrantRecord(ctx context.Context, grantID string) error {
	return errors.New("migration must delete exact source revision, not grant ID alone")
}

func (a *legacySnapshotAdapter) DeleteLegacyGrantRecordRevision(ctx context.Context, grantID string, expectedRevision uint64) error {
	return a.store.DeleteLegacyGrantRecordRevision(ctx, grantID, expectedRevision)
}

func d2LegacyAccessKeyJSON(t *testing.T, id, secret, authID string) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"access_key_id":     id,
		"secret_access_key": secret,
		"owner":             map[string]any{"auth_id": authID, "name": "user-1"},
		"creation_time":     "2026-01-02T03:04:05Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestMigrateGrantRecordTranslatesAndFencesSource(t *testing.T) {
	ctx := context.Background()
	newAdapter := func(t *testing.T, grantID string, payload []byte) (*legacySnapshotAdapter, uint64) {
		t.Helper()
		legacyRoot := filepath.Join(t.TempDir(), "legacy")
		legacyStore, err := NewRestrictedFilesystemGrantStore(legacyRoot, "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		rev, err := legacyStore.SaveGrantRecord(ctx, grantID, payload, 0)
		if err != nil {
			t.Fatal(err)
		}
		adapter := &legacySnapshotAdapter{
			store: legacyStore,
			binding: LegacyGrantBinding{
				ClusterID: "cluster-a",
				TenantID:  "tenant-a",
				BucketID:  "bucket-1",
				Owner:     qumulo.Identity{AuthID: "auth-1", Name: "user-1"},
			},
		}
		return adapter, rev
	}
	decodeTarget := func(t *testing.T, target *SecretGrantStore, grantID string) *GrantRotationRecord {
		t.Helper()
		data, _, err := target.LoadGrantRecord(ctx, grantID)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := (&RotationManager{ClusterID: "cluster-a"}).decodeRecord(grantID, data)
		if err != nil {
			t.Fatalf("migrated record failed rotation decoder: %v", err)
		}
		return rec
	}

	t.Run("production AccessKey payload is translated and decoded", func(t *testing.T) {
		payload := d2LegacyAccessKeyJSON(t, "legacy-key", "legacy-secret", "auth-1")
		adapter, _ := newAdapter(t, "grant-1", payload)
		target, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		if err := MigrateGrantRecord(ctx, "grant-1", adapter, target, adapter); err != nil {
			t.Fatalf("MigrateGrantRecord: %v", err)
		}
		rec := decodeTarget(t, target, "grant-1")
		if rec.GrantID != "grant-1" || rec.ClusterID != "cluster-a" || rec.TenantID != "tenant-a" || rec.BucketID != "bucket-1" {
			t.Fatalf("migrated binding = %+v", rec)
		}
		if rec.Owner.AuthID != "auth-1" || rec.Primary == nil || rec.Primary.AccessKeyID != "legacy-key" || rec.Primary.SecretAccessKey != "legacy-secret" {
			t.Fatalf("migrated key payload = %+v", rec)
		}
		if _, _, err := target.LoadGrantRecord(ctx, "grant-1"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := adapter.store.LoadGrantRecord(ctx, "grant-1"); !errors.Is(err, ErrGrantRecordNotFound) {
			t.Fatalf("legacy record still present after exact-revision migration: %v", err)
		}
	})

	t.Run("idempotent retry with equivalent target deletes lingering source", func(t *testing.T) {
		payload := d2LegacyAccessKeyJSON(t, "legacy-key", "legacy-secret", "auth-1")
		adapter, rev := newAdapter(t, "grant-2", payload)
		target, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		if err := MigrateGrantRecord(ctx, "grant-2", adapter, target, adapter); err != nil {
			t.Fatal(err)
		}
		// Recreate a lingering identical legacy copy and retry.
		rev, err = adapter.store.SaveGrantRecord(ctx, "grant-2", payload, 0)
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		cleaner := &countingRevisionCleaner{inner: adapter, calls: &calls, wantRev: rev}
		if err := MigrateGrantRecord(ctx, "grant-2", adapter, target, cleaner); err != nil {
			t.Fatalf("idempotent migration: %v", err)
		}
		if calls != 1 {
			t.Fatalf("cleaner calls = %d, want 1", calls)
		}
	})

	t.Run("untranslated raw target is rejected and source preserved", func(t *testing.T) {
		payload := d2LegacyAccessKeyJSON(t, "legacy-key", "legacy-secret", "auth-1")
		adapter, _ := newAdapter(t, "grant-3", payload)
		target, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := target.SaveGrantRecord(ctx, "grant-3", payload, 0); err != nil {
			t.Fatal(err)
		}
		if err := MigrateGrantRecord(ctx, "grant-3", adapter, target, adapter); !errors.Is(err, ErrGrantRecordIntegrity) {
			t.Fatalf("migration error = %v, want ErrGrantRecordIntegrity", err)
		}
		if _, _, err := adapter.store.LoadGrantRecord(ctx, "grant-3"); err != nil {
			t.Fatalf("legacy record deleted despite target mismatch: %v", err)
		}
	})

	t.Run("differing valid target aborts before delete", func(t *testing.T) {
		payload := d2LegacyAccessKeyJSON(t, "legacy-key", "legacy-secret", "auth-1")
		adapter, _ := newAdapter(t, "grant-4", payload)
		target, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		other := &GrantRotationRecord{
			GrantID: "grant-4", ClusterID: "cluster-a", BucketID: "bucket-2",
			Owner:      qumulo.Identity{AuthID: "auth-1", Name: "user-1"},
			Primary:    &KeySlot{AccessKeyID: "other", SecretAccessKey: "other-secret", State: KeyStateActive},
			Generation: 1, Revision: 1, GracePeriod: time.Hour,
		}
		encoded, _ := json.Marshal(other)
		if _, err := target.SaveGrantRecord(ctx, "grant-4", encoded, 0); err != nil {
			t.Fatal(err)
		}
		if err := MigrateGrantRecord(ctx, "grant-4", adapter, target, adapter); !errors.Is(err, ErrGrantRecordIntegrity) {
			t.Fatalf("migration error = %v, want ErrGrantRecordIntegrity", err)
		}
		if _, _, err := adapter.store.LoadGrantRecord(ctx, "grant-4"); err != nil {
			t.Fatalf("legacy record deleted despite differing target: %v", err)
		}
	})

	t.Run("target write failure and read-back corruption preserve source", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			make func(*SecretGrantStore) GrantRecordStore
		}{
			{"write failure", func(t *SecretGrantStore) GrantRecordStore {
				return &faultGrantStore{GrantRecordStore: t, saveErr: errors.New("target write failed")}
			}},
			{"corrupt read-back", func(t *SecretGrantStore) GrantRecordStore {
				return &corruptingGrantStore{GrantRecordStore: t}
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				payload := d2LegacyAccessKeyJSON(t, "legacy-key", "legacy-secret", "auth-1")
				adapter, _ := newAdapter(t, "grant-5", payload)
				base, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
				if err != nil {
					t.Fatal(err)
				}
				cleaned := 0
				cleaner := LegacyGrantCleanerFunc(func(context.Context, string) error { cleaned++; return nil })
				err = MigrateGrantRecord(ctx, "grant-5", adapter, tc.make(base), cleaner)
				if err == nil {
					t.Fatal("migration unexpectedly succeeded")
				}
				if cleaned != 0 {
					t.Fatalf("cleaner called despite failure: %d", cleaned)
				}
				if _, _, err := adapter.store.LoadGrantRecord(ctx, "grant-5"); err != nil {
					t.Fatalf("legacy record deleted despite failure: %v", err)
				}
			})
		}
	})

	t.Run("concurrent legacy update after target write aborts cutover", func(t *testing.T) {
		payload := d2LegacyAccessKeyJSON(t, "legacy-key", "legacy-secret", "auth-1")
		adapter, sourceRev := newAdapter(t, "grant-6", payload)
		base, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		updated := d2LegacyAccessKeyJSON(t, "legacy-key-2", "legacy-secret-2", "auth-1")
		hook := &hookSaveStore{GrantRecordStore: base}
		hook.afterSave = func() {
			if _, err := adapter.store.SaveGrantRecord(ctx, "grant-6", updated, sourceRev); err != nil {
				t.Errorf("concurrent legacy update failed: %v", err)
			}
		}
		cleaned := 0
		cleaner := LegacyGrantCleanerFunc(func(context.Context, string) error { cleaned++; return nil })
		if err := MigrateGrantRecord(ctx, "grant-6", adapter, hook, cleaner); !errors.Is(err, ErrGrantRecordIntegrity) {
			t.Fatalf("migration error = %v, want ErrGrantRecordIntegrity for changed legacy source", err)
		}
		if cleaned != 0 {
			t.Fatalf("cleaner called after concurrent source update: %d", cleaned)
		}
		got, rev, err := adapter.store.LoadGrantRecord(ctx, "grant-6")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, updated) || rev == sourceRev {
			t.Fatalf("concurrent legacy update was lost: rev=%d old=%d data=%q", rev, sourceRev, got)
		}
	})

	t.Run("stale exact-revision delete cannot remove concurrent legacy update", func(t *testing.T) {
		payload := d2LegacyAccessKeyJSON(t, "legacy-key", "legacy-secret", "auth-1")
		adapter, rev := newAdapter(t, "grant-7", payload)
		target, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		updated := d2LegacyAccessKeyJSON(t, "new-key", "new-secret", "auth-1")
		mutatingCleaner := &mutatingRevisionCleaner{adapter: adapter, update: updated}
		err = MigrateGrantRecord(ctx, "grant-7", adapter, target, mutatingCleaner)
		if !errors.Is(err, ErrRevisionConflict) {
			t.Fatalf("migration error = %v, want ErrRevisionConflict from stale revision delete", err)
		}
		got, _, loadErr := adapter.store.LoadGrantRecord(ctx, "grant-7")
		if loadErr != nil || !bytes.Equal(got, updated) {
			t.Fatalf("concurrent legacy record was deleted by stale revision: got=%q err=%v", got, loadErr)
		}
		_ = rev
	})
}

type countingRevisionCleaner struct {
	inner   LegacyGrantRevisionCleaner
	calls   *int
	wantRev uint64
}

func (c *countingRevisionCleaner) DeleteLegacyGrantRecord(ctx context.Context, grantID string) error {
	return c.inner.DeleteLegacyGrantRecordRevision(ctx, grantID, c.wantRev)
}

func (c *countingRevisionCleaner) DeleteLegacyGrantRecordRevision(ctx context.Context, grantID string, expectedRevision uint64) error {
	if expectedRevision != c.wantRev {
		return fmt.Errorf("%w: got rev %d want %d", ErrRevisionConflict, expectedRevision, c.wantRev)
	}
	*c.calls++
	return c.inner.DeleteLegacyGrantRecordRevision(ctx, grantID, expectedRevision)
}

type mutatingRevisionCleaner struct {
	adapter *legacySnapshotAdapter
	update  []byte
}

func (m *mutatingRevisionCleaner) DeleteLegacyGrantRecord(ctx context.Context, grantID string) error {
	return errors.New("must use revision cleaner")
}

func (m *mutatingRevisionCleaner) DeleteLegacyGrantRecordRevision(ctx context.Context, grantID string, expectedRevision uint64) error {
	if _, err := m.adapter.store.SaveGrantRecord(ctx, grantID, m.update, expectedRevision); err != nil {
		return err
	}
	return m.adapter.store.DeleteLegacyGrantRecordRevision(ctx, grantID, expectedRevision)
}

// barrierLoadStore holds the first two LoadGrantRecord calls until both
// callers have observed the same revision, forcing a deterministic CAS race on
// the subsequent writes.
type barrierLoadStore struct {
	GrantRecordStore
	mu      sync.Mutex
	waiters int
	ready   chan struct{}
	release chan struct{}
	once    sync.Once
}

func newBarrierLoadStore(base GrantRecordStore) *barrierLoadStore {
	return &barrierLoadStore{
		GrantRecordStore: base,
		ready:            make(chan struct{}),
		release:          make(chan struct{}),
	}
}

func (s *barrierLoadStore) LoadGrantRecord(ctx context.Context, grantID string) ([]byte, uint64, error) {
	data, revision, err := s.GrantRecordStore.LoadGrantRecord(ctx, grantID)
	if err != nil {
		return nil, 0, err
	}
	s.mu.Lock()
	s.waiters++
	waiter := s.waiters
	if waiter == 2 {
		s.once.Do(func() { close(s.ready) })
	}
	s.mu.Unlock()
	if waiter <= 2 {
		<-s.release
	}
	return data, revision, nil
}

func TestRotationManagerConcurrentCASRace(t *testing.T) {
	ctx := context.Background()
	baseStore, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeRotationKeys()
	setupMgr := NewRotationManager(baseStore, fake, "cluster-a", time.Hour)
	t0 := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	initial := d2EnsureInitial(t, ctx, setupMgr, t0)

	barrier := newBarrierLoadStore(baseStore)
	mgrA := NewRotationManager(barrier, fake, "cluster-a", time.Hour)
	mgrB := NewRotationManager(barrier, fake, "cluster-a", time.Hour)
	rotateAt := t0.Add(time.Minute)

	var wg sync.WaitGroup
	results := make([]*GrantRotationRecord, 2)
	errs := make([]error, 2)
	start := make(chan struct{})
	for i, mgr := range []*RotationManager{mgrA, mgrB} {
		wg.Add(1)
		go func(idx int, m *RotationManager) {
			defer wg.Done()
			<-start
			results[idx], errs[idx] = m.BeginRotation(ctx, "grant-1", rotateAt)
		}(i, mgr)
	}
	close(start)

	select {
	case <-barrier.ready:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for both rotations to load the record")
	}
	close(barrier.release)
	wg.Wait()

	successes := 0
	conflicts := 0
	var winner *GrantRotationRecord
	for i := range results {
		if errs[i] == nil {
			successes++
			winner = results[i]
			continue
		}
		if errors.Is(errs[i], ErrRevisionConflict) {
			conflicts++
			continue
		}
		t.Fatalf("goroutine %d unexpected error: %v", i, errs[i])
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("race result successes=%d conflicts=%d errs=%v, want 1 success + 1 CAS conflict", successes, conflicts, errs)
	}
	if winner == nil || winner.Primary == nil || winner.Secondary == nil {
		t.Fatalf("winner record incomplete: %+v", winner)
	}
	if winner.Secondary.AccessKeyID != initial.Primary.AccessKeyID {
		t.Fatalf("winner secondary = %s, want %s", winner.Secondary.AccessKeyID, initial.Primary.AccessKeyID)
	}
	if winner.Generation != 2 || winner.Revision != 2 {
		t.Fatalf("winner generation/revision = %d/%d, want 2/2", winner.Generation, winner.Revision)
	}

	// Exactly two keys must remain: the initial key (now secondary) and the
	// winner's new primary. The loser's freshly minted key must be revoked.
	if fake.keyCount() != 2 {
		t.Fatalf("active keys after race = %d, want 2 (no orphan from loser)", fake.keyCount())
	}
	for _, id := range fake.createdIDs() {
		if id == initial.Primary.AccessKeyID || id == winner.Primary.AccessKeyID {
			if !fake.has(id) {
				t.Fatalf("required key %s missing after race", id)
			}
			continue
		}
		if fake.has(id) {
			t.Fatalf("orphan key %s from losing rotation was not revoked", id)
		}
	}
	data, _, err := baseStore.LoadGrantRecord(ctx, "grant-1")
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := mgrA.decodeRecord("grant-1", data)
	if err != nil {
		t.Fatal(err)
	}
	if persisted.Primary.AccessKeyID != winner.Primary.AccessKeyID ||
		persisted.Secondary == nil ||
		persisted.Secondary.AccessKeyID != initial.Primary.AccessKeyID {
		t.Fatalf("persisted record after race = %+v, winner=%+v", persisted, winner)
	}
}

type barrierAbsentStore struct {
	GrantRecordStore
	mu      sync.Mutex
	waiters int
	once    sync.Once
	ready   chan struct{}
	release chan struct{}
}

func newBarrierAbsentStore(base GrantRecordStore) *barrierAbsentStore {
	return &barrierAbsentStore{
		GrantRecordStore: base,
		ready:            make(chan struct{}),
		release:          make(chan struct{}),
	}
}

func (s *barrierAbsentStore) LoadGrantRecord(ctx context.Context, grantID string) ([]byte, uint64, error) {
	data, rev, err := s.GrantRecordStore.LoadGrantRecord(ctx, grantID)
	if errors.Is(err, ErrGrantRecordNotFound) {
		s.mu.Lock()
		s.waiters++
		waiter := s.waiters
		if waiter == 2 {
			s.once.Do(func() { close(s.ready) })
		}
		s.mu.Unlock()
		if waiter <= 2 {
			<-s.release
		}
	}
	return data, rev, err
}

type wrongOwnerKeys struct {
	*fakeRotationKeys
}

func (w *wrongOwnerKeys) CreateAccessKey(ctx context.Context, owner qumulo.Identity) (*qumulo.AccessKey, error) {
	k, err := w.fakeRotationKeys.CreateAccessKey(ctx, owner)
	if err != nil {
		return nil, err
	}
	w.fakeRotationKeys.mu.Lock()
	stored := w.fakeRotationKeys.keys[k.AccessKeyID]
	stored.Owner = qumulo.Identity{AuthID: "auth-victim", Name: "victim"}
	w.fakeRotationKeys.keys[k.AccessKeyID] = stored
	w.fakeRotationKeys.mu.Unlock()
	copyK := stored
	return &copyK, nil
}

func TestEnsureInitialKeyRejectsCrossBindingReplayAndCASLoser(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	t.Run("replay verifies immutable binding tuple", func(t *testing.T) {
		mgr, fake, _, _ := d2NewRotationFixture(t)
		req := EnsureInitialKeyRequest{
			GrantID: "grant-1", ClusterID: "cluster-a", TenantID: "tenant-a", BucketID: "bucket-1",
			Owner: qumulo.Identity{AuthID: "auth-1", Name: "user-1"}, GracePeriod: time.Hour, Now: t0,
		}
		initial, err := mgr.EnsureInitialKey(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		secret := initial.Primary.SecretAccessKey
		cases := []struct {
			name   string
			mutate func(*EnsureInitialKeyRequest)
		}{
			{"different bucket", func(r *EnsureInitialKeyRequest) { r.BucketID = "bucket-2" }},
			{"different tenant", func(r *EnsureInitialKeyRequest) { r.TenantID = "tenant-b" }},
			{"different owner", func(r *EnsureInitialKeyRequest) { r.Owner = qumulo.Identity{AuthID: "auth-2", Name: "user-1"} }},
			{"different cluster request", func(r *EnsureInitialKeyRequest) { r.ClusterID = "cluster-b" }},
			{"missing bucket", func(r *EnsureInitialKeyRequest) { r.BucketID = "" }},
			{"missing owner auth id", func(r *EnsureInitialKeyRequest) { r.Owner = qumulo.Identity{Name: "user-1"} }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				bad := req
				tc.mutate(&bad)
				got, err := mgr.EnsureInitialKey(ctx, bad)
				if err == nil {
					t.Fatalf("EnsureInitialKey unexpectedly succeeded: %+v", got)
				}
				if got != nil && got.Primary != nil && got.Primary.SecretAccessKey == secret {
					t.Fatal("cross-binding replay returned the original credential")
				}
				if strings.Contains(err.Error(), secret) {
					t.Fatal("error leaked the original credential")
				}
				if fake.keyCount() != 1 || len(fake.createdIDs()) != 1 {
					t.Fatalf("cross-binding replay changed keys: count=%d created=%v", fake.keyCount(), fake.createdIDs())
				}
			})
		}
	})

	t.Run("replay fails if recorded key is no longer owned or active", func(t *testing.T) {
		mgr, fake, _, _ := d2NewRotationFixture(t)
		req := EnsureInitialKeyRequest{
			GrantID: "grant-1", ClusterID: "cluster-a", BucketID: "bucket-1",
			Owner: qumulo.Identity{AuthID: "auth-1", Name: "user-1"}, GracePeriod: time.Hour, Now: t0,
		}
		initial, err := mgr.EnsureInitialKey(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		fake.mu.Lock()
		k := fake.keys[initial.Primary.AccessKeyID]
		k.Owner.AuthID = "auth-attacker"
		fake.keys[initial.Primary.AccessKeyID] = k
		fake.mu.Unlock()
		if got, err := mgr.EnsureInitialKey(ctx, req); err == nil || got != nil {
			t.Fatalf("replay with foreign-owned key = (%+v, %v), want error", got, err)
		}
	})

	t.Run("wrong-owner created key is rejected and not revoked as another principal", func(t *testing.T) {
		base, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		fake := newFakeRotationKeys()
		keys := &wrongOwnerKeys{fakeRotationKeys: fake}
		mgr := NewRotationManager(base, keys, "cluster-a", time.Hour)
		req := EnsureInitialKeyRequest{
			GrantID: "grant-1", ClusterID: "cluster-a", BucketID: "bucket-1",
			Owner: qumulo.Identity{AuthID: "auth-1", Name: "user-1"}, GracePeriod: time.Hour, Now: t0,
		}
		if rec, err := mgr.EnsureInitialKey(ctx, req); err == nil || rec != nil {
			t.Fatalf("wrong-owner key EnsureInitialKey = (%+v, %v), want error", rec, err)
		}
		if len(fake.createdIDs()) != 1 || !fake.has(fake.createdIDs()[0]) {
			t.Fatalf("foreign-owned key was revoked or missing: created=%v", fake.createdIDs())
		}
		data, _, loadErr := base.LoadGrantRecord(ctx, "grant-1")
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		rec, decodeErr := mgr.decodeRecord("grant-1", data)
		if decodeErr != nil {
			t.Fatal(decodeErr)
		}
		if rec.Primary != nil || rec.PendingMint != nil {
			t.Fatalf("wrong-owner key persisted or intent left open: %+v", rec)
		}
	})

	t.Run("CAS loser with different binding never receives winner secret", func(t *testing.T) {
		base, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		store := newBarrierAbsentStore(base)
		fake := newFakeRotationKeys()
		mgr := NewRotationManager(store, fake, "cluster-a", time.Hour)
		reqs := []EnsureInitialKeyRequest{
			{GrantID: "grant-1", ClusterID: "cluster-a", TenantID: "tenant-a", BucketID: "bucket-a", Owner: qumulo.Identity{AuthID: "auth-a", Name: "user-a"}, GracePeriod: time.Hour, Now: t0},
			{GrantID: "grant-1", ClusterID: "cluster-a", TenantID: "tenant-b", BucketID: "bucket-b", Owner: qumulo.Identity{AuthID: "auth-b", Name: "user-b"}, GracePeriod: time.Hour, Now: t0},
		}
		results := make([]*GrantRotationRecord, 2)
		errs := make([]error, 2)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range reqs {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				results[idx], errs[idx] = mgr.EnsureInitialKey(ctx, reqs[idx])
			}(i)
		}
		close(start)
		select {
		case <-store.ready:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for both absent loads")
		}
		close(store.release)
		wg.Wait()
		successIdx := -1
		failures := 0
		for i := range results {
			if errs[i] == nil {
				if successIdx != -1 {
					t.Fatalf("both cross-binding initializers succeeded: %+v %+v", results[0], results[1])
				}
				successIdx = i
				continue
			}
			failures++
			if results[i] != nil {
				t.Fatalf("failed CAS loser returned record: %+v", results[i])
			}
		}
		if successIdx == -1 || failures != 1 {
			t.Fatalf("successIdx=%d failures=%d errs=%v, want one winner and one rejected loser", successIdx, failures, errs)
		}
		winner := results[successIdx]
		if winner.TenantID != reqs[successIdx].TenantID || winner.BucketID != reqs[successIdx].BucketID || winner.Owner.AuthID != reqs[successIdx].Owner.AuthID {
			t.Fatalf("winner record does not match winning binding: %+v", winner)
		}
		for i := range errs {
			if errs[i] != nil && strings.Contains(errs[i].Error(), winner.Primary.SecretAccessKey) {
				t.Fatal("CAS loser error leaked winner secret")
			}
		}
		if fake.keyCount() != 1 || len(fake.createdIDs()) != 1 {
			t.Fatalf("CAS loser minted an extra key: count=%d created=%v", fake.keyCount(), fake.createdIDs())
		}
	})
}

func TestGrantKeyLoaderRejectsSymlinkTraversalAndPreservesRawBytes(t *testing.T) {
	dir := t.TempDir()
	raw := append([]byte(d2TestGrantKey()), '\r', '\n')
	keyPath := filepath.Join(dir, "grant.key")
	if err := os.WriteFile(keyPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadDedicatedGrantKeyFile(keyPath)
	if err != nil {
		t.Fatalf("LoadDedicatedGrantKeyFile: %v", err)
	}
	if !bytes.Equal([]byte(loaded), raw) {
		t.Fatalf("key loader altered raw bytes: got %q want %q", []byte(loaded), raw)
	}
	if !bytes.HasSuffix([]byte(loaded), []byte{'\r', '\n'}) {
		t.Fatal("trailing CR/LF bytes were stripped from raw key")
	}

	t.Run("symlink leaf rejected", func(t *testing.T) {
		link := filepath.Join(dir, "grant-link.key")
		if err := os.Symlink(keyPath, link); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDedicatedGrantKeyFile(link); err == nil || !errors.Is(err, ErrGrantKeyInvalid) {
			t.Fatalf("symlink leaf error = %v, want ErrGrantKeyInvalid", err)
		}
	})

	t.Run("symlink parent rejected", func(t *testing.T) {
		linkDir := filepath.Join(t.TempDir(), "linked-dir")
		if err := os.Symlink(dir, linkDir); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDedicatedGrantKeyFile(filepath.Join(linkDir, "grant.key")); err == nil || !errors.Is(err, ErrGrantKeyInvalid) {
			t.Fatalf("symlink parent error = %v, want ErrGrantKeyInvalid", err)
		}
	})

	t.Run("permissive mode rejected", func(t *testing.T) {
		bad := filepath.Join(dir, "permissive.key")
		if err := os.WriteFile(bad, raw, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(bad, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDedicatedGrantKeyFile(bad); err == nil || !errors.Is(err, ErrGrantKeyInvalid) {
			t.Fatalf("permissive key error = %v, want ErrGrantKeyInvalid", err)
		}
	})

	t.Run("hardlinked key rejected", func(t *testing.T) {
		hard := filepath.Join(dir, "hardlink.key")
		if err := os.Link(keyPath, hard); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(hard)
		if _, err := LoadDedicatedGrantKeyFile(keyPath); err == nil || !errors.Is(err, ErrGrantKeyInvalid) {
			t.Fatalf("hardlinked key error = %v, want ErrGrantKeyInvalid", err)
		}
	})

	t.Run("untrusted writable parent rejected", func(t *testing.T) {
		parent := filepath.Join(t.TempDir(), "open-parent")
		if err := os.Mkdir(parent, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(parent, 0777); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(parent, "grant.key")
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDedicatedGrantKeyFile(p); err == nil || !errors.Is(err, ErrGrantKeyInvalid) {
			t.Fatalf("world-writable parent error = %v, want ErrGrantKeyInvalid", err)
		}
	})
}

func TestRestrictedGrantStoreDescriptorSafetyAndNonReusableRevisions(t *testing.T) {
	ctx := context.Background()

	t.Run("symlink leaf cannot redirect read write or delete", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "grants")
		store, err := NewRestrictedFilesystemGrantStore(root, "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.SaveGrantRecord(ctx, "grant-1", []byte(`{"record":"original"}`), 0); err != nil {
			t.Fatal(err)
		}
		victimRoot := filepath.Join(t.TempDir(), "victim")
		victim, err := NewRestrictedFilesystemGrantStore(victimRoot, "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := victim.SaveGrantRecord(ctx, "victim", []byte(`{"record":"victim"}`), 0); err != nil {
			t.Fatal(err)
		}
		recordPath := filepath.Join(root, "grant-1.grant.v2")
		if err := os.Remove(recordPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(victimRoot, "victim.grant.v2"), recordPath); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.LoadGrantRecord(ctx, "grant-1"); !errors.Is(err, ErrGrantPermissions) {
			t.Fatalf("symlink load error = %v, want ErrGrantPermissions", err)
		}
		if _, err := store.SaveGrantRecord(ctx, "grant-1", []byte(`{"record":"overwrite"}`), 1); !errors.Is(err, ErrGrantPermissions) {
			t.Fatalf("symlink save error = %v, want ErrGrantPermissions", err)
		}
		if err := store.DeleteGrantRecord(ctx, "grant-1", 1); !errors.Is(err, ErrGrantPermissions) {
			t.Fatalf("symlink delete error = %v, want ErrGrantPermissions", err)
		}
		got, _, err := victim.LoadGrantRecord(ctx, "victim")
		if err != nil || string(got) != `{"record":"victim"}` {
			t.Fatalf("victim record changed through symlink: %q err=%v", got, err)
		}
	})

	t.Run("root symlink and hardlinked record rejected", func(t *testing.T) {
		realRoot := filepath.Join(t.TempDir(), "real")
		store, err := NewRestrictedFilesystemGrantStore(realRoot, "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.SaveGrantRecord(ctx, "grant-1", []byte(`{"record":"one"}`), 0); err != nil {
			t.Fatal(err)
		}
		linkRoot := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(realRoot, linkRoot); err != nil {
			t.Fatal(err)
		}
		linkStore, err := NewRestrictedFilesystemGrantStore(linkRoot, "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := linkStore.LoadGrantRecord(ctx, "grant-1"); !errors.Is(err, ErrGrantPermissions) {
			t.Fatalf("root symlink load error = %v, want ErrGrantPermissions", err)
		}
		if _, err := linkStore.SaveGrantRecord(ctx, "grant-1", []byte(`{"record":"two"}`), 1); !errors.Is(err, ErrGrantPermissions) {
			t.Fatalf("root symlink save error = %v, want ErrGrantPermissions", err)
		}
		hard := filepath.Join(realRoot, "hard")
		if err := os.Link(filepath.Join(realRoot, "grant-1.grant.v2"), hard); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.LoadGrantRecord(ctx, "grant-1"); !errors.Is(err, ErrGrantPermissions) {
			t.Fatalf("hardlinked record load error = %v, want ErrGrantPermissions", err)
		}
		if err := os.Remove(hard); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("two instances cannot lose a CAS update", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "grants")
		storeA, err := NewRestrictedFilesystemGrantStore(root, "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		storeB, err := NewRestrictedFilesystemGrantStore(root, "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		rev1, err := storeA.SaveGrantRecord(ctx, "grant-1", []byte(`{"record":"base"}`), 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, gotRev, err := storeA.LoadGrantRecord(ctx, "grant-1"); err != nil || gotRev != rev1 {
			t.Fatalf("load rev = %d, %v; want %d", gotRev, err, rev1)
		}
		if _, gotRev, err := storeB.LoadGrantRecord(ctx, "grant-1"); err != nil || gotRev != rev1 {
			t.Fatalf("second load rev = %d, %v; want %d", gotRev, err, rev1)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		revs := make([]uint64, 2)
		errs := make([]error, 2)
		for i, st := range []*RestrictedFilesystemGrantStore{storeA, storeB} {
			wg.Add(1)
			go func(idx int, s *RestrictedFilesystemGrantStore) {
				defer wg.Done()
				<-start
				revs[idx], errs[idx] = s.SaveGrantRecord(ctx, "grant-1", []byte(fmt.Sprintf(`{"record":"writer-%d"}`, idx)), rev1)
			}(i, st)
		}
		close(start)
		wg.Wait()
		successes := 0
		conflicts := 0
		winner := -1
		for i := range errs {
			if errs[i] == nil {
				successes++
				winner = i
			} else if errors.Is(errs[i], ErrRevisionConflict) {
				conflicts++
			} else {
				t.Fatalf("unexpected save error: %v", errs[i])
			}
		}
		if successes != 1 || conflicts != 1 {
			t.Fatalf("successes=%d conflicts=%d errs=%v, want 1/1", successes, conflicts, errs)
		}
		got, gotRev, err := storeA.LoadGrantRecord(ctx, "grant-1")
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != fmt.Sprintf(`{"record":"writer-%d"}`, winner) || gotRev != revs[winner] {
			t.Fatalf("lost update: got %q rev=%d, winner=%d rev=%d", got, gotRev, winner, revs[winner])
		}
	})

	t.Run("delete and recreate uses new revision token", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "grants")
		storeA, err := NewRestrictedFilesystemGrantStore(root, "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		storeB, err := NewRestrictedFilesystemGrantStore(root, "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		oldRev, err := storeA.SaveGrantRecord(ctx, "grant-1", []byte(`{"record":"old"}`), 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := storeA.DeleteGrantRecord(ctx, "grant-1", oldRev); err != nil {
			t.Fatal(err)
		}
		newRev, err := storeB.SaveGrantRecord(ctx, "grant-1", []byte(`{"record":"replacement"}`), 0)
		if err != nil {
			t.Fatal(err)
		}
		if newRev == oldRev {
			t.Fatalf("revision token reused across delete/recreate: %d", newRev)
		}
		if err := storeB.DeleteGrantRecord(ctx, "grant-1", oldRev); !errors.Is(err, ErrRevisionConflict) {
			t.Fatalf("delayed delete with reused revision error = %v, want ErrRevisionConflict", err)
		}
		got, gotRev, err := storeA.LoadGrantRecord(ctx, "grant-1")
		if err != nil || string(got) != `{"record":"replacement"}` || gotRev != newRev {
			t.Fatalf("replacement record damaged by delayed delete: got=%q rev=%d err=%v", got, gotRev, err)
		}
	})
}

type lostResponseKeys struct {
	*fakeRotationKeys
	mu       sync.Mutex
	failOnce bool
	err      error
}

func (l *lostResponseKeys) CreateAccessKey(ctx context.Context, owner qumulo.Identity) (*qumulo.AccessKey, error) {
	k, err := l.fakeRotationKeys.CreateAccessKey(ctx, owner)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	fail := l.failOnce
	if fail {
		l.failOnce = false
	}
	e := l.err
	l.mu.Unlock()
	if fail {
		if e == nil {
			e = errors.New("response lost after Core created key")
		}
		return nil, e
	}
	return k, nil
}

func TestRotationManagerReconcilesLostCreateAndOrphanSlots(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	req := EnsureInitialKeyRequest{
		GrantID: "grant-1", ClusterID: "cluster-a", BucketID: "bucket-1",
		Owner: qumulo.Identity{AuthID: "auth-1", Name: "user-1"}, GracePeriod: time.Hour, Now: t0,
	}

	t.Run("lost response orphan is discovered and revoked", func(t *testing.T) {
		baseStore, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		fake := newFakeRotationKeys()
		keys := &lostResponseKeys{fakeRotationKeys: fake, failOnce: true}
		mgr := NewRotationManager(baseStore, keys, "cluster-a", time.Hour)
		if rec, err := mgr.EnsureInitialKey(ctx, req); err == nil || rec != nil {
			t.Fatalf("lost response EnsureInitialKey = (%+v, %v), want error", rec, err)
		}
		if fake.keyCount() != 0 {
			t.Fatalf("lost-response orphan remained active: %v", fake.createdIDs())
		}
		data, _, err := baseStore.LoadGrantRecord(ctx, "grant-1")
		if err != nil {
			t.Fatal(err)
		}
		rec, err := mgr.decodeRecord("grant-1", data)
		if err != nil {
			t.Fatal(err)
		}
		if rec.Primary != nil || rec.PendingMint != nil || len(rec.PendingCleanup) != 0 {
			t.Fatalf("orphan reconciliation left dirty record: %+v", rec)
		}
		// Next attempt must succeed and only consume one Core slot.
		got, err := mgr.EnsureInitialKey(ctx, req)
		if err != nil {
			t.Fatalf("retry EnsureInitialKey: %v", err)
		}
		if got.Primary == nil || fake.keyCount() != 1 {
			t.Fatalf("retry produced keys=%d record=%+v", fake.keyCount(), got)
		}
	})

	t.Run("pending cleanup survives revocation failure", func(t *testing.T) {
		baseStore, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		req2 := req
		req2.GrantID = "grant-cleanup"
		fake := newFakeRotationKeys()
		fake.setDeleteError("AKIAFIXTURE0001", errors.New("delete temporarily failed"))
		keys := &lostResponseKeys{fakeRotationKeys: fake, failOnce: true}
		mgr := NewRotationManager(baseStore, keys, "cluster-a", time.Hour)
		if rec, err := mgr.EnsureInitialKey(ctx, req2); err == nil || rec != nil {
			t.Fatalf("lost-response EnsureInitialKey = (%+v, %v), want error", rec, err)
		}
		if !fake.has("AKIAFIXTURE0001") {
			t.Fatal("fake did not retain orphan during injected delete failure")
		}
		data, _, err := baseStore.LoadGrantRecord(ctx, "grant-cleanup")
		if err != nil {
			t.Fatal(err)
		}
		rec, err := mgr.decodeRecord("grant-cleanup", data)
		if err != nil {
			t.Fatal(err)
		}
		if !stringInSlice("AKIAFIXTURE0001", rec.PendingCleanup) || rec.PendingMint != nil || rec.Primary != nil {
			t.Fatalf("pending cleanup not retained while delete failed: %+v", rec)
		}
		fake.setDeleteError("AKIAFIXTURE0001", nil)
		got, err := mgr.EnsureInitialKey(ctx, req2)
		if err != nil {
			t.Fatalf("retry after delete recovery: %v", err)
		}
		if got.Primary == nil || fake.has("AKIAFIXTURE0001") || fake.keyCount() != 1 {
			t.Fatalf("cleanup retry failed: primary=%+v keys=%d created=%v", got.Primary, fake.keyCount(), fake.createdIDs())
		}
	})

	t.Run("preexisting orphan is cleaned before rotation", func(t *testing.T) {
		mgr, fake, _, _ := d2NewRotationFixture(t)
		initial := d2EnsureInitial(t, ctx, mgr, t0)
		orphan, err := fake.CreateAccessKey(ctx, qumulo.Identity{AuthID: "auth-1", Name: "user-1"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.BeginRotation(ctx, "grant-1", t0.Add(time.Minute)); err != nil {
			t.Fatalf("BeginRotation with orphan present: %v", err)
		}
		if fake.has(orphan.AccessKeyID) {
			t.Fatal("preexisting owner-scoped orphan consumed a Core slot after rotation")
		}
		if fake.keyCount() != 2 || !fake.has(initial.Primary.AccessKeyID) {
			t.Fatalf("unexpected keys after rotation cleanup: count=%d created=%v", fake.keyCount(), fake.createdIDs())
		}
	})
}

type commitThenErrorStore struct {
	GrantRecordStore
	mu       sync.Mutex
	failWhen func([]byte) bool
	err      error
	failed   bool
}

func (s *commitThenErrorStore) SaveGrantRecord(ctx context.Context, grantID string, data []byte, expectedRevision uint64) (uint64, error) {
	rev, err := s.GrantRecordStore.SaveGrantRecord(ctx, grantID, data, expectedRevision)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	fail := !s.failed && s.failWhen != nil && s.failWhen(data)
	if fail {
		s.failed = true
	}
	injected := s.err
	s.mu.Unlock()
	if fail {
		return 0, injected
	}
	return rev, nil
}

func isFinalPayload(data []byte) bool {
	var rec GrantRotationRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return false
	}
	return rec.PendingMint == nil && rec.Primary != nil
}

func TestRotationManagerAmbiguousCommittedSaveIsVerifiedNotRevoked(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)

	t.Run("initial key remains active when committed save response is lost", func(t *testing.T) {
		base, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		fake := newFakeRotationKeys()
		store := &commitThenErrorStore{GrantRecordStore: base, failWhen: isFinalPayload, err: errors.New("response lost after commit")}
		mgr := NewRotationManager(store, fake, "cluster-a", time.Hour)
		req := EnsureInitialKeyRequest{
			GrantID: "grant-1", ClusterID: "cluster-a", BucketID: "bucket-1",
			Owner: qumulo.Identity{AuthID: "auth-1", Name: "user-1"}, GracePeriod: time.Hour, Now: t0,
		}
		rec, err := mgr.EnsureInitialKey(ctx, req)
		if err != nil {
			t.Fatalf("EnsureInitialKey after committed-but-lost save: %v", err)
		}
		if rec.Primary == nil || !fake.has(rec.Primary.AccessKeyID) {
			t.Fatalf("committed primary was revoked or missing: rec=%+v keys=%d", rec, fake.keyCount())
		}
		if len(fake.deleteCalls) != 0 {
			t.Fatalf("delete called for committed primary: %v", fake.deleteCalls)
		}
	})

	t.Run("rotated primary remains active when committed save response is lost", func(t *testing.T) {
		base, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		fake := newFakeRotationKeys()
		setup := NewRotationManager(base, fake, "cluster-a", time.Hour)
		initial := d2EnsureInitial(t, ctx, setup, t0)
		store := &commitThenErrorStore{GrantRecordStore: base, failWhen: isFinalPayload, err: errors.New("response lost after rotation commit")}
		mgr := NewRotationManager(store, fake, "cluster-a", time.Hour)
		rec, err := mgr.BeginRotation(ctx, "grant-1", t0.Add(time.Minute))
		if err != nil {
			t.Fatalf("BeginRotation after committed-but-lost save: %v", err)
		}
		if rec.Primary == nil || rec.Primary.AccessKeyID == initial.Primary.AccessKeyID || !fake.has(rec.Primary.AccessKeyID) {
			t.Fatalf("committed rotated primary revoked or wrong: %+v keys=%d", rec, fake.keyCount())
		}
		if !fake.has(initial.Primary.AccessKeyID) || fake.keyCount() != 2 {
			t.Fatalf("rotation keys damaged: count=%d", fake.keyCount())
		}
		if !rec.DeliveryPending {
			t.Fatal("committed rotation did not retain delivery gate")
		}
	})
}

type blockingCreateKeys struct {
	*fakeRotationKeys
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingCreateKeys) CreateAccessKey(ctx context.Context, owner qumulo.Identity) (*qumulo.AccessKey, error) {
	b.once.Do(func() {
		close(b.started)
		<-b.release
	})
	return b.fakeRotationKeys.CreateAccessKey(ctx, owner)
}

func TestRotationManagerRevokeAllFencesInFlightInitialization(t *testing.T) {
	ctx := context.Background()
	base, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeRotationKeys()
	keys := &blockingCreateKeys{fakeRotationKeys: fake, started: make(chan struct{}), release: make(chan struct{})}
	mgr := NewRotationManager(base, keys, "cluster-a", time.Hour)
	t0 := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	req := EnsureInitialKeyRequest{
		GrantID: "grant-1", ClusterID: "cluster-a", BucketID: "bucket-1",
		Owner: qumulo.Identity{AuthID: "auth-1", Name: "user-1"}, GracePeriod: time.Hour, Now: t0,
	}
	type result struct {
		rec *GrantRotationRecord
		err error
	}
	done := make(chan result, 1)
	go func() {
		rec, err := mgr.EnsureInitialKey(ctx, req)
		done <- result{rec, err}
	}()
	select {
	case <-keys.started:
	case <-time.After(5 * time.Second):
		t.Fatal("initializer did not reach Core create")
	}
	// RevokeAll must CAS a durable Revoking tombstone while the initializer is
	// still inside Core key creation, and must not report complete success.
	err = mgr.RevokeAll(ctx, "grant-1")
	if err == nil {
		t.Fatal("RevokeAll reported success while an initialization was in flight")
	}
	data, _, loadErr := base.LoadGrantRecord(ctx, "grant-1")
	if loadErr != nil {
		t.Fatalf("revocation tombstone was not retained: %v", loadErr)
	}
	tomb, decodeErr := mgr.decodeRecord("grant-1", data)
	if decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if !tomb.Revoking || tomb.PendingMint == nil {
		t.Fatalf("revocation tombstone missing fence/intent: %+v", tomb)
	}
	// Replay/minting is blocked during revocation.
	if rec, replayErr := mgr.EnsureInitialKey(ctx, req); replayErr == nil || rec != nil {
		t.Fatalf("EnsureInitialKey during revoking = (%+v, %v), want error", rec, replayErr)
	}
	close(keys.release)
	var res result
	select {
	case res = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("initializer did not finish after release")
	}
	if res.err == nil || res.rec != nil {
		t.Fatalf("fenced initializer = (%+v, %v), want error and no credential", res.rec, res.err)
	}
	if fake.keyCount() != 0 {
		t.Fatalf("in-flight initializer leaked key after revocation fence: %v", fake.createdIDs())
	}
	// Once the initializer has observed the fence and revoked its key, the
	// retained tombstone can be finalized and removed.
	if err := mgr.RevokeAll(ctx, "grant-1"); err != nil {
		t.Fatalf("final RevokeAll: %v", err)
	}
	if _, _, err := base.LoadGrantRecord(ctx, "grant-1"); !errors.Is(err, ErrGrantRecordNotFound) {
		t.Fatalf("tombstone remains after completed revocation: %v", err)
	}
	if fake.keyCount() != 0 {
		t.Fatalf("keys remain after completed revocation: %d", fake.keyCount())
	}
}

func TestGrantStoreLegacyFallbackReadOnlyAndRewrap(t *testing.T) {
	ctx := context.Background()
	fallback := []byte("rest-token-or-password-fallback-material")
	dedicated := d2TestGrantKey()
	legacyKey, err := deriveLegacyGrantKey(fallback, "cluster-a")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("legacy fallback cannot write but reads for migration", func(t *testing.T) {
		backend := NewMemorySecretBackend()
		legacyStore, err := NewSecretGrantStore(backend, "cluster-a", nil,
			WithRequireDedicatedGrantKey(false), WithLegacyGrantKeyFallback(fallback))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := legacyStore.SaveGrantRecord(ctx, "grant-1", []byte(`{"record":"new"}`), 0); !errors.Is(err, ErrGrantKeyInvalid) {
			t.Fatalf("legacy write error = %v, want ErrGrantKeyInvalid", err)
		}
		plain := []byte(`{"grant_id":"grant-1"}`)
		sealed, err := SealGrantEnvelopeV2(legacyKey, "cluster-a", "grant-1", plain)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := backend.PutSecret(ctx, legacyStore.backendKey("grant-1"), sealed, 0); err != nil {
			t.Fatal(err)
		}
		got, _, err := legacyStore.LoadGrantRecord(ctx, "grant-1")
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("legacy read = (%q, %v), want %q", got, err, plain)
		}

		mixed, err := NewSecretGrantStore(backend, "cluster-a", dedicated,
			WithRequireDedicatedGrantKey(false), WithLegacyGrantKeyFallback(fallback))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mixed.RewrapGrantRecord(ctx, "grant-1"); err != nil {
			t.Fatalf("RewrapGrantRecord: %v", err)
		}
		raw, _, err := backend.GetSecret(ctx, mixed.backendKey("grant-1"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenGrantEnvelopeV2([]byte(dedicated), "cluster-a", "grant-1", raw); err != nil {
			t.Fatalf("rewrapped record not readable by dedicated key: %v", err)
		}
		if _, err := OpenGrantEnvelopeV2(legacyKey, "cluster-a", "grant-1", raw); err == nil {
			t.Fatal("rewrapped record still decrypts under legacy key")
		}
		dedicatedOnly, err := NewSecretGrantStore(backend, "cluster-a", dedicated)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err = dedicatedOnly.LoadGrantRecord(ctx, "grant-1")
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("dedicated-only read after rewrap = (%q, %v)", got, err)
		}
		if _, _, err := legacyStore.LoadGrantRecord(ctx, "grant-1"); !errors.Is(err, ErrGrantRecordIntegrity) {
			t.Fatalf("legacy-only load after rewrap error = %v, want ErrGrantRecordIntegrity", err)
		}
	})

	t.Run("previous key versions preserved until rewrap verified", func(t *testing.T) {
		backend := NewMemorySecretBackend()
		newKey := DedicatedGrantKey("abcdefghijklmnopqrstuvwxyz012345")
		oldStore, err := NewSecretGrantStore(backend, "cluster-a", dedicated)
		if err != nil {
			t.Fatal(err)
		}
		plain := []byte(`{"record":"old-wrap"}`)
		if _, err := oldStore.SaveGrantRecord(ctx, "grant-1", plain, 0); err != nil {
			t.Fatal(err)
		}
		transition, err := NewSecretGrantStore(backend, "cluster-a", newKey, WithPreviousGrantKeys(dedicated))
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := transition.LoadGrantRecord(ctx, "grant-1")
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("load with previous key version = (%q, %v)", got, err)
		}
		if _, err := transition.SaveGrantRecord(ctx, "grant-1", []byte(`{"record":"new-write"}`), 1); err != nil {
			t.Fatalf("write with current dedicated key: %v", err)
		}
		// The transition store wrote under newKey; rewrap a fresh old-wrapped
		// record and verify old key is no longer needed only after rewrap.
		if err := oldStore.DeleteGrantRecord(ctx, "grant-1", 0); err != nil {
			t.Fatal(err)
		}
		if _, err := oldStore.SaveGrantRecord(ctx, "grant-1", plain, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := transition.RewrapGrantRecord(ctx, "grant-1"); err != nil {
			t.Fatalf("RewrapGrantRecord with previous key: %v", err)
		}
		newOnly, err := NewSecretGrantStore(backend, "cluster-a", newKey)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err = newOnly.LoadGrantRecord(ctx, "grant-1")
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("new-only load after rewrap = (%q, %v)", got, err)
		}
		if _, _, err := oldStore.LoadGrantRecord(ctx, "grant-1"); err == nil {
			t.Fatal("old key unexpectedly still decrypts rewrapped record")
		}
	})

	t.Run("restricted store legacy fallback is read-only and rewrap works", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "legacy-restricted")
		if err := os.Mkdir(root, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(root, 0700); err != nil {
			t.Fatal(err)
		}
		plain := []byte(`{"record":"legacy-restricted"}`)
		payload, err := json.Marshal(restrictedGrantPayload{Revision: 1, Data: plain})
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := SealGrantEnvelopeV2(legacyKey, "cluster-a", "grant-1", payload)
		if err != nil {
			t.Fatal(err)
		}
		recordPath := filepath.Join(root, "grant-1.grant.v2")
		if err := os.WriteFile(recordPath, sealed, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(recordPath, 0600); err != nil {
			t.Fatal(err)
		}
		legacyStore, err := NewRestrictedFilesystemGrantStore(root, "cluster-a", nil,
			WithRequireDedicatedGrantKey(false), WithLegacyGrantKeyFallback(fallback))
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := legacyStore.LoadGrantRecord(ctx, "grant-1")
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("restricted legacy load = (%q, %v)", got, err)
		}
		if _, err := legacyStore.SaveGrantRecord(ctx, "grant-1", []byte(`{"record":"new"}`), 1); !errors.Is(err, ErrGrantKeyInvalid) {
			t.Fatalf("restricted legacy write error = %v, want ErrGrantKeyInvalid", err)
		}
		mixed, err := NewRestrictedFilesystemGrantStore(root, "cluster-a", dedicated,
			WithRequireDedicatedGrantKey(false), WithLegacyGrantKeyFallback(fallback))
		if err != nil {
			t.Fatal(err)
		}
		if err := mixed.RewrapGrantRecord(ctx, "grant-1"); err != nil {
			t.Fatalf("restricted RewrapGrantRecord: %v", err)
		}
		raw, err := os.ReadFile(recordPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenGrantEnvelopeV2([]byte(dedicated), "cluster-a", "grant-1", raw); err != nil {
			t.Fatalf("restricted rewrapped record not decryptable with dedicated key: %v", err)
		}
		dedicatedStore, err := NewRestrictedFilesystemGrantStore(root, "cluster-a", dedicated)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err = dedicatedStore.LoadGrantRecord(ctx, "grant-1")
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("restricted dedicated load after rewrap = (%q, %v)", got, err)
		}
		if _, _, err := legacyStore.LoadGrantRecord(ctx, "grant-1"); !errors.Is(err, ErrGrantRecordIntegrity) {
			t.Fatalf("restricted legacy-only load after rewrap = %v, want ErrGrantRecordIntegrity", err)
		}
	})

	t.Run("legacy record can be rewrapped then fully revoked", func(t *testing.T) {
		backend := NewMemorySecretBackend()
		fake := newFakeRotationKeys()
		owner := qumulo.Identity{AuthID: "auth-1", Name: "user-1"}
		key, err := fake.CreateAccessKey(ctx, owner)
		if err != nil {
			t.Fatal(err)
		}
		rec := GrantRotationRecord{
			GrantID: "grant-1", ClusterID: "cluster-a", BucketID: "bucket-1", Owner: owner,
			Primary:    &KeySlot{AccessKeyID: key.AccessKeyID, SecretAccessKey: key.SecretAccessKey, State: KeyStateActive},
			Generation: 1, Revision: 1, GracePeriod: time.Hour,
		}
		plain, err := json.Marshal(&rec)
		if err != nil {
			t.Fatal(err)
		}
		legacyStore, err := NewSecretGrantStore(backend, "cluster-a", nil,
			WithRequireDedicatedGrantKey(false), WithLegacyGrantKeyFallback(fallback))
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := SealGrantEnvelopeV2(legacyKey, "cluster-a", "grant-1", plain)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := backend.PutSecret(ctx, legacyStore.backendKey("grant-1"), sealed, 0); err != nil {
			t.Fatal(err)
		}
		legacyMgr := NewRotationManager(legacyStore, fake, "cluster-a", time.Hour)
		if err := legacyMgr.RevokeAll(ctx, "grant-1"); !errors.Is(err, ErrGrantKeyInvalid) {
			t.Fatalf("RevokeAll via legacy fallback error = %v, want ErrGrantKeyInvalid", err)
		}
		if !fake.has(key.AccessKeyID) {
			t.Fatal("legacy RevokeAll unexpectedly revoked key without durable fence")
		}
		mixed, err := NewSecretGrantStore(backend, "cluster-a", dedicated,
			WithRequireDedicatedGrantKey(false), WithLegacyGrantKeyFallback(fallback))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mixed.RewrapGrantRecord(ctx, "grant-1"); err != nil {
			t.Fatalf("RewrapGrantRecord before revoke: %v", err)
		}
		revokeStore, err := NewSecretGrantStore(backend, "cluster-a", dedicated)
		if err != nil {
			t.Fatal(err)
		}
		revokeMgr := NewRotationManager(revokeStore, fake, "cluster-a", time.Hour)
		if err := revokeMgr.RevokeAll(ctx, "grant-1"); err != nil {
			t.Fatalf("RevokeAll after rewrap: %v", err)
		}
		if fake.keyCount() != 0 {
			t.Fatalf("keys remain after rewrapped RevokeAll: %d", fake.keyCount())
		}
		if _, _, err := revokeStore.LoadGrantRecord(ctx, "grant-1"); !errors.Is(err, ErrGrantRecordNotFound) {
			t.Fatalf("record remains after rewrapped RevokeAll: %v", err)
		}
	})
}

func TestRotationManagerDeliveryConfirmationAndAuthorizedReconciler(t *testing.T) {
	ctx := context.Background()
	mgr, fake, _, _ := d2NewRotationFixture(t)
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	initial := d2EnsureInitial(t, ctx, mgr, t0)
	rotated, err := mgr.BeginRotation(ctx, "grant-1", t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !rotated.DeliveryPending || !rotated.Secondary.ExpiresAt.IsZero() {
		t.Fatalf("rotation started retirement interval before delivery: %+v", rotated)
	}
	mgr.Force = true
	if _, err := mgr.ReapExpiredSecondary(ctx, "grant-1", t0.Add(24*time.Hour)); !errors.Is(err, ErrRotationInProgress) {
		t.Fatalf("reap before delivery error = %v, want ErrRotationInProgress", err)
	}
	if !fake.has(initial.Primary.AccessKeyID) {
		t.Fatal("old key revoked before delivery confirmation")
	}
	if _, err := mgr.ReconcileGrant(ctx, "grant-1", t0.Add(24*time.Hour), nil); !errors.Is(err, ErrGrantUnauthorized) {
		t.Fatalf("nil authorizer error = %v, want ErrGrantUnauthorized", err)
	}
	denied := func(context.Context, string, *GrantRotationRecord) error { return errors.New("not controller") }
	if _, err := mgr.ReconcileGrant(ctx, "grant-1", t0.Add(24*time.Hour), denied); !errors.Is(err, ErrGrantUnauthorized) {
		t.Fatalf("denied authorizer error = %v, want ErrGrantUnauthorized", err)
	}
	allowed := func(context.Context, string, *GrantRotationRecord) error { return nil }
	pending, err := mgr.ReconcileGrant(ctx, "grant-1", t0.Add(24*time.Hour), allowed)
	if err != nil {
		t.Fatalf("authorized reconcile while delivery pending: %v", err)
	}
	if !pending.DeliveryPending || !fake.has(initial.Primary.AccessKeyID) {
		t.Fatal("reconciler retired key before delivery confirmation")
	}
	if _, err := mgr.ConfirmCredentialDelivery(ctx, "grant-1", "wrong-key", t0.Add(2*time.Minute)); err == nil {
		t.Fatal("ConfirmCredentialDelivery accepted wrong access key")
	}
	confirmAt := t0.Add(2 * time.Minute)
	confirmed, err := mgr.ConfirmCredentialDelivery(ctx, "grant-1", rotated.Primary.AccessKeyID, confirmAt)
	if err != nil {
		t.Fatal(err)
	}
	if confirmed.DeliveryPending || confirmed.Secondary == nil || !confirmed.Secondary.ExpiresAt.Equal(confirmAt.Add(time.Hour)) {
		t.Fatalf("confirmation did not start retirement interval at delivery: %+v", confirmed.Secondary)
	}
	mgr.Force = false
	notYet, err := mgr.ReconcileGrant(ctx, "grant-1", confirmAt.Add(30*time.Minute), allowed)
	if err != nil {
		t.Fatal(err)
	}
	if notYet.Secondary == nil || !fake.has(initial.Primary.AccessKeyID) {
		t.Fatal("reconciler revoked secondary before grace expiry")
	}
	reaped, err := mgr.ReconcileGrant(ctx, "grant-1", confirmAt.Add(time.Hour+time.Second), allowed)
	if err != nil {
		t.Fatalf("authorized reconciler at expiry: %v", err)
	}
	if reaped == nil || reaped.Secondary != nil || fake.has(initial.Primary.AccessKeyID) {
		t.Fatalf("reconciler did not reap expired secondary: %+v keys=%d", reaped, fake.keyCount())
	}
	if !fake.has(rotated.Primary.AccessKeyID) {
		t.Fatal("reconciler revoked active primary")
	}
}

func TestFileSecretBackendCASAndPersistence(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "secret-backend")
	backend, err := NewFileSecretBackend(dir)
	if err != nil {
		t.Fatalf("NewFileSecretBackend: %v", err)
	}
	key := "qumulo-cosi/grants/test-key"
	rev1, err := backend.PutSecret(ctx, key, []byte("one"), 0)
	if err != nil || rev1 == 0 {
		t.Fatalf("PutSecret create = rev %d err=%v", rev1, err)
	}
	data, gotRev, err := backend.GetSecret(ctx, key)
	if err != nil || string(data) != "one" || gotRev != rev1 {
		t.Fatalf("GetSecret = %q rev %d err=%v", data, gotRev, err)
	}
	if _, err := backend.PutSecret(ctx, key, []byte("stale"), 0); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("duplicate create = %v, want ErrRevisionConflict", err)
	}
	rev2, err := backend.PutSecret(ctx, key, []byte("two"), rev1)
	if err != nil || rev2 <= rev1 {
		t.Fatalf("PutSecret update = rev %d err=%v", rev2, err)
	}
	if _, err := backend.PutSecret(ctx, key, []byte("stale"), rev1); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("stale update = %v, want ErrRevisionConflict", err)
	}
	restarted, err := NewFileSecretBackend(dir)
	if err != nil {
		t.Fatalf("restart NewFileSecretBackend: %v", err)
	}
	data, gotRev, err = restarted.GetSecret(ctx, key)
	if err != nil || string(data) != "two" || gotRev != rev2 {
		t.Fatalf("restart GetSecret = %q rev %d err=%v", data, gotRev, err)
	}
	if err := restarted.DeleteSecret(ctx, key, rev1); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("stale delete = %v, want ErrRevisionConflict", err)
	}
	if err := restarted.DeleteSecret(ctx, key, rev2); err != nil {
		t.Fatalf("DeleteSecret: %v", err)
	}
	if _, _, err := backend.GetSecret(ctx, key); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("GetSecret after delete = %v, want ErrSecretNotFound", err)
	}
}

func TestRevokeAllMissingRecordSweepsSuppliedOwnerKeys(t *testing.T) {
	ctx := context.Background()
	store, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeRotationKeys()
	mgr := NewRotationManager(store, fake, "cluster-a", time.Hour)
	owner := qumulo.Identity{AuthID: "auth-orphan", Name: "orphan"}
	owned, err := fake.CreateAccessKey(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	other, err := fake.CreateAccessKey(ctx, qumulo.Identity{AuthID: "auth-other", Name: "other"})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.RevokeAll(ctx, "grant-missing", owner); err != nil {
		t.Fatalf("RevokeAll missing record with owner: %v", err)
	}
	if fake.has(owned.AccessKeyID) {
		t.Fatalf("owner key %s survived missing-record RevokeAll", owned.AccessKeyID)
	}
	if !fake.has(other.AccessKeyID) {
		t.Fatalf("unrelated owner key %s was revoked", other.AccessKeyID)
	}
	if _, _, err := store.LoadGrantRecord(ctx, "grant-missing"); !errors.Is(err, ErrGrantRecordNotFound) {
		t.Fatalf("missing-record revocation left tombstone: %v", err)
	}
}

func TestStickyBitValidationUsesRawStatMode(t *testing.T) {
	st := syscall.Stat_t{
		Mode:  syscall.S_IFDIR | 0o1777,
		Nlink: 2,
		Uid:   uint32(os.Geteuid()),
	}
	if err := validateTrustedDirStat(st, nil); err != nil {
		t.Fatalf("sticky world-writable directory rejected: %v", err)
	}
	st.Mode = syscall.S_IFDIR | 0o0777
	if err := validateTrustedDirStat(st, nil); !errors.Is(err, ErrGrantPermissions) {
		t.Fatalf("non-sticky world-writable directory error = %v, want ErrGrantPermissions", err)
	}
}
