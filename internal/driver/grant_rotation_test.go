package driver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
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
	if !rotated.Secondary.ExpiresAt.Equal(wantExpiry) {
		t.Fatalf("secondary expiry = %s, want %s", rotated.Secondary.ExpiresAt, wantExpiry)
	}
	if rotated.Generation != 2 || rotated.Revision != 2 {
		t.Fatalf("rotation generation/revision = %d/%d, want 2/2", rotated.Generation, rotated.Revision)
	}
	if fake.keyCount() != 2 || !fake.has(initial.Primary.AccessKeyID) || !fake.has(rotated.Primary.AccessKeyID) {
		t.Fatalf("expected two active keys during grace window, fake keys=%d", fake.keyCount())
	}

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

func TestRotationManagerRollbackOnPersistFailureRevokesNewKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"store error", errors.New("injected persist failure")},
		{"CAS conflict", fmt.Errorf("%w: injected stale revision", ErrRevisionConflict)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			baseStore, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
			if err != nil {
				t.Fatal(err)
			}
			fake := newFakeRotationKeys()
			initialMgr := NewRotationManager(baseStore, fake, "cluster-a", time.Hour)
			t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
			initial := d2EnsureInitial(t, ctx, initialMgr, t0)

			faulty := &faultGrantStore{GrantRecordStore: baseStore}
			faulty.setSaveErr(tc.err)
			mgr := NewRotationManager(faulty, fake, "cluster-a", time.Hour)
			mgr.ForceReapExpired = true

			_, err = mgr.BeginRotation(ctx, "grant-1", t0.Add(time.Minute))
			if err == nil {
				t.Fatal("BeginRotation unexpectedly succeeded with failing persist")
			}
			if tc.name == "CAS conflict" && !errors.Is(err, ErrRevisionConflict) {
				t.Fatalf("error %v does not wrap ErrRevisionConflict", err)
			}

			created := fake.createdIDs()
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

			// Durable record remains the original one-key state.
			data, _, err := baseStore.LoadGrantRecord(ctx, "grant-1")
			if err != nil {
				t.Fatal(err)
			}
			rec, err := mgr.decodeRecord("grant-1", data)
			if err != nil {
				t.Fatal(err)
			}
			if rec.Primary.AccessKeyID != initial.Primary.AccessKeyID || rec.Secondary != nil || rec.Generation != 1 {
				t.Fatalf("record changed despite failed persist: %+v", rec)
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

func TestMigrateGrantRecordVerifyBeforeDelete(t *testing.T) {
	ctx := context.Background()
	legacyRoot := filepath.Join(t.TempDir(), "legacy")
	legacyStore, err := NewRestrictedFilesystemGrantStore(legacyRoot, "cluster-a", d2TestGrantKey())
	if err != nil {
		t.Fatal(err)
	}
	legacyBytes := []byte(`{"access_key_id":"legacy-key","secret_access_key":"legacy-secret"}`)
	legacyRev, err := legacyStore.SaveGrantRecord(ctx, "grant-1", legacyBytes, 0)
	if err != nil {
		t.Fatal(err)
	}

	targetStore, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
	if err != nil {
		t.Fatal(err)
	}
	cleaned := 0
	reader := LegacyGrantReaderFunc(func(ctx context.Context, grantID string) ([]byte, error) {
		data, _, err := legacyStore.LoadGrantRecord(ctx, grantID)
		return data, err
	})
	cleaner := LegacyGrantCleanerFunc(func(ctx context.Context, grantID string) error {
		cleaned++
		return legacyStore.DeleteGrantRecord(ctx, grantID, legacyRev)
	})
	if err := MigrateGrantRecord(ctx, "grant-1", reader, targetStore, cleaner); err != nil {
		t.Fatalf("MigrateGrantRecord: %v", err)
	}
	if cleaned != 1 {
		t.Fatalf("legacy cleaner calls = %d, want 1", cleaned)
	}
	got, _, err := targetStore.LoadGrantRecord(ctx, "grant-1")
	if err != nil || !bytes.Equal(got, legacyBytes) {
		t.Fatalf("migrated target record = (%q, %v), want %q", got, err, legacyBytes)
	}
	if _, _, err := legacyStore.LoadGrantRecord(ctx, "grant-1"); !errors.Is(err, ErrGrantRecordNotFound) {
		t.Fatalf("legacy record still present after migration: %v", err)
	}

	// Idempotent retry when target already has the identical record still
	// verifies and only then cleans a lingering legacy copy.
	t.Run("target already identical", func(t *testing.T) {
		if _, err := legacyStore.SaveGrantRecord(ctx, "grant-2", legacyBytes, 0); err != nil {
			t.Fatal(err)
		}
		// Reload revision after save.
		_, rev, err := legacyStore.LoadGrantRecord(ctx, "grant-2")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := targetStore.SaveGrantRecord(ctx, "grant-2", legacyBytes, 0); err != nil {
			t.Fatal(err)
		}
		cleaned := 0
		err = MigrateGrantRecord(ctx, "grant-2",
			LegacyGrantReaderFunc(func(ctx context.Context, grantID string) ([]byte, error) {
				data, _, err := legacyStore.LoadGrantRecord(ctx, grantID)
				return data, err
			}),
			targetStore,
			LegacyGrantCleanerFunc(func(ctx context.Context, grantID string) error {
				cleaned++
				return legacyStore.DeleteGrantRecord(ctx, grantID, rev)
			}),
		)
		if err != nil {
			t.Fatalf("idempotent migration: %v", err)
		}
		if cleaned != 1 {
			t.Fatalf("cleaner calls = %d, want 1", cleaned)
		}
	})

	// A differing target record aborts before deleting legacy.
	t.Run("target differs", func(t *testing.T) {
		legacyStore2, err := NewRestrictedFilesystemGrantStore(filepath.Join(t.TempDir(), "legacy"), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := legacyStore2.SaveGrantRecord(ctx, "grant-3", legacyBytes, 0); err != nil {
			t.Fatal(err)
		}
		target2, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := target2.SaveGrantRecord(ctx, "grant-3", []byte("different"), 0); err != nil {
			t.Fatal(err)
		}
		cleaned := 0
		err = MigrateGrantRecord(ctx, "grant-3",
			LegacyGrantReaderFunc(func(ctx context.Context, grantID string) ([]byte, error) {
				data, _, err := legacyStore2.LoadGrantRecord(ctx, grantID)
				return data, err
			}),
			target2,
			LegacyGrantCleanerFunc(func(ctx context.Context, grantID string) error {
				cleaned++
				return nil
			}),
		)
		if !errors.Is(err, ErrGrantRecordIntegrity) {
			t.Fatalf("migration with differing target error = %v, want ErrGrantRecordIntegrity", err)
		}
		if cleaned != 0 {
			t.Fatalf("cleaner called despite differing target: %d", cleaned)
		}
		if _, _, err := legacyStore2.LoadGrantRecord(ctx, "grant-3"); err != nil {
			t.Fatalf("legacy record deleted despite mismatch: %v", err)
		}
	})

	// Target write failure preserves legacy and does not call cleaner.
	t.Run("target write failure", func(t *testing.T) {
		legacyStore2, err := NewRestrictedFilesystemGrantStore(filepath.Join(t.TempDir(), "legacy"), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := legacyStore2.SaveGrantRecord(ctx, "grant-4", legacyBytes, 0); err != nil {
			t.Fatal(err)
		}
		baseTarget, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		faulty := &faultGrantStore{GrantRecordStore: baseTarget, saveErr: errors.New("target write failed")}
		cleaned := 0
		err = MigrateGrantRecord(ctx, "grant-4",
			LegacyGrantReaderFunc(func(ctx context.Context, grantID string) ([]byte, error) {
				data, _, err := legacyStore2.LoadGrantRecord(ctx, grantID)
				return data, err
			}),
			faulty,
			LegacyGrantCleanerFunc(func(ctx context.Context, grantID string) error {
				cleaned++
				return nil
			}),
		)
		if err == nil {
			t.Fatal("migration with target write failure unexpectedly succeeded")
		}
		if cleaned != 0 {
			t.Fatalf("cleaner called after target write failure: %d", cleaned)
		}
		if _, _, err := legacyStore2.LoadGrantRecord(ctx, "grant-4"); err != nil {
			t.Fatalf("legacy record deleted after target write failure: %v", err)
		}
	})

	// A target that corrupts the write fails read-back verification and must
	// not delete the legacy record.
	t.Run("target read-back verification failure", func(t *testing.T) {
		legacyStore2, err := NewRestrictedFilesystemGrantStore(filepath.Join(t.TempDir(), "legacy"), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := legacyStore2.SaveGrantRecord(ctx, "grant-5", legacyBytes, 0); err != nil {
			t.Fatal(err)
		}
		baseTarget, err := NewSecretGrantStore(NewMemorySecretBackend(), "cluster-a", d2TestGrantKey())
		if err != nil {
			t.Fatal(err)
		}
		corrupting := &corruptingGrantStore{GrantRecordStore: baseTarget}
		cleaned := 0
		err = MigrateGrantRecord(ctx, "grant-5",
			LegacyGrantReaderFunc(func(ctx context.Context, grantID string) ([]byte, error) {
				data, _, err := legacyStore2.LoadGrantRecord(ctx, grantID)
				return data, err
			}),
			corrupting,
			LegacyGrantCleanerFunc(func(ctx context.Context, grantID string) error {
				cleaned++
				return nil
			}),
		)
		if !errors.Is(err, ErrGrantRecordIntegrity) {
			t.Fatalf("verification failure error = %v, want ErrGrantRecordIntegrity", err)
		}
		if cleaned != 0 {
			t.Fatalf("cleaner called despite failed read-back verification: %d", cleaned)
		}
		if _, _, err := legacyStore2.LoadGrantRecord(ctx, "grant-5"); err != nil {
			t.Fatalf("legacy record deleted despite failed verification: %v", err)
		}
	})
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
