package driver

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// Sentinel errors for the hardened grant store and credential rotation
// manager. The integrity and key errors deliberately wrap qumulo.ErrGrantRecord
// so callers and error mapping treat them as unrecoverable persistence errors.
var (
	ErrGrantRecordIntegrity = fmt.Errorf("%w: grant record integrity check failed", qumulo.ErrGrantRecord)
	ErrGrantKeyInvalid      = fmt.Errorf("%w: dedicated grant.key is missing or invalid", qumulo.ErrGrantRecord)
	ErrGrantPermissions     = fmt.Errorf("%w: grant store permissions are too permissive or invalid", qumulo.ErrGrantRecord)
	ErrGrantRecordNotFound  = errors.New("grant record not found")
	ErrRevisionConflict     = fmt.Errorf("%w: grant record revision conflict", qumulo.ErrConcurrentModification)
	ErrRotationInProgress   = errors.New("credential rotation already in progress")
	ErrAccessKeyNotFound    = errors.New("S3 access key not found")
)

// Common aliases for store/backend callers.
var (
	ErrGrantRecordConflict = ErrRevisionConflict
	ErrSecretNotFound      = ErrGrantRecordNotFound
	ErrSecretConflict      = ErrRevisionConflict
)

const (
	// grantEnvelopeMagic identifies the only envelope format this driver will
	// accept. Legacy/unknown envelopes are rejected rather than decrypted or
	// overwritten (downgrade protection).
	grantEnvelopeMagic = "QGR2\x00"

	minDedicatedGrantKeyBytes = 32

	// DefaultRotationGracePeriod is used when neither the grant record nor the
	// manager specifies a grace period.
	DefaultRotationGracePeriod = 24 * time.Hour

	grantDirMode  os.FileMode = 0o700
	grantFileMode os.FileMode = 0o600
)

// GrantEnvelopeAAD returns the exact additional authenticated data bound into
// every v2 grant envelope.
func GrantEnvelopeAAD(clusterID, grantID string) []byte {
	return []byte(clusterID + "\x00" + grantID + "\x00v2")
}

func validateGrantRecordIdentifiers(clusterID, grantID string) error {
	if clusterID == "" || grantID == "" {
		return fmt.Errorf("%w: cluster ID and grant ID are required", ErrGrantRecordIntegrity)
	}
	if strings.IndexByte(clusterID, 0) >= 0 || strings.IndexByte(grantID, 0) >= 0 {
		return fmt.Errorf("%w: cluster ID and grant ID must not contain NUL", ErrGrantRecordIntegrity)
	}
	return nil
}

// GrantKeyProvider supplies the stable, dedicated grant.key material. When a
// store is configured with RequireDedicatedGrantKey (the default), a missing
// or invalid dedicated key is an error; REST token/password fallback is never
// attempted silently.
type GrantKeyProvider interface {
	GrantKey() ([]byte, error)
}

// GrantKeyProviderFunc adapts a function to GrantKeyProvider.
type GrantKeyProviderFunc func() ([]byte, error)

func (f GrantKeyProviderFunc) GrantKey() ([]byte, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: nil grant key provider", ErrGrantKeyInvalid)
	}
	return f()
}

// DedicatedGrantKey is a validated dedicated grant.key. Its GrantKey method
// re-validates on every use so a caller cannot mutate it into a weak key after
// construction.
type DedicatedGrantKey []byte

// NewDedicatedGrantKey validates and copies key material.
func NewDedicatedGrantKey(key []byte) (DedicatedGrantKey, error) {
	if err := ValidateDedicatedGrantKey(key); err != nil {
		return nil, err
	}
	return DedicatedGrantKey(append([]byte(nil), key...)), nil
}

func (k DedicatedGrantKey) GrantKey() ([]byte, error) {
	if err := ValidateDedicatedGrantKey(k); err != nil {
		return nil, err
	}
	return append([]byte(nil), k...), nil
}

// ValidateDedicatedGrantKey enforces a minimum-length, high-entropy key.
// Empty, short, all-identical, low-diversity or strongly skewed keys are
// rejected so an operator cannot accidentally seal production credentials
// with a placeholder such as "changemechangeme...".
func ValidateDedicatedGrantKey(key []byte) error {
	if len(key) == 0 {
		return fmt.Errorf("%w: dedicated grant.key is empty", ErrGrantKeyInvalid)
	}
	if len(key) < minDedicatedGrantKeyBytes {
		return fmt.Errorf("%w: dedicated grant.key must contain at least %d bytes (got %d)", ErrGrantKeyInvalid, minDedicatedGrantKeyBytes, len(key))
	}
	var counts [256]int
	distinct := 0
	maxCount := 0
	for _, b := range key {
		if counts[b] == 0 {
			distinct++
		}
		counts[b]++
		if counts[b] > maxCount {
			maxCount = counts[b]
		}
	}
	if distinct < 8 || maxCount > len(key)/2 {
		return fmt.Errorf("%w: dedicated grant.key has insufficient byte diversity", ErrGrantKeyInvalid)
	}
	var entropy float64
	n := float64(len(key))
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	if entropy < 3.0 {
		return fmt.Errorf("%w: dedicated grant.key entropy is too low", ErrGrantKeyInvalid)
	}
	return nil
}

// LoadDedicatedGrantKeyFile reads a grant.key file after rejecting symlinks and
// group/other permissions. A trailing newline is tolerated.
func LoadDedicatedGrantKeyFile(path string) (DedicatedGrantKey, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: empty grant.key path", ErrGrantKeyInvalid)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: stat grant.key: %w", ErrGrantKeyInvalid, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: grant.key is not a regular file", ErrGrantKeyInvalid)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: grant.key mode %04o exposes group/other permissions", ErrGrantKeyInvalid, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: read grant.key: %w", ErrGrantKeyInvalid, err)
	}
	data = bytes.TrimRight(data, "\r\n")
	return NewDedicatedGrantKey(data)
}

func newGrantAEAD(key []byte) (cipher.AEAD, error) {
	if err := ValidateDedicatedGrantKey(key); err != nil {
		return nil, err
	}
	// AES-256 key derivation: accept >= 32 high-entropy bytes and hash to a
	// fixed 32-byte AES key so longer keys are handled uniformly.
	sum := sha256.Sum256(key)
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, fmt.Errorf("%w: initialize AES: %v", ErrGrantKeyInvalid, err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("%w: initialize GCM: %v", ErrGrantKeyInvalid, err)
	}
	return aead, nil
}

// SealGrantEnvelopeV2 seals plaintext in the v2 envelope:
//
//	magic("QGR2\x00") || random-nonce || AES-256-GCM ciphertext || tag
//
// The AAD is strictly clusterID + NUL + grantID + NUL + "v2".
func SealGrantEnvelopeV2(key []byte, clusterID, grantID string, plaintext []byte) ([]byte, error) {
	if err := validateGrantRecordIdentifiers(clusterID, grantID); err != nil {
		return nil, err
	}
	if len(plaintext) == 0 {
		return nil, fmt.Errorf("%w: empty grant plaintext", ErrGrantRecordIntegrity)
	}
	aead, err := newGrantAEAD(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(grantEnvelopeMagic)+len(plaintext)+aead.Overhead()+aead.NonceSize())
	out = append(out, grantEnvelopeMagic...)
	out = aead.Seal(out, nil, plaintext, GrantEnvelopeAAD(clusterID, grantID))
	return out, nil
}

// OpenGrantEnvelopeV2 authenticates and opens a v2 envelope. Any tampering,
// truncation, wrong binding AAD, or non-v2/downgraded envelope is rejected with
// ErrGrantRecordIntegrity.
func OpenGrantEnvelopeV2(key []byte, clusterID, grantID string, envelope []byte) ([]byte, error) {
	if err := validateGrantRecordIdentifiers(clusterID, grantID); err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(envelope, []byte(grantEnvelopeMagic)) {
		return nil, fmt.Errorf("%w: unsupported or downgraded grant envelope", ErrGrantRecordIntegrity)
	}
	sealed := envelope[len(grantEnvelopeMagic):]
	if len(sealed) == 0 {
		return nil, fmt.Errorf("%w: truncated grant envelope", ErrGrantRecordIntegrity)
	}
	aead, err := newGrantAEAD(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return nil, fmt.Errorf("%w: truncated grant envelope", ErrGrantRecordIntegrity)
	}
	plain, err := aead.Open(nil, nil, sealed, GrantEnvelopeAAD(clusterID, grantID))
	if err != nil {
		return nil, fmt.Errorf("%w: envelope authentication failed", ErrGrantRecordIntegrity)
	}
	if len(plain) == 0 {
		return nil, fmt.Errorf("%w: empty grant plaintext", ErrGrantRecordIntegrity)
	}
	return plain, nil
}

type grantStoreConfig struct {
	requireDedicatedGrantKey bool
	legacyFallback           []byte
	keyPrefix                string
}

// GrantStoreOption customizes SecretGrantStore and RestrictedFilesystemGrantStore.
type GrantStoreOption func(*grantStoreConfig)

// WithRequireDedicatedGrantKey controls whether REST credential fallback is
// permitted. It defaults to true: hardened stores require a dedicated
// high-entropy grant.key and never silently fall back to a token or password.
func WithRequireDedicatedGrantKey(require bool) GrantStoreOption {
	return func(c *grantStoreConfig) { c.requireDedicatedGrantKey = require }
}

// WithLegacyGrantKeyFallback supplies a legacy credential for compatibility
// only when WithRequireDedicatedGrantKey(false) is also set. It is ignored
// when a dedicated key is required.
func WithLegacyGrantKeyFallback(secret []byte) GrantStoreOption {
	return func(c *grantStoreConfig) { c.legacyFallback = append([]byte(nil), secret...) }
}

// WithSecretKeyPrefix sets the backend key prefix used by SecretGrantStore.
func WithSecretKeyPrefix(prefix string) GrantStoreOption {
	return func(c *grantStoreConfig) { c.keyPrefix = prefix }
}

func defaultGrantStoreConfig() grantStoreConfig {
	return grantStoreConfig{
		requireDedicatedGrantKey: true,
		keyPrefix:                "qumulo-cosi/grants/",
	}
}

func resolveGrantStoreKey(provider GrantKeyProvider, cfg grantStoreConfig, clusterID string) ([]byte, error) {
	if provider != nil {
		key, err := provider.GrantKey()
		if err != nil {
			if errors.Is(err, ErrGrantKeyInvalid) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %w", ErrGrantKeyInvalid, err)
		}
		if len(key) > 0 {
			if err := ValidateDedicatedGrantKey(key); err != nil {
				return nil, err
			}
			return append([]byte(nil), key...), nil
		}
	}
	if cfg.requireDedicatedGrantKey {
		return nil, fmt.Errorf("%w: a dedicated grant.key of at least %d high-entropy bytes is required; refusing REST credential fallback", ErrGrantKeyInvalid, minDedicatedGrantKeyBytes)
	}
	if len(cfg.legacyFallback) > 0 {
		material := make([]byte, 0, len("qumulo-cosi/grant-store/v2\x00")+len(clusterID)+1+len(cfg.legacyFallback))
		material = append(material, "qumulo-cosi/grant-store/v2\x00"...)
		material = append(material, clusterID...)
		material = append(material, 0)
		material = append(material, cfg.legacyFallback...)
		sum := sha256.Sum256(material)
		derived := sum[:]
		if err := ValidateDedicatedGrantKey(derived); err != nil {
			return nil, err
		}
		return append([]byte(nil), derived...), nil
	}
	return nil, fmt.Errorf("%w: no grant key material configured", ErrGrantKeyInvalid)
}

// GrantRecordStore is the persistence boundary for encrypted grant records.
// Records are keyed by grantID within a cluster-bound store; the sealed
// envelope additionally authenticates clusterID and grantID.
//
// SaveGrantRecord is a compare-and-swap write: expectedRevision == 0 means
// create-only, while a non-zero expectedRevision must match the revision
// returned by the latest LoadGrantRecord.
type GrantRecordStore interface {
	LoadGrantRecord(ctx context.Context, grantID string) ([]byte, uint64, error)
	SaveGrantRecord(ctx context.Context, grantID string, data []byte, expectedRevision uint64) (uint64, error)
	DeleteGrantRecord(ctx context.Context, grantID string, expectedRevision uint64) error
}

// SecretBackend models a KV/Kubernetes-Secret-style backend with revision CAS.
// PutSecret with expectedRevision == 0 is create-only; a non-zero expected
// revision must match the current revision or ErrRevisionConflict is returned.
type SecretBackend interface {
	GetSecret(ctx context.Context, key string) (data []byte, revision uint64, err error)
	PutSecret(ctx context.Context, key string, data []byte, expectedRevision uint64) (revision uint64, err error)
	DeleteSecret(ctx context.Context, key string, expectedRevision uint64) error
}

type memorySecretEntry struct {
	data     []byte
	revision uint64
}

// MemorySecretBackend is an in-memory CAS implementation of SecretBackend for
// tests and lightweight deployments. It is safe for concurrent use.
type MemorySecretBackend struct {
	mu           sync.Mutex
	secrets      map[string]memorySecretEntry
	nextRevision uint64
}

// NewMemorySecretBackend returns an empty CAS secret backend.
func NewMemorySecretBackend() *MemorySecretBackend {
	return &MemorySecretBackend{secrets: make(map[string]memorySecretEntry)}
}

func checkBackendContext(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}

func validBackendKey(key string) error {
	if key == "" {
		return errors.New("secret backend key is empty")
	}
	return nil
}

func (b *MemorySecretBackend) GetSecret(ctx context.Context, key string) ([]byte, uint64, error) {
	if err := checkBackendContext(ctx); err != nil {
		return nil, 0, err
	}
	if err := validBackendKey(key); err != nil {
		return nil, 0, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	entry, ok := b.secrets[key]
	if !ok {
		return nil, 0, ErrSecretNotFound
	}
	return append([]byte(nil), entry.data...), entry.revision, nil
}

func (b *MemorySecretBackend) PutSecret(ctx context.Context, key string, data []byte, expectedRevision uint64) (uint64, error) {
	if err := checkBackendContext(ctx); err != nil {
		return 0, err
	}
	if err := validBackendKey(key); err != nil {
		return 0, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	current, exists := b.secrets[key]
	if expectedRevision == 0 {
		if exists {
			return 0, fmt.Errorf("%w: secret already exists at revision %d", ErrRevisionConflict, current.revision)
		}
	} else {
		if !exists {
			return 0, fmt.Errorf("%w: secret absent for update at revision %d", ErrSecretNotFound, expectedRevision)
		}
		if current.revision != expectedRevision {
			return 0, fmt.Errorf("%w: have revision %d, want %d", ErrRevisionConflict, current.revision, expectedRevision)
		}
	}
	b.nextRevision++
	b.secrets[key] = memorySecretEntry{data: append([]byte(nil), data...), revision: b.nextRevision}
	return b.nextRevision, nil
}

func (b *MemorySecretBackend) DeleteSecret(ctx context.Context, key string, expectedRevision uint64) error {
	if err := checkBackendContext(ctx); err != nil {
		return err
	}
	if err := validBackendKey(key); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	current, exists := b.secrets[key]
	if !exists {
		return ErrSecretNotFound
	}
	if expectedRevision != 0 && current.revision != expectedRevision {
		return fmt.Errorf("%w: have revision %d, want %d", ErrRevisionConflict, current.revision, expectedRevision)
	}
	delete(b.secrets, key)
	return nil
}

// SecretGrantStore stores v2-sealed grant records entirely off the shared
// Qumulo filesystem via a pluggable SecretBackend.
type SecretGrantStore struct {
	backend     SecretBackend
	clusterID   string
	keyProvider GrantKeyProvider
	cfg         grantStoreConfig
}

// NewSecretGrantStore constructs an off-filesystem grant store. The key
// provider is validated immediately; a missing/invalid dedicated key fails
// construction.
func NewSecretGrantStore(backend SecretBackend, clusterID string, keyProvider GrantKeyProvider, opts ...GrantStoreOption) (*SecretGrantStore, error) {
	if backend == nil {
		return nil, errors.New("secret grant store requires a SecretBackend")
	}
	if err := validateGrantRecordIdentifiers(clusterID, "placeholder"); err != nil {
		return nil, err
	}
	cfg := defaultGrantStoreConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if _, err := resolveGrantStoreKey(keyProvider, cfg, clusterID); err != nil {
		return nil, err
	}
	return &SecretGrantStore{
		backend:     backend,
		clusterID:   clusterID,
		keyProvider: keyProvider,
		cfg:         cfg,
	}, nil
}

func (s *SecretGrantStore) backendKey(grantID string) string {
	sum := sha256.Sum256([]byte(s.clusterID + "\x00" + grantID))
	return s.cfg.keyPrefix + hex.EncodeToString(sum[:])
}

func (s *SecretGrantStore) grantKey() ([]byte, error) {
	return resolveGrantStoreKey(s.keyProvider, s.cfg, s.clusterID)
}

func (s *SecretGrantStore) LoadGrantRecord(ctx context.Context, grantID string) ([]byte, uint64, error) {
	if s == nil {
		return nil, 0, errors.New("nil secret grant store")
	}
	if err := validateGrantRecordIdentifiers(s.clusterID, grantID); err != nil {
		return nil, 0, err
	}
	sealed, revision, err := s.backend.GetSecret(ctx, s.backendKey(grantID))
	if err != nil {
		if errors.Is(err, ErrSecretNotFound) || errors.Is(err, ErrGrantRecordNotFound) {
			return nil, 0, ErrGrantRecordNotFound
		}
		return nil, 0, err
	}
	key, err := s.grantKey()
	if err != nil {
		return nil, 0, err
	}
	plain, err := OpenGrantEnvelopeV2(key, s.clusterID, grantID, sealed)
	if err != nil {
		return nil, 0, err
	}
	return plain, revision, nil
}

func (s *SecretGrantStore) SaveGrantRecord(ctx context.Context, grantID string, data []byte, expectedRevision uint64) (uint64, error) {
	if s == nil {
		return 0, errors.New("nil secret grant store")
	}
	if err := validateGrantRecordIdentifiers(s.clusterID, grantID); err != nil {
		return 0, err
	}
	if len(data) == 0 {
		return 0, fmt.Errorf("%w: empty grant record", ErrGrantRecordIntegrity)
	}
	key, err := s.grantKey()
	if err != nil {
		return 0, err
	}
	sealed, err := SealGrantEnvelopeV2(key, s.clusterID, grantID, data)
	if err != nil {
		return 0, err
	}
	revision, err := s.backend.PutSecret(ctx, s.backendKey(grantID), sealed, expectedRevision)
	if err != nil {
		if errors.Is(err, ErrRevisionConflict) || errors.Is(err, ErrSecretConflict) {
			return 0, err
		}
		if errors.Is(err, ErrSecretNotFound) || errors.Is(err, ErrGrantRecordNotFound) {
			return 0, fmt.Errorf("%w: %v", ErrRevisionConflict, err)
		}
		return 0, err
	}
	return revision, nil
}

func (s *SecretGrantStore) DeleteGrantRecord(ctx context.Context, grantID string, expectedRevision uint64) error {
	if s == nil {
		return errors.New("nil secret grant store")
	}
	if err := validateGrantRecordIdentifiers(s.clusterID, grantID); err != nil {
		return err
	}
	err := s.backend.DeleteSecret(ctx, s.backendKey(grantID), expectedRevision)
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrSecretNotFound) || errors.Is(err, ErrGrantRecordNotFound) {
		return nil
	}
	return err
}

// Convenience aliases mirroring the qumulo connection's grant record names.
func (s *SecretGrantStore) GetGrantRecord(ctx context.Context, grantID string) ([]byte, uint64, error) {
	return s.LoadGrantRecord(ctx, grantID)
}

func (s *SecretGrantStore) PutGrantRecord(ctx context.Context, grantID string, data []byte, expectedRevision uint64) (uint64, error) {
	return s.SaveGrantRecord(ctx, grantID, data, expectedRevision)
}

// RestrictedFilesystemGrantStore is a hardened local-filesystem fallback. It
// is not the shared Qumulo data filesystem: the root directory must be mode
// 0700 and every record file mode 0600 (no group/other bits anywhere).
type RestrictedFilesystemGrantStore struct {
	root        string
	clusterID   string
	keyProvider GrantKeyProvider
	cfg         grantStoreConfig
	mu          sync.Mutex
}

// NewRestrictedFilesystemGrantStore constructs a hardened filesystem store.
// It validates the dedicated grant.key immediately but an existing root
// directory is validated on each read/write, failing closed if permissive.
func NewRestrictedFilesystemGrantStore(rootDir, clusterID string, keyProvider GrantKeyProvider, opts ...GrantStoreOption) (*RestrictedFilesystemGrantStore, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, errors.New("restricted grant store requires a root directory")
	}
	if err := validateGrantRecordIdentifiers(clusterID, "placeholder"); err != nil {
		return nil, err
	}
	cfg := defaultGrantStoreConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if _, err := resolveGrantStoreKey(keyProvider, cfg, clusterID); err != nil {
		return nil, err
	}
	return &RestrictedFilesystemGrantStore{
		root:        filepath.Clean(rootDir),
		clusterID:   clusterID,
		keyProvider: keyProvider,
		cfg:         cfg,
	}, nil
}

func (s *RestrictedFilesystemGrantStore) grantKey() ([]byte, error) {
	return resolveGrantStoreKey(s.keyProvider, s.cfg, s.clusterID)
}

func (s *RestrictedFilesystemGrantStore) recordPath(grantID string) (string, error) {
	if err := validateGrantRecordIdentifiers(s.clusterID, grantID); err != nil {
		return "", err
	}
	if grantID == "." || grantID == ".." || strings.ContainsAny(grantID, `/\`) {
		return "", fmt.Errorf("%w: grant ID is not a safe filename", ErrGrantRecordIntegrity)
	}
	return filepath.Join(s.root, grantID+".grant.v2"), nil
}

func checkRestrictedDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return err
		}
		return fmt.Errorf("%w: stat grant directory: %v", ErrGrantPermissions, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: grant directory is not a real directory", ErrGrantPermissions)
	}
	if info.Mode().Perm() != grantDirMode {
		return fmt.Errorf("%w: grant directory mode %04o, want %04o", ErrGrantPermissions, info.Mode().Perm(), grantDirMode)
	}
	return nil
}

func checkRestrictedFile(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: grant record is not a regular file", ErrGrantPermissions)
	}
	if info.Mode().Perm() != grantFileMode {
		return nil, fmt.Errorf("%w: grant record mode %04o, want %04o", ErrGrantPermissions, info.Mode().Perm(), grantFileMode)
	}
	return info, nil
}

type restrictedGrantPayload struct {
	Revision uint64 `json:"revision"`
	Data     []byte `json:"data"`
}

func (s *RestrictedFilesystemGrantStore) readRecordLocked(path, grantID string, key []byte) ([]byte, uint64, error) {
	if _, err := checkRestrictedFile(path); err != nil {
		if os.IsNotExist(err) {
			return nil, 0, ErrGrantRecordNotFound
		}
		if errors.Is(err, ErrGrantPermissions) {
			return nil, 0, err
		}
		return nil, 0, fmt.Errorf("%w: inspect grant record: %v", ErrGrantPermissions, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: open grant record: %v", ErrGrantPermissions, err)
	}
	defer f.Close()
	// Re-check the opened descriptor's mode to narrow the lstat/open race.
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != grantFileMode {
		if err != nil {
			return nil, 0, fmt.Errorf("%w: stat opened grant record: %v", ErrGrantPermissions, err)
		}
		return nil, 0, fmt.Errorf("%w: grant record mode %04o, want %04o", ErrGrantPermissions, info.Mode().Perm(), grantFileMode)
	}
	var raw bytes.Buffer
	if _, err := raw.ReadFrom(f); err != nil {
		return nil, 0, fmt.Errorf("%w: read grant record: %v", ErrGrantPermissions, err)
	}
	if raw.Len() == 0 {
		return nil, 0, fmt.Errorf("%w: empty grant record", ErrGrantRecordIntegrity)
	}
	plain, err := OpenGrantEnvelopeV2(key, s.clusterID, grantID, raw.Bytes())
	if err != nil {
		return nil, 0, err
	}
	var payload restrictedGrantPayload
	if err := json.Unmarshal(plain, &payload); err != nil || payload.Revision == 0 || len(payload.Data) == 0 {
		return nil, 0, fmt.Errorf("%w: malformed stored grant payload", ErrGrantRecordIntegrity)
	}
	return append([]byte(nil), payload.Data...), payload.Revision, nil
}

func (s *RestrictedFilesystemGrantStore) ensureDirForWrite() error {
	info, err := os.Lstat(s.root)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("%w: stat grant directory: %v", ErrGrantPermissions, err)
		}
		if err := os.MkdirAll(s.root, grantDirMode); err != nil {
			return fmt.Errorf("create grant directory: %w", err)
		}
		// MkdirAll is affected by umask; enforce the exact restrictive mode.
		if err := os.Chmod(s.root, grantDirMode); err != nil {
			return fmt.Errorf("chmod grant directory: %w", err)
		}
		info, err = os.Lstat(s.root)
		if err != nil {
			return fmt.Errorf("stat created grant directory: %w", err)
		}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: grant directory is not a real directory", ErrGrantPermissions)
	}
	if info.Mode().Perm() != grantDirMode {
		return fmt.Errorf("%w: grant directory mode %04o, want %04o", ErrGrantPermissions, info.Mode().Perm(), grantDirMode)
	}
	return nil
}

func atomicWriteRestrictedFile(dir, target string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".grant-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary grant record: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(grantFileMode); err != nil {
		cleanup()
		return fmt.Errorf("chmod temporary grant record: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temporary grant record: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temporary grant record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temporary grant record: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("replace grant record: %w", err)
	}
	if _, err := checkRestrictedFile(target); err != nil {
		return err
	}
	return nil
}

func (s *RestrictedFilesystemGrantStore) LoadGrantRecord(ctx context.Context, grantID string) ([]byte, uint64, error) {
	if s == nil {
		return nil, 0, errors.New("nil restricted filesystem grant store")
	}
	if err := checkBackendContext(ctx); err != nil {
		return nil, 0, err
	}
	path, err := s.recordPath(grantID)
	if err != nil {
		return nil, 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := checkRestrictedDir(s.root); err != nil {
		if os.IsNotExist(err) {
			return nil, 0, ErrGrantRecordNotFound
		}
		if errors.Is(err, ErrGrantPermissions) {
			return nil, 0, err
		}
		return nil, 0, err
	}
	key, err := s.grantKey()
	if err != nil {
		return nil, 0, err
	}
	return s.readRecordLocked(path, grantID, key)
}

func (s *RestrictedFilesystemGrantStore) SaveGrantRecord(ctx context.Context, grantID string, data []byte, expectedRevision uint64) (uint64, error) {
	if s == nil {
		return 0, errors.New("nil restricted filesystem grant store")
	}
	if err := checkBackendContext(ctx); err != nil {
		return 0, err
	}
	if len(data) == 0 {
		return 0, fmt.Errorf("%w: empty grant record", ErrGrantRecordIntegrity)
	}
	path, err := s.recordPath(grantID)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureDirForWrite(); err != nil {
		return 0, err
	}
	key, err := s.grantKey()
	if err != nil {
		return 0, err
	}
	var currentRevision uint64
	_, revision, loadErr := s.readRecordLocked(path, grantID, key)
	switch {
	case loadErr == nil:
		currentRevision = revision
	case errors.Is(loadErr, ErrGrantRecordNotFound):
		currentRevision = 0
	default:
		// Never overwrite an unreadable, corrupt, or permissive record.
		return 0, loadErr
	}
	if expectedRevision == 0 {
		if currentRevision != 0 {
			return 0, fmt.Errorf("%w: grant record already exists at revision %d", ErrRevisionConflict, currentRevision)
		}
	} else {
		if currentRevision == 0 {
			return 0, fmt.Errorf("%w: grant record absent for update at revision %d", ErrRevisionConflict, expectedRevision)
		}
		if currentRevision != expectedRevision {
			return 0, fmt.Errorf("%w: have revision %d, want %d", ErrRevisionConflict, currentRevision, expectedRevision)
		}
	}
	newRevision := currentRevision + 1
	payload, err := json.Marshal(restrictedGrantPayload{
		Revision: newRevision,
		Data:     append([]byte(nil), data...),
	})
	if err != nil {
		return 0, fmt.Errorf("%w: encode grant payload: %v", ErrGrantRecordIntegrity, err)
	}
	sealed, err := SealGrantEnvelopeV2(key, s.clusterID, grantID, payload)
	if err != nil {
		return 0, err
	}
	if err := atomicWriteRestrictedFile(s.root, path, sealed); err != nil {
		return 0, err
	}
	return newRevision, nil
}

func (s *RestrictedFilesystemGrantStore) DeleteGrantRecord(ctx context.Context, grantID string, expectedRevision uint64) error {
	if s == nil {
		return errors.New("nil restricted filesystem grant store")
	}
	if err := checkBackendContext(ctx); err != nil {
		return err
	}
	path, err := s.recordPath(grantID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := checkRestrictedDir(s.root); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		if errors.Is(err, ErrGrantPermissions) {
			return err
		}
		return err
	}
	key, err := s.grantKey()
	if err != nil {
		return err
	}
	_, currentRevision, loadErr := s.readRecordLocked(path, grantID, key)
	if loadErr != nil {
		if errors.Is(loadErr, ErrGrantRecordNotFound) {
			return nil
		}
		return loadErr
	}
	if expectedRevision != 0 && currentRevision != expectedRevision {
		return fmt.Errorf("%w: have revision %d, want %d", ErrRevisionConflict, currentRevision, expectedRevision)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove grant record: %w", err)
	}
	return nil
}

// Convenience aliases mirroring the qumulo connection's grant record names.
func (s *RestrictedFilesystemGrantStore) GetGrantRecord(ctx context.Context, grantID string) ([]byte, uint64, error) {
	return s.LoadGrantRecord(ctx, grantID)
}

func (s *RestrictedFilesystemGrantStore) PutGrantRecord(ctx context.Context, grantID string, data []byte, expectedRevision uint64) (uint64, error) {
	return s.SaveGrantRecord(ctx, grantID, data, expectedRevision)
}

// LegacyGrantReader reads an old filesystem-sealed grant record. The returned
// bytes are verified before migration and never deleted on read failure.
type LegacyGrantReader interface {
	ReadLegacyGrantRecord(ctx context.Context, grantID string) ([]byte, error)
}

// LegacyGrantReaderFunc adapts a function to LegacyGrantReader.
type LegacyGrantReaderFunc func(ctx context.Context, grantID string) ([]byte, error)

func (f LegacyGrantReaderFunc) ReadLegacyGrantRecord(ctx context.Context, grantID string) ([]byte, error) {
	if f == nil {
		return nil, errors.New("nil legacy grant reader")
	}
	return f(ctx, grantID)
}

// LegacyGrantCleaner removes a legacy record only after migration has been
// written and verified in the target store.
type LegacyGrantCleaner interface {
	DeleteLegacyGrantRecord(ctx context.Context, grantID string) error
}

// LegacyGrantCleanerFunc adapts a function to LegacyGrantCleaner.
type LegacyGrantCleanerFunc func(ctx context.Context, grantID string) error

func (f LegacyGrantCleanerFunc) DeleteLegacyGrantRecord(ctx context.Context, grantID string) error {
	if f == nil {
		return nil
	}
	return f(ctx, grantID)
}

// MigrateGrantRecord moves a legacy grant record into targetStore with
// verify-before-delete semantics:
//
//  1. Read the legacy record.
//  2. Write it to the target store (or accept an already identical record).
//  3. Read the target back and compare the bytes exactly.
//  4. Only after verification succeeds, invoke the legacy cleaner.
//
// Any failure before step 4 leaves the legacy record intact so the migration
// can be retried safely.
func MigrateGrantRecord(ctx context.Context, grantID string, legacyReader LegacyGrantReader, targetStore GrantRecordStore, legacyCleaner LegacyGrantCleaner) error {
	if grantID == "" {
		return fmt.Errorf("%w: grant ID is required for migration", ErrGrantRecordIntegrity)
	}
	if legacyReader == nil {
		return errors.New("migration requires a legacy grant reader")
	}
	if targetStore == nil {
		return errors.New("migration requires a target grant store")
	}
	if err := checkBackendContext(ctx); err != nil {
		return err
	}
	legacy, err := legacyReader.ReadLegacyGrantRecord(ctx, grantID)
	if err != nil {
		return fmt.Errorf("read legacy grant record: %w", err)
	}
	if len(legacy) == 0 {
		return fmt.Errorf("%w: empty legacy grant record", ErrGrantRecordIntegrity)
	}

	write := true
	if existing, _, loadErr := targetStore.LoadGrantRecord(ctx, grantID); loadErr == nil {
		if !bytes.Equal(existing, legacy) {
			return fmt.Errorf("%w: target grant record differs from legacy record", ErrGrantRecordIntegrity)
		}
		write = false
	} else if !errors.Is(loadErr, ErrGrantRecordNotFound) {
		// Unreadable/corrupt target fails closed: never delete legacy.
		return fmt.Errorf("inspect target grant record before migration: %w", loadErr)
	}

	if write {
		if _, err := targetStore.SaveGrantRecord(ctx, grantID, legacy, 0); err != nil {
			if errors.Is(err, ErrRevisionConflict) {
				existing, _, loadErr := targetStore.LoadGrantRecord(ctx, grantID)
				if loadErr != nil {
					return fmt.Errorf("resolve concurrent migration write: %w", loadErr)
				}
				if !bytes.Equal(existing, legacy) {
					return fmt.Errorf("%w: concurrent migration wrote a different grant record", ErrGrantRecordIntegrity)
				}
			} else {
				return fmt.Errorf("write migrated grant record: %w", err)
			}
		}
	}

	verify, _, err := targetStore.LoadGrantRecord(ctx, grantID)
	if err != nil {
		return fmt.Errorf("verify migrated grant record: %w", err)
	}
	if !bytes.Equal(verify, legacy) {
		return fmt.Errorf("%w: migrated grant record failed verification", ErrGrantRecordIntegrity)
	}
	if legacyCleaner != nil {
		if err := legacyCleaner.DeleteLegacyGrantRecord(ctx, grantID); err != nil {
			return fmt.Errorf("delete legacy grant record after verified migration: %w", err)
		}
	}
	return nil
}

// KeyState describes the lifecycle stage of an S3 access key.
type KeyState string

const (
	KeyStateActive   KeyState = "active"
	KeyStateDraining KeyState = "draining"
	KeyStateRevoked  KeyState = "revoked"
)

// KeySlot stores one S3 access key and its lifecycle metadata.
type KeySlot struct {
	AccessKeyID     string    `json:"access_key_id"`
	SecretAccessKey string    `json:"secret_access_key,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	ActivatedAt     time.Time `json:"activated_at"`
	ExpiresAt       time.Time `json:"expires_at,omitempty"`
	State           KeyState  `json:"state"`
}

// GrantRotationRecord is the sealed durable state for two-key overlapping
// rotation of one grant's S3 credentials.
type GrantRotationRecord struct {
	GrantID     string          `json:"grant_id"`
	ClusterID   string          `json:"cluster_id"`
	BucketID    string          `json:"bucket_id,omitempty"`
	Owner       qumulo.Identity `json:"owner"`
	Primary     *KeySlot        `json:"primary,omitempty"`
	Secondary   *KeySlot        `json:"secondary,omitempty"`
	Generation  uint64          `json:"generation"`
	Revision    uint64          `json:"revision"`
	GracePeriod time.Duration   `json:"grace_period"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// S3KeyClient is the Qumulo access-key surface needed by RotationManager.
type S3KeyClient interface {
	CreateAccessKey(ctx context.Context, owner qumulo.Identity) (*qumulo.AccessKey, error)
	DeleteAccessKey(ctx context.Context, accessKeyID string) error
	ListAccessKeys(ctx context.Context, user string) ([]qumulo.AccessKey, error)
}

// ConnectionS3KeyClient adapts a qumulo.Connection to S3KeyClient.
type ConnectionS3KeyClient struct {
	Conn *qumulo.Connection
}

func (c ConnectionS3KeyClient) CreateAccessKey(ctx context.Context, owner qumulo.Identity) (*qumulo.AccessKey, error) {
	if c.Conn == nil {
		return nil, errors.New("nil qumulo connection")
	}
	return c.Conn.CreateAccessKey(ctx, owner)
}

func (c ConnectionS3KeyClient) DeleteAccessKey(ctx context.Context, accessKeyID string) error {
	if c.Conn == nil {
		return errors.New("nil qumulo connection")
	}
	return c.Conn.DeleteAccessKey(ctx, accessKeyID)
}

func (c ConnectionS3KeyClient) ListAccessKeys(ctx context.Context, user string) ([]qumulo.AccessKey, error) {
	if c.Conn == nil {
		return nil, errors.New("nil qumulo connection")
	}
	return c.Conn.ListAccessKeys(ctx, user)
}

// EnsureInitialKeyRequest describes the grant to initialize.
type EnsureInitialKeyRequest struct {
	GrantID     string
	ClusterID   string
	BucketID    string
	Owner       qumulo.Identity
	GracePeriod time.Duration
	Now         time.Time
}

// RotationManager coordinates overlapping two-key S3 credential rotation on
// top of a CAS-capable GrantRecordStore.
type RotationManager struct {
	Store       GrantRecordStore
	Keys        S3KeyClient
	ClusterID   string
	GracePeriod time.Duration

	// ForceReapExpired lets BeginRotation revoke an expired Secondary before
	// minting the next key instead of returning ErrRotationInProgress.
	ForceReapExpired bool
	// Force makes ReapExpiredSecondary reap a Secondary even before its
	// ExpiresAt (and with a zero expiry).
	Force bool
}

// NewRotationManager constructs a RotationManager.
func NewRotationManager(store GrantRecordStore, keys S3KeyClient, clusterID string, gracePeriod time.Duration) *RotationManager {
	return &RotationManager{
		Store:       store,
		Keys:        keys,
		ClusterID:   clusterID,
		GracePeriod: gracePeriod,
	}
}

func (m *RotationManager) validate() error {
	if m == nil {
		return errors.New("nil rotation manager")
	}
	if m.Store == nil {
		return errors.New("rotation manager requires a grant record store")
	}
	if m.Keys == nil {
		return errors.New("rotation manager requires an S3 key client")
	}
	if m.ClusterID == "" {
		return fmt.Errorf("%w: rotation manager requires a cluster ID", ErrGrantRecordIntegrity)
	}
	if strings.IndexByte(m.ClusterID, 0) >= 0 {
		return fmt.Errorf("%w: cluster ID must not contain NUL", ErrGrantRecordIntegrity)
	}
	return nil
}

func identityEmpty(id qumulo.Identity) bool {
	return id.Domain == "" && id.AuthID == "" && id.UID == nil && id.GID == nil && id.SID == "" && id.Name == ""
}

func cloneKeySlot(slot *KeySlot) *KeySlot {
	if slot == nil {
		return nil
	}
	c := *slot
	return &c
}

func cloneRotationRecord(rec *GrantRotationRecord) *GrantRotationRecord {
	if rec == nil {
		return nil
	}
	c := *rec
	c.Primary = cloneKeySlot(rec.Primary)
	c.Secondary = cloneKeySlot(rec.Secondary)
	return &c
}

func (m *RotationManager) validateRotationRecord(grantID string, rec *GrantRotationRecord) error {
	if rec == nil {
		return fmt.Errorf("%w: nil rotation record", ErrGrantRecordIntegrity)
	}
	if rec.GrantID != grantID {
		return fmt.Errorf("%w: stored grant ID does not match requested grant", ErrGrantRecordIntegrity)
	}
	if rec.ClusterID != m.ClusterID {
		return fmt.Errorf("%w: stored cluster ID does not match manager cluster", ErrGrantRecordIntegrity)
	}
	if rec.Primary != nil {
		if rec.Primary.AccessKeyID == "" || rec.Primary.SecretAccessKey == "" {
			return fmt.Errorf("%w: primary key slot is incomplete", ErrGrantRecordIntegrity)
		}
	}
	if rec.Secondary != nil && rec.Secondary.AccessKeyID == "" {
		return fmt.Errorf("%w: secondary key slot is incomplete", ErrGrantRecordIntegrity)
	}
	return nil
}

func (m *RotationManager) decodeRecord(grantID string, data []byte) (*GrantRotationRecord, error) {
	var rec GrantRotationRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("%w: decode rotation record: %v", ErrGrantRecordIntegrity, err)
	}
	if err := m.validateRotationRecord(grantID, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func encodeRotationRecord(rec *GrantRotationRecord) ([]byte, error) {
	if rec == nil {
		return nil, fmt.Errorf("%w: nil rotation record", ErrGrantRecordIntegrity)
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("%w: encode rotation record: %v", ErrGrantRecordIntegrity, err)
	}
	return data, nil
}

func validateCreatedKey(key *qumulo.AccessKey, owner qumulo.Identity) error {
	if key == nil || key.AccessKeyID == "" || key.SecretAccessKey == "" {
		return fmt.Errorf("%w: S3 key creation returned an incomplete key", ErrGrantRecordIntegrity)
	}
	if owner.AuthID != "" && key.Owner.AuthID != "" && key.Owner.AuthID != owner.AuthID {
		return fmt.Errorf("%w: S3 key creation returned a key for a different owner", ErrGrantRecordIntegrity)
	}
	if owner.Name != "" && key.Owner.Name != "" && key.Owner.Name != owner.Name {
		return fmt.Errorf("%w: S3 key creation returned a key for a different owner", ErrGrantRecordIntegrity)
	}
	return nil
}

func isAccessKeyNotFound(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrAccessKeyNotFound) || errors.Is(err, ErrGrantRecordNotFound) {
		return true
	}
	if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
		return true
	}
	return false
}

func (m *RotationManager) deleteKeyIdempotent(ctx context.Context, accessKeyID string) error {
	if accessKeyID == "" {
		return nil
	}
	cctx, cancel := accessKeyCleanupContext(ctx)
	defer cancel()
	err := m.Keys.DeleteAccessKey(cctx, accessKeyID)
	if err == nil || isAccessKeyNotFound(err) {
		return nil
	}
	return err
}

// EnsureInitialKey idempotently creates and seals the initial Primary key when
// no grant record exists. If a Primary is already present it is replayed
// without minting another key. If a concurrent writer wins the create CAS,
// this call rolls back the key it minted and returns the winning record.
func (m *RotationManager) EnsureInitialKey(ctx context.Context, req EnsureInitialKeyRequest) (*GrantRotationRecord, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	if err := validateGrantRecordIdentifiers(m.ClusterID, req.GrantID); err != nil {
		return nil, err
	}
	if req.ClusterID != "" && req.ClusterID != m.ClusterID {
		return nil, fmt.Errorf("%w: request cluster ID does not match manager", ErrGrantRecordIntegrity)
	}
	if identityEmpty(req.Owner) {
		return nil, fmt.Errorf("%w: grant owner identity is required", ErrGrantRecordIntegrity)
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	grace := req.GracePeriod
	if grace <= 0 {
		grace = m.GracePeriod
	}
	if grace <= 0 {
		grace = DefaultRotationGracePeriod
	}

	data, storeRevision, err := m.Store.LoadGrantRecord(ctx, req.GrantID)
	if err == nil {
		existing, err := m.decodeRecord(req.GrantID, data)
		if err != nil {
			return nil, err
		}
		if existing.Primary != nil {
			return existing, nil
		}
		return m.createInitialKey(ctx, req, existing, storeRevision, now, grace)
	}
	if !errors.Is(err, ErrGrantRecordNotFound) {
		return nil, err
	}
	return m.createInitialKey(ctx, req, nil, 0, now, grace)
}

func (m *RotationManager) createInitialKey(ctx context.Context, req EnsureInitialKeyRequest, existing *GrantRotationRecord, expectedRevision uint64, now time.Time, grace time.Duration) (*GrantRotationRecord, error) {
	key, err := m.Keys.CreateAccessKey(ctx, req.Owner)
	if err != nil {
		return nil, fmt.Errorf("create initial access key: %w", err)
	}
	if err := validateCreatedKey(key, req.Owner); err != nil {
		rollbackErr := m.deleteKeyIdempotent(ctx, keyID(key))
		if rollbackErr != nil {
			return nil, errors.Join(err, fmt.Errorf("rollback incomplete access key %s: %w", keyID(key), rollbackErr))
		}
		return nil, err
	}
	slot := &KeySlot{
		AccessKeyID:     key.AccessKeyID,
		SecretAccessKey: key.SecretAccessKey,
		CreatedAt:       now,
		ActivatedAt:     now,
		State:           KeyStateActive,
	}
	var rec GrantRotationRecord
	if existing != nil {
		rec = *cloneRotationRecord(existing)
		rec.Primary = slot
		rec.Revision++
		rec.UpdatedAt = now
		if rec.GracePeriod <= 0 {
			rec.GracePeriod = grace
		}
		if rec.BucketID == "" {
			rec.BucketID = req.BucketID
		}
		if identityEmpty(rec.Owner) {
			rec.Owner = req.Owner
		}
		if rec.Generation == 0 {
			rec.Generation = 1
		}
	} else {
		rec = GrantRotationRecord{
			GrantID:     req.GrantID,
			ClusterID:   m.ClusterID,
			BucketID:    req.BucketID,
			Owner:       req.Owner,
			Primary:     slot,
			Generation:  1,
			Revision:    1,
			GracePeriod: grace,
			UpdatedAt:   now,
		}
	}
	payload, err := encodeRotationRecord(&rec)
	if err != nil {
		rollbackErr := m.deleteKeyIdempotent(ctx, key.AccessKeyID)
		if rollbackErr != nil {
			return nil, errors.Join(err, fmt.Errorf("rollback newly minted key %s: %w", key.AccessKeyID, rollbackErr))
		}
		return nil, err
	}
	if _, err := m.Store.SaveGrantRecord(ctx, req.GrantID, payload, expectedRevision); err != nil {
		rollbackErr := m.deleteKeyIdempotent(ctx, key.AccessKeyID)
		if errors.Is(err, ErrRevisionConflict) && rollbackErr == nil {
			// A concurrent initializer won; replay its Primary without
			// leaking our freshly minted key.
			if winnerData, _, loadErr := m.Store.LoadGrantRecord(ctx, req.GrantID); loadErr == nil {
				if winner, decodeErr := m.decodeRecord(req.GrantID, winnerData); decodeErr == nil && winner.Primary != nil {
					return winner, nil
				}
			}
		}
		if rollbackErr != nil {
			return nil, errors.Join(
				fmt.Errorf("persist initial grant record: %w", err),
				fmt.Errorf("rollback newly minted key %s: %w", key.AccessKeyID, rollbackErr),
			)
		}
		return nil, fmt.Errorf("persist initial grant record: %w", err)
	}
	return &rec, nil
}

func keyID(key *qumulo.AccessKey) string {
	if key == nil {
		return ""
	}
	return key.AccessKeyID
}

// BeginRotation mints a new S3 key, demotes the primary to a draining
// Secondary with ExpiresAt = now + GracePeriod, and CAS-persists the new
// record. If persistence fails (including a CAS conflict), the newly minted
// key is revoked immediately so no orphan active key can leak.
func (m *RotationManager) BeginRotation(ctx context.Context, grantID string, now time.Time) (*GrantRotationRecord, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	if err := validateGrantRecordIdentifiers(m.ClusterID, grantID); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	data, storeRevision, err := m.Store.LoadGrantRecord(ctx, grantID)
	if err != nil {
		if errors.Is(err, ErrGrantRecordNotFound) {
			return nil, fmt.Errorf("%w: grant %s", ErrGrantRecordNotFound, grantID)
		}
		return nil, err
	}
	rec, err := m.decodeRecord(grantID, data)
	if err != nil {
		return nil, err
	}
	if rec.Primary == nil {
		return nil, fmt.Errorf("%w: grant has no active primary key", ErrGrantRecordIntegrity)
	}
	if rec.Secondary != nil && rec.Secondary.State != KeyStateRevoked {
		secondary := rec.Secondary
		expired := !secondary.ExpiresAt.IsZero() && !now.Before(secondary.ExpiresAt)
		if !expired {
			return cloneRotationRecord(rec), fmt.Errorf("%w: secondary key is still within its grace window (expires %s)", ErrRotationInProgress, secondary.ExpiresAt.UTC().Format(time.RFC3339))
		}
		if !m.ForceReapExpired {
			return cloneRotationRecord(rec), fmt.Errorf("%w: expired secondary key must be reaped before starting another rotation", ErrRotationInProgress)
		}
		if secondary.AccessKeyID != "" {
			if err := m.Keys.DeleteAccessKey(ctx, secondary.AccessKeyID); err != nil && !isAccessKeyNotFound(err) {
				// Fail closed: keep the secondary in the record so a later
				// reconcile retries revocation.
				return cloneRotationRecord(rec), fmt.Errorf("revoke expired secondary key %s: %w", secondary.AccessKeyID, err)
			}
		}
	}
	grace := rec.GracePeriod
	if grace <= 0 {
		grace = m.GracePeriod
	}
	if grace <= 0 {
		grace = DefaultRotationGracePeriod
	}

	newKey, err := m.Keys.CreateAccessKey(ctx, rec.Owner)
	if err != nil {
		return nil, fmt.Errorf("create rotated access key: %w", err)
	}
	if err := validateCreatedKey(newKey, rec.Owner); err != nil {
		rollbackErr := m.deleteKeyIdempotent(ctx, keyID(newKey))
		if rollbackErr != nil {
			return nil, errors.Join(err, fmt.Errorf("rollback incomplete access key %s: %w", keyID(newKey), rollbackErr))
		}
		return nil, err
	}

	oldPrimary := cloneKeySlot(rec.Primary)
	oldPrimary.State = KeyStateDraining
	oldPrimary.ExpiresAt = now.Add(grace)
	updated := cloneRotationRecord(rec)
	updated.Primary = &KeySlot{
		AccessKeyID:     newKey.AccessKeyID,
		SecretAccessKey: newKey.SecretAccessKey,
		CreatedAt:       now,
		ActivatedAt:     now,
		State:           KeyStateActive,
	}
	updated.Secondary = oldPrimary
	updated.Generation++
	updated.Revision++
	updated.GracePeriod = grace
	updated.UpdatedAt = now

	payload, err := encodeRotationRecord(updated)
	if err != nil {
		rollbackErr := m.deleteKeyIdempotent(ctx, newKey.AccessKeyID)
		if rollbackErr != nil {
			return nil, errors.Join(err, fmt.Errorf("rollback newly minted key %s: %w", newKey.AccessKeyID, rollbackErr))
		}
		return nil, err
	}
	if _, err := m.Store.SaveGrantRecord(ctx, grantID, payload, storeRevision); err != nil {
		rollbackErr := m.deleteKeyIdempotent(ctx, newKey.AccessKeyID)
		if rollbackErr != nil {
			return nil, errors.Join(
				fmt.Errorf("persist rotated grant record: %w", err),
				fmt.Errorf("rollback newly minted key %s: %w", newKey.AccessKeyID, rollbackErr),
			)
		}
		return nil, fmt.Errorf("persist rotated grant record: %w", err)
	}
	return updated, nil
}

// ReapExpiredSecondary revokes the draining Secondary once now >= ExpiresAt
// (or manager Force is set) and CAS-clears it from the record. If Qumulo
// returns a non-NotFound error the Secondary remains in the record (fail
// closed) so revocation is retried later.
func (m *RotationManager) ReapExpiredSecondary(ctx context.Context, grantID string, now time.Time) (*GrantRotationRecord, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	if err := validateGrantRecordIdentifiers(m.ClusterID, grantID); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	data, storeRevision, err := m.Store.LoadGrantRecord(ctx, grantID)
	if err != nil {
		if errors.Is(err, ErrGrantRecordNotFound) {
			return nil, fmt.Errorf("%w: grant %s", ErrGrantRecordNotFound, grantID)
		}
		return nil, err
	}
	rec, err := m.decodeRecord(grantID, data)
	if err != nil {
		return nil, err
	}
	if rec.Secondary == nil {
		return cloneRotationRecord(rec), nil
	}
	secondary := rec.Secondary
	expired := m.Force || (!secondary.ExpiresAt.IsZero() && !now.Before(secondary.ExpiresAt))
	if !expired {
		return cloneRotationRecord(rec), nil
	}
	if secondary.State != KeyStateRevoked && secondary.AccessKeyID != "" {
		if err := m.Keys.DeleteAccessKey(ctx, secondary.AccessKeyID); err != nil && !isAccessKeyNotFound(err) {
			// Fail closed: leave Secondary in the record for a later retry.
			return cloneRotationRecord(rec), fmt.Errorf("revoke expired secondary key %s: %w", secondary.AccessKeyID, err)
		}
	}
	updated := cloneRotationRecord(rec)
	updated.Secondary = nil
	updated.Revision++
	updated.UpdatedAt = now
	payload, err := encodeRotationRecord(updated)
	if err != nil {
		return nil, err
	}
	if _, err := m.Store.SaveGrantRecord(ctx, grantID, payload, storeRevision); err != nil {
		// The Qumulo key is already gone; the stale Secondary remains in the
		// durable record and a subsequent reap treats NotFound as idempotent.
		return nil, fmt.Errorf("persist reaped grant record: %w", err)
	}
	return updated, nil
}

// RevokeAll revokes both Primary and Secondary keys (treating NotFound as
// already revoked and continuing) and deletes the grant record only after both
// keys are confirmed revoked. Any ambiguous error prevents record deletion.
func (m *RotationManager) RevokeAll(ctx context.Context, grantID string) error {
	if err := m.validate(); err != nil {
		return err
	}
	if err := validateGrantRecordIdentifiers(m.ClusterID, grantID); err != nil {
		return err
	}
	data, storeRevision, err := m.Store.LoadGrantRecord(ctx, grantID)
	if err != nil {
		if errors.Is(err, ErrGrantRecordNotFound) {
			return nil
		}
		return err
	}
	rec, err := m.decodeRecord(grantID, data)
	if err != nil {
		return err
	}
	seen := make(map[string]struct{}, 2)
	var errs []error
	for _, slot := range []*KeySlot{rec.Primary, rec.Secondary} {
		if slot == nil || slot.AccessKeyID == "" {
			continue
		}
		if _, dup := seen[slot.AccessKeyID]; dup {
			continue
		}
		seen[slot.AccessKeyID] = struct{}{}
		if err := m.Keys.DeleteAccessKey(ctx, slot.AccessKeyID); err != nil && !isAccessKeyNotFound(err) {
			errs = append(errs, fmt.Errorf("revoke access key %s: %w", slot.AccessKeyID, err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if err := m.Store.DeleteGrantRecord(ctx, grantID, storeRevision); err != nil {
		if errors.Is(err, ErrGrantRecordNotFound) {
			return nil
		}
		return fmt.Errorf("delete revoked grant record: %w", err)
	}
	return nil
}
