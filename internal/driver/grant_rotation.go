package driver

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// Sentinel errors for the hardened grant store and credential rotation
// manager. The integrity and key errors deliberately wrap qumulo.ErrGrantRecord
// so callers and error mapping treat them as unrecoverable persistence errors.
var (
	ErrGrantRecordIntegrity   = fmt.Errorf("%w: grant record integrity check failed", qumulo.ErrGrantRecord)
	ErrGrantKeyInvalid        = fmt.Errorf("%w: dedicated grant.key is missing or invalid", qumulo.ErrGrantRecord)
	ErrGrantPermissions       = fmt.Errorf("%w: grant store permissions are too permissive or invalid", qumulo.ErrGrantRecord)
	ErrGrantRecordNotFound    = errors.New("grant record not found")
	ErrRevisionConflict       = fmt.Errorf("%w: grant record revision conflict", qumulo.ErrConcurrentModification)
	ErrRotationInProgress     = errors.New("credential rotation already in progress")
	ErrAccessKeyNotFound      = errors.New("S3 access key not found")
	ErrGrantRevoking          = errors.New("grant revocation is in progress")
	ErrGrantCleanupPending    = errors.New("grant key cleanup is pending")
	ErrGrantUnauthorized      = errors.New("grant rotation reconciliation is not authorized")
	ErrGrantRotationStateLost = fmt.Errorf("%w: rotation state is missing while owner credentials still exist", ErrGrantRecordIntegrity)
	ErrBindingMismatch        = fmt.Errorf("%w: grant binding does not match", ErrGrantRecordIntegrity)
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

func trustedFileUID(uid uint32) bool {
	euid := uint32(os.Geteuid())
	return uid == euid || uid == 0
}

func openDirNoSymlinks(path string) (int, error) {
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return -1, fmt.Errorf("invalid directory path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return -1, err
	}
	abs = filepath.Clean(abs)
	if !strings.HasPrefix(abs, string(filepath.Separator)) {
		return -1, fmt.Errorf("directory path is not absolute")
	}
	fd, err := syscall.Open(string(filepath.Separator), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, comp := range strings.Split(strings.TrimPrefix(abs, string(filepath.Separator)), string(filepath.Separator)) {
		if comp == "" || comp == "." {
			continue
		}
		if comp == ".." {
			syscall.Close(fd)
			return -1, fmt.Errorf("invalid directory path")
		}
		nfd, err := syscall.Openat(fd, comp, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		syscall.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = nfd
	}
	return fd, nil
}

func statFD(fd int) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	for {
		err := syscall.Fstat(fd, &st)
		if err == syscall.EINTR {
			continue
		}
		return st, err
	}
}

func validateTrustedDirStat(st syscall.Stat_t, exactMode *os.FileMode) error {
	if uint32(st.Mode)&syscall.S_IFMT != syscall.S_IFDIR {
		return fmt.Errorf("%w: grant directory is not a real directory", ErrGrantPermissions)
	}
	if !trustedFileUID(st.Uid) {
		return fmt.Errorf("%w: grant directory has an untrusted owner", ErrGrantPermissions)
	}
	if st.Nlink < 2 {
		return fmt.Errorf("%w: grant directory link count is invalid", ErrGrantPermissions)
	}
	perm := os.FileMode(st.Mode) & os.ModePerm
	if exactMode != nil {
		if perm != *exactMode {
			return fmt.Errorf("%w: grant directory mode %04o, want %04o", ErrGrantPermissions, perm, *exactMode)
		}
		return nil
	}
	otherWrite := perm&0o002 != 0
	groupWrite := perm&0o020 != 0
	if otherWrite && !hasStickyBit(st) {
		return fmt.Errorf("%w: grant directory parent is writable by other", ErrGrantPermissions)
	}
	if groupWrite && !hasStickyBit(st) && st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%w: grant directory parent is writable by an untrusted group", ErrGrantPermissions)
	}
	return nil
}

func validateTrustedFileStat(st syscall.Stat_t, wantMode *os.FileMode, zeroOnly bool) error {
	if uint32(st.Mode)&syscall.S_IFMT != syscall.S_IFREG {
		return fmt.Errorf("%w: grant file is not a regular file", ErrGrantPermissions)
	}
	if !trustedFileUID(st.Uid) {
		return fmt.Errorf("%w: grant file has an untrusted owner", ErrGrantPermissions)
	}
	if st.Nlink != 1 {
		return fmt.Errorf("%w: grant file link count %d, want 1", ErrGrantPermissions, st.Nlink)
	}
	perm := os.FileMode(st.Mode) & os.ModePerm
	if wantMode != nil {
		if perm != *wantMode {
			return fmt.Errorf("%w: grant file mode %04o, want %04o", ErrGrantPermissions, perm, *wantMode)
		}
	} else if zeroOnly && perm&0o077 != 0 {
		return fmt.Errorf("%w: grant file mode %04o exposes group/other permissions", ErrGrantPermissions, perm)
	}
	return nil
}

func readAllFD(fd int) ([]byte, error) {
	var out []byte
	buf := make([]byte, 32*1024)
	for {
		n, err := syscall.Read(fd, buf)
		if err == syscall.EINTR {
			continue
		}
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return out, nil
		}
	}
}

func writeAllFD(fd int, data []byte) error {
	for len(data) > 0 {
		n, err := syscall.Write(fd, data)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// LoadDedicatedGrantKeyFile reads a grant.key file through a verified,
// no-symlink directory descriptor. Every byte is preserved: raw binary key
// material (including trailing CR/LF bytes) is never trimmed or rewritten.
func LoadDedicatedGrantKeyFile(path string) (DedicatedGrantKey, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: empty grant.key path", ErrGrantKeyInvalid)
	}
	if strings.IndexByte(path, 0) >= 0 {
		return nil, fmt.Errorf("%w: invalid grant.key path", ErrGrantKeyInvalid)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve grant.key path: %w", ErrGrantKeyInvalid, err)
	}
	abs = filepath.Clean(abs)
	dir := filepath.Dir(abs)
	base := filepath.Base(abs)
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, `/\`) {
		return nil, fmt.Errorf("%w: invalid grant.key filename", ErrGrantKeyInvalid)
	}
	dirFD, err := openDirNoSymlinks(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: open grant.key directory: %w", ErrGrantKeyInvalid, err)
	}
	defer syscall.Close(dirFD)
	st, err := statFD(dirFD)
	if err != nil {
		return nil, fmt.Errorf("%w: stat grant.key directory: %w", ErrGrantKeyInvalid, err)
	}
	if err := validateTrustedDirStat(st, nil); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGrantKeyInvalid, err)
	}
	fd, err := syscall.Openat(dirFD, base, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open grant.key: %w", ErrGrantKeyInvalid, err)
	}
	defer syscall.Close(fd)
	fst, err := statFD(fd)
	if err != nil {
		return nil, fmt.Errorf("%w: stat grant.key: %w", ErrGrantKeyInvalid, err)
	}
	if uint32(fst.Mode)&syscall.S_IFMT != syscall.S_IFREG {
		return nil, fmt.Errorf("%w: grant.key is not a regular file", ErrGrantKeyInvalid)
	}
	if !trustedFileUID(fst.Uid) {
		return nil, fmt.Errorf("%w: grant.key has an untrusted owner", ErrGrantKeyInvalid)
	}
	if fst.Nlink != 1 {
		return nil, fmt.Errorf("%w: grant.key link count %d, want 1", ErrGrantKeyInvalid, fst.Nlink)
	}
	if perm := os.FileMode(fst.Mode) & os.ModePerm; perm&0o077 != 0 {
		return nil, fmt.Errorf("%w: grant.key mode %04o exposes group/other permissions", ErrGrantKeyInvalid, perm)
	}
	data, err := readAllFD(fd)
	if err != nil {
		return nil, fmt.Errorf("%w: read grant.key: %w", ErrGrantKeyInvalid, err)
	}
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
	previousKeys             [][]byte
	keyPrefix                string
}

// GrantStoreOption customizes SecretGrantStore and RestrictedFilesystemGrantStore.
type GrantStoreOption func(*grantStoreConfig)

// WithRequireDedicatedGrantKey controls whether legacy REST credential
// material may be used for read-only migration. It defaults to true: hardened
// stores require a dedicated high-entropy grant.key and never fall back to a
// token or password. Even when set to false, legacy credentials are read-only
// and can never wrap new records.
func WithRequireDedicatedGrantKey(require bool) GrantStoreOption {
	return func(c *grantStoreConfig) { c.requireDedicatedGrantKey = require }
}

// WithLegacyGrantKeyFallback supplies a legacy credential for authenticated,
// read-only migration only when WithRequireDedicatedGrantKey(false) is also
// set. It is ignored for writes and when a dedicated key is required.
func WithLegacyGrantKeyFallback(secret []byte) GrantStoreOption {
	return func(c *grantStoreConfig) { c.legacyFallback = append([]byte(nil), secret...) }
}

// WithPreviousGrantKeys supplies older dedicated wrapping-key versions so
// existing records remain readable until they are rewrapped and verified.
func WithPreviousGrantKeys(keys ...[]byte) GrantStoreOption {
	return func(c *grantStoreConfig) {
		for _, key := range keys {
			c.previousKeys = append(c.previousKeys, append([]byte(nil), key...))
		}
	}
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

func deriveLegacyGrantKey(secret []byte, clusterID string) ([]byte, error) {
	if len(secret) == 0 {
		return nil, fmt.Errorf("%w: empty legacy grant key fallback", ErrGrantKeyInvalid)
	}
	material := make([]byte, 0, len("qumulo-cosi/grant-store/v2\x00")+len(clusterID)+1+len(secret))
	material = append(material, "qumulo-cosi/grant-store/v2\x00"...)
	material = append(material, clusterID...)
	material = append(material, 0)
	material = append(material, secret...)
	sum := sha256.Sum256(material)
	derived := append([]byte(nil), sum[:]...)
	if err := ValidateDedicatedGrantKey(derived); err != nil {
		return nil, err
	}
	return derived, nil
}

// resolveGrantStoreKey resolves the only key permitted to wrap new records.
// Legacy REST-derived keys are deliberately excluded: they are accepted only
// by resolveGrantStoreReadKeys for read-only migration.
func resolveGrantStoreKey(provider GrantKeyProvider, cfg grantStoreConfig, clusterID string) ([]byte, error) {
	if provider == nil {
		return nil, fmt.Errorf("%w: a dedicated grant.key of at least %d high-entropy bytes is required for writes; legacy REST credentials are read-only", ErrGrantKeyInvalid, minDedicatedGrantKeyBytes)
	}
	key, err := provider.GrantKey()
	if err != nil {
		if errors.Is(err, ErrGrantKeyInvalid) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrGrantKeyInvalid, err)
	}
	if len(key) == 0 {
		return nil, fmt.Errorf("%w: a dedicated grant.key of at least %d high-entropy bytes is required for writes; legacy REST credentials are read-only", ErrGrantKeyInvalid, minDedicatedGrantKeyBytes)
	}
	if err := ValidateDedicatedGrantKey(key); err != nil {
		return nil, err
	}
	return append([]byte(nil), key...), nil
}

func resolveGrantStoreReadKeys(provider GrantKeyProvider, cfg grantStoreConfig, clusterID string) ([][]byte, error) {
	var keys [][]byte
	seen := make(map[string]struct{})
	add := func(key []byte) {
		if len(key) == 0 {
			return
		}
		id := string(key)
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		keys = append(keys, append([]byte(nil), key...))
	}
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
			add(key)
		}
	}
	for _, old := range cfg.previousKeys {
		if err := ValidateDedicatedGrantKey(old); err != nil {
			return nil, err
		}
		add(old)
	}
	if !cfg.requireDedicatedGrantKey && len(cfg.legacyFallback) > 0 {
		derived, err := deriveLegacyGrantKey(cfg.legacyFallback, clusterID)
		if err != nil {
			return nil, err
		}
		add(derived)
	}
	if len(keys) == 0 {
		if cfg.requireDedicatedGrantKey {
			return nil, fmt.Errorf("%w: a dedicated grant.key of at least %d high-entropy bytes is required; refusing REST credential fallback", ErrGrantKeyInvalid, minDedicatedGrantKeyBytes)
		}
		return nil, fmt.Errorf("%w: no grant key material configured", ErrGrantKeyInvalid)
	}
	return keys, nil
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
	if _, err := resolveGrantStoreReadKeys(keyProvider, cfg, clusterID); err != nil {
		return nil, err
	}
	return &SecretGrantStore{
		backend:     backend,
		clusterID:   clusterID,
		keyProvider: keyProvider,
		cfg:         cfg,
	}, nil
}

// GrantClusterID exposes the immutable cluster binding for migration tooling.
func (s *SecretGrantStore) GrantClusterID() string {
	if s == nil {
		return ""
	}
	return s.clusterID
}

func (s *SecretGrantStore) backendKey(grantID string) string {
	sum := sha256.Sum256([]byte(s.clusterID + "\x00" + grantID))
	return s.cfg.keyPrefix + hex.EncodeToString(sum[:])
}

func (s *SecretGrantStore) grantKey() ([]byte, error) {
	return resolveGrantStoreKey(s.keyProvider, s.cfg, s.clusterID)
}

func (s *SecretGrantStore) openWithAnyReadKey(grantID string, sealed []byte) ([]byte, error) {
	keys, err := resolveGrantStoreReadKeys(s.keyProvider, s.cfg, s.clusterID)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, key := range keys {
		plain, err := OpenGrantEnvelopeV2(key, s.clusterID, grantID, sealed)
		if err == nil {
			return plain, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("%w: no grant key candidates", ErrGrantKeyInvalid)
	}
	return nil, lastErr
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
	plain, err := s.openWithAnyReadKey(grantID, sealed)
	if err != nil {
		return nil, 0, err
	}
	return plain, revision, nil
}

// RewrapGrantRecord re-encrypts an existing record under the current dedicated
// write key while keeping older wrapping keys configured until verification
// succeeds. It never changes the record plaintext.
func (s *SecretGrantStore) RewrapGrantRecord(ctx context.Context, grantID string) (uint64, error) {
	if s == nil {
		return 0, errors.New("nil secret grant store")
	}
	if err := validateGrantRecordIdentifiers(s.clusterID, grantID); err != nil {
		return 0, err
	}
	key, err := resolveGrantStoreKey(s.keyProvider, s.cfg, s.clusterID)
	if err != nil {
		return 0, err
	}
	for attempt := 0; attempt < 4; attempt++ {
		if err := checkBackendContext(ctx); err != nil {
			return 0, err
		}
		sealed, revision, err := s.backend.GetSecret(ctx, s.backendKey(grantID))
		if err != nil {
			if errors.Is(err, ErrSecretNotFound) || errors.Is(err, ErrGrantRecordNotFound) {
				return 0, ErrGrantRecordNotFound
			}
			return 0, err
		}
		plain, err := s.openWithAnyReadKey(grantID, sealed)
		if err != nil {
			return 0, err
		}
		rewrapped, err := SealGrantEnvelopeV2(key, s.clusterID, grantID, plain)
		if err != nil {
			return 0, err
		}
		newRev, err := s.backend.PutSecret(ctx, s.backendKey(grantID), rewrapped, revision)
		if err != nil {
			if errors.Is(err, ErrRevisionConflict) || errors.Is(err, ErrSecretConflict) {
				continue
			}
			return 0, err
		}
		// Verify the stored bytes decrypt under the new write key before
		// allowing operators to retire previous wrapping-key versions.
		stored, _, err := s.backend.GetSecret(ctx, s.backendKey(grantID))
		if err != nil {
			return 0, err
		}
		verify, err := OpenGrantEnvelopeV2(key, s.clusterID, grantID, stored)
		if err != nil {
			return 0, err
		}
		if !bytes.Equal(verify, plain) {
			return 0, fmt.Errorf("%w: rewrapped grant record verification failed", ErrGrantRecordIntegrity)
		}
		return newRev, nil
	}
	return 0, ErrRevisionConflict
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
// 0700 owned by the driver/root and every record file mode 0600 with a single
// link. All operations are descriptor-relative under a no-symlink directory
// walk and serialized with an interprocess advisory lock plus a process mutex.
type RestrictedFilesystemGrantStore struct {
	root        string
	clusterID   string
	keyProvider GrantKeyProvider
	cfg         grantStoreConfig
	mu          sync.Mutex
}

const restrictedRevisionStateFile = ".grant-revision-state"

// NewRestrictedFilesystemGrantStore constructs a hardened filesystem store.
// Existing root directory permissions are validated on every operation.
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
	if _, err := resolveGrantStoreReadKeys(keyProvider, cfg, clusterID); err != nil {
		return nil, err
	}
	return &RestrictedFilesystemGrantStore{
		root:        filepath.Clean(rootDir),
		clusterID:   clusterID,
		keyProvider: keyProvider,
		cfg:         cfg,
	}, nil
}

// GrantClusterID exposes the immutable cluster binding for migration tooling.
func (s *RestrictedFilesystemGrantStore) GrantClusterID() string {
	if s == nil {
		return ""
	}
	return s.clusterID
}

func (s *RestrictedFilesystemGrantStore) writeKey() ([]byte, error) {
	return resolveGrantStoreKey(s.keyProvider, s.cfg, s.clusterID)
}

func (s *RestrictedFilesystemGrantStore) readKeys() ([][]byte, error) {
	return resolveGrantStoreReadKeys(s.keyProvider, s.cfg, s.clusterID)
}

func (s *RestrictedFilesystemGrantStore) grantKey() ([]byte, error) {
	return s.writeKey()
}

func (s *RestrictedFilesystemGrantStore) recordName(grantID string) (string, error) {
	if err := validateGrantRecordIdentifiers(s.clusterID, grantID); err != nil {
		return "", err
	}
	if grantID == "." || grantID == ".." || strings.ContainsAny(grantID, `/\`) || strings.IndexByte(grantID, 0) >= 0 {
		return "", fmt.Errorf("%w: grant ID is not a safe filename", ErrGrantRecordIntegrity)
	}
	return grantID + ".grant.v2", nil
}

func (s *RestrictedFilesystemGrantStore) recordPath(grantID string) (string, error) {
	name, err := s.recordName(grantID)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.root, name), nil
}

func openDirOrCreateNoSymlinks(path string) (int, error) {
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return -1, fmt.Errorf("%w: invalid grant directory path", ErrGrantPermissions)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return -1, fmt.Errorf("%w: resolve grant directory: %v", ErrGrantPermissions, err)
	}
	abs = filepath.Clean(abs)
	if !strings.HasPrefix(abs, string(filepath.Separator)) {
		return -1, fmt.Errorf("%w: grant directory is not absolute", ErrGrantPermissions)
	}
	fd, err := syscall.Open(string(filepath.Separator), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, &os.PathError{Op: "open", Path: string(filepath.Separator), Err: err}
	}
	comps := strings.Split(strings.TrimPrefix(abs, string(filepath.Separator)), string(filepath.Separator))
	for idx, comp := range comps {
		if comp == "" || comp == "." {
			continue
		}
		if comp == ".." {
			syscall.Close(fd)
			return -1, fmt.Errorf("%w: invalid grant directory path", ErrGrantPermissions)
		}
		nfd, err := syscall.Openat(fd, comp, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err == syscall.ENOENT {
			// Only create under a trusted parent (sticky world-writable
			// directories such as /tmp are acceptable parents, not targets).
			pst, serr := statFD(fd)
			if serr != nil {
				syscall.Close(fd)
				return -1, fmt.Errorf("%w: stat grant directory parent: %v", ErrGrantPermissions, serr)
			}
			if verr := validateTrustedDirStat(pst, nil); verr != nil {
				syscall.Close(fd)
				return -1, verr
			}
			if merr := syscall.Mkdirat(fd, comp, uint32(grantDirMode)); merr != nil && merr != syscall.EEXIST {
				syscall.Close(fd)
				return -1, fmt.Errorf("create grant directory: %w", merr)
			}
			nfd, err = syscall.Openat(fd, comp, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if err != nil {
				syscall.Close(fd)
				return -1, &os.PathError{Op: "open", Path: filepath.Join(path, comp), Err: err}
			}
			if cerr := syscall.Fchmod(nfd, uint32(grantDirMode)); cerr != nil {
				syscall.Close(nfd)
				syscall.Close(fd)
				return -1, fmt.Errorf("chmod grant directory: %w", cerr)
			}
			_ = syscall.Fsync(fd)
			if idx == len(comps)-1 {
				_ = syscall.Fsync(nfd)
			}
		} else if err != nil {
			syscall.Close(fd)
			if err == syscall.ELOOP || err == syscall.ENOTDIR {
				return -1, fmt.Errorf("%w: grant directory path traverses a symlink or non-directory", ErrGrantPermissions)
			}
			return -1, &os.PathError{Op: "open", Path: filepath.Join(path, comp), Err: err}
		}
		syscall.Close(fd)
		fd = nfd
	}
	return fd, nil
}

func openExistingRoot(path string) (int, error) {
	fd, err := openDirNoSymlinks(path)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, os.ErrNotExist) {
			return -1, &os.PathError{Op: "open", Path: path, Err: syscall.ENOENT}
		}
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return -1, fmt.Errorf("%w: grant directory path traverses a symlink or non-directory", ErrGrantPermissions)
		}
		return -1, &os.PathError{Op: "open", Path: path, Err: err}
	}
	st, err := statFD(fd)
	if err != nil {
		syscall.Close(fd)
		return -1, fmt.Errorf("%w: stat grant directory: %v", ErrGrantPermissions, err)
	}
	if err := validateTrustedDirStat(st, func() *os.FileMode { m := os.FileMode(grantDirMode); return &m }()); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

func validateGrantRootParent(root string) error {
	abs, err := filepath.Abs(root)
	if err != nil {
		return fmt.Errorf("%w: resolve grant directory parent: %v", ErrGrantPermissions, err)
	}
	parent := filepath.Dir(abs)
	fd, err := openDirNoSymlinks(parent)
	if err != nil {
		return fmt.Errorf("%w: open grant directory parent: %v", ErrGrantPermissions, err)
	}
	defer syscall.Close(fd)
	st, err := statFD(fd)
	if err != nil {
		return fmt.Errorf("%w: stat grant directory parent: %v", ErrGrantPermissions, err)
	}
	return validateTrustedDirStat(st, nil)
}

func (s *RestrictedFilesystemGrantStore) withRootLocked(create bool, fn func(rootFD int) error) error {
	var fd int
	var err error
	if create {
		fd, err = openDirOrCreateNoSymlinks(s.root)
	} else {
		fd, err = openExistingRoot(s.root)
	}
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		return fmt.Errorf("%w: lock grant directory: %v", ErrGrantPermissions, err)
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)
	st, err := statFD(fd)
	if err != nil {
		return fmt.Errorf("%w: stat locked grant directory: %v", ErrGrantPermissions, err)
	}
	if err := validateTrustedDirStat(st, func() *os.FileMode { m := os.FileMode(grantDirMode); return &m }()); err != nil {
		return err
	}
	return fn(fd)
}

func checkRestrictedDir(path string) error {
	fd, err := openExistingRoot(path)
	if err != nil {
		return err
	}
	syscall.Close(fd)
	return nil
}

func checkRestrictedFile(path string) (os.FileInfo, error) {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	dirFD, err := openExistingRoot(dir)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(dirFD)
	fd, err := syscall.Openat(dirFD, base, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	st, err := statFD(fd)
	if err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if err := validateTrustedFileStat(st, func() *os.FileMode { m := os.FileMode(grantFileMode); return &m }(), false); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, statErr := f.Stat()
	if statErr != nil {
		return nil, statErr
	}
	return info, nil
}

type restrictedGrantPayload struct {
	Revision uint64 `json:"revision"`
	Data     []byte `json:"data"`
}

func readAllFileFD(fd int) ([]byte, error) {
	return readAllFD(fd)
}

func (s *RestrictedFilesystemGrantStore) openSealedRecord(rootFD int, name string) ([]byte, error) {
	fd, err := syscall.Openat(rootFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if err == syscall.ENOENT {
			return nil, ErrGrantRecordNotFound
		}
		if err == syscall.ELOOP || err == syscall.EISDIR {
			return nil, fmt.Errorf("%w: grant record is not a regular file", ErrGrantPermissions)
		}
		return nil, fmt.Errorf("%w: open grant record: %v", ErrGrantPermissions, err)
	}
	defer syscall.Close(fd)
	st, err := statFD(fd)
	if err != nil {
		return nil, fmt.Errorf("%w: stat grant record: %v", ErrGrantPermissions, err)
	}
	if err := validateTrustedFileStat(st, func() *os.FileMode { m := os.FileMode(grantFileMode); return &m }(), false); err != nil {
		return nil, err
	}
	raw, err := readAllFileFD(fd)
	if err != nil {
		return nil, fmt.Errorf("%w: read grant record: %v", ErrGrantPermissions, err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty grant record", ErrGrantRecordIntegrity)
	}
	return raw, nil
}

func (s *RestrictedFilesystemGrantStore) openRecordWithKeys(rootFD int, name, grantID string, keys [][]byte) ([]byte, uint64, error) {
	raw, err := s.openSealedRecord(rootFD, name)
	if err != nil {
		return nil, 0, err
	}
	var plain []byte
	var lastErr error
	for _, key := range keys {
		p, err := OpenGrantEnvelopeV2(key, s.clusterID, grantID, raw)
		if err == nil {
			plain = p
			break
		}
		lastErr = err
	}
	if plain == nil {
		if lastErr == nil {
			lastErr = fmt.Errorf("%w: no grant key candidates", ErrGrantKeyInvalid)
		}
		return nil, 0, lastErr
	}
	var payload restrictedGrantPayload
	if err := json.Unmarshal(plain, &payload); err != nil || payload.Revision == 0 || len(payload.Data) == 0 {
		return nil, 0, fmt.Errorf("%w: malformed stored grant payload", ErrGrantRecordIntegrity)
	}
	return append([]byte(nil), payload.Data...), payload.Revision, nil
}

func (s *RestrictedFilesystemGrantStore) readRecordLocked(rootFD int, grantID string) ([]byte, uint64, error) {
	name, err := s.recordName(grantID)
	if err != nil {
		return nil, 0, err
	}
	keys, err := s.readKeys()
	if err != nil {
		return nil, 0, err
	}
	return s.openRecordWithKeys(rootFD, name, grantID, keys)
}

func randomTempName(prefix string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]) + ".tmp", nil
}

func atomicWriteRestrictedFile(rootFD int, name string, data []byte, mode os.FileMode) error {
	tmpName, err := randomTempName(".grant-")
	if err != nil {
		return fmt.Errorf("create temporary grant record name: %w", err)
	}
	fd := -1
	for attempt := 0; attempt < 16; attempt++ {
		fd, err = syscall.Openat(rootFD, tmpName, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(mode))
		if err == nil {
			break
		}
		if err != syscall.EEXIST {
			return fmt.Errorf("create temporary grant record: %w", err)
		}
		tmpName, err = randomTempName(".grant-")
		if err != nil {
			return fmt.Errorf("create temporary grant record name: %w", err)
		}
	}
	if fd < 0 {
		return fmt.Errorf("create temporary grant record: %w", err)
	}
	cleanup := func() {
		syscall.Close(fd)
		_ = syscall.Unlinkat(rootFD, tmpName)
	}
	if err := syscall.Fchmod(fd, uint32(mode)); err != nil {
		cleanup()
		return fmt.Errorf("chmod temporary grant record: %w", err)
	}
	st, err := statFD(fd)
	if err != nil {
		cleanup()
		return fmt.Errorf("stat temporary grant record: %w", err)
	}
	want := mode
	if err := validateTrustedFileStat(st, &want, false); err != nil {
		cleanup()
		return err
	}
	if err := writeAllFD(fd, data); err != nil {
		cleanup()
		return fmt.Errorf("write temporary grant record: %w", err)
	}
	if err := syscall.Fsync(fd); err != nil {
		cleanup()
		return fmt.Errorf("sync temporary grant record: %w", err)
	}
	if err := syscall.Close(fd); err != nil {
		_ = syscall.Unlinkat(rootFD, tmpName)
		return fmt.Errorf("close temporary grant record: %w", err)
	}
	fd = -1
	if err := syscall.Renameat(rootFD, tmpName, rootFD, name); err != nil {
		_ = syscall.Unlinkat(rootFD, tmpName)
		return fmt.Errorf("replace grant record: %w", err)
	}
	if err := syscall.Fsync(rootFD); err != nil {
		return fmt.Errorf("sync grant directory: %w", err)
	}
	verifyFD, err := syscall.Openat(rootFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("verify replaced grant record: %w", err)
	}
	defer syscall.Close(verifyFD)
	vst, err := statFD(verifyFD)
	if err != nil {
		return fmt.Errorf("verify replaced grant record: %w", err)
	}
	if err := validateTrustedFileStat(vst, &want, false); err != nil {
		return err
	}
	return nil
}

func readRevisionCounter(rootFD int) (uint64, bool, error) {
	fd, err := syscall.Openat(rootFD, restrictedRevisionStateFile, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err == syscall.ENOENT {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("%w: open revision state: %v", ErrGrantPermissions, err)
	}
	defer syscall.Close(fd)
	st, err := statFD(fd)
	if err != nil {
		return 0, false, fmt.Errorf("%w: stat revision state: %v", ErrGrantPermissions, err)
	}
	if err := validateTrustedFileStat(st, func() *os.FileMode { m := os.FileMode(grantFileMode); return &m }(), false); err != nil {
		return 0, false, err
	}
	raw, err := readAllFileFD(fd)
	if err != nil {
		return 0, false, fmt.Errorf("%w: read revision state: %v", ErrGrantPermissions, err)
	}
	if len(raw) != 8 {
		return 0, false, fmt.Errorf("%w: malformed revision state", ErrGrantRecordIntegrity)
	}
	return binary.BigEndian.Uint64(raw), true, nil
}

func allocateRevision(rootFD int, current uint64) (uint64, error) {
	counter, exists, err := readRevisionCounter(rootFD)
	if err != nil {
		return 0, err
	}
	if !exists {
		counter = current
	}
	if counter == math.MaxUint64 {
		return 0, fmt.Errorf("%w: revision counter exhausted", ErrGrantRecordIntegrity)
	}
	next := counter + 1
	if next <= current {
		next = current + 1
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], next)
	if err := atomicWriteRestrictedFile(rootFD, restrictedRevisionStateFile, buf[:], grantFileMode); err != nil {
		return 0, fmt.Errorf("persist revision state: %w", err)
	}
	return next, nil
}

func (s *RestrictedFilesystemGrantStore) LoadGrantRecord(ctx context.Context, grantID string) ([]byte, uint64, error) {
	if s == nil {
		return nil, 0, errors.New("nil restricted filesystem grant store")
	}
	if err := checkBackendContext(ctx); err != nil {
		return nil, 0, err
	}
	if _, err := s.recordName(grantID); err != nil {
		return nil, 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var data []byte
	var rev uint64
	err := s.withRootLocked(false, func(rootFD int) error {
		var err error
		data, rev, err = s.readRecordLocked(rootFD, grantID)
		return err
	})
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, ErrGrantRecordNotFound) {
			return nil, 0, ErrGrantRecordNotFound
		}
		return nil, 0, err
	}
	return data, rev, nil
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
	name, err := s.recordName(grantID)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var newRevision uint64
	err = s.withRootLocked(true, func(rootFD int) error {
		_, currentRevision, loadErr := s.readRecordLocked(rootFD, grantID)
		switch {
		case loadErr == nil:
		case errors.Is(loadErr, ErrGrantRecordNotFound):
			currentRevision = 0
		default:
			// Never overwrite an unreadable, corrupt, or permissive record.
			return loadErr
		}
		if expectedRevision == 0 {
			if currentRevision != 0 {
				return fmt.Errorf("%w: grant record already exists at revision %d", ErrRevisionConflict, currentRevision)
			}
		} else {
			if currentRevision == 0 {
				return fmt.Errorf("%w: grant record absent for update at revision %d", ErrRevisionConflict, expectedRevision)
			}
			if currentRevision != expectedRevision {
				return fmt.Errorf("%w: have revision %d, want %d", ErrRevisionConflict, currentRevision, expectedRevision)
			}
		}
		key, err := s.writeKey()
		if err != nil {
			return err
		}
		newRevision, err = allocateRevision(rootFD, currentRevision)
		if err != nil {
			return err
		}
		payload, err := json.Marshal(restrictedGrantPayload{
			Revision: newRevision,
			Data:     append([]byte(nil), data...),
		})
		if err != nil {
			return fmt.Errorf("%w: encode grant payload: %v", ErrGrantRecordIntegrity, err)
		}
		sealed, err := SealGrantEnvelopeV2(key, s.clusterID, grantID, payload)
		if err != nil {
			return err
		}
		return atomicWriteRestrictedFile(rootFD, name, sealed, grantFileMode)
	})
	if err != nil {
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
	name, err := s.recordName(grantID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.withRootLocked(false, func(rootFD int) error {
		_, currentRevision, loadErr := s.readRecordLocked(rootFD, grantID)
		if loadErr != nil {
			if errors.Is(loadErr, ErrGrantRecordNotFound) {
				return nil
			}
			return loadErr
		}
		if expectedRevision != 0 && currentRevision != expectedRevision {
			return fmt.Errorf("%w: have revision %d, want %d", ErrRevisionConflict, currentRevision, expectedRevision)
		}
		if err := syscall.Unlinkat(rootFD, name); err != nil {
			if err == syscall.ENOENT {
				return nil
			}
			return fmt.Errorf("remove grant record: %w", err)
		}
		if err := syscall.Fsync(rootFD); err != nil {
			return fmt.Errorf("sync grant directory after remove: %w", err)
		}
		return nil
	})
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return nil
}

// RewrapGrantRecord re-encrypts an existing record under the current dedicated
// write key while previous keys remain configured for reads until verified.
func (s *RestrictedFilesystemGrantStore) RewrapGrantRecord(ctx context.Context, grantID string) error {
	if s == nil {
		return errors.New("nil restricted filesystem grant store")
	}
	if err := checkBackendContext(ctx); err != nil {
		return err
	}
	name, err := s.recordName(grantID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withRootLocked(false, func(rootFD int) error {
		raw, err := s.openSealedRecord(rootFD, name)
		if err != nil {
			return err
		}
		keys, err := s.readKeys()
		if err != nil {
			return err
		}
		var plain []byte
		for _, key := range keys {
			if p, err := OpenGrantEnvelopeV2(key, s.clusterID, grantID, raw); err == nil {
				plain = p
				break
			}
		}
		if plain == nil {
			return fmt.Errorf("%w: cannot open grant record with any configured key", ErrGrantRecordIntegrity)
		}
		writeKey, err := s.writeKey()
		if err != nil {
			return err
		}
		rewrapped, err := SealGrantEnvelopeV2(writeKey, s.clusterID, grantID, plain)
		if err != nil {
			return err
		}
		if err := atomicWriteRestrictedFile(rootFD, name, rewrapped, grantFileMode); err != nil {
			return err
		}
		stored, err := s.openSealedRecord(rootFD, name)
		if err != nil {
			return err
		}
		verify, err := OpenGrantEnvelopeV2(writeKey, s.clusterID, grantID, stored)
		if err != nil {
			return err
		}
		if !bytes.Equal(verify, plain) {
			return fmt.Errorf("%w: rewrapped grant record verification failed", ErrGrantRecordIntegrity)
		}
		return nil
	})
}

// Convenience aliases mirroring the qumulo connection's grant record names.
func (s *RestrictedFilesystemGrantStore) GetGrantRecord(ctx context.Context, grantID string) ([]byte, uint64, error) {
	return s.LoadGrantRecord(ctx, grantID)
}

func (s *RestrictedFilesystemGrantStore) PutGrantRecord(ctx context.Context, grantID string, data []byte, expectedRevision uint64) (uint64, error) {
	return s.SaveGrantRecord(ctx, grantID, data, expectedRevision)
}

// ReadLegacyGrantRecordRevision returns a legacy record together with the
// exact revision token to fence cutover deletion.
func (s *RestrictedFilesystemGrantStore) ReadLegacyGrantRecordRevision(ctx context.Context, grantID string) ([]byte, uint64, error) {
	return s.LoadGrantRecord(ctx, grantID)
}

func (s *RestrictedFilesystemGrantStore) ReadLegacyGrantRecord(ctx context.Context, grantID string) ([]byte, error) {
	data, _, err := s.LoadGrantRecord(ctx, grantID)
	return data, err
}

// DeleteLegacyGrantRecordRevision deletes only the exact source revision that
// was copied and verified during migration.
func (s *RestrictedFilesystemGrantStore) DeleteLegacyGrantRecordRevision(ctx context.Context, grantID string, expectedRevision uint64) error {
	if expectedRevision == 0 {
		return fmt.Errorf("%w: migration requires an exact source revision", ErrRevisionConflict)
	}
	return s.DeleteGrantRecord(ctx, grantID, expectedRevision)
}

func (s *RestrictedFilesystemGrantStore) DeleteLegacyGrantRecord(ctx context.Context, grantID string) error {
	_, rev, err := s.LoadGrantRecord(ctx, grantID)
	if err != nil {
		return err
	}
	return s.DeleteGrantRecord(ctx, grantID, rev)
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

// LegacyGrantRevisionReader returns the exact source revision that was read so
// migration can delete only the checked source version.
type LegacyGrantRevisionReader interface {
	ReadLegacyGrantRecordRevision(ctx context.Context, grantID string) ([]byte, uint64, error)
}

// LegacyGrantBinding supplies the immutable rotation binding for a legacy
// payload that predates rotation records (such as a bare AccessKey JSON blob).
type LegacyGrantBinding struct {
	ClusterID string
	TenantID  string
	BucketID  string
	Owner     qumulo.Identity
}

// LegacyGrantSnapshot is an atomic read of a legacy record plus its revision
// and migration binding.
type LegacyGrantSnapshot struct {
	Data     []byte
	Revision uint64
	Binding  LegacyGrantBinding
}

// LegacyGrantSnapshotReader is the preferred migration source interface.
type LegacyGrantSnapshotReader interface {
	ReadLegacyGrantSnapshot(ctx context.Context, grantID string) (LegacyGrantSnapshot, error)
}

// LegacyGrantCleaner removes a legacy record only after migration has been
// written and verified in the target store.
type LegacyGrantCleaner interface {
	DeleteLegacyGrantRecord(ctx context.Context, grantID string) error
}

// LegacyGrantRevisionCleaner deletes only the exact copied source revision.
type LegacyGrantRevisionCleaner interface {
	DeleteLegacyGrantRecordRevision(ctx context.Context, grantID string, expectedRevision uint64) error
}

// LegacyGrantCleanerFunc adapts a function to LegacyGrantCleaner.
type LegacyGrantCleanerFunc func(ctx context.Context, grantID string) error

func (f LegacyGrantCleanerFunc) DeleteLegacyGrantRecord(ctx context.Context, grantID string) error {
	if f == nil {
		return nil
	}
	return f(ctx, grantID)
}

type grantStoreClusterID interface {
	GrantClusterID() string
}

var migrationLocks sync.Map // grantID -> *sync.Mutex

func migrationLock(grantID string) *sync.Mutex {
	v, _ := migrationLocks.LoadOrStore(grantID, &sync.Mutex{})
	return v.(*sync.Mutex)
}

type legacyAccessKeyPayload struct {
	AccessKeyID     string          `json:"access_key_id"`
	SecretAccessKey string          `json:"secret_access_key"`
	Owner           qumulo.Identity `json:"owner"`
	CreationTime    string          `json:"creation_time,omitempty"`
	GrantID         string          `json:"grant_id,omitempty"`
	ClusterID       string          `json:"cluster_id,omitempty"`
	TenantID        string          `json:"tenant_id,omitempty"`
	BucketID        string          `json:"bucket_id,omitempty"`
}

func readLegacyForMigration(ctx context.Context, grantID string, reader LegacyGrantReader) (LegacyGrantSnapshot, bool, error) {
	if snap, ok := reader.(LegacyGrantSnapshotReader); ok {
		s, err := snap.ReadLegacyGrantSnapshot(ctx, grantID)
		if err != nil {
			return LegacyGrantSnapshot{}, true, err
		}
		s.Data = append([]byte(nil), s.Data...)
		return s, true, nil
	}
	if rr, ok := reader.(LegacyGrantRevisionReader); ok {
		data, rev, err := rr.ReadLegacyGrantRecordRevision(ctx, grantID)
		if err != nil {
			return LegacyGrantSnapshot{}, true, err
		}
		return LegacyGrantSnapshot{Data: append([]byte(nil), data...), Revision: rev}, true, nil
	}
	data, err := reader.ReadLegacyGrantRecord(ctx, grantID)
	if err != nil {
		return LegacyGrantSnapshot{}, false, err
	}
	return LegacyGrantSnapshot{Data: append([]byte(nil), data...)}, false, nil
}

func translateLegacyGrantRecord(grantID string, snap LegacyGrantSnapshot, targetCluster string) (*GrantRotationRecord, []byte, error) {
	if len(snap.Data) == 0 {
		return nil, nil, fmt.Errorf("%w: empty legacy grant record", ErrGrantRecordIntegrity)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(snap.Data, &fields); err != nil {
		return nil, nil, fmt.Errorf("%w: decode legacy grant record: %v", ErrGrantRecordIntegrity, err)
	}
	_, hasGrant := fields["grant_id"]
	_, hasPrimary := fields["primary"]
	_, hasAccessKey := fields["access_key_id"]
	clusterID := targetCluster
	if clusterID == "" {
		clusterID = snap.Binding.ClusterID
	}
	var rec *GrantRotationRecord
	if hasGrant || hasPrimary || fields["secondary"] != nil || fields["revoking"] != nil {
		var parsed GrantRotationRecord
		if err := json.Unmarshal(snap.Data, &parsed); err != nil {
			return nil, nil, fmt.Errorf("%w: decode legacy rotation record: %v", ErrGrantRecordIntegrity, err)
		}
		if targetCluster != "" && parsed.ClusterID != "" && parsed.ClusterID != targetCluster {
			return nil, nil, fmt.Errorf("%w: legacy record cluster does not match target store", ErrBindingMismatch)
		}
		if parsed.ClusterID == "" {
			parsed.ClusterID = clusterID
		}
		if parsed.GrantID == "" {
			parsed.GrantID = grantID
		}
		rec = &parsed
	} else if hasAccessKey {
		var legacy legacyAccessKeyPayload
		if err := json.Unmarshal(snap.Data, &legacy); err != nil {
			return nil, nil, fmt.Errorf("%w: decode legacy access key: %v", ErrGrantRecordIntegrity, err)
		}
		if legacy.AccessKeyID == "" || legacy.SecretAccessKey == "" {
			return nil, nil, fmt.Errorf("%w: incomplete legacy access key", ErrGrantRecordIntegrity)
		}
		binding := snap.Binding
		if binding.ClusterID != "" && targetCluster != "" && binding.ClusterID != targetCluster {
			return nil, nil, fmt.Errorf("%w: legacy binding cluster does not match target store", ErrBindingMismatch)
		}
		if legacy.ClusterID != "" && targetCluster != "" && legacy.ClusterID != targetCluster {
			return nil, nil, fmt.Errorf("%w: legacy payload cluster does not match target store", ErrBindingMismatch)
		}
		if clusterID == "" {
			clusterID = binding.ClusterID
		}
		if clusterID == "" {
			clusterID = legacy.ClusterID
		}
		if clusterID == "" {
			return nil, nil, fmt.Errorf("%w: legacy access key has no cluster binding", ErrGrantRecordIntegrity)
		}
		owner := legacy.Owner
		if binding.Owner.AuthID != "" {
			if owner.AuthID != "" && owner.AuthID != binding.Owner.AuthID {
				return nil, nil, fmt.Errorf("%w: legacy access key owner does not match binding", ErrBindingMismatch)
			}
			if owner.AuthID == "" {
				owner = binding.Owner
			} else if owner.Name == "" && binding.Owner.Name != "" {
				owner.Name = binding.Owner.Name
			}
		}
		if owner.AuthID == "" {
			return nil, nil, fmt.Errorf("%w: legacy access key has no canonical Core AuthID", ErrGrantRecordIntegrity)
		}
		tenantID := binding.TenantID
		if tenantID == "" {
			tenantID = legacy.TenantID
		} else if legacy.TenantID != "" && legacy.TenantID != tenantID {
			return nil, nil, fmt.Errorf("%w: legacy tenant does not match binding", ErrBindingMismatch)
		}
		bucketID := binding.BucketID
		if bucketID == "" {
			bucketID = legacy.BucketID
		} else if legacy.BucketID != "" && legacy.BucketID != bucketID {
			return nil, nil, fmt.Errorf("%w: legacy bucket does not match binding", ErrBindingMismatch)
		}
		if bucketID == "" {
			// Older AccessKey-only payloads did not carry a bucket ID. Keep a
			// deterministic non-empty binding; callers with the original
			// binding should supply a LegacyGrantSnapshotReader.
			bucketID = "legacy:" + grantID
		}
		created := time.Time{}
		if legacy.CreationTime != "" {
			if ts, err := time.Parse(time.RFC3339, legacy.CreationTime); err == nil {
				created = ts.UTC()
			}
		}
		slot := &KeySlot{
			AccessKeyID:     legacy.AccessKeyID,
			SecretAccessKey: legacy.SecretAccessKey,
			CreatedAt:       created,
			ActivatedAt:     created,
			State:           KeyStateActive,
		}
		rec = &GrantRotationRecord{
			GrantID:     grantID,
			ClusterID:   clusterID,
			TenantID:    tenantID,
			BucketID:    bucketID,
			Owner:       owner,
			Primary:     slot,
			Generation:  1,
			Revision:    1,
			GracePeriod: DefaultRotationGracePeriod,
			UpdatedAt:   created,
		}
	} else {
		return nil, nil, fmt.Errorf("%w: unsupported legacy grant record format", ErrGrantRecordIntegrity)
	}
	if rec.GrantID != grantID {
		return nil, nil, fmt.Errorf("%w: legacy grant ID does not match migration", ErrBindingMismatch)
	}
	if targetCluster != "" && rec.ClusterID != targetCluster {
		return nil, nil, fmt.Errorf("%w: legacy cluster does not match target store", ErrBindingMismatch)
	}
	encoded, err := encodeRotationRecord(rec)
	if err != nil {
		return nil, nil, err
	}
	// Read the translated payload through the same validation path used by
	// every live rotation manager lookup.
	validator := &RotationManager{ClusterID: rec.ClusterID}
	if _, err := validator.decodeRecord(grantID, encoded); err != nil {
		return nil, nil, err
	}
	return rec, encoded, nil
}

// MigrateGrantRecord moves a legacy grant record into targetStore with
// verify-before-delete semantics:
//
//  1. Authenticate/read the legacy snapshot (payload, revision, binding).
//  2. Translate AccessKey or legacy rotation payload into a validated
//     GrantRotationRecord and decode it through the rotation validator.
//  3. Write the translated record (or accept an equivalent existing one).
//  4. Read it back and validate it through the rotation decoder.
//  5. Re-check the exact legacy revision and delete only that revision.
//
// Any failure before step 5 leaves the legacy record intact.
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
	lock := migrationLock(grantID)
	lock.Lock()
	defer lock.Unlock()

	snap, revisionAware, err := readLegacyForMigration(ctx, grantID, legacyReader)
	if err != nil {
		return fmt.Errorf("read legacy grant record: %w", err)
	}
	targetCluster := ""
	if c, ok := targetStore.(grantStoreClusterID); ok {
		targetCluster = c.GrantClusterID()
	}
	intendedRec, intended, err := translateLegacyGrantRecord(grantID, snap, targetCluster)
	if err != nil {
		return err
	}
	if targetCluster == "" {
		targetCluster = intendedRec.ClusterID
	}
	validator := &RotationManager{ClusterID: targetCluster}

	write := true
	if existing, _, loadErr := targetStore.LoadGrantRecord(ctx, grantID); loadErr == nil {
		existingRec, decodeErr := validator.decodeRecord(grantID, existing)
		if decodeErr != nil {
			return fmt.Errorf("%w: existing target grant record is not a valid rotation record: %v", ErrGrantRecordIntegrity, decodeErr)
		}
		if !reflect.DeepEqual(existingRec, intendedRec) {
			return fmt.Errorf("%w: target grant record differs from migrated record", ErrGrantRecordIntegrity)
		}
		write = false
	} else if !errors.Is(loadErr, ErrGrantRecordNotFound) {
		return fmt.Errorf("inspect target grant record before migration: %w", loadErr)
	}

	if write {
		if _, err := targetStore.SaveGrantRecord(ctx, grantID, intended, 0); err != nil {
			if errors.Is(err, ErrRevisionConflict) {
				existing, _, loadErr := targetStore.LoadGrantRecord(ctx, grantID)
				if loadErr != nil {
					return fmt.Errorf("resolve concurrent migration write: %w", loadErr)
				}
				existingRec, decodeErr := validator.decodeRecord(grantID, existing)
				if decodeErr != nil || !reflect.DeepEqual(existingRec, intendedRec) {
					return fmt.Errorf("%w: concurrent migration wrote a different grant record", ErrGrantRecordIntegrity)
				}
			} else {
				return fmt.Errorf("write migrated grant record: %w", err)
			}
		}
	}

	verifyBytes, _, err := targetStore.LoadGrantRecord(ctx, grantID)
	if err != nil {
		return fmt.Errorf("verify migrated grant record: %w", err)
	}
	verifyRec, err := validator.decodeRecord(grantID, verifyBytes)
	if err != nil {
		return fmt.Errorf("verify migrated grant record through rotation decoder: %w", err)
	}
	if !reflect.DeepEqual(verifyRec, intendedRec) {
		return fmt.Errorf("%w: migrated grant record failed verification", ErrGrantRecordIntegrity)
	}

	if legacyCleaner != nil {
		// Re-fence the source after the target write: any concurrent legacy
		// update aborts cutover rather than being deleted by grant ID alone.
		fresh, freshAware, err := readLegacyForMigration(ctx, grantID, legacyReader)
		if err != nil {
			return fmt.Errorf("re-read legacy grant record before cutover: %w", err)
		}
		if !bytes.Equal(fresh.Data, snap.Data) {
			return fmt.Errorf("%w: legacy grant record changed during migration", ErrGrantRecordIntegrity)
		}
		if revisionAware && freshAware && fresh.Revision != snap.Revision {
			return fmt.Errorf("%w: legacy grant record revision changed during migration", ErrRevisionConflict)
		}
		// Re-verify the target immediately before source deletion so a
		// concurrent target mutation cannot orphan the only legacy copy.
		recheckBytes, _, recheckErr := targetStore.LoadGrantRecord(ctx, grantID)
		if recheckErr != nil {
			return fmt.Errorf("re-verify migrated grant record before cutover: %w", recheckErr)
		}
		recheckRec, recheckDecodeErr := validator.decodeRecord(grantID, recheckBytes)
		if recheckDecodeErr != nil || !reflect.DeepEqual(recheckRec, intendedRec) {
			return fmt.Errorf("%w: migrated grant record changed before cutover", ErrGrantRecordIntegrity)
		}
		if rc, ok := legacyCleaner.(LegacyGrantRevisionCleaner); ok && revisionAware {
			if err := rc.DeleteLegacyGrantRecordRevision(ctx, grantID, snap.Revision); err != nil {
				return fmt.Errorf("delete legacy grant record after verified migration: %w", err)
			}
		} else {
			if err := legacyCleaner.DeleteLegacyGrantRecord(ctx, grantID); err != nil {
				return fmt.Errorf("delete legacy grant record after verified migration: %w", err)
			}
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

// MintIntent is a durable fence written before Core is asked to mint a key.
type MintIntent struct {
	Operation string          `json:"operation"`
	Owner     qumulo.Identity `json:"owner"`
	StartedAt time.Time       `json:"started_at"`
	Nonce     string          `json:"nonce"`
}

// GrantRotationRecord is the sealed durable state for two-key overlapping
// rotation of one grant's S3 credentials. Every record is bound to an
// immutable cluster, tenant, bucket, and canonical Core user AuthID.
type GrantRotationRecord struct {
	GrantID         string          `json:"grant_id"`
	ClusterID       string          `json:"cluster_id"`
	TenantID        string          `json:"tenant_id,omitempty"`
	BucketID        string          `json:"bucket_id,omitempty"`
	Owner           qumulo.Identity `json:"owner"`
	Primary         *KeySlot        `json:"primary,omitempty"`
	Secondary       *KeySlot        `json:"secondary,omitempty"`
	Generation      uint64          `json:"generation"`
	Revision        uint64          `json:"revision"`
	GracePeriod     time.Duration   `json:"grace_period"`
	UpdatedAt       time.Time       `json:"updated_at"`
	PendingMint     *MintIntent     `json:"pending_mint,omitempty"`
	PendingCleanup  []string        `json:"pending_cleanup,omitempty"`
	DeliveryPending bool            `json:"delivery_pending,omitempty"`
	Revoking        bool            `json:"revoking,omitempty"`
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
	TenantID    string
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

func validateGrantOwner(owner qumulo.Identity) error {
	if owner.AuthID == "" {
		return fmt.Errorf("%w: grant-scoped principal requires a canonical Core user AuthID", ErrGrantRecordIntegrity)
	}
	for _, value := range []string{owner.AuthID, owner.Name, owner.Domain, owner.SID} {
		if strings.IndexByte(value, 0) >= 0 {
			return fmt.Errorf("%w: grant owner contains NUL", ErrGrantRecordIntegrity)
		}
	}
	return nil
}

func validateBindingStrings(values ...string) error {
	for _, v := range values {
		if strings.IndexByte(v, 0) >= 0 {
			return fmt.Errorf("%w: grant binding contains NUL", ErrGrantRecordIntegrity)
		}
	}
	return nil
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
	if rec.PendingMint != nil {
		pm := *rec.PendingMint
		c.PendingMint = &pm
	}
	if len(rec.PendingCleanup) > 0 {
		c.PendingCleanup = append([]string(nil), rec.PendingCleanup...)
	}
	return &c
}

func isPureRevocationTombstone(rec *GrantRotationRecord) bool {
	return rec != nil && rec.Revoking && rec.Owner.AuthID == "" && rec.BucketID == "" && rec.Primary == nil && rec.Secondary == nil && rec.PendingMint == nil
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
	if err := validateBindingStrings(rec.ClusterID, rec.TenantID, rec.BucketID, rec.Owner.AuthID, rec.Owner.Name, rec.Owner.Domain, rec.Owner.SID); err != nil {
		return err
	}
	if !isPureRevocationTombstone(rec) {
		if rec.BucketID == "" {
			return fmt.Errorf("%w: grant record is missing its immutable bucket binding", ErrGrantRecordIntegrity)
		}
		if err := validateGrantOwner(rec.Owner); err != nil {
			return err
		}
	}
	if rec.Primary != nil {
		if rec.Primary.AccessKeyID == "" || rec.Primary.SecretAccessKey == "" {
			return fmt.Errorf("%w: primary key slot is incomplete", ErrGrantRecordIntegrity)
		}
		if rec.Primary.State == "" {
			return fmt.Errorf("%w: primary key slot has no state", ErrGrantRecordIntegrity)
		}
	}
	if rec.Secondary != nil {
		if rec.Secondary.AccessKeyID == "" {
			return fmt.Errorf("%w: secondary key slot is incomplete", ErrGrantRecordIntegrity)
		}
		if rec.Secondary.SecretAccessKey != "" && rec.Secondary.State == "" {
			return fmt.Errorf("%w: secondary key slot has no state", ErrGrantRecordIntegrity)
		}
	}
	if rec.PendingMint != nil {
		if rec.PendingMint.Operation != "initial" && rec.PendingMint.Operation != "rotate" {
			return fmt.Errorf("%w: pending mint intent has an invalid operation", ErrGrantRecordIntegrity)
		}
		if err := validateGrantOwner(rec.PendingMint.Owner); err != nil {
			return err
		}
		if rec.Owner.AuthID != "" && rec.PendingMint.Owner.AuthID != rec.Owner.AuthID {
			return fmt.Errorf("%w: pending mint owner does not match grant owner", ErrGrantRecordIntegrity)
		}
	}
	for _, id := range rec.PendingCleanup {
		if id == "" {
			return fmt.Errorf("%w: pending cleanup contains an empty access key ID", ErrGrantRecordIntegrity)
		}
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

func (m *RotationManager) validateRequest(req EnsureInitialKeyRequest) error {
	if err := validateGrantRecordIdentifiers(m.ClusterID, req.GrantID); err != nil {
		return err
	}
	if req.ClusterID != "" && req.ClusterID != m.ClusterID {
		return fmt.Errorf("%w: request cluster ID does not match manager", ErrGrantRecordIntegrity)
	}
	if err := validateBindingStrings(req.TenantID, req.BucketID, req.Owner.AuthID, req.Owner.Name, req.Owner.Domain, req.Owner.SID); err != nil {
		return err
	}
	if req.BucketID == "" {
		return fmt.Errorf("%w: request bucket ID is required", ErrGrantRecordIntegrity)
	}
	return validateGrantOwner(req.Owner)
}

func (m *RotationManager) recordMatchesRequest(rec *GrantRotationRecord, req EnsureInitialKeyRequest) error {
	if rec.ClusterID != m.ClusterID ||
		rec.TenantID != req.TenantID ||
		rec.BucketID != req.BucketID ||
		rec.Owner.AuthID != req.Owner.AuthID {
		return ErrBindingMismatch
	}
	if rec.Owner.Domain != req.Owner.Domain {
		return ErrBindingMismatch
	}
	return nil
}

func validateCreatedKey(key *qumulo.AccessKey, owner qumulo.Identity) error {
	if key == nil || key.AccessKeyID == "" || key.SecretAccessKey == "" {
		return fmt.Errorf("%w: S3 key creation returned an incomplete key", ErrGrantRecordIntegrity)
	}
	if err := validateGrantOwner(owner); err != nil {
		return err
	}
	if key.Owner.AuthID == "" || key.Owner.AuthID != owner.AuthID {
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

func (m *RotationManager) listAllKeys(ctx context.Context) ([]qumulo.AccessKey, error) {
	keys, err := m.Keys.ListAccessKeys(ctx, "")
	if err != nil {
		return nil, fmt.Errorf("list owner-scoped access keys: %w", err)
	}
	return keys, nil
}

func (m *RotationManager) listOwnerKeys(ctx context.Context, owner qumulo.Identity) ([]qumulo.AccessKey, error) {
	if err := validateGrantOwner(owner); err != nil {
		return nil, err
	}
	keys, err := m.listAllKeys(ctx)
	if err != nil {
		return nil, err
	}
	var out []qumulo.AccessKey
	for _, k := range keys {
		if k.AccessKeyID == "" || k.Owner.AuthID != owner.AuthID {
			continue
		}
		out = append(out, k)
	}
	return out, nil
}

func (m *RotationManager) confirmKeyOwned(ctx context.Context, owner qumulo.Identity, accessKeyID string) error {
	if accessKeyID == "" {
		return fmt.Errorf("%w: missing access key ID", ErrGrantRecordIntegrity)
	}
	keys, err := m.listAllKeys(ctx)
	if err != nil {
		return err
	}
	found := false
	for _, k := range keys {
		if k.AccessKeyID != accessKeyID {
			continue
		}
		found = true
		if k.Owner.AuthID == "" || k.Owner.AuthID != owner.AuthID {
			return fmt.Errorf("%w: access key %s is not owned by the grant principal", ErrGrantRecordIntegrity, accessKeyID)
		}
	}
	if !found {
		return fmt.Errorf("%w: recorded access key %s is not present for the grant principal", ErrGrantRecordIntegrity, accessKeyID)
	}
	return nil
}

func stringInSlice(v string, list []string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func appendUnique(list []string, values ...string) []string {
	for _, v := range values {
		if v == "" || stringInSlice(v, list) {
			continue
		}
		list = append(list, v)
	}
	return list
}

func newMintIntent(op string, owner qumulo.Identity, now time.Time) (*MintIntent, error) {
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	return &MintIntent{Operation: op, Owner: owner, StartedAt: now, Nonce: hex.EncodeToString(nonce[:])}, nil
}

func sameMintIntent(a, b *MintIntent) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Operation == b.Operation && a.Owner.AuthID == b.Owner.AuthID && a.Nonce == b.Nonce
}

func (m *RotationManager) drainPendingCleanup(ctx context.Context, grantID string) (*GrantRotationRecord, error) {
	for attempt := 0; attempt < 16; attempt++ {
		data, storeRev, err := m.Store.LoadGrantRecord(ctx, grantID)
		if err != nil {
			return nil, err
		}
		rec, err := m.decodeRecord(grantID, data)
		if err != nil {
			return nil, err
		}
		if len(rec.PendingCleanup) == 0 {
			return rec, nil
		}
		remaining := make([]string, 0, len(rec.PendingCleanup))
		var errs []error
		for _, id := range rec.PendingCleanup {
			if err := m.deleteKeyIdempotent(ctx, id); err != nil {
				remaining = append(remaining, id)
				errs = append(errs, fmt.Errorf("pending revoke access key %s: %w", id, err))
			}
		}
		updated := cloneRotationRecord(rec)
		updated.PendingCleanup = remaining
		payload, err := encodeRotationRecord(updated)
		if err != nil {
			return nil, err
		}
		if _, err := m.Store.SaveGrantRecord(ctx, grantID, payload, storeRev); err != nil {
			if errors.Is(err, ErrRevisionConflict) {
				continue
			}
			return nil, err
		}
		if len(errs) > 0 {
			return updated, errors.Join(errs...)
		}
		return updated, nil
	}
	return nil, ErrRevisionConflict
}

func (m *RotationManager) scheduleKeyCleanup(ctx context.Context, grantID, keyID string, keySecret string, intent *MintIntent) (*GrantRotationRecord, error) {
	if keyID == "" {
		return nil, nil
	}
	for attempt := 0; attempt < 16; attempt++ {
		data, storeRev, err := m.Store.LoadGrantRecord(ctx, grantID)
		if err != nil {
			if errors.Is(err, ErrGrantRecordNotFound) {
				if err := m.deleteKeyIdempotent(ctx, keyID); err != nil {
					return nil, err
				}
				return nil, nil
			}
			return nil, err
		}
		rec, err := m.decodeRecord(grantID, data)
		if err != nil {
			return nil, err
		}
		// Never schedule cleanup for a credential that actually committed.
		if rec.Primary != nil && rec.Primary.AccessKeyID == keyID && (keySecret == "" || rec.Primary.SecretAccessKey == keySecret) {
			return rec, nil
		}
		if rec.Secondary != nil && rec.Secondary.AccessKeyID == keyID {
			return rec, nil
		}
		updated := cloneRotationRecord(rec)
		updated.PendingCleanup = appendUnique(updated.PendingCleanup, keyID)
		if sameMintIntent(updated.PendingMint, intent) {
			updated.PendingMint = nil
		}
		payload, err := encodeRotationRecord(updated)
		if err != nil {
			return nil, err
		}
		if _, err := m.Store.SaveGrantRecord(ctx, grantID, payload, storeRev); err != nil {
			if errors.Is(err, ErrRevisionConflict) {
				continue
			}
			if errors.Is(err, ErrGrantRecordNotFound) {
				if err := m.deleteKeyIdempotent(ctx, keyID); err != nil {
					return nil, err
				}
				return nil, nil
			}
			// The record still fences the mint intent. Delete the uncommitted
			// key even if persisting the cleanup list failed; a crash before
			// this point leaves reconciliation to remove it later.
			if derr := m.deleteKeyIdempotent(ctx, keyID); derr != nil {
				return nil, errors.Join(err, fmt.Errorf("revoke uncommitted access key %s: %w", keyID, derr))
			}
			return rec, nil
		}
		cleaned, err := m.drainPendingCleanup(ctx, grantID)
		if err != nil {
			return cleaned, err
		}
		return cleaned, nil
	}
	// The record still fences the unresolved intent; never leak the key just
	// because persisting the cleanup list kept conflicting.
	if err := m.deleteKeyIdempotent(ctx, keyID); err != nil {
		return nil, errors.Join(ErrRevisionConflict, fmt.Errorf("revoke uncommitted access key %s: %w", keyID, err))
	}
	return nil, ErrRevisionConflict
}

func (m *RotationManager) reconcilePendingMint(ctx context.Context, grantID string) (*GrantRotationRecord, error) {
	for attempt := 0; attempt < 16; attempt++ {
		data, storeRev, err := m.Store.LoadGrantRecord(ctx, grantID)
		if err != nil {
			return nil, err
		}
		rec, err := m.decodeRecord(grantID, data)
		if err != nil {
			return nil, err
		}
		if rec.PendingMint == nil {
			return rec, nil
		}
		owner := rec.Owner
		if owner.AuthID == "" {
			owner = rec.PendingMint.Owner
		}
		keys, err := m.listOwnerKeys(ctx, owner)
		if err != nil {
			return nil, err
		}
		known := make(map[string]struct{})
		if rec.Primary != nil {
			known[rec.Primary.AccessKeyID] = struct{}{}
		}
		if rec.Secondary != nil {
			known[rec.Secondary.AccessKeyID] = struct{}{}
		}
		for _, id := range rec.PendingCleanup {
			known[id] = struct{}{}
		}
		var orphans []string
		for _, k := range keys {
			if _, ok := known[k.AccessKeyID]; !ok {
				orphans = appendUnique(orphans, k.AccessKeyID)
			}
		}
		updated := cloneRotationRecord(rec)
		updated.PendingMint = nil
		updated.PendingCleanup = appendUnique(updated.PendingCleanup, orphans...)
		payload, err := encodeRotationRecord(updated)
		if err != nil {
			return nil, err
		}
		if _, err := m.Store.SaveGrantRecord(ctx, grantID, payload, storeRev); err != nil {
			if errors.Is(err, ErrRevisionConflict) {
				continue
			}
			return nil, err
		}
		if len(updated.PendingCleanup) > 0 {
			return m.drainPendingCleanup(ctx, grantID)
		}
		return updated, nil
	}
	return nil, ErrRevisionConflict
}

func (m *RotationManager) cleanupUnknownOwnerKeys(ctx context.Context, grantID string) (*GrantRotationRecord, error) {
	for attempt := 0; attempt < 16; attempt++ {
		data, storeRev, err := m.Store.LoadGrantRecord(ctx, grantID)
		if err != nil {
			return nil, err
		}
		rec, err := m.decodeRecord(grantID, data)
		if err != nil {
			return nil, err
		}
		owner := rec.Owner
		if owner.AuthID == "" && rec.PendingMint != nil {
			owner = rec.PendingMint.Owner
		}
		if owner.AuthID == "" {
			return rec, nil
		}
		keys, err := m.listOwnerKeys(ctx, owner)
		if err != nil {
			return nil, err
		}
		known := make(map[string]struct{})
		if rec.Primary != nil {
			known[rec.Primary.AccessKeyID] = struct{}{}
		}
		if rec.Secondary != nil {
			known[rec.Secondary.AccessKeyID] = struct{}{}
		}
		for _, id := range rec.PendingCleanup {
			known[id] = struct{}{}
		}
		var extra []string
		for _, k := range keys {
			if _, ok := known[k.AccessKeyID]; !ok {
				extra = appendUnique(extra, k.AccessKeyID)
			}
		}
		if len(extra) == 0 {
			return rec, nil
		}
		updated := cloneRotationRecord(rec)
		updated.PendingCleanup = appendUnique(updated.PendingCleanup, extra...)
		payload, err := encodeRotationRecord(updated)
		if err != nil {
			return nil, err
		}
		if _, err := m.Store.SaveGrantRecord(ctx, grantID, payload, storeRev); err != nil {
			if errors.Is(err, ErrRevisionConflict) {
				continue
			}
			return nil, err
		}
		return m.drainPendingCleanup(ctx, grantID)
	}
	return nil, ErrRevisionConflict
}

func (m *RotationManager) failMintedKey(ctx context.Context, grantID, keyID, keySecret string, intent *MintIntent) error {
	rec, err := m.scheduleKeyCleanup(ctx, grantID, keyID, keySecret, intent)
	if err != nil {
		return err
	}
	if rec != nil {
		if rec.Primary != nil && rec.Primary.AccessKeyID == keyID && (keySecret == "" || rec.Primary.SecretAccessKey == keySecret) {
			if err := m.confirmKeyOwned(ctx, rec.Owner, keyID); err != nil {
				return err
			}
		}
	}
	return nil
}

// persistMintIntent writes a fenced intent before Core creates any key.
func (m *RotationManager) persistMintIntent(ctx context.Context, grantID string, base *GrantRotationRecord, expectedRevision uint64, op string, owner qumulo.Identity, now time.Time) (*GrantRotationRecord, uint64, error) {
	intent := cloneRotationRecord(base)
	if intent == nil {
		intent = &GrantRotationRecord{GrantID: grantID, ClusterID: m.ClusterID}
	}
	mi, err := newMintIntent(op, owner, now)
	if err != nil {
		return nil, 0, fmt.Errorf("create mint intent: %w", err)
	}
	intent.PendingMint = mi
	payload, err := encodeRotationRecord(intent)
	if err != nil {
		return nil, 0, err
	}
	rev, err := m.Store.SaveGrantRecord(ctx, grantID, payload, expectedRevision)
	if err != nil {
		return nil, 0, err
	}
	return intent, rev, nil
}

// rejectMissingStateWithOwnedKeys distinguishes a genuinely new grant (no
// record and no Core keys) from lost durable rotation state. Unknown keys can
// already have been delivered to a workload, so initialization must fail
// closed without minting or revoking anything instead of treating them as
// orphans. A persisted mint intent follows the normal reconciliation path and
// therefore does not take this branch.
func (m *RotationManager) rejectMissingStateWithOwnedKeys(ctx context.Context, req EnsureInitialKeyRequest) error {
	keys, err := m.listOwnerKeys(ctx, req.Owner)
	if err != nil {
		return fmt.Errorf("verify absent rotation state: %w", err)
	}
	if len(keys) != 0 {
		return fmt.Errorf("%w: preserving all existing keys; restore the durable grant record before issuing credentials", ErrGrantRotationStateLost)
	}
	return nil
}

// VerifyInitialKey persists a key/record only after confirming the request
// binding on every lookup and CAS retry. A CAS loser never receives another
// owner's credentials.
func (m *RotationManager) EnsureInitialKey(ctx context.Context, req EnsureInitialKeyRequest) (*GrantRotationRecord, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	if err := m.validateRequest(req); err != nil {
		return nil, err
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

	for attempt := 0; attempt < 16; attempt++ {
		data, storeRevision, err := m.Store.LoadGrantRecord(ctx, req.GrantID)
		if errors.Is(err, ErrGrantRecordNotFound) {
			if err := m.rejectMissingStateWithOwnedKeys(ctx, req); err != nil {
				return nil, err
			}
			rec, err := m.createInitialKey(ctx, req, nil, 0, now, grace)
			if err == nil {
				return rec, nil
			}
			if errors.Is(err, ErrRevisionConflict) {
				continue
			}
			return nil, err
		}
		if err != nil {
			return nil, err
		}
		existing, err := m.decodeRecord(req.GrantID, data)
		if err != nil {
			return nil, err
		}
		if existing.Revoking {
			return nil, fmt.Errorf("%w: grant %s is being revoked", ErrGrantRevoking, req.GrantID)
		}
		if err := m.recordMatchesRequest(existing, req); err != nil {
			return nil, err
		}
		if len(existing.PendingCleanup) > 0 {
			if _, err := m.drainPendingCleanup(ctx, req.GrantID); err != nil {
				return nil, err
			}
			continue
		}
		if existing.PendingMint != nil {
			if _, err := m.reconcilePendingMint(ctx, req.GrantID); err != nil {
				return nil, err
			}
			continue
		}
		if existing.Primary != nil {
			if err := m.confirmKeyOwned(ctx, existing.Owner, existing.Primary.AccessKeyID); err != nil {
				return nil, err
			}
			return cloneRotationRecord(existing), nil
		}
		rec, err := m.createInitialKey(ctx, req, existing, storeRevision, now, grace)
		if err == nil {
			return rec, nil
		}
		if errors.Is(err, ErrRevisionConflict) {
			continue
		}
		return nil, err
	}
	return nil, ErrRevisionConflict
}

func (m *RotationManager) createInitialKey(ctx context.Context, req EnsureInitialKeyRequest, existing *GrantRotationRecord, expectedRevision uint64, now time.Time, grace time.Duration) (*GrantRotationRecord, error) {
	owner := req.Owner
	if existing != nil && !identityEmpty(existing.Owner) {
		owner = existing.Owner
	}
	var base *GrantRotationRecord
	if existing != nil {
		base = cloneRotationRecord(existing)
	} else {
		base = &GrantRotationRecord{
			GrantID:     req.GrantID,
			ClusterID:   m.ClusterID,
			TenantID:    req.TenantID,
			BucketID:    req.BucketID,
			Owner:       req.Owner,
			Generation:  1,
			Revision:    0,
			GracePeriod: grace,
			UpdatedAt:   now,
		}
	}
	intentRec, intentStoreRev, err := m.persistMintIntent(ctx, req.GrantID, base, expectedRevision, "initial", owner, now)
	if err != nil {
		return nil, err
	}

	// Reconcile any pre-existing owner-scoped key (for example an orphan from
	// an earlier lost Core response) before asking Core for another slot.
	if _, err := m.cleanupUnknownOwnerKeys(ctx, req.GrantID); err != nil {
		return nil, err
	}
	// Do not mint if revocation fenced the intent while cleaning.
	currentData, currentRev, loadErr := m.Store.LoadGrantRecord(ctx, req.GrantID)
	if loadErr != nil {
		return nil, loadErr
	}
	currentRec, decodeErr := m.decodeRecord(req.GrantID, currentData)
	if decodeErr != nil {
		return nil, decodeErr
	}
	if currentRec.Revoking {
		// No key was minted yet; clear our fenced intent so the retained
		// tombstone can be finalized.
		_, _ = m.reconcilePendingMint(ctx, req.GrantID)
		return nil, fmt.Errorf("%w: grant %s was revoked while initializing", ErrGrantRevoking, req.GrantID)
	}
	if !sameMintIntent(currentRec.PendingMint, intentRec.PendingMint) {
		return nil, fmt.Errorf("%w: mint intent was superseded", ErrRevisionConflict)
	}
	intentStoreRev = currentRev // cleanup may have advanced the store revision

	key, err := m.Keys.CreateAccessKey(ctx, owner)
	if err != nil {
		reconcileErr := error(nil)
		if rec, rerr := m.reconcilePendingMint(ctx, req.GrantID); rerr != nil {
			reconcileErr = fmt.Errorf("reconcile ambiguous initial key creation: %w", rerr)
		} else if rec == nil {
			reconcileErr = errors.New("reconcile ambiguous initial key creation returned no record")
		}
		if reconcileErr != nil {
			return nil, errors.Join(fmt.Errorf("create initial access key: %w", err), reconcileErr)
		}
		return nil, fmt.Errorf("create initial access key: %w", err)
	}
	if err := validateCreatedKey(key, owner); err != nil {
		if key != nil && key.Owner.AuthID == owner.AuthID && owner.AuthID != "" {
			cleanupErr := m.failMintedKey(ctx, req.GrantID, keyID(key), key.SecretAccessKey, intentRec.PendingMint)
			if cleanupErr != nil {
				return nil, errors.Join(err, fmt.Errorf("rollback incomplete access key %s: %w", keyID(key), cleanupErr))
			}
		} else if _, reconcileErr := m.reconcilePendingMint(ctx, req.GrantID); reconcileErr != nil {
			return nil, errors.Join(err, fmt.Errorf("reconcile unverified access key creation: %w", reconcileErr))
		}
		return nil, err
	}
	if err := m.confirmKeyOwned(ctx, owner, key.AccessKeyID); err != nil {
		cleanupErr := m.failMintedKey(ctx, req.GrantID, key.AccessKeyID, key.SecretAccessKey, intentRec.PendingMint)
		if cleanupErr != nil {
			return nil, errors.Join(err, fmt.Errorf("rollback unconfirmed access key %s: %w", key.AccessKeyID, cleanupErr))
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
	rec := cloneRotationRecord(base)
	rec.PendingMint = nil
	rec.Primary = slot
	rec.Revision++
	if rec.Generation == 0 {
		rec.Generation = 1
	}
	if rec.GracePeriod <= 0 {
		rec.GracePeriod = grace
	}
	rec.UpdatedAt = now
	payload, err := encodeRotationRecord(rec)
	if err != nil {
		cleanupErr := m.failMintedKey(ctx, req.GrantID, key.AccessKeyID, key.SecretAccessKey, intentRec.PendingMint)
		if cleanupErr != nil {
			return nil, errors.Join(err, fmt.Errorf("rollback newly minted key %s: %w", key.AccessKeyID, cleanupErr))
		}
		return nil, err
	}
	if _, err := m.Store.SaveGrantRecord(ctx, req.GrantID, payload, intentStoreRev); err != nil {
		// Verify whether the commit succeeded before considering rollback.
		loadedData, _, loadErr := m.Store.LoadGrantRecord(ctx, req.GrantID)
		if loadErr != nil {
			// Ambiguous store failure: never revoke a key that might have
			// committed; the persisted intent fences later reconciliation.
			return nil, fmt.Errorf("persist initial grant record: %w", err)
		}
		loadedRec, decodeErr := m.decodeRecord(req.GrantID, loadedData)
		if decodeErr != nil {
			return nil, errors.Join(fmt.Errorf("persist initial grant record: %w", err), fmt.Errorf("verify committed initial record: %w", decodeErr))
		}
		if loadedRec.Primary != nil && loadedRec.Primary.AccessKeyID == key.AccessKeyID && loadedRec.Primary.SecretAccessKey == key.SecretAccessKey && loadedRec.PendingMint == nil {
			if err := m.recordMatchesRequest(loadedRec, req); err != nil {
				return nil, err
			}
			return loadedRec, nil
		}
		cleanupErr := m.failMintedKey(ctx, req.GrantID, key.AccessKeyID, key.SecretAccessKey, intentRec.PendingMint)
		if cleanupErr != nil {
			return nil, errors.Join(
				fmt.Errorf("persist initial grant record: %w", err),
				fmt.Errorf("rollback newly minted key %s: %w", key.AccessKeyID, cleanupErr),
			)
		}
		return nil, fmt.Errorf("persist initial grant record: %w", err)
	}
	if err := m.confirmKeyOwned(ctx, rec.Owner, key.AccessKeyID); err != nil {
		return nil, err
	}
	return rec, nil
}

func keyID(key *qumulo.AccessKey) string {
	if key == nil {
		return ""
	}
	return key.AccessKeyID
}

// BeginRotation mints a new S3 key behind a durable fenced intent, demotes the
// primary to a draining Secondary, and leaves the old key's retirement
// interval unstarted until ConfirmCredentialDelivery proves the new credential
// was delivered.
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

	for attempt := 0; attempt < 16; attempt++ {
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
		if rec.Revoking {
			return nil, fmt.Errorf("%w: grant %s is being revoked", ErrGrantRevoking, grantID)
		}
		if len(rec.PendingCleanup) > 0 {
			if _, err := m.drainPendingCleanup(ctx, grantID); err != nil {
				return nil, err
			}
			continue
		}
		if rec.PendingMint != nil {
			if _, err := m.reconcilePendingMint(ctx, grantID); err != nil {
				return nil, err
			}
			continue
		}
		if rec.Primary == nil {
			return nil, fmt.Errorf("%w: grant has no active primary key", ErrGrantRecordIntegrity)
		}
		if rec.DeliveryPending {
			return cloneRotationRecord(rec), fmt.Errorf("%w: previous credential delivery has not been confirmed", ErrRotationInProgress)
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
				if err := m.deleteKeyIdempotent(ctx, secondary.AccessKeyID); err != nil {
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

		intentBase := cloneRotationRecord(rec)
		intentBase.Secondary = nil
		intentRec, intentStoreRev, err := m.persistMintIntent(ctx, grantID, intentBase, storeRevision, "rotate", rec.Owner, now)
		if err != nil {
			if errors.Is(err, ErrRevisionConflict) {
				return nil, err
			}
			return nil, err
		}
		if _, err := m.cleanupUnknownOwnerKeys(ctx, grantID); err != nil {
			return nil, err
		}
		currentData, currentRev, loadErr := m.Store.LoadGrantRecord(ctx, grantID)
		if loadErr != nil {
			return nil, loadErr
		}
		currentRec, decodeErr := m.decodeRecord(grantID, currentData)
		if decodeErr != nil {
			return nil, decodeErr
		}
		if currentRec.Revoking {
			_, _ = m.reconcilePendingMint(ctx, grantID)
			return nil, fmt.Errorf("%w: grant %s was revoked during rotation", ErrGrantRevoking, grantID)
		}
		if !sameMintIntent(currentRec.PendingMint, intentRec.PendingMint) {
			return nil, ErrRevisionConflict
		}
		intentStoreRev = currentRev

		newKey, err := m.Keys.CreateAccessKey(ctx, rec.Owner)
		if err != nil {
			if _, rerr := m.reconcilePendingMint(ctx, grantID); rerr != nil {
				return nil, errors.Join(fmt.Errorf("create rotated access key: %w", err), fmt.Errorf("reconcile ambiguous rotation key creation: %w", rerr))
			}
			return nil, fmt.Errorf("create rotated access key: %w", err)
		}
		if err := validateCreatedKey(newKey, rec.Owner); err != nil {
			if newKey != nil && newKey.Owner.AuthID == rec.Owner.AuthID && rec.Owner.AuthID != "" {
				cleanupErr := m.failMintedKey(ctx, grantID, keyID(newKey), newKey.SecretAccessKey, intentRec.PendingMint)
				if cleanupErr != nil {
					return nil, errors.Join(err, fmt.Errorf("rollback incomplete access key %s: %w", keyID(newKey), cleanupErr))
				}
			} else if _, reconcileErr := m.reconcilePendingMint(ctx, grantID); reconcileErr != nil {
				return nil, errors.Join(err, fmt.Errorf("reconcile unverified rotation key creation: %w", reconcileErr))
			}
			return nil, err
		}
		if err := m.confirmKeyOwned(ctx, rec.Owner, newKey.AccessKeyID); err != nil {
			cleanupErr := m.failMintedKey(ctx, grantID, newKey.AccessKeyID, newKey.SecretAccessKey, intentRec.PendingMint)
			if cleanupErr != nil {
				return nil, errors.Join(err, fmt.Errorf("rollback unconfirmed access key %s: %w", newKey.AccessKeyID, cleanupErr))
			}
			return nil, err
		}

		oldPrimary := cloneKeySlot(rec.Primary)
		oldPrimary.State = KeyStateDraining
		oldPrimary.ExpiresAt = time.Time{} // starts only after confirmed delivery
		updated := cloneRotationRecord(rec)
		updated.PendingMint = nil
		updated.Primary = &KeySlot{
			AccessKeyID:     newKey.AccessKeyID,
			SecretAccessKey: newKey.SecretAccessKey,
			CreatedAt:       now,
			ActivatedAt:     now,
			State:           KeyStateActive,
		}
		updated.Secondary = oldPrimary
		updated.DeliveryPending = true
		updated.Generation++
		updated.Revision++
		updated.GracePeriod = grace
		updated.UpdatedAt = now

		payload, err := encodeRotationRecord(updated)
		if err != nil {
			cleanupErr := m.failMintedKey(ctx, grantID, newKey.AccessKeyID, newKey.SecretAccessKey, intentRec.PendingMint)
			if cleanupErr != nil {
				return nil, errors.Join(err, fmt.Errorf("rollback newly minted key %s: %w", newKey.AccessKeyID, cleanupErr))
			}
			return nil, err
		}
		if _, err := m.Store.SaveGrantRecord(ctx, grantID, payload, intentStoreRev); err != nil {
			loadedData, _, loadErr := m.Store.LoadGrantRecord(ctx, grantID)
			if loadErr != nil {
				// Ambiguous store failure: never revoke a possibly committed
				// primary; the durable intent allows reconciliation.
				return nil, fmt.Errorf("persist rotated grant record: %w", err)
			}
			loadedRec, decodeErr := m.decodeRecord(grantID, loadedData)
			if decodeErr != nil {
				return nil, errors.Join(fmt.Errorf("persist rotated grant record: %w", err), fmt.Errorf("verify committed rotated record: %w", decodeErr))
			}
			if loadedRec.Primary != nil && loadedRec.Primary.AccessKeyID == newKey.AccessKeyID && loadedRec.Primary.SecretAccessKey == newKey.SecretAccessKey && loadedRec.PendingMint == nil {
				return loadedRec, nil
			}
			cleanupErr := m.failMintedKey(ctx, grantID, newKey.AccessKeyID, newKey.SecretAccessKey, intentRec.PendingMint)
			if cleanupErr != nil {
				return nil, errors.Join(
					fmt.Errorf("persist rotated grant record: %w", err),
					fmt.Errorf("rollback newly minted key %s: %w", newKey.AccessKeyID, cleanupErr),
				)
			}
			return nil, fmt.Errorf("persist rotated grant record: %w", err)
		}
		return updated, nil
	}
	return nil, ErrRevisionConflict
}

// ConfirmCredentialDelivery proves the newly issued primary credential is
// owned by the grant principal and was delivered before the old primary's
// retirement interval begins.
func (m *RotationManager) ConfirmCredentialDelivery(ctx context.Context, grantID, accessKeyID string, now time.Time) (*GrantRotationRecord, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	if err := validateGrantRecordIdentifiers(m.ClusterID, grantID); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for attempt := 0; attempt < 16; attempt++ {
		data, storeRevision, err := m.Store.LoadGrantRecord(ctx, grantID)
		if err != nil {
			return nil, err
		}
		rec, err := m.decodeRecord(grantID, data)
		if err != nil {
			return nil, err
		}
		if rec.Revoking {
			return nil, fmt.Errorf("%w: grant %s is being revoked", ErrGrantRevoking, grantID)
		}
		if rec.Primary == nil {
			return nil, fmt.Errorf("%w: grant has no primary key to confirm", ErrGrantRecordIntegrity)
		}
		if rec.Primary.AccessKeyID != accessKeyID {
			return nil, fmt.Errorf("%w: delivery confirmation does not match the primary access key", ErrGrantRecordIntegrity)
		}
		if err := m.confirmKeyOwned(ctx, rec.Owner, accessKeyID); err != nil {
			return nil, err
		}
		if !rec.DeliveryPending && (rec.Secondary == nil || !rec.Secondary.ExpiresAt.IsZero()) {
			return cloneRotationRecord(rec), nil
		}
		grace := rec.GracePeriod
		if grace <= 0 {
			grace = m.GracePeriod
		}
		if grace <= 0 {
			grace = DefaultRotationGracePeriod
		}
		updated := cloneRotationRecord(rec)
		updated.DeliveryPending = false
		if updated.Secondary != nil {
			updated.Secondary.State = KeyStateDraining
			updated.Secondary.ExpiresAt = now.Add(grace)
		}
		updated.Revision++
		updated.UpdatedAt = now
		payload, err := encodeRotationRecord(updated)
		if err != nil {
			return nil, err
		}
		if _, err := m.Store.SaveGrantRecord(ctx, grantID, payload, storeRevision); err != nil {
			if errors.Is(err, ErrRevisionConflict) {
				continue
			}
			return nil, fmt.Errorf("persist credential delivery confirmation: %w", err)
		}
		return updated, nil
	}
	return nil, ErrRevisionConflict
}

// ReconcileGrant is the authorized reconciliation entry point. It cleans
// fenced mint/pending-cleanup state, resumes missing initialization, and reaps
// expired secondaries, but never starts a retirement interval before delivery.
func (m *RotationManager) ReconcileGrant(ctx context.Context, grantID string, now time.Time, authorize func(ctx context.Context, grantID string, rec *GrantRotationRecord) error) (*GrantRotationRecord, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	if err := validateGrantRecordIdentifiers(m.ClusterID, grantID); err != nil {
		return nil, err
	}
	if authorize == nil {
		return nil, fmt.Errorf("%w: reconciler authorization is required", ErrGrantUnauthorized)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	data, _, err := m.Store.LoadGrantRecord(ctx, grantID)
	if err != nil {
		return nil, err
	}
	rec, err := m.decodeRecord(grantID, data)
	if err != nil {
		return nil, err
	}
	if err := authorize(ctx, grantID, cloneRotationRecord(rec)); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGrantUnauthorized, err)
	}
	if rec.Revoking {
		if rec.PendingMint != nil || len(rec.PendingCleanup) > 0 {
			if _, err := m.reconcilePendingMint(ctx, grantID); err != nil {
				return nil, err
			}
			if _, err := m.drainPendingCleanup(ctx, grantID); err != nil {
				return nil, err
			}
		}
		if err := m.RevokeAll(ctx, grantID, rec.Owner); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if rec.PendingMint != nil {
		if _, err := m.reconcilePendingMint(ctx, grantID); err != nil {
			return nil, err
		}
		data, _, err = m.Store.LoadGrantRecord(ctx, grantID)
		if err != nil {
			return nil, err
		}
		rec, err = m.decodeRecord(grantID, data)
		if err != nil {
			return nil, err
		}
	}
	if len(rec.PendingCleanup) > 0 {
		if _, err := m.drainPendingCleanup(ctx, grantID); err != nil {
			return nil, err
		}
		data, _, err = m.Store.LoadGrantRecord(ctx, grantID)
		if err != nil {
			return nil, err
		}
		rec, err = m.decodeRecord(grantID, data)
		if err != nil {
			return nil, err
		}
	}
	if rec.Primary == nil {
		req := EnsureInitialKeyRequest{
			GrantID:     rec.GrantID,
			ClusterID:   rec.ClusterID,
			TenantID:    rec.TenantID,
			BucketID:    rec.BucketID,
			Owner:       rec.Owner,
			GracePeriod: rec.GracePeriod,
			Now:         now,
		}
		return m.EnsureInitialKey(ctx, req)
	}
	if rec.DeliveryPending {
		return cloneRotationRecord(rec), nil
	}
	if rec.Secondary != nil {
		expired := m.Force || (!rec.Secondary.ExpiresAt.IsZero() && !now.Before(rec.Secondary.ExpiresAt))
		if expired {
			return m.ReapExpiredSecondary(ctx, grantID, now)
		}
	}
	return cloneRotationRecord(rec), nil
}

// ReapExpiredSecondary revokes the draining Secondary once now >= ExpiresAt
// (or manager Force is set) and CAS-clears it from the record.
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
	if rec.Revoking {
		return nil, fmt.Errorf("%w: grant %s is being revoked", ErrGrantRevoking, grantID)
	}
	if rec.DeliveryPending {
		return cloneRotationRecord(rec), fmt.Errorf("%w: cannot retire secondary before credential delivery is confirmed", ErrRotationInProgress)
	}
	if len(rec.PendingCleanup) > 0 {
		if _, err := m.drainPendingCleanup(ctx, grantID); err != nil {
			return cloneRotationRecord(rec), err
		}
		return cloneRotationRecord(rec), nil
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
		return nil, fmt.Errorf("persist reaped grant record: %w", err)
	}
	return updated, nil
}

// RevokeAll first CAS-persists a Revoking tombstone (even when the grant is
// currently absent, fencing concurrent initializers), retires every
// owner-scoped key and recorded pending key, and deletes the tombstone only
// after all revocations and in-flight mint intents are settled.
func (m *RotationManager) RevokeAll(ctx context.Context, grantID string, owners ...any) error {
	if err := m.validate(); err != nil {
		return err
	}
	if err := validateGrantRecordIdentifiers(m.ClusterID, grantID); err != nil {
		return err
	}
	var suppliedOwner qumulo.Identity
	for _, raw := range owners {
		switch v := raw.(type) {
		case nil:
		case qumulo.Identity:
			if v.AuthID != "" {
				suppliedOwner = v
			}
		case *qumulo.Identity:
			if v != nil && v.AuthID != "" {
				suppliedOwner = *v
			}
		case string:
			if strings.TrimSpace(v) != "" {
				suppliedOwner = qumulo.Identity{AuthID: strings.TrimSpace(v)}
			}
		}
	}

	var rec *GrantRotationRecord
	var storeRevision uint64
	// Establish or upgrade the durable Revoking fence before touching keys.
	for attempt := 0; attempt < 16; attempt++ {
		data, rev, err := m.Store.LoadGrantRecord(ctx, grantID)
		if err == nil {
			storeRevision = rev
		}
		if errors.Is(err, ErrGrantRecordNotFound) {
			tombstone := GrantRotationRecord{
				GrantID:   grantID,
				ClusterID: m.ClusterID,
				Revision:  1,
				Revoking:  true,
				UpdatedAt: time.Now().UTC(),
			}
			payload, encErr := encodeRotationRecord(&tombstone)
			if encErr != nil {
				return encErr
			}
			createdRev, saveErr := m.Store.SaveGrantRecord(ctx, grantID, payload, 0)
			if saveErr != nil {
				if errors.Is(saveErr, ErrRevisionConflict) {
					continue
				}
				return saveErr
			}
			// Even with no stored record the caller may know the grant owner.
			// Keep the tombstone until the owner's keys have been swept so a
			// concurrent initializer is fenced for the whole cleanup.
			if suppliedOwner.AuthID != "" {
				keys, listErr := m.listOwnerKeys(ctx, suppliedOwner)
				if listErr != nil {
					return fmt.Errorf("list owner keys for missing grant revocation: %w", listErr)
				}
				var revokeErrs []error
				for _, key := range keys {
					if key.AccessKeyID == "" {
						continue
					}
					if err := m.deleteKeyIdempotent(ctx, key.AccessKeyID); err != nil {
						revokeErrs = append(revokeErrs, fmt.Errorf("revoke access key %s: %w", key.AccessKeyID, err))
					}
				}
				if len(revokeErrs) > 0 {
					return errors.Join(revokeErrs...)
				}
			}
			if err := m.Store.DeleteGrantRecord(ctx, grantID, createdRev); err != nil {
				return fmt.Errorf("delete revocation tombstone: %w", err)
			}
			return nil
		}
		if err != nil {
			return err
		}
		loaded, decodeErr := m.decodeRecord(grantID, data)
		if decodeErr != nil {
			return decodeErr
		}
		if loaded.Revoking {
			rec = loaded
			break
		}
		updated := cloneRotationRecord(loaded)
		updated.Revoking = true
		updated.Revision++
		updated.UpdatedAt = time.Now().UTC()
		payload, encErr := encodeRotationRecord(updated)
		if encErr != nil {
			return encErr
		}
		if newRev, saveErr := m.Store.SaveGrantRecord(ctx, grantID, payload, storeRevision); saveErr != nil {
			if errors.Is(saveErr, ErrRevisionConflict) {
				continue
			}
			return fmt.Errorf("persist revocation fence: %w", saveErr)
		} else {
			storeRevision = newRev
		}
		rec = updated
		break
	}
	if rec == nil {
		return ErrRevisionConflict
	}

	// Gather every key we can associate with this grant: recorded slots,
	// persisted cleanup, and any owner-scoped keys (including one an in-flight
	// initializer just minted).
	keyIDs := make([]string, 0, 4)
	if rec.Primary != nil {
		keyIDs = appendUnique(keyIDs, rec.Primary.AccessKeyID)
	}
	if rec.Secondary != nil {
		keyIDs = appendUnique(keyIDs, rec.Secondary.AccessKeyID)
	}
	keyIDs = appendUnique(keyIDs, rec.PendingCleanup...)
	owner := rec.Owner
	if owner.AuthID == "" && rec.PendingMint != nil {
		owner = rec.PendingMint.Owner
	}
	if owner.AuthID == "" && suppliedOwner.AuthID != "" {
		owner = suppliedOwner
	}
	if owner.AuthID != "" {
		keys, listErr := m.listOwnerKeys(ctx, owner)
		if listErr != nil {
			return listErr
		}
		for _, k := range keys {
			keyIDs = appendUnique(keyIDs, k.AccessKeyID)
		}
	}

	// Persist the full cleanup list before touching any key.
	needsPersist := false
	for _, id := range keyIDs {
		if !stringInSlice(id, rec.PendingCleanup) {
			needsPersist = true
			break
		}
	}
	if needsPersist {
		for attempt := 0; attempt < 16; attempt++ {
			updated := cloneRotationRecord(rec)
			updated.PendingCleanup = appendUnique(updated.PendingCleanup, keyIDs...)
			payload, encErr := encodeRotationRecord(updated)
			if encErr != nil {
				return encErr
			}
			if _, saveErr := m.Store.SaveGrantRecord(ctx, grantID, payload, storeRevision); saveErr != nil {
				if errors.Is(saveErr, ErrRevisionConflict) {
					data, rev, loadErr := m.Store.LoadGrantRecord(ctx, grantID)
					if loadErr != nil {
						return loadErr
					}
					loaded, decErr := m.decodeRecord(grantID, data)
					if decErr != nil {
						return decErr
					}
					if !loaded.Revoking {
						return fmt.Errorf("%w: revocation fence was removed", ErrGrantRecordIntegrity)
					}
					rec = loaded
					storeRevision = rev
					continue
				}
				return fmt.Errorf("persist pending revocations: %w", saveErr)
			}
			rec = updated
			storeRevision = 0
			break
		}
	}

	var errs []error
	remaining := make([]string, 0, len(rec.PendingCleanup))
	for _, id := range rec.PendingCleanup {
		if err := m.deleteKeyIdempotent(ctx, id); err != nil {
			remaining = append(remaining, id)
			errs = append(errs, fmt.Errorf("revoke access key %s: %w", id, err))
		}
	}
	if len(errs) > 0 {
		// Persist the still-pending revocations, keeping the tombstone.
		for attempt := 0; attempt < 8; attempt++ {
			data, rev, loadErr := m.Store.LoadGrantRecord(ctx, grantID)
			if loadErr != nil {
				break
			}
			loaded, decErr := m.decodeRecord(grantID, data)
			if decErr != nil {
				break
			}
			loaded.PendingCleanup = remaining
			payload, encErr := encodeRotationRecord(loaded)
			if encErr != nil {
				break
			}
			if _, saveErr := m.Store.SaveGrantRecord(ctx, grantID, payload, rev); saveErr == nil || !errors.Is(saveErr, ErrRevisionConflict) {
				break
			}
		}
		return errors.Join(errs...)
	}

	// If an initializer still owns a mint intent, retain the tombstone until
	// it observes Revoking, revokes its key, and clears the intent.
	if rec.PendingMint != nil {
		updated := cloneRotationRecord(rec)
		updated.PendingCleanup = nil
		payload, encErr := encodeRotationRecord(updated)
		if encErr == nil {
			for attempt := 0; attempt < 8; attempt++ {
				data, rev, loadErr := m.Store.LoadGrantRecord(ctx, grantID)
				if loadErr != nil {
					break
				}
				loaded, decErr := m.decodeRecord(grantID, data)
				if decErr != nil {
					break
				}
				updated = cloneRotationRecord(loaded)
				updated.PendingCleanup = nil
				payload, encErr = encodeRotationRecord(updated)
				if encErr != nil {
					break
				}
				if _, saveErr := m.Store.SaveGrantRecord(ctx, grantID, payload, rev); saveErr == nil {
					break
				} else if !errors.Is(saveErr, ErrRevisionConflict) {
					break
				}
			}
		}
		return fmt.Errorf("%w: grant %s has an in-flight mint intent; tombstone retained until reconciled", ErrGrantCleanupPending, grantID)
	}

	// All revocations are confirmed. Delete the tombstone by exact revision.
	for attempt := 0; attempt < 16; attempt++ {
		data, rev, loadErr := m.Store.LoadGrantRecord(ctx, grantID)
		if errors.Is(loadErr, ErrGrantRecordNotFound) {
			return nil
		}
		if loadErr != nil {
			return loadErr
		}
		loaded, decErr := m.decodeRecord(grantID, data)
		if decErr != nil {
			return decErr
		}
		if !loaded.Revoking {
			return fmt.Errorf("%w: revocation fence disappeared before finalize", ErrGrantRecordIntegrity)
		}
		if loaded.PendingMint != nil {
			return fmt.Errorf("%w: grant %s has an in-flight mint intent", ErrGrantCleanupPending, grantID)
		}
		// Re-list owner keys immediately before deleting the tombstone so a
		// key minted after the first pass is still retired.
		finalOwner := loaded.Owner
		if finalOwner.AuthID == "" && rec.Owner.AuthID != "" {
			finalOwner = rec.Owner
		}
		if finalOwner.AuthID == "" && suppliedOwner.AuthID != "" {
			finalOwner = suppliedOwner
		}
		if finalOwner.AuthID != "" {
			keys, listErr := m.listOwnerKeys(ctx, finalOwner)
			if listErr != nil {
				return listErr
			}
			if len(keys) > 0 {
				for _, k := range keys {
					if err := m.deleteKeyIdempotent(ctx, k.AccessKeyID); err != nil {
						return fmt.Errorf("revoke access key %s: %w", k.AccessKeyID, err)
					}
				}
			}
		}
		if err := m.Store.DeleteGrantRecord(ctx, grantID, rev); err != nil {
			if errors.Is(err, ErrGrantRecordNotFound) {
				return nil
			}
			if errors.Is(err, ErrRevisionConflict) {
				continue
			}
			return fmt.Errorf("delete revoked grant record: %w", err)
		}
		return nil
	}
	return ErrRevisionConflict
}
