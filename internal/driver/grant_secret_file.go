package driver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// FileSecretBackend is a durable RESTRICTED filesystem SecretBackend with
// per-key CAS revisions. The root directory is mode 0700 with a trusted owner,
// every record is mode 0600 with one link and no symlink traversal, and an
// interprocess advisory lock serializes revision checks across replicas.
type FileSecretBackend struct {
	root string
	mu   sync.Mutex
}

type fileSecretRecord struct {
	Key      string `json:"key"`
	Revision uint64 `json:"revision"`
	Data     []byte `json:"data"`
}

// NewFileSecretBackend constructs a durable restricted secret backend rooted
// at dir. The root directory is created/validated on first use.
func NewFileSecretBackend(dir string) (*FileSecretBackend, error) {
	if strings.TrimSpace(dir) == "" || strings.ContainsAny(dir, "\x00\r\n") {
		return nil, fmt.Errorf("%w: secret backend directory is required", ErrGrantPermissions)
	}
	return &FileSecretBackend{root: filepath.Clean(dir)}, nil
}

var _ SecretBackend = (*FileSecretBackend)(nil)

func (b *FileSecretBackend) recordName(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "." + hex.EncodeToString(sum[:]) + ".secret.v1"
}

func (b *FileSecretBackend) withRoot(ctx context.Context, create bool, fn func(rootFD int) error) error {
	if err := checkBackendContext(ctx); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var fd int
	var err error
	if create {
		fd, err = openDirOrCreateNoSymlinks(b.root)
	} else {
		fd, err = openExistingRoot(b.root)
	}
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		return fmt.Errorf("%w: lock secret backend: %v", ErrGrantPermissions, err)
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)
	st, err := statFD(fd)
	if err != nil {
		return fmt.Errorf("%w: stat secret backend: %v", ErrGrantPermissions, err)
	}
	if err := validateTrustedDirStat(st, func() *os.FileMode { m := os.FileMode(grantDirMode); return &m }()); err != nil {
		return err
	}
	if err := checkBackendContext(ctx); err != nil {
		return err
	}
	return fn(fd)
}

func (b *FileSecretBackend) readRecordLocked(rootFD int, key string) ([]byte, uint64, bool, error) {
	name := b.recordName(key)
	fd, err := syscall.Openat(rootFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if err == syscall.ENOENT {
			return nil, 0, false, nil
		}
		return nil, 0, false, fmt.Errorf("%w: open secret record: %v", ErrGrantPermissions, err)
	}
	defer syscall.Close(fd)
	st, err := statFD(fd)
	if err != nil {
		return nil, 0, false, fmt.Errorf("%w: stat secret record: %v", ErrGrantPermissions, err)
	}
	if err := validateTrustedFileStat(st, func() *os.FileMode { m := os.FileMode(grantFileMode); return &m }(), false); err != nil {
		return nil, 0, false, err
	}
	raw, err := readAllFileFD(fd)
	if err != nil {
		return nil, 0, false, fmt.Errorf("%w: read secret record: %v", ErrGrantPermissions, err)
	}
	var rec fileSecretRecord
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Key != key || rec.Revision == 0 {
		return nil, 0, false, fmt.Errorf("%w: malformed secret backend record", ErrGrantRecordIntegrity)
	}
	return append([]byte(nil), rec.Data...), rec.Revision, true, nil
}

func (b *FileSecretBackend) GetSecret(ctx context.Context, key string) ([]byte, uint64, error) {
	if err := validBackendKey(key); err != nil {
		return nil, 0, err
	}
	var data []byte
	var revision uint64
	found := false
	err := b.withRoot(ctx, false, func(rootFD int) error {
		var readErr error
		data, revision, found, readErr = b.readRecordLocked(rootFD, key)
		return readErr
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			return nil, 0, ErrSecretNotFound
		}
		return nil, 0, err
	}
	if !found {
		return nil, 0, ErrSecretNotFound
	}
	return data, revision, nil
}

func (b *FileSecretBackend) PutSecret(ctx context.Context, key string, data []byte, expectedRevision uint64) (uint64, error) {
	if err := validBackendKey(key); err != nil {
		return 0, err
	}
	var newRevision uint64
	err := b.withRoot(ctx, true, func(rootFD int) error {
		current, revision, found, err := b.readRecordLocked(rootFD, key)
		_ = current
		if err != nil {
			return err
		}
		if expectedRevision == 0 {
			if found {
				return fmt.Errorf("%w: secret already exists at revision %d", ErrRevisionConflict, revision)
			}
		} else {
			if !found {
				return fmt.Errorf("%w: secret absent for update at revision %d", ErrSecretNotFound, expectedRevision)
			}
			if revision != expectedRevision {
				return fmt.Errorf("%w: have revision %d, want %d", ErrRevisionConflict, revision, expectedRevision)
			}
		}
		newRevision = revision + 1
		if newRevision == 0 {
			newRevision = 1
		}
		raw, err := json.Marshal(fileSecretRecord{Key: key, Revision: newRevision, Data: append([]byte(nil), data...)})
		if err != nil {
			return err
		}
		return atomicWriteRestrictedFile(rootFD, b.recordName(key), raw, grantFileMode)
	})
	if err != nil {
		return 0, err
	}
	return newRevision, nil
}

func (b *FileSecretBackend) DeleteSecret(ctx context.Context, key string, expectedRevision uint64) error {
	if err := validBackendKey(key); err != nil {
		return err
	}
	err := b.withRoot(ctx, false, func(rootFD int) error {
		_, revision, found, err := b.readRecordLocked(rootFD, key)
		if err != nil {
			return err
		}
		if !found {
			return ErrSecretNotFound
		}
		if expectedRevision != 0 && revision != expectedRevision {
			return fmt.Errorf("%w: have revision %d, want %d", ErrRevisionConflict, revision, expectedRevision)
		}
		if err := syscall.Unlinkat(rootFD, b.recordName(key)); err != nil {
			if err == syscall.ENOENT {
				return ErrSecretNotFound
			}
			return err
		}
		return nil
	})
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
		return ErrSecretNotFound
	}
	return err
}
