package csidriver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// Durable compare-and-swap stores for snapshot fences and restore
// checkpoints. They use a shared directory (for example a ReadWriteMany
// controller state volume) with per-key advisory locks and atomic rename, so
// multiple controller replicas observe the same state across restarts.

type casEnvelope struct {
	Key   string `json:"key"`
	Value []byte `json:"value"`
}

type fileCASStore struct {
	dir string
	mu  sync.Mutex
}

func newFileCASStore(dir string) (*fileCASStore, error) {
	if strings.TrimSpace(dir) == "" || strings.ContainsAny(dir, "\x00\r\n") {
		return nil, fmt.Errorf("durable store directory is required")
	}
	clean := filepath.Clean(dir)
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return nil, fmt.Errorf("create durable store directory: %w", err)
	}
	info, err := os.Stat(clean)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("durable store path %q is not a directory", clean)
	}
	return &fileCASStore{dir: clean}, nil
}

func (s *fileCASStore) keyName(key string) string {
	sum := sha256.Sum256([]byte(key))
	return ".cas-" + hex.EncodeToString(sum[:]) + ".json"
}

func (s *fileCASStore) lockPath() string { return filepath.Join(s.dir, ".lock") }

func (s *fileCASStore) withLock(ctx context.Context, exclusive bool, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.lockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open durable store lock: %w", err)
	}
	defer f.Close()
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	for {
		err = syscall.Flock(int(f.Fd()), how)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("lock durable store: %w", err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn()
}

func (s *fileCASStore) readKeyLocked(key string) ([]byte, bool, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir, s.keyName(key)))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	var env casEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, false, fmt.Errorf("corrupt durable store record: %w", err)
	}
	if env.Key != key {
		return nil, false, fmt.Errorf("durable store key mismatch: record is %q, want %q", env.Key, key)
	}
	return append([]byte(nil), env.Value...), true, nil
}

func (s *fileCASStore) writeKeyLocked(key string, value []byte) error {
	raw, err := json.Marshal(casEnvelope{Key: key, Value: value})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".cas-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(s.dir, s.keyName(key))); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(s.dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (s *fileCASStore) create(ctx context.Context, key string, value []byte) error {
	return s.withLock(ctx, true, func() error {
		if _, ok, err := s.readKeyLocked(key); err != nil {
			return err
		} else if ok {
			return ErrFenceAlreadyExists
		}
		return s.writeKeyLocked(key, value)
	})
}

func (s *fileCASStore) read(ctx context.Context, key string) ([]byte, bool, error) {
	var (
		value []byte
		found bool
	)
	err := s.withLock(ctx, false, func() error {
		var readErr error
		value, found, readErr = s.readKeyLocked(key)
		return readErr
	})
	return value, found, err
}

func (s *fileCASStore) updateIfMatch(ctx context.Context, key string, expected, replacement []byte) error {
	return s.withLock(ctx, true, func() error {
		current, ok, err := s.readKeyLocked(key)
		if err != nil {
			return err
		}
		if !ok {
			return ErrFenceNotFound
		}
		if string(current) != string(expected) {
			return ErrFenceCASConflict
		}
		return s.writeKeyLocked(key, replacement)
	})
}

func (s *fileCASStore) delete(ctx context.Context, key string) error {
	return s.withLock(ctx, true, func() error {
		return s.removeKeyLocked(key)
	})
}

func (s *fileCASStore) removeKeyLocked(key string) error {
	err := os.Remove(filepath.Join(s.dir, s.keyName(key)))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *fileCASStore) listPrefix(ctx context.Context, prefix string) (map[string][]byte, error) {
	out := map[string][]byte{}
	err := s.withLock(ctx, false, func() error {
		entries, err := os.ReadDir(s.dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasPrefix(name, ".cas-") || !strings.HasSuffix(name, ".json") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(s.dir, name))
			if err != nil {
				return err
			}
			var env casEnvelope
			if err := json.Unmarshal(raw, &env); err != nil {
				return fmt.Errorf("corrupt durable store record %s: %w", name, err)
			}
			if strings.HasPrefix(env.Key, prefix) {
				out[env.Key] = append([]byte(nil), env.Value...)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// FileFenceStore is a durable SnapshotFenceStore backed by a shared-directory
// filesystem CAS. It never serializes state through process-local memory.
type FileFenceStore struct {
	cas     *fileCASStore
	lister  func(ctx context.Context, arrayID, dirID string) ([]qumulo.Snapshot, error)
	listerM sync.RWMutex
}

// NewFileFenceStore creates a durable fence store rooted at dir.
func NewFileFenceStore(dir string) (*FileFenceStore, error) {
	cas, err := newFileCASStore(dir)
	if err != nil {
		return nil, err
	}
	return &FileFenceStore{cas: cas}, nil
}

// SetSnapshotLister optionally supplies a Core-backed lister merged with
// finalized reservation records by ListVolumeSnapshots. The lister must query
// the array it is given; arrayID is empty in single-array mode.
func (s *FileFenceStore) SetSnapshotLister(fn func(ctx context.Context, arrayID, dirID string) ([]qumulo.Snapshot, error)) {
	s.listerM.Lock()
	s.lister = fn
	s.listerM.Unlock()
}

func (s *FileFenceStore) CreateExclusive(ctx context.Context, key string, value []byte) error {
	if err := s.cas.create(ctx, key, cloneFenceBytes(value)); err != nil {
		if errors.Is(err, ErrFenceAlreadyExists) {
			return fmt.Errorf("%w: %q", ErrFenceAlreadyExists, key)
		}
		return err
	}
	return nil
}

func (s *FileFenceStore) Read(ctx context.Context, key string) ([]byte, bool, error) {
	return s.cas.read(ctx, key)
}

func (s *FileFenceStore) UpdateIfMatch(ctx context.Context, key string, expected, replacement []byte) error {
	err := s.cas.updateIfMatch(ctx, key, expected, cloneFenceBytes(replacement))
	if errors.Is(err, ErrFenceNotFound) {
		return fmt.Errorf("%w: %q", ErrFenceNotFound, key)
	}
	if errors.Is(err, ErrFenceCASConflict) {
		return fmt.Errorf("%w: %q", ErrFenceCASConflict, key)
	}
	return err
}

func (s *FileFenceStore) Delete(ctx context.Context, key string) error {
	return s.cas.delete(ctx, key)
}

func (s *FileFenceStore) ListPrefix(ctx context.Context, prefix string) (map[string][]byte, error) {
	return s.cas.listPrefix(ctx, prefix)
}

func (s *FileFenceStore) ListVolumeSnapshots(ctx context.Context, arrayID, dirID string) ([]qumulo.Snapshot, error) {
	s.listerM.RLock()
	lister := s.lister
	s.listerM.RUnlock()
	byID := map[string]qumulo.Snapshot{}
	if lister != nil {
		snaps, err := lister(ctx, arrayID, dirID)
		if err != nil {
			return nil, err
		}
		for _, snap := range snaps {
			if snap.SourceFileID == dirID && strings.HasPrefix(snap.NameSuffix(), qumuloSnapshotPrefix) {
				byID[snap.IDString()] = snap
			}
		}
	}
	records, err := s.ListPrefix(ctx, snapshotReservationPrefix(arrayID))
	if err != nil {
		return nil, err
	}
	for _, raw := range records {
		var res SnapshotReservation
		if err := json.Unmarshal(raw, &res); err != nil {
			continue
		}
		if !res.finalizedFor(arrayID, dirID) {
			continue
		}
		if _, dup := byID[res.SnapshotID]; dup {
			continue
		}
		id, err := strconv.ParseInt(res.SnapshotID, 10, 64)
		if err != nil {
			continue
		}
		byID[res.SnapshotID] = qumulo.Snapshot{
			ID:           id,
			Name:         res.SnapshotID + "-" + res.SnapshotSuffix,
			SourceFileID: dirID,
		}
	}
	out := make([]qumulo.Snapshot, 0, len(byID))
	for _, snap := range byID {
		out = append(out, snap)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// FileCheckpointStore is a durable CheckpointStore backed by a shared
// filesystem CAS. Save/Delete are serialized per store directory with an
// advisory lock and atomic rename, preserving the generation/revision guard.
type FileCheckpointStore struct {
	cas *fileCASStore
}

// NewFileCheckpointStore creates a durable checkpoint store rooted at dir.
func NewFileCheckpointStore(dir string) (*FileCheckpointStore, error) {
	cas, err := newFileCASStore(dir)
	if err != nil {
		return nil, err
	}
	return &FileCheckpointStore{cas: cas}, nil
}

var _ CheckpointStore = (*FileCheckpointStore)(nil)

func (s *FileCheckpointStore) key(restoreID string) string { return "checkpoint/" + restoreID }

func (s *FileCheckpointStore) LoadCheckpoint(ctx context.Context, restoreID string) (*RestoreCheckpoint, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if restoreID == "" {
		return nil, fmt.Errorf("%w: checkpoint has no restore ID", errRestoreIncomplete)
	}
	raw, found, err := s.cas.read(ctx, s.key(restoreID))
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	var cp RestoreCheckpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return nil, fmt.Errorf("decode restore checkpoint: %w", err)
	}
	if cp.RestoreID != restoreID {
		return nil, fmt.Errorf("restore checkpoint id %q does not match %q", cp.RestoreID, restoreID)
	}
	return cloneRestoreCheckpoint(&cp), nil
}

func (s *FileCheckpointStore) SaveCheckpoint(ctx context.Context, cp *RestoreCheckpoint) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if cp == nil || cp.RestoreID == "" {
		return fmt.Errorf("%w: checkpoint has no restore ID", errRestoreIncomplete)
	}
	return s.cas.withLock(ctx, true, func() error {
		raw, found, err := s.cas.readKeyLocked(s.key(cp.RestoreID))
		if err != nil {
			return err
		}
		var existing *RestoreCheckpoint
		if found {
			var loaded RestoreCheckpoint
			if err := json.Unmarshal(raw, &loaded); err != nil {
				return fmt.Errorf("decode restore checkpoint: %w", err)
			}
			existing = &loaded
		}
		var stored *RestoreCheckpoint
		if existing == nil {
			if cp.Revision != 0 || cp.Generation != "" {
				return ErrCheckpointConflict
			}
			gen, err := newCheckpointGeneration()
			if err != nil {
				return err
			}
			stored = cloneRestoreCheckpoint(cp)
			stored.Generation = gen
			stored.Revision = 1
		} else {
			if cp.Generation == "" || cp.Generation != existing.Generation || cp.Revision != existing.Revision {
				return ErrCheckpointConflict
			}
			nextRevision := existing.Revision + 1
			stored = cloneRestoreCheckpoint(cp)
			stored.Generation = existing.Generation
			stored.Revision = nextRevision
		}
		encoded, err := json.Marshal(stored)
		if err != nil {
			return err
		}
		if err := s.cas.writeKeyLocked(s.key(cp.RestoreID), encoded); err != nil {
			return err
		}
		cp.Generation = stored.Generation
		cp.Revision = stored.Revision
		return nil
	})
}

func (s *FileCheckpointStore) DeleteCheckpoint(ctx context.Context, args ...any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	restoreID, generation, revision, guarded, err := checkpointDeleteArgs(args)
	if err != nil {
		return err
	}
	return s.cas.withLock(ctx, true, func() error {
		raw, found, err := s.cas.readKeyLocked(s.key(restoreID))
		if err != nil {
			return err
		}
		if guarded {
			if !found {
				return ErrCheckpointConflict
			}
			var existing RestoreCheckpoint
			if err := json.Unmarshal(raw, &existing); err != nil {
				return fmt.Errorf("decode restore checkpoint: %w", err)
			}
			if existing.Generation != generation || existing.Revision != revision {
				return ErrCheckpointConflict
			}
		}
		return s.cas.removeKeyLocked(s.key(restoreID))
	})
}

// Ensure the durable stores satisfy the interfaces (including the fence
// store's transaction primitives).
var _ SnapshotFenceStore = (*FileFenceStore)(nil)
