package dataset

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
	"strings"
	"sync"
	"syscall"
	"time"
)

// FileBindingStore is a durable BindingStore/ReservationStore using a shared
// directory with per-operation advisory locks and atomic rename. Controller
// replicas sharing the directory observe the same records and CAS revisions.
type FileBindingStore struct {
	dir string
	mu  sync.Mutex
}

// NewFileBindingStore creates a durable binding store rooted at dir.
func NewFileBindingStore(dir string) (*FileBindingStore, error) {
	if strings.TrimSpace(dir) == "" || strings.ContainsAny(dir, "\x00\r\n") {
		return nil, fmt.Errorf("%w: binding store directory is required", ErrInvalidSpec)
	}
	clean := filepath.Clean(dir)
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return nil, fmt.Errorf("create binding store directory: %w", err)
	}
	info, err := os.Stat(clean)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: binding store path %q is not a directory", ErrInvalidSpec, clean)
	}
	return &FileBindingStore{dir: clean}, nil
}

var (
	_ BindingStore     = (*FileBindingStore)(nil)
	_ ReservationStore = (*FileBindingStore)(nil)
)

func (s *FileBindingStore) keyFile(datasetID string) string {
	sum := sha256.Sum256([]byte(datasetID))
	return filepath.Join(s.dir, ".binding-"+hex.EncodeToString(sum[:])+".json")
}

func (s *FileBindingStore) withLock(ctx context.Context, exclusive bool, fn func() error) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := os.OpenFile(filepath.Join(s.dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	for {
		err = syscall.Flock(int(lock.Fd()), how)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if err := checkCtx(ctx); err != nil {
		return err
	}
	return fn()
}

func (s *FileBindingStore) readRecordLocked(datasetID string) (*BindingRecord, error) {
	raw, err := os.ReadFile(s.keyFile(datasetID))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrBindingNotFound, datasetID)
		}
		return nil, err
	}
	var rec BindingRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("%w: corrupt binding record for %s: %v", ErrInvalidSpec, datasetID, err)
	}
	if rec.DatasetID != datasetID {
		return nil, fmt.Errorf("%w: binding record id %q does not match %q", ErrInvalidSpec, rec.DatasetID, datasetID)
	}
	return rec.Clone(), nil
}

func (s *FileBindingStore) writeRecordLocked(rec *BindingRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".binding-tmp-*")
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
	if err := os.Rename(tmpName, s.keyFile(rec.DatasetID)); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(s.dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (s *FileBindingStore) loadAllLocked() (map[string]*BindingRecord, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	out := map[string]*BindingRecord{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, ".binding-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.dir, name))
		if err != nil {
			return nil, err
		}
		var rec BindingRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return nil, fmt.Errorf("%w: corrupt binding record %s: %v", ErrInvalidSpec, name, err)
		}
		if rec.DatasetID == "" || s.keyFile(rec.DatasetID) != filepath.Join(s.dir, name) {
			return nil, fmt.Errorf("%w: binding record %s has mismatched dataset id", ErrInvalidSpec, name)
		}
		out[rec.DatasetID] = rec.Clone()
	}
	return out, nil
}

func (s *FileBindingStore) Get(ctx context.Context, datasetID string) (*BindingRecord, error) {
	var rec *BindingRecord
	err := s.withLock(ctx, false, func() error {
		var readErr error
		rec, readErr = s.readRecordLocked(datasetID)
		return readErr
	})
	if err != nil {
		return nil, err
	}
	return rec.Clone(), nil
}

func (s *FileBindingStore) Create(ctx context.Context, record *BindingRecord) error {
	return s.withLock(ctx, true, func() error {
		if record == nil || record.DatasetID == "" {
			return fmt.Errorf("%w: missing dataset id", ErrInvalidSpec)
		}
		if _, err := s.readRecordLocked(record.DatasetID); err == nil {
			return fmt.Errorf("%w: dataset %s already exists", ErrRevisionConflict, record.DatasetID)
		} else if !errors.Is(err, ErrBindingNotFound) {
			return err
		}
		return s.writeRecordLocked(normalizeRecordForCreate(record))
	})
}

func (s *FileBindingStore) Reserve(ctx context.Context, record *BindingRecord) error {
	return s.withLock(ctx, true, func() error {
		if record == nil || record.DatasetID == "" {
			return fmt.Errorf("%w: missing dataset id", ErrInvalidSpec)
		}
		records, err := s.loadAllLocked()
		if err != nil {
			return err
		}
		if _, ok := records[record.DatasetID]; ok {
			return fmt.Errorf("%w: %w: dataset %s already exists", ErrBindingConflict, ErrRevisionConflict, record.DatasetID)
		}
		for _, other := range records {
			if specConflicts(other.Spec, record.Spec) {
				return fmt.Errorf("%w: dataset %s root/protocol resources conflict with dataset %s", ErrBindingConflict, record.DatasetID, other.DatasetID)
			}
		}
		return s.writeRecordLocked(normalizeRecordForCreate(record))
	})
}

func (s *FileBindingStore) CompareAndSwap(ctx context.Context, datasetID string, expectedRevision uint64, next *BindingRecord) error {
	if next == nil || next.DatasetID != datasetID {
		return fmt.Errorf("%w: next record dataset id mismatch", ErrInvalidSpec)
	}
	return s.withLock(ctx, true, func() error {
		cur, err := s.readRecordLocked(datasetID)
		if err != nil {
			return err
		}
		if cur.Revision != expectedRevision {
			return fmt.Errorf("%w: dataset %s expected revision %d, got %d", ErrRevisionConflict, datasetID, expectedRevision, cur.Revision)
		}
		if next.Revision <= expectedRevision {
			return fmt.Errorf("%w: next revision %d must exceed %d", ErrRevisionConflict, next.Revision, expectedRevision)
		}
		cp := next.Clone()
		if cp.ActiveProtocols == nil {
			cp.ActiveProtocols = map[string]int{}
		}
		if cp.CreatedAt.IsZero() {
			cp.CreatedAt = cur.CreatedAt
		}
		if cp.UpdatedAt.IsZero() {
			cp.UpdatedAt = time.Now().UTC()
		}
		return s.writeRecordLocked(cp)
	})
}

func (s *FileBindingStore) Delete(ctx context.Context, datasetID string, expectedRevision uint64) error {
	return s.withLock(ctx, true, func() error {
		cur, err := s.readRecordLocked(datasetID)
		if err != nil {
			return err
		}
		if cur.Revision != expectedRevision {
			return fmt.Errorf("%w: dataset %s expected revision %d, got %d", ErrRevisionConflict, datasetID, expectedRevision, cur.Revision)
		}
		err = os.Remove(s.keyFile(datasetID))
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrBindingNotFound, datasetID)
		}
		return err
	})
}

func (s *FileBindingStore) List(ctx context.Context) ([]*BindingRecord, error) {
	var out []*BindingRecord
	err := s.withLock(ctx, false, func() error {
		records, err := s.loadAllLocked()
		if err != nil {
			return err
		}
		out = make([]*BindingRecord, 0, len(records))
		for _, rec := range records {
			out = append(out, rec.Clone())
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DatasetID < out[j].DatasetID })
	return out, nil
}
