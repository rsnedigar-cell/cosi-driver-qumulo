package journal

import (
	"context"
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

// LocalStore is a durable Store backed by a local or shared filesystem. Each
// intent lives in its own atomically replaced JSON file. An advisory lock
// serializes read/modify/write transactions across store instances, so two
// controller processes sharing the directory retain the same CAS guarantees as
// MemoryStore without keeping authoritative state in process memory.
type LocalStore struct {
	dir    string
	memory *MemoryStore

	mu          sync.Mutex
	corruptMu   sync.Mutex
	corrupt     []string
	corruptSeen []string
}

// NewLocalStore opens (and, when necessary, creates) a private journal
// directory. The directory may be on persistent local storage or on shared
// storage whose advisory locks and atomic renames are reliable.
func NewLocalStore(dir string) (*LocalStore, error) {
	if strings.TrimSpace(dir) == "" || strings.ContainsAny(dir, "\x00\r\n") {
		return nil, errors.New("journal: local store directory is required")
	}
	clean := filepath.Clean(dir)
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return nil, fmt.Errorf("journal: create local store directory: %w", err)
	}
	info, err := os.Stat(clean)
	if err != nil {
		return nil, fmt.Errorf("journal: inspect local store directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("journal: local store path %q is not a directory", clean)
	}
	if err := os.Chmod(clean, 0o700); err != nil {
		return nil, fmt.Errorf("journal: secure local store directory: %w", err)
	}
	return &LocalStore{dir: clean, memory: NewMemoryStore()}, nil
}

var _ Store = (*LocalStore)(nil)

func (s *LocalStore) recordPath(id string) string {
	return filepath.Join(s.dir, id+".json")
}

func (s *LocalStore) lock(ctx context.Context, exclusive bool, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := os.OpenFile(filepath.Join(s.dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("journal: open local store lock: %w", err)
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
		return fmt.Errorf("journal: lock local store: %w", err)
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.reloadLocked(); err != nil {
		return err
	}
	return fn()
}

func (s *LocalStore) readRecordLocked(id string) (IntentRecord, error) {
	if err := validateIntentID(id); err != nil {
		return IntentRecord{}, err
	}
	raw, err := os.ReadFile(s.recordPath(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return IntentRecord{}, ErrIntentNotFound
		}
		return IntentRecord{}, fmt.Errorf("journal: read local intent %q: %w", id, err)
	}
	if len(raw) == 0 || len(raw) > maxRecordBytes {
		return IntentRecord{}, fmt.Errorf("%w: local intent %q has an invalid size", errCorruptRecord, id)
	}
	rec, err := decodeIntentRecord(raw, id)
	if err != nil {
		return IntentRecord{}, err
	}
	return cloneIntentRecord(rec), nil
}

// reloadLocked refreshes the transactional working copy from durable records.
// Malformed files are isolated from list operations instead of hiding every
// other recoverable intent. Direct reads of a malformed intent still fail.
func (s *LocalStore) reloadLocked() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return fmt.Errorf("journal: list local store: %w", err)
	}
	records := make(map[string]IntentRecord)
	var corrupt []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		if err := validateIntentID(id); err != nil {
			continue
		}
		rec, err := s.readRecordLocked(id)
		if err != nil {
			if errors.Is(err, ErrIntentNotFound) {
				continue
			}
			if !errors.Is(err, errCorruptRecord) {
				return fmt.Errorf("journal: reload local intent %q: %w", id, err)
			}
			corrupt = append(corrupt, name)
			continue
		}
		records[id] = rec
	}
	s.memory.records = records
	sort.Strings(corrupt)
	s.corruptMu.Lock()
	s.corrupt = append(s.corrupt[:0], corrupt...)
	for _, name := range corrupt {
		found := false
		for _, existing := range s.corruptSeen {
			if existing == name {
				found = true
				break
			}
		}
		if !found {
			s.corruptSeen = append(s.corruptSeen, name)
		}
	}
	s.corruptMu.Unlock()
	return nil
}

func (s *LocalStore) writeRecordLocked(rec IntentRecord) error {
	if err := validateIntentRecord(rec); err != nil {
		return err
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("journal: encode local intent %q: %w", rec.ID, err)
	}
	if len(raw) == 0 || len(raw) > maxRecordBytes {
		return fmt.Errorf("journal: local intent %q exceeds the record size limit", rec.ID)
	}
	tmp, err := os.CreateTemp(s.dir, ".intent-tmp-*")
	if err != nil {
		return fmt.Errorf("journal: create local intent staging file: %w", err)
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
		return fmt.Errorf("journal: write local intent %q: %w", rec.ID, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("journal: sync local intent %q: %w", rec.ID, err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.recordPath(rec.ID)); err != nil {
		return fmt.Errorf("journal: publish local intent %q: %w", rec.ID, err)
	}
	cleanup = false
	return s.syncDirectoryLocked()
}

func (s *LocalStore) syncDirectoryLocked() error {
	dir, err := os.Open(s.dir)
	if err != nil {
		return fmt.Errorf("journal: open local store for sync: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("journal: sync local store directory: %w", err)
	}
	return nil
}

// mutate applies one MemoryStore transaction to the freshly reloaded working
// copy and publishes only the changed intent. No mutation is returned as
// successful before its durable replacement is complete.
func (s *LocalStore) mutate(ctx context.Context, id string, remove bool, fn func() (IntentRecord, error)) (IntentRecord, error) {
	var result IntentRecord
	err := s.lock(ctx, true, func() error {
		next, err := fn()
		if err != nil {
			return err
		}
		if remove {
			err = os.Remove(s.recordPath(id))
			if errors.Is(err, os.ErrNotExist) {
				err = ErrIntentNotFound
			}
			if err != nil {
				return fmt.Errorf("journal: delete local intent %q: %w", id, err)
			}
			if err := s.syncDirectoryLocked(); err != nil {
				return err
			}
			result = next
			return nil
		}
		if err := s.writeRecordLocked(next); err != nil {
			return err
		}
		result = cloneIntentRecord(next)
		return nil
	})
	if err != nil {
		return IntentRecord{}, err
	}
	return cloneIntentRecord(result), nil
}

func (s *LocalStore) PutIntent(ctx context.Context, rec IntentRecord) error {
	_, err := s.mutate(ctx, rec.ID, false, func() (IntentRecord, error) {
		// Never replace an existing record whose outcome cannot be decoded.
		// Doing so could repeat a mutation after a merely corrupted journal read.
		if _, err := s.readRecordLocked(rec.ID); err == nil {
			return IntentRecord{}, ErrIntentExists
		} else if !errors.Is(err, ErrIntentNotFound) {
			return IntentRecord{}, err
		}
		if err := s.memory.PutIntent(ctx, rec); err != nil {
			return IntentRecord{}, err
		}
		return cloneIntentRecord(s.memory.records[rec.ID]), nil
	})
	return err
}

func (s *LocalStore) GetIntent(ctx context.Context, id string) (IntentRecord, error) {
	var rec IntentRecord
	err := s.lock(ctx, false, func() error {
		var err error
		rec, err = s.readRecordLocked(id)
		return err
	})
	return rec, err
}

func (s *LocalStore) UpdateState(ctx context.Context, id string, expectedState, nextState OperationState, lastErr string) (IntentRecord, error) {
	return s.mutate(ctx, id, false, func() (IntentRecord, error) {
		return s.memory.UpdateState(ctx, id, expectedState, nextState, lastErr)
	})
}

func (s *LocalStore) ClaimIntent(ctx context.Context, id string, expectedState OperationState, expectedAttempt int, ownerID string, leaseUntil time.Time) (IntentRecord, error) {
	return s.mutate(ctx, id, false, func() (IntentRecord, error) {
		return s.memory.ClaimIntent(ctx, id, expectedState, expectedAttempt, ownerID, leaseUntil)
	})
}

func (s *LocalStore) UpdateStateFenced(ctx context.Context, id string, expectedState, nextState OperationState, lastErr string, expectedAttempt int, ownerID string, nextAttemptAt time.Time) (IntentRecord, error) {
	return s.mutate(ctx, id, false, func() (IntentRecord, error) {
		return s.memory.UpdateStateFenced(ctx, id, expectedState, nextState, lastErr, expectedAttempt, ownerID, nextAttemptAt)
	})
}

func (s *LocalStore) RenewLease(ctx context.Context, id string, expectedState OperationState, expectedAttempt int, ownerID string, leaseUntil time.Time) (IntentRecord, error) {
	return s.mutate(ctx, id, false, func() (IntentRecord, error) {
		return s.memory.RenewLease(ctx, id, expectedState, expectedAttempt, ownerID, leaseUntil)
	})
}

func (s *LocalStore) list(ctx context.Context, pendingOnly bool) ([]IntentRecord, error) {
	var records []IntentRecord
	err := s.lock(ctx, false, func() error {
		all, err := s.memory.ListAll(ctx)
		if err != nil {
			return err
		}
		records = records[:0]
		for _, rec := range all {
			if pendingOnly && !isPendingState(rec.State) {
				continue
			}
			records = append(records, cloneIntentRecord(rec))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(records, func(i, j int) bool { return records[i].ID < records[j].ID })
	return records, nil
}

func (s *LocalStore) ListPending(ctx context.Context) ([]IntentRecord, error) {
	return s.list(ctx, true)
}

func (s *LocalStore) ListAll(ctx context.Context) ([]IntentRecord, error) {
	return s.list(ctx, false)
}

func (s *LocalStore) DeleteIntent(ctx context.Context, id string) error {
	_, err := s.mutate(ctx, id, true, func() (IntentRecord, error) {
		return IntentRecord{}, s.memory.DeleteIntent(ctx, id)
	})
	return err
}

// drainCorruptRecords lets OrphanReconciler account for malformed records
// isolated by its latest scan, matching FileStore's observability contract.
func (s *LocalStore) drainCorruptRecords() []string {
	s.corruptMu.Lock()
	defer s.corruptMu.Unlock()
	out := append([]string(nil), s.corrupt...)
	s.corrupt = nil
	return out
}

// CorruptFiles returns every malformed filename observed by local scans.
func (s *LocalStore) CorruptFiles() []string {
	s.corruptMu.Lock()
	defer s.corruptMu.Unlock()
	return append([]string(nil), s.corruptSeen...)
}
