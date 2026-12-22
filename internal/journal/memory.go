package journal

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	// ErrStateConflict is returned when an optimistic-concurrency state
	// transition observes a different current state than expected.
	ErrStateConflict = errors.New("journal: intent state conflict")
	// ErrIntentExists is returned when PutIntent is called for an ID that is
	// already present in the store.
	ErrIntentExists = errors.New("journal: intent already exists")
	// ErrIntentNotFound is returned when an intent ID is absent from the store.
	ErrIntentNotFound = errors.New("journal: intent not found")
	// ErrInvalidIntentID is returned when an intent ID is not a single safe
	// filename component.
	ErrInvalidIntentID = errors.New("journal: invalid intent id")
)

var safeIntentIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// validateIntentID rejects path separators, traversal sequences, control
// characters and other values that cannot safely be used as a filename.
func validateIntentID(id string) error {
	if id == "" || len(id) > 128 || strings.Contains(id, "..") || !safeIntentIDPattern.MatchString(id) {
		return fmt.Errorf("%w: %q", ErrInvalidIntentID, id)
	}
	return nil
}

func validateOperationState(state OperationState) error {
	switch state {
	case StatePending, StateCommitting, StateCommitted, StateRollingBack, StateRolledBack, StateFailed:
		return nil
	default:
		return fmt.Errorf("journal: invalid operation state %q", state)
	}
}

func validateIntentRecord(rec IntentRecord) error {
	if err := validateIntentID(rec.ID); err != nil {
		return err
	}
	if strings.TrimSpace(string(rec.Kind)) == "" {
		return fmt.Errorf("journal: intent %q has an empty operation kind", rec.ID)
	}
	if err := validateOperationState(rec.State); err != nil {
		return fmt.Errorf("journal: intent %q: %w", rec.ID, err)
	}
	return nil
}

// isPendingState reports whether a record is still owned by an in-flight
// write-ahead operation and therefore needs reconciliation once its lease is
// no longer active.
func isPendingState(state OperationState) bool {
	switch state {
	case StatePending, StateCommitting, StateRollingBack:
		return true
	default:
		return false
	}
}

func cloneIntentRecord(rec IntentRecord) IntentRecord {
	clone := rec
	if rec.Metadata != nil {
		clone.Metadata = make(map[string]string, len(rec.Metadata))
		for k, v := range rec.Metadata {
			clone.Metadata[k] = v
		}
	}
	return clone
}

// MemoryStore is a thread-safe in-memory Store with optimistic concurrency on
// UpdateState. It is primarily useful for tests and as a reference backend.
type MemoryStore struct {
	mu      sync.RWMutex
	records map[string]IntentRecord
	now     func() time.Time
}

// NewMemoryStore constructs an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		records: make(map[string]IntentRecord),
		now:     time.Now,
	}
}

func (s *MemoryStore) clock() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// PutIntent inserts a new record. Duplicate IDs fail with ErrIntentExists.
func (s *MemoryStore) PutIntent(ctx context.Context, rec IntentRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateIntentRecord(rec); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.records == nil {
		s.records = make(map[string]IntentRecord)
	}
	if _, exists := s.records[rec.ID]; exists {
		return ErrIntentExists
	}
	s.records[rec.ID] = cloneIntentRecord(rec)
	return nil
}

// GetIntent returns a deep copy of the stored record.
func (s *MemoryStore) GetIntent(ctx context.Context, id string) (IntentRecord, error) {
	if err := ctx.Err(); err != nil {
		return IntentRecord{}, err
	}
	if err := validateIntentID(id); err != nil {
		return IntentRecord{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[id]
	if !ok {
		return IntentRecord{}, ErrIntentNotFound
	}
	return cloneIntentRecord(rec), nil
}

// UpdateState atomically transitions id from expectedState to nextState. A
// mismatched current state returns ErrStateConflict without modifying the
// record. Successful transitions bump Attempt and UpdatedAt.
func (s *MemoryStore) UpdateState(ctx context.Context, id string, expectedState, nextState OperationState, lastErr string) (IntentRecord, error) {
	if err := ctx.Err(); err != nil {
		return IntentRecord{}, err
	}
	if err := validateIntentID(id); err != nil {
		return IntentRecord{}, err
	}
	if err := validateOperationState(expectedState); err != nil {
		return IntentRecord{}, err
	}
	if err := validateOperationState(nextState); err != nil {
		return IntentRecord{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	if !ok {
		return IntentRecord{}, ErrIntentNotFound
	}
	if rec.State != expectedState {
		return IntentRecord{}, ErrStateConflict
	}
	rec.State = nextState
	rec.LastError = lastErr
	rec.Attempt++
	rec.UpdatedAt = s.clock()
	s.records[id] = cloneIntentRecord(rec)
	return cloneIntentRecord(rec), nil
}

// ClaimIntent atomically claims an intent for reconciliation. A mismatched
// state or attempt returns ErrStateConflict without modifying the record.
func (s *MemoryStore) ClaimIntent(ctx context.Context, id string, expectedState OperationState, expectedAttempt int, ownerID string, leaseUntil time.Time) (IntentRecord, error) {
	if err := ctx.Err(); err != nil {
		return IntentRecord{}, err
	}
	if err := validateIntentID(id); err != nil {
		return IntentRecord{}, err
	}
	if err := validateOperationState(expectedState); err != nil {
		return IntentRecord{}, err
	}
	if strings.TrimSpace(ownerID) == "" {
		return IntentRecord{}, errors.New("journal: claim owner id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	if !ok {
		return IntentRecord{}, ErrIntentNotFound
	}
	if rec.State != expectedState || rec.Attempt != expectedAttempt {
		return IntentRecord{}, ErrStateConflict
	}
	rec.OwnerID = ownerID
	rec.Attempt++
	rec.LeaseUntil = leaseUntil
	rec.UpdatedAt = s.clock()
	s.records[id] = cloneIntentRecord(rec)
	return cloneIntentRecord(rec), nil
}

// ListPending returns deep copies of all non-terminal records, sorted by ID.
func (s *MemoryStore) ListPending(ctx context.Context) ([]IntentRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]IntentRecord, 0)
	for _, rec := range s.records {
		if isPendingState(rec.State) {
			out = append(out, cloneIntentRecord(rec))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ListAll returns deep copies of every record sorted by ID.
func (s *MemoryStore) ListAll(ctx context.Context) ([]IntentRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]IntentRecord, 0, len(s.records))
	for _, rec := range s.records {
		out = append(out, cloneIntentRecord(rec))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *MemoryStore) UpdateStateFenced(ctx context.Context, id string, expectedState, nextState OperationState, lastErr string, expectedAttempt int, ownerID string, nextAttemptAt time.Time) (IntentRecord, error) {
	if err := ctx.Err(); err != nil {
		return IntentRecord{}, err
	}
	if err := validateIntentID(id); err != nil {
		return IntentRecord{}, err
	}
	if err := validateOperationState(expectedState); err != nil {
		return IntentRecord{}, err
	}
	if err := validateOperationState(nextState); err != nil {
		return IntentRecord{}, err
	}
	if strings.TrimSpace(ownerID) == "" {
		return IntentRecord{}, errors.New("journal: fenced update owner id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	if !ok {
		return IntentRecord{}, ErrIntentNotFound
	}
	if rec.State != expectedState || rec.Attempt != expectedAttempt || rec.OwnerID != ownerID {
		return IntentRecord{}, ErrStateConflict
	}
	rec.State = nextState
	rec.LastError = lastErr
	rec.Attempt++
	rec.UpdatedAt = s.clock()
	rec.NextAttemptAt = nextAttemptAt
	s.records[id] = cloneIntentRecord(rec)
	return cloneIntentRecord(rec), nil
}

func (s *MemoryStore) RenewLease(ctx context.Context, id string, expectedState OperationState, expectedAttempt int, ownerID string, leaseUntil time.Time) (IntentRecord, error) {
	if err := ctx.Err(); err != nil {
		return IntentRecord{}, err
	}
	if err := validateIntentID(id); err != nil {
		return IntentRecord{}, err
	}
	if err := validateOperationState(expectedState); err != nil {
		return IntentRecord{}, err
	}
	if strings.TrimSpace(ownerID) == "" {
		return IntentRecord{}, errors.New("journal: lease renewal owner id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[id]
	if !ok {
		return IntentRecord{}, ErrIntentNotFound
	}
	if rec.State != expectedState || rec.Attempt != expectedAttempt || rec.OwnerID != ownerID {
		return IntentRecord{}, ErrStateConflict
	}
	rec.LeaseUntil = leaseUntil
	rec.UpdatedAt = s.clock()
	s.records[id] = cloneIntentRecord(rec)
	return cloneIntentRecord(rec), nil
}

// DeleteIntent removes a record. Missing IDs return ErrIntentNotFound.
func (s *MemoryStore) DeleteIntent(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateIntentID(id); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.records[id]; !ok {
		return ErrIntentNotFound
	}
	delete(s.records, id)
	return nil
}
