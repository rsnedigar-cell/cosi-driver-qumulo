// Package journal implements a durable write-ahead intent journal and orphan
// reconciler so transient control-plane failures never wedge bucket, grant, or
// volume claims.
package journal

import (
	"context"
	"time"
)

// OperationKind identifies the lifecycle operation recorded in an intent entry.
type OperationKind string

const (
	OpCreateBucket   OperationKind = "create_bucket"
	OpDeleteBucket   OperationKind = "delete_bucket"
	OpGrantAccess    OperationKind = "grant_access"
	OpRevokeAccess   OperationKind = "revoke_access"
	OpCreateVolume   OperationKind = "create_volume"
	OpDeleteVolume   OperationKind = "delete_volume"
	OpExpandVolume   OperationKind = "expand_volume"
	OpCreateSnapshot OperationKind = "create_snapshot"
	OpDeleteSnapshot OperationKind = "delete_snapshot"
)

// OperationState tracks the write-ahead lifecycle of a recorded intent.
type OperationState string

const (
	StatePending     OperationState = "pending"
	StateCommitting  OperationState = "committing"
	StateCommitted   OperationState = "committed"
	StateRollingBack OperationState = "rolling_back"
	StateRolledBack  OperationState = "rolled_back"
	StateFailed      OperationState = "failed"
)

// IntentRecord is the durable write-ahead record persisted before the first
// mutating call against Qumulo Core.
type IntentRecord struct {
	ID          string            `json:"id"`
	Kind        OperationKind     `json:"kind"`
	State       OperationState    `json:"state"`
	ResourceKey string            `json:"resource_key"`
	TargetPath  string            `json:"target_path,omitempty"`
	OwnerID     string            `json:"owner_id,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	Attempt     int               `json:"attempt"`
	LastError   string            `json:"last_error,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
	LeaseUntil  time.Time         `json:"lease_until"`
	// NextAttemptAt delays retrying a failed intent until the backoff
	// window elapses. Zero means immediately eligible once the lease expires.
	NextAttemptAt time.Time `json:"next_attempt_at,omitempty"`
}

// Store persists write-ahead intent records durably.
type Store interface {
	PutIntent(ctx context.Context, rec IntentRecord) error
	GetIntent(ctx context.Context, id string) (IntentRecord, error)
	UpdateState(ctx context.Context, id string, expectedState, nextState OperationState, lastErr string) (IntentRecord, error)
	// ClaimIntent atomically takes ownership of an intent matching the expected
	// state and attempt, advancing OwnerID, Attempt and LeaseUntil. A stale
	// expectation returns ErrStateConflict without modifying the record.
	ClaimIntent(ctx context.Context, id string, expectedState OperationState, expectedAttempt int, ownerID string, leaseUntil time.Time) (IntentRecord, error)
	// UpdateStateFenced transitions id only when the stored state, attempt and
	// owner still match the caller's claim. A takeover or stale writer gets
	// ErrStateConflict without modifying the record.
	UpdateStateFenced(ctx context.Context, id string, expectedState, nextState OperationState, lastErr string, expectedAttempt int, ownerID string, nextAttemptAt time.Time) (IntentRecord, error)
	// RenewLease extends the lease on an active claim without advancing its
	// attempt. A stale owner or attempt gets ErrStateConflict.
	RenewLease(ctx context.Context, id string, expectedState OperationState, expectedAttempt int, ownerID string, leaseUntil time.Time) (IntentRecord, error)
	ListPending(ctx context.Context) ([]IntentRecord, error)
	// ListAll returns every record including terminal records (used by GC).
	ListAll(ctx context.Context) ([]IntentRecord, error)
	DeleteIntent(ctx context.Context, id string) error
}

// ReconcileAction tells the orphan reconciler how a handler resolved an intent.
type ReconcileAction int

const (
	ActionRetry ReconcileAction = iota
	ActionCommitted
	ActionRolledBack
	ActionFailed
)

// ReconcileHandler resumes or rolls back an orphaned intent record.
type ReconcileHandler func(ctx context.Context, rec IntentRecord) (ReconcileAction, error)
