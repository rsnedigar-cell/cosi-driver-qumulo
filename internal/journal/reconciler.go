package journal

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// ReconcilerConfig configures an OrphanReconciler.
type ReconcilerConfig struct {
	PollInterval     time.Duration
	LeaseGracePeriod time.Duration
	MaxConcurrency   int
	// LeaseDuration bounds an in-flight claim taken before side effects. Zero
	// derives a duration from PollInterval.
	LeaseDuration time.Duration
	// MaxAttempts caps how many reconciliation attempts an intent may take
	// before it is transitioned to the terminal Failed state. Zero uses 10.
	MaxAttempts int
	// BackoffBase is the initial retry delay for a failed reconciliation and
	// for Start error retries. Zero uses one second.
	BackoffBase time.Duration
	// MaxBackoff caps exponential retry delays. Zero uses five minutes.
	MaxBackoff time.Duration
	// TerminalRetention bounds how long committed/rolled-back/failed records
	// are retained before the reconciler garbage-collects them. Zero uses 24h.
	TerminalRetention time.Duration
	// Logger receives transient Start errors; nil uses slog.Default().
	Logger *slog.Logger
	// Handlers optionally registers per-operation handlers at construction.
	Handlers map[OperationKind]ReconcileHandler
}

// ReconcilerOptions and OrphanReconcilerConfig are aliases kept for callers
// that prefer a different descriptive name.
type ReconcilerOptions = ReconcilerConfig
type OrphanReconcilerConfig = ReconcilerConfig

// ReconcilerStats is a race-free snapshot of reconciler activity.
type ReconcilerStats struct {
	Scanned      int      `json:"scanned"`
	Resumed      int      `json:"resumed"`
	RolledBack   int      `json:"rolled_back"`
	Failed       int      `json:"failed"`
	Conflicts    int      `json:"conflicts"`
	Corrupt      int      `json:"corrupt"`
	CorruptFiles []string `json:"corrupt_files,omitempty"`
}

// OrphanReconciler continuously finds intents whose lease has expired and
// dispatches them to per-operation handlers.
type OrphanReconciler struct {
	Store            Store
	PollInterval     time.Duration
	LeaseGracePeriod time.Duration
	MaxConcurrency   int
	LeaseDuration    time.Duration
	// Handlers maps an OperationKind to its reconcile handler. RegisterHandler
	// is the preferred way to populate this map.
	Handlers          map[OperationKind]ReconcileHandler
	MaxAttempts       int
	BackoffBase       time.Duration
	MaxBackoff        time.Duration
	TerminalRetention time.Duration
	Logger            *slog.Logger

	handlersMu   sync.RWMutex
	statsMu      sync.Mutex
	scanned      atomic.Int64
	resumed      atomic.Int64
	rolledBack   atomic.Int64
	failed       atomic.Int64
	conflicts    atomic.Int64
	corrupt      atomic.Int64
	corruptFiles []string
	now          func() time.Time
}

var reconcilerOwnerSeq atomic.Uint64

const (
	defaultPollInterval      = time.Second
	defaultMaxConcurrency    = 4
	defaultMaxAttempts       = 10
	defaultBackoffBase       = time.Second
	defaultMaxBackoff        = 5 * time.Minute
	defaultTerminalRetention = 24 * time.Hour
)

// NewOrphanReconciler builds a reconciler for store. Additional arguments may
// be a ReconcilerConfig, *ReconcilerConfig, durations (PollInterval then
// LeaseGracePeriod), or an int MaxConcurrency. Zero-valued settings fall back
// to safe defaults.
func NewOrphanReconciler(store Store, args ...any) *OrphanReconciler {
	r := &OrphanReconciler{
		Store:    store,
		Handlers: make(map[OperationKind]ReconcileHandler),
	}
	var durations []time.Duration
	for _, arg := range args {
		switch v := arg.(type) {
		case ReconcilerConfig:
			r.PollInterval = v.PollInterval
			r.LeaseGracePeriod = v.LeaseGracePeriod
			r.MaxConcurrency = v.MaxConcurrency
			r.LeaseDuration = v.LeaseDuration
			r.MaxAttempts = v.MaxAttempts
			r.BackoffBase = v.BackoffBase
			r.MaxBackoff = v.MaxBackoff
			r.TerminalRetention = v.TerminalRetention
			r.Logger = v.Logger
			if len(v.Handlers) > 0 {
				r.Handlers = cloneHandlers(v.Handlers)
			}
		case *ReconcilerConfig:
			if v != nil {
				r.PollInterval = v.PollInterval
				r.LeaseGracePeriod = v.LeaseGracePeriod
				r.MaxConcurrency = v.MaxConcurrency
				r.LeaseDuration = v.LeaseDuration
				r.MaxAttempts = v.MaxAttempts
				r.BackoffBase = v.BackoffBase
				r.MaxBackoff = v.MaxBackoff
				r.TerminalRetention = v.TerminalRetention
				r.Logger = v.Logger
				if len(v.Handlers) > 0 {
					r.Handlers = cloneHandlers(v.Handlers)
				}
			}
		case time.Duration:
			durations = append(durations, v)
		case int:
			if v > 0 {
				r.MaxConcurrency = v
			}
		case int64:
			if v > 0 {
				r.MaxConcurrency = int(v)
			}
		case map[OperationKind]ReconcileHandler:
			r.Handlers = cloneHandlers(v)
		}
	}
	if len(durations) > 0 {
		r.PollInterval = durations[0]
	}
	if len(durations) > 1 {
		r.LeaseGracePeriod = durations[1]
	}
	return r
}

func cloneHandlers(in map[OperationKind]ReconcileHandler) map[OperationKind]ReconcileHandler {
	out := make(map[OperationKind]ReconcileHandler, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// RegisterHandler associates a handler with an operation kind.
func (r *OrphanReconciler) RegisterHandler(kind OperationKind, handler ReconcileHandler) error {
	r.handlersMu.Lock()
	defer r.handlersMu.Unlock()
	if r.Handlers == nil {
		r.Handlers = make(map[OperationKind]ReconcileHandler)
	}
	r.Handlers[kind] = handler
	return nil
}

func (r *OrphanReconciler) handlerFor(kind OperationKind) ReconcileHandler {
	r.handlersMu.RLock()
	defer r.handlersMu.RUnlock()
	if r.Handlers == nil {
		return nil
	}
	return r.Handlers[kind]
}

func (r *OrphanReconciler) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r *OrphanReconciler) maxConcurrency() int {
	if r.MaxConcurrency <= 0 {
		return defaultMaxConcurrency
	}
	return r.MaxConcurrency
}

func (r *OrphanReconciler) pollInterval() time.Duration {
	if r.PollInterval <= 0 {
		return defaultPollInterval
	}
	return r.PollInterval
}

func (r *OrphanReconciler) claimLeaseDuration() time.Duration {
	if r.LeaseDuration > 0 {
		return r.LeaseDuration
	}
	d := r.pollInterval() * 2
	if d < time.Second {
		d = time.Second
	}
	return d
}

func (r *OrphanReconciler) maxAttempts() int {
	if r.MaxAttempts > 0 {
		return r.MaxAttempts
	}
	return defaultMaxAttempts
}

func (r *OrphanReconciler) backoffBase() time.Duration {
	if r.BackoffBase > 0 {
		return r.BackoffBase
	}
	if r.PollInterval > 0 && r.PollInterval < defaultBackoffBase {
		if r.PollInterval < 10*time.Millisecond {
			return 10 * time.Millisecond
		}
		return r.PollInterval
	}
	return defaultBackoffBase
}

func (r *OrphanReconciler) maxBackoff() time.Duration {
	if r.MaxBackoff > 0 {
		return r.MaxBackoff
	}
	return defaultMaxBackoff
}

func (r *OrphanReconciler) terminalRetention() time.Duration {
	if r.TerminalRetention > 0 {
		return r.TerminalRetention
	}
	return defaultTerminalRetention
}

func (r *OrphanReconciler) logger() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.Default()
}

func (r *OrphanReconciler) backoffDelay(attempt int) time.Duration {
	base := r.backoffBase()
	limit := r.maxBackoff()
	if base <= 0 {
		base = defaultBackoffBase
	}
	if limit <= 0 {
		limit = defaultMaxBackoff
	}
	delay := base
	for i := 1; i < attempt && delay < limit; i++ {
		if delay > limit/2 {
			delay = limit
			break
		}
		delay *= 2
	}
	if delay > limit {
		delay = limit
	}
	return delay
}

func (r *OrphanReconciler) markAttemptLimit(ctx context.Context, rec IntentRecord) {
	lastErr := fmt.Sprintf("journal: attempt limit %d reached", r.maxAttempts())
	var (
		updated IntentRecord
		err     error
	)
	if rec.OwnerID != "" {
		updated, err = r.Store.UpdateStateFenced(ctx, rec.ID, rec.State, StateFailed, lastErr, rec.Attempt, rec.OwnerID, time.Time{})
	} else {
		updated, err = r.Store.UpdateState(ctx, rec.ID, rec.State, StateFailed, lastErr)
	}
	if err != nil {
		if errors.Is(err, ErrStateConflict) {
			r.conflicts.Add(1)
		}
		return
	}
	if updated.State == StateFailed {
		r.failed.Add(1)
	}
}

func (r *OrphanReconciler) gcTerminalRecords(ctx context.Context, now time.Time) {
	retention := r.terminalRetention()
	if retention <= 0 {
		return
	}
	records, err := r.Store.ListAll(ctx)
	if err != nil {
		return
	}
	cutoff := now.Add(-retention)
	for _, rec := range records {
		if isPendingState(rec.State) {
			continue
		}
		if rec.UpdatedAt.IsZero() || rec.UpdatedAt.After(cutoff) {
			continue
		}
		if err := r.Store.DeleteIntent(ctx, rec.ID); err != nil && !errors.Is(err, ErrIntentNotFound) {
			r.logger().Warn("journal: failed to garbage-collect terminal intent", "id", rec.ID, "err", err)
		}
	}
}

func nextReconcilerOwnerID() string {
	return fmt.Sprintf("reconciler-%d-%d", os.Getpid(), reconcilerOwnerSeq.Add(1))
}

func (r *OrphanReconciler) leaseActive(rec IntentRecord, now time.Time) bool {
	if rec.LeaseUntil.IsZero() {
		return false
	}
	return now.Before(rec.LeaseUntil.Add(r.LeaseGracePeriod))
}

// Stats returns a point-in-time snapshot of reconciler counters.
func (r *OrphanReconciler) Stats() ReconcilerStats {
	r.statsMu.Lock()
	defer r.statsMu.Unlock()
	return ReconcilerStats{
		Scanned:      int(r.scanned.Load()),
		Resumed:      int(r.resumed.Load()),
		RolledBack:   int(r.rolledBack.Load()),
		Failed:       int(r.failed.Load()),
		Conflicts:    int(r.conflicts.Load()),
		Corrupt:      int(r.corrupt.Load()),
		CorruptFiles: append([]string(nil), r.corruptFiles...),
	}
}

func (r *OrphanReconciler) reportCorruptRecords() {
	reporter, ok := r.Store.(interface{ drainCorruptRecords() []string })
	if !ok {
		return
	}
	bad := reporter.drainCorruptRecords()
	if len(bad) == 0 {
		return
	}
	r.corrupt.Add(int64(len(bad)))
	r.statsMu.Lock()
	for _, name := range bad {
		seen := false
		for _, existing := range r.corruptFiles {
			if existing == name {
				seen = true
				break
			}
		}
		if !seen {
			r.corruptFiles = append(r.corruptFiles, name)
		}
	}
	r.statsMu.Unlock()
}

// RunOnce scans the store and reconciles one batch of expired non-terminal
// intents, bounding handler concurrency by MaxConcurrency.
func (r *OrphanReconciler) RunOnce(ctx context.Context) error {
	if r == nil {
		return errors.New("journal: nil reconciler")
	}
	if r.Store == nil {
		return errors.New("journal: reconciler has no store")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	records, err := r.Store.ListPending(ctx)
	if err != nil {
		return err
	}
	r.reportCorruptRecords()
	r.scanned.Add(int64(len(records)))

	now := r.clock()
	r.gcTerminalRecords(ctx, now)
	candidates := make([]IntentRecord, 0, len(records))
	attemptLimited := make([]IntentRecord, 0)
	for _, rec := range records {
		if !isPendingState(rec.State) {
			continue
		}
		if r.leaseActive(rec, now) {
			continue
		}
		if !rec.NextAttemptAt.IsZero() && now.Before(rec.NextAttemptAt) {
			continue
		}
		if rec.Attempt >= r.maxAttempts() {
			attemptLimited = append(attemptLimited, rec)
			continue
		}
		if r.handlerFor(rec.Kind) == nil {
			continue
		}
		candidates = append(candidates, rec)
	}
	for _, rec := range attemptLimited {
		r.markAttemptLimit(ctx, rec)
	}
	if len(candidates) == 0 {
		return nil
	}

	limit := r.maxConcurrency()
	if limit > len(candidates) {
		limit = len(candidates)
	}
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for _, rec := range candidates {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		}
		wg.Add(1)
		go func(rec IntentRecord) {
			defer wg.Done()
			defer func() { <-sem }()
			r.processIntent(ctx, rec)
		}(rec)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func (r *OrphanReconciler) processIntent(ctx context.Context, rec IntentRecord) {
	handler := r.handlerFor(rec.Kind)
	if handler == nil {
		return
	}

	leaseDuration := r.claimLeaseDuration()
	claimed, err := r.Store.ClaimIntent(
		ctx,
		rec.ID,
		rec.State,
		rec.Attempt,
		nextReconcilerOwnerID(),
		r.clock().Add(leaseDuration),
	)
	if err != nil {
		if errors.Is(err, ErrStateConflict) {
			r.conflicts.Add(1)
		}
		return
	}

	// Bound handler execution to the claim lease. A heartbeat renews the lease
	// while the handler runs; if renewal loses ownership or the lease expires
	// the handler context is canceled and its outcome is never written back.
	handlerCtx, cancelHandler := context.WithCancel(ctx)
	defer cancelHandler()
	leaseTimer := time.AfterFunc(leaseDuration, cancelHandler)
	defer leaseTimer.Stop()

	claimedState := claimed.State
	claimedAttempt := claimed.Attempt
	claimedOwner := claimed.OwnerID
	leaseUntil := claimed.LeaseUntil

	heartbeatDone := make(chan struct{})
	go func() {
		defer close(heartbeatDone)
		interval := leaseDuration / 3
		if interval < 5*time.Millisecond {
			interval = 5 * time.Millisecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-handlerCtx.Done():
				return
			case <-ticker.C:
			}
			renewCtx, cancel := context.WithTimeout(handlerCtx, interval+time.Second)
			nextLease := r.clock().Add(leaseDuration)
			renewed, renewErr := r.Store.RenewLease(renewCtx, claimed.ID, claimedState, claimedAttempt, claimedOwner, nextLease)
			cancel()
			if renewErr != nil {
				if errors.Is(renewErr, ErrStateConflict) {
					cancelHandler()
					return
				}
				continue
			}
			leaseUntil = renewed.LeaseUntil
			remaining := leaseDuration
			if !leaseUntil.IsZero() {
				if d := leaseUntil.Sub(r.clock()); d > 0 {
					remaining = d
				}
			}
			leaseTimer.Reset(remaining)
		}
	}()

	type handlerResult struct {
		action ReconcileAction
		err    error
	}
	resultCh := make(chan handlerResult, 1)
	go func() {
		action, handlerErr := handler(handlerCtx, claimed)
		resultCh <- handlerResult{action: action, err: handlerErr}
	}()

	var result handlerResult
	leaseLost := false
	select {
	case result = <-resultCh:
	case <-handlerCtx.Done():
		leaseLost = true
	}
	cancelHandler()
	<-heartbeatDone
	if leaseLost {
		if ctx.Err() == nil {
			// Lease expired or ownership was lost; a stale owner must never
			// overwrite the new owner's state.
			r.conflicts.Add(1)
		}
		return
	}
	if ctx.Err() != nil {
		return
	}

	action, handlerErr := result.action, result.err
	lastErr := ""
	if handlerErr != nil {
		lastErr = handlerErr.Error()
	}

	target := claimedState
	update := false
	var nextAttemptAt time.Time
	switch {
	case handlerErr != nil && action != ActionFailed:
		// Retryable failure: retain the in-flight state but durably record the
		// latest error via a fenced CAS and schedule exponential backoff.
		target = claimedState
		nextAttemptAt = r.clock().Add(r.backoffDelay(claimedAttempt))
		update = true
	case action == ActionRetry:
		if handlerErr == nil {
			return
		}
		target = claimedState
		nextAttemptAt = r.clock().Add(r.backoffDelay(claimedAttempt))
		update = true
	case action == ActionCommitted:
		target = StateCommitted
		update = true
	case action == ActionRolledBack:
		target = StateRolledBack
		update = true
	case action == ActionFailed:
		target = StateFailed
		update = true
	default:
		return
	}
	if !update {
		return
	}

	updated, err := r.Store.UpdateStateFenced(ctx, claimed.ID, claimedState, target, lastErr, claimedAttempt, claimedOwner, nextAttemptAt)
	if err != nil {
		if errors.Is(err, ErrStateConflict) {
			r.conflicts.Add(1)
		}
		return
	}
	switch updated.State {
	case StateCommitted:
		r.resumed.Add(1)
	case StateRolledBack:
		r.rolledBack.Add(1)
	case StateFailed:
		r.failed.Add(1)
	}
}

// Start runs reconciliation immediately and then on PollInterval until ctx is
// canceled. Cancellation is a clean shutdown and returns nil. Transient scan
// or handler errors are logged and retried with bounded exponential backoff
// rather than terminating reconciliation for the life of the process.
func (r *OrphanReconciler) Start(ctx context.Context) error {
	errorStreak := 0
	for {
		err := r.RunOnce(ctx)
		if ctx.Err() != nil {
			return nil
		}
		var delay time.Duration
		if err != nil {
			errorStreak++
			delay = r.backoffDelay(errorStreak)
			r.logger().Warn("journal: reconciliation pass failed; retrying", "error", err, "retry_in", delay.String(), "error_streak", errorStreak)
		} else {
			errorStreak = 0
			delay = r.pollInterval()
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
