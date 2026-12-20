package journal

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// ReconcilerConfig configures an OrphanReconciler.
type ReconcilerConfig struct {
	PollInterval     time.Duration
	LeaseGracePeriod time.Duration
	MaxConcurrency   int
	// Handlers optionally registers per-operation handlers at construction.
	Handlers map[OperationKind]ReconcileHandler
}

// ReconcilerOptions and OrphanReconcilerConfig are aliases kept for callers
// that prefer a different descriptive name.
type ReconcilerOptions = ReconcilerConfig
type OrphanReconcilerConfig = ReconcilerConfig

// ReconcilerStats is a race-free snapshot of reconciler activity.
type ReconcilerStats struct {
	Scanned    int `json:"scanned"`
	Resumed    int `json:"resumed"`
	RolledBack int `json:"rolled_back"`
	Failed     int `json:"failed"`
	Conflicts  int `json:"conflicts"`
}

// OrphanReconciler continuously finds intents whose lease has expired and
// dispatches them to per-operation handlers.
type OrphanReconciler struct {
	Store            Store
	PollInterval     time.Duration
	LeaseGracePeriod time.Duration
	MaxConcurrency   int
	// Handlers maps an OperationKind to its reconcile handler. RegisterHandler
	// is the preferred way to populate this map.
	Handlers map[OperationKind]ReconcileHandler

	handlersMu sync.RWMutex
	statsMu    sync.Mutex
	scanned    atomic.Int64
	resumed    atomic.Int64
	rolledBack atomic.Int64
	failed     atomic.Int64
	conflicts  atomic.Int64
	now        func() time.Time
}

const (
	defaultPollInterval   = time.Second
	defaultMaxConcurrency = 4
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
			if len(v.Handlers) > 0 {
				r.Handlers = cloneHandlers(v.Handlers)
			}
		case *ReconcilerConfig:
			if v != nil {
				r.PollInterval = v.PollInterval
				r.LeaseGracePeriod = v.LeaseGracePeriod
				r.MaxConcurrency = v.MaxConcurrency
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
		Scanned:    int(r.scanned.Load()),
		Resumed:    int(r.resumed.Load()),
		RolledBack: int(r.rolledBack.Load()),
		Failed:     int(r.failed.Load()),
		Conflicts:  int(r.conflicts.Load()),
	}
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
	r.scanned.Add(int64(len(records)))

	now := r.clock()
	candidates := make([]IntentRecord, 0, len(records))
	for _, rec := range records {
		if !isPendingState(rec.State) {
			continue
		}
		if r.leaseActive(rec, now) {
			continue
		}
		if r.handlerFor(rec.Kind) == nil {
			continue
		}
		candidates = append(candidates, rec)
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
	action, handlerErr := handler(ctx, rec)
	if ctx.Err() != nil {
		return
	}

	lastErr := ""
	if handlerErr != nil {
		lastErr = handlerErr.Error()
	}

	target := rec.State
	update := false
	switch {
	case handlerErr != nil && action != ActionFailed:
		// Retryable failure: retain the in-flight state but durably record the
		// latest error via a same-state CAS.
		target = rec.State
		update = true
	case action == ActionRetry:
		if handlerErr == nil {
			return
		}
		target = rec.State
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

	updated, err := r.Store.UpdateState(ctx, rec.ID, rec.State, target, lastErr)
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
// canceled. Cancellation is a clean shutdown and returns nil.
func (r *OrphanReconciler) Start(ctx context.Context) error {
	for {
		if err := r.RunOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		timer := time.NewTimer(r.pollInterval())
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
