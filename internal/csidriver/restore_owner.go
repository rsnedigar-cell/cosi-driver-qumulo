package csidriver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Restore ownership across controller replicas.
//
// Both packages run two controller replicas, and a restore job is detached
// from the RPC (and from sidecar leadership) that started it. A job that
// outlives its leader must never write into a volume that another replica
// has since restored and published. Three rules enforce that:
//
//  1. Ownership. Before a job starts, the controller makes the pending claim
//     its own with an ETag-conditional rewrite to
//     "…; restore=pending; owner=<this process's token>; lease=<n+1>". Only
//     one replica can win that rewrite, and only the owner can publish
//     (owned→published) or discard (owned→deletion) the claim, again with
//     conditional rewrites of its exact owned state.
//  2. Lease. While its job runs, the owner renews the claim every
//     restoreRenewInterval (lease n → n+1). Every destination write first
//     checks that the last successful renewal started less than
//     restoreWriteWindow ago and that the claim has not been lost; once the
//     window passes without a renewal the job cancels its in-flight requests
//     and stops. A replica that finds the claim owned by another token takes
//     it over only after it has itself observed the identical owned state,
//     unchanged, for restoreLeaseDuration (its own monotonic clock; no
//     cross-host clock comparison). restoreLeaseDuration exceeds the write
//     window by more than the REST client's request timeout, so the old
//     owner has stopped writing before a takeover can happen.
//     A job that fails for any other reason releases the claim
//     (owned → unowned, lease n+1) after all of its requests have returned,
//     so any replica may resume it at once.
//  3. Results. A job result is never trusted across an ownership change. A
//     job that lost its claim reports errRestoreOwnershipLost, deletes
//     nothing, and its result is dropped; the next CreateVolume re-reads the
//     claim. A verified copy whose publish failed is republished only while
//     the claim still carries this process's token.
//
// A replica that restarts gets a new token, so it takes over its own
// abandoned claim through the same lease expiry as any other replica.

const (
	defaultRestoreLeaseDuration = 2 * time.Minute
	defaultRestoreRenewInterval = 20 * time.Second
	defaultRestoreWriteWindow   = time.Minute

	// restoreFailureMemory bounds how long a permanent restore failure is
	// answered from memory instead of re-creating, re-copying and (for
	// deleteData volumes) re-deleting staging on every provisioner retry.
	restoreFailureMemory        = 10 * time.Minute
	maxRememberedRestoreEntries = 1024
)

// restoreJob is one in-process snapshot copy. It runs on a context detached
// from the RPC that started it (bounded by Config.RestoreTimeout), so a
// CreateVolume retry after a provisioner timeout joins the running copy
// instead of cancelling and restarting it. Its fields are written by the job
// goroutine before done is closed.
type restoreJob struct {
	done   chan struct{}
	cancel context.CancelFunc
	err    error
	// copied reports that the tree was copied and verified and only
	// publishing failed; owner is the claim state the job held at the end.
	copied bool
	owner  restoreClaimState
}

type restoreObservation struct {
	state restoreClaimState
	at    time.Time
}

type restoreFailure struct {
	err error
	at  time.Time
}

type restoreLeaseTiming struct {
	lease, renew, window time.Duration
}

func (d *Driver) restoreTiming() restoreLeaseTiming {
	t := restoreLeaseTiming{lease: d.restoreLeaseDuration, renew: d.restoreRenewInterval, window: d.restoreWriteWindow}
	if t.lease <= 0 || t.renew <= 0 || t.window <= 0 || t.renew >= t.window || t.window >= t.lease {
		return restoreLeaseTiming{lease: defaultRestoreLeaseDuration, renew: defaultRestoreRenewInterval, window: defaultRestoreWriteWindow}
	}
	return t
}

func (d *Driver) restoreTimeout() time.Duration {
	if d.cfg.RestoreTimeout > 0 {
		return d.cfg.RestoreTimeout
	}
	return DefaultRestoreTimeout
}

func newRestoreOwnerToken() string {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		// crypto/rand does not fail on supported platforms; a time-derived
		// token still differs between processes.
		return fmt.Sprintf("%016x", uint64(time.Now().UnixNano()))
	}
	return hex.EncodeToString(raw[:])
}

// restoreOwnerToken identifies this controller process in restore claims.
func (d *Driver) restoreOwnerToken() string {
	d.restoreMu.Lock()
	defer d.restoreMu.Unlock()
	if d.restoreToken == "" {
		d.restoreToken = newRestoreOwnerToken()
	}
	return d.restoreToken
}

func restoreJobKey(h volumeHandle) string {
	return h.SpecFingerprint + "\x00" + h.DirectoryID + "\x00" + h.ResourceID
}

func (d *Driver) currentRestoreJob(key string) *restoreJob {
	d.restoreMu.Lock()
	defer d.restoreMu.Unlock()
	return d.restores[key]
}

func (d *Driver) forgetRestore(key string, job *restoreJob) {
	d.restoreMu.Lock()
	defer d.restoreMu.Unlock()
	if d.restores[key] == job {
		delete(d.restores, key)
	}
}

// restoreLeaseExpired records an observation of a foreign owned state and
// reports whether this process has seen that exact state, unchanged, for at
// least the lease duration. The owner renews by changing the lease number,
// so an unchanged state means the owner has stopped renewing.
func (d *Driver) restoreLeaseExpired(key string, state restoreClaimState) bool {
	now := time.Now()
	lease := d.restoreTiming().lease
	d.restoreMu.Lock()
	defer d.restoreMu.Unlock()
	if d.restoreSeen == nil {
		d.restoreSeen = map[string]restoreObservation{}
	}
	if seen, ok := d.restoreSeen[key]; ok && seen.state == state {
		return now.Sub(seen.at) >= lease
	}
	if len(d.restoreSeen) >= maxRememberedRestoreEntries {
		for k, seen := range d.restoreSeen {
			if now.Sub(seen.at) >= 10*lease {
				delete(d.restoreSeen, k)
			}
		}
	}
	d.restoreSeen[key] = restoreObservation{state: state, at: now}
	return false
}

func (d *Driver) forgetRestoreObservation(key string) {
	d.restoreMu.Lock()
	defer d.restoreMu.Unlock()
	delete(d.restoreSeen, key)
}

func (d *Driver) rememberRestoreFailure(fingerprint string, err error) {
	now := time.Now()
	d.restoreMu.Lock()
	defer d.restoreMu.Unlock()
	if d.restoreFailures == nil {
		d.restoreFailures = map[string]restoreFailure{}
	}
	if len(d.restoreFailures) >= maxRememberedRestoreEntries {
		for k, f := range d.restoreFailures {
			if now.Sub(f.at) >= restoreFailureMemory {
				delete(d.restoreFailures, k)
			}
		}
		if len(d.restoreFailures) >= maxRememberedRestoreEntries {
			return
		}
	}
	d.restoreFailures[fingerprint] = restoreFailure{err: err, at: now}
}

// recentRestoreFailure returns a permanent failure recorded for the identical
// immutable volume specification (which binds the snapshot identity and the
// capacity) within restoreFailureMemory. A snapshot is immutable, so the same
// request would fail the same way again.
func (d *Driver) recentRestoreFailure(fingerprint string) error {
	d.restoreMu.Lock()
	defer d.restoreMu.Unlock()
	f, ok := d.restoreFailures[fingerprint]
	if !ok {
		return nil
	}
	if time.Since(f.at) >= restoreFailureMemory {
		delete(d.restoreFailures, fingerprint)
		return nil
	}
	return f.err
}

func isRestoreClaimGone(err error) bool {
	return errors.Is(err, errVolumeIdentityChanged) || errors.Is(err, errVolumeResourceMissing) || errors.Is(err, errVolumeNotFound)
}

var errRestoreInProgressElsewhere = status.Error(codes.Aborted, "a snapshot restore into this volume is running on another controller replica; retry later")

// acquireRestoreClaim makes the pending claim this process's own. An unowned
// claim, or one carrying this process's token (no job of this process runs
// for it, because callers join or forget the in-process job first), is taken
// immediately; a claim owned by another token only after its lease expired.
// It returns a published state when the claim was published meanwhile.
func (d *Driver) acquireRestoreClaim(ctx context.Context, backend storageBackend, key string, h volumeHandle, state restoreClaimState) (restoreClaimState, time.Time, error) {
	token := d.restoreOwnerToken()
	for attempt := 0; attempt < 3; attempt++ {
		if state.Published {
			return state, time.Time{}, nil
		}
		if state.Owner != "" && state.Owner != token && !d.restoreLeaseExpired(key, state) {
			return restoreClaimState{}, time.Time{}, errRestoreInProgressElsewhere
		}
		next := restoreClaimState{Owner: token, Lease: state.Lease + 1}
		start := time.Now()
		err := backend.TransitionRestoreClaim(ctx, h, state, next)
		if err == nil {
			d.forgetRestoreObservation(key)
			if state.Owner != "" && state.Owner != token {
				d.log.Info("took over a snapshot restore whose owner stopped renewing its claim", "path", h.FSPath, "previousOwner", state.Owner, "lease", state.Lease)
			}
			return next, start, nil
		}
		if !errors.Is(err, errVolumeIdentityChanged) {
			return restoreClaimState{}, time.Time{}, toGRPCError(err)
		}
		// Someone else changed the claim; re-read and decide again.
		if state, err = backend.RestoreClaim(ctx, h); err != nil {
			return restoreClaimState{}, time.Time{}, toGRPCError(err)
		}
	}
	return restoreClaimState{}, time.Time{}, errRestoreInProgressElsewhere
}

// publishRestore is the owner's conditional owned→published transition.
func publishRestore(ctx context.Context, backend storageBackend, h volumeHandle, owned restoreClaimState) error {
	published := restoreClaimState{Published: true}
	err := backend.TransitionRestoreClaim(ctx, h, owned, published)
	if err == nil || !errors.Is(err, errVolumeIdentityChanged) {
		return err
	}
	// A renewal whose response was lost may have advanced our own lease.
	current, readErr := backend.RestoreClaim(ctx, h)
	switch {
	case readErr != nil:
		return fmt.Errorf("%w: %v", errRestoreOwnershipLost, err)
	case current.Published:
		return nil
	case current.Owner == owned.Owner && current.Lease > owned.Lease:
		return backend.TransitionRestoreClaim(ctx, h, current, published)
	default:
		return fmt.Errorf("%w: claim is now %s", errRestoreOwnershipLost, current)
	}
}

// restoreLease keeps an owned claim alive while its job runs and backs the
// job's write gate.
type restoreLease struct {
	backend storageBackend
	h       volumeHandle
	timing  restoreLeaseTiming
	cancel  context.CancelFunc
	log     *slog.Logger

	mu        sync.Mutex
	state     restoreClaimState
	renewedAt time.Time
	lost      error

	stopOnce sync.Once
	stopCh   chan struct{}
	stopped  chan struct{}
}

func newRestoreLease(backend storageBackend, h volumeHandle, owned restoreClaimState, ownedAt time.Time, timing restoreLeaseTiming, cancel context.CancelFunc, log *slog.Logger) *restoreLease {
	return &restoreLease{
		backend: backend, h: h, timing: timing, cancel: cancel, log: log,
		state: owned, renewedAt: ownedAt,
		stopCh: make(chan struct{}), stopped: make(chan struct{}),
	}
}

// check is the job's write gate.
func (l *restoreLease) check() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lost != nil {
		return l.lost
	}
	if age := time.Since(l.renewedAt); age >= l.timing.window {
		return fmt.Errorf("%w: ownership was last confirmed %s ago", errRestoreOwnershipLost, age.Round(time.Millisecond))
	}
	return nil
}

func (l *restoreLease) run(ctx context.Context) {
	defer close(l.stopped)
	ticker := time.NewTicker(l.timing.renew)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-l.stopCh:
			return
		case <-ticker.C:
		}
		if !l.renew(ctx) {
			return
		}
	}
}

// renew advances the lease; it reports false once ownership is lost.
func (l *restoreLease) renew(ctx context.Context) bool {
	l.mu.Lock()
	from := l.state
	l.mu.Unlock()
	next := from
	next.Lease++
	start := time.Now()
	renewCtx, cancel := context.WithTimeout(ctx, l.timing.renew)
	err := l.backend.TransitionRestoreClaim(renewCtx, l.h, from, next)
	cancel()

	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case err == nil:
		l.state, l.renewedAt = next, start
		return true
	case isRestoreClaimGone(err):
		l.lost = fmt.Errorf("%w: %v", errRestoreOwnershipLost, err)
	case time.Since(l.renewedAt) >= l.timing.window:
		l.lost = fmt.Errorf("%w: ownership lease could not be renewed: %v", errRestoreOwnershipLost, err)
	default:
		l.log.Warn("could not renew snapshot restore ownership; retrying", "path", l.h.FSPath, "err", err)
		return true
	}
	// Self-fence: stop the job and cancel its in-flight requests now, well
	// before another replica may take the claim over.
	l.log.Warn("snapshot restore lost ownership of its claim; stopping without deleting anything", "path", l.h.FSPath, "err", l.lost)
	l.cancel()
	return false
}

// stop ends renewal and returns the last owned state and any loss.
func (l *restoreLease) stop() (restoreClaimState, error) {
	l.stopOnce.Do(func() { close(l.stopCh) })
	<-l.stopped
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.state, l.lost
}

// startRestoreJob runs the copy, then the publish (or, after a permanent
// failure, the discard) of an owned claim, in the background.
func (d *Driver) startRestoreJob(key string, backend storageBackend, h volumeHandle, opts volumeOptions, req restoreRequest, owned restoreClaimState, ownedAt time.Time) *restoreJob {
	jobCtx, cancel := context.WithTimeout(context.Background(), d.restoreTimeout())
	job := &restoreJob{done: make(chan struct{}), cancel: cancel, owner: owned}
	lease := newRestoreLease(backend, h, owned, ownedAt, d.restoreTiming(), cancel, d.log)
	req.Gate = lease.check

	d.restoreMu.Lock()
	if d.restores == nil {
		d.restores = map[string]*restoreJob{}
	}
	d.restores[key] = job
	d.restoreMu.Unlock()

	go lease.run(jobCtx)
	go func() {
		defer close(job.done)
		defer cancel()
		err := backend.RestoreSnapshot(jobCtx, req)
		final, lost := lease.stop()
		job.owner = final
		// A job that lost its claim may report any error its cancelled
		// requests produced; ownership loss is what it must report.
		if lost != nil {
			err = lost
		} else if errors.Is(err, errRestoreOwnershipLost) {
			// The write gate closed before a renewal noticed.
			lost = err
		}
		finishCtx, finishCancel := context.WithTimeout(context.Background(), restoreCleanupTimeout)
		defer finishCancel()
		switch {
		case err == nil:
			if err = publishRestore(finishCtx, backend, h, final); err != nil {
				job.copied = !errors.Is(err, errRestoreOwnershipLost)
			}
		case lost != nil:
			// Never delete or publish what another replica may own now.
		default:
			if isPermanentRestoreError(err) {
				d.rememberRestoreFailure(h.SpecFingerprint, err)
				if opts.DeleteData {
					d.abandonRestore(finishCtx, backend, h, opts, final, err)
					break
				}
				d.log.Warn("unrecoverable snapshot restore kept because deleteData=false; remove it manually", "path", h.FSPath, "resource", h.ResourceName, "err", err)
			}
			// Every copy request of this job has returned. Hand the claim
			// back so a retry on any replica (or after a restart) resumes
			// at once instead of waiting for the lease to expire.
			if releaseErr := backend.TransitionRestoreClaim(finishCtx, h, final, restoreClaimState{Lease: final.Lease + 1}); releaseErr != nil {
				d.log.Warn("could not release a failed snapshot restore's claim; it is taken over after the lease expires", "path", h.FSPath, "err", releaseErr)
			}
		}
		job.err = err
		if err == nil || errors.Is(err, errRestoreOwnershipLost) || isPermanentRestoreError(err) {
			// Nothing to keep: a published claim answers every retry, a lost
			// claim is re-read by the next retry, and a permanent failure is
			// answered from the failure memory.
			d.forgetRestore(key, job)
		}
	}()
	return job
}

// finishRestoreJob waits for an in-process job and interprets its result. It
// reports done=false when the claim must be re-read and possibly acquired
// again (the job lost ownership, or its verified copy was taken over).
func (d *Driver) finishRestoreJob(ctx context.Context, backend storageBackend, key string, h volumeHandle, job *restoreJob) (bool, error) {
	select {
	case <-job.done:
	case <-ctx.Done():
		d.log.Info("snapshot restore continues in the background; a CreateVolume retry will join it", "path", h.FSPath)
		return true, toGRPCError(ctx.Err())
	}
	d.forgetRestore(key, job)
	switch {
	case job.err == nil:
		return true, nil
	case job.copied:
		// The copy was verified but publishing failed. Publish without
		// copying again only while the claim still carries our token.
		state, err := backend.RestoreClaim(ctx, h)
		if err != nil {
			return true, toGRPCError(err)
		}
		if state.Published {
			return true, nil
		}
		if state.Owner != job.owner.Owner {
			return false, nil
		}
		if err := publishRestore(ctx, backend, h, state); err != nil {
			if errors.Is(err, errRestoreOwnershipLost) {
				return false, nil
			}
			// Keep the verified result so the next retry publishes again.
			d.restoreMu.Lock()
			if d.restores == nil {
				d.restores = map[string]*restoreJob{}
			}
			if d.restores[key] == nil {
				d.restores[key] = job
			}
			d.restoreMu.Unlock()
			return true, toGRPCError(err)
		}
		return true, nil
	case errors.Is(job.err, errRestoreOwnershipLost):
		return false, nil
	default:
		if !isPermanentRestoreError(job.err) {
			d.log.Warn("snapshot restore failed; the unpublished restore is kept for retry", "path", h.FSPath, "err", job.err)
		}
		return true, toGRPCError(job.err)
	}
}

// stopRestoreJob cancels an in-process job and waits until it has stopped
// writing, so that its staging can be discarded safely.
func (d *Driver) stopRestoreJob(key string, job *restoreJob) {
	job.cancel()
	<-job.done
	d.forgetRestore(key, job)
}
