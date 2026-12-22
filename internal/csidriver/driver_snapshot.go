package csidriver

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/journal"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// restoreCleanupTimeout bounds the detached cleanup of an abandoned,
// unpublished restore. It never uses the (possibly cancelled) RPC context.
const restoreCleanupTimeout = 2 * time.Minute

// verifyRestoreSource proves that the signed snapshot still names the same
// live Qumulo snapshot, that it holds nothing the engine cannot restore, and
// that the requested capacity can hold it. It runs only while a restore is
// not yet published, and before any mutation for a new claim.
func (d *Driver) verifyRestoreSource(ctx context.Context, backend storageBackend, src snapshotHandle, opts volumeOptions) error {
	if err := backend.EnsureSnapshotFeature(ctx); err != nil {
		return err
	}
	snap, err := backend.GetSnapshot(ctx, src.SnapshotID)
	if err != nil {
		if isSnapshotNotFound(err) {
			return fmt.Errorf("%w: snapshot %s", errSnapshotNotFound, src.SnapshotID)
		}
		return err
	}
	if err := checkSnapshotIdentity(snap, src.SnapshotID, src.SourceDirectory, src.NameSuffix); err != nil {
		return err
	}
	agg, err := backend.SnapshotAggregates(ctx, src.SourceDirectory, src.SnapshotID)
	if err != nil {
		if opts.QuotaEnabled {
			return fmt.Errorf("measure snapshot %s: %w", src.SnapshotID, err)
		}
		// Without a quota the aggregates only serve the early special-file
		// check; the copy itself still rejects such entries.
		d.log.Info("snapshot aggregates unavailable; special files will be detected while copying", "snapshot", src.SnapshotID, "err", err)
		agg = restoreAggregates{}
	}
	if (agg.HasSymlinks && agg.Symlinks > 0) || (agg.HasOther && agg.Other > 0) {
		return fmt.Errorf("%w: snapshot %s contains %d symlinks and %d other special files; only regular files and directories are restored",
			errRestoreUnsupported, src.SnapshotID, agg.Symlinks, agg.Other)
	}
	if opts.QuotaEnabled {
		if !agg.HasCapacity {
			return fmt.Errorf("measure snapshot %s: Qumulo returned no aggregate usage", src.SnapshotID)
		}
		if agg.Capacity > opts.RequestedCapacity {
			return fmt.Errorf("%w: snapshot uses %d bytes, requested capacity is %d", errRestoreCapacity, agg.Capacity, opts.RequestedCapacity)
		}
	}
	return nil
}

// restoreIntoClaim copies into an exclusive attempt and commits its verified
// identity. CreateVolume installs that winner before granting access. A
// failed attempt is isolated from every subsequent copy. Only a
// permanent failure on a deleteData volume, by the claim's owner, discards
// staging.
func (d *Driver) restoreIntoClaim(ctx context.Context, backend storageBackend, h volumeHandle, opts volumeOptions, src snapshotHandle, capacity int64, sourceErr error) error {
	key := restoreJobKey(h)
	if job := d.currentRestoreJob(key); job != nil {
		if sourceErr != nil {
			// The staging is about to be discarded: stop this process's
			// own writer first.
			d.stopRestoreJob(key, job)
		} else if done, err := d.finishRestoreJob(ctx, backend, key, h, job); done {
			return err
		}
	}
	state, err := backend.RestoreClaim(ctx, h)
	if err != nil {
		return toGRPCError(err)
	}
	owned, ownedAt, err := d.acquireRestoreClaim(ctx, backend, key, h, state)
	if err != nil {
		return err
	}
	if owned.Published {
		// Another attempt verified and published this exact claim.
		return nil
	}
	if sourceErr != nil {
		d.abandonRestore(ctx, backend, h, opts, owned, sourceErr)
		if !opts.DeleteData {
			// The kept claim is not being worked on; let any replica see that.
			releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreCleanupTimeout)
			if err := backend.TransitionRestoreClaim(releaseCtx, h, owned, restoreClaimState{Lease: owned.Lease + 1}); err != nil {
				d.log.Warn("could not release a kept snapshot restore claim", "path", h.FSPath, "err", err)
			}
			cancel()
		}
		return toGRPCError(sourceErr)
	}
	limit := int64(0)
	if opts.QuotaEnabled {
		limit = capacity
	}
	// Every acquisition allocates fresh identities. Even a request Core
	// accepted before a lease expired can only touch that attempt.
	attempt, err := backend.NewRestoreAttempt(ctx, h)
	if err == nil && opts.QuotaEnabled && capacity > 0 {
		var actual int64
		actual, err = backend.EnsureQuota(ctx, attempt.ID, capacity)
		if err == nil && opts.CapacityLimit > 0 && actual > opts.CapacityLimit {
			err = errVolumeConflict
		}
	}
	if err == nil {
		var configured *qumulo.FileAttributes
		configured, err = configureVolumeDirectory(ctx, backend, attempt.Path, attempt.ID, opts.DirectoryMode, opts.Identity)
		if err == nil && (configured == nil || configured.ID != attempt.ID || configured.Mode != opts.DirectoryMode) {
			err = errVolumeIdentityChanged
		}
	}
	if err != nil {
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreCleanupTimeout)
		defer cancel()
		_ = backend.TransitionRestoreClaim(releaseCtx, h, owned, restoreClaimState{Lease: owned.Lease + 1})
		return toGRPCError(err)
	}
	req := restoreRequest{
		SnapshotID:        src.SnapshotID,
		SourceDirectoryID: src.SourceDirectory,
		DestinationID:     attempt.ID,
		DestinationPath:   attempt.Path,
		CapacityLimit:     limit,
	}
	job := d.startRestoreJob(key, backend, h, opts, req, owned, ownedAt)
	if done, err := d.finishRestoreJob(ctx, backend, key, h, job); done {
		return err
	}
	return toGRPCError(errRestoreOwnershipLost)
}

// abandonRestore discards an unpublished restore after a failure that a
// retry cannot fix. It acts only through the caller's exact owned claim state
// (the conditional transition refuses a published claim or one another
// replica took over), only for deleteData volumes, on a detached bounded
// context, and stops at the first failure so the claim or deletion marker is
// preserved for recovery. Callers stop this process's job for the claim
// first.
func (d *Driver) abandonRestore(ctx context.Context, backend storageBackend, h volumeHandle, opts volumeOptions, owned restoreClaimState, cause error) {
	if !opts.DeleteData {
		d.log.Warn("unrecoverable snapshot restore kept because deleteData=false; remove it manually", "path", h.FSPath, "resource", h.ResourceName, "err", cause)
		return
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreCleanupTimeout)
	defer cancel()
	if err := backend.PrepareRestoreCleanup(cleanupCtx, h, owned); err != nil {
		d.log.Warn("unrecoverable snapshot restore could not be claimed for cleanup; claim kept", "path", h.FSPath, "err", err)
		return
	}
	if err := backend.TreeDelete(cleanupCtx, h.DirectoryID); err != nil {
		d.log.Warn("cleanup of unrecoverable snapshot restore failed; deletion marker kept", "path", h.FSPath, "err", err)
		return
	}
	if h.ResourceID == "" {
		return
	} // private staging has no export or share
	if err := backend.DeleteVolumeResource(cleanupCtx, h, true); err != nil {
		d.log.Warn("cleanup of unrecoverable snapshot restore left its export/share", "path", h.FSPath, "err", err)
	}
}

func (d *Driver) refuseIfSnapshotsExist(ctx context.Context, backend storageBackend, directoryID string) error {
	has, err := backend.HasDriverSnapshots(ctx, directoryID)
	if err != nil {
		// A failed listing is not proof of absence.
		return toGRPCError(fmt.Errorf("cannot prove the volume has no driver snapshots: %w", err))
	}
	if has {
		return toGRPCError(errSnapshotsPresent)
	}
	return nil
}

// finishSnapshotReservation reconciles an unfinished attempt before releasing
// its name. A timed-out create may have committed, so an error by itself never
// proves that releasing the reservation is safe. fences is the view of the
// array that backend talks to.
func (d *Driver) finishSnapshotReservation(parent context.Context, fences *SnapshotFenceManager, backend storageBackend, name, dirID, suffix, owner string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), journalFinalizeTimeout)
	defer cancel()
	reservation, found, err := fences.GetReservation(ctx, name)
	if err != nil || !found || reservation.SnapshotID != "" || reservation.OwnerID != owner {
		if err != nil {
			d.log.Warn("could not inspect snapshot reservation during cleanup", "snapshot", name, "err", err)
		}
		return
	}
	matched, err := fences.findCoreSnapshotBySuffix(withSnapshotFenceBackend(ctx, backend), dirID, suffix)
	if err != nil {
		d.log.Warn("could not prove unfinished snapshot create is absent; retaining reservation", "snapshot", name, "err", err)
		return
	}
	if matched != nil {
		if !matched.InDelete {
			if err := fences.FinalizeReservation(ctx, name, owner, matched.IDString()); err != nil {
				d.log.Warn("could not finalize reconciled snapshot reservation", "snapshot", name, "err", err)
			}
		}
		return
	}
	if err := fences.ReleaseReservation(ctx, name, owner); err != nil {
		d.log.Warn("could not release unfinished snapshot reservation", "snapshot", name, "err", err)
	}
}

func (d *Driver) releaseSnapshotFence(parent context.Context, fences *SnapshotFenceManager, dirID, owner string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), journalFinalizeTimeout)
	defer cancel()
	if err := fences.ReleaseSnapshotFence(ctx, dirID, owner); err != nil {
		d.log.Warn("could not release snapshot fence", "directory", dirID, "err", err)
	}
}

// releaseDeletedSnapshotReservation finds the original CSI name by its exact
// signed Core identity on the array the handle names. DeleteSnapshot handles
// intentionally do not carry the original name or reservation owner in
// plaintext.
func (d *Driver) releaseDeletedSnapshotReservation(ctx context.Context, h snapshotHandle) error {
	fences := d.snapshotFences.ForArray(h.ArrayID)
	if fences == nil {
		return nil
	}
	reservations, err := fences.reservations(ctx)
	if err != nil {
		return FenceErrorToGRPC(err)
	}
	for _, reservation := range reservations {
		if reservation.SnapshotID != h.SnapshotID || reservation.SourceVolumeDirID != h.SourceDirectory ||
			reservation.SnapshotSuffix != h.NameSuffix || reservation.OwnerID == "" {
			continue
		}
		if err := fences.ReleaseReservation(ctx, reservation.SnapshotName, reservation.OwnerID); err != nil {
			return FenceErrorToGRPC(err)
		}
	}
	return nil
}

func checkSnapshotIdentity(snap *qumulo.Snapshot, id, sourceDirectory, suffix string) error {
	if snap == nil {
		return fmt.Errorf("%w: snapshot %s", errSnapshotNotFound, id)
	}
	if snap.ID <= 0 || snap.IDString() != id || snap.SourceFileID != sourceDirectory || snap.NameSuffix() != suffix {
		return fmt.Errorf("%w: snapshot %s", errSnapshotIdentity, id)
	}
	if snap.InDelete {
		return fmt.Errorf("%w: snapshot %s", errSnapshotDeleting, id)
	}
	return nil
}

func isSnapshotNotFound(err error) bool {
	if errors.Is(err, errSnapshotNotFound) {
		return true
	}
	api, ok := qumulo.AsAPIError(err)
	return ok && api.IsNotFound()
}

// snapshotCreationTime parses Core's timestamp. An invalid timestamp is an
// error: substituting the current time would make retries report different
// creation times for the same snapshot.
func snapshotCreationTime(snap *qumulo.Snapshot) (*timestamppb.Timestamp, error) {
	ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(snap.Timestamp))
	if err != nil || ts.IsZero() {
		return nil, fmt.Errorf("Qumulo snapshot %s has an invalid timestamp %q", snap.IDString(), snap.Timestamp)
	}
	return timestamppb.New(ts), nil
}

// validateSnapshotParameters rejects VolumeSnapshotClass parameters the
// driver does not understand. Keys injected by the Kubernetes sidecars
// (csi.storage.k8s.io/…) are accepted and ignored.
func validateSnapshotParameters(params map[string]string) error {
	for key := range params {
		if strings.HasPrefix(key, kubernetesReservedParameterPrefix) {
			continue
		}
		return fmt.Errorf("unknown VolumeSnapshotClass parameter %q", key)
	}
	return nil
}

// findSnapshotByName looks the name digest up across every source so a CSI
// snapshot name is reserved cluster-wide, not per volume.
func findSnapshotByName(ctx context.Context, backend storageBackend, suffix, directoryID string) (*qumulo.Snapshot, error) {
	all, err := backend.ListSnapshots(ctx, "")
	if err != nil {
		return nil, err
	}
	var match *qumulo.Snapshot
	deleting := false
	for i := range all {
		snap := &all[i]
		if snap.NameSuffix() != suffix {
			continue
		}
		if snap.SourceFileID != directoryID {
			if snap.InDelete {
				return nil, status.Error(codes.Aborted, "a snapshot with this name on another volume is still being deleted")
			}
			return nil, status.Error(codes.AlreadyExists, "snapshot name is already used by a snapshot of a different source volume")
		}
		if snap.InDelete {
			deleting = true
			continue
		}
		if match == nil || snap.ID < match.ID {
			match = snap
		}
	}
	if match == nil && deleting {
		return nil, status.Error(codes.Aborted, "a previous snapshot with this name is still being deleted")
	}
	return match, nil
}

func (d *Driver) CreateSnapshot(ctx context.Context, req *csi.CreateSnapshotRequest) (*csi.CreateSnapshotResponse, error) {
	return runJournaled(ctx, d, journal.OpCreateSnapshot, req.GetName(), "", req, func(ctx context.Context) (*csi.CreateSnapshotResponse, error) {
		return d.createSnapshot(ctx, req)
	})
}

func (d *Driver) createSnapshot(ctx context.Context, req *csi.CreateSnapshotRequest) (*csi.CreateSnapshotResponse, error) {
	if !d.controllerEnabled() {
		return nil, status.Error(codes.Unimplemented, "controller service is disabled")
	}
	if !d.cfg.SnapshotsEnabled {
		return nil, status.Error(codes.Unimplemented, "snapshots are disabled in this driver (QUMULO_CSI_SNAPSHOTS_ENABLED=false)")
	}
	if strings.TrimSpace(req.GetName()) == "" {
		return nil, status.Error(codes.InvalidArgument, "snapshot name is required")
	}
	if strings.TrimSpace(req.GetSourceVolumeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "source volume ID is required")
	}
	if err := validateSnapshotParameters(req.GetParameters()); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	h, err := decodeVolumeHandle(req.GetSourceVolumeId(), d.cfg)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if d.cfg.MultiArrayEnabled {
		array, ok := d.cfg.trustedArrayByID(h.ArrayID)
		if !ok || !tenantAuthorized(array, h.TenantID) {
			return nil, status.Error(codes.FailedPrecondition, "snapshot source array or tenant is not trusted")
		}
		explicitTenant := false
		for _, registered := range array.Tenants {
			explicitTenant = explicitTenant || registered == h.TenantID
		}
		if !explicitTenant {
			return nil, status.Error(codes.FailedPrecondition, "multi-array snapshots require an explicit tenant in the trusted array registry so qs3 IDs remain recoverable after restart")
		}
	}
	unlock := d.lockCreateName("snapshot\x00" + req.GetName())
	defer unlock()
	// Serialize with DeleteVolume of the same volume in this controller.
	unlockPath := d.lockCreateName("path\x00" + h.FSPath)
	defer unlockPath()
	backend, err := d.connector.Connect(ctx, h.Endpoint, h.RESTPort, req.GetSecrets())
	if err != nil {
		return nil, toGRPCError(err)
	}
	owner := ""
	reservation := SnapshotReservation{}
	reservationPending := false
	reservationFinalized := false
	fences := d.snapshotFences.ForArray(h.ArrayID)
	if fences != nil {
		ctx = withSnapshotFenceBackend(ctx, backend)
		owner = "snapshot-" + newRestoreOwnerToken()
		if err := fences.AcquireSnapshotFence(ctx, h.DirectoryID, owner); err != nil {
			return nil, FenceErrorToGRPC(err)
		}
		defer d.releaseSnapshotFence(ctx, fences, h.DirectoryID, owner)
		reservation, err = fences.ReserveSnapshotName(ctx, req.GetName(), h.DirectoryID, owner)
		if err != nil {
			return nil, FenceErrorToGRPC(err)
		}
		reservationPending = reservation.SnapshotID == ""
		reservationFinalized = !reservationPending
		if reservationPending {
			defer func() {
				if !reservationFinalized {
					d.finishSnapshotReservation(ctx, fences, backend, req.GetName(), h.DirectoryID, snapshotNameSuffix(req.GetName()), owner)
				}
			}()
		}
	}
	if err := backend.EnsureSnapshotFeature(ctx); err != nil {
		return nil, toGRPCError(err)
	}
	if err := backend.ValidateVolume(ctx, h); err != nil {
		return nil, toGRPCError(err)
	}
	suffix := snapshotNameSuffix(req.GetName())
	var snap *qumulo.Snapshot
	if reservationFinalized {
		// A finalized durable reservation is the idempotency authority. Never
		// mint a second Core snapshot merely because a name lookup was retried.
		snap, err = backend.GetSnapshot(ctx, reservation.SnapshotID)
		if err != nil {
			return nil, toGRPCError(err)
		}
	} else {
		snap, err = findSnapshotByName(ctx, backend, suffix, h.DirectoryID)
		if err != nil {
			return nil, toGRPCError(err)
		}
	}
	created := false
	if snap == nil && !reservationFinalized {
		snap, err = backend.CreateSnapshot(ctx, h.DirectoryID, suffix)
		if err != nil {
			// Reconcile an ambiguous POST that may have committed.
			existing, findErr := findSnapshotByName(ctx, backend, suffix, h.DirectoryID)
			if findErr != nil || existing == nil {
				return nil, toGRPCError(err)
			}
			snap = existing
		} else {
			created = true
		}
	}
	if err := checkSnapshotIdentity(snap, snap.IDString(), h.DirectoryID, suffix); err != nil {
		return nil, toGRPCError(err)
	}
	creationTime, err := snapshotCreationTime(snap)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	// A DeleteVolume on another controller may have claimed the volume after
	// the first validation. Never report a snapshot of a volume being deleted.
	if err := backend.ValidateVolume(ctx, h); err != nil {
		// Only an exact deletion tombstone is positive evidence. Even the
		// POST winner cannot compensate after another controller committed
		// publication. A timeout, missing object or conflict preserves data.
		if created && errors.Is(err, errSourceDeleting) {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreCleanupTimeout)
			defer cancel()
			id := snap.IDString()
			if decisionErr := backend.DecideSnapshot(cleanupCtx, h, id, true); decisionErr == nil {
				current, getErr := backend.GetSnapshot(cleanupCtx, id)
				if getErr == nil && checkSnapshotIdentity(current, id, h.DirectoryID, suffix) == nil {
					if delErr := backend.DeleteSnapshot(cleanupCtx, id); delErr != nil {
						d.log.Warn("could not remove snapshot of a volume being deleted", "snapshot", id, "err", delErr)
					}
				}
			}
		}
		return nil, toGRPCError(err)
	}
	encoded, err := snapshotHandle{
		Endpoint:        h.Endpoint,
		RESTPort:        h.RESTPort,
		SnapshotID:      snap.IDString(),
		SourceDirectory: h.DirectoryID,
		NameSuffix:      suffix,
		ArrayID:         h.ArrayID,
		TenantID:        h.TenantID,
	}.encode(d.cfg.HandleKey)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if err := backend.DecideSnapshot(ctx, h, snap.IDString(), false); err != nil {
		return nil, toGRPCError(err)
	}
	publisher, ok := backend.(snapshotPublicationStore)
	if !ok {
		return nil, status.Error(codes.Internal, "storage backend cannot persist snapshot publication records")
	}
	if err := publisher.RecordSnapshotPublication(ctx, h, snap, req.GetSourceVolumeId()); err != nil {
		return nil, toGRPCError(err)
	}
	if reservationPending && !reservationFinalized {
		if err := fences.FinalizeReservation(ctx, req.GetName(), owner, snap.IDString()); err != nil {
			return nil, FenceErrorToGRPC(err)
		}
		reservationFinalized = true
	}
	return &csi.CreateSnapshotResponse{Snapshot: &csi.Snapshot{
		SnapshotId:     encoded,
		SourceVolumeId: req.GetSourceVolumeId(),
		CreationTime:   creationTime,
		ReadyToUse:     true,
	}}, nil
}

// DeleteSnapshot stays available while snapshots are disabled so snapshots
// taken earlier can still be removed safely.
func (d *Driver) DeleteSnapshot(ctx context.Context, req *csi.DeleteSnapshotRequest) (*csi.DeleteSnapshotResponse, error) {
	return runJournaled(ctx, d, journal.OpDeleteSnapshot, req.GetSnapshotId(), "", req, func(ctx context.Context) (*csi.DeleteSnapshotResponse, error) {
		return d.deleteSnapshot(ctx, req)
	})
}

func (d *Driver) deleteSnapshot(ctx context.Context, req *csi.DeleteSnapshotRequest) (*csi.DeleteSnapshotResponse, error) {
	if !d.controllerEnabled() {
		return nil, status.Error(codes.Unimplemented, "controller service is disabled")
	}
	if strings.TrimSpace(req.GetSnapshotId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "snapshot ID is required")
	}
	h, err := decodeSnapshotHandle(req.GetSnapshotId(), d.cfg)
	if err != nil {
		// DeleteSnapshot is idempotent for an unknown, foreign opaque ID.
		// Recognized qs1/qs2 handles remain fail-closed on corruption or a bad
		// signature; silently accepting those would conceal tampering. Unknown
		// IDs cannot name a snapshot owned by this driver and require no Core
		// mutation.
		if strings.HasPrefix(req.GetSnapshotId(), snapshotHandlePrefix) || strings.HasPrefix(req.GetSnapshotId(), snapshotHandleV2Prefix) || strings.HasPrefix(req.GetSnapshotId(), snapshotHandleV3Prefix) {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		return &csi.DeleteSnapshotResponse{}, nil
	}
	backend, err := d.connector.Connect(ctx, h.Endpoint, h.RESTPort, req.GetSecrets())
	if err != nil {
		return nil, toGRPCError(err)
	}
	snap, err := backend.GetSnapshot(ctx, h.SnapshotID)
	if err != nil {
		if isSnapshotNotFound(err) {
			if err := d.releaseDeletedSnapshotReservation(ctx, h); err != nil {
				return nil, err
			}
			return &csi.DeleteSnapshotResponse{}, nil
		}
		return nil, toGRPCError(err)
	}
	if snap == nil {
		if err := d.releaseDeletedSnapshotReservation(ctx, h); err != nil {
			return nil, err
		}
		return &csi.DeleteSnapshotResponse{}, nil
	}
	if snap.IDString() != h.SnapshotID || snap.SourceFileID != h.SourceDirectory || snap.NameSuffix() != h.NameSuffix {
		return nil, status.Errorf(codes.FailedPrecondition, "Qumulo snapshot %s no longer matches the signed snapshot ID; refusing to delete it", h.SnapshotID)
	}
	if !snap.InDelete {
		if err := backend.DeleteSnapshot(ctx, h.SnapshotID); err != nil {
			return nil, toGRPCError(err)
		}
	}
	// Core accepts deletion (202) before the snapshot disappears. Report
	// success only once it is gone, so the VolumeSnapshotContent (and the
	// DeleteVolume guard) outlive the in-delete snapshot.
	response, err := d.waitSnapshotGone(ctx, backend, h)
	if err != nil {
		return nil, err
	}
	if err := d.releaseDeletedSnapshotReservation(ctx, h); err != nil {
		return nil, err
	}
	return response, nil
}

func (d *Driver) waitSnapshotGone(ctx context.Context, backend storageBackend, h snapshotHandle) (*csi.DeleteSnapshotResponse, error) {
	poll, wait := d.snapshotDeletePoll, d.snapshotDeleteWait
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	deadline := time.Now().Add(wait)
	for {
		snap, err := backend.GetSnapshot(ctx, h.SnapshotID)
		if err != nil {
			if isSnapshotNotFound(err) {
				return &csi.DeleteSnapshotResponse{}, nil
			}
			return nil, toGRPCError(err)
		}
		if snap == nil {
			return &csi.DeleteSnapshotResponse{}, nil
		}
		if snap.IDString() != h.SnapshotID || snap.SourceFileID != h.SourceDirectory {
			return nil, status.Errorf(codes.FailedPrecondition, "Qumulo snapshot %s changed identity during deletion", h.SnapshotID)
		}
		if !time.Now().Before(deadline) {
			return nil, status.Errorf(codes.Aborted, "deletion of snapshot %s was accepted and is still in progress; retry", h.SnapshotID)
		}
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, toGRPCError(ctx.Err())
		case <-timer.C:
		}
	}
}

// snapshotPublicationStore persists and reads the durable publication record
// that proves a driver-owned snapshot was committed (not merely created and
// later compensated) and binds it to its exact signed source volume ID.
type snapshotPublicationStore interface {
	SnapshotPublications(context.Context, []qumulo.Snapshot) (map[string]snapshotPublication, error)
	RecordSnapshotPublication(context.Context, volumeHandle, *qumulo.Snapshot, string) error
}

// validatedSnapshotSource returns the source volume named by the publication
// record of snap, which was read from array.
func (d *Driver) validatedSnapshotSource(array snapshotListArray, snap *qumulo.Snapshot, pub snapshotPublication, present bool) (*volumeHandle, error) {
	if snap == nil || !present {
		return nil, fmt.Errorf("%w: snapshot %s has no durable publication proof", errSnapshotIdentity, snapIDForError(snap))
	}
	if pub.SnapshotID != snap.IDString() || pub.SourceDirectoryID != snap.SourceFileID ||
		pub.NameSuffix != snap.NameSuffix() || strings.TrimSpace(pub.SourceVolumeID) == "" {
		return nil, fmt.Errorf("%w: snapshot %s publication record does not match its identity", errSnapshotIdentity, snap.IDString())
	}
	h, err := decodeVolumeHandle(pub.SourceVolumeID, d.cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: snapshot %s source volume ID is invalid: %v", errSnapshotIdentity, snap.IDString(), err)
	}
	if h.DirectoryID != snap.SourceFileID {
		return nil, fmt.Errorf("%w: snapshot %s source volume ID names another directory", errSnapshotIdentity, snap.IDString())
	}
	if d.cfg.MultiArrayEnabled && h.ArrayID != array.ArrayID {
		return nil, fmt.Errorf("%w: snapshot %s source volume ID names another array", errSnapshotIdentity, snap.IDString())
	}
	return &h, nil
}

func snapIDForError(snap *qumulo.Snapshot) string {
	if snap == nil {
		return "<nil>"
	}
	return snap.IDString()
}

func sameSnapshotSource(filter, stored volumeHandle, filterRaw, storedRaw string) bool {
	if filterRaw != "" && filterRaw == storedRaw {
		return true
	}
	return filter.Protocol == stored.Protocol &&
		sameEndpoint(filter.Endpoint, stored.Endpoint) &&
		filter.RESTPort == stored.RESTPort &&
		sameEndpoint(filter.Server, stored.Server) &&
		filter.FSPath == stored.FSPath &&
		filter.DirectoryID == stored.DirectoryID &&
		filter.ResourceID == stored.ResourceID &&
		filter.ResourceName == stored.ResourceName &&
		filter.SpecFingerprint == stored.SpecFingerprint &&
		filter.NFSVersion == stored.NFSVersion &&
		filter.SMBEncrypted == stored.SMBEncrypted &&
		filter.Namespace == stored.Namespace &&
		filter.NamespaceUID == stored.NamespaceUID &&
		filter.ArrayID == stored.ArrayID &&
		filter.TenantID == stored.TenantID &&
		filter.QuotaEnabled == stored.QuotaEnabled &&
		filter.DeleteData == stored.DeleteData
}

// snapshotListArray is one array a listing reads. ArrayID is empty in
// single-array mode.
type snapshotListArray struct {
	ArrayID  string
	Endpoint string
	RESTPort string
}

// snapshotListToken identifies the last snapshot of a page.
type snapshotListToken struct {
	arrayID    string
	snapshotID uint64
}

// String is the Qumulo snapshot ID, preceded by the array ID and a dot in
// multi-array mode, where snapshot IDs are unique only within one array.
func (t snapshotListToken) String() string {
	id := strconv.FormatUint(t.snapshotID, 10)
	if t.arrayID == "" {
		return id
	}
	return t.arrayID + "." + id
}

func parseSnapshotListToken(raw string, multiArray bool) (snapshotListToken, bool) {
	token, number := snapshotListToken{}, raw
	if multiArray {
		var found bool
		if token.arrayID, number, found = strings.Cut(raw, "."); !found || !trustedArrayIDPattern.MatchString(token.arrayID) {
			return snapshotListToken{}, false
		}
	}
	if !validSnapshotNumber(number) {
		return snapshotListToken{}, false
	}
	token.snapshotID, _ = strconv.ParseUint(number, 10, 64)
	return token, true
}

// snapshotListArrays returns the arrays a listing has to read, in the order of
// their IDs: the array named by an authenticated filter, or else all of them.
func (d *Driver) snapshotListArrays(source *volumeHandle, wanted *snapshotHandle) ([]snapshotListArray, error) {
	if !d.cfg.MultiArrayEnabled {
		restPort, err := configuredRESTPort(d.cfg.Endpoint, d.cfg.RESTPort)
		if err != nil {
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		}
		return []snapshotListArray{{Endpoint: d.cfg.Endpoint, RESTPort: restPort}}, nil
	}
	arrays := make([]snapshotListArray, 0, len(d.cfg.TrustedArrays))
	for _, array := range d.cfg.TrustedArrays {
		if source != nil && source.ArrayID != array.ArrayID || wanted != nil && wanted.ArrayID != array.ArrayID {
			continue
		}
		arrays = append(arrays, snapshotListArray{ArrayID: array.ArrayID, Endpoint: array.Endpoint, RESTPort: array.RESTPort})
	}
	sort.Slice(arrays, func(i, j int) bool { return arrays[i].ArrayID < arrays[j].ArrayID })
	return arrays, nil
}

// ListSnapshots lists published, driver-owned, non-deleting snapshots in
// ascending Qumulo snapshot ID order. starting_token names the last snapshot
// returned by the previous page; see snapshotListToken.
//
// In multi-array mode a snapshot_id or source_volume_id filter reads only the
// array it was signed for. Without a filter the listing covers every trusted
// array, one after the other in array ID order, and fails if one of them
// cannot be read: a silently shortened listing would look like deleted
// snapshots. Returned IDs carry the array and tenant, exactly as
// CreateSnapshot issued them.
//
// Publication is proven by the committed decision file (not the snapshot name
// prefix alone) and its durable record supplies the exact signed
// source_volume_id on every query, including unfiltered and SnapshotId-only
// listings. Unverifiable filters yield an empty list, as the CSI
// specification requires for ListSnapshots.
//
// ControllerGetCapabilities advertises LIST_SNAPSHOTS and
// CREATE_DELETE_SNAPSHOT together, only while SnapshotsEnabled is set.
func (d *Driver) ListSnapshots(ctx context.Context, req *csi.ListSnapshotsRequest) (*csi.ListSnapshotsResponse, error) {
	if !d.controllerEnabled() {
		return nil, status.Error(codes.Unimplemented, "controller service is disabled")
	}
	if !d.cfg.SnapshotsEnabled {
		return nil, status.Error(codes.Unimplemented, "snapshots are disabled in this driver (QUMULO_CSI_SNAPSHOTS_ENABLED=false)")
	}
	if req.GetMaxEntries() < 0 {
		return nil, status.Error(codes.InvalidArgument, "max_entries must not be negative")
	}
	var after *snapshotListToken
	if raw := req.GetStartingToken(); raw != "" {
		token, ok := parseSnapshotListToken(raw, d.cfg.MultiArrayEnabled)
		if !ok {
			return nil, status.Error(codes.Aborted, "starting_token is invalid")
		}
		after = &token
	}
	empty := &csi.ListSnapshotsResponse{}
	var source *volumeHandle
	if id := req.GetSourceVolumeId(); id != "" {
		h, err := decodeVolumeHandle(id, d.cfg)
		if err != nil {
			return empty, nil
		}
		source = &h
	}
	var wanted *snapshotHandle
	if id := req.GetSnapshotId(); id != "" {
		h, err := decodeSnapshotHandle(id, d.cfg)
		if err != nil {
			return empty, nil
		}
		wanted = &h
	}
	if source != nil && wanted != nil && source.DirectoryID != wanted.SourceDirectory {
		return empty, nil
	}
	arrays, err := d.snapshotListArrays(source, wanted)
	if err != nil {
		return nil, err
	}
	if len(arrays) == 0 {
		return empty, nil // the filters name different arrays
	}
	if len(arrays) > 1 && secretHasOwnCredentials(req.GetSecrets()) {
		// Each connection sends these credentials to its array, and they
		// belong to only one of them.
		return nil, status.Error(codes.InvalidArgument, "a listing across several trusted arrays cannot use credentials from a request Secret; filter by snapshot_id or source_volume_id")
	}
	if after != nil {
		// Arrays before the one in the token were listed on earlier pages.
		first := sort.Search(len(arrays), func(i int) bool { return arrays[i].ArrayID >= after.arrayID })
		if first == len(arrays) || arrays[first].ArrayID != after.arrayID {
			return nil, status.Error(codes.Aborted, "starting_token does not belong to this listing")
		}
		arrays = arrays[first:]
	}
	resp := &csi.ListSnapshotsResponse{}
	limit := int(req.GetMaxEntries())
	var last snapshotListToken
	for _, array := range arrays {
		var afterID uint64
		if after != nil && after.arrayID == array.ArrayID {
			afterID = after.snapshotID
		}
		listed, err := d.listArraySnapshots(ctx, array, afterID, source, wanted, req)
		if err != nil {
			if array.ArrayID != "" {
				d.log.Warn("snapshot listing failed on a trusted array", "array", array.ArrayID, "err", err)
			}
			return nil, err
		}
		for _, entry := range listed {
			if limit > 0 && len(resp.Entries) == limit {
				resp.NextToken = last.String()
				return resp, nil
			}
			resp.Entries = append(resp.Entries, &csi.ListSnapshotsResponse_Entry{Snapshot: entry.snapshot})
			last = snapshotListToken{arrayID: array.ArrayID, snapshotID: entry.id}
		}
	}
	return resp, nil
}

// listedSnapshot is a listing entry with the Qumulo snapshot ID it sorts by.
type listedSnapshot struct {
	snapshot *csi.Snapshot
	id       uint64
}

// listArraySnapshots returns the published snapshots of one array that match
// the filters and have a Qumulo snapshot ID greater than after.
func (d *Driver) listArraySnapshots(ctx context.Context, array snapshotListArray, after uint64, source *volumeHandle, wanted *snapshotHandle, req *csi.ListSnapshotsRequest) ([]listedSnapshot, error) {
	backend, err := d.connector.Connect(ctx, array.Endpoint, array.RESTPort, req.GetSecrets())
	if err != nil {
		return nil, toGRPCError(err)
	}
	publications, ok := backend.(snapshotPublicationStore)
	if !ok {
		return nil, status.Error(codes.Internal, "storage backend cannot prove snapshot publication")
	}
	if wanted != nil {
		snap, err := backend.GetSnapshot(ctx, wanted.SnapshotID)
		if err != nil {
			if isSnapshotNotFound(err) {
				return nil, nil
			}
			return nil, toGRPCError(err)
		}
		if checkSnapshotIdentity(snap, wanted.SnapshotID, wanted.SourceDirectory, wanted.NameSuffix) != nil || uint64(snap.ID) <= after {
			return nil, nil
		}
		records, err := publications.SnapshotPublications(ctx, []qumulo.Snapshot{*snap})
		if err != nil {
			return nil, toGRPCError(err)
		}
		pub, published := records[snap.IDString()]
		pubHandle, err := d.validatedSnapshotSource(array, snap, pub, published)
		if err != nil {
			d.log.Warn("omitting snapshot without durable publication proof from ListSnapshots", "snapshot", snap.IDString(), "err", err)
			return nil, nil
		}
		if d.cfg.MultiArrayEnabled && pubHandle.TenantID != wanted.TenantID {
			return nil, nil
		}
		if source != nil && !sameSnapshotSource(*source, *pubHandle, req.GetSourceVolumeId(), pub.SourceVolumeID) {
			return nil, nil
		}
		creationTime, err := snapshotCreationTime(snap)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		return []listedSnapshot{{id: uint64(snap.ID), snapshot: &csi.Snapshot{
			SnapshotId:     req.GetSnapshotId(),
			SourceVolumeId: pub.SourceVolumeID,
			CreationTime:   creationTime,
			ReadyToUse:     true,
		}}}, nil
	}
	directoryID := ""
	if source != nil {
		directoryID = source.DirectoryID
	}
	all, err := backend.ListSnapshots(ctx, directoryID)
	if err != nil {
		return nil, toGRPCError(err)
	}
	candidates := make([]qumulo.Snapshot, 0, len(all))
	for _, snap := range all {
		digest, owned := strings.CutPrefix(snap.NameSuffix(), qumuloSnapshotPrefix)
		if !owned || !isLowerHex(digest, snapshotNameDigestHex) || snap.InDelete || snap.ID <= 0 || uint64(snap.ID) <= after {
			continue
		}
		if directoryID != "" && snap.SourceFileID != directoryID {
			continue
		}
		candidates = append(candidates, snap)
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].ID < candidates[j].ID })
	records, err := publications.SnapshotPublications(ctx, candidates)
	if err != nil {
		return nil, toGRPCError(err)
	}
	valid := make([]listedSnapshot, 0, len(candidates))
	for i := range candidates {
		snap := &candidates[i]
		pub, published := records[snap.IDString()]
		pubHandle, err := d.validatedSnapshotSource(array, snap, pub, published)
		if err != nil {
			d.log.Warn("omitting snapshot without durable publication proof from ListSnapshots", "snapshot", snap.IDString(), "err", err)
			continue
		}
		if source != nil && !sameSnapshotSource(*source, *pubHandle, req.GetSourceVolumeId(), pub.SourceVolumeID) {
			continue
		}
		creationTime, err := snapshotCreationTime(snap)
		if err != nil {
			d.log.Warn("omitting snapshot with an invalid timestamp from ListSnapshots", "snapshot", snap.IDString(), "err", err)
			continue
		}
		handle := snapshotHandle{
			Endpoint:        array.Endpoint,
			RESTPort:        array.RESTPort,
			SnapshotID:      snap.IDString(),
			SourceDirectory: snap.SourceFileID,
			NameSuffix:      snap.NameSuffix(),
		}
		if d.cfg.MultiArrayEnabled {
			handle.ArrayID, handle.TenantID = array.ArrayID, pubHandle.TenantID
		}
		id, err := handle.encode(d.cfg.HandleKey)
		if err != nil {
			d.log.Warn("omitting snapshot that cannot be encoded from ListSnapshots", "snapshot", snap.IDString(), "err", err)
			continue
		}
		valid = append(valid, listedSnapshot{id: uint64(snap.ID), snapshot: &csi.Snapshot{
			SnapshotId:     id,
			SourceVolumeId: pub.SourceVolumeID,
			CreationTime:   creationTime,
			ReadyToUse:     true,
		}})
	}
	return valid, nil
}
