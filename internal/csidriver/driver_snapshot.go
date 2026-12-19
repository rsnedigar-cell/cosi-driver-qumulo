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

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// restoreCleanupTimeout bounds the detached cleanup of an abandoned,
// unpublished restore. It never uses the (possibly cancelled) RPC context.
const restoreCleanupTimeout = 2 * time.Minute

// restoreJob is one in-process snapshot copy. It runs on a context detached
// from the RPC that started it (bounded by Config.RestoreTimeout), so a
// CreateVolume retry after a provisioner timeout joins the running copy
// instead of cancelling and restarting it.
type restoreJob struct {
	done chan struct{}
	err  error
}

func (d *Driver) restoreTimeout() time.Duration {
	if d.cfg.RestoreTimeout > 0 {
		return d.cfg.RestoreTimeout
	}
	return DefaultRestoreTimeout
}

func (d *Driver) restoreJobFor(key string, backend storageBackend, req restoreRequest) *restoreJob {
	d.restoreMu.Lock()
	defer d.restoreMu.Unlock()
	if d.restores == nil {
		d.restores = map[string]*restoreJob{}
	}
	if job := d.restores[key]; job != nil {
		return job
	}
	job := &restoreJob{done: make(chan struct{})}
	d.restores[key] = job
	jobCtx, cancel := context.WithTimeout(context.Background(), d.restoreTimeout())
	go func() {
		defer cancel()
		job.err = backend.RestoreSnapshot(jobCtx, req)
		close(job.done)
	}()
	return job
}

func (d *Driver) forgetRestore(key string, job *restoreJob) {
	d.restoreMu.Lock()
	defer d.restoreMu.Unlock()
	if d.restores[key] == job {
		delete(d.restores, key)
	}
}

// verifyRestoreSource proves that the signed snapshot still names the same
// live Qumulo snapshot and that the requested capacity can hold it. It runs
// only while a restore is not yet published.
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
	if opts.QuotaEnabled {
		used, err := backend.SnapshotUsage(ctx, src.SourceDirectory, src.SnapshotID)
		if err != nil {
			return fmt.Errorf("measure snapshot %s: %w", src.SnapshotID, err)
		}
		if used > opts.RequestedCapacity {
			return fmt.Errorf("%w: snapshot uses %d bytes, requested capacity is %d", errRestoreCapacity, used, opts.RequestedCapacity)
		}
	}
	return nil
}

// restoreIntoClaim copies the snapshot into the pending claim and publishes
// it. On failure the pending claim and its staging are kept so a retry can
// resume; only a permanent failure on a deleteData volume discards staging.
func (d *Driver) restoreIntoClaim(ctx context.Context, backend storageBackend, h volumeHandle, opts volumeOptions, src snapshotHandle, capacity int64, sourceErr error) error {
	if err := backend.ValidateRestoreStaging(ctx, h); err != nil {
		// Another controller may have published this exact claim since
		// CheckVolume read it.
		if backend.ValidateVolume(ctx, h) == nil {
			return nil
		}
		return toGRPCError(err)
	}
	if sourceErr != nil {
		d.abandonRestore(ctx, backend, h, opts, sourceErr)
		return toGRPCError(sourceErr)
	}
	limit := int64(0)
	if opts.QuotaEnabled {
		limit = capacity
	}
	req := restoreRequest{
		SnapshotID:        src.SnapshotID,
		SourceDirectoryID: src.SourceDirectory,
		DestinationID:     h.DirectoryID,
		DestinationPath:   h.FSPath,
		CapacityLimit:     limit,
	}
	key := h.SpecFingerprint + "\x00" + h.DirectoryID + "\x00" + h.ResourceID
	job := d.restoreJobFor(key, backend, req)
	select {
	case <-job.done:
	case <-ctx.Done():
		d.log.Info("snapshot restore continues in the background; a CreateVolume retry will join it", "path", h.FSPath, "snapshot", src.SnapshotID)
		return toGRPCError(ctx.Err())
	}
	if job.err != nil {
		d.forgetRestore(key, job)
		if isPermanentRestoreError(job.err) {
			d.abandonRestore(ctx, backend, h, opts, job.err)
		} else {
			d.log.Warn("snapshot restore failed; the unpublished restore is kept for retry", "path", h.FSPath, "snapshot", src.SnapshotID, "err", job.err)
		}
		return toGRPCError(job.err)
	}
	// The copy is verified. Publishing is the conditional pending→managed
	// transition; if it fails the successful job result is kept so the
	// retry publishes without copying again.
	if err := backend.CompleteRestore(ctx, h); err != nil {
		return toGRPCError(err)
	}
	d.forgetRestore(key, job)
	return nil
}

// abandonRestore discards an unpublished restore after a failure that a
// retry cannot fix. It acts only on a claim still proven pending (the
// conditional transition refuses a published claim), only for deleteData
// volumes, on a detached bounded context, and stops at the first failure so
// the claim or deletion marker is preserved for recovery.
func (d *Driver) abandonRestore(ctx context.Context, backend storageBackend, h volumeHandle, opts volumeOptions, cause error) {
	if !opts.DeleteData {
		d.log.Warn("unrecoverable snapshot restore kept because deleteData=false; remove it manually", "path", h.FSPath, "resource", h.ResourceName, "err", cause)
		return
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreCleanupTimeout)
	defer cancel()
	if err := backend.PrepareRestoreCleanup(cleanupCtx, h); err != nil {
		d.log.Warn("unrecoverable snapshot restore could not be claimed for cleanup; claim kept", "path", h.FSPath, "err", err)
		return
	}
	if err := backend.TreeDelete(cleanupCtx, h.DirectoryID); err != nil {
		d.log.Warn("cleanup of unrecoverable snapshot restore failed; deletion marker kept", "path", h.FSPath, "err", err)
		return
	}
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
	unlock := d.lockCreateName("snapshot\x00" + req.GetName())
	defer unlock()
	// Serialize with DeleteVolume of the same volume in this controller.
	unlockPath := d.lockCreateName("path\x00" + h.FSPath)
	defer unlockPath()
	backend, err := d.connector.Connect(ctx, h.Endpoint, h.RESTPort, req.GetSecrets())
	if err != nil {
		return nil, toGRPCError(err)
	}
	if err := backend.EnsureSnapshotFeature(ctx); err != nil {
		return nil, toGRPCError(err)
	}
	if err := backend.ValidateVolume(ctx, h); err != nil {
		return nil, toGRPCError(err)
	}
	suffix := snapshotNameSuffix(req.GetName())
	snap, err := findSnapshotByName(ctx, backend, suffix, h.DirectoryID)
	if err != nil {
		return nil, toGRPCError(err)
	}
	created := false
	if snap == nil {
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
		if created {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreCleanupTimeout)
			if delErr := backend.DeleteSnapshot(cleanupCtx, snap.IDString()); delErr != nil {
				d.log.Warn("could not remove snapshot of a volume being deleted", "snapshot", snap.IDString(), "err", delErr)
			}
			cancel()
		}
		return nil, toGRPCError(err)
	}
	encoded, err := snapshotHandle{
		Endpoint:        h.Endpoint,
		RESTPort:        h.RESTPort,
		SnapshotID:      snap.IDString(),
		SourceDirectory: h.DirectoryID,
		NameSuffix:      suffix,
	}.encode(d.cfg.HandleKey)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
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
	if !d.controllerEnabled() {
		return nil, status.Error(codes.Unimplemented, "controller service is disabled")
	}
	if strings.TrimSpace(req.GetSnapshotId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "snapshot ID is required")
	}
	h, err := decodeSnapshotHandle(req.GetSnapshotId(), d.cfg)
	if err != nil {
		// Signature and format failures stay closed: a forged ID never
		// reaches Core, even as an idempotent no-op.
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	backend, err := d.connector.Connect(ctx, h.Endpoint, h.RESTPort, req.GetSecrets())
	if err != nil {
		return nil, toGRPCError(err)
	}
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
	return d.waitSnapshotGone(ctx, backend, h)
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

// ListSnapshots lists driver-owned, non-deleting snapshots in ascending
// Qumulo snapshot ID order. starting_token is the last snapshot ID returned.
//
// Source volume IDs cannot be reconstructed from Core state (the signed
// volume handle carries StorageClass settings that are not stored there), so
// source_volume_id is populated only when the request is filtered by it; an
// unfiltered or snapshot-ID-only listing leaves it empty. IDs that fail
// verification "do not exist" and yield an empty list, as the CSI
// specification requires for ListSnapshots.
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
	var after uint64
	if token := req.GetStartingToken(); token != "" {
		if !validSnapshotNumber(token) {
			return nil, status.Error(codes.Aborted, "starting_token is invalid")
		}
		after, _ = strconv.ParseUint(token, 10, 64)
	}
	empty := &csi.ListSnapshotsResponse{}
	var volume *volumeHandle
	if id := req.GetSourceVolumeId(); id != "" {
		h, err := decodeVolumeHandle(id, d.cfg)
		if err != nil {
			return empty, nil
		}
		volume = &h
	}
	var wanted *snapshotHandle
	if id := req.GetSnapshotId(); id != "" {
		h, err := decodeSnapshotHandle(id, d.cfg)
		if err != nil {
			return empty, nil
		}
		wanted = &h
	}
	if volume != nil && wanted != nil && volume.DirectoryID != wanted.SourceDirectory {
		return empty, nil
	}
	restPort, err := configuredRESTPort(d.cfg.Endpoint, d.cfg.RESTPort)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	backend, err := d.connector.Connect(ctx, d.cfg.Endpoint, restPort, req.GetSecrets())
	if err != nil {
		return nil, toGRPCError(err)
	}
	if wanted != nil {
		snap, err := backend.GetSnapshot(ctx, wanted.SnapshotID)
		if err != nil {
			if isSnapshotNotFound(err) {
				return empty, nil
			}
			return nil, toGRPCError(err)
		}
		if checkSnapshotIdentity(snap, wanted.SnapshotID, wanted.SourceDirectory, wanted.NameSuffix) != nil || uint64(snap.ID) <= after {
			return empty, nil
		}
		creationTime, err := snapshotCreationTime(snap)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		return &csi.ListSnapshotsResponse{Entries: []*csi.ListSnapshotsResponse_Entry{{Snapshot: &csi.Snapshot{
			SnapshotId:     req.GetSnapshotId(),
			SourceVolumeId: req.GetSourceVolumeId(),
			CreationTime:   creationTime,
			ReadyToUse:     true,
		}}}}, nil
	}
	directoryID := ""
	if volume != nil {
		directoryID = volume.DirectoryID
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
	resp := &csi.ListSnapshotsResponse{}
	for i := range candidates {
		snap := &candidates[i]
		if limit := int(req.GetMaxEntries()); limit > 0 && len(resp.Entries) == limit {
			// The next page starts after the last candidate considered.
			resp.NextToken = strconv.FormatUint(uint64(candidates[i-1].ID), 10)
			break
		}
		creationTime, err := snapshotCreationTime(snap)
		if err != nil {
			d.log.Warn("omitting snapshot with an invalid timestamp from ListSnapshots", "snapshot", snap.IDString(), "err", err)
			continue
		}
		id, err := snapshotHandle{
			Endpoint:        d.cfg.Endpoint,
			RESTPort:        restPort,
			SnapshotID:      snap.IDString(),
			SourceDirectory: snap.SourceFileID,
			NameSuffix:      snap.NameSuffix(),
		}.encode(d.cfg.HandleKey)
		if err != nil {
			d.log.Warn("omitting snapshot that cannot be encoded from ListSnapshots", "snapshot", snap.IDString(), "err", err)
			continue
		}
		resp.Entries = append(resp.Entries, &csi.ListSnapshotsResponse_Entry{Snapshot: &csi.Snapshot{
			SnapshotId:     id,
			SourceVolumeId: req.GetSourceVolumeId(),
			CreationTime:   creationTime,
			ReadyToUse:     true,
		}})
	}
	return resp, nil
}
