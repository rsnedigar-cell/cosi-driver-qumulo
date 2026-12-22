package csidriver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/journal"
)

const (
	journalRequestMetadataKey  = "request_proto"
	journalEndpointMetadataKey = "endpoint"
	journalDriverMetadataKey   = "driver"
	journalPermanentPrefix     = "permanent:"
	maxJournalRequestBytes     = 256 << 10
)

func (d *Driver) configureJournalReconciler() {
	if d.enterprise == nil || d.enterprise.journalStore == nil {
		return
	}
	d.enterprise.journalReconciler = journal.NewOrphanReconciler(d.enterprise.journalStore, journal.ReconcilerConfig{
		PollInterval:   time.Second,
		LeaseDuration:  d.enterprise.journalLease,
		MaxConcurrency: 4,
		Logger:         d.log,
		Handlers: map[journal.OperationKind]journal.ReconcileHandler{
			journal.OpCreateVolume:   d.reconcileJournalIntent,
			journal.OpDeleteVolume:   d.reconcileJournalIntent,
			journal.OpExpandVolume:   d.reconcileJournalIntent,
			journal.OpCreateSnapshot: d.reconcileJournalIntent,
			journal.OpDeleteSnapshot: d.reconcileJournalIntent,
		},
	})
}

func journalRequestPayload(req proto.Message) (string, []byte, error) {
	if req == nil {
		return "", nil, fmt.Errorf("journal request is required")
	}
	clone := proto.Clone(req)
	switch r := clone.(type) {
	case *csi.CreateVolumeRequest:
		r.Secrets = nil
	case *csi.DeleteVolumeRequest:
		r.Secrets = nil
	case *csi.ControllerExpandVolumeRequest:
		r.Secrets = nil
	case *csi.CreateSnapshotRequest:
		r.Secrets = nil
	case *csi.DeleteSnapshotRequest:
		r.Secrets = nil
	default:
		return "", nil, fmt.Errorf("unsupported CSI journal request %T", req)
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(clone)
	if err != nil {
		return "", nil, fmt.Errorf("encode CSI journal request: %w", err)
	}
	if len(raw) == 0 || len(raw) > maxJournalRequestBytes {
		return "", nil, fmt.Errorf("CSI journal request exceeds the %d-byte bound", maxJournalRequestBytes)
	}
	return base64.StdEncoding.EncodeToString(raw), raw, nil
}

func (d *Driver) journalMetadata(req proto.Message) (map[string]string, string, error) {
	encoded, raw, err := journalRequestPayload(req)
	if err != nil {
		return nil, "", err
	}
	authority := strings.ToLower(endpointHost(d.cfg.Endpoint)) + ":" + d.cfg.RESTPort
	digest := sha256.Sum256(append([]byte(authority+"\x00"), raw...))
	return map[string]string{
		journalRequestMetadataKey:  encoded,
		journalEndpointMetadataKey: authority,
		journalDriverMetadataKey:   d.cfg.Name,
	}, hex.EncodeToString(digest[:]), nil
}

func journalMetadataMatches(rec journal.IntentRecord, kind journal.OperationKind, resource string, metadata map[string]string) bool {
	if rec.Kind != kind || rec.ResourceKey != resource {
		return false
	}
	for key, value := range metadata {
		if rec.Metadata[key] != value {
			return false
		}
	}
	return true
}

func journalStateError(err error) string {
	if err == nil {
		return ""
	}
	return status.Code(err).String()
}

func journalPermanentError(err error) bool {
	switch status.Code(err) {
	case codes.InvalidArgument, codes.OutOfRange, codes.FailedPrecondition, codes.Unimplemented:
		return true
	default:
		return false
	}
}

// runJournaled writes and claims a durable intent before invoking mutation,
// renews that ownership throughout the operation, and records the fenced
// outcome. A retry never runs a second mutation while the original lease is
// active. Committed idempotent operations are replayed only to reconstruct the
// CSI response after a process restart.
func runJournaled[T any](ctx context.Context, d *Driver, kind journal.OperationKind, resource, target string, req proto.Message, mutate func(context.Context) (T, error)) (T, error) {
	var zero T
	if d.enterprise == nil || d.enterprise.journalStore == nil {
		return mutate(ctx)
	}
	metadata, id, err := d.journalMetadata(req)
	if err != nil {
		return zero, status.Error(codes.InvalidArgument, err.Error())
	}
	store := d.enterprise.journalStore
	now := time.Now().UTC()
	rec := journal.IntentRecord{
		ID: id, Kind: kind, State: journal.StatePending, ResourceKey: resource,
		TargetPath: target, Metadata: metadata, CreatedAt: now, UpdatedAt: now,
	}
	if err := store.PutIntent(ctx, rec); err != nil {
		if !errors.Is(err, journal.ErrIntentExists) {
			return zero, status.Errorf(codes.Unavailable, "persist CSI journal intent: %v", err)
		}
		rec, err = store.GetIntent(ctx, id)
		if err != nil {
			return zero, status.Errorf(codes.Unavailable, "recover CSI journal intent: %v", err)
		}
		if !journalMetadataMatches(rec, kind, resource, metadata) {
			return zero, status.Error(codes.AlreadyExists, "CSI journal intent ID collides with a different request")
		}
	}
	if rec.State == journal.StateCommitted {
		return mutate(ctx)
	}
	if rec.State == journal.StateFailed {
		if strings.HasPrefix(rec.LastError, journalPermanentPrefix) {
			return mutate(ctx)
		}
		return zero, status.Error(codes.Aborted, "CSI journal operation exhausted recovery attempts; operator reconciliation is required")
	}
	if rec.State != journal.StatePending && rec.State != journal.StateCommitting {
		return zero, status.Error(codes.Aborted, "CSI journal operation is not executable in its current state")
	}
	if rec.OwnerID != "" && time.Now().Before(rec.LeaseUntil) {
		return zero, status.Error(codes.Aborted, "CSI operation is already in flight on a controller replica")
	}
	claimed, err := store.ClaimIntent(ctx, id, rec.State, rec.Attempt, d.enterprise.journalOwner, time.Now().Add(d.enterprise.journalLease))
	if err != nil {
		return zero, status.Errorf(codes.Aborted, "claim CSI journal operation: %v", err)
	}

	opCtx, cancelOp := context.WithCancel(ctx)
	defer cancelOp()
	stopHeartbeat := make(chan struct{})
	heartbeatDone := make(chan error, 1)
	go func() {
		interval := d.enterprise.journalLease / 3
		if interval < time.Second {
			interval = time.Second
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopHeartbeat:
				heartbeatDone <- nil
				return
			case <-opCtx.Done():
				heartbeatDone <- nil
				return
			case <-ticker.C:
			}
			renewCtx, cancel := context.WithTimeout(context.Background(), interval+time.Second)
			_, err := store.RenewLease(renewCtx, id, claimed.State, claimed.Attempt, claimed.OwnerID, time.Now().Add(d.enterprise.journalLease))
			cancel()
			if err != nil {
				cancelOp()
				heartbeatDone <- err
				return
			}
		}
	}()

	result, operationErr := mutate(opCtx)
	close(stopHeartbeat)
	heartbeatErr := <-heartbeatDone
	finalCtx, cancelFinal := context.WithTimeout(context.Background(), journalFinalizeTimeout)
	defer cancelFinal()
	if heartbeatErr != nil {
		return zero, status.Errorf(codes.Aborted, "CSI journal ownership was lost during the operation: %v", heartbeatErr)
	}
	if operationErr != nil {
		lastErr := journalStateError(operationErr)
		nextState := journal.StatePending
		nextAttempt := time.Now().Add(time.Second)
		if journalPermanentError(operationErr) {
			nextState = journal.StateFailed
			lastErr = journalPermanentPrefix + lastErr
			nextAttempt = time.Time{}
		}
		_, _ = store.UpdateStateFenced(finalCtx, id, claimed.State, nextState, lastErr, claimed.Attempt, claimed.OwnerID, nextAttempt)
		return zero, operationErr
	}
	if _, err := store.UpdateStateFenced(finalCtx, id, claimed.State, journal.StateCommitted, "", claimed.Attempt, claimed.OwnerID, time.Time{}); err != nil {
		return zero, status.Errorf(codes.Aborted, "complete CSI journal operation: %v", err)
	}
	return result, nil
}

func decodeJournalRequest(rec journal.IntentRecord, req proto.Message) error {
	encoded := rec.Metadata[journalRequestMetadataKey]
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) == 0 || len(raw) > maxJournalRequestBytes {
		return fmt.Errorf("invalid durable CSI request payload")
	}
	if err := proto.Unmarshal(raw, req); err != nil {
		return fmt.Errorf("decode durable CSI request: %w", err)
	}
	return nil
}

func (d *Driver) reconcileJournalIntent(ctx context.Context, rec journal.IntentRecord) (journal.ReconcileAction, error) {
	authority := strings.ToLower(endpointHost(d.cfg.Endpoint)) + ":" + d.cfg.RESTPort
	if rec.Metadata[journalEndpointMetadataKey] != authority || rec.Metadata[journalDriverMetadataKey] != d.cfg.Name {
		return journal.ActionFailed, fmt.Errorf("CSI journal intent belongs to a different driver or array authority")
	}
	var err error
	switch rec.Kind {
	case journal.OpCreateVolume:
		req := &csi.CreateVolumeRequest{}
		if err = decodeJournalRequest(rec, req); err == nil {
			_, err = d.createVolume(ctx, req)
		}
	case journal.OpDeleteVolume:
		req := &csi.DeleteVolumeRequest{}
		if err = decodeJournalRequest(rec, req); err == nil {
			_, err = d.deleteVolume(ctx, req)
		}
	case journal.OpExpandVolume:
		req := &csi.ControllerExpandVolumeRequest{}
		if err = decodeJournalRequest(rec, req); err == nil {
			_, err = d.controllerExpandVolume(ctx, req)
		}
	case journal.OpCreateSnapshot:
		req := &csi.CreateSnapshotRequest{}
		if err = decodeJournalRequest(rec, req); err == nil {
			_, err = d.createSnapshot(ctx, req)
		}
	case journal.OpDeleteSnapshot:
		req := &csi.DeleteSnapshotRequest{}
		if err = decodeJournalRequest(rec, req); err == nil {
			_, err = d.deleteSnapshot(ctx, req)
		}
	default:
		return journal.ActionFailed, fmt.Errorf("unsupported CSI journal operation %q", rec.Kind)
	}
	if err != nil {
		if journalPermanentError(err) {
			return journal.ActionFailed, err
		}
		return journal.ActionRetry, err
	}
	return journal.ActionCommitted, nil
}
