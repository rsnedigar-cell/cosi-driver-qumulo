package policy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAuditEventIDReuseWithDifferentContentRejected(t *testing.T) {
	ctx := context.Background()
	logger, sink, _ := testSignedAuditLogger(t)
	event := AuditEvent{
		EventID: "fixed-op-1", Actor: "alice", Namespace: "tenant-a",
		Action: "delete", Resource: "/obj", Outcome: AuditOutcomeAllow,
	}
	first, err := logger.EmitEvent(ctx, event)
	if err != nil {
		t.Fatalf("first EmitEvent: %v", err)
	}
	// Exact replay is idempotent and returns the committed event.
	again, err := logger.EmitEvent(ctx, event)
	if err != nil || again.Sequence != first.Sequence || again.EventHash != first.EventHash {
		t.Fatalf("identical replay = %+v err=%v, want %+v", again, err, first)
	}
	changed := event
	changed.Actor = "bob"
	if _, err := logger.EmitEvent(ctx, changed); !errors.Is(err, ErrAuditEventConflict) {
		t.Fatalf("different-content reuse error = %v, want ErrAuditEventConflict", err)
	}
	if sink.Len() != 1 {
		t.Fatalf("sink stored %d events, want 1", sink.Len())
	}
	// Direct sink replays also reject a conflicting event id.
	prepared := first
	prepared.Outcome = AuditOutcomeDeny
	if err := sink.Emit(ctx, prepared); !errors.Is(err, ErrAuditEventConflict) {
		t.Fatalf("sink Emit different-content reuse = %v, want ErrAuditEventConflict", err)
	}
}

func TestFileAuditSinkAppendOnlyChainAcrossRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	sink1, err := NewFileAuditSink(dir)
	if err != nil {
		t.Fatalf("NewFileAuditSink: %v", err)
	}
	priv, _ := newEd25519TestKey(t)
	if priv == nil {
		t.Fatal("missing test key")
	}
	signer, err := Ed25519Signer("file-audit-key", priv)
	if err != nil {
		t.Fatal(err)
	}
	logger1, err := NewAuditLogger(signer, sink1, WithAuditStreamID("stream-file"))
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}
	var emitted []AuditEvent
	for i, actor := range []string{"alice", "bob"} {
		ev, err := logger1.EmitEvent(ctx, AuditEvent{
			EventID: "op-" + actor, Actor: actor, Action: "delete",
			Resource: "/obj", Outcome: AuditOutcomeAllow,
			Timestamp: time.Date(2026, 12, 20, 12, 0, i, 0, time.UTC),
		})
		if err != nil {
			t.Fatalf("EmitEvent %d: %v", i, err)
		}
		emitted = append(emitted, ev)
	}
	firstLineLen := int64(0)
	if fi, err := os.Stat(sink1.streamPath("stream-file")); err != nil {
		t.Fatalf("stat audit log: %v", err)
	} else {
		firstLineLen = fi.Size()
	}

	// Restart with a fresh sink and logger over the same directory.
	sink2, err := NewFileAuditSink(dir)
	if err != nil {
		t.Fatalf("restart NewFileAuditSink: %v", err)
	}
	logger2, err := NewAuditLogger(signer, sink2, WithAuditStreamID("stream-file"))
	if err != nil {
		t.Fatalf("restart NewAuditLogger: %v", err)
	}
	third, err := logger2.EmitEvent(ctx, AuditEvent{
		EventID: "op-carol", Actor: "carol", Action: "delete", Resource: "/obj",
		Outcome: AuditOutcomeDeny,
	})
	if err != nil {
		t.Fatalf("restart EmitEvent: %v", err)
	}
	if third.Sequence != 3 || third.PrevHash != emitted[1].EventHash {
		t.Fatalf("restart event = %+v, want sequence 3 linked to %s", third, emitted[1].EventHash)
	}
	events, err := sink2.Events(ctx, "stream-file")
	if err != nil || len(events) != 3 {
		t.Fatalf("persisted events = %+v err=%v", events, err)
	}
	if events[0].EventHash != emitted[0].EventHash || events[1].PrevHash != events[0].EventHash || events[2].PrevHash != events[1].EventHash {
		t.Fatalf("persisted hash chain broken: %+v", events)
	}
	// Append-only: the prior prefix was not rewritten.
	if fi, err := os.Stat(filepath.Join(dir, filepath.Base(sink2.streamPath("stream-file")))); err != nil || fi.Size() <= firstLineLen {
		t.Fatalf("audit log was not appended: size=%d first=%d err=%v", fi.Size(), firstLineLen, err)
	}
	// Reusing a persisted EventID with different content is rejected across
	// restarts too.
	if _, err := logger2.EmitEvent(ctx, AuditEvent{
		EventID: "op-alice", Actor: "eve", Action: "delete", Resource: "/obj",
		Outcome: AuditOutcomeAllow,
	}); !errors.Is(err, ErrAuditEventConflict) {
		t.Fatalf("restart conflicting replay error = %v, want ErrAuditEventConflict", err)
	}
}

func TestGuardrailDefaultCapabilitiesDenyAndRequestCannotWiden(t *testing.T) {
	ctx := context.Background()
	profile, _ := BuiltinProfile("hipaa")
	eng := NewGuardrailEngine()
	if err := eng.RegisterProfile(profile); err != nil {
		t.Fatal(err)
	}
	if err := eng.BindNamespace("tenant-h", profile.Name); err != nil {
		t.Fatal(err)
	}
	logger, _, _ := testSignedAuditLogger(t)
	eng.AttachAuditLogger(logger)
	req := validProvisionRequest("tenant-h")
	req.ObjectLock = ObjectLockSpec{Enabled: true, Mode: ObjectLockModeCompliance, MinRetentionDays: 365}

	d := eng.EvaluateProvision(ctx, req)
	if d.Allowed || !decisionHasCode(d, "object_lock_backend_unsupported") {
		t.Fatalf("default unprobed capabilities allowed compliance lock: %+v", d)
	}
	// A request capability set cannot widen unprobed defaults.
	allTrue := BackendCapabilities{
		ObjectLock: true, Versioning: true, ComplianceRetention: true, LegalHold: true,
		FilesystemRetention: true, DatasetBindingLock: true,
	}
	req.BackendCapabilities = &allTrue
	if d := eng.EvaluateProvision(ctx, req); d.Allowed || !decisionHasCode(d, "object_lock_backend_unsupported") {
		t.Fatalf("request capabilities widened unprobed defaults: %+v", d)
	}
	// Explicitly probed capabilities allow the compliance feature.
	eng.SetBackendCapabilities(allTrue)
	req.BackendCapabilities = nil
	if d := eng.EvaluateProvision(ctx, req); !d.Allowed {
		t.Fatalf("probed compliant backend denied: %+v", d)
	}
	// A request may narrow the probed capabilities.
	narrowed := allTrue
	narrowed.ComplianceRetention = false
	req.BackendCapabilities = &narrowed
	if d := eng.EvaluateProvision(ctx, req); d.Allowed || !decisionHasCode(d, "object_lock_retention_unsupported") {
		t.Fatalf("request narrowing was not honored: %+v", d)
	}
}

func TestGuardrailDeletionEvaluationsUseUniqueAuditEventIDs(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	profile := ComplianceProfile{Name: "deletion-audit", RequireSignedAudit: true}
	eng := NewGuardrailEngine()
	if err := eng.RegisterProfile(profile); err != nil {
		t.Fatal(err)
	}
	if err := eng.BindNamespace("tenant-a", profile.Name); err != nil {
		t.Fatal(err)
	}
	eng.SetClock(func() time.Time { return now })
	logger, sink, _ := testSignedAuditLogger(t)
	eng.AttachAuditLogger(logger)
	state := ObjectLockState{
		Authoritative: true, ObjectVersion: "v1", LockEnabled: true,
		Mode: ObjectLockModeCompliance, RetainUntil: now.Add(-time.Hour),
		RetainUntilKnown: true, LegalHoldKnown: true,
	}
	for i := 0; i < 2; i++ {
		if err := eng.EvaluateDeletionState(ctx, "tenant-a", "actor", "/obj", "v1", state, "user"); err != nil {
			t.Fatalf("EvaluateDeletionState %d: %v", i, err)
		}
	}
	events := sink.Events()
	if len(events) != 2 {
		t.Fatalf("audit events = %d, want 2 distinct deletion decisions: %+v", len(events), events)
	}
	if events[0].EventID == events[1].EventID {
		t.Fatalf("deletion evaluations reused audit event ID %q", events[0].EventID)
	}
	for _, ev := range events {
		if ev.Metadata["object_version"] != "v1" {
			t.Fatalf("event missing object_version metadata: %+v", ev)
		}
	}
}
