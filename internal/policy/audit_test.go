package policy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func newEd25519TestKey(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return priv, pub
}

func testAuditEvent(action, actor, resource string) AuditEvent {
	return AuditEvent{
		Actor:    actor,
		Action:   action,
		Resource: resource,
		Outcome:  AuditOutcomeAllow,
		Metadata: map[string]string{"z": "last", "a": "first"},
	}
}

func TestAuditSignerValidation(t *testing.T) {
	priv, _ := newEd25519TestKey(t)
	if _, err := Ed25519Signer("", priv); err == nil {
		t.Fatal("expected error for empty ed25519 key id")
	}
	if _, err := Ed25519Signer("ed-key", priv[:32]); err == nil {
		t.Fatal("expected error for short ed25519 private key")
	}
	if _, err := HMACSHA256Signer("", make([]byte, 32)); err == nil {
		t.Fatal("expected error for empty hmac key id")
	}
	if _, err := HMACSHA256Signer("hmac-key", make([]byte, 31)); err == nil {
		t.Fatal("expected error for 31-byte hmac secret")
	}
	if _, err := HMACSHA256Signer("hmac-key", make([]byte, 32)); err != nil {
		t.Fatalf("32-byte hmac secret should be accepted: %v", err)
	}
}

func TestCanonicalAuditEventSortsMetadata(t *testing.T) {
	ts := time.Date(2026, 12, 20, 10, 11, 12, 123456789, time.UTC)
	e1 := AuditEvent{
		Sequence:  1,
		EventID:   "evt-1",
		Timestamp: ts,
		Actor:     "alice",
		Namespace: "tenant-a",
		Action:    "provision",
		Resource:  "/tenants/a/ds",
		Protocol:  "s3",
		Outcome:   AuditOutcomeAllow,
		Metadata:  map[string]string{"b": "2", "a": "1", "c": "3"},
		PrevHash:  "",
		KeyID:     "key-1",
		Algorithm: AuditAlgorithmEd25519,
	}
	e2 := e1
	e2.Metadata = map[string]string{"c": "3", "a": "1", "b": "2"}
	h1, err := ComputeAuditEventHash(e1)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := ComputeAuditEventHash(e2)
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 {
		t.Fatalf("hash depends on map insertion order: %s != %s", h1, h2)
	}
	e3 := e2
	e3.Metadata = map[string]string{"a": "1", "b": "2", "c": "4"}
	h3, err := ComputeAuditEventHash(e3)
	if err != nil {
		t.Fatal(err)
	}
	if h3 == h1 {
		t.Fatal("hash did not change when metadata value changed")
	}
	// Timestamp timezone/location must not alter canonical bytes.
	e4 := e1
	e4.Timestamp = ts.In(time.FixedZone("offset", 3600))
	h4, err := ComputeAuditEventHash(e4)
	if err != nil {
		t.Fatal(err)
	}
	if h4 != h1 {
		t.Fatal("timestamp zone changed canonical hash")
	}
}

func TestAuditLoggerEd25519ChainAndVerification(t *testing.T) {
	priv, pub := newEd25519TestKey(t)
	signer, err := Ed25519Signer("ed-key-1", priv)
	if err != nil {
		t.Fatal(err)
	}
	sink := NewMemoryAuditSink()
	logger, err := NewAuditLogger(signer, sink)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if err := logger.Emit(ctx, testAuditEvent("provision", "alice", "/tenants/a")); err != nil {
			t.Fatalf("emit %d: %v", i, err)
		}
	}
	if logger.Sequence() != 3 {
		t.Fatalf("sequence=%d want 3", logger.Sequence())
	}
	events := sink.Events()
	if len(events) != 3 {
		t.Fatalf("events=%d want 3", len(events))
	}
	for i, ev := range events {
		if ev.Sequence != uint64(i+1) {
			t.Fatalf("event %d sequence=%d", i, ev.Sequence)
		}
		if ev.EventID == "" || ev.EventHash == "" || ev.Signature == "" {
			t.Fatalf("event %d missing signed fields: %+v", i, ev)
		}
		if ev.KeyID != "ed-key-1" || ev.Algorithm != AuditAlgorithmEd25519 {
			t.Fatalf("event %d key/alg mismatch: %q %q", i, ev.KeyID, ev.Algorithm)
		}
		if ev.Timestamp.IsZero() {
			t.Fatalf("event %d missing timestamp", i)
		}
	}
	if events[0].PrevHash != "" {
		t.Fatalf("first prev hash=%q", events[0].PrevHash)
	}
	if events[1].PrevHash != events[0].EventHash || events[2].PrevHash != events[1].EventHash {
		t.Fatal("prev hash chain linkage broken")
	}
	if events[2].EventHash != logger.PrevHash() {
		t.Fatal("logger head hash does not match last event")
	}
	ring := NewKeyRing()
	if err := ring.AddEd25519("ed-key-1", pub); err != nil {
		t.Fatal(err)
	}
	verifier := NewAuditVerifier(ring)
	if err := verifier.VerifyChain(events); err != nil {
		t.Fatalf("verify chain: %v", err)
	}
	for i, ev := range events {
		if err := verifier.VerifyEvent(ev); err != nil {
			t.Fatalf("verify event %d: %v", i, err)
		}
	}
}

func TestAuditLoggerHMACChainAndVerification(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	signer, err := HMACSHA256Signer("hmac-key-1", secret)
	if err != nil {
		t.Fatal(err)
	}
	sink := NewMemoryAuditSink()
	logger, err := NewAuditLogger(signer, sink)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := logger.SignAndEmit(context.Background(), testAuditEvent("deletion", "bob", "/tenants/b")); err != nil {
			t.Fatal(err)
		}
	}
	events := sink.Events()
	if len(events) != 2 {
		t.Fatalf("events=%d", len(events))
	}
	ring := NewKeyRing()
	if err := ring.AddHMAC("hmac-key-1", secret); err != nil {
		t.Fatal(err)
	}
	if err := ring.AddHMAC("hmac-bad", []byte("short")); err == nil {
		t.Fatal("expected AddHMAC to reject short secret")
	}
	verifier := NewAuditVerifier(ring)
	if err := verifier.VerifyChain(events); err != nil {
		t.Fatalf("verify hmac chain: %v", err)
	}
	if events[0].Algorithm != AuditAlgorithmHMACSHA {
		t.Fatalf("algorithm=%q", events[0].Algorithm)
	}
}

func TestAuditLoggerFailClosedSinkErrorDoesNotAdvance(t *testing.T) {
	priv, _ := newEd25519TestKey(t)
	signer, err := Ed25519Signer("ed-key-fail", priv)
	if err != nil {
		t.Fatal(err)
	}
	sink := NewMemoryAuditSink()
	logger, err := NewAuditLogger(signer, sink)
	if err != nil {
		t.Fatal(err)
	}
	sink.SetFail(errors.New("audit storage unavailable"))
	if err := logger.Emit(context.Background(), testAuditEvent("provision", "alice", "/tenants/a")); err == nil {
		t.Fatal("expected sink error")
	}
	if logger.Sequence() != 0 || logger.PrevHash() != "" {
		t.Fatalf("sequence advanced on sink failure: seq=%d prev=%q", logger.Sequence(), logger.PrevHash())
	}
	if sink.Len() != 0 {
		t.Fatalf("sink stored events despite failure: %d", sink.Len())
	}
	sink.SetFail(nil)
	if _, err := logger.SignAndEmit(context.Background(), testAuditEvent("provision", "alice", "/tenants/a")); err != nil {
		t.Fatalf("retry after recovery: %v", err)
	}
	if logger.Sequence() != 1 {
		t.Fatalf("sequence=%d want 1", logger.Sequence())
	}
	events := sink.Events()
	if len(events) != 1 || events[0].Sequence != 1 || events[0].PrevHash != "" {
		t.Fatalf("unexpected recovered chain: %+v", events)
	}
}

func TestAuditLoggerKeyRotationMixedAlgorithms(t *testing.T) {
	priv1, pub1 := newEd25519TestKey(t)
	priv2, pub2 := newEd25519TestKey(t)
	signer1, err := Ed25519Signer("ed-key-old", priv1)
	if err != nil {
		t.Fatal(err)
	}
	signer2, err := Ed25519Signer("ed-key-new", priv2)
	if err != nil {
		t.Fatal(err)
	}
	sink := NewMemoryAuditSink()
	logger, err := NewAuditLogger(signer1, sink)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := logger.Emit(ctx, testAuditEvent("provision", "alice", "/tenants/a")); err != nil {
			t.Fatal(err)
		}
	}
	if err := logger.RotateSigner(signer2); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := logger.Emit(ctx, testAuditEvent("deletion", "alice", "/tenants/a")); err != nil {
			t.Fatal(err)
		}
	}
	events := sink.Events()
	if len(events) != 4 {
		t.Fatalf("events=%d", len(events))
	}
	if events[0].KeyID != "ed-key-old" || events[1].KeyID != "ed-key-old" {
		t.Fatal("old events not signed with old key")
	}
	if events[2].KeyID != "ed-key-new" || events[3].KeyID != "ed-key-new" {
		t.Fatal("rotated events not signed with new key")
	}
	ring := NewKeyRing()
	if err := ring.AddEd25519("ed-key-old", pub1); err != nil {
		t.Fatal(err)
	}
	if err := ring.AddEd25519("ed-key-new", pub2); err != nil {
		t.Fatal(err)
	}
	if err := NewAuditVerifier(ring).VerifyChain(events); err != nil {
		t.Fatalf("verify rotated ed chain: %v", err)
	}

	// Mixed HMAC to Ed25519 rotation.
	secret := []byte("abcdefghijklmnopqrstuvwxyz012345")
	hmacSigner, err := HMACSHA256Signer("hmac-old", secret)
	if err != nil {
		t.Fatal(err)
	}
	mixedSink := NewMemoryAuditSink()
	mixed, err := NewAuditLogger(hmacSigner, mixedSink)
	if err != nil {
		t.Fatal(err)
	}
	if err := mixed.Emit(ctx, testAuditEvent("provision", "alice", "/tenants/a")); err != nil {
		t.Fatal(err)
	}
	if err := mixed.RotateSigner(signer2); err != nil {
		t.Fatal(err)
	}
	if err := mixed.Emit(ctx, testAuditEvent("provision", "alice", "/tenants/a")); err != nil {
		t.Fatal(err)
	}
	mixedRing := NewKeyRing()
	if err := mixedRing.AddHMAC("hmac-old", secret); err != nil {
		t.Fatal(err)
	}
	if err := mixedRing.AddSigner(signer2); err != nil {
		t.Fatal(err)
	}
	if err := NewAuditVerifier(mixedRing).VerifyChain(mixedSink.Events()); err != nil {
		t.Fatalf("verify mixed chain: %v", err)
	}
}

func TestAuditVerifierTamperDetection(t *testing.T) {
	priv, _ := newEd25519TestKey(t)
	signer, err := Ed25519Signer("ed-key-tamper", priv)
	if err != nil {
		t.Fatal(err)
	}
	sink := NewMemoryAuditSink()
	logger, err := NewAuditLogger(signer, sink)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		ev := testAuditEvent("provision", "alice", "/tenants/a")
		ev.Metadata["index"] = string(rune('0' + i))
		if err := logger.Emit(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}
	ring := NewKeyRing()
	if err := ring.AddSigner(signer); err != nil {
		t.Fatal(err)
	}
	verifier := NewAuditVerifier(ring)
	if err := verifier.VerifyChain(sink.Events()); err != nil {
		t.Fatalf("baseline chain invalid: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(t *testing.T, events []AuditEvent) []AuditEvent
	}{
		{
			name: "modified field",
			mutate: func(t *testing.T, events []AuditEvent) []AuditEvent {
				events[1].Action = "deletion"
				return events
			},
		},
		{
			name: "modified metadata",
			mutate: func(t *testing.T, events []AuditEvent) []AuditEvent {
				events[1].Metadata["injected"] = "yes"
				return events
			},
		},
		{
			name: "forged signature",
			mutate: func(t *testing.T, events []AuditEvent) []AuditEvent {
				events[1].Signature = strings.Repeat("00", ed25519.SignatureSize)
				return events
			},
		},
		{
			name: "dropped event",
			mutate: func(t *testing.T, events []AuditEvent) []AuditEvent {
				return []AuditEvent{events[0], events[2]}
			},
		},
		{
			name: "reordered events",
			mutate: func(t *testing.T, events []AuditEvent) []AuditEvent {
				return []AuditEvent{events[1], events[0], events[2]}
			},
		},
		{
			name: "broken prev hash",
			mutate: func(t *testing.T, events []AuditEvent) []AuditEvent {
				events[1].PrevHash = "deadbeef"
				return events
			},
		},
		{
			name: "unknown key id",
			mutate: func(t *testing.T, events []AuditEvent) []AuditEvent {
				events[1].KeyID = "unknown-key"
				return events
			},
		},
		{
			name: "algorithm mismatch",
			mutate: func(t *testing.T, events []AuditEvent) []AuditEvent {
				events[1].Algorithm = AuditAlgorithmHMACSHA
				return events
			},
		},
		{
			name: "rehashed tamper without signing key",
			mutate: func(t *testing.T, events []AuditEvent) []AuditEvent {
				events[1].Action = "tampered"
				h, err := ComputeAuditEventHash(events[1])
				if err != nil {
					t.Fatal(err)
				}
				events[1].EventHash = h
				return events
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			events := tc.mutate(t, sink.Events())
			if err := verifier.VerifyChain(events); err == nil {
				t.Fatal("expected tamper detection to fail verification")
			}
		})
	}

	// VerifyEvent rejects an individually modified event as well.
	tampered := sink.Events()
	tampered[0].Action = "modified"
	if err := verifier.VerifyEvent(tampered[0]); err == nil {
		t.Fatal("VerifyEvent accepted modified event")
	}
	// VerifyEvent does not enforce chain linkage, but must reject broken hash.
	broken := sink.Events()
	broken[1].PrevHash = "not-the-prev-hash"
	if err := verifier.VerifyEvent(broken[1]); err == nil {
		t.Fatal("VerifyEvent accepted event with altered PrevHash")
	}
}

func TestAuditLoggerConcurrentStress(t *testing.T) {
	priv, _ := newEd25519TestKey(t)
	signer, err := Ed25519Signer("ed-key-concurrent", priv)
	if err != nil {
		t.Fatal(err)
	}
	sink := NewMemoryAuditSink()
	logger, err := NewAuditLogger(signer, sink)
	if err != nil {
		t.Fatal(err)
	}
	const workers = 16
	const perWorker = 40
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ctx := context.Background()
			for i := 0; i < perWorker; i++ {
				ev := AuditEvent{
					Actor:    "worker",
					Action:   "provision",
					Resource: "/tenants/a",
					Outcome:  AuditOutcomeAllow,
					Metadata: map[string]string{"worker": strings.Repeat("x", id%3), "i": time.Now().Format("150405.000000")},
				}
				if err := logger.Emit(ctx, ev); err != nil {
					errCh <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent emit failed: %v", err)
	}
	events := sink.Events()
	want := workers * perWorker
	if len(events) != want {
		t.Fatalf("events=%d want %d", len(events), want)
	}
	if logger.Sequence() != uint64(want) {
		t.Fatalf("sequence=%d want %d", logger.Sequence(), want)
	}
	ring := NewKeyRing()
	if err := ring.AddSigner(signer); err != nil {
		t.Fatal(err)
	}
	if err := NewAuditVerifier(ring).VerifyChain(events); err != nil {
		t.Fatalf("concurrent chain invalid: %v", err)
	}
}
