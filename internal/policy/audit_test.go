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

type unverifiableSigner struct {
	keyID     string
	algorithm string
}

func (s *unverifiableSigner) KeyID() string     { return s.keyID }
func (s *unverifiableSigner) Algorithm() string { return s.algorithm }
func (s *unverifiableSigner) Sign(string) (string, error) {
	return "", nil
}

type emptySignatureSigner struct {
	*Ed25519AuditSigner
}

func (s *emptySignatureSigner) Sign(string) (string, error) {
	return "", nil
}

type fixedSignatureSigner struct {
	*Ed25519AuditSigner
	signature string
}

func (s *fixedSignatureSigner) Sign(string) (string, error) {
	return s.signature, nil
}

func TestAuditLoggerRejectsUnverifiableSignatures(t *testing.T) {
	priv, _ := newEd25519TestKey(t)
	baseSigner, err := Ed25519Signer("ed-empty-sig", priv)
	if err != nil {
		t.Fatal(err)
	}
	sink := NewMemoryAuditSink()
	logger, err := NewAuditLogger(&emptySignatureSigner{Ed25519AuditSigner: baseSigner}, sink)
	if err != nil {
		t.Fatalf("construct logger: %v", err)
	}
	if err := logger.Emit(context.Background(), testAuditEvent("provision", "alice", "/tenants/a")); err == nil {
		t.Fatal("empty signature from signer adapter was acknowledged")
	}
	if sink.Len() != 0 || logger.Sequence() != 0 {
		t.Fatalf("unverifiable event stored/acknowledged: events=%d seq=%d", sink.Len(), logger.Sequence())
	}

	forged := strings.Repeat("00", ed25519.SignatureSize)
	forgedSigner := &fixedSignatureSigner{Ed25519AuditSigner: baseSigner, signature: forged}
	sink = NewMemoryAuditSink()
	logger, err = NewAuditLogger(forgedSigner, sink)
	if err != nil {
		t.Fatalf("construct forged logger: %v", err)
	}
	if err := logger.Emit(context.Background(), testAuditEvent("provision", "alice", "/tenants/a")); err == nil {
		t.Fatal("unverifiable forged signature was acknowledged")
	}
	if sink.Len() != 0 || logger.Sequence() != 0 {
		t.Fatalf("forged event stored/acknowledged: events=%d seq=%d", sink.Len(), logger.Sequence())
	}

	sink = NewMemoryAuditSink()
	noVerifier, err := NewAuditLogger(&unverifiableSigner{keyID: "no-verifier", algorithm: AuditAlgorithmEd25519}, sink)
	if err != nil {
		t.Fatalf("construct unverified logger: %v", err)
	}
	if err := noVerifier.Emit(context.Background(), testAuditEvent("provision", "alice", "/tenants/a")); err == nil {
		t.Fatal("event acknowledged with no registered verifier")
	}
	if err := noVerifier.Ready(); err == nil {
		t.Fatal("logger reports ready without a verifier")
	}
	if sink.Len() != 0 || noVerifier.Sequence() != 0 {
		t.Fatalf("event stored without verifier: events=%d seq=%d", sink.Len(), noVerifier.Sequence())
	}
}

func TestAuditKeyIDsAreImmutableAcrossRotationAndKeyRing(t *testing.T) {
	priv1, pub1 := newEd25519TestKey(t)
	priv2, pub2 := newEd25519TestKey(t)
	signer1, err := Ed25519Signer("fixed-key-id", priv1)
	if err != nil {
		t.Fatal(err)
	}
	signer2, err := Ed25519Signer("fixed-key-id", priv2)
	if err != nil {
		t.Fatal(err)
	}
	sink := NewMemoryAuditSink()
	logger, err := NewAuditLogger(signer1, sink)
	if err != nil {
		t.Fatal(err)
	}
	if err := logger.Emit(context.Background(), testAuditEvent("provision", "alice", "/tenants/a")); err != nil {
		t.Fatal(err)
	}
	if err := logger.RotateSigner(signer2); err == nil {
		t.Fatal("rotation changed key material under an existing key id")
	}
	if err := logger.RotateSigner(signer1); err != nil {
		t.Fatalf("idempotent rotation to same key rejected: %v", err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	hmacSigner, err := HMACSHA256Signer("fixed-key-id", secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := logger.RotateSigner(hmacSigner); err == nil {
		t.Fatal("rotation changed algorithm under an existing key id")
	}

	// KeyRing rejects re-registration under an existing ID with new key
	// material or a different algorithm, while allowing the identical key.
	ring := NewKeyRing()
	if err := ring.AddEd25519("key-1", pub1); err != nil {
		t.Fatal(err)
	}
	if err := ring.AddVerifier("key-1", Ed25519Verifier(pub2)); err == nil {
		t.Fatal("key ring replaced Ed25519 key under existing id")
	}
	if err := ring.AddHMAC("key-1", secret); err == nil {
		t.Fatal("key ring changed algorithm under existing id")
	}
	if err := ring.AddEd25519("key-1", pub1); err != nil {
		t.Fatalf("identical key re-registration rejected: %v", err)
	}
	conflictSigner, err := Ed25519Signer("key-1", priv2)
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.AddSigner(conflictSigner); err == nil {
		t.Fatal("key ring accepted signer with conflicting key under existing id")
	}
}

func TestAuditLoggerRestartRecoversDurableStreamHead(t *testing.T) {
	priv, _ := newEd25519TestKey(t)
	signer, err := Ed25519Signer("ed-restart", priv)
	if err != nil {
		t.Fatal(err)
	}
	sink := NewMemoryAuditSink()
	logger1, err := NewAuditLogger(signer, sink)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if _, err := logger1.SignAndEmit(ctx, testAuditEvent("provision", "alice", "/tenants/a")); err != nil {
			t.Fatal(err)
		}
	}
	logger2, err := NewAuditLogger(signer, sink)
	if err != nil {
		t.Fatal(err)
	}
	if logger2.Sequence() != 2 || logger2.PrevHash() == "" {
		t.Fatalf("restarted logger did not recover head: seq=%d prev=%q", logger2.Sequence(), logger2.PrevHash())
	}
	if _, err := logger2.SignAndEmit(ctx, testAuditEvent("deletion", "bob", "/tenants/a")); err != nil {
		t.Fatal(err)
	}
	if logger2.Sequence() != 3 {
		t.Fatalf("restarted sequence=%d want 3", logger2.Sequence())
	}
	events := sink.Events()
	if len(events) != 3 {
		t.Fatalf("events=%d want 3", len(events))
	}
	for i, ev := range events {
		if ev.Sequence != uint64(i+1) {
			t.Fatalf("event %d sequence=%d", i, ev.Sequence)
		}
	}
	ring := NewKeyRing()
	if err := ring.AddSigner(signer); err != nil {
		t.Fatal(err)
	}
	cp := logger2.Checkpoint()
	if err := NewAuditVerifier(ring).VerifyChain(events, cp); err != nil {
		t.Fatalf("verify restarted chain: %v", err)
	}
}

func TestAuditLoggerLostAcknowledgementDeduplicatesAndDoesNotFork(t *testing.T) {
	priv, _ := newEd25519TestKey(t)
	signer, err := Ed25519Signer("ed-lost-ack", priv)
	if err != nil {
		t.Fatal(err)
	}
	sink := NewMemoryAuditSink()
	logger, err := NewAuditLogger(signer, sink)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ev1 := testAuditEvent("deletion", "alice", "/tenants/a")
	ev1.EventID = "stable-op-1"
	ev1.Metadata["op"] = "stable"
	sink.SetFailAfterCommit(errors.New("ack lost after durable commit"))
	if err := logger.Emit(ctx, ev1); err == nil {
		t.Fatal("lost acknowledgement was silently reported as success")
	}
	if sink.Len() != 1 {
		t.Fatalf("committed event missing: len=%d", sink.Len())
	}
	if logger.Sequence() != 1 {
		t.Fatalf("logger head not recovered after lost ack: seq=%d", logger.Sequence())
	}
	// Retrying the same stable operation id is idempotent and does not append
	// a second event or reuse sequence 1.
	if err := logger.Emit(ctx, ev1); err != nil {
		t.Fatalf("idempotent retry failed: %v", err)
	}
	if sink.Len() != 1 {
		t.Fatalf("idempotent retry duplicated event: len=%d", sink.Len())
	}
	ev2 := testAuditEvent("legal_hold_change", "bob", "/tenants/a")
	if err := logger.Emit(ctx, ev2); err != nil {
		t.Fatalf("next event after recovery failed: %v", err)
	}
	events := sink.Events()
	if len(events) != 2 || events[0].Sequence != 1 || events[1].Sequence != 2 {
		t.Fatalf("forked chain after lost ack: %+v", events)
	}
	if events[1].PrevHash != events[0].EventHash {
		t.Fatal("recovered chain linkage broken")
	}
	ring := NewKeyRing()
	if err := ring.AddSigner(signer); err != nil {
		t.Fatal(err)
	}
	if err := NewAuditVerifier(ring).VerifyChain(events, logger.Checkpoint()); err != nil {
		t.Fatalf("verify recovered chain: %v", err)
	}
}

func TestAuditVerifierCheckpointDetectsTruncationAndEmptyLog(t *testing.T) {
	priv, _ := newEd25519TestKey(t)
	signer, err := Ed25519Signer("ed-checkpoint", priv)
	if err != nil {
		t.Fatal(err)
	}
	sink := NewMemoryAuditSink()
	logger, err := NewAuditLogger(signer, sink, WithAuditStreamID("stream-a"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		ev := testAuditEvent("provision", "alice", "/tenants/a")
		ev.EventID = "op-" + string(rune('0'+i))
		if err := logger.Emit(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	ring := NewKeyRing()
	if err := ring.AddSigner(signer); err != nil {
		t.Fatal(err)
	}
	verifier := NewAuditVerifier(ring)
	events := sink.Events()
	cp := logger.Checkpoint()
	if cp.StreamID != "stream-a" || cp.Sequence != 3 || cp.HeadHash == "" {
		t.Fatalf("unexpected checkpoint: %+v", cp)
	}
	if err := verifier.VerifyChain(events, cp); err != nil {
		t.Fatalf("checkpoint verification failed: %v", err)
	}
	if err := verifier.VerifyChainWithCheckpoint(events, cp); err != nil {
		t.Fatalf("VerifyChainWithCheckpoint failed: %v", err)
	}
	// A valid prefix after deleting the final event must fail against the
	// trusted checkpoint.
	if err := verifier.VerifyChain(events[:2], cp); err == nil {
		t.Fatal("truncated tail verified against trusted checkpoint")
	}
	if err := verifier.VerifyChainWithCheckpoint(events[:2], cp); err == nil {
		t.Fatal("VerifyChainWithCheckpoint accepted truncated tail")
	}
	// Empty logs are never accepted.
	if err := verifier.VerifyChain(nil); err == nil {
		t.Fatal("empty audit log verified")
	}
	if err := verifier.VerifyChain([]AuditEvent{}); err == nil {
		t.Fatal("empty audit log slice verified")
	}
	if err := verifier.VerifyChain([]AuditEvent{}, cp); err == nil {
		t.Fatal("empty audit log verified against checkpoint")
	}
	// Checkpoint stream, sequence, and head hash are all enforced.
	wrongStream := cp
	wrongStream.StreamID = "stream-b"
	if err := verifier.VerifyChain(events, wrongStream); err == nil {
		t.Fatal("checkpoint stream mismatch accepted")
	}
	wrongSeq := cp
	wrongSeq.Sequence = 4
	if err := verifier.VerifyChain(events, wrongSeq); err == nil {
		t.Fatal("checkpoint sequence mismatch accepted")
	}
	wrongHash := cp
	wrongHash.HeadHash = strings.Repeat("ab", 32)
	if err := verifier.VerifyChain(events, wrongHash); err == nil {
		t.Fatal("checkpoint head hash mismatch accepted")
	}
	// Stream ID is bound into the signed event; modifying it breaks verification.
	tampered := sink.Events()
	tampered[1].Metadata[AuditMetadataStreamID] = "stream-b"
	if err := verifier.VerifyChain(tampered); err == nil {
		t.Fatal("event with altered signed stream id verified")
	}
	if err := verifier.VerifyEvent(tampered[1]); err == nil {
		t.Fatal("VerifyEvent accepted altered stream id")
	}
	// Verifier.Checkpoint field also enforces the terminal checkpoint.
	enforced := NewAuditVerifier(ring)
	enforced.Checkpoint = &cp
	if err := enforced.VerifyChain(events[:2]); err == nil {
		t.Fatal("verifier Checkpoint field did not detect truncation")
	}
}

type lossyMemorySink struct {
	*MemoryAuditSink
	mu       sync.Mutex
	failOnce bool
}

func (s *lossyMemorySink) Emit(ctx context.Context, event AuditEvent) error {
	if err := s.MemoryAuditSink.Emit(ctx, event); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failOnce {
		s.failOnce = false
		return errors.New("lost ack after commit")
	}
	return nil
}

func TestAuditLoggerRecoversThroughWrappedSinkEmitOverride(t *testing.T) {
	priv, _ := newEd25519TestKey(t)
	signer, err := Ed25519Signer("ed-wrap", priv)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := &lossyMemorySink{MemoryAuditSink: NewMemoryAuditSink(), failOnce: true}
	logger, err := NewAuditLogger(signer, wrapped, WithAuditStreamID("wrap-stream"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ev := testAuditEvent("deletion", "alice", "/tenants/a")
	ev.EventID = "wrap-op-1"
	if err := logger.Emit(ctx, ev); err == nil {
		t.Fatal("expected lost ack error")
	}
	if logger.Sequence() != 1 || wrapped.Len() != 1 {
		t.Fatalf("head not recovered through wrapper: seq=%d len=%d", logger.Sequence(), wrapped.Len())
	}
	ev2 := testAuditEvent("legal_hold_change", "bob", "/tenants/a")
	if err := logger.Emit(ctx, ev2); err != nil {
		t.Fatalf("emit after wrapped-sink recovery: %v", err)
	}
	events := wrapped.Events()
	if len(events) != 2 || events[1].Sequence != 2 || events[1].PrevHash != events[0].EventHash {
		t.Fatalf("forked chain through wrapped sink: %+v", events)
	}
	ring := NewKeyRing()
	if err := ring.AddSigner(signer); err != nil {
		t.Fatal(err)
	}
	if err := NewAuditVerifier(ring).VerifyChain(events, logger.Checkpoint()); err != nil {
		t.Fatalf("verify wrapped-sink chain: %v", err)
	}
}
