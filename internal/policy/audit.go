package policy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	AuditAlgorithmEd25519 = "ed25519"
	AuditAlgorithmHMACSHA = "hmac-sha256"

	// DefaultAuditStreamID is the stream used when WithAuditStreamID is not
	// supplied.
	DefaultAuditStreamID = "default"

	// Reserved audit metadata keys bind an event to its durable stream and
	// stable operation id. They are covered by the signed canonical payload.
	AuditMetadataStreamID    = "cosi.audit.stream_id"
	AuditMetadataOperationID = "cosi.audit.operation_id"
)

// ErrAuditVerification is returned when an audit event or chain fails
// integrity, linkage, key, or signature verification.
var ErrAuditVerification = errors.New("audit verification failed")

// ErrAuditHeadConflict is returned by a transactional sink when the append's
// expected stream head no longer matches the durable head.
var ErrAuditHeadConflict = errors.New("audit stream head conflict")

// ErrAuditEventConflict is returned when an EventID is reused with different
// event content instead of replaying the same committed event.
var ErrAuditEventConflict = errors.New("audit event id reused with different content")

// AuditSignatureVerifier checks cryptographic signatures over canonical event
// hashes. keyID and algorithm are supplied explicitly so domain separation
// matches the signer and the event metadata.
type AuditSignatureVerifier interface {
	Algorithm() string
	Verify(keyID, eventHash, signature string) bool
}

// AuditSigner signs canonical audit event hashes and carries the key ID and
// algorithm used for domain separation.
type AuditSigner interface {
	KeyID() string
	Algorithm() string
	Sign(eventHash string) (string, error)
}

// AuditStreamHead is the durable terminal position of an audit stream.
type AuditStreamHead struct {
	StreamID string `json:"stream_id"`
	Sequence uint64 `json:"sequence"`
	Hash     string `json:"hash"`
}

// AuditCheckpoint is a separately trusted commitment to the terminal state of
// an audit stream. Verifying a log against a checkpoint detects truncation,
// including removal of the final event.
type AuditCheckpoint struct {
	StreamID string `json:"stream_id"`
	Sequence uint64 `json:"sequence"`
	HeadHash string `json:"head_hash"`
}

// AuditHeadLoader is implemented by sinks that can return the durable stream
// head. AuditLogger loads the head at construction so restarts continue the
// same sequence and hash chain.
type AuditHeadLoader interface {
	LoadAuditHead(ctx context.Context, streamID string) (AuditStreamHead, error)
}

// AuditChainLoader is implemented by durable sinks that can return the full
// stream for recovery verification. AuditLogger verifies every event, its
// signature, and the complete hash chain before accepting a recovered head.
type AuditChainLoader interface {
	LoadAuditEvents(ctx context.Context, streamID string) ([]AuditEvent, error)
}

// AuditEventLookup is implemented by sinks that can look up a previously
// committed event by its stable operation id (the event's EventID).
type AuditEventLookup interface {
	LookupAuditEvent(ctx context.Context, streamID, operationID string) (AuditEvent, bool, error)
}

// AuditTransactionalSink atomically compares the expected stream head and
// appends an event, deduplicating by the event's stable operation id.
type AuditTransactionalSink interface {
	AuditHeadLoader
	AuditEventLookup
	CommitAuditEvent(ctx context.Context, expectedHead AuditStreamHead, event AuditEvent) (AuditEvent, AuditStreamHead, error)
}

type auditExpectedHeadContextKey struct{}

func withAuditExpectedHead(ctx context.Context, head AuditStreamHead) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, auditExpectedHeadContextKey{}, head)
}

func auditExpectedHeadFromContext(ctx context.Context) (AuditStreamHead, bool) {
	if ctx == nil {
		return AuditStreamHead{}, false
	}
	head, ok := ctx.Value(auditExpectedHeadContextKey{}).(AuditStreamHead)
	return head, ok
}

func auditSigningMessage(keyID, algorithm, eventHash string) []byte {
	const prefix = "cosi-driver-qumulo:policy-audit:v1"
	out := make([]byte, 0, len(prefix)+len(keyID)+len(algorithm)+len(eventHash)+3)
	out = append(out, prefix...)
	out = append(out, 0)
	out = append(out, keyID...)
	out = append(out, 0)
	out = append(out, algorithm...)
	out = append(out, 0)
	out = append(out, eventHash...)
	return out
}

func validAuditAlgorithm(algorithm string) bool {
	return algorithm == AuditAlgorithmEd25519 || algorithm == AuditAlgorithmHMACSHA
}

// Ed25519AuditSigner signs audit hashes with Ed25519 and can also verify its
// own signatures for use in a key ring.
type Ed25519AuditSigner struct {
	keyID string
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
}

// Ed25519Signer constructs an Ed25519 audit signer. The private key must be a
// standard 64-byte ed25519 private key and keyID must be non-empty.
func Ed25519Signer(keyID string, priv ed25519.PrivateKey) (*Ed25519AuditSigner, error) {
	if keyID == "" || strings.IndexByte(keyID, 0) >= 0 {
		return nil, fmt.Errorf("audit signer requires a non-empty key id")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("ed25519 private key must be %d bytes, got %d", ed25519.PrivateKeySize, len(priv))
	}
	privCopy := append(ed25519.PrivateKey(nil), priv...)
	pub, ok := privCopy.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key")
	}
	return &Ed25519AuditSigner{
		keyID: keyID,
		priv:  privCopy,
		pub:   append(ed25519.PublicKey(nil), pub...),
	}, nil
}

func (s *Ed25519AuditSigner) KeyID() string     { return s.keyID }
func (s *Ed25519AuditSigner) Algorithm() string { return AuditAlgorithmEd25519 }

// PublicKey returns a defensive copy of the verification key.
func (s *Ed25519AuditSigner) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), s.pub...)
}

func (s *Ed25519AuditSigner) Sign(eventHash string) (string, error) {
	if s == nil || len(s.priv) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("invalid ed25519 signer")
	}
	msg := auditSigningMessage(s.keyID, AuditAlgorithmEd25519, eventHash)
	return hex.EncodeToString(ed25519.Sign(s.priv, msg)), nil
}

func (s *Ed25519AuditSigner) Verify(keyID, eventHash, signature string) bool {
	if s == nil || len(s.pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := hex.DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	msg := auditSigningMessage(keyID, AuditAlgorithmEd25519, eventHash)
	return ed25519.Verify(s.pub, msg, sig)
}

// Ed25519AuditVerifier verifies Ed25519 signatures over audit hashes.
type Ed25519AuditVerifier struct {
	pub ed25519.PublicKey
}

// Ed25519Verifier constructs an Ed25519 verifier. Invalid public key lengths
// are retained but all verifications return false.
func Ed25519Verifier(pub ed25519.PublicKey) *Ed25519AuditVerifier {
	return &Ed25519AuditVerifier{pub: append(ed25519.PublicKey(nil), pub...)}
}

func (v *Ed25519AuditVerifier) Algorithm() string { return AuditAlgorithmEd25519 }

func (v *Ed25519AuditVerifier) Verify(keyID, eventHash, signature string) bool {
	if v == nil || len(v.pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := hex.DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	msg := auditSigningMessage(keyID, AuditAlgorithmEd25519, eventHash)
	return ed25519.Verify(v.pub, msg, sig)
}

// HMACSHA256AuditSigner signs audit hashes with HMAC-SHA256.
type HMACSHA256AuditSigner struct {
	keyID  string
	secret []byte
}

// HMACSHA256Signer constructs an HMAC-SHA256 audit signer. Secrets must be at
// least 32 bytes.
func HMACSHA256Signer(keyID string, secret []byte) (*HMACSHA256AuditSigner, error) {
	if keyID == "" || strings.IndexByte(keyID, 0) >= 0 {
		return nil, fmt.Errorf("audit signer requires a non-empty key id")
	}
	if len(secret) < 32 {
		return nil, fmt.Errorf("hmac-sha256 audit secret must be at least 32 bytes, got %d", len(secret))
	}
	return &HMACSHA256AuditSigner{
		keyID:  keyID,
		secret: append([]byte(nil), secret...),
	}, nil
}

func (s *HMACSHA256AuditSigner) KeyID() string     { return s.keyID }
func (s *HMACSHA256AuditSigner) Algorithm() string { return AuditAlgorithmHMACSHA }

func (s *HMACSHA256AuditSigner) mac(keyID, eventHash string) []byte {
	h := hmac.New(sha256.New, s.secret)
	h.Write(auditSigningMessage(keyID, AuditAlgorithmHMACSHA, eventHash))
	return h.Sum(nil)
}

func (s *HMACSHA256AuditSigner) Sign(eventHash string) (string, error) {
	if s == nil || len(s.secret) < 32 {
		return "", fmt.Errorf("invalid hmac-sha256 signer")
	}
	return hex.EncodeToString(s.mac(s.keyID, eventHash)), nil
}

func (s *HMACSHA256AuditSigner) Verify(keyID, eventHash, signature string) bool {
	if s == nil || len(s.secret) < 32 {
		return false
	}
	got, err := hex.DecodeString(signature)
	if err != nil || len(got) != sha256.Size {
		return false
	}
	want := s.mac(keyID, eventHash)
	return hmac.Equal(want, got)
}

// canonicalAuditMetadata keeps metadata keys explicitly sorted.
type canonicalAuditMetadata struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type canonicalAuditPayload struct {
	Sequence    uint64                   `json:"sequence"`
	EventID     string                   `json:"event_id"`
	Timestamp   string                   `json:"timestamp"`
	Actor       string                   `json:"actor"`
	Namespace   string                   `json:"namespace"`
	Action      string                   `json:"action"`
	Resource    string                   `json:"resource"`
	Protocol    string                   `json:"protocol"`
	Outcome     AuditOutcome             `json:"outcome"`
	Reason      string                   `json:"reason"`
	Metadata    []canonicalAuditMetadata `json:"metadata"`
	PrevHash    string                   `json:"prev_hash"`
	KeyID       string                   `json:"key_id"`
	Algorithm   string                   `json:"algorithm"`
	StreamID    string                   `json:"stream_id"`
	OperationID string                   `json:"operation_id"`
}

// CanonicalAuditEvent serializes every signed/chain-covered field of event,
// excluding EventHash and Signature, with metadata keys sorted.
func CanonicalAuditEvent(event AuditEvent) ([]byte, error) {
	keys := make([]string, 0, len(event.Metadata))
	for k := range event.Metadata {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	meta := make([]canonicalAuditMetadata, 0, len(keys))
	for _, k := range keys {
		meta = append(meta, canonicalAuditMetadata{Key: k, Value: event.Metadata[k]})
	}
	payload := canonicalAuditPayload{
		Sequence:    event.Sequence,
		EventID:     event.EventID,
		Timestamp:   event.Timestamp.UTC().Format(time.RFC3339Nano),
		Actor:       event.Actor,
		Namespace:   event.Namespace,
		Action:      event.Action,
		Resource:    event.Resource,
		Protocol:    event.Protocol,
		Outcome:     event.Outcome,
		Reason:      event.Reason,
		Metadata:    meta,
		PrevHash:    event.PrevHash,
		KeyID:       event.KeyID,
		Algorithm:   event.Algorithm,
		StreamID:    auditEventStreamID(event),
		OperationID: auditEventOperationID(event),
	}
	return json.Marshal(payload)
}

// ComputeAuditEventHash computes hex(SHA-256(PrevHash || 0x00 || canonical)).
func ComputeAuditEventHash(event AuditEvent) (string, error) {
	payload, err := CanonicalAuditEvent(event)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(event.PrevHash))
	h.Write([]byte{0})
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func auditEventStreamID(event AuditEvent) string {
	if event.Metadata == nil {
		return ""
	}
	return event.Metadata[AuditMetadataStreamID]
}

func auditEventsSameContent(a, b AuditEvent) bool {
	if a.EventID != b.EventID ||
		!a.Timestamp.Equal(b.Timestamp) ||
		a.Actor != b.Actor ||
		a.Namespace != b.Namespace ||
		a.Action != b.Action ||
		a.Resource != b.Resource ||
		a.Protocol != b.Protocol ||
		a.Outcome != b.Outcome ||
		a.Reason != b.Reason {
		return false
	}
	if len(a.Metadata) != len(b.Metadata) {
		return false
	}
	for k, v := range a.Metadata {
		if b.Metadata[k] != v {
			return false
		}
	}
	return true
}

func auditEventMatchesRequest(request, stored AuditEvent) bool {
	if request.EventID != "" && request.EventID != stored.EventID {
		return false
	}
	if !request.Timestamp.IsZero() && !request.Timestamp.Equal(stored.Timestamp) {
		return false
	}
	if request.Actor != stored.Actor ||
		request.Namespace != stored.Namespace ||
		request.Action != stored.Action ||
		request.Resource != stored.Resource ||
		request.Protocol != stored.Protocol ||
		request.Outcome != stored.Outcome ||
		request.Reason != stored.Reason {
		return false
	}
	requestMeta := make(map[string]string, len(request.Metadata))
	for k, v := range request.Metadata {
		if k == AuditMetadataStreamID || k == AuditMetadataOperationID {
			continue
		}
		requestMeta[k] = v
	}
	storedMeta := make(map[string]string, len(stored.Metadata))
	for k, v := range stored.Metadata {
		if k == AuditMetadataStreamID || k == AuditMetadataOperationID {
			continue
		}
		storedMeta[k] = v
	}
	if len(requestMeta) != len(storedMeta) {
		return false
	}
	for k, v := range requestMeta {
		if storedMeta[k] != v {
			return false
		}
	}
	return true
}

func auditEventOperationID(event AuditEvent) string {
	if event.Metadata == nil {
		return ""
	}
	return event.Metadata[AuditMetadataOperationID]
}

func cloneAuditEvent(event AuditEvent) AuditEvent {
	out := event
	if event.Metadata != nil {
		out.Metadata = make(map[string]string, len(event.Metadata))
		for k, v := range event.Metadata {
			out.Metadata[k] = v
		}
	}
	return out
}

func newAuditEventID(sequence uint64) string {
	var b [16]byte
	if _, err := crand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("event-%d-%d", time.Now().UnixNano(), sequence)
}

// AuditSink receives signed, sequenced audit events.
type AuditSink interface {
	Emit(ctx context.Context, event AuditEvent) error
}

// AuditLogger maintains a thread-safe monotonic sequence and hash chain.
type AuditLogger struct {
	mu        sync.Mutex
	signer    AuditSigner
	sink      AuditSink
	verifiers *KeyRing
	streamID  string
	sequence  uint64
	prevHash  string
	poisoned  error
	now       func() time.Time
}

// AuditLoggerOption customizes logger construction.
type AuditLoggerOption func(*AuditLogger)

// WithAuditClock overrides the wall clock used for events without a timestamp.
func WithAuditClock(now func() time.Time) AuditLoggerOption {
	return func(l *AuditLogger) {
		if now != nil {
			l.now = now
		}
	}
}

// WithAuditStreamID binds the logger to a durable audit stream identifier.
func WithAuditStreamID(streamID string) AuditLoggerOption {
	return func(l *AuditLogger) {
		l.streamID = streamID
	}
}

// WithAuditKeyRing supplies verification keys for historical audit events.
// It is required after signing-key rotation when the current signer alone
// cannot verify older events. The current signer is also registered.
func WithAuditKeyRing(ring *KeyRing) AuditLoggerOption {
	return func(l *AuditLogger) {
		if ring != nil {
			l.verifiers = ring
		}
	}
}

// NewAuditLogger builds a signed audit logger. When the sink supports durable
// stream heads (AuditHeadLoader), the logger recovers the committed head so a
// restart, failover, or lost acknowledgement can never reuse a sequence or
// previous hash.
func NewAuditLogger(signer AuditSigner, sink AuditSink, opts ...AuditLoggerOption) (*AuditLogger, error) {
	if signer == nil {
		return nil, fmt.Errorf("audit logger requires a signer")
	}
	if sink == nil {
		return nil, fmt.Errorf("audit logger requires a sink")
	}
	if signer.KeyID() == "" {
		return nil, fmt.Errorf("audit signer requires a non-empty key id")
	}
	if !validAuditAlgorithm(signer.Algorithm()) {
		return nil, fmt.Errorf("unsupported audit signer algorithm %q", signer.Algorithm())
	}
	l := &AuditLogger{
		signer:    signer,
		sink:      sink,
		verifiers: NewKeyRing(),
		streamID:  DefaultAuditStreamID,
		now:       time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(l)
		}
	}
	if l.now == nil {
		l.now = time.Now
	}
	if strings.TrimSpace(l.streamID) == "" || strings.IndexByte(l.streamID, 0) >= 0 {
		return nil, fmt.Errorf("audit logger requires a non-empty stream id")
	}
	if verifier, ok := signer.(AuditSignatureVerifier); ok {
		if verifier.Algorithm() != signer.Algorithm() {
			return nil, fmt.Errorf("audit signer %q algorithm %q does not match verifier algorithm %q",
				signer.KeyID(), signer.Algorithm(), verifier.Algorithm())
		}
		if err := l.verifiers.AddVerifier(signer.KeyID(), verifier); err != nil {
			return nil, err
		}
	}
	if loader, ok := sink.(AuditHeadLoader); ok {
		head, err := loader.LoadAuditHead(context.Background(), l.streamID)
		if err != nil {
			return nil, fmt.Errorf("load audit stream head: %w", err)
		}
		if head.StreamID != "" && head.StreamID != l.streamID {
			return nil, fmt.Errorf("audit sink returned head for stream %q, want %q", head.StreamID, l.streamID)
		}
		if head.Sequence == 0 && head.Hash != "" {
			return nil, fmt.Errorf("audit sink returned invalid head at sequence 0")
		}
		if head.Sequence > 0 && head.Hash == "" {
			return nil, fmt.Errorf("audit sink returned head at sequence %d without a hash", head.Sequence)
		}
		if history, ok := sink.(AuditChainLoader); ok {
			events, err := history.LoadAuditEvents(context.Background(), l.streamID)
			if err != nil {
				return nil, fmt.Errorf("load audit history for recovery: %w", err)
			}
			if len(events) > 0 {
				checkpoint := AuditCheckpoint{StreamID: l.streamID, Sequence: head.Sequence, HeadHash: head.Hash}
				if err := NewAuditVerifierWithCheckpoint(l.verifiers, checkpoint).VerifyChain(events); err != nil {
					return nil, fmt.Errorf("verify recovered audit chain: %w", err)
				}
			} else if head.Sequence != 0 || head.Hash != "" {
				return nil, fmt.Errorf("%w: durable audit head has no corresponding history", ErrAuditVerification)
			}
		}
		l.sequence = head.Sequence
		l.prevHash = head.Hash
	}
	return l, nil
}

// StreamID returns the stream this logger writes to.
func (l *AuditLogger) StreamID() string {
	if l == nil {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.streamID
}

// Checkpoint returns a point-in-time trusted checkpoint for the stream.
func (l *AuditLogger) Checkpoint() AuditCheckpoint {
	if l == nil {
		return AuditCheckpoint{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return AuditCheckpoint{
		StreamID: l.streamID,
		Sequence: l.sequence,
		HeadHash: l.prevHash,
	}
}

// TrustedCheckpoint is an alias for Checkpoint.
func (l *AuditLogger) TrustedCheckpoint() AuditCheckpoint {
	return l.Checkpoint()
}

// Ready reports whether the logger has a signer, sink, and registered
// verifier capable of verifying the next produced signature.
func (l *AuditLogger) Ready() error {
	if l == nil {
		return fmt.Errorf("nil audit logger")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.signer == nil || l.sink == nil {
		return fmt.Errorf("audit logger is not fully configured")
	}
	if l.verifiers == nil {
		return fmt.Errorf("audit logger has no verifier set")
	}
	verifier, ok := l.verifiers.Verifier(l.signer.KeyID())
	if !ok {
		return fmt.Errorf("no registered verifier for audit signer key %q", l.signer.KeyID())
	}
	if verifier.Algorithm() != l.signer.Algorithm() {
		return fmt.Errorf("audit verifier algorithm %q does not match signer algorithm %q",
			verifier.Algorithm(), l.signer.Algorithm())
	}
	return nil
}

// RotateSigner switches the signing key while preserving the sequence and
// hash chain. Subsequent events are signed with the new key and can be
// verified with a KeyRing containing both old and new public keys. Key IDs
// are immutable: rotating to a different key or algorithm under an already
// registered key ID is rejected.
func (l *AuditLogger) RotateSigner(signer AuditSigner) error {
	if l == nil {
		return fmt.Errorf("nil audit logger")
	}
	if signer == nil || signer.KeyID() == "" {
		return fmt.Errorf("audit logger requires a signer with a non-empty key id")
	}
	if !validAuditAlgorithm(signer.Algorithm()) {
		return fmt.Errorf("unsupported audit signer algorithm %q", signer.Algorithm())
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.verifiers == nil {
		l.verifiers = NewKeyRing()
	}
	keyID := signer.KeyID()
	if existing, ok := l.verifiers.Verifier(keyID); ok {
		if existing.Algorithm() != signer.Algorithm() {
			return fmt.Errorf("audit key id %q is already registered with algorithm %q", keyID, existing.Algorithm())
		}
		const probe = "cosi-audit-signer-rotation-probe-v1"
		sig, err := signer.Sign(probe)
		if err != nil {
			return fmt.Errorf("probe audit signer %q: %w", keyID, err)
		}
		if strings.TrimSpace(sig) == "" || !existing.Verify(keyID, probe, sig) {
			return fmt.Errorf("audit key id %q is already registered with different key material", keyID)
		}
	} else {
		verifier, ok := signer.(AuditSignatureVerifier)
		if !ok {
			return fmt.Errorf("audit signer %q cannot verify its signatures for registration", keyID)
		}
		if verifier.Algorithm() != signer.Algorithm() {
			return fmt.Errorf("audit signer %q algorithm %q does not match verifier algorithm %q",
				keyID, signer.Algorithm(), verifier.Algorithm())
		}
		if err := l.verifiers.AddVerifier(keyID, verifier); err != nil {
			return err
		}
	}
	l.signer = signer
	return nil
}

// Emit signs and delivers event. It is an alias for SignAndEmit that discards
// the prepared event copy; sink failures still return the error and leave the
// chain head unchanged unless the sink is inspected and found to have
// committed the event.
func (l *AuditLogger) Emit(ctx context.Context, event AuditEvent) error {
	_, err := l.SignAndEmit(ctx, event)
	return err
}

// Log is an alias for Emit.
func (l *AuditLogger) Log(ctx context.Context, event AuditEvent) error {
	return l.Emit(ctx, event)
}

// EmitEvent signs and delivers event and returns the final signed event.
func (l *AuditLogger) EmitEvent(ctx context.Context, event AuditEvent) (AuditEvent, error) {
	return l.SignAndEmit(ctx, event)
}

func (l *AuditLogger) advanceLocked(sequence uint64, hash string) {
	if sequence > l.sequence {
		l.sequence = sequence
		l.prevHash = hash
		return
	}
	if sequence == l.sequence && sequence > 0 && l.prevHash == "" {
		l.prevHash = hash
	}
}

func (l *AuditLogger) lookupCommittedLocked(ctx context.Context, opID string) (AuditEvent, bool, error) {
	lookup, ok := l.sink.(AuditEventLookup)
	if !ok {
		return AuditEvent{}, false, nil
	}
	event, found, err := lookup.LookupAuditEvent(ctx, l.streamID, opID)
	if err != nil {
		return AuditEvent{}, false, err
	}
	if !found {
		return AuditEvent{}, false, nil
	}
	if err := NewAuditVerifier(l.verifiers).VerifyEvent(event); err != nil {
		return AuditEvent{}, false, fmt.Errorf("recovered audit event failed verification: %w", err)
	}
	if event.Sequence > l.sequence {
		l.advanceLocked(event.Sequence, event.EventHash)
	}
	return event, true, nil
}

func (l *AuditLogger) recoverHeadLocked(ctx context.Context, prepared AuditEvent) (bool, error) {
	loader, ok := l.sink.(AuditHeadLoader)
	if !ok {
		return false, nil
	}
	head, err := loader.LoadAuditHead(ctx, l.streamID)
	if err != nil {
		return false, err
	}
	if head.StreamID != "" && head.StreamID != l.streamID {
		return false, fmt.Errorf("audit sink returned head for stream %q, want %q", head.StreamID, l.streamID)
	}
	if head.Sequence > l.sequence {
		l.advanceLocked(head.Sequence, head.Hash)
	}
	if head.Sequence == prepared.Sequence && head.Hash == prepared.EventHash {
		return true, nil
	}
	// The local head now reflects the durable head if it advanced, which
	// prevents reusing a sequence or previous hash on the next append.
	return false, nil
}

// SignAndEmit assigns sequence/hash/signature fields, delivers the signed
// event to the sink, and only advances the in-memory sequence and hash chain
// when the append is durably committed (or recovered from the sink after an
// ambiguous acknowledgement failure). The event's EventID is its stable
// operation id; retrying the same EventID is idempotent.
func (l *AuditLogger) SignAndEmit(ctx context.Context, event AuditEvent) (AuditEvent, error) {
	if l == nil {
		return AuditEvent{}, fmt.Errorf("nil audit logger")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.signer == nil || l.sink == nil {
		return AuditEvent{}, fmt.Errorf("audit logger is not fully configured")
	}
	if l.poisoned != nil {
		return AuditEvent{}, fmt.Errorf("audit stream head is uncertain after a failed append: %w", l.poisoned)
	}

	opID := event.EventID
	if opID == "" {
		opID = newAuditEventID(l.sequence + 1)
	}
	if strings.IndexByte(opID, 0) >= 0 {
		return AuditEvent{}, fmt.Errorf("audit operation id contains a NUL byte")
	}
	if existing, found, err := l.lookupCommittedLocked(ctx, opID); err != nil {
		return AuditEvent{}, err
	} else if found {
		if !auditEventMatchesRequest(event, existing) {
			return AuditEvent{}, fmt.Errorf("%w: operation id %q", ErrAuditEventConflict, opID)
		}
		return cloneAuditEvent(existing), nil
	}

	prepared := cloneAuditEvent(event)
	prepared.EventID = opID
	if prepared.Metadata == nil {
		prepared.Metadata = make(map[string]string)
	}
	prepared.Metadata[AuditMetadataStreamID] = l.streamID
	prepared.Metadata[AuditMetadataOperationID] = opID
	prepared.Sequence = l.sequence + 1
	prepared.PrevHash = l.prevHash
	if prepared.Timestamp.IsZero() {
		prepared.Timestamp = l.now().UTC()
	} else {
		prepared.Timestamp = prepared.Timestamp.UTC()
	}
	prepared.EventHash = ""
	prepared.Signature = ""
	prepared.KeyID = l.signer.KeyID()
	prepared.Algorithm = l.signer.Algorithm()

	hash, err := ComputeAuditEventHash(prepared)
	if err != nil {
		return AuditEvent{}, err
	}
	prepared.EventHash = hash
	sig, err := l.signer.Sign(hash)
	if err != nil {
		return AuditEvent{}, err
	}
	if strings.TrimSpace(sig) == "" {
		return AuditEvent{}, fmt.Errorf("audit signer %q returned an empty signature", prepared.KeyID)
	}
	verifier, ok := l.verifiers.Verifier(prepared.KeyID)
	if !ok {
		return AuditEvent{}, fmt.Errorf("no registered verifier for audit key %q", prepared.KeyID)
	}
	if verifier.Algorithm() != prepared.Algorithm {
		return AuditEvent{}, fmt.Errorf("audit verifier algorithm %q does not match signer algorithm %q",
			verifier.Algorithm(), prepared.Algorithm)
	}
	if !verifier.Verify(prepared.KeyID, hash, sig) {
		return AuditEvent{}, fmt.Errorf("audit signer %q produced a signature that does not verify", prepared.KeyID)
	}
	prepared.Signature = sig

	expected := AuditStreamHead{StreamID: l.streamID, Sequence: l.sequence, Hash: l.prevHash}
	// Verify the durable head before emitting when the sink exposes it. The
	// expected head is also carried in context so transactional in-memory
	// sinks can atomically compare it during Emit without changing AuditSink.
	if loader, ok := l.sink.(AuditHeadLoader); ok {
		head, err := loader.LoadAuditHead(ctx, l.streamID)
		if err != nil {
			return AuditEvent{}, fmt.Errorf("load audit stream head: %w", err)
		}
		if head.StreamID != "" && head.StreamID != l.streamID {
			return AuditEvent{}, fmt.Errorf("audit sink returned head for stream %q, want %q", head.StreamID, l.streamID)
		}
		if head.Sequence != l.sequence || head.Hash != l.prevHash {
			if head.Sequence > l.sequence {
				l.advanceLocked(head.Sequence, head.Hash)
			}
			return AuditEvent{}, fmt.Errorf("%w: expected sequence %d hash %q, durable head is %d hash %q",
				ErrAuditHeadConflict, expected.Sequence, expected.Hash, head.Sequence, head.Hash)
		}
	}
	emitCtx := withAuditExpectedHead(ctx, expected)
	if err := l.sink.Emit(emitCtx, cloneAuditEvent(prepared)); err != nil {
		if recovered, found, lookupErr := l.lookupCommittedLocked(ctx, opID); lookupErr == nil && found {
			_ = recovered
			return AuditEvent{}, err
		}
		if _, ok := l.sink.(AuditHeadLoader); ok {
			_, _ = l.recoverHeadLocked(ctx, prepared)
		} else {
			l.poisoned = err
		}
		return AuditEvent{}, err
	}
	l.advanceLocked(prepared.Sequence, prepared.EventHash)
	return cloneAuditEvent(prepared), nil
}

// Sequence returns the last successfully emitted sequence number.
func (l *AuditLogger) Sequence() uint64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sequence
}

// PrevHash returns the chain head hash of the last successfully emitted event.
func (l *AuditLogger) PrevHash() string {
	if l == nil {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.prevHash
}

type memoryAuditStream struct {
	head AuditStreamHead
	byOp map[string]AuditEvent
}

// MemoryAuditSink is a race-safe in-memory AuditSink for tests.
type MemoryAuditSink struct {
	mu                 sync.Mutex
	events             []AuditEvent
	streams            map[string]*memoryAuditStream
	failErr            error
	failAfterCommitErr error
}

// NewMemoryAuditSink creates an empty memory sink.
func NewMemoryAuditSink() *MemoryAuditSink {
	return &MemoryAuditSink{streams: make(map[string]*memoryAuditStream)}
}

// SetFail makes subsequent Emit calls return err. Passing nil clears it.
func (s *MemoryAuditSink) SetFail(err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.failErr = err
	s.mu.Unlock()
}

// SetFailAfterCommit makes the next CommitAuditEvent durably store the event
// and then return err, simulating a lost acknowledgement.
func (s *MemoryAuditSink) SetFailAfterCommit(err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.failAfterCommitErr = err
	s.mu.Unlock()
}

func (s *MemoryAuditSink) checkContext(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}

func (s *MemoryAuditSink) streamLocked(streamID string) *memoryAuditStream {
	if s.streams == nil {
		s.streams = make(map[string]*memoryAuditStream)
	}
	st := s.streams[streamID]
	if st == nil {
		st = &memoryAuditStream{
			head: AuditStreamHead{StreamID: streamID},
			byOp: make(map[string]AuditEvent),
		}
		s.streams[streamID] = st
	}
	return st
}

func (s *MemoryAuditSink) Emit(ctx context.Context, event AuditEvent) error {
	if err := s.checkContext(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failErr != nil {
		return s.failErr
	}
	streamID := auditEventStreamID(event)
	if streamID == "" {
		streamID = DefaultAuditStreamID
	}
	st := s.streamLocked(streamID)
	opID := auditEventOperationID(event)
	if opID == "" {
		opID = event.EventID
	}
	if opID != "" {
		if existing, ok := st.byOp[opID]; ok {
			if !auditEventsSameContent(existing, event) {
				return fmt.Errorf("%w: operation id %q", ErrAuditEventConflict, opID)
			}
			return nil
		}
	}
	if expected, hasExpected := auditExpectedHeadFromContext(ctx); hasExpected {
		if expected.StreamID != "" && expected.StreamID != streamID {
			return fmt.Errorf("audit stream id mismatch: expected %q, event %q", expected.StreamID, streamID)
		}
		if st.head.Sequence != expected.Sequence || st.head.Hash != expected.Hash {
			return fmt.Errorf("%w: expected sequence %d hash %q, durable head is %d hash %q",
				ErrAuditHeadConflict, expected.Sequence, expected.Hash, st.head.Sequence, st.head.Hash)
		}
	}
	stored := cloneAuditEvent(event)
	s.events = append(s.events, stored)
	if opID != "" {
		st.byOp[opID] = stored
	}
	if stored.Sequence >= st.head.Sequence {
		st.head.Sequence = stored.Sequence
		st.head.Hash = stored.EventHash
	}
	if s.failAfterCommitErr != nil {
		err := s.failAfterCommitErr
		s.failAfterCommitErr = nil
		return err
	}
	return nil
}

// CommitAuditEvent atomically compares the expected head, deduplicates by the
// event's operation id, and appends the event.
func (s *MemoryAuditSink) CommitAuditEvent(ctx context.Context, expectedHead AuditStreamHead, event AuditEvent) (AuditEvent, AuditStreamHead, error) {
	if err := s.checkContext(ctx); err != nil {
		return AuditEvent{}, AuditStreamHead{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failErr != nil {
		return AuditEvent{}, AuditStreamHead{}, s.failErr
	}
	streamID := auditEventStreamID(event)
	if streamID == "" {
		streamID = DefaultAuditStreamID
	}
	if expectedHead.StreamID != "" && expectedHead.StreamID != streamID {
		return AuditEvent{}, AuditStreamHead{}, fmt.Errorf("audit stream id mismatch: expected %q, event %q", expectedHead.StreamID, streamID)
	}
	st := s.streamLocked(streamID)
	opID := auditEventOperationID(event)
	if opID == "" {
		opID = event.EventID
	}
	if opID != "" {
		if existing, ok := st.byOp[opID]; ok {
			if !auditEventsSameContent(existing, event) {
				return AuditEvent{}, st.head, fmt.Errorf("%w: operation id %q", ErrAuditEventConflict, opID)
			}
			return cloneAuditEvent(existing), st.head, nil
		}
	}
	if st.head.Sequence != expectedHead.Sequence || st.head.Hash != expectedHead.Hash {
		return AuditEvent{}, st.head, fmt.Errorf("%w: expected sequence %d hash %q, durable head is %d hash %q",
			ErrAuditHeadConflict, expectedHead.Sequence, expectedHead.Hash, st.head.Sequence, st.head.Hash)
	}
	stored := cloneAuditEvent(event)
	s.events = append(s.events, stored)
	if opID != "" {
		st.byOp[opID] = stored
	}
	st.head = AuditStreamHead{StreamID: streamID, Sequence: stored.Sequence, Hash: stored.EventHash}
	if s.failAfterCommitErr != nil {
		err := s.failAfterCommitErr
		s.failAfterCommitErr = nil
		return AuditEvent{}, st.head, err
	}
	return cloneAuditEvent(stored), st.head, nil
}

// LoadAuditHead returns the durable head for streamID.
func (s *MemoryAuditSink) LoadAuditHead(ctx context.Context, streamID string) (AuditStreamHead, error) {
	if err := s.checkContext(ctx); err != nil {
		return AuditStreamHead{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if streamID == "" {
		streamID = DefaultAuditStreamID
	}
	st := s.streamLocked(streamID)
	head := st.head
	head.StreamID = streamID
	return head, nil
}

// LookupAuditEvent returns a committed event by operation id.
func (s *MemoryAuditSink) LookupAuditEvent(ctx context.Context, streamID, operationID string) (AuditEvent, bool, error) {
	if err := s.checkContext(ctx); err != nil {
		return AuditEvent{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if streamID == "" {
		streamID = DefaultAuditStreamID
	}
	st := s.streams[streamID]
	if st == nil {
		return AuditEvent{}, false, nil
	}
	event, ok := st.byOp[operationID]
	if !ok {
		return AuditEvent{}, false, nil
	}
	return cloneAuditEvent(event), true, nil
}

// Events returns a defensive copy of all emitted events.
func (s *MemoryAuditSink) Events() []AuditEvent {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]AuditEvent, len(s.events))
	for i := range s.events {
		out[i] = cloneAuditEvent(s.events[i])
	}
	return out
}

// Len returns the number of stored events.
func (s *MemoryAuditSink) Len() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.events)
}

// Last returns the most recently emitted event, if any.
func (s *MemoryAuditSink) Last() (AuditEvent, bool) {
	if s == nil {
		return AuditEvent{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.events) == 0 {
		return AuditEvent{}, false
	}
	return cloneAuditEvent(s.events[len(s.events)-1]), true
}

// KeyRing resolves audit signing key IDs to verifiers, enabling overlap
// during key rotation. Key IDs are immutable: re-registering an existing ID
// with different key material or algorithm is rejected.
type KeyRing struct {
	mu        sync.RWMutex
	verifiers map[string]AuditSignatureVerifier
}

// NewKeyRing creates an empty key ring.
func NewKeyRing() *KeyRing {
	return &KeyRing{verifiers: make(map[string]AuditSignatureVerifier)}
}

func sameAuditVerifier(a, b AuditSignatureVerifier) bool {
	if a == nil || b == nil || a.Algorithm() != b.Algorithm() {
		return false
	}
	switch va := a.(type) {
	case *Ed25519AuditVerifier:
		switch vb := b.(type) {
		case *Ed25519AuditVerifier:
			return bytes.Equal(va.pub, vb.pub)
		case *Ed25519AuditSigner:
			return bytes.Equal(va.pub, vb.pub)
		}
	case *Ed25519AuditSigner:
		switch vb := b.(type) {
		case *Ed25519AuditVerifier:
			return bytes.Equal(va.pub, vb.pub)
		case *Ed25519AuditSigner:
			return bytes.Equal(va.pub, vb.pub)
		}
	case *HMACSHA256AuditSigner:
		if vb, ok := b.(*HMACSHA256AuditSigner); ok {
			return subtle.ConstantTimeCompare(va.secret, vb.secret) == 1
		}
	}
	ta := reflect.TypeOf(a)
	tb := reflect.TypeOf(b)
	if ta != nil && tb != nil && ta == tb && ta.Comparable() {
		return a == b
	}
	return false
}

// AddVerifier registers a verifier for keyID. Existing key IDs are immutable:
// registering different key material or an algorithm change is rejected.
func (r *KeyRing) AddVerifier(keyID string, verifier AuditSignatureVerifier) error {
	if r == nil {
		return fmt.Errorf("nil key ring")
	}
	if keyID == "" {
		return fmt.Errorf("key ring requires a non-empty key id")
	}
	if verifier == nil {
		return fmt.Errorf("key ring requires a non-nil verifier")
	}
	if !validAuditAlgorithm(verifier.Algorithm()) {
		return fmt.Errorf("unsupported audit verifier algorithm %q", verifier.Algorithm())
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.verifiers == nil {
		r.verifiers = make(map[string]AuditSignatureVerifier)
	}
	if existing, ok := r.verifiers[keyID]; ok {
		if existing.Algorithm() != verifier.Algorithm() {
			return fmt.Errorf("audit key id %q is already registered with algorithm %q", keyID, existing.Algorithm())
		}
		if !sameAuditVerifier(existing, verifier) {
			return fmt.Errorf("audit key id %q is already registered with different key material", keyID)
		}
		return nil
	}
	r.verifiers[keyID] = verifier
	return nil
}

// RegisterVerifier is an alias for AddVerifier.
func (r *KeyRing) RegisterVerifier(keyID string, verifier AuditSignatureVerifier) error {
	return r.AddVerifier(keyID, verifier)
}

// AddSigner registers the verification side of an audit signer.
func (r *KeyRing) AddSigner(signer AuditSigner) error {
	if signer == nil {
		return fmt.Errorf("key ring requires a non-nil signer")
	}
	verifier, ok := signer.(AuditSignatureVerifier)
	if !ok {
		return fmt.Errorf("audit signer for key %q cannot verify signatures", signer.KeyID())
	}
	return r.AddVerifier(signer.KeyID(), verifier)
}

// AddEd25519 registers an Ed25519 public key under keyID.
func (r *KeyRing) AddEd25519(keyID string, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("ed25519 public key must be %d bytes, got %d", ed25519.PublicKeySize, len(pub))
	}
	return r.AddVerifier(keyID, Ed25519Verifier(pub))
}

// AddHMAC registers an HMAC-SHA256 secret under keyID.
func (r *KeyRing) AddHMAC(keyID string, secret []byte) error {
	signer, err := HMACSHA256Signer(keyID, secret)
	if err != nil {
		return err
	}
	return r.AddVerifier(keyID, signer)
}

// Verifier returns the verifier registered for keyID.
func (r *KeyRing) Verifier(keyID string) (AuditSignatureVerifier, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	v, ok := r.verifiers[keyID]
	return v, ok
}

// KeyIDs returns the registered key IDs in sorted order.
func (r *KeyRing) KeyIDs() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]string, 0, len(r.verifiers))
	for id := range r.verifiers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// AuditVerifier verifies individual events and complete hash chains against
// a KeyRing.
type AuditVerifier struct {
	KeyRing *KeyRing
	// Checkpoint, when non-nil, is a separately trusted commitment that
	// VerifyChain compares the supplied log against.
	Checkpoint *AuditCheckpoint
}

// NewAuditVerifier creates a verifier backed by ring.
func NewAuditVerifier(ring *KeyRing) *AuditVerifier {
	return &AuditVerifier{KeyRing: ring}
}

// NewAuditVerifierWithCheckpoint creates a verifier that enforces checkpoint.
func NewAuditVerifierWithCheckpoint(ring *KeyRing, checkpoint AuditCheckpoint) *AuditVerifier {
	cp := checkpoint
	return &AuditVerifier{KeyRing: ring, Checkpoint: &cp}
}

// VerifyEvent verifies a single event using this key ring.
func (r *KeyRing) VerifyEvent(event AuditEvent) error {
	return NewAuditVerifier(r).VerifyEvent(event)
}

// VerifyChain verifies a complete event chain using this key ring. An
// optional trusted checkpoint detects truncation; pass one, or use
// VerifyChainWithCheckpoint, whenever the terminal sequence is known.
func (r *KeyRing) VerifyChain(events []AuditEvent, checkpoints ...AuditCheckpoint) error {
	return NewAuditVerifier(r).VerifyChain(events, checkpoints...)
}

// VerifyChainWithCheckpoint verifies a chain and compares it to a trusted
// checkpoint covering the stream id, terminal sequence, and head hash.
func (r *KeyRing) VerifyChainWithCheckpoint(events []AuditEvent, checkpoint AuditCheckpoint) error {
	return NewAuditVerifierWithCheckpoint(r, checkpoint).VerifyChain(events)
}

// VerifyChainAgainstCheckpoint is an alias for VerifyChainWithCheckpoint.
func (r *KeyRing) VerifyChainAgainstCheckpoint(events []AuditEvent, checkpoint AuditCheckpoint) error {
	return r.VerifyChainWithCheckpoint(events, checkpoint)
}

// VerifyChainAtCheckpoint is an alias for VerifyChainWithCheckpoint.
func (r *KeyRing) VerifyChainAtCheckpoint(events []AuditEvent, checkpoint AuditCheckpoint) error {
	return r.VerifyChainWithCheckpoint(events, checkpoint)
}

// VerifyEvent verifies a single event's canonical hash, algorithm/key
// binding, stream binding, and signature. Chain linkage is verified by
// VerifyChain.
func (v *AuditVerifier) VerifyEvent(event AuditEvent) error {
	if v == nil || v.KeyRing == nil {
		return fmt.Errorf("%w: nil key ring", ErrAuditVerification)
	}
	if event.KeyID == "" {
		return fmt.Errorf("%w: missing key id", ErrAuditVerification)
	}
	if !validAuditAlgorithm(event.Algorithm) {
		return fmt.Errorf("%w: unsupported algorithm %q", ErrAuditVerification, event.Algorithm)
	}
	if auditEventStreamID(event) == "" {
		return fmt.Errorf("%w: missing stream id", ErrAuditVerification)
	}
	if event.EventHash == "" {
		return fmt.Errorf("%w: missing event hash", ErrAuditVerification)
	}
	if event.Signature == "" {
		return fmt.Errorf("%w: missing signature", ErrAuditVerification)
	}
	verifier, ok := v.KeyRing.Verifier(event.KeyID)
	if !ok {
		return fmt.Errorf("%w: unknown key id %q", ErrAuditVerification, event.KeyID)
	}
	if verifier.Algorithm() != event.Algorithm {
		return fmt.Errorf("%w: algorithm mismatch for key %q: event %q key %q",
			ErrAuditVerification, event.KeyID, event.Algorithm, verifier.Algorithm())
	}
	computed, err := ComputeAuditEventHash(event)
	if err != nil {
		return fmt.Errorf("%w: canonicalize event: %v", ErrAuditVerification, err)
	}
	if subtle.ConstantTimeCompare([]byte(computed), []byte(event.EventHash)) != 1 {
		return fmt.Errorf("%w: event hash mismatch", ErrAuditVerification)
	}
	if !verifier.Verify(event.KeyID, event.EventHash, event.Signature) {
		return fmt.Errorf("%w: invalid signature", ErrAuditVerification)
	}
	return nil
}

func verifyAuditCheckpoint(events []AuditEvent, checkpoint AuditCheckpoint) error {
	if checkpoint.StreamID == "" {
		return fmt.Errorf("%w: checkpoint missing stream id", ErrAuditVerification)
	}
	if checkpoint.Sequence == 0 {
		return fmt.Errorf("%w: checkpoint has invalid terminal sequence 0", ErrAuditVerification)
	}
	if checkpoint.HeadHash == "" {
		return fmt.Errorf("%w: checkpoint missing head hash", ErrAuditVerification)
	}
	if len(events) == 0 {
		return fmt.Errorf("%w: empty audit log cannot satisfy checkpoint at sequence %d", ErrAuditVerification, checkpoint.Sequence)
	}
	last := events[len(events)-1]
	streamID := auditEventStreamID(events[0])
	if streamID != checkpoint.StreamID {
		return fmt.Errorf("%w: log stream %q does not match checkpoint stream %q",
			ErrAuditVerification, streamID, checkpoint.StreamID)
	}
	if last.Sequence != checkpoint.Sequence {
		return fmt.Errorf("%w: log ends at sequence %d, checkpoint expects %d",
			ErrAuditVerification, last.Sequence, checkpoint.Sequence)
	}
	if subtle.ConstantTimeCompare([]byte(last.EventHash), []byte(checkpoint.HeadHash)) != 1 {
		return fmt.Errorf("%w: log head hash does not match checkpoint", ErrAuditVerification)
	}
	return nil
}

func (v *AuditVerifier) verifyChain(events []AuditEvent, checkpoint *AuditCheckpoint) error {
	if v == nil || v.KeyRing == nil {
		return fmt.Errorf("%w: nil key ring", ErrAuditVerification)
	}
	if len(events) == 0 {
		return fmt.Errorf("%w: empty audit log", ErrAuditVerification)
	}
	prev := ""
	streamID := ""
	for i := range events {
		wantSeq := uint64(i + 1)
		if events[i].Sequence != wantSeq {
			return fmt.Errorf("%w: event %d has sequence %d, want %d",
				ErrAuditVerification, i, events[i].Sequence, wantSeq)
		}
		if events[i].PrevHash != prev {
			return fmt.Errorf("%w: event %d has prev_hash %q, want %q",
				ErrAuditVerification, i, events[i].PrevHash, prev)
		}
		if err := v.VerifyEvent(events[i]); err != nil {
			return fmt.Errorf("event %d: %w", i, err)
		}
		sid := auditEventStreamID(events[i])
		if i == 0 {
			streamID = sid
		} else if sid != streamID {
			return fmt.Errorf("%w: event %d belongs to stream %q, want %q",
				ErrAuditVerification, i, sid, streamID)
		}
		prev = events[i].EventHash
	}
	if checkpoint != nil {
		return verifyAuditCheckpoint(events, *checkpoint)
	}
	return nil
}

// VerifyChain verifies sequence continuity (1..N), PrevHash linkage,
// canonical hashes, algorithm/key IDs, stream binding, and signatures for
// every event. When Checkpoint is set, or an optional checkpoint argument is
// supplied, it also requires the log to end exactly at that trusted
// checkpoint. Empty logs are rejected.
func (v *AuditVerifier) VerifyChain(events []AuditEvent, checkpoints ...AuditCheckpoint) error {
	if v == nil {
		return fmt.Errorf("%w: nil verifier", ErrAuditVerification)
	}
	if len(checkpoints) > 1 {
		return fmt.Errorf("%w: at most one trusted checkpoint may be supplied", ErrAuditVerification)
	}
	cp := v.Checkpoint
	if len(checkpoints) == 1 {
		if cp != nil && *cp != checkpoints[0] {
			return fmt.Errorf("%w: conflicting trusted checkpoints", ErrAuditVerification)
		}
		supplied := checkpoints[0]
		cp = &supplied
	}
	return v.verifyChain(events, cp)
}

// VerifyChainWithCheckpoint verifies the chain and compares it with checkpoint.
func (v *AuditVerifier) VerifyChainWithCheckpoint(events []AuditEvent, checkpoint AuditCheckpoint) error {
	if v == nil {
		return fmt.Errorf("%w: nil verifier", ErrAuditVerification)
	}
	return v.verifyChain(events, &checkpoint)
}

// VerifyChainAgainstCheckpoint is an alias for VerifyChainWithCheckpoint.
func (v *AuditVerifier) VerifyChainAgainstCheckpoint(events []AuditEvent, checkpoint AuditCheckpoint) error {
	return v.VerifyChainWithCheckpoint(events, checkpoint)
}

// VerifyChainAtCheckpoint is an alias for VerifyChainWithCheckpoint.
func (v *AuditVerifier) VerifyChainAtCheckpoint(events []AuditEvent, checkpoint AuditCheckpoint) error {
	return v.VerifyChainWithCheckpoint(events, checkpoint)
}
