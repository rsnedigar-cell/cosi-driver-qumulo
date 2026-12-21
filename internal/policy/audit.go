package policy

import (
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
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	AuditAlgorithmEd25519 = "ed25519"
	AuditAlgorithmHMACSHA = "hmac-sha256"
)

// ErrAuditVerification is returned when an audit event or chain fails
// integrity, linkage, key, or signature verification.
var ErrAuditVerification = errors.New("audit verification failed")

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
	Sequence  uint64                   `json:"sequence"`
	EventID   string                   `json:"event_id"`
	Timestamp string                   `json:"timestamp"`
	Actor     string                   `json:"actor"`
	Namespace string                   `json:"namespace"`
	Action    string                   `json:"action"`
	Resource  string                   `json:"resource"`
	Protocol  string                   `json:"protocol"`
	Outcome   AuditOutcome             `json:"outcome"`
	Reason    string                   `json:"reason"`
	Metadata  []canonicalAuditMetadata `json:"metadata"`
	PrevHash  string                   `json:"prev_hash"`
	KeyID     string                   `json:"key_id"`
	Algorithm string                   `json:"algorithm"`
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
		Sequence:  event.Sequence,
		EventID:   event.EventID,
		Timestamp: event.Timestamp.UTC().Format(time.RFC3339Nano),
		Actor:     event.Actor,
		Namespace: event.Namespace,
		Action:    event.Action,
		Resource:  event.Resource,
		Protocol:  event.Protocol,
		Outcome:   event.Outcome,
		Reason:    event.Reason,
		Metadata:  meta,
		PrevHash:  event.PrevHash,
		KeyID:     event.KeyID,
		Algorithm: event.Algorithm,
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
	mu       sync.Mutex
	signer   AuditSigner
	sink     AuditSink
	sequence uint64
	prevHash string
	now      func() time.Time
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

// NewAuditLogger builds a signed audit logger.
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
		signer: signer,
		sink:   sink,
		now:    time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(l)
		}
	}
	if l.now == nil {
		l.now = time.Now
	}
	return l, nil
}

// RotateSigner switches the signing key while preserving the sequence and
// hash chain. Subsequent events are signed with the new key and can be
// verified with a KeyRing containing both old and new public keys.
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
	l.signer = signer
	return nil
}

// Emit signs and delivers event. It is an alias for SignAndEmit that discards
// the prepared event copy; sink failures still return the error and leave the
// chain head unchanged.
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

// SignAndEmit assigns sequence/hash/signature fields, delivers the signed
// event to the sink, and only then advances the sequence and hash chain.
// If the sink returns an error, the sequence and PrevHash do not advance and
// the error is returned (fail-closed).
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

	prepared := cloneAuditEvent(event)
	prepared.Sequence = l.sequence + 1
	prepared.PrevHash = l.prevHash
	if prepared.Timestamp.IsZero() {
		prepared.Timestamp = l.now().UTC()
	} else {
		prepared.Timestamp = prepared.Timestamp.UTC()
	}
	if prepared.EventID == "" {
		prepared.EventID = newAuditEventID(prepared.Sequence)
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
	prepared.Signature = sig

	if err := l.sink.Emit(ctx, cloneAuditEvent(prepared)); err != nil {
		return AuditEvent{}, err
	}
	l.sequence = prepared.Sequence
	l.prevHash = prepared.EventHash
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

// MemoryAuditSink is a race-safe in-memory AuditSink for tests.
type MemoryAuditSink struct {
	mu      sync.Mutex
	events  []AuditEvent
	failErr error
}

// NewMemoryAuditSink creates an empty memory sink.
func NewMemoryAuditSink() *MemoryAuditSink {
	return &MemoryAuditSink{}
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

func (s *MemoryAuditSink) Emit(ctx context.Context, event AuditEvent) error {
	if ctx != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failErr != nil {
		return s.failErr
	}
	s.events = append(s.events, cloneAuditEvent(event))
	return nil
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
// during key rotation.
type KeyRing struct {
	mu        sync.RWMutex
	verifiers map[string]AuditSignatureVerifier
}

// NewKeyRing creates an empty key ring.
func NewKeyRing() *KeyRing {
	return &KeyRing{verifiers: make(map[string]AuditSignatureVerifier)}
}

// AddVerifier registers a verifier for keyID.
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
}

// NewAuditVerifier creates a verifier backed by ring.
func NewAuditVerifier(ring *KeyRing) *AuditVerifier {
	return &AuditVerifier{KeyRing: ring}
}

// VerifyEvent verifies a single event using this key ring.
func (r *KeyRing) VerifyEvent(event AuditEvent) error {
	return NewAuditVerifier(r).VerifyEvent(event)
}

// VerifyChain verifies a complete event chain using this key ring.
func (r *KeyRing) VerifyChain(events []AuditEvent) error {
	return NewAuditVerifier(r).VerifyChain(events)
}

// VerifyEvent verifies a single event's canonical hash, algorithm/key
// binding, and signature. Chain linkage is verified by VerifyChain.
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

// VerifyChain verifies sequence continuity (1..N), PrevHash linkage,
// canonical hashes, algorithm/key IDs, and signatures for every event.
func (v *AuditVerifier) VerifyChain(events []AuditEvent) error {
	if v == nil || v.KeyRing == nil {
		return fmt.Errorf("%w: nil key ring", ErrAuditVerification)
	}
	prev := ""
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
		prev = events[i].EventHash
	}
	return nil
}
