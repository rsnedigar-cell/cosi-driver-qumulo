package csidriver

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"strconv"
	"strings"
	"sync"
)

const (
	volumeHandlePrefix = "qv1:"
	// snapshotHandlePrefix is the original signed-JSON snapshot ID emitted by
	// the unreleased feature branch. It is still decoded so that snapshots
	// taken by lab builds remain deletable and restorable, but it is never
	// emitted: its ~320-byte encoding exceeds the CSI 128-byte string limit.
	snapshotHandlePrefix = "qs1:"
	// snapshotHandleV2Prefix is the compact authenticated snapshot ID:
	//
	//	qs2:<snapshot id>.<source directory id>.<32 hex name digest>.<mac>
	//
	// The endpoint and REST port are bound by the MAC rather than carried in
	// the ID, and the MAC is a 128-bit truncated HMAC-SHA256. The worst case
	// (20-digit IDs) is 101 bytes, inside the CSI 128-byte limit.
	snapshotHandleV2Prefix = "qs2:"
	// snapshotHandleV3Prefix carries authenticated array/tenant digests so a
	// compact ID can be routed back to the exact trusted array in multi-array mode.
	snapshotHandleV3Prefix = "qs3:"
	snapshotV2MACBytes     = 16
	// snapshotNameDigestHex is the length of the hex SHA-256 prefix of the
	// CSI snapshot name used as the Qumulo name suffix (128 bits).
	snapshotNameDigestHex = 32
	// maxCSIIdentifierBytes is the CSI v1.13 general string size limit.
	maxCSIIdentifierBytes = 128
	// volumeHandleEd25519Marker separates the signed JSON volume handle from
	// the optional asymmetric signature inside the base64 payload. Older
	// decoders parse the leading JSON value and ignore the trailing bytes.
	volumeHandleEd25519Marker = "\ned25519:"
)

// deriveHandleVerifyPublicKey deterministically derives the Ed25519 public
// key paired with a CSI handle signing key. Nodes can verify handles with
// this key alone (no Qumulo administrative or HMAC key material).
func deriveHandleVerifyPublicKey(key []byte) ed25519.PublicKey {
	if len(key) < 32 {
		return nil
	}
	seed := sha256.Sum256(key)
	privateKey := ed25519.NewKeyFromSeed(seed[:])
	return append(ed25519.PublicKey(nil), privateKey.Public().(ed25519.PublicKey)...)
}

// EncodeHandleVerifyPubKey returns the standard-base64 Ed25519 public key
// derived exactly as handle verification uses it (SHA-256 seed of the handle
// signing key). The private signing key is never returned or printed.
func EncodeHandleVerifyPubKey(key []byte) (string, error) {
	if len(key) < 32 {
		return "", fmt.Errorf("CSI handle key must contain at least 32 bytes")
	}
	pub := deriveHandleVerifyPublicKey(key)
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("derive Ed25519 handle verification public key")
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

func deriveHandleSigningKey(key []byte) ed25519.PrivateKey {
	if len(key) < 32 {
		return nil
	}
	seed := sha256.Sum256(key)
	return ed25519.NewKeyFromSeed(seed[:])
}

func parseHandleVerifyPubKey(raw []byte) ([]byte, error) {
	if len(raw) == ed25519.PublicKeySize {
		return append([]byte(nil), raw...), nil
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return nil, fmt.Errorf("CSI handle verification public key is empty")
	}
	if decoded, err := hex.DecodeString(text); err == nil && len(decoded) == ed25519.PublicKeySize {
		return decoded, nil
	}
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		if decoded, err := encoding.DecodeString(text); err == nil && len(decoded) == ed25519.PublicKeySize {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("CSI handle verification public key must be a 32-byte Ed25519 key encoded as raw bytes, hex, or base64")
}

func configuredHandleVerifyPubKey(cfg Config) ([]byte, error) {
	if len(cfg.HandleVerifyPubKey) > 0 {
		return parseHandleVerifyPubKey(cfg.HandleVerifyPubKey)
	}
	if len(cfg.HandleKey) >= 32 {
		return deriveHandleVerifyPublicKey(cfg.HandleKey), nil
	}
	return nil, nil
}

func configuredHandleVerifyPubKeys(cfg Config) ([][]byte, error) {
	var ring [][]byte
	add := func(raw []byte) error {
		if len(raw) == 0 {
			return nil
		}
		pub, err := parseHandleVerifyPubKey(raw)
		if err != nil {
			return err
		}
		addUniqueHandleKey(&ring, pub)
		return nil
	}
	if err := add(cfg.HandleVerifyPubKey); err != nil {
		return nil, err
	}
	if len(cfg.HandleVerifyPubKey) == 0 && len(cfg.HandleKey) >= 32 {
		if err := add(deriveHandleVerifyPublicKey(cfg.HandleKey)); err != nil {
			return nil, err
		}
	}
	for _, raw := range cfg.HandleVerifyPubKeys {
		if err := add(raw); err != nil {
			return nil, err
		}
	}
	return ring, nil
}

func volumeHandleEd25519Message(keyID string, jsonPayload []byte) []byte {
	message := make([]byte, 0, len(volumeHandlePrefix)+len(keyID)+1+len(jsonPayload))
	message = append(message, volumeHandlePrefix...)
	message = append(message, keyID...)
	message = append(message, 0)
	message = append(message, jsonPayload...)
	return message
}

type snapshotHandle struct {
	Endpoint        string `json:"endpoint"`
	RESTPort        string `json:"restPort"`
	SnapshotID      string `json:"snapshotID"`
	SourceDirectory string `json:"sourceDirectoryID"`
	// SourceFSPath is only present in legacy qs1 IDs.
	SourceFSPath string `json:"sourceFSPath"`
	NameSuffix   string `json:"nameSuffix"`
	ArrayID      string `json:"arrayID,omitempty"`
	TenantID     string `json:"tenantID,omitempty"`
}

// encode returns the compact qs2 snapshot ID.
func (h snapshotHandle) encode(key []byte, keyIDs ...string) (string, error) {
	if len(key) < 32 {
		return "", fmt.Errorf("CSI handle signing key must contain at least 32 bytes")
	}
	if err := h.validateCommon(); err != nil {
		return "", err
	}
	if h.ArrayID != "" || h.TenantID != "" {
		return h.encodeV3(key)
	}
	keyID := resolvedHandleKeyID(key, keyIDs)
	if err := validateHandleKeyID(keyID); err != nil {
		return "", err
	}
	digest, ok := strings.CutPrefix(h.NameSuffix, qumuloSnapshotPrefix)
	if !ok || !isLowerHex(digest, snapshotNameDigestHex) {
		return "", fmt.Errorf("snapshot name suffix cannot be encoded compactly")
	}
	body := h.SnapshotID + "." + h.SourceDirectory + "." + digest
	signBody := body
	if keyID != "" {
		signBody = body + "." + keyID
	}
	id := snapshotHandleV2Prefix + body
	if keyID != "" {
		id += "." + keyID
	}
	id += "." + signSnapshotV2(h.Endpoint, h.RESTPort, signBody, key)
	if len(id) > maxCSIIdentifierBytes {
		return "", fmt.Errorf("snapshot ID would exceed %d bytes", maxCSIIdentifierBytes)
	}
	return id, nil
}

// encodeLegacy returns the qs1 signed-JSON form. It exists only so tests can
// prove that IDs issued by earlier builds still decode.
func (h snapshotHandle) encodeLegacy(key []byte, keyIDs ...string) (string, error) {
	if len(key) < 32 {
		return "", fmt.Errorf("CSI handle signing key must contain at least 32 bytes")
	}
	if err := h.validateLegacy(); err != nil {
		return "", err
	}
	keyID := resolvedHandleKeyID(key, keyIDs)
	if err := validateHandleKeyID(keyID); err != nil {
		return "", err
	}
	raw, err := json.Marshal(h)
	if err != nil {
		return "", fmt.Errorf("encode snapshot handle: %w", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	signPayload := payload
	prefixPayload := payload
	if keyID != "" {
		signPayload = keyID + "." + payload
		prefixPayload = keyID + "." + payload
	}
	return snapshotHandlePrefix + prefixPayload + "." + signPrefixedHandle(snapshotHandlePrefix, signPayload, key), nil
}

func signSnapshotV2(endpoint, restPort, body string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(snapshotHandleV2Prefix))
	_, _ = mac.Write([]byte(strings.ToLower(endpointHost(endpoint))))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(restPort))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(body))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:snapshotV2MACBytes])
}

func snapshotArrayDigest(arrayID string) string {
	sum := sha256.Sum256([]byte("qumulo-csi-array-v1\x00" + arrayID))
	return hex.EncodeToString(sum[:8])
}

func snapshotTenantDigest(tenantID string) string {
	sum := sha256.Sum256([]byte("qumulo-csi-tenant-v1\x00" + tenantID))
	return hex.EncodeToString(sum[:4])
}

func signSnapshotV3(h snapshotHandle, body string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(snapshotHandleV3Prefix))
	_, _ = mac.Write([]byte(h.ArrayID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(h.TenantID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(strings.ToLower(endpointHost(h.Endpoint))))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(h.RESTPort))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(body))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:snapshotV2MACBytes])
}

func (h snapshotHandle) encodeV3(key []byte) (string, error) {
	if len(key) < 32 {
		return "", fmt.Errorf("CSI handle signing key must contain at least 32 bytes")
	}
	if !trustedArrayIDPattern.MatchString(h.ArrayID) {
		return "", fmt.Errorf("snapshot array identity is invalid")
	}
	if err := validateNamespaceName(h.TenantID); err != nil {
		return "", fmt.Errorf("snapshot tenant identity is invalid: %w", err)
	}
	digest, ok := strings.CutPrefix(h.NameSuffix, qumuloSnapshotPrefix)
	if !ok || !isLowerHex(digest, snapshotNameDigestHex) {
		return "", fmt.Errorf("snapshot name suffix cannot be encoded compactly")
	}
	body := snapshotArrayDigest(h.ArrayID) + "." + snapshotTenantDigest(h.TenantID) + "." + h.SnapshotID + "." + h.SourceDirectory + "." + digest
	id := snapshotHandleV3Prefix + body + "." + signSnapshotV3(h, body, key)
	if len(id) > maxCSIIdentifierBytes {
		return "", fmt.Errorf("snapshot ID would exceed %d bytes", maxCSIIdentifierBytes)
	}
	return id, nil
}

type handleKeyEntry struct {
	id  string
	key []byte
}

// handleKeyIDHints remembers the configured active key ID for callers that
// only have the raw key bytes (for example existing driver code calling
// handle.encode(cfg.HandleKey)). Signing still requires the key itself.
var handleKeyIDHints sync.Map

func rememberHandleKeyID(key []byte, keyID string) {
	if len(key) < 32 {
		return
	}
	handleKeyIDHints.Store(string(key), strings.TrimSpace(keyID))
}

func hintedHandleKeyID(key []byte) string {
	if len(key) < 32 {
		return ""
	}
	value, ok := handleKeyIDHints.Load(string(key))
	if !ok {
		return ""
	}
	id, _ := value.(string)
	return id
}

func clearHandleKeyIDHints() {
	handleKeyIDHints.Range(func(key, _ any) bool {
		handleKeyIDHints.Delete(key)
		return true
	})
}

func resolvedHandleKeyID(key []byte, keyIDs []string) string {
	if len(keyIDs) > 0 {
		return strings.TrimSpace(keyIDs[0])
	}
	return hintedHandleKeyID(key)
}

func validateHandleKeyID(id string) error {
	if id == "" {
		return nil
	}
	if len(id) > 32 {
		return fmt.Errorf("CSI handle key ID must be at most 32 bytes")
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return fmt.Errorf("CSI handle key ID %q contains invalid characters", id)
	}
	return nil
}

// configuredHandleKeys returns the active signing key followed by every
// verify-only key. The active key is always tried first when signing and is
// the only key ever used to mint new handles.
func configuredHandleKeys(cfg Config) []handleKeyEntry {
	entries := make([]handleKeyEntry, 0, 2+len(cfg.HandleVerificationKeys))
	seen := map[string]struct{}{}
	add := func(id string, key []byte) {
		if len(key) < 32 {
			return
		}
		id = strings.TrimSpace(id)
		identity := id + "\x00" + string(key)
		if _, ok := seen[identity]; ok {
			return
		}
		seen[identity] = struct{}{}
		entries = append(entries, handleKeyEntry{id: id, key: append([]byte(nil), key...)})
	}
	add(cfg.HandleKeyID, cfg.HandleKey)
	for i, key := range cfg.HandleVerificationKeys {
		id := ""
		if i < len(cfg.HandleVerificationKeyIDs) {
			id = cfg.HandleVerificationKeyIDs[i]
		}
		add(id, key)
	}
	add(cfg.PreviousHandleKeyID, cfg.PreviousHandleKey)
	for _, key := range cfg.PreviousHandleKeys {
		add(cfg.PreviousHandleKeyID, key)
	}
	add(cfg.NextHandleKeyID, cfg.NextHandleKey)
	if len(cfg.HandleKey) >= 32 {
		rememberHandleKeyID(cfg.HandleKey, cfg.HandleKeyID)
	}
	return entries
}

// verificationKeyCandidates selects which keys may verify a handle. Handles
// minted without a key ID remain verifiable by every configured key. Handles
// that carry a key ID are verified by a matching-ID key when IDs are in use;
// if no configured key has an ID at all, the metadata is treated as a hint
// and all key material is still tried for backward-compatible deployments.
func verificationKeyCandidates(entries []handleKeyEntry, keyID string) []handleKeyEntry {
	if keyID == "" {
		return entries
	}
	matched := make([]handleKeyEntry, 0, 1)
	for _, entry := range entries {
		if entry.id == keyID {
			matched = append(matched, entry)
		}
	}
	if len(matched) > 0 {
		return matched
	}
	// Retained keys loaded through legacy fields may have no key ID at all.
	// They remain eligible for handles that carry key-ID metadata; keys with
	// a conflicting configured ID are not tried.
	legacy := make([]handleKeyEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.id == "" {
			legacy = append(legacy, entry)
		}
	}
	if len(legacy) > 0 {
		return legacy
	}
	return nil
}

func handleKeys(cfg Config) [][]byte {
	entries := configuredHandleKeys(cfg)
	keys := make([][]byte, 0, len(entries))
	for _, entry := range entries {
		keys = append(keys, entry.key)
	}
	return keys
}

// decodeSnapshotHandle authenticates a qs2 (current) or qs1 (legacy) snapshot
// ID with the active signing key or any retained verification key. Every
// failure is a malformed or tampered ID; callers map it to InvalidArgument.
func decodeSnapshotHandle(raw string, cfg Config) (snapshotHandle, error) {
	entries := configuredHandleKeys(cfg)
	if len(entries) == 0 {
		return snapshotHandle{}, fmt.Errorf("CSI handle signing key is unavailable")
	}
	switch {
	case strings.HasPrefix(raw, snapshotHandleV3Prefix):
		return decodeSnapshotHandleV3(raw, cfg)
	case strings.HasPrefix(raw, snapshotHandleV2Prefix):
		if cfg.MultiArrayEnabled {
			return snapshotHandle{}, fmt.Errorf("unscoped snapshot IDs are not valid in multi-array mode")
		}
		return decodeSnapshotHandleV2(raw, cfg)
	case strings.HasPrefix(raw, snapshotHandlePrefix):
		if cfg.MultiArrayEnabled {
			return snapshotHandle{}, fmt.Errorf("unscoped snapshot IDs are not valid in multi-array mode")
		}
		return decodeSnapshotHandleV1(raw, cfg)
	default:
		return snapshotHandle{}, fmt.Errorf("invalid snapshot ID format")
	}
}

// decodeSnapshotHandleV3 authenticates both the snapshot and its trusted array
// before returning any routable endpoint. Array and tenant digests make IDs
// compact; the endpoint itself is always taken from the trusted registry, never
// from caller-controlled text in the ID.
func decodeSnapshotHandleV3(raw string, cfg Config) (snapshotHandle, error) {
	if len(raw) > maxCSIIdentifierBytes || !cfg.MultiArrayEnabled {
		return snapshotHandle{}, fmt.Errorf("invalid snapshot ID format")
	}
	parts := strings.Split(strings.TrimPrefix(raw, snapshotHandleV3Prefix), ".")
	if len(parts) != 6 {
		return snapshotHandle{}, fmt.Errorf("invalid snapshot ID format")
	}
	arrayDigest, tenantDigest, snapshotID, sourceDirectory, nameDigest, suppliedMAC := parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]
	if !isLowerHex(arrayDigest, 16) || !isLowerHex(tenantDigest, 8) || !isLowerHex(nameDigest, snapshotNameDigestHex) {
		return snapshotHandle{}, fmt.Errorf("invalid snapshot ID format")
	}
	body := arrayDigest + "." + tenantDigest + "." + snapshotID + "." + sourceDirectory + "." + nameDigest
	var matched *snapshotHandle
	for _, array := range cfg.TrustedArrays {
		if snapshotArrayDigest(array.ArrayID) != arrayDigest {
			continue
		}
		for _, tenant := range array.Tenants {
			if tenant != "*" && snapshotTenantDigest(tenant) != tenantDigest {
				continue
			}
			// A wildcard tenant cannot be reconstructed from its digest. Such
			// registries are useful for volumes, but snapshot restore/delete needs
			// an authenticated concrete tenant and is therefore rejected below
			// unless the request carries an exact tenant match.
			if tenant == "*" {
				continue
			}
			h := snapshotHandle{
				Endpoint: array.Endpoint, RESTPort: array.RESTPort,
				SnapshotID: snapshotID, SourceDirectory: sourceDirectory,
				NameSuffix: qumuloSnapshotPrefix + nameDigest,
				ArrayID:    array.ArrayID, TenantID: tenant,
			}
			for _, candidate := range configuredHandleKeys(cfg) {
				if hmac.Equal([]byte(suppliedMAC), []byte(signSnapshotV3(h, body, candidate.key))) {
					if err := h.validateCommon(); err != nil {
						return snapshotHandle{}, err
					}
					if matched != nil && *matched != h {
						return snapshotHandle{}, fmt.Errorf("snapshot array identity is ambiguous")
					}
					copy := h
					matched = &copy
				}
			}
		}
	}
	if matched == nil {
		return snapshotHandle{}, fmt.Errorf("snapshot ID signature or trusted array identity is invalid")
	}
	return *matched, nil
}

func decodeSnapshotHandleV2(raw string, cfg Config) (snapshotHandle, error) {
	if len(raw) > maxCSIIdentifierBytes {
		return snapshotHandle{}, fmt.Errorf("invalid snapshot ID format")
	}
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return snapshotHandle{}, fmt.Errorf("snapshot IDs require a configured Qumulo endpoint")
	}
	port, err := configuredRESTPort(cfg.Endpoint, cfg.RESTPort)
	if err != nil {
		return snapshotHandle{}, fmt.Errorf("snapshot REST port does not match this driver instance")
	}
	parts := strings.Split(strings.TrimPrefix(raw, snapshotHandleV2Prefix), ".")
	var snapshotID, sourceDirectory, digest, keyID, signature string
	switch len(parts) {
	case 4:
		snapshotID, sourceDirectory, digest, signature = parts[0], parts[1], parts[2], parts[3]
	case 5:
		snapshotID, sourceDirectory, digest, keyID, signature = parts[0], parts[1], parts[2], parts[3], parts[4]
		if err := validateHandleKeyID(keyID); err != nil {
			return snapshotHandle{}, fmt.Errorf("invalid snapshot ID format")
		}
	default:
		return snapshotHandle{}, fmt.Errorf("invalid snapshot ID format")
	}
	body := snapshotID + "." + sourceDirectory + "." + digest
	signBody := body
	if keyID != "" {
		signBody = body + "." + keyID
	}
	verified := false
	for _, candidate := range verificationKeyCandidates(configuredHandleKeys(cfg), keyID) {
		if hmac.Equal([]byte(signature), []byte(signSnapshotV2(cfg.Endpoint, port, signBody, candidate.key))) {
			verified = true
		}
	}
	if !verified {
		return snapshotHandle{}, fmt.Errorf("snapshot ID signature is invalid")
	}
	if !isLowerHex(digest, snapshotNameDigestHex) {
		return snapshotHandle{}, fmt.Errorf("snapshot name suffix is invalid")
	}
	h := snapshotHandle{
		Endpoint:        endpointHost(cfg.Endpoint),
		RESTPort:        port,
		SnapshotID:      snapshotID,
		SourceDirectory: sourceDirectory,
		NameSuffix:      qumuloSnapshotPrefix + digest,
	}
	if err := h.validateCommon(); err != nil {
		return snapshotHandle{}, err
	}
	return h, nil
}

func decodeSnapshotHandleV1(raw string, cfg Config) (snapshotHandle, error) {
	encoded := strings.TrimPrefix(raw, snapshotHandlePrefix)
	parts := strings.Split(encoded, ".")
	var keyID, payloadPart, signature string
	switch len(parts) {
	case 2:
		payloadPart, signature = parts[0], parts[1]
	case 3:
		keyID, payloadPart, signature = parts[0], parts[1], parts[2]
		if err := validateHandleKeyID(keyID); err != nil {
			return snapshotHandle{}, fmt.Errorf("snapshot ID signature is invalid")
		}
	default:
		return snapshotHandle{}, fmt.Errorf("snapshot ID signature is invalid")
	}
	signPayload := payloadPart
	if keyID != "" {
		signPayload = keyID + "." + payloadPart
	}
	verified := false
	for _, candidate := range verificationKeyCandidates(configuredHandleKeys(cfg), keyID) {
		if hmac.Equal([]byte(signature), []byte(signPrefixedHandle(snapshotHandlePrefix, signPayload, candidate.key))) {
			verified = true
		}
	}
	if signature == "" || !verified {
		return snapshotHandle{}, fmt.Errorf("snapshot ID signature is invalid")
	}
	payload, err := base64.RawURLEncoding.DecodeString(payloadPart)
	if err != nil {
		return snapshotHandle{}, fmt.Errorf("decode snapshot ID: %w", err)
	}
	var h snapshotHandle
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		return snapshotHandle{}, fmt.Errorf("decode snapshot ID: %w", err)
	}
	if err := h.validateLegacy(); err != nil {
		return snapshotHandle{}, err
	}
	if cfg.Endpoint != "" && !sameEndpoint(h.Endpoint, cfg.Endpoint) {
		return snapshotHandle{}, fmt.Errorf("snapshot endpoint does not match this driver instance")
	}
	if cfg.Endpoint != "" {
		configuredPort, err := configuredRESTPort(cfg.Endpoint, cfg.RESTPort)
		if err != nil || h.RESTPort != configuredPort {
			return snapshotHandle{}, fmt.Errorf("snapshot REST port does not match this driver instance")
		}
	}
	return h, nil
}

// validateCommon checks the identity fields shared by both formats: a
// canonical positive snapshot ID, a safe source directory ID and a
// driver-owned name suffix.
func (h snapshotHandle) validateCommon() error {
	if h.Endpoint == "" || h.RESTPort == "" || h.SnapshotID == "" || h.SourceDirectory == "" || h.NameSuffix == "" {
		return fmt.Errorf("snapshot ID is missing required fields")
	}
	if !validSnapshotNumber(h.SnapshotID) {
		return fmt.Errorf("snapshot ID does not name a positive Qumulo snapshot")
	}
	if !validFileIDToken(h.SourceDirectory) {
		return fmt.Errorf("snapshot source directory ID is invalid")
	}
	if !strings.HasPrefix(h.NameSuffix, qumuloSnapshotPrefix) || len(h.NameSuffix) == len(qumuloSnapshotPrefix) || strings.ContainsAny(h.NameSuffix, "\x00\r\n/_") {
		return fmt.Errorf("snapshot name suffix is not driver-owned")
	}
	if strings.ContainsAny(h.Endpoint, "\x00\r\n") {
		return fmt.Errorf("snapshot endpoint is unsafe")
	}
	port, err := strconv.ParseUint(h.RESTPort, 10, 16)
	if err != nil || port == 0 {
		return fmt.Errorf("snapshot REST port is invalid")
	}
	if (h.ArrayID == "") != (h.TenantID == "") {
		return fmt.Errorf("snapshot array and tenant identity must be present together")
	}
	return nil
}

func (h snapshotHandle) validateLegacy() error {
	if err := h.validateCommon(); err != nil {
		return err
	}
	if h.SourceFSPath == "" || strings.ContainsAny(h.SourceFSPath, "\x00\r\n") || !strings.HasPrefix(h.SourceFSPath, "/") || h.SourceFSPath == "/" || path.Clean(h.SourceFSPath) != h.SourceFSPath {
		return fmt.Errorf("snapshot filesystem path is unsafe")
	}
	return nil
}

// sourceSpec is the canonical, format-independent identity of a snapshot
// used as a CreateVolume content source. qs1 and qs2 IDs naming the same
// snapshot produce the same specification.
func (h snapshotHandle) sourceSpec() *contentSourceSpec {
	return &contentSourceSpec{
		Kind:              "snapshot",
		Version:           1,
		Endpoint:          strings.ToLower(endpointHost(h.Endpoint)),
		RESTPort:          h.RESTPort,
		SnapshotID:        h.SnapshotID,
		SourceDirectoryID: h.SourceDirectory,
		NameSuffix:        h.NameSuffix,
		ArrayID:           h.ArrayID,
		TenantID:          h.TenantID,
	}
}

// validSnapshotNumber accepts a canonical positive decimal uint64.
func validSnapshotNumber(id string) bool {
	if id == "" || len(id) > 20 || id[0] == '0' {
		return false
	}
	n, err := strconv.ParseUint(id, 10, 64)
	return err == nil && n > 0
}

// validFileIDToken accepts an opaque Qumulo file ID that can never be read
// as a path, an escape, or an ID separator.
func validFileIDToken(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func isLowerHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// snapshotNameSuffix derives the Qumulo name suffix from the full CSI
// snapshot name. 128 bits makes an accidental collision between two names
// negligible; CreateSnapshot additionally reserves the suffix across every
// source directory, so a collision could only surface as AlreadyExists and
// never as a silent alias.
func snapshotNameSuffix(csiName string) string {
	sum := sha256.Sum256([]byte(csiName))
	return qumuloSnapshotPrefix + hex.EncodeToString(sum[:snapshotNameDigestHex/2])
}

const qumuloSnapshotPrefix = "csi-"

type volumeHandle struct {
	Protocol     protocol `json:"protocol"`
	Endpoint     string   `json:"endpoint"`
	RESTPort     string   `json:"restPort"`
	Server       string   `json:"server"`
	FSPath       string   `json:"fsPath"`
	DirectoryID  string   `json:"directoryID"`
	ResourceID   string   `json:"resourceID"`
	ResourceName string   `json:"resourceName"`
	// MountPath isolates a shared-export volume to one direct child. It is
	// signed into the handle so nodes never mount the common parent.
	MountPath       string `json:"mountPath,omitempty"`
	SpecFingerprint string `json:"specFingerprint"`
	Capacity        int64  `json:"capacityBytes,omitempty"`
	QuotaEnabled    bool   `json:"quotaEnabled"`
	DeleteData      bool   `json:"deleteData"`
	NFSVersion      string `json:"nfsVersion,omitempty"`
	SMBEncrypted    bool   `json:"smbEncrypted,omitempty"`
	ArrayID         string `json:"arrayID,omitempty"`
	TenantID        string `json:"tenantID,omitempty"`
	Namespace       string `json:"namespace,omitempty"`
	NamespaceUID    string `json:"namespaceUID,omitempty"`
	BoundDirectory  bool   `json:"-"`
}

func (h volumeHandle) encode(key []byte, keyIDs ...string) (string, error) {
	if len(key) < 32 {
		return "", fmt.Errorf("CSI handle signing key must contain at least 32 bytes")
	}
	if err := h.validate(); err != nil {
		return "", err
	}
	keyID := resolvedHandleKeyID(key, keyIDs)
	if err := validateHandleKeyID(keyID); err != nil {
		return "", err
	}
	// 0.2.0 signs capacityBytes with omitempty. Its encoder therefore
	// never writes an explicit zero, but its strict decoder accepts one
	// and sees the same value as omission. Reserve that signed presence
	// bit for the directory-bound description. Capacity is mutable and
	// CreateVolume already returns it separately from the immutable ID.
	var wire any = h
	if h.BoundDirectory {
		if h.Capacity != 0 {
			return "", fmt.Errorf("directory-bound volume ID must omit mutable capacity")
		}
		wire = struct {
			volumeHandle
			Capacity int64 `json:"capacityBytes"`
		}{volumeHandle: h}
	}
	raw, err := json.Marshal(wire)
	if err != nil {
		return "", fmt.Errorf("encode volume handle: %w", err)
	}
	privateKey := deriveHandleSigningKey(key)
	if len(privateKey) == 0 {
		return "", fmt.Errorf("CSI handle signing key must contain at least 32 bytes")
	}
	// JSON permits trailing whitespace after the top-level object, which
	// legacy strict decoders ignore. Use a small deterministic whitespace
	// padding so the trailing HMAC character is canonical and fixed ("A");
	// this also makes accidental edits of the opaque HMAC field detectable by
	// verify-only nodes that do not possess the HMAC key.
	var lastID string
	for attempt := 0; attempt < 256; attempt++ {
		signedJSON := make([]byte, 0, len(raw)+attempt)
		signedJSON = append(signedJSON, raw...)
		for i := 0; i < attempt; i++ {
			signedJSON = append(signedJSON, ' ')
		}
		asymmetricSignature := ed25519.Sign(privateKey, volumeHandleEd25519Message(keyID, signedJSON))
		payloadBytes := make([]byte, 0, len(signedJSON)+len(volumeHandleEd25519Marker)+base64.RawURLEncoding.EncodedLen(len(asymmetricSignature)))
		payloadBytes = append(payloadBytes, signedJSON...)
		payloadBytes = append(payloadBytes, volumeHandleEd25519Marker...)
		payloadBytes = append(payloadBytes, base64.RawURLEncoding.EncodeToString(asymmetricSignature)...)
		payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
		signedPart := payload
		if keyID != "" {
			signedPart = keyID + "." + payload
		}
		signature := signPrefixedHandle(volumeHandlePrefix, signedPart, key)
		lastID = volumeHandlePrefix + signedPart + "." + signature
		if signature[len(signature)-1] == 'A' {
			return lastID, nil
		}
	}
	return lastID, nil
}

func decodeVolumeHandle(raw string, cfg Config) (volumeHandle, error) {
	entries := configuredHandleKeys(cfg)
	publicKeys, pubErr := configuredHandleVerifyPubKeys(cfg)
	if pubErr != nil {
		return volumeHandle{}, pubErr
	}
	if len(entries) == 0 && len(publicKeys) == 0 {
		if cfg.Mode == "node" && cfg.AllowUnverifiedNodeHandles {
			return decodeVolumeHandlePublic(raw, cfg)
		}
		return volumeHandle{}, fmt.Errorf("CSI handle signing key is unavailable")
	}
	if !strings.HasPrefix(raw, volumeHandlePrefix) {
		return volumeHandle{}, fmt.Errorf("invalid volume ID format")
	}
	encoded := strings.TrimPrefix(raw, volumeHandlePrefix)
	parts := strings.Split(encoded, ".")
	var keyID, payloadPart, signature string
	switch len(parts) {
	case 2:
		payloadPart, signature = parts[0], parts[1]
	case 3:
		keyID, payloadPart, signature = parts[0], parts[1], parts[2]
		if err := validateHandleKeyID(keyID); err != nil {
			return volumeHandle{}, fmt.Errorf("invalid volume ID format")
		}
	default:
		return volumeHandle{}, fmt.Errorf("invalid volume ID format")
	}
	if payloadPart == "" || signature == "" {
		return volumeHandle{}, fmt.Errorf("volume ID signature is invalid")
	}
	signPayload := payloadPart
	if keyID != "" {
		signPayload = keyID + "." + payloadPart
	}
	candidates := verificationKeyCandidates(entries, keyID)
	hmacVerified := false
	for _, candidate := range candidates {
		if hmac.Equal([]byte(signature), []byte(signPrefixedHandle(volumeHandlePrefix, signPayload, candidate.key))) {
			hmacVerified = true
		}
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(payloadPart)
	if err != nil {
		return volumeHandle{}, fmt.Errorf("decode volume ID: %w", err)
	}
	jsonPayload, asymmetricSignature, err := splitVolumeHandlePayload(payloadBytes)
	if err != nil {
		return volumeHandle{}, err
	}
	asymmetricVerified := false
	if len(asymmetricSignature) == ed25519.SignatureSize {
		for _, publicKey := range publicKeys {
			if len(publicKey) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(publicKey), volumeHandleEd25519Message(keyID, jsonPayload), asymmetricSignature) {
				asymmetricVerified = true
				break
			}
		}
	}
	if len(entries) > 0 {
		// Shared HMAC material makes the outer MAC mandatory. An explicit or
		// overlapping Ed25519 key must never rescue a bad/unknown outer MAC.
		if !hmacVerified {
			return volumeHandle{}, fmt.Errorf("volume ID signature is invalid")
		}
	} else {
		// Public-key-only nodes retain qv1 Ed25519 verification, including a
		// current+previous/next key ring. The outer field is still required to
		// have its canonical shape so malformed wire identities fail closed.
		if !asymmetricVerified || !validHandleHMACSignature(signature) {
			return volumeHandle{}, fmt.Errorf("volume ID signature is invalid")
		}
	}
	return parseVolumeHandleJSON(jsonPayload, cfg)
}

func splitVolumeHandlePayload(payload []byte) ([]byte, []byte, error) {
	index := strings.IndexByte(string(payload), '\n')
	if index < 0 {
		return payload, nil, nil
	}
	marker := "ed25519:"
	rest := string(payload[index+1:])
	if !strings.HasPrefix(rest, marker) {
		return nil, nil, fmt.Errorf("volume ID signature is invalid")
	}
	encodedSignature := strings.TrimPrefix(rest, marker)
	if encodedSignature == "" {
		return nil, nil, fmt.Errorf("volume ID signature is invalid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(encodedSignature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, nil, fmt.Errorf("volume ID signature is invalid")
	}
	return payload[:index], signature, nil
}

func validHandleHMACSignature(signature string) bool {
	if len(signature) != base64.RawURLEncoding.EncodedLen(sha256.Size) {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(signature)
	if err != nil || len(decoded) != sha256.Size {
		return false
	}
	return base64.RawURLEncoding.EncodeToString(decoded) == signature
}

// decodeVolumeHandlePublic handles node mode when no handle key is configured.
// The node cannot verify an HMAC without a key, but it still enforces the
// exact handle schema, strict path/protocol validation and the configured
// endpoint/data-server trust boundary before mounting anything.
func decodeVolumeHandlePublic(raw string, cfg Config) (volumeHandle, error) {
	if !strings.HasPrefix(raw, volumeHandlePrefix) {
		return volumeHandle{}, fmt.Errorf("invalid volume ID format")
	}
	encoded := strings.TrimPrefix(raw, volumeHandlePrefix)
	parts := strings.Split(encoded, ".")
	var payloadPart string
	switch len(parts) {
	case 1:
		payloadPart = parts[0]
	case 2:
		payloadPart = parts[0]
	case 3:
		if err := validateHandleKeyID(parts[0]); err != nil {
			return volumeHandle{}, fmt.Errorf("invalid volume ID format")
		}
		payloadPart = parts[1]
	default:
		return volumeHandle{}, fmt.Errorf("invalid volume ID format")
	}
	if payloadPart == "" {
		return volumeHandle{}, fmt.Errorf("invalid volume ID format")
	}
	return parseVolumeHandlePayload(payloadPart, cfg)
}

func parseVolumeHandlePayload(payloadPart string, cfg Config) (volumeHandle, error) {
	payload, err := base64.RawURLEncoding.DecodeString(payloadPart)
	if err != nil {
		return volumeHandle{}, fmt.Errorf("decode volume ID: %w", err)
	}
	jsonPayload, _, err := splitVolumeHandlePayload(payload)
	if err != nil {
		return volumeHandle{}, err
	}
	return parseVolumeHandleJSON(jsonPayload, cfg)
}

func configuredFloatingIP(cfg Config, server string) bool {
	canonical, err := canonicalFloatingIP(strings.Trim(server, "[]"))
	if err != nil {
		return false
	}
	for _, configured := range cfg.FloatingIPs {
		if candidate, err := canonicalFloatingIP(configured); err == nil && candidate == canonical {
			return true
		}
	}
	return false
}

// isStaticDataServer reports whether server is the one data server the
// operator configured, which defaults to the endpoint host.
func isStaticDataServer(cfg Config, server string) bool {
	static := endpointHost(cfg.DataServer)
	if static == "" {
		static = endpointHost(cfg.Endpoint)
	}
	return static != "" && strings.EqualFold(endpointHost(server), static)
}

func dataServerMatchesConfig(cfg Config, server string) bool {
	return cfg.DataServer == "" || isStaticDataServer(cfg, server) || configuredFloatingIP(cfg, server)
}

func parseVolumeHandleJSON(payload []byte, cfg Config) (volumeHandle, error) {
	var wire struct {
		volumeHandle
		Capacity *int64 `json:"capacityBytes"`
		// Accept already-issued Wave 1 preview handles on upgrade only.
		PreviewBound bool `json:"boundDirectory"`
	}
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return volumeHandle{}, fmt.Errorf("decode volume ID: %w", err)
	}
	h := wire.volumeHandle
	h.BoundDirectory = wire.PreviewBound
	if wire.Capacity != nil {
		h.Capacity = *wire.Capacity
		h.BoundDirectory = h.BoundDirectory || h.Capacity == 0
	}
	if err := h.validate(); err != nil {
		return volumeHandle{}, err
	}
	if cfg.MultiArrayEnabled {
		// The registry entry named by the signed array ID binds the endpoint,
		// REST port, data servers and tenants. The process-wide endpoint and
		// data server describe only one of the arrays, so comparing against
		// them would strand every volume on the others.
		if err := cfg.authorizeNodeArray(h); err != nil {
			return volumeHandle{}, err
		}
		return h, nil
	}
	if cfg.Endpoint != "" && !sameEndpoint(h.Endpoint, cfg.Endpoint) {
		return volumeHandle{}, fmt.Errorf("volume endpoint does not match this driver instance")
	}
	if !dataServerMatchesConfig(cfg, h.Server) {
		return volumeHandle{}, fmt.Errorf("volume data server does not match this driver instance")
	}
	if cfg.Endpoint != "" {
		configuredPort, err := configuredRESTPort(cfg.Endpoint, cfg.RESTPort)
		if err != nil || h.RESTPort != configuredPort {
			return volumeHandle{}, fmt.Errorf("volume REST port does not match this driver instance")
		}
	}
	return h, nil
}

func signVolumeHandle(payload string, key []byte) string {
	return signPrefixedHandle(volumeHandlePrefix, payload, key)
}

func signPrefixedHandle(prefix, payload string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(prefix))
	_, _ = mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (h volumeHandle) validate() error {
	if h.Protocol != protocolNFS && h.Protocol != protocolSMB {
		return fmt.Errorf("volume protocol is invalid")
	}
	if h.Endpoint == "" || h.RESTPort == "" || h.Server == "" || h.FSPath == "" || h.DirectoryID == "" || h.ResourceID == "" || h.ResourceName == "" || h.SpecFingerprint == "" {
		return fmt.Errorf("volume ID is missing required fields")
	}
	fingerprint, err := hex.DecodeString(h.SpecFingerprint)
	if err != nil || len(fingerprint) != sha256.Size || strings.ToLower(h.SpecFingerprint) != h.SpecFingerprint {
		return fmt.Errorf("volume specification fingerprint is invalid")
	}
	if strings.ContainsAny(h.FSPath, "\x00\r\n") || !strings.HasPrefix(h.FSPath, "/") || h.FSPath == "/" || path.Clean(h.FSPath) != h.FSPath {
		return fmt.Errorf("volume filesystem path is unsafe")
	}
	if h.MountPath != "" {
		if err := validateSharedSubdirName(h.MountPath); err != nil || path.Base(h.FSPath) != h.MountPath || path.Dir(h.FSPath) == "/" {
			return fmt.Errorf("shared volume mount path is not the direct per-PVC subdirectory")
		}
	}
	if strings.ContainsAny(h.Endpoint+h.Server+h.ResourceName+h.RESTPort, "\x00\r\n") {
		return fmt.Errorf("volume ID contains control characters")
	}
	port, err := strconv.ParseUint(h.RESTPort, 10, 16)
	if err != nil || port == 0 {
		return fmt.Errorf("volume REST port is invalid")
	}
	configuredPort, err := configuredRESTPort(h.Endpoint, h.RESTPort)
	if err != nil || configuredPort != h.RESTPort {
		return fmt.Errorf("volume endpoint is invalid")
	}
	if err := validateDataServer(h.Server); err != nil {
		return fmt.Errorf("volume data server is invalid: %w", err)
	}
	if h.Protocol == protocolNFS {
		if !strings.HasPrefix(h.ResourceName, "/") || path.Clean(h.ResourceName) != h.ResourceName {
			return fmt.Errorf("NFS export path is unsafe")
		}
		if h.NFSVersion != "3" && h.NFSVersion != "4.1" {
			return fmt.Errorf("NFS version is invalid")
		}
	} else if strings.Trim(h.ResourceName, "/") != h.ResourceName || strings.Contains(h.ResourceName, "\\") {
		return fmt.Errorf("SMB share name is unsafe")
	}
	if (h.Namespace == "") != (h.NamespaceUID == "") {
		return fmt.Errorf("volume namespace and namespace UID must be present together")
	}
	if h.Namespace != "" {
		if err := validateNamespaceName(h.Namespace); err != nil {
			return fmt.Errorf("volume namespace identity is invalid: %w", err)
		}
		if err := validateNamespaceUID(h.NamespaceUID); err != nil {
			return fmt.Errorf("volume namespace UID is invalid: %w", err)
		}
	}
	if (h.ArrayID == "") != (h.TenantID == "") {
		return fmt.Errorf("volume array and tenant identity must be present together")
	}
	if h.ArrayID != "" {
		if !trustedArrayIDPattern.MatchString(h.ArrayID) {
			return fmt.Errorf("volume array identity is invalid")
		}
		if err := validateNamespaceName(h.TenantID); err != nil {
			return fmt.Errorf("volume tenant identity is invalid: %w", err)
		}
	}
	return nil
}

// decodeNodeVolumeHandle decodes and cryptographically authenticates a volume
// ID for node RPCs. Verification requires either an HMAC HandleKey or an
// Ed25519 HandleVerifyPubKey signature. Without either, node RPCs fail closed
// unless AllowUnverifiedNodeHandles explicitly opts into legacy migration; an
// unverified caller-supplied VolumeContext is never used implicitly.
func decodeNodeVolumeHandle(volumeID string, volumeContext map[string]string, cfg Config) (volumeHandle, error) {
	h, err := decodeVolumeHandle(volumeID, cfg)
	if err == nil {
		return h, nil
	}
	if cfg.Mode != "node" || cfg.MultiArrayEnabled || !cfg.AllowUnverifiedNodeHandles || len(configuredHandleKeys(cfg)) > 0 ||
		len(cfg.HandleVerifyPubKey) > 0 || len(cfg.HandleVerifyPubKeys) > 0 {
		return volumeHandle{}, err
	}
	if strings.HasPrefix(volumeID, volumeHandlePrefix) {
		if publicHandle, publicErr := decodeVolumeHandlePublic(volumeID, cfg); publicErr == nil {
			return publicHandle, nil
		}
		return volumeHandle{}, err
	}
	if len(volumeContext) == 0 {
		return volumeHandle{}, err
	}
	fromContext, contextErr := volumeHandleFromVolumeContext(volumeContext, cfg)
	if contextErr != nil {
		return volumeHandle{}, err
	}
	return fromContext, nil
}

func volumeHandleFromVolumeContext(context map[string]string, cfg Config) (volumeHandle, error) {
	if cfg.Mode != "node" {
		return volumeHandle{}, fmt.Errorf("volume context fallback is only available in node mode")
	}
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return volumeHandle{}, fmt.Errorf("volume context requires a configured Qumulo endpoint")
	}
	port, err := configuredRESTPort(cfg.Endpoint, cfg.RESTPort)
	if err != nil {
		return volumeHandle{}, err
	}
	proto := protocol(strings.ToLower(strings.TrimSpace(context["protocol"])))
	if proto != protocolNFS && proto != protocolSMB {
		return volumeHandle{}, fmt.Errorf("volume context protocol must be nfs or smb")
	}
	server := strings.TrimSpace(context["server"])
	if server == "" {
		server = cfg.DataServer
	}
	if server == "" {
		server = endpointHost(cfg.Endpoint)
	}
	if err := validateDataServer(server); err != nil {
		return volumeHandle{}, err
	}
	expectedServer := cfg.DataServer
	if expectedServer == "" {
		expectedServer = endpointHost(cfg.Endpoint)
	}
	expectedCfg := cfg
	expectedCfg.DataServer = expectedServer
	if !dataServerMatchesConfig(expectedCfg, server) {
		return volumeHandle{}, fmt.Errorf("volume context data server does not match this driver instance")
	}
	h := volumeHandle{
		Protocol: proto,
		Endpoint: cfg.Endpoint,
		RESTPort: port,
		Server:   server,
	}
	if proto == protocolNFS {
		resource := strings.TrimSpace(context["exportPath"])
		if resource == "" || strings.ContainsAny(resource, "\x00\r\n") || !strings.HasPrefix(resource, "/") || resource == "/" || path.Clean(resource) != resource {
			return volumeHandle{}, fmt.Errorf("NFS export path in volume context is unsafe")
		}
		version := strings.TrimSpace(context["nfsVersion"])
		if version == "" {
			version = "4.1"
		}
		if version != "3" && version != "4.1" {
			return volumeHandle{}, fmt.Errorf("NFS version in volume context is invalid")
		}
		h.ResourceName = resource
		h.NFSVersion = version
	} else {
		resource := strings.TrimSpace(context["shareName"])
		if resource == "" || strings.ContainsAny(resource, "\x00\r\n") || strings.Contains(resource, "\\") || strings.Trim(resource, "/") != resource {
			return volumeHandle{}, fmt.Errorf("SMB share name in volume context is unsafe")
		}
		encrypted := true
		if raw, ok := context["encryptionRequired"]; ok && strings.TrimSpace(raw) != "" {
			parsed, err := strconv.ParseBool(strings.TrimSpace(raw))
			if err != nil {
				return volumeHandle{}, fmt.Errorf("SMB encryption flag in volume context is invalid")
			}
			encrypted = parsed
		}
		h.ResourceName = resource
		h.SMBEncrypted = encrypted
	}
	return h, nil
}

func volumeResourceName(name string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" {
		base = "volume"
	}
	sum := sha256.Sum256([]byte(name))
	// Use a 128-bit suffix because Kubernetes-generated PVC names frequently
	// share a long prefix that must be truncated to fit backend name limits.
	// The original request name is also stored in the immutable specification
	// marker, so even a hypothetical digest collision cannot alias a volume.
	suffix := "-" + hex.EncodeToString(sum[:16])
	if len(base)+len(suffix) > 63 {
		base = strings.TrimRight(base[:63-len(suffix)], "-")
	}
	return base + suffix
}
