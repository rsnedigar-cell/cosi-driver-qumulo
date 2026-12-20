package csidriver

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"strconv"
	"strings"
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
	snapshotV2MACBytes     = 16
	// snapshotNameDigestHex is the length of the hex SHA-256 prefix of the
	// CSI snapshot name used as the Qumulo name suffix (128 bits).
	snapshotNameDigestHex = 32
	// maxCSIIdentifierBytes is the CSI v1.13 general string size limit.
	maxCSIIdentifierBytes = 128
)

type snapshotHandle struct {
	Endpoint        string `json:"endpoint"`
	RESTPort        string `json:"restPort"`
	SnapshotID      string `json:"snapshotID"`
	SourceDirectory string `json:"sourceDirectoryID"`
	// SourceFSPath is only present in legacy qs1 IDs.
	SourceFSPath string `json:"sourceFSPath"`
	NameSuffix   string `json:"nameSuffix"`
}

// encode returns the compact qs2 snapshot ID.
func (h snapshotHandle) encode(key []byte) (string, error) {
	if len(key) < 32 {
		return "", fmt.Errorf("CSI handle signing key must contain at least 32 bytes")
	}
	if err := h.validateCommon(); err != nil {
		return "", err
	}
	digest, ok := strings.CutPrefix(h.NameSuffix, qumuloSnapshotPrefix)
	if !ok || !isLowerHex(digest, snapshotNameDigestHex) {
		return "", fmt.Errorf("snapshot name suffix cannot be encoded compactly")
	}
	body := h.SnapshotID + "." + h.SourceDirectory + "." + digest
	id := snapshotHandleV2Prefix + body + "." + signSnapshotV2(h.Endpoint, h.RESTPort, body, key)
	if len(id) > maxCSIIdentifierBytes {
		return "", fmt.Errorf("snapshot ID would exceed %d bytes", maxCSIIdentifierBytes)
	}
	return id, nil
}

// encodeLegacy returns the qs1 signed-JSON form. It exists only so tests can
// prove that IDs issued by earlier builds still decode.
func (h snapshotHandle) encodeLegacy(key []byte) (string, error) {
	if len(key) < 32 {
		return "", fmt.Errorf("CSI handle signing key must contain at least 32 bytes")
	}
	if err := h.validateLegacy(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(h)
	if err != nil {
		return "", fmt.Errorf("encode snapshot handle: %w", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return snapshotHandlePrefix + payload + "." + signPrefixedHandle(snapshotHandlePrefix, payload, key), nil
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

func handleKeys(cfg Config) [][]byte {
	keys := make([][]byte, 0, 1+len(cfg.HandleVerificationKeys))
	for _, key := range append([][]byte{cfg.HandleKey}, cfg.HandleVerificationKeys...) {
		if len(key) >= 32 {
			keys = append(keys, key)
		}
	}
	return keys
}

// decodeSnapshotHandle authenticates a qs2 (current) or qs1 (legacy) snapshot
// ID with the active signing key or any retained verification key. Every
// failure is a malformed or tampered ID; callers map it to InvalidArgument.
func decodeSnapshotHandle(raw string, cfg Config) (snapshotHandle, error) {
	if len(cfg.HandleKey) < 32 {
		return snapshotHandle{}, fmt.Errorf("CSI handle signing key is unavailable")
	}
	switch {
	case strings.HasPrefix(raw, snapshotHandleV2Prefix):
		return decodeSnapshotHandleV2(raw, cfg)
	case strings.HasPrefix(raw, snapshotHandlePrefix):
		return decodeSnapshotHandleV1(raw, cfg)
	default:
		return snapshotHandle{}, fmt.Errorf("invalid snapshot ID format")
	}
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
	if len(parts) != 4 {
		return snapshotHandle{}, fmt.Errorf("invalid snapshot ID format")
	}
	body := parts[0] + "." + parts[1] + "." + parts[2]
	verified := false
	for _, key := range handleKeys(cfg) {
		if hmac.Equal([]byte(parts[3]), []byte(signSnapshotV2(cfg.Endpoint, port, body, key))) {
			verified = true
		}
	}
	if !verified {
		return snapshotHandle{}, fmt.Errorf("snapshot ID signature is invalid")
	}
	if !isLowerHex(parts[2], snapshotNameDigestHex) {
		return snapshotHandle{}, fmt.Errorf("snapshot name suffix is invalid")
	}
	h := snapshotHandle{
		Endpoint:        endpointHost(cfg.Endpoint),
		RESTPort:        port,
		SnapshotID:      parts[0],
		SourceDirectory: parts[1],
		NameSuffix:      qumuloSnapshotPrefix + parts[2],
	}
	if err := h.validateCommon(); err != nil {
		return snapshotHandle{}, err
	}
	return h, nil
}

func decodeSnapshotHandleV1(raw string, cfg Config) (snapshotHandle, error) {
	encoded := strings.TrimPrefix(raw, snapshotHandlePrefix)
	payloadPart, signature, ok := strings.Cut(encoded, ".")
	verified := false
	for _, key := range handleKeys(cfg) {
		if hmac.Equal([]byte(signature), []byte(signPrefixedHandle(snapshotHandlePrefix, payloadPart, key))) {
			verified = true
		}
	}
	if !ok || signature == "" || !verified {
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
	Protocol        protocol `json:"protocol"`
	Endpoint        string   `json:"endpoint"`
	RESTPort        string   `json:"restPort"`
	Server          string   `json:"server"`
	FSPath          string   `json:"fsPath"`
	DirectoryID     string   `json:"directoryID"`
	ResourceID      string   `json:"resourceID"`
	ResourceName    string   `json:"resourceName"`
	SpecFingerprint string   `json:"specFingerprint"`
	Capacity        int64    `json:"capacityBytes,omitempty"`
	QuotaEnabled    bool     `json:"quotaEnabled"`
	DeleteData      bool     `json:"deleteData"`
	NFSVersion      string   `json:"nfsVersion,omitempty"`
	SMBEncrypted    bool     `json:"smbEncrypted,omitempty"`
	BoundDirectory  bool     `json:"-"`
}

func (h volumeHandle) encode(key []byte) (string, error) {
	if len(key) < 32 {
		return "", fmt.Errorf("CSI handle signing key must contain at least 32 bytes")
	}
	if err := h.validate(); err != nil {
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
	payload := base64.RawURLEncoding.EncodeToString(raw)
	signature := signVolumeHandle(payload, key)
	return volumeHandlePrefix + payload + "." + signature, nil
}

func decodeVolumeHandle(raw string, cfg Config) (volumeHandle, error) {
	if len(cfg.HandleKey) < 32 {
		return volumeHandle{}, fmt.Errorf("CSI handle signing key is unavailable")
	}
	if !strings.HasPrefix(raw, volumeHandlePrefix) {
		return volumeHandle{}, fmt.Errorf("invalid volume ID format")
	}
	encoded := strings.TrimPrefix(raw, volumeHandlePrefix)
	payloadPart, signature, ok := strings.Cut(encoded, ".")
	verified := false
	for _, key := range append([][]byte{cfg.HandleKey}, cfg.HandleVerificationKeys...) {
		if len(key) >= 32 && hmac.Equal([]byte(signature), []byte(signVolumeHandle(payloadPart, key))) {
			verified = true
		}
	}
	if !ok || signature == "" || !verified {
		return volumeHandle{}, fmt.Errorf("volume ID signature is invalid")
	}
	payload, err := base64.RawURLEncoding.DecodeString(payloadPart)
	if err != nil {
		return volumeHandle{}, fmt.Errorf("decode volume ID: %w", err)
	}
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
	if cfg.Endpoint != "" && !sameEndpoint(h.Endpoint, cfg.Endpoint) {
		return volumeHandle{}, fmt.Errorf("volume endpoint does not match this driver instance")
	}
	if cfg.DataServer != "" && !strings.EqualFold(endpointHost(h.Server), endpointHost(cfg.DataServer)) {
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
	return nil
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
