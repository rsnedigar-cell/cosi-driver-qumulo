package csidriver

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode"
)

// DR-friendly (qv2) volume identity.
//
// A qv1 handle binds a volume to one array by endpoint and cluster-local
// file ID. That binding is correct while the array lives, but it cannot
// survive replication failover: on the replica cluster the same directory
// has a different endpoint and a different file ID. The qv2 identity
// therefore binds a volume primarily to its path relative to the
// replication root, which is invariant across the failover pair, and
// carries the origin cluster/file ID only as a same-array guard. On the
// origin array the guard is enforced strictly (fail closed on mismatch).
//
// Cross-cluster acceptance is never automatic: an arbitrary unknown cluster
// is not an authorized replica. Failover (and path-only) acceptance requires
// an explicit DRReplicationPolicy -- the current cluster must be listed in
// AuthorizedReplicaClusters and the observed directory path must lie
// strictly under AuthorizedReplicationRoot and match the identity path --
// verified via VerifyDirectoryIdentityWithPolicy. The policy-free entry
// points fail closed for every non-origin cluster. All entry points fail
// closed when the current cluster ID or current file ID is empty.
//
// Wire format (compact, <256 bytes for typical values):
//
//	qv2:<base64url(compact JSON)>.<base64url(truncated HMAC-SHA256)>
//
// The MAC is 128 bits, covers "qv2:"+payload, and is verified against
// every key in the decode keyring, so key rotation is a matter of keeping
// the retired key in the ring until its handles expire.
const (
	// DRVolumeIdentityVersion is the only qv2 identity version.
	DRVolumeIdentityVersion = "qv2"
	// DRVolumeHandlePrefix prefixes every encoded DR identity.
	DRVolumeHandlePrefix = "qv2:"
	drIdentityPrefix     = DRVolumeHandlePrefix
	drIdentityMACBytes   = 16
	drIdentityMinKey     = 32
	// maxDRIdentityBytes bounds decode input. Typical identities are well
	// under 256 bytes; this cap only rejects abusive inputs.
	maxDRIdentityBytes = 2048
	maxDRRelativePath  = 1024
	maxDRResourceName  = 255
	maxDRClusterHint   = 128
	maxDRClusterID     = 128
)

// DR identity modes.
const (
	DRModePerVolume    = "per-volume"
	DRModeSharedSubdir = "shared-subdir"
)

// DR protocols.
const (
	DRProtocolNFS = "nfs"
	DRProtocolSMB = "smb"
)

// ErrDRIdentityMismatch marks a directory that does not match a DR volume
// identity (same-array file ID guard, or an invalid identity itself).
var ErrDRIdentityMismatch = errors.New("DR directory identity mismatch")

// DRVolumeIdentity is the decoded form of a qv2 handle.
type DRVolumeIdentity struct {
	// Version is always "qv2" after encoding/decoding (empty on input
	// defaults to it).
	Version string `json:"version"`
	// Protocol is "nfs" or "smb".
	Protocol string `json:"protocol"`
	// RelativePath is the canonical slash-separated path of the volume
	// directory relative to the replication root, e.g.
	// "k8s-volumes/nfs/pvc-abc". It must not be absolute and must not
	// contain ".", "..", empty or backslash segments.
	RelativePath string `json:"relativePath"`
	// ResourceName is the NFS export path or SMB share name. For NFS a
	// clean absolute export path or a bare name is accepted; for SMB a
	// bare share name.
	ResourceName string `json:"resourceName"`
	// ClusterHint is a non-authoritative hint about the origin cluster
	// (hostname or cluster name for display/debugging). It is never used
	// for trust decisions; SameArrayClusterID is authoritative.
	ClusterHint string `json:"clusterHint,omitempty"`
	// SameArrayClusterID is the cluster ID of the array that minted this
	// identity. Empty means the identity is path-only.
	SameArrayClusterID string `json:"sameArrayClusterID,omitempty"`
	// SameArrayFileID is the origin array's file ID for the volume
	// directory. When present (which requires SameArrayClusterID), it is
	// enforced strictly whenever the current directory is on the origin
	// cluster, and not compared on an authorized replica failover (replica
	// file IDs live in a different namespace). Empty means no same-array
	// file guard. Verification still requires a non-empty current file ID
	// in every mode.
	SameArrayFileID string `json:"sameArrayFileID,omitempty"`
	// Mode is "per-volume" (RelativePath names this volume's own
	// directory) or "shared-subdir" (RelativePath names a shared parent
	// directory; ResourceName distinguishes volumes within it). Empty on
	// input defaults to "per-volume".
	Mode string `json:"mode"`
}

// canonical applies input defaults and case normalization. It does not
// validate; callers run validateCanonical afterwards.
func (id DRVolumeIdentity) canonical() DRVolumeIdentity {
	out := id
	out.Version = strings.ToLower(strings.TrimSpace(out.Version))
	if out.Version == "" {
		out.Version = DRVolumeIdentityVersion
	}
	out.Protocol = strings.ToLower(strings.TrimSpace(out.Protocol))
	out.RelativePath = strings.TrimSpace(out.RelativePath)
	out.ResourceName = strings.TrimSpace(out.ResourceName)
	out.ClusterHint = strings.TrimSpace(out.ClusterHint)
	out.SameArrayClusterID = strings.TrimSpace(out.SameArrayClusterID)
	out.SameArrayFileID = strings.TrimSpace(out.SameArrayFileID)
	out.Mode = strings.ToLower(strings.TrimSpace(out.Mode))
	if out.Mode == "" {
		out.Mode = DRModePerVolume
	}
	return out
}

// Validate reports whether the identity is well-formed, applying the same
// defaults EncodeDRVolumeIdentity applies to empty Version/Mode. It never
// accepts a traversal path, an unknown protocol/mode, or a file-ID guard
// without its cluster ID.
func (id DRVolumeIdentity) Validate() error {
	canonical := id.canonical()
	return canonical.validateCanonical()
}

func (id DRVolumeIdentity) validateCanonical() error {
	if id.Version != DRVolumeIdentityVersion {
		return fmt.Errorf("%w: DR identity version is unsupported", ErrDRIdentityMismatch)
	}
	if id.Protocol != DRProtocolNFS && id.Protocol != DRProtocolSMB {
		return fmt.Errorf("%w: DR identity protocol must be nfs or smb", ErrDRIdentityMismatch)
	}
	if err := validateDRRelativePath(id.RelativePath); err != nil {
		return err
	}
	if err := validateDRResourceName(id.Protocol, id.ResourceName); err != nil {
		return err
	}
	if len(id.ClusterHint) > maxDRClusterHint || strings.IndexFunc(id.ClusterHint, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: DR identity cluster hint is invalid", ErrDRIdentityMismatch)
	}
	if err := validateDRClusterID(id.SameArrayClusterID); err != nil {
		return err
	}
	if id.SameArrayFileID != "" {
		if id.SameArrayClusterID == "" {
			return fmt.Errorf("%w: DR identity same-array file ID requires a same-array cluster ID", ErrDRIdentityMismatch)
		}
		if !validFileIDToken(id.SameArrayFileID) {
			return fmt.Errorf("%w: DR identity same-array file ID is invalid", ErrDRIdentityMismatch)
		}
	}
	if id.Mode != DRModePerVolume && id.Mode != DRModeSharedSubdir {
		return fmt.Errorf("%w: DR identity mode must be per-volume or shared-subdir", ErrDRIdentityMismatch)
	}
	return nil
}

func validateDRRelativePath(p string) error {
	if p == "" || len(p) > maxDRRelativePath {
		return fmt.Errorf("%w: DR identity relative path is missing or too long", ErrDRIdentityMismatch)
	}
	if strings.Contains(p, "\\") || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: DR identity relative path must use forward slashes without control characters", ErrDRIdentityMismatch)
	}
	if strings.HasPrefix(p, "/") {
		return fmt.Errorf("%w: DR identity relative path must be relative, not absolute", ErrDRIdentityMismatch)
	}
	for _, segment := range strings.Split(p, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("%w: DR identity relative path contains an empty, dot, or parent segment", ErrDRIdentityMismatch)
		}
	}
	if path.Clean(p) != p {
		return fmt.Errorf("%w: DR identity relative path is not canonical", ErrDRIdentityMismatch)
	}
	return nil
}

func validateDRResourceName(protocol, name string) error {
	if name == "" || len(name) > maxDRResourceName {
		return fmt.Errorf("%w: DR identity resource name is missing or too long", ErrDRIdentityMismatch)
	}
	if strings.Contains(name, "\\") || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: DR identity resource name is invalid", ErrDRIdentityMismatch)
	}
	if protocol == DRProtocolSMB {
		if strings.Contains(name, "/") || name == "." || name == ".." {
			return fmt.Errorf("%w: DR identity SMB resource name must be a bare share name", ErrDRIdentityMismatch)
		}
		return nil
	}
	// NFS: a bare name, or a clean absolute export path.
	if strings.HasPrefix(name, "/") {
		if name == "/" || path.Clean(name) != name {
			return fmt.Errorf("%w: DR identity NFS resource name is not a clean export path", ErrDRIdentityMismatch)
		}
		return nil
	}
	if strings.Contains(name, "/") || name == "." || name == ".." {
		return fmt.Errorf("%w: DR identity NFS resource name must be a bare name or a clean absolute export path", ErrDRIdentityMismatch)
	}
	return nil
}

func validateDRClusterID(id string) error {
	if id == "" {
		return nil
	}
	if len(id) > maxDRClusterID {
		return fmt.Errorf("%w: DR identity same-array cluster ID is too long", ErrDRIdentityMismatch)
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.' || r == ':' {
			continue
		}
		return fmt.Errorf("%w: DR identity same-array cluster ID contains invalid characters", ErrDRIdentityMismatch)
	}
	return nil
}

// The compact JSON payload is a positional array
//
//	[protocol, relativePath, resourceName, clusterHint,
//	 sameArrayClusterID, sameArrayFileID, mode]
//
// with one-letter protocol/mode codes. The qv2: prefix carries the format
// version (a future layout gets a new prefix), so the payload does not
// repeat it. Carrying no per-field keys, and omitting a resource name
// equal to the path's last segment (the common per-volume case), keeps
// even long PVC-derived names under 256 bytes; the decoder reconstructs
// the name. The decoder also accepts the equivalent single-letter-key
// object form and full protocol/mode strings, so hand-built or future
// spellings stay readable.
//
// drIdentityWire is that object form, retained for decoding.
type drIdentityWire struct {
	Proto   string `json:"p"`
	Path    string `json:"r"`
	Name    string `json:"n,omitempty"`
	Hint    string `json:"h,omitempty"`
	Cluster string `json:"c,omitempty"`
	FileID  string `json:"f,omitempty"`
	Mode    string `json:"m"`
}

func drLastPathSegment(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func drProtocolCode(protocol string) string {
	if protocol == DRProtocolSMB {
		return "s"
	}
	return "n"
}

func drModeCode(mode string) string {
	if mode == DRModeSharedSubdir {
		return "s"
	}
	return "p"
}

func signDRIdentity(payloadPart string, key []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(drIdentityPrefix))
	_, _ = mac.Write([]byte(payloadPart))
	return mac.Sum(nil)[:drIdentityMACBytes]
}

// EncodeDRVolumeIdentity encodes and signs an identity with key (at least
// 32 bytes). Empty Version defaults to "qv2" and empty Mode to
// "per-volume"; the returned string is "qv2:<payload>.<mac>".
func EncodeDRVolumeIdentity(id DRVolumeIdentity, key []byte) (string, error) {
	if len(key) < drIdentityMinKey {
		return "", fmt.Errorf("DR identity signing key must contain at least 32 bytes")
	}
	canonical := id.canonical()
	if err := canonical.validateCanonical(); err != nil {
		return "", err
	}
	name := canonical.ResourceName
	// Omit (empty slot) a resource name the decoder can derive from the
	// path's last segment; shared-subdir names and export paths are
	// carried in full.
	if canonical.Mode == DRModePerVolume && name == drLastPathSegment(canonical.RelativePath) {
		name = ""
	}
	wire := []string{
		drProtocolCode(canonical.Protocol),
		canonical.RelativePath,
		name,
		canonical.ClusterHint,
		canonical.SameArrayClusterID,
		canonical.SameArrayFileID,
		drModeCode(canonical.Mode),
	}
	raw, err := json.Marshal(wire)
	if err != nil {
		return "", fmt.Errorf("encode DR identity: %w", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	encoded := drIdentityPrefix + payload + "." + base64.RawURLEncoding.EncodeToString(signDRIdentity(payload, key))
	if len(encoded) > maxDRIdentityBytes {
		return "", fmt.Errorf("encoded DR identity exceeds %d bytes", maxDRIdentityBytes)
	}
	return encoded, nil
}

// Encode signs the identity with key. It is a method convenience for
// EncodeDRVolumeIdentity.
func (id DRVolumeIdentity) Encode(key []byte) (string, error) {
	return EncodeDRVolumeIdentity(id, key)
}

// EncodeDRVolumeIdentityWithEd25519 emits a qv2 identity with an additional
// asymmetric signature. Controllers still emit the outer HMAC; nodes without
// shared HMAC material verify only the Ed25519 signature and outer MAC shape.
func EncodeDRVolumeIdentityWithEd25519(id DRVolumeIdentity, key []byte) (string, error) {
	encoded, err := EncodeDRVolumeIdentity(id, key)
	if err != nil {
		return "", err
	}
	unsigned := strings.TrimPrefix(encoded, drIdentityPrefix)
	privateKey := deriveHandleSigningKey(key)
	signature := ed25519.Sign(privateKey, []byte(drIdentityPrefix+unsigned))
	encoded += "." + base64.RawURLEncoding.EncodeToString(signature)
	if len(encoded) > maxDRIdentityBytes {
		return "", fmt.Errorf("encoded DR identity exceeds %d bytes", maxDRIdentityBytes)
	}
	return encoded, nil
}

// DecodeDRVolumeIdentity verifies and decodes a qv2 identity against a
// keyring: keys are tried in order and any match accepts, which is what
// makes rotation work (sign with the new key, keep the old key in the
// ring until outstanding identities expire). Keys shorter than 32 bytes
// are ignored. Every failure -- format, MAC, or field validation -- is an
// error; a tampered payload can never decode.
func DecodeDRVolumeIdentity(raw string, keys [][]byte) (DRVolumeIdentity, error) {
	return decodeDRVolumeIdentity(raw, keys, nil, false)
}

// DecodeDRVolumeIdentityWithKeyRing verifies qv2 using overlapping HMAC and
// Ed25519 public keys. Any configured HMAC key makes outer-HMAC verification
// mandatory; public-key-only operation requires the appended Ed25519 signature.
func DecodeDRVolumeIdentityWithKeyRing(raw string, hmacKeys, publicKeys [][]byte) (DRVolumeIdentity, error) {
	return decodeDRVolumeIdentity(raw, hmacKeys, publicKeys, true)
}

func decodeDRVolumeIdentity(raw string, keys, publicKeys [][]byte, allowPublic bool) (DRVolumeIdentity, error) {
	if raw == "" || len(raw) > maxDRIdentityBytes {
		return DRVolumeIdentity{}, fmt.Errorf("invalid DR volume identity")
	}
	if !strings.HasPrefix(raw, drIdentityPrefix) {
		return DRVolumeIdentity{}, fmt.Errorf("invalid DR volume identity")
	}
	parts := strings.Split(strings.TrimPrefix(raw, drIdentityPrefix), ".")
	if (len(parts) != 2 && (!allowPublic || len(parts) != 3)) || parts[0] == "" || parts[1] == "" || (len(parts) == 3 && parts[2] == "") {
		return DRVolumeIdentity{}, fmt.Errorf("invalid DR volume identity")
	}
	payloadPart, macPart := parts[0], parts[1]

	var usable [][]byte
	for _, key := range keys {
		if len(key) >= drIdentityMinKey {
			usable = append(usable, key)
		}
	}
	if len(usable) == 0 && (!allowPublic || len(parts) != 3 || len(publicKeys) == 0) {
		return DRVolumeIdentity{}, fmt.Errorf("DR identity signing key is unavailable")
	}
	suppliedMAC, err := base64.RawURLEncoding.DecodeString(macPart)
	if err != nil || len(suppliedMAC) != drIdentityMACBytes {
		return DRVolumeIdentity{}, fmt.Errorf("DR volume identity signature is invalid")
	}
	hmacVerified := false
	for _, key := range usable {
		if hmac.Equal(suppliedMAC, signDRIdentity(payloadPart, key)) {
			hmacVerified = true
		}
	}
	if len(usable) > 0 {
		if !hmacVerified {
			return DRVolumeIdentity{}, fmt.Errorf("DR volume identity signature is invalid")
		}
	} else {
		signature, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || len(signature) != ed25519.SignatureSize {
			return DRVolumeIdentity{}, fmt.Errorf("DR volume identity signature is invalid")
		}
		verified := false
		for _, publicKey := range publicKeys {
			if len(publicKey) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(publicKey), []byte(drIdentityPrefix+payloadPart+"."+macPart), signature) {
				verified = true
				break
			}
		}
		if !verified {
			return DRVolumeIdentity{}, fmt.Errorf("DR volume identity signature is invalid")
		}
	}

	payload, err := base64.RawURLEncoding.DecodeString(payloadPart)
	if err != nil {
		return DRVolumeIdentity{}, fmt.Errorf("invalid DR volume identity")
	}
	// The encoder emits the positional array; the object form is accepted
	// too. Both decode into the same fields below, and both are strict
	// (no unknown fields, no trailing JSON value).
	var wire struct {
		Proto, Path, Name, Hint, Cluster, FileID, Mode string
	}
	trimmedPayload := strings.TrimSpace(string(payload))
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	if strings.HasPrefix(trimmedPayload, "[") {
		var fields []string
		if err := dec.Decode(&fields); err != nil || len(fields) != 7 {
			return DRVolumeIdentity{}, fmt.Errorf("invalid DR volume identity")
		}
		wire.Proto, wire.Path, wire.Name, wire.Hint, wire.Cluster, wire.FileID, wire.Mode =
			fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6]
	} else {
		var object drIdentityWire
		dec.DisallowUnknownFields()
		if err := dec.Decode(&object); err != nil {
			return DRVolumeIdentity{}, fmt.Errorf("invalid DR volume identity")
		}
		wire.Proto, wire.Path, wire.Name, wire.Hint, wire.Cluster, wire.FileID, wire.Mode =
			object.Proto, object.Path, object.Name, object.Hint, object.Cluster, object.FileID, object.Mode
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return DRVolumeIdentity{}, fmt.Errorf("invalid DR volume identity")
	}

	id := DRVolumeIdentity{
		Version:            DRVolumeIdentityVersion,
		RelativePath:       wire.Path,
		ResourceName:       wire.Name,
		ClusterHint:        wire.Hint,
		SameArrayClusterID: wire.Cluster,
		SameArrayFileID:    wire.FileID,
	}
	switch wire.Proto {
	case "n", DRProtocolNFS:
		id.Protocol = DRProtocolNFS
	case "s", DRProtocolSMB:
		id.Protocol = DRProtocolSMB
	default:
		return DRVolumeIdentity{}, fmt.Errorf("invalid DR volume identity")
	}
	switch wire.Mode {
	case "p", DRModePerVolume:
		id.Mode = DRModePerVolume
	case "s", DRModeSharedSubdir:
		id.Mode = DRModeSharedSubdir
	default:
		return DRVolumeIdentity{}, fmt.Errorf("invalid DR volume identity")
	}
	if wire.Name != "" {
		id.ResourceName = wire.Name
	} else if id.Mode == DRModePerVolume {
		// The encoder omits the name when it equals the path's last
		// segment; reconstruct it. A shared-subdir identity without a
		// name fails validation below.
		id.ResourceName = drLastPathSegment(id.RelativePath)
	}

	// A valid MAC over a structurally invalid identity (e.g. a traversal
	// path minted by a buggy or compromised encoder) must still fail:
	// re-validate every field instead of trusting the payload.
	canonical := id.canonical()
	if err := canonical.validateCanonical(); err != nil {
		return DRVolumeIdentity{}, err
	}
	// canonical() applies defaults; require the wire payload itself to be
	// in canonical form so decoding is an exact inverse of encoding.
	if canonical != id {
		// Protocol/mode mapping already produced canonical spellings, so
		// a difference here means e.g. stray whitespace or a non-clean
		// path: accept only if re-canonicalization is a no-op on the
		// path/resource fields that carry semantics.
		if canonical.RelativePath != id.RelativePath || canonical.ResourceName != id.ResourceName {
			return DRVolumeIdentity{}, fmt.Errorf("invalid DR volume identity")
		}
	}
	return canonical, nil
}

// FailoverMatch is the structured result of VerifyDirectoryIdentityDetailed.
type FailoverMatch struct {
	// Matched is true when the directory is accepted as this volume (same
	// array or DR failover). It is false on every error return.
	Matched bool
	// SameArray is true when the current directory is on the origin
	// cluster recorded in the identity.
	SameArray bool
	// IsFailover is true when the current directory is on a different
	// cluster than the origin -- i.e. a replica serving the volume after
	// DR failover -- and acceptance relied on the path binding.
	IsFailover bool
	// PathBound is true when acceptance relied on RelativePath (and
	// ResourceName) binding rather than a same-array file ID: every
	// failover match, every path-only identity, and same-array matches
	// with no file-ID guard.
	PathBound bool
	// FileIDVerified is true when a same-array file-ID guard was present
	// and matched strictly.
	FileIDVerified bool
	// CurrentClusterID and SameArrayClusterID echo the compared values
	// (cluster IDs are not secret) for logging and caller branching.
	CurrentClusterID   string
	SameArrayClusterID string
	RelativePath       string
	ResourceName       string
	Protocol           string
	Mode               string
	// ObservedDirectoryPath and AuthorizedReplicationRoot echo the inputs
	// a policy verification accepted (empty for the policy-free entry
	// points, which receive no observed path). Paths carry no secrets.
	ObservedDirectoryPath     string
	AuthorizedReplicationRoot string
}

// String renders the match for logs without any secret material (DR
// identities carry none).
func (m FailoverMatch) String() string {
	return fmt.Sprintf("FailoverMatch{Matched:%t SameArray:%t IsFailover:%t PathBound:%t FileIDVerified:%t CurrentClusterID:%q SameArrayClusterID:%q RelativePath:%q ResourceName:%q Protocol:%q Mode:%q ObservedDirectoryPath:%q AuthorizedReplicationRoot:%q}",
		m.Matched, m.SameArray, m.IsFailover, m.PathBound, m.FileIDVerified,
		m.CurrentClusterID, m.SameArrayClusterID, m.RelativePath, m.ResourceName, m.Protocol, m.Mode,
		m.ObservedDirectoryPath, m.AuthorizedReplicationRoot)
}

func newFailoverMatch(id DRVolumeIdentity, currentClusterID string) FailoverMatch {
	return FailoverMatch{
		CurrentClusterID:   strings.TrimSpace(currentClusterID),
		SameArrayClusterID: id.SameArrayClusterID,
		RelativePath:       id.RelativePath,
		ResourceName:       id.ResourceName,
		Protocol:           id.Protocol,
		Mode:               id.Mode,
	}
}

// DRReplicationPolicy is the explicit trust policy required to accept a
// volume directory on any cluster other than the identity's origin cluster
// (DR failover to a replica, or any cluster for a path-only identity). An
// empty policy authorizes nothing and therefore fails closed.
type DRReplicationPolicy struct {
	// AuthorizedReplicaClusters is the set of cluster IDs trusted to serve
	// this volume as a DR replica. Membership is by exact (trimmed) cluster
	// ID; the origin cluster never needs to be listed because same-array
	// matches are decided by the identity's own guard.
	AuthorizedReplicaClusters map[string]bool
	// AuthorizedReplicationRoot is the registered replication-root path
	// prefix on the replica (for example "/k8s-volumes" or "k8s-volumes").
	// For a cross-cluster match the observed directory path must lie
	// strictly under this root -- a root naming no path segment (empty or
	// "/") is rejected as too broad -- and must match the identity path.
	AuthorizedReplicationRoot string
}

// VerifyDirectoryIdentityDetailed checks the directory currently found at
// the identity's path against the identity, without any replication policy:
//
//   - An empty current cluster ID or empty current file ID always fails
//     closed: the caller must actually have resolved the directory on an
//     identified cluster.
//   - Same array (currentClusterID equals the recorded origin cluster,
//     which is non-empty) with a file-ID guard: the current file ID must
//     match exactly. A mismatch fails closed.
//   - Same array without a guard: the path binding decides, and the match
//     is accepted as path-bound.
//   - Any other cluster -- cross-cluster failover to a replica, or any
//     cluster for a path-only identity -- is rejected: without an explicit
//     DRReplicationPolicy there is no basis to trust this cluster as an
//     authorized replica. Use VerifyDirectoryIdentityWithPolicy to accept
//     a failover.
//
// The caller is expected to have resolved the volume directory on the
// current cluster (at RelativePath, plus ResourceName within it in
// shared-subdir mode; obtaining currentFileID); this function decides
// whether that directory may be treated as this volume.
func VerifyDirectoryIdentityDetailed(id DRVolumeIdentity, currentClusterID, currentFileID string) (FailoverMatch, error) {
	return verifyDirectoryIdentity(id, currentClusterID, currentFileID, "", nil)
}

// VerifyDirectoryIdentityWithPolicy is VerifyDirectoryIdentityDetailed plus
// an explicit replication policy and the directory path actually observed on
// the current cluster. Same-array matches are decided exactly as in the
// policy-free form (the origin cluster needs no policy authorization). A
// cross-cluster failover -- or any match for a path-only identity -- is
// accepted only when ALL of the following hold, failing closed otherwise:
//
//   - currentClusterID and currentFileID are both non-empty (the file ID is
//     required even cross-cluster, as proof a directory was resolved on the
//     replica, but it is not compared with the origin guard: replica file
//     IDs live in a different namespace);
//   - currentClusterID is listed in policy.AuthorizedReplicaClusters;
//   - policy.AuthorizedReplicationRoot is a non-empty path with at least
//     one segment;
//   - observedDirectoryPath lies strictly under that root and matches the
//     identity path (RelativePath, plus the resource segment in
//     shared-subdir mode).
//
// An arbitrary unknown cluster is therefore never treated as an authorized
// replica, and a directory outside the registered replication root (or at a
// different path under it) never matches.
func VerifyDirectoryIdentityWithPolicy(id DRVolumeIdentity, currentClusterID, currentFileID, observedDirectoryPath string, policy DRReplicationPolicy) (FailoverMatch, error) {
	return verifyDirectoryIdentity(id, currentClusterID, currentFileID, observedDirectoryPath, &policy)
}

func verifyDirectoryIdentity(id DRVolumeIdentity, currentClusterID, currentFileID, observedDirectoryPath string, policy *DRReplicationPolicy) (FailoverMatch, error) {
	canonical := id.canonical()
	match := newFailoverMatch(canonical, currentClusterID)
	match.ObservedDirectoryPath = strings.TrimSpace(observedDirectoryPath)
	if policy != nil {
		match.AuthorizedReplicationRoot = strings.TrimSpace(policy.AuthorizedReplicationRoot)
	}
	if err := canonical.validateCanonical(); err != nil {
		return match, err
	}
	currentClusterID = strings.TrimSpace(currentClusterID)
	currentFileID = strings.TrimSpace(currentFileID)

	sameArray := canonical.SameArrayClusterID != "" && currentClusterID == canonical.SameArrayClusterID
	isFailover := canonical.SameArrayClusterID != "" && currentClusterID != canonical.SameArrayClusterID
	match.SameArray = sameArray
	match.IsFailover = isFailover

	// Fail closed on unidentified observations, in every mode: a directory
	// whose cluster is unknown cannot be trusted, and one with no file ID
	// was not actually resolved on the claimed cluster.
	if currentClusterID == "" {
		return match, fmt.Errorf("%w: current cluster ID is required to verify a directory identity", ErrDRIdentityMismatch)
	}
	if currentFileID == "" {
		return match, fmt.Errorf("%w: current file ID is required to verify a directory identity", ErrDRIdentityMismatch)
	}

	if sameArray {
		if canonical.SameArrayFileID != "" {
			if currentFileID != canonical.SameArrayFileID {
				return match, fmt.Errorf("%w: same-array file ID does not match the volume identity (fail closed)", ErrDRIdentityMismatch)
			}
			match.Matched = true
			match.FileIDVerified = true
			return match, nil
		}
		// Same array without a file guard still requires an actual observed
		// path. The policy-free entry point supplies no path and therefore
		// cannot manufacture a path-bound match from a non-empty file ID.
		if policy == nil {
			return match, fmt.Errorf("%w: same-array path-bound identity requires an observed directory path", ErrDRIdentityMismatch)
		}
		root, err := normalizeDRReplicationRoot(policy.AuthorizedReplicationRoot)
		if err != nil {
			return match, err
		}
		observed, err := normalizeDRObservedPath(observedDirectoryPath)
		if err != nil {
			return match, err
		}
		if !strings.HasPrefix(observed, root+"/") || !drObservedPathMatchesIdentity(canonical, root, observed) {
			return match, fmt.Errorf("%w: observed directory path does not match the same-array volume identity", ErrDRIdentityMismatch)
		}
		match.Matched = true
		match.PathBound = true
		match.AuthorizedReplicationRoot = root
		return match, nil
	}

	// Not the origin cluster: cross-cluster failover when an origin is
	// recorded, or a path-only identity. Neither may be accepted on path
	// binding alone -- both require the explicit replication policy.
	if canonical.SameArrayClusterID != "" {
		if policy == nil {
			return match, fmt.Errorf("%w: cross-cluster directory identity requires an authorized replication policy", ErrDRIdentityMismatch)
		}
	} else if policy == nil {
		return match, fmt.Errorf("%w: path-only directory identity requires an authorized replication policy", ErrDRIdentityMismatch)
	}

	if !drPolicyAuthorizesCluster(policy, currentClusterID) {
		return match, fmt.Errorf("%w: current cluster is not an authorized DR replica for this volume", ErrDRIdentityMismatch)
	}
	root, err := normalizeDRReplicationRoot(policy.AuthorizedReplicationRoot)
	if err != nil {
		return match, err
	}
	match.AuthorizedReplicationRoot = root
	observed, err := normalizeDRObservedPath(observedDirectoryPath)
	if err != nil {
		return match, err
	}
	if !strings.HasPrefix(observed, root+"/") {
		return match, fmt.Errorf("%w: observed directory path is outside the authorized replication root", ErrDRIdentityMismatch)
	}
	if !drObservedPathMatchesIdentity(canonical, root, observed) {
		return match, fmt.Errorf("%w: observed directory path does not match the volume identity path under the replication root", ErrDRIdentityMismatch)
	}

	match.Matched = true
	match.PathBound = true
	return match, nil
}

// drPolicyAuthorizesCluster reports whether the policy explicitly lists the
// current cluster as a trusted replica.
func drPolicyAuthorizesCluster(policy *DRReplicationPolicy, currentClusterID string) bool {
	if policy == nil {
		return false
	}
	for clusterID, authorized := range policy.AuthorizedReplicaClusters {
		if authorized && strings.TrimSpace(clusterID) == currentClusterID {
			return true
		}
	}
	return false
}

// normalizeDRReplicationRoot canonicalizes a policy root to its slash-trimmed
// relative form ("k8s-volumes/nfs"), rejecting empty / filesystem-root-only
// values (too broad to be a registered replication root) and any non-clean
// or traversal spelling.
func normalizeDRReplicationRoot(raw string) (string, error) {
	root := strings.TrimSpace(raw)
	if root == "" || strings.Contains(root, "\\") || strings.IndexFunc(root, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("%w: authorized replication root is missing or invalid", ErrDRIdentityMismatch)
	}
	root = strings.Trim(root, "/")
	if root == "" {
		return "", fmt.Errorf("%w: authorized replication root must name a path below the filesystem root", ErrDRIdentityMismatch)
	}
	if root != path.Clean(root) {
		return "", fmt.Errorf("%w: authorized replication root is not canonical", ErrDRIdentityMismatch)
	}
	for _, segment := range strings.Split(root, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", fmt.Errorf("%w: authorized replication root is not canonical", ErrDRIdentityMismatch)
		}
	}
	return root, nil
}

// normalizeDRObservedPath canonicalizes an observed directory path to its
// slash-trimmed relative form, rejecting empty, traversal, backslash and
// non-canonical spellings. Leading/trailing slashes are tolerated (they
// name the same directory); interior spelling must be canonical.
func normalizeDRObservedPath(raw string) (string, error) {
	observed := strings.TrimSpace(raw)
	if observed == "" || strings.Contains(observed, "\\") || strings.IndexFunc(observed, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("%w: observed directory path is missing or invalid", ErrDRIdentityMismatch)
	}
	observed = strings.Trim(observed, "/")
	if observed == "" {
		return "", fmt.Errorf("%w: observed directory path is missing or invalid", ErrDRIdentityMismatch)
	}
	if observed != path.Clean(observed) {
		return "", fmt.Errorf("%w: observed directory path is not canonical", ErrDRIdentityMismatch)
	}
	for _, segment := range strings.Split(observed, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", fmt.Errorf("%w: observed directory path is not canonical", ErrDRIdentityMismatch)
		}
	}
	return observed, nil
}

// drObservedPathMatchesIdentity reports whether the normalized observed path
// is the identity's directory under the normalized replication root:
// root + "/" + RelativePath itself in per-volume mode, or that shared parent
// plus the resource segment in shared-subdir mode.
func drObservedPathMatchesIdentity(id DRVolumeIdentity, root, observed string) bool {
	root = strings.Trim(root, "/")
	relative := strings.Trim(strings.TrimSpace(id.RelativePath), "/")
	expected := relative
	if root != "" {
		expected = root + "/" + relative
	}
	if id.Mode != DRModeSharedSubdir && observed == expected {
		return true
	}
	if id.Mode == DRModeSharedSubdir {
		segment := drLastPathSegment(strings.Trim(id.ResourceName, "/"))
		if segment != "" && observed == expected+"/"+segment {
			return true
		}
	}
	return false
}

// VerifyDirectoryIdentity is VerifyDirectoryIdentityDetailed without the
// structured indicator: nil means "this directory is this volume" (on the
// origin array, decided by the same-array guard), non-nil means fail closed
// -- including every cross-cluster directory, which requires
// VerifyDirectoryIdentityWithPolicy.
func VerifyDirectoryIdentity(id DRVolumeIdentity, currentClusterID, currentFileID string) error {
	_, err := VerifyDirectoryIdentityDetailed(id, currentClusterID, currentFileID)
	return err
}

// Verify is a method convenience for VerifyDirectoryIdentityDetailed.
func (id DRVolumeIdentity) Verify(currentClusterID, currentFileID string) (FailoverMatch, error) {
	return VerifyDirectoryIdentityDetailed(id, currentClusterID, currentFileID)
}

// VerifyWithPolicy is a method convenience for
// VerifyDirectoryIdentityWithPolicy.
func (id DRVolumeIdentity) VerifyWithPolicy(currentClusterID, currentFileID, observedDirectoryPath string, policy DRReplicationPolicy) (FailoverMatch, error) {
	return VerifyDirectoryIdentityWithPolicy(id, currentClusterID, currentFileID, observedDirectoryPath, policy)
}
