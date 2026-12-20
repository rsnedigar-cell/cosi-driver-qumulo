package qumulo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// FileAttributes is a subset of GET /v1/files/{ref}/info/attributes.
type FileAttributes struct {
	ID    string `json:"id"`
	Path  string `json:"path,omitempty"`
	Name  string `json:"name,omitempty"`
	Mode  string `json:"mode,omitempty"`
	Owner string `json:"owner,omitempty"`
	Group string `json:"group,omitempty"`
	Type  string `json:"type,omitempty"`
	Size  string `json:"size,omitempty"`
}

// encodeFSPath builds the single path-encoded file ref Qumulo expects,
// including a leading slash: /k8s-buckets/foo → %2Fk8s-buckets%2Ffoo.
// Component-wise encoding without the leading %2F 404s on Core 7.9.2.2.
func encodeFSPath(p string) string {
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	// PathEscape leaves slashes; Qumulo wants them encoded in the ref.
	return strings.ReplaceAll(url.PathEscape(p), "/", "%2F")
}

func filePath(fsPath, suffix string) (string, error) {
	ref, err := fileRef(fsPath)
	if err != nil {
		return "", err
	}
	return "/v1/files/" + ref + suffix, nil
}

// fileRef encodes an absolute filesystem path or an opaque file ID token.
// A single relative component is indistinguishable from an opaque ID.
func fileRef(ref string) (string, error) {
	if ref == "" {
		return encodeFSPath("/"), nil
	}
	if strings.HasPrefix(ref, "/") {
		return encodeFSPath(ref), nil
	}
	if _, err := fileIDRef(ref); err != nil {
		return "", fmt.Errorf("invalid filesystem reference %q: expected an absolute path or file ID", ref)
	}
	return url.PathEscape(ref), nil
}

func (c *Connection) FileAttributes(ctx context.Context, fsPath string) (*FileAttributes, error) {
	return c.fileAttributes(ctx, fsPath, "")
}

// FileAttributesByID reads an immutable file identity and rejects path refs.
func (c *Connection) FileAttributesByID(ctx context.Context, id string) (*FileAttributes, error) {
	if _, err := fileIDRef(id); err != nil {
		return nil, err
	}
	attrs, err := c.FileAttributes(ctx, id)
	if err != nil {
		return nil, err
	}
	if attrs.ID != id {
		return nil, fmt.Errorf("file id %q resolved to %q", id, attrs.ID)
	}
	return attrs, nil
}

func (c *Connection) fileAttributes(ctx context.Context, ref, snapshotID string) (*FileAttributes, error) {
	var out FileAttributes
	query := url.Values{}
	if snapshotID != "" {
		query.Set("snapshot", snapshotID)
	}
	var q url.Values
	if len(query) > 0 {
		q = query
	}
	requestPath, err := filePath(ref, "/info/attributes")
	if err != nil {
		return nil, err
	}
	_, err = c.DoJSON(ctx, http.MethodGet, requestPath, q, nil, nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

const (
	FileTypeFile      = "FS_FILE_TYPE_FILE"
	FileTypeDirectory = "FS_FILE_TYPE_DIRECTORY"
	FileTypeSymlink   = "FS_FILE_TYPE_SYMLINK"
)

// DirectoryEntry is one child of GET /v1/files/{ref}/entries/.
type DirectoryEntry struct {
	Path              string `json:"path"`
	Name              string `json:"name"`
	Type              string `json:"type"`
	ID                string `json:"id"`
	Mode              string `json:"mode"`
	Size              string `json:"size"`
	Target            string `json:"symlink_target,omitempty"`
	SymlinkTargetType string `json:"symlink_target_type,omitempty"`
}

// DirectoryListing contains a complete listing and the reported child count.
type DirectoryListing struct {
	Path       string           `json:"path"`
	ID         string           `json:"id"`
	ChildCount int              `json:"child_count"`
	Files      []DirectoryEntry `json:"files"`
}

type directoryEntriesResponse struct {
	Path       string           `json:"path"`
	ID         string           `json:"id"`
	ChildCount *int             `json:"child_count"`
	Files      []DirectoryEntry `json:"files"`
	Paging     struct {
		Next  *string `json:"next"`
		After *string `json:"after"`
	} `json:"paging"`
	After *string `json:"after"`
}

// ListDirectoryEntries preserves the original interface for callers.
func (c *Connection) ListDirectoryEntries(ctx context.Context, ref, snapshotID string) ([]DirectoryEntry, error) {
	listing, err := c.ListDirectory(ctx, ref, snapshotID)
	if err != nil {
		return nil, err
	}
	return listing.Files, nil
}

// ListDirectory rejects short, inconsistent or stalled listings rather than
// treating an incomplete snapshot as a complete restore.
func (c *Connection) ListDirectory(ctx context.Context, ref, snapshotID string) (*DirectoryListing, error) {
	out := &DirectoryListing{}
	// Match the production restore engine's bounded listing request.
	query := url.Values{"limit": {"1000"}}
	if snapshotID != "" {
		query.Set("snapshot", snapshotID)
	}
	seen := map[string]struct{}{}
	names := map[string]struct{}{}
	for n := 0; n < 10000; n++ {
		var page directoryEntriesResponse
		requestPath, err := filePath(ref, "/entries/")
		if err != nil {
			return nil, err
		}
		if _, err = c.DoJSON(ctx, http.MethodGet, requestPath, query, nil, nil, &page); err != nil {
			return nil, err
		}
		if page.ChildCount == nil || *page.ChildCount < 0 {
			return nil, fmt.Errorf("%w: missing or invalid child_count", ErrIncompleteDirectory)
		}
		if n == 0 {
			out.Path, out.ID, out.ChildCount = page.Path, page.ID, *page.ChildCount
		} else if out.ChildCount != *page.ChildCount || (out.ID != "" && page.ID != "" && out.ID != page.ID) {
			return nil, fmt.Errorf("%w: directory changed between pages", ErrIncompleteDirectory)
		}
		for _, entry := range page.Files {
			if entry.Name == "" {
				return nil, fmt.Errorf("%w: entry missing name", ErrIncompleteDirectory)
			}
			if _, ok := names[entry.Name]; ok {
				return nil, fmt.Errorf("%w: duplicate entry %q", ErrIncompleteDirectory, entry.Name)
			}
			names[entry.Name] = struct{}{}
			out.Files = append(out.Files, entry)
		}
		after, more, err := nextPageAfter(page.Paging.Next, seen)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrIncompleteDirectory, err)
		}
		cursor := page.After
		if page.Paging.After != nil {
			cursor = page.Paging.After
		}
		if !more && len(out.Files) < out.ChildCount && cursor != nil && *cursor != "" {
			after = *cursor
			if _, ok := seen[after]; ok {
				return nil, fmt.Errorf("%w: repeated cursor %q", ErrIncompleteDirectory, after)
			}
			seen[after] = struct{}{}
			more = true
		}
		if !more {
			if len(out.Files) != out.ChildCount {
				return nil, fmt.Errorf("%w: got %d of %d entries", ErrIncompleteDirectory, len(out.Files), out.ChildCount)
			}
			return out, nil
		}
		if len(page.Files) == 0 || len(out.Files) >= out.ChildCount {
			return nil, fmt.Errorf("%w: inconsistent continuation", ErrIncompleteDirectory)
		}
		query.Set("after", after)
	}
	return nil, fmt.Errorf("%w: page limit exceeded", ErrIncompleteDirectory)
}

type copyChunkRequest struct {
	SourceID       string `json:"source_id,omitempty"`
	SourcePath     string `json:"source_path,omitempty"`
	SourceSnapshot int64  `json:"source_snapshot,omitempty"`
	SourceOffset   string `json:"source_offset,omitempty"`
	TargetOffset   string `json:"target_offset,omitempty"`
	Length         string `json:"length,omitempty"`
	SourceStreamID string `json:"source_stream_id,omitempty"`
	SourceETag     string `json:"source_etag,omitempty"`
}

// CopyFileFromSnapshot copies a file into an already-created destination.
func (c *Connection) CopyFileFromSnapshot(ctx context.Context, destRef, sourcePath, snapshotID string) error {
	return c.copyFileFromSnapshot(ctx, destRef, sourcePath, snapshotID, "")
}

func (c *Connection) copyFileFromSnapshot(ctx context.Context, destRef, sourcePath, snapshotID, size string) error {
	if strings.TrimSpace(destRef) == "" || strings.TrimSpace(sourcePath) == "" {
		return fmt.Errorf("copy source and destination are required")
	}
	if _, err := fileRef(sourcePath); err != nil {
		return err
	}
	if err := validateSnapshotID(snapshotID); err != nil {
		return err
	}
	snapNum, err := strconv.ParseInt(snapshotID, 10, 64)
	if err != nil {
		return err
	}
	if size == "" {
		attrs, err := c.fileAttributes(ctx, sourcePath, snapshotID)
		if err != nil {
			return fmt.Errorf("read snapshot source size: %w", err)
		}
		size = attrs.Size
	}
	total, err := strconv.ParseUint(size, 10, 63)
	if err != nil {
		return fmt.Errorf("snapshot source size %q unavailable or invalid", size)
	}
	req := copyChunkRequest{SourceSnapshot: snapNum, SourceOffset: "0", TargetOffset: "0", Length: strconv.FormatUint(total, 10)}
	if strings.HasPrefix(sourcePath, "/") {
		req.SourcePath = sourcePath
	} else {
		req.SourceID = sourcePath
	}
	var offset uint64
	for n := 0; n < 100000; n++ {
		var out copyChunkRequest
		requestPath, err := filePath(destRef, "/copy-chunk")
		if err != nil {
			return err
		}
		if _, err = c.DoJSON(ctx, http.MethodPost, requestPath, nil, nil, req, &out); err != nil {
			return err
		}
		if (out.SourceID != "" && out.SourceID != req.SourceID) || (out.SourcePath != "" && out.SourcePath != req.SourcePath) || (out.SourceSnapshot != 0 && out.SourceSnapshot != req.SourceSnapshot) {
			return fmt.Errorf("copy continuation changed source identity")
		}
		so, e1 := strconv.ParseUint(out.SourceOffset, 10, 63)
		to, e2 := strconv.ParseUint(out.TargetOffset, 10, 63)
		remaining, e3 := strconv.ParseUint(out.Length, 10, 63)
		if e1 != nil || e2 != nil || e3 != nil || so != to || so > total || remaining != total-so {
			return fmt.Errorf("invalid copy continuation offsets or length")
		}
		if so < offset || (so == offset && offset < total) {
			return fmt.Errorf("copy continuation made no progress")
		}
		if out.SourceStreamID != "" {
			if req.SourceStreamID != "" && req.SourceStreamID != out.SourceStreamID {
				return fmt.Errorf("copy continuation changed stream")
			}
			req.SourceStreamID = out.SourceStreamID
		}
		if out.SourceETag != "" {
			if req.SourceETag != "" && req.SourceETag != out.SourceETag {
				return fmt.Errorf("copy continuation changed source etag")
			}
			req.SourceETag = out.SourceETag
		}
		if so == total {
			attrs, err := c.FileAttributes(ctx, destRef)
			if err != nil {
				return fmt.Errorf("verify copied destination: %w", err)
			}
			actual, err := strconv.ParseUint(attrs.Size, 10, 63)
			if err != nil || actual != total {
				return fmt.Errorf("copied destination size %q differs from source size %d", attrs.Size, total)
			}
			return nil
		}
		offset = so
		req.SourceOffset = out.SourceOffset
		req.TargetOffset = out.TargetOffset
		req.Length = out.Length
	}
	return fmt.Errorf("copy continuation limit exceeded")
}

// PatchFileMode sets the POSIX mode (e.g. "0777") on a directory.
func (c *Connection) PatchFileMode(ctx context.Context, fsPath, mode string) error {
	requestPath, err := filePath(fsPath, "/info/attributes")
	if err != nil {
		return err
	}
	_, err = c.DoJSON(ctx, http.MethodPatch, requestPath, nil, nil, map[string]string{"mode": mode}, nil)
	return err
}

// ACE is one Qumulo NFS/SMB ACL entry. Trustee is the numeric auth id.
//
// Core 7.9.2.2 REJECTS a PUT whose ACEs omit "flags" (decode_error on the
// whole aces array), and GET may return ACEs without it — so the field must
// never be omitempty, and PutACL normalizes nil to []. Verified live.
type ACE struct {
	Type           string             `json:"type"`
	Flags          []string           `json:"flags"`
	Trustee        string             `json:"trustee"`
	TrusteeDetails *ACETrusteeDetails `json:"trustee_details,omitempty"`
	Rights         []string           `json:"rights"`
}

// ACETrusteeDetails is the typed trustee identity Core returns beside the
// trustee auth id (7.11 schema). It is round-tripped unchanged.
type ACETrusteeDetails struct {
	IDType  string `json:"id_type"`
	IDValue string `json:"id_value"`
}

// ACL is PUT/GET /v1/files/{ref}/info/acl (inner document).
type ACL struct {
	Control                 []string `json:"control"`
	PosixSpecialPermissions []any    `json:"posix_special_permissions"`
	ACES                    []ACE    `json:"aces"`
	ETag                    string   `json:"-"`

	// Generated reports that Core synthesized this ACL from POSIX mode bits.
	Generated bool `json:"-"`
}

var (
	fsRightsRW = []string{"READ", "READ_EA", "READ_ATTR", "READ_ACL", "WRITE_EA", "WRITE_ATTR", "EXECUTE", "MODIFY", "EXTEND", "DELETE_CHILD", "SYNCHRONIZE"}
	fsRightsRO = []string{"READ", "READ_EA", "READ_ATTR", "READ_ACL", "EXECUTE", "SYNCHRONIZE"}
	fsInherit  = []string{"OBJECT_INHERIT", "CONTAINER_INHERIT"}
)

func (c *Connection) GetACL(ctx context.Context, fsPath string) (*ACL, error) {
	var raw json.RawMessage
	requestPath, err := filePath(fsPath, "/info/acl")
	if err != nil {
		return nil, err
	}
	headers, err := c.DoJSON(ctx, http.MethodGet, requestPath, nil, nil, nil, &raw)
	if err != nil {
		return nil, err
	}
	acl, err := decodeACL(raw)
	if err != nil {
		return nil, err
	}
	acl.ETag = headers.Get(headerETag)
	return acl, nil
}

// decodeACL detects the response shape before decoding. The documented 7.11
// response wraps the ACL as {"generated", "acl": {...}}; older releases and
// tools return the ACL members at the top level. Both shapes keep
// posix_special_permissions so setuid/setgid/sticky bits survive a
// read-modify-write. Any other shape fails closed: decoding it as an empty
// ACL and writing that back would wipe every existing entry.
func decodeACL(raw json.RawMessage) (*ACL, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("%w: response is not a JSON object", ErrACLMalformed)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrACLMalformed, err)
	}
	generated := false
	if g, ok := fields["generated"]; ok && !isJSONNull(g) {
		if err := json.Unmarshal(g, &generated); err != nil {
			return nil, fmt.Errorf("%w: generated must be a boolean", ErrACLMalformed)
		}
	}
	body := trimmed
	if inner, ok := fields["acl"]; ok {
		innerTrimmed := bytes.TrimSpace(inner)
		if len(innerTrimmed) == 0 || innerTrimmed[0] != '{' {
			return nil, fmt.Errorf("%w: acl element is not an object", ErrACLMalformed)
		}
		for _, flat := range []string{"aces", "control", "posix_special_permissions"} {
			if _, dup := fields[flat]; dup {
				return nil, fmt.Errorf("%w: response mixes wrapped and flat ACL members", ErrACLMalformed)
			}
		}
		body = innerTrimmed
		if err := json.Unmarshal(body, &fields); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrACLMalformed, err)
		}
	}
	_, hasACES := fields["aces"]
	_, hasControl := fields["control"]
	if !hasACES && !hasControl {
		return nil, fmt.Errorf("%w: neither aces nor control present", ErrACLMalformed)
	}
	if hasACES && !isJSONNull(fields["aces"]) {
		if t := bytes.TrimSpace(fields["aces"]); len(t) == 0 || t[0] != '[' {
			return nil, fmt.Errorf("%w: aces must be an array", ErrACLMalformed)
		}
	}
	var acl ACL
	if err := json.Unmarshal(body, &acl); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrACLMalformed, err)
	}
	for i, ace := range acl.ACES {
		if ace.Trustee == "" {
			return nil, fmt.Errorf("%w: ACE %d has no trustee", ErrACLMalformed, i)
		}
	}
	acl.Generated = generated
	return &acl, nil
}

func (c *Connection) PutACL(ctx context.Context, fsPath string, acl *ACL) error {
	if acl.Control == nil {
		acl.Control = []string{"PRESENT"}
	}
	// Core 7.9.2.2 rejects null/omitted fields on round-tripped ACEs.
	for i := range acl.ACES {
		if acl.ACES[i].Flags == nil {
			acl.ACES[i].Flags = []string{}
		}
		if acl.ACES[i].Rights == nil {
			acl.ACES[i].Rights = []string{}
		}
	}
	if acl.PosixSpecialPermissions == nil {
		acl.PosixSpecialPermissions = []any{}
	}
	requestPath, err := filePath(fsPath, "/info/acl")
	if err != nil {
		return err
	}
	_, err = c.DoJSON(ctx, http.MethodPut, requestPath, nil, ifMatchHeader(acl.ETag), acl, nil)
	return err
}

// GrantDirectoryAccess adds an inheritable ACE for trusteeID. Core 7.9.2.2
// S3 still enforces the directory ACL: a bucket policy Allow is not enough.
//
// Failure behavior is always fail closed. The historical chmod-0777 fallback
// is rejected: if its successful RPC response were lost, the original mode
// would never reach the durable account handle and could not be restored.
type DirectoryGrantResult struct {
	// RestoreMode remains for decoding and revoking legacy q3 account handles.
	// New grants never populate it.
	RestoreMode string
}

func (c *Connection) GrantDirectoryAccess(ctx context.Context, fsPath, trusteeID, accessMode string, fallbackChmod bool) (DirectoryGrantResult, error) {
	if trusteeID == "" {
		return DirectoryGrantResult{}, fmt.Errorf("grant directory access: empty trustee id")
	}
	if fallbackChmod {
		return DirectoryGrantResult{}, fmt.Errorf("aclFallbackChmod is disabled because its original mode cannot be recovered after a lost response")
	}
	readOnly := strings.EqualFold(accessMode, "ro") || strings.EqualFold(accessMode, "readonly")
	rights := fsRightsRW
	if readOnly {
		rights = fsRightsRO
	}
	// Serialize ACL read-modify-write per directory across every connection
	// to the cluster: concurrent grants/revokes could otherwise drop each
	// other's ACEs when Core supplies no ETag.
	unlock, err := c.lockObject(ctx, "acl", canonicalLockPath(fsPath))
	if err != nil {
		return DirectoryGrantResult{}, err
	}
	defer unlock()
	for attempt := 0; attempt < 4; attempt++ {
		acl, err := c.GetACL(ctx, fsPath)
		if err != nil {
			return DirectoryGrantResult{}, fmt.Errorf("get ACL %s: %w", fsPath, err)
		}
		desired := ACE{
			Type:    "ALLOWED",
			Flags:   append([]string(nil), fsInherit...),
			Trustee: trusteeID,
			Rights:  append([]string(nil), rights...),
		}
		if aclHasExactTrusteeGrant(acl, desired) {
			return DirectoryGrantResult{}, nil
		}
		// The local user is uniquely minted for this BucketAccess. Reconcile
		// every ACE for that identity to one exact driver-managed grant so a
		// retry cannot retain stale RW rights, a DENIED entry, or missing
		// inheritance flags.
		dst := acl.ACES[:0]
		for _, ace := range acl.ACES {
			if ace.Trustee != trusteeID {
				dst = append(dst, ace)
			}
		}
		acl.ACES = append(dst, desired)
		if err := c.PutACL(ctx, fsPath, acl); err != nil {
			if isAPIPreconditionFailed(err) {
				continue
			}
			return DirectoryGrantResult{}, fmt.Errorf("put ACL %s: %w", fsPath, err)
		}
		return DirectoryGrantResult{}, nil
	}
	return DirectoryGrantResult{}, fmt.Errorf("grant directory access on %s: concurrent ACL modifications did not settle", fsPath)
}

// RevokeDirectoryAccess drops ACEs for trusteeID. Missing is a no-op.
func (c *Connection) RevokeDirectoryAccess(ctx context.Context, fsPath, trusteeID string) error {
	if trusteeID == "" {
		return nil
	}
	unlock, err := c.lockObject(ctx, "acl", canonicalLockPath(fsPath))
	if err != nil {
		return err
	}
	defer unlock()
	for attempt := 0; attempt < 4; attempt++ {
		acl, err := c.GetACL(ctx, fsPath)
		if err != nil {
			if api, ok := AsAPIError(err); ok && api.IsNotFound() {
				return nil
			}
			return fmt.Errorf("get ACL %s while revoking trustee %s: %w", fsPath, trusteeID, err)
		}
		dst := acl.ACES[:0]
		for _, ace := range acl.ACES {
			if ace.Trustee == trusteeID {
				continue
			}
			dst = append(dst, ace)
		}
		if len(dst) == len(acl.ACES) {
			return nil
		}
		acl.ACES = dst
		if err := c.PutACL(ctx, fsPath, acl); err != nil {
			if isAPIPreconditionFailed(err) {
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("revoke directory access on %s: concurrent ACL modifications did not settle", fsPath)
}

func aclHasTrustee(acl *ACL, trusteeID string) bool {
	if acl == nil {
		return false
	}
	for _, ace := range acl.ACES {
		if ace.Trustee == trusteeID {
			return true
		}
	}
	return false
}

func aclHasExactTrusteeGrant(acl *ACL, desired ACE) bool {
	matchCount := 0
	for _, ace := range acl.ACES {
		if ace.Trustee != desired.Trustee {
			continue
		}
		matchCount++
		if matchCount > 1 || ace.Type != desired.Type || !sameStringsAsSet(ace.Flags, desired.Flags) || !sameStringsAsSet(ace.Rights, desired.Rights) {
			return false
		}
	}
	return matchCount == 1
}

func sameStringsAsSet(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	lcopy, rcopy := append([]string(nil), left...), append([]string(nil), right...)
	slices.Sort(lcopy)
	slices.Sort(rcopy)
	return slices.Equal(lcopy, rcopy)
}

// ReadFileRange reads a bounded range by immutable ID. snapshotID is empty
// only when reading the live destination. Keep ranges below the REST client's
// response limit so an oversized reply cannot look like an exact read.
func (c *Connection) ReadFileRange(ctx context.Context, id, snapshotID string, offset, length int64) ([]byte, error) {
	ref, err := fileIDRef(id)
	if err != nil {
		return nil, err
	}
	if offset < 0 || length <= 0 || length > 512<<10 {
		return nil, fmt.Errorf("invalid file read range")
	}
	query := url.Values{"offset": {strconv.FormatInt(offset, 10)}, "length": {strconv.FormatInt(length, 10)}, "skip-atime-update": {"true"}}
	if snapshotID != "" {
		if err := validateSnapshotID(snapshotID); err != nil {
			return nil, err
		}
		query.Set("snapshot", snapshotID)
	}
	var data []byte
	headers, err := c.doRequest(ctx, http.MethodGet, ref+"/data", query, nil, nil, "application/octet-stream", &data)
	if err != nil {
		return nil, err
	}
	if kind, _, _ := strings.Cut(headers.Get("Content-Type"), ";"); kind != "application/octet-stream" {
		return nil, fmt.Errorf("unexpected file data response type")
	}
	return data, nil
}
