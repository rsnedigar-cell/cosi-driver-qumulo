package qumulo

import (
	"context"
	"fmt"
	"net/http"
	"path"
	"strings"
)

// This file implements the durable journal FileClient capability on the real
// REST Connection:
//
//   - ReadFile reads the immutable file ID, ETag and payload used for CAS
//     updates. Path references are first resolved to an immutable ID so the
//     data read and conditional write can never be redirected to a recreated
//     path.
//   - WriteFileIfMatch issues an octet-stream PUT /v1/files/{id}/data carrying
//     If-Match. It is deliberately gated on DialConfig.PolicyIfMatchVerified:
//     an ETag alone does not prove that Core enforces If-Match, and accepting
//     stale writes silently would defeat the journal's cross-replica fencing.
//     Operators must qualify conditional file writes on the exact Core build
//     (same disposable probe as policy If-Match qualification) before enabling
//     this capability.
//   - RenameNoClobber publishes a staged record with Core RENAME and
//     clobber=false, mapping an existing target to the client's already-exists
//     API error.

// ReadFile reads a journal record by filesystem path or immutable file ID.
func (c *Connection) ReadFile(ctx context.Context, ref string) (fileID, etag string, data []byte, err error) {
	if c == nil {
		return "", "", nil, fmt.Errorf("qumulo: nil connection")
	}
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", "", nil, fmt.Errorf("qumulo: read file requires a reference")
	}
	if strings.HasPrefix(ref, "/") {
		attrs, attrErr := c.FileAttributes(ctx, ref)
		if attrErr != nil {
			return "", "", nil, attrErr
		}
		if attrs == nil || attrs.ID == "" {
			return "", "", nil, fmt.Errorf("qumulo: file %q has no stable id", ref)
		}
		if strings.ContainsAny(attrs.ID, "/\\%\x00\r\n") {
			return "", "", nil, fmt.Errorf("qumulo: file %q returned an invalid id", ref)
		}
		fileID = attrs.ID
	} else {
		fileID = ref
	}
	idRef, err := fileIDRef(fileID)
	if err != nil {
		return "", "", nil, err
	}
	headers, err := c.doRequest(ctx, http.MethodGet, idRef+"/data", nil, nil, nil, "application/octet-stream", &data)
	if err != nil {
		return "", "", nil, err
	}
	etag = strings.TrimSpace(headers.Get(headerETag))
	if etag == "" {
		// Some Core builds return the validator only on the attributes
		// endpoint. Read it by immutable ID so the identity stays pinned.
		var attrs FileAttributes
		attrHeaders, attrErr := c.DoJSON(ctx, http.MethodGet, idRef+"/info/attributes", nil, nil, nil, &attrs)
		if attrErr != nil {
			return "", "", nil, attrErr
		}
		if attrs.ID != "" && attrs.ID != fileID {
			return "", "", nil, fmt.Errorf("qumulo: file id %q resolved to %q", fileID, attrs.ID)
		}
		etag = strings.TrimSpace(attrHeaders.Get(headerETag))
	}
	return fileID, etag, append([]byte(nil), data...), nil
}

// WriteFileIfMatch conditionally replaces a file's contents using If-Match.
// Conditional writes require DialConfig.PolicyIfMatchVerified because the
// driver must have proved Core rejects stale validators on this build.
func (c *Connection) WriteFileIfMatch(ctx context.Context, fileID, etag string, data []byte) error {
	if c == nil {
		return fmt.Errorf("qumulo: nil connection")
	}
	if !c.policyIfMatchVerified {
		return fmt.Errorf("%w: journal conditional file writes require a qualified If-Match-enforcing Core build (PolicyIfMatchVerified)", ErrConditionalWriteUnavailable)
	}
	if strings.TrimSpace(etag) == "" {
		return fmt.Errorf("%w: journal conditional write requires an ETag", ErrConditionalWriteUnavailable)
	}
	ref, err := fileIDRef(fileID)
	if err != nil {
		return err
	}
	if data == nil {
		data = []byte{}
	}
	headers := ifMatchHeader(etag)
	_, err = c.doRequest(ctx, http.MethodPut, ref+"/data", nil, headers, data, "application/octet-stream", nil)
	return err
}

type renameEntryRequest struct {
	Name    string `json:"name"`
	Action  string `json:"action"`
	OldPath string `json:"old_path"`
	Clobber bool   `json:"clobber"`
}

// RenameNoClobber publishes oldPath at newPath exclusively (clobber=false).
func (c *Connection) RenameNoClobber(ctx context.Context, oldPath, newPath string) error {
	if c == nil {
		return fmt.Errorf("qumulo: nil connection")
	}
	for label, candidate := range map[string]string{"old path": oldPath, "new path": newPath} {
		if candidate == "" || candidate == "/" || !strings.HasPrefix(candidate, "/") ||
			path.Clean(candidate) != candidate || strings.ContainsAny(candidate, "\x00\r\n") {
			return fmt.Errorf("qumulo: %s %q is not a canonical absolute path", label, candidate)
		}
	}
	if oldPath == newPath {
		return fmt.Errorf("qumulo: rename source and destination are identical")
	}
	parent := path.Dir(newPath)
	name := path.Base(newPath)
	requestPath, err := filePath(parent, "/entries/")
	if err != nil {
		return err
	}
	_, err = c.DoJSON(ctx, http.MethodPost, requestPath, nil, nil, renameEntryRequest{
		Name:    name,
		Action:  "RENAME",
		OldPath: oldPath,
		Clobber: false,
	}, nil)
	if err != nil {
		return err
	}
	return nil
}
