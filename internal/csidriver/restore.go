package csidriver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// Snapshot restore engine.
//
// The engine copies a snapshot tree into the volume directory of a pending
// restore claim (see restoreClaimPendingSuffix). It is designed around four
// safety properties:
//
//   - Bounded memory. Directories are listed one bounded page at a time and
//     walked depth-first; at most one page of pending subdirectories is held
//     per level and the depth is capped, so memory is O(depth × page size)
//     instead of O(tree size).
//   - Fail closed on incompleteness. A listing whose identity changes, whose
//     cursor stalls, that omits child_count, or whose entry count disagrees
//     with child_count is an error, as is a copy-chunk continuation that
//     changes source (file, snapshot, stream or source ETag), fails to
//     progress, or leaves a destination whose size differs from the source.
//   - Explicit fidelity. Regular files and directories are restored. Each
//     file's mode (and owner/group when Core reports them) is applied after
//     its content is verified; each directory's after all of its content, so
//     the deepest directories are finalized first. A missing mode or a failed
//     attribute write fails the restore. Symlinks, devices, FIFOs and sockets,
//     and names the REST client cannot create, fail the restore with
//     errRestoreUnsupported instead of being silently skipped. ACLs, extended
//     attributes, named streams, timestamps and hard-link identity are not
//     preserved (documented limitation).
//   - Restartable into owned staging. The destination is only ever the
//     pending claim's own directory. Entries left by an interrupted attempt of
//     the same request are reused (files are truncated to the source size and
//     recopied in full), so a retry converges on the same verified tree
//     without ever deleting anything. Progress is not checkpointed: a retry
//     after a controller restart recopies file contents.
//   - Fenced writes. Every destination write (create, copy-chunk, attribute
//     change) first passes restoreRequest.Gate, which the controller backs
//     with the restore claim's ownership lease (restore_owner.go), so a job
//     that no longer owns the claim stops writing.

const (
	restoreFileTypeFile      = "FS_FILE_TYPE_FILE"
	restoreFileTypeDirectory = "FS_FILE_TYPE_DIRECTORY"
)

type restoreRequest struct {
	SnapshotID        string
	SourceDirectoryID string
	// DestinationID is the file ID of the claimed volume directory.
	DestinationID string
	// DestinationPath is the volume directory path. It is used only to
	// resolve entries a previous attempt of this restore already created.
	DestinationPath string
	// CapacityLimit, when positive, bounds the logical bytes restored.
	CapacityLimit int64
	// Gate, when set, is consulted before every destination write; a
	// non-nil result aborts the restore without further writes.
	Gate func() error
}

// restoreAggregates are the /aggregates/ totals of a snapshot directory tree.
// Each Has* flag reports whether Core returned the field.
type restoreAggregates struct {
	Capacity, Symlinks, Other          int64
	HasCapacity, HasSymlinks, HasOther bool
}

type restoreLimits struct {
	PageSize      int
	MaxDepth      int
	MaxPages      int
	Concurrency   int
	MaxChunkCalls int
}

func defaultRestoreLimits() restoreLimits {
	return restoreLimits{PageSize: 1000, MaxDepth: 256, MaxPages: 1 << 24, Concurrency: 4, MaxChunkCalls: 1 << 20}
}

type restoreEntry struct {
	Name  string
	Type  string
	ID    string
	Mode  string
	Owner string
	Group string
	Size  int64
}

type restorePage struct {
	DirectoryID   string
	ChildCount    int64
	HasChildCount bool
	Entries       []restoreEntry
	// Next is the opaque "after" token for the next page, or "" at the end.
	Next string
}

type restoreAttrs struct {
	ID   string
	Type string
	Size int64
}

type copyChunkBody struct {
	SourceID       string          `json:"source_id,omitempty"`
	SourcePath     string          `json:"source_path,omitempty"`
	SourceStreamID string          `json:"source_stream_id,omitempty"`
	SourceSnapshot json.RawMessage `json:"source_snapshot,omitempty"`
	SourceOffset   string          `json:"source_offset,omitempty"`
	TargetOffset   string          `json:"target_offset,omitempty"`
	Length         string          `json:"length,omitempty"`
	SourceETag     string          `json:"source_etag,omitempty"`
}

// restoreFS is the narrow filesystem surface the engine needs. Destination
// objects are addressed by file ID; paths are used only for lookups inside
// the owned destination tree.
type restoreFS interface {
	listPage(ctx context.Context, directoryID, snapshotID, after string, limit int) (restorePage, error)
	createDirectory(ctx context.Context, parentID, name string) (restoreAttrs, error)
	createFile(ctx context.Context, parentID, name string) (restoreAttrs, error)
	lookup(ctx context.Context, fsPath string) (restoreAttrs, error)
	attributes(ctx context.Context, fileID string) (restoreAttrs, error)
	copyChunk(ctx context.Context, destinationID string, body copyChunkBody) (copyChunkBody, error)
	setAttributes(ctx context.Context, fileID string, attrs map[string]string) error
}

type restoreFrame struct {
	srcID, dstID, dstPath string
	final                 *restoreEntry
	after                 string
	started, exhausted    bool
	listed, skipped       int64
	childCount            int64
	subdirs               []restoreEntry
}

// fencedRestoreFS consults gate before every destination write.
type fencedRestoreFS struct {
	restoreFS
	gate func() error
}

func (f fencedRestoreFS) createDirectory(ctx context.Context, parentID, name string) (restoreAttrs, error) {
	if err := f.gate(); err != nil {
		return restoreAttrs{}, err
	}
	return f.restoreFS.createDirectory(ctx, parentID, name)
}

func (f fencedRestoreFS) createFile(ctx context.Context, parentID, name string) (restoreAttrs, error) {
	if err := f.gate(); err != nil {
		return restoreAttrs{}, err
	}
	return f.restoreFS.createFile(ctx, parentID, name)
}

func (f fencedRestoreFS) copyChunk(ctx context.Context, destinationID string, body copyChunkBody) (copyChunkBody, error) {
	if err := f.gate(); err != nil {
		return copyChunkBody{}, err
	}
	return f.restoreFS.copyChunk(ctx, destinationID, body)
}

func (f fencedRestoreFS) setAttributes(ctx context.Context, fileID string, attrs map[string]string) error {
	if err := f.gate(); err != nil {
		return err
	}
	return f.restoreFS.setAttributes(ctx, fileID, attrs)
}

var restoreModePattern = regexp.MustCompile(`^0?[0-7]{3,4}$`)

func restoreSnapshotTree(ctx context.Context, fs restoreFS, req restoreRequest, lim restoreLimits) error {
	if !validSnapshotNumber(req.SnapshotID) || !validFileIDToken(req.SourceDirectoryID) || !validFileIDToken(req.DestinationID) {
		return fmt.Errorf("%w: invalid restore identity", errRestoreIncomplete)
	}
	if _, err := cleanRestorePath(req.DestinationPath); err != nil {
		return err
	}
	if lim.PageSize <= 0 || lim.MaxDepth <= 0 || lim.MaxPages <= 0 || lim.Concurrency <= 0 || lim.MaxChunkCalls <= 0 {
		return fmt.Errorf("invalid restore limits")
	}
	var restoredBytes int64
	pages := 0
	stack := []*restoreFrame{{srcID: req.SourceDirectoryID, dstID: req.DestinationID, dstPath: req.DestinationPath}}
	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		top := stack[len(stack)-1]
		if len(top.subdirs) > 0 {
			entry := top.subdirs[0]
			top.subdirs = top.subdirs[1:]
			if len(stack) >= lim.MaxDepth {
				return fmt.Errorf("%w: directory depth exceeds %d at %s", errRestoreUnsupported, lim.MaxDepth, joinRestorePath(top.dstPath, entry.Name))
			}
			childPath := joinRestorePath(top.dstPath, entry.Name)
			attrs, err := ensureRestoreDirectory(ctx, fs, top.dstID, childPath, entry.Name)
			if err != nil {
				return err
			}
			stack = append(stack, &restoreFrame{srcID: entry.ID, dstID: attrs.ID, dstPath: childPath, final: &entry})
			continue
		}
		if !top.exhausted {
			pages++
			if pages > lim.MaxPages {
				return fmt.Errorf("%w: listing exceeded %d pages", errRestoreIncomplete, lim.MaxPages)
			}
			page, err := fs.listPage(ctx, top.srcID, req.SnapshotID, top.after, lim.PageSize)
			if err != nil {
				return fmt.Errorf("list snapshot directory %s: %w", top.srcID, err)
			}
			if page.DirectoryID != "" && page.DirectoryID != top.srcID {
				return fmt.Errorf("%w: listing of %s returned directory %s", errRestoreIncomplete, top.srcID, page.DirectoryID)
			}
			if len(page.Entries) > lim.PageSize {
				return fmt.Errorf("%w: listing returned %d entries for a %d-entry page", errRestoreIncomplete, len(page.Entries), lim.PageSize)
			}
			if page.Next != "" && (page.Next == top.after || len(page.Entries) == 0) {
				return fmt.Errorf("%w: directory listing cursor for %s did not advance", errRestoreIncomplete, top.srcID)
			}
			// child_count is what proves a listing complete: a page without
			// it (or with a count that changes between pages of an immutable
			// snapshot) cannot be verified.
			if !page.HasChildCount || page.ChildCount < 0 {
				return fmt.Errorf("%w: listing of %s did not report child_count", errRestoreIncomplete, top.srcID)
			}
			if !top.started {
				top.started = true
				top.childCount = page.ChildCount
			} else if page.ChildCount != top.childCount {
				return fmt.Errorf("%w: child_count of %s changed between pages (%d, then %d)", errRestoreIncomplete, top.srcID, top.childCount, page.ChildCount)
			}
			var files []restoreEntry
			for _, entry := range page.Entries {
				if entry.Name == ".snapshot" {
					top.skipped++
					continue
				}
				path := joinRestorePath(top.dstPath, entry.Name)
				if !restorableName(entry.Name) {
					return fmt.Errorf("%w: unsupported name %q in %s", errRestoreUnsupported, entry.Name, top.dstPath)
				}
				top.listed++
				switch entry.Type {
				case restoreFileTypeDirectory:
					if !validFileIDToken(entry.ID) {
						return fmt.Errorf("%w: directory %s has no usable file ID", errRestoreIncomplete, path)
					}
					top.subdirs = append(top.subdirs, entry)
				case restoreFileTypeFile:
					if !validFileIDToken(entry.ID) || entry.Size < 0 {
						return fmt.Errorf("%w: file %s has no usable identity or size", errRestoreIncomplete, path)
					}
					restoredBytes += entry.Size
					if restoredBytes < 0 || (req.CapacityLimit > 0 && restoredBytes > req.CapacityLimit) {
						return fmt.Errorf("%w: restored data exceeds %d bytes", errRestoreCapacity, req.CapacityLimit)
					}
					files = append(files, entry)
				default:
					return fmt.Errorf("%w: %s has type %s; only regular files and directories are restored", errRestoreUnsupported, path, entry.Type)
				}
			}
			if err := copyRestoreFiles(ctx, fs, req, lim, top.dstID, top.dstPath, files); err != nil {
				return err
			}
			top.after = page.Next
			if page.Next == "" {
				top.exhausted = true
				if top.listed != top.childCount && top.listed+top.skipped != top.childCount {
					return fmt.Errorf("%w: listed %d entries of %s but Core reports %d", errRestoreIncomplete, top.listed, top.srcID, top.childCount)
				}
			}
			continue
		}
		// Every page and every subdirectory of this directory is done. Apply
		// its final attributes now: post-order makes this deepest-first and
		// after all content, so a restrictive mode cannot block the copy.
		if top.final != nil {
			if err := applyRestoreAttributes(ctx, fs, top.dstID, top.dstPath, *top.final); err != nil {
				return err
			}
		}
		stack = stack[:len(stack)-1]
	}
	return nil
}

func ensureRestoreDirectory(ctx context.Context, fs restoreFS, parentID, fsPath, name string) (restoreAttrs, error) {
	attrs, err := fs.createDirectory(ctx, parentID, name)
	if err != nil {
		if !isAlreadyExists(err) {
			return restoreAttrs{}, fmt.Errorf("create restored directory %s: %w", fsPath, err)
		}
		// Left by an earlier attempt of this same restore into the owned,
		// unpublished staging directory.
		attrs, err = fs.lookup(ctx, fsPath)
		if err != nil {
			return restoreAttrs{}, fmt.Errorf("resolve restored directory %s: %w", fsPath, err)
		}
	}
	if !validFileIDToken(attrs.ID) || (attrs.Type != "" && attrs.Type != restoreFileTypeDirectory) {
		return restoreAttrs{}, fmt.Errorf("%w: %s is not a usable directory", errRestoreIncomplete, fsPath)
	}
	return attrs, nil
}

func copyRestoreFiles(ctx context.Context, fs restoreFS, req restoreRequest, lim restoreLimits, parentID, parentPath string, files []restoreEntry) error {
	if len(files) == 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	sem := make(chan struct{}, lim.Concurrency)
	for _, entry := range files {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(entry restoreEntry) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := copyRestoreFile(ctx, fs, req, lim, parentID, joinRestorePath(parentPath, entry.Name), entry); err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
				cancel()
			}
		}(entry)
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

func copyRestoreFile(ctx context.Context, fs restoreFS, req restoreRequest, lim restoreLimits, parentID, fsPath string, entry restoreEntry) error {
	attrs, err := fs.createFile(ctx, parentID, entry.Name)
	if err != nil {
		if !isAlreadyExists(err) {
			return fmt.Errorf("create restored file %s: %w", fsPath, err)
		}
		attrs, err = fs.lookup(ctx, fsPath)
		if err != nil {
			return fmt.Errorf("resolve restored file %s: %w", fsPath, err)
		}
		if attrs.Type != restoreFileTypeFile {
			return fmt.Errorf("%w: %s already exists and is not a regular file", errRestoreIncomplete, fsPath)
		}
		if attrs.Size > entry.Size {
			if err := fs.setAttributes(ctx, attrs.ID, map[string]string{"size": strconv.FormatInt(entry.Size, 10)}); err != nil {
				return fmt.Errorf("truncate restored file %s: %w", fsPath, err)
			}
		}
	}
	if !validFileIDToken(attrs.ID) {
		return fmt.Errorf("%w: %s has no usable file ID", errRestoreIncomplete, fsPath)
	}
	snapshot := json.RawMessage(req.SnapshotID)
	offset := int64(0)
	// Core's continuation may name the source stream and the source ETag
	// (the response "can be used as request body for the remaining copy").
	// They are bound from the first continuation, must stay identical in
	// every later one, and are forwarded on every later request.
	var (
		streamID, sourceETag string
		bound                bool
	)
	for calls := 0; offset < entry.Size; calls++ {
		if calls >= lim.MaxChunkCalls {
			return fmt.Errorf("%w: copy of %s did not finish within %d requests", errRestoreIncomplete, fsPath, lim.MaxChunkCalls)
		}
		// Every request is built from the bound source identity; only the
		// offset is taken from the server's continuation.
		resp, err := fs.copyChunk(ctx, attrs.ID, copyChunkBody{
			SourceID:       entry.ID,
			SourceSnapshot: snapshot,
			SourceStreamID: streamID,
			SourceETag:     sourceETag,
			SourceOffset:   strconv.FormatInt(offset, 10),
			TargetOffset:   strconv.FormatInt(offset, 10),
			Length:         strconv.FormatInt(entry.Size-offset, 10),
		})
		if err != nil {
			return fmt.Errorf("copy %s from snapshot: %w", fsPath, err)
		}
		remaining := strings.TrimSpace(resp.Length)
		if remaining == "" || remaining == "0" {
			break // Core reports nothing left; the size check below verifies it.
		}
		if (resp.SourceID != "" && resp.SourceID != entry.ID) || resp.SourcePath != "" ||
			(len(resp.SourceSnapshot) > 0 && strings.Trim(string(resp.SourceSnapshot), `" `) != req.SnapshotID) {
			return fmt.Errorf("%w: copy continuation for %s changed its source", errRestoreIncomplete, fsPath)
		}
		stream, etag := resp.SourceStreamID, resp.SourceETag
		if !validCopyValidator(stream) || !validCopyValidator(etag) {
			return fmt.Errorf("%w: copy continuation for %s carries an unusable source stream or ETag", errRestoreIncomplete, fsPath)
		}
		if !bound {
			streamID, sourceETag, bound = stream, etag, true
		} else if stream != streamID || etag != sourceETag {
			return fmt.Errorf("%w: copy continuation for %s changed its source stream or version", errRestoreIncomplete, fsPath)
		}
		next, errOffset := strconv.ParseInt(resp.SourceOffset, 10, 64)
		target, errTarget := strconv.ParseInt(firstNonEmpty(strings.TrimSpace(resp.TargetOffset), resp.SourceOffset), 10, 64)
		left, errLength := strconv.ParseInt(remaining, 10, 64)
		if errOffset != nil || errTarget != nil || errLength != nil || target != next || next <= offset || next > entry.Size || left < 0 || next+left != entry.Size {
			return fmt.Errorf("%w: copy continuation for %s is inconsistent or stalled", errRestoreIncomplete, fsPath)
		}
		offset = next
	}
	final, err := fs.attributes(ctx, attrs.ID)
	if err != nil {
		return fmt.Errorf("verify restored file %s: %w", fsPath, err)
	}
	if (final.ID != "" && final.ID != attrs.ID) || final.Type != restoreFileTypeFile || final.Size != entry.Size {
		return fmt.Errorf("%w: %s has %d bytes after copy, snapshot has %d", errRestoreIncomplete, fsPath, final.Size, entry.Size)
	}
	return applyRestoreAttributes(ctx, fs, attrs.ID, fsPath, entry)
}

// validCopyValidator accepts an opaque source_stream_id or source_etag echoed
// by Core: bounded, printable, and without surrounding whitespace.
func validCopyValidator(v string) bool {
	if len(v) > 512 || strings.TrimSpace(v) != v {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func applyRestoreAttributes(ctx context.Context, fs restoreFS, fileID, fsPath string, entry restoreEntry) error {
	if !restoreModePattern.MatchString(entry.Mode) {
		return fmt.Errorf("%w: snapshot reported no usable mode for %s", errRestoreIncomplete, fsPath)
	}
	attrs := map[string]string{"mode": entry.Mode}
	if entry.Owner != "" {
		attrs["owner"] = entry.Owner
	}
	if entry.Group != "" {
		attrs["group"] = entry.Group
	}
	if err := fs.setAttributes(ctx, fileID, attrs); err != nil {
		return fmt.Errorf("apply restored permissions to %s: %w", fsPath, err)
	}
	return nil
}

// restorableName rejects names the REST client refuses to create (see
// qumulo.validateDirectoryName), so they fail explicitly up front.
func restorableName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\\x00\r\n")
}

func joinRestorePath(parent, name string) string {
	if parent == "/" {
		return "/" + name
	}
	return strings.TrimRight(parent, "/") + "/" + name
}

func cleanRestorePath(raw string) (string, error) {
	if raw == "" || raw == "/" || !strings.HasPrefix(raw, "/") || strings.ContainsAny(raw, "\x00\r\n") {
		return "", fmt.Errorf("%w: unsafe restore destination path", errRestoreIncomplete)
	}
	return raw, nil
}

func isAlreadyExists(err error) bool {
	api, ok := qumulo.AsAPIError(err)
	return ok && (api.IsAlreadyExists() || api.IsClass(qumulo.ErrClassFSEntryExists))
}

// qumuloRestoreFS implements restoreFS with the exported REST primitives of
// internal/qumulo, adding the bounded paging, child counts, sizes and
// owner/group fields that the higher-level helpers do not expose.
type qumuloRestoreFS struct {
	conn *qumulo.Connection
}

// flexInt64 accepts Core's numeric fields encoded as JSON numbers or strings
// and records whether the field was present.
type flexInt64 struct {
	Value int64
	Set   bool
}

func (f *flexInt64) UnmarshalJSON(raw []byte) error {
	text := strings.TrimSpace(string(raw))
	if text == "null" {
		return nil
	}
	text = strings.Trim(text, `"`)
	if text == "" {
		return nil
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid integer %q", text)
	}
	f.Value, f.Set = n, true
	return nil
}

type restoreWireEntry struct {
	Name  string    `json:"name"`
	Type  string    `json:"type"`
	ID    string    `json:"id"`
	Mode  string    `json:"mode"`
	Owner string    `json:"owner"`
	Group string    `json:"group"`
	Size  flexInt64 `json:"size"`
}

type restoreWireListing struct {
	ID         string             `json:"id"`
	ChildCount flexInt64          `json:"child_count"`
	Files      []restoreWireEntry `json:"files"`
	Paging     *struct {
		Next *string `json:"next"`
	} `json:"paging"`
}

func restoreIDPath(id, suffix string) (string, error) {
	if !validFileIDToken(id) {
		return "", fmt.Errorf("invalid file ID %q", id)
	}
	return "/v1/files/" + url.PathEscape(id) + suffix, nil
}

func (q *qumuloRestoreFS) listPage(ctx context.Context, directoryID, snapshotID, after string, limit int) (restorePage, error) {
	pth, err := restoreIDPath(directoryID, "/entries/")
	if err != nil {
		return restorePage{}, err
	}
	query := url.Values{"snapshot": {snapshotID}, "limit": {strconv.Itoa(limit)}}
	if after != "" {
		query.Set("after", after)
	}
	var out restoreWireListing
	if _, err := q.conn.DoJSON(ctx, http.MethodGet, pth, query, nil, nil, &out); err != nil {
		return restorePage{}, err
	}
	page := restorePage{DirectoryID: out.ID, ChildCount: out.ChildCount.Value, HasChildCount: out.ChildCount.Set}
	for _, f := range out.Files {
		size := f.Size.Value
		if f.Type == restoreFileTypeFile && !f.Size.Set {
			size = -1 // rejected by the engine: a file without a size cannot be verified
		}
		page.Entries = append(page.Entries, restoreEntry{Name: f.Name, Type: f.Type, ID: f.ID, Mode: f.Mode, Owner: f.Owner, Group: f.Group, Size: size})
	}
	if out.Paging != nil && out.Paging.Next != nil && strings.TrimSpace(*out.Paging.Next) != "" {
		next, err := afterToken(*out.Paging.Next)
		if err != nil {
			return restorePage{}, err
		}
		page.Next = next
	}
	return page, nil
}

// afterToken extracts the continuation key from a paging.next URI.
func afterToken(next string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(next))
	if err != nil {
		return "", fmt.Errorf("%w: unparsable paging.next %q", errRestoreIncomplete, next)
	}
	after := u.Query().Get("after")
	if after == "" {
		return "", fmt.Errorf("%w: paging.next %q has no after key", errRestoreIncomplete, next)
	}
	return after, nil
}

// aggregates reads the snapshot-time aggregates of a directory tree. Only
// the directory's own totals are requested (max-entries=0).
func (q *qumuloRestoreFS) aggregates(ctx context.Context, directoryID, snapshotID string) (restoreAggregates, error) {
	pth, err := restoreIDPath(directoryID, "/aggregates/")
	if err != nil {
		return restoreAggregates{}, err
	}
	var out struct {
		TotalCapacity     flexInt64 `json:"total_capacity"`
		TotalData         flexInt64 `json:"total_data"`
		TotalSymlinks     flexInt64 `json:"total_symlinks"`
		TotalOtherObjects flexInt64 `json:"total_other_objects"`
	}
	query := url.Values{"snapshot": {snapshotID}, "max-entries": {"0"}}
	if _, err := q.conn.DoJSON(ctx, http.MethodGet, pth, query, nil, nil, &out); err != nil {
		return restoreAggregates{}, err
	}
	agg := restoreAggregates{
		Symlinks: out.TotalSymlinks.Value, HasSymlinks: out.TotalSymlinks.Set,
		Other: out.TotalOtherObjects.Value, HasOther: out.TotalOtherObjects.Set,
	}
	switch {
	case out.TotalCapacity.Set:
		agg.Capacity, agg.HasCapacity = out.TotalCapacity.Value, true
	case out.TotalData.Set:
		agg.Capacity, agg.HasCapacity = out.TotalData.Value, true
	}
	return agg, nil
}

func (q *qumuloRestoreFS) createDirectory(ctx context.Context, parentID, name string) (restoreAttrs, error) {
	if !validFileIDToken(parentID) {
		return restoreAttrs{}, fmt.Errorf("invalid parent file ID %q", parentID)
	}
	attrs, err := q.conn.CreateDirectory(ctx, parentID, name)
	if err != nil {
		return restoreAttrs{}, err
	}
	return restoreAttrs{ID: attrs.ID, Type: attrs.Type}, nil
}

func (q *qumuloRestoreFS) createFile(ctx context.Context, parentID, name string) (restoreAttrs, error) {
	if !validFileIDToken(parentID) {
		return restoreAttrs{}, fmt.Errorf("invalid parent file ID %q", parentID)
	}
	attrs, err := q.conn.CreateFile(ctx, parentID, name)
	if err != nil {
		return restoreAttrs{}, err
	}
	return restoreAttrs{ID: attrs.ID, Type: attrs.Type}, nil
}

type restoreWireAttrs struct {
	ID   string    `json:"id"`
	Type string    `json:"type"`
	Size flexInt64 `json:"size"`
}

func (q *qumuloRestoreFS) getAttributes(ctx context.Context, pth string) (restoreAttrs, error) {
	var out restoreWireAttrs
	if _, err := q.conn.DoJSON(ctx, http.MethodGet, pth, nil, nil, nil, &out); err != nil {
		return restoreAttrs{}, err
	}
	if !out.Size.Set {
		return restoreAttrs{}, fmt.Errorf("%w: Qumulo returned no size for %s", errRestoreIncomplete, out.ID)
	}
	return restoreAttrs{ID: out.ID, Type: out.Type, Size: out.Size.Value}, nil
}

func (q *qumuloRestoreFS) lookup(ctx context.Context, fsPath string) (restoreAttrs, error) {
	clean, err := cleanRestorePath(fsPath)
	if err != nil {
		return restoreAttrs{}, err
	}
	return q.getAttributes(ctx, "/v1/files/"+strings.ReplaceAll(url.PathEscape(clean), "/", "%2F")+"/info/attributes")
}

func (q *qumuloRestoreFS) attributes(ctx context.Context, fileID string) (restoreAttrs, error) {
	pth, err := restoreIDPath(fileID, "/info/attributes")
	if err != nil {
		return restoreAttrs{}, err
	}
	return q.getAttributes(ctx, pth)
}

func (q *qumuloRestoreFS) copyChunk(ctx context.Context, destinationID string, body copyChunkBody) (copyChunkBody, error) {
	pth, err := restoreIDPath(destinationID, "/copy-chunk")
	if err != nil {
		return copyChunkBody{}, err
	}
	var raw json.RawMessage
	if _, err := q.conn.DoJSON(ctx, http.MethodPost, pth, nil, nil, body, &raw); err != nil {
		return copyChunkBody{}, err
	}
	var out copyChunkBody
	if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, &out); err != nil {
			return copyChunkBody{}, fmt.Errorf("%w: decode copy-chunk response: %v", errRestoreIncomplete, err)
		}
	}
	return out, nil
}

func (q *qumuloRestoreFS) setAttributes(ctx context.Context, fileID string, attrs map[string]string) error {
	pth, err := restoreIDPath(fileID, "/info/attributes")
	if err != nil {
		return err
	}
	_, err = q.conn.DoJSON(ctx, http.MethodPatch, pth, nil, nil, attrs, nil)
	return err
}

// isPermanentRestoreError reports errors that a retry of the same request
// cannot fix. Only these allow discarding a pending restore's staging.
func isPermanentRestoreError(err error) bool {
	if errors.Is(err, errRestoreOwnershipLost) {
		return false
	}
	return errors.Is(err, errRestoreCapacity) || errors.Is(err, errRestoreUnsupported) ||
		errors.Is(err, errSnapshotNotFound) || errors.Is(err, errSnapshotDeleting) || errors.Is(err, errSnapshotIdentity)
}
