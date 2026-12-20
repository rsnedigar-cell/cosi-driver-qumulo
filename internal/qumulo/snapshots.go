package qumulo

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	// SnapshotNamePrefix is the driver-owned suffix prefix. Qumulo composes
	// the visible .snapshot name by prepending the snapshot ID.
	SnapshotNamePrefix = "csi-"
	snapshotFilterAll  = "all"
)

// Snapshot is GET/POST /v3/snapshots/.
type Snapshot struct {
	ID           int64   `json:"id"`
	Name         string  `json:"name"`
	Timestamp    string  `json:"timestamp"`
	SourceFileID string  `json:"source_file_id"`
	PolicyID     *int64  `json:"policy_id"`
	Expiration   *string `json:"expiration"`
	InDelete     bool    `json:"in_delete"`
}

func (s Snapshot) IDString() string {
	return strconv.FormatInt(s.ID, 10)
}

// NameSuffix is the caller-supplied suffix recovered from the visible name.
func (s Snapshot) NameSuffix() string {
	name := strings.TrimPrefix(s.Name, s.IDString())
	if name != s.Name {
		return strings.TrimLeftFunc(name, func(r rune) bool { return unicode.IsPunct(r) || unicode.IsSymbol(r) || unicode.IsSpace(r) })
	}
	return s.Name
}

type snapshotListResponse struct {
	Entries *[]Snapshot  `json:"entries"`
	Paging  pageMetadata `json:"paging"`
}

type createSnapshotRequest struct {
	NameSuffix   string `json:"name_suffix"`
	SourceFileID string `json:"source_file_id"`
	// Expiration is sent as "" for a snapshot that never expires. Core
	// 7.11.0 requires the field and rejects null with HTTP 400.
	Expiration string `json:"expiration"`
}

// CreateSnapshot takes an instantaneous directory snapshot.
func (c *Connection) CreateSnapshot(ctx context.Context, sourceFileID, nameSuffix string) (*Snapshot, error) {
	if strings.TrimSpace(sourceFileID) == "" {
		return nil, fmt.Errorf("snapshot source file id is required")
	}
	if strings.TrimSpace(nameSuffix) == "" {
		return nil, fmt.Errorf("snapshot name suffix is required")
	}
	var out Snapshot
	_, err := c.DoJSON(ctx, http.MethodPost, "/v3/snapshots/", nil, nil, createSnapshotRequest{
		NameSuffix:   nameSuffix,
		SourceFileID: sourceFileID,
	}, &out)
	if err != nil {
		return nil, err
	}
	if out.ID <= 0 {
		return nil, fmt.Errorf("Qumulo returned no snapshot id")
	}
	return &out, nil
}

// GetSnapshot returns one snapshot by numeric id.
func (c *Connection) GetSnapshot(ctx context.Context, id string) (*Snapshot, error) {
	if err := validateSnapshotID(id); err != nil {
		return nil, err
	}
	var out Snapshot
	_, err := c.DoJSON(ctx, http.MethodGet, "/v3/snapshots/"+url.PathEscape(id), nil, nil, nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ListSnapshots returns snapshots, optionally filtered to a source directory.
func (c *Connection) ListSnapshots(ctx context.Context, sourceFileID string) ([]Snapshot, error) {
	var out []Snapshot
	query := url.Values{"filter": []string{snapshotFilterAll}}
	seen := map[string]struct{}{}
	for pageNum := 0; ; pageNum++ {
		if pageNum >= 10000 {
			return nil, fmt.Errorf("%w: page limit exceeded", ErrSnapshotList)
		}
		var page snapshotListResponse
		_, err := c.DoJSON(ctx, http.MethodGet, "/v3/snapshots/", query, nil, nil, &page)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSnapshotList, err)
		}
		if page.Entries == nil {
			return nil, fmt.Errorf("%w: missing entries", ErrSnapshotList)
		}
		for _, snap := range *page.Entries {
			if sourceFileID != "" && snap.SourceFileID != sourceFileID {
				continue
			}
			out = append(out, snap)
		}
		after, hasNext, err := nextPageAfter(page.Paging.Next, seen)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSnapshotList, err)
		}
		if !hasNext {
			return out, nil
		}
		query.Set("after", after)
	}
}

// FindSnapshotBySuffix returns a non-deleting snapshot with the given suffix
// on sourceFileID, if present.
func (c *Connection) FindSnapshotBySuffix(ctx context.Context, sourceFileID, nameSuffix string) (*Snapshot, error) {
	all, err := c.ListSnapshots(ctx, sourceFileID)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].InDelete {
			continue
		}
		if all[i].NameSuffix() == nameSuffix {
			return &all[i], nil
		}
	}
	return nil, nil
}

// DeleteSnapshot waits for deletion to be confirmed by a 404. A 202 only
// accepts the request; a timeout leaves the snapshot protected by the caller.
// Poll for at most one second per call, or until the caller deadline, so the
// controller can report an accepted but unfinished delete and retry safely.
func (c *Connection) DeleteSnapshot(ctx context.Context, id string) error {
	return c.DeleteSnapshotIfMatch(ctx, id, "")
}

// DeleteSnapshotIfMatch optionally supplies Core's conditional deletion validator.
func (c *Connection) DeleteSnapshotIfMatch(ctx context.Context, id, etag string) error {
	if err := validateSnapshotID(id); err != nil {
		return err
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	pending := func() error {
		if parent.Err() != nil {
			return fmt.Errorf("%w: snapshot %s: %w", ErrSnapshotDeletionInProgress, id, parent.Err())
		}
		return fmt.Errorf("%w: snapshot %s", ErrSnapshotDeletionInProgress, id)
	}
	var headers http.Header
	if etag != "" {
		headers = http.Header{"If-Match": []string{etag}}
	}
	_, err := c.DoJSON(ctx, http.MethodDelete, "/v3/snapshots/"+url.PathEscape(id), nil, headers, nil, nil)
	if err != nil {
		if api, ok := AsAPIError(err); ok && api.IsNotFound() {
			return nil
		}
		return err
	}
	for {
		_, err = c.GetSnapshot(ctx, id)
		if err != nil {
			if api, ok := AsAPIError(err); ok && api.IsNotFound() {
				return nil
			}
			if ctx.Err() != nil {
				return pending()
			}
			return err
		}
		timer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return pending()
		case <-timer.C:
		}
	}
}

func validateSnapshotID(id string) error {
	n, err := strconv.ParseUint(id, 10, 63)
	if err != nil || n == 0 {
		return fmt.Errorf("invalid snapshot id %q", id)
	}
	return nil
}

// HasDriverSnapshots reports whether any driver-owned snapshot still exists
// for the directory (including snapshots that are in the process of deletion).
func (c *Connection) HasDriverSnapshots(ctx context.Context, sourceFileID string) (bool, error) {
	all, err := c.ListSnapshots(ctx, sourceFileID)
	if err != nil {
		return false, err
	}
	for _, snap := range all {
		if strings.HasPrefix(snap.NameSuffix(), SnapshotNamePrefix) {
			return true, nil
		}
	}
	return false, nil
}

const snapshotCopyConcurrency = 4

type snapshotCopyJob struct {
	srcPath string
	dstPath string
	srcID   string
	mode    string
	size    string
}

// CopySnapshotTree walks a snapshot (skipping .snapshot) and copies files
// server-side into destPath. Directories are created with the recorded mode.
// Restore cost is proportional to data size. This legacy helper is not the
// CSI production restore engine; CSI uses its own bounded, owned restore.
func (c *Connection) CopySnapshotTree(ctx context.Context, sourcePath, sourceDirID, snapshotID, destPath string) error {
	if strings.TrimSpace(snapshotID) == "" {
		return fmt.Errorf("snapshot id is required")
	}
	destPath, err := cleanFSPath(destPath)
	if err != nil {
		return err
	}
	rootRef := sourceDirID
	if rootRef == "" {
		rootRef = sourcePath
	}
	jobs := make(chan snapshotCopyJob, snapshotCopyConcurrency)
	errCh := make(chan error, 1)
	var wg sync.WaitGroup
	for i := 0; i < snapshotCopyConcurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				if err := c.copySnapshotFile(ctx, job, snapshotID); err != nil {
					select {
					case errCh <- err:
					default:
					}
					return
				}
			}
		}()
	}

	type walkItem struct {
		srcRef  string
		srcPath string
		dstPath string
	}
	queue := []walkItem{{srcRef: rootRef, srcPath: sourcePath, dstPath: destPath}}
	var copyErr error
loop:
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			copyErr = err
			break
		}
		select {
		case copyErr = <-errCh:
			break loop
		default:
		}
		item := queue[0]
		queue = queue[1:]
		entries, err := c.ListDirectoryEntries(ctx, item.srcRef, snapshotID)
		if err != nil {
			copyErr = err
			break
		}
		for _, entry := range entries {
			if entry.Name == "" || entry.Name == "." || entry.Name == ".." || entry.Name == ".snapshot" {
				continue
			}
			childSrc := entry.Path
			if childSrc == "" {
				childSrc = joinFSPath(item.srcPath, entry.Name)
			}
			childDst := joinFSPath(item.dstPath, entry.Name)
			switch entry.Type {
			case FileTypeDirectory:
				if _, err := c.EnsureDirectory(ctx, childDst, entry.Mode); err != nil {
					copyErr = err
					break loop
				}
				srcRef := entry.ID
				if srcRef == "" {
					srcRef = childSrc
				}
				queue = append(queue, walkItem{srcRef: srcRef, srcPath: childSrc, dstPath: childDst})
			case FileTypeFile:
				select {
				case jobs <- snapshotCopyJob{srcPath: childSrc, dstPath: childDst, srcID: entry.ID, mode: entry.Mode, size: entry.Size}:
				case copyErr = <-errCh:
					break loop
				case <-ctx.Done():
					copyErr = ctx.Err()
					break loop
				}
			default:
				c.skipSpecial(entry)
				copyErr = fmt.Errorf("unsupported snapshot entry %q of type %q", entry.Name, entry.Type)
				break loop
			}
		}
	}
	close(jobs)
	wg.Wait()
	select {
	case err := <-errCh:
		if copyErr == nil {
			copyErr = err
		}
	default:
	}
	return copyErr
}

func (c *Connection) skipSpecial(entry DirectoryEntry) {
	if c.log != nil {
		c.log.Warn("skipping non-file snapshot entry during restore",
			"name", entry.Name, "type", entry.Type, slog.String("path", entry.Path))
	}
}

func (c *Connection) copySnapshotFile(ctx context.Context, job snapshotCopyJob, snapshotID string) error {
	parent, name := path.Split(strings.TrimSuffix(job.dstPath, "/"))
	parent = strings.TrimSuffix(parent, "/")
	if parent == "" {
		parent = "/"
	}
	created, err := c.CreateFile(ctx, parent, name)
	if err != nil {
		return fmt.Errorf("create restore file %s: %w", job.dstPath, err)
	}

	destRef := job.dstPath
	if created != nil && created.ID != "" {
		destRef = created.ID
	}
	if job.mode != "" && created != nil {
		if err := c.PatchFileMode(ctx, job.dstPath, job.mode); err != nil {
			return fmt.Errorf("set restore file mode: %w", err)
		}
	}
	src := job.srcID
	if src == "" {
		src = job.srcPath
	}
	return c.copyFileFromSnapshot(ctx, destRef, src, snapshotID, job.size)
}
