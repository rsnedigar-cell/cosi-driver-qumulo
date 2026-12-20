package csidriver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// Verification costs two bounded reads per range, independent of how many
// copy-chunk operations Core used. No file contents enter an error or log.
const verifyRangeBytes = 256 << 10

func verifyRestoreBytes(ctx context.Context, fs restoreFS, snapshotID, src, dst string, size int64) error {
	for off := int64(0); off < size; {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := min(int64(verifyRangeBytes), size-off)
		expected, err := fs.readRange(ctx, src, snapshotID, off, n)
		if err != nil {
			return fmt.Errorf("read snapshot range: %w", err)
		}
		actual, err := fs.readRange(ctx, dst, "", off, n)
		if err != nil {
			return fmt.Errorf("read restored range: %w", err)
		}
		if int64(len(expected)) != n || !bytes.Equal(expected, actual) {
			return fmt.Errorf("%w: restored data differs or is short at offset %d", errRestoreIncomplete, off)
		}
		off += n
	}
	return nil
}

func (q *qumuloRestoreFS) readRange(ctx context.Context, id, snapshotID string, offset, length int64) ([]byte, error) {
	return q.conn.ReadFileRange(ctx, id, snapshotID, offset, length)
}

type restoreMetadata struct {
	Lock *struct {
		Retention string `json:"retention_period"`
		LegalHold *bool  `json:"legal_hold"`
	} `json:"lock"`
	Archival *struct{}        `json:"archival"`
	ID       string           `json:"id"`
	Type     string           `json:"type"`
	Size     flexInt64        `json:"size"`
	Mode     string           `json:"mode"`
	Owner    string           `json:"owner"`
	Group    string           `json:"group"`
	Links    flexInt64        `json:"num_links"`
	Extended map[string]*bool `json:"extended_attributes"`
	Access   string           `json:"access_time"`
	Modified string           `json:"modification_time"`
	Created  string           `json:"creation_time"`
}

// Query both sides by ID. A successful mode patch alone says nothing about
// inherited ACLs, alternate streams or object metadata. Only POSIX-generated
// ACLs can be reproduced by setting mode, owner and group.
func (q *qumuloRestoreFS) metadata(ctx context.Context, id, snap string) (restoreMetadata, error) {
	var a restoreMetadata
	ref, err := restoreIDPath(id, "")
	if err != nil {
		return a, err
	}
	query := url.Values{}
	if snap != "" {
		query.Set("snapshot", snap)
	}
	get := func(suffix string, out any) error {
		_, err := q.conn.DoJSON(ctx, http.MethodGet, ref+suffix, query, nil, nil, out)
		return err
	}
	query.Set("retrieve-file-lock", "true")
	if err := get("/info/attributes", &a); err != nil {
		return a, err
	}
	query.Del("retrieve-file-lock")
	if a.Archival != nil || (a.Lock != nil && (a.Lock.Retention != "" || (a.Lock.LegalHold != nil && *a.Lock.LegalHold))) {
		return a, fmt.Errorf("%w: file lock or archival state on %s", errRestoreUnsupported, id)
	}
	if a.Lock == nil || a.Lock.LegalHold == nil {
		return a, fmt.Errorf("%w: cannot establish file lock state for %s", errRestoreIncomplete, id)
	}
	if a.ID != id || !restoreModePattern.MatchString(a.Mode) || a.Owner == "" || a.Group == "" || a.Extended == nil {
		return a, fmt.Errorf("%w: missing identity or attributes for %s", errRestoreIncomplete, id)
	}
	if a.Type == restoreFileTypeFile {
		if !a.Links.Set || a.Links.Value < 1 || !a.Size.Set {
			return a, errRestoreIncomplete
		}
		if a.Links.Value != 1 {
			return a, fmt.Errorf("%w: hard-linked file %s", errRestoreUnsupported, id)
		}
	}
	for _, flag := range a.Extended {
		if flag == nil {
			return a, errRestoreIncomplete
		}
		if *flag {
			return a, fmt.Errorf("%w: SMB extended attributes on %s", errRestoreUnsupported, id)
		}
	}
	var acl struct {
		Generated *bool     `json:"generated"`
		ACL       *struct{} `json:"acl"`
	}
	if err := get("/info/acl", &acl); err != nil {
		return a, err
	}
	if acl.Generated == nil || acl.ACL == nil {
		return a, errRestoreIncomplete
	}
	if !*acl.Generated {
		return a, fmt.Errorf("%w: explicit ACL on %s", errRestoreUnsupported, id)
	}
	var streams []json.RawMessage
	if err := get("/streams/", &streams); err != nil {
		return a, err
	}
	if streams == nil {
		return a, errRestoreIncomplete
	}
	if len(streams) != 0 {
		return a, fmt.Errorf("%w: named streams on %s", errRestoreUnsupported, id)
	}
	var user struct {
		Entries []json.RawMessage `json:"entries"`
		Paging  struct {
			Next string `json:"next"`
		} `json:"paging"`
	}
	query.Set("limit", "1")
	if err := get("/user-metadata/", &user); err != nil {
		return a, err
	}
	if len(user.Entries) != 0 {
		return a, fmt.Errorf("%w: user metadata on %s", errRestoreUnsupported, id)
	}
	if user.Entries == nil || user.Paging.Next != "" {
		return a, errRestoreIncomplete
	}
	return a, nil
}

func finalizeRestoreEntry(ctx context.Context, fs restoreFS, snapshotID, src, dst, fsPath string, entry *restoreEntry) error {
	a, err := fs.metadata(ctx, src, snapshotID)
	if err != nil {
		return fmt.Errorf("inspect snapshot metadata for %s: %w", fsPath, err)
	}
	// StorageClass controls the new volume root. Check both roots for
	// unsupported metadata, without importing the source's root mode.
	if entry == nil {
		b, err := fs.metadata(ctx, dst, "")
		if err != nil {
			return err
		}
		if a.Type != restoreFileTypeDirectory || b.Type != a.Type || a.Owner != b.Owner || a.Group != b.Group {
			return fmt.Errorf("%w: incompatible volume root attributes", errRestoreUnsupported)
		}
		return nil
	}
	if a.Type != entry.Type || a.Mode != entry.Mode || !restoreModePattern.MatchString(entry.Mode) ||
		(entry.Type == restoreFileTypeFile && a.Size.Value != entry.Size) ||
		(entry.Owner != "" && a.Owner != entry.Owner) || (entry.Group != "" && a.Group != entry.Group) {
		return fmt.Errorf("%w: listing and snapshot metadata disagree for %s", errRestoreIncomplete, fsPath)
	}
	attrs := map[string]string{"mode": a.Mode, "owner": a.Owner, "group": a.Group,
		"access_time": a.Access, "modification_time": a.Modified, "creation_time": a.Created}
	for _, stamp := range []string{a.Access, a.Modified, a.Created} {
		if _, err := time.Parse(time.RFC3339Nano, stamp); err != nil {
			return fmt.Errorf("%w: missing or invalid snapshot timestamp", errRestoreIncomplete)
		}
	}
	if err := fs.setAttributes(ctx, dst, attrs); err != nil {
		return fmt.Errorf("apply restored permissions to %s: %w", fsPath, err)
	}
	b, err := fs.metadata(ctx, dst, "")
	if err != nil {
		return fmt.Errorf("check restored metadata for %s: %w", fsPath, err)
	}
	if b.Type != a.Type || b.Mode != a.Mode || b.Owner != a.Owner || b.Group != a.Group ||
		(a.Type == restoreFileTypeFile && b.Size.Value != a.Size.Value) ||
		!sameRestoreTime(a.Access, b.Access) || !sameRestoreTime(a.Modified, b.Modified) || !sameRestoreTime(a.Created, b.Created) {
		return fmt.Errorf("%w: restored attributes differ for %s", errRestoreIncomplete, fsPath)
	}
	return nil
}

func sameRestoreTime(a, b string) bool {
	want, err := time.Parse(time.RFC3339Nano, a)
	got, other := time.Parse(time.RFC3339Nano, b)
	return err == nil && other == nil && want.Equal(got)
}
