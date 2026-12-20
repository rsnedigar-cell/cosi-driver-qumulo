package csidriver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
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

	acl restoreACL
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
	for name, flag := range a.Extended {
		if flag == nil {
			return a, errRestoreIncomplete
		}
		// Core 7.11.0 sets the archive bit on ordinary files, including in
		// snapshot views. It carries no access restriction.
		if *flag && name != "archive" {
			return a, fmt.Errorf("%w: SMB extended attributes on %s", errRestoreUnsupported, id)
		}
	}
	var acl restoreACL
	if err := get("/info/acl", &acl); err != nil {
		return a, err
	}
	if acl.Generated == nil || acl.ACL == nil {
		return a, errRestoreIncomplete
	}
	// Core 7.11.0 reports generated=false for every ACL, including the
	// POSIX-mode ACLs of ordinary files. Such an ACL is accepted only when
	// it is exactly the ACL Core derives from the object's mode, owner and
	// group; anything else is an explicit ACL.
	if !*acl.Generated && !posixEquivalentACL(acl, a) {
		return a, fmt.Errorf("%w: explicit ACL on %s", errRestoreUnsupported, id)
	}
	a.acl = acl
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
		if !sameRestoreACL(a.acl, b.acl) {
			return fmt.Errorf("%w: restored volume root ACL differs from the snapshot ACL", errRestoreUnsupported)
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
	if !sameRestoreACL(a.acl, b.acl) {
		return fmt.Errorf("%w: restored ACL differs from the snapshot ACL for %s", errRestoreUnsupported, fsPath)
	}
	return nil
}

func sameRestoreTime(a, b string) bool {
	want, err := time.Parse(time.RFC3339Nano, a)
	got, other := time.Parse(time.RFC3339Nano, b)
	return err == nil && other == nil && want.Equal(got)
}

type restoreACL struct {
	Generated *bool `json:"generated"`
	ACL       *struct {
		Control                 []string `json:"control"`
		PosixSpecialPermissions []string `json:"posix_special_permissions"`
		ACES                    []struct {
			Type    string   `json:"type"`
			Flags   []string `json:"flags"`
			Trustee string   `json:"trustee"`
			Rights  []string `json:"rights"`
		} `json:"aces"`
	} `json:"acl"`
}

// everyoneAuthID is the SMB_SID S-1-1-0 (Everyone) trustee.
const everyoneAuthID = "8589934592"

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func unionStrings(a, b []string) []string {
	var out []string
	for _, x := range append(append([]string(nil), a...), b...) {
		if !containsString(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func subtractStrings(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !containsString(b, x) && !containsString(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// posixClassRights returns the ALLOWED rights Core 7.11.0 derives from one
// POSIX permission digit. For directories, write grants MODIFY, EXTEND and
// DELETE_CHILD only together with execute.
func posixClassRights(perm int, dir bool) []string {
	var rights []string
	if perm&4 != 0 {
		rights = append(rights, "READ", "READ_EA", "READ_ACL")
	}
	if perm&2 != 0 {
		rights = append(rights, "WRITE_EA", "WRITE_ATTR")
		if !dir || perm&1 != 0 {
			rights = append(rights, "MODIFY", "EXTEND", "DELETE_CHILD")
		}
	}
	if perm != 0 {
		rights = append(rights, "READ_ATTR", "SYNCHRONIZE")
	}
	if perm&1 != 0 {
		rights = append(rights, "EXECUTE")
	}
	return rights
}

type expectedACE struct {
	kind    string
	trustee string
	rights  []string
}

// expectedPosixACEs models the ACL Core 7.11.0 stores for a POSIX mode,
// matching every one of the 512 permission modes for files and for
// directories observed live on build 393623.1.162. Access is evaluated
// owner, then group, then everyone, so a class whose permissions are not a
// superset of a later class gets DENY ACEs for the rights the later class
// grants. An owner with no permission bits gets no ALLOW ACE.
func expectedPosixACEs(mode int, dir bool, owner, group string) []expectedACE {
	u, g, o := (mode>>6)&7, (mode>>3)&7, mode&7
	ownerAllow := unionStrings(posixClassRights(u, dir), []string{"READ_ATTR", "SYNCHRONIZE"})
	groupAllow := posixClassRights(g, dir)
	otherAllow := posixClassRights(o, dir)
	var out []expectedACE
	var ownerDeny []string
	if u != 0 {
		ownerDeny = subtractStrings(unionStrings(groupAllow, otherAllow), ownerAllow)
	} else {
		ownerDeny = unionStrings(groupAllow, otherAllow)
	}
	if len(ownerDeny) > 0 {
		out = append(out, expectedACE{"DENIED", owner, ownerDeny})
	}
	if u != 0 {
		out = append(out, expectedACE{"ALLOWED", owner, ownerAllow})
	}
	if deny := subtractStrings(otherAllow, groupAllow); len(deny) > 0 {
		out = append(out, expectedACE{"DENIED", group, deny})
	}
	if len(groupAllow) > 0 {
		out = append(out, expectedACE{"ALLOWED", group, groupAllow})
	}
	if len(otherAllow) > 0 {
		out = append(out, expectedACE{"ALLOWED", everyoneAuthID, otherAllow})
	}
	return out
}

// posixEquivalentACL reports whether acl is exactly the ACL Core derives
// from the object's POSIX mode, owner and group.
func posixEquivalentACL(acl restoreACL, a restoreMetadata) bool {
	if acl.ACL == nil || len(acl.ACL.Control) != 1 || acl.ACL.Control[0] != "PRESENT" {
		return false
	}
	mode64, err := strconv.ParseUint(a.Mode, 8, 32)
	if err != nil || a.Owner == "" || a.Group == "" {
		return false
	}
	mode := int(mode64)
	var special []string
	if mode&0o4000 != 0 {
		special = append(special, "SET_UID")
	}
	if mode&0o2000 != 0 {
		special = append(special, "SET_GID")
	}
	if mode&0o1000 != 0 {
		special = append(special, "STICKY_BIT")
	}
	if !sameStringSet(special, acl.ACL.PosixSpecialPermissions) {
		return false
	}
	if a.Type != restoreFileTypeFile && a.Type != restoreFileTypeDirectory {
		return false
	}
	want := expectedPosixACEs(mode&0o777, a.Type == restoreFileTypeDirectory, a.Owner, a.Group)
	if len(want) != len(acl.ACL.ACES) {
		return false
	}
	for i, ace := range acl.ACL.ACES {
		if len(ace.Flags) != 0 || ace.Type != want[i].kind || ace.Trustee != want[i].trustee || !sameStringSet(ace.Rights, want[i].rights) {
			return false
		}
	}
	return true
}

// sameRestoreACL compares two ACLs independent of the generated flag.
func sameRestoreACL(x, y restoreACL) bool {
	if x.ACL == nil || y.ACL == nil {
		return x.ACL == nil && y.ACL == nil
	}
	if !sameStringSet(x.ACL.Control, y.ACL.Control) || !sameStringSet(x.ACL.PosixSpecialPermissions, y.ACL.PosixSpecialPermissions) {
		return false
	}
	if len(x.ACL.ACES) != len(y.ACL.ACES) {
		return false
	}
	for i := range x.ACL.ACES {
		a, b := x.ACL.ACES[i], y.ACL.ACES[i]
		if a.Type != b.Type || a.Trustee != b.Trustee || !sameStringSet(a.Flags, b.Flags) || !sameStringSet(a.Rights, b.Rights) {
			return false
		}
	}
	return true
}
