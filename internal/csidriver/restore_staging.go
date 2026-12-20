package csidriver

import (
	"context"
	"encoding/json"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// A restore owns an unexported sibling of the eventual volume. Its receipt
// directory is bound to both the exclusive mkdir's ID and the immutable
// request (including the content source). Never manufacture a missing
// receipt on retry. The single file in it is a compare-and-swap register:
// RENAME consumes the exact previous name, which includes a monotonic lease.
// No transition ever recreates an old name, including across root recreation.
// This uses the 7.11 entries API, without relying on optional If-Match support.
func stagingPath(final string) string {
	return path.Join(path.Dir(final), ".csi-restore-"+path.Base(final))
}

func receiptPath(h volumeHandle) string {
	return path.Join(h.FSPath, "state-"+h.DirectoryID+"-"+h.SpecFingerprint)
}

func stateFile(s restoreClaimState) string {
	if s.Published {
		return "ready-" + s.Winner
	}
	return "claim" + s.tail()
}

func (b *qumuloBackend) renameExclusive(ctx context.Context, old, parent, name string) error {
	_, err := b.conn.DoJSON(ctx, http.MethodPost, "/v1/files/"+url.PathEscape(parent)+"/entries/", nil, nil,
		map[string]any{"action": "RENAME", "old_path": old, "name": name, "clobber": false}, nil)
	return err
}

func (b *qumuloBackend) privateState(ctx context.Context, h volumeHandle) (restoreClaimState, error) {
	var empty restoreClaimState
	if !validFileIDToken(h.DirectoryID) || !isLowerHex(h.SpecFingerprint, 64) {
		return empty, errVolumeIdentityChanged
	}
	root, err := b.conn.FileAttributes(ctx, h.FSPath)
	if err != nil {
		return empty, err
	}
	if root.ID != h.DirectoryID || root.Type != qumulo.FileTypeDirectory || root.Mode != "0700" {
		return empty, errVolumeIdentityChanged
	}
	acl, err := b.conn.GetACL(ctx, root.ID)
	if err != nil {
		return empty, err
	}
	if !isPosixOnlyQumuloACL(acl, root) {
		return empty, fmt.Errorf("%w: staging permissions are not POSIX-only", errRestoreUnsupported)
	}
	listing, err := b.conn.ListDirectory(ctx, receiptPath(h), "")
	if err != nil {
		if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
			return empty, fmt.Errorf("%w: restore receipt missing or specification differs", errVolumeConflict)
		}
		return empty, err
	}
	if len(listing.Files) != 1 || listing.Files[0].Type != qumulo.FileTypeFile {
		return empty, errVolumeIdentityChanged
	}
	name := listing.Files[0].Name
	if id, ok := strings.CutPrefix(name, "ready-"); ok && validFileIDToken(id) {
		return restoreClaimState{Published: true, Winner: id}, nil
	}
	if tail, ok := strings.CutPrefix(name, "claim"); ok {
		if s, valid := parseRestoreClaimTail(tail); valid && !s.Published {
			return s, nil
		}
	}
	return empty, fmt.Errorf("%w: restore receipt is terminal or malformed", errVolumeIdentityChanged)
}

func (b *qumuloBackend) changePrivateState(ctx context.Context, h volumeHandle, from restoreClaimState, target string) error {
	current, err := b.privateState(ctx, h)
	if err != nil {
		return err
	}
	if stateFile(current) == target {
		return nil
	}
	if from.Published || current != from {
		return errVolumeIdentityChanged
	}
	dir := receiptPath(h)
	err = b.renameExclusive(ctx, path.Join(dir, stateFile(from)), dir, target)
	if err != nil {
		if api, ok := qumulo.AsAPIError(err); ok && (api.IsNotFound() || api.IsAlreadyExists()) {
			return errVolumeIdentityChanged
		}
	}
	return err
}

// A non-empty ResourceID identifies a legacy protocol claim. Private claims
// never have a protocol resource and are never encoded as volume handles.
func privateHandle(opts volumeOptions) (volumeHandle, error) {
	fp, err := volumeSpecFingerprint(opts)
	return volumeHandle{Protocol: opts.Protocol, FSPath: stagingPath(opts.FSPath), DirectoryID: opts.OriginalDirectoryID,
		SpecFingerprint: fp, ResourceName: opts.ResourceName, BoundDirectory: true}, err
}

func (b *qumuloBackend) BeginRestore(ctx context.Context, opts volumeOptions) (volumeHandle, error) {
	h, err := privateHandle(opts)
	if err != nil {
		return h, err
	}
	if h.DirectoryID != "" {
		_, err = b.privateState(ctx, h)
		return h, err
	}
	// Never adopt a loose final directory or an ambiguous initial mkdir.
	if _, err = b.conn.FileAttributes(ctx, opts.FSPath); err == nil {
		return h, errVolumeConflict
	}
	if api, ok := qumulo.AsAPIError(err); !ok || !api.IsNotFound() {
		return h, err
	}
	root, err := b.EnsureOwnedDirectory(ctx, h.FSPath, "")
	if err != nil {
		return h, err
	}
	if !validFileIDToken(root.ID) || root.Type != qumulo.FileTypeDirectory {
		return h, errVolumeIdentityChanged
	}
	h.DirectoryID = root.ID
	if _, err = b.SetDirectoryMode(ctx, h.FSPath, root.ID, "0700"); err != nil {
		return h, err
	}
	dir, err := b.conn.CreateDirectory(ctx, root.ID, path.Base(receiptPath(h)))
	if err != nil {
		return h, err
	}
	if !validFileIDToken(dir.ID) || dir.Type != qumulo.FileTypeDirectory {
		return h, errVolumeIdentityChanged
	}
	_, err = b.conn.CreateFile(ctx, dir.ID, stateFile(restoreClaimState{}))
	return h, err
}

func (b *qumuloBackend) NewRestoreAttempt(ctx context.Context, h volumeHandle) (*qumulo.FileAttributes, error) {
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return nil, err
	}
	name := "attempt-" + hex.EncodeToString(token[:])
	a, err := b.conn.CreateDirectory(ctx, h.DirectoryID, name)
	if err != nil {
		return nil, err
	}
	if !validFileIDToken(a.ID) || a.ID == h.DirectoryID || a.Type != qumulo.FileTypeDirectory || path.Clean(a.Path) != path.Join(h.FSPath, name) {
		return nil, errVolumeIdentityChanged
	}
	return a, nil
}

// A verified selection is immutable. Any replica can finish the one move,
// including after a lost response. A conflicting directory is never replaced.
func (b *qumuloBackend) InstallRestore(ctx context.Context, h volumeHandle, final string) (*qumulo.FileAttributes, error) {
	s, err := b.privateState(ctx, h)
	if err != nil {
		return nil, err
	}
	if !s.Published || !validFileIDToken(s.Winner) {
		return nil, errRestoreIncomplete
	}
	a, err := b.conn.FileAttributesByID(ctx, s.Winner)
	if err != nil {
		return nil, err
	}
	if a.Type != qumulo.FileTypeDirectory {
		return nil, errVolumeIdentityChanged
	}
	apath := path.Clean(a.Path)
	if apath != path.Clean(final) {
		suffix, ok := strings.CutPrefix(path.Base(apath), "attempt-")
		if path.Dir(apath) != path.Clean(h.FSPath) || !ok || !isLowerHex(suffix, 32) {
			return nil, errVolumeIdentityChanged
		}
		if err = b.renameExclusive(ctx, apath, path.Dir(final), path.Base(final)); err != nil {
			// Another finisher or a lost response must prove the same ID.
			existing, getErr := b.conn.FileAttributes(ctx, final)
			if getErr != nil || existing.ID != s.Winner {
				return nil, err
			}
		}
	}
	return b.EnsureOwnedDirectory(ctx, final, s.Winner)
}

// Stop recovery from a ready marker once a real protocol claim is durable.
// In particular a retained volume must not be silently re-exported.
func (b *qumuloBackend) SealRestore(ctx context.Context, h volumeHandle) error {
	private := h
	private.FSPath = stagingPath(h.FSPath)
	root, err := b.conn.FileAttributes(ctx, private.FSPath)
	if err != nil {
		if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
			return nil
		} // pre-staging version
		return err
	}
	if !validFileIDToken(root.ID) {
		return errVolumeIdentityChanged
	}
	private.DirectoryID = root.ID
	dir := receiptPath(private)
	ready := path.Join(dir, "ready-"+h.DirectoryID)
	sealed := "served-" + h.DirectoryID
	if a, err := b.conn.FileAttributes(ctx, path.Join(dir, sealed)); err == nil && a.Type == qumulo.FileTypeFile {
		return nil
	}
	if err = b.renameExclusive(ctx, ready, dir, sealed); err != nil {
		if a, getErr := b.conn.FileAttributes(ctx, path.Join(dir, sealed)); getErr != nil || a.Type != qumulo.FileTypeFile {
			return err
		}
	}
	return nil
}

func restoreOverlap(final, existing string) bool {
	if !path.IsAbs(existing) {
		return true
	}
	final = strings.ToLower(final)
	existing = strings.ToLower(path.Clean(existing))
	under := func(child, parent string) bool {
		return strings.HasPrefix(child+"/", strings.TrimRight(parent, "/")+"/")
	}
	// The cluster-wide default export and share on "/" cover every path
	// and do not make a non-root restore target overlap a dedicated export.
	if existing == "/" && path.Clean(final) != "/" {
		return false
	}
	private := stagingPath(final)
	return under(private, existing) || under(existing, private) || (existing != final && (under(final, existing) || under(existing, final)))
}

// Under the signed deletion claim, retire the private tree (including failed
// attempts) only with evidence tying its original root to this exact served
// volume. A sibling name alone never authorizes deletion.
func (b *qumuloBackend) CleanupRestoreStaging(ctx context.Context, h volumeHandle) error {
	if !h.DeleteData || !h.BoundDirectory || !validFileIDToken(h.DirectoryID) {
		return nil
	}
	private := h
	private.FSPath = stagingPath(h.FSPath)
	root, err := b.conn.FileAttributes(ctx, private.FSPath)
	if err != nil {
		if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
			return nil
		}
		return err
	}
	if root.Type != qumulo.FileTypeDirectory || root.Mode != "0700" || !validFileIDToken(root.ID) || root.ID == h.DirectoryID {
		return nil
	}
	private.DirectoryID = root.ID
	proof := path.Join(receiptPath(private), "served-"+h.DirectoryID)
	marker, err := b.conn.FileAttributes(ctx, proof)
	if err != nil {
		if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
			return nil
		}
		return err
	}
	if marker.Type != qumulo.FileTypeFile || marker.Path != proof {
		return errVolumeIdentityChanged
	}
	return b.TreeDelete(ctx, root.ID)
}


func isPosixOnlyQumuloACL(acl *qumulo.ACL, attrs *qumulo.FileAttributes) bool {
	if acl == nil || attrs == nil {
		return false
	}
	if acl.Generated {
		return true
	}
	raw, err := json.Marshal(struct {
		Generated bool        `json:"generated"`
		ACL       *qumulo.ACL `json:"acl"`
	}{Generated: acl.Generated, ACL: acl})
	if err != nil {
		return false
	}
	var ra restoreACL
	if err := json.Unmarshal(raw, &ra); err != nil {
		return false
	}
	return posixEquivalentACL(ra, restoreMetadata{
		Type:  attrs.Type,
		Mode:  attrs.Mode,
		Owner: attrs.Owner,
		Group: attrs.Group,
	})
}
