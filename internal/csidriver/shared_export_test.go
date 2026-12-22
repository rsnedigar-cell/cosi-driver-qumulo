package csidriver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// fakeSharedBackend is a thread-safe in-memory SharedExportBackend. Every
// method serializes on mu, and every returned record is a copy, so tests
// can hammer one fake from many goroutines under -race safely.
type fakeSharedNode struct {
	attrs qumulo.FileAttributes
	data  []byte
}

type fakeSharedBackend struct {
	mu            sync.Mutex
	byPath        map[string]*fakeSharedNode
	byID          map[string]*fakeSharedNode
	exportsByPath map[string]*qumulo.NFSExport
	sharesByName  map[string]*qumulo.SMBShare
	quotas        map[string]int64
	quotaVersions map[string]int64
	nextID        int
	nfsCreates    int
	smbCreates    int
	treeDeleted   []string
	deletedPaths  []string
	deletedTypes  []string
}

var _ SharedExportBackend = (*fakeSharedBackend)(nil)

func newFakeSharedBackend() *fakeSharedBackend {
	return &fakeSharedBackend{
		byPath:        map[string]*fakeSharedNode{},
		byID:          map[string]*fakeSharedNode{},
		exportsByPath: map[string]*qumulo.NFSExport{},
		sharesByName:  map[string]*qumulo.SMBShare{},
		quotas:        map[string]int64{},
		quotaVersions: map[string]int64{},
	}
}

func fakeSharedNotFound(what string) error {
	return &qumulo.APIError{StatusCode: 404, ErrorClass: qumulo.ErrClassRESTNotFound, Description: what + " not found"}
}

func fakeSharedExists(what string) error {
	return &qumulo.APIError{StatusCode: 409, ErrorClass: qumulo.ErrClassFSEntryExists, Description: what + " already exists"}
}

func (f *fakeSharedBackend) newNodeLocked(p, typ string) *fakeSharedNode {
	f.nextID++
	node := &fakeSharedNode{attrs: qumulo.FileAttributes{
		ID:   fmt.Sprintf("file-%d", f.nextID),
		Path: p,
		Name: path.Base(p),
		Type: typ,
		Mode: "0777",
		Size: "0",
	}}
	f.byPath[p] = node
	f.byID[node.attrs.ID] = node
	return node
}

func fakeSharedAttrsCopy(node *fakeSharedNode) *qumulo.FileAttributes {
	attrs := node.attrs
	if attrs.Type == qumulo.FileTypeFile {
		attrs.Size = strconv.Itoa(len(node.data))
	}
	return &attrs
}

func (f *fakeSharedBackend) EnsureDirectory(ctx context.Context, fsPath, mode string) (*qumulo.FileAttributes, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	clean := path.Clean(fsPath)
	if clean == "/" {
		if node, ok := f.byPath["/"]; ok {
			return fakeSharedAttrsCopy(node), nil
		}
		return fakeSharedAttrsCopy(f.newNodeLocked("/", qumulo.FileTypeDirectory)), nil
	}
	current := ""
	var node *fakeSharedNode
	for _, component := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		current += "/" + component
		existing, ok := f.byPath[current]
		if ok {
			if existing.attrs.Type != qumulo.FileTypeDirectory {
				return nil, fmt.Errorf("path %s is not a directory", current)
			}
			node = existing
			continue
		}
		node = f.newNodeLocked(current, qumulo.FileTypeDirectory)
	}
	if mode != "" {
		node.attrs.Mode = mode
	}
	return fakeSharedAttrsCopy(node), nil
}

func (f *fakeSharedBackend) SetDirectoryMode(ctx context.Context, fsPath, mode string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	node, ok := f.byPath[path.Clean(fsPath)]
	if !ok {
		return fakeSharedNotFound("path " + fsPath)
	}
	if node.attrs.Type != qumulo.FileTypeDirectory {
		return fmt.Errorf("path %s is not a directory", fsPath)
	}
	node.attrs.Mode = mode
	return nil
}

func (f *fakeSharedBackend) createFileWithPath(fsPath string) (*qumulo.FileAttributes, error) {
	parent := path.Dir(fsPath)
	name := path.Base(fsPath)
	return f.CreateFile(context.Background(), parent, name)
}

func (f *fakeSharedBackend) ensureDirWithPath(fsPath string) error {
	_, err := f.EnsureDirectory(context.Background(), fsPath, "")
	return err
}

func (f *fakeSharedBackend) CreateDirectory(ctx context.Context, parent, name string) (*qumulo.FileAttributes, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	parentNode, ok := f.byPath[path.Clean(parent)]
	if !ok || parentNode.attrs.Type != qumulo.FileTypeDirectory {
		return nil, fakeSharedNotFound("parent directory " + parent)
	}
	child := path.Join(parent, name)
	if _, exists := f.byPath[child]; exists {
		return nil, fakeSharedExists("directory " + child)
	}
	return fakeSharedAttrsCopy(f.newNodeLocked(child, qumulo.FileTypeDirectory)), nil
}

func (f *fakeSharedBackend) CreateFile(ctx context.Context, parent, name string) (*qumulo.FileAttributes, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	parentNode, ok := f.byPath[path.Clean(parent)]
	if !ok || parentNode.attrs.Type != qumulo.FileTypeDirectory {
		return nil, fakeSharedNotFound("parent directory " + parent)
	}
	child := path.Join(parent, name)
	if _, exists := f.byPath[child]; exists {
		return nil, fakeSharedExists("file " + child)
	}
	return fakeSharedAttrsCopy(f.newNodeLocked(child, qumulo.FileTypeFile)), nil
}

func (f *fakeSharedBackend) FileAttributes(ctx context.Context, ref string) (*qumulo.FileAttributes, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var node *fakeSharedNode
	var ok bool
	if strings.HasPrefix(ref, "/") {
		node, ok = f.byPath[path.Clean(ref)]
	} else {
		node, ok = f.byID[ref]
	}
	if !ok {
		return nil, fakeSharedNotFound("path " + ref)
	}
	return fakeSharedAttrsCopy(node), nil
}

func (f *fakeSharedBackend) WriteFileData(ctx context.Context, id string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	node, ok := f.byID[id]
	if !ok || node.attrs.Type != qumulo.FileTypeFile {
		return fakeSharedNotFound("file id " + id)
	}
	node.data = append([]byte(nil), data...)
	return nil
}

func (f *fakeSharedBackend) ReadFileRange(ctx context.Context, id, _ string, offset, length int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	node, ok := f.byID[id]
	if !ok || node.attrs.Type != qumulo.FileTypeFile {
		return nil, fakeSharedNotFound("file id " + id)
	}
	if offset < 0 || length < 0 {
		return nil, fmt.Errorf("invalid file read range")
	}
	if offset >= int64(len(node.data)) {
		return []byte{}, nil
	}
	end := offset + length
	if end > int64(len(node.data)) {
		end = int64(len(node.data))
	}
	return append([]byte(nil), node.data[offset:end]...), nil
}

func (f *fakeSharedBackend) TreeDelete(ctx context.Context, fileID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	node, ok := f.byID[fileID]
	if !ok {
		return fakeSharedNotFound("file id " + fileID)
	}
	f.treeDeleted = append(f.treeDeleted, fileID)
	f.deletedPaths = append(f.deletedPaths, node.attrs.Path)
	f.deletedTypes = append(f.deletedTypes, node.attrs.Type)
	root := node.attrs.Path
	for p, n := range f.byPath {
		if p == root || strings.HasPrefix(p, root+"/") {
			delete(f.byPath, p)
			delete(f.byID, n.attrs.ID)
			delete(f.quotas, n.attrs.ID)
		}
	}
	return nil
}

func copyNFSExport(e *qumulo.NFSExport) *qumulo.NFSExport {
	if e == nil {
		return nil
	}
	out := *e
	out.Restrictions = nil
	for _, r := range e.Restrictions {
		copied := r
		copied.HostRestrictions = append([]string(nil), r.HostRestrictions...)
		if r.MapToUser != nil {
			v := *r.MapToUser
			copied.MapToUser = &v
		}
		if r.MapToGroup != nil {
			v := *r.MapToGroup
			copied.MapToGroup = &v
		}
		out.Restrictions = append(out.Restrictions, copied)
	}
	return &out
}

func (f *fakeSharedBackend) GetNFSExport(ctx context.Context, ref string) (*qumulo.NFSExport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.exportsByPath {
		if e.ExportPath == ref || e.ID == ref {
			return copyNFSExport(e), nil
		}
	}
	return nil, fakeSharedNotFound("NFS export " + ref)
}

func (f *fakeSharedBackend) CreateNFSExport(ctx context.Context, req qumulo.NFSExportRequest, _ bool) (*qumulo.NFSExport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.exportsByPath[req.ExportPath]; exists {
		return nil, fakeSharedExists("NFS export " + req.ExportPath)
	}
	f.nextID++
	export := &qumulo.NFSExport{
		ID:           fmt.Sprintf("nfs-%d", f.nextID),
		ExportPath:   req.ExportPath,
		FSPath:       req.FSPath,
		Description:  req.Description,
		Restrictions: append([]qumulo.NFSRestriction(nil), req.Restrictions...),
	}
	f.exportsByPath[req.ExportPath] = export
	f.nfsCreates++
	return copyNFSExport(export), nil
}

func (f *fakeSharedBackend) ListNFSExports(ctx context.Context) ([]qumulo.NFSExport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]qumulo.NFSExport, 0, len(f.exportsByPath))
	for _, e := range f.exportsByPath {
		out = append(out, *copyNFSExport(e))
	}
	return out, nil
}

func copySMBShare(s *qumulo.SMBShare) *qumulo.SMBShare {
	if s == nil {
		return nil
	}
	out := *s
	out.Permissions = nil
	for _, p := range s.Permissions {
		copied := p
		copied.Rights = append([]qumulo.SMBRight(nil), p.Rights...)
		out.Permissions = append(out.Permissions, copied)
	}
	out.NetworkPermissions = nil
	for _, p := range s.NetworkPermissions {
		copied := p
		copied.AddressRanges = append([]string(nil), p.AddressRanges...)
		copied.Rights = append([]qumulo.SMBRight(nil), p.Rights...)
		out.NetworkPermissions = append(out.NetworkPermissions, copied)
	}
	return &out
}

func (f *fakeSharedBackend) GetSMBShare(ctx context.Context, ref string) (*qumulo.SMBShare, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.sharesByName {
		if s.ShareName == ref || s.ID == ref {
			return copySMBShare(s), nil
		}
	}
	return nil, fakeSharedNotFound("SMB share " + ref)
}

func (f *fakeSharedBackend) CreateSMBShare(ctx context.Context, req qumulo.SMBShareRequest, _ bool) (*qumulo.SMBShare, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.sharesByName[req.ShareName]; exists {
		return nil, fakeSharedExists("SMB share " + req.ShareName)
	}
	f.nextID++
	share := &qumulo.SMBShare{
		ID:                            fmt.Sprintf("smb-%d", f.nextID),
		ShareName:                     req.ShareName,
		TenantID:                      req.TenantID,
		FSPath:                        req.FSPath,
		Description:                   req.Description,
		Permissions:                   append([]qumulo.SMBSharePermission(nil), req.Permissions...),
		NetworkPermissions:            append([]qumulo.SMBNetworkPermission(nil), req.NetworkPermissions...),
		AccessBasedEnumerationEnabled: req.AccessBasedEnumerationEnabled,
		DefaultFileCreateMode:         req.DefaultFileCreateMode,
		DefaultDirectoryCreateMode:    req.DefaultDirectoryCreateMode,
		BytesPerSector:                req.BytesPerSector,
		RequireEncryption:             req.RequireEncryption,
	}
	f.sharesByName[req.ShareName] = share
	f.smbCreates++
	return copySMBShare(share), nil
}

func (f *fakeSharedBackend) ListSMBShares(ctx context.Context) ([]qumulo.SMBShare, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]qumulo.SMBShare, 0, len(f.sharesByName))
	for _, s := range f.sharesByName {
		out = append(out, *copySMBShare(s))
	}
	return out, nil
}

func (f *fakeSharedBackend) GetQuota(_ context.Context, fileID string) (*qumulo.Quota, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	limit, ok := f.quotas[fileID]
	if !ok {
		return nil, fakeSharedNotFound("quota for " + fileID)
	}
	return &qumulo.Quota{ID: fileID, Limit: limit, ETag: fmt.Sprintf(`"quota-%s-%d"`, fileID, f.quotaVersions[fileID])}, nil
}

// SetQuota is a test-seeding helper (seeding quotas directly); it is not
// part of the SharedExportBackend interface, whose monotonic growth
// operation is EnsureQuotaAtLeast.
func (f *fakeSharedBackend) SetQuota(_ context.Context, fileID string, limit int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.byID[fileID]; !ok {
		return fakeSharedNotFound("file id " + fileID)
	}
	f.quotas[fileID] = limit
	f.quotaVersions[fileID]++
	return nil
}

// EnsureQuotaAtLeast mirrors Connection.EnsureQuotaAtLeast semantics
// atomically under the fake lock (the lock plays the role of the real
// ETag compare-and-swap): the limit grows to at least the requested value
// and never shrinks, regardless of concurrent call order.
func (f *fakeSharedBackend) EnsureQuotaAtLeast(_ context.Context, fileID string, limit int64) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.byID[fileID]; !ok {
		return 0, fakeSharedNotFound("file id " + fileID)
	}
	if current, ok := f.quotas[fileID]; ok && current >= limit {
		return current, nil
	}
	f.quotas[fileID] = limit
	f.quotaVersions[fileID]++
	return limit, nil
}

func (f *fakeSharedBackend) DeleteQuota(_ context.Context, fileID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.quotas[fileID]; !ok {
		return fakeSharedNotFound("quota for " + fileID)
	}
	delete(f.quotas, fileID)
	delete(f.quotaVersions, fileID)
	return nil
}

// Test accessors; each takes the lock so assertions race-free-observe the
// fake exactly as a concurrent provisioner left it.

func (f *fakeSharedBackend) hasPath(p string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.byPath[path.Clean(p)]
	return ok
}

func (f *fakeSharedBackend) modeAtPath(p string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if node, ok := f.byPath[path.Clean(p)]; ok {
		return node.attrs.Mode
	}
	return ""
}

func (f *fakeSharedBackend) idAtPath(p string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if node, ok := f.byPath[path.Clean(p)]; ok {
		return node.attrs.ID
	}
	return ""
}

func (f *fakeSharedBackend) quotaLimit(id string) (int64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	limit, ok := f.quotas[id]
	return limit, ok
}

func (f *fakeSharedBackend) exportCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.exportsByPath)
}

func (f *fakeSharedBackend) shareCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sharesByName)
}

func (f *fakeSharedBackend) nfsCreateCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.nfsCreates
}

func (f *fakeSharedBackend) smbCreateCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.smbCreates
}

func (f *fakeSharedBackend) treeDeletedIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.treeDeleted...)
}

// treeDeletedDirectoryIDs returns only tree-deletes of directories. The
// manager also tree-deletes small internal files (pending markers,
// deletion records); those must not pollute assertions about PV
// subdirectory deletions.
func (f *fakeSharedBackend) treeDeletedDirectoryIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for i, id := range f.treeDeleted {
		if i < len(f.deletedTypes) && f.deletedTypes[i] == qumulo.FileTypeDirectory {
			out = append(out, id)
		}
	}
	return out
}

func sharedTestContainsID(ids []string, id string) bool {
	for _, candidate := range ids {
		if candidate == id {
			return true
		}
	}
	return false
}

// removePath deletes the node at p and any descendants; tests use it to
// simulate a lost or tampered marker file.
func (f *fakeSharedBackend) removePath(p string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	clean := path.Clean(p)
	for candidate, node := range f.byPath {
		if candidate == clean || strings.HasPrefix(candidate, clean+"/") {
			delete(f.byPath, candidate)
			delete(f.byID, node.attrs.ID)
			delete(f.quotas, node.attrs.ID)
		}
	}
}

// vanishPathKeepQuota removes the node at p (and descendants) while
// leaving its quota record behind, simulating a directory deleted by a
// prior attempt that crashed before quota cleanup.
func (f *fakeSharedBackend) vanishPathKeepQuota(p string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	clean := path.Clean(p)
	for candidate, node := range f.byPath {
		if candidate == clean || strings.HasPrefix(candidate, clean+"/") {
			delete(f.byPath, candidate)
			delete(f.byID, node.attrs.ID)
		}
	}
}

func (f *fakeSharedBackend) seedNFSExport(exportPath, fsPath, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exportsByPath[exportPath] = &qumulo.NFSExport{ID: id, ExportPath: exportPath, FSPath: fsPath}
}

func (f *fakeSharedBackend) seedNFSExportFull(export *qumulo.NFSExport) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exportsByPath[export.ExportPath] = copyNFSExport(export)
}

func (f *fakeSharedBackend) seedSMBShare(shareName, fsPath, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sharesByName[shareName] = &qumulo.SMBShare{ID: id, ShareName: shareName, FSPath: fsPath}
}

func (f *fakeSharedBackend) seedSMBShareFull(share *qumulo.SMBShare) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sharesByName[share.ShareName] = copySMBShare(share)
}

func newSharedTestManager(t *testing.T, fake *fakeSharedBackend, proto protocol) *SharedSubdirManager {
	t.Helper()
	return newSharedTestManagerForBackend(t, fake, proto)
}

func newSharedTestManagerForBackend(t *testing.T, backend SharedExportBackend, proto protocol) *SharedSubdirManager {
	t.Helper()
	cfg := SharedSubdirConfig{
		BasePath:        "/shared",
		Protocol:        proto,
		Server:          "qumulo-data.example.com",
		AllowedNetworks: []string{"10.0.0.0/16"},
		DirectoryMode:   "0777",
	}
	if proto == protocolNFS {
		cfg.NFSExportPath = "/shared-nfs"
	} else {
		cfg.SMBShareName = "shared-share"
		cfg.SMBTrustee = qumulo.Identity{AuthID: "1001"}
	}
	mgr, err := NewSharedSubdirManager(backend, cfg)
	if err != nil {
		t.Fatalf("NewSharedSubdirManager: %v", err)
	}
	return mgr
}

func mustProvisionShared(t *testing.T, mgr *SharedSubdirManager, req ProvisionSubdirRequest) SharedSubdirVolume {
	t.Helper()
	vol, err := mgr.ProvisionSubdir(context.Background(), req)
	if err != nil {
		t.Fatalf("ProvisionSubdir(%+v): %v", req, err)
	}
	return vol
}

func TestSharedSubdirProvisionFivePVsSingleNFSExport(t *testing.T) {
	fake := newFakeSharedBackend()
	mgr := newSharedTestManager(t, fake, protocolNFS)
	ctx := context.Background()

	const pvs = 5
	results := make([]SharedSubdirVolume, pvs)
	errs := make([]error, pvs)
	var wg sync.WaitGroup
	for i := 0; i < pvs; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = mgr.ProvisionSubdir(ctx, ProvisionSubdirRequest{
				VolumeName:    fmt.Sprintf("pvc-%d", i),
				CapacityBytes: int64(i+1) << 30,
			})
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("provision pvc-%d: %v", i, err)
		}
	}
	if got := fake.nfsCreateCount(); got != 1 {
		t.Fatalf("NFS export creates = %d, want exactly 1 shared export", got)
	}
	if got := fake.exportCount(); got != 1 {
		t.Fatalf("NFS exports = %d, want 1", got)
	}
	if got := fake.smbCreateCount(); got != 0 {
		t.Fatalf("SMB creates = %d, want 0 in NFS mode", got)
	}

	ids := map[string]struct{}{}
	paths := map[string]struct{}{}
	export := results[0].SharedExportID
	if export == "" {
		t.Fatal("SharedExportID is empty")
	}
	for i, vol := range results {
		wantQuota := int64(i+1) << 30
		if vol.QuotaBytes != wantQuota {
			t.Errorf("pvc-%d QuotaBytes = %d, want %d", i, vol.QuotaBytes, wantQuota)
		}
		if limit, ok := fake.quotaLimit(vol.DirectoryID); !ok || limit != wantQuota {
			t.Errorf("pvc-%d stored quota = %d (present=%t), want %d", i, limit, ok, wantQuota)
		}
		if vol.SharedExportID != export {
			t.Errorf("pvc-%d SharedExportID = %q, want shared %q", i, vol.SharedExportID, export)
		}
		if vol.BasePath != "/shared" || vol.ExportPath != "/shared-nfs" {
			t.Errorf("pvc-%d base/export = %q/%q, want /shared + /shared-nfs", i, vol.BasePath, vol.ExportPath)
		}
		if vol.FullPath != path.Join("/shared", vol.SubdirName) {
			t.Errorf("pvc-%d FullPath = %q, want direct child of /shared", i, vol.FullPath)
		}
		if !fake.hasPath(vol.FullPath) {
			t.Errorf("pvc-%d directory %q missing in backend", i, vol.FullPath)
		}
		if !fake.hasPath(sharedTestMarkerPath(t, vol.BasePath, vol.DirectoryID)) {
			t.Errorf("pvc-%d ownership marker missing outside PV tree", i)
		}
		if fake.hasPath(path.Join(vol.FullPath, sharedSubdirMarkerName)) {
			t.Errorf("pvc-%d ownership marker must not live inside PV tree", i)
		}
		ids[vol.DirectoryID] = struct{}{}
		paths[vol.FullPath] = struct{}{}

		spec, err := mgr.MountSpec(vol)
		if err != nil {
			t.Fatalf("MountSpec(pvc-%d): %v", i, err)
		}
		wantSource := "qumulo-data.example.com:/shared-nfs/" + vol.SubdirName
		if spec.Source != wantSource || spec.ParentSource != "qumulo-data.example.com:/shared-nfs" {
			t.Errorf("pvc-%d mount source = %q (parent %q), want isolated %q", i, spec.Source, spec.ParentSource, wantSource)
		}
		if spec.RelativePath != vol.SubdirName {
			t.Errorf("pvc-%d relative mount path = %q, want %q", i, spec.RelativePath, vol.SubdirName)
		}
	}
	if len(ids) != pvs {
		t.Errorf("distinct directory IDs = %d, want %d isolated subdirectories", len(ids), pvs)
	}
	if len(paths) != pvs {
		t.Errorf("distinct full paths = %d, want %d", len(paths), pvs)
	}
	if !fake.hasPath("/shared") {
		t.Error("shared base directory missing")
	}
}

func TestSharedSubdirProvisionIdempotentRetry(t *testing.T) {
	fake := newFakeSharedBackend()
	mgr := newSharedTestManager(t, fake, protocolNFS)
	ctx := context.Background()

	req := ProvisionSubdirRequest{VolumeName: "pvc-retry", CapacityBytes: 2 << 30}
	first := mustProvisionShared(t, mgr, req)

	again := mustProvisionShared(t, mgr, req)
	if again != first {
		t.Fatalf("idempotent retry changed identity:\nfirst: %+v\nagain: %+v", first, again)
	}
	if got := fake.nfsCreateCount(); got != 1 {
		t.Fatalf("NFS creates after retry = %d, want 1", got)
	}

	// A retry asking for more capacity grows the same subdirectory's quota.
	bigger := req
	bigger.CapacityBytes = 4 << 30
	grown := mustProvisionShared(t, mgr, bigger)
	if grown.DirectoryID != first.DirectoryID || grown.FullPath != first.FullPath {
		t.Fatalf("larger retry created a new subdirectory: %+v vs %+v", grown, first)
	}
	if grown.QuotaBytes != 4<<30 {
		t.Fatalf("grown retry quota = %d, want %d", grown.QuotaBytes, int64(4<<30))
	}

	// A retry asking for less never shrinks the committed quota.
	smaller := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-retry", CapacityBytes: 1 << 30})
	if smaller.QuotaBytes != 4<<30 {
		t.Fatalf("smaller retry quota = %d, want unchanged %d", smaller.QuotaBytes, int64(4<<30))
	}
	if limit, _ := fake.quotaLimit(first.DirectoryID); limit != 4<<30 {
		t.Fatalf("stored quota after retries = %d, want %d", limit, int64(4<<30))
	}

	// Concurrent same-name provisions converge on one subdirectory.
	var wg sync.WaitGroup
	concurrent := make([]SharedSubdirVolume, 4)
	cerrs := make([]error, 4)
	for i := range concurrent {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			concurrent[i], cerrs[i] = mgr.ProvisionSubdir(ctx, ProvisionSubdirRequest{
				VolumeName: "pvc-race", CapacityBytes: 1 << 30,
			})
		}(i)
	}
	wg.Wait()
	for i, err := range cerrs {
		if err != nil {
			t.Fatalf("concurrent provision %d: %v", i, err)
		}
		if concurrent[i].DirectoryID != concurrent[0].DirectoryID || concurrent[i].FullPath != concurrent[0].FullPath {
			t.Fatalf("concurrent provision %d diverged: %+v vs %+v", i, concurrent[i], concurrent[0])
		}
	}
	if got := fake.exportCount(); got != 1 {
		t.Fatalf("exports after concurrent provisions = %d, want 1", got)
	}
}

func TestSharedSubdirSMBSharedShare(t *testing.T) {
	fake := newFakeSharedBackend()
	mgr := newSharedTestManager(t, fake, protocolSMB)

	a := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-smb-a", CapacityBytes: 1 << 30})
	b := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-smb-b", CapacityBytes: 2 << 30})

	if got := fake.smbCreateCount(); got != 1 {
		t.Fatalf("SMB share creates = %d, want exactly 1 shared share", got)
	}
	if got := fake.nfsCreateCount(); got != 0 {
		t.Fatalf("NFS creates = %d, want 0 in SMB mode", got)
	}
	if a.SharedExportID != b.SharedExportID || a.SharedExportID == "" {
		t.Fatalf("SMB volumes do not share one export ID: %q vs %q", a.SharedExportID, b.SharedExportID)
	}
	for _, vol := range []SharedSubdirVolume{a, b} {
		if vol.ShareName != "shared-share" || vol.ExportPath != "" {
			t.Errorf("SMB volume share/export = %q/%q, want shared-share + empty", vol.ShareName, vol.ExportPath)
		}
		spec, err := MountSpec(vol)
		if err != nil {
			t.Fatalf("MountSpec(%+v): %v", vol, err)
		}
		wantSource := "//qumulo-data.example.com/shared-share/" + vol.SubdirName
		if spec.Source != wantSource || spec.ParentSource != "//qumulo-data.example.com/shared-share" {
			t.Errorf("SMB mount source = %q (parent %q), want isolated %q", spec.Source, spec.ParentSource, wantSource)
		}
		if spec.RelativePath != vol.SubdirName {
			t.Errorf("SMB relative path = %q, want %q", spec.RelativePath, vol.SubdirName)
		}
	}

	// Deleting one SMB PV leaves the shared share in place.
	if err := mgr.DeleteSubdir(context.Background(), b, true); err != nil {
		t.Fatalf("DeleteSubdir SMB: %v", err)
	}
	if got := fake.shareCount(); got != 1 {
		t.Fatalf("shares after delete = %d, want the shared share preserved", got)
	}
	if fake.hasPath(b.FullPath) {
		t.Fatal("deleted SMB subdirectory still exists")
	}
	if !fake.hasPath(a.FullPath) {
		t.Fatal("sibling SMB subdirectory was deleted with its neighbor")
	}
}

func TestSharedSubdirExpandQuotaAndIDMismatch(t *testing.T) {
	fake := newFakeSharedBackend()
	mgr := newSharedTestManager(t, fake, protocolNFS)
	ctx := context.Background()

	a := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-expand-a", CapacityBytes: 1 << 30})
	b := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-expand-b", CapacityBytes: 1 << 30})

	got, err := mgr.ExpandSubdir(ctx, a.FullPath, a.DirectoryID, 3<<30)
	if err != nil {
		t.Fatalf("ExpandSubdir: %v", err)
	}
	if got != 3<<30 {
		t.Fatalf("ExpandSubdir returned %d, want %d", got, int64(3<<30))
	}
	if limit, _ := fake.quotaLimit(a.DirectoryID); limit != 3<<30 {
		t.Fatalf("expanded quota = %d, want %d", limit, int64(3<<30))
	}
	if limit, _ := fake.quotaLimit(b.DirectoryID); limit != 1<<30 {
		t.Fatalf("sibling quota changed by expand: %d, want %d", limit, int64(1<<30))
	}

	// Expansion never shrinks.
	got, err = mgr.ExpandSubdir(ctx, a.FullPath, a.DirectoryID, 2<<30)
	if err != nil {
		t.Fatalf("ExpandSubdir shrink attempt: %v", err)
	}
	if got != 3<<30 {
		t.Fatalf("shrink attempt returned %d, want unchanged %d", got, int64(3<<30))
	}

	// Directory-ID mismatches are refused and change nothing.
	for name, id := range map[string]string{
		"unknown ID":   "file-999999",
		"sibling's ID": b.DirectoryID,
		"malformed ID": "../a",
		"empty ID":     "",
	} {
		if _, err := mgr.ExpandSubdir(ctx, a.FullPath, id, 9<<30); err == nil {
			t.Errorf("ExpandSubdir with %s (%q) succeeded, want refusal", name, id)
		}
	}
	if limit, _ := fake.quotaLimit(a.DirectoryID); limit != 3<<30 {
		t.Fatalf("quota after refused expands = %d, want unchanged %d", limit, int64(3<<30))
	}
	if limit, _ := fake.quotaLimit(b.DirectoryID); limit != 1<<30 {
		t.Fatalf("sibling quota after refused expands = %d, want %d", limit, int64(1<<30))
	}

	// The shared base itself can never be expanded through this API.
	if _, err := mgr.ExpandSubdir(ctx, "/shared", fake.idAtPath("/shared"), 5<<30); err == nil {
		t.Fatal("ExpandSubdir on the shared base succeeded, want refusal")
	}
	if _, ok := fake.quotaLimit(fake.idAtPath("/shared")); ok {
		t.Fatal("shared base directory gained a quota from ExpandSubdir")
	}

	// A missing subdirectory cannot be expanded.
	if _, err := mgr.ExpandSubdir(ctx, "/shared/pvc-missing", "file-424242", 5<<30); err == nil {
		t.Fatal("ExpandSubdir on missing subdirectory succeeded, want refusal")
	}
}

func TestSharedSubdirDeletePreservesSiblingsAndSharedExport(t *testing.T) {
	fake := newFakeSharedBackend()
	mgr := newSharedTestManager(t, fake, protocolNFS)
	ctx := context.Background()

	keepA := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-keep-a", CapacityBytes: 1 << 30})
	victim := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-victim", CapacityBytes: 2 << 30})
	keepB := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-keep-b", CapacityBytes: 3 << 30})

	if err := mgr.DeleteSubdir(ctx, victim, true); err != nil {
		t.Fatalf("DeleteSubdir: %v", err)
	}
	if fake.hasPath(victim.FullPath) {
		t.Fatal("victim subdirectory still exists after delete")
	}
	if _, ok := fake.quotaLimit(victim.DirectoryID); ok {
		t.Fatal("victim quota still exists after delete")
	}
	for _, keep := range []SharedSubdirVolume{keepA, keepB} {
		if !fake.hasPath(keep.FullPath) {
			t.Errorf("sibling %q was deleted with the victim", keep.FullPath)
		}
		if limit, ok := fake.quotaLimit(keep.DirectoryID); !ok || limit != keep.QuotaBytes {
			t.Errorf("sibling %q quota = %d (present=%t), want preserved %d", keep.FullPath, limit, ok, keep.QuotaBytes)
		}
	}
	if got := fake.exportCount(); got != 1 {
		t.Fatalf("shared exports after delete = %d, want the parent export preserved", got)
	}
	if !fake.hasPath("/shared") {
		t.Fatal("shared base directory was deleted")
	}
	deleted := fake.treeDeletedDirectoryIDs()
	if len(deleted) != 1 || deleted[0] != victim.DirectoryID {
		t.Fatalf("tree-deleted directory IDs = %v, want exactly the victim %q", deleted, victim.DirectoryID)
	}

	// Deleting again is an idempotent no-op (no second tree-delete).
	if err := mgr.DeleteSubdir(ctx, victim, true); err != nil {
		t.Fatalf("second DeleteSubdir: %v", err)
	}
	if got := fake.treeDeletedDirectoryIDs(); len(got) != 1 {
		t.Fatalf("tree-deleted directory IDs after idempotent retry = %v, want still just the victim", got)
	}

	// deleteData=false removes only the quota; the data stays.
	if err := mgr.DeleteSubdir(ctx, keepA, false); err != nil {
		t.Fatalf("DeleteSubdir(deleteData=false): %v", err)
	}
	if !fake.hasPath(keepA.FullPath) {
		t.Fatal("deleteData=false removed the subdirectory data")
	}
	if _, ok := fake.quotaLimit(keepA.DirectoryID); ok {
		t.Fatal("deleteData=false left the quota behind")
	}
	if got := fake.treeDeletedDirectoryIDs(); len(got) != 1 {
		t.Fatalf("directory tree-deletes after deleteData=false = %v, want unchanged", got)
	}

	// A forged directory ID refuses the whole deletion.
	forged := keepB
	forged.DirectoryID = "file-999999"
	if err := mgr.DeleteSubdir(ctx, forged, true); err == nil {
		t.Fatal("DeleteSubdir with forged directory ID succeeded, want refusal")
	}
	if !fake.hasPath(keepB.FullPath) {
		t.Fatal("forged delete removed the real subdirectory")
	}
	if _, ok := fake.quotaLimit(keepB.DirectoryID); !ok {
		t.Fatal("forged delete removed the real quota")
	}
	if got := fake.treeDeletedDirectoryIDs(); len(got) != 1 {
		t.Fatalf("directory tree-deletes after forged delete = %v, want unchanged", got)
	}
}

func TestSharedSubdirPathTraversalRefused(t *testing.T) {
	fake := newFakeSharedBackend()
	mgr := newSharedTestManager(t, fake, protocolNFS)
	ctx := context.Background()

	bad := []string{
		"../evil", "../../evil", "/absolute/path", "a/b", "a/../b",
		"..", ".", "a\\b", ".hidden", ".csi-restore-secret",
		"trailing.", "trailing ", "with\nnewline", "with\ttab", "nul\x00byte",
	}
	for _, name := range bad {
		_, err := mgr.ProvisionSubdir(ctx, ProvisionSubdirRequest{
			VolumeName: "pvc-evil", SubdirName: name, CapacityBytes: 1 << 30,
		})
		if err == nil {
			t.Errorf("ProvisionSubdir with subdir name %q succeeded, want traversal refusal", name)
		}
	}
	// Neither a volume name nor a subdirectory name at all.
	if _, err := mgr.ProvisionSubdir(ctx, ProvisionSubdirRequest{CapacityBytes: 1 << 30}); err == nil {
		t.Error("ProvisionSubdir with no name succeeded, want refusal")
	}
	// Negative capacity.
	if _, err := mgr.ProvisionSubdir(ctx, ProvisionSubdirRequest{VolumeName: "pvc-neg", CapacityBytes: -1}); err == nil {
		t.Error("ProvisionSubdir with negative capacity succeeded, want refusal")
	}

	// Validation precedes every cluster mutation: nothing was created.
	if got := fake.exportCount(); got != 0 {
		t.Fatalf("exports after traversal attempts = %d, want 0 (validate before mutating)", got)
	}
	if got := fake.nfsCreateCount(); got != 0 {
		t.Fatalf("NFS creates after traversal attempts = %d, want 0", got)
	}
	if fake.hasPath("/shared") || fake.hasPath("/evil") {
		t.Fatal("traversal attempts created directories outside (or at) the base")
	}

	// A hostile *volume* name is sanitized by derivation: it can only ever
	// become one safe component under the base.
	vol, err := mgr.ProvisionSubdir(ctx, ProvisionSubdirRequest{
		VolumeName: "../../etc/passwd", CapacityBytes: 1 << 30,
	})
	if err != nil {
		t.Fatalf("ProvisionSubdir with hostile volume name: %v", err)
	}
	if strings.Contains(vol.SubdirName, "/") || strings.HasPrefix(vol.FullPath, "/etc") {
		t.Fatalf("derived subdirectory escaped the base: %+v", vol)
	}
	if path.Dir(vol.FullPath) != "/shared" {
		t.Fatalf("derived subdirectory %q is not a direct child of the base", vol.FullPath)
	}
}

func TestSharedSubdirUnownedDirectoryRefused(t *testing.T) {
	fake := newFakeSharedBackend()
	mgr := newSharedTestManager(t, fake, protocolNFS)
	ctx := context.Background()

	// A directory the driver never stamped: foreign data that must be
	// left completely alone by provision, expand and delete alike.
	foreignAttrs, err := fake.EnsureDirectory(ctx, "/shared/foreign-pv", "")
	if err != nil {
		t.Fatalf("seed foreign directory: %v", err)
	}
	if err := fake.SetQuota(ctx, foreignAttrs.ID, 7<<30); err != nil {
		t.Fatalf("seed foreign quota: %v", err)
	}

	if _, err := mgr.ProvisionSubdir(ctx, ProvisionSubdirRequest{
		VolumeName: "foreign", SubdirName: "foreign-pv", CapacityBytes: 1 << 30,
	}); err == nil {
		t.Fatal("ProvisionSubdir adopted an unowned directory, want refusal")
	} else if !errors.Is(err, errSharedSubdirUnowned) {
		t.Fatalf("unowned provision error = %v, want errSharedSubdirUnowned", err)
	}
	if limit, _ := fake.quotaLimit(foreignAttrs.ID); limit != 7<<30 {
		t.Fatalf("foreign quota after refused provision = %d, want untouched %d", limit, int64(7<<30))
	}

	foreign := SharedSubdirVolume{
		Protocol:       protocolNFS,
		VolumeName:     "foreign",
		BasePath:       "/shared",
		ExportPath:     "/shared-nfs",
		SubdirName:     "foreign-pv",
		FullPath:       "/shared/foreign-pv",
		DirectoryID:    foreignAttrs.ID,
		SharedExportID: "nfs-foreign",
		QuotaBytes:     7 << 30,
	}
	if err := mgr.DeleteSubdir(ctx, foreign, true); err == nil {
		t.Fatal("DeleteSubdir removed an unowned directory, want refusal")
	}
	if _, err := mgr.ExpandSubdir(ctx, foreign.FullPath, foreignAttrs.ID, 9<<30); err == nil {
		t.Fatal("ExpandSubdir expanded an unowned directory, want refusal")
	}
	if !fake.hasPath("/shared/foreign-pv") {
		t.Fatal("unowned directory was deleted")
	}
	if limit, _ := fake.quotaLimit(foreignAttrs.ID); limit != 7<<30 {
		t.Fatalf("unowned quota changed: %d, want untouched %d", limit, int64(7<<30))
	}
	if got := fake.treeDeletedDirectoryIDs(); len(got) != 0 {
		t.Fatalf("directory tree-deletes against unowned directory = %v, want none", got)
	}

	// A real volume whose marker is lost becomes unowned and refuses
	// deletion rather than guessing from the path.
	vol := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-lost-marker", CapacityBytes: 1 << 30})
	fake.removePath(sharedTestMarkerPath(t, vol.BasePath, vol.DirectoryID))
	if err := mgr.DeleteSubdir(ctx, vol, true); err == nil {
		t.Fatal("DeleteSubdir with lost marker succeeded, want refusal")
	}
	if !fake.hasPath(vol.FullPath) {
		t.Fatal("directory with lost marker was deleted")
	}
	if _, ok := fake.quotaLimit(vol.DirectoryID); !ok {
		t.Fatal("quota of markerless directory was deleted")
	}

	// A forged shared-export identity is likewise a hard refusal.
	intact := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-intact", CapacityBytes: 1 << 30})
	forged := intact
	forged.SharedExportID = "nfs-forged"
	if err := mgr.DeleteSubdir(ctx, forged, true); err == nil {
		t.Fatal("DeleteSubdir with forged shared export ID succeeded, want refusal")
	}
	if !fake.hasPath(intact.FullPath) {
		t.Fatal("forged delete removed the intact subdirectory")
	}

	// Pointing a volume at the shared base itself is refused outright:
	// DeleteSubdir must never aim at the parent.
	atBase := intact
	atBase.FullPath = "/shared"
	if err := mgr.DeleteSubdir(ctx, atBase, true); err == nil {
		t.Fatal("DeleteSubdir aimed at the shared base succeeded, want refusal")
	}
	if !fake.hasPath("/shared") {
		t.Fatal("shared base directory was deleted")
	}
}

func TestSharedEnsureExportRetargetRefused(t *testing.T) {
	fake := newFakeSharedBackend()
	fake.seedNFSExport("/shared-nfs", "/somewhere-else", "nfs-seed")
	fake.seedSMBShare("shared-share", "/elsewhere", "smb-seed")
	mgr := newSharedTestManager(t, fake, protocolNFS)
	ctx := context.Background()

	if _, err := mgr.EnsureSharedExport(ctx, protocolNFS, "/shared", SharedExportOptions{}); err == nil {
		t.Fatal("EnsureSharedExport adopted an NFS export targeting another path, want refusal")
	} else if !errors.Is(err, errVolumeConflict) {
		t.Fatalf("retarget refusal error = %v, want errVolumeConflict", err)
	}
	if _, err := mgr.EnsureSharedExport(ctx, protocolSMB, "/shared", SharedExportOptions{}); err == nil {
		t.Fatal("EnsureSharedExport adopted an SMB share targeting another path, want refusal")
	}

	// Idempotent direct ensures return one and the same export.
	fresh := newFakeSharedBackend()
	mgr2 := newSharedTestManager(t, fresh, protocolNFS)
	first, err := mgr2.EnsureSharedExport(ctx, protocolNFS, "/shared", SharedExportOptions{})
	if err != nil {
		t.Fatalf("EnsureSharedExport: %v", err)
	}
	second, err := mgr2.EnsureSharedExport(ctx, protocolNFS, "/shared", SharedExportOptions{})
	if err != nil {
		t.Fatalf("EnsureSharedExport retry: %v", err)
	}
	if first.ID == "" || first.ID != second.ID {
		t.Fatalf("shared export IDs differ across ensures: %q vs %q", first.ID, second.ID)
	}
	if first.SharedExportID() != first.ID {
		t.Fatalf("SharedExportID() = %q, want %q", first.SharedExportID(), first.ID)
	}
	if got := fresh.nfsCreateCount(); got != 1 {
		t.Fatalf("creates across repeated ensures = %d, want 1", got)
	}
	if first.ExportPath != "/shared-nfs" || first.BasePath != "/shared" {
		t.Fatalf("shared export = %+v, want /shared-nfs over /shared", first)
	}

	// Unsafe base paths and protocols fail before touching the backend.
	for _, tc := range []struct {
		proto protocol
		base  string
	}{
		{protocolNFS, "/relative/path"},
		{protocolNFS, "/"},
		{protocolNFS, "/shared/../escape"},
		{protocolNFS, ""},
		{"iscsi", "/shared"},
	} {
		if _, err := mgr2.EnsureSharedExport(ctx, tc.proto, tc.base, SharedExportOptions{}); err == nil {
			t.Errorf("EnsureSharedExport(%q, %q) succeeded, want refusal", tc.proto, tc.base)
		}
	}
}

func TestSharedMountSpecValidation(t *testing.T) {
	nfs := SharedSubdirVolume{
		Protocol: protocolNFS, BasePath: "/shared", ExportPath: "/shared-nfs",
		SubdirName: "pvc-a", FullPath: "/shared/pvc-a", DirectoryID: "file-1",
		SharedExportID: "nfs-1", QuotaBytes: 1 << 30,
	}
	spec, err := MountSpec(nfs)
	if err != nil {
		t.Fatalf("MountSpec without server: %v", err)
	}
	if spec.Source != "/shared-nfs/pvc-a" || spec.ParentSource != "/shared-nfs" || spec.RelativePath != "pvc-a" {
		t.Fatalf("serverless NFS spec = %+v, want bare export path + subdir", spec)
	}

	withServer := nfs
	withServer.Server = "2001:db8::1"
	spec, err = MountSpec(withServer)
	if err != nil {
		t.Fatalf("MountSpec with IPv6 server: %v", err)
	}
	if spec.Source != "[2001:db8::1]:/shared-nfs/pvc-a" {
		t.Fatalf("IPv6 NFS source = %q, want bracketed server", spec.Source)
	}

	smb := SharedSubdirVolume{
		Protocol: protocolSMB, BasePath: "/shared", ShareName: "shared-share",
		Server: "data.example.com", SubdirName: "pvc-a", FullPath: "/shared/pvc-a",
		DirectoryID: "file-1", SharedExportID: "smb-1",
	}
	spec, err = MountSpec(smb)
	if err != nil {
		t.Fatalf("MountSpec SMB: %v", err)
	}
	if spec.Source != "//data.example.com/shared-share/pvc-a" {
		t.Fatalf("SMB source = %q, want UNC of shared share", spec.Source)
	}

	bad := []SharedSubdirVolume{
		// Escaping full path.
		{Protocol: protocolNFS, BasePath: "/shared", ExportPath: "/x", SubdirName: "evil", FullPath: "/shared/../evil", DirectoryID: "file-1"},
		// Traversal subdir name.
		{Protocol: protocolNFS, BasePath: "/shared", ExportPath: "/x", SubdirName: "../evil", FullPath: "/evil", DirectoryID: "file-1"},
		{Protocol: protocolNFS, BasePath: "/shared", ExportPath: "/x", SubdirName: "a/b", FullPath: "/shared/a/b", DirectoryID: "file-1"},
		// Missing export path / share name.
		{Protocol: protocolNFS, BasePath: "/shared", SubdirName: "pvc-a", FullPath: "/shared/pvc-a", DirectoryID: "file-1"},
		{Protocol: protocolSMB, BasePath: "/shared", SubdirName: "pvc-a", FullPath: "/shared/pvc-a", DirectoryID: "file-1"},
		// Unknown protocol.
		{Protocol: "iscsi", BasePath: "/shared", ExportPath: "/x", SubdirName: "pvc-a", FullPath: "/shared/pvc-a", DirectoryID: "file-1"},
		// Root base.
		{Protocol: protocolNFS, BasePath: "/", ExportPath: "/x", SubdirName: "pvc-a", FullPath: "/pvc-a", DirectoryID: "file-1"},
	}
	for i, vol := range bad {
		if _, err := MountSpec(vol); err == nil {
			t.Errorf("MountSpec bad volume %d (%+v) succeeded, want refusal", i, vol)
		}
	}
}

func TestSharedSubdirManagerConstructionAndAdapter(t *testing.T) {
	if _, err := NewSharedSubdirManager(nil, SharedSubdirConfig{BasePath: "/shared"}); err == nil {
		t.Fatal("NewSharedSubdirManager accepted a nil backend")
	}
	fake := newFakeSharedBackend()
	for _, cfg := range []SharedSubdirConfig{
		{BasePath: "relative"},
		{BasePath: "/"},
		{BasePath: "/shared", Protocol: "iscsi"},
		{BasePath: "/shared", DirectoryMode: "9999"},
		{BasePath: "/shared/.csi-restore-x"},
	} {
		if _, err := NewSharedSubdirManager(fake, cfg); err == nil {
			t.Errorf("NewSharedSubdirManager(%+v) succeeded, want validation failure", cfg)
		}
	}

	// The connection adapter must exist and satisfy the narrow interface
	// (its methods are exercised against live clusters, not here).
	if backend := SharedExportBackendForConnection(nil); backend == nil {
		t.Fatal("SharedExportBackendForConnection returned nil")
	}
	if _, err := NewSharedSubdirManagerForConnection(nil, SharedSubdirConfig{BasePath: "/shared"}); err == nil {
		t.Fatal("NewSharedSubdirManagerForConnection accepted a nil connection")
	}

	// A manager with no base anywhere refuses provisioning cleanly.
	mgr, err := NewSharedSubdirManager(fake, SharedSubdirConfig{AllowedNetworks: []string{"10.0.0.0/16"}})
	if err != nil {
		t.Fatalf("NewSharedSubdirManager without base: %v", err)
	}
	if _, err := mgr.ProvisionSubdir(context.Background(), ProvisionSubdirRequest{VolumeName: "pvc-x"}); err == nil {
		t.Fatal("ProvisionSubdir without any base path succeeded, want refusal")
	}
}

// --- Two-phase provisioning (P0 #1) ---------------------------------------

func sharedTestMarkerPath(t *testing.T, basePath, directoryID string) string {
	t.Helper()
	markerPath, err := sharedSubdirMarkerPath(basePath, directoryID)
	if err != nil {
		t.Fatalf("sharedSubdirMarkerPath: %v", err)
	}
	return markerPath
}

func seedSharedMarkerJSON(t *testing.T, fake *fakeSharedBackend, markerPath string, marker sharedSubdirMarker) {
	t.Helper()
	ctx := context.Background()
	parent := path.Dir(markerPath)
	if err := fake.ensureDirWithPath(parent); err != nil {
		t.Fatalf("seed marker directory %s: %v", parent, err)
	}
	attrs, err := fake.CreateFile(ctx, parent, path.Base(markerPath))
	if err != nil {
		t.Fatalf("seed marker file %s: %v", markerPath, err)
	}
	raw, err := json.Marshal(marker)
	if err != nil {
		t.Fatalf("marshal seeded marker: %v", err)
	}
	if err := fake.WriteFileData(ctx, attrs.ID, raw); err != nil {
		t.Fatalf("write seeded marker %s: %v", markerPath, err)
	}
}

// TestSharedSubdirPendingMarkerNeverAdopted proves a directory carrying
// only a pending marker (crashed or in-flight provisioner) is refused —
// never adopted, expanded or deleted — while a legacy pre-two-phase
// published marker (no state field) still verifies as published.
func TestSharedSubdirPendingMarkerNeverAdoptedAndLegacyAccepted(t *testing.T) {
	fake := newFakeSharedBackend()
	mgr := newSharedTestManager(t, fake, protocolNFS)
	ctx := context.Background()

	shared, err := mgr.EnsureSharedExport(ctx, protocolNFS, "/shared", SharedExportOptions{})
	if err != nil {
		t.Fatalf("EnsureSharedExport: %v", err)
	}

	// Pending-only directory: refuses provision/expand/delete, untouched.
	pendingAttrs, err := fake.EnsureDirectory(ctx, "/shared/pvc-pending", "")
	if err != nil {
		t.Fatalf("seed pending directory: %v", err)
	}
	seedSharedMarkerJSON(t, fake, sharedTestMarkerPath(t, "/shared", pendingAttrs.ID)+".pending", sharedSubdirMarker{
		Version:        sharedSubdirMarkerVersion,
		State:          sharedMarkerStatePending,
		OwnerToken:     "crashed-attempt-token",
		VolumeName:     "pvc-pending",
		SubdirName:     "pvc-pending",
		BasePath:       "/shared",
		FullPath:       "/shared/pvc-pending",
		DirectoryID:    pendingAttrs.ID,
		Protocol:       string(protocolNFS),
		SharedExportID: shared.ID,
		QuotaBytes:     1 << 30,
	})
	if _, err := mgr.ProvisionSubdir(ctx, ProvisionSubdirRequest{VolumeName: "pvc-pending", SubdirName: "pvc-pending", CapacityBytes: 1 << 30}); err == nil {
		t.Fatal("ProvisionSubdir adopted a pending-only directory, want refusal")
	} else if !errors.Is(err, errSharedSubdirUnowned) {
		t.Fatalf("pending provision error = %v, want errSharedSubdirUnowned", err)
	}
	if _, err := mgr.ExpandSubdir(ctx, "/shared/pvc-pending", pendingAttrs.ID, 2<<30); err == nil {
		t.Fatal("ExpandSubdir expanded a pending-only directory, want refusal")
	}
	pendingVol := SharedSubdirVolume{
		Protocol: protocolNFS, VolumeName: "pvc-pending", BasePath: "/shared",
		ExportPath: "/shared-nfs", SubdirName: "pvc-pending", FullPath: "/shared/pvc-pending",
		DirectoryID: pendingAttrs.ID, SharedExportID: shared.ID, QuotaBytes: 1 << 30,
	}
	if err := mgr.DeleteSubdir(ctx, pendingVol, true); err == nil {
		t.Fatal("DeleteSubdir deleted a pending-only directory, want refusal")
	}
	if !fake.hasPath("/shared/pvc-pending") {
		t.Fatal("pending-only directory was removed")
	}
	if _, ok := fake.quotaLimit(pendingAttrs.ID); ok {
		t.Fatal("pending-only directory gained a quota")
	}
	if sharedTestContainsID(fake.treeDeletedDirectoryIDs(), pendingAttrs.ID) {
		t.Fatal("pending-only directory was tree-deleted")
	}

	// Legacy marker with no state field: treated as published.
	legacyAttrs, err := fake.EnsureDirectory(ctx, "/shared/pvc-legacy", "")
	if err != nil {
		t.Fatalf("seed legacy directory: %v", err)
	}
	seedSharedMarkerJSON(t, fake, sharedTestMarkerPath(t, "/shared", legacyAttrs.ID), sharedSubdirMarker{
		Version:        sharedSubdirMarkerVersion,
		VolumeName:     "pvc-legacy",
		SubdirName:     "pvc-legacy",
		BasePath:       "/shared",
		FullPath:       "/shared/pvc-legacy",
		DirectoryID:    legacyAttrs.ID,
		Protocol:       string(protocolNFS),
		SharedExportID: shared.ID,
		QuotaBytes:     1 << 30,
	})
	got, err := mgr.ExpandSubdir(ctx, "/shared/pvc-legacy", legacyAttrs.ID, 2<<30)
	if err != nil {
		t.Fatalf("ExpandSubdir on legacy-marked directory: %v", err)
	}
	if got != 2<<30 {
		t.Fatalf("legacy expand returned %d, want %d", got, int64(2<<30))
	}
}

// ambiguousPublishBackend commits the canonical published-marker write and
// then reports failure, simulating a response lost after Core committed.
type ambiguousPublishBackend struct {
	*fakeSharedBackend
	fired bool
}

func (b *ambiguousPublishBackend) WriteFileData(ctx context.Context, id string, data []byte) error {
	if err := b.fakeSharedBackend.WriteFileData(ctx, id, data); err != nil {
		return err
	}
	if b.fired {
		return nil
	}
	attrs, err := b.fakeSharedBackend.FileAttributes(ctx, id)
	if err == nil && attrs != nil && strings.HasPrefix(attrs.Path, "/shared/"+sharedSubdirMetadataDirName+"/") && strings.HasSuffix(attrs.Path, sharedSubdirMarkerSuffix) {
		b.fired = true
		return fmt.Errorf("ambiguous publish: write committed but response lost (injected)")
	}
	return nil
}

// TestSharedSubdirAmbiguousPublishNeverTreeDeletesLivePV is the P0 #1
// regression test: publication commits but its response is lost, the
// original provisioner errors and would historically tree-delete the
// directory as "unclaimed", while a concurrent retry adopts it and a
// workload writes live data. The rollback must observe the published
// marker and abort — the live directory (and its data) survives.
func TestSharedSubdirAmbiguousPublishNeverTreeDeletesLivePV(t *testing.T) {
	fake := newFakeSharedBackend()
	backend := &ambiguousPublishBackend{fakeSharedBackend: fake}
	mgr := newSharedTestManagerForBackend(t, backend, protocolNFS)
	ctx := context.Background()

	req := ProvisionSubdirRequest{VolumeName: "pvc-ambig", CapacityBytes: 1 << 30}
	if _, err := mgr.ProvisionSubdir(ctx, req); err == nil {
		t.Fatal("first ProvisionSubdir succeeded, want the injected ambiguous-publish error")
	}
	if !backend.fired {
		t.Fatal("ambiguous publish hook never fired; test setup is broken")
	}
	dirID := fake.idAtPath(path.Join("/shared", volumeResourceName("pvc-ambig")))
	if dirID == "" {
		t.Fatal("directory vanished after ambiguous publish; rollback tree-deleted a published PV")
	}
	if sharedTestContainsID(fake.treeDeletedDirectoryIDs(), dirID) {
		t.Fatalf("rollback tree-deleted %q despite its publication having landed", dirID)
	}

	// Concurrent retry adopts the published directory (same identity).
	vol := mustProvisionShared(t, mgr, req)
	if vol.DirectoryID != dirID {
		t.Fatalf("retry adopted directory %q, want the originally published %q", vol.DirectoryID, dirID)
	}

	// Workload writes live data into the adopted PV.
	dataAttrs, err := fake.CreateFile(ctx, vol.FullPath, "data.txt")
	if err != nil {
		t.Fatalf("create workload data file: %v", err)
	}
	if err := fake.WriteFileData(ctx, dataAttrs.ID, []byte("live pv data")); err != nil {
		t.Fatalf("write workload data: %v", err)
	}

	// Live PV data is never tree-deleted: directory and file intact, and
	// the directory ID appears in no directory tree-delete.
	if !fake.hasPath(vol.FullPath) {
		t.Fatal("live PV directory was tree-deleted after ambiguous publish")
	}
	if !fake.hasPath(path.Join(vol.FullPath, "data.txt")) {
		t.Fatal("live PV data file was tree-deleted after ambiguous publish")
	}
	if sharedTestContainsID(fake.treeDeletedDirectoryIDs(), dirID) {
		t.Fatal("live PV directory ID was tree-deleted after ambiguous publish")
	}
	if limit, ok := fake.quotaLimit(dirID); !ok || limit != 1<<30 {
		t.Fatalf("adopted PV quota = %d (present=%t), want %d", limit, ok, int64(1<<30))
	}
}

// failingCanonicalCreateBackend fails creation of the canonical published
// marker without committing anything: publication genuinely did not land.
type failingCanonicalCreateBackend struct {
	*fakeSharedBackend
	dirID   string
	dirPath string
}

func (b *failingCanonicalCreateBackend) CreateDirectory(ctx context.Context, parent, name string) (*qumulo.FileAttributes, error) {
	attrs, err := b.fakeSharedBackend.CreateDirectory(ctx, parent, name)
	if err == nil && attrs != nil {
		b.dirID = attrs.ID
		b.dirPath = path.Join(parent, name)
	}
	return attrs, err
}

func (b *failingCanonicalCreateBackend) CreateFile(ctx context.Context, parent, name string) (*qumulo.FileAttributes, error) {
	if strings.HasPrefix(parent, "/shared/"+sharedSubdirMetadataDirName) && strings.HasSuffix(name, sharedSubdirMarkerSuffix) {
		return nil, fmt.Errorf("canonical marker create failed before commit (injected)")
	}
	return b.fakeSharedBackend.CreateFile(ctx, parent, name)
}

// TestSharedSubdirRollbackDeletesTrulyUnpublishedDirectory proves the
// rollback still cleans up when publication genuinely never landed: the
// unpublished directory is tree-deleted by ID and a fresh retry succeeds.
func TestSharedSubdirRollbackDeletesTrulyUnpublishedDirectory(t *testing.T) {
	fake := newFakeSharedBackend()
	backend := &failingCanonicalCreateBackend{fakeSharedBackend: fake}
	mgr := newSharedTestManagerForBackend(t, backend, protocolNFS)
	ctx := context.Background()

	if _, err := mgr.ProvisionSubdir(ctx, ProvisionSubdirRequest{VolumeName: "pvc-rollback", CapacityBytes: 1 << 30}); err == nil {
		t.Fatal("ProvisionSubdir succeeded despite injected publish failure, want error")
	}
	if backend.dirID == "" || backend.dirPath == "" {
		t.Fatal("test setup broken: directory creation was not observed")
	}
	if fake.hasPath(backend.dirPath) {
		t.Fatal("truly unpublished directory survived rollback; a retry would trip over it")
	}
	if !sharedTestContainsID(fake.treeDeletedDirectoryIDs(), backend.dirID) {
		t.Fatalf("rollback did not tree-delete unpublished directory %q (deleted: %v)", backend.dirID, fake.treeDeletedDirectoryIDs())
	}

	// A clean retry on the plain fake provisions a fresh directory.
	plain := newSharedTestManager(t, fake, protocolNFS)
	vol := mustProvisionShared(t, plain, ProvisionSubdirRequest{VolumeName: "pvc-rollback", CapacityBytes: 1 << 30})
	if vol.DirectoryID == backend.dirID {
		t.Fatal("retry reused the rolled-back directory ID, want a fresh directory")
	}
	if !fake.hasPath(vol.FullPath) {
		t.Fatal("retry directory missing")
	}
}

// --- Disjoint roots & nested-export protection (P0 #2) --------------------

// TestSharedDisjointBaseRootsRejected proves EnsureSharedExport and
// ProvisionSubdir refuse any base path that overlaps another registered
// export/share root — equal, ancestor, or descendant, either protocol.
func TestSharedDisjointBaseRootsRejected(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		seed func(*fakeSharedBackend)
		base string
	}{
		{
			name: "descendant of NFS root",
			seed: func(f *fakeSharedBackend) { f.seedNFSExport("/data-nfs", "/data", "nfs-data") },
			base: "/data/sub",
		},
		{
			name: "equal to NFS root under another export path",
			seed: func(f *fakeSharedBackend) { f.seedNFSExport("/other-nfs", "/shared", "nfs-other") },
			base: "/shared",
		},
		{
			name: "ancestor of NFS root",
			seed: func(f *fakeSharedBackend) { f.seedNFSExport("/ab-nfs", "/a/b", "nfs-ab") },
			base: "/a",
		},
		{
			name: "descendant of SMB root rejected for NFS",
			seed: func(f *fakeSharedBackend) { f.seedSMBShare("data-share", "/data", "smb-data") },
			base: "/data/sub",
		},
		{
			name: "equal to SMB root rejected for NFS",
			seed: func(f *fakeSharedBackend) { f.seedSMBShare("shared-other", "/shared", "smb-other") },
			base: "/shared",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeSharedBackend()
			tc.seed(fake)
			mgr := newSharedTestManager(t, fake, protocolNFS)
			if _, err := mgr.EnsureSharedExport(ctx, protocolNFS, tc.base, SharedExportOptions{}); err == nil {
				t.Fatalf("EnsureSharedExport(base=%q) succeeded despite overlapping registered root", tc.base)
			} else if !errors.Is(err, errVolumeConflict) {
				t.Fatalf("disjoint refusal error = %v, want errVolumeConflict", err)
			}
			if got := fake.nfsCreateCount(); got != 0 {
				t.Fatalf("NFS creates after disjoint refusal = %d, want 0", got)
			}
		})
	}

	// ProvisionSubdir inherits the refusal and creates nothing.
	t.Run("ProvisionSubdir descendant base", func(t *testing.T) {
		fake := newFakeSharedBackend()
		fake.seedNFSExport("/data-nfs", "/data", "nfs-data")
		mgr := newSharedTestManager(t, fake, protocolNFS)
		if _, err := mgr.ProvisionSubdir(ctx, ProvisionSubdirRequest{
			VolumeName: "pvc-overlap", BasePath: "/data/sub", CapacityBytes: 1 << 30,
		}); err == nil {
			t.Fatal("ProvisionSubdir with overlapping base succeeded, want refusal")
		}
		if fake.hasPath("/data/sub") || fake.hasPath(path.Join("/data/sub", volumeResourceName("pvc-overlap"))) {
			t.Fatal("overlapping ProvisionSubdir created directories")
		}
		if got := fake.exportCount(); got != 1 {
			t.Fatalf("exports after refused provision = %d, want only the seeded root", got)
		}
	})

	// The shared export itself is exempt: re-ensuring the same base works.
	t.Run("own shared root exempt", func(t *testing.T) {
		fake := newFakeSharedBackend()
		mgr := newSharedTestManager(t, fake, protocolNFS)
		first, err := mgr.EnsureSharedExport(ctx, protocolNFS, "/shared", SharedExportOptions{})
		if err != nil {
			t.Fatalf("first ensure: %v", err)
		}
		second, err := mgr.EnsureSharedExport(ctx, protocolNFS, "/shared", SharedExportOptions{})
		if err != nil {
			t.Fatalf("re-ensure of own shared root: %v", err)
		}
		if first.ID != second.ID {
			t.Fatalf("shared export ID changed across ensures: %q vs %q", first.ID, second.ID)
		}
	})
}

// TestSharedDeleteRefusesNestedExportOrShare proves a PV directory with a
// registered export/share rooted at or below it can never be tree-deleted:
// the delete fails closed with data and quota untouched.
func TestSharedDeleteRefusesNestedExportOrShare(t *testing.T) {
	ctx := context.Background()

	t.Run("nested NFS export below PV directory", func(t *testing.T) {
		fake := newFakeSharedBackend()
		mgr := newSharedTestManager(t, fake, protocolNFS)
		vol := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-nested-nfs", CapacityBytes: 1 << 30})
		fake.seedNFSExport("/nested-nfs", vol.FullPath+"/nested", "nfs-nested")
		if err := mgr.DeleteSubdir(ctx, vol, true); err == nil {
			t.Fatal("DeleteSubdir tree-deleted a PV directory with a nested NFS export, want refusal")
		} else if !errors.Is(err, errVolumeConflict) {
			t.Fatalf("nested-export refusal error = %v, want errVolumeConflict", err)
		}
		if !fake.hasPath(vol.FullPath) {
			t.Fatal("PV directory with nested export was deleted")
		}
		if limit, ok := fake.quotaLimit(vol.DirectoryID); !ok || limit != 1<<30 {
			t.Fatalf("quota of protected PV = %d (present=%t), want untouched %d", limit, ok, int64(1<<30))
		}
		if sharedTestContainsID(fake.treeDeletedDirectoryIDs(), vol.DirectoryID) {
			t.Fatal("protected PV directory was tree-deleted")
		}
	})

	t.Run("SMB share rooted exactly at PV directory", func(t *testing.T) {
		fake := newFakeSharedBackend()
		mgr := newSharedTestManager(t, fake, protocolSMB)
		vol := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-nested-smb", CapacityBytes: 1 << 30})
		fake.seedSMBShare("exact-share", vol.FullPath, "smb-exact")
		if err := mgr.DeleteSubdir(ctx, vol, true); err == nil {
			t.Fatal("DeleteSubdir tree-deleted a PV directory with an SMB share rooted at it, want refusal")
		} else if !errors.Is(err, errVolumeConflict) {
			t.Fatalf("nested-share refusal error = %v, want errVolumeConflict", err)
		}
		if !fake.hasPath(vol.FullPath) {
			t.Fatal("PV directory with nested share was deleted")
		}
		if _, ok := fake.quotaLimit(vol.DirectoryID); !ok {
			t.Fatal("quota of protected PV was deleted")
		}
		if sharedTestContainsID(fake.treeDeletedDirectoryIDs(), vol.DirectoryID) {
			t.Fatal("protected PV directory was tree-deleted")
		}
		// deleteData=false does not tree-delete, so it is not blocked by
		// the nested root: it removes only the quota.
		if err := mgr.DeleteSubdir(ctx, vol, false); err != nil {
			t.Fatalf("DeleteSubdir(deleteData=false) with nested share: %v", err)
		}
		if !fake.hasPath(vol.FullPath) {
			t.Fatal("deleteData=false removed the protected PV directory")
		}
	})
}

// --- Deletion-record authorization on 404 (P1 #3) -------------------------

// TestSharedDelete404RequiresDeletionRecord proves a missing path alone
// never deletes a quota, while a valid controller deletion record for the
// exact directory ID authorizes cleanup — and a mismatched record fails
// closed.
func TestSharedDelete404RequiresDeletionRecord(t *testing.T) {
	fake := newFakeSharedBackend()
	mgr := newSharedTestManager(t, fake, protocolNFS)
	ctx := context.Background()

	noRecord := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-orphan-norecord", CapacityBytes: 1 << 30})
	withRecord := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-orphan-record", CapacityBytes: 2 << 30})
	mismatch := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-orphan-mismatch", CapacityBytes: 3 << 30})

	// 404 without a deletion record: no-op success, quota untouched.
	fake.vanishPathKeepQuota(noRecord.FullPath)
	if err := mgr.DeleteSubdir(ctx, noRecord, true); err != nil {
		t.Fatalf("DeleteSubdir on missing path without record: %v", err)
	}
	if limit, ok := fake.quotaLimit(noRecord.DirectoryID); !ok || limit != 1<<30 {
		t.Fatalf("quota after record-less 404 = %d (present=%t), want untouched %d", limit, ok, int64(1<<30))
	}

	// 404 with a valid deletion record: authorized quota cleanup.
	if err := mgr.PrepareSubdirDeletion(ctx, withRecord); err != nil {
		t.Fatalf("PrepareSubdirDeletion: %v", err)
	}
	recordPath := sharedDeletionRecordPath("/shared", withRecord.DirectoryID)
	if !fake.hasPath(recordPath) {
		t.Fatalf("deletion record %q was not written outside the workload tree", recordPath)
	}
	fake.vanishPathKeepQuota(withRecord.FullPath)
	if err := mgr.DeleteSubdir(ctx, withRecord, true); err != nil {
		t.Fatalf("DeleteSubdir on missing path with valid record: %v", err)
	}
	if _, ok := fake.quotaLimit(withRecord.DirectoryID); ok {
		t.Fatal("authorized 404 cleanup left the quota behind")
	}
	if fake.hasPath(recordPath) {
		t.Fatal("consumed deletion record was left behind")
	}

	// 404 with a mismatched record: fail closed, quota untouched; the
	// correct handle then succeeds.
	if err := mgr.PrepareSubdirDeletion(ctx, mismatch); err != nil {
		t.Fatalf("PrepareSubdirDeletion(mismatch): %v", err)
	}
	fake.vanishPathKeepQuota(mismatch.FullPath)
	forged := mismatch
	forged.VolumeName = "pvc-forged-name"
	if err := mgr.DeleteSubdir(ctx, forged, true); err == nil {
		t.Fatal("DeleteSubdir with mismatched deletion record succeeded, want refusal")
	}
	if limit, ok := fake.quotaLimit(mismatch.DirectoryID); !ok || limit != 3<<30 {
		t.Fatalf("quota after mismatched-record refusal = %d (present=%t), want untouched %d", limit, ok, int64(3<<30))
	}
	if err := mgr.DeleteSubdir(ctx, mismatch, true); err != nil {
		t.Fatalf("DeleteSubdir with matching record after refusal: %v", err)
	}
	if _, ok := fake.quotaLimit(mismatch.DirectoryID); ok {
		t.Fatal("matching-record cleanup left the quota behind")
	}

	// The record-less orphan's quota remains untouched throughout.
	if limit, ok := fake.quotaLimit(noRecord.DirectoryID); !ok || limit != 1<<30 {
		t.Fatalf("record-less orphan quota changed by neighbors' deletes: %d (present=%t)", limit, ok)
	}
}

// --- Monotonic quota expansion (P1 #4) ------------------------------------

// TestSharedQuotaExpansionMonotonicConcurrent proves concurrent and
// out-of-order expansions never shrink the committed limit: the stored
// quota is always the maximum ever requested, and every expansion
// reports a limit at least its own request.
func TestSharedQuotaExpansionMonotonicConcurrent(t *testing.T) {
	fake := newFakeSharedBackend()
	mgr := newSharedTestManager(t, fake, protocolNFS)
	ctx := context.Background()

	vol := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-mono", CapacityBytes: 1 << 30})

	sizes := []int64{8 << 30, 2 << 30, 16 << 30, 4 << 30, 3 << 30, 12 << 30, 5 << 30}
	results := make([]int64, len(sizes))
	errs := make([]error, len(sizes))
	var wg sync.WaitGroup
	for i, size := range sizes {
		wg.Add(1)
		go func(i int, size int64) {
			defer wg.Done()
			// Repeat each expansion to widen the race window: delayed
			// smaller requests must never overwrite a larger commit.
			for attempt := 0; attempt < 3; attempt++ {
				got, err := mgr.ExpandSubdir(ctx, vol.FullPath, vol.DirectoryID, size)
				if err != nil {
					errs[i] = err
					return
				}
				if got < size {
					errs[i] = fmt.Errorf("expand to %d returned %d, below the request", size, got)
					return
				}
				results[i] = got
			}
		}(i, size)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent expand %d (%d bytes): %v", i, sizes[i], err)
		}
	}
	if limit, ok := fake.quotaLimit(vol.DirectoryID); !ok || limit != 16<<30 {
		t.Fatalf("quota after concurrent expansions = %d (present=%t), want the maximum %d", limit, ok, int64(16<<30))
	}

	// Sequential out-of-order: a late smaller expansion is a no-op that
	// reports the larger committed limit.
	got, err := mgr.ExpandSubdir(ctx, vol.FullPath, vol.DirectoryID, 32<<30)
	if err != nil || got != 32<<30 {
		t.Fatalf("expand to 32GiB = %d, %v", got, err)
	}
	got, err = mgr.ExpandSubdir(ctx, vol.FullPath, vol.DirectoryID, 2<<30)
	if err != nil || got != 32<<30 {
		t.Fatalf("late smaller expand = %d, %v; want unchanged %d", got, err, int64(32<<30))
	}
	if limit, _ := fake.quotaLimit(vol.DirectoryID); limit != 32<<30 {
		t.Fatalf("stored quota after late smaller expand = %d, want %d (never shrink)", limit, int64(32<<30))
	}

	// Provision retries obey the same monotonicity.
	smaller := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-mono", CapacityBytes: 1 << 30})
	if smaller.QuotaBytes != 32<<30 {
		t.Fatalf("smaller provision retry reported quota %d, want %d", smaller.QuotaBytes, int64(32<<30))
	}
}

// --- Access-policy verification on reuse (P1 #5) --------------------------

// TestSharedEnsureNFSExportPolicyMismatchRefused proves reusing an
// existing NFS export (directly or after a create race) whose effective
// restrictions differ from the requested policy is refused, while a
// policy-compatible operator export is reused untouched.
func TestSharedEnsureNFSExportPolicyMismatchRefused(t *testing.T) {
	ctx := context.Background()
	desiredRestriction := func() qumulo.NFSRestriction {
		return qumulo.NFSRestriction{
			HostRestrictions:           []string{"10.0.0.0/16"},
			RequirePrivilegedPort:      false,
			ReadOnly:                   false,
			RequiredAuthenticationMode: qumulo.NFSAuthNone,
			UserMapping:                qumulo.NFSMapNone,
		}
	}
	cases := []struct {
		name   string
		mutate func(*qumulo.NFSRestriction)
	}{
		{"host restrictions differ", func(r *qumulo.NFSRestriction) { r.HostRestrictions = []string{"192.168.0.0/24"} }},
		{"read-only restriction", func(r *qumulo.NFSRestriction) { r.ReadOnly = true }},
		{"privileged port required", func(r *qumulo.NFSRestriction) { r.RequirePrivilegedPort = true }},
		{"authentication required", func(r *qumulo.NFSRestriction) { r.RequiredAuthenticationMode = qumulo.NFSAuthKRB5 }},
		{"root squash mapping", func(r *qumulo.NFSRestriction) {
			r.UserMapping = qumulo.NFSMapRoot
			r.MapToUser = &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityUID, IDValue: "65534"}
			r.MapToGroup = &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityGID, IDValue: "65534"}
		}},
		{"no restrictions at all", func(r *qumulo.NFSRestriction) { *r = qumulo.NFSRestriction{} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeSharedBackend()
			restriction := desiredRestriction()
			tc.mutate(&restriction)
			restrictions := []qumulo.NFSRestriction{restriction}
			if tc.name == "no restrictions at all" {
				restrictions = nil
			}
			fake.seedNFSExportFull(&qumulo.NFSExport{
				ID: "nfs-seeded", ExportPath: "/shared-nfs", FSPath: "/shared",
				Restrictions: restrictions,
			})
			mgr := newSharedTestManager(t, fake, protocolNFS)
			if _, err := mgr.EnsureSharedExport(ctx, protocolNFS, "/shared", SharedExportOptions{}); err == nil {
				t.Fatalf("EnsureSharedExport reused a policy-incompatible NFS export (%s), want refusal", tc.name)
			} else if !errors.Is(err, errVolumeConflict) {
				t.Fatalf("policy refusal error = %v, want errVolumeConflict", err)
			}
			if got := fake.nfsCreateCount(); got != 0 {
				t.Fatalf("NFS creates after policy refusal = %d, want 0", got)
			}
		})
	}

	t.Run("compatible operator export reused", func(t *testing.T) {
		fake := newFakeSharedBackend()
		fake.seedNFSExportFull(&qumulo.NFSExport{
			ID: "nfs-seeded", ExportPath: "/shared-nfs", FSPath: "/shared",
			Restrictions: []qumulo.NFSRestriction{desiredRestriction()},
		})
		mgr := newSharedTestManager(t, fake, protocolNFS)
		got, err := mgr.EnsureSharedExport(ctx, protocolNFS, "/shared", SharedExportOptions{})
		if err != nil {
			t.Fatalf("EnsureSharedExport with compatible existing export: %v", err)
		}
		if got.ID != "nfs-seeded" {
			t.Fatalf("reused export ID = %q, want the seeded operator export", got.ID)
		}
		if n := fake.nfsCreateCount(); n != 0 {
			t.Fatalf("compatible reuse created a replacement export (%d creates)", n)
		}
	})
}

// raceMismatchNFSBackend simulates losing a create race to a worker whose
// export carries the wrong host restrictions.
type raceMismatchNFSBackend struct {
	*fakeSharedBackend
	seeded bool
}

func (b *raceMismatchNFSBackend) CreateNFSExport(ctx context.Context, req qumulo.NFSExportRequest, allowFSPathCreate bool) (*qumulo.NFSExport, error) {
	if !b.seeded {
		b.seeded = true
		b.fakeSharedBackend.seedNFSExportFull(&qumulo.NFSExport{
			ID: "nfs-race-winner", ExportPath: req.ExportPath, FSPath: req.FSPath,
			Restrictions: []qumulo.NFSRestriction{{
				HostRestrictions:           []string{"192.168.0.0/24"},
				RequiredAuthenticationMode: qumulo.NFSAuthNone,
				UserMapping:                qumulo.NFSMapNone,
			}},
		})
		return nil, fakeSharedExists("NFS export " + req.ExportPath)
	}
	return b.fakeSharedBackend.CreateNFSExport(ctx, req, allowFSPathCreate)
}

// TestSharedEnsureNFSExportPolicyMismatchAfterCreateRace proves the
// race-reconciled export goes through the same policy verification as a
// directly observed one.
func TestSharedEnsureNFSExportPolicyMismatchAfterCreateRace(t *testing.T) {
	fake := newFakeSharedBackend()
	backend := &raceMismatchNFSBackend{fakeSharedBackend: fake}
	mgr := newSharedTestManagerForBackend(t, backend, protocolNFS)
	ctx := context.Background()

	if _, err := mgr.EnsureSharedExport(ctx, protocolNFS, "/shared", SharedExportOptions{}); err == nil {
		t.Fatal("EnsureSharedExport adopted a race-won policy-incompatible NFS export, want refusal")
	} else if !errors.Is(err, errVolumeConflict) {
		t.Fatalf("race policy refusal error = %v, want errVolumeConflict", err)
	}
	if !backend.seeded {
		t.Fatal("test setup broken: race winner was never seeded")
	}
}

// TestSharedEnsureSMBSharePolicyMismatchRefused proves reusing an
// existing SMB share whose encryption, network ranges, trustee or rights
// differ from the requested policy is refused, while a compatible
// operator share is reused untouched.
func TestSharedEnsureSMBSharePolicyMismatchRefused(t *testing.T) {
	ctx := context.Background()
	seededShare := func() *qumulo.SMBShare {
		return &qumulo.SMBShare{
			ID: "smb-seeded", ShareName: "shared-share", FSPath: "/shared",
			Permissions: []qumulo.SMBSharePermission{{
				Type:    qumulo.SMBPermissionAllowed,
				Trustee: qumulo.Identity{AuthID: "1001"},
				Rights:  []qumulo.SMBRight{qumulo.SMBRightRead, qumulo.SMBRightWrite},
			}},
			NetworkPermissions: []qumulo.SMBNetworkPermission{{
				Type:          qumulo.SMBPermissionAllowed,
				AddressRanges: []string{"10.0.0.0/16"},
				Rights:        []qumulo.SMBRight{qumulo.SMBRightRead, qumulo.SMBRightWrite},
			}},
		}
	}
	cases := []struct {
		name   string
		mutate func(*qumulo.SMBShare)
	}{
		{"encryption required but not requested", func(s *qumulo.SMBShare) { s.RequireEncryption = true }},
		{"different trustee", func(s *qumulo.SMBShare) { s.Permissions[0].Trustee = qumulo.Identity{AuthID: "9999"} }},
		{"network ranges differ", func(s *qumulo.SMBShare) { s.NetworkPermissions[0].AddressRanges = []string{"192.168.0.0/24"} }},
		{"read-only rights", func(s *qumulo.SMBShare) { s.Permissions[0].Rights = []qumulo.SMBRight{qumulo.SMBRightRead} }},
		{"denied network permission", func(s *qumulo.SMBShare) {
			s.NetworkPermissions = append(s.NetworkPermissions, qumulo.SMBNetworkPermission{
				Type:          qumulo.SMBPermissionDenied,
				AddressRanges: []string{"10.0.0.0/16"},
				Rights:        []qumulo.SMBRight{qumulo.SMBRightRead, qumulo.SMBRightWrite},
			})
		}},
		{"access based enumeration differs", func(s *qumulo.SMBShare) { s.AccessBasedEnumerationEnabled = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeSharedBackend()
			share := seededShare()
			tc.mutate(share)
			fake.seedSMBShareFull(share)
			mgr := newSharedTestManager(t, fake, protocolSMB)
			if _, err := mgr.EnsureSharedExport(ctx, protocolSMB, "/shared", SharedExportOptions{}); err == nil {
				t.Fatalf("EnsureSharedExport reused a policy-incompatible SMB share (%s), want refusal", tc.name)
			} else if !errors.Is(err, errVolumeConflict) {
				t.Fatalf("policy refusal error = %v, want errVolumeConflict", err)
			}
			if got := fake.smbCreateCount(); got != 0 {
				t.Fatalf("SMB creates after policy refusal = %d, want 0", got)
			}
		})
	}

	t.Run("compatible operator share reused", func(t *testing.T) {
		fake := newFakeSharedBackend()
		fake.seedSMBShareFull(seededShare())
		mgr := newSharedTestManager(t, fake, protocolSMB)
		got, err := mgr.EnsureSharedExport(ctx, protocolSMB, "/shared", SharedExportOptions{})
		if err != nil {
			t.Fatalf("EnsureSharedExport with compatible existing share: %v", err)
		}
		if got.ID != "smb-seeded" {
			t.Fatalf("reused share ID = %q, want the seeded operator share", got.ID)
		}
		if n := fake.smbCreateCount(); n != 0 {
			t.Fatalf("compatible reuse created a replacement share (%d creates)", n)
		}
	})
}

func TestSharedSubdirAppliesDirectoryModeAndStoresMarkerOutsidePVTree(t *testing.T) {
	fake := newFakeSharedBackend()
	cfg := SharedSubdirConfig{
		BasePath:        "/shared",
		Protocol:        protocolNFS,
		Server:          "qumulo-data.example.com",
		AllowedNetworks: []string{"192.0.2.0/24"},
		DirectoryMode:   "0750",
		NFSExportPath:   "/shared-nfs",
	}
	mgr, err := NewSharedSubdirManager(fake, cfg)
	if err != nil {
		t.Fatalf("NewSharedSubdirManager: %v", err)
	}
	vol := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-mode", CapacityBytes: 1 << 30})
	if got := fake.modeAtPath(vol.FullPath); got != "0750" {
		t.Fatalf("subdirectory mode = %q, want configured DirectoryMode 0750", got)
	}
	markerPath := sharedTestMarkerPath(t, vol.BasePath, vol.DirectoryID)
	if !fake.hasPath(markerPath) {
		t.Fatalf("ownership marker not at external metadata path %q", markerPath)
	}
	if fake.hasPath(path.Join(vol.FullPath, sharedSubdirMarkerName)) {
		t.Fatalf("ownership marker is inside the workload PV tree %q", vol.FullPath)
	}
}
