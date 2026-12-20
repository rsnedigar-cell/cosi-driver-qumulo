package csidriver

import (
	"context"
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
	nextID        int
	nfsCreates    int
	smbCreates    int
	treeDeleted   []string
}

var _ SharedExportBackend = (*fakeSharedBackend)(nil)

func newFakeSharedBackend() *fakeSharedBackend {
	return &fakeSharedBackend{
		byPath:        map[string]*fakeSharedNode{},
		byID:          map[string]*fakeSharedNode{},
		exportsByPath: map[string]*qumulo.NFSExport{},
		sharesByName:  map[string]*qumulo.SMBShare{},
		quotas:        map[string]int64{},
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
	out.Restrictions = append([]qumulo.NFSRestriction(nil), e.Restrictions...)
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

func copySMBShare(s *qumulo.SMBShare) *qumulo.SMBShare {
	if s == nil {
		return nil
	}
	out := *s
	out.Permissions = append([]qumulo.SMBSharePermission(nil), s.Permissions...)
	out.NetworkPermissions = append([]qumulo.SMBNetworkPermission(nil), s.NetworkPermissions...)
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
		ID:                 fmt.Sprintf("smb-%d", f.nextID),
		ShareName:          req.ShareName,
		FSPath:             req.FSPath,
		Description:        req.Description,
		Permissions:        append([]qumulo.SMBSharePermission(nil), req.Permissions...),
		NetworkPermissions: append([]qumulo.SMBNetworkPermission(nil), req.NetworkPermissions...),
	}
	f.sharesByName[req.ShareName] = share
	f.smbCreates++
	return copySMBShare(share), nil
}

func (f *fakeSharedBackend) GetQuota(_ context.Context, fileID string) (*qumulo.Quota, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	limit, ok := f.quotas[fileID]
	if !ok {
		return nil, fakeSharedNotFound("quota for " + fileID)
	}
	return &qumulo.Quota{ID: fileID, Limit: limit}, nil
}

func (f *fakeSharedBackend) SetQuota(_ context.Context, fileID string, limit int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.byID[fileID]; !ok {
		return fakeSharedNotFound("file id " + fileID)
	}
	f.quotas[fileID] = limit
	return nil
}

func (f *fakeSharedBackend) DeleteQuota(_ context.Context, fileID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.quotas[fileID]; !ok {
		return fakeSharedNotFound("quota for " + fileID)
	}
	delete(f.quotas, fileID)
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

func (f *fakeSharedBackend) seedNFSExport(exportPath, fsPath, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exportsByPath[exportPath] = &qumulo.NFSExport{ID: id, ExportPath: exportPath, FSPath: fsPath}
}

func (f *fakeSharedBackend) seedSMBShare(shareName, fsPath, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sharesByName[shareName] = &qumulo.SMBShare{ID: id, ShareName: shareName, FSPath: fsPath}
}

func newSharedTestManager(t *testing.T, fake *fakeSharedBackend, proto protocol) *SharedSubdirManager {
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
	mgr, err := NewSharedSubdirManager(fake, cfg)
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
		if !fake.hasPath(path.Join(vol.FullPath, sharedSubdirMarkerName)) {
			t.Errorf("pvc-%d ownership marker missing", i)
		}
		ids[vol.DirectoryID] = struct{}{}
		paths[vol.FullPath] = struct{}{}

		spec, err := mgr.MountSpec(vol)
		if err != nil {
			t.Fatalf("MountSpec(pvc-%d): %v", i, err)
		}
		if spec.Source != "qumulo-data.example.com:/shared-nfs" {
			t.Errorf("pvc-%d mount source = %q, want server-qualified shared export", i, spec.Source)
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
		if spec.Source != "//qumulo-data.example.com/shared-share" {
			t.Errorf("SMB mount source = %q, want UNC of the shared share", spec.Source)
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
	deleted := fake.treeDeletedIDs()
	if len(deleted) != 1 || deleted[0] != victim.DirectoryID {
		t.Fatalf("tree-deleted IDs = %v, want exactly the victim %q", deleted, victim.DirectoryID)
	}

	// Deleting again is an idempotent no-op (no second tree-delete).
	if err := mgr.DeleteSubdir(ctx, victim, true); err != nil {
		t.Fatalf("second DeleteSubdir: %v", err)
	}
	if got := fake.treeDeletedIDs(); len(got) != 1 {
		t.Fatalf("tree-deleted IDs after idempotent retry = %v, want still just the victim", got)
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
	if got := fake.treeDeletedIDs(); len(got) != 1 {
		t.Fatalf("tree-deletes after deleteData=false = %v, want unchanged", got)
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
	if got := fake.treeDeletedIDs(); len(got) != 1 {
		t.Fatalf("tree-deletes after forged delete = %v, want unchanged", got)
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
	if got := fake.treeDeletedIDs(); len(got) != 0 {
		t.Fatalf("tree-deletes against unowned directory = %v, want none", got)
	}

	// A real volume whose marker is lost becomes unowned and refuses
	// deletion rather than guessing from the path.
	vol := mustProvisionShared(t, mgr, ProvisionSubdirRequest{VolumeName: "pvc-lost-marker", CapacityBytes: 1 << 30})
	fake.removePath(path.Join(vol.FullPath, sharedSubdirMarkerName))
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
	if spec.Source != "/shared-nfs" || spec.RelativePath != "pvc-a" {
		t.Fatalf("serverless NFS spec = %+v, want bare export path + subdir", spec)
	}

	withServer := nfs
	withServer.Server = "2001:db8::1"
	spec, err = MountSpec(withServer)
	if err != nil {
		t.Fatalf("MountSpec with IPv6 server: %v", err)
	}
	if spec.Source != "[2001:db8::1]:/shared-nfs" {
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
	if spec.Source != "//data.example.com/shared-share" {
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
