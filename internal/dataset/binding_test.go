package dataset

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
)

// fakeBackend is an in-memory, mutex-protected DatasetBackend with call
// accounting and one-shot or persistent fault injection.
type fakeBackend struct {
	mu         sync.Mutex
	dirs       map[string]*DirectoryState
	quotas     map[string]*QuotaState
	policies   map[string]*SnapshotPolicyState
	buckets    map[string]*BucketState
	nfsExports map[string]*NFSExportState
	smbShares  map[string]*SMBShareState
	nextFileID int
	calls      map[string]int
	fail       map[string]error
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		dirs:       make(map[string]*DirectoryState),
		quotas:     make(map[string]*QuotaState),
		policies:   make(map[string]*SnapshotPolicyState),
		buckets:    make(map[string]*BucketState),
		nfsExports: make(map[string]*NFSExportState),
		smbShares:  make(map[string]*SMBShareState),
		calls:      make(map[string]int),
		fail:       make(map[string]error),
	}
}

func (b *fakeBackend) enter(op string) error {
	b.calls[op]++
	if err := b.fail[op]; err != nil {
		return err
	}
	return nil
}

func (b *fakeBackend) setFailure(op string, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err == nil {
		delete(b.fail, op)
	} else {
		b.fail[op] = err
	}
}

func (b *fakeBackend) callCount(op string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls[op]
}

func (b *fakeBackend) snapshotCounts() map[string]int {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[string]int, len(b.calls))
	for k, v := range b.calls {
		out[k] = v
	}
	return out
}

func copyDir(d *DirectoryState) *DirectoryState {
	if d == nil {
		return nil
	}
	cp := *d
	return &cp
}

func copyBucket(s *BucketState) *BucketState {
	if s == nil {
		return nil
	}
	cp := *s
	return &cp
}

func copyNFS(s *NFSExportState) *NFSExportState {
	if s == nil {
		return nil
	}
	cp := *s
	return &cp
}

func copySMB(s *SMBShareState) *SMBShareState {
	if s == nil {
		return nil
	}
	cp := *s
	return &cp
}

func (b *fakeBackend) EnsureDirectory(ctx context.Context, p, mode string, uid, gid uint32, authID string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("EnsureDirectory"); err != nil {
		return "", err
	}
	if d, ok := b.dirs[p]; ok {
		return d.FileID, nil
	}
	b.nextFileID++
	id := fmt.Sprintf("file-%d", b.nextFileID)
	b.dirs[p] = &DirectoryState{Path: p, FileID: id, Mode: mode, UID: uid, GID: gid, AuthID: authID}
	return id, nil
}

func (b *fakeBackend) GetDirectory(ctx context.Context, p string) (*DirectoryState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("GetDirectory"); err != nil {
		return nil, err
	}
	d, ok := b.dirs[p]
	if !ok {
		return nil, ErrNotFound
	}
	return copyDir(d), nil
}

func (b *fakeBackend) SetPermissions(ctx context.Context, fileID, mode string, uid, gid uint32, authID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("SetPermissions"); err != nil {
		return err
	}
	for _, d := range b.dirs {
		if d.FileID == fileID {
			d.Mode = mode
			d.UID = uid
			d.GID = gid
			d.AuthID = authID
			return nil
		}
	}
	return ErrNotFound
}

func (b *fakeBackend) EnsureQuota(ctx context.Context, fileID string, limit int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("EnsureQuota"); err != nil {
		return err
	}
	b.quotas[fileID] = &QuotaState{FileID: fileID, LimitBytes: limit}
	return nil
}

func (b *fakeBackend) GetQuota(ctx context.Context, fileID string) (*QuotaState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("GetQuota"); err != nil {
		return nil, err
	}
	q, ok := b.quotas[fileID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *q
	return &cp, nil
}

func (b *fakeBackend) DeleteQuota(ctx context.Context, fileID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("DeleteQuota"); err != nil {
		return err
	}
	if _, ok := b.quotas[fileID]; !ok {
		return ErrNotFound
	}
	delete(b.quotas, fileID)
	return nil
}

func (b *fakeBackend) AttachSnapshotPolicy(ctx context.Context, fileID, policyID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("AttachSnapshotPolicy"); err != nil {
		return err
	}
	b.policies[fileID] = &SnapshotPolicyState{FileID: fileID, PolicyID: policyID}
	return nil
}

func (b *fakeBackend) GetSnapshotPolicy(ctx context.Context, fileID string) (*SnapshotPolicyState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("GetSnapshotPolicy"); err != nil {
		return nil, err
	}
	p, ok := b.policies[fileID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *p
	return &cp, nil
}

func (b *fakeBackend) DetachSnapshotPolicy(ctx context.Context, fileID, policyID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("DetachSnapshotPolicy"); err != nil {
		return err
	}
	p, ok := b.policies[fileID]
	if !ok {
		return ErrNotFound
	}
	if policyID != "" && p.PolicyID != policyID {
		return fmt.Errorf("policy mismatch: have %q want %q", p.PolicyID, policyID)
	}
	delete(b.policies, fileID)
	return nil
}

func (b *fakeBackend) EnsureBucket(ctx context.Context, name, fsPath, accessMode string, identity policy.TenantIdentity) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("EnsureBucket"); err != nil {
		return err
	}
	if existing, ok := b.buckets[name]; ok && existing.FSPath != "" && existing.FSPath != fsPath {
		return fmt.Errorf("bucket root mismatch: have %q want %q", existing.FSPath, fsPath)
	}
	b.buckets[name] = &BucketState{BucketName: name, FSPath: fsPath, AccessMode: accessMode, Identity: identity}
	return nil
}

func (b *fakeBackend) GetBucket(ctx context.Context, name string) (*BucketState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("GetBucket"); err != nil {
		return nil, err
	}
	s, ok := b.buckets[name]
	if !ok {
		return nil, ErrNotFound
	}
	return copyBucket(s), nil
}

func (b *fakeBackend) DeleteBucket(ctx context.Context, name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("DeleteBucket"); err != nil {
		return err
	}
	if _, ok := b.buckets[name]; !ok {
		return ErrNotFound
	}
	delete(b.buckets, name)
	return nil
}

func (b *fakeBackend) EnsureNFSExport(ctx context.Context, exportPath, fsPath string, identity policy.TenantIdentity) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("EnsureNFSExport"); err != nil {
		return err
	}
	if existing, ok := b.nfsExports[exportPath]; ok && existing.FSPath != "" && existing.FSPath != fsPath {
		return fmt.Errorf("nfs root mismatch: have %q want %q", existing.FSPath, fsPath)
	}
	b.nfsExports[exportPath] = &NFSExportState{ExportPath: exportPath, FSPath: fsPath, Identity: identity}
	return nil
}

func (b *fakeBackend) GetNFSExport(ctx context.Context, exportPath string) (*NFSExportState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("GetNFSExport"); err != nil {
		return nil, err
	}
	s, ok := b.nfsExports[exportPath]
	if !ok {
		return nil, ErrNotFound
	}
	return copyNFS(s), nil
}

func (b *fakeBackend) DeleteNFSExport(ctx context.Context, exportPath string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("DeleteNFSExport"); err != nil {
		return err
	}
	if _, ok := b.nfsExports[exportPath]; !ok {
		return ErrNotFound
	}
	delete(b.nfsExports, exportPath)
	return nil
}

func (b *fakeBackend) EnsureSMBShare(ctx context.Context, shareName, fsPath string, identity policy.TenantIdentity) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("EnsureSMBShare"); err != nil {
		return err
	}
	if existing, ok := b.smbShares[shareName]; ok && existing.FSPath != "" && existing.FSPath != fsPath {
		return fmt.Errorf("smb root mismatch: have %q want %q", existing.FSPath, fsPath)
	}
	b.smbShares[shareName] = &SMBShareState{ShareName: shareName, FSPath: fsPath, Identity: identity}
	return nil
}

func (b *fakeBackend) GetSMBShare(ctx context.Context, shareName string) (*SMBShareState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("GetSMBShare"); err != nil {
		return nil, err
	}
	s, ok := b.smbShares[shareName]
	if !ok {
		return nil, ErrNotFound
	}
	return copySMB(s), nil
}

func (b *fakeBackend) DeleteSMBShare(ctx context.Context, shareName string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("DeleteSMBShare"); err != nil {
		return err
	}
	if _, ok := b.smbShares[shareName]; !ok {
		return ErrNotFound
	}
	delete(b.smbShares, shareName)
	return nil
}

func (b *fakeBackend) DeleteDirectory(ctx context.Context, fileID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.enter("DeleteDirectory"); err != nil {
		return err
	}
	for p, d := range b.dirs {
		if d.FileID == fileID {
			delete(b.dirs, p)
			return nil
		}
	}
	return ErrNotFound
}

// Test helpers.
func (b *fakeBackend) resourceCounts() (dirs, quotas, policies, buckets, nfs, smb int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.dirs), len(b.quotas), len(b.policies), len(b.buckets), len(b.nfsExports), len(b.smbShares)
}

func (b *fakeBackend) mutateQuota(fileID string, limit int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.quotas[fileID] = &QuotaState{FileID: fileID, LimitBytes: limit}
}

func (b *fakeBackend) mutatePermissions(fileID, mode string, uid, gid uint32, authID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, d := range b.dirs {
		if d.FileID == fileID {
			d.Mode = mode
			d.UID = uid
			d.GID = gid
			d.AuthID = authID
		}
	}
}

func (b *fakeBackend) mutateBucketRoot(name, root string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s, ok := b.buckets[name]; ok {
		s.FSPath = root
	}
}

func (b *fakeBackend) mutateNFSRoot(name, root string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s, ok := b.nfsExports[name]; ok {
		s.FSPath = root
	}
}

func (b *fakeBackend) mutateSMBRoot(name, root string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s, ok := b.smbShares[name]; ok {
		s.FSPath = root
	}
}

func (b *fakeBackend) dropPolicy(fileID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.policies, fileID)
}

func (b *fakeBackend) dropNFS(exportPath string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.nfsExports, exportPath)
}

func (b *fakeBackend) dropSMB(share string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.smbShares, share)
}

func (b *fakeBackend) dropBucket(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.buckets, name)
}

func (b *fakeBackend) getDirByPath(p string) *DirectoryState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return copyDir(b.dirs[p])
}

func (b *fakeBackend) getQuotaByFileID(id string) *QuotaState {
	b.mu.Lock()
	defer b.mu.Unlock()
	q := b.quotas[id]
	if q == nil {
		return nil
	}
	cp := *q
	return &cp
}

func (b *fakeBackend) getPolicyByFileID(id string) *SnapshotPolicyState {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.policies[id]
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

func (b *fakeBackend) getBucket(name string) *BucketState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return copyBucket(b.buckets[name])
}

func (b *fakeBackend) getNFS(path string) *NFSExportState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return copyNFS(b.nfsExports[path])
}

func (b *fakeBackend) getSMB(name string) *SMBShareState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return copySMB(b.smbShares[name])
}

func (b *fakeBackend) seedDirectory(d *DirectoryState) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.dirs[d.Path] = copyDir(d)
}

func (b *fakeBackend) seedBucket(s *BucketState) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buckets[s.BucketName] = copyBucket(s)
}

func (b *fakeBackend) seedQuota(fileID string, limit int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.quotas[fileID] = &QuotaState{FileID: fileID, LimitBytes: limit}
}

func testSpec() policy.DatasetBindingSpec {
	return policy.DatasetBindingSpec{
		DatasetID:        "ds-tenant-a",
		FSPath:           "/tenant-data/tenant-a/ds",
		BucketName:       "bucket-tenant-a",
		NFSExportPath:    "/exports/tenant-a",
		SMBShareName:     "share-tenant-a",
		QuotaBytes:       10 << 30,
		SnapshotPolicyID: "snap-tenant-a",
		Identity: policy.TenantIdentity{
			Namespace:   "tenant-a",
			AuthID:      "auth-tenant-a",
			UID:         1001,
			GID:         2001,
			DefaultMode: "0770",
		},
		AccessMode: "rw",
		Protocols:  []string{"s3", "nfs", "smb"},
	}
}

func newTestBinder(backend DatasetBackend, store BindingStore, opts BinderOptions) *Binder {
	return NewBinder(backend, store, opts)
}

func baseOptions() BinderOptions {
	return BinderOptions{AllowedBasePaths: []string{"/tenant-data"}}
}

func TestFullDualProtocolBind(t *testing.T) {
	ctx := context.Background()
	backend := newFakeBackend()
	store := NewMemoryBindingStore()
	binder := newTestBinder(backend, store, baseOptions())

	spec := testSpec()
	// Deliberately mixed case, duplicate, and reordered protocols plus a
	// non-canonical path must normalize into one canonical binding.
	spec.Protocols = []string{"S3", "nfs", "SMB", "s3"}
	spec.FSPath = "/tenant-data/tenant-a//ds/"
	rec, err := binder.BindDataset(ctx, spec)
	if err != nil {
		t.Fatalf("BindDataset: %v", err)
	}
	if rec.State != StateActive {
		t.Fatalf("state = %q, want Active", rec.State)
	}
	if rec.Generation != 1 || rec.Revision != 2 {
		t.Fatalf("generation/revision = %d/%d, want 1/2", rec.Generation, rec.Revision)
	}
	if rec.FileID == "" {
		t.Fatal("record has empty file id")
	}
	if rec.Spec.FSPath != "/tenant-data/tenant-a/ds" {
		t.Fatalf("canonical path = %q", rec.Spec.FSPath)
	}
	if !reflect.DeepEqual(rec.Spec.Protocols, []string{"s3", "nfs", "smb"}) {
		t.Fatalf("normalized protocols = %v", rec.Spec.Protocols)
	}
	if rec.Spec.AccessMode != "rw" {
		t.Fatalf("normalized access mode = %q", rec.Spec.AccessMode)
	}
	for _, proto := range []string{"s3", "nfs", "smb"} {
		if rec.ActiveProtocols[proto] != 1 {
			t.Fatalf("active protocol %s count = %d, want 1", proto, rec.ActiveProtocols[proto])
		}
	}

	dirs, quotas, policies, buckets, nfs, smb := backend.resourceCounts()
	if dirs != 1 || quotas != 1 || policies != 1 || buckets != 1 || nfs != 1 || smb != 1 {
		t.Fatalf("resource counts = dirs:%d quotas:%d policies:%d buckets:%d nfs:%d smb:%d",
			dirs, quotas, policies, buckets, nfs, smb)
	}
	dir := backend.getDirByPath(rec.Spec.FSPath)
	if dir == nil || dir.FileID != rec.FileID {
		t.Fatalf("directory = %+v", dir)
	}
	if dir.Mode != "0770" || dir.UID != 1001 || dir.GID != 2001 || dir.AuthID != "auth-tenant-a" {
		t.Fatalf("unaligned directory identity: %+v", dir)
	}
	quota := backend.getQuotaByFileID(rec.FileID)
	if quota == nil || quota.LimitBytes != spec.QuotaBytes {
		t.Fatalf("quota = %+v", quota)
	}
	pol := backend.getPolicyByFileID(rec.FileID)
	if pol == nil || pol.PolicyID != spec.SnapshotPolicyID {
		t.Fatalf("policy = %+v", pol)
	}
	bucket := backend.getBucket(spec.BucketName)
	if bucket == nil || bucket.FSPath != rec.Spec.FSPath || bucket.AccessMode != "rw" || bucket.Identity != spec.Identity {
		t.Fatalf("bucket = %+v", bucket)
	}
	nfsState := backend.getNFS(spec.NFSExportPath)
	if nfsState == nil || nfsState.FSPath != rec.Spec.FSPath || nfsState.Identity != spec.Identity {
		t.Fatalf("nfs = %+v", nfsState)
	}
	smbState := backend.getSMB(spec.SMBShareName)
	if smbState == nil || smbState.FSPath != rec.Spec.FSPath || smbState.Identity != spec.Identity {
		t.Fatalf("smb = %+v", smbState)
	}

	// The stored record is readable and equivalent.
	stored, err := store.Get(ctx, rec.DatasetID)
	if err != nil {
		t.Fatalf("store.Get: %v", err)
	}
	if !reflect.DeepEqual(stored, rec) {
		t.Fatalf("stored record mismatch:\n got %+v\nwant %+v", stored, rec)
	}
}

func TestIdempotentReplayAndConflict(t *testing.T) {
	ctx := context.Background()
	backend := newFakeBackend()
	store := NewMemoryBindingStore()
	binder := newTestBinder(backend, store, baseOptions())

	spec := testSpec()
	first, err := binder.BindDataset(ctx, spec)
	if err != nil {
		t.Fatalf("first BindDataset: %v", err)
	}
	before := backend.snapshotCounts()

	// Equivalent spec expressed differently must replay without mutation.
	replaySpec := spec
	replaySpec.FSPath = "/tenant-data/tenant-a/ds/"
	replaySpec.Protocols = []string{"smb", "s3", "nfs", "smb"}
	replaySpec.AccessMode = ""
	// Default access mode normalizes to rw, matching the stored spec.
	second, err := binder.BindDataset(ctx, replaySpec)
	if err != nil {
		t.Fatalf("replay BindDataset: %v", err)
	}
	if second.Generation != first.Generation || second.Revision != first.Revision || second.FileID != first.FileID {
		t.Fatalf("replay mutated record: first=%+v second=%+v", first, second)
	}
	after := backend.snapshotCounts()
	for _, op := range []string{"EnsureDirectory", "SetPermissions", "EnsureQuota", "AttachSnapshotPolicy", "EnsureBucket", "EnsureNFSExport", "EnsureSMBShare"} {
		if after[op] != before[op] {
			t.Fatalf("idempotent replay mutated backend via %s (%d -> %d)", op, before[op], after[op])
		}
	}

	// Conflicts on each root-bearing field.
	conflicts := []struct {
		name string
		mut  func(*policy.DatasetBindingSpec)
	}{
		{"fspath", func(s *policy.DatasetBindingSpec) { s.FSPath = "/tenant-data/tenant-a/other" }},
		{"bucket", func(s *policy.DatasetBindingSpec) { s.BucketName = "bucket-other" }},
		{"nfs", func(s *policy.DatasetBindingSpec) { s.NFSExportPath = "/exports/other" }},
		{"smb", func(s *policy.DatasetBindingSpec) { s.SMBShareName = "share-other" }},
	}
	for _, tc := range conflicts {
		t.Run(tc.name, func(t *testing.T) {
			s := testSpec()
			tc.mut(&s)
			_, err := binder.BindDataset(ctx, s)
			if !errors.Is(err, ErrBindingConflict) {
				t.Fatalf("error = %v, want ErrBindingConflict", err)
			}
		})
	}

	// A different dataset cannot steal an existing dataset's resources.
	other := testSpec()
	other.DatasetID = "ds-tenant-b"
	_, err = binder.BindDataset(ctx, other)
	if !errors.Is(err, ErrBindingConflict) {
		t.Fatalf("cross-dataset conflict error = %v, want ErrBindingConflict", err)
	}
}

func TestValidationRejectsUnsafeSpecs(t *testing.T) {
	ctx := context.Background()
	backend := newFakeBackend()
	store := NewMemoryBindingStore()
	binder := newTestBinder(backend, store, baseOptions())

	cases := []struct {
		name string
		mut  func(*policy.DatasetBindingSpec)
	}{
		{"relative path", func(s *policy.DatasetBindingSpec) { s.FSPath = "tenant-data/ds" }},
		{"traversal", func(s *policy.DatasetBindingSpec) { s.FSPath = "/tenant-data/a/../b" }},
		{"null byte", func(s *policy.DatasetBindingSpec) { s.FSPath = "/tenant-data/a\x00b" }},
		{"outside allowed base", func(s *policy.DatasetBindingSpec) { s.FSPath = "/other/ds" }},
		{"root uid", func(s *policy.DatasetBindingSpec) { s.Identity.UID = 0 }},
		{"root gid", func(s *policy.DatasetBindingSpec) { s.Identity.GID = 0 }},
		{"world writable 0777", func(s *policy.DatasetBindingSpec) { s.Identity.DefaultMode = "0777" }},
		{"world writable 777", func(s *policy.DatasetBindingSpec) { s.Identity.DefaultMode = "777" }},
		{"world writable 1777", func(s *policy.DatasetBindingSpec) { s.Identity.DefaultMode = "1777" }},
		{"invalid mode", func(s *policy.DatasetBindingSpec) { s.Identity.DefaultMode = "9zz" }},
		{"zero quota", func(s *policy.DatasetBindingSpec) { s.QuotaBytes = 0 }},
		{"negative quota", func(s *policy.DatasetBindingSpec) { s.QuotaBytes = -5 }},
		{"no protocols", func(s *policy.DatasetBindingSpec) { s.Protocols = nil }},
		{"unknown protocol", func(s *policy.DatasetBindingSpec) { s.Protocols = []string{"ftp"} }},
		{"empty dataset id", func(s *policy.DatasetBindingSpec) { s.DatasetID = "" }},
		{"unsafe dataset id", func(s *policy.DatasetBindingSpec) { s.DatasetID = "../escape" }},
		{"missing bucket", func(s *policy.DatasetBindingSpec) { s.BucketName = "" }},
		{"unsafe bucket", func(s *policy.DatasetBindingSpec) { s.BucketName = "a/b" }},
		{"missing nfs path", func(s *policy.DatasetBindingSpec) { s.NFSExportPath = "" }},
		{"relative nfs path", func(s *policy.DatasetBindingSpec) { s.NFSExportPath = "exports/a" }},
		{"missing smb share", func(s *policy.DatasetBindingSpec) { s.SMBShareName = "" }},
		{"unsafe smb share", func(s *policy.DatasetBindingSpec) { s.SMBShareName = `bad\share` }},
		{"dual missing auth id", func(s *policy.DatasetBindingSpec) { s.Identity.AuthID = "" }},
		{"invalid access mode", func(s *policy.DatasetBindingSpec) { s.AccessMode = "write-only" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := testSpec()
			tc.mut(&spec)
			if _, err := binder.BindDataset(ctx, spec); !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("error = %v, want ErrInvalidSpec", err)
			}
		})
	}

	// Validation failures must not create records or backend resources.
	dirs, quotas, policies, buckets, nfs, smb := backend.resourceCounts()
	if dirs+quotas+policies+buckets+nfs+smb != 0 {
		t.Fatalf("invalid specs touched backend: %d/%d/%d/%d/%d/%d", dirs, quotas, policies, buckets, nfs, smb)
	}
	if all, err := store.List(ctx); err != nil || len(all) != 0 {
		t.Fatalf("invalid specs created records: %v %v", all, err)
	}

	// Default mode is 0770.
	normalized, err := ValidateBindingSpec(testSpec(), baseOptions())
	if err != nil {
		t.Fatalf("ValidateBindingSpec: %v", err)
	}
	if normalized.Identity.DefaultMode != "0770" {
		t.Fatalf("default mode = %q", normalized.Identity.DefaultMode)
	}

	// World-writable mode is accepted only with explicit legacy opt-in.
	legacy := testSpec()
	legacy.Identity.DefaultMode = "777"
	if _, err := ValidateBindingSpec(legacy, baseOptions()); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("legacy mode without opt-in: %v", err)
	}
	legacyOpts := baseOptions()
	legacyOpts.AllowLegacyWorldWritable = true
	normLegacy, err := ValidateBindingSpec(legacy, legacyOpts)
	if err != nil {
		t.Fatalf("legacy opt-in rejected: %v", err)
	}
	if normLegacy.Identity.DefaultMode != "0777" {
		t.Fatalf("canonical legacy mode = %q, want 0777", normLegacy.Identity.DefaultMode)
	}
}

func TestPartialFailureRollback(t *testing.T) {
	ctx := context.Background()
	backend := newFakeBackend()
	store := NewMemoryBindingStore()
	binder := newTestBinder(backend, store, baseOptions())

	injected := errors.New("smb service unavailable")
	backend.setFailure("EnsureSMBShare", injected)
	if _, err := binder.BindDataset(ctx, testSpec()); !errors.Is(err, injected) {
		t.Fatalf("BindDataset error = %v, want injected SMB failure", err)
	}

	dirs, quotas, policies, buckets, nfs, smb := backend.resourceCounts()
	if dirs != 0 || quotas != 0 || policies != 0 || buckets != 0 || nfs != 0 || smb != 0 {
		t.Fatalf("rollback left resources: dirs=%d quotas=%d policies=%d buckets=%d nfs=%d smb=%d",
			dirs, quotas, policies, buckets, nfs, smb)
	}
	if _, err := store.Get(ctx, testSpec().DatasetID); !errors.Is(err, ErrBindingNotFound) {
		t.Fatalf("failed bind left record: %v", err)
	}

	// Retry once the failure clears must succeed cleanly.
	backend.setFailure("EnsureSMBShare", nil)
	rec, err := binder.BindDataset(ctx, testSpec())
	if err != nil {
		t.Fatalf("retry BindDataset: %v", err)
	}
	if rec.State != StateActive {
		t.Fatalf("retry state = %q", rec.State)
	}
}

func TestRollbackPreservesPreexistingResources(t *testing.T) {
	ctx := context.Background()
	backend := newFakeBackend()
	store := NewMemoryBindingStore()
	binder := newTestBinder(backend, store, baseOptions())
	spec := testSpec()

	// Pre-existing directory, bucket, and a quota value that will be changed
	// by the failed bind attempt.
	priorDir := &DirectoryState{
		Path: spec.FSPath, FileID: "existing-file", Mode: "0770",
		UID: 1001, GID: 2001, AuthID: "auth-tenant-a",
	}
	backend.seedDirectory(priorDir)
	backend.seedBucket(&BucketState{
		BucketName: spec.BucketName, FSPath: spec.FSPath,
		AccessMode: "rw", Identity: spec.Identity,
	})
	backend.seedQuota(priorDir.FileID, 1<<30)

	backend.setFailure("EnsureSMBShare", errors.New("smb down"))
	if _, err := binder.BindDataset(ctx, spec); err == nil {
		t.Fatal("expected bind failure")
	}

	// Pre-existing directory, bucket, and old quota must remain untouched.
	if d := backend.getDirByPath(spec.FSPath); d == nil || d.FileID != priorDir.FileID {
		t.Fatalf("pre-existing directory removed or replaced: %+v", d)
	}
	if b := backend.getBucket(spec.BucketName); b == nil || b.FSPath != spec.FSPath {
		t.Fatalf("pre-existing bucket removed: %+v", b)
	}
	if q := backend.getQuotaByFileID(priorDir.FileID); q == nil || q.LimitBytes != 1<<30 {
		t.Fatalf("pre-existing quota not restored: %+v", q)
	}
	// Newly created resources are removed.
	if p := backend.getPolicyByFileID(priorDir.FileID); p != nil {
		t.Fatalf("new snapshot policy left attached: %+v", p)
	}
	if n := backend.getNFS(spec.NFSExportPath); n != nil {
		t.Fatalf("new nfs export left behind: %+v", n)
	}
}

func TestReconcileDriftRepairAndRootMismatch(t *testing.T) {
	ctx := context.Background()
	backend := newFakeBackend()
	store := NewMemoryBindingStore()
	binder := newTestBinder(backend, store, baseOptions())
	spec := testSpec()
	rec, err := binder.BindDataset(ctx, spec)
	if err != nil {
		t.Fatalf("BindDataset: %v", err)
	}

	// Clean state has no drift.
	report, err := binder.ReconcileDataset(ctx, rec.DatasetID)
	if err != nil {
		t.Fatalf("clean ReconcileDataset: %v", err)
	}
	if report.QuotaDrift || report.SnapshotPolicyDrift || report.IdentityDrift || report.ProtocolRootMismatch || len(report.MissingProtocols) != 0 {
		t.Fatalf("unexpected clean drift report: %+v", report)
	}

	// Introduce every safe drift plus missing protocols.
	backend.mutateQuota(rec.FileID, 123)
	backend.mutatePermissions(rec.FileID, "0755", 999, 999, "wrong-auth")
	backend.dropPolicy(rec.FileID)
	backend.dropNFS(spec.NFSExportPath)
	backend.dropSMB(spec.SMBShareName)

	report, err = binder.ReconcileDataset(ctx, rec.DatasetID, false)
	if err != nil {
		t.Fatalf("ReconcileDataset detect: %v", err)
	}
	if !report.QuotaDrift || !report.IdentityDrift || !report.SnapshotPolicyDrift {
		t.Fatalf("expected quota/identity/snapshot drift, got %+v", report)
	}
	if report.ProtocolRootMismatch {
		t.Fatalf("unexpected root mismatch: %+v", report)
	}
	if !reflect.DeepEqual(report.MissingProtocols, []string{"nfs", "smb"}) {
		t.Fatalf("missing protocols = %v, want [nfs smb]", report.MissingProtocols)
	}
	if report.Repaired {
		t.Fatal("detect-only reconcile reported Repaired")
	}
	// Detect-only must not mutate backend.
	if q := backend.getQuotaByFileID(rec.FileID); q == nil || q.LimitBytes != 123 {
		t.Fatalf("detect-only reconcile mutated quota: %+v", q)
	}
	if backend.getNFS(spec.NFSExportPath) != nil || backend.getSMB(spec.SMBShareName) != nil {
		t.Fatal("detect-only reconcile recreated protocols")
	}

	// Repair restores safe drift and missing protocol bindings.
	report, err = binder.ReconcileDataset(ctx, rec.DatasetID, true)
	if err != nil {
		t.Fatalf("ReconcileDataset repair: %v", err)
	}
	if !report.Repaired {
		t.Fatalf("repair report missing Repaired: %+v", report)
	}
	if !report.QuotaDrift || !report.IdentityDrift || !report.SnapshotPolicyDrift || len(report.MissingProtocols) != 2 {
		t.Fatalf("repair lost detected drift details: %+v", report)
	}
	dir := backend.getDirByPath(spec.FSPath)
	if dir.Mode != "0770" || dir.UID != 1001 || dir.GID != 2001 || dir.AuthID != "auth-tenant-a" {
		t.Fatalf("identity not repaired: %+v", dir)
	}
	if q := backend.getQuotaByFileID(rec.FileID); q == nil || q.LimitBytes != spec.QuotaBytes {
		t.Fatalf("quota not repaired: %+v", q)
	}
	if p := backend.getPolicyByFileID(rec.FileID); p == nil || p.PolicyID != spec.SnapshotPolicyID {
		t.Fatalf("policy not repaired: %+v", p)
	}
	if backend.getNFS(spec.NFSExportPath) == nil || backend.getSMB(spec.SMBShareName) == nil {
		t.Fatal("missing protocols not repaired")
	}

	// Subsequent reconcile is clean.
	report, err = binder.ReconcileDataset(ctx, rec.DatasetID)
	if err != nil {
		t.Fatalf("post-repair ReconcileDataset: %v", err)
	}
	if report.QuotaDrift || report.SnapshotPolicyDrift || report.IdentityDrift || report.ProtocolRootMismatch || len(report.MissingProtocols) != 0 {
		t.Fatalf("drift remains after repair: %+v", report)
	}

	// Fail closed on each protocol root mismatch, even with Repair=true.
	mismatchCases := []struct {
		name      string
		breakRoot func(*fakeBackend, policy.DatasetBindingSpec)
	}{
		{"s3", func(b *fakeBackend, s policy.DatasetBindingSpec) {
			b.mutateBucketRoot(s.BucketName, "/tenant-data/other")
		}},
		{"nfs", func(b *fakeBackend, s policy.DatasetBindingSpec) {
			b.mutateNFSRoot(s.NFSExportPath, "/tenant-data/other")
		}},
		{"smb", func(b *fakeBackend, s policy.DatasetBindingSpec) {
			b.mutateSMBRoot(s.SMBShareName, "/tenant-data/other")
		}},
	}
	for _, tc := range mismatchCases {
		t.Run(tc.name, func(t *testing.T) {
			// Start from a clean binding for each case.
			otherBackend := newFakeBackend()
			otherStore := NewMemoryBindingStore()
			otherBinder := newTestBinder(otherBackend, otherStore, baseOptions())
			bound, err := otherBinder.BindDataset(ctx, spec)
			if err != nil {
				t.Fatalf("BindDataset: %v", err)
			}
			tc.breakRoot(otherBackend, spec)
			// Also introduce safe drift to prove fail-closed does not repair it.
			otherBackend.mutateQuota(bound.FileID, 1)

			report, err := otherBinder.ReconcileDataset(ctx, bound.DatasetID, true)
			if !errors.Is(err, ErrRootMismatch) {
				t.Fatalf("error = %v, want ErrRootMismatch", err)
			}
			if !report.ProtocolRootMismatch {
				t.Fatalf("report missing ProtocolRootMismatch: %+v", report)
			}
			if report.Repaired {
				t.Fatalf("fail-closed reconcile repaired drift: %+v", report)
			}
			if q := otherBackend.getQuotaByFileID(bound.FileID); q == nil || q.LimitBytes != 1 {
				t.Fatalf("fail-closed reconcile mutated quota: %+v", q)
			}
			// Never repoint or delete the mismatched protocol.
			switch tc.name {
			case "s3":
				if got := otherBackend.getBucket(spec.BucketName); got == nil || got.FSPath != "/tenant-data/other" {
					t.Fatalf("bucket was repointed/deleted: %+v", got)
				}
			case "nfs":
				if got := otherBackend.getNFS(spec.NFSExportPath); got == nil || got.FSPath != "/tenant-data/other" {
					t.Fatalf("nfs was repointed/deleted: %+v", got)
				}
			case "smb":
				if got := otherBackend.getSMB(spec.SMBShareName); got == nil || got.FSPath != "/tenant-data/other" {
					t.Fatalf("smb was repointed/deleted: %+v", got)
				}
			}
		})
	}
}

func TestProtocolScopedUnbind(t *testing.T) {
	ctx := context.Background()
	backend := newFakeBackend()
	store := NewMemoryBindingStore()
	binder := newTestBinder(backend, store, baseOptions())
	spec := testSpec()
	rec, err := binder.BindDataset(ctx, spec)
	if err != nil {
		t.Fatalf("BindDataset: %v", err)
	}

	// Removing a protocol that is not bound is an error.
	if err := binder.UnbindDataset(ctx, rec.DatasetID, UnbindOptions{Protocol: "bogus"}); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("bogus protocol error = %v", err)
	}

	// Detach S3 with DeleteData=true: shared resources must remain intact.
	if err := binder.UnbindDataset(ctx, rec.DatasetID, UnbindOptions{Protocol: "s3", DeleteData: true}); err != nil {
		t.Fatalf("unbind s3: %v", err)
	}
	if backend.getBucket(spec.BucketName) != nil {
		t.Fatal("s3 bucket still bound")
	}
	if backend.getNFS(spec.NFSExportPath) == nil || backend.getSMB(spec.SMBShareName) == nil {
		t.Fatal("nfs/smb removed by protocol-scoped s3 unbind")
	}
	if d := backend.getDirByPath(spec.FSPath); d == nil {
		t.Fatal("shared directory deleted while other protocols remain")
	}
	if backend.getQuotaByFileID(rec.FileID) == nil {
		t.Fatal("shared quota deleted while other protocols remain")
	}
	if backend.getPolicyByFileID(rec.FileID) == nil {
		t.Fatal("shared snapshot policy detached while other protocols remain")
	}
	stored, err := store.Get(ctx, rec.DatasetID)
	if err != nil {
		t.Fatalf("store.Get after s3 unbind: %v", err)
	}
	if stored.State != StateActive || stored.ActiveProtocols["s3"] != 0 || stored.ActiveProtocols["nfs"] != 1 || stored.ActiveProtocols["smb"] != 1 {
		t.Fatalf("record after s3 unbind = %+v", stored)
	}
	if !reflect.DeepEqual(stored.Spec.Protocols, []string{"nfs", "smb"}) {
		t.Fatalf("record protocols after s3 unbind = %v", stored.Spec.Protocols)
	}
	// Reconcile must not complain that the detached S3 protocol is missing.
	report, err := binder.ReconcileDataset(ctx, rec.DatasetID)
	if err != nil {
		t.Fatalf("Reconcile after s3 unbind: %v", err)
	}
	if report.QuotaDrift || report.SnapshotPolicyDrift || report.IdentityDrift || report.ProtocolRootMismatch || len(report.MissingProtocols) != 0 {
		t.Fatalf("drift after s3 unbind: %+v", report)
	}
	if err := binder.UnbindDataset(ctx, rec.DatasetID, UnbindOptions{Protocol: "s3"}); !errors.Is(err, ErrProtocolNotBound) {
		t.Fatalf("second s3 unbind error = %v, want ErrProtocolNotBound", err)
	}

	// Detach NFS; SMB, directory, quota, and policy remain.
	if err := binder.UnbindDataset(ctx, rec.DatasetID, UnbindOptions{Protocol: "nfs", DeleteData: true}); err != nil {
		t.Fatalf("unbind nfs: %v", err)
	}
	if backend.getNFS(spec.NFSExportPath) != nil {
		t.Fatal("nfs still bound")
	}
	if backend.getSMB(spec.SMBShareName) == nil || backend.getDirByPath(spec.FSPath) == nil ||
		backend.getQuotaByFileID(rec.FileID) == nil || backend.getPolicyByFileID(rec.FileID) == nil {
		t.Fatal("shared resources removed by nfs unbind with smb still active")
	}

	// Detach the last protocol with DeleteData=false: cleans up shared quota,
	// snapshot policy, and record but keeps the directory data.
	if err := binder.UnbindDataset(ctx, rec.DatasetID, UnbindOptions{Protocol: "smb", DeleteData: false}); err != nil {
		t.Fatalf("unbind smb: %v", err)
	}
	if backend.getSMB(spec.SMBShareName) != nil {
		t.Fatal("smb still bound")
	}
	if backend.getDirByPath(spec.FSPath) == nil {
		t.Fatal("directory deleted despite DeleteData=false")
	}
	if backend.getQuotaByFileID(rec.FileID) != nil {
		t.Fatal("quota not deleted on last-protocol unbind")
	}
	if backend.getPolicyByFileID(rec.FileID) != nil {
		t.Fatal("snapshot policy not detached on last-protocol unbind")
	}
	if _, err := store.Get(ctx, rec.DatasetID); !errors.Is(err, ErrBindingNotFound) {
		t.Fatalf("record not removed after last protocol: %v", err)
	}
}

func TestFullUnbindCleansSharedResourcesAndData(t *testing.T) {
	ctx := context.Background()
	backend := newFakeBackend()
	store := NewMemoryBindingStore()
	binder := newTestBinder(backend, store, baseOptions())
	spec := testSpec()
	rec, err := binder.BindDataset(ctx, spec)
	if err != nil {
		t.Fatalf("BindDataset: %v", err)
	}

	if err := binder.UnbindDataset(ctx, rec.DatasetID, UnbindOptions{DeleteData: true}); err != nil {
		t.Fatalf("full unbind: %v", err)
	}
	dirs, quotas, policies, buckets, nfs, smb := backend.resourceCounts()
	if dirs != 0 || quotas != 0 || policies != 0 || buckets != 0 || nfs != 0 || smb != 0 {
		t.Fatalf("full unbind left resources: dirs=%d quotas=%d policies=%d buckets=%d nfs=%d smb=%d",
			dirs, quotas, policies, buckets, nfs, smb)
	}
	if _, err := store.Get(ctx, rec.DatasetID); !errors.Is(err, ErrBindingNotFound) {
		t.Fatalf("record not removed after full unbind: %v", err)
	}
	// Repeating unbind is idempotent.
	if err := binder.UnbindDataset(ctx, rec.DatasetID, UnbindOptions{}); err != nil {
		t.Fatalf("idempotent unbind: %v", err)
	}

	// Full unbind with DeleteData=false keeps directory but removes protocol
	// bindings, quota, snapshot policy, and record.
	rec2, err := binder.BindDataset(ctx, spec)
	if err != nil {
		t.Fatalf("re-BindDataset: %v", err)
	}
	if err := binder.UnbindDataset(ctx, rec2.DatasetID, UnbindOptions{DeleteData: false}); err != nil {
		t.Fatalf("full unbind without delete data: %v", err)
	}
	dirs, quotas, policies, buckets, nfs, smb = backend.resourceCounts()
	if dirs != 1 || quotas != 0 || policies != 0 || buckets != 0 || nfs != 0 || smb != 0 {
		t.Fatalf("unbind without delete data left unexpected resources: dirs=%d quotas=%d policies=%d buckets=%d nfs=%d smb=%d",
			dirs, quotas, policies, buckets, nfs, smb)
	}
}

func TestConcurrentBindReconcileUnbindStress(t *testing.T) {
	ctx := context.Background()
	backend := newFakeBackend()
	store := NewMemoryBindingStore()
	binder := newTestBinder(backend, store, BinderOptions{
		AllowedBasePaths: []string{"/tenant-data"},
		Now:              func() time.Time { return time.Unix(1700000000, 0).UTC() },
	})

	const workers = 6
	const iterations = 12
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iterations*4)

	for w := 0; w < workers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			spec := policy.DatasetBindingSpec{
				DatasetID:        fmt.Sprintf("ds-stress-%d", w),
				FSPath:           fmt.Sprintf("/tenant-data/stress-%d/ds", w),
				BucketName:       fmt.Sprintf("bucket-stress-%d", w),
				NFSExportPath:    fmt.Sprintf("/exports/stress-%d", w),
				SMBShareName:     fmt.Sprintf("share-stress-%d", w),
				QuotaBytes:       int64(1<<30) + int64(w),
				SnapshotPolicyID: fmt.Sprintf("snap-stress-%d", w),
				Identity: policy.TenantIdentity{
					Namespace:   fmt.Sprintf("stress-%d", w),
					AuthID:      fmt.Sprintf("auth-stress-%d", w),
					UID:         uint32(1000 + w),
					GID:         uint32(2000 + w),
					DefaultMode: "0770",
				},
				AccessMode: "rw",
				Protocols:  []string{"s3", "nfs", "smb"},
			}

			for i := 0; i < iterations; i++ {
				// Concurrent idempotent binds and reconciles on the same ID.
				var inner sync.WaitGroup
				for g := 0; g < 4; g++ {
					g := g
					inner.Add(1)
					go func() {
						defer inner.Done()
						switch g % 2 {
						case 0:
							if _, err := binder.BindDataset(ctx, spec); err != nil &&
								!errors.Is(err, ErrBindingConflict) && !errors.Is(err, ErrBindingInProgress) {
								errCh <- fmt.Errorf("worker %d bind: %w", w, err)
							}
						case 1:
							if _, err := binder.ReconcileDataset(ctx, spec.DatasetID, true); err != nil &&
								!errors.Is(err, ErrBindingNotFound) && !errors.Is(err, ErrRootMismatch) &&
								!errors.Is(err, ErrBindingInProgress) {
								errCh <- fmt.Errorf("worker %d reconcile: %w", w, err)
							}
						}
					}()
				}
				inner.Wait()

				// Ensure active, then detach one protocol and reconcile.
				if _, err := binder.BindDataset(ctx, spec); err != nil &&
					!errors.Is(err, ErrBindingConflict) && !errors.Is(err, ErrBindingInProgress) {
					errCh <- fmt.Errorf("worker %d ensure bind: %w", w, err)
					continue
				}
				if err := binder.UnbindDataset(ctx, spec.DatasetID, UnbindOptions{Protocol: "s3", DeleteData: true}); err != nil &&
					!errors.Is(err, ErrProtocolNotBound) && !errors.Is(err, ErrBindingInProgress) &&
					!errors.Is(err, ErrBindingConflict) {
					errCh <- fmt.Errorf("worker %d unbind s3: %w", w, err)
				}
				var inner2 sync.WaitGroup
				for g := 0; g < 3; g++ {
					inner2.Add(1)
					go func() {
						defer inner2.Done()
						if _, err := binder.ReconcileDataset(ctx, spec.DatasetID, true); err != nil &&
							!errors.Is(err, ErrBindingNotFound) && !errors.Is(err, ErrRootMismatch) &&
							!errors.Is(err, ErrBindingInProgress) {
							errCh <- fmt.Errorf("worker %d reconcile after unbind: %w", w, err)
						}
					}()
				}
				inner2.Wait()

				if err := binder.UnbindDataset(ctx, spec.DatasetID, UnbindOptions{DeleteData: true}); err != nil &&
					!errors.Is(err, ErrBindingNotFound) && !errors.Is(err, ErrBindingInProgress) {
					errCh <- fmt.Errorf("worker %d final unbind: %w", w, err)
					continue
				}
			}
		}()
	}

	// A separate shared dataset ID is hammered by all workers concurrently
	// with conflicting operations to exercise per-ID serialization and CAS.
	sharedSpec := policy.DatasetBindingSpec{
		DatasetID:        "ds-shared-chaos",
		FSPath:           "/tenant-data/shared/ds",
		BucketName:       "bucket-shared",
		NFSExportPath:    "/exports/shared",
		SMBShareName:     "share-shared",
		QuotaBytes:       5 << 30,
		SnapshotPolicyID: "snap-shared",
		Identity: policy.TenantIdentity{
			Namespace: "shared", AuthID: "auth-shared",
			UID: 1200, GID: 2200, DefaultMode: "0770",
		},
		AccessMode: "rw",
		Protocols:  []string{"s3", "nfs"},
	}
	var chaos sync.WaitGroup
	for g := 0; g < 8; g++ {
		g := g
		chaos.Add(1)
		go func() {
			defer chaos.Done()
			for i := 0; i < 25; i++ {
				switch (g + i) % 3 {
				case 0:
					if _, err := binder.BindDataset(ctx, sharedSpec); err != nil &&
						!errors.Is(err, ErrBindingConflict) && !errors.Is(err, ErrBindingInProgress) {
						errCh <- fmt.Errorf("chaos bind: %w", err)
					}
				case 1:
					if _, err := binder.ReconcileDataset(ctx, sharedSpec.DatasetID, (g+i)%2 == 0); err != nil &&
						!errors.Is(err, ErrBindingNotFound) && !errors.Is(err, ErrRootMismatch) &&
						!errors.Is(err, ErrBindingInProgress) {
						errCh <- fmt.Errorf("chaos reconcile: %w", err)
					}
				case 2:
					if err := binder.UnbindDataset(ctx, sharedSpec.DatasetID, UnbindOptions{DeleteData: true}); err != nil &&
						!errors.Is(err, ErrBindingNotFound) && !errors.Is(err, ErrBindingInProgress) {
						errCh <- fmt.Errorf("chaos unbind: %w", err)
					}
				}
			}
		}()
	}
	chaos.Wait()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}

	// Final cleanup of the shared dataset, then verify no records remain.
	if err := binder.UnbindDataset(ctx, sharedSpec.DatasetID, UnbindOptions{DeleteData: true}); err != nil {
		t.Fatalf("shared cleanup: %v", err)
	}
	if all, err := store.List(ctx); err != nil {
		t.Fatalf("store.List: %v", err)
	} else if len(all) != 0 {
		t.Fatalf("stray records after stress cleanup: %d", len(all))
	}
	if dirs, quotas, policies, buckets, nfs, smb := backend.resourceCounts(); dirs+quotas+policies+buckets+nfs+smb != 0 {
		t.Fatalf("stray backend resources after stress cleanup: dirs=%d quotas=%d policies=%d buckets=%d nfs=%d smb=%d",
			dirs, quotas, policies, buckets, nfs, smb)
	}
}

func TestMemoryBindingStoreCAS(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryBindingStore()
	rec := &BindingRecord{
		DatasetID:       "ds-cas",
		Generation:      1,
		Revision:        1,
		ActiveProtocols: map[string]int{"s3": 1},
		CreatedAt:       time.Unix(100, 0).UTC(),
		UpdatedAt:       time.Unix(100, 0).UTC(),
		State:           StateCreating,
	}
	if err := store.Create(ctx, rec); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := store.Create(ctx, rec); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("duplicate Create error = %v", err)
	}
	// Mutating returned copies must not leak into the store.
	got, err := store.Get(ctx, rec.DatasetID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	got.ActiveProtocols["s3"] = 99
	again, _ := store.Get(ctx, rec.DatasetID)
	if again.ActiveProtocols["s3"] != 1 {
		t.Fatal("store record was mutated through returned copy")
	}

	next := rec.Clone()
	next.Revision = 2
	next.State = StateActive
	if err := store.CompareAndSwap(ctx, rec.DatasetID, 99, next); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("stale CAS error = %v", err)
	}
	if err := store.CompareAndSwap(ctx, rec.DatasetID, 1, next); err != nil {
		t.Fatalf("CAS: %v", err)
	}
	if err := store.Delete(ctx, rec.DatasetID, 1); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("stale Delete error = %v", err)
	}
	if err := store.Delete(ctx, rec.DatasetID, 2); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Get(ctx, rec.DatasetID); !errors.Is(err, ErrBindingNotFound) {
		t.Fatalf("Get after Delete error = %v", err)
	}
	if !strings.Contains(ErrRootMismatch.Error(), "root mismatch") {
		t.Fatal("unexpected sentinel text")
	}
}
