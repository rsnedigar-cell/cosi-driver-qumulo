package csidriver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

type fakeZeroCopyBackend struct {
	mu sync.Mutex

	snapshots map[string]qumulo.Snapshot
	attrs     map[string]qumulo.FileAttributes
	exports   map[string]qumulo.NFSExport
	pins      map[string]SnapshotPin
	nextPin   int
	data      map[string]string

	getSnapshotErr  error
	attrsErr        map[string]error
	ensureExportErr error
	getExportErr    error
	createPinErr    error
	deletePinErr    error
	listPinsErr     error
	deleteExportErr error
	exportWritable  bool

	getSnapshotCalls    int
	fileAttrsCalls      int
	ensureExportCalls   int
	getExportCalls      int
	createPinCalls      int
	deletePinCalls      int
	listPinsCalls       int
	deleteExportCalls   int
	deleteSnapshotCalls int
	copyCalls           int
	lastExportPath      string
	lastExportFSPath    string
}

func newFakeZeroCopyBackend() *fakeZeroCopyBackend {
	return &fakeZeroCopyBackend{
		snapshots: map[string]qumulo.Snapshot{},
		attrs:     map[string]qumulo.FileAttributes{},
		exports:   map[string]qumulo.NFSExport{},
		pins:      map[string]SnapshotPin{},
		data:      map[string]string{},
		attrsErr:  map[string]error{},
	}
}

func (f *fakeZeroCopyBackend) addSnapshot(snapshot qumulo.Snapshot) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snapshots[snapshot.IDString()] = snapshot
}

func (f *fakeZeroCopyBackend) addSource(sourcePath string, attrs qumulo.FileAttributes) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if attrs.Path == "" {
		attrs.Path = sourcePath
	}
	f.attrs[sourcePath] = attrs
}

func (f *fakeZeroCopyBackend) GetSnapshot(_ context.Context, snapshotID string) (*qumulo.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.getSnapshotCalls++
	if f.getSnapshotErr != nil {
		return nil, f.getSnapshotErr
	}
	snap, ok := f.snapshots[snapshotID]
	if !ok {
		return nil, fmt.Errorf("%w: snapshot %s", errSnapshotNotFound, snapshotID)
	}
	copySnap := snap
	return &copySnap, nil
}

func (f *fakeZeroCopyBackend) FileAttributes(_ context.Context, fsPath string) (*qumulo.FileAttributes, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fileAttrsCalls++
	if err := f.attrsErr[fsPath]; err != nil {
		return nil, err
	}
	attrs, ok := f.attrs[fsPath]
	if !ok {
		return nil, fmt.Errorf("%w: path %s", errVolumeNotFound, fsPath)
	}
	copyAttrs := attrs
	return &copyAttrs, nil
}

func (f *fakeZeroCopyBackend) EnsureROExport(_ context.Context, exportPath, fsPath string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ensureExportCalls++
	f.lastExportPath = exportPath
	f.lastExportFSPath = fsPath
	if f.ensureExportErr != nil {
		return "", f.ensureExportErr
	}
	export, ok := f.exports[exportPath]
	if !ok {
		export = qumulo.NFSExport{
			ID:         fmt.Sprintf("export-%d", len(f.exports)+1),
			ExportPath: exportPath,
		}
	}
	export.FSPath = fsPath
	export.Restrictions = []qumulo.NFSRestriction{{ReadOnly: !f.exportWritable}}
	f.exports[exportPath] = export
	return exportPath, nil
}

func (f *fakeZeroCopyBackend) GetExport(_ context.Context, exportPath string) (*qumulo.NFSExport, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.getExportCalls++
	if f.getExportErr != nil {
		return nil, f.getExportErr
	}
	export, ok := f.exports[exportPath]
	if !ok {
		return nil, errors.New("export not found")
	}
	copyExport := export
	copyExport.Restrictions = append([]qumulo.NFSRestriction(nil), export.Restrictions...)
	return &copyExport, nil
}

func (f *fakeZeroCopyBackend) CreatePin(_ context.Context, pin SnapshotPin) (*SnapshotPin, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.createPinCalls++
	if f.createPinErr != nil {
		return nil, f.createPinErr
	}
	for _, existing := range f.pins {
		if existing.SnapshotID == pin.SnapshotID && existing.VolumeID == pin.VolumeID {
			copyPin := existing
			return &copyPin, nil
		}
	}
	f.nextPin++
	pin.ID = fmt.Sprintf("pin-%d", f.nextPin)
	pin.PinID = pin.ID
	f.pins[pin.ID] = pin
	copyPin := pin
	return &copyPin, nil
}

func (f *fakeZeroCopyBackend) DeletePin(_ context.Context, pinID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletePinCalls++
	if f.deletePinErr != nil {
		return f.deletePinErr
	}
	delete(f.pins, pinID)
	return nil
}

func (f *fakeZeroCopyBackend) ListPins(_ context.Context, snapshotID string) ([]SnapshotPin, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listPinsCalls++
	if f.listPinsErr != nil {
		return nil, f.listPinsErr
	}
	var out []SnapshotPin
	for _, pin := range f.pins {
		if snapshotID == "" || pin.SnapshotID == snapshotID {
			out = append(out, pin)
		}
	}
	return out, nil
}

func (f *fakeZeroCopyBackend) DeleteROExport(_ context.Context, exportPath string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteExportCalls++
	if f.deleteExportErr != nil {
		return f.deleteExportErr
	}
	delete(f.exports, exportPath)
	return nil
}

// DeleteSnapshot is deliberately outside ZeroCopySnapshotBackend. The manager
// cannot reach it through its narrow interface; this method lets tests assert
// that no snapshot deletion was performed.
func (f *fakeZeroCopyBackend) DeleteSnapshot(_ context.Context, snapshotID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteSnapshotCalls++
	delete(f.snapshots, snapshotID)
	return nil
}

func (f *fakeZeroCopyBackend) counts() (pins, exports, deleteSnapshot, copy int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.pins), len(f.exports), f.deleteSnapshotCalls, f.copyCalls
}

func (f *fakeZeroCopyBackend) snapshotPresent(snapshotID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.snapshots[snapshotID]
	return ok
}

func (f *fakeZeroCopyBackend) sourceData(path string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.data[path]
}

func (f *fakeZeroCopyBackend) getLastExportFSPath() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastExportFSPath
}

func (f *fakeZeroCopyBackend) export(snapshotExportPath string) (qumulo.NFSExport, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	export, ok := f.exports[snapshotExportPath]
	return export, ok
}

func (f *fakeZeroCopyBackend) setExportWritable(writable bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exportWritable = writable
}

func (f *fakeZeroCopyBackend) setEnsureExportErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ensureExportErr = err
}

func (f *fakeZeroCopyBackend) setListPinsErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listPinsErr = err
}

func (f *fakeZeroCopyBackend) setDeleteExportErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteExportErr = err
}

func (f *fakeZeroCopyBackend) setDeletePinErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletePinErr = err
}

type fakeZeroCopyCloneBackend struct {
	*fakeZeroCopyBackend
	treeCloneErr   error
	treeCloneCalls int
	treeCloneArgs  []string
}

func (f *fakeZeroCopyCloneBackend) TreeClone(_ context.Context, snapshotID, sourceDirID, destParentID, destName string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.treeCloneCalls++
	f.treeCloneArgs = []string{snapshotID, sourceDirID, destParentID, destName}
	return f.treeCloneErr
}

func newZeroCopyTestFixture(t *testing.T) (*fakeZeroCopyBackend, *ZeroCopySnapshotManager) {
	t.Helper()
	backend := newFakeZeroCopyBackend()
	backend.addSnapshot(qumulo.Snapshot{
		ID:           1,
		Name:         "1-csi-abcdef0123456789",
		Timestamp:    "2026-12-20T00:00:00Z",
		SourceFileID: "dir-1",
	})
	backend.addSource("/vol/src", qumulo.FileAttributes{
		ID:   "dir-1",
		Path: "/vol/src",
		Type: qumulo.FileTypeDirectory,
	})
	backend.mu.Lock()
	backend.data["/vol/src/file.txt"] = "source-data-must-survive"
	backend.mu.Unlock()
	return backend, NewZeroCopySnapshotManager(backend)
}

func validZeroCopyRequest() ZeroCopyProvisionRequest {
	return ZeroCopyProvisionRequest{
		VolumeID:                  "zc-vol-1",
		SnapshotID:                "1",
		SourcePath:                "/vol/src",
		ExpectedSourceDirectoryID: "dir-1",
		ExportPath:                "/exports/zc-1",
		MountOptions:              []string{"nosuid", "nodev"},
	}
}

func zeroCopyContainsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func zeroCopyMountCapability(mode csi.VolumeCapability_AccessMode_Mode) *csi.VolumeCapability {
	return &csi.VolumeCapability{
		AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{}},
		AccessMode: &csi.VolumeCapability_AccessMode{Mode: mode},
	}
}

func TestZeroCopyValidateReadOnlyCapabilities(t *testing.T) {
	for _, mode := range []csi.VolumeCapability_AccessMode_Mode{
		csi.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY,
		csi.VolumeCapability_AccessMode_SINGLE_NODE_READER_ONLY,
	} {
		caps := []*csi.VolumeCapability{zeroCopyMountCapability(mode)}
		if err := ValidateReadOnlyCapabilities(caps); err != nil {
			t.Fatalf("read-only mode %s rejected: %v", mode, err)
		}
		if err := NewZeroCopySnapshotManager(nil).ValidateReadOnlyCapabilities(caps); err != nil {
			t.Fatalf("manager method rejected read-only mode %s: %v", mode, err)
		}
	}

	// Mixed capabilities are only accepted if every capability is read-only.
	if err := ValidateReadOnlyCapabilities([]*csi.VolumeCapability{
		zeroCopyMountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY),
		zeroCopyMountCapability(csi.VolumeCapability_AccessMode_SINGLE_NODE_READER_ONLY),
	}); err != nil {
		t.Fatalf("mixed read-only capabilities rejected: %v", err)
	}

	rejected := []struct {
		name string
		caps []*csi.VolumeCapability
	}{
		{"empty", nil},
		{"nil capability", []*csi.VolumeCapability{nil}},
		{"missing access mode", []*csi.VolumeCapability{{AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{}}}}},
		{"unknown mode", []*csi.VolumeCapability{zeroCopyMountCapability(csi.VolumeCapability_AccessMode_UNKNOWN)}},
		{"single node writer", []*csi.VolumeCapability{zeroCopyMountCapability(csi.VolumeCapability_AccessMode_SINGLE_NODE_WRITER)}},
		{"multi node single writer", []*csi.VolumeCapability{zeroCopyMountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_SINGLE_WRITER)}},
		{"multi node multi writer", []*csi.VolumeCapability{zeroCopyMountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER)}},
		{"read-only plus writer", []*csi.VolumeCapability{
			zeroCopyMountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY),
			zeroCopyMountCapability(csi.VolumeCapability_AccessMode_SINGLE_NODE_WRITER),
		}},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateReadOnlyCapabilities(tc.caps)
			if err == nil {
				t.Fatal("writable or invalid capability accepted")
			}
			if !errors.Is(err, ErrReadOnlyModeRequired) {
				t.Fatalf("error = %v, want ErrReadOnlyModeRequired", err)
			}
		})
	}
}

func TestZeroCopyProvisionReadsSnapshotWithoutCopyingData(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	req := validZeroCopyRequest()
	req.MountOptions = []string{"nosuid", "ro", "nodev"}

	vol, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), req)
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	if !vol.ReadOnly {
		t.Fatal("provisioned volume is not read-only")
	}
	if vol.VolumeID != req.VolumeID || vol.SnapshotID != "1" || vol.PinID == "" {
		t.Fatalf("unexpected volume identity: %+v", vol)
	}
	if vol.SnapshotPath != "/vol/src/.snapshot/1-csi-abcdef0123456789" {
		t.Fatalf("snapshot path = %q", vol.SnapshotPath)
	}
	if vol.ExportPath != "/exports/zc-1" {
		t.Fatalf("export path = %q", vol.ExportPath)
	}
	if !zeroCopyContainsString(vol.MountOptions, "ro") {
		t.Fatalf("mount options %v do not include ro", vol.MountOptions)
	}
	if zeroCopyContainsString(vol.MountOptions, "rw") {
		t.Fatalf("mount options %v include rw", vol.MountOptions)
	}
	roCount := 0
	for _, option := range vol.MountOptions {
		if option == "ro" {
			roCount++
		}
	}
	if roCount != 1 {
		t.Fatalf("mount options %v contain %d ro entries, want 1", vol.MountOptions, roCount)
	}
	if backend.getLastExportFSPath() != vol.SnapshotPath {
		t.Fatalf("export filesystem path = %q, want %q", backend.getLastExportFSPath(), vol.SnapshotPath)
	}
	export, ok := backend.export(vol.ExportPath)
	if !ok || export.FSPath != vol.SnapshotPath || len(export.Restrictions) == 0 || !export.Restrictions[0].ReadOnly {
		t.Fatalf("unexpected export: %+v present=%v", export, ok)
	}
	pins, exports, deleteSnapshots, copies := backend.counts()
	if pins != 1 || exports != 1 {
		t.Fatalf("pins=%d exports=%d, want 1 each", pins, exports)
	}
	if deleteSnapshots != 0 || copies != 0 {
		t.Fatalf("deleteSnapshotCalls=%d copyCalls=%d, want 0", deleteSnapshots, copies)
	}
	if !backend.snapshotPresent("1") {
		t.Fatal("snapshot disappeared during zero-copy provisioning")
	}
	if got := backend.sourceData("/vol/src/file.txt"); got != "source-data-must-survive" {
		t.Fatalf("source data changed: %q", got)
	}
}

func TestZeroCopyProvisionDefaultsAndAliases(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	req := validZeroCopyRequest()
	req.VolumeID = "zc-alias"
	req.SourceDirectoryID = req.ExpectedSourceDirectoryID
	req.ExpectedSourceDirectoryID = ""
	req.ExportPath = ""
	req.MountOptions = nil
	req.VolumeCapabilities = []*csi.VolumeCapability{
		zeroCopyMountCapability(csi.VolumeCapability_AccessMode_SINGLE_NODE_READER_ONLY),
	}

	vol, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), req)
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	if vol.ExportPath == "" || !strings.HasPrefix(vol.ExportPath, "/") {
		t.Fatalf("default export path is invalid: %q", vol.ExportPath)
	}
	if len(vol.MountOptions) != 1 || vol.MountOptions[0] != "ro" {
		t.Fatalf("default mount options = %v, want [ro]", vol.MountOptions)
	}
	if _, ok := backend.export(vol.ExportPath); !ok {
		t.Fatal("default export was not created")
	}
}

func TestZeroCopyProvisionRejectsWritableMountOptionsAndCapabilities(t *testing.T) {
	mountCases := [][]string{
		{"rw"},
		{"ro,rw"},
		{"nosuid", "RW"},
		{"rw=1"},
		{"nodev, rw ,nosuid"},
	}
	for _, options := range mountCases {
		t.Run(strings.Join(options, "_"), func(t *testing.T) {
			backend, manager := newZeroCopyTestFixture(t)
			req := validZeroCopyRequest()
			req.MountOptions = options
			_, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), req)
			if err == nil || !errors.Is(err, ErrReadOnlyMountRequired) {
				t.Fatalf("error = %v, want ErrReadOnlyMountRequired", err)
			}
			pins, exports, _, _ := backend.counts()
			if pins != 0 || exports != 0 {
				t.Fatalf("writable mount leaked pin/export: pins=%d exports=%d", pins, exports)
			}
		})
	}

	backend, manager := newZeroCopyTestFixture(t)
	req := validZeroCopyRequest()
	req.VolumeCapabilities = []*csi.VolumeCapability{
		zeroCopyMountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER),
	}
	if _, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), req); err == nil || !errors.Is(err, ErrReadOnlyModeRequired) {
		t.Fatalf("error = %v, want ErrReadOnlyModeRequired", err)
	}
	pins, exports, _, _ := backend.counts()
	if pins != 0 || exports != 0 {
		t.Fatalf("writable capability leaked pin/export: pins=%d exports=%d", pins, exports)
	}
}

func TestZeroCopyProvisionPathTraversalAndIdentityValidation(t *testing.T) {
	badSourcePaths := []string{
		"",
		"/",
		"vol/src",
		"/vol/src/",
		"/vol/src/../other",
		"/vol/./src",
		"/vol/src/.snapshot/1",
		"/vol/src\x00evil",
		"/vol/src\n",
	}
	for _, sourcePath := range badSourcePaths {
		t.Run("source_"+fmt.Sprintf("%q", sourcePath), func(t *testing.T) {
			backend, manager := newZeroCopyTestFixture(t)
			req := validZeroCopyRequest()
			req.SourcePath = sourcePath
			if _, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), req); !errors.Is(err, ErrUnsafeZeroCopyPath) {
				t.Fatalf("error = %v, want ErrUnsafeZeroCopyPath", err)
			}
			pins, exports, _, _ := backend.counts()
			if pins != 0 || exports != 0 {
				t.Fatalf("unsafe path leaked pin/export: pins=%d exports=%d", pins, exports)
			}
		})
	}

	badSnapshotNames := []string{
		"../escape",
		"a/b",
		"..",
		".",
		".snapshot",
		"evil\\path",
		"bad\x00name",
		"bad\nname",
	}
	for _, name := range badSnapshotNames {
		t.Run("snapshot_name_"+fmt.Sprintf("%q", name), func(t *testing.T) {
			backend, manager := newZeroCopyTestFixture(t)
			backend.addSnapshot(qumulo.Snapshot{
				ID:           1,
				Name:         name,
				Timestamp:    "2026-12-20T00:00:00Z",
				SourceFileID: "dir-1",
			})
			if _, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), validZeroCopyRequest()); !errors.Is(err, ErrUnsafeZeroCopyPath) {
				t.Fatalf("error = %v, want ErrUnsafeZeroCopyPath", err)
			}
			pins, exports, _, _ := backend.counts()
			if pins != 0 || exports != 0 {
				t.Fatalf("unsafe snapshot name leaked pin/export: pins=%d exports=%d", pins, exports)
			}
		})
	}

	t.Run("snapshot missing", func(t *testing.T) {
		_, manager := newZeroCopyTestFixture(t)
		req := validZeroCopyRequest()
		req.SnapshotID = "99"
		if _, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), req); !errors.Is(err, errSnapshotNotFound) {
			t.Fatalf("error = %v, want errSnapshotNotFound", err)
		}
	})

	t.Run("snapshot in delete", func(t *testing.T) {
		backend, manager := newZeroCopyTestFixture(t)
		backend.addSnapshot(qumulo.Snapshot{ID: 1, Name: "1-csi-abc", SourceFileID: "dir-1", InDelete: true})
		if _, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), validZeroCopyRequest()); !errors.Is(err, errSnapshotDeleting) {
			t.Fatalf("error = %v, want errSnapshotDeleting", err)
		}
		pins, _, _, _ := backend.counts()
		if pins != 0 {
			t.Fatal("in-delete snapshot created a pin")
		}
	})

	t.Run("snapshot source directory mismatch", func(t *testing.T) {
		backend, manager := newZeroCopyTestFixture(t)
		req := validZeroCopyRequest()
		req.ExpectedSourceDirectoryID = "dir-other"
		if _, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), req); !errors.Is(err, errSnapshotIdentity) {
			t.Fatalf("error = %v, want errSnapshotIdentity", err)
		}
		pins, _, _, _ := backend.counts()
		if pins != 0 {
			t.Fatal("mismatched snapshot created a pin")
		}
	})

	t.Run("snapshot identity mismatch", func(t *testing.T) {
		backend, manager := newZeroCopyTestFixture(t)
		backend.mu.Lock()
		backend.snapshots["1"] = qumulo.Snapshot{ID: 2, Name: "2-csi-abc", SourceFileID: "dir-1"}
		backend.mu.Unlock()
		if _, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), validZeroCopyRequest()); !errors.Is(err, errSnapshotIdentity) {
			t.Fatalf("error = %v, want errSnapshotIdentity", err)
		}
		pins, _, _, _ := backend.counts()
		if pins != 0 {
			t.Fatal("mismatched snapshot ID created a pin")
		}
	})

	t.Run("source path resolves to wrong directory", func(t *testing.T) {
		backend, manager := newZeroCopyTestFixture(t)
		backend.addSource("/vol/src", qumulo.FileAttributes{ID: "dir-other", Path: "/vol/src", Type: qumulo.FileTypeDirectory})
		req := validZeroCopyRequest()
		req.SourcePath = "/vol/src"
		if _, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), req); !errors.Is(err, errSnapshotIdentity) {
			t.Fatalf("error = %v, want errSnapshotIdentity", err)
		}
		pins, exports, _, _ := backend.counts()
		if pins != 0 || exports != 0 {
			t.Fatalf("wrong source directory leaked pin/export: pins=%d exports=%d", pins, exports)
		}
	})
}

func TestZeroCopyProvisionRollsBackPinOnExportFailure(t *testing.T) {
	t.Run("ensure export failure", func(t *testing.T) {
		backend, manager := newZeroCopyTestFixture(t)
		backend.setEnsureExportErr(errors.New("export create failed"))
		if _, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), validZeroCopyRequest()); err == nil {
			t.Fatal("provision succeeded despite export failure")
		}
		pins, _, _, _ := backend.counts()
		if pins != 0 {
			t.Fatalf("failed provision leaked %d pins", pins)
		}
	})

	t.Run("writable export rejected", func(t *testing.T) {
		backend, manager := newZeroCopyTestFixture(t)
		backend.setExportWritable(true)
		_, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), validZeroCopyRequest())
		if err == nil || !errors.Is(err, ErrReadOnlyExportRequired) {
			t.Fatalf("error = %v, want ErrReadOnlyExportRequired", err)
		}
		pins, exports, _, _ := backend.counts()
		if pins != 0 {
			t.Fatalf("writable export leaked %d pins", pins)
		}
		if exports != 0 {
			t.Fatalf("writable export leaked %d exports", exports)
		}
	})
}

func TestZeroCopyPinLifecycleAndSnapshotDeletionGuard(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	ctx := context.Background()

	vol, err := manager.ProvisionReadOnlySnapshotVolume(ctx, validZeroCopyRequest())
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	if err := manager.CanDeleteSnapshot(ctx, "1"); !errors.Is(err, ErrSnapshotPinned) {
		t.Fatalf("pinned snapshot deletion check = %v, want ErrSnapshotPinned", err)
	}
	if err := manager.CanDeleteSnapshot(ctx, "2"); err != nil {
		t.Fatalf("unrelated snapshot deletion check = %v", err)
	}
	backend.setListPinsErr(errors.New("pin listing unavailable"))
	if err := manager.CanDeleteSnapshot(ctx, "1"); err == nil || errors.Is(err, ErrSnapshotPinned) {
		t.Fatalf("listing failure must fail closed with a listing error, got %v", err)
	}
	backend.setListPinsErr(nil)

	if err := manager.DeleteReadOnlySnapshotVolume(ctx, *vol); err != nil {
		t.Fatalf("delete zero-copy volume: %v", err)
	}
	pins, exports, deleteSnapshots, copies := backend.counts()
	if pins != 0 || exports != 0 {
		t.Fatalf("after delete: pins=%d exports=%d, want 0", pins, exports)
	}
	if deleteSnapshots != 0 || copies != 0 {
		t.Fatalf("delete touched snapshot/data: deleteSnapshotCalls=%d copyCalls=%d", deleteSnapshots, copies)
	}
	if !backend.snapshotPresent("1") {
		t.Fatal("zero-copy volume deletion removed the underlying snapshot")
	}
	if got := backend.sourceData("/vol/src/file.txt"); got != "source-data-must-survive" {
		t.Fatalf("zero-copy volume deletion changed source data: %q", got)
	}
	if err := manager.CanDeleteSnapshot(ctx, "1"); err != nil {
		t.Fatalf("unpinned snapshot still blocked: %v", err)
	}

	// Deleting an already-deleted zero-copy volume is idempotent.
	if err := manager.DeleteReadOnlySnapshotVolume(ctx, *vol); err != nil {
		t.Fatalf("idempotent delete: %v", err)
	}
}

func TestZeroCopyDeleteKeepsPinWhenExportCleanupFails(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	ctx := context.Background()
	vol, err := manager.ProvisionReadOnlySnapshotVolume(ctx, validZeroCopyRequest())
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	backend.setDeleteExportErr(errors.New("export delete failed"))
	if err := manager.DeleteReadOnlySnapshotVolume(ctx, *vol); err == nil {
		t.Fatal("delete succeeded despite export cleanup failure")
	}
	if err := manager.CanDeleteSnapshot(ctx, "1"); !errors.Is(err, ErrSnapshotPinned) {
		t.Fatalf("snapshot must remain pinned after failed export cleanup: %v", err)
	}
	backend.setDeleteExportErr(nil)
	if err := manager.DeleteReadOnlySnapshotVolume(ctx, *vol); err != nil {
		t.Fatalf("delete after cleanup recovery: %v", err)
	}
	if err := manager.CanDeleteSnapshot(ctx, "1"); err != nil {
		t.Fatalf("snapshot still pinned: %v", err)
	}
}

func TestZeroCopyConcurrentPinUnpinAndDeleteGuard(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	ctx := context.Background()
	const workers = 8
	const iterations = 20

	done := make(chan struct{})
	var readerWG sync.WaitGroup
	var readerErr error
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			if err := manager.CanDeleteSnapshot(ctx, "1"); err != nil && !errors.Is(err, ErrSnapshotPinned) {
				readerErr = err
				return
			}
		}
	}()

	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for iteration := 0; iteration < iterations; iteration++ {
				req := validZeroCopyRequest()
				req.VolumeID = fmt.Sprintf("zc-vol-%d-%d", worker, iteration)
				req.ExportPath = fmt.Sprintf("/exports/zc-%d-%d", worker, iteration)
				vol, err := manager.ProvisionReadOnlySnapshotVolume(ctx, req)
				if err != nil {
					errCh <- fmt.Errorf("worker %d iteration %d provision: %w", worker, iteration, err)
					return
				}
				if !vol.ReadOnly || !zeroCopyContainsString(vol.MountOptions, "ro") {
					errCh <- fmt.Errorf("worker %d iteration %d did not get a read-only volume", worker, iteration)
					return
				}
				if err := manager.CanDeleteSnapshot(ctx, "1"); !errors.Is(err, ErrSnapshotPinned) {
					errCh <- fmt.Errorf("worker %d iteration %d pinned delete check = %v", worker, iteration, err)
					return
				}
				if err := manager.DeleteReadOnlySnapshotVolume(ctx, *vol); err != nil {
					errCh <- fmt.Errorf("worker %d iteration %d delete: %w", worker, iteration, err)
					return
				}
			}
		}(worker)
	}
	wg.Wait()
	close(done)
	readerWG.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
	if readerErr != nil {
		t.Fatalf("concurrent CanDeleteSnapshot failed: %v", readerErr)
	}
	pins, exports, deleteSnapshots, copies := backend.counts()
	if pins != 0 || exports != 0 {
		t.Fatalf("after stress: pins=%d exports=%d, want 0", pins, exports)
	}
	if deleteSnapshots != 0 || copies != 0 {
		t.Fatalf("stress deleted/copied snapshot data: deleteSnapshotCalls=%d copyCalls=%d", deleteSnapshots, copies)
	}
	if err := manager.CanDeleteSnapshot(ctx, "1"); err != nil {
		t.Fatalf("snapshot still pinned after stress: %v", err)
	}
	if !backend.snapshotPresent("1") {
		t.Fatal("snapshot disappeared during stress test")
	}
	if got := backend.sourceData("/vol/src/file.txt"); got != "source-data-must-survive" {
		t.Fatalf("source data changed during stress: %q", got)
	}
}

func TestZeroCopyInstantForkFallbackWhenTreeCloneUnsupported(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	req := InstantForkRequest{
		SnapshotID:   "1",
		SourceDirID:  "dir-1",
		DestParentID: "dir-2",
		DestName:     "forked",
	}
	result, err := manager.TryInstantFork(context.Background(), req)
	if result != nil {
		t.Fatalf("unsupported tree-clone returned result: %+v", result)
	}
	if err != ErrTreeCloneUnsupported && !errors.Is(err, ErrTreeCloneUnsupported) {
		t.Fatalf("error = %v, want ErrTreeCloneUnsupported", err)
	}
	pins, exports, _, _ := backend.counts()
	if pins != 0 || exports != 0 {
		t.Fatalf("unsupported fork had side effects: pins=%d exports=%d", pins, exports)
	}
}

func TestZeroCopyInstantForkSuccessAndErrorHandling(t *testing.T) {
	base, _ := newZeroCopyTestFixture(t)
	clone := &fakeZeroCopyCloneBackend{fakeZeroCopyBackend: base}
	manager := NewZeroCopySnapshotManager(clone)
	ctx := context.Background()

	req := InstantForkRequest{
		SnapshotID:          "1",
		SourceDirectoryID:   "dir-1",
		DestinationParentID: "dir-2",
		DestinationName:     "forked",
	}
	result, err := manager.TryInstantFork(ctx, req)
	if err != nil {
		t.Fatalf("instant fork: %v", err)
	}
	if result == nil || !result.TreeCloned {
		t.Fatalf("unexpected instant fork result: %+v", result)
	}
	if result.SnapshotID != "1" || result.SourceDirID != "dir-1" || result.DestParentID != "dir-2" || result.DestName != "forked" {
		t.Fatalf("instant fork result fields = %+v", result)
	}
	clone.mu.Lock()
	calls := clone.treeCloneCalls
	args := append([]string(nil), clone.treeCloneArgs...)
	clone.mu.Unlock()
	if calls != 1 || len(args) != 4 || args[0] != "1" || args[1] != "dir-1" || args[2] != "dir-2" || args[3] != "forked" {
		t.Fatalf("TreeClone calls=%d args=%v", calls, args)
	}

	clone.mu.Lock()
	clone.treeCloneErr = fmt.Errorf("core 7.9: %w", ErrTreeCloneUnsupported)
	clone.mu.Unlock()
	result, err = manager.TryInstantFork(ctx, req)
	if result != nil || (err != ErrTreeCloneUnsupported && !errors.Is(err, ErrTreeCloneUnsupported)) {
		t.Fatalf("wrapped unsupported returned result=%+v err=%v", result, err)
	}

	clone.mu.Lock()
	clone.treeCloneErr = errors.New("clone destination exists")
	clone.mu.Unlock()
	result, err = manager.TryInstantFork(ctx, req)
	if result != nil || err == nil || errors.Is(err, ErrTreeCloneUnsupported) {
		t.Fatalf("clone failure returned result=%+v err=%v", result, err)
	}

	clone.mu.Lock()
	clone.treeCloneErr = nil
	clone.treeCloneCalls = 0
	clone.mu.Unlock()
	badReq := req
	badReq.DestinationName = "../escape"
	result, err = manager.TryInstantFork(ctx, badReq)
	if result != nil || !errors.Is(err, ErrUnsafeZeroCopyPath) {
		t.Fatalf("unsafe fork destination returned result=%+v err=%v", result, err)
	}
	clone.mu.Lock()
	calls = clone.treeCloneCalls
	clone.mu.Unlock()
	if calls != 0 {
		t.Fatalf("unsafe fork invoked TreeClone %d times", calls)
	}
}
