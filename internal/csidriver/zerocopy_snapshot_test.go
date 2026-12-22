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
	pinStates map[string]SnapshotPinState
	data      map[string]string

	getSnapshotErr    error
	attrsErr          map[string]error
	ensureExportErr   error
	getExportErr      error
	getPinStateErr    error
	updatePinStateErr error
	deleteExportErr   error
	exportWritable    bool
	exportMutate      func(*qumulo.NFSExport)

	getSnapshotCalls    int
	fileAttrsCalls      int
	ensureExportCalls   int
	getExportCalls      int
	getPinStateCalls    int
	updatePinStateCalls int
	deleteExportCalls   int
	deleteSnapshotCalls int
	copyCalls           int
	lastExportPath      string
	lastExportFSPath    string
	lastExportRequest   qumulo.NFSExportRequest
}

func newFakeZeroCopyBackend() *fakeZeroCopyBackend {
	return &fakeZeroCopyBackend{
		snapshots: map[string]qumulo.Snapshot{},
		attrs:     map[string]qumulo.FileAttributes{},
		exports:   map[string]qumulo.NFSExport{},
		pinStates: map[string]SnapshotPinState{},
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
	export.Description = zeroCopyExportOwnership
	export.Restrictions = []qumulo.NFSRestriction{{
		HostRestrictions:           []string{"192.0.2.1/32"},
		RequirePrivilegedPort:      true,
		ReadOnly:                   !f.exportWritable,
		RequiredAuthenticationMode: qumulo.NFSAuthKRB5P,
		UserMapping:                qumulo.NFSMapAll,
		MapToUser:                  &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityUID, IDValue: "65534"},
		MapToGroup:                 &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityGID, IDValue: "65534"},
	}}
	if f.exportMutate != nil {
		f.exportMutate(&export)
	}
	f.exports[exportPath] = export
	return exportPath, nil
}

func (f *fakeZeroCopyBackend) EnsureROExportSecure(ctx context.Context, req qumulo.NFSExportRequest) (*qumulo.NFSExport, error) {
	f.mu.Lock()
	f.lastExportRequest = req
	f.mu.Unlock()
	if _, err := f.EnsureROExport(ctx, req.ExportPath, req.FSPath); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	export := f.exports[req.ExportPath]
	// Preserve the fixture's writable-export fault injection while otherwise
	// applying the exact desired policy supplied by the manager.
	if !f.exportWritable {
		export.Restrictions = append([]qumulo.NFSRestriction(nil), req.Restrictions...)
		if f.exportMutate != nil {
			f.exportMutate(&export)
		}
	}
	f.exports[req.ExportPath] = export
	copy := export
	return &copy, nil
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

func (f *fakeZeroCopyBackend) GetPinState(_ context.Context, snapshotID string) (*SnapshotPinState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.getPinStateCalls++
	if f.getPinStateErr != nil {
		return nil, f.getPinStateErr
	}
	state, ok := f.pinStates[snapshotID]
	if !ok {
		return &SnapshotPinState{SnapshotID: snapshotID, Pins: map[string]SnapshotPin{}}, nil
	}
	return cloneZeroCopyPinState(&state), nil
}

func (f *fakeZeroCopyBackend) UpdatePinState(_ context.Context, snapshotID string, state *SnapshotPinState, expectedRevision int64) (*SnapshotPinState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updatePinStateCalls++
	if f.updatePinStateErr != nil {
		return nil, f.updatePinStateErr
	}
	currentRevision := int64(0)
	if existing, ok := f.pinStates[snapshotID]; ok {
		currentRevision = existing.Revision
	}
	if expectedRevision != currentRevision {
		return nil, fmt.Errorf("%w: snapshot %s expected revision %d, current %d",
			ErrPinConflict, snapshotID, expectedRevision, currentRevision)
	}
	if state == nil {
		return nil, errors.New("nil pin state")
	}
	if state.SnapshotID != "" && state.SnapshotID != snapshotID {
		return nil, fmt.Errorf("pin state snapshot %q does not match %q", state.SnapshotID, snapshotID)
	}
	next := cloneZeroCopyPinState(state)
	next.SnapshotID = snapshotID
	next.Revision = currentRevision + 1
	f.pinStates[snapshotID] = *cloneZeroCopyPinState(next)
	return cloneZeroCopyPinState(next), nil
}

func (f *fakeZeroCopyBackend) DeleteROExportIfMatch(_ context.Context, exportPath, exportID, ifMatch string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteExportCalls++
	if f.deleteExportErr != nil {
		return f.deleteExportErr
	}
	export, ok := f.exports[exportPath]
	if !ok {
		return nil
	}
	if export.ID != exportID || (ifMatch != "" && export.ETag != ifMatch) {
		return fmt.Errorf("%w: export identity changed before deletion", errVolumeIdentityChanged)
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
	for _, state := range f.pinStates {
		pins += len(state.Pins)
	}
	return pins, len(f.exports), f.deleteSnapshotCalls, f.copyCalls
}

func (f *fakeZeroCopyBackend) pinState(snapshotID string) SnapshotPinState {
	f.mu.Lock()
	defer f.mu.Unlock()
	state, ok := f.pinStates[snapshotID]
	if !ok {
		return SnapshotPinState{SnapshotID: snapshotID, Pins: map[string]SnapshotPin{}}
	}
	return *cloneZeroCopyPinState(&state)
}

func (f *fakeZeroCopyBackend) seedPin(snapshotID string, pin SnapshotPin) {
	f.mu.Lock()
	defer f.mu.Unlock()
	state, ok := f.pinStates[snapshotID]
	if !ok {
		state = SnapshotPinState{SnapshotID: snapshotID, Pins: map[string]SnapshotPin{}}
	}
	state = *cloneZeroCopyPinState(&state)
	if state.Pins == nil {
		state.Pins = map[string]SnapshotPin{}
	}
	pinID := snapshotPinID(pin)
	if pinID == "" {
		pinID = zeroCopyPinID(snapshotID, pin.VolumeID)
		pin.ID = pinID
		pin.PinID = pinID
	}
	state.Pins[pinID] = pin
	state.Revision++
	f.pinStates[snapshotID] = state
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
	f.getPinStateErr = err
}

func (f *fakeZeroCopyBackend) setGetPinStateErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.getPinStateErr = err
}

func (f *fakeZeroCopyBackend) setUpdatePinStateErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updatePinStateErr = err
}

func (f *fakeZeroCopyBackend) setDeleteExportErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteExportErr = err
}

func (f *fakeZeroCopyBackend) setExportMutate(mutate func(*qumulo.NFSExport)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exportMutate = mutate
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
	backend.addSource("/vol/src/.snapshot/1-csi-abcdef0123456789", qumulo.FileAttributes{
		ID:   "dir-1",
		Path: "/vol/src/.snapshot/1-csi-abcdef0123456789",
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
		AllowedNetworks:           []string{"192.0.2.1/32"},
		MountOptions:              []string{"nosuid", "nodev"},
		VolumeCapabilities: []*csi.VolumeCapability{
			zeroCopyMountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY),
		},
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
		{"block access type", []*csi.VolumeCapability{{
			AccessType: &csi.VolumeCapability_Block{Block: &csi.VolumeCapability_BlockVolume{}},
			AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY},
		}}},
		{"missing access type", []*csi.VolumeCapability{{
			AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY},
		}}},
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

func TestZeroCopyPinStateRevisionCASAndDeletionProtocol(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	ctx := context.Background()

	stale := &SnapshotPinState{SnapshotID: "1", Pins: map[string]SnapshotPin{}}
	if _, err := backend.UpdatePinState(ctx, "1", stale, 5); err == nil || !errors.Is(err, ErrPinConflict) {
		t.Fatalf("stale revision update = %v, want ErrPinConflict", err)
	}

	vol, err := manager.ProvisionReadOnlySnapshotVolume(ctx, validZeroCopyRequest())
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	state := backend.pinState("1")
	if len(state.Pins) != 1 || state.Tombstoned {
		t.Fatalf("unexpected pinned state: %+v", state)
	}
	pin, ok := findZeroCopyPin(&state, vol.PinID, vol.VolumeID)
	if !ok || pin.AttemptID == "" || pin.Generation == 0 {
		t.Fatalf("pin missing attempt generation metadata: %+v", pin)
	}
	if err := manager.BeginSnapshotDeletion(ctx, "1"); !errors.Is(err, ErrSnapshotPinned) {
		t.Fatalf("begin deletion pinned = %v, want ErrSnapshotPinned", err)
	}
	if backend.pinState("1").Tombstoned {
		t.Fatal("pinned snapshot was tombstoned")
	}
	if err := manager.DeleteReadOnlySnapshotVolume(ctx, *vol); err != nil {
		t.Fatalf("delete volume: %v", err)
	}
	if err := manager.BeginSnapshotDeletion(ctx, "1"); err != nil {
		t.Fatalf("begin deletion unpinned: %v", err)
	}
	if !backend.pinState("1").Tombstoned {
		t.Fatal("begin deletion did not tombstone pin state")
	}
	if err := manager.CanDeleteSnapshot(ctx, "1"); err != nil {
		t.Fatalf("CanDeleteSnapshot on tombstoned snapshot: %v", err)
	}
	if _, err := manager.CreatePin(ctx, SnapshotPin{SnapshotID: "1", VolumeID: "zc-late"}); !errors.Is(err, ErrSnapshotDeleting) {
		t.Fatalf("CreatePin on tombstoned snapshot = %v, want ErrSnapshotDeleting", err)
	}
	lateReq := validZeroCopyRequest()
	lateReq.VolumeID = "zc-late"
	lateReq.ExportPath = "/exports/zc-late"
	if _, err := manager.ProvisionReadOnlySnapshotVolume(ctx, lateReq); !errors.Is(err, ErrSnapshotDeleting) {
		t.Fatalf("provision on tombstoned snapshot = %v, want ErrSnapshotDeleting", err)
	}
	pins, exports, _, _ := backend.counts()
	if pins != 0 || exports != 0 {
		t.Fatalf("tombstoned snapshot leaked pin/export: pins=%d exports=%d", pins, exports)
	}

	if err := manager.CompleteSnapshotDeletion(ctx, "1"); err == nil || !errors.Is(err, ErrSnapshotDeleting) {
		t.Fatalf("complete before Core deletion = %v, want ErrSnapshotDeleting", err)
	}
	if !backend.pinState("1").Tombstoned {
		t.Fatal("tombstone dropped before Core confirmed snapshot deletion")
	}
	if err := backend.DeleteSnapshot(ctx, "1"); err != nil {
		t.Fatalf("delete snapshot in fake Core: %v", err)
	}
	if err := manager.CompleteSnapshotDeletion(ctx, "1"); err != nil {
		t.Fatalf("complete after Core deletion: %v", err)
	}
	state = backend.pinState("1")
	if state.Tombstoned || len(state.Pins) != 0 {
		t.Fatalf("completed deletion left state: %+v", state)
	}
	if err := manager.CompleteSnapshotDeletion(ctx, "1"); err != nil {
		t.Fatalf("idempotent complete: %v", err)
	}
}

func TestZeroCopyConcurrentPinCreationAndSnapshotDeletionNeverRace(t *testing.T) {
	ctx := context.Background()
	const iterations = 80
	for iteration := 0; iteration < iterations; iteration++ {
		backend, manager := newZeroCopyTestFixture(t)
		start := make(chan struct{})
		type provisionOutcome struct {
			vol *ZeroCopyVolume
			err error
		}
		provCh := make(chan provisionOutcome, 1)
		beginCh := make(chan error, 1)
		go func() {
			<-start
			vol, err := manager.ProvisionReadOnlySnapshotVolume(ctx, validZeroCopyRequest())
			provCh <- provisionOutcome{vol: vol, err: err}
		}()
		go func() {
			<-start
			beginCh <- manager.BeginSnapshotDeletion(ctx, "1")
		}()
		close(start)
		prov := <-provCh
		beginErr := <-beginCh
		state := backend.pinState("1")

		if prov.err == nil && beginErr == nil {
			t.Fatalf("iteration %d: pin creation and snapshot deletion both succeeded", iteration)
		}
		if prov.err == nil {
			if !errors.Is(beginErr, ErrSnapshotPinned) {
				t.Fatalf("iteration %d: begin after pin win = %v, want ErrSnapshotPinned", iteration, beginErr)
			}
			if len(state.Pins) != 1 || state.Tombstoned {
				t.Fatalf("iteration %d: pin win state invalid: %+v", iteration, state)
			}
			if err := manager.DeleteReadOnlySnapshotVolume(ctx, *prov.vol); err != nil {
				t.Fatalf("iteration %d: cleanup volume: %v", iteration, err)
			}
			if err := manager.BeginSnapshotDeletion(ctx, "1"); err != nil {
				t.Fatalf("iteration %d: begin after volume cleanup: %v", iteration, err)
			}
			if err := backend.DeleteSnapshot(ctx, "1"); err != nil {
				t.Fatalf("iteration %d: delete snapshot: %v", iteration, err)
			}
			if err := manager.CompleteSnapshotDeletion(ctx, "1"); err != nil {
				t.Fatalf("iteration %d: complete deletion: %v", iteration, err)
			}
			continue
		}

		if !errors.Is(prov.err, ErrSnapshotDeleting) {
			t.Fatalf("iteration %d: lost pin race returned %v, want ErrSnapshotDeleting", iteration, prov.err)
		}
		if beginErr != nil {
			t.Fatalf("iteration %d: begin after deletion win = %v", iteration, beginErr)
		}
		if len(state.Pins) != 0 || !state.Tombstoned {
			t.Fatalf("iteration %d: deletion win state invalid: %+v", iteration, state)
		}
		pins, exports, _, _ := backend.counts()
		if pins != 0 || exports != 0 {
			t.Fatalf("iteration %d: deletion win leaked pins=%d exports=%d", iteration, pins, exports)
		}
		if err := backend.DeleteSnapshot(ctx, "1"); err != nil {
			t.Fatalf("iteration %d: delete snapshot: %v", iteration, err)
		}
		if err := manager.CompleteSnapshotDeletion(ctx, "1"); err != nil {
			t.Fatalf("iteration %d: complete deletion: %v", iteration, err)
		}
	}
}

func TestZeroCopyProvisionStampsUniqueAttemptGenerations(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	ctx := context.Background()
	req1 := validZeroCopyRequest()
	req2 := validZeroCopyRequest()
	req2.VolumeID = "zc-vol-2"
	req2.ExportPath = "/exports/zc-2"
	if _, err := manager.ProvisionReadOnlySnapshotVolume(ctx, req1); err != nil {
		t.Fatalf("provision volume 1: %v", err)
	}
	if _, err := manager.ProvisionReadOnlySnapshotVolume(ctx, req2); err != nil {
		t.Fatalf("provision volume 2: %v", err)
	}
	state := backend.pinState("1")
	if len(state.Pins) != 2 {
		t.Fatalf("pins = %d, want 2", len(state.Pins))
	}
	pin1, ok1 := findZeroCopyPin(&state, "", req1.VolumeID)
	pin2, ok2 := findZeroCopyPin(&state, "", req2.VolumeID)
	if !ok1 || !ok2 {
		t.Fatalf("missing pins: %+v", state.Pins)
	}
	if pin1.AttemptID == "" || pin2.AttemptID == "" || pin1.Generation == 0 || pin2.Generation == 0 {
		t.Fatalf("pins missing attempt stamps: %+v %+v", pin1, pin2)
	}
	if pin1.AttemptID == pin2.AttemptID || pin1.Generation == pin2.Generation {
		t.Fatalf("pins share attempt stamps: %+v %+v", pin1, pin2)
	}
}

func TestZeroCopyProvisionRollbackPreservesOtherAttemptResources(t *testing.T) {
	ctx := context.Background()
	snapshotPath := "/vol/src/.snapshot/1-csi-abcdef0123456789"

	t.Run("pre-existing same-volume pin and export survive failed provision", func(t *testing.T) {
		backend, manager := newZeroCopyTestFixture(t)
		oldPin := SnapshotPin{
			ID:         "pin-old",
			PinID:      "pin-old",
			SnapshotID: "1",
			VolumeID:   "zc-vol-1",
			ExportPath: "/exports/zc-1",
			AttemptID:  "zc-attempt-old",
			Generation: 7,
		}
		backend.seedPin("1", oldPin)
		backend.mu.Lock()
		backend.exports["/exports/zc-1"] = qumulo.NFSExport{
			ID: "export-old", ExportPath: "/exports/zc-1", FSPath: snapshotPath, Description: zeroCopyExportOwnership,
			Restrictions: []qumulo.NFSRestriction{{
				HostRestrictions: []string{"192.0.2.1/32"}, RequirePrivilegedPort: true, ReadOnly: true,
				RequiredAuthenticationMode: qumulo.NFSAuthKRB5P, UserMapping: qumulo.NFSMapAll,
				MapToUser:  &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityUID, IDValue: "65534"},
				MapToGroup: &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityGID, IDValue: "65534"},
			}},
		}
		backend.mu.Unlock()
		backend.getExportErr = errors.New("export verification failed")

		if _, err := manager.ProvisionReadOnlySnapshotVolume(ctx, validZeroCopyRequest()); err == nil {
			t.Fatal("provision succeeded despite export failure")
		}
		pins, exports, _, _ := backend.counts()
		if pins != 1 || exports != 1 {
			t.Fatalf("pre-existing resources were removed: pins=%d exports=%d", pins, exports)
		}
		state := backend.pinState("1")
		got, ok := findZeroCopyPin(&state, "pin-old", "")
		if !ok || got.AttemptID != oldPin.AttemptID || got.Generation != oldPin.Generation {
			t.Fatalf("pre-existing pin changed: %+v present=%v", got, ok)
		}
	})

	t.Run("pre-existing other-volume pin survives failed provision", func(t *testing.T) {
		backend, manager := newZeroCopyTestFixture(t)
		backend.seedPin("1", SnapshotPin{
			ID:         "pin-old",
			PinID:      "pin-old",
			SnapshotID: "1",
			VolumeID:   "zc-vol-old",
			ExportPath: "/exports/zc-old",
			AttemptID:  "zc-attempt-old",
			Generation: 3,
		})
		backend.setEnsureExportErr(errors.New("export create failed"))

		req := validZeroCopyRequest()
		req.VolumeID = "zc-vol-new"
		req.ExportPath = "/exports/zc-new"
		if _, err := manager.ProvisionReadOnlySnapshotVolume(ctx, req); err == nil {
			t.Fatal("provision succeeded despite export failure")
		}
		state := backend.pinState("1")
		if len(state.Pins) != 1 {
			t.Fatalf("pins = %d, want only pre-existing pin: %+v", len(state.Pins), state.Pins)
		}
		if old, ok := findZeroCopyPin(&state, "pin-old", ""); !ok || old.VolumeID != "zc-vol-old" {
			t.Fatalf("pre-existing pin missing: %+v", state.Pins)
		}
		if _, ok := findZeroCopyPin(&state, "", "zc-vol-new"); ok {
			t.Fatal("rollback left the failed attempt's pin")
		}
	})

	t.Run("pin is never dropped when export cleanup fails during rollback", func(t *testing.T) {
		backend, manager := newZeroCopyTestFixture(t)
		backend.setExportWritable(true)
		backend.setDeleteExportErr(errors.New("export cleanup failed"))

		_, err := manager.ProvisionReadOnlySnapshotVolume(ctx, validZeroCopyRequest())
		if err == nil || !errors.Is(err, ErrReadOnlyExportRequired) {
			t.Fatalf("provision error = %v, want ErrReadOnlyExportRequired", err)
		}
		pins, exports, _, _ := backend.counts()
		if pins != 1 {
			t.Fatalf("pin dropped despite export cleanup failure: pins=%d", pins)
		}
		if exports != 1 {
			t.Fatalf("export unexpectedly removed: exports=%d", exports)
		}
		state := backend.pinState("1")
		pin, ok := findZeroCopyPin(&state, "", "zc-vol-1")
		if !ok || pin.AttemptID == "" || pin.Generation == 0 {
			t.Fatalf("retained pin missing attempt metadata: %+v present=%v", pin, ok)
		}
		if err := manager.CanDeleteSnapshot(ctx, "1"); !errors.Is(err, ErrSnapshotPinned) {
			t.Fatalf("snapshot not protected after failed rollback: %v", err)
		}
	})
}

func TestZeroCopyProvisionRequiresReadOnlyMountCapabilities(t *testing.T) {
	ctx := context.Background()
	blockCapability := &csi.VolumeCapability{
		AccessType: &csi.VolumeCapability_Block{Block: &csi.VolumeCapability_BlockVolume{}},
		AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY},
	}
	cases := []struct {
		name string
		caps []*csi.VolumeCapability
	}{
		{"nil capabilities", nil},
		{"empty capabilities", []*csi.VolumeCapability{}},
		{"nil capability entry", []*csi.VolumeCapability{nil}},
		{"block access type", []*csi.VolumeCapability{blockCapability}},
		{"writer mode", []*csi.VolumeCapability{zeroCopyMountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			backend, manager := newZeroCopyTestFixture(t)
			req := validZeroCopyRequest()
			req.VolumeCapabilities = tc.caps
			req.Capabilities = nil
			_, err := manager.ProvisionReadOnlySnapshotVolume(ctx, req)
			if err == nil || !errors.Is(err, ErrReadOnlyModeRequired) {
				t.Fatalf("error = %v, want ErrReadOnlyModeRequired", err)
			}
			pins, exports, _, _ := backend.counts()
			if pins != 0 || exports != 0 {
				t.Fatalf("invalid capabilities leaked pin/export: pins=%d exports=%d", pins, exports)
			}
		})
	}
}

func TestZeroCopyProvisionStrictExportVerification(t *testing.T) {
	ctx := context.Background()
	snapshotPath := "/vol/src/.snapshot/1-csi-abcdef0123456789"
	cases := []struct {
		name    string
		mutate  func(*qumulo.NFSExport)
		wantErr error
	}{
		{
			name:    "empty export path",
			mutate:  func(export *qumulo.NFSExport) { export.ExportPath = "" },
			wantErr: errVolumeIdentityChanged,
		},
		{
			name:    "different export path",
			mutate:  func(export *qumulo.NFSExport) { export.ExportPath = "/exports/other" },
			wantErr: errVolumeIdentityChanged,
		},
		{
			name:    "empty filesystem path",
			mutate:  func(export *qumulo.NFSExport) { export.FSPath = "" },
			wantErr: errVolumeIdentityChanged,
		},
		{
			name:    "different filesystem path",
			mutate:  func(export *qumulo.NFSExport) { export.FSPath = "/vol/src/other" },
			wantErr: errVolumeIdentityChanged,
		},
		{
			name:    "non-canonical filesystem path",
			mutate:  func(export *qumulo.NFSExport) { export.FSPath = snapshotPath + "/" },
			wantErr: ErrUnsafeZeroCopyPath,
		},
		{
			name:    "no restrictions",
			mutate:  func(export *qumulo.NFSExport) { export.Restrictions = nil },
			wantErr: ErrReadOnlyExportRequired,
		},
		{
			name: "writable restriction",
			mutate: func(export *qumulo.NFSExport) {
				export.Restrictions = []qumulo.NFSRestriction{{
					HostRestrictions: []string{"127.0.0.1/32"},
					ReadOnly:         false,
				}}
			},
			wantErr: ErrReadOnlyExportRequired,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			backend, manager := newZeroCopyTestFixture(t)
			backend.setExportMutate(tc.mutate)
			_, err := manager.ProvisionReadOnlySnapshotVolume(ctx, validZeroCopyRequest())
			if err == nil || !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			pins, exports, _, _ := backend.counts()
			if pins != 0 || exports != 0 {
				t.Fatalf("rejected export leaked pin/export: pins=%d exports=%d", pins, exports)
			}
		})
	}
}

func TestZeroCopyProvisionValidatesSnapshotTargetBinding(t *testing.T) {
	ctx := context.Background()
	snapshotPath := "/vol/src/.snapshot/1-csi-abcdef0123456789"
	cases := []struct {
		name    string
		setup   func(*fakeZeroCopyBackend)
		wantErr error
	}{
		{
			name: "wrong target directory ID",
			setup: func(backend *fakeZeroCopyBackend) {
				backend.addSource(snapshotPath, qumulo.FileAttributes{
					ID:   "dir-other",
					Path: snapshotPath,
					Type: qumulo.FileTypeDirectory,
				})
			},
			wantErr: errSnapshotIdentity,
		},
		{
			name: "wrong target path",
			setup: func(backend *fakeZeroCopyBackend) {
				backend.addSource(snapshotPath, qumulo.FileAttributes{
					ID:   "dir-1",
					Path: "/vol/src/other",
					Type: qumulo.FileTypeDirectory,
				})
			},
			wantErr: errSnapshotIdentity,
		},
		{
			name: "non-canonical target path",
			setup: func(backend *fakeZeroCopyBackend) {
				backend.addSource(snapshotPath, qumulo.FileAttributes{
					ID:   "dir-1",
					Path: snapshotPath + "/..",
					Type: qumulo.FileTypeDirectory,
				})
			},
			wantErr: ErrUnsafeZeroCopyPath,
		},
		{
			name: "target is not a directory",
			setup: func(backend *fakeZeroCopyBackend) {
				backend.addSource(snapshotPath, qumulo.FileAttributes{
					ID:   "dir-1",
					Path: snapshotPath,
					Type: qumulo.FileTypeFile,
				})
			},
			wantErr: errSnapshotIdentity,
		},
		{
			name: "missing target attributes",
			setup: func(backend *fakeZeroCopyBackend) {
				backend.mu.Lock()
				delete(backend.attrs, snapshotPath)
				backend.mu.Unlock()
			},
			wantErr: errVolumeNotFound,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			backend, manager := newZeroCopyTestFixture(t)
			tc.setup(backend)
			_, err := manager.ProvisionReadOnlySnapshotVolume(ctx, validZeroCopyRequest())
			if err == nil || !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			pins, exports, _, _ := backend.counts()
			if pins != 0 || exports != 0 {
				t.Fatalf("invalid snapshot target leaked pin/export: pins=%d exports=%d", pins, exports)
			}
		})
	}
}

func TestZeroCopyInstantForkValidatesBeforeCapabilityProbe(t *testing.T) {
	ctx := context.Background()
	base, _ := newZeroCopyTestFixture(t)
	clone := &fakeZeroCopyCloneBackend{fakeZeroCopyBackend: base}
	manager := NewZeroCopySnapshotManager(clone)

	validReq := InstantForkRequest{
		SnapshotID:   "1",
		SourceDirID:  "dir-1",
		DestParentID: "dir-2",
		DestName:     "forked",
	}
	cases := []struct {
		name    string
		req     InstantForkRequest
		wantErr error
	}{
		{
			name:    "missing snapshot ID",
			req:     InstantForkRequest{SourceDirID: "dir-1", DestParentID: "dir-2", DestName: "forked"},
			wantErr: errSnapshotIdentity,
		},
		{
			name:    "missing source directory ID",
			req:     InstantForkRequest{SnapshotID: "1", DestParentID: "dir-2", DestName: "forked"},
			wantErr: errSnapshotIdentity,
		},
		{
			name:    "missing destination parent ID",
			req:     InstantForkRequest{SnapshotID: "1", SourceDirID: "dir-1", DestName: "forked"},
			wantErr: errSnapshotIdentity,
		},
		{
			name:    "missing destination name",
			req:     InstantForkRequest{SnapshotID: "1", SourceDirID: "dir-1", DestParentID: "dir-2"},
			wantErr: ErrUnsafeZeroCopyPath,
		},
		{
			name: "path traversal destination",
			req: InstantForkRequest{
				SnapshotID:   "1",
				SourceDirID:  "dir-1",
				DestParentID: "dir-2",
				DestName:     "../escape",
			},
			wantErr: ErrUnsafeZeroCopyPath,
		},
		{
			name: "snapshot source directory mismatch",
			req: InstantForkRequest{
				SnapshotID:   "1",
				SourceDirID:  "dir-other",
				DestParentID: "dir-2",
				DestName:     "forked",
			},
			wantErr: errSnapshotIdentity,
		},
		{
			name: "snapshot missing",
			req: InstantForkRequest{
				SnapshotID:   "99",
				SourceDirID:  "dir-1",
				DestParentID: "dir-2",
				DestName:     "forked",
			},
			wantErr: errSnapshotNotFound,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := manager.TryInstantFork(ctx, tc.req)
			if result != nil || err == nil || !errors.Is(err, tc.wantErr) {
				t.Fatalf("result=%+v error=%v, want %v", result, err, tc.wantErr)
			}
			if errors.Is(err, ErrTreeCloneUnsupported) {
				t.Fatalf("validation error was reported as unsupported: %v", err)
			}
			clone.mu.Lock()
			calls := clone.treeCloneCalls
			clone.mu.Unlock()
			if calls != 0 {
				t.Fatalf("invalid fork invoked TreeClone %d times", calls)
			}
		})
	}

	t.Run("in-delete snapshot validated before probe", func(t *testing.T) {
		base.mu.Lock()
		snapshot := base.snapshots["1"]
		snapshot.InDelete = true
		base.snapshots["1"] = snapshot
		base.mu.Unlock()
		defer func() {
			base.mu.Lock()
			snapshot := base.snapshots["1"]
			snapshot.InDelete = false
			base.snapshots["1"] = snapshot
			base.mu.Unlock()
		}()
		_, err := manager.TryInstantFork(ctx, validReq)
		if err == nil || !errors.Is(err, errSnapshotDeleting) {
			t.Fatalf("in-delete snapshot error = %v, want errSnapshotDeleting", err)
		}
		clone.mu.Lock()
		calls := clone.treeCloneCalls
		clone.mu.Unlock()
		if calls != 0 {
			t.Fatalf("in-delete fork invoked TreeClone %d times", calls)
		}
	})

	t.Run("non-clone backend still validates before capability probe", func(t *testing.T) {
		otherBackend, otherManager := newZeroCopyTestFixture(t)
		if _, err := otherManager.TryInstantFork(ctx, InstantForkRequest{}); err == nil || !errors.Is(err, errSnapshotIdentity) {
			t.Fatalf("empty fork on non-clone backend = %v, want errSnapshotIdentity", err)
		}
		missingSnapshot := validReq
		missingSnapshot.SnapshotID = "99"
		if _, err := otherManager.TryInstantFork(ctx, missingSnapshot); err == nil || !errors.Is(err, errSnapshotNotFound) {
			t.Fatalf("missing snapshot on non-clone backend = %v, want errSnapshotNotFound", err)
		}
		mismatch := validReq
		mismatch.SourceDirID = "dir-other"
		if _, err := otherManager.TryInstantFork(ctx, mismatch); err == nil || !errors.Is(err, errSnapshotIdentity) {
			t.Fatalf("mismatched source on non-clone backend = %v, want errSnapshotIdentity", err)
		}
		if _, err := otherManager.TryInstantFork(ctx, validReq); !errors.Is(err, ErrTreeCloneUnsupported) {
			t.Fatalf("valid fork on non-clone backend = %v, want ErrTreeCloneUnsupported", err)
		}
		pins, exports, deleteSnapshots, _ := otherBackend.counts()
		if pins != 0 || exports != 0 || deleteSnapshots != 0 {
			t.Fatalf("fork validation had side effects: pins=%d exports=%d deleteSnapshots=%d", pins, exports, deleteSnapshots)
		}
	})
}

func TestZeroCopyPinDeletionConditionalOnStoredAttemptStamp(t *testing.T) {
	ctx := context.Background()
	backend, manager := newZeroCopyTestFixture(t)
	vol, err := manager.ProvisionReadOnlySnapshotVolume(ctx, validZeroCopyRequest())
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	if vol.AttemptID == "" || vol.Generation == 0 {
		t.Fatalf("provisioned volume missing attempt stamp: %+v", vol)
	}
	state := backend.pinState("1")
	pin, ok := findZeroCopyPin(&state, vol.PinID, vol.VolumeID)
	if !ok {
		t.Fatalf("pin %s missing: %+v", vol.PinID, state.Pins)
	}
	// Simulate a newer provisioning attempt reusing the same deterministic
	// pin ID with a different attempt stamp.
	next := cloneZeroCopyPinState(&state)
	replaced := pin
	replaced.AttemptID = "zc-attempt-newer"
	replaced.Generation = pin.Generation + 1
	next.Pins[pin.ID] = replaced
	if _, err := backend.UpdatePinState(ctx, "1", next, state.Revision); err != nil {
		t.Fatalf("replace pin stamp: %v", err)
	}
	// The stale volume handle must not remove the newer attempt's pin.
	if err := manager.DeleteReadOnlySnapshotVolume(ctx, *vol); !errors.Is(err, ErrPinConflict) {
		t.Fatalf("stale volume delete error = %v, want ErrPinConflict", err)
	}
	state = backend.pinState("1")
	got, ok := findZeroCopyPin(&state, vol.PinID, vol.VolumeID)
	if !ok || got.AttemptID != replaced.AttemptID || got.Generation != replaced.Generation {
		t.Fatalf("newer pin was removed or changed: %+v ok=%v", got, ok)
	}
	// Matching the stored stamp deletes only that exact pin.
	matched := *vol
	matched.AttemptID = replaced.AttemptID
	matched.Generation = replaced.Generation
	if err := manager.DeleteReadOnlySnapshotVolume(ctx, matched); err != nil {
		t.Fatalf("matching volume delete: %v", err)
	}
	if state = backend.pinState("1"); len(state.Pins) != 0 {
		t.Fatalf("pin remained after stamped delete: %+v", state.Pins)
	}
}
