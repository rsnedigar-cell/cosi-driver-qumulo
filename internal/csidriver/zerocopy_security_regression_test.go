package csidriver

import (
	"context"
	"errors"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func TestZeroCopyRetryReturnsPinnedAttemptAndExportIdentity(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	req := validZeroCopyRequest()
	first, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	second, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if second.AttemptID != first.AttemptID || second.Generation != first.Generation || second.ExportID != first.ExportID || second.ExportPath != first.ExportPath {
		t.Fatalf("retry returned a different ownership identity: first=%+v second=%+v", first, second)
	}
	if second.ExportCreated {
		t.Fatal("retry reported adoption of the existing export as a new creation")
	}
	if err := manager.DeleteReadOnlySnapshotVolume(context.Background(), *second); err != nil {
		t.Fatalf("delete using retry identity: %v", err)
	}
	pins, exports, _, _ := backend.counts()
	if pins != 0 || exports != 0 {
		t.Fatalf("retry deletion left pins=%d exports=%d", pins, exports)
	}
}

func TestZeroCopyRejectsInsecureExistingExportBeforeMutation(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	req := validZeroCopyRequest()
	snapshotPath := "/vol/src/.snapshot/1-csi-abcdef0123456789"
	original := qumulo.NFSExport{
		ID: "foreign-export", ExportPath: req.ExportPath, FSPath: snapshotPath, Description: zeroCopyExportOwnership,
		Restrictions: []qumulo.NFSRestriction{{HostRestrictions: nil, ReadOnly: true}},
	}
	backend.exports[req.ExportPath] = original
	_, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), req)
	if !errors.Is(err, ErrReadOnlyExportRequired) {
		t.Fatalf("provision error=%v, want ErrReadOnlyExportRequired", err)
	}
	if backend.ensureExportCalls != 0 {
		t.Fatal("an unverified existing export was reconciled before its access policy was accepted")
	}
	got := backend.exports[req.ExportPath]
	if got.ID != original.ID || len(got.Restrictions) != 1 || got.Restrictions[0].HostRestrictions != nil {
		t.Fatalf("foreign export was modified: %+v", got)
	}
	state := backend.pinState(req.SnapshotID)
	if len(state.Pins) != 0 {
		t.Fatal("rejected adoption left a new retention pin")
	}
}

func TestZeroCopyExportRequiresCompleteSecurityPolicy(t *testing.T) {
	secure := func() qumulo.NFSRestriction {
		return qumulo.NFSRestriction{
			HostRestrictions: []string{"192.0.2.1/32"}, RequirePrivilegedPort: true, ReadOnly: true,
			RequiredAuthenticationMode: qumulo.NFSAuthKRB5P, UserMapping: qumulo.NFSMapAll,
			MapToUser:  &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityUID, IDValue: "65534"},
			MapToGroup: &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityGID, IDValue: "65534"},
		}
	}
	cases := []struct {
		name   string
		mutate func(*qumulo.NFSRestriction)
	}{
		{"wildcard hosts", func(r *qumulo.NFSRestriction) { r.HostRestrictions = nil }},
		{"unprivileged source port", func(r *qumulo.NFSRestriction) { r.RequirePrivilegedPort = false }},
		{"unauthenticated NFS", func(r *qumulo.NFSRestriction) { r.RequiredAuthenticationMode = qumulo.NFSAuthNone }},
		{"no user squash", func(r *qumulo.NFSRestriction) { r.UserMapping = qumulo.NFSMapNone }},
		{"missing squash identity", func(r *qumulo.NFSRestriction) { r.MapToGroup = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			backend, manager := newZeroCopyTestFixture(t)
			backend.setExportMutate(func(export *qumulo.NFSExport) {
				r := secure()
				tc.mutate(&r)
				export.Restrictions = []qumulo.NFSRestriction{r}
			})
			_, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), validZeroCopyRequest())
			if !errors.Is(err, ErrReadOnlyExportRequired) {
				t.Fatalf("error=%v, want ErrReadOnlyExportRequired", err)
			}
			pins, exports, _, _ := backend.counts()
			if pins != 0 || exports != 0 {
				t.Fatalf("insecure export cleanup left pins=%d exports=%d", pins, exports)
			}
		})
	}
}

func TestZeroCopyCreationPassesCompleteSecurityPolicy(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	if _, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), validZeroCopyRequest()); err != nil {
		t.Fatal(err)
	}
	req := backend.lastExportRequest
	if req.Description != zeroCopyExportOwnership || len(req.Restrictions) != 1 {
		t.Fatalf("creation request lost ownership or restrictions: %+v", req)
	}
	r := req.Restrictions[0]
	if len(r.HostRestrictions) != 1 || r.HostRestrictions[0] != "192.0.2.1/32" || !r.RequirePrivilegedPort || !r.ReadOnly ||
		r.RequiredAuthenticationMode != qumulo.NFSAuthKRB5P || r.UserMapping != qumulo.NFSMapAll || r.MapToUser == nil || r.MapToGroup == nil {
		t.Fatalf("creation request has incomplete security policy: %+v", r)
	}
}

type zeroCopyLegacyExportBackend struct{ ZeroCopySnapshotBackend }

func TestZeroCopyLegacyPathOnlyCreatorFailsClosed(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	manager.backend = zeroCopyLegacyExportBackend{ZeroCopySnapshotBackend: backend}
	_, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), validZeroCopyRequest())
	if !errors.Is(err, ErrZeroCopyExportPolicyUnsupported) {
		t.Fatalf("legacy creator error=%v, want ErrZeroCopyExportPolicyUnsupported", err)
	}
	if backend.ensureExportCalls != 0 {
		t.Fatal("insecure path-only creation was attempted")
	}
	pins, exports, _, _ := backend.counts()
	if pins != 0 || exports != 0 {
		t.Fatalf("legacy failure left pins=%d exports=%d", pins, exports)
	}
}

func TestZeroCopyVerifiedAdoptionDoesNotRewriteExport(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	secure := qumulo.NFSExport{
		ID: "existing-secure", ExportPath: "/exports/zc-1", FSPath: "/vol/src/.snapshot/1-csi-abcdef0123456789",
		Description: zeroCopyExportOwnership,
		Restrictions: []qumulo.NFSRestriction{{
			HostRestrictions: []string{"192.0.2.1/32"}, RequirePrivilegedPort: true, ReadOnly: true,
			RequiredAuthenticationMode: qumulo.NFSAuthKRB5P, UserMapping: qumulo.NFSMapAll,
			MapToUser:  &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityUID, IDValue: "65534"},
			MapToGroup: &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityGID, IDValue: "65534"},
		}},
	}
	backend.exports[secure.ExportPath] = secure
	if _, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), validZeroCopyRequest()); err != nil {
		t.Fatal(err)
	}
	if backend.ensureExportCalls != 0 {
		t.Fatal("verified existing export was unnecessarily rewritten")
	}
}

type zeroCopyRESTClientFake struct {
	export      qumulo.NFSExport
	createCalls int
	deleteCalls int
	deletedRef  string
	deletedETag string
}

func (f *zeroCopyRESTClientFake) CreateNFSExport(_ context.Context, req qumulo.NFSExportRequest, _ bool) (*qumulo.NFSExport, error) {
	f.createCalls++
	f.export = qumulo.NFSExport{ID: "export-1", ExportPath: req.ExportPath, FSPath: req.FSPath, Description: req.Description, Restrictions: req.Restrictions, ETag: "etag-1"}
	copy := f.export
	return &copy, nil
}
func (f *zeroCopyRESTClientFake) GetNFSExport(_ context.Context, _ string) (*qumulo.NFSExport, error) {
	copy := f.export
	return &copy, nil
}
func (f *zeroCopyRESTClientFake) DeleteNFSExport(_ context.Context, ref, etag string) error {
	f.deleteCalls++
	f.deletedRef, f.deletedETag = ref, etag
	return nil
}

func TestZeroCopyRESTAdapterCreatesAndDeletesWithFences(t *testing.T) {
	client := &zeroCopyRESTClientFake{}
	adapter := NewZeroCopyRESTExportBackend(newFakeZeroCopyBackend(), client)
	req := validZeroCopyRequest()
	desired := qumulo.NFSExportRequest{
		ExportPath: req.ExportPath, FSPath: "/vol/src/.snapshot/1-csi-abcdef0123456789", Description: zeroCopyExportOwnership,
		Restrictions: []qumulo.NFSRestriction{{
			HostRestrictions: req.AllowedNetworks, RequirePrivilegedPort: true, ReadOnly: true,
			RequiredAuthenticationMode: qumulo.NFSAuthKRB5P, UserMapping: qumulo.NFSMapAll,
			MapToUser:  &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityUID, IDValue: "65534"},
			MapToGroup: &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityGID, IDValue: "65534"},
		}},
	}
	if _, err := adapter.EnsureROExportSecure(context.Background(), desired); err != nil {
		t.Fatal(err)
	}
	if err := adapter.DeleteROExportIfMatch(context.Background(), req.ExportPath, "export-1", "etag-1"); err != nil {
		t.Fatal(err)
	}
	if client.deletedRef != "export-1" || client.deletedETag != "etag-1" {
		t.Fatalf("delete was not identity/ETag fenced: ref=%q etag=%q", client.deletedRef, client.deletedETag)
	}
	client.export.ID = "replacement"
	if err := adapter.DeleteROExportIfMatch(context.Background(), req.ExportPath, "export-1", "etag-1"); !errors.Is(err, errVolumeIdentityChanged) {
		t.Fatalf("replacement deletion error=%v", err)
	}
	if client.deleteCalls != 1 {
		t.Fatal("replacement export reached Core deletion")
	}
}

func TestZeroCopyStaleDeletionPerformsNoExportMutation(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	vol, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), validZeroCopyRequest())
	if err != nil {
		t.Fatal(err)
	}
	state := backend.pinState(vol.SnapshotID)
	key := findZeroCopyPinKey(&state, vol.PinID, vol.VolumeID)
	replacement := state.Pins[key]
	replacement.AttemptID = "zc-attempt-replacement"
	replacement.Generation = vol.Generation + 1
	state.Pins[key] = replacement
	backend.pinStates[vol.SnapshotID] = state
	before := backend.deleteExportCalls
	if err := manager.DeleteReadOnlySnapshotVolume(context.Background(), *vol); !errors.Is(err, ErrPinConflict) {
		t.Fatalf("stale deletion error=%v, want ErrPinConflict", err)
	}
	if backend.deleteExportCalls != before {
		t.Fatal("stale volume deletion mutated the replacement export")
	}
	if _, ok := backend.export(vol.ExportPath); !ok {
		t.Fatal("replacement export disappeared")
	}
}

type zeroCopyBackendWithoutCleaner struct{ ZeroCopySnapshotBackend }

func TestZeroCopyUnsupportedCleanupRetainsPinAndExport(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	vol, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), validZeroCopyRequest())
	if err != nil {
		t.Fatal(err)
	}
	manager.backend = zeroCopyBackendWithoutCleaner{ZeroCopySnapshotBackend: backend}
	if err := manager.DeleteReadOnlySnapshotVolume(context.Background(), *vol); !errors.Is(err, ErrZeroCopyCleanupUnsupported) {
		t.Fatalf("deletion error=%v, want ErrZeroCopyCleanupUnsupported", err)
	}
	state := backend.pinState(vol.SnapshotID)
	if len(state.Pins) != 1 {
		t.Fatal("unsupported export cleanup dropped the retention pin")
	}
	if _, ok := backend.export(vol.ExportPath); !ok {
		t.Fatal("unsupported export cleanup removed the export")
	}
}

func TestZeroCopyDeletionNeverDeletesReplacementExport(t *testing.T) {
	backend, manager := newZeroCopyTestFixture(t)
	vol, err := manager.ProvisionReadOnlySnapshotVolume(context.Background(), validZeroCopyRequest())
	if err != nil {
		t.Fatal(err)
	}
	replacement, _ := backend.export(vol.ExportPath)
	replacement.ID = "replacement-export"
	backend.exports[vol.ExportPath] = replacement
	before := backend.deleteExportCalls
	if err := manager.DeleteReadOnlySnapshotVolume(context.Background(), *vol); !errors.Is(err, errVolumeIdentityChanged) {
		t.Fatalf("deletion error=%v, want errVolumeIdentityChanged", err)
	}
	if backend.deleteExportCalls != before {
		t.Fatal("replacement export deletion was attempted")
	}
	state := backend.pinState(vol.SnapshotID)
	if len(state.Pins) != 1 {
		t.Fatal("replacement export protection pin was dropped")
	}
}
