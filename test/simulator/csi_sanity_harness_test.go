package simulator

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/csidriver"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

var harnessHandleKey = []byte("0123456789abcdef0123456789abcdef")

type csiHarness struct {
	sim        *ArraySimulator
	cfg        csidriver.Config
	conn       *grpc.ClientConn
	identity   csi.IdentityClient
	controller csi.ControllerClient
}

func startCSIHarness(t *testing.T, profileVersion string) *csiHarness {
	t.Helper()
	sim := NewArraySimulator(MustRecordedProfile(profileVersion))
	t.Cleanup(sim.Close)
	t.Setenv("QUMULO_TOKEN", sim.Token())
	t.Setenv("QUMULO_USERNAME", "")
	t.Setenv("QUMULO_PASSWORD", "")

	u, err := url.Parse(sim.URL)
	if err != nil {
		t.Fatal(err)
	}
	socketDir, err := os.MkdirTemp("/tmp", "csi-h-")
	if err != nil {
		t.Fatalf("create short socket dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	root := t.TempDir()
	socketPath := filepath.Join(socketDir, "csi.sock")
	cfg := csidriver.Config{
		Name:                  csidriver.DefaultDriverName,
		Version:               "csi-sanity-test",
		Mode:                  "controller",
		Address:               "unix://" + socketPath,
		Endpoint:              sim.URL,
		DataServer:            u.Hostname(),
		RESTPort:              u.Port(),
		BasePath:              "/csi-sanity",
		VersionFloor:          "7.2.0",
		CredentialsDir:        "",
		InsecureSkipTLSVerify: true,
		StateDir:              filepath.Join(root, "state"),
		HandleKey:             append([]byte(nil), harnessHandleKey...),
		SnapshotsEnabled:      true,
		RestoreTimeout:        time.Minute,
		// The shipped binary enables GetCapacity by default; without this the
		// harness never exercises the probe that csi-sanity calls.
		CapacityProbeEnabled: true,
	}
	driver := csidriver.New(cfg, nil)
	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan struct{})
	var serveErr error
	go func() {
		serveErr = csidriver.ListenAndServe(ctx, driver)
		close(serveDone)
	}()

	conn, err := grpc.NewClient("unix://"+socketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	harness := &csiHarness{
		sim:        sim,
		cfg:        cfg,
		conn:       conn,
		identity:   csi.NewIdentityClient(conn),
		controller: csi.NewControllerClient(conn),
	}
	t.Cleanup(func() {
		_ = conn.Close()
		cancel()
		select {
		case <-serveDone:
			if serveErr != nil {
				t.Errorf("CSI server exited with error: %v", serveErr)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("CSI server did not stop after cancellation")
		}
	})

	deadline := time.Now().Add(5 * time.Second)
	for {
		probeCtx, probeCancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		_, probeErr := harness.identity.Probe(probeCtx, &csi.ProbeRequest{})
		probeCancel()
		if probeErr == nil {
			break
		}
		select {
		case <-serveDone:
			t.Fatalf("CSI server failed before becoming ready: %v", serveErr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("CSI server did not become ready on %s: %v", socketPath, probeErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return harness
}

func testMountCapability() *csi.VolumeCapability {
	return &csi.VolumeCapability{
		AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{}},
		AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER},
	}
}

func defaultVolumeParams() map[string]string {
	return map[string]string{"protocol": "nfs", "allowedNetworks": "192.0.2.0/24"}
}

func createVolumeRequest(name string, params map[string]string) *csi.CreateVolumeRequest {
	if params == nil {
		params = defaultVolumeParams()
	}
	return &csi.CreateVolumeRequest{
		Name:               name,
		CapacityRange:      &csi.CapacityRange{RequiredBytes: 1 << 30},
		VolumeCapabilities: []*csi.VolumeCapability{testMountCapability()},
		Parameters:         params,
	}
}

func hasControllerCapability(resp *csi.ControllerGetCapabilitiesResponse, kind csi.ControllerServiceCapability_RPC_Type) bool {
	for _, capability := range resp.GetCapabilities() {
		if capability.GetRpc().GetType() == kind {
			return true
		}
	}
	return false
}

func stateCounts(state SimulatorState) (files, exports, shares, quotas, snapshots, buckets int) {
	return len(state.Files), len(state.NFSExports), len(state.SMBShares), len(state.Quotas), len(state.Snapshots), len(state.Buckets)
}

func TestCSISanityIdentityAndCapabilities(t *testing.T) {
	h := startCSIHarness(t, "7.11.0")
	ctx := context.Background()

	info, err := h.identity.GetPluginInfo(ctx, &csi.GetPluginInfoRequest{})
	if err != nil {
		t.Fatalf("GetPluginInfo: %v", err)
	}
	if info.GetName() != csidriver.DefaultDriverName || info.GetVendorVersion() == "" {
		t.Fatalf("GetPluginInfo = %+v", info)
	}
	pluginCaps, err := h.identity.GetPluginCapabilities(ctx, &csi.GetPluginCapabilitiesRequest{})
	if err != nil {
		t.Fatalf("GetPluginCapabilities: %v", err)
	}
	var controllerService, onlineExpansion bool
	for _, capability := range pluginCaps.GetCapabilities() {
		if svc := capability.GetService(); svc != nil && svc.GetType() == csi.PluginCapability_Service_CONTROLLER_SERVICE {
			controllerService = true
		}
		if exp := capability.GetVolumeExpansion(); exp != nil && exp.GetType() == csi.PluginCapability_VolumeExpansion_ONLINE {
			onlineExpansion = true
		}
	}
	if !controllerService || !onlineExpansion {
		t.Fatalf("GetPluginCapabilities missing controller/online expansion: %+v", pluginCaps)
	}
	probe, err := h.identity.Probe(ctx, &csi.ProbeRequest{})
	if err != nil || !probe.GetReady().GetValue() {
		t.Fatalf("Probe = %+v, %v", probe, err)
	}
	controllerCaps, err := h.controller.ControllerGetCapabilities(ctx, &csi.ControllerGetCapabilitiesRequest{})
	if err != nil {
		t.Fatalf("ControllerGetCapabilities: %v", err)
	}
	for _, want := range []csi.ControllerServiceCapability_RPC_Type{
		csi.ControllerServiceCapability_RPC_CREATE_DELETE_VOLUME,
		csi.ControllerServiceCapability_RPC_EXPAND_VOLUME,
		csi.ControllerServiceCapability_RPC_CREATE_DELETE_SNAPSHOT,
		csi.ControllerServiceCapability_RPC_LIST_SNAPSHOTS,
		csi.ControllerServiceCapability_RPC_GET_CAPACITY,
	} {
		if !hasControllerCapability(controllerCaps, want) {
			t.Fatalf("ControllerGetCapabilities missing %s: %+v", want, controllerCaps)
		}
	}
}

func TestCSISanityGetCapacity(t *testing.T) {
	// The simulator reports 100 TiB total and 80 TiB free; the driver holds
	// back 5% of the total.
	const physicalAvailable = int64(75) << 40

	for _, version := range []string{"7.9.2.2", "7.10.0", "7.11.0"} {
		t.Run("no optional values "+version, func(t *testing.T) {
			h := startCSIHarness(t, version)
			resp, err := h.controller.GetCapacity(context.Background(), &csi.GetCapacityRequest{})
			if err != nil {
				t.Fatalf("GetCapacity: %v", err)
			}
			if resp.GetAvailableCapacity() != physicalAvailable || resp.GetMaximumVolumeSize().GetValue() != physicalAvailable {
				t.Fatalf("GetCapacity = %+v, want available/max %d", resp, physicalAvailable)
			}
		})
	}

	t.Run("storage class selectors", func(t *testing.T) {
		h := startCSIHarness(t, "7.11.0")
		ctx := context.Background()
		request := func(basePath string) *csi.GetCapacityRequest {
			params := defaultVolumeParams()
			params["basePath"] = basePath
			return &csi.GetCapacityRequest{Parameters: params, VolumeCapabilities: []*csi.VolumeCapability{testMountCapability()}}
		}

		// A base directory that does not exist yet reports physical capacity.
		resp, err := h.controller.GetCapacity(ctx, request("/not-created"))
		if err != nil || resp.GetAvailableCapacity() != physicalAvailable {
			t.Fatalf("GetCapacity without a base = %+v, %v; want %d", resp, err, physicalAvailable)
		}

		// A quota on the base directory caps capacity at its headroom.
		baseID := h.sim.SeedFile("/limited/nfs", qumulo.FileTypeDirectory, nil)
		h.sim.SeedFile("/limited/nfs/data", qumulo.FileTypeFile, make([]byte, 4096))
		if err := newTestClient(t, h.sim).CreateQuota(ctx, baseID, 1<<30); err != nil {
			t.Fatal(err)
		}
		const headroom = int64(1<<30 - 4096)
		resp, err = h.controller.GetCapacity(ctx, request("/limited"))
		if err != nil || resp.GetAvailableCapacity() != headroom || resp.GetMaximumVolumeSize().GetValue() != headroom {
			t.Fatalf("GetCapacity under a base quota = %+v, %v; want %d", resp, err, headroom)
		}

		invalid := request("/limited")
		invalid.Parameters["protocol"] = "iscsi"
		if _, err := h.controller.GetCapacity(ctx, invalid); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("invalid parameters code=%s err=%v, want InvalidArgument", status.Code(err), err)
		}
	})

	t.Run("array failure is reported and not cached", func(t *testing.T) {
		h := startCSIHarness(t, "7.11.0")
		ctx := context.Background()
		h.sim.AddFault(FaultRule{
			Name: "stats-forbidden", OperationName: "file_system.get",
			FaultPoint: FaultBeforeCommit, StatusCode: http.StatusForbidden,
		})
		if _, err := h.controller.GetCapacity(ctx, &csi.GetCapacityRequest{}); status.Code(err) != codes.Unavailable {
			t.Fatalf("GetCapacity during a fault code=%s err=%v, want Unavailable", status.Code(err), err)
		}
		assertFaultApplied(t, h.sim)
		resp, err := h.controller.GetCapacity(ctx, &csi.GetCapacityRequest{})
		if err != nil || resp.GetAvailableCapacity() != physicalAvailable {
			t.Fatalf("GetCapacity after recovery = %+v, %v; want %d", resp, err, physicalAvailable)
		}
	})
}

func TestCSISanityCreateVolume(t *testing.T) {
	h := startCSIHarness(t, "7.11.0")
	ctx := context.Background()

	req := createVolumeRequest("pvc-create", defaultVolumeParams())
	created, err := h.controller.CreateVolume(ctx, req)
	if err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	vol := created.GetVolume()
	if vol.GetVolumeId() == "" || vol.GetCapacityBytes() != 1<<30 {
		t.Fatalf("CreateVolume = %+v", vol)
	}
	if vol.GetVolumeContext()["protocol"] != "nfs" || vol.GetVolumeContext()["exportPath"] == "" {
		t.Fatalf("VolumeContext = %+v", vol.GetVolumeContext())
	}
	state := h.sim.SnapshotState()
	if len(state.NFSExports) != 1 || len(state.Quotas) != 1 || state.Quotas[0].Limit != 1<<30 {
		t.Fatalf("state after create: exports=%+v quotas=%+v", state.NFSExports, state.Quotas)
	}
	export := state.NFSExports[0]
	if export.ExportPath != vol.GetVolumeContext()["exportPath"] || export.Description == "" {
		t.Fatalf("export = %+v, context=%+v", export, vol.GetVolumeContext())
	}
	dirFound := false
	for _, file := range state.Files {
		if file.Path == export.FSPath {
			dirFound = true
			if file.Type != qumulo.FileTypeDirectory || file.Mode != "0777" {
				t.Fatalf("volume directory = %+v", file)
			}
		}
	}
	if !dirFound {
		t.Fatalf("volume directory %s missing from state", export.FSPath)
	}
	filesBefore, exportsBefore, sharesBefore, quotasBefore, snapsBefore, bucketsBefore := stateCounts(state)

	// Exact replay is idempotent and returns the same volume identity.
	replayed, err := h.controller.CreateVolume(ctx, createVolumeRequest("pvc-create", defaultVolumeParams()))
	if err != nil {
		t.Fatalf("idempotent CreateVolume: %v", err)
	}
	if replayed.GetVolume().GetVolumeId() != vol.GetVolumeId() || replayed.GetVolume().GetCapacityBytes() != vol.GetCapacityBytes() {
		t.Fatalf("idempotent replay changed volume: first=%+v second=%+v", vol, replayed.GetVolume())
	}
	state = h.sim.SnapshotState()
	if gotFiles, gotExports, gotShares, gotQuotas, gotSnaps, gotBuckets := stateCounts(state); gotFiles != filesBefore || gotExports != exportsBefore || gotShares != sharesBefore || gotQuotas != quotasBefore || gotSnaps != snapsBefore || gotBuckets != bucketsBefore {
		t.Fatalf("idempotent replay leaked resources: before=%d/%d/%d/%d after=%d/%d/%d/%d",
			filesBefore, exportsBefore, quotasBefore, snapsBefore, gotFiles, gotExports, gotQuotas, gotSnaps)
	}

	// Incompatible parameters conflict without mutating the existing volume.
	conflictParams := defaultVolumeParams()
	conflictParams["allowedNetworks"] = "198.51.100.0/24"
	if _, err := h.controller.CreateVolume(ctx, createVolumeRequest("pvc-create", conflictParams)); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("incompatible CreateVolume code=%s err=%v", status.Code(err), err)
	}
	conflictParams = defaultVolumeParams()
	conflictParams["deleteData"] = "false"
	if _, err := h.controller.CreateVolume(ctx, createVolumeRequest("pvc-create", conflictParams)); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("incompatible deleteData code=%s err=%v", status.Code(err), err)
	}
	afterConflict := h.sim.SnapshotState()
	if gotFiles, gotExports, gotQuotas, gotSnaps, _ := len(afterConflict.Files), len(afterConflict.NFSExports), len(afterConflict.Quotas), len(afterConflict.Snapshots), 0; gotFiles != filesBefore || gotExports != exportsBefore || gotQuotas != quotasBefore || gotSnaps != snapsBefore {
		t.Fatalf("conflicting CreateVolume mutated state: %d/%d/%d/%d", gotFiles, gotExports, gotQuotas, gotSnaps)
	}

	invalidCases := []struct {
		name string
		req  *csi.CreateVolumeRequest
	}{
		{"missing name", &csi.CreateVolumeRequest{
			CapacityRange:      &csi.CapacityRange{RequiredBytes: 1 << 30},
			VolumeCapabilities: []*csi.VolumeCapability{testMountCapability()},
			Parameters:         defaultVolumeParams(),
		}},
		{"missing capabilities", &csi.CreateVolumeRequest{Name: "pvc-invalid", CapacityRange: &csi.CapacityRange{RequiredBytes: 1 << 30}, Parameters: defaultVolumeParams()}},
		{"invalid protocol", createVolumeRequest("pvc-invalid", map[string]string{"protocol": "iscsi", "allowedNetworks": "192.0.2.0/24"})},
		{"unknown parameter", createVolumeRequest("pvc-invalid", map[string]string{"protocol": "nfs", "allowedNetworks": "192.0.2.0/24", "bogus": "x"})},
		{"bad capacity", &csi.CreateVolumeRequest{
			Name:               "pvc-invalid",
			CapacityRange:      &csi.CapacityRange{RequiredBytes: 2 << 30, LimitBytes: 1 << 30},
			VolumeCapabilities: []*csi.VolumeCapability{testMountCapability()},
			Parameters:         defaultVolumeParams(),
		}},
	}
	beforeInvalid := h.sim.SnapshotState()
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := h.controller.CreateVolume(ctx, tc.req); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("code=%s err=%v, want InvalidArgument", status.Code(err), err)
			}
		})
	}
	afterInvalid := h.sim.SnapshotState()
	if gotFiles, gotExports, gotQuotas, gotSnaps, _ := len(afterInvalid.Files), len(afterInvalid.NFSExports), len(afterInvalid.Quotas), len(afterInvalid.Snapshots), 0; gotFiles != len(beforeInvalid.Files) || gotExports != len(beforeInvalid.NFSExports) || gotQuotas != len(beforeInvalid.Quotas) || gotSnaps != len(beforeInvalid.Snapshots) {
		t.Fatalf("invalid CreateVolume mutated state: %+v", afterInvalid)
	}
}

func TestCSISanityDeleteVolumeAndValidateCapabilities(t *testing.T) {
	h := startCSIHarness(t, "7.11.0")
	ctx := context.Background()

	created, err := h.controller.CreateVolume(ctx, createVolumeRequest("pvc-delete", defaultVolumeParams()))
	if err != nil {
		t.Fatal(err)
	}
	vol := created.GetVolume()
	state := h.sim.SnapshotState()
	exportPath := state.NFSExports[0].FSPath

	validated, err := h.controller.ValidateVolumeCapabilities(ctx, &csi.ValidateVolumeCapabilitiesRequest{
		VolumeId:           vol.GetVolumeId(),
		VolumeCapabilities: []*csi.VolumeCapability{testMountCapability()},
		VolumeContext:      vol.GetVolumeContext(),
	})
	if err != nil || validated.GetConfirmed() == nil || len(validated.GetConfirmed().GetVolumeCapabilities()) != 1 {
		t.Fatalf("ValidateVolumeCapabilities = %+v, %v", validated, err)
	}
	if _, err := h.controller.ValidateVolumeCapabilities(ctx, &csi.ValidateVolumeCapabilitiesRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing volume id code=%s err=%v", status.Code(err), err)
	}
	if _, err := h.controller.ValidateVolumeCapabilities(ctx, &csi.ValidateVolumeCapabilitiesRequest{
		VolumeId: "not-a-volume-id", VolumeCapabilities: []*csi.VolumeCapability{testMountCapability()},
	}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("malformed volume id code=%s err=%v", status.Code(err), err)
	}
	// Omitting the required capabilities is an RPC error; asking about
	// unsupported ones is answered with a Message and no Confirmed.
	if _, err := h.controller.ValidateVolumeCapabilities(ctx, &csi.ValidateVolumeCapabilitiesRequest{
		VolumeId: vol.GetVolumeId(), VolumeContext: vol.GetVolumeContext(),
	}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing volume capabilities code=%s err=%v, want InvalidArgument", status.Code(err), err)
	}
	unsupported, err := h.controller.ValidateVolumeCapabilities(ctx, &csi.ValidateVolumeCapabilitiesRequest{
		VolumeId: vol.GetVolumeId(),
		VolumeCapabilities: []*csi.VolumeCapability{{
			AccessType: &csi.VolumeCapability_Block{Block: &csi.VolumeCapability_BlockVolume{}},
			AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_SINGLE_NODE_WRITER},
		}},
	})
	if err != nil || unsupported.GetConfirmed() != nil || unsupported.GetMessage() == "" {
		t.Fatalf("unsupported capability response = %+v, %v", unsupported, err)
	}

	if _, err := h.controller.DeleteVolume(ctx, &csi.DeleteVolumeRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing volume id code=%s err=%v", status.Code(err), err)
	}
	if _, err := h.controller.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: "not-a-volume-id"}); err != nil {
		t.Fatalf("foreign volume id should be idempotent, got code=%s err=%v", status.Code(err), err)
	}
	if _, err := h.controller.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: "qv1:not-a-valid-handle"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("malformed driver volume handle code=%s err=%v", status.Code(err), err)
	}
	if _, err := h.controller.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: vol.GetVolumeId()}); err != nil {
		t.Fatalf("DeleteVolume: %v", err)
	}
	afterDelete := h.sim.SnapshotState()
	if len(afterDelete.NFSExports) != 0 || len(afterDelete.Quotas) != 0 || len(afterDelete.SMBShares) != 0 {
		t.Fatalf("DeleteVolume leaked resources: %+v", afterDelete)
	}
	for _, file := range afterDelete.Files {
		if file.Path == exportPath {
			t.Fatalf("DeleteVolume left volume directory %s", exportPath)
		}
	}
	// A driver-issued ID for an already-deleted volume tests absence
	// (NotFound) while malformed IDs above still test format validation.
	if _, err := h.controller.ValidateVolumeCapabilities(ctx, &csi.ValidateVolumeCapabilitiesRequest{
		VolumeId:           vol.GetVolumeId(),
		VolumeCapabilities: []*csi.VolumeCapability{testMountCapability()},
		VolumeContext:      vol.GetVolumeContext(),
	}); status.Code(err) != codes.NotFound {
		t.Fatalf("ValidateVolumeCapabilities on deleted driver-issued ID code=%s err=%v, want NotFound", status.Code(err), err)
	}
	if _, err := h.controller.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: "qv1:not-a-valid-handle"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("DeleteVolume malformed driver handle code=%s err=%v, want InvalidArgument", status.Code(err), err)
	}
	// Repeat delete is idempotent.
	if _, err := h.controller.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: vol.GetVolumeId()}); err != nil {
		t.Fatalf("idempotent DeleteVolume: %v", err)
	}

	// SMB lifecycle exercises the share state and identity checks end to end.
	smbParams := map[string]string{
		"protocol": "smb", "allowedNetworks": "192.0.2.0/24",
		"smbTrusteeDomain": "LOCAL", "smbTrusteeName": "k8s-smb",
	}
	smbCreated, err := h.controller.CreateVolume(ctx, createVolumeRequest("pvc-smb", smbParams))
	if err != nil {
		t.Fatalf("CreateVolume smb: %v", err)
	}
	smbState := h.sim.SnapshotState()
	if len(smbState.SMBShares) != 1 || smbState.SMBShares[0].ShareName == "" {
		t.Fatalf("SMB state = %+v", smbState.SMBShares)
	}
	if _, err := h.controller.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: smbCreated.GetVolume().GetVolumeId()}); err != nil {
		t.Fatalf("DeleteVolume smb: %v", err)
	}
	if state := h.sim.SnapshotState(); len(state.SMBShares) != 0 {
		t.Fatalf("SMB share leaked: %+v", state.SMBShares)
	}
}

func TestCSISanitySnapshots(t *testing.T) {
	h := startCSIHarness(t, "7.11.0")
	ctx := context.Background()

	vol := createAndGetVolume(t, h, "pvc-snap-source")
	snapResp, err := h.controller.CreateSnapshot(ctx, &csi.CreateSnapshotRequest{
		Name:           "snap-one",
		SourceVolumeId: vol.GetVolumeId(),
	})
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	snap := snapResp.GetSnapshot()
	if snap.GetSnapshotId() == "" || snap.GetSourceVolumeId() != vol.GetVolumeId() || !snap.GetReadyToUse() || snap.GetCreationTime() == nil {
		t.Fatalf("CreateSnapshot response = %+v", snap)
	}
	state := h.sim.SnapshotState()
	if len(state.Snapshots) != 1 || state.Snapshots[0].SourceFileID == "" {
		t.Fatalf("snapshot state = %+v", state.Snapshots)
	}
	sourceDirID := state.Snapshots[0].SourceFileID
	snapCoreID := state.Snapshots[0].IDString()
	decisionMarkers := 0
	for _, file := range state.Files {
		if strings.Contains(file.Path, ".csi-snapshot-"+sourceDirID+"-"+snapCoreID) {
			decisionMarkers++
			if file.Type != qumulo.FileTypeFile {
				t.Fatalf("publication decision marker is not a file: %+v", file)
			}
		}
	}
	if decisionMarkers != 1 {
		t.Fatalf("publication decision markers = %d, want 1", decisionMarkers)
	}

	replayResp, err := h.controller.CreateSnapshot(ctx, &csi.CreateSnapshotRequest{
		Name:           "snap-one",
		SourceVolumeId: vol.GetVolumeId(),
	})
	if err != nil {
		t.Fatalf("idempotent CreateSnapshot: %v", err)
	}
	if replayResp.GetSnapshot().GetSnapshotId() != snap.GetSnapshotId() {
		t.Fatalf("idempotent snapshot changed ID: %q vs %q", replayResp.GetSnapshot().GetSnapshotId(), snap.GetSnapshotId())
	}
	if got := len(h.sim.SnapshotState().Snapshots); got != 1 {
		t.Fatalf("idempotent CreateSnapshot created %d snapshots", got)
	}

	// Same name on a different source volume conflicts.
	other := createAndGetVolume(t, h, "pvc-snap-other")
	if _, err := h.controller.CreateSnapshot(ctx, &csi.CreateSnapshotRequest{
		Name: "snap-one", SourceVolumeId: other.GetVolumeId(),
	}); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("snapshot name conflict code=%s err=%v", status.Code(err), err)
	}
	if got := len(h.sim.SnapshotState().Snapshots); got != 1 {
		t.Fatalf("conflicting CreateSnapshot created %d snapshots", got)
	}

	listed, err := h.controller.ListSnapshots(ctx, &csi.ListSnapshotsRequest{})
	if err != nil || len(listed.GetEntries()) != 1 {
		t.Fatalf("ListSnapshots all = %+v, %v", listed, err)
	}
	entry := listed.GetEntries()[0].GetSnapshot()
	if entry.GetSnapshotId() != snap.GetSnapshotId() || entry.GetSourceVolumeId() != vol.GetVolumeId() || !entry.GetReadyToUse() {
		t.Fatalf("ListSnapshots entry = %+v", entry)
	}
	byID, err := h.controller.ListSnapshots(ctx, &csi.ListSnapshotsRequest{SnapshotId: snap.GetSnapshotId()})
	if err != nil || len(byID.GetEntries()) != 1 || byID.GetEntries()[0].GetSnapshot().GetSnapshotId() != snap.GetSnapshotId() {
		t.Fatalf("ListSnapshots by id = %+v, %v", byID, err)
	}
	bySource, err := h.controller.ListSnapshots(ctx, &csi.ListSnapshotsRequest{SourceVolumeId: vol.GetVolumeId()})
	if err != nil || len(bySource.GetEntries()) != 1 || bySource.GetEntries()[0].GetSnapshot().GetSourceVolumeId() != vol.GetVolumeId() {
		t.Fatalf("ListSnapshots by source = %+v, %v", bySource, err)
	}

	if _, err := h.controller.DeleteSnapshot(ctx, &csi.DeleteSnapshotRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing snapshot id code=%s err=%v", status.Code(err), err)
	}
	if _, err := h.controller.DeleteSnapshot(ctx, &csi.DeleteSnapshotRequest{SnapshotId: "not-a-snapshot"}); err != nil {
		t.Fatalf("foreign snapshot id should be idempotent, got code=%s err=%v", status.Code(err), err)
	}
	if _, err := h.controller.DeleteSnapshot(ctx, &csi.DeleteSnapshotRequest{SnapshotId: "qs1:not-a-valid-snapshot"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("malformed driver snapshot handle code=%s err=%v", status.Code(err), err)
	}
	if _, err := h.controller.DeleteSnapshot(ctx, &csi.DeleteSnapshotRequest{SnapshotId: snap.GetSnapshotId()}); err != nil {
		t.Fatalf("DeleteSnapshot: %v", err)
	}
	if got := len(h.sim.SnapshotState().Snapshots); got != 0 {
		t.Fatalf("DeleteSnapshot left %d snapshots", got)
	}
	afterDelete, err := h.controller.ListSnapshots(ctx, &csi.ListSnapshotsRequest{})
	if err != nil || len(afterDelete.GetEntries()) != 0 {
		t.Fatalf("ListSnapshots after delete = %+v, %v", afterDelete, err)
	}
	if _, err := h.controller.DeleteSnapshot(ctx, &csi.DeleteSnapshotRequest{SnapshotId: snap.GetSnapshotId()}); err != nil {
		t.Fatalf("idempotent DeleteSnapshot: %v", err)
	}
}

func createAndGetVolume(t *testing.T, h *csiHarness, name string) *csi.Volume {
	t.Helper()
	resp, err := h.controller.CreateVolume(context.Background(), createVolumeRequest(name, defaultVolumeParams()))
	if err != nil {
		t.Fatalf("CreateVolume(%s): %v", name, err)
	}
	return resp.GetVolume()
}

func assertFaultApplied(t *testing.T, sim *ArraySimulator) {
	t.Helper()
	for _, rec := range sim.Trace() {
		if rec.FaultApplied {
			return
		}
	}
	t.Fatalf("injected fault did not fire; trace=%+v faults=%+v", sim.Trace(), sim.Faults())
}

func TestCSISanityFaultAfterCommitRecoversIdempotently(t *testing.T) {
	t.Run("CreateVolume", func(t *testing.T) {
		h := startCSIHarness(t, "7.11.0")
		ctx := context.Background()
		// The directory mode PATCH is the durable commit point after the
		// export exists. Fail its response after mutation; the first RPC
		// fails and the retry must reconcile the existing claim.
		h.sim.AddFault(FaultRule{
			Name:          "create-volume-after-commit",
			Method:        "PATCH",
			OperationName: "file.attributes.patch",
			FaultPoint:    FaultAfterCommit,
			StatusCode:    412,
		})
		req := createVolumeRequest("pvc-fault-create", defaultVolumeParams())
		if _, err := h.controller.CreateVolume(ctx, req); err == nil {
			t.Fatal("first CreateVolume unexpectedly succeeded through after-commit fault")
		}
		assertFaultApplied(t, h.sim)
		state := h.sim.SnapshotState()
		if len(state.NFSExports) != 1 || len(state.Quotas) != 0 {
			t.Fatalf("after committed failure state: exports=%d quotas=%d", len(state.NFSExports), len(state.Quotas))
		}
		exportID := state.NFSExports[0].ID
		filesBeforeRetry := len(state.Files)

		retried, err := h.controller.CreateVolume(ctx, req)
		if err != nil {
			t.Fatalf("retry CreateVolume: %v", err)
		}
		if retried.GetVolume().GetVolumeId() == "" {
			t.Fatal("retry CreateVolume returned empty ID")
		}
		state = h.sim.SnapshotState()
		if len(state.NFSExports) != 1 || state.NFSExports[0].ID != exportID || len(state.Quotas) != 1 || len(state.Files) != filesBeforeRetry {
			t.Fatalf("retry leaked or replaced resources: exports=%+v quotas=%+v files=%d want=%d", state.NFSExports, state.Quotas, len(state.Files), filesBeforeRetry)
		}
		replayed, err := h.controller.CreateVolume(ctx, req)
		if err != nil || replayed.GetVolume().GetVolumeId() != retried.GetVolume().GetVolumeId() {
			t.Fatalf("replay after recovery: %v, %+v", err, replayed)
		}
		if got := len(h.sim.SnapshotState().NFSExports); got != 1 {
			t.Fatalf("final export count = %d, want 1", got)
		}
	})

	t.Run("CreateVolumeLostCreateResponse", func(t *testing.T) {
		h := startCSIHarness(t, "7.11.0")
		ctx := context.Background()
		h.sim.AddFault(FaultRule{
			Name:          "nfs-create-after-commit",
			Method:        "POST",
			OperationName: "nfs.create",
			FaultPoint:    FaultAfterCommit,
			StatusCode:    503,
		})
		req := createVolumeRequest("pvc-fault-nfs-create", defaultVolumeParams())
		first, err := h.controller.CreateVolume(ctx, req)
		if err != nil {
			t.Fatalf("CreateVolume with internally reconciled lost response: %v", err)
		}
		assertFaultApplied(t, h.sim)
		second, err := h.controller.CreateVolume(ctx, req)
		if err != nil {
			t.Fatalf("CreateVolume retry: %v", err)
		}
		if first.GetVolume().GetVolumeId() != second.GetVolume().GetVolumeId() {
			t.Fatal("reconciled lost create response changed volume ID")
		}
		if got := len(h.sim.SnapshotState().NFSExports); got != 1 {
			t.Fatalf("lost create response leaked %d exports", got)
		}
	})

	t.Run("CreateSnapshot", func(t *testing.T) {
		h := startCSIHarness(t, "7.11.0")
		ctx := context.Background()
		vol := createAndGetVolume(t, h, "pvc-fault-snapshot")
		// The snapshot and its publication decision file commit, then the
		// decision file response is lost.
		h.sim.AddFault(FaultRule{
			Name:          "snapshot-marker-after-commit",
			Method:        "POST",
			OperationName: "file.entries.post",
			FaultPoint:    FaultAfterCommit,
			StatusCode:    503,
		})
		req := &csi.CreateSnapshotRequest{Name: "snap-fault", SourceVolumeId: vol.GetVolumeId()}
		if _, err := h.controller.CreateSnapshot(ctx, req); err == nil {
			t.Fatal("first CreateSnapshot unexpectedly succeeded through after-commit fault")
		}
		assertFaultApplied(t, h.sim)
		state := h.sim.SnapshotState()
		if len(state.Snapshots) != 1 {
			t.Fatalf("committed snapshot count = %d, want 1", len(state.Snapshots))
		}
		if got := countSnapshotMarkers(state); got != 1 {
			t.Fatalf("committed publication markers = %d, want 1", got)
		}

		retried, err := h.controller.CreateSnapshot(ctx, req)
		if err != nil {
			t.Fatalf("retry CreateSnapshot: %v", err)
		}
		if retried.GetSnapshot().GetSnapshotId() == "" || !retried.GetSnapshot().GetReadyToUse() {
			t.Fatalf("retry snapshot = %+v", retried.GetSnapshot())
		}
		state = h.sim.SnapshotState()
		if len(state.Snapshots) != 1 || countSnapshotMarkers(state) != 1 {
			t.Fatalf("retry leaked snapshots/markers: snapshots=%d markers=%d", len(state.Snapshots), countSnapshotMarkers(state))
		}
		replay, err := h.controller.CreateSnapshot(ctx, req)
		if err != nil || replay.GetSnapshot().GetSnapshotId() != retried.GetSnapshot().GetSnapshotId() {
			t.Fatalf("snapshot replay: %v, %+v", err, replay)
		}
		if got := len(h.sim.SnapshotState().Snapshots); got != 1 {
			t.Fatalf("final snapshot count = %d, want 1", got)
		}
	})

	t.Run("DeleteVolume", func(t *testing.T) {
		h := startCSIHarness(t, "7.11.0")
		ctx := context.Background()
		vol := createAndGetVolume(t, h, "pvc-fault-delete")
		h.sim.AddFault(FaultRule{
			Name:          "nfs-delete-after-commit",
			Method:        "DELETE",
			OperationName: "nfs.delete",
			FaultPoint:    FaultAfterCommit,
			StatusCode:    503,
		})
		delReq := &csi.DeleteVolumeRequest{VolumeId: vol.GetVolumeId()}
		if _, err := h.controller.DeleteVolume(ctx, delReq); err == nil {
			t.Fatal("first DeleteVolume unexpectedly succeeded through after-commit fault")
		}
		assertFaultApplied(t, h.sim)
		state := h.sim.SnapshotState()
		if len(state.NFSExports) != 0 || len(state.Quotas) != 0 {
			t.Fatalf("committed delete leaked resources: exports=%d quotas=%d", len(state.NFSExports), len(state.Quotas))
		}
		if _, err := h.controller.DeleteVolume(ctx, delReq); err != nil {
			t.Fatalf("retry DeleteVolume: %v", err)
		}
		if _, err := h.controller.DeleteVolume(ctx, delReq); err != nil {
			t.Fatalf("second idempotent DeleteVolume: %v", err)
		}
		state = h.sim.SnapshotState()
		if len(state.NFSExports) != 0 || len(state.Quotas) != 0 {
			t.Fatalf("retried delete leaked resources: %+v", state)
		}
	})
}

func countSnapshotMarkers(state SimulatorState) int {
	count := 0
	for _, file := range state.Files {
		if strings.Contains(file.Path, ".csi-snapshot-") && file.Type == qumulo.FileTypeFile {
			count++
		}
	}
	return count
}

// TestStandaloneArraySimulator is the CI helper that serves the simulator for
// an external qumulo-csi-driver + csi-sanity invocation. It is skipped in the
// normal unit-test run.
func TestStandaloneArraySimulator(t *testing.T) {
	if os.Getenv("QUMULO_SIM_STANDALONE") != "1" {
		t.Skip("set QUMULO_SIM_STANDALONE=1 to serve the standalone simulator")
	}
	version := strings.TrimSpace(os.Getenv("QUMULO_SIM_VERSION"))
	if version == "" {
		version = "7.11.0"
	}
	token := strings.TrimSpace(os.Getenv("QUMULO_SIM_TOKEN"))
	if token == "" {
		token = "test-token"
	}
	sim := NewArraySimulatorWithOptions(ArraySimulatorOptions{
		Profile: MustRecordedProfile(version),
		Token:   token,
	})
	defer sim.Close()
	if endpointFile := strings.TrimSpace(os.Getenv("QUMULO_SIM_ENDPOINT_FILE")); endpointFile != "" {
		if err := os.WriteFile(endpointFile, []byte(sim.URL+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("standalone ArraySimulator listening at %s (Core %s)", sim.URL, version)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-stop:
		t.Logf("standalone ArraySimulator stopping on %s", sig)
	case <-time.After(30 * time.Minute):
		t.Log("standalone ArraySimulator timed out")
	}
}

func TestCSISanityWorkflowPinnedSuitesAndJUnitAssertions(t *testing.T) {
	path := filepath.Join("..", "..", ".github", "workflows", "csi-sanity.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(raw)
	focus := `--ginkgo.focus='\[Controller Server\]|Identity Service'`
	if !strings.Contains(workflow, focus) {
		t.Fatalf("workflow focus does not select pinned controller/identity suites; want %s", focus)
	}
	const skipPrefix = "--ginkgo.skip='"
	start := strings.Index(workflow, skipPrefix)
	if start < 0 {
		t.Fatal("workflow has no --ginkgo.skip expression")
	}
	rest := workflow[start+len(skipPrefix):]
	end := strings.Index(rest, "'")
	if end < 0 {
		t.Fatal("workflow --ginkgo.skip expression is unterminated")
	}
	skipExpr := rest[:end]
	for _, forbidden := range []string{
		"should fail when no volume capabilities are provided",
		"should create volume from an existing source snapshot",
	} {
		if strings.Contains(skipExpr, forbidden) {
			t.Fatalf("workflow skip expression still suppresses %q: %s", forbidden, skipExpr)
		}
	}
	for _, required := range []string{
		`csi-sanity-junit.xml`,
		`ExpandVolume [Controller Server]`,
		`ValidateVolumeCapabilities should fail when no volume capabilities are provided`,
		`CreateVolume should create volume from an existing source snapshot`,
		`required suite did not run`,
		`required spec did not pass`,
	} {
		if !strings.Contains(workflow, required) {
			t.Fatalf("workflow missing required JUnit assertion content %q", required)
		}
	}
}
