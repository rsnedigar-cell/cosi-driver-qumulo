package csidriver

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func TestFloatingIPNodeConfigAndHandleTrustPool(t *testing.T) {
	t.Setenv("QUMULO_CSI_MODE", "node")
	t.Setenv("QUMULO_ENDPOINT", "q.example")
	t.Setenv("NODE_ID", "node-a")
	t.Setenv("QUMULO_CSI_FLOATING_IPS", "192.0.2.10,192.0.2.11")
	cfg := ConfigFromEnv("test")
	cfg.HandleKey = testHandleKey
	if err := cfg.Validate(); err != nil {
		t.Fatalf("node floating-IP config: %v", err)
	}
	if len(cfg.FloatingIPs) != 2 {
		t.Fatalf("node discarded floating-IP pool: %v", cfg.FloatingIPs)
	}
	h := volumeHandle{
		Protocol: protocolNFS, Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, Server: "192.0.2.10",
		FSPath: "/vol/nfs/a", DirectoryID: "dir-a", ResourceID: "export-a", ResourceName: "/exports/a",
		SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1",
	}
	volumeID, err := h.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeVolumeHandle(volumeID, cfg); err != nil {
		t.Fatalf("configured floating-IP handle rejected: %v", err)
	}
	h.Server = "192.0.2.99"
	outsideID, err := h.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeVolumeHandle(outsideID, cfg); err == nil {
		t.Fatal("handle outside configured floating-IP pool was accepted")
	}
}

func TestFloatingIPFreshPublicationRecordedAfterVerification(t *testing.T) {
	root := secureTempDir(t)
	cfg := Config{
		Name: DefaultDriverName, Version: "test", Mode: "node", NodeID: "node-a",
		Endpoint: "q.example", DataServer: "q-data.example", RESTPort: "8000",
		FloatingIPs: []string{"192.0.2.10", "192.0.2.11"},
		KubeletRoot: root, StateDir: root, HandleKey: testHandleKey,
	}
	h := volumeHandle{
		Protocol: protocolNFS, Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, Server: "192.0.2.10",
		FSPath: "/vol/nfs/a", DirectoryID: "dir-a", ResourceID: "export-a", ResourceName: "/exports/a",
		SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1",
	}
	volumeID, err := h.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	d := New(cfg, nil)
	mounter := &fakeMounter{}
	d.mounter = mounter
	if _, err := d.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
		VolumeId: volumeID, TargetPath: filepath.Join(root, "pods", "pod-a", "target"),
		VolumeCapability: mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER),
	}); err != nil {
		t.Fatalf("NodePublishVolume: %v", err)
	}
	selected, found := d.floatingIPs.SelectedIP(volumeID, cfg.NodeID)
	if !found || selected != h.Server {
		t.Fatalf("verified publication selection = %q found=%t, want %q", selected, found, h.Server)
	}
	if err := d.floatingIPs.MarkUnhealthy(h.Server, time.Now(), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := d.verifyFloatingIPHandle(h); err != nil {
		t.Fatalf("existing publication stopped being accepted after health change: %v", err)
	}
}

const testFloatingPool = "192.0.2.10,192.0.2.11,192.0.2.12"

// floatingIPDriver configures one pod through the environment the chart
// renders, so the tests cover the variable reaching both workloads.
func floatingIPDriver(t *testing.T, mode, dataServer, pool string) (*Driver, *fakeMounter) {
	t.Helper()
	state := secureTempDir(t)
	t.Setenv("QUMULO_CSI_MODE", mode)
	t.Setenv("QUMULO_ENDPOINT", "https://q.example.com")
	t.Setenv("QUMULO_DATA_SERVER", dataServer)
	t.Setenv("QUMULO_CSI_STATE_DIR", state)
	t.Setenv("KUBELET_ROOT_DIR", state)
	t.Setenv("CSI_ENDPOINT", "unix://"+filepath.Join(state, "csi.sock"))
	t.Setenv("QUMULO_CSI_FLOATING_IPS", pool)
	t.Setenv("NODE_ID", "node-a")
	cfg := ConfigFromEnv("test")
	cfg.HandleKey = testHandleKey
	if err := cfg.Validate(); err != nil {
		t.Fatalf("%s config: %v", mode, err)
	}
	d, err := NewWithEnterpriseOptions(cfg, nil, EnterpriseOptions{})
	if err != nil {
		t.Fatalf("%s driver: %v", mode, err)
	}
	mounter := &fakeMounter{}
	d.mounter = mounter
	d.connector = fakeConnector{backend: &fakeBackend{attrs: &qumulo.FileAttributes{ID: "dir-1", Path: "/k8s-volumes/nfs/vol"}}}
	return d, mounter
}

func createdVolumeServer(t *testing.T, d *Driver, name string) (volumeID, server string) {
	t.Helper()
	resp, err := d.CreateVolume(context.Background(), &csi.CreateVolumeRequest{
		Name:               name,
		CapacityRange:      &csi.CapacityRange{RequiredBytes: 1 << 30},
		VolumeCapabilities: []*csi.VolumeCapability{mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER)},
		Parameters:         map[string]string{"protocol": "nfs", "allowedNetworks": "192.0.2.0/24"},
	})
	if err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	volumeID = resp.GetVolume().GetVolumeId()
	h, err := decodeVolumeHandle(volumeID, d.cfg)
	if err != nil {
		t.Fatalf("decode created volume: %v", err)
	}
	if got := resp.GetVolume().GetVolumeContext()["server"]; got != h.Server {
		t.Fatalf("volume context server = %q, signed server = %q", got, h.Server)
	}
	return volumeID, h.Server
}

func publishRequest(d *Driver, volumeID string) *csi.NodePublishVolumeRequest {
	return &csi.NodePublishVolumeRequest{
		VolumeId: volumeID, TargetPath: filepath.Join(d.cfg.KubeletRoot, "pods", "pod-a", "target"),
		VolumeCapability: mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER),
	}
}

func stageRequest(d *Driver, volumeID string) *csi.NodeStageVolumeRequest {
	return &csi.NodeStageVolumeRequest{
		VolumeId: volumeID, StagingTargetPath: filepath.Join(d.cfg.KubeletRoot, "staging", "pv-a"),
		VolumeCapability: mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER),
	}
}

// With the pool on both workloads the controller signs a pool address, every
// replica signs the same one for the same request, and the node mounts it.
func TestFloatingIPControllerSignsPoolAddressForNode(t *testing.T) {
	first, _ := floatingIPDriver(t, "controller", "q-data.example.com", testFloatingPool)
	second, _ := floatingIPDriver(t, "controller", "q-data.example.com", testFloatingPool)
	used := map[string]bool{}
	for _, name := range []string{"pvc-a", "pvc-b", "pvc-c", "pvc-d", "pvc-e", "pvc-f", "pvc-g", "pvc-h"} {
		// A fresh backend per name models separate volumes.
		for _, d := range []*Driver{first, second} {
			d.connector = fakeConnector{backend: &fakeBackend{attrs: &qumulo.FileAttributes{ID: "dir-1", Path: "/k8s-volumes/nfs/vol"}}}
		}
		volumeID, server := createdVolumeServer(t, first, name)
		if !slices.Contains(strings.Split(testFloatingPool, ","), server) {
			t.Fatalf("controller signed %q, which is not in the pool %q", server, testFloatingPool)
		}
		if _, other := createdVolumeServer(t, second, name); other != server {
			t.Fatalf("replicas disagree on %q: %q and %q; a retry would conflict with the existing claim", name, server, other)
		}
		used[server] = true

		node, mounter := floatingIPDriver(t, "node", "q-data.example.com", testFloatingPool)
		if _, err := node.NodeStageVolume(context.Background(), stageRequest(node, volumeID)); err != nil {
			t.Fatalf("NodeStageVolume: %v", err)
		}
		if _, err := node.NodePublishVolume(context.Background(), publishRequest(node, volumeID)); err != nil {
			t.Fatalf("NodePublishVolume of a pool address: %v", err)
		}
		if !strings.HasPrefix(mounter.mountSource, server+":/") {
			t.Fatalf("mounted %q, want the signed server %q", mounter.mountSource, server)
		}
		if selected, ok := node.floatingIPs.SelectedIP(volumeID, node.cfg.NodeID); !ok || selected != server {
			t.Fatalf("recorded selection = %q found=%t, want %q", selected, ok, server)
		}
	}
	if len(used) < 2 {
		t.Fatalf("eight volumes all landed on %v; the pool is not being spread", used)
	}
}

// PVs provisioned before the pool was enabled are signed with the static data
// server. Enabling the pool must not strand them.
func TestFloatingIPNodeAcceptsStaticDataServerForExistingVolumes(t *testing.T) {
	for _, tc := range []struct {
		name, provisionedWith, nodeDataServer, mountPrefix string
	}{
		{name: "explicit data server", provisionedWith: "q-data.example.com", nodeDataServer: "q-data.example.com", mountPrefix: "q-data.example.com:/"},
		{name: "defaulted to the endpoint host", mountPrefix: "q.example.com:/"},
		{name: "hostname case", provisionedWith: "q-data.example.com", nodeDataServer: "Q-Data.Example.com", mountPrefix: "q-data.example.com:/"},
		{name: "address outside the pool", provisionedWith: "192.0.2.50", nodeDataServer: "192.0.2.50", mountPrefix: "192.0.2.50:/"},
		{name: "IPv6 address", provisionedWith: "2001:db8::50", nodeDataServer: "2001:db8::50", mountPrefix: "[2001:db8::50]:/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, _ := floatingIPDriver(t, "controller", tc.provisionedWith, "")
			volumeID, _ := createdVolumeServer(t, before, "pvc-existing")

			node, mounter := floatingIPDriver(t, "node", tc.nodeDataServer, testFloatingPool)
			if _, err := node.NodeStageVolume(context.Background(), stageRequest(node, volumeID)); err != nil {
				t.Fatalf("NodeStageVolume of a pre-existing volume: %v", err)
			}
			// The second publish takes the already-mounted path.
			for _, attempt := range []string{"first", "repeated"} {
				if _, err := node.NodePublishVolume(context.Background(), publishRequest(node, volumeID)); err != nil {
					t.Fatalf("%s NodePublishVolume of a pre-existing volume: %v", attempt, err)
				}
			}
			if !strings.HasPrefix(mounter.mountSource, tc.mountPrefix) {
				t.Fatalf("mounted %q, want prefix %q", mounter.mountSource, tc.mountPrefix)
			}
			if mounter.unmountCalls != 0 || !mounter.mounted {
				t.Fatalf("publication was rolled back: unmounts=%d mounted=%t", mounter.unmountCalls, mounter.mounted)
			}
			if selected, ok := node.floatingIPs.SelectedIP(volumeID, node.cfg.NodeID); ok {
				t.Fatalf("static data server was recorded as pool selection %q", selected)
			}

			// The controller keeps managing the old volume as well.
			after, _ := floatingIPDriver(t, "controller", tc.nodeDataServer, testFloatingPool)
			if _, err := after.ControllerExpandVolume(context.Background(), &csi.ControllerExpandVolumeRequest{
				VolumeId: volumeID, CapacityRange: &csi.CapacityRange{RequiredBytes: 2 << 30},
			}); err != nil {
				t.Fatalf("ControllerExpandVolume of a pre-existing volume: %v", err)
			}
		})
	}
}

// Accepting the static server must not widen trust to anything else, even
// when the handle carries a valid signature.
func TestFloatingIPNodeRejectsForeignDataServer(t *testing.T) {
	for _, foreign := range []string{"192.0.2.13", "198.51.100.10", "evil.example.com", "q-data.example.com.evil.example.com", "2001:db8::10"} {
		t.Run(foreign, func(t *testing.T) {
			node, mounter := floatingIPDriver(t, "node", "q-data.example.com", testFloatingPool)
			h := volumeHandle{
				Protocol: protocolNFS, Endpoint: node.cfg.Endpoint, RESTPort: node.cfg.RESTPort, Server: foreign,
				FSPath: "/vol/nfs/a", DirectoryID: "dir-a", ResourceID: "export-a", ResourceName: "/exports/a",
				SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1",
			}
			volumeID, err := h.encode(testHandleKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := node.NodeStageVolume(context.Background(), stageRequest(node, volumeID)); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("NodeStageVolume code=%s err=%v, want InvalidArgument", status.Code(err), err)
			}
			if _, err := node.NodePublishVolume(context.Background(), publishRequest(node, volumeID)); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("NodePublishVolume code=%s err=%v, want InvalidArgument", status.Code(err), err)
			}

			// A configuration that never went through Validate has no data
			// server. That must mean "the endpoint host", not "anything".
			node.cfg.DataServer = ""
			if _, err := node.NodePublishVolume(context.Background(), publishRequest(node, volumeID)); status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("NodePublishVolume without a data server code=%s err=%v, want FailedPrecondition", status.Code(err), err)
			}
			if mounter.mountSource != "" {
				t.Fatalf("foreign data server was mounted: %q", mounter.mountSource)
			}
		})
	}
}
