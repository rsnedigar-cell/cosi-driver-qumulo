package csidriver

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestGetCapacityHonestStatusAndSingleReporter(t *testing.T) {
	cfg := Config{
		Name: DefaultDriverName, Version: "test", Mode: "controller",
		Endpoint: "q.example", DataServer: "q-data.example", RESTPort: "8000",
		BasePath: "/k8s-volumes", HandleKey: testHandleKey,
	}
	d := New(cfg, nil)
	caps, err := d.ControllerGetCapabilities(context.Background(), &csi.ControllerGetCapabilitiesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if hasControllerCapability(caps, csi.ControllerServiceCapability_RPC_GET_CAPACITY) {
		t.Fatal("GET_CAPACITY advertised without a configured probe")
	}
	if _, err := d.GetCapacity(context.Background(), &csi.GetCapacityRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("GetCapacity without probe code=%s err=%v, want Unavailable", status.Code(err), err)
	}
	if _, err := d.GetCapacity(context.Background(), &csi.GetCapacityRequest{Parameters: map[string]string{
		"protocol": "nfs", "endpoint": "192.0.2.10",
	}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid GetCapacity code=%s err=%v, want InvalidArgument", status.Code(err), err)
	}
	var nilDriver *Driver
	if _, err := nilDriver.GetCapacity(context.Background(), &csi.GetCapacityRequest{}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("nil driver GetCapacity code=%s err=%v, want Unimplemented", status.Code(err), err)
	}

	var calls atomic.Int32
	d.SetClusterCapacityProbe(ClusterCapacityProbeFunc(func(context.Context, string) (ClusterCapacity, error) {
		calls.Add(1)
		return ClusterCapacity{TotalBytes: 1 << 40, FreeBytes: 1 << 39}, nil
	}))
	caps, err = d.ControllerGetCapabilities(context.Background(), &csi.ControllerGetCapabilitiesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if !hasControllerCapability(caps, csi.ControllerServiceCapability_RPC_GET_CAPACITY) {
		t.Fatal("GET_CAPACITY not advertised with configured probe")
	}
	first, err := d.GetCapacity(context.Background(), &csi.GetCapacityRequest{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.GetCapacity(context.Background(), &csi.GetCapacityRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if first.GetAvailableCapacity() <= 0 || second.GetAvailableCapacity() != first.GetAvailableCapacity() {
		t.Fatalf("capacity responses differ: first=%d second=%d", first.GetAvailableCapacity(), second.GetAvailableCapacity())
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("probe calls=%d, want 1 (single cached reporter held on Driver)", got)
	}
	d.SetClusterCapacityProbe(nil)
	if _, err := d.GetCapacity(context.Background(), &csi.GetCapacityRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("GetCapacity after clearing probe code=%s err=%v", status.Code(err), err)
	}
}

func TestNodeCapabilitiesAdvertiseVolumeStats(t *testing.T) {
	root := secureTempDir(t)
	cfg := Config{
		Name: DefaultDriverName, Version: "test", Mode: "node", NodeID: "node-a",
		Address: DefaultNodeAddr, Endpoint: "q.example", DataServer: "q-data.example",
		RESTPort: "8000", KubeletRoot: root, StateDir: root, HandleKey: testHandleKey,
	}
	d := New(cfg, nil)
	caps, err := d.NodeGetCapabilities(context.Background(), &csi.NodeGetCapabilitiesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	foundVolumeStats := false
	for _, cap := range caps.GetCapabilities() {
		if cap.GetRpc().GetType() == csi.NodeServiceCapability_RPC_GET_VOLUME_STATS {
			foundVolumeStats = true
		}
	}
	if !foundVolumeStats {
		t.Fatal("GET_VOLUME_STATS not advertised")
	}
	if _, err := d.NodeGetVolumeStats(context.Background(), nil); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("NodeGetVolumeStats(nil) code=%s err=%v, want InvalidArgument", status.Code(err), err)
	}
	d.mounter = &fakeMounter{}
	if _, err := d.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{
		VolumeId:   "vol-1",
		VolumePath: testStatsVolumePath(root),
	}); status.Code(err) != codes.NotFound {
		t.Fatalf("NodeGetVolumeStats unmounted path code=%s err=%v, want NotFound", status.Code(err), err)
	}
}
