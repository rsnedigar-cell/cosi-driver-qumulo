package csidriver

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestShowbackVolumeLifecycleAggregatesWithoutDoubleCounting(t *testing.T) {
	cfg := enterpriseTestConfig()
	cfg.ShowbackEnabled = true
	backend := &fakeBackend{snapshotUsage: 4096}
	d, err := NewWithEnterpriseOptions(cfg, nil, EnterpriseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d.connector = fakeConnector{backend: backend}
	ctx := context.Background()

	firstReq := enterpriseCreateRequest()
	first, err := d.CreateVolume(ctx, firstReq)
	if err != nil {
		t.Fatalf("CreateVolume first: %v", err)
	}
	if _, err := d.CreateVolume(ctx, firstReq); err != nil {
		t.Fatalf("CreateVolume retry: %v", err)
	}
	collector := d.ShowbackCollector()
	summary := collector.ShowbackSummary("team-a")
	if summary.VolumeCount != 1 || summary.QuotaBytes != 1<<30 || summary.UsedBytes != 4096 {
		t.Fatalf("after create/retry summary = %+v", summary)
	}

	resetVolumeClaim(backend)
	secondReq := enterpriseCreateRequest()
	secondReq.Name = "claim-two"
	secondReq.CapacityRange = &csi.CapacityRange{RequiredBytes: 2 << 30}
	second, err := d.CreateVolume(ctx, secondReq)
	if err != nil {
		t.Fatalf("CreateVolume second: %v", err)
	}
	summary = collector.ShowbackSummary("team-a")
	if summary.VolumeCount != 2 || summary.QuotaBytes != 3<<30 || summary.UsedBytes != 8192 {
		t.Fatalf("after second create summary = %+v", summary)
	}

	if _, err := d.ControllerExpandVolume(ctx, &csi.ControllerExpandVolumeRequest{
		VolumeId: first.GetVolume().GetVolumeId(), CapacityRange: &csi.CapacityRange{RequiredBytes: 3 << 30},
	}); err != nil {
		t.Fatalf("ControllerExpandVolume: %v", err)
	}
	summary = collector.ShowbackSummary("team-a")
	if summary.VolumeCount != 2 || summary.QuotaBytes != 5<<30 || summary.UsedBytes != 8192 {
		t.Fatalf("after expansion summary = %+v", summary)
	}

	if _, err := d.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: second.GetVolume().GetVolumeId()}); err != nil {
		t.Fatalf("DeleteVolume second: %v", err)
	}
	summary = collector.ShowbackSummary("team-a")
	if summary.VolumeCount != 1 || summary.QuotaBytes != 3<<30 || summary.UsedBytes != 4096 {
		t.Fatalf("after deleting one sibling summary = %+v", summary)
	}
	if _, err := d.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: first.GetVolume().GetVolumeId()}); err != nil {
		t.Fatalf("DeleteVolume first: %v", err)
	}
	summary = collector.ShowbackSummary("team-a")
	if summary.VolumeCount != 0 || summary.QuotaBytes != 0 || summary.UsedBytes != 0 {
		t.Fatalf("after deleting last volume summary = %+v", summary)
	}
}

func TestShowbackDisabledDoesNotCollectVolumeData(t *testing.T) {
	cfg := enterpriseTestConfig()
	d, err := NewWithEnterpriseOptions(cfg, nil, EnterpriseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d.connector = fakeConnector{backend: &fakeBackend{snapshotUsage: 4096}}
	if _, err := d.CreateVolume(context.Background(), enterpriseCreateRequest()); err != nil {
		t.Fatal(err)
	}
	if _, exists := driverShowbacks.Load(d); exists {
		t.Fatal("disabled showback initialized a collector during CreateVolume")
	}
	if len(d.showbackVolumes) != 0 {
		t.Fatalf("disabled showback retained %d volume contributions", len(d.showbackVolumes))
	}
}

// showbackDriver is a controller process with its own handle records, as after
// a rollout that changed QUMULO_CSI_ENABLE_SHOWBACK.
func showbackDriver(t *testing.T, enabled bool, stateDir string, backend *fakeBackend) *Driver {
	t.Helper()
	processHandleRecords.Clear()
	t.Cleanup(processHandleRecords.Clear)
	cfg := enterpriseTestConfig()
	cfg.ShowbackEnabled = enabled
	cfg.StateDir = stateDir
	d, err := NewWithEnterpriseOptions(cfg, nil, EnterpriseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d.connector = fakeConnector{backend: backend}
	return d
}

func requireShowback(t *testing.T, d *Driver, volumes int, quota int64) {
	t.Helper()
	summary := d.ShowbackCollector().ShowbackSummary("team-a")
	if int64(summary.VolumeCount) != int64(volumes) || int64(summary.QuotaBytes) != quota {
		t.Fatalf("showback summary = %+v, want %d volumes with %d quota bytes", summary, volumes, quota)
	}
}

func TestShowbackToggleDuringCreateVolumeRetry(t *testing.T) {
	ctx := context.Background()
	for _, enable := range []bool{true, false} {
		t.Run(fmt.Sprintf("enable=%t", enable), func(t *testing.T) {
			// The first attempt claims the volume on the array and then fails.
			backend := &fakeBackend{validateErr: errors.New("array connection lost")}
			before := showbackDriver(t, !enable, secureTempDir(t), backend)
			if _, err := before.CreateVolume(ctx, enterpriseCreateRequest()); err == nil {
				t.Fatal("first CreateVolume succeeded")
			}
			if backend.spec == "" {
				t.Fatal("first CreateVolume failed before it claimed the volume")
			}
			claim := backend.spec
			backend.validateErr = nil

			after := showbackDriver(t, enable, secureTempDir(t), backend)
			resp, err := after.CreateVolume(ctx, enterpriseCreateRequest())
			if err != nil {
				t.Fatalf("CreateVolume retry: %v", err)
			}
			if backend.spec != claim {
				t.Fatalf("retry changed the claim from %s to %s", claim, backend.spec)
			}
			h, err := decodeVolumeHandle(resp.GetVolume().GetVolumeId(), after.cfg)
			if err != nil {
				t.Fatal(err)
			}
			if !enable {
				if h.Namespace != "" || len(after.showbackVolumes) != 0 {
					t.Fatalf("disabled showback attributed the volume: namespace=%q volumes=%d", h.Namespace, len(after.showbackVolumes))
				}
				return
			}
			if h.Namespace != "team-a" {
				t.Fatalf("handle namespace = %q, want team-a", h.Namespace)
			}
			requireShowback(t, after, 1, 1<<30)
			if _, err := after.ControllerExpandVolume(ctx, &csi.ControllerExpandVolumeRequest{
				VolumeId: resp.GetVolume().GetVolumeId(), CapacityRange: &csi.CapacityRange{RequiredBytes: 2 << 30},
			}); err != nil {
				t.Fatal(err)
			}
			requireShowback(t, after, 1, 2<<30)
		})
	}
}

// If the first response was lost, the retry must return the volume ID that was
// already issued, with a volume context that matches it.
func TestShowbackToggleKeepsIssuedVolumeID(t *testing.T) {
	ctx := context.Background()
	for _, enable := range []bool{true, false} {
		t.Run(fmt.Sprintf("enable=%t", enable), func(t *testing.T) {
			backend, stateDir := &fakeBackend{}, secureTempDir(t)
			first, err := showbackDriver(t, !enable, stateDir, backend).CreateVolume(ctx, enterpriseCreateRequest())
			if err != nil {
				t.Fatal(err)
			}
			after := showbackDriver(t, enable, stateDir, backend)
			retry, err := after.CreateVolume(ctx, enterpriseCreateRequest())
			if err != nil {
				t.Fatalf("CreateVolume retry: %v", err)
			}
			volumeID := retry.GetVolume().GetVolumeId()
			if volumeID != first.GetVolume().GetVolumeId() {
				t.Fatal("changing showback changed the ID of an existing volume")
			}
			valid, err := after.ValidateVolumeCapabilities(ctx, &csi.ValidateVolumeCapabilitiesRequest{
				VolumeId: volumeID, VolumeContext: retry.GetVolume().GetVolumeContext(),
				VolumeCapabilities: enterpriseCreateRequest().GetVolumeCapabilities(),
			})
			if err != nil || valid.GetConfirmed() == nil {
				t.Fatalf("volume context does not match the volume ID: %v err=%v", valid, err)
			}
			if !enable {
				if len(after.showbackVolumes) != 0 {
					t.Fatalf("disabled showback retained %d volumes", len(after.showbackVolumes))
				}
				return
			}
			// The ID was issued without a namespace, but the request names it.
			requireShowback(t, after, 1, 1<<30)
			if _, err := after.ControllerExpandVolume(ctx, &csi.ControllerExpandVolumeRequest{
				VolumeId: volumeID, CapacityRange: &csi.CapacityRange{RequiredBytes: 2 << 30},
			}); err != nil {
				t.Fatal(err)
			}
			requireShowback(t, after, 1, 2<<30)
			if _, err := after.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: volumeID}); err != nil {
				t.Fatal(err)
			}
			requireShowback(t, after, 0, 0)
		})
	}
}

func TestShowbackToggleStillRejectsDifferentRequest(t *testing.T) {
	ctx := context.Background()
	for _, enable := range []bool{true, false} {
		for key, value := range map[string]string{
			"directoryMode":                    "0700",
			"allowedNetworks":                  "198.51.100.0/24",
			"csi.storage.k8s.io/pvc/namespace": "team-b",
		} {
			t.Run(fmt.Sprintf("enable=%t/%s", enable, key), func(t *testing.T) {
				backend := &fakeBackend{}
				if _, err := showbackDriver(t, !enable, secureTempDir(t), backend).CreateVolume(ctx, enterpriseCreateRequest()); err != nil {
					t.Fatal(err)
				}
				req := enterpriseCreateRequest()
				req.Parameters[key] = value
				after := showbackDriver(t, enable, secureTempDir(t), backend)
				if _, err := after.CreateVolume(ctx, req); status.Code(err) != codes.AlreadyExists {
					t.Fatalf("CreateVolume with a different %s: %v, want AlreadyExists", key, err)
				}
				if len(after.showbackVolumes) != 0 {
					t.Fatal("rejected request was counted in showback")
				}
			})
		}
	}
}

func TestVolumeFingerprintCoversIdentityButNotShowback(t *testing.T) {
	fingerprint := func(change func(*volumeOptions)) string {
		t.Helper()
		opts := volumeOptions{Protocol: protocolNFS, Endpoint: "qumulo.example.com", RESTPort: "8000", Parameters: map[string]string{"protocol": "nfs"}}
		change(&opts)
		sum, err := volumeSpecFingerprint(opts)
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	base := fingerprint(func(*volumeOptions) {})
	if got := fingerprint(func(o *volumeOptions) { o.ShowbackNamespace = "team-a" }); got != base {
		t.Fatal("showback attribution changed the immutable volume specification")
	}
	if got := fingerprint(func(o *volumeOptions) { o.Namespace, o.NamespaceUID = "team-a", legacyNamespaceUID("team-a") }); got == base {
		t.Fatal("the namespace identity is missing from the immutable volume specification")
	}
}
