package csidriver

import (
	"context"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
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
