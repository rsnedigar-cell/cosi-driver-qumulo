package csidriver

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestNodeGetVolumeStatsBytesAndInodes(t *testing.T) {
	dir := t.TempDir()
	probe := FSStatsProbeFunc{
		ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
			return MountHealth{Mounted: true, Reachable: true}, nil
		},
		StatFSFunc: func(context.Context, string) (FSUsage, error) {
			return FSUsage{
				TotalBytes:      1000,
				UsedBytes:       400,
				AvailableBytes:  600,
				TotalInodes:     200,
				UsedInodes:      50,
				AvailableInodes: 150,
			}, nil
		},
	}
	p := NewVolumeStatsProvider(probe)
	resp, cond, err := p.NodeGetVolumeStatsWithCondition(context.Background(), &csi.NodeGetVolumeStatsRequest{
		VolumeId:   "vol-1",
		VolumePath: dir,
	})
	if err != nil {
		t.Fatalf("NodeGetVolumeStats err=%v", err)
	}
	if cond == nil || cond.Abnormal {
		t.Fatalf("condition=%+v, want healthy", cond)
	}
	if len(resp.GetUsage()) != 2 {
		t.Fatalf("usage count=%d, want 2", len(resp.GetUsage()))
	}
	bytesUsage := findUsage(resp, csi.VolumeUsage_BYTES)
	if bytesUsage == nil || bytesUsage.Total != 1000 || bytesUsage.Used != 400 || bytesUsage.Available != 600 {
		t.Fatalf("bytes usage=%+v", bytesUsage)
	}
	inodeUsage := findUsage(resp, csi.VolumeUsage_INODES)
	if inodeUsage == nil || inodeUsage.Total != 200 || inodeUsage.Used != 50 || inodeUsage.Available != 150 {
		t.Fatalf("inode usage=%+v", inodeUsage)
	}

	// The legacy field-2 condition must survive protobuf round-tripping.
	raw, err := proto.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	var decoded csi.NodeGetVolumeStatsResponse
	if err := proto.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	gotCond := VolumeConditionFromStatsResponse(&decoded)
	if gotCond == nil || gotCond.Abnormal {
		t.Fatalf("decoded condition=%+v, want healthy", gotCond)
	}

	// The plain RPC wrapper returns the same response.
	resp2, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1", VolumePath: dir})
	if err != nil || len(resp2.GetUsage()) != 2 {
		t.Fatalf("plain wrapper resp=%v err=%v", resp2, err)
	}
}

func findUsage(resp *csi.NodeGetVolumeStatsResponse, unit csi.VolumeUsage_Unit) *csi.VolumeUsage {
	for _, u := range resp.GetUsage() {
		if u.GetUnit() == unit {
			return u
		}
	}
	return nil
}

func TestNodeGetVolumeStatsQuotaOverride(t *testing.T) {
	dir := t.TempDir()
	probe := FSStatsProbeFunc{
		ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
			return MountHealth{Mounted: true, Reachable: true}, nil
		},
		StatFSFunc: func(context.Context, string) (FSUsage, error) {
			// Whole-cluster figures must not leak through for quota-backed volumes.
			return FSUsage{
				TotalBytes:      1 << 50,
				UsedBytes:       1 << 49,
				AvailableBytes:  1 << 49,
				TotalInodes:     10000,
				UsedInodes:      1000,
				AvailableInodes: 9000,
			}, nil
		},
	}
	const limit = uint64(10 << 30)
	const used = uint64(2 << 30)
	p := NewVolumeStatsProvider(probe).WithQuotaProbe(QuotaStatsProbeFunc(func(_ context.Context, volumeID, path string) (QuotaStats, error) {
		if volumeID != "vol-quota" || path != dir {
			t.Fatalf("unexpected quota probe args volumeID=%q path=%q", volumeID, path)
		}
		return QuotaStats{Enabled: true, LimitBytes: limit, UsedBytes: used, LimitInodes: 500, UsedInodes: 100}, nil
	}))
	resp, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{
		VolumeId:   "vol-quota",
		VolumePath: dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	bytesUsage := findUsage(resp, csi.VolumeUsage_BYTES)
	if bytesUsage.Total != int64(limit) || bytesUsage.Used != int64(used) || bytesUsage.Available != int64(limit-used) {
		t.Fatalf("bytes usage=%+v, want quota total=%d used=%d available=%d", bytesUsage, limit, used, limit-used)
	}
	inodeUsage := findUsage(resp, csi.VolumeUsage_INODES)
	if inodeUsage.Total != 500 || inodeUsage.Used != 100 || inodeUsage.Available != 400 {
		t.Fatalf("inode usage=%+v, want quota inode override", inodeUsage)
	}
}

func TestNodeGetVolumeStatsQuotaOverLimitAndFallback(t *testing.T) {
	dir := t.TempDir()
	probe := FSStatsProbeFunc{
		ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
			return MountHealth{Mounted: true, Reachable: true}, nil
		},
		StatFSFunc: func(context.Context, string) (FSUsage, error) {
			return FSUsage{TotalBytes: 100, UsedBytes: 10, AvailableBytes: 90, TotalInodes: 10, UsedInodes: 1, AvailableInodes: 9}, nil
		},
	}
	// Quota errors fall back to the statfs view.
	p := NewVolumeStatsProvider(probe).WithQuotaProbe(QuotaStatsProbeFunc(func(context.Context, string, string) (QuotaStats, error) {
		return QuotaStats{}, errors.New("quota unavailable")
	}))
	resp, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: "v", VolumePath: dir})
	if err != nil {
		t.Fatal(err)
	}
	if b := findUsage(resp, csi.VolumeUsage_BYTES); b == nil || b.Total != 100 {
		t.Fatalf("bytes usage=%+v, want statfs fallback", b)
	}

	// Over-limit quota clamps available bytes to zero.
	p.WithQuotaProbe(QuotaStatsProbeFunc(func(context.Context, string, string) (QuotaStats, error) {
		return QuotaStats{Enabled: true, LimitBytes: 100, UsedBytes: 150}, nil
	}))
	resp, err = p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: "v", VolumePath: dir})
	if err != nil {
		t.Fatal(err)
	}
	if b := findUsage(resp, csi.VolumeUsage_BYTES); b == nil || b.Available != 0 || b.Total != 100 {
		t.Fatalf("bytes usage=%+v, want available=0 total=100", b)
	}
}

func TestNodeGetVolumeStatsInvalidInput(t *testing.T) {
	dir := t.TempDir()
	p := NewVolumeStatsProvider(FSStatsProbeFunc{
		ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
			return MountHealth{Mounted: true, Reachable: true}, nil
		},
		StatFSFunc: func(context.Context, string) (FSUsage, error) {
			return FSUsage{}, nil
		},
	})
	tests := []struct {
		name string
		req  *csi.NodeGetVolumeStatsRequest
	}{
		{name: "nil request", req: nil},
		{name: "empty volume id", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "", VolumePath: dir}},
		{name: "blank volume id", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "  ", VolumePath: dir}},
		{name: "empty path", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "v", VolumePath: ""}},
		{name: "relative path", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "v", VolumePath: "var/lib/kubelet/pods"}},
		{name: "traversal path", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "v", VolumePath: "/var/lib/kubelet/../escape"}},
		{name: "raw traversal path", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "v", VolumePath: "/var/../etc"}},
		{name: "unclean path", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "v", VolumePath: "/var/lib//kubelet/"}},
		{name: "null byte", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "v", VolumePath: "/var/lib/kubelet\x00/pods"}},
		{name: "control char in id", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "v\n", VolumePath: dir}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := p.NodeGetVolumeStats(context.Background(), tc.req)
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("err=%v code=%s, want InvalidArgument", err, status.Code(err))
			}
		})
	}
}

func TestNodeGetVolumeStatsNotFound(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	p := NewVolumeStatsProvider(FSStatsProbeFunc{
		ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
			return MountHealth{Mounted: true, Reachable: true}, nil
		},
		StatFSFunc: func(context.Context, string) (FSUsage, error) {
			return FSUsage{}, nil
		},
	})
	_, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{
		VolumeId:   "vol-1",
		VolumePath: missing,
	})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("err=%v code=%s, want NotFound", err, status.Code(err))
	}

	dir := t.TempDir()
	p = NewVolumeStatsProvider(FSStatsProbeFunc{
		ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
			return MountHealth{}, os.ErrNotExist
		},
	})
	_, err = p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{
		VolumeId:   "vol-1",
		VolumePath: dir,
	})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("probe not-exist err=%v code=%s, want NotFound", err, status.Code(err))
	}
}

func TestNodeGetVolumeStatsHungProbeTimesOutAsAbnormal(t *testing.T) {
	dir := t.TempDir()
	probe := FSStatsProbeFunc{
		ProbeMountFunc: func(ctx context.Context, _ string) (MountHealth, error) {
			<-ctx.Done()
			return MountHealth{}, ctx.Err()
		},
		StatFSFunc: func(ctx context.Context, _ string) (FSUsage, error) {
			<-ctx.Done()
			return FSUsage{}, ctx.Err()
		},
	}
	p := NewVolumeStatsProvider(probe).WithTimeout(20 * time.Millisecond)
	start := time.Now()
	resp, cond, err := p.NodeGetVolumeStatsWithCondition(context.Background(), &csi.NodeGetVolumeStatsRequest{
		VolumeId:   "vol-hung",
		VolumePath: dir,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("hung probe returned error instead of condition: %v", err)
	}
	if resp == nil {
		t.Fatal("hung probe returned nil response")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("hung probe took %v, expected bounded timeout", elapsed)
	}
	if cond == nil || !cond.Abnormal || !strings.Contains(strings.ToLower(cond.Message), "timed out") {
		t.Fatalf("condition=%+v, want Abnormal timeout message", cond)
	}
	got := VolumeConditionFromStatsResponse(resp)
	if got == nil || !got.Abnormal || got.Message != cond.Message {
		t.Fatalf("attached condition=%+v, want %+v", got, cond)
	}
}

func TestNodeGetVolumeStatsESTALEAndUnmountedBecomeAbnormal(t *testing.T) {
	dir := t.TempDir()

	estale := FSStatsProbeFunc{
		ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
			return MountHealth{}, syscall.ESTALE
		},
	}
	p := NewVolumeStatsProvider(estale)
	resp, cond, err := p.NodeGetVolumeStatsWithCondition(context.Background(), &csi.NodeGetVolumeStatsRequest{
		VolumeId:   "vol-estale",
		VolumePath: dir,
	})
	if err != nil {
		t.Fatalf("ESTALE returned error: %v", err)
	}
	if resp == nil || cond == nil || !cond.Abnormal || !strings.Contains(strings.ToLower(cond.Message), "stale") {
		t.Fatalf("ESTALE resp=%v cond=%+v, want Abnormal stale", resp, cond)
	}

	unmounted := FSStatsProbeFunc{
		ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
			return MountHealth{Mounted: false, Reachable: false, Message: "volume is not mounted"}, nil
		},
	}
	p = NewVolumeStatsProvider(unmounted)
	resp, cond, err = p.NodeGetVolumeStatsWithCondition(context.Background(), &csi.NodeGetVolumeStatsRequest{
		VolumeId:   "vol-unmounted",
		VolumePath: dir,
	})
	if err != nil {
		t.Fatalf("unmounted returned error: %v", err)
	}
	if resp == nil || cond == nil || !cond.Abnormal || !strings.Contains(strings.ToLower(cond.Message), "not mounted") {
		t.Fatalf("unmounted resp=%v cond=%+v, want Abnormal not mounted", resp, cond)
	}

	statfsStale := FSStatsProbeFunc{
		ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
			return MountHealth{Mounted: true, Reachable: true}, nil
		},
		StatFSFunc: func(context.Context, string) (FSUsage, error) {
			return FSUsage{}, errors.New("stale file handle")
		},
	}
	p = NewVolumeStatsProvider(statfsStale)
	_, cond, err = p.NodeGetVolumeStatsWithCondition(context.Background(), &csi.NodeGetVolumeStatsRequest{
		VolumeId:   "vol-statfs-stale",
		VolumePath: dir,
	})
	if err != nil || cond == nil || !cond.Abnormal {
		t.Fatalf("statfs stale cond=%+v err=%v, want Abnormal", cond, err)
	}
}

func TestNodeGetVolumeStatsOverflowClamping(t *testing.T) {
	dir := t.TempDir()
	probe := FSStatsProbeFunc{
		ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
			return MountHealth{Mounted: true, Reachable: true}, nil
		},
		StatFSFunc: func(context.Context, string) (FSUsage, error) {
			return FSUsage{
				TotalBytes:      math.MaxUint64,
				UsedBytes:       math.MaxUint64 - 1,
				AvailableBytes:  math.MaxUint64,
				TotalInodes:     math.MaxUint64,
				UsedInodes:      math.MaxUint64,
				AvailableInodes: math.MaxUint64,
			}, nil
		},
	}
	p := NewVolumeStatsProvider(probe)
	resp, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{
		VolumeId:   "vol-overflow",
		VolumePath: dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range resp.GetUsage() {
		if u.Total != math.MaxInt64 || u.Used != math.MaxInt64 || u.Available != math.MaxInt64 {
			t.Fatalf("unit=%v usage=%+v, want all clamped to MaxInt64", u.Unit, u)
		}
		if u.Available > u.Total || u.Used > u.Total || u.Total < 0 || u.Used < 0 || u.Available < 0 {
			t.Fatalf("unit=%v invariants violated: %+v", u.Unit, u)
		}
	}
	if got := clampUint64ToInt64(math.MaxUint64); got != math.MaxInt64 {
		t.Fatalf("clamp=%d, want MaxInt64", got)
	}
	if got := clampUint64ToInt64(42); got != 42 {
		t.Fatalf("clamp=%d, want 42", got)
	}
	if got := safeMulUint64(math.MaxUint64, 2); got != math.MaxUint64 {
		t.Fatalf("safeMul=%d, want saturation", got)
	}
	if u := makeVolumeUsage(100, 200, 300, csi.VolumeUsage_BYTES); u.Used > u.Total || u.Available > u.Total {
		t.Fatalf("makeVolumeUsage invariant failed: %+v", u)
	}
}

func TestDefaultFSStatsProbeOnTempDir(t *testing.T) {
	dir := t.TempDir()
	probe := NewDefaultFSStatsProbe()
	health, err := probe.ProbeMount(context.Background(), dir)
	if err != nil {
		t.Fatalf("ProbeMount err=%v", err)
	}
	if !health.Healthy() {
		t.Fatalf("health=%+v, want healthy", health)
	}
	usage, err := probe.StatFS(context.Background(), dir)
	if err != nil {
		t.Fatalf("StatFS err=%v", err)
	}
	if usage.TotalBytes == 0 || usage.AvailableBytes > usage.TotalBytes || usage.UsedBytes > usage.TotalBytes {
		t.Fatalf("usage=%+v, want sane non-zero stats", usage)
	}
}

// ---------------------------------------------------------------------------
// GetCapacity
// ---------------------------------------------------------------------------

func TestGetCapacityReserveMath(t *testing.T) {
	probe := ClusterCapacityProbeFunc(func(_ context.Context, topologyKey string) (ClusterCapacity, error) {
		if topologyKey != "" {
			t.Fatalf("topologyKey=%q, want empty", topologyKey)
		}
		return ClusterCapacity{TotalBytes: 100, FreeBytes: 70, UsedBytes: 30}, nil
	})
	r := NewCapacityReporter(probe)
	resp, err := r.GetCapacity(context.Background(), &csi.GetCapacityRequest{})
	if err != nil {
		t.Fatal(err)
	}
	// 100 total - 5 reserve = 95 usable - 30 used = 65.
	if resp.GetAvailableCapacity() != 65 {
		t.Fatalf("available=%d, want 65", resp.GetAvailableCapacity())
	}

	// Explicit 20% reserve: 100 - 20 - 30 = 50.
	r = NewCapacityReporter(probe)
	r.ReservePercent = 20
	resp, err = r.GetCapacity(context.Background(), &csi.GetCapacityRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAvailableCapacity() != 50 {
		t.Fatalf("available=%d, want 50", resp.GetAvailableCapacity())
	}

	// Reserved capacity exceeding usable cluster clamps to zero.
	r.ReservePercent = 90
	resp, err = r.GetCapacity(context.Background(), &csi.GetCapacityRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAvailableCapacity() != 0 {
		t.Fatalf("available=%d, want 0 when fully reserved", resp.GetAvailableCapacity())
	}
}

func TestGetCapacityBlockModeReturnsZeroWithoutProbe(t *testing.T) {
	var calls int
	r := NewCapacityReporter(ClusterCapacityProbeFunc(func(context.Context, string) (ClusterCapacity, error) {
		calls++
		return ClusterCapacity{TotalBytes: 100, FreeBytes: 100}, nil
	}))
	resp, err := r.GetCapacity(context.Background(), &csi.GetCapacityRequest{
		VolumeCapabilities: []*csi.VolumeCapability{{
			AccessType: &csi.VolumeCapability_Block{
				Block: &csi.VolumeCapability_BlockVolume{},
			},
		}},
	})
	if err != nil {
		t.Fatalf("block mode err=%v", err)
	}
	if resp.GetAvailableCapacity() != 0 || calls != 0 {
		t.Fatalf("block mode resp=%+v calls=%d, want available=0 calls=0", resp, calls)
	}
}

func TestGetCapacityMinMaxCapsAndOverflow(t *testing.T) {
	probe := ClusterCapacityProbeFunc(func(context.Context, string) (ClusterCapacity, error) {
		return ClusterCapacity{TotalBytes: 100, FreeBytes: 100, MaxVolumeBytes: 20}, nil
	})
	r := NewCapacityReporter(probe)
	r.ReservePercent = 0
	r.MinVolumeBytes = 2
	r.MaxVolumeBytes = 10
	resp, err := r.GetCapacity(context.Background(), &csi.GetCapacityRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAvailableCapacity() != 100 {
		t.Fatalf("available=%d, want 100", resp.GetAvailableCapacity())
	}
	if resp.GetMaximumVolumeSize() == nil || resp.GetMaximumVolumeSize().GetValue() != 10 {
		t.Fatalf("max=%v, want 10", resp.GetMaximumVolumeSize())
	}
	if resp.GetMinimumVolumeSize() == nil || resp.GetMinimumVolumeSize().GetValue() != 2 {
		t.Fatalf("min=%v, want 2", resp.GetMinimumVolumeSize())
	}

	// Probe max cap applies when lower than config max; available caps when lower.
	probe = ClusterCapacityProbeFunc(func(context.Context, string) (ClusterCapacity, error) {
		return ClusterCapacity{TotalBytes: 100, FreeBytes: 100, MaxVolumeBytes: 5}, nil
	})
	r = NewCapacityReporter(probe)
	r.ReservePercent = 0
	r.MaxVolumeBytes = 50
	resp, err = r.GetCapacity(context.Background(), &csi.GetCapacityRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetMaximumVolumeSize().GetValue() != 5 {
		t.Fatalf("max=%v, want probe cap 5", resp.GetMaximumVolumeSize())
	}

	// Saturating uint64 arithmetic must clamp to MaxInt64, never go negative.
	probe = ClusterCapacityProbeFunc(func(context.Context, string) (ClusterCapacity, error) {
		return ClusterCapacity{TotalBytes: math.MaxUint64, FreeBytes: math.MaxUint64, UsedBytes: 0}, nil
	})
	r = NewCapacityReporter(probe)
	r.ReservePercent = 5
	r.MinVolumeBytes = math.MaxUint64
	r.MaxVolumeBytes = math.MaxUint64
	resp, err = r.GetCapacity(context.Background(), &csi.GetCapacityRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAvailableCapacity() != math.MaxInt64 {
		t.Fatalf("available=%d, want MaxInt64", resp.GetAvailableCapacity())
	}
	if resp.GetMinimumVolumeSize().GetValue() != math.MaxInt64 || resp.GetMaximumVolumeSize().GetValue() != math.MaxInt64 {
		t.Fatalf("min=%v max=%v, want clamped MaxInt64", resp.GetMinimumVolumeSize(), resp.GetMaximumVolumeSize())
	}
}

func TestGetCapacityCacheAndSingleflight(t *testing.T) {
	var calls int32
	probe := ClusterCapacityProbeFunc(func(context.Context, string) (ClusterCapacity, error) {
		atomic.AddInt32(&calls, 1)
		return ClusterCapacity{TotalBytes: 100, FreeBytes: 100}, nil
	})
	now := time.Unix(1000, 0)
	r := NewCapacityReporter(probe)
	r.ReservePercent = 0
	r.CacheTTL = 10 * time.Second
	r.Now = func() time.Time { return now }

	for i := 0; i < 5; i++ {
		if _, err := r.GetCapacity(context.Background(), &csi.GetCapacityRequest{}); err != nil {
			t.Fatal(err)
		}
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("probe calls=%d, want 1 within TTL", got)
	}
	now = now.Add(11 * time.Second)
	if _, err := r.GetCapacity(context.Background(), &csi.GetCapacityRequest{}); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("probe calls=%d, want 2 after TTL", got)
	}

	// Concurrent identical requests share one in-flight probe.
	beforeConcurrent := atomic.LoadInt32(&calls)
	block := make(chan struct{})
	started := make(chan struct{}, 1)
	slow := ClusterCapacityProbeFunc(func(context.Context, string) (ClusterCapacity, error) {
		atomic.AddInt32(&calls, 1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-block
		return ClusterCapacity{TotalBytes: 100, FreeBytes: 100}, nil
	})
	r = NewCapacityReporter(slow)
	r.ReservePercent = 0
	r.CacheTTL = 10 * time.Second
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := r.GetCapacity(context.Background(), &csi.GetCapacityRequest{})
			errs <- err
		}()
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("probe never started")
	}
	time.Sleep(20 * time.Millisecond)
	close(block)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent GetCapacity err=%v", err)
		}
	}
	if got := atomic.LoadInt32(&calls) - beforeConcurrent; got != 1 {
		t.Fatalf("probe calls=%d, want 1 deduplicated in-flight probe", got)
	}
}

func TestGetCapacityProbeErrorHandling(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	probe := ClusterCapacityProbeFunc(func(context.Context, string) (ClusterCapacity, error) {
		if fail.Load() {
			return ClusterCapacity{}, errors.New("qumulo core unavailable")
		}
		return ClusterCapacity{TotalBytes: 100, FreeBytes: 100}, nil
	})
	r := NewCapacityReporter(probe)
	r.ReservePercent = 0
	_, err := r.GetCapacity(context.Background(), &csi.GetCapacityRequest{})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("err=%v code=%s, want Unavailable", err, status.Code(err))
	}
	// Errors are not cached.
	fail.Store(false)
	resp, err := r.GetCapacity(context.Background(), &csi.GetCapacityRequest{})
	if err != nil {
		t.Fatalf("retry after probe recovery err=%v", err)
	}
	if resp.GetAvailableCapacity() != 100 {
		t.Fatalf("available=%d, want 100 after recovery", resp.GetAvailableCapacity())
	}
}

// ---------------------------------------------------------------------------
// VolumeHealthMonitor
// ---------------------------------------------------------------------------

func healthyProbe() FSStatsProbe {
	return FSStatsProbeFunc{
		ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
			return MountHealth{Mounted: true, Reachable: true}, nil
		},
		StatFSFunc: func(context.Context, string) (FSUsage, error) { return FSUsage{}, nil },
	}
}

func TestVolumeHealthMonitorThresholds(t *testing.T) {
	monitor := NewVolumeHealthMonitor(healthyProbe())
	monitor.BackendProbe = BackendDirectoryProbeFunc(func(context.Context, string) (bool, error) { return true, nil })
	monitor.ExportProbe = ExportPresenceProbeFunc(func(context.Context, string) (bool, error) { return true, nil })
	fixedNow := time.Unix(1700000000, 0).UTC()
	monitor.Now = func() time.Time { return fixedNow }

	base := VolumeHealthTarget{
		VolumeID:    "vol-1",
		Namespace:   "team-a",
		MountPath:   "/var/lib/kubelet/pods/p/mount",
		BackendPath: "/volumes/nfs/team-a/vol-1",
		ExportName:  "/k8s/team-a/vol-1",
		QuotaBytes:  100,
	}

	tests := []struct {
		name       string
		used       uint64
		wantState  VolumeHealthState
		wantAbn    bool
		wantReason string
	}{
		{name: "healthy 40%", used: 40, wantState: VolumeHealthHealthy, wantAbn: false},
		{name: "healthy 84%", used: 84, wantState: VolumeHealthHealthy, wantAbn: false},
		{name: "warning 85%", used: 85, wantState: VolumeHealthWarning, wantAbn: false, wantReason: "QuotaWarning"},
		{name: "warning 90%", used: 90, wantState: VolumeHealthWarning, wantAbn: false, wantReason: "QuotaWarning"},
		{name: "critical 95%", used: 95, wantState: VolumeHealthCritical, wantAbn: false, wantReason: "QuotaCritical"},
		{name: "critical 99%", used: 99, wantState: VolumeHealthCritical, wantAbn: false, wantReason: "QuotaCritical"},
		{name: "exceeded 100%", used: 100, wantState: VolumeHealthAbnormal, wantAbn: true, wantReason: "QuotaExceeded"},
		{name: "exceeded 120%", used: 120, wantState: VolumeHealthAbnormal, wantAbn: true, wantReason: "QuotaExceeded"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			target := base
			target.UsedBytes = tc.used
			report := monitor.Evaluate(context.Background(), target)
			if report.State != tc.wantState || report.Abnormal != tc.wantAbn {
				t.Fatalf("report=%+v, want state=%s abnormal=%v", report, tc.wantState, tc.wantAbn)
			}
			if tc.wantReason != "" && report.Reason != tc.wantReason {
				t.Fatalf("reason=%q, want %q", report.Reason, tc.wantReason)
			}
			if report.VolumeID != "vol-1" || report.Namespace != "team-a" {
				t.Fatalf("identity mismatch: %+v", report)
			}
			wantUtil := float64(tc.used) / 100
			if math.Abs(report.QuotaUtilization-wantUtil) > 1e-9 {
				t.Fatalf("utilization=%v, want %v", report.QuotaUtilization, wantUtil)
			}
			if !report.CheckedAt.Equal(fixedNow) {
				t.Fatalf("checkedAt=%v, want %v", report.CheckedAt, fixedNow)
			}
			cond := report.ToVolumeCondition()
			if cond.Abnormal != tc.wantAbn {
				t.Fatalf("condition=%+v, want abnormal=%v", cond, tc.wantAbn)
			}
			health := report.ToCSIHealth()
			if health.GetVolumeId() != "vol-1" {
				t.Fatalf("csi health volume id=%q", health.GetVolumeId())
			}
			if tc.wantState == VolumeHealthHealthy && len(health.GetHealthStatuses()) != 0 {
				t.Fatalf("healthy CSI health statuses=%+v, want empty", health.GetHealthStatuses())
			}
			if tc.wantState != VolumeHealthHealthy && len(health.GetHealthStatuses()) == 0 {
				t.Fatalf("non-healthy CSI health has no statuses: %+v", health)
			}
		})
	}
}

func TestVolumeHealthMonitorStructuralAbnormalTransitions(t *testing.T) {
	target := VolumeHealthTarget{
		VolumeID:    "vol-1",
		Namespace:   "team-a",
		MountPath:   "/var/lib/kubelet/pods/p/mount",
		BackendPath: "/volumes/nfs/team-a/vol-1",
		ExportName:  "/k8s/team-a/vol-1",
		QuotaBytes:  100,
		UsedBytes:   10,
	}

	t.Run("missing mount", func(t *testing.T) {
		m := NewVolumeHealthMonitor(FSStatsProbeFunc{
			ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
				return MountHealth{Mounted: false}, nil
			},
		})
		m.BackendProbe = BackendDirectoryProbeFunc(func(context.Context, string) (bool, error) { return true, nil })
		m.ExportProbe = ExportPresenceProbeFunc(func(context.Context, string) (bool, error) { return true, nil })
		report := m.Evaluate(context.Background(), target)
		if report.State != VolumeHealthAbnormal || !report.Abnormal || report.Reason != "MountUnhealthy" {
			t.Fatalf("report=%+v, want Abnormal mount", report)
		}
	})

	t.Run("stale mount error", func(t *testing.T) {
		m := NewVolumeHealthMonitor(FSStatsProbeFunc{
			ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
				return MountHealth{}, syscall.ESTALE
			},
		})
		m.BackendProbe = BackendDirectoryProbeFunc(func(context.Context, string) (bool, error) { return true, nil })
		m.ExportProbe = ExportPresenceProbeFunc(func(context.Context, string) (bool, error) { return true, nil })
		report := m.Evaluate(context.Background(), target)
		if report.State != VolumeHealthAbnormal || !report.Abnormal || report.Reason != "MountUnreachable" {
			t.Fatalf("report=%+v, want Abnormal stale mount", report)
		}
	})

	t.Run("missing backend directory", func(t *testing.T) {
		m := NewVolumeHealthMonitor(healthyProbe())
		m.BackendProbe = BackendDirectoryProbeFunc(func(context.Context, string) (bool, error) { return false, nil })
		m.ExportProbe = ExportPresenceProbeFunc(func(context.Context, string) (bool, error) { return true, nil })
		report := m.Evaluate(context.Background(), target)
		if report.State != VolumeHealthAbnormal || !report.Abnormal || report.Reason != "BackendDirectoryMissing" {
			t.Fatalf("report=%+v, want Abnormal backend missing", report)
		}
	})

	t.Run("missing export", func(t *testing.T) {
		m := NewVolumeHealthMonitor(healthyProbe())
		m.BackendProbe = BackendDirectoryProbeFunc(func(context.Context, string) (bool, error) { return true, nil })
		m.ExportProbe = ExportPresenceProbeFunc(func(context.Context, string) (bool, error) { return false, nil })
		report := m.Evaluate(context.Background(), target)
		if report.State != VolumeHealthAbnormal || !report.Abnormal || report.Reason != "ExportMissing" {
			t.Fatalf("report=%+v, want Abnormal export missing", report)
		}
	})

	t.Run("hung mount probe times out abnormal", func(t *testing.T) {
		m := NewVolumeHealthMonitor(FSStatsProbeFunc{
			ProbeMountFunc: func(ctx context.Context, _ string) (MountHealth, error) {
				<-ctx.Done()
				return MountHealth{}, ctx.Err()
			},
		})
		m.ProbeTimeout = 20 * time.Millisecond
		m.BackendProbe = BackendDirectoryProbeFunc(func(context.Context, string) (bool, error) { return true, nil })
		m.ExportProbe = ExportPresenceProbeFunc(func(context.Context, string) (bool, error) { return true, nil })
		start := time.Now()
		report := m.Evaluate(context.Background(), target)
		if time.Since(start) > 2*time.Second {
			t.Fatal("health check did not honor probe timeout")
		}
		if report.State != VolumeHealthAbnormal || !report.Abnormal {
			t.Fatalf("report=%+v, want Abnormal timeout", report)
		}
	})
}

// ---------------------------------------------------------------------------
// ShowbackCollector
// ---------------------------------------------------------------------------

func gatherGauge(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) (float64, bool) {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather err=%v", err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			got := map[string]string{}
			for _, lp := range metric.GetLabel() {
				got[lp.GetName()] = lp.GetValue()
			}
			match := true
			for k, v := range labels {
				if got[k] != v {
					match = false
					break
				}
			}
			if match {
				if metric.GetGauge() != nil {
					return metric.GetGauge().GetValue(), true
				}
				if metric.GetCounter() != nil {
					return metric.GetCounter().GetValue(), true
				}
			}
		}
	}
	return 0, false
}

func TestShowbackCollectorMetricsScrapeAndCost(t *testing.T) {
	reg := prometheus.NewRegistry()
	c := NewShowbackCollector(10)
	if err := c.Register(reg); err != nil {
		t.Fatalf("Register err=%v", err)
	}
	// Duplicate registration must not panic and must be tolerated.
	if err := c.Register(reg); err != nil {
		t.Fatalf("duplicate Register err=%v", err)
	}
	if err := c.MustRegister(reg); err != nil {
		t.Fatalf("duplicate MustRegister err=%v", err)
	}

	const tiB = uint64(1) << 40
	rec := ShowbackRecord{
		Namespace:            "team-a",
		Tier:                 "gold",
		StorageClass:         "qumulo-nfs",
		QuotaBytes:           2 * tiB,
		UsedBytes:            tiB,
		SnapshotBytes:        tiB / 2,
		VolumeCount:          4,
		DualProtocolCount:    2,
		MonthlyRatePerTiBUSD: 125,
	}
	if err := c.Update(rec); err != nil {
		t.Fatalf("Update err=%v", err)
	}
	if err := c.SetVolumeHealth("team-a", "vol-1", true); err != nil {
		t.Fatalf("SetVolumeHealth err=%v", err)
	}
	if err := c.SetVolumeHealth("team-a", "vol-2", false); err != nil {
		t.Fatalf("SetVolumeHealth err=%v", err)
	}

	labels := map[string]string{"namespace": "team-a", "tier": "gold"}
	checks := map[string]float64{
		"qumulo_namespace_quota_bytes":                float64(2 * tiB),
		"qumulo_namespace_used_bytes":                 float64(tiB),
		"qumulo_namespace_snapshot_bytes":             float64(tiB / 2),
		"qumulo_namespace_volumes":                    4,
		"qumulo_namespace_dual_protocol_datasets":     2,
		"qumulo_namespace_estimated_monthly_cost_usd": 125,
	}
	for name, want := range checks {
		got, ok := gatherGauge(t, reg, name, labels)
		if !ok {
			t.Fatalf("metric %s missing for labels %v", name, labels)
		}
		if math.Abs(got-want) > 1e-6 {
			t.Fatalf("metric %s=%v, want %v", name, got, want)
		}
	}
	if got, ok := gatherGauge(t, reg, "qumulo_volume_health_abnormal", map[string]string{"namespace": "team-a", "volume_id": "vol-1"}); !ok || got != 1 {
		t.Fatalf("vol-1 abnormal=%v ok=%v, want 1", got, ok)
	}
	if got, ok := gatherGauge(t, reg, "qumulo_volume_health_abnormal", map[string]string{"namespace": "team-a", "volume_id": "vol-2"}); !ok || got != 0 {
		t.Fatalf("vol-2 abnormal=%v ok=%v, want 0", got, ok)
	}

	if got := EstimatedMonthlyCostUSD(tiB, 250); math.Abs(got-250) > 1e-9 {
		t.Fatalf("1TiB cost=%v, want 250", got)
	}
	if got := EstimatedMonthlyCostUSD(5*(tiB/2), 250); math.Abs(got-625) > 1e-9 {
		t.Fatalf("2.5TiB cost=%v, want 625", got)
	}
	if got := EstimatedMonthlyCostUSD(0, 250); got != 0 {
		t.Fatalf("zero usage cost=%v, want 0", got)
	}
	summary := c.ShowbackSummary("team-a")
	if summary.Namespace != "team-a" || summary.UsedBytes != tiB || summary.VolumeCount != 4 ||
		summary.DualProtocolCount != 2 || math.Abs(summary.EstimatedMonthlyCostUSD-125) > 1e-9 ||
		math.Abs(summary.MonthlyRatePerTiBUSD-125) > 1e-9 || len(summary.Tiers) != 1 {
		t.Fatalf("summary=%+v", summary)
	}
	raw, err := c.ShowbackSummaryJSON("team-a")
	if err != nil || !strings.Contains(string(raw), `"namespace": "team-a"`) || !strings.Contains(string(raw), `"estimated_monthly_cost_usd": 125`) {
		t.Fatalf("summary JSON=%s err=%v", raw, err)
	}
}

func TestShowbackCollectorRemovalResetAndStale(t *testing.T) {
	c := NewShowbackCollector(10)
	now := time.Unix(5000, 0)
	c.Now = func() time.Time { return now }
	if err := c.Update(ShowbackRecord{Namespace: "team-a", Tier: "gold", QuotaBytes: 100, UsedBytes: 10}); err != nil {
		t.Fatal(err)
	}
	if err := c.Update(ShowbackRecord{Namespace: "team-b", Tier: "silver", QuotaBytes: 200, UsedBytes: 20}); err != nil {
		t.Fatal(err)
	}
	if err := c.SetVolumeHealth("team-a", "vol-1", true); err != nil {
		t.Fatal(err)
	}
	if err := c.SetVolumeHealth("team-b", "vol-2", true); err != nil {
		t.Fatal(err)
	}

	c.RemoveNamespace("team-a")
	reg := prometheus.NewRegistry()
	if err := c.Register(reg); err != nil {
		t.Fatal(err)
	}
	if _, ok := gatherGauge(t, reg, "qumulo_namespace_quota_bytes", map[string]string{"namespace": "team-a", "tier": "gold"}); ok {
		t.Fatal("team-a metrics still present after RemoveNamespace")
	}
	if _, ok := gatherGauge(t, reg, "qumulo_volume_health_abnormal", map[string]string{"namespace": "team-a", "volume_id": "vol-1"}); ok {
		t.Fatal("team-a health metric still present after RemoveNamespace")
	}
	if got, ok := gatherGauge(t, reg, "qumulo_namespace_quota_bytes", map[string]string{"namespace": "team-b", "tier": "silver"}); !ok || got != 200 {
		t.Fatalf("team-b quota=%v ok=%v, want 200", got, ok)
	}

	// Stale removal removes series not refreshed within maxAge.
	now = now.Add(2 * time.Hour)
	if removed := c.RemoveStale(time.Hour); removed != 2 {
		t.Fatalf("RemoveStale removed=%d, want 2 (record + health series)", removed)
	}
	if summary := c.ShowbackSummary("team-b"); summary.VolumeCount != 0 || summary.UsedBytes != 0 {
		t.Fatalf("team-b summary after stale removal=%+v", summary)
	}

	if err := c.Update(ShowbackRecord{Namespace: "team-c"}); err != nil {
		t.Fatal(err)
	}
	c.Reset()
	if got := len(c.AllSummaries()); got != 0 {
		t.Fatalf("summaries after Reset=%d, want 0", got)
	}
}

func TestShowbackCollectorCardinalityCapAndValidation(t *testing.T) {
	c := NewShowbackCollector(2)
	for _, rec := range []ShowbackRecord{
		{Namespace: "team-a", Tier: "gold", QuotaBytes: 100, UsedBytes: 10, MonthlyRatePerTiBUSD: 10},
		{Namespace: "team-b", Tier: "gold", QuotaBytes: 200, UsedBytes: 20, MonthlyRatePerTiBUSD: 20},
		{Namespace: "team-c", Tier: "fast", QuotaBytes: 300, UsedBytes: 30, MonthlyRatePerTiBUSD: 30},
		{Namespace: "team-d", Tier: "fast", QuotaBytes: 400, UsedBytes: 40, MonthlyRatePerTiBUSD: 40},
	} {
		if err := c.Update(rec); err != nil {
			t.Fatalf("Update(%s) err=%v", rec.Namespace, err)
		}
	}
	// team-c and team-d overflow into a single _other series.
	if got := c.ShowbackSummary("team-c"); got.UsedBytes != 0 {
		t.Fatalf("team-c should have been overflowed: %+v", got)
	}
	if got := c.ShowbackSummary("team-d"); got.UsedBytes != 0 {
		t.Fatalf("team-d should have been overflowed: %+v", got)
	}
	other := c.ShowbackSummary(showbackOtherNamespace)
	if other.QuotaBytes != 700 || other.UsedBytes != 70 || other.VolumeCount != 0 {
		t.Fatalf("_other summary=%+v, want quota=700 used=70", other)
	}
	// Weighted rate = (30*30 + 40*40) / 70 = 2500/70.
	if want := 2500.0 / 70.0; math.Abs(other.MonthlyRatePerTiBUSD-want) > 1e-9 {
		t.Fatalf("_other rate=%v, want %v", other.MonthlyRatePerTiBUSD, want)
	}
	// The overflow bucket's cost is the sum of the individual costs.
	wantCost := EstimatedMonthlyCostUSD(30, 30) + EstimatedMonthlyCostUSD(40, 40)
	if math.Abs(other.EstimatedMonthlyCostUSD-wantCost) > 1e-9 {
		t.Fatalf("_other cost=%v, want %v", other.EstimatedMonthlyCostUSD, wantCost)
	}
	// Bounded cardinality: max tracked + the single overflow series.
	if got := len(c.AllSummaries()); got > 3 {
		t.Fatalf("tracked namespaces=%d, want bounded <=3", got)
	}

	// Invalid labels and records are rejected, never aggregated.
	if err := c.Update(ShowbackRecord{Namespace: "Bad_NS"}); !errors.Is(err, ErrInvalidShowbackNamespace) {
		t.Fatalf("invalid namespace err=%v, want ErrInvalidShowbackNamespace", err)
	}
	if err := c.Update(ShowbackRecord{Namespace: "team-e", Tier: "bad tier!"}); !errors.Is(err, ErrInvalidShowbackTier) {
		t.Fatalf("invalid tier err=%v, want ErrInvalidShowbackTier", err)
	}
	if err := c.Update(ShowbackRecord{Namespace: "team-e", VolumeCount: -1}); !errors.Is(err, ErrInvalidShowbackRecord) {
		t.Fatalf("negative volume count err=%v, want ErrInvalidShowbackRecord", err)
	}
	if err := c.Update(ShowbackRecord{Namespace: "team-e", MonthlyRatePerTiBUSD: math.NaN()}); !errors.Is(err, ErrInvalidShowbackRecord) {
		t.Fatalf("NaN rate err=%v, want ErrInvalidShowbackRecord", err)
	}
	if err := c.SetVolumeHealth("Bad_NS", "vol", true); !errors.Is(err, ErrInvalidShowbackNamespace) {
		t.Fatalf("invalid health namespace err=%v", err)
	}
	if err := c.SetVolumeHealth("team-a", "", true); !errors.Is(err, ErrInvalidShowbackRecord) {
		t.Fatalf("empty volume id err=%v", err)
	}
}

func TestShowbackCollectorDefaultTierAndConcurrentRace(t *testing.T) {
	reg := prometheus.NewRegistry()
	c := NewShowbackCollector(100)
	if err := c.Register(reg); err != nil {
		t.Fatal(err)
	}
	if err := c.Update(ShowbackRecord{Namespace: "team-default", UsedBytes: 1}); err != nil {
		t.Fatal(err)
	}
	if summary := c.ShowbackSummary("team-default"); len(summary.Tiers) != 1 || summary.Tiers[0].Tier != showbackDefaultTier {
		t.Fatalf("default tier summary=%+v", summary)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for g := 0; g < 12; g++ {
		g := g
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				ns := []string{"team-a", "team-b", "team-c"}[g%3]
				if err := c.Update(ShowbackRecord{
					Namespace:            ns,
					Tier:                 "gold",
					QuotaBytes:           uint64(1000 + g*10 + i),
					UsedBytes:            uint64(100 + g + i),
					SnapshotBytes:        uint64(i),
					VolumeCount:          2,
					DualProtocolCount:    1,
					MonthlyRatePerTiBUSD: 100,
				}); err != nil {
					errCh <- err
					return
				}
				if err := c.SetVolumeHealth(ns, "vol-x", i%2 == 0); err != nil {
					errCh <- err
					return
				}
				_ = c.ShowbackSummary(ns)
				if i%10 == 0 {
					c.RemoveNamespaceTier(ns, "gold")
				}
			}
		}()
	}
	// Concurrent scrape while updates are happening.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			if _, err := reg.Gather(); err != nil {
				errCh <- err
				return
			}
			_ = c.AllSummaries()
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent showback error: %v", err)
		}
	}
	if _, err := reg.Gather(); err != nil {
		t.Fatalf("final Gather err=%v", err)
	}
}
