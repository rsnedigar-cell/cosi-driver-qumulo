package csidriver

import (
	"context"
	"encoding/json"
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
)

func testStatsVolumePath(root string) string {
	return filepath.Join(root, "pods", "pod-1", "volumes", "kubernetes.io~csi", "pv-1", "mount")
}

func testNFSHandle() volumeHandle {
	return volumeHandle{
		Protocol:        protocolNFS,
		Endpoint:        "q.example",
		RESTPort:        "8000",
		Server:          "q.example",
		FSPath:          "/k8s/nfs/vol-1",
		DirectoryID:     "dir-1",
		ResourceID:      "res-1",
		ResourceName:    "/k8s/nfs/vol-1",
		SpecFingerprint: strings.Repeat("a", 64),
		NFSVersion:      "4.1",
		QuotaEnabled:    true,
	}
}

func testMountRecordForHandle(h volumeHandle, mountID string) mountRecord {
	fsType := "nfs4"
	if h.Protocol == protocolSMB {
		fsType = "cifs"
	}
	return mountRecord{
		MountID: mountID,
		Root:    "/",
		Source:  mountSource(h),
		FSType:  fsType,
	}
}

func testMountLookupFor(volumePath string, record mountRecord) MountLookup {
	return MountLookupFunc(func(_ context.Context, target string) (mountRecord, bool, error) {
		if target == volumePath {
			return record, true, nil
		}
		return mountRecord{}, false, nil
	})
}

func testVolumeResolverFor(volumeID string, h volumeHandle) func(string) (volumeHandle, error) {
	return func(id string) (volumeHandle, error) {
		if id != volumeID {
			return volumeHandle{}, errors.New("unknown volume ID")
		}
		return h, nil
	}
}

func healthyTestProbe() FSStatsProbe {
	return FSStatsProbeFunc{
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
}

func newVerifiedStatsProvider(t *testing.T, probe FSStatsProbe) (*VolumeStatsProvider, string, string, string) {
	t.Helper()
	root := t.TempDir()
	volumePath := testStatsVolumePath(root)
	h := testNFSHandle()
	record := testMountRecordForHandle(h, "mount-1")
	p := NewVolumeStatsProvider(probe).
		WithKubeletRoot(root).
		WithMountLookup(testMountLookupFor(volumePath, record)).
		WithVolumeResolver(testVolumeResolverFor("vol-1", h))
	return p, root, volumePath, "vol-1"
}

func findUsage(resp *csi.NodeGetVolumeStatsResponse, unit csi.VolumeUsage_Unit) *csi.VolumeUsage {
	for _, u := range resp.GetUsage() {
		if u.GetUnit() == unit {
			return u
		}
	}
	return nil
}

func TestNodeGetVolumeStatsBytesAndInodes(t *testing.T) {
	p, _, volumePath, volumeID := newVerifiedStatsProvider(t, healthyTestProbe())
	resp, cond, err := p.NodeGetVolumeStatsWithCondition(context.Background(), &csi.NodeGetVolumeStatsRequest{
		VolumeId:   volumeID,
		VolumePath: volumePath,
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
	// CSI v1.13 responses must not carry the retired field-2 condition.
	if len(resp.ProtoReflect().GetUnknown()) != 0 {
		t.Fatalf("response contains unknown legacy bytes: %x", resp.ProtoReflect().GetUnknown())
	}
	if VolumeConditionFromStatsResponse(resp) != nil {
		t.Fatal("legacy condition decoder returned a value for a v1.13 response")
	}

	// The plain RPC wrapper returns the same response.
	resp2, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: volumeID, VolumePath: volumePath})
	if err != nil || len(resp2.GetUsage()) != 2 {
		t.Fatalf("plain wrapper resp=%v err=%v", resp2, err)
	}
}

func TestNodeGetVolumeStatsQuotaOverride(t *testing.T) {
	dir := t.TempDir()
	volumePath := testStatsVolumePath(dir)
	h := testNFSHandle()
	record := testMountRecordForHandle(h, "mount-quota")
	probe := FSStatsProbeFunc{
		ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
			return MountHealth{Mounted: true, Reachable: true}, nil
		},
		StatFSFunc: func(context.Context, string) (FSUsage, error) {
			return FSUsage{
				TotalBytes:      1 << 50,
				UsedBytes:       1 << 49,
				AvailableBytes:  1 << 30, // only 1 GiB writable on the filesystem
				TotalInodes:     10000,
				UsedInodes:      1000,
				AvailableInodes: 100, // only 100 inodes writable
			}, nil
		},
	}
	const limit = uint64(10 << 30)
	const used = uint64(2 << 30)
	p := NewVolumeStatsProvider(probe).
		WithKubeletRoot(dir).
		WithMountLookup(testMountLookupFor(volumePath, record)).
		WithVolumeResolver(testVolumeResolverFor("vol-quota", h)).
		WithQuotaProbe(QuotaStatsProbeFunc(func(_ context.Context, volumeID, path string) (QuotaStats, error) {
			if volumeID != "vol-quota" || path != volumePath {
				t.Fatalf("unexpected quota probe args volumeID=%q path=%q", volumeID, path)
			}
			return QuotaStats{Enabled: true, LimitBytes: limit, UsedBytes: used, LimitInodes: 500, UsedInodes: 100}, nil
		}))
	resp, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{
		VolumeId:   "vol-quota",
		VolumePath: volumePath,
	})
	if err != nil {
		t.Fatal(err)
	}
	bytesUsage := findUsage(resp, csi.VolumeUsage_BYTES)
	if bytesUsage.Total != int64(limit) || bytesUsage.Used != int64(used) || bytesUsage.Available != int64(1<<30) {
		t.Fatalf("bytes usage=%+v, want quota total/used with min filesystem available 1GiB", bytesUsage)
	}
	inodeUsage := findUsage(resp, csi.VolumeUsage_INODES)
	if inodeUsage.Total != 500 || inodeUsage.Used != 100 || inodeUsage.Available != 100 {
		t.Fatalf("inode usage=%+v, want min filesystem available 100 inodes", inodeUsage)
	}
}

func TestNodeGetVolumeStatsQuotaErrorsAndDisabled(t *testing.T) {
	p, _, volumePath, volumeID := newVerifiedStatsProvider(t, healthyTestProbe())

	// A failed quota lookup for a quota-managed volume is a stats error, not
	// a silent fallback to whole-filesystem capacity.
	p.WithQuotaProbe(QuotaStatsProbeFunc(func(context.Context, string, string) (QuotaStats, error) {
		return QuotaStats{}, errors.New("quota permission denied")
	}))
	resp, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: volumeID, VolumePath: volumePath})
	if err == nil || resp != nil || status.Code(err) == codes.OK {
		t.Fatalf("quota failure resp=%v err=%v, want non-OK error without stats", resp, err)
	}

	// A successful probe that reports quota disabled uses filesystem stats.
	p.WithQuotaProbe(QuotaStatsProbeFunc(func(context.Context, string, string) (QuotaStats, error) {
		return QuotaStats{Enabled: false}, nil
	}))
	resp, err = p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: volumeID, VolumePath: volumePath})
	if err != nil {
		t.Fatalf("quota disabled stats err=%v", err)
	}
	if b := findUsage(resp, csi.VolumeUsage_BYTES); b == nil || b.Total != 1000 || b.Available != 600 {
		t.Fatalf("quota disabled bytes usage=%+v, want filesystem stats", b)
	}

	// A volume whose signed handle says quota is disabled never invokes the
	// quota probe and gets filesystem-only stats.
	root := t.TempDir()
	path := testStatsVolumePath(root)
	disabledHandle := testNFSHandle()
	disabledHandle.QuotaEnabled = false
	record := testMountRecordForHandle(disabledHandle, "mount-disabled")
	var quotaCalls atomic.Int32
	p = NewVolumeStatsProvider(healthyTestProbe()).
		WithKubeletRoot(root).
		WithMountLookup(testMountLookupFor(path, record)).
		WithVolumeResolver(testVolumeResolverFor("vol-1", disabledHandle)).
		WithQuotaProbe(QuotaStatsProbeFunc(func(context.Context, string, string) (QuotaStats, error) {
			quotaCalls.Add(1)
			return QuotaStats{}, errors.New("must not be called")
		}))
	resp, err = p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1", VolumePath: path})
	if err != nil {
		t.Fatalf("quota-disabled volume err=%v", err)
	}
	if b := findUsage(resp, csi.VolumeUsage_BYTES); b == nil || b.Total != 1000 {
		t.Fatalf("bytes usage=%+v, want filesystem stats", b)
	}
	if got := quotaCalls.Load(); got != 0 {
		t.Fatalf("quota probe calls=%d, want 0 for quota-disabled volume", got)
	}

	// Over-limit quota clamps available bytes to zero.
	p.WithQuotaProbe(QuotaStatsProbeFunc(func(context.Context, string, string) (QuotaStats, error) {
		return QuotaStats{Enabled: true, LimitBytes: 100, UsedBytes: 150}, nil
	}))
	p.WithVolumeResolver(testVolumeResolverFor("vol-1", testNFSHandle()))
	p.WithMountLookup(testMountLookupFor(path, testMountRecordForHandle(testNFSHandle(), "mount-disabled")))
	resp, err = p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1", VolumePath: path})
	if err != nil {
		t.Fatal(err)
	}
	if b := findUsage(resp, csi.VolumeUsage_BYTES); b == nil || b.Available != 0 || b.Total != 100 || b.Used != 100 {
		t.Fatalf("bytes usage=%+v, want available=0 total=100 used clamped=100", b)
	}
}

func TestNodeGetVolumeStatsInvalidInput(t *testing.T) {
	root := t.TempDir()
	volumePath := testStatsVolumePath(root)
	p, _, _, _ := newVerifiedStatsProvider(t, healthyTestProbe())
	tests := []struct {
		name string
		req  *csi.NodeGetVolumeStatsRequest
	}{
		{name: "nil request", req: nil},
		{name: "empty volume id", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "", VolumePath: volumePath}},
		{name: "blank volume id", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "  ", VolumePath: volumePath}},
		{name: "empty path", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1", VolumePath: ""}},
		{name: "relative path", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1", VolumePath: "var/lib/kubelet/pods"}},
		{name: "traversal path", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1", VolumePath: "/var/lib/kubelet/../escape"}},
		{name: "raw traversal path", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1", VolumePath: "/var/../etc"}},
		{name: "unclean path", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1", VolumePath: "/var/lib//kubelet/"}},
		{name: "null byte", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1", VolumePath: "/var/lib/kubelet\x00/pods"}},
		{name: "control char in id", req: &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1\n", VolumePath: volumePath}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := p.NodeGetVolumeStats(context.Background(), tc.req)
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("err=%v code=%s, want InvalidArgument", err, status.Code(err))
			}
		})
	}
	// Path outside kubelet root is rejected before any mount probe.
	_, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{
		VolumeId:   "vol-1",
		VolumePath: filepath.Join(root, "..", "escape"),
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("outside-root err=%v code=%s, want InvalidArgument", err, status.Code(err))
	}
}

func TestNodeGetVolumeStatsRejectsAbsentAndUnownedMounts(t *testing.T) {
	root := t.TempDir()
	volumePath := testStatsVolumePath(root)
	// A leftover directory after detach still exists on the host filesystem.
	if err := os.MkdirAll(volumePath, 0o755); err != nil {
		t.Fatal(err)
	}
	h := testNFSHandle()
	record := testMountRecordForHandle(h, "mount-1")

	var probeCalls atomic.Int32
	var statfsCalls atomic.Int32
	probe := FSStatsProbeFunc{
		ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
			probeCalls.Add(1)
			return MountHealth{Mounted: true, Reachable: true}, nil
		},
		StatFSFunc: func(context.Context, string) (FSUsage, error) {
			statfsCalls.Add(1)
			return FSUsage{TotalBytes: 1000, AvailableBytes: 1000}, nil
		},
	}

	t.Run("not mounted after detach", func(t *testing.T) {
		p := NewVolumeStatsProvider(probe).
			WithKubeletRoot(root).
			WithMountLookup(MountLookupFunc(func(context.Context, string) (mountRecord, bool, error) {
				return mountRecord{}, false, nil
			})).
			WithVolumeResolver(testVolumeResolverFor("vol-1", h))
		_, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1", VolumePath: volumePath})
		if status.Code(err) != codes.NotFound {
			t.Fatalf("unmounted err=%v code=%s, want NotFound", err, status.Code(err))
		}
	})

	t.Run("wrong volume ID ownership", func(t *testing.T) {
		other := h
		other.ResourceName = "/k8s/nfs/other-volume"
		p := NewVolumeStatsProvider(probe).
			WithKubeletRoot(root).
			WithMountLookup(testMountLookupFor(volumePath, record)).
			WithVolumeResolver(testVolumeResolverFor("vol-2", other))
		_, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-2", VolumePath: volumePath})
		if status.Code(err) != codes.NotFound {
			t.Fatalf("wrong owner err=%v code=%s, want NotFound", err, status.Code(err))
		}
	})

	t.Run("mount replaced while probing", func(t *testing.T) {
		var lookups atomic.Int32
		p := NewVolumeStatsProvider(probe).
			WithKubeletRoot(root).
			WithMountLookup(MountLookupFunc(func(_ context.Context, target string) (mountRecord, bool, error) {
				if target != volumePath {
					return mountRecord{}, false, nil
				}
				if lookups.Add(1) == 1 {
					return record, true, nil
				}
				return mountRecord{}, false, nil
			})).
			WithVolumeResolver(testVolumeResolverFor("vol-1", h))
		_, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1", VolumePath: volumePath})
		if status.Code(err) != codes.NotFound {
			t.Fatalf("detached during probe err=%v code=%s, want NotFound", err, status.Code(err))
		}
	})

	if got := statfsCalls.Load(); got != 0 {
		t.Fatalf("statfs calls=%d, want 0 when mount verification or post-probe re-verification fails", got)
	}
	if got := probeCalls.Load(); got > 1 {
		t.Fatalf("probe calls=%d, want only the verified mount probe before detach", got)
	}
}

func TestNodeGetVolumeStatsProbeFailuresReturnNonOK(t *testing.T) {
	t.Run("hung mount probe times out", func(t *testing.T) {
		root := t.TempDir()
		path := testStatsVolumePath(root)
		h := testNFSHandle()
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
		p := NewVolumeStatsProvider(probe).
			WithTimeout(20 * time.Millisecond).
			WithKubeletRoot(root).
			WithMountLookup(testMountLookupFor(path, testMountRecordForHandle(h, "mount-hung"))).
			WithVolumeResolver(testVolumeResolverFor("vol-1", h))
		start := time.Now()
		resp, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1", VolumePath: path})
		if time.Since(start) > 2*time.Second {
			t.Fatal("hung probe did not honor deadline")
		}
		if resp != nil || err == nil || status.Code(err) == codes.OK {
			t.Fatalf("hung probe resp=%v err=%v, want non-OK error", resp, err)
		}
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("hung probe code=%s, want Unavailable", status.Code(err))
		}
	})

	t.Run("stale and unmounted", func(t *testing.T) {
		root := t.TempDir()
		path := testStatsVolumePath(root)
		h := testNFSHandle()
		for _, tc := range []struct {
			name  string
			probe FSStatsProbe
		}{
			{
				name: "estale",
				probe: FSStatsProbeFunc{ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
					return MountHealth{}, syscall.ESTALE
				}},
			},
			{
				name: "unmounted",
				probe: FSStatsProbeFunc{ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
					return MountHealth{Mounted: false, Reachable: false, Message: "volume is not mounted"}, nil
				}},
			},
			{
				name: "statfs stale",
				probe: FSStatsProbeFunc{
					ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
						return MountHealth{Mounted: true, Reachable: true}, nil
					},
					StatFSFunc: func(context.Context, string) (FSUsage, error) {
						return FSUsage{}, errors.New("stale file handle")
					},
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p := NewVolumeStatsProvider(tc.probe).
					WithKubeletRoot(root).
					WithMountLookup(testMountLookupFor(path, testMountRecordForHandle(h, "mount-"+tc.name))).
					WithVolumeResolver(testVolumeResolverFor("vol-1", h))
				resp, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1", VolumePath: path})
				if resp != nil || err == nil || status.Code(err) == codes.OK {
					t.Fatalf("resp=%v err=%v, want non-OK error", resp, err)
				}
			})
		}
	})
}

func TestNodeGetVolumeStatsOverflowClamping(t *testing.T) {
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
	p, _, _, volumeID := newVerifiedStatsProvider(t, probe)
	volumePath := testStatsVolumePath(p.kubeletRoot())
	resp, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{
		VolumeId:   volumeID,
		VolumePath: volumePath,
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
	if got := safeMulUint64(math.MaxUint64, 2); got != math.MaxUint64 {
		t.Fatalf("safeMul=%d, want saturation", got)
	}
	if u := makeVolumeUsage(100, 200, 300, csi.VolumeUsage_BYTES); u.Used > u.Total || u.Available > u.Total {
		t.Fatalf("makeVolumeUsage invariant failed: %+v", u)
	}
}

func TestDefaultFSStatsProbeUsesMountInfoAndOverflowSafeMath(t *testing.T) {
	// A directory that merely exists on the host filesystem is not a mount.
	dir := t.TempDir()
	probe := NewDefaultFSStatsProbe()
	health, err := probe.ProbeMount(context.Background(), dir)
	if err != nil {
		t.Fatalf("ProbeMount err=%v", err)
	}
	if health.Healthy() || health.Mounted {
		t.Fatalf("health=%+v for non-mount directory, want unmounted", health)
	}
	if _, err := probe.StatFS(context.Background(), dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("StatFS non-mount err=%v, want os.ErrNotExist", err)
	}

	// The filesystem mounted at "/" is a genuine mountpoint.
	health, err = probe.ProbeMount(context.Background(), "/")
	if err != nil {
		t.Fatalf("ProbeMount / err=%v", err)
	}
	if !health.Healthy() {
		t.Fatalf("health at / =%+v, want healthy", health)
	}
	usage, err := probe.StatFS(context.Background(), "/")
	if err != nil {
		t.Fatalf("StatFS / err=%v", err)
	}
	if usage.TotalBytes == 0 || usage.AvailableBytes > usage.TotalBytes || usage.UsedBytes > usage.TotalBytes {
		t.Fatalf("usage at / =%+v, want sane stats", usage)
	}

	// Both total and free products saturate, but the used-block difference is
	// representable and must survive.
	blocks := uint64(1) << 32
	blockSize := uint64(1) << 32
	got := computeFSUsage(blocks, 1, 1, 10, 1, blockSize)
	wantUsed := (blocks - 1) * blockSize
	if got.UsedBytes != wantUsed || got.UsedBytes == 0 {
		t.Fatalf("used=%d, want %d (non-zero representable difference)", got.UsedBytes, wantUsed)
	}
	if got.TotalBytes != math.MaxUint64 {
		t.Fatalf("total=%d, want saturated MaxUint64", got.TotalBytes)
	}
}

func TestBoundedProbeExecutorCapsAndKeepsTimedOutWorkCharged(t *testing.T) {
	executor := NewProbeExecutor(2)
	release1 := make(chan struct{})
	release2 := make(chan struct{})
	var once1, once2 sync.Once
	defer once1.Do(func() { close(release1) })
	defer once2.Do(func() { close(release2) })
	started := make(chan string, 4)
	blocking := func(block <-chan struct{}, name string) func(context.Context) (struct{}, error) {
		return func(context.Context) (struct{}, error) {
			started <- name
			<-block
			return struct{}{}, nil
		}
	}

	if _, err := runBoundedProbe(executor, context.Background(), 15*time.Millisecond, "mount-1", blocking(release1, "m1")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first timeout err=%v, want DeadlineExceeded", err)
	}
	if got := executor.Active(); got != 1 {
		t.Fatalf("active=%d after timeout, want 1 until underlying work exits", got)
	}
	// Same mount ID is rejected while the timed-out probe is still alive.
	if _, err := runBoundedProbe(executor, context.Background(), 100*time.Millisecond, "mount-1", blocking(release1, "m1-dup")); !errors.Is(err, errProbeInFlight) {
		t.Fatalf("same-mount err=%v, want errProbeInFlight", err)
	}

	if _, err := runBoundedProbe(executor, context.Background(), 15*time.Millisecond, "mount-2", blocking(release2, "m2")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second timeout err=%v, want DeadlineExceeded", err)
	}
	if got := executor.Active(); got != 2 {
		t.Fatalf("active=%d after two timeouts, want 2", got)
	}
	called := false
	if _, err := runBoundedProbe(executor, context.Background(), time.Second, "mount-3", func(context.Context) (struct{}, error) {
		called = true
		return struct{}{}, nil
	}); !errors.Is(err, errProbeSaturated) {
		t.Fatalf("saturated err=%v, want errProbeSaturated", err)
	}
	if called {
		t.Fatal("saturated probe function was invoked")
	}
	if got := len(started); got != 2 {
		t.Fatalf("started goroutines=%d, want 2 bounded by executor limit", got)
	}

	once1.Do(func() { close(release1) })
	waitFor(t, func() bool { return executor.Active() == 1 })
	once2.Do(func() { close(release2) })
	waitFor(t, func() bool { return executor.Active() == 0 })
	value, err := runBoundedProbe(executor, context.Background(), time.Second, "mount-1", func(context.Context) (int, error) {
		return 7, nil
	})
	if err != nil || value != 7 {
		t.Fatalf("post-release probe value=%d err=%v, want 7", value, err)
	}
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("condition not satisfied before deadline")
}

func TestNodeGetVolumeStatsUsesBoundedPerMountProbe(t *testing.T) {
	root := t.TempDir()
	path := testStatsVolumePath(root)
	h := testNFSHandle()
	record := testMountRecordForHandle(h, "mount-hung")
	executor := NewProbeExecutor(4)
	release := make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	started := make(chan struct{}, 4)
	var statfsCalls atomic.Int32
	probe := FSStatsProbeFunc{
		ProbeMountFunc: func(context.Context, string) (MountHealth, error) {
			started <- struct{}{}
			<-release
			return MountHealth{Mounted: true, Reachable: true}, nil
		},
		StatFSFunc: func(context.Context, string) (FSUsage, error) {
			statfsCalls.Add(1)
			return FSUsage{}, nil
		},
	}
	p := NewVolumeStatsProvider(probe).
		WithTimeout(20 * time.Millisecond).
		WithKubeletRoot(root).
		WithMountLookup(testMountLookupFor(path, record)).
		WithVolumeResolver(testVolumeResolverFor("vol-1", h)).
		WithProbeExecutor(executor)

	_, err := p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1", VolumePath: path})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("first hung call code=%s err=%v, want Unavailable", status.Code(err), err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("probe never started")
	}
	if executor.Active() != 1 {
		t.Fatalf("active=%d after timeout, want 1 charged", executor.Active())
	}
	// A second poll for the same mount must not start another blocked probe.
	_, err = p.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: "vol-1", VolumePath: path})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("second hung call code=%s err=%v, want Unavailable", status.Code(err), err)
	}
	select {
	case <-started:
		t.Fatal("second goroutine started for the same mount ID")
	default:
	}
	if got := statfsCalls.Load(); got != 0 {
		t.Fatalf("statfs calls=%d, want 0 while mount probe hung", got)
	}
	once.Do(func() { close(release) })
	waitFor(t, func() bool { return executor.Active() == 0 })
}

// ---------------------------------------------------------------------------
// GetCapacity
// ---------------------------------------------------------------------------

func capacityTestConfig() Config {
	return Config{
		Endpoint:               "qumulo.example",
		DataServer:             "qumulo.example",
		RESTPort:               "8000",
		BasePath:               "/k8s-volumes",
		DefaultAllowedNetworks: []string{"192.0.2.0/24"},
	}
}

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
	if resp.GetAvailableCapacity() != 65 {
		t.Fatalf("available=%d, want 65", resp.GetAvailableCapacity())
	}

	r = NewCapacityReporter(probe)
	r.ReservePercent = 20
	resp, err = r.GetCapacity(context.Background(), &csi.GetCapacityRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAvailableCapacity() != 50 {
		t.Fatalf("available=%d, want 50", resp.GetAvailableCapacity())
	}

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

func TestGetCapacityValidatesParametersAndCapabilities(t *testing.T) {
	var calls atomic.Int32
	var lastProbeKey atomic.Value
	probe := ClusterCapacityProbeFunc(func(_ context.Context, topologyKey string) (ClusterCapacity, error) {
		calls.Add(1)
		lastProbeKey.Store(topologyKey)
		return ClusterCapacity{TotalBytes: 100, FreeBytes: 100}, nil
	})
	cfg := capacityTestConfig()
	r := NewCapacityReporter(probe)
	r.Config = &cfg
	r.ReservePercent = 0

	tests := []struct {
		name string
		req  *csi.GetCapacityRequest
	}{
		{
			name: "incompatible endpoint",
			req: &csi.GetCapacityRequest{Parameters: map[string]string{
				"protocol": "nfs",
				"endpoint": "other.example",
			}},
		},
		{
			name: "unknown parameter",
			req: &csi.GetCapacityRequest{Parameters: map[string]string{
				"protocol": "nfs",
				"bogus":    "value",
			}},
		},
		{
			name: "missing protocol",
			req:  &csi.GetCapacityRequest{Parameters: map[string]string{"directoryMode": "0777"}},
		},
		{
			name: "incompatible filesystem type",
			req: &csi.GetCapacityRequest{
				Parameters: map[string]string{"protocol": "nfs"},
				VolumeCapabilities: []*csi.VolumeCapability{{
					AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{FsType: "ext4"}},
					AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER},
				}},
			},
		},
		{
			name: "controlled mount option",
			req: &csi.GetCapacityRequest{
				Parameters: map[string]string{"protocol": "nfs"},
				VolumeCapabilities: []*csi.VolumeCapability{{
					AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{FsType: "nfs4", MountFlags: []string{"vers=4.1"}}},
					AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER},
				}},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := r.GetCapacity(context.Background(), tc.req)
			if status.Code(err) != codes.InvalidArgument || resp != nil {
				t.Fatalf("resp=%v err=%v code=%s, want InvalidArgument", resp, err, status.Code(err))
			}
		})
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("probe calls=%d, want 0 for invalid requests", got)
	}

	capability := mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER)
	capability.GetMount().FsType = "nfs4"
	validNFS := &csi.GetCapacityRequest{
		Parameters:         map[string]string{"protocol": "nfs", "nfsVersion": "4.1"},
		VolumeCapabilities: []*csi.VolumeCapability{capability},
		AccessibleTopology: &csi.Topology{Segments: map[string]string{"zone": "b", "region": "a"}},
	}
	resp, err := r.GetCapacity(context.Background(), validNFS)
	if err != nil {
		t.Fatalf("valid request err=%v", err)
	}
	if resp.GetAvailableCapacity() != 100 {
		t.Fatalf("available=%d, want 100", resp.GetAvailableCapacity())
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("probe calls=%d, want 1", got)
	}
	if probeKey, _ := lastProbeKey.Load().(string); !strings.Contains(probeKey, "protocol=nfs") ||
		!strings.Contains(probeKey, "topology=region=a,zone=b") || !strings.Contains(probeKey, "nfsVersion=4.1") {
		t.Fatalf("probe key=%q, want normalized topology/protocol selectors", probeKey)
	}

	// A different normalized selector must not reuse the cache entry.
	v3Capability := mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER)
	v3Capability.GetMount().FsType = "nfs"
	v3 := &csi.GetCapacityRequest{
		Parameters:         map[string]string{"protocol": "nfs", "nfsVersion": "3"},
		VolumeCapabilities: []*csi.VolumeCapability{v3Capability},
		AccessibleTopology: &csi.Topology{Segments: map[string]string{"zone": "b", "region": "a"}},
	}
	if _, err := r.GetCapacity(context.Background(), v3); err != nil {
		t.Fatalf("v3 request err=%v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("probe calls=%d, want 2 for distinct normalized selectors", got)
	}

	// Driver GetCapacity performs validation before requiring a probe.
	driverCfg := cfg
	driverCfg.Name = DefaultDriverName
	driverCfg.Mode = "controller"
	d := New(driverCfg, nil)
	_, err = d.GetCapacity(context.Background(), &csi.GetCapacityRequest{Parameters: map[string]string{
		"protocol": "nfs",
		"endpoint": "other.example",
	}})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("driver invalid capacity request err=%v code=%s, want InvalidArgument", err, status.Code(err))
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

func TestGetCapacityCallerCancellationAndBoundedCache(t *testing.T) {
	t.Run("caller cancellation does not abort shared probe", func(t *testing.T) {
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		var calls atomic.Int32
		probe := ClusterCapacityProbeFunc(func(ctx context.Context, _ string) (ClusterCapacity, error) {
			calls.Add(1)
			started <- struct{}{}
			select {
			case <-release:
				return ClusterCapacity{TotalBytes: 100, FreeBytes: 100}, nil
			case <-ctx.Done():
				return ClusterCapacity{}, ctx.Err()
			}
		})
		r := NewCapacityReporter(probe)
		r.ReservePercent = 0
		r.CacheTTL = time.Second
		r.ProbeTimeout = 2 * time.Second

		shortCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		_, err := r.GetCapacity(shortCtx, &csi.GetCapacityRequest{})
		if status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("short caller err=%v code=%s, want DeadlineExceeded", err, status.Code(err))
		}
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("probe never started")
		}
		// The shared probe must still be in flight and usable by a healthy waiter.
		healthyDone := make(chan error, 1)
		go func() {
			resp, err := r.GetCapacity(context.Background(), &csi.GetCapacityRequest{})
			if err == nil && resp.GetAvailableCapacity() != 100 {
				err = errors.New("unexpected available capacity")
			}
			healthyDone <- err
		}()
		time.Sleep(20 * time.Millisecond)
		close(release)
		select {
		case err := <-healthyDone:
			if err != nil {
				t.Fatalf("healthy waiter err=%v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("healthy waiter did not complete")
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("probe calls=%d, want 1 shared probe", got)
		}
		r.mu.Lock()
		inflight := len(r.inflight)
		r.mu.Unlock()
		if inflight != 0 {
			t.Fatalf("inflight entries=%d, want cleared", inflight)
		}
	})

	t.Run("cache entries are size and TTL bounded", func(t *testing.T) {
		now := time.Unix(1000, 0)
		var calls atomic.Int32
		probe := ClusterCapacityProbeFunc(func(context.Context, string) (ClusterCapacity, error) {
			calls.Add(1)
			return ClusterCapacity{TotalBytes: 100, FreeBytes: 100}, nil
		})
		r := NewCapacityReporter(probe)
		r.ReservePercent = 0
		r.CacheTTL = time.Hour
		r.MaxCacheEntries = 3
		r.Now = func() time.Time { return now }
		for i := 0; i < 10; i++ {
			topology := &csi.Topology{Segments: map[string]string{"zone": "zone-" + string(rune('a'+i))}}
			if _, err := r.GetCapacity(context.Background(), &csi.GetCapacityRequest{AccessibleTopology: topology}); err != nil {
				t.Fatal(err)
			}
		}
		r.mu.Lock()
		cached := len(r.cache)
		r.mu.Unlock()
		if cached > 3 {
			t.Fatalf("cache entries=%d, want bounded <=3", cached)
		}
		// Advance past TTL and perform a different request; expired keys must be purged.
		now = now.Add(2 * time.Hour)
		if _, err := r.GetCapacity(context.Background(), &csi.GetCapacityRequest{
			AccessibleTopology: &csi.Topology{Segments: map[string]string{"zone": "fresh"}},
		}); err != nil {
			t.Fatal(err)
		}
		r.mu.Lock()
		cached = len(r.cache)
		r.mu.Unlock()
		if cached != 1 {
			t.Fatalf("cache entries=%d after expiry prune, want 1", cached)
		}
		if got := calls.Load(); got != 11 {
			t.Fatalf("probe calls=%d, want 11", got)
		}
	})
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
	// Errors are not cached and the in-flight entry is cleared.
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

func TestVolumeHealthMonitorChecksEveryConfiguredProtocol(t *testing.T) {
	target := VolumeHealthTarget{
		VolumeID:    "vol-dual",
		Namespace:   "team-a",
		MountPath:   "/var/lib/kubelet/pods/p/mount",
		BackendPath: "/volumes/dual/vol-dual",
		ExportName:  "/k8s/team-a/vol-dual",
		ShareName:   "team-a-vol-dual",
	}

	type probeCall struct {
		proto protocol
		name  string
	}
	var mu sync.Mutex
	var calls []probeCall
	probe := ProtocolExportPresenceProbeFunc(func(_ context.Context, proto protocol, name string) (bool, error) {
		mu.Lock()
		calls = append(calls, probeCall{proto: proto, name: name})
		mu.Unlock()
		if proto == protocolNFS {
			return true, nil
		}
		return false, nil
	})
	m := NewVolumeHealthMonitor(healthyProbe())
	m.BackendProbe = BackendDirectoryProbeFunc(func(context.Context, string) (bool, error) { return true, nil })
	m.ExportProbe = probe
	report := m.Evaluate(context.Background(), target)
	if report.State != VolumeHealthAbnormal || !report.Abnormal || report.Reason != "ExportMissing" {
		t.Fatalf("report=%+v, want Abnormal missing SMB share", report)
	}
	if !strings.Contains(report.Message, target.ShareName) {
		t.Fatalf("message=%q, want SMB share name %q", report.Message, target.ShareName)
	}
	mu.Lock()
	gotCalls := append([]probeCall(nil), calls...)
	mu.Unlock()
	if len(gotCalls) != 2 {
		t.Fatalf("probe calls=%+v, want NFS and SMB checks", gotCalls)
	}
	seen := map[protocol]string{}
	for _, call := range gotCalls {
		seen[call.proto] = call.name
	}
	if seen[protocolNFS] != target.ExportName || seen[protocolSMB] != target.ShareName {
		t.Fatalf("probe calls=%+v, want protocol-specific names", gotCalls)
	}

	// Missing probe must not silently skip configured endpoints.
	m.ExportProbe = nil
	report = m.Evaluate(context.Background(), target)
	if report.State != VolumeHealthAbnormal || !report.Abnormal || report.Reason != "ExportProbeUnavailable" {
		t.Fatalf("nil probe report=%+v, want Abnormal ExportProbeUnavailable", report)
	}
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

func countMetricSeries(t *testing.T, reg *prometheus.Registry, name string) int {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather err=%v", err)
	}
	for _, family := range families {
		if family.GetName() == name {
			return len(family.GetMetric())
		}
	}
	return 0
}

func TestShowbackCollectorMetricsScrapeAndCost(t *testing.T) {
	reg := prometheus.NewRegistry()
	c := NewShowbackCollector(10)
	if err := c.Register(reg); err != nil {
		t.Fatalf("Register err=%v", err)
	}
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
	if got, ok := gatherGauge(t, reg, "qumulo_volume_health_abnormal", map[string]string{"namespace": "team-a"}); !ok || got != 1 {
		t.Fatalf("team-a abnormal count=%v ok=%v, want 1 (one of two volumes abnormal)", got, ok)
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
	if _, ok := gatherGauge(t, reg, "qumulo_volume_health_abnormal", map[string]string{"namespace": "team-a"}); ok {
		t.Fatal("team-a health metric still present after RemoveNamespace")
	}
	if got, ok := gatherGauge(t, reg, "qumulo_namespace_quota_bytes", map[string]string{"namespace": "team-b", "tier": "silver"}); !ok || got != 200 {
		t.Fatalf("team-b quota=%v ok=%v, want 200", got, ok)
	}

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

func TestShowbackCollectorOverflowReplacesAndSubtracts(t *testing.T) {
	c := NewShowbackCollector(2)
	for _, rec := range []ShowbackRecord{
		{Namespace: "team-a", Tier: "gold", QuotaBytes: 100, UsedBytes: 10, MonthlyRatePerTiBUSD: 10},
		{Namespace: "team-b", Tier: "gold", QuotaBytes: 200, UsedBytes: 20, MonthlyRatePerTiBUSD: 20},
	} {
		if err := c.Update(rec); err != nil {
			t.Fatal(err)
		}
	}
	teamC := ShowbackRecord{Namespace: "team-c", Tier: "fast", QuotaBytes: 300, UsedBytes: 10, MonthlyRatePerTiBUSD: 30}
	if err := c.Update(teamC); err != nil {
		t.Fatal(err)
	}
	// A periodic refresh of the same overflowed namespace must replace, not add.
	if err := c.Update(teamC); err != nil {
		t.Fatal(err)
	}
	other := c.ShowbackSummary(showbackOtherNamespace)
	if other.QuotaBytes != 300 || other.UsedBytes != 10 {
		t.Fatalf("_other after refresh=%+v, want quota=300 used=10", other)
	}
	wantCost := EstimatedMonthlyCostUSD(10, 30)
	if math.Abs(other.EstimatedMonthlyCostUSD-wantCost) > 1e-9 {
		t.Fatalf("_other cost=%v, want %v", other.EstimatedMonthlyCostUSD, wantCost)
	}

	// Updating the overflowed namespace's reading replaces its contribution.
	teamC.UsedBytes = 20
	if err := c.Update(teamC); err != nil {
		t.Fatal(err)
	}
	other = c.ShowbackSummary(showbackOtherNamespace)
	if other.UsedBytes != 20 {
		t.Fatalf("_other after update=%+v, want used=20", other)
	}

	// A second overflowed namespace aggregates with the first.
	teamD := ShowbackRecord{Namespace: "team-d", Tier: "fast", QuotaBytes: 400, UsedBytes: 40, MonthlyRatePerTiBUSD: 40}
	if err := c.Update(teamD); err != nil {
		t.Fatal(err)
	}
	other = c.ShowbackSummary(showbackOtherNamespace)
	if other.QuotaBytes != 700 || other.UsedBytes != 60 {
		t.Fatalf("_other with two overflow namespaces=%+v, want quota=700 used=60", other)
	}
	wantRate := (20.0*30.0 + 40.0*40.0) / 60.0
	if math.Abs(other.MonthlyRatePerTiBUSD-wantRate) > 1e-9 {
		t.Fatalf("_other rate=%v, want %v", other.MonthlyRatePerTiBUSD, wantRate)
	}
	wantCost = EstimatedMonthlyCostUSD(20, 30) + EstimatedMonthlyCostUSD(40, 40)
	if math.Abs(other.EstimatedMonthlyCostUSD-wantCost) > 1e-9 {
		t.Fatalf("_other cost=%v, want %v", other.EstimatedMonthlyCostUSD, wantCost)
	}
	// Exported label set stays bounded independently of overflow accounting.
	if got := len(c.AllSummaries()); got > 3 {
		t.Fatalf("tracked namespaces=%d, want bounded <=3", got)
	}
	if got := c.ShowbackSummary("team-c"); got.UsedBytes != 0 {
		t.Fatalf("team-c should be represented only via _other: %+v", got)
	}

	// Deleting an overflowed namespace subtracts its contribution.
	c.RemoveNamespace("team-c")
	other = c.ShowbackSummary(showbackOtherNamespace)
	if other.QuotaBytes != 400 || other.UsedBytes != 40 {
		t.Fatalf("_other after removing team-c=%+v, want only team-d", other)
	}
	c.RemoveNamespace("team-d")
	if got := c.ShowbackSummary(showbackOtherNamespace); got.UsedBytes != 0 || got.QuotaBytes != 0 {
		t.Fatalf("_other after removing all overflow=%+v, want empty", got)
	}
	if _, ok := gatherGauge(t, func() *prometheus.Registry {
		reg := prometheus.NewRegistry()
		_ = c.Register(reg)
		return reg
	}(), "qumulo_namespace_quota_bytes", map[string]string{"namespace": showbackOtherNamespace, "tier": showbackOtherTier}); ok {
		t.Fatal("_other series still exported after all overflow namespaces were removed")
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

func TestShowbackCollectorHealthCardinalityExpiryAndValidation(t *testing.T) {
	reg := prometheus.NewRegistry()
	c := NewShowbackCollector(2)
	c.MaxTrackedVolumes = 4
	c.HealthTTL = time.Minute
	now := time.Unix(10000, 0)
	c.Now = func() time.Time { return now }
	if err := c.Register(reg); err != nil {
		t.Fatal(err)
	}

	// Per-namespace series stay bounded even with many volumes.
	for i := 0; i < 20; i++ {
		abnormal := i%2 == 0
		if err := c.SetVolumeHealth("team-a", "vol-"+string(rune('a'+i)), abnormal); err != nil {
			t.Fatal(err)
		}
	}
	c.mu.RLock()
	healthEntries := len(c.health)
	c.mu.RUnlock()
	if healthEntries > 4 {
		t.Fatalf("health entries=%d, want bounded <=4", healthEntries)
	}
	if got := countMetricSeries(t, reg, "qumulo_volume_health_abnormal"); got != 1 {
		t.Fatalf("health metric series=%d, want 1 per-namespace series", got)
	}

	// Deterministic update/remove behavior with a fresh collector.
	reg = prometheus.NewRegistry()
	c = NewShowbackCollector(2)
	c.HealthTTL = time.Minute
	c.Now = func() time.Time { return now }
	if err := c.Register(reg); err != nil {
		t.Fatal(err)
	}
	if err := c.SetVolumeHealth("team-a", "vol-1", true); err != nil {
		t.Fatal(err)
	}
	if err := c.SetVolumeHealth("team-a", "vol-2", false); err != nil {
		t.Fatal(err)
	}
	if err := c.SetVolumeHealth("team-a", "vol-3", true); err != nil {
		t.Fatal(err)
	}
	if got, ok := gatherGauge(t, reg, "qumulo_volume_health_abnormal", map[string]string{"namespace": "team-a"}); !ok || got != 2 {
		t.Fatalf("abnormal count=%v ok=%v, want 2", got, ok)
	}
	if err := c.SetVolumeHealth("team-a", "vol-1", false); err != nil {
		t.Fatal(err)
	}
	if got, _ := gatherGauge(t, reg, "qumulo_volume_health_abnormal", map[string]string{"namespace": "team-a"}); got != 1 {
		t.Fatalf("abnormal count after update=%v, want 1", got)
	}
	c.RemoveVolume("team-a", "vol-3")
	if got, _ := gatherGauge(t, reg, "qumulo_volume_health_abnormal", map[string]string{"namespace": "team-a"}); got != 0 {
		t.Fatalf("abnormal count after removal=%v, want 0", got)
	}

	// Namespace cardinality is capped for health as well; excess namespaces
	// aggregate into the reserved _other series.
	if err := c.SetVolumeHealth("team-b", "vol-b", true); err != nil {
		t.Fatal(err)
	}
	if err := c.SetVolumeHealth("team-c", "vol-c", true); err != nil {
		t.Fatalf("overflow health namespace err=%v, want bounded overflow accounting", err)
	}
	if got := countMetricSeries(t, reg, "qumulo_volume_health_abnormal"); got > 3 {
		t.Fatalf("health series=%d, want bounded <=3 (cap + _other)", got)
	}
	if got, ok := gatherGauge(t, reg, "qumulo_volume_health_abnormal", map[string]string{"namespace": showbackOtherNamespace}); !ok || got != 1 {
		t.Fatalf("_other health count=%v ok=%v, want 1", got, ok)
	}

	// Invalid UTF-8 and control characters are rejected before metrics.
	if err := c.SetVolumeHealth("team-a", string([]byte{0xff, 0xfe}), true); !errors.Is(err, ErrInvalidShowbackRecord) {
		t.Fatalf("invalid UTF-8 volume id err=%v, want ErrInvalidShowbackRecord", err)
	}
	if err := c.SetVolumeHealth("team-a", "vol\n", true); !errors.Is(err, ErrInvalidShowbackRecord) {
		t.Fatalf("control character volume id err=%v, want ErrInvalidShowbackRecord", err)
	}
	if _, err := reg.Gather(); err != nil {
		t.Fatalf("Gather after invalid input err=%v", err)
	}

	// Expiry is enforced by the collector itself without external cleanup.
	now = now.Add(2 * time.Minute)
	if got := countMetricSeries(t, reg, "qumulo_volume_health_abnormal"); got != 0 {
		t.Fatalf("health series after TTL=%d, want 0", got)
	}
	c.mu.RLock()
	expiredEntries := len(c.health)
	c.mu.RUnlock()
	if expiredEntries != 0 {
		t.Fatalf("expired health entries=%d, want 0", expiredEntries)
	}
	// The expired namespace slot can be reused.
	if err := c.SetVolumeHealth("team-c", "vol-c", true); err != nil {
		t.Fatalf("reuse expired namespace slot err=%v", err)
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

func TestShowbackFiniteRatesAndJSON(t *testing.T) {
	c := NewShowbackCollector(2)
	// A finite rate that makes the computed cost infinite is rejected.
	if err := c.Update(ShowbackRecord{
		Namespace:            "team-a",
		UsedBytes:            math.MaxUint64,
		MonthlyRatePerTiBUSD: math.MaxFloat64,
	}); !errors.Is(err, ErrInvalidShowbackRecord) {
		t.Fatalf("overflowing computed cost err=%v, want ErrInvalidShowbackRecord", err)
	}
	if got := EstimatedMonthlyCostUSD(math.MaxUint64, math.MaxFloat64); math.IsInf(got, 0) || math.IsNaN(got) {
		t.Fatalf("EstimatedMonthlyCostUSD=%v, want finite", got)
	}

	// Direct merge of finite huge rates must stay finite and JSON-safe.
	merged := mergeOverflowRecord(
		ShowbackRecord{Namespace: "team-a", Tier: "gold", UsedBytes: math.MaxUint64, MonthlyRatePerTiBUSD: 1e301},
		ShowbackRecord{Namespace: "team-b", Tier: "gold", UsedBytes: math.MaxUint64, MonthlyRatePerTiBUSD: 1e301},
	)
	if math.IsInf(merged.MonthlyRatePerTiBUSD, 0) || math.IsNaN(merged.MonthlyRatePerTiBUSD) {
		t.Fatalf("merged rate=%v, want finite", merged.MonthlyRatePerTiBUSD)
	}
	if _, err := json.Marshal(merged); err != nil {
		t.Fatalf("merged JSON err=%v", err)
	}

	// Individually valid costs can still overflow when summed; summary cost
	// saturates to a finite value and JSON marshaling must succeed. Weighted
	// rates accumulated from finite inputs must also remain finite.
	for _, tier := range []string{"gold", "silver"} {
		if err := c.Update(ShowbackRecord{
			Namespace:            "team-a",
			Tier:                 tier,
			UsedBytes:            math.MaxUint64,
			MonthlyRatePerTiBUSD: 1e301,
		}); err != nil {
			t.Fatalf("finite huge record %s err=%v", tier, err)
		}
	}
	summary := c.ShowbackSummary("team-a")
	if math.IsInf(summary.EstimatedMonthlyCostUSD, 0) || math.IsNaN(summary.EstimatedMonthlyCostUSD) {
		t.Fatalf("summary cost=%v, want finite", summary.EstimatedMonthlyCostUSD)
	}
	if math.IsInf(summary.MonthlyRatePerTiBUSD, 0) || math.IsNaN(summary.MonthlyRatePerTiBUSD) {
		t.Fatalf("summary rate=%v, want finite", summary.MonthlyRatePerTiBUSD)
	}
	raw, err := c.ShowbackSummaryJSON("team-a")
	if err != nil {
		t.Fatalf("ShowbackSummaryJSON err=%v", err)
	}
	if strings.Contains(string(raw), "Inf") || strings.Contains(string(raw), "NaN") {
		t.Fatalf("summary JSON contains non-finite value: %s", raw)
	}

	// Overflow aggregation through the collector must also stay finite.
	overflowCollector := NewShowbackCollector(1)
	for _, ns := range []string{"team-a", "team-b", "team-c"} {
		if err := overflowCollector.Update(ShowbackRecord{
			Namespace:            ns,
			UsedBytes:            math.MaxUint64,
			MonthlyRatePerTiBUSD: 1e301,
		}); err != nil {
			t.Fatalf("update %s err=%v", ns, err)
		}
	}
	raw, err = overflowCollector.ShowbackSummaryJSON(showbackOtherNamespace)
	if err != nil {
		t.Fatalf("_other summary JSON err=%v", err)
	}
	if strings.Contains(string(raw), "Inf") || strings.Contains(string(raw), "NaN") {
		t.Fatalf("_other JSON contains non-finite value: %s", raw)
	}
}

func TestDriverE2ComponentWiringAndOwnership(t *testing.T) {
	root := t.TempDir()
	cfg := Config{
		Name:        DefaultDriverName,
		Version:     "test",
		Mode:        "node",
		NodeID:      "node-a",
		Endpoint:    "q.example",
		DataServer:  "q.example",
		RESTPort:    "8000",
		KubeletRoot: root,
		StateDir:    filepath.Join(root, "state"),
		HandleKey:   testHandleKey,
	}
	d := New(cfg, nil)
	volumePath := testStatsVolumePath(root)
	h := volumeHandle{
		Protocol:        protocolNFS,
		Endpoint:        cfg.Endpoint,
		RESTPort:        cfg.RESTPort,
		Server:          cfg.DataServer,
		FSPath:          "/k8s/nfs/vol-1",
		DirectoryID:     "dir-1",
		ResourceID:      "res-1",
		ResourceName:    "/k8s/nfs/vol-1",
		SpecFingerprint: testSpecFingerprint,
		NFSVersion:      "4.1",
		QuotaEnabled:    true,
	}
	volumeID, err := h.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}

	// Node RPCs must be implemented rather than inheriting Unimplemented.
	if _, err := d.NodeGetVolumeStats(context.Background(), nil); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("NodeGetVolumeStats nil req err=%v, want InvalidArgument (not Unimplemented)", err)
	}
	if _, err := d.NodeGetVolumeHealth(context.Background(), nil); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("NodeGetVolumeHealth nil req err=%v, want InvalidArgument (not Unimplemented)", err)
	}
	if _, err := d.NodeGetStorageHealth(context.Background(), &csi.NodeGetStorageHealthRequest{}); err != nil {
		t.Fatalf("NodeGetStorageHealth err=%v, want implemented", err)
	}

	// Wrong mount ownership is NotFound before any filesystem probe.
	other := h
	other.ResourceName = "/k8s/nfs/other"
	d.mounter = &fakeMounter{record: testMountRecordForHandle(other, "mount-other"), mounted: true}
	_, err = d.NodeGetVolumeStats(context.Background(), &csi.NodeGetVolumeStatsRequest{VolumeId: volumeID, VolumePath: volumePath})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("wrong owner err=%v code=%s, want NotFound", err, status.Code(err))
	}

	// Showback collector is registered in the driver metrics registry.
	collector := d.ShowbackCollector()
	if collector == nil {
		t.Fatal("ShowbackCollector returned nil")
	}
	if err := collector.Update(ShowbackRecord{Namespace: "team-a", Tier: "gold", UsedBytes: 1, MonthlyRatePerTiBUSD: 1}); err != nil {
		t.Fatal(err)
	}
	if _, ok := gatherGauge(t, d.metrics.registry, "qumulo_namespace_used_bytes", map[string]string{"namespace": "team-a", "tier": "gold"}); !ok {
		t.Fatal("showback metrics not registered in driver metrics registry")
	}
}
