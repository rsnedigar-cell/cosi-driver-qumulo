package csidriver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestUnpublishValidationChecksParentsNotLeaf(t *testing.T) {
	root := secureTempDir(t)
	parent := filepath.Join(root, "pods", "pod-a", "volumes")
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(parent, "target")
	// The leaf mount point may be a dead/hung path or a symlink entry; unpublish
	// must not lstat it during validation.
	if err := os.Symlink(filepath.Join(root, "missing-target"), leaf); err != nil {
		t.Fatal(err)
	}
	if err := validateUnpublishTargetPath(root, leaf); err != nil {
		t.Fatalf("leaf symlink blocked unpublish validation: %v", err)
	}
	if err := validateTargetPath(root, leaf); err == nil {
		t.Fatal("validateTargetPath unexpectedly accepted a leaf symlink")
	}
	linkParent := filepath.Join(root, "link-parent")
	if err := os.Symlink(parent, linkParent); err != nil {
		t.Fatal(err)
	}
	if err := validateUnpublishTargetPath(root, filepath.Join(linkParent, "target")); err == nil {
		t.Fatal("unpublish validation accepted a symlink parent component")
	}
	outside := filepath.Clean(filepath.Join(root, "..", "escape"))
	if err := validateUnpublishTargetPath(root, outside); err == nil {
		t.Fatal("unpublish validation accepted a target outside kubelet root")
	}
}

func TestNodeTargetLockRespectsContext(t *testing.T) {
	d := New(Config{Name: DefaultDriverName, Mode: "node", NodeID: "node-a", Endpoint: "q.example", DataServer: "q.example", RESTPort: "8000"}, nil)
	target := "/tmp/kubelet/pods/a/volumes/target"
	_, unlock, err := d.lockNodeTargetContext(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, _, err := d.lockNodeTargetContext(ctx, target); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock wait err=%v, want DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("lock wait ignored context for %v", elapsed)
	}
	unlock()
	_, unlock2, err := d.lockNodeTargetContext(context.Background(), target)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	unlock2()
}

func TestNodeUnpublishReturnsDeadlineWhileTargetLocked(t *testing.T) {
	root := secureTempDir(t)
	cfg := Config{
		Name: DefaultDriverName, Version: "test", Mode: "node", NodeID: "node-a",
		Endpoint: "q.example", DataServer: "q-data.example", RESTPort: "8000",
		KubeletRoot: root, StateDir: root, HandleKey: testHandleKey,
	}
	d := New(cfg, nil)
	d.mounter = &fakeMounter{}
	target := filepath.Join(root, "pods", "pod-a", "volumes", "target")
	_, unlock, err := d.lockNodeTargetContext(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = d.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{VolumeId: "vol-1", TargetPath: target})
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("NodeUnpublish while lock held code=%s err=%v, want DeadlineExceeded", status.Code(err), err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("NodeUnpublish blocked on target lock for %v", elapsed)
	}
}

type tier3FakeStagedMounter struct {
	mu       sync.Mutex
	record   mountRecord
	mounted  bool
	stages   []tier3UnmountStage
	behavior map[tier3UnmountStage]func(context.Context, string) error
}

func (m *tier3FakeStagedMounter) Lookup(context.Context, string) (mountRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.record, m.mounted, nil
}

func (m *tier3FakeStagedMounter) Mount(context.Context, string, string, string, []string) error {
	return nil
}

func (m *tier3FakeStagedMounter) Unmount(ctx context.Context, target string) error {
	return m.UnmountStage(ctx, target, tier3UnmountNormal)
}

func (m *tier3FakeStagedMounter) UnmountStage(ctx context.Context, target string, stage tier3UnmountStage) error {
	m.mu.Lock()
	m.stages = append(m.stages, stage)
	fn := m.behavior[stage]
	m.mu.Unlock()
	if fn != nil {
		if err := fn(ctx, target); err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.mounted = false
	m.mu.Unlock()
	return nil
}

func (m *tier3FakeStagedMounter) recordedStages() []tier3UnmountStage {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]tier3UnmountStage(nil), m.stages...)
}

func (m *tier3FakeStagedMounter) setMounted(v bool) {
	m.mu.Lock()
	m.mounted = v
	m.mu.Unlock()
}

func hangUntilContext(ctx context.Context, _ string) error {
	<-ctx.Done()
	return ctx.Err()
}

func busyError(context.Context, string) error { return errUnmountBusy }

func unmountTestDriver(m *tier3FakeStagedMounter) *Driver {
	d := New(Config{Name: DefaultDriverName, Mode: "node", NodeID: "node-a", Endpoint: "q.example", DataServer: "q.example", RESTPort: "8000"}, nil)
	d.mounter = m
	d.unmountStageTimeout = 20 * time.Millisecond
	d.unmountLazyTimeout = 20 * time.Millisecond
	return d
}

func TestUnmountLadderNormalSuccess(t *testing.T) {
	m := &tier3FakeStagedMounter{mounted: true}
	d := unmountTestDriver(m)
	if err := d.unmountTarget(context.Background(), "/target"); err != nil {
		t.Fatal(err)
	}
	stages := m.recordedStages()
	if len(stages) != 1 || stages[0] != tier3UnmountNormal {
		t.Fatalf("stages=%v, want [normal]", stages)
	}
}

func TestUnmountLadderEBUSYEscalatesToForceAndNeverLazy(t *testing.T) {
	m := &tier3FakeStagedMounter{
		mounted:  true,
		behavior: map[tier3UnmountStage]func(context.Context, string) error{tier3UnmountNormal: busyError},
	}
	d := unmountTestDriver(m)
	if err := d.unmountTarget(context.Background(), "/target"); err != nil {
		t.Fatal(err)
	}
	stages := m.recordedStages()
	if len(stages) != 2 || stages[0] != tier3UnmountNormal || stages[1] != tier3UnmountForce {
		t.Fatalf("stages=%v, want [normal force]", stages)
	}

	m2 := &tier3FakeStagedMounter{
		mounted: true,
		behavior: map[tier3UnmountStage]func(context.Context, string) error{
			tier3UnmountNormal: busyError,
			tier3UnmountForce:  busyError,
			tier3UnmountLazy:   busyError,
		},
	}
	d2 := unmountTestDriver(m2)
	err := d2.unmountTarget(context.Background(), "/target")
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("still-mounted error code=%s err=%v, want retryable Unavailable", status.Code(err), err)
	}
	stages = m2.recordedStages()
	if len(stages) != 2 || stages[0] != tier3UnmountNormal || stages[1] != tier3UnmountForce {
		t.Fatalf("EBUSY stages=%v, lazy must not run without timeout/unreachable", stages)
	}
}

func TestUnmountLadderTimedOutForceSuccessNoLazy(t *testing.T) {
	m := &tier3FakeStagedMounter{
		mounted:  true,
		behavior: map[tier3UnmountStage]func(context.Context, string) error{tier3UnmountNormal: hangUntilContext},
	}
	d := unmountTestDriver(m)
	if err := d.unmountTarget(context.Background(), "/target"); err != nil {
		t.Fatal(err)
	}
	stages := m.recordedStages()
	if len(stages) != 2 || stages[0] != tier3UnmountNormal || stages[1] != tier3UnmountForce {
		t.Fatalf("stages=%v, want [normal force]", stages)
	}
}

func TestUnmountLadderUnreachableEscalatesToLazy(t *testing.T) {
	m := &tier3FakeStagedMounter{
		mounted: true,
		behavior: map[tier3UnmountStage]func(context.Context, string) error{
			tier3UnmountNormal: hangUntilContext,
			tier3UnmountForce:  hangUntilContext,
		},
	}
	d := unmountTestDriver(m)
	start := time.Now()
	if err := d.unmountTarget(context.Background(), "/target"); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("unmount ladder exceeded bound: %v", elapsed)
	}
	stages := m.recordedStages()
	if len(stages) != 3 || stages[0] != tier3UnmountNormal || stages[1] != tier3UnmountForce || stages[2] != tier3UnmountLazy {
		t.Fatalf("stages=%v, want [normal force lazy]", stages)
	}
}

func TestUnmountLadderStillMountedAfterLazyReturnsRetryable(t *testing.T) {
	m := &tier3FakeStagedMounter{
		mounted: true,
		behavior: map[tier3UnmountStage]func(context.Context, string) error{
			tier3UnmountNormal: hangUntilContext,
			tier3UnmountForce:  hangUntilContext,
			tier3UnmountLazy:   busyError,
		},
	}
	d := unmountTestDriver(m)
	err := d.unmountTarget(context.Background(), "/target")
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("error=%v code=%s, want Unavailable", err, status.Code(err))
	}
	stages := m.recordedStages()
	if len(stages) != 3 || stages[2] != tier3UnmountLazy {
		t.Fatalf("stages=%v, want lazy attempted", stages)
	}
}

func TestUnmountLadderBoundedByCallerContext(t *testing.T) {
	m := &tier3FakeStagedMounter{
		mounted:  true,
		behavior: map[tier3UnmountStage]func(context.Context, string) error{tier3UnmountNormal: hangUntilContext},
	}
	d := unmountTestDriver(m)
	d.unmountStageTimeout = 5 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := d.unmountTarget(ctx, "/target")
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("error=%v code=%s, want DeadlineExceeded", err, status.Code(err))
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("unmount ignored caller deadline: %v", elapsed)
	}
}

func TestNodeUnpublishUsesEscalatingLadder(t *testing.T) {
	root := secureTempDir(t)
	cfg := Config{
		Name: DefaultDriverName, Version: "test", Mode: "node", NodeID: "node-a",
		Endpoint: "q.example", DataServer: "q-data.example", RESTPort: "8000",
		KubeletRoot: root, StateDir: root, HandleKey: testHandleKey,
	}
	h := volumeHandle{
		Protocol: protocolNFS, Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, Server: cfg.DataServer,
		FSPath: "/vol/a", DirectoryID: "dir-a", ResourceID: "export-id-a",
		ResourceName: "/exports/a", SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1",
	}
	volumeID, err := h.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "pods", "pod-a", "volumes", "target")
	m := &tier3FakeStagedMounter{
		mounted: true,
		record:  mountRecord{Root: "/", Source: mountSource(h), FSType: "nfs4"},
		behavior: map[tier3UnmountStage]func(context.Context, string) error{
			tier3UnmountNormal: busyError,
		},
	}
	d := New(cfg, nil)
	d.mounter = m
	d.unmountStageTimeout = 20 * time.Millisecond
	if _, err := d.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{
		VolumeId: volumeID, TargetPath: target,
	}); err != nil {
		t.Fatalf("NodeUnpublishVolume: %v", err)
	}
	stages := m.recordedStages()
	if len(stages) != 2 || stages[0] != tier3UnmountNormal || stages[1] != tier3UnmountForce {
		t.Fatalf("NodeUnpublish stages=%v, want [normal force]", stages)
	}
}

func TestUnmountArgsAndErrorClassification(t *testing.T) {
	if got := unmountArgs(tier3UnmountNormal, "/t"); len(got) != 1 || got[0] != "/t" {
		t.Fatalf("normal args=%v", got)
	}
	if got := unmountArgs(tier3UnmountForce, "/t"); len(got) != 2 || got[0] != "-f" || got[1] != "/t" {
		t.Fatalf("force args=%v", got)
	}
	if got := unmountArgs(tier3UnmountLazy, "/t"); len(got) != 2 || got[0] != "-l" || got[1] != "/t" {
		t.Fatalf("lazy args=%v", got)
	}
	if err := classifyUnmountError(syscall.EBUSY, nil, "target is busy"); !errors.Is(err, errUnmountBusy) {
		t.Fatalf("EBUSY classification=%v", err)
	}
	if err := classifyUnmountError(errors.New("exit status 32"), nil, "umount: /t: target is busy"); !errors.Is(err, errUnmountBusy) {
		t.Fatalf("busy output classification=%v", err)
	}
	if err := classifyUnmountError(context.DeadlineExceeded, context.DeadlineExceeded, ""); !errors.Is(err, errUnmountTimedOut) {
		t.Fatalf("deadline classification=%v", err)
	}
	if err := classifyUnmountError(fmt.Errorf("killed"), nil, "command timed out"); !errors.Is(err, errUnmountTimedOut) {
		t.Fatalf("timeout output classification=%v", err)
	}
}

type recordingUnmountCommandRunner struct {
	stages []tier3UnmountStage
	err    error
}

func (r *recordingUnmountCommandRunner) Run(_ context.Context, stage tier3UnmountStage, _ string) error {
	r.stages = append(r.stages, stage)
	return r.err
}

func TestPlatformMounterUnmountStagesUseCommandRunner(t *testing.T) {
	runner := &recordingUnmountCommandRunner{}
	m := &platformMounter{commands: runner}
	if err := m.UnmountStage(context.Background(), "/t", tier3UnmountForce); err != nil {
		t.Fatal(err)
	}
	if err := m.UnmountStage(context.Background(), "/t", tier3UnmountLazy); err != nil {
		t.Fatal(err)
	}
	if err := m.Unmount(context.Background(), "/t"); err != nil {
		t.Fatal(err)
	}
	if len(runner.stages) != 3 || runner.stages[0] != tier3UnmountForce || runner.stages[1] != tier3UnmountLazy || runner.stages[2] != tier3UnmountNormal {
		t.Fatalf("command stages=%v", runner.stages)
	}
}
