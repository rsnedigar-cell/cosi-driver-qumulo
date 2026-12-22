package csidriver

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func optionMap(options []string) map[string]string {
	out := map[string]string{}
	for _, option := range options {
		key, value, found := strings.Cut(option, "=")
		if found {
			out[key] = value
		} else {
			out[key] = ""
		}
	}
	return out
}

func TestFloatingIPSelectorValidationAndDeduplication(t *testing.T) {
	validPool := []string{"192.0.2.10", "192.0.2.11", "192.0.2.10", "2001:db8::1"}
	sel, err := NewFloatingIPSelector(validPool)
	if err != nil {
		t.Fatalf("NewFloatingIPSelector: %v", err)
	}
	got := sel.Addresses()
	if len(got) != 3 {
		t.Fatalf("expected 3 deduplicated addresses, got %v", got)
	}

	if _, err := NewFloatingIPSelector(nil); err == nil {
		t.Fatal("expected empty pool to be rejected")
	}
	if _, err := NewFloatingIPSelector([]string{}); err == nil {
		t.Fatal("expected empty pool to be rejected")
	}

	bad := []string{
		"", "not-an-ip", "192.0.2.1/24", "fe80::1%eth0", " 192.0.2.1",
		"192.0.2.1 ",
	}
	for _, addr := range bad {
		if _, err := NewFloatingIPSelector([]string{addr}); err == nil {
			t.Fatalf("expected %q to be rejected", addr)
		}
	}

	if _, err := NewFloatingIPSelector([]string{"0.0.0.0"}); err == nil {
		t.Fatal("expected unspecified IPv4 to be rejected")
	}
	if _, err := NewFloatingIPSelector([]string{"::"}); err == nil {
		t.Fatal("expected unspecified IPv6 to be rejected")
	}
	if _, err := NewFloatingIPSelector([]string{"224.0.0.1"}); err == nil {
		t.Fatal("expected multicast IPv4 to be rejected")
	}
	if _, err := NewFloatingIPSelector([]string{"ff02::1"}); err == nil {
		t.Fatal("expected multicast IPv6 to be rejected")
	}
	if _, err := NewFloatingIPSelector([]string{"127.0.0.1"}); err == nil {
		t.Fatal("expected loopback IPv4 to be rejected")
	}
	if _, err := NewFloatingIPSelector([]string{"::1"}); err == nil {
		t.Fatal("expected loopback IPv6 to be rejected")
	}

	if _, err := NewFloatingIPSelector([]string{"127.0.0.1"}, WithAllowLoopback()); err != nil {
		t.Fatalf("allow loopback: %v", err)
	}
	if _, err := NewFloatingIPSelector([]string{"0.0.0.0"}, WithAllowUnspecified()); err != nil {
		t.Fatalf("allow unspecified: %v", err)
	}
	if _, err := NewFloatingIPSelector([]string{"224.0.0.1"}, WithAllowMulticast()); err != nil {
		t.Fatalf("allow multicast: %v", err)
	}
	if _, err := NewFloatingIPSelector(nil, FloatingIPConfig{
		Addresses:     []string{"127.0.0.1"},
		AllowLoopback: true,
	}); err != nil {
		t.Fatalf("config address and allow loopback: %v", err)
	}

	if err := sel.MarkHealthy("not-an-ip"); err == nil {
		t.Fatal("expected invalid MarkHealthy address to error")
	}
	if err := sel.MarkHealthy("192.0.2.99"); !errors.Is(err, ErrFloatingIPNotFound) {
		t.Fatalf("expected ErrFloatingIPNotFound for unknown MarkHealthy, got %v", err)
	}
	if err := sel.MarkUnhealthy("192.0.2.99", time.Now(), time.Minute); !errors.Is(err, ErrFloatingIPNotFound) {
		t.Fatalf("expected ErrFloatingIPNotFound for unknown MarkUnhealthy, got %v", err)
	}
}

func TestFloatingIPSelectorSpreadStickinessAndSnapshot(t *testing.T) {
	pool := []string{
		"192.0.2.10",
		"192.0.2.11",
		"198.51.100.10",
		"203.0.113.20",
	}
	sel, err := NewFloatingIPSelector(pool)
	if err != nil {
		t.Fatalf("NewFloatingIPSelector: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)
	counts := map[string]int{}
	const volumes = 4000
	for i := 0; i < volumes; i++ {
		volumeID := "vol-" + strconvItoa(i)
		ip, err := sel.SelectAt(now, volumeID)
		if err != nil {
			t.Fatalf("SelectAt: %v", err)
		}
		counts[ip]++
		again, err := sel.SelectAt(now, volumeID)
		if err != nil || again != ip {
			t.Fatalf("selection was not sticky: %q vs %q, err=%v", ip, again, err)
		}
	}
	for _, ip := range pool {
		if counts[ip] < 750 || counts[ip] > 1250 {
			t.Fatalf("uneven hash spread for %s: counts=%v", ip, counts)
		}
	}

	primary, err := sel.SelectAt(now, "vol-sticky")
	if err != nil {
		t.Fatalf("SelectAt: %v", err)
	}
	if err := sel.MarkUnhealthy(primary, now, 50*time.Millisecond); err != nil {
		t.Fatalf("MarkUnhealthy: %v", err)
	}
	snap := sel.Snapshot(now)
	if snap.Total != 4 || snap.Active != 3 || snap.Healthy != 3 || snap.Unhealthy != 1 {
		t.Fatalf("unexpected snapshot counts: %+v", snap)
	}
	if active, healthy, unhealthy := sel.Counts(now); active != 3 || healthy != 3 || unhealthy != 1 {
		t.Fatalf("Counts = %d,%d,%d", active, healthy, unhealthy)
	}

	// A recorded existing mount keeps its address even while unhealthy.
	if err := sel.RecordSelection("vol-sticky", "", primary); err != nil {
		t.Fatalf("RecordSelection: %v", err)
	}
	sticky, err := sel.SelectAt(now, "vol-sticky")
	if err != nil || sticky != primary {
		t.Fatalf("existing mount selection changed after health change: got %q want %q err=%v", sticky, primary, err)
	}
	// A new volume avoids the unhealthy address.
	fresh, err := sel.SelectAt(now, "vol-new-after-health")
	if err != nil {
		t.Fatalf("SelectAt new volume after unhealthy: %v", err)
	}
	if fresh == primary {
		t.Fatalf("new volume selected unhealthy address %s", fresh)
	}
	fresh2, err := sel.SelectAt(now, "vol-new-after-health")
	if err != nil || fresh2 != fresh {
		t.Fatalf("new selection was not sticky: %q vs %q, err=%v", fresh, fresh2, err)
	}
	if !sel.AcceptsExistingMountSource(primary + ":/export") {
		t.Fatalf("existing mount source on configured IP %s was rejected", primary)
	}
	if sel.AcceptsExistingMountSource("203.0.113.250:/export") {
		t.Fatal("existing mount source outside the configured pool was accepted")
	}

	// Before cooldown expiry the IP remains unavailable for new volumes; at
	// expiry recovered addresses are eligible again.
	all := sel.Addresses()
	for _, ip := range all {
		if err := sel.MarkUnhealthy(ip, now, time.Minute); err != nil {
			t.Fatalf("MarkUnhealthy(%s): %v", ip, err)
		}
	}
	if _, err := sel.SelectAt(now.Add(30*time.Second), "vol-all-unhealthy"); !errors.Is(err, ErrNoHealthyFloatingIP) {
		t.Fatalf("expected ErrNoHealthyFloatingIP, got %v", err)
	}
	if _, err := sel.Select("vol-all-unhealthy", now.Add(30*time.Second)); !errors.Is(err, ErrNoHealthyFloatingIP) {
		t.Fatalf("expected ErrNoHealthyFloatingIP via Select, got %v", err)
	}
	// A recorded existing mount still resolves to its configured address even
	// while every address is in cooldown.
	if got, err := sel.SelectAt(now.Add(2*time.Minute), "vol-sticky"); err != nil || got != primary {
		t.Fatalf("recorded selection after cooldown = %q err=%v, want %s", got, err, primary)
	}
	newRecovered, err := sel.SelectAt(now.Add(2*time.Minute), "vol-after-recovery")
	if err == nil && !sel.AcceptsExistingMountSource(newRecovered) {
		t.Fatalf("recovered selection %q is not a configured address", newRecovered)
	}
}

func TestFloatingIPSelectionPersistsAcrossRestart(t *testing.T) {
	pool := []string{"192.0.2.10", "192.0.2.11", "198.51.100.10"}
	path := filepath.Join(t.TempDir(), "selections.json")
	sel, err := NewFloatingIPSelector(pool, WithFloatingIPSelectionFile(path))
	if err != nil {
		t.Fatalf("NewFloatingIPSelector: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)
	chosen, err := sel.SelectAt(now, "vol-persist")
	if err != nil {
		t.Fatalf("SelectAt: %v", err)
	}
	// Simulate a restart with every other address unhealthy and a different
	// healthy set; the recorded choice must survive.
	restarted, err := NewFloatingIPSelector(pool, WithFloatingIPSelectionFile(path))
	if err != nil {
		t.Fatalf("restart selector: %v", err)
	}
	for _, ip := range pool {
		if ip != chosen {
			if err := restarted.MarkUnhealthy(ip, now, time.Hour); err != nil {
				t.Fatalf("MarkUnhealthy: %v", err)
			}
		}
	}
	if err := restarted.MarkUnhealthy(chosen, now, time.Hour); err != nil {
		t.Fatalf("MarkUnhealthy chosen: %v", err)
	}
	got, err := restarted.SelectAt(now, "vol-persist")
	if err != nil || got != chosen {
		t.Fatalf("restarted selection = %q err=%v, want recorded %q", got, err, chosen)
	}
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestWorkloadProfilesAndNConnect(t *testing.T) {
	nowProfiles := map[WorkloadProfile]map[string]string{
		WorkloadProfileDefault: {
			"nconnect": "4", "hard": "", "timeo": "600", "retrans": "2", "noatime": "",
		},
		WorkloadProfileTrainingRead: {
			"nconnect": "8", "rsize": "1048576", "wsize": "1048576", "ac": "",
			"actimeo": "60", "noatime": "", "hard": "",
		},
		WorkloadProfileCheckpointWrite: {
			"nconnect": "8", "rsize": "1048576", "wsize": "1048576", "noatime": "",
			"hard": "", "timeo": "600", "retrans": "2",
		},
		WorkloadProfileSmallFile: {
			"nconnect": "4", "lookupcache": "all", "ac": "", "actimeo": "30",
			"noatime": "", "nodiratime": "", "hard": "",
		},
	}
	for profile, required := range nowProfiles {
		t.Run(string(profile), func(t *testing.T) {
			got, err := BuildNFSMountOptions(profile)
			if err != nil {
				t.Fatalf("BuildNFSMountOptions(%s): %v", profile, err)
			}
			if !sort.StringsAreSorted(got) {
				t.Fatalf("options not sorted: %v", got)
			}
			seen := map[string]bool{}
			for _, option := range got {
				if seen[option] {
					t.Fatalf("duplicate option %q in %v", option, got)
				}
				seen[option] = true
			}
			gotMap := optionMap(got)
			for key, want := range required {
				value, ok := gotMap[key]
				if !ok {
					t.Fatalf("profile %s missing option %q: %v", profile, key, got)
				}
				if value != want {
					t.Fatalf("profile %s option %q = %q, want %q", profile, key, value, want)
				}
			}
			if _, ok := gotMap["nodev"]; !ok {
				t.Fatalf("profile %s missing nodev: %v", profile, got)
			}
			if _, ok := gotMap["nosuid"]; !ok {
				t.Fatalf("profile %s missing nosuid: %v", profile, got)
			}
		})
	}

	if _, err := BuildNFSMountOptions("unknown-profile"); err == nil {
		t.Fatal("expected unknown profile to fail")
	}

	// Default nconnect when unset and explicit valid overrides.
	got, err := BuildNFSMountOptions(WorkloadProfileDefault, 8)
	if err != nil || optionMap(got)["nconnect"] != "8" {
		t.Fatalf("nconnect override 8 failed: %v %v", got, err)
	}
	got, err = BuildNFSMountOptions("default", []string{"nconnect=16"})
	if err != nil || optionMap(got)["nconnect"] != "16" {
		t.Fatalf("nconnect override 16 failed: %v %v", got, err)
	}
	got, err = BuildNFSMountOptions("default", NFSMountOptionsConfig{NConnect: 1})
	if err != nil || optionMap(got)["nconnect"] != "1" {
		t.Fatalf("nconnect override 1 failed: %v %v", got, err)
	}
	for _, n := range []int{-1, 17, 100} {
		if _, err := BuildNFSMountOptions(WorkloadProfileDefault, n); err == nil {
			t.Fatalf("expected nconnect=%d to be rejected", n)
		}
	}
	for _, raw := range []string{"nconnect=0", "nconnect=17", "nconnect=-1", "nconnect=03", "nconnect=abc", "nconnect"} {
		if _, err := BuildNFSMountOptions(WorkloadProfileDefault, []string{raw}); err == nil {
			t.Fatalf("expected %q to be rejected", raw)
		}
	}

	// NFSv3 policy: omit by default, reject when requested.
	got, err = BuildNFSMountOptions(NFSMountOptionsConfig{Profile: WorkloadProfileDefault, NFSVersion: "3"})
	if err != nil {
		t.Fatalf("NFSv3 omit: %v", err)
	}
	if _, ok := optionMap(got)["nconnect"]; ok {
		t.Fatalf("NFSv3 should omit nconnect: %v", got)
	}
	if _, err := BuildNFSMountOptions(NFSMountOptionsConfig{
		Profile:               WorkloadProfileDefault,
		NFSVersion:            "3",
		NConnect:              4,
		RejectNConnectOnNFSv3: true,
	}); err == nil {
		t.Fatal("expected NFSv3 explicit nconnect rejection")
	}
	if _, err := BuildNFSMountOptions(NFSMountOptionsConfig{
		Profile:             WorkloadProfileDefault,
		NFSVersion:          "3",
		NFSv3NConnectPolicy: NFSv3NConnectReject,
	}); err == nil {
		t.Fatal("expected NFSv3 reject policy to fail")
	}
}

func TestBuildNFSMountOptionsSanitizationSecurityAndDeterminism(t *testing.T) {
	securityOverrides := []string{
		"sec=none", "sec=krb5", "SEC=sys", "security=none",
		"nosuid", "nodev", "suid", "dev", "ro", "rw",
		"soft", "background", "addr=192.0.2.50", "credentials=/tmp/x",
	}
	for _, raw := range securityOverrides {
		if _, err := BuildNFSMountOptions(WorkloadProfileDefault, []string{raw}); err == nil {
			t.Fatalf("expected security override %q to be rejected", raw)
		}
	}

	injections := []string{
		"noatime;rm -rf /",
		"rsize=1048576,wsize=1048576",
		"uid=$(id)",
		"noatime\n",
		"noatime\x00",
		"noatime && true",
		"lookupcache=all|none",
		"actimeo=30`id`",
		"foo bar",
		"rfsize=1",
		"-o",
		"rsize=1=2",
	}
	for _, raw := range injections {
		if _, err := BuildNFSMountOptions(WorkloadProfileDefault, []string{raw}); err == nil {
			t.Fatalf("expected injection %q to be rejected", raw)
		}
	}

	// Identical duplicate override is accepted and deduplicated.
	got, err := BuildNFSMountOptions(WorkloadProfileTrainingRead, []string{
		"noatime", "noatime", "rsize=262144", "rsize=262144",
	})
	if err != nil {
		t.Fatalf("valid overrides rejected: %v", err)
	}
	if !sort.StringsAreSorted(got) {
		t.Fatalf("options not sorted: %v", got)
	}
	seen := map[string]bool{}
	for _, option := range got {
		if seen[option] {
			t.Fatalf("duplicate output option %q: %v", option, got)
		}
		seen[option] = true
	}
	gotMap := optionMap(got)
	if gotMap["rsize"] != "262144" {
		t.Fatalf("override rsize not applied: %v", got)
	}
	if gotMap["wsize"] != "1048576" {
		t.Fatalf("wsize unexpectedly changed: %v", got)
	}

	if _, err := BuildNFSMountOptions(WorkloadProfileTrainingRead, []string{"rsize=1", "rsize=2"}); err == nil {
		t.Fatal("expected conflicting duplicate overrides to fail")
	}

	ro, err := BuildNFSMountOptions(NFSMountOptionsConfig{Profile: WorkloadProfileDefault, ReadOnly: true})
	if err != nil {
		t.Fatalf("read-only options: %v", err)
	}
	roMap := optionMap(ro)
	if _, ok := roMap["ro"]; !ok {
		t.Fatalf("read-only options missing ro: %v", ro)
	}
	if _, ok := roMap["rw"]; ok {
		t.Fatalf("read-only options unexpectedly include rw: %v", ro)
	}

	// Output must be deterministic across repeated builds.
	a, err := BuildNFSMountOptions(WorkloadProfileSmallFile, []string{"actimeo=10"})
	if err != nil {
		t.Fatalf("build a: %v", err)
	}
	b, err := BuildNFSMountOptions(WorkloadProfileSmallFile, []string{"actimeo=10"})
	if err != nil {
		t.Fatalf("build b: %v", err)
	}
	if strings.Join(a, ",") != strings.Join(b, ",") {
		t.Fatalf("non-deterministic options: %v vs %v", a, b)
	}
}

func TestStageMountManagerIdempotencyRefcountsAndRollback(t *testing.T) {
	mgr := NewStageMountManager()
	ctx := context.Background()
	var mounts atomic.Int32
	mountFn := func(context.Context) error {
		mounts.Add(1)
		return nil
	}

	if err := mgr.Stage(ctx, "vol-a", "/stage/a", mountFn); err != nil {
		t.Fatalf("first stage: %v", err)
	}
	if err := mgr.Stage(ctx, "vol-a", "/stage/a", mountFn); err != nil {
		t.Fatalf("second stage: %v", err)
	}
	if mounts.Load() != 1 {
		t.Fatalf("expected one mount call, got %d", mounts.Load())
	}
	if !mgr.IsStaged("vol-a", "/stage/a") {
		t.Fatal("expected staged state")
	}
	if mgr.PublishCount("vol-a", "/stage/a") != 0 {
		t.Fatal("expected zero initial publish count")
	}

	if err := mgr.BindPublish("vol-a", "/stage/a", "/publish/p1"); err != nil {
		t.Fatalf("bind p1: %v", err)
	}
	// A CSI publish retry for the same target is idempotent and must not leak
	// an extra reference.
	if err := mgr.BindPublish("vol-a", "/stage/a", "/publish/p1"); err != nil {
		t.Fatalf("bind p1 again: %v", err)
	}
	if err := mgr.BindPublish("vol-a", "/stage/a", "/publish/p2"); err != nil {
		t.Fatalf("bind p2: %v", err)
	}
	if got := mgr.PublishCount("vol-a", "/stage/a"); got != 2 {
		t.Fatalf("publish count = %d, want 2 unique targets", got)
	}
	if err := mgr.BindPublish("vol-a", "/stage/missing", "/publish/p1"); !errors.Is(err, ErrStageNotMounted) {
		t.Fatalf("expected ErrStageNotMounted, got %v", err)
	}

	var unmounts atomic.Int32
	unmountFn := func(context.Context) error {
		unmounts.Add(1)
		return nil
	}
	if err := mgr.Unstage(ctx, "vol-a", "/stage/a", unmountFn); !errors.Is(err, ErrStageBusy) {
		t.Fatalf("expected ErrStageBusy while publishes active, got %v", err)
	}
	if unmounts.Load() != 0 {
		t.Fatal("unmount called while busy")
	}

	// A single unpublish after a repeated publish must release the target.
	if err := mgr.UnbindPublish("vol-a", "/stage/a", "/publish/p1"); err != nil {
		t.Fatalf("unbind p1: %v", err)
	}
	if err := mgr.UnbindPublish("vol-a", "/stage/a", "/publish/p1"); err != nil {
		t.Fatalf("unbind p1 again: %v", err)
	}
	if got := mgr.PublishCount("vol-a", "/stage/a"); got != 1 {
		t.Fatalf("publish count after single p1 unpublish = %d, want 1", got)
	}
	if err := mgr.Unstage(ctx, "vol-a", "/stage/a", unmountFn); !errors.Is(err, ErrStageBusy) {
		t.Fatalf("expected ErrStageBusy with p2 active, got %v", err)
	}
	if err := mgr.UnbindPublish("vol-a", "/stage/a", "/publish/p2"); err != nil {
		t.Fatalf("unbind p2: %v", err)
	}
	if err := mgr.Unstage(ctx, "vol-a", "/stage/a", unmountFn); err != nil {
		t.Fatalf("unstage at zero refs: %v", err)
	}
	if unmounts.Load() != 1 {
		t.Fatalf("expected one unmount call, got %d", unmounts.Load())
	}
	if mgr.IsStaged("vol-a", "/stage/a") {
		t.Fatal("expected unstaged state")
	}
	if err := mgr.Unstage(ctx, "vol-a", "/stage/a", unmountFn); err != nil {
		t.Fatalf("idempotent unstage: %v", err)
	}
	if unmounts.Load() != 1 {
		t.Fatalf("unstage not idempotent, unmount call count %d", unmounts.Load())
	}

	// Failed mount must roll back cleanly and allow a retry.
	boom := errors.New("mount failed")
	attempts := 0
	failingMount := func(context.Context) error {
		attempts++
		if attempts == 1 {
			return boom
		}
		return nil
	}
	if err := mgr.Stage(ctx, "vol-b", "/stage/b", failingMount); !errors.Is(err, boom) {
		t.Fatalf("expected mount failure, got %v", err)
	}
	if mgr.IsStaged("vol-b", "/stage/b") {
		t.Fatal("failed mount left staged state behind")
	}
	if err := mgr.Stage(ctx, "vol-b", "/stage/b", failingMount); err != nil {
		t.Fatalf("retry stage should succeed: %v", err)
	}
	if attempts != 2 || !mgr.IsStaged("vol-b", "/stage/b") {
		t.Fatalf("unexpected retry state attempts=%d staged=%v", attempts, mgr.IsStaged("vol-b", "/stage/b"))
	}

	// Forced unstage permits teardown while publishes are active.
	if err := mgr.BindPublish("vol-b", "/stage/b", "/publish/b"); err != nil {
		t.Fatalf("bind b: %v", err)
	}
	if err := mgr.Unstage(ctx, "vol-b", "/stage/b", unmountFn, true); err != nil {
		t.Fatalf("forced unstage: %v", err)
	}
	if mgr.IsStaged("vol-b", "/stage/b") {
		t.Fatal("forced unstage did not remove state")
	}
	if mgr.PublishCount("vol-b", "/stage/b") != 0 {
		t.Fatal("forced unstage did not clear publish refs")
	}
}

func TestStageMountManagerConcurrentShareAndStress(t *testing.T) {
	mgr := NewStageMountManager()
	ctx := context.Background()
	var mountCalls atomic.Int32
	started := make(chan struct{})
	releaseMount := make(chan struct{})
	mountFn := func(context.Context) error {
		if mountCalls.Add(1) == 1 {
			close(started)
		}
		<-releaseMount
		return nil
	}

	const goroutines = 24
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := mgr.Stage(ctx, "vol-shared", "/stage/shared", mountFn); err != nil {
				errs <- err
			}
		}()
	}
	<-started
	time.Sleep(10 * time.Millisecond)
	close(releaseMount)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent stage error: %v", err)
	}
	if mountCalls.Load() != 1 {
		t.Fatalf("mountFn called %d times, want 1", mountCalls.Load())
	}

	var bindWG sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		i := i
		bindWG.Add(1)
		go func() {
			defer bindWG.Done()
			target := "/publish/" + strconvItoa(i)
			if err := mgr.Stage(ctx, "vol-shared", "/stage/shared", func(context.Context) error {
				return errors.New("unexpected remount")
			}); err != nil {
				t.Errorf("stage shared: %v", err)
				return
			}
			if err := mgr.BindPublish("vol-shared", "/stage/shared", target); err != nil {
				t.Errorf("bind: %v", err)
			}
			if err := mgr.UnbindPublish("vol-shared", "/stage/shared", target); err != nil {
				t.Errorf("unbind: %v", err)
			}
		}()
	}
	bindWG.Wait()
	if got := mgr.PublishCount("vol-shared", "/stage/shared"); got != 0 {
		t.Fatalf("final publish count = %d, want 0", got)
	}
	var unmountCalls atomic.Int32
	if err := mgr.Unstage(ctx, "vol-shared", "/stage/shared", func(context.Context) error {
		unmountCalls.Add(1)
		return nil
	}); err != nil {
		t.Fatalf("unstage shared: %v", err)
	}
	if unmountCalls.Load() != 1 {
		t.Fatalf("unmountFn called %d times, want 1", unmountCalls.Load())
	}

	// Concurrent stage/unstage across many independent keys exercises locking
	// and entry cleanup under -race.
	var stress sync.WaitGroup
	for i := 0; i < 20; i++ {
		i := i
		stress.Add(2)
		vol := "vol-stress-" + strconvItoa(i)
		stage := "/stage/stress-" + strconvItoa(i)
		go func() {
			defer stress.Done()
			for j := 0; j < 10; j++ {
				if err := mgr.Stage(ctx, vol, stage, func(context.Context) error { return nil }); err != nil {
					t.Errorf("stress stage: %v", err)
				}
			}
		}()
		go func() {
			defer stress.Done()
			for j := 0; j < 10; j++ {
				if err := mgr.Unstage(ctx, vol, stage, func(context.Context) error { return nil }, true); err != nil {
					t.Errorf("stress unstage: %v", err)
				}
			}
		}()
	}
	stress.Wait()
}

func TestStageMountManagerConcurrentMountFailure(t *testing.T) {
	mgr := NewStageMountManager()
	ctx := context.Background()
	boom := errors.New("boom")
	var calls atomic.Int32
	start := make(chan struct{})
	mountFn := func(context.Context) error {
		calls.Add(1)
		<-start
		return boom
	}
	const goroutines = 12
	var wg sync.WaitGroup
	results := make(chan error, goroutines)
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- mgr.Stage(ctx, "vol-fail", "/stage/fail", mountFn)
		}()
	}
	time.Sleep(10 * time.Millisecond)
	close(start)
	wg.Wait()
	close(results)
	for err := range results {
		if !errors.Is(err, boom) {
			t.Fatalf("expected boom for waiting callers, got %v", err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("mountFn called %d times, want 1", calls.Load())
	}
	if mgr.IsStaged("vol-fail", "/stage/fail") {
		t.Fatal("state remained after failed concurrent stage")
	}
}

func TestNodePublishLimiterConcurrencyCap(t *testing.T) {
	if got := NewNodePublishLimiter().MaxConcurrent(); got != DefaultNodePublishMaxConcurrent {
		t.Fatalf("default MaxConcurrent = %d, want %d", got, DefaultNodePublishMaxConcurrent)
	}
	if got := NewNodePublishLimiter(NodePublishLimiterConfig{MaxConcurrent: 3}).MaxConcurrent(); got != 3 {
		t.Fatalf("config MaxConcurrent = %d, want 3", got)
	}

	limiter := NewNodePublishLimiter(4)
	ctx := context.Background()
	var active, maxActive atomic.Int64
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := limiter.Acquire(ctx, "vol-"+strconvItoa(i))
			if err != nil {
				errs <- err
				return
			}
			defer release()
			cur := active.Add(1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			active.Add(-1)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("acquire error: %v", err)
	}
	if maxActive.Load() > 4 {
		t.Fatalf("concurrency cap exceeded: %d", maxActive.Load())
	}
	if maxActive.Load() < 2 {
		t.Fatalf("expected parallel operations, maxActive=%d", maxActive.Load())
	}
	stats := limiter.Stats()
	if stats.Active != 0 || stats.MaxConcurrent != 4 || stats.Queued != 0 {
		t.Fatalf("unexpected final stats: %+v", stats)
	}
}

func TestNodePublishLimiterPerVolumeSerialization(t *testing.T) {
	limiter := NewNodePublishLimiter(8)
	ctx := context.Background()
	var inside, maxInside atomic.Int64
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			release, err := limiter.Acquire(ctx, "same-volume")
			if err != nil {
				t.Errorf("acquire: %v", err)
				return
			}
			defer release()
			cur := inside.Add(1)
			for {
				prev := maxInside.Load()
				if cur <= prev || maxInside.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
			inside.Add(-1)
		}()
	}
	close(start)
	wg.Wait()
	if maxInside.Load() != 1 {
		t.Fatalf("same-volume operations overlapped: maxInside=%d", maxInside.Load())
	}
	if limiter.Active() != 0 || limiter.Queued() != 0 {
		t.Fatalf("limiter did not drain: %+v", limiter.Stats())
	}
}

func TestNodePublishLimiterContextCancellationAndStats(t *testing.T) {
	limiter := NewNodePublishLimiter(1)
	ctx := context.Background()
	releaseA, err := limiter.Acquire(ctx, "vol-a")
	if err != nil {
		t.Fatalf("acquire a: %v", err)
	}
	if limiter.Active() != 1 {
		t.Fatalf("active=%d, want 1", limiter.Active())
	}

	waitCtx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancel()
	if _, err := limiter.Acquire(waitCtx, "vol-b"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded waiting for slot, got %v", err)
	}
	if limiter.Stats().Active != 1 {
		t.Fatalf("active changed after canceled acquire: %+v", limiter.Stats())
	}
	// The canceled waiter must not leak a volume gate.
	if got := limiter.Stats().Volumes; got != 1 {
		t.Fatalf("volumes=%d after canceled waiter, want 1", got)
	}

	// Observe queued accounting while a waiter is blocked on the global slot.
	queuedCtx, cancelQueued := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		_, err := limiter.Acquire(queuedCtx, "vol-c")
		done <- err
	}()
	deadline := time.Now().Add(time.Second)
	for limiter.Queued() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if limiter.Queued() == 0 {
		t.Fatal("expected queued waiter to be visible in stats")
	}
	cancelQueued()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled queued acquire, got %v", err)
	}
	for limiter.Queued() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if limiter.Queued() != 0 {
		t.Fatalf("queued leaked after cancellation: %+v", limiter.Stats())
	}

	releaseA()
	releaseA() // idempotent release
	if limiter.Active() != 0 {
		t.Fatalf("active=%d after release", limiter.Active())
	}

	// Same-volume waiter must honor context cancellation while the lock is held.
	releaseSame, err := limiter.Acquire(ctx, "vol-same")
	if err != nil {
		t.Fatalf("acquire same: %v", err)
	}
	sameCtx, cancelSame := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancelSame()
	if _, err := limiter.Acquire(sameCtx, "vol-same"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded waiting for volume lock, got %v", err)
	}
	releaseSame()

	// Pre-canceled contexts fail without consuming slots.
	preCanceled, cancelPre := context.WithCancel(ctx)
	cancelPre()
	if _, err := limiter.Acquire(preCanceled, "vol-never"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if limiter.Active() != 0 || limiter.Queued() != 0 {
		t.Fatalf("unexpected state after pre-cancel: %+v", limiter.Stats())
	}
}

func TestNodePublishLimiterStress(t *testing.T) {
	limiter := NewNodePublishLimiter(5)
	ctx := context.Background()
	var wg sync.WaitGroup
	var active, maxActive atomic.Int64
	for i := 0; i < 40; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			volume := "vol-" + strconvItoa(i%6)
			for j := 0; j < 5; j++ {
				err := limiter.Do(ctx, volume, func() error {
					cur := active.Add(1)
					for {
						prev := maxActive.Load()
						if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
							break
						}
					}
					time.Sleep(2 * time.Millisecond)
					active.Add(-1)
					return nil
				})
				if err != nil {
					t.Errorf("Do: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if maxActive.Load() > 5 {
		t.Fatalf("stress exceeded cap: %d", maxActive.Load())
	}
	if limiter.Active() != 0 || limiter.Queued() != 0 {
		t.Fatalf("stress limiter did not drain: %+v", limiter.Stats())
	}
}

type fakeUnmountExecutor struct {
	mu        sync.Mutex
	mounted   bool
	normal    func(context.Context, string) error
	force     func(context.Context, string) error
	lazy      func(context.Context, string) error
	isMounted func(context.Context, string) (bool, error)

	normalCalls int
	forceCalls  int
	lazyCalls   int
}

func (f *fakeUnmountExecutor) UnmountNormal(ctx context.Context, target string) error {
	f.mu.Lock()
	f.normalCalls++
	fn := f.normal
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, target)
	}
	f.mu.Lock()
	f.mounted = false
	f.mu.Unlock()
	return nil
}

func (f *fakeUnmountExecutor) UnmountForce(ctx context.Context, target string) error {
	f.mu.Lock()
	f.forceCalls++
	fn := f.force
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, target)
	}
	f.mu.Lock()
	f.mounted = false
	f.mu.Unlock()
	return nil
}

func (f *fakeUnmountExecutor) UnmountLazy(ctx context.Context, target string) error {
	f.mu.Lock()
	f.lazyCalls++
	fn := f.lazy
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, target)
	}
	f.mu.Lock()
	f.mounted = false
	f.mu.Unlock()
	return nil
}

func (f *fakeUnmountExecutor) IsMounted(ctx context.Context, target string) (bool, error) {
	f.mu.Lock()
	fn := f.isMounted
	mounted := f.mounted
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, target)
	}
	return mounted, nil
}

func (f *fakeUnmountExecutor) setMounted(v bool) {
	f.mu.Lock()
	f.mounted = v
	f.mu.Unlock()
}

func (f *fakeUnmountExecutor) calls() (normal, force, lazy int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.normalCalls, f.forceCalls, f.lazyCalls
}

func TestUnmountLadderEscalation(t *testing.T) {
	ctx := context.Background()
	target := "/var/lib/kubelet/pods/p/mounts/vol"

	t.Run("normal success", func(t *testing.T) {
		exec := &fakeUnmountExecutor{mounted: true}
		ladder := NewUnmountLadder(exec)
		res, err := ladder.Unmount(ctx, target)
		if err != nil {
			t.Fatalf("unmount: %v", err)
		}
		if res.Stage != UnmountStageNormal || res.LazyDetached {
			t.Fatalf("unexpected result: %+v", res)
		}
		normal, force, lazy := exec.calls()
		if normal != 1 || force != 0 || lazy != 0 {
			t.Fatalf("calls normal=%d force=%d lazy=%d", normal, force, lazy)
		}
		stats := ladder.Stats()
		if stats.Normal != 1 || stats.Force != 0 || stats.Lazy != 0 || stats.Failed != 0 {
			t.Fatalf("unexpected stats: %+v", stats)
		}
	})

	t.Run("normal timeout force success", func(t *testing.T) {
		exec := &fakeUnmountExecutor{
			mounted: true,
			normal: func(inner context.Context, _ string) error {
				<-inner.Done()
				return inner.Err()
			},
		}
		ladder := NewUnmountLadder(UnmountLadderConfig{
			Executor:      exec,
			NormalTimeout: 20 * time.Millisecond,
			ForceTimeout:  100 * time.Millisecond,
		})
		res, err := ladder.Unmount(ctx, target)
		if err != nil {
			t.Fatalf("unmount: %v", err)
		}
		if res.Stage != UnmountStageForce {
			t.Fatalf("stage=%q, want force", res.Stage)
		}
		normal, force, lazy := exec.calls()
		if normal != 1 || force != 1 || lazy != 0 {
			t.Fatalf("calls normal=%d force=%d lazy=%d", normal, force, lazy)
		}
		stats := ladder.Counters()
		if stats.Force != 1 || stats.Normal != 0 || stats.Failed != 0 {
			t.Fatalf("unexpected stats: %+v", stats)
		}
	})

	forceFailureExecutor := func() *fakeUnmountExecutor {
		fail := errors.New("nfs server unreachable")
		return &fakeUnmountExecutor{
			mounted: true,
			normal:  func(context.Context, string) error { return fail },
			force:   func(context.Context, string) error { return fail },
		}
	}

	t.Run("normal and force fail lazy allowed", func(t *testing.T) {
		exec := forceFailureExecutor()
		ladder := NewUnmountLadder(exec, WithAllowLazyFallback(true),
			WithUnmountTimeouts(time.Second, time.Second, time.Second))
		res, err := ladder.Unmount(ctx, target)
		if err != nil {
			t.Fatalf("unmount: %v", err)
		}
		if res.Stage != UnmountStageLazy || !res.LazyDetached {
			t.Fatalf("unexpected result: %+v", res)
		}
		normal, force, lazy := exec.calls()
		if normal != 1 || force != 1 || lazy != 1 {
			t.Fatalf("calls normal=%d force=%d lazy=%d", normal, force, lazy)
		}
		stats := ladder.Stats()
		if stats.Lazy != 1 || stats.Failed != 0 {
			t.Fatalf("unexpected stats: %+v", stats)
		}
	})

	t.Run("force fail lazy disallowed", func(t *testing.T) {
		exec := forceFailureExecutor()
		ladder := NewUnmountLadder(UnmountLadderConfig{
			Executor:          exec,
			NormalTimeout:     time.Second,
			ForceTimeout:      time.Second,
			AllowLazyFallback: false,
		})
		res, err := ladder.Unmount(ctx, target)
		if !errors.Is(err, ErrUnmountFailed) {
			t.Fatalf("expected ErrUnmountFailed, got %v", err)
		}
		if res.LazyDetached || res.Stage != UnmountStageFailed {
			t.Fatalf("unexpected result: %+v", res)
		}
		normal, force, lazy := exec.calls()
		if normal != 1 || force != 1 || lazy != 0 {
			t.Fatalf("lazy must not be called: normal=%d force=%d lazy=%d", normal, force, lazy)
		}
		stats := ladder.Stats()
		if stats.Failed != 1 || stats.Lazy != 0 {
			t.Fatalf("unexpected stats: %+v", stats)
		}
	})

	t.Run("lazy failure is reported", func(t *testing.T) {
		exec := forceFailureExecutor()
		exec.lazy = func(context.Context, string) error { return errors.New("lazy failed") }
		ladder := NewUnmountLadder(exec, true)
		if _, err := ladder.Unmount(ctx, target); !errors.Is(err, ErrUnmountFailed) {
			t.Fatalf("expected ErrUnmountFailed, got %v", err)
		}
		_, _, lazy := exec.calls()
		if lazy != 1 {
			t.Fatalf("lazy calls=%d, want 1", lazy)
		}
		if ladder.Stats().Failed != 1 {
			t.Fatalf("unexpected stats: %+v", ladder.Stats())
		}
	})

	t.Run("target path validation", func(t *testing.T) {
		for _, bad := range []string{
			"/", "", "relative/path", "/a/../b", "/a/./b", "/a//b",
			"/trailing/", "/bad\x00path", "/bad\npath", " /space",
		} {
			exec := &fakeUnmountExecutor{mounted: true}
			ladder := NewUnmountLadder(exec)
			if _, err := ladder.Unmount(ctx, bad); !errors.Is(err, ErrInvalidUnmountTarget) {
				t.Fatalf("target %q: expected ErrInvalidUnmountTarget, got %v", bad, err)
			}
			normal, force, lazy := exec.calls()
			if normal+force+lazy != 0 {
				t.Fatalf("target %q: executor called for invalid path", bad)
			}
		}
	})
}

func TestUnmountLadderConcurrentStats(t *testing.T) {
	exec := &fakeUnmountExecutor{}
	ladder := NewUnmountLadder(exec, WithUnmountTimeouts(time.Second, time.Second, time.Second))
	const goroutines = 64
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			target := "/var/lib/kubelet/pods/p" + strconvItoa(i) + "/mounts/vol"
			res, err := ladder.Unmount(context.Background(), target)
			if err != nil {
				t.Errorf("unmount: %v", err)
				return
			}
			if res.Stage != UnmountStageNormal {
				t.Errorf("stage=%q, want normal", res.Stage)
			}
		}()
	}
	wg.Wait()
	stats := ladder.Stats()
	if stats.Normal != goroutines || stats.Force != 0 || stats.Lazy != 0 || stats.Failed != 0 {
		t.Fatalf("unexpected concurrent stats: %+v", stats)
	}
}

type fakeMountInspector struct {
	mu      sync.Mutex
	records map[string]mountRecord
	lookups int
}

func newFakeMountInspector() *fakeMountInspector {
	return &fakeMountInspector{records: map[string]mountRecord{}}
}

func (f *fakeMountInspector) Lookup(context.Context, string) (mountRecord, bool, error) {
	return mountRecord{}, false, nil
}

func (f *fakeMountInspector) lookup(_ context.Context, target string) (mountRecord, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups++
	record, ok := f.records[target]
	return record, ok, nil
}

func (f *fakeMountInspector) set(target string, record mountRecord) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records[target] = record
}

func (f *fakeMountInspector) remove(target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.records, target)
}

func (f *fakeMountInspector) get(target string) (mountRecord, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	record, ok := f.records[target]
	return record, ok
}

func (f *fakeMountInspector) lookupCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lookups
}

// strictMountInspector wraps fakeMountInspector with the Lookup method used by
// MountInspector while keeping a distinct type name for tests.
type strictMountInspector struct {
	*fakeMountInspector
}

func (f *strictMountInspector) Lookup(ctx context.Context, target string) (mountRecord, bool, error) {
	return f.fakeMountInspector.lookup(ctx, target)
}

func newStrictMountInspector() *strictMountInspector {
	return &strictMountInspector{fakeMountInspector: newFakeMountInspector()}
}

func TestFloatingIPSelectorRendezvousFailoverSpread(t *testing.T) {
	pool := []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"}
	sel, err := NewFloatingIPSelector(pool)
	if err != nil {
		t.Fatalf("NewFloatingIPSelector: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)
	const volumes = 1600
	original := make([]string, volumes)
	for i := 0; i < volumes; i++ {
		volumeID := "vol-" + strconvItoa(i)
		ip, err := sel.SelectAt(now, volumeID)
		if err != nil {
			t.Fatalf("SelectAt: %v", err)
		}
		original[i] = ip
		if i == 0 {
			if _, recorded := sel.SelectedIP(volumeID); recorded {
				t.Fatal("tentative rendezvous selection was incorrectly pinned as an existing mount")
			}
		}
	}
	failed := pool[0]
	if err := sel.MarkUnhealthy(failed, now, time.Minute); err != nil {
		t.Fatalf("MarkUnhealthy: %v", err)
	}
	displaced := map[string]int{}
	totalDisplaced := 0
	for i := 0; i < volumes; i++ {
		volumeID := "vol-" + strconvItoa(i)
		next, err := sel.SelectAt(now, volumeID)
		if err != nil {
			t.Fatalf("SelectAt after failover: %v", err)
		}
		again, err := sel.SelectAt(now, volumeID)
		if err != nil || again != next {
			t.Fatalf("failover selection not deterministic: %q vs %q err=%v", next, again, err)
		}
		if original[i] != failed {
			if next != original[i] {
				t.Fatalf("unaffected volume %s moved from %s to %s", volumeID, original[i], next)
			}
			continue
		}
		if next == failed {
			t.Fatalf("volume %s stayed on unhealthy %s", volumeID, failed)
		}
		displaced[next]++
		totalDisplaced++
	}
	if totalDisplaced == 0 {
		t.Fatal("expected displaced volumes for the failed IP")
	}
	for _, ip := range pool[1:] {
		if displaced[ip] < totalDisplaced/10 {
			t.Fatalf("failover concentrated on one survivor: displaced=%v total=%d", displaced, totalDisplaced)
		}
	}
}

func TestBuildNFSMountOptionsDriverControlledPolicy(t *testing.T) {
	rejected := []string{
		"proto=tcp", "proto=udp", "protocol=tcp", "protocol=udp",
		"nolock", "lock", "timeo=50", "retrans=1", "vers=3",
		"ac", "noac", "diratime", "cache=strict", "lookupcache=pos",
	}
	for _, raw := range rejected {
		if _, err := BuildNFSMountOptions(WorkloadProfileDefault, []string{raw}); err == nil {
			t.Fatalf("expected controlled override %q to be rejected", raw)
		}
	}
	conflicts := [][]string{
		{"ac", "noac"},
		{"atime", "noatime"},
		{"nodiratime", "diratime"},
		{"exec", "noexec"},
		{"sync", "async"},
	}
	for _, pair := range conflicts {
		if _, err := BuildNFSMountOptions(WorkloadProfileDefault, pair); err == nil {
			t.Fatalf("expected conflicting flag pair %v to be rejected", pair)
		}
	}
	// Conflict against a profile baseline is rejected rather than silently
	// emitting both opposite flags.
	if _, err := BuildNFSMountOptions(WorkloadProfileTrainingRead, []string{"noac"}); err == nil {
		t.Fatal("expected conflict with profile ac baseline to be rejected")
	}
	if _, err := BuildNFSMountOptions(WorkloadProfileDefault, []string{"hard=1"}); err == nil {
		t.Fatal("expected value on flag option to be rejected")
	}
	cfg := NFSMountOptionsConfig{Profile: WorkloadProfileDefault, Overrides: []string{"proto=udp"}}
	if _, err := BuildNFSMountOptions(cfg); err == nil {
		t.Fatal("expected config override proto=udp to be rejected")
	}

	v3, err := BuildNFSMountOptions(NFSMountOptionsConfig{Profile: WorkloadProfileDefault, NFSVersion: "3"})
	if err != nil {
		t.Fatalf("NFSv3 options: %v", err)
	}
	v3Map := optionMap(v3)
	if _, ok := v3Map["nolock"]; !ok {
		t.Fatalf("NFSv3 options must include driver-controlled nolock: %v", v3)
	}
	if _, ok := v3Map["nconnect"]; ok {
		t.Fatalf("NFSv3 options must omit nconnect: %v", v3)
	}
	v4, err := BuildNFSMountOptions(NFSMountOptionsConfig{Profile: WorkloadProfileDefault, NFSVersion: "4.1"})
	if err != nil {
		t.Fatalf("NFSv4 options: %v", err)
	}
	if _, ok := optionMap(v4)["nolock"]; ok {
		t.Fatalf("NFSv4 options must not include nolock: %v", v4)
	}
}

func TestBuildNFSMountOptionsConcurrentOverridesDoNotShareBacking(t *testing.T) {
	backing := make([]string, 1, 4)
	backing[0] = "actimeo=10"
	cfg := NFSMountOptionsConfig{Profile: WorkloadProfileDefault, Overrides: backing}

	const workers = 48
	const iterations = 25
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		i := i
		expected := strconvItoa(4096 + i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < iterations; j++ {
				opts, err := BuildNFSMountOptions(cfg, []string{"rsize=" + expected})
				if err != nil {
					errs <- err
					return
				}
				got := optionMap(opts)
				if got["rsize"] != expected {
					errs <- errors.New("concurrent build observed another caller's rsize override")
					return
				}
				if got["actimeo"] != "10" {
					errs <- errors.New("concurrent build lost the original actimeo override")
					return
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent build: %v", err)
	}
	if len(backing) != 1 || backing[0] != "actimeo=10" {
		t.Fatalf("caller backing slice was modified: %v", backing)
	}
	full := backing[:cap(backing)]
	for i := 1; i < len(full); i++ {
		if full[i] != "" {
			t.Fatalf("caller backing array slot %d was overwritten: %v", i, full)
		}
	}
}

func TestStageMountManagerPathOwnershipAndReconciliation(t *testing.T) {
	ctx := context.Background()
	inspector := newStrictMountInspector()
	sources := map[string]string{
		"vol-a": "q.example:/export/a",
		"vol-b": "q.example:/export/b",
	}
	mgr := NewStageMountManager(
		WithStageMountInspector(inspector),
		WithStageSourceResolver(func(volumeID string) (string, error) {
			source, ok := sources[volumeID]
			if !ok {
				return "", errors.New("unknown volume")
			}
			return source, nil
		}),
	)

	var mountCalls atomic.Int32
	mountA := func(context.Context) error {
		mountCalls.Add(1)
		inspector.set("/stage/a", mountRecord{MountID: "101", Root: "/", Source: sources["vol-a"], FSType: "nfs4"})
		return nil
	}
	if err := mgr.Stage(ctx, "vol-a", "/stage/a", mountA); err != nil {
		t.Fatalf("stage a: %v", err)
	}
	if err := mgr.Stage(ctx, "vol-a", "/stage/./a", mountA); err != nil {
		t.Fatalf("stage canonical alias: %v", err)
	}
	if mountCalls.Load() != 1 {
		t.Fatalf("mountFn called %d times, want 1", mountCalls.Load())
	}

	var otherCalls atomic.Int32
	err := mgr.Stage(ctx, "vol-b", "/stage//a", func(context.Context) error {
		otherCalls.Add(1)
		return nil
	})
	if !errors.Is(err, ErrStageOwnershipConflict) {
		t.Fatalf("expected ownership conflict for second volume on same path, got %v", err)
	}
	if otherCalls.Load() != 0 {
		t.Fatalf("second volume mount callback called %d times", otherCalls.Load())
	}

	// A helper that returns an error after committing the mount must not lose
	// track of the kernel mount or remount on retry.
	commitErr := errors.New("mount helper failed after commit")
	var mountBCalls atomic.Int32
	mountB := func(context.Context) error {
		mountBCalls.Add(1)
		inspector.set("/stage/b", mountRecord{MountID: "202", Root: "/", Source: sources["vol-b"], FSType: "nfs4"})
		return commitErr
	}
	if err := mgr.Stage(ctx, "vol-b", "/stage/b", mountB); err != nil {
		t.Fatalf("stage b should reconcile committed mount: %v", err)
	}
	if !mgr.IsStaged("vol-b", "/stage/b") {
		t.Fatal("committed mount was not marked staged")
	}
	if err := mgr.Stage(ctx, "vol-b", "/stage/b", mountB); err != nil {
		t.Fatalf("retry stage b: %v", err)
	}
	if mountBCalls.Load() != 1 {
		t.Fatalf("mountB called %d times, want 1", mountBCalls.Load())
	}

	if err := mgr.Stage(ctx, "vol-a", "/stage/missing", func(context.Context) error { return nil }); !errors.Is(err, ErrStageUnverified) {
		t.Fatalf("expected unverified mount to be rejected, got %v", err)
	}

	var unmountCalls atomic.Int32
	if err := mgr.Unstage(ctx, "vol-b", "/stage/b", func(context.Context) error {
		unmountCalls.Add(1)
		inspector.remove("/stage/b")
		return nil
	}); err != nil {
		t.Fatalf("unstage b: %v", err)
	}
	if unmountCalls.Load() != 1 || mgr.IsStaged("vol-b", "/stage/b") {
		t.Fatalf("unstage state wrong: calls=%d staged=%v", unmountCalls.Load(), mgr.IsStaged("vol-b", "/stage/b"))
	}
}

func TestStageMountManagerRestartReconcilesKernelMount(t *testing.T) {
	ctx := context.Background()
	inspector := newStrictMountInspector()
	sources := map[string]string{
		"vol-a": "q.example:/export/a",
		"vol-b": "q.example:/export/b",
	}
	resolver := func(volumeID string) (string, error) {
		source, ok := sources[volumeID]
		if !ok {
			return "", errors.New("unknown volume")
		}
		return source, nil
	}
	inspector.set("/stage/a", mountRecord{MountID: "301", Root: "/", Source: sources["vol-a"], FSType: "nfs4"})
	mgr := NewStageMountManager(WithStageMountInspector(inspector), WithStageSourceResolver(resolver))

	var calls atomic.Int32
	unmountFn := func(context.Context) error {
		calls.Add(1)
		return nil
	}
	if err := mgr.Unstage(ctx, "vol-b", "/stage/a", unmountFn); !errors.Is(err, ErrStageOwnershipConflict) {
		t.Fatalf("expected ownership conflict for wrong volume unstage, got %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("unmount called for a mount owned by another volume")
	}
	// The callback reported success but mountinfo still shows the mount; that
	// must not be treated as unstaged.
	if err := mgr.Unstage(ctx, "vol-a", "/stage/a", unmountFn); err == nil {
		t.Fatal("unstage succeeded while mount remained in mountinfo")
	}
	if _, mounted := inspector.get("/stage/a"); !mounted {
		t.Fatal("test mount unexpectedly disappeared")
	}
	// A helper that detaches but reports an error is reconciled as detached.
	if err := mgr.Unstage(ctx, "vol-a", "/stage/a", func(context.Context) error {
		calls.Add(1)
		inspector.remove("/stage/a")
		return errors.New("umount helper error after detach")
	}); err != nil {
		t.Fatalf("unstage should reconcile detached mount: %v", err)
	}
	if _, mounted := inspector.get("/stage/a"); mounted {
		t.Fatal("mount still present after verified detach")
	}
	if err := mgr.Unstage(ctx, "vol-a", "/stage/a", unmountFn); err != nil {
		t.Fatalf("idempotent unstage: %v", err)
	}

	// Mount ID replacement before detach is refused.
	inspector.set("/stage/c", mountRecord{MountID: "303", Root: "/", Source: sources["vol-a"], FSType: "nfs4"})
	mgrC := NewStageMountManager(WithStageMountInspector(inspector), WithStageSourceResolver(resolver))
	if err := mgrC.Stage(ctx, "vol-a", "/stage/c", func(context.Context) error {
		t.Fatal("existing mount must be adopted without mounting")
		return nil
	}); err != nil {
		t.Fatalf("adopt mount c: %v", err)
	}
	inspector.set("/stage/c", mountRecord{MountID: "304", Root: "/", Source: sources["vol-a"], FSType: "nfs4"})
	before := calls.Load()
	err := mgrC.Unstage(ctx, "vol-a", "/stage/c", func(context.Context) error {
		calls.Add(1)
		return nil
	})
	if !errors.Is(err, ErrStageMountChanged) {
		t.Fatalf("expected mount identity change rejection, got %v", err)
	}
	if calls.Load() != before {
		t.Fatal("unmount called after mount identity changed")
	}
}

func TestStageMountManagerPublishReservationAndVerifiedDetach(t *testing.T) {
	ctx := context.Background()
	inspector := newStrictMountInspector()
	inspector.set("/stage/a", mountRecord{MountID: "101", Root: "/", Source: "q.example:/export/a", FSType: "nfs4"})
	mgr := NewStageMountManager(
		WithStageMountInspector(inspector),
		WithStageSourceResolver(func(string) (string, error) { return "q.example:/export/a", nil }),
	)
	if err := mgr.Stage(ctx, "vol-a", "/stage/a", func(context.Context) error {
		t.Fatal("existing stage mount should be adopted")
		return nil
	}); err != nil {
		t.Fatalf("stage adopt: %v", err)
	}

	bindErr := errors.New("bind failed")
	if err := mgr.Publish(ctx, "vol-a", "/stage/a", "/publish/p1", func(context.Context) error {
		return bindErr
	}); !errors.Is(err, bindErr) {
		t.Fatalf("expected bind failure, got %v", err)
	}
	if got := mgr.PublishCount("vol-a", "/stage/a"); got != 0 {
		t.Fatalf("failed bind leaked reservation: count=%d", got)
	}

	if err := mgr.Publish(ctx, "vol-a", "/stage/a", "/publish/p1", func(context.Context) error {
		inspector.set("/publish/p1", mountRecord{MountID: "401", Root: "/", Source: "q.example:/export/a", FSType: "nfs4"})
		return nil
	}); err != nil {
		t.Fatalf("publish p1: %v", err)
	}
	// Repeated publish for the same target is idempotent.
	if err := mgr.BindPublish("vol-a", "/stage/a", "/publish/p1"); err != nil {
		t.Fatalf("bind duplicate p1: %v", err)
	}
	if got := mgr.PublishCount("vol-a", "/stage/a"); got != 1 {
		t.Fatalf("duplicate publish changed count to %d", got)
	}

	// Target still mounted: binding must remain.
	if err := mgr.Unpublish(ctx, "vol-a", "/stage/a", "/publish/p1", func(context.Context) error {
		return nil
	}); !errors.Is(err, ErrStageMountChanged) {
		t.Fatalf("expected still-mounted target error, got %v", err)
	}
	if got := mgr.PublishCount("vol-a", "/stage/a"); got != 1 {
		t.Fatalf("binding removed before verified detach: count=%d", got)
	}
	// Detach helper error after the kernel detach is reconciled as success.
	if err := mgr.Unpublish(ctx, "vol-a", "/stage/a", "/publish/p1", func(context.Context) error {
		inspector.remove("/publish/p1")
		return errors.New("detach helper error after detach")
	}); err != nil {
		t.Fatalf("unpublish should reconcile detached target: %v", err)
	}
	if got := mgr.PublishCount("vol-a", "/stage/a"); got != 0 {
		t.Fatalf("binding remained after verified detach: count=%d", got)
	}
	if err := mgr.Unstage(ctx, "vol-a", "/stage/a", func(context.Context) error {
		inspector.remove("/stage/a")
		return nil
	}); err != nil {
		t.Fatalf("unstage after publish cleanup: %v", err)
	}
}

func TestUnmountLadderRejectsUnsafeAndForeignTargets(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "pods", "p", "mounts", "vol")
	inspector := newStrictMountInspector()
	exec := &fakeUnmountExecutor{mounted: true}
	ladder := NewUnmountLadder(exec, UnmountLadderConfig{
		KubeletRoot: root,
		Inspector:   inspector,
	})

	foreign := []struct {
		name   string
		record mountRecord
	}{
		{"ext4", mountRecord{MountID: "1", Root: "/", Source: "/dev/sda1", FSType: "ext4"}},
		{"subtree", mountRecord{MountID: "2", Root: "/sub", Source: "q.example:/export", FSType: "nfs4"}},
		{"non-nfs source", mountRecord{MountID: "3", Root: "/", Source: "/tmp/export", FSType: "nfs4"}},
	}
	for _, tc := range foreign {
		t.Run(tc.name, func(t *testing.T) {
			inspector.set(target, tc.record)
			beforeNormal, beforeForce, beforeLazy := exec.calls()
			res, err := ladder.Unmount(ctx, target)
			if !errors.Is(err, ErrInvalidUnmountTarget) {
				t.Fatalf("expected ErrInvalidUnmountTarget, got %v", err)
			}
			if res.Stage != UnmountStageFailed {
				t.Fatalf("stage=%q, want failed", res.Stage)
			}
			normal, force, lazy := exec.calls()
			if normal != beforeNormal || force != beforeForce || lazy != beforeLazy {
				t.Fatal("executor called for foreign mount")
			}
		})
	}

	outside := filepath.Join(t.TempDir(), "vol")
	inspector.set(outside, mountRecord{MountID: "4", Root: "/", Source: "q.example:/export", FSType: "nfs4"})
	beforeNormal, beforeForce, beforeLazy := exec.calls()
	if _, err := ladder.Unmount(ctx, outside); !errors.Is(err, ErrInvalidUnmountTarget) {
		t.Fatalf("expected outside-root rejection, got %v", err)
	}
	normal, force, lazy := exec.calls()
	if normal != beforeNormal || force != beforeForce || lazy != beforeLazy {
		t.Fatal("executor called for outside-root target")
	}

	linkRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(linkRoot, "pods"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(linkRoot, "pods", "link")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	symlinkTarget := filepath.Join(linkRoot, "pods", "link", "mounts", "vol")
	inspector.set(symlinkTarget, mountRecord{MountID: "5", Root: "/", Source: "q.example:/export", FSType: "nfs4"})
	linkLadder := NewUnmountLadder(exec, UnmountLadderConfig{KubeletRoot: linkRoot, Inspector: inspector})
	beforeNormal, beforeForce, beforeLazy = exec.calls()
	if _, err := linkLadder.Unmount(ctx, symlinkTarget); !errors.Is(err, ErrInvalidUnmountTarget) {
		t.Fatalf("expected symlink target rejection, got %v", err)
	}
	normal, force, lazy = exec.calls()
	if normal != beforeNormal || force != beforeForce || lazy != beforeLazy {
		t.Fatal("executor called for symlinked target")
	}
}

func TestUnmountLadderStopsWhenMountReplacedBetweenAttempts(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "pods", "p", "mounts", "vol")
	inspector := newStrictMountInspector()
	inspector.set(target, mountRecord{MountID: "777", Root: "/", Source: "q.example:/export", FSType: "nfs4"})
	exec := &fakeUnmountExecutor{mounted: true}
	exec.normal = func(_ context.Context, target string) error {
		inspector.set(target, mountRecord{MountID: "888", Root: "/", Source: "q.example:/export", FSType: "nfs4"})
		return errors.New("nfs server unreachable")
	}
	ladder := NewUnmountLadder(exec, UnmountLadderConfig{
		KubeletRoot:       root,
		Inspector:         inspector,
		NormalTimeout:     time.Second,
		ForceTimeout:      time.Second,
		AllowLazyFallback: true,
	})
	res, err := ladder.Unmount(ctx, target)
	if !errors.Is(err, ErrUnmountTargetChanged) {
		t.Fatalf("expected ErrUnmountTargetChanged, got %v", err)
	}
	if res.Stage != UnmountStageFailed {
		t.Fatalf("stage=%q, want failed", res.Stage)
	}
	normal, force, lazy := exec.calls()
	if normal != 1 || force != 0 || lazy != 0 {
		t.Fatalf("escalated after replacement: normal=%d force=%d lazy=%d", normal, force, lazy)
	}
}

func TestUnmountLadderVerifiesDetachAfterLazy(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "pods", "p", "mounts", "vol")
	valid := mountRecord{MountID: "777", Root: "/", Source: "q.example:/export", FSType: "nfs4"}

	inspector := newStrictMountInspector()
	inspector.set(target, valid)
	exec := &fakeUnmountExecutor{mounted: true}
	exec.normal = func(context.Context, string) error { return errors.New("nfs server unreachable") }
	exec.force = func(context.Context, string) error { return errors.New("nfs server unreachable") }
	exec.lazy = func(context.Context, string) error { return nil } // mount remains
	ladder := NewUnmountLadder(exec, UnmountLadderConfig{
		KubeletRoot:       root,
		Inspector:         inspector,
		NormalTimeout:     time.Second,
		ForceTimeout:      time.Second,
		LazyTimeout:       time.Second,
		AllowLazyFallback: true,
	})
	res, err := ladder.Unmount(ctx, target)
	if !errors.Is(err, ErrUnmountFailed) {
		t.Fatalf("expected lazy detach verification failure, got %v", err)
	}
	if res.Stage != UnmountStageFailed || res.LazyDetached {
		t.Fatalf("unexpected result: %+v", res)
	}
	if stats := ladder.Stats(); stats.Lazy != 0 || stats.Failed != 1 {
		t.Fatalf("unexpected stats after failed lazy verification: %+v", stats)
	}

	inspector.set(target, valid)
	exec2 := &fakeUnmountExecutor{mounted: true}
	exec2.normal = func(context.Context, string) error { return errors.New("nfs server unreachable") }
	exec2.force = func(context.Context, string) error { return errors.New("nfs server unreachable") }
	exec2.lazy = func(_ context.Context, target string) error {
		inspector.remove(target)
		return nil
	}
	ladder2 := NewUnmountLadder(exec2, UnmountLadderConfig{
		KubeletRoot:       root,
		Inspector:         inspector,
		NormalTimeout:     time.Second,
		ForceTimeout:      time.Second,
		LazyTimeout:       time.Second,
		AllowLazyFallback: true,
	})
	res, err = ladder2.Unmount(ctx, target)
	if err != nil {
		t.Fatalf("lazy unmount with verified detach: %v", err)
	}
	if res.Stage != UnmountStageLazy || !res.LazyDetached {
		t.Fatalf("unexpected lazy result: %+v", res)
	}
	if stats := ladder2.Stats(); stats.Lazy != 1 || stats.Failed != 0 {
		t.Fatalf("unexpected lazy stats: %+v", stats)
	}
}

func TestUnmountLadderHungHelperEscalatesAndBlocksPathReuse(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "pods", "p", "mounts", "vol")
	inspector := newStrictMountInspector()
	inspector.set(target, mountRecord{MountID: "777", Root: "/", Source: "q.example:/export", FSType: "nfs4"})
	started := make(chan struct{})
	releaseNormal := make(chan struct{})
	exec := &fakeUnmountExecutor{mounted: true}
	exec.normal = func(context.Context, string) error {
		close(started)
		<-releaseNormal
		return nil
	}
	exec.force = func(_ context.Context, target string) error {
		inspector.remove(target)
		return nil
	}
	ladder := NewUnmountLadder(exec, UnmountLadderConfig{
		KubeletRoot:   root,
		Inspector:     inspector,
		NormalTimeout: 30 * time.Millisecond,
		ForceTimeout:  time.Second,
	})
	start := time.Now()
	res, err := ladder.Unmount(context.Background(), target)
	if err != nil {
		t.Fatalf("hung normal helper prevented escalation: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("hung helper blocked escalation for %s", time.Since(start))
	}
	select {
	case <-started:
	default:
		t.Fatal("normal helper was not started")
	}
	if res.Stage != UnmountStageForce {
		t.Fatalf("stage=%q, want force", res.Stage)
	}
	if !ladder.HasUnresolvedAttempt(target) {
		t.Fatal("hung helper was not tracked as unresolved")
	}
	attempts := ladder.UnresolvedAttempts()
	if len(attempts) != 1 || attempts[0].Target != target || attempts[0].MountID != "777" || attempts[0].Stage != UnmountStageNormal {
		t.Fatalf("unexpected unresolved attempts: %+v", attempts)
	}
	normal, force, lazy := exec.calls()
	if normal != 1 || force != 1 || lazy != 0 {
		t.Fatalf("calls normal=%d force=%d lazy=%d", normal, force, lazy)
	}

	// Reusing or retrying the path while the earlier helper can still act is
	// refused instead of issuing another helper.
	res2, err2 := ladder.Unmount(context.Background(), target)
	if !errors.Is(err2, ErrUnmountInProgress) {
		t.Fatalf("expected ErrUnmountInProgress while helper unresolved, got %v", err2)
	}
	if res2.Stage != UnmountStageFailed {
		t.Fatalf("stage=%q, want failed", res2.Stage)
	}
	normal, force, lazy = exec.calls()
	if normal != 1 || force != 1 || lazy != 0 {
		t.Fatal("new helper issued while earlier helper unresolved")
	}

	close(releaseNormal)
	deadline := time.Now().Add(time.Second)
	for ladder.HasUnresolvedAttempt(target) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if ladder.HasUnresolvedAttempt(target) {
		t.Fatal("resolved helper remained tracked")
	}
	res3, err3 := ladder.Unmount(context.Background(), target)
	if err3 != nil || res3.Stage != UnmountStageNormal {
		t.Fatalf("unmount after helper resolution: res=%+v err=%v", res3, err3)
	}
	normal, force, lazy = exec.calls()
	if normal != 1 || force != 1 || lazy != 0 {
		t.Fatalf("calls after resolution normal=%d force=%d lazy=%d", normal, force, lazy)
	}
}

func TestUnmountLadderHungForceReachesLazyAndReturnsByDeadline(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "pods", "p", "mounts", "vol")
	inspector := newStrictMountInspector()
	inspector.set(target, mountRecord{MountID: "777", Root: "/", Source: "q.example:/export", FSType: "nfs4"})
	releaseForce := make(chan struct{})
	exec := &fakeUnmountExecutor{mounted: true}
	exec.normal = func(context.Context, string) error { return errors.New("nfs server unreachable") }
	exec.force = func(context.Context, string) error {
		<-releaseForce
		return nil
	}
	exec.lazy = func(_ context.Context, target string) error {
		inspector.remove(target)
		return nil
	}
	ladder := NewUnmountLadder(exec, UnmountLadderConfig{
		KubeletRoot:       root,
		Inspector:         inspector,
		NormalTimeout:     time.Second,
		ForceTimeout:      30 * time.Millisecond,
		LazyTimeout:       time.Second,
		AllowLazyFallback: true,
	})
	start := time.Now()
	res, err := ladder.Unmount(context.Background(), target)
	if err != nil {
		t.Fatalf("hung force prevented lazy unmount: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("hung force blocked ladder for %s", time.Since(start))
	}
	if res.Stage != UnmountStageLazy || !res.LazyDetached {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !ladder.HasUnresolvedAttempt(target) {
		t.Fatal("hung force helper was not tracked as unresolved")
	}
	close(releaseForce)
	deadline := time.Now().Add(time.Second)
	for ladder.HasUnresolvedAttempt(target) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if ladder.HasUnresolvedAttempt(target) {
		t.Fatal("force helper remained unresolved after release")
	}
}

func TestUnmountLadderHonorsRPCDeadlineWithBlockedHelper(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "pods", "p", "mounts", "vol")
	inspector := newStrictMountInspector()
	inspector.set(target, mountRecord{MountID: "777", Root: "/", Source: "q.example:/export", FSType: "nfs4"})
	release := make(chan struct{})
	exec := &fakeUnmountExecutor{mounted: true}
	exec.normal = func(context.Context, string) error {
		<-release
		return nil
	}
	ladder := NewUnmountLadder(exec, UnmountLadderConfig{
		KubeletRoot:   root,
		Inspector:     inspector,
		NormalTimeout: 5 * time.Second,
		ForceTimeout:  5 * time.Second,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, err := ladder.Unmount(ctx, target)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrUnmountFailed) {
		close(release)
		t.Fatalf("expected deadline failure, got %v", err)
	}
	if elapsed > time.Second {
		close(release)
		t.Fatalf("unmount blocked past RPC deadline for %s", elapsed)
	}
	if res.Stage != UnmountStageFailed {
		close(release)
		t.Fatalf("stage=%q, want failed", res.Stage)
	}
	if !ladder.HasUnresolvedAttempt(target) {
		close(release)
		t.Fatal("blocked helper was not tracked as unresolved")
	}
	close(release)
	deadline := time.Now().Add(time.Second)
	for ladder.HasUnresolvedAttempt(target) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if ladder.HasUnresolvedAttempt(target) {
		t.Fatal("blocked helper remained unresolved after release")
	}
}

func TestUnmountLadderSerializesSameTarget(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "pods", "p", "mounts", "vol")
	inspector := newStrictMountInspector()
	inspector.set(target, mountRecord{MountID: "777", Root: "/", Source: "q.example:/export", FSType: "nfs4"})
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	exec := &fakeUnmountExecutor{mounted: true}
	exec.normal = func(_ context.Context, target string) error {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		inspector.remove(target)
		return nil
	}
	ladder := NewUnmountLadder(exec, UnmountLadderConfig{
		KubeletRoot:   root,
		Inspector:     inspector,
		NormalTimeout: 2 * time.Second,
		ForceTimeout:  2 * time.Second,
	})
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := ladder.Unmount(context.Background(), target)
			results <- err
		}()
	}
	<-started
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatalf("concurrent same-target unmount: %v", err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("same-target helpers were not serialized: calls=%d", calls.Load())
	}
	if stats := ladder.Stats(); stats.Normal != 2 || stats.Failed != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestWorkloadProfileOptionsSatisfyMountVerifier(t *testing.T) {
	h := volumeHandle{Protocol: protocolNFS, Server: "q.example", ResourceName: "/exports/a", NFSVersion: "4.1"}
	for _, profile := range []WorkloadProfile{
		WorkloadProfileDefault,
		WorkloadProfileCheckpointWrite,
	} {
		options, err := BuildNFSMountOptions(profile)
		if err != nil {
			t.Fatalf("BuildNFSMountOptions(%s): %v", profile, err)
		}
		// Mountinfo includes read-write and protocol/security options supplied
		// by the mount helper in addition to the profile baseline.
		mountOptions := append([]string{"rw", "vers=4.1", "sec=sys"}, options...)
		record := mountRecord{
			Root:         "/",
			Source:       "q.example:/exports/a",
			FSType:       "nfs4",
			Options:      append([]string(nil), mountOptions...),
			MountOptions: mountOptions,
		}
		if err := validateExistingMount(h, record, false, nil); err != nil {
			t.Fatalf("profile %s options rejected by the wired mount verifier: %v (options=%v)", profile, err, options)
		}
	}
}

func TestBindPublishAdoptsExistingStageMountAfterRestart(t *testing.T) {
	canonical := "/stage/restarted"
	lookup := func(_ context.Context, target string) (mountRecord, bool, error) {
		if target == canonical {
			return mountRecord{
				MountID: "4242",
				Root:    "/",
				Source:  "192.0.2.10:/exports/a",
				FSType:  "nfs4",
			}, true, nil
		}
		return mountRecord{}, false, nil
	}
	mgr := NewStageMountManager(WithStageMountLookup(lookup), WithStageSourceResolver(func(string) (string, error) {
		return "192.0.2.10:/exports/a", nil
	}))
	if err := mgr.BindPublish("vol-restart", canonical, "/publish/pod-a"); err != nil {
		t.Fatalf("BindPublish could not adopt existing stage mount after restart: %v", err)
	}
	if got := mgr.PublishCount("vol-restart", canonical); got != 1 {
		t.Fatalf("publish count after adoption = %d, want 1", got)
	}
	if err := mgr.BindPublish("vol-other", canonical, "/publish/pod-b"); !errors.Is(err, ErrStageOwnershipConflict) {
		t.Fatalf("existing stage mount adopted by wrong volume: %v", err)
	}
}

func TestUnmountLadderDoesNotEscalateOnNonNetworkError(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "pods", "p", "mounts", "vol")
	inspector := newStrictMountInspector()
	inspector.set(target, mountRecord{MountID: "777", Root: "/", Source: "q.example:/export", FSType: "nfs4"})
	busy := &fakeUnmountExecutor{mounted: true}
	busy.normal = func(context.Context, string) error { return errors.Join(errors.New("umount failed"), syscall.EBUSY) }
	ladder := NewUnmountLadder(busy, UnmountLadderConfig{
		KubeletRoot:       root,
		Inspector:         inspector,
		NormalTimeout:     time.Second,
		ForceTimeout:      time.Second,
		LazyTimeout:       time.Second,
		AllowLazyFallback: true,
	})
	res, err := ladder.Unmount(ctx, target)
	if !errors.Is(err, ErrUnmountFailed) {
		t.Fatalf("Unmount error = %v, want ErrUnmountFailed", err)
	}
	normal, force, lazy := busy.calls()
	if normal != 1 || force != 0 || lazy != 0 {
		t.Fatalf("escalated on EBUSY: normal=%d force=%d lazy=%d result=%+v", normal, force, lazy, res)
	}
}

func TestUnmountLadderRefusesEscalationWithOtherPublishReferences(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "pods", "p", "mounts", "vol")
	inspector := newStrictMountInspector()
	inspector.set(target, mountRecord{MountID: "777", Root: "/", Source: "q.example:/export", FSType: "nfs4"})
	exec := &fakeUnmountExecutor{mounted: true}
	exec.normal = func(context.Context, string) error {
		return errors.New("nfs server unreachable")
	}
	ladder := NewUnmountLadder(exec, UnmountLadderConfig{
		KubeletRoot:       root,
		Inspector:         inspector,
		NormalTimeout:     time.Second,
		ForceTimeout:      time.Second,
		LazyTimeout:       time.Second,
		AllowLazyFallback: true,
		PublishReferences: func(string) int { return 1 },
	})
	if _, err := ladder.Unmount(ctx, target); !errors.Is(err, ErrUnmountFailed) {
		t.Fatalf("Unmount error = %v, want ErrUnmountFailed", err)
	}
	normal, force, lazy := exec.calls()
	if normal != 1 || force != 0 || lazy != 0 {
		t.Fatalf("escalated with other publish references: normal=%d force=%d lazy=%d", normal, force, lazy)
	}
}
