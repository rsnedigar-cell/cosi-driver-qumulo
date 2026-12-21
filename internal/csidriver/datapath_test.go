package csidriver

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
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

	fallback, err := sel.SelectAt(now, "vol-sticky")
	if err != nil {
		t.Fatalf("SelectAt after unhealthy: %v", err)
	}
	if fallback == primary {
		t.Fatalf("expected failover away from unhealthy %s", primary)
	}
	fallback2, err := sel.SelectAt(now, "vol-sticky")
	if err != nil || fallback2 != fallback {
		t.Fatalf("failover was not deterministic: %q vs %q, err=%v", fallback, fallback2, err)
	}

	// Before cooldown expiry the IP remains unavailable; at expiry it recovers.
	if err := sel.MarkHealthy(primary); err != nil {
		t.Fatalf("MarkHealthy: %v", err)
	}
	recovered, err := sel.SelectAt(now, "vol-sticky")
	if err != nil || recovered != primary {
		t.Fatalf("expected primary %s after MarkHealthy, got %s (err=%v)", primary, recovered, err)
	}

	if err := sel.MarkUnhealthy(primary, now, time.Minute); err != nil {
		t.Fatalf("MarkUnhealthy: %v", err)
	}
	all := sel.Addresses()
	for _, ip := range all {
		if err := sel.MarkUnhealthy(ip, now, time.Minute); err != nil {
			t.Fatalf("MarkUnhealthy(%s): %v", ip, err)
		}
	}
	if _, err := sel.SelectAt(now.Add(30*time.Second), "vol-sticky"); !errors.Is(err, ErrNoHealthyFloatingIP) {
		t.Fatalf("expected ErrNoHealthyFloatingIP, got %v", err)
	}
	if _, err := sel.Select("vol-sticky", now.Add(30*time.Second)); !errors.Is(err, ErrNoHealthyFloatingIP) {
		t.Fatalf("expected ErrNoHealthyFloatingIP via Select, got %v", err)
	}
	recovered, err = sel.SelectAt(now.Add(2*time.Minute), "vol-sticky")
	if err != nil || recovered != primary {
		t.Fatalf("expected cooldown recovery to primary %s, got %s (err=%v)", primary, recovered, err)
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
			"nconnect": "4", "hard": "", "timeo": "600", "retrans": "3", "noatime": "",
		},
		WorkloadProfileTrainingRead: {
			"nconnect": "8", "rsize": "1048576", "wsize": "1048576", "ac": "",
			"actimeo": "60", "noatime": "", "hard": "",
		},
		WorkloadProfileCheckpointWrite: {
			"nconnect": "8", "rsize": "1048576", "wsize": "1048576", "noatime": "",
			"hard": "", "timeo": "600", "retrans": "3",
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
	if err := mgr.BindPublish("vol-a", "/stage/a", "/publish/p1"); err != nil {
		t.Fatalf("bind p1 again: %v", err)
	}
	if err := mgr.BindPublish("vol-a", "/stage/a", "/publish/p2"); err != nil {
		t.Fatalf("bind p2: %v", err)
	}
	if got := mgr.PublishCount("vol-a", "/stage/a"); got != 3 {
		t.Fatalf("publish count = %d, want 3", got)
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

	if err := mgr.UnbindPublish("vol-a", "/stage/a", "/publish/p1"); err != nil {
		t.Fatalf("unbind p1: %v", err)
	}
	if err := mgr.UnbindPublish("vol-a", "/stage/a", "/publish/p1"); err != nil {
		t.Fatalf("unbind p1 again: %v", err)
	}
	if got := mgr.PublishCount("vol-a", "/stage/a"); got != 1 {
		t.Fatalf("publish count after p1 unbind = %d, want 1", got)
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
		fail := errors.New("still stuck")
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
