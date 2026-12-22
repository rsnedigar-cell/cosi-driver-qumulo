package driver

import (
	"context"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
)

func testLeaderConfig(identity string) config.Driver {
	return config.Driver{
		DriverNamespace:         "test-ns",
		LeaderElectionEnabled:   true,
		LeaderElectionNamespace: "test-ns",
		LeaderElectionLeaseName: "cosi-driver-qumulo-leader",
		LeaderElectionIdentity:  identity,
		LeaseDuration:           2 * time.Second,
		RenewDeadline:           1 * time.Second,
		RetryPeriod:             100 * time.Millisecond,
	}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func TestLeaderElector_AcquiresLeaseAndRunsCallback(t *testing.T) {
	client := fake.NewSimpleClientset()
	cfg := testLeaderConfig("pod-a")
	var startedCtx atomic.Value // context.Context
	var starts atomic.Int32
	var stops atomic.Int32

	callbackEntered := make(chan struct{})
	elector, err := NewLeaderElector(client, cfg, discardLogger(),
		func(ctx context.Context) {
			starts.Add(1)
			startedCtx.Store(ctx)
			close(callbackEntered)
			<-ctx.Done()
		},
		func() { stops.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	if elector.Namespace() != "test-ns" || elector.LeaseName() != "cosi-driver-qumulo-leader" || elector.Identity() != "pod-a" {
		t.Fatalf("resolved election config: ns=%q lease=%q identity=%q", elector.Namespace(), elector.LeaseName(), elector.Identity())
	}
	if elector.IsLeader() {
		t.Fatal("must not be leader before Run")
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- elector.Run(ctx) }()

	select {
	case <-elector.Started():
	case <-time.After(5 * time.Second):
		t.Fatal("leader callback never started")
	}
	select {
	case <-callbackEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("started callback goroutine did not enter")
	}
	if !elector.IsLeader() {
		t.Fatal("IsLeader must be true after acquisition")
	}
	if starts.Load() != 1 {
		t.Fatalf("started callback calls=%d, want 1", starts.Load())
	}
	if _, ok := startedCtx.Load().(context.Context); !ok {
		t.Fatal("started callback did not receive a context")
	}

	lease, err := client.CoordinationV1().Leases("test-ns").Get(context.Background(), "cosi-driver-qumulo-leader", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("lease was not created via LeaseLock: %v", err)
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != "pod-a" {
		t.Fatalf("lease holder=%v, want pod-a", lease.Spec.HolderIdentity)
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run returned error on clean cancel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after context cancel")
	}
	// The started callback (blocked on its ctx) must have finished before
	// we consider shutdown complete; CallbackDone guarantees that.
	select {
	case <-elector.CallbackDone():
	case <-time.After(5 * time.Second):
		t.Fatal("started callback did not finish after cancel")
	}
	if elector.IsLeader() {
		t.Fatal("must not be leader after Run returns")
	}
	if stops.Load() != 1 {
		t.Fatalf("stopped callback calls=%d, want 1", stops.Load())
	}
	select {
	case <-elector.Stopped():
	default:
		t.Fatal("Stopped channel must be closed after Run")
	}
}

func TestLeaderElector_StandbyDoesNotStartWhileLeaseHeld(t *testing.T) {
	client := fake.NewSimpleClientset()
	now := metav1.MicroTime{Time: time.Now()}
	dur := int32(30)
	holder := "other-pod"
	if _, err := client.CoordinationV1().Leases("test-ns").Create(context.Background(), &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: "cosi-driver-qumulo-leader", Namespace: "test-ns"},
		Spec: coordinationv1.LeaseSpec{
			HolderIdentity:       &holder,
			LeaseDurationSeconds: &dur,
			AcquireTime:          &now,
			RenewTime:            &now,
		},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	var starts atomic.Int32
	elector, err := NewLeaderElector(client, testLeaderConfig("pod-b"), discardLogger(),
		func(ctx context.Context) { starts.Add(1); <-ctx.Done() },
		func() {})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- elector.Run(ctx) }()

	// Give the standby ample retry periods; it must never start.
	time.Sleep(600 * time.Millisecond)
	if elector.IsLeader() || elector.HasStarted() || starts.Load() != 0 {
		t.Fatalf("standby started while lease held: leader=%v started=%v calls=%d", elector.IsLeader(), elector.HasStarted(), starts.Load())
	}
	lease, err := client.CoordinationV1().Leases("test-ns").Get(context.Background(), "cosi-driver-qumulo-leader", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != holder {
		t.Fatalf("standby stole the lease: holder=%v", lease.Spec.HolderIdentity)
	}

	cancel()
	select {
	case <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("standby Run did not return after cancel")
	}
}

func TestLeaderElector_OnlyOneOfTwoReplicasLeads(t *testing.T) {
	client := fake.NewSimpleClientset()
	var aStarts, bStarts atomic.Int32
	a, err := NewLeaderElector(client, testLeaderConfig("pod-a"), discardLogger(),
		func(ctx context.Context) { aStarts.Add(1); <-ctx.Done() }, func() {})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewLeaderElector(client, testLeaderConfig("pod-b"), discardLogger(),
		func(ctx context.Context) { bStarts.Add(1); <-ctx.Done() }, func() {})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 2)
	go func() { done <- a.Run(ctx) }()
	go func() { done <- b.Run(ctx) }()

	deadline := time.After(5 * time.Second)
	for {
		leaders := 0
		if a.IsLeader() {
			leaders++
		}
		if b.IsLeader() {
			leaders++
		}
		if leaders == 1 {
			break
		}
		if leaders > 1 {
			t.Fatal("two replicas both believe they are leader")
		}
		select {
		case <-deadline:
			t.Fatalf("no replica became leader (a=%d b=%d)", aStarts.Load(), bStarts.Load())
		case <-time.After(20 * time.Millisecond):
		}
	}
	// Settle: still exactly one leader and one started callback.
	time.Sleep(300 * time.Millisecond)
	if a.IsLeader() == b.IsLeader() {
		t.Fatalf("want exactly one leader, a=%v b=%v", a.IsLeader(), b.IsLeader())
	}
	if aStarts.Load()+bStarts.Load() != 1 {
		t.Fatalf("started callbacks=%d+%d, want exactly 1", aStarts.Load(), bStarts.Load())
	}
	cancel()
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("elector Run did not return after cancel")
		}
	}
}

func TestLeaderElector_DefaultsAndValidation(t *testing.T) {
	client := fake.NewSimpleClientset()

	t.Run("defaults applied", func(t *testing.T) {
		cfg := config.Driver{DriverNamespace: "ns1", LeaderElectionIdentity: "pod-x"}
		e, err := NewLeaderElector(client, cfg, discardLogger(), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if e.LeaseName() != config.DefaultLeaderElectionLeaseName {
			t.Fatalf("lease=%q, want default %q", e.LeaseName(), config.DefaultLeaderElectionLeaseName)
		}
		if e.Namespace() != "ns1" {
			t.Fatalf("namespace=%q, want driver namespace ns1", e.Namespace())
		}
		if e.LeaseDuration() != 15*time.Second || e.RenewDeadline() != 10*time.Second || e.RetryPeriod() != 2*time.Second {
			t.Fatalf("durations=%s/%s/%s, want 15s/10s/2s", e.LeaseDuration(), e.RenewDeadline(), e.RetryPeriod())
		}
	})

	bad := []struct {
		name string
		cfg  config.Driver
	}{
		{name: "lease not greater than renew", cfg: config.Driver{DriverNamespace: "ns1", LeaderElectionIdentity: "p", LeaseDuration: time.Second, RenewDeadline: 2 * time.Second, RetryPeriod: 100 * time.Millisecond}},
		{name: "renew not greater than jittered retry", cfg: config.Driver{DriverNamespace: "ns1", LeaderElectionIdentity: "p", LeaseDuration: 5 * time.Second, RenewDeadline: time.Second, RetryPeriod: time.Second}},
		{name: "negative duration", cfg: config.Driver{DriverNamespace: "ns1", LeaderElectionIdentity: "p", LeaseDuration: -time.Second}},
		{name: "bad lease name", cfg: config.Driver{DriverNamespace: "ns1", LeaderElectionIdentity: "p", LeaderElectionLeaseName: "Bad_Name"}},
		{name: "bad namespace", cfg: config.Driver{LeaderElectionNamespace: "Bad_NS", LeaderElectionIdentity: "p"}},
		{name: "missing namespace", cfg: config.Driver{LeaderElectionIdentity: "p"}},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewLeaderElector(client, tc.cfg, discardLogger(), nil, nil); err == nil {
				t.Fatal("invalid leader election config must be rejected")
			}
		})
	}

	if _, err := NewLeaderElector(nil, testLeaderConfig("pod-a"), discardLogger(), nil, nil); err == nil {
		t.Fatal("nil client must be rejected")
	}
}
