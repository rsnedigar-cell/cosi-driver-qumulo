package driver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
)

// LeaderElector owns a Kubernetes Lease election for this replica. Exactly
// one replica holds the Lease at a time; the COSI gRPC server is started only
// from OnStartedLeading and stopped when leadership is lost, so two replicas
// never write to Qumulo Core concurrently.
type LeaderElector struct {
	client    kubernetes.Interface
	namespace string
	leaseName string
	identity  string

	leaseDuration time.Duration
	renewDeadline time.Duration
	retryPeriod   time.Duration

	log         *slog.Logger
	onStarted   func(ctx context.Context)
	onStopped   func()
	onNewLeader func(identity string)

	leader    atomic.Bool
	hasRun    atomic.Bool
	started   atomic.Bool
	stopped   atomic.Bool
	runOnce   sync.Once
	runErr    error
	startOnce sync.Once
	stopOnce  sync.Once
	doneOnce  sync.Once

	startedCh    chan struct{}
	stoppedCh    chan struct{}
	callbackDone chan struct{}

	mu    sync.Mutex
	inner *leaderelection.LeaderElector
}

// NewLeaderElector validates the election configuration from cfg (applying
// defaults for unset fields) and returns an elector bound to client. The
// callbacks may be nil (no-ops). onStarted receives a context that is
// cancelled when leadership is lost or the parent context passed to Run is
// cancelled; run the COSI server on it.
func NewLeaderElector(client kubernetes.Interface, cfg config.Driver, log *slog.Logger, onStarted func(ctx context.Context), onStopped func()) (*LeaderElector, error) {
	if client == nil {
		return nil, errors.New("leader election: kubernetes client is required")
	}
	ns := strings.TrimSpace(cfg.LeaderElectionEffectiveNamespace())
	if ns == "" {
		return nil, fmt.Errorf("leader election: namespace is required: set %s or POD_NAMESPACE", config.EnvLeaderElectionNamespace)
	}
	if msgs := validation.IsDNS1123Label(ns); len(msgs) > 0 {
		return nil, fmt.Errorf("leader election: namespace %q is invalid: %s", ns, strings.Join(msgs, "; "))
	}
	leaseName := strings.TrimSpace(cfg.LeaderElectionEffectiveLeaseName())
	if leaseName == "" {
		leaseName = config.DefaultLeaderElectionLeaseName
	}
	if msgs := validation.IsDNS1123Subdomain(leaseName); len(msgs) > 0 {
		return nil, fmt.Errorf("leader election: lease name %q is invalid: %s", leaseName, strings.Join(msgs, "; "))
	}
	identity := strings.TrimSpace(cfg.LeaderElectionEffectiveIdentity())
	if identity == "" {
		return nil, fmt.Errorf("leader election: identity is required: set %s or POD_NAME", config.EnvLeaderElectionIdentity)
	}
	leaseDuration := cfg.EffectiveLeaseDuration()
	renewDeadline := cfg.EffectiveRenewDeadline()
	retryPeriod := cfg.EffectiveRetryPeriod()
	if err := validateLeaderTiming(leaseDuration, renewDeadline, retryPeriod); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	return &LeaderElector{
		client:        client,
		namespace:     ns,
		leaseName:     leaseName,
		identity:      identity,
		leaseDuration: leaseDuration,
		renewDeadline: renewDeadline,
		retryPeriod:   retryPeriod,
		log:           log,
		onStarted:     onStarted,
		onStopped:     onStopped,
		startedCh:     make(chan struct{}),
		stoppedCh:     make(chan struct{}),
		callbackDone:  make(chan struct{}),
	}, nil
}

// NewLeaderElectorWithCallbacks is NewLeaderElector plus an OnNewLeader hook.
func NewLeaderElectorWithCallbacks(client kubernetes.Interface, cfg config.Driver, log *slog.Logger, onStarted func(ctx context.Context), onStopped func(), onNewLeader func(identity string)) (*LeaderElector, error) {
	e, err := NewLeaderElector(client, cfg, log, onStarted, onStopped)
	if err != nil {
		return nil, err
	}
	e.onNewLeader = onNewLeader
	return e, nil
}

func validateLeaderTiming(leaseDuration, renewDeadline, retryPeriod time.Duration) error {
	if leaseDuration <= 0 {
		return fmt.Errorf("leader election: lease duration must be greater than zero (got %s)", leaseDuration)
	}
	if renewDeadline <= 0 {
		return fmt.Errorf("leader election: renew deadline must be greater than zero (got %s)", renewDeadline)
	}
	if retryPeriod <= 0 {
		return fmt.Errorf("leader election: retry period must be greater than zero (got %s)", retryPeriod)
	}
	if leaseDuration <= renewDeadline {
		return fmt.Errorf("leader election: lease duration (%s) must be greater than renew deadline (%s)", leaseDuration, renewDeadline)
	}
	// client-go requires renewDeadline > retryPeriod*JitterFactor (1.2).
	if renewDeadline*5 <= retryPeriod*6 {
		return fmt.Errorf("leader election: renew deadline (%s) must be greater than retry period (%s) by the jitter factor", renewDeadline, retryPeriod)
	}
	return nil
}

// Namespace is the Lease namespace.
func (e *LeaderElector) Namespace() string {
	if e == nil {
		return ""
	}
	return e.namespace
}

// LeaseName is the Lease name.
func (e *LeaderElector) LeaseName() string {
	if e == nil {
		return ""
	}
	return e.leaseName
}

// Identity is this replica's holder identity.
func (e *LeaderElector) Identity() string {
	if e == nil {
		return ""
	}
	return e.identity
}

// LeaseDuration is the effective lease duration.
func (e *LeaderElector) LeaseDuration() time.Duration {
	if e == nil {
		return 0
	}
	return e.leaseDuration
}

// RenewDeadline is the effective renew deadline.
func (e *LeaderElector) RenewDeadline() time.Duration {
	if e == nil {
		return 0
	}
	return e.renewDeadline
}

// RetryPeriod is the effective retry period.
func (e *LeaderElector) RetryPeriod() time.Duration {
	if e == nil {
		return 0
	}
	return e.retryPeriod
}

// IsLeader reports whether this replica currently believes it holds the
// Lease. It is set in OnStartedLeading before the user callback runs and
// cleared in OnStoppedLeading before the user callback runs, so /readyz and
// the server lifecycle agree with the callbacks.
func (e *LeaderElector) IsLeader() bool {
	if e == nil {
		return false
	}
	if e.leader.Load() {
		return true
	}
	e.mu.Lock()
	inner := e.inner
	e.mu.Unlock()
	return inner != nil && inner.IsLeader() && !e.stopped.Load()
}

// HasStarted reports whether OnStartedLeading has ever fired.
func (e *LeaderElector) HasStarted() bool {
	return e != nil && e.started.Load()
}

// Started is closed when leadership is first acquired (before onStarted runs).
func (e *LeaderElector) Started() <-chan struct{} {
	if e == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return e.startedCh
}

// Stopped is closed when leadership ends (or Run ends without ever leading).
func (e *LeaderElector) Stopped() <-chan struct{} {
	if e == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return e.stoppedCh
}

// CallbackDone is closed when the onStarted callback returns. Callers that
// run a server from onStarted can wait on it after Run returns to guarantee
// graceful shutdown completed before the process exits.
func (e *LeaderElector) CallbackDone() <-chan struct{} {
	if e == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return e.callbackDone
}

func (e *LeaderElector) handleStarted(ctx context.Context) {
	defer func() {
		e.doneOnce.Do(func() { close(e.callbackDone) })
	}()
	if e.stopped.Load() {
		// Leadership already ended before this goroutine was scheduled
		// (client-go launches OnStartedLeading asynchronously). Never
		// start guarded work on a lease this replica no longer holds.
		e.leader.Store(false)
		return
	}
	e.leader.Store(true)
	e.started.Store(true)
	e.startOnce.Do(func() { close(e.startedCh) })
	e.log.Info("leader election: acquired lease, starting driver", "namespace", e.namespace, "lease", e.leaseName, "identity", e.identity)
	if e.onStarted != nil {
		e.onStarted(ctx)
	}
}

func (e *LeaderElector) handleStopped() {
	e.leader.Store(false)
	e.stopped.Store(true)
	// Wake CallbackDone waiters even if onStarted never ran: there is no
	// server to wait for in that case. If onStarted is running, its own
	// defer closes callbackDone when it returns; closing here too would
	// race, so only close when leadership never started.
	if !e.started.Load() {
		e.doneOnce.Do(func() { close(e.callbackDone) })
	}
	e.stopOnce.Do(func() { close(e.stoppedCh) })
	e.log.Warn("leader election: leadership ended", "namespace", e.namespace, "lease", e.leaseName, "identity", e.identity)
	if e.onStopped != nil {
		e.onStopped()
	}
}

// Run blocks in leader election until ctx is cancelled or leadership is lost
// and cannot be renewed. ReleaseOnCancel is deliberately false: the guarded
// server is stopped by cancelling the context handed to onStarted, which
// happens after the renew loop returns, so releasing the Lease here could
// let a standby start writing while this replica is still gracefully
// draining in-flight RPCs. The Lease instead expires naturally.
func (e *LeaderElector) Run(ctx context.Context) error {
	if e == nil {
		return errors.New("leader election: elector is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.runOnce.Do(func() {
		e.hasRun.Store(true)
		lock := &resourcelock.LeaseLock{
			LeaseMeta: metav1.ObjectMeta{Name: e.leaseName, Namespace: e.namespace},
			Client:    e.client.CoordinationV1(),
			LockConfig: resourcelock.ResourceLockConfig{
				Identity: e.identity,
			},
		}
		lec := leaderelection.LeaderElectionConfig{
			Lock:            lock,
			LeaseDuration:   e.leaseDuration,
			RenewDeadline:   e.renewDeadline,
			RetryPeriod:     e.retryPeriod,
			ReleaseOnCancel: false,
			Name:            e.leaseName,
			Callbacks: leaderelection.LeaderCallbacks{
				OnStartedLeading: e.handleStarted,
				OnStoppedLeading: e.handleStopped,
				OnNewLeader: func(identity string) {
					e.log.Info("leader election: observed leader", "leader", identity, "identity", e.identity)
					if e.onNewLeader != nil {
						e.onNewLeader(identity)
					}
				},
			},
		}
		inner, err := leaderelection.NewLeaderElector(lec)
		if err != nil {
			e.runErr = fmt.Errorf("leader election: %w", err)
			// Still fire the stopped path so waiters and callbacks observe
			// a terminal state instead of hanging.
			e.handleStopped()
			return
		}
		e.mu.Lock()
		e.inner = inner
		e.mu.Unlock()
		inner.Run(ctx)
	})
	return e.runErr
}

// RunLeaderElection is a convenience wrapper: construct an elector and Run it.
func RunLeaderElection(ctx context.Context, client kubernetes.Interface, cfg config.Driver, log *slog.Logger, onStarted func(ctx context.Context), onStopped func()) error {
	e, err := NewLeaderElector(client, cfg, log, onStarted, onStopped)
	if err != nil {
		return err
	}
	return e.Run(ctx)
}

// NewKubernetesClient builds a Kubernetes client from an explicit kubeconfig
// path, else in-cluster config, else the default kubeconfig loading rules.
// It mirrors internal/config's secret-reader construction for callers (such
// as leader election) that need their own client.
func NewKubernetesClient(kubeconfig string) (kubernetes.Interface, error) {
	var (
		cfg *rest.Config
		err error
	)
	if kubeconfig != "" {
		cfg, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
	} else {
		cfg, err = rest.InClusterConfig()
		if err != nil {
			cfg, err = clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
				clientcmd.NewDefaultClientConfigLoadingRules(),
				&clientcmd.ConfigOverrides{},
			).ClientConfig()
		}
	}
	if err != nil {
		return nil, fmt.Errorf("kubernetes config: %w", err)
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("kubernetes client: %w", err)
	}
	return cs, nil
}

// NewLeaderElectionClient is an alias for NewKubernetesClient.
func NewLeaderElectionClient(kubeconfig string) (kubernetes.Interface, error) {
	return NewKubernetesClient(kubeconfig)
}
