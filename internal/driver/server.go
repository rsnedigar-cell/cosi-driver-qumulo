package driver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// DefaultReadinessCacheTTL bounds how often /readyz may invoke the cluster
// readiness probe. Kubelet probes every few seconds; without this cache each
// one would become a Qumulo Core request.
const DefaultReadinessCacheTTL = 5 * time.Second

// DefaultReadinessProbeTimeout bounds a single cluster reachability check.
const DefaultReadinessProbeTimeout = 3 * time.Second

// ReadinessProbeFunc reports whether the Qumulo cluster is reachable enough
// for this driver to serve writes. It receives a timeout-bounded context.
type ReadinessProbeFunc func(ctx context.Context) error

// ReadinessOptions configures a ReadinessChecker. Zero values get safe
// defaults: no leader requirement, no probe, 5s cache, 3s probe timeout.
type ReadinessOptions struct {
	// LeaderRequired makes readiness fail closed until IsLeader reports true.
	LeaderRequired bool
	// IsLeader reports whether this replica currently holds the Lease.
	IsLeader func() bool
	// Probe, when set, is the cached cluster reachability check.
	Probe ReadinessProbeFunc
	// ProbeTimeout bounds one Probe call. Default DefaultReadinessProbeTimeout.
	ProbeTimeout time.Duration
	// CacheTTL bounds how long a probe result is reused. Default DefaultReadinessCacheTTL.
	CacheTTL time.Duration
	// Now supplies the clock for cache expiry; nil uses time.Now. Tests inject a fake.
	Now func() time.Time
}

// ReadinessChecker decides /readyz. It is safe for concurrent use by kubelet
// probes and the server shutdown path.
type ReadinessChecker struct {
	leaderRequired atomic.Bool
	isLeader       func() bool
	probe          ReadinessProbeFunc
	probeTimeout   time.Duration
	cacheTTL       time.Duration
	now            func() time.Time

	shuttingDown atomic.Bool

	mu          sync.Mutex
	hasChecked  bool
	lastChecked time.Time
	lastErr     error
}

// NewReadinessChecker builds a checker from opts.
func NewReadinessChecker(opts ReadinessOptions) *ReadinessChecker {
	r := &ReadinessChecker{
		isLeader:     opts.IsLeader,
		probe:        opts.Probe,
		probeTimeout: opts.ProbeTimeout,
		cacheTTL:     opts.CacheTTL,
		now:          opts.Now,
	}
	r.leaderRequired.Store(opts.LeaderRequired)
	if r.probeTimeout <= 0 {
		r.probeTimeout = DefaultReadinessProbeTimeout
	}
	if r.cacheTTL <= 0 {
		r.cacheTTL = DefaultReadinessCacheTTL
	}
	if r.now == nil {
		r.now = time.Now
	}
	return r
}

// NewReadinessProbe is a convenience constructor for the common cases:
// checker(false, nil, nil), checker(true, isLeader, probe).
func NewReadinessProbe(leaderRequired bool, isLeader func() bool, probe ReadinessProbeFunc) *ReadinessChecker {
	return NewReadinessChecker(ReadinessOptions{
		LeaderRequired: leaderRequired,
		IsLeader:       isLeader,
		Probe:          probe,
	})
}

// MarkShuttingDown latches the checker into the not-ready state. The server
// calls it as soon as shutdown begins, before gRPC graceful stop, so kubelet
// stops routing new work to a draining replica.
func (r *ReadinessChecker) MarkShuttingDown() {
	if r != nil {
		r.shuttingDown.Store(true)
	}
}

// BeginShutdown is an alias for MarkShuttingDown.
func (r *ReadinessChecker) BeginShutdown() { r.MarkShuttingDown() }

// SetShuttingDown sets the shutdown latch explicitly.
func (r *ReadinessChecker) SetShuttingDown(v bool) {
	if r != nil {
		r.shuttingDown.Store(v)
	}
}

// IsShuttingDown reports the shutdown latch.
func (r *ReadinessChecker) IsShuttingDown() bool {
	return r != nil && r.shuttingDown.Load()
}

// SetLeaderRequired toggles the leader gate after construction.
func (r *ReadinessChecker) SetLeaderRequired(v bool) {
	if r != nil {
		r.leaderRequired.Store(v)
	}
}

// Check evaluates readiness. The returned reason is a short, fixed string
// suitable for an HTTP response body; probe errors are deliberately not
// echoed (they can contain endpoint or credential detail).
func (r *ReadinessChecker) Check(ctx context.Context) (ready bool, reason string) {
	if r == nil {
		return true, "ok"
	}
	if r.shuttingDown.Load() {
		return false, "shutting down"
	}
	if r.leaderRequired.Load() {
		if r.isLeader == nil || !r.isLeader() {
			return false, "not leader"
		}
	}
	if r.probe == nil {
		return true, "ok"
	}
	return r.checkProbe(ctx)
}

// Ready is the boolean form of Check.
func (r *ReadinessChecker) Ready(ctx context.Context) bool {
	ready, _ := r.Check(ctx)
	return ready
}

func (r *ReadinessChecker) checkProbe(ctx context.Context) (bool, string) {
	if ctx == nil {
		ctx = context.Background()
	}
	// Hold mu across the probe so concurrent kubelet hits coalesce into one
	// cluster check per TTL window instead of stampeding Core or the
	// Kubernetes Secret API. The probe context is timeout-bounded, so the
	// lock is held for at most probeTimeout.
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if r.hasChecked && now.Sub(r.lastChecked) < r.cacheTTL {
		if r.lastErr != nil {
			return false, "cluster unreachable"
		}
		return true, "ok"
	}
	// Decouple the probe from any single kubelet request: concurrent
	// probes coalesce on mu, and one request going away must not poison
	// the cached result for the others. Values are preserved; the
	// timeout still bounds the call.
	probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.probeTimeout)
	defer cancel()
	err := r.probe(probeCtx)
	r.hasChecked = true
	r.lastChecked = r.now()
	r.lastErr = err
	if err != nil {
		return false, "cluster unreachable"
	}
	return true, "ok"
}

// Handler serves /readyz: 200 "ok" when ready, 503 with the concise reason
// otherwise.
func (r *ReadinessChecker) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		ready, reason := r.Check(req.Context())
		if !ready {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(reason))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}
}

// ServeHTTP implements http.Handler with the same semantics as Handler.
func (r *ReadinessChecker) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.Handler()(w, req)
}

// ReadyzHandler adapts a checker (possibly nil, meaning "ready") to a handler.
func ReadyzHandler(checker *ReadinessChecker) http.HandlerFunc {
	if checker == nil {
		checker = NewReadinessChecker(ReadinessOptions{})
	}
	return checker.Handler()
}

// ServerOptions carries optional dependencies for ListenAndServeWithOptions.
type ServerOptions struct {
	// Readiness, when set, backs /readyz. When nil a default checker (no
	// leader gate, no probe) is created and marked shutting down when the
	// server stops.
	Readiness *ReadinessChecker
}

// ReadinessProbe performs a bounded cluster reachability check for this
// driver: resolve the cleanup class (driver-bound endpoint/credentials),
// connect via the cached connection pool, then issue a fresh GET
// /v1/version. The fresh request matters: Connection caches its version and
// S3 settings after first success, so connect alone would report a cluster
// that died after startup as healthy forever. Wire it as the
// ReadinessChecker probe; the checker caches the outcome for 5s so kubelet
// never floods Core.
func (d *Driver) ReadinessProbe(ctx context.Context) error {
	if d == nil {
		return errors.New("driver is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	class, err := d.classFromCleanup(nil)
	if err != nil {
		return err
	}
	conn, _, err := d.connect(ctx, class)
	if err != nil {
		return err
	}
	var out qumulo.VersionInfo
	if _, err := conn.DoJSON(ctx, http.MethodGet, "/v1/version", nil, nil, nil, &out); err != nil {
		return err
	}
	return qumulo.CheckFloor(out.RevisionID, d.cfg.VersionFloor)
}

// ClusterProbe is an alias for ReadinessProbe.
func (d *Driver) ClusterProbe(ctx context.Context) error { return d.ReadinessProbe(ctx) }

// newHTTPMux builds the metrics/readiness mux shared by the server and tests.
func newHTTPMux(checker *ReadinessChecker) *http.ServeMux {
	return newHTTPMuxWithMetrics(checker, nil)
}

// newHTTPMuxWithMetrics is newHTTPMux serving m's registry at /metrics
// (the default registry when m is nil or carries none).
func newHTTPMuxWithMetrics(checker *ReadinessChecker, m *Metrics) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/metrics", m.Handler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/readyz", ReadyzHandler(checker))
	return mux
}

// HTTPHandler returns the /metrics + /healthz + /readyz mux for checker and
// metrics m. Leader-election callers use it to serve HTTP on every replica
// (including standbys, whose /readyz reports "not leader" and whose
// /healthz stays 200) while only the leader serves gRPC.
func HTTPHandler(checker *ReadinessChecker, m *Metrics) http.Handler {
	return newHTTPMuxWithMetrics(checker, m)
}

// ListenAndServe starts the COSI gRPC server and optional metrics HTTP.
func ListenAndServe(ctx context.Context, addr, metricsAddr string, d *Driver, log *slog.Logger) error {
	return ListenAndServeWithOptions(ctx, addr, metricsAddr, d, log, ServerOptions{})
}

// ListenAndServeWithOptions is ListenAndServe with an explicit readiness
// checker for /readyz. On context cancellation (or a serve error) the
// checker is latched to not-ready before gRPC graceful stop begins.
func ListenAndServeWithOptions(ctx context.Context, addr, metricsAddr string, d *Driver, log *slog.Logger, opts ServerOptions) error {
	if log == nil {
		log = slog.Default()
	}
	checker := opts.Readiness
	if checker == nil {
		checker = NewReadinessChecker(ReadinessOptions{})
	}

	network, endpoint, err := parseAddress(addr)
	if err != nil {
		return err
	}
	if network == "unix" {
		if err := os.Remove(endpoint); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove stale socket: %w", err)
		}
		if dir := parentDir(endpoint); dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
		}
	}
	lis, err := net.Listen(network, endpoint)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}

	s := grpc.NewServer(
		grpc.UnaryInterceptor(d.metrics.UnaryInterceptor(log)),
	)
	cosi.RegisterIdentityServer(s, d)
	cosi.RegisterProvisionerServer(s, d)
	hs := health.NewServer()
	hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(s, hs)
	if registerReflection(s, d.cfg.EnableGRPCReflection) {
		log.Warn("gRPC server reflection is enabled; disable it outside debugging sessions", "flag", "--enable-grpc-reflection", "env", "QUMULO_COSI_ENABLE_GRPC_REFLECTION")
	}

	errCh := make(chan error, 2)
	go func() {
		log.Info("cosi gRPC listening", "addr", addr)
		errCh <- s.Serve(lis)
	}()

	var httpSrv *http.Server
	if metricsAddr != "" {
		httpSrv = &http.Server{Addr: metricsAddr, Handler: newHTTPMuxWithMetrics(checker, d.Metrics()), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			log.Info("metrics listening", "addr", metricsAddr)
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				errCh <- err
			}
		}()
	}

	select {
	case <-ctx.Done():
		// Flip /readyz to 503 first: kubelet must stop sending new work
		// before we begin the graceful drain.
		checker.MarkShuttingDown()
		s.GracefulStop()
		if httpSrv != nil {
			_ = httpSrv.Shutdown(context.Background())
		}
		return nil
	case err := <-errCh:
		checker.MarkShuttingDown()
		s.GracefulStop()
		if httpSrv != nil {
			_ = httpSrv.Shutdown(context.Background())
		}
		return err
	}
}

// registerReflection exposes the gRPC reflection service only when
// explicitly enabled. Reflection lets anything that can reach the socket
// enumerate the provisioner API, so it is a debugging aid and off by default.
func registerReflection(s reflection.GRPCServer, enabled bool) bool {
	if !enabled {
		return false
	}
	reflection.Register(s)
	return true
}

func parseAddress(addr string) (network, endpoint string, err error) {
	switch {
	case strings.HasPrefix(addr, "unix://"):
		return "unix", strings.TrimPrefix(addr, "unix://"), nil
	case strings.HasPrefix(addr, "tcp://"):
		return "tcp", strings.TrimPrefix(addr, "tcp://"), nil
	case strings.HasPrefix(addr, "/"):
		return "unix", addr, nil
	default:
		return "tcp", addr, nil
	}
}

func parentDir(p string) string {
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return ""
	}
	return p[:i]
}
