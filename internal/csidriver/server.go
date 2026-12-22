package csidriver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/observability"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

const (
	// readyzCacheTTL bounds how often kubelet probes can reach Qumulo Core.
	readyzCacheTTL = 5 * time.Second
	// readinessCheckTimeout bounds one uncached readiness check.
	readinessCheckTimeout = 5 * time.Second
)

var errReadinessShuttingDown = errors.New("shutting down")

func ListenAndServe(ctx context.Context, d *Driver) error {
	if d == nil {
		return fmt.Errorf("CSI driver is required")
	}
	if err := d.cfg.Validate(); err != nil {
		return err
	}
	if err := d.InitializeEnterprise(ctx); err != nil {
		return err
	}
	defer d.shutdownEnterprise()
	network, endpoint, err := parseCSIAddress(d.cfg.Address)
	if err != nil {
		return err
	}
	if network == "unix" {
		if err := os.MkdirAll(filepath.Dir(endpoint), 0o750); err != nil {
			return fmt.Errorf("create CSI socket directory: %w", err)
		}
		if d.nodeEnabled() {
			if err := validatePublishStateBase(filepath.Join(filepath.Dir(endpoint), publishStateDirectoryName)); err != nil {
				return err
			}
			if _, err := ensurePublishStateDirectory(d.cfg); err != nil {
				return err
			}
			if err := ensurePrivateStateDirectory(d.cfg.StateDir); err != nil {
				return err
			}
		}
		if info, statErr := os.Lstat(endpoint); statErr == nil {
			if info.Mode()&os.ModeSocket == 0 {
				return fmt.Errorf("refusing to replace non-socket CSI endpoint %q", endpoint)
			}
			if err := os.Remove(endpoint); err != nil {
				return fmt.Errorf("remove stale CSI socket: %w", err)
			}
		} else if !os.IsNotExist(statErr) {
			return fmt.Errorf("inspect CSI socket: %w", statErr)
		}
	}
	listener, err := net.Listen(network, endpoint)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", d.cfg.Address, err)
	}
	defer listener.Close()
	if network == "unix" {
		if err := os.Chmod(endpoint, 0o660); err != nil {
			return fmt.Errorf("set CSI socket permissions: %w", err)
		}
	}

	readiness := newReadinessProbe(d.readinessCheck)
	if d.cfg.MetricsAddress != "" {
		metricsListener, err := net.Listen("tcp", d.cfg.MetricsAddress)
		if err != nil {
			return fmt.Errorf("listen for CSI metrics: %w", err)
		}
		metricsMux := newHTTPMux(d, readiness)
		metricsServer := &http.Server{Handler: metricsMux, ReadHeaderTimeout: 5 * time.Second}
		metricsDone := make(chan struct{})
		go func() {
			defer close(metricsDone)
			if err := metricsServer.Serve(metricsListener); err != nil && err != http.ErrServerClosed {
				d.log.Error("CSI metrics server stopped", "err", err)
			}
		}()
		defer func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = metricsServer.Shutdown(shutdownCtx)
			_ = metricsListener.Close()
			<-metricsDone
		}()
	}
	server := newGRPCServer(d)
	if d.enterprise != nil && d.enterprise.journalReconciler != nil {
		enterpriseCtx, cancelEnterprise := context.WithCancel(ctx)
		enterpriseDone := d.startEnterprise(enterpriseCtx)
		defer func() {
			cancelEnterprise()
			<-enterpriseDone
		}()
	}

	serveErr := make(chan error, 1)
	go func() {
		d.log.Info("CSI gRPC listening", "address", d.cfg.Address, "mode", d.cfg.Mode, "driver", d.cfg.Name)
		serveErr <- server.Serve(listener)
	}()
	select {
	case <-ctx.Done():
		readiness.shutdown()
		server.GracefulStop()
		return nil
	case err := <-serveErr:
		readiness.shutdown()
		server.Stop()
		return err
	}
}

// readinessProbe serves /readyz. It caches the result of the configured
// health check for readyzCacheTTL so frequent kubelet probes do not reach
// Qumulo Core every time, and reports not-ready immediately once shutdown
// begins.
type readinessProbe struct {
	mu           sync.Mutex
	checkMu      sync.Mutex
	check        func(context.Context) error
	ttl          time.Duration
	now          func() time.Time
	checked      bool
	checkedAt    time.Time
	checkErr     error
	shuttingDown bool
}

func newReadinessProbe(check func(context.Context) error) *readinessProbe {
	return &readinessProbe{check: check, ttl: readyzCacheTTL, now: time.Now}
}

// shutdown makes every subsequent readiness answer 503.
func (p *readinessProbe) shutdown() {
	p.mu.Lock()
	p.shuttingDown = true
	p.mu.Unlock()
}

func (p *readinessProbe) ready(ctx context.Context) error {
	p.mu.Lock()
	if p.shuttingDown {
		p.mu.Unlock()
		return errReadinessShuttingDown
	}
	if p.check == nil {
		p.mu.Unlock()
		return nil
	}
	now := p.now()
	if p.checked && p.ttl > 0 && now.Sub(p.checkedAt) < p.ttl {
		err := p.checkErr
		p.mu.Unlock()
		return err
	}
	p.mu.Unlock()

	// Serialize uncached checks so concurrent probes perform at most one.
	p.checkMu.Lock()
	defer p.checkMu.Unlock()

	p.mu.Lock()
	if p.shuttingDown {
		p.mu.Unlock()
		return errReadinessShuttingDown
	}
	now = p.now()
	if p.checked && p.ttl > 0 && now.Sub(p.checkedAt) < p.ttl {
		err := p.checkErr
		p.mu.Unlock()
		return err
	}
	check := p.check
	p.mu.Unlock()

	checkCtx, cancel := context.WithTimeout(ctx, readinessCheckTimeout)
	defer cancel()
	err := check(checkCtx)

	p.mu.Lock()
	if !p.shuttingDown {
		p.checked, p.checkedAt, p.checkErr = true, p.now(), err
	}
	shuttingDown := p.shuttingDown
	p.mu.Unlock()
	if shuttingDown {
		return errReadinessShuttingDown
	}
	return err
}

func (p *readinessProbe) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if err := p.ready(r.Context()); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintln(w, err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
	fmt.Fprintln(w, "ok")
}

func healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintln(w, "ok")
}

func newHTTPMux(d *Driver, readiness *readinessProbe) *http.ServeMux {
	if readiness == nil {
		readiness = newReadinessProbe(nil)
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(d.metrics.registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", healthz)
	mux.Handle("/readyz", readiness)
	return mux
}

// readinessCheck is the default /readyz check. It validates the process-level
// configuration and, on controllers, proves Core is reachable with a fresh
// uncached version query. readinessProbe caches the result so probes do not
// flood Core.
func (d *Driver) readinessCheck(ctx context.Context) error {
	if strings.TrimSpace(d.cfg.Name) == "" {
		return errors.New("CSI driver name is not configured")
	}
	if strings.TrimSpace(d.cfg.Address) == "" {
		return errors.New("CSI endpoint is not configured")
	}
	if d.nodeEnabled() && strings.TrimSpace(d.cfg.NodeID) == "" {
		return errors.New("node ID is not configured")
	}
	if !d.controllerEnabled() || d.connector == nil {
		return nil
	}
	backend, err := d.connector.Connect(ctx, d.cfg.Endpoint, d.cfg.RESTPort, nil)
	if err != nil {
		return err
	}
	version, err := backend.ProbeVersion(ctx)
	if err != nil {
		return err
	}
	return qumulo.CheckFloor(version, d.cfg.VersionFloor)
}

func newGRPCServer(d *Driver) *grpc.Server {
	serverOptions := []grpc.ServerOption{grpc.ChainUnaryInterceptor(d.metrics.intercept)}
	if d.enterprise != nil && d.enterprise.tracer != nil {
		serverOptions = []grpc.ServerOption{grpc.ChainUnaryInterceptor(
			d.metrics.intercept,
			observability.UnaryServerTracingInterceptor(d.enterprise.tracer),
		)}
	}
	server := grpc.NewServer(serverOptions...)
	csi.RegisterIdentityServer(server, d)
	if d.controllerEnabled() {
		csi.RegisterControllerServer(server, d)
	}
	if d.nodeEnabled() {
		csi.RegisterNodeServer(server, d)
	}
	healthServer := health.NewServer()
	healthServer.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(server, healthServer)
	if d.cfg.DebugReflection {
		reflection.Register(server)
	}
	return server
}

func parseCSIAddress(address string) (network, endpoint string, err error) {
	switch {
	case strings.HasPrefix(address, "unix://"):
		endpoint = strings.TrimPrefix(address, "unix://")
		if !strings.HasPrefix(endpoint, "/") || endpoint == "/" || strings.ContainsAny(endpoint, "\x00\r\n") {
			return "", "", fmt.Errorf("CSI Unix socket endpoint must be an absolute file path")
		}
		return "unix", endpoint, nil
	case strings.HasPrefix(address, "/") && address != "/" && !strings.ContainsAny(address, "\x00\r\n"):
		return "unix", address, nil
	default:
		return "", "", fmt.Errorf("CSI endpoint must be an absolute Unix socket path or use unix://")
	}
}
