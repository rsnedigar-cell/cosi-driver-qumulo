package csidriver

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"
)

func ListenAndServe(ctx context.Context, d *Driver) error {
	if d == nil {
		return fmt.Errorf("CSI driver is required")
	}
	if err := d.cfg.Validate(); err != nil {
		return err
	}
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

	if d.cfg.MetricsAddress != "" {
		metricsListener, err := net.Listen("tcp", d.cfg.MetricsAddress)
		if err != nil {
			return fmt.Errorf("listen for CSI metrics: %w", err)
		}
		metricsMux := http.NewServeMux()
		metricsMux.Handle("/metrics", promhttp.HandlerFor(d.metrics.registry, promhttp.HandlerOpts{}))
		metricsServer := &http.Server{Handler: metricsMux, ReadHeaderTimeout: 5 * time.Second}
		defer metricsServer.Close()
		go func() {
			if err := metricsServer.Serve(metricsListener); err != nil && err != http.ErrServerClosed {
				d.log.Error("CSI metrics server stopped", "err", err)
			}
		}()
	}
	server := newGRPCServer(d)

	serveErr := make(chan error, 1)
	go func() {
		d.log.Info("CSI gRPC listening", "address", d.cfg.Address, "mode", d.cfg.Mode, "driver", d.cfg.Name)
		serveErr <- server.Serve(listener)
	}()
	select {
	case <-ctx.Done():
		server.GracefulStop()
		return nil
	case err := <-serveErr:
		server.Stop()
		return err
	}
}

func newGRPCServer(d *Driver) *grpc.Server {
	server := grpc.NewServer(grpc.UnaryInterceptor(d.metrics.intercept))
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
