package csidriver

import (
	"context"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"
)

type csiMetrics struct {
	registry   *prometheus.Registry
	operations *prometheus.CounterVec
	cleanup    *prometheus.CounterVec
	retries    *prometheus.CounterVec
}

func newCSIMetrics() *csiMetrics {
	m := &csiMetrics{registry: prometheus.NewRegistry(),
		operations: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "qumulo_csi_operations_total", Help: "CSI RPCs by method and gRPC status."}, []string{"method", "code"}),
		cleanup:    prometheus.NewCounterVec(prometheus.CounterOpts{Name: "qumulo_csi_cleanup_total", Help: "CSI cleanup operations by method and gRPC status."}, []string{"method", "code"}),
		retries:    prometheus.NewCounterVec(prometheus.CounterOpts{Name: "qumulo_csi_retries_total", Help: "Conditional backend mutations retried after conflicts."}, []string{"operation"}),
	}
	m.registry.MustRegister(m.operations, m.cleanup, m.retries)
	return m
}

func (m *csiMetrics) intercept(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	resp, err := handler(ctx, req)
	method := info.FullMethod
	code := status.Code(err).String()
	m.operations.WithLabelValues(method, code).Inc()
	if strings.HasSuffix(method, "/DeleteVolume") || strings.HasSuffix(method, "/NodeUnpublishVolume") {
		m.cleanup.WithLabelValues(method, code).Inc()
	}
	return resp, err
}
