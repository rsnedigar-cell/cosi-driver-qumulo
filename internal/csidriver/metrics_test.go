package csidriver

import (
	"context"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestMetricsCountOperationsCleanupAndRetries(t *testing.T) {
	m := newCSIMetrics()
	_, err := m.intercept(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/csi.v1.Controller/DeleteVolume"}, func(context.Context, any) (any, error) { return nil, status.Error(codes.Aborted, "conflict") })
	if status.Code(err) != codes.Aborted {
		t.Fatalf("unexpected RPC result: %v", err)
	}
	(&qumuloBackend{metrics: m}).recordRetry("delete_nfs")
	families, err := m.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, f := range families {
		for _, metric := range f.Metric {
			if metric.Counter != nil {
				got[f.GetName()] += metric.Counter.GetValue()
			}
		}
	}
	for _, name := range []string{"qumulo_csi_operations_total", "qumulo_csi_cleanup_total", "qumulo_csi_retries_total"} {
		if got[name] != 1 {
			t.Errorf("%s = %v, want 1", name, got[name])
		}
	}
}
