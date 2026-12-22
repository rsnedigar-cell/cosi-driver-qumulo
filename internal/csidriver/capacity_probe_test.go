package csidriver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

type capacityProbeBackend struct {
	*fakeBackend
	physical      ClusterCapacity
	physicalErr   error
	quota         *qumulo.Quota
	quotaErr      error
	aggregateErr  error
	physicalCalls atomic.Int32
}

func (b *capacityProbeBackend) ClusterCapacity(context.Context) (ClusterCapacity, error) {
	b.physicalCalls.Add(1)
	return b.physical, b.physicalErr
}

func (b *capacityProbeBackend) GetQuota(context.Context, string) (*qumulo.Quota, error) {
	return b.quota, b.quotaErr
}

func (b *capacityProbeBackend) SnapshotAggregates(context.Context, string, string) (restoreAggregates, error) {
	if b.aggregateErr != nil {
		return restoreAggregates{}, b.aggregateErr
	}
	return restoreAggregates{Capacity: b.snapshotUsage, HasCapacity: true}, nil
}

type countingCapacityConnector struct {
	backend storageBackend
	calls   atomic.Int32
}

func (c *countingCapacityConnector) Connect(context.Context, string, string, map[string]string) (storageBackend, error) {
	c.calls.Add(1)
	return c.backend, nil
}

func TestProductionCapacityProbeUsesQuotaHeadroomAndTopology(t *testing.T) {
	cfg := capacityTestConfig()
	backend := &capacityProbeBackend{
		fakeBackend: &fakeBackend{attrs: &qumulo.FileAttributes{ID: "base-id", Path: "/tenant/nfs"}, snapshotUsage: 450},
		physical:    ClusterCapacity{TotalBytes: 1000, FreeBytes: 800, UsedBytes: 200},
		quota:       &qumulo.Quota{ID: "base-id", Limit: 500},
	}
	connector := &countingCapacityConnector{backend: backend}
	d := New(cfg, nil)
	d.connector = connector
	reporter := NewCapacityReporter(newQumuloClusterCapacityProbe(d))
	reporter.Config = &cfg
	reporter.ReservePercent = 0
	request := &csi.GetCapacityRequest{Parameters: map[string]string{"protocol": "nfs", "basePath": "/tenant"}}
	response, err := reporter.GetCapacity(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if response.GetAvailableCapacity() != 50 || response.GetMaximumVolumeSize().GetValue() != 50 {
		t.Fatalf("quota-limited response = %+v, want available/max 50", response)
	}
	if got := connector.calls.Load(); got != 1 {
		t.Fatalf("backend connections = %d, want 1", got)
	}

	topologyRequest := &csi.GetCapacityRequest{
		Parameters:         map[string]string{"protocol": "nfs", "basePath": "/tenant"},
		AccessibleTopology: &csi.Topology{Segments: map[string]string{"zone": "unsupported"}},
	}
	response, err = reporter.GetCapacity(context.Background(), topologyRequest)
	if err != nil {
		t.Fatal(err)
	}
	if response.GetAvailableCapacity() != 0 {
		t.Fatalf("unsupported topology capacity = %d, want 0", response.GetAvailableCapacity())
	}
	if got := connector.calls.Load(); got != 1 {
		t.Fatalf("unsupported topology contacted default array; connections = %d", got)
	}

	backend.physical = ClusterCapacity{TotalBytes: 1000, FreeBytes: 1000, UsedBytes: 0}
	backend.snapshotUsage = 450
	emptyReporter := NewCapacityReporter(newQumuloClusterCapacityProbe(d))
	emptyReporter.Config = &cfg
	emptyReporter.ReservePercent = 0
	response, err = emptyReporter.GetCapacity(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if response.GetAvailableCapacity() != 50 {
		t.Fatalf("known-zero physical usage with quota capacity = %d, want 50", response.GetAvailableCapacity())
	}
}

func TestProductionCapacityProbeMissingQuotaAndFailures(t *testing.T) {
	cfg := capacityTestConfig()
	backend := &capacityProbeBackend{
		fakeBackend: &fakeBackend{attrs: &qumulo.FileAttributes{ID: "base-id"}},
		physical:    ClusterCapacity{TotalBytes: 1000, FreeBytes: 800, UsedBytes: 200},
		quotaErr:    &qumulo.APIError{StatusCode: http.StatusNotFound, ErrorClass: qumulo.ErrClassRESTNotFound},
	}
	d := New(cfg, nil)
	d.connector = storageBackendConnector{backend: backend}
	newReporter := func() *CapacityReporter {
		r := NewCapacityReporter(newQumuloClusterCapacityProbe(d))
		r.Config = &cfg
		r.ReservePercent = 0
		return r
	}
	request := &csi.GetCapacityRequest{Parameters: map[string]string{"protocol": "nfs"}}
	response, err := newReporter().GetCapacity(context.Background(), request)
	if err != nil || response.GetAvailableCapacity() != 800 {
		t.Fatalf("missing quota response = %+v err=%v, want physical free 800", response, err)
	}

	backend.quotaErr = nil
	backend.quota = &qumulo.Quota{ID: "base-id", Limit: 500}
	backend.aggregateErr = errors.New("usage unavailable")
	if _, err := newReporter().GetCapacity(context.Background(), request); status.Code(err) != codes.Unavailable {
		t.Fatalf("aggregate failure code=%s err=%v, want Unavailable", status.Code(err), err)
	}
	backend.aggregateErr = nil
	backend.snapshotUsage = 450
	response, err = newReporter().GetCapacity(context.Background(), request)
	if err != nil || response.GetAvailableCapacity() != 50 {
		t.Fatalf("retry after aggregate recovery response=%+v err=%v", response, err)
	}
}

func TestQumuloBackendClusterCapacityDecodesCoreResponse(t *testing.T) {
	want := ClusterCapacity{TotalBytes: 1000, FreeBytes: 800, UsedBytes: 200, UsedBytesSet: true}
	for _, tc := range []struct {
		name    string
		body    string
		want    ClusterCapacity
		wantErr bool
	}{
		{
			name: "documented Core fields",
			body: `{"block_size_bytes":4096,"total_size_bytes":"1000","free_size_bytes":"800","snapshot_size_bytes":"50","portal_cache_size_bytes":"0"}`,
			want: want,
		},
		{
			name: "documented fields win over aliases",
			body: `{"total":"7","free":"7","total_size_bytes":"1000","free_size_bytes":"800"}`,
			want: want,
		},
		{name: "short aliases", body: `{"capacity":"1000","free":800,"used":"200"}`, want: want},
		{name: "missing total", body: `{"free_size_bytes":"800"}`, wantErr: true},
		{name: "missing free", body: `{"total_size_bytes":"1000"}`, wantErr: true},
		{name: "malformed total", body: `{"total_size_bytes":"lots","free_size_bytes":"800"}`, wantErr: true},
		{name: "negative free", body: `{"total_size_bytes":"1000","free_size_bytes":"-1"}`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// The documented endpoint has no trailing slash.
				if r.Method != http.MethodGet || r.URL.Path != "/v1/file-system" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: server.URL, Credentials: qumulo.Credentials{Token: "test"}})
			if err != nil {
				t.Fatal(err)
			}
			capacity, err := (&qumuloBackend{conn: conn}).ClusterCapacity(context.Background())
			if (err != nil) != tc.wantErr {
				t.Fatalf("ClusterCapacity err = %v, wantErr %v", err, tc.wantErr)
			}
			if capacity != tc.want {
				t.Fatalf("decoded capacity = %+v, want %+v", capacity, tc.want)
			}
		})
	}
}

func TestProductionCapacityProbeWiringIsConfigurable(t *testing.T) {
	cfg := capacityTestConfig()
	cfg.Name = DefaultDriverName
	cfg.Mode = "controller"
	cfg.HandleKey = testHandleKey
	cfg.CapacityProbeEnabled = true
	d := New(cfg, nil)
	if d.clusterCapacityProbe() == nil {
		t.Fatal("production capacity toggle did not install a Qumulo probe")
	}
	capabilities, err := d.ControllerGetCapabilities(context.Background(), &csi.ControllerGetCapabilitiesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if !hasControllerCapability(capabilities, csi.ControllerServiceCapability_RPC_GET_CAPACITY) {
		t.Fatal("production capacity probe did not advertise GET_CAPACITY")
	}
}
