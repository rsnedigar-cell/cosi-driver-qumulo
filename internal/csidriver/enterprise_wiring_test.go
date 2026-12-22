package csidriver

import (
	"context"
	"encoding/base64"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/journal"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func enterpriseTestConfig() Config {
	return Config{
		Name: DefaultDriverName, Version: "test", Address: DefaultControllerAddr, Mode: "controller",
		Endpoint: "qumulo.example.com", DataServer: "qumulo.example.com", RESTPort: DefaultRESTPort,
		BasePath: "/volumes", VersionFloor: DefaultVersionFloor, HandleKey: testHandleKey,
	}
}

func enterpriseCreateRequest() *csi.CreateVolumeRequest {
	return &csi.CreateVolumeRequest{
		Name: "claim", VolumeCapabilities: []*csi.VolumeCapability{mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER)},
		Parameters: map[string]string{
			"protocol": "nfs", "allowedNetworks": "192.0.2.0/24", "directoryMode": "0770",
			"csi.storage.k8s.io/pvc/namespace": "team-a",
		},
		CapacityRange: &csi.CapacityRange{RequiredBytes: 1 << 30},
	}
}

type journalObservedBackend struct {
	*fakeBackend
	store      journal.Store
	sawClaimed atomic.Bool
}

func (b *journalObservedBackend) EnsureOwnedDirectory(ctx context.Context, fsPath, expectedID string) (*qumulo.FileAttributes, error) {
	records, err := b.store.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	for _, rec := range records {
		if rec.Kind == journal.OpCreateVolume && rec.State == journal.StatePending && rec.OwnerID != "" && time.Now().Before(rec.LeaseUntil) {
			b.sawClaimed.Store(true)
		}
	}
	return b.fakeBackend.EnsureOwnedDirectory(ctx, fsPath, expectedID)
}

func TestCSIJournalIntentPrecedesMutationAndCompletes(t *testing.T) {
	store := journal.NewMemoryStore()
	backend := &journalObservedBackend{fakeBackend: &fakeBackend{}, store: store}
	d, err := NewWithEnterpriseOptions(enterpriseTestConfig(), nil, EnterpriseOptions{JournalStore: store})
	if err != nil {
		t.Fatal(err)
	}
	d.connector = storageBackendConnector{backend: backend}
	req := enterpriseCreateRequest()
	req.Secrets = map[string]string{"qumuloToken": "placeholder"}
	if _, err := d.CreateVolume(context.Background(), req); err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	if !backend.sawClaimed.Load() {
		t.Fatal("backend mutation ran before a leased durable journal intent")
	}
	records, err := store.ListAll(context.Background())
	if err != nil || len(records) != 1 {
		t.Fatalf("journal records=%v err=%v, want one", records, err)
	}
	rec := records[0]
	if rec.State != journal.StateCommitted {
		t.Fatalf("journal state=%s, want committed", rec.State)
	}
	raw, err := base64.StdEncoding.DecodeString(rec.Metadata[journalRequestMetadataKey])
	if err != nil {
		t.Fatal(err)
	}
	persisted := &csi.CreateVolumeRequest{}
	if err := proto.Unmarshal(raw, persisted); err != nil {
		t.Fatal(err)
	}
	if len(persisted.Secrets) != 0 {
		t.Fatal("request credentials were persisted in the journal")
	}
	if _, err := d.CreateVolume(context.Background(), req); err != nil {
		t.Fatalf("idempotent retry: %v", err)
	}
	if records, _ := store.ListAll(context.Background()); len(records) != 1 {
		t.Fatalf("retry created %d intents, want one", len(records))
	}
}

func TestCSIJournalStartupRecoveryReplaysOrphan(t *testing.T) {
	store := journal.NewMemoryStore()
	d, err := NewWithEnterpriseOptions(enterpriseTestConfig(), nil, EnterpriseOptions{JournalStore: store})
	if err != nil {
		t.Fatal(err)
	}
	backend := &fakeBackend{}
	d.connector = storageBackendConnector{backend: backend}
	req := enterpriseCreateRequest()
	metadata, id, err := d.journalMetadata(req)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Minute)
	if err := store.PutIntent(context.Background(), journal.IntentRecord{
		ID: id, Kind: journal.OpCreateVolume, State: journal.StatePending,
		ResourceKey: req.Name, Metadata: metadata, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.InitializeEnterprise(context.Background()); err != nil {
		t.Fatalf("InitializeEnterprise: %v", err)
	}
	rec, err := store.GetIntent(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != journal.StateCommitted || backend.directory == "" {
		t.Fatalf("orphan was not recovered: state=%s attempt=%d last=%q directory=%q", rec.State, rec.Attempt, rec.LastError, backend.directory)
	}
}

func TestCSIEnterpriseOptInsAndDatasetUsesRealBackend(t *testing.T) {
	cfg := enterpriseTestConfig()
	d, err := NewWithEnterpriseOptions(cfg, nil, EnterpriseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if d.enterprise.tracer != nil || d.enterprise.guardrails != nil || d.enterprise.journalStore != nil || d.DatasetBinder() != nil {
		t.Fatal("default configuration enabled an enterprise module")
	}
	if _, ok := driverShowbacks.Load(d); ok {
		t.Fatal("default configuration initialized showback")
	}

	cfg.TracingEnabled = true
	cfg.TraceExporter = "memory"
	cfg.ShowbackEnabled = true
	d, err = NewWithEnterpriseOptions(cfg, nil, EnterpriseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if d.enterprise.tracer == nil {
		t.Fatal("tracing toggle did not construct a tracer")
	}
	if _, ok := driverShowbacks.Load(d); !ok {
		t.Fatal("showback toggle did not register its collector")
	}

	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, Credentials: qumulo.Credentials{Token: "placeholder"}})
	if err != nil {
		t.Fatal(err)
	}
	cfg.DatasetEnabled = true
	cfg.DatasetStateDir = filepath.Join(t.TempDir(), "bindings")
	d, err = NewWithEnterpriseOptions(cfg, nil, EnterpriseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d.connector = storageBackendConnector{backend: &qumuloBackend{conn: conn}}
	if err := d.InitializeEnterprise(context.Background()); err != nil {
		t.Fatalf("InitializeEnterprise(dataset): %v", err)
	}
	if d.DatasetBinder() == nil {
		t.Fatal("dataset toggle constructed a nil binder")
	}
}

func TestCSIGuardrailsUseLiveRequestAndTLSFacts(t *testing.T) {
	cfg := enterpriseTestConfig()
	cfg.GuardrailsEnabled = true
	var probes atomic.Int32
	d, err := NewWithEnterpriseOptions(cfg, nil, EnterpriseOptions{
		NegotiatedTLSVersion: func(context.Context) (string, error) {
			probes.Add(1)
			return "1.3", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	backend := &fakeBackend{}
	d.connector = storageBackendConnector{backend: backend}
	req := enterpriseCreateRequest()
	if _, err := d.CreateVolume(context.Background(), req); err != nil {
		t.Fatalf("compliant CreateVolume: %v", err)
	}
	if probes.Load() != 1 {
		t.Fatalf("live TLS probes=%d, want 1", probes.Load())
	}
	if pending := d.enterprise.guardrails.PendingQuotaBytes("team-a"); pending != 0 {
		t.Fatalf("quota reservation leaked after outcome: %d", pending)
	}

	insecure := enterpriseCreateRequest()
	insecure.Name = "world-writable"
	insecure.Parameters["directoryMode"] = "0777"
	if _, err := d.CreateVolume(context.Background(), insecure); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("world-writable guardrail error=%v, want PermissionDenied", err)
	}
	missingNamespace := enterpriseCreateRequest()
	missingNamespace.Name = "missing-namespace"
	delete(missingNamespace.Parameters, "csi.storage.k8s.io/pvc/namespace")
	if _, err := d.CreateVolume(context.Background(), missingNamespace); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing live namespace error=%v, want InvalidArgument", err)
	}
}

func TestRemoteJournalRequiresQualifiedConditionalWrites(t *testing.T) {
	cfg := enterpriseTestConfig()
	cfg.JournalRemoteDir = "/journal/csi"
	if err := cfg.Validate(); err == nil {
		t.Fatal("remote journal validated without PolicyIfMatchVerified")
	}
	cfg.PolicyIfMatchVerified = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("qualified remote journal rejected: %v", err)
	}
}

func TestJournalPermanentFailureDoesNotHideOriginalError(t *testing.T) {
	store := journal.NewMemoryStore()
	d, err := NewWithEnterpriseOptions(enterpriseTestConfig(), nil, EnterpriseOptions{JournalStore: store})
	if err != nil {
		t.Fatal(err)
	}
	d.connector = fakeConnector{backend: &fakeBackend{}}
	req := enterpriseCreateRequest()
	req.Name = ""
	_, firstErr := d.CreateVolume(context.Background(), req)
	_, secondErr := d.CreateVolume(context.Background(), req)
	if status.Code(firstErr) != codes.InvalidArgument || status.Code(secondErr) != codes.InvalidArgument {
		t.Fatalf("errors=%v/%v, want InvalidArgument both times", firstErr, secondErr)
	}
}
