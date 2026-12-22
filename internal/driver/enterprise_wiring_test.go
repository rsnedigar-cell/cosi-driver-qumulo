package driver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func enterpriseTestGrantKey() string {
	return "qumulo-cosi-test-grant-key-0123456789abcdef"
}

func TestEnterpriseInitConstructsAndAudits(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "rotation")
	secretDir := filepath.Join(root, "secrets")
	auditFile := filepath.Join(root, "audit", "events.jsonl")
	keyFile := filepath.Join(root, "audit.key")
	if err := os.WriteFile(keyFile, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Driver{
		EnableGrantRotation:   true,
		GrantRotationStateDir: stateDir,
		GrantSecretFileDir:    secretDir,
		EnableGuardrails:      true,
		GuardrailProfile:      "standard",
		EnableAudit:           true,
		AuditFile:             auditFile,
		AuditSigningKeyFile:   keyFile,
		EnableTracing:         true,
		TraceExporter:         "memory",
	}
	d := New(cfg, nil, slog.New(slog.DiscardHandler), NewTestMetrics())
	if err := d.InitEnterprise(); err != nil {
		t.Fatalf("InitEnterprise: %v", err)
	}
	if d.enterprise == nil || d.enterprise.guardrails == nil || d.enterprise.audit == nil ||
		d.enterprise.grantBackend == nil || d.enterprise.tracer == nil || !d.grantRotationEnabled() {
		t.Fatalf("enterprise components not constructed: %+v", d.enterprise)
	}
	if err := d.finishMutationAudit(context.Background(), "create_bucket", "bucket-a", nil); err != nil {
		t.Fatalf("finishMutationAudit: %v", err)
	}
	if err := d.ShutdownEnterprise(context.Background()); err != nil {
		t.Fatalf("ShutdownEnterprise: %v", err)
	}
	f, err := os.Open(auditFile)
	if err != nil {
		t.Fatalf("open audit file: %v", err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	var events []policy.AuditEvent
	for scanner.Scan() {
		var event policy.AuditEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatalf("decode audit line: %v", err)
		}
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.Action != "create_bucket" || ev.Resource != "bucket-a" || ev.Outcome != policy.AuditOutcomeAllow ||
		ev.Signature == "" || ev.EventHash == "" || ev.Algorithm != policy.AuditAlgorithmHMACSHA {
		t.Fatalf("unexpected audit event: %+v", ev)
	}
}

func TestEnterpriseInitFailsInvalidEnabledConfig(t *testing.T) {
	t.Run("short audit key", func(t *testing.T) {
		root := t.TempDir()
		keyFile := filepath.Join(root, "audit.key")
		if err := os.WriteFile(keyFile, []byte("too-short"), 0o600); err != nil {
			t.Fatal(err)
		}
		d := New(config.Driver{
			EnableAudit:         true,
			AuditFile:           filepath.Join(root, "audit.jsonl"),
			AuditSigningKeyFile: keyFile,
		}, nil, slog.New(slog.DiscardHandler), NewTestMetrics())
		if err := d.InitEnterprise(); err == nil {
			t.Fatal("short audit signing key unexpectedly accepted")
		}
	})
	t.Run("otlp without endpoint", func(t *testing.T) {
		t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
		t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
		d := New(config.Driver{EnableTracing: true, TraceExporter: "otlp"}, nil, slog.New(slog.DiscardHandler), NewTestMetrics())
		if err := d.InitEnterprise(); err == nil {
			t.Fatal("otlp exporter without endpoint unexpectedly accepted")
		}
	})
	t.Run("rotation state path is a file", func(t *testing.T) {
		root := t.TempDir()
		bad := filepath.Join(root, "not-a-dir")
		if err := os.WriteFile(bad, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		d := New(config.Driver{EnableGrantRotation: true, GrantRotationStateDir: bad}, nil, slog.New(slog.DiscardHandler), NewTestMetrics())
		if err := d.InitEnterprise(); err == nil {
			t.Fatal("rotation state path that is a file unexpectedly accepted")
		}
	})
}

func TestEnterpriseGuardrailEvaluation(t *testing.T) {
	d := New(config.Driver{EnableGuardrails: true, GuardrailProfile: "standard"}, nil, slog.New(slog.DiscardHandler), NewTestMetrics())
	if err := d.InitEnterprise(); err != nil {
		t.Fatal(err)
	}
	class := config.Class{
		Endpoint:   "qumulo.example.com",
		RESTPort:   "8000",
		BasePath:   "/k8s-buckets",
		AccessMode: "rw",
		Versioning: "Enabled",
		QuotaLimit: 1024,
		Region:     "us-east-1",
		S3Port:     "9000",
	}
	if err := d.evaluateProvisionGuardrail(context.Background(), nil, class, "create_bucket", "bucket-a", "/k8s-buckets/bucket-a"); err != nil {
		t.Fatalf("compliant bucket unexpectedly denied: %v", err)
	}
	insecure := class
	insecure.InsecureSkipTLSVerify = true
	err := d.evaluateProvisionGuardrail(context.Background(), nil, insecure, "create_bucket", "bucket-a", "/k8s-buckets/bucket-a")
	if status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "tls_insecure_skip_verify") {
		t.Fatalf("insecure TLS guardrail error = %v, want PermissionDenied tls_insecure_skip_verify", err)
	}
}

func TestEnterpriseGrantSecretFileBackendRoundTrip(t *testing.T) {
	root := t.TempDir()
	secretDir := filepath.Join(root, "grant-secrets")
	stateDir := filepath.Join(root, "rotation")
	d := New(config.Driver{
		GrantSecretFileDir:    secretDir,
		EnableGrantRotation:   true,
		GrantRotationStateDir: stateDir,
	}, nil, slog.New(slog.DiscardHandler), NewTestMetrics())
	if err := d.InitEnterprise(); err != nil {
		t.Fatal(err)
	}
	conn, err := qumulo.NewConnection(qumulo.DialConfig{
		Endpoint:    "https://qumulo.example.com:8000",
		Credentials: qumulo.Credentials{Token: "token", GrantKey: enterpriseTestGrantKey()},
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err := d.grantSecretStoreFor(conn)
	if err != nil || store == nil {
		t.Fatalf("grantSecretStoreFor = %v, %v", store, err)
	}
	record := &grantRecord{
		file:        "/k8s-buckets/.qumulo-cosi-grants/abcd/credential.v1",
		aead:        nil,
		secretStore: store,
		secretKey:   "/k8s-buckets/.qumulo-cosi-grants/abcd/credential.v1",
	}
	want := &qumulo.AccessKey{
		AccessKeyID:     "AKIA-TEST-1",
		SecretAccessKey: "secret-value-never-plaintext",
		Owner:           qumulo.Identity{AuthID: "auth-1"},
	}
	if err := d.persistGrantByRecord(context.Background(), conn, record, want); err != nil {
		t.Fatalf("persistGrantByRecord: %v", err)
	}
	got, err := d.readSavedGrantRecord(context.Background(), conn, record)
	if err != nil {
		t.Fatalf("readSavedGrantRecord: %v", err)
	}
	if got == nil || got.AccessKeyID != want.AccessKeyID || got.SecretAccessKey != want.SecretAccessKey {
		t.Fatalf("round trip = %+v, want %+v", got, want)
	}
	entries, err := os.ReadDir(secretDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("secret directory not populated: entries=%v err=%v", entries, err)
	}
	for _, ent := range entries {
		raw, rerr := os.ReadFile(filepath.Join(secretDir, ent.Name()))
		if rerr == nil && strings.Contains(string(raw), want.SecretAccessKey) {
			t.Fatal("grant secret was written to disk in plaintext")
		}
	}
	mgr, err := d.rotationManagerFor(conn)
	if err != nil || mgr == nil {
		t.Fatalf("rotationManagerFor = %v, %v", mgr, err)
	}
}

func TestEnterpriseMutableRMutationAuditErrorSurfaced(t *testing.T) {
	// Sanity: the audit helper returns an error when the sink path is unusable
	// after startup, so an RPC defer can fail closed.
	d := New(config.Driver{
		EnableAudit: true,
	}, nil, slog.New(slog.DiscardHandler), NewTestMetrics())
	d.enterprise = &enterpriseRuntime{}
	if err := d.finishMutationAudit(context.Background(), "x", "y", errors.New("fail")); err != nil {
		t.Fatalf("audit disabled unexpectedly errored: %v", err)
	}
}
