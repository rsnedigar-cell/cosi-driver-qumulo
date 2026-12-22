package driver_test

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/driver"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
	fakequmulo "github.com/rsnedigar-cell/cosi-driver-qumulo/test/fake_qumulo"
)

func newDriverWithSecrets(t *testing.T, fq *fakequmulo.Server, secrets map[string][]byte, mutate func(*config.Driver)) *driver.Driver {
	t.Helper()
	cfg := testDriverConfig(t, fq)
	if mutate != nil {
		mutate(&cfg)
	}
	return driver.New(cfg, staticSecrets(secrets), testLogger(), driver.NewTestMetrics())
}

func enterpriseGrantKeyString() string {
	return "qumulo-cosi-test-grant-key-0123456789abcdef"
}

func TestRuntimeAuditRecordsMutatingRPCs(t *testing.T) {
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	root := t.TempDir()
	auditFile := filepath.Join(root, "audit.jsonl")
	keyFile := filepath.Join(root, "audit.key")
	if err := os.WriteFile(keyFile, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := newTestDriver(t, fq, func(cfg *config.Driver) {
		cfg.EnableAudit = true
		cfg.AuditFile = auditFile
		cfg.AuditSigningKeyFile = keyFile
	})
	params := baseParams(fq)
	if _, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-audit", Parameters: params}); err != nil {
		t.Fatalf("create with audit: %v", err)
	}
	f, err := os.Open(auditFile)
	if err != nil {
		t.Fatalf("open audit file: %v", err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	var events []policy.AuditEvent
	for scanner.Scan() {
		var ev policy.AuditEvent
		if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		events = append(events, ev)
	}
	if len(events) == 0 {
		t.Fatal("no audit events appended for mutating RPC")
	}
	found := false
	for _, ev := range events {
		if ev.Action == "create_bucket" && ev.Signature != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("create_bucket audit event missing: %+v", events)
	}
}

func TestRuntimeGuardrailsEvaluateBeforeMutation(t *testing.T) {
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	d := newTestDriver(t, fq, func(cfg *config.Driver) {
		cfg.EnableGuardrails = true
		cfg.GuardrailProfile = "standard"
	})
	params := baseParams(fq)
	if _, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-guard-ok", Parameters: params}); err != nil {
		t.Fatalf("compliant create denied: %v", err)
	}
	if _, ok := fq.Buckets["bc-guard-ok"]; !ok {
		t.Fatal("compliant bucket was not created")
	}

	// A driver configured to skip TLS verification is denied by the standard
	// profile before any bucket mutation occurs.
	dInsecure := newTestDriver(t, fq, func(cfg *config.Driver) {
		cfg.EnableGuardrails = true
		cfg.GuardrailProfile = "standard"
		cfg.InsecureSkipTLS = true
	})
	paramsInsecure := baseParams(fq)
	if _, err := dInsecure.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-guard-deny", Parameters: paramsInsecure}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("insecure create error = %v, want PermissionDenied", err)
	}
	if _, ok := fq.Buckets["bc-guard-deny"]; ok {
		t.Fatal("guardrail denial still created bucket")
	}
}

func TestRuntimeGrantSecretFileAndRotationWiring(t *testing.T) {
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	root := t.TempDir()
	secretDir := filepath.Join(root, "grant-secrets")
	stateDir := filepath.Join(root, "rotation")
	dGrantKey := newDriverWithSecrets(t, fq, map[string][]byte{
		"token":     []byte(fq.Token),
		"grant.key": []byte(enterpriseGrantKeyString()),
	}, func(cfg *config.Driver) {
		cfg.GrantSecretFileDir = secretDir
		cfg.EnableGrantRotation = true
		cfg.GrantRotationStateDir = stateDir
		cfg.RequireDedicatedGrantKey = true
	})

	params := baseParams(fq)
	created, err := dGrantKey.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-rot", Parameters: params})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	params["accessMode"] = "rw"
	grant, err := dGrantKey.DriverGrantBucketAccess(context.Background(), &cosi.DriverGrantBucketAccessRequest{
		BucketId:           created.BucketId,
		Name:               "rot-access",
		AuthenticationType: cosi.AuthenticationType_Key,
		Parameters:         params,
	})
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	acct := grant.GetAccountId()
	creds := grant.GetCredentials()[naming.S3ProtocolKey].GetSecrets()
	if creds[naming.SecretAccessKeyID] == "" || creds[naming.SecretAccessSecretKey] == "" {
		t.Fatalf("grant response missing credentials: %+v", grant)
	}
	entries, err := os.ReadDir(secretDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("secret backend not populated: entries=%v err=%v", entries, err)
	}
	rotEntries, err := os.ReadDir(stateDir)
	if err != nil || len(rotEntries) == 0 {
		t.Fatalf("rotation state not populated: entries=%v err=%v", rotEntries, err)
	}
	// The sealed grant record must not contain the delivered secret.
	for _, ent := range rotEntries {
		raw, rerr := os.ReadFile(filepath.Join(stateDir, ent.Name()))
		if rerr == nil && strings.Contains(string(raw), creds[naming.SecretAccessSecretKey]) {
			t.Fatal("rotation state stored grant secret in plaintext")
		}
	}
	if _, err := dGrantKey.DriverRevokeBucketAccess(context.Background(), &cosi.DriverRevokeBucketAccessRequest{
		BucketId:            created.BucketId,
		AccountId:           acct,
		RevokeAccessContext: params,
	}); err != nil {
		t.Fatalf("revoke: %v", err)
	}
}
