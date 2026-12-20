package fakequmulo_test

import (
	"context"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/driver"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
	fakequmulo "github.com/rsnedigar-cell/cosi-driver-qumulo/test/fake_qumulo"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"
)

type intentSecrets string

func (s intentSecrets) GetSecret(context.Context, string, string) (map[string][]byte, error) {
	return map[string][]byte{"token": []byte(s)}, nil
}

func TestDriverCreateIntentSurvivesRestart(t *testing.T) {
	fq := fakequmulo.New711()
	defer fq.Close()
	var failDelete atomic.Bool
	failDelete.Store(true)
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failDelete.Load() && r.Method == http.MethodDelete && r.URL.Path == "/v1/s3/buckets/bc-intent" {
			http.Error(w, `{"error_class":"internal_error"}`, http.StatusServiceUnavailable)
			return
		}
		fq.Config.Handler.ServeHTTP(w, r)
	}))
	defer proxy.Close()
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Driver{
		PolicyIfMatchVerified: true, // This fixture enforces stale If-Match conflicts.
		Name:                  naming.DriverName, DefaultEndpoint: proxy.URL, DefaultS3Port: "9000",
		DefaultRegion: "us-east-1", DefaultBasePath: "/k8s-buckets", VersionFloor: "7.2.0",
		DriverNamespace: "qumulo-cosi", CAFile: caPath, CredentialsSecretName: "creds",
	}
	newDriver := func() *driver.Driver {
		return driver.New(cfg, intentSecrets(fq.Token), slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})), driver.NewTestMetrics())
	}
	req := &cosi.DriverCreateBucketRequest{Name: "bc-intent", Parameters: map[string]string{
		"endpoint": proxy.URL, "restPort": "", "credentialsSecretName": "creds",
		"credentialsSecretNamespace": "qumulo-cosi", "basePath": "/k8s-buckets", "region": "us-east-1",
	}}
	fq.FailPolicyPut = true
	if _, err := newDriver().DriverCreateBucket(context.Background(), req); err == nil {
		t.Fatal("expected failed policy write")
	}
	prefix := "/k8s-buckets/.qumulo-cosi-create-intents/bc-intent."
	var intentPath, intentID string
	for path, id := range fq.Files {
		if strings.HasPrefix(path, prefix) {
			intentPath, intentID = path, id
		}
	}
	if intentID == "" {
		t.Fatalf("durable intent missing after failed rollback: %v", fq.Files)
	}
	fq.FailPolicyPut = false
	failDelete.Store(false)
	if _, err := newDriver().DriverCreateBucket(context.Background(), req); err != nil {
		t.Fatalf("restart recovery: %v", err)
	}
	if _, exists := fq.Files[intentPath]; exists {
		t.Fatalf("recovered create did not remove intent %q (%s)", intentPath, intentID)
	}
}
