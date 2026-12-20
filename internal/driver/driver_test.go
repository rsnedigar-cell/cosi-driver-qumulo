package driver_test

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/driver"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
	fakequmulo "github.com/rsnedigar-cell/cosi-driver-qumulo/test/fake_qumulo"
)

type staticSecrets map[string][]byte

func (s staticSecrets) GetSecret(context.Context, string, string) (map[string][]byte, error) {
	return s, nil
}

// writeFakeCA writes the fake cluster's self-signed certificate as the
// driver-level QUMULO_CA_FILE, so every RPC verifies TLS with one trust
// bundle (no class-only TLS bypass).
func writeFakeCA(t *testing.T, fq *fakequmulo.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "qumulo-ca.pem")
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fq.Certificate().Raw})
	if err := os.WriteFile(path, block, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func testDriverConfig(t *testing.T, fq *fakequmulo.Server) config.Driver {
	t.Helper()
	return config.Driver{
		PolicyIfMatchVerified: true, // This fixture enforces stale If-Match conflicts.
		Name:                  naming.DriverName,
		DefaultEndpoint:       fq.URL,
		DefaultRESTPort:       "",
		DefaultS3Port:         "9000",
		DefaultRegion:         "us-east-1",
		DefaultBasePath:       "/k8s-buckets",
		VersionFloor:          "7.2.0",
		DriverNamespace:       "qumulo-cosi",
		CAFile:                writeFakeCA(t, fq),
		CredentialsSecretName: "creds",
	}
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}

// newTestDriver builds a fresh Driver instance (a "restarted" process: new
// connection cache and no in-memory create state) bound to fq.
func newTestDriver(t *testing.T, fq *fakequmulo.Server, mutate func(*config.Driver)) *driver.Driver {
	t.Helper()
	cfg := testDriverConfig(t, fq)
	if mutate != nil {
		mutate(&cfg)
	}
	return driver.New(cfg, staticSecrets{"token": []byte(fq.Token)}, testLogger(), driver.NewTestMetrics())
}

func baseParams(fq *fakequmulo.Server) map[string]string {
	return map[string]string{
		"endpoint":                   fq.URL,
		"restPort":                   "",
		"credentialsSecretName":      "creds",
		"credentialsSecretNamespace": "qumulo-cosi",
		"basePath":                   "/k8s-buckets",
		"region":                     "us-east-1",
	}
}

func harness(t *testing.T) (*driver.Driver, *fakequmulo.Server, map[string]string) {
	t.Helper()
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	// httptest TLS server uses a random port in the URL; restPort empty keeps it.
	return newTestDriver(t, fq, nil), fq, baseParams(fq)
}

func TestIdentity(t *testing.T) {
	d, _, _ := harness(t)
	resp, err := d.DriverGetInfo(context.Background(), &cosi.DriverGetInfoRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Name != naming.DriverName {
		t.Fatalf("got %q", resp.Name)
	}
}

func TestCreateDeleteBucket_Idempotent(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	req := &cosi.DriverCreateBucketRequest{Name: "bc-photos-claim", Parameters: params}
	r1, err := d.DriverCreateBucket(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if r1.BucketId == "" || r1.BucketInfo.GetS3().GetSignatureVersion() != cosi.S3SignatureVersion_S3V4 {
		t.Fatalf("%+v", r1)
	}
	r2, err := d.DriverCreateBucket(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if r1.BucketId != r2.BucketId {
		t.Fatalf("idempotent mismatch %s vs %s", r1.BucketId, r2.BucketId)
	}
	if _, err := naming.ParseBucketID(r1.BucketId); err != nil {
		t.Fatal(err)
	}
	if len(fq.Buckets) != 1 {
		t.Fatalf("buckets=%d", len(fq.Buckets))
	}

	_, err = d.DriverDeleteBucket(ctx, &cosi.DriverDeleteBucketRequest{BucketId: r1.BucketId, DeleteContext: params})
	if err != nil {
		t.Fatal(err)
	}
	// second delete is success
	if _, err := d.DriverDeleteBucket(ctx, &cosi.DriverDeleteBucketRequest{BucketId: r1.BucketId, DeleteContext: params}); err != nil {
		t.Fatal(err)
	}
}

func TestCreateBucket_BucketPrefixApplied(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	params["bucketPrefix"] = "team-"
	resp, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-aabbcc", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	id, err := naming.ParseBucketID(resp.BucketId)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id.BucketName, "team-") {
		t.Fatalf("bucketPrefix not applied: %q", id.BucketName)
	}
	if _, ok := fq.Buckets[id.BucketName]; !ok {
		t.Fatalf("prefixed bucket missing: %v", fq.Buckets)
	}
	// Idempotent retry with the same prefix resolves to the same bucket.
	again, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-aabbcc", Parameters: params})
	if err != nil || again.BucketId != resp.BucketId {
		t.Fatalf("prefixed create not idempotent: %v %q vs %q", err, again.GetBucketId(), resp.BucketId)
	}
}

func TestDelete_NotEmpty(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-full", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := naming.ParseBucketID(created.BucketId)
	fq.MarkNotEmpty(id.BucketName)
	_, err = d.DriverDeleteBucket(ctx, &cosi.DriverDeleteBucketRequest{BucketId: created.BucketId, DeleteContext: params})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("got %v", err)
	}
}

func TestDelete_AbortUploadsThenSucceed(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-mpu", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := naming.ParseBucketID(created.BucketId)
	fq.SeedUpload(id.BucketName, "upload-1")
	if _, err := d.DriverDeleteBucket(ctx, &cosi.DriverDeleteBucketRequest{BucketId: created.BucketId, DeleteContext: params}); err != nil {
		t.Fatal(err)
	}
}

func TestDelete_RefusesReusedRootIdentity(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-reused-root", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	id, err := naming.ParseBucketID(created.BucketId)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate the original filesystem object being removed and its path
	// reused while a stale COSI delete is still retrying.
	fq.Files[id.RootPath] = "replacement-file-id"
	_, err = d.DriverDeleteBucket(ctx, &cosi.DriverDeleteBucketRequest{BucketId: created.BucketId, DeleteContext: params})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("want FailedPrecondition for reused root, got %v", err)
	}
	if _, ok := fq.Buckets[id.BucketName]; !ok {
		t.Fatal("identity mismatch deleted the replacement bucket")
	}
	_, err = d.DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{
		BucketId: created.BucketId, Name: "stale-access", AuthenticationType: cosi.AuthenticationType_Key, Parameters: params,
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("want FailedPrecondition for grant to reused root, got %v", err)
	}
	if len(fq.Users) != 0 {
		t.Fatal("identity mismatch created a user before rejecting stale grant")
	}
}

func TestDelete_RejectsClassEndpointMismatch(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-endpoint-binding", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	wrong := make(map[string]string, len(params))
	for k, v := range params {
		wrong[k] = v
	}
	wrong["endpoint"] = "other-cluster.example"
	_, err = d.DriverDeleteBucket(ctx, &cosi.DriverDeleteBucketRequest{BucketId: created.BucketId, DeleteContext: wrong})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("want InvalidArgument for endpoint mismatch, got %v", err)
	}
	if len(fq.Buckets) != 1 {
		t.Fatal("endpoint mismatch mutated the original cluster")
	}
}

func TestGrantRevoke_SecretKeysAndIdempotentRevoke(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-grant", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	params["accessMode"] = "rw"
	g1, err := d.DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{
		BucketId:           created.BucketId,
		Name:               "photos-access",
		AuthenticationType: cosi.AuthenticationType_Key,
		Parameters:         params,
	})
	if err != nil {
		t.Fatal(err)
	}
	sec := g1.Credentials[naming.S3ProtocolKey].Secrets
	for _, k := range []string{naming.SecretAccessKeyID, naming.SecretAccessSecretKey, naming.SecretEndpoint, naming.SecretRegion} {
		if sec[k] == "" {
			t.Fatalf("missing secret %s: %#v", k, sec)
		}
	}
	if sec[naming.SecretRegion] != "us-east-1" {
		t.Fatalf("region %q", sec[naming.SecretRegion])
	}
	if _, err := naming.ParseAccountID(g1.AccountId); err != nil {
		t.Fatal(err)
	}
	// a retried grant returns the original secret
	g2, err := d.DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{
		BucketId:           created.BucketId,
		Name:               "photos-access",
		AuthenticationType: cosi.AuthenticationType_Key,
		Parameters:         params,
	})
	if err != nil {
		t.Fatal(err)
	}
	if g2.Credentials[naming.S3ProtocolKey].Secrets[naming.SecretAccessSecretKey] == "" {
		t.Fatal("replayed grant missing secret")
	}

	// policy has a statement, no Resource, and an auth_id principal (7.9.2.2)
	var stmts int
	for _, b := range fq.Buckets {
		if b.Policy != nil {
			stmts = len(b.Policy.Statement)
			for _, st := range b.Policy.Statement {
				if st.Resource != nil {
					t.Fatalf("policy Resource must be omitted: %#v", st.Resource)
				}
				if !strings.Contains(string(st.Principal), "auth_id:") {
					t.Fatalf("policy principal must use auth_id form: %s", st.Principal)
				}
			}
		}
	}
	if stmts != 1 {
		t.Fatalf("policy statements=%d", stmts)
	}
	foundUser := false
	for _, u := range fq.Users {
		foundUser = true
		if u.PrimaryGroup != "513" {
			t.Fatalf("primary_group=%q want 513", u.PrimaryGroup)
		}
	}
	if !foundUser {
		t.Fatal("expected driver-created user")
	}
	forged, err := naming.ParseAccountID(g1.AccountId)
	if err != nil {
		t.Fatal(err)
	}
	forged.Endpoint = "other-cluster.example"
	if _, err := d.DriverRevokeBucketAccess(ctx, &cosi.DriverRevokeBucketAccessRequest{
		BucketId:            created.BucketId,
		AccountId:           forged.String(),
		RevokeAccessContext: params,
	}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("cross-cluster account id was not rejected: %v", err)
	}
	if len(fq.Users) != 1 {
		t.Fatal("rejected cross-cluster revoke mutated the target cluster")
	}

	if _, err := d.DriverRevokeBucketAccess(ctx, &cosi.DriverRevokeBucketAccessRequest{
		BucketId:            created.BucketId,
		AccountId:           g1.AccountId,
		RevokeAccessContext: params,
	}); err != nil {
		t.Fatal(err)
	}
	// revoke again is success
	if _, err := d.DriverRevokeBucketAccess(ctx, &cosi.DriverRevokeBucketAccessRequest{
		BucketId:            created.BucketId,
		AccountId:           g1.AccountId,
		RevokeAccessContext: params,
	}); err != nil {
		t.Fatal(err)
	}
	if len(fq.Users) != 0 {
		t.Fatalf("user leftover: %+v", fq.Users)
	}
}

func TestGrant_IAMRejected(t *testing.T) {
	d, _, params := harness(t)
	_, err := d.DriverGrantBucketAccess(context.Background(), &cosi.DriverGrantBucketAccessRequest{
		BucketId:           "q1:qumulo:h:8000:bkt",
		Name:               "a",
		AuthenticationType: cosi.AuthenticationType_IAM,
		Parameters:         params,
	})
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("got %v", err)
	}
}

func TestGrant_PolicyETagRetry(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-etag", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	fq.PolicyConflictN.Store(2)
	if _, err := d.DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{
		BucketId:           created.BucketId,
		Name:               "acc",
		AuthenticationType: cosi.AuthenticationType_Key,
		Parameters:         params,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCreate_StaticImportBindsUnmanagedHandle(t *testing.T) {
	d, fq, params := harness(t)
	// pre-create via REST
	conn, err := qumulo.NewConnection(qumulo.DialConfig{
		Endpoint:    fq.URL,
		Credentials: qumulo.Credentials{Token: fq.Token},
		TLS:         qumulo.TLSConfig{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	trueVal := true
	if _, err := conn.CreateBucket(context.Background(), qumulo.CreateBucketRequest{Name: "legacy-photos", Path: "/legacy/photos", CreateFSPath: &trueVal}); err != nil {
		t.Fatal(err)
	}
	params["existingBucketName"] = "legacy-photos"
	resp, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "ignored", Parameters: params})
	if err != nil {
		t.Fatalf("brownfield import failed: %v", err)
	}
	id, err := naming.ParseBucketID(resp.BucketId)
	if err != nil {
		t.Fatal(err)
	}
	if id.BucketName != "legacy-photos" || id.RootPath != "/legacy/photos" || id.RootFileID == "" {
		t.Fatalf("import handle incomplete: %+v", id)
	}
	if id.Managed {
		t.Fatal("imported bucket handle must be unmanaged so deletes retain data")
	}
	if _, ok := fq.Buckets["legacy-photos"]; !ok || fq.Files["/legacy/photos"] == "" {
		t.Fatal("import mutated the brownfield bucket or data")
	}
	// Deleting the claim unregisters the bucket but always keeps the data,
	// even when the class requests purge.
	params["purgeOnDelete"] = "true"
	if _, err := d.DriverDeleteBucket(context.Background(), &cosi.DriverDeleteBucketRequest{BucketId: resp.BucketId, DeleteContext: params}); err != nil {
		t.Fatal(err)
	}
	if _, ok := fq.Buckets["legacy-photos"]; ok {
		t.Fatal("imported bucket was not unregistered")
	}
	if fq.Files["/legacy/photos"] == "" {
		t.Fatal("imported bucket data was deleted")
	}
	if len(fq.TreeJobs) != 0 {
		t.Fatalf("purge must not tree-delete an imported root: %v", fq.TreeJobs)
	}
}

func TestDeletePreservesUnmarkedBrownfieldRootByDefault(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: fq.URL, Credentials: qumulo.Credentials{Token: fq.Token}, TLS: qumulo.TLSConfig{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	createFS := true
	if _, err := conn.CreateBucket(ctx, qumulo.CreateBucketRequest{Name: "legacy-retain", Path: "/legacy/retain", CreateFSPath: &createFS}); err != nil {
		t.Fatal(err)
	}
	attrs, err := conn.FileAttributes(ctx, "/legacy/retain")
	if err != nil {
		t.Fatal(err)
	}
	id := naming.BucketID{Endpoint: conn.EndpointHost(), RESTPort: conn.RESTPort(), BucketName: "legacy-retain", RootPath: "/legacy/retain", RootFileID: attrs.ID}
	if _, err := d.DriverDeleteBucket(ctx, &cosi.DriverDeleteBucketRequest{BucketId: id.String(), DeleteContext: params}); err != nil {
		t.Fatal(err)
	}
	if _, ok := fq.Buckets["legacy-retain"]; ok {
		t.Fatal("brownfield bucket was not unregistered")
	}
	if fq.Files["/legacy/retain"] != attrs.ID {
		t.Fatal("brownfield root was deleted by the default deleteRootDir setting")
	}
}

func TestCreate_QuotaAndVersioning(t *testing.T) {
	d, fq, params := harness(t)
	params["quotaLimit"] = "1073741824"
	params["versioning"] = "Enabled"
	resp, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-gold", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := naming.ParseBucketID(resp.BucketId)
	b := fq.Buckets[id.BucketName]
	if b.Versioning != "Enabled" {
		t.Fatalf("versioning=%q", b.Versioning)
	}
	if len(fq.Quota) == 0 {
		t.Fatal("quota not set")
	}
}

func TestCreate_ObjectLockRequiresCore(t *testing.T) {
	d, fq, params := harness(t)
	fq.Version = "Qumulo Core 7.0.0"
	// lower the floor so we exercise the feature gate, not the global floor
	d = newTestDriver(t, fq, func(c *config.Driver) { c.VersionFloor = "5.3.3" })
	params["objectLockEnabled"] = "true"
	_, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-lock", Parameters: params})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("got %v", err)
	}
}

func TestS3Disabled(t *testing.T) {
	d, fq, params := harness(t)
	fq.S3Enabled = false
	_, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-x", Parameters: params})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("got %v", err)
	}
}

func TestPurgeOnDelete(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	// Deletion intent is fixed at create time (the BucketClass parameters
	// COSI copies into the Bucket) and recorded with the bucket.
	params["purgeOnDelete"] = "true"
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-purge", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.DriverDeleteBucket(ctx, &cosi.DriverDeleteBucketRequest{BucketId: created.BucketId, DeleteContext: params}); err != nil {
		t.Fatal(err)
	}
	if len(fq.TreeJobs) == 0 {
		t.Fatal("expected tree-delete job")
	}
}

// Purge must tree-delete the bucket's REAL root (resolved from the cluster),
// not a path reconstructed from basePath+name — for an imported bucket those
// differ, and the reconstruction could target unrelated data.
// A purge through an unmanaged (non-q3) handle cannot prove the driver owns
// the root, so it downgrades to unregister-with-retention and converges —
// even for a bucket rooted at the filesystem root, the most dangerous case.
func TestPurgeUnmanagedHandleRetainsData(t *testing.T) {
	cases := []struct {
		name string
		path string
	}{
		{name: "brownfield-root", path: "/legacy/data"},
		{name: "filesystem-root", path: "/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, fq, params := harness(t)
			ctx := context.Background()
			conn, err := qumulo.NewConnection(qumulo.DialConfig{
				Endpoint:    fq.URL,
				Credentials: qumulo.Credentials{Token: fq.Token},
				TLS:         qumulo.TLSConfig{InsecureSkipVerify: true},
			})
			if err != nil {
				t.Fatal(err)
			}
			trueVal := true
			bucket := "unmanaged-" + tc.name
			if _, err := conn.CreateBucket(ctx, qumulo.CreateBucketRequest{Name: bucket, Path: tc.path, CreateFSPath: &trueVal}); err != nil {
				t.Fatal(err)
			}
			attrs, err := conn.FileAttributes(ctx, tc.path)
			if err != nil {
				t.Fatal(err)
			}
			id := naming.BucketID{Endpoint: conn.EndpointHost(), RESTPort: conn.RESTPort(), BucketName: bucket, RootPath: tc.path, RootFileID: attrs.ID}.String()
			params["purgeOnDelete"] = "true"
			if _, err := d.DriverDeleteBucket(ctx, &cosi.DriverDeleteBucketRequest{BucketId: id, DeleteContext: params}); err != nil {
				t.Fatalf("unmanaged purge must converge via retention: %v", err)
			}
			if _, ok := fq.Buckets[bucket]; ok {
				t.Fatal("unmanaged delete did not unregister the bucket")
			}
			if fq.Files[tc.path] == "" {
				t.Fatal("unmanaged delete removed data it cannot prove it owns")
			}
			if len(fq.TreeJobs) != 0 {
				t.Fatalf("unmanaged purge must never tree-delete: %v", fq.TreeJobs)
			}
		})
	}
}

// A retried create must reconcile properties a previous attempt did not
// apply, instead of returning success on the bare existence of the bucket.
func TestCreate_RetryReconcilesPartialConfiguration(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	params["versioning"] = "Enabled"
	params["quotaLimit"] = "1048576"
	first, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-recon", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	id, err := naming.ParseBucketID(first.BucketId)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a first attempt that created the bucket but lost later property
	// writes. The exact same request must repair those partial effects.
	fq.Buckets[id.BucketName].Versioning = ""
	delete(fq.Quota, id.RootFileID)
	resp, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-recon", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	id, _ = naming.ParseBucketID(resp.BucketId)
	if fq.Buckets[id.BucketName].Versioning != "Enabled" {
		t.Fatalf("versioning not reconciled: %q", fq.Buckets[id.BucketName].Versioning)
	}
	if len(fq.Quota) == 0 {
		t.Fatal("quota not reconciled")
	}

	// A retry carrying different parameters is a conflicting request for the
	// same name, not a reconcile: it must fail with AlreadyExists before
	// changing anything.
	params["versioning"] = "Suspended"
	_, err = d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-recon", Parameters: params})
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("changed-parameter retry must be AlreadyExists, got %v", err)
	}
	if fq.Buckets[id.BucketName].Versioning != "Enabled" {
		t.Fatalf("conflicting retry changed versioning: %q", fq.Buckets[id.BucketName].Versioning)
	}
}

// ACL failures always fail closed. The former chmod-0777 fallback is rejected
// because a lost successful response could strand a world-writable bucket
// without delivering the original mode needed for restoration.
func TestGrant_ACLFailure(t *testing.T) {
	cases := []struct {
		name     string
		mode     string
		fallback string
	}{
		{"fail-closed-default", "rw", ""},
		{"fallback-rejected-rw", "rw", "true"},
		{"fallback-rejected-ro", "ro", "true"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, fq, params := harness(t)
			ctx := context.Background()
			created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-acl-" + tc.name, Parameters: params})
			if err != nil {
				t.Fatal(err)
			}
			fq.FailACLPut = true
			params["accessMode"] = tc.mode
			if tc.fallback != "" {
				params["aclFallbackChmod"] = tc.fallback
			}
			_, err = d.DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{
				BucketId:           created.BucketId,
				Name:               "acc",
				AuthenticationType: cosi.AuthenticationType_Key,
				Parameters:         params,
			})
			if err == nil {
				t.Fatal("expected grant to fail closed")
			}
			id, _ := naming.ParseBucketID(created.BucketId)
			mode := fq.Modes["/k8s-buckets/"+id.BucketName]
			if mode == "0777" {
				t.Fatal("unexpected 0777 fallback")
			}
		})
	}
}

// A retried purge after the bucket record is already gone must be an
// idempotent success — on live Core, GetBucket's GET-by-name leg always
// 405s, so this exercises the synthesized-not-found path in GetBucket
// (2026-08 verification finding: the stale 405 used to wedge this forever).
func TestPurge_RetryAfterUnregisterSucceeds(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	params["purgeOnDelete"] = "true"
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-purge-retry", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	req := &cosi.DriverDeleteBucketRequest{BucketId: created.BucketId, DeleteContext: params}
	if _, err := d.DriverDeleteBucket(ctx, req); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DriverDeleteBucket(ctx, req); err != nil {
		t.Fatalf("retried purge after unregister must be idempotent success, got %v", err)
	}
	if len(fq.TreeJobs) != 1 {
		t.Fatalf("retried purge must not submit a second tree-delete: %v", fq.TreeJobs)
	}
}

// If unregister succeeds but submitting tree-delete fails, the q2 bucket ID
// carries enough immutable root identity for the next RPC to finish safely.
func TestPurge_RetryFinishesAfterPartialFailure(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	params["purgeOnDelete"] = "true"
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-purge-partial", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	id, err := naming.ParseBucketID(created.BucketId)
	if err != nil {
		t.Fatal(err)
	}
	if id.RootPath == "" || id.RootFileID == "" {
		t.Fatalf("created bucket ID lacks durable root identity: %+v", id)
	}

	req := &cosi.DriverDeleteBucketRequest{BucketId: created.BucketId, DeleteContext: params}
	fq.FailTreeDeleteN.Store(1)
	if _, err := d.DriverDeleteBucket(ctx, req); err == nil {
		t.Fatal("expected injected tree-delete failure")
	}
	if _, ok := fq.Buckets[id.BucketName]; ok {
		t.Fatal("first attempt should have unregistered the bucket")
	}
	if len(fq.TreeJobs) != 0 {
		t.Fatalf("failed submission unexpectedly queued a job: %v", fq.TreeJobs)
	}

	if _, err := d.DriverDeleteBucket(ctx, req); err != nil {
		t.Fatalf("retry did not resume durable purge: %v", err)
	}
	if len(fq.TreeJobs) != 1 || fq.TreeJobs[0] != id.RootFileID {
		t.Fatalf("retry targeted wrong file id: got %v want %q", fq.TreeJobs, id.RootFileID)
	}
}

// Revocation must keep the user (and return an error) until its filesystem
// ACE is actually removed; otherwise a retry can no longer identify the ACE.
func TestRevoke_ACLFailureIsRetryable(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-revoke-acl", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	granted, err := d.DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{
		BucketId:           created.BucketId,
		Name:               "access",
		AuthenticationType: cosi.AuthenticationType_Key,
		Parameters:         params,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := &cosi.DriverRevokeBucketAccessRequest{
		BucketId:            created.BucketId,
		AccountId:           granted.AccountId,
		RevokeAccessContext: params,
	}
	fq.FailACLPut = true
	if _, err := d.DriverRevokeBucketAccess(ctx, req); err == nil {
		t.Fatal("expected revoke to fail while ACL PUT fails")
	}
	if len(fq.Users) != 1 {
		t.Fatalf("failed revoke deleted the user needed for retry: users=%d", len(fq.Users))
	}

	fq.FailACLPut = false
	if _, err := d.DriverRevokeBucketAccess(ctx, req); err != nil {
		t.Fatalf("revoke retry failed: %v", err)
	}
	if len(fq.Users) != 0 {
		t.Fatalf("successful retry left user behind: users=%d", len(fq.Users))
	}
}

func TestRevoke_StaleAccountDoesNotTouchReplacementIdentity(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-stale-revoke", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	grantReq := &cosi.DriverGrantBucketAccessRequest{
		BucketId:           created.BucketId,
		Name:               "access",
		AuthenticationType: cosi.AuthenticationType_Key,
		Parameters:         params,
	}
	first, err := d.DriverGrantBucketAccess(ctx, grantReq)
	if err != nil {
		t.Fatal(err)
	}
	oldAccount, err := naming.ParseAccountID(first.AccountId)
	if err != nil || oldAccount.AuthID == "" {
		t.Fatalf("first account lacks immutable auth id: %+v err=%v", oldAccount, err)
	}
	conn, err := qumulo.NewConnection(qumulo.DialConfig{
		Endpoint:    fq.URL,
		Credentials: qumulo.Credentials{Token: fq.Token},
		TLS:         qumulo.TLSConfig{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.DeleteUserByID(ctx, oldAccount.AuthID); err != nil {
		t.Fatal(err)
	}

	second, err := d.DriverGrantBucketAccess(ctx, grantReq)
	if err != nil {
		t.Fatal(err)
	}
	newAccount, err := naming.ParseAccountID(second.AccountId)
	if err != nil {
		t.Fatal(err)
	}
	if newAccount.AuthID == "" || newAccount.AuthID == oldAccount.AuthID {
		t.Fatalf("same-name recreation did not get a new auth id: old=%q new=%q", oldAccount.AuthID, newAccount.AuthID)
	}

	staleRevoke := &cosi.DriverRevokeBucketAccessRequest{
		BucketId: created.BucketId, AccountId: first.AccountId, RevokeAccessContext: params,
	}
	if _, err := d.DriverRevokeBucketAccess(ctx, staleRevoke); err != nil {
		t.Fatal(err)
	}
	if len(fq.Users) != 1 {
		t.Fatalf("stale revoke deleted replacement user: users=%d", len(fq.Users))
	}
	keys, err := conn.ListAccessKeysByOwner(ctx, newAccount.Username, newAccount.AuthID)
	if err != nil || len(keys) != 1 {
		t.Fatalf("stale revoke deleted replacement key: keys=%v err=%v", keys, err)
	}
	bid, _ := naming.ParseBucketID(created.BucketId)
	statements := fq.Buckets[bid.BucketName].Policy.Statement
	if len(statements) != 1 || !strings.Contains(string(statements[0].Principal), "auth_id:"+newAccount.AuthID) {
		t.Fatalf("stale revoke changed replacement policy: %+v", statements)
	}
	acl := fq.ACLs[bid.RootPath]
	if acl == nil || !containsTrustee(acl.ACES, newAccount.AuthID) || containsTrustee(acl.ACES, oldAccount.AuthID) {
		t.Fatalf("stale revoke changed the wrong ACL entries: %+v", acl)
	}
}

// Legacy (pre-0.2.0) handles lack immutable identities. Revoking through one
// must converge with the same name-scoped cleanup the 0.1.0 driver performed
// live, and stay idempotent — an upgraded install must be able to tear down
// its old BucketAccess objects (2026-08 review: blanket refusal wedged the
// sidecar's retries forever).
func TestLegacyHandleRevokeConverges(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-q1-revoke", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	granted, err := d.DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{
		BucketId: created.BucketId, Name: "access", AuthenticationType: cosi.AuthenticationType_Key, Parameters: params,
	})
	if err != nil {
		t.Fatal(err)
	}
	bid, err := naming.ParseBucketID(created.BucketId)
	if err != nil {
		t.Fatal(err)
	}
	aid, err := naming.ParseAccountID(granted.AccountId)
	if err != nil {
		t.Fatal(err)
	}
	legacyAccount := naming.AccountID{
		Endpoint: aid.Endpoint, Username: aid.Username, AccessKeyPfx: aid.AccessKeyPfx,
	}.String()

	req := &cosi.DriverRevokeBucketAccessRequest{
		BucketId: created.BucketId, AccountId: legacyAccount, RevokeAccessContext: params,
	}
	if _, err := d.DriverRevokeBucketAccess(ctx, req); err != nil {
		t.Fatalf("legacy revoke must converge: %v", err)
	}
	if len(fq.Users) != 0 {
		t.Fatalf("legacy revoke left the grant user behind: %d", len(fq.Users))
	}
	if statements := fq.Buckets[bid.BucketName].Policy.Statement; len(statements) != 0 {
		t.Fatalf("legacy revoke left policy statements: %+v", statements)
	}
	if acl := fq.ACLs[bid.RootPath]; acl != nil && containsTrustee(acl.ACES, aid.AuthID) {
		t.Fatalf("legacy revoke left the ACE behind: %+v", acl)
	}
	// Retried revoke after everything is gone is still success.
	if _, err := d.DriverRevokeBucketAccess(ctx, req); err != nil {
		t.Fatalf("legacy revoke retry must be idempotent: %v", err)
	}
}

// Deleting through a legacy bucket handle unregisters the bucket but always
// retains its data, and terminates on retry.
func TestLegacyHandleDeleteUnregistersAndRetainsData(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-q1-delete", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	bid, err := naming.ParseBucketID(created.BucketId)
	if err != nil {
		t.Fatal(err)
	}
	legacyBucket := naming.BucketID{Endpoint: bid.Endpoint, RESTPort: bid.RESTPort, BucketName: bid.BucketName}.String()
	req := &cosi.DriverDeleteBucketRequest{BucketId: legacyBucket, DeleteContext: params}
	if _, err := d.DriverDeleteBucket(ctx, req); err != nil {
		t.Fatalf("legacy delete must converge: %v", err)
	}
	if _, ok := fq.Buckets[bid.BucketName]; ok {
		t.Fatal("legacy delete did not unregister the bucket")
	}
	if fq.Files[bid.RootPath] == "" {
		t.Fatal("legacy delete removed data it cannot prove it owns")
	}
	if len(fq.TreeJobs) != 0 {
		t.Fatalf("legacy delete must never tree-delete: %v", fq.TreeJobs)
	}
	if _, err := d.DriverDeleteBucket(ctx, req); err != nil {
		t.Fatalf("legacy delete retry must be idempotent: %v", err)
	}
}

// Granting through a legacy bucket handle resolves the root by name (the
// live-proven 0.1.0 behavior) so upgraded installs keep granting.
func TestLegacyHandleGrantResolvesRootByName(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-q1-grant", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	bid, err := naming.ParseBucketID(created.BucketId)
	if err != nil {
		t.Fatal(err)
	}
	legacyBucket := naming.BucketID{Endpoint: bid.Endpoint, RESTPort: bid.RESTPort, BucketName: bid.BucketName}.String()
	granted, err := d.DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{
		BucketId: legacyBucket, Name: "access", AuthenticationType: cosi.AuthenticationType_Key, Parameters: params,
	})
	if err != nil {
		t.Fatalf("legacy grant must succeed: %v", err)
	}
	sec := granted.Credentials[naming.S3ProtocolKey].Secrets
	if sec[naming.SecretAccessKeyID] == "" || sec[naming.SecretAccessSecretKey] == "" {
		t.Fatalf("legacy grant returned no credentials: %v", sec)
	}
	acl := fq.ACLs[bid.RootPath]
	if acl == nil || len(acl.ACES) == 0 {
		t.Fatalf("legacy grant did not add a filesystem ACE at %q", bid.RootPath)
	}
}

func containsTrustee(aces []qumulo.ACE, trustee string) bool {
	for _, ace := range aces {
		if ace.Trustee == trustee {
			return true
		}
	}
	return false
}

// A malformed boolean is an operator error: INVALID_ARGUMENT, not Internal.
func TestInvalidBoolIsInvalidArgument(t *testing.T) {
	d, _, params := harness(t)
	params["deleteRootDir"] = "flase"
	_, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-bool", Parameters: params})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("want InvalidArgument, got %v", err)
	}
}

func TestGrantRejectsInvalidClassBeforeCreatingCredentials(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
	}{
		{name: "access mode", key: "accessMode", value: "owner"},
		{name: "S3 port", key: "s3Port", value: "not-a-port"},
		{name: "region control", key: "region", value: "us-east-1\nforged"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d, fq, params := harness(t)
			ctx := context.Background()
			created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-invalid-grant", Parameters: params})
			if err != nil {
				t.Fatal(err)
			}
			id, err := naming.ParseBucketID(created.BucketId)
			if err != nil {
				t.Fatal(err)
			}
			params[tc.key] = tc.value
			_, err = d.DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{
				BucketId: created.BucketId, Name: "invalid", AuthenticationType: cosi.AuthenticationType_Key, Parameters: params,
			})
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("want InvalidArgument, got %v", err)
			}
			if len(fq.Users) != 0 {
				t.Fatalf("invalid class created credentials: users=%d", len(fq.Users))
			}
			if got := len(fq.Buckets[id.BucketName].Policy.Statement); got != 0 {
				t.Fatalf("invalid class changed bucket policy: statements=%d", got)
			}
			if acl := fq.ACLs[id.RootPath]; acl != nil && len(acl.ACES) != 0 {
				t.Fatalf("invalid class changed bucket ACL: %+v", acl)
			}
		})
	}
}

func TestCreateRejectsEndpointOutsideProcessBinding(t *testing.T) {
	d, fq, params := harness(t)
	params["endpoint"] = "other-cluster.example"
	_, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-other-cluster", Parameters: params})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("want InvalidArgument for cross-cluster create, got %v", err)
	}
	if len(fq.Buckets) != 0 || len(fq.Files) != 0 {
		t.Fatalf("cross-cluster create mutated bound backend: buckets=%d files=%d", len(fq.Buckets), len(fq.Files))
	}
}

func TestCreateRejectsUnsafeClassBeforeBackendMutation(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
	}{
		{name: "zero quota", key: "quotaLimit", value: "0"},
		{name: "negative quota", key: "quotaLimit", value: "-1"},
		{name: "root base path", key: "basePath", value: "/"},
		{name: "unclean base path", key: "basePath", value: "/safe/../other"},
		{name: "invalid REST port", key: "restPort", value: "65536"},
		{name: "unknown destructive typo", key: "deleteRootDr", value: "false"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d, fq, params := harness(t)
			params[tc.key] = tc.value
			_, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-invalid-class", Parameters: params})
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("want InvalidArgument, got %v", err)
			}
			if len(fq.Buckets) != 0 || len(fq.Files) != 0 {
				t.Fatalf("invalid class mutated backend: buckets=%d files=%d", len(fq.Buckets), len(fq.Files))
			}
		})
	}
}

func TestCreateRejectsRESTPortOutsideProcessBinding(t *testing.T) {
	d := driver.New(config.Driver{
		Name: naming.DriverName, DefaultEndpoint: "qumulo.example", DefaultRESTPort: "8000",
		DefaultS3Port: "9000", DefaultBasePath: "/k8s-buckets", DriverNamespace: "qumulo-cosi",
	}, nil, nil, driver.NewTestMetrics())
	_, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{
		Name: "bc-other-port", Parameters: map[string]string{"endpoint": "qumulo.example", "restPort": "8001"},
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("want InvalidArgument for cross-port create, got %v", err)
	}
}

// The AlreadyExists fallback (pre-create lookups missed, CreateBucket 409s)
// must reconcile class properties exactly like the other success exits when
// this process issued the interrupted create.
func TestCreate_ConflictFallbackReconciles(t *testing.T) {
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	p := newFSProxy(t, fq)
	d := proxyDriver(t, p, fq, nil)
	params := proxyParams(p, fq)
	ctx := context.Background()
	params["versioning"] = "Enabled"
	// First attempt: the POST commits, then the ownership marker write fails
	// and the rollback cannot unregister the bucket (standing in for an
	// interrupted create), so it stays registered without a durable marker.
	fq.FailPolicyPut = true
	p.failBucketDelete.Store(true)
	if _, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-conflict", Parameters: params}); err == nil {
		t.Fatal("expected injected policy failure")
	}
	fq.FailPolicyPut = false
	p.failBucketDelete.Store(false)
	if _, ok := fq.Buckets["bc-conflict"]; !ok {
		t.Fatal("setup: the bucket must still be registered")
	}
	fq.Buckets["bc-conflict"].Versioning = ""
	// Hide the bucket from both pre-create lookups so the retry goes
	// through CreateBucket → 409 → fallback.
	fq.HideListN.Store(2)
	resp, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-conflict", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := naming.ParseBucketID(resp.BucketId)
	if fq.Buckets[id.BucketName].Versioning != "Enabled" {
		t.Fatalf("conflict-fallback exit skipped reconcile: versioning=%q", fq.Buckets[id.BucketName].Versioning)
	}
	if !id.Managed {
		t.Fatal("reconciled create must return a managed handle")
	}
}

// On legacy Cores (no private-at-create), create writes the deny-by-default
// policy (with the ownership marker) before reporting the bucket. A later
// retry reconciles only while the marker proves ownership, and never
// rewrites a policy that carries statements.
func TestCreate_LegacyCoreAssertsDenyPolicy(t *testing.T) {
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	fq.Version = "Qumulo Core 7.1.0"
	fq.RejectPrivate = true
	d := newTestDriver(t, fq, func(c *config.Driver) { c.VersionFloor = "5.3.3" })
	params := baseParams(fq)
	ctx := context.Background()
	resp, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-legacy", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := naming.ParseBucketID(resp.BucketId)
	b := fq.Buckets[id.BucketName]
	etagAfterCreate := b.ETag
	if etagAfterCreate < 2 {
		t.Fatalf("legacy create must have PUT the deny-by-default policy (etag=%d)", etagAfterCreate)
	}
	if b.Policy.Version == "" || len(b.Policy.Statement) != 0 || !strings.HasPrefix(b.Policy.ID(), "qumulo-cosi-v1:bc-legacy:") {
		t.Fatalf("legacy create policy is not deny-by-default with an ownership marker: %+v", b.Policy)
	}
	// A grant statement added later must never be wiped by a retried create.
	b.Policy.Statement = append(b.Policy.Statement, qumulo.PolicyStatement{Sid: "cosi-someone", Effect: "Allow", Action: []string{"s3:GetObject"}})
	etagWithGrant := b.ETag
	if _, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-legacy", Parameters: params}); err != nil {
		t.Fatal(err)
	}
	if b.ETag != etagWithGrant {
		t.Fatalf("reconcile must not rewrite a policy that has statements (etag %d -> %d)", etagWithGrant, b.ETag)
	}
	if len(b.Policy.Statement) != 1 || b.Policy.Statement[0].Sid != "cosi-someone" {
		t.Fatalf("grant statement was clobbered: %+v", b.Policy.Statement)
	}
	// Losing the marker makes ownership unprovable: a retry from a fresh
	// process must refuse to adopt the bucket and must not write to it.
	b.Policy = qumulo.EmptyPolicy()
	etagUnmarked := b.ETag
	_, err = newTestDriver(t, fq, func(c *config.Driver) { c.VersionFloor = "5.3.3" }).DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-legacy", Parameters: params})
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("unmarked bucket must not be adopted, got %v", err)
	}
	if b.ETag != etagUnmarked {
		t.Fatalf("rejected adoption wrote the policy (etag %d -> %d)", etagUnmarked, b.ETag)
	}
}

// A failed legacy lockdown on a bucket this call registered is rolled back:
// the registration is removed (an unowned, possibly unprotected bucket is
// never left behind), the empty root is removed by file ID, and the create
// intent is cleared after the rollback. An identical retry creates it again.
func TestCreate_LegacyLockdownFailureRecoversOnRetry(t *testing.T) {
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	fq.Version = "Qumulo Core 7.1.0"
	fq.RejectPrivate = true
	d := newTestDriver(t, fq, func(c *config.Driver) { c.VersionFloor = "5.3.3" })
	params := baseParams(fq)
	ctx := context.Background()
	fq.FailPolicyPut = true
	if _, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-legacy-recover", Parameters: params}); err == nil {
		t.Fatal("expected injected lockdown failure")
	}
	if len(fq.Buckets) != 0 {
		t.Fatalf("failed lockdown must roll back the registration this call made, got %d buckets", len(fq.Buckets))
	}
	root := naming.RootPath("/k8s-buckets", "bc-legacy-recover")
	if _, ok := fq.Files[root]; ok {
		t.Fatalf("failed lockdown left the empty bucket root: files=%v", fq.Files)
	}
	if len(fq.Files) != 2 || fq.Files["/k8s-buckets"] == "" || fq.Files[intentDir] == "" {
		t.Fatalf("failed lockdown left unexpected files or create intent: files=%v", fq.Files)
	}

	fq.FailPolicyPut = false
	resp, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-legacy-recover", Parameters: params})
	if err != nil {
		t.Fatalf("retry failed to reconcile lockdown: %v", err)
	}
	id, err := naming.ParseBucketID(resp.BucketId)
	if err != nil {
		t.Fatal(err)
	}
	if id.RootFileID == "" {
		t.Fatalf("reconciled response did not carry durable root identity: %+v", id)
	}
}

// A same-name bucket at exactly the derived path that this driver did not
// create (no ownership marker, no create in flight) is never adopted, even
// on the legacy create path: AlreadyExists, with nothing written.
func TestCreate_LegacyUnownedSameNameBucketRejected(t *testing.T) {
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	fq.Version = "Qumulo Core 7.1.0"
	fq.RejectPrivate = true
	ctx := context.Background()
	conn, err := qumulo.NewConnection(qumulo.DialConfig{
		Endpoint:    fq.URL,
		Credentials: qumulo.Credentials{Token: fq.Token},
		TLS:         qumulo.TLSConfig{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	d := newTestDriver(t, fq, func(c *config.Driver) { c.VersionFloor = "5.3.3" })
	params := baseParams(fq)
	params["versioning"] = "Enabled"
	createFS := true
	if _, err := conn.CreateBucket(ctx, qumulo.CreateBucketRequest{
		Name: "bc-legacy-conflict", Path: naming.RootPath("/k8s-buckets", "bc-legacy-conflict"), CreateFSPath: &createFS,
	}); err != nil {
		t.Fatal(err)
	}
	for _, hide := range []int32{0, 1, 2} {
		fq.HideListN.Store(hide)
		etag := fq.Buckets["bc-legacy-conflict"].ETag
		_, err = d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-legacy-conflict", Parameters: params})
		if status.Code(err) != codes.AlreadyExists {
			t.Fatalf("hide=%d: unowned same-name bucket must be AlreadyExists, got %v", hide, err)
		}
		b := fq.Buckets["bc-legacy-conflict"]
		if b.Versioning == "Enabled" || b.ETag != etag {
			t.Fatalf("hide=%d: rejected create mutated the foreign bucket: %+v etag %d->%d", hide, b.Bucket, etag, b.ETag)
		}
	}
}

func TestVersionParse(t *testing.T) {
	if err := qumulo.CheckFloor("Qumulo Core 7.9.2.1", "7.2.0"); err != nil {
		t.Fatal(err)
	}
	if err := qumulo.CheckFloor("Qumulo Core 5.2.0", "5.3.3"); err == nil {
		t.Fatal("expected floor error")
	}
}

type leadershipCleanupTestKey struct{}

// Lease loss must cancel a detached cleanup context immediately: the whole
// point of leadership-scoping cleanupContext is that a rollback or receipt
// write started by a former leader cannot outlive the Lease it held.
func TestCleanupContext_LeaseLossCancelsImmediately(t *testing.T) {
	newDriver := func() *driver.Driver {
		return driver.New(config.Driver{Name: naming.DriverName}, nil, testLogger(), driver.NewTestMetrics())
	}

	t.Run("lease loss cancels cleanup and deadline is bounded at 5s", func(t *testing.T) {
		d := newDriver()
		leaderCtx, cancelLeader := context.WithCancel(context.Background())
		d.SetLeadershipContext(leaderCtx)

		rpcCtx := context.WithValue(context.Background(), leadershipCleanupTestKey{}, "preserved")
		cleanup, cancelCleanup := d.CleanupContext(rpcCtx)
		defer cancelCleanup()

		if err := cleanup.Err(); err != nil {
			t.Fatalf("cleanup cancelled before lease loss: %v", err)
		}
		if got := cleanup.Value(leadershipCleanupTestKey{}); got != "preserved" {
			t.Fatalf("cleanup context value = %v, want preserved", got)
		}
		deadline, ok := cleanup.Deadline()
		if !ok {
			t.Fatal("leadership cleanup has no deadline")
		}
		if remaining := time.Until(deadline); remaining <= 0 || remaining > 5*time.Second {
			t.Fatalf("leadership cleanup remaining = %s, want within (0, 5s]", remaining)
		}

		cancelLeader()
		if err := cleanup.Err(); err == nil {
			t.Fatal("cleanup was not cancelled immediately on lease loss")
		}
		select {
		case <-cleanup.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("cleanup Done channel did not close on lease loss")
		}
	})

	t.Run("rpc cancellation alone does not cancel cleanup while leader", func(t *testing.T) {
		d := newDriver()
		leaderCtx, cancelLeader := context.WithCancel(context.Background())
		defer cancelLeader()
		d.SetLeadershipContext(leaderCtx)

		rpcCtx, cancelRPC := context.WithCancel(context.WithValue(context.Background(), leadershipCleanupTestKey{}, "preserved"))
		cleanup, cancelCleanup := d.CleanupContext(rpcCtx)
		defer cancelCleanup()
		cancelRPC()
		if err := cleanup.Err(); err != nil {
			t.Fatalf("cleanup must be detached from RPC cancellation while leader, got %v", err)
		}
		cancelLeader()
		if err := cleanup.Err(); err == nil {
			t.Fatal("cleanup must cancel when leadership ends even though RPC cancel alone did not")
		}
	})

	t.Run("already lost lease yields cancelled cleanup", func(t *testing.T) {
		d := newDriver()
		leaderCtx, cancelLeader := context.WithCancel(context.Background())
		d.SetLeadershipContext(leaderCtx)
		cancelLeader()

		cleanup, cancelCleanup := d.CleanupContext(context.Background())
		defer cancelCleanup()
		if err := cleanup.Err(); err == nil {
			t.Fatal("cleanup from an already-cancelled leadership context must be cancelled")
		}
	})

	t.Run("cleanup bounded by remaining leadership lifetime", func(t *testing.T) {
		d := newDriver()
		leaderCtx, cancelLeader := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancelLeader()
		d.SetLeadershipContext(leaderCtx)

		cleanup, cancelCleanup := d.CleanupContext(context.Background())
		defer cancelCleanup()
		deadline, ok := cleanup.Deadline()
		if !ok {
			t.Fatal("cleanup has no deadline")
		}
		if remaining := time.Until(deadline); remaining <= 0 || remaining > 2*time.Second {
			t.Fatalf("cleanup remaining = %s, want min(5s, remaining leadership lifetime)", remaining)
		}
		select {
		case <-cleanup.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("cleanup did not expire with the leadership lifetime")
		}
	})

	t.Run("no leadership context keeps detached bounded cleanup", func(t *testing.T) {
		d := newDriver()
		parent, cancelParent := context.WithCancel(context.WithValue(context.Background(), leadershipCleanupTestKey{}, "preserved"))
		cancelParent()
		cleanup, cancelCleanup := d.CleanupContext(parent)
		defer cancelCleanup()
		if err := cleanup.Err(); err != nil {
			t.Fatalf("no-leadership cleanup must stay detached from RPC cancellation: %v", err)
		}
		deadline, ok := cleanup.Deadline()
		if !ok {
			t.Fatal("cleanup has no deadline")
		}
		if remaining := time.Until(deadline); remaining <= 5*time.Second || remaining > 30*time.Second {
			t.Fatalf("no-leadership cleanup remaining = %s, want the historical 30s bound", remaining)
		}
	})
}

// seedRenamedLegacyBucket registers a v0.2.0-shaped bucket (no marker) for a
// request name whose current derived name differs, and returns a direct
// connection plus the derived name. Params/class must match migrationClass
// fingerprint components.
func seedRenamedLegacyBucket(t *testing.T, fq *fakequmulo.Server, params map[string]string) (context.Context, *qumulo.Connection, string, string, string) {
	t.Helper()
	ctx := context.Background()
	const requestName = "bc-photos.claim"
	const legacyName = "legacy-photos"
	const legacyRoot = "/k8s-buckets/legacy-photos"
	derived, err := naming.BucketName("", requestName)
	if err != nil {
		t.Fatal(err)
	}
	if derived == legacyName {
		t.Fatalf("setup: derived name %q unexpectedly equals legacy name", derived)
	}
	conn, err := qumulo.NewConnection(qumulo.DialConfig{
		Endpoint:              fq.URL,
		Credentials:           qumulo.Credentials{Token: fq.Token},
		TLS:                   qumulo.TLSConfig{InsecureSkipVerify: true},
		PolicyIfMatchVerified: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	createFS := true
	if _, err := conn.CreateBucket(ctx, qumulo.CreateBucketRequest{Name: legacyName, Path: legacyRoot, CreateFSPath: &createFS}); err != nil {
		t.Fatal(err)
	}
	params["versioning"] = "Enabled"
	params["quotaLimit"] = "1024"
	return ctx, conn, requestName, legacyName, derived
}

func renamedLegacyMigrationClass() config.Class {
	// deleteRootDir defaults true in ParseClass, so this matches params
	// with versioning/quota set and no purge/object-lock.
	return config.Class{Versioning: "Enabled", DeleteRootDir: true, QuotaLimit: 1024}
}

// A renamed v0.2.0 bucket: after migration + verified binding, a create
// retry for the same COSI request must resolve to the legacy bucket (same
// data, reconciled properties) and must not allocate the newly derived
// empty replacement.
func TestCreateBucket_RenamedLegacyBucketResolvesViaVerifiedBinding(t *testing.T) {
	d, fq, params := harness(t)
	ctx, conn, requestName, legacyName, derived := seedRenamedLegacyBucket(t, fq, params)
	const legacyRoot = "/k8s-buckets/legacy-photos"

	binding, result, err := driver.MigrateLegacyBucketWithVerifiedBinding(ctx, conn, driver.LegacyBucketBindingOptions{
		RequestName: requestName,
		BucketName:  legacyName,
		RootPath:    legacyRoot,
		Class:       renamedLegacyMigrationClass(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result == nil || !result.Stamped || result.DerivedBucketName != derived || result.BucketName != legacyName {
		t.Fatalf("migration result = %+v, want stamped legacy bucket with derived %q", result, derived)
	}
	if binding == nil || binding.BucketName != legacyName || binding.RootPath != legacyRoot || binding.DerivedBucketName != derived {
		t.Fatalf("binding = %+v", binding)
	}
	if err := d.SetLegacyBucketBinding(*binding); err != nil {
		t.Fatal(err)
	}

	resp, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: requestName, Parameters: params})
	if err != nil {
		t.Fatalf("create retry for migrated legacy bucket failed: %v", err)
	}
	id, err := naming.ParseBucketID(resp.BucketId)
	if err != nil {
		t.Fatal(err)
	}
	if id.BucketName != legacyName || id.RootPath != legacyRoot {
		t.Fatalf("retry resolved to %+v, want legacy bucket %q at %q", id, legacyName, legacyRoot)
	}
	if _, ok := fq.Buckets[derived]; ok {
		t.Fatalf("retry allocated an empty replacement bucket %q", derived)
	}
	if len(fq.Buckets) != 1 {
		t.Fatalf("buckets=%v, want only the migrated legacy bucket", fq.Buckets)
	}
	if fq.Buckets[legacyName].Versioning != "Enabled" {
		t.Fatalf("retry did not reconcile onto the legacy bucket: versioning=%q", fq.Buckets[legacyName].Versioning)
	}

	again, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: requestName, Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	if again.BucketId != resp.BucketId || len(fq.Buckets) != 1 {
		t.Fatalf("bound retry not idempotent: %q vs %q buckets=%d", again.GetBucketId(), resp.BucketId, len(fq.Buckets))
	}
}

// The plain map form must resolve the same way, and a binding alone (before
// the migration stamp) must not confer ownership: the retry fails closed
// until the bucket is actually migrated.
func TestCreateBucket_LegacyBindingMapFormRequiresMigrationStamp(t *testing.T) {
	d, fq, params := harness(t)
	ctx, conn, requestName, legacyName, derived := seedRenamedLegacyBucket(t, fq, params)
	const legacyRoot = "/k8s-buckets/legacy-photos"

	if err := d.SetLegacyBucketBindings(map[string]string{requestName: "Bad_Name"}); err == nil {
		t.Fatal("invalid legacy bucket name must be rejected")
	}
	if _, ok := d.LegacyBucketBindingFor(requestName); ok {
		t.Fatal("rejected binding was partially installed")
	}
	if err := d.SetLegacyBucketBindings(map[string]string{requestName: legacyName}); err != nil {
		t.Fatal(err)
	}

	_, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: requestName, Parameters: params})
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("unmigrated legacy bucket must fail closed, got %v", err)
	}
	if _, ok := fq.Buckets[derived]; ok || len(fq.Buckets) != 1 {
		t.Fatalf("pre-migration retry mutated buckets: %v", fq.Buckets)
	}
	if fq.Buckets[legacyName].Versioning == "Enabled" {
		t.Fatal("pre-migration retry adopted the unmarked bucket")
	}

	if _, err := driver.MigrateLegacyBucketOwnership(ctx, conn, driver.LegacyBucketMigrationOptions{
		RequestName: requestName,
		BucketName:  legacyName,
		RootPath:    legacyRoot,
		Class:       renamedLegacyMigrationClass(),
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: requestName, Parameters: params})
	if err != nil {
		t.Fatalf("post-migration retry failed: %v", err)
	}
	id, _ := naming.ParseBucketID(resp.BucketId)
	if id.BucketName != legacyName {
		t.Fatalf("map-form retry resolved to %q, want %q", id.BucketName, legacyName)
	}
	if _, ok := fq.Buckets[derived]; ok || len(fq.Buckets) != 1 {
		t.Fatalf("map-form retry allocated a replacement: %v", fq.Buckets)
	}
}

// Ensure we never accidentally use the default transport (CSI bug).
func TestHTTPClientIsolated(t *testing.T) {
	if http.DefaultTransport.(*http.Transport).TLSClientConfig != nil &&
		http.DefaultTransport.(*http.Transport).TLSClientConfig.InsecureSkipVerify {
		t.Fatal("DefaultTransport mutated")
	}
	_ = tls.VersionTLS12
}
