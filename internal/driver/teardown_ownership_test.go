package driver_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/driver"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
	fakequmulo "github.com/rsnedigar-cell/cosi-driver-qumulo/test/fake_qumulo"
)

const gib = int64(1) << 30

func grantKey(t *testing.T, d interface {
	DriverGrantBucketAccess(context.Context, *cosi.DriverGrantBucketAccessRequest) (*cosi.DriverGrantBucketAccessResponse, error)
}, bucketID, name string, params map[string]string) *cosi.DriverGrantBucketAccessResponse {
	t.Helper()
	resp, err := d.DriverGrantBucketAccess(context.Background(), &cosi.DriverGrantBucketAccessRequest{
		BucketId: bucketID, Name: name, AuthenticationType: cosi.AuthenticationType_Key, Parameters: params,
	})
	if err != nil {
		t.Fatalf("grant %s: %v", name, err)
	}
	return resp
}

func userKeys(fq *fakequmulo.Server) map[string][]string {
	out := map[string][]string{}
	for _, u := range fq.Users {
		for _, k := range u.Keys {
			out[u.Name] = append(out[u.Name], k.AccessKeyID)
		}
	}
	return out
}

// P0 #01: COSI v0.2.2 revokes with bucket and account IDs only. A revoke
// issued by a freshly started driver process (new connection cache, no
// in-memory state, empty context) must use the same driver-level endpoint,
// credentials and trust bundle as the grant and remove the Secret's key, the
// user, the policy statement and the ACE.
func TestRevoke_IDsOnlyAfterRestartRemovesEverything(t *testing.T) {
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	params := baseParams(fq)
	params["accessMode"] = "rw"
	d1 := newTestDriver(t, fq, nil)
	ctx := context.Background()
	created, err := d1.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-ids-only", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	granted := grantKey(t, d1, created.BucketId, "access", params)
	bid, _ := naming.ParseBucketID(created.BucketId)
	aid, _ := naming.ParseAccountID(granted.AccountId)
	markerBefore := fq.Buckets[bid.BucketName].Policy.ID()
	if len(fq.Buckets[bid.BucketName].Policy.Statement) != 1 || !containsTrustee(fq.ACLs[bid.RootPath].ACES, aid.AuthID) {
		t.Fatal("grant did not install a statement and ACE")
	}

	d2 := newTestDriver(t, fq, nil) // restarted process
	for _, revokeCtx := range []map[string]string{nil, {}} {
		if _, err := d2.DriverRevokeBucketAccess(ctx, &cosi.DriverRevokeBucketAccessRequest{
			BucketId: created.BucketId, AccountId: granted.AccountId, RevokeAccessContext: revokeCtx,
		}); err != nil {
			t.Fatalf("IDs-only revoke after restart: %v", err)
		}
	}
	if len(fq.Users) != 0 {
		t.Fatalf("user (and its Secret key) survived revoke: %+v", userKeys(fq))
	}
	pol := fq.Buckets[bid.BucketName].Policy
	if len(pol.Statement) != 0 {
		t.Fatalf("policy statement survived revoke: %+v", pol.Statement)
	}
	if pol.ID() != markerBefore {
		t.Fatalf("revoke dropped the ownership marker: %q -> %q", markerBefore, pol.ID())
	}
	if acl := fq.ACLs[bid.RootPath]; acl != nil && containsTrustee(acl.ACES, aid.AuthID) {
		t.Fatalf("ACE survived revoke: %+v", acl.ACES)
	}
}

// A stored revoke/delete context that carries stale identity overrides
// (for example a class-only TLS bypass accepted by an older version) is
// ignored rather than redirecting or blocking teardown.
func TestCleanupIgnoresStoredIdentityOverrides(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-stale-ctx", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	granted := grantKey(t, d, created.BucketId, "access", params)
	stale := baseParams(fq)
	stale["insecureSkipTLSVerify"] = "true"
	stale["credentialsSecretName"] = "some-old-secret"
	stale["region"] = "ap-south-1"
	stale["s3Port"] = "not-a-port"
	restarted := newTestDriver(t, fq, nil)
	if _, err := restarted.DriverRevokeBucketAccess(ctx, &cosi.DriverRevokeBucketAccessRequest{
		BucketId: created.BucketId, AccountId: granted.AccountId, RevokeAccessContext: stale,
	}); err != nil {
		t.Fatalf("stale identity overrides blocked revoke: %v", err)
	}
	if _, err := restarted.DriverDeleteBucket(ctx, &cosi.DriverDeleteBucketRequest{BucketId: created.BucketId, DeleteContext: stale}); err != nil {
		t.Fatalf("stale identity overrides blocked delete: %v", err)
	}
	if len(fq.Users) != 0 || len(fq.Buckets) != 0 {
		t.Fatalf("teardown incomplete: users=%d buckets=%d", len(fq.Users), len(fq.Buckets))
	}
}

// P0 #01: class-level overrides that would make create/grant diverge from
// the IDs-only cleanup path are rejected before any backend mutation.
func TestCreateAndGrantRejectDivergentIdentityOverrides(t *testing.T) {
	overrides := []struct {
		key, value string
	}{
		{"insecureSkipTLSVerify", "true"},
		{"credentialsSecretName", "other-creds"},
		{"credentialsSecretNamespace", "elsewhere"},
		{"region", "eu-central-1"},
		{"s3Port", "9443"},
	}
	for _, o := range overrides {
		t.Run(o.key, func(t *testing.T) {
			d, fq, params := harness(t)
			ctx := context.Background()
			created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-ok", Parameters: params})
			if err != nil {
				t.Fatal(err)
			}
			bad := baseParams(fq)
			bad[o.key] = o.value
			if _, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-divergent", Parameters: bad}); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("create: want InvalidArgument, got %v", err)
			}
			if _, ok := fq.Buckets["bc-divergent"]; ok {
				t.Fatal("rejected create mutated the backend")
			}
			_, err = d.DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{
				BucketId: created.BucketId, Name: "divergent", AuthenticationType: cosi.AuthenticationType_Key, Parameters: bad,
			})
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("grant: want InvalidArgument, got %v", err)
			}
			if len(fq.Users) != 0 {
				t.Fatal("rejected grant created a user")
			}
		})
	}
}

// When the driver itself is configured to skip TLS verification, a class
// stating the same is consistent and accepted; grant and IDs-only revoke
// then share that one policy.
func TestDriverLevelInsecureTLSAppliesToEveryRPC(t *testing.T) {
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	d := newTestDriver(t, fq, func(c *config.Driver) {
		c.CAFile = ""
		c.InsecureSkipTLS = true
	})
	params := baseParams(fq)
	params["insecureSkipTLSVerify"] = "true"
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-insecure", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	granted := grantKey(t, d, created.BucketId, "access", params)
	restarted := newTestDriver(t, fq, func(c *config.Driver) {
		c.CAFile = ""
		c.InsecureSkipTLS = true
	})
	if _, err := restarted.DriverRevokeBucketAccess(ctx, &cosi.DriverRevokeBucketAccessRequest{BucketId: created.BucketId, AccountId: granted.AccountId}); err != nil {
		t.Fatal(err)
	}
	if len(fq.Users) != 0 {
		t.Fatal("revoke incomplete")
	}
}

// Without a trust bundle (and without the driver-level bypass) the driver
// verifies TLS and fails; it never silently falls back to insecure.
func TestNoTrustBundleFailsClosed(t *testing.T) {
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	d := newTestDriver(t, fq, func(c *config.Driver) { c.CAFile = "" })
	_, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-untrusted", Parameters: baseParams(fq)})
	if code := status.Code(err); code != codes.FailedPrecondition && code != codes.Unavailable {
		t.Fatalf("untrusted endpoint: got %v", err)
	}
	if len(fq.Buckets) != 0 {
		t.Fatal("untrusted connection mutated the backend")
	}
}

// P0 #01: DriverDeleteBucket with no context after a restart follows the
// deletion intent recorded at create time.
func TestDelete_MissingContextAfterRestartUsesRecordedIntent(t *testing.T) {
	t.Run("purge", func(t *testing.T) {
		fq := fakequmulo.New()
		t.Cleanup(fq.Close)
		params := baseParams(fq)
		params["purgeOnDelete"] = "true"
		created, err := newTestDriver(t, fq, nil).DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-ctxless-purge", Parameters: params})
		if err != nil {
			t.Fatal(err)
		}
		id, _ := naming.ParseBucketID(created.BucketId)
		if _, err := newTestDriver(t, fq, nil).DriverDeleteBucket(context.Background(), &cosi.DriverDeleteBucketRequest{BucketId: created.BucketId}); err != nil {
			t.Fatal(err)
		}
		if len(fq.TreeJobs) != 1 || fq.TreeJobs[0] != id.RootFileID {
			t.Fatalf("recorded purge intent not honored: %v", fq.TreeJobs)
		}
		if _, ok := fq.Buckets[id.BucketName]; ok {
			t.Fatal("bucket not unregistered")
		}
	})
	t.Run("delete-empty", func(t *testing.T) {
		fq := fakequmulo.New()
		t.Cleanup(fq.Close)
		created, err := newTestDriver(t, fq, nil).DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-ctxless-empty", Parameters: baseParams(fq)})
		if err != nil {
			t.Fatal(err)
		}
		id, _ := naming.ParseBucketID(created.BucketId)
		// The fake reports not-empty only when delete-root-dir is requested,
		// which proves the recorded delete-empty intent was applied.
		fq.MarkNotEmpty(id.BucketName)
		_, err = newTestDriver(t, fq, nil).DriverDeleteBucket(context.Background(), &cosi.DriverDeleteBucketRequest{BucketId: created.BucketId})
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("want FailedPrecondition from delete-root-dir on a non-empty root, got %v", err)
		}
		if len(fq.TreeJobs) != 0 {
			t.Fatal("delete-empty intent must never tree-delete")
		}
	})
	t.Run("retain", func(t *testing.T) {
		fq := fakequmulo.New()
		t.Cleanup(fq.Close)
		params := baseParams(fq)
		params["deleteRootDir"] = "false"
		created, err := newTestDriver(t, fq, nil).DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-ctxless-retain", Parameters: params})
		if err != nil {
			t.Fatal(err)
		}
		id, _ := naming.ParseBucketID(created.BucketId)
		fq.MarkNotEmpty(id.BucketName)
		if _, err := newTestDriver(t, fq, nil).DriverDeleteBucket(context.Background(), &cosi.DriverDeleteBucketRequest{BucketId: created.BucketId}); err != nil {
			t.Fatalf("retain intent must unregister without deleting the root: %v", err)
		}
		if _, ok := fq.Buckets[id.BucketName]; ok || fq.Files[id.RootPath] == "" || len(fq.TreeJobs) != 0 {
			t.Fatalf("retain intent not honored: bucket present=%v files=%v jobs=%v", ok, fq.Files, fq.TreeJobs)
		}
	})
}

// With neither a recorded intent nor a delete context the driver cannot
// know whether data may be removed, so it retains it.
func TestDelete_UnknownIntentRetainsData(t *testing.T) {
	d, fq, params := harness(t)
	params["purgeOnDelete"] = "true"
	created, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-no-intent", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := naming.ParseBucketID(created.BucketId)
	fq.Buckets[id.BucketName].Policy.SetID("") // marker lost (e.g. operator rewrote the policy)
	fq.MarkNotEmpty(id.BucketName)
	if _, err := newTestDriver(t, fq, nil).DriverDeleteBucket(context.Background(), &cosi.DriverDeleteBucketRequest{BucketId: created.BucketId}); err != nil {
		t.Fatal(err)
	}
	if len(fq.TreeJobs) != 0 || fq.Files[id.RootPath] == "" {
		t.Fatalf("ambiguous intent deleted data: jobs=%v", fq.TreeJobs)
	}
}

// When the replayed context and the recorded intent disagree, the less
// destructive one wins.
func TestDelete_ContextCannotEscalateRecordedIntent(t *testing.T) {
	d, fq, params := harness(t)
	params["deleteRootDir"] = "false"
	created, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-escalate", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	escalated := baseParams(fq)
	escalated["purgeOnDelete"] = "true"
	if _, err := d.DriverDeleteBucket(context.Background(), &cosi.DriverDeleteBucketRequest{BucketId: created.BucketId, DeleteContext: escalated}); err != nil {
		t.Fatal(err)
	}
	id, _ := naming.ParseBucketID(created.BucketId)
	if len(fq.TreeJobs) != 0 || fq.Files[id.RootPath] == "" {
		t.Fatalf("context escalated a retain bucket to purge: %v", fq.TreeJobs)
	}
}

// P1 #06: a same-name retry with different parameters (10 GiB vs 1 GiB) is
// AlreadyExists and changes nothing.
func TestCreate_ConflictingRetryRejectedBeforeMutation(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	params["quotaLimit"] = fmt.Sprint(10 * gib)
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-quota-conflict", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := naming.ParseBucketID(created.BucketId)
	etag := fq.Buckets[id.BucketName].ETag
	params["quotaLimit"] = fmt.Sprint(1 * gib)
	for _, drv := range []interface {
		DriverCreateBucket(context.Context, *cosi.DriverCreateBucketRequest) (*cosi.DriverCreateBucketResponse, error)
	}{d, newTestDriver(t, fq, nil)} {
		_, err = drv.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-quota-conflict", Parameters: params})
		if status.Code(err) != codes.AlreadyExists {
			t.Fatalf("conflicting retry: want AlreadyExists, got %v", err)
		}
	}
	if got := fq.Quota[id.RootFileID]; got != 10*gib {
		t.Fatalf("conflicting retry changed quota: %d", got)
	}
	if fq.Buckets[id.BucketName].ETag != etag {
		t.Fatal("conflicting retry wrote the bucket policy")
	}
}

// Quota reconciliation is monotonic: an identical retry never shrinks a
// quota that was grown after create.
func TestCreate_IdenticalRetryNeverShrinksQuota(t *testing.T) {
	d, fq, params := harness(t)
	params["quotaLimit"] = fmt.Sprint(1 * gib)
	created, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-quota-grown", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := naming.ParseBucketID(created.BucketId)
	fq.Quota[id.RootFileID] = 5 * gib
	again, err := newTestDriver(t, fq, nil).DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-quota-grown", Parameters: params})
	if err != nil {
		t.Fatalf("identical retry after restart must reconcile via the ownership marker: %v", err)
	}
	if again.BucketId != created.BucketId {
		t.Fatalf("identical retry returned a different handle: %s vs %s", again.BucketId, created.BucketId)
	}
	if got := fq.Quota[id.RootFileID]; got != 5*gib {
		t.Fatalf("identical retry shrank quota to %d", got)
	}
}

// P1 #06: an existing directory at the derived root is never adopted by a
// fresh create (create_fs_path would silently reuse it).
func TestCreate_ForeignSamePathRootRejected(t *testing.T) {
	d, fq, params := harness(t)
	root := naming.RootPath("/k8s-buckets", "bc-foreign-root")
	fq.Files[root] = "foreign-file-id"
	_, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-foreign-root", Parameters: params})
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("want AlreadyExists for a foreign root, got %v", err)
	}
	if len(fq.Buckets) != 0 || fq.Files[root] != "foreign-file-id" {
		t.Fatalf("foreign root create mutated backend: buckets=%d file=%q", len(fq.Buckets), fq.Files[root])
	}
}

// A marker copied onto a different bucket (or onto a replaced root) does
// not confer ownership.
func TestCreate_MarkerForDifferentRootRejected(t *testing.T) {
	d, fq, params := harness(t)
	created, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-marker-root", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := naming.ParseBucketID(created.BucketId)
	fq.Files[id.RootPath] = "replacement-root"
	_, err = d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-marker-root", Parameters: params})
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("marker bound to another root must not reconcile, got %v", err)
	}
}

// P1 #06 lost responses: if rollback cannot unregister an unmarked bucket,
// the durable create intent allows an identical retry in the same process or
// after restart. Conflicting parameters must still be refused.
func TestCreate_LostResponseRetry(t *testing.T) {
	for _, restart := range []bool{false, true} {
		name := "same-process"
		if restart {
			name = "restart"
		}
		t.Run(name, func(t *testing.T) {
			fq := fakequmulo.New()
			t.Cleanup(fq.Close)
			// Fail only bucket unregistration; all filesystem requests reach the fake.
			p := &fsProxy{Server: httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete && r.URL.Path == "/v1/s3/buckets/bc-lost" {
					writeProxyErr(w, http.StatusServiceUnavailable, "internal_error")
					return
				}
				fq.Config.Handler.ServeHTTP(w, r)
			}))}
			t.Cleanup(p.Close)
			params := proxyParams(p, fq)
			params["versioning"] = "Enabled"
			d := proxyDriver(t, p, fq, nil)
			ctx := context.Background()
			fq.FailPolicyPut = true // POST committed; ownership marker write fails.
			if _, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-lost", Parameters: params}); err == nil {
				t.Fatal("expected injected failure")
			}
			if b, ok := fq.Buckets["bc-lost"]; !ok || b.Policy.ID() != "" {
				t.Fatal("setup must leave a registered, unmarked bucket")
			}
			intentPath := ""
			for path := range fq.Files {
				if strings.HasPrefix(path, intentDir+"/bc-lost.") {
					if intentPath != "" {
						t.Fatalf("setup left multiple create intents: %v", fq.Files)
					}
					intentPath = path
				}
			}
			if intentPath == "" {
				t.Fatalf("setup must leave a durable create intent: %v", fq.Files)
			}
			fq.FailPolicyPut = false

			conflicting := proxyParams(p, fq)
			for _, retry := range []*driver.Driver{d, proxyDriver(t, p, fq, nil)} {
				if _, err := retry.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-lost", Parameters: conflicting}); status.Code(err) != codes.AlreadyExists {
					t.Fatalf("retry with different parameters must not adopt, got %v", err)
				}
			}
			if restart {
				d = proxyDriver(t, p, fq, nil)
			}
			resp, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-lost", Parameters: params})
			if err != nil {
				t.Fatalf("identical retry must complete the create: %v", err)
			}
			id, err := naming.ParseBucketID(resp.BucketId)
			if err != nil || !id.Managed || fq.Buckets["bc-lost"].Versioning != "Enabled" || !strings.HasPrefix(fq.Buckets["bc-lost"].Policy.ID(), "qumulo-cosi-v1:bc-lost:") {
				t.Fatalf("completed create incomplete: %+v policy=%q parse error=%v", id, fq.Buckets["bc-lost"].Policy.ID(), err)
			}
			if _, ok := fq.Files[intentPath]; ok {
				t.Fatalf("completed create left a durable intent: %v", fq.Files)
			}
			if _, err := proxyDriver(t, p, fq, nil).DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-lost", Parameters: params}); err != nil {
				t.Fatalf("marked bucket must reconcile after restart: %v", err)
			}
		})
	}
}

// A bucket whose policy carries an Id this driver did not write is foreign.
func TestCreate_ForeignPolicyIDRejected(t *testing.T) {
	d, fq, params := harness(t)
	created, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-foreign-id", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := naming.ParseBucketID(created.BucketId)
	fq.Buckets[id.BucketName].Policy.SetID("operator-policy-7")
	_, err = d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-foreign-id", Parameters: params})
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("foreign policy Id must not be adopted, got %v", err)
	}
	if fq.Buckets[id.BucketName].Policy.ID() != "operator-policy-7" {
		t.Fatal("foreign policy Id was overwritten")
	}
}

// P1 #07: replayed grants never delete the key a consumer Secret may hold.
// The sidecar keeps the Secret from the first delivered response, so the
// first key must survive any number of replays, and Core's two-key limit is
// respected by returning the same persisted credential on replay.
func TestGrant_ReplayKeepsFirstDeliveredKey(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-replay", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	first := grantKey(t, d, created.BucketId, "access", params)
	secretKey := first.Credentials[naming.S3ProtocolKey].Secrets[naming.SecretAccessKeyID]
	for i := 0; i < 4; i++ {
		replay := grantKey(t, newTestDriver(t, fq, nil), created.BucketId, "access", params)
		if replay.Credentials[naming.S3ProtocolKey].Secrets[naming.SecretAccessSecretKey] == "" {
			t.Fatal("replay returned no secret")
		}
		keys := userKeys(fq)
		if len(keys) != 1 {
			t.Fatalf("replay created extra users: %v", keys)
		}
		for _, ids := range keys {
			if len(ids) > 2 {
				t.Fatalf("replay exceeded the two-key limit: %v", ids)
			}
			found := false
			for _, k := range ids {
				found = found || k == secretKey
			}
			if !found {
				t.Fatalf("replay %d deleted the first delivered key %s: %v", i, secretKey, ids)
			}
		}
	}
	bid, _ := naming.ParseBucketID(created.BucketId)
	if n := len(fq.Buckets[bid.BucketName].Policy.Statement); n != 1 {
		t.Fatalf("replays duplicated policy statements: %d", n)
	}
	if _, err := d.DriverRevokeBucketAccess(ctx, &cosi.DriverRevokeBucketAccessRequest{BucketId: created.BucketId, AccountId: first.AccountId}); err != nil {
		t.Fatal(err)
	}
	if len(fq.Users) != 0 {
		t.Fatalf("revoke left keys behind: %v", userKeys(fq))
	}
}

// A grant that fails after minting its key removes only that key; keys from
// earlier successful grants stay valid.
func TestGrant_FailureRemovesOnlyItsOwnKey(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-grant-fail", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	first := grantKey(t, d, created.BucketId, "access", params)
	secretKey := first.Credentials[naming.S3ProtocolKey].Secrets[naming.SecretAccessKeyID]
	// Force the replay to need a policy write, then fail that write.
	bid, _ := naming.ParseBucketID(created.BucketId)
	fq.Buckets[bid.BucketName].Policy.Statement = nil
	fq.FailPolicyPut = true
	if _, err := d.DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{
		BucketId: created.BucketId, Name: "access", AuthenticationType: cosi.AuthenticationType_Key, Parameters: params,
	}); err == nil {
		t.Fatal("expected policy failure")
	}
	keys := userKeys(fq)
	for _, ids := range keys {
		if len(ids) != 1 || ids[0] != secretKey {
			t.Fatalf("failed replay must leave exactly the delivered key, got %v", ids)
		}
	}
}

// P0 #02 / P2 #16: concurrent first grants through independent driver
// instances (separate connection caches) on one bucket all land: no policy
// statement or ACE is lost to an interleaved read-modify-write.
func TestConcurrentGrantsAcrossConnectionsPreserveEveryStatement(t *testing.T) {
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	params := baseParams(fq)
	d0 := newTestDriver(t, fq, nil)
	created, err := d0.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: "bc-concurrent", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	drivers := []interface {
		DriverGrantBucketAccess(context.Context, *cosi.DriverGrantBucketAccessRequest) (*cosi.DriverGrantBucketAccessResponse, error)
		DriverRevokeBucketAccess(context.Context, *cosi.DriverRevokeBucketAccessRequest) (*cosi.DriverRevokeBucketAccessResponse, error)
	}{d0, newTestDriver(t, fq, nil), newTestDriver(t, fq, nil)}
	const n = 6
	var wg sync.WaitGroup
	accounts := make([]string, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := drivers[i%len(drivers)].DriverGrantBucketAccess(context.Background(), &cosi.DriverGrantBucketAccessRequest{
				BucketId: created.BucketId, Name: fmt.Sprintf("access-%d", i), AuthenticationType: cosi.AuthenticationType_Key, Parameters: params,
			})
			errs[i] = err
			if err == nil {
				accounts[i] = resp.AccountId
			}
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("grant %d: %v", i, err)
		}
	}
	bid, _ := naming.ParseBucketID(created.BucketId)
	if got := len(fq.Buckets[bid.BucketName].Policy.Statement); got != n {
		t.Fatalf("lost policy statements: %d of %d", got, n)
	}
	if got := len(fq.ACLs[bid.RootPath].ACES); got < n {
		t.Fatalf("lost ACEs: %d of %d", got, n)
	}

	// Mixed concurrent revokes and grants.
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			drv := drivers[(i+1)%len(drivers)]
			if i%2 == 0 {
				_, errs[i] = drv.DriverRevokeBucketAccess(context.Background(), &cosi.DriverRevokeBucketAccessRequest{BucketId: created.BucketId, AccountId: accounts[i]})
				return
			}
			_, errs[i] = drv.DriverGrantBucketAccess(context.Background(), &cosi.DriverGrantBucketAccessRequest{
				BucketId: created.BucketId, Name: fmt.Sprintf("late-%d", i), AuthenticationType: cosi.AuthenticationType_Key, Parameters: params,
			})
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("mixed op %d: %v", i, err)
		}
	}
	// n/2 revoked, n/2 original odd grants remain, n/2 late grants added.
	if got := len(fq.Buckets[bid.BucketName].Policy.Statement); got != n {
		t.Fatalf("mixed grants/revokes: statements=%d want %d: %+v", got, n, fq.Buckets[bid.BucketName].Policy.Statement)
	}
	for i := 0; i < n; i += 2 {
		aid, _ := naming.ParseAccountID(accounts[i])
		if containsTrustee(fq.ACLs[bid.RootPath].ACES, aid.AuthID) {
			t.Fatalf("revoked trustee %s still has an ACE", aid.AuthID)
		}
	}
}

// Operator-managed policy content survives grants and revokes untouched.
func TestGrantRevokePreserveOperatorPolicyContent(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	created, err := d.DriverCreateBucket(ctx, &cosi.DriverCreateBucketRequest{Name: "bc-operator", Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	bid, _ := naming.ParseBucketID(created.BucketId)
	operator := qumulo.PolicyStatement{
		Sid:       "operator-audit",
		Effect:    "Allow",
		Principal: []byte(`{"Qumulo":["auth_id:500"]}`),
		Action:    []string{"s3:GetObject"},
		Condition: []byte(`{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}`),
	}
	fq.Buckets[bid.BucketName].Policy.Statement = append(fq.Buckets[bid.BucketName].Policy.Statement, operator)
	granted := grantKey(t, d, created.BucketId, "access", params)
	if _, err := d.DriverRevokeBucketAccess(ctx, &cosi.DriverRevokeBucketAccessRequest{BucketId: created.BucketId, AccountId: granted.AccountId}); err != nil {
		t.Fatal(err)
	}
	stmts := fq.Buckets[bid.BucketName].Policy.Statement
	if len(stmts) != 1 || stmts[0].Sid != "operator-audit" || string(stmts[0].Condition) != string(operator.Condition) {
		t.Fatalf("operator statement altered: %+v", stmts)
	}
}

func TestDelete_RetainedRootSurvivesIdenticalRetryAndRestart(t *testing.T) {
	for _, tc := range []struct {
		name                             string
		purge, retainContext, loseMarker bool
	}{
		{name: "recorded-retention"},
		{name: "context-downgrade", purge: true, retainContext: true},
		{name: "lost-marker", purge: true, loseMarker: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, fq, params := harness(t)
			params["deleteRootDir"] = "false"
			if tc.purge {
				params["purgeOnDelete"] = "true"
			}
			ctx := context.Background()
			resp, err := d.DriverCreateBucket(ctx, createReq("bc-retry", params))
			if err != nil {
				t.Fatal(err)
			}
			id, _ := naming.ParseBucketID(resp.BucketId)
			if tc.loseMarker {
				fq.Buckets[id.BucketName].Policy.SetID("")
			}
			fq.Files[id.RootPath+"/important"] = "child"
			deleteParams := map[string]string{"purgeOnDelete": "true"}
			if tc.retainContext {
				deleteParams = map[string]string{"deleteRootDir": "false"}
			}
			req := &cosi.DriverDeleteBucketRequest{BucketId: resp.BucketId, DeleteContext: deleteParams}
			for i := 0; i < 4; i++ {
				if i == 2 {
					d = newTestDriver(t, fq, nil)
				}
				if i == 3 {
					req.DeleteContext = map[string]string{"purgeOnDelete": "true"}
				}
				if _, err := d.DriverDeleteBucket(ctx, req); err != nil {
					t.Fatal(err)
				}
				if len(fq.Buckets) != 0 || len(fq.TreeJobs) != 0 || fq.Files[id.RootPath] != id.RootFileID || fq.Files[id.RootPath+"/important"] != "child" {
					t.Fatalf("delete %d did not retain the original tree", i)
				}
			}
		})
	}
}

func TestDelete_InterruptedPurgeResumesAfterRestart(t *testing.T) {
	d, fq, params := harness(t)
	params["purgeOnDelete"] = "true"
	ctx := context.Background()
	resp, err := d.DriverCreateBucket(ctx, createReq("bc-resume", params))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := naming.ParseBucketID(resp.BucketId)
	fq.FailTreeDeleteN.Store(1)
	req := &cosi.DriverDeleteBucketRequest{BucketId: resp.BucketId}
	if _, err := d.DriverDeleteBucket(ctx, req); err == nil || len(fq.Buckets) != 0 {
		t.Fatal("wanted interruption after unregister")
	}
	if _, err := newTestDriver(t, fq, nil).DriverDeleteBucket(ctx, req); err != nil {
		t.Fatal(err)
	}
	if len(fq.TreeJobs) != 1 || fq.TreeJobs[0] != id.RootFileID || fq.Files[id.RootPath] != "" {
		t.Fatal("did not resume authorized purge by original ID")
	}
}

// The competing owner registers the same path after both existence checks,
// just before our POST. Even ownership of the directory is insufficient.
func TestCreate_CompetingRegistrationBetweenLookupAndPOST(t *testing.T) {
	fq := fakequmulo.New711()
	t.Cleanup(fq.Close)
	const name = "bc-competing"
	root := naming.RootPath("/k8s-buckets", name)
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: fq.URL, Credentials: qumulo.Credentials{Token: fq.Token}, TLS: qumulo.TLSConfig{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	p := &fsProxy{Server: httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/s3/buckets/" {
			once.Do(func() {
				no := false
				if _, err := conn.CreateBucket(r.Context(), qumulo.CreateBucketRequest{Name: name, Path: root, CreateFSPath: &no}); err != nil {
					t.Errorf("competing POST: %v", err)
				}
			})
		}
		fq.Config.Handler.ServeHTTP(w, r)
	}))}
	t.Cleanup(p.Close)
	params := proxyParams(p, fq)
	params["quotaLimit"] = "1048576"
	params["versioning"] = "Enabled"
	d := proxyDriver(t, p, fq, nil)
	for _, drv := range []*driver.Driver{d, d, proxyDriver(t, p, fq, nil)} {
		if _, err := drv.DriverCreateBucket(context.Background(), createReq(name, params)); status.Code(err) != codes.AlreadyExists {
			t.Fatalf("competing bucket adopted: %v", err)
		}
		b := fq.Buckets[name]
		if b == nil || b.ETag != 1 || b.Policy.HasID() || b.Versioning != "Unversioned" || len(fq.Quota) != 0 || fq.Files[root] == "" {
			t.Fatal("competing resource changed")
		}
	}
}

func TestCreate_RegistrationReceiptRejectsReplacementOnSameRoot(t *testing.T) {
	ctx := context.Background()
	fq := fakequmulo.New711()
	t.Cleanup(fq.Close)
	p := newFSProxy(t, fq)
	p.failBucketDelete.Store(true)
	fq.FailPolicyPut = true
	const name = "bc-registration"
	req := createReq(name, proxyParams(p, fq))
	if _, err := proxyDriver(t, p, fq, nil).DriverCreateBucket(ctx, req); err == nil || len(p.intentEntries()) != 2 {
		t.Fatal("expected interrupted create with both receipts")
	}
	fq.FailPolicyPut = false
	p.failBucketDelete.Store(false)
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: fq.URL, Credentials: qumulo.Credentials{Token: fq.Token}, TLS: qumulo.TLSConfig{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	root := fq.Buckets[name].Path
	original := fq.Files[root]
	if err := conn.DeleteBucket(ctx, name, false); err != nil {
		t.Fatal(err)
	}
	createFS := false
	if _, err := conn.CreateBucket(ctx, qumulo.CreateBucketRequest{Name: name, Path: root, CreateFSPath: &createFS}); err != nil {
		t.Fatal(err)
	}
	if _, err := proxyDriver(t, p, fq, nil).DriverCreateBucket(ctx, req); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("reused old registration receipt: %v", err)
	}
	if fq.Buckets[name].ETag != 1 || fq.Files[root] != original || fq.Buckets[name].Policy.HasID() {
		t.Fatal("replacement was changed")
	}
}

func TestCreate_UnacknowledgedPOSTDoesNotProveRegistration(t *testing.T) {
	fq := fakequmulo.New711()
	t.Cleanup(fq.Close)
	p := &fsProxy{Server: httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/s3/buckets/" {
			rec := httptest.NewRecorder()
			fq.Config.Handler.ServeHTTP(rec, r)
			if rec.Code != 200 {
				t.Error("bucket POST did not commit")
			}
			writeProxyErr(w, 503, "internal_error")
			return
		}
		fq.Config.Handler.ServeHTTP(w, r)
	}))}
	t.Cleanup(p.Close)
	d := proxyDriver(t, p, fq, nil)
	ctx := context.Background()
	req := createReq("bc-unacknowledged", proxyParams(p, fq))
	if _, err := d.DriverCreateBucket(ctx, req); status.Code(err) != codes.Unavailable {
		t.Fatalf("expected ambiguous POST: %v", err)
	}
	for _, drv := range []*driver.Driver{d, proxyDriver(t, p, fq, nil)} {
		if _, err := drv.DriverCreateBucket(ctx, req); status.Code(err) != codes.AlreadyExists {
			t.Fatalf("ambiguous POST treated as registration proof: %v", err)
		}
		if b := fq.Buckets["bc-unacknowledged"]; b == nil || b.ETag != 1 || b.Policy.HasID() {
			t.Fatal("ambiguous registration changed")
		}
	}
}

func TestCreate_UnqualifiedPolicyWriterDoesNotAllocateRoot(t *testing.T) {
	fq := fakequmulo.New711()
	t.Cleanup(fq.Close)
	fq.PolicyValidator = "ignored"
	d := newTestDriver(t, fq, func(c *config.Driver) { c.PolicyIfMatchVerified = false })
	if _, err := d.DriverCreateBucket(context.Background(), createReq("bc-unverified", baseParams(fq))); status.Code(err) != codes.FailedPrecondition || len(fq.Files)+len(fq.Buckets) != 0 {
		t.Fatalf("unqualified writer mutated cluster: %v", err)
	}
}
