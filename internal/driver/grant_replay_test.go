package driver_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/driver"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
	fakequmulo "github.com/rsnedigar-cell/cosi-driver-qumulo/test/fake_qumulo"
)

func TestGrant_LostResponseAndStatusConflictAfterRestart(t *testing.T) {
	for _, loss := range []string{"Core-key-POST", "Grant-RPC"} {
		t.Run(loss, func(t *testing.T) {
			ctx := context.Background()
			fq := fakequmulo.New711()
			t.Cleanup(fq.Close)
			var minted, retired atomic.Int32
			p := &fsProxy{Server: httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && r.URL.Path == "/v1/s3/access-keys/" && minted.Add(1) == 1 && loss == "Core-key-POST" {
					rec := httptest.NewRecorder()
					fq.Config.Handler.ServeHTTP(rec, r)
					if rec.Code != 200 {
						t.Error("key A was not created")
					}
					writeProxyErr(w, 503, "internal_error")
					return
				}
				if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/s3/access-keys/") {
					retired.Add(1)
				}
				fq.Config.Handler.ServeHTTP(w, r)
			}))}
			t.Cleanup(p.Close)
			params := proxyParams(p, fq)
			d := proxyDriver(t, p, fq, nil)
			b, err := d.DriverCreateBucket(ctx, createReq("bc-lost-grant", params))
			if err != nil {
				t.Fatal(err)
			}
			req := &cosi.DriverGrantBucketAccessRequest{BucketId: b.BucketId, Name: "access", AuthenticationType: cosi.AuthenticationType_Key, Parameters: params}
			first, err := d.DriverGrantBucketAccess(ctx, req)
			if (err != nil) != (loss == "Core-key-POST") {
				t.Fatalf("unexpected first grant result: %v", err)
			}
			username := naming.Username(b.BucketId, "access")
			if len(fq.Users[username].Keys) != 1 {
				t.Fatal("expected key A")
			}
			a := fq.Users[username].Keys[0].AccessKeyID
			// No consumer Secret yet. The next response is delivered, but
			// writing status conflicts. The sidecar never updates this Secret.
			restarted := proxyDriver(t, p, fq, nil)
			delivered := grantKey(t, restarted, b.BucketId, "access", params)
			secret := delivered.Credentials[naming.S3ProtocolKey].Secrets
			wantCount := int32(2)
			if first != nil {
				wantCount = 1
				if first.AccountId != delivered.AccountId || first.Credentials[naming.S3ProtocolKey].Secrets[naming.SecretAccessSecretKey] != secret[naming.SecretAccessSecretKey] {
					t.Fatal("lost RPC rotated credentials")
				}
			} else if secret[naming.SecretAccessKeyID] == a {
				t.Fatal("expected key B after lost Core response")
			}
			for i := 0; i < 3; i++ {
				if i == 1 {
					restarted = proxyDriver(t, p, fq, nil)
				}
				replay := grantKey(t, restarted, b.BucketId, "access", params)
				got := replay.Credentials[naming.S3ProtocolKey].Secrets
				if got[naming.SecretAccessKeyID] != secret[naming.SecretAccessKeyID] || got[naming.SecretAccessSecretKey] != secret[naming.SecretAccessSecretKey] || replay.AccountId != delivered.AccountId {
					t.Fatal("replay diverged from consumer Secret")
				}
				keys := fq.Users[username].Keys
				if minted.Load() != wantCount || retired.Load() != 0 || len(keys) != int(wantCount) || keys[0].AccessKeyID != a || keys[len(keys)-1].SecretAccessKey != secret[naming.SecretAccessSecretKey] {
					t.Fatal("replay damaged an active key")
				}
			}
			if len(fq.FileData) != 1 {
				t.Fatal("missing replay record")
			}
			for _, data := range fq.FileData {
				if len(data) == 0 || bytes.Contains(data, []byte(secret[naming.SecretAccessSecretKey])) {
					t.Fatal("empty or plaintext replay record")
				}
			}
			if _, err := restarted.DriverRevokeBucketAccess(ctx, &cosi.DriverRevokeBucketAccessRequest{BucketId: b.BucketId, AccountId: delivered.AccountId}); err != nil {
				t.Fatal(err)
			}
			if len(fq.Users) != 0 || len(fq.FileData) != 0 || retired.Load() != wantCount {
				t.Fatal("revoke did not remove every key and replay record")
			}
		})
	}
}

func TestGrant_ForeignSameNameAccountRejected(t *testing.T) {
	ctx := context.Background()
	d, fq, params := harness(t)
	b, err := d.DriverCreateBucket(ctx, createReq("bc-foreign-account", params))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: fq.URL, Credentials: qumulo.Credentials{Token: fq.Token}, TLS: qumulo.TLSConfig{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	username := naming.Username(b.BucketId, "access")
	foreign, err := conn.CreateUser(ctx, username, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	bid, _ := naming.ParseBucketID(b.BucketId)
	for n := 0; n <= 2; n++ {
		if n > 0 {
			if _, err := conn.CreateAccessKey(ctx, qumulo.Identity{AuthID: foreign.ID}); err != nil {
				t.Fatal(err)
			}
		}
		_, err := newTestDriver(t, fq, nil).DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{BucketId: b.BucketId, Name: "access", AuthenticationType: cosi.AuthenticationType_Key, Parameters: params})
		if status.Code(err) != codes.AlreadyExists {
			t.Fatalf("accepted foreign account: %v", err)
		}
		if len(fq.Users[username].Keys) != n || fq.Users[username].ID != foreign.ID || len(fq.Buckets[bid.BucketName].Policy.Statement) != 0 || len(fq.ACLs) != 0 {
			t.Fatal("foreign account, keys or authorizations changed")
		}
	}
}

func TestGrant_CorruptReplayRecordPreservesDeliveredKey(t *testing.T) {
	ctx := context.Background()
	d, fq, params := harness(t)
	b, err := d.DriverCreateBucket(ctx, createReq("bc-corrupt-record", params))
	if err != nil {
		t.Fatal(err)
	}
	g := grantKey(t, d, b.BucketId, "access", params)
	for _, data := range fq.FileData {
		data[0] ^= 1
	}
	_, err = newTestDriver(t, fq, nil).DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{BucketId: b.BucketId, Name: "access", AuthenticationType: cosi.AuthenticationType_Key, Parameters: params})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("unverified grant replay: %v", err)
	}
	keys := fq.Users[naming.Username(b.BucketId, "access")].Keys
	if len(keys) != 1 || keys[0].AccessKeyID != g.Credentials[naming.S3ProtocolKey].Secrets[naming.SecretAccessKeyID] {
		t.Fatal("tampered record affected live credentials")
	}
}

func TestGrant_StableWrappingKeyAcrossRESTCredentialRotation(t *testing.T) {
	ctx := context.Background()
	_, fq, params := harness(t)
	cfg := testDriverConfig(t, fq)
	newDriver := func(key string) *driver.Driver {
		return driver.New(cfg, staticSecrets{"token": []byte(fq.Token), "grant.key": []byte(key)}, testLogger(), driver.NewTestMetrics())
	}
	key := strings.Repeat("x", 32)
	d := newDriver(key)
	b, err := d.DriverCreateBucket(ctx, createReq("bc-rotation", params))
	if err != nil {
		t.Fatal(err)
	}
	first := grantKey(t, d, b.BucketId, "access", params)
	fq.Token = "rotated-test-credential"
	replayed := grantKey(t, newDriver(key), b.BucketId, "access", params)
	if replayed.AccountId != first.AccountId || replayed.Credentials[naming.S3ProtocolKey].Secrets[naming.SecretAccessSecretKey] != first.Credentials[naming.S3ProtocolKey].Secrets[naming.SecretAccessSecretKey] {
		t.Fatal("REST credential rotation changed the delivered key")
	}
	if _, err := newDriver(strings.Repeat("y", 32)).DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{BucketId: b.BucketId, Name: "access", AuthenticationType: cosi.AuthenticationType_Key, Parameters: params}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("wrong wrapping key accepted: %v", err)
	}
	if _, err := newDriver(strings.Repeat("y", 32)).DriverRevokeBucketAccess(ctx, &cosi.DriverRevokeBucketAccessRequest{BucketId: b.BucketId, AccountId: first.AccountId}); err != nil {
		t.Fatal(err)
	}
	if len(fq.FileData) != 0 || len(fq.Users) != 0 {
		t.Fatal("revoke required decryption of the record")
	}
}

func TestGrant_ReplayCannotBroadenReadOnlyStatement(t *testing.T) {
	d, fq, params := harness(t)
	b, err := d.DriverCreateBucket(context.Background(), createReq("bc-restricted", params))
	if err != nil {
		t.Fatal(err)
	}
	params["accessMode"] = "ro"
	grantKey(t, d, b.BucketId, "access", params)
	etag := fq.Buckets["bc-restricted"].ETag
	params["accessMode"] = "rw"
	_, err = newTestDriver(t, fq, nil).DriverGrantBucketAccess(context.Background(), &cosi.DriverGrantBucketAccessRequest{BucketId: b.BucketId, Name: "access", AuthenticationType: cosi.AuthenticationType_Key, Parameters: params})
	if status.Code(err) != codes.FailedPrecondition || fq.Buckets["bc-restricted"].ETag != etag {
		t.Fatalf("read-only policy broadened on replay: %v", err)
	}
}

func TestLegacyRevokeRejectsWrongDeliveryRecord(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	b, err := d.DriverCreateBucket(ctx, createReq("bc-legacy-record", params))
	if err != nil {
		t.Fatal(err)
	}
	g := grantKey(t, d, b.BucketId, "access", params)
	aid, err := naming.ParseAccountID(g.AccountId)
	if err != nil {
		t.Fatal(err)
	}
	aid.AuthID = ""
	aid.AccessKeyPfx = "mismatch"
	req := &cosi.DriverRevokeBucketAccessRequest{BucketId: b.BucketId, AccountId: aid.String()}
	if _, err := newTestDriver(t, fq, nil).DriverRevokeBucketAccess(ctx, req); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("legacy handle matched a different grant: %v", err)
	}
	if u := fq.Users[aid.Username]; u == nil || len(u.Keys) != 1 || len(fq.FileData) != 1 || len(fq.Buckets["bc-legacy-record"].Policy.Statement) != 1 {
		t.Fatal("mismatching legacy handle damaged a live grant")
	}
}
