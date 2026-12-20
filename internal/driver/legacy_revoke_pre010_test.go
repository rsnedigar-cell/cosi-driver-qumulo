package driver_test

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
	fakequmulo "github.com/rsnedigar-cell/cosi-driver-qumulo/test/fake_qumulo"
)

// dropGrantState removes every grant receipt and replay record, leaving the
// cluster in the state a 0.1.0 driver produced: the local user, its key,
// the policy statement and the ACE exist, but no grant records do.
func dropGrantState(fq *fakequmulo.Server) int {
	removed := 0
	for p, id := range fq.Files {
		if strings.Contains(p, ".qumulo-cosi-grants") {
			delete(fq.Files, p)
			delete(fq.FileData, id)
			removed++
		}
	}
	return removed
}

func grantPaths(fq *fakequmulo.Server) []string {
	var out []string
	for p := range fq.Files {
		if strings.Contains(p, ".qumulo-cosi-grants") {
			out = append(out, p)
		}
	}
	return out
}

// W1-1: revoking a genuine 0.1.0-era access account (legacy account handle
// without an auth ID, no grant record on the cluster) must converge for
// both legacy q1 and current bucket handles, and stay idempotent.
func TestLegacyQ1RevokeOfGenuinePre020Grant(t *testing.T) {
	for _, legacyBucket := range []bool{false, true} {
		name := "current-bucket-id"
		if legacyBucket {
			name = "q1-bucket-id"
		}
		t.Run(name, func(t *testing.T) {
			d, fq, params := harness(t)
			ctx := context.Background()
			created, err := d.DriverCreateBucket(ctx, createReq("bc-pre020-revoke", params))
			if err != nil {
				t.Fatal(err)
			}
			g := grantKey(t, d, created.BucketId, "access", params)
			bid, err := naming.ParseBucketID(created.BucketId)
			if err != nil {
				t.Fatal(err)
			}
			aid, err := naming.ParseAccountID(g.AccountId)
			if err != nil {
				t.Fatal(err)
			}
			if dropGrantState(fq) == 0 {
				t.Fatal("fixture: grant wrote no grant records to remove")
			}
			bucketID := created.BucketId
			if legacyBucket {
				bucketID = naming.BucketID{Endpoint: bid.Endpoint, RESTPort: bid.RESTPort, BucketName: bid.BucketName}.String()
			}
			legacyAccount := naming.AccountID{Endpoint: aid.Endpoint, Username: aid.Username, AccessKeyPfx: aid.AccessKeyPfx}.String()
			req := &cosi.DriverRevokeBucketAccessRequest{BucketId: bucketID, AccountId: legacyAccount, RevokeAccessContext: params}
			if _, err := newTestDriver(t, fq, nil).DriverRevokeBucketAccess(ctx, req); err != nil {
				t.Fatalf("revoke of genuine 0.1.0-era grant must converge: %v", err)
			}
			if len(fq.Users) != 0 {
				t.Fatalf("legacy revoke left the grant user behind: %d", len(fq.Users))
			}
			if b := fq.Buckets[bid.BucketName]; b != nil && b.Policy != nil && len(b.Policy.Statement) != 0 {
				t.Fatalf("legacy revoke left policy statements: %+v", b.Policy.Statement)
			}
			if acl := fq.ACLs[bid.RootPath]; acl != nil && containsTrustee(acl.ACES, aid.AuthID) {
				t.Fatalf("legacy revoke left the ACE behind: %+v", acl)
			}
			if _, err := newTestDriver(t, fq, nil).DriverRevokeBucketAccess(ctx, req); err != nil {
				t.Fatalf("legacy revoke retry must be idempotent: %v", err)
			}
		})
	}
}

// A newer grant whose creation receipt exists but whose replay record is
// missing cannot be verified through a legacy handle and stays fail-closed.
func TestLegacyRevokeWithReceiptButNoRecordFailsClosed(t *testing.T) {
	d, fq, params := harness(t)
	ctx := context.Background()
	b, err := d.DriverCreateBucket(ctx, createReq("bc-receipt-only", params))
	if err != nil {
		t.Fatal(err)
	}
	g := grantKey(t, d, b.BucketId, "access", params)
	aid, err := naming.ParseAccountID(g.AccountId)
	if err != nil {
		t.Fatal(err)
	}
	removedRecord := false
	for _, p := range grantPaths(fq) {
		if strings.HasSuffix(p, "/credential.v1") {
			delete(fq.FileData, fq.Files[p])
			delete(fq.Files, p)
			removedRecord = true
		}
	}
	if !removedRecord || len(grantPaths(fq)) == 0 {
		t.Fatalf("fixture: want receipt kept and record removed, paths=%v", grantPaths(fq))
	}
	aid.AuthID = ""
	aid.RestoreMode = ""
	req := &cosi.DriverRevokeBucketAccessRequest{BucketId: b.BucketId, AccountId: aid.String()}
	if _, err := newTestDriver(t, fq, nil).DriverRevokeBucketAccess(ctx, req); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("unverifiable newer grant accepted through legacy handle: %v", err)
	}
	if u := fq.Users[aid.Username]; u == nil || len(u.Keys) != 1 {
		t.Fatal("failed legacy revoke damaged a live grant")
	}
}
