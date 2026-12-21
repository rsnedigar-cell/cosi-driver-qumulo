package simulator

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func newTestClient(t *testing.T, sim *ArraySimulator, opts ...func(*qumulo.DialConfig)) *qumulo.Connection {
	t.Helper()
	cfg := qumulo.DialConfig{
		Endpoint:    sim.URL,
		Credentials: qumulo.Credentials{Token: sim.Token()},
		TLS:         qumulo.TLSConfig{InsecureSkipVerify: true},
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	conn, err := qumulo.NewConnection(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func simHTTP(ctx context.Context, sim *ArraySimulator, method, requestPath string, body []byte, headers map[string]string) (*http.Response, []byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, sim.URL+requestPath, reader)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+sim.Token())
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := sim.Client().Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(resp.Body)
	return resp, raw, readErr
}

func TestSimulatorVersionAuthAndProfiles(t *testing.T) {
	sim := NewPlainArraySimulator(MustRecordedProfile("7.9.2.2"))
	t.Cleanup(sim.Close)
	conn := newTestClient(t, sim)

	revision, err := conn.ProbeVersion(context.Background())
	if err != nil || revision != "Qumulo Core 7.9.2.2" {
		t.Fatalf("ProbeVersion = %q, %v", revision, err)
	}
	settings, err := conn.S3Settings(context.Background())
	if err != nil || !settings.Enabled {
		t.Fatalf("S3Settings = %+v, %v", settings, err)
	}
	bad := newTestClient(t, sim, func(cfg *qumulo.DialConfig) {
		cfg.Credentials.Token = "wrong-token"
	})
	if _, err := bad.Version(context.Background()); err == nil {
		t.Fatal("wrong bearer token was accepted")
	} else if api, ok := qumulo.AsAPIError(err); !ok || api.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token error = %v", err)
	}
	// Login with username/password still yields the simulator bearer token.
	login := newTestClient(t, sim, func(cfg *qumulo.DialConfig) {
		cfg.Credentials = qumulo.Credentials{Username: "admin", Password: "secret"}
	})
	if _, err := login.Version(context.Background()); err != nil {
		t.Fatalf("password login failed: %v", err)
	}
	if got := sim.SnapshotState().Version; got != "Qumulo Core 7.9.2.2" {
		t.Fatalf("state version = %q", got)
	}
}

func TestSimulatorETagModesAndAccessKeyQueryLock(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       ETagIfMatchMode
		wantPrefix string
		wantStatus int
		wantSame   bool
	}{
		{name: "enforced", mode: ETagIfMatchEnforced, wantStatus: http.StatusPreconditionFailed},
		{name: "ignored", mode: ETagIfMatchIgnored, wantStatus: http.StatusOK, wantSame: true},
		{name: "weak", mode: ETagIfMatchWeak, wantPrefix: `W/"`, wantStatus: http.StatusPreconditionFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim := NewPlainArraySimulatorWithOptions(ArraySimulatorOptions{
				Profile:         MustRecordedProfile("7.11.0"),
				ETagIfMatchMode: tc.mode,
			})
			t.Cleanup(sim.Close)
			conn := newTestClient(t, sim)
			ctx := context.Background()
			if _, err := conn.CreateBucket(ctx, qumulo.CreateBucketRequest{Name: "bucket-a"}); err != nil {
				t.Fatal(err)
			}
			policy, etag, err := conn.GetBucketPolicy(ctx, "bucket-a")
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantPrefix != "" && !strings.HasPrefix(etag, tc.wantPrefix) {
				t.Fatalf("etag = %q, want prefix %q", etag, tc.wantPrefix)
			}
			before := sim.SnapshotState()
			if len(before.Buckets) != 1 {
				t.Fatalf("bucket state = %+v", before.Buckets)
			}
			policyJSON, _ := json.Marshal(policy)
			resp, _, err := simHTTP(ctx, sim, http.MethodPut, "/v1/s3/buckets/bucket-a/policy", policyJSON, map[string]string{"If-Match": `"999"`})
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("stale If-Match status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			after := sim.SnapshotState()
			if tc.wantSame && after.Buckets[0].ETag != before.Buckets[0].ETag {
				t.Fatalf("ignored validator changed etag: before=%q after=%q", before.Buckets[0].ETag, after.Buckets[0].ETag)
			}
			if !tc.wantSame && !strings.HasPrefix(etag, tc.wantPrefix) && before.Buckets[0].ETag == after.Buckets[0].ETag {
				t.Fatalf("enforced stale PUT changed policy state unexpectedly: before=%+v after=%+v", before.Buckets[0], after.Buckets[0])
			}
		})
	}

	// The 7.9.2.2 contract lock rejects ?user= combined with paging.
	oldSim := NewPlainArraySimulator(MustRecordedProfile("7.9.2.2"))
	t.Cleanup(oldSim.Close)
	oldConn := newTestClient(t, oldSim)
	ctx := context.Background()
	user, err := oldConn.CreateUser(ctx, "alice", "unusable")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oldConn.CreateAccessKey(ctx, qumulo.Identity{AuthID: user.ID}); err != nil {
		t.Fatal(err)
	}
	resp, _, err := simHTTP(ctx, oldSim, http.MethodGet, "/v1/s3/access-keys/?user=alice&limit=100", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("7.9.2.2 user+paging status = %d, want 400", resp.StatusCode)
	}

	// 7.11 accepts auth_id:<id> references and rejects a bare auth id.
	newSim := NewPlainArraySimulator(MustRecordedProfile("7.11.0"))
	t.Cleanup(newSim.Close)
	newConn := newTestClient(t, newSim)
	newUser, err := newConn.CreateUser(ctx, "bob", "unusable")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newConn.CreateAccessKey(ctx, qumulo.Identity{AuthID: newUser.ID}); err != nil {
		t.Fatal(err)
	}
	keys, err := newConn.ListAccessKeys(ctx, "auth_id:"+newUser.ID)
	if err != nil || len(keys) != 1 || keys[0].Owner.AuthID != newUser.ID {
		t.Fatalf("7.11 auth_id reference keys = %+v, %v", keys, err)
	}
	resp, _, err = simHTTP(ctx, newSim, http.MethodGet, "/v1/s3/access-keys/?user="+newUser.ID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("7.11 bare auth_id status = %d, want 404", resp.StatusCode)
	}
}

func TestSimulatorStateCRUDAndFaultIsolation(t *testing.T) {
	sim := NewPlainArraySimulator(MustRecordedProfile("7.11.0"))
	t.Cleanup(sim.Close)
	conn := newTestClient(t, sim, func(cfg *qumulo.DialConfig) {
		cfg.PolicyIfMatchVerified = true
	})
	ctx := context.Background()

	dir, err := conn.EnsureDirectory(ctx, "/vol/src", "0755")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.CreateDirectory(ctx, "/vol/src", "sub"); err != nil {
		t.Fatal(err)
	}
	file, err := conn.CreateFile(ctx, "/vol/src", "hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteFileData(ctx, file.ID, []byte("hello world")); err != nil {
		t.Fatal(err)
	}
	attrs, err := conn.FileAttributes(ctx, "/vol/src/hello.txt")
	if err != nil || attrs.Size != "11" || attrs.Mode != "0644" {
		t.Fatalf("file attrs = %+v, %v", attrs, err)
	}
	got, err := conn.ReadFileRange(ctx, file.ID, "", 1, 4)
	if err != nil || string(got) != "ello" {
		t.Fatalf("ReadFileRange = %q, %v", got, err)
	}
	if _, err := conn.EnsureQuotaAtLeast(ctx, dir.ID, 12345); err != nil {
		t.Fatal(err)
	}
	quota, err := conn.GetQuota(ctx, dir.ID)
	if err != nil || quota.Limit != 12345 || quota.ETag == "" {
		t.Fatalf("quota = %+v, %v", quota, err)
	}

	// NFS and SMB protocol resources with ETag-guarded mutation.
	export, err := conn.CreateNFSExport(ctx, qumulo.NFSExportRequest{
		ExportPath: "/exports/vol", FSPath: "/vol/src", Description: "one",
		Restrictions: []qumulo.NFSRestriction{{HostRestrictions: []string{"192.0.2.0/24"}, RequiredAuthenticationMode: qumulo.NFSAuthNone, UserMapping: qumulo.NFSMapNone}},
	}, false)
	if err != nil || export.ID == "" || export.ETag == "" {
		t.Fatalf("CreateNFSExport = %+v, %v", export, err)
	}
	patched, err := conn.PatchNFSExport(ctx, export.ID, qumulo.PatchNFSExportRequest{Description: ptrString("two")}, qumulo.NFSExportWriteOptions{IfMatch: export.ETag})
	if err != nil || patched.Description != "two" {
		t.Fatalf("PatchNFSExport = %+v, %v", patched, err)
	}
	if _, err := conn.PatchNFSExport(ctx, export.ID, qumulo.PatchNFSExportRequest{Description: ptrString("stale")}, qumulo.NFSExportWriteOptions{IfMatch: export.ETag}); err == nil {
		t.Fatal("stale NFS If-Match was accepted")
	} else if api, ok := qumulo.AsAPIError(err); !ok || api.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("stale NFS error = %v", err)
	}

	share, err := conn.CreateSMBShare(ctx, qumulo.SMBShareRequest{
		ShareName: "share-a", FSPath: "/vol/src", Description: "one",
		Permissions:                   []qumulo.SMBSharePermission{{Type: qumulo.SMBPermissionAllowed, Trustee: qumulo.Identity{Domain: "WORLD", Name: "Everyone"}, Rights: []qumulo.SMBRight{qumulo.SMBRightRead, qumulo.SMBRightWrite}}},
		NetworkPermissions:            []qumulo.SMBNetworkPermission{{Type: qumulo.SMBPermissionAllowed, AddressRanges: []string{}, Rights: []qumulo.SMBRight{qumulo.SMBRightRead}}},
		AccessBasedEnumerationEnabled: true, DefaultFileCreateMode: "0644", DefaultDirectoryCreateMode: "0755", BytesPerSector: "512", RequireEncryption: true,
	}, false)
	if err != nil || share.ID == "" || share.ETag == "" {
		t.Fatalf("CreateSMBShare = %+v, %v", share, err)
	}
	if _, err := conn.PatchSMBShare(ctx, share.ID, qumulo.PatchSMBShareRequest{Description: ptrString("two")}, qumulo.SMBShareWriteOptions{IfMatch: share.ETag}); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.PatchSMBShare(ctx, share.ID, qumulo.PatchSMBShareRequest{Description: ptrString("stale")}, qumulo.SMBShareWriteOptions{IfMatch: share.ETag}); err == nil {
		t.Fatal("stale SMB If-Match was accepted")
	}

	// Bucket + policy read-modify-write.
	if _, err := conn.CreateBucket(ctx, qumulo.CreateBucketRequest{Name: "bucket-a"}); err != nil {
		t.Fatal(err)
	}
	buckets, err := conn.ListBuckets(ctx)
	if err != nil || len(buckets) != 1 || buckets[0].Name != "bucket-a" {
		t.Fatalf("ListBuckets = %+v, %v", buckets, err)
	}
	bucket, err := conn.GetBucket(ctx, "bucket-a")
	if err != nil || bucket.Name != "bucket-a" {
		t.Fatalf("GetBucket = %+v, %v", bucket, err)
	}
	policy, etag, err := conn.GetBucketPolicy(ctx, "bucket-a")
	if err != nil || etag == "" || policy == nil {
		t.Fatalf("GetBucketPolicy = %+v etag=%q err=%v", policy, etag, err)
	}
	policy.Statement = append(policy.Statement, qumulo.PolicyStatement{
		Sid: "cosi-cosi-0123456789abcdef0123456789abcdef", Effect: "Allow",
		Principal: json.RawMessage(`{"Qumulo":["auth_id:500"]}`),
		Action:    []string{"s3:GetObject"}, Resource: []string{"arn:aws:s3:::bucket-a/*"},
	})
	if err := conn.PutBucketPolicy(ctx, "bucket-a", policy, etag); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.PatchBucket(ctx, "bucket-a", qumulo.PatchBucketRequest{Versioning: ptrString("Enabled")}); err != nil {
		t.Fatal(err)
	}
	if err := conn.DeleteNFSExport(ctx, export.ID, patched.ETag); err != nil {
		t.Fatal(err)
	}
	currentShare, err := conn.GetSMBShare(ctx, share.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.DeleteSMBShare(ctx, share.ID, currentShare.ETag); err != nil {
		t.Fatal(err)
	}

	// Snapshots clone the frozen tree, list by source, and delete idempotently.
	snap, err := conn.CreateSnapshot(ctx, dir.ID, "csi-test")
	if err != nil || snap.ID <= 0 || snap.NameSuffix() != "csi-test" {
		t.Fatalf("CreateSnapshot = %+v, %v", snap, err)
	}
	snapListing, err := conn.ListDirectory(ctx, dir.ID, snap.IDString())
	if err != nil || len(snapListing.Files) != 2 {
		t.Fatalf("snapshot listing = %+v, %v", snapListing, err)
	}
	snaps, err := conn.ListSnapshots(ctx, dir.ID)
	if err != nil || len(snaps) != 1 || snaps[0].ID != snap.ID {
		t.Fatalf("ListSnapshots = %+v, %v", snaps, err)
	}
	if err := conn.DeleteSnapshot(ctx, snap.IDString()); err != nil {
		t.Fatal(err)
	}
	if err := conn.DeleteSnapshot(ctx, snap.IDString()); err != nil {
		t.Fatalf("idempotent DeleteSnapshot: %v", err)
	}

	// Users and S3 access keys enforce the 2-key cap.
	user, err := conn.CreateUser(ctx, "carol", "unusable")
	if err != nil || user.ID == "" {
		t.Fatalf("CreateUser = %+v, %v", user, err)
	}
	for i := 0; i < 2; i++ {
		if _, err := conn.CreateAccessKey(ctx, qumulo.Identity{AuthID: user.ID}); err != nil {
			t.Fatalf("CreateAccessKey %d: %v", i, err)
		}
	}
	if _, err := conn.CreateAccessKey(ctx, qumulo.Identity{AuthID: user.ID}); err == nil {
		t.Fatal("third access key was accepted")
	} else if api, ok := qumulo.AsAPIError(err); !ok || api.StatusCode != http.StatusConflict {
		t.Fatalf("key limit error = %v", err)
	}
	owned, err := conn.ListAccessKeysByOwner(ctx, "carol", user.ID)
	if err != nil || len(owned) != 2 {
		t.Fatalf("ListAccessKeysByOwner = %+v, %v", owned, err)
	}
	if err := conn.DeleteAccessKey(ctx, owned[0].AccessKeyID); err != nil {
		t.Fatal(err)
	}

	state := sim.SnapshotState()
	if len(state.Files) == 0 || len(state.Quotas) != 1 || len(state.Buckets) != 1 ||
		len(state.AccessKeys) != 1 || len(state.NFSExports) != 0 || len(state.SMBShares) != 0 || len(state.Snapshots) != 0 {
		t.Fatalf("unexpected state: %+v", state)
	}
	// SnapshotState returns copies; mutating it does not affect the simulator.
	state.Files[0].Mode = "0000"
	if sim.SnapshotState().Files[0].Mode == "0000" {
		t.Fatal("SnapshotState returned aliased file state")
	}

	// Tree delete removes the subtree and quota; a reset restores pristine state.
	if err := conn.TreeDelete(ctx, dir.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.FileAttributes(ctx, "/vol/src"); err == nil {
		t.Fatal("tree-deleted directory still exists")
	}
	sim.Reset()
	fresh := sim.SnapshotState()
	if len(fresh.Files) != 1 || fresh.Files[0].Path != "/" || len(fresh.Quotas) != 0 ||
		len(fresh.Buckets) != 0 || len(fresh.AccessKeys) != 0 || len(fresh.TreeDeleteJobs) != 0 || len(sim.Trace()) != 0 {
		t.Fatalf("Reset left state behind: %+v trace=%d", fresh, len(sim.Trace()))
	}
}

func TestSimulatorFaultBeforeAfterCommitLatencyAndAudit(t *testing.T) {
	sim := NewPlainArraySimulator(MustRecordedProfile("7.11.0"))
	t.Cleanup(sim.Close)
	ctx := context.Background()

	// Before commit: injected response is returned, state is untouched.
	sim.AddFault(FaultRule{
		Name: "before-bucket-create", Method: http.MethodPost, PathExact: "/v1/s3/buckets/",
		OperationName: "bucket.create", FaultPoint: FaultBeforeCommit,
		StatusCode: http.StatusServiceUnavailable, Headers: map[string]string{"Retry-After": "2"},
	})
	resp, body, err := simHTTP(ctx, sim, http.MethodPost, "/v1/s3/buckets/", []byte(`{"name":"before"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "2" || !json.Valid(body) {
		t.Fatalf("before fault response = %d header=%q body=%s", resp.StatusCode, resp.Header.Get("Retry-After"), body)
	}
	if len(sim.SnapshotState().Buckets) != 0 {
		t.Fatal("FaultBeforeCommit mutated state")
	}
	trace := sim.Trace()
	if len(trace) != 1 || !trace[0].FaultApplied || trace[0].Committed || trace[0].StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("before fault trace = %+v", trace)
	}

	// After commit: state is committed, then an injected error is returned.
	sim.AddFault(FaultRule{
		Name: "after-bucket-create", Method: http.MethodPost, PathExact: "/v1/s3/buckets/",
		OperationName: "bucket.create", FaultPoint: FaultAfterCommit, StatusCode: http.StatusBadGateway,
	})
	resp, _, err = simHTTP(ctx, sim, http.MethodPost, "/v1/s3/buckets/", []byte(`{"name":"after"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("after fault status = %d", resp.StatusCode)
	}
	state := sim.SnapshotState()
	if len(state.Buckets) != 1 || state.Buckets[0].Name != "after" {
		t.Fatalf("FaultAfterCommit did not commit state: %+v", state.Buckets)
	}
	trace = sim.Trace()
	last := trace[len(trace)-1]
	if !last.FaultApplied || !last.Committed || last.StatusCode != http.StatusBadGateway {
		t.Fatalf("after fault trace = %+v", last)
	}

	// After commit with hijacked connection drop: request fails at transport
	// layer while the delete is durably committed.
	sim.AddFault(FaultRule{
		Name: "after-bucket-delete-drop", Method: http.MethodDelete, PathPrefix: "/v1/s3/buckets/",
		OperationName: "bucket.delete", FaultPoint: FaultAfterCommit, DropConnection: true,
	})
	_, _, err = simHTTP(ctx, sim, http.MethodDelete, "/v1/s3/buckets/after?delete-root-dir=false", nil, nil)
	if err == nil {
		t.Fatal("dropped connection unexpectedly returned a response")
	}
	if len(sim.SnapshotState().Buckets) != 0 {
		t.Fatal("dropped after-commit delete did not commit")
	}
	trace = sim.Trace()
	last = trace[len(trace)-1]
	if !last.FaultApplied || !last.Committed || last.StatusCode != 0 {
		t.Fatalf("drop fault trace = %+v", last)
	}

	// Latency is context-aware and does not run the handler when canceled.
	sim.AddFault(FaultRule{
		Name: "latency-cancel", Method: http.MethodGet, PathExact: "/v1/version",
		OperationName: "version.get", FaultPoint: FaultLatency, Latency: 200 * time.Millisecond,
	})
	shortCtx, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err = simHTTP(shortCtx, sim, http.MethodGet, "/v1/version", nil, nil)
	if err == nil {
		t.Fatal("canceled latency request succeeded")
	}
	if elapsed := time.Since(start); elapsed > 150*time.Millisecond {
		t.Fatalf("canceled latency waited %s", elapsed)
	}
	sim.AddFault(FaultRule{
		Name: "latency-ok", Method: http.MethodGet, PathExact: "/v1/version",
		OperationName: "version.get", FaultPoint: FaultLatency, Latency: 30 * time.Millisecond,
	})
	start = time.Now()
	resp, _, err = simHTTP(ctx, sim, http.MethodGet, "/v1/version", nil, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("latency request = %d, %v", resp.StatusCode, err)
	}
	if elapsed := time.Since(start); elapsed < 25*time.Millisecond {
		t.Fatalf("latency did not delay response: %s", elapsed)
	}

	// NthOccurrence and Remaining matching behavior.
	sim.ResetTrace()
	sim.ClearFaults()
	sim.AddFault(FaultRule{
		Method: http.MethodGet, PathExact: "/v1/s3/buckets/", OperationName: "bucket.list",
		FaultPoint: FaultBeforeCommit, NthOccurrence: 2, StatusCode: http.StatusTooManyRequests,
	})
	statuses := make([]int, 0, 3)
	for i := 0; i < 3; i++ {
		resp, _, err := simHTTP(ctx, sim, http.MethodGet, "/v1/s3/buckets/", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		statuses = append(statuses, resp.StatusCode)
	}
	if statuses[0] != 200 || statuses[1] != http.StatusTooManyRequests || statuses[2] != 200 {
		t.Fatalf("NthOccurrence statuses = %v", statuses)
	}
	sim.ResetTrace()
	sim.ClearFaults()
	sim.AddFault(FaultRule{
		Method: http.MethodGet, PathExact: "/v1/s3/buckets/", OperationName: "bucket.list",
		FaultPoint: FaultBeforeCommit, Remaining: 2, StatusCode: http.StatusServiceUnavailable,
	})
	statuses = statuses[:0]
	for i := 0; i < 3; i++ {
		resp, _, err := simHTTP(ctx, sim, http.MethodGet, "/v1/s3/buckets/", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		statuses = append(statuses, resp.StatusCode)
	}
	if statuses[0] != http.StatusServiceUnavailable || statuses[1] != http.StatusServiceUnavailable || statuses[2] != 200 {
		t.Fatalf("Remaining statuses = %v", statuses)
	}
}

func TestSimulatorTreeDeletePollingAndAbort(t *testing.T) {
	sim := NewPlainArraySimulator(MustRecordedProfile("7.11.0"))
	t.Cleanup(sim.Close)
	ctx := context.Background()
	dirID := sim.SeedFile("/poll/remove", qumulo.FileTypeDirectory, nil)
	childID := sim.SeedFile("/poll/remove/child", qumulo.FileTypeFile, []byte("data"))
	_ = childID

	sim.TreeDeletePolls = 1
	resp, _, err := simHTTP(ctx, sim, http.MethodPost, "/v1/tree-delete/jobs/", []byte(`{"id":"`+dirID+`"}`), nil)
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST tree-delete = %d, %v", resp.StatusCode, err)
	}
	resp, body, err := simHTTP(ctx, sim, http.MethodGet, "/v1/tree-delete/jobs/"+dirID, nil, nil)
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "RUNNING") {
		t.Fatalf("RUNNING poll = %d %s, %v", resp.StatusCode, body, err)
	}
	resp, _, err = simHTTP(ctx, sim, http.MethodGet, "/v1/tree-delete/jobs/"+dirID, nil, nil)
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("completion poll = %d, %v", resp.StatusCode, err)
	}
	if _, err := newTestClient(t, sim).FileAttributes(ctx, "/poll/remove"); err == nil {
		t.Fatal("tree-delete target still exists")
	}

	sim.TreeDeleteError = "locked target"
	keepID := sim.SeedFile("/poll/keep", qumulo.FileTypeDirectory, nil)
	resp, _, err = simHTTP(ctx, sim, http.MethodPost, "/v1/tree-delete/jobs/", []byte(`{"id":"`+keepID+`"}`), nil)
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST abort job = %d, %v", resp.StatusCode, err)
	}
	resp, body, err = simHTTP(ctx, sim, http.MethodGet, "/v1/tree-delete/jobs/"+keepID, nil, nil)
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "locked target") || !strings.Contains(string(body), "ABORTED") {
		t.Fatalf("aborted job = %d %s, %v", resp.StatusCode, body, err)
	}
	state := sim.SnapshotState()
	found := false
	for _, file := range state.Files {
		if file.Path == "/poll/keep" {
			found = true
		}
	}
	if !found {
		t.Fatal("aborted tree-delete removed its target")
	}
	if len(state.TreeDeleteJobs) != 1 || state.TreeDeleteJobs[0].Status != "ABORTED" {
		t.Fatalf("job state = %+v", state.TreeDeleteJobs)
	}
}

func ptrString(v string) *string { return &v }
