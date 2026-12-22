package simulator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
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

func TestSimulatorFileSystemStatistics(t *testing.T) {
	for _, version := range []string{"7.9.2.2", "7.10.0", "7.11.0"} {
		t.Run(version, func(t *testing.T) {
			sim := NewPlainArraySimulator(MustRecordedProfile(version))
			t.Cleanup(sim.Close)
			ctx := context.Background()

			resp, body, err := simHTTP(ctx, sim, http.MethodGet, "/v1/file-system", nil, nil)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("GET file-system = %+v, %v", resp, err)
			}
			// Core encodes sizes as decimal strings and the block size as a
			// number; strict decoding rejects invented fields.
			var stats struct {
				BlockSize    int64  `json:"block_size_bytes"`
				TotalSize    string `json:"total_size_bytes"`
				FreeSize     string `json:"free_size_bytes"`
				SnapshotSize string `json:"snapshot_size_bytes"`
			}
			decoder := json.NewDecoder(bytes.NewReader(body))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&stats); err != nil {
				t.Fatalf("decode %s: %v", body, err)
			}
			if stats.BlockSize != 4096 || stats.TotalSize != "109951162777600" || stats.FreeSize != "87960930222080" || stats.SnapshotSize == "" {
				t.Fatalf("file-system statistics = %+v", stats)
			}

			for _, tc := range []struct {
				method, path string
				want         int
			}{
				{http.MethodGet, "/v1/file-system/", http.StatusNotFound},
				{http.MethodPost, "/v1/file-system", http.StatusMethodNotAllowed},
			} {
				resp, _, err := simHTTP(ctx, sim, tc.method, tc.path, nil, nil)
				if err != nil || resp.StatusCode != tc.want {
					t.Fatalf("%s %s = %+v, %v; want status %d", tc.method, tc.path, resp, err, tc.want)
				}
			}
		})
	}
	if got := OperationName(http.MethodGet, "/v1/file-system"); got != "file_system.get" {
		t.Fatalf("OperationName = %q", got)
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
	// Use the live-qualified 7.9.2.2 profile for the strong policy validator
	// path; 7.11's separate no-ETag policy contract is covered below.
	sim := NewPlainArraySimulator(MustRecordedProfile("7.9.2.2"))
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

	sim.SetTreeDeletePolls(1)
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

	sim.SetTreeDeleteError("locked target")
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

func TestSimulatorPolicyValidatorsAreVersionSpecific(t *testing.T) {
	ctx := context.Background()
	policyBody := []byte(`{"Version":"2012-10-17","Id":"changed","Statement":[]}`)
	cases := []struct {
		version       string
		wantETag      bool
		wantPutStatus int
	}{
		{version: "7.9.2.2", wantETag: true, wantPutStatus: http.StatusPreconditionFailed},
		{version: "7.10.0", wantETag: true, wantPutStatus: http.StatusPreconditionFailed},
		{version: "7.11.0", wantETag: false, wantPutStatus: http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.version, func(t *testing.T) {
			sim := NewPlainArraySimulator(MustRecordedProfile(tc.version))
			t.Cleanup(sim.Close)
			resp, _, err := simHTTP(ctx, sim, http.MethodPost, "/v1/s3/buckets/", []byte(`{"name":"policy-bucket"}`), nil)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("create bucket = %v, %v", resp, err)
			}
			resp, _, err = simHTTP(ctx, sim, http.MethodGet, "/v1/s3/buckets/policy-bucket/policy", nil, nil)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("get policy = %v, %v", resp, err)
			}
			etag := resp.Header.Get("ETag")
			if tc.wantETag {
				if etag == "" || strings.HasPrefix(etag, "W/") {
					t.Fatalf("%s policy ETag = %q, want strong validator", tc.version, etag)
				}
			} else if etag != "" {
				t.Fatalf("%s policy ETag = %q, want no ETag", tc.version, etag)
			}
			// A stale validator must follow the version-specific contract.
			resp, _, err = simHTTP(ctx, sim, http.MethodPut, "/v1/s3/buckets/policy-bucket/policy", policyBody, map[string]string{"If-Match": `"999"`})
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tc.wantPutStatus {
				t.Fatalf("%s stale policy PUT status = %d, want %d", tc.version, resp.StatusCode, tc.wantPutStatus)
			}
			if tc.wantETag {
				state := sim.SnapshotState()
				if len(state.Buckets) != 1 {
					t.Fatalf("%s bucket state = %+v", tc.version, state.Buckets)
				}
				if edited := state.Buckets[0].Policy != nil && state.Buckets[0].Policy.ID() == "changed"; edited {
					t.Fatalf("%s stale policy PUT mutated the policy", tc.version)
				}
				if state.Buckets[0].ETag != etag {
					t.Fatalf("%s stale policy PUT changed ETag from %q to %q", tc.version, etag, state.Buckets[0].ETag)
				}
				// The exact current validator succeeds and advances the ETag.
				resp, _, err = simHTTP(ctx, sim, http.MethodPut, "/v1/s3/buckets/policy-bucket/policy", policyBody, map[string]string{"If-Match": etag})
				if err != nil || resp.StatusCode != http.StatusOK {
					t.Fatalf("%s conditional policy PUT = %v, %v; want 200", tc.version, resp, err)
				}
				nextETag := resp.Header.Get("ETag")
				if nextETag == "" || nextETag == etag || strings.HasPrefix(nextETag, "W/") {
					t.Fatalf("%s conditional policy PUT ETag = %q, previous %q; want advanced strong validator", tc.version, nextETag, etag)
				}
			} else {
				if got := resp.Header.Get("ETag"); got != "" {
					t.Fatalf("%s policy PUT ETag = %q, want no ETag", tc.version, got)
				}
			}
			state := sim.SnapshotState()
			if len(state.Buckets) != 1 {
				t.Fatalf("%s bucket state = %+v", tc.version, state.Buckets)
			}
			policy := state.Buckets[0].Policy
			if policy == nil || policy.ID() != "changed" {
				t.Fatalf("%s policy was not updated as expected: %+v", tc.version, policy)
			}
			if tc.wantETag && state.Buckets[0].ETag != `"2"` {
				t.Fatalf("%s state policy ETag = %q, want %q", tc.version, state.Buckets[0].ETag, `"2"`)
			}
			if !tc.wantETag && state.Buckets[0].ETag != "" {
				t.Fatalf("%s state policy ETag = %q, want empty", tc.version, state.Buckets[0].ETag)
			}
		})
	}
}

func TestSimulatorAccessKeyPagination(t *testing.T) {
	sim := NewPlainArraySimulator(MustRecordedProfile("7.11.0"))
	t.Cleanup(sim.Close)
	ctx := context.Background()
	conn := newTestClient(t, sim)
	created := make([]string, 0, 3)
	for i := 0; i < 3; i++ {
		user, err := conn.CreateUser(ctx, fmt.Sprintf("page-user-%d", i), "unusable")
		if err != nil {
			t.Fatal(err)
		}
		key, err := conn.CreateAccessKey(ctx, qumulo.Identity{AuthID: user.ID})
		if err != nil {
			t.Fatal(err)
		}
		created = append(created, key.AccessKeyID)
	}
	type page struct {
		Entries []qumulo.AccessKey `json:"entries"`
		Paging  struct {
			Next *string `json:"next"`
		} `json:"paging"`
	}
	gotIDs := make([]string, 0, len(created))
	requestPath := "/v1/s3/access-keys/?limit=1"
	pages := 0
	for requestPath != "" {
		pages++
		if pages > len(created)+1 {
			t.Fatal("access-key pagination did not terminate")
		}
		resp, body, err := simHTTP(ctx, sim, http.MethodGet, requestPath, nil, nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %v, %v body=%s", requestPath, resp, err, body)
		}
		var p page
		if err := json.Unmarshal(body, &p); err != nil {
			t.Fatalf("decode page %s: %v", body, err)
		}
		if len(p.Entries) > 1 {
			t.Fatalf("limit=1 returned %d entries", len(p.Entries))
		}
		for _, entry := range p.Entries {
			gotIDs = append(gotIDs, entry.AccessKeyID)
		}
		if p.Paging.Next == nil {
			requestPath = ""
		} else {
			next := *p.Paging.Next
			if !strings.Contains(next, "after=") {
				t.Fatalf("paging.next = %q missing after cursor", next)
			}
			requestPath = "/v1/s3/access-keys/" + next
		}
	}
	if len(gotIDs) != len(created) {
		t.Fatalf("paginated keys = %v, want %v", gotIDs, created)
	}
	seen := map[string]bool{}
	for _, id := range gotIDs {
		if seen[id] {
			t.Fatalf("duplicate key %q across pages", id)
		}
		seen[id] = true
	}
	for _, id := range created {
		if !seen[id] {
			t.Fatalf("key %q missing from paginated listing %v", id, gotIDs)
		}
	}
	// A direct after cursor returns the remaining keys, and malformed paging
	// parameters are rejected rather than silently ignored.
	resp, body, err := simHTTP(ctx, sim, http.MethodGet, "/v1/s3/access-keys/?after="+gotIDs[0], nil, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("after cursor = %v, %v", resp, err)
	}
	var afterPage page
	if err := json.Unmarshal(body, &afterPage); err != nil {
		t.Fatal(err)
	}
	if len(afterPage.Entries) != len(created)-1 || afterPage.Paging.Next != nil {
		t.Fatalf("after page = %+v, want %d entries and no next", afterPage, len(created)-1)
	}
	for _, invalid := range []string{"?limit=0", "?limit=nope", "?after=missing-cursor"} {
		resp, _, err := simHTTP(ctx, sim, http.MethodGet, "/v1/s3/access-keys/"+invalid, nil, nil)
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("GET %s = %v, %v; want 400", invalid, resp, err)
		}
	}
}

func TestSimulatorRenameNestedSubtreeAndLostResponse(t *testing.T) {
	ctx := context.Background()
	newTree := func(t *testing.T) (*ArraySimulator, string, map[string]string) {
		t.Helper()
		sim := NewPlainArraySimulator(MustRecordedProfile("7.11.0"))
		t.Cleanup(sim.Close)
		ids := map[string]string{
			"root":  sim.SeedFile("/vol/src", qumulo.FileTypeDirectory, nil),
			"sub":   sim.SeedFile("/vol/src/sub", qumulo.FileTypeDirectory, nil),
			"deep":  sim.SeedFile("/vol/src/sub/deep", qumulo.FileTypeFile, []byte("deep")),
			"other": sim.SeedFile("/vol/src/sub/other", qumulo.FileTypeFile, []byte("other")),
			"top":   sim.SeedFile("/vol/src/top.txt", qumulo.FileTypeFile, []byte("top")),
			"dest":  sim.SeedFile("/vol/dest", qumulo.FileTypeDirectory, nil),
		}
		return sim, ids["dest"], ids
	}
	assertMoved := func(t *testing.T, sim *ArraySimulator, root string, ids map[string]string) {
		t.Helper()
		state := sim.SnapshotState()
		byPath := map[string]FileState{}
		for _, file := range state.Files {
			byPath[file.Path] = file
		}
		for _, old := range []string{"/vol/src", "/vol/src/sub", "/vol/src/sub/deep", "/vol/src/sub/other", "/vol/src/top.txt"} {
			if _, ok := byPath[old]; ok {
				t.Fatalf("old path %s still present after rename", old)
			}
		}
		checks := []struct {
			path string
			id   string
			body string
		}{
			{root, ids["root"], ""},
			{root + "/sub", ids["sub"], ""},
			{root + "/sub/deep", ids["deep"], "deep"},
			{root + "/sub/other", ids["other"], "other"},
			{root + "/top.txt", ids["top"], "top"},
		}
		for _, check := range checks {
			file, ok := byPath[check.path]
			if !ok {
				t.Fatalf("missing renamed path %s; paths=%v", check.path, byPath)
			}
			if file.ID != check.id || string(file.Body) != check.body {
				t.Fatalf("renamed %s = id %q body %q, want id %q body %q", check.path, file.ID, file.Body, check.id, check.body)
			}
		}
	}
	rename := func(t *testing.T, sim *ArraySimulator, destParent, oldPath, newName string) (*http.Response, []byte, error) {
		t.Helper()
		body := fmt.Sprintf(`{"name":%q,"action":"RENAME","old_path":%q,"clobber":false}`, newName, oldPath)
		return simHTTP(ctx, sim, http.MethodPost, "/v1/files/"+destParent+"/entries/", []byte(body), nil)
	}

	t.Run("successful", func(t *testing.T) {
		sim, dest, ids := newTree(t)
		current := "/vol/src"
		for i := 0; i < 8; i++ {
			name := fmt.Sprintf("renamed-%d", i)
			resp, body, err := rename(t, sim, dest, current, name)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("rename %d = %v, %v body=%s", i, resp, err, body)
			}
			current = "/vol/dest/" + name
			assertMoved(t, sim, current, ids)
		}
	})

	t.Run("lost-response", func(t *testing.T) {
		sim, dest, ids := newTree(t)
		sim.AddFault(FaultRule{
			Name:           "rename-after-commit-drop",
			Method:         http.MethodPost,
			OperationName:  "file.entries.post",
			FaultPoint:     FaultAfterCommit,
			DropConnection: true,
		})
		if _, _, err := rename(t, sim, dest, "/vol/src", "renamed"); err == nil {
			t.Fatal("dropped rename response unexpectedly returned a response")
		}
		// The lost response must still represent a coherent committed subtree,
		// and its audit record must already be visible at EOF.
		trace := sim.Trace()
		if len(trace) == 0 {
			t.Fatal("rename audit trace missing at EOF")
		}
		last := trace[len(trace)-1]
		if !last.FaultApplied || !last.Committed || last.StatusCode != 0 {
			t.Fatalf("lost rename trace = %+v", last)
		}
		assertMoved(t, sim, "/vol/dest/renamed", ids)
	})
}

func TestSimulatorSnapshotWritesAndDeleteDraining(t *testing.T) {
	ctx := context.Background()
	sim := NewPlainArraySimulatorWithOptions(ArraySimulatorOptions{
		Profile:             MustRecordedProfile("7.11.0"),
		SnapshotDeletePolls: 2,
	})
	t.Cleanup(sim.Close)
	dirID := sim.SeedFile("/vol/data", qumulo.FileTypeDirectory, nil)
	fileID := sim.SeedFile("/vol/data/file.txt", qumulo.FileTypeFile, []byte("original"))
	liveSourceID := sim.SeedFile("/vol/source.txt", qumulo.FileTypeFile, []byte("MUTATED!"))

	createSnapshot := func(suffix string) qumulo.Snapshot {
		t.Helper()
		body := fmt.Sprintf(`{"name_suffix":%q,"source_file_id":%q,"expiration":""}`, suffix, dirID)
		resp, raw, err := simHTTP(ctx, sim, http.MethodPost, "/v3/snapshots/", []byte(body), nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("create snapshot = %v, %v body=%s", resp, err, raw)
		}
		var snap qumulo.Snapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			t.Fatal(err)
		}
		return snap
	}
	listSnapshots := func(filter string) []qumulo.Snapshot {
		t.Helper()
		resp, raw, err := simHTTP(ctx, sim, http.MethodGet, "/v3/snapshots/?filter="+filter, nil, nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("list snapshots %s = %v, %v body=%s", filter, resp, err, raw)
		}
		var page struct {
			Entries []qumulo.Snapshot `json:"entries"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			t.Fatal(err)
		}
		return page.Entries
	}

	snap := createSnapshot("frozen")
	// Copying into a snapshot destination is rejected before mutating the
	// frozen tree.
	copyBody := fmt.Sprintf(`{"source_id":%q,"source_offset":"0","target_offset":"0","length":"8"}`, liveSourceID)
	resp, _, err := simHTTP(ctx, sim, http.MethodPost, fmt.Sprintf("/v1/files/%s/copy-chunk?snapshot=%d", fileID, snap.ID), []byte(copyBody), nil)
	if err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("snapshot destination copy-chunk = %v, %v; want 405", resp, err)
	}
	resp, raw, err := simHTTP(ctx, sim, http.MethodGet, fmt.Sprintf("/v1/files/%s/data?snapshot=%d", fileID, snap.ID), nil, map[string]string{"Accept": "application/octet-stream"})
	if err != nil || resp.StatusCode != http.StatusOK || string(raw) != "original" {
		t.Fatalf("frozen snapshot data = %d %q, %v; want original", resp.StatusCode, raw, err)
	}
	// Copying from the snapshot into a live destination still works.
	liveDestID := sim.SeedFile("/vol/live-dest.txt", qumulo.FileTypeFile, []byte("XXXXXXXX"))
	copyFromSnap := fmt.Sprintf(`{"source_id":%q,"source_snapshot":%d,"source_offset":"0","target_offset":"0","length":"8"}`, fileID, snap.ID)
	resp, _, err = simHTTP(ctx, sim, http.MethodPost, fmt.Sprintf("/v1/files/%s/copy-chunk", liveDestID), []byte(copyFromSnap), nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("snapshot source copy-chunk = %v, %v; want 200", resp, err)
	}
	resp, raw, err = simHTTP(ctx, sim, http.MethodGet, fmt.Sprintf("/v1/files/%s/data", liveDestID), nil, map[string]string{"Accept": "application/octet-stream"})
	if err != nil || resp.StatusCode != http.StatusOK || string(raw) != "original" {
		t.Fatalf("live copy result = %d %q, %v; want original", resp.StatusCode, raw, err)
	}

	// DELETE keeps the snapshot visible with in_delete=true until the
	// configured drain polls complete, and list filters reflect that state.
	resp, raw, err = simHTTP(ctx, sim, http.MethodDelete, fmt.Sprintf("/v3/snapshots/%d", snap.ID), nil, nil)
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("delete snapshot = %v, %v body=%s", resp, err, raw)
	}
	var deleted qumulo.Snapshot
	if err := json.Unmarshal(raw, &deleted); err != nil || !deleted.InDelete {
		t.Fatalf("delete response = %+v, %v; want in_delete", deleted, err)
	}
	state := sim.SnapshotState()
	if len(state.Snapshots) != 1 || !state.Snapshots[0].InDelete {
		t.Fatalf("state immediately after delete = %+v; want deleting record", state.Snapshots)
	}
	if got := len(listSnapshots("exclude_in_delete")); got != 0 {
		t.Fatalf("exclude_in_delete count = %d, want 0", got)
	}
	if got := len(listSnapshots("only_in_delete")); got != 1 {
		t.Fatalf("only_in_delete count = %d, want 1", got)
	}
	if got := len(listSnapshots("all")); got != 1 {
		t.Fatalf("all count during drain = %d, want 1", got)
	}
	for i := 0; i < 2; i++ {
		resp, raw, err = simHTTP(ctx, sim, http.MethodGet, fmt.Sprintf("/v3/snapshots/%d", snap.ID), nil, nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("drain poll %d = %v, %v body=%s", i, resp, err, raw)
		}
		var polled qumulo.Snapshot
		if err := json.Unmarshal(raw, &polled); err != nil || !polled.InDelete {
			t.Fatalf("drain poll %d = %+v, %v; want in_delete", i, polled, err)
		}
	}
	resp, _, err = simHTTP(ctx, sim, http.MethodGet, fmt.Sprintf("/v3/snapshots/%d", snap.ID), nil, nil)
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("completed drain poll = %v, %v; want 404", resp, err)
	}
	if got := len(sim.SnapshotState().Snapshots); got != 0 {
		t.Fatalf("snapshot state after drain = %d, want 0", got)
	}

	// A lost DELETE response is still committed, stays draining, and a retry
	// during the drain does not discard the deletion.
	snap2 := createSnapshot("lost-delete")
	sim.AddFault(FaultRule{
		Name:           "snapshot-delete-after-commit-drop",
		Method:         http.MethodDelete,
		OperationName:  "snapshot.delete",
		FaultPoint:     FaultAfterCommit,
		DropConnection: true,
	})
	if _, _, err := simHTTP(ctx, sim, http.MethodDelete, fmt.Sprintf("/v3/snapshots/%d", snap2.ID), nil, nil); err == nil {
		t.Fatal("dropped snapshot DELETE unexpectedly returned a response")
	}
	trace := sim.Trace()
	last := trace[len(trace)-1]
	if !last.FaultApplied || !last.Committed || last.StatusCode != 0 {
		t.Fatalf("lost snapshot DELETE trace = %+v", last)
	}
	state = sim.SnapshotState()
	if len(state.Snapshots) != 1 || !state.Snapshots[0].InDelete {
		t.Fatalf("state after lost DELETE = %+v; want draining in_delete record", state.Snapshots)
	}
	if got := len(listSnapshots("only_in_delete")); got != 1 {
		t.Fatalf("only_in_delete after lost DELETE = %d, want 1", got)
	}
	resp, _, err = simHTTP(ctx, sim, http.MethodDelete, fmt.Sprintf("/v3/snapshots/%d", snap2.ID), nil, nil)
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("retry DELETE during drain = %v, %v; want 202", resp, err)
	}
	for i := 0; i < 2; i++ {
		resp, _, err = simHTTP(ctx, sim, http.MethodGet, fmt.Sprintf("/v3/snapshots/%d", snap2.ID), nil, nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("retry drain poll %d = %v, %v; want 200", i, resp, err)
		}
	}
	resp, _, err = simHTTP(ctx, sim, http.MethodGet, fmt.Sprintf("/v3/snapshots/%d", snap2.ID), nil, nil)
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("final retry drain poll = %v, %v; want 404", resp, err)
	}
}

func TestSimulatorDroppedResponseRecordsAuditBeforeEOF(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		point     FaultPoint
		committed bool
	}{
		{name: "before-commit", point: FaultBeforeCommit, committed: false},
		{name: "after-commit", point: FaultAfterCommit, committed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim := NewPlainArraySimulator(MustRecordedProfile("7.11.0"))
			t.Cleanup(sim.Close)
			sim.AddFault(FaultRule{
				Name:           tc.name,
				Method:         http.MethodPost,
				PathExact:      "/v1/s3/buckets/",
				OperationName:  "bucket.create",
				FaultPoint:     tc.point,
				DropConnection: true,
				Remaining:      -1,
			})
			for i := 0; i < 25; i++ {
				name := fmt.Sprintf("%s-bucket-%d", tc.name, i)
				_, _, err := simHTTP(ctx, sim, http.MethodPost, "/v1/s3/buckets/", []byte(fmt.Sprintf(`{"name":%q}`, name)), nil)
				if err == nil {
					t.Fatalf("iteration %d: dropped request unexpectedly returned a response", i)
				}
				// Read Trace immediately after EOF with no intervening locks.
				trace := sim.Trace()
				if len(trace) != i+1 {
					t.Fatalf("iteration %d: trace length at EOF = %d, want %d", i, len(trace), i+1)
				}
				last := trace[len(trace)-1]
				if !last.FaultApplied || last.Committed != tc.committed || last.StatusCode != 0 || last.Method != http.MethodPost {
					t.Fatalf("iteration %d: EOF trace = %+v, want committed=%v faulted status 0", i, last, tc.committed)
				}
				buckets := len(sim.SnapshotState().Buckets)
				if tc.committed && buckets != i+1 {
					t.Fatalf("iteration %d: committed buckets = %d, want %d", i, buckets, i+1)
				}
				if !tc.committed && buckets != 0 {
					t.Fatalf("iteration %d: before-commit fault mutated buckets = %d", i, buckets)
				}
			}
		})
	}
}

func TestSimulatorSnapshotStateDeepCopiesAndConcurrentAccess(t *testing.T) {
	ctx := context.Background()
	sim := NewPlainArraySimulatorWithOptions(ArraySimulatorOptions{
		Profile:             MustRecordedProfile("7.11.0"),
		DirectoryPageSize:   2,
		SnapshotDeletePolls: 2,
		TreeDeletePolls:     1,
	})
	t.Cleanup(sim.Close)
	dirID := sim.SeedFile("/concurrent/dir", qumulo.FileTypeDirectory, nil)
	fileID := sim.SeedFile("/concurrent/dir/file", qumulo.FileTypeFile, []byte("alpha"))

	resp, raw, err := simHTTP(ctx, sim, http.MethodPost, "/v3/snapshots/", []byte(fmt.Sprintf(`{"name_suffix":"deep","source_file_id":%q,"expiration":""}`, dirID)), nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("create snapshot = %v, %v body=%s", resp, err, raw)
	}
	var snap qumulo.Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	// Install a non-nil PolicyID through the internal state so every pointer
	// field is exercised, then verify SnapshotState clones them all.
	policyID := int64(7)
	sim.mu.Lock()
	sim.snapshots[snap.ID].Snap.PolicyID = &policyID
	sim.mu.Unlock()
	state := sim.SnapshotState()
	if len(state.Snapshots) != 1 || state.Snapshots[0].Expiration == nil || state.Snapshots[0].PolicyID == nil {
		t.Fatalf("snapshot state = %+v", state.Snapshots)
	}
	*state.Snapshots[0].Expiration = "tampered"
	*state.Snapshots[0].PolicyID = 99
	fresh := sim.SnapshotState()
	if got := *fresh.Snapshots[0].Expiration; got != "" {
		t.Fatalf("mutating returned Expiration changed simulator state to %q", got)
	}
	if got := *fresh.Snapshots[0].PolicyID; got != 7 {
		t.Fatalf("mutating returned PolicyID changed simulator state to %d", got)
	}
	resp, raw, err = simHTTP(ctx, sim, http.MethodGet, fmt.Sprintf("/v3/snapshots/%d", snap.ID), nil, nil)
	if err != nil || resp.StatusCode != http.StatusOK || strings.Contains(string(raw), "tampered") {
		t.Fatalf("HTTP snapshot after state mutation = %v, %v body=%s", resp, err, raw)
	}

	// Concurrent HTTP mutation/read, state inspection, deep-copy mutation and
	// tuning setters must all be race-free.
	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	report := func(err error) {
		if err != nil {
			select {
			case errCh <- err:
			default:
			}
		}
	}
	for worker := 0; worker < 2; worker++ {
		worker := worker
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				name := fmt.Sprintf("w%d-f%d", worker, i)
				resp, _, err := simHTTP(ctx, sim, http.MethodPost, "/v1/files/"+dirID+"/entries/", []byte(fmt.Sprintf(`{"name":%q,"action":"CREATE_FILE"}`, name)), nil)
				if err != nil {
					report(err)
					return
				}
				if resp.StatusCode != http.StatusOK {
					report(fmt.Errorf("create file status %d", resp.StatusCode))
					return
				}
				resp, _, err = simHTTP(ctx, sim, http.MethodGet, "/v1/files/"+dirID+"/entries/", nil, nil)
				if err != nil {
					report(err)
					return
				}
				if resp.StatusCode != http.StatusOK {
					report(fmt.Errorf("list entries status %d", resp.StatusCode))
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 30; i++ {
			state := sim.SnapshotState()
			for index := range state.Snapshots {
				if state.Snapshots[index].Expiration != nil {
					*state.Snapshots[index].Expiration = "race"
				}
				if state.Snapshots[index].PolicyID != nil {
					*state.Snapshots[index].PolicyID = int64(i)
				}
			}
			if _, _, err := simHTTP(ctx, sim, http.MethodGet, fmt.Sprintf("/v3/snapshots/%d", snap.ID), nil, nil); err != nil {
				report(err)
				return
			}
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 30; i++ {
			sim.SetDirectoryPageSize(1 + i%3)
			sim.SetSnapshotDeletePolls(i % 3)
			sim.SetTreeDeletePolls(i % 2)
			sim.SetTreeDeleteError("")
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			body := fmt.Sprintf(`{"name_suffix":%q,"source_file_id":%q,"expiration":""}`, fmt.Sprintf("race-%d", i), dirID)
			resp, raw, err := simHTTP(ctx, sim, http.MethodPost, "/v3/snapshots/", []byte(body), nil)
			if err != nil {
				report(err)
				return
			}
			if resp.StatusCode != http.StatusOK {
				report(fmt.Errorf("create snapshot status %d body=%s", resp.StatusCode, raw))
				return
			}
			var created qumulo.Snapshot
			if err := json.Unmarshal(raw, &created); err != nil {
				report(err)
				return
			}
			resp, _, err = simHTTP(ctx, sim, http.MethodDelete, fmt.Sprintf("/v3/snapshots/%d", created.ID), nil, nil)
			if err != nil {
				report(err)
				return
			}
			if resp.StatusCode != http.StatusAccepted {
				report(fmt.Errorf("delete snapshot status %d", resp.StatusCode))
				return
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	// The original snapshot and file must remain coherent.
	final := sim.SnapshotState()
	foundFile := false
	for _, file := range final.Files {
		if file.ID == fileID && file.Path == "/concurrent/dir/file" && string(file.Body) == "alpha" {
			foundFile = true
		}
	}
	if !foundFile {
		t.Fatal("concurrent access corrupted the seeded file")
	}
}

func TestSimulatorNFSRequireTLSVersionGate(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		version string
		wantTLS bool
	}{
		{version: "7.9.2.2", wantTLS: false},
		{version: "7.10.0", wantTLS: false},
		{version: "7.11.0", wantTLS: true},
	} {
		t.Run(tc.version, func(t *testing.T) {
			sim := NewPlainArraySimulator(MustRecordedProfile(tc.version))
			t.Cleanup(sim.Close)
			sim.SeedFile("/vol/export", qumulo.FileTypeDirectory, nil)
			body := []byte(`{"export_path":"/exports/version-gate","fs_path":"/vol/export","description":"capture","restrictions":[{"host_restrictions":["192.0.2.0/24"],"require_privileged_port":false,"read_only":false,"required_authentication_mode":"AUTHENTICATION_MODE_NONE","user_mapping":"NFS_MAP_NONE","require_tls":true}]}`)
			resp, raw, err := simHTTP(ctx, sim, http.MethodPost, "/v2/nfs/exports/", body, nil)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("create NFS export = %v, %v body=%s", resp, err, raw)
			}
			if got := bytes.Contains(raw, []byte(`"require_tls"`)); got != tc.wantTLS {
				t.Fatalf("%s create response require_tls=%v want %v: %s", tc.version, got, tc.wantTLS, raw)
			}
			resp, raw, err = simHTTP(ctx, sim, http.MethodGet, "/v2/nfs/exports/", nil, nil)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("list NFS exports = %v, %v body=%s", resp, err, raw)
			}
			if got := bytes.Contains(raw, []byte(`"require_tls"`)); got != tc.wantTLS {
				t.Fatalf("%s list response require_tls=%v want %v: %s", tc.version, got, tc.wantTLS, raw)
			}
			state := sim.SnapshotState()
			if len(state.NFSExports) != 1 || len(state.NFSExports[0].Restrictions) != 1 {
				t.Fatalf("%s NFS state = %+v", tc.version, state.NFSExports)
			}
			requireTLS := state.NFSExports[0].Restrictions[0].RequireTLS
			if (requireTLS != nil) != tc.wantTLS {
				t.Fatalf("%s state RequireTLS=%v want present=%v", tc.version, requireTLS, tc.wantTLS)
			}
		})
	}
}

func ptrString(v string) *string { return &v }

func TestSimulatorUnmatchedAfterCommitFaultIsFlagged(t *testing.T) {
	sim := NewPlainArraySimulator(MustRecordedProfile("7.11.0"))
	t.Cleanup(sim.Close)
	ctx := context.Background()
	sim.AddFault(FaultRule{
		Name:          "after-commit-on-read",
		Method:        http.MethodGet,
		OperationName: "version.get",
		FaultPoint:    FaultAfterCommit,
		StatusCode:    http.StatusBadGateway,
	})
	resp, _, err := simHTTP(ctx, sim, http.MethodGet, "/v1/version", nil, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("read through unmatched after-commit fault = %v, %v; want normal 200", resp, err)
	}
	trace := sim.Trace()
	if len(trace) != 1 {
		t.Fatalf("trace = %+v, want one record", trace)
	}
	last := trace[0]
	if last.FaultApplied || !last.FaultNotApplied || last.FaultName != "after-commit-on-read" {
		t.Fatalf("unmatched after-commit fault not flagged: %+v", last)
	}
	if got := sim.UnappliedFaults(); got != 1 {
		t.Fatalf("UnappliedFaults = %d, want 1", got)
	}
}
