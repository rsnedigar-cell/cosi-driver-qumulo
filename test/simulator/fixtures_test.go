package simulator

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func TestRecordedCoreVersionProfiles(t *testing.T) {
	want := map[string]struct {
		revision         string
		build            string
		verified         bool
		accessLock       bool
		authIDRef        bool
		policyETagMode   ETagIfMatchMode
		nfsRequireTLSKey bool
		snapshotAborted  bool
	}{
		"7.9.2.2": {revision: "Qumulo Core 7.9.2.2", accessLock: true, policyETagMode: ETagIfMatchEnforced},
		"7.10.0":  {revision: "Qumulo Core 7.10.0", policyETagMode: ETagIfMatchEnforced},
		"7.11.0":  {revision: "Qumulo Core 7.11.0", build: "393623.1.162", verified: true, authIDRef: true, policyETagMode: ETagIfMatchAbsent, nfsRequireTLSKey: true, snapshotAborted: true},
	}
	profiles := RecordedProfiles()
	if len(profiles) != len(want) {
		t.Fatalf("recorded profiles = %d, want %d", len(profiles), len(want))
	}
	required := []string{
		FixtureVersion,
		FixtureFileSystem,
		FixtureS3Settings,
		FixtureBuckets,
		FixtureBucketPolicy,
		FixtureAccessKeys,
		FixtureFileAttributes,
		FixtureFileEntries,
		FixtureQuotas,
		FixtureNFSExports,
		FixtureSMBShares,
		FixtureSnapshots,
		FixtureTreeDeleteJobs,
	}
	for version, expected := range want {
		profile, ok := RecordedProfile(version)
		if !ok {
			t.Fatalf("missing recorded profile %s", version)
		}
		if profile.Version != version || profile.RevisionID != expected.revision {
			t.Fatalf("%s: version=%q revision=%q", version, profile.Version, profile.RevisionID)
		}
		if profile.Build != expected.build {
			t.Fatalf("%s: build=%q want %q", version, profile.Build, expected.build)
		}
		if profile.VerifiedLive != expected.verified {
			t.Fatalf("%s: verifiedLive=%v want %v", version, profile.VerifiedLive, expected.verified)
		}
		if !profile.S3 || !profile.Quotas || !profile.Snapshots || !profile.NFS || !profile.SMB {
			t.Fatalf("%s: incomplete feature contract: %+v", version, profile)
		}
		if profile.AccessKeyUserCannotCombineWithPaging != expected.accessLock {
			t.Fatalf("%s: access-key user/paging lock=%v want %v", version, profile.AccessKeyUserCannotCombineWithPaging, expected.accessLock)
		}
		if profile.AuthIDUserReference != expected.authIDRef {
			t.Fatalf("%s: auth-id user reference=%v want %v", version, profile.AuthIDUserReference, expected.authIDRef)
		}
		if profile.ETagIfMatchMode != ETagIfMatchEnforced {
			t.Fatalf("%s: default ETag mode=%q", version, profile.ETagIfMatchMode)
		}
		if profile.PolicyETagIfMatchMode != expected.policyETagMode {
			t.Fatalf("%s: policy ETag mode=%q want %q", version, profile.PolicyETagIfMatchMode, expected.policyETagMode)
		}
		// Sanitized version-specific captures: pre-7.11 NFS captures must not
		// carry require_tls, which was only added in Core 7.11.0.
		nfsFixture := string(profile.Fixtures[FixtureNFSExports])
		if got := strings.Contains(nfsFixture, `"require_tls"`); got != expected.nfsRequireTLSKey {
			t.Fatalf("%s: NFS fixture require_tls presence=%v want %v: %s", version, got, expected.nfsRequireTLSKey, nfsFixture)
		}
		treeFixture := string(profile.Fixtures[FixtureTreeDeleteJobs])
		if got := strings.Contains(treeFixture, `"aborted"`); got != expected.snapshotAborted {
			t.Fatalf("%s: tree-delete fixture aborted presence=%v want %v: %s", version, got, expected.snapshotAborted, treeFixture)
		}
		for _, key := range required {
			raw, ok := profile.Fixtures[key]
			if !ok {
				t.Fatalf("%s: missing fixture %s", version, key)
			}
			if !json.Valid(raw) {
				t.Fatalf("%s: fixture %s is not valid JSON: %s", version, key, raw)
			}
		}
		if _, ok := profile.Fixtures[FixtureSnapshotsV2Alias]; !ok {
			t.Fatalf("%s: missing v2 snapshot alias fixture", version)
		}
	}
	if _, ok := RecordedProfile("0.0.0"); ok {
		t.Fatal("unknown profile resolved")
	}
}

func TestClientParsesRecordedFixturesAcrossCoreVersions(t *testing.T) {
	for _, version := range []string{"7.9.2.2", "7.10.0", "7.11.0"} {
		profile := MustRecordedProfile(version)
		t.Run(version, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, ok := profile.Fixture(r.URL.Path)
				if !ok {
					http.Error(w, "no fixture for "+r.URL.Path, http.StatusNotFound)
					return
				}
				if strings.HasSuffix(r.URL.Path, "/policy") {
					if profile.PolicyETagIfMatchMode != ETagIfMatchAbsent {
						w.Header().Set("ETag", `"1"`)
					}
				} else if strings.HasPrefix(r.URL.Path, "/v1/files/quotas/") {
					w.Header().Set("ETag", `"1"`)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(body)
			}))
			t.Cleanup(srv.Close)
			conn, err := qumulo.NewConnection(qumulo.DialConfig{
				Endpoint:    srv.URL,
				Credentials: qumulo.Credentials{Token: "recorded-token"},
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()

			revision, err := conn.Version(ctx)
			if err != nil || revision != profile.RevisionID {
				t.Fatalf("Version() = %q, %v; want %q", revision, err, profile.RevisionID)
			}
			settings, err := conn.S3Settings(ctx)
			if err != nil || !settings.Enabled || settings.Port == 0 {
				t.Fatalf("S3Settings() = %+v, %v", settings, err)
			}
			buckets, err := conn.ListBuckets(ctx)
			if err != nil || len(buckets) != 1 || buckets[0].Name == "" {
				t.Fatalf("ListBuckets() = %+v, %v", buckets, err)
			}
			policy, etag, err := conn.GetBucketPolicy(ctx, "recorded-bucket")
			if err != nil || len(policy.Statement) != 1 {
				t.Fatalf("GetBucketPolicy() = %+v etag=%q err=%v", policy, etag, err)
			}
			if profile.PolicyETagIfMatchMode == ETagIfMatchAbsent {
				if etag != "" {
					t.Fatalf("%s: GetBucketPolicy() etag=%q, want empty (recorded no policy ETag)", version, etag)
				}
			} else if etag == "" {
				t.Fatalf("%s: GetBucketPolicy() returned no ETag for %q", version, profile.PolicyETagIfMatchMode)
			}
			keys, err := conn.ListAccessKeys(ctx, "")
			if err != nil || len(keys) != 1 || keys[0].AccessKeyID == "" || keys[0].Owner.AuthID == "" {
				t.Fatalf("ListAccessKeys() = %+v, %v", keys, err)
			}
			attrs, err := conn.FileAttributes(ctx, "/recorded/dir")
			if err != nil || attrs.ID == "" || attrs.Owner == "" || attrs.Mode == "" {
				t.Fatalf("FileAttributes() = %+v, %v", attrs, err)
			}
			listing, err := conn.ListDirectory(ctx, "/recorded/dir", "")
			if err != nil || len(listing.Files) != 2 || listing.ChildCount != 2 {
				t.Fatalf("ListDirectory() = %+v, %v", listing, err)
			}
			quota, err := conn.GetQuota(ctx, "file-100")
			if err != nil || quota.Limit <= 0 || quota.ETag == "" {
				t.Fatalf("GetQuota() = %+v, %v", quota, err)
			}
			exports, err := conn.ListNFSExports(ctx)
			if err != nil || len(exports) != 1 || exports[0].ExportPath == "" {
				t.Fatalf("ListNFSExports() = %+v, %v", exports, err)
			}
			shares, err := conn.ListSMBShares(ctx, false)
			if err != nil || len(shares) != 1 || shares[0].ShareName == "" {
				t.Fatalf("ListSMBShares() = %+v, %v", shares, err)
			}
			snapshots, err := conn.ListSnapshots(ctx, "")
			if err != nil || len(snapshots) != 1 || snapshots[0].ID != 1001 {
				t.Fatalf("ListSnapshots() = %+v, %v", snapshots, err)
			}
			// The v2 snapshot alias fixture is recorded for older Core paths;
			// verify it decodes through the same client transport as well.
			var alias struct {
				Entries []qumulo.Snapshot `json:"entries"`
			}
			if _, err := conn.DoJSON(ctx, http.MethodGet, FixtureSnapshotsV2Alias, nil, nil, nil, &alias); err != nil || len(alias.Entries) != 1 {
				t.Fatalf("v2 snapshot alias = %+v err=%v", alias, err)
			}
			// The tree-delete fixture reports a live job. TreeDelete reads it
			// and waits on the poll interval until the short context expires;
			// a decode error would surface immediately with a different error.
			treeCtx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
			defer cancel()
			err = conn.TreeDelete(treeCtx, "file-100")
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("TreeDelete parsed fixture but returned %v, want deadline exceeded", err)
			}
		})
	}
}
