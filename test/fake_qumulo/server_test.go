package fakequmulo

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func TestDirectoryLifecycle(t *testing.T) {
	s := New711()
	defer s.Close()
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: s.URL, Credentials: qumulo.Credentials{Token: s.Token}, TLS: qumulo.TLSConfig{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	base, err := conn.EnsureDirectory(ctx, "/k8s-buckets", "0750")
	if err != nil {
		t.Fatal(err)
	}
	again, err := conn.EnsureDirectory(ctx, "/k8s-buckets", "0750")
	if err != nil || again.ID != base.ID || again.Mode != "0750" {
		t.Fatalf("ensure existing base: %#v %v", again, err)
	}
	intents, err := conn.CreateDirectory(ctx, base.Path, ".qumulo-cosi-create-intents")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := conn.CreateDirectory(ctx, intents.Path, "claim.intent")
	if err != nil {
		t.Fatal(err)
	}
	if intent.ID == "" || intent.ID == base.ID || intent.ID == intents.ID || intent.Path != intents.Path+"/claim.intent" || intent.Name != "claim.intent" || intent.Type != "FS_FILE_TYPE_DIRECTORY" {
		t.Fatalf("invalid intent attributes: %#v", intent)
	}
	byPath, err := conn.FileAttributes(ctx, intent.Path)
	if err != nil || byPath.ID != intent.ID || byPath.Name != intent.Name || byPath.Type != intent.Type {
		t.Fatalf("read by path: %#v %v", byPath, err)
	}
	var byID qumulo.FileAttributes
	if _, err := conn.DoJSON(ctx, http.MethodGet, "/v1/files/"+url.PathEscape(intent.ID)+"/info/attributes", nil, nil, nil, &byID); err != nil || byID.ID != intent.ID || byID.Path != intent.Path || byID.Name != intent.Name || byID.Type != intent.Type {
		t.Fatalf("read by ID: %#v %v", byID, err)
	}
	if err := conn.DeleteEmptyDirectory(ctx, base.ID); err == nil {
		t.Fatal("deleted non-empty base")
	} else if api, ok := qumulo.AsAPIError(err); !ok || !api.IsNotEmpty() {
		t.Fatalf("non-empty error: %v", err)
	}
	if _, err := conn.CreateDirectory(ctx, intents.Path, intent.Name); err == nil {
		t.Fatal("duplicate directory accepted")
	} else if api, ok := qumulo.AsAPIError(err); !ok || !api.IsAlreadyExists() || api.ErrorClass != qumulo.ErrClassFSEntryExists {
		t.Fatalf("duplicate error: %v", err)
	}
	if _, err := conn.CreateDirectory(ctx, "/missing", "child"); err == nil {
		t.Fatal("missing parent accepted")
	} else if api, ok := qumulo.AsAPIError(err); !ok || !api.IsNotFound() {
		t.Fatalf("missing parent error: %v", err)
	}
	if err := conn.DeleteEmptyDirectory(ctx, intent.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.FileAttributes(ctx, intent.Path); err == nil {
		t.Fatal("deleted intent still exists")
	}
	if err := conn.DeleteEmptyDirectory(ctx, intent.ID); err == nil {
		t.Fatal("missing ID deleted")
	} else if api, ok := qumulo.AsAPIError(err); !ok || !api.IsNotFound() {
		t.Fatalf("missing ID error: %v", err)
	}
	recreated, err := conn.CreateDirectory(ctx, intents.Path, intent.Name)
	if err != nil || recreated.ID == intent.ID {
		t.Fatalf("recreated ID was reused: %#v %v", recreated, err)
	}
	// Delete by encoded path and prove that a prefix sibling survives.
	sibling, err := conn.CreateDirectory(ctx, intents.Path, "claim.intent-sibling")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.DoJSON(ctx, http.MethodDelete, "/v1/files/"+strings.ReplaceAll(url.PathEscape(recreated.Path), "/", "%2F"), nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.FileAttributes(ctx, sibling.Path); err != nil {
		t.Fatalf("sibling deleted: %v", err)
	}
	if _, err := conn.DoJSON(ctx, http.MethodDelete, "/v1/files/%2F", nil, nil, nil, nil); err == nil {
		t.Fatal("root deleted")
	}
	// A deleted ID must not resolve to an unrelated path named after it.
	collision, err := conn.CreateDirectory(ctx, "/", intent.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.DeleteEmptyDirectory(ctx, intent.ID); err == nil {
		t.Fatal("missing ID resolved to an unrelated path")
	} else if api, ok := qumulo.AsAPIError(err); !ok || !api.IsNotFound() {
		t.Fatalf("missing ID error: %v", err)
	}
	if got, err := conn.FileAttributes(ctx, collision.Path); err != nil || got.ID != collision.ID {
		t.Fatalf("path lookup after missing ID: %#v %v", got, err)
	}
}

func TestDirectoryRejectsInvalidRequests(t *testing.T) {
	s := New()
	defer s.Close()
	for _, body := range []string{
		`{}`, `{"name":"x"}`, `{"name":"x","action":"CREATE_SYMLINK"}`,
		`{"name":"","action":"CREATE_DIRECTORY"}`, `{"name":".","action":"CREATE_DIRECTORY"}`,
		`{"name":"..","action":"CREATE_DIRECTORY"}`, `{"name":"a/b","action":"CREATE_DIRECTORY"}`,
		`{"name":"a\\b","action":"CREATE_DIRECTORY"}`, `{`,
	} {
		t.Run(body, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, s.URL+"/v1/files/%2F/entries/", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+s.Token)
			resp, err := s.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status %d", resp.StatusCode)
			}
		})
	}
}

func TestPolicyValidatorModes(t *testing.T) {
	for _, tc := range []struct {
		mode       string
		wantStatus int
		wantETag   bool
	}{
		{"enforced", 412, true}, {"ignored", 200, true}, {"rejected", 400, true}, {"missing-etag", 412, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			s := New()
			defer s.Close()
			s.PolicyValidator = tc.mode
			s.Buckets["b"] = &bucketState{Bucket: qumulo.Bucket{Name: "b"}, Policy: qumulo.EmptyPolicy(), ETag: 1}
			get, _ := http.NewRequest(http.MethodGet, s.URL+"/v1/s3/buckets/b/policy", nil)
			get.Header.Set("Authorization", "Bearer "+s.Token)
			resp, err := s.Client().Do(get)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if (resp.Header.Get("ETag") != "") != tc.wantETag {
				t.Fatalf("unexpected ETag presence")
			}
			body, _ := json.Marshal(qumulo.EmptyPolicy())
			put, _ := http.NewRequest(http.MethodPut, s.URL+"/v1/s3/buckets/b/policy", bytes.NewReader(body))
			put.Header.Set("Authorization", "Bearer "+s.Token)
			put.Header.Set("If-Match", "stale")
			resp, err = s.Client().Do(put)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status %d, want %d", resp.StatusCode, tc.wantStatus)
			}
		})
	}
}

func TestTreeDeleteRemovesOnlySelectedSubtree(t *testing.T) {
	s := New()
	defer s.Close()
	s.Files["/vol/a"] = "a"
	s.Files["/vol/a/child"] = "child"
	s.Files["/vol/ab"] = "sibling"
	req, _ := http.NewRequest(http.MethodPost, s.URL+"/v1/tree-delete/jobs/", bytes.NewBufferString(`{"id":"a"}`))
	req.Header.Set("Authorization", "Bearer "+s.Token)
	resp, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("submit status %d", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodGet, s.URL+"/v1/tree-delete/jobs/a", nil)
	req.Header.Set("Authorization", "Bearer "+s.Token)
	resp, err = s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("completion status %d", resp.StatusCode)
	}
	if _, ok := s.Files["/vol/a/child"]; ok {
		t.Fatal("descendant survived")
	}
	if s.Files["/vol/ab"] != "sibling" {
		t.Fatal("sibling was removed")
	}
}

func Test711UserListAndTombstonedKeys(t *testing.T) {
	s := New711()
	defer s.Close()
	s.Users["alice"] = &userState{LocalUser: qumulo.LocalUser{ID: "u1", Name: "alice"}, Keys: []storedKey{{AccessKey: qumulo.AccessKey{AccessKeyID: "key1", SecretAccessKey: "private", Owner: qumulo.Identity{Name: "alice", AuthID: "u1"}}}}}
	req, _ := http.NewRequest(http.MethodGet, s.URL+"/v1/users/", nil)
	req.Header.Set("Authorization", "Bearer "+s.Token)
	resp, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var users []qumulo.LocalUser
	if err := json.NewDecoder(resp.Body).Decode(&users); err != nil || len(users) != 1 {
		t.Fatalf("bare users: %v", err)
	}
	resp.Body.Close()
	req, _ = http.NewRequest(http.MethodDelete, s.URL+"/v1/users/u1", nil)
	req.Header.Set("Authorization", "Bearer "+s.Token)
	resp, err = s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete user: %d", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodGet, s.URL+"/v1/s3/access-keys/?user=u1", nil)
	req.Header.Set("Authorization", "Bearer "+s.Token)
	resp, err = s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var keys struct {
		Entries []qumulo.AccessKey `json:"entries"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&keys); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(keys.Entries) != 1 || keys.Entries[0].AccessKeyID != "key1" || keys.Entries[0].SecretAccessKey != "" {
		t.Fatal("expected redacted tombstoned key")
	}
}

func TestFileProtocolV2Clients(t *testing.T) {
	s := New711()
	defer s.Close()
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: s.URL, Credentials: qumulo.Credentials{Token: s.Token}, TLS: qumulo.TLSConfig{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	nfs, err := conn.CreateNFSExport(ctx, qumulo.NFSExportRequest{ExportPath: "/exports/a", FSPath: "/data/a", Restrictions: []qumulo.NFSRestriction{{HostRestrictions: []string{"10.0.0.0/8"}}}}, false)
	if err != nil {
		t.Fatal(err)
	}
	list, err := conn.ListNFSExports(ctx)
	if err != nil || len(list) != 1 || list[0].ID != nfs.ID {
		t.Fatalf("list exports: %#v %v", list, err)
	}
	gotNFS, err := conn.GetNFSExport(ctx, nfs.ID)
	if err != nil || gotNFS.ETag == "" {
		t.Fatalf("get export: %#v %v", gotNFS, err)
	}
	description := "updated"
	if _, err = conn.PatchNFSExport(ctx, nfs.ID, qumulo.PatchNFSExportRequest{Description: &description}, qumulo.NFSExportWriteOptions{IfMatch: gotNFS.ETag}); err != nil {
		t.Fatal(err)
	}
	if err = conn.DeleteNFSExport(ctx, nfs.ID, gotNFS.ETag); err == nil {
		t.Fatal("stale export etag accepted")
	}
	gotNFS, err = conn.GetNFSExport(ctx, nfs.ID)
	if err != nil || gotNFS.Description != description {
		t.Fatalf("patch export: %#v %v", gotNFS, err)
	}
	if err = conn.DeleteNFSExport(ctx, nfs.ID, gotNFS.ETag); err != nil {
		t.Fatal(err)
	}

	share, err := conn.CreateSMBShare(ctx, qumulo.SMBShareRequest{ShareName: "a", FSPath: "/data/a", RequireEncryption: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	shares, err := conn.ListSMBShares(ctx, false)
	if err != nil || len(shares) != 1 || !shares[0].RequireEncryption {
		t.Fatalf("list shares: %#v %v", shares, err)
	}
	gotSMB, err := conn.GetSMBShare(ctx, share.ID)
	if err != nil || gotSMB.ETag == "" {
		t.Fatalf("get share: %#v %v", gotSMB, err)
	}
	if _, err = conn.PatchSMBShare(ctx, share.ID, qumulo.PatchSMBShareRequest{Description: &description}, qumulo.SMBShareWriteOptions{IfMatch: gotSMB.ETag}); err != nil {
		t.Fatal(err)
	}
	if err = conn.DeleteSMBShare(ctx, share.ID, gotSMB.ETag); err == nil {
		t.Fatal("stale share etag accepted")
	}
	gotSMB, err = conn.GetSMBShare(ctx, share.ID)
	if err != nil || gotSMB.Description != description || !gotSMB.RequireEncryption {
		t.Fatalf("patch share: %#v %v", gotSMB, err)
	}
	if err = conn.DeleteSMBShare(ctx, share.ID, gotSMB.ETag); err != nil {
		t.Fatal(err)
	}
}

func TestNFSV2PreservesRequireTLS(t *testing.T) {
	s := New711()
	defer s.Close()
	create, _ := http.NewRequest(http.MethodPost, s.URL+"/v2/nfs/exports/", bytes.NewBufferString(`{"export_path":"/a","fs_path":"/a","restrictions":[{"require_tls":true}]}`))
	create.Header.Set("Authorization", "Bearer "+s.Token)
	resp, err := s.Client().Do(create)
	if err != nil {
		t.Fatal(err)
	}
	var export map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&export); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("create: %d", resp.StatusCode)
	}
	id := export["id"].(string)
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: s.URL, Credentials: qumulo.Credentials{Token: s.Token}, TLS: qumulo.TLSConfig{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	description := "preserve restrictions"
	if _, err := conn.PatchNFSExport(context.Background(), id, qumulo.PatchNFSExportRequest{Description: &description}, qumulo.NFSExportWriteOptions{}); err != nil {
		t.Fatal(err)
	}
	get, _ := http.NewRequest(http.MethodGet, s.URL+"/v2/nfs/exports/"+id, nil)
	get.Header.Set("Authorization", "Bearer "+s.Token)
	resp, err = s.Client().Do(get)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(&export); err != nil {
		t.Fatal(err)
	}
	restriction := export["restrictions"].([]any)[0].(map[string]any)
	if restriction["require_tls"] != true {
		t.Fatalf("TLS restriction lost: %#v", restriction)
	}
}

func TestSnapshotAggregatesAndCopyContinuation(t *testing.T) {
	s := New711()
	defer s.Close()
	s.CopyChunkSize = 3
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: s.URL, Credentials: qumulo.Credentials{Token: s.Token}, TLS: qumulo.TLSConfig{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	root, err := conn.EnsureDirectory(ctx, "/aggregate-source", "0755")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := conn.CreateDirectory(ctx, root.Path, "nested")
	if err != nil {
		t.Fatal(err)
	}
	src, err := conn.CreateFile(ctx, sub.Path, "data")
	if err != nil {
		t.Fatal(err)
	}
	s.SeedFile(src.Path, qumulo.FileTypeFile, []byte("frozen bytes"))
	s.SeedFile(sub.Path+"/link", qumulo.FileTypeSymlink, nil)
	s.SeedFile(sub.Path+"/pipe", "FS_FILE_TYPE_UNIX_PIPE", nil)
	snap, err := conn.CreateSnapshot(ctx, root.ID, "csi-test")
	if err != nil {
		t.Fatal(err)
	}
	s.SeedFile(src.Path, qumulo.FileTypeFile, []byte("changed"))
	var aggregate struct {
		Files     []json.RawMessage `json:"files"`
		Capacity  string            `json:"total_capacity"`
		Data      string            `json:"total_data"`
		FileCount string            `json:"total_files"`
		DirCount  string            `json:"total_directories"`
		Symlinks  string            `json:"total_symlinks"`
		Other     string            `json:"total_other_objects"`
	}
	q := url.Values{"snapshot": {snap.IDString()}, "max-entries": {"0"}}
	if _, err := conn.DoJSON(ctx, http.MethodGet, "/v1/files/"+root.ID+"/aggregates/", q, nil, nil, &aggregate); err != nil {
		t.Fatal(err)
	}
	if len(aggregate.Files) != 0 || aggregate.Capacity != "12" || aggregate.Data != "12" || aggregate.FileCount != "1" || aggregate.DirCount != "2" || aggregate.Symlinks != "1" || aggregate.Other != "1" {
		t.Fatalf("snapshot aggregates: %+v", aggregate)
	}
	q.Set("max-entries", "1")
	if _, err := conn.DoJSON(ctx, http.MethodGet, "/v1/files/"+root.ID+"/aggregates/", q, nil, nil, &aggregate); err != nil || len(aggregate.Files) != 1 {
		t.Fatalf("limited aggregate: %+v: %v", aggregate, err)
	}
	q.Del("snapshot")
	q.Set("max-entries", "0")
	if _, err := conn.DoJSON(ctx, http.MethodGet, "/v1/files/"+root.ID+"/aggregates/", q, nil, nil, &aggregate); err != nil || aggregate.Capacity != "7" {
		t.Fatalf("live aggregate: %+v: %v", aggregate, err)
	}
	q.Set("snapshot", "999999")
	if _, err := conn.DoJSON(ctx, http.MethodGet, "/v1/files/"+root.ID+"/aggregates/", q, nil, nil, nil); err == nil {
		t.Fatal("missing snapshot accepted")
	}
	dst, err := conn.CreateFile(ctx, root.Path, "destination")
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.CopyFileFromSnapshot(ctx, dst.ID, src.ID, snap.IDString()); err != nil {
		t.Fatal(err)
	}
	if got := string(s.FileBodies[dst.Path]); got != "frozen bytes" {
		t.Fatalf("copy got %q", got)
	}
}

func TestPathMatchingFileIDDoesNotResolveFile(t *testing.T) {
	s := New()
	defer s.Close()
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: s.URL, Credentials: qumulo.Credentials{Token: s.Token}, TLS: qumulo.TLSConfig{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	a, err := conn.EnsureDirectory(context.Background(), "/actual", "0755")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.FileAttributes(context.Background(), "/"+a.ID); err == nil {
		t.Fatal("path resolved to unrelated ID")
	}
	b, err := conn.FileAttributesByID(context.Background(), a.ID)
	if err != nil || b.Path != a.Path {
		t.Fatalf("ID lookup: %+v %v", b, err)
	}
}
