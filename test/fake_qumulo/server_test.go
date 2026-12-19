package fakequmulo

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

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
