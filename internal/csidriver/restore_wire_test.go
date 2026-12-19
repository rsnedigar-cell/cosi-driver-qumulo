package csidriver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func wireConnection(t *testing.T, handler http.HandlerFunc) *qumulo.Connection {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: srv.URL, Credentials: qumulo.Credentials{Token: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestQumuloRestoreFSWireContract(t *testing.T) {
	var mu sync.Mutex
	var copyBodies []map[string]any
	var patches []map[string]string
	conn := wireConnection(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/files/100/entries/":
			q := r.URL.Query()
			if q.Get("snapshot") != "7" || q.Get("limit") != "2" {
				t.Errorf("listing query %v", q)
			}
			if q.Get("after") == "" {
				io.WriteString(w, `{"path":"/src/","id":"100","child_count":3,"files":[
					{"name":"a","type":"FS_FILE_TYPE_FILE","id":"101","mode":"0644","owner":"500","group":"513","size":"12"},
					{"name":"d","type":"FS_FILE_TYPE_DIRECTORY","id":"102","mode":"0755","size":"0"}],
					"paging":{"next":"/v1/files/100/entries/?after=tok%2F1&limit=2&snapshot=7"}}`)
				return
			}
			if q.Get("after") != "tok/1" {
				t.Errorf("after=%q", q.Get("after"))
			}
			io.WriteString(w, `{"id":"100","child_count":"3","files":[{"name":"l","type":"FS_FILE_TYPE_SYMLINK","id":"103","mode":"0777","size":4}],"paging":{"next":null}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/files/100/aggregates/":
			if r.URL.Query().Get("snapshot") != "7" || r.URL.Query().Get("max-entries") != "0" {
				t.Errorf("aggregates query %v", r.URL.Query())
			}
			io.WriteString(w, `{"id":"100","total_capacity":"8192","total_data":"12"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/files/200/copy-chunk":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			copyBodies = append(copyBodies, body)
			if len(copyBodies) == 1 {
				// Partial copy: the response describes the remaining range,
				// with source_snapshot as a JSON number.
				io.WriteString(w, `{"source_id":"101","source_snapshot":7,"source_offset":"5","target_offset":"5","length":"7"}`)
				return
			}
			io.WriteString(w, `{}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/files/200/info/attributes":
			io.WriteString(w, `{"id":"200","type":"FS_FILE_TYPE_FILE","size":"12"}`)
		case r.Method == http.MethodGet && r.URL.EscapedPath() == "/v1/files/%2Fvols%2Fr%2Fa/info/attributes":
			io.WriteString(w, `{"id":"200","type":"FS_FILE_TYPE_FILE","size":"99"}`)
		case r.Method == http.MethodPatch && r.URL.Path == "/v1/files/200/info/attributes":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			patches = append(patches, body)
			io.WriteString(w, `{"id":"200"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/files/1/entries/":
			w.WriteHeader(http.StatusConflict)
			io.WriteString(w, `{"error_class":"fs_entry_exists_error","description":"exists"}`)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.EscapedPath())
			http.NotFound(w, r)
		}
	})
	fs := &qumuloRestoreFS{conn: conn}
	ctx := context.Background()

	page, err := fs.listPage(ctx, "100", "7", "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if page.DirectoryID != "100" || !page.HasChildCount || page.ChildCount != 3 || page.Next != "tok/1" || len(page.Entries) != 2 {
		t.Fatalf("page 1: %+v", page)
	}
	if e := page.Entries[0]; e.Size != 12 || e.Mode != "0644" || e.Owner != "500" || e.Group != "513" || e.ID != "101" {
		t.Fatalf("entry: %+v", e)
	}
	page, err = fs.listPage(ctx, "100", "7", "tok/1", 2)
	if err != nil || page.Next != "" || page.ChildCount != 3 || page.Entries[0].Size != 4 {
		t.Fatalf("page 2: %+v err=%v", page, err)
	}

	used, err := fs.usage(ctx, "100", "7")
	if err != nil || used != 8192 {
		t.Fatalf("usage=%d err=%v", used, err)
	}

	if err := copyRestoreFile(ctx, fs, restoreRequest{SnapshotID: "7"}, defaultRestoreLimits(), "1", "/vols/r/a",
		restoreEntry{Name: "a", Type: restoreFileTypeFile, ID: "101", Mode: "0644", Owner: "500", Size: 12}); err != nil {
		t.Fatalf("copy: %v", err)
	}
	if len(copyBodies) != 2 {
		t.Fatalf("copy requests: %v", copyBodies)
	}
	first, second := copyBodies[0], copyBodies[1]
	if first["source_id"] != "101" || first["source_snapshot"] != float64(7) || first["source_offset"] != "0" || first["length"] != "12" || first["source_path"] != nil {
		t.Fatalf("first copy request %v", first)
	}
	if second["source_id"] != "101" || second["source_snapshot"] != float64(7) || second["source_offset"] != "5" || second["target_offset"] != "5" || second["length"] != "7" {
		t.Fatalf("continuation request %v", second)
	}
	// The pre-existing (resumed) file was larger than the source: truncate
	// first, then apply mode/owner after the verified copy.
	if len(patches) != 2 || patches[0]["size"] != "12" || patches[1]["mode"] != "0644" || patches[1]["owner"] != "500" {
		t.Fatalf("attribute patches %v", patches)
	}
}

func TestQumuloRestoreFSRejectsMalformedPaging(t *testing.T) {
	conn := wireConnection(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"100","files":[],"paging":{"next":"/v1/files/100/entries/?limit=2"}}`)
	})
	_, err := (&qumuloRestoreFS{conn: conn}).listPage(context.Background(), "100", "7", "", 2)
	if !errors.Is(err, errRestoreIncomplete) {
		t.Fatalf("paging.next without an after key was accepted: %v", err)
	}
	if _, err := (&qumuloRestoreFS{conn: conn}).listPage(context.Background(), "../100", "7", "", 2); err == nil {
		t.Fatal("unsafe directory ID accepted")
	}
}

// claimServer serves one NFS export whose description can be patched
// conditionally, and records every PATCH.
func claimServer(t *testing.T, h volumeHandle, description *string, patches *int) *qumulo.Connection {
	t.Helper()
	etag := `"v1"`
	return wireConnection(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v2/nfs/exports/"+h.ResourceID && r.Method == http.MethodGet:
		case r.URL.Path == "/v2/nfs/exports/"+h.ResourceID && r.Method == http.MethodPatch:
			if r.Header.Get("If-Match") != etag {
				t.Errorf("If-Match=%q", r.Header.Get("If-Match"))
			}
			var patch struct {
				Description *string `json:"description"`
			}
			_ = json.NewDecoder(r.Body).Decode(&patch)
			*description = *patch.Description
			*patches++
			etag = `"v2"`
		case strings.HasSuffix(r.URL.Path, "/info/attributes"):
			_ = json.NewEncoder(w).Encode(qumulo.FileAttributes{ID: h.DirectoryID})
			return
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("ETag", etag)
		_ = json.NewEncoder(w).Encode(qumulo.NFSExport{ID: h.ResourceID, ExportPath: h.ResourceName, FSPath: h.FSPath, Description: *description})
	})
}

func TestRestoreClaimTransitions(t *testing.T) {
	h := volumeHandle{Protocol: protocolNFS, ResourceID: "export-1", ResourceName: "/k8s/claim", FSPath: "/volumes/nfs/claim",
		DirectoryID: "file-1", SpecFingerprint: testSpecFingerprint, BoundDirectory: true}
	ctx := context.Background()

	t.Run("publish", func(t *testing.T) {
		description, patches := restorePendingDescription(h), 0
		b := &qumuloBackend{conn: claimServer(t, h, &description, &patches)}
		if err := b.ValidateVolume(ctx, h); !errors.Is(err, errVolumeNotFound) {
			t.Fatalf("pending restore validated as a usable volume: %v", err)
		}
		if err := b.ValidateRestoreStaging(ctx, h); err != nil {
			t.Fatal(err)
		}
		if err := b.CompleteRestore(ctx, h); err != nil || description != managedDescriptionForHandle(h) || patches != 1 {
			t.Fatalf("publish: description=%q patches=%d err=%v", description, patches, err)
		}
		// A lost publish response is retried safely.
		if err := b.CompleteRestore(ctx, h); err != nil || patches != 1 {
			t.Fatalf("idempotent publish: patches=%d err=%v", patches, err)
		}
		if err := b.ValidateVolume(ctx, h); err != nil {
			t.Fatal(err)
		}
		// A published restore can never be claimed for restore cleanup.
		if err := b.PrepareRestoreCleanup(ctx, h); !errors.Is(err, errVolumeIdentityChanged) || patches != 1 {
			t.Fatalf("published claim taken for cleanup: patches=%d err=%v", patches, err)
		}
	})
	t.Run("cleanup", func(t *testing.T) {
		description, patches := restorePendingDescription(h), 0
		b := &qumuloBackend{conn: claimServer(t, h, &description, &patches)}
		if err := b.PrepareRestoreCleanup(ctx, h); err != nil || description != volumeDeletionDescription(h) {
			t.Fatalf("cleanup claim: description=%q err=%v", description, err)
		}
		if err := b.CompleteRestore(ctx, h); !errors.Is(err, errVolumeIdentityChanged) {
			t.Fatalf("a claim under cleanup was published: %v", err)
		}
		// Ordinary deletion of a pending (never returned) volume is refused.
		pending := restorePendingDescription(h)
		description = pending
		if err := b.PrepareVolumeDeletion(ctx, h); !errors.Is(err, errVolumeIdentityChanged) {
			t.Fatalf("pending restore claimed by DeleteVolume: %v", err)
		}
	})
}

func TestCheckVolumeReportsPendingRestoreClaim(t *testing.T) {
	opts := volumeOptions{
		RequestName: "claim", Protocol: protocolNFS, Endpoint: "q.example", Server: "q.example", RESTPort: "8000",
		FSPath: "/volumes/nfs/claim", ResourceName: "claim", NFSExportPath: "/k8s/claim", NFSVersion: "4.1", DirectoryMode: "0777",
		AllowedNetworks: []string{"10.0.0.0/8"}, QuotaEnabled: true, DeleteData: true, RequestedCapacity: 1 << 30,
		ContentSource: &contentSourceSpec{Kind: "snapshot", Version: 1, Endpoint: "q.example", RESTPort: "8000", SnapshotID: "5", SourceDirectoryID: "file-9", NameSuffix: snapshotNameSuffix("s")},
	}
	description, err := managedDescription(opts)
	if err != nil {
		t.Fatal(err)
	}
	exportDescription := description + "; directory=dir-1" + restoreClaimPendingSuffix
	conn := wireConnection(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v2/nfs/exports/":
			_ = json.NewEncoder(w).Encode([]qumulo.NFSExport{{ID: "e", ExportPath: opts.NFSExportPath, FSPath: opts.FSPath, Description: exportDescription}})
		case r.URL.Path == "/v2/smb/shares/":
			_ = json.NewEncoder(w).Encode([]qumulo.SMBShare{})
		case strings.HasSuffix(r.URL.Path, "/info/attributes"):
			_ = json.NewEncoder(w).Encode(qumulo.FileAttributes{ID: "dir-1"})
		default:
			http.NotFound(w, r)
		}
	})
	b := &qumuloBackend{conn: conn}
	check := opts
	if err := b.CheckVolume(context.Background(), &check); err != nil {
		t.Fatal(err)
	}
	if check.OriginalDirectoryID != "dir-1" || !check.RestorePending {
		t.Fatalf("pending claim parsed as %+v", check)
	}
	claim := check
	if got, err := claimDescription(claim); err != nil || got != exportDescription {
		t.Fatalf("re-claim description %q err=%v", got, err)
	}
	// The same name without a content source (or with another) conflicts.
	plain := opts
	plain.ContentSource = nil
	if err := b.CheckVolume(context.Background(), &plain); !errors.Is(err, errVolumeConflict) {
		t.Fatalf("plain request against a restore claim: %v", err)
	}
	other := opts
	other.ContentSource = &contentSourceSpec{Kind: "snapshot", Version: 1, Endpoint: "q.example", RESTPort: "8000", SnapshotID: "6", SourceDirectoryID: "file-9", NameSuffix: snapshotNameSuffix("s")}
	if err := b.CheckVolume(context.Background(), &other); !errors.Is(err, errVolumeConflict) {
		t.Fatalf("changed source against a restore claim: %v", err)
	}
}
