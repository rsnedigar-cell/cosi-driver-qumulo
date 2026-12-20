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
			io.WriteString(w, `{"id":"100","total_capacity":"8192","total_data":"12","total_symlinks":"1","total_other_objects":"0"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/files/200/copy-chunk":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			copyBodies = append(copyBodies, body)
			if len(copyBodies) == 1 {
				// Partial copy: the response describes the remaining range,
				// with source_snapshot as a JSON number.
				io.WriteString(w, `{"source_id":"101","source_snapshot":7,"source_offset":"5","target_offset":"5","length":"7","source_stream_id":"1","source_etag":"e-77"}`)
				return
			}
			if len(copyBodies) == 2 {
				io.WriteString(w, `{"source_id":"101","source_snapshot":7,"source_offset":"9","target_offset":"9","length":"3","source_stream_id":"1","source_etag":"e-77"}`)
				return
			}
			io.WriteString(w, `{"length":"0"}`)
		case r.Method == http.MethodGet && (strings.HasPrefix(r.URL.Path, "/v1/files/200/") || strings.HasPrefix(r.URL.Path, "/v1/files/101/")):
			parts := strings.SplitN(r.URL.Path, "/", 5)
			id, suffix := parts[3], parts[4]
			if (id == "101" && r.URL.Query().Get("snapshot") != "7") || (id == "200" && r.URL.Query().Has("snapshot")) {
				t.Errorf("wrong snapshot binding: %s", r.URL)
			}
			switch suffix {
			case "info/attributes":
				io.WriteString(w, `{"id":"`+id+`","type":"FS_FILE_TYPE_FILE","size":"12","mode":"0644","owner":"500","group":"513","num_links":1,"lock":{"legal_hold":false},"extended_attributes":{},"access_time":"2026-01-01T00:00:00Z","modification_time":"2026-01-01T00:00:00Z","creation_time":"2026-01-01T00:00:00Z"}`)
			case "info/acl":
				io.WriteString(w, `{"generated":true,"acl":{}}`)
			case "streams/":
				io.WriteString(w, `[]`)
			case "user-metadata/":
				io.WriteString(w, `{"entries":[]}`)
			case "data":
				if r.URL.Query().Get("offset") != "0" || r.URL.Query().Get("length") != "12" || r.URL.Query().Get("skip-atime-update") != "true" || r.Header.Get("Accept") != "application/octet-stream" {
					t.Error("wrong range request")
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				io.WriteString(w, "abcdefghijkl")
			default:
				t.Errorf("unexpected suffix %s", suffix)
			}
		case r.Method == http.MethodGet && r.URL.EscapedPath() == "/v1/files/%2Fvols%2Fr%2Fa/info/attributes":
			io.WriteString(w, `{"id":"200","type":"FS_FILE_TYPE_FILE","size":"99"}`)
		case r.Method == http.MethodPatch && r.URL.Path == "/v1/files/200/info/attributes":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			patches = append(patches, body)
			io.WriteString(w, `{"id":"200"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/files/2/entries/":
			io.WriteString(w, `{"id":"200","type":"FS_FILE_TYPE_FILE","size":"0"}`)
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

	agg, err := fs.aggregates(ctx, "100", "7")
	if err != nil || agg != (restoreAggregates{Capacity: 8192, HasCapacity: true, Symlinks: 1, HasSymlinks: true, HasOther: true}) {
		t.Fatalf("aggregates=%+v err=%v", agg, err)
	}

	entry := restoreEntry{Name: "a", Type: restoreFileTypeFile, ID: "101", Mode: "0644", Owner: "500", Size: 12}
	if err := copyRestoreFile(ctx, fs, restoreRequest{SnapshotID: "7"}, defaultRestoreLimits(), "1", "/vols/r/a", entry); !errors.Is(err, errRestoreIncomplete) || len(patches) != 0 || len(copyBodies) != 0 {
		t.Fatalf("touched pre-existing file: %v", err)
	}
	if err := copyRestoreFile(ctx, fs, restoreRequest{SnapshotID: "7"}, defaultRestoreLimits(), "2", "/vols/new/a", entry); err != nil {
		t.Fatalf("copy: %v", err)
	}
	if len(copyBodies) != 3 {
		t.Fatalf("copy requests: %v", copyBodies)
	}
	first, second, third := copyBodies[0], copyBodies[1], copyBodies[2]
	if first["source_id"] != "101" || first["source_snapshot"] != float64(7) || first["source_offset"] != "0" || first["length"] != "12" || first["source_path"] != nil ||
		first["source_stream_id"] != nil || first["source_etag"] != nil {
		t.Fatalf("first copy request %v", first)
	}
	// The continuation's source stream and ETag are bound and forwarded.
	if second["source_id"] != "101" || second["source_snapshot"] != float64(7) || second["source_offset"] != "5" || second["target_offset"] != "5" || second["length"] != "7" ||
		second["source_stream_id"] != "1" || second["source_etag"] != "e-77" {
		t.Fatalf("continuation request %v", second)
	}
	if third["source_offset"] != "9" || third["length"] != "3" || third["source_stream_id"] != "1" || third["source_etag"] != "e-77" {
		t.Fatalf("second continuation request %v", third)
	}
	// Only the newly created file receives a permissions patch.
	if len(patches) != 1 || patches[0]["mode"] != "0644" || patches[0]["owner"] != "500" || patches[0]["size"] != "" {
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
	unowned := restoreClaimState{}
	ownerA := restoreClaimState{Owner: "aaaaaaaaaaaaaaaa", Lease: 1}
	ownerB := restoreClaimState{Owner: "bbbbbbbbbbbbbbbb", Lease: 2}
	published := restoreClaimState{Published: true}

	t.Run("take over, renew and publish", func(t *testing.T) {
		description, patches := restorePendingDescription(h), 0
		b := &qumuloBackend{conn: claimServer(t, h, &description, &patches)}
		if err := b.ValidateVolume(ctx, h); !errors.Is(err, errVolumeNotFound) {
			t.Fatalf("pending restore validated as a usable volume: %v", err)
		}
		if state, err := b.RestoreClaim(ctx, h); err != nil || state != unowned {
			t.Fatalf("unowned claim read as %v err=%v", state, err)
		}
		if err := b.TransitionRestoreClaim(ctx, h, unowned, ownerA); err != nil || description != restorePendingDescription(h)+"; owner=aaaaaaaaaaaaaaaa; lease=1" {
			t.Fatalf("take over: description=%q err=%v", description, err)
		}
		if state, err := b.RestoreClaim(ctx, h); err != nil || state != ownerA {
			t.Fatalf("owned claim read as %v err=%v", state, err)
		}
		if err := b.ValidateVolume(ctx, h); !errors.Is(err, errVolumeNotFound) {
			t.Fatalf("owned pending restore validated as a usable volume: %v", err)
		}
		renewed := ownerA
		renewed.Lease++
		if err := b.TransitionRestoreClaim(ctx, h, ownerA, renewed); err != nil || patches != 2 {
			t.Fatalf("renew: patches=%d err=%v", patches, err)
		}
		// A stale owner state can neither renew nor publish.
		if err := b.TransitionRestoreClaim(ctx, h, ownerA, published); !errors.Is(err, errVolumeIdentityChanged) || patches != 2 {
			t.Fatalf("stale owner published: patches=%d err=%v", patches, err)
		}
		if err := b.PrepareRestoreCleanup(ctx, h, ownerA); !errors.Is(err, errVolumeIdentityChanged) || patches != 2 {
			t.Fatalf("stale owner claimed cleanup: patches=%d err=%v", patches, err)
		}
		if err := b.TransitionRestoreClaim(ctx, h, renewed, published); err != nil || description != managedDescriptionForHandle(h) || patches != 3 {
			t.Fatalf("publish: description=%q patches=%d err=%v", description, patches, err)
		}
		// A lost publish response is retried safely.
		if err := b.TransitionRestoreClaim(ctx, h, renewed, published); err != nil || patches != 3 {
			t.Fatalf("idempotent publish: patches=%d err=%v", patches, err)
		}
		if err := b.ValidateVolume(ctx, h); err != nil {
			t.Fatal(err)
		}
		if state, err := b.RestoreClaim(ctx, h); err != nil || !state.Published {
			t.Fatalf("published claim read as %v err=%v", state, err)
		}
		// A published restore can never be taken over or claimed for cleanup.
		if err := b.TransitionRestoreClaim(ctx, h, published, ownerB); !errors.Is(err, errVolumeIdentityChanged) || patches != 3 {
			t.Fatalf("published claim taken over: patches=%d err=%v", patches, err)
		}
		if err := b.TransitionRestoreClaim(ctx, h, renewed, ownerB); !errors.Is(err, errVolumeIdentityChanged) || patches != 3 {
			t.Fatalf("published claim taken over through a stale owner state: patches=%d err=%v", patches, err)
		}
		if err := b.PrepareRestoreCleanup(ctx, h, renewed); !errors.Is(err, errVolumeIdentityChanged) || patches != 3 {
			t.Fatalf("published claim taken for cleanup: patches=%d err=%v", patches, err)
		}
	})
	t.Run("cleanup by the owner only", func(t *testing.T) {
		description, patches := restoreClaimDescription(h, ownerB), 0
		b := &qumuloBackend{conn: claimServer(t, h, &description, &patches)}
		if err := b.PrepareRestoreCleanup(ctx, h, ownerA); !errors.Is(err, errVolumeIdentityChanged) || patches != 0 {
			t.Fatalf("non-owner claimed cleanup: err=%v", err)
		}
		if err := b.PrepareRestoreCleanup(ctx, h, ownerB); err != nil || description != volumeDeletionDescription(h) {
			t.Fatalf("cleanup claim: description=%q err=%v", description, err)
		}
		if _, err := b.RestoreClaim(ctx, h); !errors.Is(err, errVolumeNotFound) {
			t.Fatalf("claim under cleanup read as a restore claim: %v", err)
		}
		if err := b.TransitionRestoreClaim(ctx, h, ownerB, published); !errors.Is(err, errVolumeIdentityChanged) {
			t.Fatalf("a claim under cleanup was published: %v", err)
		}
		// Ordinary deletion of a pending (never returned) volume is refused.
		for _, state := range []restoreClaimState{unowned, ownerA} {
			description = restoreClaimDescription(h, state)
			if err := b.PrepareVolumeDeletion(ctx, h); !errors.Is(err, errVolumeIdentityChanged) {
				t.Fatalf("pending restore %s claimed by DeleteVolume: %v", state, err)
			}
		}
	})
	t.Run("malformed owner fields are not a restore claim", func(t *testing.T) {
		for _, tail := range []string{
			"; restore=pending; owner=", "; restore=pending; owner=AAAAAAAAAAAAAAAA; lease=1",
			"; restore=pending; owner=aaaaaaaaaaaaaaaa; lease=01", "; restore=pending; owner=aaaaaaaaaaaaaaaa",
			"; restore=pending; lease=0", "; restore=pending; lease=", "; restore=pending; owner=aaaaaaaaaaaaaaaa; lease=1; x=y",
		} {
			description, patches := managedDescriptionForHandle(h)+tail, 0
			b := &qumuloBackend{conn: claimServer(t, h, &description, &patches)}
			if _, err := b.RestoreClaim(ctx, h); !errors.Is(err, errVolumeNotFound) {
				t.Fatalf("%q parsed as a restore claim: %v", tail, err)
			}
		}
	})
}

func TestRestoreClaimTailRoundTrip(t *testing.T) {
	for _, state := range []restoreClaimState{{Published: true}, {}, {Lease: 4}, {Owner: "0123456789abcdef", Lease: 0}, {Owner: "0123456789abcdef", Lease: 18446744073709551615}} {
		got, ok := parseRestoreClaimTail(state.tail())
		if !ok || got != state {
			t.Fatalf("%v round-tripped as %v ok=%v", state, got, ok)
		}
	}
	base := "Managed by x; volume=v; spec=s; directory=d" + restoreClaimPendingSuffix
	for current, want := range map[string]bool{
		base: true,
		base + "; owner=0123456789abcdef; lease=3":                                    true,
		base + "; lease=4":                                                            true,
		"Managed by x; volume=v; spec=s; directory=d":                                 false,
		"Managed by x; volume=v; spec=OTHER; directory=d" + restoreClaimPendingSuffix: false,
		base + "; owner=0123456789abcdef; lease=3; extra":                             false,
	} {
		if isPendingClaimVariant(current, base) != want {
			t.Fatalf("isPendingClaimVariant(%q)=%v", current, !want)
		}
	}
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

func TestRestoreMetadataRequiresPositiveEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, endpoint, reply string
		want                  error
	}{
		{"missing lock", "info/attributes", `{"id":"17","type":"FS_FILE_TYPE_FILE","size":"1","mode":"0644","owner":"5","group":"6","extended_attributes":{},"num_links":1}`, errRestoreIncomplete},
		{"legal hold", "info/attributes", `{"id":"17","lock":{"legal_hold":true}}`, errRestoreUnsupported},
		{"retention", "info/attributes", `{"id":"17","lock":{"legal_hold":false,"retention_period":"1y"}}`, errRestoreUnsupported},
		{"archival", "info/attributes", `{"id":"17","archival":{"status":"OFFLINE"}}`, errRestoreUnsupported},
		{"hard link", "info/attributes", `{"id":"17","type":"FS_FILE_TYPE_FILE","size":"1","mode":"0644","owner":"5","group":"6","lock":{"legal_hold":false},"extended_attributes":{},"num_links":2}`, errRestoreUnsupported},
		{"SMB flag", "info/attributes", `{"id":"17","type":"FS_FILE_TYPE_FILE","size":"1","mode":"0644","owner":"5","group":"6","lock":{"legal_hold":false},"extended_attributes":{"hidden":true},"num_links":1}`, errRestoreUnsupported},
		{"explicit ACL", "info/acl", `{"generated":false,"acl":{}}`, errRestoreUnsupported},
		{"ACL omitted", "info/acl", `{}`, errRestoreIncomplete},
		{"named stream", "streams/", `[{"id":"1","size":"0"}]`, errRestoreUnsupported},
		{"unknown streams", "streams/", `null`, errRestoreIncomplete},
		{"user metadata", "user-metadata/", `{"entries":[{"type":"GENERIC","key":"x"}]}`, errRestoreUnsupported},
		{"incomplete metadata", "user-metadata/", `{"entries":[],"paging":{"next":"?after=x"}}`, errRestoreIncomplete},
		{"missing metadata", "user-metadata/", `{}`, errRestoreIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := wireConnection(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Query().Get("snapshot") != "9" {
					t.Errorf("metadata was not bound to snapshot: %s", r.URL)
				}
				suffix := strings.TrimPrefix(r.URL.Path, "/v1/files/17/")
				if (suffix == "info/attributes") != (r.URL.Query().Get("retrieve-file-lock") == "true") {
					t.Errorf("unexpected lock query %s", r.URL)
				}
				if suffix == tc.endpoint {
					io.WriteString(w, tc.reply)
					return
				}
				switch suffix {
				case "info/attributes":
					io.WriteString(w, `{"id":"17","type":"FS_FILE_TYPE_FILE","size":"1","mode":"0644","owner":"5","group":"6","lock":{"legal_hold":false},"extended_attributes":{},"num_links":1}`)
				case "info/acl":
					io.WriteString(w, `{"generated":true,"acl":{}}`)
				case "streams/":
					io.WriteString(w, `[]`)
				default:
					t.Errorf("unexpected metadata request %s", suffix)
				}
			})
			if _, err := (&qumuloRestoreFS{conn: conn}).metadata(context.Background(), "17", "9"); !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
		})
	}
}
