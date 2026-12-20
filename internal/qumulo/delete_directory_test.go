package qumulo

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fileIDServer models DELETE /v1/files/{id}: a non-recursive unlink that
// Core refuses for a non-empty directory.
type fileIDServer struct {
	mu       sync.Mutex
	objects  map[string]FileAttributes // id → attributes
	nonEmpty map[string]bool
	requests []string
}

func newFileIDServer(t *testing.T) (*fileIDServer, *Connection) {
	t.Helper()
	fs := &fileIDServer{objects: map[string]FileAttributes{}, nonEmpty: map[string]bool{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		fs.requests = append(fs.requests, r.Method+" "+r.URL.EscapedPath())
		rest := strings.TrimPrefix(r.URL.EscapedPath(), "/v1/files/")
		id, suffix, _ := strings.Cut(rest, "/")
		attrs, ok := fs.objects[id]
		switch {
		case r.Method == http.MethodGet && suffix == "info/attributes":
			if !ok {
				writeTestAPIError(w, http.StatusNotFound, ErrClassFSNoSuchEntry)
				return
			}
			_ = json.NewEncoder(w).Encode(attrs)
		case r.Method == http.MethodDelete && suffix == "":
			if !ok {
				writeTestAPIError(w, http.StatusNotFound, ErrClassFSNoSuchEntry)
				return
			}
			if fs.nonEmpty[id] {
				writeTestAPIError(w, http.StatusConflict, ErrClassFSDirNotEmpty)
				return
			}
			delete(fs.objects, id)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	conn, err := NewConnection(DialConfig{Endpoint: srv.URL, Credentials: Credentials{Token: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	return fs, conn
}

func TestDeleteEmptyDirectoryRemovesByID(t *testing.T) {
	fs, conn := newFileIDServer(t)
	fs.objects["42"] = FileAttributes{ID: "42", Path: "/k8s-buckets/b", Type: fileTypeDirectory}
	if err := conn.DeleteEmptyDirectory(context.Background(), "42"); err != nil {
		t.Fatal(err)
	}
	if _, ok := fs.objects["42"]; ok {
		t.Fatal("empty directory was not removed")
	}
	want := []string{"GET /v1/files/42/info/attributes", "DELETE /v1/files/42"}
	if strings.Join(fs.requests, ",") != strings.Join(want, ",") {
		t.Fatalf("requests = %v, want %v (addressed by ID, never by path)", fs.requests, want)
	}
}

func TestDeleteEmptyDirectoryKeepsNonEmpty(t *testing.T) {
	fs, conn := newFileIDServer(t)
	fs.objects["42"] = FileAttributes{ID: "42", Type: fileTypeDirectory}
	fs.nonEmpty["42"] = true
	err := conn.DeleteEmptyDirectory(context.Background(), "42")
	api, ok := AsAPIError(err)
	if !ok || !api.IsNotEmpty() {
		t.Fatalf("want a not-empty API error, got %v", err)
	}
	if api.IsAlreadyExists() {
		t.Fatal("a not-empty directory must not read as AlreadyExists")
	}
	if _, ok := fs.objects["42"]; !ok {
		t.Fatal("non-empty directory was removed")
	}
}

func TestDeleteEmptyDirectoryRefusesNonDirectoryAndMissing(t *testing.T) {
	fs, conn := newFileIDServer(t)
	fs.objects["7"] = FileAttributes{ID: "7", Type: "FS_FILE_TYPE_FILE"}
	if err := conn.DeleteEmptyDirectory(context.Background(), "7"); err == nil {
		t.Fatal("a regular file must never be unlinked")
	}
	if _, ok := fs.objects["7"]; !ok {
		t.Fatal("regular file was removed")
	}
	err := conn.DeleteEmptyDirectory(context.Background(), "404")
	if api, ok := AsAPIError(err); !ok || !api.IsNotFound() {
		t.Fatalf("missing ID must surface not-found for the caller to treat as done, got %v", err)
	}
	for _, r := range fs.requests {
		if strings.HasPrefix(r, "DELETE") {
			t.Fatalf("unexpected delete: %v", fs.requests)
		}
	}
}

func TestDeleteEmptyDirectoryRejectsPathLikeIDs(t *testing.T) {
	fs, conn := newFileIDServer(t)
	for _, id := range []string{"", " 42", "/k8s-buckets/b", "%2Fk8s-buckets", "a/b", `a\b`, "4\n2"} {
		if err := conn.DeleteEmptyDirectory(context.Background(), id); err == nil {
			t.Fatalf("DeleteEmptyDirectory(%q) must be rejected", id)
		}
	}
	if len(fs.requests) != 0 {
		t.Fatalf("rejected IDs reached the server: %v", fs.requests)
	}
}
