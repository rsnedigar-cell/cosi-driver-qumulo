package qumulo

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
)

func TestJournalConnectionFileClientConditionalWrites(t *testing.T) {
	var mu sync.Mutex
	data := map[string][]byte{"file-1": []byte("old")}
	etag := `"v1"`
	var putCalls, renameCalls int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/files/file-1/data":
			if r.Header.Get("Accept") != "application/octet-stream" {
				http.Error(w, "accept", http.StatusNotAcceptable)
				return
			}
			w.Header().Set("ETag", etag)
			_, _ = w.Write(data["file-1"])
		case r.Method == http.MethodPut && r.URL.Path == "/v1/files/file-1/data":
			putCalls++
			if r.Header.Get("Content-Type") != "application/octet-stream" {
				http.Error(w, "content type", http.StatusUnsupportedMediaType)
				return
			}
			if match := r.Header.Get("If-Match"); match != etag {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = w.Write([]byte(`{"error_class":"rest_precondition_failed_error"}`))
				return
			}
			body, _ := io.ReadAll(r.Body)
			data["file-1"] = body
			etag = `"v2"`
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/journal/entries/"):
			renameCalls++
			var in struct {
				Name    string `json:"name"`
				Action  string `json:"action"`
				OldPath string `json:"old_path"`
				Clobber *bool  `json:"clobber"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			if in.Action != "RENAME" || in.Name != "rec.json" || in.OldPath != "/journal/.tmp-rec" || in.Clobber == nil || *in.Clobber {
				http.Error(w, "bad rename", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error_class":"fs_entry_exists_error"}`))
			return
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	newConn := func(verified bool) *Connection {
		conn, err := NewConnection(DialConfig{
			Endpoint:              server.URL,
			Credentials:           Credentials{Token: "test-token"},
			TLS:                   TLSConfig{InsecureSkipVerify: true},
			PolicyIfMatchVerified: verified,
		})
		if err != nil {
			t.Fatalf("NewConnection: %v", err)
		}
		return conn
	}
	ctx := context.Background()

	// Unqualified clients must refuse conditional writes without calling Core.
	unverified := newConn(false)
	if err := unverified.WriteFileIfMatch(ctx, "file-1", etag, []byte("new")); !errors.Is(err, ErrConditionalWriteUnavailable) {
		t.Fatalf("unverified WriteFileIfMatch error = %v, want ErrConditionalWriteUnavailable", err)
	}
	if putCalls != 0 {
		t.Fatalf("unverified write reached backend: calls=%d", putCalls)
	}

	conn := newConn(true)
	id, gotETag, got, err := conn.ReadFile(ctx, "file-1")
	if err != nil || id != "file-1" || gotETag != `"v1"` || string(got) != "old" {
		t.Fatalf("ReadFile = id=%q etag=%q data=%q err=%v", id, gotETag, got, err)
	}
	if err := conn.WriteFileIfMatch(ctx, id, gotETag, []byte("new")); err != nil {
		t.Fatalf("WriteFileIfMatch: %v", err)
	}
	if err := conn.WriteFileIfMatch(ctx, id, gotETag, []byte("stale")); err == nil {
		t.Fatal("stale WriteFileIfMatch succeeded")
	} else if api, ok := AsAPIError(err); !ok || !api.IsPreconditionFailed() {
		t.Fatalf("stale WriteFileIfMatch error = %v, want precondition failed", err)
	}
	if putCalls != 2 {
		t.Fatalf("put calls = %d, want 2", putCalls)
	}

	err = conn.RenameNoClobber(ctx, "/journal/.tmp-rec", "/journal/rec.json")
	if err == nil {
		t.Fatal("RenameNoClobber succeeded on conflicting target")
	} else if api, ok := AsAPIError(err); !ok || !api.IsAlreadyExists() {
		t.Fatalf("RenameNoClobber error = %v, want already exists", err)
	}
	if renameCalls != 1 {
		t.Fatalf("rename calls = %d, want 1", renameCalls)
	}
	if err := conn.RenameNoClobber(ctx, "relative", "/journal/rec.json"); err == nil {
		t.Fatal("RenameNoClobber accepted non-canonical path")
	}
}
