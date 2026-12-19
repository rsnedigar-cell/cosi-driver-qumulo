package qumulo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func wireClient(t *testing.T, handler http.HandlerFunc) *Connection {
	t.Helper()
	s := httptest.NewServer(handler)
	t.Cleanup(s.Close)
	c, err := NewConnection(DialConfig{Endpoint: s.URL, Credentials: Credentials{Token: "token"}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSnapshotWireContract(t *testing.T) {
	c := wireClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method %s", r.Method)
		}
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if string(body["expiration"]) != "null" || string(body["source_file_id"]) != `"42"` {
			t.Errorf("request %#v", body)
		}
		fmt.Fprint(w, `{"id":123,"name":"123:csi-name","timestamp":"2026-01-01T00:00:00Z","source_file_id":"42","policy_id":null,"expiration":null,"in_delete":false}`)
	})
	s, err := c.CreateSnapshot(context.Background(), "42", "csi-name")
	if err != nil {
		t.Fatal(err)
	}
	if s.IDString() != "123" || s.NameSuffix() != "csi-name" || s.PolicyID != nil || s.Expiration != nil {
		t.Fatalf("snapshot %#v", s)
	}
	var bad Snapshot
	if err := json.Unmarshal([]byte(`{"id":"123"}`), &bad); err == nil {
		t.Fatal("accepted string snapshot ID")
	}
	if err := json.Unmarshal([]byte(`{"id":123,"policy_id":"9"}`), &bad); err == nil {
		t.Fatal("accepted string policy ID")
	}
}

func TestSnapshotListDefensivePaging(t *testing.T) {
	for _, stalled := range []bool{false, true} {
		t.Run(fmt.Sprint(stalled), func(t *testing.T) {
			c := wireClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("filter") != "all" {
					t.Errorf("filter %q", r.URL.RawQuery)
				}
				if r.URL.Query().Get("after") == "" {
					fmt.Fprint(w, `{"entries":[{"id":1}],"paging":{"next":"?after=next"}}`)
					return
				}
				if stalled {
					fmt.Fprint(w, `{"entries":[],"paging":{"next":"?after=next"}}`)
				} else {
					fmt.Fprint(w, `{"entries":[{"id":2}]}`)
				}
			})
			snaps, err := c.ListSnapshots(context.Background(), "")
			if stalled {
				if !errors.Is(err, ErrSnapshotList) {
					t.Fatalf("error %v", err)
				}
			} else if err != nil || len(snaps) != 2 {
				t.Fatalf("snapshots %#v: %v", snaps, err)
			}
		})
	}
	c := wireClient(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{}`) })
	if _, err := c.ListSnapshots(context.Background(), ""); !errors.Is(err, ErrSnapshotList) {
		t.Fatalf("missing entries: %v", err)
	}
}

func TestDirectoryPagingAfter(t *testing.T) {
	c := wireClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("limit") != "1000" {
			t.Errorf("missing listing limit: %q", r.URL.RawQuery)
		}
		if r.URL.Query().Get("after") == "" {
			fmt.Fprint(w, `{"id":"1","child_count":2,"files":[{"name":"a"}],"paging":{"after":"next"}}`)
			return
		}
		fmt.Fprint(w, `{"id":"1","child_count":2,"files":[{"name":"b"}]}`)
	})
	listing, err := c.ListDirectory(context.Background(), "/x", "")
	if err != nil || len(listing.Files) != 2 {
		t.Fatalf("listing %#v error %v", listing, err)
	}
}

func TestDirectoryCursorLoopAndCopyIdentity(t *testing.T) {
	t.Run("cursor loop", func(t *testing.T) {
		c := wireClient(t, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"id":"1","child_count":3,"files":[{"name":"a"}],"paging":{"next":"?after=x"}}`)
		})
		if _, err := c.ListDirectory(context.Background(), "/x", ""); !errors.Is(err, ErrIncompleteDirectory) {
			t.Fatalf("error %v", err)
		}
	})
	for _, response := range []string{
		`{"source_path":"/other","source_offset":"1","target_offset":"1","length":"2"}`,
		`{"source_offset":"1","target_offset":"2","length":"2"}`,
		`{"source_offset":"0","target_offset":"0","length":"0"}`,
	} {
		t.Run(response, func(t *testing.T) {
			c := wireClient(t, func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/info/attributes") {
					fmt.Fprint(w, `{"id":"src","size":"3"}`)
					return
				}
				fmt.Fprint(w, response)
			})
			if err := c.CopyFileFromSnapshot(context.Background(), "dst", "/src", "4"); err == nil {
				t.Fatal("accepted invalid continuation")
			}
		})
	}
}

func TestFileReferenceRejectsRelativePaths(t *testing.T) {
	called := false
	c := wireClient(t, func(w http.ResponseWriter, r *http.Request) { called = true; fmt.Fprint(w, `{"id":"file-9"}`) })
	for _, ref := range []string{"dir/file", "../foo", "file%2Fother", `file\other`, " id "} {
		if _, err := c.FileAttributes(context.Background(), ref); err == nil {
			t.Errorf("accepted %q", ref)
		}
	}
	if called {
		t.Fatal("invalid references reached server")
	}
	for _, ref := range []string{"/dir/file", "file-9", "123"} {
		if _, err := c.FileAttributes(context.Background(), ref); err != nil {
			t.Errorf("valid %q: %v", ref, err)
		}
	}
}

func TestSnapshotDeleteDefaultWaitIsBounded(t *testing.T) {
	c := wireClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		fmt.Fprint(w, `{"id":1,"in_delete":true}`)
	})
	started := time.Now()
	err := c.DeleteSnapshot(context.Background(), "1")
	elapsed := time.Since(started)
	if !errors.Is(err, ErrSnapshotDeletionInProgress) || errors.Is(err, context.DeadlineExceeded) || elapsed > 8*time.Second {
		t.Fatalf("delete elapsed %s, error %v", elapsed, err)
	}
}
