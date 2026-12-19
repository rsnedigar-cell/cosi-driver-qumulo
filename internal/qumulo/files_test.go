package qumulo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestEncodeFSPath(t *testing.T) {
	cases := map[string]string{
		"":                    "%2F",
		"/":                   "%2F",
		"/cosi-live-probe":    "%2Fcosi-live-probe",
		"cosi-live-probe":     "%2Fcosi-live-probe",
		"/k8s-buckets/photos": "%2Fk8s-buckets%2Fphotos",
		"k8s-buckets/photos":  "%2Fk8s-buckets%2Fphotos",
	}
	for in, want := range cases {
		if got := encodeFSPath(in); got != want {
			t.Fatalf("encodeFSPath(%q)=%q want %q", in, got, want)
		}
	}
}

func TestGrantDirectoryAccessRetriesETagConflict(t *testing.T) {
	acl := ACL{Control: []string{"PRESENT"}, ACES: []ACE{{Type: "ALLOWED", Flags: []string{}, Trustee: "existing", Rights: []string{"READ"}}}}
	etag := `"1"`
	putCalls := 0
	conn := newProtocolTestConnection(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.Header().Set(headerETag, etag)
			writeProtocolJSON(t, w, http.StatusOK, map[string]any{"generated": false, "acl": acl})
		case http.MethodPut:
			putCalls++
			if putCalls == 1 {
				// Simulate another writer committing between our GET and PUT.
				acl.ACES = append(acl.ACES, ACE{Type: "ALLOWED", Flags: []string{}, Trustee: "concurrent", Rights: []string{"READ"}})
				etag = `"2"`
				writeProtocolJSON(t, w, http.StatusPreconditionFailed, APIError{ErrorClass: ErrClassRESTPrecondition})
				return
			}
			if got := r.Header.Get(headerIfMatch); got != etag {
				t.Errorf("If-Match=%q want %q", got, etag)
			}
			if err := json.NewDecoder(r.Body).Decode(&acl); err != nil {
				t.Errorf("decode ACL: %v", err)
			}
			writeProtocolJSON(t, w, http.StatusOK, nil)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})

	if _, err := conn.GrantDirectoryAccess(context.Background(), "/bucket", "new-user", "rw", false); err != nil {
		t.Fatal(err)
	}
	for _, trustee := range []string{"existing", "concurrent", "new-user"} {
		if !aclHasTrustee(&acl, trustee) {
			t.Fatalf("trustee %q was lost: %#v", trustee, acl.ACES)
		}
	}
}

func TestGrantDirectoryAccessRejectsChmodFallback(t *testing.T) {
	conn := &Connection{}
	if _, err := conn.GrantDirectoryAccess(context.Background(), "/bucket", "user", "rw", true); err == nil {
		t.Fatal("world-writable chmod fallback was accepted")
	}
}

func TestGrantDirectoryAccessReconcilesExactManagedACE(t *testing.T) {
	acl := ACL{Control: []string{"PRESENT"}, ACES: []ACE{
		{Type: "ALLOWED", Flags: []string{}, Trustee: "other", Rights: []string{"READ"}},
		{Type: "DENIED", Flags: []string{}, Trustee: "managed", Rights: append([]string(nil), fsRightsRW...)},
	}}
	conn := newProtocolTestConnection(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.Header().Set(headerETag, `"acl-1"`)
			writeProtocolJSON(t, w, http.StatusOK, map[string]any{"acl": acl})
		case http.MethodPut:
			if got := r.Header.Get(headerIfMatch); got != `"acl-1"` {
				t.Errorf("If-Match=%q", got)
			}
			if err := json.NewDecoder(r.Body).Decode(&acl); err != nil {
				t.Errorf("decode ACL: %v", err)
			}
			writeProtocolJSON(t, w, http.StatusOK, nil)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})

	if _, err := conn.GrantDirectoryAccess(context.Background(), "/bucket", "managed", "ro", false); err != nil {
		t.Fatal(err)
	}
	wantRO := ACE{Type: "ALLOWED", Flags: fsInherit, Trustee: "managed", Rights: fsRightsRO}
	if !aclHasExactTrusteeGrant(&acl, wantRO) || !aclHasTrustee(&acl, "other") {
		t.Fatalf("RO reconciliation produced %#v", acl.ACES)
	}
	if _, err := conn.GrantDirectoryAccess(context.Background(), "/bucket", "managed", "rw", false); err != nil {
		t.Fatal(err)
	}
	wantRW := ACE{Type: "ALLOWED", Flags: fsInherit, Trustee: "managed", Rights: fsRightsRW}
	if !aclHasExactTrusteeGrant(&acl, wantRW) || !aclHasTrustee(&acl, "other") {
		t.Fatalf("RW reconciliation produced %#v", acl.ACES)
	}
}

func TestDecodeACLShapes(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		aces      int
		special   int
		generated bool
		malformed bool
	}{
		{name: "wrapped", raw: `{"generated":false,"acl":{"control":["PRESENT"],"posix_special_permissions":["STICKY_BIT"],"aces":[{"type":"ALLOWED","flags":[],"trustee":"1","rights":["READ"]}]}}`, aces: 1, special: 1},
		{name: "wrapped generated", raw: `{"generated":true,"acl":{"control":["PRESENT"],"aces":[{"type":"ALLOWED","trustee":"1","rights":["READ"]}]}}`, aces: 1, generated: true},
		{name: "flat keeps special bits", raw: `{"control":["PRESENT"],"posix_special_permissions":["SET_UID","SET_GID"],"aces":[]}`, special: 2},
		{name: "flat control only", raw: `{"control":["PRESENT"]}`},
		{name: "unknown shape", raw: `{"entries":[]}`, malformed: true},
		{name: "mixed shapes", raw: `{"acl":{"aces":[]},"aces":[]}`, malformed: true},
		{name: "aces not array", raw: `{"aces":{"trustee":"1"}}`, malformed: true},
		{name: "acl not object", raw: `{"acl":[]}`, malformed: true},
		{name: "ace without trustee", raw: `{"aces":[{"type":"ALLOWED","rights":["READ"]}]}`, malformed: true},
		{name: "not an object", raw: `[]`, malformed: true},
		{name: "generated not bool", raw: `{"generated":"yes","acl":{"aces":[]}}`, malformed: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			acl, err := decodeACL(json.RawMessage(tc.raw))
			if tc.malformed {
				if !errors.Is(err, ErrACLMalformed) {
					t.Fatalf("want ErrACLMalformed, got %v (%+v)", err, acl)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(acl.ACES) != tc.aces || len(acl.PosixSpecialPermissions) != tc.special || acl.Generated != tc.generated {
				t.Fatalf("decoded %+v", acl)
			}
		})
	}
}

// A grant on a flat-shaped (or generated, flag-less) ACL must write back
// every existing entry, the POSIX special bits and trustee_details.
func TestGrantDirectoryAccessPreservesSpecialBitsAndEntries(t *testing.T) {
	for _, shape := range []string{"flat", "wrapped-generated"} {
		t.Run(shape, func(t *testing.T) {
			existing := `{"type":"ALLOWED","trustee":"500","trustee_details":{"id_type":"LOCAL_USER","id_value":"ops"},"rights":["READ"]}`
			var body string
			if shape == "flat" {
				body = `{"control":["PRESENT"],"posix_special_permissions":["STICKY_BIT"],"aces":[` + existing + `]}`
			} else {
				body = `{"generated":true,"acl":{"control":["PRESENT"],"posix_special_permissions":["STICKY_BIT"],"aces":[` + existing + `]}}`
			}
			var put map[string]any
			conn := newProtocolTestConnection(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodGet:
					w.Header().Set(headerETag, `"a1"`)
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(body))
				case http.MethodPut:
					if err := json.NewDecoder(r.Body).Decode(&put); err != nil {
						t.Errorf("decode PUT: %v", err)
					}
					writeProtocolJSON(t, w, http.StatusOK, nil)
				}
			})
			if _, err := conn.GrantDirectoryAccess(context.Background(), "/bucket", "1001", "rw", false); err != nil {
				t.Fatal(err)
			}
			special, _ := put["posix_special_permissions"].([]any)
			if len(special) != 1 || special[0] != "STICKY_BIT" {
				t.Fatalf("special bits lost: %v", put)
			}
			aces, _ := put["aces"].([]any)
			if len(aces) != 2 {
				t.Fatalf("aces=%v", aces)
			}
			first := aces[0].(map[string]any)
			if first["trustee"] != "500" || first["trustee_details"] == nil || first["flags"] == nil {
				t.Fatalf("existing ACE not preserved with explicit flags: %v", first)
			}
		})
	}
}

func TestGrantDirectoryAccessUnknownShapeWritesNothing(t *testing.T) {
	puts := 0
	conn := newProtocolTestConnection(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			puts++
		}
		writeProtocolJSON(t, w, http.StatusOK, map[string]any{"entries": []any{}})
	})
	_, err := conn.GrantDirectoryAccess(context.Background(), "/bucket", "1001", "rw", false)
	if !errors.Is(err, ErrACLMalformed) || puts != 0 {
		t.Fatalf("err=%v puts=%d", err, puts)
	}
	if err := conn.RevokeDirectoryAccess(context.Background(), "/bucket", "1001"); !errors.Is(err, ErrACLMalformed) || puts != 0 {
		t.Fatalf("revoke err=%v puts=%d", err, puts)
	}
}

// Without ACL validators, concurrent grants through different connections
// to the same cluster are serialized per directory so no ACE is lost.
func TestConcurrentDirectoryGrantsAcrossConnections(t *testing.T) {
	var mu sync.Mutex
	acl := ACL{Control: []string{"PRESENT"}, ACES: []ACE{}}
	handler := func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		snapshot := acl
		snapshot.ACES = append([]ACE(nil), acl.ACES...)
		mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			// No ETag: only client-side serialization protects the RMW.
			writeProtocolJSON(t, w, http.StatusOK, map[string]any{"acl": snapshot})
		case http.MethodPut:
			var in ACL
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Errorf("decode: %v", err)
			}
			time.Sleep(2 * time.Millisecond)
			mu.Lock()
			acl = in
			mu.Unlock()
			writeProtocolJSON(t, w, http.StatusOK, nil)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(handler))
	t.Cleanup(server.Close)
	conns := make([]*Connection, 3)
	for i := range conns {
		c, err := NewConnection(DialConfig{Endpoint: server.URL, Credentials: Credentials{Token: fmt.Sprintf("t%d", i)}})
		if err != nil {
			t.Fatal(err)
		}
		conns[i] = c
	}
	const n = 9
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := conns[i%len(conns)].GrantDirectoryAccess(context.Background(), "/bucket/", fmt.Sprint(1000+i), "rw", false); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(acl.ACES) != n {
		t.Fatalf("lost ACEs: %d of %d", len(acl.ACES), n)
	}
}
