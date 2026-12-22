package qumulo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	driverSIDA = "cosi-cosi-0123456789abcdef0123456789abcdef"
	driverSIDB = "cosi-cosi-fedcba9876543210fedcba9876543210"
)

// policyServer models GET/PUT /v1/s3/buckets/{name}/policy with selectable
// envelope and validator behavior.
type policyServer struct {
	mu         sync.Mutex
	doc        []byte // stored bare document; nil = no policy
	etag       int
	validators string // "enforced", "ignored", "none", "weak", "rejected"
	envelope   string // "", "object", "string"
	conflictN  int
	puts       int
	ifMatch    []string
	putBodies  [][]byte
	// onPut runs after a successful PUT (to simulate concurrent writers).
	onPut func(ps *policyServer)
}

func (ps *policyServer) etagHeader() string {
	switch ps.validators {
	case "none":
		return ""
	case "weak":
		return fmt.Sprintf(`W/"%d"`, ps.etag)
	default:
		return fmt.Sprintf(`"%d"`, ps.etag)
	}
}

func (ps *policyServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ps.mu.Lock()
		defer ps.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			if ps.doc == nil {
				writeProtocolJSON(t, w, http.StatusNotFound, APIError{ErrorClass: ErrClassRESTNotFound})
				return
			}
			if h := ps.etagHeader(); h != "" {
				w.Header().Set(headerETag, h)
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			switch ps.envelope {
			case "object":
				_, _ = fmt.Fprintf(w, `{"policy":%s,"etag":%q}`, ps.doc, ps.etagHeader())
			case "string":
				b, _ := json.Marshal(string(ps.doc))
				_, _ = fmt.Fprintf(w, `{"policy":%s}`, b)
			default:
				_, _ = w.Write(ps.doc)
			}
		case http.MethodPut:
			im := r.Header.Get(headerIfMatch)
			ps.ifMatch = append(ps.ifMatch, im)
			if ps.conflictN > 0 {
				ps.conflictN--
				writeProtocolJSON(t, w, http.StatusPreconditionFailed, APIError{ErrorClass: ErrClassRESTPrecondition})
				return
			}
			switch ps.validators {
			case "enforced", "weak", "none":
				if im != "" && im != ps.etagHeader() {
					writeProtocolJSON(t, w, http.StatusPreconditionFailed, APIError{ErrorClass: ErrClassRESTPrecondition})
					return
				}
			case "rejected":
				if im != "" {
					writeProtocolJSON(t, w, http.StatusBadRequest, APIError{ErrorClass: ErrClassRESTInvalidRequest, Description: "If-Match is not supported"})
					return
				}
			}
			body, _ := io.ReadAll(r.Body)
			ps.doc = body
			ps.puts++
			ps.putBodies = append(ps.putBodies, body)
			if ps.validators != "ignored" {
				ps.etag++
			}
			if ps.onPut != nil {
				ps.onPut(ps)
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}
}

func newPolicyTestConnection(t *testing.T, ps *policyServer, allowUnconditional bool) *Connection {
	t.Helper()
	server := httptest.NewServer(ps.handler(t))
	t.Cleanup(server.Close)
	return dialPolicyTestConnection(t, server.URL, allowUnconditional)
}

func dialPolicyTestConnection(t *testing.T, url string, allowUnconditional bool) *Connection {
	t.Helper()
	conn, err := NewConnection(DialConfig{
		PolicyIfMatchVerified:          true, // This fixture enforces stale If-Match conflicts.
		Endpoint:                       url,
		Credentials:                    Credentials{Token: "test-token"},
		AllowUnconditionalPolicyWrites: allowUnconditional,
	})
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func grantStatement(sid, authID string) PolicyStatement {
	return PolicyStatement{Sid: sid, Effect: "Allow", Principal: QumuloPrincipal(authID), Action: []string{"s3:GetObject"}}
}

func upsertSID(sid, authID string) func(*Policy) error {
	return func(p *Policy) error {
		for _, st := range p.Statement {
			if st.Sid == sid {
				return ErrPolicyUnchanged
			}
		}
		p.Statement = append(p.Statement, grantStatement(sid, authID))
		return nil
	}
}

func removeSID(sid string) func(*Policy) error {
	return func(p *Policy) error {
		out := p.Statement[:0]
		for _, st := range p.Statement {
			if st.Sid != sid {
				out = append(out, st)
			}
		}
		p.Statement = out
		return nil
	}
}

func decodeStored(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("stored policy is not JSON: %v: %s", err, raw)
	}
	return m
}

const operatorDoc = `{
  "Version": "2012-10-17",
  "Id": "operator-policy",
  "Comment": {"owner": "storage-team"},
  "Statement": [
    {"Sid": "audit", "Effect": "Allow", "Principal": {"Qumulo": ["auth_id:500"]},
     "Action": "s3:GetObject", "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
     "NotResource": ["x"], "Resource": "arn:aws:s3:::bkt/*"},
    {"Sid": "deny-delete", "Effect": "Deny", "NotPrincipal": {"Qumulo": ["auth_id:1"]}, "Action": ["s3:DeleteObject"]}
  ]
}`

func TestDecodePolicyResponseShapes(t *testing.T) {
	bare := `{"Version":"2012-10-17","Statement":[{"Sid":"s","Effect":"Allow","Action":"s3:GetObject"}]}`
	stringWrapped, _ := json.Marshal(bare)
	tests := []struct {
		name      string
		raw       string
		header    string
		present   bool
		stmts     int
		etag      string
		malformed bool
	}{
		{name: "bare", raw: bare, header: `"7"`, present: true, stmts: 1, etag: `"7"`},
		{name: "bare with only Id", raw: `{"Id":"x"}`, present: true},
		{name: "wrapped object", raw: `{"policy":` + bare + `,"etag":"9"}`, present: true, stmts: 1, etag: "9"},
		{name: "wrapped prefers header etag", raw: `{"policy":` + bare + `,"etag":"9"}`, header: `"h"`, present: true, stmts: 1, etag: `"h"`},
		{name: "wrapped string", raw: `{"policy":` + string(stringWrapped) + `}`, present: true, stmts: 1},
		{name: "wrapped null", raw: `{"policy":null,"etag":"1"}`, etag: "1"},
		{name: "empty body", raw: ``},
		{name: "null body", raw: `null`},
		{name: "empty object", raw: `{}`, present: true},
		{name: "mixed envelope", raw: `{"policy":` + bare + `,"Statement":[]}`, malformed: true},
		{name: "unknown envelope member", raw: `{"policy":` + bare + `,"extra":1}`, malformed: true},
		{name: "etag without policy", raw: `{"etag":"1"}`, malformed: true},
		{name: "unknown top level", raw: `{"statement":[]}`, malformed: true},
		{name: "array", raw: `[]`, malformed: true},
		{name: "statement not array", raw: `{"Statement":{"Sid":"x"}}`, malformed: true},
		{name: "statement entry not object", raw: `{"Statement":["x"]}`, malformed: true},
		{name: "version not string", raw: `{"Version":1,"Statement":[]}`, malformed: true},
		{name: "nested envelope", raw: `{"policy":{"policy":` + bare + `}}`, malformed: true},
		{name: "invalid json", raw: `{"Statement":`, malformed: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := decodePolicyResponse([]byte(tc.raw), tc.header)
			if tc.malformed {
				if !errors.Is(err, ErrPolicyMalformed) {
					t.Fatalf("want ErrPolicyMalformed, got %v (%+v)", err, doc)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if doc.Present != tc.present || len(doc.Policy.Statement) != tc.stmts || doc.ETag != tc.etag {
				t.Fatalf("present=%v stmts=%d etag=%q", doc.Present, len(doc.Policy.Statement), doc.ETag)
			}
		})
	}
}

// Every element the driver does not model (Id, unknown top-level members,
// Condition, NotPrincipal, NotResource, string-valued Action/Resource)
// survives a decode/encode round trip byte-for-byte in meaning.
func TestPolicyRoundTripPreservesUnmodeledContent(t *testing.T) {
	var p Policy
	if err := json.Unmarshal([]byte(operatorDoc), &p); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var want, got any
	_ = json.Unmarshal([]byte(operatorDoc), &want)
	_ = json.Unmarshal(out, &got)
	wb, _ := json.Marshal(want)
	gb, _ := json.Marshal(got)
	if !bytes.Equal(wb, gb) {
		t.Fatalf("round trip changed the document:\nwant %s\ngot  %s", wb, gb)
	}
	if p.ID() != "operator-policy" || !p.HasID() {
		t.Fatalf("Id not exposed: %q", p.ID())
	}
	clone := p.Clone()
	clone.SetID("other")
	if p.ID() != "operator-policy" {
		t.Fatal("Clone shares Extra with the original")
	}
	clone.SetID("")
	if clone.HasID() {
		t.Fatal("SetID(\"\") must remove the Id")
	}
}

func TestMutateBucketPolicyEnvelopes(t *testing.T) {
	for _, envelope := range []string{"", "object", "string"} {
		t.Run("envelope="+envelope, func(t *testing.T) {
			ps := &policyServer{doc: []byte(operatorDoc), etag: 3, validators: "enforced", envelope: envelope}
			conn := newPolicyTestConnection(t, ps, false)
			if err := conn.MutateBucketPolicy(context.Background(), "bkt", upsertSID(driverSIDA, "1001")); err != nil {
				t.Fatal(err)
			}
			if ps.puts != 1 || ps.ifMatch[0] != `"3"` {
				t.Fatalf("puts=%d ifMatch=%v", ps.puts, ps.ifMatch)
			}
			stored := decodeStored(t, ps.doc)
			if stored["Id"] != "operator-policy" || stored["Comment"] == nil {
				t.Fatalf("top-level operator content lost: %s", ps.doc)
			}
			stmts := stored["Statement"].([]any)
			if len(stmts) != 3 {
				t.Fatalf("statements=%d: %s", len(stmts), ps.doc)
			}
			audit := stmts[0].(map[string]any)
			if audit["Condition"] == nil || audit["NotResource"] == nil || audit["Resource"] != "arn:aws:s3:::bkt/*" || audit["Action"] != "s3:GetObject" {
				t.Fatalf("operator statement altered: %v", audit)
			}
			if stmts[1].(map[string]any)["NotPrincipal"] == nil {
				t.Fatalf("NotPrincipal lost: %v", stmts[1])
			}
		})
	}
}

func TestMutateBucketPolicyMalformedFailsClosed(t *testing.T) {
	for _, doc := range []string{`{"statement":[]}`, `{"Statement":[{"Effect":"Deny","Effect":"Allow"}]}`, `{"Id":"one","Id":"two","Statement":[]}`, `{"Statement":"x"}`, `[1]`, `{"policy":{},"Version":"x"}`} {
		ps := &policyServer{doc: []byte(doc), etag: 1, validators: "enforced"}
		conn := newPolicyTestConnection(t, ps, true)
		err := conn.MutateBucketPolicy(context.Background(), "bkt", upsertSID(driverSIDA, "1"))
		if !errors.Is(err, ErrPolicyMalformed) {
			t.Fatalf("doc %s: want ErrPolicyMalformed, got %v", doc, err)
		}
		if ps.puts != 0 {
			t.Fatalf("doc %s: malformed policy was overwritten", doc)
		}
	}
}

func TestMutateBucketPolicySuppressesNoOps(t *testing.T) {
	ps := &policyServer{doc: []byte(operatorDoc), etag: 1, validators: "enforced"}
	conn := newPolicyTestConnection(t, ps, false)
	ctx := context.Background()
	// Revoke of a statement that is not there: no PUT.
	if err := conn.MutateBucketPolicy(ctx, "bkt", removeSID(driverSIDA)); err != nil {
		t.Fatal(err)
	}
	// Mutation returning ErrPolicyUnchanged: no PUT.
	if err := conn.MutateBucketPolicy(ctx, "bkt", func(*Policy) error { return ErrPolicyUnchanged }); err != nil {
		t.Fatal(err)
	}
	if ps.puts != 0 {
		t.Fatalf("no-op mutations issued %d PUTs", ps.puts)
	}
	if err := conn.MutateBucketPolicy(ctx, "bkt", upsertSID(driverSIDA, "1")); err != nil {
		t.Fatal(err)
	}
	if err := conn.MutateBucketPolicy(ctx, "bkt", upsertSID(driverSIDA, "1")); err != nil {
		t.Fatal(err)
	}
	if ps.puts != 1 {
		t.Fatalf("repeated grant issued %d PUTs, want 1", ps.puts)
	}
}

func TestMutateBucketPolicyETagMatrix(t *testing.T) {
	ctx := context.Background()
	t.Run("missing etag refuses blind overwrite", func(t *testing.T) {
		ps := &policyServer{doc: []byte(`{"Statement":[]}`), validators: "none"}
		conn := newPolicyTestConnection(t, ps, false)
		err := conn.MutateBucketPolicy(ctx, "bkt", upsertSID(driverSIDA, "1"))
		if !errors.Is(err, ErrConditionalWriteUnavailable) || ps.puts != 0 {
			t.Fatalf("err=%v puts=%d", err, ps.puts)
		}
	})
	t.Run("weak etag refuses blind overwrite", func(t *testing.T) {
		ps := &policyServer{doc: []byte(`{"Statement":[]}`), validators: "weak"}
		conn := newPolicyTestConnection(t, ps, false)
		if err := conn.MutateBucketPolicy(ctx, "bkt", upsertSID(driverSIDA, "1")); !errors.Is(err, ErrConditionalWriteUnavailable) {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("absent policy without etag refuses", func(t *testing.T) {
		ps := &policyServer{validators: "enforced"}
		conn := newPolicyTestConnection(t, ps, false)
		if err := conn.MutateBucketPolicy(ctx, "bkt", upsertSID(driverSIDA, "1")); !errors.Is(err, ErrConditionalWriteUnavailable) {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("explicit opt-in allows unconditional write", func(t *testing.T) {
		ps := &policyServer{doc: []byte(`{"Statement":[]}`), validators: "none"}
		conn := newPolicyTestConnection(t, ps, true)
		if err := conn.MutateBucketPolicy(ctx, "bkt", upsertSID(driverSIDA, "1")); err != nil {
			t.Fatal(err)
		}
		if ps.puts != 1 || ps.ifMatch[0] != "" {
			t.Fatalf("puts=%d ifMatch=%v", ps.puts, ps.ifMatch)
		}
	})
	t.Run("rejected If-Match surfaces the error", func(t *testing.T) {
		ps := &policyServer{doc: []byte(`{"Statement":[]}`), etag: 1, validators: "rejected"}
		conn := newPolicyTestConnection(t, ps, false)
		err := conn.MutateBucketPolicy(ctx, "bkt", upsertSID(driverSIDA, "1"))
		api, ok := AsAPIError(err)
		if !ok || api.StatusCode != http.StatusBadRequest || ps.puts != 0 {
			t.Fatalf("err=%v puts=%d", err, ps.puts)
		}
	})
	t.Run("ignored validators are detected and later writes refused", func(t *testing.T) {
		ps := &policyServer{doc: []byte(`{"Statement":[]}`), etag: 1, validators: "ignored"}
		conn := newPolicyTestConnection(t, ps, false)
		if err := conn.MutateBucketPolicy(ctx, "bkt", upsertSID(driverSIDA, "1")); !errors.Is(err, ErrConditionalWriteUnavailable) {
			t.Fatalf("first unverified write reported success: %v", err)
		}
		if !conn.policyValidatorsKnownIneffective() {
			t.Fatal("unchanged ETag after a successful write was not detected")
		}
		if err := conn.MutateBucketPolicy(ctx, "bkt", upsertSID(driverSIDB, "2")); !errors.Is(err, ErrConditionalWriteUnavailable) {
			t.Fatalf("write after ineffective validators: %v", err)
		}
		opted := newPolicyTestConnection(t, &policyServer{doc: []byte(`{"Statement":[]}`), etag: 1, validators: "ignored"}, true)
		for _, sid := range []string{driverSIDA, driverSIDB} {
			if err := opted.MutateBucketPolicy(ctx, "bkt", upsertSID(sid, "1")); err != nil {
				t.Fatalf("opt-in must allow writes despite ineffective validators: %v", err)
			}
		}
	})
	t.Run("enforced 412 retries from a fresh read", func(t *testing.T) {
		ps := &policyServer{doc: []byte(`{"Statement":[]}`), etag: 1, validators: "enforced", conflictN: 2}
		conn := newPolicyTestConnection(t, ps, false)
		if err := conn.MutateBucketPolicy(ctx, "bkt", upsertSID(driverSIDA, "1")); err != nil {
			t.Fatal(err)
		}
		if len(ps.ifMatch) != 3 || ps.puts != 1 {
			t.Fatalf("ifMatch=%v puts=%d", ps.ifMatch, ps.puts)
		}
	})
	t.Run("server etag format is sent verbatim", func(t *testing.T) {
		ps := &policyServer{doc: []byte(`{"Statement":[]}`), etag: 41, validators: "enforced"}
		conn := newPolicyTestConnection(t, ps, false)
		if err := conn.MutateBucketPolicy(ctx, "bkt", upsertSID(driverSIDA, "1")); err != nil {
			t.Fatal(err)
		}
		if ps.ifMatch[0] != `"41"` {
			t.Fatalf("If-Match=%q, want the quoted server value", ps.ifMatch[0])
		}
	})
	t.Run("exhausted conflicts are typed", func(t *testing.T) {
		ps := &policyServer{doc: []byte(`{"Statement":[]}`), etag: 1, validators: "enforced", conflictN: 100}
		conn := newPolicyTestConnection(t, ps, false)
		if err := conn.MutateBucketPolicy(ctx, "bkt", upsertSID(driverSIDA, "1")); !errors.Is(err, ErrConcurrentModification) {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("write overwritten before read-back is retried", func(t *testing.T) {
		ps := &policyServer{doc: []byte(`{"Statement":[]}`), etag: 1, validators: "enforced"}
		clobbered := false
		ps.onPut = func(ps *policyServer) {
			if !clobbered {
				clobbered = true
				ps.doc = []byte(`{"Statement":[]}`)
				ps.etag++
			}
		}
		conn := newPolicyTestConnection(t, ps, false)
		if err := conn.MutateBucketPolicy(ctx, "bkt", upsertSID(driverSIDA, "1")); err != nil {
			t.Fatal(err)
		}
		if ps.puts != 2 || !strings.Contains(string(ps.doc), driverSIDA) {
			t.Fatalf("puts=%d doc=%s", ps.puts, ps.doc)
		}
	})
	t.Run("PutBucketPolicy refuses an unusable etag", func(t *testing.T) {
		conn := newPolicyTestConnection(t, &policyServer{validators: "enforced"}, false)
		if err := conn.PutBucketPolicy(ctx, "bkt", EmptyPolicy(), ""); !errors.Is(err, ErrConditionalWriteUnavailable) {
			t.Fatalf("err=%v", err)
		}
	})
}

// Concurrent first grants and mixed grants/revokes through separate
// connections to the same cluster are serialized: nothing is lost.
func TestMutateBucketPolicyConcurrentConnections(t *testing.T) {
	ps := &policyServer{etag: 1, validators: "enforced", doc: []byte(`{"Version":"2012-10-17","Statement":[]}`)}
	server := httptest.NewServer(ps.handler(t))
	t.Cleanup(server.Close)
	conns := []*Connection{
		dialPolicyTestConnection(t, server.URL, false),
		dialPolicyTestConnection(t, server.URL, false),
		dialPolicyTestConnection(t, server.URL, false),
	}
	const n = 12
	sid := func(i int) string { return fmt.Sprintf("cosi-cosi-%032x", i) }
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = conns[i%len(conns)].MutateBucketPolicy(context.Background(), "bkt", upsertSID(sid(i), strconv.Itoa(i)))
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("grant %d: %v", i, err)
		}
	}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				errs[i] = conns[(i+1)%len(conns)].MutateBucketPolicy(context.Background(), "bkt", removeSID(sid(i)))
			} else {
				errs[i] = conns[(i+1)%len(conns)].MutateBucketPolicy(context.Background(), "bkt", upsertSID(sid(n+i), "x"))
			}
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("mixed op %d: %v", i, err)
		}
	}
	var p Policy
	if err := json.Unmarshal(ps.doc, &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Statement) != n {
		t.Fatalf("statements=%d want %d: %s", len(p.Statement), n, ps.doc)
	}
	for i := 0; i < n; i++ {
		has := strings.Contains(string(ps.doc), sid(i))
		if (i%2 == 0) == has {
			t.Fatalf("statement %d presence=%v after mixed ops", i, has)
		}
	}
}

// A SID alone cannot authorize removal of a Resource restriction.
func TestPutBucketPolicyResourceSpecifiedPreservesAllRestrictions(t *testing.T) {
	var bodies [][]byte
	conn := newProtocolTestConnection(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, body)
		if strings.Contains(string(body), `"Resource"`) {
			writeProtocolJSON(t, w, http.StatusBadRequest, APIError{ErrorClass: ErrClassRESTInvalidRequest, Description: "ResourceSpecified"})
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	conn.policyIfMatchVerified = true
	driverOnly := &Policy{Version: "2012-10-17", Statement: []PolicyStatement{
		{Sid: driverSIDA, Effect: "Allow", Principal: QumuloPrincipal("1"), Action: []string{"s3:GetObject"}, Resource: "arn:aws:s3:::bkt/*"},
		{Sid: "operator", Effect: "Allow", Principal: QumuloPrincipal("2"), Action: []string{"s3:GetObject"}},
	}}
	if err := conn.PutBucketPolicy(context.Background(), "bkt", driverOnly, `"1"`); !errors.Is(err, ErrPolicyMalformed) {
		t.Fatal(err)
	}
	if len(bodies) != 1 || !strings.Contains(string(bodies[0]), "Resource") || !strings.Contains(string(bodies[0]), `"operator"`) || driverOnly.Statement[0].Resource == nil {
		t.Fatalf("bodies=%s", bytes.Join(bodies, []byte("\n")))
	}
	bodies = nil
	operator := &Policy{Version: "2012-10-17", Statement: []PolicyStatement{
		{Sid: "operator", Effect: "Allow", Principal: QumuloPrincipal("2"), Action: []string{"s3:GetObject"}, Resource: "arn:aws:s3:::bkt/*"},
	}}
	if err := conn.PutBucketPolicy(context.Background(), "bkt", operator, `"1"`); !errors.Is(err, ErrPolicyMalformed) {
		t.Fatalf("err=%v", err)
	}
	if len(bodies) != 1 {
		t.Fatalf("operator Resource was rewritten: %d PUTs", len(bodies))
	}
}

func TestIsDriverPolicySID(t *testing.T) {
	for sid, want := range map[string]bool{
		driverSIDA:                 true,
		"cosi-cosi-0123456789ab":   true,
		"cosi-cosi-0123456789abz0": false,
		"cosi-someone":             false,
		"operator":                 false,
		"cosi-cosi-":               false,
	} {
		if got := IsDriverPolicySID(sid); got != want {
			t.Fatalf("IsDriverPolicySID(%q)=%v", sid, got)
		}
	}
}

func TestMutateBucketPolicyVerifiesCompleteProposal(t *testing.T) {
	for _, change := range []string{"drop-unrelated-deny", "condition", "effect", "sid", "metadata", "ownership", "envelope"} {
		t.Run(change, func(t *testing.T) {
			ps := &policyServer{doc: []byte(operatorDoc), etag: 1, validators: "enforced", envelope: "object"}
			ps.onPut = func(ps *policyServer) {
				doc := decodeStored(t, ps.doc)
				statements := doc["Statement"].([]any)
				audit := statements[0].(map[string]any)
				switch change {
				case "drop-unrelated-deny":
					doc["Statement"] = append(statements[:1], statements[2:]...)
				case "condition":
					delete(audit, "Condition")
				case "effect":
					statements[1].(map[string]any)["Effect"] = "Allow"
				case "sid":
					audit["Sid"] = "other"
				case "metadata":
					delete(doc, "Comment")
				case "ownership":
					delete(doc, "Id")
				case "envelope":
					ps.envelope = ""
				}
				ps.doc, _ = json.Marshal(doc)
			}
			conn := newPolicyTestConnection(t, ps, false)
			err := conn.MutateBucketPolicy(context.Background(), "bkt", upsertSID(driverSIDA, "1"))
			if !errors.Is(err, ErrPolicyMalformed) || ps.puts != 1 || !strings.Contains(string(ps.doc), driverSIDA) {
				t.Fatalf("lossy read-back accepted or retried: err=%v puts=%d", err, ps.puts)
			}
		})
	}
}

func TestMutateBucketPolicyUnverifiedChangingETagFailsBeforeWrite(t *testing.T) {
	ps := &policyServer{doc: []byte(operatorDoc), etag: 1, validators: "ignored"}
	ps.onPut = func(ps *policyServer) { ps.etag++ }
	conn := newPolicyTestConnection(t, ps, false)
	conn.policyIfMatchVerified = false
	err := conn.MutateBucketPolicy(context.Background(), "bkt", upsertSID(driverSIDA, "1"))
	if !errors.Is(err, ErrConditionalWriteUnavailable) || ps.puts != 0 {
		t.Fatalf("unqualified conditional write: %v, puts=%d", err, ps.puts)
	}
}
