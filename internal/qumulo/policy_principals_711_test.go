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

// core711 models Core 7.11.0 bucket policies: principals written as
// auth_id:<id> are returned as local:<name>, no ETag is returned, and
// explain-access reports per statement whether it applies to an identity.
// Statements keep the identity they were written for, so a statement of a
// removed identity still reads local:<name> after the name is recreated.
type core711 struct {
	mu           sync.Mutex
	users        map[string]string // live user id -> name
	groups       map[string]string // group id -> name
	names        map[string]string // any id (including removed) -> name
	stmts        []map[string]any
	owners       [][]string // identity ids per statement principal value
	puts         int
	explain      bool // serve explain-access
	dropDeny     bool // simulate drift: drop Deny statements on PUT
	swap         bool // simulate drift: store a different principal
	alterActions bool // simulate drift: widen actions
}

func (s *core711) onPutSwapPrincipal() { s.swap = true }

func (s *core711) display(id string) string {
	if n, ok := s.users[id]; ok {
		return "local:" + n
	}
	if n, ok := s.groups[id]; ok {
		return "local:" + n
	}
	if n, ok := s.names[id]; ok {
		for _, live := range s.users {
			if live == n {
				return "local:" + n
			}
		}
	}
	return "sid:S-1-5-21-" + id
}

func principalList(v any) []string {
	switch p := v.(type) {
	case string:
		return []string{p}
	case []any:
		var out []string
		for _, x := range p {
			out = append(out, x.(string))
		}
		return out
	}
	return nil
}

func (s *core711) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == "/v1/users/":
		var out []map[string]string
		for id, n := range s.users {
			out = append(out, map[string]string{"id": id, "name": n})
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.URL.Path == "/v1/groups/":
		var out []map[string]string
		for id, n := range s.groups {
			out = append(out, map[string]string{"id": id, "name": n})
		}
		_ = json.NewEncoder(w).Encode(out)
	case strings.HasSuffix(r.URL.Path, "/policy/explain-access"):
		if !s.explain {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var in struct {
			Identity struct {
				AuthID string `json:"auth_id"`
			} `json:"identity"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		access := make([]any, len(s.stmts))
		for i := range s.stmts {
			for _, o := range s.owners[i] {
				if o == in.Identity.AuthID {
					access[i] = map[string]any{"allow": s.stmts[i]["Effect"] == "Allow"}
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"statement_access": access})
	case strings.HasSuffix(r.URL.Path, "/policy") && r.Method == http.MethodGet:
		out := make([]map[string]any, 0, len(s.stmts))
		for i, st := range s.stmts {
			cp := map[string]any{}
			for k, v := range st {
				cp[k] = v
			}
			vals := make([]string, 0, len(s.owners[i]))
			for _, o := range s.owners[i] {
				vals = append(vals, s.display(o))
			}
			cp["Principal"] = map[string]any{"Qumulo": vals}
			out = append(out, cp)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Version": "2012-10-17", "Statement": out})
	case strings.HasSuffix(r.URL.Path, "/policy") && r.Method == http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		var doc struct {
			Statement []map[string]any `json:"Statement"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.puts++
		s.stmts, s.owners = nil, nil
		for _, st := range doc.Statement {
			if s.dropDeny && st["Effect"] == "Deny" {
				continue
			}
			var vals []string
			if pr, ok := st["Principal"].(map[string]any); ok {
				vals = principalList(pr["Qumulo"])
			}
			var owners []string
			for _, v := range vals {
				switch {
				case strings.HasPrefix(v, "auth_id:"):
					owners = append(owners, strings.TrimPrefix(v, "auth_id:"))
				case strings.HasPrefix(v, "local:"):
					// A name binds to a removed identity when one exists.
					n := strings.TrimPrefix(v, "local:")
					bound := ""
					for id, nm := range s.names {
						if nm == n {
							if _, live := s.users[id]; !live {
								bound = id
							}
						}
					}
					if bound == "" {
						for id, nm := range s.users {
							if nm == n {
								bound = id
							}
						}
					}
					owners = append(owners, bound)
				}
			}
			if s.swap && len(owners) > 0 {
				owners[0] = "1002"
			}
			if s.alterActions {
				st["Action"] = []any{"s3:*"}
			}
			delete(st, "Principal")
			s.stmts = append(s.stmts, st)
			s.owners = append(s.owners, owners)
		}
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newCore711(t *testing.T) (*core711, *Connection) {
	t.Helper()
	s := &core711{
		users:   map[string]string{"500": "admin", "1001": "cosi-aaaa0000aaaa"},
		groups:  map[string]string{"513": "Users"},
		names:   map[string]string{},
		explain: true,
	}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	conn, err := NewConnection(DialConfig{
		Endpoint:                       srv.URL,
		Credentials:                    Credentials{Token: "test-token"},
		AllowUnconditionalPolicyWrites: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, conn
}

func grant711(sid, principal string, actions ...string) PolicyStatement {
	p, _ := json.Marshal(map[string][]string{"Qumulo": {principal}})
	acts := make([]any, len(actions))
	for i, a := range actions {
		acts[i] = a
	}
	return PolicyStatement{Sid: sid, Effect: "Allow", Principal: p, Action: acts}
}

func appendStmt(st PolicyStatement) func(*Policy) error {
	return func(p *Policy) error {
		p.Statement = append(p.Statement, st)
		return nil
	}
}

func TestCore711ReadbackAcceptsLocalNameForProposedAuthID(t *testing.T) {
	s, conn := newCore711(t)
	ctx := context.Background()
	if err := conn.MutateBucketPolicy(ctx, "b", appendStmt(grant711("admin", "auth_id:500", "s3:*"))); err != nil {
		t.Fatalf("admin grant: %v", err)
	}
	if err := conn.MutateBucketPolicy(ctx, "b", appendStmt(grant711("cosi-cosi-aaaa0000aaaa", "auth_id:1001", "s3:GetObject"))); err != nil {
		t.Fatalf("user grant beside existing statement: %v", err)
	}
	if err := conn.MutateBucketPolicy(ctx, "b", appendStmt(grant711("grp", "auth_id:513", "s3:GetObject"))); err != nil {
		t.Fatalf("group grant: %v", err)
	}
	if len(s.stmts) != 3 {
		t.Fatalf("statements=%d", len(s.stmts))
	}
	// Replay: reading back local:<name> resolves to the live identity, so
	// the stored grant is recognized and no write is needed.
	pol, _, err := conn.GetBucketPolicy(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pol.Statement[1].Principal), "local:cosi-aaaa0000aaaa") {
		t.Fatalf("GetBucketPolicy must return the stored document verbatim: %s", pol.Statement[1].Principal)
	}
	puts := s.puts
	err = conn.MutateBucketPolicy(ctx, "b", func(p *Policy) error {
		if got := string(p.Statement[1].Principal); !strings.Contains(got, "auth_id:1001") {
			t.Fatalf("stored local principal not resolved to live auth id: %s", got)
		}
		return ErrPolicyUnchanged
	})
	if err != nil || s.puts != puts {
		t.Fatalf("replay err=%v puts=%d want %d", err, s.puts, puts)
	}
}

func TestCore711ReadbackRejectsDrift(t *testing.T) {
	ctx := context.Background()
	t.Run("different principal", func(t *testing.T) {
		s, conn := newCore711(t)
		s.users["1002"] = "cosi-bbbb0000bbbb"
		s.onPutSwapPrincipal()
		err := conn.MutateBucketPolicy(ctx, "b", appendStmt(grant711("g", "auth_id:1001", "s3:GetObject")))
		if !errors.Is(err, ErrPolicyMalformed) {
			t.Fatalf("principal swapped to another user accepted: %v", err)
		}
	})
	t.Run("dropped deny statement", func(t *testing.T) {
		s, conn := newCore711(t)
		deny := grant711("deny", "auth_id:500", "s3:DeleteObject")
		deny.Effect = "Deny"
		if err := conn.MutateBucketPolicy(ctx, "b", appendStmt(deny)); err != nil {
			t.Fatal(err)
		}
		s.dropDeny = true
		err := conn.MutateBucketPolicy(ctx, "b", appendStmt(grant711("g", "auth_id:1001", "s3:GetObject")))
		if !errors.Is(err, ErrPolicyMalformed) {
			t.Fatalf("dropped Deny accepted: %v", err)
		}
	})
	t.Run("altered actions", func(t *testing.T) {
		s, conn := newCore711(t)
		s.alterActions = true
		err := conn.MutateBucketPolicy(ctx, "b", appendStmt(grant711("g", "auth_id:1001", "s3:GetObject")))
		if !errors.Is(err, ErrPolicyMalformed) {
			t.Fatalf("altered actions accepted: %v", err)
		}
	})
	t.Run("local name of a different live user", func(t *testing.T) {
		pn := &principalNames{idToName: map[string]string{"1001": "cosi-aaaa0000aaaa", "1002": "other"}, liveUsers: map[string]string{}, available: true}
		if principalValueEquivalent("auth_id:1001", "local:other", pn) {
			t.Fatal("local name of another user treated as equivalent")
		}
		if principalValueEquivalent("auth_id:1001", "local:", pn) {
			t.Fatal("empty local name treated as equivalent")
		}
		if principalValueEquivalent("auth_id:4040", "local:cosi-aaaa0000aaaa", pn) {
			t.Fatal("unknown auth id treated as equivalent")
		}
		if !principalValueEquivalent("auth_id:1001", "local:cosi-aaaa0000aaaa", pn) {
			t.Fatal("live auth id and its own local name must be equivalent")
		}
		if principalValueEquivalent("auth_id:1001", "local:cosi-aaaa0000aaaa", &principalNames{}) {
			t.Fatal("equivalence without a user listing")
		}
		p1 := json.RawMessage(`{"Qumulo":["auth_id:1001"]}`)
		p2 := json.RawMessage(`{"Qumulo":"local:cosi-aaaa0000aaaa"}`)
		if principalsEquivalent(p1, p2, pn) {
			t.Fatal("array/scalar principal shape change accepted")
		}
		if principalsEquivalent(p1, json.RawMessage(`{"AWS":["auth_id:1001"]}`), pn) {
			t.Fatal("different principal key accepted")
		}
		if principalsEquivalent(p1, json.RawMessage(`{"Qumulo":["local:cosi-aaaa0000aaaa","local:other"]}`), pn) {
			t.Fatal("added principal accepted")
		}
	})
}

func TestCore711RemovedIdentitySameName(t *testing.T) {
	s, conn := newCore711(t)
	ctx := context.Background()
	// Old identity 1001 wrote the grant, then was removed and the name
	// recreated as 1003.
	s.stmts = []map[string]any{{"Sid": "cosi-cosi-aaaa0000aaaa", "Effect": "Allow", "Action": []any{"s3:GetObject"}}}
	s.owners = [][]string{{"1001"}}
	s.names["1001"] = "cosi-aaaa0000aaaa"
	delete(s.users, "1001")
	s.users["1003"] = "cosi-aaaa0000aaaa"

	var seen string
	if err := conn.MutateBucketPolicy(ctx, "b", func(p *Policy) error {
		seen = string(p.Statement[0].Principal)
		return ErrPolicyUnchanged
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(seen, "unresolved-local:cosi-aaaa0000aaaa") {
		t.Fatalf("removed identity's grant classified as live: %s", seen)
	}
	name, ok := StaleLocalGrantName(PolicyStatement{Principal: json.RawMessage(seen)})
	if !ok || name != "cosi-aaaa0000aaaa" {
		t.Fatalf("StaleLocalGrantName=%q,%v", name, ok)
	}

	// Re-granting the replacement writes auth_id:1003. The stored document
	// still reads local:<name>, byte-identical to the document before the
	// PUT, so explain-access must confirm the replacement is granted.
	regrant := func(p *Policy) error {
		p.Statement[0] = grant711("cosi-cosi-aaaa0000aaaa", "auth_id:1003", "s3:GetObject")
		return nil
	}
	if err := conn.MutateBucketPolicy(ctx, "b", regrant); err != nil {
		t.Fatalf("regrant replacement: %v", err)
	}
	if len(s.owners) != 1 || s.owners[0][0] != "1003" {
		t.Fatalf("owners=%v", s.owners)
	}

}

func TestCore711LostWriteOfReplacementIsRejected(t *testing.T) {
	s, conn := newCore711(t)
	ctx := context.Background()
	s.stmts = []map[string]any{{"Sid": "cosi-cosi-aaaa0000aaaa", "Effect": "Allow", "Action": []any{"s3:GetObject"}}}
	s.owners = [][]string{{"1001"}}
	s.names["1001"] = "cosi-aaaa0000aaaa"
	delete(s.users, "1001")
	s.users["1003"] = "cosi-aaaa0000aaaa"
	lost := false
	orig := s.stmts
	_ = orig
	// Wrap: after PUT, restore removed owner.
	proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.ServeHTTP(w, r)
		if r.Method == http.MethodPut {
			s.mu.Lock()
			s.owners = [][]string{{"1001"}}
			lost = true
			s.mu.Unlock()
		}
	})
	srv := httptest.NewServer(proxy)
	t.Cleanup(srv.Close)
	c2, err := NewConnection(DialConfig{Endpoint: srv.URL, Credentials: Credentials{Token: "t"}, AllowUnconditionalPolicyWrites: true})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn
	err = c2.MutateBucketPolicy(ctx, "b", func(p *Policy) error {
		p.Statement[0] = grant711("cosi-cosi-aaaa0000aaaa", "auth_id:1003", "s3:GetObject")
		return nil
	})
	if !lost || !errors.Is(err, ErrPolicyMalformed) {
		t.Fatalf("lost replacement write accepted: lost=%v err=%v", lost, err)
	}
}

func TestCore711RemovedIdentityWithoutExplainStaysUnresolved(t *testing.T) {
	s, conn := newCore711(t)
	s.explain = false
	var seen string
	if err := conn.MutateBucketPolicy(context.Background(), "b", appendStmt(grant711("g", "auth_id:1001", "s3:GetObject"))); err != nil {
		t.Fatal(err)
	}
	if err := conn.MutateBucketPolicy(context.Background(), "b", func(p *Policy) error {
		seen = string(p.Statement[0].Principal)
		return ErrPolicyUnchanged
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(seen, "local:cosi-aaaa0000aaaa") {
		t.Fatalf("principal classified without explain-access: %s", seen)
	}
}
