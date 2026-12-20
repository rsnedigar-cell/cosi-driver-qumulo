package policy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func TestNormalizeMode(t *testing.T) {
	cases := map[string]string{
		"": "rw", "rw": "rw", "ro": "ro", "full": "full", "ReadOnly": "ro",
	}
	for in, want := range cases {
		got, err := NormalizeMode(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got != want {
			t.Fatalf("%q: got %q want %q", in, got, want)
		}
	}
	if _, err := NormalizeMode("write-only"); err == nil {
		t.Fatal("expected error")
	}
}

func TestUpsertAndRemove(t *testing.T) {
	p := qumulo.EmptyPolicy()
	if err := UpsertStatement(p, "cosi-alice", "alice", "ro", "photos"); err != nil {
		t.Fatal(err)
	}
	if err := UpsertStatement(p, "cosi-bob", "bob", "rw", "photos"); err != nil {
		t.Fatal(err)
	}
	if len(p.Statement) != 2 {
		t.Fatalf("len=%d", len(p.Statement))
	}
	// upgrade alice to full (replace in place)
	if err := UpsertStatement(p, "cosi-alice", "alice", "full", "photos"); err != nil {
		t.Fatal(err)
	}
	if len(p.Statement) != 2 {
		t.Fatalf("upsert grew list: %d", len(p.Statement))
	}
	var alice qumulo.PolicyStatement
	for _, s := range p.Statement {
		if s.Sid == "cosi-alice" {
			alice = s
		}
	}
	acts, _ := alice.Action.([]string)
	if !EqualActions(acts, Actions[ModeFull]) {
		t.Fatalf("alice actions=%v", alice.Action)
	}
	if alice.Resource != nil {
		t.Fatalf("Resource must be omitted (Core 7.9.2 ResourceSpecified): %#v", alice.Resource)
	}
	// Principals must be auth_id-based: name-based principals canonicalize
	// against removed identities on Core 7.9.2.2 and match nobody.
	if !strings.Contains(string(alice.Principal), `"auth_id:alice"`) {
		t.Fatalf("principal must use auth_id form: %s", alice.Principal)
	}
	RemoveStatement(p, "cosi-bob")
	if len(p.Statement) != 1 || p.Statement[0].Sid != "cosi-alice" {
		t.Fatalf("remove failed: %+v", p.Statement)
	}
	RemoveStatement(p, "missing")
	if len(p.Statement) != 1 {
		t.Fatal("remove missing changed list")
	}
}

func TestROIsSubsetOfRW(t *testing.T) {
	ro := map[string]struct{}{}
	for _, a := range Actions[ModeRO] {
		ro[a] = struct{}{}
	}
	for _, a := range Actions[ModeRO] {
		found := false
		for _, b := range Actions[ModeRW] {
			if a == b {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("rw missing ro action %s", a)
		}
	}
}

func TestRemoveStatementForAuthIDPreservesReplacementIdentity(t *testing.T) {
	p := qumulo.EmptyPolicy()
	if err := UpsertStatement(p, "cosi-access", "new-auth-id", "rw", "bucket"); err != nil {
		t.Fatal(err)
	}
	RemoveStatementForAuthID(p, "cosi-access", "old-auth-id")
	if len(p.Statement) != 1 {
		t.Fatal("stale revoke removed replacement identity's statement")
	}
	RemoveStatementForAuthID(p, "cosi-access", "new-auth-id")
	if len(p.Statement) != 0 {
		t.Fatal("matching revoke did not remove statement")
	}
}

func TestUpsertEquivalentStatementIsNoOp(t *testing.T) {
	sid := "cosi-cosi-0123456789abcdef0123456789abcdef"
	// Core may echo Action as []any in a different order and Principal as a
	// bare string; an equivalent grant must not be rewritten.
	acts := append([]string(nil), Actions[ModeRW]...)
	for i, j := 0, len(acts)-1; i < j; i, j = i+1, j-1 {
		acts[i], acts[j] = acts[j], acts[i]
	}
	actionJSON, _ := json.Marshal(acts)
	raw := `{"Statement":[{"Sid":"` + sid + `","Effect":"Allow","Principal":{"Qumulo":"auth_id:7"},"Action":` + string(actionJSON) + `}]}`
	var p qumulo.Policy
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(p)
	if err := UpsertStatement(&p, sid, "7", "rw", "b"); err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(p)
	if string(before) != string(after) {
		t.Fatalf("equivalent upsert rewrote the policy:\n%s\n%s", before, after)
	}
	// A different mode is a real change.
	if err := UpsertStatement(&p, sid, "7", "ro", "b"); err != nil {
		t.Fatal(err)
	}
	got, _ := actionStrings(p.Statement[0].Action)
	if !EqualActions(got, Actions[ModeRO]) {
		t.Fatalf("mode change not applied: %v", got)
	}
}

func TestUpsertRejectsRestrictedOrDuplicateSIDAndLeavesOthersIntact(t *testing.T) {
	sid := "cosi-cosi-0123456789abcdef0123456789abcdef"
	operator := qumulo.PolicyStatement{
		Sid: "operator", Effect: "Allow", Principal: qumulo.QumuloPrincipal("9"), Action: "s3:GetObject",
		Condition: json.RawMessage(`{"Bool":{"aws:SecureTransport":"true"}}`),
	}
	grant := qumulo.PolicyStatement{Sid: sid, Effect: "Allow", Principal: qumulo.QumuloPrincipal("7"), Action: Actions[ModeRW]}
	for name, restriction := range map[string]qumulo.PolicyStatement{
		"deny":            {Sid: sid, Effect: "Deny", Principal: grant.Principal, Action: []string{"s3:*"}},
		"condition":       {Sid: sid, Effect: "Allow", Principal: grant.Principal, Action: grant.Action, Condition: json.RawMessage(`{"x":{}}`)},
		"resource":        {Sid: sid, Effect: "Allow", Principal: grant.Principal, Action: grant.Action, Resource: "private/*"},
		"partial":         {Sid: sid, Effect: "Allow", Principal: grant.Principal, Action: []string{"s3:GetObject"}},
		"other-principal": {Sid: sid, Effect: "Allow", Principal: qumulo.QumuloPrincipal("8"), Action: grant.Action},
		"extension":       {Sid: sid, Effect: "Allow", Principal: grant.Principal, Action: grant.Action, Extra: map[string]json.RawMessage{"NotAction": json.RawMessage(`"s3:DeleteObject"`)}},
	} {
		t.Run(name, func(t *testing.T) {
			for _, duplicate := range []bool{true, false} {
				p := &qumulo.Policy{Statement: []qumulo.PolicyStatement{operator, restriction}}
				if duplicate {
					p.Statement = append([]qumulo.PolicyStatement{grant}, p.Statement...)
				}
				before, _ := json.Marshal(p)
				if err := UpsertStatement(p, sid, "7", "ro", "b"); err == nil {
					t.Fatal("accepted restricted statement")
				}
				after, _ := json.Marshal(p)
				if string(before) != string(after) {
					t.Fatal("failed grant changed the policy")
				}
				RemoveStatementForAuthID(p, sid, "7")
				if len(p.Statement) != 2 || StatementJSON(p.Statement[0]) != StatementJSON(operator) || StatementJSON(p.Statement[1]) != StatementJSON(restriction) {
					t.Fatal("revoke discarded protected content")
				}
			}
		})
	}
}

func TestUpsertRejectsInvalidInput(t *testing.T) {
	if err := UpsertStatement(nil, "s", "1", "rw", "b"); err == nil {
		t.Fatal("nil policy accepted")
	}
	if err := UpsertStatement(qumulo.EmptyPolicy(), "", "1", "rw", "b"); err == nil {
		t.Fatal("empty sid accepted")
	}
	if err := UpsertStatement(qumulo.EmptyPolicy(), "s", "", "rw", "b"); err == nil {
		t.Fatal("empty auth id accepted")
	}
	if !IsManagedSID("cosi-cosi-0123456789abcdef0123456789abcdef") || IsManagedSID("operator") {
		t.Fatal("IsManagedSID misclassifies")
	}
}
