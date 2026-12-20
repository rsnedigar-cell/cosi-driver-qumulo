package qumulo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// Core 7.11.0 stores bucket-policy principals written as "auth_id:<id>" and
// returns them as "local:<name>". The name form is ambiguous: after a local
// user is deleted and recreated with the same name, a statement that still
// belongs to the removed identity also reads "local:<name>", and a name
// written directly binds to the removed identity rather than the live one.
// Names are therefore never resolved by lookup alone.
//
// Two mechanisms recover the identity safely:
//   - Read-back of the driver's own write: the proposal names the immutable
//     auth_id. auth_id:<id> and local:<name> are equivalent only when <id>
//     is a live local user or group whose current name is exactly <name>.
//   - Later reads: POST .../policy/explain-access reports, per statement,
//     whether a statement applies to a given live identity. A single
//     local:<name> principal is rewritten to auth_id:<id> only when <id> is
//     the live local user named <name> and that statement applies to <id>.

const (
	authIDPrincipalPrefix = "auth_id:"
	localPrincipalPrefix  = "local:"
	// staleLocalPrincipalPrefix marks, in memory only, a local:<name>
	// principal on a driver grant statement that does not apply to the live
	// local user of that name (it belongs to a removed identity). It is
	// never written to Core.
	staleLocalPrincipalPrefix = "unresolved-local:"
)

// principalNames maps live local user and group auth IDs to their names and
// live local user names to their auth IDs.
type principalNames struct {
	idToName  map[string]string
	liveUsers map[string]string // user name -> auth id
	available bool
}

func (c *Connection) loadPrincipalNames(ctx context.Context) *principalNames {
	pn := &principalNames{idToName: map[string]string{}, liveUsers: map[string]string{}}
	users, err := c.ListUsers(ctx)
	if err != nil {
		return pn
	}
	for _, u := range users {
		if u.ID == "" || u.Name == "" {
			continue
		}
		pn.idToName[u.ID] = u.Name
		pn.liveUsers[u.Name] = u.ID
	}
	if groups, err := c.ListGroups(ctx); err == nil {
		for _, g := range groups {
			if g.ID == "" || g.Name == "" {
				continue
			}
			if _, dup := pn.idToName[g.ID]; !dup {
				pn.idToName[g.ID] = g.Name
			}
		}
	}
	pn.available = true
	return pn
}

// principalValueEquivalent reports whether two principal strings denote the
// same identity for read-back of a proposal.
func principalValueEquivalent(proposed, actual string, pn *principalNames) bool {
	if proposed == actual {
		return true
	}
	if pn == nil || !pn.available {
		return false
	}
	check := func(authRef, localRef string) bool {
		id, ok := strings.CutPrefix(authRef, authIDPrincipalPrefix)
		if !ok || id == "" {
			return false
		}
		name, ok := strings.CutPrefix(localRef, localPrincipalPrefix)
		if !ok || name == "" {
			return false
		}
		live, ok := pn.idToName[id]
		return ok && live == name
	}
	return check(proposed, actual) || check(actual, proposed)
}

func principalValuesAny(raw json.RawMessage) ([]string, bool, bool) {
	var values []string
	if err := json.Unmarshal(raw, &values); err == nil {
		return values, true, true
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return []string{one}, false, true
	}
	return nil, false, false
}

func defaultNull(raw json.RawMessage) []byte {
	if len(bytes.TrimSpace(raw)) == 0 {
		return []byte("null")
	}
	return raw
}

// principalsEquivalent compares two Principal elements. Identical canonical
// JSON is always equal. Otherwise only the {"Qumulo": ...} form with the
// same scalar/array shape and the same number of values in the same order
// may match through auth_id/local equivalence.
func principalsEquivalent(proposed, actual json.RawMessage, pn *principalNames) bool {
	pc, err1 := canonicalJSON(defaultNull(proposed))
	ac, err2 := canonicalJSON(defaultNull(actual))
	if err1 == nil && err2 == nil && bytes.Equal(pc, ac) {
		return true
	}
	var pm, am map[string]json.RawMessage
	if json.Unmarshal(proposed, &pm) != nil || json.Unmarshal(actual, &am) != nil {
		return false
	}
	if len(pm) != 1 || len(am) != 1 {
		return false
	}
	pv, pok := pm["Qumulo"]
	av, aok := am["Qumulo"]
	if !pok || !aok {
		return false
	}
	pvals, parr, pok := principalValuesAny(pv)
	avals, aarr, aok := principalValuesAny(av)
	if !pok || !aok || parr != aarr || len(pvals) != len(avals) {
		return false
	}
	for i := range pvals {
		if !principalValueEquivalent(pvals[i], avals[i], pn) {
			return false
		}
	}
	return true
}

// policiesEquivalent compares a proposal with a read-back document. Every
// element other than statement principals must be identical after canonical
// encoding; principals may differ only by auth_id/local equivalence.
func policiesEquivalent(proposal, actual []byte, pn *principalNames) bool {
	var pp, ap Policy
	if json.Unmarshal(proposal, &pp) != nil || json.Unmarshal(actual, &ap) != nil {
		return false
	}
	if len(pp.Statement) != len(ap.Statement) {
		return false
	}
	stripStatements := func(p *Policy) []byte {
		cp := *p
		cp.Statement = nil
		b, _ := json.Marshal(cp)
		c, _ := canonicalJSON(b)
		return c
	}
	if !bytes.Equal(stripStatements(&pp), stripStatements(&ap)) {
		return false
	}
	for i := range pp.Statement {
		if !principalsEquivalent(pp.Statement[i].Principal, ap.Statement[i].Principal, pn) {
			return false
		}
		ps, as := pp.Statement[i], ap.Statement[i]
		ps.Principal, as.Principal = nil, nil
		// Core 7.11 returns Action arrays sorted; actions are a set.
		if !actionsEquivalent(ps.Action, as.Action) {
			return false
		}
		ps.Action, as.Action = nil, nil
		pb, err1 := json.Marshal(ps)
		ab, err2 := json.Marshal(as)
		if err1 != nil || err2 != nil {
			return false
		}
		pbc, _ := canonicalJSON(pb)
		abc, _ := canonicalJSON(ab)
		if !bytes.Equal(pbc, abc) {
			return false
		}
	}
	return true
}

func principalValuesOnly(raw json.RawMessage) ([]string, bool) {
	v, _, ok := principalValuesAny(raw)
	return v, ok
}

// singleQumuloPrincipal returns the single Qumulo principal value of s.
func singleQumuloPrincipal(raw json.RawMessage) (string, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || len(m) != 1 {
		return "", false
	}
	vals, ok := principalValuesOnly(m["Qumulo"])
	if !ok || len(vals) != 1 {
		return "", false
	}
	return vals[0], true
}

func setSingleQumuloPrincipal(value string) json.RawMessage {
	b, _ := json.Marshal(map[string][]string{"Qumulo": {value}})
	return b
}

type explainAccessResponse struct {
	StatementAccess []*struct {
		Allow   bool     `json:"allow"`
		Actions []string `json:"actions"`
	} `json:"statement_access"`
}

// explainStatementAccess returns, for each policy statement, whether it
// applies to authID.
func (c *Connection) explainStatementAccess(ctx context.Context, bucket, authID string) ([]bool, error) {
	body := map[string]any{"identity": map[string]string{"auth_id": authID}}
	var out explainAccessResponse
	if _, err := c.DoJSON(ctx, http.MethodPost, policyPath(bucket)+"/explain-access", nil, nil, body, &out); err != nil {
		return nil, err
	}
	if out.StatementAccess == nil {
		return nil, fmt.Errorf("%w: explain-access returned no statement access", ErrPolicyMalformed)
	}
	applies := make([]bool, len(out.StatementAccess))
	for i, s := range out.StatementAccess {
		applies[i] = s != nil
	}
	return applies, nil
}

// driverSIDForName reports whether sid is the driver grant SID for username.
func driverSIDForName(sid, username string) bool {
	return username != "" && IsDriverPolicySID(sid) && sid == "cosi-"+username
}

// resolveLocalPrincipals rewrites, in memory, single local:<name>
// principals that provably denote the live local user <name>. Driver grant
// statements (driver SID for that same name) whose local:<name> principal
// does not apply to the live user, or whose name has no live local user,
// are marked stale. Principals that cannot be classified are left as read.
func (c *Connection) resolveLocalPrincipals(ctx context.Context, bucket string, p *Policy) {
	if p == nil {
		return
	}
	type cand struct {
		idx  int
		name string
	}
	var cands []cand
	for i, s := range p.Statement {
		v, ok := singleQumuloPrincipal(s.Principal)
		if !ok {
			continue
		}
		name, ok := strings.CutPrefix(v, localPrincipalPrefix)
		if !ok {
			continue
		}
		cands = append(cands, cand{i, name})
	}
	if len(cands) == 0 {
		return
	}
	pn := c.loadPrincipalNames(ctx)
	if !pn.available {
		return
	}
	explained := map[string][]bool{}
	explainFailed := map[string]bool{}
	for _, cd := range cands {
		s := &p.Statement[cd.idx]
		driverStmt := driverSIDForName(s.Sid, cd.name)
		liveID, live := pn.liveUsers[cd.name]
		if !live {
			if driverStmt {
				s.Principal = setSingleQumuloPrincipal(staleLocalPrincipalPrefix + cd.name)
			}
			continue
		}
		if explainFailed[liveID] {
			continue
		}
		applies, ok := explained[liveID]
		if !ok {
			var err error
			applies, err = c.explainStatementAccess(ctx, bucket, liveID)
			if err != nil {
			}
			if err != nil || len(applies) != len(p.Statement) {
				explainFailed[liveID] = true
				continue
			}
			explained[liveID] = applies
		}
		if applies[cd.idx] {
			s.Principal = setSingleQumuloPrincipal(authIDPrincipalPrefix + liveID)
		} else if driverStmt {
			s.Principal = setSingleQumuloPrincipal(staleLocalPrincipalPrefix + cd.name)
		}
	}
}

// StaleLocalGrantName reports the local user name of a driver grant
// statement whose principal was classified as belonging to a removed
// identity with the same name.
func StaleLocalGrantName(s PolicyStatement) (string, bool) {
	v, ok := singleQumuloPrincipal(s.Principal)
	if !ok {
		return "", false
	}
	name, ok := strings.CutPrefix(v, staleLocalPrincipalPrefix)
	return name, ok && name != ""
}

// verifyProposedPrincipals confirms through explain-access that every
// proposed statement naming a single live local user applies to that user
// in the stored policy. Used when the stored document is byte-identical to
// the document read before the PUT, so the read-back alone cannot show
// whether the PUT took effect.
func (c *Connection) verifyProposedPrincipals(ctx context.Context, bucket string, proposal *Policy, stored *Policy) error {
	if len(proposal.Statement) != len(stored.Statement) {
		return fmt.Errorf("%w: statement count differs", ErrPolicyMalformed)
	}
	pn := c.loadPrincipalNames(ctx)
	if !pn.available {
		return fmt.Errorf("%w: cannot list local users to confirm stored principals", ErrPolicyMalformed)
	}
	for i, s := range proposal.Statement {
		v, ok := singleQumuloPrincipal(s.Principal)
		if !ok {
			continue
		}
		id, ok := strings.CutPrefix(v, authIDPrincipalPrefix)
		if !ok || id == "" {
			continue
		}
		name, known := pn.idToName[id]
		if !known || pn.liveUsers[name] != id {
			continue
		}
		applies, err := c.explainStatementAccess(ctx, bucket, id)
		if err != nil {
			return fmt.Errorf("confirm stored policy principals for bucket %q: %w", bucket, err)
		}
		if len(applies) != len(stored.Statement) || !applies[i] {
			return fmt.Errorf("%w: bucket %q stored statement %d does not apply to auth_id:%s", ErrPolicyMalformed, bucket, i, id)
		}
	}
	return nil
}

// actionsEquivalent compares Action elements as sets. A string and a
// one-element array are not treated as equal; only ordering may differ.
func actionsEquivalent(proposed, actual any) bool {
	if proposed == nil || actual == nil {
		return proposed == nil && actual == nil
	}
	pv, parr, pok := actionList(proposed)
	av, aarr, aok := actionList(actual)
	if !pok || !aok || parr != aarr || len(pv) != len(av) {
		return false
	}
	pm := map[string]int{}
	for _, v := range pv {
		pm[v]++
	}
	for _, v := range av {
		pm[v]--
	}
	for _, n := range pm {
		if n != 0 {
			return false
		}
	}
	return true
}

func actionList(v any) ([]string, bool, bool) {
	switch a := v.(type) {
	case string:
		return []string{a}, false, true
	case []any:
		out := make([]string, 0, len(a))
		for _, item := range a {
			s, ok := item.(string)
			if !ok {
				return nil, false, false
			}
			out = append(out, s)
		}
		return out, true, true
	}
	return nil, false, false
}
