// Package policy maps COSI accessMode values to Qumulo S3 policy actions
// and merges statement lists idempotently.
package policy

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

const (
	ModeRO   = "ro"
	ModeRW   = "rw"
	ModeFull = "full"
)

// Actions is the single source of truth for accessMode → S3 action sets.
// Reconciled against Qumulo's documented S3 policy action set.
var Actions = map[string][]string{
	ModeRO: {
		"s3:GetObject",
		"s3:GetObjectAttributes",
		"s3:ListBucket",
		"s3:GetBucketLocation",
	},
	ModeRW: {
		"s3:GetObject",
		"s3:GetObjectAttributes",
		"s3:ListBucket",
		"s3:GetBucketLocation",
		"s3:PutObject",
		"s3:DeleteObject",
		"s3:AbortMultipartUpload",
		"s3:ListBucketMultipartUploads",
		"s3:ListMultipartUploadParts",
	},
	ModeFull: {
		"s3:*",
	},
}

func NormalizeMode(m string) (string, error) {
	switch m {
	case "", ModeRW, "readwrite", "ReadWrite":
		return ModeRW, nil
	case ModeRO, "readonly", "ReadOnly":
		return ModeRO, nil
	case ModeFull, "*", "admin":
		return ModeFull, nil
	default:
		return "", fmt.Errorf("unknown accessMode %q (want ro, rw, or full)", m)
	}
}

func ActionsFor(mode string) ([]string, error) {
	m, err := NormalizeMode(mode)
	if err != nil {
		return nil, err
	}
	out := append([]string(nil), Actions[m]...)
	return out, nil
}

// IsManagedSID reports whether sid is a driver-minted grant statement id.
// Only such statements are ever created, replaced, or removed by the driver.
func IsManagedSID(sid string) bool {
	return qumulo.IsDriverPolicySID(sid)
}

// UpsertStatement accepts only a single, unrestricted grant of a known
// driver mode to the same identity. A matching SID alone is not ownership.
func UpsertStatement(p *qumulo.Policy, sid, authID, mode, _ string) error {
	if p == nil {
		return fmt.Errorf("nil policy")
	}
	if sid == "" || authID == "" {
		return fmt.Errorf("policy statement requires a sid and an auth id")
	}
	actions, err := ActionsFor(mode)
	if err != nil {
		return err
	}
	// Core 7.9.2.2 rejects Resource with ResourceSpecified. The live
	// private-bucket default is Principal + Action only.
	stmt := qumulo.PolicyStatement{
		Sid:       sid,
		Effect:    "Allow",
		Principal: qumulo.QumuloPrincipal(authID),
		Action:    actions,
	}
	index := -1
	for i, s := range p.Statement {
		if s.Sid != sid {
			continue
		}
		if index >= 0 || GrantAuthID(s) != authID {
			return fmt.Errorf("%w: conflicting or restricted statement with Sid %q", qumulo.ErrPolicyMalformed, sid)
		}
		index = i
	}
	if index >= 0 && statementGrants(p.Statement[index], authID, actions) {
		return nil
	}
	if p.Version == "" {
		p.Version = "2012-10-17"
	}
	if index >= 0 {
		p.Statement[index] = stmt
	} else {
		p.Statement = append(p.Statement, stmt)
	}
	return nil
}

// GrantAuthID recognizes exactly the unconditional statements we generate.
// Denies, mixed principals, partial action sets and extensions are protected
// on both grant and revoke.
func GrantAuthID(s qumulo.PolicyStatement) string {
	var principal map[string]json.RawMessage
	if json.Unmarshal(s.Principal, &principal) != nil || len(principal) != 1 {
		return ""
	}
	values, ok := principalValues(principal["Qumulo"])
	if !ok || len(values) != 1 {
		return ""
	}
	id, ok := strings.CutPrefix(values[0], "auth_id:")
	if !ok || id == "" {
		return ""
	}
	for _, actions := range Actions {
		if statementGrants(s, id, actions) {
			return id
		}
	}
	return ""
}

// StaleLocalGrant matches a driver grant statement whose local:<username>
// principal Core 7.11 returned for an identity that has since been removed
// (the statement was classified as stale when the policy was read). It
// returns the statement's access mode. Restricted statements never match.
func StaleLocalGrant(s qumulo.PolicyStatement, username string) (string, bool) {
	name, ok := qumulo.StaleLocalGrantName(s)
	if !ok || username == "" || name != username || s.Sid != qumulo.DriverPolicySID(username) {
		return "", false
	}
	if s.Effect != "Allow" || s.Resource != nil || len(s.Condition) > 0 || len(s.Extra) > 0 {
		return "", false
	}
	got, ok := actionStrings(s.Action)
	if !ok {
		return "", false
	}
	for mode, actions := range Actions {
		if EqualActions(got, actions) {
			return mode, true
		}
	}
	return "", false
}

// RemoveStaleLocalGrant drops statements with sid that are stale local-name
// grants of username left by a removed identity.
func RemoveStaleLocalGrant(p *qumulo.Policy, sid, username string) {
	if p == nil {
		return
	}
	dst := p.Statement[:0]
	for _, s := range p.Statement {
		if s.Sid == sid {
			if _, ok := StaleLocalGrant(s, username); ok {
				continue
			}
		}
		dst = append(dst, s)
	}
	p.Statement = dst
}

// GrantMatchesMode checks a replay against the entire original grant. A
// fresh RPC cannot broaden a read-only restriction with the same SID.
func GrantMatchesMode(s qumulo.PolicyStatement, authID, mode string) bool {
	actions, err := ActionsFor(mode)
	return err == nil && statementGrants(s, authID, actions)
}

// statementGrants reports whether s is exactly the driver grant for authID
// with the given actions (in any order, string or array form).
func statementGrants(s qumulo.PolicyStatement, authID string, actions []string) bool {
	if s.Effect != "Allow" || s.Resource != nil || len(s.Condition) > 0 || len(s.Extra) > 0 {
		return false
	}
	if !principalIsOnlyAuthID(s.Principal, authID) {
		return false
	}
	got, ok := actionStrings(s.Action)
	return ok && EqualActions(got, actions)
}

func actionStrings(v any) ([]string, bool) {
	switch a := v.(type) {
	case string:
		return []string{a}, true
	case []string:
		return append([]string(nil), a...), true
	case []any:
		out := make([]string, 0, len(a))
		for _, item := range a {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func principalIsOnlyAuthID(raw json.RawMessage, authID string) bool {
	var principal map[string]json.RawMessage
	if err := json.Unmarshal(raw, &principal); err != nil || len(principal) != 1 {
		return false
	}
	values, ok := principalValues(principal["Qumulo"])
	return ok && len(values) == 1 && values[0] == "auth_id:"+authID
}

func principalValues(raw json.RawMessage) ([]string, bool) {
	var values []string
	if err := json.Unmarshal(raw, &values); err == nil {
		return values, true
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return []string{one}, true
	}
	return nil, false
}

// RemoveStatement drops the statement with sid. Missing is a no-op.
func RemoveStatement(p *qumulo.Policy, sid string) {
	RemoveStatementForAuthID(p, sid, "")
}

// RemoveStatementForAuthID drops sid only when it still belongs to authID.
// A local username may be deleted and recreated with a new immutable auth id;
// a delayed revoke for the old account must not remove the replacement
// identity's policy statement. An empty authID preserves q1 compatibility.
func RemoveStatementForAuthID(p *qumulo.Policy, sid, authID string) {
	if p == nil {
		return
	}
	dst := p.Statement[:0]
	for _, s := range p.Statement {
		if owner := GrantAuthID(s); s.Sid != sid || owner == "" || (authID != "" && owner != authID) {
			dst = append(dst, s)
		}
	}
	p.Statement = dst
}

// EqualActions is a test helper.
func EqualActions(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	as := append([]string(nil), a...)
	bs := append([]string(nil), b...)
	sort.Strings(as)
	sort.Strings(bs)
	for i := range as {
		if as[i] != bs[i] {
			return false
		}
	}
	return true
}

// StatementSID reports the Sid at i (test helper).
func StatementJSON(s qumulo.PolicyStatement) string {
	b, _ := json.Marshal(s)
	return string(b)
}
