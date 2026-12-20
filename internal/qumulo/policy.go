package qumulo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// ErrPolicyUnchanged is returned by a MutateBucketPolicy mutate callback to
// signal that the current policy already satisfies the desired state and no
// PUT should be issued.
var ErrPolicyUnchanged = errors.New("bucket policy unchanged")

const (
	// PolicyIDKey is the optional top-level policy element ("Id") in the AWS
	// policy grammar. The driver stores its bucket ownership marker there.
	PolicyIDKey = "Id"

	policyMutateAttempts = 8
	defaultPolicyVersion = "2012-10-17"

	// driverPolicySIDPrefix is "cosi-" + the "cosi-" username prefix; see
	// naming.PolicySID and naming.Username.
	driverPolicySIDPrefix = "cosi-cosi-"
)

// Policy is an AWS-style S3 bucket policy document.
//
// Only Version and Statement are modeled. Every other top-level element is
// kept verbatim in Extra and written back unchanged, so a read-modify-write by
// the driver never drops operator content such as "Id".
type Policy struct {
	Version   string                     `json:"Version"`
	Statement []PolicyStatement          `json:"Statement"`
	Extra     map[string]json.RawMessage `json:"-"`
}

// PolicyStatement is one statement. Fields the driver does not model
// (NotAction, NotPrincipal, NotResource, future elements) are preserved in
// Extra; Condition is modeled explicitly because it changes the meaning of an
// Allow and must never be lost.
type PolicyStatement struct {
	Sid       string                     `json:"Sid,omitempty"`
	Effect    string                     `json:"Effect"`
	Principal json.RawMessage            `json:"Principal,omitempty"`
	Action    any                        `json:"Action"`
	Resource  any                        `json:"Resource,omitempty"`
	Condition json.RawMessage            `json:"Condition,omitempty"`
	Extra     map[string]json.RawMessage `json:"-"`
}

type jsonMember struct {
	key   string
	value json.RawMessage
}

func writeJSONObject(members []jsonMember) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, m := range members {
		if i > 0 {
			buf.WriteByte(',')
		}
		k, err := json.Marshal(m.key)
		if err != nil {
			return nil, err
		}
		buf.Write(k)
		buf.WriteByte(':')
		if len(bytes.TrimSpace(m.value)) == 0 {
			buf.WriteString("null")
		} else {
			buf.Write(m.value)
		}
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func sortedExtra(extra map[string]json.RawMessage, skip ...string) []jsonMember {
	keys := make([]string, 0, len(extra))
	for k := range extra {
		skipped := false
		for _, s := range skip {
			if k == s {
				skipped = true
				break
			}
		}
		if !skipped {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]jsonMember, 0, len(keys))
	for _, k := range keys {
		out = append(out, jsonMember{key: k, value: extra[k]})
	}
	return out
}

// MarshalJSON writes Version (when set), preserved elements, then Statement.
func (p Policy) MarshalJSON() ([]byte, error) {
	var members []jsonMember
	if p.Version != "" {
		v, err := json.Marshal(p.Version)
		if err != nil {
			return nil, err
		}
		members = append(members, jsonMember{key: "Version", value: v})
	}
	members = append(members, sortedExtra(p.Extra, "Version", "Statement")...)
	stmts := p.Statement
	if stmts == nil {
		stmts = []PolicyStatement{}
	}
	s, err := json.Marshal(stmts)
	if err != nil {
		return nil, err
	}
	members = append(members, jsonMember{key: "Statement", value: s})
	return writeJSONObject(members)
}

// UnmarshalJSON decodes a bare policy document with exact (case-sensitive)
// element names, preserving unknown elements in Extra. A wrong JSON type for
// a modeled element is reported as ErrPolicyMalformed.
func (p *Policy) UnmarshalJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("%w: policy document must be a JSON object", ErrPolicyMalformed)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return fmt.Errorf("%w: %v", ErrPolicyMalformed, err)
	}
	out := Policy{}
	for k, v := range fields {
		switch k {
		case "Version":
			if isJSONNull(v) {
				continue
			}
			if err := json.Unmarshal(v, &out.Version); err != nil {
				return fmt.Errorf("%w: Version must be a string", ErrPolicyMalformed)
			}
		case "Statement":
			if isJSONNull(v) {
				continue
			}
			t := bytes.TrimSpace(v)
			if len(t) == 0 || t[0] != '[' {
				return fmt.Errorf("%w: Statement must be an array", ErrPolicyMalformed)
			}
			var stmts []PolicyStatement
			if err := json.Unmarshal(t, &stmts); err != nil {
				if errors.Is(err, ErrPolicyMalformed) {
					return err
				}
				return fmt.Errorf("%w: %v", ErrPolicyMalformed, err)
			}
			out.Statement = stmts
		default:
			if out.Extra == nil {
				out.Extra = map[string]json.RawMessage{}
			}
			out.Extra[k] = append(json.RawMessage(nil), v...)
		}
	}
	*p = out
	return nil
}

// MarshalJSON writes modeled elements in a stable order followed by preserved
// unknown elements. Absent elements are omitted rather than written as null.
func (s PolicyStatement) MarshalJSON() ([]byte, error) {
	var members []jsonMember
	add := func(key string, v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		members = append(members, jsonMember{key: key, value: b})
		return nil
	}
	if s.Sid != "" {
		if err := add("Sid", s.Sid); err != nil {
			return nil, err
		}
	}
	if s.Effect != "" {
		if err := add("Effect", s.Effect); err != nil {
			return nil, err
		}
	}
	if len(bytes.TrimSpace(s.Principal)) > 0 {
		members = append(members, jsonMember{key: "Principal", value: s.Principal})
	}
	if s.Action != nil {
		if err := add("Action", s.Action); err != nil {
			return nil, err
		}
	}
	if s.Resource != nil {
		if err := add("Resource", s.Resource); err != nil {
			return nil, err
		}
	}
	if len(bytes.TrimSpace(s.Condition)) > 0 {
		members = append(members, jsonMember{key: "Condition", value: s.Condition})
	}
	members = append(members, sortedExtra(s.Extra, "Sid", "Effect", "Principal", "Action", "Resource", "Condition")...)
	return writeJSONObject(members)
}

// UnmarshalJSON decodes a statement with exact element names and preserves
// unmodeled elements verbatim.
func (s *PolicyStatement) UnmarshalJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("%w: policy statement must be a JSON object, got null", ErrPolicyMalformed)
	}
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("%w: policy statement must be a JSON object", ErrPolicyMalformed)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return fmt.Errorf("%w: %v", ErrPolicyMalformed, err)
	}
	out := PolicyStatement{}
	for k, v := range fields {
		switch k {
		case "Sid":
			if err := json.Unmarshal(v, &out.Sid); err != nil {
				return fmt.Errorf("%w: statement Sid must be a string", ErrPolicyMalformed)
			}
		case "Effect":
			if err := json.Unmarshal(v, &out.Effect); err != nil {
				return fmt.Errorf("%w: statement Effect must be a string", ErrPolicyMalformed)
			}
		case "Principal":
			out.Principal = append(json.RawMessage(nil), v...)
		case "Action":
			if err := json.Unmarshal(v, &out.Action); err != nil {
				return fmt.Errorf("%w: statement Action: %v", ErrPolicyMalformed, err)
			}
		case "Resource":
			if err := json.Unmarshal(v, &out.Resource); err != nil {
				return fmt.Errorf("%w: statement Resource: %v", ErrPolicyMalformed, err)
			}
		case "Condition":
			out.Condition = append(json.RawMessage(nil), v...)
		default:
			if out.Extra == nil {
				out.Extra = map[string]json.RawMessage{}
			}
			out.Extra[k] = append(json.RawMessage(nil), v...)
		}
	}
	*s = out
	return nil
}

func isJSONNull(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || bytes.Equal(t, []byte("null"))
}

// Clone returns a deep copy of the policy.
func (p *Policy) Clone() *Policy {
	if p == nil {
		return nil
	}
	b, err := json.Marshal(p)
	if err != nil {
		// Marshal of a decoded policy cannot fail; fall back to a shallow copy.
		cp := *p
		return &cp
	}
	var out Policy
	if err := json.Unmarshal(b, &out); err != nil {
		cp := *p
		return &cp
	}
	return &out
}

// ID returns the top-level "Id" element when it is a JSON string.
func (p *Policy) ID() string {
	if p == nil || p.Extra == nil {
		return ""
	}
	raw, ok := p.Extra[PolicyIDKey]
	if !ok {
		return ""
	}
	var id string
	if err := json.Unmarshal(raw, &id); err != nil {
		return ""
	}
	return id
}

// HasID reports whether the policy carries any top-level "Id" element.
func (p *Policy) HasID() bool {
	if p == nil || p.Extra == nil {
		return false
	}
	_, ok := p.Extra[PolicyIDKey]
	return ok
}

// SetID sets (or, for an empty id, removes) the top-level "Id" element.
func (p *Policy) SetID(id string) {
	if id == "" {
		if p.Extra != nil {
			delete(p.Extra, PolicyIDKey)
		}
		return
	}
	if p.Extra == nil {
		p.Extra = map[string]json.RawMessage{}
	}
	b, _ := json.Marshal(id)
	p.Extra[PolicyIDKey] = b
}

// DriverPolicySID returns the grant statement SID the driver mints for a
// local username.
func DriverPolicySID(username string) string {
	return "cosi-" + username
}

// IsDriverPolicySID reports whether sid has the exact shape minted by the
// driver for a grant statement ("cosi-" + a driver username). Only these
// statements may ever be rewritten by the client on its own initiative.
func IsDriverPolicySID(sid string) bool {
	if !strings.HasPrefix(sid, driverPolicySIDPrefix) {
		return false
	}
	rest := sid[len(driverPolicySIDPrefix):]
	if len(rest) != 32 && len(rest) != 12 {
		return false
	}
	for _, r := range rest {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}

// Reject ambiguous JSON before encoding/json can collapse two occurrences
// of (for example) a Condition, Effect or Id into the last one.
func rejectDuplicateMembers(dec *json.Decoder) error {
	dec.UseNumber()
	token, err := dec.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			k, ok := key.(string)
			if !ok || seen[k] {
				return fmt.Errorf("invalid or duplicate object member %q", k)
			}
			seen[k] = true
			if err := rejectDuplicateMembers(dec); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for dec.More() {
			if err := rejectDuplicateMembers(dec); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = dec.Token()
	return err
}

// policyDocument is a decoded GET /policy response.
type policyDocument struct {
	Raw         json.RawMessage // unwrapped, before any typed decoding or defaulting
	Policy      *Policy
	Present     bool
	Envelope    string
	WrapperETag bool
	ETag        string
}

// decodePolicyResponse detects the response envelope before decoding. Core
// 7.9.2.2 returns the bare document with the ETag in a header; some releases
// and tools wrap it as {"policy": ..., "etag": ...}. A shape that is neither,
// or mixes both, is rejected instead of silently decoding as empty.
func decodePolicyResponse(raw []byte, headerETag string) (*policyDocument, error) {
	doc := &policyDocument{ETag: strings.TrimSpace(headerETag)}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		doc.Policy = &Policy{}
		return doc, nil
	}
	if trimmed[0] != '{' {
		return nil, fmt.Errorf("%w: response is not a JSON object", ErrPolicyMalformed)
	}
	var fields map[string]json.RawMessage
	if err := rejectDuplicateMembers(json.NewDecoder(bytes.NewReader(trimmed))); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicyMalformed, err)
	}
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicyMalformed, err)
	}
	_, hasStatement := fields["Statement"]
	_, hasVersion := fields["Version"]
	_, hasID := fields[PolicyIDKey]
	inner, hasWrapper := fields["policy"]
	wrapperETag, hasWrapperETag := fields["etag"]
	bare := hasStatement || hasVersion || hasID

	switch {
	case bare && (hasWrapper || hasWrapperETag):
		return nil, fmt.Errorf("%w: response mixes a bare policy document with a {policy, etag} envelope", ErrPolicyMalformed)
	case hasWrapper || hasWrapperETag:
		for k := range fields {
			if k != "policy" && k != "etag" {
				return nil, fmt.Errorf("%w: unexpected element %q in policy envelope", ErrPolicyMalformed, k)
			}
		}
		if !hasWrapper {
			return nil, fmt.Errorf("%w: policy envelope has no policy element", ErrPolicyMalformed)
		}
		if hasWrapperETag && !isJSONNull(wrapperETag) {
			var et string
			if err := json.Unmarshal(wrapperETag, &et); err != nil {
				return nil, fmt.Errorf("%w: envelope etag must be a string", ErrPolicyMalformed)
			}
			if doc.ETag == "" {
				doc.ETag = strings.TrimSpace(et)
			}
		}
		doc.Envelope = "object"
		doc.WrapperETag = hasWrapperETag
		body := bytes.TrimSpace(inner)
		if len(body) > 0 && body[0] == '"' {
			doc.Envelope = "string"
			var s string
			if err := json.Unmarshal(body, &s); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrPolicyMalformed, err)
			}
			body = bytes.TrimSpace([]byte(s))
		}
		if len(body) == 0 || bytes.Equal(body, []byte("null")) {
			doc.Policy = &Policy{}
			return doc, nil
		}
		var innerFields map[string]json.RawMessage
		if err := json.Unmarshal(body, &innerFields); err == nil {
			_, innerWrapper := innerFields["policy"]
			_, innerETag := innerFields["etag"]
			if innerWrapper || innerETag {
				return nil, fmt.Errorf("%w: nested policy envelope", ErrPolicyMalformed)
			}
		}
		nested, err := decodePolicyResponse(body, "")
		if err != nil {
			return nil, err
		}
		if !nested.Present {
			doc.Policy = &Policy{}
			return doc, nil
		}
		doc.Policy = nested.Policy
		doc.Raw = nested.Raw
		doc.Present = true
		return doc, nil
	case len(fields) == 0:
		doc.Raw = trimmed
		doc.Policy = &Policy{}
		doc.Present = true
		return doc, nil
	case !bare:
		return nil, fmt.Errorf("%w: document has neither Statement/Version nor a policy envelope", ErrPolicyMalformed)
	}
	var p Policy
	if err := json.Unmarshal(trimmed, &p); err != nil {
		if errors.Is(err, ErrPolicyMalformed) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrPolicyMalformed, err)
	}
	doc.Policy = &p
	doc.Raw = trimmed
	doc.Present = true
	return doc, nil
}

func policyPath(bucket string) string {
	return "/v1/s3/buckets/" + url.PathEscape(bucket) + "/policy"
}

func (c *Connection) getBucketPolicyDocument(ctx context.Context, bucket string) (*policyDocument, error) {
	var raw json.RawMessage
	hdr, err := c.DoJSON(ctx, http.MethodGet, policyPath(bucket), nil, nil, nil, &raw)
	if err != nil {
		return nil, err
	}
	doc, err := decodePolicyResponse(raw, hdr.Get(headerETag))
	if err != nil {
		return nil, fmt.Errorf("decode bucket policy for %q: %w", bucket, err)
	}
	return doc, nil
}

// GetBucketPolicy returns the policy document and the ETag exactly as Core
// supplied it (quotes preserved). A bucket without a policy returns an empty
// policy.
func (c *Connection) GetBucketPolicy(ctx context.Context, bucket string) (*Policy, string, error) {
	doc, err := c.getBucketPolicyDocument(ctx, bucket)
	if err != nil {
		return nil, "", err
	}
	if !doc.Present {
		return EmptyPolicy(), doc.ETag, nil
	}
	return doc.Policy, doc.ETag, nil
}

func EmptyPolicy() *Policy {
	return &Policy{Version: defaultPolicyVersion, Statement: []PolicyStatement{}}
}

// usableETag reports whether etag can serve as a strong If-Match validator.
// Weak validators never match under If-Match's strong comparison.
func usableETag(etag string) bool {
	etag = strings.TrimSpace(etag)
	return etag != "" && etag != "*" && !strings.ContainsAny(etag, ",\r\n") && !strings.HasPrefix(etag, "W/")
}

func sameETag(a, b string) bool {
	norm := func(s string) string {
		s = strings.TrimSpace(s)
		s = strings.TrimPrefix(s, "W/")
		return strings.Trim(s, `"`)
	}
	return norm(a) != "" && norm(a) == norm(b)
}

func (c *Connection) policyWritesUnconditionalOK() bool {
	return c.allowUnconditionalPolicyWrites
}

func (c *Connection) policyValidatorsKnownIneffective() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.policyValidatorsIneffective
}

func (c *Connection) markPolicyValidatorsIneffective() {
	c.mu.Lock()
	c.policyValidatorsIneffective = true
	c.mu.Unlock()
}

// RequirePolicyWriter refuses to infer compare-and-swap support from the
// presence of an ETag. An active stale PUT on a production bucket would
// itself risk an overwrite. Qualify on a disposable bucket instead.
func (c *Connection) RequirePolicyWriter() error {
	if c.policyWritesUnconditionalOK() {
		return nil
	}
	if !c.policyIfMatchVerified || c.policyValidatorsKnownIneffective() {
		return fmt.Errorf("%w: policy If-Match enforcement must be qualified on this Core build (QUMULO_POLICY_IF_MATCH_VERIFIED) or an exclusive writer configured", ErrConditionalWriteUnavailable)
	}
	return nil
}

// PutBucketPolicy never retries a ResourceSpecified rejection by removing
// a restriction, even when the SID resembles one generated by this driver.
func (c *Connection) PutBucketPolicy(ctx context.Context, bucket string, policy *Policy, etag string) error {
	if err := c.RequirePolicyWriter(); err != nil {
		return err
	}
	if !usableETag(etag) && !c.policyWritesUnconditionalOK() {
		return fmt.Errorf("%w: bucket %q policy has no usable ETag", ErrConditionalWriteUnavailable, bucket)
	}
	err := c.putBucketPolicy(ctx, bucket, policy, etag)
	if resourceSpecified(err) {
		return fmt.Errorf("%w: Core rejected Resource; refusing to strip policy restrictions", ErrPolicyMalformed)
	}
	return err
}

func (c *Connection) putBucketPolicy(ctx context.Context, bucket string, policy *Policy, etag string) error {
	hdrs := http.Header{}
	if usableETag(etag) {
		hdrs.Set(headerIfMatch, strings.TrimSpace(etag))
	}
	q := url.Values{}
	q.Set("allow-remove-self", "true")
	_, err := c.DoJSON(ctx, http.MethodPut, policyPath(bucket), q, hdrs, policy, nil)
	return err
}

func resourceSpecified(err error) bool {
	api, ok := AsAPIError(err)
	if !ok {
		return false
	}
	return strings.Contains(strings.ToLower(api.Description), "resourcespecified")
}

// Normalize object key order and whitespace, including nested RawMessages.
// Keep array order and exact numbers. Unexpected server rewrites fail closed.
func canonicalPolicyBytes(p *Policy) ([]byte, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return canonicalJSON(raw)
}

func canonicalJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

// MutateBucketPolicy performs a serialized, verified read-modify-write.
//
//   - The whole cycle holds a process-wide lock for (cluster, bucket), so
//     concurrent grants and revokes through any cached connection cannot
//     interleave.
//   - A mutation that changes nothing issues no PUT.
//   - The PUT carries the server's ETag verbatim in If-Match. Without a usable
//     ETag, or after Core was observed ignoring If-Match, the write is refused
//     unless AllowUnconditionalPolicyWrites was configured.
//   - A 412/409 conflict restarts from a fresh GET.
//   - Read-back must match the entire proposal. Only a complete return to
//     the previous document can be retried without accepting lost content.
func (c *Connection) MutateBucketPolicy(ctx context.Context, bucket string, mutate func(*Policy) error) error {
	unlock, err := c.lockObject(ctx, "policy", bucket)
	if err != nil {
		return err
	}
	defer unlock()

	var last error
	for attempt := 0; attempt < policyMutateAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(50*attempt) * time.Millisecond):
			}
		}
		doc, err := c.getBucketPolicyDocument(ctx, bucket)
		if err != nil {
			if api, ok := AsAPIError(err); ok && api.IsNotFound() {
				doc = &policyDocument{Policy: &Policy{}}
			} else {
				return err
			}
		}
		before, err := canonicalPolicyBytes(doc.Policy)
		if err != nil {
			return err
		}
		work := doc.Policy.Clone()
		if work == nil {
			work = &Policy{}
		}
		// Core 7.11 returns auth_id principals as local:<name>. Resolve
		// them in memory before the mutation inspects grant ownership.
		c.resolveLocalPrincipals(ctx, bucket, work)
		resolvedBefore, err := canonicalPolicyBytes(work)
		if err != nil {
			return err
		}
		if err := mutate(work); err != nil {
			if errors.Is(err, ErrPolicyUnchanged) {
				return nil
			}
			return err
		}
		after, err := canonicalPolicyBytes(work)
		if err != nil {
			return err
		}
		if bytes.Equal(before, after) || bytes.Equal(resolvedBefore, after) {
			return nil
		}

		// Refuse to overwrite any content that the typed representation
		// could not reproduce exactly, including explicit nulls or values
		// that would lose precision. A genuinely empty object has no content.
		if doc.Present {
			original, err := canonicalJSON(doc.Raw)
			if err != nil {
				return err
			}
			if !bytes.Equal(original, before) && string(original) != "{}" {
				return fmt.Errorf("%w: policy cannot be round-tripped without changes", ErrPolicyMalformed)
			}
		}
		if err := c.RequirePolicyWriter(); err != nil {
			return err
		}
		conditional := usableETag(doc.ETag) && !c.policyValidatorsKnownIneffective()
		if !conditional && !c.policyWritesUnconditionalOK() {
			reason := "Core returned no usable ETag for the policy"
			if c.policyValidatorsKnownIneffective() {
				reason = "Core was observed ignoring If-Match on policy writes"
			}
			return fmt.Errorf("%w: bucket %q: %s; refusing a blind overwrite that could lose concurrent grants or restore revoked access (set QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES only when this driver is the single coordinated policy writer)", ErrConditionalWriteUnavailable, bucket, reason)
		}
		etag := ""
		if conditional {
			etag = doc.ETag
		}
		if err := c.PutBucketPolicy(ctx, bucket, work, etag); err != nil {
			if api, ok := AsAPIError(err); ok && (api.IsPreconditionFailed() || api.StatusCode == http.StatusConflict) {
				last = err
				continue
			}
			return err
		}

		verify, err := c.getBucketPolicyDocument(ctx, bucket)
		if err != nil {
			return fmt.Errorf("verify bucket %q policy after write: %w", bucket, err)
		}
		if conditional && (!usableETag(verify.ETag) || sameETag(verify.ETag, doc.ETag)) {
			c.markPolicyValidatorsIneffective()
			if !c.policyWritesUnconditionalOK() {
				return fmt.Errorf("%w: policy validator missing or unchanged after PUT", ErrConditionalWriteUnavailable)
			}
		}
		if !verify.Present || verify.Envelope != doc.Envelope || verify.WrapperETag != doc.WrapperETag {
			return fmt.Errorf("%w: policy or response envelope changed after PUT", ErrPolicyMalformed)
		}
		actual, err := canonicalJSON(verify.Raw)
		if err != nil {
			return err
		}
		matches := bytes.Equal(actual, after)
		if !matches && !bytes.Equal(actual, before) {
			matches = policiesEquivalent(after, actual, c.loadPrincipalNames(ctx))
		}
		if !matches && bytes.Equal(actual, before) && policiesEquivalent(after, actual, c.loadPrincipalNames(ctx)) {
			// The stored document is unchanged and differs from the
			// proposal only by principal spelling, which Core 7.11 also
			// produces for a removed identity with the same name. Confirm
			// the proposed identities are the ones the stored statements
			// actually apply to.
			if err := c.verifyProposedPrincipals(ctx, bucket, work, verify.Policy); err != nil {
				return err
			}
			matches = true
		}
		if !matches {
			if bytes.Equal(actual, before) {
				last = fmt.Errorf("bucket %q policy reverted before verification", bucket)
				continue
			}
			// Never retry using a partially persisted document as the new
			// baseline. A missing Deny or ownership marker could go unnoticed.
			return fmt.Errorf("%w: bucket %q policy read-back differs from the complete proposal; inspect before retry", ErrPolicyMalformed, bucket)
		}
		return nil
	}
	if last == nil {
		last = errors.New("no attempt completed")
	}
	return fmt.Errorf("%w: bucket %q policy: %v", ErrConcurrentModification, bucket, last)
}

// QumuloPrincipal builds Principal: {"Qumulo": ["auth_id:<id>"]}.
//
// Never reference principals by name ("local:<name>"): Core 7.9.2.2
// resolves the name at PUT time and, after a same-named local user has been
// deleted and recreated, can canonicalize against the REMOVED identity —
// the stored principal then reads "local:" (empty) and matches nobody, so
// every S3 request 403s despite a well-formed grant. auth_id is
// unambiguous. Verified live on 7.9.2.2, 2026-08-17.
func QumuloPrincipal(authID string) json.RawMessage {
	b, _ := json.Marshal(map[string][]string{"Qumulo": {"auth_id:" + authID}})
	return b
}
