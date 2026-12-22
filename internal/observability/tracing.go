// Package observability provides zero-dependency OpenTelemetry-style tracing
// primitives for the Qumulo COSI/CSI drivers.
//
// The implementation intentionally uses only the Go standard library and
// google.golang.org/grpc (already a module dependency). It provides W3C
// TraceContext parsing/formatting, an in-process tracer/span model with strict
// attribute redaction, pluggable exporters (in-memory and OTLP/HTTP JSON), and
// a gRPC unary server tracing interceptor.
package observability

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const redactedValue = "[REDACTED]"

// ErrExporterShutdown is returned when spans are exported after an exporter
// has been shut down.
var ErrExporterShutdown = errors.New("observability: exporter is shut down")

// TraceContext is a W3C TraceContext traceparent value split into its
// components. TraceID is 32 lowercase hex characters, SpanID is 16 lowercase
// hex characters and Flags is 2 lowercase hex characters.
type TraceContext struct {
	TraceID      string `json:"trace_id"`
	SpanID       string `json:"span_id"`
	ParentID     string `json:"parent_id,omitempty"`
	ParentSpanID string `json:"parent_span_id,omitempty"`
	Flags        string `json:"flags"`
	TraceFlags   string `json:"trace_flags,omitempty"`
}

// ParseTraceparent parses a W3C traceparent header:
//
//	version-trace_id-parent_id-trace_flags
//
// Only version 00 is accepted. All fields must be lowercase hexadecimal and
// trace/span IDs must not be all zero.
func ParseTraceparent(header string) (TraceContext, error) {
	if header == "" {
		return TraceContext{}, fmt.Errorf("traceparent: empty header")
	}
	if header != strings.TrimSpace(header) {
		return TraceContext{}, fmt.Errorf("traceparent: whitespace is not allowed")
	}
	parts := strings.Split(header, "-")
	if len(parts) != 4 {
		return TraceContext{}, fmt.Errorf("traceparent: expected 4 dash-separated fields, got %d", len(parts))
	}
	version, traceID, parentID, flags := parts[0], parts[1], parts[2], parts[3]
	if version != "00" {
		return TraceContext{}, fmt.Errorf("traceparent: unsupported version %q", version)
	}
	if len(traceID) != 32 || !isLowerHex(traceID) {
		return TraceContext{}, fmt.Errorf("traceparent: invalid trace-id %q", traceID)
	}
	if len(parentID) != 16 || !isLowerHex(parentID) {
		return TraceContext{}, fmt.Errorf("traceparent: invalid parent-id %q", parentID)
	}
	if len(flags) != 2 || !isLowerHex(flags) {
		return TraceContext{}, fmt.Errorf("traceparent: invalid flags %q", flags)
	}
	if isAllZero(traceID) {
		return TraceContext{}, fmt.Errorf("traceparent: trace-id must not be all zero")
	}
	if isAllZero(parentID) {
		return TraceContext{}, fmt.Errorf("traceparent: parent-id must not be all zero")
	}
	return TraceContext{
		TraceID:      traceID,
		SpanID:       parentID,
		ParentID:     parentID,
		ParentSpanID: parentID,
		Flags:        flags,
		TraceFlags:   flags,
	}, nil
}

// FormatTraceparent formats a TraceContext as a canonical version-00 W3C
// traceparent header. Invalid contexts return the empty string.
func FormatTraceparent(tc TraceContext) string {
	flags := tc.Flags
	if flags == "" {
		flags = tc.TraceFlags
	}
	if flags == "" {
		flags = "00"
	}
	id := tc.SpanID
	if id == "" {
		id = tc.ParentID
	}
	if id == "" {
		id = tc.ParentSpanID
	}
	if len(tc.TraceID) != 32 || !isLowerHex(tc.TraceID) || isAllZero(tc.TraceID) {
		return ""
	}
	if len(id) != 16 || !isLowerHex(id) || isAllZero(id) {
		return ""
	}
	if len(flags) != 2 || !isLowerHex(flags) {
		return ""
	}
	return "00-" + tc.TraceID + "-" + id + "-" + flags
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isAllZero(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

type spanContextKey struct{}
type traceContextKey struct{}

// ContextWithSpan attaches span to ctx so child spans and handlers can find
// it. A nil ctx is treated as context.Background().
func ContextWithSpan(ctx context.Context, span *Span) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if span == nil {
		return ctx
	}
	return context.WithValue(ctx, spanContextKey{}, span)
}

// SpanFromContext returns the span attached to ctx, or nil.
func SpanFromContext(ctx context.Context) *Span {
	if ctx == nil {
		return nil
	}
	span, _ := ctx.Value(spanContextKey{}).(*Span)
	return span
}

// ContextWithTraceContext attaches a remote parent trace context to ctx.
func ContextWithTraceContext(ctx context.Context, tc TraceContext) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, traceContextKey{}, tc)
}

// TraceContextFromContext returns the remote trace context attached to ctx.
func TraceContextFromContext(ctx context.Context) (TraceContext, bool) {
	if ctx == nil {
		return TraceContext{}, false
	}
	tc, ok := ctx.Value(traceContextKey{}).(TraceContext)
	return tc, ok
}

// ContextWithTraceparent parses a traceparent header and attaches it to ctx.
func ContextWithTraceparent(ctx context.Context, traceparent string) (context.Context, error) {
	tc, err := ParseTraceparent(traceparent)
	if err != nil {
		return ctx, err
	}
	return ContextWithTraceContext(ctx, tc), nil
}

// StatusCode is a span status value.
type StatusCode string

const (
	StatusUnset StatusCode = "unset"
	StatusOK    StatusCode = "ok"
	StatusError StatusCode = "error"

	// Long-form aliases for callers that prefer the conventional prefix.
	StatusCodeUnset = StatusUnset
	StatusCodeOK    = StatusOK
	StatusCodeError = StatusError
)

// SpanKind describes the role of a span.
type SpanKind string

const (
	SpanKindInternal SpanKind = "internal"
	SpanKindServer   SpanKind = "server"
	SpanKindClient   SpanKind = "client"
	SpanKindProducer SpanKind = "producer"
	SpanKindConsumer SpanKind = "consumer"
)

// SpanEvent is a timestamped annotation on a span.
type SpanEvent struct {
	Name       string         `json:"name"`
	Time       time.Time      `json:"time"`
	Attributes map[string]any `json:"attributes,omitempty"`
}

// SpanError is an error recorded on a span.
type SpanError struct {
	Type       string         `json:"type,omitempty"`
	Message    string         `json:"message"`
	Time       time.Time      `json:"time"`
	Attributes map[string]any `json:"attributes,omitempty"`
}

// SpanData is the immutable snapshot delivered to span exporters.
type SpanData struct {
	TraceID           string         `json:"trace_id"`
	SpanID            string         `json:"span_id"`
	ParentSpanID      string         `json:"parent_span_id,omitempty"`
	Name              string         `json:"name"`
	Kind              SpanKind       `json:"kind,omitempty"`
	StartTime         time.Time      `json:"start_time"`
	EndTime           time.Time      `json:"end_time"`
	Attributes        map[string]any `json:"attributes,omitempty"`
	Events            []SpanEvent    `json:"events,omitempty"`
	Errors            []SpanError    `json:"errors,omitempty"`
	Status            StatusCode     `json:"status,omitempty"`
	StatusDescription string         `json:"status_description,omitempty"`
}

func (d SpanData) clone() SpanData {
	return sanitizeSpanData(d)
}

// sanitizeSpanData is the single redaction policy applied to every span
// snapshot before any exporter observes it. It covers attributes, events,
// error records and the status description so credential-bearing URLs,
// bearer tokens (including Qumulo's colon-delimited credential), key/value
// secrets and internal IPv4 addresses cannot leave the process through a
// trace exporter.
func sanitizeSpanData(d SpanData) SpanData {
	out := d
	out.Name = redactStringValue(d.Name)
	if d.Attributes != nil {
		out.Attributes = RedactAttributes(d.Attributes)
	}
	if d.Events != nil {
		out.Events = make([]SpanEvent, len(d.Events))
		for i, ev := range d.Events {
			ev.Name = redactStringValue(ev.Name)
			ev.Attributes = RedactAttributes(ev.Attributes)
			out.Events[i] = ev
		}
	}
	if d.Errors != nil {
		out.Errors = make([]SpanError, len(d.Errors))
		for i, e := range d.Errors {
			e.Type = allowlistedErrorType(e.Type)
			// Raw error text is never exported: it can carry credentials,
			// internal addresses or arbitrary backend response fragments.
			e.Message = ""
			e.Attributes = RedactAttributes(e.Attributes)
			out.Errors[i] = e
		}
	}
	out.StatusDescription = redactStringValue(d.StatusDescription)
	if out.Status == "" {
		out.Status = StatusUnset
	}
	return out
}

var (
	tracePrivateKeyRE = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	traceURLCredsRE   = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)([^/\s@]+)@`)
	traceBearerRE     = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=:%-]+`)
	traceAWSKeyRE     = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	traceSensitiveKV  = regexp.MustCompile(`(?i)((?:"?(?:[a-z0-9_.-]*(?:secret|token|password|passwd|credential|cookie|authorization|api[_ -]?key)|grant[_ -]?key|access[_ -]?key(?:[_ -]?id)?|secret[_ -]?access[_ -]?key)"?)\s*[:=]\s*)(?:(?:bearer|basic)\s+)?(?:"[^"]*"|'[^']*'|[^\s,;}\]]+)`)
	traceIPv4RE       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

func isCGNATIP(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
}

func redactStringValue(s string) string {
	if s == "" {
		return s
	}
	out := tracePrivateKeyRE.ReplaceAllString(s, "[REDACTED PRIVATE KEY]")
	out = traceURLCredsRE.ReplaceAllString(out, "${1}[REDACTED]@")
	out = traceSensitiveKV.ReplaceAllString(out, `${1}"[REDACTED]"`)
	out = traceBearerRE.ReplaceAllStringFunc(out, func(match string) string {
		parts := strings.SplitN(match, " ", 2)
		if len(parts) == 2 {
			return parts[0] + " [REDACTED]"
		}
		return "[REDACTED]"
	})
	out = traceAWSKeyRE.ReplaceAllString(out, "[REDACTED]")
	out = traceIPv4RE.ReplaceAllStringFunc(out, func(ip string) string {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			return ip
		}
		if parsed.IsPrivate() || parsed.IsLoopback() || parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() || parsed.IsUnspecified() || isCGNATIP(parsed) {
			return "[REDACTED_IP]"
		}
		return ip
	})
	return out
}

func redactValue(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64, uintptr,
		float32, float64:
		return v
	case string:
		return redactStringValue(x)
	case []byte:
		return []byte(redactStringValue(string(x)))
	case map[string]any:
		return RedactAttributes(x)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = redactValue(x[i])
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i := range x {
			out[i] = redactStringValue(x[i])
		}
		return out
	case error:
		return redactStringValue(x.Error())
	case fmt.Stringer:
		return redactStringValue(x.String())
	default:
		// Unknown non-numeric, non-boolean attribute types are never passed
		// through raw. Prefer JSON so structured sensitive fields keep their
		// key names for redaction, then fall back to fmt.Sprint.
		if raw, err := json.Marshal(x); err == nil && len(raw) > 0 && string(raw) != "null" && string(raw) != "{}" {
			return redactStringValue(string(raw))
		}
		return redactStringValue(fmt.Sprint(x))
	}
}

func cloneAttributeValue(v any) any {
	return redactValue(v)
}

// sensitiveAttributeTokens are matched case-insensitively after removing
// punctuation from attribute keys, so accessKey, access-key and access_key
// are all redacted.
var sensitiveAttributeTokens = []string{
	"secret",
	"token",
	"password",
	"authorization",
	"accesskey",
	"secretkey",
	"grantkey",
	"cookie",
	"credential",
}

// IsSensitiveAttributeKey reports whether key names secret or credential
// material and must be redacted automatically.
func IsSensitiveAttributeKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "" {
		return false
	}
	compact := strings.NewReplacer("_", "", "-", "", ".", "", " ", "").Replace(lower)
	for _, token := range sensitiveAttributeTokens {
		if strings.Contains(lower, token) || strings.Contains(compact, token) {
			return true
		}
	}
	return false
}

// RedactAttribute returns "[REDACTED]" for sensitive keys and applies the
// value redaction policy (credentials, bearer tokens, internal addresses) to
// ordinary keys.
func RedactAttribute(key string, value any) any {
	if IsSensitiveAttributeKey(key) {
		return redactedValue
	}
	return redactValue(value)
}

// RedactAttributes copies attrs applying RedactAttribute to every entry.
func RedactAttributes(attrs map[string]any) map[string]any {
	if attrs == nil {
		return nil
	}
	out := make(map[string]any, len(attrs))
	for k, v := range attrs {
		out[k] = RedactAttribute(k, v)
	}
	return out
}

var allowlistedErrorClasses = map[string]struct{}{
	"OK":                       {},
	"Canceled":                 {},
	"Unknown":                  {},
	"InvalidArgument":          {},
	"DeadlineExceeded":         {},
	"NotFound":                 {},
	"AlreadyExists":            {},
	"PermissionDenied":         {},
	"ResourceExhausted":        {},
	"FailedPrecondition":       {},
	"Aborted":                  {},
	"OutOfRange":               {},
	"Unimplemented":            {},
	"Internal":                 {},
	"Unavailable":              {},
	"DataLoss":                 {},
	"Unauthenticated":          {},
	"context.Canceled":         {},
	"context.DeadlineExceeded": {},
	"error":                    {},
}

func allowlistedErrorType(class string) string {
	class = strings.TrimSpace(class)
	if _, ok := allowlistedErrorClasses[class]; ok {
		return class
	}
	return "error"
}

func errorStatusCode(err error) (codes.Code, bool) {
	if err == nil {
		return codes.OK, false
	}
	if st, ok := status.FromError(err); ok {
		return st.Code(), true
	}
	return codes.Unknown, false
}

// safeErrorClass maps an error to a bounded, allowlisted class without
// exposing its raw message.
func safeErrorClass(err error) string {
	if err == nil {
		return ""
	}
	if code, ok := errorStatusCode(err); ok {
		return allowlistedErrorType(code.String())
	}
	switch {
	case errors.Is(err, context.Canceled):
		return "context.Canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "context.DeadlineExceeded"
	default:
		return "error"
	}
}

// Span records one traced operation.
type Span struct {
	tracer       *Tracer
	tc           TraceContext
	parentSpanID string
	name         string
	kind         SpanKind

	mu                sync.Mutex
	start             time.Time
	end               time.Time
	ended             bool
	attributes        map[string]any
	events            []SpanEvent
	errors            []SpanError
	status            StatusCode
	statusDescription string
}

// SpanContext returns the immutable trace context identifying this span.
func (s *Span) SpanContext() TraceContext {
	if s == nil {
		return TraceContext{}
	}
	return s.tc
}

// TraceID returns this span's trace ID.
func (s *Span) TraceID() string {
	if s == nil {
		return ""
	}
	return s.tc.TraceID
}

// SpanID returns this span's span ID.
func (s *Span) SpanID() string {
	if s == nil {
		return ""
	}
	return s.tc.SpanID
}

// ParentSpanID returns the parent span ID, or empty for a root span.
func (s *Span) ParentSpanID() string {
	if s == nil {
		return ""
	}
	return s.parentSpanID
}

// Name returns the span name.
func (s *Span) Name() string {
	if s == nil {
		return ""
	}
	return s.name
}

// Kind returns the span kind.
func (s *Span) Kind() SpanKind {
	if s == nil {
		return ""
	}
	return s.kind
}

// StartTime returns when the span started.
func (s *Span) StartTime() time.Time {
	if s == nil {
		return time.Time{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.start
}

// EndTime returns when the span ended, or the zero time while still recording.
func (s *Span) EndTime() time.Time {
	if s == nil {
		return time.Time{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.end
}

// Ended reports whether End has been called.
func (s *Span) Ended() bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ended
}

// SpanContextData returns a snapshot of the span's current state without
// ending it.
func (s *Span) Snapshot() SpanData {
	if s == nil {
		return SpanData{Status: StatusUnset}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotLocked(time.Time{})
}

func (s *Span) snapshotLocked(end time.Time) SpanData {
	endTime := s.end
	if endTime.IsZero() {
		endTime = end
	}
	out := SpanData{
		TraceID:           s.tc.TraceID,
		SpanID:            s.tc.SpanID,
		ParentSpanID:      s.parentSpanID,
		Name:              s.name,
		Kind:              s.kind,
		StartTime:         s.start,
		EndTime:           endTime,
		Attributes:        make(map[string]any, len(s.attributes)),
		Events:            make([]SpanEvent, len(s.events)),
		Errors:            make([]SpanError, len(s.errors)),
		Status:            s.status,
		StatusDescription: s.statusDescription,
	}
	if out.Status == "" {
		out.Status = StatusUnset
	}
	for k, v := range s.attributes {
		out.Attributes[k] = cloneAttributeValue(v)
	}
	for i := range s.events {
		out.Events[i] = cloneSpanEvent(s.events[i])
	}
	for i := range s.errors {
		out.Errors[i] = cloneSpanError(s.errors[i])
	}
	return sanitizeSpanData(out)
}

func cloneSpanEvent(ev SpanEvent) SpanEvent {
	out := ev
	out.Name = redactStringValue(ev.Name)
	if ev.Attributes != nil {
		out.Attributes = RedactAttributes(ev.Attributes)
	}
	return out
}

func cloneSpanError(e SpanError) SpanError {
	out := e
	out.Type = allowlistedErrorType(e.Type)
	out.Message = ""
	if e.Attributes != nil {
		out.Attributes = RedactAttributes(e.Attributes)
	}
	return out
}

// SetAttribute sets one span attribute, redacting sensitive keys.
func (s *Span) SetAttribute(key string, value any) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return
	}
	if s.attributes == nil {
		s.attributes = make(map[string]any)
	}
	s.attributes[key] = RedactAttribute(key, value)
}

// SetAttributes sets multiple span attributes, redacting sensitive keys.
func (s *Span) SetAttributes(attrs map[string]any) {
	if s == nil {
		return
	}
	for k, v := range attrs {
		s.SetAttribute(k, v)
	}
}

// Attributes returns a defensive copy of the span attributes.
func (s *Span) Attributes() map[string]any {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]any, len(s.attributes))
	for k, v := range s.attributes {
		out[k] = cloneAttributeValue(v)
	}
	return out
}

// RecordError records an error as a timestamped error event on the span. Only
// an allowlisted error class and, for gRPC status errors, the status code are
// exported; raw error text is omitted because backend errors can contain
// credential-bearing URLs or internal addresses.
func (s *Span) RecordError(err error) {
	if s == nil || err == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return
	}
	now := time.Now()
	if s.tracer != nil {
		if clock := s.tracer.clock(); clock != nil {
			now = clock()
		}
	}
	class := safeErrorClass(err)
	attrs := map[string]any{
		"exception.type": class,
	}
	if code, ok := errorStatusCode(err); ok {
		attrs["rpc.grpc.status_code"] = code.String()
	}
	s.errors = append(s.errors, SpanError{
		Type:       class,
		Message:    "",
		Time:       now,
		Attributes: attrs,
	})
	s.events = append(s.events, SpanEvent{
		Name:       "exception",
		Time:       now,
		Attributes: attrs,
	})
}

// SetStatus sets the span status. code may be a StatusCode or string value
// such as "ok", "error", "unset", "STATUS_CODE_OK" or "STATUS_CODE_ERROR".
func (s *Span) SetStatus(code any, description ...string) {
	if s == nil {
		return
	}
	normalized := normalizeStatusCode(code)
	desc := ""
	if len(description) > 0 {
		desc = description[0]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return
	}
	s.status = normalized
	s.statusDescription = redactStringValue(desc)
}

func normalizeStatusCode(code any) StatusCode {
	switch v := code.(type) {
	case StatusCode:
		return normalizeStatusString(string(v))
	case string:
		return normalizeStatusString(v)
	case int:
		switch v {
		case 0:
			return StatusUnset
		case 1:
			return StatusOK
		case 2:
			return StatusError
		default:
			return StatusUnset
		}
	case codes.Code:
		if v == codes.OK {
			return StatusOK
		}
		return StatusError
	case error:
		if v == nil {
			return StatusOK
		}
		return StatusError
	default:
		return normalizeStatusString(fmt.Sprintf("%v", v))
	}
}

func normalizeStatusString(v string) StatusCode {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "unset", "status_code_unset", "none", "0":
		return StatusUnset
	case "ok", "status_code_ok", "1", "success":
		return StatusOK
	case "error", "status_code_error", "2", "failed", "failure":
		return StatusError
	default:
		return StatusCode(strings.ToLower(strings.TrimSpace(v)))
	}
}

// Status returns the span status.
func (s *Span) Status() StatusCode {
	if s == nil {
		return StatusUnset
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status == "" {
		return StatusUnset
	}
	return s.status
}

// StatusDescription returns the span status description.
func (s *Span) StatusDescription() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusDescription
}

// Events returns a defensive copy of the span events.
func (s *Span) Events() []SpanEvent {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SpanEvent, len(s.events))
	for i := range s.events {
		out[i] = cloneSpanEvent(s.events[i])
	}
	return out
}

// Errors returns a defensive copy of the recorded errors.
func (s *Span) Errors() []SpanError {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SpanError, len(s.errors))
	for i := range s.errors {
		out[i] = cloneSpanError(s.errors[i])
	}
	return out
}

// End completes the span and exports it exactly once.
func (s *Span) End() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return
	}
	now := time.Now()
	var exporter SpanExporter
	if s.tracer != nil {
		if clock := s.tracer.clock(); clock != nil {
			now = clock()
		}
	}
	s.end = now
	s.ended = true
	data := s.snapshotLocked(now)
	if s.tracer != nil {
		exporter = s.tracer.Exporter()
	}
	s.mu.Unlock()

	if exporter != nil {
		_ = exporter.ExportSpans(context.Background(), []SpanData{data})
	}
}

// SpanOption customizes StartSpan.
type SpanOption func(*spanConfig)

type spanConfig struct {
	kind       SpanKind
	attributes map[string]any
	parent     *TraceContext
	start      *time.Time
}

// WithAttribute sets one initial span attribute.
func WithAttribute(key string, value any) SpanOption {
	return func(c *spanConfig) {
		if c.attributes == nil {
			c.attributes = make(map[string]any)
		}
		c.attributes[key] = value
	}
}

// WithAttributes sets initial span attributes.
func WithAttributes(attrs map[string]any) SpanOption {
	return func(c *spanConfig) {
		if len(attrs) == 0 {
			return
		}
		if c.attributes == nil {
			c.attributes = make(map[string]any, len(attrs))
		}
		for k, v := range attrs {
			c.attributes[k] = v
		}
	}
}

// WithKind sets the span kind.
func WithKind(kind SpanKind) SpanOption {
	return func(c *spanConfig) {
		if kind != "" {
			c.kind = kind
		}
	}
}

// WithSpanKind is an alias for WithKind.
func WithSpanKind(kind SpanKind) SpanOption { return WithKind(kind) }

// WithParent overrides the parent trace context for the new span.
func WithParent(tc TraceContext) SpanOption {
	return func(c *spanConfig) {
		cp := tc
		c.parent = &cp
	}
}

// WithStartTime overrides the span start timestamp.
func WithStartTime(t time.Time) SpanOption {
	return func(c *spanConfig) {
		if !t.IsZero() {
			cp := t
			c.start = &cp
		}
	}
}

// SpanExporter receives completed spans.
type SpanExporter interface {
	ExportSpans(ctx context.Context, spans []SpanData) error
	Shutdown(ctx context.Context) error
}

const DefaultMemorySpanExporterCapacity = 1024

// MemorySpanExporter is a race-safe, bounded in-memory exporter for tests and
// local diagnostics. Once capacity is reached, the oldest spans are discarded
// so enabling the memory exporter cannot grow process memory without limit.
type MemorySpanExporter struct {
	mu       sync.Mutex
	spans    []SpanData
	capacity int
	dropped  uint64
	closed   bool
}

// NewMemorySpanExporter returns an empty exporter bounded to
// DefaultMemorySpanExporterCapacity spans.
func NewMemorySpanExporter() *MemorySpanExporter {
	return NewMemorySpanExporterWithCapacity(DefaultMemorySpanExporterCapacity)
}

// NewMemorySpanExporterWithCapacity returns an empty exporter that retains at
// most capacity spans. Non-positive capacities select the safe default.
func NewMemorySpanExporterWithCapacity(capacity int) *MemorySpanExporter {
	if capacity <= 0 {
		capacity = DefaultMemorySpanExporterCapacity
	}
	return &MemorySpanExporter{capacity: capacity, spans: make([]SpanData, 0, capacity)}
}

// ExportSpans stores copies of spans, evicting the oldest spans at the hard
// capacity. DroppedSpans reports the number evicted.
func (m *MemorySpanExporter) ExportSpans(ctx context.Context, spans []SpanData) error {
	if m == nil {
		return nil
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrExporterShutdown
	}
	capacity := m.capacity
	if capacity <= 0 {
		capacity = DefaultMemorySpanExporterCapacity
	}
	for _, span := range spans {
		if len(m.spans) >= capacity {
			drop := len(m.spans) - capacity + 1
			for i := 0; i < drop; i++ {
				m.spans[i] = SpanData{}
			}
			copy(m.spans, m.spans[drop:])
			m.spans = m.spans[:len(m.spans)-drop]
			m.dropped += uint64(drop)
		}
		m.spans = append(m.spans, span.clone())
	}
	return nil
}

// DroppedSpans returns the number of spans evicted at the capacity bound.
func (m *MemorySpanExporter) DroppedSpans() uint64 {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dropped
}

// Capacity returns the maximum number of retained spans.
func (m *MemorySpanExporter) Capacity() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.capacity <= 0 {
		return DefaultMemorySpanExporterCapacity
	}
	return m.capacity
}

// Spans returns a defensive copy of exported spans.
func (m *MemorySpanExporter) Spans() []SpanData {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SpanData, len(m.spans))
	for i := range m.spans {
		out[i] = m.spans[i].clone()
	}
	return out
}

// Len returns the number of exported spans.
func (m *MemorySpanExporter) Len() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.spans)
}

// Reset clears exported spans without closing the exporter.
func (m *MemorySpanExporter) Reset() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.spans = nil
	m.mu.Unlock()
}

// Shutdown marks the exporter closed and discards no already stored spans.
func (m *MemorySpanExporter) Shutdown(ctx context.Context) error {
	if m == nil {
		return nil
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	return nil
}

// Tracer creates spans and delivers completed spans to an exporter.
type Tracer struct {
	mu          sync.RWMutex
	exporter    SpanExporter
	serviceName string
	now         func() time.Time
}

// TracerOption customizes tracer construction.
type TracerOption func(*Tracer)

// WithExporter configures the tracer's span exporter.
func WithExporter(exporter SpanExporter) TracerOption {
	return func(t *Tracer) {
		t.exporter = exporter
	}
}

// WithServiceName configures the service.name resource attribute.
func WithServiceName(name string) TracerOption {
	return func(t *Tracer) {
		t.serviceName = name
	}
}

// WithClock overrides the tracer clock (primarily for tests).
func WithClock(now func() time.Time) TracerOption {
	return func(t *Tracer) {
		if now != nil {
			t.now = now
		}
	}
}

// TracerConfig configures a Tracer.
type TracerConfig struct {
	Exporter    SpanExporter
	ServiceName string
	Clock       func() time.Time
}

// NewTracer constructs a Tracer. It accepts a SpanExporter, *TracerConfig,
// TracerConfig, TracerOption values, or a string service name in any mix.
func NewTracer(args ...any) *Tracer {
	t := &Tracer{serviceName: "cosi-driver-qumulo", now: time.Now}
	for _, arg := range args {
		switch v := arg.(type) {
		case nil:
		case SpanExporter:
			t.exporter = v
		case TracerOption:
			if v != nil {
				v(t)
			}
		case TracerConfig:
			if v.Exporter != nil {
				t.exporter = v.Exporter
			}
			if v.ServiceName != "" {
				t.serviceName = v.ServiceName
			}
			if v.Clock != nil {
				t.now = v.Clock
			}
		case *TracerConfig:
			if v != nil {
				if v.Exporter != nil {
					t.exporter = v.Exporter
				}
				if v.ServiceName != "" {
					t.serviceName = v.ServiceName
				}
				if v.Clock != nil {
					t.now = v.Clock
				}
			}
		case string:
			if v != "" {
				t.serviceName = v
			}
		}
	}
	return t
}

// SetExporter replaces the tracer's exporter safely for concurrent spans.
func (t *Tracer) SetExporter(exporter SpanExporter) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.exporter = exporter
	t.mu.Unlock()
}

// Exporter returns the configured exporter snapshot.
func (t *Tracer) Exporter() SpanExporter {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	exporter := t.exporter
	t.mu.RUnlock()
	return exporter
}

func (t *Tracer) clock() func() time.Time {
	if t == nil {
		return nil
	}
	return t.now
}

// ServiceName returns the configured service name.
func (t *Tracer) ServiceName() string {
	if t == nil {
		return ""
	}
	if t.serviceName == "" {
		return "cosi-driver-qumulo"
	}
	return t.serviceName
}

// Shutdown shuts down the tracer's exporter, if any.
func (t *Tracer) Shutdown(ctx context.Context) error {
	if t == nil {
		return nil
	}
	exporter := t.Exporter()
	if exporter == nil {
		return nil
	}
	return exporter.Shutdown(ctx)
}

// StartSpan starts a new span. The parent is resolved from opts, then the
// current span or remote trace context in ctx, otherwise a new trace is
// started. The span is returned and should be attached with ContextWithSpan
// and ended with End.
func (t *Tracer) StartSpan(ctx context.Context, name string, opts ...SpanOption) *Span {
	if t == nil {
		t = defaultTracer
	}
	cfg := spanConfig{kind: SpanKindInternal}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	parentTraceID := ""
	parentSpanID := ""
	flags := "01"
	if cfg.parent != nil {
		parentTraceID = cfg.parent.TraceID
		parentSpanID = cfg.parent.SpanID
		if parentSpanID == "" {
			parentSpanID = cfg.parent.ParentID
		}
		flags = cfg.parent.Flags
		if flags == "" {
			flags = "00"
		}
	} else if parentSpan := SpanFromContext(ctx); parentSpan != nil {
		pc := parentSpan.SpanContext()
		parentTraceID = pc.TraceID
		parentSpanID = pc.SpanID
		if pc.Flags != "" {
			flags = pc.Flags
		}
	} else if tc, ok := TraceContextFromContext(ctx); ok {
		parentTraceID = tc.TraceID
		parentSpanID = tc.SpanID
		if parentSpanID == "" {
			parentSpanID = tc.ParentID
		}
		if parentSpanID == "" {
			parentSpanID = tc.ParentSpanID
		}
		flags = tc.Flags
		if flags == "" {
			flags = tc.TraceFlags
		}
		if flags == "" {
			flags = "00"
		}
	}
	if !isValidTraceID(parentTraceID) {
		parentTraceID = ""
		parentSpanID = ""
		flags = "01"
	}
	if parentTraceID == "" {
		parentTraceID = newTraceID()
	}
	spanID := newSpanID()
	start := time.Now()
	if t.now != nil {
		start = t.now()
	}
	if cfg.start != nil {
		start = *cfg.start
	}
	span := &Span{
		tracer:     t,
		tc:         TraceContext{TraceID: parentTraceID, SpanID: spanID, Flags: flags},
		name:       name,
		kind:       cfg.kind,
		start:      start,
		attributes: make(map[string]any),
		status:     StatusUnset,
	}
	for k, v := range cfg.attributes {
		span.attributes[k] = RedactAttribute(k, v)
	}
	// Store the parent ID separately from the span's own context so children
	// created from this span inherit the right trace ID and parent span ID.
	span.parentSpanID = parentSpanID
	return span
}

func isValidTraceID(id string) bool {
	return len(id) == 32 && isLowerHex(id) && !isAllZero(id)
}

func isValidSpanID(id string) bool {
	return len(id) == 16 && isLowerHex(id) && !isAllZero(id)
}

var fallbackCounter atomic.Uint64

func randomHex(bytesLen int) string {
	b := make([]byte, bytesLen)
	if _, err := rand.Read(b); err == nil {
		// Ensure the generated ID is not all zero.
		allZero := true
		for _, x := range b {
			if x != 0 {
				allZero = false
				break
			}
		}
		if !allZero {
			return hex.EncodeToString(b)
		}
	}
	n := fallbackCounter.Add(1)
	s := fmt.Sprintf("%016x%016x", uint64(time.Now().UnixNano()), n)
	if bytesLen == 8 {
		return s[len(s)-16:]
	}
	return s
}

func newTraceID() string { return randomHex(16) }
func newSpanID() string  { return randomHex(8) }

// Package-level helpers use a process-default tracer with no exporter.

var defaultTracer = NewTracer()

// StartSpan starts a span on the default tracer.
func StartSpan(ctx context.Context, name string, opts ...SpanOption) *Span {
	return defaultTracer.StartSpan(ctx, name, opts...)
}

// DefaultTracer returns the package-default tracer.
func DefaultTracer() *Tracer { return defaultTracer }

// OTLPHTTPExporterConfig configures the OTLP/HTTP JSON exporter.
type OTLPHTTPExporterConfig struct {
	Endpoint           string
	ServiceName        string
	Headers            map[string]string
	Timeout            time.Duration
	BatchSize          int
	FlushInterval      time.Duration
	QueueSize          int
	MaxQueueSize       int
	TLSConfig          *tls.Config
	HTTPClient         *http.Client
	InsecureSkipVerify bool
	CABundlePEM        []byte
	CAFile             string
}

// Aliases for callers that use shorter config type names.
type OTLPHTTPConfig = OTLPHTTPExporterConfig
type OTLPConfig = OTLPHTTPExporterConfig

// OTLPHTTPOption customizes OTLPHTTPExporterConfig.
type OTLPHTTPOption func(*OTLPHTTPExporterConfig)

// WithOTLPEndpoint sets the collector endpoint.
func WithOTLPEndpoint(endpoint string) OTLPHTTPOption {
	return func(c *OTLPHTTPExporterConfig) { c.Endpoint = endpoint }
}

// WithOTLPHeaders sets additional HTTP headers sent with OTLP exports.
func WithOTLPHeaders(headers map[string]string) OTLPHTTPOption {
	return func(c *OTLPHTTPExporterConfig) { c.Headers = headers }
}

// WithOTLPBatchSize sets the maximum spans per batch.
func WithOTLPBatchSize(n int) OTLPHTTPOption {
	return func(c *OTLPHTTPExporterConfig) { c.BatchSize = n }
}

// WithOTLPQueueSize sets the bounded span queue capacity.
func WithOTLPQueueSize(n int) OTLPHTTPOption {
	return func(c *OTLPHTTPExporterConfig) { c.QueueSize = n }
}

// WithOTLPFlushInterval sets the periodic batch flush interval.
func WithOTLPFlushInterval(d time.Duration) OTLPHTTPOption {
	return func(c *OTLPHTTPExporterConfig) { c.FlushInterval = d }
}

// OTLPHTTPExporter exports spans as OTLP/HTTP JSON to a collector.
type OTLPHTTPExporter struct {
	cfg      OTLPHTTPExporterConfig
	endpoint string
	client   *http.Client

	headersMu sync.RWMutex
	headers   map[string]string

	mu          sync.RWMutex
	closed      bool
	shutdownErr error
	queue       chan SpanData
	flush       chan flushRequest
	done        chan struct{}

	dropped   atomic.Uint64
	exported  atomic.Uint64
	failed    atomic.Uint64
	rejected  atomic.Uint64
	closeOnce sync.Once
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func denyOTLPRedirects(*http.Request, []*http.Request) error {
	return errors.New("observability: OTLP exporter redirects are disabled")
}

type flushRequest struct {
	ctx  context.Context
	resp chan error
}

// NewOTLPHTTPExporter constructs a bounded-queue OTLP/HTTP exporter. It
// accepts an OTLPHTTPExporterConfig value/pointer, an endpoint string, and/or
// OTLPHTTPOption values.
func NewOTLPHTTPExporter(args ...any) (*OTLPHTTPExporter, error) {
	cfg := OTLPHTTPExporterConfig{}
	for _, arg := range args {
		switch v := arg.(type) {
		case nil:
		case OTLPHTTPExporterConfig:
			cfg = mergeOTLPConfig(cfg, v)
		case *OTLPHTTPExporterConfig:
			if v != nil {
				cfg = mergeOTLPConfig(cfg, *v)
			}
		case OTLPHTTPOption:
			if v != nil {
				v(&cfg)
			}
		case string:
			if v != "" {
				cfg.Endpoint = v
			}
		default:
			return nil, fmt.Errorf("observability: unsupported OTLP exporter argument %T", arg)
		}
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 64
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 500 * time.Millisecond
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = cfg.MaxQueueSize
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 512
	}
	if cfg.ServiceName == "" {
		cfg.ServiceName = "cosi-driver-qumulo"
	}

	rawEndpoint := strings.TrimSpace(cfg.Endpoint)
	if rawEndpoint == "" {
		return nil, fmt.Errorf("observability: OTLP endpoint is required")
	}
	if !strings.Contains(rawEndpoint, "://") {
		rawEndpoint = "https://" + rawEndpoint
	}
	u, err := url.Parse(rawEndpoint)
	if err != nil {
		return nil, fmt.Errorf("observability: invalid OTLP endpoint: %w", err)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("observability: OTLP endpoint has no hostname")
	}
	if u.User != nil {
		return nil, fmt.Errorf("observability: OTLP endpoint must not contain credentials")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return nil, fmt.Errorf("observability: OTLP endpoint must not contain a query")
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return nil, fmt.Errorf("observability: OTLP endpoint must not contain a fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	loopback := isLoopbackHost(u.Hostname())
	switch scheme {
	case "https":
	case "http":
		if !loopback {
			return nil, fmt.Errorf("observability: OTLP endpoint must use HTTPS (plain HTTP is allowed only for loopback tests)")
		}
	default:
		return nil, fmt.Errorf("observability: OTLP endpoint must use HTTPS")
	}
	if scheme == "https" && !loopback && cfg.InsecureSkipVerify {
		return nil, fmt.Errorf("observability: OTLP endpoint requires verified HTTPS in production")
	}
	basePath := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(basePath, "/v1/traces") {
		basePath += "/v1/traces"
	}
	u.Path = basePath
	u.RawPath = ""
	cfg.Headers = cloneStringMap(cfg.Headers)
	exporter := &OTLPHTTPExporter{
		cfg:      cfg,
		endpoint: u.String(),
		headers:  cloneStringMap(cfg.Headers),
		queue:    make(chan SpanData, cfg.QueueSize),
		flush:    make(chan flushRequest, 1),
		done:     make(chan struct{}),
	}
	if cfg.HTTPClient != nil {
		client, clientErr := cloneOTLPClient(cfg.HTTPClient, cfg, u.Hostname(), loopback)
		if clientErr != nil {
			return nil, clientErr
		}
		exporter.client = client
	} else {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if cfg.TLSConfig != nil {
			tlsCfg = cfg.TLSConfig.Clone()
			if tlsCfg.MinVersion < tls.VersionTLS12 {
				tlsCfg.MinVersion = tls.VersionTLS12
			}
		}
		if cfg.InsecureSkipVerify {
			tlsCfg.InsecureSkipVerify = true //nolint:gosec // explicit opt-in, loopback only above
		}
		var caPEM []byte
		if len(cfg.CABundlePEM) > 0 {
			caPEM = append(caPEM, cfg.CABundlePEM...)
		}
		if strings.TrimSpace(cfg.CAFile) != "" {
			filePEM, readErr := os.ReadFile(cfg.CAFile)
			if readErr != nil {
				return nil, fmt.Errorf("observability: read OTLP CA file: %w", readErr)
			}
			caPEM = append(caPEM, filePEM...)
		}
		if len(caPEM) > 0 {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return nil, fmt.Errorf("observability: parse OTLP CA bundle PEM")
			}
			tlsCfg.RootCAs = pool
		}
		transport := &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   8,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			TLSClientConfig:       tlsCfg,
		}
		exporter.client = &http.Client{Transport: transport, Timeout: cfg.Timeout, CheckRedirect: denyOTLPRedirects}
	}
	go exporter.run()
	return exporter, nil
}

// cloneOTLPClient returns a private copy of base with redirects disabled and
// the configured TLS minimum enforced. The caller's client and transport are
// never mutated.
func cloneOTLPClient(base *http.Client, cfg OTLPHTTPExporterConfig, host string, loopback bool) (*http.Client, error) {
	cp := *base
	cp.CheckRedirect = denyOTLPRedirects
	if cp.Timeout <= 0 {
		cp.Timeout = cfg.Timeout
	}
	switch tr := base.Transport.(type) {
	case nil:
		def, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			cp.Transport = &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
			return &cp, nil
		}
		cloned := def.Clone()
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if loopback && cfg.InsecureSkipVerify {
			tlsCfg.InsecureSkipVerify = true //nolint:gosec // explicit loopback test opt-in
		}
		cloned.TLSClientConfig = tlsCfg
		cp.Transport = cloned
	case *http.Transport:
		cloned := tr.Clone()
		if cloned.TLSClientConfig == nil {
			cloned.TLSClientConfig = &tls.Config{}
		} else {
			cloned.TLSClientConfig = cloned.TLSClientConfig.Clone()
		}
		if cloned.TLSClientConfig.MinVersion < tls.VersionTLS12 {
			cloned.TLSClientConfig.MinVersion = tls.VersionTLS12
		}
		if !loopback && (cfg.InsecureSkipVerify || cloned.TLSClientConfig.InsecureSkipVerify) {
			return nil, fmt.Errorf("observability: OTLP endpoint requires verified HTTPS in production")
		}
		if cloned.TLSClientConfig.ServerName == "" {
			cloned.TLSClientConfig.ServerName = host
		}
		cp.Transport = cloned
	}
	return &cp, nil
}

func mergeOTLPConfig(base, overlay OTLPHTTPExporterConfig) OTLPHTTPExporterConfig {
	if overlay.Endpoint != "" {
		base.Endpoint = overlay.Endpoint
	}
	if overlay.ServiceName != "" {
		base.ServiceName = overlay.ServiceName
	}
	if overlay.Headers != nil {
		base.Headers = overlay.Headers
	}
	if overlay.Timeout != 0 {
		base.Timeout = overlay.Timeout
	}
	if overlay.BatchSize != 0 {
		base.BatchSize = overlay.BatchSize
	}
	if overlay.FlushInterval != 0 {
		base.FlushInterval = overlay.FlushInterval
	}
	if overlay.QueueSize != 0 {
		base.QueueSize = overlay.QueueSize
	}
	if overlay.MaxQueueSize != 0 {
		base.MaxQueueSize = overlay.MaxQueueSize
	}
	if overlay.TLSConfig != nil {
		base.TLSConfig = overlay.TLSConfig
	}
	if overlay.HTTPClient != nil {
		base.HTTPClient = overlay.HTTPClient
	}
	if overlay.InsecureSkipVerify {
		base.InsecureSkipVerify = true
	}
	if overlay.CABundlePEM != nil {
		base.CABundlePEM = overlay.CABundlePEM
	}
	if overlay.CAFile != "" {
		base.CAFile = overlay.CAFile
	}
	return base
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// SetHeaders replaces the HTTP headers sent with OTLP exports. The map is
// copied under a lock so credential refreshes cannot race an in-flight batch.
func (e *OTLPHTTPExporter) SetHeaders(headers map[string]string) {
	if e == nil {
		return
	}
	e.headersMu.Lock()
	e.headers = cloneStringMap(headers)
	e.headersMu.Unlock()
}

// Headers returns a copy of the current HTTP export headers.
func (e *OTLPHTTPExporter) Headers() map[string]string {
	if e == nil {
		return nil
	}
	e.headersMu.RLock()
	out := cloneStringMap(e.headers)
	e.headersMu.RUnlock()
	return out
}

func (e *OTLPHTTPExporter) headersSnapshot() map[string]string {
	if e == nil {
		return nil
	}
	e.headersMu.RLock()
	out := cloneStringMap(e.headers)
	e.headersMu.RUnlock()
	return out
}

// ExportSpans enqueues spans for asynchronous batched export. When the bounded
// queue is full the spans are dropped and the drop counter is incremented.
func (e *OTLPHTTPExporter) ExportSpans(ctx context.Context, spans []SpanData) error {
	if e == nil {
		return nil
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	e.mu.RLock()
	if e.closed {
		e.mu.RUnlock()
		return ErrExporterShutdown
	}
	for _, span := range spans {
		select {
		case e.queue <- span.clone():
		default:
			e.dropped.Add(1)
		}
	}
	e.mu.RUnlock()
	return nil
}

// Flush waits for queued and pending spans to be exported. The lifecycle lock
// is only held long enough to observe the closed flag; submitting the barrier
// and waiting for its result both honor ctx and shutdown without blocking
// Shutdown on a full barrier channel.
func (e *OTLPHTTPExporter) Flush(ctx context.Context) error {
	if e == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.mu.RLock()
	closed := e.closed
	e.mu.RUnlock()
	if closed {
		return ErrExporterShutdown
	}
	req := flushRequest{ctx: ctx, resp: make(chan error, 1)}
	select {
	case e.flush <- req:
	case <-e.done:
		return ErrExporterShutdown
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-req.resp:
		return err
	case <-e.done:
		// Prefer a result that arrived concurrently with shutdown.
		select {
		case err := <-req.resp:
			return err
		default:
			return ErrExporterShutdown
		}
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Shutdown flushes pending spans and stops the exporter gracefully, respecting
// ctx for the shutdown wait. The final drain result (for example a failed
// batch POST) is returned to callers.
func (e *OTLPHTTPExporter) Shutdown(ctx context.Context) error {
	if e == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.mu.Lock()
	if !e.closed {
		e.closed = true
		close(e.queue)
	}
	e.mu.Unlock()
	select {
	case <-e.done:
		e.mu.RLock()
		err := e.shutdownErr
		e.mu.RUnlock()
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// DroppedSpans returns the number of spans dropped because the queue was full.
func (e *OTLPHTTPExporter) DroppedSpans() uint64 {
	if e == nil {
		return 0
	}
	return e.dropped.Load()
}

// Dropped is an alias for DroppedSpans.
func (e *OTLPHTTPExporter) Dropped() uint64 { return e.DroppedSpans() }

// DropCount is an alias for DroppedSpans.
func (e *OTLPHTTPExporter) DropCount() uint64 { return e.DroppedSpans() }

// DroppedCount is an alias for DroppedSpans.
func (e *OTLPHTTPExporter) DroppedCount() uint64 { return e.DroppedSpans() }

// ExportedSpans returns the number of spans successfully posted.
func (e *OTLPHTTPExporter) ExportedSpans() uint64 {
	if e == nil {
		return 0
	}
	return e.exported.Load()
}

// FailedExports returns the number of failed batch POSTs.
func (e *OTLPHTTPExporter) FailedExports() uint64 {
	if e == nil {
		return 0
	}
	return e.failed.Load()
}

// RejectedSpans returns the number of spans a collector explicitly rejected in
// a partial-success OTLP response.
func (e *OTLPHTTPExporter) RejectedSpans() uint64 {
	if e == nil {
		return 0
	}
	return e.rejected.Load()
}

func (e *OTLPHTTPExporter) run() {
	defer close(e.done)
	ticker := time.NewTicker(e.cfg.FlushInterval)
	defer ticker.Stop()
	// Bound the pending batch well beyond a single batch so a failing
	// collector cannot retain unbounded spans in memory; the oldest spans are
	// dropped first and counted in DroppedSpans.
	maxPending := 1024
	if minPending := e.cfg.BatchSize * 4; minPending > maxPending {
		maxPending = minPending
	}
	const initialRetryBackoff = 50 * time.Millisecond
	const maxRetryBackoff = 5 * time.Second
	pending := make([]SpanData, 0, e.cfg.BatchSize)
	var (
		retryTimer  *time.Timer
		retryCh     <-chan time.Time
		nextAttempt time.Time
		backoff     time.Duration
	)
	stopRetry := func() {
		if retryTimer != nil {
			if !retryTimer.Stop() {
				select {
				case <-retryTimer.C:
				default:
				}
			}
			retryTimer = nil
		}
		retryCh = nil
	}
	scheduleRetry := func() {
		stopRetry()
		if len(pending) == 0 {
			return
		}
		delay := backoff
		if delay <= 0 {
			delay = initialRetryBackoff
		}
		retryTimer = time.NewTimer(delay)
		retryCh = retryTimer.C
	}
	appendPending := func(span SpanData) {
		if len(pending) >= maxPending {
			drop := len(pending) - maxPending + 1
			copy(pending, pending[drop:])
			for i := len(pending) - drop; i < len(pending); i++ {
				pending[i] = SpanData{}
			}
			pending = pending[:len(pending)-drop]
			e.dropped.Add(uint64(drop))
		}
		pending = append(pending, span)
	}

	// sendPending exports the current pending batch using an exporter-owned
	// context bounded by cfg.Timeout. On failure the spans remain pending for
	// a later backoff retry or the final shutdown drain.
	sendPending := func(force bool) error {
		if len(pending) == 0 {
			stopRetry()
			return nil
		}
		if !force && !nextAttempt.IsZero() && time.Now().Before(nextAttempt) {
			return nil
		}
		batch := append([]SpanData(nil), pending...)
		ctx, cancel := context.WithTimeout(context.Background(), e.cfg.Timeout)
		defer cancel()
		rejected, err := e.sendBatch(ctx, batch)
		if err != nil {
			e.failed.Add(1)
			if backoff <= 0 {
				backoff = initialRetryBackoff
			} else {
				backoff *= 2
				if backoff > maxRetryBackoff {
					backoff = maxRetryBackoff
				}
			}
			nextAttempt = time.Now().Add(backoff)
			scheduleRetry()
			return err
		}
		backoff = 0
		nextAttempt = time.Time{}
		stopRetry()
		if rejected < 0 {
			rejected = 0
		}
		if rejected > len(batch) {
			rejected = len(batch)
		}
		e.rejected.Add(uint64(rejected))
		e.exported.Add(uint64(len(batch) - rejected))
		for i := range pending {
			pending[i] = SpanData{}
		}
		pending = pending[:0]
		return nil
	}

	for {
		select {
		case span, ok := <-e.queue:
			if !ok {
				err := sendPending(true)
				stopRetry()
				e.mu.Lock()
				e.shutdownErr = err
				e.mu.Unlock()
				return
			}
			appendPending(span)
			if len(pending) >= e.cfg.BatchSize {
				_ = sendPending(false)
			}
		case <-ticker.C:
			if len(pending) > 0 {
				_ = sendPending(false)
			}
		case <-retryCh:
			retryTimer = nil
			retryCh = nil
			_ = sendPending(true)
		case req := <-e.flush:
			// Drain currently queued spans into pending without discarding them
			// if the caller's context is canceled. The actual send uses the
			// exporter-owned timeout so a canceled Flush cannot lose spans.
		drain:
			for {
				select {
				case span, ok := <-e.queue:
					if !ok {
						break drain
					}
					appendPending(span)
				default:
					break drain
				}
			}
			err := sendPending(true)
			select {
			case req.resp <- err:
			default:
			}
		}
	}
}

type otlpExportResponse struct {
	PartialSuccess *struct {
		RejectedSpans json.RawMessage `json:"rejectedSpans"`
		ErrorMessage  string          `json:"errorMessage"`
	} `json:"partialSuccess"`
}

func parseOTLPInt64(raw json.RawMessage) (int64, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return 0, nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return 0, err
		}
		if strings.TrimSpace(s) == "" {
			return 0, nil
		}
		v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if err != nil {
			return 0, err
		}
		return v, nil
	}
	var v int64
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0, err
	}
	return v, nil
}

func (e *OTLPHTTPExporter) sendBatch(ctx context.Context, spans []SpanData) (int, error) {
	payload := buildOTLPPayload(e.cfg.ServiceName, spans)
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "cosi-driver-qumulo-observability/1")
	for k, v := range e.headersSnapshot() {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	rawResp, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if readErr != nil {
		return 0, readErr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("observability: OTLP export returned HTTP %d", resp.StatusCode)
	}
	if len(bytes.TrimSpace(rawResp)) == 0 {
		return 0, nil
	}
	var parsed otlpExportResponse
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return 0, fmt.Errorf("observability: decode OTLP export response: %w", err)
	}
	if parsed.PartialSuccess == nil {
		return 0, nil
	}
	rejected, err := parseOTLPInt64(parsed.PartialSuccess.RejectedSpans)
	if err != nil {
		return 0, fmt.Errorf("observability: decode OTLP rejectedSpans: %w", err)
	}
	if rejected < 0 {
		rejected = 0
	}
	return int(rejected), nil
}

// OTLP JSON wire structures (see opentelemetry-proto
// opentelemetry/proto/collector/trace/v1/trace_service.proto).
type otlpExportRequest struct {
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}

type otlpResourceSpans struct {
	Resource   otlpResource     `json:"resource"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}

type otlpResource struct {
	Attributes []otlpKeyValue `json:"attributes,omitempty"`
}

type otlpScopeSpans struct {
	Scope otlpScope  `json:"scope"`
	Spans []otlpSpan `json:"spans"`
}

type otlpScope struct {
	Name string `json:"name"`
}

type otlpSpan struct {
	TraceID           string         `json:"traceId"`
	SpanID            string         `json:"spanId"`
	ParentSpanID      string         `json:"parentSpanId,omitempty"`
	Name              string         `json:"name"`
	Kind              int            `json:"kind,omitempty"`
	StartTimeUnixNano string         `json:"startTimeUnixNano"`
	EndTimeUnixNano   string         `json:"endTimeUnixNano"`
	Attributes        []otlpKeyValue `json:"attributes,omitempty"`
	Events            []otlpEvent    `json:"events,omitempty"`
	Status            otlpStatus     `json:"status,omitempty"`
}

type otlpEvent struct {
	TimeUnixNano string         `json:"timeUnixNano"`
	Name         string         `json:"name"`
	Attributes   []otlpKeyValue `json:"attributes,omitempty"`
}

type otlpStatus struct {
	Code    int    `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

type otlpKeyValue struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}

type otlpValue struct {
	StringValue *string    `json:"stringValue,omitempty"`
	BoolValue   *bool      `json:"boolValue,omitempty"`
	IntValue    *string    `json:"intValue,omitempty"`
	DoubleValue *float64   `json:"doubleValue,omitempty"`
	ArrayValue  *otlpArray `json:"arrayValue,omitempty"`
}

type otlpArray struct {
	Values []otlpValue `json:"values"`
}

func buildOTLPPayload(serviceName string, spans []SpanData) otlpExportRequest {
	resourceAttrs := []otlpKeyValue{otlpAttribute("service.name", serviceName)}
	outSpans := make([]otlpSpan, 0, len(spans))
	for _, rawSpan := range spans {
		span := sanitizeSpanData(rawSpan)
		attrs := RedactAttributes(span.Attributes)
		kv := make([]otlpKeyValue, 0, len(attrs))
		for _, key := range sortedMapKeys(attrs) {
			kv = append(kv, otlpAttribute(key, attrs[key]))
		}
		events := make([]otlpEvent, 0, len(span.Events)+len(span.Errors))
		seenException := false
		for _, ev := range span.Events {
			if ev.Name == "exception" {
				seenException = true
			}
			evAttrs := RedactAttributes(ev.Attributes)
			evKV := make([]otlpKeyValue, 0, len(evAttrs))
			for _, key := range sortedMapKeys(evAttrs) {
				evKV = append(evKV, otlpAttribute(key, evAttrs[key]))
			}
			events = append(events, otlpEvent{
				TimeUnixNano: strconv.FormatInt(ev.Time.UnixNano(), 10),
				Name:         ev.Name,
				Attributes:   evKV,
			})
		}
		if !seenException {
			for _, recorded := range span.Errors {
				// Raw error message text is intentionally omitted.
				attrsMap := map[string]any{
					"exception.type": recorded.Type,
				}
				for k, v := range recorded.Attributes {
					attrsMap[k] = v
				}
				attrsMap = RedactAttributes(attrsMap)
				evKV := make([]otlpKeyValue, 0, len(attrsMap))
				for _, key := range sortedMapKeys(attrsMap) {
					evKV = append(evKV, otlpAttribute(key, attrsMap[key]))
				}
				events = append(events, otlpEvent{
					TimeUnixNano: strconv.FormatInt(recorded.Time.UnixNano(), 10),
					Name:         "exception",
					Attributes:   evKV,
				})
			}
		}
		start := span.StartTime
		end := span.EndTime
		outSpans = append(outSpans, otlpSpan{
			TraceID:           span.TraceID,
			SpanID:            span.SpanID,
			ParentSpanID:      span.ParentSpanID,
			Name:              span.Name,
			Kind:              otlpSpanKind(span.Kind),
			StartTimeUnixNano: strconv.FormatInt(start.UnixNano(), 10),
			EndTimeUnixNano:   strconv.FormatInt(end.UnixNano(), 10),
			Attributes:        kv,
			Events:            events,
			Status:            otlpSpanStatus(span),
		})
	}
	return otlpExportRequest{
		ResourceSpans: []otlpResourceSpans{{
			Resource: otlpResource{Attributes: resourceAttrs},
			ScopeSpans: []otlpScopeSpans{{
				Scope: otlpScope{Name: "cosi-driver-qumulo/observability"},
				Spans: outSpans,
			}},
		}},
	}
}

func otlpSpanStatus(span SpanData) otlpStatus {
	message := redactStringValue(span.StatusDescription)
	switch normalizeStatusCode(span.Status) {
	case StatusOK:
		return otlpStatus{Code: 1, Message: message}
	case StatusError:
		return otlpStatus{Code: 2, Message: message}
	default:
		return otlpStatus{Code: 0, Message: message}
	}
}

// OTLP span kind enum values (opentelemetry.proto.trace.v1.Span.SpanKind).
func otlpSpanKind(kind SpanKind) int {
	switch strings.ToLower(string(kind)) {
	case "server", "span_kind_server":
		return 2
	case "client", "span_kind_client":
		return 3
	case "producer", "span_kind_producer":
		return 4
	case "consumer", "span_kind_consumer":
		return 5
	case "internal", "span_kind_internal":
		return 1
	default:
		return 1
	}
}

func otlpAttribute(key string, value any) otlpKeyValue {
	return otlpKeyValue{Key: key, Value: otlpAnyValue(value)}
}

func otlpAnyValue(value any) otlpValue {
	switch v := value.(type) {
	case nil:
		s := ""
		return otlpValue{StringValue: &s}
	case string:
		return otlpValue{StringValue: &v}
	case []byte:
		s := string(v)
		return otlpValue{StringValue: &s}
	case bool:
		return otlpValue{BoolValue: &v}
	case int:
		s := strconv.FormatInt(int64(v), 10)
		return otlpValue{IntValue: &s}
	case int8:
		s := strconv.FormatInt(int64(v), 10)
		return otlpValue{IntValue: &s}
	case int16:
		s := strconv.FormatInt(int64(v), 10)
		return otlpValue{IntValue: &s}
	case int32:
		s := strconv.FormatInt(int64(v), 10)
		return otlpValue{IntValue: &s}
	case int64:
		s := strconv.FormatInt(v, 10)
		return otlpValue{IntValue: &s}
	case uint:
		s := strconv.FormatUint(uint64(v), 10)
		return otlpValue{IntValue: &s}
	case uint8:
		s := strconv.FormatUint(uint64(v), 10)
		return otlpValue{IntValue: &s}
	case uint16:
		s := strconv.FormatUint(uint64(v), 10)
		return otlpValue{IntValue: &s}
	case uint32:
		s := strconv.FormatUint(uint64(v), 10)
		return otlpValue{IntValue: &s}
	case uint64:
		s := strconv.FormatUint(v, 10)
		return otlpValue{IntValue: &s}
	case float32:
		f := float64(v)
		return otlpValue{DoubleValue: &f}
	case float64:
		return otlpValue{DoubleValue: &v}
	case []string:
		vals := make([]otlpValue, len(v))
		for i := range v {
			vals[i] = otlpAnyValue(v[i])
		}
		return otlpValue{ArrayValue: &otlpArray{Values: vals}}
	case []any:
		vals := make([]otlpValue, len(v))
		for i := range v {
			vals[i] = otlpAnyValue(v[i])
		}
		return otlpValue{ArrayValue: &otlpArray{Values: vals}}
	default:
		s := fmt.Sprintf("%v", v)
		return otlpValue{StringValue: &s}
	}
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// Small insertion sort avoids pulling in another import and keeps output
	// deterministic.
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// Standard OpenTelemetry SDK environment variables used for opt-in exporter
// configuration. With no endpoint configured TracerFromEnv returns a tracer
// with no exporter so tracing remains disabled by default.
const (
	EnvOTLPTracesEndpoint = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"
	EnvOTLPEndpoint       = "OTEL_EXPORTER_OTLP_ENDPOINT"
	EnvOTLPHeaders        = "OTEL_EXPORTER_OTLP_HEADERS"
	EnvOTLPTimeout        = "OTEL_EXPORTER_OTLP_TIMEOUT"
	EnvServiceName        = "OTEL_SERVICE_NAME"
)

func parseOTLPHeadersEnv(raw string) map[string]string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make(map[string]string)
	for _, pair := range strings.Split(raw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		key, value, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		if decoded, err := url.QueryUnescape(strings.TrimSpace(value)); err == nil {
			value = decoded
		}
		out[key] = value
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// TracerFromEnv builds an opt-in tracer from standard OpenTelemetry
// environment variables. Without an OTLP endpoint it returns a tracer with no
// exporter. When configured, callers must call Shutdown after their gRPC
// server stops accepting new work so the exporter can drain.
func TracerFromEnv(defaultServiceName string) (*Tracer, error) {
	serviceName := strings.TrimSpace(os.Getenv(EnvServiceName))
	if serviceName == "" {
		serviceName = defaultServiceName
	}
	endpoint := strings.TrimSpace(os.Getenv(EnvOTLPTracesEndpoint))
	if endpoint == "" {
		endpoint = strings.TrimSpace(os.Getenv(EnvOTLPEndpoint))
	}
	if endpoint == "" {
		return NewTracer(WithServiceName(serviceName)), nil
	}
	cfg := OTLPHTTPExporterConfig{
		Endpoint:    endpoint,
		ServiceName: serviceName,
		Headers:     parseOTLPHeadersEnv(os.Getenv(EnvOTLPHeaders)),
	}
	if rawTimeout := strings.TrimSpace(os.Getenv(EnvOTLPTimeout)); rawTimeout != "" {
		ms, err := strconv.Atoi(rawTimeout)
		if err != nil || ms <= 0 {
			return nil, fmt.Errorf("observability: invalid %s value %q", EnvOTLPTimeout, rawTimeout)
		}
		cfg.Timeout = time.Duration(ms) * time.Millisecond
	}
	exporter, err := NewOTLPHTTPExporter(cfg)
	if err != nil {
		return nil, err
	}
	return NewTracer(WithExporter(exporter), WithServiceName(serviceName)), nil
}

// UnaryServerTracingInterceptor returns a gRPC unary server interceptor that
// extracts an incoming W3C traceparent, starts a server span with rpc.method
// and rpc.grpc.status_code attributes, records handler errors, and ends the
// span after the handler completes.
func UnaryServerTracingInterceptor(tracer *Tracer) grpc.UnaryServerInterceptor {
	if tracer == nil {
		tracer = defaultTracer
	}
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if ctx == nil {
			ctx = context.Background()
		}
		parentCtx := ctx
		if md, ok := metadata.FromIncomingContext(ctx); ok {
			if values := md.Get("traceparent"); len(values) > 0 {
				if tc, err := ParseTraceparent(values[0]); err == nil {
					parentCtx = ContextWithTraceContext(ctx, tc)
				}
			}
		}
		method := ""
		if info != nil {
			method = info.FullMethod
		}
		spanName := method
		if spanName == "" {
			spanName = "grpc.server"
		}
		span := tracer.StartSpan(parentCtx, spanName,
			WithKind(SpanKindServer),
			WithAttribute("rpc.method", method),
			WithAttribute("rpc.system", "grpc"),
		)
		handlerCtx := ContextWithSpan(parentCtx, span)
		resp, err := handler(handlerCtx, req)
		code := status.Code(err)
		span.SetAttribute("rpc.grpc.status_code", code.String())
		if err != nil {
			span.RecordError(err)
			// Only the allowlisted gRPC status code is exported; raw error
			// text can contain URLs or credentials from backend failures.
			span.SetStatus(StatusError, code.String())
		} else {
			span.SetStatus(StatusOK)
		}
		span.End()
		return resp, err
	}
}
