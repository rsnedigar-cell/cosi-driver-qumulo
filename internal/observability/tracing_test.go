package observability

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func pemEncodeCert(raw []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
}

const testTraceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

func TestParseAndFormatTraceparent(t *testing.T) {
	tc, err := ParseTraceparent(testTraceparent)
	if err != nil {
		t.Fatalf("ParseTraceparent: %v", err)
	}
	if tc.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("trace id = %q", tc.TraceID)
	}
	if tc.SpanID != "00f067aa0ba902b7" {
		t.Fatalf("span id = %q", tc.SpanID)
	}
	if tc.Flags != "01" {
		t.Fatalf("flags = %q", tc.Flags)
	}
	if got := FormatTraceparent(tc); got != testTraceparent {
		t.Fatalf("FormatTraceparent = %q, want %q", got, testTraceparent)
	}
	// Format accepts ParentID as an alternative spelling.
	if got := FormatTraceparent(TraceContext{TraceID: tc.TraceID, ParentID: tc.SpanID, Flags: "01"}); got != testTraceparent {
		t.Fatalf("FormatTraceparent ParentID = %q", got)
	}
}

func TestParseTraceparentRejectsInvalidInputs(t *testing.T) {
	cases := []string{
		"",
		" " + testTraceparent,
		testTraceparent + " ",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
		"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
		"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e473z-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0g",
		"00-4bf92f3577b34da6a3ce929d0e0e473-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0",
	}
	for _, input := range cases {
		if _, err := ParseTraceparent(input); err == nil {
			t.Errorf("ParseTraceparent(%q) unexpectedly succeeded", input)
		}
	}
	if got := FormatTraceparent(TraceContext{TraceID: "not-hex", SpanID: "00f067aa0ba902b7", Flags: "01"}); got != "" {
		t.Fatalf("FormatTraceparent invalid = %q", got)
	}
}

func TestAttributeRedaction(t *testing.T) {
	sensitiveKeys := []string{
		"secret", "client_secret", "api-token", "TOKEN", "password", "PasswordHash",
		"authorization", "Authorization", "access_key", "accessKey", "AWS_SECRET_KEY",
		"secret_key", "grant_key", "grantKey", "cookie", "Set-Cookie", "credential",
		"credentials", "x-api-credential",
	}
	for _, key := range sensitiveKeys {
		if !IsSensitiveAttributeKey(key) {
			t.Errorf("IsSensitiveAttributeKey(%q) = false", key)
		}
		if got := RedactAttribute(key, "super-secret-value"); got != redactedValue {
			t.Errorf("RedactAttribute(%q) = %v, want %s", key, got, redactedValue)
		}
	}
	for _, key := range []string{"bucket", "method", "rpc.method", "status_code", "user"} {
		if IsSensitiveAttributeKey(key) {
			t.Errorf("IsSensitiveAttributeKey(%q) = true", key)
		}
	}
	if got := RedactAttribute("bucket", "photos"); got != "photos" {
		t.Fatalf("non-sensitive value changed: %v", got)
	}
}

func TestSpanLifecycleRedactionAndContext(t *testing.T) {
	mem := NewMemorySpanExporter()
	tracer := NewTracer(mem) // accepts exporter directly
	root := tracer.StartSpan(context.Background(), "root",
		WithKind(SpanKindServer),
		WithAttribute("bucket", "photos"),
		WithAttribute("access_token", "should-not-leak"),
		WithAttribute("Authorization", "Bearer abc"),
	)
	root.SetAttribute("password", "p@ss")
	root.SetAttribute("grant_key", "grant-material")
	root.SetStatus(StatusOK, "fine")

	ctx := ContextWithSpan(context.Background(), root)
	if SpanFromContext(ctx) != root {
		t.Fatal("SpanFromContext did not return attached span")
	}
	if SpanFromContext(context.Background()) != nil {
		t.Fatal("SpanFromContext on empty context must be nil")
	}
	child := tracer.StartSpan(ctx, "child")
	child.RecordError(errors.New("boom"))
	child.SetStatus(StatusError, "boom")
	if child.TraceID() != root.TraceID() {
		t.Fatalf("child trace id %q != root %q", child.TraceID(), root.TraceID())
	}
	child.End()
	child.End() // idempotent

	root.End()
	root.SetAttribute("after-end", "ignored")
	root.End()

	spans := mem.Spans()
	if len(spans) != 2 {
		t.Fatalf("exported %d spans, want 2", len(spans))
	}
	var rootData, childData SpanData
	for _, sp := range spans {
		switch sp.Name {
		case "root":
			rootData = sp
		case "child":
			childData = sp
		}
	}
	if rootData.Name != "root" || rootData.Status != StatusOK {
		t.Fatalf("root data = %+v", rootData)
	}
	if rootData.Attributes["bucket"] != "photos" {
		t.Fatalf("bucket attr = %v", rootData.Attributes["bucket"])
	}
	for _, key := range []string{"access_token", "Authorization", "password", "grant_key"} {
		if rootData.Attributes[key] != redactedValue {
			t.Errorf("attribute %q = %v, want %s", key, rootData.Attributes[key], redactedValue)
		}
	}
	if _, ok := rootData.Attributes["after-end"]; ok {
		t.Fatal("attribute set after End was recorded")
	}
	if childData.ParentSpanID != root.SpanID() {
		t.Fatalf("child parent span id = %q, want %q", childData.ParentSpanID, root.SpanID())
	}
	if childData.Status != StatusError || childData.StatusDescription != "boom" {
		t.Fatalf("child status = %q/%q", childData.Status, childData.StatusDescription)
	}
	if len(childData.Errors) != 1 || childData.Errors[0].Message != "" || childData.Errors[0].Type != "error" {
		t.Fatalf("child errors = %+v", childData.Errors)
	}
	if len(childData.Events) != 1 || childData.Events[0].Name != "exception" {
		t.Fatalf("child events = %+v", childData.Events)
	}
	if _, ok := childData.Events[0].Attributes["exception.message"]; ok {
		t.Fatalf("raw exception.message exported: %+v", childData.Events[0].Attributes)
	}
	// Exported snapshots are defensive copies.
	spans[0].Attributes["bucket"] = "mutated"
	for _, sp := range mem.Spans() {
		if sp.Name == "root" && sp.Attributes["bucket"] != "photos" {
			t.Fatalf("memory exporter leaked mutable map: %v", sp.Attributes["bucket"])
		}
	}
}

func TestStartSpanWithParentTraceContextAndTraceparent(t *testing.T) {
	mem := NewMemorySpanExporter()
	tracer := NewTracer(WithExporter(mem))
	ctx, err := ContextWithTraceparent(context.Background(), testTraceparent)
	if err != nil {
		t.Fatalf("ContextWithTraceparent: %v", err)
	}
	span := tracer.StartSpan(ctx, "remote-child")
	span.End()
	data := mem.Spans()[0]
	if data.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("trace id = %q", data.TraceID)
	}
	if data.ParentSpanID != "00f067aa0ba902b7" {
		t.Fatalf("parent span id = %q", data.ParentSpanID)
	}

	// Explicit WithParent overrides context parent.
	other := tracer.StartSpan(context.Background(), "explicit-parent",
		WithParent(TraceContext{TraceID: "11111111111111111111111111111111", SpanID: "2222222222222222", Flags: "01"}))
	other.End()
	otherData := mem.Spans()[1]
	if otherData.TraceID != "11111111111111111111111111111111" || otherData.ParentSpanID != "2222222222222222" {
		t.Fatalf("with-parent data = %+v", otherData)
	}
}

func TestMemoryExporterShutdown(t *testing.T) {
	mem := NewMemorySpanExporter()
	span := SpanData{Name: "x"}
	if err := mem.ExportSpans(context.Background(), []SpanData{span}); err != nil {
		t.Fatalf("ExportSpans: %v", err)
	}
	if err := mem.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := mem.ExportSpans(context.Background(), []SpanData{span}); !errors.Is(err, ErrExporterShutdown) {
		t.Fatalf("ExportSpans after shutdown = %v", err)
	}
}

func TestTracerConcurrentSpansRace(t *testing.T) {
	mem := NewMemorySpanExporter()
	tracer := NewTracer(mem)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				span := tracer.StartSpan(context.Background(), "concurrent", WithAttribute("secret", "x"))
				span.SetAttribute("n", j)
				span.SetStatus(StatusOK)
				span.RecordError(errors.New("err"))
				span.End()
				_ = mem.Spans()
			}
		}()
	}
	wg.Wait()
	if mem.Len() != 200 {
		t.Fatalf("exported %d spans, want 200", mem.Len())
	}
}

func TestOTLPHTTPExporterPayloadAndTLS(t *testing.T) {
	received := make(chan []byte, 1)
	pathCh := make(chan string, 1)
	ctCh := make(chan string, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		pathCh <- r.URL.Path
		ctCh <- r.Header.Get("Content-Type")
		body, _ := io.ReadAll(r.Body)
		received <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exporter, err := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{
		Endpoint:      srv.URL,
		ServiceName:   "unit-test",
		HTTPClient:    srv.Client(),
		BatchSize:     8,
		FlushInterval: 20 * time.Millisecond,
		QueueSize:     16,
		Timeout:       5 * time.Second,
		Headers:       map[string]string{"X-Test": "1"},
	})
	if err != nil {
		t.Fatalf("NewOTLPHTTPExporter: %v", err)
	}
	tracer := NewTracer(exporter)
	span := tracer.StartSpan(context.Background(), "otlp-span",
		WithKind(SpanKindClient),
		WithAttribute("bucket", "b1"),
		WithAttribute("password", "must-redact"),
	)
	span.RecordError(errors.New("failure"))
	span.SetStatus(StatusError, "failure")
	span.End()
	if err := exporter.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	var body []byte
	select {
	case body = <-received:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OTLP export")
	}
	if path := <-pathCh; path != "/v1/traces" {
		t.Fatalf("path = %q, want /v1/traces", path)
	}
	if ct := <-ctCh; !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content-type = %q", ct)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("OTLP payload is not JSON: %v\n%s", err, body)
	}
	spans := otlpSpansFromPayload(t, decoded)
	if len(spans) != 1 {
		t.Fatalf("spans = %d, want 1", len(spans))
	}
	if kind, ok := spans[0]["kind"].(float64); !ok || kind != 3 {
		t.Fatalf("kind = %#v, want numeric enum 3", spans[0]["kind"])
	}
	statusMap, ok := spans[0]["status"].(map[string]any)
	if !ok {
		t.Fatalf("status = %#v", spans[0]["status"])
	}
	if code, ok := statusMap["code"].(float64); !ok || code != 2 {
		t.Fatalf("status.code = %#v, want numeric enum 2", statusMap["code"])
	}
	text := string(body)
	if strings.Contains(text, "STATUS_CODE_ERROR") || strings.Contains(text, "SPAN_KIND_CLIENT") {
		t.Fatalf("OTLP payload used enum names: %s", body)
	}
	if err := exporter.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func otlpSpansFromPayload(t *testing.T, payload map[string]any) []map[string]any {
	t.Helper()
	rs, ok := payload["resourceSpans"].([]any)
	if !ok || len(rs) != 1 {
		t.Fatalf("resourceSpans = %#v", payload["resourceSpans"])
	}
	rs0 := rs[0].(map[string]any)
	ss, ok := rs0["scopeSpans"].([]any)
	if !ok || len(ss) != 1 {
		t.Fatalf("scopeSpans = %#v", rs0["scopeSpans"])
	}
	ss0 := ss[0].(map[string]any)
	rawSpans, ok := ss0["spans"].([]any)
	if !ok {
		t.Fatalf("spans = %#v", ss0["spans"])
	}
	out := make([]map[string]any, 0, len(rawSpans))
	for _, raw := range rawSpans {
		out = append(out, raw.(map[string]any))
	}
	return out
}

func TestOTLPHTTPExporterQueueDropAndShutdown(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		once.Do(func() { close(started) })
		<-release
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}, nil
	})
	exporter, err := NewOTLPHTTPExporter(OTLPHTTPConfig{
		Endpoint:      "https://collector.example.com",
		HTTPClient:    &http.Client{Transport: rt},
		BatchSize:     1,
		QueueSize:     1,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewOTLPHTTPExporter: %v", err)
	}
	span := SpanData{TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7", Name: "s", Status: StatusOK}
	if err := exporter.ExportSpans(context.Background(), []SpanData{span}); err != nil {
		t.Fatalf("first export: %v", err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first batch never started")
	}
	if err := exporter.ExportSpans(context.Background(), []SpanData{span}); err != nil {
		t.Fatalf("second export: %v", err)
	}
	if err := exporter.ExportSpans(context.Background(), []SpanData{span}); err != nil {
		t.Fatalf("third export: %v", err)
	}
	if exporter.DroppedSpans() != 1 {
		t.Fatalf("dropped = %d, want 1", exporter.DroppedSpans())
	}
	if exporter.Dropped() != 1 || exporter.DropCount() != 1 {
		t.Fatal("drop counter aliases disagree")
	}
	close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := exporter.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := exporter.ExportSpans(context.Background(), []SpanData{span}); !errors.Is(err, ErrExporterShutdown) {
		t.Fatalf("export after shutdown = %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOTLPHTTPExporterRejectsInsecureAndInvalidEndpoints(t *testing.T) {
	for _, endpoint := range []string{
		"",
		"http://collector.example.com:4318",
		"ftp://collector.example.com",
		"https://user:pass@collector.example.com",
		"https:///missing-host",
		"not a url",
	} {
		if exp, err := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{Endpoint: endpoint}); err == nil {
			_ = exp.Shutdown(context.Background())
			t.Errorf("endpoint %q unexpectedly accepted", endpoint)
		}
	}
	// Plain HTTP is allowed only for loopback test endpoints.
	exp, err := NewOTLPHTTPExporter("http://127.0.0.1:4318")
	if err != nil {
		t.Fatalf("loopback HTTP endpoint rejected: %v", err)
	}
	if err := exp.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestOTLPHTTPExporterRoundTripWithOption(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	exporter, err := NewOTLPHTTPExporter(
		OTLPHTTPExporterConfig{HTTPClient: srv.Client()},
		WithOTLPEndpoint(srv.URL),
		WithOTLPBatchSize(4),
		WithOTLPQueueSize(8),
		WithOTLPFlushInterval(10*time.Millisecond),
		WithOTLPHeaders(map[string]string{"Authorization": "Bearer test-header"}),
	)
	if err != nil {
		t.Fatalf("NewOTLPHTTPExporter options: %v", err)
	}
	if err := exporter.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestUnaryServerTracingInterceptor(t *testing.T) {
	mem := NewMemorySpanExporter()
	tracer := NewTracer(mem)
	interceptor := UnaryServerTracingInterceptor(tracer)

	incoming := metadata.NewIncomingContext(context.Background(), metadata.Pairs("traceparent", testTraceparent))
	info := &grpc.UnaryServerInfo{FullMethod: "/qumulo.cosi.v1.Driver/DriverCreateBucket"}
	var sawSpan bool
	resp, err := interceptor(incoming, "req", info, func(ctx context.Context, req any) (any, error) {
		span := SpanFromContext(ctx)
		if span == nil {
			t.Error("handler context missing span")
		} else {
			sawSpan = true
			span.SetAttribute("bucket", "b")
		}
		return "ok", status.Error(codes.Internal, "backend failed")
	})
	if !sawSpan {
		t.Fatal("handler did not observe span")
	}
	if resp != "ok" || status.Code(err) != codes.Internal {
		t.Fatalf("interceptor response=%v err=%v", resp, err)
	}
	if mem.Len() != 1 {
		t.Fatalf("exported %d spans, want 1", mem.Len())
	}
	data := mem.Spans()[0]
	if data.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("trace id = %q", data.TraceID)
	}
	if data.ParentSpanID != "00f067aa0ba902b7" {
		t.Fatalf("parent span id = %q", data.ParentSpanID)
	}
	if data.Name != info.FullMethod {
		t.Fatalf("span name = %q", data.Name)
	}
	if data.Attributes["rpc.method"] != info.FullMethod {
		t.Fatalf("rpc.method = %v", data.Attributes["rpc.method"])
	}
	if data.Attributes["rpc.grpc.status_code"] != "Internal" {
		t.Fatalf("rpc.grpc.status_code = %v", data.Attributes["rpc.grpc.status_code"])
	}
	if data.Status != StatusError {
		t.Fatalf("status = %q", data.Status)
	}
	if len(data.Errors) != 1 {
		t.Fatalf("errors = %+v", data.Errors)
	}

	// Success call without traceparent still creates a valid root span.
	_, err = interceptor(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/svc/M"}, func(ctx context.Context, req any) (any, error) {
		return nil, nil
	})
	if err != nil {
		t.Fatalf("success handler err = %v", err)
	}
	okData := mem.Spans()[1]
	if okData.Attributes["rpc.grpc.status_code"] != "OK" || okData.Status != StatusOK {
		t.Fatalf("success span = %+v", okData)
	}
}

func TestStartSpanPackageHelperAndSnapshot(t *testing.T) {
	span := StartSpan(context.Background(), "pkg", WithAttributes(map[string]any{"a": 1, "secret_key": "x"}))
	if span == nil {
		t.Fatal("StartSpan returned nil")
	}
	snap := span.Snapshot()
	if snap.Attributes["a"] == nil || snap.Attributes["secret_key"] != redactedValue {
		t.Fatalf("snapshot attrs = %#v", snap.Attributes)
	}
	if span.SetStatus("STATUS_CODE_OK", "desc"); span.Status() != StatusOK || span.StatusDescription() != "desc" {
		t.Fatalf("status = %q/%q", span.Status(), span.StatusDescription())
	}
	span.End()
	if !span.Ended() || span.EndTime().IsZero() {
		t.Fatal("span not marked ended")
	}
	if DefaultTracer() == nil {
		t.Fatal("DefaultTracer nil")
	}
}

func TestSpanRedactionOmitsRawErrorsAndSensitiveValues(t *testing.T) {
	mem := NewMemorySpanExporter()
	tracer := NewTracer(mem)
	bearerSecret := "qumulo-token-id:super-secret-part"
	urlSecret := "https://admin:topsecret@10.20.30.40:8000/v1/version"
	err := errors.New("mount failed at " + urlSecret + " Authorization: Bearer " + bearerSecret + " password=swordfish")
	span := tracer.StartSpan(context.Background(), "upload",
		WithAttribute("endpoint", "https://user:pass@10.1.2.3:8000/path"),
		WithAttribute("note", "Bearer "+bearerSecret),
	)
	span.RecordError(err)
	span.SetAttribute("detail", "backend 192.168.5.6 token=leaktoken")
	span.SetStatus(StatusError, "failed at "+urlSecret+" Bearer "+bearerSecret)
	span.End()

	data := mem.Spans()[0]
	encoded, _ := json.Marshal(data)
	text := string(encoded)
	for _, leaked := range []string{
		"super-secret-part", "qumulo-token-id", "topsecret", "swordfish",
		"10.20.30.40", "10.1.2.3", "192.168.5.6", "leaktoken", "user:pass",
	} {
		if strings.Contains(text, leaked) {
			t.Errorf("exported span leaked %q: %s", leaked, text)
		}
	}
	if len(data.Errors) != 1 {
		t.Fatalf("errors = %+v", data.Errors)
	}
	if data.Errors[0].Message != "" {
		t.Fatalf("raw error message exported: %q", data.Errors[0].Message)
	}
	if data.Errors[0].Type != "error" {
		t.Fatalf("error type = %q, want allowlisted class error", data.Errors[0].Type)
	}
	if _, ok := data.Errors[0].Attributes["exception.message"]; ok {
		t.Fatalf("error attributes include raw exception.message: %+v", data.Errors[0].Attributes)
	}
	if len(data.Events) != 1 {
		t.Fatalf("events = %+v", data.Events)
	}
	if _, ok := data.Events[0].Attributes["exception.message"]; ok {
		t.Fatalf("event attributes include raw exception.message: %+v", data.Events[0].Attributes)
	}
	if data.StatusDescription == "" || strings.Contains(data.StatusDescription, "topsecret") {
		t.Fatalf("status description = %q", data.StatusDescription)
	}
}

func TestInterceptorExportsAllowlistedErrorClassAndStatus(t *testing.T) {
	mem := NewMemorySpanExporter()
	tracer := NewTracer(mem)
	interceptor := UnaryServerTracingInterceptor(tracer)
	secret := "https://user:pass@10.10.10.10/base"
	_, err := interceptor(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/svc/M"}, func(ctx context.Context, req any) (any, error) {
		return nil, status.Error(codes.PermissionDenied, "denied accessing "+secret+" Bearer id:secret")
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("handler error code = %v", status.Code(err))
	}
	data := mem.Spans()[0]
	if data.Attributes["rpc.grpc.status_code"] != "PermissionDenied" {
		t.Fatalf("rpc status attr = %v", data.Attributes["rpc.grpc.status_code"])
	}
	if data.Status != StatusError || data.StatusDescription != "PermissionDenied" {
		t.Fatalf("status = %q/%q", data.Status, data.StatusDescription)
	}
	if len(data.Errors) != 1 || data.Errors[0].Type != "PermissionDenied" || data.Errors[0].Message != "" {
		t.Fatalf("errors = %+v", data.Errors)
	}
	encoded, _ := json.Marshal(data)
	for _, leaked := range []string{"user:pass", "10.10.10.10", "id:secret", "denied accessing"} {
		if strings.Contains(string(encoded), leaked) {
			t.Errorf("interceptor span leaked %q: %s", leaked, encoded)
		}
	}
}

func TestOTLPHTTPExporterRejectsRedirectsAndQueryCredentials(t *testing.T) {
	var hits, redirectHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/v1/traces" {
			http.Redirect(w, r, "/redirect-target", http.StatusTemporaryRedirect)
			return
		}
		redirectHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	certPEM := pemEncodeCert(srv.Certificate().Raw)
	exporter, err := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{
		Endpoint:      srv.URL,
		CABundlePEM:   certPEM,
		BatchSize:     1,
		Timeout:       3 * time.Second,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewOTLPHTTPExporter: %v", err)
	}
	span := SpanData{TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7", Name: "s"}
	if err := exporter.ExportSpans(context.Background(), []SpanData{span}); err != nil {
		t.Fatal(err)
	}
	if err := exporter.Flush(context.Background()); err == nil {
		t.Fatal("expected redirect to fail export")
	}
	if got := hits.Load(); got == 0 {
		t.Fatal("initial export never reached server")
	}
	if got := redirectHits.Load(); got != 0 {
		t.Fatalf("redirect target followed: hits=%d, want 0", got)
	}
	_ = exporter.Shutdown(context.Background())

	// Injected clients are copied with redirects disabled too.
	var injectedHits, badHostHits atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		injectedHits.Add(1)
		if req.URL.Host != "collector.example.com" {
			badHostHits.Add(1)
		}
		return &http.Response{
			StatusCode: http.StatusTemporaryRedirect,
			Header:     http.Header{"Location": []string{"https://evil.example.com/v1/traces"}},
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}, nil
	})}
	inj, err := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{
		Endpoint:   "https://collector.example.com",
		HTTPClient: client,
		BatchSize:  1,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("injected client exporter: %v", err)
	}
	if client.CheckRedirect != nil {
		t.Fatal("caller's HTTP client was mutated")
	}
	if err := inj.ExportSpans(context.Background(), []SpanData{span}); err != nil {
		t.Fatal(err)
	}
	if err := inj.Flush(context.Background()); err == nil {
		t.Fatal("expected injected-client redirect to fail export")
	}
	if injectedHits.Load() == 0 {
		t.Fatal("injected transport was never called")
	}
	if badHostHits.Load() != 0 {
		t.Fatalf("injected client redirect followed: evil hits=%d", badHostHits.Load())
	}
	_ = inj.Shutdown(context.Background())

	for _, endpoint := range []string{
		"https://collector.example.com/v1/traces?token=abc",
		"https://collector.example.com/v1/traces?api_key=abc",
		"https://collector.example.com/v1/traces#frag",
	} {
		if exp, err := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{Endpoint: endpoint}); err == nil {
			_ = exp.Shutdown(context.Background())
			t.Errorf("endpoint with query/fragment accepted: %q", endpoint)
		}
	}
	if exp, err := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{
		Endpoint:           "https://collector.example.com",
		InsecureSkipVerify: true,
	}); err == nil {
		_ = exp.Shutdown(context.Background())
		t.Fatal("production HTTPS with InsecureSkipVerify accepted")
	}
}

func TestOTLPHTTPExporterPartialSuccessCountsRejectedSpans(t *testing.T) {
	var batches atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		batches.Add(1)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"partialSuccess":{"rejectedSpans":"2","errorMessage":"too old"}}`)),
			Request:    req,
		}, nil
	})}
	exporter, err := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{
		Endpoint:      "https://collector.example.com",
		HTTPClient:    client,
		BatchSize:     3,
		QueueSize:     8,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	spans := []SpanData{
		{TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7", Name: "a"},
		{TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b8", Name: "b"},
		{TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b9", Name: "c"},
	}
	if err := exporter.ExportSpans(context.Background(), spans); err != nil {
		t.Fatal(err)
	}
	if err := exporter.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if batches.Load() == 0 {
		t.Fatal("no batch posted")
	}
	if got := exporter.ExportedSpans(); got != 1 {
		t.Fatalf("ExportedSpans = %d, want 1 accepted", got)
	}
	if got := exporter.RejectedSpans(); got != 2 {
		t.Fatalf("RejectedSpans = %d, want 2", got)
	}
	if got := exporter.FailedExports(); got != 0 {
		t.Fatalf("FailedExports = %d, want 0", got)
	}
	if err := exporter.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestOTLPHTTPExporterConcurrentFlushDoesNotBlockShutdown(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		once.Do(func() { close(started) })
		<-release
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}, nil
	})}
	exporter, err := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{
		Endpoint:      "https://collector.example.com",
		HTTPClient:    client,
		BatchSize:     1,
		QueueSize:     4,
		FlushInterval: time.Hour,
		Timeout:       5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	span := SpanData{TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7", Name: "s"}
	if err := exporter.ExportSpans(context.Background(), []SpanData{span}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("initial export did not start")
	}
	flush1Done := make(chan error, 1)
	flush2Done := make(chan error, 1)
	go func() { flush1Done <- exporter.Flush(context.Background()) }()
	deadline := time.Now().Add(2 * time.Second)
	for len(exporter.flush) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	go func() { flush2Done <- exporter.Flush(context.Background()) }()
	time.Sleep(20 * time.Millisecond)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = exporter.Shutdown(shutdownCtx)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		close(release)
		t.Fatalf("Shutdown error = %v, want deadline exceeded while send blocked", err)
	}
	if elapsed > time.Second {
		close(release)
		t.Fatalf("Shutdown exceeded deadline by too much: %v", elapsed)
	}
	close(release)
	select {
	case <-flush1Done:
	case <-time.After(2 * time.Second):
		t.Fatal("first Flush did not complete")
	}
	select {
	case <-flush2Done:
	case <-time.After(2 * time.Second):
		t.Fatal("second Flush did not complete")
	}
}

func TestOTLPHTTPExporterCanceledFlushDoesNotDropSpans(t *testing.T) {
	var requests atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var received atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		n := requests.Add(1)
		if n == 1 {
			once.Do(func() { close(started) })
			<-release
		}
		received.Add(1)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}, nil
	})}
	exporter, err := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{
		Endpoint:      "https://collector.example.com",
		HTTPClient:    client,
		BatchSize:     1,
		QueueSize:     8,
		FlushInterval: time.Hour,
		Timeout:       5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	span1 := SpanData{TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7", Name: "one"}
	span2 := SpanData{TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b8", Name: "two"}
	if err := exporter.ExportSpans(context.Background(), []SpanData{span1}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first export did not start")
	}
	if err := exporter.ExportSpans(context.Background(), []SpanData{span2}); err != nil {
		t.Fatal(err)
	}
	flushCtx, cancel := context.WithCancel(context.Background())
	flushDone := make(chan error, 1)
	go func() { flushDone <- exporter.Flush(flushCtx) }()
	deadline := time.Now().Add(2 * time.Second)
	for len(exporter.flush) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-flushDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Flush error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled Flush did not return")
	}
	close(release)
	if err := exporter.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if got := exporter.ExportedSpans(); got != 2 {
		t.Fatalf("ExportedSpans = %d, want 2 (canceled flush lost spans)", got)
	}
}

func TestOTLPHTTPExporterShutdownReturnsFinalSendError(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusInternalServerError,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("boom")),
			Request:    req,
		}, nil
	})}
	exporter, err := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{
		Endpoint:      "https://collector.example.com",
		HTTPClient:    client,
		BatchSize:     100,
		QueueSize:     8,
		FlushInterval: time.Hour,
		Timeout:       2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	span := SpanData{TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7", Name: "s"}
	if err := exporter.ExportSpans(context.Background(), []SpanData{span}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err = exporter.Shutdown(ctx)
	if err == nil {
		t.Fatal("Shutdown returned nil despite failed final export")
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("Shutdown error = %v, want HTTP 500 detail", err)
	}
}

type countingExporter struct {
	count atomic.Uint64
}

func (c *countingExporter) ExportSpans(context.Context, []SpanData) error {
	c.count.Add(1)
	return nil
}
func (c *countingExporter) Shutdown(context.Context) error { return nil }

func TestTracerExporterPublicationRace(t *testing.T) {
	exp1 := &countingExporter{}
	exp2 := &countingExporter{}
	tracer := NewTracer(exp1)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(offset int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if (j+offset)%2 == 0 {
					tracer.SetExporter(exp1)
				} else {
					tracer.SetExporter(exp2)
				}
			}
		}(i)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				span := tracer.StartSpan(context.Background(), "race", WithAttribute("k", "v"))
				span.End()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 100; j++ {
			_ = tracer.Shutdown(context.Background())
		}
	}()
	wg.Wait()
	if exp1.count.Load()+exp2.count.Load() == 0 {
		t.Fatal("no spans exported during race test")
	}
}

func TestOTLPHTTPExporterHeadersAreCopiedAndSynchronized(t *testing.T) {
	headers := map[string]string{"Authorization": "Bearer original"}
	var seenMu sync.Mutex
	seen := map[string]int{}
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		seenMu.Lock()
		seen[req.Header.Get("Authorization")]++
		seenMu.Unlock()
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}, nil
	})}
	exporter, err := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{
		Endpoint:      "https://collector.example.com",
		HTTPClient:    client,
		Headers:       headers,
		BatchSize:     1,
		QueueSize:     16,
		FlushInterval: time.Hour,
		Timeout:       2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Mutating the caller's map after construction must not affect exports.
	if err := exporter.ExportSpans(context.Background(), []SpanData{{TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7", Name: "s"}}); err != nil {
		t.Fatal(err)
	}
	if err := exporter.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	seenMu.Lock()
	if seen["Bearer original"] == 0 {
		seenMu.Unlock()
		t.Fatalf("expected original header, saw %v", seen)
	}
	seenMu.Unlock()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			headers["Authorization"] = "Bearer mutated"
			headers["X-Extra"] = "mutated"
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			exporter.SetHeaders(map[string]string{"Authorization": "Bearer refreshed", "X-Round": strings.Repeat("x", 1)})
		}
	}()
	for i := 0; i < 30; i++ {
		_ = exporter.ExportSpans(context.Background(), []SpanData{{TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7", Name: "s"}})
		_ = exporter.Flush(context.Background())
	}
	wg.Wait()
	if err := exporter.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestTracerFromEnvOptIn(t *testing.T) {
	t.Setenv(EnvOTLPTracesEndpoint, "")
	t.Setenv(EnvOTLPEndpoint, "")
	t.Setenv(EnvOTLPHeaders, "")
	t.Setenv(EnvOTLPTimeout, "")
	t.Setenv(EnvServiceName, "env-svc")
	tracer, err := TracerFromEnv("fallback")
	if err != nil {
		t.Fatalf("TracerFromEnv disabled: %v", err)
	}
	if tracer.Exporter() != nil {
		t.Fatal("exporter enabled without endpoint")
	}
	if tracer.ServiceName() != "env-svc" {
		t.Fatalf("service name = %q", tracer.ServiceName())
	}
	t.Setenv(EnvOTLPEndpoint, "http://collector.example.com:4318")
	if _, err := TracerFromEnv("fallback"); err == nil {
		t.Fatal("non-loopback plaintext endpoint accepted from env")
	}
	t.Setenv(EnvOTLPEndpoint, "https://collector.example.com:4318")
	t.Setenv(EnvOTLPHeaders, "Authorization=Bearer%20id%3Asecret,X-Test=1")
	t.Setenv(EnvOTLPTimeout, "2500")
	tracer, err = TracerFromEnv("fallback")
	if err != nil {
		t.Fatalf("TracerFromEnv enabled: %v", err)
	}
	exp, ok := tracer.Exporter().(*OTLPHTTPExporter)
	if !ok {
		t.Fatalf("exporter type = %T", tracer.Exporter())
	}
	headers := exp.Headers()
	if headers["Authorization"] != "Bearer id:secret" || headers["X-Test"] != "1" {
		t.Fatalf("headers = %v", headers)
	}
	if err := tracer.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvOTLPTimeout, "not-a-number")
	if _, err := TracerFromEnv("fallback"); err == nil {
		t.Fatal("invalid timeout accepted")
	}
}

func TestRedactValueStringifiesAndRedactsUnknownTypes(t *testing.T) {
	type payload struct {
		Password string `json:"password"`
		Bucket   string `json:"bucket"`
	}
	raw := payload{Password: "leak-secret-value", Bucket: "photos"}
	got := RedactAttribute("bucket", raw)
	str, ok := got.(string)
	if !ok {
		t.Fatalf("unknown attribute type was not stringified: %#v (%T)", got, got)
	}
	if strings.Contains(str, "leak-secret-value") || !strings.Contains(str, "[REDACTED]") {
		t.Fatalf("stringified attribute not redacted: %q", str)
	}
	if got := RedactAttribute("bucket", 42); got != 42 {
		t.Fatalf("numeric attribute changed: %#v", got)
	}
	if got := RedactAttribute("bucket", true); got != true {
		t.Fatalf("boolean attribute changed: %#v", got)
	}
}

func TestOTLPHTTPExporterPendingBatchBoundedOnFailure(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	exporter, err := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{
		Endpoint:      srv.URL,
		BatchSize:     1,
		FlushInterval: 2 * time.Millisecond,
		QueueSize:     4096,
		Timeout:       100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewOTLPHTTPExporter: %v", err)
	}
	spans := make([]SpanData, 2000)
	for i := range spans {
		spans[i] = SpanData{Name: "span", Status: StatusOK}
	}
	if err := exporter.ExportSpans(context.Background(), spans); err != nil {
		t.Fatalf("ExportSpans: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if requests.Load() > 0 && exporter.DroppedSpans() >= 900 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pending failure did not drop oldest spans: requests=%d dropped=%d failed=%d",
				requests.Load(), exporter.DroppedSpans(), exporter.FailedExports())
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The pending cap is 1024 (or BatchSize*4), so at least 900 spans were
	// dropped from the 2000-span failing stream instead of retained forever.
	if dropped := exporter.DroppedSpans(); dropped < 900 {
		t.Fatalf("dropped spans = %d, want bounded pending to drop most spans", dropped)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_ = exporter.Shutdown(shutdownCtx)
}

func TestOTLPHTTPExporterBacksOffAfterFailedSend(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	exporter, err := NewOTLPHTTPExporter(OTLPHTTPExporterConfig{
		Endpoint:      srv.URL,
		BatchSize:     1,
		FlushInterval: 2 * time.Millisecond,
		QueueSize:     8,
		Timeout:       100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewOTLPHTTPExporter: %v", err)
	}
	if err := exporter.ExportSpans(context.Background(), []SpanData{{Name: "one", Status: StatusOK}}); err != nil {
		t.Fatalf("ExportSpans: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for requests.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("first export attempt did not occur")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(120 * time.Millisecond)
	// With exponential backoff starting at 50ms only a couple of attempts
	// should occur, not one per 2ms flush tick.
	if got := requests.Load(); got > 4 {
		t.Fatalf("failed exporter retried without backoff: requests=%d in 120ms", got)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_ = exporter.Shutdown(shutdownCtx)
}
