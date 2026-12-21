package observability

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
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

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
	if len(childData.Errors) != 1 || childData.Errors[0].Message != "boom" {
		t.Fatalf("child errors = %+v", childData.Errors)
	}
	if len(childData.Events) != 1 || childData.Events[0].Name != "exception" {
		t.Fatalf("child events = %+v", childData.Events)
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
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("OTLP payload is not JSON: %v\n%s", err, body)
	}
	text := string(body)
	for _, want := range []string{`"service.name"`, `"unit-test"`, `"otlp-span"`, `"b1"`, `"must-redact"`} {
		_ = want
	}
	if !strings.Contains(text, `"unit-test"`) || !strings.Contains(text, `"otlp-span"`) || !strings.Contains(text, `"b1"`) {
		t.Fatalf("OTLP payload missing expected fields: %s", body)
	}
	if strings.Contains(text, "must-redact") {
		t.Fatalf("OTLP payload leaked sensitive attribute: %s", body)
	}
	if !strings.Contains(text, redactedValue) {
		t.Fatalf("OTLP payload missing redaction marker: %s", body)
	}
	if !strings.Contains(text, "STATUS_CODE_ERROR") {
		t.Fatalf("OTLP payload missing error status: %s", body)
	}
	if err := exporter.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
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
