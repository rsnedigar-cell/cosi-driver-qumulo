package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/doctor"
)

type cliTestServer struct {
	server      *httptest.Server
	caFile      string
	mu          sync.Mutex
	methods     map[string]int
	version     string
	privileges  []string
	ifMatchGood bool
}

func newCLITestServer(t *testing.T, configure func(*cliTestServer)) *cliTestServer {
	t.Helper()
	ts := &cliTestServer{
		methods:     map[string]int{},
		version:     "Qumulo Core 7.9.2.2",
		privileges:  defaultCOSIPrivileges(),
		ifMatchGood: true,
	}
	if configure != nil {
		configure(ts)
	}
	ts.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ts.mu.Lock()
		ts.methods[r.Method]++
		ts.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer cli-test-token" && r.URL.Path != "/v1/session/login" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/version":
			_ = json.NewEncoder(w).Encode(map[string]string{"revision_id": ts.version})
		case "/v1/s3/buckets/probe":
			if r.Header.Get("If-Match") == "" {
				w.Header().Set("ETag", `"v1"`)
				_, _ = io.WriteString(w, `{"name":"probe"}`)
				return
			}
			if ts.ifMatchGood {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			w.Header().Set("ETag", `"v1"`)
			_, _ = io.WriteString(w, `{"name":"probe"}`)
		case "/v1/auth/whoami":
			_ = json.NewEncoder(w).Encode(map[string]any{"privileges": ts.privileges})
		case "/v1/audit/logs/":
			_, _ = io.WriteString(w, "driver started\nAuthorization: Bearer bearer-log-secret\nendpoint 10.99.88.77 token=log-token-value\n")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.server.Close)
	dir := t.TempDir()
	ts.caFile = filepath.Join(dir, "ca.crt")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.server.Certificate().Raw})
	if err := os.WriteFile(ts.caFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return ts
}

func defaultCOSIPrivileges() []string {
	privs, err := doctor.RequiredPrivileges(doctor.ProfileCOSI)
	if err != nil {
		panic(err)
	}
	return privs
}

func baseFlags(ts *cliTestServer) []string {
	return []string{
		"--endpoint", ts.server.URL,
		"--token", "cli-test-token",
		"--ca-file", ts.caFile,
		"--probe-bucket", "probe",
	}
}

func TestCLIPreflightAndDoctorJSONPass(t *testing.T) {
	ts := newCLITestServer(t, nil)
	for _, command := range []string{"preflight", "doctor"} {
		t.Run(command, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := append([]string{command}, baseFlags(ts)...)
			args = append(args, "--json")
			code := run(context.Background(), args, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("exit=%d stderr=%s stdout=%s", code, stderr.String(), stdout.String())
			}
			var report doctor.Report
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatalf("invalid JSON: %v\n%s", err, stdout.String())
			}
			if report.Status != doctor.StatusPass {
				t.Fatalf("report status=%q checks=%+v", report.Status, report.Checks)
			}
			if strings.Contains(stdout.String(), "cli-test-token") {
				t.Fatal("token leaked in JSON output")
			}
		})
	}
	ts.mu.Lock()
	for method := range ts.methods {
		if method != http.MethodGet {
			ts.mu.Unlock()
			t.Fatalf("CLI sent non-GET method %s: %v", method, ts.methods)
		}
	}
	ts.mu.Unlock()
}

func TestCLITextOutputAndLeadingJSONFlag(t *testing.T) {
	ts := newCLITestServer(t, nil)
	var stdout, stderr bytes.Buffer
	args := append([]string{"--json", "preflight"}, baseFlags(ts)...)
	code := run(context.Background(), args, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderr.String())
	}
	if !json.Valid(stdout.Bytes()) {
		t.Fatalf("leading --json did not produce JSON: %s", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	args = append([]string{"preflight"}, baseFlags(ts)...)
	code = run(context.Background(), args, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("text exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Overall: PASS") {
		t.Fatalf("text output = %s", stdout.String())
	}
}

func TestCLIFailuresAndExitCodes(t *testing.T) {
	t.Run("old core fails", func(t *testing.T) {
		ts := newCLITestServer(t, func(ts *cliTestServer) { ts.version = "Qumulo Core 5.3.3" })
		var stdout, stderr bytes.Buffer
		args := append([]string{"preflight"}, baseFlags(ts)...)
		args = append(args, "--json")
		if code := run(context.Background(), args, &stdout, &stderr); code != 1 {
			t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
		var report doctor.Report
		if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		if report.Status != doctor.StatusFail {
			t.Fatalf("status=%q", report.Status)
		}
	})

	t.Run("missing privileges fail", func(t *testing.T) {
		ts := newCLITestServer(t, func(ts *cliTestServer) { ts.privileges = []string{"PRIVILEGE_S3_BUCKETS_READ"} })
		var stdout, stderr bytes.Buffer
		args := append([]string{"doctor"}, baseFlags(ts)...)
		if code := run(context.Background(), args, &stdout, &stderr); code != 1 {
			t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
	})

	t.Run("dangerous privilege warns then strict fails", func(t *testing.T) {
		ts := newCLITestServer(t, func(ts *cliTestServer) {
			ts.privileges = append(ts.privileges, "PRIVILEGE_CLUSTER_ADMIN")
		})
		var stdout, stderr bytes.Buffer
		args := append([]string{"preflight"}, baseFlags(ts)...)
		if code := run(context.Background(), args, &stdout, &stderr); code != 0 {
			t.Fatalf("non-strict exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
		stdout.Reset()
		stderr.Reset()
		args = append(args, "--strict", "--json")
		if code := run(context.Background(), args, &stdout, &stderr); code != 1 {
			t.Fatalf("strict exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
	})

	t.Run("if-match unsupported fails", func(t *testing.T) {
		ts := newCLITestServer(t, func(ts *cliTestServer) { ts.ifMatchGood = false })
		var stdout, stderr bytes.Buffer
		args := append([]string{"preflight"}, baseFlags(ts)...)
		args = append(args, "--json")
		if code := run(context.Background(), args, &stdout, &stderr); code != 1 {
			t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
	})
}

func TestCLIUsageErrors(t *testing.T) {
	ts := newCLITestServer(t, nil)
	cases := [][]string{
		{},
		{"bogus"},
		{"preflight"},
		{"preflight", "--endpoint", ts.server.URL, "--profile", "bogus"},
		{"preflight", "--endpoint", ts.server.URL, "--unknown-flag"},
		{"preflight", "--endpoint", ts.server.URL, "--timeout", "0s"},
		{"preflight", "--endpoint", ts.server.URL, "extra-arg"},
		{"support-bundle"},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), args, &stdout, &stderr); code != 2 {
			t.Errorf("run(%v) exit=%d, want 2 (stderr=%s)", args, code, stderr.String())
		}
	}
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("help exit=%d", code)
	}
	if !strings.Contains(stdout.String(), "support-bundle") {
		t.Fatalf("help output missing subcommands: %s", stdout.String())
	}
}

func TestCLISupportBundleFileAndStdout(t *testing.T) {
	ts := newCLITestServer(t, nil)
	outPath := filepath.Join(t.TempDir(), "bundle.tar.gz")
	var stdout, stderr bytes.Buffer
	args := append([]string{"support-bundle"}, baseFlags(ts)...)
	args = append(args, "--redact-ips", "--output", outPath, "--json")
	if code := run(context.Background(), args, &stdout, &stderr); code != 0 {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	var summary map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("summary JSON invalid: %v\n%s", err, stdout.String())
	}
	if summary["output"] != outPath || summary["status"] != "ok" {
		t.Fatalf("summary = %v", summary)
	}
	archive, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(archive) < 2 || archive[0] != 0x1f || archive[1] != 0x8b {
		t.Fatal("support bundle is not gzip")
	}
	text := extractTarGzText(t, archive)
	for _, leaked := range []string{
		"cli-test-token", "bearer-log-secret", "log-token-value", "10.99.88.77",
	} {
		if strings.Contains(text, leaked) {
			t.Errorf("support bundle leaked %q:\n%s", leaked, text)
		}
	}
	if !strings.Contains(text, "report.json") || !strings.Contains(text, "logs.txt") {
		t.Fatalf("bundle entries missing: %s", text)
	}

	// Stdout mode emits the same tar.gz stream.
	stdout.Reset()
	stderr.Reset()
	args = append([]string{"support-bundle"}, baseFlags(ts)...)
	code := run(context.Background(), args, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("stdout bundle exit=%d stderr=%s", code, stderr.String())
	}
	if stdout.Len() < 2 || stdout.Bytes()[0] != 0x1f || stdout.Bytes()[1] != 0x8b {
		t.Fatal("stdout support bundle is not gzip")
	}
}

func extractTarGzText(t *testing.T, archive []byte) string {
	t.Helper()
	gzr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatalf("gzip: %v", err)
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	var out strings.Builder
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("tar: %v", err)
		}
		out.WriteString(hdr.Name)
		out.WriteByte('\n')
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(b)
		out.WriteByte('\n')
	}
	return out.String()
}
