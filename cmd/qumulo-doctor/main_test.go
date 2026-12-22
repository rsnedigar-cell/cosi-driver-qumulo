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
		case "/v1/s3/buckets/probe/policy":
			if r.Header.Get("If-Match") == "" {
				w.Header().Set("ETag", `"v1"`)
				_, _ = io.WriteString(w, `{"Id":"probe-policy"}`)
				return
			}
			if ts.ifMatchGood {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			w.Header().Set("ETag", `"v1"`)
			_, _ = io.WriteString(w, `{"Id":"probe-policy"}`)
		case "/v1/session/who-am-i":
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
			if report.Status != doctor.StatusWarn {
				t.Fatalf("report status=%q checks=%+v", report.Status, report.Checks)
			}
			if report.IfMatch == nil || report.IfMatch.Status != doctor.IfMatchInconclusive || report.IfMatch.WriteQualified {
				t.Fatalf("read-only if-match must be inconclusive: %+v", report.IfMatch)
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
	if !strings.Contains(stdout.String(), "Overall: WARN") {
		t.Fatalf("text output = %s", stdout.String())
	}
}

func TestCLIVersionReportsInjectedBuildVersion(t *testing.T) {
	oldVersion := version
	version = "1.0.0-test.7"
	t.Cleanup(func() { version = oldVersion })
	for _, args := range [][]string{
		{"--version"},
		{"version"},
		{"preflight", "--version"},
		{"support-bundle", "--version"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), args, &stdout, &stderr); code != exitOK {
			t.Fatalf("run(%v) exit=%d stderr=%s", args, code, stderr.String())
		}
		if got, want := stdout.String(), "qumulo-doctor 1.0.0-test.7\n"; got != want {
			t.Fatalf("run(%v) version output=%q, want %q", args, got, want)
		}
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

	t.Run("strict fails on an ordinary warning", func(t *testing.T) {
		ts := newCLITestServer(t, nil)
		var stdout, stderr bytes.Buffer
		args := append([]string{"preflight"}, baseFlags(ts)...)
		args = append(args, "--strict", "--json")
		if code := run(context.Background(), args, &stdout, &stderr); code != exitFail {
			t.Fatalf("strict warning exit=%d stdout=%s stderr=%s, want %d", code, stdout.String(), stderr.String(), exitFail)
		}
		var report doctor.Report
		if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		if !report.HasWarn() && report.Status != doctor.StatusFail {
			t.Fatalf("test requires a warning-producing check: %+v", report)
		}
	})

	t.Run("read-only policy probe never fails as unsupported", func(t *testing.T) {
		ts := newCLITestServer(t, func(ts *cliTestServer) { ts.ifMatchGood = false })
		var stdout, stderr bytes.Buffer
		args := append([]string{"preflight"}, baseFlags(ts)...)
		args = append(args, "--json")
		if code := run(context.Background(), args, &stdout, &stderr); code != 0 {
			t.Fatalf("exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
		var report doctor.Report
		if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		if report.IfMatch == nil || report.IfMatch.Status != doctor.IfMatchInconclusive {
			t.Fatalf("if-match = %+v", report.IfMatch)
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
	if !strings.Contains(text, "report.json") {
		t.Fatalf("bundle entries missing: %s", text)
	}
	if strings.Contains(text, "logs.txt") {
		t.Fatalf("free-form logs.txt must be omitted by default: %s", text)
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

func TestCLIHelpDoesNotPrintSecretDefaults(t *testing.T) {
	const syntheticToken = "synthetic-token-secret-abc123"
	const syntheticPassword = "synthetic-password-secret-xyz789"
	t.Setenv("QUMULO_TOKEN", syntheticToken)
	t.Setenv("QUMULO_PASSWORD", syntheticPassword)
	t.Setenv("QUMULO_USERNAME", "synthetic-username")
	for _, args := range [][]string{
		{"preflight", "--help"},
		{"doctor", "-h"},
		{"support-bundle", "--help"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), args, &stdout, &stderr); code != 0 {
			t.Fatalf("run(%v) exit=%d stderr=%s", args, code, stderr.String())
		}
		combined := stdout.String() + stderr.String()
		for _, secret := range []string{syntheticToken, syntheticPassword} {
			if strings.Contains(combined, secret) {
				t.Errorf("help for %v leaked secret %q:\n%s", args, secret, combined)
			}
		}
		if !strings.Contains(combined, "token") || !strings.Contains(combined, "password") {
			t.Errorf("help for %v missing flag descriptions:\n%s", args, combined)
		}
	}
}

func TestCLIEnvSecretsAppliedOnlyAfterParse(t *testing.T) {
	ts := newCLITestServer(t, nil)
	t.Setenv("QUMULO_TOKEN", "cli-test-token")
	t.Setenv("QUMULO_USERNAME", "env-user")
	t.Setenv("QUMULO_PASSWORD", "env-pass")
	var stdout, stderr bytes.Buffer
	args := []string{
		"preflight",
		"--endpoint", ts.server.URL,
		"--ca-file", ts.caFile,
		"--probe-bucket", "probe",
		"--json",
	}
	if code := run(context.Background(), args, &stdout, &stderr); code != 0 {
		t.Fatalf("env fallback run exit=%d stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	var report doctor.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Privileges == nil || report.Privileges.Status != doctor.StatusPass {
		t.Fatalf("env token was not applied: %+v", report.Privileges)
	}

	// An explicit flag takes precedence over the environment.
	ts2 := newCLITestServer(t, nil)
	stdout.Reset()
	stderr.Reset()
	args = append([]string{"preflight"}, baseFlags(ts2)...)
	args = append(args, "--json")
	if code := run(context.Background(), args, &stdout, &stderr); code != 0 {
		t.Fatalf("explicit token run exit=%d stderr=%s", code, stderr.String())
	}

	// --get-only without a pre-issued token is a usage error.
	stdout.Reset()
	stderr.Reset()
	code := run(context.Background(), []string{"preflight", "--endpoint", ts.server.URL, "--get-only", "--json"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("--get-only without token exit=%d, want 2 (stderr=%s)", code, stderr.String())
	}
}

func TestCLISupportBundleAtomicPrivateWriteNoSymlinkFollow(t *testing.T) {
	ts := newCLITestServer(t, nil)
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("victim-original-content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victim, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "bundle.tar.gz")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	args := append([]string{"support-bundle"}, baseFlags(ts)...)
	args = append(args, "--output", link)
	if code := run(context.Background(), args, &stdout, &stderr); code != 0 {
		t.Fatalf("symlink output run exit=%d stderr=%s", code, stderr.String())
	}
	victimData, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	if string(victimData) != "victim-original-content" {
		t.Fatalf("symlink target was overwritten: %q", victimData)
	}
	victimInfo, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if victimInfo.Mode().Perm() != 0o644 {
		t.Fatalf("symlink target mode changed to %#o", victimInfo.Mode().Perm())
	}
	linkInfo, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if linkInfo.Mode()&os.ModeSymlink != 0 {
		t.Fatal("output path is still a symlink")
	}
	if linkInfo.Mode().Perm() != 0o600 {
		t.Fatalf("bundle mode = %#o, want 0600", linkInfo.Mode().Perm())
	}
	archive, err := os.ReadFile(link)
	if err != nil {
		t.Fatal(err)
	}
	if len(archive) < 2 || archive[0] != 0x1f || archive[1] != 0x8b {
		t.Fatal("symlink-replaced output is not a gzip archive")
	}

	// Overwriting an existing 0644 regular file tightens permissions to 0600.
	existing := filepath.Join(dir, "existing.tar.gz")
	if err := os.WriteFile(existing, []byte("old-public-bundle"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existing, 0o644); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	args = append([]string{"support-bundle"}, baseFlags(ts)...)
	args = append(args, "--output", existing)
	if code := run(context.Background(), args, &stdout, &stderr); code != 0 {
		t.Fatalf("existing output run exit=%d stderr=%s", code, stderr.String())
	}
	existingInfo, err := os.Stat(existing)
	if err != nil {
		t.Fatal(err)
	}
	if existingInfo.Mode().Perm() != 0o600 {
		t.Fatalf("overwritten bundle mode = %#o, want 0600", existingInfo.Mode().Perm())
	}
}

func readHelmArtifact(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "helm", "cosi-driver-qumulo", rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(data)
}

func TestHelmObservabilityTemplateContracts(t *testing.T) {
	sm := readHelmArtifact(t, filepath.Join("templates", "servicemonitor.yaml"))
	for _, want := range []string{
		"targetLabel: release",
		"replacement: {{ .Release.Name | quote }}",
		"csi-controller",
		"csi-node",
		"$csiMonitoring := and .Values.csi.enabled .Values.metrics.enabled .Values.metrics.serviceMonitor.enabled",
		"metrics.serviceMonitor.scrapeTimeout",
	} {
		if !strings.Contains(sm, want) {
			t.Errorf("servicemonitor.yaml missing %q", want)
		}
	}
	pr := readHelmArtifact(t, filepath.Join("templates", "prometheusrule.yaml"))
	for _, forbidden := range []string{
		"qumulo_csi_nfs_lazy_unmount", "qumulo_csi_hung_unmounts",
		"qumulo_circuit_breaker", "qumulo_grant_rotation",
		"qumulo_policy_audit_failures", "qumulo_namespace_quota_utilization_ratio",
	} {
		if strings.Contains(pr, forbidden) {
			t.Errorf("prometheusrule.yaml still references unemitted metric %q", forbidden)
		}
	}
	for _, want := range []string{
		"qumulo_cosi_rpc_total{release=\"{{ .Release.Name }}\"",
		"qumulo_csi_operations_total{release=\"{{ .Release.Name }}\"",
		"sum by (release, namespace, tier) (qumulo_namespace_used_bytes",
		"qumulo_namespace_quota_bytes{release=\"{{ .Release.Name }}\"} > 0",
		"sum by (release, method)",
		"release: {{ .Release.Name | quote }}",
	} {
		if !strings.Contains(pr, want) {
			t.Errorf("prometheusrule.yaml missing %q", want)
		}
	}
	graf := readHelmArtifact(t, filepath.Join("templates", "grafana-dashboard-configmap.yaml"))
	for _, forbidden := range []string{"${DS_PROMETHEUS}", "qumulo_csi_nfs_lazy_unmount", "qumulo_circuit_breaker", "qumulo_grant_rotation", "qumulo_policy_audit_failures"} {
		if strings.Contains(graf, forbidden) {
			t.Errorf("grafana dashboard still references %q", forbidden)
		}
	}
	for _, want := range []string{
		`"uid": "${datasource}"`,
		`"type": "prometheus"`,
		"$dashboardUID",
		"$dashboardFile",
		"qumulo_namespace_quota_bytes{release=\\\"{{ .Release.Name }}\\\"} > 0",
	} {
		if !strings.Contains(graf, want) {
			t.Errorf("grafana dashboard template missing %q", want)
		}
	}
	if strings.Count(graf, `"uid": "${datasource}"`) < 10 {
		t.Errorf("dashboard panels/targets do not all use the datasource variable: count=%d", strings.Count(graf, `"uid": "${datasource}"`))
	}
	schemaText := readHelmArtifact(t, "values.schema.json")
	var schema map[string]any
	if err := json.Unmarshal([]byte(schemaText), &schema); err != nil {
		t.Fatalf("values.schema.json invalid: %v", err)
	}
	metrics := schema["properties"].(map[string]any)["metrics"].(map[string]any)["properties"].(map[string]any)
	serviceMonitor := metrics["serviceMonitor"].(map[string]any)["properties"].(map[string]any)
	if _, ok := serviceMonitor["interval"].(map[string]any)["pattern"].(string); !ok {
		t.Error("values.schema.json interval lacks a Go duration pattern")
	}
	if _, ok := serviceMonitor["scrapeTimeout"].(map[string]any)["pattern"].(string); !ok {
		t.Error("values.schema.json scrapeTimeout lacks a Go duration pattern")
	}
	additional := serviceMonitor["additionalLabels"].(map[string]any)["additionalProperties"].(map[string]any)
	if additional["type"] != "string" {
		t.Error("serviceMonitor.additionalLabels must be string-valued in schema")
	}
	values := readHelmArtifact(t, "values.yaml")
	if !strings.Contains(values, "metricsPort: 9092") {
		t.Error("values.yaml missing CSI node metricsPort")
	}
}
