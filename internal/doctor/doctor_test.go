package doctor

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeProbe struct {
	version     string
	versionErr  error
	ifMatch     IfMatchResult
	ifMatchErr  error
	privileges  []string
	privErr     error
	tlsInfo     TLSInfo
	tlsErr      error
	logs        []string
	diagnostics map[string]string
	config      map[string]string
}

func (f *fakeProbe) Version(context.Context) (string, error) { return f.version, f.versionErr }
func (f *fakeProbe) CheckIfMatch(context.Context, string) (IfMatchResult, error) {
	return f.ifMatch, f.ifMatchErr
}
func (f *fakeProbe) AssignedPrivileges(context.Context) ([]string, error) {
	return append([]string(nil), f.privileges...), f.privErr
}
func (f *fakeProbe) TLSInfo(context.Context) (TLSInfo, error) { return f.tlsInfo, f.tlsErr }
func (f *fakeProbe) Logs(context.Context) ([]string, error) {
	return append([]string(nil), f.logs...), nil
}
func (f *fakeProbe) Diagnostics(context.Context) (map[string]string, error) {
	if f.diagnostics == nil {
		return nil, nil
	}
	out := make(map[string]string, len(f.diagnostics))
	for k, v := range f.diagnostics {
		out[k] = v
	}
	return out, nil
}
func (f *fakeProbe) ConfigSummary() map[string]string {
	out := make(map[string]string, len(f.config))
	for k, v := range f.config {
		out[k] = v
	}
	return out
}

func goodProbe() *fakeProbe {
	privs, _ := RequiredPrivileges(ProfileCOSI)
	return &fakeProbe{
		version:    "Qumulo Core 7.9.2.2",
		ifMatch:    IfMatchResult{Status: IfMatchSupported, ProbePath: "/v1/s3/buckets/probe/policy", ETagPresent: true, Conditional: true, WriteQualified: true, Evidence: "disposable-bucket stale PUT rejected with HTTP 412"},
		privileges: privs,
		tlsInfo: TLSInfo{
			Endpoint:       "qumulo.example.com",
			Scheme:         "https",
			TLSVersion:     tls.VersionTLS13,
			Version:        "TLS1.3",
			TLSVersionName: "TLS1.3",
			CipherSuite:    "TLS_AES_128_GCM_SHA256",
			Verified:       true,
			VerifiedChains: 1,
			NotAfter:       time.Now().Add(24 * time.Hour),
		},
	}
}

func mustPrivileges(t *testing.T, profile RoleProfile) []string {
	t.Helper()
	privs, err := RequiredPrivileges(profile)
	if err != nil {
		t.Fatalf("RequiredPrivileges: %v", err)
	}
	return privs
}

func TestRequiredPrivilegesProfiles(t *testing.T) {
	cosi, err := RequiredPrivileges(ProfileCOSI)
	if err != nil {
		t.Fatal(err)
	}
	csi, err := RequiredPrivileges(ProfileCSI)
	if err != nil {
		t.Fatal(err)
	}
	dual, err := RequiredPrivileges(ProfileDual)
	if err != nil {
		t.Fatal(err)
	}
	dualFull, err := RequiredPrivileges(ProfileFull)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(dual, dualFull) {
		t.Fatalf("dual and full differ: %v vs %v", dual, dualFull)
	}
	union := map[string]bool{}
	for _, p := range append(append([]string{}, cosi...), csi...) {
		union[p] = true
	}
	if len(dual) != len(union) {
		t.Fatalf("dual has %d privileges, want union %d", len(dual), len(union))
	}
	for p := range union {
		found := false
		for _, d := range dual {
			if d == p {
				found = true
			}
		}
		if !found {
			t.Errorf("dual missing %s", p)
		}
	}
	if _, err := RequiredPrivileges("bogus"); err == nil {
		t.Fatal("unknown profile accepted")
	}
	if p, err := NormalizeProfile("FULL"); err != nil || p != ProfileDual {
		t.Fatalf("NormalizeProfile(FULL)=%q,%v", p, err)
	}
}

func TestDoctorAllChecksPass(t *testing.T) {
	probe := goodProbe()
	report, err := RunDoctor(context.Background(), probe, Options{Profile: ProfileCOSI})
	if err != nil {
		t.Fatalf("RunDoctor: %v", err)
	}
	if report.Status != StatusPass {
		t.Fatalf("status = %q, report = %+v", report.Status, report)
	}
	if len(report.Checks) != 4 {
		t.Fatalf("checks = %d", len(report.Checks))
	}
	if report.Version == nil || !report.Version.Qualified {
		t.Fatalf("version report = %+v", report.Version)
	}
	for _, feature := range []string{FeatureS3, FeatureSnapshots, FeatureQuotas, FeatureNFSv41, FeatureSMB3} {
		info, ok := report.Features[feature]
		if !ok || !info.Supported {
			t.Errorf("feature %s = %+v", feature, info)
		}
	}
	if report.IfMatch == nil || report.IfMatch.Status != IfMatchSupported {
		t.Fatalf("if-match = %+v", report.IfMatch)
	}
	if report.Privileges == nil || report.Privileges.Status != StatusPass {
		t.Fatalf("privileges = %+v", report.Privileges)
	}
	if report.TLS == nil || report.TLS.Status != StatusPass {
		t.Fatalf("tls = %+v", report.TLS)
	}
}

func TestDoctorVersionQualification(t *testing.T) {
	probe := goodProbe()
	probe.version = "Qumulo Core 5.3.3"
	report, err := RunDoctor(context.Background(), probe, Options{Profile: ProfileCOSI})
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != StatusFail || report.Checks[0].Status != StatusFail {
		t.Fatalf("old Core should fail floor: %+v", report.Checks[0])
	}
	if report.Features[FeatureS3].Supported != true {
		t.Fatal("S3 should be supported at 5.3.3")
	}
	probe.version = "Qumulo Core 7.2.0"
	probe.versionErr = nil
	report, _ = RunDoctor(context.Background(), probe, Options{Profile: ProfileCOSI, MinimumVersion: "7.2.0"})
	if report.Status != StatusPass {
		t.Fatalf("7.2.0 should pass 7.2.0 floor: %+v", report.Status)
	}
	probe.versionErr = errors.New("unreachable")
	report, _ = RunDoctor(context.Background(), probe, Options{Profile: ProfileCOSI})
	if report.Status != StatusFail {
		t.Fatalf("version error should fail: %+v", report.Status)
	}
}

func TestPrivilegeAuditProfilesAndDanger(t *testing.T) {
	cosi := mustPrivileges(t, ProfileCOSI)
	audit := AuditPrivileges(cosi, ProfileCOSI, false)
	if audit.Status != StatusPass || len(audit.Missing) != 0 || len(audit.Dangerous) != 0 {
		t.Fatalf("valid cosi audit = %+v", audit)
	}
	// COSI profile is not sufficient for CSI.
	audit = AuditPrivileges(cosi, ProfileCSI, false)
	if audit.Status != StatusFail || len(audit.Missing) == 0 {
		t.Fatalf("cosi for csi audit = %+v", audit)
	}
	partial := cosi[:len(cosi)-1]
	audit = AuditPrivileges(partial, ProfileCOSI, false)
	if audit.Status != StatusFail || len(audit.Missing) != 1 {
		t.Fatalf("missing privilege audit = %+v", audit)
	}

	dangerList := []string{
		"PRIVILEGE_CLUSTER_ADMIN",
		"*",
		"PRIVILEGE_ROOT",
		"PRIVILEGE_AUDIT_WRITE",
	}
	for _, danger := range dangerList {
		granted := append(append([]string{}, cosi...), danger)
		audit = AuditPrivileges(granted, ProfileCOSI, false)
		if audit.Status != StatusWarn || len(audit.Dangerous) == 0 {
			t.Errorf("danger %q non-strict audit = %+v", danger, audit)
		}
		audit = AuditPrivileges(granted, ProfileCOSI, true)
		if audit.Status != StatusFail || len(audit.Dangerous) == 0 {
			t.Errorf("danger %q strict audit = %+v", danger, audit)
		}
	}
	// A wildcard satisfies all required privileges but is still flagged.
	audit = AuditPrivileges([]string{"*"}, ProfileDual, false)
	if audit.Status != StatusWarn || len(audit.Missing) != 0 {
		t.Fatalf("wildcard audit = %+v", audit)
	}
	// Duplicate privileges are deduplicated.
	dup := append(append([]string{}, cosi...), cosi...)
	audit = AuditPrivileges(dup, ProfileCOSI, false)
	if audit.Status != StatusPass || len(audit.Granted) != len(cosi) {
		t.Fatalf("dedup audit = %+v", audit)
	}
}

func TestDoctorPrivilegesAndSnapshots(t *testing.T) {
	probe := goodProbe()
	probe.privileges = append(probe.privileges, "PRIVILEGE_CLUSTER_ADMIN")
	report, _ := RunDoctor(context.Background(), probe, Options{Profile: ProfileCOSI})
	if report.Status != StatusWarn {
		t.Fatalf("danger non-strict status = %q", report.Status)
	}
	report, _ = RunDoctor(context.Background(), probe, Options{Profile: ProfileCOSI, Strict: true})
	if report.Status != StatusFail {
		t.Fatalf("danger strict status = %q", report.Status)
	}

	probe = goodProbe()
	probe.privileges = mustPrivileges(t, ProfileCSI)
	report, _ = RunDoctor(context.Background(), probe, Options{Profile: ProfileCSI, RequireSnapshots: true})
	if report.Status != StatusFail || report.Privileges == nil {
		t.Fatalf("missing snapshots should fail: %+v", report.Status)
	}
	probe.privileges = append(probe.privileges, "PRIVILEGE_SNAPSHOT_READ", "PRIVILEGE_SNAPSHOT_WRITE")
	report, _ = RunDoctor(context.Background(), probe, Options{Profile: ProfileCSI, RequireSnapshots: true})
	if report.Status != StatusPass {
		t.Fatalf("snapshots should pass: %+v", report.Status)
	}

	probe = goodProbe()
	probe.privErr = errors.New("forbidden")
	report, _ = RunDoctor(context.Background(), probe, Options{Profile: ProfileCOSI})
	if report.Status != StatusWarn {
		t.Fatalf("priv error non-strict = %q", report.Status)
	}
	report, _ = RunDoctor(context.Background(), probe, Options{Profile: ProfileCOSI, Strict: true})
	if report.Status != StatusFail {
		t.Fatalf("priv error strict = %q", report.Status)
	}
}

func TestDoctorIfMatchStatuses(t *testing.T) {
	cases := []struct {
		name   string
		result IfMatchResult
		err    error
		want   Status
	}{
		{"supported with write evidence", IfMatchResult{Status: IfMatchSupported, WriteQualified: true, Evidence: "disposable-bucket PUT rejected stale validator"}, nil, StatusPass},
		{"supported without write evidence is downgraded", IfMatchResult{Status: IfMatchSupported, Conditional: true}, nil, StatusWarn},
		{"unsupported", IfMatchResult{Status: IfMatchUnsupported}, nil, StatusFail},
		{"inconclusive", IfMatchResult{Status: IfMatchInconclusive}, nil, StatusWarn},
		{"probe error", IfMatchResult{Status: IfMatchSupported}, errors.New("timeout"), StatusWarn},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probe := goodProbe()
			probe.ifMatch = tc.result
			probe.ifMatchErr = tc.err
			report, err := RunDoctor(context.Background(), probe, Options{Profile: ProfileCOSI})
			if err != nil {
				t.Fatal(err)
			}
			if report.Checks[1].Status != tc.want {
				t.Fatalf("if-match check = %+v, want %q", report.Checks[1], tc.want)
			}
			if report.IfMatch == nil {
				t.Fatal("if_match result missing")
			}
		})
	}
}

func TestDoctorTLSPosture(t *testing.T) {
	tlsCases := []struct {
		name       string
		mutate     func(*TLSInfo)
		strict     bool
		wantStatus Status
	}{
		{"https tls13 verified", func(i *TLSInfo) {}, false, StatusPass},
		{"https tls12 non-strict", func(i *TLSInfo) { i.TLSVersion = tls.VersionTLS12; i.Version = "TLS1.2" }, false, StatusPass},
		{"https tls12 strict", func(i *TLSInfo) { i.TLSVersion = tls.VersionTLS12; i.Version = "TLS1.2" }, true, StatusFail},
		{"http scheme", func(i *TLSInfo) { i.Scheme = "http" }, false, StatusFail},
		{"tls11", func(i *TLSInfo) { i.TLSVersion = tls.VersionTLS11; i.Version = "TLS1.1" }, false, StatusFail},
		{"unverified chain", func(i *TLSInfo) { i.Verified = false }, false, StatusFail},
		{"insecure skip non-strict", func(i *TLSInfo) { i.InsecureSkipVerify = true; i.Verified = false }, false, StatusWarn},
		{"insecure skip strict", func(i *TLSInfo) { i.InsecureSkipVerify = true; i.Verified = false }, true, StatusFail},
		{"expired", func(i *TLSInfo) { i.Expired = true }, false, StatusFail},
		{"past notafter", func(i *TLSInfo) { i.NotAfter = time.Now().Add(-time.Hour) }, false, StatusFail},
		{"handshake error", func(i *TLSInfo) { i.Error = "bad certificate" }, false, StatusFail},
	}
	for _, tc := range tlsCases {
		t.Run(tc.name, func(t *testing.T) {
			probe := goodProbe()
			tc.mutate(&probe.tlsInfo)
			report, err := RunDoctor(context.Background(), probe, Options{Profile: ProfileCOSI, Strict: tc.strict})
			if err != nil {
				t.Fatal(err)
			}
			if report.TLS == nil || report.TLS.Status != tc.wantStatus {
				t.Fatalf("tls = %+v, want %q", report.TLS, tc.wantStatus)
			}
		})
	}

	probe := goodProbe()
	probe.tlsInfo = TLSInfo{}
	probe.tlsErr = errors.New("connection refused")
	report, _ := RunDoctor(context.Background(), probe, Options{Profile: ProfileCOSI})
	if report.TLS == nil || report.TLS.Status != StatusFail {
		t.Fatalf("tls probe error = %+v", report.TLS)
	}
}

const testPrivateIP1 = "10.20.30.40"
const testPrivateIP2 = "192.168.1.50"

var exampleAWSAccessKey = "AKIA" + "1234567890ABCDEF"

func TestRedactStringSecretsAndIPs(t *testing.T) {
	secret := "s3cr3t-value"
	input := strings.Join([]string{
		"password=superSecretPassword123",
		`{"access_key_id":"` + exampleAWSAccessKey + `","secret_access_key":"` + secret + `"}`,
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature",
		"grant_key: grant-key-material-12345678901234567890",
		"token=abc123",
		"QUMULO_TOKEN=env-secret-token",
		"cookie: session=abcdef",
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEAfakefakefakefakefakefakefakefake",
		"-----END RSA PRIVATE KEY-----",
		"endpoint https://user:password@qumulo.example.com:8000/v1/version",
		"endpoint " + testPrivateIP1 + " and " + testPrivateIP2 + " and 172.16.5.6 and 127.0.0.1 and 169.254.10.20",
		"public address 203.0.113.9 should remain",
	}, "\n")
	out := RedactString(input, true)
	for _, leaked := range []string{
		"superSecretPassword123", secret, exampleAWSAccessKey, "eyJhbGciOiJIUzI1NiJ9",
		"grant-key-material", "abc123", "env-secret-token", "session=abcdef",
		"MIIEowIBAAKCAQEA", "user:password", testPrivateIP1, testPrivateIP2, "172.16.5.6",
		"127.0.0.1", "169.254.10.20",
	} {
		if strings.Contains(out, leaked) {
			t.Errorf("redacted output still contains %q:\n%s", leaked, out)
		}
	}
	if !strings.Contains(out, "203.0.113.9") {
		t.Errorf("public IP unexpectedly redacted:\n%s", out)
	}
	if !strings.Contains(out, "[REDACTED_IP]") || !strings.Contains(out, "[REDACTED PRIVATE KEY]") {
		t.Errorf("missing redaction markers:\n%s", out)
	}
	// With RedactIPs=false internal IPs remain, but secrets are still removed.
	outNoIP := RedactString(input, false)
	if !strings.Contains(outNoIP, testPrivateIP1) || !strings.Contains(outNoIP, testPrivateIP2) {
		t.Errorf("internal IPs were redacted despite redactIPs=false:\n%s", outNoIP)
	}
	if strings.Contains(outNoIP, "superSecretPassword123") || strings.Contains(outNoIP, secret) {
		t.Errorf("secrets not redacted when redactIPs=false:\n%s", outNoIP)
	}
	if got := RedactString("", true); got != "" {
		t.Fatalf("empty redaction = %q", got)
	}
}

func TestGenerateSupportBundleDeterministicSanitizedTarGz(t *testing.T) {
	probe := goodProbe()
	probe.config = map[string]string{
		"endpoint": "10.11.12.13",
		"scheme":   "https",
		"note":     "token=config-secret-token",
	}
	probe.diagnostics = map[string]string{"version": "192.168.99.10", "password": "diag-secret"}
	probe.logs = []string{
		"started on 10.0.0.5 with Authorization: Bearer log:bearer:token",
		"password=log-password-value",
		"AWS access key " + exampleAWSAccessKey,
		"-----BEGIN PRIVATE KEY-----\nYWJjZGVmZ2hpamts\n-----END PRIVATE KEY-----",
		"customer public IP 203.0.113.5",
	}
	opts := SupportBundleOptions{
		Probe:       probe,
		Options:     Options{Profile: ProfileCOSI},
		RedactIPs:   true,
		IncludeLogs: true,
		Logs:        map[string]string{"driver": "token=override-secret"},
	}
	archive1, err := GenerateSupportBundle(context.Background(), opts)
	if err != nil {
		t.Fatalf("GenerateSupportBundle: %v", err)
	}
	archive2, err := GenerateSupportBundle(context.Background(), probe, opts.Options, true)
	if err == nil {
		// Third argument true is not a supported type; ensure deterministic
		// generation works with the supported options form instead.
		_ = archive2
	}
	archive2, err = GenerateSupportBundle(context.Background(), opts)
	if err != nil {
		t.Fatalf("second GenerateSupportBundle: %v", err)
	}
	if !bytes.Equal(archive1, archive2) {
		t.Fatal("support bundle bytes are not deterministic")
	}

	gzr, err := gzip.NewReader(bytes.NewReader(archive1))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	files := map[string][]byte{}
	var names []string
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("tar next: %v", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			t.Fatalf("unexpected tar entry type %v", hdr.Typeflag)
		}
		if hdr.Mode != 0o600 {
			t.Fatalf("tar entry %s mode = %#o, want 0600", hdr.Name, hdr.Mode)
		}
		content, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, hdr.Name)
		files[hdr.Name] = content
	}
	if !sort.StringsAreSorted(names) {
		t.Fatalf("tar entries not sorted: %v", names)
	}
	for _, required := range []string{"report.json", "version.txt", "config.json", "logs.txt", "diagnostics.json"} {
		if _, ok := files[required]; !ok {
			t.Errorf("bundle missing %s (have %v)", required, names)
		}
	}
	var report Report
	if err := json.Unmarshal(files["report.json"], &report); err != nil {
		t.Fatalf("report.json invalid: %v", err)
	}
	if report.Status != StatusPass {
		t.Fatalf("bundled report status = %q", report.Status)
	}
	all := string(archive1)
	// Decompress and inspect text files for leaked secrets/IPs.
	var text strings.Builder
	for name, content := range files {
		text.WriteString(name)
		text.WriteString("\n")
		text.Write(content)
		text.WriteString("\n")
	}
	textOut := text.String()
	for _, leaked := range []string{
		"10.11.12.13", "192.168.99.10", "10.0.0.5", "config-secret-token",
		"diag-secret", "log-bearer-token", "log:bearer:token", "log-password-value",
		"AKIA" + "1234567890ABCDEF", "YWJjZGVmZ2hpamts", "override-secret",
	} {
		if strings.Contains(textOut, leaked) {
			t.Errorf("support bundle leaked %q:\n%s", leaked, textOut)
		}
	}
	if _, ok := files["logs.txt"]; !ok {
		t.Error("logs.txt missing when IncludeLogs is explicitly enabled")
	}
	if strings.Contains(all, "log-password-value") {
		t.Error("compressed bundle contains plaintext secret")
	}
	if !strings.Contains(textOut, "203.0.113.5") {
		t.Error("public test IP should remain in bundle")
	}

	// RedactIPs=false keeps private IPs but still redacts secrets.
	opts.RedactIPs = false
	noIPArchive, err := GenerateSupportBundle(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	gzr2, _ := gzip.NewReader(bytes.NewReader(noIPArchive))
	tr2 := tar.NewReader(gzr2)
	var noIPText strings.Builder
	for {
		_, err := tr2.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr2)
		noIPText.Write(b)
		noIPText.WriteString("\n")
	}
	_ = gzr2.Close()
	if !strings.Contains(noIPText.String(), "10.11.12.13") {
		t.Error("expected private IP when RedactIPs=false")
	}
	if strings.Contains(noIPText.String(), "config-secret-token") {
		t.Error("secret leaked when RedactIPs=false")
	}

	// CollectSupportBundle returns the structured bundle and rejects no probe.
	bundle, err := CollectSupportBundle(context.Background(), probe, Options{Profile: ProfileCOSI})
	if err != nil {
		t.Fatalf("CollectSupportBundle: %v", err)
	}
	if bundle.Version == "" || bundle.Report == nil {
		t.Fatalf("incomplete bundle: %+v", bundle)
	}
	if _, err := GenerateSupportBundle(context.Background()); err == nil {
		t.Fatal("bundle without probe should fail")
	}
}

func TestHTTPProbeReadOnlyQualificationAndTLS(t *testing.T) {
	var mu sync.Mutex
	methods := map[string]int{}
	privs := mustPrivileges(t, ProfileCOSI)
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods[r.Method]++
		mu.Unlock()
		switch r.URL.Path {
		case "/v1/version":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"revision_id":"Qumulo Core 7.9.2.2"}`)
		case "/v1/s3/buckets/probe-bucket/policy":
			if r.Header.Get("If-Match") == "" {
				w.Header().Set("ETag", `"policy-etag-1"`)
				_, _ = io.WriteString(w, `{"Id":"bucket-policy"}`)
				return
			}
			w.WriteHeader(http.StatusPreconditionFailed)
		case "/v1/session/who-am-i":
			_ = json.NewEncoder(w).Encode(map[string]any{"privileges": privs})
		case "/v1/audit/logs/":
			_, _ = io.WriteString(w, "line one token=log-token 10.1.2.3\nline two\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	cfg := HTTPProbeConfig{
		Endpoint:    srv.URL,
		Token:       "probe-token",
		CABundlePEM: certPEM,
		Timeout:     5 * time.Second,
		ProbeBucket: "probe-bucket",
	}
	probe, err := NewHTTPProbe(cfg)
	if err != nil {
		t.Fatalf("NewHTTPProbe: %v", err)
	}
	version, err := probe.Version(context.Background())
	if err != nil || !strings.Contains(version, "7.9.2.2") {
		t.Fatalf("Version = %q, %v", version, err)
	}
	ifMatch, err := probe.CheckIfMatch(context.Background(), "probe-bucket")
	if err != nil {
		t.Fatalf("CheckIfMatch: %v", err)
	}
	if ifMatch.Status != IfMatchInconclusive || !ifMatch.ETagPresent || !ifMatch.Conditional || ifMatch.WriteQualified {
		t.Fatalf("if-match = %+v", ifMatch)
	}
	if ifMatch.ProbePath != "/v1/s3/buckets/probe-bucket/policy" {
		t.Fatalf("if-match path = %q", ifMatch.ProbePath)
	}
	gotPrivs, err := probe.AssignedPrivileges(context.Background())
	if err != nil {
		t.Fatalf("AssignedPrivileges: %v", err)
	}
	if len(gotPrivs) != len(privs) {
		t.Fatalf("privileges = %v, want %v", gotPrivs, privs)
	}
	tlsInfo, err := probe.TLSInfo(context.Background())
	if err != nil {
		t.Fatalf("TLSInfo: %v", err)
	}
	if tlsInfo.Scheme != "https" || !tlsInfo.Verified || tlsInfo.TLSVersion < tls.VersionTLS12 {
		t.Fatalf("tls info = %+v", tlsInfo)
	}
	logs, err := probe.Logs(context.Background())
	if err != nil || len(logs) == 0 {
		t.Fatalf("logs = %v, %v", logs, err)
	}

	report, err := RunDoctor(context.Background(), probe, Options{Profile: ProfileCOSI, ProbeBucket: "probe-bucket"})
	if err != nil {
		t.Fatalf("RunDoctor: %v", err)
	}
	if report.Status != StatusWarn {
		t.Fatalf("read-only policy probe report = %+v", report)
	}
	if report.IfMatch == nil || report.IfMatch.Status != IfMatchInconclusive {
		t.Fatalf("read-only if-match must be inconclusive: %+v", report.IfMatch)
	}

	mu.Lock()
	defer mu.Unlock()
	for method := range methods {
		if method != http.MethodGet {
			t.Fatalf("HTTP probe sent non-read-only method %s: %v", method, methods)
		}
	}
}

func TestHTTPProbeIfMatchReadOnlyPolicyProbeIsAlwaysInconclusive(t *testing.T) {
	var mu sync.Mutex
	paths := map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/s3/buckets/ignore-if-match/policy", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("ETag", `"v1"`)
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	mux.HandleFunc("/v1/s3/buckets/missing/policy", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths[r.URL.Path]++
		mu.Unlock()
		http.NotFound(w, r)
	})
	mux.HandleFunc("/v1/version", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("ETag", `"version-etag"`)
		if r.Header.Get("If-Match") != "" {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		_, _ = io.WriteString(w, `{"revision_id":"Qumulo Core 7.2.0"}`)
	})
	mux.HandleFunc("/v1/s3/buckets/ignore-if-match", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("ETag", `"v1"`)
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	probe, err := NewHTTPProbe(HTTPProbeConfig{
		Endpoint:   srv.URL,
		Token:      "t",
		HTTPClient: srv.Client(),
		Timeout:    5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := probe.CheckIfMatch(context.Background(), "ignore-if-match")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != IfMatchInconclusive || res.WriteQualified {
		t.Fatalf("ignored If-Match status = %q (%s)", res.Status, res.Reason)
	}
	if res.ProbePath != "/v1/s3/buckets/ignore-if-match/policy" {
		t.Fatalf("probe path = %q, want policy resource", res.ProbePath)
	}
	probe2, _ := NewHTTPProbe(HTTPProbeConfig{Endpoint: srv.URL, Token: "t", HTTPClient: srv.Client(), Timeout: 5 * time.Second})
	res, err = probe2.CheckIfMatch(context.Background(), "missing")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != IfMatchInconclusive {
		t.Fatalf("missing policy status = %q", res.Status)
	}
	mu.Lock()
	if paths["/v1/version"] != 0 || paths["/v1/s3/buckets/ignore-if-match"] != 0 {
		mu.Unlock()
		t.Fatalf("read-only probe queried non-policy resources: %v", paths)
	}
	mu.Unlock()

	for _, bad := range []HTTPProbeConfig{
		{},
		{Endpoint: "http://127.0.0.1:8000", Token: "t"},
		{Endpoint: "ftp://qumulo.example.com"},
		{Endpoint: "https://user:pass@qumulo.example.com"},
		{Endpoint: "https://qumulo.example.com/path"},
		{Endpoint: "https://qumulo.example.com", RESTPort: "notaport"},
	} {
		if p, err := NewHTTPProbe(bad); err == nil {
			_ = p
			t.Errorf("invalid probe config accepted: %+v", bad)
		}
	}
}

func TestHTTPProbePasswordLoginAndCAFile(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	logins := 0
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/session/login" {
			if r.Method != http.MethodPost {
				t.Errorf("login method = %s", r.Method)
			}
			mu.Lock()
			logins++
			mu.Unlock()
			var creds map[string]string
			_ = json.NewDecoder(r.Body).Decode(&creds)
			if creds["username"] != "user" || creds["password"] != "pass" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"bearer_token":"session-token"}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer session-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"revision_id":"Qumulo Core 7.2.0"}`)
	}))
	defer srv.Close()
	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	probe, err := NewHTTPProbe(HTTPProbeConfig{
		Endpoint: srv.URL,
		Username: "user",
		Password: "pass",
		CAFile:   caPath,
		Timeout:  5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	v, err := probe.Version(context.Background())
	if err != nil || !strings.Contains(v, "7.2.0") {
		t.Fatalf("Version = %q, %v", v, err)
	}
	mu.Lock()
	gotLogins := logins
	mu.Unlock()
	if gotLogins != 1 {
		t.Fatalf("logins = %d, want 1", gotLogins)
	}
}

func TestCollectSupportBundleSanitizesReportAndErrors(t *testing.T) {
	probe := goodProbe()
	probe.ifMatch = IfMatchResult{Status: IfMatchInconclusive, Reason: "probe endpoint 10.1.2.3 unavailable"}
	opts := SupportBundleOptions{
		Probe:     probe,
		Options:   Options{Profile: ProfileCOSI},
		RedactIPs: true,
		Config:    map[string]string{"endpoint": "qumulo.internal"},
	}
	bundle, err := CollectSupportBundle(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	reportJSON, _ := json.Marshal(bundle.Report)
	if strings.Contains(string(reportJSON), "10.1.2.3") {
		t.Fatalf("report leaked private IP: %s", reportJSON)
	}
	if _, err := CollectSupportBundle(context.Background(), Options{}); err == nil {
		t.Fatal("missing probe should error")
	}
	if _, err := CollectSupportBundle(context.Background(), 123); err == nil {
		t.Fatal("unsupported bundle arg should error")
	}
}

func TestHTTPProbeHTTPSOnlyNoRedirectsAndTLSMinimum(t *testing.T) {
	// Plain HTTP endpoints are rejected at construction before any request.
	for _, endpoint := range []string{"http://127.0.0.1:8000", "http://qumulo.example.com"} {
		if p, err := NewHTTPProbe(HTTPProbeConfig{Endpoint: endpoint, Token: "t"}); err == nil {
			_ = p
			t.Errorf("plaintext endpoint accepted: %s", endpoint)
		}
	}
	// Client cloning enforces TLS >= 1.2 and disables redirects without
	// mutating the injected client or its transport.
	base := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true}}}
	cloned, err := cloneProbeHTTPClient(base, &tls.Config{MinVersion: tls.VersionTLS12}, time.Second, "qumulo.example.com")
	if err != nil {
		t.Fatalf("cloneProbeHTTPClient: %v", err)
	}
	if cloned.CheckRedirect == nil || base.CheckRedirect != nil {
		t.Fatal("redirects were not disabled only on the cloned client")
	}
	clonedTLS := cloned.Transport.(*http.Transport).TLSClientConfig
	if clonedTLS == nil || clonedTLS.MinVersion < tls.VersionTLS12 {
		t.Fatalf("cloned TLS minimum = %v", clonedTLS)
	}
	if base.Transport.(*http.Transport).TLSClientConfig.MinVersion != tls.VersionTLS10 {
		t.Fatal("caller transport was mutated")
	}

	var mu sync.Mutex
	targetHits := 0
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		targetHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redirectServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirectServer.Close()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: redirectServer.Certificate().Raw})

	tokenProbe, err := NewHTTPProbe(HTTPProbeConfig{
		Endpoint:    redirectServer.URL,
		Token:       "secret-token",
		CABundlePEM: certPEM,
		Timeout:     3 * time.Second,
	})
	if err != nil {
		t.Fatalf("token probe: %v", err)
	}
	if _, err := tokenProbe.Version(context.Background()); err == nil {
		t.Fatal("redirect-following GET unexpectedly succeeded")
	}

	passwordProbe, err := NewHTTPProbe(HTTPProbeConfig{
		Endpoint:    redirectServer.URL,
		Username:    "user",
		Password:    "password-body-secret",
		CABundlePEM: certPEM,
		Timeout:     3 * time.Second,
	})
	if err != nil {
		t.Fatalf("password probe: %v", err)
	}
	if _, err := passwordProbe.Version(context.Background()); err == nil {
		t.Fatal("redirected login unexpectedly succeeded")
	}

	injectedClient := redirectServer.Client()
	injectedProbe, err := NewHTTPProbe(HTTPProbeConfig{
		Endpoint:   redirectServer.URL,
		Token:      "secret-token",
		HTTPClient: injectedClient,
		Timeout:    3 * time.Second,
	})
	if err != nil {
		t.Fatalf("injected probe: %v", err)
	}
	if injectedClient.CheckRedirect != nil {
		t.Fatal("injected client was mutated")
	}
	if _, err := injectedProbe.Version(context.Background()); err == nil {
		t.Fatal("redirect-following injected client unexpectedly succeeded")
	}
	mu.Lock()
	gotHits := targetHits
	mu.Unlock()
	if gotHits != 0 {
		t.Fatalf("redirect target received %d requests, want 0", gotHits)
	}
}

func TestSupportBundleRedactsQumuloBearerKnownSecretsAndOmitsLogs(t *testing.T) {
	bearer := "qumulo-credential-id:super-secret-credential-value"
	plainBearer := RedactString("prefix Bearer "+bearer+" suffix", true)
	for _, leaked := range []string{"qumulo-credential-id", "super-secret-credential-value"} {
		if strings.Contains(plainBearer, leaked) {
			t.Fatalf("bearer redaction leaked %q: %s", leaked, plainBearer)
		}
	}
	if got := RedactStringWithSecrets("opaque-value-123 and opaque-value-123", false, "opaque-value-123"); strings.Contains(got, "opaque-value-123") {
		t.Fatalf("known secret literal survived: %s", got)
	}

	probe := goodProbe()
	probe.logs = []string{"Authorization: Bearer " + bearer, "opaque-log-secret-value"}
	probe.config = map[string]string{
		"endpoint":       "10.20.30.40",
		"note":           "unknown-field-secret",
		"token":          "structured-token-secret",
		"scheme":         "https",
		"unknown-secret": "dropped",
	}
	probe.diagnostics = map[string]string{
		"version":  "10.20.30.40",
		"path":     "unknown-path-secret",
		"password": "structured-password-secret",
	}
	bundle, err := CollectSupportBundle(context.Background(), SupportBundleOptions{
		Probe:     probe,
		Options:   Options{Profile: ProfileCOSI},
		RedactIPs: true,
	})
	if err != nil {
		t.Fatalf("CollectSupportBundle: %v", err)
	}
	if len(bundle.Logs) != 0 {
		t.Fatalf("free-form logs included by default: %v", bundle.Logs)
	}
	if _, ok := bundle.Config["note"]; ok {
		t.Fatal("unknown config field was serialized")
	}
	if _, ok := bundle.Config["token"]; ok {
		t.Fatal("token config field was serialized")
	}
	if _, ok := bundle.Diagnostics["password"]; ok {
		t.Fatal("password diagnostic field was serialized")
	}
	if _, ok := bundle.Diagnostics["path"]; ok {
		t.Fatal("unknown diagnostic field was serialized")
	}
	if bundle.Config["endpoint"] == "" || bundle.Diagnostics["version"] == "" {
		t.Fatalf("allowlisted fields missing: config=%v diag=%v", bundle.Config, bundle.Diagnostics)
	}
	encoded, _ := json.Marshal(bundle)
	for _, leaked := range []string{
		"unknown-field-secret", "structured-token-secret", "unknown-path-secret",
		"structured-password-secret", "10.20.30.40", "opaque-log-secret-value",
		"super-secret-credential-value",
	} {
		if strings.Contains(string(encoded), leaked) {
			t.Errorf("bundle leaked %q: %s", leaked, encoded)
		}
	}

	bundleWithLogs, err := CollectSupportBundle(context.Background(), SupportBundleOptions{
		Probe:       probe,
		Options:     Options{Profile: ProfileCOSI},
		RedactIPs:   true,
		IncludeLogs: true,
		Secrets:     []string{"opaque-log-secret-value"},
	})
	if err != nil {
		t.Fatalf("CollectSupportBundle logs: %v", err)
	}
	if len(bundleWithLogs.Logs) == 0 {
		t.Fatal("logs missing when explicitly requested")
	}
	logText := strings.Join(bundleWithLogs.Logs, "\n")
	for _, leaked := range []string{"qumulo-credential-id", "super-secret-credential-value", "opaque-log-secret-value"} {
		if strings.Contains(logText, leaked) {
			t.Errorf("included logs leaked %q: %s", leaked, logText)
		}
	}
}

func TestHTTPProbeRedactionSecretsIncludesConfiguredAndIssued(t *testing.T) {
	p := &HTTPProbe{
		cfg:    HTTPProbeConfig{Token: "configured-token:part", Password: "configured-password"},
		bearer: "issued-session-token:part",
	}
	got := p.RedactionSecrets()
	for _, want := range []string{"configured-token:part", "configured-password", "issued-session-token:part"} {
		found := false
		for _, s := range got {
			if s == want {
				found = true
			}
		}
		if !found {
			t.Errorf("RedactionSecrets missing %q: %v", want, got)
		}
	}
}

func TestHTTPProbePrivilegesUsesSessionWhoAmIOnly(t *testing.T) {
	var mu sync.Mutex
	paths := map[string]int{}
	whoamiPrivs := []string{"PRIVILEGE_S3_BUCKETS_READ", "PRIVILEGE_QUOTA_READ"}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/v1/session/who-am-i":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":       "driver",
				"privileges": whoamiPrivs,
			})
		case "/v1/auth/whoami", "/v1/auth/roles/", "/v1/auth/privileges/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"privileges": []string{"PRIVILEGE_CLUSTER_ADMIN", "PRIVILEGE_FS_DELETE_TREE_WRITE"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	probe, err := NewHTTPProbe(HTTPProbeConfig{
		Endpoint:   srv.URL,
		Token:      "t",
		HTTPClient: srv.Client(),
		Timeout:    3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	privs, err := probe.AssignedPrivileges(context.Background())
	if err != nil {
		t.Fatalf("AssignedPrivileges: %v", err)
	}
	if !reflect.DeepEqual(privs, []string{"PRIVILEGE_QUOTA_READ", "PRIVILEGE_S3_BUCKETS_READ"}) {
		t.Fatalf("effective privileges = %v, want only session who-am-i grants", privs)
	}
	mu.Lock()
	defer mu.Unlock()
	if paths["/v1/session/who-am-i"] != 1 {
		t.Fatalf("who-am-i not queried: %v", paths)
	}
	for _, catalog := range []string{"/v1/auth/whoami", "/v1/auth/roles/", "/v1/auth/privileges/"} {
		if paths[catalog] != 0 {
			t.Errorf("cluster catalog endpoint %s was queried: %v", catalog, paths)
		}
	}
}

func TestHTTPProbePrivilegesFailsClosedWithoutTypedArray(t *testing.T) {
	responses := []string{
		`{"name":"driver","roles":["PRIVILEGE_CLUSTER_ADMIN"]}`,
		`{"privileges":{"wildcard":true}}`,
		`{"privileges":null}`,
		`not-json`,
	}
	for _, body := range responses {
		body := body
		t.Run(body, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, body)
			}))
			defer srv.Close()
			probe, err := NewHTTPProbe(HTTPProbeConfig{Endpoint: srv.URL, Token: "t", HTTPClient: srv.Client(), Timeout: 3 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if privs, err := probe.AssignedPrivileges(context.Background()); err == nil {
				t.Fatalf("AssignedPrivileges accepted response %q: %v", body, privs)
			}
		})
	}
}

func TestStrictPrivilegeAuditRejectsEveryExcessGrant(t *testing.T) {
	cosi := mustPrivileges(t, ProfileCOSI)
	granted := append(append([]string{}, cosi...), "PRIVILEGE_FS_DELETE_TREE_WRITE", "PRIVILEGE_SMB_SHARE_WRITE")
	audit := AuditPrivileges(granted, ProfileCOSI, false)
	if audit.Status != StatusWarn {
		t.Fatalf("non-strict excess status = %q: %+v", audit.Status, audit)
	}
	wantExcess := []string{"PRIVILEGE_FS_DELETE_TREE_WRITE", "PRIVILEGE_SMB_SHARE_WRITE"}
	if !reflect.DeepEqual(audit.OverlyBroad, wantExcess) {
		t.Fatalf("OverlyBroad = %v, want %v", audit.OverlyBroad, wantExcess)
	}
	strict := AuditPrivileges(granted, ProfileCOSI, true)
	if strict.Status != StatusFail {
		t.Fatalf("strict excess status = %q: %+v", strict.Status, strict)
	}
	probe := goodProbe()
	probe.privileges = granted
	report, err := RunDoctor(context.Background(), probe, Options{Profile: ProfileCOSI, Strict: true})
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != StatusFail || report.Privileges == nil || report.Privileges.Status != StatusFail {
		t.Fatalf("strict doctor report = %+v", report)
	}

	// Snapshot grants are allowed only when explicitly enabled.
	csi := mustPrivileges(t, ProfileCSI)
	csiSnap := append(append([]string{}, csi...), "PRIVILEGE_SNAPSHOT_READ", "PRIVILEGE_SNAPSHOT_WRITE")
	allowed := AuditPrivileges(csiSnap, ProfileCSI, true, "PRIVILEGE_SNAPSHOT_READ", "PRIVILEGE_SNAPSHOT_WRITE")
	if allowed.Status != StatusPass || len(allowed.OverlyBroad) != 0 {
		t.Fatalf("enabled snapshot grants rejected: %+v", allowed)
	}
	denied := AuditPrivileges(csiSnap, ProfileCSI, true)
	if denied.Status != StatusFail || len(denied.OverlyBroad) != 2 {
		t.Fatalf("disabled snapshot grants not treated as excess: %+v", denied)
	}
}

func TestDoctorConcurrentRunRace(t *testing.T) {
	doc := New(goodProbe(), Options{Profile: ProfileCOSI})
	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			report, err := doc.Run(context.Background())
			if err != nil {
				errCh <- err
				return
			}
			if report.Status != StatusPass {
				errCh <- errors.New("unexpected report status " + string(report.Status))
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestDoctorVersionErrorFeatureOrderDeterministic(t *testing.T) {
	probe := goodProbe()
	probe.versionErr = errors.New("unreachable")
	for i := 0; i < 20; i++ {
		report, err := RunDoctor(context.Background(), probe, Options{Profile: ProfileCOSI})
		if err != nil {
			t.Fatal(err)
		}
		if report.Version == nil {
			t.Fatal("missing version report")
		}
		if len(report.Version.FeatureList) != len(doctorFeatureOrder) {
			t.Fatalf("FeatureList len = %d, want %d", len(report.Version.FeatureList), len(doctorFeatureOrder))
		}
		for j, name := range doctorFeatureOrder {
			if report.Version.FeatureList[j].Name != name {
				t.Fatalf("FeatureList[%d] = %q, want %q (list=%v)", j, report.Version.FeatureList[j].Name, name, report.Version.FeatureList)
			}
		}
	}
}

func TestHTTPProbeGetOnlyForbidsPasswordSessionLogin(t *testing.T) {
	if p, err := NewHTTPProbe(HTTPProbeConfig{Endpoint: "https://qumulo.example.com", GetOnly: true}); err == nil {
		_ = p
		t.Fatal("GET-only probe without pre-issued token accepted")
	}
	if p, err := NewHTTPProbe(HTTPProbeConfig{
		Endpoint: "https://qumulo.example.com",
		Token:    "preissued",
		Username: "user",
		Password: "pass",
		GetOnly:  true,
	}); err == nil {
		_ = p
		t.Fatal("GET-only probe with password credentials accepted")
	}

	var mu sync.Mutex
	logins := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/session/login" {
			mu.Lock()
			logins++
			mu.Unlock()
			_, _ = io.WriteString(w, `{"bearer_token":"session-token"}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer preissued" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"revision_id":"Qumulo Core 7.9.2.2"}`)
	}))
	defer srv.Close()
	probe, err := NewHTTPProbe(HTTPProbeConfig{
		Endpoint:   srv.URL,
		Token:      "preissued",
		GetOnly:    true,
		HTTPClient: srv.Client(),
		Timeout:    3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := probe.Version(context.Background()); err != nil {
		t.Fatalf("GET-only Version: %v", err)
	}
	// A token that receives 401 must not fall back to a session login.
	badProbe, err := NewHTTPProbe(HTTPProbeConfig{
		Endpoint:   srv.URL,
		Token:      "wrong-token",
		GetOnly:    true,
		HTTPClient: srv.Client(),
		Timeout:    3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badProbe.Version(context.Background()); err == nil {
		t.Fatal("401 token unexpectedly succeeded")
	}
	mu.Lock()
	gotLogins := logins
	mu.Unlock()
	if gotLogins != 0 {
		t.Fatalf("GET-only probe created %d sessions, want 0", gotLogins)
	}
}
