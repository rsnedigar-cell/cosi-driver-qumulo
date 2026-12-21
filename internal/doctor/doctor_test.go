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
		ifMatch:    IfMatchResult{Status: IfMatchSupported, ProbePath: "/v1/s3/buckets/probe", ETagPresent: true, Conditional: true},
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
		{"supported", IfMatchResult{Status: IfMatchSupported}, nil, StatusPass},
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
	probe.diagnostics = map[string]string{"path": "192.168.99.10", "password": "diag-secret"}
	probe.logs = []string{
		"started on 10.0.0.5 with Authorization: Bearer log-bearer-token",
		"password=log-password-value",
		"AWS access key " + exampleAWSAccessKey,
		"-----BEGIN PRIVATE KEY-----\nYWJjZGVmZ2hpamts\n-----END PRIVATE KEY-----",
		"customer public IP 203.0.113.5",
	}
	opts := SupportBundleOptions{
		Probe:     probe,
		Options:   Options{Profile: ProfileCOSI},
		RedactIPs: true,
		Logs:      map[string]string{"driver": "token=override-secret"},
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
		"diag-secret", "log-bearer-token", "log-password-value",
		"AKIA" + "1234567890ABCDEF", "YWJjZGVmZ2hpamts", "override-secret",
	} {
		if strings.Contains(textOut, leaked) {
			t.Errorf("support bundle leaked %q:\n%s", leaked, textOut)
		}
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
		case "/v1/s3/buckets/probe-bucket":
			if r.Header.Get("If-Match") == "" {
				w.Header().Set("ETag", `"bucket-etag-1"`)
				_, _ = io.WriteString(w, `{"name":"probe-bucket"}`)
				return
			}
			if r.Header.Get("If-Match") == `"bucket-etag-1"` {
				w.Header().Set("ETag", `"bucket-etag-1"`)
				_, _ = io.WriteString(w, `{"name":"probe-bucket"}`)
				return
			}
			w.WriteHeader(http.StatusPreconditionFailed)
		case "/v1/auth/whoami":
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
	if ifMatch.Status != IfMatchSupported || !ifMatch.ETagPresent || !ifMatch.Conditional {
		t.Fatalf("if-match = %+v", ifMatch)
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
	if report.Status != StatusPass {
		t.Fatalf("report failed: %+v", report)
	}

	mu.Lock()
	defer mu.Unlock()
	for method := range methods {
		if method != http.MethodGet {
			t.Fatalf("HTTP probe sent non-read-only method %s: %v", method, methods)
		}
	}
}

func TestHTTPProbeIfMatchUnsupportedInconclusiveAndURLValidation(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/s3/buckets/ignore-if-match", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	mux.HandleFunc("/v1/s3/buckets/missing", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	mux.HandleFunc("/v1/version", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"revision_id":"Qumulo Core 7.2.0"}`)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	// Use srv.Client() only with an HTTPS endpoint; TLSInfo uses the injected client.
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
	if res.Status != IfMatchUnsupported {
		t.Fatalf("ignored If-Match status = %q (%s)", res.Status, res.Reason)
	}
	probe2, _ := NewHTTPProbe(HTTPProbeConfig{Endpoint: srv.URL, Token: "t", HTTPClient: srv.Client(), Timeout: 5 * time.Second})
	res, err = probe2.CheckIfMatch(context.Background(), "missing")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != IfMatchInconclusive {
		t.Fatalf("no-ETag status = %q", res.Status)
	}

	// Plain HTTP endpoint is allowed to construct so TLS check can fail, not
	// crash; Doctor must reject its posture.
	httpProbe, err := NewHTTPProbe(HTTPProbeConfig{Endpoint: "http://127.0.0.1:8000", Token: "t"})
	if err != nil {
		t.Fatalf("construct loopback http probe: %v", err)
	}
	info, err := httpProbe.TLSInfo(context.Background())
	if err != nil || info.Scheme != "http" {
		t.Fatalf("http TLSInfo = %+v, %v", info, err)
	}
	report, _ := RunDoctor(context.Background(), httpProbe, Options{Profile: ProfileCOSI})
	if report.TLS == nil || report.TLS.Status != StatusFail {
		t.Fatalf("http TLS check = %+v", report.TLS)
	}

	for _, bad := range []HTTPProbeConfig{
		{},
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
