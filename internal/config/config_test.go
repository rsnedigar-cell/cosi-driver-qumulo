package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

type memSecrets map[string]map[string][]byte

func (m memSecrets) GetSecret(_ context.Context, ns, name string) (map[string][]byte, error) {
	return m[ns+"/"+name], nil
}

func TestParseClass_Defaults(t *testing.T) {
	d := Driver{
		DefaultEndpoint: "q.example",
		DefaultRESTPort: "8000",
		DefaultS3Port:   "9000",
		DefaultRegion:   "us-east-1",
		DefaultBasePath: "/k8s-buckets",
		DriverNamespace: "qumulo-cosi",
	}
	c, err := ParseClass(nil, d)
	if err != nil {
		t.Fatal(err)
	}
	if c.Endpoint != "q.example" || !c.DeleteRootDir || c.PurgeOnDelete || c.AccessMode != "rw" {
		t.Fatalf("%+v", c)
	}
}

func TestParseClass_ObjectLockImpliesVersioning(t *testing.T) {
	c, err := ParseClass(map[string]string{"objectLockEnabled": "true"}, Driver{})
	if err != nil {
		t.Fatal(err)
	}
	if !c.ObjectLockEnabled || c.Versioning != "Enabled" {
		t.Fatalf("%+v", c)
	}
}

// A malformed boolean must be an error, never a silent default:
// deleteRootDir defaults to true, so a typo would otherwise enable
// data deletion contrary to operator intent.
func TestParseClass_InvalidBoolRejected(t *testing.T) {
	for _, key := range []string{"deleteRootDir", "purgeOnDelete", "objectLockEnabled", "insecureSkipTLSVerify", "aclFallbackChmod"} {
		if _, err := ParseClass(map[string]string{key: "flase"}, Driver{}); err == nil {
			t.Fatalf("%s=flase must be rejected", key)
		}
	}
	c, err := ParseClass(map[string]string{"deleteRootDir": " false "}, Driver{})
	if err != nil {
		t.Fatal(err)
	}
	if c.DeleteRootDir {
		t.Fatal("whitespace-padded false must parse as false")
	}
}

func TestParseClass_ACLFallbackChmodAccepted(t *testing.T) {
	c, err := ParseClass(map[string]string{"aclFallbackChmod": "true"}, Driver{})
	if err != nil {
		t.Fatalf("aclFallbackChmod is a documented escape hatch and must parse: %v", err)
	}
	if !c.ACLFallbackChmod {
		t.Fatal("aclFallbackChmod=true not reflected in class")
	}
}

func TestParseClassForCleanup_DropsUnknownKeys(t *testing.T) {
	// Delete/revoke replay stored contexts; a key some other driver version
	// accepted must never make cleanup unreachable.
	c, err := ParseClassForCleanup(map[string]string{
		"someFutureParameter": "x",
		"purgeOnDelete":       "false",
	}, Driver{})
	if err != nil {
		t.Fatalf("cleanup parse must tolerate unknown keys: %v", err)
	}
	if c.PurgeOnDelete {
		t.Fatal("known keys must still parse in cleanup mode")
	}
	// The strict path still rejects the same input.
	if _, err := ParseClass(map[string]string{"someFutureParameter": "x"}, Driver{}); err == nil {
		t.Fatal("strict parse must keep rejecting unknown keys")
	}
}

func TestParseClass_RejectsUnsafeOrUnusableValues(t *testing.T) {
	tests := []struct {
		name   string
		params map[string]string
	}{
		{name: "zero quota", params: map[string]string{"quotaLimit": "0"}},
		{name: "negative quota", params: map[string]string{"quotaLimit": "-1"}},
		{name: "relative base", params: map[string]string{"basePath": "relative/path"}},
		{name: "root base", params: map[string]string{"basePath": "/"}},
		{name: "unclean base", params: map[string]string{"basePath": "/safe/../other"}},
		{name: "control in base", params: map[string]string{"basePath": "/safe\nother"}},
		{name: "trailing control in base", params: map[string]string{"basePath": "/safe\n"}},
		{name: "zero REST port", params: map[string]string{"restPort": "0"}},
		{name: "large REST port", params: map[string]string{"restPort": "65536"}},
		{name: "nonnumeric S3 port", params: map[string]string{"s3Port": "nine-thousand"}},
		{name: "control in region", params: map[string]string{"region": "us-east-1\nsecret"}},
		{name: "trailing control in region", params: map[string]string{"region": "us-east-1\n"}},
		{name: "unknown access mode", params: map[string]string{"accessMode": "owner"}},
		{name: "unknown parameter typo", params: map[string]string{"deleteRootDr": "false"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseClass(tc.params, Driver{}); err == nil {
				t.Fatalf("ParseClass(%v) unexpectedly succeeded", tc.params)
			}
		})
	}
}

func TestParseClass_CanonicalizesPortsAndAccessMode(t *testing.T) {
	c, err := ParseClass(map[string]string{
		"restPort": "08000", "s3Port": "09000", "accessMode": "ReadOnly",
	}, Driver{})
	if err != nil {
		t.Fatal(err)
	}
	if c.RESTPort != "8000" || c.S3Port != "9000" || c.AccessMode != "ro" {
		t.Fatalf("class was not canonicalized: %+v", c)
	}
}

func TestResolveCredentials_SecretNamespaceGuard(t *testing.T) {
	d := Driver{DriverNamespace: "qumulo-cosi"}
	class := Class{CredentialsSecretName: "creds", CredentialsSecretNamespace: "kube-system"}
	_, _, err := ResolveCredentials(context.Background(), class, d, memSecrets{})
	if err == nil {
		t.Fatal("expected namespace refusal")
	}
}

func TestResolveCredentials_FromSecret(t *testing.T) {
	d := Driver{DriverNamespace: "qumulo-cosi"}
	class := Class{CredentialsSecretName: "creds", CredentialsSecretNamespace: "qumulo-cosi"}
	sec := memSecrets{"qumulo-cosi/creds": {"token": []byte("tok-1")}}
	c, _, err := ResolveCredentials(context.Background(), class, d, sec)
	if err != nil {
		t.Fatal(err)
	}
	if c.Token != "tok-1" {
		t.Fatalf("%+v", c)
	}
}

func TestResolveCredentials_SecretUsesConfiguredCAFailClosed(t *testing.T) {
	dir := t.TempDir()
	caPath := filepath.Join(dir, "cluster-ca.pem")
	wantCA := []byte("test-ca-bundle")
	if err := os.WriteFile(caPath, wantCA, 0o600); err != nil {
		t.Fatal(err)
	}
	class := Class{CredentialsSecretName: "creds", CredentialsSecretNamespace: "qumulo-cosi"}
	sec := memSecrets{"qumulo-cosi/creds": {"token": []byte("tok-1")}}

	_, gotCA, err := ResolveCredentials(context.Background(), class, Driver{DriverNamespace: "qumulo-cosi", CAFile: caPath}, sec)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCA) != string(wantCA) {
		t.Fatalf("CA bundle = %q, want %q", gotCA, wantCA)
	}

	missing := filepath.Join(dir, "missing-ca.pem")
	_, _, err = ResolveCredentials(context.Background(), class, Driver{DriverNamespace: "qumulo-cosi", CAFile: missing}, sec)
	if err == nil || !strings.Contains(err.Error(), "read CA file") {
		t.Fatalf("missing explicitly configured CA must fail closed, got %v", err)
	}

	empty := filepath.Join(dir, "empty-ca.pem")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = ResolveCredentials(context.Background(), class, Driver{DriverNamespace: "qumulo-cosi", CAFile: empty}, sec)
	if err == nil || !strings.Contains(err.Error(), "file is empty") {
		t.Fatalf("empty explicitly configured CA must fail closed, got %v", err)
	}
}

// One trust bundle is used for every RPC. A configured CA file must be
// usable even when the credential source carries a CA, and two different
// bundles are a configuration conflict, never a silent preference.
func TestResolveCredentials_TrustBundleIsUnified(t *testing.T) {
	class := Class{CredentialsSecretName: "creds", CredentialsSecretNamespace: "qumulo-cosi"}
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, []byte("cluster-ca\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Run("missing configured CA fails closed even with a Secret CA", func(t *testing.T) {
		sec := memSecrets{"qumulo-cosi/creds": {"token": []byte("tok-1"), "ca.crt": []byte("secret-ca")}}
		_, _, err := ResolveCredentials(context.Background(), class, Driver{
			DriverNamespace: "qumulo-cosi",
			CAFile:          filepath.Join(dir, "missing-ca.pem"),
		}, sec)
		if !errors.Is(err, ErrTrust) {
			t.Fatalf("want ErrTrust, got %v", err)
		}
	})
	t.Run("identical bundles agree", func(t *testing.T) {
		sec := memSecrets{"qumulo-cosi/creds": {"token": []byte("tok-1"), "ca.crt": []byte("cluster-ca")}}
		_, ca, err := ResolveCredentials(context.Background(), class, Driver{DriverNamespace: "qumulo-cosi", CAFile: caPath}, sec)
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(ca)) != "cluster-ca" {
			t.Fatalf("CA = %q", ca)
		}
	})
	t.Run("conflicting bundles are rejected", func(t *testing.T) {
		sec := memSecrets{"qumulo-cosi/creds": {"token": []byte("tok-1"), "ca.pem": []byte("other-ca")}}
		_, _, err := ResolveCredentials(context.Background(), class, Driver{DriverNamespace: "qumulo-cosi", CAFile: caPath}, sec)
		if !errors.Is(err, ErrTrust) || !strings.Contains(err.Error(), "differs") {
			t.Fatalf("want CA conflict, got %v", err)
		}
	})
	t.Run("mounted CA conflicts with configured CA", func(t *testing.T) {
		mount := t.TempDir()
		if err := os.WriteFile(filepath.Join(mount, "token"), []byte("tok"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(mount, "ca.crt"), []byte("mounted-ca"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := ResolveCredentials(context.Background(), Class{}, Driver{CredentialsDir: mount, CAFile: caPath}, nil)
		if !errors.Is(err, ErrTrust) {
			t.Fatalf("want ErrTrust, got %v", err)
		}
	})
	t.Run("secret CA alone is used", func(t *testing.T) {
		sec := memSecrets{"qumulo-cosi/creds": {"token": []byte("tok-1"), "ca.crt": []byte("secret-ca")}}
		_, ca, err := ResolveCredentials(context.Background(), class, Driver{DriverNamespace: "qumulo-cosi"}, sec)
		if err != nil || string(ca) != "secret-ca" {
			t.Fatalf("ca=%q err=%v", ca, err)
		}
	})
}

func TestResolveCredentials_EmptySecretCAFailsClosed(t *testing.T) {
	class := Class{CredentialsSecretName: "creds", CredentialsSecretNamespace: "qumulo-cosi"}
	for _, key := range []string{"ca.crt", "ca.pem"} {
		t.Run(key, func(t *testing.T) {
			sec := memSecrets{"qumulo-cosi/creds": {
				"token": []byte("tok-1"), key: []byte(" \n\t"),
			}}
			_, _, err := ResolveCredentials(context.Background(), class, Driver{DriverNamespace: "qumulo-cosi"}, sec)
			if err == nil || !strings.Contains(err.Error(), "present but empty") {
				t.Fatalf("empty %s must fail closed, got %v", key, err)
			}
		})
	}
}

func TestResolveCredentials_RejectsAmbiguousOrPartialSecretAuth(t *testing.T) {
	class := Class{CredentialsSecretName: "creds", CredentialsSecretNamespace: "qumulo-cosi"}
	tests := []struct {
		name string
		data map[string][]byte
	}{
		{name: "combined", data: map[string][]byte{"token": []byte("tok"), "username": []byte("user"), "password": []byte("pass")}},
		{name: "token and partial password pair", data: map[string][]byte{"token": []byte("tok"), "username": []byte("user")}},
		{name: "partial password pair", data: map[string][]byte{"password": []byte("pass")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sec := memSecrets{"qumulo-cosi/creds": tc.data}
			if _, _, err := ResolveCredentials(context.Background(), class, Driver{DriverNamespace: "qumulo-cosi"}, sec); err == nil {
				t.Fatalf("ambiguous/partial Secret auth unexpectedly succeeded: %v", tc.data)
			}
		})
	}
}

func TestResolveCredentials_MountedCAReadErrorsFailClosed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("tok-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A directory at the CA file path produces a portable ReadFile error on
	// both Unix and Windows; permission-bit tests are not reliable on Windows.
	if err := os.Mkdir(filepath.Join(dir, "ca.crt"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, _, err := ResolveCredentials(context.Background(), Class{}, Driver{CredentialsDir: dir}, nil)
	if err == nil || !strings.Contains(err.Error(), "ca.crt") {
		t.Fatalf("unreadable mounted CA must fail closed, got %v", err)
	}
}

func TestResolveCredentials_MountedCAIsOptionalWhenAbsent(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("tok-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, ca, err := ResolveCredentials(context.Background(), Class{}, Driver{CredentialsDir: dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Token != "tok-dir" || len(ca) != 0 {
		t.Fatalf("credentials=%+v ca=%q", c, ca)
	}
}

func TestResolveCredentials_MountedCredentialSourceIsAtomic(t *testing.T) {
	t.Setenv("QUMULO_TOKEN", "more-privileged-env-token")
	t.Setenv("QUMULO_USERNAME", "")
	t.Setenv("QUMULO_PASSWORD", "")
	tests := []struct {
		name  string
		setup func(*testing.T, string)
	}{
		{
			name: "empty token",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, "token"), []byte(" \n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "unreadable token",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				if err := os.Mkdir(filepath.Join(dir, "token"), 0o700); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "incomplete password pair",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, "username"), []byte("mounted-user"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	// One authentication method per source, matching the CSI controller. A
	// token+password overlap is rejected by default and resolves to the
	// token only while the explicit transition switch is set.
	t.Run("token and password overlap", func(t *testing.T) {
		dir := t.TempDir()
		for name, value := range map[string]string{"token": "tok", "username": "user", "password": "pass"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := ResolveCredentials(context.Background(), Class{}, Driver{CredentialsDir: dir}, nil); !errors.Is(err, ErrCredentials) {
			t.Fatalf("overlap must be rejected without the transition switch, got %v", err)
		}
		c, _, err := ResolveCredentials(context.Background(), Class{}, Driver{CredentialsDir: dir, AllowTokenPasswordOverlap: true}, nil)
		if err != nil {
			t.Fatalf("transition switch must resolve the overlap to the token: %v", err)
		}
		if c.Token != "tok" || c.Username != "" || c.Password != "" {
			t.Fatalf("expected token-only credentials, got %+v", c)
		}
	})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.setup(t, dir)
			c, _, err := ResolveCredentials(context.Background(), Class{}, Driver{CredentialsDir: dir}, nil)
			if err == nil {
				t.Fatalf("invalid mounted source fell through to environment credentials: %+v", c)
			}
		})
	}
}

func TestResolveCredentials_RejectsAmbiguousOrPartialEnvironmentAuth(t *testing.T) {
	tests := []struct {
		name     string
		token    string
		username string
		password string
	}{
		{name: "combined", token: "tok", username: "user", password: "pass"},
		{name: "token and partial password pair", token: "tok", username: "user"},
		{name: "partial password pair", password: "pass"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("QUMULO_TOKEN", tc.token)
			t.Setenv("QUMULO_USERNAME", tc.username)
			t.Setenv("QUMULO_PASSWORD", tc.password)
			if _, _, err := ResolveCredentials(context.Background(), Class{}, Driver{}, nil); err == nil {
				t.Fatal("ambiguous/partial environment auth unexpectedly succeeded")
			}
		})
	}
}

func TestResolveCredentials_MountedCAAppliesToEnvironmentCredentials(t *testing.T) {
	t.Setenv("QUMULO_TOKEN", "env-token")
	t.Setenv("QUMULO_USERNAME", "")
	t.Setenv("QUMULO_PASSWORD", "")
	dir := t.TempDir()
	wantCA := []byte("mounted-ca")
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), wantCA, 0o600); err != nil {
		t.Fatal(err)
	}
	c, ca, err := ResolveCredentials(context.Background(), Class{}, Driver{CredentialsDir: dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Token != "env-token" || string(ca) != string(wantCA) {
		t.Fatalf("credentials=%+v ca=%q, want environment token with mounted CA", c, ca)
	}
}

func TestCredsFromMap(t *testing.T) {
	c, _, err := credsFromMap(map[string][]byte{"username": []byte("u"), "password": []byte("p")})
	if err != nil {
		t.Fatal(err)
	}
	if !c.HasPassword() {
		t.Fatal(c)
	}
	var _ qumulo.Credentials = c
}

// The Secret map and the mounted directory accept the same aliases with the
// same strictness.
func TestCredentialAliasesMatchAcrossSources(t *testing.T) {
	tests := []struct {
		name string
		data map[string]string
		want qumulo.Credentials
		ca   string
	}{
		{name: "token", data: map[string]string{"token": "t"}, want: qumulo.Credentials{Token: "t"}},
		{name: "accessToken", data: map[string]string{"accessToken": "t"}, want: qumulo.Credentials{Token: "t"}},
		{name: "bearer", data: map[string]string{"bearer": "t"}, want: qumulo.Credentials{Token: "t"}},
		{name: "user alias", data: map[string]string{"user": "u", "password": "p"}, want: qumulo.Credentials{Username: "u", Password: "p"}},
		{name: "ca.pem", data: map[string]string{"token": "t", "ca.pem": "pem"}, want: qumulo.Credentials{Token: "t"}, ca: "pem"},
		{name: "agreeing aliases", data: map[string]string{"token": "t", "bearer": "t"}, want: qumulo.Credentials{Token: "t"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := map[string][]byte{}
			dir := t.TempDir()
			for k, v := range tc.data {
				m[k] = []byte(v)
				if err := os.WriteFile(filepath.Join(dir, k), []byte(v+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			fromMap, mapCA, err := credsFromMap(m)
			if err != nil {
				t.Fatalf("map: %v", err)
			}
			fromDir, dirCA, err := credsFromDir(dir)
			if err != nil {
				t.Fatalf("dir: %v", err)
			}
			if fromMap != tc.want || fromDir != tc.want {
				t.Fatalf("map=%+v dir=%+v want %+v", fromMap, fromDir, tc.want)
			}
			if string(mapCA) != tc.ca || string(dirCA) != tc.ca {
				t.Fatalf("mapCA=%q dirCA=%q want %q", mapCA, dirCA, tc.ca)
			}
		})
	}
	rejected := []struct {
		name string
		data map[string]string
	}{
		{name: "conflicting token aliases", data: map[string]string{"token": "a", "bearer": "b"}},
		{name: "conflicting CA aliases", data: map[string]string{"token": "a", "ca.crt": "x", "ca.pem": "y"}},
		{name: "empty alias", data: map[string]string{"accessToken": " "}},
		{name: "overlap", data: map[string]string{"bearer": "a", "user": "u", "password": "p"}},
	}
	for _, tc := range rejected {
		t.Run("reject "+tc.name, func(t *testing.T) {
			m := map[string][]byte{}
			dir := t.TempDir()
			for k, v := range tc.data {
				m[k] = []byte(v)
				if err := os.WriteFile(filepath.Join(dir, k), []byte(v), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, err := credsFromMap(m); !errors.Is(err, ErrCredentials) {
				t.Fatalf("map accepted %v: err=%v", tc.data, err)
			}
			if _, _, err := credsFromDir(dir); err == nil {
				t.Fatalf("dir accepted %v", tc.data)
			}
		})
	}
}

func bindingDriver() Driver {
	return Driver{
		DefaultEndpoint:            "q.example",
		DefaultS3Port:              "9000",
		DefaultRegion:              "eu-west-1",
		DriverNamespace:            "qumulo-cosi",
		CredentialsSecretName:      "creds",
		CredentialsSecretNamespace: "qumulo-cosi",
	}
}

func TestEnforceDriverBinding_RejectsDivergentOverrides(t *testing.T) {
	d := bindingDriver()
	tests := []struct {
		name   string
		params map[string]string
	}{
		{name: "class-only TLS bypass", params: map[string]string{"insecureSkipTLSVerify": "true"}},
		{name: "other credentials Secret", params: map[string]string{"credentialsSecretName": "other"}},
		{name: "other Secret namespace", params: map[string]string{"credentialsSecretName": "creds", "credentialsSecretNamespace": "elsewhere"}},
		{name: "other region", params: map[string]string{"region": "us-east-1"}},
		{name: "other S3 port", params: map[string]string{"s3Port": "9443"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			class, err := ParseClass(tc.params, d)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := EnforceDriverBinding(tc.params, class, d); !errors.Is(err, ErrInvalidParameter) {
				t.Fatalf("want ErrInvalidParameter, got %v", err)
			}
		})
	}
	t.Run("Secret named without a driver-level Secret", func(t *testing.T) {
		d := bindingDriver()
		d.CredentialsSecretName = ""
		params := map[string]string{"credentialsSecretName": "creds"}
		class, err := ParseClass(params, d)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := EnforceDriverBinding(params, class, d); !errors.Is(err, ErrInvalidParameter) {
			t.Fatalf("want ErrInvalidParameter, got %v", err)
		}
	})
}

func TestEnforceDriverBinding_AcceptsMatchingValuesAndBinds(t *testing.T) {
	d := bindingDriver()
	d.InsecureSkipTLS = true
	params := map[string]string{
		"insecureSkipTLSVerify":      "true",
		"credentialsSecretName":      "creds",
		"credentialsSecretNamespace": "qumulo-cosi",
		"region":                     "eu-west-1",
		"s3Port":                     "09000",
	}
	class, err := ParseClass(params, d)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := EnforceDriverBinding(params, class, d)
	if err != nil {
		t.Fatal(err)
	}
	if bound.CredentialsSecretName != "creds" || bound.CredentialsSecretNamespace != "qumulo-cosi" || !bound.InsecureSkipTLSVerify || bound.Region != "eu-west-1" || bound.S3Port != "9000" {
		t.Fatalf("class not bound to driver settings: %+v", bound)
	}
}

// Cleanup RPCs never honor stored identity parameters: an IDs-only revoke
// (empty context) and a full stored context must resolve to the same
// credential source, trust policy, region and port.
func TestBindToDriver_CleanupIgnoresStoredOverrides(t *testing.T) {
	d := bindingDriver()
	stored, err := ParseClassForCleanup(map[string]string{
		"credentialsSecretName": "stale", "insecureSkipTLSVerify": "true", "region": "ap-south-1", "s3Port": "1234",
	}, d)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := ParseClassForCleanup(nil, d)
	if err != nil {
		t.Fatal(err)
	}
	a, err := BindToDriver(stored, d)
	if err != nil {
		t.Fatal(err)
	}
	b, err := BindToDriver(empty, d)
	if err != nil {
		t.Fatal(err)
	}
	if a.CredentialsSecretName != b.CredentialsSecretName || a.CredentialsSecretNamespace != b.CredentialsSecretNamespace ||
		a.InsecureSkipTLSVerify != b.InsecureSkipTLSVerify || a.Region != b.Region || a.S3Port != b.S3Port {
		t.Fatalf("cleanup identity diverged: stored=%+v empty=%+v", a, b)
	}
	if a.CredentialsSecretName != "creds" || a.InsecureSkipTLSVerify || a.Region != "eu-west-1" || a.S3Port != "9000" {
		t.Fatalf("cleanup not bound to driver settings: %+v", a)
	}
	d.CredentialsSecretName = ""
	c, err := BindToDriver(stored, d)
	if err != nil {
		t.Fatal(err)
	}
	if c.CredentialsSecretName != "" || c.CredentialsSecretNamespace != "" {
		t.Fatalf("driver without a Secret must use mounted/env credentials: %+v", c)
	}
}

func TestParseErrorsAreTyped(t *testing.T) {
	for _, params := range []map[string]string{
		{"deleteRootDr": "false"},
		{"quotaLimit": "-1"},
		{"accessMode": "owner"},
		{"purgeOnDelete": "maybe"},
	} {
		if _, err := ParseClass(params, Driver{}); !errors.Is(err, ErrInvalidParameter) {
			t.Fatalf("ParseClass(%v) error not typed: %v", params, err)
		}
	}
	_, _, err := ResolveCredentials(context.Background(), Class{CredentialsSecretName: "x"}, Driver{}, nil)
	if !errors.Is(err, ErrCredentials) {
		t.Fatalf("missing secret reader error not typed: %v", err)
	}
}

func TestPreflightCredentials(t *testing.T) {
	d := bindingDriver()
	sec := memSecrets{"qumulo-cosi/creds": {"token": []byte("tok")}}
	if err := PreflightCredentials(context.Background(), d, sec); err != nil {
		t.Fatal(err)
	}
	bad := memSecrets{"qumulo-cosi/creds": {"token": []byte("tok"), "username": []byte("u"), "password": []byte("p")}}
	if err := PreflightCredentials(context.Background(), d, bad); !errors.Is(err, ErrCredentials) {
		t.Fatalf("preflight must surface the overlap, got %v", err)
	}
}

func TestFromEnv_NewSwitches(t *testing.T) {
	t.Setenv(EnvCredentialsSecretName, " creds ")
	t.Setenv(EnvCredentialsSecretNamespace, "ns")
	t.Setenv(EnvAllowUnconditionalPolicyWrites, "true")
	t.Setenv(EnvAllowTokenPasswordOverlap, "1")
	t.Setenv(EnvEnableGRPCReflection, "")
	d := FromEnv()
	if d.CredentialsSecretName != "creds" || d.CredentialsSecretNamespace != "ns" || !d.AllowUnconditionalPolicyWrites || !d.AllowTokenPasswordOverlap || d.EnableGRPCReflection {
		t.Fatalf("%+v", d)
	}
}

func clearSwitchEnv(t *testing.T) {
	t.Helper()
	for _, key := range append([]string{EnvCredentialsSecretName, EnvCredentialsSecretNamespace}, strictBoolEnvs...) {
		t.Setenv(key, "")
	}
}

func TestLoadFromEnv_ReadsEveryPackagedSwitch(t *testing.T) {
	clearSwitchEnv(t)
	t.Setenv(EnvPolicyIfMatchVerified, "true")
	t.Setenv(EnvAllowUnconditionalPolicyWrites, "true")
	t.Setenv(EnvAllowTokenPasswordOverlap, "TRUE")
	t.Setenv(EnvCredentialsSecretName, "qumulo-cosi-creds")
	t.Setenv(EnvCredentialsSecretNamespace, "qumulo-admin")
	d, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if !d.PolicyIfMatchVerified || !d.AllowUnconditionalPolicyWrites || !d.AllowTokenPasswordOverlap || d.CredentialsSecretName != "qumulo-cosi-creds" || d.CredentialsSecretNamespace != "qumulo-admin" {
		t.Fatalf("switches not applied: %+v", d)
	}
	if d.DriverCredentialsSecretNamespace() != "qumulo-admin" {
		t.Fatalf("driver-level namespace = %q", d.DriverCredentialsSecretNamespace())
	}

	clearSwitchEnv(t)
	d, err = LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if d.PolicyIfMatchVerified || d.AllowUnconditionalPolicyWrites || d.AllowTokenPasswordOverlap || d.CredentialsSecretName != "" {
		t.Fatalf("defaults must be off: %+v", d)
	}
}

func TestLoadFromEnv_RejectsMalformedSwitches(t *testing.T) {
	for _, key := range strictBoolEnvs {
		t.Run(key, func(t *testing.T) {
			clearSwitchEnv(t)
			t.Setenv(key, "yes")
			d, err := LoadFromEnv()
			if !errors.Is(err, ErrInvalidDriverConfig) || !strings.Contains(err.Error(), key) {
				t.Fatalf("malformed %s must be rejected, got %v", key, err)
			}
			if d.AllowUnconditionalPolicyWrites || d.AllowTokenPasswordOverlap || d.InsecureSkipTLS || d.EnableGRPCReflection {
				t.Fatalf("malformed switch must not turn anything on: %+v", d)
			}
		})
	}
}

func TestDriverValidate_SecretReference(t *testing.T) {
	for _, tc := range []struct {
		name, ns string
		ok       bool
	}{
		{"qumulo-cosi-creds", "", true},
		{"qumulo.cosi-creds", "qumulo-admin", true},
		{"", "", true},
		{"Creds", "", false},
		{"creds_1", "", false},
		{"creds", "Bad_NS", false},
		{"creds", strings.Repeat("a", 64), false},
	} {
		err := Driver{CredentialsSecretName: tc.name, CredentialsSecretNamespace: tc.ns}.Validate()
		if (err == nil) != tc.ok {
			t.Fatalf("Validate(name=%q ns=%q) = %v, want ok=%t", tc.name, tc.ns, err, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrInvalidDriverConfig) {
			t.Fatalf("validation error not typed: %v", err)
		}
	}
}

func TestDriverWarnings_NamespaceWithoutName(t *testing.T) {
	if w := (Driver{CredentialsSecretNamespace: "qumulo-admin"}).Warnings(); len(w) != 1 || !strings.Contains(w[0], EnvCredentialsSecretName) {
		t.Fatalf("want one warning naming %s, got %v", EnvCredentialsSecretName, w)
	}
	if w := (Driver{CredentialsSecretName: "c", CredentialsSecretNamespace: "qumulo-admin"}).Warnings(); len(w) != 0 {
		t.Fatalf("unexpected warnings %v", w)
	}
}

// QUMULO_CREDENTIALS_SECRET_NAMESPACE names the namespace explicitly, so the
// driver-level Secret is readable there without also listing it in
// QUMULO_SECRET_NAMESPACES; it grants nothing to class parameters.
func TestResolveCredentials_DriverLevelSecretNamespaceIsAllowed(t *testing.T) {
	d := bindingDriver()
	d.CredentialsSecretNamespace = "qumulo-admin"
	sec := memSecrets{"qumulo-admin/creds": {"token": []byte("tok")}}
	class, err := BindToDriver(Class{}, d)
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := ResolveCredentials(context.Background(), class, d, sec)
	if err != nil || c.Token != "tok" {
		t.Fatalf("driver-level Secret in its configured namespace: creds=%+v err=%v", c, err)
	}
	if _, err := EnforceDriverBinding(map[string]string{"credentialsSecretNamespace": "other"}, Class{}, d); !errors.Is(err, ErrInvalidParameter) {
		t.Fatalf("class may not redirect the Secret namespace, got %v", err)
	}
	d.CredentialsSecretName = ""
	if namespaceAllowed("qumulo-admin", d) {
		t.Fatal("a namespace without a driver-level Secret name must not be allowed")
	}
}

// QUMULO_ALLOW_TOKEN_PASSWORD_OVERLAP restores the pre-wave behaviour for
// both credential sources: the token wins and username/password are dropped.
func TestResolveCredentials_OverlapSwitchPrefersToken(t *testing.T) {
	both := map[string][]byte{"token": []byte("tok"), "username": []byte("u"), "password": []byte("p")}
	d := bindingDriver()
	class, err := BindToDriver(Class{}, d)
	if err != nil {
		t.Fatal(err)
	}
	sec := memSecrets{"qumulo-cosi/creds": both}
	if _, _, err := ResolveCredentials(context.Background(), class, d, sec); !errors.Is(err, ErrCredentials) {
		t.Fatalf("overlap must be rejected by default, got %v", err)
	}
	d.AllowTokenPasswordOverlap = true
	c, _, err := ResolveCredentials(context.Background(), class, d, sec)
	if err != nil || c.Token != "tok" || c.Username != "" || c.Password != "" {
		t.Fatalf("overlap switch must prefer the token: %+v err=%v", c, err)
	}
	if err := PreflightCredentials(context.Background(), d, sec); err != nil {
		t.Fatalf("preflight must honour the overlap switch: %v", err)
	}

	dir := t.TempDir()
	for k, v := range both {
		if err := os.WriteFile(filepath.Join(dir, k), v, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mounted := Driver{CredentialsDir: dir, DriverNamespace: "qumulo-cosi"}
	if _, _, err := ResolveCredentials(context.Background(), Class{}, mounted, nil); !errors.Is(err, ErrCredentials) {
		t.Fatalf("mounted overlap must be rejected by default, got %v", err)
	}
	mounted.AllowTokenPasswordOverlap = true
	c, _, err = ResolveCredentials(context.Background(), Class{}, mounted, nil)
	if err != nil || c.Token != "tok" || c.Username != "" {
		t.Fatalf("mounted overlap switch must prefer the token: %+v err=%v", c, err)
	}
}

func clearLeaderElectionEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		EnvLeaderElection, EnvLeaderElectionNamespace, EnvLeaderElectionLeaseName,
		EnvLeaderElectionIdentity, EnvLeaderElectionLeaseDuration,
		EnvLeaderElectionRenewDeadline, EnvLeaderElectionRetryPeriod,
		"POD_NAMESPACE", "POD_NAME", "HOSTNAME",
	} {
		t.Setenv(key, "")
	}
}

func TestFromEnv_LeaderElectionDefaults(t *testing.T) {
	clearLeaderElectionEnv(t)
	t.Setenv("POD_NAMESPACE", "test-ns")
	t.Setenv("HOSTNAME", "test-host")
	d := FromEnv()
	if d.LeaderElectionEnabled {
		t.Fatalf("leader election must default off for CLI/local runs: %+v", d)
	}
	if d.LeaderElectionNamespace != "test-ns" {
		t.Fatalf("namespace=%q, want POD_NAMESPACE test-ns", d.LeaderElectionNamespace)
	}
	if d.LeaderElectionLeaseName != DefaultLeaderElectionLeaseName {
		t.Fatalf("lease=%q, want default %q", d.LeaderElectionLeaseName, DefaultLeaderElectionLeaseName)
	}
	if d.LeaderElectionIdentity != "test-host" {
		t.Fatalf("identity=%q, want hostname fallback test-host", d.LeaderElectionIdentity)
	}
	if d.LeaseDuration != 15*time.Second || d.RenewDeadline != 10*time.Second || d.RetryPeriod != 2*time.Second {
		t.Fatalf("durations=%s/%s/%s, want 15s/10s/2s", d.LeaseDuration, d.RenewDeadline, d.RetryPeriod)
	}
	if err := d.Validate(); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
}

func TestFromEnv_LeaderElectionIdentityPrefersPodName(t *testing.T) {
	clearLeaderElectionEnv(t)
	t.Setenv("POD_NAME", "qumulo-cosi-0")
	t.Setenv("HOSTNAME", "node-host")
	if got := FromEnv().LeaderElectionIdentity; got != "qumulo-cosi-0" {
		t.Fatalf("identity=%q, want POD_NAME qumulo-cosi-0", got)
	}
	t.Setenv(EnvLeaderElectionIdentity, " explicit-id ")
	if got := FromEnv().LeaderElectionIdentity; got != "explicit-id" {
		t.Fatalf("identity=%q, want explicit env trimmed", got)
	}
}

func TestLoadFromEnv_LeaderElectionOverrides(t *testing.T) {
	clearLeaderElectionEnv(t)
	t.Setenv(EnvLeaderElection, "true")
	t.Setenv(EnvLeaderElectionNamespace, "election-ns")
	t.Setenv(EnvLeaderElectionLeaseName, "my-leader-lease")
	t.Setenv(EnvLeaderElectionIdentity, "pod-7")
	t.Setenv(EnvLeaderElectionLeaseDuration, "20s")
	t.Setenv(EnvLeaderElectionRenewDeadline, "12s")
	t.Setenv(EnvLeaderElectionRetryPeriod, "3s")
	d, err := LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if !d.LeaderElectionEnabled || d.LeaderElectionNamespace != "election-ns" ||
		d.LeaderElectionLeaseName != "my-leader-lease" || d.LeaderElectionIdentity != "pod-7" ||
		d.LeaseDuration.String() != "20s" || d.RenewDeadline.String() != "12s" || d.RetryPeriod.String() != "3s" {
		t.Fatalf("leader election env not applied: %+v", d)
	}
}

func TestLoadFromEnv_RejectsMalformedLeaderElection(t *testing.T) {
	t.Run("non-boolean enable", func(t *testing.T) {
		clearLeaderElectionEnv(t)
		t.Setenv(EnvLeaderElection, "yes")
		if _, err := LoadFromEnv(); !errors.Is(err, ErrInvalidDriverConfig) || !strings.Contains(err.Error(), EnvLeaderElection) {
			t.Fatalf("want typed error naming %s, got %v", EnvLeaderElection, err)
		}
	})
	t.Run("non-duration lease duration", func(t *testing.T) {
		clearLeaderElectionEnv(t)
		t.Setenv(EnvLeaderElectionLeaseDuration, "soon")
		if _, err := LoadFromEnv(); !errors.Is(err, ErrInvalidDriverConfig) || !strings.Contains(err.Error(), EnvLeaderElectionLeaseDuration) {
			t.Fatalf("want typed error naming %s, got %v", EnvLeaderElectionLeaseDuration, err)
		}
	})
	t.Run("bad lease name", func(t *testing.T) {
		clearLeaderElectionEnv(t)
		t.Setenv(EnvLeaderElectionLeaseName, "Bad_Name")
		if _, err := LoadFromEnv(); !errors.Is(err, ErrInvalidDriverConfig) || !strings.Contains(err.Error(), EnvLeaderElectionLeaseName) {
			t.Fatalf("want typed error naming %s, got %v", EnvLeaderElectionLeaseName, err)
		}
	})
}

func TestDriverValidate_LeaderElection(t *testing.T) {
	valid := []Driver{
		{},
		{LeaderElectionEnabled: true, LeaderElectionNamespace: "ns", LeaderElectionLeaseName: "lease", LeaderElectionIdentity: "pod-0"},
		{LeaseDuration: 30 * time.Second},
	}
	for _, d := range valid {
		if err := d.Validate(); err != nil {
			t.Fatalf("Validate(%+v) = %v, want nil", d, err)
		}
	}
	invalid := []struct {
		name string
		d    Driver
	}{
		{name: "lease <= renew", d: Driver{LeaseDuration: 5 * time.Second, RenewDeadline: 10 * time.Second}},
		{name: "renew <= jittered retry", d: Driver{LeaseDuration: 20 * time.Second, RenewDeadline: 2 * time.Second, RetryPeriod: 2 * time.Second}},
		{name: "negative lease", d: Driver{LeaseDuration: -1}},
		{name: "negative renew", d: Driver{RenewDeadline: -1}},
		{name: "negative retry", d: Driver{RetryPeriod: -1}},
		{name: "bad lease name", d: Driver{LeaderElectionLeaseName: "Bad_Name"}},
		{name: "bad namespace", d: Driver{LeaderElectionNamespace: "Bad_NS"}},
		{name: "identity with control", d: Driver{LeaderElectionIdentity: "pod\n0"}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.d.Validate()
			if !errors.Is(err, ErrInvalidDriverConfig) {
				t.Fatalf("Validate(%+v) = %v, want ErrInvalidDriverConfig", tc.d, err)
			}
		})
	}
}

func TestLeaderElectionEffectiveResolvers(t *testing.T) {
	clearLeaderElectionEnv(t)
	t.Setenv("POD_NAME", "pod-from-env")
	d := Driver{DriverNamespace: "driver-ns"}
	if d.LeaderElectionEffectiveNamespace() != "driver-ns" {
		t.Fatalf("namespace fallback=%q", d.LeaderElectionEffectiveNamespace())
	}
	if d.LeaderElectionEffectiveLeaseName() != "cosi-driver-qumulo-leader" {
		t.Fatalf("lease fallback=%q", d.LeaderElectionEffectiveLeaseName())
	}
	if d.LeaderElectionEffectiveIdentity() != "pod-from-env" {
		t.Fatalf("identity fallback=%q", d.LeaderElectionEffectiveIdentity())
	}
	if d.EffectiveLeaseDuration().String() != "15s" || d.EffectiveRenewDeadline().String() != "10s" || d.EffectiveRetryPeriod().String() != "2s" {
		t.Fatalf("duration defaults=%s/%s/%s", d.EffectiveLeaseDuration(), d.EffectiveRenewDeadline(), d.EffectiveRetryPeriod())
	}
	d.LeaderElectionNamespace = "explicit-ns"
	d.LeaderElectionLeaseName = "explicit-lease"
	d.LeaderElectionIdentity = "explicit-id"
	d.LeaseDuration = 42 * time.Second
	if d.LeaderElectionEffectiveNamespace() != "explicit-ns" || d.LeaderElectionEffectiveLeaseName() != "explicit-lease" || d.LeaderElectionEffectiveIdentity() != "explicit-id" || d.EffectiveLeaseDuration().String() != "42s" {
		t.Fatalf("explicit values must win: %+v", d)
	}
}
