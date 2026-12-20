package csidriver

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var testHandleKey = []byte("0123456789abcdef0123456789abcdef")
var testSpecFingerprint = strings.Repeat("a", 64)

func TestConfigValidateNormalizesControllerBoundary(t *testing.T) {
	cfg := Config{
		Name: DefaultDriverName, Mode: "controller", Address: "unix:///csi/csi.sock",
		Endpoint: "https://q.example:8443", BasePath: "/k8s-volumes/", HandleKey: testHandleKey,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.RESTPort != "8443" || cfg.DataServer != "q.example" || cfg.BasePath != "/k8s-volumes" {
		t.Fatalf("unexpected normalized config: %#v", cfg)
	}
	cfg.Mode, cfg.NodeID, cfg.KubeletRoot, cfg.StateDir = "node", "node-a", "/", "/state"
	if err := cfg.Validate(); err == nil {
		t.Fatal("filesystem-root kubelet path was accepted")
	}
}

func TestParseVolumeOptionsRequiresRestrictedNetwork(t *testing.T) {
	cfg := Config{Endpoint: "q.example", DataServer: "q-data.example", RESTPort: "8000", BasePath: "/k8s"}
	if _, err := parseVolumeOptions(cfg, "pvc-a", map[string]string{"protocol": "nfs"}); err == nil {
		t.Fatal("expected allowedNetworks validation error")
	}
	opts, err := parseVolumeOptions(cfg, "pvc-a", map[string]string{
		"protocol":        "nfs",
		"allowedNetworks": "10.0.0.0/8,192.168.1.0/24",
	})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Protocol != protocolNFS || opts.FSPath == "" || opts.NFSExportPath == "" {
		t.Fatalf("unexpected options: %#v", opts)
	}
	if !opts.NFSRootSquash || opts.NFSAnonymousUID != "65534" || opts.NFSAnonymousGID != "65534" {
		t.Fatalf("secure NFS defaults were not applied: %#v", opts)
	}
	if _, err := parseVolumeOptions(cfg, "pvc-a", map[string]string{
		"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "allowAllHosts": "true",
	}); err == nil {
		t.Fatal("contradictory restricted and allow-all network settings were accepted")
	}
	defaults := cfg
	defaults.DefaultAllowedNetworks = []string{"10.0.0.0/8"}
	all, err := parseVolumeOptions(defaults, "pvc-a", map[string]string{
		"protocol": "nfs", "allowAllHosts": "true",
	})
	if err != nil || !all.AllowAllHosts || len(all.AllowedNetworks) != 0 {
		t.Fatalf("explicit allow-all did not override process defaults cleanly: opts=%#v err=%v", all, err)
	}
}

func TestParseVolumeOptionsRejectsUnknownAndUnsafePathParameters(t *testing.T) {
	cfg := Config{Endpoint: "q.example", DataServer: "q-data.example", RESTPort: "8000", BasePath: "/k8s"}
	tests := []map[string]string{
		{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "deleteDat": "false"},
		{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "basePath": "/safe/../other"},
		{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "basePath": "/safe/.CSI-restore-a/private"},
		{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "basePath": "/safe/.csi-snapshot-1-2"},
		{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "basePath": "/safe\n"},
		{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "nfsExportPrefix": "relative"},
		{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "nfsExportPrefix": "/safe/../other"},
		{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "nfsExportPrefix": "/safe\nother"},
	}
	for _, params := range tests {
		if _, err := parseVolumeOptions(cfg, "pvc-a", params); err == nil {
			t.Fatalf("unsafe parameters were accepted: %v", params)
		}
	}
}

func TestParseVolumeOptionsPreservesDocumentedCSISecretParameters(t *testing.T) {
	cfg := Config{Endpoint: "q.example", DataServer: "q-data.example", RESTPort: "8000", BasePath: "/k8s"}
	params := map[string]string{
		"protocol": "smb", "allowedNetworks": "10.0.0.0/8", "smbTrusteeDomain": "LOCAL", "smbTrusteeName": "k8s-smb",
		"csi.storage.k8s.io/node-publish-secret-name":      "qumulo-smb-credentials",
		"csi.storage.k8s.io/node-publish-secret-namespace": "storage",
	}
	opts, err := parseVolumeOptions(cfg, "pvc-a", params)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Parameters["csi.storage.k8s.io/node-publish-secret-name"] != "qumulo-smb-credentials" {
		t.Fatalf("documented CSI secret plumbing was not retained: %#v", opts.Parameters)
	}
}

func TestParseSMBOptionsRequiresExplicitTrustee(t *testing.T) {
	cfg := Config{Endpoint: "q.example", DataServer: "q-data.example", RESTPort: "8000", BasePath: "/k8s"}
	base := map[string]string{"protocol": "smb", "allowedNetworks": "10.0.0.0/8"}
	if _, err := parseVolumeOptions(cfg, "pvc-a", base); err == nil {
		t.Fatal("SMB share without a trustee was accepted")
	}
	base["smbTrusteeAuthID"] = "1234"
	opts, err := parseVolumeOptions(cfg, "pvc-a", base)
	if err != nil {
		t.Fatal(err)
	}
	if opts.SMBTrustee.AuthID != "1234" || !opts.SMBRequireEncryption {
		t.Fatalf("unexpected SMB options: %#v", opts)
	}
}

func TestParseVolumeOptionsRejectsUnsafeEndpoints(t *testing.T) {
	for _, cfg := range []Config{
		{Endpoint: "http://q.example", DataServer: "q-data.example", RESTPort: "8000", BasePath: "/k8s"},
		{Endpoint: "q.example", DataServer: "q-data.example:445", RESTPort: "8000", BasePath: "/k8s"},
		{Endpoint: "q.example/path", DataServer: "q-data.example", RESTPort: "8000", BasePath: "/k8s"},
	} {
		if _, err := parseVolumeOptions(cfg, "pvc-a", map[string]string{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8"}); err == nil {
			t.Fatalf("unsafe config was accepted: %#v", cfg)
		}
	}
	cfg := Config{Endpoint: "https://q.example:8000", DataServer: "q-data.example", RESTPort: "8000", BasePath: "/k8s"}
	for _, endpoint := range []string{"http://q.example:8000", "https://q.example:8443", "https://other.example:8000"} {
		if _, err := parseVolumeOptions(cfg, "pvc-a", map[string]string{
			"protocol": "nfs", "allowedNetworks": "10.0.0.0/8", "endpoint": endpoint,
		}); err == nil {
			t.Fatalf("mismatched per-volume endpoint %q was accepted", endpoint)
		}
	}
}

func TestVolumeHandleRoundTripAndEndpointBinding(t *testing.T) {
	h := volumeHandle{
		Protocol: protocolSMB, Endpoint: "q.example", RESTPort: "8000",
		Server: "q-data.example", FSPath: "/k8s/smb/vol", DirectoryID: "dir-42", ResourceID: "42",
		ResourceName: "vol", SpecFingerprint: testSpecFingerprint, Capacity: 1024, DeleteData: true,
	}
	raw, err := h.encode(testHandleKey)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeVolumeHandle(raw, Config{Endpoint: "https://q.example:8000", DataServer: "q-data.example", HandleKey: testHandleKey})
	if err != nil {
		t.Fatal(err)
	}
	if got.ResourceID != "42" || got.Protocol != protocolSMB {
		t.Fatalf("unexpected handle: %#v", got)
	}
	if _, err := decodeVolumeHandle(raw, Config{Endpoint: "evil.example", DataServer: "q-data.example", HandleKey: testHandleKey}); err == nil {
		t.Fatal("expected endpoint binding failure")
	}
	replacement := "A"
	if strings.HasSuffix(raw, replacement) {
		replacement = "B"
	}
	tampered := raw[:len(raw)-1] + replacement
	if _, err := decodeVolumeHandle(tampered, Config{Endpoint: "q.example", DataServer: "q-data.example", HandleKey: testHandleKey}); err == nil {
		t.Fatal("expected signature validation failure")
	}
}

func TestVolumeHandleRejectsUnsafeEndpointAndServer(t *testing.T) {
	base := volumeHandle{
		Protocol: protocolNFS, Endpoint: "q.example", RESTPort: "8000",
		Server: "q-data.example", FSPath: "/k8s/nfs/vol", DirectoryID: "dir-42", ResourceID: "42",
		ResourceName: "/k8s/vol", SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1",
	}
	unsafeEndpoint := base
	unsafeEndpoint.Endpoint = "http://q.example"
	if _, err := unsafeEndpoint.encode(testHandleKey); err == nil {
		t.Fatal("HTTP endpoint was accepted in a signed volume handle")
	}
	unsafeServer := base
	unsafeServer.Server = "q-data.example:2049"
	if _, err := unsafeServer.encode(testHandleKey); err == nil {
		t.Fatal("data server with a caller-controlled port was accepted")
	}
	for _, fingerprint := range []string{"", strings.Repeat("A", 64), strings.Repeat("a", 63), strings.Repeat("z", 64)} {
		invalidFingerprint := base
		invalidFingerprint.SpecFingerprint = fingerprint
		if _, err := invalidFingerprint.encode(testHandleKey); err == nil {
			t.Fatalf("invalid specification fingerprint %q was accepted", fingerprint)
		}
	}
}

func TestParseCSIAddressRequiresAbsoluteUnixSocket(t *testing.T) {
	for _, address := range []string{"unix:///csi/csi.sock", "/var/lib/csi/csi.sock"} {
		if network, endpoint, err := parseCSIAddress(address); err != nil || network != "unix" || endpoint == "" {
			t.Fatalf("valid address %q rejected: network=%q endpoint=%q err=%v", address, network, endpoint, err)
		}
	}
	for _, address := range []string{"unix://relative.sock", "tcp://127.0.0.1:10000", "/", ""} {
		if _, _, err := parseCSIAddress(address); err == nil {
			t.Fatalf("unsafe CSI address %q was accepted", address)
		}
	}
}

func TestVolumeResourceNameDeterministicAndBounded(t *testing.T) {
	name := "pvc-" + string(make([]byte, 200))
	a := volumeResourceName(name)
	b := volumeResourceName(name)
	if a != b || len(a) > 63 || len(a) < 10 {
		t.Fatalf("bad resource name %q", a)
	}
	parts := strings.Split(a, "-")
	if suffix := parts[len(parts)-1]; len(suffix) != 32 {
		t.Fatalf("resource name digest suffix=%q, want 128-bit hexadecimal", suffix)
	}

	// These two names collide when only the first 32 digest bits are used and
	// their identical long prefix is truncated. They must remain distinct.
	left := volumeResourceName("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa51920")
	right := volumeResourceName("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa106464")
	if left == right {
		t.Fatalf("distinct CSI names collapsed to backend resource %q", left)
	}
}

func TestNodeConfigOmitsControllerSettings(t *testing.T) {
	t.Setenv("QUMULO_CSI_MODE", "node")
	t.Setenv("QUMULO_ENDPOINT", "q.example")
	t.Setenv("NODE_ID", "node-a")
	t.Setenv("QUMULO_CSI_BASE_PATH", "invalid")
	t.Setenv("QUMULO_CSI_ALLOWED_NETWORKS", "not-a-network")
	t.Setenv("QUMULO_CREDENTIALS_DIR", "/controller-only")
	t.Setenv("QUMULO_CA_FILE", "/controller-ca")
	t.Setenv("QUMULO_INSECURE_SKIP_TLS_VERIFY", "true")
	cfg := ConfigFromEnv("test")
	cfg.HandleKey = testHandleKey
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.BasePath != "" || cfg.VersionFloor != "" || cfg.CredentialsDir != "" || cfg.CAFile != "" || cfg.InsecureSkipTLSVerify || len(cfg.DefaultAllowedNetworks) != 0 {
		t.Fatalf("node retained controller settings: %#v", cfg)
	}
	if cfg.Endpoint != "q.example" || cfg.DataServer != "q.example" || cfg.RESTPort != "8000" {
		t.Fatalf("node lost signed-handle trust boundary: %#v", cfg)
	}
}

func TestNodeConfigStartsCleanlyWithoutHandleKey(t *testing.T) {
	t.Setenv("QUMULO_CSI_MODE", "node")
	t.Setenv("QUMULO_ENDPOINT", "q.example")
	t.Setenv("NODE_ID", "node-a")
	t.Setenv("QUMULO_CSI_HANDLE_KEY", "")
	t.Setenv("QUMULO_CSI_HANDLE_KEY_FILE", filepath.Join(t.TempDir(), "missing-key"))
	t.Setenv("QUMULO_CSI_HANDLE_PREVIOUS_KEY_FILE", filepath.Join(t.TempDir(), "missing-previous-key"))
	cfg := ConfigFromEnv("test")
	if len(cfg.HandleKey) != 0 || len(cfg.PreviousHandleKey) != 0 {
		t.Fatalf("node config unexpectedly loaded keys: %#v", cfg)
	}
	if err := cfg.LoadHandleKey(); err != nil {
		t.Fatalf("node mode required a missing handle key: %v", err)
	}
	if len(cfg.HandleKey) != 0 {
		t.Fatalf("node mode loaded a key from a missing file: %q", cfg.HandleKey)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("keyless node config rejected: %v", err)
	}
	// An empty key file is also treated as absent in node mode.
	emptyFile := filepath.Join(t.TempDir(), "empty-key")
	if err := os.WriteFile(emptyFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.HandleKeyFile = emptyFile
	if err := cfg.LoadHandleKey(); err != nil {
		t.Fatalf("node mode rejected empty key file: %v", err)
	}
	if len(cfg.HandleKey) != 0 {
		t.Fatal("node mode invented a key from an empty file")
	}
}

func TestControllerConfigStillRequiresActiveHandleKey(t *testing.T) {
	t.Setenv("QUMULO_CSI_MODE", "controller")
	t.Setenv("QUMULO_ENDPOINT", "q.example")
	t.Setenv("QUMULO_CSI_HANDLE_KEY_FILE", filepath.Join(t.TempDir(), "missing-key"))
	cfg := ConfigFromEnv("test")
	if err := cfg.LoadHandleKey(); err == nil {
		t.Fatal("controller accepted a missing handle key file")
	}
	cfg = validControllerConfig()
	cfg.HandleKey = nil
	if err := cfg.Validate(); err == nil {
		t.Fatal("controller without an active handle key validated")
	}
}

func TestNodeConfigLoadsLegacyKeyForVerificationWhenPresent(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	if err := os.WriteFile(keyFile, key, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QUMULO_CSI_MODE", "node")
	t.Setenv("QUMULO_ENDPOINT", "q.example")
	t.Setenv("NODE_ID", "node-a")
	t.Setenv("QUMULO_CSI_HANDLE_KEY", "")
	t.Setenv("QUMULO_CSI_HANDLE_KEY_FILE", keyFile)
	cfg := ConfigFromEnv("test")
	if err := cfg.LoadHandleKey(); err != nil {
		t.Fatal(err)
	}
	if string(cfg.HandleKey) != string(key) {
		t.Fatalf("legacy node key not loaded: %q", cfg.HandleKey)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestConfigFromEnvLoadsDualKeysAndIDs(t *testing.T) {
	clearHandleKeyIDHints()
	t.Cleanup(clearHandleKeyIDHints)
	active := strings.Repeat("a", 32)
	previous := strings.Repeat("p", 32)
	previousFileKey := strings.Repeat("f", 32)
	dir := t.TempDir()
	previousFile := filepath.Join(dir, "previous-key")
	if err := os.WriteFile(previousFile, []byte(previousFileKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QUMULO_CSI_MODE", "controller")
	t.Setenv("QUMULO_ENDPOINT", "q.example")
	t.Setenv("QUMULO_CSI_HANDLE_KEY", active)
	t.Setenv("QUMULO_CSI_HANDLE_KEY_ID", "active-2026")
	t.Setenv("QUMULO_CSI_HANDLE_PREVIOUS_KEY", previous)
	t.Setenv("QUMULO_CSI_HANDLE_PREVIOUS_KEY_FILE", previousFile)
	t.Setenv("QUMULO_CSI_HANDLE_PREVIOUS_KEY_ID", "previous-2025")
	cfg := ConfigFromEnv("test")
	if string(cfg.HandleKey) != active || cfg.HandleKeyID != "active-2026" {
		t.Fatalf("active key env parsing: %#v", cfg)
	}
	if string(cfg.PreviousHandleKey) != previous || cfg.PreviousHandleKeyID != "previous-2025" {
		t.Fatalf("previous key env parsing: %#v", cfg)
	}
	if cfg.PreviousHandleKeyFile != previousFile || len(cfg.PreviousHandleKeyFiles) != 1 || cfg.PreviousHandleKeyFiles[0] != previousFile {
		t.Fatalf("previous key file env parsing: %#v", cfg)
	}
	if err := cfg.LoadHandleKey(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	// Both direct and file-backed previous keys verify.
	foundDirect, foundFile := false, false
	for _, key := range configuredHandleKeys(cfg) {
		if string(key.key) == previous {
			foundDirect = true
		}
		if string(key.key) == previousFileKey {
			foundFile = true
		}
	}
	if !foundDirect || !foundFile {
		t.Fatalf("previous keys missing from verification set: direct=%t file=%t", foundDirect, foundFile)
	}
	// New handles use the active key ID; old handles with no key ID remain
	// verifiable after rotation.
	h := volumeHandle{Protocol: protocolNFS, Endpoint: "q.example", RESTPort: "8000", Server: "q.example", FSPath: "/vol/a", DirectoryID: "d", ResourceID: "r", ResourceName: "/exports/a", SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1"}
	id, err := h.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id, "qv1:active-2026.") {
		t.Fatalf("active key ID not applied to new handle: %q", id)
	}
	if _, err := decodeVolumeHandle(id, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestConfigRejectsInvalidHandleKeyIDs(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"active", Config{Name: DefaultDriverName, Mode: "controller", Address: DefaultControllerAddr, Endpoint: "q.example", BasePath: "/k8s", HandleKey: testHandleKey, HandleKeyID: "bad id!"}},
		{"previous", Config{Name: DefaultDriverName, Mode: "controller", Address: DefaultControllerAddr, Endpoint: "q.example", BasePath: "/k8s", HandleKey: testHandleKey, PreviousHandleKey: []byte(strings.Repeat("o", 32)), PreviousHandleKeyID: strings.Repeat("x", 33)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Fatal("invalid handle key ID accepted")
			}
		})
	}
	if _, err := (volumeHandle{Protocol: protocolNFS, Endpoint: "q.example", RESTPort: "8000", Server: "q.example", FSPath: "/vol/a", DirectoryID: "d", ResourceID: "r", ResourceName: "/exports/a", SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1"}).encode(testHandleKey, "bad id"); err == nil {
		t.Fatal("invalid key ID was encoded")
	}
}

func TestEndpointHostAndRESTPortHandleIPv6(t *testing.T) {
	for _, tc := range []struct {
		endpoint string
		wantHost string
		wantPort string
	}{
		{"2001:db8::1", "2001:db8::1", "8000"},
		{"2001:db8::1", "2001:db8::1", "9443"},
		{"[2001:db8::1]", "2001:db8::1", "8000"},
		{"https://[2001:db8::1]:8000", "2001:db8::1", "8000"},
		{"https://[2001:db8::1]:8443", "2001:db8::1", "8443"},
		{"https://2001:db8::1", "2001:db8::1", "8000"},
	} {
		if got := endpointHost(tc.endpoint); got != tc.wantHost {
			t.Fatalf("endpointHost(%q)=%q want %q", tc.endpoint, got, tc.wantHost)
		}
		fallback := "8000"
		if strings.HasSuffix(tc.endpoint, "2001:db8::1") && tc.wantPort == "9443" {
			fallback = tc.wantPort
		}
		port, err := configuredRESTPort(tc.endpoint, fallback)
		if err != nil {
			t.Fatalf("configuredRESTPort(%q, %q): %v", tc.endpoint, fallback, err)
		}
		if port != tc.wantPort {
			t.Fatalf("configuredRESTPort(%q, %q)=%q want %q", tc.endpoint, fallback, port, tc.wantPort)
		}
	}
	cfg := Config{
		Name: DefaultDriverName, Mode: "controller", Address: DefaultControllerAddr,
		Endpoint: "2001:db8::1", BasePath: "/k8s", HandleKey: testHandleKey,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("bare IPv6 endpoint rejected: %v", err)
	}
	if cfg.DataServer != "2001:db8::1" || cfg.RESTPort != "8000" {
		t.Fatalf("bare IPv6 endpoint normalized wrongly: server=%q port=%q", cfg.DataServer, cfg.RESTPort)
	}
}

func TestConfigFromEnvLoadsEd25519VerifyKeyNextKeyAndLegacyOptIn(t *testing.T) {
	clearHandleKeyIDHints()
	t.Cleanup(clearHandleKeyIDHints)
	activeKey := []byte(strings.Repeat("a", 32))
	nextKey := strings.Repeat("n", 32)
	publicKey := deriveHandleVerifyPublicKey(activeKey)
	dir := t.TempDir()
	nextKeyFile := filepath.Join(dir, "next-key")
	if err := os.WriteFile(nextKeyFile, []byte(nextKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QUMULO_CSI_MODE", "node")
	t.Setenv("QUMULO_CSI_ENDPOINT_FOR_TEST", "")
	t.Setenv("QUMULO_ENDPOINT", "q.example")
	t.Setenv("NODE_ID", "node-a")
	t.Setenv("QUMULO_CSI_HANDLE_KEY", "")
	t.Setenv("QUMULO_CSI_HANDLE_KEY_FILE", "")
	t.Setenv("QUMULO_CSI_HANDLE_VERIFY_PUBKEY", base64.StdEncoding.EncodeToString(publicKey))
	t.Setenv("QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE", "")
	t.Setenv("QUMULO_CSI_HANDLE_NEXT_KEY", "")
	t.Setenv("QUMULO_CSI_HANDLE_NEXT_KEY_FILE", nextKeyFile)
	t.Setenv("QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES", "true")
	cfg := ConfigFromEnv("test")
	if err := cfg.LoadHandleKey(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cfg.HandleVerifyPubKey, publicKey) {
		t.Fatalf("pubkey env not decoded: %x want %x", cfg.HandleVerifyPubKey, publicKey)
	}
	if string(cfg.NextHandleKey) != nextKey {
		t.Fatalf("next key file not loaded: %q", cfg.NextHandleKey)
	}
	if !cfg.AllowUnverifiedNodeHandles {
		t.Fatal("explicit legacy unverified-handle opt-in was not parsed")
	}
	if len(cfg.HandleKey) != 0 {
		t.Fatalf("keyless node unexpectedly loaded HMAC key: %q", cfg.HandleKey)
	}
	// A pubkey file is also accepted (hex encoding here).
	pubKeyFile := filepath.Join(dir, "verify-pub")
	if err := os.WriteFile(pubKeyFile, []byte(base64.RawStdEncoding.EncodeToString(publicKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QUMULO_CSI_HANDLE_VERIFY_PUBKEY", "")
	t.Setenv("QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE", pubKeyFile)
	cfg = ConfigFromEnv("test")
	if err := cfg.LoadHandleKey(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cfg.HandleVerifyPubKey, publicKey) {
		t.Fatalf("pubkey file not decoded: %x want %x", cfg.HandleVerifyPubKey, publicKey)
	}
	// Malformed public keys and short next keys are rejected.
	short := Config{
		Name: DefaultDriverName, Mode: "node", Address: DefaultControllerAddr,
		Endpoint: "q.example", NodeID: "node-a", KubeletRoot: "/var/lib/kubelet",
		StateDir: "/var/lib/qumulo-csi", HandleVerifyPubKey: []byte("not-a-key"),
	}
	if err := short.Validate(); err == nil {
		t.Fatal("malformed verification public key accepted")
	}
	short.HandleVerifyPubKey = nil
	short.NextHandleKey = []byte("short")
	if err := short.Validate(); err == nil {
		t.Fatal("short next handle key accepted")
	}
}
