package csidriver

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAutoDerivedPubKeyDoesNotMaskHMACMismatch verifies the explicit-pubkey
// guard is not dead on controllers: an auto-derived key must reject a handle
// whose HMAC field was corrupted even though the Ed25519 payload signature is
// still valid.
func TestAutoDerivedPubKeyDoesNotMaskHMACMismatch(t *testing.T) {
	clearHandleKeyIDHints()
	t.Cleanup(clearHandleKeyIDHints)
	key := []byte(strings.Repeat("c", 32))
	cfg := Config{
		Name: DefaultDriverName, Version: "test", Mode: "controller",
		Address: DefaultControllerAddr, Endpoint: "q.example",
		DataServer: "q-data.example", RESTPort: "8000", BasePath: "/k8s-volumes",
		HandleKey: key,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(cfg.HandleVerifyPubKey) != 32 {
		t.Fatalf("controller did not derive verify pubkey: len=%d", len(cfg.HandleVerifyPubKey))
	}
	if cfg.HandleVerifyPubKeyExplicit {
		t.Fatal("auto-derived public key was marked explicit")
	}
	h := volumeHandle{
		Protocol: protocolNFS, Endpoint: "q.example", RESTPort: "8000", Server: "q-data.example",
		FSPath: "/k8s-volumes/nfs/vol-a", DirectoryID: "dir-a", ResourceID: "export-id-a",
		ResourceName: "/exports/a", SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1",
	}
	volumeID, err := h.encode(key)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(volumeID, "A") {
		t.Fatalf("expected canonical HMAC suffix A, got %q", volumeID[len(volumeID)-1:])
	}
	corruptHMAC := volumeID[:len(volumeID)-1] + "B"
	if _, err := decodeVolumeHandle(corruptHMAC, cfg); err == nil {
		t.Fatal("auto-derived pubkey masked a corrupted HMAC signature")
	}
	if _, err := decodeVolumeHandle(volumeID, cfg); err != nil {
		t.Fatalf("valid controller handle rejected: %v", err)
	}

	// An explicitly configured verification key (for example on a verify-only
	// node) is tracked as explicit and still verifies the controller handle.
	pubB64 := base64.StdEncoding.EncodeToString(deriveHandleVerifyPublicKey(key))
	t.Setenv("QUMULO_CSI_MODE", "node")
	t.Setenv("QUMULO_ENDPOINT", "q.example")
	t.Setenv("QUMULO_DATA_SERVER", "q-data.example")
	t.Setenv("NODE_ID", "node-a")
	t.Setenv("QUMULO_CSI_HANDLE_KEY", "")
	t.Setenv("QUMULO_CSI_HANDLE_KEY_FILE", "")
	t.Setenv("QUMULO_CSI_HANDLE_VERIFY_PUBKEY", pubB64)
	t.Setenv("QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE", "")
	nodeCfg := ConfigFromEnv("test")
	if err := nodeCfg.LoadHandleKey(); err != nil {
		t.Fatal(err)
	}
	if err := nodeCfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if !nodeCfg.HandleVerifyPubKeyExplicit {
		t.Fatal("explicit env pubkey was not tracked as explicit")
	}
	if len(nodeCfg.HandleKey) != 0 {
		t.Fatal("verify-only node unexpectedly has signing key")
	}
	if _, err := decodeVolumeHandle(volumeID, nodeCfg); err != nil {
		t.Fatalf("verify-only node rejected valid handle: %v", err)
	}
}

func TestExplicitPubKeyFileTrackedOnNode(t *testing.T) {
	key := []byte(strings.Repeat("d", 32))
	pub := deriveHandleVerifyPublicKey(key)
	dir := t.TempDir()
	pubFile := filepath.Join(dir, "pubkey")
	if err := os.WriteFile(pubFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Name: DefaultDriverName, Mode: "node", Address: DefaultControllerAddr,
		Endpoint: "q.example", NodeID: "node-a", KubeletRoot: "/var/lib/kubelet",
		StateDir: "/var/lib/qumulo-csi", HandleVerifyPubKeyFile: pubFile,
	}
	if err := cfg.LoadHandleKey(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if !cfg.HandleVerifyPubKeyExplicit {
		t.Fatal("pubkey file not marked explicit")
	}
}
