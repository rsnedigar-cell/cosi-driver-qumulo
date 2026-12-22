package csidriver

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
)

// TestPrintedHandleVerifyPubKeyVerifiesControllerHandle builds the real
// qumulo-csi-driver CLI, prints the derived public key, writes only that key
// to a node configuration, and proves the node verifies a controller-signed
// handle.
func TestPrintedHandleVerifyPubKeyVerifiesControllerHandle(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve test path")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	goBin, err := exec.LookPath("go")
	if err != nil {
		goBin = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "qumulo-csi-driver")
	buildCtx, cancelBuild := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancelBuild()
	build := exec.CommandContext(buildCtx, goBin, "build", "-o", bin, "./cmd/qumulo-csi-driver")
	build.Dir = repoRoot
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build qumulo-csi-driver: %v: %s", err, out)
	}

	controllerKey := []byte(strings.Repeat("c", 32))
	keyFile := filepath.Join(dir, "handle-key")
	if err := os.WriteFile(keyFile, append(append([]byte(nil), controllerKey...), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	runCtx, cancelRun := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelRun()
	printCmd := exec.CommandContext(runCtx, bin, "--print-handle-verify-pubkey", "--handle-key-file", keyFile)
	printCmd.Env = append(os.Environ(), "QUMULO_CSI_HANDLE_KEY=", "QUMULO_CSI_HANDLE_KEY_FILE=")
	var stdout, stderr bytes.Buffer
	printCmd.Stdout, printCmd.Stderr = &stdout, &stderr
	if err := printCmd.Run(); err != nil {
		t.Fatalf("--print-handle-verify-pubkey failed: %v stderr=%s", err, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("print mode wrote stderr: %q", stderr.String())
	}
	printed := strings.TrimSpace(stdout.String())
	decoded, err := base64.StdEncoding.DecodeString(printed)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("printed pubkey decoded len=%d err=%v raw=%q", len(decoded), err, printed)
	}
	if strings.Contains(stdout.String(), string(controllerKey)) {
		t.Fatal("print mode leaked private handle key")
	}
	pubKeyFile := filepath.Join(dir, "verify-pubkey")
	if err := os.WriteFile(pubKeyFile, []byte(printed+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := secureTempDir(t)
	nodeCfg := Config{
		Name: DefaultDriverName, Version: "test", Mode: "node", NodeID: "node-a",
		Address:  "unix://" + filepath.Join(root, "csi.sock"),
		Endpoint: "q.example", DataServer: "q-data.example", RESTPort: "8000",
		KubeletRoot: root, StateDir: filepath.Join(root, "state"),
		HandleVerifyPubKeyFile: pubKeyFile,
	}
	if err := nodeCfg.LoadHandleKey(); err != nil {
		t.Fatalf("node LoadHandleKey with printed pubkey file: %v", err)
	}
	if len(nodeCfg.HandleKey) != 0 {
		t.Fatal("verify-only node unexpectedly loaded a signing key")
	}
	if !nodeCfg.HandleVerifyPubKeyExplicit {
		t.Fatal("pubkey loaded from file was not marked explicit")
	}
	if len(nodeCfg.HandleVerifyPubKey) != 32 || !bytes.Equal(nodeCfg.HandleVerifyPubKey, decoded) {
		t.Fatalf("node pubkey=%x want=%x", nodeCfg.HandleVerifyPubKey, decoded)
	}
	if err := nodeCfg.Validate(); err != nil {
		t.Fatalf("node Validate: %v", err)
	}

	controllerCfg := Config{
		Name: DefaultDriverName, Version: "test", Mode: "controller",
		Address:  "unix://" + filepath.Join(root, "controller.sock"),
		Endpoint: "q.example", DataServer: "q-data.example", RESTPort: "8000",
		BasePath: "/k8s-volumes", HandleKey: controllerKey,
	}
	if err := controllerCfg.Validate(); err != nil {
		t.Fatalf("controller Validate: %v", err)
	}
	h := volumeHandle{
		Protocol: protocolNFS, Endpoint: "q.example", RESTPort: "8000", Server: "q-data.example",
		FSPath: "/k8s-volumes/nfs/vol-a", DirectoryID: "dir-a", ResourceID: "export-id-a",
		ResourceName: "/exports/a", SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1",
	}
	volumeID, err := h.encode(controllerCfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeVolumeHandle(volumeID, nodeCfg); err != nil {
		t.Fatalf("node with only printed pubkey failed to verify controller handle: %v", err)
	}
	d := New(nodeCfg, nil)
	d.mounter = &fakeMounter{}
	if _, err := d.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{
		VolumeId:          volumeID,
		StagingTargetPath: filepath.Join(root, "pods", "pod-a", "volumes", "staging"),
		VolumeCapability:  mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER),
	}); err != nil {
		t.Fatalf("NodeStageVolume with printed pubkey: %v", err)
	}
}
