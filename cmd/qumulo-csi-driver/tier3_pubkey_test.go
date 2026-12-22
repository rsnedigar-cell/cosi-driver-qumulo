package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/csidriver"
)

func TestPrintHandleVerifyPubKeyFromFileAndEnv(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	if err := os.WriteFile(keyFile, append(key, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cfg := csidriver.Config{Mode: "controller", HandleKeyFile: keyFile}
	if err := printHandleVerifyPubKeyFromConfig(cfg, true, &out); err != nil {
		t.Fatalf("print from explicit file: %v", err)
	}
	line := strings.TrimSpace(out.String())
	if strings.ContainsAny(line, " \t\r\n") {
		t.Fatalf("printed key is not a single base64 token: %q", out.String())
	}
	decoded, err := base64.StdEncoding.DecodeString(line)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("printed key decoded len=%d err=%v", len(decoded), err)
	}
	if strings.Contains(out.String(), string(key)) {
		t.Fatal("printed output leaked the private handle key")
	}

	// The same env variable the driver reads selects the key file.
	t.Setenv("QUMULO_CSI_MODE", "node")
	t.Setenv("QUMULO_ENDPOINT", "q.example")
	t.Setenv("NODE_ID", "node-a")
	t.Setenv("QUMULO_CSI_HANDLE_KEY", "")
	t.Setenv("QUMULO_CSI_HANDLE_KEY_FILE", keyFile)
	envCfg := csidriver.ConfigFromEnv("test")
	out.Reset()
	if err := printHandleVerifyPubKeyFromConfig(envCfg, false, &out); err != nil {
		t.Fatalf("print from env file: %v", err)
	}
	if strings.TrimSpace(out.String()) != line {
		t.Fatalf("env file printed %q, want %q", strings.TrimSpace(out.String()), line)
	}

	// Raw key env is accepted too.
	t.Setenv("QUMULO_CSI_MODE", "controller")
	t.Setenv("QUMULO_CSI_HANDLE_KEY", string(key))
	t.Setenv("QUMULO_CSI_HANDLE_KEY_FILE", "")
	rawCfg := csidriver.ConfigFromEnv("test")
	out.Reset()
	if err := printHandleVerifyPubKeyFromConfig(rawCfg, false, &out); err != nil {
		t.Fatalf("print from raw env: %v", err)
	}
	if strings.TrimSpace(out.String()) != line {
		t.Fatalf("raw env printed %q, want %q", strings.TrimSpace(out.String()), line)
	}
}

func TestPrintHandleVerifyPubKeyRejectsShortKeys(t *testing.T) {
	dir := t.TempDir()
	shortFile := filepath.Join(dir, "short")
	if err := os.WriteFile(shortFile, []byte(strings.Repeat("s", 31)), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cfg := csidriver.Config{Mode: "controller", HandleKeyFile: shortFile}
	if err := printHandleVerifyPubKeyFromConfig(cfg, true, &out); err == nil {
		t.Fatal("short handle key file was accepted")
	}
	if out.Len() != 0 {
		t.Fatalf("short key printed output: %q", out.String())
	}
	if err := printHandleVerifyPubKeyFromConfig(csidriver.Config{Mode: "controller", HandleKey: []byte("short")}, false, &out); err == nil {
		t.Fatal("short raw handle key was accepted")
	}
	if _, err := csidriver.EncodeHandleVerifyPubKey([]byte("short")); err == nil {
		t.Fatal("EncodeHandleVerifyPubKey accepted a short key")
	}
}
