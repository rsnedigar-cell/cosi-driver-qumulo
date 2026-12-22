package csidriver

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"strconv"
	"strings"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// Frozen from 4f2ad4e. Keep the wire schema, signing and strict decoder
// independent of future volumeHandle changes.
const legacy020HandlePrefix = "qv1:"

type legacy020Handle struct {
	Protocol        protocol `json:"protocol"`
	Endpoint        string   `json:"endpoint"`
	RESTPort        string   `json:"restPort"`
	Server          string   `json:"server"`
	FSPath          string   `json:"fsPath"`
	DirectoryID     string   `json:"directoryID"`
	ResourceID      string   `json:"resourceID"`
	ResourceName    string   `json:"resourceName"`
	SpecFingerprint string   `json:"specFingerprint"`
	Capacity        int64    `json:"capacityBytes,omitempty"`
	QuotaEnabled    bool     `json:"quotaEnabled"`
	DeleteData      bool     `json:"deleteData"`
	NFSVersion      string   `json:"nfsVersion,omitempty"`
	SMBEncrypted    bool     `json:"smbEncrypted,omitempty"`
}

func (h legacy020Handle) encode(key []byte) (string, error) {
	if len(key) < 32 {
		return "", fmt.Errorf("CSI handle signing key must contain at least 32 bytes")
	}
	if err := h.validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(h)
	if err != nil {
		return "", fmt.Errorf("encode volume handle: %w", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	signature := signLegacy020Handle(payload, key)
	return legacy020HandlePrefix + payload + "." + signature, nil
}

func decodeLegacy020Handle(raw string, cfg Config) (legacy020Handle, error) {
	if len(cfg.HandleKey) < 32 {
		return legacy020Handle{}, fmt.Errorf("CSI handle signing key is unavailable")
	}
	if !strings.HasPrefix(raw, legacy020HandlePrefix) {
		return legacy020Handle{}, fmt.Errorf("invalid volume ID format")
	}
	encoded := strings.TrimPrefix(raw, legacy020HandlePrefix)
	payloadPart, signature, ok := strings.Cut(encoded, ".")
	if !ok || signature == "" || !hmac.Equal([]byte(signature), []byte(signLegacy020Handle(payloadPart, cfg.HandleKey))) {
		return legacy020Handle{}, fmt.Errorf("volume ID signature is invalid")
	}
	payload, err := base64.RawURLEncoding.DecodeString(payloadPart)
	if err != nil {
		return legacy020Handle{}, fmt.Errorf("decode volume ID: %w", err)
	}
	var h legacy020Handle
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		return legacy020Handle{}, fmt.Errorf("decode volume ID: %w", err)
	}
	if err := h.validate(); err != nil {
		return legacy020Handle{}, err
	}
	if cfg.Endpoint != "" && !sameEndpoint(h.Endpoint, cfg.Endpoint) {
		return legacy020Handle{}, fmt.Errorf("volume endpoint does not match this driver instance")
	}
	if cfg.DataServer != "" && !strings.EqualFold(endpointHost(h.Server), endpointHost(cfg.DataServer)) {
		return legacy020Handle{}, fmt.Errorf("volume data server does not match this driver instance")
	}
	if cfg.Endpoint != "" {
		configuredPort, err := configuredRESTPort(cfg.Endpoint, cfg.RESTPort)
		if err != nil || h.RESTPort != configuredPort {
			return legacy020Handle{}, fmt.Errorf("volume REST port does not match this driver instance")
		}
	}
	return h, nil
}

func signLegacy020Handle(payload string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(legacy020HandlePrefix))
	_, _ = mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (h legacy020Handle) validate() error {
	if h.Protocol != protocolNFS && h.Protocol != protocolSMB {
		return fmt.Errorf("volume protocol is invalid")
	}
	if h.Endpoint == "" || h.RESTPort == "" || h.Server == "" || h.FSPath == "" || h.DirectoryID == "" || h.ResourceID == "" || h.ResourceName == "" || h.SpecFingerprint == "" {
		return fmt.Errorf("volume ID is missing required fields")
	}
	fingerprint, err := hex.DecodeString(h.SpecFingerprint)
	if err != nil || len(fingerprint) != sha256.Size || strings.ToLower(h.SpecFingerprint) != h.SpecFingerprint {
		return fmt.Errorf("volume specification fingerprint is invalid")
	}
	if strings.ContainsAny(h.FSPath, "\x00\r\n") || !strings.HasPrefix(h.FSPath, "/") || h.FSPath == "/" || path.Clean(h.FSPath) != h.FSPath {
		return fmt.Errorf("volume filesystem path is unsafe")
	}
	if strings.ContainsAny(h.Endpoint+h.Server+h.ResourceName+h.RESTPort, "\x00\r\n") {
		return fmt.Errorf("volume ID contains control characters")
	}
	port, err := strconv.ParseUint(h.RESTPort, 10, 16)
	if err != nil || port == 0 {
		return fmt.Errorf("volume REST port is invalid")
	}
	configuredPort, err := configuredRESTPort(h.Endpoint, h.RESTPort)
	if err != nil || configuredPort != h.RESTPort {
		return fmt.Errorf("volume endpoint is invalid")
	}
	if err := validateDataServer(h.Server); err != nil {
		return fmt.Errorf("volume data server is invalid: %w", err)
	}
	if h.Protocol == protocolNFS {
		if !strings.HasPrefix(h.ResourceName, "/") || path.Clean(h.ResourceName) != h.ResourceName {
			return fmt.Errorf("NFS export path is unsafe")
		}
		if h.NFSVersion != "3" && h.NFSVersion != "4.1" {
			return fmt.Errorf("NFS version is invalid")
		}
	} else if strings.Trim(h.ResourceName, "/") != h.ResourceName || strings.Contains(h.ResourceName, "\\") {
		return fmt.Errorf("SMB share name is unsafe")
	}
	return nil
}

func TestVolumeHandle020Interoperability(t *testing.T) {
	clearHandleKeyIDHints()
	t.Cleanup(clearHandleKeyIDHints)
	cfg := Config{HandleKey: testHandleKey, Endpoint: "q.example", RESTPort: "8000", DataServer: "q.example"}
	for _, proto := range []protocol{protocolNFS, protocolSMB} {
		t.Run(string(proto), func(t *testing.T) {
			h := volumeHandle{Protocol: proto, Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, Server: cfg.DataServer, FSPath: "/vol/claim", DirectoryID: "dir-1", ResourceID: "1", ResourceName: "claim", SpecFingerprint: testSpecFingerprint, DeleteData: true, QuotaEnabled: true, BoundDirectory: true}
			if proto == protocolNFS {
				h.ResourceName = "/exports/claim"
				h.NFSVersion = "4.1"
			} else {
				h.SMBEncrypted = true
			}
			id, err := h.encode(cfg.HandleKey)
			if err != nil {
				t.Fatal(err)
			}
			old, err := decodeLegacy020Handle(id, cfg)
			if err != nil || old.DirectoryID != h.DirectoryID || old.ResourceID != h.ResourceID || old.SpecFingerprint != h.SpecFingerprint || !old.DeleteData || old.Capacity != 0 {
				t.Fatalf("0.2.0 rejected or changed new ID: %v", err)
			}
			decoded, err := decodeVolumeHandle(id, cfg)
			if err != nil || decoded != h {
				t.Fatalf("new handle round trip: %+v %v", decoded, err)
			}
			for _, capacity := range []int64{0, 1024} {
				old.Capacity = capacity
				legacy, err := old.encode(cfg.HandleKey)
				if err != nil {
					t.Fatal(err)
				}
				got, err := decodeVolumeHandle(legacy, cfg)
				expected := h
				expected.BoundDirectory = false
				expected.Capacity = capacity
				if err != nil || got != expected {
					t.Fatalf("legacy handle changed: %+v %v", got, err)
				}
				if managedDescriptionForHandle(decoded) != managedDescriptionForHandle(got)+"; directory="+h.DirectoryID {
					t.Fatal("directory binding was lost")
				}
			}
		})
	}
}

func TestBoundVolumeHandleRejectsStrippedDirectoryOnDelete(t *testing.T) {
	clearHandleKeyIDHints()
	t.Cleanup(clearHandleKeyIDHints)
	h := volumeHandle{Protocol: protocolNFS, Endpoint: "q.example", RESTPort: "8000", Server: "q.example", FSPath: "/vol/claim", DirectoryID: "dir-1", ResourceID: "1", ResourceName: "/exports/claim", NFSVersion: "4.1", SpecFingerprint: testSpecFingerprint, BoundDirectory: true}
	id, err := h.encode(testHandleKey)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeVolumeHandle(id, Config{HandleKey: testHandleKey})
	if err != nil {
		t.Fatal(err)
	}
	h.BoundDirectory = false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected mutation: %s", r.Method)
		}
		w.Header().Set("ETag", "1")
		_ = json.NewEncoder(w).Encode(qumulo.NFSExport{ID: h.ResourceID, ExportPath: h.ResourceName, FSPath: h.FSPath, Description: managedDescriptionForHandle(h)})
	}))
	defer srv.Close()
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: srv.URL, Credentials: qumulo.Credentials{Token: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := (&qumuloBackend{conn: conn}).DeleteVolumeResource(context.Background(), got, false); !errors.Is(err, errVolumeIdentityChanged) {
		t.Fatalf("stripped directory marker accepted: %v", err)
	}
}

func TestFrozen020HandlesVerifyUnderDualKeyConfig(t *testing.T) {
	clearHandleKeyIDHints()
	t.Cleanup(clearHandleKeyIDHints)
	oldKey := []byte(strings.Repeat("o", 32))
	activeKey := []byte(strings.Repeat("n", 32))
	h := legacy020Handle{Protocol: protocolNFS, Endpoint: "q.example", RESTPort: "8000", Server: "q.example", FSPath: "/vol/claim", DirectoryID: "dir-1", ResourceID: "1", ResourceName: "/exports/claim", SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1"}
	legacy, err := h.encode(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		HandleKey: activeKey, HandleKeyID: "active-2026",
		PreviousHandleKey: oldKey, PreviousHandleKeyID: "previous-2025",
		Endpoint: "q.example", RESTPort: "8000", DataServer: "q.example",
	}
	if _, err := decodeLegacy020Handle(legacy, Config{HandleKey: oldKey, Endpoint: "q.example", RESTPort: "8000", DataServer: "q.example"}); err != nil {
		t.Fatal(err)
	}
	got, err := decodeVolumeHandle(legacy, cfg)
	if err != nil || got.DirectoryID != h.DirectoryID || got.ResourceName != h.ResourceName {
		t.Fatalf("legacy 0.2.0 handle rejected after rotation: %+v err=%v", got, err)
	}
	// Existing no-key-ID handles are also accepted when the previous key is
	// provided through the legacy verification-key fields without an ID.
	legacyConfig := cfg
	legacyConfig.PreviousHandleKey, legacyConfig.PreviousHandleKeyID = nil, ""
	legacyConfig.HandleVerificationKeys = [][]byte{oldKey}
	if _, err := decodeVolumeHandle(legacy, legacyConfig); err != nil {
		t.Fatalf("legacy handle with verification-only key rejected: %v", err)
	}
	// Keyed handles produced by this build still use the same signed body
	// format for clients that understand key-ID metadata.
	newID, err := volumeHandle{Protocol: protocolNFS, Endpoint: "q.example", RESTPort: "8000", Server: "q.example", FSPath: "/vol/claim", DirectoryID: "dir-1", ResourceID: "1", ResourceName: "/exports/claim", SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1"}.encode(activeKey, "active-2026")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeVolumeHandle(newID, cfg); err != nil || got.DirectoryID != "dir-1" {
		t.Fatalf("new keyed handle rejected: %+v err=%v", got, err)
	}
	if _, err := decodeVolumeHandle(legacy, Config{HandleKey: activeKey, HandleKeyID: "active-2026", Endpoint: "q.example", RESTPort: "8000", DataServer: "q.example"}); err == nil {
		t.Fatal("legacy handle accepted after previous key was retired")
	}
}

func TestLegacyNoKeyIDSnapshotHandlesWithDualKeys(t *testing.T) {
	clearHandleKeyIDHints()
	t.Cleanup(clearHandleKeyIDHints)
	oldKey := []byte(strings.Repeat("o", 32))
	activeKey := []byte(strings.Repeat("n", 32))
	cfg := Config{
		HandleKey: activeKey, HandleKeyID: "active-new",
		PreviousHandleKey: oldKey, PreviousHandleKeyID: "previous-old",
		Endpoint: "q.example", RESTPort: "8000", DataServer: "q.example",
	}
	h := snapshotHandle{Endpoint: "q.example", RESTPort: "8000", SnapshotID: "42", SourceDirectory: "file-7", NameSuffix: snapshotNameSuffix("snap-compat")}
	legacyQS2, err := h.encode(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(legacyQS2, "previous-old") || !strings.HasPrefix(legacyQS2, "qs2:") {
		t.Fatalf("old qs2 format changed: %q", legacyQS2)
	}
	if got, err := decodeSnapshotHandle(legacyQS2, cfg); err != nil || got.SnapshotID != "42" {
		t.Fatalf("legacy qs2 rejected after rotation: %+v err=%v", got, err)
	}
	keyed, err := h.encode(activeKey, "active-new")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(keyed, "qs2:42.file-7.") || !strings.Contains(keyed, ".active-new.") {
		t.Fatalf("keyed qs2 format unexpected: %q", keyed)
	}
	if got, err := decodeSnapshotHandle(keyed, cfg); err != nil || got.NameSuffix != h.NameSuffix {
		t.Fatalf("keyed qs2 rejected: %+v err=%v", got, err)
	}
	if _, err := decodeSnapshotHandle(keyed, Config{HandleKey: activeKey, HandleKeyID: "wrong-id", Endpoint: "q.example", RESTPort: "8000"}); err == nil {
		t.Fatal("key ID metadata mismatch accepted when configured IDs diverge")
	}
}
