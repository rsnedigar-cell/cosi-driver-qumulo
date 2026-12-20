package csidriver

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func testSnapshotConfig() Config {
	return Config{HandleKey: testHandleKey, Endpoint: "q.example", RESTPort: "8000", DataServer: "q.example"}
}

func TestSnapshotHandleV2IsCompactAndAuthenticated(t *testing.T) {
	cfg := testSnapshotConfig()
	h := snapshotHandle{Endpoint: "q.example", RESTPort: "8000", SnapshotID: "42", SourceDirectory: "1000003", NameSuffix: snapshotNameSuffix("snapshot-0b1f6a6e-5c7e-4d0e-9b5f-0f6f4f0a9c11")}
	id, err := h.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("typical snapshot ID: %d bytes", len(id))
	got, err := decodeSnapshotHandle(id, cfg)
	if err != nil || got.SnapshotID != "42" || got.SourceDirectory != "1000003" || got.NameSuffix != h.NameSuffix {
		t.Fatalf("round trip %+v err=%v", got, err)
	}

	// Worst case: 20-digit snapshot and file IDs still fit the CSI limit.
	worst := h
	worst.SnapshotID, worst.SourceDirectory = "18446744073709551615", "18446744073709551615"
	wid, err := worst.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(wid) > maxCSIIdentifierBytes {
		t.Fatalf("worst-case snapshot ID is %d bytes, CSI limit is %d", len(wid), maxCSIIdentifierBytes)
	}
	t.Logf("worst-case snapshot ID: %d bytes", len(wid))

	// Every field is covered by the MAC, and the MAC binds the endpoint.
	parts := strings.Split(strings.TrimPrefix(id, snapshotHandleV2Prefix), ".")
	for i := range parts[:3] {
		mutated := append([]string(nil), parts...)
		mutated[i] = strings.Replace(mutated[i], mutated[i][:1], "9", 1) + "1"
		if _, err := decodeSnapshotHandle(snapshotHandleV2Prefix+strings.Join(mutated, "."), cfg); err == nil {
			t.Fatalf("mutated field %d accepted", i)
		}
	}
	for _, other := range []Config{
		{HandleKey: testHandleKey, Endpoint: "other.example", RESTPort: "8000"},
		{HandleKey: testHandleKey, Endpoint: "q.example", RESTPort: "9000"},
		{HandleKey: []byte(strings.Repeat("x", 32)), Endpoint: "q.example", RESTPort: "8000"},
		{HandleKey: testHandleKey},
	} {
		if _, err := decodeSnapshotHandle(id, other); err == nil {
			t.Fatalf("ID accepted by %+v", other)
		}
	}
	// Case differences in the configured endpoint host are not identity.
	if _, err := decodeSnapshotHandle(id, Config{HandleKey: testHandleKey, Endpoint: "https://Q.EXAMPLE:8000"}); err != nil {
		t.Fatalf("equivalent endpoint rejected: %v", err)
	}
}

func TestSnapshotHandleRotation(t *testing.T) {
	old := []byte(strings.Repeat("o", 32))
	h := snapshotHandle{Endpoint: "q.example", RESTPort: "8000", SnapshotID: "7", SourceDirectory: "9", NameSuffix: snapshotNameSuffix("s")}
	id, err := h.encode(old)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testSnapshotConfig()
	cfg.HandleKey = []byte(strings.Repeat("n", 32))
	if _, err := decodeSnapshotHandle(id, cfg); err == nil {
		t.Fatal("ID signed by an unknown key accepted")
	}
	cfg.HandleVerificationKeys = [][]byte{old}
	if _, err := decodeSnapshotHandle(id, cfg); err != nil {
		t.Fatalf("ID signed by a retained verification key rejected: %v", err)
	}
	legacy, err := snapshotHandle{Endpoint: "q.example", RESTPort: "8000", SnapshotID: "7", SourceDirectory: "9", SourceFSPath: "/k8s-volumes/nfs/v", NameSuffix: "csi-0123456789abcdef"}.encodeLegacy(old)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeSnapshotHandle(legacy, cfg)
	if err != nil || got.SourceFSPath != "/k8s-volumes/nfs/v" || got.NameSuffix != "csi-0123456789abcdef" {
		t.Fatalf("legacy qs1 ID: %+v err=%v", got, err)
	}
	t.Logf("legacy qs1 snapshot ID: %d bytes (exceeds the CSI 128-byte limit; decode-only)", len(legacy))
}

func TestSnapshotHandleRejectsInvalidIdentity(t *testing.T) {
	key := testHandleKey
	base := snapshotHandle{Endpoint: "q.example", RESTPort: "8000", SnapshotID: "7", SourceDirectory: "9", NameSuffix: snapshotNameSuffix("s")}
	for name, mutate := range map[string]func(*snapshotHandle){
		"zero id":          func(h *snapshotHandle) { h.SnapshotID = "0" },
		"negative id":      func(h *snapshotHandle) { h.SnapshotID = "-7" },
		"leading zero":     func(h *snapshotHandle) { h.SnapshotID = "07" },
		"non-numeric id":   func(h *snapshotHandle) { h.SnapshotID = "7a" },
		"overflowing id":   func(h *snapshotHandle) { h.SnapshotID = "99999999999999999999" },
		"path as source":   func(h *snapshotHandle) { h.SourceDirectory = "/k8s/v" },
		"escaped source":   func(h *snapshotHandle) { h.SourceDirectory = "%2Fx" },
		"separator source": func(h *snapshotHandle) { h.SourceDirectory = "9.1" },
		"foreign suffix":   func(h *snapshotHandle) { h.NameSuffix = "nightly-0123" },
		"short digest":     func(h *snapshotHandle) { h.NameSuffix = "csi-0123456789abcdef" },
		"no port":          func(h *snapshotHandle) { h.RESTPort = "" },
	} {
		h := base
		mutate(&h)
		if _, err := h.encode(key); err == nil {
			t.Fatalf("%s: encoded", name)
		}
	}
	// A legacy ID with an invalid snapshot number is rejected after its
	// signature is verified.
	bad := base
	bad.SnapshotID, bad.SourceFSPath = "0", "/k8s/v"
	raw, err := bad.encodeLegacyUnchecked(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeSnapshotHandle(raw, testSnapshotConfig()); err == nil {
		t.Fatal("legacy ID with snapshot 0 accepted")
	}
	for _, raw := range []string{"", "qs2:", "qs2:7.9", "qs3:7.9.x.y", "qs2:" + strings.Repeat("1", 200)} {
		if _, err := decodeSnapshotHandle(raw, testSnapshotConfig()); err == nil {
			t.Fatalf("malformed ID %q accepted", raw)
		}
	}
}

func TestSnapshotNameSuffixIs128BitDigest(t *testing.T) {
	a, b := snapshotNameSuffix("snapshot-a"), snapshotNameSuffix("snapshot-b")
	if a == b || a != snapshotNameSuffix("snapshot-a") || !strings.HasPrefix(a, qumuloSnapshotPrefix) || !isLowerHex(strings.TrimPrefix(a, qumuloSnapshotPrefix), 32) {
		t.Fatalf("suffixes %q %q", a, b)
	}
}

// TestVolumeHandleSizeIsDocumented records that volume handles are still
// signed JSON. They exceed the CSI 128-byte general limit; no Kubernetes
// rejection has been observed, and compact volume handles need node-side
// support and a migration (council item 17, left open).
func TestVolumeHandleSizeIsDocumented(t *testing.T) {
	h := volumeHandle{
		Protocol: protocolNFS, Endpoint: "qumulo.example.com", RESTPort: "8000", Server: "qumulo-data.example.com",
		FSPath: "/k8s-volumes/nfs/pvc-0b1f6a6e-5c7e-4d0e-9b5f-0f6f4f0a9c11-0123456789abcdef0123456789abcdef", DirectoryID: "1000003",
		ResourceID: "17", ResourceName: "/k8s/pvc-0b1f6a6e-5c7e-4d0e-9b5f-0f6f4f0a9c11-0123456789abcdef0123456789abcdef",
		SpecFingerprint: testSpecFingerprint, QuotaEnabled: true, DeleteData: true, NFSVersion: "4.1", BoundDirectory: true,
	}
	id, err := h.encode(testHandleKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("typical volume ID: %d bytes (CSI general limit %d)", len(id), maxCSIIdentifierBytes)
	if len(id) <= maxCSIIdentifierBytes || len(id) > 1024 {
		t.Fatalf("volume ID size %d changed; update the compact-ID follow-up", len(id))
	}
}

// encodeLegacyUnchecked signs a qs1 payload without validating it, to prove
// the decoder validates after verifying the signature.
func (h snapshotHandle) encodeLegacyUnchecked(key []byte) (string, error) {
	raw, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return snapshotHandlePrefix + payload + "." + signPrefixedHandle(snapshotHandlePrefix, payload, key), nil
}
