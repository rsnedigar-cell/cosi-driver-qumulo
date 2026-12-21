package csidriver

import (
	"bytes"
	"strings"
	"testing"
)

func overlapTestHandle(cfg Config) volumeHandle {
	return volumeHandle{
		Protocol: protocolNFS, Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, Server: cfg.DataServer,
		FSPath: "/volumes/a", DirectoryID: "dir-a", ResourceID: "export-a", ResourceName: "/exports/a",
		SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1", BoundDirectory: true,
	}
}

func TestNodeHandleVerificationSupportsOverlappingPublicKeys(t *testing.T) {
	cfg := Config{Mode: "node", Endpoint: "qumulo.example.com", DataServer: "qumulo.example.com", RESTPort: DefaultRESTPort}
	oldKey := bytes.Repeat([]byte{0x41}, 32)
	nextKey := bytes.Repeat([]byte{0x42}, 32)
	unknownKey := bytes.Repeat([]byte{0x43}, 32)
	cfg.HandleVerifyPubKeys = [][]byte{deriveHandleVerifyPublicKey(oldKey), deriveHandleVerifyPublicKey(nextKey)}
	h := overlapTestHandle(cfg)
	for _, tc := range []struct {
		name string
		key  []byte
		id   string
	}{
		{"current", oldKey, "old"},
		{"next", nextKey, "next"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := h.encode(tc.key, tc.id)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeVolumeHandle(encoded, cfg); err != nil {
				t.Fatalf("overlapping public key was rejected: %v", err)
			}
		})
	}
	encoded, err := h.encode(unknownKey, "unknown")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeVolumeHandle(encoded, cfg); err == nil {
		t.Fatal("unknown public key verified a node handle")
	}
}

func TestDRHandleVerificationSupportsPublicKeyOverlapAndOuterHMAC(t *testing.T) {
	oldKey := bytes.Repeat([]byte{0x61}, 32)
	nextKey := bytes.Repeat([]byte{0x62}, 32)
	unknownKey := bytes.Repeat([]byte{0x63}, 32)
	publicKeys := [][]byte{deriveHandleVerifyPublicKey(oldKey), deriveHandleVerifyPublicKey(nextKey)}
	for _, tc := range []struct {
		name string
		key  []byte
	}{
		{"current", oldKey}, {"next", nextKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := EncodeDRVolumeIdentityWithEd25519(drFixtureIdentity(), tc.key)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeDRVolumeIdentityWithKeyRing(encoded, nil, publicKeys); err != nil {
				t.Fatalf("public-key-only qv2 verification failed: %v", err)
			}
			if _, err := DecodeDRVolumeIdentityWithKeyRing(encoded, nil, [][]byte{deriveHandleVerifyPublicKey(unknownKey)}); err == nil {
				t.Fatal("unknown qv2 public key verified")
			}
			parts := strings.Split(encoded, ".")
			if len(parts) != 3 {
				t.Fatalf("qv2 parts=%d, want 3", len(parts))
			}
			mac := []byte(parts[1])
			if mac[0] == 'A' {
				mac[0] = 'B'
			} else {
				mac[0] = 'A'
			}
			parts[1] = string(mac)
			if _, err := DecodeDRVolumeIdentityWithKeyRing(strings.Join(parts, "."), [][]byte{tc.key}, publicKeys); err == nil {
				t.Fatal("Ed25519 signature masked an invalid qv2 outer HMAC")
			}
		})
	}
}

func TestExplicitPublicKeyNeverMasksOuterHMACFailure(t *testing.T) {
	key := bytes.Repeat([]byte{0x51}, 32)
	cfg := Config{
		Mode: "node", Endpoint: "qumulo.example.com", DataServer: "qumulo.example.com", RESTPort: DefaultRESTPort,
		HandleKey: key, HandleVerifyPubKey: deriveHandleVerifyPublicKey(key), HandleVerifyPubKeyExplicit: true,
	}
	encoded, err := overlapTestHandle(cfg).encode(key, "current")
	if err != nil {
		t.Fatal(err)
	}
	index := strings.LastIndex(encoded, ".")
	if index < 0 || index+1 >= len(encoded) {
		t.Fatal("malformed test handle")
	}
	replacement := byte('A')
	if encoded[index+1] == replacement {
		replacement = 'B'
	}
	tampered := encoded[:index+1] + string(replacement) + encoded[index+2:]
	if _, err := decodeVolumeHandle(tampered, cfg); err == nil {
		t.Fatal("valid inner Ed25519 signature masked a corrupted outer HMAC")
	}
}
