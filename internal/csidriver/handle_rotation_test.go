package csidriver

import (
	"strings"
	"testing"
)

func TestVolumeHandleKeyRotationAndTampering(t *testing.T) {
	old := []byte(strings.Repeat("o", 32))
	current := []byte(strings.Repeat("n", 32))
	h := volumeHandle{Protocol: protocolNFS, Endpoint: "q.example", RESTPort: "8000", Server: "q.example", FSPath: "/vol/a", DirectoryID: "d", ResourceID: "r", ResourceName: "/exports/a", SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1"}
	legacy, err := h.encode(old)
	if err != nil {
		t.Fatal(err)
	}
	rotated := Config{HandleKey: current, HandleVerificationKeys: [][]byte{old}, Endpoint: "q.example", RESTPort: "8000", DataServer: "q.example"}
	if got, err := decodeVolumeHandle(legacy, rotated); err != nil || got.DirectoryID != h.DirectoryID {
		t.Fatalf("old handle after rotation: %v", err)
	}
	newID, err := h.encode(current)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeVolumeHandle(newID, rotated); err != nil {
		t.Fatal(err)
	}
	rotated.HandleVerificationKeys = nil
	if _, err := decodeVolumeHandle(legacy, rotated); err == nil {
		t.Fatal("retired key accepted")
	}
	if _, err := decodeVolumeHandle(newID+"x", rotated); err == nil {
		t.Fatal("tampered handle accepted")
	}
}
