package csidriver

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func drTestKey(seed string) []byte {
	key := []byte(strings.Repeat(seed, 32))
	if len(key) > 32 {
		key = key[:32]
	}
	return key
}

func drFixtureIdentity() DRVolumeIdentity {
	return DRVolumeIdentity{
		Version:            "qv2",
		Protocol:           "nfs",
		RelativePath:       "k8s-volumes/nfs/pvc-123",
		ResourceName:       "pvc-123",
		ClusterHint:        "cluster-a",
		SameArrayClusterID: "cluster-a-id",
		SameArrayFileID:    "12345",
		Mode:               "per-volume",
	}
}

func TestDRVolumeIdentityRoundTrip(t *testing.T) {
	key := drTestKey("k")
	cases := []struct {
		name string
		id   DRVolumeIdentity
	}{
		{name: "nfs per-volume with same-array guard", id: drFixtureIdentity()},
		{
			name: "smb shared-subdir without guard",
			id: DRVolumeIdentity{
				Version:      "qv2",
				Protocol:     "smb",
				RelativePath: "shared/team-a",
				ResourceName: "team-share",
				Mode:         "shared-subdir",
			},
		},
		{
			name: "nfs export path resource name",
			id: DRVolumeIdentity{
				Version:            "qv2",
				Protocol:           "nfs",
				RelativePath:       "k8s-volumes/nfs/pvc-9",
				ResourceName:       "/k8s/pvc-9",
				ClusterHint:        "primary",
				SameArrayClusterID: "11111111-2222-3333-4444-555555555555",
				SameArrayFileID:    "987654321",
				Mode:               "per-volume",
			},
		},
		{
			name: "path-only identity for a single-segment directory",
			id: DRVolumeIdentity{
				Version:      "qv2",
				Protocol:     "nfs",
				RelativePath: "vol-1",
				ResourceName: "vol-1",
				Mode:         "per-volume",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := EncodeDRVolumeIdentity(tc.id, key)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(encoded, "qv2:") {
				t.Fatalf("encoded identity lacks qv2 prefix: %q", encoded)
			}
			if len(encoded) >= 256 {
				t.Fatalf("encoded identity is %d bytes, want compact <256: %s", len(encoded), encoded)
			}
			decoded, err := DecodeDRVolumeIdentity(encoded, [][]byte{key})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(decoded, tc.id) {
				t.Fatalf("round-trip mismatch:\n got %+v\nwant %+v", decoded, tc.id)
			}
		})
	}
}

func TestDRVolumeIdentityDefaultsEmptyVersionAndMode(t *testing.T) {
	key := drTestKey("k")
	id := drFixtureIdentity()
	id.Version = ""
	id.Mode = ""
	encoded, err := EncodeDRVolumeIdentity(id, key)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeDRVolumeIdentity(encoded, [][]byte{key})
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Version != "qv2" || decoded.Mode != "per-volume" {
		t.Fatalf("defaults not applied on decode: %+v", decoded)
	}
	if !reflect.DeepEqual(decoded, drFixtureIdentity()) {
		t.Fatalf("decoded identity = %+v, want the canonical fixture", decoded)
	}
}

func TestDRVolumeIdentityLongFixtureStaysCompact(t *testing.T) {
	key := drTestKey("k")
	id := DRVolumeIdentity{
		Version:            "qv2",
		Protocol:           "nfs",
		RelativePath:       "k8s-volumes/nfs/pvc-12345678-1234-1234-1234-123456789abc",
		ResourceName:       "pvc-12345678-1234-1234-1234-123456789abc",
		ClusterHint:        "qumulo-dr.example.com",
		SameArrayClusterID: "11111111-2222-3333-4444-555555555555",
		SameArrayFileID:    "1234567890123456789",
		Mode:               "per-volume",
	}
	encoded, err := EncodeDRVolumeIdentity(id, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) >= 256 {
		t.Fatalf("long fixture encoded to %d bytes, want <256: %s", len(encoded), encoded)
	}
	decoded, err := DecodeDRVolumeIdentity(encoded, [][]byte{key})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, id) {
		t.Fatalf("long round-trip mismatch:\n got %+v\nwant %+v", decoded, id)
	}
}

func TestDRVolumeIdentityKeyRotation(t *testing.T) {
	oldKey := drTestKey("o")
	newKey := drTestKey("n")
	id := drFixtureIdentity()

	oldEncoded, err := EncodeDRVolumeIdentity(id, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	// The retired key stays in the ring: old tokens still verify.
	decoded, err := DecodeDRVolumeIdentity(oldEncoded, [][]byte{newKey, oldKey})
	if err != nil {
		t.Fatalf("decode with rotation ring failed: %v", err)
	}
	if !reflect.DeepEqual(decoded, id) {
		t.Fatalf("rotation decode mismatch: %+v", decoded)
	}
	// Without the retired key the old token must not verify.
	if _, err := DecodeDRVolumeIdentity(oldEncoded, [][]byte{newKey}); err == nil {
		t.Fatal("token signed by retired key verified under the new key alone")
	}
	// New tokens verify under a ring that leads with the new key.
	newEncoded, err := EncodeDRVolumeIdentity(id, newKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeDRVolumeIdentity(newEncoded, [][]byte{newKey, oldKey}); err != nil {
		t.Fatalf("decode of new-key token with ring failed: %v", err)
	}
	if _, err := DecodeDRVolumeIdentity(newEncoded, [][]byte{oldKey}); err == nil {
		t.Fatal("token signed by new key verified under the old key alone")
	}
}

func TestDRVolumeIdentityTamperRejection(t *testing.T) {
	key := drTestKey("k")
	encoded, err := EncodeDRVolumeIdentity(drFixtureIdentity(), key)
	if err != nil {
		t.Fatal(err)
	}
	flip := func(s string, i int) string {
		b := []byte(s)
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		return string(b)
	}
	parts := strings.Split(strings.TrimPrefix(encoded, "qv2:"), ".")
	if len(parts) != 2 {
		t.Fatalf("unexpected encoding shape: %q", encoded)
	}
	cases := []struct {
		name string
		raw  string
		keys [][]byte
	}{
		{name: "flipped payload character", raw: "qv2:" + flip(parts[0], 4) + "." + parts[1], keys: [][]byte{key}},
		{name: "flipped MAC character", raw: "qv2:" + parts[0] + "." + flip(parts[1], 3), keys: [][]byte{key}},
		{name: "truncated token", raw: encoded[:len(encoded)-3], keys: [][]byte{key}},
		{name: "wrong prefix", raw: "qv1:" + parts[0] + "." + parts[1], keys: [][]byte{key}},
		{name: "missing MAC separator", raw: "qv2:" + parts[0] + parts[1], keys: [][]byte{key}},
		{name: "wrong key", raw: encoded, keys: [][]byte{drTestKey("x")}},
		{name: "no keys", raw: encoded, keys: nil},
		{name: "only a short key", raw: encoded, keys: [][]byte{[]byte("short")}},
		{name: "empty raw", raw: "", keys: [][]byte{key}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeDRVolumeIdentity(tc.raw, tc.keys); err == nil {
				t.Fatalf("DecodeDRVolumeIdentity(%q) succeeded, want rejection", tc.raw)
			}
		})
	}

	// A short signing key must not encode at all.
	if _, err := EncodeDRVolumeIdentity(drFixtureIdentity(), []byte("short")); err == nil {
		t.Fatal("encode with a short key succeeded")
	}
}

func TestDRVolumeIdentityPathTraversalRejection(t *testing.T) {
	key := drTestKey("k")
	badPaths := []string{
		"../etc/passwd",
		"a/../../b",
		"a/../b",
		"..",
		".",
		"/abs/path",
		"a//b",
		"a/./b",
		"./a",
		"a/",
		"",
		`a\..\b`,
		"a/b\nc",
	}
	for _, p := range badPaths {
		id := drFixtureIdentity()
		id.RelativePath = p
		if err := id.Validate(); err == nil {
			t.Fatalf("Validate accepted relative path %q", p)
		}
		if _, err := EncodeDRVolumeIdentity(id, key); err == nil {
			t.Fatalf("EncodeDRVolumeIdentity accepted relative path %q", p)
		}
		if err := VerifyDirectoryIdentity(id, "cluster-a-id", "12345"); err == nil {
			t.Fatalf("VerifyDirectoryIdentity accepted relative path %q", p)
		}
	}

	// Even a correctly MACed payload carrying a traversal path must be
	// rejected on decode: validation is not skipped after the MAC check.
	wire := drIdentityWire{Proto: "n", Path: "../evil", Name: "evil", Mode: "p"}
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	crafted := "qv2:" + payload + "." + base64.RawURLEncoding.EncodeToString(signDRIdentity(payload, key))
	if _, err := DecodeDRVolumeIdentity(crafted, [][]byte{key}); err == nil {
		t.Fatal("decode accepted a MAC-valid traversal path")
	}
}

func TestDRVolumeIdentityInvalidFieldRejection(t *testing.T) {
	key := drTestKey("k")
	cases := []struct {
		name   string
		mutate func(*DRVolumeIdentity)
	}{
		{name: "unknown protocol", mutate: func(id *DRVolumeIdentity) { id.Protocol = "ftp" }},
		{name: "missing protocol", mutate: func(id *DRVolumeIdentity) { id.Protocol = "" }},
		{name: "unknown version", mutate: func(id *DRVolumeIdentity) { id.Version = "qv1" }},
		{name: "unknown mode", mutate: func(id *DRVolumeIdentity) { id.Mode = "bogus" }},
		{name: "missing resource name", mutate: func(id *DRVolumeIdentity) { id.ResourceName = "" }},
		{name: "smb resource with slash", mutate: func(id *DRVolumeIdentity) { id.Protocol = "smb"; id.ResourceName = "a/b" }},
		{name: "nfs resource traversal", mutate: func(id *DRVolumeIdentity) { id.ResourceName = "/k8s/../evil" }},
		{name: "file ID without cluster ID", mutate: func(id *DRVolumeIdentity) { id.SameArrayClusterID = "" }},
		{name: "file ID with slash", mutate: func(id *DRVolumeIdentity) { id.SameArrayFileID = "bad/id" }},
		{name: "cluster ID with space", mutate: func(id *DRVolumeIdentity) { id.SameArrayClusterID = "bad cluster" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := drFixtureIdentity()
			tc.mutate(&id)
			if _, err := EncodeDRVolumeIdentity(id, key); err == nil {
				t.Fatalf("Encode accepted invalid identity %+v", id)
			}
		})
	}
}

func TestVerifyDirectoryIdentitySameArrayGuard(t *testing.T) {
	id := drFixtureIdentity()

	if err := VerifyDirectoryIdentity(id, "cluster-a-id", "12345"); err != nil {
		t.Fatalf("same-array match rejected: %v", err)
	}
	match, err := VerifyDirectoryIdentityDetailed(id, "cluster-a-id", "12345")
	if err != nil {
		t.Fatal(err)
	}
	if !match.Matched || !match.SameArray || match.IsFailover || match.PathBound || !match.FileIDVerified {
		t.Fatalf("unexpected same-array match: %s", match.String())
	}

	for _, tc := range []struct {
		name        string
		currentFile string
	}{
		{name: "wrong file ID", currentFile: "99999"},
		{name: "missing file ID", currentFile: ""},
		{name: "file ID of another directory at a similar path", currentFile: "12346"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyDirectoryIdentity(id, "cluster-a-id", tc.currentFile); err == nil {
				t.Fatal("same-array guard accepted a mismatched file ID")
			} else if !errors.Is(err, ErrDRIdentityMismatch) {
				t.Fatalf("error = %v, want ErrDRIdentityMismatch", err)
			}
			match, err := VerifyDirectoryIdentityDetailed(id, "cluster-a-id", tc.currentFile)
			if err == nil || match.Matched || !match.SameArray || match.FileIDVerified {
				t.Fatalf("detailed mismatch = %s err=%v", match.String(), err)
			}
		})
	}
}

func TestVerifyDirectoryIdentityCrossClusterFailover(t *testing.T) {
	id := drFixtureIdentity() // origin cluster-a-id, file 12345

	// On the replica cluster the directory at the same relative path has a
	// different cluster-local file ID; the path binding must accept it and
	// say so structurally instead of failing the strict guard.
	for _, currentFile := range []string{"77777", "a-completely-different-id", ""} {
		match, err := VerifyDirectoryIdentityDetailed(id, "cluster-b-id", currentFile)
		if err != nil {
			t.Fatalf("failover with current file %q rejected: %v", currentFile, err)
		}
		if !match.Matched || match.SameArray || !match.IsFailover || !match.PathBound || match.FileIDVerified {
			t.Fatalf("unexpected failover match for file %q: %s", currentFile, match.String())
		}
		if match.CurrentClusterID != "cluster-b-id" || match.SameArrayClusterID != "cluster-a-id" {
			t.Fatalf("failover match lost cluster context: %s", match.String())
		}
		if err := VerifyDirectoryIdentity(id, "cluster-b-id", currentFile); err != nil {
			t.Fatalf("simple VerifyDirectoryIdentity rejected failover: %v", err)
		}
	}

	// The method form agrees with the package-level detailed form.
	match, err := id.Verify("cluster-b-id", "77777")
	if err != nil || !match.IsFailover {
		t.Fatalf("method Verify = %s err=%v", match.String(), err)
	}
}

func TestVerifyDirectoryIdentityPathOnlyAndUnguarded(t *testing.T) {
	t.Run("path-only identity matches on any cluster", func(t *testing.T) {
		id := DRVolumeIdentity{
			Version: "qv2", Protocol: "nfs",
			RelativePath: "k8s-volumes/nfs/pvc-1", ResourceName: "pvc-1",
			Mode: "per-volume",
		}
		match, err := VerifyDirectoryIdentityDetailed(id, "any-cluster", "555")
		if err != nil {
			t.Fatal(err)
		}
		if !match.Matched || !match.PathBound || match.SameArray || match.IsFailover {
			t.Fatalf("unexpected path-only match: %s", match.String())
		}
	})

	t.Run("same-array identity without a file guard is path-bound", func(t *testing.T) {
		id := drFixtureIdentity()
		id.SameArrayFileID = ""
		match, err := VerifyDirectoryIdentityDetailed(id, "cluster-a-id", "whatever")
		if err != nil {
			t.Fatal(err)
		}
		if !match.Matched || !match.SameArray || !match.PathBound || match.FileIDVerified {
			t.Fatalf("unexpected unguarded same-array match: %s", match.String())
		}
		// ...and the same identity still fails over by path.
		match, err = VerifyDirectoryIdentityDetailed(id, "cluster-b-id", "whatever")
		if err != nil || !match.IsFailover {
			t.Fatalf("unguarded failover = %s err=%v", match.String(), err)
		}
	})
}

func TestVerifyDirectoryIdentityRejectsInvalidIdentity(t *testing.T) {
	id := drFixtureIdentity()
	id.RelativePath = "../escape"
	match, err := VerifyDirectoryIdentityDetailed(id, "cluster-a-id", "12345")
	if err == nil || match.Matched || !errors.Is(err, ErrDRIdentityMismatch) {
		t.Fatalf("traversal identity verify = %s err=%v", match.String(), err)
	}

	id = drFixtureIdentity()
	id.SameArrayClusterID = "" // file-ID guard without its cluster
	if _, err := VerifyDirectoryIdentityDetailed(id, "anything", "12345"); err == nil {
		t.Fatal("guard-without-cluster identity verified")
	}
}
