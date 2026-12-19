package driver

import (
	"strings"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func TestOwnershipMarkerRoundTrip(t *testing.T) {
	spec := newBucketSpec("bc-a", "/k8s-buckets/bc-a/", config.Class{Versioning: "Enabled", QuotaLimit: 10, DeleteRootDir: true})
	m := newOwnershipMarker(spec, "12345")
	got, ok := parseOwnershipMarker(m.String())
	if !ok || got != m {
		t.Fatalf("round trip: %+v ok=%v want %+v", got, ok, m)
	}
	if m.Intent != intentDeleteEmpty || !strings.HasPrefix(m.String(), "qumulo-cosi-v1:bc-a:") {
		t.Fatalf("unexpected marker %q", m.String())
	}
	for _, bad := range []string{
		"", "operator-policy", "qumulo-cosi-v1:bc-a", "qumulo-cosi-v2:bc-a:" + m.SpecHash + ":retain:1",
		"qumulo-cosi-v1:bc-a:" + m.SpecHash + ":wipe:1",
		"qumulo-cosi-v1:bc-a:nothex-nothex-nothex-nothex-xx:retain:1",
		"qumulo-cosi-v1::" + m.SpecHash + ":retain:1",
		"qumulo-cosi-v1:bc-a:" + m.SpecHash + ":retain:",
	} {
		if _, ok := parseOwnershipMarker(bad); ok {
			t.Fatalf("accepted malformed marker %q", bad)
		}
	}
}

func TestBucketSpecFingerprintNormalizesAndDistinguishes(t *testing.T) {
	base := config.Class{DeleteRootDir: true}
	a := newBucketSpec("b", "/x/b", base).Fingerprint()
	if b := newBucketSpec("b", "/x/b/", config.Class{DeleteRootDir: true, Versioning: "Unversioned"}).Fingerprint(); a != b {
		t.Fatal("equivalent specs must share a fingerprint")
	}
	variants := []config.Class{
		{DeleteRootDir: true, QuotaLimit: 1},
		{DeleteRootDir: true, Versioning: "Enabled"},
		{DeleteRootDir: true, ObjectLockEnabled: true},
		{DeleteRootDir: false},
		{DeleteRootDir: true, PurgeOnDelete: true},
	}
	for _, v := range variants {
		if newBucketSpec("b", "/x/b", v).Fingerprint() == a {
			t.Fatalf("spec %+v collides with base", v)
		}
	}
	if newBucketSpec("c", "/x/b", base).Fingerprint() == a || newBucketSpec("b", "/y/b", base).Fingerprint() == a {
		t.Fatal("name/path must be part of the fingerprint")
	}
}

func TestDeleteIntentOrdering(t *testing.T) {
	cases := []struct{ a, b, want deleteIntent }{
		{intentPurge, intentRetain, intentRetain},
		{intentPurge, intentDeleteEmpty, intentDeleteEmpty},
		{intentDeleteEmpty, intentRetain, intentRetain},
		{intentPurge, intentPurge, intentPurge},
	}
	for _, c := range cases {
		if got := leastDestructive(c.a, c.b); got != c.want {
			t.Fatalf("leastDestructive(%s,%s)=%s", c.a, c.b, got)
		}
		if got := leastDestructive(c.b, c.a); got != c.want {
			t.Fatalf("leastDestructive(%s,%s)=%s", c.b, c.a, got)
		}
	}
	if intentFromClass(config.Class{PurgeOnDelete: true, DeleteRootDir: false}) != intentPurge {
		t.Fatal("purge wins over deleteRootDir")
	}
	c := applyIntent(config.Class{PurgeOnDelete: true, DeleteRootDir: true}, intentRetain)
	if c.PurgeOnDelete || c.DeleteRootDir {
		t.Fatalf("applyIntent retain: %+v", c)
	}
}

func TestPendingCreates(t *testing.T) {
	p := newPendingCreates()
	k := pendingKey("host:8000", "b")
	if p.matches(k, "f") {
		t.Fatal("empty registry matched")
	}
	p.record(k, "f")
	if !p.matches(k, "f") || p.matches(k, "g") || p.matches(pendingKey("other:8000", "b"), "f") {
		t.Fatal("pending match is not exact")
	}
	p.clear(k)
	if _, ok := p.has(k); ok {
		t.Fatal("clear did not remove the entry")
	}
}

func TestPartitionReplayKeys(t *testing.T) {
	one := []qumulo.AccessKey{{AccessKeyID: "A"}}
	keep, retire := partitionReplayKeys(one)
	if len(keep) != 1 || len(retire) != 0 {
		t.Fatalf("below the limit nothing is retired: keep=%v retire=%v", keep, retire)
	}
	listed := []qumulo.AccessKey{{AccessKeyID: "A"}, {AccessKeyID: "B"}}
	keep, retire = partitionReplayKeys(listed)
	if keep[0].AccessKeyID != "A" || len(retire) != 1 || retire[0].AccessKeyID != "B" {
		t.Fatalf("listing order: keep=%v retire=%v", keep, retire)
	}
	timed := []qumulo.AccessKey{
		{AccessKeyID: "new", CreationTime: "2026-05-02T00:00:00Z"},
		{AccessKeyID: "old", CreationTime: "2026-05-01T00:00:00.5Z"},
	}
	keep, retire = partitionReplayKeys(timed)
	if keep[0].AccessKeyID != "old" || retire[0].AccessKeyID != "new" {
		t.Fatalf("creation_time order: keep=%v retire=%v", keep, retire)
	}
	mixed := []qumulo.AccessKey{
		{AccessKeyID: "first", CreationTime: "garbage"},
		{AccessKeyID: "second", CreationTime: "2020-01-01T00:00:00Z"},
	}
	keep, _ = partitionReplayKeys(mixed)
	if keep[0].AccessKeyID != "first" {
		t.Fatalf("unparseable times must fall back to listing order: %v", keep)
	}
}

func TestCreateIntentPathIsBoundToNameSpecAndBasePath(t *testing.T) {
	spec := newBucketSpec("bc-a", "/k8s-buckets/bc-a", config.Class{QuotaLimit: 1})
	got := createIntentPath(spec)
	want := "/k8s-buckets/" + createIntentDirName + "/bc-a." + spec.Fingerprint()
	if got != want {
		t.Fatalf("createIntentPath = %q, want %q", got, want)
	}
	if other := createIntentPath(newBucketSpec("bc-a", "/k8s-buckets/bc-a", config.Class{QuotaLimit: 2})); other == got {
		t.Fatal("a different spec must not share the durable intent")
	}
	if root := createIntentPath(newBucketSpec("bc-a", "/bc-a", config.Class{})); root != "/"+createIntentDirName+"/bc-a."+newBucketSpec("bc-a", "/bc-a", config.Class{}).Fingerprint() {
		t.Fatalf("base path / intent = %q", root)
	}
	// Bucket names cannot begin with '.', so the intent directory can never
	// be a bucket root.
	if !strings.HasPrefix(createIntentDirName, ".") {
		t.Fatal("intent directory must not be a valid bucket name")
	}
}
