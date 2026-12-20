package driver

import (
	"context"
	"errors"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
	fakequmulo "github.com/rsnedigar-cell/cosi-driver-qumulo/test/fake_qumulo"
)

// migrationTestClass is the class shape the seeded v0.2.0 buckets were
// "created" with, so the expected spec fingerprint is deterministic.
func migrationTestClass() config.Class {
	return config.Class{Versioning: "Enabled", DeleteRootDir: true, QuotaLimit: 1024}
}

func migrationTestConnection(t *testing.T, fq *fakequmulo.Server) *qumulo.Connection {
	t.Helper()
	conn, err := qumulo.NewConnection(qumulo.DialConfig{
		Endpoint:              fq.URL,
		Credentials:           qumulo.Credentials{Token: fq.Token},
		TLS:                   qumulo.TLSConfig{InsecureSkipVerify: true},
		PolicyIfMatchVerified: true, // the fake enforces stale If-Match conflicts
	})
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// seedLegacyBucket registers a bucket the way v0.2.0 left it: bucket and
// root directory exist, the policy is present, and no ownership marker Id
// has been stamped.
func seedLegacyBucket(t *testing.T, name, root string) (*qumulo.Connection, *fakequmulo.Server) {
	t.Helper()
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	conn := migrationTestConnection(t, fq)
	createFSPath := true
	if _, err := conn.CreateBucket(context.Background(), qumulo.CreateBucketRequest{
		Name: name, Path: root, CreateFSPath: &createFSPath,
	}); err != nil {
		t.Fatal(err)
	}
	if id := fq.Buckets[name].Policy.ID(); id != "" {
		t.Fatalf("seeded legacy bucket unexpectedly stamped: %q", id)
	}
	return conn, fq
}

func migrationOptions(name, root string) LegacyBucketMigrationOptions {
	return LegacyBucketMigrationOptions{BucketName: name, RootPath: root, Class: migrationTestClass()}
}

func TestMigrateLegacyBucketOwnership_DryRunDoesNotStamp(t *testing.T) {
	const name, root = "legacy-photos", "/k8s-buckets/legacy-photos"
	conn, fq := seedLegacyBucket(t, name, root)

	opts := migrationOptions(name, root)
	opts.DryRun = true
	res, err := MigrateLegacyBucketOwnership(context.Background(), conn, opts)
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || !res.DryRun || res.Stamped || res.AlreadyMarked {
		t.Fatalf("dry-run result = %+v, want DryRun only", res)
	}
	if res.BucketName != name || res.RootPath != root || res.RootFileID == "" {
		t.Fatalf("dry-run result identity = %+v", res)
	}
	m, ok := parseOwnershipMarker(res.Marker)
	if !ok {
		t.Fatalf("dry-run marker %q does not parse", res.Marker)
	}
	spec := newBucketSpec(name, root, migrationTestClass())
	if m.BucketName != name || m.RootFileID != res.RootFileID || m.SpecHash != spec.Fingerprint() || m.Intent != intentDeleteEmpty {
		t.Fatalf("dry-run marker = %+v, want bucket %s root %s hash %s intent delete-empty", m, name, res.RootFileID, spec.Fingerprint())
	}
	if got := fq.Buckets[name].Policy.ID(); got != "" {
		t.Fatalf("dry-run stamped policy Id %q, want unstamped", got)
	}
}

func TestMigrateLegacyBucketOwnership_FreshStampPreservesPolicy(t *testing.T) {
	const name, root = "legacy-photos", "/k8s-buckets/legacy-photos"
	conn, fq := seedLegacyBucket(t, name, root)
	// A pre-existing (operator or v0.2.0 grant) statement must survive the
	// stamp untouched: migration writes only the policy Id.
	fq.Buckets[name].Policy.Statement = []qumulo.PolicyStatement{
		{Sid: "operator-statement", Effect: "Allow", Action: []string{"s3:GetObject"}},
	}

	res, err := MigrateLegacyBucketOwnership(context.Background(), conn, migrationOptions(name, root))
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || !res.Stamped || res.AlreadyMarked || res.DryRun {
		t.Fatalf("fresh stamp result = %+v, want Stamped only", res)
	}
	if res.Marker == "" || fq.Buckets[name].Policy.ID() != res.Marker {
		t.Fatalf("policy Id = %q, want stamped marker %q", fq.Buckets[name].Policy.ID(), res.Marker)
	}
	m, ok := parseOwnershipMarker(fq.Buckets[name].Policy.ID())
	if !ok || m.BucketName != name || m.RootFileID != res.RootFileID {
		t.Fatalf("stamped marker parse = %+v ok=%v", m, ok)
	}
	if m.SpecHash != newBucketSpec(name, root, migrationTestClass()).Fingerprint() {
		t.Fatalf("stamped marker hash = %q, want class fingerprint", m.SpecHash)
	}
	pol := fq.Buckets[name].Policy
	if len(pol.Statement) != 1 || pol.Statement[0].Sid != "operator-statement" {
		t.Fatalf("migration clobbered policy statements: %+v", pol.Statement)
	}
	if pol.Version != qumulo.EmptyPolicy().Version {
		t.Fatalf("migration changed policy version to %q", pol.Version)
	}
}

func TestMigrateLegacyBucketOwnership_AlreadyStampedIsIdempotent(t *testing.T) {
	const name, root = "legacy-photos", "/k8s-buckets/legacy-photos"
	conn, fq := seedLegacyBucket(t, name, root)
	ctx := context.Background()

	first, err := MigrateLegacyBucketOwnership(ctx, conn, migrationOptions(name, root))
	if err != nil {
		t.Fatal(err)
	}
	if !first.Stamped {
		t.Fatalf("first migration = %+v, want Stamped", first)
	}
	etagAfterFirst := fq.Buckets[name].ETag

	second, err := MigrateLegacyBucketOwnership(ctx, conn, migrationOptions(name, root))
	if err != nil {
		t.Fatal(err)
	}
	if second == nil || !second.AlreadyMarked || second.Stamped {
		t.Fatalf("second migration = %+v, want AlreadyMarked only", second)
	}
	if second.Marker != first.Marker {
		t.Fatalf("idempotent re-run changed marker: %q -> %q", first.Marker, second.Marker)
	}
	if got := fq.Buckets[name].Policy.ID(); got != first.Marker {
		t.Fatalf("policy Id after re-run = %q, want %q", got, first.Marker)
	}
	if got := fq.Buckets[name].ETag; got != etagAfterFirst {
		t.Fatalf("idempotent re-run rewrote the policy (ETag %d -> %d)", etagAfterFirst, got)
	}

	// A bucket stamped before this call (e.g. by an earlier operator run)
	// is likewise a no-op, including in dry-run mode.
	dry := migrationOptions(name, root)
	dry.DryRun = true
	third, err := MigrateLegacyBucketOwnership(ctx, conn, dry)
	if err != nil {
		t.Fatal(err)
	}
	if !third.AlreadyMarked || third.Stamped || !third.DryRun {
		t.Fatalf("dry-run on stamped bucket = %+v, want AlreadyMarked+DryRun", third)
	}
}

func TestMigrateLegacyBucketOwnership_RefusesForeignOwner(t *testing.T) {
	const name, root = "legacy-photos", "/k8s-buckets/legacy-photos"
	cases := []struct {
		label string
		seed  func(t *testing.T, conn *qumulo.Connection, fq *fakequmulo.Server) string
	}{
		{
			"operator policy Id",
			func(t *testing.T, _ *qumulo.Connection, fq *fakequmulo.Server) string {
				t.Helper()
				fq.Buckets[name].Policy.SetID("operator-policy-7")
				return "operator-policy-7"
			},
		},
		{
			"driver marker for another root",
			func(t *testing.T, conn *qumulo.Connection, fq *fakequmulo.Server) string {
				t.Helper()
				spec := newBucketSpec(name, root, migrationTestClass())
				marker := newOwnershipMarker(spec, "foreign-root-id").String()
				fq.Buckets[name].Policy.SetID(marker)
				return marker
			},
		},
		{
			"driver marker for another bucket",
			func(t *testing.T, conn *qumulo.Connection, fq *fakequmulo.Server) string {
				t.Helper()
				attrs, err := conn.FileAttributes(context.Background(), root)
				if err != nil {
					t.Fatal(err)
				}
				spec := newBucketSpec("other-bucket", root, migrationTestClass())
				marker := newOwnershipMarker(spec, attrs.ID).String()
				fq.Buckets[name].Policy.SetID(marker)
				return marker
			},
		},
		{
			"driver marker with different parameters",
			func(t *testing.T, conn *qumulo.Connection, fq *fakequmulo.Server) string {
				t.Helper()
				attrs, err := conn.FileAttributes(context.Background(), root)
				if err != nil {
					t.Fatal(err)
				}
				otherClass := migrationTestClass()
				otherClass.PurgeOnDelete = true
				spec := newBucketSpec(name, root, otherClass)
				marker := newOwnershipMarker(spec, attrs.ID).String()
				fq.Buckets[name].Policy.SetID(marker)
				return marker
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			conn, fq := seedLegacyBucket(t, name, root)
			foreign := tc.seed(t, conn, fq)
			for _, dryRun := range []bool{false, true} {
				opts := migrationOptions(name, root)
				opts.DryRun = dryRun
				res, err := MigrateLegacyBucketOwnership(context.Background(), conn, opts)
				if err == nil {
					t.Fatalf("dryRun=%v: migration succeeded with %+v, want refusal", dryRun, res)
				}
				if !errors.Is(err, errOwnershipUnproven) {
					t.Fatalf("dryRun=%v: error %v does not wrap errOwnershipUnproven", dryRun, err)
				}
				if res != nil {
					t.Fatalf("dryRun=%v: refusal returned result %+v", dryRun, res)
				}
			}
			if got := fq.Buckets[name].Policy.ID(); got != foreign {
				t.Fatalf("policy Id changed from %q to %q on refusal", foreign, got)
			}
		})
	}
}

func TestMigrateLegacyBucketOwnership_RefusesMismatchedRoot(t *testing.T) {
	const name, root = "legacy-photos", "/k8s-buckets/legacy-photos"
	cases := []struct {
		label string
		opts  func() LegacyBucketMigrationOptions
	}{
		{
			"expected path differs from registration",
			func() LegacyBucketMigrationOptions {
				return migrationOptions(name, "/k8s-buckets/other-photos")
			},
		},
		{
			"pinned root file id differs",
			func() LegacyBucketMigrationOptions {
				opts := migrationOptions(name, root)
				opts.ExpectedRootFileID = "replaced-root-id"
				return opts
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			conn, fq := seedLegacyBucket(t, name, root)
			res, err := MigrateLegacyBucketOwnership(context.Background(), conn, tc.opts())
			if err == nil {
				t.Fatalf("migration succeeded with %+v, want refusal", res)
			}
			if !errors.Is(err, errOwnershipUnproven) {
				t.Fatalf("error %v does not wrap errOwnershipUnproven", err)
			}
			if got := fq.Buckets[name].Policy.ID(); got != "" {
				t.Fatalf("refusal stamped policy Id %q", got)
			}
		})
	}
}

func TestMigrateLegacyBucketOwnership_RejectsInvalidOptions(t *testing.T) {
	const name, root = "legacy-photos", "/k8s-buckets/legacy-photos"
	conn, fq := seedLegacyBucket(t, name, root)
	ctx := context.Background()

	if _, err := MigrateLegacyBucketOwnership(ctx, nil, migrationOptions(name, root)); err == nil {
		t.Error("nil connection unexpectedly succeeded")
	}
	bad := []LegacyBucketMigrationOptions{
		{BucketName: "", RootPath: root, Class: migrationTestClass()},
		{BucketName: "Bad_Name", RootPath: root, Class: migrationTestClass()},
		{BucketName: "ab", RootPath: root, Class: migrationTestClass()},
		{BucketName: name, RootPath: "", Class: migrationTestClass()},
		{BucketName: name, RootPath: "relative/path", Class: migrationTestClass()},
	}
	for i, opts := range bad {
		if _, err := MigrateLegacyBucketOwnership(ctx, conn, opts); err == nil {
			t.Errorf("case %d (%+v) unexpectedly succeeded", i, opts.BucketName)
		}
	}
	if got := fq.Buckets[name].Policy.ID(); got != "" {
		t.Fatalf("invalid-option calls stamped policy Id %q", got)
	}
}

// The renamed-bucket case: the current algorithm derives a different name
// for the COSI request name than v0.2.0 registered, so stamping the marker
// is not enough — the verified binding is what a create retry consults.
func TestMigrateLegacyBucketWithVerifiedBinding_RenamedBucket(t *testing.T) {
	const name, root, requestName = "legacy-photos", "/k8s-buckets/legacy-photos", "bc-photos.claim"
	conn, fq := seedLegacyBucket(t, name, root)

	derived, err := naming.BucketName("", requestName)
	if err != nil {
		t.Fatal(err)
	}
	if derived == name {
		t.Fatalf("setup: derived name unexpectedly equals legacy name %q", name)
	}

	binding, res, err := MigrateLegacyBucketWithVerifiedBinding(context.Background(), conn, LegacyBucketBindingOptions{
		RequestName: requestName,
		BucketName:  name,
		RootPath:    root,
		Class:       migrationTestClass(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || !res.Stamped || res.RequestName != requestName || res.DerivedBucketName != derived {
		t.Fatalf("result = %+v, want stamped with request/derived recorded", res)
	}
	if binding == nil || binding.RequestName != requestName || binding.BucketName != name || binding.RootPath != root || binding.DerivedBucketName != derived {
		t.Fatalf("binding = %+v", binding)
	}
	if binding.RootFileID == "" || binding.RootFileID != res.RootFileID {
		t.Fatalf("binding root file id = %+v, result %+v", binding, res)
	}
	// The stamped marker must be the one a legacy-name/legacy-path create
	// retry reconciles against.
	m, ok := parseOwnershipMarker(res.Marker)
	if !ok || fq.Buckets[name].Policy.ID() != res.Marker {
		t.Fatalf("marker on bucket = %q, result marker %q parse=%+v ok=%v", fq.Buckets[name].Policy.ID(), res.Marker, m, ok)
	}
	wantSpec := newBucketSpec(name, root, migrationTestClass())
	if m.BucketName != name || m.RootFileID != binding.RootFileID || m.SpecHash != wantSpec.Fingerprint() {
		t.Fatalf("marker = %+v, want bucket %s root %s hash %s", m, name, binding.RootFileID, wantSpec.Fingerprint())
	}

	// The binding installs on a Driver and resolves by request name.
	d := New(config.Driver{}, nil, nil, NewTestMetrics())
	if err := d.SetLegacyBucketBinding(*binding); err != nil {
		t.Fatal(err)
	}
	got, ok := d.LegacyBucketBindingFor(requestName)
	if !ok || got.BucketName != name || got.RootPath != root || got.RootFileID != binding.RootFileID {
		t.Fatalf("installed binding = %+v ok=%v", got, ok)
	}
	if _, ok := d.LegacyBucketBindingFor("bc-other"); ok {
		t.Fatal("unrelated request resolved to a legacy binding")
	}

	// The plain map form resolves by request name too (root derived from
	// class base path at create time).
	d2 := New(config.Driver{}, nil, nil, NewTestMetrics())
	if err := d2.SetLegacyBucketBindings(map[string]string{requestName: name}); err != nil {
		t.Fatal(err)
	}
	gotMap, ok := d2.legacyBucketBinding(requestName)
	if !ok || gotMap.BucketName != name || gotMap.LegacyBucketName() != name {
		t.Fatalf("map binding = %+v ok=%v", gotMap, ok)
	}
	if err := ValidateLegacyBucketBinding(LegacyBucketBinding{RequestName: requestName, BucketName: "Bad_Name"}); err == nil {
		t.Fatal("invalid bucket name passed binding validation")
	}
	if err := ValidateLegacyBucketBinding(LegacyBucketBinding{RequestName: requestName, BucketName: name, RootPath: "relative/path"}); err == nil {
		t.Fatal("relative root path passed binding validation")
	}
}

func TestMigrateLegacyBucketWithVerifiedBinding_DryRunDoesNotStamp(t *testing.T) {
	const name, root, requestName = "legacy-photos", "/k8s-buckets/legacy-photos", "bc-photos.claim"
	conn, fq := seedLegacyBucket(t, name, root)

	binding, res, err := MigrateLegacyBucketWithVerifiedBinding(context.Background(), conn, LegacyBucketBindingOptions{
		RequestName: requestName,
		BucketName:  name,
		RootPath:    root,
		Class:       migrationTestClass(),
		DryRun:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || !res.DryRun || res.Stamped || res.AlreadyMarked {
		t.Fatalf("dry-run result = %+v", res)
	}
	if binding == nil || binding.BucketName != name || binding.RootPath != root {
		t.Fatalf("dry-run binding = %+v", binding)
	}
	if got := fq.Buckets[name].Policy.ID(); got != "" {
		t.Fatalf("dry-run helper stamped policy Id %q", got)
	}
}

func TestMigrateLegacyBucketWithVerifiedBinding_RefusalsInstallNothing(t *testing.T) {
	const name, root, requestName = "legacy-photos", "/k8s-buckets/legacy-photos", "bc-photos.claim"
	conn, fq := seedLegacyBucket(t, name, root)
	ctx := context.Background()

	// Wrong expected root: ownership unproven, no binding, no stamp.
	binding, res, err := MigrateLegacyBucketWithVerifiedBinding(ctx, conn, LegacyBucketBindingOptions{
		RequestName: requestName,
		BucketName:  name,
		RootPath:    "/k8s-buckets/other-photos",
		Class:       migrationTestClass(),
	})
	if err == nil || !errors.Is(err, errOwnershipUnproven) {
		t.Fatalf("mismatched root: binding=%+v res=%+v err=%v, want ownership refusal", binding, res, err)
	}
	if binding != nil || res != nil {
		t.Fatalf("refusal returned binding=%+v res=%+v", binding, res)
	}

	// Missing / underivable request names are rejected before any stamp.
	for _, req := range []string{"", "  ", "ab"} {
		if _, _, err := MigrateLegacyBucketWithVerifiedBinding(ctx, conn, LegacyBucketBindingOptions{
			RequestName: req,
			BucketName:  name,
			RootPath:    root,
			Class:       migrationTestClass(),
		}); err == nil {
			t.Fatalf("request %q unexpectedly produced a binding", req)
		}
	}
	if got := fq.Buckets[name].Policy.ID(); got != "" {
		t.Fatalf("refusals stamped policy Id %q", got)
	}
}

func TestMigrateLegacyBucketOwnership_MissingBucketDoesNotStamp(t *testing.T) {
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	conn := migrationTestConnection(t, fq)

	res, err := MigrateLegacyBucketOwnership(context.Background(), conn, migrationOptions("no-such-bucket", "/k8s-buckets/no-such-bucket"))
	if err == nil {
		t.Fatalf("migration of missing bucket succeeded with %+v", res)
	}
	if len(fq.Buckets) != 0 {
		t.Fatalf("missing-bucket migration created buckets: %v", fq.Buckets)
	}
}
