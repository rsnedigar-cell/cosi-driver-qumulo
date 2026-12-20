package driver

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// LegacyBucketMigrationOptions identifies one existing bucket for
// MigrateLegacyBucketOwnership.
//
// BucketName and RootPath are the v0.2.0 bucket's registered name and the
// filesystem path it must still point at; both are verified against the
// live bucket before anything is stamped. Class must describe the
// parameters the bucket was originally created with (versioning, object
// lock, quota, delete intent): the stamped marker embeds their fingerprint,
// and a later create retry reconciles only if its class produces the same
// fingerprint. Supplying a different class therefore stamps a marker that
// future retries will (correctly) refuse as a parameter mismatch.
//
// DryRun reports what would happen without writing. ExpectedRootFileID is
// an optional pin: when set, the live root's immutable file ID must match
// it exactly, which catches a root directory replaced at the same path.
type LegacyBucketMigrationOptions struct {
	// RequestName, when set, is the COSI Bucket name whose create retry the
	// resulting binding must resolve (req.GetName()). It does not change the
	// stamped spec, which is keyed by BucketName/RootPath; it is carried
	// through to the result so operators can pair a migration with the
	// claim it preserves.
	RequestName        string
	BucketName         string
	RootPath           string
	Class              config.Class
	DryRun             bool
	ExpectedRootFileID string
}

// LegacyBucketMigrationResult describes the outcome of a migration call.
// Marker is the ownership marker for the bucket's live root file ID (the
// would-be marker in dry-run mode). AlreadyMarked means the bucket policy
// already carried exactly that marker, so the call was a no-op. Stamped
// means this call's policy write made the marker durable (or a concurrent
// identical migration did, which the write's read-back verification
// confirms). Both are false in dry-run mode unless AlreadyMarked is true.
type LegacyBucketMigrationResult struct {
	// RequestName is the COSI request name from the options, when supplied.
	RequestName string
	// DerivedBucketName, when set by MigrateLegacyBucketWithVerifiedBinding,
	// is the bucket name the current naming algorithm derives for
	// RequestName. It differs from BucketName exactly in the renamed-bucket
	// case the binding exists for.
	DerivedBucketName string
	BucketName        string
	RootPath          string
	RootFileID        string
	Marker            string
	AlreadyMarked     bool
	Stamped           bool
	DryRun            bool
}

// LegacyBucketBinding is an operator-verified redirect from a COSI request
// name to the bucket a v0.2.0 driver created for it. It is produced only by
// MigrateLegacyBucketWithVerifiedBinding (which stamps and verifies the
// ownership marker first) or installed explicitly via the Driver setters
// after the same verification. Consulted by DriverCreateBucket before it
// derives a new bucket name, it makes a post-upgrade retry resolve to the
// migrated bucket instead of allocating an empty replacement; it never by
// itself confers ownership, which create still proves through the marker.
type LegacyBucketBinding struct {
	// RequestName is the COSI Bucket name (DriverCreateBucketRequest.Name)
	// the binding keys on.
	RequestName string
	// DerivedBucketName is informational: the name the current algorithm
	// derives for RequestName, when known. Empty for bindings installed
	// from a plain name map.
	DerivedBucketName string
	// BucketName is the legacy (v0.2.0) bucket's registered name.
	BucketName string
	// RootPath is the verified filesystem root of BucketName. When set, a
	// bound create reconciles against exactly this path instead of the
	// path derived from the class base path and bucket name.
	RootPath string
	// RootFileID is the verified immutable file ID of RootPath, when the
	// migration pinned or observed it. Informational for resolution: the
	// ownership marker already binds the root file ID at reconcile time.
	RootFileID string
}

// LegacyBucketName returns the legacy bucket name the binding resolves to.
func (b LegacyBucketBinding) LegacyBucketName() string { return b.BucketName }

// ValidateLegacyBucketBinding checks a binding's shape without touching the
// backend: a non-blank request name, a Qumulo-legal legacy bucket name, and
// (when set) a clean absolute root path.
func ValidateLegacyBucketBinding(b LegacyBucketBinding) error {
	if strings.TrimSpace(b.RequestName) == "" {
		return fmt.Errorf("legacy bucket binding: request name is required")
	}
	if err := naming.ValidateBucketName(strings.TrimSpace(b.BucketName)); err != nil {
		return fmt.Errorf("legacy bucket binding for request %q: %w", b.RequestName, err)
	}
	if root := strings.TrimSpace(b.RootPath); root != "" {
		trimmed := strings.TrimRight(root, "/")
		if trimmed == "" {
			trimmed = "/"
		}
		if !strings.HasPrefix(trimmed, "/") {
			return fmt.Errorf("legacy bucket binding for request %q: root path %q must be absolute", b.RequestName, b.RootPath)
		}
		if trimmed != "/" && path.Clean(trimmed) != trimmed {
			return fmt.Errorf("legacy bucket binding for request %q: root path %q is not clean; use %q", b.RequestName, b.RootPath, path.Clean(trimmed))
		}
	}
	return nil
}

func normalizeLegacyBucketBinding(b LegacyBucketBinding) LegacyBucketBinding {
	root := strings.TrimSpace(b.RootPath)
	if root != "" {
		root = strings.TrimRight(root, "/")
		if root == "" {
			root = "/"
		}
	}
	return LegacyBucketBinding{
		RequestName:       strings.TrimSpace(b.RequestName),
		DerivedBucketName: strings.TrimSpace(b.DerivedBucketName),
		BucketName:        strings.TrimSpace(b.BucketName),
		RootPath:          root,
		RootFileID:        strings.TrimSpace(b.RootFileID),
	}
}

// LegacyBucketBindingOptions identifies a v0.2.0 bucket and the COSI request
// name whose retries must resolve to it.
type LegacyBucketBindingOptions struct {
	// RequestName is the COSI Bucket name a post-upgrade create retry will
	// present (DriverCreateBucketRequest.Name).
	RequestName string
	// BucketPrefix is the bucketPrefix the current BucketClass uses when
	// deriving a name for RequestName. It is used only to compute (and
	// report) the currently derived name; the legacy bucket is identified
	// by BucketName/RootPath regardless.
	BucketPrefix       string
	BucketName         string
	RootPath           string
	Class              config.Class
	DryRun             bool
	ExpectedRootFileID string
}

// MigrateLegacyBucketOwnership stamps this driver's ownership marker (see
// ownership.go: "qumulo-cosi-v1:<bucket>:<specHash>:<intent>:<rootFileID>"
// in the bucket policy's top-level Id) onto a bucket created by v0.2.0,
// which predates the marker. Without the stamp, the current driver's
// create reconciliation treats the bucket as unowned and refuses it, so an
// upgrade would strand live claims; with it, retries reconcile normally.
//
// The migration is deliberately explicit and fail-closed because name plus
// path alone never proved ownership (see ownership.go). An operator opts a
// specific bucket in by naming the exact bucket, its expected root path,
// and its original class parameters. The function then:
//
//   - looks the bucket up and verifies it is registered at RootPath;
//   - resolves the root directory at that path and verifies its identity
//     (and ExpectedRootFileID, when pinned);
//   - refuses if the policy already carries any other Id — a foreign
//     operator marker or this driver's marker for a different bucket,
//     root, or parameter set — rather than overwriting a foreign owner;
//   - returns without writing when the policy already carries exactly the
//     marker this call would stamp (idempotent re-runs), and in dry-run;
//   - otherwise stamps the marker through the same serialized,
//     ETag-verified policy mutation creates use, preserving every existing
//     policy statement, and verifies the marker by reading the policy back.
//
// It never creates or deletes buckets or directories, never touches policy
// statements, versioning, lock, or quota settings, and never adopts a
// bucket whose root moved or was replaced. Refusals that mean "this bucket
// is not provably the expected legacy bucket" wrap errOwnershipUnproven.
func MigrateLegacyBucketOwnership(ctx context.Context, conn *qumulo.Connection, opts LegacyBucketMigrationOptions) (*LegacyBucketMigrationResult, error) {
	if conn == nil {
		return nil, fmt.Errorf("legacy bucket migration: connection is required")
	}
	if ctx == nil {
		return nil, fmt.Errorf("legacy bucket migration: context is required")
	}
	name := strings.TrimSpace(opts.BucketName)
	if err := naming.ValidateBucketName(name); err != nil {
		return nil, fmt.Errorf("legacy bucket migration: %w", err)
	}
	rawPath := strings.TrimSpace(opts.RootPath)
	if !strings.HasPrefix(rawPath, "/") {
		return nil, fmt.Errorf("legacy bucket migration: root path %q must be absolute", opts.RootPath)
	}
	expectedPath := strings.TrimRight(rawPath, "/")
	if expectedPath == "" {
		expectedPath = "/"
	}
	expectedRootID := strings.TrimSpace(opts.ExpectedRootFileID)

	bucket, err := conn.GetBucket(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("legacy bucket migration: look up bucket %q: %w", name, err)
	}
	if bucket == nil || bucket.Name != name {
		return nil, fmt.Errorf("%w: bucket %q lookup returned %q", errOwnershipUnproven, name, bucketNameOf(bucket))
	}
	if bucket.Path == "" {
		return nil, fmt.Errorf("%w: bucket %q has no registered root path", errOwnershipUnproven, name)
	}
	if !pathsMatch(bucket.Path, expectedPath) {
		return nil, fmt.Errorf("%w: bucket %q is registered at path %q, expected %q", errOwnershipUnproven, name, bucket.Path, expectedPath)
	}

	attrs, err := conn.FileAttributes(ctx, bucket.Path)
	if err != nil {
		return nil, fmt.Errorf("legacy bucket migration: resolve root of bucket %q at %q: %w", name, bucket.Path, err)
	}
	if attrs == nil || attrs.ID == "" {
		return nil, fmt.Errorf("%w: root of bucket %q at %q has no file id", errOwnershipUnproven, name, bucket.Path)
	}
	if attrs.Type != "" && attrs.Type != qumulo.FileTypeDirectory {
		return nil, fmt.Errorf("%w: root of bucket %q at %q is not a directory (type %q)", errOwnershipUnproven, name, bucket.Path, attrs.Type)
	}
	if attrs.Path != "" && !pathsMatch(attrs.Path, expectedPath) {
		return nil, fmt.Errorf("%w: root of bucket %q resolves to path %q, expected %q", errOwnershipUnproven, name, attrs.Path, expectedPath)
	}
	if expectedRootID != "" && attrs.ID != expectedRootID {
		return nil, fmt.Errorf("%w: root of bucket %q has file id %q, expected pinned %q (root was replaced?)", errOwnershipUnproven, name, attrs.ID, expectedRootID)
	}

	pol, _, err := conn.GetBucketPolicy(ctx, name)
	switch {
	case err == nil:
		if pol == nil {
			pol = &qumulo.Policy{}
		}
	case errors.Is(err, qumulo.ErrPolicyMalformed):
		return nil, fmt.Errorf("%w: bucket %q policy is unreadable, so a foreign owner cannot be ruled out: %w", errOwnershipUnproven, name, err)
	case notFound(err):
		// A registered bucket with no readable policy document is treated
		// like an empty (unstamped) policy, as in create reconciliation.
		pol = &qumulo.Policy{}
	default:
		return nil, fmt.Errorf("legacy bucket migration: read policy of bucket %q: %w", name, err)
	}

	spec := newBucketSpec(name, expectedPath, opts.Class)
	marker := newOwnershipMarker(spec, attrs.ID).String()
	result := &LegacyBucketMigrationResult{
		RequestName: strings.TrimSpace(opts.RequestName),
		BucketName:  name,
		RootPath:    expectedPath,
		RootFileID:  attrs.ID,
		Marker:      marker,
		DryRun:      opts.DryRun,
	}

	if pol.ID() == marker {
		result.AlreadyMarked = true
		return result, nil
	}
	if pol.HasID() {
		if existing, ok := parseOwnershipMarker(pol.ID()); ok {
			return nil, fmt.Errorf("%w: bucket %q already carries this driver's ownership marker for bucket %q root %q; refusing to re-stamp it as root %q", errOwnershipUnproven, name, existing.BucketName, existing.RootFileID, attrs.ID)
		}
		return nil, fmt.Errorf("%w: bucket %q has foreign policy Id %q; refusing to stamp over another owner's marker", errOwnershipUnproven, name, pol.ID())
	}
	if opts.DryRun {
		return result, nil
	}

	err = conn.MutateBucketPolicy(ctx, name, func(p *qumulo.Policy) error {
		if p.HasID() {
			if p.ID() == marker {
				// A concurrent identical migration already stamped it.
				return qumulo.ErrPolicyUnchanged
			}
			return fmt.Errorf("%w: bucket %q policy Id changed to %q during migration; refusing to overwrite it", errOwnershipUnproven, name, p.ID())
		}
		if p.Version == "" {
			p.Version = qumulo.EmptyPolicy().Version
		}
		if p.Statement == nil {
			p.Statement = []qumulo.PolicyStatement{}
		}
		p.SetID(marker)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("legacy bucket migration: stamp ownership marker on bucket %q: %w", name, err)
	}

	verify, _, err := conn.GetBucketPolicy(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("legacy bucket migration: verify ownership marker on bucket %q: %w", name, err)
	}
	if verify == nil || verify.ID() != marker {
		got := ""
		if verify != nil {
			got = verify.ID()
		}
		return nil, fmt.Errorf("%w: bucket %q ownership marker verification failed: policy Id is %q, want stamped marker", errOwnershipUnproven, name, got)
	}
	result.Stamped = true
	return result, nil
}

func bucketNameOf(b *qumulo.Bucket) string {
	if b == nil {
		return ""
	}
	return b.Name
}

// MigrateLegacyBucketWithVerifiedBinding migrates one v0.2.0 bucket (via
// MigrateLegacyBucketOwnership) and, only after that verification succeeds,
// produces the verified requestName -> legacyBucketName binding that makes
// post-upgrade DriverCreateBucket retries resolve to the migrated bucket.
//
// The renamed-bucket case this exists for: v0.2.0 derived bucket names with
// an older algorithm, so the name the current driver derives for the same
// COSI request name may differ from the registered legacy name. Stamping
// the ownership marker alone does not preserve such a bucket — a retry
// would still derive the new (empty) name and path, find nothing there, and
// allocate a replacement. The returned binding closes that gap:
// DriverCreateBucket consults it before deriving a name, then reconciles
// against the legacy name and verified root path, where the stamped marker
// (spec fingerprint over legacy name + legacy path + the original class)
// proves ownership exactly as for a natively created bucket.
//
// DerivedBucketName in the result and binding reports what the current
// algorithm would have derived; it may equal the legacy name (binding still
// harmless) or differ (the case the binding is for). In dry-run mode the
// bucket and root are verified live and the would-be binding is returned,
// but no marker is stamped, so a create retry still fails closed until a
// real migration run completes. Refusals wrap errOwnershipUnproven through
// the underlying migration.
func MigrateLegacyBucketWithVerifiedBinding(ctx context.Context, conn *qumulo.Connection, opts LegacyBucketBindingOptions) (*LegacyBucketBinding, *LegacyBucketMigrationResult, error) {
	requestName := strings.TrimSpace(opts.RequestName)
	if requestName == "" {
		return nil, nil, fmt.Errorf("legacy bucket binding: request name is required")
	}
	derived, err := naming.BucketName(opts.BucketPrefix, requestName)
	if err != nil {
		return nil, nil, fmt.Errorf("legacy bucket binding: derive current bucket name for request %q: %w", requestName, err)
	}
	result, err := MigrateLegacyBucketOwnership(ctx, conn, LegacyBucketMigrationOptions{
		RequestName:        requestName,
		BucketName:         opts.BucketName,
		RootPath:           opts.RootPath,
		Class:              opts.Class,
		DryRun:             opts.DryRun,
		ExpectedRootFileID: opts.ExpectedRootFileID,
	})
	if err != nil {
		return nil, nil, err
	}
	binding := LegacyBucketBinding{
		RequestName:       requestName,
		DerivedBucketName: derived,
		BucketName:        result.BucketName,
		RootPath:          result.RootPath,
		RootFileID:        result.RootFileID,
	}
	if err := ValidateLegacyBucketBinding(binding); err != nil {
		return nil, nil, err
	}
	// The binding must point at the bucket the marker was stamped for:
	// parse the (would-be, in dry-run) marker back and cross-check it.
	m, ok := parseOwnershipMarker(result.Marker)
	if !ok || m.BucketName != binding.BucketName || m.RootFileID != binding.RootFileID {
		return nil, nil, fmt.Errorf("%w: legacy bucket binding for request %q does not match the migrated marker for bucket %q root %q", errOwnershipUnproven, requestName, binding.BucketName, binding.RootFileID)
	}
	result.DerivedBucketName = derived
	result.RequestName = requestName
	return &binding, result, nil
}

// VerifiedLegacyBucketBinding is an alias for
// MigrateLegacyBucketWithVerifiedBinding, named for the artifact it
// produces.
func VerifiedLegacyBucketBinding(ctx context.Context, conn *qumulo.Connection, opts LegacyBucketBindingOptions) (*LegacyBucketBinding, *LegacyBucketMigrationResult, error) {
	return MigrateLegacyBucketWithVerifiedBinding(ctx, conn, opts)
}

// SetLegacyBucketBindings installs requestName -> legacyBucketName bindings
// (the map form of LegacyBucketBinding, without root paths). Every entry is
// validated before any is installed, so a bad entry leaves the previous
// bindings untouched. Typically the entries come from
// MigrateLegacyBucketWithVerifiedBinding after an operator runs the
// migration for each renamed v0.2.0 bucket. Safe for concurrent use; the
// map is copied.
func (d *Driver) SetLegacyBucketBindings(bindings map[string]string) error {
	if d == nil {
		return fmt.Errorf("legacy bucket bindings: driver is nil")
	}
	normalized := make(map[string]LegacyBucketBinding, len(bindings))
	for requestName, legacyName := range bindings {
		b := normalizeLegacyBucketBinding(LegacyBucketBinding{RequestName: requestName, BucketName: legacyName})
		if err := ValidateLegacyBucketBinding(b); err != nil {
			return err
		}
		normalized[b.RequestName] = b
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.legacyBindings == nil {
		d.legacyBindings = make(map[string]LegacyBucketBinding, len(normalized))
	}
	// A plain name-only entry for a request that already has a rich binding
	// to the same bucket keeps that binding's verified root path.
	for req, b := range normalized {
		if existing, ok := d.legacyBindings[req]; ok && existing.BucketName == b.BucketName && existing.RootPath != "" {
			b.RootPath = existing.RootPath
			b.RootFileID = existing.RootFileID
			b.DerivedBucketName = existing.DerivedBucketName
		}
		d.legacyBindings[req] = b
	}
	d.LegacyBucketBindings = make(map[string]string, len(d.legacyBindings))
	for req, b := range d.legacyBindings {
		d.LegacyBucketBindings[req] = b.BucketName
	}
	return nil
}

// SetLegacyBucketBinding installs one verified binding, including its root
// path when present. It validates the binding first and leaves existing
// bindings untouched on error.
func (d *Driver) SetLegacyBucketBinding(binding LegacyBucketBinding) error {
	if d == nil {
		return fmt.Errorf("legacy bucket binding: driver is nil")
	}
	b := normalizeLegacyBucketBinding(binding)
	if err := ValidateLegacyBucketBinding(b); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.legacyBindings == nil {
		d.legacyBindings = make(map[string]LegacyBucketBinding)
	}
	d.legacyBindings[b.RequestName] = b
	if d.LegacyBucketBindings == nil {
		d.LegacyBucketBindings = make(map[string]string)
	}
	d.LegacyBucketBindings[b.RequestName] = b.BucketName
	return nil
}

// SetVerifiedLegacyBucketBindings installs a set of verified bindings in
// one call, validating all of them before installing any.
func (d *Driver) SetVerifiedLegacyBucketBindings(bindings []LegacyBucketBinding) error {
	if d == nil {
		return fmt.Errorf("legacy bucket bindings: driver is nil")
	}
	normalized := make([]LegacyBucketBinding, 0, len(bindings))
	for _, binding := range bindings {
		b := normalizeLegacyBucketBinding(binding)
		if err := ValidateLegacyBucketBinding(b); err != nil {
			return err
		}
		normalized = append(normalized, b)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.legacyBindings == nil {
		d.legacyBindings = make(map[string]LegacyBucketBinding)
	}
	if d.LegacyBucketBindings == nil {
		d.LegacyBucketBindings = make(map[string]string)
	}
	for _, b := range normalized {
		d.legacyBindings[b.RequestName] = b
		d.LegacyBucketBindings[b.RequestName] = b.BucketName
	}
	return nil
}

// LegacyBucketBindingFor returns the verified binding installed for a COSI
// request name, if any.
func (d *Driver) LegacyBucketBindingFor(requestName string) (LegacyBucketBinding, bool) {
	return d.legacyBucketBinding(requestName)
}

func (d *Driver) legacyBucketBinding(requestName string) (LegacyBucketBinding, bool) {
	if d == nil {
		return LegacyBucketBinding{}, false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if b, ok := d.legacyBindings[requestName]; ok {
		return normalizeLegacyBucketBinding(b), true
	}
	// Compatibility with direct assignment to the exported map field.
	if legacy, ok := d.LegacyBucketBindings[requestName]; ok {
		return LegacyBucketBinding{RequestName: requestName, BucketName: legacy}, true
	}
	return LegacyBucketBinding{}, false
}
