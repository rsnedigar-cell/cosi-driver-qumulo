package driver

import (
	"context"
	"errors"
	"fmt"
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
	BucketName    string
	RootPath      string
	RootFileID    string
	Marker        string
	AlreadyMarked bool
	Stamped       bool
	DryRun        bool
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
		BucketName: name,
		RootPath:   expectedPath,
		RootFileID: attrs.ID,
		Marker:     marker,
		DryRun:     opts.DryRun,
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
