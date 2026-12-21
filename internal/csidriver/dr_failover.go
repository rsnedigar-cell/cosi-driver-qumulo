package csidriver

import (
	"context"
	"fmt"
	"strings"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// DRReplicationState is the authenticated, strictly consistent live state of
// one replication relationship after failover. Generation is an opaque Core
// recovery-point/generation token, not a wall-clock timestamp.
type DRReplicationState struct {
	RelationshipID   string
	OriginClusterID  string
	TargetClusterID  string
	SourceRoot       string
	TargetRoot       string
	Generation       string
	State            string
	FailoverComplete bool
}

// DRFailoverBackend supplies authenticated live array facts. Implementations
// must not use eventually consistent inventory caches for these methods.
type DRFailoverBackend interface {
	CurrentClusterID(ctx context.Context) (string, error)
	ResolveDirectory(ctx context.Context, fsPath string) (*qumulo.FileAttributes, error)
	ReplicationRelationship(ctx context.Context, relationshipID string) (*DRReplicationState, error)
}

// DRFailoverPolicy binds the static replica authorization to the exact live
// relationship and generation attested by the failover coordinator.
type DRFailoverPolicy struct {
	DRReplicationPolicy
	RelationshipID     string
	ExpectedGeneration string
}

// VerifyDRFailover verifies replica identity, directory identity, relationship
// direction and root, completed failover state, and the exact expected
// generation before accepting a DR endpoint. Unsupported APIs, stale
// generations, and every lookup or identity mismatch fail closed.
func VerifyDRFailover(ctx context.Context, backend DRFailoverBackend, id DRVolumeIdentity, policy DRFailoverPolicy) (FailoverMatch, error) {
	match := newFailoverMatch(id, "")
	fail := func(err error) (FailoverMatch, error) {
		return match, fmt.Errorf("%w: %v", ErrDRIdentityMismatch, err)
	}
	if backend == nil {
		return fail(fmt.Errorf("authenticated replication backend is required"))
	}
	if strings.TrimSpace(policy.RelationshipID) == "" || strings.TrimSpace(policy.ExpectedGeneration) == "" {
		return fail(fmt.Errorf("relationship ID and expected generation are required"))
	}
	clusterID, err := backend.CurrentClusterID(ctx)
	if err != nil || strings.TrimSpace(clusterID) == "" {
		return fail(fmt.Errorf("resolve live replica cluster identity: %v", err))
	}
	match.CurrentClusterID = strings.TrimSpace(clusterID)
	relationship, err := backend.ReplicationRelationship(ctx, policy.RelationshipID)
	if err != nil || relationship == nil {
		return fail(fmt.Errorf("resolve replication relationship: %v", err))
	}
	if relationship.RelationshipID != policy.RelationshipID ||
		relationship.OriginClusterID != id.SameArrayClusterID || id.SameArrayClusterID == "" ||
		relationship.TargetClusterID != clusterID ||
		relationship.Generation == "" || relationship.Generation != policy.ExpectedGeneration ||
		relationship.State != "failed_over" || !relationship.FailoverComplete {
		return fail(fmt.Errorf("replication relationship identity, generation, direction, or failover state is not verified"))
	}
	targetRoot, err := normalizeDRReplicationRoot(relationship.TargetRoot)
	if err != nil {
		return fail(err)
	}
	policyRoot, err := normalizeDRReplicationRoot(policy.AuthorizedReplicationRoot)
	if err != nil || targetRoot != policyRoot {
		return fail(fmt.Errorf("relationship target root differs from authorized replication root"))
	}
	if _, err := normalizeDRReplicationRoot(relationship.SourceRoot); err != nil {
		return fail(fmt.Errorf("relationship source root is invalid: %v", err))
	}
	canonical := id.canonical()
	if err := canonical.validateCanonical(); err != nil {
		return fail(err)
	}
	relative := strings.Trim(canonical.RelativePath, "/")
	if canonical.Mode == DRModeSharedSubdir {
		relative += "/" + drLastPathSegment(strings.Trim(canonical.ResourceName, "/"))
	}
	observedPath := "/" + targetRoot + "/" + relative
	attrs, err := backend.ResolveDirectory(ctx, observedPath)
	if err != nil {
		return fail(fmt.Errorf("resolve live replica directory: %v", err))
	}
	if attrs == nil || attrs.ID == "" || (attrs.Type != "" && attrs.Type != qumulo.FileTypeDirectory) {
		return fail(fmt.Errorf("replica directory has no usable stable identity"))
	}
	return VerifyDirectoryIdentityWithPolicy(canonical, clusterID, attrs.ID, attrs.Path, policy.DRReplicationPolicy)
}
