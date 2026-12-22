package csidriver

import (
	"context"
	"errors"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

type fakeDRFailoverBackend struct {
	cluster      string
	attrs        *qumulo.FileAttributes
	relationship *DRReplicationState
	err          error
}

func (f *fakeDRFailoverBackend) CurrentClusterID(context.Context) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	return f.cluster, nil
}
func (f *fakeDRFailoverBackend) ResolveDirectory(context.Context, string) (*qumulo.FileAttributes, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.attrs, nil
}
func (f *fakeDRFailoverBackend) ReplicationRelationship(context.Context, string) (*DRReplicationState, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.relationship, nil
}

func validDRFailoverFixture() (DRVolumeIdentity, DRFailoverPolicy, *fakeDRFailoverBackend) {
	id := drFixtureIdentity()
	policy := DRFailoverPolicy{
		DRReplicationPolicy: DRReplicationPolicy{
			AuthorizedReplicaClusters: map[string]bool{"cluster-b-id": true},
			AuthorizedReplicationRoot: "/k8s-volumes",
		},
		RelationshipID: "relationship-a", ExpectedGeneration: "generation-7",
	}
	backend := &fakeDRFailoverBackend{
		cluster: "cluster-b-id",
		attrs: &qumulo.FileAttributes{
			ID: "replica-file-id", Path: "/k8s-volumes/nfs/pvc-123", Type: qumulo.FileTypeDirectory,
		},
		relationship: &DRReplicationState{
			RelationshipID: "relationship-a", OriginClusterID: "cluster-a-id", TargetClusterID: "cluster-b-id",
			SourceRoot: "/source-root", TargetRoot: "/k8s-volumes", Generation: "generation-7",
			State: "failed_over", FailoverComplete: true,
		},
	}
	return id, policy, backend
}

func TestVerifyDRFailoverRequiresLiveRelationshipAndGeneration(t *testing.T) {
	id, policy, backend := validDRFailoverFixture()
	match, err := VerifyDRFailover(context.Background(), backend, id, policy)
	if err != nil || !match.Matched || !match.IsFailover || !match.PathBound {
		t.Fatalf("valid verified failover = %s err=%v", match.String(), err)
	}

	cases := []struct {
		name   string
		mutate func(*fakeDRFailoverBackend, *DRFailoverPolicy)
	}{
		{"wrong live cluster", func(b *fakeDRFailoverBackend, _ *DRFailoverPolicy) { b.cluster = "cluster-c-id" }},
		{"wrong relationship", func(b *fakeDRFailoverBackend, _ *DRFailoverPolicy) { b.relationship.RelationshipID = "other" }},
		{"wrong origin", func(b *fakeDRFailoverBackend, _ *DRFailoverPolicy) { b.relationship.OriginClusterID = "other" }},
		{"wrong target root", func(b *fakeDRFailoverBackend, _ *DRFailoverPolicy) { b.relationship.TargetRoot = "/other" }},
		{"stale generation", func(b *fakeDRFailoverBackend, _ *DRFailoverPolicy) { b.relationship.Generation = "generation-6" }},
		{"incomplete failover", func(b *fakeDRFailoverBackend, _ *DRFailoverPolicy) { b.relationship.FailoverComplete = false }},
		{"wrong state", func(b *fakeDRFailoverBackend, _ *DRFailoverPolicy) { b.relationship.State = "replicating" }},
		{"wrong directory path", func(b *fakeDRFailoverBackend, _ *DRFailoverPolicy) { b.attrs.Path = "/k8s-volumes/nfs/other" }},
		{"backend error", func(b *fakeDRFailoverBackend, _ *DRFailoverPolicy) { b.err = errors.New("replication API unavailable") }},
		{"missing expected generation", func(_ *fakeDRFailoverBackend, p *DRFailoverPolicy) { p.ExpectedGeneration = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, policy, backend := validDRFailoverFixture()
			relationship := *backend.relationship
			backend.relationship = &relationship
			attrs := *backend.attrs
			backend.attrs = &attrs
			tc.mutate(backend, &policy)
			match, err := VerifyDRFailover(context.Background(), backend, id, policy)
			if err == nil || match.Matched || !errors.Is(err, ErrDRIdentityMismatch) {
				t.Fatalf("unverified failover = %s err=%v, want rejection", match.String(), err)
			}
		})
	}
}

func TestSharedSubdirParentIsNotAcceptedAsFailoverVolume(t *testing.T) {
	id := DRVolumeIdentity{Version: "qv2", Protocol: "smb", RelativePath: "shared/team", ResourceName: "volume-a", Mode: DRModeSharedSubdir}
	policy := DRReplicationPolicy{AuthorizedReplicaClusters: map[string]bool{"cluster-b": true}, AuthorizedReplicationRoot: "/root"}
	if match, err := VerifyDirectoryIdentityWithPolicy(id, "cluster-b", "file-a", "/root/shared/team", policy); err == nil || match.Matched {
		t.Fatalf("shared parent accepted as a per-volume directory: %s err=%v", match.String(), err)
	}
	if match, err := VerifyDirectoryIdentityWithPolicy(id, "cluster-b", "file-a", "/root/shared/team/volume-a", policy); err != nil || !match.Matched {
		t.Fatalf("exact shared subdirectory rejected: %s err=%v", match.String(), err)
	}
}
