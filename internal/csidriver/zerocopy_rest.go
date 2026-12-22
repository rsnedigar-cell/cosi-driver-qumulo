package csidriver

import (
	"context"
	"fmt"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// ZeroCopyNFSExportClient is the stable Core NFS API used by the production
// zero-copy adapter. *qumulo.Connection implements it.
type ZeroCopyNFSExportClient interface {
	CreateNFSExport(context.Context, qumulo.NFSExportRequest, bool) (*qumulo.NFSExport, error)
	GetNFSExport(context.Context, string) (*qumulo.NFSExport, error)
	DeleteNFSExport(context.Context, string, string) error
}

// ZeroCopyRESTExportBackend adds secure creation and fenced deletion to a
// snapshot/pin backend. The embedded backend supplies snapshots, directories
// and durable pins; Client supplies the real Core export operations.
type ZeroCopyRESTExportBackend struct {
	ZeroCopySnapshotBackend
	Client ZeroCopyNFSExportClient
}

// NewZeroCopyRESTExportBackend constructs the production export capability.
// It returns nil for an incomplete backend instead of silently falling back to
// path-only creation or deletion.
func NewZeroCopyRESTExportBackend(backend ZeroCopySnapshotBackend, client ZeroCopyNFSExportClient) *ZeroCopyRESTExportBackend {
	if backend == nil || client == nil {
		return nil
	}
	return &ZeroCopyRESTExportBackend{ZeroCopySnapshotBackend: backend, Client: client}
}

// EnsureROExportSecure creates exactly the requested export. A create conflict
// is returned for the manager to re-read and validate on its next attempt; the
// adapter never patches an object it did not just create.
func (b *ZeroCopyRESTExportBackend) EnsureROExportSecure(ctx context.Context, req qumulo.NFSExportRequest) (*qumulo.NFSExport, error) {
	if b == nil || b.Client == nil {
		return nil, fmt.Errorf("%w: Core NFS client is unavailable", ErrZeroCopyExportPolicyUnsupported)
	}
	if req.Description != zeroCopyExportOwnership || req.ExportPath == "" || req.FSPath == "" || len(req.Restrictions) != 1 {
		return nil, fmt.Errorf("%w: incomplete export creation request", ErrZeroCopyExportPolicyUnsupported)
	}
	candidate := &qumulo.NFSExport{ID: "pending", ExportPath: req.ExportPath, FSPath: req.FSPath, Description: req.Description, Restrictions: req.Restrictions}
	if err := validateZeroCopyReadOnlyExport(candidate, req.ExportPath, req.FSPath); err != nil {
		return nil, err
	}
	created, err := b.Client.CreateNFSExport(ctx, req, false)
	if err != nil {
		if api, ok := qumulo.AsAPIError(err); ok && api.IsAlreadyExists() {
			return nil, fmt.Errorf("%w: zero-copy export was created concurrently", errVolumeConflict)
		}
		return nil, err
	}
	if err := validateZeroCopyReadOnlyExport(created, req.ExportPath, req.FSPath); err != nil {
		if created != nil && created.ID != "" {
			_ = b.Client.DeleteNFSExport(ctx, created.ID, created.ETag)
		}
		return nil, err
	}
	return created, nil
}

// DeleteROExportIfMatch re-reads by path, proves immutable ownership and then
// deletes by immutable ID with a strong ETag. A replacement, a changed policy,
// or a Core response without a usable ETag fails closed.
func (b *ZeroCopyRESTExportBackend) DeleteROExportIfMatch(ctx context.Context, exportPath, exportID, ifMatch string) error {
	if b == nil || b.Client == nil {
		return ErrZeroCopyCleanupUnsupported
	}
	if !usableCSIETag(ifMatch) {
		return fmt.Errorf("%w: a strong export ETag is required", ErrZeroCopyCleanupUnsupported)
	}
	current, err := b.Client.GetNFSExport(ctx, exportPath)
	if err != nil {
		if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
			return nil
		}
		return err
	}
	if current == nil || current.ID != exportID || current.ExportPath != exportPath || current.Description != zeroCopyExportOwnership || current.ETag != ifMatch {
		return fmt.Errorf("%w: zero-copy export identity or generation changed", errVolumeIdentityChanged)
	}
	return b.Client.DeleteNFSExport(ctx, current.ID, ifMatch)
}

var _ ZeroCopySecureExportBackend = (*ZeroCopyRESTExportBackend)(nil)
var _ ZeroCopyExportCleaner = (*ZeroCopyRESTExportBackend)(nil)
