package csidriver

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"
	"unicode"

	"github.com/container-storage-interface/spec/lib/go/csi"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

var (
	// ErrTreeCloneUnsupported reports that Qumulo Core does not implement
	// server-side tree cloning. Callers can use this to fall back to the
	// checkpointed writable restore path.
	ErrTreeCloneUnsupported = errors.New("server-side tree-clone is not supported by Qumulo Core")
	// ErrSnapshotPinned reports that one or more zero-copy volumes still hold a
	// retention pin on a snapshot. Snapshot deletion must fail closed.
	ErrSnapshotPinned = errors.New("snapshot is pinned by an active zero-copy volume")
	// ErrSnapshotDeleting reports that snapshot deletion has begun and the
	// snapshot's durable pin state is tombstoned.
	ErrSnapshotDeleting = errors.New("snapshot deletion is in progress")
	// ErrPinConflict reports a stale Revision during an atomic compare-and-swap
	// of a SnapshotPinState record.
	ErrPinConflict = errors.New("snapshot pin state revision conflict")
	// ErrReadOnlyModeRequired reports a writable or unknown CSI access mode.
	ErrReadOnlyModeRequired = errors.New("zero-copy snapshot volumes require a read-only access mode")
	// ErrReadOnlyMountRequired reports a mount option that requests write access.
	ErrReadOnlyMountRequired = errors.New("zero-copy snapshot mounts cannot use writable mount options")
	// ErrReadOnlyExportRequired reports that the backing export is not read-only.
	ErrReadOnlyExportRequired = errors.New("zero-copy snapshot export is not read-only")
	// ErrUnsafeZeroCopyPath reports a non-canonical path or path traversal.
	ErrUnsafeZeroCopyPath = errors.New("unsafe zero-copy snapshot path")
	// ErrZeroCopyCleanupUnsupported prevents cleanup from dropping a pin when
	// the backend cannot delete the exact owned export by immutable identity.
	ErrZeroCopyCleanupUnsupported = errors.New("zero-copy export cleanup requires immutable identity support")
	// ErrZeroCopyExportPolicyUnsupported prevents an old path-only backend from
	// creating an export with insecure server defaults.
	ErrZeroCopyExportPolicyUnsupported = errors.New("zero-copy export creation requires an explicit security-policy API")
)

const (
	zeroCopyCleanupTimeout  = 30 * time.Second
	zeroCopyExportOwnership = "qumulo-csi-zero-copy-v1"
)

// SnapshotPin is a durable retention record tying a snapshot to the zero-copy
// volume that mounts it. A pin must exist before a zero-copy volume is
// returned to its caller and may only be removed by that volume's deletion.
// AttemptID and Generation identify the provisioning attempt that created the
// pin so rollback never removes a pin published by another attempt.
type SnapshotPin struct {
	ID         string `json:"id,omitempty"`
	PinID      string `json:"pin_id,omitempty"`
	SnapshotID string `json:"snapshot_id"`
	VolumeID   string `json:"volume_id"`
	ExportPath string `json:"export_path,omitempty"`
	ExportID   string `json:"export_id,omitempty"`
	AttemptID  string `json:"attempt_id,omitempty"`
	Generation int64  `json:"generation,omitempty"`
	Deleting   bool   `json:"deleting,omitempty"`
}

func snapshotPinID(pin SnapshotPin) string {
	if pin.ID != "" {
		return pin.ID
	}
	return pin.PinID
}

// SnapshotPinState is the single durable per-snapshot record holding all
// retention pins for that snapshot and its deletion tombstone. Every mutation
// must use an atomic Revision compare-and-swap through GetPinState and
// UpdatePinState so pin creation and snapshot deletion can never race.
type SnapshotPinState struct {
	SnapshotID string                 `json:"snapshot_id"`
	Pins       map[string]SnapshotPin `json:"pins,omitempty"`
	Tombstoned bool                   `json:"tombstoned,omitempty"`
	Revision   int64                  `json:"revision"`
}

// ZeroCopySnapshotBackend is the narrow storage contract needed for read-only
// zero-copy snapshot volumes. GetPinState returns a state with Revision 0 and
// an empty Pins map when no record exists. UpdatePinState must atomically
// replace the state only when expectedRevision matches the stored Revision;
// otherwise it returns an error wrapping ErrPinConflict. A successful update
// increments Revision and returns the committed state.
type ZeroCopySnapshotBackend interface {
	GetSnapshot(ctx context.Context, snapshotID string) (*qumulo.Snapshot, error)
	FileAttributes(ctx context.Context, fsPath string) (*qumulo.FileAttributes, error)
	// EnsureROExport creates or reconciles a dedicated read-only NFS export
	// for fsPath and returns the canonical export path.
	EnsureROExport(ctx context.Context, exportPath, fsPath string) (string, error)
	GetExport(ctx context.Context, exportPath string) (*qumulo.NFSExport, error)
	GetPinState(ctx context.Context, snapshotID string) (*SnapshotPinState, error)
	UpdatePinState(ctx context.Context, snapshotID string, state *SnapshotPinState, expectedRevision int64) (*SnapshotPinState, error)
}

// ZeroCopyTreeCloneBackend is an optional capability interface. Backends that
// cannot perform server-side tree-clone either do not implement it or return
// ErrTreeCloneUnsupported from TreeClone.
// ZeroCopySecureExportBackend creates a dedicated export from the complete
// desired security policy. It must not silently fill host, authentication or
// identity fields with server defaults. An existing export is never passed to
// this method: adoption is read-only and validated separately.
type ZeroCopySecureExportBackend interface {
	EnsureROExportSecure(ctx context.Context, req qumulo.NFSExportRequest) (*qumulo.NFSExport, error)
}

type ZeroCopyTreeCloneBackend interface {
	TreeClone(ctx context.Context, snapshotID, sourceDirID, destParentID, destName string) error
}

// TreeCloneBackend is an alias kept for callers that use the shorter name.
type TreeCloneBackend = ZeroCopyTreeCloneBackend

// ZeroCopyExportCleaner removes a dedicated export only when its immutable ID
// and current ETag still match. Path-only deletion is deliberately insufficient:
// a stale volume handle must never delete a replacement export at the same path.
type ZeroCopyExportCleaner interface {
	DeleteROExportIfMatch(ctx context.Context, exportPath, exportID, ifMatch string) error
}

func (m *ZeroCopySnapshotManager) deleteZeroCopyExport(ctx context.Context, export *qumulo.NFSExport) error {
	if export == nil {
		return nil
	}
	if export.ExportPath == "" || export.ID == "" {
		return fmt.Errorf("%w: export has no stable identity", ErrZeroCopyCleanupUnsupported)
	}
	cleaner, ok := m.backend.(ZeroCopyExportCleaner)
	if !ok {
		return fmt.Errorf("%w for export %s", ErrZeroCopyCleanupUnsupported, export.ExportPath)
	}
	return cleaner.DeleteROExportIfMatch(ctx, export.ExportPath, export.ID, export.ETag)
}

// ZeroCopyProvisionRequest describes a zero-copy read-only snapshot volume.
// SourceDirectoryID is accepted as an alias of ExpectedSourceDirectoryID.
// Capabilities is accepted as an alias of VolumeCapabilities.
type ZeroCopyProvisionRequest struct {
	VolumeID                  string
	SnapshotID                string
	SourcePath                string
	SourceDirectoryID         string
	ExpectedSourceDirectoryID string
	ExportPath                string
	// AllowedNetworks is required and is written to every NFS restriction.
	// Creation always requires a privileged source port, KRB5P, read-only
	// access and all-user squashing to the nobody UID/GID.
	AllowedNetworks    []string
	MountOptions       []string
	VolumeCapabilities []*csi.VolumeCapability
	Capabilities       []*csi.VolumeCapability
}

// ZeroCopyVolume is the provisioned read-only view over a snapshot. It never
// names a writable mount and it never owns the underlying snapshot or source
// directory.
type ZeroCopyVolume struct {
	VolumeID          string   `json:"volume_id"`
	ReadOnly          bool     `json:"read_only"`
	ExportPath        string   `json:"export_path"`
	SnapshotPath      string   `json:"snapshot_path"`
	MountOptions      []string `json:"mount_options"`
	SnapshotID        string   `json:"snapshot_id"`
	PinID             string   `json:"pin_id"`
	AttemptID         string   `json:"attempt_id,omitempty"`
	Generation        int64    `json:"generation,omitempty"`
	SourceDirectoryID string   `json:"source_directory_id,omitempty"`
	ExportCreated     bool     `json:"export_created,omitempty"`
	ExportID          string   `json:"export_id,omitempty"`
	ExportETag        string   `json:"export_etag,omitempty"`
}

// InstantForkRequest requests a server-side clone into a destination parent.
// SourceDirectoryID/DestinationParentID/DestinationName are aliases of the
// shorter field names.
type InstantForkRequest struct {
	SnapshotID          string
	SourceDirID         string
	SourceDirectoryID   string
	DestParentID        string
	DestinationParentID string
	DestName            string
	DestinationName     string
}

// InstantForkResult reports a completed server-side tree-clone.
type InstantForkResult struct {
	SnapshotID   string `json:"snapshot_id"`
	SourceDirID  string `json:"source_dir_id"`
	DestParentID string `json:"dest_parent_id"`
	DestName     string `json:"dest_name"`
	TreeCloned   bool   `json:"tree_cloned"`
}

// ZeroCopySnapshotManager provisions and manages read-only zero-copy snapshot
// volumes against a ZeroCopySnapshotBackend.
type ZeroCopySnapshotManager struct {
	backend ZeroCopySnapshotBackend
}

// NewZeroCopySnapshotManager constructs a manager for backend.
func NewZeroCopySnapshotManager(backend ZeroCopySnapshotBackend) *ZeroCopySnapshotManager {
	return &ZeroCopySnapshotManager{backend: backend}
}

// ValidateReadOnlyCapabilities enforces that at least one capability is present
// and every requested capability is a mount capability using a strictly
// read-only access mode. Empty, nil, block, or unknown capabilities/modes are
// rejected, as are every writable mode (including RWO, RWX and single-writer
// modes).
func ValidateReadOnlyCapabilities(caps []*csi.VolumeCapability) error {
	if len(caps) == 0 {
		return fmt.Errorf("%w: at least one read-only volume capability is required", ErrReadOnlyModeRequired)
	}
	for i, capability := range caps {
		if capability == nil {
			return fmt.Errorf("%w: capability %d is nil", ErrReadOnlyModeRequired, i)
		}
		if capability.GetMount() == nil {
			return fmt.Errorf("%w: capability %d must use mount access type", ErrReadOnlyModeRequired, i)
		}
		mode := capability.GetAccessMode()
		if mode == nil {
			return fmt.Errorf("%w: capability %d has no access mode", ErrReadOnlyModeRequired, i)
		}
		switch mode.GetMode() {
		case csi.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY,
			csi.VolumeCapability_AccessMode_SINGLE_NODE_READER_ONLY:
			continue
		default:
			return fmt.Errorf("%w: access mode %s is writable or unsupported; only MULTI_NODE_READER_ONLY or SINGLE_NODE_READER_ONLY are allowed",
				ErrReadOnlyModeRequired, mode.GetMode().String())
		}
	}
	return nil
}

// ValidateReadOnlyCapabilities is the manager method form of the package-level
// validator.
func (m *ZeroCopySnapshotManager) ValidateReadOnlyCapabilities(caps []*csi.VolumeCapability) error {
	return ValidateReadOnlyCapabilities(caps)
}

// ProvisionReadOnlySnapshotVolume validates the snapshot and source directory,
// creates a durable retention pin before making the volume visible, ensures a
// dedicated read-only export over the canonical .snapshot path, and returns a
// volume that is always mounted read-only. No file data is copied.
func (m *ZeroCopySnapshotManager) ProvisionReadOnlySnapshotVolume(ctx context.Context, req ZeroCopyProvisionRequest) (*ZeroCopyVolume, error) {
	if m == nil || m.backend == nil {
		return nil, errors.New("zero-copy snapshot backend is unavailable")
	}
	if err := validateZeroCopyVolumeID(req.VolumeID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.SnapshotID) == "" || strings.ContainsAny(req.SnapshotID, "\x00\r\n") {
		return nil, fmt.Errorf("%w: snapshot ID is required", errSnapshotIdentity)
	}
	expectedSourceDir, err := zeroCopyExpectedSourceDirectory(req)
	if err != nil {
		return nil, err
	}
	if err := validateZeroCopySourcePath(req.SourcePath); err != nil {
		return nil, err
	}
	caps := append([]*csi.VolumeCapability(nil), req.VolumeCapabilities...)
	caps = append(caps, req.Capabilities...)
	if err := ValidateReadOnlyCapabilities(caps); err != nil {
		return nil, err
	}
	mountOptions, err := sanitizeReadOnlyMountOptions(req.MountOptions)
	if err != nil {
		return nil, err
	}
	if len(req.AllowedNetworks) == 0 {
		return nil, fmt.Errorf("%w: at least one explicit host network is required", ErrReadOnlyExportRequired)
	}
	for _, network := range req.AllowedNetworks {
		if _, err := validateTrustedClient(network); err != nil {
			return nil, fmt.Errorf("%w: invalid zero-copy host restriction: %v", ErrReadOnlyExportRequired, err)
		}
	}

	snapshot, err := m.backend.GetSnapshot(ctx, req.SnapshotID)
	if err != nil {
		if isSnapshotNotFound(err) {
			return nil, fmt.Errorf("%w: snapshot %s", errSnapshotNotFound, req.SnapshotID)
		}
		return nil, fmt.Errorf("get snapshot %s: %w", req.SnapshotID, err)
	}
	if err := validateZeroCopySnapshot(snapshot, req.SnapshotID, expectedSourceDir); err != nil {
		return nil, err
	}

	attrs, err := m.backend.FileAttributes(ctx, req.SourcePath)
	if err != nil {
		return nil, fmt.Errorf("validate zero-copy source directory %s: %w", req.SourcePath, err)
	}
	if attrs == nil || attrs.ID == "" || attrs.ID != expectedSourceDir {
		got := "<missing>"
		if attrs != nil && attrs.ID != "" {
			got = attrs.ID
		}
		return nil, fmt.Errorf("%w: source path %s resolved to directory %s, expected %s",
			errSnapshotIdentity, req.SourcePath, got, expectedSourceDir)
	}
	if attrs.Type != "" && attrs.Type != qumulo.FileTypeDirectory {
		return nil, fmt.Errorf("%w: source path %s is not a directory", errSnapshotIdentity, req.SourcePath)
	}
	if attrs.Path != "" && path.Clean(attrs.Path) != attrs.Path {
		return nil, fmt.Errorf("%w: source directory path %q is not canonical", ErrUnsafeZeroCopyPath, attrs.Path)
	}
	if attrs.Path != "" && attrs.Path != req.SourcePath {
		return nil, fmt.Errorf("%w: source path %s resolved to %s", errSnapshotIdentity, req.SourcePath, attrs.Path)
	}

	snapshotDirName, err := zeroCopySnapshotDirectoryName(snapshot)
	if err != nil {
		return nil, err
	}
	snapshotPath, err := CanonicalZeroCopySnapshotPath(req.SourcePath, snapshotDirName)
	if err != nil {
		return nil, err
	}
	if err := m.validateZeroCopySnapshotTarget(ctx, snapshotPath, snapshotDirName, req.SnapshotID, expectedSourceDir); err != nil {
		return nil, err
	}

	exportPath := req.ExportPath
	if exportPath == "" {
		exportPath = defaultZeroCopyExportPath(req.VolumeID)
	}
	if err := validateZeroCopyFSPath(exportPath, "export path"); err != nil {
		return nil, err
	}

	attemptID, generation := nextZeroCopyAttempt()
	// Create the durable pin atomically with the snapshot's tombstone state
	// before any export exists or the volume can be returned. BeginSnapshotDeletion
	// and CreatePin share one Revision CAS so they can never race.
	pin, err := m.CreatePin(ctx, SnapshotPin{
		SnapshotID: req.SnapshotID,
		VolumeID:   req.VolumeID,
		ExportPath: exportPath,
		AttemptID:  attemptID,
		Generation: generation,
	})
	if err != nil {
		return nil, fmt.Errorf("create retention pin for snapshot %s: %w", req.SnapshotID, err)
	}
	if pin == nil {
		return nil, fmt.Errorf("create retention pin for snapshot %s: backend returned no pin", req.SnapshotID)
	}
	createdPin := *pin
	pinID := snapshotPinID(createdPin)
	if pinID == "" {
		return nil, fmt.Errorf("create retention pin for snapshot %s: backend returned an empty pin ID", req.SnapshotID)
	}
	pinOwned := pinOwnedByAttempt(createdPin, attemptID, generation)
	if createdPin.SnapshotID == "" {
		createdPin.SnapshotID = req.SnapshotID
	}
	if createdPin.VolumeID == "" {
		createdPin.VolumeID = req.VolumeID
	}
	if createdPin.AttemptID == "" || createdPin.Generation == 0 {
		return nil, m.rollbackProvision(ctx, zeroCopyRollbackPlan{
			snapshotID: req.SnapshotID, pinID: pinID, removePin: pinOwned,
			attemptID: attemptID, generation: generation,
		}, fmt.Errorf("%w: retention pin has no provisioning attempt fence", ErrPinConflict))
	}
	if createdPin.SnapshotID != req.SnapshotID || createdPin.VolumeID != req.VolumeID {
		return nil, m.rollbackProvision(ctx, zeroCopyRollbackPlan{
			snapshotID: req.SnapshotID,
			pinID:      pinID,
			removePin:  pinOwned,
			attemptID:  attemptID,
			generation: generation,
		}, fmt.Errorf(
			"create retention pin for snapshot %s: backend returned a pin for snapshot %s volume %s",
			req.SnapshotID, createdPin.SnapshotID, createdPin.VolumeID))
	}

	// Determine whether the export already existed before this attempt touches
	// it. Rollback may only remove an export this attempt actually created.
	exportPreExisting := false
	preExistingExportID := ""
	if existingExport, lookupErr := m.backend.GetExport(ctx, exportPath); lookupErr == nil {
		if existingExport != nil {
			exportPreExisting = true
			preExistingExportID = existingExport.ID
			// Adoption is read-only until the complete ownership and security
			// policy has been verified. EnsureROExport is never used to patch a
			// foreign or less restrictive existing export into compliance.
			if err := validateZeroCopyReadOnlyExport(existingExport, exportPath, snapshotPath); err != nil {
				return nil, m.rollbackProvision(ctx, zeroCopyRollbackPlan{
					snapshotID: req.SnapshotID, pinID: pinID, removePin: pinOwned,
					attemptID: attemptID, generation: generation,
				}, err)
			}
			if createdPin.ExportID != "" && createdPin.ExportID != existingExport.ID {
				return nil, m.rollbackProvision(ctx, zeroCopyRollbackPlan{
					snapshotID: req.SnapshotID, pinID: pinID, removePin: pinOwned,
					attemptID: attemptID, generation: generation,
				}, fmt.Errorf("%w: export at %s was replaced", errVolumeIdentityChanged, exportPath))
			}
		}
	} else if !isZeroCopyExportNotFound(lookupErr) {
		return nil, m.rollbackProvision(ctx, zeroCopyRollbackPlan{
			snapshotID: req.SnapshotID,
			pinID:      pinID,
			removePin:  pinOwned,
			attemptID:  attemptID,
			generation: generation,
		}, fmt.Errorf("inspect existing read-only export %s: %w", exportPath, lookupErr))
	}

	actualExportPath := exportPath
	exportOwnedByAttempt := false
	var ensuredExport *qumulo.NFSExport
	if !exportPreExisting {
		secure, ok := m.backend.(ZeroCopySecureExportBackend)
		if !ok {
			return nil, m.rollbackProvision(ctx, zeroCopyRollbackPlan{
				snapshotID: req.SnapshotID, pinID: pinID, removePin: pinOwned,
				attemptID: attemptID, generation: generation,
			}, fmt.Errorf("%w", ErrZeroCopyExportPolicyUnsupported))
		}
		desired := qumulo.NFSExportRequest{
			ExportPath: exportPath, FSPath: snapshotPath, Description: zeroCopyExportOwnership,
			Restrictions: []qumulo.NFSRestriction{{
				HostRestrictions: append([]string(nil), req.AllowedNetworks...), RequirePrivilegedPort: true,
				ReadOnly: true, RequiredAuthenticationMode: qumulo.NFSAuthKRB5P, UserMapping: qumulo.NFSMapAll,
				MapToUser:  &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityUID, IDValue: "65534"},
				MapToGroup: &qumulo.NFSIdentity{IDType: qumulo.NFSIdentityGID, IDValue: "65534"},
			}},
		}
		ensured, ensureErr := secure.EnsureROExportSecure(ctx, desired)
		ensuredExport = ensured
		if ensureErr != nil {
			return nil, m.rollbackProvision(ctx, zeroCopyRollbackPlan{
				snapshotID: req.SnapshotID, exportPath: exportPath, removeExport: true,
				pinID: pinID, removePin: pinOwned, attemptID: attemptID, generation: generation,
			}, fmt.Errorf("ensure read-only export %s: %w", exportPath, ensureErr))
		}
		if ensured != nil && ensured.ExportPath != "" {
			actualExportPath = ensured.ExportPath
		}
		exportOwnedByAttempt = actualExportPath == exportPath
	}
	if actualExportPath != createdPin.ExportPath {
		plan := zeroCopyRollbackPlan{
			snapshotID: req.SnapshotID, exportPath: exportPath, removeExport: !exportPreExisting,
			pinID: pinID, removePin: pinOwned, attemptID: attemptID, generation: generation,
		}
		if ensuredExport != nil {
			plan.exportID, plan.exportETag = ensuredExport.ID, ensuredExport.ETag
		}
		return nil, m.rollbackProvision(ctx, plan, fmt.Errorf("%w: backend returned export %s, requested and pinned %s", errVolumeIdentityChanged, actualExportPath, createdPin.ExportPath))
	}
	if err := validateZeroCopyFSPath(actualExportPath, "export path"); err != nil {
		return nil, m.rollbackProvision(ctx, zeroCopyRollbackPlan{
			snapshotID:   req.SnapshotID,
			exportPath:   actualExportPath,
			removeExport: exportOwnedByAttempt,
			pinID:        pinID,
			removePin:    pinOwned,
			attemptID:    attemptID,
			generation:   generation,
		}, err)
	}
	export, err := m.backend.GetExport(ctx, actualExportPath)
	if err != nil {
		return nil, m.rollbackProvision(ctx, zeroCopyRollbackPlan{
			snapshotID:   req.SnapshotID,
			exportPath:   actualExportPath,
			removeExport: exportOwnedByAttempt,
			pinID:        pinID,
			removePin:    pinOwned,
			attemptID:    attemptID,
			generation:   generation,
		}, fmt.Errorf("verify read-only export %s: %w", actualExportPath, err))
	}
	exportID, exportETag := "", ""
	if export != nil {
		exportID, exportETag = export.ID, export.ETag
	}
	if exportPreExisting && exportID != preExistingExportID {
		return nil, m.rollbackProvision(ctx, zeroCopyRollbackPlan{
			snapshotID: req.SnapshotID, pinID: pinID, removePin: pinOwned,
			attemptID: attemptID, generation: generation,
		}, fmt.Errorf("%w: adopted export at %s changed identity during verification", errVolumeIdentityChanged, exportPath))
	}
	if err := validateZeroCopyReadOnlyExport(export, actualExportPath, snapshotPath); err != nil {
		return nil, m.rollbackProvision(ctx, zeroCopyRollbackPlan{
			snapshotID:   req.SnapshotID,
			exportPath:   actualExportPath,
			exportID:     exportID,
			exportETag:   exportETag,
			removeExport: exportOwnedByAttempt,
			pinID:        pinID,
			removePin:    pinOwned,
			attemptID:    attemptID,
			generation:   generation,
		}, err)
	}

	createdPin.ExportID = exportID
	boundPin, err := m.bindZeroCopyPinExport(ctx, createdPin)
	if err != nil {
		return nil, m.rollbackProvision(ctx, zeroCopyRollbackPlan{
			snapshotID: req.SnapshotID, exportPath: actualExportPath, exportID: exportID, exportETag: exportETag,
			removeExport: exportOwnedByAttempt, pinID: pinID, removePin: pinOwned,
			attemptID: attemptID, generation: generation,
		}, fmt.Errorf("bind retention pin to export identity: %w", err))
	}
	createdPin = *boundPin
	return &ZeroCopyVolume{
		VolumeID:          req.VolumeID,
		ReadOnly:          true,
		ExportPath:        createdPin.ExportPath,
		SnapshotPath:      snapshotPath,
		MountOptions:      mountOptions,
		SnapshotID:        req.SnapshotID,
		PinID:             snapshotPinID(createdPin),
		AttemptID:         createdPin.AttemptID,
		Generation:        createdPin.Generation,
		SourceDirectoryID: expectedSourceDir,
		ExportCreated:     !exportPreExisting,
		ExportID:          createdPin.ExportID,
		ExportETag:        exportETag,
	}, nil
}

// DeleteReadOnlySnapshotVolume removes only the zero-copy volume's dedicated
// read-only export (if the backend supports cleaning it) and its retention
// pin. It never deletes the snapshot or any source volume data. The export is
// removed before the pin, so the snapshot stays protected until the export is
// gone.
func (m *ZeroCopySnapshotManager) DeleteReadOnlySnapshotVolume(ctx context.Context, vol ZeroCopyVolume) error {
	if m == nil || m.backend == nil {
		return errors.New("zero-copy snapshot backend is unavailable")
	}
	if vol.SnapshotID == "" || vol.VolumeID == "" || vol.PinID == "" || vol.ExportPath == "" ||
		vol.SnapshotPath == "" || vol.ExportID == "" || vol.AttemptID == "" || vol.Generation == 0 {
		return fmt.Errorf("%w: complete snapshot, volume, pin, export and attempt identity is required for deletion", errSnapshotIdentity)
	}
	found, err := m.beginZeroCopyPinDeletion(ctx, vol)
	if err != nil {
		return err
	}
	if !found {
		// The original pin is already gone. Never touch an export by pathname
		// alone: it could be a replacement owned by a later provisioning attempt.
		return nil
	}
	export, err := m.backend.GetExport(ctx, vol.ExportPath)
	if err != nil && !isZeroCopyExportNotFound(err) {
		return fmt.Errorf("verify owned zero-copy export %s: %w", vol.ExportPath, err)
	}
	if err == nil && export != nil {
		if export.ID != vol.ExportID || export.ExportPath != vol.ExportPath || export.FSPath != vol.SnapshotPath || export.Description != zeroCopyExportOwnership {
			return fmt.Errorf("%w: export at %s is a replacement or targets different data", errVolumeIdentityChanged, vol.ExportPath)
		}
		if err := m.deleteZeroCopyExport(ctx, export); err != nil {
			return fmt.Errorf("delete zero-copy read-only export %s: %w", vol.ExportPath, err)
		}
	}
	if err := m.deleteZeroCopyPin(ctx, vol.SnapshotID, vol.PinID, vol.VolumeID, vol.AttemptID, vol.Generation); err != nil {
		return fmt.Errorf("delete retention pin for zero-copy volume %s: %w", vol.VolumeID, err)
	}
	return nil
}

func (m *ZeroCopySnapshotManager) beginZeroCopyPinDeletion(ctx context.Context, vol ZeroCopyVolume) (bool, error) {
	for {
		state, err := m.getZeroCopyPinState(ctx, vol.SnapshotID)
		if err != nil {
			return false, err
		}
		key := findZeroCopyPinKey(state, vol.PinID, vol.VolumeID)
		if key == "" {
			return false, nil
		}
		pin := state.Pins[key]
		if pin.VolumeID != vol.VolumeID || pin.ExportPath != vol.ExportPath || pin.ExportID != vol.ExportID ||
			pin.AttemptID != vol.AttemptID || pin.Generation != vol.Generation {
			return false, fmt.Errorf("%w: retention pin %s belongs to a different volume, export, or provisioning attempt", ErrPinConflict, key)
		}
		if pin.Deleting {
			// The same fenced attempt may resume after a crash between export
			// deletion and pin removal; another attempt can never adopt this pin.
			return true, nil
		}
		pin.Deleting = true
		next := cloneZeroCopyPinState(state)
		next.Pins[key] = pin
		if _, err := m.backend.UpdatePinState(ctx, vol.SnapshotID, next, state.Revision); err != nil {
			if errors.Is(err, ErrPinConflict) {
				continue
			}
			return false, err
		}
		return true, nil
	}
}

// CreatePin atomically adds a retention pin to the snapshot's durable state
// using a Revision CAS loop. It refuses tombstoned snapshots with
// ErrSnapshotDeleting. It is idempotent per (SnapshotID, VolumeID) or pin ID.
func (m *ZeroCopySnapshotManager) CreatePin(ctx context.Context, pin SnapshotPin) (*SnapshotPin, error) {
	if m == nil || m.backend == nil {
		return nil, errors.New("zero-copy snapshot backend is unavailable")
	}
	snapshotID := strings.TrimSpace(pin.SnapshotID)
	if snapshotID == "" || strings.ContainsAny(snapshotID, "\x00\r\n") {
		return nil, fmt.Errorf("%w: snapshot ID is required", errSnapshotIdentity)
	}
	if strings.TrimSpace(pin.VolumeID) == "" || pin.VolumeID != strings.TrimSpace(pin.VolumeID) || strings.ContainsAny(pin.VolumeID, "\x00\r\n") {
		return nil, fmt.Errorf("%w: zero-copy volume ID is invalid", ErrUnsafeZeroCopyPath)
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		state, err := m.getZeroCopyPinState(ctx, snapshotID)
		if err != nil {
			return nil, err
		}
		if state.Tombstoned {
			return nil, fmt.Errorf("%w: snapshot %s", ErrSnapshotDeleting, snapshotID)
		}
		requestedPinID := snapshotPinID(pin)
		if existing, ok := findZeroCopyPin(state, requestedPinID, pin.VolumeID); ok {
			existingCopy := existing
			if existingCopy.SnapshotID == "" {
				existingCopy.SnapshotID = snapshotID
			}
			if existingCopy.VolumeID == "" {
				existingCopy.VolumeID = pin.VolumeID
			}
			if existingCopy.SnapshotID != snapshotID || existingCopy.VolumeID != pin.VolumeID ||
				(pin.ExportPath != "" && existingCopy.ExportPath != pin.ExportPath) {
				return nil, fmt.Errorf("%w: retention pin request differs from the durable snapshot/volume/export identity", ErrPinConflict)
			}
			if existingCopy.Deleting {
				return nil, fmt.Errorf("%w: retention pin is being deleted and cannot be re-adopted", ErrPinConflict)
			}
			return &existingCopy, nil
		}
		candidate := pin
		candidate.SnapshotID = snapshotID
		if candidate.ID == "" && candidate.PinID == "" {
			candidate.ID = zeroCopyPinID(snapshotID, pin.VolumeID)
		}
		candidateID := snapshotPinID(candidate)
		if candidateID == "" {
			return nil, fmt.Errorf("create retention pin for snapshot %s: pin ID is empty", snapshotID)
		}
		candidate.ID = candidateID
		candidate.PinID = candidateID
		if candidate.AttemptID == "" || candidate.Generation == 0 {
			attemptID, generation := nextZeroCopyAttempt()
			if candidate.AttemptID == "" {
				candidate.AttemptID = attemptID
			}
			if candidate.Generation == 0 {
				candidate.Generation = generation
			}
		}
		next := cloneZeroCopyPinState(state)
		next.Pins[candidateID] = candidate
		updated, err := m.backend.UpdatePinState(ctx, snapshotID, next, state.Revision)
		if err != nil {
			if errors.Is(err, ErrPinConflict) {
				continue
			}
			return nil, fmt.Errorf("create retention pin for snapshot %s: %w", snapshotID, err)
		}
		if updated != nil {
			if committed, ok := findZeroCopyPin(updated, candidateID, candidate.VolumeID); ok {
				committedCopy := committed
				return &committedCopy, nil
			}
		}
		candidateCopy := candidate
		return &candidateCopy, nil
	}
}

func (m *ZeroCopySnapshotManager) bindZeroCopyPinExport(ctx context.Context, pin SnapshotPin) (*SnapshotPin, error) {
	for {
		state, err := m.getZeroCopyPinState(ctx, pin.SnapshotID)
		if err != nil {
			return nil, err
		}
		if state.Tombstoned {
			return nil, ErrSnapshotDeleting
		}
		key := findZeroCopyPinKey(state, snapshotPinID(pin), pin.VolumeID)
		if key == "" {
			return nil, fmt.Errorf("%w: retention pin disappeared during export verification", ErrPinConflict)
		}
		current := state.Pins[key]
		if current.AttemptID != pin.AttemptID || current.Generation != pin.Generation || current.ExportPath != pin.ExportPath || current.Deleting {
			return nil, fmt.Errorf("%w: retention pin ownership changed during export verification", ErrPinConflict)
		}
		if current.ExportID != "" && current.ExportID != pin.ExportID {
			return nil, fmt.Errorf("%w: retention pin names a different export generation", ErrPinConflict)
		}
		if current.ExportID == pin.ExportID {
			copy := current
			return &copy, nil
		}
		pin.ID, pin.PinID = snapshotPinID(current), snapshotPinID(current)
		next := cloneZeroCopyPinState(state)
		next.Pins[key] = pin
		updated, err := m.backend.UpdatePinState(ctx, pin.SnapshotID, next, state.Revision)
		if err != nil {
			if errors.Is(err, ErrPinConflict) {
				continue
			}
			return nil, err
		}
		committed := updated.Pins[key]
		return &committed, nil
	}
}

// GetPinState returns a defensive copy of the snapshot's durable pin state.
func (m *ZeroCopySnapshotManager) GetPinState(ctx context.Context, snapshotID string) (*SnapshotPinState, error) {
	if m == nil || m.backend == nil {
		return nil, errors.New("zero-copy snapshot backend is unavailable")
	}
	if strings.TrimSpace(snapshotID) == "" || strings.ContainsAny(snapshotID, "\x00\r\n") {
		return nil, fmt.Errorf("%w: snapshot ID is required", errSnapshotIdentity)
	}
	return m.getZeroCopyPinState(ctx, snapshotID)
}

// UpdatePinState applies an atomic Revision CAS update to a snapshot's durable
// pin state. Stale revisions fail with an error wrapping ErrPinConflict.
func (m *ZeroCopySnapshotManager) UpdatePinState(ctx context.Context, snapshotID string, state *SnapshotPinState, expectedRevision int64) (*SnapshotPinState, error) {
	if m == nil || m.backend == nil {
		return nil, errors.New("zero-copy snapshot backend is unavailable")
	}
	if strings.TrimSpace(snapshotID) == "" || strings.ContainsAny(snapshotID, "\x00\r\n") {
		return nil, fmt.Errorf("%w: snapshot ID is required", errSnapshotIdentity)
	}
	if state == nil {
		state = &SnapshotPinState{}
	}
	if state.SnapshotID != "" && state.SnapshotID != snapshotID {
		return nil, fmt.Errorf("%w: pin state snapshot %q does not match %q", errSnapshotIdentity, state.SnapshotID, snapshotID)
	}
	next := cloneZeroCopyPinState(state)
	next.SnapshotID = snapshotID
	updated, err := m.backend.UpdatePinState(ctx, snapshotID, next, expectedRevision)
	if err != nil {
		return nil, err
	}
	return cloneZeroCopyPinState(updated), nil
}

// CanDeleteSnapshot fails closed with ErrSnapshotPinned while any zero-copy
// volume still holds a retention pin on snapshotID. Backend failures are also
// returned so callers never mistake an unreadable pin set for "none".
func (m *ZeroCopySnapshotManager) CanDeleteSnapshot(ctx context.Context, snapshotID string) error {
	if m == nil || m.backend == nil {
		return errors.New("zero-copy snapshot backend is unavailable")
	}
	if strings.TrimSpace(snapshotID) == "" || strings.ContainsAny(snapshotID, "\x00\r\n") {
		return fmt.Errorf("%w: snapshot ID is required", errSnapshotIdentity)
	}
	state, err := m.getZeroCopyPinState(ctx, snapshotID)
	if err != nil {
		return fmt.Errorf("cannot verify zero-copy pins for snapshot %s: %w", snapshotID, err)
	}
	if len(state.Pins) > 0 {
		return fmt.Errorf("%w: snapshot %s", ErrSnapshotPinned, snapshotID)
	}
	return nil
}

// BeginSnapshotDeletion atomically tombstones a snapshot's pin state only when
// it has no pins. It returns ErrSnapshotPinned if any pin exists. Once
// tombstoned, CreatePin and provisioning fail closed with ErrSnapshotDeleting.
func (m *ZeroCopySnapshotManager) BeginSnapshotDeletion(ctx context.Context, snapshotID string) error {
	if m == nil || m.backend == nil {
		return errors.New("zero-copy snapshot backend is unavailable")
	}
	if strings.TrimSpace(snapshotID) == "" || strings.ContainsAny(snapshotID, "\x00\r\n") {
		return fmt.Errorf("%w: snapshot ID is required", errSnapshotIdentity)
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		state, err := m.getZeroCopyPinState(ctx, snapshotID)
		if err != nil {
			return fmt.Errorf("begin snapshot deletion %s: %w", snapshotID, err)
		}
		if len(state.Pins) > 0 {
			return fmt.Errorf("%w: snapshot %s", ErrSnapshotPinned, snapshotID)
		}
		if state.Tombstoned {
			return nil
		}
		next := cloneZeroCopyPinState(state)
		next.Tombstoned = true
		_, err = m.backend.UpdatePinState(ctx, snapshotID, next, state.Revision)
		if err != nil {
			if errors.Is(err, ErrPinConflict) {
				continue
			}
			return fmt.Errorf("begin snapshot deletion %s: %w", snapshotID, err)
		}
		return nil
	}
}

// CompleteSnapshotDeletion clears a tombstoned pin-state record only after
// Core confirms that the snapshot no longer exists. A snapshot that is still
// present, or an untombstoned pinned record, is refused so the tombstone can
// never be dropped early.
func (m *ZeroCopySnapshotManager) CompleteSnapshotDeletion(ctx context.Context, snapshotID string) error {
	if m == nil || m.backend == nil {
		return errors.New("zero-copy snapshot backend is unavailable")
	}
	if strings.TrimSpace(snapshotID) == "" || strings.ContainsAny(snapshotID, "\x00\r\n") {
		return fmt.Errorf("%w: snapshot ID is required", errSnapshotIdentity)
	}
	state, err := m.getZeroCopyPinState(ctx, snapshotID)
	if err != nil {
		return fmt.Errorf("complete snapshot deletion %s: %w", snapshotID, err)
	}
	if !state.Tombstoned {
		if len(state.Pins) > 0 {
			return fmt.Errorf("%w: snapshot %s", ErrSnapshotPinned, snapshotID)
		}
		return nil
	}
	if len(state.Pins) > 0 {
		return fmt.Errorf("%w: tombstoned snapshot %s unexpectedly still has pins", ErrSnapshotPinned, snapshotID)
	}
	snapshot, err := m.backend.GetSnapshot(ctx, snapshotID)
	if err == nil && snapshot != nil {
		return fmt.Errorf("%w: snapshot %s is still present in Core", ErrSnapshotDeleting, snapshotID)
	}
	if err != nil && !isSnapshotNotFound(err) {
		return fmt.Errorf("confirm snapshot %s deletion in Core: %w", snapshotID, err)
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		current, err := m.getZeroCopyPinState(ctx, snapshotID)
		if err != nil {
			return fmt.Errorf("complete snapshot deletion %s: %w", snapshotID, err)
		}
		if !current.Tombstoned {
			if len(current.Pins) > 0 {
				return fmt.Errorf("%w: snapshot %s", ErrSnapshotPinned, snapshotID)
			}
			return nil
		}
		next := cloneZeroCopyPinState(current)
		next.Tombstoned = false
		next.Pins = map[string]SnapshotPin{}
		_, err = m.backend.UpdatePinState(ctx, snapshotID, next, current.Revision)
		if err != nil {
			if errors.Is(err, ErrPinConflict) {
				continue
			}
			return fmt.Errorf("complete snapshot deletion %s: %w", snapshotID, err)
		}
		return nil
	}
}

// TryInstantFork invokes server-side TreeClone when the backend implements it.
// All request fields and the snapshot/source directory binding are validated
// before the capability probe or TreeClone call. Missing support or an
// ErrTreeCloneUnsupported response both return (nil, ErrTreeCloneUnsupported)
// so callers can fall back cleanly to the checkpointed writable restore path.
func (m *ZeroCopySnapshotManager) TryInstantFork(ctx context.Context, req InstantForkRequest) (*InstantForkResult, error) {
	if m == nil || m.backend == nil {
		return nil, errors.New("zero-copy snapshot backend is unavailable")
	}
	snapshotID, sourceDirID, destParentID, destName, err := resolveInstantForkRequest(req)
	if err != nil {
		return nil, err
	}
	snapshot, err := m.backend.GetSnapshot(ctx, snapshotID)
	if err != nil {
		if isSnapshotNotFound(err) {
			return nil, fmt.Errorf("%w: snapshot %s", errSnapshotNotFound, snapshotID)
		}
		return nil, fmt.Errorf("get snapshot %s: %w", snapshotID, err)
	}
	if err := validateZeroCopySnapshot(snapshot, snapshotID, sourceDirID); err != nil {
		return nil, err
	}
	cloner, ok := m.backend.(ZeroCopyTreeCloneBackend)
	if !ok {
		return nil, ErrTreeCloneUnsupported
	}
	if err := cloner.TreeClone(ctx, snapshotID, sourceDirID, destParentID, destName); err != nil {
		if errors.Is(err, ErrTreeCloneUnsupported) {
			return nil, ErrTreeCloneUnsupported
		}
		return nil, fmt.Errorf("instant fork via server-side tree-clone: %w", err)
	}
	return &InstantForkResult{
		SnapshotID:   snapshotID,
		SourceDirID:  sourceDirID,
		DestParentID: destParentID,
		DestName:     destName,
		TreeCloned:   true,
	}, nil
}

// CanonicalZeroCopySnapshotPath resolves <sourcePath>/.snapshot/<snapshotName>
// while strictly rejecting traversal, control characters and non-canonical
// paths.
func CanonicalZeroCopySnapshotPath(sourcePath, snapshotDirName string) (string, error) {
	if err := validateZeroCopySourcePath(sourcePath); err != nil {
		return "", err
	}
	if err := validateZeroCopyPathSegment(snapshotDirName, "snapshot directory name"); err != nil {
		return "", err
	}
	snapshotPath := sourcePath + "/.snapshot/" + snapshotDirName
	prefix := sourcePath + "/.snapshot/"
	if path.Clean(snapshotPath) != snapshotPath || !strings.HasPrefix(snapshotPath, prefix) {
		return "", fmt.Errorf("%w: snapshot path %q is not canonical", ErrUnsafeZeroCopyPath, snapshotPath)
	}
	return snapshotPath, nil
}

type zeroCopyRollbackPlan struct {
	snapshotID   string
	exportPath   string
	exportID     string
	exportETag   string
	removeExport bool
	pinID        string
	removePin    bool
	attemptID    string
	generation   int64
}

func (m *ZeroCopySnapshotManager) rollbackProvision(ctx context.Context, plan zeroCopyRollbackPlan, cause error) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), zeroCopyCleanupTimeout)
	defer cancel()
	var cleanupErrs []error
	exportCleanupFailed := false
	if plan.removeExport && plan.exportPath != "" {
		if plan.exportID == "" {
			// An ambiguous ensure may either have created nothing or may have
			// raced a replacement. Re-read before deciding: proven absence permits
			// pin rollback; any present or unreadable object is left protected.
			export, err := m.backend.GetExport(cleanupCtx, plan.exportPath)
			switch {
			case err != nil && isZeroCopyExportNotFound(err):
				// No export exists, so no snapshot reference can be stranded.
			case err != nil:
				cleanupErrs = append(cleanupErrs, fmt.Errorf("verify ambiguous export cleanup for %s: %w", plan.exportPath, err))
				exportCleanupFailed = true
			case export != nil:
				cleanupErrs = append(cleanupErrs, fmt.Errorf("%w: export %s has no attempt-owned ID", ErrZeroCopyCleanupUnsupported, plan.exportPath))
				exportCleanupFailed = true
			}
		} else if err := m.deleteZeroCopyExport(cleanupCtx, &qumulo.NFSExport{ExportPath: plan.exportPath, ID: plan.exportID, ETag: plan.exportETag}); err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("delete export %s: %w", plan.exportPath, err))
			exportCleanupFailed = true
		}
	}
	// Never drop the retention pin while its export cleanup failed: the export
	// may still reference the snapshot target.
	if !exportCleanupFailed && plan.removePin && plan.pinID != "" {
		if err := m.deleteZeroCopyPin(cleanupCtx, plan.snapshotID, plan.pinID, "", plan.attemptID, plan.generation); err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("delete retention pin %s: %w", plan.pinID, err))
		}
	}
	if len(cleanupErrs) > 0 {
		return fmt.Errorf("%w; rollback cleanup failed: %v", cause, errors.Join(cleanupErrs...))
	}
	return cause
}

func nextZeroCopyAttempt() (string, int64) {
	var raw [24]byte
	if _, err := cryptorand.Read(raw[:]); err != nil {
		// crypto/rand failure is catastrophic for unique attempt identity;
		// derive from a final nanosecond clock sample and panic if unusable.
		now := time.Now().UnixNano()
		binary.BigEndian.PutUint64(raw[:8], uint64(now))
		binary.BigEndian.PutUint64(raw[8:16], uint64(now)^uint64(now>>32))
	}
	attemptID := "zc-attempt-" + hex.EncodeToString(raw[:16])
	generation := int64(binary.BigEndian.Uint64(raw[16:24]) & (1<<63 - 1))
	if generation == 0 {
		generation = 1
	}
	return attemptID, generation
}

func zeroCopyPinID(snapshotID, volumeID string) string {
	sum := sha256.Sum256([]byte(snapshotID + "\x00" + volumeID))
	return "pin-" + hex.EncodeToString(sum[:16])
}

func pinOwnedByAttempt(pin SnapshotPin, attemptID string, generation int64) bool {
	if attemptID == "" || generation == 0 {
		return false
	}
	return pin.AttemptID == attemptID && pin.Generation == generation
}

func cloneZeroCopyPinState(state *SnapshotPinState) *SnapshotPinState {
	if state == nil {
		return &SnapshotPinState{Pins: map[string]SnapshotPin{}}
	}
	out := &SnapshotPinState{
		SnapshotID: state.SnapshotID,
		Tombstoned: state.Tombstoned,
		Revision:   state.Revision,
		Pins:       make(map[string]SnapshotPin, len(state.Pins)),
	}
	for key, pin := range state.Pins {
		out.Pins[key] = pin
	}
	return out
}

func (m *ZeroCopySnapshotManager) getZeroCopyPinState(ctx context.Context, snapshotID string) (*SnapshotPinState, error) {
	state, err := m.backend.GetPinState(ctx, snapshotID)
	if err != nil {
		return nil, fmt.Errorf("read pin state for snapshot %s: %w", snapshotID, err)
	}
	out := cloneZeroCopyPinState(state)
	if out.SnapshotID != "" && out.SnapshotID != snapshotID {
		return nil, fmt.Errorf("%w: pin state snapshot %q does not match %q", errSnapshotIdentity, out.SnapshotID, snapshotID)
	}
	out.SnapshotID = snapshotID
	return out, nil
}

func findZeroCopyPin(state *SnapshotPinState, pinID, volumeID string) (SnapshotPin, bool) {
	if state == nil {
		return SnapshotPin{}, false
	}
	if pinID != "" {
		if pin, ok := state.Pins[pinID]; ok {
			return pin, true
		}
		for key, pin := range state.Pins {
			if key == pinID || snapshotPinID(pin) == pinID {
				return pin, true
			}
		}
	}
	if volumeID != "" {
		for _, pin := range state.Pins {
			if pin.VolumeID == volumeID {
				return pin, true
			}
		}
	}
	return SnapshotPin{}, false
}

func findZeroCopyPinKey(state *SnapshotPinState, pinID, volumeID string) string {
	if state == nil {
		return ""
	}
	if pinID != "" {
		if _, ok := state.Pins[pinID]; ok {
			return pinID
		}
		for key, pin := range state.Pins {
			if key == pinID || snapshotPinID(pin) == pinID {
				return key
			}
		}
		return ""
	}
	if volumeID != "" {
		for key, pin := range state.Pins {
			if pin.VolumeID == volumeID {
				return key
			}
		}
	}
	return ""
}

func (m *ZeroCopySnapshotManager) deleteZeroCopyPin(ctx context.Context, snapshotID, pinID, volumeID, attemptID string, generation int64) error {
	if m == nil || m.backend == nil {
		return errors.New("zero-copy snapshot backend is unavailable")
	}
	if strings.TrimSpace(snapshotID) == "" || strings.ContainsAny(snapshotID, "\x00\r\n") {
		return fmt.Errorf("%w: snapshot ID is required", errSnapshotIdentity)
	}
	if pinID == "" && volumeID == "" {
		return nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		state, err := m.getZeroCopyPinState(ctx, snapshotID)
		if err != nil {
			return err
		}
		key := findZeroCopyPinKey(state, pinID, volumeID)
		if key == "" {
			return nil
		}
		pin := state.Pins[key]
		// Deletion is conditional on the exact attempt stamp recorded when
		// the pin was created. A deterministic pin ID can be re-created by a
		// later attempt; an older volume handle must never remove that new
		// pin.
		if attemptID != "" || generation != 0 {
			if pin.AttemptID != attemptID || pin.Generation != generation {
				return fmt.Errorf("%w: retention pin %s belongs to a different provisioning attempt", ErrPinConflict, key)
			}
		} else if pin.AttemptID != "" || pin.Generation != 0 {
			return fmt.Errorf("%w: retention pin %s requires its provisioning attempt stamp", ErrPinConflict, key)
		}
		next := cloneZeroCopyPinState(state)
		delete(next.Pins, key)
		_, err = m.backend.UpdatePinState(ctx, snapshotID, next, state.Revision)
		if err != nil {
			if errors.Is(err, ErrPinConflict) {
				continue
			}
			return err
		}
		return nil
	}
}

func (m *ZeroCopySnapshotManager) validateZeroCopySnapshotTarget(ctx context.Context, snapshotPath, snapshotDirName, snapshotID, expectedSourceDir string) error {
	attrs, err := m.backend.FileAttributes(ctx, snapshotPath)
	if err != nil {
		return fmt.Errorf("validate zero-copy snapshot target %s: %w", snapshotPath, err)
	}
	if attrs == nil || attrs.ID == "" || attrs.ID != expectedSourceDir {
		got := "<missing>"
		if attrs != nil && attrs.ID != "" {
			got = attrs.ID
		}
		return fmt.Errorf("%w: snapshot target %s resolved to directory %s, expected source directory %s for snapshot %s",
			errSnapshotIdentity, snapshotPath, got, expectedSourceDir, snapshotID)
	}
	if attrs.Type != "" && attrs.Type != qumulo.FileTypeDirectory {
		return fmt.Errorf("%w: snapshot target %s is not a directory", errSnapshotIdentity, snapshotPath)
	}
	if attrs.Path == "" {
		return fmt.Errorf("%w: snapshot target %s resolved without a filesystem path", errSnapshotIdentity, snapshotPath)
	}
	if path.Clean(attrs.Path) != attrs.Path {
		return fmt.Errorf("%w: snapshot target path %q is not canonical", ErrUnsafeZeroCopyPath, attrs.Path)
	}
	if attrs.Path != snapshotPath {
		return fmt.Errorf("%w: snapshot target %s resolved to %s", errSnapshotIdentity, snapshotPath, attrs.Path)
	}
	if snapshotDirName == "" {
		return fmt.Errorf("%w: snapshot %s has no target directory name", errSnapshotIdentity, snapshotID)
	}
	return nil
}

func isZeroCopyExportNotFound(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errVolumeNotFound) || errors.Is(err, errVolumeResourceMissing) {
		return true
	}
	var apiErr *qumulo.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "not found") ||
		strings.Contains(message, "does not exist") ||
		strings.Contains(message, "no such export") ||
		strings.Contains(message, "missing")
}

func zeroCopyExpectedSourceDirectory(req ZeroCopyProvisionRequest) (string, error) {
	expected := req.ExpectedSourceDirectoryID
	alias := req.SourceDirectoryID
	if expected != "" && alias != "" && expected != alias {
		return "", fmt.Errorf("%w: conflicting source directory IDs %q and %q", errSnapshotIdentity, expected, alias)
	}
	if expected == "" {
		expected = alias
	}
	if !validFileIDToken(expected) {
		return "", fmt.Errorf("%w: expected source directory ID %q is invalid", errSnapshotIdentity, expected)
	}
	return expected, nil
}

func validateZeroCopySnapshot(snapshot *qumulo.Snapshot, snapshotID, expectedSourceDir string) error {
	if snapshot == nil {
		return fmt.Errorf("%w: snapshot %s", errSnapshotNotFound, snapshotID)
	}
	if snapshot.ID <= 0 || snapshot.IDString() != snapshotID {
		return fmt.Errorf("%w: snapshot %s", errSnapshotIdentity, snapshotID)
	}
	if snapshot.InDelete {
		return fmt.Errorf("%w: snapshot %s", errSnapshotDeleting, snapshotID)
	}
	if snapshot.SourceFileID == "" || snapshot.SourceFileID != expectedSourceDir {
		return fmt.Errorf("%w: snapshot %s belongs to source directory %q, expected %q",
			errSnapshotIdentity, snapshotID, snapshot.SourceFileID, expectedSourceDir)
	}
	return nil
}

func zeroCopySnapshotDirectoryName(snapshot *qumulo.Snapshot) (string, error) {
	name := snapshot.Name
	if name == "" {
		name = snapshot.IDString()
	}
	if err := validateZeroCopyPathSegment(name, "snapshot directory name"); err != nil {
		return "", err
	}
	return name, nil
}

func validateZeroCopyVolumeID(volumeID string) error {
	if strings.TrimSpace(volumeID) == "" || volumeID != strings.TrimSpace(volumeID) || strings.ContainsAny(volumeID, "\x00\r\n") {
		return fmt.Errorf("%w: zero-copy volume ID is invalid", ErrUnsafeZeroCopyPath)
	}
	return nil
}

func validateZeroCopySourcePath(sourcePath string) error {
	if err := validateZeroCopyFSPath(sourcePath, "source path"); err != nil {
		return err
	}
	for _, segment := range strings.Split(strings.TrimPrefix(sourcePath, "/"), "/") {
		if segment == ".snapshot" {
			return fmt.Errorf("%w: source path %q must not descend into .snapshot", ErrUnsafeZeroCopyPath, sourcePath)
		}
	}
	return nil
}

func validateZeroCopyFSPath(fsPath, label string) error {
	if fsPath == "" || fsPath == "/" || !strings.HasPrefix(fsPath, "/") || path.Clean(fsPath) != fsPath {
		return fmt.Errorf("%w: %s %q is not a canonical absolute path", ErrUnsafeZeroCopyPath, label, fsPath)
	}
	if strings.ContainsAny(fsPath, "\x00\r\n") {
		return fmt.Errorf("%w: %s contains control characters", ErrUnsafeZeroCopyPath, label)
	}
	for _, segment := range strings.Split(strings.TrimPrefix(fsPath, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("%w: %s %q contains path traversal", ErrUnsafeZeroCopyPath, label, fsPath)
		}
	}
	return nil
}

func validateZeroCopyPathSegment(segment, label string) error {
	if segment == "" || segment == "." || segment == ".." || segment == ".snapshot" {
		return fmt.Errorf("%w: %s %q is not a safe path segment", ErrUnsafeZeroCopyPath, label, segment)
	}
	if strings.ContainsAny(segment, "/\\\x00\r\n") {
		return fmt.Errorf("%w: %s %q contains a path separator or control character", ErrUnsafeZeroCopyPath, label, segment)
	}
	for _, r := range segment {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: %s %q contains a control character", ErrUnsafeZeroCopyPath, label, segment)
		}
	}
	return nil
}

func sanitizeReadOnlyMountOptions(options []string) ([]string, error) {
	out := []string{"ro"}
	seen := map[string]struct{}{"ro": {}}
	for _, raw := range options {
		if strings.ContainsAny(raw, "\x00\r\n") {
			return nil, fmt.Errorf("%w: mount option contains control characters", ErrReadOnlyMountRequired)
		}
		for _, part := range strings.Split(raw, ",") {
			option := strings.TrimSpace(part)
			if option == "" {
				continue
			}
			lower := strings.ToLower(option)
			name := lower
			if idx := strings.IndexByte(name, '='); idx >= 0 {
				name = name[:idx]
			}
			if name == "rw" {
				return nil, fmt.Errorf("%w: mount option %q requests write access", ErrReadOnlyMountRequired, option)
			}
			if _, ok := seen[option]; ok {
				continue
			}
			seen[option] = struct{}{}
			out = append(out, option)
		}
	}
	return out, nil
}

func validateZeroCopyReadOnlyExport(export *qumulo.NFSExport, exportPath, snapshotPath string) error {
	if export == nil {
		return fmt.Errorf("%w: export %s is missing", ErrReadOnlyExportRequired, exportPath)
	}
	if export.ID == "" {
		return fmt.Errorf("%w: export %s has no stable ID", errVolumeIdentityChanged, exportPath)
	}
	if export.Description != zeroCopyExportOwnership {
		return fmt.Errorf("%w: export %s is not owned by this zero-copy driver", errVolumeIdentityChanged, exportPath)
	}
	if export.ExportPath == "" {
		return fmt.Errorf("%w: export %s has no export path", errVolumeIdentityChanged, exportPath)
	}
	if export.ExportPath != exportPath {
		return fmt.Errorf("%w: export %s resolved to %s", errVolumeIdentityChanged, exportPath, export.ExportPath)
	}
	if export.FSPath == "" {
		return fmt.Errorf("%w: export %s has no filesystem path", errVolumeIdentityChanged, exportPath)
	}
	if path.Clean(export.FSPath) != export.FSPath {
		return fmt.Errorf("%w: export filesystem path %q is not canonical", ErrUnsafeZeroCopyPath, export.FSPath)
	}
	if export.FSPath != snapshotPath {
		return fmt.Errorf("%w: export %s targets %s, expected snapshot path %s",
			errVolumeIdentityChanged, exportPath, export.FSPath, snapshotPath)
	}
	if len(export.Restrictions) == 0 {
		return fmt.Errorf("%w: export %s has no explicit read-only host restrictions", ErrReadOnlyExportRequired, exportPath)
	}
	for _, restriction := range export.Restrictions {
		if !restriction.ReadOnly {
			return fmt.Errorf("%w: export %s has a writable restriction", ErrReadOnlyExportRequired, exportPath)
		}
		if len(restriction.HostRestrictions) == 0 {
			return fmt.Errorf("%w: export %s has an unrestricted host rule", ErrReadOnlyExportRequired, exportPath)
		}
		if err := validateNetworkRules(restriction.HostRestrictions); err != nil {
			return fmt.Errorf("%w: export %s has invalid host restrictions: %v", ErrReadOnlyExportRequired, exportPath, err)
		}
		if !restriction.RequirePrivilegedPort {
			return fmt.Errorf("%w: export %s does not require a privileged source port", ErrReadOnlyExportRequired, exportPath)
		}
		switch restriction.RequiredAuthenticationMode {
		case qumulo.NFSAuthKRB5, qumulo.NFSAuthKRB5I, qumulo.NFSAuthKRB5P:
		default:
			return fmt.Errorf("%w: export %s does not require authenticated NFS access", ErrReadOnlyExportRequired, exportPath)
		}
		switch restriction.UserMapping {
		case qumulo.NFSMapRoot:
			if restriction.MapToUser == nil || restriction.MapToUser.IDValue == "" {
				return fmt.Errorf("%w: export %s root squash has no mapped user", ErrReadOnlyExportRequired, exportPath)
			}
		case qumulo.NFSMapAll:
			if restriction.MapToUser == nil || restriction.MapToGroup == nil || restriction.MapToUser.IDValue == "" || restriction.MapToGroup.IDValue == "" {
				return fmt.Errorf("%w: export %s all-user squash requires mapped user and group identities", ErrReadOnlyExportRequired, exportPath)
			}
		default:
			return fmt.Errorf("%w: export %s does not squash root or all users", ErrReadOnlyExportRequired, exportPath)
		}
	}
	return nil
}

func defaultZeroCopyExportPath(volumeID string) string {
	sum := sha256.Sum256([]byte(volumeID))
	return "/csi-zerocopy-" + hex.EncodeToString(sum[:8])
}

func resolveInstantForkRequest(req InstantForkRequest) (snapshotID, sourceDirID, destParentID, destName string, err error) {
	snapshotID = strings.TrimSpace(req.SnapshotID)
	if snapshotID == "" || strings.ContainsAny(snapshotID, "\x00\r\n") {
		return "", "", "", "", fmt.Errorf("%w: snapshot ID is required", errSnapshotIdentity)
	}
	sourceDirID, err = resolveAliasedField(req.SourceDirID, req.SourceDirectoryID, "source directory ID")
	if err != nil {
		return "", "", "", "", err
	}
	if sourceDirID == "" {
		return "", "", "", "", fmt.Errorf("%w: source directory ID is required", errSnapshotIdentity)
	}
	destParentID, err = resolveAliasedField(req.DestParentID, req.DestinationParentID, "destination parent ID")
	if err != nil {
		return "", "", "", "", err
	}
	if destParentID == "" {
		return "", "", "", "", fmt.Errorf("%w: destination parent ID is required", errSnapshotIdentity)
	}
	destName, err = resolveAliasedField(req.DestName, req.DestinationName, "destination name")
	if err != nil {
		return "", "", "", "", err
	}
	if destName == "" {
		return "", "", "", "", fmt.Errorf("%w: destination name is required", ErrUnsafeZeroCopyPath)
	}
	if !validFileIDToken(sourceDirID) {
		return "", "", "", "", fmt.Errorf("%w: source directory ID %q is invalid", errSnapshotIdentity, sourceDirID)
	}
	if !validFileIDToken(destParentID) {
		return "", "", "", "", fmt.Errorf("%w: destination parent ID %q is invalid", errSnapshotIdentity, destParentID)
	}
	if err := validateZeroCopyPathSegment(destName, "destination name"); err != nil {
		return "", "", "", "", err
	}
	return snapshotID, sourceDirID, destParentID, destName, nil
}

func resolveAliasedField(primary, alias, label string) (string, error) {
	if primary != "" && alias != "" && primary != alias {
		return "", fmt.Errorf("%w: conflicting %s values %q and %q", ErrUnsafeZeroCopyPath, label, primary, alias)
	}
	if primary != "" {
		return primary, nil
	}
	return alias, nil
}
