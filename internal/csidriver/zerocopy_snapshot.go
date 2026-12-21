package csidriver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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
	// ErrReadOnlyModeRequired reports a writable or unknown CSI access mode.
	ErrReadOnlyModeRequired = errors.New("zero-copy snapshot volumes require a read-only access mode")
	// ErrReadOnlyMountRequired reports a mount option that requests write access.
	ErrReadOnlyMountRequired = errors.New("zero-copy snapshot mounts cannot use writable mount options")
	// ErrReadOnlyExportRequired reports that the backing export is not read-only.
	ErrReadOnlyExportRequired = errors.New("zero-copy snapshot export is not read-only")
	// ErrUnsafeZeroCopyPath reports a non-canonical path or path traversal.
	ErrUnsafeZeroCopyPath = errors.New("unsafe zero-copy snapshot path")
)

const zeroCopyCleanupTimeout = 30 * time.Second

// SnapshotPin is a durable retention record tying a snapshot to the zero-copy
// volume that mounts it. A pin must exist before a zero-copy volume is
// returned to its caller and may only be removed by that volume's deletion.
type SnapshotPin struct {
	ID         string `json:"id,omitempty"`
	PinID      string `json:"pin_id,omitempty"`
	SnapshotID string `json:"snapshot_id"`
	VolumeID   string `json:"volume_id"`
	ExportPath string `json:"export_path,omitempty"`
}

func snapshotPinID(pin SnapshotPin) string {
	if pin.ID != "" {
		return pin.ID
	}
	return pin.PinID
}

// ZeroCopySnapshotBackend is the narrow storage contract needed for read-only
// zero-copy snapshot volumes. Implementations must make CreatePin idempotent
// and atomic per (SnapshotID, VolumeID), and ListPins must fail rather than
// return an incomplete list.
type ZeroCopySnapshotBackend interface {
	GetSnapshot(ctx context.Context, snapshotID string) (*qumulo.Snapshot, error)
	FileAttributes(ctx context.Context, fsPath string) (*qumulo.FileAttributes, error)
	// EnsureROExport creates or reconciles a dedicated read-only NFS export
	// for fsPath and returns the canonical export path.
	EnsureROExport(ctx context.Context, exportPath, fsPath string) (string, error)
	GetExport(ctx context.Context, exportPath string) (*qumulo.NFSExport, error)
	CreatePin(ctx context.Context, pin SnapshotPin) (*SnapshotPin, error)
	DeletePin(ctx context.Context, pinID string) error
	ListPins(ctx context.Context, snapshotID string) ([]SnapshotPin, error)
}

// ZeroCopyTreeCloneBackend is an optional capability interface. Backends that
// cannot perform server-side tree-clone either do not implement it or return
// ErrTreeCloneUnsupported from TreeClone.
type ZeroCopyTreeCloneBackend interface {
	TreeClone(ctx context.Context, snapshotID, sourceDirID, destParentID, destName string) error
}

// TreeCloneBackend is an alias kept for callers that use the shorter name.
type TreeCloneBackend = ZeroCopyTreeCloneBackend

// ZeroCopyExportCleaner is an optional capability interface used to remove a
// dedicated read-only export when a zero-copy volume is deleted. Implementations
// must only remove exports that belong to the zero-copy volume.
type ZeroCopyExportCleaner interface {
	DeleteROExport(ctx context.Context, exportPath string) error
}

type zeroCopyExportDeleter interface {
	DeleteExport(ctx context.Context, exportPath string) error
}

func (m *ZeroCopySnapshotManager) deleteZeroCopyExport(ctx context.Context, exportPath string) error {
	if exportPath == "" {
		return nil
	}
	if cleaner, ok := m.backend.(ZeroCopyExportCleaner); ok {
		return cleaner.DeleteROExport(ctx, exportPath)
	}
	if cleaner, ok := m.backend.(zeroCopyExportDeleter); ok {
		return cleaner.DeleteExport(ctx, exportPath)
	}
	return nil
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
	MountOptions              []string
	VolumeCapabilities        []*csi.VolumeCapability
	Capabilities              []*csi.VolumeCapability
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
	SourceDirectoryID string   `json:"source_directory_id,omitempty"`
	ExportCreated     bool     `json:"export_created,omitempty"`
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

// ValidateReadOnlyCapabilities enforces that every requested capability uses a
// strictly read-only access mode. Empty, nil or unknown modes are rejected, as
// are every writable mode (including RWO, RWX and single-writer modes).
func ValidateReadOnlyCapabilities(caps []*csi.VolumeCapability) error {
	if len(caps) == 0 {
		return fmt.Errorf("%w: at least one read-only volume capability is required", ErrReadOnlyModeRequired)
	}
	for i, capability := range caps {
		if capability == nil {
			return fmt.Errorf("%w: capability %d is nil", ErrReadOnlyModeRequired, i)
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
	if len(caps) > 0 {
		if err := ValidateReadOnlyCapabilities(caps); err != nil {
			return nil, err
		}
	}
	mountOptions, err := sanitizeReadOnlyMountOptions(req.MountOptions)
	if err != nil {
		return nil, err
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

	exportPath := req.ExportPath
	if exportPath == "" {
		exportPath = defaultZeroCopyExportPath(req.VolumeID)
	}
	if err := validateZeroCopyFSPath(exportPath, "export path"); err != nil {
		return nil, err
	}

	// Create the durable pin before any export exists or the volume can be
	// returned. DeleteSnapshot checks this pin and fails closed while it is set.
	pin, err := m.backend.CreatePin(ctx, SnapshotPin{
		SnapshotID: req.SnapshotID,
		VolumeID:   req.VolumeID,
		ExportPath: exportPath,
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
	if createdPin.SnapshotID == "" {
		createdPin.SnapshotID = req.SnapshotID
	}
	if createdPin.VolumeID == "" {
		createdPin.VolumeID = req.VolumeID
	}
	if createdPin.SnapshotID != req.SnapshotID || createdPin.VolumeID != req.VolumeID {
		return nil, m.rollbackProvisionPin(ctx, pinID, fmt.Errorf(
			"create retention pin for snapshot %s: backend returned a pin for snapshot %s volume %s",
			req.SnapshotID, createdPin.SnapshotID, createdPin.VolumeID))
	}

	actualExportPath, err := m.backend.EnsureROExport(ctx, exportPath, snapshotPath)
	if err != nil {
		return nil, m.rollbackProvision(ctx, "", pinID, fmt.Errorf("ensure read-only export %s: %w", exportPath, err))
	}
	if actualExportPath == "" {
		actualExportPath = exportPath
	}
	if err := validateZeroCopyFSPath(actualExportPath, "export path"); err != nil {
		return nil, m.rollbackProvision(ctx, actualExportPath, pinID, err)
	}
	export, err := m.backend.GetExport(ctx, actualExportPath)
	if err != nil {
		return nil, m.rollbackProvision(ctx, actualExportPath, pinID, fmt.Errorf("verify read-only export %s: %w", actualExportPath, err))
	}
	if err := validateZeroCopyReadOnlyExport(export, actualExportPath, snapshotPath); err != nil {
		return nil, m.rollbackProvision(ctx, actualExportPath, pinID, err)
	}

	return &ZeroCopyVolume{
		VolumeID:          req.VolumeID,
		ReadOnly:          true,
		ExportPath:        actualExportPath,
		SnapshotPath:      snapshotPath,
		MountOptions:      mountOptions,
		SnapshotID:        req.SnapshotID,
		PinID:             pinID,
		SourceDirectoryID: expectedSourceDir,
		ExportCreated:     true,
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
	if vol.ExportPath != "" {
		if err := m.deleteZeroCopyExport(ctx, vol.ExportPath); err != nil {
			return fmt.Errorf("delete zero-copy read-only export %s: %w", vol.ExportPath, err)
		}
	}

	pinID := vol.PinID
	if pinID == "" && vol.SnapshotID != "" && vol.VolumeID != "" {
		pins, err := m.backend.ListPins(ctx, vol.SnapshotID)
		if err != nil {
			return fmt.Errorf("find retention pin for zero-copy volume %s: %w", vol.VolumeID, err)
		}
		for _, pin := range pins {
			if pin.VolumeID == vol.VolumeID && snapshotPinID(pin) != "" {
				pinID = snapshotPinID(pin)
				break
			}
		}
	}
	if pinID == "" {
		return nil
	}
	if err := m.backend.DeletePin(ctx, pinID); err != nil {
		return fmt.Errorf("delete retention pin %s for zero-copy volume %s: %w", pinID, vol.VolumeID, err)
	}
	return nil
}

// CanDeleteSnapshot fails closed with ErrSnapshotPinned while any zero-copy
// volume still holds a retention pin on snapshotID. Backend listing failures
// are also returned so callers never mistake an unreadable pin set for "none".
func (m *ZeroCopySnapshotManager) CanDeleteSnapshot(ctx context.Context, snapshotID string) error {
	if m == nil || m.backend == nil {
		return errors.New("zero-copy snapshot backend is unavailable")
	}
	if strings.TrimSpace(snapshotID) == "" || strings.ContainsAny(snapshotID, "\x00\r\n") {
		return fmt.Errorf("%w: snapshot ID is required", errSnapshotIdentity)
	}
	pins, err := m.backend.ListPins(ctx, snapshotID)
	if err != nil {
		return fmt.Errorf("cannot verify zero-copy pins for snapshot %s: %w", snapshotID, err)
	}
	for _, pin := range pins {
		if pin.SnapshotID == "" || pin.SnapshotID == snapshotID {
			return fmt.Errorf("%w: snapshot %s", ErrSnapshotPinned, snapshotID)
		}
	}
	return nil
}

// TryInstantFork invokes server-side TreeClone when the backend implements it.
// Missing support or an ErrTreeCloneUnsupported response both return
// (nil, ErrTreeCloneUnsupported) so callers can fall back cleanly to the
// checkpointed writable restore path.
func (m *ZeroCopySnapshotManager) TryInstantFork(ctx context.Context, req InstantForkRequest) (*InstantForkResult, error) {
	if m == nil || m.backend == nil {
		return nil, errors.New("zero-copy snapshot backend is unavailable")
	}
	cloner, ok := m.backend.(ZeroCopyTreeCloneBackend)
	if !ok {
		return nil, ErrTreeCloneUnsupported
	}
	snapshotID, sourceDirID, destParentID, destName, err := resolveInstantForkRequest(req)
	if err != nil {
		return nil, err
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

func (m *ZeroCopySnapshotManager) rollbackProvisionPin(ctx context.Context, pinID string, cause error) error {
	return m.rollbackProvision(ctx, "", pinID, cause)
}

func (m *ZeroCopySnapshotManager) rollbackProvision(ctx context.Context, exportPath, pinID string, cause error) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), zeroCopyCleanupTimeout)
	defer cancel()
	var cleanupErrs []error
	if exportPath != "" {
		if err := m.deleteZeroCopyExport(cleanupCtx, exportPath); err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("delete export %s: %w", exportPath, err))
		}
	}
	if err := m.backend.DeletePin(cleanupCtx, pinID); err != nil {
		cleanupErrs = append(cleanupErrs, fmt.Errorf("delete retention pin %s: %w", pinID, err))
	}
	if len(cleanupErrs) > 0 {
		return fmt.Errorf("%w; rollback cleanup failed: %v", cause, errors.Join(cleanupErrs...))
	}
	return cause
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
	if export.ExportPath != "" && export.ExportPath != exportPath {
		return fmt.Errorf("%w: export %s resolved to %s", errVolumeIdentityChanged, exportPath, export.ExportPath)
	}
	if export.FSPath != "" && path.Clean(export.FSPath) != export.FSPath {
		return fmt.Errorf("%w: export filesystem path %q is not canonical", ErrUnsafeZeroCopyPath, export.FSPath)
	}
	if export.FSPath != "" && export.FSPath != snapshotPath {
		return fmt.Errorf("%w: export %s targets %s, expected snapshot path %s",
			errVolumeIdentityChanged, exportPath, export.FSPath, snapshotPath)
	}
	for _, restriction := range export.Restrictions {
		if !restriction.ReadOnly {
			return fmt.Errorf("%w: export %s has a writable restriction", ErrReadOnlyExportRequired, exportPath)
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
	destParentID, err = resolveAliasedField(req.DestParentID, req.DestinationParentID, "destination parent ID")
	if err != nil {
		return "", "", "", "", err
	}
	destName, err = resolveAliasedField(req.DestName, req.DestinationName, "destination name")
	if err != nil {
		return "", "", "", "", err
	}
	if sourceDirID != "" && !validFileIDToken(sourceDirID) {
		return "", "", "", "", fmt.Errorf("%w: source directory ID %q is invalid", errSnapshotIdentity, sourceDirID)
	}
	if destParentID != "" && !validFileIDToken(destParentID) {
		return "", "", "", "", fmt.Errorf("%w: destination parent ID %q is invalid", errSnapshotIdentity, destParentID)
	}
	if destName != "" {
		if err := validateZeroCopyPathSegment(destName, "destination name"); err != nil {
			return "", "", "", "", err
		}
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
