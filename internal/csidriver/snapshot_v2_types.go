package csidriver

import "time"

// RestoreVerifyMode controls how the checkpointed writable restore engine
// verifies restored file data integrity.
type RestoreVerifyMode string

const (
	// VerifyModeSampled verifies exact file size, metadata, POSIX-equivalent
	// ACLs, and deterministic bounded head/middle/tail byte ranges (default).
	VerifyModeSampled RestoreVerifyMode = "sampled"
	// VerifyModeChecksum computes streaming SHA-256 digests during copy to
	// avoid a second 100% readback pass while verifying every byte transferred.
	VerifyModeChecksum RestoreVerifyMode = "checksum"
	// VerifyModeFull performs full 100% byte-for-byte readback verification
	// (strict compliance opt-in).
	VerifyModeFull RestoreVerifyMode = "full"
)

// CheckpointedCompletedFile binds a completed destination file to the exact
// parent, name, type, metadata, and change version observed when the file was
// verified. Resuming compares this binding before trusting the checkpoint.
type CheckpointedCompletedFile struct {
	FileID   string `json:"file_id"`
	ParentID string `json:"parent_id"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Size     int64  `json:"size"`
	Mode     string `json:"mode"`
	Owner    string `json:"owner"`
	Group    string `json:"group"`
	Version  string `json:"version"`
	SHA256   string `json:"sha256,omitempty"`
}

// RestoreCheckpoint records resumable progress for a writable snapshot restore.
// Generation identifies one incarnation of the checkpoint key; it changes
// whenever a deleted key is recreated so stale writers cannot resurrect or
// overwrite a newer checkpoint.
type RestoreCheckpoint struct {
	RestoreID         string                               `json:"restore_id"`
	Generation        string                               `json:"generation"`
	SnapshotID        string                               `json:"snapshot_id"`
	SourceDirID       string                               `json:"source_dir_id"`
	DestDirID         string                               `json:"dest_dir_id"`
	VerifyMode        RestoreVerifyMode                    `json:"verify_mode"`
	CompletedFiles    map[string]string                    `json:"completed_files,omitempty"`
	CompletedFileInfo map[string]CheckpointedCompletedFile `json:"completed_file_info,omitempty"`
	BytesRestored     int64                                `json:"bytes_restored"`
	FilesRestored     int64                                `json:"files_restored"`
	Revision          int64                                `json:"revision"`
	UpdatedAt         time.Time                            `json:"updated_at"`
}

// SnapshotFenceState tracks the lifecycle fence on a source volume directory.
type SnapshotFenceState string

const (
	FenceStateActive       SnapshotFenceState = "active"
	FenceStateSnapshotting SnapshotFenceState = "snapshotting"
	FenceStateDeleting     SnapshotFenceState = "deleting"
)
