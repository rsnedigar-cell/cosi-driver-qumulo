package csidriver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// ErrCheckpointConflict reports that a checkpoint SaveCheckpoint call used a
// stale Revision and lost an optimistic compare-and-swap race.
var ErrCheckpointConflict = errors.New("restore checkpoint revision conflict")

const (
	// DefaultCheckpointMaxWorkers bounds concurrent file copy/verify tasks.
	DefaultCheckpointMaxWorkers = 8
	// DefaultSampleChunkBytes bounds each sampled verification range.
	DefaultSampleChunkBytes = 64 << 10
	// DefaultCheckpointEveryN persists the checkpoint every N completed files.
	DefaultCheckpointEveryN = 16
)

// CheckpointStore persists resumable restore progress.
//
// LoadCheckpoint returns (nil, nil) when restoreID has no checkpoint yet.
// SaveCheckpoint treats cp.Revision as the revision being replaced (zero for a
// new checkpoint, which must also carry an empty Generation). On creation the
// store assigns a unique Generation. Updates require both the stored Generation
// and Revision to match. On success the store advances cp.Revision (and
// cp.Generation on creation) to the persisted values; on a stale or mismatched
// write it returns an error wrapping ErrCheckpointConflict without modifying
// stored state.
//
// DeleteCheckpoint accepts either the legacy (ctx, restoreID) form or the
// guarded (ctx, restoreID, generation, revision) form (or a *RestoreCheckpoint
// carrying the expected generation and revision). Guarded deletes require both
// values to match the stored checkpoint.
type CheckpointStore interface {
	LoadCheckpoint(ctx context.Context, restoreID string) (*RestoreCheckpoint, error)
	SaveCheckpoint(ctx context.Context, cp *RestoreCheckpoint) error
	DeleteCheckpoint(ctx context.Context, args ...any) error
}

// CheckpointedEntry is one directory entry returned by ListEntries. Type uses
// the Core FS_FILE_TYPE_* values (the common "file" and "directory" aliases
// are accepted too). SHA256, when set, must be a valid 64-character lowercase
// hex SHA-256 digest of the snapshot file contents; when absent the engine
// computes the expected digest from the snapshot before comparing CopyFile's
// destination-confirmed streaming digest.
type CheckpointedEntry struct {
	Name   string
	Type   string
	ID     string
	Size   int64
	Mode   string
	Owner  string
	Group  string
	SHA256 string
}

// CheckpointedDestStat is the destination metadata observed for a file,
// including its actual parent/name/type and a change version (changeVersion,
// ETag, or equivalent) that changes whenever content, metadata, or placement
// changes.
type CheckpointedDestStat struct {
	FileID   string
	ParentID string
	Name     string
	Type     string
	Size     int64
	Mode     string
	Owner    string
	Group    string
	Version  string
}

// CheckpointedRestoreIO is the narrow filesystem surface of the checkpointed
// restore engine. All destination objects are addressed by ID, never by path.
//
// EnsureDir must be idempotent: resuming a checkpoint may ask to ensure a
// directory that was created before the process stopped, and must return its
// existing destination ID. CopyFile copies srcFile into a new owned temporary
// file under destParentID and never publishes the final name; it streams a
// destination-confirmed SHA-256 digest of the bytes copied. CommitFile
// atomically renames that verified temporary file to parent/name, replacing an
// uncheckpointed destination file if one exists. RemoveFile discards an owned
// temporary file.
type CheckpointedRestoreIO interface {
	ListEntries(ctx context.Context, snapshotID, dirID string) ([]CheckpointedEntry, error)
	EnsureDir(ctx context.Context, parentID, name, mode, owner, group string) (string, error)
	CopyFile(ctx context.Context, snapshotID string, srcFile CheckpointedEntry, destParentID string) (tempFileID string, bytesCopied int64, streamSHA256 string, err error)
	CommitFile(ctx context.Context, tempFileID, destParentID, name string) (destFileID string, err error)
	RemoveFile(ctx context.Context, fileID string) error
	ReadRange(ctx context.Context, snapshotID, fileID string, offset, length int64) ([]byte, error)
	StatDest(ctx context.Context, fileID string) (CheckpointedDestStat, error)
	VerifyPOSIXACL(ctx context.Context, fileID, mode, owner, group string) error
}

// CheckpointedRestoreTempSweeper is an optional IO capability that removes
// staged temporary files left in a destination directory by a canceled or
// crashed restore. The engine invokes it on resume (and before walking each
// destination directory) using a detached bounded cleanup context.
type CheckpointedRestoreTempSweeper interface {
	SweepTempFiles(ctx context.Context, parentID string) error
}

const checkpointCleanupTimeout = 10 * time.Second

// CheckpointedRestoreConfig configures a CheckpointedRestoreEngine. Zero
// values select the defaults.
type CheckpointedRestoreConfig struct {
	MaxWorkers       int
	SampleChunkBytes int64
	VerifyMode       RestoreVerifyMode
	CheckpointEveryN int
	Gate             func() error
}

func (c CheckpointedRestoreConfig) normalized() (CheckpointedRestoreConfig, error) {
	if c.MaxWorkers <= 0 {
		c.MaxWorkers = DefaultCheckpointMaxWorkers
	}
	if c.SampleChunkBytes <= 0 {
		c.SampleChunkBytes = DefaultSampleChunkBytes
	}
	if c.CheckpointEveryN <= 0 {
		c.CheckpointEveryN = DefaultCheckpointEveryN
	}
	if c.VerifyMode == "" {
		c.VerifyMode = VerifyModeSampled
	}
	switch c.VerifyMode {
	case VerifyModeSampled, VerifyModeChecksum, VerifyModeFull:
	default:
		return c, fmt.Errorf("%w: unsupported restore verify mode %q", errRestoreIncomplete, c.VerifyMode)
	}
	return c, nil
}

// CheckpointedRestoreRequest identifies one writable restore. RestoreID is the
// checkpoint key; resuming after a crash requires the same request identity and
// verification mode.
type CheckpointedRestoreRequest struct {
	RestoreID     string
	SnapshotID    string
	SourceDirID   string
	DestDirID     string
	DestPath      string
	CapacityLimit int64
}

// CheckpointedRestoreResult summarizes a completed (possibly resumed)
// checkpointed restore.
type CheckpointedRestoreResult struct {
	RestoreID      string
	SnapshotID     string
	SourceDirID    string
	DestDirID      string
	VerifyMode     RestoreVerifyMode
	CompletedFiles map[string]string
	FilesRestored  int64
	BytesRestored  int64
	FilesCopied    int64
	BytesCopied    int64
	FilesSkipped   int64
	Revision       int64
	Resumed        bool
}

// MemoryCheckpointStore is a thread-safe in-memory CheckpointStore for tests
// and non-persistent controller use.
type MemoryCheckpointStore struct {
	mu          sync.Mutex
	checkpoints map[string]*RestoreCheckpoint
	testOnly    bool
}

// NewMemoryCheckpointStore returns an empty in-memory checkpoint store.
// Production constructors refuse it unless explicitly test-marked; use
// NewTestMemoryCheckpointStore in tests or NewFileCheckpointStore for shared
// state across controller replicas.
func NewMemoryCheckpointStore() *MemoryCheckpointStore {
	return &MemoryCheckpointStore{checkpoints: map[string]*RestoreCheckpoint{}}
}

// NewTestMemoryCheckpointStore returns a MemoryCheckpointStore explicitly
// marked for test-only use.
func NewTestMemoryCheckpointStore() *MemoryCheckpointStore {
	s := NewMemoryCheckpointStore()
	s.testOnly = true
	return s
}

func (m *MemoryCheckpointStore) MarkTestOnly() *MemoryCheckpointStore {
	m.testOnly = true
	return m
}

func (m *MemoryCheckpointStore) isTestOnlyStore() bool { return m != nil && m.testOnly }

var _ CheckpointStore = (*MemoryCheckpointStore)(nil)

func cloneRestoreCheckpoint(cp *RestoreCheckpoint) *RestoreCheckpoint {
	if cp == nil {
		return nil
	}
	out := *cp
	if cp.CompletedFiles != nil {
		out.CompletedFiles = make(map[string]string, len(cp.CompletedFiles))
		for k, v := range cp.CompletedFiles {
			out.CompletedFiles[k] = v
		}
	}
	if cp.CompletedFileInfo != nil {
		out.CompletedFileInfo = make(map[string]CheckpointedCompletedFile, len(cp.CompletedFileInfo))
		for k, v := range cp.CompletedFileInfo {
			out.CompletedFileInfo[k] = v
		}
	}
	return &out
}

func newCheckpointGeneration() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate checkpoint generation: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func (m *MemoryCheckpointStore) LoadCheckpoint(ctx context.Context, restoreID string) (*RestoreCheckpoint, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp, ok := m.checkpoints[restoreID]
	if !ok {
		return nil, nil
	}
	return cloneRestoreCheckpoint(cp), nil
}

func (m *MemoryCheckpointStore) SaveCheckpoint(ctx context.Context, cp *RestoreCheckpoint) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if cp == nil || cp.RestoreID == "" {
		return fmt.Errorf("%w: checkpoint has no restore ID", errRestoreIncomplete)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.checkpoints == nil {
		m.checkpoints = map[string]*RestoreCheckpoint{}
	}
	existing, ok := m.checkpoints[cp.RestoreID]
	if !ok {
		// Initial creation must be unconditional: Revision must be zero and
		// no caller-supplied Generation is accepted, so a stale writer can
		// never resurrect a deleted checkpoint under its old identity.
		if cp.Revision != 0 || cp.Generation != "" {
			return ErrCheckpointConflict
		}
		gen, err := newCheckpointGeneration()
		if err != nil {
			return err
		}
		stored := cloneRestoreCheckpoint(cp)
		stored.Generation = gen
		stored.Revision = 1
		m.checkpoints[cp.RestoreID] = stored
		cp.Generation = gen
		cp.Revision = 1
		return nil
	}
	if cp.Generation == "" || cp.Generation != existing.Generation || cp.Revision != existing.Revision {
		return ErrCheckpointConflict
	}
	nextRevision := existing.Revision + 1
	stored := cloneRestoreCheckpoint(cp)
	stored.Generation = existing.Generation
	stored.Revision = nextRevision
	m.checkpoints[cp.RestoreID] = stored
	cp.Generation = existing.Generation
	cp.Revision = nextRevision
	return nil
}

func checkpointDeleteArgs(args []any) (restoreID, generation string, revision int64, guarded bool, err error) {
	if len(args) == 0 {
		return "", "", 0, false, fmt.Errorf("%w: delete checkpoint requires a restore ID", errRestoreIncomplete)
	}
	if id, ok := args[0].(string); ok {
		restoreID = id
		args = args[1:]
	} else if cp, ok := args[0].(*RestoreCheckpoint); ok && cp != nil {
		restoreID = cp.RestoreID
		generation, revision, guarded = cp.Generation, cp.Revision, true
		args = args[1:]
	} else if cp, ok := args[0].(RestoreCheckpoint); ok {
		restoreID = cp.RestoreID
		generation, revision, guarded = cp.Generation, cp.Revision, true
		args = args[1:]
	} else {
		return "", "", 0, false, fmt.Errorf("%w: invalid delete checkpoint identity", errRestoreIncomplete)
	}
	if restoreID == "" {
		return "", "", 0, false, fmt.Errorf("%w: delete checkpoint requires a restore ID", errRestoreIncomplete)
	}
	switch len(args) {
	case 0:
		return restoreID, generation, revision, guarded, nil
	case 1:
		cp, ok := args[0].(*RestoreCheckpoint)
		if !ok || cp == nil {
			if val, ok := args[0].(RestoreCheckpoint); ok {
				cp = &val
			} else {
				return "", "", 0, false, fmt.Errorf("%w: invalid delete checkpoint guard", errRestoreIncomplete)
			}
		}
		return restoreID, cp.Generation, cp.Revision, true, nil
	case 2:
		gen, ok := args[0].(string)
		if !ok {
			return "", "", 0, false, fmt.Errorf("%w: invalid delete checkpoint generation", errRestoreIncomplete)
		}
		switch v := args[1].(type) {
		case int64:
			return restoreID, gen, v, true, nil
		case int:
			return restoreID, gen, int64(v), true, nil
		case int32:
			return restoreID, gen, int64(v), true, nil
		default:
			return "", "", 0, false, fmt.Errorf("%w: invalid delete checkpoint revision", errRestoreIncomplete)
		}
	default:
		return "", "", 0, false, fmt.Errorf("%w: invalid delete checkpoint guard", errRestoreIncomplete)
	}
}

func (m *MemoryCheckpointStore) DeleteCheckpoint(ctx context.Context, args ...any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	restoreID, generation, revision, guarded, err := checkpointDeleteArgs(args)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if guarded {
		existing, ok := m.checkpoints[restoreID]
		if !ok || existing.Generation != generation || existing.Revision != revision {
			return ErrCheckpointConflict
		}
	}
	delete(m.checkpoints, restoreID)
	return nil
}

// CheckpointedRestoreEngine performs resumable, checkpointed writable restores.
type CheckpointedRestoreEngine struct {
	Store  CheckpointStore
	IO     CheckpointedRestoreIO
	Config CheckpointedRestoreConfig
}

// NewCheckpointedRestoreEngine constructs an engine with the supplied
// dependencies and configuration.
func NewCheckpointedRestoreEngine(store CheckpointStore, io CheckpointedRestoreIO, cfg CheckpointedRestoreConfig) *CheckpointedRestoreEngine {
	if marker, ok := store.(interface{ isTestOnlyStore() bool }); ok && !marker.isTestOnlyStore() {
		// Process-local checkpoints cannot be resumed by another controller
		// replica or after a restart. Refuse unless explicitly test-marked.
		store = nil
	}
	return &CheckpointedRestoreEngine{Store: store, IO: io, Config: cfg}
}

type checkpointedRestoreRun struct {
	store CheckpointStore
	io    CheckpointedRestoreIO
	cfg   CheckpointedRestoreConfig
	req   CheckpointedRestoreRequest
	cp    *RestoreCheckpoint

	cpMu              sync.Mutex
	dirty             bool
	sinceCheckpoint   int
	skipped           int64
	gateMu            sync.Mutex
	gateErr           error
	errMu             sync.Mutex
	firstErr          error
	cancel            context.CancelFunc
	wg                sync.WaitGroup
	sem               chan struct{}
	snapshotBytes     int64
	seenSourceEntries map[string]string
}

func (e *CheckpointedRestoreEngine) Restore(ctx context.Context, req CheckpointedRestoreRequest) (*CheckpointedRestoreResult, error) {
	if e == nil || e.Store == nil || e.IO == nil {
		return nil, fmt.Errorf("checkpointed restore engine is not configured")
	}
	cfg, err := e.Config.normalized()
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.RestoreID == "" || req.SnapshotID == "" || !validFileIDToken(req.SourceDirID) || !validFileIDToken(req.DestDirID) {
		return nil, fmt.Errorf("%w: invalid checkpointed restore identity", errRestoreIncomplete)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	existing, err := e.Store.LoadCheckpoint(runCtx, req.RestoreID)
	if err != nil {
		return nil, fmt.Errorf("load restore checkpoint: %w", err)
	}
	resumed := existing != nil
	repairedVerifyMode := false
	cp := cloneRestoreCheckpoint(existing)
	if cp == nil {
		cp = &RestoreCheckpoint{
			RestoreID:      req.RestoreID,
			SnapshotID:     req.SnapshotID,
			SourceDirID:    req.SourceDirID,
			DestDirID:      req.DestDirID,
			VerifyMode:     cfg.VerifyMode,
			CompletedFiles: map[string]string{},
			UpdatedAt:      time.Now().UTC(),
		}
	} else {
		if cp.RestoreID == "" {
			cp.RestoreID = req.RestoreID
		}
		if cp.RestoreID != req.RestoreID || cp.SnapshotID != req.SnapshotID ||
			cp.SourceDirID != req.SourceDirID || cp.DestDirID != req.DestDirID {
			return nil, fmt.Errorf("%w: restore checkpoint identity does not match request", errRestoreIncomplete)
		}
		if !validFileIDToken(cp.Generation) {
			return nil, fmt.Errorf("%w: restore checkpoint has no usable generation", errRestoreIncomplete)
		}
		if cp.VerifyMode == "" {
			// A checkpoint without a recorded mode cannot claim that prior
			// completed files were verified; adopt the requested mode and
			// re-run the selected verifier for every resumed completed file.
			cp.VerifyMode = cfg.VerifyMode
			repairedVerifyMode = true
		} else if cp.VerifyMode != cfg.VerifyMode {
			return nil, fmt.Errorf("%w: restore checkpoint verify mode %q differs from requested %q", errRestoreIncomplete, cp.VerifyMode, cfg.VerifyMode)
		}
		if cp.Revision <= 0 || cp.FilesRestored < 0 || cp.BytesRestored < 0 {
			return nil, fmt.Errorf("%w: restore checkpoint has invalid counters", errRestoreIncomplete)
		}
		if cp.CompletedFiles == nil {
			cp.CompletedFiles = map[string]string{}
		}
		for src, dst := range cp.CompletedFiles {
			if !validFileIDToken(src) || !validFileIDToken(dst) {
				return nil, fmt.Errorf("%w: restore checkpoint has invalid completed file entry", errRestoreIncomplete)
			}
			if binding, ok := cp.CompletedFileInfo[src]; ok {
				if binding.FileID != dst || !validFileIDToken(binding.FileID) || !validFileIDToken(binding.ParentID) ||
					!restorableName(binding.Name) || binding.Size < 0 {
					return nil, fmt.Errorf("%w: restore checkpoint has invalid completed file binding", errRestoreIncomplete)
				}
				file, dir := checkpointEntryKind(binding.Type)
				if !file || dir {
					return nil, fmt.Errorf("%w: restore checkpoint binding for %s has invalid type %q", errRestoreIncomplete, src, binding.Type)
				}
				if binding.SHA256 != "" && !isLowerHex(binding.SHA256, 64) {
					return nil, fmt.Errorf("%w: restore checkpoint binding for %s has malformed SHA-256 digest", errRestoreIncomplete, src)
				}
			}
		}
		for src := range cp.CompletedFileInfo {
			if _, ok := cp.CompletedFiles[src]; !ok {
				return nil, fmt.Errorf("%w: restore checkpoint has binding for incomplete file", errRestoreIncomplete)
			}
		}
	}
	loadedFiles := cp.FilesRestored
	loadedBytes := cp.BytesRestored

	r := &checkpointedRestoreRun{
		store:             e.Store,
		io:                e.IO,
		cfg:               cfg,
		req:               req,
		cp:                cp,
		dirty:             !resumed || repairedVerifyMode,
		cancel:            cancel,
		sem:               make(chan struct{}, cfg.MaxWorkers),
		seenSourceEntries: map[string]string{},
	}
	if !resumed {
		cp.VerifyMode = cfg.VerifyMode
	}
	if err := r.checkGate(runCtx); err != nil {
		return nil, err
	}
	walkErr := r.walk(runCtx, req.SourceDirID, req.DestDirID, checkpointDestPath(req))
	if walkErr != nil {
		r.fail(walkErr)
	}
	r.wg.Wait()
	if err := r.firstError(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	r.cpMu.Lock()
	defer r.cpMu.Unlock()
	if r.dirty {
		if err := r.saveCheckpointLocked(runCtx); err != nil {
			return nil, err
		}
	}
	completed := make(map[string]string, len(r.cp.CompletedFiles))
	for k, v := range r.cp.CompletedFiles {
		completed[k] = v
	}
	result := &CheckpointedRestoreResult{
		RestoreID:      r.cp.RestoreID,
		SnapshotID:     r.cp.SnapshotID,
		SourceDirID:    r.cp.SourceDirID,
		DestDirID:      r.cp.DestDirID,
		VerifyMode:     r.cp.VerifyMode,
		CompletedFiles: completed,
		FilesRestored:  r.cp.FilesRestored,
		BytesRestored:  r.cp.BytesRestored,
		FilesCopied:    r.cp.FilesRestored - loadedFiles,
		BytesCopied:    r.cp.BytesRestored - loadedBytes,
		FilesSkipped:   r.skipped,
		Revision:       r.cp.Revision,
		Resumed:        resumed,
	}
	return result, nil
}

func checkpointDestPath(req CheckpointedRestoreRequest) string {
	if req.DestPath == "" {
		return "/"
	}
	return req.DestPath
}

func joinCheckpointPath(parent, name string) string {
	if parent == "" || parent == "/" {
		return "/" + name
	}
	return strings.TrimRight(parent, "/") + "/" + name
}

func (r *checkpointedRestoreRun) fail(err error) {
	if err == nil {
		return
	}
	r.errMu.Lock()
	if r.firstErr == nil {
		r.firstErr = err
		if r.cancel != nil {
			r.cancel()
		}
	}
	r.errMu.Unlock()
}

func (r *checkpointedRestoreRun) firstError() error {
	r.errMu.Lock()
	defer r.errMu.Unlock()
	if r.firstErr != nil && errors.Is(r.firstErr, context.Canceled) {
		if err := r.recordedGateError(); err != nil {
			return err
		}
	}
	return r.firstErr
}

func (r *checkpointedRestoreRun) recordedGateError() error {
	r.gateMu.Lock()
	defer r.gateMu.Unlock()
	return r.gateErr
}

func (r *checkpointedRestoreRun) checkGate(ctx context.Context) error {
	// A recorded gate failure cancels runCtx. Report the gate error itself
	// rather than the context.Canceled it caused, so callers can tell an
	// ownership/fence loss apart from a caller cancellation.
	if err := r.recordedGateError(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.cfg.Gate == nil {
		return nil
	}
	r.gateMu.Lock()
	defer r.gateMu.Unlock()
	if r.gateErr != nil {
		return r.gateErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := r.cfg.Gate(); err != nil {
		r.gateErr = fmt.Errorf("restore gate: %w", err)
		if r.cancel != nil {
			r.cancel()
		}
		return r.gateErr
	}
	return nil
}

// beforeMutation enforces ownership and cancellation immediately before every
// backend mutation.
func (r *checkpointedRestoreRun) beforeMutation(ctx context.Context) error {
	if err := r.checkGate(ctx); err != nil {
		return err
	}
	return ctx.Err()
}

// saveCheckpointLocked persists the checkpoint via optimistic CAS. The caller
// holds cpMu.
func (r *checkpointedRestoreRun) saveCheckpointLocked(ctx context.Context) error {
	snapshot := cloneRestoreCheckpoint(r.cp)
	snapshot.UpdatedAt = time.Now().UTC()
	r.cp.UpdatedAt = snapshot.UpdatedAt
	if err := r.beforeMutation(ctx); err != nil {
		return err
	}
	if err := r.store.SaveCheckpoint(ctx, snapshot); err != nil {
		return fmt.Errorf("save restore checkpoint: %w", err)
	}
	if snapshot.Generation == "" || snapshot.Revision <= 0 {
		return fmt.Errorf("%w: checkpoint store did not assign generation and revision", errRestoreIncomplete)
	}
	r.cp.Generation = snapshot.Generation
	r.cp.Revision = snapshot.Revision
	r.dirty = false
	r.sinceCheckpoint = 0
	return nil
}

func checkpointEntryKind(entryType string) (file, dir bool) {
	switch strings.ToLower(strings.TrimSpace(entryType)) {
	case "fs_file_type_file", "file", "regular", "regular_file":
		return true, false
	case "fs_file_type_directory", "directory", "dir":
		return false, true
	default:
		return false, false
	}
}

func (r *checkpointedRestoreRun) walk(ctx context.Context, srcDirID, destDirID, destPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Sweeping is a bulk destination mutation. It requires the same current
	// ownership/fence proof as every create, copy, commit and checkpoint write;
	// otherwise a stale run could delete a replacement run's valid staging.
	if err := r.beforeMutation(ctx); err != nil {
		return err
	}
	if sweeper, ok := r.io.(CheckpointedRestoreTempSweeper); ok {
		sweepCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), checkpointCleanupTimeout)
		err := sweeper.SweepTempFiles(sweepCtx, destDirID)
		cancel()
		if err != nil {
			return fmt.Errorf("sweep leftover temporary files in %s: %w", destPath, err)
		}
	}
	entries, err := r.io.ListEntries(ctx, r.req.SnapshotID, srcDirID)
	if err != nil {
		return fmt.Errorf("list snapshot directory %s: %w", destPath, err)
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !restorableName(entry.Name) {
			return fmt.Errorf("%w: unsupported name %q in %s", errRestoreUnsupported, entry.Name, destPath)
		}
		file, dir := checkpointEntryKind(entry.Type)
		if entry.Name == ".snapshot" {
			if !dir {
				return fmt.Errorf("%w: ambiguous .snapshot entry", errRestoreUnsupported)
			}
			continue
		}
		fullPath := joinCheckpointPath(destPath, entry.Name)
		switch {
		case dir:
			if !validFileIDToken(entry.ID) {
				return fmt.Errorf("%w: directory %s has no usable file ID", errRestoreIncomplete, fullPath)
			}
			if err := r.beforeMutation(ctx); err != nil {
				return err
			}
			childDestID, err := r.io.EnsureDir(ctx, destDirID, entry.Name, entry.Mode, entry.Owner, entry.Group)
			if err != nil {
				return fmt.Errorf("ensure restored directory %s: %w", fullPath, err)
			}
			if !validFileIDToken(childDestID) {
				return fmt.Errorf("%w: restored directory %s has no usable file ID", errRestoreIncomplete, fullPath)
			}
			if err := r.walk(ctx, entry.ID, childDestID, fullPath); err != nil {
				return err
			}
		case file:
			if !validFileIDToken(entry.ID) || entry.Size < 0 {
				return fmt.Errorf("%w: file %s has no usable identity or size", errRestoreIncomplete, fullPath)
			}
			if _, dup := r.seenSourceEntries[entry.ID]; dup {
				return fmt.Errorf("%w: snapshot file ID %s appears more than once", errRestoreIncomplete, entry.ID)
			}
			r.seenSourceEntries[entry.ID] = fullPath
			r.snapshotBytes += entry.Size
			if r.snapshotBytes < 0 || (r.req.CapacityLimit > 0 && r.snapshotBytes > r.req.CapacityLimit) {
				return fmt.Errorf("%w: restored data exceeds %d bytes", errRestoreCapacity, r.req.CapacityLimit)
			}
			r.cpMu.Lock()
			destFileID, completed := r.cp.CompletedFiles[entry.ID]
			r.cpMu.Unlock()
			if completed {
				if err := r.verifyResumedFile(ctx, entry, destFileID, destDirID, fullPath); err != nil {
					return err
				}
				r.cpMu.Lock()
				r.skipped++
				r.cpMu.Unlock()
				continue
			}
			if err := r.submitFile(ctx, destDirID, fullPath, entry); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: %s has unsupported type %q; only regular files and directories are restored", errRestoreUnsupported, fullPath, entry.Type)
		}
	}
	return nil
}

func (r *checkpointedRestoreRun) verifyResumedFile(ctx context.Context, entry CheckpointedEntry, destFileID, parentDestID, fullPath string) error {
	if !validFileIDToken(destFileID) || !validFileIDToken(parentDestID) {
		return fmt.Errorf("%w: completed file %s has no usable file ID", errRestoreIncomplete, fullPath)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	stat, err := r.io.StatDest(ctx, destFileID)
	if err != nil {
		return fmt.Errorf("%w: completed file %s no longer exists or cannot be verified: %w", errRestoreIncomplete, fullPath, err)
	}
	if stat.FileID != "" && stat.FileID != destFileID {
		return fmt.Errorf("%w: completed file %s identity changed", errRestoreIncomplete, fullPath)
	}
	file, dir := checkpointEntryKind(stat.Type)
	if !file || dir {
		return fmt.Errorf("%w: completed file %s is no longer a regular file (type %q)", errRestoreIncomplete, fullPath, stat.Type)
	}
	if stat.ParentID != parentDestID || stat.Name != entry.Name {
		return fmt.Errorf("%w: completed file %s moved since checkpoint (parent %s->%s, name %q->%q)", errRestoreIncomplete, fullPath, parentDestID, stat.ParentID, entry.Name, stat.Name)
	}
	if stat.Size != entry.Size || stat.Mode != entry.Mode || stat.Owner != entry.Owner || stat.Group != entry.Group {
		return fmt.Errorf("%w: completed file %s changed since checkpoint (size %d vs %d, mode %q vs %q)", errRestoreIncomplete, fullPath, stat.Size, entry.Size, stat.Mode, entry.Mode)
	}

	r.cpMu.Lock()
	binding, hasBinding := r.cp.CompletedFileInfo[entry.ID]
	r.cpMu.Unlock()
	if hasBinding {
		bindingFile, bindingDir := checkpointEntryKind(binding.Type)
		if !bindingFile || bindingDir || binding.FileID != destFileID ||
			binding.ParentID != stat.ParentID || binding.Name != stat.Name ||
			binding.Size != entry.Size || binding.Mode != entry.Mode ||
			binding.Owner != entry.Owner || binding.Group != entry.Group {
			return fmt.Errorf("%w: completed file %s binding does not match destination", errRestoreIncomplete, fullPath)
		}
	}

	if err := r.io.VerifyPOSIXACL(ctx, destFileID, entry.Mode, entry.Owner, entry.Group); err != nil {
		return fmt.Errorf("verify POSIX ACL for completed file %s: %w", fullPath, err)
	}
	// A missing binding or version, or a version that differs from the one
	// recorded at completion, cannot prove the bytes are unchanged. Re-run the
	// selected verifier unconditionally so silent same-size corruption is also
	// caught even if a backend reports an unchanged version.
	verifiedSHA := ""
	switch r.cfg.VerifyMode {
	case VerifyModeSampled:
		err = r.verifySampled(ctx, entry, destFileID, fullPath)
	case VerifyModeChecksum:
		verifiedSHA, err = r.verifyResumedChecksum(ctx, entry, destFileID, binding, hasBinding, fullPath)
	case VerifyModeFull:
		err = r.verifyFull(ctx, entry, destFileID, fullPath)
	default:
		err = fmt.Errorf("%w: unsupported restore verify mode %q", errRestoreIncomplete, r.cfg.VerifyMode)
	}
	if err != nil {
		return err
	}

	updated := CheckpointedCompletedFile{
		FileID:   destFileID,
		ParentID: stat.ParentID,
		Name:     stat.Name,
		Type:     stat.Type,
		Size:     stat.Size,
		Mode:     stat.Mode,
		Owner:    stat.Owner,
		Group:    stat.Group,
		Version:  stat.Version,
		SHA256:   verifiedSHA,
	}
	r.cpMu.Lock()
	defer r.cpMu.Unlock()
	if _, ok := r.cp.CompletedFiles[entry.ID]; !ok {
		return fmt.Errorf("%w: completed file %s disappeared from checkpoint", errRestoreIncomplete, fullPath)
	}
	if existing, ok := r.cp.CompletedFileInfo[entry.ID]; !ok || existing != updated {
		if r.cp.CompletedFileInfo == nil {
			r.cp.CompletedFileInfo = map[string]CheckpointedCompletedFile{}
		}
		r.cp.CompletedFileInfo[entry.ID] = updated
		r.dirty = true
	}
	return nil
}

func (r *checkpointedRestoreRun) submitFile(ctx context.Context, parentDestID, fullPath string, entry CheckpointedEntry) error {
	if err := r.beforeMutation(ctx); err != nil {
		return err
	}
	select {
	case r.sem <- struct{}{}:
	case <-ctx.Done():
		if err := r.recordedGateError(); err != nil {
			return err
		}
		return ctx.Err()
	}
	if err := r.beforeMutation(ctx); err != nil {
		<-r.sem
		return err
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer func() { <-r.sem }()
		if err := r.processFile(ctx, parentDestID, fullPath, entry); err != nil {
			r.fail(err)
		}
	}()
	return nil
}

func (r *checkpointedRestoreRun) processFile(ctx context.Context, parentDestID, fullPath string, entry CheckpointedEntry) error {
	if err := r.beforeMutation(ctx); err != nil {
		return err
	}
	tempFileID, bytesCopied, streamSHA256, err := r.io.CopyFile(ctx, r.req.SnapshotID, entry, parentDestID)
	if err != nil {
		return fmt.Errorf("copy restored file %s: %w", fullPath, err)
	}
	if !validFileIDToken(tempFileID) {
		return fmt.Errorf("%w: copy of %s returned no usable file ID", errRestoreIncomplete, fullPath)
	}
	committed := false
	commitAttempted := false
	stagedParentID, stagedName := "", ""
	defer func() {
		if committed {
			return
		}
		// A failed ownership/fence check makes cleanup unsafe: another run may
		// now own the destination. Keep the exact temporary object for an owned
		// recovery pass rather than deleting data without a valid fence.
		if r.recordedGateError() != nil {
			return
		}
		// Always clean up with a detached bounded context. Once CommitFile has
		// been attempted, however, its outcome may be ambiguous: the temporary
		// ID may already refer to the published destination. Re-stat and remove
		// only the exact staged parent/name observed before the attempt. A
		// moved, renamed, replaced, committed, or unreadable object is kept.
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), checkpointCleanupTimeout)
		defer cancel()
		if commitAttempted {
			stat, statErr := r.io.StatDest(cleanupCtx, tempFileID)
			if statErr != nil || stat.FileID != tempFileID || stat.ParentID != stagedParentID || stat.Name != stagedName || stat.Name == entry.Name {
				return
			}
		}
		_ = r.io.RemoveFile(cleanupCtx, tempFileID)
	}()
	if bytesCopied != entry.Size {
		return fmt.Errorf("%w: copy of %s transferred %d bytes, snapshot has %d", errRestoreIncomplete, fullPath, bytesCopied, entry.Size)
	}
	tempStat, err := r.io.StatDest(ctx, tempFileID)
	if err != nil {
		return fmt.Errorf("%w: stat restored file %s: %w", errRestoreIncomplete, fullPath, err)
	}
	if tempStat.FileID != "" && tempStat.FileID != tempFileID {
		return fmt.Errorf("%w: staged copy of %s has unexpected identity", errRestoreIncomplete, fullPath)
	}
	file, dir := checkpointEntryKind(tempStat.Type)
	if !file || dir || tempStat.ParentID != parentDestID {
		return fmt.Errorf("%w: staged copy of %s has invalid placement or type", errRestoreIncomplete, fullPath)
	}
	if tempStat.Size != entry.Size || tempStat.Mode != entry.Mode || tempStat.Owner != entry.Owner || tempStat.Group != entry.Group {
		return fmt.Errorf("%w: restored metadata or size differs for %s", errRestoreIncomplete, fullPath)
	}
	stagedParentID, stagedName = tempStat.ParentID, tempStat.Name
	if stagedName == "" {
		return fmt.Errorf("%w: staged copy of %s has no temporary name", errRestoreIncomplete, fullPath)
	}
	if err := r.io.VerifyPOSIXACL(ctx, tempFileID, entry.Mode, entry.Owner, entry.Group); err != nil {
		return fmt.Errorf("verify POSIX ACL for %s: %w", fullPath, err)
	}
	verifiedSHA := ""
	switch r.cfg.VerifyMode {
	case VerifyModeSampled:
		err = r.verifySampled(ctx, entry, tempFileID, fullPath)
	case VerifyModeChecksum:
		err = r.verifyChecksum(ctx, entry, tempFileID, streamSHA256, fullPath)
		if err == nil {
			verifiedSHA = streamSHA256
		}
	case VerifyModeFull:
		err = r.verifyFull(ctx, entry, tempFileID, fullPath)
	default:
		err = fmt.Errorf("%w: unsupported restore verify mode %q", errRestoreIncomplete, r.cfg.VerifyMode)
	}
	if err != nil {
		return err
	}

	if err := r.beforeMutation(ctx); err != nil {
		return err
	}
	commitAttempted = true
	destFileID, err := r.io.CommitFile(ctx, tempFileID, parentDestID, entry.Name)
	if err != nil {
		return fmt.Errorf("commit restored file %s: %w", fullPath, err)
	}
	committed = true
	if !validFileIDToken(destFileID) {
		return fmt.Errorf("%w: commit of %s returned no usable file ID", errRestoreIncomplete, fullPath)
	}
	finalStat, err := r.io.StatDest(ctx, destFileID)
	if err != nil {
		return fmt.Errorf("%w: stat committed file %s: %w", errRestoreIncomplete, fullPath, err)
	}
	if finalStat.FileID != "" && finalStat.FileID != destFileID {
		return fmt.Errorf("%w: committed file %s identity mismatch", errRestoreIncomplete, fullPath)
	}
	file, dir = checkpointEntryKind(finalStat.Type)
	if !file || dir || finalStat.ParentID != parentDestID || finalStat.Name != entry.Name {
		return fmt.Errorf("%w: committed file %s has invalid placement or type", errRestoreIncomplete, fullPath)
	}
	if finalStat.Size != entry.Size || finalStat.Mode != entry.Mode || finalStat.Owner != entry.Owner || finalStat.Group != entry.Group {
		return fmt.Errorf("%w: committed metadata or size differs for %s", errRestoreIncomplete, fullPath)
	}
	if err := r.io.VerifyPOSIXACL(ctx, destFileID, entry.Mode, entry.Owner, entry.Group); err != nil {
		return fmt.Errorf("verify POSIX ACL for committed file %s: %w", fullPath, err)
	}

	r.cpMu.Lock()
	defer r.cpMu.Unlock()
	if r.cp.CompletedFiles == nil {
		r.cp.CompletedFiles = map[string]string{}
	}
	if r.cp.CompletedFileInfo == nil {
		r.cp.CompletedFileInfo = map[string]CheckpointedCompletedFile{}
	}
	if _, exists := r.cp.CompletedFiles[entry.ID]; exists {
		return fmt.Errorf("%w: snapshot file %s was completed twice", errRestoreIncomplete, fullPath)
	}
	r.cp.CompletedFiles[entry.ID] = destFileID
	r.cp.CompletedFileInfo[entry.ID] = CheckpointedCompletedFile{
		FileID:   destFileID,
		ParentID: finalStat.ParentID,
		Name:     finalStat.Name,
		Type:     finalStat.Type,
		Size:     finalStat.Size,
		Mode:     finalStat.Mode,
		Owner:    finalStat.Owner,
		Group:    finalStat.Group,
		Version:  finalStat.Version,
		SHA256:   verifiedSHA,
	}
	r.cp.FilesRestored++
	r.cp.BytesRestored += entry.Size
	r.cp.UpdatedAt = time.Now().UTC()
	r.dirty = true
	r.sinceCheckpoint++
	if r.sinceCheckpoint >= r.cfg.CheckpointEveryN {
		if err := r.saveCheckpointLocked(ctx); err != nil {
			return err
		}
	}
	return nil
}

type checkpointedByteRange struct {
	offset int64
	length int64
}

func sampledCheckpointRanges(size, sample int64) []checkpointedByteRange {
	if size <= 0 || sample <= 0 {
		return nil
	}
	if sample > size {
		sample = size
	}
	candidates := []checkpointedByteRange{
		{offset: 0, length: sample},
		{offset: (size - sample) / 2, length: sample},
		{offset: size - sample, length: sample},
	}
	var out []checkpointedByteRange
	for _, candidate := range candidates {
		if candidate.offset < 0 || candidate.length <= 0 || candidate.offset+candidate.length > size {
			continue
		}
		dup := false
		for _, existing := range out {
			if existing == candidate {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, candidate)
		}
	}
	return out
}

func (r *checkpointedRestoreRun) readCompareRange(ctx context.Context, srcFileID, destFileID string, off, length int64, fullPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	expected, err := r.io.ReadRange(ctx, r.req.SnapshotID, srcFileID, off, length)
	if err != nil {
		return fmt.Errorf("read snapshot range for %s: %w", fullPath, err)
	}
	if int64(len(expected)) != length {
		return fmt.Errorf("%w: snapshot read for %s was short at offset %d", errRestoreIncomplete, fullPath, off)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	actual, err := r.io.ReadRange(ctx, "", destFileID, off, length)
	if err != nil {
		return fmt.Errorf("read restored range for %s: %w", fullPath, err)
	}
	if int64(len(actual)) != length {
		return fmt.Errorf("%w: restored read for %s was short at offset %d", errRestoreIncomplete, fullPath, off)
	}
	if !bytes.Equal(expected, actual) {
		return fmt.Errorf("%w: restored data differs for %s at offset %d", errRestoreIncomplete, fullPath, off)
	}
	return nil
}

func (r *checkpointedRestoreRun) verifySampled(ctx context.Context, entry CheckpointedEntry, destFileID, fullPath string) error {
	for _, rg := range sampledCheckpointRanges(entry.Size, r.cfg.SampleChunkBytes) {
		if err := r.readCompareRange(ctx, entry.ID, destFileID, rg.offset, rg.length, fullPath); err != nil {
			return err
		}
	}
	return nil
}

func (r *checkpointedRestoreRun) expectedSourceSHA256(ctx context.Context, entry CheckpointedEntry, fullPath string) (string, error) {
	if entry.SHA256 != "" {
		if !isLowerHex(entry.SHA256, 64) {
			return "", fmt.Errorf("%w: snapshot SHA-256 digest for %s is not 64-character lowercase hex", errRestoreIncomplete, fullPath)
		}
		return entry.SHA256, nil
	}
	// No digest in the listing metadata: hash the snapshot source in bounded
	// chunks. This never reads the restored destination back.
	h := sha256.New()
	chunk := r.cfg.SampleChunkBytes
	if chunk <= 0 {
		chunk = DefaultSampleChunkBytes
	}
	for off := int64(0); off < entry.Size; {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n := min(chunk, entry.Size-off)
		data, err := r.io.ReadRange(ctx, r.req.SnapshotID, entry.ID, off, n)
		if err != nil {
			return "", fmt.Errorf("read snapshot range for checksum of %s: %w", fullPath, err)
		}
		if int64(len(data)) != n {
			return "", fmt.Errorf("%w: snapshot checksum read for %s was short at offset %d", errRestoreIncomplete, fullPath, off)
		}
		h.Write(data)
		off += n
	}
	expected := hex.EncodeToString(h.Sum(nil))
	if !isLowerHex(expected, 64) {
		return "", fmt.Errorf("%w: computed snapshot SHA-256 digest for %s is malformed", errRestoreIncomplete, fullPath)
	}
	return expected, nil
}

func (r *checkpointedRestoreRun) verifyChecksum(ctx context.Context, entry CheckpointedEntry, destFileID, streamSHA256, fullPath string) error {
	if !isLowerHex(streamSHA256, 64) {
		return fmt.Errorf("%w: copy of %s returned a missing or malformed destination SHA-256 digest", errRestoreIncomplete, fullPath)
	}
	expected, err := r.expectedSourceSHA256(ctx, entry, fullPath)
	if err != nil {
		return err
	}
	if streamSHA256 != expected {
		return fmt.Errorf("%w: restored checksum differs for %s", errRestoreIncomplete, fullPath)
	}
	return nil
}

func (r *checkpointedRestoreRun) hashDestSHA256(ctx context.Context, entry CheckpointedEntry, destFileID, fullPath string) (string, error) {
	h := sha256.New()
	chunk := r.cfg.SampleChunkBytes
	if chunk <= 0 {
		chunk = DefaultSampleChunkBytes
	}
	for off := int64(0); off < entry.Size; {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n := min(chunk, entry.Size-off)
		data, err := r.io.ReadRange(ctx, "", destFileID, off, n)
		if err != nil {
			return "", fmt.Errorf("read restored range for checksum of %s: %w", fullPath, err)
		}
		if int64(len(data)) != n {
			return "", fmt.Errorf("%w: restored checksum read for %s was short at offset %d", errRestoreIncomplete, fullPath, off)
		}
		h.Write(data)
		off += n
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if !isLowerHex(digest, 64) {
		return "", fmt.Errorf("%w: computed destination SHA-256 digest for %s is malformed", errRestoreIncomplete, fullPath)
	}
	return digest, nil
}

func (r *checkpointedRestoreRun) verifyResumedChecksum(ctx context.Context, entry CheckpointedEntry, destFileID string, binding CheckpointedCompletedFile, hasBinding bool, fullPath string) (string, error) {
	expected, err := r.expectedSourceSHA256(ctx, entry, fullPath)
	if err != nil {
		return "", err
	}
	actual, err := r.hashDestSHA256(ctx, entry, destFileID, fullPath)
	if err != nil {
		return "", err
	}
	if actual != expected {
		return "", fmt.Errorf("%w: resumed destination checksum differs for %s", errRestoreIncomplete, fullPath)
	}
	if hasBinding && binding.SHA256 != "" {
		if !isLowerHex(binding.SHA256, 64) {
			return "", fmt.Errorf("%w: checkpoint SHA-256 digest for %s is not 64-character lowercase hex", errRestoreIncomplete, fullPath)
		}
		if binding.SHA256 != expected {
			return "", fmt.Errorf("%w: checkpoint SHA-256 digest differs for %s", errRestoreIncomplete, fullPath)
		}
	}
	return actual, nil
}

func (r *checkpointedRestoreRun) verifyFull(ctx context.Context, entry CheckpointedEntry, destFileID, fullPath string) error {
	chunk := r.cfg.SampleChunkBytes
	if chunk <= 0 {
		chunk = DefaultSampleChunkBytes
	}
	for off := int64(0); off < entry.Size; {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := min(chunk, entry.Size-off)
		if err := r.readCompareRange(ctx, entry.ID, destFileID, off, n, fullPath); err != nil {
			return err
		}
		off += n
	}
	return nil
}
