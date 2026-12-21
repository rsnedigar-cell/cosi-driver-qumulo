package csidriver

import (
	"bytes"
	"context"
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
// new checkpoint). On success the store advances cp.Revision to the persisted
// revision; on a stale revision it returns an error wrapping
// ErrCheckpointConflict without modifying stored state.
type CheckpointStore interface {
	LoadCheckpoint(ctx context.Context, restoreID string) (*RestoreCheckpoint, error)
	SaveCheckpoint(ctx context.Context, cp *RestoreCheckpoint) error
	DeleteCheckpoint(ctx context.Context, restoreID string) error
}

// CheckpointedEntry is one directory entry returned by ListEntries. Type uses
// the Core FS_FILE_TYPE_* values (the common "file" and "directory" aliases
// are accepted too). SHA256, when set, is the lowercase/uppercase hex SHA-256
// digest of the snapshot file contents; when absent the engine computes the
// expected digest from the snapshot before comparing CopyFile's streaming
// digest.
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

// CheckpointedRestoreIO is the narrow filesystem surface of the checkpointed
// restore engine. All destination objects are addressed by ID, never by path.
// EnsureDir must be idempotent: resuming a checkpoint may ask to ensure a
// directory that was created before the process stopped, and must return its
// existing destination ID. CopyFile creates the destination file from srcFile
// under destParentID and streams a SHA-256 digest of the bytes copied.
type CheckpointedRestoreIO interface {
	ListEntries(ctx context.Context, snapshotID, dirID string) ([]CheckpointedEntry, error)
	EnsureDir(ctx context.Context, parentID, name, mode, owner, group string) (string, error)
	CopyFile(ctx context.Context, snapshotID string, srcFile CheckpointedEntry, destParentID string) (destFileID string, bytesCopied int64, streamSHA256 string, err error)
	ReadRange(ctx context.Context, snapshotID, fileID string, offset, length int64) ([]byte, error)
	StatDest(ctx context.Context, fileID string) (size int64, mode, owner, group string, err error)
	VerifyPOSIXACL(ctx context.Context, fileID, mode, owner, group string) error
}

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
}

// NewMemoryCheckpointStore returns an empty in-memory checkpoint store.
func NewMemoryCheckpointStore() *MemoryCheckpointStore {
	return &MemoryCheckpointStore{checkpoints: map[string]*RestoreCheckpoint{}}
}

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
	return &out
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
	var nextRevision int64
	if !ok {
		if cp.Revision > 1 {
			return ErrCheckpointConflict
		}
		nextRevision = cp.Revision
		if nextRevision <= 0 {
			nextRevision = 1
		}
	} else {
		if cp.Revision != existing.Revision {
			return ErrCheckpointConflict
		}
		nextRevision = existing.Revision + 1
	}
	stored := cloneRestoreCheckpoint(cp)
	stored.Revision = nextRevision
	m.checkpoints[cp.RestoreID] = stored
	cp.Revision = nextRevision
	return nil
}

func (m *MemoryCheckpointStore) DeleteCheckpoint(ctx context.Context, restoreID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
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
		if cp.VerifyMode == "" {
			cp.VerifyMode = cfg.VerifyMode
		} else if cp.VerifyMode != cfg.VerifyMode {
			return nil, fmt.Errorf("%w: restore checkpoint verify mode %q differs from requested %q", errRestoreIncomplete, cp.VerifyMode, cfg.VerifyMode)
		}
		if cp.Revision < 0 || cp.FilesRestored < 0 || cp.BytesRestored < 0 {
			return nil, fmt.Errorf("%w: restore checkpoint has invalid counters", errRestoreIncomplete)
		}
		if cp.CompletedFiles == nil {
			cp.CompletedFiles = map[string]string{}
		}
		for src, dst := range cp.CompletedFiles {
			if !validFileIDToken(src) || !validFileIDToken(dst) {
				return nil, fmt.Errorf("%w: restore checkpoint has invalid completed file entry", errRestoreIncomplete)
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
		dirty:             !resumed,
		cancel:            cancel,
		sem:               make(chan struct{}, cfg.MaxWorkers),
		seenSourceEntries: map[string]string{},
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
	return r.firstErr
}

func (r *checkpointedRestoreRun) checkGate(ctx context.Context) error {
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
		return r.gateErr
	}
	return nil
}

// saveCheckpointLocked persists the checkpoint via optimistic CAS. The caller
// holds cpMu.
func (r *checkpointedRestoreRun) saveCheckpointLocked(ctx context.Context) error {
	snapshot := cloneRestoreCheckpoint(r.cp)
	snapshot.UpdatedAt = time.Now().UTC()
	r.cp.UpdatedAt = snapshot.UpdatedAt
	if err := r.store.SaveCheckpoint(ctx, snapshot); err != nil {
		return fmt.Errorf("save restore checkpoint: %w", err)
	}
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
			if err := r.checkGate(ctx); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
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
				if err := r.verifyResumedFile(ctx, entry, destFileID, fullPath); err != nil {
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

func (r *checkpointedRestoreRun) verifyResumedFile(ctx context.Context, entry CheckpointedEntry, destFileID, fullPath string) error {
	if !validFileIDToken(destFileID) {
		return fmt.Errorf("%w: completed file %s has no usable file ID", errRestoreIncomplete, fullPath)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	size, mode, owner, group, err := r.io.StatDest(ctx, destFileID)
	if err != nil {
		return fmt.Errorf("%w: completed file %s no longer exists or cannot be verified: %w", errRestoreIncomplete, fullPath, err)
	}
	if size != entry.Size || mode != entry.Mode || owner != entry.Owner || group != entry.Group {
		return fmt.Errorf("%w: completed file %s changed since checkpoint (size %d vs %d, mode %q vs %q)", errRestoreIncomplete, fullPath, size, entry.Size, mode, entry.Mode)
	}
	if err := r.io.VerifyPOSIXACL(ctx, destFileID, entry.Mode, entry.Owner, entry.Group); err != nil {
		return fmt.Errorf("verify POSIX ACL for completed file %s: %w", fullPath, err)
	}
	return nil
}

func (r *checkpointedRestoreRun) submitFile(ctx context.Context, parentDestID, fullPath string, entry CheckpointedEntry) error {
	select {
	case r.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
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
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := r.checkGate(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	destFileID, bytesCopied, streamSHA256, err := r.io.CopyFile(ctx, r.req.SnapshotID, entry, parentDestID)
	if err != nil {
		return fmt.Errorf("copy restored file %s: %w", fullPath, err)
	}
	if !validFileIDToken(destFileID) {
		return fmt.Errorf("%w: copy of %s returned no usable file ID", errRestoreIncomplete, fullPath)
	}
	if bytesCopied != entry.Size {
		return fmt.Errorf("%w: copy of %s transferred %d bytes, snapshot has %d", errRestoreIncomplete, fullPath, bytesCopied, entry.Size)
	}
	size, mode, owner, group, err := r.io.StatDest(ctx, destFileID)
	if err != nil {
		return fmt.Errorf("%w: stat restored file %s: %w", errRestoreIncomplete, fullPath, err)
	}
	if size != entry.Size || mode != entry.Mode || owner != entry.Owner || group != entry.Group {
		return fmt.Errorf("%w: restored metadata or size differs for %s", errRestoreIncomplete, fullPath)
	}
	if err := r.io.VerifyPOSIXACL(ctx, destFileID, entry.Mode, entry.Owner, entry.Group); err != nil {
		return fmt.Errorf("verify POSIX ACL for %s: %w", fullPath, err)
	}
	switch r.cfg.VerifyMode {
	case VerifyModeSampled:
		err = r.verifySampled(ctx, entry, destFileID, fullPath)
	case VerifyModeChecksum:
		err = r.verifyChecksum(ctx, entry, destFileID, streamSHA256, fullPath)
	case VerifyModeFull:
		err = r.verifyFull(ctx, entry, destFileID, fullPath)
	default:
		err = fmt.Errorf("%w: unsupported restore verify mode %q", errRestoreIncomplete, r.cfg.VerifyMode)
	}
	if err != nil {
		return err
	}

	r.cpMu.Lock()
	defer r.cpMu.Unlock()
	if r.cp.CompletedFiles == nil {
		r.cp.CompletedFiles = map[string]string{}
	}
	if _, exists := r.cp.CompletedFiles[entry.ID]; exists {
		return fmt.Errorf("%w: snapshot file %s was completed twice", errRestoreIncomplete, fullPath)
	}
	r.cp.CompletedFiles[entry.ID] = destFileID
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

func (r *checkpointedRestoreRun) verifyChecksum(ctx context.Context, entry CheckpointedEntry, destFileID, streamSHA256, fullPath string) error {
	streamSHA256 = strings.TrimSpace(streamSHA256)
	if streamSHA256 == "" {
		return fmt.Errorf("%w: copy of %s returned no streaming SHA-256 digest", errRestoreIncomplete, fullPath)
	}
	expected := strings.TrimSpace(entry.SHA256)
	if expected == "" {
		// No digest in the listing metadata: hash the snapshot source in
		// bounded chunks. This never reads the restored destination back.
		h := sha256.New()
		chunk := r.cfg.SampleChunkBytes
		if chunk <= 0 {
			chunk = DefaultSampleChunkBytes
		}
		for off := int64(0); off < entry.Size; {
			if err := ctx.Err(); err != nil {
				return err
			}
			n := min(chunk, entry.Size-off)
			data, err := r.io.ReadRange(ctx, r.req.SnapshotID, entry.ID, off, n)
			if err != nil {
				return fmt.Errorf("read snapshot range for checksum of %s: %w", fullPath, err)
			}
			if int64(len(data)) != n {
				return fmt.Errorf("%w: snapshot checksum read for %s was short at offset %d", errRestoreIncomplete, fullPath, off)
			}
			h.Write(data)
			off += n
		}
		expected = hex.EncodeToString(h.Sum(nil))
	}
	if !strings.EqualFold(streamSHA256, expected) {
		return fmt.Errorf("%w: restored checksum differs for %s", errRestoreIncomplete, fullPath)
	}
	return nil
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
