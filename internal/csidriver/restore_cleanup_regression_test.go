package csidriver

import (
	"context"
	"errors"
	"testing"
)

// ambiguousCommitFS simulates a lost commit acknowledgement. Its RemoveFile
// deliberately permits deleting a committed file so the regression proves the
// engine itself never issues that deletion after an ambiguous commit.
type ambiguousCommitFS struct {
	*checkpointTestFS
}

func (f *ambiguousCommitFS) CommitFile(ctx context.Context, tempFileID, destParentID, name string) (string, error) {
	_, err := f.checkpointTestFS.CommitFile(ctx, tempFileID, destParentID, name)
	if err != nil {
		return "", err
	}
	return "", errors.New("commit acknowledgement lost")
}

func (f *ambiguousCommitFS) RemoveFile(_ context.Context, fileID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.destFiles, fileID)
	return nil
}

type fenceLostCopyFS struct {
	*checkpointTestFS
	lost *bool
}

func (f *fenceLostCopyFS) CopyFile(ctx context.Context, snapshotID string, srcFile CheckpointedEntry, destParentID string) (string, int64, string, error) {
	id, n, digest, err := f.checkpointTestFS.CopyFile(ctx, snapshotID, srcFile, destParentID)
	if err == nil {
		*f.lost = true
	}
	return id, n, digest, err
}

func TestCheckpointedRestoreAmbiguousCommitNeverDeletesPublishedFile(t *testing.T) {
	fs := &ambiguousCommitFS{checkpointTestFS: newCheckpointTestFS()}
	fs.addFile("src-root", "src-f", "f.bin", checkpointTestBytes(256, 123), false)
	store := NewTestMemoryCheckpointStore()
	engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{MaxWorkers: 1})
	_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
		RestoreID: "restore-ambiguous-commit", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
	})
	if err == nil {
		t.Fatal("Restore succeeded, want lost commit acknowledgement error")
	}
	id, ok := fs.destChild("dst-root", "f.bin")
	if !ok {
		t.Fatal("published file was deleted after an ambiguous commit")
	}
	if got := fs.destFileData(id); len(got) != 256 {
		t.Fatalf("published file has %d bytes, want 256", len(got))
	}
}

func TestCheckpointedRestoreDoesNotSweepWithoutValidFence(t *testing.T) {
	fs := newCheckpointTestFS()
	entry := fs.addFile("src-root", "src-f", "f.bin", checkpointTestBytes(256, 125), false)
	if _, _, _, err := fs.CopyFile(context.Background(), "snap-1", entry, "dst-root"); err != nil {
		t.Fatalf("seed staged file: %v", err)
	}
	store := NewTestMemoryCheckpointStore()
	engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
		MaxWorkers: 1,
		Gate:       func() error { return errRestoreOwnershipLost },
	})
	_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
		RestoreID: "restore-unfenced-sweep", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
	})
	if !errors.Is(err, errRestoreOwnershipLost) {
		t.Fatalf("Restore error = %v, want errRestoreOwnershipLost", err)
	}
	if got := fs.stagedFileCount(); got != 1 {
		t.Fatalf("staged files after unfenced sweep = %d, want 1", got)
	}
}

func TestCheckpointedRestoreFenceLossNeverDeletesStagedFile(t *testing.T) {
	lost := false
	fs := &fenceLostCopyFS{checkpointTestFS: newCheckpointTestFS(), lost: &lost}
	fs.addFile("src-root", "src-f", "f.bin", checkpointTestBytes(256, 124), false)
	store := NewTestMemoryCheckpointStore()
	engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
		MaxWorkers: 1,
		Gate: func() error {
			if lost {
				return errRestoreOwnershipLost
			}
			return nil
		},
	})
	_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
		RestoreID: "restore-fence-lost-cleanup", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
	})
	if !errors.Is(err, errRestoreOwnershipLost) {
		t.Fatalf("Restore error = %v, want errRestoreOwnershipLost", err)
	}
	if got := fs.stagedFileCount(); got != 1 {
		t.Fatalf("staged files after fence loss = %d, want the owned file preserved for recovery", got)
	}
}
