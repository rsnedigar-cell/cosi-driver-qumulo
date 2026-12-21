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
