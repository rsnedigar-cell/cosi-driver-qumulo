package csidriver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func checkpointTestDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type checkpointTestRead struct {
	snapshot bool
	fileID   string
	offset   int64
	length   int64
	returned int
}

type checkpointTestDestDir struct {
	parent, name       string
	mode, owner, group string
}

type checkpointTestDestFile struct {
	parent, name       string
	data               []byte
	mode, owner, group string
	aclOK              bool
	version            string
	staged             bool
}

// checkpointTestFS is a concurrency-safe CheckpointedRestoreIO fake. Snapshot
// state is immutable after construction; destination state is guarded by mu.
type checkpointTestFS struct {
	mu sync.Mutex

	entries map[string][]CheckpointedEntry
	data    map[string][]byte

	destDirs     map[string]*checkpointTestDestDir
	destFiles    map[string]*checkpointTestDestFile
	destChildren map[string]map[string]string
	nextID       int
	nextVersion  int

	copyCalls        map[string]int
	copyOrder        []string
	totalCopiedBytes int64
	activeCopies     int
	maxActiveCopies  int
	commitCalls      int

	snapshotReads     []checkpointTestRead
	destReads         []checkpointTestRead
	snapshotReadBytes int64
	destReadBytes     int64

	failCopy           map[string]error
	corruptCopy        map[string]func([]byte) []byte
	copyDigestOverride map[string]string
	blockOn            map[string]<-chan struct{}
	blockStarted       chan string
	probeWant          int
	probeReady         chan struct{}
	probeAchieved      bool

	failAllACL       bool
	destModeOverride string
}

func newCheckpointTestFS() *checkpointTestFS {
	return &checkpointTestFS{
		entries:            map[string][]CheckpointedEntry{},
		data:               map[string][]byte{},
		destDirs:           map[string]*checkpointTestDestDir{"dst-root": {name: "/", mode: "0755", owner: "1000", group: "1000"}},
		destFiles:          map[string]*checkpointTestDestFile{},
		destChildren:       map[string]map[string]string{"dst-root": {}},
		nextID:             1,
		nextVersion:        1,
		copyCalls:          map[string]int{},
		failCopy:           map[string]error{},
		corruptCopy:        map[string]func([]byte) []byte{},
		copyDigestOverride: map[string]string{},
		blockOn:            map[string]<-chan struct{}{},
	}
}

func (f *checkpointTestFS) addDir(parentID, id, name, mode string) {
	f.entries[parentID] = append(f.entries[parentID], CheckpointedEntry{
		ID: id, Name: name, Type: restoreFileTypeDirectory, Mode: mode, Owner: "1000", Group: "1000",
	})
	if _, ok := f.entries[id]; !ok {
		f.entries[id] = nil
	}
}

func (f *checkpointTestFS) addFileEntry(parentID, id, name, entryType string) {
	f.entries[parentID] = append(f.entries[parentID], CheckpointedEntry{
		ID: id, Name: name, Type: entryType, Mode: "0644", Owner: "1000", Group: "1000", Size: 1,
	})
}

func (f *checkpointTestFS) addFile(parentID, id, name string, data []byte, withDigest bool) CheckpointedEntry {
	src := append([]byte(nil), data...)
	f.data[id] = src
	entry := CheckpointedEntry{
		ID: id, Name: name, Type: restoreFileTypeFile, Size: int64(len(src)),
		Mode: "0644", Owner: "1000", Group: "1000",
	}
	if withDigest {
		entry.SHA256 = checkpointTestDigest(src)
	}
	f.entries[parentID] = append(f.entries[parentID], entry)
	if _, ok := f.entries[id]; !ok {
		f.entries[id] = nil
	}
	return entry
}

func (f *checkpointTestFS) setFailCopy(id string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failCopy[id] = err
}

func (f *checkpointTestFS) clearFailCopy(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.failCopy, id)
}

func (f *checkpointTestFS) setCorruptCopy(id string, fn func([]byte) []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.corruptCopy[id] = fn
}

func (f *checkpointTestFS) setCopyDigestOverride(id, digest string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.copyDigestOverride[id] = digest
}

func (f *checkpointTestFS) nextVersionLocked() string {
	version := fmt.Sprintf("v%d", f.nextVersion)
	f.nextVersion++
	return version
}

func (f *checkpointTestFS) setBlockCopy(id string, release <-chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if release == nil {
		f.blockOn[id] = make(chan struct{})
	} else {
		f.blockOn[id] = release
	}
}

func (f *checkpointTestFS) startCopyNotifications(capacity int) <-chan string {
	f.mu.Lock()
	defer f.mu.Unlock()
	ch := make(chan string, capacity)
	f.blockStarted = ch
	return ch
}

func (f *checkpointTestFS) setParallelProbe(want int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.probeWant = want
	f.probeReady = make(chan struct{})
	f.probeAchieved = false
}

func checkpointTestFlip(offset int) func([]byte) []byte {
	return func(data []byte) []byte {
		if offset >= 0 && offset < len(data) {
			data[offset] ^= 0xff
		}
		return data
	}
}

func (f *checkpointTestFS) ListEntries(ctx context.Context, snapshotID, dirID string) ([]CheckpointedEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if snapshotID == "" {
		return nil, errors.New("missing snapshot ID")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	entries, ok := f.entries[dirID]
	if !ok {
		return nil, fmt.Errorf("unknown snapshot directory %s", dirID)
	}
	return append([]CheckpointedEntry(nil), entries...), nil
}

func (f *checkpointTestFS) EnsureDir(ctx context.Context, parentID, name, mode, owner, group string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.destDirs[parentID]; !ok {
		return "", fmt.Errorf("unknown destination parent %s", parentID)
	}
	children := f.destChildren[parentID]
	if children == nil {
		children = map[string]string{}
		f.destChildren[parentID] = children
	}
	if existing, ok := children[name]; ok {
		if _, isDir := f.destDirs[existing]; !isDir {
			return "", fmt.Errorf("destination %s is not a directory", name)
		}
		return existing, nil
	}
	id := fmt.Sprintf("dst-dir-%d", f.nextID)
	f.nextID++
	f.destDirs[id] = &checkpointTestDestDir{parent: parentID, name: name, mode: mode, owner: owner, group: group}
	f.destChildren[id] = map[string]string{}
	children[name] = id
	return id, nil
}

func (f *checkpointTestFS) CopyFile(ctx context.Context, snapshotID string, srcFile CheckpointedEntry, destParentID string) (string, int64, string, error) {
	if err := ctx.Err(); err != nil {
		return "", 0, "", err
	}
	f.mu.Lock()
	blockCh := f.blockOn[srcFile.ID]
	started := f.blockStarted
	f.activeCopies++
	if f.activeCopies > f.maxActiveCopies {
		f.maxActiveCopies = f.activeCopies
	}
	probeCh := f.probeReady
	if f.probeWant > 0 && !f.probeAchieved && f.activeCopies >= f.probeWant {
		f.probeAchieved = true
		close(f.probeReady)
	}
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.activeCopies--
		f.mu.Unlock()
	}()

	if started != nil {
		select {
		case started <- srcFile.ID:
		default:
		}
	}
	if probeCh != nil {
		select {
		case <-probeCh:
		case <-ctx.Done():
			return "", 0, "", ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	if blockCh != nil {
		select {
		case <-blockCh:
		case <-ctx.Done():
			return "", 0, "", ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return "", 0, "", err
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if snapshotID == "" {
		return "", 0, "", errors.New("missing snapshot ID")
	}
	f.copyCalls[srcFile.ID]++
	f.copyOrder = append(f.copyOrder, srcFile.ID)
	if err := f.failCopy[srcFile.ID]; err != nil {
		return "", 0, "", err
	}
	if _, ok := f.destDirs[destParentID]; !ok {
		return "", 0, "", fmt.Errorf("unknown destination parent %s", destParentID)
	}
	data, ok := f.data[srcFile.ID]
	if !ok {
		return "", 0, "", fmt.Errorf("unknown source file %s", srcFile.ID)
	}
	data = append([]byte(nil), data...)
	if fn := f.corruptCopy[srcFile.ID]; fn != nil {
		data = fn(data)
	}
	seq := f.nextID
	f.nextID++
	id := fmt.Sprintf("dst-tmp-%d", seq)
	mode := srcFile.Mode
	if f.destModeOverride != "" {
		mode = f.destModeOverride
	}
	// Copies land in an owned temporary file. The final name is only
	// published atomically by CommitFile after verification, so a crash
	// before checkpointing never strands a retry on an existing destination.
	f.destFiles[id] = &checkpointTestDestFile{
		parent: destParentID, name: fmt.Sprintf(".csi-restore-tmp-%d", seq), data: data,
		mode: mode, owner: srcFile.Owner, group: srcFile.Group, aclOK: true,
		version: f.nextVersionLocked(), staged: true,
	}
	f.totalCopiedBytes += int64(len(data))
	digest := checkpointTestDigest(data)
	if override, ok := f.copyDigestOverride[srcFile.ID]; ok {
		digest = override
	}
	return id, int64(len(data)), digest, nil
}

func (f *checkpointTestFS) CommitFile(ctx context.Context, tempFileID, destParentID, name string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	children := f.destChildren[destParentID]
	if _, ok := f.destDirs[destParentID]; !ok {
		return "", fmt.Errorf("unknown destination parent %s", destParentID)
	}
	file, ok := f.destFiles[tempFileID]
	if !ok || !file.staged {
		return "", fmt.Errorf("unknown staged destination file %s", tempFileID)
	}
	if existing, exists := children[name]; exists {
		if _, isDir := f.destDirs[existing]; isDir {
			return "", fmt.Errorf("destination %s is a directory", name)
		}
		if _, isFile := f.destFiles[existing]; !isFile {
			return "", fmt.Errorf("destination %s has unknown object %s", name, existing)
		}
		// Atomic replacement of an uncheckpointed destination file.
		delete(f.destFiles, existing)
	}
	if children == nil {
		children = map[string]string{}
		f.destChildren[destParentID] = children
	}
	file.parent = destParentID
	file.name = name
	file.staged = false
	file.version = f.nextVersionLocked()
	children[name] = tempFileID
	f.commitCalls++
	return tempFileID, nil
}

func (f *checkpointTestFS) RemoveFile(ctx context.Context, fileID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.destFiles[fileID]
	if !ok {
		return nil
	}
	if !file.staged {
		return fmt.Errorf("refusing to remove committed destination file %s", fileID)
	}
	delete(f.destFiles, fileID)
	return nil
}

func (f *checkpointTestFS) SweepTempFiles(ctx context.Context, parentID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, file := range f.destFiles {
		if file.staged && file.parent == parentID {
			delete(f.destFiles, id)
		}
	}
	return nil
}

func (f *checkpointTestFS) ReadRange(ctx context.Context, snapshotID, fileID string, offset, length int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var data []byte
	if snapshotID != "" {
		var ok bool
		data, ok = f.data[fileID]
		if !ok {
			return nil, fmt.Errorf("unknown snapshot file %s", fileID)
		}
	} else {
		file, ok := f.destFiles[fileID]
		if !ok {
			return nil, fmt.Errorf("unknown destination file %s", fileID)
		}
		data = file.data
	}
	if offset < 0 || length < 0 {
		return nil, fmt.Errorf("invalid range offset=%d length=%d", offset, length)
	}
	if offset > int64(len(data)) {
		return nil, nil
	}
	end := offset + length
	if end > int64(len(data)) {
		end = int64(len(data))
	}
	out := append([]byte(nil), data[offset:end]...)
	rec := checkpointTestRead{snapshot: snapshotID != "", fileID: fileID, offset: offset, length: length, returned: len(out)}
	if snapshotID != "" {
		f.snapshotReads = append(f.snapshotReads, rec)
		f.snapshotReadBytes += int64(len(out))
	} else {
		f.destReads = append(f.destReads, rec)
		f.destReadBytes += int64(len(out))
	}
	return out, nil
}

func (f *checkpointTestFS) StatDest(ctx context.Context, fileID string) (CheckpointedDestStat, error) {
	if err := ctx.Err(); err != nil {
		return CheckpointedDestStat{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.destFiles[fileID]
	if !ok {
		return CheckpointedDestStat{}, fmt.Errorf("destination file %s not found", fileID)
	}
	parentID, name := file.parent, file.name
	if !file.staged {
		found := false
		for candidateParent, children := range f.destChildren {
			for candidateName, id := range children {
				if id == fileID {
					parentID, name = candidateParent, candidateName
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		if !found {
			return CheckpointedDestStat{}, fmt.Errorf("destination file %s is not linked in a directory", fileID)
		}
	}
	return CheckpointedDestStat{
		FileID: fileID, ParentID: parentID, Name: name, Type: restoreFileTypeFile,
		Size: int64(len(file.data)), Mode: file.mode, Owner: file.owner, Group: file.group,
		Version: file.version,
	}, nil
}

func (f *checkpointTestFS) VerifyPOSIXACL(ctx context.Context, fileID, mode, owner, group string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAllACL {
		return fmt.Errorf("%w: explicit non-POSIX ACL on %s", errRestoreUnsupported, fileID)
	}
	file, ok := f.destFiles[fileID]
	if !ok {
		return fmt.Errorf("%w: destination file %s not found", errRestoreIncomplete, fileID)
	}
	if !file.aclOK || file.mode != mode || file.owner != owner || file.group != group {
		return fmt.Errorf("%w: NOT_POSIX ACL on %s", errRestoreUnsupported, fileID)
	}
	return nil
}

func (f *checkpointTestFS) snapshotReadStats() (calls int, bytesRead int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.snapshotReads), f.snapshotReadBytes
}

func (f *checkpointTestFS) destReadStats() (calls int, bytesRead int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.destReads), f.destReadBytes
}

func (f *checkpointTestFS) copyCount(id string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.copyCalls[id]
}

func (f *checkpointTestFS) maxConcurrency() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maxActiveCopies
}

func (f *checkpointTestFS) activeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.activeCopies
}

func (f *checkpointTestFS) parallelProbeAchieved() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.probeAchieved
}

func (f *checkpointTestFS) destChild(parentID, name string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.destChildren[parentID][name]
	return id, ok
}

func (f *checkpointTestFS) destFileData(fileID string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.destFiles[fileID]
	if !ok {
		return nil
	}
	return append([]byte(nil), file.data...)
}

func (f *checkpointTestFS) mutateDestFile(fileID string, mutate func(file *checkpointTestDestFile), bumpVersion bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.destFiles[fileID]
	if !ok {
		return fmt.Errorf("destination file %s not found", fileID)
	}
	mutate(file)
	if bumpVersion {
		file.version = f.nextVersionLocked()
	}
	return nil
}

func (f *checkpointTestFS) moveDestFile(fileID, newParentID, newName string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.destFiles[fileID]
	if !ok {
		return fmt.Errorf("destination file %s not found", fileID)
	}
	if _, ok := f.destDirs[newParentID]; !ok {
		return fmt.Errorf("unknown destination parent %s", newParentID)
	}
	oldParent, oldName, found := "", "", false
	for parentID, children := range f.destChildren {
		for name, id := range children {
			if id == fileID {
				oldParent, oldName, found = parentID, name, true
				break
			}
		}
		if found {
			break
		}
	}
	if !found {
		return fmt.Errorf("destination file %s is not linked in a directory", fileID)
	}
	if existing, exists := f.destChildren[newParentID][newName]; exists && existing != fileID {
		return fmt.Errorf("destination %s already exists", newName)
	}
	delete(f.destChildren[oldParent], oldName)
	children := f.destChildren[newParentID]
	if children == nil {
		children = map[string]string{}
		f.destChildren[newParentID] = children
	}
	children[newName] = fileID
	file.parent = newParentID
	file.name = newName
	file.version = f.nextVersionLocked()
	return nil
}

func (f *checkpointTestFS) stagedFileCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	for _, file := range f.destFiles {
		if file.staged {
			count++
		}
	}
	return count
}

func (f *checkpointTestFS) commitCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.commitCalls
}

func checkpointTestBytes(size int, seed int) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte((i*31 + i/251 + seed) & 0xff)
	}
	return out
}

func TestCheckpointedRestoreParallelTree(t *testing.T) {
	fs := newCheckpointTestFS()
	fs.addDir("src-root", "src-dir-a", "a", "0755")
	fs.addDir("src-root", "src-dir-b", "b", "0750")
	fs.addDir("src-dir-b", "src-dir-c", "c", "0700")

	type wantFile struct{ parentID, id, name string }
	var want []wantFile
	var wantBytes int64
	add := func(parentID, id, name string, size, seed int) {
		data := checkpointTestBytes(size, seed)
		fs.addFile(parentID, id, name, data, false)
		want = append(want, wantFile{parentID: parentID, id: id, name: name})
		wantBytes += int64(size)
	}
	add("src-dir-a", "src-a1", "a1.bin", 4096, 1)
	add("src-dir-a", "src-a2", "a2.empty", 0, 2)
	add("src-dir-a", "src-a3", "a3.one", 1, 3)
	add("src-dir-a", "src-a4", "a4.bin", 10000, 4)
	add("src-dir-b", "src-b1", "b1.bin", 5000, 5)
	add("src-dir-c", "src-c1", "c1.bin", 70000, 6)
	add("src-root", "src-root1", "root.bin", 3333, 7)

	fs.setParallelProbe(4)

	store := NewTestMemoryCheckpointStore()
	cfg := CheckpointedRestoreConfig{MaxWorkers: 4, SampleChunkBytes: 1024}
	engine := NewCheckpointedRestoreEngine(store, fs, cfg)
	req := CheckpointedRestoreRequest{
		RestoreID: "restore-parallel", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
	}
	res, err := engine.Restore(context.Background(), req)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if !fs.parallelProbeAchieved() {
		t.Fatalf("worker pool did not run 4 copies concurrently")
	}
	if got := fs.maxConcurrency(); got != 4 {
		t.Fatalf("max concurrent copies = %d, want 4", got)
	}
	if res.Resumed {
		t.Fatalf("fresh restore reported resumed")
	}
	if res.FilesRestored != int64(len(want)) || res.FilesCopied != int64(len(want)) ||
		res.FilesSkipped != 0 || res.BytesRestored != wantBytes || res.BytesCopied != wantBytes {
		t.Fatalf("unexpected result counters: %+v", res)
	}
	if len(res.CompletedFiles) != len(want) || res.Revision < 1 {
		t.Fatalf("unexpected completed files/revision: len=%d rev=%d", len(res.CompletedFiles), res.Revision)
	}
	stored, err := store.LoadCheckpoint(context.Background(), req.RestoreID)
	if err != nil || stored == nil {
		t.Fatalf("LoadCheckpoint: cp=%v err=%v", stored, err)
	}
	if stored.FilesRestored != int64(len(want)) || stored.BytesRestored != wantBytes ||
		stored.Revision != res.Revision || len(stored.CompletedFiles) != len(want) {
		t.Fatalf("persisted checkpoint mismatch: %+v", stored)
	}

	destDirs := map[string]string{
		"src-root":  "dst-root",
		"src-dir-a": "",
		"src-dir-b": "",
		"src-dir-c": "",
	}
	aID, ok := fs.destChild("dst-root", "a")
	if !ok {
		t.Fatalf("restored directory a missing")
	}
	bID, ok := fs.destChild("dst-root", "b")
	if !ok {
		t.Fatalf("restored directory b missing")
	}
	cID, ok := fs.destChild(bID, "c")
	if !ok {
		t.Fatalf("restored directory b/c missing")
	}
	destDirs["src-dir-a"], destDirs["src-dir-b"], destDirs["src-dir-c"] = aID, bID, cID
	for _, wf := range want {
		parent, ok := destDirs[wf.parentID]
		if !ok {
			t.Fatalf("no destination for parent %s", wf.parentID)
		}
		destID, ok := fs.destChild(parent, wf.name)
		if !ok {
			t.Fatalf("restored file %s missing", wf.name)
		}
		if fs.copyCount(wf.id) != 1 {
			t.Fatalf("copy calls for %s = %d, want 1", wf.id, fs.copyCount(wf.id))
		}
		got := fs.destFileData(destID)
		src, _ := fs.ReadRange(context.Background(), "snap-1", wf.id, 0, int64(len(got)))
		if !bytes.Equal(got, src) {
			t.Fatalf("restored content for %s differs from snapshot", wf.name)
		}
	}
	if calls, destBytes := fs.destReadStats(); calls == 0 || destBytes <= 0 || destBytes >= wantBytes {
		t.Fatalf("sampled verification read %d bytes in %d calls for %d-byte tree", destBytes, calls, wantBytes)
	}
	if destBytes := func() int64 { _, b := fs.destReadStats(); return b }(); destBytes > int64(len(want))*3*1024 {
		t.Fatalf("sampled verification read %d bytes, exceeds bounded windows", destBytes)
	}
}

func TestCheckpointedRestoreResumeAfterCrash(t *testing.T) {
	fs := newCheckpointTestFS()
	fs.addDir("src-root", "src-dir-a", "a", "0755")
	fs.addDir("src-root", "src-dir-b", "b", "0755")

	var totalBytes int64
	add := func(parentID, id, name string, size, seed int) {
		data := checkpointTestBytes(size, seed)
		fs.addFile(parentID, id, name, data, false)
		totalBytes += int64(size)
	}
	add("src-dir-a", "src-f1", "f1.bin", 1024, 1)
	add("src-dir-a", "src-f2", "f2.bin", 2048, 2)
	add("src-dir-b", "src-f3", "f3.bin", 3000, 3)
	add("src-dir-b", "src-f4", "f4.bin", 4096, 4)
	add("src-root", "src-f5", "f5.bin", 512, 5)

	errCrash := errors.New("simulated controller crash")
	fs.setFailCopy("src-f4", errCrash)

	ctx := context.Background()
	store := NewTestMemoryCheckpointStore()
	req := CheckpointedRestoreRequest{
		RestoreID: "restore-crash", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
	}
	cfg := CheckpointedRestoreConfig{MaxWorkers: 1, SampleChunkBytes: 256, CheckpointEveryN: 1}
	engine := NewCheckpointedRestoreEngine(store, fs, cfg)
	res, err := engine.Restore(ctx, req)
	if !errors.Is(err, errCrash) || res != nil {
		t.Fatalf("first Restore: res=%v err=%v", res, err)
	}

	cp, err := store.LoadCheckpoint(ctx, req.RestoreID)
	if err != nil || cp == nil {
		t.Fatalf("checkpoint after crash: cp=%v err=%v", cp, err)
	}
	firstBytes := int64(1024 + 2048 + 3000)
	if cp.FilesRestored != 3 || cp.BytesRestored != firstBytes || len(cp.CompletedFiles) != 3 {
		t.Fatalf("checkpoint after crash = %+v", cp)
	}
	for _, id := range []string{"src-f1", "src-f2", "src-f3"} {
		if cp.CompletedFiles[id] == "" {
			t.Fatalf("checkpoint missing completed file %s", id)
		}
		if fs.copyCount(id) != 1 {
			t.Fatalf("copy count for %s before resume = %d, want 1", id, fs.copyCount(id))
		}
	}
	if cp.CompletedFiles["src-f4"] != "" || fs.copyCount("src-f4") != 1 {
		t.Fatalf("crashing file should have been attempted exactly once")
	}

	fs.clearFailCopy("src-f4")
	// Counters for completed files must not move across the resumed run.
	beforeCounts := map[string]int{}
	for _, id := range []string{"src-f1", "src-f2", "src-f3"} {
		beforeCounts[id] = fs.copyCount(id)
	}

	resumeEngine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
		MaxWorkers: 3, SampleChunkBytes: 256, CheckpointEveryN: 2,
	})
	res, err = resumeEngine.Restore(ctx, req)
	if err != nil {
		t.Fatalf("resumed Restore: %v", err)
	}
	if !res.Resumed || res.FilesSkipped != 3 || res.FilesCopied != 2 ||
		res.FilesRestored != 5 || res.BytesRestored != totalBytes ||
		res.BytesCopied != totalBytes-firstBytes || len(res.CompletedFiles) != 5 {
		t.Fatalf("resumed result = %+v", res)
	}
	for id, before := range beforeCounts {
		if got := fs.copyCount(id); got != before {
			t.Fatalf("completed file %s was re-copied on resume: count %d -> %d", id, before, got)
		}
	}
	if fs.copyCount("src-f4") != 2 || fs.copyCount("src-f5") != 1 {
		t.Fatalf("resume copy counts f4=%d f5=%d, want 2 and 1", fs.copyCount("src-f4"), fs.copyCount("src-f5"))
	}

	// Verify all destination files exist with the right contents.
	dirA, _ := fs.destChild("dst-root", "a")
	dirB, _ := fs.destChild("dst-root", "b")
	checks := []struct {
		parent, name, srcID string
	}{
		{dirA, "f1.bin", "src-f1"},
		{dirA, "f2.bin", "src-f2"},
		{dirB, "f3.bin", "src-f3"},
		{dirB, "f4.bin", "src-f4"},
		{"dst-root", "f5.bin", "src-f5"},
	}
	for _, c := range checks {
		destID, ok := fs.destChild(c.parent, c.name)
		if !ok {
			t.Fatalf("destination %s missing after resume", c.name)
		}
		srcData, _ := fs.ReadRange(ctx, "snap-1", c.srcID, 0, 1<<20)
		if got := fs.destFileData(destID); !bytes.Equal(got, srcData) {
			t.Fatalf("destination %s content mismatch after resume", c.name)
		}
	}
	finalCP, err := store.LoadCheckpoint(ctx, req.RestoreID)
	if err != nil || finalCP == nil {
		t.Fatalf("final LoadCheckpoint: cp=%v err=%v", finalCP, err)
	}
	if finalCP.Revision != res.Revision || finalCP.FilesRestored != 5 || finalCP.BytesRestored != totalBytes {
		t.Fatalf("final checkpoint = %+v, result revision %d", finalCP, res.Revision)
	}
}

func TestCheckpointedRestoreResumeMissingDestinationFailsClosed(t *testing.T) {
	fs := newCheckpointTestFS()
	data := checkpointTestBytes(4096, 9)
	fs.addFile("src-root", "src-f1", "f1.bin", data, false)
	errCrash := errors.New("crash")
	fs.setFailCopy("src-f1", errCrash)
	store := NewTestMemoryCheckpointStore()
	// Pre-populate a checkpoint claiming the file completed, but destination
	// has no such file.
	cp := &RestoreCheckpoint{
		RestoreID: "restore-missing", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", VerifyMode: VerifyModeSampled,
		CompletedFiles: map[string]string{"src-f1": "dst-file-missing"},
		FilesRestored:  1, BytesRestored: int64(len(data)),
	}
	if err := store.SaveCheckpoint(context.Background(), cp); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{})
	_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
		RestoreID: "restore-missing", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
	})
	if !errors.Is(err, errRestoreIncomplete) {
		t.Fatalf("resume with missing completed file: err=%v, want errRestoreIncomplete", err)
	}
	if fs.copyCount("src-f1") != 0 {
		t.Fatalf("engine copied a file already present in checkpoint")
	}
}

func TestCheckpointedRestoreSampledVerification(t *testing.T) {
	const size = 1 << 20
	const sample = 4096

	t.Run("bounded reads on large file", func(t *testing.T) {
		fs := newCheckpointTestFS()
		data := checkpointTestBytes(size, 11)
		fs.addFile("src-root", "src-big", "big.bin", data, false)
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 2, SampleChunkBytes: sample,
		})
		res, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-sampled-good", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		})
		if err != nil {
			t.Fatalf("Restore: %v", err)
		}
		if res.VerifyMode != VerifyModeSampled {
			t.Fatalf("default verify mode = %q, want sampled", res.VerifyMode)
		}
		_, snapshotBytes := fs.snapshotReadStats()
		destCalls, destBytes := fs.destReadStats()
		if destCalls == 0 || destBytes == 0 {
			t.Fatalf("sampled verification performed no destination reads")
		}
		if destBytes > 3*sample || snapshotBytes > 3*sample {
			t.Fatalf("sampled reads not bounded: snapshot=%d dest=%d, limit=%d", snapshotBytes, destBytes, 3*sample)
		}
		if destBytes*8 >= size {
			t.Fatalf("sampled readback %d bytes is not well below full %d-byte file", destBytes, size)
		}
		destID, ok := fs.destChild("dst-root", "big.bin")
		if !ok {
			t.Fatalf("restored file missing")
		}
		if got := fs.destFileData(destID); !bytes.Equal(got, data) {
			t.Fatalf("restored data differs")
		}
	})

	cases := []struct {
		name   string
		offset int
	}{
		{name: "head", offset: 17},
		{name: "middle", offset: size / 2},
		{name: "tail", offset: size - 9},
	}
	for _, tc := range cases {
		t.Run("catches "+tc.name+" corruption", func(t *testing.T) {
			fs := newCheckpointTestFS()
			fs.addFile("src-root", "src-big", "big.bin", checkpointTestBytes(size, 13), false)
			fs.setCorruptCopy("src-big", checkpointTestFlip(tc.offset))
			store := NewTestMemoryCheckpointStore()
			engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
				MaxWorkers: 1, SampleChunkBytes: sample, VerifyMode: VerifyModeSampled,
			})
			_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
				RestoreID: "restore-sampled-" + tc.name, SnapshotID: "snap-1",
				SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
			})
			if !errors.Is(err, errRestoreIncomplete) {
				t.Fatalf("Restore err=%v, want errRestoreIncomplete for %s corruption", err, tc.name)
			}
		})
	}
}

func TestCheckpointedRestoreChecksumVerification(t *testing.T) {
	t.Run("verifies stream digest without destination readback", func(t *testing.T) {
		fs := newCheckpointTestFS()
		data1 := checkpointTestBytes(512<<10, 21)
		data2 := checkpointTestBytes(4096, 22)
		fs.addFile("src-root", "src-c1", "c1.bin", data1, true)
		fs.addFile("src-root", "src-c2", "c2.bin", data2, true)
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 2, SampleChunkBytes: 2048, VerifyMode: VerifyModeChecksum,
		})
		res, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-checksum-good", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		})
		if err != nil {
			t.Fatalf("Restore: %v", err)
		}
		if res.VerifyMode != VerifyModeChecksum {
			t.Fatalf("VerifyMode = %q", res.VerifyMode)
		}
		if calls, bytesRead := fs.destReadStats(); calls != 0 || bytesRead != 0 {
			t.Fatalf("checksum mode read back destination: calls=%d bytes=%d", calls, bytesRead)
		}
		if calls, bytesRead := fs.snapshotReadStats(); calls != 0 || bytesRead != 0 {
			t.Fatalf("checksum mode read snapshot despite digest metadata: calls=%d bytes=%d", calls, bytesRead)
		}
	})

	t.Run("catches checksum mismatch without full second readback", func(t *testing.T) {
		fs := newCheckpointTestFS()
		const size = 256 << 10
		fs.addFile("src-root", "src-bad", "bad.bin", checkpointTestBytes(size, 23), true)
		fs.setCorruptCopy("src-bad", checkpointTestFlip(size/3))
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 1, SampleChunkBytes: 4096, VerifyMode: VerifyModeChecksum,
		})
		_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-checksum-bad", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		})
		if !errors.Is(err, errRestoreIncomplete) {
			t.Fatalf("Restore err=%v, want errRestoreIncomplete", err)
		}
		if calls, bytesRead := fs.destReadStats(); calls != 0 || bytesRead != 0 {
			t.Fatalf("checksum mismatch path read destination: calls=%d bytes=%d", calls, bytesRead)
		}
	})

	t.Run("fallback computes source digest when metadata omits it", func(t *testing.T) {
		fs := newCheckpointTestFS()
		const size = 64 << 10
		fs.addFile("src-root", "src-nodigest", "nodigest.bin", checkpointTestBytes(size, 24), false)
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 1, SampleChunkBytes: 4096, VerifyMode: VerifyModeChecksum,
		})
		if _, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-checksum-fallback", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		}); err != nil {
			t.Fatalf("Restore: %v", err)
		}
		if calls, bytesRead := fs.destReadStats(); calls != 0 || bytesRead != 0 {
			t.Fatalf("checksum fallback read destination: calls=%d bytes=%d", calls, bytesRead)
		}
		if _, bytesRead := fs.snapshotReadStats(); bytesRead != size {
			t.Fatalf("checksum fallback snapshot bytes = %d, want %d", bytesRead, size)
		}
	})
}

func TestCheckpointedRestoreFullVerification(t *testing.T) {
	const size = 1 << 20
	const sample = 64 << 10
	const corruptOffset = 100 << 10 // outside sampled head/middle/tail windows

	t.Run("sampled mode can miss corruption outside windows", func(t *testing.T) {
		fs := newCheckpointTestFS()
		fs.addFile("src-root", "src-f", "full.bin", checkpointTestBytes(size, 31), false)
		fs.setCorruptCopy("src-f", checkpointTestFlip(corruptOffset))
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 1, SampleChunkBytes: sample, VerifyMode: VerifyModeSampled,
		})
		if _, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-sampled-outside", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		}); err != nil {
			t.Fatalf("sampled restore unexpectedly failed: %v", err)
		}
	})

	t.Run("full mode catches corruption outside sampled windows", func(t *testing.T) {
		fs := newCheckpointTestFS()
		fs.addFile("src-root", "src-f", "full.bin", checkpointTestBytes(size, 31), false)
		fs.setCorruptCopy("src-f", checkpointTestFlip(corruptOffset))
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 1, SampleChunkBytes: sample, VerifyMode: VerifyModeFull,
		})
		_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-full-bad", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		})
		if !errors.Is(err, errRestoreIncomplete) {
			t.Fatalf("Restore err=%v, want errRestoreIncomplete", err)
		}
	})

	t.Run("full mode good file verifies all bytes", func(t *testing.T) {
		fs := newCheckpointTestFS()
		const smallSize = 180 << 10
		data := checkpointTestBytes(smallSize, 32)
		fs.addFile("src-root", "src-f", "full.bin", data, false)
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 1, SampleChunkBytes: 32 << 10, VerifyMode: VerifyModeFull,
		})
		if _, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-full-good", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		}); err != nil {
			t.Fatalf("Restore: %v", err)
		}
		if _, destBytes := fs.destReadStats(); destBytes != smallSize {
			t.Fatalf("full mode read %d destination bytes, want %d", destBytes, smallSize)
		}
		if _, snapBytes := fs.snapshotReadStats(); snapBytes != smallSize {
			t.Fatalf("full mode read %d snapshot bytes, want %d", snapBytes, smallSize)
		}
	})
}

func TestCheckpointedRestoreCheckpointCAS(t *testing.T) {
	ctx := context.Background()
	store := NewTestMemoryCheckpointStore()
	cp := &RestoreCheckpoint{
		RestoreID: "restore-cas", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", VerifyMode: VerifyModeSampled,
		CompletedFiles: map[string]string{"src-a": "dst-1"},
		FilesRestored:  1, BytesRestored: 10,
	}
	if err := store.SaveCheckpoint(ctx, cp); err != nil {
		t.Fatalf("initial SaveCheckpoint: %v", err)
	}
	if cp.Revision != 1 {
		t.Fatalf("initial revision = %d, want 1", cp.Revision)
	}
	loaded, err := store.LoadCheckpoint(ctx, cp.RestoreID)
	if err != nil || loaded == nil || loaded.Revision != 1 {
		t.Fatalf("LoadCheckpoint: cp=%+v err=%v", loaded, err)
	}
	// Returned checkpoints are deep copies.
	loaded.CompletedFiles["src-a"] = "mutated"
	loaded.CompletedFiles["src-new"] = "dst-new"
	fresh, _ := store.LoadCheckpoint(ctx, cp.RestoreID)
	if fresh.CompletedFiles["src-a"] != "dst-1" || fresh.CompletedFiles["src-new"] != "" {
		t.Fatalf("MemoryCheckpointStore leaked mutable map state: %+v", fresh.CompletedFiles)
	}
	if err := store.SaveCheckpoint(ctx, loaded); err != nil {
		t.Fatalf("second SaveCheckpoint: %v", err)
	}
	if loaded.Revision != 2 {
		t.Fatalf("second revision = %d, want 2", loaded.Revision)
	}
	stale := cloneRestoreCheckpoint(loaded)
	stale.Revision = 1
	stale.BytesRestored = 999
	if err := store.SaveCheckpoint(ctx, stale); !errors.Is(err, ErrCheckpointConflict) {
		t.Fatalf("stale SaveCheckpoint err=%v, want ErrCheckpointConflict", err)
	}
	afterConflict, _ := store.LoadCheckpoint(ctx, cp.RestoreID)
	if afterConflict.Revision != 2 || afterConflict.BytesRestored != 10 {
		t.Fatalf("conflicting save modified stored checkpoint: %+v", afterConflict)
	}

	// Concurrent CAS: exactly one writer from the same base revision wins.
	base := &RestoreCheckpoint{
		RestoreID: "restore-cas-race", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", VerifyMode: VerifyModeSampled,
		CompletedFiles: map[string]string{},
	}
	if err := store.SaveCheckpoint(ctx, base); err != nil {
		t.Fatalf("base SaveCheckpoint: %v", err)
	}
	const writers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan error, writers)
	for i := 0; i < writers; i++ {
		loaded, err := store.LoadCheckpoint(ctx, base.RestoreID)
		if err != nil || loaded.Revision != 1 {
			t.Fatalf("race LoadCheckpoint: cp=%+v err=%v", loaded, err)
		}
		loaded.FilesRestored = int64(i + 1)
		wg.Add(1)
		go func(c *RestoreCheckpoint) {
			defer wg.Done()
			<-start
			results <- store.SaveCheckpoint(ctx, c)
		}(loaded)
	}
	close(start)
	wg.Wait()
	close(results)
	successes, conflicts := 0, 0
	for err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrCheckpointConflict):
			conflicts++
		default:
			t.Fatalf("unexpected concurrent save error: %v", err)
		}
	}
	if successes != 1 || conflicts != writers-1 {
		t.Fatalf("concurrent CAS successes=%d conflicts=%d, want 1 and %d", successes, conflicts, writers-1)
	}
	final, _ := store.LoadCheckpoint(ctx, base.RestoreID)
	if final.Revision != 2 {
		t.Fatalf("final revision = %d, want 2", final.Revision)
	}

	if err := store.DeleteCheckpoint(ctx, base.RestoreID, final.Generation, final.Revision); err != nil {
		t.Fatalf("DeleteCheckpoint: %v", err)
	}
	if gone, err := store.LoadCheckpoint(ctx, base.RestoreID); err != nil || gone != nil {
		t.Fatalf("LoadCheckpoint after delete: cp=%v err=%v", gone, err)
	}
}

type checkpointConflictStore struct {
	*MemoryCheckpointStore
	mu     sync.Mutex
	failOn int
	saves  int
}

func (s *checkpointConflictStore) SaveCheckpoint(ctx context.Context, cp *RestoreCheckpoint) error {
	s.mu.Lock()
	s.saves++
	shouldFail := s.saves == s.failOn
	s.mu.Unlock()
	if shouldFail {
		return ErrCheckpointConflict
	}
	return s.MemoryCheckpointStore.SaveCheckpoint(ctx, cp)
}

func TestCheckpointedRestoreConflictFailsClosed(t *testing.T) {
	fs := newCheckpointTestFS()
	fs.addFile("src-root", "src-1", "one.bin", checkpointTestBytes(512, 41), false)
	fs.addFile("src-root", "src-2", "two.bin", checkpointTestBytes(700, 42), false)
	store := &checkpointConflictStore{MemoryCheckpointStore: NewTestMemoryCheckpointStore(), failOn: 2}
	engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
		MaxWorkers: 1, SampleChunkBytes: 128, CheckpointEveryN: 1,
	})
	_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
		RestoreID: "restore-conflict", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
	})
	if !errors.Is(err, ErrCheckpointConflict) {
		t.Fatalf("Restore err=%v, want ErrCheckpointConflict", err)
	}
	cp, err := store.MemoryCheckpointStore.LoadCheckpoint(context.Background(), "restore-conflict")
	if err != nil || cp == nil {
		t.Fatalf("LoadCheckpoint: cp=%v err=%v", cp, err)
	}
	if cp.Revision != 1 || cp.FilesRestored != 1 || cp.CompletedFiles["src-1"] == "" || cp.CompletedFiles["src-2"] != "" {
		t.Fatalf("checkpoint after conflict = %+v", cp)
	}
}

func TestCheckpointedRestoreGateAbort(t *testing.T) {
	t.Run("abort before second file write", func(t *testing.T) {
		fs := newCheckpointTestFS()
		fs.addFile("src-root", "src-1", "one.bin", checkpointTestBytes(256, 51), false)
		fs.addFile("src-root", "src-2", "two.bin", checkpointTestBytes(256, 52), false)
		fs.addFile("src-root", "src-3", "three.bin", checkpointTestBytes(256, 53), false)
		gateErr := errors.New("fence closed")
		gate := func() error {
			if fs.copyCount("src-1") >= 1 {
				return gateErr
			}
			return nil
		}
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 1, SampleChunkBytes: 128, CheckpointEveryN: 1, Gate: gate,
		})
		_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-gate", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		})
		if !errors.Is(err, gateErr) {
			t.Fatalf("Restore err=%v, want gate error", err)
		}
		if fs.copyCount("src-1") != 1 || fs.copyCount("src-2") != 0 || fs.copyCount("src-3") != 0 {
			t.Fatalf("gate did not stop writes: counts 1=%d 2=%d 3=%d",
				fs.copyCount("src-1"), fs.copyCount("src-2"), fs.copyCount("src-3"))
		}
	})

	t.Run("abort before directory write", func(t *testing.T) {
		fs := newCheckpointTestFS()
		fs.addDir("src-root", "src-dir", "dir", "0755")
		fs.addFile("src-dir", "src-f", "f.bin", checkpointTestBytes(64, 54), false)
		gateErr := errors.New("fence closed")
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 2, Gate: func() error { return gateErr },
		})
		_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-gate-dir", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		})
		if !errors.Is(err, gateErr) {
			t.Fatalf("Restore err=%v, want gate error", err)
		}
		if _, exists := fs.destChild("dst-root", "dir"); exists {
			t.Fatalf("gate failure still created destination directory")
		}
		if fs.copyCount("src-f") != 0 {
			t.Fatalf("gate failure still copied file")
		}
	})
}

func TestCheckpointedRestoreUnsupportedAndMismatchFailClosed(t *testing.T) {
	t.Run("symlink unsupported", func(t *testing.T) {
		fs := newCheckpointTestFS()
		fs.addFileEntry("src-root", "src-link", "link", "FS_FILE_TYPE_SYMLINK")
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{})
		_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-symlink", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		})
		if !errors.Is(err, errRestoreUnsupported) {
			t.Fatalf("Restore err=%v, want errRestoreUnsupported", err)
		}
	})

	t.Run("special file unsupported", func(t *testing.T) {
		fs := newCheckpointTestFS()
		fs.addFileEntry("src-root", "src-fifo", "fifo", "FS_FILE_TYPE_FIFO")
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{})
		_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-fifo", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		})
		if !errors.Is(err, errRestoreUnsupported) {
			t.Fatalf("Restore err=%v, want errRestoreUnsupported", err)
		}
	})

	t.Run("POSIX ACL mismatch fails closed", func(t *testing.T) {
		fs := newCheckpointTestFS()
		fs.addFile("src-root", "src-f", "f.bin", checkpointTestBytes(1024, 61), false)
		fs.failAllACL = true
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{MaxWorkers: 1})
		_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-acl", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		})
		if !errors.Is(err, errRestoreUnsupported) {
			t.Fatalf("Restore err=%v, want errRestoreUnsupported", err)
		}
	})

	t.Run("metadata mismatch fails closed", func(t *testing.T) {
		fs := newCheckpointTestFS()
		fs.addFile("src-root", "src-f", "f.bin", checkpointTestBytes(1024, 62), false)
		fs.destModeOverride = "0600"
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{MaxWorkers: 1})
		_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-meta", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		})
		if !errors.Is(err, errRestoreIncomplete) {
			t.Fatalf("Restore err=%v, want errRestoreIncomplete", err)
		}
	})

	t.Run("capacity limit fails closed", func(t *testing.T) {
		fs := newCheckpointTestFS()
		fs.addFile("src-root", "src-f", "f.bin", checkpointTestBytes(2048, 63), false)
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{MaxWorkers: 1})
		_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-cap", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
			CapacityLimit: 1024,
		})
		if !errors.Is(err, errRestoreCapacity) {
			t.Fatalf("Restore err=%v, want errRestoreCapacity", err)
		}
		if fs.copyCount("src-f") != 0 {
			t.Fatalf("capacity failure still copied file")
		}
	})
}

func TestCheckpointedRestoreContextCancellation(t *testing.T) {
	t.Run("already cancelled", func(t *testing.T) {
		fs := newCheckpointTestFS()
		fs.addFile("src-root", "src-1", "one.bin", checkpointTestBytes(64, 71), false)
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{MaxWorkers: 2})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := engine.Restore(ctx, CheckpointedRestoreRequest{
			RestoreID: "restore-cancel-pre", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Restore err=%v, want context.Canceled", err)
		}
		if fs.copyCount("src-1") != 0 {
			t.Fatalf("cancelled restore still copied file")
		}
	})

	t.Run("cancellation unblocks workers without goroutine leaks", func(t *testing.T) {
		fs := newCheckpointTestFS()
		for i := 0; i < 4; i++ {
			id := fmt.Sprintf("src-%d", i+1)
			name := fmt.Sprintf("f%d.bin", i+1)
			fs.addFile("src-root", id, name, checkpointTestBytes(256, 80+i), false)
			fs.setBlockCopy(id, nil)
		}
		started := fs.startCopyNotifications(8)
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 4, SampleChunkBytes: 128,
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		baseline := runtime.NumGoroutine()
		errCh := make(chan error, 1)
		go func() {
			_, err := engine.Restore(ctx, CheckpointedRestoreRequest{
				RestoreID: "restore-cancel", SnapshotID: "snap-1",
				SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
			})
			errCh <- err
		}()

		for i := 0; i < 4; i++ {
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				cancel()
				t.Fatalf("only %d workers started before timeout", i)
			}
		}
		cancel()
		select {
		case err := <-errCh:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Restore err=%v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("Restore did not return after context cancellation")
		}
		if active := fs.activeCount(); active != 0 {
			t.Fatalf("%d copy goroutines still active after Restore returned", active)
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			now := runtime.NumGoroutine()
			if now <= baseline+1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("goroutine leak after cancellation: baseline=%d now=%d", baseline, now)
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
}

type cancelingCopyFS struct {
	*checkpointTestFS
	cancel context.CancelFunc
}

func (f *cancelingCopyFS) CopyFile(ctx context.Context, snapshotID string, srcFile CheckpointedEntry, destParentID string) (string, int64, string, error) {
	id, n, digest, err := f.checkpointTestFS.CopyFile(ctx, snapshotID, srcFile, destParentID)
	if err == nil && f.cancel != nil {
		f.cancel()
	}
	return id, n, digest, err
}

func TestCheckpointedRestoreCanceledCleanupUsesDetachedContext(t *testing.T) {
	fs := newCheckpointTestFS()
	fs.addFile("src-root", "src-f", "f.bin", checkpointTestBytes(256, 121), false)
	restoreCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wrapped := &cancelingCopyFS{checkpointTestFS: fs, cancel: cancel}
	store := NewTestMemoryCheckpointStore()
	engine := NewCheckpointedRestoreEngine(store, wrapped, CheckpointedRestoreConfig{MaxWorkers: 1})
	_, err := engine.Restore(restoreCtx, CheckpointedRestoreRequest{
		RestoreID: "restore-canceled-cleanup", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Restore err=%v, want context.Canceled", err)
	}
	if got := fs.stagedFileCount(); got != 0 {
		t.Fatalf("%d temporary files leaked after canceled restore", got)
	}
}

type failingCommitFS struct {
	*checkpointTestFS
}

func (f *failingCommitFS) CommitFile(ctx context.Context, tempFileID, destParentID, name string) (string, error) {
	return "", errors.New("commit failed")
}

func TestCheckpointedRestoreSweepsLeftoverTempFilesOnResume(t *testing.T) {
	base := newCheckpointTestFS()
	entry := base.addFile("src-root", "src-f", "f.bin", checkpointTestBytes(256, 122), false)
	// Simulate a staged temporary file left behind by a crashed attempt.
	if _, _, _, err := base.CopyFile(context.Background(), "snap-1", entry, "dst-root"); err != nil {
		t.Fatalf("seed staged temp: %v", err)
	}
	if base.stagedFileCount() != 1 {
		t.Fatalf("seed staged count = %d, want 1", base.stagedFileCount())
	}
	store := NewTestMemoryCheckpointStore()
	engine := NewCheckpointedRestoreEngine(store, base, CheckpointedRestoreConfig{MaxWorkers: 1})
	if _, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
		RestoreID: "restore-sweep", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
	}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if got := base.stagedFileCount(); got != 0 {
		t.Fatalf("%d leftover temporary files were not swept on resume", got)
	}
}

func TestCheckpointedRestoreResumeAfterUncheckpointedCommit(t *testing.T) {
	fs := newCheckpointTestFS()
	data1 := checkpointTestBytes(4096, 101)
	data2 := checkpointTestBytes(2048, 102)
	fs.addFile("src-root", "src-f1", "f1.bin", data1, false)
	fs.addFile("src-root", "src-f2", "f2.bin", data2, false)

	errCrash := errors.New("simulated crash before checkpoint")
	fs.setFailCopy("src-f2", errCrash)
	ctx := context.Background()
	store := NewTestMemoryCheckpointStore()
	req := CheckpointedRestoreRequest{
		RestoreID: "restore-uncheckpointed", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
	}
	engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
		MaxWorkers: 1, SampleChunkBytes: 256, CheckpointEveryN: 10,
	})
	if _, err := engine.Restore(ctx, req); !errors.Is(err, errCrash) {
		t.Fatalf("first Restore err=%v, want %v", err, errCrash)
	}
	if cp, err := store.LoadCheckpoint(ctx, req.RestoreID); err != nil || cp != nil {
		t.Fatalf("expected no checkpoint before crash commit threshold, got cp=%+v err=%v", cp, err)
	}
	// f1 was committed to its final name before the process died without a
	// checkpoint. The retry must reconcile that destination, not strand on
	// an already-exists error.
	destID, ok := fs.destChild("dst-root", "f1.bin")
	if !ok || !bytes.Equal(fs.destFileData(destID), data1) {
		t.Fatalf("uncheckpointed destination f1 missing or corrupt after crash")
	}
	if fs.copyCount("src-f1") != 1 || fs.commitCount() != 1 {
		t.Fatalf("unexpected pre-crash counters copy=%d commit=%d", fs.copyCount("src-f1"), fs.commitCount())
	}

	fs.clearFailCopy("src-f2")
	resumeEngine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
		MaxWorkers: 1, SampleChunkBytes: 256, CheckpointEveryN: 1,
	})
	res, err := resumeEngine.Restore(ctx, req)
	if err != nil {
		t.Fatalf("resumed Restore after uncheckpointed commit: %v", err)
	}
	if res.FilesRestored != 2 || res.BytesRestored != int64(len(data1)+len(data2)) ||
		len(res.CompletedFiles) != 2 || res.Revision < 1 {
		t.Fatalf("unexpected resumed result: %+v", res)
	}
	if fs.copyCount("src-f1") != 2 {
		t.Fatalf("retried uncheckpointed file copy count=%d, want 2", fs.copyCount("src-f1"))
	}
	if fs.stagedFileCount() != 0 {
		t.Fatalf("%d temporary files leaked after successful resume", fs.stagedFileCount())
	}
	for name, want := range map[string][]byte{"f1.bin": data1, "f2.bin": data2} {
		id, ok := fs.destChild("dst-root", name)
		if !ok {
			t.Fatalf("destination %s missing after resume", name)
		}
		if got := fs.destFileData(id); !bytes.Equal(got, want) {
			t.Fatalf("destination %s content mismatch after resume", name)
		}
	}
}

func TestCheckpointedRestoreCheckpointGenerationCAS(t *testing.T) {
	ctx := context.Background()
	store := NewTestMemoryCheckpointStore()

	t.Run("initial creation requires revision zero and store generation", func(t *testing.T) {
		badRev := &RestoreCheckpoint{
			RestoreID: "gen-missing", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", VerifyMode: VerifyModeSampled,
			Revision: 1,
		}
		if err := store.SaveCheckpoint(ctx, badRev); !errors.Is(err, ErrCheckpointConflict) {
			t.Fatalf("SaveCheckpoint with missing key and revision>0 err=%v, want ErrCheckpointConflict", err)
		}
		if cp, err := store.LoadCheckpoint(ctx, "gen-missing"); err != nil || cp != nil {
			t.Fatalf("rejected initial save left state: cp=%+v err=%v", cp, err)
		}
		badGen := &RestoreCheckpoint{
			RestoreID: "gen-missing", Generation: "deadbeef", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", VerifyMode: VerifyModeSampled,
		}
		if err := store.SaveCheckpoint(ctx, badGen); !errors.Is(err, ErrCheckpointConflict) {
			t.Fatalf("SaveCheckpoint with caller generation err=%v, want ErrCheckpointConflict", err)
		}
	})

	cp1 := &RestoreCheckpoint{
		RestoreID: "gen-cas", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", VerifyMode: VerifyModeSampled,
		CompletedFiles: map[string]string{},
	}
	if err := store.SaveCheckpoint(ctx, cp1); err != nil {
		t.Fatalf("initial SaveCheckpoint: %v", err)
	}
	if cp1.Generation == "" || cp1.Revision != 1 {
		t.Fatalf("creation generation=%q revision=%d", cp1.Generation, cp1.Revision)
	}
	gen1 := cp1.Generation
	loaded1, err := store.LoadCheckpoint(ctx, cp1.RestoreID)
	if err != nil || loaded1 == nil || loaded1.Generation != gen1 || loaded1.Revision != 1 {
		t.Fatalf("LoadCheckpoint after create: cp=%+v err=%v", loaded1, err)
	}
	stale := cloneRestoreCheckpoint(loaded1)
	stale.FilesRestored = 99

	if err := store.DeleteCheckpoint(ctx, cp1.RestoreID, "wrong-generation", 1); !errors.Is(err, ErrCheckpointConflict) {
		t.Fatalf("DeleteCheckpoint with wrong generation err=%v", err)
	}
	if err := store.DeleteCheckpoint(ctx, cp1.RestoreID, gen1, 2); !errors.Is(err, ErrCheckpointConflict) {
		t.Fatalf("DeleteCheckpoint with wrong revision err=%v", err)
	}
	if err := store.DeleteCheckpoint(ctx, cp1.RestoreID, gen1, 1); err != nil {
		t.Fatalf("guarded DeleteCheckpoint: %v", err)
	}
	if cp, err := store.LoadCheckpoint(ctx, cp1.RestoreID); err != nil || cp != nil {
		t.Fatalf("checkpoint survived delete: cp=%+v err=%v", cp, err)
	}

	// A stale writer cannot resurrect the deleted checkpoint with its old
	// revision or old generation.
	if err := store.SaveCheckpoint(ctx, stale); !errors.Is(err, ErrCheckpointConflict) {
		t.Fatalf("stale SaveCheckpoint after delete err=%v, want ErrCheckpointConflict", err)
	}
	resetStale := cloneRestoreCheckpoint(stale)
	resetStale.Revision = 0
	if err := store.SaveCheckpoint(ctx, resetStale); !errors.Is(err, ErrCheckpointConflict) {
		t.Fatalf("stale zero-revision SaveCheckpoint after delete err=%v, want ErrCheckpointConflict", err)
	}
	if cp, err := store.LoadCheckpoint(ctx, cp1.RestoreID); err != nil || cp != nil {
		t.Fatalf("stale save resurrected deleted checkpoint: cp=%+v err=%v", cp, err)
	}

	cp2 := &RestoreCheckpoint{
		RestoreID: "gen-cas", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", VerifyMode: VerifyModeSampled,
		CompletedFiles: map[string]string{},
	}
	if err := store.SaveCheckpoint(ctx, cp2); err != nil {
		t.Fatalf("recreate SaveCheckpoint: %v", err)
	}
	gen2 := cp2.Generation
	if gen2 == "" || gen2 == gen1 || cp2.Revision != 1 {
		t.Fatalf("recreated checkpoint generation=%q revision=%d (old generation %q)", gen2, cp2.Revision, gen1)
	}

	// Old-generation writers are rejected even when their revision matches
	// the recreated checkpoint's revision.
	if err := store.SaveCheckpoint(ctx, stale); !errors.Is(err, ErrCheckpointConflict) {
		t.Fatalf("stale SaveCheckpoint after recreate err=%v, want ErrCheckpointConflict", err)
	}
	if err := store.DeleteCheckpoint(ctx, cp1.RestoreID, gen1, 1); !errors.Is(err, ErrCheckpointConflict) {
		t.Fatalf("stale DeleteCheckpoint after recreate err=%v, want ErrCheckpointConflict", err)
	}
	after, err := store.LoadCheckpoint(ctx, cp1.RestoreID)
	if err != nil || after == nil || after.Generation != gen2 || after.FilesRestored != 0 {
		t.Fatalf("stale writer modified recreated checkpoint: cp=%+v err=%v", after, err)
	}
}

func TestCheckpointedRestoreResumeVerifiesBoundDestination(t *testing.T) {
	data := checkpointTestBytes(8192, 111)
	req := CheckpointedRestoreRequest{
		RestoreID: "restore-bound", SnapshotID: "snap-1",
		SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
	}
	setup := func(t *testing.T, mode RestoreVerifyMode, withDigest bool) (*checkpointTestFS, *MemoryCheckpointStore, CheckpointedRestoreRequest) {
		t.Helper()
		fs := newCheckpointTestFS()
		fs.addFile("src-root", "src-f", "f.bin", data, withDigest)
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 1, SampleChunkBytes: 256, VerifyMode: mode, CheckpointEveryN: 1,
		})
		if _, err := engine.Restore(context.Background(), req); err != nil {
			t.Fatalf("initial Restore: %v", err)
		}
		cp, err := store.LoadCheckpoint(context.Background(), req.RestoreID)
		if err != nil || cp == nil {
			t.Fatalf("LoadCheckpoint: cp=%v err=%v", cp, err)
		}
		binding, ok := cp.CompletedFileInfo["src-f"]
		if !ok {
			t.Fatalf("checkpoint missing completed file binding: %+v", cp)
		}
		if binding.FileID != cp.CompletedFiles["src-f"] || binding.ParentID != "dst-root" ||
			binding.Name != "f.bin" || binding.Type != restoreFileTypeFile ||
			binding.Size != int64(len(data)) || binding.Version == "" {
			t.Fatalf("invalid completed file binding: %+v", binding)
		}
		return fs, store, req
	}

	t.Run("same-size corruption without version change caught in full mode", func(t *testing.T) {
		fs, store, req := setup(t, VerifyModeFull, false)
		cp, _ := store.LoadCheckpoint(context.Background(), req.RestoreID)
		destID := cp.CompletedFiles["src-f"]
		if err := fs.mutateDestFile(destID, func(file *checkpointTestDestFile) {
			file.data[len(file.data)/2] ^= 0xff
		}, false); err != nil {
			t.Fatalf("mutate destination: %v", err)
		}
		resume := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 1, SampleChunkBytes: 256, VerifyMode: VerifyModeFull, CheckpointEveryN: 1,
		})
		if _, err := resume.Restore(context.Background(), req); !errors.Is(err, errRestoreIncomplete) {
			t.Fatalf("resume after same-size corruption err=%v, want errRestoreIncomplete", err)
		}
		if fs.copyCount("src-f") != 1 {
			t.Fatalf("corrupt resumed file was re-copied instead of failing closed")
		}
	})

	t.Run("same-size corruption with version change caught in checksum mode", func(t *testing.T) {
		fs, store, req := setup(t, VerifyModeChecksum, true)
		cp, _ := store.LoadCheckpoint(context.Background(), req.RestoreID)
		destID := cp.CompletedFiles["src-f"]
		if err := fs.mutateDestFile(destID, func(file *checkpointTestDestFile) {
			file.data[0] ^= 0xff
		}, true); err != nil {
			t.Fatalf("mutate destination: %v", err)
		}
		resume := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 1, SampleChunkBytes: 256, VerifyMode: VerifyModeChecksum, CheckpointEveryN: 1,
		})
		if _, err := resume.Restore(context.Background(), req); !errors.Is(err, errRestoreIncomplete) {
			t.Fatalf("resume after checksum corruption err=%v, want errRestoreIncomplete", err)
		}
		if fs.copyCount("src-f") != 1 {
			t.Fatalf("corrupt resumed file was re-copied instead of failing closed")
		}
	})

	t.Run("moved file name caught in full mode", func(t *testing.T) {
		fs, store, req := setup(t, VerifyModeFull, false)
		cp, _ := store.LoadCheckpoint(context.Background(), req.RestoreID)
		destID := cp.CompletedFiles["src-f"]
		if err := fs.moveDestFile(destID, "dst-root", "renamed.bin"); err != nil {
			t.Fatalf("move destination: %v", err)
		}
		resume := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 1, SampleChunkBytes: 256, VerifyMode: VerifyModeFull, CheckpointEveryN: 1,
		})
		if _, err := resume.Restore(context.Background(), req); !errors.Is(err, errRestoreIncomplete) {
			t.Fatalf("resume after move err=%v, want errRestoreIncomplete", err)
		}
		if fs.copyCount("src-f") != 1 {
			t.Fatalf("moved completed file was re-copied instead of failing closed")
		}
	})

	t.Run("moved parent directory caught", func(t *testing.T) {
		fs, store, req := setup(t, VerifyModeFull, false)
		cp, _ := store.LoadCheckpoint(context.Background(), req.RestoreID)
		destID := cp.CompletedFiles["src-f"]
		otherID, err := fs.EnsureDir(context.Background(), "dst-root", "other", "0755", "1000", "1000")
		if err != nil {
			t.Fatalf("EnsureDir other: %v", err)
		}
		if err := fs.moveDestFile(destID, otherID, "f.bin"); err != nil {
			t.Fatalf("move destination parent: %v", err)
		}
		resume := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 1, SampleChunkBytes: 256, VerifyMode: VerifyModeFull, CheckpointEveryN: 1,
		})
		if _, err := resume.Restore(context.Background(), req); !errors.Is(err, errRestoreIncomplete) {
			t.Fatalf("resume after parent move err=%v, want errRestoreIncomplete", err)
		}
	})

	t.Run("empty checkpoint verify mode forces reverification", func(t *testing.T) {
		fs, store, req := setup(t, VerifyModeFull, false)
		cp, _ := store.LoadCheckpoint(context.Background(), req.RestoreID)
		destID := cp.CompletedFiles["src-f"]
		cp.VerifyMode = ""
		if err := store.SaveCheckpoint(context.Background(), cp); err != nil {
			t.Fatalf("clearing verify mode: %v", err)
		}
		if err := fs.mutateDestFile(destID, func(file *checkpointTestDestFile) {
			file.data[len(file.data)-1] ^= 0xff
		}, false); err != nil {
			t.Fatalf("mutate destination: %v", err)
		}
		resume := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 1, SampleChunkBytes: 256, VerifyMode: VerifyModeFull, CheckpointEveryN: 1,
		})
		if _, err := resume.Restore(context.Background(), req); !errors.Is(err, errRestoreIncomplete) {
			t.Fatalf("resume with empty checkpoint verify mode err=%v, want errRestoreIncomplete", err)
		}
	})
}

func TestCheckpointedRestoreChecksumRejectsMalformedDigests(t *testing.T) {
	valid := checkpointTestDigest(checkpointTestBytes(512, 121))
	malformedSource := []struct {
		name   string
		digest string
	}{
		{name: "uppercase", digest: strings.ToUpper(valid)},
		{name: "short", digest: valid[:62]},
		{name: "long", digest: valid + "00"},
		{name: "non-hex", digest: strings.Repeat("z", 64)},
		{name: "whitespace", digest: " " + valid[1:]},
	}
	for _, tc := range malformedSource {
		t.Run("source "+tc.name, func(t *testing.T) {
			fs := newCheckpointTestFS()
			fs.addFile("src-root", "src-f", "f.bin", checkpointTestBytes(512, 121), false)
			fs.mu.Lock()
			fs.entries["src-root"][0].SHA256 = tc.digest
			fs.mu.Unlock()
			store := NewTestMemoryCheckpointStore()
			engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
				MaxWorkers: 1, SampleChunkBytes: 128, VerifyMode: VerifyModeChecksum,
			})
			_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
				RestoreID: "restore-bad-source-" + tc.name, SnapshotID: "snap-1",
				SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
			})
			if !errors.Is(err, errRestoreIncomplete) {
				t.Fatalf("Restore err=%v, want errRestoreIncomplete", err)
			}
			if fs.stagedFileCount() != 0 {
				t.Fatalf("malformed source digest left staged files")
			}
		})
	}

	malformedDest := []struct {
		name   string
		digest string
	}{
		{name: "empty", digest: ""},
		{name: "uppercase", digest: strings.ToUpper(valid)},
		{name: "short", digest: valid[:63]},
		{name: "non-hex", digest: strings.Repeat("g", 64)},
	}
	for _, tc := range malformedDest {
		t.Run("destination "+tc.name, func(t *testing.T) {
			fs := newCheckpointTestFS()
			fs.addFile("src-root", "src-f", "f.bin", checkpointTestBytes(512, 121), false)
			fs.mu.Lock()
			fs.entries["src-root"][0].SHA256 = valid
			fs.mu.Unlock()
			fs.setCopyDigestOverride("src-f", tc.digest)
			store := NewTestMemoryCheckpointStore()
			engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
				MaxWorkers: 1, SampleChunkBytes: 128, VerifyMode: VerifyModeChecksum,
			})
			_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
				RestoreID: "restore-bad-dest-" + tc.name, SnapshotID: "snap-1",
				SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
			})
			if !errors.Is(err, errRestoreIncomplete) {
				t.Fatalf("Restore err=%v, want errRestoreIncomplete", err)
			}
			if _, exists := fs.destChild("dst-root", "f.bin"); exists {
				t.Fatalf("malformed destination digest still published file")
			}
			if fs.stagedFileCount() != 0 {
				t.Fatalf("malformed destination digest left staged files")
			}
		})
	}
}

type checkpointSaveHookStore struct {
	*MemoryCheckpointStore
	mu   sync.Mutex
	hook func(*RestoreCheckpoint)
}

func (s *checkpointSaveHookStore) SaveCheckpoint(ctx context.Context, cp *RestoreCheckpoint) error {
	if err := s.MemoryCheckpointStore.SaveCheckpoint(ctx, cp); err != nil {
		return err
	}
	s.mu.Lock()
	hook := s.hook
	s.mu.Unlock()
	if hook != nil {
		hook(cp)
	}
	return nil
}

func TestCheckpointedRestoreGateHaltsWritesAndCommits(t *testing.T) {
	t.Run("gate loss after checkpoint halts subsequent writes and checkpoint commits", func(t *testing.T) {
		fs := newCheckpointTestFS()
		for i := 1; i <= 3; i++ {
			fs.addFile("src-root", fmt.Sprintf("src-%d", i), fmt.Sprintf("f%d.bin", i), checkpointTestBytes(256, 130+i), false)
		}
		gateErr := errors.New("ownership lost")
		var mu sync.Mutex
		closed := false
		gate := func() error {
			mu.Lock()
			defer mu.Unlock()
			if closed {
				return gateErr
			}
			return nil
		}
		baseStore := NewTestMemoryCheckpointStore()
		store := &checkpointSaveHookStore{MemoryCheckpointStore: baseStore}
		store.hook = func(*RestoreCheckpoint) {
			mu.Lock()
			closed = true
			mu.Unlock()
		}
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 1, SampleChunkBytes: 128, CheckpointEveryN: 1, Gate: gate,
		})
		_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-gate-mid", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		})
		if !errors.Is(err, gateErr) {
			t.Fatalf("Restore err=%v, want gate error", err)
		}
		if fs.copyCount("src-1") != 1 || fs.copyCount("src-2") != 0 || fs.copyCount("src-3") != 0 {
			t.Fatalf("gate loss did not halt later copies: 1=%d 2=%d 3=%d",
				fs.copyCount("src-1"), fs.copyCount("src-2"), fs.copyCount("src-3"))
		}
		if fs.commitCount() != 1 {
			t.Fatalf("gate loss did not halt later commits: commits=%d, want 1", fs.commitCount())
		}
		cp, err := baseStore.LoadCheckpoint(context.Background(), "restore-gate-mid")
		if err != nil || cp == nil {
			t.Fatalf("LoadCheckpoint: cp=%v err=%v", cp, err)
		}
		if cp.Revision != 1 || cp.FilesRestored != 1 || len(cp.CompletedFiles) != 1 {
			t.Fatalf("gate loss still committed later checkpoint updates: %+v", cp)
		}
	})

	t.Run("gate loss immediately before checkpoint commit aborts it", func(t *testing.T) {
		fs := newCheckpointTestFS()
		for i := 1; i <= 2; i++ {
			fs.addFile("src-root", fmt.Sprintf("src-%d", i), fmt.Sprintf("f%d.bin", i), checkpointTestBytes(256, 140+i), false)
		}
		gateErr := errors.New("ownership lost before save")
		gate := func() error {
			if fs.commitCount() >= 1 {
				return gateErr
			}
			return nil
		}
		store := NewTestMemoryCheckpointStore()
		engine := NewCheckpointedRestoreEngine(store, fs, CheckpointedRestoreConfig{
			MaxWorkers: 1, SampleChunkBytes: 128, CheckpointEveryN: 1, Gate: gate,
		})
		_, err := engine.Restore(context.Background(), CheckpointedRestoreRequest{
			RestoreID: "restore-gate-save", SnapshotID: "snap-1",
			SourceDirID: "src-root", DestDirID: "dst-root", DestPath: "/vol",
		})
		if !errors.Is(err, gateErr) {
			t.Fatalf("Restore err=%v, want gate error", err)
		}
		if fs.copyCount("src-2") != 0 {
			t.Fatalf("gate failure before checkpoint commit still copied later file")
		}
		if cp, err := store.LoadCheckpoint(context.Background(), "restore-gate-save"); err != nil || cp != nil {
			t.Fatalf("gate failure still committed checkpoint: cp=%+v err=%v", cp, err)
		}
	})
}
