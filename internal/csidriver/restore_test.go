package csidriver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

type memNode struct {
	id, name, typ, mode, owner, group string
	size                              int64
	children                          []string
	path                              string
}

// memRestoreFS is an in-memory snapshot source and destination tree that
// follows the wire semantics the engine relies on: bounded pages with an
// opaque after token, child_count, copy-chunk continuations that describe
// the remaining range, and fs_entry_exists_error on create conflicts.
type memRestoreFS struct {
	mu       sync.Mutex
	src      map[string]*memNode
	dst      map[string]*memNode
	dstPaths map[string]string
	nextID   int
	chunk    int64
	events   []string
	maxDirs  int

	listHook   func(dirID, after string, page *restorePage)
	copyHook   func(dst *memNode, body copyChunkBody, resp *copyChunkBody) error
	setAttrErr error
}

func newMemRestoreFS(root string) *memRestoreFS {
	fs := &memRestoreFS{
		src:      map[string]*memNode{"s0": {id: "s0", typ: restoreFileTypeDirectory, mode: "0755", path: "/"}},
		dst:      map[string]*memNode{"d0": {id: "d0", typ: restoreFileTypeDirectory, mode: "0777", path: root}},
		dstPaths: map[string]string{root: "d0"},
	}
	return fs
}

func (m *memRestoreFS) addSrc(parentID, id, name, typ, mode string, size int64) string {
	parent := m.src[parentID]
	parent.children = append(parent.children, id)
	m.src[id] = &memNode{id: id, name: name, typ: typ, mode: mode, owner: "500", group: "513", size: size, path: joinRestorePath(parent.path, name)}
	return id
}

func (m *memRestoreFS) record(event string) {
	m.events = append(m.events, event)
}

func (m *memRestoreFS) listPage(_ context.Context, dirID, snapshotID, after string, limit int) (restorePage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if snapshotID != "7" {
		return restorePage{}, fmt.Errorf("listing used snapshot %q", snapshotID)
	}
	dir := m.src[dirID]
	if dir == nil || dir.typ != restoreFileTypeDirectory {
		return restorePage{}, &qumulo.APIError{StatusCode: 404}
	}
	start := 0
	if after != "" {
		start, _ = strconv.Atoi(after)
	}
	end := start + limit
	if end > len(dir.children) {
		end = len(dir.children)
	}
	page := restorePage{DirectoryID: dirID, ChildCount: int64(len(dir.children)), HasChildCount: true}
	for _, id := range dir.children[start:end] {
		n := m.src[id]
		page.Entries = append(page.Entries, restoreEntry{Name: n.name, Type: n.typ, ID: n.id, Mode: n.mode, Owner: n.owner, Group: n.group, Size: n.size})
	}
	if end < len(dir.children) {
		page.Next = strconv.Itoa(end)
	}
	if m.listHook != nil {
		m.listHook(dirID, after, &page)
	}
	return page, nil
}

func (m *memRestoreFS) usage(context.Context, string, string) (int64, error) { return 0, nil }

func (m *memRestoreFS) create(parentID, name, typ string) (restoreAttrs, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	parent := m.dst[parentID]
	if parent == nil {
		return restoreAttrs{}, &qumulo.APIError{StatusCode: 404}
	}
	p := joinRestorePath(parent.path, name)
	if _, ok := m.dstPaths[p]; ok {
		return restoreAttrs{}, &qumulo.APIError{StatusCode: 409, ErrorClass: qumulo.ErrClassFSEntryExists}
	}
	m.nextID++
	id := fmt.Sprintf("d%d", m.nextID)
	m.dst[id] = &memNode{id: id, name: name, typ: typ, path: p}
	m.dstPaths[p] = id
	m.record("create:" + p)
	return restoreAttrs{ID: id, Type: typ}, nil
}

func (m *memRestoreFS) createDirectory(_ context.Context, parentID, name string) (restoreAttrs, error) {
	return m.create(parentID, name, restoreFileTypeDirectory)
}

func (m *memRestoreFS) createFile(_ context.Context, parentID, name string) (restoreAttrs, error) {
	return m.create(parentID, name, restoreFileTypeFile)
}

func (m *memRestoreFS) lookup(_ context.Context, p string) (restoreAttrs, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.dstPaths[p]
	if !ok {
		return restoreAttrs{}, &qumulo.APIError{StatusCode: 404}
	}
	n := m.dst[id]
	return restoreAttrs{ID: n.id, Type: n.typ, Size: n.size}, nil
}

func (m *memRestoreFS) attributes(_ context.Context, id string) (restoreAttrs, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.dst[id]
	if n == nil {
		return restoreAttrs{}, &qumulo.APIError{StatusCode: 404}
	}
	return restoreAttrs{ID: n.id, Type: n.typ, Size: n.size}, nil
}

func (m *memRestoreFS) copyChunk(_ context.Context, dstID string, body copyChunkBody) (copyChunkBody, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	dst := m.dst[dstID]
	src := m.src[body.SourceID]
	if dst == nil || src == nil || src.typ != restoreFileTypeFile || string(body.SourceSnapshot) != "7" || body.SourcePath != "" {
		return copyChunkBody{}, fmt.Errorf("bad copy request %#v", body)
	}
	off, _ := strconv.ParseInt(body.SourceOffset, 10, 64)
	length, _ := strconv.ParseInt(body.Length, 10, 64)
	if body.TargetOffset != body.SourceOffset || off+length != src.size {
		return copyChunkBody{}, fmt.Errorf("unexpected copy range %#v for %d bytes", body, src.size)
	}
	n := length
	if m.chunk > 0 && n > m.chunk {
		n = m.chunk
	}
	if off+n > dst.size {
		dst.size = off + n
	}
	m.record("copy:" + dst.path)
	resp := copyChunkBody{Length: "0"}
	if remaining := length - n; remaining > 0 {
		next := strconv.FormatInt(off+n, 10)
		resp = copyChunkBody{SourceID: body.SourceID, SourceSnapshot: json.RawMessage("7"), SourceOffset: next, TargetOffset: next, Length: strconv.FormatInt(remaining, 10)}
	}
	if m.copyHook != nil {
		if err := m.copyHook(dst, body, &resp); err != nil {
			return copyChunkBody{}, err
		}
	}
	return resp, nil
}

func (m *memRestoreFS) setAttributes(_ context.Context, id string, attrs map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.setAttrErr != nil {
		return m.setAttrErr
	}
	n := m.dst[id]
	if n == nil {
		return &qumulo.APIError{StatusCode: 404}
	}
	if size, ok := attrs["size"]; ok {
		n.size, _ = strconv.ParseInt(size, 10, 64)
		m.record("truncate:" + n.path)
		return nil
	}
	n.mode, n.owner, n.group = attrs["mode"], attrs["owner"], attrs["group"]
	m.record("attrs:" + n.path)
	return nil
}

func testRestoreRequest() restoreRequest {
	return restoreRequest{SnapshotID: "7", SourceDirectoryID: "s0", DestinationID: "d0", DestinationPath: "/vols/r"}
}

func smallLimits() restoreLimits {
	return restoreLimits{PageSize: 2, MaxDepth: 16, MaxPages: 1000, Concurrency: 2, MaxChunkCalls: 100}
}

// buildSampleTree creates a tree with nested directories, enough entries to
// span several pages, and a file large enough for several chunks.
func buildSampleTree(m *memRestoreFS) {
	m.addSrc("s0", "f-a", "a.txt", restoreFileTypeFile, "0644", 10)
	dir1 := m.addSrc("s0", "dir1", "dir1", restoreFileTypeDirectory, "0750", 0)
	m.addSrc(dir1, "f-b", "b.bin", restoreFileTypeFile, "0600", 2500)
	dir2 := m.addSrc(dir1, "dir2", "dir2", restoreFileTypeDirectory, "0500", 0)
	m.addSrc(dir2, "f-c", "c.txt", restoreFileTypeFile, "0444", 0)
	m.addSrc(dir2, "f-d", "d.txt", restoreFileTypeFile, "0400", 7)
	for i := 0; i < 5; i++ {
		m.addSrc("s0", fmt.Sprintf("f-%d", i), fmt.Sprintf("f%d", i), restoreFileTypeFile, "0640", int64(i))
	}
	m.chunk = 1000
}

func indexOf(events []string, event string) int {
	for i, e := range events {
		if e == event {
			return i
		}
	}
	return -1
}

func TestRestoreTreeCopiesPagedNestedTreeAndFinalizesDeepestFirst(t *testing.T) {
	m := newMemRestoreFS("/vols/r")
	buildSampleTree(m)
	if err := restoreSnapshotTree(context.Background(), m, testRestoreRequest(), smallLimits()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"f-a", "f-b", "f-c", "f-d", "f-0", "f-4", "dir1", "dir2"} {
		src := m.src[id]
		dstID, ok := m.dstPaths["/vols/r"+src.path]
		if !ok {
			t.Fatalf("%s was not restored", src.path)
		}
		dst := m.dst[dstID]
		if dst.typ != src.typ || dst.mode != src.mode || dst.owner != "500" || dst.group != "513" {
			t.Fatalf("%s restored as %+v, want %+v", src.path, dst, src)
		}
		if src.typ == restoreFileTypeFile && dst.size != src.size {
			t.Fatalf("%s has %d bytes, want %d", src.path, dst.size, src.size)
		}
	}
	if m.dst["d0"].mode != "0777" || indexOf(m.events, "attrs:/vols/r") >= 0 {
		t.Fatal("restore changed the volume root, whose mode is owned by the StorageClass")
	}
	// Multi-chunk copy: 2500 bytes in 1000-byte chunks is three requests.
	copies := 0
	for _, e := range m.events {
		if e == "copy:/vols/r/dir1/b.bin" {
			copies++
		}
	}
	if copies != 3 {
		t.Fatalf("b.bin copied in %d requests, want 3", copies)
	}
	// Each object's attributes are applied after all of its content, and a
	// directory only after everything below it (deepest first).
	for _, path := range []string{"/vols/r/dir1/dir2", "/vols/r/dir1"} {
		attrs := indexOf(m.events, "attrs:"+path)
		for i, e := range m.events {
			target := strings.SplitN(e, ":", 2)[1]
			if strings.HasPrefix(target, path+"/") && i > attrs {
				t.Fatalf("%s finalized before %q: %v", path, e, m.events)
			}
		}
	}
	if indexOf(m.events, "attrs:/vols/r/dir1/b.bin") < indexOf(m.events, "copy:/vols/r/dir1/b.bin") {
		t.Fatal("file mode applied before its content")
	}
}

func TestRestoreTreeFailsClosedOnIncompleteOrInconsistentWire(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*memRestoreFS)
		want  error
	}{
		{"premature copy completion", func(m *memRestoreFS) {
			m.copyHook = func(_ *memNode, _ copyChunkBody, resp *copyChunkBody) error { *resp = copyChunkBody{}; return nil }
		}, errRestoreIncomplete},
		{"zero-length completion", func(m *memRestoreFS) {
			m.copyHook = func(_ *memNode, _ copyChunkBody, resp *copyChunkBody) error {
				*resp = copyChunkBody{Length: "0"}
				return nil
			}
		}, errRestoreIncomplete},
		{"continuation changes source", func(m *memRestoreFS) {
			m.copyHook = func(_ *memNode, _ copyChunkBody, resp *copyChunkBody) error {
				if resp.Length != "" {
					resp.SourceID = "f-a"
				}
				return nil
			}
		}, errRestoreIncomplete},
		{"continuation changes snapshot", func(m *memRestoreFS) {
			m.copyHook = func(_ *memNode, _ copyChunkBody, resp *copyChunkBody) error {
				if resp.Length != "" {
					resp.SourceSnapshot = json.RawMessage("8")
				}
				return nil
			}
		}, errRestoreIncomplete},
		{"continuation does not progress", func(m *memRestoreFS) {
			m.copyHook = func(_ *memNode, body copyChunkBody, resp *copyChunkBody) error {
				if resp.Length != "" {
					resp.SourceOffset, resp.TargetOffset = body.SourceOffset, body.SourceOffset
				}
				return nil
			}
		}, errRestoreIncomplete},
		{"continuation remaining length inconsistent", func(m *memRestoreFS) {
			m.copyHook = func(_ *memNode, _ copyChunkBody, resp *copyChunkBody) error {
				if resp.Length != "" {
					resp.Length = "1"
				}
				return nil
			}
		}, errRestoreIncomplete},
		{"continuation changes source stream", func(m *memRestoreFS) {
			m.copyHook = func(_ *memNode, body copyChunkBody, resp *copyChunkBody) error {
				if resp.Length != "" {
					resp.SourceStreamID, resp.SourceETag = "1", "e"
					if body.SourceOffset != "0" {
						resp.SourceStreamID = "2"
					}
				}
				return nil
			}
		}, errRestoreIncomplete},
		{"continuation changes source ETag", func(m *memRestoreFS) {
			m.copyHook = func(_ *memNode, body copyChunkBody, resp *copyChunkBody) error {
				if resp.Length != "" {
					resp.SourceStreamID, resp.SourceETag = "1", "e"
					if body.SourceOffset != "0" {
						resp.SourceETag = "e2"
					}
				}
				return nil
			}
		}, errRestoreIncomplete},
		{"continuation drops the bound source ETag", func(m *memRestoreFS) {
			m.copyHook = func(_ *memNode, body copyChunkBody, resp *copyChunkBody) error {
				if resp.Length != "" && body.SourceOffset == "0" {
					resp.SourceETag = "e"
				}
				return nil
			}
		}, errRestoreIncomplete},
		{"continuation carries an unusable source ETag", func(m *memRestoreFS) {
			m.copyHook = func(_ *memNode, _ copyChunkBody, resp *copyChunkBody) error {
				if resp.Length != "" {
					resp.SourceETag = "e\n"
				}
				return nil
			}
		}, errRestoreIncomplete},
		{"listing without child_count", func(m *memRestoreFS) {
			m.listHook = func(dirID, _ string, page *restorePage) {
				if dirID == "dir1" {
					page.HasChildCount, page.ChildCount = false, 0
				}
			}
		}, errRestoreIncomplete},
		{"child_count changes between pages", func(m *memRestoreFS) {
			m.listHook = func(dirID, after string, page *restorePage) {
				if dirID == "s0" && after != "" {
					page.ChildCount++
				}
			}
		}, errRestoreIncomplete},
		{"stalled listing cursor", func(m *memRestoreFS) {
			m.listHook = func(_, after string, page *restorePage) {
				if after != "" {
					page.Next = after
				}
			}
		}, errRestoreIncomplete},
		{"empty page with continuation", func(m *memRestoreFS) {
			m.listHook = func(_, after string, page *restorePage) {
				if after != "" {
					page.Entries = nil
				}
			}
		}, errRestoreIncomplete},
		{"short listing versus child_count", func(m *memRestoreFS) {
			m.listHook = func(dirID, _ string, page *restorePage) {
				if dirID == "dir2" && page.Next == "" && len(page.Entries) > 0 {
					page.Entries = page.Entries[:len(page.Entries)-1]
				}
			}
		}, errRestoreIncomplete},
		{"listing of another directory", func(m *memRestoreFS) {
			m.listHook = func(dirID, _ string, page *restorePage) {
				if dirID == "dir1" {
					page.DirectoryID = "dir2"
				}
			}
		}, errRestoreIncomplete},
		{"page larger than requested", func(m *memRestoreFS) {
			m.listHook = func(_, _ string, page *restorePage) {
				page.Entries = append(page.Entries, page.Entries...)
			}
		}, errRestoreIncomplete},
		{"symlink", func(m *memRestoreFS) {
			m.addSrc("dir2", "l-1", "link", qumulo.FileTypeSymlink, "0777", 4)
		}, errRestoreUnsupported},
		{"fifo", func(m *memRestoreFS) {
			m.addSrc("s0", "p-1", "pipe", "FS_FILE_TYPE_UNIX_PIPE", "0644", 0)
		}, errRestoreUnsupported},
		{"name the REST client cannot create", func(m *memRestoreFS) {
			m.addSrc("s0", "f-bs", `back\slash`, restoreFileTypeFile, "0644", 1)
		}, errRestoreUnsupported},
		{"missing mode", func(m *memRestoreFS) {
			m.src["f-d"].mode = ""
		}, errRestoreIncomplete},
		{"file without size", func(m *memRestoreFS) {
			m.src["f-d"].size = -1
		}, errRestoreIncomplete},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			m := newMemRestoreFS("/vols/r")
			buildSampleTree(m)
			test.setup(m)
			err := restoreSnapshotTree(context.Background(), m, testRestoreRequest(), smallLimits())
			if !errors.Is(err, test.want) {
				t.Fatalf("err=%v, want %v", err, test.want)
			}
		})
	}
}

func TestRestoreTreeFailsOnAttributeErrors(t *testing.T) {
	m := newMemRestoreFS("/vols/r")
	buildSampleTree(m)
	m.setAttrErr = &qumulo.APIError{StatusCode: 403, ErrorClass: qumulo.ErrClassAuthNotAuthorized}
	err := restoreSnapshotTree(context.Background(), m, testRestoreRequest(), smallLimits())
	if err == nil || !strings.Contains(err.Error(), "apply restored permissions") {
		t.Fatalf("mode error was not reported: %v", err)
	}
}

func TestRestoreTreeEnforcesCapacityAndDepth(t *testing.T) {
	m := newMemRestoreFS("/vols/r")
	buildSampleTree(m)
	req := testRestoreRequest()
	req.CapacityLimit = 100
	if err := restoreSnapshotTree(context.Background(), m, req, smallLimits()); !errors.Is(err, errRestoreCapacity) {
		t.Fatalf("capacity err=%v", err)
	}

	m = newMemRestoreFS("/vols/r")
	parent := "s0"
	for i := 0; i < 5; i++ {
		parent = m.addSrc(parent, fmt.Sprintf("deep-%d", i), fmt.Sprintf("d%d", i), restoreFileTypeDirectory, "0755", 0)
	}
	lim := smallLimits()
	lim.MaxDepth = 3
	if err := restoreSnapshotTree(context.Background(), m, testRestoreRequest(), lim); !errors.Is(err, errRestoreUnsupported) {
		t.Fatalf("depth err=%v", err)
	}
}

func TestRestoreTreeBoundsPendingDirectoriesPerLevel(t *testing.T) {
	// A wide directory of subdirectories: with a page size of 2 the engine
	// must never hold more than one page of pending subdirectories per level.
	m := newMemRestoreFS("/vols/r")
	for i := 0; i < 9; i++ {
		m.addSrc("s0", fmt.Sprintf("w-%d", i), fmt.Sprintf("w%d", i), restoreFileTypeDirectory, "0755", 0)
	}
	pages := 0
	m.listHook = func(dirID, _ string, page *restorePage) {
		if dirID == "s0" {
			pages++
		}
	}
	if err := restoreSnapshotTree(context.Background(), m, testRestoreRequest(), smallLimits()); err != nil {
		t.Fatal(err)
	}
	if pages != 5 {
		t.Fatalf("wide directory read in %d pages, want 5 bounded pages", pages)
	}
	// Pages are interleaved with descending: w0/w1 are finalized before the
	// third page of the root is requested.
	created := indexOf(m.events, "create:/vols/r/w2")
	if indexOf(m.events, "attrs:/vols/r/w1") > created {
		t.Fatalf("subdirectories were accumulated across pages: %v", m.events)
	}
}

func TestRestoreTreeResumesIntoOwnedStagingWithoutDeleting(t *testing.T) {
	m := newMemRestoreFS("/vols/r")
	buildSampleTree(m)
	fail := true
	m.copyHook = func(dst *memNode, _ copyChunkBody, _ *copyChunkBody) error {
		if fail && dst.path == "/vols/r/dir1/b.bin" {
			return &qumulo.APIError{StatusCode: 500, ErrorClass: "fs_quota_exceeded_error"}
		}
		return nil
	}
	if err := restoreSnapshotTree(context.Background(), m, testRestoreRequest(), smallLimits()); err == nil {
		t.Fatal("expected injected copy failure")
	}
	// A previous attempt also left a destination file larger than the source.
	m.dst[m.dstPaths["/vols/r/a.txt"]].size = 9999
	fail = false
	if err := restoreSnapshotTree(context.Background(), m, testRestoreRequest(), smallLimits()); !errors.Is(err, errRestoreIncomplete) {
		t.Fatalf("reused interrupted attempt: %v", err)
	}
	if got := m.dst[m.dstPaths["/vols/r/a.txt"]].size; got != 9999 || indexOf(m.events, "truncate:/vols/r/a.txt") >= 0 {
		t.Fatalf("prior attempt changed: %d", got)
	}
	fresh := newMemRestoreFS("/vols/r")
	buildSampleTree(fresh)
	if err := restoreSnapshotTree(context.Background(), fresh, testRestoreRequest(), smallLimits()); err != nil {
		t.Fatalf("resume in fresh attempt: %v", err)
	}
	if got := fresh.dst[fresh.dstPaths["/vols/r/a.txt"]].size; got != 10 {
		t.Fatalf("restored file has %d bytes, want 10", got)
	}
	for _, e := range m.events {
		if strings.HasPrefix(e, "delete") {
			t.Fatalf("restore deleted %q", e)
		}
	}
}

// Core's continuation may echo source_stream_id and source_etag; the engine
// binds them from the first continuation and forwards them on every later
// request (blocker 2: the shared fake requires them on continuations).
func TestRestoreTreeBindsAndForwardsCopyValidators(t *testing.T) {
	m := newMemRestoreFS("/vols/r")
	buildSampleTree(m)
	forwarded := 0
	m.copyHook = func(_ *memNode, body copyChunkBody, resp *copyChunkBody) error {
		if body.SourceOffset == "0" {
			if body.SourceStreamID != "" || body.SourceETag != "" {
				return fmt.Errorf("first request sent validators %#v", body)
			}
		} else {
			if body.SourceStreamID != "default" || body.SourceETag != "frozen" {
				return fmt.Errorf("continuation request did not forward the bound validators: %#v", body)
			}
			forwarded++
		}
		if resp.Length != "" {
			resp.SourceStreamID, resp.SourceETag = "default", "frozen"
		}
		return nil
	}
	if err := restoreSnapshotTree(context.Background(), m, testRestoreRequest(), smallLimits()); err != nil {
		t.Fatal(err)
	}
	if forwarded != 2 {
		t.Fatalf("validators forwarded on %d continuation requests, want 2", forwarded)
	}
}

// A restore job whose ownership gate closes stops writing: no destination
// write is issued after the gate refuses, and the error is the retryable
// ownership loss (never a permanent failure that could discard staging).
func TestRestoreTreeStopsWritingWhenGateCloses(t *testing.T) {
	for _, allowed := range []int{0, 1, 3, 6} {
		t.Run(fmt.Sprintf("after %d writes", allowed), func(t *testing.T) {
			m := newMemRestoreFS("/vols/r")
			buildSampleTree(m)
			var mu sync.Mutex
			passed := 0
			gate := func() error {
				mu.Lock()
				defer mu.Unlock()
				if passed >= allowed {
					return fmt.Errorf("%w: test", errRestoreOwnershipLost)
				}
				passed++
				return nil
			}
			err := restoreSnapshotTree(context.Background(), fencedRestoreFS{restoreFS: m, gate: gate}, testRestoreRequest(), smallLimits())
			if !errors.Is(err, errRestoreOwnershipLost) || isPermanentRestoreError(err) {
				t.Fatalf("err=%v", err)
			}
			writes := 0
			for _, e := range m.events {
				if !strings.HasPrefix(e, "delete") {
					writes++
				}
			}
			if writes > allowed {
				t.Fatalf("%d writes after the gate allowed %d: %v", writes, allowed, m.events)
			}
		})
	}
}

func TestRestoreTreeStopsOnCancellation(t *testing.T) {
	m := newMemRestoreFS("/vols/r")
	buildSampleTree(m)
	ctx, cancel := context.WithCancel(context.Background())
	m.copyHook = func(*memNode, copyChunkBody, *copyChunkBody) error {
		cancel()
		return nil
	}
	err := restoreSnapshotTree(ctx, m, testRestoreRequest(), smallLimits())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v", err)
	}
}

func TestRestoreTreeRejectsUnsafeRequests(t *testing.T) {
	m := newMemRestoreFS("/vols/r")
	for _, req := range []restoreRequest{
		{SnapshotID: "0", SourceDirectoryID: "s0", DestinationID: "d0", DestinationPath: "/vols/r"},
		{SnapshotID: "7", SourceDirectoryID: "../x", DestinationID: "d0", DestinationPath: "/vols/r"},
		{SnapshotID: "7", SourceDirectoryID: "s0", DestinationID: "%2F", DestinationPath: "/vols/r"},
		{SnapshotID: "7", SourceDirectoryID: "s0", DestinationID: "d0", DestinationPath: "/"},
	} {
		if err := restoreSnapshotTree(context.Background(), m, req, smallLimits()); err == nil {
			t.Fatalf("unsafe request accepted: %+v", req)
		}
	}
	if len(m.events) != 0 {
		t.Fatalf("unsafe request mutated the destination: %v", m.events)
	}
}

func TestIsPermanentRestoreError(t *testing.T) {
	for _, err := range []error{errRestoreCapacity, errRestoreUnsupported, errSnapshotNotFound, errSnapshotDeleting, errSnapshotIdentity} {
		if !isPermanentRestoreError(fmt.Errorf("wrapped: %w", err)) {
			t.Fatalf("%v should be permanent", err)
		}
	}
	for _, err := range []error{errRestoreIncomplete, errRestoreOwnershipLost, fmt.Errorf("%w: %w", errRestoreOwnershipLost, errRestoreUnsupported),
		context.Canceled, context.DeadlineExceeded, &qumulo.APIError{StatusCode: 500}, errors.New("boom")} {
		if isPermanentRestoreError(err) {
			t.Fatalf("%v must keep the staging for retry", err)
		}
	}
}

func (m *memRestoreFS) metadata(_ context.Context, id, snapshot string) (restoreMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.dst[id]
	if snapshot == "7" {
		n = m.src[id]
	}
	if n == nil {
		return restoreMetadata{}, errRestoreIncomplete
	}
	const ts = "2026-04-10T12:00:01.111Z"
	return restoreMetadata{ID: id, Type: n.typ, Size: flexInt64{n.size, true}, Mode: n.mode, Owner: n.owner, Group: n.group, Access: ts, Modified: ts, Created: ts}, nil
}
func (m *memRestoreFS) readRange(_ context.Context, id, snapshot string, offset, length int64) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.dst[id]
	if snapshot == "7" {
		n = m.src[id]
	}
	if n == nil || offset+length > n.size || length > verifyRangeBytes {
		return nil, errRestoreIncomplete
	}
	return make([]byte, length), nil
}
