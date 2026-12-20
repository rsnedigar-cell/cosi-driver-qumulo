package journal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func testRecord(id string, state OperationState) IntentRecord {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return IntentRecord{
		ID:          id,
		Kind:        OpCreateBucket,
		State:       state,
		ResourceKey: "bucket/demo",
		TargetPath:  "/k8s-buckets/demo",
		OwnerID:     "owner-1",
		Metadata:    map[string]string{"request": id},
		CreatedAt:   now,
		UpdatedAt:   now,
		LeaseUntil:  now.Add(time.Minute),
	}
}

func TestMemoryStoreCRUDAndConflicts(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()

	rec := testRecord("rec-1", StatePending)
	if err := store.PutIntent(ctx, rec); err != nil {
		t.Fatalf("PutIntent: %v", err)
	}
	if err := store.PutIntent(ctx, rec); !errors.Is(err, ErrIntentExists) {
		t.Fatalf("duplicate PutIntent error = %v, want ErrIntentExists", err)
	}

	// Metadata returned from the store must not alias the caller's map.
	rec.Metadata["request"] = "mutated"
	got, err := store.GetIntent(ctx, "rec-1")
	if err != nil {
		t.Fatalf("GetIntent: %v", err)
	}
	if got.Metadata["request"] != "rec-1" {
		t.Fatalf("stored metadata aliased caller map: %v", got.Metadata)
	}
	if got.Kind != rec.Kind || got.State != StatePending || got.ResourceKey != rec.ResourceKey {
		t.Fatalf("GetIntent returned unexpected record: %+v", got)
	}

	if _, err := store.UpdateState(ctx, "rec-1", StateCommitting, StateCommitted, ""); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("mismatched UpdateState error = %v, want ErrStateConflict", err)
	}
	got, err = store.GetIntent(ctx, "rec-1")
	if err != nil {
		t.Fatalf("GetIntent after conflict: %v", err)
	}
	if got.State != StatePending || got.Attempt != 0 {
		t.Fatalf("conflicting update modified record: %+v", got)
	}

	updated, err := store.UpdateState(ctx, "rec-1", StatePending, StateCommitted, "partial warning")
	if err != nil {
		t.Fatalf("UpdateState: %v", err)
	}
	if updated.State != StateCommitted || updated.LastError != "partial warning" || updated.Attempt != 1 || updated.UpdatedAt.IsZero() {
		t.Fatalf("unexpected updated record: %+v", updated)
	}
	got, err = store.GetIntent(ctx, "rec-1")
	if err != nil {
		t.Fatalf("GetIntent after update: %v", err)
	}
	if got.State != StateCommitted || got.LastError != "partial warning" || got.Attempt != 1 {
		t.Fatalf("GetIntent did not observe update: %+v", got)
	}

	// ListPending includes only non-terminal states and is sorted by ID.
	for _, r := range []IntentRecord{
		testRecord("rec-4", StateCommitting),
		testRecord("rec-2", StateRollingBack),
		testRecord("rec-3", StateRolledBack),
		testRecord("rec-5", StateFailed),
		testRecord("rec-6", StatePending),
	} {
		if err := store.PutIntent(ctx, r); err != nil {
			t.Fatalf("PutIntent(%s): %v", r.ID, err)
		}
	}
	pending, err := store.ListPending(ctx)
	if err != nil {
		t.Fatalf("ListPending: %v", err)
	}
	var ids []string
	for _, r := range pending {
		ids = append(ids, r.ID)
	}
	wantIDs := []string{"rec-2", "rec-4", "rec-6"}
	if strings.Join(ids, ",") != strings.Join(wantIDs, ",") {
		t.Fatalf("ListPending ids = %v, want %v", ids, wantIDs)
	}

	if err := store.DeleteIntent(ctx, "rec-2"); err != nil {
		t.Fatalf("DeleteIntent: %v", err)
	}
	if _, err := store.GetIntent(ctx, "rec-2"); !errors.Is(err, ErrIntentNotFound) {
		t.Fatalf("GetIntent after delete error = %v, want ErrIntentNotFound", err)
	}
	if err := store.DeleteIntent(ctx, "rec-2"); !errors.Is(err, ErrIntentNotFound) {
		t.Fatalf("second DeleteIntent error = %v, want ErrIntentNotFound", err)
	}
	if _, err := store.UpdateState(ctx, "missing", StatePending, StateCommitted, ""); !errors.Is(err, ErrIntentNotFound) {
		t.Fatalf("UpdateState missing error = %v, want ErrIntentNotFound", err)
	}
	if _, err := store.GetIntent(ctx, "missing"); !errors.Is(err, ErrIntentNotFound) {
		t.Fatalf("GetIntent missing error = %v, want ErrIntentNotFound", err)
	}
}

func TestMemoryStoreRejectsUnsafeIntentIDs(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	badIDs := []string{
		"",
		"../escape",
		"a/b",
		`a\b`,
		".hidden",
		"a..b",
		"id with space",
		"bad\x00id",
		"new\nline",
		strings.Repeat("a", 129),
	}
	for _, id := range badIDs {
		rec := testRecord(id, StatePending)
		if err := store.PutIntent(ctx, rec); !errors.Is(err, ErrInvalidIntentID) {
			t.Errorf("PutIntent(%q) error = %v, want ErrInvalidIntentID", id, err)
		}
		if _, err := store.GetIntent(ctx, id); !errors.Is(err, ErrInvalidIntentID) {
			t.Errorf("GetIntent(%q) error = %v, want ErrInvalidIntentID", id, err)
		}
		if _, err := store.UpdateState(ctx, id, StatePending, StateCommitted, ""); !errors.Is(err, ErrInvalidIntentID) {
			t.Errorf("UpdateState(%q) error = %v, want ErrInvalidIntentID", id, err)
		}
		if err := store.DeleteIntent(ctx, id); !errors.Is(err, ErrInvalidIntentID) {
			t.Errorf("DeleteIntent(%q) error = %v, want ErrInvalidIntentID", id, err)
		}
	}
	if err := store.PutIntent(ctx, testRecord("valid-ID_1.2", StatePending)); err != nil {
		t.Fatalf("valid id rejected: %v", err)
	}
}

func TestMemoryStoreRespectsCanceledContext(t *testing.T) {
	store := NewMemoryStore()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := store.PutIntent(ctx, testRecord("rec-1", StatePending)); !errors.Is(err, context.Canceled) {
		t.Fatalf("PutIntent canceled error = %v, want context.Canceled", err)
	}
	if _, err := store.ListPending(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListPending canceled error = %v, want context.Canceled", err)
	}
}

// mockFileClient is a small in-memory Qumulo-like filesystem implementing
// FileClient plus the optional DoJSON deletion path.
type mockFileClient struct {
	mu        sync.Mutex
	seq       int
	files     map[string]*mockFile
	byID      map[string]string
	dirs      map[string]bool
	ensured   int
	readCalls int
}

type mockFile struct {
	id   string
	path string
	name string
	data []byte
}

func newMockFileClient() *mockFileClient {
	return &mockFileClient{
		files: make(map[string]*mockFile),
		byID:  make(map[string]string),
		dirs:  map[string]bool{"/": true},
	}
}

func notFoundErr() error {
	return &qumulo.APIError{StatusCode: http.StatusNotFound, ErrorClass: qumulo.ErrClassFSNoSuchEntry}
}

func existsErr() error {
	return &qumulo.APIError{StatusCode: http.StatusConflict, ErrorClass: qumulo.ErrClassFSEntryExists}
}

func cleanMockPath(p string) string {
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

func (m *mockFileClient) EnsureDirectory(ctx context.Context, fsPath, mode string) (*qumulo.FileAttributes, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := cleanMockPath(fsPath)
	parent := path.Dir(p)
	for parent != "/" {
		m.dirs[parent] = true
		parent = path.Dir(parent)
	}
	m.dirs[p] = true
	m.ensured++
	return &qumulo.FileAttributes{ID: "dir-" + strings.ReplaceAll(p, "/", "_"), Path: p, Type: qumulo.FileTypeDirectory}, nil
}

func (m *mockFileClient) CreateFile(ctx context.Context, parent, name string) (*qumulo.FileAttributes, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := path.Join(cleanMockPath(parent), name)
	if _, ok := m.files[p]; ok {
		return nil, existsErr()
	}
	m.seq++
	id := fmt.Sprintf("file-%d", m.seq)
	f := &mockFile{id: id, path: p, name: name}
	m.files[p] = f
	m.byID[id] = p
	return &qumulo.FileAttributes{ID: id, Path: p, Name: name, Type: qumulo.FileTypeFile, Size: "0"}, nil
}

func (m *mockFileClient) WriteFileData(ctx context.Context, id string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.byID[id]
	if !ok {
		return notFoundErr()
	}
	m.files[p].data = append([]byte(nil), data...)
	return nil
}

func (m *mockFileClient) FileAttributes(ctx context.Context, fsPath string) (*qumulo.FileAttributes, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := cleanMockPath(fsPath)
	if f, ok := m.files[p]; ok {
		return &qumulo.FileAttributes{
			ID:   f.id,
			Path: f.path,
			Name: f.name,
			Type: qumulo.FileTypeFile,
			Size: strconv.Itoa(len(f.data)),
		}, nil
	}
	if m.dirs[p] {
		return &qumulo.FileAttributes{ID: "dir-" + strings.ReplaceAll(p, "/", "_"), Path: p, Type: qumulo.FileTypeDirectory}, nil
	}
	return nil, notFoundErr()
}

func (m *mockFileClient) ReadFileRange(ctx context.Context, id, snapshotID string, offset, length int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.readCalls++
	p, ok := m.byID[id]
	if !ok {
		return nil, notFoundErr()
	}
	if snapshotID != "" {
		return nil, fmt.Errorf("mock does not support snapshots")
	}
	data := m.files[p].data
	if offset < 0 || length <= 0 || offset > int64(len(data)) {
		return nil, fmt.Errorf("invalid read range")
	}
	end := offset + length
	if end > int64(len(data)) {
		end = int64(len(data))
	}
	return append([]byte(nil), data[offset:end]...), nil
}

func (m *mockFileClient) ListDirectory(ctx context.Context, ref, snapshotID string) (*qumulo.DirectoryListing, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	dir := cleanMockPath(ref)
	if !m.dirs[dir] {
		return nil, notFoundErr()
	}
	out := &qumulo.DirectoryListing{Path: dir}
	for _, f := range m.files {
		if path.Dir(f.path) != dir {
			continue
		}
		out.Files = append(out.Files, qumulo.DirectoryEntry{
			Path: f.path,
			Name: f.name,
			Type: qumulo.FileTypeFile,
			ID:   f.id,
			Size: strconv.Itoa(len(f.data)),
		})
	}
	sort.Slice(out.Files, func(i, j int) bool { return out.Files[i].Name < out.Files[j].Name })
	out.ChildCount = len(out.Files)
	return out, nil
}

func (m *mockFileClient) DoJSON(ctx context.Context, method, pth string, query url.Values, headers http.Header, in, out any) (http.Header, error) {
	if method != http.MethodDelete {
		return nil, fmt.Errorf("mock DoJSON method not supported: %s", method)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ref := strings.TrimPrefix(pth, "/v1/files/")
	id, err := url.PathUnescape(ref)
	if err != nil {
		return nil, err
	}
	p, ok := m.byID[id]
	if !ok {
		return nil, notFoundErr()
	}
	delete(m.byID, id)
	delete(m.files, p)
	return nil, nil
}

func (m *mockFileClient) putRaw(p string, data []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	id := fmt.Sprintf("file-%d", m.seq)
	p = cleanMockPath(p)
	m.byID[id] = p
	m.dirs[path.Dir(p)] = true
	m.files[p] = &mockFile{id: id, path: p, name: path.Base(p), data: append([]byte(nil), data...)}
}

func TestFileStoreRoundTripWithMock(t *testing.T) {
	ctx := context.Background()
	client := newMockFileClient()
	store := NewFileStore(client, "/cosi/journal")

	rec := testRecord("rec-1", StatePending)
	if err := store.PutIntent(ctx, rec); err != nil {
		t.Fatalf("PutIntent: %v", err)
	}
	if err := store.PutIntent(ctx, rec); !errors.Is(err, ErrIntentExists) {
		t.Fatalf("duplicate PutIntent error = %v, want ErrIntentExists", err)
	}

	// Persisted content must be valid JSON at the exact safe path.
	client.mu.Lock()
	rawFile, ok := client.files["/cosi/journal/rec-1.json"]
	if !ok {
		client.mu.Unlock()
		t.Fatalf("record not persisted at expected path; files=%v", client.files)
	}
	raw := append([]byte(nil), rawFile.data...)
	client.mu.Unlock()
	if !json.Valid(raw) {
		t.Fatalf("persisted record is not valid JSON: %s", raw)
	}

	got, err := store.GetIntent(ctx, "rec-1")
	if err != nil {
		t.Fatalf("GetIntent: %v", err)
	}
	if got.ID != rec.ID || got.Kind != rec.Kind || got.State != rec.State || got.Metadata["request"] != "rec-1" {
		t.Fatalf("round-trip mismatch: got %+v want %+v", got, rec)
	}

	rec2 := testRecord("rec-2", StateRollingBack)
	rec3 := testRecord("rec-3", StateCommitted)
	if err := store.PutIntent(ctx, rec2); err != nil {
		t.Fatalf("PutIntent rec2: %v", err)
	}
	if err := store.PutIntent(ctx, rec3); err != nil {
		t.Fatalf("PutIntent rec3: %v", err)
	}
	pending, err := store.ListPending(ctx)
	if err != nil {
		t.Fatalf("ListPending: %v", err)
	}
	if len(pending) != 2 || pending[0].ID != "rec-1" || pending[1].ID != "rec-2" {
		t.Fatalf("ListPending = %+v, want rec-1 and rec-2", pending)
	}

	if _, err := store.UpdateState(ctx, "rec-1", StateCommitting, StateCommitted, ""); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("mismatched UpdateState error = %v, want ErrStateConflict", err)
	}
	updated, err := store.UpdateState(ctx, "rec-1", StatePending, StateCommitted, "done")
	if err != nil {
		t.Fatalf("UpdateState: %v", err)
	}
	if updated.State != StateCommitted || updated.LastError != "done" || updated.Attempt != 1 {
		t.Fatalf("unexpected updated record: %+v", updated)
	}
	got, err = store.GetIntent(ctx, "rec-1")
	if err != nil {
		t.Fatalf("GetIntent after update: %v", err)
	}
	if got.State != StateCommitted || got.LastError != "done" || got.Attempt != 1 {
		t.Fatalf("update was not persisted: %+v", got)
	}

	if err := store.DeleteIntent(ctx, "rec-2"); err != nil {
		t.Fatalf("DeleteIntent: %v", err)
	}
	if _, err := store.GetIntent(ctx, "rec-2"); !errors.Is(err, ErrIntentNotFound) {
		t.Fatalf("GetIntent after delete error = %v, want ErrIntentNotFound", err)
	}
	if err := store.DeleteIntent(ctx, "rec-2"); !errors.Is(err, ErrIntentNotFound) {
		t.Fatalf("second DeleteIntent error = %v, want ErrIntentNotFound", err)
	}
	if err := store.DeleteIntent(ctx, "missing"); !errors.Is(err, ErrIntentNotFound) {
		t.Fatalf("DeleteIntent missing error = %v, want ErrIntentNotFound", err)
	}
	if _, err := store.GetIntent(ctx, "missing"); !errors.Is(err, ErrIntentNotFound) {
		t.Fatalf("GetIntent missing error = %v, want ErrIntentNotFound", err)
	}
	if _, err := store.UpdateState(ctx, "missing", StatePending, StateCommitted, ""); !errors.Is(err, ErrIntentNotFound) {
		t.Fatalf("UpdateState missing error = %v, want ErrIntentNotFound", err)
	}
}

func TestFileStoreRejectsPathTraversalAndTamperedRecords(t *testing.T) {
	ctx := context.Background()
	client := newMockFileClient()
	store := NewFileStore(client, "/cosi/journal")

	badIDs := []string{"../escape", "dir/escape", `back\slash`, "..", "", "a..b", "has space"}
	for _, id := range badIDs {
		rec := testRecord(id, StatePending)
		if err := store.PutIntent(ctx, rec); !errors.Is(err, ErrInvalidIntentID) {
			t.Errorf("PutIntent(%q) error = %v, want ErrInvalidIntentID", id, err)
		}
		if _, err := store.GetIntent(ctx, id); !errors.Is(err, ErrInvalidIntentID) {
			t.Errorf("GetIntent(%q) error = %v, want ErrInvalidIntentID", id, err)
		}
		if _, err := store.UpdateState(ctx, id, StatePending, StateCommitted, ""); !errors.Is(err, ErrInvalidIntentID) {
			t.Errorf("UpdateState(%q) error = %v, want ErrInvalidIntentID", id, err)
		}
		if err := store.DeleteIntent(ctx, id); !errors.Is(err, ErrInvalidIntentID) {
			t.Errorf("DeleteIntent(%q) error = %v, want ErrInvalidIntentID", id, err)
		}
	}
	// No traversal path may have escaped the journal directory.
	client.mu.Lock()
	for p := range client.files {
		if !strings.HasPrefix(p, "/cosi/journal/") {
			t.Errorf("record escaped journal directory: %s", p)
		}
	}
	client.mu.Unlock()

	// A tampered record whose embedded ID disagrees with its filename fails.
	client.putRaw("/cosi/journal/forged.json", []byte(`{"id":"other","kind":"create_bucket","state":"pending"}`))
	if _, err := store.GetIntent(ctx, "forged"); err == nil {
		t.Fatal("GetIntent accepted record with mismatched embedded id")
	}
	// Invalid JSON and unknown states are rejected.
	client.putRaw("/cosi/journal/badjson.json", []byte(`{not-json`))
	if _, err := store.GetIntent(ctx, "badjson"); err == nil {
		t.Fatal("GetIntent accepted invalid JSON")
	}
	client.putRaw("/cosi/journal/badstate.json", []byte(`{"id":"badstate","kind":"create_bucket","state":"bogus"}`))
	if _, err := store.GetIntent(ctx, "badstate"); err == nil {
		t.Fatal("GetIntent accepted unknown state")
	}
}

func TestFileStoreValidatesFileClientInterface(t *testing.T) {
	// Compile-time assertion in store.go covers *qumulo.Connection; this test
	// keeps the mock honest as well.
	var _ FileClient = newMockFileClient()
}
