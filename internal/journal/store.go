package journal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// maxRecordBytes bounds journal record reads. ReadFileRange itself caps a
// single request at 512 KiB; journal records are tiny metadata documents.
const maxRecordBytes = 512 << 10

// FileClient is the narrow subset of *qumulo.Connection used by FileStore.
// Deletion is typed as an optional capability (DeleteFile, or DoJSON for a
// direct REST DELETE) because Qumulo exposes file deletion through the generic
// REST call rather than a dedicated exported helper.
type FileClient interface {
	EnsureDirectory(ctx context.Context, fsPath, mode string) (*qumulo.FileAttributes, error)
	CreateFile(ctx context.Context, parent, name string) (*qumulo.FileAttributes, error)
	WriteFileData(ctx context.Context, id string, data []byte) error
	FileAttributes(ctx context.Context, fsPath string) (*qumulo.FileAttributes, error)
	ReadFileRange(ctx context.Context, id, snapshotID string, offset, length int64) ([]byte, error)
	ListDirectory(ctx context.Context, ref, snapshotID string) (*qumulo.DirectoryListing, error)
}

// Compile-time confirmation that the production REST client satisfies the
// interface directly.
var _ FileClient = (*qumulo.Connection)(nil)

type filePathDeleter interface {
	DeleteFile(ctx context.Context, fsPath string) error
}

type fileRESTDeleter interface {
	DoJSON(ctx context.Context, method, pth string, query url.Values, headers http.Header, in, out any) (http.Header, error)
}

// FileStore persists each IntentRecord as validated JSON at
// <journalDir>/<safe-id>.json in a Qumulo directory.
type FileStore struct {
	client FileClient
	dir    string
	now    func() time.Time

	mu       sync.RWMutex
	ensureMu sync.Mutex
	ensured  bool
}

// NewFileStore creates a journal store rooted at dir. The directory is created
// lazily on the first operation so construction cannot fail independently of
// a request context.
func NewFileStore(client FileClient, dir string) *FileStore {
	return &FileStore{
		client: client,
		dir:    strings.TrimRight(dir, "/"),
		now:    time.Now,
	}
}

func (s *FileStore) clock() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func (s *FileStore) directory() string {
	if s.dir == "" {
		return "/"
	}
	return s.dir
}

func (s *FileStore) recordPath(id string) string {
	return path.Join(s.directory(), id+".json")
}

func (s *FileStore) ensureDirectory(ctx context.Context) error {
	if s.client == nil {
		return errors.New("journal: file client is nil")
	}
	s.ensureMu.Lock()
	defer s.ensureMu.Unlock()
	if s.ensured {
		return nil
	}
	if _, err := s.client.EnsureDirectory(ctx, s.directory(), ""); err != nil {
		return fmt.Errorf("journal: ensure directory %q: %w", s.directory(), err)
	}
	s.ensured = true
	return nil
}

func isFileNotFound(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrIntentNotFound) || errors.Is(err, os.ErrNotExist) {
		return true
	}
	if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
		return true
	}
	return false
}

func isAlreadyExists(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrIntentExists) {
		return true
	}
	if api, ok := qumulo.AsAPIError(err); ok && api.IsAlreadyExists() {
		return true
	}
	return false
}

func (s *FileStore) readFileData(ctx context.Context, fileID, sizeText string) ([]byte, error) {
	if fileID == "" {
		return nil, errors.New("journal: referenced file has no stable id")
	}
	length := int64(maxRecordBytes)
	if sizeText != "" {
		size, err := strconv.ParseInt(sizeText, 10, 64)
		if err != nil || size < 0 {
			return nil, fmt.Errorf("journal: invalid file size %q", sizeText)
		}
		if size > maxRecordBytes {
			return nil, fmt.Errorf("journal: record file size %d exceeds limit", size)
		}
		if size == 0 {
			return []byte{}, nil
		}
		length = size
	}
	data, err := s.client.ReadFileRange(ctx, fileID, "", 0, length)
	if err != nil {
		if isFileNotFound(err) {
			return nil, ErrIntentNotFound
		}
		return nil, fmt.Errorf("journal: read record file %q: %w", fileID, err)
	}
	if len(data) > maxRecordBytes {
		return nil, fmt.Errorf("journal: record data exceeds limit")
	}
	return data, nil
}

func decodeIntentRecord(data []byte, expectedID string) (IntentRecord, error) {
	var rec IntentRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return IntentRecord{}, fmt.Errorf("journal: decode intent %q: %w", expectedID, err)
	}
	if err := validateIntentRecord(rec); err != nil {
		return IntentRecord{}, err
	}
	if expectedID != "" && rec.ID != expectedID {
		return IntentRecord{}, fmt.Errorf("journal: record id %q does not match filename %q", rec.ID, expectedID)
	}
	return rec, nil
}

func (s *FileStore) getIntentLocked(ctx context.Context, id string) (IntentRecord, error) {
	fsPath := s.recordPath(id)
	attrs, err := s.client.FileAttributes(ctx, fsPath)
	if err != nil {
		if isFileNotFound(err) {
			return IntentRecord{}, ErrIntentNotFound
		}
		return IntentRecord{}, fmt.Errorf("journal: inspect intent %q: %w", id, err)
	}
	if attrs == nil {
		return IntentRecord{}, fmt.Errorf("journal: inspect intent %q returned no attributes", id)
	}
	if attrs.Type != "" && attrs.Type != qumulo.FileTypeFile {
		return IntentRecord{}, fmt.Errorf("journal: intent %q is not a regular file", id)
	}
	data, err := s.readFileData(ctx, attrs.ID, attrs.Size)
	if err != nil {
		return IntentRecord{}, err
	}
	return decodeIntentRecord(data, id)
}

// PutIntent creates <journalDir>/<safe-id>.json exclusively. A duplicate ID is
// reported as ErrIntentExists.
func (s *FileStore) PutIntent(ctx context.Context, rec IntentRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateIntentRecord(rec); err != nil {
		return err
	}
	if err := s.ensureDirectory(ctx); err != nil {
		return err
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("journal: encode intent %q: %w", rec.ID, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	fsPath := s.recordPath(rec.ID)
	if attrs, err := s.client.FileAttributes(ctx, fsPath); err == nil && attrs != nil {
		return ErrIntentExists
	} else if err != nil && !isFileNotFound(err) {
		return fmt.Errorf("journal: inspect existing intent %q: %w", rec.ID, err)
	}

	attrs, err := s.client.CreateFile(ctx, s.directory(), rec.ID+".json")
	if err != nil {
		// A concurrent creator wins; reconcile the ambiguous failure by
		// checking whether the record now exists.
		if existing, getErr := s.client.FileAttributes(ctx, fsPath); getErr == nil && existing != nil {
			return ErrIntentExists
		}
		if isAlreadyExists(err) {
			return ErrIntentExists
		}
		return fmt.Errorf("journal: create intent %q: %w", rec.ID, err)
	}
	if attrs == nil {
		return fmt.Errorf("journal: create intent %q returned no attributes", rec.ID)
	}
	fileID := attrs.ID
	if fileID == "" {
		resolved, getErr := s.client.FileAttributes(ctx, fsPath)
		if getErr != nil {
			return fmt.Errorf("journal: resolve created intent %q: %w", rec.ID, getErr)
		}
		if resolved == nil || resolved.ID == "" {
			return fmt.Errorf("journal: created intent %q has no stable id", rec.ID)
		}
		fileID = resolved.ID
	}
	if err := s.client.WriteFileData(ctx, fileID, data); err != nil {
		// Best effort cleanup of an empty/partial record on write failure.
		_ = s.deleteByIDOrPath(ctx, fileID, fsPath)
		return fmt.Errorf("journal: write intent %q: %w", rec.ID, err)
	}
	return nil
}

// GetIntent reads and validates a persisted record.
func (s *FileStore) GetIntent(ctx context.Context, id string) (IntentRecord, error) {
	if err := ctx.Err(); err != nil {
		return IntentRecord{}, err
	}
	if err := validateIntentID(id); err != nil {
		return IntentRecord{}, err
	}
	if s.client == nil {
		return IntentRecord{}, errors.New("journal: file client is nil")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.getIntentLocked(ctx, id)
}

// UpdateState performs a read/CAS-check/write sequence guarded locally by the
// store lock. State mismatch is rejected with ErrStateConflict and left
// untouched.
func (s *FileStore) UpdateState(ctx context.Context, id string, expectedState, nextState OperationState, lastErr string) (IntentRecord, error) {
	if err := ctx.Err(); err != nil {
		return IntentRecord{}, err
	}
	if err := validateIntentID(id); err != nil {
		return IntentRecord{}, err
	}
	if err := validateOperationState(expectedState); err != nil {
		return IntentRecord{}, err
	}
	if err := validateOperationState(nextState); err != nil {
		return IntentRecord{}, err
	}
	if s.client == nil {
		return IntentRecord{}, errors.New("journal: file client is nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, err := s.getIntentLocked(ctx, id)
	if err != nil {
		return IntentRecord{}, err
	}
	if rec.State != expectedState {
		return IntentRecord{}, ErrStateConflict
	}
	rec.State = nextState
	rec.LastError = lastErr
	rec.Attempt++
	rec.UpdatedAt = s.clock()
	data, err := json.Marshal(rec)
	if err != nil {
		return IntentRecord{}, fmt.Errorf("journal: encode intent %q: %w", id, err)
	}
	fsPath := s.recordPath(id)
	attrs, err := s.client.FileAttributes(ctx, fsPath)
	if err != nil {
		if isFileNotFound(err) {
			return IntentRecord{}, ErrIntentNotFound
		}
		return IntentRecord{}, fmt.Errorf("journal: inspect intent %q for update: %w", id, err)
	}
	if attrs == nil || attrs.ID == "" {
		return IntentRecord{}, fmt.Errorf("journal: intent %q has no stable id for update", id)
	}
	if attrs.Type != "" && attrs.Type != qumulo.FileTypeFile {
		return IntentRecord{}, fmt.Errorf("journal: intent %q is not a regular file", id)
	}
	if err := s.client.WriteFileData(ctx, attrs.ID, data); err != nil {
		return IntentRecord{}, fmt.Errorf("journal: update intent %q: %w", id, err)
	}
	return cloneIntentRecord(rec), nil
}

// ListPending lists all non-terminal records in the journal directory.
func (s *FileStore) ListPending(ctx context.Context) ([]IntentRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.client == nil {
		return nil, errors.New("journal: file client is nil")
	}
	if err := s.ensureDirectory(ctx); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	listing, err := s.client.ListDirectory(ctx, s.directory(), "")
	if err != nil {
		if isFileNotFound(err) {
			return []IntentRecord{}, nil
		}
		return nil, fmt.Errorf("journal: list directory %q: %w", s.directory(), err)
	}
	if listing == nil {
		return []IntentRecord{}, nil
	}
	out := make([]IntentRecord, 0)
	for _, entry := range listing.Files {
		name := entry.Name
		if name == "" && entry.Path != "" {
			name = path.Base(entry.Path)
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		if entry.Type != "" && entry.Type != qumulo.FileTypeFile {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		if err := validateIntentID(id); err != nil {
			continue
		}
		var rec IntentRecord
		if entry.ID != "" {
			data, readErr := s.readFileData(ctx, entry.ID, entry.Size)
			if readErr != nil {
				return nil, readErr
			}
			rec, err = decodeIntentRecord(data, id)
			if err != nil {
				return nil, err
			}
		} else {
			rec, err = s.getIntentLocked(ctx, id)
			if err != nil {
				return nil, err
			}
		}
		if isPendingState(rec.State) {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *FileStore) deleteByIDOrPath(ctx context.Context, fileID, fsPath string) error {
	if deleter, ok := s.client.(filePathDeleter); ok {
		err := deleter.DeleteFile(ctx, fsPath)
		if isFileNotFound(err) {
			return ErrIntentNotFound
		}
		return err
	}
	if rest, ok := s.client.(fileRESTDeleter); ok {
		if fileID == "" {
			return errors.New("journal: cannot delete file without a stable id")
		}
		ref := "/v1/files/" + url.PathEscape(fileID)
		_, err := rest.DoJSON(ctx, http.MethodDelete, ref, nil, nil, nil, nil)
		if isFileNotFound(err) {
			return ErrIntentNotFound
		}
		return err
	}
	return errors.New("journal: file client does not support deletion")
}

// DeleteIntent removes a persisted record. A missing record returns
// ErrIntentNotFound.
func (s *FileStore) DeleteIntent(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateIntentID(id); err != nil {
		return err
	}
	if s.client == nil {
		return errors.New("journal: file client is nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	fsPath := s.recordPath(id)
	attrs, err := s.client.FileAttributes(ctx, fsPath)
	if err != nil {
		if isFileNotFound(err) {
			return ErrIntentNotFound
		}
		return fmt.Errorf("journal: inspect intent %q for delete: %w", id, err)
	}
	if attrs == nil {
		return ErrIntentNotFound
	}
	fileID := attrs.ID
	if err := s.deleteByIDOrPath(ctx, fileID, fsPath); err != nil {
		if errors.Is(err, ErrIntentNotFound) {
			return ErrIntentNotFound
		}
		return fmt.Errorf("journal: delete intent %q: %w", id, err)
	}
	return nil
}
