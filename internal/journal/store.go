package journal

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// maxRecordBytes bounds journal record reads. Journal records are tiny
// metadata documents.
const maxRecordBytes = 512 << 10

// errCorruptRecord marks a persisted record that cannot be decoded or
// validated. Scans isolate these records instead of aborting.
var errCorruptRecord = errors.New("journal: malformed intent record")

// baseFileClient is the pre-existing Qumulo filesystem capability subset.
type baseFileClient interface {
	EnsureDirectory(ctx context.Context, fsPath, mode string) (*qumulo.FileAttributes, error)
	CreateFile(ctx context.Context, parent, name string) (*qumulo.FileAttributes, error)
	WriteFileData(ctx context.Context, id string, data []byte) error
	FileAttributes(ctx context.Context, fsPath string) (*qumulo.FileAttributes, error)
	ReadFileRange(ctx context.Context, id, snapshotID string, offset, length int64) ([]byte, error)
	ListDirectory(ctx context.Context, ref, snapshotID string) (*qumulo.DirectoryListing, error)
}

// FileClient is the narrow capability subset used by FileStore. ReadFile
// returns the immutable identity, ETag and data from one backend read so CAS
// updates can never be redirected to a recreated path. WriteFileIfMatch
// performs a conditional PUT against the immutable file ID (mapping HTTP 412
// to a precondition error), and RenameNoClobber publishes staged files
// exclusively using Qumulo's RENAME action with clobber:false.
//
// Deletion is typed as an optional capability (DeleteFile, or DoJSON for a
// direct REST DELETE) because Qumulo exposes file deletion through the generic
// REST call rather than a dedicated exported helper.
type FileClient interface {
	baseFileClient
	ReadFile(ctx context.Context, ref string) (fileID, etag string, data []byte, err error)
	WriteFileIfMatch(ctx context.Context, fileID, etag string, data []byte) error
	RenameNoClobber(ctx context.Context, oldPath, newPath string) error
}

// Compile-time confirmation that the production REST client satisfies the
// base filesystem operations and durable journal FileClient contract.
var (
	_ baseFileClient = (*qumulo.Connection)(nil)
	_ FileClient     = (*qumulo.Connection)(nil)
)

type filePathDeleter interface {
	DeleteFile(ctx context.Context, fsPath string) error
}

type fileRESTDeleter interface {
	DoJSON(ctx context.Context, method, pth string, query url.Values, headers http.Header, in, out any) (http.Header, error)
}

// FileStore persists each IntentRecord as validated JSON at
// <journalDir>/<safe-id>.json in a Qumulo directory. Cross-process update
// safety comes from ETag conditional PUTs, never from the process-local mutex.
type FileStore struct {
	client FileClient
	dir    string
	now    func() time.Time

	mu       sync.RWMutex
	ensureMu sync.Mutex
	ensured  bool

	corruptMu       sync.Mutex
	corrupt         []string
	corruptSnapshot []string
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

func isPreconditionFailed(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrStateConflict) {
		return true
	}
	if api, ok := qumulo.AsAPIError(err); ok && api.IsPreconditionFailed() {
		return true
	}
	return false
}

func decodeIntentRecord(data []byte, expectedID string) (IntentRecord, error) {
	var rec IntentRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return IntentRecord{}, fmt.Errorf("%w: decode intent %q: %v", errCorruptRecord, expectedID, err)
	}
	if err := validateIntentRecord(rec); err != nil {
		return IntentRecord{}, fmt.Errorf("%w: %v", errCorruptRecord, err)
	}
	if expectedID != "" && rec.ID != expectedID {
		return IntentRecord{}, fmt.Errorf("%w: record id %q does not match filename %q", errCorruptRecord, rec.ID, expectedID)
	}
	return rec, nil
}

type storedRecord struct {
	fileID string
	etag   string
	rec    IntentRecord
}

// readRecord performs one backend read that returns the immutable fileID,
// ETag and payload together, then decodes and validates the payload.
func (s *FileStore) readRecord(ctx context.Context, ref, expectedID string) (storedRecord, error) {
	fileID, etag, data, err := s.client.ReadFile(ctx, ref)
	if err != nil {
		if isFileNotFound(err) {
			return storedRecord{}, ErrIntentNotFound
		}
		return storedRecord{}, fmt.Errorf("journal: read intent %q: %w", expectedID, err)
	}
	if fileID == "" {
		return storedRecord{}, fmt.Errorf("journal: record %q has no stable id", expectedID)
	}
	if len(data) > maxRecordBytes {
		return storedRecord{}, fmt.Errorf("%w: record %q exceeds size limit", errCorruptRecord, expectedID)
	}
	rec, err := decodeIntentRecord(data, expectedID)
	if err != nil {
		return storedRecord{}, err
	}
	return storedRecord{fileID: fileID, etag: etag, rec: rec}, nil
}

func (s *FileStore) writeIfMatch(ctx context.Context, fileID, etag, id string, data []byte) error {
	if fileID == "" {
		return fmt.Errorf("journal: intent %q has no immutable file id for update", id)
	}
	if strings.TrimSpace(etag) == "" {
		return fmt.Errorf("journal: intent %q has no usable ETag for conditional update", id)
	}
	return s.client.WriteFileIfMatch(ctx, fileID, etag, data)
}

func (s *FileStore) createStagingFile(ctx context.Context, id string) (string, string, string, error) {
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		var token [8]byte
		if _, err := cryptorand.Read(token[:]); err != nil {
			return "", "", "", fmt.Errorf("journal: generate staging name: %w", err)
		}
		name := ".tmp-" + id + "-" + hex.EncodeToString(token[:])
		fsPath := path.Join(s.directory(), name)
		attrs, err := s.client.CreateFile(ctx, s.directory(), name)
		if err != nil {
			if isAlreadyExists(err) {
				lastErr = err
				continue
			}
			return "", "", "", fmt.Errorf("journal: create staging file %q: %w", name, err)
		}
		if attrs != nil && attrs.ID != "" {
			return name, fsPath, attrs.ID, nil
		}
		resolved, getErr := s.client.FileAttributes(ctx, fsPath)
		if getErr != nil {
			_ = s.deleteByIDOrPath(ctx, "", fsPath)
			return "", "", "", fmt.Errorf("journal: resolve staging file %q: %w", name, getErr)
		}
		if resolved == nil || resolved.ID == "" {
			_ = s.deleteByIDOrPath(ctx, "", fsPath)
			return "", "", "", fmt.Errorf("journal: staging file %q has no stable id", name)
		}
		return name, fsPath, resolved.ID, nil
	}
	return "", "", "", fmt.Errorf("journal: allocate staging file: %w", lastErr)
}

// PutIntent writes and validates the JSON payload into a staging file, then
// publishes it to <journalDir>/<safe-id>.json with an exclusive no-clobber
// rename. A duplicate ID is reported as ErrIntentExists and the staging file
// is removed.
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
	if !json.Valid(data) {
		return fmt.Errorf("journal: encoded intent %q is not valid JSON", rec.ID)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	stagingName, stagingPath, stagingID, err := s.createStagingFile(ctx, rec.ID)
	if err != nil {
		return err
	}
	if err := s.client.WriteFileData(ctx, stagingID, data); err != nil {
		_ = s.deleteByIDOrPath(ctx, stagingID, stagingPath)
		return fmt.Errorf("journal: write staged intent %q (%s): %w", rec.ID, stagingName, err)
	}

	// Read the staged payload back and validate it before publishing.
	readID, _, readData, readErr := s.client.ReadFile(ctx, stagingID)
	if readErr != nil {
		_ = s.deleteByIDOrPath(ctx, stagingID, stagingPath)
		return fmt.Errorf("journal: validate staged intent %q: %w", rec.ID, readErr)
	}
	if readID != "" && readID != stagingID {
		_ = s.deleteByIDOrPath(ctx, stagingID, stagingPath)
		return fmt.Errorf("journal: staged intent %q resolved to different file id %q", rec.ID, readID)
	}
	if _, err := decodeIntentRecord(readData, rec.ID); err != nil {
		_ = s.deleteByIDOrPath(ctx, stagingID, stagingPath)
		return fmt.Errorf("journal: validate staged intent %q: %w", rec.ID, err)
	}

	finalPath := s.recordPath(rec.ID)
	if err := s.client.RenameNoClobber(ctx, stagingPath, finalPath); err != nil {
		_ = s.deleteByIDOrPath(ctx, stagingID, stagingPath)
		if isAlreadyExists(err) {
			return ErrIntentExists
		}
		return fmt.Errorf("journal: publish intent %q: %w", rec.ID, err)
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
	stored, err := s.readRecord(ctx, s.recordPath(id), id)
	if err != nil {
		return IntentRecord{}, err
	}
	return cloneIntentRecord(stored.rec), nil
}

// UpdateState performs a read/CAS-check/conditional-PUT sequence against the
// immutable file ID and ETag returned by a single read. A state mismatch or a
// stale ETag (HTTP 412/precondition failure) is rejected with
// ErrStateConflict and left untouched.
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

	stored, err := s.readRecord(ctx, s.recordPath(id), id)
	if err != nil {
		return IntentRecord{}, err
	}
	if stored.rec.State != expectedState {
		return IntentRecord{}, ErrStateConflict
	}
	rec := stored.rec
	rec.State = nextState
	rec.LastError = lastErr
	rec.Attempt++
	rec.UpdatedAt = s.clock()
	data, err := json.Marshal(rec)
	if err != nil {
		return IntentRecord{}, fmt.Errorf("journal: encode intent %q: %w", id, err)
	}
	if err := s.writeIfMatch(ctx, stored.fileID, stored.etag, id, data); err != nil {
		if isPreconditionFailed(err) || isFileNotFound(err) {
			return IntentRecord{}, ErrStateConflict
		}
		return IntentRecord{}, fmt.Errorf("journal: update intent %q: %w", id, err)
	}
	return cloneIntentRecord(rec), nil
}

// ClaimIntent reads the current immutable file identity and ETag, verifies the
// expected state and attempt, and conditionally writes the claimed lease. A
// stale read or concurrent claim returns ErrStateConflict.
func (s *FileStore) ClaimIntent(ctx context.Context, id string, expectedState OperationState, expectedAttempt int, ownerID string, leaseUntil time.Time) (IntentRecord, error) {
	if err := ctx.Err(); err != nil {
		return IntentRecord{}, err
	}
	if err := validateIntentID(id); err != nil {
		return IntentRecord{}, err
	}
	if err := validateOperationState(expectedState); err != nil {
		return IntentRecord{}, err
	}
	if strings.TrimSpace(ownerID) == "" {
		return IntentRecord{}, errors.New("journal: claim owner id is required")
	}
	if s.client == nil {
		return IntentRecord{}, errors.New("journal: file client is nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	stored, err := s.readRecord(ctx, s.recordPath(id), id)
	if err != nil {
		return IntentRecord{}, err
	}
	if stored.rec.State != expectedState || stored.rec.Attempt != expectedAttempt {
		return IntentRecord{}, ErrStateConflict
	}
	rec := stored.rec
	rec.OwnerID = ownerID
	rec.Attempt++
	rec.LeaseUntil = leaseUntil
	rec.UpdatedAt = s.clock()
	data, err := json.Marshal(rec)
	if err != nil {
		return IntentRecord{}, fmt.Errorf("journal: encode claimed intent %q: %w", id, err)
	}
	if err := s.writeIfMatch(ctx, stored.fileID, stored.etag, id, data); err != nil {
		if isPreconditionFailed(err) || isFileNotFound(err) {
			return IntentRecord{}, ErrStateConflict
		}
		return IntentRecord{}, fmt.Errorf("journal: claim intent %q: %w", id, err)
	}
	return cloneIntentRecord(rec), nil
}

func (s *FileStore) resetCorruptRecords() {
	s.corruptMu.Lock()
	s.corrupt = nil
	s.corruptSnapshot = nil
	s.corruptMu.Unlock()
}

func (s *FileStore) recordCorrupt(name string) {
	s.corruptMu.Lock()
	s.corrupt = append(s.corrupt, name)
	s.corruptSnapshot = append(s.corruptSnapshot, name)
	s.corruptMu.Unlock()
}

func (s *FileStore) drainCorruptRecords() []string {
	s.corruptMu.Lock()
	out := append([]string(nil), s.corrupt...)
	s.corrupt = nil
	s.corruptMu.Unlock()
	return out
}

// CorruptFiles returns the filenames of malformed records isolated during the
// most recent ListPending scan.
func (s *FileStore) CorruptFiles() []string {
	s.corruptMu.Lock()
	defer s.corruptMu.Unlock()
	return append([]string(nil), s.corruptSnapshot...)
}

// ListPending lists all non-terminal records in the journal directory.
// Malformed or empty records are isolated (recorded as corrupt) and do not
// abort the scan of remaining valid records.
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
	s.resetCorruptRecords()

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
		ref := entry.ID
		if ref == "" {
			ref = s.recordPath(id)
		}
		stored, readErr := s.readRecord(ctx, ref, id)
		if readErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(readErr, ErrIntentNotFound) || isFileNotFound(readErr) {
				continue
			}
			// Isolate a malformed or unreadable record so one bad file never
			// aborts reconciliation of the remaining valid records.
			s.recordCorrupt(name)
			continue
		}
		if isPendingState(stored.rec.State) {
			out = append(out, cloneIntentRecord(stored.rec))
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
func (s *FileStore) UpdateStateFenced(ctx context.Context, id string, expectedState, nextState OperationState, lastErr string, expectedAttempt int, ownerID string, nextAttemptAt time.Time) (IntentRecord, error) {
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
	if strings.TrimSpace(ownerID) == "" {
		return IntentRecord{}, errors.New("journal: fenced update owner id is required")
	}
	if s.client == nil {
		return IntentRecord{}, errors.New("journal: file client is nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	stored, err := s.readRecord(ctx, s.recordPath(id), id)
	if err != nil {
		return IntentRecord{}, err
	}
	if stored.rec.State != expectedState || stored.rec.Attempt != expectedAttempt || stored.rec.OwnerID != ownerID {
		return IntentRecord{}, ErrStateConflict
	}
	rec := stored.rec
	rec.State = nextState
	rec.LastError = lastErr
	rec.Attempt++
	rec.UpdatedAt = s.clock()
	rec.NextAttemptAt = nextAttemptAt
	data, err := json.Marshal(rec)
	if err != nil {
		return IntentRecord{}, fmt.Errorf("journal: encode intent %q: %w", id, err)
	}
	if err := s.writeIfMatch(ctx, stored.fileID, stored.etag, id, data); err != nil {
		if isPreconditionFailed(err) || isFileNotFound(err) {
			return IntentRecord{}, ErrStateConflict
		}
		return IntentRecord{}, fmt.Errorf("journal: fenced update intent %q: %w", id, err)
	}
	return cloneIntentRecord(rec), nil
}

func (s *FileStore) RenewLease(ctx context.Context, id string, expectedState OperationState, expectedAttempt int, ownerID string, leaseUntil time.Time) (IntentRecord, error) {
	if err := ctx.Err(); err != nil {
		return IntentRecord{}, err
	}
	if err := validateIntentID(id); err != nil {
		return IntentRecord{}, err
	}
	if err := validateOperationState(expectedState); err != nil {
		return IntentRecord{}, err
	}
	if strings.TrimSpace(ownerID) == "" {
		return IntentRecord{}, errors.New("journal: lease renewal owner id is required")
	}
	if s.client == nil {
		return IntentRecord{}, errors.New("journal: file client is nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	stored, err := s.readRecord(ctx, s.recordPath(id), id)
	if err != nil {
		return IntentRecord{}, err
	}
	if stored.rec.State != expectedState || stored.rec.Attempt != expectedAttempt || stored.rec.OwnerID != ownerID {
		return IntentRecord{}, ErrStateConflict
	}
	rec := stored.rec
	rec.LeaseUntil = leaseUntil
	rec.UpdatedAt = s.clock()
	data, err := json.Marshal(rec)
	if err != nil {
		return IntentRecord{}, fmt.Errorf("journal: encode intent %q: %w", id, err)
	}
	if err := s.writeIfMatch(ctx, stored.fileID, stored.etag, id, data); err != nil {
		if isPreconditionFailed(err) || isFileNotFound(err) {
			return IntentRecord{}, ErrStateConflict
		}
		return IntentRecord{}, fmt.Errorf("journal: renew intent %q lease: %w", id, err)
	}
	return cloneIntentRecord(rec), nil
}

// ListAll lists every valid record, including terminal records, sorted by ID.
func (s *FileStore) ListAll(ctx context.Context) ([]IntentRecord, error) {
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
		ref := entry.ID
		if ref == "" {
			ref = s.recordPath(id)
		}
		stored, readErr := s.readRecord(ctx, ref, id)
		if readErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		out = append(out, cloneIntentRecord(stored.rec))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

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
