// Package dataset binds one Qumulo directory to both S3 COSI (bucket) and
// RWX NFS/SMB CSI (export/share) under a single directory quota, a single
// snapshot policy, and one aligned tenant identity.
package dataset

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
)

// Sentinel errors returned by the binder. Callers should compare with
// errors.Is.
var (
	ErrInvalidSpec        = errors.New("dataset: invalid binding spec")
	ErrBindingConflict    = errors.New("dataset: binding conflict")
	ErrBindingNotFound    = errors.New("dataset: binding not found")
	ErrBindingInProgress  = errors.New("dataset: binding is not active")
	ErrRootMismatch       = errors.New("dataset: protocol root mismatch")
	ErrProtocolNotBound   = errors.New("dataset: protocol not bound")
	ErrRevisionConflict   = errors.New("dataset: revision conflict")
	ErrNotFound           = errors.New("dataset: resource not found")
	ErrBackendUnavailable = errors.New("dataset: backend unavailable")
)

const (
	defaultMode = "0770"

	ProtocolS3  = "s3"
	ProtocolNFS = "nfs"
	ProtocolSMB = "smb"
)

// BindingState is the lifecycle state of a dataset binding record.
type BindingState string

const (
	StateCreating BindingState = "Creating"
	StateActive   BindingState = "Active"
	StateDeleting BindingState = "Deleting"
)

// DirectoryState is the live directory metadata returned by the backend.
type DirectoryState struct {
	Path   string
	FileID string
	Mode   string
	UID    uint32
	GID    uint32
	AuthID string
}

// Common aliases keep the public API readable for callers that prefer the
// Info suffix.
type (
	DirectoryInfo      = DirectoryState
	QuotaInfo          = QuotaState
	SnapshotPolicyInfo = SnapshotPolicyState
	BucketInfo         = BucketState
	NFSExportInfo      = NFSExportState
	SMBShareInfo       = SMBShareState
)

// Aliases for the lifecycle state constants.
const (
	BindingStateCreating = StateCreating
	BindingStateActive   = StateActive
	BindingStateDeleting = StateDeleting
)

// QuotaState is the live directory quota returned by the backend.
type QuotaState struct {
	FileID     string
	LimitBytes int64
}

// SnapshotPolicyState is the live snapshot policy attached to a directory.
type SnapshotPolicyState struct {
	FileID   string
	PolicyID string
}

// BucketState is a live S3 bucket binding.
type BucketState struct {
	BucketName string
	FSPath     string
	AccessMode string
	Identity   policy.TenantIdentity
}

// NFSExportState is a live NFS export binding.
type NFSExportState struct {
	ExportPath string
	FSPath     string
	Identity   policy.TenantIdentity
}

// SMBShareState is a live SMB share binding.
type SMBShareState struct {
	ShareName string
	FSPath    string
	Identity  policy.TenantIdentity
}

// DatasetBackend is the Qumulo capability surface required by the dual
// protocol dataset binder. Every operation must be idempotent: Ensure* creates
// or reconciles a resource, Delete* treats an absent resource as success (or
// returns ErrNotFound, which the binder tolerates during cleanup), and Get*
// returns (nil, ErrNotFound) for an absent resource.
type DatasetBackend interface {
	EnsureDirectory(ctx context.Context, path, mode string, uid, gid uint32, authID string) (fileID string, err error)
	GetDirectory(ctx context.Context, path string) (*DirectoryState, error)
	SetPermissions(ctx context.Context, fileID, mode string, uid, gid uint32, authID string) error

	EnsureQuota(ctx context.Context, fileID string, limitBytes int64) error
	GetQuota(ctx context.Context, fileID string) (*QuotaState, error)
	DeleteQuota(ctx context.Context, fileID string) error

	AttachSnapshotPolicy(ctx context.Context, fileID, policyID string) error
	GetSnapshotPolicy(ctx context.Context, fileID string) (*SnapshotPolicyState, error)
	DetachSnapshotPolicy(ctx context.Context, fileID, policyID string) error

	EnsureBucket(ctx context.Context, bucketName, fsPath, accessMode string, identity policy.TenantIdentity) error
	GetBucket(ctx context.Context, bucketName string) (*BucketState, error)
	DeleteBucket(ctx context.Context, bucketName string) error

	EnsureNFSExport(ctx context.Context, exportPath, fsPath string, identity policy.TenantIdentity) error
	GetNFSExport(ctx context.Context, exportPath string) (*NFSExportState, error)
	DeleteNFSExport(ctx context.Context, exportPath string) error

	EnsureSMBShare(ctx context.Context, shareName, fsPath string, identity policy.TenantIdentity) error
	GetSMBShare(ctx context.Context, shareName string) (*SMBShareState, error)
	DeleteSMBShare(ctx context.Context, shareName string) error

	DeleteDirectory(ctx context.Context, fileID string) error
}

// IsNotFound reports whether err is a resource-not-found error from a
// backend or store.
func IsNotFound(err error) bool {
	return errors.Is(err, ErrNotFound) || errors.Is(err, os.ErrNotExist)
}

// BindingRecord is the durable, CAS-protected binding of a dataset ID to its
// directory and protocol resources. ActiveProtocols refcounts each attached
// protocol so protocol-scoped unbind can never tear down shared resources
// while another protocol still uses the directory.
type BindingRecord struct {
	DatasetID       string                    `json:"dataset_id"`
	Generation      uint64                    `json:"generation"`
	Revision        uint64                    `json:"revision"`
	ActiveProtocols map[string]int            `json:"active_protocols"`
	FileID          string                    `json:"file_id"`
	Spec            policy.DatasetBindingSpec `json:"spec"`
	CreatedAt       time.Time                 `json:"created_at"`
	UpdatedAt       time.Time                 `json:"updated_at"`
	State           BindingState              `json:"state"`
}

// Clone returns a deep copy of the binding record.
func (r *BindingRecord) Clone() *BindingRecord {
	if r == nil {
		return nil
	}
	out := *r
	out.ActiveProtocols = make(map[string]int, len(r.ActiveProtocols))
	for k, v := range r.ActiveProtocols {
		out.ActiveProtocols[k] = v
	}
	out.Spec.Protocols = append([]string(nil), r.Spec.Protocols...)
	return &out
}

// BindingStore persists BindingRecords with optimistic concurrency control.
// CompareAndSwap must update only when the stored revision equals
// expectedRevision; Create must fail if the dataset ID already exists.
type BindingStore interface {
	Get(ctx context.Context, datasetID string) (*BindingRecord, error)
	Create(ctx context.Context, record *BindingRecord) error
	CompareAndSwap(ctx context.Context, datasetID string, expectedRevision uint64, next *BindingRecord) error
	Delete(ctx context.Context, datasetID string, expectedRevision uint64) error
	List(ctx context.Context) ([]*BindingRecord, error)
}

// MemoryBindingStore is a concurrency-safe, process-local CAS BindingStore
// for unit tests and controller wiring.
type MemoryBindingStore struct {
	mu      sync.RWMutex
	records map[string]*BindingRecord
}

// NewMemoryBindingStore returns an empty in-memory store.
func NewMemoryBindingStore() *MemoryBindingStore {
	return &MemoryBindingStore{records: make(map[string]*BindingRecord)}
}

func checkCtx(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}

// Get returns a deep copy of the record for datasetID.
func (s *MemoryBindingStore) Get(ctx context.Context, datasetID string) (*BindingRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[datasetID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrBindingNotFound, datasetID)
	}
	return rec.Clone(), nil
}

// Create inserts a new record. Existing records are never overwritten.
func (s *MemoryBindingStore) Create(ctx context.Context, record *BindingRecord) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if record == nil || record.DatasetID == "" {
		return fmt.Errorf("%w: missing dataset id", ErrInvalidSpec)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.records == nil {
		s.records = make(map[string]*BindingRecord)
	}
	if _, ok := s.records[record.DatasetID]; ok {
		return fmt.Errorf("%w: dataset %s already exists", ErrRevisionConflict, record.DatasetID)
	}
	cp := record.Clone()
	if cp.Revision == 0 {
		cp.Revision = 1
	}
	if cp.Generation == 0 {
		cp.Generation = 1
	}
	if cp.ActiveProtocols == nil {
		cp.ActiveProtocols = map[string]int{}
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = cp.CreatedAt
	}
	s.records[record.DatasetID] = cp
	return nil
}

// CompareAndSwap replaces a record only when its stored revision matches
// expectedRevision.
func (s *MemoryBindingStore) CompareAndSwap(ctx context.Context, datasetID string, expectedRevision uint64, next *BindingRecord) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if next == nil || next.DatasetID != datasetID {
		return fmt.Errorf("%w: next record dataset id mismatch", ErrInvalidSpec)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.records[datasetID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrBindingNotFound, datasetID)
	}
	if cur.Revision != expectedRevision {
		return fmt.Errorf("%w: dataset %s expected revision %d, got %d", ErrRevisionConflict, datasetID, expectedRevision, cur.Revision)
	}
	if next.Revision <= expectedRevision {
		return fmt.Errorf("%w: next revision %d must exceed %d", ErrRevisionConflict, next.Revision, expectedRevision)
	}
	cp := next.Clone()
	if cp.ActiveProtocols == nil {
		cp.ActiveProtocols = map[string]int{}
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = cur.CreatedAt
	}
	s.records[datasetID] = cp
	return nil
}

// Delete removes a record only when its stored revision matches
// expectedRevision.
func (s *MemoryBindingStore) Delete(ctx context.Context, datasetID string, expectedRevision uint64) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.records[datasetID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrBindingNotFound, datasetID)
	}
	if cur.Revision != expectedRevision {
		return fmt.Errorf("%w: dataset %s expected revision %d, got %d", ErrRevisionConflict, datasetID, expectedRevision, cur.Revision)
	}
	delete(s.records, datasetID)
	return nil
}

// List returns deep copies of all binding records ordered by dataset ID.
func (s *MemoryBindingStore) List(ctx context.Context) ([]*BindingRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*BindingRecord, 0, len(s.records))
	for _, rec := range s.records {
		out = append(out, rec.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DatasetID < out[j].DatasetID })
	return out, nil
}

// BinderOptions controls path safety, legacy-mode compatibility, and time.
type BinderOptions struct {
	// AllowedBasePaths, when non-empty, restricts every FSPath to lie at or
	// under one of these absolute canonical paths.
	AllowedBasePaths []string
	// AllowLegacyWorldWritable permits modes with the other-write bit set.
	// It defaults to false; world-writable datasets are rejected.
	AllowLegacyWorldWritable bool
	// Now overrides the clock in tests. Defaults to time.Now.
	Now func() time.Time
}

// Binder provides race-free dual-protocol dataset binding.
type Binder struct {
	backend DatasetBackend
	store   BindingStore
	opts    BinderOptions

	mu    sync.Mutex
	locks map[string]*datasetLock
}

type datasetLock struct {
	mu   sync.Mutex
	refs int
}

// NewBinder builds a Binder over backend and store. opts may be passed once;
// extra values beyond the first are ignored.
func NewBinder(backend DatasetBackend, store BindingStore, opts ...BinderOptions) *Binder {
	var o BinderOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	return &Binder{
		backend: backend,
		store:   store,
		opts:    o,
		locks:   make(map[string]*datasetLock),
	}
}

func (b *Binder) now() time.Time {
	if b.opts.Now != nil {
		return b.opts.Now().UTC()
	}
	return time.Now().UTC()
}

func (b *Binder) lockDataset(datasetID string) func() {
	b.mu.Lock()
	l := b.locks[datasetID]
	if l == nil {
		l = &datasetLock{}
		b.locks[datasetID] = l
	}
	l.refs++
	b.mu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		b.mu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(b.locks, datasetID)
		}
		b.mu.Unlock()
	}
}

func canonicalPath(p string) (string, error) {
	if p == "" {
		return "", fmt.Errorf("%w: path is empty", ErrInvalidSpec)
	}
	if strings.IndexByte(p, 0) >= 0 {
		return "", fmt.Errorf("%w: path contains NUL byte", ErrInvalidSpec)
	}
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("%w: path %q must be absolute", ErrInvalidSpec, p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path %q contains .. traversal", ErrInvalidSpec, p)
		}
	}
	clean := path.Clean(p)
	if clean == "." || !strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("%w: path %q is not canonical", ErrInvalidSpec, p)
	}
	return clean, nil
}

func canonicalModeValue(m string) (string, uint32, error) {
	m = strings.TrimSpace(m)
	if strings.HasPrefix(m, "0o") || strings.HasPrefix(m, "0O") {
		m = m[2:]
	}
	if m == "" {
		return "", 0, fmt.Errorf("%w: empty file mode", ErrInvalidSpec)
	}
	v, err := strconv.ParseUint(m, 8, 32)
	if err != nil || v > 07777 {
		return "", 0, fmt.Errorf("%w: invalid file mode %q", ErrInvalidSpec, m)
	}
	return fmt.Sprintf("%04o", v), uint32(v), nil
}

func normalizeSpecMode(m string) (string, uint32, error) {
	if strings.TrimSpace(m) == "" {
		m = defaultMode
	}
	return canonicalModeValue(m)
}

func normalizeProtocols(in []string) ([]string, error) {
	seen := make(map[string]bool, 3)
	for _, raw := range in {
		p := strings.ToLower(strings.TrimSpace(raw))
		switch p {
		case ProtocolS3, ProtocolNFS, ProtocolSMB:
			seen[p] = true
		default:
			return nil, fmt.Errorf("%w: unsupported protocol %q", ErrInvalidSpec, raw)
		}
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("%w: at least one protocol is required", ErrInvalidSpec)
	}
	// Fixed canonical order keeps idempotent replay and conflict checks
	// independent of caller ordering.
	order := []string{ProtocolS3, ProtocolNFS, ProtocolSMB}
	out := make([]string, 0, len(seen))
	for _, p := range order {
		if seen[p] {
			out = append(out, p)
		}
	}
	return out, nil
}

func protocolOrder(protocols map[string]int) []string {
	order := []string{ProtocolS3, ProtocolNFS, ProtocolSMB}
	out := make([]string, 0, len(protocols))
	for _, p := range order {
		if protocols[p] > 0 {
			out = append(out, p)
		}
	}
	return out
}

func validateDatasetID(id string) error {
	if id == "" {
		return fmt.Errorf("%w: dataset id is empty", ErrInvalidSpec)
	}
	if len(id) > 253 {
		return fmt.Errorf("%w: dataset id too long", ErrInvalidSpec)
	}
	if id == "." || id == ".." || strings.Contains(id, "..") && strings.ContainsAny(id, "/\\") {
		return fmt.Errorf("%w: invalid dataset id %q", ErrInvalidSpec, id)
	}
	for _, r := range id {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.' {
			continue
		}
		return fmt.Errorf("%w: invalid character %q in dataset id", ErrInvalidSpec, r)
	}
	return nil
}

func validateObjectName(kind, name string) error {
	if name == "" {
		return fmt.Errorf("%w: %s is empty", ErrInvalidSpec, kind)
	}
	if len(name) > 255 {
		return fmt.Errorf("%w: %s too long", ErrInvalidSpec, kind)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("%w: invalid %s %q", ErrInvalidSpec, kind, name)
	}
	if strings.ContainsAny(name, "/\\\x00") {
		return fmt.Errorf("%w: %s %q contains a path separator", ErrInvalidSpec, kind, name)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: %s %q contains control characters", ErrInvalidSpec, kind, name)
		}
	}
	return nil
}

func underAllowedBase(fsPath string, bases []string) error {
	if len(bases) == 0 {
		return nil
	}
	for _, raw := range bases {
		base, err := canonicalPath(raw)
		if err != nil {
			return fmt.Errorf("%w: invalid allowed base path %q: %v", ErrInvalidSpec, raw, err)
		}
		if base == "/" {
			return nil
		}
		if fsPath == base || strings.HasPrefix(fsPath, base+"/") {
			return nil
		}
	}
	return fmt.Errorf("%w: path %q is outside allowed base paths", ErrInvalidSpec, fsPath)
}

// ValidateBindingSpec canonicalizes and validates a binding spec using opts.
// The returned spec is a normalized copy suitable for persistence.
func ValidateBindingSpec(spec policy.DatasetBindingSpec, opts BinderOptions) (policy.DatasetBindingSpec, error) {
	norm := spec
	if err := validateDatasetID(spec.DatasetID); err != nil {
		return norm, err
	}
	fsPath, err := canonicalPath(spec.FSPath)
	if err != nil {
		return norm, err
	}
	if err := underAllowedBase(fsPath, opts.AllowedBasePaths); err != nil {
		return norm, err
	}
	norm.FSPath = fsPath

	protocols, err := normalizeProtocols(spec.Protocols)
	if err != nil {
		return norm, err
	}
	norm.Protocols = protocols

	if spec.QuotaBytes <= 0 {
		return norm, fmt.Errorf("%w: quota bytes must be positive", ErrInvalidSpec)
	}
	if spec.Identity.UID == 0 || spec.Identity.GID == 0 {
		return norm, fmt.Errorf("%w: root uid/gid is not allowed (uid=%d gid=%d)", ErrInvalidSpec, spec.Identity.UID, spec.Identity.GID)
	}
	mode, modeVal, err := normalizeSpecMode(spec.Identity.DefaultMode)
	if err != nil {
		return norm, err
	}
	if modeVal&0002 != 0 && !opts.AllowLegacyWorldWritable {
		return norm, fmt.Errorf("%w: world-writable mode %q is not allowed", ErrInvalidSpec, mode)
	}
	norm.Identity.DefaultMode = mode

	accessMode, err := policy.NormalizeMode(spec.AccessMode)
	if err != nil {
		return norm, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	actions, err := policy.ActionsFor(accessMode)
	if err != nil || len(actions) == 0 {
		return norm, fmt.Errorf("%w: cannot derive S3 actions for access mode %q", ErrInvalidSpec, spec.AccessMode)
	}
	norm.AccessMode = accessMode

	has := make(map[string]bool, len(protocols))
	for _, p := range protocols {
		has[p] = true
	}
	if has[ProtocolS3] {
		if err := validateObjectName("bucket name", spec.BucketName); err != nil {
			return norm, err
		}
		norm.BucketName = spec.BucketName
	} else if spec.BucketName != "" {
		// Keep a non-empty bucket name only when s3 is actually bound.
		norm.BucketName = ""
	}
	if has[ProtocolNFS] {
		if spec.NFSExportPath == "" {
			return norm, fmt.Errorf("%w: nfs export path is required for nfs", ErrInvalidSpec)
		}
		exportPath, err := canonicalPath(spec.NFSExportPath)
		if err != nil {
			return norm, fmt.Errorf("%w: invalid nfs export path: %v", ErrInvalidSpec, err)
		}
		norm.NFSExportPath = exportPath
	} else if spec.NFSExportPath != "" {
		norm.NFSExportPath = ""
	}
	if has[ProtocolSMB] {
		if err := validateObjectName("smb share name", spec.SMBShareName); err != nil {
			return norm, err
		}
		norm.SMBShareName = spec.SMBShareName
	} else if spec.SMBShareName != "" {
		norm.SMBShareName = ""
	}

	// Dual-protocol alignment requires an explicit non-empty auth identity so
	// the S3 bucket policy and the POSIX/SMB directory identity can be bound
	// to the same tenant account.
	if has[ProtocolS3] && (has[ProtocolNFS] || has[ProtocolSMB]) {
		if strings.TrimSpace(spec.Identity.AuthID) == "" {
			return norm, fmt.Errorf("%w: dual-protocol bindings require a non-empty identity auth_id", ErrInvalidSpec)
		}
	}
	return norm, nil
}

func pathsEqual(a, b string) bool {
	ca, ea := canonicalPath(a)
	cb, eb := canonicalPath(b)
	if ea == nil && eb == nil {
		return ca == cb
	}
	return a == b
}

func identityMatches(dir *DirectoryState, id policy.TenantIdentity, wantMode string) bool {
	if dir == nil {
		return false
	}
	gotMode, _, err := canonicalModeValue(dir.Mode)
	if err != nil || gotMode != wantMode {
		return false
	}
	return dir.UID == id.UID && dir.GID == id.GID && dir.AuthID == id.AuthID
}

func specsEqual(a, b policy.DatasetBindingSpec) bool {
	if a.DatasetID != b.DatasetID || a.FSPath != b.FSPath ||
		a.BucketName != b.BucketName || a.NFSExportPath != b.NFSExportPath ||
		a.SMBShareName != b.SMBShareName || a.QuotaBytes != b.QuotaBytes ||
		a.SnapshotPolicyID != b.SnapshotPolicyID || a.AccessMode != b.AccessMode {
		return false
	}
	if a.Identity != b.Identity {
		return false
	}
	return stringSlicesEqual(a.Protocols, b.Protocols)
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func rootFieldConflict(a, b policy.DatasetBindingSpec) bool {
	if !pathsEqual(a.FSPath, b.FSPath) {
		return true
	}
	if a.BucketName != b.BucketName || a.NFSExportPath != b.NFSExportPath || a.SMBShareName != b.SMBShareName {
		return true
	}
	return false
}

func cloneSpec(spec policy.DatasetBindingSpec) policy.DatasetBindingSpec {
	out := spec
	out.Protocols = append([]string(nil), spec.Protocols...)
	return out
}

func (b *Binder) checkBackend() error {
	if b.backend == nil || b.store == nil {
		return ErrBackendUnavailable
	}
	return nil
}

func (b *Binder) getDirectory(ctx context.Context, fsPath string) (*DirectoryState, error) {
	dir, err := b.backend.GetDirectory(ctx, fsPath)
	if err != nil {
		if IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	if dir == nil {
		return nil, nil
	}
	return dir, nil
}

func (b *Binder) getQuota(ctx context.Context, fileID string) (*QuotaState, error) {
	q, err := b.backend.GetQuota(ctx, fileID)
	if err != nil {
		if IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return q, nil
}

func (b *Binder) getSnapshotPolicy(ctx context.Context, fileID string) (*SnapshotPolicyState, error) {
	p, err := b.backend.GetSnapshotPolicy(ctx, fileID)
	if err != nil {
		if IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return p, nil
}

func (b *Binder) getBucket(ctx context.Context, name string) (*BucketState, error) {
	s, err := b.backend.GetBucket(ctx, name)
	if err != nil {
		if IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return s, nil
}

func (b *Binder) getNFSExport(ctx context.Context, exportPath string) (*NFSExportState, error) {
	s, err := b.backend.GetNFSExport(ctx, exportPath)
	if err != nil {
		if IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return s, nil
}

func (b *Binder) getSMBShare(ctx context.Context, name string) (*SMBShareState, error) {
	s, err := b.backend.GetSMBShare(ctx, name)
	if err != nil {
		if IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return s, nil
}

// BindDataset provisions or reconciles one dataset binding. It is idempotent
// for an Active binding with an identical normalized spec.
func (b *Binder) BindDataset(ctx context.Context, spec policy.DatasetBindingSpec) (*BindingRecord, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	if err := b.checkBackend(); err != nil {
		return nil, err
	}
	norm, err := ValidateBindingSpec(spec, b.opts)
	if err != nil {
		return nil, err
	}

	unlock := b.lockDataset(norm.DatasetID)
	defer unlock()

	existing, err := b.store.Get(ctx, norm.DatasetID)
	if err != nil {
		if !errors.Is(err, ErrBindingNotFound) {
			return nil, err
		}
		existing = nil
	}
	if existing != nil {
		if rootFieldConflict(existing.Spec, norm) {
			return nil, fmt.Errorf("%w: dataset %s already bound to path=%q bucket=%q nfs=%q smb=%q",
				ErrBindingConflict, norm.DatasetID, existing.Spec.FSPath, existing.Spec.BucketName,
				existing.Spec.NFSExportPath, existing.Spec.SMBShareName)
		}
		switch existing.State {
		case StateActive:
			if !specsEqual(existing.Spec, norm) {
				return nil, fmt.Errorf("%w: dataset %s exists with a different spec", ErrBindingConflict, norm.DatasetID)
			}
			if err := b.verifyAligned(ctx, existing); err != nil {
				return nil, err
			}
			return existing.Clone(), nil
		default:
			return nil, fmt.Errorf("%w: dataset %s state is %s", ErrBindingInProgress, norm.DatasetID, existing.State)
		}
	}

	// Reject resource collisions with another dataset binding before touching
	// the backend.
	all, err := b.store.List(ctx)
	if err != nil {
		return nil, err
	}
	for _, other := range all {
		if other.DatasetID == norm.DatasetID {
			continue
		}
		if pathsEqual(other.Spec.FSPath, norm.FSPath) ||
			(norm.BucketName != "" && other.Spec.BucketName == norm.BucketName) ||
			(norm.NFSExportPath != "" && other.Spec.NFSExportPath == norm.NFSExportPath) ||
			(norm.SMBShareName != "" && other.Spec.SMBShareName == norm.SMBShareName) {
			return nil, fmt.Errorf("%w: dataset %s conflicts with dataset %s", ErrBindingConflict, norm.DatasetID, other.DatasetID)
		}
	}

	now := b.now()
	rec := &BindingRecord{
		DatasetID:       norm.DatasetID,
		Generation:      1,
		Revision:        1,
		ActiveProtocols: map[string]int{},
		Spec:            cloneSpec(norm),
		CreatedAt:       now,
		UpdatedAt:       now,
		State:           StateCreating,
	}
	if err := b.store.Create(ctx, rec); err != nil {
		return nil, err
	}

	created, err := b.provision(ctx, rec)
	if err != nil {
		rollbackErr := b.rollback(ctx, created)
		// Remove the in-progress record so a later retry starts cleanly.
		delErr := b.store.Delete(ctx, rec.DatasetID, rec.Revision)
		if delErr != nil && !errors.Is(delErr, ErrBindingNotFound) && !errors.Is(delErr, ErrRevisionConflict) {
			rollbackErr = errors.Join(rollbackErr, delErr)
		}
		if rollbackErr != nil {
			return nil, errors.Join(err, fmt.Errorf("dataset: rollback: %w", rollbackErr))
		}
		return nil, err
	}

	active := make(map[string]int, len(norm.Protocols))
	for _, p := range norm.Protocols {
		active[p] = 1
	}
	next := rec.Clone()
	next.FileID = created.fileID
	next.ActiveProtocols = active
	next.State = StateActive
	next.Revision = rec.Revision + 1
	next.UpdatedAt = b.now()
	if err := b.store.CompareAndSwap(ctx, norm.DatasetID, rec.Revision, next); err != nil {
		rollbackErr := b.rollback(ctx, created)
		delErr := b.store.Delete(ctx, rec.DatasetID, rec.Revision)
		if delErr != nil && !errors.Is(delErr, ErrBindingNotFound) && !errors.Is(delErr, ErrRevisionConflict) {
			rollbackErr = errors.Join(rollbackErr, delErr)
		}
		if rollbackErr != nil {
			return nil, errors.Join(err, fmt.Errorf("dataset: rollback: %w", rollbackErr))
		}
		return nil, err
	}
	return next.Clone(), nil
}

type provisioned struct {
	fileID string

	dirExisted    bool
	dirCreated    bool
	dirPrior      *DirectoryState
	dirChanged    bool
	quotaExisted  bool
	quotaCreated  bool
	quotaPrior    *QuotaState
	quotaChanged  bool
	policyExisted bool
	policyCreated bool
	policyPrior   *SnapshotPolicyState
	policyChanged bool
	bucketExisted bool
	bucketCreated bool
	bucketPrior   *BucketState
	bucketChanged bool
	nfsExisted    bool
	nfsCreated    bool
	nfsPrior      *NFSExportState
	nfsChanged    bool
	smbExisted    bool
	smbCreated    bool
	smbPrior      *SMBShareState
	smbChanged    bool

	lastBucket string
	lastNFS    string
	lastSMB    string
	lastPolicy string
}

func (b *Binder) provision(ctx context.Context, rec *BindingRecord) (*provisioned, error) {
	spec := rec.Spec
	identity := spec.Identity
	mode := identity.DefaultMode
	p := &provisioned{}
	var err error

	// 1. Directory + aligned identity.
	priorDir, err := b.getDirectory(ctx, spec.FSPath)
	if err != nil {
		return p, fmt.Errorf("dataset: get directory %q: %w", spec.FSPath, err)
	}
	if priorDir != nil {
		p.dirExisted = true
		p.dirPrior = priorDir
	}
	fileID, err := b.backend.EnsureDirectory(ctx, spec.FSPath, mode, identity.UID, identity.GID, identity.AuthID)
	if err != nil {
		return p, fmt.Errorf("dataset: ensure directory %q: %w", spec.FSPath, err)
	}
	if fileID == "" && priorDir != nil {
		fileID = priorDir.FileID
	}
	if fileID == "" {
		return p, fmt.Errorf("dataset: ensure directory %q returned empty file id", spec.FSPath)
	}
	p.fileID = fileID
	p.dirCreated = !p.dirExisted
	if err := b.backend.SetPermissions(ctx, fileID, mode, identity.UID, identity.GID, identity.AuthID); err != nil {
		return p, fmt.Errorf("dataset: set aligned permissions on %q: %w", spec.FSPath, err)
	}
	if priorDir != nil && !identityMatches(priorDir, identity, mode) {
		p.dirChanged = true
	}

	// 2. One unified directory quota.
	priorQuota, err := b.getQuota(ctx, fileID)
	if err != nil {
		return p, fmt.Errorf("dataset: get quota: %w", err)
	}
	if priorQuota != nil {
		p.quotaExisted = true
		p.quotaPrior = priorQuota
	}
	if err := b.backend.EnsureQuota(ctx, fileID, spec.QuotaBytes); err != nil {
		return p, fmt.Errorf("dataset: ensure quota: %w", err)
	}
	p.quotaCreated = !p.quotaExisted
	if priorQuota != nil && priorQuota.LimitBytes != spec.QuotaBytes {
		p.quotaChanged = true
	}

	// 3. One snapshot policy (if configured).
	if spec.SnapshotPolicyID != "" {
		priorPolicy, err := b.getSnapshotPolicy(ctx, fileID)
		if err != nil {
			return p, fmt.Errorf("dataset: get snapshot policy: %w", err)
		}
		if priorPolicy != nil {
			p.policyExisted = true
			p.policyPrior = priorPolicy
		}
		p.lastPolicy = spec.SnapshotPolicyID
		if err := b.backend.AttachSnapshotPolicy(ctx, fileID, spec.SnapshotPolicyID); err != nil {
			return p, fmt.Errorf("dataset: attach snapshot policy %q: %w", spec.SnapshotPolicyID, err)
		}
		p.policyCreated = !p.policyExisted
		if priorPolicy != nil && priorPolicy.PolicyID != spec.SnapshotPolicyID {
			p.policyChanged = true
		}
	}

	has := make(map[string]bool, len(spec.Protocols))
	for _, proto := range spec.Protocols {
		has[proto] = true
	}

	// 4. S3 bucket (COSI).
	if has[ProtocolS3] {
		priorBucket, err := b.getBucket(ctx, spec.BucketName)
		if err != nil {
			return p, fmt.Errorf("dataset: get bucket %q: %w", spec.BucketName, err)
		}
		if priorBucket != nil {
			if priorBucket.FSPath != "" && !pathsEqual(priorBucket.FSPath, spec.FSPath) {
				return p, fmt.Errorf("%w: bucket %q points to %q, want %q", ErrRootMismatch, spec.BucketName, priorBucket.FSPath, spec.FSPath)
			}
			p.bucketExisted = true
			p.bucketPrior = priorBucket
		}
		p.lastBucket = spec.BucketName
		if err := b.backend.EnsureBucket(ctx, spec.BucketName, spec.FSPath, spec.AccessMode, identity); err != nil {
			return p, fmt.Errorf("dataset: ensure bucket %q: %w", spec.BucketName, err)
		}
		p.bucketCreated = !p.bucketExisted
		if priorBucket != nil && (priorBucket.AccessMode != spec.AccessMode || priorBucket.Identity != identity) {
			p.bucketChanged = true
		}
	}

	// 5. NFS export (CSI RWX).
	if has[ProtocolNFS] {
		priorNFS, err := b.getNFSExport(ctx, spec.NFSExportPath)
		if err != nil {
			return p, fmt.Errorf("dataset: get nfs export %q: %w", spec.NFSExportPath, err)
		}
		if priorNFS != nil {
			if priorNFS.FSPath != "" && !pathsEqual(priorNFS.FSPath, spec.FSPath) {
				return p, fmt.Errorf("%w: nfs export %q points to %q, want %q", ErrRootMismatch, spec.NFSExportPath, priorNFS.FSPath, spec.FSPath)
			}
			p.nfsExisted = true
			p.nfsPrior = priorNFS
		}
		p.lastNFS = spec.NFSExportPath
		if err := b.backend.EnsureNFSExport(ctx, spec.NFSExportPath, spec.FSPath, identity); err != nil {
			return p, fmt.Errorf("dataset: ensure nfs export %q: %w", spec.NFSExportPath, err)
		}
		p.nfsCreated = !p.nfsExisted
		if priorNFS != nil && priorNFS.Identity != identity {
			p.nfsChanged = true
		}
	}

	// 6. SMB share (CSI RWX).
	if has[ProtocolSMB] {
		priorSMB, err := b.getSMBShare(ctx, spec.SMBShareName)
		if err != nil {
			return p, fmt.Errorf("dataset: get smb share %q: %w", spec.SMBShareName, err)
		}
		if priorSMB != nil {
			if priorSMB.FSPath != "" && !pathsEqual(priorSMB.FSPath, spec.FSPath) {
				return p, fmt.Errorf("%w: smb share %q points to %q, want %q", ErrRootMismatch, spec.SMBShareName, priorSMB.FSPath, spec.FSPath)
			}
			p.smbExisted = true
			p.smbPrior = priorSMB
		}
		p.lastSMB = spec.SMBShareName
		if err := b.backend.EnsureSMBShare(ctx, spec.SMBShareName, spec.FSPath, identity); err != nil {
			return p, fmt.Errorf("dataset: ensure smb share %q: %w", spec.SMBShareName, err)
		}
		p.smbCreated = !p.smbExisted
		if priorSMB != nil && priorSMB.Identity != identity {
			p.smbChanged = true
		}
	}

	return p, nil
}

// rollback removes only resources created in this generation, and restores
// pre-existing resources whose configuration was changed. Best effort: every
// step is attempted and errors are joined.
func (b *Binder) rollback(ctx context.Context, p *provisioned) error {
	if p == nil {
		return nil
	}
	var errs []error
	// Use a non-cancelled context if the caller's context was cancelled so
	// cleanup still has a chance to run.
	cleanupCtx := context.WithoutCancel(ctx)

	if p.smbCreated {
		if err := b.backend.DeleteSMBShare(cleanupCtx, p.smbPriorOr(b)); err != nil && !IsNotFound(err) {
			errs = append(errs, err)
		}
	} else if p.smbChanged && p.smbPrior != nil {
		if err := b.backend.EnsureSMBShare(cleanupCtx, p.smbPrior.ShareName, p.smbPrior.FSPath, p.smbPrior.Identity); err != nil {
			errs = append(errs, err)
		}
	}
	if p.nfsCreated {
		if err := b.backend.DeleteNFSExport(cleanupCtx, p.nfsPriorOr(b)); err != nil && !IsNotFound(err) {
			errs = append(errs, err)
		}
	} else if p.nfsChanged && p.nfsPrior != nil {
		if err := b.backend.EnsureNFSExport(cleanupCtx, p.nfsPrior.ExportPath, p.nfsPrior.FSPath, p.nfsPrior.Identity); err != nil {
			errs = append(errs, err)
		}
	}
	if p.bucketCreated {
		if err := b.backend.DeleteBucket(cleanupCtx, p.bucketPriorOr(b)); err != nil && !IsNotFound(err) {
			errs = append(errs, err)
		}
	} else if p.bucketChanged && p.bucketPrior != nil {
		if err := b.backend.EnsureBucket(cleanupCtx, p.bucketPrior.BucketName, p.bucketPrior.FSPath, p.bucketPrior.AccessMode, p.bucketPrior.Identity); err != nil {
			errs = append(errs, err)
		}
	}
	if p.policyCreated {
		if p.policyPriorOr(b) != "" {
			if err := b.backend.DetachSnapshotPolicy(cleanupCtx, p.fileID, p.policyPriorOr(b)); err != nil && !IsNotFound(err) {
				errs = append(errs, err)
			}
		}
	} else if p.policyChanged && p.policyPrior != nil {
		if err := b.backend.AttachSnapshotPolicy(cleanupCtx, p.fileID, p.policyPrior.PolicyID); err != nil {
			errs = append(errs, err)
		}
	}
	if p.quotaCreated {
		if err := b.backend.DeleteQuota(cleanupCtx, p.fileID); err != nil && !IsNotFound(err) {
			errs = append(errs, err)
		}
	} else if p.quotaChanged && p.quotaPrior != nil {
		if err := b.backend.EnsureQuota(cleanupCtx, p.fileID, p.quotaPrior.LimitBytes); err != nil {
			errs = append(errs, err)
		}
	}
	if p.dirCreated {
		if err := b.backend.DeleteDirectory(cleanupCtx, p.fileID); err != nil && !IsNotFound(err) {
			errs = append(errs, err)
		}
	} else if p.dirChanged && p.dirPrior != nil {
		// Restore the pre-existing directory's previous identity.
		if p.dirPrior.FileID != "" {
			if err := b.backend.SetPermissions(cleanupCtx, p.dirPrior.FileID, p.dirPrior.Mode, p.dirPrior.UID, p.dirPrior.GID, p.dirPrior.AuthID); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return errors.Join(errs...)
}

// The rollback helper methods capture the resource name/ID that was used for
// deletion even when prior state is absent. They are intentionally tiny and
// only exist to keep rollback readable.
func (p *provisioned) smbPriorOr(b *Binder) string {
	if p.smbPrior != nil && p.smbPrior.ShareName != "" {
		return p.smbPrior.ShareName
	}
	return p.lastSMB
}

func (p *provisioned) nfsPriorOr(b *Binder) string {
	if p.nfsPrior != nil && p.nfsPrior.ExportPath != "" {
		return p.nfsPrior.ExportPath
	}
	return p.lastNFS
}

func (p *provisioned) bucketPriorOr(b *Binder) string {
	if p.bucketPrior != nil && p.bucketPrior.BucketName != "" {
		return p.bucketPrior.BucketName
	}
	return p.lastBucket
}

func (p *provisioned) policyPriorOr(b *Binder) string {
	if p.policyPrior != nil {
		return p.policyPrior.PolicyID
	}
	return p.lastPolicy
}

// last* fields are populated by provision before each Ensure so rollback can
// delete newly created resources without a prior-state snapshot.
// (Declared here to keep the ownership struct grouped with its helpers.)

func (b *Binder) verifyAligned(ctx context.Context, rec *BindingRecord) error {
	if rec == nil || rec.State != StateActive {
		return fmt.Errorf("%w: binding record is not active", ErrBindingInProgress)
	}
	if rec.FileID == "" {
		return fmt.Errorf("%w: active binding has no file id", ErrBindingConflict)
	}
	wantMode := rec.Spec.Identity.DefaultMode
	dir, err := b.getDirectory(ctx, rec.Spec.FSPath)
	if err != nil {
		return fmt.Errorf("dataset: verify directory %q: %w", rec.Spec.FSPath, err)
	}
	if dir == nil {
		return fmt.Errorf("%w: directory %q is missing", ErrRootMismatch, rec.Spec.FSPath)
	}
	if !identityMatches(dir, rec.Spec.Identity, wantMode) {
		return fmt.Errorf("%w: directory identity drift on %q", ErrInvalidSpec, rec.Spec.FSPath)
	}
	if dir.FileID != "" && rec.FileID != "" && dir.FileID != rec.FileID {
		return fmt.Errorf("%w: directory file id changed for %q", ErrRootMismatch, rec.Spec.FSPath)
	}
	active := protocolOrder(rec.ActiveProtocols)
	want := rec.Spec.Protocols
	if len(active) != len(want) {
		return fmt.Errorf("%w: active protocol set does not match spec", ErrBindingConflict)
	}
	for i := range active {
		if active[i] != want[i] {
			return fmt.Errorf("%w: active protocol set does not match spec", ErrBindingConflict)
		}
	}
	for _, proto := range active {
		switch proto {
		case ProtocolS3:
			bucket, err := b.getBucket(ctx, rec.Spec.BucketName)
			if err != nil {
				return err
			}
			if bucket == nil {
				return fmt.Errorf("%w: bucket %q is missing", ErrRootMismatch, rec.Spec.BucketName)
			}
			if bucket.FSPath != "" && !pathsEqual(bucket.FSPath, rec.Spec.FSPath) {
				return fmt.Errorf("%w: bucket %q points to %q", ErrRootMismatch, rec.Spec.BucketName, bucket.FSPath)
			}
		case ProtocolNFS:
			exp, err := b.getNFSExport(ctx, rec.Spec.NFSExportPath)
			if err != nil {
				return err
			}
			if exp == nil {
				return fmt.Errorf("%w: nfs export %q is missing", ErrRootMismatch, rec.Spec.NFSExportPath)
			}
			if exp.FSPath != "" && !pathsEqual(exp.FSPath, rec.Spec.FSPath) {
				return fmt.Errorf("%w: nfs export %q points to %q", ErrRootMismatch, rec.Spec.NFSExportPath, exp.FSPath)
			}
		case ProtocolSMB:
			share, err := b.getSMBShare(ctx, rec.Spec.SMBShareName)
			if err != nil {
				return err
			}
			if share == nil {
				return fmt.Errorf("%w: smb share %q is missing", ErrRootMismatch, rec.Spec.SMBShareName)
			}
			if share.FSPath != "" && !pathsEqual(share.FSPath, rec.Spec.FSPath) {
				return fmt.Errorf("%w: smb share %q points to %q", ErrRootMismatch, rec.Spec.SMBShareName, share.FSPath)
			}
		}
	}
	return nil
}

// DriftReport summarizes live drift for a bound dataset. The drift booleans
// describe what was detected; Repaired indicates safe repairs were applied.
type DriftReport struct {
	DatasetID            string   `json:"dataset_id"`
	DirectoryDrift       bool     `json:"directory_drift,omitempty"`
	QuotaDrift           bool     `json:"quota_drift"`
	SnapshotPolicyDrift  bool     `json:"snapshot_policy_drift"`
	IdentityDrift        bool     `json:"identity_drift"`
	ProtocolRootMismatch bool     `json:"protocol_root_mismatch"`
	MissingProtocols     []string `json:"missing_protocols,omitempty"`
	Repaired             bool     `json:"repaired,omitempty"`
}

// ReconcileDataset inspects live backend state. Root mismatches fail closed:
// no repair is attempted and ErrRootMismatch is returned.
func (b *Binder) ReconcileDataset(ctx context.Context, datasetID string, repair ...bool) (*DriftReport, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	if err := b.checkBackend(); err != nil {
		return nil, err
	}
	if err := validateDatasetID(datasetID); err != nil {
		return nil, err
	}
	doRepair := false
	if len(repair) > 0 {
		doRepair = repair[0]
	}

	unlock := b.lockDataset(datasetID)
	defer unlock()

	rec, err := b.store.Get(ctx, datasetID)
	if err != nil {
		return nil, err
	}
	report := &DriftReport{DatasetID: datasetID}

	// Inspect directory and identity.
	dir, err := b.getDirectory(ctx, rec.Spec.FSPath)
	if err != nil {
		return report, fmt.Errorf("dataset: reconcile directory %q: %w", rec.Spec.FSPath, err)
	}
	if dir == nil {
		report.DirectoryDrift = true
	} else {
		if rec.FileID != "" && dir.FileID != "" && dir.FileID != rec.FileID {
			report.DirectoryDrift = true
		}
		if !identityMatches(dir, rec.Spec.Identity, rec.Spec.Identity.DefaultMode) {
			report.IdentityDrift = true
		}
	}

	// Inspect quota.
	quota, err := b.getQuota(ctx, rec.FileID)
	if err != nil {
		return report, fmt.Errorf("dataset: reconcile quota: %w", err)
	}
	if quota == nil || quota.LimitBytes != rec.Spec.QuotaBytes {
		report.QuotaDrift = true
	}

	// Inspect snapshot policy.
	pol, err := b.getSnapshotPolicy(ctx, rec.FileID)
	if err != nil {
		return report, fmt.Errorf("dataset: reconcile snapshot policy: %w", err)
	}
	if rec.Spec.SnapshotPolicyID == "" {
		if pol != nil && pol.PolicyID != "" {
			report.SnapshotPolicyDrift = true
		}
	} else if pol == nil || pol.PolicyID != rec.Spec.SnapshotPolicyID {
		report.SnapshotPolicyDrift = true
	}

	// Inspect requested/active protocols.
	activeSet := make(map[string]bool)
	for proto, n := range rec.ActiveProtocols {
		if n > 0 {
			activeSet[proto] = true
		}
	}
	if len(activeSet) == 0 {
		for _, p := range rec.Spec.Protocols {
			activeSet[p] = true
		}
	}
	protocols := make([]string, 0, len(activeSet))
	for _, proto := range []string{ProtocolS3, ProtocolNFS, ProtocolSMB} {
		if activeSet[proto] {
			protocols = append(protocols, proto)
		}
	}
	missing := make(map[string]bool)

	for _, proto := range protocols {
		switch proto {
		case ProtocolS3:
			bucket, err := b.getBucket(ctx, rec.Spec.BucketName)
			if err != nil {
				return report, fmt.Errorf("dataset: reconcile bucket %q: %w", rec.Spec.BucketName, err)
			}
			if bucket == nil {
				missing[proto] = true
			} else if bucket.FSPath != "" && !pathsEqual(bucket.FSPath, rec.Spec.FSPath) {
				report.ProtocolRootMismatch = true
			}
		case ProtocolNFS:
			exp, err := b.getNFSExport(ctx, rec.Spec.NFSExportPath)
			if err != nil {
				return report, fmt.Errorf("dataset: reconcile nfs export %q: %w", rec.Spec.NFSExportPath, err)
			}
			if exp == nil {
				missing[proto] = true
			} else if exp.FSPath != "" && !pathsEqual(exp.FSPath, rec.Spec.FSPath) {
				report.ProtocolRootMismatch = true
			}
		case ProtocolSMB:
			share, err := b.getSMBShare(ctx, rec.Spec.SMBShareName)
			if err != nil {
				return report, fmt.Errorf("dataset: reconcile smb share %q: %w", rec.Spec.SMBShareName, err)
			}
			if share == nil {
				missing[proto] = true
			} else if share.FSPath != "" && !pathsEqual(share.FSPath, rec.Spec.FSPath) {
				report.ProtocolRootMismatch = true
			}
		}
	}
	if len(missing) > 0 {
		report.MissingProtocols = make([]string, 0, len(missing))
		for _, proto := range []string{ProtocolS3, ProtocolNFS, ProtocolSMB} {
			if missing[proto] {
				report.MissingProtocols = append(report.MissingProtocols, proto)
			}
		}
	}

	if report.ProtocolRootMismatch {
		// Fail closed: never repoint or delete data when a protocol root does
		// not match the binding's directory.
		return report, fmt.Errorf("%w: dataset %s", ErrRootMismatch, datasetID)
	}

	if !doRepair {
		return report, nil
	}

	// Safe repairs only. Any failure aborts and reports the error.
	if report.DirectoryDrift {
		// Missing directory is not a safe repair (would risk recreating over
		// deleted data). Leave it reported for the caller.
	} else {
		if report.IdentityDrift {
			if err := b.backend.SetPermissions(ctx, rec.FileID, rec.Spec.Identity.DefaultMode, rec.Spec.Identity.UID, rec.Spec.Identity.GID, rec.Spec.Identity.AuthID); err != nil {
				return report, fmt.Errorf("dataset: repair permissions: %w", err)
			}
			report.Repaired = true
		}
		if report.QuotaDrift {
			if err := b.backend.EnsureQuota(ctx, rec.FileID, rec.Spec.QuotaBytes); err != nil {
				return report, fmt.Errorf("dataset: repair quota: %w", err)
			}
			report.Repaired = true
		}
		if report.SnapshotPolicyDrift {
			if rec.Spec.SnapshotPolicyID != "" {
				if err := b.backend.AttachSnapshotPolicy(ctx, rec.FileID, rec.Spec.SnapshotPolicyID); err != nil {
					return report, fmt.Errorf("dataset: repair snapshot policy: %w", err)
				}
			} else if pol != nil && pol.PolicyID != "" {
				if err := b.backend.DetachSnapshotPolicy(ctx, rec.FileID, pol.PolicyID); err != nil {
					return report, fmt.Errorf("dataset: repair snapshot policy: %w", err)
				}
			}
			report.Repaired = true
		}
		for _, proto := range report.MissingProtocols {
			switch proto {
			case ProtocolS3:
				if err := b.backend.EnsureBucket(ctx, rec.Spec.BucketName, rec.Spec.FSPath, rec.Spec.AccessMode, rec.Spec.Identity); err != nil {
					return report, fmt.Errorf("dataset: repair bucket %q: %w", rec.Spec.BucketName, err)
				}
			case ProtocolNFS:
				if err := b.backend.EnsureNFSExport(ctx, rec.Spec.NFSExportPath, rec.Spec.FSPath, rec.Spec.Identity); err != nil {
					return report, fmt.Errorf("dataset: repair nfs export %q: %w", rec.Spec.NFSExportPath, err)
				}
			case ProtocolSMB:
				if err := b.backend.EnsureSMBShare(ctx, rec.Spec.SMBShareName, rec.Spec.FSPath, rec.Spec.Identity); err != nil {
					return report, fmt.Errorf("dataset: repair smb share %q: %w", rec.Spec.SMBShareName, err)
				}
			}
			report.Repaired = true
		}
	}
	return report, nil
}

// UnbindOptions controls protocol-scoped or full dataset unbind.
type UnbindOptions struct {
	// Protocol, when set to "s3", "nfs", or "smb", detaches only that
	// protocol and leaves shared directory/quota/snapshot policy intact while
	// any other protocol remains bound.
	Protocol string
	// DeleteData allows deletion of the shared directory on full unbind.
	// It never deletes the directory while another protocol remains active.
	DeleteData bool
}

// UnbindDataset detaches a protocol or tears down a dataset binding.
func (b *Binder) UnbindDataset(ctx context.Context, datasetID string, opts UnbindOptions) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if err := b.checkBackend(); err != nil {
		return err
	}
	if err := validateDatasetID(datasetID); err != nil {
		return err
	}
	proto := strings.ToLower(strings.TrimSpace(opts.Protocol))
	if proto != "" && proto != ProtocolS3 && proto != ProtocolNFS && proto != ProtocolSMB {
		return fmt.Errorf("%w: unsupported protocol %q", ErrInvalidSpec, opts.Protocol)
	}

	unlock := b.lockDataset(datasetID)
	defer unlock()

	rec, err := b.store.Get(ctx, datasetID)
	if err != nil {
		if errors.Is(err, ErrBindingNotFound) {
			return nil
		}
		return err
	}
	if rec.State == StateCreating {
		return fmt.Errorf("%w: dataset %s state is Creating", ErrBindingInProgress, datasetID)
	}

	if proto != "" {
		return b.unbindProtocol(ctx, rec, proto, opts)
	}
	return b.unbindAll(ctx, rec, opts.DeleteData)
}

func (b *Binder) unbindProtocol(ctx context.Context, rec *BindingRecord, proto string, opts UnbindOptions) error {
	count := rec.ActiveProtocols[proto]
	if count <= 0 {
		return fmt.Errorf("%w: dataset %s protocol %s", ErrProtocolNotBound, rec.DatasetID, proto)
	}

	active := cloneActive(rec.ActiveProtocols)
	active[proto]--
	if active[proto] <= 0 {
		delete(active, proto)
	}

	// If another reference to the same protocol remains, only update the
	// refcount and leave the backend protocol binding in place.
	if active[proto] > 0 {
		next := rec.Clone()
		next.ActiveProtocols = active
		next.Revision = rec.Revision + 1
		next.UpdatedAt = b.now()
		return b.store.CompareAndSwap(ctx, rec.DatasetID, rec.Revision, next)
	}

	now := b.now()
	deleting := rec.Clone()
	deleting.State = StateDeleting
	deleting.Revision = rec.Revision + 1
	deleting.UpdatedAt = now
	if err := b.store.CompareAndSwap(ctx, rec.DatasetID, rec.Revision, deleting); err != nil {
		return err
	}

	if err := b.deleteProtocol(ctx, rec.Spec, proto); err != nil {
		// Restore Active state so a retry still sees the protocol.
		restore := deleting.Clone()
		restore.State = StateActive
		restore.Revision = deleting.Revision + 1
		restore.UpdatedAt = b.now()
		if restoreErr := b.store.CompareAndSwap(ctx, rec.DatasetID, deleting.Revision, restore); restoreErr != nil {
			return errors.Join(err, restoreErr)
		}
		return err
	}

	if len(active) > 0 {
		next := deleting.Clone()
		next.ActiveProtocols = active
		next.Spec = removeProtocolSpec(rec.Spec, proto)
		next.State = StateActive
		next.Revision = deleting.Revision + 1
		next.UpdatedAt = b.now()
		if err := b.store.CompareAndSwap(ctx, rec.DatasetID, deleting.Revision, next); err != nil {
			return err
		}
		return nil
	}

	// Last remaining protocol detached: shared teardown.
	return b.finishUnbind(ctx, deleting, opts.DeleteData)
}

func (b *Binder) unbindAll(ctx context.Context, rec *BindingRecord, deleteData bool) error {
	now := b.now()
	deleting := rec.Clone()
	deleting.State = StateDeleting
	deleting.Revision = rec.Revision + 1
	deleting.UpdatedAt = now
	if err := b.store.CompareAndSwap(ctx, rec.DatasetID, rec.Revision, deleting); err != nil {
		return err
	}

	active := cloneActive(rec.ActiveProtocols)
	protocols := protocolOrder(active)
	if len(protocols) == 0 {
		protocols = append([]string(nil), rec.Spec.Protocols...)
	}
	var detachErrs []error
	remaining := cloneActive(active)
	for _, proto := range protocols {
		if err := b.deleteProtocol(ctx, rec.Spec, proto); err != nil {
			detachErrs = append(detachErrs, fmt.Errorf("dataset: detach %s: %w", proto, err))
			continue
		}
		remaining[proto] = 0
		delete(remaining, proto)
	}
	if len(detachErrs) > 0 {
		// Persist which protocols were successfully detached so a retry only
		// attempts the remainder, and keep shared resources intact.
		next := deleting.Clone()
		next.ActiveProtocols = remaining
		next.Revision = deleting.Revision + 1
		next.UpdatedAt = b.now()
		if casErr := b.store.CompareAndSwap(ctx, rec.DatasetID, deleting.Revision, next); casErr != nil {
			detachErrs = append(detachErrs, casErr)
			return errors.Join(detachErrs...)
		}
		return errors.Join(detachErrs...)
	}

	deleting.ActiveProtocols = map[string]int{}
	return b.finishUnbind(ctx, deleting, deleteData)
}

func (b *Binder) finishUnbind(ctx context.Context, deleting *BindingRecord, deleteData bool) error {
	var errs []error
	spec := deleting.Spec
	// Detach snapshot policy.
	if spec.SnapshotPolicyID != "" {
		if err := b.backend.DetachSnapshotPolicy(ctx, deleting.FileID, spec.SnapshotPolicyID); err != nil && !IsNotFound(err) {
			errs = append(errs, fmt.Errorf("dataset: detach snapshot policy: %w", err))
		}
	}
	// Delete directory quota.
	if deleting.FileID != "" {
		if err := b.backend.DeleteQuota(ctx, deleting.FileID); err != nil && !IsNotFound(err) {
			errs = append(errs, fmt.Errorf("dataset: delete quota: %w", err))
		}
	}
	if len(errs) > 0 {
		// Keep record in Deleting state so cleanup can be retried.
		return errors.Join(errs...)
	}
	if deleteData && deleting.FileID != "" {
		if err := b.backend.DeleteDirectory(ctx, deleting.FileID); err != nil && !IsNotFound(err) {
			errs = append(errs, fmt.Errorf("dataset: delete directory: %w", err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if err := b.store.Delete(ctx, deleting.DatasetID, deleting.Revision); err != nil && !errors.Is(err, ErrBindingNotFound) {
		return err
	}
	return nil
}

func (b *Binder) deleteProtocol(ctx context.Context, spec policy.DatasetBindingSpec, proto string) error {
	switch proto {
	case ProtocolS3:
		if spec.BucketName == "" {
			return nil
		}
		if err := b.backend.DeleteBucket(ctx, spec.BucketName); err != nil && !IsNotFound(err) {
			return err
		}
	case ProtocolNFS:
		if spec.NFSExportPath == "" {
			return nil
		}
		if err := b.backend.DeleteNFSExport(ctx, spec.NFSExportPath); err != nil && !IsNotFound(err) {
			return err
		}
	case ProtocolSMB:
		if spec.SMBShareName == "" {
			return nil
		}
		if err := b.backend.DeleteSMBShare(ctx, spec.SMBShareName); err != nil && !IsNotFound(err) {
			return err
		}
	default:
		return fmt.Errorf("%w: unsupported protocol %q", ErrInvalidSpec, proto)
	}
	return nil
}

func cloneActive(in map[string]int) map[string]int {
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func removeProtocolSpec(spec policy.DatasetBindingSpec, proto string) policy.DatasetBindingSpec {
	out := cloneSpec(spec)
	kept := make([]string, 0, len(out.Protocols))
	for _, p := range out.Protocols {
		if p != proto {
			kept = append(kept, p)
		}
	}
	out.Protocols = kept
	switch proto {
	case ProtocolS3:
		out.BucketName = ""
	case ProtocolNFS:
		out.NFSExportPath = ""
	case ProtocolSMB:
		out.SMBShareName = ""
	}
	return out
}
