// Package dataset binds one Qumulo directory to both S3 COSI (bucket) and
// RWX NFS/SMB CSI (export/share) under a single directory quota, a single
// snapshot policy, and one aligned tenant identity.
package dataset

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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
	ErrInvalidSpec         = errors.New("dataset: invalid binding spec")
	ErrBindingConflict     = errors.New("dataset: binding conflict")
	ErrBindingNotFound     = errors.New("dataset: binding not found")
	ErrBindingInProgress   = errors.New("dataset: binding is not active")
	ErrRootMismatch        = errors.New("dataset: protocol root mismatch")
	ErrProtocolNotBound    = errors.New("dataset: protocol not bound")
	ErrRevisionConflict    = errors.New("dataset: revision conflict")
	ErrNotFound            = errors.New("dataset: resource not found")
	ErrBackendUnavailable  = errors.New("dataset: backend unavailable")
	ErrOwnershipUnverified = errors.New("dataset: ownership not verified")
	ErrDeleteNotAuthorized = errors.New("dataset: adopted data deletion not authorized")
	// ErrAmbiguousStore marks a store update whose outcome could not be
	// resolved by reading the durable record back.
	ErrAmbiguousStore = errors.New("dataset: ambiguous store result")
)

const (
	defaultMode = "0770"

	ProtocolS3  = "s3"
	ProtocolNFS = "nfs"
	ProtocolSMB = "smb"

	cleanupTimeout = 30 * time.Second

	stepPending    = "pending"
	stepDone       = "done"
	stepFailed     = "failed"
	stepRollback   = "rollback_pending"
	stepRolledBack = "rolled_back"
)

// BindingState is the lifecycle state of a dataset binding record.
type BindingState string

const (
	StateCreating BindingState = "Creating"
	StateActive   BindingState = "Active"
	StateDeleting BindingState = "Deleting"
)

// DirectoryState is the live directory metadata returned by the backend.
// OwnershipToken is the immutable, per-tenant/dataset ownership marker;
// OwnershipGeneration identifies the binding incarnation that stamped the
// entry. Both are verified before adoption, replay, and deletion.
type DirectoryState struct {
	Path                string
	FileID              string
	Mode                string
	UID                 uint32
	GID                 uint32
	AuthID              string
	OwnershipToken      string
	OwnershipGeneration string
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
	BucketName          string
	FSPath              string
	AccessMode          string
	Identity            policy.TenantIdentity
	ResourceID          string
	RootFileID          string
	OwnershipToken      string
	OwnershipGeneration string
}

// NFSExportState is a live NFS export binding.
type NFSExportState struct {
	ExportPath          string
	FSPath              string
	Identity            policy.TenantIdentity
	AccessMode          string
	ResourceID          string
	RootFileID          string
	OwnershipToken      string
	OwnershipGeneration string
}

// SMBShareState is a live SMB share binding.
type SMBShareState struct {
	ShareName           string
	FSPath              string
	Identity            policy.TenantIdentity
	AccessMode          string
	ResourceID          string
	RootFileID          string
	OwnershipToken      string
	OwnershipGeneration string
}

// DatasetBackend is the Qumulo capability surface required by the dual
// protocol dataset binder. Every operation must be idempotent: Ensure* creates
// or reconciles a resource, Delete* treats an absent resource as success (or
// returns ErrNotFound, which the binder tolerates during cleanup), and Get*
// returns (nil, ErrNotFound) for an absent resource.
//
// Implementations that can atomically stamp/remove ownership metadata and
// perform conditional deletes should additionally implement OwnershipBackend
// and ConditionalDeleteBackend. The binder requires strict ownership evidence
// from such backends and falls back to verifying immutable root/identity
// fields on older implementations.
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

// DatasetResourceVerifier is an optional backend capability that can prove no
// bucket, export, share, quota or directory still carries datasetID's
// ownership marker after its durable binding record is gone.
type DatasetResourceVerifier interface {
	VerifyNoDatasetResources(ctx context.Context, datasetID string) error
}

// OwnershipBackend is an optional backend capability for stamping and
// enforcing immutable dataset ownership metadata.
type OwnershipBackend interface {
	StampOwnership(ctx context.Context, kind, target, marker, generation string) error
}

// ConditionalDeleteBackend is an optional backend capability for deleting
// resources only when their immutable IDs, root, ownership marker, and binding
// generation all match.
type ConditionalDeleteBackend interface {
	DeleteDirectoryConditional(ctx context.Context, fileID, marker, generation string) error
	DeleteBucketConditional(ctx context.Context, bucketName, marker, generation, resourceID, rootFileID string) error
	DetachBucketConditional(ctx context.Context, bucketName, marker, generation, resourceID, rootFileID string) error
	DeleteNFSExportConditional(ctx context.Context, exportPath, marker, generation, resourceID, rootFileID string) error
	DeleteSMBShareConditional(ctx context.Context, shareName, marker, generation, resourceID, rootFileID string) error
}

// IsNotFound reports whether err is a resource-not-found error from a
// backend or store.
func IsNotFound(err error) bool {
	return errors.Is(err, ErrNotFound) || errors.Is(err, os.ErrNotExist)
}

// JournalEntry records one durable provisioning intent before a backend
// mutation is attempted.
type JournalEntry struct {
	Step           string `json:"step"`
	Action         string `json:"action"`
	Target         string `json:"target,omitempty"`
	Status         string `json:"status"`
	ResourceID     string `json:"resource_id,omitempty"`
	OwnershipToken string `json:"ownership_token,omitempty"`
}

// ProvisionState is the durable rollback journal for a Creating binding.
type ProvisionState struct {
	FileID string `json:"file_id,omitempty"`

	DirExisted bool            `json:"dir_existed,omitempty"`
	DirCreated bool            `json:"dir_created,omitempty"`
	DirChanged bool            `json:"dir_changed,omitempty"`
	DirPrior   *DirectoryState `json:"dir_prior,omitempty"`

	QuotaExisted bool        `json:"quota_existed,omitempty"`
	QuotaCreated bool        `json:"quota_created,omitempty"`
	QuotaChanged bool        `json:"quota_changed,omitempty"`
	QuotaPrior   *QuotaState `json:"quota_prior,omitempty"`

	PolicyExisted bool                 `json:"policy_existed,omitempty"`
	PolicyCreated bool                 `json:"policy_created,omitempty"`
	PolicyChanged bool                 `json:"policy_changed,omitempty"`
	PolicyPrior   *SnapshotPolicyState `json:"policy_prior,omitempty"`

	BucketExisted bool         `json:"bucket_existed,omitempty"`
	BucketCreated bool         `json:"bucket_created,omitempty"`
	BucketChanged bool         `json:"bucket_changed,omitempty"`
	BucketPrior   *BucketState `json:"bucket_prior,omitempty"`

	NFSExisted bool            `json:"nfs_existed,omitempty"`
	NFSCreated bool            `json:"nfs_created,omitempty"`
	NFSChanged bool            `json:"nfs_changed,omitempty"`
	NFSPrior   *NFSExportState `json:"nfs_prior,omitempty"`

	SMBExisted bool           `json:"smb_existed,omitempty"`
	SMBCreated bool           `json:"smb_created,omitempty"`
	SMBChanged bool           `json:"smb_changed,omitempty"`
	SMBPrior   *SMBShareState `json:"smb_prior,omitempty"`

	LastBucket string `json:"last_bucket,omitempty"`
	LastNFS    string `json:"last_nfs,omitempty"`
	LastSMB    string `json:"last_smb,omitempty"`
	LastPolicy string `json:"last_policy,omitempty"`
}

func cloneDirState(d *DirectoryState) *DirectoryState {
	if d == nil {
		return nil
	}
	cp := *d
	return &cp
}

func cloneQuotaState(q *QuotaState) *QuotaState {
	if q == nil {
		return nil
	}
	cp := *q
	return &cp
}

func clonePolicyState(p *SnapshotPolicyState) *SnapshotPolicyState {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

func (p *ProvisionState) Clone() *ProvisionState {
	if p == nil {
		return nil
	}
	out := *p
	out.DirPrior = cloneDirState(p.DirPrior)
	out.QuotaPrior = cloneQuotaState(p.QuotaPrior)
	out.PolicyPrior = clonePolicyState(p.PolicyPrior)
	if p.BucketPrior != nil {
		cp := *p.BucketPrior
		out.BucketPrior = &cp
	}
	if p.NFSPrior != nil {
		cp := *p.NFSPrior
		out.NFSPrior = &cp
	}
	if p.SMBPrior != nil {
		cp := *p.SMBPrior
		out.SMBPrior = &cp
	}
	return &out
}

// BindingRecord is the durable, CAS-protected binding of a dataset ID to its
// directory and protocol resources. ActiveProtocols refcounts each attached
// protocol so protocol-scoped unbind can never tear down shared resources
// while another protocol still uses the directory.
type BindingRecord struct {
	DatasetID           string                    `json:"dataset_id"`
	Generation          uint64                    `json:"generation"`
	Revision            uint64                    `json:"revision"`
	ActiveProtocols     map[string]int            `json:"active_protocols"`
	FileID              string                    `json:"file_id"`
	Spec                policy.DatasetBindingSpec `json:"spec"`
	CreatedAt           time.Time                 `json:"created_at"`
	UpdatedAt           time.Time                 `json:"updated_at"`
	State               BindingState              `json:"state"`
	OwnershipMarker     string                    `json:"ownership_marker,omitempty"`
	OwnershipGeneration string                    `json:"ownership_generation,omitempty"`
	ResourceIDs         map[string]string         `json:"resource_ids,omitempty"`
	Adopted             bool                      `json:"adopted,omitempty"`
	DeleteDataIntent    bool                      `json:"delete_data_intent,omitempty"`
	DeleteAuthorized    bool                      `json:"delete_authorized,omitempty"`
	DeleteProtocols     []string                  `json:"delete_protocols,omitempty"`
	DeleteProgress      []string                  `json:"delete_progress,omitempty"`
	DeleteSharedSteps   []string                  `json:"delete_shared_steps,omitempty"`
	Journal             []JournalEntry            `json:"journal,omitempty"`
	Provision           *ProvisionState           `json:"provision,omitempty"`
	RollbackPending     bool                      `json:"rollback_pending,omitempty"`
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
	if r.ResourceIDs != nil {
		out.ResourceIDs = make(map[string]string, len(r.ResourceIDs))
		for k, v := range r.ResourceIDs {
			out.ResourceIDs[k] = v
		}
	}
	out.DeleteProtocols = append([]string(nil), r.DeleteProtocols...)
	out.DeleteProgress = append([]string(nil), r.DeleteProgress...)
	out.DeleteSharedSteps = append([]string(nil), r.DeleteSharedSteps...)
	out.Journal = append([]JournalEntry(nil), r.Journal...)
	out.Provision = r.Provision.Clone()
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

// ReservationStore is an optional atomic-reservation extension implemented by
// stores that can check root/name collisions and create the record under one
// lock. The binder needs this to make canonical-root reservation atomic across
// concurrent dataset IDs.
type ReservationStore interface {
	Reserve(ctx context.Context, record *BindingRecord) error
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

func normalizeCtx(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func checkCtx(ctx context.Context) error {
	ctx = normalizeCtx(ctx)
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

func normalizeRecordForCreate(record *BindingRecord) *BindingRecord {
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
	return cp
}

func (s *MemoryBindingStore) insertLocked(record *BindingRecord) error {
	if record == nil || record.DatasetID == "" {
		return fmt.Errorf("%w: missing dataset id", ErrInvalidSpec)
	}
	if s.records == nil {
		s.records = make(map[string]*BindingRecord)
	}
	if _, ok := s.records[record.DatasetID]; ok {
		return fmt.Errorf("%w: dataset %s already exists", ErrRevisionConflict, record.DatasetID)
	}
	cp := normalizeRecordForCreate(record)
	s.records[record.DatasetID] = cp
	return nil
}

// Create inserts a new record. Existing records are never overwritten.
func (s *MemoryBindingStore) Create(ctx context.Context, record *BindingRecord) error {
	if err := checkCtx(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.insertLocked(record)
}

// Reserve atomically rejects root ancestor/descendant overlaps and protocol
// resource-name collisions with every reserved record, then inserts record.
func (s *MemoryBindingStore) Reserve(ctx context.Context, record *BindingRecord) error {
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
		return fmt.Errorf("%w: %w: dataset %s already exists", ErrBindingConflict, ErrRevisionConflict, record.DatasetID)
	}
	for _, other := range s.records {
		if specConflicts(other.Spec, record.Spec) {
			return fmt.Errorf("%w: dataset %s root/protocol resources conflict with dataset %s", ErrBindingConflict, record.DatasetID, other.DatasetID)
		}
	}
	cp := normalizeRecordForCreate(record)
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
	// under one of these absolute canonical paths. The dataset root is derived
	// as <base>/<tenant namespace>/<dataset ID>.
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

func validateTenantNamespace(ns string) error {
	if ns == "" || ns == "." || ns == ".." || len(ns) > 253 {
		return fmt.Errorf("%w: invalid tenant namespace %q", ErrInvalidSpec, ns)
	}
	if strings.ContainsAny(ns, "/\\\x00") {
		return fmt.Errorf("%w: invalid tenant namespace %q", ErrInvalidSpec, ns)
	}
	for _, r := range ns {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: invalid tenant namespace %q", ErrInvalidSpec, ns)
		}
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

// deriveDatasetRoot derives the only canonical root for the authenticated
// tenant namespace and dataset ID under one of the configured base paths.
func deriveDatasetRoot(spec policy.DatasetBindingSpec, opts BinderOptions) (string, error) {
	if err := validateTenantNamespace(spec.Identity.Namespace); err != nil {
		return "", err
	}
	if len(opts.AllowedBasePaths) == 0 {
		return path.Join("/", spec.Identity.Namespace, spec.DatasetID), nil
	}
	var firstErr error
	matchedBase := false
	for _, raw := range opts.AllowedBasePaths {
		base, err := canonicalPath(raw)
		if err != nil {
			return "", fmt.Errorf("%w: invalid allowed base path %q: %v", ErrInvalidSpec, raw, err)
		}
		candidate := path.Join(base, spec.Identity.Namespace, spec.DatasetID)
		if candidate == spec.FSPath {
			matchedBase = true
			return candidate, nil
		}
		if spec.FSPath == base || strings.HasPrefix(spec.FSPath, base+"/") {
			if firstErr == nil {
				firstErr = fmt.Errorf("%w: %w: dataset root %q must be derived as %q for tenant %q dataset %q",
					ErrInvalidSpec, ErrBindingConflict, spec.FSPath, candidate, spec.Identity.Namespace, spec.DatasetID)
			}
		}
	}
	if firstErr != nil {
		return "", firstErr
	}
	if matchedBase {
		return spec.FSPath, nil
	}
	candidate := path.Join("/", spec.Identity.Namespace, spec.DatasetID)
	return "", fmt.Errorf("%w: %w: dataset root %q must be derived as %q", ErrInvalidSpec, ErrBindingConflict, spec.FSPath, candidate)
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

	// Derive and verify the canonical root from the authenticated tenant and
	// dataset before accepting any resource names.
	derived, err := deriveDatasetRoot(norm, opts)
	if err != nil {
		return norm, err
	}
	norm.FSPath = derived

	has := make(map[string]bool, len(protocols))
	for _, p := range protocols {
		has[p] = true
	}
	// The backend has no per-file-protocol access-mode parameter, so file
	// protocols are only accepted in read-write mode. Reject configurations
	// where an S3-only ro/full mode would silently leave NFS/SMB writable.
	if (has[ProtocolNFS] || has[ProtocolSMB]) && accessMode != policy.ModeRW {
		return norm, fmt.Errorf("%w: access mode %q cannot be enforced for nfs/smb protocols; use rw", ErrInvalidSpec, accessMode)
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

func pathsOverlap(a, b string) bool {
	ca, ea := canonicalPath(a)
	cb, eb := canonicalPath(b)
	if ea != nil || eb != nil {
		return a == b || a == "" || b == ""
	}
	if ca == cb {
		return true
	}
	return strings.HasPrefix(ca, cb+"/") || strings.HasPrefix(cb, ca+"/")
}

func specConflicts(a, b policy.DatasetBindingSpec) bool {
	if a.DatasetID != "" && a.DatasetID == b.DatasetID {
		return true
	}
	if pathsOverlap(a.FSPath, b.FSPath) {
		return true
	}
	if a.BucketName != "" && a.BucketName == b.BucketName {
		return true
	}
	if a.NFSExportPath != "" && a.NFSExportPath == b.NFSExportPath {
		return true
	}
	if a.SMBShareName != "" && a.SMBShareName == b.SMBShareName {
		return true
	}
	return false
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

func (b *Binder) strictOwnership() bool {
	_, ok := b.backend.(OwnershipBackend)
	return ok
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

func ownershipMarkerFor(namespace, datasetID string) string {
	sum := sha256.Sum256([]byte("qumulo-dataset-ownership-v1\x00" + namespace + "\x00" + datasetID))
	// Embed the hex-encoded dataset ID prefix so a missing binding record can
	// still be verified against live resources without guessing its namespace.
	return "dsm-" + hex.EncodeToString([]byte(datasetID)) + "-" + hex.EncodeToString(sum[:16])
}

func ownershipMarkerNamesDataset(marker, datasetID string) bool {
	if datasetID == "" || marker == "" {
		return false
	}
	return strings.HasPrefix(marker, "dsm-"+hex.EncodeToString([]byte(datasetID))+"-")
}

func newOwnershipGeneration() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("dataset: generate ownership generation: %w", err)
	}
	return "dsg-" + hex.EncodeToString(buf[:]), nil
}

func (b *Binder) stampOwnership(ctx context.Context, kind, target, marker, generation string) error {
	ob, ok := b.backend.(OwnershipBackend)
	if !ok {
		return nil
	}
	return ob.StampOwnership(ctx, kind, target, marker, generation)
}

// casRecord applies mutate to a copy of rec, writes it with CAS, and resolves
// ambiguous CAS responses by reading the durable record back. A nil return
// means the transition is durably committed and rec has been updated.
func (b *Binder) casRecord(ctx context.Context, rec *BindingRecord, mutate func(*BindingRecord)) error {
	next := rec.Clone()
	mutate(next)
	next.Revision = rec.Revision + 1
	if next.UpdatedAt.Before(rec.UpdatedAt) || next.UpdatedAt.Equal(time.Time{}) {
		next.UpdatedAt = b.now()
	}
	if next.UpdatedAt.Equal(rec.UpdatedAt) {
		next.UpdatedAt = b.now()
	}
	err := b.store.CompareAndSwap(ctx, next.DatasetID, rec.Revision, next)
	if err == nil {
		*rec = *next
		return nil
	}
	got, getErr := b.store.Get(ctx, rec.DatasetID)
	if getErr != nil {
		return errors.Join(err, ErrAmbiguousStore, getErr)
	}
	if got.Revision == next.Revision && got.State == next.State &&
		got.OwnershipGeneration == next.OwnershipGeneration &&
		got.DeleteDataIntent == next.DeleteDataIntent &&
		got.RollbackPending == next.RollbackPending &&
		len(got.Journal) == len(next.Journal) &&
		len(got.DeleteProgress) == len(next.DeleteProgress) &&
		len(got.DeleteSharedSteps) == len(next.DeleteSharedSteps) {
		*rec = *got
		return nil
	}
	return err
}

func (b *Binder) deleteRecordCommitted(ctx context.Context, datasetID string, expectedRevision uint64) error {
	err := b.store.Delete(ctx, datasetID, expectedRevision)
	if err == nil || errors.Is(err, ErrBindingNotFound) {
		return nil
	}
	got, getErr := b.store.Get(ctx, datasetID)
	if errors.Is(getErr, ErrBindingNotFound) {
		return nil
	}
	if getErr != nil {
		return errors.Join(err, ErrAmbiguousStore, getErr)
	}
	if got.Revision != expectedRevision {
		return fmt.Errorf("%w: record %s advanced to revision %d during delete: %v", ErrRevisionConflict, datasetID, got.Revision, err)
	}
	return err
}

var fallbackReserveMu sync.Mutex

func (b *Binder) reserveRecord(ctx context.Context, rec *BindingRecord) error {
	if rs, ok := b.store.(ReservationStore); ok {
		err := rs.Reserve(ctx, rec)
		if err == nil {
			return nil
		}
		got, getErr := b.store.Get(ctx, rec.DatasetID)
		if getErr == nil && got.OwnershipGeneration == rec.OwnershipGeneration && got.Revision == rec.Revision {
			return nil
		}
		return err
	}
	fallbackReserveMu.Lock()
	defer fallbackReserveMu.Unlock()
	all, err := b.store.List(ctx)
	if err != nil {
		return err
	}
	for _, other := range all {
		if specConflicts(other.Spec, rec.Spec) {
			return fmt.Errorf("%w: dataset %s root/protocol resources conflict with dataset %s", ErrBindingConflict, rec.DatasetID, other.DatasetID)
		}
	}
	err = b.store.Create(ctx, rec)
	if err == nil {
		return nil
	}
	got, getErr := b.store.Get(ctx, rec.DatasetID)
	if getErr == nil && got.OwnershipGeneration == rec.OwnershipGeneration && got.Revision == rec.Revision {
		return nil
	}
	return err
}

func appendJournal(rec *BindingRecord, entry JournalEntry) {
	rec.Journal = append(rec.Journal, entry)
}

func setJournalStatus(rec *BindingRecord, step, status string) {
	for i := len(rec.Journal) - 1; i >= 0; i-- {
		if rec.Journal[i].Step == step {
			rec.Journal[i].Status = status
			return
		}
	}
}

func hasStep(list []string, step string) bool {
	for _, s := range list {
		if s == step {
			return true
		}
	}
	return false
}

func appendUnique(list []string, item string) []string {
	if hasStep(list, item) {
		return list
	}
	return append(list, item)
}

func accessModeOK(proto, liveAccess, want string, strict bool) bool {
	if proto == ProtocolS3 {
		if liveAccess == "" {
			return !strict
		}
		return liveAccess == want
	}
	// File protocols only accept rw, enforced at validation. Older backends
	// may omit the field, which represents the default rw policy.
	if want != policy.ModeRW {
		return false
	}
	if liveAccess == "" {
		return true
	}
	return liveAccess == policy.ModeRW
}

func (b *Binder) verifyDirectoryLive(ctx context.Context, rec *BindingRecord, dir *DirectoryState) error {
	if dir == nil {
		return fmt.Errorf("%w: %w: directory %q is missing", ErrRootMismatch, ErrOwnershipUnverified, rec.Spec.FSPath)
	}
	if dir.FileID == "" || rec.FileID == "" || dir.FileID != rec.FileID {
		return fmt.Errorf("%w: %w: directory %q root file id mismatch (live=%q recorded=%q)", ErrRootMismatch, ErrOwnershipUnverified, rec.Spec.FSPath, dir.FileID, rec.FileID)
	}
	if !identityMatches(dir, rec.Spec.Identity, rec.Spec.Identity.DefaultMode) {
		return fmt.Errorf("%w: %w: directory identity drift on %q", ErrRootMismatch, ErrOwnershipUnverified, rec.Spec.FSPath)
	}
	strict := b.strictOwnership()
	if strict || dir.OwnershipToken != "" {
		if dir.OwnershipToken == "" || rec.OwnershipMarker == "" || dir.OwnershipToken != rec.OwnershipMarker {
			return fmt.Errorf("%w: %w: directory ownership marker mismatch on %q", ErrRootMismatch, ErrOwnershipUnverified, rec.Spec.FSPath)
		}
	}
	if strict || dir.OwnershipGeneration != "" {
		if dir.OwnershipGeneration == "" || rec.OwnershipGeneration == "" || dir.OwnershipGeneration != rec.OwnershipGeneration {
			return fmt.Errorf("%w: %w: directory ownership generation mismatch on %q", ErrRootMismatch, ErrOwnershipUnverified, rec.Spec.FSPath)
		}
	}
	return nil
}

func (b *Binder) verifyProtocolLive(ctx context.Context, rec *BindingRecord, proto string, live interface{}) error {
	strict := b.strictOwnership()
	var (
		fsPath, access, resourceID, rootID, marker, generation string
		identity                                               policy.TenantIdentity
	)
	switch proto {
	case ProtocolS3:
		st := live.(*BucketState)
		if st == nil {
			return fmt.Errorf("%w: bucket %q is missing", ErrRootMismatch, rec.Spec.BucketName)
		}
		fsPath, access, identity = st.FSPath, st.AccessMode, st.Identity
		resourceID, rootID, marker, generation = st.ResourceID, st.RootFileID, st.OwnershipToken, st.OwnershipGeneration
	case ProtocolNFS:
		st := live.(*NFSExportState)
		if st == nil {
			return fmt.Errorf("%w: nfs export %q is missing", ErrRootMismatch, rec.Spec.NFSExportPath)
		}
		fsPath, access, identity = st.FSPath, st.AccessMode, st.Identity
		resourceID, rootID, marker, generation = st.ResourceID, st.RootFileID, st.OwnershipToken, st.OwnershipGeneration
	case ProtocolSMB:
		st := live.(*SMBShareState)
		if st == nil {
			return fmt.Errorf("%w: smb share %q is missing", ErrRootMismatch, rec.Spec.SMBShareName)
		}
		fsPath, access, identity = st.FSPath, st.AccessMode, st.Identity
		resourceID, rootID, marker, generation = st.ResourceID, st.RootFileID, st.OwnershipToken, st.OwnershipGeneration
	}
	if fsPath == "" || !pathsEqual(fsPath, rec.Spec.FSPath) {
		return fmt.Errorf("%w: %s root %q does not match %q", ErrRootMismatch, proto, fsPath, rec.Spec.FSPath)
	}
	if identity != rec.Spec.Identity {
		return fmt.Errorf("%w: %w: %s identity drift", ErrRootMismatch, ErrOwnershipUnverified, proto)
	}
	if !accessModeOK(proto, access, rec.Spec.AccessMode, strict) {
		return fmt.Errorf("%w: %w: %s permissions %q do not match %q", ErrRootMismatch, ErrOwnershipUnverified, proto, access, rec.Spec.AccessMode)
	}
	if strict {
		if rootID == "" || rootID != rec.FileID {
			return fmt.Errorf("%w: %w: %s root file id %q does not match %q", ErrRootMismatch, ErrOwnershipUnverified, proto, rootID, rec.FileID)
		}
		if resourceID == "" {
			return fmt.Errorf("%w: %w: %s has no immutable resource id", ErrRootMismatch, ErrOwnershipUnverified, proto)
		}
		if marker == "" || marker != rec.OwnershipMarker {
			return fmt.Errorf("%w: %w: %s ownership marker mismatch", ErrRootMismatch, ErrOwnershipUnverified, proto)
		}
		if generation == "" || generation != rec.OwnershipGeneration {
			return fmt.Errorf("%w: %w: %s ownership generation mismatch", ErrRootMismatch, ErrOwnershipUnverified, proto)
		}
	} else {
		if rootID != "" && rec.FileID != "" && rootID != rec.FileID {
			return fmt.Errorf("%w: %w: %s root file id %q does not match %q", ErrRootMismatch, ErrOwnershipUnverified, proto, rootID, rec.FileID)
		}
		if marker != "" && (rec.OwnershipMarker == "" || marker != rec.OwnershipMarker) {
			return fmt.Errorf("%w: %w: %s ownership marker mismatch", ErrRootMismatch, ErrOwnershipUnverified, proto)
		}
		if generation != "" && (rec.OwnershipGeneration == "" || generation != rec.OwnershipGeneration) {
			return fmt.Errorf("%w: %w: %s ownership generation mismatch", ErrRootMismatch, ErrOwnershipUnverified, proto)
		}
	}
	if saved := rec.ResourceIDs[proto]; saved != "" {
		if resourceID == "" || resourceID != saved {
			return fmt.Errorf("%w: %w: %s resource id %q does not match %q", ErrRootMismatch, ErrOwnershipUnverified, proto, resourceID, saved)
		}
	} else if strict && resourceID != "" {
		return fmt.Errorf("%w: %w: %s resource id %q was not persisted", ErrRootMismatch, ErrOwnershipUnverified, proto, resourceID)
	}
	return nil
}

func (b *Binder) verifyLive(ctx context.Context, rec *BindingRecord) error {
	if rec == nil || rec.FileID == "" {
		return fmt.Errorf("%w: %w: binding has no root file id", ErrRootMismatch, ErrOwnershipUnverified)
	}
	dir, err := b.getDirectory(ctx, rec.Spec.FSPath)
	if err != nil {
		return fmt.Errorf("dataset: verify directory %q: %w", rec.Spec.FSPath, err)
	}
	if err := b.verifyDirectoryLive(ctx, rec, dir); err != nil {
		return err
	}
	quota, err := b.getQuota(ctx, rec.FileID)
	if err != nil {
		return fmt.Errorf("dataset: verify quota: %w", err)
	}
	if quota == nil || quota.FileID != rec.FileID || quota.LimitBytes != rec.Spec.QuotaBytes {
		return fmt.Errorf("%w: %w: quota drift on %q", ErrRootMismatch, ErrOwnershipUnverified, rec.Spec.FSPath)
	}
	pol, err := b.getSnapshotPolicy(ctx, rec.FileID)
	if err != nil {
		return fmt.Errorf("dataset: verify snapshot policy: %w", err)
	}
	if rec.Spec.SnapshotPolicyID != "" {
		if pol == nil || pol.FileID != rec.FileID || pol.PolicyID != rec.Spec.SnapshotPolicyID {
			return fmt.Errorf("%w: %w: snapshot policy drift on %q", ErrRootMismatch, ErrOwnershipUnverified, rec.Spec.FSPath)
		}
	} else if pol != nil {
		return fmt.Errorf("%w: %w: unexpected snapshot policy %q on %q", ErrRootMismatch, ErrOwnershipUnverified, pol.PolicyID, rec.Spec.FSPath)
	}
	for _, proto := range rec.Spec.Protocols {
		switch proto {
		case ProtocolS3:
			st, err := b.getBucket(ctx, rec.Spec.BucketName)
			if err != nil {
				return err
			}
			if err := b.verifyProtocolLive(ctx, rec, proto, st); err != nil {
				return err
			}
		case ProtocolNFS:
			st, err := b.getNFSExport(ctx, rec.Spec.NFSExportPath)
			if err != nil {
				return err
			}
			if err := b.verifyProtocolLive(ctx, rec, proto, st); err != nil {
				return err
			}
		case ProtocolSMB:
			st, err := b.getSMBShare(ctx, rec.Spec.SMBShareName)
			if err != nil {
				return err
			}
			if err := b.verifyProtocolLive(ctx, rec, proto, st); err != nil {
				return err
			}
		}
	}
	return nil
}

// BindDataset provisions or reconciles one dataset binding. It is idempotent
// for an Active binding with an identical normalized spec.
func (b *Binder) BindDataset(ctx context.Context, spec policy.DatasetBindingSpec) (*BindingRecord, error) {
	ctx = normalizeCtx(ctx)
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
		case StateCreating:
			if !existing.RollbackPending {
				return nil, fmt.Errorf("%w: dataset %s state is Creating", ErrBindingInProgress, norm.DatasetID)
			}
			if err := b.compensateCreating(ctx, existing); err != nil {
				return nil, err
			}
			existing = nil
		default:
			return nil, fmt.Errorf("%w: dataset %s state is %s", ErrBindingInProgress, norm.DatasetID, existing.State)
		}
	}

	now := b.now()
	marker := ownershipMarkerFor(norm.Identity.Namespace, norm.DatasetID)
	generation, err := newOwnershipGeneration()
	if err != nil {
		return nil, err
	}
	rec := &BindingRecord{
		DatasetID:           norm.DatasetID,
		Generation:          1,
		Revision:            1,
		ActiveProtocols:     map[string]int{},
		Spec:                cloneSpec(norm),
		CreatedAt:           now,
		UpdatedAt:           now,
		State:               StateCreating,
		OwnershipMarker:     marker,
		OwnershipGeneration: generation,
		ResourceIDs:         map[string]string{},
	}
	if err := b.reserveRecord(ctx, rec); err != nil {
		return nil, err
	}

	if err := b.provision(ctx, rec); err != nil {
		rbErr := b.failAndRollback(ctx, rec, err)
		return nil, rbErr
	}

	// Read back and capture immutable IDs, then verify every live invariant
	// before declaring the binding Active.
	if err := b.captureProvisionedResources(ctx, rec); err != nil {
		rbErr := b.failAndRollback(ctx, rec, err)
		return nil, rbErr
	}
	if err := b.verifyLive(ctx, rec); err != nil {
		rbErr := b.failAndRollback(ctx, rec, err)
		return nil, rbErr
	}

	active := make(map[string]int, len(norm.Protocols))
	for _, p := range norm.Protocols {
		active[p] = 1
	}
	activateErr := b.casRecord(ctx, rec, func(next *BindingRecord) {
		next.State = StateActive
		next.FileID = rec.FileID
		next.ActiveProtocols = active
		next.Provision = nil
		next.Journal = nil
		next.RollbackPending = false
	})
	if activateErr != nil {
		if errors.Is(activateErr, ErrAmbiguousStore) {
			// The store transition may have committed. Preserve the journal
			// and let the next reconciliation/read resolve it; never roll back
			// resources of a potentially committed binding.
			return nil, activateErr
		}
		rbErr := b.failAndRollback(ctx, rec, activateErr)
		return nil, rbErr
	}
	return rec.Clone(), nil
}

func (b *Binder) failAndRollback(ctx context.Context, rec *BindingRecord, cause error) error {
	// Persist rollback intent before touching the backend so an interrupted
	// compensation can be resumed instead of orphaning resources.
	if rec.Provision != nil {
		_ = b.casRecord(ctx, rec, func(next *BindingRecord) {
			next.RollbackPending = true
		})
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(normalizeCtx(ctx)), cleanupTimeout)
	defer cancel()
	rbErr := b.rollback(cleanupCtx, rec)
	if rbErr != nil {
		// Retain the unfinished Creating record and journal for retry. Never
		// delete a record whose rollback failed.
		return errors.Join(cause, fmt.Errorf("dataset: rollback: %w", rbErr))
	}
	if delErr := b.deleteRecordCommitted(cleanupCtx, rec.DatasetID, rec.Revision); delErr != nil {
		return errors.Join(cause, fmt.Errorf("dataset: delete rollback record: %w", delErr))
	}
	return cause
}

func (b *Binder) compensateCreating(ctx context.Context, rec *BindingRecord) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(normalizeCtx(ctx)), cleanupTimeout)
	defer cancel()
	if err := b.rollback(cleanupCtx, rec); err != nil {
		return fmt.Errorf("dataset: resume rollback for %s: %w", rec.DatasetID, err)
	}
	if err := b.deleteRecordCommitted(cleanupCtx, rec.DatasetID, rec.Revision); err != nil {
		return err
	}
	return nil
}

func (b *Binder) persistProvision(ctx context.Context, rec *BindingRecord, p *ProvisionState, step string) error {
	return b.casRecord(ctx, rec, func(next *BindingRecord) {
		next.Provision = p.Clone()
		if step != "" {
			setJournalStatus(next, step, stepDone)
		}
	})
}

func (b *Binder) beginProvisionStep(ctx context.Context, rec *BindingRecord, p *ProvisionState, entry JournalEntry) error {
	return b.casRecord(ctx, rec, func(next *BindingRecord) {
		next.Provision = p.Clone()
		appendJournal(next, entry)
	})
}

func (b *Binder) failProvisionStep(ctx context.Context, rec *BindingRecord, p *ProvisionState, step string) {
	if rec == nil {
		return
	}
	_ = b.casRecord(ctx, rec, func(next *BindingRecord) {
		next.Provision = p.Clone()
		setJournalStatus(next, step, stepFailed)
	})
}

func (b *Binder) provision(ctx context.Context, rec *BindingRecord) error {
	spec := rec.Spec
	identity := spec.Identity
	mode := identity.DefaultMode
	p := &ProvisionState{}

	// 1. Directory + aligned identity. The canonical path was derived from the
	// authenticated tenant and dataset. Existing directories are only adopted
	// when they carry this dataset's verified ownership marker.
	priorDir, err := b.getDirectory(ctx, spec.FSPath)
	if err != nil {
		return fmt.Errorf("dataset: get directory %q: %w", spec.FSPath, err)
	}
	if priorDir != nil {
		if priorDir.OwnershipToken == "" || priorDir.OwnershipToken != rec.OwnershipMarker {
			return fmt.Errorf("%w: %w: directory %q is not owned by dataset %s",
				ErrRootMismatch, ErrOwnershipUnverified, spec.FSPath, rec.DatasetID)
		}
		rec.Adopted = true
		p.DirExisted = true
		p.DirPrior = cloneDirState(priorDir)
		if !identityMatches(priorDir, identity, mode) {
			p.DirChanged = true
		}
	} else {
		p.DirCreated = true
	}
	if err := b.beginProvisionStep(ctx, rec, p, JournalEntry{
		Step: "directory", Action: "ensure", Target: spec.FSPath, Status: stepPending, OwnershipToken: rec.OwnershipGeneration,
	}); err != nil {
		return err
	}
	fileID, err := b.backend.EnsureDirectory(ctx, spec.FSPath, mode, identity.UID, identity.GID, identity.AuthID)
	if err != nil {
		// Resolve ambiguous commits by reading the live directory.
		live, gerr := b.getDirectory(ctx, spec.FSPath)
		if gerr == nil && live != nil && live.FileID != "" &&
			live.UID == identity.UID && live.GID == identity.GID && live.AuthID == identity.AuthID {
			fileID = live.FileID
		} else {
			b.failProvisionStep(ctx, rec, p, "directory")
			return fmt.Errorf("dataset: ensure directory %q: %w", spec.FSPath, err)
		}
	}
	if fileID == "" && priorDir != nil {
		fileID = priorDir.FileID
	}
	if fileID == "" {
		b.failProvisionStep(ctx, rec, p, "directory")
		return fmt.Errorf("dataset: ensure directory %q returned empty file id", spec.FSPath)
	}
	p.FileID = fileID
	rec.FileID = fileID
	if err := b.stampOwnership(ctx, "directory", spec.FSPath, rec.OwnershipMarker, rec.OwnershipGeneration); err != nil {
		b.failProvisionStep(ctx, rec, p, "directory")
		return fmt.Errorf("dataset: stamp directory ownership on %q: %w", spec.FSPath, err)
	}
	if err := b.persistProvision(ctx, rec, p, "directory"); err != nil {
		return err
	}

	// Permissions intent persisted before mutation.
	if err := b.beginProvisionStep(ctx, rec, p, JournalEntry{
		Step: "permissions", Action: "ensure", Target: fileID, Status: stepPending, OwnershipToken: rec.OwnershipGeneration,
	}); err != nil {
		return err
	}
	if err := b.backend.SetPermissions(ctx, fileID, mode, identity.UID, identity.GID, identity.AuthID); err != nil {
		live, gerr := b.getDirectory(ctx, spec.FSPath)
		if gerr != nil || !identityMatches(live, identity, mode) {
			b.failProvisionStep(ctx, rec, p, "permissions")
			return fmt.Errorf("dataset: set aligned permissions on %q: %w", spec.FSPath, err)
		}
	}
	if err := b.persistProvision(ctx, rec, p, "permissions"); err != nil {
		return err
	}

	// 2. One unified directory quota.
	priorQuota, err := b.getQuota(ctx, fileID)
	if err != nil {
		return fmt.Errorf("dataset: get quota: %w", err)
	}
	if priorQuota != nil {
		p.QuotaExisted = true
		p.QuotaPrior = cloneQuotaState(priorQuota)
	} else {
		p.QuotaCreated = true
	}
	if priorQuota != nil && priorQuota.LimitBytes != spec.QuotaBytes {
		p.QuotaChanged = true
	}
	if err := b.beginProvisionStep(ctx, rec, p, JournalEntry{
		Step: "quota", Action: "ensure", Target: fileID, Status: stepPending, OwnershipToken: rec.OwnershipGeneration,
	}); err != nil {
		return err
	}
	if err := b.backend.EnsureQuota(ctx, fileID, spec.QuotaBytes); err != nil {
		live, gerr := b.getQuota(ctx, fileID)
		if gerr != nil || live == nil || live.LimitBytes != spec.QuotaBytes {
			b.failProvisionStep(ctx, rec, p, "quota")
			return fmt.Errorf("dataset: ensure quota: %w", err)
		}
	}
	if err := b.persistProvision(ctx, rec, p, "quota"); err != nil {
		return err
	}

	// 3. One snapshot policy (if configured).
	if spec.SnapshotPolicyID != "" {
		priorPolicy, err := b.getSnapshotPolicy(ctx, fileID)
		if err != nil {
			return fmt.Errorf("dataset: get snapshot policy: %w", err)
		}
		if priorPolicy != nil {
			p.PolicyExisted = true
			p.PolicyPrior = clonePolicyState(priorPolicy)
		} else {
			p.PolicyCreated = true
		}
		p.LastPolicy = spec.SnapshotPolicyID
		if priorPolicy != nil && priorPolicy.PolicyID != spec.SnapshotPolicyID {
			p.PolicyChanged = true
		}
		if err := b.beginProvisionStep(ctx, rec, p, JournalEntry{
			Step: "snapshot_policy", Action: "ensure", Target: spec.SnapshotPolicyID, Status: stepPending, OwnershipToken: rec.OwnershipGeneration,
		}); err != nil {
			return err
		}
		if err := b.backend.AttachSnapshotPolicy(ctx, fileID, spec.SnapshotPolicyID); err != nil {
			live, gerr := b.getSnapshotPolicy(ctx, fileID)
			if gerr != nil || live == nil || live.PolicyID != spec.SnapshotPolicyID {
				b.failProvisionStep(ctx, rec, p, "snapshot_policy")
				return fmt.Errorf("dataset: attach snapshot policy %q: %w", spec.SnapshotPolicyID, err)
			}
		}
		if err := b.persistProvision(ctx, rec, p, "snapshot_policy"); err != nil {
			return err
		}
	}

	has := make(map[string]bool, len(spec.Protocols))
	for _, proto := range spec.Protocols {
		has[proto] = true
	}

	// 4. S3 bucket (COSI).
	if has[ProtocolS3] {
		if err := b.provisionBucket(ctx, rec, p, spec); err != nil {
			return err
		}
	}

	// 5. NFS export (CSI RWX).
	if has[ProtocolNFS] {
		if err := b.provisionNFS(ctx, rec, p, spec); err != nil {
			return err
		}
	}

	// 6. SMB share (CSI RWX).
	if has[ProtocolSMB] {
		if err := b.provisionSMB(ctx, rec, p, spec); err != nil {
			return err
		}
	}

	return nil
}

func (b *Binder) provisionBucket(ctx context.Context, rec *BindingRecord, p *ProvisionState, spec policy.DatasetBindingSpec) error {
	prior, err := b.getBucket(ctx, spec.BucketName)
	if err != nil {
		return fmt.Errorf("dataset: get bucket %q: %w", spec.BucketName, err)
	}
	if prior != nil {
		if prior.FSPath == "" || !pathsEqual(prior.FSPath, spec.FSPath) {
			return fmt.Errorf("%w: bucket %q points to %q, want %q", ErrRootMismatch, spec.BucketName, prior.FSPath, spec.FSPath)
		}
		if err := b.verifyPreexistingOwnership("bucket", prior.OwnershipToken, rec.OwnershipMarker); err != nil {
			return err
		}
		p.BucketExisted = true
		cp := *prior
		p.BucketPrior = &cp
		if prior.AccessMode != spec.AccessMode || prior.Identity != spec.Identity {
			p.BucketChanged = true
		}
	} else {
		p.BucketCreated = true
	}
	p.LastBucket = spec.BucketName
	if err := b.beginProvisionStep(ctx, rec, p, JournalEntry{
		Step: "bucket", Action: "ensure", Target: spec.BucketName, Status: stepPending, OwnershipToken: rec.OwnershipGeneration,
	}); err != nil {
		return err
	}
	if err := b.backend.EnsureBucket(ctx, spec.BucketName, spec.FSPath, spec.AccessMode, spec.Identity); err != nil {
		live, gerr := b.getBucket(ctx, spec.BucketName)
		if gerr != nil || live == nil || !pathsEqual(live.FSPath, spec.FSPath) ||
			live.Identity != spec.Identity || live.AccessMode != spec.AccessMode {
			b.failProvisionStep(ctx, rec, p, "bucket")
			return fmt.Errorf("dataset: ensure bucket %q: %w", spec.BucketName, err)
		}
	}
	if err := b.stampOwnership(ctx, "bucket", spec.BucketName, rec.OwnershipMarker, rec.OwnershipGeneration); err != nil {
		b.failProvisionStep(ctx, rec, p, "bucket")
		return fmt.Errorf("dataset: stamp bucket ownership %q: %w", spec.BucketName, err)
	}
	if err := b.persistProvision(ctx, rec, p, "bucket"); err != nil {
		return err
	}
	return nil
}

func (b *Binder) provisionNFS(ctx context.Context, rec *BindingRecord, p *ProvisionState, spec policy.DatasetBindingSpec) error {
	prior, err := b.getNFSExport(ctx, spec.NFSExportPath)
	if err != nil {
		return fmt.Errorf("dataset: get nfs export %q: %w", spec.NFSExportPath, err)
	}
	if prior != nil {
		if prior.FSPath == "" || !pathsEqual(prior.FSPath, spec.FSPath) {
			return fmt.Errorf("%w: nfs export %q points to %q, want %q", ErrRootMismatch, spec.NFSExportPath, prior.FSPath, spec.FSPath)
		}
		if err := b.verifyPreexistingOwnership("nfs", prior.OwnershipToken, rec.OwnershipMarker); err != nil {
			return err
		}
		p.NFSExisted = true
		cp := *prior
		p.NFSPrior = &cp
		if prior.Identity != spec.Identity || (prior.AccessMode != "" && prior.AccessMode != policy.ModeRW) {
			p.NFSChanged = true
		}
	} else {
		p.NFSCreated = true
	}
	p.LastNFS = spec.NFSExportPath
	if err := b.beginProvisionStep(ctx, rec, p, JournalEntry{
		Step: "nfs", Action: "ensure", Target: spec.NFSExportPath, Status: stepPending, OwnershipToken: rec.OwnershipGeneration,
	}); err != nil {
		return err
	}
	if err := b.backend.EnsureNFSExport(ctx, spec.NFSExportPath, spec.FSPath, spec.Identity); err != nil {
		live, gerr := b.getNFSExport(ctx, spec.NFSExportPath)
		if gerr != nil || live == nil || !pathsEqual(live.FSPath, spec.FSPath) || live.Identity != spec.Identity {
			b.failProvisionStep(ctx, rec, p, "nfs")
			return fmt.Errorf("dataset: ensure nfs export %q: %w", spec.NFSExportPath, err)
		}
	}
	if err := b.stampOwnership(ctx, "nfs", spec.NFSExportPath, rec.OwnershipMarker, rec.OwnershipGeneration); err != nil {
		b.failProvisionStep(ctx, rec, p, "nfs")
		return fmt.Errorf("dataset: stamp nfs export ownership %q: %w", spec.NFSExportPath, err)
	}
	if err := b.persistProvision(ctx, rec, p, "nfs"); err != nil {
		return err
	}
	return nil
}

func (b *Binder) provisionSMB(ctx context.Context, rec *BindingRecord, p *ProvisionState, spec policy.DatasetBindingSpec) error {
	prior, err := b.getSMBShare(ctx, spec.SMBShareName)
	if err != nil {
		return fmt.Errorf("dataset: get smb share %q: %w", spec.SMBShareName, err)
	}
	if prior != nil {
		if prior.FSPath == "" || !pathsEqual(prior.FSPath, spec.FSPath) {
			return fmt.Errorf("%w: smb share %q points to %q, want %q", ErrRootMismatch, spec.SMBShareName, prior.FSPath, spec.FSPath)
		}
		if err := b.verifyPreexistingOwnership("smb", prior.OwnershipToken, rec.OwnershipMarker); err != nil {
			return err
		}
		p.SMBExisted = true
		cp := *prior
		p.SMBPrior = &cp
		if prior.Identity != spec.Identity || (prior.AccessMode != "" && prior.AccessMode != policy.ModeRW) {
			p.SMBChanged = true
		}
	} else {
		p.SMBCreated = true
	}
	p.LastSMB = spec.SMBShareName
	if err := b.beginProvisionStep(ctx, rec, p, JournalEntry{
		Step: "smb", Action: "ensure", Target: spec.SMBShareName, Status: stepPending, OwnershipToken: rec.OwnershipGeneration,
	}); err != nil {
		return err
	}
	if err := b.backend.EnsureSMBShare(ctx, spec.SMBShareName, spec.FSPath, spec.Identity); err != nil {
		live, gerr := b.getSMBShare(ctx, spec.SMBShareName)
		if gerr != nil || live == nil || !pathsEqual(live.FSPath, spec.FSPath) || live.Identity != spec.Identity {
			b.failProvisionStep(ctx, rec, p, "smb")
			return fmt.Errorf("dataset: ensure smb share %q: %w", spec.SMBShareName, err)
		}
	}
	if err := b.stampOwnership(ctx, "smb", spec.SMBShareName, rec.OwnershipMarker, rec.OwnershipGeneration); err != nil {
		b.failProvisionStep(ctx, rec, p, "smb")
		return fmt.Errorf("dataset: stamp smb ownership %q: %w", spec.SMBShareName, err)
	}
	if err := b.persistProvision(ctx, rec, p, "smb"); err != nil {
		return err
	}
	return nil
}

func (b *Binder) verifyPreexistingOwnership(kind, liveMarker, wantMarker string) error {
	if liveMarker != "" || b.strictOwnership() {
		if liveMarker == "" || wantMarker == "" || liveMarker != wantMarker {
			return fmt.Errorf("%w: %w: pre-existing %s resource is not owned by this dataset", ErrRootMismatch, ErrOwnershipUnverified, kind)
		}
	}
	return nil
}

func (b *Binder) captureProvisionedResources(ctx context.Context, rec *BindingRecord) error {
	ids := make(map[string]string)
	for _, proto := range rec.Spec.Protocols {
		switch proto {
		case ProtocolS3:
			st, err := b.getBucket(ctx, rec.Spec.BucketName)
			if err != nil {
				return err
			}
			if st == nil {
				return fmt.Errorf("%w: bucket %q disappeared after provisioning", ErrRootMismatch, rec.Spec.BucketName)
			}
			if st.ResourceID != "" {
				ids[proto] = st.ResourceID
			}
		case ProtocolNFS:
			st, err := b.getNFSExport(ctx, rec.Spec.NFSExportPath)
			if err != nil {
				return err
			}
			if st == nil {
				return fmt.Errorf("%w: nfs export %q disappeared after provisioning", ErrRootMismatch, rec.Spec.NFSExportPath)
			}
			if st.ResourceID != "" {
				ids[proto] = st.ResourceID
			}
		case ProtocolSMB:
			st, err := b.getSMBShare(ctx, rec.Spec.SMBShareName)
			if err != nil {
				return err
			}
			if st == nil {
				return fmt.Errorf("%w: smb share %q disappeared after provisioning", ErrRootMismatch, rec.Spec.SMBShareName)
			}
			if st.ResourceID != "" {
				ids[proto] = st.ResourceID
			}
		}
	}
	rec.ResourceIDs = ids
	if err := b.casRecord(ctx, rec, func(next *BindingRecord) {
		next.ResourceIDs = make(map[string]string, len(ids))
		for k, v := range ids {
			next.ResourceIDs[k] = v
		}
	}); err != nil {
		return err
	}
	return nil
}

// rollback removes only resources created in this generation, and restores
// pre-existing resources whose configuration was changed, but only while they
// still bear this binding's ownership marker and generation. Best effort:
// every step is attempted and errors are joined.
func (b *Binder) rollback(ctx context.Context, rec *BindingRecord) error {
	if rec == nil || rec.Provision == nil {
		return nil
	}
	ctx = normalizeCtx(ctx)
	p := rec.Provision
	var errs []error

	// SMB share.
	if p.SMBCreated {
		if err := b.deleteProtocolConditional(ctx, rec, ProtocolSMB); err != nil && !IsNotFound(err) {
			errs = append(errs, err)
		}
	} else if p.SMBChanged && p.SMBPrior != nil {
		if err := b.restoreSMB(ctx, rec, rec.Spec.SMBShareName, p.SMBPrior); err != nil {
			errs = append(errs, err)
		}
	}
	// NFS export.
	if p.NFSCreated {
		if err := b.deleteProtocolConditional(ctx, rec, ProtocolNFS); err != nil && !IsNotFound(err) {
			errs = append(errs, err)
		}
	} else if p.NFSChanged && p.NFSPrior != nil {
		if err := b.restoreNFS(ctx, rec, rec.Spec.NFSExportPath, p.NFSPrior); err != nil {
			errs = append(errs, err)
		}
	}
	// S3 bucket registration.
	if p.BucketCreated {
		if err := b.detachBucketConditional(ctx, rec, rec.Spec.BucketName, true); err != nil && !IsNotFound(err) {
			errs = append(errs, err)
		}
	} else if p.BucketChanged && p.BucketPrior != nil {
		if err := b.restoreBucket(ctx, rec, rec.Spec.BucketName, p.BucketPrior); err != nil {
			errs = append(errs, err)
		}
	}
	// Snapshot policy.
	if rec.FileID != "" && p.PolicyCreated {
		live, err := b.getSnapshotPolicy(ctx, rec.FileID)
		if err != nil {
			errs = append(errs, err)
		} else if live != nil {
			if live.PolicyID != rec.Spec.SnapshotPolicyID {
				errs = append(errs, fmt.Errorf("%w: snapshot policy changed during rollback", ErrRootMismatch))
			} else if err := b.backend.DetachSnapshotPolicy(ctx, rec.FileID, rec.Spec.SnapshotPolicyID); err != nil && !IsNotFound(err) {
				errs = append(errs, err)
			}
		}
	} else if rec.FileID != "" && p.PolicyChanged && p.PolicyPrior != nil {
		live, err := b.getSnapshotPolicy(ctx, rec.FileID)
		if err != nil {
			errs = append(errs, err)
		} else if live == nil || live.PolicyID != rec.Spec.SnapshotPolicyID {
			errs = append(errs, fmt.Errorf("%w: snapshot policy changed before rollback restore", ErrRootMismatch))
		} else if err := b.backend.AttachSnapshotPolicy(ctx, rec.FileID, p.PolicyPrior.PolicyID); err != nil {
			errs = append(errs, err)
		}
	}
	// Quota.
	if rec.FileID != "" && p.QuotaCreated {
		live, err := b.getQuota(ctx, rec.FileID)
		if err != nil {
			errs = append(errs, err)
		} else if live != nil {
			if live.LimitBytes != rec.Spec.QuotaBytes {
				errs = append(errs, fmt.Errorf("%w: quota changed during rollback", ErrRootMismatch))
			} else if err := b.backend.DeleteQuota(ctx, rec.FileID); err != nil && !IsNotFound(err) {
				errs = append(errs, err)
			}
		}
	} else if rec.FileID != "" && p.QuotaChanged && p.QuotaPrior != nil {
		live, err := b.getQuota(ctx, rec.FileID)
		if err != nil {
			errs = append(errs, err)
		} else if live == nil || live.LimitBytes != rec.Spec.QuotaBytes {
			errs = append(errs, fmt.Errorf("%w: quota changed before rollback restore", ErrRootMismatch))
		} else if err := b.backend.EnsureQuota(ctx, rec.FileID, p.QuotaPrior.LimitBytes); err != nil {
			errs = append(errs, err)
		}
	}
	// Directory.
	if p.DirCreated {
		if err := b.deleteDirectoryConditional(ctx, rec); err != nil && !IsNotFound(err) {
			errs = append(errs, err)
		}
	} else if p.DirChanged && p.DirPrior != nil {
		live, err := b.getDirectory(ctx, rec.Spec.FSPath)
		if err != nil {
			errs = append(errs, err)
		} else if live == nil || live.FileID == "" || live.FileID != p.DirPrior.FileID {
			errs = append(errs, fmt.Errorf("%w: directory replaced before rollback restore", ErrRootMismatch))
		} else if b.strictOwnership() && (live.OwnershipToken != rec.OwnershipMarker || live.OwnershipGeneration != rec.OwnershipGeneration) {
			errs = append(errs, fmt.Errorf("%w: directory ownership changed before rollback restore", ErrRootMismatch))
		} else if err := b.backend.SetPermissions(ctx, p.DirPrior.FileID, p.DirPrior.Mode, p.DirPrior.UID, p.DirPrior.GID, p.DirPrior.AuthID); err != nil {
			errs = append(errs, err)
		} else {
			restoreMarker := p.DirPrior.OwnershipToken
			if restoreMarker == "" {
				restoreMarker = rec.OwnershipMarker
			}
			restoreGen := p.DirPrior.OwnershipGeneration
			if restoreGen == "" {
				restoreGen = rec.OwnershipGeneration
			}
			if err := b.stampOwnership(ctx, "directory", rec.Spec.FSPath, restoreMarker, restoreGen); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return errors.Join(errs...)
}

func (b *Binder) ownsLiveProtocol(kind string, liveMarker, liveGeneration string, rec *BindingRecord) error {
	if b.strictOwnership() || liveMarker != "" {
		if liveMarker == "" || liveMarker != rec.OwnershipMarker {
			return fmt.Errorf("%w: %w: %s ownership marker mismatch", ErrRootMismatch, ErrOwnershipUnverified, kind)
		}
	}
	if b.strictOwnership() || liveGeneration != "" {
		if liveGeneration == "" || liveGeneration != rec.OwnershipGeneration {
			return fmt.Errorf("%w: %w: %s ownership generation mismatch", ErrRootMismatch, ErrOwnershipUnverified, kind)
		}
	}
	return nil
}

func (b *Binder) restoreBucket(ctx context.Context, rec *BindingRecord, name string, prior *BucketState) error {
	live, err := b.getBucket(ctx, name)
	if err != nil {
		return err
	}
	if live == nil {
		return nil
	}
	if err := b.ownsLiveProtocol("bucket", live.OwnershipToken, live.OwnershipGeneration, rec); err != nil {
		return err
	}
	if err := b.backend.EnsureBucket(ctx, name, prior.FSPath, prior.AccessMode, prior.Identity); err != nil {
		return err
	}
	return b.stampOwnership(ctx, "bucket", name, rec.OwnershipMarker, rec.OwnershipGeneration)
}

func (b *Binder) restoreNFS(ctx context.Context, rec *BindingRecord, exportPath string, prior *NFSExportState) error {
	live, err := b.getNFSExport(ctx, exportPath)
	if err != nil {
		return err
	}
	if live == nil {
		return nil
	}
	if err := b.ownsLiveProtocol("nfs", live.OwnershipToken, live.OwnershipGeneration, rec); err != nil {
		return err
	}
	if err := b.backend.EnsureNFSExport(ctx, exportPath, prior.FSPath, prior.Identity); err != nil {
		return err
	}
	return b.stampOwnership(ctx, "nfs", exportPath, rec.OwnershipMarker, rec.OwnershipGeneration)
}

func (b *Binder) restoreSMB(ctx context.Context, rec *BindingRecord, shareName string, prior *SMBShareState) error {
	live, err := b.getSMBShare(ctx, shareName)
	if err != nil {
		return err
	}
	if live == nil {
		return nil
	}
	if err := b.ownsLiveProtocol("smb", live.OwnershipToken, live.OwnershipGeneration, rec); err != nil {
		return err
	}
	if err := b.backend.EnsureSMBShare(ctx, shareName, prior.FSPath, prior.Identity); err != nil {
		return err
	}
	return b.stampOwnership(ctx, "smb", shareName, rec.OwnershipMarker, rec.OwnershipGeneration)
}

func (b *Binder) verifyAligned(ctx context.Context, rec *BindingRecord) error {
	if rec == nil || rec.State != StateActive {
		return fmt.Errorf("%w: binding record is not active", ErrBindingInProgress)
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
	return b.verifyLive(ctx, rec)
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

// ReconcileDataset inspects live backend state. Drift repair is only allowed
// for Active bindings; Creating/Deleting records are never repaired (and thus
// cannot recreate endpoints or undo a partially completed unbind). Root
// mismatches fail closed: no repair is attempted and ErrRootMismatch is
// returned.
func (b *Binder) ReconcileDataset(ctx context.Context, datasetID string, repair ...bool) (*DriftReport, error) {
	ctx = normalizeCtx(ctx)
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
	if rec.State != StateActive {
		return report, fmt.Errorf("%w: dataset %s is %s; drift repair is restricted to Active", ErrBindingInProgress, datasetID, rec.State)
	}

	// Inspect directory and identity.
	dir, err := b.getDirectory(ctx, rec.Spec.FSPath)
	if err != nil {
		return report, fmt.Errorf("dataset: reconcile directory %q: %w", rec.Spec.FSPath, err)
	}
	if dir == nil {
		report.DirectoryDrift = true
	} else {
		if rec.FileID == "" || dir.FileID == "" || dir.FileID != rec.FileID {
			report.ProtocolRootMismatch = true
			return report, fmt.Errorf("%w: dataset %s", ErrRootMismatch, datasetID)
		}
		if b.strictOwnership() {
			if dir.OwnershipToken != rec.OwnershipMarker || dir.OwnershipGeneration != rec.OwnershipGeneration {
				report.ProtocolRootMismatch = true
				return report, fmt.Errorf("%w: dataset %s directory ownership mismatch", ErrRootMismatch, datasetID)
			}
		} else if (dir.OwnershipToken != "" && dir.OwnershipToken != rec.OwnershipMarker) ||
			(dir.OwnershipGeneration != "" && dir.OwnershipGeneration != rec.OwnershipGeneration) {
			report.ProtocolRootMismatch = true
			return report, fmt.Errorf("%w: dataset %s directory ownership mismatch", ErrRootMismatch, datasetID)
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
	protocolDrift := make(map[string]bool)

	for _, proto := range protocols {
		switch proto {
		case ProtocolS3:
			bucket, err := b.getBucket(ctx, rec.Spec.BucketName)
			if err != nil {
				return report, fmt.Errorf("dataset: reconcile bucket %q: %w", rec.Spec.BucketName, err)
			}
			if bucket == nil {
				missing[proto] = true
			} else if bucket.FSPath == "" || !pathsEqual(bucket.FSPath, rec.Spec.FSPath) {
				report.ProtocolRootMismatch = true
			} else if b.rootIdentityMismatch(rec, proto, bucket.RootFileID, bucket.ResourceID, bucket.OwnershipToken, bucket.OwnershipGeneration) {
				report.ProtocolRootMismatch = true
			} else if bucket.Identity != rec.Spec.Identity || !accessModeOK(proto, bucket.AccessMode, rec.Spec.AccessMode, b.strictOwnership()) {
				report.IdentityDrift = true
				protocolDrift[proto] = true
			}
		case ProtocolNFS:
			exp, err := b.getNFSExport(ctx, rec.Spec.NFSExportPath)
			if err != nil {
				return report, fmt.Errorf("dataset: reconcile nfs export %q: %w", rec.Spec.NFSExportPath, err)
			}
			if exp == nil {
				missing[proto] = true
			} else if exp.FSPath == "" || !pathsEqual(exp.FSPath, rec.Spec.FSPath) {
				report.ProtocolRootMismatch = true
			} else if b.rootIdentityMismatch(rec, proto, exp.RootFileID, exp.ResourceID, exp.OwnershipToken, exp.OwnershipGeneration) {
				report.ProtocolRootMismatch = true
			} else if exp.Identity != rec.Spec.Identity || !accessModeOK(proto, exp.AccessMode, rec.Spec.AccessMode, b.strictOwnership()) {
				report.IdentityDrift = true
				protocolDrift[proto] = true
			}
		case ProtocolSMB:
			share, err := b.getSMBShare(ctx, rec.Spec.SMBShareName)
			if err != nil {
				return report, fmt.Errorf("dataset: reconcile smb share %q: %w", rec.Spec.SMBShareName, err)
			}
			if share == nil {
				missing[proto] = true
			} else if share.FSPath == "" || !pathsEqual(share.FSPath, rec.Spec.FSPath) {
				report.ProtocolRootMismatch = true
			} else if b.rootIdentityMismatch(rec, proto, share.RootFileID, share.ResourceID, share.OwnershipToken, share.OwnershipGeneration) {
				report.ProtocolRootMismatch = true
			} else if share.Identity != rec.Spec.Identity || !accessModeOK(proto, share.AccessMode, rec.Spec.AccessMode, b.strictOwnership()) {
				report.IdentityDrift = true
				protocolDrift[proto] = true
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

	// Safe repairs only, and only on Active bindings. Any failure aborts and
	// reports the error.
	if report.DirectoryDrift {
		// Missing directory is not a safe repair (would risk recreating over
		// deleted data). Leave it reported for the caller.
	} else {
		if report.IdentityDrift && dir != nil && !identityMatches(dir, rec.Spec.Identity, rec.Spec.Identity.DefaultMode) {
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
		repairedIDs := make(map[string]string)
		for _, proto := range []string{ProtocolS3, ProtocolNFS, ProtocolSMB} {
			if !missing[proto] && !protocolDrift[proto] {
				continue
			}
			switch proto {
			case ProtocolS3:
				if err := b.backend.EnsureBucket(ctx, rec.Spec.BucketName, rec.Spec.FSPath, rec.Spec.AccessMode, rec.Spec.Identity); err != nil {
					return report, fmt.Errorf("dataset: repair bucket %q: %w", rec.Spec.BucketName, err)
				}
				if err := b.stampOwnership(ctx, "bucket", rec.Spec.BucketName, rec.OwnershipMarker, rec.OwnershipGeneration); err != nil {
					return report, fmt.Errorf("dataset: repair bucket ownership %q: %w", rec.Spec.BucketName, err)
				}
				if live, err := b.getBucket(ctx, rec.Spec.BucketName); err == nil && live != nil && live.ResourceID != "" {
					repairedIDs[proto] = live.ResourceID
				}
			case ProtocolNFS:
				if err := b.backend.EnsureNFSExport(ctx, rec.Spec.NFSExportPath, rec.Spec.FSPath, rec.Spec.Identity); err != nil {
					return report, fmt.Errorf("dataset: repair nfs export %q: %w", rec.Spec.NFSExportPath, err)
				}
				if err := b.stampOwnership(ctx, "nfs", rec.Spec.NFSExportPath, rec.OwnershipMarker, rec.OwnershipGeneration); err != nil {
					return report, fmt.Errorf("dataset: repair nfs export ownership %q: %w", rec.Spec.NFSExportPath, err)
				}
				if live, err := b.getNFSExport(ctx, rec.Spec.NFSExportPath); err == nil && live != nil && live.ResourceID != "" {
					repairedIDs[proto] = live.ResourceID
				}
			case ProtocolSMB:
				if err := b.backend.EnsureSMBShare(ctx, rec.Spec.SMBShareName, rec.Spec.FSPath, rec.Spec.Identity); err != nil {
					return report, fmt.Errorf("dataset: repair smb share %q: %w", rec.Spec.SMBShareName, err)
				}
				if err := b.stampOwnership(ctx, "smb", rec.Spec.SMBShareName, rec.OwnershipMarker, rec.OwnershipGeneration); err != nil {
					return report, fmt.Errorf("dataset: repair smb share ownership %q: %w", rec.Spec.SMBShareName, err)
				}
				if live, err := b.getSMBShare(ctx, rec.Spec.SMBShareName); err == nil && live != nil && live.ResourceID != "" {
					repairedIDs[proto] = live.ResourceID
				}
			}
			report.Repaired = true
		}
		if len(repairedIDs) > 0 {
			if err := b.casRecord(ctx, rec, func(next *BindingRecord) {
				if next.ResourceIDs == nil {
					next.ResourceIDs = map[string]string{}
				}
				for k, v := range repairedIDs {
					next.ResourceIDs[k] = v
				}
			}); err != nil {
				return report, fmt.Errorf("dataset: persist repaired protocol ids: %w", err)
			}
		}
	}
	return report, nil
}

func (b *Binder) rootIdentityMismatch(rec *BindingRecord, proto, rootID, resourceID, marker, generation string) bool {
	strict := b.strictOwnership()
	if rootID != "" && rec.FileID != "" && rootID != rec.FileID {
		return true
	}
	if strict && rootID != rec.FileID {
		return true
	}
	if saved := rec.ResourceIDs[proto]; saved != "" {
		if resourceID == "" || resourceID != saved {
			return true
		}
	} else if strict && resourceID != "" {
		return true
	}
	if strict || marker != "" {
		if marker == "" || rec.OwnershipMarker == "" || marker != rec.OwnershipMarker {
			return true
		}
	}
	if strict || generation != "" {
		if generation == "" || rec.OwnershipGeneration == "" || generation != rec.OwnershipGeneration {
			return true
		}
	}
	return false
}

// UnbindOptions controls protocol-scoped or full dataset unbind.
type UnbindOptions struct {
	// Protocol, when set to "s3", "nfs", or "smb", detaches only that
	// protocol and leaves shared directory/quota/snapshot policy intact while
	// any other protocol remains bound.
	Protocol string
	// DeleteData allows deletion of the shared directory on full unbind.
	// It never deletes the directory while another protocol remains active,
	// and it never deletes an adopted directory unless separate authorization
	// has been persisted (see AuthorizeAdoptedDataDeletion).
	DeleteData bool
	// AuthorizeDeleteAdopted records explicit authorization to delete a
	// directory that was adopted rather than created by this binding.
	AuthorizeDeleteAdopted bool
}

// AuthorizeAdoptedDataDeletion persists explicit authorization to delete an
// adopted directory. It is intentionally separate from BindDataset so proof
// of ownership and authorization to destroy adopted data are distinct steps.
func (b *Binder) AuthorizeAdoptedDataDeletion(ctx context.Context, datasetID string) error {
	ctx = normalizeCtx(ctx)
	if err := checkCtx(ctx); err != nil {
		return err
	}
	if err := b.checkBackend(); err != nil {
		return err
	}
	if err := validateDatasetID(datasetID); err != nil {
		return err
	}
	unlock := b.lockDataset(datasetID)
	defer unlock()
	rec, err := b.store.Get(ctx, datasetID)
	if err != nil {
		return err
	}
	if !rec.Adopted {
		return nil
	}
	if rec.DeleteAuthorized {
		return nil
	}
	return b.casRecord(ctx, rec, func(next *BindingRecord) {
		next.DeleteAuthorized = true
	})
}

// UnbindDataset detaches a protocol or tears down a dataset binding.
func (b *Binder) UnbindDataset(ctx context.Context, datasetID string, opts UnbindOptions) error {
	ctx = normalizeCtx(ctx)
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
			// An absent binding record is not proof that its resources are
			// gone. Only a backend that can verify no resources carry this
			// dataset's marker may report a clean success.
			if verifier, ok := b.backend.(DatasetResourceVerifier); ok {
				if verifyErr := verifier.VerifyNoDatasetResources(ctx, datasetID); verifyErr == nil {
					return nil
				} else {
					return fmt.Errorf("%w: dataset %s has no durable binding record: %v", ErrBindingNotFound, datasetID, verifyErr)
				}
			}
			return fmt.Errorf("%w: dataset %s has no durable binding record and the backend cannot verify its resources are gone", ErrBindingNotFound, datasetID)
		}
		return err
	}
	if rec.State == StateCreating {
		return fmt.Errorf("%w: dataset %s state is Creating", ErrBindingInProgress, datasetID)
	}
	if rec.State == StateDeleting {
		// Resume only the persisted operation. DeleteDataIntent and progress
		// are never changed by a retry's options (except explicit adoption
		// authorization, which is additive and persisted).
		if opts.AuthorizeDeleteAdopted && rec.Adopted && !rec.DeleteAuthorized {
			if err := b.casRecord(ctx, rec, func(next *BindingRecord) {
				next.DeleteAuthorized = true
			}); err != nil {
				return err
			}
		}
		return b.runUnbind(ctx, rec)
	}

	if proto != "" {
		return b.beginUnbindProtocol(ctx, rec, proto, opts)
	}
	return b.beginUnbindAll(ctx, rec, opts)
}

func (b *Binder) beginUnbindProtocol(ctx context.Context, rec *BindingRecord, proto string, opts UnbindOptions) error {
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
		return b.casRecord(ctx, rec, func(next *BindingRecord) {
			next.ActiveProtocols = active
		})
	}

	lastProtocol := len(active) == 0
	deleteData := lastProtocol && opts.DeleteData
	if deleteData && rec.Adopted && !rec.DeleteAuthorized && !opts.AuthorizeDeleteAdopted {
		return ErrDeleteNotAuthorized
	}
	if err := b.casRecord(ctx, rec, func(next *BindingRecord) {
		next.State = StateDeleting
		next.DeleteProtocols = []string{proto}
		next.DeleteProgress = nil
		next.DeleteSharedSteps = nil
		next.DeleteDataIntent = deleteData
		if opts.AuthorizeDeleteAdopted && rec.Adopted {
			next.DeleteAuthorized = true
		}
	}); err != nil {
		return err
	}
	return b.runUnbind(ctx, rec)
}

func (b *Binder) beginUnbindAll(ctx context.Context, rec *BindingRecord, opts UnbindOptions) error {
	if opts.DeleteData && rec.Adopted && !rec.DeleteAuthorized && !opts.AuthorizeDeleteAdopted {
		return ErrDeleteNotAuthorized
	}
	active := cloneActive(rec.ActiveProtocols)
	protocols := protocolOrder(active)
	if len(protocols) == 0 {
		protocols = append([]string(nil), rec.Spec.Protocols...)
	}
	if err := b.casRecord(ctx, rec, func(next *BindingRecord) {
		next.State = StateDeleting
		next.DeleteProtocols = protocols
		next.DeleteProgress = nil
		next.DeleteSharedSteps = nil
		next.DeleteDataIntent = opts.DeleteData
		if opts.AuthorizeDeleteAdopted && rec.Adopted {
			next.DeleteAuthorized = true
		}
	}); err != nil {
		return err
	}
	return b.runUnbind(ctx, rec)
}

func (b *Binder) runUnbind(ctx context.Context, rec *BindingRecord) error {
	var errs []error

	// Phase 1: detach every persisted target protocol exactly once.
	for _, proto := range rec.DeleteProtocols {
		if hasStep(rec.DeleteProgress, proto) {
			continue
		}
		var err error
		switch proto {
		case ProtocolS3:
			err = b.detachBucketConditional(ctx, rec, rec.Spec.BucketName, false)
		default:
			err = b.deleteProtocolConditional(ctx, rec, proto)
		}
		if err != nil && !IsNotFound(err) {
			errs = append(errs, fmt.Errorf("dataset: detach %s: %w", proto, err))
			// Preserve persisted progress and binding state; do not finish
			// shared cleanup or touch replacement resources.
			return errors.Join(errs...)
		}
		if err := b.casRecord(ctx, rec, func(next *BindingRecord) {
			next.DeleteProgress = appendUnique(next.DeleteProgress, proto)
		}); err != nil {
			return errors.Join(append(errs, err)...)
		}
	}

	// Protocol-scoped unbind that leaves other protocols active returns the
	// record to Active without shared teardown.
	remaining := cloneActive(rec.ActiveProtocols)
	for _, proto := range rec.DeleteProtocols {
		if remaining[proto] <= 1 {
			delete(remaining, proto)
		} else {
			remaining[proto]--
		}
	}
	if len(remaining) > 0 {
		spec := rec.Spec
		for _, proto := range rec.DeleteProtocols {
			spec = removeProtocolSpec(spec, proto)
		}
		if err := b.casRecord(ctx, rec, func(next *BindingRecord) {
			next.State = StateActive
			next.ActiveProtocols = remaining
			next.Spec = spec
			next.DeleteProtocols = nil
			next.DeleteProgress = nil
			next.DeleteSharedSteps = nil
			next.DeleteDataIntent = false
		}); err != nil {
			return err
		}
		return nil
	}

	// Phase 2: persisted shared teardown steps.
	steps := []string{"snapshot_policy", "quota"}
	if rec.DeleteDataIntent {
		steps = append(steps, "directory")
	}
	for _, step := range steps {
		if hasStep(rec.DeleteSharedSteps, step) {
			continue
		}
		if err := b.verifySharedRootSafe(ctx, rec, step); err != nil {
			return err
		}
		switch step {
		case "snapshot_policy":
			if rec.Spec.SnapshotPolicyID != "" && rec.FileID != "" {
				err := b.backend.DetachSnapshotPolicy(ctx, rec.FileID, rec.Spec.SnapshotPolicyID)
				if err != nil && !IsNotFound(err) {
					// Resolve ambiguous detach by read-back.
					live, gerr := b.getSnapshotPolicy(ctx, rec.FileID)
					if gerr != nil || live != nil {
						return fmt.Errorf("dataset: detach snapshot policy: %w", err)
					}
				}
			}
		case "quota":
			if rec.FileID != "" {
				err := b.backend.DeleteQuota(ctx, rec.FileID)
				if err != nil && !IsNotFound(err) {
					live, gerr := b.getQuota(ctx, rec.FileID)
					if gerr != nil || live != nil {
						return fmt.Errorf("dataset: delete quota: %w", err)
					}
				}
			}
		case "directory":
			if rec.Adopted && !rec.DeleteAuthorized {
				return ErrDeleteNotAuthorized
			}
			if rec.FileID != "" {
				if err := b.deleteDirectoryConditional(ctx, rec); err != nil && !IsNotFound(err) {
					return fmt.Errorf("dataset: delete directory: %w", err)
				}
			}
		}
		if err := b.casRecord(ctx, rec, func(next *BindingRecord) {
			next.DeleteSharedSteps = appendUnique(next.DeleteSharedSteps, step)
		}); err != nil {
			return err
		}
	}

	if err := b.deleteRecordCommitted(ctx, rec.DatasetID, rec.Revision); err != nil {
		return err
	}
	return nil
}

func (b *Binder) verifySharedRootSafe(ctx context.Context, rec *BindingRecord, step string) error {
	if rec.FileID == "" && step == "directory" {
		return fmt.Errorf("%w: %w: binding has no root file id", ErrRootMismatch, ErrOwnershipUnverified)
	}
	live, err := b.getDirectory(ctx, rec.Spec.FSPath)
	if err != nil {
		return err
	}
	if live == nil {
		// Directory is already gone; metadata cleanup by recorded file ID is
		// harmless and conditional directory delete will treat absent as ok.
		return nil
	}
	if live.FileID == "" || live.FileID != rec.FileID {
		return fmt.Errorf("%w: %w: directory %q was replaced before %s cleanup", ErrRootMismatch, ErrOwnershipUnverified, rec.Spec.FSPath, step)
	}
	if b.strictOwnership() || live.OwnershipToken != "" {
		if live.OwnershipToken == "" || live.OwnershipToken != rec.OwnershipMarker {
			return fmt.Errorf("%w: %w: directory ownership marker changed before %s cleanup", ErrRootMismatch, ErrOwnershipUnverified, step)
		}
	}
	if b.strictOwnership() || live.OwnershipGeneration != "" {
		if live.OwnershipGeneration == "" || live.OwnershipGeneration != rec.OwnershipGeneration {
			return fmt.Errorf("%w: %w: directory ownership generation changed before %s cleanup", ErrRootMismatch, ErrOwnershipUnverified, step)
		}
	}
	return nil
}

func (b *Binder) deleteProtocolConditional(ctx context.Context, rec *BindingRecord, proto string) error {
	switch proto {
	case ProtocolS3:
		return b.detachBucketConditional(ctx, rec, rec.Spec.BucketName, false)
	case ProtocolNFS:
		if rec.Spec.NFSExportPath == "" {
			return nil
		}
		return b.deleteNFSExportConditional(ctx, rec, rec.Spec.NFSExportPath)
	case ProtocolSMB:
		if rec.Spec.SMBShareName == "" {
			return nil
		}
		return b.deleteSMBShareConditional(ctx, rec, rec.Spec.SMBShareName)
	default:
		return fmt.Errorf("%w: unsupported protocol %q", ErrInvalidSpec, proto)
	}
}

func (b *Binder) deleteNFSExportConditional(ctx context.Context, rec *BindingRecord, exportPath string) error {
	if cd, ok := b.backend.(ConditionalDeleteBackend); ok {
		err := cd.DeleteNFSExportConditional(ctx, exportPath, rec.OwnershipMarker, rec.OwnershipGeneration, rec.ResourceIDs[ProtocolNFS], rec.FileID)
		if err == nil || IsNotFound(err) {
			return nil
		}
		// Confirm absent after ambiguous conditional failure.
		live, gerr := b.getNFSExport(ctx, exportPath)
		if gerr == nil && live == nil {
			return nil
		}
		return err
	}
	live, err := b.getNFSExport(ctx, exportPath)
	if err != nil {
		return err
	}
	if live == nil {
		return nil
	}
	tmp := &BindingRecord{FileID: rec.FileID, Spec: rec.Spec, OwnershipMarker: rec.OwnershipMarker, OwnershipGeneration: rec.OwnershipGeneration, ResourceIDs: rec.ResourceIDs}
	if err := b.verifyProtocolLive(ctx, tmp, ProtocolNFS, live); err != nil {
		return err
	}
	if err := b.backend.DeleteNFSExport(ctx, exportPath); err != nil && !IsNotFound(err) {
		return err
	}
	return nil
}

func (b *Binder) deleteSMBShareConditional(ctx context.Context, rec *BindingRecord, shareName string) error {
	if cd, ok := b.backend.(ConditionalDeleteBackend); ok {
		err := cd.DeleteSMBShareConditional(ctx, shareName, rec.OwnershipMarker, rec.OwnershipGeneration, rec.ResourceIDs[ProtocolSMB], rec.FileID)
		if err == nil || IsNotFound(err) {
			return nil
		}
		live, gerr := b.getSMBShare(ctx, shareName)
		if gerr == nil && live == nil {
			return nil
		}
		return err
	}
	live, err := b.getSMBShare(ctx, shareName)
	if err != nil {
		return err
	}
	if live == nil {
		return nil
	}
	tmp := &BindingRecord{FileID: rec.FileID, Spec: rec.Spec, OwnershipMarker: rec.OwnershipMarker, OwnershipGeneration: rec.OwnershipGeneration, ResourceIDs: rec.ResourceIDs}
	if err := b.verifyProtocolLive(ctx, tmp, ProtocolSMB, live); err != nil {
		return err
	}
	if err := b.backend.DeleteSMBShare(ctx, shareName); err != nil && !IsNotFound(err) {
		return err
	}
	return nil
}

func (b *Binder) detachBucketConditional(ctx context.Context, rec *BindingRecord, bucketName string, rollback bool) error {
	if bucketName == "" {
		return nil
	}
	if cd, ok := b.backend.(ConditionalDeleteBackend); ok {
		var err error
		if rollback {
			err = cd.DeleteBucketConditional(ctx, bucketName, rec.OwnershipMarker, rec.OwnershipGeneration, rec.ResourceIDs[ProtocolS3], rec.FileID)
		} else {
			// Bucket detach is registration-only: never delete shared data.
			err = cd.DetachBucketConditional(ctx, bucketName, rec.OwnershipMarker, rec.OwnershipGeneration, rec.ResourceIDs[ProtocolS3], rec.FileID)
		}
		if err == nil || IsNotFound(err) {
			return nil
		}
		live, gerr := b.getBucket(ctx, bucketName)
		if gerr == nil && live == nil {
			return nil
		}
		return err
	}
	live, err := b.getBucket(ctx, bucketName)
	if err != nil {
		return err
	}
	if live == nil {
		return nil
	}
	tmp := &BindingRecord{FileID: rec.FileID, Spec: rec.Spec, OwnershipMarker: rec.OwnershipMarker, OwnershipGeneration: rec.OwnershipGeneration, ResourceIDs: rec.ResourceIDs}
	if err := b.verifyProtocolLive(ctx, tmp, ProtocolS3, live); err != nil {
		return err
	}
	if err := b.backend.DeleteBucket(ctx, bucketName); err != nil && !IsNotFound(err) {
		return err
	}
	return nil
}

func (b *Binder) deleteDirectoryConditional(ctx context.Context, rec *BindingRecord) error {
	if cd, ok := b.backend.(ConditionalDeleteBackend); ok {
		err := cd.DeleteDirectoryConditional(ctx, rec.FileID, rec.OwnershipMarker, rec.OwnershipGeneration)
		if err == nil || IsNotFound(err) {
			return nil
		}
		live, gerr := b.getDirectory(ctx, rec.Spec.FSPath)
		if gerr == nil && live == nil {
			return nil
		}
		return err
	}
	live, err := b.getDirectory(ctx, rec.Spec.FSPath)
	if err != nil {
		return err
	}
	if live == nil {
		return nil
	}
	if err := b.verifyDirectoryLive(ctx, rec, live); err != nil {
		return err
	}
	if err := b.backend.DeleteDirectory(ctx, rec.FileID); err != nil && !IsNotFound(err) {
		return err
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
