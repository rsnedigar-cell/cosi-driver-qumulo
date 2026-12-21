package csidriver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// Snapshot-name reservation, source-lifecycle fencing, and
// disable-resilient deletion guards (Lane C3, Wave C).
//
// Three cooperating mechanisms keep CSI snapshot creation and volume
// deletion from racing each other across controller replicas:
//
//   - Name reservation: ReserveSnapshotName durably claims a CSI snapshot
//     name with an atomic no-clobber create BEFORE CreateSnapshot calls
//     Qumulo Core, so a concurrent duplicate can never mint a second Core
//     snapshot. FinalizeReservation records the Core snapshot ID on the
//     claim; a later same-source Reserve then returns that exact ID.
//   - Lifecycle fence: AcquireSnapshotFence / BeginVolumeDeletion is a
//     reader-writer fence per source volume directory, persisted in the
//     SnapshotFenceStore and serialized in-process by a mutex. While any
//     (unexpired) snapshot fence is held, BeginVolumeDeletion fails
//     closed; while a deletion fence is set, AcquireSnapshotFence fails
//     closed. The single per-directory record is updated by
//     compare-and-swap, which arbitrates between replicas; the in-process
//     mutex only reduces CAS contention locally.
//   - Disable-resilient guards: CheckVolumeDeletionAllowed reports
//     driver snapshots, active snapshot fences, and unfinalized
//     reservations regardless of the snapshotsEnabled flag, so toggling
//     SnapshotsEnabled off can never bypass snapshot safety.
//
// Intended integration (WU2):
//
//   - CreateSnapshot: AcquireSnapshotFence, then ReserveSnapshotName. If
//     the returned reservation already carries a SnapshotID, the snapshot
//     exists: release the fence and return that ID without calling Core.
//     Otherwise create (or reconcile) the Core snapshot, then
//     FinalizeReservation, then release the fence. On failure before
//     finalization, ReleaseReservation frees the name. The fence MUST be
//     acquired before reserving: BeginVolumeDeletion arbitrates on the
//     fence record with CAS, and checks reservations as a second line of
//     defense.
//   - DeleteVolume: CheckVolumeDeletionAllowed unconditionally (not
//     gated on SnapshotsEnabled), then BeginVolumeDeletion (re-checking
//     afterwards is safe: the check ignores the caller's own deletion
//     fence), deletion, and ReleaseVolumeDeletion on every exit path.
//   - DeleteSnapshot: once Core deletion is confirmed gone,
//     ReleaseReservation frees the name for reuse.
//
// OwnerID tokens must be unique per snapshot-creation attempt (for
// example a fresh random token per RPC). Re-reserving with the same
// OwnerID returns the caller's own in-flight reservation.

const (
	snapshotReservationKeyPrefix = "snapshot-reservation/"
	volumeFenceKeyPrefix         = "volume-fence/"

	// defaultSnapshotFenceLeaseTTL bounds how long an unfinalized
	// reservation or a snapshot fence may block its peers without the
	// owner making progress. Snapshot creation is short-lived; five
	// minutes is generous headroom over normal Core latency.
	defaultSnapshotFenceLeaseTTL = 5 * time.Minute

	snapshotFenceCASAttempts = 16
)

var (
	// ErrSnapshotInProgress reports a same-source snapshot creation that
	// is already in flight under an active lease. It is retryable
	// (Aborted): the caller must not create a second Core snapshot.
	ErrSnapshotInProgress = errors.New("snapshot creation for this name is already in progress")
	// ErrSnapshotNameConflict reports a snapshot name already claimed
	// (in flight or finalized) for a different source volume.
	ErrSnapshotNameConflict = errors.New("snapshot name is already used by a different source volume")
	// ErrSourceVolumeDeleting reports a snapshot attempt against a
	// volume whose deletion fence is already set.
	ErrSourceVolumeDeleting = errors.New("source volume is being deleted")
	// ErrVolumeSnapshotInProgress reports snapshot fences or
	// unfinalized reservations that block volume deletion.
	ErrVolumeSnapshotInProgress = errors.New("volume has a snapshot operation in progress")
	// ErrVolumeHasSnapshots reports driver-managed snapshots on a
	// volume that is about to be deleted.
	ErrVolumeHasSnapshots = errors.New("volume has driver-created snapshots")

	// ErrFenceAlreadyExists is returned by SnapshotFenceStore
	// CreateExclusive when the key already exists.
	ErrFenceAlreadyExists = errors.New("fence store key already exists")
	// ErrFenceNotFound is returned by SnapshotFenceStore UpdateIfMatch
	// when the key does not exist.
	ErrFenceNotFound = errors.New("fence store key not found")
	// ErrFenceCASConflict is returned by SnapshotFenceStore
	// UpdateIfMatch when the stored value differs from the expected one.
	ErrFenceCASConflict = errors.New("fence store compare-and-swap conflict")
	// ErrFenceOwnershipLost reports acting on a reservation or fence
	// now owned by another attempt (for example after lease takeover).
	ErrFenceOwnershipLost = errors.New("snapshot fence ownership lost")
	// ErrFenceInvalidArgument reports an empty or otherwise invalid
	// fence/reservation argument.
	ErrFenceInvalidArgument = errors.New("invalid snapshot fence argument")
)

// SnapshotReservation is the durable claim on one CSI snapshot name. A
// reservation with an empty SnapshotID is in flight (its owner may still
// be creating the Core snapshot) or released (empty OwnerID); a
// reservation with a SnapshotID is finalized and that ID is the one and
// only Core snapshot for the name.
type SnapshotReservation struct {
	SnapshotName      string    `json:"snapshot_name"`
	SourceVolumeDirID string    `json:"source_volume_dir_id"`
	SnapshotSuffix    string    `json:"snapshot_suffix"`
	SnapshotID        string    `json:"snapshot_id,omitempty"`
	OwnerID           string    `json:"owner_id,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	LeaseUntil        time.Time `json:"lease_until"`
}

// released reports the tombstone written by ReleaseReservation: the
// record stays reclaimable by CAS takeover but no longer claims the
// name. The store interface intentionally offers no conditional delete,
// so release is a CAS transition to this marker rather than a delete
// (an unconditional delete could remove a successor's reservation that
// was taken over between the owner's read and delete).
func (r SnapshotReservation) released() bool {
	return r.OwnerID == "" && r.SnapshotID == ""
}

func (r SnapshotReservation) leaseExpired(now time.Time) bool {
	return !r.LeaseUntil.After(now)
}

// SnapshotFenceStore is the narrow persistence contract the fence
// manager needs. Implementations must make CreateExclusive and
// UpdateIfMatch atomic: they are the reservation and cross-replica
// arbitration primitives. Values are opaque to the store.
//
// ListVolumeSnapshots returns the driver-managed snapshots that exist
// on a source directory (for example by listing Core snapshots and
// filtering to the driver prefix). An error never means "no snapshots":
// callers fail closed.
type SnapshotFenceStore interface {
	// CreateExclusive stores value only if key does not exist, failing
	// with ErrFenceAlreadyExists otherwise.
	CreateExclusive(ctx context.Context, key string, value []byte) error
	// Read returns the value for key, or found=false when absent.
	Read(ctx context.Context, key string) (value []byte, found bool, err error)
	// UpdateIfMatch replaces the value only if it still byte-equals
	// expected, failing with ErrFenceNotFound or ErrFenceCASConflict.
	UpdateIfMatch(ctx context.Context, key string, expected, replacement []byte) error
	// Delete removes key; deleting an absent key is not an error.
	Delete(ctx context.Context, key string) error
	// ListPrefix returns a snapshot copy of every key with prefix.
	ListPrefix(ctx context.Context, prefix string) (map[string][]byte, error)
	// ListVolumeSnapshots returns driver-managed snapshots on dirID.
	ListVolumeSnapshots(ctx context.Context, dirID string) ([]qumulo.Snapshot, error)
}

// MemoryFenceStore is a thread-safe in-memory SnapshotFenceStore for
// tests and single-process use. It derives finalized-reservation
// snapshots from its reservation records and additionally tracks
// snapshots seeded with AddVolumeSnapshot (simulating snapshots that
// already exist in Core).
type MemoryFenceStore struct {
	mu        sync.RWMutex
	kv        map[string][]byte
	snapshots map[string]qumulo.Snapshot // dirID + "\x00" + snapshot ID
}

// NewMemoryFenceStore returns an empty MemoryFenceStore.
func NewMemoryFenceStore() *MemoryFenceStore {
	return &MemoryFenceStore{
		kv:        map[string][]byte{},
		snapshots: map[string]qumulo.Snapshot{},
	}
}

func cloneFenceBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func (s *MemoryFenceStore) CreateExclusive(ctx context.Context, key string, value []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kv == nil {
		s.kv = map[string][]byte{}
	}
	if _, ok := s.kv[key]; ok {
		return fmt.Errorf("%w: %q", ErrFenceAlreadyExists, key)
	}
	s.kv[key] = cloneFenceBytes(value)
	return nil
}

func (s *MemoryFenceStore) Read(ctx context.Context, key string) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.kv[key]
	if !ok {
		return nil, false, nil
	}
	return cloneFenceBytes(v), true, nil
}

func (s *MemoryFenceStore) UpdateIfMatch(ctx context.Context, key string, expected, replacement []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.kv[key]
	if !ok {
		return fmt.Errorf("%w: %q", ErrFenceNotFound, key)
	}
	if !bytes.Equal(current, expected) {
		return fmt.Errorf("%w: %q", ErrFenceCASConflict, key)
	}
	s.kv[key] = cloneFenceBytes(replacement)
	return nil
}

func (s *MemoryFenceStore) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.kv, key)
	return nil
}

func (s *MemoryFenceStore) ListPrefix(ctx context.Context, prefix string) (map[string][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string][]byte)
	for k, v := range s.kv {
		if strings.HasPrefix(k, prefix) {
			out[k] = cloneFenceBytes(v)
		}
	}
	return out, nil
}

// ListVolumeSnapshots returns the driver-managed snapshots known for
// dirID: seeded snapshots whose driver suffix matches, plus finalized
// reservations, deduplicated by snapshot ID and sorted by ID.
func (s *MemoryFenceStore) ListVolumeSnapshots(ctx context.Context, dirID string) ([]qumulo.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	byID := map[string]qumulo.Snapshot{}
	for _, snap := range s.snapshots {
		if snap.SourceFileID != dirID {
			continue
		}
		if !strings.HasPrefix(snap.NameSuffix(), qumuloSnapshotPrefix) {
			continue
		}
		byID[snap.IDString()] = snap
	}
	for key, raw := range s.kv {
		if !strings.HasPrefix(key, snapshotReservationKeyPrefix) {
			continue
		}
		var res SnapshotReservation
		if err := json.Unmarshal(raw, &res); err != nil {
			continue
		}
		if res.SnapshotID == "" || res.SourceVolumeDirID != dirID {
			continue
		}
		if _, dup := byID[res.SnapshotID]; dup {
			continue
		}
		id, err := strconv.ParseInt(res.SnapshotID, 10, 64)
		if err != nil {
			continue
		}
		byID[res.SnapshotID] = qumulo.Snapshot{
			ID:           id,
			Name:         res.SnapshotID + "-" + res.SnapshotSuffix,
			SourceFileID: dirID,
		}
	}
	out := make([]qumulo.Snapshot, 0, len(byID))
	for _, snap := range byID {
		out = append(out, snap)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// AddVolumeSnapshot records an existing driver snapshot on a directory,
// as if Core already held it. Tests use it to seed ListVolumeSnapshots;
// snapshots without the driver suffix are stored but filtered out of
// ListVolumeSnapshots as not driver-managed.
func (s *MemoryFenceStore) AddVolumeSnapshot(snap qumulo.Snapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snapshots == nil {
		s.snapshots = map[string]qumulo.Snapshot{}
	}
	s.snapshots[snap.SourceFileID+"\x00"+snap.IDString()] = snap
}

// RemoveVolumeSnapshot drops a snapshot previously added with
// AddVolumeSnapshot, reporting whether one was present.
func (s *MemoryFenceStore) RemoveVolumeSnapshot(dirID, snapshotID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := dirID + "\x00" + snapshotID
	if _, ok := s.snapshots[key]; !ok {
		return false
	}
	delete(s.snapshots, key)
	return true
}

// volumeFenceHolder is one shared snapshot-creation hold on a volume.
type volumeFenceHolder struct {
	OwnerID    string    `json:"owner_id"`
	CreatedAt  time.Time `json:"created_at"`
	LeaseUntil time.Time `json:"lease_until"`
}

// volumeFenceRecord is the persisted lifecycle fence for one source
// volume directory. State is derived from the deleting lease and the
// holders on every read, so an expired lease never fences forever.
type volumeFenceRecord struct {
	DirID              string                       `json:"dir_id"`
	State              SnapshotFenceState           `json:"state"`
	Holders            map[string]volumeFenceHolder `json:"holders,omitempty"`
	DeletingOwnerID    string                       `json:"deleting_owner_id,omitempty"`
	DeletingLeaseUntil time.Time                    `json:"deleting_lease_until,omitempty"`
	UpdatedAt          time.Time                    `json:"updated_at"`
}

// prune drops expired holders and an expired deletion claim. It reports
// whether anything changed.
func (r *volumeFenceRecord) prune(now time.Time) bool {
	changed := false
	for owner, h := range r.Holders {
		if !h.LeaseUntil.After(now) {
			delete(r.Holders, owner)
			changed = true
		}
	}
	if r.DeletingOwnerID != "" && !r.DeletingLeaseUntil.After(now) {
		r.DeletingOwnerID = ""
		r.DeletingLeaseUntil = time.Time{}
		changed = true
	}
	return changed
}

// effectiveState derives the fence state at now without mutating r.
func (r *volumeFenceRecord) effectiveState(now time.Time) SnapshotFenceState {
	if r.DeletingOwnerID != "" && r.DeletingLeaseUntil.After(now) {
		return FenceStateDeleting
	}
	for _, h := range r.Holders {
		if h.LeaseUntil.After(now) {
			return FenceStateSnapshotting
		}
	}
	return FenceStateActive
}

func (r *volumeFenceRecord) refreshState(now time.Time) {
	r.State = r.effectiveState(now)
	r.UpdatedAt = now
}

func (r *volumeFenceRecord) activeHolders(now time.Time) int {
	n := 0
	for _, h := range r.Holders {
		if h.LeaseUntil.After(now) {
			n++
		}
	}
	return n
}

// SnapshotFenceManagerOptions tunes a SnapshotFenceManager. The zero
// value uses the defaults (5m lease, wall clock).
type SnapshotFenceManagerOptions struct {
	// LeaseTTL is the reservation and fence lease duration.
	LeaseTTL time.Duration
	// Now supplies the current time; tests inject a fake clock.
	Now func() time.Time
}

// SnapshotFenceManager implements name reservation, lifecycle fencing,
// and deletion guards on top of a SnapshotFenceStore. It is safe for
// concurrent use.
type SnapshotFenceManager struct {
	store    SnapshotFenceStore
	mu       sync.Mutex // serializes in-process fence updates; the store CAS arbitrates across replicas
	leaseTTL time.Duration
	now      func() time.Time
}

// NewSnapshotFenceManager returns a manager with default lease timing.
func NewSnapshotFenceManager(store SnapshotFenceStore) *SnapshotFenceManager {
	return NewSnapshotFenceManagerWithOptions(store, SnapshotFenceManagerOptions{})
}

// NewSnapshotFenceManagerWithOptions returns a manager using opts.
func NewSnapshotFenceManagerWithOptions(store SnapshotFenceStore, opts SnapshotFenceManagerOptions) *SnapshotFenceManager {
	m := &SnapshotFenceManager{store: store, leaseTTL: opts.LeaseTTL, now: opts.Now}
	if m.leaseTTL <= 0 {
		m.leaseTTL = defaultSnapshotFenceLeaseTTL
	}
	if m.now == nil {
		m.now = time.Now
	}
	return m
}

func (m *SnapshotFenceManager) ttl() time.Duration {
	if m.leaseTTL > 0 {
		return m.leaseTTL
	}
	return defaultSnapshotFenceLeaseTTL
}

func (m *SnapshotFenceManager) nowTime() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func (m *SnapshotFenceManager) checkStore() error {
	if m.store == nil {
		return fmt.Errorf("%w: snapshot fence store is nil", ErrFenceInvalidArgument)
	}
	return nil
}

func snapshotReservationKey(snapshotName string) string {
	return snapshotReservationKeyPrefix + snapshotName
}

func volumeFenceKey(dirID string) string {
	return volumeFenceKeyPrefix + dirID
}

func encodeReservation(r SnapshotReservation) ([]byte, error) {
	return json.Marshal(r)
}

func decodeReservation(raw []byte) (SnapshotReservation, error) {
	var r SnapshotReservation
	if err := json.Unmarshal(raw, &r); err != nil {
		return SnapshotReservation{}, fmt.Errorf("corrupt snapshot reservation: %w", err)
	}
	return r, nil
}

func encodeFenceRecord(r volumeFenceRecord) ([]byte, error) {
	return json.Marshal(r)
}

func decodeFenceRecord(raw []byte) (volumeFenceRecord, error) {
	var r volumeFenceRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return volumeFenceRecord{}, fmt.Errorf("corrupt volume fence record: %w", err)
	}
	if r.Holders == nil {
		r.Holders = map[string]volumeFenceHolder{}
	}
	return r, nil
}

func (m *SnapshotFenceManager) readReservation(ctx context.Context, snapshotName string) (SnapshotReservation, []byte, bool, error) {
	raw, found, err := m.store.Read(ctx, snapshotReservationKey(snapshotName))
	if err != nil || !found {
		return SnapshotReservation{}, raw, found, err
	}
	res, err := decodeReservation(raw)
	if err != nil {
		return SnapshotReservation{}, raw, true, err
	}
	return res, raw, true, nil
}

func (m *SnapshotFenceManager) readFence(ctx context.Context, dirID string) (volumeFenceRecord, []byte, bool, error) {
	raw, found, err := m.store.Read(ctx, volumeFenceKey(dirID))
	if err != nil || !found {
		return volumeFenceRecord{DirID: dirID, Holders: map[string]volumeFenceHolder{}}, raw, found, err
	}
	rec, err := decodeFenceRecord(raw)
	if err != nil {
		return volumeFenceRecord{DirID: dirID, Holders: map[string]volumeFenceHolder{}}, raw, true, err
	}
	if rec.DirID == "" {
		rec.DirID = dirID
	}
	return rec, raw, true, nil
}

// writeFence CAS-writes rec: CreateExclusive when the key was absent at
// read time, UpdateIfMatch otherwise. The returned error wraps
// ErrFenceAlreadyExists / ErrFenceCASConflict on a lost race so callers
// can retry their read-modify-write loop.
func (m *SnapshotFenceManager) writeFence(ctx context.Context, dirID string, raw []byte, found bool, rec volumeFenceRecord) error {
	encoded, err := encodeFenceRecord(rec)
	if err != nil {
		return err
	}
	if !found {
		return m.store.CreateExclusive(ctx, volumeFenceKey(dirID), encoded)
	}
	return m.store.UpdateIfMatch(ctx, volumeFenceKey(dirID), raw, encoded)
}

func fenceLostRace(err error) bool {
	return errors.Is(err, ErrFenceAlreadyExists) || errors.Is(err, ErrFenceCASConflict)
}

// ReserveSnapshotName durably claims snapshotName for sourceDirID before
// any Core snapshot is created. Exactly one caller wins the claim.
//
// Return values by case:
//
//   - Won the claim: the fresh reservation (empty SnapshotID, caller's
//     OwnerID and lease). The caller may now create the Core snapshot
//     and must FinalizeReservation with its ID, or ReleaseReservation
//     on failure.
//   - Same source, already finalized: the stored reservation with its
//     SnapshotID set. The caller must return that exact ID and must NOT
//     create another Core snapshot.
//   - Same source, own OwnerID still in flight: the caller's existing
//     reservation (idempotent retry of the same attempt).
//   - Same source, in flight under another owner's active lease:
//     ErrSnapshotInProgress. Retry later; never create a duplicate.
//   - Different source: ErrSnapshotNameConflict, unless the existing
//     claim is an expired unfinalized (or released) one, which is
//     reclaimed by CAS takeover under the caller's source.
//   - Same source, expired unfinalized: CAS takeover; the previous
//     owner loses the ability to finalize (ErrFenceOwnershipLost).
func (m *SnapshotFenceManager) ReserveSnapshotName(ctx context.Context, snapshotName, sourceDirID, ownerID string) (SnapshotReservation, error) {
	if strings.TrimSpace(snapshotName) == "" || strings.TrimSpace(sourceDirID) == "" || strings.TrimSpace(ownerID) == "" {
		return SnapshotReservation{}, fmt.Errorf("%w: snapshot name, source volume directory ID, and owner ID are required", ErrFenceInvalidArgument)
	}
	if err := m.checkStore(); err != nil {
		return SnapshotReservation{}, err
	}
	key := snapshotReservationKey(snapshotName)
	for attempt := 0; attempt < snapshotFenceCASAttempts; attempt++ {
		now := m.nowTime()
		desired := SnapshotReservation{
			SnapshotName:      snapshotName,
			SourceVolumeDirID: sourceDirID,
			SnapshotSuffix:    snapshotNameSuffix(snapshotName),
			OwnerID:           ownerID,
			CreatedAt:         now,
			LeaseUntil:        now.Add(m.ttl()),
		}
		desiredRaw, err := encodeReservation(desired)
		if err != nil {
			return SnapshotReservation{}, err
		}
		err = m.store.CreateExclusive(ctx, key, desiredRaw)
		switch {
		case err == nil:
			return desired, nil
		case !errors.Is(err, ErrFenceAlreadyExists):
			return SnapshotReservation{}, err
		}
		// The name is claimed; decide from the stored record.
		existing, raw, found, err := m.readReservation(ctx, snapshotName)
		if err != nil {
			return SnapshotReservation{}, err
		}
		if !found {
			continue // released between create and read; retry
		}
		now = m.nowTime()
		switch {
		case existing.released():
			// Tombstone: reclaimable by anyone via CAS.
			desired.CreatedAt = now
			desired.LeaseUntil = now.Add(m.ttl())
			replacement, encErr := encodeReservation(desired)
			if encErr != nil {
				return SnapshotReservation{}, encErr
			}
			if casErr := m.store.UpdateIfMatch(ctx, key, raw, replacement); casErr == nil {
				return desired, nil
			} else if fenceLostRace(casErr) {
				continue
			} else {
				return SnapshotReservation{}, casErr
			}
		case existing.SourceVolumeDirID != sourceDirID:
			if existing.SnapshotID == "" && existing.leaseExpired(now) {
				desired.CreatedAt = now
				desired.LeaseUntil = now.Add(m.ttl())
				replacement, encErr := encodeReservation(desired)
				if encErr != nil {
					return SnapshotReservation{}, encErr
				}
				if casErr := m.store.UpdateIfMatch(ctx, key, raw, replacement); casErr == nil {
					return desired, nil
				} else if fenceLostRace(casErr) {
					continue
				} else {
					return SnapshotReservation{}, casErr
				}
			}
			return SnapshotReservation{}, fmt.Errorf("%w: snapshot %q is claimed for directory %q", ErrSnapshotNameConflict, snapshotName, existing.SourceVolumeDirID)
		case existing.SnapshotID != "":
			// Finalized for this source: hand back the one true ID.
			return existing, nil
		case existing.OwnerID == ownerID:
			return existing, nil
		case existing.leaseExpired(now):
			desired.CreatedAt = now
			desired.LeaseUntil = now.Add(m.ttl())
			replacement, encErr := encodeReservation(desired)
			if encErr != nil {
				return SnapshotReservation{}, encErr
			}
			if casErr := m.store.UpdateIfMatch(ctx, key, raw, replacement); casErr == nil {
				return desired, nil
			} else if fenceLostRace(casErr) {
				continue
			} else {
				return SnapshotReservation{}, casErr
			}
		default:
			return SnapshotReservation{}, fmt.Errorf("%w: snapshot %q for directory %q is being created by another attempt", ErrSnapshotInProgress, snapshotName, sourceDirID)
		}
	}
	return SnapshotReservation{}, fmt.Errorf("%w: snapshot %q reservation is contended; retry", ErrSnapshotInProgress, snapshotName)
}

// FinalizeReservation records the Core snapshot ID on the caller's
// reservation via CAS. It is idempotent for the same snapshot ID. A
// caller whose lease was taken over fails with ErrFenceOwnershipLost
// and must compensate (delete) any Core snapshot it created. A lease
// that merely expired, without takeover, does not block finalization:
// the CAS re-read is the fencing check.
func (m *SnapshotFenceManager) FinalizeReservation(ctx context.Context, snapshotName, ownerID, snapshotID string) error {
	if strings.TrimSpace(snapshotName) == "" || strings.TrimSpace(ownerID) == "" || strings.TrimSpace(snapshotID) == "" {
		return fmt.Errorf("%w: snapshot name, owner ID, and snapshot ID are required", ErrFenceInvalidArgument)
	}
	if err := m.checkStore(); err != nil {
		return err
	}
	key := snapshotReservationKey(snapshotName)
	for attempt := 0; attempt < snapshotFenceCASAttempts; attempt++ {
		existing, raw, found, err := m.readReservation(ctx, snapshotName)
		if err != nil {
			return err
		}
		if !found || existing.released() {
			return fmt.Errorf("%w: snapshot reservation %q does not exist", ErrFenceNotFound, snapshotName)
		}
		if existing.SnapshotID != "" {
			if existing.SnapshotID == snapshotID {
				return nil
			}
			return fmt.Errorf("%w: snapshot %q already finalized with snapshot ID %q", ErrSnapshotNameConflict, snapshotName, existing.SnapshotID)
		}
		if existing.OwnerID != ownerID {
			return fmt.Errorf("%w: snapshot %q is owned by another attempt", ErrFenceOwnershipLost, snapshotName)
		}
		updated := existing
		updated.SnapshotID = snapshotID
		replacement, err := encodeReservation(updated)
		if err != nil {
			return err
		}
		if casErr := m.store.UpdateIfMatch(ctx, key, raw, replacement); casErr == nil {
			return nil
		} else if fenceLostRace(casErr) {
			continue
		} else {
			return casErr
		}
	}
	return fmt.Errorf("%w: snapshot %q finalization is contended; retry", ErrFenceCASConflict, snapshotName)
}

// ReleaseReservation frees a snapshot name by CAS-transitioning the
// reservation to the released tombstone (owner and snapshot ID cleared,
// lease zeroed). It is idempotent: releasing an absent or already
// released reservation succeeds. Releasing another owner's live
// reservation fails with ErrFenceOwnershipLost. Release a finalized
// reservation only after the Core snapshot has been deleted.
func (m *SnapshotFenceManager) ReleaseReservation(ctx context.Context, snapshotName, ownerID string) error {
	if strings.TrimSpace(snapshotName) == "" || strings.TrimSpace(ownerID) == "" {
		return fmt.Errorf("%w: snapshot name and owner ID are required", ErrFenceInvalidArgument)
	}
	if err := m.checkStore(); err != nil {
		return err
	}
	key := snapshotReservationKey(snapshotName)
	for attempt := 0; attempt < snapshotFenceCASAttempts; attempt++ {
		existing, raw, found, err := m.readReservation(ctx, snapshotName)
		if err != nil {
			return err
		}
		if !found || existing.released() {
			return nil
		}
		if existing.OwnerID != ownerID {
			return fmt.Errorf("%w: snapshot %q is owned by another attempt", ErrFenceOwnershipLost, snapshotName)
		}
		tombstone := SnapshotReservation{
			SnapshotName:      existing.SnapshotName,
			SourceVolumeDirID: existing.SourceVolumeDirID,
			SnapshotSuffix:    existing.SnapshotSuffix,
			CreatedAt:         existing.CreatedAt,
		}
		replacement, err := encodeReservation(tombstone)
		if err != nil {
			return err
		}
		if casErr := m.store.UpdateIfMatch(ctx, key, raw, replacement); casErr == nil {
			return nil
		} else if fenceLostRace(casErr) {
			continue
		} else {
			return casErr
		}
	}
	return fmt.Errorf("%w: snapshot %q release is contended; retry", ErrFenceCASConflict, snapshotName)
}

// GetReservation returns the live (non-released) reservation for a
// snapshot name, if any.
func (m *SnapshotFenceManager) GetReservation(ctx context.Context, snapshotName string) (SnapshotReservation, bool, error) {
	if strings.TrimSpace(snapshotName) == "" {
		return SnapshotReservation{}, false, fmt.Errorf("%w: snapshot name is required", ErrFenceInvalidArgument)
	}
	if err := m.checkStore(); err != nil {
		return SnapshotReservation{}, false, err
	}
	res, _, found, err := m.readReservation(ctx, snapshotName)
	if err != nil || !found || res.released() {
		return SnapshotReservation{}, false, err
	}
	return res, true, nil
}

// hasInFlightReservation reports whether any unfinalized, unreleased
// reservation targets dirID. Expired unfinalized reservations still
// count: their owner may be paused mid-create, so deletion fails
// closed until the reservation is finalized, released, or reclaimed
// by a takeover through ReserveSnapshotName.
func (m *SnapshotFenceManager) hasInFlightReservation(ctx context.Context, dirID string) (bool, error) {
	records, err := m.store.ListPrefix(ctx, snapshotReservationKeyPrefix)
	if err != nil {
		return false, err
	}
	for _, raw := range records {
		res, err := decodeReservation(raw)
		if err != nil {
			return false, err
		}
		if res.released() || res.SourceVolumeDirID != dirID {
			continue
		}
		if res.SnapshotID == "" {
			return true, nil
		}
	}
	return false, nil
}

// AcquireSnapshotFence takes a shared snapshotting hold on dirID for
// ownerID. It fails closed with ErrSourceVolumeDeleting when a
// deletion fence is set (an expired deletion claim is reclaimed
// transparently). Holds expire after the manager lease TTL; the owner
// must finish (and release) well within it.
func (m *SnapshotFenceManager) AcquireSnapshotFence(ctx context.Context, dirID, ownerID string) error {
	if strings.TrimSpace(dirID) == "" || strings.TrimSpace(ownerID) == "" {
		return fmt.Errorf("%w: source volume directory ID and owner ID are required", ErrFenceInvalidArgument)
	}
	if err := m.checkStore(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for attempt := 0; attempt < snapshotFenceCASAttempts; attempt++ {
		now := m.nowTime()
		rec, raw, found, err := m.readFence(ctx, dirID)
		if err != nil {
			return err
		}
		rec.prune(now)
		if rec.effectiveState(now) == FenceStateDeleting {
			return fmt.Errorf("%w: volume directory %q deletion already in progress", ErrSourceVolumeDeleting, dirID)
		}
		rec.Holders[ownerID] = volumeFenceHolder{
			OwnerID:    ownerID,
			CreatedAt:  now,
			LeaseUntil: now.Add(m.ttl()),
		}
		rec.refreshState(now)
		if err := m.writeFence(ctx, dirID, raw, found, rec); err == nil {
			return nil
		} else if fenceLostRace(err) {
			continue
		} else {
			return err
		}
	}
	return fmt.Errorf("%w: snapshot fence for directory %q is contended; retry", ErrFenceCASConflict, dirID)
}

// ReleaseSnapshotFence drops ownerID's hold on dirID. It is idempotent:
// releasing a hold that is absent (or a fence that does not exist)
// succeeds, which makes it safe in deferred cleanup.
func (m *SnapshotFenceManager) ReleaseSnapshotFence(ctx context.Context, dirID, ownerID string) error {
	if strings.TrimSpace(dirID) == "" || strings.TrimSpace(ownerID) == "" {
		return fmt.Errorf("%w: source volume directory ID and owner ID are required", ErrFenceInvalidArgument)
	}
	if err := m.checkStore(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for attempt := 0; attempt < snapshotFenceCASAttempts; attempt++ {
		now := m.nowTime()
		rec, raw, found, err := m.readFence(ctx, dirID)
		if err != nil {
			return err
		}
		if !found {
			return nil
		}
		if _, held := rec.Holders[ownerID]; !held {
			return nil
		}
		delete(rec.Holders, ownerID)
		rec.prune(now)
		rec.refreshState(now)
		if err := m.writeFence(ctx, dirID, raw, found, rec); err == nil {
			return nil
		} else if fenceLostRace(err) {
			continue
		} else {
			return err
		}
	}
	return fmt.Errorf("%w: snapshot fence release for directory %q is contended; retry", ErrFenceCASConflict, dirID)
}

// BeginVolumeDeletion atomically sets the deleting fence on dirID. It
// succeeds only when no unexpired snapshot holds and no unfinalized
// reservations exist for the directory; otherwise it fails closed with
// ErrVolumeSnapshotInProgress. It is idempotent for the same owner and
// reclaims an expired deletion claim from another owner.
func (m *SnapshotFenceManager) BeginVolumeDeletion(ctx context.Context, dirID, ownerID string) error {
	if strings.TrimSpace(dirID) == "" || strings.TrimSpace(ownerID) == "" {
		return fmt.Errorf("%w: source volume directory ID and owner ID are required", ErrFenceInvalidArgument)
	}
	if err := m.checkStore(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for attempt := 0; attempt < snapshotFenceCASAttempts; attempt++ {
		now := m.nowTime()
		rec, raw, found, err := m.readFence(ctx, dirID)
		if err != nil {
			return err
		}
		rec.prune(now)
		if rec.effectiveState(now) == FenceStateDeleting {
			if rec.DeletingOwnerID == ownerID {
				return nil
			}
			return fmt.Errorf("%w: volume directory %q is already being deleted", ErrVolumeSnapshotInProgress, dirID)
		}
		if rec.activeHolders(now) > 0 {
			return fmt.Errorf("%w: volume directory %q has %d active snapshot fence(s)", ErrVolumeSnapshotInProgress, dirID, rec.activeHolders(now))
		}
		inFlight, err := m.hasInFlightReservation(ctx, dirID)
		if err != nil {
			return fmt.Errorf("cannot prove volume directory %q has no in-flight snapshot reservations: %w", dirID, err)
		}
		if inFlight {
			return fmt.Errorf("%w: volume directory %q has an unfinalized snapshot reservation", ErrVolumeSnapshotInProgress, dirID)
		}
		rec.DeletingOwnerID = ownerID
		rec.DeletingLeaseUntil = now.Add(m.ttl())
		rec.refreshState(now)
		if err := m.writeFence(ctx, dirID, raw, found, rec); err == nil {
			return nil
		} else if fenceLostRace(err) {
			continue
		} else {
			return err
		}
	}
	return fmt.Errorf("%w: deletion fence for directory %q is contended; retry", ErrFenceCASConflict, dirID)
}

// ReleaseVolumeDeletion clears the deleting fence on dirID. It is
// idempotent when no deletion fence is set; releasing another owner's
// active deletion fence fails with ErrFenceOwnershipLost.
func (m *SnapshotFenceManager) ReleaseVolumeDeletion(ctx context.Context, dirID, ownerID string) error {
	if strings.TrimSpace(dirID) == "" || strings.TrimSpace(ownerID) == "" {
		return fmt.Errorf("%w: source volume directory ID and owner ID are required", ErrFenceInvalidArgument)
	}
	if err := m.checkStore(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for attempt := 0; attempt < snapshotFenceCASAttempts; attempt++ {
		now := m.nowTime()
		rec, raw, found, err := m.readFence(ctx, dirID)
		if err != nil {
			return err
		}
		if !found || rec.DeletingOwnerID == "" {
			return nil
		}
		if rec.DeletingOwnerID != ownerID {
			return fmt.Errorf("%w: volume directory %q deletion is owned by another attempt", ErrFenceOwnershipLost, dirID)
		}
		rec.DeletingOwnerID = ""
		rec.DeletingLeaseUntil = time.Time{}
		rec.prune(now)
		rec.refreshState(now)
		if err := m.writeFence(ctx, dirID, raw, found, rec); err == nil {
			return nil
		} else if fenceLostRace(err) {
			continue
		} else {
			return err
		}
	}
	return fmt.Errorf("%w: deletion fence release for directory %q is contended; retry", ErrFenceCASConflict, dirID)
}

// CheckVolumeDeletionAllowed proves a volume directory has no
// driver-managed snapshots, no active snapshot fences, and no
// unfinalized snapshot reservations. It fails closed (a store error is
// reported, never treated as proof of absence).
//
// snapshotsEnabled is deliberately NOT branched on: every check runs
// whether or not snapshots are currently enabled, so toggling
// SnapshotsEnabled off can never bypass snapshot safety. The parameter
// exists so callers that previously gated the guard on the flag can
// call this unconditionally. The caller's own deletion fence (set by
// BeginVolumeDeletion) does not block the check, so DeleteVolume may
// re-check under its deletion claim, mirroring the existing double
// refuseIfSnapshotsExist pattern.
func (m *SnapshotFenceManager) CheckVolumeDeletionAllowed(ctx context.Context, dirID string, snapshotsEnabled bool) error {
	_ = snapshotsEnabled // guards run unconditionally; see the doc comment
	if strings.TrimSpace(dirID) == "" {
		return fmt.Errorf("%w: source volume directory ID is required", ErrFenceInvalidArgument)
	}
	if err := m.checkStore(); err != nil {
		return err
	}
	// (a) Driver-managed snapshots already in Core (or finalized
	// reservations known to the store).
	snaps, err := m.store.ListVolumeSnapshots(ctx, dirID)
	if err != nil {
		return fmt.Errorf("cannot prove volume directory %q has no driver snapshots: %w", dirID, err)
	}
	if len(snaps) > 0 {
		return fmt.Errorf("%w: volume directory %q has %d driver-created snapshot(s)", ErrVolumeHasSnapshots, dirID, len(snaps))
	}
	// (b) Active snapshot-creation fences on this directory.
	now := m.nowTime()
	rec, _, found, err := m.readFence(ctx, dirID)
	if err != nil {
		return fmt.Errorf("cannot prove volume directory %q has no active snapshot fence: %w", dirID, err)
	}
	if found && rec.activeHolders(now) > 0 {
		return fmt.Errorf("%w: volume directory %q has %d active snapshot fence(s)", ErrVolumeSnapshotInProgress, dirID, rec.activeHolders(now))
	}
	// (c) Unfinished snapshot reservations targeting this directory,
	// plus (defense in depth) finalized reservations the store's
	// ListVolumeSnapshots did not surface.
	records, err := m.store.ListPrefix(ctx, snapshotReservationKeyPrefix)
	if err != nil {
		return fmt.Errorf("cannot prove volume directory %q has no snapshot reservations: %w", dirID, err)
	}
	for _, raw := range records {
		res, err := decodeReservation(raw)
		if err != nil {
			return fmt.Errorf("cannot prove volume directory %q has no snapshot reservations: %w", dirID, err)
		}
		if res.released() || res.SourceVolumeDirID != dirID {
			continue
		}
		if res.SnapshotID != "" {
			return fmt.Errorf("%w: volume directory %q has finalized snapshot reservation %q (snapshot %s)", ErrVolumeHasSnapshots, dirID, res.SnapshotName, res.SnapshotID)
		}
		return fmt.Errorf("%w: volume directory %q has unfinalized snapshot reservation %q", ErrVolumeSnapshotInProgress, dirID, res.SnapshotName)
	}
	return nil
}

// FenceErrorToGRPC maps fence sentinels to CSI gRPC status codes for
// callers that do not extend their central error mapping:
//
//	ErrSnapshotInProgress, ErrVolumeSnapshotInProgress -> Aborted (retry)
//	ErrSnapshotNameConflict, ErrFenceAlreadyExists    -> AlreadyExists
//	ErrFenceNotFound                                  -> NotFound
//	ErrSourceVolumeDeleting, ErrVolumeHasSnapshots    -> FailedPrecondition
//	ErrFenceOwnershipLost, ErrFenceCASConflict        -> Aborted (retry)
//	ErrFenceInvalidArgument                           -> InvalidArgument
//
// Unknown errors keep an existing gRPC status or become Internal.
func FenceErrorToGRPC(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, ErrSnapshotInProgress), errors.Is(err, ErrVolumeSnapshotInProgress),
		errors.Is(err, ErrFenceOwnershipLost), errors.Is(err, ErrFenceCASConflict):
		return status.Error(codes.Aborted, err.Error())
	case errors.Is(err, ErrSnapshotNameConflict), errors.Is(err, ErrFenceAlreadyExists):
		return status.Error(codes.AlreadyExists, err.Error())
	case errors.Is(err, ErrFenceNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, ErrSourceVolumeDeleting), errors.Is(err, ErrVolumeHasSnapshots):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, ErrFenceInvalidArgument):
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	return status.Error(codes.Internal, err.Error())
}
