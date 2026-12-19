package driver

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"sync"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
)

// ownershipMarkerPrefix versions the durable ownership record the driver
// stores in the top-level "Id" element of every bucket policy it creates.
//
// The marker is the only durable proof that this driver created a bucket.
// A bucket name plus root path is NOT proof: Core's create_fs_path reuses an
// existing directory, and an operator can register a bucket at exactly the
// name and path the driver would derive. The marker also records the
// normalized create parameters (so a conflicting retry is rejected), the
// immutable root file ID (so a marker copied onto another bucket is
// rejected), and the deletion intent (so an IDs-only or context-less delete
// after a restart still knows whether data may be removed).
const ownershipMarkerPrefix = "qumulo-cosi-v1"

// deleteIntent is the data-retention decision recorded at create time.
type deleteIntent string

const (
	intentRetain      deleteIntent = "retain"
	intentDeleteEmpty deleteIntent = "delete-empty"
	intentPurge       deleteIntent = "purge"
)

func (i deleteIntent) rank() int {
	switch i {
	case intentPurge:
		return 2
	case intentDeleteEmpty:
		return 1
	default:
		return 0
	}
}

func (i deleteIntent) valid() bool {
	return i == intentRetain || i == intentDeleteEmpty || i == intentPurge
}

// leastDestructive returns the intent that removes the least data.
func leastDestructive(a, b deleteIntent) deleteIntent {
	if a.rank() <= b.rank() {
		return a
	}
	return b
}

func intentFromClass(c config.Class) deleteIntent {
	switch {
	case c.PurgeOnDelete:
		return intentPurge
	case c.DeleteRootDir:
		return intentDeleteEmpty
	default:
		return intentRetain
	}
}

func applyIntent(c config.Class, i deleteIntent) config.Class {
	c.PurgeOnDelete = i == intentPurge
	c.DeleteRootDir = i == intentDeleteEmpty
	return c
}

// bucketSpec is the normalized, comparable form of a create request.
type bucketSpec struct {
	Name       string
	Path       string
	Versioning string
	ObjectLock bool
	QuotaLimit int64
	Intent     deleteIntent
}

func newBucketSpec(name, rootPath string, c config.Class) bucketSpec {
	versioning := c.Versioning
	if versioning == "Unversioned" {
		// "Unversioned" requests nothing: the driver never patches it.
		versioning = ""
	}
	return bucketSpec{
		Name:       name,
		Path:       strings.TrimRight(rootPath, "/"),
		Versioning: versioning,
		ObjectLock: c.ObjectLockEnabled,
		QuotaLimit: c.QuotaLimit,
		Intent:     intentFromClass(c),
	}
}

// Fingerprint is a stable digest of every parameter that shapes the bucket.
func (s bucketSpec) Fingerprint() string {
	h := sha256.Sum256([]byte(strings.Join([]string{
		"v1",
		s.Name,
		s.Path,
		s.Versioning,
		strconv.FormatBool(s.ObjectLock),
		strconv.FormatInt(s.QuotaLimit, 10),
		string(s.Intent),
	}, "\x00")))
	return hex.EncodeToString(h[:16])
}

type ownershipMarker struct {
	BucketName string
	SpecHash   string
	Intent     deleteIntent
	RootFileID string
}

func newOwnershipMarker(spec bucketSpec, rootFileID string) ownershipMarker {
	return ownershipMarker{
		BucketName: spec.Name,
		SpecHash:   spec.Fingerprint(),
		Intent:     spec.Intent,
		RootFileID: rootFileID,
	}
}

func (m ownershipMarker) String() string {
	return strings.Join([]string{ownershipMarkerPrefix, m.BucketName, m.SpecHash, string(m.Intent), m.RootFileID}, ":")
}

// parseOwnershipMarker accepts only exactly-shaped markers; anything else is
// treated as "not owned by this driver".
func parseOwnershipMarker(s string) (ownershipMarker, bool) {
	parts := strings.SplitN(s, ":", 5)
	if len(parts) != 5 || parts[0] != ownershipMarkerPrefix {
		return ownershipMarker{}, false
	}
	m := ownershipMarker{BucketName: parts[1], SpecHash: parts[2], Intent: deleteIntent(parts[3]), RootFileID: parts[4]}
	if m.BucketName == "" || m.RootFileID == "" || !m.Intent.valid() || len(m.SpecHash) != 32 {
		return ownershipMarker{}, false
	}
	if _, err := hex.DecodeString(m.SpecHash); err != nil {
		return ownershipMarker{}, false
	}
	return m, true
}

// pendingCreates remembers creates this process has issued whose ownership
// marker is not yet durable. It is what lets a same-process retry adopt a
// bucket whose POST response was lost. It is not durable: after a restart
// only the on-cluster create intent (see createIntentDirName), written
// before the POST for exactly the same bucket name and spec fingerprint,
// lets a retry adopt an unmarked bucket. Without either record an unmarked
// bucket is never adopted (fail closed).
type pendingCreates struct {
	mu      sync.Mutex
	entries map[string]string
}

func newPendingCreates() *pendingCreates {
	return &pendingCreates{entries: map[string]string{}}
}

func pendingKey(clusterKey, bucket string) string {
	return clusterKey + "\x00" + bucket
}

func (p *pendingCreates) record(key, fingerprint string) {
	p.mu.Lock()
	p.entries[key] = fingerprint
	p.mu.Unlock()
}

func (p *pendingCreates) matches(key, fingerprint string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	got, ok := p.entries[key]
	return ok && got == fingerprint
}

func (p *pendingCreates) has(key string) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	got, ok := p.entries[key]
	return got, ok
}

func (p *pendingCreates) clear(key string) {
	p.mu.Lock()
	delete(p.entries, key)
	p.mu.Unlock()
}
