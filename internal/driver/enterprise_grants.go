package driver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func (d *Driver) grantSecretStoreFor(conn *qumulo.Connection) (*SecretGrantStore, error) {
	backend := d.grantSecretBackend()
	if backend == nil {
		return nil, nil
	}
	if conn == nil {
		return nil, errors.New("nil qumulo connection")
	}
	provider := GrantKeyProviderFunc(func() ([]byte, error) {
		return conn.DedicatedGrantKey()
	})
	store, err := NewSecretGrantStore(backend, conn.ClusterKey(), provider)
	if err != nil {
		return nil, err
	}
	return store, nil
}

func decodeSavedGrantRecord(data []byte) (*qumulo.AccessKey, error) {
	if len(data) == 0 {
		return nil, qumulo.ErrGrantRecord
	}
	var k qumulo.AccessKey
	if err := json.Unmarshal(data, &k); err != nil {
		return nil, qumulo.ErrGrantRecord
	}
	if k.AccessKeyID == "" || k.SecretAccessKey == "" {
		return nil, qumulo.ErrGrantRecord
	}
	return &k, nil
}

func (d *Driver) readSavedGrantRecord(ctx context.Context, conn *qumulo.Connection, r *grantRecord) (*qumulo.AccessKey, error) {
	if r == nil {
		return nil, qumulo.ErrGrantRecord
	}
	if r.secretStore != nil {
		data, _, err := r.secretStore.LoadGrantRecord(ctx, r.secretKey)
		if err == nil {
			return decodeSavedGrantRecord(data)
		}
		if !errors.Is(err, ErrGrantRecordNotFound) {
			return nil, err
		}
		// Preserve read-only access to an earlier filesystem grant record
		// when a deployment switches to the file secret backend.
	}
	return conn.ReadGrantRecord(ctx, r.file, r.aead)
}

func (d *Driver) readGrantByRecord(ctx context.Context, conn *qumulo.Connection, local *qumulo.LocalUser, r *grantRecord) (*qumulo.AccessKey, error) {
	saved, err := d.readSavedGrantRecord(ctx, conn, r)
	if err != nil {
		return nil, err
	}
	keys, err := conn.ListAccessKeysByOwner(ctx, local.Name, local.ID)
	if err != nil {
		return nil, err
	}
	return credentialForReplay(keys, saved, local.ID)
}

func (d *Driver) persistGrantByRecord(ctx context.Context, conn *qumulo.Connection, r *grantRecord, k *qumulo.AccessKey) error {
	if r.secretStore != nil {
		plain, err := json.Marshal(k)
		if err != nil {
			return qumulo.ErrGrantRecord
		}
		_, err = r.secretStore.SaveGrantRecord(ctx, r.secretKey, plain, 0)
		return err
	}
	return conn.CreateGrantRecord(ctx, r.file, r.aead, k)
}

// storeRotatedGrantCredential mirrors the delivered grant key into the
// configured off-filesystem secret store when rotation is active, so the file
// grant secret backend remains the source of persisted grant credentials.
func (d *Driver) storeRotatedGrantCredential(ctx context.Context, conn *qumulo.Connection, local *qumulo.LocalUser, bucketID string, k *qumulo.AccessKey) error {
	if d.grantSecretBackend() == nil {
		return nil
	}
	record, err := d.grantRecordFor(conn, local, bucketID)
	if err != nil {
		return err
	}
	if record.secretStore == nil {
		return nil
	}
	plain, err := json.Marshal(k)
	if err != nil {
		return qumulo.ErrGrantRecord
	}
	_, rev, lerr := record.secretStore.LoadGrantRecord(ctx, record.secretKey)
	if lerr != nil && !errors.Is(lerr, ErrGrantRecordNotFound) {
		return lerr
	}
	if errors.Is(lerr, ErrGrantRecordNotFound) {
		rev = 0
	}
	if _, err := record.secretStore.SaveGrantRecord(ctx, record.secretKey, plain, rev); err != nil {
		if errors.Is(err, ErrRevisionConflict) {
			_, latest, lerr := record.secretStore.LoadGrantRecord(ctx, record.secretKey)
			if lerr != nil {
				return lerr
			}
			_, err = record.secretStore.SaveGrantRecord(ctx, record.secretKey, plain, latest)
		}
		return err
	}
	return nil
}

func (d *Driver) rotationManagerFor(conn *qumulo.Connection) (*RotationManager, error) {
	if conn == nil {
		return nil, errors.New("nil qumulo connection")
	}
	root := strings.TrimSpace(d.cfg.GrantRotationStateDir)
	if root == "" {
		return nil, errors.New("grant rotation state directory is required")
	}
	provider := GrantKeyProviderFunc(func() ([]byte, error) {
		return conn.DedicatedGrantKey()
	})
	store, err := NewRestrictedFilesystemGrantStore(root, conn.ClusterKey(), provider)
	if err != nil {
		return nil, err
	}
	return NewRotationManager(store, ConnectionS3KeyClient{Conn: conn}, conn.ClusterKey(), DefaultRotationGracePeriod), nil
}

func (d *Driver) rotationGrantID(username, authID, bucketName string) string {
	sum := sha256.Sum256([]byte(d.grantDir(username, authID) + "\x00" + bucketName))
	return "cosi-grant-" + hex.EncodeToString(sum[:])
}

func (d *Driver) preflightRotatedGrant(ctx context.Context, conn *qumulo.Connection, local *qumulo.LocalUser, bucketName string) error {
	mgr, err := d.rotationManagerFor(conn)
	if err != nil {
		return err
	}
	grantID := d.rotationGrantID(local.Name, local.ID, bucketName)
	_, err = mgr.ReconcileGrant(ctx, grantID, time.Now().UTC(), func(_ context.Context, _ string, rec *GrantRotationRecord) error {
		if rec == nil || rec.Owner.AuthID != local.ID || rec.BucketID != bucketName {
			return status.Error(codes.FailedPrecondition, "rotation record binding does not match grant request")
		}
		return nil
	})
	if errors.Is(err, ErrGrantRecordNotFound) {
		return nil
	}
	return err
}

func grantRotationDue(rec *GrantRotationRecord, now time.Time, interval time.Duration) bool {
	if rec == nil || rec.Primary == nil || rec.Secondary != nil || rec.DeliveryPending || interval <= 0 {
		return false
	}
	activated := rec.Primary.ActivatedAt
	if activated.IsZero() {
		activated = rec.Primary.CreatedAt
	}
	// Older durable records did not record activation time. Rotate those once
	// rather than keeping an unbounded-lifetime credential indefinitely.
	if activated.IsZero() {
		return true
	}
	return !now.Before(activated.Add(interval))
}

// rotatedGrantForDelivery is the production rotation state machine used by
// DriverGrantBucketAccess. Replays return the authenticated durable primary;
// only a stable primary older than interval enters BeginRotation. A secondary
// or unconfirmed delivery always suppresses another rotation.
func rotatedGrantForDelivery(ctx context.Context, mgr *RotationManager, req EnsureInitialKeyRequest, interval time.Duration) (*GrantRotationRecord, error) {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
		req.Now = now
	}
	rec, err := mgr.EnsureInitialKey(ctx, req)
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.Primary == nil {
		return nil, fmt.Errorf("%w: rotation record has no primary key", ErrGrantRecordIntegrity)
	}
	if grantRotationDue(rec, now, interval) {
		rec, err = mgr.BeginRotation(ctx, req.GrantID, now)
		if err != nil {
			return nil, err
		}
	}
	if rec == nil || rec.Primary == nil {
		return nil, fmt.Errorf("%w: rotation record lost its primary key", ErrGrantRecordIntegrity)
	}
	rec, err = mgr.ConfirmCredentialDelivery(ctx, req.GrantID, rec.Primary.AccessKeyID, now)
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.Primary == nil || rec.Primary.AccessKeyID == "" || rec.Primary.SecretAccessKey == "" {
		return nil, fmt.Errorf("%w: rotation primary key is incomplete", ErrGrantRecordIntegrity)
	}
	return rec, nil
}

func (d *Driver) issueRotatedGrantKey(ctx context.Context, conn *qumulo.Connection, local *qumulo.LocalUser, bucketName string) (*qumulo.AccessKey, error) {
	mgr, err := d.rotationManagerFor(conn)
	if err != nil {
		return nil, err
	}
	grantID := d.rotationGrantID(local.Name, local.ID, bucketName)
	owner := qumulo.Identity{AuthID: local.ID}
	rec, err := rotatedGrantForDelivery(ctx, mgr, EnsureInitialKeyRequest{
		GrantID:     grantID,
		ClusterID:   conn.ClusterKey(),
		TenantID:    "cosi",
		BucketID:    bucketName,
		Owner:       owner,
		GracePeriod: DefaultRotationGracePeriod,
		Now:         time.Now().UTC(),
	}, d.cfg.EffectiveGrantRotationInterval())
	if err != nil {
		return nil, err
	}
	return &qumulo.AccessKey{
		AccessKeyID:     rec.Primary.AccessKeyID,
		SecretAccessKey: rec.Primary.SecretAccessKey,
		Owner:           owner,
	}, nil
}

func (d *Driver) revokeRotatedGrant(ctx context.Context, conn *qumulo.Connection, username, authID, bucketName string) error {
	mgr, err := d.rotationManagerFor(conn)
	if err != nil {
		return err
	}
	grantID := d.rotationGrantID(username, authID, bucketName)
	return mgr.RevokeAll(ctx, grantID, qumulo.Identity{AuthID: authID, Name: username})
}
