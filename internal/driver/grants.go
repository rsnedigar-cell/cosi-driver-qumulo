package driver

import (
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"fmt"
	"path"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// The driver-level base path is independent of the access class and is
// available on IDs-only revoke. Keep this directory outside any S3 root.
func (d *Driver) grantDir(username, authID string) string {
	base := d.cfg.DefaultBasePath
	if base == "" {
		base = "/k8s-buckets"
	}
	digest := sha256.Sum256([]byte(username + "\x00" + authID))
	return path.Join(base, ".qumulo-cosi-grants", fmt.Sprintf("%x", digest))
}

const grantRecordName = "credential.v1"

func (d *Driver) grantAccount(ctx context.Context, conn *qumulo.Connection, username string) (*qumulo.LocalUser, error) {
	pass, err := randomPassword()
	if err != nil {
		return nil, err
	}
	local, err := conn.CreateUser(ctx, username, pass)
	if alreadyExists(err) {
		local, err = conn.GetUserByName(ctx, username)
		if err != nil {
			return nil, err
		}
		if local == nil || local.ID == "" || local.Name != username {
			return nil, status.Error(codes.FailedPrecondition, "cannot identify existing grant account")
		}
		proof, err := receiptID(ctx, conn, d.grantDir(username, local.ID))
		if err != nil {
			return nil, err
		}
		if proof == "" {
			return nil, status.Error(codes.AlreadyExists, "existing grant account lacks a matching auth ID creation record")
		}
		return local, nil
	}
	if err != nil {
		return nil, err
	}
	// A name lookup after an ambiguous POST cannot prove who created it.
	if local == nil || local.ID == "" || local.Name != username {
		return nil, status.Error(codes.FailedPrecondition, "account POST did not identify the created grant account")
	}
	cctx, cancel := accessKeyCleanupContext(ctx)
	defer cancel()
	if err := recordReceipt(cctx, conn, d.grantDir(username, local.ID)); err != nil {
		return nil, fmt.Errorf("record grant account identity: %w", err)
	}
	return local, nil
}

func (d *Driver) upsertGrant(ctx context.Context, conn *qumulo.Connection, local *qumulo.LocalUser, id naming.BucketID, class config.Class) error {
	sid := naming.PolicySID(local.Name)
	return conn.MutateBucketPolicy(ctx, id.BucketName, func(p *qumulo.Policy) error {
		// A deleted local account can leave its original grant behind.
		// Replace only an exact driver grant with a matching prior receipt.
		previous := ""
		stale := false
		for _, s := range p.Statement {
			if s.Sid != sid {
				continue
			}
			owner := policy.GrantAuthID(s)
			if owner == "" {
				// Core 7.11 returns principals by local name. A driver
				// grant whose name principal belongs to a removed identity
				// of the same username is replaced like any other prior
				// grant of that username.
				if _, ok := policy.StaleLocalGrant(s, local.Name); ok && previous == "" && !stale {
					stale = true
					continue
				}
				return fmt.Errorf("%w: duplicate or restricted grant statement", qumulo.ErrPolicyMalformed)
			}
			if previous != "" || stale || !policy.GrantMatchesMode(s, owner, class.AccessMode) {
				return fmt.Errorf("%w: duplicate or restricted grant statement", qumulo.ErrPolicyMalformed)
			}
			previous = owner
		}
		if stale {
			// The removed identity's auth ID is not recoverable from the
			// name, so require this account's own creation record instead.
			proof, err := receiptID(ctx, conn, d.grantDir(local.Name, local.ID))
			if err != nil {
				return err
			}
			if proof == "" {
				return fmt.Errorf("%w: grant statement belongs to another identity", qumulo.ErrPolicyMalformed)
			}
			policy.RemoveStaleLocalGrant(p, sid, local.Name)
		}
		if previous != "" && previous != local.ID {
			proof, err := receiptID(ctx, conn, d.grantDir(local.Name, previous))
			if err != nil {
				return err
			}
			if proof == "" {
				return fmt.Errorf("%w: grant statement belongs to another identity", qumulo.ErrPolicyMalformed)
			}
			policy.RemoveStatementForAuthID(p, sid, previous)
		}
		return policy.UpsertStatement(p, sid, local.ID, class.AccessMode, id.BucketName)
	})
}

// Never infer delivery from key age or list order. The only key that may
// be returned is the one authenticated by the durable replay record.
func credentialForReplay(keys []qumulo.AccessKey, saved *qumulo.AccessKey, authID string) (*qumulo.AccessKey, error) {
	for _, k := range keys {
		if k.Owner.AuthID != authID || k.AccessKeyID == "" {
			return nil, status.Error(codes.FailedPrecondition, "cannot establish access key ownership")
		}
		if saved != nil && saved.Owner.AuthID == authID && saved.AccessKeyID == k.AccessKeyID && saved.SecretAccessKey != "" {
			return saved, nil
		}
	}
	if saved != nil {
		return nil, status.Error(codes.FailedPrecondition, "recorded grant key is no longer active for this account")
	}
	if len(keys) >= maxAccessKeysPerUser {
		return nil, status.Error(codes.FailedPrecondition, "account at key limit without a verifiable grant record; preserving all keys")
	}
	return nil, nil
}

func readGrant(ctx context.Context, conn *qumulo.Connection, local *qumulo.LocalUser, file string, aead cipher.AEAD) (*qumulo.AccessKey, error) {
	saved, err := conn.ReadGrantRecord(ctx, file, aead)
	if err != nil {
		return nil, err
	}
	keys, err := conn.ListAccessKeysByOwner(ctx, local.Name, local.ID)
	if err != nil {
		return nil, err
	}
	return credentialForReplay(keys, saved, local.ID)
}

type grantRecord struct {
	file        string
	aead        cipher.AEAD
	secretStore *SecretGrantStore
	secretKey   string
	saved       *qumulo.AccessKey
}

// requireGrantKey enforces the dedicated grant.key policy before a grant
// record is read or written. Strict mode rejects the legacy fallback that
// derives record encryption from the REST credential; the permissive default
// keeps 0.2.0 upgrades readable but logs a warning when the fallback is used.
func (d *Driver) requireGrantKey(conn *qumulo.Connection) error {
	if conn.HasDedicatedGrantKey() {
		return conn.ValidateDedicatedGrantKey()
	}
	if d.cfg.RequireDedicatedGrantKey {
		return fmt.Errorf("%w: a dedicated grant.key is required when %s=true; refusing to derive grant-record encryption from the Qumulo REST credential", qumulo.ErrGrantRecord, config.EnvRequireDedicatedGrantKey)
	}
	return nil
}

func (d *Driver) grantRecordFor(conn *qumulo.Connection, local *qumulo.LocalUser, bucketID string) (*grantRecord, error) {
	if err := d.requireGrantKey(conn); err != nil {
		return nil, err
	}
	if !conn.HasDedicatedGrantKey() {
		d.log.Warn("grant.key is not configured; COSI grant replay records use a key derived from the Qumulo REST credential, so rotating that credential loses replay history; configure grant.key and set " + config.EnvRequireDedicatedGrantKey + "=true for new installations")
	}
	file := path.Join(d.grantDir(local.Name, local.ID), grantRecordName)
	aead, err := conn.GrantCipher(bucketID + "\x00" + file)
	if err != nil {
		return nil, err
	}
	record := &grantRecord{file: file, aead: aead}
	if store, serr := d.grantSecretStoreFor(conn); serr != nil {
		return nil, serr
	} else if store != nil {
		record.secretStore = store
		record.secretKey = file
	}
	return record, nil
}

// Validate persisted state before changing the policy or ACL. In particular
// a corrupt record cannot resurrect access to an unverified key.
func (d *Driver) openGrant(ctx context.Context, conn *qumulo.Connection, local *qumulo.LocalUser, bucketID string) (*grantRecord, error) {
	record, err := d.grantRecordFor(conn, local, bucketID)
	if err != nil {
		return nil, err
	}
	record.saved, err = d.readGrantByRecord(ctx, conn, local, record)
	return record, err
}

// Issue only after policy and ACL reconciliation. Core returns the secret
// once. Persist and authenticate it before the response can leave this
// process. A cancellation, lost response, competing writer or ambiguous
// key POST never triggers a sweep of potentially delivered credentials.
func (d *Driver) issueAccessKey(ctx context.Context, conn *qumulo.Connection, local *qumulo.LocalUser, r *grantRecord) (*qumulo.AccessKey, error) {
	if r.saved != nil {
		return r.saved, nil
	}
	k, err := conn.CreateAccessKey(ctx, qumulo.Identity{AuthID: local.ID})
	if err != nil {
		return nil, fmt.Errorf("create access key: %w", qumulo.RedactError(err))
	}
	if k == nil || k.AccessKeyID == "" || k.SecretAccessKey == "" || k.Owner.AuthID != local.ID {
		return nil, status.Error(codes.FailedPrecondition, "incomplete or incorrectly owned access key")
	}
	// Finish persisting even when the caller has disconnected.
	cctx, cancel := accessKeyCleanupContext(ctx)
	defer cancel()
	writeErr := d.persistGrantByRecord(cctx, conn, r, k)
	saved, err := d.readGrantByRecord(cctx, conn, local, r)
	if err != nil {
		return nil, err
	}
	if saved == nil {
		if writeErr != nil {
			return nil, fmt.Errorf("persist grant credential: %w", qumulo.RedactError(writeErr))
		}
		return nil, qumulo.ErrGrantRecord
	}
	return saved, nil
}

func (d *Driver) clearGrant(ctx context.Context, conn *qumulo.Connection, username, authID, bucketName string) error {
	if d.grantRotationEnabled() {
		if err := d.revokeRotatedGrant(ctx, conn, username, authID, bucketName); err != nil {
			return err
		}
	}
	dir := d.grantDir(username, authID)
	file := path.Join(dir, grantRecordName)
	if store, err := d.grantSecretStoreFor(conn); err != nil {
		return err
	} else if store != nil {
		_, rev, lerr := store.LoadGrantRecord(ctx, file)
		if lerr == nil {
			if derr := store.DeleteGrantRecord(ctx, file, rev); derr != nil && !errors.Is(derr, ErrGrantRecordNotFound) {
				return derr
			}
		} else if !errors.Is(lerr, ErrGrantRecordNotFound) {
			return lerr
		}
	}
	if err := conn.DeleteGrantRecord(ctx, file); err != nil {
		return err
	}
	return removeReceipt(ctx, conn, dir)
}
