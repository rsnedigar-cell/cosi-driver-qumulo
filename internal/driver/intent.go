package driver

import (
	"context"
	"fmt"
	"path"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// createIntentDirName is the directory, created next to the bucket roots
// (inside the class base path), that holds durable create intents.
//
// The ownership marker in the bucket policy is the only proof of a COMPLETED
// create, but it can only be written after Core has registered the bucket.
// Before this record existed, the proof that a bucket registered without a
// marker was this driver's own interrupted create lived only in memory
// (pendingCreates), so a restart between the POST and the marker write — or
// a restart to turn on QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES after the
// marker write was refused — left the claim failing AlreadyExists forever.
//
// A create intent is one empty directory named "<bucket>.<spec fingerprint>".
// It is written only after the driver has verified that neither the bucket
// nor its root directory exists (or while an in-process pending record
// already vouches for them), immediately before the bucket POST, and it is
// removed once the ownership marker is durable or the create has been fully
// rolled back. A retry after a restart may adopt an unmarked bucket only when
// the intent for exactly the same bucket name AND spec fingerprint exists, so
// a foreign or pre-existing unmarked bucket, or a retry with different
// parameters, is still refused. Bucket names cannot begin with '.', so the
// directory can never collide with a bucket root.
//
// The record carries the same trust as the policy marker: both live on the
// cluster and can be forged only by a Qumulo administrator.
const createIntentDirName = ".qumulo-cosi-create-intents"

// createIntentPath is the durable intent entry for spec. spec.Path is the
// bucket root, always "<basePath>/<bucket>", so the intent directory sits in
// the same base path as the roots it vouches for.
func createIntentPath(spec bucketSpec) string {
	return path.Join(path.Dir(spec.Path), createIntentDirName, spec.Name+"."+spec.Fingerprint())
}

// recordCreateIntent makes the create intent for spec durable before the
// bucket POST. It is best effort: a cluster or role that does not allow the
// driver to create directories in the base path keeps the previous
// behaviour (same-process recovery only) and logs why, rather than failing
// every create. It reports whether the intent is durable.
func (d *Driver) recordCreateIntent(ctx context.Context, conn *qumulo.Connection, spec bucketSpec) bool {
	p := createIntentPath(spec)
	container, entry := path.Dir(p), path.Base(p)
	if _, err := conn.EnsureDirectory(ctx, container, ""); err != nil {
		d.log.Warn("cannot record a durable create intent; if the driver restarts before this create completes, the claim needs operator recovery", "bucket", spec.Name, "intent", p, "err", err)
		return false
	}
	if _, err := conn.CreateDirectory(ctx, container, entry); err != nil && !alreadyExists(err) {
		// The response may have been lost after the directory was created;
		// the read below is authoritative.
		d.log.Debug("create intent mkdir returned an error; verifying by read", "intent", p, "err", err)
	}
	ok, err := d.createIntentRecorded(ctx, conn, spec)
	if err != nil || !ok {
		d.log.Warn("cannot verify the durable create intent; if the driver restarts before this create completes, the claim needs operator recovery", "bucket", spec.Name, "intent", p, "err", err)
		return false
	}
	return true
}

// createIntentRecorded reports whether the durable create intent for exactly
// spec (bucket name and spec fingerprint) exists. An inconclusive read is
// returned as an error so the caller fails retryably instead of refusing
// ownership permanently.
func (d *Driver) createIntentRecorded(ctx context.Context, conn *qumulo.Connection, spec bucketSpec) (bool, error) {
	p := createIntentPath(spec)
	attrs, err := conn.FileAttributes(ctx, p)
	if err != nil {
		if notFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("read durable create intent %q: %w", p, err)
	}
	if attrs == nil || attrs.ID == "" {
		return false, nil
	}
	if attrs.Type != "" && attrs.Type != "FS_FILE_TYPE_DIRECTORY" {
		return false, nil
	}
	if attrs.Path != "" && !pathsMatch(attrs.Path, p) {
		return false, nil
	}
	return true, nil
}

// clearCreateIntent removes the durable create intent for spec, by file ID
// and only while it is empty, on a detached context so a cancelled RPC still
// cleans up. Failure is logged and otherwise ignored: a stale intent is only
// ever consulted for a bucket with exactly this name and fingerprint that
// carries no ownership marker.
func (d *Driver) clearCreateIntent(ctx context.Context, conn *qumulo.Connection, spec bucketSpec) {
	cctx, cancel := accessKeyCleanupContext(ctx)
	defer cancel()
	p := createIntentPath(spec)
	attrs, err := conn.FileAttributes(cctx, p)
	if err != nil {
		if !notFound(err) {
			d.log.Warn("could not read durable create intent for removal", "bucket", spec.Name, "intent", p, "err", err)
		}
		return
	}
	if attrs == nil || attrs.ID == "" {
		return
	}
	if err := conn.DeleteEmptyDirectory(cctx, attrs.ID); err != nil && !notFound(err) {
		d.log.Warn("could not remove durable create intent", "bucket", spec.Name, "intent", p, "err", err)
	}
}
