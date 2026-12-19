package driver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// objectLocks serializes create, grant and revoke per cluster and object
// across every Driver instance and cached connection in this process.
var objectLocks = qumulo.NewKeyedMutex()

// maxAccessKeysPerUser is Core's per-user S3 access key limit.
const maxAccessKeysPerUser = 2

// Driver implements COSI Identity + Provisioner.
type Driver struct {
	cosi.UnimplementedIdentityServer
	cosi.UnimplementedProvisionerServer

	cfg     config.Driver
	log     *slog.Logger
	cache   *qumulo.Cache
	secrets config.SecretReader
	metrics *Metrics
	pending *pendingCreates
}

func New(cfg config.Driver, secrets config.SecretReader, log *slog.Logger, metrics *Metrics) *Driver {
	if log == nil {
		log = slog.Default()
	}
	if metrics == nil {
		metrics = NewMetrics()
	}
	return &Driver{
		cfg:     cfg,
		log:     log,
		cache:   qumulo.NewCache(16),
		secrets: secrets,
		metrics: metrics,
		pending: newPendingCreates(),
	}
}

func (d *Driver) DriverGetInfo(_ context.Context, _ *cosi.DriverGetInfoRequest) (*cosi.DriverGetInfoResponse, error) {
	return &cosi.DriverGetInfoResponse{Name: d.cfg.Name}, nil
}

// connect resolves credentials and trust exactly the same way for every RPC
// (the class has already been bound to the driver-level credential source,
// TLS policy, region and S3 port) and returns a cached connection.
func (d *Driver) connect(ctx context.Context, class config.Class) (*qumulo.Connection, config.Class, error) {
	if class.Endpoint == "" {
		return nil, class, status.Error(codes.InvalidArgument, "no Qumulo endpoint: set QUMULO_ENDPOINT on the driver")
	}
	creds, ca, err := config.ResolveCredentials(ctx, class, d.cfg, d.secrets)
	if err != nil {
		return nil, class, toStatus(err)
	}
	key := qumulo.CacheKey(class.Endpoint, class.RESTPort, creds, ca, class.InsecureSkipTLSVerify)
	conn, err := d.cache.Get(key, func() (*qumulo.Connection, error) {
		dc := class.DialConfig(creds, ca, d.log)
		dc.Logger = d.log
		dc.AllowUnconditionalPolicyWrites = d.cfg.AllowUnconditionalPolicyWrites
		return qumulo.NewConnection(dc)
	})
	if err != nil {
		return nil, class, status.Errorf(codes.FailedPrecondition, "configure Qumulo connection: %v", err)
	}
	if _, err := conn.EnsureVersion(ctx, d.cfg.VersionFloor); err != nil {
		return nil, class, toStatus(err)
	}
	if _, err := conn.RequireS3Enabled(ctx); err != nil {
		return nil, class, toStatus(err)
	}
	return conn, class, nil
}

// classFrom parses create/grant parameters strictly. Any per-class override
// of the credential source, TLS verification, region or S3 port that differs
// from the driver-level setting is rejected: COSI v0.2.2 revokes with IDs
// only, so a class-only override would make teardown use different
// credentials or trust than the grant that created the access.
func (d *Driver) classFrom(params map[string]string) (config.Class, error) {
	class, err := config.ParseClass(params, d.cfg)
	if err != nil {
		return class, err
	}
	class, err = config.EnforceDriverBinding(params, class, d.cfg)
	if err != nil {
		return class, err
	}
	return d.bindClassToDriverEndpoint(class)
}

// cleanupIgnoredKeys are connection-identity parameters a replayed cleanup
// context may carry but that cleanup never honors: delete and revoke always
// use the driver-level values, so a stale or once-accepted value can neither
// redirect nor block teardown.
var cleanupIgnoredKeys = []string{
	"credentialsSecretName", "credentialsSecretNamespace", "insecureSkipTLSVerify", "region", "s3Port",
}

// classFromCleanup parses replayed delete/revoke contexts leniently: unknown
// stored parameters are dropped rather than failing the RPC, so cleanup can
// never be blocked by a key a different driver version once accepted.
func (d *Driver) classFromCleanup(params map[string]string) (config.Class, error) {
	filtered := make(map[string]string, len(params))
	for k, v := range params {
		filtered[k] = v
	}
	for _, k := range cleanupIgnoredKeys {
		delete(filtered, k)
	}
	class, err := config.ParseClassForCleanup(filtered, d.cfg)
	if err != nil {
		return class, err
	}
	class, err = config.BindToDriver(class, d.cfg)
	if err != nil {
		return class, err
	}
	return d.bindClassToDriverEndpoint(class)
}

func (d *Driver) bindClassToDriverEndpoint(class config.Class) (config.Class, error) {
	configuredEndpoint := strings.TrimSpace(d.cfg.DefaultEndpoint)
	if configuredEndpoint == "" {
		return class, status.Error(codes.FailedPrecondition, "QUMULO_ENDPOINT must be configured on the driver; per-class cluster selection is disabled")
	}
	configuredPort := strings.TrimSpace(d.cfg.DefaultRESTPort)
	if configuredPort == "" {
		configuredPort = naming.DefaultRESTPort
	}
	if !sameClusterEndpoint(class.Endpoint, class.RESTPort, configuredEndpoint, configuredPort) {
		return class, status.Errorf(codes.InvalidArgument, "class endpoint %q:%s does not match the driver-bound endpoint %q:%s", class.Endpoint, class.RESTPort, configuredEndpoint, configuredPort)
	}
	return class, nil
}

func (d *Driver) DriverCreateBucket(ctx context.Context, req *cosi.DriverCreateBucketRequest) (*cosi.DriverCreateBucketResponse, error) {
	if req.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "bucket name is required")
	}
	class, err := d.classFrom(req.GetParameters())
	if err != nil {
		return nil, toStatus(err)
	}
	conn, class, err := d.connect(ctx, class)
	if err != nil {
		return nil, err
	}

	if class.ExistingBucketName != "" {
		return d.importExistingBucket(ctx, conn, class)
	}

	name, err := naming.BucketName(class.BucketPrefix, req.GetName())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := d.ensureFeatures(ctx, conn, class); err != nil {
		return nil, toStatus(err)
	}

	wantPath := naming.RootPath(class.BasePath, name)
	spec := newBucketSpec(name, wantPath, class)
	fingerprint := spec.Fingerprint()
	key := pendingKey(conn.ClusterKey(), name)
	unlock, err := objectLocks.Lock(ctx, "create\x00"+key)
	if err != nil {
		return nil, toStatus(err)
	}
	defer unlock()

	existing, gerr := conn.GetBucket(ctx, name)
	if gerr == nil && existing != nil {
		return d.reconcileExisting(ctx, conn, class, spec, key, existing)
	}
	if gerr != nil && !notFound(gerr) {
		// Never create after an inconclusive existence check. A transport,
		// authorization, or server error is not evidence that the name is
		// free, and proceeding could collide with a foreign bucket.
		return nil, toStatus(gerr)
	}
	if prior, ok := d.pending.has(key); ok && prior != fingerprint {
		return nil, status.Errorf(codes.AlreadyExists, "an earlier create of bucket %q with different parameters has not completed; refusing a conflicting create", name)
	}

	// create_fs_path reuses an existing directory, so a pre-existing root
	// would silently become this bucket's data (and, on purge, be deleted).
	// Only a directory an earlier attempt of this same create made is
	// acceptable: proven by this process's pending record or, after a
	// restart, by the durable create intent for the identical spec.
	rootExisted := false
	if _, aerr := conn.FileAttributes(ctx, wantPath); aerr == nil {
		rootExisted = true
		again, gerr := conn.GetBucket(ctx, name)
		if gerr == nil && again != nil {
			return d.reconcileExisting(ctx, conn, class, spec, key, again)
		}
		if gerr != nil && !notFound(gerr) {
			return nil, toStatus(gerr)
		}
		if !d.pending.matches(key, fingerprint) {
			recorded, ierr := d.createIntentRecorded(ctx, conn, spec)
			if ierr != nil {
				return nil, toStatus(fmt.Errorf("check ownership of existing bucket root %q: %w", wantPath, ierr))
			}
			if !recorded {
				return nil, status.Errorf(codes.AlreadyExists, "bucket root %q already exists and this driver cannot prove it created it; refusing to adopt it (import it with existingBucketName, or remove it)", wantPath)
			}
			d.log.Info("resuming an interrupted create: durable create intent found for the existing bucket root", "bucket", name, "path", wantPath)
		}
	} else if !notFound(aerr) {
		return nil, toStatus(fmt.Errorf("check bucket root %q before create: %w", wantPath, aerr))
	}

	d.pending.record(key, fingerprint)
	// Make the intent durable before the POST, so a restart between the
	// POST and the ownership marker can still prove this create.
	d.recordCreateIntent(ctx, conn, spec)
	created, err := d.postBucket(ctx, conn, name, wantPath, class.ObjectLockEnabled)
	if err != nil {
		if alreadyExists(err) {
			again, gerr := conn.GetBucket(ctx, name)
			if gerr != nil {
				return nil, toStatus(fmt.Errorf("reconcile bucket %q after create conflict: %w", name, gerr))
			}
			return d.reconcileExisting(ctx, conn, class, spec, key, again)
		}
		if definitiveRejection(err) && !rootExisted {
			// Nothing was committed and no earlier attempt left a root
			// behind: forget the create entirely. When an earlier attempt's
			// root still exists, keep the records so a retry can adopt it.
			d.pending.clear(key)
			d.clearCreateIntent(ctx, conn, spec)
		}
		return nil, toStatus(err)
	}
	if created == nil || created.Path == "" {
		created, err = conn.GetBucket(ctx, name)
		if err != nil {
			return nil, toStatus(fmt.Errorf("resolve created bucket %q: %w", name, err))
		}
	}
	if !pathsMatch(created.Path, wantPath) {
		return nil, status.Errorf(codes.Internal, "created bucket %q reports root %q, expected %q", name, created.Path, wantPath)
	}
	resp, err := d.finishCreate(ctx, conn, class, spec, key, created, nil, true)
	if err == nil {
		d.log.Info("created bucket", "bucket", name, "path", wantPath, "endpoint", class.Endpoint)
	}
	return resp, err
}

// postBucket creates the bucket private (deny-by-default). Older cores
// reject the private field; they get a plain create, and finishCreate writes
// the deny-by-default policy before the bucket is reported.
func (d *Driver) postBucket(ctx context.Context, conn *qumulo.Connection, name, wantPath string, objectLock bool) (*qumulo.Bucket, error) {
	createFS := true
	private := true
	creq := qumulo.CreateBucketRequest{
		Name:         name,
		Path:         wantPath,
		CreateFSPath: &createFS,
		Private:      &private,
	}
	if objectLock {
		ol := true
		creq.ObjectLockEnabled = &ol
	}
	created, err := conn.CreateBucket(ctx, creq)
	if err != nil && classPrivateUnsupported(err) {
		d.log.Warn("Qumulo Core rejected private-at-create; creating without it and writing the deny-by-default policy immediately", "bucket", name)
		creq.Private = nil
		created, err = conn.CreateBucket(ctx, creq)
	}
	return created, err
}

// reconcileExisting handles a bucket that already exists at the requested
// name. It succeeds only for a bucket this driver provably created with the
// identical parameters: a matching ownership marker, or (same process only)
// a create this process issued whose response or follow-up steps were lost.
// Everything else is AlreadyExists, returned before any mutation.
func (d *Driver) reconcileExisting(ctx context.Context, conn *qumulo.Connection, class config.Class, spec bucketSpec, key string, b *qumulo.Bucket) (*cosi.DriverCreateBucketResponse, error) {
	if b == nil {
		return nil, status.Errorf(codes.Internal, "bucket %q lookup returned no bucket", spec.Name)
	}
	if !pathsMatch(b.Path, spec.Path) {
		return nil, status.Errorf(codes.AlreadyExists, "bucket %q already exists at path %q, expected %q", spec.Name, b.Path, spec.Path)
	}
	attrs, err := conn.FileAttributes(ctx, b.Path)
	if err != nil {
		return nil, toStatus(fmt.Errorf("resolve root identity of existing bucket %q: %w", spec.Name, err))
	}
	pol, _, err := conn.GetBucketPolicy(ctx, spec.Name)
	if err != nil {
		if errors.Is(err, qumulo.ErrPolicyMalformed) {
			return nil, toStatus(fmt.Errorf("%w: bucket %q policy is unreadable, so ownership cannot be verified: %v", errOwnershipUnproven, spec.Name, err))
		}
		if !notFound(err) {
			return nil, toStatus(fmt.Errorf("read ownership of existing bucket %q: %w", spec.Name, err))
		}
		pol = &qumulo.Policy{}
	}
	fingerprint := spec.Fingerprint()
	if m, ok := parseOwnershipMarker(pol.ID()); ok {
		if m.BucketName != spec.Name || m.RootFileID != attrs.ID {
			return nil, toStatus(fmt.Errorf("%w: bucket %q carries an ownership marker for bucket %q root %q (live root %q)", errOwnershipUnproven, spec.Name, m.BucketName, m.RootFileID, attrs.ID))
		}
		if m.SpecHash != fingerprint {
			return nil, toStatus(fmt.Errorf("%w: bucket %q was created with different parameters; refusing to reconfigure it", errOwnershipUnproven, spec.Name))
		}
		d.log.Info("create bucket idempotent hit", "bucket", spec.Name, "path", b.Path)
		return d.finishCreate(ctx, conn, class, spec, key, b, attrs, false)
	}
	if pol.HasID() {
		return nil, toStatus(fmt.Errorf("%w: bucket %q has a policy Id this driver did not write", errOwnershipUnproven, spec.Name))
	}
	source := "pending create in this process"
	if !d.pending.matches(key, fingerprint) {
		// After a restart the in-memory record is gone; the durable create
		// intent, written before the POST for exactly this name and spec,
		// is the only acceptable substitute. A foreign or pre-existing
		// unmarked bucket has none, and a retry with different parameters
		// does not match it.
		recorded, ierr := d.createIntentRecorded(ctx, conn, spec)
		if ierr != nil {
			return nil, toStatus(fmt.Errorf("check ownership of existing bucket %q: %w", spec.Name, ierr))
		}
		if !recorded {
			return nil, toStatus(fmt.Errorf("%w: bucket %q exists at %q without this driver's ownership marker; refusing to adopt it (import it with existingBucketName instead)", errOwnershipUnproven, spec.Name, b.Path))
		}
		source = "durable create intent"
	}
	d.log.Info("completing interrupted create", "bucket", spec.Name, "path", b.Path, "proof", source)
	return d.finishCreate(ctx, conn, class, spec, key, b, attrs, false)
}

// finishCreate makes ownership durable, asserts deny-by-default, then applies
// every requested property. Each step is idempotent; any failure fails the
// create and the sidecar's retry reconciles again.
//
// createdByThisCall is true only when this very RPC's POST registered the
// bucket. If the ownership marker then cannot be made durable (for example
// Core 7.11 returns no usable policy ETag and the single-writer opt-in is
// off), the create is rolled back completely so no unowned bucket is left
// registered; see rollbackCreate. A bucket this call did not create is
// never rolled back.
func (d *Driver) finishCreate(ctx context.Context, conn *qumulo.Connection, class config.Class, spec bucketSpec, key string, b *qumulo.Bucket, attrs *qumulo.FileAttributes, createdByThisCall bool) (*cosi.DriverCreateBucketResponse, error) {
	if attrs == nil {
		var err error
		attrs, err = conn.FileAttributes(ctx, b.Path)
		if err != nil {
			if createdByThisCall {
				d.rollbackCreate(ctx, conn, spec, key, "")
			}
			return nil, toStatus(fmt.Errorf("resolve bucket root identity for durable bucket id: %w", err))
		}
	}
	if attrs.ID == "" {
		if createdByThisCall {
			d.rollbackCreate(ctx, conn, spec, key, "")
		}
		return nil, status.Errorf(codes.Internal, "bucket %q root %q has an empty file id", spec.Name, b.Path)
	}
	marker := newOwnershipMarker(spec, attrs.ID).String()
	policyWasAbsent := false
	markerWritten := false
	err := conn.MutateBucketPolicy(ctx, spec.Name, func(p *qumulo.Policy) error {
		policyWasAbsent = p.Version == "" && len(p.Statement) == 0 && len(p.Extra) == 0
		if p.HasID() && p.ID() != marker {
			return fmt.Errorf("%w: bucket %q policy Id changed to %q while the create was in progress", errOwnershipUnproven, spec.Name, p.ID())
		}
		changed := false
		if p.Version == "" {
			p.Version = qumulo.EmptyPolicy().Version
			changed = true
		}
		if p.Statement == nil {
			p.Statement = []qumulo.PolicyStatement{}
		}
		if p.ID() != marker {
			p.SetID(marker)
			changed = true
			markerWritten = true
		}
		if !changed {
			return qumulo.ErrPolicyUnchanged
		}
		return nil
	})
	if err != nil {
		switch {
		case createdByThisCall:
			d.rollbackCreate(ctx, conn, spec, key, attrs.ID)
		case policyWasAbsent:
			// A bucket without any policy is readable and writable by every
			// S3 user. If deny-by-default cannot be written, unregister it
			// (the root is kept, and the pending record or durable create
			// intent lets a retry re-register it) rather than leave it
			// exposed.
			cleanupCtx, cancel := accessKeyCleanupContext(ctx)
			if uerr := conn.DeleteBucket(cleanupCtx, spec.Name, false); uerr != nil && !notFound(uerr) {
				d.log.Error("could not unregister unprotected bucket after failed policy write", "bucket", spec.Name, "err", uerr)
			} else {
				d.log.Warn("unregistered bucket that has no policy after the deny-by-default write failed", "bucket", spec.Name)
			}
			cancel()
		}
		return nil, toStatus(fmt.Errorf("record ownership and deny-by-default policy on bucket %q: %w", spec.Name, err))
	}
	if markerWritten {
		// The marker now proves ownership; the create intent is redundant.
		d.clearCreateIntent(ctx, conn, spec)
	}

	if spec.Versioning != "" && b.Versioning != spec.Versioning {
		v := spec.Versioning
		if _, err := conn.PatchBucket(ctx, spec.Name, qumulo.PatchBucketRequest{Versioning: &v}); err != nil {
			return nil, toStatus(fmt.Errorf("apply versioning %s: %w", v, err))
		}
	}
	if spec.ObjectLock && !b.LockConfig.Enabled {
		lc := qumulo.LockConfig{Enabled: true}
		if _, err := conn.PatchBucket(ctx, spec.Name, qumulo.PatchBucketRequest{LockConfig: &lc}); err != nil {
			return nil, toStatus(fmt.Errorf("apply object lock: %w", err))
		}
	}
	if spec.QuotaLimit > 0 {
		// Never shrink: an operator (or an earlier expansion) may have grown
		// the quota, and lowering it below usage would break writes.
		if _, err := conn.EnsureQuotaAtLeast(ctx, attrs.ID, spec.QuotaLimit); err != nil {
			return nil, toStatus(fmt.Errorf("set quota: %w", err))
		}
	}
	d.pending.clear(key)
	return d.createOK(conn, class, spec.Name, b.Path, attrs.ID), nil
}

// rollbackCreate undoes a bucket that THIS call's POST registered when its
// ownership marker could not be made durable, so the failed create leaves
// nothing behind that a later retry — possibly after a restart with
// different policy-write settings — would have to adopt without proof.
//
// It runs on a detached, bounded context and is conservative at every step:
//   - If the policy now carries any Id (the marker may have landed through an
//     ambiguous write, or someone else set one) or cannot be read, nothing is
//     touched; a retry reconciles through the marker or fails closed.
//   - The bucket is unregistered only while it still points at the root this
//     call created (same path and, when known, same root file ID).
//   - The root directory is then removed by its immutable file ID with a
//     non-recursive delete, so a non-empty root is always kept and a
//     replacement at the same path is never touched.
//
// Only when the bucket and its root are both verifiably gone are the pending
// record and durable create intent dropped. Otherwise they are kept, so a
// retry (in this process, or after a restart) can re-adopt the root this
// create made instead of being refused.
func (d *Driver) rollbackCreate(ctx context.Context, conn *qumulo.Connection, spec bucketSpec, key, rootID string) {
	cctx, cancel := accessKeyCleanupContext(ctx)
	defer cancel()
	log := d.log.With("bucket", spec.Name, "path", spec.Path, "rootFileID", rootID)

	pol, _, err := conn.GetBucketPolicy(cctx, spec.Name)
	switch {
	case err == nil:
		if pol.HasID() {
			log.Warn("not rolling back the failed create: the bucket policy carries an Id, so the bucket may already be owned; a retry reconciles it", "policyId", pol.ID())
			return
		}
	case notFound(err):
		// The bucket is already gone; continue with the root.
	default:
		log.Error("not rolling back the failed create: cannot read the bucket policy to confirm it is still unowned; a retry finishes or refuses it", "err", err)
		return
	}

	b, err := conn.GetBucket(cctx, spec.Name)
	switch {
	case err == nil && b != nil:
		if !pathsMatch(b.Path, spec.Path) {
			log.Error("not rolling back the failed create: the bucket now points at a different root", "livePath", b.Path)
			return
		}
		if rootID != "" {
			attrs, aerr := conn.FileAttributes(cctx, b.Path)
			if aerr != nil && !notFound(aerr) {
				log.Error("not rolling back the failed create: cannot verify the bucket root identity", "err", aerr)
				return
			}
			if aerr == nil && attrs.ID != rootID {
				log.Error("not rolling back the failed create: the bucket root was replaced", "liveRootFileID", attrs.ID)
				return
			}
		}
		if err := conn.DeleteBucket(cctx, spec.Name, false); err != nil && !notFound(err) {
			log.Error("could not unregister the bucket after its ownership marker write failed; a retry finishes or rolls it back", "err", err)
			return
		}
		log.Warn("rolled back failed create: unregistered the bucket this call registered because its ownership marker could not be written")
	case err != nil && !notFound(err):
		log.Error("not rolling back the failed create: cannot confirm the bucket registration", "err", err)
		return
	}

	if rootID == "" {
		log.Warn("bucket root identity is unknown; kept the root directory so a retry of this create can adopt it")
		return
	}
	if err := conn.DeleteEmptyDirectory(cctx, rootID); err != nil && !notFound(err) {
		if api, ok := qumulo.AsAPIError(err); ok && api.IsNotEmpty() {
			log.Warn("kept the bucket root directory because it is not empty; a retry of this create re-adopts it")
		} else {
			log.Error("could not remove the bucket root directory; a retry of this create re-adopts it", "err", err)
		}
		return
	}
	// Confirm by path that the root this call created no longer resolves.
	if attrs, aerr := conn.FileAttributes(cctx, spec.Path); aerr == nil && attrs.ID == rootID {
		log.Warn("bucket root directory still exists after the delete; a retry of this create re-adopts it")
		return
	} else if aerr != nil && !notFound(aerr) {
		log.Warn("cannot confirm the bucket root directory was removed; keeping the create records", "err", aerr)
		return
	}
	d.pending.clear(key)
	d.clearCreateIntent(cctx, conn, spec)
	log.Info("rolled back failed create: removed the empty bucket root directory by file ID")
}

// importExistingBucket binds a pre-existing (brownfield) bucket to the claim
// without creating or reconfiguring anything. The returned handle is
// unmanaged: delete unregisters the bucket but always retains its data, and
// purge downgrades to retention, because the driver cannot prove it owns an
// imported root.
func (d *Driver) importExistingBucket(ctx context.Context, conn *qumulo.Connection, class config.Class) (*cosi.DriverCreateBucketResponse, error) {
	name := class.ExistingBucketName
	if err := naming.ValidateBucketName(name); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	b, err := conn.GetBucket(ctx, name)
	if err != nil {
		if notFound(err) {
			return nil, status.Errorf(codes.NotFound, "existingBucketName %q not found on cluster %s", name, class.Endpoint)
		}
		return nil, toStatus(err)
	}
	if b == nil || b.Path == "" {
		return nil, status.Errorf(codes.FailedPrecondition, "existing bucket %q has no filesystem root", name)
	}
	attrs, err := conn.FileAttributes(ctx, b.Path)
	if err != nil {
		return nil, toStatus(fmt.Errorf("resolve imported bucket root identity: %w", err))
	}
	if attrs.ID == "" {
		return nil, status.Errorf(codes.Internal, "imported bucket %q root %q has an empty file id", name, b.Path)
	}
	d.log.Info("imported existing bucket", "bucket", name, "path", b.Path)
	id := naming.BucketID{
		Endpoint:   conn.EndpointHost(),
		RESTPort:   conn.RESTPort(),
		BucketName: name,
		RootPath:   b.Path,
		RootFileID: attrs.ID,
		Managed:    false,
	}
	return &cosi.DriverCreateBucketResponse{
		BucketId:   id.String(),
		BucketInfo: s3BucketInfo(class),
	}, nil
}

func (d *Driver) createOK(conn *qumulo.Connection, class config.Class, name, root, rootFileID string) *cosi.DriverCreateBucketResponse {
	id := naming.BucketID{
		Endpoint:   conn.EndpointHost(),
		RESTPort:   conn.RESTPort(),
		BucketName: name,
		RootPath:   root,
		RootFileID: rootFileID,
		Managed:    true,
	}
	return &cosi.DriverCreateBucketResponse{
		BucketId:   id.String(),
		BucketInfo: s3BucketInfo(class),
	}
}

func s3BucketInfo(class config.Class) *cosi.Protocol {
	return &cosi.Protocol{
		Type: &cosi.Protocol_S3{
			S3: &cosi.S3{
				Region:           class.Region,
				SignatureVersion: cosi.S3SignatureVersion_S3V4,
			},
		},
	}
}

func (d *Driver) DriverDeleteBucket(ctx context.Context, req *cosi.DriverDeleteBucketRequest) (*cosi.DriverDeleteBucketResponse, error) {
	if req.GetBucketId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bucket_id is required")
	}
	id, err := naming.ParseBucketID(req.GetBucketId())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	contextPresent := len(req.GetDeleteContext()) > 0
	class, err := d.classFromCleanup(req.GetDeleteContext())
	if err != nil {
		return nil, toStatus(err)
	}
	class, err = bindClassToBucketID(class, id)
	if err != nil {
		return nil, err
	}
	conn, class, err := d.connect(ctx, class)
	if err != nil {
		return nil, err
	}

	name := id.BucketName
	if id.RootPath == "" || id.RootFileID == "" {
		// Legacy (pre-0.2.0) handle: only a mutable bucket name. Unregister
		// the bucket but always retain its data — the handle cannot prove
		// ownership of the root, and a same-name replacement must never lose
		// data through a stale handle. Convergent by design: absence is the
		// idempotent success case, so retried deletes terminate.
		if _, gerr := conn.GetBucket(ctx, name); gerr != nil {
			if notFound(gerr) {
				return &cosi.DriverDeleteBucketResponse{}, nil
			}
			return nil, toStatus(gerr)
		}
		d.log.Warn("deleting via legacy bucket handle: unregistering bucket and retaining its root directory", "bucket", name)
		if err := conn.DeleteBucket(ctx, name, false); err != nil && !notFound(err) {
			return nil, toStatus(err)
		}
		return &cosi.DriverDeleteBucketResponse{}, nil
	}

	contextIntent := intentFromClass(class)
	b, gerr := conn.GetBucket(ctx, name)
	if gerr != nil {
		if !notFound(gerr) {
			return nil, toStatus(gerr)
		}
		// Already unregistered. Only a purge can have work left (the
		// tree-delete after unregister), and with the ownership marker gone
		// together with the bucket, only an explicit purge context may
		// resume it. Anything less certain retains the data.
		if id.Managed && contextPresent && contextIntent == intentPurge {
			return d.resumePurge(ctx, conn, id)
		}
		if id.Managed && !contextPresent {
			d.log.Info("bucket already unregistered and no delete context; retaining any remaining root data", "bucket", name, "path", id.RootPath)
		}
		return &cosi.DriverDeleteBucketResponse{}, nil
	}

	// A q2/q3 handle binds destructive operations to the exact filesystem
	// object created for this bucket. If the bucket name or path was reused
	// after an earlier delete, do not touch the replacement.
	if !pathsMatch(b.Path, id.RootPath) {
		return nil, status.Errorf(codes.FailedPrecondition, "refusing delete for bucket %q: live root %q differs from recorded root %q", name, b.Path, id.RootPath)
	}
	rootGone := false
	attrs, aerr := conn.FileAttributes(ctx, b.Path)
	if aerr != nil {
		if !notFound(aerr) {
			return nil, toStatus(fmt.Errorf("verify bucket root identity before delete: %w", aerr))
		}
		rootGone = true
	} else if attrs.ID != id.RootFileID {
		return nil, status.Errorf(codes.FailedPrecondition, "refusing delete for bucket %q: live root file id %q differs from recorded id %q", name, attrs.ID, id.RootFileID)
	}

	intent := intentRetain
	if id.Managed {
		intent, err = d.resolveDeleteIntent(ctx, conn, id, contextPresent, contextIntent)
		if err != nil {
			return nil, err
		}
	}

	if rootGone {
		if err := conn.DeleteBucket(ctx, name, false); err != nil && !notFound(err) {
			return nil, toStatus(err)
		}
		return &cosi.DriverDeleteBucketResponse{}, nil
	}

	if intent == intentPurge {
		if err := validatePurgeRoot(b.Path); err != nil {
			return nil, err
		}
		d.log.Warn("purgeOnDelete: unregistering bucket and tree-deleting its root", "bucket", name, "path", b.Path)
		if err := conn.DeleteBucket(ctx, name, false); err != nil && !notFound(err) {
			return nil, toStatus(err)
		}
		if err := conn.TreeDelete(ctx, attrs.ID); err != nil {
			return nil, toStatus(err)
		}
		return &cosi.DriverDeleteBucketResponse{}, nil
	}

	deleteRoot := intent == intentDeleteEmpty
	if deleteRoot {
		if _, err := conn.AbortAllUploads(ctx, name); err != nil && !notFound(err) {
			d.log.Warn("abort uploads before delete", "bucket", name, "err", err)
		}
	}
	err = conn.DeleteBucket(ctx, name, deleteRoot)
	if err == nil || notFound(err) {
		return &cosi.DriverDeleteBucketResponse{}, nil
	}
	if api, ok := qumulo.AsAPIError(err); ok && api.IsNotEmpty() {
		if deleteRoot {
			// retry once after aborting MPUs
			if _, aerr := conn.AbortAllUploads(ctx, name); aerr == nil {
				if rerr := conn.DeleteBucket(ctx, name, true); rerr == nil || notFound(rerr) {
					return &cosi.DriverDeleteBucketResponse{}, nil
				}
			}
		}
		return nil, status.Errorf(codes.FailedPrecondition, "bucket %q root is not empty (or has in-progress uploads). Empty the bucket or set purgeOnDelete=true on the BucketClass. (%s)", name, api.Error())
	}
	return nil, toStatus(err)
}

// resolveDeleteIntent combines the durable ownership marker with the
// replayed delete context. When both exist the less destructive one wins;
// when neither exists, data is retained.
func (d *Driver) resolveDeleteIntent(ctx context.Context, conn *qumulo.Connection, id naming.BucketID, contextPresent bool, contextIntent deleteIntent) (deleteIntent, error) {
	pol, _, err := conn.GetBucketPolicy(ctx, id.BucketName)
	if err != nil {
		switch {
		case notFound(err):
			pol = &qumulo.Policy{}
		case errors.Is(err, qumulo.ErrPolicyMalformed):
			d.log.Warn("bucket policy is unreadable; ownership marker unavailable", "bucket", id.BucketName, "err", err)
			pol = &qumulo.Policy{}
		default:
			return intentRetain, toStatus(fmt.Errorf("read deletion intent for bucket %q: %w", id.BucketName, err))
		}
	}
	m, ok := parseOwnershipMarker(pol.ID())
	intent, source := intentRetain, "none"
	switch {
	case ok && (m.BucketName != id.BucketName || m.RootFileID != id.RootFileID):
		d.log.Warn("ownership marker does not match the bucket handle; retaining data", "bucket", id.BucketName, "markerBucket", m.BucketName, "markerRoot", m.RootFileID, "handleRoot", id.RootFileID)
		source = "marker-mismatch"
	case ok && contextPresent:
		intent, source = m.Intent, "marker+context"
		if m.Intent != contextIntent {
			intent = leastDestructive(m.Intent, contextIntent)
			source = "marker+context-disagree"
			d.log.Warn("delete context disagrees with the recorded deletion intent; using the less destructive one", "bucket", id.BucketName, "recorded", m.Intent, "context", contextIntent, "chosen", intent)
		}
	case ok:
		intent, source = m.Intent, "marker"
	case contextPresent:
		intent, source = contextIntent, "context"
	default:
		d.log.Warn("no recorded deletion intent and no delete context; unregistering and retaining data", "bucket", id.BucketName)
	}
	d.metrics.ObserveDeleteIntent(string(intent), source)
	return intent, nil
}

// resumePurge finishes a purge whose unregister already happened. The
// handle's immutable root path and file id bind the tree-delete to the
// exact object the driver created.
func (d *Driver) resumePurge(ctx context.Context, conn *qumulo.Connection, id naming.BucketID) (*cosi.DriverDeleteBucketResponse, error) {
	if err := validatePurgeRoot(id.RootPath); err != nil {
		return nil, err
	}
	attrs, aerr := conn.FileAttributes(ctx, id.RootPath)
	if aerr != nil {
		if notFound(aerr) {
			// The earlier tree-delete completed (possibly after its
			// response was lost). The retry is now complete.
			return &cosi.DriverDeleteBucketResponse{}, nil
		}
		return nil, toStatus(aerr)
	}
	if attrs.ID != id.RootFileID {
		return nil, status.Errorf(codes.FailedPrecondition, "refusing resumed purge for bucket %q: root %q now has file id %q, expected %q", id.BucketName, id.RootPath, attrs.ID, id.RootFileID)
	}
	d.log.Warn("purgeOnDelete: resuming tree-delete after bucket unregister", "bucket", id.BucketName, "path", id.RootPath, "fileID", id.RootFileID)
	if err := conn.TreeDelete(ctx, id.RootFileID); err != nil {
		return nil, toStatus(err)
	}
	return &cosi.DriverDeleteBucketResponse{}, nil
}

func validatePurgeRoot(root string) error {
	if strings.TrimRight(root, "/") == "" {
		return status.Errorf(codes.FailedPrecondition, "refusing purgeOnDelete: bucket root %q is the filesystem root", root)
	}
	if !strings.HasPrefix(root, "/") {
		return status.Errorf(codes.FailedPrecondition, "refusing purgeOnDelete: bucket root %q is not an absolute filesystem path", root)
	}
	return nil
}

func (d *Driver) DriverGrantBucketAccess(ctx context.Context, req *cosi.DriverGrantBucketAccessRequest) (*cosi.DriverGrantBucketAccessResponse, error) {
	if req.GetBucketId() == "" || req.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "bucket_id and name are required")
	}
	switch req.GetAuthenticationType() {
	case cosi.AuthenticationType_Key:
		// ok
	case cosi.AuthenticationType_IAM:
		return nil, status.Error(codes.Unimplemented, "IAM authentication is not supported; use authenticationType: Key")
	default:
		return nil, status.Error(codes.InvalidArgument, "authentication_type must be Key (IAM is not implemented)")
	}

	id, err := naming.ParseBucketID(req.GetBucketId())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	class, err := d.classFrom(req.GetParameters())
	if err != nil {
		return nil, toStatus(err)
	}
	class, err = bindClassToBucketID(class, id)
	if err != nil {
		return nil, err
	}
	conn, class, err := d.connect(ctx, class)
	if err != nil {
		return nil, err
	}
	var root string
	if id.RootPath == "" || id.RootFileID == "" {
		// Legacy (pre-0.2.0) handle: no immutable root identity recorded.
		// Fall back to the live-proven 0.1.0 behavior and grant against the
		// bucket's currently registered root, resolved by name, so upgraded
		// installs keep working. New handles get the verified path below.
		b, gerr := conn.GetBucket(ctx, id.BucketName)
		if gerr != nil {
			return nil, toStatus(gerr)
		}
		if b == nil || b.Path == "" {
			return nil, status.Errorf(codes.FailedPrecondition, "bucket %q has no filesystem root", id.BucketName)
		}
		root = b.Path
		d.log.Warn("granting via legacy bucket handle; root resolved by name", "bucket", id.BucketName, "path", root)
	} else {
		root, err = verifiedBucketRoot(ctx, conn, id)
		if err != nil {
			return nil, err
		}
	}

	username := naming.Username(req.GetBucketId(), req.GetName())
	unlock, err := objectLocks.Lock(ctx, accessLockKey(conn, username))
	if err != nil {
		return nil, toStatus(err)
	}
	defer unlock()

	pass, err := randomPassword()
	if err != nil {
		return nil, toStatus(err)
	}
	local, err := conn.CreateUser(ctx, username, pass)
	if err != nil && !alreadyExists(err) {
		return nil, toStatus(fmt.Errorf("create local user %s: %w", username, err))
	}
	if local == nil || local.ID == "" {
		local, err = conn.GetUserByName(ctx, username)
		if err != nil {
			return nil, toStatus(fmt.Errorf("lookup local user %s: %w", username, err))
		}
	}

	key, err := d.issueAccessKey(ctx, conn, username, local.ID)
	if err != nil {
		return nil, err
	}
	grantComplete := false
	defer func() {
		if !grantComplete {
			// Only the key minted by this attempt is removed: earlier keys
			// may already be stored in the consumer Secret.
			cleanupCtx, cleanupCancel := accessKeyCleanupContext(ctx)
			defer cleanupCancel()
			if cleanupErr := conn.DeleteAccessKey(cleanupCtx, key.AccessKeyID); cleanupErr != nil && !notFound(cleanupErr) {
				d.log.Error("clean up access key after failed grant", "user", username, "access_key_prefix", naming.AccessKeyPrefix(key.AccessKeyID), "err", cleanupErr)
			}
		}
	}()

	sid := naming.PolicySID(username)
	err = conn.MutateBucketPolicy(ctx, id.BucketName, func(p *qumulo.Policy) error {
		return policy.UpsertStatement(p, sid, local.ID, class.AccessMode, id.BucketName)
	})
	if err != nil {
		return nil, toStatus(fmt.Errorf("upsert bucket policy: %w", err))
	}

	grantResult, err := conn.GrantDirectoryAccess(ctx, root, local.ID, class.AccessMode, class.ACLFallbackChmod)
	if err != nil {
		return nil, toStatus(fmt.Errorf("grant filesystem access on %s: %w", root, err))
	}

	if err := ctx.Err(); err != nil {
		// The caller is gone, so this response (and its one-time secret)
		// can never be delivered. Retire the new key instead of stranding an
		// unknown active credential.
		return nil, toStatus(err)
	}

	acct := naming.AccountID{
		Endpoint:     conn.BaseURL(),
		Username:     username,
		AccessKeyPfx: naming.AccessKeyPrefix(key.AccessKeyID),
		AuthID:       local.ID,
		RestoreMode:  grantResult.RestoreMode,
	}
	s3ep := naming.S3Endpoint(class.Endpoint, class.S3Port)
	d.log.Info("granted bucket access", "bucket", id.BucketName, "user", username, "mode", class.AccessMode, "endpoint", s3ep)
	grantComplete = true

	return &cosi.DriverGrantBucketAccessResponse{
		AccountId: acct.String(),
		Credentials: map[string]*cosi.CredentialDetails{
			naming.S3ProtocolKey: {
				Secrets: map[string]string{
					naming.SecretAccessKeyID:     key.AccessKeyID,
					naming.SecretAccessSecretKey: key.SecretAccessKey,
					naming.SecretEndpoint:        s3ep,
					naming.SecretRegion:          class.Region,
				},
			},
		},
	}, nil
}

func accessLockKey(conn *qumulo.Connection, username string) string {
	return "access\x00" + conn.ClusterKey() + "\x00" + username
}

// issueAccessKey mints a key for a (possibly replayed) grant without ever
// deleting the key a consumer may already hold.
//
// The COSI sidecar creates the consumer Secret only when it is absent and
// then records status; a replayed Grant (lost response, status-update
// conflict, sidecar restart) gets a new key whose secret the sidecar
// discards, while the Secret keeps the key from the first delivered
// response. Rotating every existing key on replay, as earlier versions did,
// therefore revoked the credential the workload was actually using.
//
// Core allows two keys per user, so at the limit the oldest key (the one
// the Secret was written from) is kept and only newer, undelivered replay
// keys are retired. If key creation fails, only keys that did not exist
// before this attempt are removed.
func (d *Driver) issueAccessKey(ctx context.Context, conn *qumulo.Connection, username, authID string) (*qumulo.AccessKey, error) {
	existing, err := conn.ListAccessKeysByOwner(ctx, username, authID)
	if err != nil && !notFound(err) {
		return nil, toStatus(fmt.Errorf("list access keys for %s: %w", username, err))
	}
	keep, retire := partitionReplayKeys(existing)
	for _, k := range retire {
		d.log.Info("retiring undelivered replay access key to stay under the per-user limit", "user", username, "access_key_prefix", naming.AccessKeyPrefix(k.AccessKeyID))
		if err := conn.DeleteAccessKey(ctx, k.AccessKeyID); err != nil && !notFound(err) {
			return nil, toStatus(fmt.Errorf("retire replay access key: %w", err))
		}
	}
	keepIDs := map[string]struct{}{}
	for _, k := range keep {
		keepIDs[k.AccessKeyID] = struct{}{}
	}
	sweep := func(reason string, minted string) {
		cleanupCtx, cancel := accessKeyCleanupContext(ctx)
		defer cancel()
		if minted != "" {
			if err := conn.DeleteAccessKey(cleanupCtx, minted); err != nil && !notFound(err) {
				d.log.Error("clean up access key", "reason", reason, "user", username, "err", err)
			}
		}
		// A transport error can arrive after Core committed the POST but
		// before its one-time secret reached us: remove any key that did not
		// exist before this attempt.
		keys, err := conn.ListAccessKeysByOwner(cleanupCtx, username, authID)
		if err != nil && !notFound(err) {
			d.log.Error("list access keys for cleanup", "reason", reason, "user", username, "err", err)
			return
		}
		for _, k := range keys {
			if _, ok := keepIDs[k.AccessKeyID]; ok {
				continue
			}
			if err := conn.DeleteAccessKey(cleanupCtx, k.AccessKeyID); err != nil && !notFound(err) {
				d.log.Error("clean up access key", "reason", reason, "user", username, "access_key_prefix", naming.AccessKeyPrefix(k.AccessKeyID), "err", err)
			}
		}
	}
	key, err := conn.CreateAccessKey(ctx, qumulo.Identity{AuthID: authID})
	if err != nil {
		sweep("failed create", "")
		return nil, toStatus(fmt.Errorf("create access key: %w", err))
	}
	if key == nil || key.AccessKeyID == "" || key.SecretAccessKey == "" {
		minted := ""
		if key != nil {
			minted = key.AccessKeyID
		}
		sweep("incomplete create response", minted)
		return nil, status.Error(codes.Internal, "Qumulo returned an incomplete access key")
	}
	return key, nil
}

// partitionReplayKeys decides which existing keys survive a replayed grant.
// Below the per-user limit nothing is retired. At the limit the oldest key
// is kept (ordered by creation_time when every key has a parseable one,
// otherwise by Core's listing order, which is creation order).
func partitionReplayKeys(existing []qumulo.AccessKey) (keep, retire []qumulo.AccessKey) {
	if len(existing) < maxAccessKeysPerUser {
		return existing, nil
	}
	ordered := append([]qumulo.AccessKey(nil), existing...)
	times := make([]time.Time, len(ordered))
	allTimed := true
	for i, k := range ordered {
		t, err := time.Parse(time.RFC3339Nano, k.CreationTime)
		if err != nil {
			allTimed = false
			break
		}
		times[i] = t
	}
	if allTimed {
		idx := make([]int, len(ordered))
		for i := range idx {
			idx[i] = i
		}
		sort.SliceStable(idx, func(a, b int) bool { return times[idx[a]].Before(times[idx[b]]) })
		sorted := make([]qumulo.AccessKey, len(ordered))
		for i, j := range idx {
			sorted[i] = ordered[j]
		}
		ordered = sorted
	}
	return ordered[:1], ordered[1:]
}

func verifiedBucketRoot(ctx context.Context, conn *qumulo.Connection, id naming.BucketID) (string, error) {
	b, err := conn.GetBucket(ctx, id.BucketName)
	if err != nil {
		return "", toStatus(err)
	}
	if b == nil || b.Path == "" {
		return "", status.Errorf(codes.FailedPrecondition, "bucket %q has no filesystem root", id.BucketName)
	}
	if id.RootPath == "" || id.RootFileID == "" {
		return "", status.Errorf(codes.FailedPrecondition, "legacy bucket_id for bucket %q lacks immutable root identity", id.BucketName)
	}
	if !pathsMatch(b.Path, id.RootPath) {
		return "", status.Errorf(codes.FailedPrecondition, "bucket %q root %q differs from recorded root %q", id.BucketName, b.Path, id.RootPath)
	}
	attrs, err := conn.FileAttributes(ctx, b.Path)
	if err != nil {
		return "", toStatus(err)
	}
	if attrs.ID != id.RootFileID {
		return "", status.Errorf(codes.FailedPrecondition, "bucket %q root file id %q differs from recorded id %q", id.BucketName, attrs.ID, id.RootFileID)
	}
	return b.Path, nil
}

func (d *Driver) DriverRevokeBucketAccess(ctx context.Context, req *cosi.DriverRevokeBucketAccessRequest) (*cosi.DriverRevokeBucketAccessResponse, error) {
	if req.GetBucketId() == "" || req.GetAccountId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bucket_id and account_id are required")
	}
	bid, err := naming.ParseBucketID(req.GetBucketId())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	aid, err := naming.ParseAccountID(req.GetAccountId())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	class, err := d.classFromCleanup(req.GetRevokeAccessContext())
	if err != nil {
		return nil, toStatus(err)
	}
	class, err = bindClassToBucketID(class, bid)
	if err != nil {
		return nil, err
	}
	if !sameClusterEndpoint(aid.Endpoint, bid.RESTPort, bid.Endpoint, bid.RESTPort) {
		return nil, status.Errorf(codes.InvalidArgument, "account_id endpoint %q does not match bucket_id endpoint %q:%s", aid.Endpoint, bid.Endpoint, bid.RESTPort)
	}
	conn, _, err := d.connect(ctx, class)
	if err != nil {
		return nil, err
	}
	unlock, err := objectLocks.Lock(ctx, accessLockKey(conn, aid.Username))
	if err != nil {
		return nil, toStatus(err)
	}
	defer unlock()
	if bid.RootPath == "" || bid.RootFileID == "" || aid.AuthID == "" {
		return d.revokeLegacy(ctx, conn, bid, aid)
	}

	// q2 account IDs bind revocation to the immutable auth identity. A local
	// username can be deleted and recreated; a delayed revoke must never
	// delete the replacement user's keys, policy, ACE, or identity.
	authID := aid.AuthID
	var targetUser *qumulo.LocalUser
	liveUser, uerr := conn.GetUserByName(ctx, aid.Username)
	if uerr == nil && liveUser != nil {
		if liveUser.ID == authID {
			targetUser = liveUser
		} else {
			d.log.Warn("revoke found a replacement user with the same name; leaving it untouched", "user", aid.Username, "recordedAuthID", authID, "liveAuthID", liveUser.ID)
		}
	} else if uerr != nil && !notFound(uerr) {
		// An inconclusive identity lookup must not be treated as a missing
		// user: doing so can delete policy/keys while silently skipping the
		// filesystem ACE, leaving access behind with no retryable owner.
		return nil, toStatus(fmt.Errorf("lookup local user %s for revoke: %w", aid.Username, uerr))
	}

	keys, err := conn.ListAccessKeysByOwner(ctx, aid.Username, authID)
	if err != nil && !notFound(err) {
		return nil, toStatus(err)
	}
	for _, k := range keys {
		if err := conn.DeleteAccessKey(ctx, k.AccessKeyID); err != nil && !notFound(err) {
			return nil, toStatus(err)
		}
	}

	// Resolve the bucket/root before touching bucket-scoped authorization.
	// q2 handles require both path and file-id to match; if the name or path
	// has been reused, cleanup continues for the old credentials but leaves
	// the replacement bucket untouched.
	policyTarget := true
	root := ""
	if bid.RootPath != "" && bid.RootFileID != "" {
		root = bid.RootPath
		b, gerr := conn.GetBucket(ctx, bid.BucketName)
		if gerr != nil {
			if notFound(gerr) {
				policyTarget = false
			} else {
				return nil, toStatus(gerr)
			}
		} else if b == nil || !pathsMatch(b.Path, bid.RootPath) {
			policyTarget = false
		}
		attrs, aerr := conn.FileAttributes(ctx, bid.RootPath)
		if aerr != nil {
			if notFound(aerr) {
				root = ""
				policyTarget = false
			} else {
				return nil, toStatus(aerr)
			}
		} else if attrs.ID != bid.RootFileID {
			root = ""
			policyTarget = false
			d.log.Warn("revoke found a replacement filesystem object; leaving its policy and ACL untouched", "bucket", bid.BucketName, "path", bid.RootPath, "recordedFileID", bid.RootFileID, "liveFileID", attrs.ID)
		}
	}

	if policyTarget {
		sid := naming.PolicySID(aid.Username)
		if err := conn.MutateBucketPolicy(ctx, bid.BucketName, func(p *qumulo.Policy) error {
			policy.RemoveStatementForAuthID(p, sid, authID)
			return nil
		}); err != nil && !notFound(err) {
			return nil, toStatus(err)
		}
	}

	if authID != "" && root != "" {
		if err := conn.RevokeDirectoryAccess(ctx, root, authID); err != nil && !notFound(err) {
			// Keep the user until the ACE is gone. Returning an error makes the
			// sidecar retry the otherwise-idempotent key and policy cleanup.
			return nil, toStatus(fmt.Errorf("revoke filesystem ACE for %s on %s: %w", aid.Username, root, err))
		}
		if aid.RestoreMode != "" {
			if err := conn.PatchFileMode(ctx, root, aid.RestoreMode); err != nil && !notFound(err) {
				return nil, toStatus(fmt.Errorf("restore filesystem mode %s on %s: %w", aid.RestoreMode, root, err))
			}
		}
	}

	if targetUser != nil && naming.IsDriverUser(aid.Username) {
		if err := conn.DeleteUserByID(ctx, targetUser.ID); err != nil && !notFound(err) {
			return nil, toStatus(err)
		}
	}
	d.log.Info("revoked bucket access", "bucket", bid.BucketName, "user", aid.Username)
	return &cosi.DriverRevokeBucketAccessResponse{}, nil
}

// revokeLegacy converges revocation for pre-0.2.0 handles that lack
// immutable identities, using the same name-scoped best-effort cleanup the
// 0.1.0 driver performed live. Every step treats "already gone" as success
// so the sidecar's retries terminate. Usernames are deterministic per
// (bucket_id, access name), so name-scoped deletion cannot hit a grant made
// through a different handle.
func (d *Driver) revokeLegacy(ctx context.Context, conn *qumulo.Connection, bid naming.BucketID, aid naming.AccountID) (*cosi.DriverRevokeBucketAccessResponse, error) {
	user, uerr := conn.GetUserByName(ctx, aid.Username)
	if uerr != nil && !notFound(uerr) {
		return nil, toStatus(fmt.Errorf("lookup local user %s for legacy revoke: %w", aid.Username, uerr))
	}
	if user != nil {
		keys, kerr := conn.ListAccessKeysByOwner(ctx, aid.Username, user.ID)
		if kerr != nil && !notFound(kerr) {
			return nil, toStatus(kerr)
		}
		for _, k := range keys {
			if err := conn.DeleteAccessKey(ctx, k.AccessKeyID); err != nil && !notFound(err) {
				return nil, toStatus(err)
			}
		}
	}
	b, gerr := conn.GetBucket(ctx, bid.BucketName)
	if gerr != nil && !notFound(gerr) {
		return nil, toStatus(gerr)
	}
	if gerr == nil && b != nil {
		sid := naming.PolicySID(aid.Username)
		if err := conn.MutateBucketPolicy(ctx, bid.BucketName, func(p *qumulo.Policy) error {
			policy.RemoveStatement(p, sid)
			return nil
		}); err != nil && !notFound(err) {
			return nil, toStatus(err)
		}
		if user != nil && b.Path != "" {
			if err := conn.RevokeDirectoryAccess(ctx, b.Path, user.ID); err != nil && !notFound(err) {
				return nil, toStatus(fmt.Errorf("revoke filesystem ACE for %s on %s: %w", aid.Username, b.Path, err))
			}
		}
	}
	if user != nil && naming.IsDriverUser(aid.Username) {
		if err := conn.DeleteUserByID(ctx, user.ID); err != nil && !notFound(err) {
			return nil, toStatus(err)
		}
	}
	d.log.Info("revoked bucket access via legacy handle", "bucket", bid.BucketName, "user", aid.Username)
	return &cosi.DriverRevokeBucketAccessResponse{}, nil
}

const accessKeyCleanupTimeout = 30 * time.Second

func accessKeyCleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), accessKeyCleanupTimeout)
}

func (d *Driver) ensureFeatures(ctx context.Context, conn *qumulo.Connection, class config.Class) error {
	rev, err := conn.Version(ctx)
	if err != nil {
		return err
	}
	need := map[string]bool{}
	if class.ObjectLockEnabled {
		need[qumulo.FeatureObjectLock] = true
		need[qumulo.FeatureVersioning] = true
	}
	if class.Versioning == "Enabled" || class.Versioning == "Suspended" {
		need[qumulo.FeatureVersioning] = true
	}
	for feat := range need {
		ok, min, err := qumulo.Supports(rev, feat)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: class requests %s, which requires Qumulo Core %s (cluster is %s)", qumulo.ErrFeatureUnsupported, feat, min, rev)
		}
	}
	return nil
}

func notFound(err error) bool {
	if api, ok := qumulo.AsAPIError(err); ok {
		return api.IsNotFound()
	}
	return false
}

func alreadyExists(err error) bool {
	if api, ok := qumulo.AsAPIError(err); ok {
		return api.IsAlreadyExists()
	}
	return false
}

// definitiveRejection reports a create failure that proves nothing was
// committed (a client error other than a conflict).
func definitiveRejection(err error) bool {
	api, ok := qumulo.AsAPIError(err)
	if !ok {
		return false
	}
	return api.StatusCode >= 400 && api.StatusCode < 500 && api.StatusCode != http.StatusConflict && api.StatusCode != http.StatusTooManyRequests
}

func classPrivateUnsupported(err error) bool {
	if api, ok := qumulo.AsAPIError(err); ok {
		if api.StatusCode == http.StatusBadRequest || api.ErrorClass == qumulo.ErrClassRESTInvalidRequest {
			msg := strings.ToLower(api.Description + " " + api.ErrorClass)
			return strings.Contains(msg, "private") || strings.Contains(msg, "unknown field") || strings.Contains(msg, "unexpected")
		}
	}
	return false
}

func pathsMatch(a, b string) bool {
	return strings.TrimRight(a, "/") == strings.TrimRight(b, "/")
}

func bindClassToBucketID(class config.Class, id naming.BucketID) (config.Class, error) {
	if class.Endpoint == "" {
		class.Endpoint = id.Endpoint
	}
	if class.RESTPort == "" {
		class.RESTPort = id.RESTPort
	}
	if !sameClusterEndpoint(class.Endpoint, class.RESTPort, id.Endpoint, id.RESTPort) {
		return class, status.Errorf(codes.InvalidArgument, "class endpoint %q:%s does not match bucket_id endpoint %q:%s", class.Endpoint, class.RESTPort, id.Endpoint, id.RESTPort)
	}
	return class, nil
}

func sameClusterEndpoint(got, gotDefaultPort, want, wantPort string) bool {
	gotHost, gotPort := naming.HostPort(got, gotDefaultPort)
	wantHost, resolvedWantPort := naming.HostPort(want, wantPort)
	return strings.EqualFold(strings.TrimSuffix(gotHost, "."), strings.TrimSuffix(wantHost, ".")) && gotPort == resolvedWantPort
}

func randomPassword() (string, error) {
	var b [18]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	// Core 7.9.2.2 requires 3 of: lower, upper, digit, special.
	// Hex alone is only lower+digit and is rejected.
	return "Aa1!" + hex.EncodeToString(b[:]), nil
}
