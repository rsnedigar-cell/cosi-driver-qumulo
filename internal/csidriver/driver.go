package csidriver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/journal"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

const defaultVolumeBytes = int64(1 << 30)

// Driver serves CSI Identity, Controller, and Node RPCs. Deployments normally
// run controller and node modes separately, but all mode is useful in tests.
type Driver struct {
	csi.UnimplementedIdentityServer
	csi.UnimplementedControllerServer
	csi.UnimplementedNodeServer

	cfg         Config
	connector   backendConnector
	mounter     mounter
	log         *slog.Logger
	createMu    sync.Mutex
	creates     map[string]*createNameLock
	pending     map[string]string
	targetMu    sync.Mutex
	targets     map[string]*nodeTargetLock
	metrics     *csiMetrics
	enterprise  *enterpriseRuntime
	floatingIPs *FloatingIPSelector
	// snapshotFences is unscoped; operations use the ForArray view of the array
	// named by the signed handle.
	snapshotFences *SnapshotFenceManager

	showbackMu      sync.Mutex
	showbackVolumes map[string]showbackVolumeContribution

	handleMu      sync.Mutex
	handleRecords map[string]recordedVolumeHandle

	restoreMu sync.Mutex
	restores  map[string]*restoreJob
	// restoreToken identifies this process as the owner of restore claims;
	// restoreSeen and restoreFailures are this process's observations of
	// foreign owned claims and of recent permanent restore failures.
	restoreToken    string
	restoreSeen     map[string]restoreObservation
	restoreFailures map[string]restoreFailure
	// restoreLeaseDuration, restoreRenewInterval and restoreWriteWindow
	// time restore claim ownership (restore_owner.go). They are fields so
	// tests can shorten them.
	restoreLeaseDuration time.Duration
	restoreRenewInterval time.Duration
	restoreWriteWindow   time.Duration
	// snapshotDeletePoll and snapshotDeleteWait bound how long DeleteSnapshot
	// waits for an accepted (202) deletion to finish before asking the CO to
	// retry. They are fields so tests can shorten them.
	snapshotDeletePoll time.Duration
	snapshotDeleteWait time.Duration
	// unmountStageTimeout and unmountLazyTimeout bound one stage of the
	// NodeUnpublishVolume unmount ladder. Zero uses the defaults.
	unmountStageTimeout time.Duration
	unmountLazyTimeout  time.Duration
}

type createNameLock struct {
	mu   sync.Mutex
	refs int
}

type nodeTargetLock struct {
	// token is a one-slot semaphore used instead of a mutex so acquisition
	// can respect the RPC context. refs is guarded by Driver.targetMu.
	token              chan struct{}
	refs               int
	publishFingerprint string
}

// recordedVolumeHandle remembers the volume ID issued for an existing
// volume so CreateVolume retries remain idempotent across handle-key rotation
// while the previous key is still retained for verification.
type recordedVolumeHandle struct {
	VolumeID string `json:"volumeId"`
	KeyID    string `json:"keyId,omitempty"`
}

func New(cfg Config, log *slog.Logger) *Driver {
	d, err := NewWithEnterpriseOptions(cfg, log, EnterpriseOptions{})
	if err != nil {
		// Keep the historical no-error constructor for cmd and tests. The error
		// is retained on the driver and returned by ListenAndServe before any
		// socket is opened; Probe also reports not-ready.
		if d != nil && d.log != nil {
			d.log.Error("CSI enterprise initialization failed", "err", err)
		}
	}
	return d
}

// NewWithEnterpriseOptions constructs a driver with explicitly supplied
// enterprise dependencies. It is the fallible constructor embedders and cmd
// wiring can use when they want initialization errors returned directly.
func NewWithEnterpriseOptions(cfg Config, log *slog.Logger, opts EnterpriseOptions) (*Driver, error) {
	if log == nil {
		log = slog.Default()
	}
	metrics := newCSIMetrics()
	var connector backendConnector
	if cfg.MultiArrayEnabled {
		multi := newTrustedArrayConnector(cfg, log)
		multi.metrics = metrics
		connector = multi
	} else {
		single := newQumuloConnector(cfg, log)
		single.metrics = metrics
		connector = single
	}
	d := &Driver{
		cfg:           cfg,
		connector:     connector,
		mounter:       newPlatformMounter(),
		log:           log,
		creates:       map[string]*createNameLock{},
		pending:       map[string]string{},
		targets:       map[string]*nodeTargetLock{},
		metrics:       metrics,
		handleRecords: map[string]recordedVolumeHandle{},
		restores:      map[string]*restoreJob{},

		restoreToken:         newRestoreOwnerToken(),
		restoreSeen:          map[string]restoreObservation{},
		restoreFailures:      map[string]restoreFailure{},
		restoreLeaseDuration: defaultRestoreLeaseDuration,
		restoreRenewInterval: defaultRestoreRenewInterval,
		restoreWriteWindow:   defaultRestoreWriteWindow,

		snapshotDeletePoll: 500 * time.Millisecond,
		snapshotDeleteWait: 15 * time.Second,
	}
	d.enterprise = newEnterpriseRuntime(d, opts)
	if len(cfg.FloatingIPs) > 0 {
		var selectorOptions []any
		if d.controllerEnabled() && strings.TrimSpace(cfg.StateDir) != "" {
			selectorOptions = append(selectorOptions, WithFloatingIPSelectionFile(filepath.Join(cfg.StateDir, "floating-ip-selections.json")))
		}
		selector, err := NewFloatingIPSelector(cfg.FloatingIPs, selectorOptions...)
		if err != nil && d.enterprise.initErr == nil {
			d.enterprise.initErr = err
		}
		d.floatingIPs = selector
	}
	fenceStore := opts.SnapshotFenceStore
	if fenceStore == nil && d.controllerEnabled() && strings.TrimSpace(cfg.StateDir) != "" {
		store, err := NewFileFenceStore(filepath.Join(cfg.StateDir, "snapshot-fences"))
		if err != nil {
			if d.enterprise.initErr == nil {
				d.enterprise.initErr = err
			}
		} else {
			fenceStore = store
		}
	}
	if fenceStore != nil {
		d.snapshotFences = NewSnapshotFenceManager(&driverSnapshotFenceStore{SnapshotFenceStore: fenceStore})
	}
	if d.enterprise.journalStore != nil {
		d.configureJournalReconciler()
	}
	if opts.CapacityProbe != nil {
		d.SetClusterCapacityProbe(opts.CapacityProbe)
	} else if cfg.CapacityProbeEnabled && d.controllerEnabled() {
		d.SetClusterCapacityProbe(newQumuloClusterCapacityProbe(d))
	}
	if cfg.ShowbackEnabled {
		d.ShowbackCollector()
	}
	return d, d.enterprise.initErr
}

func (d *Driver) GetPluginInfo(context.Context, *csi.GetPluginInfoRequest) (*csi.GetPluginInfoResponse, error) {
	if strings.TrimSpace(d.cfg.Name) == "" {
		return nil, status.Error(codes.Unavailable, "CSI driver name is not configured")
	}
	return &csi.GetPluginInfoResponse{Name: d.cfg.Name, VendorVersion: d.cfg.Version}, nil
}

func (d *Driver) GetPluginCapabilities(context.Context, *csi.GetPluginCapabilitiesRequest) (*csi.GetPluginCapabilitiesResponse, error) {
	caps := []*csi.PluginCapability{}
	if d.controllerEnabled() {
		caps = append(caps,
			&csi.PluginCapability{Type: &csi.PluginCapability_Service_{Service: &csi.PluginCapability_Service{Type: csi.PluginCapability_Service_CONTROLLER_SERVICE}}},
			&csi.PluginCapability{Type: &csi.PluginCapability_VolumeExpansion_{VolumeExpansion: &csi.PluginCapability_VolumeExpansion{Type: csi.PluginCapability_VolumeExpansion_ONLINE}}},
		)
	}
	return &csi.GetPluginCapabilitiesResponse{Capabilities: caps}, nil
}

func (d *Driver) Probe(context.Context, *csi.ProbeRequest) (*csi.ProbeResponse, error) {
	ready := strings.TrimSpace(d.cfg.Name) != "" && strings.TrimSpace(d.cfg.Address) != ""
	if d.enterprise != nil && d.enterprise.initErr != nil {
		ready = false
	}
	if d.controllerEnabled() {
		ready = ready && len(d.cfg.HandleKey) >= 32 && strings.TrimSpace(d.cfg.Endpoint) != ""
	}
	if d.nodeEnabled() {
		ready = ready && strings.TrimSpace(d.cfg.NodeID) != ""
	}
	return &csi.ProbeResponse{Ready: wrapperspb.Bool(ready)}, nil
}

func (d *Driver) CreateVolume(ctx context.Context, req *csi.CreateVolumeRequest) (*csi.CreateVolumeResponse, error) {
	return runJournaled(ctx, d, journal.OpCreateVolume, req.GetName(), "", req, func(ctx context.Context) (*csi.CreateVolumeResponse, error) {
		return d.createVolume(ctx, req)
	})
}

func (d *Driver) resolveCreateVolumeIdentity(ctx context.Context, req *csi.CreateVolumeRequest, opts *volumeOptions) error {
	resolver := d.namespaceIdentityResolver()
	if resolver == nil {
		if d.cfg.ShowbackEnabled {
			namespace := strings.TrimSpace(req.GetParameters()["csi.storage.k8s.io/pvc/namespace"])
			if namespace != "" {
				if err := validateNamespaceName(namespace); err != nil {
					return status.Error(codes.InvalidArgument, "showback namespace metadata is invalid: "+err.Error())
				}
				opts.ShowbackNamespace = namespace
			}
		}
		return nil
	}
	if opts.MountPath != "" {
		return status.Error(codes.InvalidArgument, "namespace identity requires per-volume provisioning; shared-subdirectory exports have a different identity boundary")
	}
	params := req.GetParameters()
	namespace := strings.TrimSpace(params["csi.storage.k8s.io/pvc/namespace"])
	if namespace == "" {
		return status.Error(codes.InvalidArgument, "namespace identity requires csi.storage.k8s.io/pvc/namespace metadata")
	}
	namespaceUID := firstNonEmpty(
		params["csi.storage.k8s.io/pvc/namespaceUID"],
		params["csi.storage.k8s.io/pvc/namespace/uid"],
	)
	plan, err := resolver.ResolveVolumeMountGroupWithUID(ctx, namespace, namespaceUID, "", opts.Protocol)
	if err != nil {
		return status.Error(codes.FailedPrecondition, "resolve namespace mount identity: "+err.Error())
	}
	opts.Namespace = plan.Namespace
	opts.NamespaceUID = plan.NamespaceUID
	opts.Identity = plan
	opts.DirectoryMode = plan.DirectoryMode
	if opts.Protocol == protocolSMB {
		opts.SMBTrustee = plan.SMBTrustee
		opts.SMBAllowAllUsers = false
		opts.SMBFileMode = plan.FileMode
	}
	return nil
}

func configureVolumeDirectory(ctx context.Context, backend storageBackend, fsPath, id, legacyMode string, plan *MountIdentityPlan) (*qumulo.FileAttributes, error) {
	if plan == nil {
		return backend.SetDirectoryMode(ctx, fsPath, id, legacyMode)
	}
	identityBackend, ok := backend.(directoryIdentityBackend)
	if !ok {
		return nil, fmt.Errorf("storage backend cannot apply namespace directory ownership")
	}
	return identityBackend.SetDirectoryIdentity(ctx, fsPath, id, *plan)
}

func (d *Driver) createVolume(ctx context.Context, req *csi.CreateVolumeRequest) (response *csi.CreateVolumeResponse, returnErr error) {
	if !d.controllerEnabled() {
		return nil, status.Error(codes.Unimplemented, "controller service is disabled")
	}
	if strings.TrimSpace(req.GetName()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume name is required")
	}
	unlock := d.lockCreateName("name\x00" + req.GetName())
	defer unlock()
	var sourceSnap *snapshotHandle
	if src := req.GetVolumeContentSource(); src != nil {
		snapSrc := src.GetSnapshot()
		if snapSrc == nil || strings.TrimSpace(snapSrc.GetSnapshotId()) == "" {
			return nil, status.Error(codes.InvalidArgument, "volume cloning is not supported; snapshot sources are required")
		}
		if !d.cfg.SnapshotsEnabled {
			return nil, status.Error(codes.InvalidArgument, "snapshot restore is disabled in this driver (QUMULO_CSI_SNAPSHOTS_ENABLED=false)")
		}
		decoded, err := decodeSnapshotHandle(snapSrc.GetSnapshotId(), d.cfg)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		sourceSnap = &decoded
	}
	opts, err := parseVolumeOptions(d.cfg, req.GetName(), req.GetParameters())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := d.resolveCreateVolumeIdentity(ctx, req, &opts); err != nil {
		return nil, err
	}
	if d.floatingIPs != nil {
		selected, err := d.floatingIPs.Select(req.GetName())
		if err != nil {
			return nil, status.Error(codes.Unavailable, err.Error())
		}
		opts.Server = selected
	}
	if sourceSnap != nil {
		if !sameEndpoint(sourceSnap.Endpoint, opts.Endpoint) || sourceSnap.RESTPort != opts.RESTPort ||
			sourceSnap.ArrayID != opts.ArrayID || sourceSnap.TenantID != opts.TenantID {
			return nil, status.Error(codes.InvalidArgument, "snapshot source and destination must name the same trusted array and tenant")
		}
		// Bind the canonical source identity into the immutable specification
		// before any lookup or mutation: a retry naming a different snapshot,
		// or no snapshot, now conflicts with the existing claim.
		opts.ContentSource = sourceSnap.sourceSpec()
	}
	unlockPath := d.lockCreateName("path\x00" + opts.FSPath)
	defer unlockPath()
	if err := validateVolumeCapabilities(opts.Protocol, req.GetVolumeCapabilities()); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	capacity, err := requestedCapacity(req.GetCapacityRange())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	opts.RequestedCapacity = capacity
	if req.GetCapacityRange() != nil {
		opts.CapacityLimit = req.GetCapacityRange().GetLimitBytes()
	}
	guardrailAuth, err := d.authorizeVolumeProvision(ctx, req, opts, capacity)
	if err != nil {
		return nil, err
	}
	defer func() {
		if auditErr := d.finishVolumeGuardrail(guardrailAuth, returnErr); auditErr != nil && returnErr == nil {
			response, returnErr = nil, toGRPCError(auditErr)
		}
	}()
	if sourceSnap != nil {
		// A restore of this exact specification failed permanently a moment
		// ago; answer from memory instead of re-staging and re-copying.
		if fingerprint, err := volumeSpecFingerprint(opts); err == nil {
			if failed := d.recentRestoreFailure(fingerprint); failed != nil {
				return nil, toGRPCError(failed)
			}
		}
	}

	backend, err := d.connector.Connect(ctx, opts.Endpoint, opts.RESTPort, req.GetSecrets())
	if err != nil {
		return nil, toGRPCError(err)
	}
	if _, err := backend.EnsureVersion(ctx, d.cfg.VersionFloor); err != nil {
		return nil, toGRPCError(err)
	}
	if opts.MountPath != "" {
		if sourceSnap != nil {
			return nil, status.Error(codes.FailedPrecondition, "shared-subdirectory snapshot restore is not supported; provision a per-volume restore instead of ever mounting the shared parent")
		}
		return d.createSharedVolume(ctx, backend, opts, capacity)
	}
	if err := backend.CheckVolume(ctx, &opts); err != nil {
		return nil, toGRPCError(err)
	}
	existingVolume := opts.OriginalDirectoryID != ""
	// Establish the path without mutating its permissions. The protocol
	// resource description below is the durable, cluster-side claim for this
	// CreateVolume specification. Applying the requested mode before winning
	// that claim would let an incompatible request racing during an HA leader
	// handoff chmod the eventual winner's directory.
	claimed := opts.OriginalDirectoryID != ""
	if sourceSnap == nil && opts.RestorePending {
		return nil, status.Error(codes.AlreadyExists, "volume name is claimed by an unfinished snapshot restore")
	}
	// A claim for this exact source that is no longer pending was verified
	// and published by an earlier attempt: return it without reading the
	// (possibly since deleted) snapshot and without copying again.
	restoreDone := sourceSnap != nil && claimed && !opts.RestorePending
	var sourceErr error
	if sourceSnap != nil && !restoreDone {
		sourceErr = d.verifyRestoreSource(ctx, backend, *sourceSnap, opts)
		if sourceErr != nil && (!claimed || !isPermanentRestoreError(sourceErr)) {
			// Either nothing has been mutated for this request yet, or the
			// failure may be transient: keep any staging for a later retry.
			return nil, toGRPCError(sourceErr)
		}
		// A pending description from the preview implementation already
		// exposes the destination. Never resume writes into such a tree.
		if opts.LegacyPending {
			return nil, status.Error(codes.FailedPrecondition, "isolate and remove the legacy pending export or share before retrying")
		}
		claim, err := backend.BeginRestore(ctx, opts)
		if err != nil {
			return nil, toGRPCError(err)
		}
		if err := d.restoreIntoClaim(ctx, backend, claim, opts, *sourceSnap, capacity, sourceErr); err != nil {
			return nil, err
		}
		installed, err := backend.InstallRestore(ctx, claim, opts.FSPath)
		if err != nil {
			return nil, toGRPCError(err)
		}
		if installed == nil || installed.ID == "" {
			return nil, toGRPCError(errVolumeIdentityChanged)
		}
		opts.OriginalDirectoryID, opts.RestorePending = installed.ID, false
		claimed = true
	}
	var attrs *qumulo.FileAttributes
	if !claimed {
		d.createMu.Lock()
		pendingID := d.pending[opts.FSPath]
		d.createMu.Unlock()
		if pendingID != "" {
			if pendingBackend, ok := backend.(interface {
				EnsurePendingDirectory(context.Context, string, string) (*qumulo.FileAttributes, error)
			}); ok {
				attrs, err = pendingBackend.EnsurePendingDirectory(ctx, opts.FSPath, pendingID)
			} else {
				attrs, err = backend.EnsureOwnedDirectory(ctx, opts.FSPath, pendingID)
			}
		} else {
			attrs, err = backend.EnsureOwnedDirectory(ctx, opts.FSPath, "")
		}
	} else {
		attrs, err = backend.EnsureOwnedDirectory(ctx, opts.FSPath, opts.OriginalDirectoryID)
	}
	if err != nil {
		return nil, toGRPCError(err)
	}
	if attrs == nil || attrs.ID == "" {
		return nil, status.Error(codes.Internal, "Qumulo returned no file ID for the volume directory")
	}
	if !claimed {
		d.createMu.Lock()
		if d.pending == nil {
			d.pending = make(map[string]string)
		}
		d.pending[opts.FSPath] = attrs.ID
		d.createMu.Unlock()
	}
	opts.OriginalDirectoryID = attrs.ID
	var resource storageResource
	switch opts.Protocol {
	case protocolNFS:
		resource, err = backend.EnsureNFS(ctx, opts)
	case protocolSMB:
		resource, err = backend.EnsureSMB(ctx, opts)
	}
	if err != nil {
		if !claimed {
			if cleanup, ok := backend.(interface {
				CleanupUnclaimedDirectory(context.Context, volumeOptions, string) (bool, error)
			}); ok {
				cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
				removed, cleanupErr := cleanup.CleanupUnclaimedDirectory(cleanupCtx, opts, attrs.ID)
				cancel()
				if cleanupErr != nil {
					d.log.Warn("cleanup of unclaimed volume directory failed", "path", opts.FSPath, "err", cleanupErr)
				}
				if removed {
					d.createMu.Lock()
					delete(d.pending, opts.FSPath)
					d.createMu.Unlock()
				}
			}
		}
		return nil, toGRPCError(err)
	}
	if resource.ID == "" || resource.Name == "" {
		return nil, status.Error(codes.Internal, "Qumulo returned an incomplete file share identity")
	}
	d.createMu.Lock()
	delete(d.pending, opts.FSPath)
	d.createMu.Unlock()
	configuredAttrs, err := configureVolumeDirectory(ctx, backend, opts.FSPath, attrs.ID, opts.DirectoryMode, opts.Identity)
	if err != nil {
		return nil, toGRPCError(err)
	}
	if configuredAttrs == nil || configuredAttrs.ID != attrs.ID {
		return nil, status.Error(codes.FailedPrecondition, "volume directory identity changed while provisioning")
	}
	attrs = configuredAttrs

	// The share/export description is the cluster-side atomic claim for the
	// immutable CreateVolume specification. Apply quota only after that claim
	// so an incompatible concurrent request cannot grow the winner's volume
	// before losing the name race.
	if opts.QuotaEnabled && capacity > 0 {
		capacity, err = backend.EnsureQuota(ctx, attrs.ID, capacity)
		if err != nil {
			return nil, toGRPCError(err)
		}
		if limit := req.GetCapacityRange().GetLimitBytes(); limit > 0 && capacity > limit {
			return nil, status.Errorf(codes.AlreadyExists, "existing volume capacity %d exceeds requested limit %d", capacity, limit)
		}
	}

	specFingerprint, err := volumeSpecFingerprint(opts)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	namespace, namespaceUID := opts.handleNamespace()
	handle := volumeHandle{
		Protocol:        opts.Protocol,
		Endpoint:        opts.Endpoint,
		RESTPort:        opts.RESTPort,
		Server:          opts.Server,
		FSPath:          opts.FSPath,
		DirectoryID:     attrs.ID,
		ResourceID:      resource.ID,
		ResourceName:    resource.Name,
		SpecFingerprint: specFingerprint,
		QuotaEnabled:    opts.QuotaEnabled,
		DeleteData:      opts.DeleteData,
		NFSVersion:      opts.NFSVersion,
		SMBEncrypted:    opts.SMBRequireEncryption,
		ArrayID:         opts.ArrayID,
		TenantID:        opts.TenantID,
		Namespace:       namespace,
		NamespaceUID:    namespaceUID,
		BoundDirectory:  true,
	}
	if sourceSnap != nil {
		if err := backend.SealRestore(ctx, handle); err != nil {
			return nil, toGRPCError(err)
		}
	}
	// Revalidate immediately before returning so a concurrent HA replica that
	// has durably claimed deletion cannot leave CreateVolume reporting a stale
	// export/share as successfully provisioned. For a restore this also
	// proves the claim was published (no longer pending).
	if err := backend.ValidateVolume(ctx, handle); err != nil {
		return nil, toGRPCError(err)
	}
	volumeID := ""
	if existingVolume {
		if id, issued := d.recordedVolumeHandleID(handle); id != "" {
			volumeID, handle = id, issued
		}
	}
	if volumeID == "" {
		volumeID, err = handle.encode(d.cfg.HandleKey)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		d.rememberVolumeHandleID(handle, volumeID)
	}
	vol := &csi.Volume{
		VolumeId:      volumeID,
		CapacityBytes: capacity,
		VolumeContext: volumeContextForHandle(handle),
	}
	if sourceSnap != nil {
		vol.ContentSource = &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
			Snapshot: &csi.VolumeContentSource_SnapshotSource{SnapshotId: req.GetVolumeContentSource().GetSnapshot().GetSnapshotId()},
		}}
	}
	usedBytes := d.showbackVolumeUsage(ctx, backend, attrs.ID)
	d.recordShowbackVolume(volumeID, namespace, capacity, usedBytes)
	return &csi.CreateVolumeResponse{Volume: vol}, nil
}

func (d *Driver) DeleteVolume(ctx context.Context, req *csi.DeleteVolumeRequest) (*csi.DeleteVolumeResponse, error) {
	return runJournaled(ctx, d, journal.OpDeleteVolume, req.GetVolumeId(), "", req, func(ctx context.Context) (*csi.DeleteVolumeResponse, error) {
		return d.deleteVolume(ctx, req)
	})
}

func (d *Driver) deleteVolume(ctx context.Context, req *csi.DeleteVolumeRequest) (response *csi.DeleteVolumeResponse, returnErr error) {
	defer func() {
		if returnErr == nil {
			d.removeShowbackVolume(req.GetVolumeId())
		}
	}()
	if !d.controllerEnabled() {
		return nil, status.Error(codes.Unimplemented, "controller service is disabled")
	}
	if strings.TrimSpace(req.GetVolumeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume ID is required")
	}
	h, err := decodeVolumeHandle(req.GetVolumeId(), d.cfg)
	if err != nil {
		// DeleteVolume is idempotent for an unknown, foreign opaque ID. Keep
		// recognized driver handles fail-closed, however: accepting a corrupted
		// or forged qv1/qv2 handle would hide an authentication failure. An
		// unrecognised ID cannot name a resource owned by this driver, so no
		// backend mutation is necessary.
		if strings.HasPrefix(req.GetVolumeId(), volumeHandlePrefix) || strings.HasPrefix(req.GetVolumeId(), DRVolumeHandlePrefix) {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		return &csi.DeleteVolumeResponse{}, nil
	}
	unlockPath := d.lockCreateName("path\x00" + h.FSPath)
	defer unlockPath()
	backend, err := d.connector.Connect(ctx, h.Endpoint, h.RESTPort, req.GetSecrets())
	if err != nil {
		return nil, toGRPCError(err)
	}
	var deletionFence *volumeDeletionFence
	treeDeleteStarted := false
	treeDeleteTerminal := false
	if h.DeleteData {
		ctx, deletionFence, err = d.beginVolumeDeletion(ctx, backend, h, req.GetVolumeId())
		if err != nil {
			return nil, err
		}
		if deletionFence != nil {
			defer func() {
				if completeErr := deletionFence.finish(treeDeleteStarted, treeDeleteTerminal); completeErr != nil {
					if returnErr == nil {
						response, returnErr = nil, FenceErrorToGRPC(completeErr)
					} else {
						d.log.Warn("could not complete volume deletion fence", "directory", h.DirectoryID, "err", completeErr)
					}
				}
			}()
		}
	}
	if h.MountPath != "" {
		if err := d.refuseIfSnapshotsExist(ctx, backend, h.DirectoryID); err != nil {
			return nil, err
		}
		shared, ok := backend.(sharedVolumeStorageBackend)
		if !ok {
			return nil, status.Error(codes.FailedPrecondition, "storage backend cannot safely delete a shared-subdirectory volume")
		}
		treeDeleteStarted = h.DeleteData
		if err := shared.DeleteSharedVolume(ctx, h, h.DeleteData); err != nil {
			return nil, toGRPCError(err)
		}
		treeDeleteTerminal = treeDeleteStarted
		return &csi.DeleteVolumeResponse{}, nil
	}
	if !h.DeleteData {
		if err := backend.DeleteVolumeResource(ctx, h, false); err != nil {
			return nil, toGRPCError(err)
		}
		return &csi.DeleteVolumeResponse{}, nil
	}
	attrs, err := backend.FileAttributes(ctx, h.FSPath)
	if err != nil {
		if api, ok := qumulo.AsAPIError(err); ok && api.IsNotFound() {
			// Data is already gone. Convert an exact managed resource to the
			// per-handle tombstone before deleting it; if the resource is also
			// gone, the operation is already complete.
			if err := backend.PrepareVolumeDeletion(ctx, h); err != nil {
				if errors.Is(err, errVolumeResourceMissing) {
					return &csi.DeleteVolumeResponse{}, nil
				}
				return nil, toGRPCError(err)
			}
			if err := backend.CleanupRestoreStaging(ctx, h); err != nil {
				return nil, toGRPCError(err)
			}
			if err := backend.DeleteVolumeResource(ctx, h, true); err != nil {
				return nil, toGRPCError(err)
			}
			return &csi.DeleteVolumeResponse{}, nil
		}
		return nil, toGRPCError(err)
	}
	if attrs == nil || attrs.ID == "" {
		return nil, status.Error(codes.Internal, "Qumulo returned no stable identity for the volume directory")
	}
	if attrs.ID != h.DirectoryID {
		return nil, status.Error(codes.FailedPrecondition, "volume path now refers to a different filesystem object; refusing data deletion")
	}
	// Unconditional, disable-resilient guard: snapshots taken while the
	// feature was enabled survive a toggle of SnapshotsEnabled off, so
	// deletion is refused whenever driver-managed snapshots exist on the
	// volume regardless of the flag. An empty listing proceeds cleanly;
	// only a non-empty driver-snapshot list or a listing error (which is
	// not proof of absence) blocks deletion.
	if err := d.refuseIfSnapshotsExist(ctx, backend, h.DirectoryID); err != nil {
		return nil, err
	}
	if err := backend.PrepareVolumeDeletion(ctx, h); err != nil {
		return nil, toGRPCError(err)
	}
	// Recheck under the durable deletion claim: a CreateSnapshot that
	// validated the volume before the claim may have committed since.
	// The claim is kept; the PV is being deleted and CreateSnapshot
	// refuses claimed volumes, so the retry proceeds once the
	// VolumeSnapshots are gone. Like the first check, this runs even
	// when snapshots are disabled.
	if err := d.refuseIfSnapshotsExist(ctx, backend, h.DirectoryID); err != nil {
		return nil, err
	}
	treeDeleteStarted = true
	if err := backend.TreeDelete(ctx, attrs.ID); err != nil {
		return nil, toGRPCError(err)
	}
	treeDeleteTerminal = true
	if err := backend.CleanupRestoreStaging(ctx, h); err != nil {
		return nil, toGRPCError(err)
	}
	if err := backend.DeleteVolumeResource(ctx, h, true); err != nil {
		return nil, toGRPCError(err)
	}
	return &csi.DeleteVolumeResponse{}, nil
}

func (d *Driver) ValidateVolumeCapabilities(ctx context.Context, req *csi.ValidateVolumeCapabilitiesRequest) (*csi.ValidateVolumeCapabilitiesResponse, error) {
	if !d.controllerEnabled() {
		return nil, status.Error(codes.Unimplemented, "controller service is disabled")
	}
	if strings.TrimSpace(req.GetVolumeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume ID is required")
	}
	// volume_capabilities is a REQUIRED request field, so omitting it is a
	// malformed request. Capabilities that are present but unsupported are a
	// valid question answered below with Confirmed unset and a Message.
	if len(req.GetVolumeCapabilities()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "volume capabilities are required")
	}
	h, err := decodeVolumeHandle(req.GetVolumeId(), d.cfg)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := validateVolumeCapabilities(h.Protocol, req.GetVolumeCapabilities()); err != nil {
		return &csi.ValidateVolumeCapabilitiesResponse{Message: err.Error()}, nil
	}
	expectedContext := volumeContextForHandle(h)
	if len(req.GetVolumeContext()) > 0 && !volumeContextCompatible(req.GetVolumeContext(), expectedContext) {
		return &csi.ValidateVolumeCapabilitiesResponse{Message: "volume context does not match the provisioned volume"}, nil
	}
	backend, err := d.connector.Connect(ctx, h.Endpoint, h.RESTPort, req.GetSecrets())
	if err != nil {
		return nil, toGRPCError(err)
	}
	if err := backend.ValidateVolume(ctx, h); err != nil {
		return nil, toGRPCError(err)
	}
	confirmedContext := map[string]string(nil)
	if len(req.GetVolumeContext()) > 0 {
		confirmedContext = expectedContext
	}
	return &csi.ValidateVolumeCapabilitiesResponse{Confirmed: &csi.ValidateVolumeCapabilitiesResponse_Confirmed{
		VolumeCapabilities: req.GetVolumeCapabilities(),
		VolumeContext:      confirmedContext,
		// Creation parameters are intentionally omitted: the signed handle
		// does not contain the full original parameter set, so echoing caller
		// input here would falsely claim that it had been validated.
	}}, nil
}

func (d *Driver) ControllerGetCapabilities(context.Context, *csi.ControllerGetCapabilitiesRequest) (*csi.ControllerGetCapabilitiesResponse, error) {
	caps := []*csi.ControllerServiceCapability{
		controllerCapability(csi.ControllerServiceCapability_RPC_CREATE_DELETE_VOLUME),
		controllerCapability(csi.ControllerServiceCapability_RPC_EXPAND_VOLUME),
	}
	// LIST_SNAPSHOTS is advertised with CREATE_DELETE_SNAPSHOT. Core state alone
	// cannot supply the source_volume_id (a signed handle) that every entry
	// needs, so ListSnapshots takes it from the durable publication record and
	// omits snapshots without one.
	if d.cfg.SnapshotsEnabled {
		caps = append(caps,
			controllerCapability(csi.ControllerServiceCapability_RPC_CREATE_DELETE_SNAPSHOT),
			controllerCapability(csi.ControllerServiceCapability_RPC_LIST_SNAPSHOTS),
		)
	}
	if d.capacityProbeEnabled() {
		caps = append(caps, controllerCapability(csi.ControllerServiceCapability_RPC_GET_CAPACITY))
	}
	return &csi.ControllerGetCapabilitiesResponse{Capabilities: caps}, nil
}

func (d *Driver) ControllerExpandVolume(ctx context.Context, req *csi.ControllerExpandVolumeRequest) (*csi.ControllerExpandVolumeResponse, error) {
	return runJournaled(ctx, d, journal.OpExpandVolume, req.GetVolumeId(), "", req, func(ctx context.Context) (*csi.ControllerExpandVolumeResponse, error) {
		return d.controllerExpandVolume(ctx, req)
	})
}

func (d *Driver) controllerExpandVolume(ctx context.Context, req *csi.ControllerExpandVolumeRequest) (*csi.ControllerExpandVolumeResponse, error) {
	if !d.controllerEnabled() {
		return nil, status.Error(codes.Unimplemented, "controller service is disabled")
	}
	if strings.TrimSpace(req.GetVolumeId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "volume ID is required")
	}
	h, err := decodeVolumeHandle(req.GetVolumeId(), d.cfg)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if req.GetCapacityRange() == nil {
		return nil, status.Error(codes.InvalidArgument, "capacity range is required")
	}
	if capability := req.GetVolumeCapability(); capability != nil {
		if err := validateVolumeCapabilities(h.Protocol, []*csi.VolumeCapability{capability}); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
	}
	capacity, err := requestedCapacity(req.GetCapacityRange())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if !h.QuotaEnabled {
		return nil, status.Error(codes.FailedPrecondition, "volume quota is disabled; expansion cannot be enforced")
	}
	backend, err := d.connector.Connect(ctx, h.Endpoint, h.RESTPort, req.GetSecrets())
	if err != nil {
		return nil, toGRPCError(err)
	}
	if err := backend.ValidateVolume(ctx, h); err != nil {
		return nil, toGRPCError(err)
	}
	capacity, err = backend.EnsureQuota(ctx, h.DirectoryID, capacity)
	if err != nil {
		return nil, toGRPCError(err)
	}
	if limit := req.GetCapacityRange().GetLimitBytes(); limit > 0 && capacity > limit {
		return nil, status.Errorf(codes.OutOfRange, "current volume capacity %d exceeds requested limit %d", capacity, limit)
	}
	usedBytes := d.showbackVolumeUsage(ctx, backend, h.DirectoryID)
	d.recordShowbackVolume(req.GetVolumeId(), h.Namespace, capacity, usedBytes)
	return &csi.ControllerExpandVolumeResponse{CapacityBytes: capacity, NodeExpansionRequired: false}, nil
}

func volumeContextForHandle(h volumeHandle) map[string]string {
	context := map[string]string{
		"protocol": string(h.Protocol),
		"server":   h.Server,
	}
	if h.Protocol == protocolNFS {
		context["exportPath"] = h.ResourceName
		context["nfsVersion"] = h.NFSVersion
	} else {
		context["shareName"] = h.ResourceName
		context["encryptionRequired"] = fmt.Sprintf("%t", h.SMBEncrypted)
	}
	if h.MountPath != "" {
		context["mountPath"] = h.MountPath
	}
	if h.Namespace != "" {
		context["csi.storage.k8s.io/pvc/namespace"] = h.Namespace
		context["csi.storage.k8s.io/pvc/namespaceUID"] = h.NamespaceUID
	}
	return context
}

func equalStringMap(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if right[key] != value {
			return false
		}
	}
	return true
}

// volumeContextCompatible reports whether a request's volume context is
// consistent with the signed handle. Kubernetes adds its own keys to the
// context of dynamically provisioned volumes (for example
// storage.kubernetes.io/csiProvisionerIdentity), so foreign keys are
// ignored; only a conflicting value for a key the driver itself publishes
// is a mismatch.
func volumeContextCompatible(request, expected map[string]string) bool {
	for key, want := range expected {
		if got, ok := request[key]; ok && got != want {
			return false
		}
	}
	return true
}

func controllerCapability(kind csi.ControllerServiceCapability_RPC_Type) *csi.ControllerServiceCapability {
	return &csi.ControllerServiceCapability{Type: &csi.ControllerServiceCapability_Rpc{
		Rpc: &csi.ControllerServiceCapability_RPC{Type: kind},
	}}
}

func requestedCapacity(r *csi.CapacityRange) (int64, error) {
	if r == nil {
		return defaultVolumeBytes, nil
	}
	required, limit := r.GetRequiredBytes(), r.GetLimitBytes()
	if required < 0 || limit < 0 {
		return 0, fmt.Errorf("capacity values must not be negative")
	}
	if required == 0 {
		required = defaultVolumeBytes
		if limit > 0 && limit < required {
			required = limit
		}
	}
	if limit > 0 && required > limit {
		return 0, fmt.Errorf("required capacity %d exceeds limit %d", required, limit)
	}
	if required == math.MaxInt64 {
		return 0, fmt.Errorf("requested capacity is too large")
	}
	return required, nil
}

func validateVolumeCapabilities(proto protocol, caps []*csi.VolumeCapability) error {
	if len(caps) == 0 {
		return fmt.Errorf("at least one volume capability is required")
	}
	for _, cap := range caps {
		if cap == nil || cap.GetMount() == nil {
			return fmt.Errorf("only mounted filesystem volumes are supported")
		}
		mode := cap.GetAccessMode().GetMode()
		if mode == csi.VolumeCapability_AccessMode_UNKNOWN {
			return fmt.Errorf("volume access mode is required")
		}
		fsType := strings.ToLower(strings.TrimSpace(cap.GetMount().GetFsType()))
		switch proto {
		case protocolNFS:
			if fsType != "" && fsType != "nfs" && fsType != "nfs4" {
				return fmt.Errorf("NFS volume requested incompatible fsType %q", fsType)
			}
			if err := rejectControlledMountOptions(cap.GetMount().GetMountFlags(), "vers", "nfsvers", "proto", "soft", "softerr"); err != nil {
				return err
			}
		case protocolSMB:
			if fsType != "" && fsType != "cifs" && fsType != "smb3" {
				return fmt.Errorf("SMB volume requested incompatible fsType %q", fsType)
			}
			if err := rejectControlledMountOptions(cap.GetMount().GetMountFlags(), "vers", "seal", "noseal", "sec"); err != nil {
				return err
			}
		}
		if err := validateProtocolMountFlags(proto, cap.GetMount().GetMountFlags()); err != nil {
			return err
		}
	}
	return nil
}

func (d *Driver) controllerEnabled() bool {
	return d.cfg.Mode == "controller" || d.cfg.Mode == "all"
}

func (d *Driver) nodeEnabled() bool {
	return d.cfg.Mode == "node" || d.cfg.Mode == "all"
}

func (d *Driver) lockCreateName(name string) func() {
	d.createMu.Lock()
	lock := d.creates[name]
	if lock == nil {
		lock = &createNameLock{}
		d.creates[name] = lock
	}
	lock.refs++
	d.createMu.Unlock()
	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		d.createMu.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(d.creates, name)
		}
		d.createMu.Unlock()
	}
}

// withoutNamespace drops the namespace fields. What is left still identifies
// the volume: a namespace that is part of its identity is also covered by
// SpecFingerprint, and one that only attributes showback metrics must not turn
// a retry into a different volume.
func (h volumeHandle) withoutNamespace() volumeHandle {
	h.Namespace, h.NamespaceUID = "", ""
	return h
}

func volumeHandleRecordKey(h volumeHandle) string {
	h = h.withoutNamespace()
	raw, err := json.Marshal(struct {
		volumeHandle
		BoundDirectory bool `json:"boundDirectory"`
	}{volumeHandle: h, BoundDirectory: h.BoundDirectory})
	if err != nil {
		raw = []byte(fmt.Sprintf("%+v", h))
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (d *Driver) handleRecordDir() string {
	if stateDir := strings.TrimSpace(d.cfg.StateDir); stateDir != "" {
		return filepath.Join(stateDir, ".qumulo-csi-handle-records")
	}
	if address := strings.TrimSpace(d.cfg.Address); address != "" {
		if network, endpoint, err := parseCSIAddress(address); err == nil && network == "unix" {
			return filepath.Join(filepath.Dir(filepath.Clean(endpoint)), ".qumulo-csi-handle-records")
		}
	}
	return ""
}

// processHandleRecords mirrors the durable records within this process so a
// restarted controller replica in tests or an in-place rollout keeps reusing
// the same volume ID even without a configured state directory.
var processHandleRecords sync.Map

// recordedVolumeHandleID returns the volume ID already issued for the volume
// that h describes, with the handle it encodes, or "" if there is none. The
// handles can differ in their showback attribution.
func (d *Driver) recordedVolumeHandleID(h volumeHandle) (string, volumeHandle) {
	key := volumeHandleRecordKey(h)
	var candidates []recordedVolumeHandle
	d.handleMu.Lock()
	if record, ok := d.handleRecords[key]; ok {
		candidates = append(candidates, record)
	}
	d.handleMu.Unlock()
	if value, ok := processHandleRecords.Load(key); ok {
		if record, ok := value.(recordedVolumeHandle); ok {
			candidates = append(candidates, record)
		}
	}
	if dir := d.handleRecordDir(); dir != "" {
		if raw, err := os.ReadFile(filepath.Join(dir, key+".json")); err == nil {
			var record recordedVolumeHandle
			if json.Unmarshal(raw, &record) == nil && strings.TrimSpace(record.VolumeID) != "" {
				candidates = append(candidates, record)
			}
		}
	}
	for _, record := range candidates {
		if strings.TrimSpace(record.VolumeID) == "" {
			continue
		}
		decoded, err := decodeVolumeHandle(record.VolumeID, d.cfg)
		if err != nil || decoded.withoutNamespace() != h.withoutNamespace() {
			continue
		}
		d.handleMu.Lock()
		if d.handleRecords == nil {
			d.handleRecords = map[string]recordedVolumeHandle{}
		}
		d.handleRecords[key] = record
		d.handleMu.Unlock()
		return record.VolumeID, decoded
	}
	return "", volumeHandle{}
}

func (d *Driver) rememberVolumeHandleID(h volumeHandle, volumeID string) {
	key := volumeHandleRecordKey(h)
	record := recordedVolumeHandle{VolumeID: volumeID, KeyID: resolvedHandleKeyID(d.cfg.HandleKey, []string{d.cfg.HandleKeyID})}
	d.handleMu.Lock()
	if d.handleRecords == nil {
		d.handleRecords = map[string]recordedVolumeHandle{}
	}
	d.handleRecords[key] = record
	processHandleRecords.Store(key, record)
	dir := d.handleRecordDir()
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err == nil {
			raw, marshalErr := json.Marshal(record)
			if marshalErr == nil {
				path := filepath.Join(dir, key+".json")
				temp := path + ".tmp"
				if writeErr := os.WriteFile(temp, raw, 0o600); writeErr == nil {
					if renameErr := os.Rename(temp, path); renameErr != nil {
						_ = os.Remove(temp)
					}
				}
			}
		}
	}
	d.handleMu.Unlock()
}

func toGRPCError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	if errors.Is(err, context.Canceled) {
		return status.Error(codes.Canceled, err.Error())
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return status.Error(codes.DeadlineExceeded, err.Error())
	}
	if errors.Is(err, errVolumeConflict) {
		return status.Error(codes.AlreadyExists, err.Error())
	}
	if errors.Is(err, errVolumeNotFound) {
		return status.Error(codes.NotFound, err.Error())
	}
	if errors.Is(err, errVolumeIdentityChanged) || errors.Is(err, errVolumeResourceMissing) || errors.Is(err, errSnapshotsPresent) {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	if errors.Is(err, errSnapshotsUnsupported) || errors.Is(err, errSnapshotIdentity) || errors.Is(err, errRestoreUnsupported) {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	if errors.Is(err, errSnapshotNotFound) || errors.Is(err, errSnapshotDeleting) {
		return status.Error(codes.NotFound, err.Error())
	}
	if errors.Is(err, errRestoreCapacity) {
		return status.Error(codes.OutOfRange, err.Error())
	}
	if errors.Is(err, errRestoreIncomplete) || errors.Is(err, errRestoreOwnershipLost) {
		return status.Error(codes.Aborted, err.Error())
	}
	if api, ok := qumulo.AsAPIError(err); ok {
		switch {
		case api.IsAuth():
			if api.StatusCode == http.StatusForbidden {
				return status.Error(codes.PermissionDenied, api.Error())
			}
			return status.Error(codes.Unauthenticated, api.Error())
		case api.IsAlreadyExists():
			return status.Error(codes.AlreadyExists, api.Error())
		case api.IsNotFound():
			return status.Error(codes.NotFound, api.Error())
		case api.StatusCode == http.StatusPreconditionFailed:
			return status.Error(codes.Aborted, api.Error())
		case api.StatusCode == http.StatusTooManyRequests || api.StatusCode >= 500:
			return status.Error(codes.Unavailable, api.Error())
		case api.StatusCode == http.StatusBadRequest:
			return status.Error(codes.InvalidArgument, api.Error())
		}
	}
	return status.Error(codes.Internal, err.Error())
}
