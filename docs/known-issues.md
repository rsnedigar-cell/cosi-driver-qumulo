# Enterprise release known issues and operational notes (v1.0)

This document records the v1.0 operational boundary for `cosi-driver-qumulo`
(`s3.qumulo.com` COSI and `file.qumulo.com` NFS/SMB CSI). It complements
[status.md](status.md), [install.md](install.md), and [csi.md](csi.md).
Nothing here grants permission to bypass a safety guard; where a guard fails
closed, stop and reconcile the underlying state first.

## Feature availability in v1.0

v1.0 ships `/qumulo-cosi-driver`, `/qumulo-csi-driver`, and `/qumulo-doctor`.
Core behavior, opt-in enterprise preview behavior, and library modules only are
distinct categories. Zero-copy snapshot volumes, checkpointed restore,
disaster-recovery identity and failover, per-namespace identity/Kerberos/AD,
advanced Object Lock transition policy, mount profiles, and OpenShift
runtime/SCC reconciliation remain library-only: they have no supported runtime
configuration surface. Feature documentation for those modules does not
describe active v1.0 behavior. See
[status.md](status.md#feature-availability-in-v1.0) for the complete matrix.

Active core v1.0 behavior is the COSI bucket/grant lifecycle (with policy-write
qualification, create receipts, and encrypted grant replay records stored on
the Qumulo filesystem), the CSI NFS/SMB volume lifecycle with signed `qv1`
handles (controller signing key; node verification public key only), CSI
snapshots when enabled (create/delete/ListSnapshots/restore, unit-tested
against the simulator/fake server but not live-qualified), node volume stats
(`GET_VOLUME_STATS`), shared-subdirectory provisioning when a StorageClass asks
for it, HTTP metrics on the COSI/CSI controller and CSI node
(`QUMULO_CSI_METRICS_ADDRESS`), and the doctor CLI. v1.0 packages via
Helm/Kustomize plus the manual OpenShift node SCC and hostPath policy; there is
no OLM operator or `QumuloDriver` CRD.

COSI grant rotation/off-filesystem grants, guardrails/signed audit, REST
cache/breaker/admission, OTLP tracing, and enterprise-wired CSI journal,
dataset, multi-array, floating-IP, namespace showback and topology-capacity
integrations are **opt-in preview** and not live-qualified. Each is off by
default except topology-aware capacity (`csi.storageCapacity`). A chart value is not a
claim that an older image consumes it or that a failover/durability design is
production ready. The persistence and HA restrictions below are mandatory.

## Enterprise preview persistence and HA

- **Every enterprise integration except storage capacity is opt-in.**
  `csi.storageCapacity` defaults to `true`. Default values do not enable
  journal, dataset, grant rotation, off-filesystem grants, guardrails, audit,
  tracing, multi-array, floating-IP, or showback behavior. Enabling a value is
  not a live support statement; qualify the exact image, Core build, Kubernetes version,
  failure recovery, and tenant/mount policy first.
- **COSI local state is durable and single-writer.** The COSI Deployment always
  uses one `Recreate` replica. `cosi.grantRotation.enabled`,
  `cosi.grantSecretStore.enabled`, and `cosi.audit.enabled` each require
  `cosi.persistence.enabled=true`; the chart fails rendering rather than
  putting state on `emptyDir`. Use a writable `ReadWriteOnce`,
  `ReadWriteOncePod`, or intentionally shared `ReadWriteMany` claim (never
  `ReadOnlyMany`), back it up, and select a StorageClass with the required
  data-at-rest protection. The audit signing Secret is separate and must be
  backed up with the audit log. Helm does not create or back up either.
- **CSI local state uses one writer.** Local journal or dataset operation
  requires `csi.controller.persistence.enabled=true` and
  `csi.controller.replicaCount=1`; the Deployment uses `Recreate` and mounts
  the claim at `/var/lib/qumulo-csi`. The chart rejects a multi-replica PVC or
  dataset writer. Do not place two active local writers on a shared RWX claim.
- **CSI HA requires remote journal only.** With more than one controller
  replica, disable the dataset/local writers, set
  `csi.enterprise.journal.remoteDir` on the array, and set
  `qumulo.policyIfMatchVerified=true` only after qualifying stale `If-Match`
  rejection on that exact Core build. The chart rejects unverified conditional
  remote writes. Back up the array-side journal and test recovery; remote
  conditional writes do not prove complete RPC journaling or failover safety.
- **The default CSI state volume is scratch.** Without enterprise local state,
  `/var/lib/qumulo-csi` is a bounded writable `emptyDir` so the read-only root
  filesystem remains functional. It is private to each controller pod and holds
  only [snapshot fence records](#snapshot-fence-state), floating-IP choices and
  handle records, never journal, dataset, grant, or audit state. A handle record
  keeps the volume ID that was issued for a volume, so that a repeated
  `CreateVolume` returns the same one even if the signing key or the showback
  setting has changed since. Moving from scratch to a PVC is an intentional
  migration, not an automatic state transfer.
- **Capacity publication is conditional on runtime support.**
  `csi.storageCapacity=true` aligns `CSIDriver.spec.storageCapacity`,
  external-provisioner `--enable-capacity=true`, and `csistoragecapacities`
  RBAC. Use it only with topology/quota-aware `GET_CAPACITY` wiring; whole-
  cluster free space without topology/quota handling is not sufficient.

## Shipped tenancy and secret posture

- `CSIDriver.spec.fsGroupPolicy` is `None`; the bundled StorageClasses default
  `directoryMode` to `"0777"` so arbitrary pod UIDs can write the new root.
- NFS mounts always use `sec=sys` (no Kerberos/AD per-namespace identity is
  active in the shipped binary).
- COSI issues one S3 access key per account without automatic rotation by default.
  A retried Grant replays the saved encrypted record and returns the same
  credential pair; it does not rotate keys. Two-key rotation is a separate
  opt-in preview, not a default readiness claim.
- Default grant replay records live **on the Qumulo filesystem** under
  `$QUMULO_BASE_PATH/.qumulo-cosi-grants/`, wrapped with `grant.key`
  (required in v1.0). The off-filesystem grant store is opt-in preview and uses
  the mandatory COSI PVC described above, not `emptyDir`.
- The CSI handle signing key (`qumulo-csi-handle-key`) is mounted only on the
  CSI controller. CSI nodes receive only the derived Ed25519 public key in
  `qumulo-csi-handle-verify-pubkey` (key `pubkey`, mode `0440`, non-optional);
  an empty Helm `csi.handleVerifyPubKeySecret` disables node verification and
  publishes fail closed unless the explicit opt-out
  `QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES` is set (leave it unset).

## Qumulo Core version matrix

The driver's declared version floor is Qumulo Core **7.2.0** (S3 feature floor
**5.3.3**). The release baseline and the known differences that matter for
upgrades are:

| Core version | Qualification status | Operational notes |
|---|---|---|
| **7.9.2.2** | Live-qualified baseline (2026-08-17) for COSI and NFS/SMB CSI control plane and mounts | Policy `GET` returns the bare policy document with a strong ETag in the response header. `GET /v1/s3/access-keys/?user=` must not be combined with `limit` or `after`. Policy qualification still applies on every installation and after every upgrade. |
| **7.10.0** | Transitional release; not the live-qualified baseline | Do not assume either the 7.9.2.2 or 7.11.0 response shape. Run `qumulo-doctor preflight` before enabling COSI policy writes, and perform the disposable-bucket If-Match test on the exact build. Verify API-key listing behavior after user deletion/recreation. |
| **7.11.0** | Known behavior differences from 7.9.2.2 | Bucket-policy `GET` returns no usable ETag and a policy `PUT` with a stale `If-Match` can still return HTTP 200. Leave `QUMULO_POLICY_IF_MATCH_VERIFIED` off; if the driver is the single coordinated policy writer, use `QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES=true` (Helm `qumulo.allowUnconditionalPolicyWrites=true`). Policy principals written as `auth_id:<id>` may read back as `local:<name>`. `?user=auth_id:<id>` selects the identity; a bare auth id may return 404. |

### `?user=` and access-key pagination nuance

Core 7.9.2.2 does not allow `limit` or `after` alongside `?user=`. The client
therefore sends a single unfiltered-by-page request with `user=`, and only uses
`limit`/`after` pagination for a full key listing. On Core 7.11.0 the `user=`
value is resolved as an identity reference (`auth_id:<id>`), and a bare auth id
can return 404. Deleting a local user does not remove its access keys, and a
same-named replacement can make `?user=<name>` resolve to the removed identity
and fail with `cred_invalid_local_user_error`.

The driver's resolution order is fail-closed and owner-scoped: try
`?user=auth_id:<id>` when an immutable auth id is known, fall back to the bare
auth id on a 4xx, and finally fall back to the paginated full listing filtered
by owner auth id (or username only when no immutable auth id exists). Never
depend on `?user=<name>` for cleanup after a delete/recreate cycle.

## If-Match / ETag policy qualification

Managed COSI bucket creates, grants, and revokes that change bucket policy are
blocked by default. Before enabling them, qualify the target Core build:

1. On a disposable private bucket, save the policy body and its strong ETag.
2. Apply a harmless change with that exact `If-Match`; verify the complete
   document, the changed strong ETag, and preservation of policy Id,
   conditions, and unrelated statements.
3. Attempt another change with the stale ETag; require a conflict and an
   unchanged document. Also check missing/unsupported headers.
4. Only after success, set `QUMULO_POLICY_IF_MATCH_VERIFIED=true` (Helm
   `qumulo.policyIfMatchVerified=true`). If Core cannot supply a usable ETag
   and the driver is the only policy writer (including during rollouts), the
   separate opt-in `QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES=true` /
   `qumulo.allowUnconditionalPolicyWrites=true` accepts the lost-update risk.
   Helm refuses to render that option with `replicaCount != 1`.

Never probe with a stale `PUT` on a production bucket. Requalify after every
Core upgrade, credential change that affects the writer, or topology change
that introduces another policy editor. A rejected conditional write is never
retried without its validator.

`qumulo-doctor` is the non-mutating preflight and diagnostics CLI shipped in
the `--target doctor` image as `/qumulo-doctor` (distroless static, UID/GID
`65532:65532`). Use it before enabling writes or opening a support case:

```bash
# Credentials are read from the environment or your secret manager; never
# place tokens in shell history or repository files.
qumulo-doctor preflight \
  --endpoint "$QUMULO_ENDPOINT" \
  --profile cosi \
  --probe-bucket "$QUMULO_PROBE_BUCKET" \
  --ca-file "$QUMULO_CA_FILE"

qumulo-doctor doctor --endpoint "$QUMULO_ENDPOINT" --profile csi --json
qumulo-doctor support-bundle --endpoint "$QUMULO_ENDPOINT" --output support-bundle.tar.gz
```

`preflight` and `doctor` are non-mutating GET/probe checks: they report Core
version, feature minima, privilege gaps, TLS posture, and the observed
If-Match/ETag probe result. They do **not** perform the disposable-bucket
policy `PUT` test, so a successful preflight is necessary but not sufficient
for `QUMULO_POLICY_IF_MATCH_VERIFIED`. Support bundles redact internal
addresses by default (`--redact-ips`); review a bundle before sharing it.

## NFS/SMB mounts and hung-NFS lazy unmount caveats

- **NFS 4.1 is disabled on Core by default.** Enabling it is cluster-wide and
  requires removing or narrowing the factory `/` export first, because a
  prefix export blocks v4 enablement. The default StorageClass requests NFS
  4.1; use NFS 3 (`nolock`) when v4 is not enabled. SMB mounts use SMB 3.1.1
  with sealing and explicit share trustees; the Qumulo share trustee is not
  automatically the SMB client login domain.
- **Mount options are allowlisted.** The node plugin rejects credentials,
  bind/remount options, protocol downgrades, and options such as
  `context=system_u:object_r:tmp_t:s0` that could override controlled
  security settings. Both protocols mount with `nodev,nosuid`; read-only
  access is enforced from the request and re-checked on existing mounts.
- **Unmount escalates from normal to force to lazy.** `NodeUnpublishVolume`
  validates the target path, checks its `/proc/self/mountinfo` identity, and
  then runs these stages, checking after each one whether the target is still
  mounted:

  | Stage | Command | Runs when | Time limit |
  |---|---|---|---|
  | Normal | `umount` | always | 15 s |
  | Force | `umount -f` | the target is still mounted, for any reason, including "target is busy" | 15 s |
  | Lazy | `umount -l` | the target is still mounted and an earlier stage timed out | 5 s |

  If the target is still mounted afterwards, the call returns `Unavailable` and
  kubelet retries it. Do not delete a PV finalizer or force-remove state to
  bypass an unresolved unmount.
- **A forced unmount can lose data that was not written yet.** `umount -f` asks
  the kernel to abort requests still pending on the mount, so a process still
  using it sees I/O errors. Force is not limited to unreachable servers: a mount
  that is merely busy reaches it too. Let pods terminate cleanly, and look for
  leftover processes if a target stays busy.
- **Lazy unmount is not a repair for a hung server.** `umount -l` detaches the
  mount from the namespace, but processes holding open files or in-flight NFS
  I/O can keep kernel references alive, and tasks may remain in uninterruptible
  I/O until the server/network recovers. Pod teardown can therefore succeed
  while the node still holds the old mount: resolve the outage, and cordon,
  drain and reboot the node if kernel state cannot be released. The CSI `-csi`
  image runs `/sbin/tini` as PID 1 so zombie `mount`/`umount` helper children
  are reaped.
- **NFSv4 state and network loss:** firewall rules must permit the node's real
  data-plane path to the Qumulo data server (NFS 4.1 TCP 2049 or the site's
  NFS 3 service ports; SMB TCP 445). A node that cannot reach the data server
  can delay or fail pod teardown until the mount is detached or the node is
  recovered.

## OpenShift 4.22 and 5.0 SCC and SELinux notes

v1.0 installs on OpenShift with the Helm chart or Kustomize overlays plus the
node SCC and hostPath admission policy in `deploy/openshift/`. There is no OLM operator,
no ClusterServiceVersion bundle, and no `QumuloDriver` CRD; no code
reads a `spec.selinuxContext` field. OpenShift runtime detection and SELinux
node merge exist only as library code (`internal/csidriver/openshift.go`) and
are not linked into the shipped binaries. Helm independently uses ordinary API
discovery for `security.openshift.io/v1` to omit fixed controller IDs; offline
renders can use `--api-versions security.openshift.io/v1` or
`--set openshift.force=true`. Neither path reads SCC objects or requires
cluster-admin, and neither activates the library-only runtime reconciler.

- **Controllers must run under `restricted-v2` with namespace-assigned IDs.**
  The stock portable manifests pin `runAsUser: 65532`, `runAsGroup: 65532`,
  and `fsGroup: 65532`; those IDs may fall outside the namespace range from
  `openshift.io/sa.scc.uid-range` and
  `openshift.io/sa.scc.supplemental-groups`, and `restricted-v2` then rejects
  the pods. Remove the fixed IDs while keeping `runAsNonRoot: true`, dropped
  capabilities, no privilege escalation, read-only root filesystems, and
  seccomp `RuntimeDefault`: Helm auto-detects the OpenShift API by default
  (`openshift.autoDetect=true`); alternatively set
  `podSecurity.omitFixedIDs=true` (or `csi.openshift.omitFixedIDs=true`), use
  `openshift.force=true` for an offline render, or apply the documented
  Kustomize overlays in `deploy/openshift/kustomize/{csi,csi-snapshots,cosi}`.
  Do not grant controllers `privileged` or `anyuid`. Set
  `csi.node.seLinuxOptions` only to a context accepted by the dedicated node
  SCC; leaving it empty lets SCC admission supply the context.
- **The CSI node DaemonSet uses the dedicated `qumulo-csi-node` SCC.** It
  intentionally runs privileged with host networking, mounts the kubelet root
  with bidirectional mount propagation, uses seccomp `RuntimeDefault` (the SCC
  now declares `seccompProfiles: [runtime/default]`), and executes
  `mount.nfs`/`mount.cifs` in the host mount namespace. Install
  `deploy/openshift/scc-csi-node.yaml` and bind its `use` permission only to
  the rendered node ServiceAccount, not cluster-wide. For the standalone
  Kustomize manifests the default account is `qumulo-csi-node` in
  `qumulo-cosi`; for Helm it is
  `<release>-cosi-driver-qumulo-csi-node` by default (or
  `csi.serviceAccount.nodeName`):

  ```bash
  oc adm policy add-scc-to-user qumulo-csi-node -z qumulo-csi-node -n qumulo-cosi
  ```

  Confirm `oc get scc` and the pod's `openshift.io/scc` annotation show
  `qumulo-csi-node` only for the node DaemonSet and `restricted-v2` for
  controllers on both OpenShift 4.22 and 5.0 before enabling CSI.
- **SELinux `context=` mount options are rejected by design.** Do not add
  `context=`, `fscontext=`, `defcontext=`, or `rootcontext=` to a
  StorageClass `mountOptions` list or to a custom PV; there is no supported
  `spec.selinuxContext` CRD field in v1.0. The driver allowlist rejects those
  request options, and container-runtime SELinux labeling of host-mounted
  kubelet paths plus the node SCC is the supported path. Keep SELinux
  enforcing; do not disable it cluster-wide to make a mount work. If a site
  policy requires an explicit `seLinuxOptions` context on the node container,
  set `csi.node.seLinuxOptions` consistently with that policy and verify NFS/SMB
  access and mount propagation rather than overriding mount labels.
- **SCC and SELinux failures are fail-closed.** A node pod denied by SCC
  admission, or a mount denied because a requested option is outside the
  allowlist, must be corrected in the manifest/SCC binding rather than by
  relaxing the driver's mount validation.

## Snapshots: shipped copy restore versus library-only zero-copy and checkpoints

v1.0 ships snapshot create/delete/**ListSnapshots**/restore into new volumes
when `csi.snapshots.enabled=true` (Helm) or `deploy/csi/snapshots` (Kustomize)
is enabled. Restores use Qumulo server-side copy plus controller REST
read-back, are unit-tested against the simulator/fake server, and are **not
live-verified**. `ListSnapshots` is implemented and advertised
(`LIST_SNAPSHOTS`) while snapshots are enabled; with snapshots disabled it
returns `Unimplemented`.

- **Zero-copy snapshot volumes are library-only in v1.0.** The zero-copy
  read-only export path, `.snapshot` read-only enforcement, and per-snapshot
  pins live in the unlinked `zerocopy_snapshot.go` module. The shipped binary
  does not provision zero-copy read-only snapshot volumes, does not pin
  snapshots, and does not return an active `ErrTreeCloneUnsupported` path.
- **Checkpointed restore is library-only in v1.0.** The file-granularity
  restore checkpoint store, optimistic CAS conflict handling
  (`ErrCheckpointConflict`), and resume-by-binding logic live in the unlinked
  `restore_checkpoint.go` module and are not invoked by the shipped restore
  path. **There are no durable per-file checkpoints in v1.0**: a controller
  restart during copying starts a fresh attempt (a committed selection can
  still finish installation without recopying). If a checkpointed-resume
  build is not wired, do not claim file-level resume is active.
- **Snapshot retention still gates deletion.** Keep the source directory and
  snapshot until restores complete. Delete `VolumeSnapshot` objects and wait
  for Core snapshot deletion to drain before deleting the source PV; never
  remove a PV finalizer to bypass the retained-snapshot guard, and delete
  snapshots before disabling snapshots.

### Snapshot fence state

`CreateSnapshot` and a `DeleteVolume` with `deleteData: true` keep out of each
other's way through fence records in `/var/lib/qumulo-csi/snapshot-fences`. With
the default two controller replicas, and in the Kustomize base, that directory
is an `emptyDir`: each replica sees only its own records. The CSI sidecars elect
their leaders separately, so one replica can create a snapshot and the other
delete it.

The array therefore decides. Before the record of a finished snapshot can block
`DeleteVolume`, the driver asks the array for that snapshot and drops the record
if it is gone. If the array cannot answer, `DeleteVolume` fails and is retried.
`DeleteVolume` also lists the volume's snapshots on the array before it claims
the volume and again after, and `CreateSnapshot` refuses a claimed volume.

In multi-array mode every record belongs to one array. Arrays number their
directories and snapshots independently, so equal IDs on two arrays are common;
they do not block or release each other. The same snapshot name can be used once
per array.

Two gaps remain while records are private to each replica:

- **An interrupted `CreateSnapshot` can block `DeleteVolume` on one replica.** If
  the driver stopped before the array confirmed the snapshot, its record stays
  until the same request is retried on that replica. `DeleteVolume` there
  returns `Aborted` with "has unfinalized snapshot reservation". If the other
  replica finished the snapshot, delete the controller pod that reports the
  error; its replacement starts without the record.
- **`provisioningMode: shared-subdir` volumes get one array check, not two.** A
  snapshot that the other replica takes while such a volume is being deleted can
  lose its source directory.

To close both, run one replica with a PVC: `csi.controller.persistence.enabled=true`
and `csi.controller.replicaCount=1`. All requests then use one set of records
that survives restarts, at the cost of a standby controller.

## Upgrade and unreleased-format compatibility cleanup policy

**v1.0 is a clean break from pre-release scratch formats.** Fresh v1.0
installs do not need legacy pre-0.1.0 compatibility shims or migration steps.
Formats created by pre-release development builds (preview volume/snapshot
handles such as preview `boundDirectory` IDs, preview restore markers or
staging state, experimental reservation/fence records, and development chart
versions) are not supported upgrade inputs and must not be carried forward as
if they were released formats.

Before upgrading any pre-release or preview installation:

1. Quiesce all COSI and CSI controllers and stop provisioning retries; confirm
   no snapshot, grant, restore, purge, or deletion operation is in flight.
2. Back up the Qumulo credentials Secrets and the CSI handle-signing Secret
   (`qumulo-csi-handle-key`, plus any previous verification keys needed by
   current PVs). Losing a required key makes existing signed handles
   unverifiable.
3. Inventory preview PVs, exports/shares, snapshots, and private staging
   directories (`<basePath>/<protocol>/.csi-restore-*` and reserved
   `.csi-snapshot-*` records). Isolate or resolve preview objects before
   upgrading; do not delete a directory by name alone. Preserve any selected
   or served tree and any uncertain identity for operator review.
4. Delete preview `VolumeSnapshot` objects and wait for them to vanish on Core
   before deleting source PVs or disabling snapshots. Finish or explicitly
   clean up interrupted COSI grants/creates/purges using the recovery
   procedures in [install.md](install.md) and [csi.md](csi.md).
5. Install v1.0 into a clean namespace/state path when migrating from
   pre-release scratch formats, and recreate workload objects with v1.0
   handles and staged restores. Do not mix pre-release and v1.0 controllers or
   restore writers during rollout.

Upgrades within the released 0.2.0/v1.0 line still follow the documented
in-place notes: rotate credentials to exactly one authentication method per
Secret, use a dedicated `grant.key`, keep the same CSI handle-signing key
across rollout, requalify If-Match policy writes after a Core upgrade, and
repeat private-registry Helm image overrides on every upgrade. Release chart
and image versions are immutable semver; `latest`, `dev`, `main`, and empty
versions are rejected by the release tooling.

## Release tag protection and supply-chain gates

Release publication is restricted to exact protected semver tag refs
(`refs/tags/vMAJOR.MINOR.PATCH`) at the commit recorded by the release event;
`workflow_dispatch` must target that same tag ref. CI (`ci.yaml`) never
publishes on tag refs; tags are built, scanned, signed, and promoted only by
`release.yaml`. Publishing and keyless signing run behind the tag-restricted
GitHub `release` environment, and the release tests (`go vet`, `go test -race`,
csi-sanity harness/workflow tests, and the deploy-topology gate) must pass for
the tag commit before promotion. COSI, CSI, and doctor images are built once
into an OCI layout, each `linux/amd64` and `linux/arm64` manifest digest is
scanned with Trivy and exported as an SPDX SBOM before promotion. All six
per-platform SBOMs are retained for 90 days and attached to the GitHub
release. The exact scanned index digest is signed before its immutable
release tag is created. The CSI runtime image is published in the same repository as the
COSI image under the `-csi` tag suffix (`<IMAGE>:<version>-csi`), matching
Helm, Kustomize, and Makefile contracts; doctor remains in
`<IMAGE>-doctor`. The packaged Helm chart is produced only after image
promotion and embeds the verified COSI and CSI digests; mutable development
tags such as `latest` or `dev` are not valid release inputs. Existing tags
that resolve to a different digest are rejected rather than overwritten.
