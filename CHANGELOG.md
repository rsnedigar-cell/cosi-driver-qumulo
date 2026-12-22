# Changelog

## 1.0.0 - 2026-12-20

### Feature availability in v1.0

The shipped v1.0 binaries (`qumulo-cosi-driver`, `qumulo-csi-driver`, and
`qumulo-doctor`) link the core COSI/CSI lifecycles described below. Enterprise
journal/dataset, grant rotation/off-filesystem grants, guardrails/signed audit,
REST resilience, OTLP tracing, multi-array, floating-IP, namespace showback, and
topology-aware capacity integrations are **opt-in preview** and not
live-qualified. Each is off by default except topology-aware capacity. A Helm
value does not add runtime support to an older image. Zero-copy snapshots,
durable per-file restore checkpoints, disaster-recovery identity and failover,
namespace identity/Kerberos/AD, mount profiles, and OpenShift runtime/SCC
reconciliation remain library modules only with no supported runtime surface.
See `docs/status.md` and `docs/known-issues.md` for the authoritative matrix and
the mandatory PVC/single-writer or remote-journal HA requirements.

### Upgrade notes (read before upgrading)

- **Qualify the COSI policy writer before upgrade.** Managed creates and
  grants now fail closed by default. After testing stale-write rejection
  set `QUMULO_POLICY_IF_MATCH_VERIFIED=true` or Helm
  `qumulo.policyIfMatchVerified=true`. The explicit single-writer option
  requires excluding all other policy editors. See
  [policy qualification](docs/install.md#qualify-policy-writes).
- **Protect COSI lifecycle state.** Reserve the hidden record directories
  in the base paths for the driver. Grant retries reuse a credential
  encrypted under the driver base path. Supply a stable random `grant.key`
  in the COSI Secret before first use to separate replay from REST token
  rotation. See [replay and recovery](docs/install.md#protect-grant-replay-records).
  A legacy account without an ownership record cannot be adopted by name.
  Finish outstanding grants before upgrade and avoid mixed COSI writers.
- **CSI snapshot upgrade.** Quiesce all preview controllers and isolate
  any pending preview exports or shares. Reserve the private state paths
  and qualify permissions, exclusive creation and non-overwriting rename
  on Core before enabling snapshots. See [restore recovery](docs/csi.md#private-staging-and-recovery).
- **CSI rollback.** Newly issued signed `qv1` IDs decode on 0.2.0 with
  the same signing key. Keep a current controller for operations on bound
  exports and shares. Earlier preview IDs with `boundDirectory` still
  need a current decoder. See [mixed versions](docs/csi.md#mixed-versions-and-rollback).

- **CSI credentials Secret rename:** the CSI controller now requires its
  own Secret, `qumulo-csi-creds` (separate from COSI's
  `qumulo-cosi-creds`). The Kustomize/Helm CSI controller will not start
  until the renamed Secret exists; create it (one auth method + optional
  `ca.crt`) before upgrading the CSI stack. Helm installs that kept
  pointing CSI at `qumulo-cosi-creds` via `csi.existingSecret` keep working
  until the dedicated Secret is created.
- **Token + password Secrets are now rejected by default.** A credential
  source combining a token with username/password previously logged a
  warning and used the token; every RPC now fails closed (COSI also fails
  its startup preflight) until the Secret carries exactly one auth method.
  Transition switch (COSI only): `QUMULO_ALLOW_TOKEN_PASSWORD_OVERLAP=true`
  / Helm `qumulo.allowTokenPasswordOverlap=true`. CSI has no equivalent.
- **Class TLS overrides are rejected.** A BucketClass/BucketAccessClass
  `insecureSkipTLSVerify` value that differs from the driver-level
  `QUMULO_INSECURE_SKIP_TLS_VERIFY` fails validation (it could never cover
  IDs-only revoke/delete). Remove class-only `"true"` values or set the
  driver level (`qumulo.insecureSkipTLSVerify=true`) for labs.
- **CSI mount-option allowlist:** `NodePublishVolume` now rejects mount
  options outside a reviewed allowlist. Existing PVs whose StorageClasses
  pass options such as `nconnect`, `nolock`, or other unlisted flags will
  fail to publish after upgrade until the class options are removed.
- **Role script:** the two-argument `hack/create-driver-role.sh` form now
  requires `ALLOW_DESTRUCTIVE=1` to confirm the destructive grant.
- **Kustomize CA wiring:** the hard-coded
  `QUMULO_CA_FILE=/etc/qumulo/credentials/ca.crt` was removed from
  `deploy/kustomize/deployment.yaml`. A mounted `ca.crt` is auto-detected,
  so token-only Secrets (no `ca.crt`) now start under the stock overlay;
  set `QUMULO_CA_FILE` explicitly only for a CA outside the Secret.
- **Strict boolean env validation:** a malformed value for a boolean
  driver switch (e.g. `QUMULO_INSECURE_SKIP_TLS_VERIFY=yes`) previously
  read as `false`; the COSI driver now stops at startup with exit 2.
  Use `true` or `false` for `QUMULO_INSECURE_SKIP_TLS_VERIFY`,
  `QUMULO_POLICY_IF_MATCH_VERIFIED`, `QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES`,
  `QUMULO_ALLOW_TOKEN_PASSWORD_OVERLAP`, and
  `QUMULO_COSI_ENABLE_GRPC_REFLECTION`.

### Added

- **Helm COSI opt-ins** (previously env-only and unreachable from the
  packages): `qumulo.allowUnconditionalPolicyWrites`
  (`QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES`; the render fails when true
  with `replicaCount != 1` — single coordinated writer only),
  `qumulo.allowTokenPasswordOverlap` (above), and
  `qumulo.credentialsSecretName` / `qumulo.credentialsSecretNamespace`
  (driver-level credentials Secret for every RPC including revoke/delete;
  requires a custom deployment mounting a ServiceAccount token into the
  driver container). Commented-out equivalents ship in the Kustomize
  Deployment. The CSI controller reads none of these and keeps using its
  mounted Secret.
- **Enterprise Helm preview and persistence:** expose grant rotation/file
  grants, guardrails/audit, OTLP, REST resilience, CSI journal/dataset,
  multi-array with its trusted array registry, floating IPs, namespace showback,
  and handle verification files through typed values.
  COSI grant/audit state requires a single-replica PVC; local CSI state requires
  one `Recreate` PVC-backed replica, while HA is limited to qualified remote
  journal only. The default CSI controller now has writable bounded scratch at
  `/var/lib/qumulo-csi`; no enterprise state is placed on `emptyDir`.
- **CSI storage capacity:** configurable `csi.storageCapacity` aligns the
  CSIDriver, provisioner capacity flag, and CSIStorageCapacity RBAC for a
  topology/quota-aware driver build.
- **OpenShift 4.22/5.0:** API-discovery-based controller ID omission works
  without SCC reads or cluster-admin, with `openshift.force` for offline
  renders and explicit optional node `seLinuxOptions`.
- **Release gates:** all three source versions and `ldflags`-built `--version`
  outputs are checked (including doctor); per-platform SPDX SBOMs are retained
  for 90 days and attached to the release. Hygiene scanning now covers
  generated, vendored, test, and binary-looking files with only exact legacy
  fixture allowances.
- **kind e2e harness** (`hack/kind-e2e.sh --cluster`, `hack/e2e/`):
  requires a qualified policy writer or an explicit exclusive writer,
  installs the COSI v0.2.2 CRDs/controller, patches endpoint/TLS from the
  environment, asserts claim/access/Secret/Bucket objects exist before
  deletion, and verifies real revoke/delete teardown (never
  force-finalizes). `--preflight` now also asserts the Helm opt-in wiring,
  the single-replica render guard, and the e2e manifest names.
- **COSI creation receipts.** Exclusive directory creation and acknowledged
  bucket registration leave independent records bound to the spec and
  immutable root ID. The registration receipt includes Core creation time.
  See [interrupted creation](docs/install.md#recovering-an-interrupted-cosi-bucket-create).

### Fixed

- An absent bucket can resume only a previously authorized purge. Retained
  data survives repeated conflicting delete requests and driver restarts.
- A registration conflict or legacy intent alone cannot establish ownership.
- Grant persists and verifies the same credential before delivery and never
  retires existing keys. Explicit revoke cleans up the account and record.
- Grant and revoke preserve restricted statements. Policy writes verify the
  complete document and envelope and reject missing or altered content.
- The role helper reads piped JSON with Python or jq and compares exact
  privilege values. Run `./hack/create-driver-role_test.sh` offline.

### Changed

- Credential key aliases (`bearer`, `ca.pem`, `user`, `accessToken`) now
  apply identically to mounted files and API-read Secrets.
- `hack/kind-e2e.sh --cluster` now waits on COSI v1alpha1's
  `.status.bucketReady` / `.status.accessGranted` (there are no status
  conditions), renames the Namespace object for
  `KIND_E2E_APP_NAMESPACE` overrides, and substitutes the e2e ports as
  quoted strings so `restPort`/`s3Port` are never applied as integers.
  It also reads the BucketInfo document from the consumer Secret's
  `BucketInfo` key (the COSI v0.2.2 sidecar key; `"s3"` is only the
  driver's credentials-map key), waiting for the grant and that key to
  appear before asserting the Secret.
- **CSI volume snapshots** for `file.qumulo.com`: CreateSnapshot, DeleteSnapshot,
  ListSnapshots, and restore into a new volume from a snapshot dataSource.
  ListSnapshots is implemented and advertised (`LIST_SNAPSHOTS`) while
  snapshots are enabled, supports filtering and pagination, and returns
  `Unimplemented` while snapshots are disabled.
  Restore uses server-side copy and controller read-back. The
  snapshotter sidecar is off by default (Helm `csi.snapshots.enabled`,
  Kustomize overlay `deploy/csi/snapshots`) so clusters without snapshot CRDs
  keep a working CSI install. Unit-tested against the fake Qumulo server;
  live verification is pending. Zero-copy snapshot volumes and file-granular
  restore checkpoints remain library-only and are not linked in v1.0.

### Fixed

- **Restore isolation.** Each copy has fresh private directory and file IDs.
  A durable lease transition selects one verified tree for installation.
  Only then can NFS or SMB access be created. Restored volume IDs retain
  the 0.2.0 `qv1` field set and signed explicit zero capacity.
- **Snapshot compensation.** Publication and cleanup contend for one
  durable decision. A failed validation alone cannot delete a snapshot.
- **Restore verification.** Require explicit copy completion and compare
  all file bytes in bounded ranges. Check permissions and timestamps.
  Explicit ACLs, hard links, named streams, user metadata, file locks,
  archival state and unverifiable attributes block publication.
- **A deleted snapshot no longer blocks `DeleteVolume`.** Snapshot fence records
  are private to each controller pod by default. When one replica created a
  snapshot and the other deleted it, the record on the first replica blocked
  deletion of the volume there for good. The driver now asks the array for that
  snapshot and drops the record if it is gone. If the array cannot answer, the
  deletion still fails and is retried. See
  [snapshot fence state](docs/known-issues.md#snapshot-fence-state).
- **Multi-array snapshots stay apart.** Snapshot fence records were keyed by
  directory ID, which two arrays can share. Deleting a volume on one array could
  release the snapshot record of a volume on another. Records now belong to one
  array. Single-array records are unchanged.
- **`ListSnapshots` covers every trusted array.** In multi-array mode it listed
  only the array at `qumulo.endpoint`, with IDs the driver refused. See
  [ListSnapshots](docs/csi.md#snapshots-and-listsnapshots).
- **Multi-array mode starts.** With `csi.enterprise.multiArray.enabled=true` both
  CSI workloads exited at startup, because the chart had no value for the
  trusted array registry. The new `csi.enterprise.multiArray.trustedArrays` is
  mounted on the controller and the nodes, and rendering fails if it is empty.
  The driver also stopped refusing every volume that is not on the array at
  `qumulo.endpoint`. See [multi-array mode](docs/csi.md#multi-array-mode).
- **Floating IPs work.** The chart gave `csi.floatingIPs` only to the nodes, so
  the controller kept signing the static data server and the nodes refused
  every volume. Both now get the pool. Nodes also accept the static data server,
  so volumes created before the pool was set keep mounting. The CSI driver flag
  `--floating-ips` was parsed but had no effect; it now overrides
  `QUMULO_CSI_FLOATING_IPS`.
- **Showback metrics are switched on.** `metrics.showback.enabled=true` rendered
  quota alerts and a panel, but nothing exported their series. It now also sets
  `QUMULO_CSI_ENABLE_SHOWBACK` on the CSI controller, and the ServiceMonitor
  keeps the PVC namespace of each series. Turning showback on or off no longer
  makes a `CreateVolume` retry fail with `AlreadyExists`, and the chart renders
  no showback resources without the CSI driver.
- **The chart refuses more settings the driver cannot start with.** Rendering
  fails for duplicate array IDs or REST addresses, REST ports outside 1-65535,
  and `csi.floatingIPs` entries that are not IP addresses. If two trusted arrays
  have the same host, the bundled StorageClasses name the REST port.
- **CSI Kustomize snapshots overlay repaired.** `deploy/csi/snapshots`
  loaded its ancestor `../` and kustomize rejected the cycle. The shared
  resources and the CSI image tag now live in `deploy/csi/base/`:
  `deploy/csi` is a thin wrapper (13 objects; the Namespace stays a
  separate bootstrap in `deploy/namespace.yaml`) and the snapshots
  overlay points at `../base` (15 objects — only the snapshotter
  ClusterRole/Binding are added; the sidecar is a patch). Run
  `kustomize edit set image` in `deploy/csi/base`; the CI release-tag
  check reads `newTag` there.
- **Snapshot RBAC grants `volumesnapshots`.** The provisioner and
  snapshotter share the controller ServiceAccount, but no rule granted
  `volumesnapshots`, so a restore PVC could not bind (403). The
  snapshots overlay and Helm `csi.snapshots.enabled=true` now grant
  `get`/`list`/`watch`/`update` (external-provisioner v6.3.0), retaining
  VolumeSnapshotContent reads; nothing is granted while snapshots are
  disabled. Helm also wires `QUMULO_CSI_SNAPSHOTS_ENABLED` from
  `csi.snapshots.enabled` (Kustomize overlay sets `"true"`).
- **Helm snapshotter RBAC names bounded to 63 chars.** Appending
  `-snapshotter` to the 63-char provisioner helper rendered 75-char
  names at a 63-char override; a dedicated bounded helper now caps the
  prefix, locked by a long-name render check in CI and preflight.
- **Restore timeouts wired.** A restore copy runs as a detached background
  job bounded by the restore timeout (default 2h) that CSI retries join —
  it is not bounded by the provisioner timeout, which (120s in both
  packages) bounds only how long one `CreateVolume` RPC waits. Helm gains
  `csi.snapshots.restoreTimeout` (`QUMULO_CSI_RESTORE_TIMEOUT`) and keeps
  `csi.controller.provisionerTimeout`/`snapshotterTimeout` tunable; the
  Kustomize snapshots overlay sets `QUMULO_CSI_RESTORE_TIMEOUT="2h"`. A
  restart before verified selection recopies from scratch. There are no
  per-file checkpoints.

## 0.2.0 - 2026-08-17

First public release. Adds the `file.qumulo.com` NFS/SMB CSI driver beside
the `s3.qumulo.com` COSI driver and hardens both.

### Added

- **NFS/SMB CSI driver** (`file.qumulo.com`): dynamic PersistentVolumes on
  Qumulo file storage. Controller and privileged Linux node plug-in,
  digest-pinned provisioner/resizer/registrar/liveness sidecars, NFS 3 and
  4.1 mounts (v3 with `nolock`), SMB 3.1.1 with optional required
  encryption and access-based enumeration, directory-quota capacity with
  online expansion, and full cleanup on delete (`deleteData`).
- **Two runtime images**: the COSI driver ships on
  `gcr.io/distroless/static:nonroot` (no shell or userland); the CSI driver
  ships as `<image>:<tag>-csi` on Alpine with the NFS/CIFS mount helpers it
  execs. Both are multi-arch (amd64/arm64) with SBOM and provenance.
- **Brownfield import** (`existingBucketName`): claims can bind to an
  existing bucket. Imported handles are unmanaged — deletion unregisters
  but always retains data, and `purgeOnDelete` downgrades to retention.
- **Live integration suites**: `TestLiveDriverFlow` (full COSI lifecycle)
  and `TestLiveFileProtocolControlPlane` (NFS/SMB control plane) run
  against a real cluster; see docs/status.md for exactly what they proved.
- Install guide for Amazon EKS (ECR path included), Helm chart with values
  schema and instance isolation, Kustomize overlays for both drivers.

### Security

- Bucket-policy principals are written as `auth_id:<id>`, never by name:
  on Core 7.9.2.2, name principals can canonicalize against a deleted
  same-named identity and silently match nobody.
- Filesystem-ACL grant failures fail closed (no silent world-writable
  fallback; the legacy `aclFallbackChmod` parameter parses for
  compatibility but grants with it enabled are rejected). ACL
  read-modify-write is serialized and always round-trips `flags`,
  `rights`, `posix_special_permissions`, and `control`.
- Destructive operations verify immutable identity: bucket handles record
  the root path, file ID, and a driver-ownership marker; purge and
  root-directory deletion act only on roots the driver provably created,
  and anything unproven is retained, including buckets registered at the
  filesystem root.
- CSI volume handles are HMAC-authenticated with a dedicated Secret; node
  pods receive neither the Qumulo administrative credential nor a
  Kubernetes API token. SMB mount credentials exist only in a size-limited
  in-memory volume for the duration of the mount call. SMB share rights
  are Read+Write (never CHANGE_PERMISSIONS).
- Deployment defaults: dropped capabilities, runtime-default seccomp,
  read-only root filesystems, digest-pinned images and CI actions,
  resource requests/limits, loopback health listeners, NFS root squash to
  65534, explicit SMB trustees.
- Toolchain current: Go 1.26, gRPC 1.83, k8s.io v0.36; `govulncheck`
  reports no known vulnerabilities and runs in CI with `gofmt` and the
  race detector.

### Fixed

- Upgrades from 0.1.0 converge: legacy bucket/account handles grant
  against the live root, delete with data retention, and revoke with
  name-scoped cleanup — retries always terminate. Replayed delete/revoke
  contexts parse leniently so an unknown stored parameter can never make
  cleanup unreachable.
- Retried creates reconcile every requested property (versioning, object
  lock, quota) instead of reporting success on bare existence; the
  legacy-Core deny-by-default fallback survives a crash between creation
  and lockdown.
- Grant survives orphaned identities: key listing prefers
  `?user=<auth_id>` with an owner-filtered fallback, and key rotation
  cleans up unverifiable credentials after ambiguous failures.
- Connection cache keys fingerprint the full credential set (password, CA
  bundle, TLS mode), so rotations take effect without a restart. Mounted
  credentials carrying both a token and username/password use the token
  with a warning instead of failing every RPC.
- Malformed boolean parameters are rejected as `INVALID_ARGUMENT` instead
  of silently taking defaults (`deleteRootDir: "flase"` cannot enable data
  deletion).
- CSI provisioning works with standard sidecar behavior: reserved
  `csi.storage.k8s.io/*` parameters are accepted, Kubernetes-added
  volume-context keys are tolerated, unpublish can proceed by validated
  target path when a handle no longer decodes, and SMB share
  reconciliation compares trustees by the specified identifier instead of
  a field-for-field comparison that never converges.

### Validated

Everything above was exercised against live Qumulo Core 7.9.2.2 and a
Kubernetes 1.36 cluster: full COSI claim → grant → application S3 PUT/GET,
real NFS 4.1, NFS 3, and encrypted SMB 3.1.1 pod mounts with IO, online
expansion, ordered teardown, and 0.1.0-object upgrade teardown.
docs/status.md is the authoritative record of what is and is not proven.

## 0.1.0

- COSI v1alpha1 Identity + Provisioner (`s3.qumulo.com`)
- Bucket create/delete: private-by-default, prefix, versioning, object lock, quota, purge, brownfield import
- Grant/revoke: per-access local user, key rotation, policy merge, filesystem ACE on the bucket root
- Version gate (floor 7.2.0, absolute 5.3.3) + feature detection
- Helm + Kustomize, Prometheus metrics, fake-Qumulo unit suite
- Core 7.9.2.x compatibility: `primary_group` on user create, no policy `Resource`, `%2F` file refs, access-key list without pagination when `user=` is set, flexible `uid` JSON
