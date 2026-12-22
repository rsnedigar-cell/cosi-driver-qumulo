# Project status

Independent Kubernetes storage integration for Qumulo. Release 1.0.0 includes
the `s3.qumulo.com` COSI driver and the separate `file.qumulo.com` NFS/SMB CSI
driver. It is not a Qumulo product and is not a fork of `csi-driver-qumulo`.

## Feature availability in v1.0

v1.0 ships three binaries built from `cmd/`: `/qumulo-cosi-driver`,
`/qumulo-csi-driver`, and `/qumulo-doctor`. Core behavior, opt-in enterprise
preview behavior, and library-only modules are separate categories below.
Enterprise previews are disabled by default, with one exception: topology-aware
capacity (`csi.storageCapacity`) defaults to `true`. A Helm value or a
unit-tested library is **not** a production-readiness or live-qualification claim; verify that the
selected binary consumes the corresponding environment variable and qualify the
exact Core/Kubernetes deployment before enabling it. Modules listed as library
only have no supported flag, env var, StorageClass parameter, or CRD surface and
must not be relied on at runtime.

**Active in the shipped binaries**

- **COSI Identity/Provisioner:** bucket create/delete, private-by-default
  buckets, brownfield `existingBucketName` import, per-`BucketAccess` local
  user + S3 access key + `auth_id` policy statement + inheritable filesystem
  ACE, conditional policy-write qualification (`QUMULO_POLICY_IF_MATCH_VERIFIED`
  or the single-writer opt-in `QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES`),
  create receipts and purge records under the base path, and encrypted grant
  replay records stored on the Qumulo filesystem under
  `$QUMULO_BASE_PATH/.qumulo-cosi-grants/` wrapped with `grant.key`.
  One S3 access key is issued per account; there is no automatic key
  rotation, and a retried Grant replays the saved credential record rather
  than rotating it.
- **CSI Identity/Controller/Node:** dynamic NFS/SMB volume provisioning,
  non-shrinking quota expansion, guarded `deleteData`, signed `qv1` handles
  (controller HMAC-SHA256 + Ed25519 signing; node verification with the
  derived Ed25519 public key only), NFS 3/4.1 and SMB 3.1.1 mounts, and
  snapshots create/delete/list/restore when the snapshot sidecar is enabled
  (unit-tested against the simulator/fake Qumulo server; not live-qualified).
  `ListSnapshots` is implemented and advertised (`LIST_SNAPSHOTS`) when
  snapshots are enabled; with snapshots disabled it returns `Unimplemented`.
  In multi-array mode an unfiltered listing covers every trusted array.
  The shipped tenancy posture is `fsGroupPolicy: None`, default
  `directoryMode: "0777"`, NFS `sec=sys`, no per-namespace Kerberos/AD
  identity mapping, and no `VOLUME_MOUNT_GROUP` support.
- **CSI behavior with unit/fake-server coverage only**, added after the live
  runs recorded below:
  - Nodes advertise `GET_VOLUME_STATS` and answer it from the mounted target.
  - A StorageClass may set `provisioningMode: shared-subdir`. The bundled
    classes keep the default, `per-volume`. See
    [csi.md](csi.md#shared-subdirectory-volumes).
  - `NodeUnpublishVolume` runs `umount`, then `umount -f` if the target is still
    mounted, then `umount -l` only if one of those attempts timed out. See
    [known-issues.md](known-issues.md#nfssmb-mounts-and-hung-nfs-lazy-unmount-caveats).
  - The snapshot fence refuses `DeleteVolume` with `deleteData: true` while a
    driver-created snapshot of the volume exists or is being created. Its
    records are private to each controller pod by default, so the array has the
    final say. See [known-issues.md](known-issues.md#snapshot-fence-state).
- **Observability:** HTTP `/metrics` and `/readyz` on the COSI driver, CSI
  controller (`QUMULO_CSI_METRICS_ADDRESS`, default `:9091` in the chart),
  and CSI node (`QUMULO_CSI_METRICS_ADDRESS`, chart default `:9092`). The
  registered series are `qumulo_cosi_rpc_total`,
  `qumulo_cosi_rpc_duration_seconds`, `qumulo_cosi_api_errors_total`,
  `qumulo_cosi_delete_intent_total`, `qumulo_csi_operations_total`,
  `qumulo_csi_cleanup_total`, and `qumulo_csi_retries_total`.
- **Doctor:** non-mutating `preflight`, `doctor`, and `support-bundle`
  subcommands in the `--target doctor` image.
- **Packaging:** Helm chart, Kustomize overlays, and the manual OpenShift
  node SCC/hostPath policy in `deploy/openshift`. There is no OLM operator
  and no `QumuloDriver` CRD in v1.0.

**Enterprise preview — opt-in except storage capacity; not live-qualified**

These integrations have unit/fake-server coverage and deployment wiring, but
are not represented as generally available or live-proven. All of them are off by
default except storage capacity (`csi.storageCapacity`), which is on. Leave the
others disabled unless the selected release binary documents and consumes the
named setting.
In particular, installing a newer chart does not add enterprise runtime support
to an older image.

- **COSI grant and policy integrations:** two-key grant rotation, the
  file-backed off-filesystem grant store, guardrails, signed audit, and
  OpenTelemetry tracing. The default remains the on-Qumulo encrypted grant
  replay path with one S3 access key per account and no automatic rotation.
  Grant-rotation state, file-backed grants, and audit require a persistent
  single-writer COSI volume and a separately protected audit signing Secret.
- **REST resilience and telemetry:** the opt-in read cache, circuit breaker,
  admission control, and OTLP exporter. Strict-consistency policy/ETag,
  session, version, and raw-file reads are not cacheable. The in-memory trace
  exporter is for local debugging only, not an unbounded production buffer.
- **CSI enterprise integrations:** journal/dataset state, multi-array mode,
  floating-IP selection, topology-aware capacity, namespace showback metrics,
  and OpenTelemetry tracing are preview surfaces in an enterprise-wired image.
  They have no live failover, mount, or capacity qualification claim here. See
  [csi.md](csi.md#opt-in-enterprise-preview-state-and-capacity) for what each
  one needs and does not cover. Local journal/dataset state requires one
  `Recreate` controller with a PVC. Multiple controller replicas are permitted
  only for remote-journal-only operation with the dataset writer disabled and
  qualified conditional writes (`QUMULO_POLICY_IF_MATCH_VERIFIED=true`). The
  default two-replica `/var/lib/qumulo-csi` `emptyDir` is writable scratch only,
  never durable enterprise state. See [known-issues.md](known-issues.md#enterprise-preview-persistence-and-ha).
- **Helm storage capacity (on by default):** `csi.storageCapacity=true`
  configures the `CSIDriver`, external-provisioner `--enable-capacity`, and
  `csistoragecapacities` RBAC as one unit. It is supported only with the
  topology-aware `GET_CAPACITY` runtime wiring; it does not advertise capacity
  by itself and must be disabled for an older/custom image without that RPC. It
  must also be disabled by hand for multi-array mode, where `GetCapacity` fails.

**Present as library modules only — not linked or enabled in v1.0**

- Zero-copy snapshot volumes and checkpointed restore
  (`zerocopy_snapshot.go`, `restore_checkpoint.go`). The shipped snapshot path
  remains copy/restore, not zero-copy or durable per-file checkpoint resume.
- Disaster-recovery identity and failover (`dr_identity.go`,
  `dr_failover.go`). No RPC uses them, and v1.0 has no failover feature.
- Per-namespace identity, Kerberos/AD, and `VOLUME_MOUNT_GROUP`
  (`namespace_identity.go`).
- Object Lock retention/legal-hold transition policy beyond the base
  `objectLockEnabled` bucket-create parameter.
- Mount profiles (`nconnect` profiles etc.) and the mount supervisor in
  `datapath.go`. The unmount escalation and floating-IP selection described
  above are separate code that does ship.
- OpenShift runtime detection/namespace-range reconciliation and the SELinux
  node option merge (`internal/csidriver/openshift.go`). Helm's API-discovery
  based fixed-ID omission is deployment logic, not activation of those Go
  libraries. OpenShift still requires the manual node SCC/hostPath policy;
  `spec.selinuxContext` does not exist in v1.0.

## COSI validation

Proven against **Qumulo Core 7.9.2.x** on a disposable lab cluster, plus
the fake-Qumulo unit suite:

- `DriverGetInfo`, `CreateBucket`, `DeleteBucket`, `GrantBucketAccess`, `RevokeBucketAccess`
- Private bucket create at `<basePath>/<name>` (the live-proven layout; an
  earlier request-fingerprinted path variant was removed in review)
- versioned bucket/account IDs with immutable directory/auth identities and a
  managed-root ownership marker; legacy `q1` handles converge: grant resolves
  the root by name, delete unregisters with data retention, revoke performs
  name-scoped best-effort cleanup and always terminates
- Brownfield `existingBucketName` import (unmanaged handle: deletes retain
  data, purge downgrades to retention) and `bucketPrefix`
- Per-`BucketAccess` local user + access key + `auth_id` bucket-policy
  statement + inheritable filesystem ACE — the live default path uses **no
  `0777` fallback** (the `aclFallbackChmod` parameter parses for
  compatibility but grants with it enabled are rejected)
- kind + COSI v0.2.2 controller + this driver: `BucketClaim` → Ready `Bucket`
  → granted Secret → application PUT/GET (path-style SigV4)

The full COSI lifecycle including every behavior above was re-locked live on
Core **7.9.2.2** (2026-08-17) via
`go test -tags=integration -run TestLiveDriverFlow ./test/integration`
(create → retry reconciliation → grant → key rotation → idempotent revoke →
purge via the recorded managed root → legacy root-bucket purge converging by
retention), and end-to-end in kind with the released distroless image:
claim/grant/Secret/boto3 PUT-GET, ordered teardown, and deletion of
BucketAccess/BucketClaim objects created by an earlier build (upgrade-path
convergence).

Operational note: the COSI controller caches `BucketInfo` per
`credentialsSecretName`. Reuse of the same secret name across a
force-finalized (manually unstuck) BucketAccess can resurface stale contents;
normal ordered deletion does not have this problem. Prefer fresh secret names
when recreating access objects after manual intervention, and prefer
long-lived access tokens over session bearer tokens in the driver Secret —
session tokens expire and wedge every RPC until replaced.

## CSI implementation and validation

The 1.0.0 CSI stack implements and unit-tests:

- CSI Identity, Controller, and Linux Node services under `file.qumulo.com`;
- dynamic directory, directory-quota, NFS-export, and SMB-share lifecycle;
- idempotent create reconciliation without retargeting an existing resource;
- NFS 3 and 4.1 mounts and SMB 3.1.1 mounts;
- root-squashed NFS rules, encrypted/ABE SMB shares, explicit trustees, and
  restricted client networks by default;
- controller-only Qumulo REST credentials and node-publish-only SMB
  credentials;
- immutable HMAC-signed volume handles shared between controller and node;
- online, non-shrinking quota expansion; and
- deletion guarded by the original immutable Qumulo directory ID.

The Qumulo NFS/SMB v2 API clients, CSI RPC behavior, mount command
construction, secret-file handling, handle authentication, and Kubernetes
manifest rendering are covered by automated tests. The default suite passes:

```bash
go test ./...
```

Live-proven on Core **7.9.2.2** (2026-08-17):

- `TestLiveFileProtocolControlPlane` (opt-in destructive control-plane
  suite): NFS export and SMB share lifecycle against the real v2 APIs.
- Full end-to-end in kind (Kubernetes 1.36) with the released `-csi` image:
  dynamic provisioning of the example PVCs, a pod writing and reading
  through a real **NFS 4.1** mount (root-squashed to 65534), a real
  **NFS 3** mount (`vers=3,nolock` negotiated, no client rpc.statd needed),
  and a real **SMB 3.1.1 encrypted** mount (`k8s-smb` trustee +
  node-publish Secret), online expansion 10Gi → 12Gi through the resizer
  and directory quota, and ordered teardown that removed the exports,
  shares, and backing directories (`deleteData: "true"`).

CSI volume snapshots (create/delete/list/restore-copy) are **unit-tested
against the fake server/simulator only**. `ListSnapshots` is implemented and
advertised (`LIST_SNAPSHOTS`) when snapshots are enabled. They are not
live-verified, and live qualification
is a separate gate (council §7 checklist item 5: multi-page tree,
multi-chunk file, hash comparison after changing the live source,
interrupted-restore retry preserving existing destination data, deletion
polled to completion). Packaging is fixed: `deploy/csi/base/` owns the
shared resources and image tag, `deploy/csi` wraps it (13 objects) and
`deploy/csi/snapshots` adds the snapshotter RBAC (15 objects), including
the provisioner-required `volumesnapshots` `get`/`list`/`watch`/`update`
on the shared controller ServiceAccount. Helm likewise gates the sidecar,
that RBAC, and `QUMULO_CSI_SNAPSHOTS_ENABLED` on `csi.snapshots.enabled`
(default false), bounds snapshotter RBAC names to 63 chars, and exposes
`csi.snapshots.restoreTimeout` (`QUMULO_CSI_RESTORE_TIMEOUT`, default
`2h`; the restore copy runs as a detached background job bounded by it
that provisioner retries join, while `csi.controller.provisionerTimeout`
— `120s` in both packages — bounds only how long one `CreateVolume` RPC
waits; no durable restore checkpoints exist yet, so a controller restart
recopies). A retained
snapshot keeps its source PV pending deletion because restore still
requires the live source directory — delete VolumeSnapshots first and
wait for them to vanish (procedure in `docs/csi.md`); keep that protection
until independent restore is proven. Assumed REST shapes pending a live lock:

| Surface | Assumed shape |
|---|---|
| `POST /v3/snapshots/` | `{name_suffix, source_file_id, expiration: ""}` → snapshot object; visible name `<id>_<suffix>` (Core 7.11.0 requires the field and rejects `null` with HTTP 400) |
| `GET /v3/snapshots/` | Required `filter` query; `{entries, paging}`; `id` is a JSON number |
| `DELETE /v3/snapshots/{id}` | 202; 404 treated as success |
| Directory listing | `GET /v1/files/{ref}/entries/?snapshot=<id>` |
| File restore | `POST /v1/files/{dest}/copy-chunk` with `source_id` + `source_snapshot`; continuations bind and forward `source_stream_id`/`source_etag` |
| Feature floor | Directory snapshots gated at Core 5.3.3 (pending confirmation of the v3 introducing version) |

Remaining validation gaps, stated plainly: AD/LDAP SMB trustees were not
exercised (local trustee only; explicitly deprioritized by the project
owner); the arm64 image has never run on ARM hardware; and the
least-privilege Qumulo role has not yet carried a live pass (admin token
used). Do not claim those proven.

## Core 7.9.2 API locks (do not “fix” without re-testing live)

These are live cluster behaviors, not guesses:

| Surface | Behavior |
|---|---|
| `POST /v1/users/` | Requires `primary_group` as the numeric id string (local Users is typically `"513"`). Password must meet complexity (3 of lower/upper/digit/special). |
| Bucket policy PUT | `Resource` is rejected (`ResourceSpecified`). Working statements are `Principal` + `Action` only. |
| Policy principals | Must be `auth_id:<id>`. A `local:<name>` principal is resolved at PUT time and, after a same-named user was deleted and recreated, canonicalizes against the REMOVED identity — stored as `local:` (empty), matching nobody; every S3 request 403s. (Verified 2026-08-17.) |
| S3 after Grant | Policy Allow is not enough; the bucket directory must be writable by the new user. The driver writes an inheritable ACE and fails closed if that cannot be done; the former `0777` fallback is rejected. |
| ACL PUT | Every ACE must include `flags` — omitting it fails the whole `aces` array with `decode_error`, and GET may return ACEs without it. Send `flags`, `rights`, `posix_special_permissions`, `control` always. (Verified 2026-08-17.) |
| Identity tombstones | Deleting a local user does NOT delete its S3 access keys. Name-based lookups (`?user=<name>`) can then 400 with `cred_invalid_local_user_error` against the removed identity. Use `?user=<auth_id>`, fall back to full listing filtered by owner. (Verified 2026-08-17.) |
| `POST /v1/s3/buckets/` | When `path` is set, `create_fs_path` must be present too, else `decode_error: field 'create_fs_path' not found`. (Verified 2026-08-17.) |
| `GET /v1/s3/buckets/{name}` | 405 (DELETE/PATCH only) whether or not the bucket exists. Client lists and filters; after an authoritative listing without the bucket, the client synthesizes not-found (never surfaces the 405 — delete idempotency keys off it). |
| `GET .../policy` | Returns the **bare** policy document; the ETag is only in the response header (no `{policy, etag}` wrapper). |
| File refs | One encoded path including the leading slash: `/v1/files/%2Fbase%2Fname/info/attributes`. |
| `GET /v1/users/` | Bare JSON array (not always `{users:[…]}`). `uid` may be a string, including `""`. |
| `GET /v1/s3/access-keys/?user=` | Must not also send `limit` / `after`. |
| Empty-bucket delete | `delete-root-dir=true` 409s if a prefix directory remains after object delete. |
| AWS SDK checksums | Default trailer checksums fail; use `when_required`. |
| REST JSON bodies | Rejected if they carry a UTF-8 BOM (`MalformedBucketPolicy("expected value at line 1 column 1")`). Relevant to hand-driven `curl` from Windows, not the driver. |
| `GET /v2/nfs/exports/` | Returns a **bare JSON array** (no `{entries}` envelope). `restrictions[].required_authentication_mode` is a real v2 field — Core returns it (e.g. `AUTHENTICATION_MODE_NONE`). (Verified 2026-08-17.) |
| NFSv4 enablement | Core ships with `v4_enabled: false`; `mount.nfs4` then fails with `Protocol not supported`. Enabling v4 (`PATCH /v2/nfs/settings`) is refused with `nfs_export_tree_name_is_prefix_error` while any export path is a prefix of another — the factory `/` export conflicts with every driver export and must be removed or narrowed first. (Verified 2026-08-17.) |
| Collection POST paths | `POST /v1/users` (no trailing slash) is 404; the collection is `/v1/users/`. The same trailing-slash rule applies to the other v1 collections. |

## Known limitations and operational notes

1. **Least-privilege Qumulo user** is documented and scripted; live
   validation so far used an admin identity.
2. **Real-cluster and live mount e2e are not in CI.** Unit/API tests, fake
   control-plane tests, manifest rendering/schema checks, `gofmt`, the race
   detector, and `govulncheck` are.
3. **Optional class features:** quota and `purgeOnDelete` were re-locked live
   on 7.9.2.2 (2026-08-17); versioning and object lock have unit coverage
   and API-shape verification only.
4. **The arm64 image is cross-compiled in CI** and has not been executed on
   ARM hardware.
5. **CSI handle key durability is operationally critical.** Back up
   `qumulo-csi-handle-key` and do not rotate it while any associated PV
   exists. See [csi.md](csi.md).

Module: `github.com/rsnedigar-cell/cosi-driver-qumulo`.
Image: `ghcr.io/rsnedigar-cell/cosi-driver-qumulo`.
