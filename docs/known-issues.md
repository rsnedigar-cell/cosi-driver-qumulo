# Enterprise release known issues and operational notes (v1.0)

This document records the v1.0 operational boundary for `cosi-driver-qumulo`
(`s3.qumulo.com` COSI and `file.qumulo.com` NFS/SMB CSI). It complements
[status.md](status.md), [install.md](install.md), and [csi.md](csi.md).
Nothing here grants permission to bypass a safety guard; where a guard fails
closed, stop and reconcile the underlying state first.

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
- **Hung NFS mounts use an escalating unmount ladder.** `NodeUnpublishVolume`
  runs normal unmount, then force unmount, then a bounded lazy unmount when
  permitted, verifying `/proc/self/mountinfo` identity and detach at each
  stage. A hung helper is supervised; while it is unresolved the target
  returns `ErrUnmountInProgress` instead of starting a second unsynchronized
  unmount. The CSI `-csi` image runs `/sbin/tini` as PID 1 so zombie
  `mount`/`umount` helper children are reaped.
- **Lazy unmount is not a repair for a hung server.** `umount -l` detaches the
  mount from the namespace, but processes holding open files or in-flight NFS
  I/O can keep kernel references alive, and tasks may remain in uninterruptible
  I/O until the server/network recovers. If a lazy detach still reports the
  target mounted or a helper remains stuck, cordon and drain the node, resolve
  the network/Qumulo outage, and reboot the node if kernel state cannot be
  released. Do not delete a PV finalizer or force-remove state to bypass an
  unresolved unmount.
- **NFSv4 state and network loss:** firewall rules must permit the node's real
  data-plane path to the Qumulo data server (NFS 4.1 TCP 2049 or the site's
  NFS 3 service ports; SMB TCP 445). A node that cannot reach the data server
  will block or fail pod teardown until the mount is detached or the node is
  recovered.

## OpenShift 4.22 and 5.0 SCC and SELinux notes

OpenShift 4.22 and 5.0 enforce Security Context Constraints
(`security.openshift.io/v1`) and SELinux on the node.

- **COSI and CSI controller workloads** fit the default `restricted-v2` SCC:
  they run non-root as UID/GID `65532`, drop all capabilities, disable
  privilege escalation, use the runtime-default seccomp profile, and use a
  read-only root filesystem. Do not grant them `privileged`.
- **The CSI node DaemonSet requires the `privileged` SCC.** It intentionally
  runs privileged with host networking, mounts the kubelet root with
  bidirectional mount propagation, and executes `mount.nfs`/`mount.cifs` in
  the host mount namespace. Bind the SCC only to the node ServiceAccount, not
  cluster-wide. For the standalone Kustomize manifests the default account is
  `qumulo-csi-node` in `qumulo-cosi`:

  ```bash
  oc adm policy add-scc-to-user privileged -z qumulo-csi-node -n qumulo-cosi
  ```

  For Helm, substitute the rendered node ServiceAccount name
  (`<release>-cosi-driver-qumulo-csi-node` by default) and namespace. Confirm
  `oc get scc` and the pod's `openshift.io/scc` annotation show the intended
  SCC on both OpenShift 4.22 and 5.0 before enabling CSI.
- **SELinux `context=` mount options are rejected by design.** Do not add
  `context=...` to a StorageClass `mountOptions` list or to a custom PV. The
  driver allowlist rejects it, and container-runtime SELinux labeling of
  host-mounted kubelet paths plus the privileged SCC is the supported path.
  Keep SELinux enforcing; do not disable it cluster-wide to make a mount work.
  If a site policy requires an explicit `seLinuxOptions` context on a pod,
  apply it through OpenShift policy and verify NFS/SMB access and mount
  propagation rather than overriding mount labels.
- **SCC and SELinux failures are fail-closed.** A node pod denied by SCC
  admission, or a mount denied because a requested option is outside the
  allowlist, must be corrected in the manifest/SCC binding rather than by
  relaxing the driver's mount validation.

## Snapshots: zero-copy read-only enforcement and writable restore checkpoints

- **Zero-copy snapshot volumes are strictly read-only.** Provisioning accepts
  only `SINGLE_NODE_READER_ONLY` or `MULTI_NODE_READER_ONLY` mount
  capabilities; writable modes (including RWO and RWX writer modes), block
  volumes, and writable mount options are rejected. The manager creates a
  dedicated read-only NFS export over the canonical `.snapshot` path and
  verifies the export remains read-only. No file data is copied for this path.
- **Zero-copy pins protect the source snapshot.** A durable per-snapshot pin
  record is compare-and-swap updated before the volume is exposed; snapshot
  deletion is refused while a pin exists (tombstoned deletion state also
  fails closed). Snapshot deletion therefore requires deleting the zero-copy
  volume/pin first. A backend without server-side tree cloning returns
  `ErrTreeCloneUnsupported`; callers use the checkpointed writable restore
  path instead.
- **Writable restores are checkpointed at file granularity.** The restore
  checkpoint stores the restore identity, snapshot/source/destination IDs,
  verify mode, generation/revision, counters, and a binding for each completed
  file (file ID, parent, name, type, size, mode, owner, group, change version,
  and optional SHA-256 when checksum verification is selected). Checkpoints
  are persisted every `DefaultCheckpointEveryN` (16) completed files and via
  optimistic CAS; a stale generation/revision fails with
  `ErrCheckpointConflict` rather than overwriting newer progress.
- **Resume requires the same request and verification mode.** A restart with a
  mismatched restore identity or verify mode fails closed. Resumed files are
  re-read and re-verified against their stored parent/name/metadata/version
  binding (and digest in checksum/full modes) before being skipped; a moved,
  resized, changed, or missing destination blocks resume. A crash mid-file
  restarts that file because temporary files are never published before
  verification. `VerifyModeSampled` is the default; `VerifyModeChecksum` and
  `VerifyModeFull` are stricter operator choices. `QUMULO_CSI_RESTORE_TIMEOUT`
  (default `2h`) bounds the detached restore job; the provisioner `--timeout`
  only bounds one `CreateVolume` RPC wait.
- **Snapshot retention still gates deletion.** Keep the source directory and
  snapshot until restores complete. Delete `VolumeSnapshot` objects and wait
  for Core snapshot deletion to drain before deleting the source PV; never
  remove a PV finalizer to bypass the retained-snapshot guard.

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
`workflow_dispatch` must target that same tag ref. Publishing and keyless
signing run behind the tag-restricted GitHub `release` environment. COSI, CSI,
and doctor images are built once into an OCI layout, each `linux/amd64` and
`linux/arm64` manifest digest is scanned with Trivy and exported as an SPDX
SBOM before promotion, and the exact scanned index digest is signed before its
immutable release tag is created. The three images use distinct repositories so
a prerelease suffix can never collide with another target's tag. The packaged
Helm chart is produced only after image promotion and embeds the verified COSI
and CSI digests; mutable development tags such as `latest` or `dev` are not
valid release inputs. Existing tags that resolve to a different digest are
rejected rather than overwritten.
