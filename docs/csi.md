# NFS and SMB CSI driver

The `file.qumulo.com` CSI driver dynamically provisions Qumulo-backed
PersistentVolumes for Linux workloads. It is a separate service from the
`s3.qumulo.com` COSI driver: COSI manages S3 buckets, while CSI manages file
directories, quotas, NFS exports, SMB shares, and node mounts.

The release image contains two binaries:

| Binary | Purpose |
|---|---|
| `/qumulo-cosi-driver` | COSI Identity and Provisioner services for S3 |
| `/qumulo-csi-driver` | CSI Identity, Controller, and Node services for NFS/SMB |

`qumulo-csi-driver` accepts `--mode=controller`, `--mode=node`, or
`--mode=all`. The provided deployments run controller and node separately;
`all` is intended for tests or a deliberately combined deployment. Node mode
requires Linux, root privileges, the NFS/CIFS mount helpers in the release
image, and host mount propagation into the kubelet directory.

## Security boundaries and required Secrets

Use three separate Secrets. They serve different trust domains and must not
be combined:

| Secret | Mounted or supplied to | Required keys | Purpose |
|---|---|---|---|
| `qumulo-cosi-creds` | COSI driver only | `token` or `username` + `password`, optional `ca.crt`, recommended `grant.key` | COSI administrative Qumulo REST operations and [grant replay](install.md#protect-grant-replay-records) |
| `qumulo-csi-creds` | CSI controller only; never CSI node | exactly one of `token` or `username` + `password`; optional `ca.crt` | CSI administrative Qumulo REST operations |
| `qumulo-csi-handle-key` | CSI controller and every CSI node | `key`, at least 32 bytes | HMAC authentication of CSI volume handles |
| `qumulo-smb-credentials` | Kubelet passes it only to SMB `NodePublishVolume` | `username` + `password`; optional `domain` | SMB data-plane mount authentication |

The controller REST identity should have only the Qumulo privileges required
to manage directories, quotas, NFS exports, and SMB shares. The CSI node
DaemonSet must not receive this administrative Secret. Conversely, SMB mount
credentials are not controller credentials and are not mounted globally into
the node pod. The node writes them to a mode-`0600` file in a size-limited,
in-memory directory for the mount call, then removes the file.

Create and back up a dedicated handle key before installation:

```bash
kubectl create namespace qumulo-cosi
kubectl create secret generic qumulo-csi-handle-key \
  --namespace qumulo-cosi \
  --from-literal=key="$(openssl rand -base64 48)"
```

The key file must contain at least 32 bytes and be identical on every
controller and node replica. Volume IDs are immutable, HMAC-SHA256-signed
handles that bind the protocol, endpoint, data server, Qumulo directory and
share/export identities, quota setting, and deletion policy.
Tampered handles and handles for another configured endpoint are rejected.

### Mixed versions and rollback

Keep the same signing key on both sides of a 0.2.0 rollout. New `qv1`
IDs use the 0.2.0 field set. A signed explicit `capacityBytes: 0` signals
that the backend description must include the original directory ID.
0.2.0 omitted zero and accepts explicit zero. Actual capacity is reported
separately. Legacy handles retain their original description checks.
The new driver also reads preview IDs containing `boundDirectory`, which
0.2.0 cannot decode. Inventory those before rolling back.

The old decoder can read new IDs, but the 0.2.0 controller expects an
older export/share description. Keep a current controller for validation,
expansion and deletion of bound volumes. Do not strip the directory suffix
or edit a PV handle. Confirm real mounts and controller behavior in a
staging rollout before allowing mixed versions.

Back up the signing Secret with persistent storage metadata. New binaries
can verify previous keys via `QUMULO_CSI_HANDLE_VERIFICATION_KEY_FILES`.
Retain every needed verification key and defer signing-key changes until
all 0.2.0 consumers are gone. Losing a required key prevents use of its IDs.

Create the controller and SMB Secrets separately:

```bash
# Run on an administrative qq client. This prompts securely for the SMB
# password; use that same value in the Kubernetes Secret below.
qq auth_add_user --name k8s-smb --password

kubectl create secret generic qumulo-csi-creds \
  --namespace qumulo-cosi \
  --from-literal=token='PASTE_THE_QUMULO_ACCESS_TOKEN' \
  --from-file=ca.crt=./qumulo-ca.crt

kubectl create secret generic qumulo-smb-credentials \
  --namespace qumulo-cosi \
  --from-literal=username='k8s-smb' \
  --from-literal=password='PASTE_THE_SMB_PASSWORD'
```

Production TLS verification is on by default. Because a factory Qumulo
management certificate is self-signed, include the issuing CA as `ca.crt` as
shown, or install a certificate trusted by the image. For a lab only, omit the
CA and set `QUMULO_INSECURE_SKIP_TLS_VERIFY: "true"` in the standalone
ConfigMap, or Helm `csi.insecureSkipTLSVerify=true`. Never use that bypass in
production.

The bundled SMB StorageClass uses `LOCAL/k8s-smb` as the Qumulo REST trustee
identity for the share ACL. That `LOCAL` trustee namespace is not the client
login domain. Omit `domain` in the mount Secret for an unqualified
Qumulo-local SMB login, as above. If client authentication requires a domain,
set it to the actual cluster/NetBIOS or directory domain. NFS mounts do not
use an SMB credential Secret. An existing AD/LDAP user can replace the local
user, but the StorageClass trustee and Secret login/domain must be changed
together. The SMB user does not need the controller's Qumulo REST role.

## Access-policy defaults

The driver refuses to create a volume unless `allowedNetworks` is supplied
on the StorageClass or `--allowed-networks` is configured for the process.
Set `allowAllHosts: "true"` only when an unrestricted storage network is an
intentional design decision. This guard applies to both NFS host restrictions
and SMB network permissions.

NFS defaults to root squash, mapping UID and GID 0 to anonymous UID/GID
`65534`. SMB defaults to required encryption and access-based enumeration.
An SMB share also requires one explicit trustee:

- `smbTrusteeAuthID`, or
- both `smbTrusteeDomain` and `smbTrusteeName`.

`allowAllSMBUsers: "true"` grants the share to `WORLD/Everyone` and is an
explicit, broader alternative. It cannot be combined with trustee fields.
The trustee controls the Qumulo share ACL; the node-publish Secret controls
the client identity used to mount the share. Configure them to describe the
same intended access boundary.

The bundled StorageClasses use directory mode `0777` because the CSIDriver's
`fsGroupPolicy` is `None` and arbitrary pod UIDs otherwise cannot write a
new, administrator-owned root. Host/network restrictions, NFS root squash,
SMB share ACLs, and SMB credentials remain the primary access boundaries.
Use a narrower mode when workload identities and permissions are managed
consistently.

## Install with Kustomize

Before creating Kubernetes objects, complete the Qumulo service-user and
filesystem setup in [qumulo-setup.md](qumulo-setup.md): create
`/k8s-volumes` as an administrator and grant the controller identity effective
and inheritable access below it. The least-privilege role cannot create this
top-level root from `/` by itself.

1. Edit [`deploy/csi/base/configmap.yaml`](../deploy/csi/base/configmap.yaml) and set:
   `QUMULO_ENDPOINT`, `QUMULO_DATA_SERVER`, and a restricted
   `QUMULO_CSI_ALLOWED_NETWORKS` value.
2. Edit [`deploy/csi/base/storageclasses.yaml`](../deploy/csi/base/storageclasses.yaml).
   Replace the example networks, and configure an SMB trustee or explicitly
   enable `allowAllSMBUsers`.
3. If the release image is not pullable from GHCR, point the standalone
   Kustomization at the registry you published in the main install guide:

   ```bash
   cd deploy/csi/base
   kustomize edit set image \
     ghcr.io/rsnedigar-cell/cosi-driver-qumulo="${REPO}:0.2.0-csi"
   cd ../../..
   ```

   You can edit `deploy/csi/base/kustomization.yaml` directly instead.
   That file owns the CSI `newTag` (the `deploy/csi/kustomization.yaml`
   wrapper only points at `base`); the CI release-tag check reads it there.
4. Create the three Secrets described above. If only NFS is enabled, the SMB
   Secret is not needed.
5. Confirm `/var/lib/kubelet` is the kubelet root on every node. If it is not,
   update the host paths, node `--kubelet-root`, and registrar
   `--kubelet-registration-path` together.
6. Render before applying:

```bash
kubectl kustomize deploy/csi
kubectl apply -k deploy/csi
kubectl -n qumulo-cosi rollout status deployment/qumulo-csi-controller
kubectl -n qumulo-cosi rollout status daemonset/qumulo-csi-node
```

The complete manifest notes are in
[`deploy/csi/README.md`](../deploy/csi/README.md).

## Install with Helm

CSI is disabled by default in the chart. Create the Secrets, then enable it
with an endpoint, a data server, at least one restricted network, and an SMB
mount Secret:

```bash
helm upgrade --install qumulo-cosi deploy/helm/cosi-driver-qumulo \
  --namespace qumulo-cosi \
  --create-namespace \
  --set image.tag=0.2.0 \
  --set csi.enabled=true \
  --set qumulo.endpoint=qumulo-rest.example.com \
  --set csi.dataServer=qumulo-data.example.com \
  --set-string 'csi.allowedNetworks[0]=10.20.0.0/16' \
  --set csi.storageClasses.smb.smbTrusteeDomain=LOCAL \
  --set csi.storageClasses.smb.smbTrusteeName=k8s-smb \
  --set csi.storageClasses.smb.credentialsSecret=qumulo-smb-credentials
```

If this command upgrades a release installed from ECR or another private
mirror, repeat its `image.repository`, `image.tag`, and any `image.digest`
override, or pass the same values file again. Do not rely on an earlier
one-off `--set image.repository=...` remaining in effect when it is omitted
from an upgrade. Use `--reuse-values` only when retaining every previous
release override is intentional.

The chart uses `qumulo.existingSecret` for the COSI controller credential,
`csi.existingSecret` (default `qumulo-csi-creds`) for the CSI controller
credential, and `csi.handleKeySecret` for the handle key. The COSI and CSI
Secrets are separate by design: both drivers reject a Secret combining a
token with username/password by default (COSI has a transition-only
`qumulo.allowTokenPasswordOverlap` switch; CSI has no equivalent and always
rejects), so sharing one Secret makes rotation unpredictable. Rotate each Secret atomically with
exactly one authentication method. Existing releases that pointed CSI at
`qumulo-cosi-creds` keep working by setting `csi.existingSecret=qumulo-cosi-creds`
until the dedicated Secret is created. See the chart
[`values.yaml`](../deploy/helm/cosi-driver-qumulo/values.yaml) and
[`README.md`](../deploy/helm/cosi-driver-qumulo/README.md).

## StorageClass parameters

All values are strings in Kubernetes `StorageClass.parameters`. Boolean
values are parsed strictly; misspellings fail provisioning.

### Common parameters

| Parameter | Default | Notes |
|---|---|---|
| `protocol` | none | Required: `nfs` or `smb`. |
| `endpoint` | process endpoint | Optional, but when set it must match the controller's configured endpoint. Arbitrary per-volume endpoints are rejected. |
| `basePath` | `/k8s-volumes` | Absolute, non-root Qumulo path. Directories are placed below `<basePath>/<protocol>/`. |
| `allowedNetworks` | process default | Comma- or semicolon-separated client network rules. Required unless `allowAllHosts=true`. |
| `allowAllHosts` | `false` | Omits protocol network restrictions. Use only for an intentionally unrestricted storage network. |
| `directoryMode` | `0777` | Four-digit octal mode from `0000` through `0777`. |
| `quotaEnabled` | `true` | Creates a directory quota using the requested PVC capacity. Keep enabled for expandable volumes; expansion is rejected when quota enforcement was disabled at creation. |
| `deleteData` | `true` | After deleting the export/share, delete the backing directory by immutable file ID. Set `false` to retain data. |
| `tenantID` | unsupported | Tenant-aware preview APIs are deliberately rejected; this release uses stable Qumulo v2 NFS/SMB APIs. |

### NFS parameters

| Parameter | Default | Notes |
|---|---|---|
| `nfsVersion` | `4.1` | Supported values: `3`, `4.1`. The node controls the mount version and uses `sec=sys`. **`4.1` requires cluster-side NFSv4 enablement first** — Qumulo Core ships with v4 disabled, and enabling it conflicts with the factory `/` export; see [qumulo-setup.md](qumulo-setup.md#csi-file-protocol-setup) before using the default. `3` needs no cluster preparation (mounted with `nolock`). |
| `nfsExportPrefix` | `/k8s` | Absolute Qumulo NFS export-path prefix. |
| `nfsRequirePrivilegedPort` | `false` | Require clients to use a privileged source port. |
| `nfsRootSquash` | `true` | Maps root to the configured anonymous UID/GID. |
| `nfsAnonymousUID` | `65534` | Unsigned 32-bit UID used by root squash. |
| `nfsAnonymousGID` | `65534` | Unsigned 32-bit GID used by root squash. |

### SMB parameters

| Parameter | Default | Notes |
|---|---|---|
| `smbRequireEncryption` | `true` | Requires share encryption; node mounts use SMB 3.1.1 and `seal`. |
| `smbAccessBasedEnumeration` | `true` | Hides entries the SMB identity cannot access. |
| `smbTrusteeAuthID` | none | Qumulo immutable authentication ID for the allowed share trustee. Mutually exclusive with domain/name. |
| `smbTrusteeDomain` | none | Trustee domain; requires `smbTrusteeName`. |
| `smbTrusteeName` | none | Trustee name; requires `smbTrusteeDomain`. |
| `allowAllSMBUsers` | `false` | Uses `WORLD/Everyone`; cannot be combined with trustee parameters. |
| `csi.storage.k8s.io/node-publish-secret-name` | none | Required for SMB: Secret containing `username`, `password`, and optional `domain`. |
| `csi.storage.k8s.io/node-publish-secret-namespace` | none | Namespace containing the SMB mount Secret. |

Unknown StorageClass parameters are rejected so a misspelled deletion or
security setting cannot silently take its default. `basePath` and
`nfsExportPrefix` must be clean, absolute, non-root paths without control
characters. The exact original parameter set is part of the durable create
identity; changing explicit settings under an existing CSI name returns
`AlreadyExists` rather than mutating that volume.

StorageClass-supplied mount flags may add ordinary NFS/CIFS options, but the
driver rejects credentials, bind/remount options, protocol downgrades, and
other options that would override its security controls. SMB is always
mounted as 3.1.1. NFS is mounted as the version recorded in the signed
handle. Both use `nodev` and `nosuid`.

## Provisioning, expansion, and deletion

For each CSI volume, the controller:

1. Derives a deterministic resource name from the CSI request name.
2. Creates or reconciles a Qumulo directory under
   `<basePath>/<protocol>/<resource-name>`.
3. Creates a directory quota at the PVC's requested capacity when enabled.
4. Creates or reconciles an NFS export or SMB share without ever retargeting
   an existing protocol resource to another directory.
5. Returns a signed, endpoint-bound volume handle to Kubernetes.

Retries are idempotent. A name already used with a conflicting protocol,
export path, or backing directory fails instead of being silently reused.
Online expansion grows the directory quota and never shrinks an existing
quota. The controller reports the actual committed quota when it is already
larger than the request. A volume created with `quotaEnabled: "false"` fails
expansion clearly because the requested capacity could not be enforced.
Network filesystems do not need node-side filesystem expansion.

One residual needs manual operator recovery: if a mkdir response is lost,
or the controller restarts after a failed cleanup, an empty volume directory
may be left under `<basePath>/<protocol>/<resource-name>` with no durable
CSI record. Retries then fail with `AlreadyExists` ("volume name is already
in use with different parameters"). Verify the directory is empty and has no
export/share or other owner, remove it, and retry the provision; the next
attempt creates it cleanly. Do not remove a non-empty directory.

With `reclaimPolicy: Delete`, `DeleteVolume` first removes the export/share.
When the signed handle records `deleteData: true`, it then verifies that the
path still refers to the original immutable Qumulo directory ID before
queuing tree deletion. If the path has been replaced, deletion fails safely.
With `deleteData: false`, the directory and its data remain after the
protocol resource is removed. `reclaimPolicy: Retain` prevents Kubernetes
from asking the driver to delete the volume at all.

## Snapshots

The CSI driver can create Qumulo directory snapshots and restore them into
**new** volumes. Create, delete, and restore are implemented (`ListSnapshots`
is not — see below); they are unit-tested against a fake Qumulo server and
**not yet live-verified**.
Qumulo snapshots are copy-on-write and instantaneous. Restore walks the
snapshot and copies files server-side, so restore time grows with data size.

This is unreleased relative to v0.2.0. Do not claim it proven until
`docs/status.md` says so.

### Cluster prerequisites

Install the Kubernetes snapshot CRDs and snapshot-controller **before**
enabling the sidecar. A snapshotter sidecar crashloops if the CRDs are
absent. Pin the same external-snapshotter release used by the sidecar
(v8.2.1):

```bash
kubectl apply -k "https://github.com/kubernetes-csi/external-snapshotter/client/config/crd?ref=v8.2.1"
kubectl apply -k "https://github.com/kubernetes-csi/external-snapshotter/deploy/kubernetes/snapshot-controller?ref=v8.2.1"
```

The Qumulo identity also needs `PRIVILEGE_SNAPSHOT_READ` and
`PRIVILEGE_SNAPSHOT_WRITE` (see [qumulo-setup.md](qumulo-setup.md)); without
them snapshot create/delete/list fails and — because the driver lists
snapshots before deleting a live directory — ordinary volume deletion can
block too. The role helper grants them only on request:
`QUMULO_SNAPSHOT_PRIVILEGES=1 ALLOW_DESTRUCTIVE=1 hack/create-driver-role.sh csi ...`.
Sufficiency of these two privileges alone is not yet live-verified.

### Enable the sidecar

Helm (default `csi.snapshots.enabled=false`):

```bash
helm upgrade --install qumulo-cosi deploy/helm/cosi-driver-qumulo \
  --namespace qumulo-cosi --create-namespace \
  --set qumulo.endpoint=qumulo.example.internal \
  --set csi.enabled=true \
  --set csi.snapshots.enabled=true \
  --set-string 'csi.allowedNetworks[0]=10.0.0.0/8'
```

Kustomize keeps the sidecar **out** of `deploy/csi` so a default apply stays
safe. After the CRDs exist:

```bash
kubectl apply -k deploy/csi/snapshots
```

Kustomize layout: `deploy/csi/base/` holds the shared resources and owns
the CSI image tag (`newTag`); `deploy/csi/kustomization.yaml` is a thin
wrapper over `base` (13 objects) and `deploy/csi/snapshots` points at
`../base` plus the snapshotter RBAC (15 objects — the extra two are the
snapshotter ClusterRole and ClusterRoleBinding; the sidecar itself is a
Deployment patch, not a new object). The snapshots overlay also sets
`QUMULO_CSI_SNAPSHOTS_ENABLED=true` on the driver container; the default
render (and Helm `csi.snapshots.enabled=false`) sets it to `"false"` and
renders no snapshotter sidecar or `volumesnapshots` RBAC. The provisioner
and snapshotter share the controller ServiceAccount, so that RBAC grants
the provisioner the `volumesnapshots` `get`/`list`/`watch`/`update` it
needs to bind a restore PVC (external-provisioner v6.3.0), retaining the
existing VolumeSnapshotContent reads. Verify authorization as the rendered
ServiceAccount before relying on restores.

Neither packaging path creates a `VolumeSnapshotClass`. Worked example
(class + snapshot + restore PVC): `deploy/csi/example-snapshots.yaml`
(not part of any Kustomize render — kubeconform has no CRD schema for it).
Restore PVCs may use either the NFS or SMB StorageClass; directory data is
protocol-agnostic.

Restore timeouts: a restore is **not** a synchronous copy bounded by the
provisioner. `CreateVolume` starts a detached background copy job and waits
for it only until the RPC context ends; the job keeps running (bounded by
the restore timeout below) and the provisioner's retry joins the same job
instead of restarting the copy. The provisioner `--timeout` therefore
bounds how long one `CreateVolume` RPC waits before the provisioner
retries and joins — it does not bound the copy. Both packages use the same
provisioner default, `120s` (Helm `csi.controller.provisionerTimeout`;
Kustomize `deploy/csi/base/controller.yaml` — the snapshots overlay keeps
that value; edit the provisioner args list there to tune). The snapshotter
default (`300s`; Helm `csi.controller.snapshotterTimeout`) bounds
snapshot create/delete RPCs, not the restore copy.

The copy itself is bounded by `QUMULO_CSI_RESTORE_TIMEOUT`, a Go duration
such as `2h` or `1h30m` (the driver refuses values under one minute at
startup). The driver's built-in default is `2h`. Helm exposes it as
`csi.snapshots.restoreTimeout` (default `"2h"`, rendered as
`QUMULO_CSI_RESTORE_TIMEOUT` only when snapshots are enabled); the
Kustomize snapshots overlay sets the same env var (`"2h"`) on the driver
container in `deploy/csi/snapshots/controller-patch.yaml` — edit that
value to tune. Raise it for trees that plausibly need longer than 2 hours
to copy. Progress is not checkpointed durably: a controller restart, or a
job that exceeds the restore timeout, recopies from the beginning on the
next attempt (entries already staged by the same request are reused and
re-verified, never trusted blindly).

### Restore fidelity and failure limits

A restore copies regular-file contents and directories and verifies each
file's size. It applies each file's mode — and owner/group when Core
reports them — after its content, deepest directories first. Everything
else is **not preserved** and is dropped silently: Qumulo ACLs (including
POSIX special permissions beyond the mode bits), extended attributes,
named streams, timestamps, and hard-link identity (linked files become
independent copies). Do not rely on a restored volume keeping the source's
ACL-based access or timestamps; if a file needs a richer ACL than its
mode, set permissions on the restored volume explicitly after provisioning.

Symlinks and special files (devices, FIFOs, sockets) are not copied: any
such entry fails the whole restore explicitly (`FailedPrecondition`) and
the destination is never published as a usable volume. Names the REST
client cannot create fail the same way. Check for symlinks/special files
in a source tree before promising a restore from it. When Core reports
them, the restore is rejected from the snapshot's `/aggregates/` totals
**before** any staging is written; the copy itself still rejects such
entries as a backstop.

Two further fail-closed rules protect the copy. Every directory listing
page must report `child_count`, stable across pages, matching the entries
actually listed — a page without it (or a count that changes mid-listing)
aborts the restore rather than trusting an unverifiable tree. And a
multi-request file copy binds `source_stream_id`/`source_etag` from the
first copy-chunk continuation, requires them (and the source identity)
to stay identical in every later continuation, and forwards them on
every later request; a continuation that changes source, stalls, or
carries an unusable validator fails the restore.

Restore ownership across replicas: both packages run two controller
replicas, and the pending claim in the export/share description carries
the owning job's token and a lease sequence while a copy runs —
`; restore=pending; owner=<token>; lease=<n>` (a new claim is bare
`; restore=pending`; a released claim keeps its sequence with no owner:
`; restore=pending; lease=<n>`). Only the owner may write into the
staging directory; it renews the lease roughly every 20 seconds while
its job runs. A `CreateVolume` on another replica for the same claim
answers `Aborted` (“a snapshot restore into this volume is running on
another controller replica; retry later”) instead of copying in
parallel. If the owning replica crashes (or restarts with a new token),
another replica takes the claim over only after observing it unchanged
for the full lease — about 2 minutes. An owner that loses its claim
stops writing and deletes nothing. A job that fails for any other reason
releases the claim (`owner=` removed, lease incremented) once all of its
requests have returned, so a retry on any replica resumes at once. A
permanent failure (for example an unsupported entry) for an exact
request is remembered for about 10 minutes and answered from memory,
instead of re-staging, re-copying, and re-deleting on every retry.

If a restore then fails permanently (for example an unsupported entry) on
a volume whose StorageClass sets `deleteData: "false"`, the driver keeps
the unpublished staging claim — marked `restore=pending` (with its
`lease=<n>` sequence, and no `owner=`) in the export/share description —
and logs `remove it manually` with the path, because deleting user data
was opted out of. The claim is never returned as a usable volume, but it
blocks reusing the name until it is removed. **Do not remove a claim
whose lease is still live**: if the description carries `owner=<token>`
and the lease is still advancing (or changed within the last ~2
minutes), a copy is running on some replica — leave the staging alone
and let the provisioner retry (`Aborted`) or the lease expire. Manual
cleanup, in order:

1. Delete the restore PVC so the provisioner stops retrying (the staging
   was never published and no workload can be using it).
2. Re-read the export/share description and confirm the claim is no
   longer owned (`owner=` absent) with a lease that has stopped
   advancing; if an `owner=` is present and the lease is still live,
   stop here and wait — that replica may still be writing.
3. Verify the staging path is `<basePath>/<protocol>/<resource-name>` for
   that PVC and that it resolves to the same directory ID the claim
   carries; refuse to proceed if the path now names a different object.
4. Remove its NFS export or SMB share, then tree-delete the staging
   directory by that verified ID. Never delete by path alone when the ID
   does not match, and never touch the source directory or snapshot.
5. Retry the provision with a corrected source (a snapshot containing a
   symlink or special file can never restore successfully).

Snapshot IDs are compact `qs2:` handles:
`qs2:<snapshot id>.<source directory id>.<32-hex name digest>.<mac>`.
The MAC (a truncated HMAC-SHA256 over the endpoint and REST port as well
as the body) binds the ID to this cluster's endpoint without carrying it
in clear; the worst case is 101 bytes, inside the CSI 128-byte limit.
Legacy `qs1:` signed-JSON IDs from earlier lab builds still decode for
delete/restore but are never emitted. Like volume IDs, `qs2:` IDs are
authenticated with `qumulo-csi-handle-key`: back that Secret up and do
not rotate it while any snapshot or PV created with it exists.

### Retained-snapshot dependency (read before deleting a source PV)

Restore still copies from the **live source directory**, so a retained
driver-created snapshot (`csi-` name suffix) keeps that directory — and
therefore the source PV — alive. `DeleteVolume` with `deleteData: true`
fails `FAILED_PRECONDITION` while any such snapshot exists for the
directory, and the PV/PVC stays pending deletion. This protection is
deliberate and stays in place until restore by snapshot identity alone
(no live source) is proven live.

Release procedure, in order:

1. Delete the `VolumeSnapshot` objects for the source (and any PVCs
   restored from them that you no longer need).
2. Wait until the snapshots are actually gone on Qumulo (`in_delete`
   drained) and the VolumeSnapshot objects have disappeared — a delete
   request returning 202 does not mean the snapshot has vanished.
3. Only then delete the source PVC/PV; `DeleteVolume` now proceeds.

Do not force-delete the PV or remove its finalizer to bypass the guard:
that strands the Qumulo directory and, with `deleteData: true`, risks
losing the only copy a retained snapshot restores from.

### Delete snapshots before disabling snapshots

Snapshots taken while the feature was enabled must be deleted **before**
you disable it (`csi.snapshots.enabled=false`, or applying `deploy/csi`
instead of `deploy/csi/snapshots`). While snapshots are enabled, the
guard above blocks `DeleteVolume` (`deleteData: true`) until every
driver-created snapshot of the source is gone, so the dependency is
enforced. Once disabled, the driver stops advertising snapshots, stops
creating them, and no longer calls the snapshot APIs before deleting a
live directory — ordinary deletion proceeds — but the retained snapshots
still exist on Qumulo with no way to restore from them and no guard
keeping their source directory alive: deleting the source PV then
tree-deletes the very directory those snapshots restore from.

So, in order: delete every `VolumeSnapshot` (and any restored PVCs you
no longer need), wait until the snapshots have actually vanished on
Qumulo (`in_delete` drained), and only then disable the feature.
`DeleteSnapshot` stays available while disabled, so snapshots missed
beforehand can still be removed afterwards; to restore from a retained
snapshot you must re-enable the feature first. Do not disable snapshots
as a shortcut around the retained-snapshot guard.

Users will see a `.snapshot/` directory inside NFS/SMB mounts. Restores skip
that directory and never recurse into it.

ListSnapshots is **not** implemented or advertised, in either mode. The
driver never advertises `LIST_SNAPSHOTS` and does not implement the RPC,
so it falls through to the embedded `Unimplemented` handler: a CSI
volume ID is a signed handle that cannot be reconstructed from Core
state, so a listing could not populate the required `source_volume_id`
of every entry. When snapshots are enabled the driver advertises
`CREATE_DELETE_SNAPSHOT` (`CreateSnapshot`, `DeleteSnapshot`, and
restore as a `CreateVolume` content source); with snapshots disabled it
advertises no snapshot capability, `CreateSnapshot` returns
`Unimplemented`, and `DeleteSnapshot` alone stays available to clean up
snapshots taken earlier.

Cloning, group snapshots, snapshot expiry/scheduling, raw
block volumes, Windows node mounting, tenant-aware preview APIs, and volume
shrinking are not supported in this release.

## Network requirements

| Source | Destination | Traffic |
|---|---|---|
| CSI controller | Qumulo REST endpoint | HTTPS, normally TCP 8000 |
| Linux CSI nodes | Qumulo data server | NFS 4.1 on TCP 2049, or the site's NFS 3 service ports |
| Linux CSI nodes | Qumulo data server | SMB on TCP 445 |

The REST endpoint and data server may be different names, but both are
process-level configuration. A PV cannot substitute arbitrary hosts in its
signed handle. Configure firewalls and Qumulo host/network restrictions for
the worker-node addresses that actually originate mount traffic.

## Uninstall safely

Resolve every PVC/PV first. For `Delete` volumes, wait for Kubernetes and the
Qumulo tree-delete job to finish; for data you are retaining, record the
backing directory and share/export before removing the PV object. Only then
remove the standalone stack with `kubectl delete -k deploy/csi` or disable it
through the Helm release. Preserve `qumulo-csi-handle-key`, the controller
credential, and any SMB credential while even one CSI PV remains. Never delete
the shared `qumulo-cosi` namespace as a cleanup shortcut while CSI volumes
exist.

## Verify

```bash
kubectl get csidriver file.qumulo.com
kubectl get storageclass qumulo-nfs qumulo-smb
kubectl apply -f deploy/csi/example-pvcs.yaml
kubectl get pvc,pv
```

The repository contains an opt-in live Qumulo CSI control-plane integration
test, but it is not run by the default unit suite. In this release's
development environment, unit/API-client tests passed; the CSI live test and
Linux NFS/SMB mount path were not live-verified. Validate both protocols with
representative pods and your actual identity, network, and failover design
before production rollout.
