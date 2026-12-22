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

Use separate Secrets. They serve different trust domains and must not be
combined:

| Secret | Mounted or supplied to | Required keys | Purpose |
|---|---|---|---|
| `qumulo-cosi-creds` | COSI driver only | `token` or `username` + `password`, optional `ca.crt`, required `grant.key` | COSI administrative Qumulo REST operations and [grant replay](install.md#protect-grant-replay-records) |
| `qumulo-csi-creds` | CSI controller only; never CSI node | exactly one of `token` or `username` + `password`; optional `ca.crt` | CSI administrative Qumulo REST operations |
| `qumulo-csi-handle-key` | CSI controller only; never CSI node | `key`, at least 32 bytes | Signs CSI volume and snapshot handles (HMAC-SHA256 plus Ed25519) |
| `qumulo-csi-handle-verify-pubkey` | CSI node pods only; never the controller credential Secret | `pubkey`, base64 of the 32-byte Ed25519 public key | Lets nodes verify controller-signed handles without the signing key |
| `qumulo-smb-credentials` | Kubelet passes it only to SMB `NodePublishVolume` | `username` + `password`; optional `domain` | SMB data-plane mount authentication |

The controller REST identity should have only the Qumulo privileges required
to manage directories, quotas, NFS exports, and SMB shares. The CSI node
DaemonSet must not receive this administrative Secret, and it never receives
`qumulo-csi-handle-key`: nodes hold only the derived Ed25519 public key and
cannot sign or forge handles. Conversely, SMB mount credentials are not
controller credentials and are not mounted globally into the node pod. The
node writes them to a mode-`0600` file in a size-limited, in-memory directory
for the mount call, then removes the file.

Create and back up a dedicated handle signing key before installation:

```bash
kubectl create namespace qumulo-cosi
openssl rand -base64 48 > ./handle.key
kubectl create secret generic qumulo-csi-handle-key \
  --namespace qumulo-cosi \
  --from-file=key=./handle.key
```

The key file must contain at least 32 bytes and be identical on every
controller replica. Volume IDs are immutable, HMAC-SHA256-signed handles
that bind the protocol, endpoint, data server, Qumulo directory and
share/export identities, quota setting, and deletion policy. The same
handle encoding also carries an Ed25519 signature so verify-only nodes can
authenticate handles. Tampered handles and handles for another configured
endpoint are rejected.

### Derive and create the node verification public key

The node public key is the 32-byte Ed25519 public key whose seed is
`SHA-256(handle key bytes)`. Derive it from the same key file with the
shipped CLI (the `make handle-verify-pubkey` target runs the equivalent
self-contained openssl/python3 derivation in `hack/derive-handle-verify-pubkey.sh`):

```bash
# Use the built binary from the release image/build, or:
#   go run ./cmd/qumulo-csi-driver --print-handle-verify-pubkey --handle-key-file=./handle.key > ./pubkey
./bin/qumulo-csi-driver \
  --print-handle-verify-pubkey \
  --handle-key-file=./handle.key > ./pubkey

# Equivalent Makefile target:
# make handle-verify-pubkey HANDLE_KEY_FILE=./handle.key > ./pubkey

kubectl create secret generic qumulo-csi-handle-verify-pubkey \
  --namespace qumulo-cosi \
  --from-file=pubkey=./pubkey
```

The command prints the base64 (standard encoding) 32-byte public key to
stdout. Both install paths require the Secret `qumulo-csi-handle-verify-pubkey`
by default (Helm `csi.handleVerifyPubKeySecret` defaults to that name and
Kustomize mounts the same Secret non-optionally); it must contain the key
`pubkey`. The node DaemonSet mounts it read-only at
`/etc/qumulo/handle-verify-pubkey` and sets
`QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE=/etc/qumulo/handle-verify-pubkey/pubkey`.

Re-derive and recreate this Secret whenever the handle key changes, and keep
the Secret in sync with the controller key. If you set Helm
`csi.handleVerifyPubKeySecret=""` the node verification Secret mount and env
var are omitted; node handles then cannot be verified and every
`NodePublishVolume`/`NodeStageVolume` fails closed with
"CSI handle signing key is unavailable". The only bypass is the explicit
legacy-migration opt-out `QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES=true`,
which is unset in both shipped manifests and must not be used in production.

### Mixed versions and rollback

Keep the same signing key available to controllers across a 0.2.0 rollout,
and mount the matching public key on v1.0 nodes. New `qv1`
IDs use the 0.2.0 field set. A signed explicit `capacityBytes: 0` signals
that the backend description must include the original directory ID.
0.2.0 omitted zero and accepts explicit zero. Actual capacity is reported
separately. This also applies to restored NFS and SMB volumes. The
snapshot identity is part of the signed specification fingerprint.
Equivalent `qs1` and `qs2` sources resolve to the same specification.
No source fields are added to the volume ID. The volume ID can still
exceed 128 bytes. Legacy handles retain their original description checks.
The new driver also reads preview IDs containing `boundDirectory`, which
0.2.0 cannot decode. Inventory those before rolling back.

The old decoder can read new IDs, but the 0.2.0 controller expects an
older export/share description. Keep a current controller for validation,
expansion and deletion of bound volumes. Do not strip the directory suffix
or edit a PV handle. Confirm real mounts and controller behavior in a
staging rollout before allowing mixed versions.

Back up the signing Secret with persistent storage metadata. Controllers
can verify previous full keys via
`QUMULO_CSI_HANDLE_VERIFICATION_KEY_FILES`; Helm exposes this as the ordered
`csi.handleVerificationKeySecrets` list (each existing Secret contains `key`),
with read-only mounts only on the controller. Never mount those signing keys
on nodes. `csi.nextHandleKeySecret` can preload a controller next key, but node
public-key overlap and any signing switch remain a separate migration step.
Retain every needed verification key and defer signing-key changes until all
0.2.0 consumers are gone. Losing a required key prevents use of its IDs.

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
new, administrator-owned root. NFS mounts always use `sec=sys`; there is no
Kerberos/AD per-namespace identity mapping in the shipped v1.0 binary (that
module is library-only — see [status.md](status.md#feature-availability-in-v1.0)).
Host/network restrictions, NFS root squash, SMB share ACLs, and SMB
credentials remain the primary access boundaries. Use a narrower mode when
workload identities and permissions are managed consistently.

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
     ghcr.io/rsnedigar-cell/cosi-driver-qumulo="${REPO}:1.0.0-csi"
   cd ../../..
   ```

   You can edit `deploy/csi/base/kustomization.yaml` directly instead.
   That file owns the CSI `newTag` (the `deploy/csi/kustomization.yaml`
   wrapper only points at `base`); the CI release-tag check reads it there.
4. Create the Secrets described above: `qumulo-csi-creds`,
   `qumulo-csi-handle-key`, `qumulo-csi-handle-verify-pubkey` (derived with
   `--print-handle-verify-pubkey`), and `qumulo-smb-credentials` when SMB is
   enabled. If only NFS is enabled, the SMB Secret is not needed.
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
  --set image.tag=1.0.0 \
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

## Opt-in enterprise preview, state, and capacity

Journal/dataset state, multi-array mode, floating-IP selection, namespace
showback, OTLP tracing, and topology-aware capacity are **preview** capabilities
in an enterprise-wired image. Each is off by default except topology-aware
capacity (`csi.storageCapacity`), and none is live-qualified for failover or
production mounting. Do not infer support from a Helm value alone: an older
image that does not consume the variable is unsupported. Zero-copy snapshot
volumes, durable per-file restore checkpoints, disaster-recovery identity and
failover, namespace identity, and mount profiles remain library-only; this
section does not enable them.

The chart enforces these persistence rules:

- Local journal or dataset operation requires a writable PVC through
  `csi.controller.persistence.enabled=true` and exactly one controller replica.
  The Deployment uses `Recreate` and mounts the claim at
  `/var/lib/qumulo-csi`; rendering fails for `emptyDir` local state or a
  multi-replica dataset/PVC writer.
- Multiple controller replicas require remote-journal-only operation:
  `csi.enterprise.journal.remoteDir` must name the array-side directory,
  dataset/local persistence must be disabled, and
  `qumulo.policyIfMatchVerified=true` is allowed only after stale `If-Match`
  rejection is qualified on the exact Core build. Test backup and recovery of
  the array-side journal; this configuration is not itself a failover proof.
- Without enterprise local state, `/var/lib/qumulo-csi` is a bounded writable
  `emptyDir` required by the read-only root filesystem. It is private to each
  controller pod and holds only snapshot fence records, floating-IP choices and
  handle records; see
  [Enterprise preview persistence and HA](known-issues.md#enterprise-preview-persistence-and-ha).
  It is scratch, not durable enterprise state. The chart does not migrate it to
  a PVC or back up either location.

`csi.storageCapacity=true` aligns `CSIDriver.spec.storageCapacity`, the
external-provisioner `--enable-capacity=true` argument, and
`csistoragecapacities` RBAC. Enable it only with topology/quota-aware
`GET_CAPACITY` runtime wiring; whole-cluster free space without topology/quota
handling is not sufficient, and the chart cannot advertise the RPC by itself.
Set it to `false` for an older/custom driver build and in
[multi-array mode](#multi-array-mode).

On OpenShift 4.22/5.0, Helm `openshift.autoDetect=true` omits fixed controller
IDs based only on API discovery; offline renders need
`--api-versions security.openshift.io/v1` or `openshift.force=true`. Install
and bind `deploy/openshift/scc-csi-node.yaml` manually. The node container's
`csi.node.seLinuxOptions` is empty by default so SCC admission supplies its
context; set it only to a context accepted by site policy. See
[deploy/openshift/README.md](../deploy/openshift/README.md).

### Multi-array mode

An installation normally serves one array, the one at `qumulo.endpoint`. With
`csi.enterprise.multiArray.enabled=true` it can serve several. List every array,
including the one at `qumulo.endpoint`:

```yaml
csi:
  storageCapacity: false
  enterprise:
    multiArray:
      enabled: true
      trustedArrays:
        - arrayID: primary
          endpoint: qumulo.example.com
          dataServers: [qumulo-data.example.com]
          tenants: [team-a, team-b]
        - arrayID: second
          endpoint: qumulo-b.example.com
          dataServers: [qumulo-b-data.example.com]
          tenants: [team-b]
```

| Field | Meaning |
|---|---|
| `arrayID` | Name signed into every volume ID. Never rename it or reuse it for another array. |
| `endpoint`, `restPort` | REST address of the array. `restPort` is an optional string and defaults to `"8000"`. |
| `dataServers` | Servers that nodes may mount from. New volumes use the first one; `csi.dataServer` has no effect. |
| `tenants` | PVC namespaces that may use the array, or `"*"` for all of them. Snapshots need explicit namespaces. |

The chart puts the list into a ConfigMap and mounts it on the controller and on
every node (`QUMULO_CSI_TRUSTED_ARRAYS_FILE`). Both refuse a volume whose array,
data server or namespace is not listed, so removing an entry also cuts off the
volumes that depend on it. A change to the list restarts both workloads. The
list holds no credentials.

Rendering fails when the list is empty or lacks the array at `qumulo.endpoint`,
when two entries have the same `arrayID` or the same REST address (host and
port, in any spelling), and when a port is not from 1 through 65535. It also
fails when the mode is combined with `csi.allowUnverifiedNodeHandles`, with
`csi.floatingIPs`, or with snapshots and a `"*"` tenant.

Before you enable it:

- **Start without CSI volumes or snapshots.** IDs created in single-array mode
  name no array, so the driver refuses them in this mode, including for
  deletion.
- **Create a StorageClass for each additional array** and set its `endpoint`
  parameter. If two arrays have the same host on different REST ports, include
  the port, for example `qumulo.example.com:9443`; the host alone selects
  neither. The bundled classes use the array at `qumulo.endpoint` and add its
  port in that case. On an existing release, delete the bundled classes before
  you enable the mode, or before you add an array with the same host: their
  `endpoint` changes, and Kubernetes does not allow StorageClass parameters to
  change.
- **Plan the credentials.** The controller uses its mounted Secret and CA for
  every array. A StorageClass can name other Secrets for its array, but the
  shipped RBAC does not let the CSI sidecars read Secrets, so you must grant
  that access yourself.
- **Set `csi.storageCapacity=false` yourself.** It defaults to `true`, and
  enabling multi-array mode does not change it. `GetCapacity` fails for
  StorageClasses in this mode, so pods that use a `WaitForFirstConsumer` class
  would not be scheduled.
- **Expect snapshot listings to need every array.** See
  [Snapshots and ListSnapshots](#snapshots-and-listsnapshots).

### Floating-IP pool

`csi.floatingIPs` is a list of literal Qumulo IP addresses. The controller picks
one for each new volume, which spreads volumes across the pool, and signs it
into the volume ID. Nodes then mount that address. Both sides need the list, so
the chart sets `QUMULO_CSI_FLOATING_IPS` on the controller and on every node. If
an entry is not an IPv4 or IPv6 address, for example a hostname, rendering
fails, and the driver does not start with such a list. Without the chart you can
also pass `--floating-ips`, which overrides the variable.

- Volumes created before you set the pool keep using the static data server:
  `csi.dataServer`, or the `qumulo.endpoint` host if that is empty. Nodes accept
  that server and the pool addresses, and refuse every other host.
- Do not remove an address from the pool, or change `csi.dataServer`, while a PV
  uses it.
- A volume keeps its address for life. The driver does not check whether an
  address is healthy and does not move volumes; Qumulo must move a floating IP
  off a failed node.
- Change the pool only while no PVC is being provisioned. A retry can pick a
  different address, and then fails with `AlreadyExists` because it no longer
  matches the first attempt.
- The pool is not available in multi-array mode.

### Namespace showback

`metrics.showback.enabled=true` sets `QUMULO_CSI_ENABLE_SHOWBACK=true` on the CSI
controller. The controller then exports the provisioned quota, used bytes and
volume count of each PVC namespace as `qumulo_namespace_quota_bytes`,
`qumulo_namespace_used_bytes` and `qumulo_namespace_volumes`. The snapshot,
dual-protocol and cost series next to them are always 0 in v1.0. The same value
adds the quota alerts and the panel that read these series to the chart's
PrometheusRule and Grafana dashboard, if you render those.

Treat the numbers as approximate:

- Each controller pod counts only the volumes it created or expanded since it
  started, and a restart loses them. With two replicas, a volume that one
  created and the other expanded is counted twice, and a volume that the other
  replica deleted is still counted.
- Used bytes are read only when a volume is created or expanded. Quota alerts
  can therefore come late or not at all, so do not make them your only alarm.

For live usage of each mounted volume, use kubelet's `kubelet_volume_stats_*`
metrics. Nodes supply them through `GET_VOLUME_STATS`, which is always on.

You can turn showback on or off at any time. It does not change what the driver
compares when a `CreateVolume` is repeated, so provisioning that is in progress
continues. Volumes that were provisioned while showback was off are not counted,
even if they are expanded later.

Without the CSI driver (`csi.enabled=false`) nothing collects these series, and
the chart renders no showback alerts, panel or scrape settings.

The chart's ServiceMonitor keeps the `namespace` label of these series. If you
scrape with your own configuration, set `honor_labels: true`; otherwise
Prometheus replaces it with the driver's namespace and the alerts add up all
PVC namespaces.

## StorageClass parameters

All values are strings in Kubernetes `StorageClass.parameters`. Boolean
values are parsed strictly; misspellings fail provisioning.

### Common parameters

| Parameter | Default | Notes |
|---|---|---|
| `protocol` | none | Required: `nfs` or `smb`. |
| `endpoint` | process endpoint | Optional, but when set it must match the controller's configured endpoint. Arbitrary per-volume endpoints are rejected. In [multi-array mode](#multi-array-mode) it selects one of the trusted arrays, and is required when more than one is listed. |
| `provisioningMode` | `per-volume` | `per-volume` gives every volume its own NFS export or SMB share. `shared-subdir` puts volumes below one shared export or share; see [Shared-subdirectory volumes](#shared-subdirectory-volumes). |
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

With `reclaimPolicy: Delete` and signed `deleteData: true`, the controller
verifies the original directory ID and claims the export or share for
deletion. It removes the protocol resource after tree deletion completes.
A replacement directory blocks destructive deletion.
With `deleteData: false`, the directory and its data remain after the
protocol resource is removed. `reclaimPolicy: Retain` prevents Kubernetes
from asking the driver to delete the volume at all.

### Shared-subdirectory volumes

With `provisioningMode: shared-subdir`, all volumes that have the same `basePath`
and protocol share one NFS export or SMB share, rooted at
`<basePath>/<protocol>`. Each volume is a subdirectory of it with its own quota,
and nodes mount only that subdirectory. This keeps the number of exports small.
It has been tested only against a fake Qumulo server.

- **Isolation is weaker than with `per-volume`.** Any client that the shared
  export or share admits can also mount its root, outside Kubernetes, and reach
  every volume below it. Keep `allowedNetworks` and the SMB trustee narrow.
- **Give the class its own `basePath`.** The driver refuses to provision while
  any other export or share is rooted at, above or below
  `<basePath>/<protocol>`. That includes a cluster-wide export or share on `/`
  and the exports of `per-volume` classes with the same `basePath`.
- **Classes that share a `basePath` and protocol need the same access settings.**
  The driver refuses to reuse an export or share whose policy differs.
- **Snapshots can be taken, but not restored into this mode.** Restore them with
  a `per-volume` class.
- **The driver never deletes the shared export, share or base directory.** Remove
  them yourself after the last volume is gone.

## Snapshots

The CSI driver can create Qumulo directory snapshots, list them, and restore
them into **new** volumes. `CreateSnapshot`, `DeleteSnapshot`,
`ListSnapshots`, and restore are implemented (see
[Snapshots and ListSnapshots](#snapshots-and-listsnapshots) below); they are
unit-tested against a fake Qumulo server and **not yet live-verified**.
Core copies snapshot data server-side. The controller then reads back
both versions over REST. Budget for roughly twice the logical file bytes
in controller ingress plus per-entry metadata requests.

Snapshots are off by default. Do not claim them proven until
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
Verify the service identity can read snapshot and live data, inspect ACLs,
streams and user metadata, create private directories, set owner, group,
mode and timestamps, and rename without overwriting an existing entry.
The effective permissions required on Core still need live qualification.

Keep `<basePath>/<protocol>` under exclusive administrative control. Reserve
`.csi-restore-*` and `.csi-snapshot-*` for the driver. Do not export a
parent directory, expose it through S3, or allow writers to modify these
records. The driver checks visible NFS and SMB overlaps. Out-of-band
access and concurrent administrative changes cannot be fenced by this
check. An inherited explicit ACL can prevent a restore. Qualify permissions
on an isolated tree before enabling snapshots.

### Snapshot publication and retries

All controllers contend for one entry beside the source directory named
`.csi-snapshot-<directoryID>-<snapshotID>`. A regular file commits
publication. Only a creator that observes the exact source deletion
marker and exclusively creates a directory at that same name can
compensate. It checks the snapshot identity again before deletion.
A timeout, missing source, conflicting decision or uncertain create
leaves the snapshot intact. Retry the same request to reconcile it.
Keep the decision entries across restarts and snapshot deletion. They
are small and the controller does not garbage-collect them. Concurrent
first creates can still produce duplicate Core snapshots if their POSTs
race. Reconcile any extras against all bound handles before cleanup.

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
to copy and verify. There are no durable per-file checkpoints. A restart
during copying starts a fresh attempt. A committed selection survives
restart and can finish installation without recopying.

### Restore fidelity and failure limits

The PVC remains pending until verification and installation succeed.
Neither an NFS export nor an SMB share is created for the staging tree.
A regular-file copy must finish with an explicit remaining `length` of
`"0"`. Each continuation must advance and keep the same source, stream
and version. After checking the destination ID, type and size, the
controller compares every byte against the snapshot in ranges of at most
256 KiB. Short reads, inconsistent counts, missing evidence and mismatches
block publication. Each directory page must identify the requested
directory and supply a stable `child_count` matching the complete listing.

For files and subdirectories the driver applies and checks POSIX mode,
owner, group, access time, modification time and creation time. It
finalizes directories after their children. Core assigns new file IDs,
revision counters and change times. The new root uses the StorageClass
mode and new timestamps. Its owner and group must match the source root.

The following prevent readiness, including when discovered late in a copy.

- Symlinks, devices, sockets, FIFOs, hard-linked files and unsupported names.
- ACLs other than those Core generates from POSIX permissions, including
  inherited explicit ACLs on the destination.
- Enabled SMB extended attributes, named streams or user metadata.
- Legal holds, nonempty retention periods, archival state or missing
  evidence from the `retrieve-file-lock=true` attributes request.
- Missing or unreadable metadata and attribute changes that fail read-back.

Only metadata exposed through the qualified Core endpoints can be checked.
Do not use this feature for workloads that require other extended attributes,
retention or archival state, or a complete filesystem image.

### Private staging and recovery

The controller creates a mode `0700` sibling directory at
`<basePath>/<protocol>/.csi-restore-<resource-name>`. Its
`state-<rootID>-<fingerprint>` directory holds one file recording the
lease or the selected directory ID. Each acquisition gets a newly created
`attempt-<random>` tree and its own quota when enabled. A child creation
conflict stops the copy. No retry opens or truncates an earlier attempt.

The initial marker is `claim; restore=pending`. An active copy uses
`claim; restore=pending; owner=<token>; lease=<n>`. Renewal increments
the sequence about every 20 seconds. A released marker keeps the
sequence and omits `owner=`. While another controller replica owns
the copy, retries on its peer return `Aborted`. Takeover requires
observing the exact same foreign lease for two minutes.
An accepted write can outlive cancellation. It still addresses the
old private file ID. Only the owner can rename its exact lease file to
`ready-<winnerID>`. Any controller can then install that directory at the
final path using Core RENAME with `clobber=false`. An existing target
must have the selected ID. After creating the export or share the driver
records `served-<winnerID>`. A completed retry needs no snapshot read.

Failed attempts can consume capacity until cleanup. A permanent failure
is cached for ten minutes. With `deleteData: "true"` the owner can claim
unpublished staging for deletion after a permanent failure. Destructive
volume deletion also removes matching private staging by ID after
checking its served record. With `deleteData: "false"` the driver keeps
the private directory. Ambiguous initial creation or interrupted cleanup
can require operator recovery.

Before manual recovery stop provisioning retries, quiesce all controller
replicas and confirm no outstanding operations on Core. Check the original
directory ID, fingerprint, marker state, actual volume and protocol
resources together. Preserve any selected or served tree and all uncertain
identities. Never delete a directory based on its name alone. Older preview
builds could expose `restore=pending` through a normal export or share.
Isolate those resources before upgrade. The new controller refuses to resume
them. Do not mix preview and current restore writers.

Before rollout verify exclusive create, atomic non-overwriting rename,
stable file IDs and quotas across rename, snapshot-bound range reads,
metadata responses, copy completion and failover with delayed operations
on the exact Core build. Keep snapshots disabled until these checks pass.

### Snapshot identifiers

The compact snapshot handle has the form
`qs2:<snapshot id>.<source directory id>.<32-hex name digest>.<mac>`.
The MAC binds the ID to the endpoint and REST port. With two 20-digit
numeric IDs the handle is 101 bytes. Encoding enforces a 128-byte limit.
Legacy `qs1:` signed-JSON IDs from earlier lab builds still decode for
delete/restore but are never emitted. Like volume IDs, `qs2:` IDs are
authenticated with `qumulo-csi-handle-key`: back that Secret up and do
not rotate it while any snapshot or PV created with it exists.

### Retained-snapshot dependency (read before deleting a source PV)

Restore reads the frozen snapshot by source directory ID. The driver
conservatively protects the live directory and its PV while a driver-created
snapshot (`csi-` name suffix) remains. `DeleteVolume` with `deleteData: true`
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
instead of `deploy/csi/snapshots`). Disabling does not lift the guard above:
the driver still lists the snapshots of a volume, and still blocks
`DeleteVolume` (`deleteData: true`) until every driver-created snapshot of
the source is gone. What disabling removes is the way to clear them. The
driver stops creating, listing and restoring snapshots, and the
csi-snapshotter sidecar that acts on `VolumeSnapshot` deletions is no longer
deployed. The source PV then stays pending deletion.

So, in order: delete every `VolumeSnapshot` (and any restored PVCs you
no longer need), wait until the snapshots have actually vanished on
Qumulo (`in_delete` drained), and only then disable the feature. If you
missed one, enable the feature again to delete it or restore from it. Do
not disable snapshots as a shortcut around the retained-snapshot guard.

Users will see a `.snapshot/` directory inside NFS/SMB mounts. Restores skip
that directory and never recurse into it.

### Snapshots and ListSnapshots

ListSnapshots is implemented and advertised when snapshots are enabled: the
controller advertises `LIST_SNAPSHOTS` together with
`CREATE_DELETE_SNAPSHOT` (`CreateSnapshot`, `DeleteSnapshot`, and restore as
a `CreateVolume` content source). Listings return published, driver-owned,
non-deleting snapshots discovered from Core with a durable publication
record, support filtering by `snapshot_id` or `source_volume_id`, and
paginate with opaque tokens. Listing with snapshots disabled returns
`Unimplemented`, and the disabled controller advertises no snapshot
capabilities; `DeleteSnapshot` alone stays available to clean up snapshots
taken earlier.

In [multi-array mode](#multi-array-mode) an unfiltered listing covers every
trusted array, one after the other in `arrayID` order, and pages continue from
one array to the next. A `snapshot_id` or `source_volume_id` filter reads only
the array that the ID was issued for. The returned IDs are the ones that
`CreateSnapshot` issued. If one array cannot be read, an unfiltered listing fails
instead of returning fewer snapshots. It also refuses credentials from a request
Secret with `InvalidArgument`, because they would be sent to every array.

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

The repository contains opt-in live Qumulo CSI control-plane integration
tests that are not run by the default unit suite. The core NFS 4.1, NFS 3, and
encrypted SMB mount paths were live-proven on Core 7.9.2.2 as recorded in
[status.md](status.md#csi-implementation-and-validation); snapshots remain
fake-server/unit-tested only, and the enterprise preview integrations above
are not live-qualified. Validate representative pods and your actual identity,
network, persistence, and failover design before production rollout.
