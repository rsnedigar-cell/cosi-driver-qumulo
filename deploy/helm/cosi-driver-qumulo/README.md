# Helm chart: cosi-driver-qumulo

Installs the Qumulo COSI driver (`s3.qumulo.com`) and the official COSI
v1alpha1 sidecar. The v0.2.2 sidecar always elects its own Kubernetes Lease
and has no flag to disable it, so COSI runs as one `Recreate` replica and the
driver shares that same single Lease (never two independent Leases). The
Deployment render fails if `replicaCount` is not 1.

This chart does **not** install the COSI CRDs or controller, and it does **not**
create the Qumulo credentials Secret.

Full steps (including Amazon EKS and ECR): [docs/install.md](../../../docs/install.md).

```bash
# 1. COSI v0.2.2
kubectl apply -k github.com/kubernetes-sigs/container-object-storage-interface?ref=v0.2.2

# 2. Credentials
kubectl create namespace qumulo-cosi
kubectl create secret generic qumulo-cosi-creds \
  -n qumulo-cosi \
  --from-literal=token='...' \
  --from-file=ca.crt=./qumulo-ca.crt

# 3. Driver
helm install qumulo-cosi . \
  --namespace qumulo-cosi \
  --set image.repository=ACCOUNT.dkr.ecr.REGION.amazonaws.com/cosi-driver-qumulo \
  --set image.tag=1.0.0 \
  --set qumulo.endpoint=qumulo.example.internal
```

REST TLS verification is enabled by default. Include the CA that issued the
Qumulo certificate as `ca.crt` in the credentials Secret — a mounted
`ca.crt` is auto-detected for COSI, so no `qumulo.caFile` is needed (set it
only for a CA mounted outside the Secret); for CSI set
`csi.caFile=/etc/qumulo/ca.crt` together with a dedicated CA-only
`csi.caConfigMapName` or `csi.caSecretName` (key `ca.crt`), or use a publicly
trusted certificate. CSI node pods never mount the controller credentials
Secret as a CA source. The lab-only escape hatch is
`--set qumulo.insecureSkipTLSVerify=true` / `--set csi.insecureSkipTLSVerify=true`
(driver level only — a BucketClass `insecureSkipTLSVerify` that differs
from it is rejected); never use it outside a disposable lab.

Before enabling managed COSI creation or Grant,
[qualify policy writes](../../../docs/install.md#qualify-policy-writes).
Set `qumulo.policyIfMatchVerified=true` only after checking stale-write
rejection on the target Core build. Otherwise use the exclusive writer
option only if no other writer can intervene. Both default to false.

Other COSI driver options include `qumulo.allowUnconditionalPolicyWrites`
(policy writes without an ETag; render fails unless `replicaCount=1`),
`qumulo.allowTokenPasswordOverlap` (transition-only tolerance for a
token+password Secret — both drivers reject that combination by default),
and `qumulo.credentialsSecretName`/`qumulo.credentialsSecretNamespace`
(driver-level credentials Secret for every RPC; the stock chart mounts the
projected ServiceAccount token into the driver container whenever
`leaderElection.enabled=true`, while disabling leader election requires a
custom deployment to supply a token or kubeconfig). CSI has no equivalents
for these three.

CSI uses its own credentials Secret (`qumulo-csi-creds` by default, override
with `csi.existingSecret`), separate from the COSI Secret. Set
`cosi.enabled=false` for a CSI-only release.

CSI sidecar images (`csi.controller.provisionerImage`, `csi-resizer`,
livenessprobe, `csi-node.registrarImage`) are digest-pinned and must match
`deploy/csi/base/*.yaml` (plus `deploy/csi/snapshots/controller-patch.yaml`
for the snapshotter); they are qualified against Kubernetes 1.37/1.38.

Snapshots are off by default (`csi.snapshots.enabled=false`). Enabling them
adds the `csi-snapshotter` sidecar, the snapshotter ClusterRole/Binding
(including the provisioner-required `volumesnapshots`
`get`/`list`/`watch`/`update` on the shared controller ServiceAccount), and
sets `QUMULO_CSI_SNAPSHOTS_ENABLED=true` on the driver (rendered `"false"`
when disabled) and `QUMULO_CSI_RESTORE_TIMEOUT` from
`csi.snapshots.restoreTimeout` (default `2h`). Prerequisites: the snapshot CRDs + snapshot-controller
installed first, controller privileges `PRIVILEGE_SNAPSHOT_READ` /
`PRIVILEGE_SNAPSHOT_WRITE`, and a `VolumeSnapshotClass` you create yourself
(the chart renders none; see `deploy/csi/example-snapshots.yaml`). Restore
runs as a detached background job bounded by
`csi.snapshots.restoreTimeout` (`QUMULO_CSI_RESTORE_TIMEOUT`, default
`2h`) that provisioner retries join; the provisioner timeout
(`csi.controller.provisionerTimeout`, default `120s`) bounds only how
long one `CreateVolume` RPC waits. A retained snapshot
keeps its source PV pending deletion; delete the VolumeSnapshot first
(and delete snapshots before disabling snapshots — see `docs/csi.md`).
Live qualification is pending — see `docs/csi.md`.
Restores verify private copies before granting access. Budget for full
REST read-back of both versions and check the
[metadata and staging requirements](../../../docs/csi.md#restore-fidelity-and-failure-limits).

Before enabling the bundled SMB StorageClass, create its separate data-plane
login with `qq auth_add_user --name k8s-smb --password` (interactive prompt),
then put that same password in `qumulo-smb-credentials`. An existing AD/LDAP
identity is also supported when its StorageClass trustee and login domain are
configured together; it must not inherit the controller REST role.

`qumulo.endpoint` is required for COSI and CSI. A BucketClass endpoint must
match it, or the class may omit `endpoint` to inherit the process setting.

The COSI Deployment uses strategy `Recreate` and exactly one replica so rolling
updates cannot overlap two writers. Because the v0.2.2 sidecar always elects a
fixed Lease named from the driver (`s3-qumulo-com-cosi` by default), the driver
shares that same Lease name and pod identity when `leaderElection.enabled=true`
(the default); no second independent Lease is created. Rendering fails if
`leaderElection.leaseName` does not match the sidecar Lease, if
`leaderElection.namespace` differs from the release namespace, or if
`replicaCount` is not 1. When leader election is enabled the driver container
receives the explicitly projected service-account token volume (automatic
service-account token mounts remain disabled).

Metrics and health checks are enabled on port `8081` by default, with readiness
at `/readyz`. Change them together with `--set metrics.port=9090`, or disable
the metrics Service and HTTP probes with `--set metrics.enabled=false`. For immutable deployments,
set `image.digest=sha256:...`; a digest takes precedence over `image.tag`.

## NFS and SMB CSI

The same image also contains the `file.qumulo.com` CSI driver and the NFS/CIFS
mount helpers. CSI is off by default because its controller must be bound to a
specific Qumulo endpoint and a restricted set of client networks. To enable
both StorageClasses, create an SMB mount credential Secret and supply those
settings explicitly:

```bash
kubectl create secret generic qumulo-smb-credentials \
  -n qumulo-cosi \
  --from-literal=username='k8s-smb' \
  --from-literal=password='...'

openssl rand -base64 48 > ./handle.key
kubectl create secret generic qumulo-csi-handle-key \
  -n qumulo-cosi \
  --from-file=key=./handle.key

# Derive the node verification public key (base64 of the 32-byte Ed25519
# public key; SHA-256 of the handle key is the Ed25519 seed) and create the
# non-optional Secret mounted by CSI node pods:
./bin/qumulo-csi-driver --print-handle-verify-pubkey \
  --handle-key-file=./handle.key > ./pubkey
# or: make handle-verify-pubkey HANDLE_KEY_FILE=./handle.key > ./pubkey
# (self-contained openssl/python3 derivation in hack/derive-handle-verify-pubkey.sh)

kubectl create secret generic qumulo-csi-handle-verify-pubkey \
  -n qumulo-cosi \
  --from-file=pubkey=./pubkey

helm upgrade --install qumulo-cosi . \
  --namespace qumulo-cosi \
  --set image.repository=ACCOUNT.dkr.ecr.REGION.amazonaws.com/cosi-driver-qumulo \
  --set image.tag=1.0.0 \
  --set csi.enabled=true \
  --set qumulo.endpoint=qumulo.example.com \
  --set csi.dataServer=qumulo-data.example.com \
  --set-string 'csi.allowedNetworks[0]=10.0.0.0/8' \
  --set csi.storageClasses.smb.credentialsSecret=qumulo-smb-credentials
```

The image settings are repeated deliberately. When upgrading a release that
uses ECR or another private mirror, repeat its `image.repository`, `image.tag`,
and any `image.digest` override, or pass the same values file again. Do not
rely on an earlier one-off `--set image.repository=...` when it is omitted
from an upgrade. Use `--reuse-values` only when retaining every previous
release override is intentional.

This adds two leader-elected controller replicas, a privileged Linux node
DaemonSet with host mount propagation, `qumulo-nfs` and `qumulo-smb`
StorageClasses, and online quota expansion. The controller alone receives the
Qumulo REST credential mount. Automatic service-account token mounts are
disabled: only the provisioner and resizer receive an explicitly projected,
short-lived Kubernetes API token. The Qumulo driver, liveness containers, and
node pods receive no Kubernetes API token. SMB credentials are passed by
kubelet only for the requested node publish operation.

The handle-key Secret is deliberately separate from both credential Secrets
and is mounted only on the CSI controller Deployment; node pods never receive
the signing key and cannot sign or forge volume/snapshot handles. Back it up
and restore the same key during disaster recovery. Optional dual-key rotation
uses `csi.handleKeyId` (`QUMULO_CSI_HANDLE_KEY_ID`),
`csi.previousHandleKeySecret` (`QUMULO_CSI_HANDLE_PREVIOUS_KEY_FILE`), and
`csi.previousHandleKeyId` (`QUMULO_CSI_HANDLE_PREVIOUS_KEY_ID`).
`csi.handleVerifyPubKeySecret` defaults to
`qumulo-csi-handle-verify-pubkey` and mounts that Secret (key `pubkey`,
mode `0440`, non-optional) read-only at `/etc/qumulo/handle-verify-pubkey`
only on CSI node pods, exposing
`QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE=/etc/qumulo/handle-verify-pubkey/pubkey`
so nodes verify controller-signed handles without signing capability. Create
the Secret before installing as shown above. Setting
`csi.handleVerifyPubKeySecret=""` omits the mount and env var; node publishes
then fail closed with "CSI handle signing key is unavailable" unless the
explicit legacy opt-out `QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES=true` is
set (never recommended; the stock chart leaves it unset). See
[docs/csi.md](../../../docs/csi.md) for the full derivation procedure.
The CSI controller HTTP listener serves `/readyz` on
`csi.controller.metricsPort` (default `9091`); its readinessProbe uses that
endpoint while liveness remains the `csi-livenessprobe` sidecar `/healthz`.
When `metrics.enabled=true` the CSI node container also listens on
`QUMULO_CSI_METRICS_ADDRESS=:<csi.node.metricsPort>` (default `9092`) and
declares the `metrics` containerPort used by the node metrics Service and
ServiceMonitor.

On OpenShift, set `podSecurity.omitFixedIDs=true` (or the CSI-scoped alias
`csi.openshift.omitFixedIDs=true`) to omit the pinned
`runAsUser`/`runAsGroup`/`fsGroup` `65532` fields from the COSI and CSI
controller pods so `restricted-v2` can inject the namespace SCC identity.
See [deploy/openshift/README.md](../../openshift/README.md).

The quota alerts and Grafana namespace-quota panel use
`qumulo_namespace_*` showback series that the shipped binary does not emit.
They are gated behind `metrics.showback.enabled` (default `false`); leave
them off unless a build registers the showback collector.

The StorageClass trustee `LOCAL/k8s-smb` is a Qumulo REST identity for the
share ACL; `LOCAL` is not the SMB client login domain. The mount Secret above
therefore omits `domain`. If authentication requires one, add the actual
cluster/NetBIOS or directory domain to that Secret.

The StorageClasses use mode `0777` so arbitrary pod UIDs can write newly
created volume roots (`fsGroupPolicy` is `None`). Access is still constrained
by the configured NFS host rules or SMB share policy and credentials. Override
the mode when your workload has a known identity model.

NFS exports enable root squashing by default and map root to anonymous UID/GID
`65534`. The SMB class grants its share to the example Qumulo trustee
`LOCAL/k8s-smb`; create that identity on Qumulo or replace
`smbTrusteeDomain`/`smbTrusteeName` with your intended trustee. You can instead
set `smbTrusteeAuthID`, which takes precedence over the name pair. The
`allowAllSMBUsers=true` escape hatch deliberately grants `WORLD/Everyone` and
should be used only when a shared identity boundary is intentional.

The default `reclaimPolicy: Delete` and `deleteData: true` remove the Qumulo
share/export and its directory when a PV is released. For preservation-first
workloads, set both StorageClasses to `reclaimPolicy=Retain`; alternatively,
set their `deleteData=false` values to remove only the protocol resource.
