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

## Opt-in enterprise preview and durable state

Enterprise integrations are **preview and not live-qualified**. Each is disabled
by default except topology-aware capacity (`csi.storageCapacity`). A chart value is not a promise that an older image consumes
the corresponding variable. Use a release image with the documented runtime
wiring and qualify the exact Core/Kubernetes deployment before production use.
The principal values are:

| Helm value | Environment rendered when enabled | Notes |
|---|---|---|
| `cosi.requireGrantKey` | `QUMULO_COSI_REQUIRE_GRANT_KEY` | Require a dedicated `grant.key`; keep the key stable. |
| `cosi.grpcReflection` | `QUMULO_COSI_ENABLE_GRPC_REFLECTION` | Debugging only; default off. |
| `cosi.legacyBucketBindings` | `QUMULO_LEGACY_BUCKET_BINDINGS` | Migration-only JSON binding configuration. |
| `cosi.grantRotation.enabled` | `QUMULO_COSI_ENABLE_GRANT_ROTATION`, `QUMULO_COSI_GRANT_ROTATION_STATE_DIR` | Preview; requires `cosi.persistence.enabled=true`. |
| `cosi.grantSecretStore.enabled` | `QUMULO_COSI_GRANT_SECRET_FILE_DIR` | File-backed grants on the COSI PVC, not `emptyDir`. |
| `cosi.guardrails.enabled`, `.profile` | `QUMULO_COSI_ENABLE_GUARDRAILS`, `QUMULO_COSI_GUARDRAIL_PROFILE` | Preview policy checks; does not replace live policy qualification. |
| `cosi.audit.enabled`, `.signingKeySecret` | `QUMULO_COSI_ENABLE_AUDIT`, `QUMULO_COSI_AUDIT_FILE`, `QUMULO_COSI_AUDIT_SIGNING_KEY_FILE` | Requires the COSI PVC and an existing Secret containing `key`. |
| `cosi.tracing.enabled`, `csi.tracing.enabled` | `QUMULO_COSI_ENABLE_TRACING`, `QUMULO_CSI_ENABLE_TRACING`, respective `*_TRACE_EXPORTER` | `otlp` requires an endpoint; `memory` is local debugging only. |
| `telemetry.otlpEndpoint`, `.otlpTracesEndpoint`, `.otlpHeaders`, `.otlpTimeout`, `.serviceName` | Standard `OTEL_EXPORTER_OTLP_*` and `OTEL_SERVICE_NAME` | Timeout is milliseconds. Protect any credentials in headers and never commit them. |
| `qumulo.rest.cache.enabled`, `.breaker.enabled`, `.admission.enabled` | `QUMULO_REST_ENABLE_CACHE`, `QUMULO_REST_ENABLE_BREAKER`, `QUMULO_REST_ENABLE_ADMISSION`, optional `QUMULO_REST_CACHE_TTL` | Shared COSI/CSI resilience preview. Strict-consistency reads are not cached. |
| `qumulo.secretNamespaces` | `QUMULO_SECRET_NAMESPACES` | Additional COSI Secret-read namespaces; review the existing Secret RBAC before broadening it. |
| `csi.enterprise.journal.enabled`, `.remoteDir` | `QUMULO_CSI_ENABLE_JOURNAL`, `QUMULO_CSI_JOURNAL_REMOTE_DIR` | Local state needs one PVC-backed replica; remote-only HA needs qualified conditional writes. |
| `csi.enterprise.dataset.enabled` | `QUMULO_CSI_ENABLE_DATASET` | Local durable writer; exactly one PVC-backed replica. |
| `csi.enterprise.multiArray.enabled`, `.trustedArrays` | `QUMULO_CSI_ENABLE_MULTI_ARRAY`, `QUMULO_CSI_TRUSTED_ARRAYS_FILE` on the controller and nodes | Rendering fails without a trusted array. Cannot be combined with unverified node handles or `csi.floatingIPs`. Read [multi-array mode](../../../docs/csi.md#multi-array-mode) before enabling it. |
| `csi.floatingIPs` | `QUMULO_CSI_FLOATING_IPS` on the controller and nodes | Literal IP list that new volumes are spread across. Volumes created before it was set keep the static data server; empty keeps all of them there. See [floating-IP pool](../../../docs/csi.md#floating-ip-pool). |
| `metrics.showback.enabled` | `QUMULO_CSI_ENABLE_SHOWBACK` on the CSI controller | Approximate quota and usage per PVC namespace, with quota alerts and a Grafana panel. See [namespace showback](../../../docs/csi.md#namespace-showback). |
| `csi.handleVerificationKeySecrets` | `QUMULO_CSI_HANDLE_VERIFICATION_KEY_FILES` | Existing `key` Secrets mounted only on the controller for overlapping verification. |
| `csi.nextHandleKeySecret`, `.nextHandleKeyId` | `QUMULO_CSI_HANDLE_NEXT_KEY_FILE`, `QUMULO_CSI_HANDLE_NEXT_KEY_ID` | Controller-only next-key preload; it does not rotate node public keys automatically. |

The optional COSI leader timings `leaderElection.leaseDuration`,
`renewDeadline`, and `retryPeriod` map to their corresponding
`QUMULO_LEADER_ELECTION_*` variables. Empty defaults preserve the driver's
15s/10s/2s settings. The COSI Deployment remains exactly one `Recreate`
replica; these timings do not make independent multi-replica writers safe.

### State and HA requirements

- COSI grant rotation, file-backed grants, and audit each require
  `cosi.persistence.enabled=true`. The chart creates a PVC unless
  `cosi.persistence.existingClaim` is set, mounts it at `/var/lib/qumulo-cosi`,
  and fails rendering if any of those features is enabled without it. COSI is
  already one `Recreate` replica. Back up the PVC and audit signing key.
- Local CSI journal/dataset state requires
  `csi.controller.persistence.enabled=true` and
  `csi.controller.replicaCount=1`. The chart creates a PVC unless
  `existingClaim` is set, mounts it at `/var/lib/qumulo-csi`, uses `Recreate`,
  and rejects multi-replica local state.
- More than one CSI replica is allowed only with journal remote mode:
  `csi.enterprise.journal.remoteDir=/absolute/array/path`, dataset and local
  persistence disabled, and `qumulo.policyIfMatchVerified=true` after testing
  stale `If-Match` rejection on the exact Core build. This is not a substitute
  for end-to-end failover qualification.
- PVC access modes must be writable. `ReadOnlyMany` is rejected. Do not run
  multiple local writers on a shared claim. Without enterprise local state,
  the controller's bounded `emptyDir` at `/var/lib/qumulo-csi` is scratch only.
- `csi.snapshots.enabled=true` works with the default two replicas and that
  scratch volume. Each replica keeps its own snapshot fence records, and the
  driver checks them against the array. For one durable set of records, set
  `csi.controller.persistence.enabled=true` and `csi.controller.replicaCount=1`.
  See [snapshot fence state](../../../docs/known-issues.md#snapshot-fence-state).
- The chart does not back up claims, migrate existing scratch state, encrypt a
  StorageClass, or provision the audit signing Secret. Those are explicit
  operational prerequisites.

`csi.storageCapacity=true` (the default for the enterprise-wired image) keeps
`CSIDriver.spec.storageCapacity`, provisioner `--enable-capacity=true`, and
`csistoragecapacities` RBAC aligned. Set it to `false` in multi-array mode, and
for an older/custom image without topology/quota-aware `GET_CAPACITY`; the chart
alone cannot supply that RPC.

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

On OpenShift, `openshift.autoDetect=true` uses Helm's ordinary API discovery
for `security.openshift.io/v1` and omits the pinned
`runAsUser`/`runAsGroup`/`fsGroup` `65532` fields from COSI and CSI controller
pods so `restricted-v2` can inject the namespace SCC identity. It does not read
SCC objects or require cluster-admin. For offline rendering, pass
`--api-versions security.openshift.io/v1` or set `openshift.force=true`; the
manual overrides `podSecurity.omitFixedIDs=true` and
`csi.openshift.omitFixedIDs=true` remain available. Leave
`csi.node.seLinuxOptions` empty for SCC-assigned labeling unless site policy
requires an explicit accepted context. See
[deploy/openshift/README.md](../../openshift/README.md).

The quota alerts and the Grafana namespace-quota panel read the
`qumulo_namespace_*` showback series. `metrics.showback.enabled=true` (default
`false`) renders both and makes the CSI controller export the series. The
numbers are approximate, so do not make them your only quota alarm; see
[namespace showback](../../../docs/csi.md#namespace-showback).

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
