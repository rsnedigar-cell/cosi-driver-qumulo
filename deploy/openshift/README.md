# OpenShift 4.22 and 5.0 deployment

This directory contains the OpenShift-specific SCC and hostPath admission
policy, the `QumuloDriver` CRD, the OpenShift controller/node overlay guidance,
and the OLM bundle scaffold for the Qumulo COSI/CSI drivers.

## SCC posture

OpenShift detection probes `security.openshift.io/v1` and
`config.openshift.io/v1`, reads `ClusterVersion`, and classifies the cluster
as `supported-4.22`, `supported-5.0`, `legacy-4.x`, `unsupported`, or
`non-openshift`. The published support matrix is OpenShift 4.22.x and 5.0.x;
future minor/major releases and pre-release builds are reported as
`unsupported` rather than inheriting a supported tier automatically.

| Workload | SCC | Posture |
|---|---|---|
| COSI controller | `restricted-v2` | Non-root, drop `ALL` capabilities, seccomp `RuntimeDefault`. Never `privileged` or `anyuid`. |
| CSI controller | `restricted-v2` | Same restricted posture as COSI. Uses the namespace-assigned UID and supplemental GID rather than a fixed `65532` identity. |
| CSI node DaemonSet | `qumulo-csi-node` | Dedicated mount-capable SCC for the shipped privileged node DaemonSet: `hostNetwork`, `hostPath`, bidirectional mount propagation, privileged execution, and `CAP_SYS_ADMIN` needed to mount NFS/SMB. Bound only to the rendered node ServiceAccount. |

The `qumulo-csi-node` SCC is installed by a cluster administrator. The OLM
operator has only `get` on the named `qumulo-csi-node` SCC and cannot create,
patch, update, or delete SCCs or other cluster security policy.

Install the SCC, hostPath admission policy, and binding (all in
`deploy/openshift/scc-csi-node.yaml`), then bind the SCC's `use` permission to
the **actual** rendered node ServiceAccount. For the Kustomize base the
ServiceAccount is `qumulo-csi-node` in `qumulo-cosi`; for Helm it is rendered
as `<release>-cosi-driver-qumulo-csi-node` by default (or the explicit
`csi.serviceAccount.nodeName`). Never rely on a hard-coded ServiceAccount in
the SCC manifest:

```bash
kubectl apply -f deploy/openshift/scc-csi-node.yaml

# Kustomize:
NODE_NAMESPACE=qumulo-cosi
NODE_SA=qumulo-csi-node

# Helm example:
# NODE_NAMESPACE=qumulo-cosi
# NODE_SA=$(helm get manifest <release> -n "$NODE_NAMESPACE" | awk '/kind: ServiceAccount/{f=1} f&&/name:.*csi-node/{print $2; exit}')

oc adm policy add-scc-to-user qumulo-csi-node -z "$NODE_SA" -n "$NODE_NAMESPACE"
```

Confirm the pod annotation `openshift.io/scc` is `qumulo-csi-node` only for
the node DaemonSet; controllers must show `restricted-v2`. Do not grant
`qumulo-csi-node` to controller or COSI ServiceAccounts.

## OpenShift controller/node overlay

The stock chart and Kustomize manifests are portable defaults. On OpenShift,
apply an overlay (Kustomize patch or Helm post-renderer) before scheduling:

- **Controllers** must not pin `runAsUser: 65532`, `runAsGroup: 65532`, or
  `fsGroup: 65532`; those IDs usually fall outside the namespace allocation
  from `openshift.io/sa.scc.uid-range` and
  `openshift.io/sa.scc.supplemental-groups`. Remove the pinned UID/GID and
  `fsGroup` fields, keep `runAsNonRoot: true` and
  `allowPrivilegeEscalation: false`, and let `restricted-v2` inject the
  namespace-assigned UID and groups. Verify the assigned identity with
  `oc get pod -l app.kubernetes.io/component=csi-controller -o jsonpath='{..securityContext}'`.
  The CSI controller socket and writable volume permissions follow that
  namespace UID/group (for example group-readable socket access); do not
  weaken permissions or grant `anyuid`.
- **CSI node** keeps its privileged, hostNetwork, bidirectional mount
  propagation workload and uses only the `qumulo-csi-node` SCC bound to its
  rendered ServiceAccount.
This OpenShift overlay guidance supersedes the older OpenShift note in
`docs/known-issues.md` that pinned controllers to UID/GID `65532` and bound
the node workload to the generic `privileged` SCC: controllers must use the
namespace-assigned UID and groups under `restricted-v2`, and the node
DaemonSet must bind the dedicated `qumulo-csi-node` SCC to its rendered node
ServiceAccount.

- The namespace parser accepts both OpenShift annotation formats:
  `<start>/<length>` and inclusive `<start>-<end>` for UID and supplemental
  group ranges. When `openshift.io/sa.scc.supplemental-groups` is absent, it
  falls back to the namespace UID allocation, matching OpenShift SCC
  admission. Root (`0`), zero-length ranges, reversed ranges, and uint32
  overflow are rejected.

## HostPath admission policy

The OpenShift SCC API has no per-path `allowedHostPaths` field, so
`deploy/openshift/scc-csi-node.yaml` intentionally omits it and ships a
`ValidatingAdmissionPolicy` plus binding scoped to pods with the CSI node
component label and `qumulo-csi-node` container. It allows hostPath volumes
only for `/var/lib/kubelet` (the bidirectional mount root required by the node
DaemonSet) and the kubelet `plugins`, `plugins_registry`, and `pods` paths,
and rejects traversal or any other path. Apply the file with the SCC so the
policy is fail-closed before the node DaemonSet is scheduled.

## SELinux `context=` mount options

Administrator SELinux policy is explicit node configuration, never a
StorageClass/PV `mountOptions` entry. A StorageClass or PV must not be able to
inject `context=`, `fscontext=`, `defcontext=`, or `rootcontext=` through CSI
mount flags; the driver rejects SELinux options in request mount flags and
only merges the validated node-level policy. Set `spec.selinuxContext` (or
`spec.openshift.selinuxContext`) to a validated `user:role:type:level` label
such as:

```
system_u:object_r:container_file_t:s0:c123,c456
```

The value is validated strictly (no whitespace, control characters, quotes,
path separators, or shell metacharacters) and emitted as a single quoted mount
option:

```
context="system_u:object_r:container_file_t:s0:c123,c456"
```

`fscontext`, `defcontext`, and `rootcontext` are also supported through the
node configuration. Mount-option parsing is quote-aware, so commas inside an
MCS label (`s0:c123,c456`) are never split into separate `mount(8)` options.
Conflicting duplicate SELinux option values are rejected rather than
overwritten, and repeated staging with the same node policy is idempotent.
SELinux remains enforcing. This explicit administrator-controlled node path
supersedes the older `docs/known-issues.md` note that treated all `context=`
options as rejected; request-supplied mount flags remain rejected by design.

## CRD and OLM bundle

The CRD schema keeps OpenAPI typed fields without `additionalProperties:
false`, because Kubernetes rejects that combination on objects with declared
`properties`. `spec.csi.nodeSelector` retains its typed string map
(`additionalProperties: {type: string}`). Install the CRD:

```bash
kubectl apply -f deploy/openshift/crd-qumulodriver.yaml
```

CI must also exercise server-side schema validation against a cluster:

```bash
kubectl apply --dry-run=server -f deploy/openshift/crd-qumulodriver.yaml
```

The bundle under `deploy/openshift/bundle` carries the corrected CRD with the
bundle manifests, pins the manager image by digest (never a mutable or
locally-unbuilt tag), targets OpenShift 4.22 through 5.0 with
`com.redhat.openshift.versions: v4.22-v5.0`, and grants the operator only
read access to the named SCC plus read-only access to known Secret names.
Before any catalog publication, regenerate/validate the bundle and run an
InstallPlan smoke test:

```bash
operator-sdk bundle validate ./deploy/openshift/bundle \
  --select-optional suite=operatorframework

# Install into a disposable namespace/catalog, then require the InstallPlan
# to resolve and the CSV to reach Succeeded before publishing:
oc get installplan -n <namespace> -o yaml
oc get csv -n <namespace> -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.phase}{"\n"}{end}'
```

## Verification

```bash
go test -race ./internal/csidriver -run 'OpenShift|SCC|SELinux|YAML|CSV|CRD|HostPath|MountOptions|Namespace'
```
