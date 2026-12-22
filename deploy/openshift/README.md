# OpenShift 4.22 and 5.0 deployment

v1.0 installs on OpenShift with the same Helm chart or Kustomize overlays as
vanilla Kubernetes, plus the dedicated node Security Context Constraint
(SCC) and hostPath admission policy in this directory. There is no OLM operator,
no ClusterServiceVersion bundle, and no `QumuloDriver` CRD in the v1.0 release.
Nothing reads a `QumuloDriver` resource or a
`spec.selinuxContext` field; do not install an operator bundle for v1.0.

The published support matrix is OpenShift 4.22.x and 5.0.x. OpenShift runtime
detection/version classification and SCC reconciliation exist only as library
code (`internal/csidriver/openshift.go`) and are not linked into the shipped
binaries; SCC installation and binding remain explicit and manual. Helm has a
separate deployment-only detection path: `openshift.autoDetect=true` checks
Helm's discovered APIs for `security.openshift.io/v1` and omits fixed controller
IDs. It performs no SCC `get`, impersonation, or cluster-admin operation.
Offline/template pipelines must supply `--api-versions security.openshift.io/v1`
or `--set openshift.force=true`, because `helm template` without those inputs
has no live cluster discovery.

## SCC posture

| Workload | SCC | Posture |
|---|---|---|
| COSI controller | `restricted-v2` | Non-root, drop `ALL` capabilities, no privilege escalation, seccomp `RuntimeDefault`, read-only root filesystem. Never `privileged` or `anyuid`. |
| CSI controller | `restricted-v2` | Same restricted posture as COSI. On OpenShift, omit the stock pinned `runAsUser`/`runAsGroup`/`fsGroup` `65532` fields so SCC admission injects the namespace-assigned UID and supplemental groups (see below). |
| CSI node DaemonSet | `qumulo-csi-node` | Dedicated mount-capable SCC for the shipped privileged node DaemonSet: `hostNetwork`, `hostPath`, bidirectional mount propagation, privileged execution, `seccompProfiles: [runtime/default]`, and `CAP_SYS_ADMIN` needed to mount NFS/SMB. Bound only to the rendered node ServiceAccount. |

The `qumulo-csi-node` SCC is installed by a cluster administrator. It grants
`use` only to the ServiceAccount you bind; it does not grant controllers or
COSI workloads access.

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

The SCC sets `seccompProfiles: [runtime/default]` to match the node
DaemonSet's `seccompProfile: RuntimeDefault`; without it OpenShift admission
can reject the node pods.

## Controllers under restricted-v2

The stock chart and Kustomize manifests pin `runAsUser: 65532`,
`runAsGroup: 65532`, and `fsGroup: 65532` for portable defaults on vanilla
Kubernetes. Those fixed IDs do not necessarily fall inside the namespace
allocation from `openshift.io/sa.scc.uid-range` and
`openshift.io/sa.scc.supplemental-groups`, so OpenShift's `restricted-v2` SCC
rejects them unless you remove them and let admission assign the namespace
identity.

Remove the fixed IDs while keeping `runAsNonRoot: true`,
`allowPrivilegeEscalation: false`, dropped capabilities, read-only root
filesystems, and seccomp `RuntimeDefault`:

- **Helm:** live installs auto-detect the OpenShift API by default
  (`openshift.autoDetect=true`). For an offline template, add
  `--api-versions security.openshift.io/v1` or
  `--set openshift.force=true`. The explicit switches
  `--set podSecurity.omitFixedIDs=true` and CSI-scoped alias
  `--set csi.openshift.omitFixedIDs=true` are still supported. All of these
  omit the pinned `runAsUser`/`runAsGroup` and
  `fsGroup`/`fsGroupChangePolicy` fields from the COSI Deployment and CSI
  controller Deployment while leaving the privileged CSI node DaemonSet
  intact. Set `openshift.autoDetect=false` only when rendering for vanilla
  Kubernetes against a cluster that also exposes OpenShift APIs.
- **Kustomize:** use the documented OpenShift overlays in this directory:
  - `deploy/openshift/kustomize/csi` patches `deploy/csi` (CSI controller);
  - `deploy/openshift/kustomize/csi-snapshots` patches `deploy/csi/snapshots`;
  - `deploy/openshift/kustomize/cosi` patches `deploy/kustomize` (COSI).

  ```bash
  kubectl apply -f deploy/namespace.yaml
  kubectl apply -k deploy/openshift/kustomize/csi
  kubectl apply -k deploy/openshift/kustomize/cosi
  ```

  Each overlay carries a JSON patch (`patch-omit-fixed-ids.json`) that removes
  the fixed `runAsUser`, `runAsGroup`, `fsGroup`, and `fsGroupChangePolicy`
  fields. The CSI controller socket and writable volume permissions then
  follow the namespace UID/group assigned by OpenShift; do not weaken
  permissions or grant `anyuid`.

Verify the assigned identity with
`oc get pod -l app.kubernetes.io/component=csi-controller -o jsonpath='{..securityContext}'`.
The CSI node keeps its privileged, hostNetwork, bidirectional mount
propagation workload and uses only the `qumulo-csi-node` SCC bound to its
rendered ServiceAccount.

## HostPath admission policy

The OpenShift SCC API has no per-path `allowedHostPaths` field, so
`deploy/openshift/scc-csi-node.yaml` intentionally omits it and ships a
`ValidatingAdmissionPolicy` plus binding scoped to pods with the CSI node
component label and `qumulo-csi-node` container. It allows hostPath volumes
only for `/var/lib/kubelet` (the bidirectional mount root required by the node
DaemonSet) and the kubelet `plugins`, `plugins_registry`, and `pods` paths,
and rejects traversal or any other path. Apply the file with the SCC so the
policy is fail-closed before the node DaemonSet is scheduled.

## SELinux

SELinux `context=` mount options are rejected by design in the shipped node
plugin's mount-option allowlist, and there is no supported CRD or operator
field (`spec.selinuxContext`) that configures them in v1.0. Do not add
`context=`, `fscontext=`, `defcontext=`, or `rootcontext=` to a StorageClass
`mountOptions` list or to a custom PV. Container-runtime SELinux labeling of
host-mounted kubelet paths plus the node SCC is the supported path.

The SELinux option parser and node policy merge helpers in
`internal/csidriver/openshift.go` are library code, not linked into the
shipped binary; do not rely on them as an active feature. Keep SELinux
enforcing; do not disable it cluster-wide to make a mount work. If a site
policy requires an explicit `seLinuxOptions` context on the node container,
set Helm `csi.node.seLinuxOptions` to the exact context accepted by that policy
and verify NFS/SMB access and mount propagation rather than overriding mount
labels. The default empty mapping lets SCC admission supply the context; do not
copy labels from an unrelated namespace or workload.

## Fail-closed behavior

A node pod denied by SCC admission, or a mount denied because a requested
option is outside the allowlist, must be corrected in the manifest/SCC binding
rather than by relaxing the driver's mount validation.

## Verification

```bash
./hack/verify-deploy-topology.sh
go test -race ./test/...
```
