# OpenShift 4.22 and 5.0 deployment

This directory contains the OpenShift-specific SCC posture, the
`QumuloDriver` CRD, and the OLM bundle scaffold for the Qumulo COSI/CSI
drivers.

## SCC posture

OpenShift detection probes `security.openshift.io/v1` and
`config.openshift.io/v1`, reads `ClusterVersion`, and classifies the cluster
as `supported-4.22`, `supported-5.0`, `legacy-4.x`, or `non-openshift`.

| Workload | SCC | Posture |
|---|---|---|
| COSI controller | `restricted-v2` | Non-root, drop `ALL` capabilities, seccomp `RuntimeDefault`. Never `privileged` or `anyuid`. |
| CSI controller | `restricted-v2` | Same restricted posture as COSI. |
| CSI node DaemonSet | `qumulo-csi-node` | Dedicated least privilege: hostPath only for kubelet plugin/pod paths, bidirectional mount propagation, and `CAP_SYS_ADMIN` only. |

Apply the SCC before scheduling the CSI node DaemonSet:

```bash
kubectl apply -f deploy/openshift/scc-csi-node.yaml
```

The SCC is bound to
`system:serviceaccount:qumulo-cosi:qumulo-csi-node` only. Do not grant it to
controllers.

## Namespace UID/GID ranges

On OpenShift, CSI provisioning must honor the namespace SCC annotations
`openshift.io/sa.scc.uid-range`,
`openshift.io/sa.scc.supplemental-groups`, and `openshift.io/sa.scc.mcs`.
`ParseNamespaceSCCRanges` rejects root (`0`), zero-length ranges, uint32
overflow, and malformed labels; `ContainsUID` / `ContainsGID` check whether a
candidate ownership ID falls inside the namespace allocation.

## SELinux `context=` mount options

Set `spec.selinuxContext` (or `spec.openshift.selinuxContext`) to a validated
`user:role:type:level` label such as:

```
system_u:object_r:container_file_t:s0:c123,c456
```

The value is validated strictly (no whitespace, control characters, quotes,
path separators, or shell metacharacters) and emitted as a quoted mount option:

```
context="system_u:object_r:container_file_t:s0:c123,c456"
```

`fscontext`, `defcontext`, and `rootcontext` are also supported. Conflicting
duplicate SELinux options are rejected rather than overwritten.

## CRD and OLM bundle

Install the CRD:

```bash
kubectl apply -f deploy/openshift/crd-qumulodriver.yaml
```

The bundle under `deploy/openshift/bundle` targets OpenShift 4.22 through 5.0
using the annotation `com.redhat.openshift.versions: v4.22-v5.0`. Validate the
bundle with `operator-sdk bundle validate ./bundle --select-optional
suite=operatorframework` before publishing it in a catalog.

## Verification

```bash
go test -race ./internal/csidriver -run 'OpenShift|SCC|SELinux|YAML'
```
