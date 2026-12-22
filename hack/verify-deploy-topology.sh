#!/usr/bin/env bash
# Deployment-topology contract gate.
#
# Renders both supported install paths (Helm chart with CSI enabled and the
# Kustomize deploy/csi base) and verifies the handle-verification trust
# boundary plus the observability wiring:
#   * CSI node pods mount the qumulo-csi-handle-verify-pubkey Secret
#     (key "pubkey", mode 0440, non-optional, read-only) and set
#     QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE;
#   * CSI node pods never receive the handle signing key or the unverified
#     node-handle opt-out;
#   * CSI controller pods mount qumulo-csi-handle-key;
#   * the Helm node container wires QUMULO_CSI_METRICS_ADDRESS and the
#     "metrics" containerPort when metrics are enabled;
#   * the OpenShift omit-fixed-ID switch removes pinned 65532 controller IDs.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() {
  echo "verify-deploy-topology: $*" >&2
  exit 1
}

command -v helm >/dev/null 2>&1 || fail "helm is required"
command -v kubectl >/dev/null 2>&1 || fail "kubectl is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

CHART="deploy/helm/cosi-driver-qumulo"
COMMON_CSI_ARGS=(
  --set csi.enabled=true
  --set qumulo.endpoint=qumulo.example.com
  --set-string 'csi.allowedNetworks[0]=192.0.2.0/24'
  --set csi.storageClasses.smb.credentialsSecret=qumulo-smb-credentials
)

helm template deploy-smoke "${CHART}" \
  --namespace qumulo-cosi \
  "${COMMON_CSI_ARGS[@]}" \
  > "${TMP}/helm-default-csi.yaml"

helm template deploy-smoke "${CHART}" \
  --namespace qumulo-cosi \
  --set metrics.serviceMonitor.enabled=true \
  --set metrics.prometheusRule.enabled=true \
  "${COMMON_CSI_ARGS[@]}" \
  > "${TMP}/helm-full-observability.yaml"

helm template deploy-smoke "${CHART}" \
  --namespace qumulo-cosi \
  --set podSecurity.omitFixedIDs=true \
  "${COMMON_CSI_ARGS[@]}" \
  > "${TMP}/helm-omit-fixed-ids.yaml"

helm template deploy-smoke "${CHART}" \
  --namespace qumulo-cosi \
  --set csi.handleVerifyPubKeySecret= \
  "${COMMON_CSI_ARGS[@]}" \
  > "${TMP}/helm-no-pubkey-secret.yaml"

kubectl kustomize deploy/csi > "${TMP}/kustomize-csi.yaml"

python3 - "${TMP}" <<'PY'
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
failures = []


def check(condition, message):
    if not condition:
        failures.append(message)


def documents(path):
    text = path.read_text(encoding="utf-8")
    chunks = re.split(r"(?m)^---\s*$", text)
    docs = []
    for chunk in chunks:
        if not chunk.strip():
            continue
        kind = re.search(r"(?m)^kind:\s*([A-Za-z0-9]+)\s*$", chunk)
        if not kind:
            continue
        # metadata.name is the first 2-space-indented name in the document.
        name = re.search(r"(?m)^  name:\s*[\"']?([^\"'\s]+)[\"']?\s*$", chunk)
        docs.append((kind.group(1), name.group(1) if name else "", chunk))
    return docs


def find_doc(path, kind, suffix):
    matches = [chunk for k, n, chunk in documents(path) if k == kind and n.endswith(suffix)]
    if len(matches) != 1:
        raise SystemExit(
            f"expected exactly one {kind} ending in {suffix!r} in {path}, found {len(matches)}"
        )
    return matches[0]


def assert_node_contract(manifest, label):
    node = find_doc(
        manifest,
        "DaemonSet",
        "-csi-node" if label == "helm" else "qumulo-csi-node",
    )
    check(
        re.search(
            r"- name:\s*QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE\s*\n\s*value:\s*[\"']?/etc/qumulo/handle-verify-pubkey/pubkey[\"']?",
            node,
        ),
        f"{label}: CSI node missing QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE=/etc/qumulo/handle-verify-pubkey/pubkey",
    )
    check(
        re.search(
            r"- name:\s*handle-verify-pubkey\s*\n\s*mountPath:\s*/etc/qumulo/handle-verify-pubkey\s*\n\s*readOnly:\s*true",
            node,
        )
        or re.search(
            r"- mountPath:\s*/etc/qumulo/handle-verify-pubkey\s*\n\s*name:\s*handle-verify-pubkey\s*\n\s*readOnly:\s*true",
            node,
        ),
        f"{label}: CSI node missing read-only handle-verify-pubkey mount",
    )
    # Volume secret: key pubkey, defaultMode 0440 (or kustomize's decimal 288),
    # non-optional. The secret volume layout may be reordered by kustomize.
    check(
        re.search(
            r"secretName:\s*qumulo-csi-handle-verify-pubkey",
            node,
        )
        and re.search(
            r"handle-verify-pubkey[\s\S]{0,400}?secretName:\s*qumulo-csi-handle-verify-pubkey",
            node,
        ),
        f"{label}: CSI node missing volume for Secret qumulo-csi-handle-verify-pubkey",
    )
    check(
        re.search(
            r"handle-verify-pubkey[\s\S]{0,500}?defaultMode:\s*(?:0440|288)\b",
            node,
        ),
        f"{label}: CSI node handle-verify-pubkey volume must use defaultMode 0440",
    )
    check(
        re.search(
            r"handle-verify-pubkey[\s\S]{0,500}?key:\s*pubkey[\s\S]{0,200}?path:\s*pubkey",
            node,
        ),
        f"{label}: CSI node handle-verify-pubkey volume must mount key 'pubkey' at path 'pubkey'",
    )
    check(
        not re.search(r"optional:\s*true", node),
        f"{label}: CSI node handle-verify-pubkey Secret must not be optional",
    )
    check(
        "qumulo-csi-handle-key" not in node,
        f"{label}: CSI node pod must never mount qumulo-csi-handle-key",
    )
    check(
        "/etc/qumulo/handle-key" not in node,
        f"{label}: CSI node pod must never mount /etc/qumulo/handle-key",
    )
    check(
        "--handle-key-file" not in node,
        f"{label}: CSI node container must not receive --handle-key-file",
    )
    check(
        "QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES" not in node,
        f"{label}: CSI node render must leave QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES unset",
    )


def assert_controller_contract(manifest, label):
    controller = find_doc(
        manifest,
        "Deployment",
        "-csi-controller" if label == "helm" else "qumulo-csi-controller",
    )
    check(
        re.search(
            r"name:\s*handle-key\s*\n\s*mountPath:\s*/etc/qumulo/handle-key\s*\n\s*readOnly:\s*true",
            controller,
        )
        or re.search(
            r"mountPath:\s*/etc/qumulo/handle-key\s*\n\s*name:\s*handle-key\s*\n\s*readOnly:\s*true",
            controller,
        ),
        f"{label}: CSI controller missing read-only /etc/qumulo/handle-key mount",
    )
    check(
        re.search(
            r"handle-key[\s\S]{0,500}?secretName:\s*qumulo-csi-handle-key",
            controller,
        ),
        f"{label}: CSI controller missing Secret volume qumulo-csi-handle-key",
    )
    check(
        "--handle-key-file=/etc/qumulo/handle-key/key" in controller,
        f"{label}: CSI controller missing --handle-key-file=/etc/qumulo/handle-key/key",
    )


helm_default = root / "helm-default-csi.yaml"
kustomize_csi = root / "kustomize-csi.yaml"
assert_node_contract(helm_default, "helm")
assert_controller_contract(helm_default, "helm")
assert_node_contract(kustomize_csi, "kustomize")
assert_controller_contract(kustomize_csi, "kustomize")

# Helm full observability: node metrics listener/port matches Service/Monitor.
helm_full = root / "helm-full-observability.yaml"
full_node = find_doc(helm_full, "DaemonSet", "-csi-node")
check(
    re.search(
        r"name:\s*QUMULO_CSI_METRICS_ADDRESS\s*\n\s*value:\s*[\"']?:9092[\"']?",
        full_node,
    ),
    "helm: CSI node missing QUMULO_CSI_METRICS_ADDRESS=:9092",
)
check(
    re.search(
        r"- name:\s*metrics\s*\n\s*containerPort:\s*9092\b",
        full_node,
    ),
    "helm: CSI node missing metrics containerPort 9092",
)
node_services = [
    chunk
    for k, n, chunk in documents(helm_full)
    if k == "Service" and "app.kubernetes.io/component: csi-node" in chunk
]
check(len(node_services) == 1, "helm: expected one CSI node metrics Service")
if node_services:
    check(
        re.search(r"targetPort:\s*metrics\b", node_services[0]),
        "helm: CSI node metrics Service must target port name 'metrics'",
    )
probes = [
    chunk
    for k, _, chunk in documents(helm_full)
    if k == "ServiceMonitor" and "app.kubernetes.io/component: csi-node" in chunk
]
check(len(probes) == 1, "helm: expected one CSI node ServiceMonitor")
check(
    "qumulo_namespace_" not in (root / "helm-full-observability.yaml").read_text(encoding="utf-8"),
    "helm: showback series alerts/panels must stay off by default",
)

# When handleVerifyPubKeySecret is explicitly empty, node verification
# material is omitted (publishes then fail closed unless the opt-out is set).
no_pubkey_node = find_doc(root / "helm-no-pubkey-secret.yaml", "DaemonSet", "-csi-node")
check(
    "QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE" not in no_pubkey_node,
    "helm: empty handleVerifyPubKeySecret must omit QUMULO_CSI_HANDLE_VERIFY_PUBKEY_FILE",
)
check(
    "qumulo-csi-handle-verify-pubkey" not in no_pubkey_node,
    "helm: empty handleVerifyPubKeySecret must omit the pubkey Secret volume",
)

# OpenShift restricted-v2 switch omits fixed controller IDs from COSI and CSI
# controller pods while preserving the privileged node identity.
omit = (root / "helm-omit-fixed-ids.yaml").read_text(encoding="utf-8")
cosi_dep = find_doc(root / "helm-omit-fixed-ids.yaml", "Deployment", "cosi-driver-qumulo")
csi_dep = find_doc(root / "helm-omit-fixed-ids.yaml", "Deployment", "-csi-controller")
for label, doc in (("COSI", cosi_dep), ("CSI", csi_dep)):
    check(
        "runAsUser: 65532" not in doc and "runAsGroup: 65532" not in doc and "fsGroup: 65532" not in doc,
        f"helm: podSecurity.omitFixedIDs=true still pins 65532 on the {label} controller",
    )
    check(
        "runAsNonRoot: true" in doc,
        f"helm: podSecurity.omitFixedIDs=true dropped runAsNonRoot on the {label} controller",
    )
omit_node = find_doc(root / "helm-omit-fixed-ids.yaml", "DaemonSet", "-csi-node")
check(
    "runAsUser: 0" in omit_node,
    "helm: podSecurity.omitFixedIDs=true must not alter the privileged CSI node identity",
)

if failures:
    for failure in failures:
        print(f"verify-deploy-topology: {failure}", file=sys.stderr)
    sys.exit(1)
print("verify-deploy-topology: helm and kustomize topology contracts OK")
PY
