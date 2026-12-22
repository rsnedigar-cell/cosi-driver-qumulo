#!/bin/sh
# kind deployment-contract harness.
#
# Default mode (--preflight, also the no-arg CI mode) verifies the rendered
# contract without a cluster: mounted-CA wiring, TLS verification defaults,
# Helm opt-in env wiring (including the single-replica render guard), CSI
# image tag, CSI-only Helm render, CSI snapshots packaging (overlay counts,
# volumesnapshots RBAC gating, bounded RBAC names, tunable timeouts), the
# dedicated hack/e2e manifests, and the test/e2e unit contract tests.
#
# Cluster mode (--cluster) exercises the real lifecycle against a kind
# cluster and a reachable Qumulo endpoint:
# First configure a qualified policy writer per docs/install.md.
# Export QUMULO_POLICY_IF_MATCH_VERIFIED=true only after qualification,
# or QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES=true for an exclusive writer.
#   KIND_E2E=1 QUMULO_ENDPOINT=HOST QUMULO_TOKEN=... \
#     QUMULO_CA_FILE_HOST=./ca.crt ./hack/kind-e2e.sh --cluster
# QUMULO_CA_FILE_HOST is optional when the REST cert chains to a bundle the
# driver image trusts; the mounted ca.crt is auto-detected (no hard-coded
# QUMULO_CA_FILE). For a disposable lab set
# QUMULO_INSECURE_SKIP_TLS_VERIFY=true instead (driver AND class level).
# Credentials: QUMULO_TOKEN, or QUMULO_USERNAME + QUMULO_PASSWORD — exactly
# one method. Optional: QUMULO_REST_PORT / QUMULO_S3_PORT (default
# 8000/9000), KIND_E2E_APP_NAMESPACE (default e2e-app),
# KIND_E2E_CLUSTER (default cosi), COSI_CONTROLLER_KUSTOMIZE (default the
# v0.2.2 remote kustomization).
#
# The cluster flow installs the COSI v0.2.2 CRDs + controller, patches the
# driver endpoint/TLS from the environment, applies hack/e2e (matching
# names/namespaces), asserts every object EXISTED, then deletes
# BucketAccess/BucketClaim and *waits* for the Bucket, BucketInfo Secret
# and finalizers to be removed by the real revoke/delete path. It never
# force-finalizes (no finalizer patching) as a pass criterion; on timeout
# it captures diagnostics (driver/sidecar logs, Secret names only — never
# values) and exits nonzero.
set -eu

MODE="${1:---preflight}"
cd "$(dirname "$0")/.."
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# patch_e2e_render IN OUT APP_NAMESPACE REST_PORT S3_PORT ENDPOINT
# Render hack/e2e with endpoint, string ports and the app namespace
# substituted. kubectl kustomize strips the quotes around the port
# placeholders in bucketclass.yaml, so the ports MUST be substituted
# together with their quotes: a bare 8000/9000 becomes a YAML integer
# and the API rejects it (parameters.s3Port must be of type string).
# A post-process pass quotes any bare numeric restPort/s3Port value as
# a safeguard. The namespace override also renames the Namespace
# object's own name (anchored to the unique "name: e2e-app" line), not
# just namespace: fields — other name: fields (claim/access/classes)
# are never e2e-app, so they are untouched.
patch_e2e_render() {
  sed -e "s#__QUMULO_E2E_ENDPOINT__#\"${6}\"#" \
      -e "s#__QUMULO_E2E_REST_PORT__#\"${4}\"#" \
      -e "s#__QUMULO_E2E_S3_PORT__#\"${5}\"#" \
      -e "s#namespace: e2e-app#namespace: ${3}#g" \
      -e "s#^  name: e2e-app\$#  name: ${3}#" \
      "$1" > "$2"
  sed -i.bak -e 's#^\(  restPort: \)\([0-9][0-9]*\)$#\1"\2"#' \
             -e 's#^\(  s3Port: \)\([0-9][0-9]*\)$#\1"\2"#' "$2"
  rm -f "$2.bak"
}

command -v helm >/dev/null || fail "helm not found"
command -v kubectl >/dev/null || fail "kubectl not found"
command -v go >/dev/null || fail "go not found"

echo "== preflight: renders =="
kubectl kustomize deploy/kustomize > "$TMP/cosi.yaml"
kubectl kustomize deploy/csi > "$TMP/csi.yaml"
kubectl kustomize deploy/csi/snapshots > "$TMP/csi-snapshots.yaml"
kubectl kustomize hack/e2e > "$TMP/e2e.yaml"
helm template ci deploy/helm/cosi-driver-qumulo \
  --set qumulo.endpoint=qumulo.example.com \
  --set qumulo.policyIfMatchVerified=true \
  --set qumulo.caFile=/etc/qumulo/credentials/ca.crt \
  --set csi.enabled=true \
  --set-string 'csi.allowedNetworks[0]=10.0.0.0/8' \
  --set csi.storageClasses.smb.credentialsSecret=x \
  > "$TMP/helm.yaml"
helm template ci deploy/helm/cosi-driver-qumulo \
  --set qumulo.endpoint=qumulo.example.com \
  > "$TMP/helm-cosi-default.yaml"
helm template ci deploy/helm/cosi-driver-qumulo \
  --set cosi.enabled=false --set csi.enabled=true \
  --set qumulo.endpoint=qumulo.example.com \
  --set-string 'csi.allowedNetworks[0]=10.0.0.0/8' \
  --set csi.storageClasses.smb.credentialsSecret=x \
  > "$TMP/helm-csi-only.yaml"
helm template ci deploy/helm/cosi-driver-qumulo \
  --set csi.enabled=true --set csi.snapshots.enabled=true \
  --set qumulo.endpoint=qumulo.example.com \
  --set-string 'csi.allowedNetworks[0]=10.0.0.0/8' \
  --set csi.storageClasses.smb.credentialsSecret=x \
  > "$TMP/helm-snapshots.yaml"
helm template ci deploy/helm/cosi-driver-qumulo \
  --namespace qumulo-cosi \
  --set qumulo.endpoint=qumulo.example.com \
  --set qumulo.allowUnconditionalPolicyWrites=true \
  --set qumulo.allowTokenPasswordOverlap=true \
  --set qumulo.credentialsSecretName=e2e-creds \
  --set qumulo.credentialsSecretNamespace=e2e-ns \
  > "$TMP/helm-optins.yaml"

echo "== preflight: mounted CA wiring =="
# Kustomize must NOT hard-code QUMULO_CA_FILE: a mounted ca.crt is
# auto-detected and a token-only Secret (no ca.crt) must still start.
if grep -q 'QUMULO_CA_FILE' "$TMP/cosi.yaml"; then
  fail "kustomize COSI render must not hard-code QUMULO_CA_FILE (mounted ca.crt is auto-detected)"
fi
grep -q 'mountPath: /etc/qumulo/credentials' "$TMP/cosi.yaml" \
  || fail "kustomize COSI render missing credentials mount"
# Helm sets QUMULO_CA_FILE only when qumulo.caFile is explicitly configured.
grep -q 'QUMULO_CA_FILE' "$TMP/helm.yaml" || fail "helm render missing QUMULO_CA_FILE when caFile set"
if grep -q 'QUMULO_CA_FILE' "$TMP/helm-cosi-default.yaml"; then
  fail "helm COSI render must omit QUMULO_CA_FILE by default (mounted ca.crt is auto-detected)"
fi
grep -A1 'QUMULO_INSECURE_SKIP_TLS_VERIFY' "$TMP/cosi.yaml" | grep -q '"false"' \
  || fail "kustomize COSI render must default QUMULO_INSECURE_SKIP_TLS_VERIFY=false"
grep -A1 'QUMULO_INSECURE_SKIP_TLS_VERIFY' "$TMP/helm.yaml" | grep -q 'false' \
  || fail "helm render must default insecureSkipTLSVerify=false"

echo "== preflight: Helm opt-in env wiring =="
grep -A1 'name: QUMULO_POLICY_IF_MATCH_VERIFIED' "$TMP/helm.yaml" | grep -q '"true"' || fail "Helm policy verification flag not wired"
for manifest in "$TMP/cosi.yaml" "$TMP/helm-cosi-default.yaml"; do
  grep -A1 'name: QUMULO_POLICY_IF_MATCH_VERIFIED' "$manifest" | grep -q '"false"' || fail "policy enforcement must be qualified explicitly"
done
for var in QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES QUMULO_ALLOW_TOKEN_PASSWORD_OVERLAP \
           QUMULO_CREDENTIALS_SECRET_NAME QUMULO_CREDENTIALS_SECRET_NAMESPACE; do
  grep -q "$var" "$TMP/helm-optins.yaml" || fail "helm render missing $var when opt-ins set"
done
grep -A1 'QUMULO_CREDENTIALS_SECRET_NAME' "$TMP/helm-optins.yaml" | grep -q 'e2e-creds' \
  || fail "helm credentialsSecretName value not wired"
if grep -q 'QUMULO_CREDENTIALS_SECRET_NAME' "$TMP/helm-cosi-default.yaml"; then
  fail "helm render must omit QUMULO_CREDENTIALS_SECRET_NAME by default"
fi
# Single-replica guard: unconditional policy writes + replicaCount != 1 fails.
if helm template ci deploy/helm/cosi-driver-qumulo \
    --set qumulo.endpoint=qumulo.example.com \
    --set qumulo.allowUnconditionalPolicyWrites=true \
    --set replicaCount=2 >"$TMP/helm-guard.yaml" 2>"$TMP/helm-guard.err"; then
  fail "helm render must FAIL for allowUnconditionalPolicyWrites=true with replicaCount=2"
fi
grep -q 'replicaCount=1' "$TMP/helm-guard.err" \
  || fail "helm guard error must explain the replicaCount=1 requirement"
# Kustomize carries commented-out equivalents for the same switches.
for var in QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES QUMULO_ALLOW_TOKEN_PASSWORD_OVERLAP \
           QUMULO_CREDENTIALS_SECRET_NAME QUMULO_CREDENTIALS_SECRET_NAMESPACE; do
  grep -q "$var" deploy/kustomize/deployment.yaml || fail "kustomize deployment missing commented $var"
done

echo "== preflight: region/port alignment =="
grep -q 'QUMULO_S3_PORT' "$TMP/cosi.yaml" || fail "kustomize COSI render missing QUMULO_S3_PORT"
grep -q 's3Port: "9000"' deploy/examples/bucketclass.yaml || fail "bucketclass example s3Port drift"
grep -q 'region: "us-east-1"' deploy/examples/bucketclass.yaml || fail "bucketclass example region drift"

echo "== preflight: CSI image tag =="
grep -q 'cosi-driver-qumulo:1.0.0-csi' "$TMP/csi.yaml" || fail "CSI kustomize render must use the -csi image tag"
# CSI Kustomize must NOT hard-code QUMULO_CA_FILE either: a mounted ca.crt
# is auto-detected and a Secret without ca.crt must still start.
if grep -q 'QUMULO_CA_FILE' "$TMP/csi.yaml"; then
  fail "kustomize CSI render must not hard-code QUMULO_CA_FILE (mounted ca.crt is auto-detected)"
fi
grep -q 'mountPath: /etc/qumulo/credentials' "$TMP/csi.yaml" \
  || fail "kustomize CSI render missing credentials mount"

echo "== preflight: CSI-only Helm render =="
if grep -q 'name: objectstorage-provisioner-sidecar' "$TMP/helm-csi-only.yaml"; then
  fail "cosi.enabled=false render still contains the COSI sidecar"
fi
grep -q 'qumulo-csi-controller' "$TMP/helm-csi-only.yaml" || fail "CSI-only render missing CSI controller"

echo "== preflight: CSI snapshots packaging =="
# Object counts: default base render 13; snapshots overlay adds the
# snapshotter ClusterRole+Binding only (sidecar is a Deployment patch) = 15.
# (Council's 14/16 test export included the Namespace; namespace ownership
# now lives in deploy/namespace.yaml, so both numbers drop by one.)
csi_count=$(grep -c '^kind:' "$TMP/csi.yaml")
snap_count=$(grep -c '^kind:' "$TMP/csi-snapshots.yaml")
[ "${csi_count}" = "13" ] || fail "deploy/csi render must have 13 objects, got ${csi_count}"
[ "${snap_count}" = "15" ] || fail "deploy/csi/snapshots render must have 15 objects, got ${snap_count}"
# volumesnapshots RBAC (provisioner get is essential for restore PVCs)
# only when snapshots are enabled, in both packaging paths.
grep -q -- '- volumesnapshots' "$TMP/csi-snapshots.yaml" \
  || fail "snapshots overlay missing volumesnapshots RBAC"
if grep -q 'volumesnapshots' "$TMP/csi.yaml"; then
  fail "default CSI render must not grant volumesnapshots"
fi
grep -q 'name: csi-snapshotter' "$TMP/csi-snapshots.yaml" \
  || fail "snapshots overlay missing csi-snapshotter sidecar"
grep -A1 'QUMULO_CSI_SNAPSHOTS_ENABLED' "$TMP/csi-snapshots.yaml" | grep -q '"true"' \
  || fail "snapshots overlay must set QUMULO_CSI_SNAPSHOTS_ENABLED=true"
# Restore copy bound wired in both packages when snapshots are enabled
# (default 2h, matching the driver), absent otherwise.
grep -A1 'QUMULO_CSI_RESTORE_TIMEOUT' "$TMP/csi-snapshots.yaml" | grep -qE 'value: "?2h"?$' \
  || fail "snapshots overlay must set QUMULO_CSI_RESTORE_TIMEOUT=2h"
if grep -q 'QUMULO_CSI_RESTORE_TIMEOUT' "$TMP/csi.yaml"; then
  fail "default CSI render must not set QUMULO_CSI_RESTORE_TIMEOUT"
fi
grep -A1 'QUMULO_CSI_RESTORE_TIMEOUT' "$TMP/helm-snapshots.yaml" | grep -q '"2h"' \
  || fail "helm snapshots render must set QUMULO_CSI_RESTORE_TIMEOUT=2h"
if grep -q 'QUMULO_CSI_RESTORE_TIMEOUT' "$TMP/helm.yaml"; then
  fail "helm snapshots-off render must not set QUMULO_CSI_RESTORE_TIMEOUT"
fi
# Provisioner timeout aligned at 120s in both packages: the restore copy
# is a detached job bounded by the restore timeout, so only the RPC wait
# is bounded here (no 600s overlay divergence).
if grep -q -- '--timeout=600s' "$TMP/csi-snapshots.yaml"; then
  fail "snapshots overlay provisioner timeout must stay aligned at 120s (no 600s)"
fi
grep -q -- '--timeout=120s' "$TMP/helm-snapshots.yaml" \
  || fail "helm snapshots render must keep provisioner timeout 120s"
grep -q 'resources: \["volumesnapshots"\]' "$TMP/helm-snapshots.yaml" \
  || fail "helm snapshots render missing volumesnapshots RBAC"
grep -A1 'QUMULO_CSI_SNAPSHOTS_ENABLED' "$TMP/helm-snapshots.yaml" | grep -q '"true"' \
  || fail "helm snapshots render must set QUMULO_CSI_SNAPSHOTS_ENABLED=true"
grep -A1 'QUMULO_CSI_SNAPSHOTS_ENABLED' "$TMP/helm.yaml" | grep -q '"false"' \
  || fail "helm default render must set QUMULO_CSI_SNAPSHOTS_ENABLED=false"
if grep -q 'volumesnapshots' "$TMP/helm.yaml"; then
  fail "helm default render must not grant volumesnapshots"
fi
# Tunable provisioner timeout reaches the render.
helm template ci deploy/helm/cosi-driver-qumulo \
  --set csi.enabled=true --set qumulo.endpoint=qumulo.example.com \
  --set csi.controller.provisionerTimeout=901s \
  --set-string 'csi.allowedNetworks[0]=10.0.0.0/8' \
  --set csi.storageClasses.smb.credentialsSecret=x \
  > "$TMP/helm-timeout.yaml"
grep -q -- '--timeout=901s' "$TMP/helm-timeout.yaml" \
  || fail "helm provisionerTimeout value not wired to --timeout"
# Schema rejects a non-boolean snapshots.enabled and a bad timeout.
if helm template ci deploy/helm/cosi-driver-qumulo \
    --set csi.enabled=true --set qumulo.endpoint=qumulo.example.com \
    --set csi.snapshots.enabled=banana >/dev/null 2>&1; then
  fail "helm schema must reject non-boolean csi.snapshots.enabled"
fi
if helm template ci deploy/helm/cosi-driver-qumulo \
    --set csi.enabled=true --set qumulo.endpoint=qumulo.example.com \
    --set csi.controller.provisionerTimeout=banana >/dev/null 2>&1; then
  fail "helm schema must reject malformed csi.controller.provisionerTimeout"
fi
# Duration schema accepts compound positive Go durations (1h30m) and
# rejects zero durations (0s) for every timeout knob.
helm template ci deploy/helm/cosi-driver-qumulo \
  --set csi.enabled=true --set csi.snapshots.enabled=true \
  --set qumulo.endpoint=qumulo.example.com \
  --set csi.controller.provisionerTimeout=1h30m \
  --set csi.snapshots.restoreTimeout=1h30m \
  --set-string 'csi.allowedNetworks[0]=10.0.0.0/8' \
  --set csi.storageClasses.smb.credentialsSecret=x \
  > "$TMP/helm-duration.yaml"
grep -q -- '--timeout=1h30m' "$TMP/helm-duration.yaml" \
  || fail "helm schema must accept compound provisionerTimeout 1h30m"
grep -A1 'QUMULO_CSI_RESTORE_TIMEOUT' "$TMP/helm-duration.yaml" | grep -q '"1h30m"' \
  || fail "helm restoreTimeout 1h30m not wired to QUMULO_CSI_RESTORE_TIMEOUT"
for dur_set in \
    'csi.controller.provisionerTimeout=0s' \
    'csi.controller.snapshotterTimeout=0s' \
    'csi.snapshots.restoreTimeout=0s' \
    'csi.snapshots.restoreTimeout=banana'; do
  if helm template ci deploy/helm/cosi-driver-qumulo \
      --set csi.enabled=true --set csi.snapshots.enabled=true \
      --set qumulo.endpoint=qumulo.example.com \
      --set "$dur_set" \
      --set-string 'csi.allowedNetworks[0]=10.0.0.0/8' \
      --set csi.storageClasses.smb.credentialsSecret=x \
      >/dev/null 2>&1; then
    fail "helm schema must reject invalid duration $dur_set"
  fi
done
# snapshots.enabled without csi.enabled must fail loudly, not render empty.
if helm template ci deploy/helm/cosi-driver-qumulo \
    --set csi.snapshots.enabled=true \
    --set qumulo.endpoint=qumulo.example.com \
    >"$TMP/helm-snap-guard.yaml" 2>"$TMP/helm-snap-guard.err"; then
  fail "helm render must FAIL for csi.snapshots.enabled=true with csi.enabled=false"
fi
grep -q 'csi.snapshots.enabled=true requires csi.enabled=true' "$TMP/helm-snap-guard.err" \
  || fail "helm snapshots guard error must explain the csi.enabled=true requirement"
# Docs must not regress to contradicted claims (synchronous copy,
# expiration: null) and must keep the truthful ListSnapshots statement:
# ListSnapshots IS implemented and advertised when snapshots are enabled
# (LIST_SNAPSHOTS in ControllerGetCapabilities), and Unimplemented while
# snapshots are disabled.
grep -q 'QUMULO_CSI_RESTORE_TIMEOUT' docs/csi.md \
  || fail "docs/csi.md must document QUMULO_CSI_RESTORE_TIMEOUT"
grep -q 'restore=pending' docs/csi.md \
  || fail "docs/csi.md must document restore=pending manual cleanup"
grep -q 'qs2:' docs/csi.md \
  || fail "docs/csi.md must document the qs2 snapshot ID format"
grep -qi 'delete snapshots before disabling' docs/csi.md \
  || fail "docs/csi.md must document deleting snapshots before disabling"
grep -qi 'ListSnapshots is implemented and advertised' docs/csi.md \
  || fail "docs/csi.md must state ListSnapshots is implemented and advertised when snapshots are enabled"
if grep -Eqi 'ListSnapshots is \*\*not\*\*|ListSnapshots.*not implemented|never advertises .*LIST_SNAPSHOTS' docs/csi.md; then
  fail "docs/csi.md must not claim ListSnapshots is unimplemented/unadvertised"
fi
grep -q 'owner=' docs/csi.md \
  || fail "docs/csi.md must document the restore claim owner/lease format"
grep -q 'another controller replica' docs/csi.md \
  || fail "docs/csi.md must document cross-replica restore Aborted/takeover"
# internal/qumulo/snapshots.go sends expiration: "" (an empty string), not
# null: Core 7.11.0 rejects null with HTTP 400.
grep -q 'expiration: ""' docs/status.md \
  || fail "docs/status.md must document expiration: \"\" for snapshot create"
if grep -q 'expiration: null' docs/status.md; then
  fail "docs/status.md must not claim expiration: null (Core 7.11.0 rejects it)"
fi
if grep -q 'copies synchronously' docs/csi.md docs/status.md CHANGELOG.md \
    deploy/helm/cosi-driver-qumulo/values.yaml \
    deploy/helm/cosi-driver-qumulo/README.md \
    deploy/csi/base/controller.yaml deploy/csi/snapshots/controller-patch.yaml; then
  fail "docs/manifests must not describe restore as a synchronous copy"
fi
# Bounded RBAC names: a 63-char fullnameOverride with snapshots enabled
# must still render every metadata.name at <=63 chars (the snapshotter
# role uses its own bounded helper, never provisionerName+"-snapshotter").
long_name=""; i=0; while [ $i -lt 63 ]; do long_name="${long_name}a"; i=$((i+1)); done
helm template long-name deploy/helm/cosi-driver-qumulo \
  --set fullnameOverride="${long_name}" \
  --set csi.enabled=true --set csi.snapshots.enabled=true \
  --set qumulo.endpoint=qumulo.example.com \
  --set-string 'csi.allowedNetworks[0]=10.0.0.0/8' \
  --set csi.storageClasses.smb.credentialsSecret=x \
  > "$TMP/helm-long-name.yaml"
awk '/^  name: / { if (length($2) > 63) { print "overlong metadata.name: " $2 > "/dev/stderr"; bad=1 } } END { exit bad }' \
  "$TMP/helm-long-name.yaml" || fail "63-char override rendered an overlong metadata.name"
grep -Eq '^  name: [a-z0-9-]+-snapshotter$' "$TMP/helm-long-name.yaml" \
  || fail "long-name render missing bounded snapshotter RBAC name"

echo "== preflight: e2e manifests match harness names =="
grep -q 'name: e2e-claim' "$TMP/e2e.yaml" || fail "e2e render missing e2e-claim"
grep -q 'name: e2e-access' "$TMP/e2e.yaml" || fail "e2e render missing e2e-access"
grep -q 'namespace: e2e-app' "$TMP/e2e.yaml" || fail "e2e render missing e2e-app namespace"
grep -q '__QUMULO_E2E_ENDPOINT__' "$TMP/e2e.yaml" || fail "e2e bucketclass missing endpoint placeholder"
# Simulate the cluster-mode substitution (quoted ports, namespace
# rename): ports must render as YAML strings, never bare integers,
# and KIND_E2E_APP_NAMESPACE must rename the Namespace object too.
patch_e2e_render "$TMP/e2e.yaml" "$TMP/e2e-patched-preflight.yaml" \
  e2e-app-override-test 8000 9000 qumulo.example.com
grep -q 'restPort: "8000"' "$TMP/e2e-patched-preflight.yaml" \
  || fail "e2e render must have restPort as a quoted string after substitution"
grep -q 's3Port: "9000"' "$TMP/e2e-patched-preflight.yaml" \
  || fail "e2e render must have s3Port as a quoted string after substitution"
if grep -Eq '^  (restPort|s3Port): [0-9]+$' "$TMP/e2e-patched-preflight.yaml"; then
  fail "e2e render has a bare numeric port (must be a string)"
fi
grep -q '^  name: e2e-app-override-test$' "$TMP/e2e-patched-preflight.yaml" \
  || fail "namespace override must rename the Namespace object's name"
grep -q 'namespace: e2e-app-override-test' "$TMP/e2e-patched-preflight.yaml" \
  || fail "namespace override must rewrite namespace: fields"
grep -q 'name: e2e-claim' "$TMP/e2e-patched-preflight.yaml" \
  || fail "namespace override must not touch the BucketClaim name"
grep -q 'name: e2e-access' "$TMP/e2e-patched-preflight.yaml" \
  || fail "namespace override must not touch the BucketAccess name"

echo "== preflight: BucketInfo Secret key =="
# The COSI v0.2.2 sidecar stores the BucketInfo JSON in the consumer Secret
# under the key "BucketInfo". "s3" is only the driver's credentials-map key
# and is never a Secret key, so the cluster flow must not read {.data.s3}
# (it decodes to an empty file and fails as "invalid BucketInfo JSON").
grep -q "jsonpath='{.data.BucketInfo}'" hack/kind-e2e.sh \
  || fail "kind-e2e.sh cluster flow must read the BucketInfo Secret key ({.data.BucketInfo})"
# Build the forbidden pattern at runtime so this check does not match itself.
forbidden_key="s3"
if grep -q "jsonpath='{.data.${forbidden_key}}'" hack/kind-e2e.sh; then
  fail "kind-e2e.sh must not read the '${forbidden_key}' Secret key: the sidecar Secret key is BucketInfo"
fi

echo "== preflight: unit contract tests =="
go test ./test/e2e

if [ "$MODE" = "--preflight" ]; then
  echo "preflight OK (cluster flow skipped; pass --cluster with KIND_E2E=1 to run it)"
  exit 0
fi

# ---------------------------------------------------------------------------
# Cluster mode. Everything below needs a kind cluster + a real Qumulo.
# ---------------------------------------------------------------------------
[ "$MODE" = "--cluster" ] || fail "unknown mode: $MODE (use --preflight or --cluster)"
[ "${KIND_E2E:-}" = "1" ] || fail "cluster mode requires KIND_E2E=1"
[ -n "${QUMULO_ENDPOINT:-}" ] || fail "cluster mode requires QUMULO_ENDPOINT"
[ "${QUMULO_POLICY_IF_MATCH_VERIFIED:-false}" = true ] || [ "${QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES:-false}" = true ] || fail "qualify policy If-Match enforcement or configure exclusive policy ownership (docs/install.md)"
command -v kind >/dev/null || fail "kind not found"

NS="${KIND_E2E_NAMESPACE:-qumulo-cosi}"
APP_NS="${KIND_E2E_APP_NAMESPACE:-e2e-app}"
CLAIM="e2e-claim"
ACCESS="e2e-access"
APP_SECRET="e2e-s3-creds"
REST_PORT_E2E="${QUMULO_REST_PORT:-8000}"
S3_PORT_E2E="${QUMULO_S3_PORT:-9000}"
INSECURE_E2E="${QUMULO_INSECURE_SKIP_TLS_VERIFY:-false}"

dump_diag() {
  echo "--- diagnostics (Secret values excluded) ---" >&2
  kubectl -n "$APP_NS" get bucketclaim "$CLAIM" -o yaml 2>/dev/null >&2 || true
  kubectl -n "$APP_NS" get bucketaccess "$ACCESS" -o yaml 2>/dev/null >&2 || true
  kubectl get buckets 2>/dev/null >&2 || true
  kubectl -n "$APP_NS" get secret -o name 2>/dev/null >&2 || true
  kubectl -n "$NS" logs deploy/qumulo-cosi-driver --tail=200 >&2 || true
  kubectl -n "$NS" describe pods -l app.kubernetes.io/name=cosi-driver-qumulo >&2 || true
  kubectl -n container-object-storage-system logs deploy/container-object-storage-controller --tail=200 >&2 || true
}

# assert_exists KIND NAME NAMESPACE — fails unless the object exists NOW.
# Teardown assertions are meaningless without this: wait_gone on an object
# that never existed passes vacuously.
assert_exists() {
  if [ -n "$3" ]; then
    kubectl -n "$3" get "$1" "$2" >/dev/null 2>&1 \
      || { dump_diag; fail "expected $1/$2 in namespace $3 to exist (teardown would be vacuous)"; }
  else
    kubectl get "$1" "$2" >/dev/null 2>&1 \
      || { dump_diag; fail "expected cluster-scoped $1/$2 to exist (teardown would be vacuous)"; }
  fi
}

# wait_gone KIND NAME NAMESPACE TIMEOUT — NAMESPACE empty = cluster-scoped.
wait_gone() {
  deadline=$(( $(date +%s) + $4 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if [ -n "$3" ]; then
      kubectl -n "$3" get "$1" "$2" >/dev/null 2>&1 || return 0
    else
      kubectl get "$1" "$2" >/dev/null 2>&1 || return 0
    fi
    sleep 2
  done
  return 1
}

echo "== cluster: build and load images =="
docker buildx build --load --platform linux/amd64 --target cosi \
  --build-arg VERSION="${KIND_E2E_VERSION:-1.0.0}" \
  -t "ghcr.io/rsnedigar-cell/cosi-driver-qumulo:${KIND_E2E_VERSION:-1.0.0}" .
kind load docker-image "ghcr.io/rsnedigar-cell/cosi-driver-qumulo:${KIND_E2E_VERSION:-1.0.0}" --name "${KIND_E2E_CLUSTER:-cosi}"

echo "== cluster: install COSI v0.2.2 CRDs + controller =="
kubectl apply -k "${COSI_CONTROLLER_KUSTOMIZE:-github.com/kubernetes-sigs/container-object-storage-interface?ref=v0.2.2}"
kubectl -n container-object-storage-system rollout status \
  deploy/container-object-storage-controller --timeout=300s

echo "== cluster: driver namespace, credentials Secret, COSI driver =="
kubectl apply -f deploy/namespace.yaml
SECRET_ARGS="--dry-run=client -o yaml"
if [ -n "${QUMULO_TOKEN:-}" ]; then
  [ -z "${QUMULO_USERNAME:-}${QUMULO_PASSWORD:-}" ] \
    || fail "set exactly one auth method: QUMULO_TOKEN xor QUMULO_USERNAME/QUMULO_PASSWORD"
  kubectl -n "$NS" create secret generic qumulo-cosi-creds \
    --from-literal=token="${QUMULO_TOKEN}" $SECRET_ARGS > "$TMP/driver-secret.yaml"
elif [ -n "${QUMULO_USERNAME:-}" ] && [ -n "${QUMULO_PASSWORD:-}" ]; then
  kubectl -n "$NS" create secret generic qumulo-cosi-creds \
    --from-literal=username="${QUMULO_USERNAME}" \
    --from-literal=password="${QUMULO_PASSWORD}" $SECRET_ARGS > "$TMP/driver-secret.yaml"
else
  fail "cluster mode requires QUMULO_TOKEN or QUMULO_USERNAME+QUMULO_PASSWORD"
fi
if [ -n "${QUMULO_CA_FILE_HOST:-}" ]; then
  [ -f "${QUMULO_CA_FILE_HOST}" ] || fail "QUMULO_CA_FILE_HOST=$QUMULO_CA_FILE_HOST is not a file"
  # Re-render including ca.crt; the driver auto-detects the mounted file.
  if [ -n "${QUMULO_TOKEN:-}" ]; then
    kubectl -n "$NS" create secret generic qumulo-cosi-creds \
      --from-literal=token="${QUMULO_TOKEN}" \
      --from-file=ca.crt="${QUMULO_CA_FILE_HOST}" $SECRET_ARGS > "$TMP/driver-secret.yaml"
  else
    kubectl -n "$NS" create secret generic qumulo-cosi-creds \
      --from-literal=username="${QUMULO_USERNAME}" \
      --from-literal=password="${QUMULO_PASSWORD}" \
      --from-file=ca.crt="${QUMULO_CA_FILE_HOST}" $SECRET_ARGS > "$TMP/driver-secret.yaml"
  fi
fi
kubectl apply -f "$TMP/driver-secret.yaml"
kubectl apply -k deploy/kustomize
# Patch endpoint/ports/TLS from the environment (the stock overlay carries
# the example hostname). No QUMULO_CA_FILE: mounted ca.crt is auto-detected.
kubectl -n "$NS" set env deploy/qumulo-cosi-driver \
  "QUMULO_POLICY_IF_MATCH_VERIFIED=${QUMULO_POLICY_IF_MATCH_VERIFIED:-false}" \
  "QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES=${QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES:-false}" \
  "QUMULO_ENDPOINT=${QUMULO_ENDPOINT}" \
  "QUMULO_REST_PORT=${REST_PORT_E2E}" \
  "QUMULO_S3_PORT=${S3_PORT_E2E}" \
  "QUMULO_INSECURE_SKIP_TLS_VERIFY=${INSECURE_E2E}" >/dev/null
kubectl -n "$NS" rollout status deploy/qumulo-cosi-driver --timeout=180s

echo "== cluster: e2e classes + claim =="
kubectl kustomize hack/e2e > "$TMP/e2e-render.yaml"
# Substitute endpoint/ports; class TLS must match the driver level or the
# driver rejects the class (EnforceDriverBinding).
patch_e2e_render "$TMP/e2e-render.yaml" "$TMP/e2e-patched.yaml" \
  "$APP_NS" "$REST_PORT_E2E" "$S3_PORT_E2E" "$QUMULO_ENDPOINT"
if [ "$INSECURE_E2E" = "true" ]; then
  sed -i.bak 's#insecureSkipTLSVerify: "false"#insecureSkipTLSVerify: "true"#' "$TMP/e2e-patched.yaml"
  rm -f "$TMP/e2e-patched.yaml.bak"
fi
kubectl apply -f "$TMP/e2e-patched.yaml"
# COSI v1alpha1 has no status conditions: readiness is the boolean
# .status.bucketReady / .status.accessGranted fields.
kubectl -n "$APP_NS" wait --for=jsonpath='{.status.bucketReady}'=true "bucketclaim/$CLAIM" --timeout=180s \
  || { dump_diag; fail "BucketClaim/$CLAIM never became Ready (.status.bucketReady never true)"; }
# BucketAccess granted poll on .status.accessGranted (string "true").
deadline=$(( $(date +%s) + 180 ))
granted=""
while [ "$(date +%s)" -lt "$deadline" ]; do
  granted=$(kubectl -n "$APP_NS" get bucketaccess "$ACCESS" \
    -o jsonpath='{.status.accessGranted}' 2>/dev/null || true)
  [ "$granted" = "true" ] && break
  sleep 3
done
[ "$granted" = "true" ] || { dump_diag; fail "BucketAccess/$ACCESS never became granted (.status.accessGranted last=$granted)"; }

echo "== cluster: verify BucketInfo Secret via test/e2e contract =="
# The BucketAccess grant above (.status.accessGranted) is what creates the
# consumer Secret, and the COSI v0.2.2 sidecar stores the BucketInfo JSON
# under the Secret key "BucketInfo" (not "s3" — that is only the driver's
# credentials-map key). Poll for the Secret + key to appear so the
# assert_exists below is meaningful rather than racy, then read that key.
deadline=$(( $(date +%s) + 60 ))
bucketinfo_b64=""
while [ "$(date +%s)" -lt "$deadline" ]; do
  bucketinfo_b64=$(kubectl -n "$APP_NS" get secret "$APP_SECRET" \
    -o jsonpath='{.data.BucketInfo}' 2>/dev/null || true)
  [ -n "$bucketinfo_b64" ] && break
  sleep 3
done
[ -n "$bucketinfo_b64" ] || { dump_diag; fail "BucketInfo Secret/$APP_SECRET has no BucketInfo key 60s after BucketAccess grant (driver credentials-map key 's3' is not the Secret key)"; }
assert_exists secret "$APP_SECRET" "$APP_NS"
printf '%s' "$bucketinfo_b64" > "$TMP/bucketinfo.b64"
[ -s "$TMP/bucketinfo.b64" ] || { dump_diag; fail "BucketInfo Secret/$APP_SECRET BucketInfo value is empty"; }
if ! base64 -d "$TMP/bucketinfo.b64" > "$TMP/bucketinfo.json" 2>/dev/null; then
  base64 -D "$TMP/bucketinfo.b64" > "$TMP/bucketinfo.json"
fi
COSI_BUCKET_INFO_FILE="$TMP/bucketinfo.json" go test ./test/e2e -run TestDeployedBucketInfo -count=1 -v \
  || { dump_diag; fail "deployed BucketInfo failed the test/e2e contract"; }

# Record the Bucket objects this claim created; teardown must remove them.
BUCKETS=$(kubectl get buckets -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null || true)
[ -n "$BUCKETS" ] || { dump_diag; fail "no Bucket objects exist after grant (teardown would be vacuous)"; }

echo "== cluster: revoke + delete (assert-existed first; no force-finalize) =="
assert_exists bucketaccess "$ACCESS" "$APP_NS"
assert_exists bucketclaim "$CLAIM" "$APP_NS"
assert_exists secret "$APP_SECRET" "$APP_NS"
for bucket in $BUCKETS; do assert_exists bucket "$bucket" ""; done

kubectl -n "$APP_NS" delete bucketaccess "$ACCESS" --wait=false
wait_gone bucketaccess "$ACCESS" "$APP_NS" 180 \
  || { dump_diag; fail "BucketAccess deletion timed out (finalizer not removed; revoke path broken)"; }
wait_gone secret "$APP_SECRET" "$APP_NS" 60 \
  || { dump_diag; fail "BucketInfo Secret still present after revoke"; }
echo "revoke OK: BucketAccess + BucketInfo Secret removed by the driver/sidecar"

kubectl -n "$APP_NS" delete bucketclaim "$CLAIM" --wait=false
wait_gone bucketclaim "$CLAIM" "$APP_NS" 180 \
  || { dump_diag; fail "BucketClaim deletion timed out (finalizer not removed; delete path broken)"; }
for bucket in $BUCKETS; do
  wait_gone bucket "$bucket" "" 180 \
    || { dump_diag; fail "Bucket/$bucket still present after claim deletion"; }
done
echo "delete OK: BucketClaim + Bucket objects removed by the driver/sidecar"
echo "cluster flow OK: grant, BucketInfo contract, revoke and delete all verified"
