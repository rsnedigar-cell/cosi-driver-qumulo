#!/bin/sh
# kind deployment-contract harness.
#
# Default mode (--preflight, also the no-arg CI mode) verifies the rendered
# contract without a cluster: mounted-CA wiring, TLS verification defaults,
# CSI image tag, CSI-only Helm render, and the test/e2e unit contract tests.
#
# Cluster mode (--cluster) exercises the real lifecycle against a kind
# cluster and a reachable Qumulo endpoint:
#   KIND_E2E=1 QUMULO_ENDPOINT=https://HOST ./hack/kind-e2e.sh --cluster
# It deletes BucketAccess/BucketClaim and *waits* for finalizer removal.
# It never force-finalizes (no finalizer patching) as a pass criterion;
# on timeout it captures diagnostics (driver/sidecar logs with Secret
# values excluded) and exits nonzero.
set -eu

MODE="${1:---preflight}"
cd "$(dirname "$0")/.."
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

command -v helm >/dev/null || fail "helm not found"
command -v kubectl >/dev/null || fail "kubectl not found"
command -v go >/dev/null || fail "go not found"

echo "== preflight: renders =="
kubectl kustomize deploy/kustomize > "$TMP/cosi.yaml"
kubectl kustomize deploy/csi > "$TMP/csi.yaml"
helm template ci deploy/helm/cosi-driver-qumulo \
  --set qumulo.endpoint=qumulo.example.com \
  --set qumulo.caFile=/etc/qumulo/credentials/ca.crt \
  --set csi.enabled=true \
  --set-string 'csi.allowedNetworks[0]=10.0.0.0/8' \
  --set csi.storageClasses.smb.credentialsSecret=x \
  > "$TMP/helm.yaml"
helm template ci deploy/helm/cosi-driver-qumulo \
  --set cosi.enabled=false --set csi.enabled=true \
  --set qumulo.endpoint=qumulo.example.com \
  --set-string 'csi.allowedNetworks[0]=10.0.0.0/8' \
  --set csi.storageClasses.smb.credentialsSecret=x \
  > "$TMP/helm-csi-only.yaml"

echo "== preflight: mounted CA wiring =="
grep -q 'QUMULO_CA_FILE' "$TMP/cosi.yaml" || fail "kustomize COSI render missing QUMULO_CA_FILE"
grep -q '/etc/qumulo/credentials/ca.crt' "$TMP/cosi.yaml" || fail "kustomize COSI render CA path wrong"
grep -q 'QUMULO_CA_FILE' "$TMP/helm.yaml" || fail "helm render missing QUMULO_CA_FILE when caFile set"
grep -A1 'QUMULO_INSECURE_SKIP_TLS_VERIFY' "$TMP/cosi.yaml" | grep -q '"false"' \
  || fail "kustomize COSI render must default QUMULO_INSECURE_SKIP_TLS_VERIFY=false"
grep -A1 'QUMULO_INSECURE_SKIP_TLS_VERIFY' "$TMP/helm.yaml" | grep -q 'false' \
  || fail "helm render must default insecureSkipTLSVerify=false"

echo "== preflight: region/port alignment =="
grep -q 'QUMULO_S3_PORT' "$TMP/cosi.yaml" || fail "kustomize COSI render missing QUMULO_S3_PORT"
grep -q 's3Port: "9000"' deploy/examples/bucketclass.yaml || fail "bucketclass example s3Port drift"
grep -q 'region: "us-east-1"' deploy/examples/bucketclass.yaml || fail "bucketclass example region drift"

echo "== preflight: CSI image tag =="
grep -q 'cosi-driver-qumulo:0.2.0-csi' "$TMP/csi.yaml" || fail "CSI kustomize render must use the -csi image tag"

echo "== preflight: CSI-only Helm render =="
if grep -q 'name: objectstorage-provisioner-sidecar' "$TMP/helm-csi-only.yaml"; then
  fail "cosi.enabled=false render still contains the COSI sidecar"
fi
grep -q 'qumulo-csi-controller' "$TMP/helm-csi-only.yaml" || fail "CSI-only render missing CSI controller"

echo "== preflight: unit contract tests =="
go test ./test/e2e

if [ "$MODE" = "--preflight" ]; then
  echo "preflight OK (cluster flow skipped; pass --cluster with KIND_E2E=1 to run it)"
  exit 0
fi

[ "$MODE" = "--cluster" ] || fail "unknown mode: $MODE (use --preflight or --cluster)"
[ "${KIND_E2E:-}" = "1" ] || fail "cluster mode requires KIND_E2E=1"
[ -n "${QUMULO_ENDPOINT:-}" ] || fail "cluster mode requires QUMULO_ENDPOINT"
command -v kind >/dev/null || fail "kind not found"

NS="${KIND_E2E_NAMESPACE:-qumulo-cosi}"
echo "== cluster: build and load images =="
docker buildx build --load --platform linux/amd64 --target cosi \
  --build-arg VERSION="${KIND_E2E_VERSION:-0.2.0}" \
  -t "ghcr.io/rsnedigar-cell/cosi-driver-qumulo:${KIND_E2E_VERSION:-0.2.0}" .
kind load docker-image "ghcr.io/rsnedigar-cell/cosi-driver-qumulo:${KIND_E2E_VERSION:-0.2.0}" --name "${KIND_E2E_CLUSTER:-cosi}"

echo "== cluster: apply namespace bootstrap + COSI =="
kubectl apply -f deploy/namespace.yaml
kubectl -n "$NS" create secret generic qumulo-cosi-creds \
  --from-literal=token="${QUMULO_TOKEN:?QUMULO_TOKEN required}" \
  --from-file=ca.crt="${QUMULO_CA_FILE_HOST:?path to host ca.crt required}" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -k deploy/kustomize
kubectl -n "$NS" rollout status deploy/qumulo-cosi-driver --timeout=180s

echo "== cluster: claim, grant, revoke, delete (no force-finalize) =="
kubectl apply -f deploy/examples/bucketclass.yaml
kubectl apply -f deploy/examples/claim.yaml
kubectl -n "$NS" wait --for=condition=Ready bucketclaim/e2e-claim --timeout=180s
dump_diag() {
  echo "--- diagnostics (Secret values excluded) ---" >&2
  kubectl -n "$NS" get bucketclaim,bucketaccess,buckets -o yaml 2>/dev/null | grep -v 'accessSecretKey\|token:' >&2 || true
  kubectl -n "$NS" logs deploy/qumulo-cosi-driver --tail=200 >&2 || true
  kubectl -n "$NS" describe pods -l app.kubernetes.io/name=cosi-driver-qumulo >&2 || true
}
wait_gone() { # kind, name, namespace, timeout-seconds
  deadline=$(( $(date +%s) + $4 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    kubectl -n "$3" get "$1" "$2" >/dev/null 2>&1 || return 0
    sleep 2
  done
  return 1
}
kubectl delete bucketaccess e2e-access --timeout=180s || true
wait_gone bucketaccess e2e-access "$NS" 180 || { dump_diag; fail "BucketAccess deletion timed out (finalizer not removed)"; }
kubectl delete bucketclaim e2e-claim --timeout=180s || true
wait_gone bucketclaim e2e-claim "$NS" 180 || { dump_diag; fail "BucketClaim deletion timed out (finalizer not removed)"; }
# The BucketInfo Secret must be gone with the access (existence only; never printed).
if kubectl -n "$NS" get secret -l cosi.objectstorage.k8s.io/bucketAccessName=e2e-access >/dev/null 2>&1; then
  kubectl -n "$NS" get secret -l cosi.objectstorage.k8s.io/bucketAccessName=e2e-access --no-headers 2>/dev/null | grep -q . \
    && { dump_diag; fail "BucketInfo Secret still present after revoke"; } || true
fi
echo "cluster flow OK: revoke + delete completed, finalizers removed"
