# Install

This guide is the supported way to run **cosi-driver-qumulo** on Kubernetes.
The production path below is **Amazon EKS** talking to a Qumulo cluster that
exposes the REST API (TCP **8000**) and the S3 API (TCP **9000**). The same
steps work on any Kubernetes 1.25+ cluster that can reach those ports.

COSI is a Kubernetes **alpha** API (`objectstorage.k8s.io/v1alpha1`). This
walkthrough covers the `s3.qumulo.com` COSI service. The same project also
ships the separate `file.qumulo.com` CSI service for dynamic NFS and SMB;
follow [csi.md](csi.md) for that stack.

## What you need

| Piece | Why |
|---|---|
| A Kubernetes cluster (EKS is the path documented here) | Runs the COSI controller and this driver |
| A Qumulo cluster on Core **7.2+** (exercised on **7.9.2.x**) | Creates buckets, users, keys, and policies |
| Network path from **driver pods → Qumulo :8000** | Control plane (REST) |
| Network path from **application pods → Qumulo :9000** | Data plane (S3) |
| `kubectl` pointed at the cluster | Install and operate |
| Docker (or another OCI builder) | Build the driver image if you cannot pull GHCR |
| A Qumulo access token for the driver | Authenticate REST calls |

Workstation tools for the AWS path: [AWS CLI v2](https://docs.aws.amazon.com/cli/), Docker, and `kubectl`. Helm 3 is optional.

CI publishes the 1.0.0 multi-architecture image (**`linux/amd64` and
`linux/arm64`**). The
arm64 build is cross-compiled and has not yet been exercised on ARM
hardware; treat Graviton as untested rather than unsupported.

## How the pieces fit

```
EKS (or any Kubernetes)                         Qumulo
┌─────────────────────────────┐                 ┌──────────────────────────┐
│ COSI controller             │                 │ REST API  :8000  HTTPS   │
│                             │   TCP 8000      │  buckets, users, keys,   │
│ qumulo-cosi-driver + sidecar┼────────────────►│  policies, directory ACE │
│                             │                 │                          │
│ application pod (boto3/CLI) ┼────────────────►│ S3 API    :9000  HTTPS   │
└─────────────────────────────┘   TCP 9000      └──────────────────────────┘
        BucketClaim / BucketAccess
                │
                ▼
        Secret (BucketInfo)  →  path-style SigV4 client
```

The driver never proxies object data. Apps talk to Qumulo S3 directly.

## 1. Network (do this first on AWS)

Put EKS and Qumulo in the **same VPC**, or peer / connect the VPCs (Transit
Gateway, Direct Connect, or a VPN to an on-prem cluster). DNS names you put
in `BucketClass` must resolve **inside the cluster**, not only on your laptop.

Open security groups (or Network ACLs) so that:

| Source | Destination | Port | Purpose |
|---|---|---|---|
| EKS node security group (or pod security group) | Qumulo node / NLB security group | TCP **8000** | Driver REST |
| EKS node security group (or pod security group) | Qumulo node / NLB security group | TCP **9000** | Application S3 |

Qumulo Core listens for S3 on **9000**. That port is not configurable.

Point `kubectl` at EKS:

```bash
aws eks update-kubeconfig --name CLUSTER --region REGION
kubectl get nodes
```

## 2. Get the source

```bash
git clone https://github.com/rsnedigar-cell/cosi-driver-qumulo.git
cd cosi-driver-qumulo
```

## 3. Prepare Qumulo

On the cluster, as an administrator:

```bash
qq s3_modify_settings --enable
qq fs_create_dir --path / --name k8s-buckets
# Also required when installing the CSI NFS/SMB stack:
qq fs_create_dir --path / --name k8s-volumes
```

Create a least-privilege role and service user, then mint a long-lived access
token. Full privilege list: [qumulo-setup.md](qumulo-setup.md). Helper:

```bash
# from a host that can run qq against the cluster
./hack/create-driver-role.sh cosi cosi-driver cosi-driver-role   # COSI S3 profile
# CSI/file profile (includes cluster-wide tree deletion — see script header):
# ALLOW_DESTRUCTIVE=1 ./hack/create-driver-role.sh csi csi-driver csi-driver-role
qq auth_create_access_token local:cosi-driver
```

Keep the token. You will put it in a Kubernetes Secret in step 6.

A self-signed management certificate is the factory default. Mount `ca.crt`
in the credentials Secret (step 6): a mounted `ca.crt` is **auto-detected**
by both the Helm and Kustomize packages, so no `QUMULO_CA_FILE` is needed —
and the stock Kustomize Deployment deliberately does not hard-code one, so
a token-only Secret (no `ca.crt`) also starts when the certificate is
publicly trusted. Set `QUMULO_CA_FILE` (Helm `qumulo.caFile`) only when the
CA bundle lives outside the credentials Secret; if both are present they
must be identical. Verification then applies on every RPC — including
BucketAccess revoke and bucket delete after a restart, which carry no
BucketClass parameters. Keep `QUMULO_INSECURE_SKIP_TLS_VERIFY` /
`qumulo.insecureSkipTLSVerify` `false`. A BucketClass
`insecureSkipTLSVerify: "true"` that differs from the driver-level setting
is **rejected** (it cannot cover revoke/delete); for a disposable lab set
the driver-level value instead and keep the class value matching or unset.

## 4. Get the image

The published images are the default:

```bash
docker pull ghcr.io/rsnedigar-cell/cosi-driver-qumulo:1.0.0        # COSI (distroless)
docker pull ghcr.io/rsnedigar-cell/cosi-driver-qumulo:1.0.0-csi    # CSI (Alpine + mount helpers)
```

For air-gapped clusters, private registries, or source-verified builds,
build and push to Amazon ECR (or any registry) instead:

```bash
export AWS_REGION=us-east-1
export ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
export REPO="${ACCOUNT}.dkr.ecr.${AWS_REGION}.amazonaws.com/cosi-driver-qumulo"

aws ecr describe-repositories --repository-names cosi-driver-qumulo --region "$AWS_REGION" \
  >/dev/null 2>&1 || aws ecr create-repository --repository-name cosi-driver-qumulo --region "$AWS_REGION"

aws ecr get-login-password --region "$AWS_REGION" \
  | docker login --username AWS --password-stdin "${ACCOUNT}.dkr.ecr.${AWS_REGION}.amazonaws.com"

docker buildx build --load --platform linux/amd64 --target cosi --build-arg VERSION=1.0.0 -t "${REPO}:1.0.0" .
docker push "${REPO}:1.0.0"
docker buildx build --load --platform linux/amd64 --target csi --build-arg VERSION=1.0.0 -t "${REPO}:1.0.0-csi" .
docker push "${REPO}:1.0.0-csi"
```

Same-account EKS node roles can pull this image with the usual
`AmazonEC2ContainerRegistryReadOnly` policy. Cross-account ECR needs an
explicit repository policy or an `imagePullSecret`. When you build your own
image, point the manifests at your registry (`kustomize edit set image` or
the Helm `image.repository` value) and remember the CSI components use the
`-csi` build target/tag.

## 5. Install the COSI controller

```bash
kubectl apply -k github.com/kubernetes-sigs/container-object-storage-interface?ref=v0.2.2
kubectl -n container-object-storage-system rollout status deploy/container-object-storage-controller --timeout=180s
```

This installs the `objectstorage.k8s.io` CRDs and the v0.2.2 controller.
Confirm:

```bash
kubectl get crd | grep objectstorage.k8s.io
```

You should see `buckets`, `bucketclaims`, `bucketclasses`, `bucketaccesses`,
and `bucketaccessclasses`.

## 6. Store the Qumulo token

Create the namespace and Secret **before** deploying the driver. The
Deployment mounts `qumulo-cosi-creds`; without it the pod will not start.

Create the namespace, then choose exactly one Secret command. For the factory
self-signed certificate or another private CA, use the production form with
`ca.crt`:

```bash
kubectl create namespace qumulo-cosi

kubectl create secret generic qumulo-cosi-creds \
  --namespace qumulo-cosi \
  --from-literal=token='PASTE_THE_QUMULO_ACCESS_TOKEN' \
  --from-file=ca.crt=./qumulo-ca.crt
```

If the Qumulo REST certificate is already trusted by the image, omit the CA
(the stock manifests set no `QUMULO_CA_FILE`, and a mounted `ca.crt` is
auto-detected when present):

```bash
kubectl create secret generic qumulo-cosi-creds \
  --namespace qumulo-cosi \
  --from-literal=token='PASTE_THE_QUMULO_ACCESS_TOKEN'
```

Username and password are accepted as a fallback (`username` + `password`
keys). Prefer a token. **Upgrading:** a Secret combining a token with
username/password is now rejected by default (both drivers) instead of
warn-and-prefer-token — rotate it to one method, or set Helm
`qumulo.allowTokenPasswordOverlap=true` during the transition. See
[parameters.md](parameters.md#driver-credentials-secret) and the
[CHANGELOG](../CHANGELOG.md) upgrade notes.

### Protect grant replay records

v1.0 requires a stable random `grant.key` in the COSI credentials Secret
before the first grant. Generate at least 32 random bytes with a secret
manager, store them as base64 text and add
`--from-file=grant.key=/secure/path/grant.key` to the Secret creation
command. Back it up and keep it unchanged across pods and REST credential
rotations. The driver stores each one-time S3 credential in an authenticated,
encrypted file **on the Qumulo filesystem** under
`$QUMULO_BASE_PATH/.qumulo-cosi-grants/`, wrapped with key material derived
from `grant.key`. Only the driver and trusted administrators should have
access to the parent and its contents. Grant the driver directory creation,
file read/write and unlink rights there. Keep all lifecycle directories
outside user exports, shares and buckets, including imported buckets.

v1.0 issues one S3 access key per local account without automatic rotation.
A retried Grant replays the saved encrypted record and returns the same
credential pair instead of minting a new key. Existing workload keys remain
active. Revocation using the immutable account ID can still clean up without
the encryption key. Rotate workload credentials by creating a separate
BucketAccess, switching consumers and revoking the old access. The
off-filesystem grant store and two-key rotation are **opt-in preview**, not the
default path and not live-qualified. They require
`cosi.persistence.enabled=true` (a writable PVC) and the single-replica COSI
Deployment; the chart refuses `emptyDir` state. Back up that PVC and verify
credential replay/recovery on the exact image before enabling either preview.
See [Feature availability in v1.0](status.md#feature-availability-in-v1.0) and
[enterprise persistence and HA](known-issues.md#enterprise-preview-persistence-and-ha).

### Qualify policy writes

Core 7.11.0's OpenAPI does not guarantee policy `If-Match` enforcement.
**Managed creates and Grant are blocked by default.** Policy changes during
revoke also require a configured writer. Before upgrading, test a disposable
private bucket on the target Core build. Save the GET body and validator.
PUT a harmless change with that exact validator, verify the complete document
and a changed strong ETag, then try another change using the stale validator.
Require a conflict and an unchanged document. Also check missing and
unsupported headers and preservation of the policy Id, conditions and other
statements. Never probe with a stale PUT on a production bucket.

Core 7.11.0 (build 393623.1.162) returns no ETag on bucket policies and
accepts a policy PUT carrying a stale `If-Match` with HTTP 200, so this
test cannot succeed on Core 7.11.0. Leave
`QUMULO_POLICY_IF_MATCH_VERIFIED` off and set
`QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES=true` (Helm
`qumulo.allowUnconditionalPolicyWrites=true`) with this driver as the
single coordinated policy writer. Core 7.11.0 also returns principals
written as `auth_id:<id>` as `local:<name>`; the driver treats the two
spellings as the same principal only when `<id>` is a live local user or
group named `<name>`, and it uses `explain-access` to tell a live user's
statement from one left by a removed identity with the same name.

After a successful test, set `QUMULO_POLICY_IF_MATCH_VERIFIED=true` in
Kustomize or `qumulo.policyIfMatchVerified=true` in Helm. This setting
records operator verification. Requalify after a Core upgrade. If validators
are unavailable, the separate `QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES`
or Helm `qumulo.allowUnconditionalPolicyWrites` option requires one
coordinated writer, including during rollouts. Stop competing controllers
and external editors first. Keep both settings off if neither guarantee is
available. A rejected conditional PUT is never retried without its validator.
Investigate any read-back mismatch against a known-good policy before
resuming operations.

The live `hack/kind-e2e.sh --cluster` flow also requires one of these
environment variables set to `true` after meeting its prerequisites.
The offline `--preflight` mode needs neither.

## 7. Install the driver

### Kustomize (default)

Point the manifest at your ECR image, replace `qumulo.example.internal` in
`deploy/kustomize/deployment.yaml` with the REST hostname reachable by the
pod, configure the qualified policy writer described above, then apply:

```bash
# requires the kustomize CLI (or edit deploy/kustomize/deployment.yaml by hand)
cd deploy/kustomize
kustomize edit set image \
  ghcr.io/rsnedigar-cell/cosi-driver-qumulo="${REPO}:1.0.0"
cd ../..

kubectl apply -f deploy/namespace.yaml   # shared bootstrap; neither overlay owns it
kubectl apply -k deploy/kustomize
kubectl -n qumulo-cosi rollout status deploy/qumulo-cosi-driver --timeout=180s
```

You should see **2/2** containers ready (sidecar + driver).

### Helm

This example assumes the stale-write test passed.

```bash
helm install qumulo-cosi deploy/helm/cosi-driver-qumulo \
  --namespace qumulo-cosi \
  --create-namespace \
  --set image.repository="${ACCOUNT}.dkr.ecr.${AWS_REGION}.amazonaws.com/cosi-driver-qumulo" \
  --set image.tag=1.0.0 \
  --set qumulo.endpoint="qumulo.apps.internal" \
  --set qumulo.policyIfMatchVerified=true
```

Helm does not create the credentials Secret. Complete step 6 first.

Enterprise grant rotation/off-filesystem grants, guardrails/audit, REST
resilience, tracing, and CSI journal/dataset/multi-array/floating-IP/showback
settings are opt-in preview and default off. They are not covered by the live core
qualification above. Before enabling them, read the
[chart enterprise matrix](../deploy/helm/cosi-driver-qumulo/README.md#opt-in-enterprise-preview-and-durable-state)
and [persistence/HA requirements](known-issues.md#enterprise-preview-persistence-and-ha).
In particular, COSI grant/audit state requires a PVC, local CSI journal/dataset
state requires one `Recreate` PVC-backed replica, and multi-replica CSI is
restricted to qualified remote-journal-only operation.

### Add NFS and SMB CSI

The release image also contains `/qumulo-csi-driver` and the NFS/CIFS mount
helpers. The Helm chart keeps CSI disabled until the endpoint, client
networks, handle-signing key, node verification public key, SMB trustee, and
SMB node credentials are configured. Enable it with `csi.enabled=true`, or
install the standalone [`deploy/csi`](../deploy/csi) manifests. Complete
instructions and parameter tables: [csi.md](csi.md).

Both install paths require the handle-signing Secret on the CSI controller and
the derived verification public-key Secret on the CSI node DaemonSet:

```bash
kubectl create namespace qumulo-cosi
openssl rand -base64 48 > ./handle.key
kubectl create secret generic qumulo-csi-handle-key \
  -n qumulo-cosi --from-file=key=./handle.key

# Derive the base64 32-byte Ed25519 public key (SHA-256 of the handle key is
# the Ed25519 seed) with the shipped CLI:
./bin/qumulo-csi-driver --print-handle-verify-pubkey \
  --handle-key-file=./handle.key > ./pubkey
# or: make handle-verify-pubkey HANDLE_KEY_FILE=./handle.key > ./pubkey

kubectl create secret generic qumulo-csi-handle-verify-pubkey \
  -n qumulo-cosi --from-file=pubkey=./pubkey
```

Node pods never mount `qumulo-csi-handle-key`. The Helm default
`csi.handleVerifyPubKeySecret=qumulo-csi-handle-verify-pubkey` and the
Kustomize base mount that public-key Secret non-optionally. Setting the Helm
value to empty disables node verification, and every node publish then fails
closed unless the explicit legacy opt-out
`QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES=true` is set (never recommended;
the stock manifests keep it unset). The shipped tenancy posture is
`fsGroupPolicy: None`, default `directoryMode: "0777"`, NFS `sec=sys`, and
no per-namespace Kerberos/AD identity mapping; see [csi.md](csi.md) and
[status.md](status.md#feature-availability-in-v1.0).

## 8. Create the classes

Copy [deploy/examples/bucketclass.yaml](../deploy/examples/bucketclass.yaml).
Set `parameters.endpoint` to the same hostname or IP configured on the driver
process, or omit it to inherit the process endpoint. Do not put the port in
`endpoint`; use `restPort` / `s3Port`. A mismatch is rejected rather than
sending controller credentials to another cluster.

```bash
# example: edit endpoint, then
kubectl apply -f deploy/examples/bucketclass.yaml
```

Minimum fields that must be correct:

| Field | Value |
|---|---|
| `driverName` | `s3.qumulo.com` |
| `parameters.endpoint` | Qumulo REST host, e.g. `qumulo.apps.internal` |
| `parameters.restPort` | `8000` unless you front REST on another port |
| `parameters.credentialsSecretName` | Omit with the standard manifests; the driver reads the mounted `qumulo-cosi-creds` Secret |
| `parameters.credentialsSecretNamespace` | Omit with the standard manifests |
| `parameters.s3Port` | `9000` (fixed Qumulo S3 listener) |
| `parameters.region` | `us-east-1` (must match the driver process default) |
| `parameters.insecureSkipTLSVerify` | Omit, or match the driver level exactly (`"false"` with stock manifests). A differing class value is rejected; lab bypasses belong on the driver (`qumulo.insecureSkipTLSVerify=true`), never class-only |
| `authenticationType` (access class) | `Key` |

Leave `versioning` unset until you need it. All parameters:
[parameters.md](parameters.md).

## 9. Claim a bucket and grant access

```bash
kubectl create namespace app
kubectl apply -f deploy/examples/claim.yaml
```

Wait until both objects are ready:

```bash
kubectl get bucketclaim,bucketaccess,secret -n app
kubectl get bucket
```

A `Bucket` should appear cluster-wide. `BucketAccess` should become granted
and Secret `photos-s3-creds` should exist in `app`.

If either object sits pending, the driver logs are the next stop:

```bash
kubectl logs -n qumulo-cosi deploy/qumulo-cosi-driver -c qumulo-cosi-driver --tail=200
```

## 10. Run a workload

Applications must use **AWS Signature Version 4**, **path-style** addressing,
and must **not** send default AWS request-trailer checksums.

The tested smoke job is [deploy/examples/job-boto3.yaml](../deploy/examples/job-boto3.yaml):

```bash
kubectl apply -f deploy/examples/job-boto3.yaml
kubectl -n app wait --for=condition=complete job/photos-put-get --timeout=180s
kubectl -n app logs job/photos-put-get
```

A successful run prints `PUT/GET ok True`.

For your own code, mount Secret `photos-s3-creds` and read
`/cosi/BucketInfo`. The sidecar writes a COSI `BucketInfo` document. The S3
block is `spec.secretS3`:

| Key | Meaning |
|---|---|
| `accessKeyID` | Qumulo S3 access key |
| `accessSecretKey` | Shown once at grant time |
| `endpoint` | `https://<host>:9000` |
| `region` | Class `region` (Qumulo accepts any string) |

boto3 sketch (same settings as the smoke job):

```python
import boto3
from botocore.config import Config

client = boto3.client(
    "s3",
    endpoint_url=secret["endpoint"],
    aws_access_key_id=secret["accessKeyID"],
    aws_secret_access_key=secret["accessSecretKey"],
    region_name=secret.get("region") or "us-east-1",
    config=Config(
        s3={"addressing_style": "path"},
        signature_version="s3v4",
        request_checksum_calculation="when_required",
        response_checksum_validation="when_required",
    ),
)
```

AWS CLI equivalent:

```bash
export AWS_REQUEST_CHECKSUM_CALCULATION=WHEN_REQUIRED
export AWS_RESPONSE_CHECKSUM_VALIDATION=WHEN_REQUIRED
aws --endpoint-url "$ENDPOINT" s3 --no-verify-ssl ls "s3://$BUCKET"
# drop --no-verify-ssl once the cluster cert is trusted
```

Configure path-style addressing for the profile
(`aws configure set s3.addressing_style path`).

## Verify

| Check | Expect |
|---|---|
| `kubectl get pods -n container-object-storage-system` | Controller Running |
| `kubectl get pods -n qumulo-cosi` | `qumulo-cosi-driver` **2/2** |
| `kubectl get bucketclass qumulo-gold` | Exists, `driverName: s3.qumulo.com` |
| `kubectl get bucketclaim -n app` | Bound / Ready |
| `kubectl get bucketaccess -n app` | Granted |
| `kubectl get secret photos-s3-creds -n app` | Present |
| Smoke job | `PUT/GET ok True` |

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `ImagePullBackOff` | GHCR/ECR image is private, the tag is wrong, or a locally built image does not match the node architecture |
| `CreateContainerConfigError` / missing volume | Secret `qumulo-cosi-creds` was not created in `qumulo-cosi` |
| `BucketClaim` never Ready; driver logs show dial/timeout | Security group or routing: pods cannot reach Qumulo **:8000** |
| `x509: certificate signed by unknown authority` | Add `ca.crt` to `qumulo-cosi-creds` — a mounted `ca.crt` is auto-detected, no `QUMULO_CA_FILE` needed (set it, Helm `qumulo.caFile`, only for a CA mounted outside the Secret). A class-only `insecureSkipTLSVerify: "true"` is rejected unless the driver level matches, and never covers revoke/delete |
| `UNAUTHENTICATED` / 401 | Token is wrong, expired, or the user lacks privileges |
| `BucketAccess` never granted | Same as above; also check that S3 is enabled and `/k8s-buckets` exists |
| App: `QumuloUnsupportedTrailerChecksumFormat` | SDK checksum trailers; set `when_required` / `WHEN_REQUIRED` |
| App: `AuthorizationHeaderMalformed` | Client used SigV2; force SigV4 |
| App: 403 on PUT after a successful Grant | Expected without a directory ACE; this driver fails the Grant unless it can install the ACE. Check driver logs for ACL errors |
| App: connection timeout to `:9000` | Security group: application pods need **9000**, not only the driver |
| Endpoint in the Secret is a name that does not resolve in the pod | `parameters.endpoint` must be cluster-reachable DNS or an IP |

### Recovering an interrupted COSI bucket create

The driver exclusively creates the final root directory and registers it
with `create_fs_path=false`. Empty directories in
`<basePath>/.qumulo-cosi-create-intents/` record separate evidence of the
mkdir and a successful registration. The registration record binds the
exact request, original root file ID and Core creation time. After a restart
only that receipt or a matching policy Id allows completion. Normal success
cleans both receipts. A failed policy write can roll back the registration
created by that call and unlink its still-empty root by file ID. A nonempty
root keeps its own receipt for a retry.

A conflict, a lost POST response, or a crash before a receipt is durable
can leave an unmarked resource. Old spec-only intents never authorize
adoption. Check Core audit history, directory IDs, creation times and
ownership before intervening. Preserve competing registrations and data.
For a confirmed abandoned create, unregister only that bucket, preserve any
nonempty directory and retry with a clean path. Never fabricate receipts.
Use the same checks for an unverified same-name local user. Previously
issued account IDs containing an auth ID remain usable for revoke.
Legacy revoke without an auth ID uses the authenticated grant record
when one exists: it must match the current identity and key prefix, and a
mismatch fails closed. A 0.1.0-era account has no grant record and no
creation receipt; its revoke converges with the name-scoped cleanup 0.1.0
performed. An account that has a creation receipt but no readable grant
record fails closed and needs operator review.

### Recovering a purge

Purge requires a matching ownership marker and a deletion decision that
permits purge. The driver records authorization under
`<basePath>/.qumulo-cosi-purges/` before unregistering. A restart can
resume the original tree by file ID even without a delete context. An
absent bucket without this record retains its root, including interrupted
purges from older releases. Audit these manually before any cleanup.
A missing or malformed ownership marker also defaults to retention.

## Uninstall

Deleting a `BucketClaim` with `deletionPolicy: Delete` asks the driver to
remove the Qumulo bucket (see deletion flags in [parameters.md](parameters.md)).
`Retain` leaves the bucket in place.

**CSI safety precondition:** if NFS/SMB CSI was ever enabled, first delete or
retain every PV according to your data policy and back up
`qumulo-csi-handle-key`. Do not delete the namespace, handle key, controller
credential, or SMB credential while any CSI PV exists. Losing the handle key
makes every existing signed volume handle unverifiable. The namespace deletion
below is only for a COSI-only installation; otherwise omit it and follow the
CSI lifecycle guidance in [csi.md](csi.md).

```bash
kubectl delete -f deploy/examples/claim.yaml --ignore-not-found
kubectl delete -f deploy/examples/bucketclass.yaml --ignore-not-found
kubectl delete -k deploy/kustomize --ignore-not-found
# helm uninstall qumulo-cosi -n qumulo-cosi
# COSI-only installation only (never while CSI PVs exist):
kubectl delete secret qumulo-cosi-creds -n qumulo-cosi --ignore-not-found
kubectl delete secret qumulo-csi-creds -n qumulo-cosi --ignore-not-found
kubectl delete namespace qumulo-cosi --ignore-not-found
# optional: remove COSI itself
# kubectl delete -k github.com/kubernetes-sigs/container-object-storage-interface?ref=v0.2.2
```

## Laptop lab (kind)

The same manifests work on kind. Build the image, load it into kind instead
of pushing to ECR, and set `parameters.endpoint` to an address the **kind
node** can reach (not `localhost` on the host):

```bash
docker buildx build --load --platform linux/amd64 --target cosi --build-arg VERSION=1.0.0 -t ghcr.io/rsnedigar-cell/cosi-driver-qumulo:1.0.0 .
docker buildx build --load --platform linux/amd64 --target csi --build-arg VERSION=1.0.0 -t ghcr.io/rsnedigar-cell/cosi-driver-qumulo:1.0.0-csi .
kind load docker-image ghcr.io/rsnedigar-cell/cosi-driver-qumulo:1.0.0 --name cosi
kind load docker-image ghcr.io/rsnedigar-cell/cosi-driver-qumulo:1.0.0-csi --name cosi
# then steps 5–10
```
