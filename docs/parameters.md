# COSI class parameters

This page describes `s3.qumulo.com` COSI `BucketClass` and
`BucketAccessClass` parameters. The independent `file.qumulo.com` CSI
StorageClass parameters for NFS and SMB are documented in
[csi.md](csi.md#storageclass-parameters).

`endpoint` is a **hostname or IP**, optionally with an `https://` prefix.
Do not put `:8000` or `:9000` in `endpoint`. The driver always uses
`restPort` and `s3Port` for the actual sockets. A port in the URL is
ignored when those parameters are set (and they default to 8000 / 9000).

Accepted forms: `qumulo.apps.internal`, `https://qumulo.apps.internal`,
`192.0.2.10`.

## BucketClass

| Parameter | Default | Notes |
|---|---|---|
| `endpoint` | `QUMULO_ENDPOINT` | REST host. Also used as the S3 host reported to apps. **Required** unless the process default is set. |
| `restPort` | `8000` | REST API port. |
| `s3Port` | `9000` | Reported data-plane port. Qumulo's S3 listener is fixed at 9000. |
| `credentialsSecretName` | unset | Optional advanced override. The standard manifests deliberately do not expose a Kubernetes API token to the driver, so use the mounted `/etc/qumulo/credentials` Secret. A custom deployment must explicitly provide Kubernetes client credentials, and the class must repeat the driver-level Secret (`QUMULO_CREDENTIALS_SECRET_NAME`, Helm `qumulo.credentialsSecretName`) exactly — anything else is rejected so revoke/delete use identical credentials. |
| `credentialsSecretNamespace` | driver namespace | Applies only to the advanced class-Secret override. Extra namespaces require `--secret-namespaces`. |
| `basePath` | `/k8s-buckets` | Directory that holds bucket root dirs. |
| `bucketPrefix` | `""` | Optional prefix for derived bucket names (counts against the 63-character S3 limit). Deterministic per class; changing it on a class with live claims makes retried creates resolve to new names, so treat it as fixed once set. |
| `deleteRootDir` | `true` | `DELETE ?delete-root-dir=`. |
| `purgeOnDelete` | `false` | Resolves the bucket's **real** root from the cluster, unregisters, then `tree-delete`s that directory. Refuses buckets rooted at `/`. Requires authorization at creation. A later delete context cannot escalate retention. See [purge recovery](install.md#recovering-a-purge). |
| `quotaLimit` | unset | Bytes; directory quota on the bucket root. |
| `versioning` | unset | `Enabled` / `Suspended` / `Unversioned`. Requires Core ≥ 7.1. Leave unset for a first bring-up. |
| `objectLockEnabled` | `false` | Compliance mode only. Driver enables versioning first. Requires Core ≥ 7.2. |
| `region` | `us-east-1` | Reported to apps; Qumulo accepts any string. |
| `existingBucketName` | unset | Brownfield import: binds the claim to a pre-existing bucket instead of creating one. The handle is unmanaged — deletes unregister the bucket but always retain its data, and `purgeOnDelete` downgrades to retention. Class feature parameters (versioning, quota, lock) are not imposed on imported buckets. |
| `insecureSkipTLSVerify` | driver level | REST only. **Must match the driver-level `QUMULO_INSECURE_SKIP_TLS_VERIFY`** — a differing class value is rejected, because IDs-only revoke/delete cannot see class parameters. Set the driver level (Helm `qumulo.insecureSkipTLSVerify`) for a lab; never present a class-only `"true"` as an override. Logs a warning. Never touches `http.DefaultTransport`. |

All boolean parameters parse strictly: a malformed value (e.g.
`deleteRootDir: "flase"`) fails the request instead of silently taking the
default.

## BucketAccessClass

| Parameter | Default | Notes |
|---|---|---|
| `accessMode` | `rw` | `ro` / `rw` / `full` → S3 action sets (see `internal/policy/actions.go`). |
| `aclFallbackChmod` | `false` | Parses for compatibility (so replayed delete/revoke contexts never wedge), but grants with it enabled are rejected: the world-writable fallback stays disabled because a lost Grant response could prevent durable restoration of the original mode. |

`authenticationType` must be `Key`. `IAM` is rejected with `UNIMPLEMENTED`.

Each grant has a dedicated local user, an auth-ID policy statement, an
inheritable directory ACE and a credential encrypted for replay. See
[grant storage and rotation](install.md#protect-grant-replay-records).

## Driver credentials Secret

One rule set applies to every credential source — the mounted Secret
files (`/etc/qumulo/credentials`, the standard manifests), a
class/driver-referenced Secret read through the Kubernetes API, and the
environment fallback. The same key aliases are accepted everywhere:

| Key | Required | Notes |
|---|---|---|
| `token` | one auth method | Qumulo access token (preferred). Aliases: `accessToken`, `bearer`. |
| `accessToken` | one auth method | Alias for `token`. |
| `bearer` | one auth method | Alias for `token`. |
| `username` | with `password` | Fallback session login. Alias: `user`. |
| `user` | with `password` | Alias for `username`. |
| `password` | with `username` | Fallback session login. |
| `grant.key` | required | Stable random text, at least 32 bytes, in the COSI Secret. Keep it through REST credential rotation. The shipped v1.0 binary keeps grant records on the Qumulo filesystem (one S3 access key per account, no automatic rotation); retried Grants replay the saved encrypted record instead of rotating keys. |
| `ca.crt` | no | PEM bundle for REST TLS. Alias: `ca.pem`. A mounted `ca.crt` is auto-detected — no `QUMULO_CA_FILE` needed. |

If aliases for the same value are present with different values, the
source is rejected. A token-only Secret (no `ca.crt`) works with the stock
manifests when the REST certificate chains to a bundle the image trusts.

**Token + password overlap is rejected by default.** If a credential
source combines a token with username/password, both COSI and CSI fail
closed (COSI also fails its startup preflight). **Upgrade impact:** an
existing COSI Secret carrying both methods — tolerated (with a warning)
before — now fails every RPC until you rotate it to exactly one method.
During a credential transition you may set
`QUMULO_ALLOW_TOKEN_PASSWORD_OVERLAP=true` on the COSI driver (Helm:
`qumulo.allowTokenPasswordOverlap=true`); COSI then logs a warning and
uses the token. The CSI controller has no equivalent switch and always
rejects the combination. Rotate atomically with exactly one
authentication method per Secret, and keep the COSI and CSI Secrets
separate (`qumulo-cosi-creds` vs `qumulo-csi-creds`).

#### Driver-level switches (process env, not class parameters)

Core process settings:

| Env var | Helm value | Default | Effect |
|---|---|---|---|
| `QUMULO_POLICY_IF_MATCH_VERIFIED` | `qumulo.policyIfMatchVerified` | `false` | Enable conditional policy writes after [qualification](install.md#qualify-policy-writes). One qualified or exclusive writer mode is required. Also required for remote CSI journal conditional writes. |
| `QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES` | `qumulo.allowUnconditionalPolicyWrites` | `false` | Allow bucket-policy writes when Core returns no usable ETag. Single coordinated writer only — Helm refuses to render it with `replicaCount != 1`. |
| `QUMULO_ALLOW_TOKEN_PASSWORD_OVERLAP` | `qumulo.allowTokenPasswordOverlap` | `false` | Transition only: tolerate a token+password credential source and use the token. |
| `QUMULO_CREDENTIALS_SECRET_NAME` / `QUMULO_CREDENTIALS_SECRET_NAMESPACE` | `qumulo.credentialsSecretName` / `qumulo.credentialsSecretNamespace` | unset | Driver-level credentials Secret used by every RPC including revoke/delete. Requires a custom deployment with a ServiceAccount token mounted into the driver container. |
| `QUMULO_SECRET_NAMESPACES` | `qumulo.secretNamespaces` | empty | Comma-separated additional COSI Secret-read namespaces. Review RBAC before broadening access. |
| `QUMULO_COSI_ENABLE_GRPC_REFLECTION` | `cosi.grpcReflection` | `false` | Expose COSI gRPC reflection for debugging only. |
| `QUMULO_COSI_REQUIRE_GRANT_KEY` | `cosi.requireGrantKey` | `false` | Require dedicated `grant.key` rather than deriving wrapping material from REST credentials. Keep the key stable. |
| `QUMULO_LEGACY_BUCKET_BINDINGS` | `cosi.legacyBucketBindings` | empty | Migration-only legacy binding JSON. |

Enterprise settings below are **opt-in preview**, not production-readiness
claims. Local grant/audit state requires the COSI PVC; see
[persistence and HA](known-issues.md#enterprise-preview-persistence-and-ha).

| Env var | Helm value | Default | Effect |
|---|---|---|---|
| `QUMULO_COSI_ENABLE_GRANT_ROTATION` | `cosi.grantRotation.enabled` | `false` | Enable two-key grant rotation preview. Helm also sets `QUMULO_COSI_GRANT_ROTATION_STATE_DIR=/var/lib/qumulo-cosi/grant-rotation` on the required PVC. |
| `QUMULO_COSI_GRANT_SECRET_FILE_DIR` | `cosi.grantSecretStore.enabled` | unset | Enable file-backed grants at `/var/lib/qumulo-cosi/grants` on the required PVC. |
| `QUMULO_COSI_ENABLE_GUARDRAILS`, `QUMULO_COSI_GUARDRAIL_PROFILE` | `cosi.guardrails.enabled`, `.profile` | `false`, `standard` | Enable built-in guardrail preview. |
| `QUMULO_COSI_ENABLE_AUDIT` | `cosi.audit.enabled` | `false` | Enable signed audit preview. Helm sets `QUMULO_COSI_AUDIT_FILE=/var/lib/qumulo-cosi/audit` and `QUMULO_COSI_AUDIT_SIGNING_KEY_FILE=/etc/qumulo/audit-signing-key/key`; configure the existing Secret with `cosi.audit.signingKeySecret`. |
| `QUMULO_COSI_ENABLE_TRACING`, `QUMULO_COSI_TRACE_EXPORTER` | `cosi.tracing.enabled`, `.exporter` | `false`, `none` | Enable COSI tracing. CSI uses the matching `QUMULO_CSI_ENABLE_TRACING` / `QUMULO_CSI_TRACE_EXPORTER` values from `csi.tracing`. |
| `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | `telemetry.otlpEndpoint`, `.otlpTracesEndpoint` | empty | OTLP HTTP endpoint; one is required with exporter `otlp`. |
| `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_EXPORTER_OTLP_TIMEOUT`, `OTEL_SERVICE_NAME` | `telemetry.otlpHeaders`, `.otlpTimeout`, `.serviceName` | empty | Optional OTLP headers, timeout in milliseconds, and service name. Protect header credentials. |
| `QUMULO_REST_ENABLE_CACHE`, `QUMULO_REST_CACHE_TTL` | `qumulo.rest.cache.enabled`, `.ttl` | `false`, `5s` | Opt-in REST read cache; strict-consistency policy/session/version/raw-file reads are excluded. |
| `QUMULO_REST_ENABLE_BREAKER`, `QUMULO_REST_ENABLE_ADMISSION` | `qumulo.rest.breaker.enabled`, `.admission.enabled` | `false` | Opt-in REST circuit breaker and admission control. |
| `QUMULO_LEADER_ELECTION_IDENTITY` | `leaderElection.identity` | empty (`POD_NAME`) | Optional holder override; do not use it to create an independent COSI election. |
| `QUMULO_LEADER_ELECTION_LEASE_DURATION`, `_RENEW_DEADLINE`, `_RETRY_PERIOD` | `leaderElection.leaseDuration`, `.renewDeadline`, `.retryPeriod` | empty (15s/10s/2s) | Optional Go-duration overrides; preserve lease > renew > 1.2×retry. |

CSI enterprise variables are documented with their persistence constraints in
[csi.md](csi.md#opt-in-enterprise-preview-state-and-capacity):
`QUMULO_CSI_ENABLE_JOURNAL`, `QUMULO_CSI_JOURNAL_REMOTE_DIR`,
`QUMULO_CSI_ENABLE_DATASET`, `QUMULO_CSI_ENABLE_MULTI_ARRAY`,
`QUMULO_CSI_TRUSTED_ARRAYS_FILE`, `QUMULO_CSI_FLOATING_IPS`, and
`QUMULO_CSI_ENABLE_SHOWBACK`. The multi-array, trusted-array and floating-IP
variables must be the same on the controller and the nodes; the chart does that.
`QUMULO_CSI_HANDLE_VERIFICATION_KEY_FILES` is the
controller-only ordered list rendered by `csi.handleVerificationKeySecrets`;
`QUMULO_CSI_HANDLE_NEXT_KEY_FILE` / `_ID` come from
`csi.nextHandleKeySecret` / `nextHandleKeyId`. Raw signing-key environment
values are deliberately not exposed as chart values; use Secret files.

## Credential Secret keys (what apps see)

The sidecar serializes driver credentials into `BucketInfo.spec.secretS3`:

| Key | Value |
|---|---|
| `accessKeyID` | Qumulo S3 access key |
| `accessSecretKey` | returned identically on a verified replay |
| `endpoint` | `https://<host>:9000` |
| `region` | class `region` |

The driver's credentials map key is `"s3"`, but that is not a Secret key:
the COSI sidecar stores the serialized document in the consumer Secret
under the key `BucketInfo`, mounted as the file `/cosi/BucketInfo` when
the whole Secret is mounted at `/cosi`.

## CSI StorageClass summary

CSI requires `protocol: nfs` or `protocol: smb`, a restricted
`allowedNetworks` list (unless `allowAllHosts: "true"` is deliberately set),
and uses `/k8s-volumes` as its default base path. NFS defaults to version 4.1
with root squash to UID/GID 65534. SMB defaults to 3.1.1 transport, required
encryption, access-based enumeration, and requires an explicit trustee unless
`allowAllSMBUsers: "true"` is set. SMB node credentials are referenced with
the standard CSI node-publish Secret parameters.

See the [complete common, NFS, and SMB parameter tables](csi.md#storageclass-parameters).

## Application S3 client notes (Qumulo 7.9)

- Signature **v4** only; path-style addressing only.
- Recent AWS SDKs (boto3 1.36+, recent AWS CLI v2) must set request checksums
  to **when_required**. Default trailer checksums return
  `QumuloUnsupportedTrailerChecksumFormat`.
- Do not assume ETag is MD5.
- The default S3 listener uses a self-signed cert; mount a CA or disable
  verification in the **app**, not in the driver data-plane URL.
