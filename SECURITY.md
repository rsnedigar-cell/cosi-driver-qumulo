# Security

## Reporting

Report vulnerabilities privately through GitHub Security Advisories on this
repository. Do not open a public issue for an unreleased flaw, and do not
paste access tokens, passwords, or `BucketInfo` secrets into issues or
pull requests.

## What this driver stores

- Cluster credentials live in a Kubernetes Secret (`token` preferred). The driver process reads them; they are never written back, never placed in `bucket_id` / `account_id`, and never logged.
- Application S3 secrets are minted at Grant time. Qumulo shows the secret access key **once**. v1.0 issues one S3 access key per account without automatic rotation; a retried Grant replays the saved encrypted record and returns the same credential pair rather than rotating keys. Grant records are stored **on the Qumulo filesystem** under `$QUMULO_BASE_PATH/.qumulo-cosi-grants/` and wrapped with the required `grant.key` from the COSI Secret.
- Two **opt-in previews**, both off by default and not live-qualified, change how S3 secrets are kept. Both need `cosi.persistence.enabled=true`, a PVC that then holds credentials: encrypt it at rest, restrict access to it and back it up.
  - **Off-filesystem grant store** (`cosi.grantSecretStore.enabled`): new grant records, still encrypted with `grant.key`, go to that PVC instead of the Qumulo filesystem. Existing records are not moved. The driver keeps reading them from the Qumulo filesystem, so continue to protect that directory.
  - **Two-key rotation** (`cosi.grantRotation.enabled`): the driver mints a second key for an account and revokes the first one after a 24-hour overlap. Do not rely on it to limit the lifetime of a key:
    - Rotation runs only while the driver handles a Grant call. No background job starts it or revokes the old key, and COSI does not repeat a Grant that succeeded. A key can therefore outlive the rotation interval, and an old key its overlap, without limit.
    - The driver records a new key as delivered just before it returns the Grant response. It cannot tell whether the response, the Secret or the workload received the key, and the overlap starts anyway.
    - Existing grants are not migrated. If an account already has keys but no rotation record, a repeated Grant fails and leaves the keys as they are. To move a workload, create a new BucketAccess, switch the workload to it, then revoke the old one.
- The CSI handle signing key (`qumulo-csi-handle-key`) is mounted only on the CSI controller. CSI node pods mount only the derived Ed25519 public key (`qumulo-csi-handle-verify-pubkey`, key `pubkey`) and never the signing key. Shipped CSI tenancy defaults are `fsGroupPolicy: None`, directory mode `0777`, and NFS `sec=sys`; there is no per-namespace Kerberos/AD identity mapping in the shipped v1.0 binary.
- TLS to the REST API is verified by default. `insecureSkipTLSVerify` is an explicit escape hatch that logs a warning. `http.DefaultTransport` is never mutated.

## Privilege

The driver service account on Qumulo should use the least-privilege role and
path-scoped base-directory ACLs in `docs/qumulo-setup.md`. Tree deletion needs
both `PRIVILEGE_FS_DELETE_TREE_READ` and `_WRITE` so the driver can poll the
job it submitted. Qumulo's tree-delete WRITE privilege is not path scoped: it
bypasses filesystem permissions and can delete any file or directory on the
cluster. Treat the controller token as a destructive cluster-wide credential,
or disable COSI purge and CSI data deletion and remove both tree-delete
privileges from a tailored role. Safe bucket deletion also needs
`PRIVILEGE_S3_UPLOADS_READ` and `_WRITE` to list and abort multipart uploads.
The connection preflight requires `PRIVILEGE_S3_SETTINGS_READ`. Grant writes
a filesystem ACE on the bucket root.

## COSI IAM

`authenticationType: IAM` is rejected. This driver ships local users + access keys only.
