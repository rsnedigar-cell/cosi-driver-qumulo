# Qumulo NFS and SMB CSI deployment

This directory installs the `file.qumulo.com` CSI controller, a privileged
Linux node plug-in, digest-pinned Kubernetes CSI sidecars, and separate NFS
and SMB StorageClasses. The node image contains `mount.nfs` and `mount.cifs`.

First complete the Qumulo setup in
[`docs/qumulo-setup.md`](../../docs/qumulo-setup.md). In particular, create
`/k8s-volumes` as an administrator and grant the controller service user
effective and inheritable access below that path. The least-privilege role
cannot create the top-level root from `/` by itself.

Volume snapshots are optional and off by default. Install the Kubernetes
snapshot CRDs and snapshot-controller first, grant the controller identity
`PRIVILEGE_SNAPSHOT_READ` and `PRIVILEGE_SNAPSHOT_WRITE` (see
`docs/qumulo-setup.md`), then apply `deploy/csi/snapshots` or set Helm
`csi.snapshots.enabled=true`. Layout: `deploy/csi/base/` holds the shared
resources and owns the image tag; `deploy/csi` is a thin wrapper (13
objects) and `deploy/csi/snapshots` adds only the snapshotter RBAC
(ClusterRole + Binding, 15 objects; the sidecar is a patch). Neither
render creates a `VolumeSnapshotClass` — apply
`example-snapshots.yaml` explicitly. A retained snapshot keeps its source
directory alive: deleting the source PVC/PV stays pending until the
VolumeSnapshot is deleted first (procedure in `docs/csi.md`), and
snapshots must be deleted before disabling snapshots. Restores run as a
detached background job bounded by `QUMULO_CSI_RESTORE_TIMEOUT` (`"2h"`
in the overlay; edit `snapshots/controller-patch.yaml` to tune) that
provisioner retries join — the provisioner `--timeout` stays `120s` in
both packages and bounds only the RPC wait. Live
qualification is pending. See `docs/csi.md`.
Restores verify private copies before granting access. Budget for full
REST read-back of both versions and check the
[metadata and staging requirements](../../docs/csi.md#restore-fidelity-and-failure-limits).

Before applying it:

```bash
kubectl apply -f deploy/namespace.yaml
```

1. Replace the endpoint, data server, and allowed client networks in
   `base/configmap.yaml`. Do not use an unrestricted network unless that exposure
   is intentional.
2. Create the dedicated CSI Secret `qumulo-csi-creds` in `qumulo-cosi` with
   the Qumulo REST token used by the controller. Do not reuse the COSI
   `qumulo-cosi-creds` Secret: use exactly one authentication method per
   Secret (token OR username/password).

   ```bash
   kubectl create secret generic qumulo-csi-creds \
     -n qumulo-cosi \
     --from-literal=token='...' \
     --from-file=ca.crt=./qumulo-ca.crt
   ```

   TLS verification is enabled. Include the CA that issued the Qumulo REST
   certificate (the factory certificate is self-signed), or install a
   publicly trusted certificate. For a lab only, you may omit `ca.crt` and set
   `QUMULO_INSECURE_SKIP_TLS_VERIFY: "true"` in `configmap.yaml`.
3. Create `qumulo-smb-credentials` in `qumulo-cosi` with `username` and
   `password` keys for node-side SMB mounts. Create the example Qumulo trustee
   `LOCAL/k8s-smb` (or replace it in `storageclasses.yaml` with the intended
   domain/name or auth ID). NFS does not use this Secret.

   ```bash
   # On an administrative qq client; enter the password at the secure prompt.
   qq auth_add_user --name k8s-smb --password

   kubectl create secret generic qumulo-smb-credentials \
     -n qumulo-cosi \
     --from-literal=username='k8s-smb' \
     --from-literal=password='...'
   ```

   `LOCAL/k8s-smb` is the Qumulo REST trustee used on the share ACL; `LOCAL` is
   not the SMB client login domain. The example therefore leaves the mount
   credential unqualified. If authentication requires a domain, add the actual
   cluster/NetBIOS or directory domain to the Secret. An existing AD/LDAP
   identity may be used instead when the StorageClass trustee and Secret are
   updated together. Do not grant the controller REST role to this SMB-only
   user.
4. Create the dedicated volume-handle signing key on the CSI controller and
   the derived node verification public-key Secret mounted on CSI nodes. The
   signing key must remain stable and be shared by every controller replica;
   node pods receive only the Ed25519 public key derived from it.

   ```bash
   openssl rand -base64 48 > ./handle.key
   kubectl create -n qumulo-cosi secret generic qumulo-csi-handle-key \
     --from-file=key=./handle.key

   # Print the base64 32-byte Ed25519 public key (SHA-256 of the handle key
   # is the Ed25519 seed), then create the non-optional node Secret:
   ./bin/qumulo-csi-driver --print-handle-verify-pubkey \
     --handle-key-file=./handle.key > ./pubkey
   kubectl create secret generic qumulo-csi-handle-verify-pubkey \
     -n qumulo-cosi --from-file=pubkey=./pubkey
   ```

   Back up the signing Secret. Replacing it without re-deriving and updating
   the public-key Secret, or without migrating existing PV handles, makes
   those handles unverifiable. Node pods never mount the signing key. An
   empty Helm `csi.handleVerifyPubKeySecret` disables node verification and
   makes node publishes fail closed unless the explicit legacy opt-out
   `QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES` is set (leave it unset).
   `make handle-verify-pubkey HANDLE_KEY_FILE=./handle.key` runs the same
   derivation using the self-contained helper script.
5. Confirm `/var/lib/kubelet` is the kubelet root on every Linux worker. Change
   the host paths and registrar path together when a distribution uses a
   different root.
6. If the release image is not pullable from GHCR, rewrite the image to the
   registry where you published it (or edit `base/kustomization.yaml`
   directly — that file owns the `newTag`):

   ```bash
   cd deploy/csi/base
   kustomize edit set image \
     ghcr.io/rsnedigar-cell/cosi-driver-qumulo="${REPO}:1.0.0-csi"
   cd ../../..
   ```

Then render and apply:

```bash
kubectl kustomize deploy/csi
kubectl apply -k deploy/csi
```

The node DaemonSet is intentionally privileged: CSI mount operations must run
in the host's shared kubelet mount tree. Its API token is disabled, it does
not receive the Qumulo REST administration Secret, and it never mounts the
handle signing key — only the `qumulo-csi-handle-verify-pubkey` Secret. The
controller mounts the REST Secret and signing key directly. Automatic token mounts are disabled there too: only the
provisioner and resizer receive an explicitly projected, short-lived API token;
the Qumulo driver and liveness container do not. API permissions are limited to
provisioning, expansion, events, CSIStorageCapacity publication, and a
namespace-scoped leader-election Lease. `CSIDriver.spec.storageCapacity=true`,
the provisioner's `--enable-capacity=true`, and `csistoragecapacities` RBAC
are aligned; use them only with an image containing topology/quota-aware
`GET_CAPACITY` wiring, not a whole-cluster-free-space fallback.

The controller's read-only root filesystem has a bounded writable
`/var/lib/qumulo-csi` `emptyDir`. In this two-replica base it is scratch only.
With the snapshots overlay, each replica keeps its own snapshot fence records
there and the driver checks them against the array; see
[snapshot fence state](../../docs/known-issues.md#snapshot-fence-state).
Do not enable local journal/dataset state here. Helm enforces a durable
single-replica `Recreate` PVC design for local enterprise state, or a
multi-replica remote-journal-only design with qualified conditional writes;
see [enterprise persistence and HA](../../docs/known-issues.md#enterprise-preview-persistence-and-ha).

SMB mount credentials are written only to a size-limited in-memory volume for
the duration of the mount call and are never stored in the host filesystem.

Both StorageClasses permit online quota expansion and use mode `0777` because
`fsGroupPolicy` is `None` and arbitrary pod UIDs otherwise cannot write a new
admin-owned root. Network/export/share restrictions still form the access
boundary; set a narrower mode when workload identities are known.

NFS exports enable root squashing and anonymous UID/GID `65534`. SMB shares
grant access to `LOCAL/k8s-smb` rather than `WORLD/Everyone`; replace that
example trustee with an identity present on your Qumulo cluster. Broad SMB
access requires the explicit `allowAllSMBUsers: "true"` parameter.

The included StorageClasses use `reclaimPolicy: Delete` and `deleteData:
"true"`, so releasing a PV deletes its share/export and backing directory.
Change both classes to `reclaimPolicy: Retain` before use when data must be
preserved independently of the PVC lifecycle.
