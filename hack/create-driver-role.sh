#!/bin/sh
# Create or reconcile a Qumulo API role with least-privilege profiles.
#
# Profiles (first argument, optional):
#   cosi   S3 bucket/credential administration only. No filesystem tree
#          deletion, no NFS/SMB export/share administration.
#   csi    File administration: quotas, NFS exports, SMB shares. Includes
#          PRIVILEGE_FS_DELETE_TREE_WRITE (needed for deleteData=true),
#          which bypasses filesystem ACLs cluster-wide. Requires
#          ALLOW_DESTRUCTIVE=1.
#   full   Union of cosi + csi (the previous combined role). Requires
#          ALLOW_DESTRUCTIVE=1. Prefer the split profiles in production.
#
# Usage:
#   ./hack/create-driver-role.sh [cosi|csi|full] [user] [role]
#   ALLOW_DESTRUCTIVE=1 ./hack/create-driver-role.sh csi csi-driver csi-driver-role
#
# Legacy two-argument form ([user] [role]) means the full profile.
# Then, as an admin: qq auth_create_access_token local:<user>
#
# CSI reads BOTH the NFS export and SMB share inventories, so the csi/full
# profiles include both READ privileges. Snapshot privileges
# (PRIVILEGE_SNAPSHOT_READ/WRITE) are required only when CSI snapshots are
# enabled (Helm csi.snapshots.enabled=true / deploy/csi/snapshots); they
# are added to the csi/full profiles only when QUMULO_SNAPSHOT_PRIVILEGES=1.
# Their sufficiency alone is not yet live-verified (see docs/csi.md).
set -eu

PROFILE=full
case "${1:-}" in
  cosi|csi|full) PROFILE=$1; shift ;;
esac
USER_NAME="${1:-cosi-driver}"
ROLE_NAME="${2:-$PROFILE-driver-role}"
case "$PROFILE-$USER_NAME" in
  "cosi-cosi-driver") ROLE_NAME="${2:-cosi-driver-role}" ;;
esac

COSI_PRIVS="
PRIVILEGE_S3_BUCKETS_READ
PRIVILEGE_S3_BUCKETS_WRITE
PRIVILEGE_S3_SETTINGS_READ
PRIVILEGE_S3_CREDENTIALS_READ
PRIVILEGE_S3_CREDENTIALS_WRITE
PRIVILEGE_LOCAL_GROUP_READ
PRIVILEGE_LOCAL_USER_READ
PRIVILEGE_LOCAL_USER_WRITE
PRIVILEGE_FS_ATTRIBUTES_READ
PRIVILEGE_S3_UPLOADS_READ
PRIVILEGE_S3_UPLOADS_WRITE
PRIVILEGE_QUOTA_READ
PRIVILEGE_QUOTA_WRITE
"
CSI_PRIVS="
PRIVILEGE_LOCAL_GROUP_READ
PRIVILEGE_LOCAL_USER_READ
PRIVILEGE_FS_ATTRIBUTES_READ
PRIVILEGE_FS_DELETE_TREE_READ
PRIVILEGE_FS_DELETE_TREE_WRITE
PRIVILEGE_QUOTA_READ
PRIVILEGE_QUOTA_WRITE
PRIVILEGE_NFS_EXPORT_READ
PRIVILEGE_NFS_EXPORT_WRITE
PRIVILEGE_SMB_SHARE_READ
PRIVILEGE_SMB_SHARE_WRITE
"
case "$PROFILE" in
  cosi) PRIVS=$COSI_PRIVS ;;
  csi)  PRIVS=$CSI_PRIVS ;;
  full) PRIVS="$COSI_PRIVS$CSI_PRIVS" ;;
esac
if [ "${QUMULO_SNAPSHOT_PRIVILEGES:-}" = "1" ]; then
  case "$PROFILE" in
    csi|full)
      PRIVS="$PRIVS
PRIVILEGE_SNAPSHOT_READ
PRIVILEGE_SNAPSHOT_WRITE
"
      echo "Including snapshot privileges (QUMULO_SNAPSHOT_PRIVILEGES=1)." >&2
      ;;
    *)
      echo "QUMULO_SNAPSHOT_PRIVILEGES=1 applies to csi/full profiles only; ignoring for $PROFILE." >&2
      ;;
  esac
fi

case " $PRIVS " in
  *PRIVILEGE_FS_DELETE_TREE_WRITE*)
    if [ "${ALLOW_DESTRUCTIVE:-}" != "1" ]; then
      echo "Profile '$PROFILE' includes PRIVILEGE_FS_DELETE_TREE_WRITE, which" >&2
      echo "can delete any file or directory cluster-wide regardless of ACLs." >&2
      echo "Re-run with ALLOW_DESTRUCTIVE=1 to confirm this destructive grant." >&2
      exit 1
    fi
    echo "WARNING: granting PRIVILEGE_FS_DELETE_TREE_WRITE to $ROLE_NAME." >&2
    ;;
esac

# Structural JSON parsing: compare whole privilege names, never substrings.
# Prefer python3; fall back to jq. Fail closed if neither is available.
if command -v python3 >/dev/null 2>&1; then
  have_priv() { # $1=name, reads candidate JSON/text on stdin
    python3 -c '
import json, sys
name = sys.argv[1]
raw = sys.stdin.read()
names = set()
try:
    data = json.loads(raw)
    def walk(v):
        if isinstance(v, str):
            names.add(v)
        elif isinstance(v, list):
            for x in v: walk(x)
        elif isinstance(v, dict):
            for x in v.values(): walk(x)
    walk(data)
except ValueError:
    if raw.lstrip().startswith(("{", "[")):
        sys.exit(1)
    names = set(raw.split())
sys.exit(0 if name in names else 1)
' "$1"
  }
  json_auth_ids() { # emits one auth_id per line from JSON on stdin
    python3 -c '
import json, sys
data = json.load(sys.stdin)
seen = []
def walk(v):
    if isinstance(v, dict):
        for k, x in v.items():
            if k == "auth_id":
                if not isinstance(x, (int, str)) or not str(x).isascii() or not str(x).isdigit():
                    sys.exit("Invalid auth_id")
                if str(x) not in seen: seen.append(str(x))
            walk(x)
    elif isinstance(v, list):
        for x in v: walk(x)
walk(data)
print("\n".join(seen))
'
  }
elif command -v jq >/dev/null 2>&1; then
  have_priv() {
    jq -Rse --arg n "$1" '
      . as $raw | try (fromjson | any(.. | strings; . == $n))
      catch ($raw | if test("^\\s*[\\[{]") then false else any(scan("\\S+"); . == $n) end)
    ' >/dev/null
  }
  json_auth_ids() {
    jq -er '[.. | objects | select(has("auth_id")) | .auth_id | tostring |
      if test("^[0-9]+$") then . else error("Invalid auth_id") end] | unique | join("\n")'
  }
else
  echo "create-driver-role.sh requires python3 or jq for structural JSON parsing" >&2
  exit 1
fi

# Validate the complete privilege set before changing anything, so an
# older/incompatible cluster fails closed.
available=$(qq auth_list_privileges --json 2>/dev/null || qq auth_list_privileges)
missing=""
for priv in $PRIVS; do
  if ! printf '%s\n' "$available" | have_priv "$priv"; then
    missing="$missing $priv"
  fi
done
if [ -n "$missing" ]; then
  echo "Core does not advertise required privileges:$missing" >&2
  echo "No user or role changes were made." >&2
  exit 1
fi

# Resolve the local identity before adding it: a same-named AD/LDAP identity
# must never be mistaken for the local user. Do not use a bare name as --id;
# qq identity lookup is by qualified name, auth_id is the immutable key.
if identity_json=$(qq auth_find_identity "local:$USER_NAME" --json 2>/dev/null); then
  USER_AUTH_ID=$(printf '%s\n' "$identity_json" | json_auth_ids)
else
  USER_AUTH_ID=""
fi
if [ -z "$USER_AUTH_ID" ]; then
  qq auth_add_user --name "$USER_NAME"
  identity_json=$(qq auth_find_identity "local:$USER_NAME" --json)
  USER_AUTH_ID=$(printf '%s\n' "$identity_json" | json_auth_ids)
else
  echo "Using existing local user $USER_NAME"
fi
case "$USER_AUTH_ID" in
  ""|*[!0-9]*)
    echo "Could not resolve a unique immutable auth_id for local:$USER_NAME" >&2
    exit 1 ;;
esac

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT HUP INT TERM
# Deduplicate the union profile while preserving order.
printf '%s\n' $PRIVS | awk '!seen[$0]++' > "$tmp"

if qq auth_list_role --role "$ROLE_NAME" >/dev/null 2>&1; then
  # Never upgrade a shared role in place: every pre-existing member would
  # silently receive this profile's privileges.
  existing_role_json=$(qq auth_list_role --role "$ROLE_NAME" --json)
  member_auth_ids=$(printf '%s\n' "$existing_role_json" | json_auth_ids)
  for member_auth_id in $member_auth_ids; do
    if [ "$member_auth_id" != "$USER_AUTH_ID" ]; then
      echo "Refusing to modify shared role $ROLE_NAME: it has an unexpected member auth_id $member_auth_id" >&2
      exit 1
    fi
  done
  qq auth_modify_role \
    --role "$ROLE_NAME" \
    --description "Qumulo $PROFILE storage controller" \
    --privileges-file "$tmp"
else
  qq auth_create_role \
    --role "$ROLE_NAME" \
    --description "Qumulo $PROFILE storage controller" \
    --privileges-file "$tmp"
fi

granted=$(qq auth_list_privileges --role "$ROLE_NAME" --json 2>/dev/null || qq auth_list_privileges --role "$ROLE_NAME")
for priv in $PRIVS; do
  if ! printf '%s\n' "$granted" | have_priv "$priv"; then
    echo "Role verification failed: $priv was not granted" >&2
    exit 1
  fi
done

# Always qualify the LOCAL identity. Bare names are ambiguous when a cluster
# also has AD or LDAP identities with the same display name.
qq auth_assign_role --role "$ROLE_NAME" --trustee "local:$USER_NAME" >/dev/null 2>&1 || true
role_json=$(qq auth_list_role --role "$ROLE_NAME" --json)
if ! printf '%s\n' "$role_json" | json_auth_ids | grep -qx "$USER_AUTH_ID"; then
  echo "Could not verify local:$USER_NAME (auth_id $USER_AUTH_ID) in $ROLE_NAME" >&2
  exit 1
fi

echo
echo "Mint a token (requires an admin session):"
echo "  qq auth_create_access_token local:$USER_NAME"
echo "Store it in Kubernetes (dedicated Secret per driver, one auth method):"
echo "  kubectl create secret generic qumulo-cosi-creds -n qumulo-cosi --from-literal=token='...'  # COSI"
echo "  kubectl create secret generic qumulo-csi-creds -n qumulo-cosi --from-literal=token='...'   # CSI"
echo
echo "Grant path-scoped filesystem access after creating the configured base paths:"
echo "  qq fs_modify_acl --path /k8s-buckets add_entry --trustee local:$USER_NAME --type Allowed --rights All --flags 'Container inherit' 'Object inherit'"
echo "  qq fs_modify_acl --path /k8s-volumes add_entry --trustee local:$USER_NAME --type Allowed --rights All --flags 'Container inherit' 'Object inherit'"
echo
case " $PRIVS " in
  *PRIVILEGE_FS_DELETE_TREE_WRITE*)
    echo "WARNING: PRIVILEGE_FS_DELETE_TREE_WRITE bypasses filesystem ACLs and can"
    echo "delete data anywhere on the cluster. Protect this token as a destructive"
    echo "cluster-wide credential; see docs/qumulo-setup.md before production use."
    ;;
esac
