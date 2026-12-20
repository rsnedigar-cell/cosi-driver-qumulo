#!/bin/sh
# Run from the repository root. The isolated PATH cannot reach a real qq.
set -eu
cd "$(dirname "$0")/.."
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
export fixture
mkdir "$fixture/bin"
for tool in awk cat grep mktemp rm; do
  ln -s "$(command -v "$tool")" "$fixture/bin/$tool"
done
cat > "$fixture/bin/qq" <<'STUB'
#!/bin/sh
set -eu
echo "$*" >> "$fixture/calls"
case "$1" in
  auth_list_privileges)
    if [ "$scenario" = text ]; then
      case "$*" in *--json*) exit 1 ;; esac
      cat "$fixture/privs"
      exit 0
    fi
    # An object key and a longer value are both decoys for the exact name.
    awk -v scenario="$scenario" -v role="${2:-}" '
      BEGIN {print "{\"PRIVILEGE_QUOTA_WRITE\":\"decoy\",\"entries\":["}
      {if ($1=="PRIVILEGE_QUOTA_WRITE" && (scenario=="missing" || (scenario=="ungranted" && role=="--role"))) $1=$1 "_OTHER"
       print "{\"name\":\"" $1 "\"},"}
      END {print "\"unrelated\"]}"}' "$fixture/privs" ;;
  auth_find_identity)
    [ "$2" = local:fixture ]
    if [ "$scenario" = new ] && [ ! -f "$fixture/user" ]; then exit 1; fi
    if [ "$scenario" = ambiguous ]; then
      echo '[{"auth_id":"42"},{"auth_id":43}]'
    else
      echo '{"identity":{"auth_id":"42"}}'
    fi ;;
  auth_add_user) : > "$fixture/user" ;;
  auth_list_role)
    if [ "$scenario" = new ] && [ ! -f "$fixture/role" ]; then exit 1; fi
    case "$scenario" in
      shared) echo '{"members":[{"auth_id":"42"},{"auth_id":420}]}' ;;
      invalid) echo '{"members":[{"auth_id":"wrong"}]}' ;;
      *) echo '{"members":[{"auth_id":42}]}' ;;
    esac ;;
  auth_create_role|auth_modify_role) : > "$fixture/role" ;;
  auth_assign_role) [ "$5" = "local:fixture" ] ;;
  *) exit 2 ;;
esac
STUB
chmod +x "$fixture/bin/qq"
awk '/^COSI_PRIVS="/ {inlist=1;next} /^"/ {inlist=0} inlist && /^PRIVILEGE_/ {print}' hack/create-driver-role.sh > "$fixture/privs"
grep -qx PRIVILEGE_QUOTA_WRITE "$fixture/privs"
for parser in python3 jq; do
  ln -s "$(command -v "$parser")" "$fixture/bin/$parser"
  for scenario in existing new text missing ungranted shared invalid ambiguous; do
    export scenario
    rm -f "$fixture/user" "$fixture/role"
    : > "$fixture/calls"
    if PATH="$fixture/bin" /bin/sh hack/create-driver-role.sh cosi fixture fixture-role >"$fixture/log" 2>&1; then
      case "$scenario" in
        existing|text) grep -q '^auth_modify_role ' "$fixture/calls"; test ! -f "$fixture/user" ;;
        new) grep -q '^auth_create_role ' "$fixture/calls"; test -f "$fixture/user" ;;
        *) echo "unexpected success ($parser $scenario)" >&2; exit 1 ;;
      esac
      grep -qx 'auth_assign_role --role fixture-role --trustee local:fixture' "$fixture/calls"
    else
      case "$scenario" in
        missing|shared|invalid|ambiguous) test ! -f "$fixture/user"; test ! -f "$fixture/role" ;;
        ungranted) grep -q 'Role verification failed: PRIVILEGE_QUOTA_WRITE' "$fixture/log" ;;
        *) echo "unexpected failure ($parser $scenario)" >&2; cat "$fixture/log" >&2; exit 1 ;;
      esac
      if grep -q '^auth_assign_role' "$fixture/calls"; then exit 1; fi
    fi
  done
  rm "$fixture/bin/$parser"
  echo "role fixtures passed ($parser)"
done
