#!/usr/bin/env bash
# Release hygiene gate for cosi-driver-qumulo.
#
# Portable bash only (no GNU-only flags beyond common grep/find coreutils).
# Verifies the Dockerfile runtime posture, immutable image references, release
# metadata presence, and absence of internal IPs/secrets in repository files.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() {
  echo "release hygiene: $*" >&2
  exit 1
}

[ -f Dockerfile ] || fail "Dockerfile is missing"
[ -s Dockerfile ] || fail "Dockerfile is empty"

# ---------------------------------------------------------------------------
# Dockerfile: digest-pinned FROM lines, non-root USER, CSI tini PID 1,
# doctor target, and cosi as the final/default target.
# ---------------------------------------------------------------------------
from_count=0
last_stage=""
current_stage=""
csi_stage=""
doctor_stage=""
cosi_stage=""

while IFS= read -r raw_line || [ -n "$raw_line" ]; do
  line="${raw_line%$'\r'}"
  case "$line" in
    FROM\ *|FROM$'\t'*)
      from_count=$((from_count + 1))
      if [[ ! "$line" =~ @sha256:[0-9a-f]{64}([[:space:]]|$) ]]; then
        fail "Dockerfile FROM line is not digest-pinned: $line"
      fi
      if [[ "$line" =~ [[:space:]]AS[[:space:]]+([A-Za-z0-9_.-]+)[[:space:]]*$ ]]; then
        current_stage="${BASH_REMATCH[1]}"
      else
        current_stage=""
      fi
      last_stage="$current_stage"
      ;;
    *)
      case "$current_stage" in
        csi) csi_stage+="$line"$'\n' ;;
        doctor) doctor_stage+="$line"$'\n' ;;
        cosi) cosi_stage+="$line"$'\n' ;;
      esac
      ;;
  esac
done < Dockerfile

[ "$from_count" -gt 0 ] || fail "Dockerfile has no FROM lines"

user_count="$(grep -cE '^[[:space:]]*USER[[:space:]]+65532:65532[[:space:]]*$' Dockerfile || true)"
if [ "${user_count:-0}" -lt 1 ]; then
  fail "Dockerfile must set USER 65532:65532"
fi

printf '%s' "$csi_stage" | grep -Eq 'apk add --no-cache.*[[:space:]]tini([[:space:]]|&|$)' \
  || fail "CSI target must install tini via apk add --no-cache"
printf '%s' "$csi_stage" | grep -Fq 'command -v tini' \
  || fail "CSI target must verify tini with command -v tini"
printf '%s' "$csi_stage" | grep -Fqx 'ENTRYPOINT ["/sbin/tini", "--", "/qumulo-csi-driver"]' \
  || fail "CSI target must run /sbin/tini as PID 1 wrapping /qumulo-csi-driver"

[ -n "$doctor_stage" ] || fail "Dockerfile is missing the doctor target stage"
printf '%s' "$doctor_stage" | grep -Eq '^USER[[:space:]]+65532:65532[[:space:]]*$' \
  || fail "doctor target must set USER 65532:65532"
printf '%s' "$doctor_stage" | grep -Fqx 'ENTRYPOINT ["/qumulo-doctor"]' \
  || fail "doctor target must set ENTRYPOINT [\"/qumulo-doctor\"]"
grep -Fq '/out/qumulo-doctor' Dockerfile \
  || fail "build stage must produce /out/qumulo-doctor"

[ "$last_stage" = "cosi" ] || fail "cosi must remain the final/default Dockerfile target"
printf '%s' "$cosi_stage" | grep -Fqx 'ENTRYPOINT ["/qumulo-cosi-driver"]' \
  || fail "cosi target must keep ENTRYPOINT [\"/qumulo-cosi-driver\"]"

# ---------------------------------------------------------------------------
# Immutable image references: no mutable :latest tag in Dockerfile, Helm
# values, or any file under deploy/.
# ---------------------------------------------------------------------------
latest_re=':latest([^[:alnum:]_.-]|$)'
for path in Dockerfile deploy/helm/cosi-driver-qumulo/values.yaml deploy; do
  [ -e "$path" ] || fail "expected release path is missing: $path"
  if grep -RInE -- "$latest_re" "$path"; then
    fail "mutable :latest image tag found in $path"
  fi
  if grep -RInE '^[[:space:]]*tag[[:space:]]*:[[:space:]]*["'\'']?latest["'\'']?[[:space:]]*$' "$path"; then
    fail "mutable tag: latest found in $path"
  fi
done

# ---------------------------------------------------------------------------
# Required release metadata files.
# ---------------------------------------------------------------------------
for required in .github/CODEOWNERS docs/known-issues.md; do
  [ -s "$required" ] || fail "$required is missing or empty"
done
grep -Fq '@rsnedigar-cell' .github/CODEOWNERS \
  || fail ".github/CODEOWNERS must assign ownership to @rsnedigar-cell"

# ---------------------------------------------------------------------------
# Repository-wide scan: tracked files (plus untracked non-ignored files so an
# uncommitted release edit is gated too) must not contain internal IPs or
# high-confidence secret patterns.
# ---------------------------------------------------------------------------
list_files() {
  if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git ls-files --cached --others --exclude-standard
  else
    find . -type f -not -path './.git/*' | sed 's|^\./||'
  fi
}

while IFS= read -r file; do
  [ -n "$file" ] || continue
  [ -f "$file" ] || continue
  case "$file" in
    hack/verify-release-hygiene.sh) continue ;;
  esac

  if grep -InE '192\.168\.88\.[0-9]+' -- "$file" >/dev/null 2>&1; then
    fail "disallowed internal IP address pattern found in $file"
  fi

  secret_matches="$(grep -InE \
    -e 'AKIA[0-9A-Z]{16}' \
    -e 'ghp_[A-Za-z0-9]{36}' \
    -e 'github_pat_[A-Za-z0-9_]{20,}' \
    -e 'xox[baprs]-[A-Za-z0-9-]{10,}' \
    -e '(password|passwd|secret|token|api[_-]?key)[[:space:]]*[:=][[:space:]]*"[A-Za-z0-9+/=_.-]{24,}"' \
    -e "(password|passwd|secret|token|api[_-]?key)[[:space:]]*[:=][[:space:]]*'[A-Za-z0-9+/=_.-]{24,}'" \
    -- "$file" 2>/dev/null || true)"
  if [ -n "$secret_matches" ]; then
    # Existing install docs use this explicit non-secret placeholder.
    placeholder_marker='PASTE_''THE_QUMULO_ACCESS_TOKEN'
    filtered="$(printf '%s\n' "$secret_matches" | grep -vF "${placeholder_marker}" || true)"
    if [ -n "$filtered" ]; then
      fail "potential secret pattern found in $file"
    fi
  fi

  case "$file" in
    *_test.go)
      # Unit tests intentionally embed synthetic PEM fixtures.
      ;;
    *)
      private_header='-----BEGIN [A-Z ]*'
      private_tail='PRIVATE'' KEY-----'
      if grep -IqE "${private_header}${private_tail}" -- "$file" 2>/dev/null; then
        fail "private key block found in $file"
      fi
      ;;
  esac
done < <(list_files)

echo "release hygiene: OK"
