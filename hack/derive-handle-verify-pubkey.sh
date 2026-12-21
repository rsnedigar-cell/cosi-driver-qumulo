#!/usr/bin/env bash
# Derive the base64 (standard encoding) 32-byte Ed25519 public key for the CSI
# node handle-verification Secret from the handle signing key file.
#
# Derivation matches internal/csidriver/handle.go deriveHandleVerifyPublicKey:
# the 32-byte Ed25519 seed is SHA-256 of the whitespace-trimmed key file bytes.
# Uses only bash, python3 (hashlib/base64) and openssl (PKCS#8 Ed25519).
set -euo pipefail

KEY_FILE="${1:-${HANDLE_KEY_FILE:-}}"
if [ -z "${KEY_FILE}" ]; then
  echo "derive-handle-verify-pubkey: pass the handle key file path or set HANDLE_KEY_FILE" >&2
  exit 1
fi
[ -r "${KEY_FILE}" ] || { echo "derive-handle-verify-pubkey: cannot read ${KEY_FILE}" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "derive-handle-verify-pubkey: python3 is required" >&2; exit 1; }
command -v openssl >/dev/null 2>&1 || { echo "derive-handle-verify-pubkey: openssl is required" >&2; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

python3 - "${KEY_FILE}" "${TMP}/seed.der" <<'PY'
import hashlib
import sys

raw = open(sys.argv[1], "rb").read().strip()
if len(raw) < 32:
    raise SystemExit("derive-handle-verify-pubkey: handle key must contain at least 32 bytes")
seed = hashlib.sha256(raw).digest()
# RFC 8410 PKCS#8 PrivateKeyInfo wrapper around a raw Ed25519 seed.
prefix = bytes.fromhex("302e020100300506032b657004220420")
with open(sys.argv[2], "wb") as fh:
    fh.write(prefix + seed)
PY

openssl pkey -inform DER -in "${TMP}/seed.der" -pubout -outform DER 2>/dev/null \
  | python3 -c 'import base64, sys; der = sys.stdin.buffer.read(); assert len(der) >= 32; sys.stdout.write(base64.b64encode(der[-32:]).decode() + "\n")'
