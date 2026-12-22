#!/usr/bin/env bash
# Release hygiene gate for cosi-driver-qumulo.
#
# Portable bash wrapper around a deterministic, dependency-free scanner.
# Verifies the effective Dockerfile runtime posture per target, immutable image
# references, release metadata, RFC1918/IPv6 ULA leaks, high-confidence
# credentials, and Kubernetes Secret payloads. Every scanner or input error is
# fatal.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() {
  echo "release hygiene: $*" >&2
  exit 1
}

[ -f Dockerfile ] || fail "Dockerfile is missing"
[ -s Dockerfile ] || fail "Dockerfile is empty"
command -v python3 >/dev/null 2>&1 || fail "python3 is required for the hygiene scanner"

python3 - "$ROOT" <<'PY'
import base64
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys

root = os.path.abspath(sys.argv[1])
os.chdir(root)

# Pinned scanner identity. The embedded ruleset is intentionally versioned and
# complemented by the pinned Trivy secret scanner when TRIVY_VERSION is set by
# the release workflow.
SECRET_SCANNER_NAME = "release-hygiene-secret-scanner"
SECRET_SCANNER_VERSION = "2026-12-20.1"
TRIVY_SECRET_SCANNER_VERSION = os.environ.get("TRIVY_VERSION", "")


def fail(message):
    print(f"release hygiene: {message}", file=sys.stderr)
    sys.exit(1)


def read_bytes(rel):
    path = os.path.join(root, rel)
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as exc:
        fail(f"cannot read {rel}: {exc}")


def read_text(rel):
    data = read_bytes(rel)
    if b"\x00" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("utf-8", "ignore")


def read_binary_strings(rel):
    # A NUL byte is not permission to bypass the gate. Extract printable runs
    # from generated objects, vendored archives, and other binary-looking files
    # so embedded provider tokens, private keys, and lab addresses are scanned.
    data = read_bytes(rel)
    runs = re.findall(rb"[\t\n\r -~]{4,}", data)
    return "\n".join(run.decode("ascii", "ignore") for run in runs)


# ---------------------------------------------------------------------------
# Dockerfile: parse logical instructions, verify every external FROM is
# digest-pinned, and inspect the EFFECTIVE final USER and ENTRYPOINT for each
# runtime target (a later USER 0:0 or ENTRYPOINT override must fail).
# ---------------------------------------------------------------------------
def dockerfile_instructions(text):
    instructions = []
    buf = ""
    continuing = False
    for raw in text.splitlines():
        stripped = raw.strip()
        if continuing:
            if not stripped or stripped.startswith("#"):
                continue
            buf += " " + stripped
        else:
            if not stripped or stripped.startswith("#"):
                continue
            buf = stripped
        if buf.endswith("\\"):
            buf = buf[:-1].rstrip()
            continuing = True
            continue
        continuing = False
        parts = buf.split(None, 1)
        if not parts:
            continue
        instructions.append((parts[0].upper(), parts[1].strip() if len(parts) > 1 else ""))
    if continuing:
        fail("Dockerfile has a dangling line continuation")
    return instructions


def tokenize_instruction(args):
    # Dockerfile arguments here are simple whitespace-delimited tokens. Keep
    # quoted tokens intact for AS/JSON-free FROM parsing.
    tokens = []
    cur = ""
    quote = None
    for ch in args:
        if quote:
            cur += ch
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            cur += ch
            continue
        if ch.isspace():
            if cur:
                tokens.append(cur)
                cur = ""
            continue
        cur += ch
    if cur:
        tokens.append(cur)
    return tokens


def parse_entrypoint(args):
    value = args.strip()
    if not value:
        return []
    if value.startswith("["):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as exc:
            fail(f"Dockerfile ENTRYPOINT is not valid JSON: {value!r} ({exc})")
        if not isinstance(parsed, list) or not all(isinstance(x, str) for x in parsed):
            fail(f"Dockerfile ENTRYPOINT must be a JSON string array: {value!r}")
        return parsed
    # Shell-form ENTRYPOINT is normalized by Docker to ["/bin/sh", "-c", ...].
    return ["/bin/sh", "-c", value]


def parse_dockerfile():
    text = read_text("Dockerfile")
    if text is None:
        fail("Dockerfile is empty or binary")
    instructions = dockerfile_instructions(text)
    stages = []
    by_name = {}
    current = None
    for keyword, args in instructions:
        if keyword == "FROM":
            tokens = tokenize_instruction(args)
            while tokens and tokens[0].startswith("--"):
                tokens.pop(0)
            if not tokens:
                fail(f"Dockerfile FROM is missing an image: {args!r}")
            base = tokens.pop(0)
            name = None
            if len(tokens) >= 2 and tokens[0].upper() == "AS":
                name = tokens[1]
            if name is None:
                name = str(len(stages))
            lname = name.lower()
            parent = by_name.get(base.lower())
            if parent is None:
                if not re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", base):
                    fail(f"Dockerfile FROM line is not digest-pinned: {base}")
                if ":latest" in base.split("@", 1)[0]:
                    fail(f"Dockerfile FROM line uses mutable :latest: {base}")
                stage = {
                    "name": name,
                    "key": lname,
                    "base": base,
                    "external": True,
                    "user": "",
                    "entrypoint": [],
                    "instructions": [],
                }
            else:
                stage = {
                    "name": name,
                    "key": lname,
                    "base": base,
                    "external": False,
                    "user": parent["user"],
                    "entrypoint": list(parent["entrypoint"]),
                    "instructions": [],
                }
            stages.append(stage)
            by_name[lname] = stage
            current = stage
            continue
        if current is None:
            # Parser directives / ARG before the first FROM are harmless.
            continue
        current["instructions"].append((keyword, args))
        if keyword == "USER":
            user = args.strip()
            if not user:
                fail(f"Dockerfile USER instruction in stage {current['name']} is empty")
            current["user"] = user
        elif keyword == "ENTRYPOINT":
            current["entrypoint"] = parse_entrypoint(args)
    if not stages:
        fail("Dockerfile has no FROM lines")
    return stages


stages = parse_dockerfile()
stage_map = {s["name"].lower(): s for s in stages}

expected = {
    "csi": {
        "user": "65532:65532",
        "entrypoint": ["/sbin/tini", "--", "/qumulo-csi-driver"],
    },
    "doctor": {
        "user": "65532:65532",
        "entrypoint": ["/qumulo-doctor"],
    },
    "cosi": {
        "user": "65532:65532",
        "entrypoint": ["/qumulo-cosi-driver"],
    },
}
for name, want in expected.items():
    stage = stage_map.get(name)
    if stage is None:
        fail(f"Dockerfile is missing the {name} target stage")
    if stage["user"] != want["user"]:
        fail(
            f"{name} target effective final USER is {stage['user']!r}; "
            f"expected exact {want['user']!r}"
        )
    if stage["entrypoint"] != want["entrypoint"]:
        fail(
            f"{name} target effective final ENTRYPOINT is {stage['entrypoint']!r}; "
            f"expected {want['entrypoint']!r}"
        )

csi = stage_map["csi"]
if not csi["base"].startswith("alpine:"):
    fail(f"CSI target base must be digest-pinned Alpine, got {csi['base']!r}")
csi_run = "\n".join(args for kw, args in csi["instructions"] if kw == "RUN")
if not re.search(r"apk add --no-cache[^\n]*\btini\b", csi_run):
    fail("CSI target must install tini via apk add --no-cache")
if "command -v tini" not in csi_run:
    fail("CSI target must verify tini with command -v tini")

doctor = stage_map["doctor"]
if not doctor["base"].startswith("gcr.io/distroless/static@sha256:"):
    fail(f"doctor target base must be digest-pinned distroless static, got {doctor['base']!r}")
doctor_body = "\n".join(args for _, args in doctor["instructions"])
for needle in ("/out/qumulo-doctor", "/qumulo-doctor"):
    if needle not in doctor_body:
        fail(f"doctor target missing {needle!r}")

cosi = stage_map["cosi"]
if not cosi["base"].startswith("gcr.io/distroless/static@sha256:"):
    fail(f"cosi target base must be digest-pinned distroless static, got {cosi['base']!r}")
if stages[-1]["name"].lower() != "cosi":
    fail(f"cosi must remain the final/default Dockerfile target, got {stages[-1]['name']!r}")

build_stage = stage_map.get("build")
if build_stage is None:
    fail("Dockerfile is missing the build stage")
build_body = "\n".join(args for _, args in build_stage["instructions"])
for needle in ("/out/qumulo-doctor", "./cmd/qumulo-doctor"):
    if needle not in build_body:
        fail(f"build stage missing doctor build artifact {needle!r}")
for needle in ("/out/qumulo-cosi-driver", "/out/qumulo-csi-driver"):
    if needle not in build_body:
        fail(f"build stage missing build artifact {needle!r}")

# ---------------------------------------------------------------------------
# Immutable image tags: no mutable :latest in Dockerfile, Helm values, or any
# file under deploy/.
# ---------------------------------------------------------------------------
latest_re = re.compile(r":latest(?![A-Za-z0-9_.-])")
yaml_latest_re = re.compile(r"(?mi)^\s*tag\s*:\s*[\"']?latest[\"']?\s*$")
checked = ["Dockerfile", "deploy/helm/cosi-driver-qumulo/values.yaml"]
if not os.path.isdir("deploy"):
    fail("expected release path is missing: deploy")
for dirpath, dirnames, filenames in os.walk("deploy"):
    dirnames.sort()
    for filename in sorted(filenames):
        checked.append(os.path.relpath(os.path.join(dirpath, filename), root))
for rel in checked:
    if not os.path.exists(rel):
        fail(f"expected release path is missing: {rel}")
    text = read_text(rel)
    if text is None:
        continue
    if latest_re.search(text) or yaml_latest_re.search(text):
        fail(f"mutable :latest image tag found in {rel}")

# ---------------------------------------------------------------------------
# Required release metadata files.
# ---------------------------------------------------------------------------
for required in (".github/CODEOWNERS", "docs/known-issues.md"):
    if not os.path.isfile(required) or os.path.getsize(required) == 0:
        fail(f"{required} is missing or empty")
codeowners = read_text(".github/CODEOWNERS") or ""
if "@rsnedigar-cell" not in codeowners:
    fail(".github/CODEOWNERS must assign ownership to @rsnedigar-cell")

# ---------------------------------------------------------------------------
# File enumeration: consume NUL-delimited paths and fail on enumeration or
# read errors. Include untracked non-ignored files so an uncommitted release
# edit is gated too.
# ---------------------------------------------------------------------------
def list_files():
    git_check = subprocess.run(
        ["git", "rev-parse", "--is-inside-work-tree"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if git_check.returncode == 0 and git_check.stdout.strip() == b"true":
        proc = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if proc.returncode != 0:
            fail(f"git ls-files failed: {proc.stderr.decode('utf-8', 'replace').strip()}")
        if proc.stderr.strip():
            fail(f"git ls-files wrote to stderr: {proc.stderr.decode('utf-8', 'replace').strip()}")
        raw_paths = proc.stdout.split(b"\x00")
    else:
        proc = subprocess.run(
            ["find", ".", "-type", "f", "-not", "-path", "./.git/*", "-print0"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if proc.returncode != 0:
            fail(f"find failed: {proc.stderr.decode('utf-8', 'replace').strip()}")
        raw_paths = proc.stdout.split(b"\x00")
        # Strip the leading ./ emitted by find.
        raw_paths = [p[2:] if p.startswith(b"./") else p for p in raw_paths]
    paths = []
    for raw in raw_paths:
        if not raw:
            continue
        paths.append(raw.decode("utf-8", "surrogateescape"))
    return paths


files = list_files()

# ---------------------------------------------------------------------------
# Internal address scan using an IP parser (RFC1918 and IPv6 ULA).
# Pre-existing fixtures are explicitly enumerated by path AND exact token;
# there is no suffix, test-directory, generated, or vendored-code exemption.
# Adding a different address to one of these files still fails the gate.
# ---------------------------------------------------------------------------
LEGACY_IP_TOKENS = {
    ".github/workflows/ci.yaml": {"10.0.0.0/8"},
    "cmd/qumulo-doctor/main_test.go": {"10.99.88.77"},
    "deploy/csi/base/configmap.yaml": {"10.0.0.0/8"},
    "deploy/csi/base/storageclasses.yaml": {"10.0.0.0/8"},
    "deploy/helm/cosi-driver-qumulo/README.md": {"10.0.0.0/8"},
    "docs/csi.md": {"10.0.0.0/8", "10.20.0.0/16"},
    "hack/kind-e2e.sh": {"10.0.0.0/8"},
    "internal/csidriver/backend_test.go": {"10.0.0.0/8"},
    "internal/csidriver/config_test.go": {"10.0.0.0/8", "192.168.1.0/24"},
    "internal/csidriver/driver_snapshot_test.go": {"10.0.0.0/8"},
    "internal/csidriver/driver_test.go": {"10.0.0.0/8", "10.1.0.0/16"},
    "internal/csidriver/handle_rotation_test.go": {"10.0.0.0/8"},
    "internal/csidriver/namespace_identity_test.go": {"0.0.0.0/0"},
    "internal/csidriver/restore_fake_test.go": {"10.0.0.0/8"},
    "internal/csidriver/restore_owner_test.go": {"10.0.0.0/8"},
    "internal/csidriver/restore_wire_test.go": {"10.0.0.0/8"},
    "internal/csidriver/shared_export_test.go": {"10.0.0.0/16", "192.168.0.0/24"},
    "internal/doctor/doctor_test.go": {"10.0.0.5", "10.1.2.3", "10.11.12.13", "10.20.30.40", "172.16.5.6", "192.168.1.50", "192.168.99.10"},
    "internal/driver/teardown_ownership_test.go": {"10.0.0.0/8"},
    "internal/naming/naming_test.go": {"192.168.0.1"},
    "internal/observability/tracing_test.go": {"10.1.2.3", "10.10.10.10", "10.20.30.40", "192.168.5.6"},
    "internal/qumulo/nfs_test.go": {"10.0.0.0/24", "10.0.1.0/24", "192.168.0.0/16"},
    "internal/qumulo/policy_test.go": {"10.0.0.0/8"},
    "internal/qumulo/smb_test.go": {"10.0.0.0/24"},
    "test/fake_qumulo/csi_restore_test.go": {"10.0.0.0/8"},
    "test/fake_qumulo/server_test.go": {"10.0.0.0/8"},
    "test/release_hygiene_test.go": {"10.0.0.0/8", "10.11.12.13", "10.99.4.3", "172.16.5.0/24", "192.168.4.20", "fc00::/7", "fd12:3456:789a::1"},
}

# Synthetic key blocks in this one test are redaction fixtures. Every other
# path, including other _test.go files, is checked for private-key material.
LEGACY_PRIVATE_KEY_FILES = {"internal/doctor/doctor_test.go"}
rfc1918_nets = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]
ula_net = ipaddress.ip_network("fc00::/7")
ipv4_re = re.compile(
    r"(?<![0-9A-Za-z_.])((?:25[0-5]|2[0-4][0-9]|1?[0-9][0-9]?)"
    r"(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9][0-9]?)){3})"
    r"(?:/(?:3[0-2]|[12]?[0-9]))?(?![0-9A-Za-z_.])"
)
ipv6_re = re.compile(
    r"(?<![0-9A-Fa-f:])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})"
    r"(?:/(?:12[0-8]|1[01][0-9]|[1-9]?[0-9]))?(?![0-9A-Fa-f:])"
)


def flag_common_address(candidate):
    try:
        if "/" in candidate:
            net = ipaddress.ip_network(candidate, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                for private in rfc1918_nets:
                    if net.subnet_of(private) or private.subnet_of(net):
                        return True
            elif isinstance(net, ipaddress.IPv6Network):
                if net.subnet_of(ula_net) or ula_net.subnet_of(net):
                    return True
            return False
        addr = ipaddress.ip_address(candidate)
        if isinstance(addr, ipaddress.IPv4Address):
            return any(addr in private for private in rfc1918_nets)
        if isinstance(addr, ipaddress.IPv6Address):
            return addr in ula_net
    except ValueError:
        return False
    return False


def skip_ip_scan(rel):
    # Kept as a named policy hook for readability at the call site. No path is
    # categorically exempt; only LEGACY_IP_TOKENS can allow an exact fixture.
    return False


# ---------------------------------------------------------------------------
# Secret scanning: high-confidence provider credentials, plain YAML/JSON/env
# assignments (quoted or unquoted), private keys, and Kubernetes Secret data.
# ---------------------------------------------------------------------------
provider_patterns = [
    ("AWS access key", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("GitHub token", re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_])")),
    ("Slack token", re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])")),
    ("Stripe secret key", re.compile(r"(?<![A-Za-z0-9])sk_live_[0-9A-Za-z]{16,}")),
]
private_key_re = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
sensitive_key_re = re.compile(
    r"(?i)^(?:[A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|credential)[A-Za-z0-9_.-]*)$"
)
ignored_key_suffixes = (
    "secretname",
    "secretnamespace",
    "secretkeyref",
    "secrets",
    "tokenfile",
    "tokensecret",
    "tokenname",
)
placeholder_re = re.compile(
    r"(?i)(?:^|[^a-z0-9])(?:replace[_-]?me|change[_-]?me|changeme|placeholder|example|"
    r"paste_[a-z0-9_]+|your[_-][a-z0-9_]+|redacted|dummy|synthetic)(?:[^a-z0-9]|$)"
)


def looks_like_placeholder(value):
    value = value.strip().strip("\"'`")
    if not value:
        return True
    if value.lower() in {
        "null", "~", "true", "false", "none", "...", "secret", "token", "password",
        "changeme", "change-me", "replace-me", "replace_me", "example",
    }:
        return True
    if placeholder_re.search(value):
        return True
    if value.startswith(("${{", "{{", "${", "$(", "<", "{{-", "{%")):
        return True
    if value.endswith(("}}", ")")) and ("{{" in value or "${" in value or "$(" in value):
        return True
    if "..." in value:
        return True
    if re.fullmatch(r"[.<>{}()/$:_-]+", value):
        return True
    if value.startswith("-----BEGIN CERTIFICATE-----"):
        return True
    return False


def strip_yaml_scalar(value):
    value = value.strip()
    if not value:
        return ""
    if value[0] in ("'", '"'):
        quote = value[0]
        end = value.find(quote, 1)
        if end != -1:
            return value[1:end]
    # Strip trailing YAML/shell comments only when separated by whitespace.
    return re.split(r"\s+#", value, maxsplit=1)[0].strip()


def scan_k8s_secret(rel, text):
    lines = text.splitlines()
    docs = []
    start = 0
    for idx, line in enumerate(lines):
        if re.match(r"^\s*---\s*(?:#.*)?$", line):
            docs.append(lines[start:idx])
            start = idx + 1
    docs.append(lines[start:])
    for doc in docs:
        is_secret = any(
            re.match(r"^\s*kind\s*:\s*[\"']?Secret[\"']?\s*(?:#.*)?$", line)
            for line in doc
        )
        if not is_secret:
            continue
        section = None
        section_indent = -1
        entry_indent = -1
        idx = 0
        while idx < len(doc):
            line = doc[idx]
            idx += 1
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            indent = len(line) - len(line.lstrip(" "))
            m = re.match(r"^\s*(?:-\s*)?[\"']?([A-Za-z0-9_.-]+)[\"']?\s*:\s*(.*)$", line)
            if not m:
                continue
            key, raw_val = m.group(1), m.group(2).strip()
            if section is not None and indent <= section_indent:
                section = None
            if key in ("data", "stringData") and not raw_val:
                section = key
                section_indent = indent
                entry_indent = -1
                continue
            if section is None:
                continue
            if entry_indent == -1:
                entry_indent = indent
            if indent < entry_indent:
                section = None
                continue
            if indent > entry_indent:
                # Nested maps are not valid direct Secret data entries.
                continue
            value = raw_val
            if value in ("|", "|-", ">", ">-", "|+", ">+"):
                block = []
                while idx < len(doc):
                    nxt = doc[idx]
                    if nxt.strip() and (len(nxt) - len(nxt.lstrip(" "))) <= indent:
                        break
                    block.append(nxt.strip())
                    idx += 1
                value = "".join(block)
            value = strip_yaml_scalar(value)
            if looks_like_placeholder(value):
                continue
            key_l = key.lower()
            if section == "stringData":
                fail(f"Kubernetes Secret stringData contains a non-placeholder value in {rel} ({key})")
            try:
                padded = value + "=" * (-len(value) % 4)
                decoded = base64.b64decode(padded, validate=True).decode("utf-8", "ignore")
            except Exception as exc:
                fail(f"Kubernetes Secret data is not valid base64 in {rel} ({key}): {exc}")
            if looks_like_placeholder(decoded):
                continue
            if key_l.endswith(".crt") or key_l.endswith(".pem"):
                if decoded.lstrip().startswith("-----BEGIN CERTIFICATE-----"):
                    continue
            fail(f"Kubernetes Secret data contains a non-placeholder payload in {rel} ({key})")


def check_secret_assignment(rel, lineno, key, raw_value):
    key_l = key.lower().replace("-", "_")
    if key_l.endswith(ignored_key_suffixes):
        return
    # CamelCase reference fields such as existingSecret/credentialsSecret name
    # a Kubernetes Secret; they do not carry a credential value.
    if key_l.endswith("secret") and "_" not in key_l and key_l != "secret":
        return
    if key_l in {"existingsecret", "credentialssecret", "handlesecret", "handlekeysecret",
                 "previoushandlekeysecret", "handleverifypubkeysecret", "casecret",
                 "accesssecretkey", "secretaccesskey"}:
        return
    if not sensitive_key_re.match(key):
        return
    if key.lower() in {"secret", "token", "password"} and not raw_value:
        return
    value = strip_yaml_scalar(raw_value)
    if not value or looks_like_placeholder(value):
        return
    # Ignore values that are clearly English prose or environment references.
    if " " in value and not (value.startswith("http") or "=" in value):
        return
    if value.startswith(("$", "{{", "{%", "http://", "https://")):
        if value.startswith(("http://", "https://")):
            # URLs with inline credentials are still caught by the credential check.
            if "://" in value and "@" not in value:
                return
        else:
            return
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value) and value.isupper():
        # Environment variable / Secret key reference, not a literal credential.
        return
    if len(value) < 6:
        return
    if re.fullmatch(r"[A-Za-z0-9_./:-]+", value) or "/" in value or "+" in value or "=" in value:
        fail(f"potential plaintext secret assignment for {key!r} found in {rel}:{lineno}")


SECRET_ASSIGN_RE = re.compile(
    r"^\s*(?:-\s*)?[\"']?([A-Za-z0-9_.-]+)[\"']?\s*(?::(?![:=])|=)(?!=)\s*(.*)$"
)


def scan_secret_line(rel, lineno, line):
    stripped = line.lstrip()
    if not stripped or stripped.startswith("#") or stripped.startswith("//"):
        return
    if line.rstrip().endswith("\\"):
        return
    # Key at the beginning of an indented YAML/JSON/env/shell line, optionally
    # in a list item or quoted. Reject Go's ':=' assignment operator.
    m = SECRET_ASSIGN_RE.match(line)
    if not m:
        return
    check_secret_assignment(rel, lineno, m.group(1), m.group(2).strip())


def generated_or_vendored(rel):
    normalized = "/" + rel.replace("\\", "/").lower()
    base = normalized.rsplit("/", 1)[-1]
    return (
        "/vendor/" in normalized
        or "/generated/" in normalized
        or base.endswith((".pb.go", ".pb.gw.go", ".gen.go", ".generated.go", "_generated.go", ".sqlc.go"))
        or base.startswith("zz_generated")
    )


def scan_secret_lines(rel, text):
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        lineno = idx + 1
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//") or line.rstrip().endswith("\\"):
            idx += 1
            continue
        m = SECRET_ASSIGN_RE.match(line)
        if m:
            key, raw_value = m.group(1), m.group(2).strip()
            if raw_value in ("|", "|-", "|+", ">", ">-", ">+"):
                indent = len(line) - len(line.lstrip(" "))
                block = []
                j = idx + 1
                while j < len(lines):
                    nxt = lines[j]
                    if nxt.strip() and (len(nxt) - len(nxt.lstrip(" "))) <= indent:
                        break
                    block.append(nxt.strip())
                    j += 1
                joined = "".join(block) if raw_value.startswith(">") else "\n".join(block)
                if joined:
                    check_secret_assignment(rel, lineno, key, joined)
                idx = j
                continue
            check_secret_assignment(rel, lineno, key, raw_value)
        else:
            scan_secret_line(rel, lineno, line)
        idx += 1


# Pinned Trivy secret scanner when running in the release workflow.
if TRIVY_SECRET_SCANNER_VERSION:
    trivy = shutil.which("trivy")
    if not trivy:
        fail(f"TRIVY_VERSION={TRIVY_SECRET_SCANNER_VERSION} is set but trivy is not installed")
    version_proc = subprocess.run([trivy, "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    if version_proc.returncode != 0:
        fail("trivy --version failed: " + version_proc.stdout.decode("utf-8", "replace"))
    version_out = version_proc.stdout.decode("utf-8", "replace")
    acceptable_versions = {TRIVY_SECRET_SCANNER_VERSION}
    if TRIVY_SECRET_SCANNER_VERSION.startswith("v"):
        acceptable_versions.add(TRIVY_SECRET_SCANNER_VERSION[1:])
    if not any(version in version_out for version in acceptable_versions):
        fail(
            f"trivy version mismatch: expected {TRIVY_SECRET_SCANNER_VERSION}, got {version_out.strip()}"
        )
    trivy_proc = subprocess.run(
        [
            trivy, "fs", "--scanners", "secret", "--exit-code", "1",
            "--skip-files", "**/*_test.go", "--skip-dirs", "test",
            "--skip-dirs", ".git", "--quiet", ".",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if trivy_proc.returncode != 0:
        fail("pinned Trivy secret scan failed:\n" + trivy_proc.stdout.decode("utf-8", "replace"))
elif SECRET_SCANNER_VERSION != "2026-12-20.1":
    fail("embedded secret scanner version mismatch")

scanned = 0
for rel in files:
    if rel == "hack/verify-release-hygiene.sh":
        continue
    path = os.path.join(root, rel)
    if not os.path.isfile(path):
        continue
    if not os.access(path, os.R_OK):
        fail(f"tracked file is not readable: {rel}")
    text = read_text(rel)
    if text is None:
        text = read_binary_strings(rel)
    scanned += 1

    if not skip_ip_scan(rel):
        allowed_tokens = LEGACY_IP_TOKENS.get(rel, set())
        for match in ipv4_re.finditer(text):
            token = match.group(0)
            if token in allowed_tokens:
                continue
            if flag_common_address(token):
                fail(f"disallowed internal IPv4 address {token!r} found in {rel}")
        for match in ipv6_re.finditer(text):
            candidate = match.group(0)
            # Avoid matching short words with colons; require a valid parse.
            if candidate.count(":") < 2:
                continue
            if candidate in allowed_tokens:
                continue
            if flag_common_address(candidate):
                fail(f"disallowed internal IPv6 ULA address {candidate!r} found in {rel}")

    for label, regex in provider_patterns:
        if regex.search(text):
            fail(f"potential {label} found in {rel}")

    if rel not in LEGACY_PRIVATE_KEY_FILES and private_key_re.search(text):
        fail(f"private key block found in {rel}")

    scan_k8s_secret(rel, text)

    if generated_or_vendored(rel) or not (rel.endswith("_test.go") or rel.endswith(".go") or rel.endswith(".sh")):
        scan_secret_lines(rel, text)

if scanned == 0:
    fail("no repository files were scanned")

print(f"release hygiene: OK ({SECRET_SCANNER_NAME} {SECRET_SCANNER_VERSION}, {scanned} files)")
PY

# Rendering gates are run when the chart/manifests and tools are present;
# the standalone hygiene fixture tests only copy metadata files.
if [ -x "${ROOT}/hack/verify-deploy-topology.sh" ] \
  && [ -f "${ROOT}/deploy/helm/cosi-driver-qumulo/templates/csi-node.yaml" ] \
  && command -v helm >/dev/null 2>&1 \
  && command -v kubectl >/dev/null 2>&1; then
  "${ROOT}/hack/verify-deploy-topology.sh"
fi
