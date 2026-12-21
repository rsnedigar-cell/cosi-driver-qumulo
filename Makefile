IMAGE ?= ghcr.io/rsnedigar-cell/cosi-driver-qumulo
TAG ?= 1.0.0
VERSION ?= $(TAG)
GO ?= go
BIN_DIR ?= bin
CHART_DIR ?= deploy/helm/cosi-driver-qumulo
CHART_DIST ?= dist
OCI_REGISTRY ?=
IMAGE_METADATA_DIR ?= $(BIN_DIR)/image-metadata

.PHONY: all build build-cosi build-csi build-doctor test race vet lint image integration kind-e2e kind-e2e-cluster tidy vulncheck helm-package-oci cve-scan release-verify handle-verify-pubkey

all: vet test build

tidy:
	$(GO) mod tidy

build: build-cosi build-csi build-doctor

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

build-cosi: | $(BIN_DIR)
	$(GO) build -trimpath -ldflags="-X main.version=$(VERSION)" -o $(BIN_DIR)/qumulo-cosi-driver ./cmd/qumulo-cosi-driver

build-csi: | $(BIN_DIR)
	$(GO) build -trimpath -ldflags="-X main.version=$(VERSION)" -o $(BIN_DIR)/qumulo-csi-driver ./cmd/qumulo-csi-driver

build-doctor: | $(BIN_DIR)
	$(GO) build -trimpath -ldflags="-X main.version=$(VERSION)" -o $(BIN_DIR)/qumulo-doctor ./cmd/qumulo-doctor

# Print the base64 (std) Ed25519 public key derived from the CSI handle signing
# key file (SHA-256 of the key bytes is the Ed25519 seed). Create the node
# verification Secret from the output:
#   make handle-verify-pubkey HANDLE_KEY_FILE=./handle.key > pubkey
#   kubectl -n <namespace> create secret generic qumulo-csi-handle-verify-pubkey --from-file=pubkey=pubkey
# This self-contained derivation matches:
#   qumulo-csi-driver --print-handle-verify-pubkey --handle-key-file=<path>
HANDLE_KEY_FILE ?=
handle-verify-pubkey:
	@test -n "$(HANDLE_KEY_FILE)" || { echo "handle-verify-pubkey: set HANDLE_KEY_FILE=<handle signing key file>" >&2; exit 1; }
	@./hack/derive-handle-verify-pubkey.sh "$(HANDLE_KEY_FILE)"

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

lint:
	golangci-lint run ./...

vulncheck:
	govulncheck ./...

image:
	mkdir -p $(IMAGE_METADATA_DIR)
	docker buildx build --load --platform linux/amd64 --target cosi --build-arg VERSION=$(VERSION) --metadata-file $(IMAGE_METADATA_DIR)/cosi.json -t $(IMAGE):$(TAG) .
	docker buildx build --load --platform linux/amd64 --target csi --build-arg VERSION=$(VERSION) --metadata-file $(IMAGE_METADATA_DIR)/csi.json -t $(IMAGE):$(TAG)-csi .
	docker buildx build --load --platform linux/amd64 --target doctor --build-arg VERSION=$(VERSION) --metadata-file $(IMAGE_METADATA_DIR)/doctor.json -t $(IMAGE)-doctor:$(TAG) .

# Package the Helm chart for an immutable semver release. Mutable labels
# (latest/dev/main or an empty value) are rejected before linting/packaging.
# Set OCI_REGISTRY (for example ghcr.io/<owner>) to push to
# oci://$(OCI_REGISTRY)/charts; omit it to package locally only.
helm-package-oci:
	@set -eu; \
	version="$(VERSION)"; \
	case "$$version" in \
	  ""|latest|dev|main|master|edge|nightly|stable|canary) \
	    echo "helm-package-oci: VERSION must be an immutable semver (got '$$version')" >&2; \
	    exit 1;; \
	esac; \
	if ! printf '%s\n' "$$version" | grep -Eq '^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$$'; then \
	  echo "helm-package-oci: VERSION '$$version' is not an immutable semver" >&2; \
	  exit 1; \
	fi; \
	version="$${version#v}"; \
	helm lint --strict $(CHART_DIR) --set qumulo.endpoint=qumulo.example.com; \
	mkdir -p $(CHART_DIST); \
	helm package $(CHART_DIR) \
	  --version "$$version" \
	  --app-version "$$version" \
	  --destination $(CHART_DIST); \
	if [ -n "$(OCI_REGISTRY)" ]; then \
	  helm push "$(CHART_DIST)/cosi-driver-qumulo-$$version.tgz" \
	    "oci://$(OCI_REGISTRY)/charts"; \
	fi

# Fail the build on fixable or unfixed HIGH/CRITICAL image vulnerabilities.
# Builds all three images once and scans the exact manifest digests emitted by
# buildx metadata (COSI, CSI, and doctor), never a mutable tag.
cve-scan: image
	@set -eu; \
	for spec in "cosi:$(IMAGE)" "csi:$(IMAGE)" "doctor:$(IMAGE)-doctor"; do \
	  target="$${spec%%:*}"; \
	  repo="$${spec#*:}"; \
	  meta="$(IMAGE_METADATA_DIR)/$$target.json"; \
	  if [ ! -s "$$meta" ]; then \
	    echo "cve-scan: missing buildx metadata $$meta (run make image)" >&2; \
	    exit 1; \
	  fi; \
	  digest="$$(awk -F'"' '/"containerimage.digest"/ { for (i = 1; i <= NF; i++) if ($$i == "containerimage.digest") { print $$(i + 2); exit } }' "$$meta")"; \
	  if ! printf '%s\n' "$$digest" | grep -Eq '^sha256:[0-9a-f]{64}$$'; then \
	    echo "cve-scan: invalid digest '$$digest' in $$meta" >&2; \
	    exit 1; \
	  fi; \
	  trivy image --exit-code 1 --severity HIGH,CRITICAL --ignore-unfixed=false "$$repo@$$digest"; \
	done

release-verify:
	./hack/verify-release-hygiene.sh

integration:
	$(GO) test -tags=integration ./test/integration

# Deployment-contract e2e. Default: render preflights (mounted CA, TLS
# defaults, Helm opt-ins + single-replica guard, CSI tag, CSI-only render,
# hack/e2e manifests) + test/e2e unit tests. Cluster flow (installs COSI
# v0.2.2, real grant/revoke/delete teardown with assert-existed checks,
# no force-finalize):
# First configure a qualified policy writer per docs/install.md.
# Export QUMULO_POLICY_IF_MATCH_VERIFIED=true only after qualification,
# or QUMULO_ALLOW_UNCONDITIONAL_POLICY_WRITES=true for an exclusive writer.
#   KIND_E2E=1 QUMULO_ENDPOINT=HOST QUMULO_TOKEN=... \
#   QUMULO_CA_FILE_HOST=./ca.crt make kind-e2e-cluster
# (QUMULO_CA_FILE_HOST optional when the REST cert is publicly trusted.)
kind-e2e:
	./hack/kind-e2e.sh --preflight

kind-e2e-cluster:
	./hack/kind-e2e.sh --cluster
