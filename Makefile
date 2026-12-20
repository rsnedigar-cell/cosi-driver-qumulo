IMAGE ?= ghcr.io/rsnedigar-cell/cosi-driver-qumulo
TAG ?= 0.2.0
VERSION ?= $(TAG)
GO ?= go
BIN_DIR ?= bin

.PHONY: all build build-cosi build-csi test race vet lint image integration kind-e2e kind-e2e-cluster tidy

all: vet test build

tidy:
	$(GO) mod tidy

build: build-cosi build-csi

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

build-cosi: | $(BIN_DIR)
	$(GO) build -trimpath -ldflags="-X main.version=$(VERSION)" -o $(BIN_DIR)/qumulo-cosi-driver ./cmd/qumulo-cosi-driver

build-csi: | $(BIN_DIR)
	$(GO) build -trimpath -ldflags="-X main.version=$(VERSION)" -o $(BIN_DIR)/qumulo-csi-driver ./cmd/qumulo-csi-driver

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

lint:
	golangci-lint run ./...

image:
	docker buildx build --load --platform linux/amd64 --target cosi --build-arg VERSION=$(VERSION) -t $(IMAGE):$(TAG) .
	docker buildx build --load --platform linux/amd64 --target csi --build-arg VERSION=$(VERSION) -t $(IMAGE):$(TAG)-csi .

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
