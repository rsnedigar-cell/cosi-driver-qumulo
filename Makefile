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
# defaults, CSI tag, CSI-only render) + test/e2e unit tests. Cluster flow
# (real revoke/delete teardown, no force-finalize):
#   KIND_E2E=1 QUMULO_ENDPOINT=https://HOST QUMULO_TOKEN=... \
#   QUMULO_CA_FILE_HOST=./ca.crt make kind-e2e-cluster
kind-e2e:
	./hack/kind-e2e.sh --preflight

kind-e2e-cluster:
	./hack/kind-e2e.sh --cluster
