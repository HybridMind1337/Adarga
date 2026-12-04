SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c

BINARY       := adarga
BIN_DIR      := bin
CMD_PKG      := ./cmd/adarga
DOCKER_IMAGE := adarga-build:dev
MODULE       := $(shell awk '/^module / {print $$2}' go.mod)

VERSION      ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT       ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
BUILD_DATE   ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
MINISIGN_PUB ?=

LDFLAGS      := -s -w \
                -X $(MODULE)/internal/cli.Version=$(VERSION) \
                -X $(MODULE)/internal/cli.Commit=$(COMMIT) \
                -X $(MODULE)/internal/cli.BuildDate=$(BUILD_DATE) \
                -X $(MODULE)/internal/updater.ReleasePublicKey=$(MINISIGN_PUB)

GOOS         ?= linux
GOARCH       ?= amd64

.PHONY: help web bpf bpf-check build test test-linux test-integration fmt fmt-check lint vuln verify \
        docker-build-env docker-verify release clean

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-18s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

web: ## Rebuild Next.js + Tailwind CSS Fleet SOC Dashboard and sync static export into internal/fleet/dist
	cd web && npm run lint && NEXT_TELEMETRY_DISABLED=1 npm run build
	rm -rf internal/fleet/dist && cp -R web/out internal/fleet/dist

bpf: ## Regenerate committed bpf2go Go wrappers and .o objects from bpf/c/*.c (requires clang)
	@if [ -d bpf/c ] && compgen -G "bpf/c/*.c" >/dev/null; then \
		go generate ./bpf/...; \
	else \
		echo "No BPF C sources present yet; skipping bpf2go."; \
	fi

bpf-check: ## Verify committed bpf2go artifacts match bpf/c/*.c without modifying workspace
	@if [ -d bpf/c ] && compgen -G "bpf/c/*.c" >/dev/null; then \
		tmpdir=$$(mktemp -d); \
		trap 'cp -f "$$tmpdir"/* bpf/ 2>/dev/null || true; rm -rf "$$tmpdir"' EXIT; \
		cp -f bpf/*_bpf*.go bpf/*_bpf*.o "$$tmpdir"/ 2>/dev/null || true; \
		go generate ./bpf/...; \
		drift=0; \
		for f in bpf/*_bpf*.go bpf/*_bpf*.o; do \
			base=$$(basename "$$f"); \
			if [ ! -f "$$tmpdir/$$base" ] || ! cmp -s "$$f" "$$tmpdir/$$base"; then \
				echo "BPF artifact out of sync with C source: $$f"; \
				drift=1; \
			fi; \
		done; \
		for f in "$$tmpdir"/*; do \
			[ -e "$$f" ] || continue; \
			base=$$(basename "$$f"); \
			if [ ! -f "bpf/$$base" ]; then \
				echo "Stale committed BPF artifact: bpf/$$base"; \
				drift=1; \
			fi; \
		done; \
		if [ "$$drift" -ne 0 ]; then \
			echo "Run 'make bpf' and commit the updated generated files."; \
			exit 1; \
		fi; \
		echo "BPF generated artifacts match bpf/*.c."; \
	else \
		echo "No BPF C sources present yet; skipping bpf-check."; \
	fi

build: ## Build static Linux binary (CGO_ENABLED=0, uses committed bpf2go artifacts)
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) \
		go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY) $(CMD_PKG)

test: ## Run unit tests with race detector
	CGO_ENABLED=1 go test -race -count=1 ./...

test-linux: docker-build-env ## Run all unit tests inside unprivileged Linux Docker image with -race
	docker run --rm -v "$(CURDIR):/src" -v adarga-gomod:/go/pkg/mod -w /src $(DOCKER_IMAGE) bash -c \
		"CGO_ENABLED=1 go test -race -count=1 -v -coverprofile=/tmp/cover.out ./... && go tool cover -func=/tmp/cover.out"

test-integration: docker-build-env ## Run Linux netns integration tests in Docker with NET_ADMIN/NET_RAW/BPF/SYS_ADMIN
	docker run --rm --cap-add=NET_ADMIN --cap-add=NET_RAW --cap-add=BPF --cap-add=SYS_ADMIN \
		-v "$(CURDIR):/src" -v adarga-gomod:/go/pkg/mod -w /src $(DOCKER_IMAGE) bash -c \
		'if [ -d test ] && compgen -G "test/*_test.go" >/dev/null; then \
			CGO_ENABLED=1 go test -race -tags=integration -count=1 -v ./test/...; \
		else \
			echo "No integration tests present yet (test/*_test.go); skipping."; \
		fi'

fmt: ## Format Go files using golangci-lint v2 formatters (gofumpt + goimports)
	golangci-lint fmt ./...

fmt-check: ## Verify Go formatting matches golangci-lint v2 formatters
	golangci-lint fmt --diff ./...

lint: ## Run golangci-lint v2 (includes gosec, godox, mnd, errorlint, sloglint)
	golangci-lint config verify
	golangci-lint run ./...

vuln: ## Verify module checksums and scan for known vulnerabilities
	go mod verify
	govulncheck ./...

verify: fmt-check lint vuln test ## Run full verification pipeline

docker-build-env: ## Build reproducible Docker build/CI image
	docker build -f build/Dockerfile -t $(DOCKER_IMAGE) .

docker-verify: docker-build-env ## Run full verification (including bpf-check) inside Linux Docker image
	docker run --rm -v "$(CURDIR):/src" -w /src $(DOCKER_IMAGE) bash -c "make bpf-check && make verify"

release: ## Build signed release artifacts with GoReleaser
	goreleaser release --clean

clean: ## Remove build outputs and temporary files
	rm -rf $(BIN_DIR) dist coverage.txt coverage.html
