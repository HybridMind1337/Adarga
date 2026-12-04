# Reproducible build, eBPF compilation, lint, and integration-test environment for Adarga.
# Adarga itself NEVER runs inside a container in production; it ships as a single
# static Linux binary (CGO_ENABLED=0) managed by systemd.

# Base image pinned by multi-arch OCI index digest (golang:1.26.11-bookworm).
FROM golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52

ARG GOLANGCI_LINT_VERSION=2.15.0
ARG GOFUMPT_VERSION=v0.12.0
ARG GOVULNCHECK_VERSION=v1.7.0

ENV DEBIAN_FRONTEND=noninteractive \
    CGO_ENABLED=0 \
    GOPATH=/go \
    PATH="/go/bin:/usr/local/go/bin:${PATH}"

# Base Debian Bookworm toolchain for C -> eBPF/XDP compilation (clang/LLVM/libbpf),
# race-enabled Linux unit tests (gcc/libc6-dev), and netns integration tests.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    clang \
    curl \
    gcc \
    git \
    iproute2 \
    ipset \
    iptables \
    libbpf-dev \
    libc6-dev \
    linux-libc-dev \
    llvm \
    make \
    nftables \
    pkg-config \
    procps \
    tcpdump \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf "/usr/include/$(uname -m)-linux-gnu/asm" /usr/include/asm

# Install checksum-verified prebuilt golangci-lint v2 release binary + pinned Go tools.
RUN arch="$(dpkg --print-architecture)" \
    && tarball="golangci-lint-${GOLANGCI_LINT_VERSION}-linux-${arch}.tar.gz" \
    && base="https://github.com/golangci/golangci-lint/releases/download/v${GOLANGCI_LINT_VERSION}" \
    && curl -fsSL "${base}/${tarball}" -o "/tmp/${tarball}" \
    && curl -fsSL "${base}/golangci-lint-${GOLANGCI_LINT_VERSION}-checksums.txt" -o /tmp/checksums.txt \
    && (cd /tmp && sha256sum --ignore-missing -c checksums.txt) \
    && tar -xzf "/tmp/${tarball}" -C /tmp \
    && mv "/tmp/golangci-lint-${GOLANGCI_LINT_VERSION}-linux-${arch}/golangci-lint" /go/bin/golangci-lint \
    && rm -rf "/tmp/${tarball}" /tmp/checksums.txt "/tmp/golangci-lint-${GOLANGCI_LINT_VERSION}-linux-${arch}" \
    && go install "mvdan.cc/gofumpt@${GOFUMPT_VERSION}" \
    && go install "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}"

WORKDIR /src

CMD ["make", "verify"]
