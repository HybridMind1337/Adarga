# Contributing to Adarga

Thank you for your interest in contributing to Adarga.

## Development Environment

Adarga targets Linux VPS hosts and compiles as a single static binary (`CGO_ENABLED=0`) with embedded eBPF programs. A reproducible Docker toolchain image (`adarga-build:dev`) with Go `1.26.11`, `clang`, `libbpf-dev`, `golangci-lint`, `govulncheck`, `nftables`, `iptables`, and `ipset` is included in `build/Dockerfile`.

## Verification Checklist

Every pull request must pass the full verification suite:

```bash
# 1. Verify committed bpf2go artifacts match C sources
make bpf-check

# 2. Verify formatting, strict linting, and zero known vulnerabilities
make fmt-check
make lint
make vuln

# 3. Run unit tests with race detector inside Linux container
make test-linux

# 4. Run live Linux network-namespace integration tests (XDP, TC, nftables, iptables+ipset)
make test-integration

# 5. Confirm static zero-CGO Linux build
make build
```

## Engineering Standards

- **Zero CGO in production binaries:** `CGO_ENABLED=0 GOOS=linux go build ./cmd/adarga` must always succeed without `clang` or `libpcap`.
- **No magic numbers:** Initial tuning thresholds belong exclusively in `internal/defaults/` with rationale comments; protocol wire constants belong in `internal/protocol/`.
- **Bounded memory:** Every per-IP structure must have a hard capacity ceiling (LRU in Go, `BPF_MAP_TYPE_LRU_HASH` in eBPF).
- **Non-negotiable safety invariants:** Never weaken whitelist precedence, SSH lockout protection, mandatory kernel TTLs, foreign-rule isolation, or `adarga panic` behavior.
- **Explicit error handling:** Wrap errors with `%w`, propagate `context.Context`, and keep functions concise and unit-tested.
