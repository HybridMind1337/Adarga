<div align="center">

# ADARGA

**Autonomous, Zero-Config DDoS & Abuse Protection Agent for Linux VPS Hosts**

[![CI](https://github.com/HybridMind1337/Adarga/actions/workflows/ci.yml/badge.svg)](https://github.com/HybridMind1337/Adarga/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/HybridMind1337/Adarga?sort=semver&color=blue)](https://github.com/HybridMind1337/Adarga/releases)
[![CodeQL](https://github.com/HybridMind1337/Adarga/actions/workflows/codeql.yml/badge.svg)](https://github.com/HybridMind1337/Adarga/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/HybridMind1337/Adarga/badge)](https://scorecard.dev/viewer/?uri=github.com/HybridMind1337/Adarga)
[![GHCR](https://img.shields.io/badge/GHCR-adarga--build-2496ED?style=flat&logo=docker&logoColor=white)](https://github.com/HybridMind1337/Adarga/pkgs/container/adarga-build)
[![Go Version](https://img.shields.io/badge/Go-1.26.11-00ADD8?style=flat&logo=go&logoColor=white)](https://go.dev/)
[![CGO](https://img.shields.io/badge/CGO__ENABLED-0-2ea44f?style=flat)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20amd64%20%7C%20arm64-333333?style=flat&logo=linux&logoColor=white)](#)
[![Kernel](https://img.shields.io/badge/eBPF-XDP%20%2B%20TCX%2Fclsact-orange?style=flat)](#)
[![Firewall](https://img.shields.io/badge/Firewall-nftables%20%7C%20iptables%2Bipset-blue?style=flat)](#)
[![License](https://img.shields.io/badge/License-Apache%202.0-lightgrey?style=flat)](LICENSE)

</div>

---

## Overview

**Adarga** is a self-contained, single-binary (`CGO_ENABLED=0`) network security agent engineered to protect production Linux VPS hosts — including game servers (GoldSrc, Source Engine, Minecraft), Docker/Pterodactyl Wings workloads, and web/panel services — from volumetric DDoS, protocol floods, port scans, and outbound compromise abuse.

Adarga requires no manual threshold tuning or rule authoring. At startup it discovers the host environment, attaches kernel-aggregated eBPF telemetry (with a zero-CGO pure-Go `TPACKET_V3` fallback), learns per-service seasonal traffic baselines resistant to poisoning, extracts narrow XDP drop signatures for spoofed floods, and enforces fail-open kernel rules without touching foreign Docker or UFW chains.

---

## Core Capabilities

| Layer | Implementation | Key Properties |
| --- | --- | --- |
| **Zero-Config Discovery** | OS, kernel, virtualization, NIC link speed, listening sockets, Docker/Pterodactyl containers, logs, active SSH admin sessions | Parallel bounded protocol probes (`A2S_INFO`, Minecraft SLP, HTTP, SSH); strictly read-only (`GET`-only) Docker Unix socket client; `adarga doctor` kernel & sysctl diagnostics |
| **Kernel-Aggregated Capture** | Embedded XDP ingress + TC egress (`TCX` on kernels >= 6.6, `clsact` fallback) + pure-Go `AF_PACKET TPACKET_V3` fallback | Per-CPU kernel counters, bounded `BPF_MAP_TYPE_LRU_HASH` talkers, rate-capped `BPF_MAP_TYPE_RINGBUF` sampling, zero CGO (`libpcap` not required) |
| **Adaptive Baseline & Reputation** | Hierarchical seasonal model (`global` -> `24h` -> `168h`), O(1)-memory P² quantiles + streaming MAD + EWMA | 3-layer baseline poisoning guard (attack freeze, outlier rejection, slow-ramp growth cap); bounded-LRU reputation created **only** after proven TCP (`conntrack ASSURED`) or game challenge handshakes |
| **L3/L4, Game & Signature Engine** | Volumetric, NIC uplink over-capacity, TCP SYN, UDP/amplification, ICMP, GoldSrc/Source A2S, Minecraft, FiveM, RakNet (Bedrock/Rust), WireGuard handshake floods, conntrack exhaustion, port scan | Automatic statistical `offset + value + mask` XDP signature extraction gated at >= 80% attack recall and <= 1% baseline false-positive rate |
| **Log, Journald & Host Detection** | SSH brute force (auth.log + zero-CGO native `journald` stream), web login brute force, L7 HTTP flood (per-IP, per-URL, per-User-Agent), trusted CDN real-IP resolution, host integrity & egress abuse | Rotation-safe log tailer + `journalctl --output=json` streaming, Cloudflare-verified XFF parsing + optional Cloudflare API Under Attack Mode auto-escalation with fail-open TTL, host integrity & outbound SMTP/scan detection |
| **Container-Safe Firewall** | `nftables` (`table inet adarga`) and `iptables + ipset` (`hash:net timeout`) | Pre-DNAT `raw PREROUTING (-300)` ingress + `FORWARD`/`OUTPUT` egress (protects both host and DNAT'd Docker/Pterodactyl containers); two-stage host & container `SYNPROXY` |
| **Escalation & Safety Guard** | 6-level escalation ladder (`0` observe -> `5` over-capacity), ban-rate circuit breaker, IPv6 `/64` normalization, non-spoofed `/24` consolidation | Every rule validated by `firewall.Guard` + kernel allow sets (`adarga_allow_v4/v6`); persistent `panic` / `resume` state across restarts |
| **Threat Intel, GeoIP & Forensics** | Spamhaus DROP v4/v6 JSON, FireHOL level1, public-NIC-only bogons, Tor exit flag, pure-Go local MaxMind `.mmdb` GeoIP/ASN reader, optional TCP-only AbuseIPDB, PCAP ring dump | Whitelist and local/Docker subnets always override feeds; offline `bbolt` cache; 256 MiB disk-rotated Wireshark `.pcap` dumps + incident timelines (TTD/TTM) + ready-to-import Grafana dashboard (`deploy/grafana-dashboard.json`) |
| **Discord Components V2 & Signed Updates** | Multi-channel (`critical`/`warning`/`info`) Discord Components V2 cards, ban aggregation, persistent `bbolt` critical queue, HTTP 429 `Retry-After`, minisign Ed25519 self-updater | Zero lost critical alerts across restarts; strict SemVer anti-downgrade; atomic binary swap + paired binary and pre-migration DB rollback; Sigstore Cosign + SLSA provenance |
| **Multi-VPS Fleet Hub & SOC UI** | Built-in `adarga hub` coordinator, embedded zero-dependency dark SOC Web Dashboard, Bearer-authenticated cross-VPS banlist sync & remote panic/resume | Shared TTL-bounded bans across multiple VPS nodes while every receiving node strictly enforces its own local `firewall.Guard`, local whitelist, and fail-open kernel TTLs |

---

## Non-Negotiable Safety Invariants

| # | Invariant | Enforcement Mechanism |
| --- | --- | --- |
| **1** | **Whitelist is never banned** | Enforced in userspace (`bart` radix trie + `firewall.Guard` rejecting overlapping supernets) and directly inside kernel allow sets (`adarga_allow_v4` / `adarga_allow_v6`) placed at the top of every Adarga chain |
| **2** | **No SSH lockout** | Port-wide drops, broad CIDR bans, rate limits, and `SYNPROXY` are unconditionally rejected on discovered SSH ports; active admin sessions are auto-whitelisted and persisted across reboots |
| **3** | **Fail-open kernel TTLs** | Every firewall ban (`nftables` set timeout, `ipset timeout`) and XDP drop filter (`bpf_ktime_get_ns()` `CLOCK_MONOTONIC` deadline) expires automatically in kernel even if the agent crashes or hangs |
| **4** | **Bounded memory & ban circuit breaker** | Every per-IP structure uses a hard-capped LRU; ban rate is token-bucket limited (switching to port-scoped shield mode under spoofed floods); IPv4 `/32 -> /24` expansion is forbidden on spoofed findings |
| **5** | **Instant online & offline panic** | `adarga panic` flushes all Adarga-owned rules immediately (online via Unix socket or offline directly against kernel backends) and persists `disabled=true` across restarts until explicit `adarga resume` |
| **6** | **Full explainability** | Every mitigation decision is persisted with detector ID, observed value, seasonal baseline, MAD, threshold, confidence, and reason |
| **7** | **Strict ownership isolation** | Adarga operates exclusively inside owned tables, chains, and sets (`inet adarga`, `ADARGA_*`, `adarga_*`) and never alters foreign Docker, UFW, or operator rules |

---

## Architecture Highlights

- **Single Static Binary with Committed BPF Artifacts:** eBPF C programs are compiled with `clang` and embedded via `bpf2go`. Normal Go builds (`CGO_ENABLED=0`) require no `clang` or C toolchain, while `make bpf-check` verifies C-to-artifact parity in CI.
- **Privileged Control Boundary:** All mutating operator commands (`ban`, `unban`, `whitelist`, `panic`, `resume`, `update`) communicate exclusively over a root-owned Unix domain socket (`/run/adarga/adarga.sock`, `0600`, `SO_PEERCRED` verified). Loopback TCP (`127.0.0.1:9477`) is reserved strictly for read-only Prometheus metrics.
- **Resilient State Persistence:** Embedded `bbolt` database with lock timeouts, versioned forward migrations, and automatic free-space-checked pre-migration snapshots for safe rollbacks.

Detailed documentation:
- Architecture & interface contracts: [docs/architecture.md](docs/architecture.md)
- Operator Runbook (EN): [docs/runbook.md](docs/runbook.md)
- Quickstart Guide (BG): [docs/quickstart-bg.md](docs/quickstart-bg.md)
- External Heartbeat / Dead Man's Switch: [docs/heartbeat.md](docs/heartbeat.md)

---

## Installation & Releases

Pre-built static binaries (`linux/amd64`, `linux/arm64`), Debian/Ubuntu (`.deb`), RHEL/Rocky/Fedora (`.rpm`), Alpine (`.apk`) packages, SPDX SBOMs, SHA-256 checksums, and SLSA Build Provenance attestations are published automatically to [GitHub Releases](https://github.com/HybridMind1337/Adarga/releases).

```bash
# Debian / Ubuntu (.deb)
curl -fsSLO https://github.com/HybridMind1337/Adarga/releases/latest/download/adarga_1.0.0_linux_amd64.deb
sudo dpkg -i adarga_1.0.0_linux_amd64.deb
sudo adarga install
sudo systemctl enable --now adarga.service

# Verify SLSA Build Provenance via GitHub CLI
gh attestation verify adarga_1.0.0_linux_amd64.deb --repo HybridMind1337/Adarga
```

The reproducible build and CI toolchain container (`Go 1.26.11`, `clang`, `libbpf`, `golangci-lint`, `nftables`, `iptables`, `ipset`) is published automatically to GitHub Container Registry:

```bash
docker pull ghcr.io/hybridmind1337/adarga-build:latest
```

---

## Operator CLI Quick Reference

```bash
# Install on a Linux VPS (hardened systemd unit, logrotate, active SSH admin lock-in)
sudo ./deploy/install.sh ./bin/adarga

# Inspect live daemon status, host diagnostics, discovered environment, and recent incidents
adarga status
adarga doctor
adarga discover
adarga incidents

# Start the Multi-VPS Fleet Hub and embedded SOC Web Dashboard
ADARGA_FLEET_TOKEN="<strong-random-token>" adarga hub --listen 0.0.0.0:9478

# Temporarily ban an IP or CIDR (ingress or egress; IPv6 automatically normalized to minimum /64)
adarga ban 198.51.100.42 --ttl 15m --direction ingress --reason "confirmed abuse"
adarga unban 198.51.100.42
adarga bans

# Manage protected whitelist entries (last admin_session entry cannot be removed)
adarga whitelist list
adarga whitelist add 203.0.113.10/32 --reason "office bastion"
adarga whitelist remove 203.0.113.10/32

# Verify Discord webhook delivery and check for signed updates
adarga notify test
adarga update

# Emergency rollback (works online via daemon socket or offline directly against kernel)
adarga panic
adarga resume

# Build metadata
adarga version
```

---

## Building & Verification

Adarga ships with a digest-pinned reproducible Docker build environment (`build/Dockerfile`) containing Go `1.26.11`, `clang`, `libbpf-dev`, `golangci-lint`, `govulncheck`, `nftables`, `iptables`, and `ipset`.

```bash
# Build static zero-CGO Linux binary
make build

# Verify committed bpf2go objects match C sources
make bpf-check

# Run formatting, strict lint (39 linters), and vulnerability scan
make fmt-check
make lint
make vuln

# Run unit tests with race detector inside unprivileged Linux container
make test-linux

# Run live Linux network-namespace integration tests (XDP, TCX, TPACKET_V3, nftables, iptables+ipset)
make test-integration
```

---

## Honest Operational Boundaries

- **Volumetric saturation beyond uplink capacity:** No host-based agent can drop packets that have already saturated the VPS network uplink before arriving at the NIC. Adarga detects saturation early (>= 90% of detected link speed) and escalates to Level 5 (upstream scrubbing / BGP null-route advisory).
- **XDP driver support under virtualization:** On KVM (`virtio_net`, `ixgbe`, etc.), native XDP availability depends on the hypervisor NIC queue configuration. Adarga probes `native -> generic -> AF_PACKET TPACKET_V3` once at startup and reports the active mode transparently.
- **OpenVZ / unprivileged LXC containers:** eBPF/XDP is unavailable without kernel BPF support; Adarga falls back cleanly to firewall-based mitigation (`nftables` / `iptables+ipset`) or explicit `observe-only` mode when no kernel firewall backend is available.
- **Automation vs. false positives:** Full automation inherently carries false-positive risk on unusual legitimate traffic spikes; Adarga mitigates this via gradual confidence-gated activation, proven-player handshakes, kernel-enforced fail-open TTLs, and instant `adarga panic`.

---

## License

Licensed under the [Apache License 2.0](LICENSE).
