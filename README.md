<div align="center">

# ADARGA

**Autonomous, Zero-Config DDoS & Abuse Protection Agent, Multi-VPS Fleet Hub, and Embedded SOC Dashboard for Linux Hosts**

[![CI](https://github.com/HybridMind1337/Adarga/actions/workflows/ci.yml/badge.svg)](https://github.com/HybridMind1337/Adarga/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/HybridMind1337/Adarga?sort=semver&color=blue)](https://github.com/HybridMind1337/Adarga/releases)
[![CodeQL](https://github.com/HybridMind1337/Adarga/actions/workflows/codeql.yml/badge.svg)](https://github.com/HybridMind1337/Adarga/actions/workflows/codeql.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17527/badge)](https://www.bestpractices.dev/projects/17527)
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

**Adarga** is a self-contained, single-binary (`CGO_ENABLED=0`) autonomous network security agent, Multi-VPS Fleet Hub, and embedded Next.js SOC dashboard engineered for production Linux VPS hosts — including high-tick multiplayer game servers (**CS 1.6 / GoldSrc / ReHLDS, CS2, Rust, Minecraft Java & Bedrock, World of Warcraft, FiveM**), **Docker / Pterodactyl Wings** nodes, and web/panel infrastructure.

Adarga requires no manual threshold tuning or rule authoring. At startup it discovers the host OS, virtualization driver, NIC link speed, running services, containers, and game workloads; attaches kernel-aggregated eBPF telemetry (automatically choosing KVM-safe `xdp_generic` on virtualized game hosts to prevent RX queue reset drops, with a pure-Go `AF_PACKET TPACKET_V3` fallback); learns poisoning-resistant seasonal baselines per host and per port; shields active legitimate players; and enforces fail-open kernel rules without ever modifying foreign Docker or UFW chains.

---

## Architecture & Fleet Topology

```mermaid
flowchart TB
    Internet["Internet Traffic (Players, Clients, Volumetric & Protocol Floods)"]

    subgraph VPS["Protected Linux VPS Node (adarga)"]
        direction TB
        Capture["Kernel Capture Layer (eBPF XDP Ingress + TCX/clsact Egress / TPACKET_V3)"]
        Discovery["Zero-Config Auto-Discovery (OS, KVM NIC Driver, Services, Docker/Pterodactyl, Game Workloads)"]
        Detect["Detection & Baseline Engine (Seasonal P2/MAD, L3/L4, Game Floods, L7 Logs/journald, XDP Sig Extractor)"]
        Shield["Safety Gates (Whitelist Trie, SSH Guard, Game Port Guard, Active Player Shield, CGNAT /32 Guard)"]
        FW["Container-Safe Kernel Firewall (nftables inet adarga / iptables+ipset + Mandatory Kernel TTLs)"]
        LocalAPI["Local Control & Metrics (/run/adarga/adarga.sock SO_PEERCRED + 127.0.0.1:9477 /metrics)"]

        Capture --> Detect
        Discovery --> Capture
        Discovery --> Detect
        Discovery --> Shield
        Detect --> Shield
        Shield --> FW
        FW --> LocalAPI
    end

    subgraph Hub["Multi-VPS Fleet Hub (adarga hub)"]
        direction TB
        SyncAPI["Fleet Sync & RBAC API (Operator + Read-Only Viewer Bearer Tokens)"]
        SOC["Embedded Next.js SOC Dashboard (Live Nodes, Sparklines, Geo/ASN, Audit Log, Ctrl+K, Observe Toggle)"]
        DMS["Dead Man's Switch Monitor (Offline / Recovery Detection)"]
        SyncAPI --- SOC
        SyncAPI --- DMS
    end

    Discord["Discord Components V2 Alerts (Critical / Warning / Info)"]
    Grafana["Prometheus & Grafana (deploy/grafana-dashboard.json)"]

    Internet --> Capture
    Internet --> FW
    VPS <-->|"HTTPS Bearer Sync (Shared Bans, Global Whitelist, Remote Observe / Panic / Update)"| SyncAPI
    DMS --> Discord
    VPS --> Discord
    LocalAPI --> Grafana
```

---

## Mitigation & Game-Safety Pipeline

```mermaid
flowchart LR
    Pkt["Live Telemetry (Per-CPU XDP/TC Maps + Logs + journald)"]
    Base["Adaptive Baseline & Workload Scaling (Global / 24h / 168h + Dynamic Multi-Game Floors)"]
    Conf{"Cold-Start Mature & High Confidence?"}
    Obs["Level 0: Observe Only (Record Telemetry, Zero Drops)"]
    Gates{"Safety Invariants Check"}
    Allow["Pass Unmodified (Whitelisted / SSH / Active Player Shield / Protected Port)"]
    Enforce["Kernel Enforcement (Single-IP /32 or IPv6 /64 Ban, XDP Sig Drop, TCP SYNPROXY)"]
    TTL["Mandatory Kernel TTL (nftables timeout / ipset timeout / bpf_ktime_get_ns)"]
    Expire["Automatic Fail-Open Expiry (Survives Agent Crash)"]

    Pkt --> Base
    Base --> Conf
    Conf -->|"No (Learning / Low Confidence)"| Obs
    Conf -->|"Yes"| Gates
    Gates -->|"Protected Target"| Allow
    Gates -->|"Verified Attacker"| Enforce
    Enforce --> TTL
    TTL --> Expire
```

---

## Core Capabilities

| Layer | Implementation | Key Properties |
| --- | --- | --- |
| **Zero-Config & Multi-Game Discovery** | OS, kernel, KVM/virtio NIC driver, link speed, listening sockets, Docker/Pterodactyl containers, logs, active SSH sessions | Parallel bounded protocol probes (`A2S_INFO`, Minecraft SLP, HTTP, SSH); auto-detects **CS 1.6, CS2, Rust, Minecraft Java/Bedrock, WoW, FiveM, Pterodactyl** and dynamically scales host & per-port PPS/SYN floors; `adarga doctor` diagnostics |
| **Zero-Drop KVM & Kernel Capture** | Embedded XDP ingress + TC egress (`TCX` on kernels >= 6.6, `clsact` fallback) + pure-Go `AF_PACKET TPACKET_V3` fallback | Automatically selects `xdp_generic` (SKB) on virtualized NICs (`virtio_net`, `hv_netvsc`, `vmxnet3`, `xen_netfront`) running game servers to avoid 0.5-2s native XDP RX queue reset drops; per-CPU counters and bounded `BPF_MAP_TYPE_LRU_HASH` |
| **Active Player Shield, XDP Query Shield & GeoShield** | Bounded LRU `PlayerShield`, narrow XDP game-query drop filters (`A2S_INFO`/`A2S_PLAYER`/`A2S_RULES`, FiveM, RakNet), fail-open 1-click GeoIP/ASN Emergency Shield, `disable_subnet_expansion`, `protected_ports` | Drops distributed game query floods at XDP line rate while never affecting connected gameplay; protects normal-rate players (instant TCP / 15-tick UDP) with immediate revocation on flood (`>= 300 PPS`); auto-enables CGNAT-safe `/32` mode on game hosts |
| **Adaptive Baseline & Signature Engine** | Hierarchical seasonal model (`global` -> `24h` -> `168h`), O(1)-memory P2 quantiles + streaming MAD + EWMA | Cold-start confidence gating (stays `LevelObserve` until baseline matures); 3-layer poisoning guard; statistical `offset + value + mask` XDP signature extraction gated at >= 80% recall and <= 1% false-positive rate |
| **L3/L4, Game & L7 Detection** | Volumetric, uplink over-capacity, TCP SYN, UDP/amplification, ICMP, GoldSrc/Source A2S, Minecraft, FiveM, RakNet, WireGuard (strict 148-byte check), conntrack exhaustion, port scan, SSH (`auth.log` + zero-CGO `journald`), HTTP L7 | Rotation-safe log tailer + `journalctl --output=json` stream; Cloudflare-verified XFF real-IP extraction + optional Cloudflare API Under Attack Mode auto-escalation with fail-open TTL; host integrity & egress abuse detection |
| **Container-Safe Firewall** | `nftables` (`table inet adarga`) and `iptables + ipset` (`hash:net timeout`) | Pre-DNAT `raw PREROUTING (-300)` ingress + `FORWARD`/`OUTPUT` egress protecting both host and DNAT'd Docker/Pterodactyl containers; two-stage host & container `SYNPROXY`; unconditional ban on blind port-wide UDP rate-limits |
| **Multi-VPS Fleet Hub & SOC Dashboard** | Built-in `adarga hub` coordinator (`bbolt` persistent history/incidents/bans/whitelist/GeoShield) + embedded statically exported **Next.js 15 / React 19 / TypeScript / Tailwind v4** SOC UI (`//go:embed all:dist`) | Live SSE push stream (`LIVE SSE`), Multi-Tenant Group/Location Filter Bar, Scoped Tenant Viewer RBAC (`ADARGA_FLEET_TENANT_VIEWERS`), persisted fleet telemetry charts, `NodeDrawer` sparklines & Self-Learning telemetry, 1-click GeoIP/ASN Emergency Shield, direct Wireshark `.pcap` download, named operator audit attribution (`ADARGA_FLEET_OPERATORS`), Fleet-Wide Bulk Controls, Global Whitelist, Bulk Ban, `Ctrl+K`, Dead Man's Switch alerts, and 1-line onboarding (`adarga join --group` / `deploy/join.sh`) |
| **Upstream Level 5 Datacenter Escalation** | Hetzner Cloud Firewall API, ExaBGP RTBH FIFO pipe announcer, HMAC-SHA256 scrubbing webhook (`internal/respond/upstream.go`) | Automatically triggers on `>= 90%` uplink saturation (`CategoryOverCapacity`) and restores / withdraws routes automatically on fail-open TTL expiry |
| **Threat Intel, GeoIP & Forensics** | Spamhaus DROP v4/v6 JSON, FireHOL level1, public-NIC-only bogons, Tor exit flag, zero-dep pure-Go MaxMind `.mmdb` GeoIP/ASN reader, optional TCP-only AbuseIPDB, PCAP ring dump | Whitelist and local/Docker subnets always override feeds; offline `bbolt` cache; 256 MiB disk-rotated Wireshark `.pcap` dumps; incident timelines (TTD/TTM); ready-to-import Grafana dashboard (`deploy/grafana-dashboard.json`) |
| **Multi-Channel Alerting & Signed Updates** | Discord Components V2 (`critical`/`warning`/`info`), Telegram Bot API, HMAC-SHA256 generic JSON Webhook (`notify.MultiNotifier`), persistent `bbolt` queue, minisign Ed25519 self-updater | Zero lost critical alerts across restarts; HTTP 429 `Retry-After`; strict SemVer anti-downgrade; atomic binary swap + paired pre-migration DB rollback; SPDX SBOMs + SHA-256 checksums + SLSA Build Provenance attestations |

---

## Non-Negotiable Safety Invariants

| # | Invariant | Enforcement Mechanism |
| --- | --- | --- |
| **1** | **Whitelist is never banned** | Enforced in userspace (`bart` radix trie + `firewall.Guard` rejecting overlapping supernets) and inside kernel allow sets (`adarga_allow_v4` / `adarga_allow_v6`) at the very top of every Adarga chain |
| **2** | **No SSH lockout** | Port-wide drops, broad CIDR bans, rate limits, and `SYNPROXY` are unconditionally rejected on discovered SSH ports; active admin sessions are auto-whitelisted and persisted across reboots |
| **3** | **No multiplexed game port lockout** | Port-wide UDP rate-limits and port-wide drops/rate-limits on discovered or configured `protected_ports` game servers are unconditionally rejected by `firewall.Guard` |
| **4** | **Fail-open kernel TTLs** | Every firewall ban (`nftables` set timeout, `ipset timeout`) and XDP drop filter (`bpf_ktime_get_ns()` `CLOCK_MONOTONIC` deadline) expires automatically in kernel even if the agent crashes or hangs |
| **5** | **Bounded memory & ban circuit breaker** | Every per-IP structure (including `PlayerShield`) uses a hard-capped LRU; ban rate is token-bucket limited; IPv4 `/32 -> /24` expansion is forbidden on spoofed findings and automatically disabled on game hosts (CGNAT-safe `/32` mode) |
| **6** | **Instant online & offline panic** | `adarga panic` flushes all Adarga-owned rules immediately (online via Unix socket or offline directly against kernel backends) and persists `disabled=true` across restarts until explicit `adarga resume` |
| **7** | **Full explainability & strict isolation** | Every mitigation decision records detector ID, observed value, seasonal baseline, MAD, threshold, confidence, and reason; Adarga operates strictly inside owned tables, chains, and sets (`inet adarga`, `ADARGA_*`, `adarga_*`) |

---

## Architecture Highlights

- **Single Static Binary with Embedded BPF & SOC UI:** eBPF C programs are compiled with `clang` and embedded via `bpf2go`; the Next.js SOC dashboard (`web/`) is statically exported to `internal/fleet/dist/` and embedded via `//go:embed all:dist`. Standard Go builds (`CGO_ENABLED=0`) require no `clang`, `libpcap`, or runtime Node.js.
- **Privileged Control Boundary:** All mutating local operator commands (`ban`, `unban`, `whitelist`, `panic`, `resume`, `update`) communicate exclusively over a root-owned Unix domain socket (`/run/adarga/adarga.sock`, `0600`, `SO_PEERCRED` verified). Loopback TCP (`127.0.0.1:9477`) is reserved strictly for read-only Prometheus metrics.
- **Fleet RBAC & Constant-Time Auth:** The Fleet Hub separates full operator permissions (`ADARGA_FLEET_TOKEN`) from optional read-only viewer tokens (`ADARGA_FLEET_VIEWER_TOKEN`, HTTP `403` on mutations) using `crypto/subtle.ConstantTimeCompare`.
- **Resilient State Persistence:** Embedded `bbolt` database with lock timeouts, versioned forward migrations, and automatic free-space-checked pre-migration snapshots for safe rollbacks.

Detailed documentation:
- Architecture & interface contracts: [docs/architecture.md](docs/architecture.md)
- Production Rollout Playbook (Zeus & Thor): [docs/production-rollout-zeus-thor.md](docs/production-rollout-zeus-thor.md)
- Threat Model & Attack Surface Analysis: [docs/threat-model.md](docs/threat-model.md)
- Operator Runbook (EN): [docs/runbook.md](docs/runbook.md)
- Quickstart Guide (BG): [docs/quickstart-bg.md](docs/quickstart-bg.md)
- External Heartbeat / Dead Man's Switch: [docs/heartbeat.md](docs/heartbeat.md)
- Production Hub TLS Reverse Proxy Templates: [deploy/Caddyfile.example](deploy/Caddyfile.example) | [deploy/nginx-hub.conf.example](deploy/nginx-hub.conf.example)
- Annotated Configuration Reference: [deploy/config.example.json](deploy/config.example.json)
- Release History: [CHANGELOG.md](CHANGELOG.md)

---

## Installation & Fleet Onboarding

Pre-built static binaries (`linux/amd64`, `linux/arm64`), Debian/Ubuntu (`.deb`), RHEL/Rocky/Fedora (`.rpm`), Alpine (`.apk`) packages, SPDX SBOMs, SHA-256 checksums, and SLSA Build Provenance attestations are published automatically to [GitHub Releases](https://github.com/HybridMind1337/Adarga/releases).

### Standalone VPS Node

```bash
# Debian / Ubuntu (.deb) — replace version with latest release tag
curl -fsSLO https://github.com/HybridMind1337/Adarga/releases/download/v3.0.0/adarga_3.0.0_linux_amd64.deb
sudo dpkg -i adarga_3.0.0_linux_amd64.deb
sudo adarga install
sudo systemctl enable --now adarga.service

# Verify SLSA Build Provenance via GitHub CLI
gh attestation verify adarga_3.0.0_linux_amd64.deb --repo HybridMind1337/Adarga
```

### Multi-VPS Fleet Hub + 1-Line Node Join

```bash
# 1. On your central Hub VPS (recommended behind TLS reverse proxy such as Nginx or Caddy):
sudo systemctl enable --now adarga-hub.service
# Or run directly with operator + optional read-only viewer tokens:
ADARGA_FLEET_TOKEN="<strong-operator-token>" \
ADARGA_FLEET_VIEWER_TOKEN="<optional-readonly-token>" \
  adarga hub --listen 127.0.0.1:9478

# 2. On any protected VPS node (1-line installer + automatic fleet join):
curl -fsSL https://raw.githubusercontent.com/HybridMind1337/Adarga/main/deploy/join.sh | \
  sudo bash -s -- --hub https://soc.example.com --token "<strong-operator-token>" --name vps-game-01

# Or join an already-installed node (or detach with --leave):
sudo adarga join --hub https://soc.example.com --token "<strong-operator-token>" --name vps-game-01
sudo adarga join --leave
```

### Reproducible Build Container

```bash
docker pull ghcr.io/hybridmind1337/adarga-build:latest
```

---

## Operator CLI Quick Reference

```bash
# Inspect live daemon status, live SSH monitor, host diagnostics & kernel auto-tuning, discovery, and incidents
adarga status
adarga top
adarga doctor
sudo adarga doctor --apply-sysctl
adarga discover
adarga incidents

# Start the Multi-VPS Fleet Hub (with optional named operators and scoped tenant viewers)
ADARGA_FLEET_TOKEN="<strong-random-token>" \
ADARGA_FLEET_OPERATORS="alice:<tok1>,bob:<tok2>" \
ADARGA_FLEET_TENANT_VIEWERS="client-bg:BG-Sofia:<tok3>" \
  adarga hub --listen 127.0.0.1:9478

# Join or detach a node from a Fleet Hub (with optional tenant/location group tag)
sudo adarga join --hub https://soc.example.com --token "<strong-random-token>" --name vps-01 --group BG-Sofia
sudo adarga join --leave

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
# Rebuild the embedded Next.js SOC Web Dashboard (exports into internal/fleet/dist/)
make web

# Build static zero-CGO Linux binary
make build

# Verify committed bpf2go objects match C sources
make bpf-check

# Run formatting, strict lint, and vulnerability scan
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

- **Volumetric saturation beyond uplink capacity:** No host-based agent can drop packets that have already saturated the VPS network uplink before arriving at the NIC. Adarga detects saturation early (>= 90% of detected link speed) and escalates to Level 5 via optional Hetzner Cloud Firewall API, ExaBGP RTBH pipe announcements, or HMAC-SHA256 scrubbing webhooks with automatic fail-open TTL recovery.
- **XDP driver support under virtualization:** On KVM (`virtio_net`, `ixgbe`, etc.), native XDP availability and RX queue reset behavior depend on the hypervisor NIC configuration. Adarga automatically selects `xdp_generic` on virtualized game hosts for zero-drop attachment, and otherwise probes `native -> generic -> AF_PACKET TPACKET_V3` once at startup and reports the active mode transparently in `adarga doctor` and the SOC dashboard.
- **OpenVZ / unprivileged LXC containers:** eBPF/XDP is unavailable without kernel BPF support; Adarga falls back cleanly to firewall-based mitigation (`nftables` / `iptables+ipset`) or explicit `observe-only` mode when no kernel firewall backend is available.
- **Automation vs. false positives:** Full automation inherently carries false-positive risk on unusual legitimate traffic spikes; Adarga mitigates this via cold-start baseline maturation gating, dynamic multi-game floor scaling, Active Player Shield, CGNAT-safe `/32` mode, kernel-enforced fail-open TTLs, 1-click `Observe-Only` toggle, and instant `adarga panic`.

---

## License

Licensed under the [Apache License 2.0](LICENSE).
