# Changelog

All notable changes to **Adarga** are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [v2.7.0] - 2026-12-05

### Added
- **End-to-End Automated Forensics & Live Alerts (`internal/app/pipeline_v27.go`):** Confirmed `High`/`Critical` incidents now automatically record Wireshark `.pcap` dumps via `forensics.Recorder`, persist full TTD/TTM timelines to `forensics.IncidentRepository` (`adarga incidents`), auto-upload `<= 2 MiB` PCAPs to the Fleet Hub, and emit batched ban summaries + GeoIP-enriched incident alerts across Discord Components V2, Telegram, and HMAC-SHA256 Webhooks.
- **Auto XDP Statistical Signature Synthesis:** Wired `signature.StatisticalExtractor` with a bounded 512-sample clean baseline ring directly into `evaluateTick` to automatically synthesize and install narrow `offset + value + mask` XDP drop filters (`>= 80%` recall, `<= 1%` FP) for unknown/spoofed UDP floods.
- **Active Threat-Intel Enforcement (Spamhaus DROP / FireHOL):** High-rate ingress talkers (`>= 50 PPS`) matching Spamhaus DROP or FireHOL level1 now generate high-confidence mitigation findings while always respecting whitelists, local subnets, and Active Player Shield.
- **Fleet-Wide Bulk Controls & Audio Alert Chime:** Added `POST /api/v1/nodes/all/command` (`Observe All`, `Active All`, `Update All`) and an optional Web Audio critical-incident alert chime toggle in the SOC Web Dashboard.
- **Kernel Sysctl Auto-Tuner (`adarga doctor --apply-sysctl`):** Writes `/etc/sysctl.d/99-adarga.conf` and applies production DDoS, SYNPROXY, conntrack (`262144`), and game-server socket buffer tuning in one command on Linux.

### Changed
- **Hot-Path Allocation Removal:** Cached `discovery.WorkloadProfile` and `protected_ports` on inventory delta instead of recomputing per 1-second tick in `observeActiveGamePlayers`.

## [v2.6.0] - 2026-12-05

### Added
- **XDP Line-Rate Game Query Flood Shield:** Narrow, fail-open XDP payload filters (`internal/respond/game_xdp.go`) dropping distributed `A2S_INFO`, `A2S_PLAYER`, `A2S_RULES`, FiveM (`getinfo`/`getstatus`), and RakNet Unconnected Ping floods at NIC driver speed while leaving connected gameplay traffic untouched.
- **1-Click GeoIP / ASN Emergency Shield (Soft Mode):** Fleet Hub API (`/api/v1/geoshield`, `/api/v1/geoshield/disable`), SOC Dashboard control card (`GeoShieldCard.tsx`) with regional presets and fail-open TTL countdown, and agent-side enforcement that always exempts Active Player Shield, whitelists, and private networks.
- **Live SSE Telemetry Stream & Persistent Hub History:** Real-time Server-Sent Events (`/api/v1/events`) authenticated via `Authorization: Bearer` header (zero tokens in URLs), plus `bbolt` persistence of fleet incidents, aggregate PPS/Mbps telemetry history (`MaxHistorySamples = 360`), and GeoShield state across Hub restarts.
- **Named Operator Attribution:** Multi-operator token support (`--operators` / `ADARGA_FLEET_OPERATORS`, `name:token` pairs) attributing every ban, whitelist change, node command, and GeoShield action to the exact operator in the Audit Log.
- **Direct Forensic PCAP Download from SOC UI:** Bounded PCAP upload/download pipeline (`POST /api/v1/pcaps/upload`, `GET /api/v1/pcaps/{id}`, `upload_pcap` node command) with strict ID sanitization and one-click download in `IncidentsPanel` and `NodeDrawer`.
- **Telegram Bot & HMAC-SHA256 Generic Webhook Notifiers:** Multi-channel alert fan-out (`notify.MultiNotifier`) supporting Discord Components V2, Telegram Bot API (`internal/notify/telegram`), and generic signed JSON webhooks (`internal/notify/webhook`) on both agents and Fleet Hub.
- **Production Reverse Proxy Templates & Security Docs:** Ready-to-use `deploy/Caddyfile.example` and `deploy/nginx-hub.conf.example` (TLS + unbuffered SSE + rate-limiting), `docs/threat-model.md`, updated `.github/SECURITY.md` with Support/EOL policy, and continuous Go Fuzzing job in CI.

### Fixed
- Aligned Linux netns integration test (`test/firewall_integration_test.go`) with the UDP game-port safety guard (`ErrBroadRuleForbidden` on port-wide UDP rate-limits) while verifying per-IP UDP and port-wide TCP whitelist bypasses.
- Fixed CodeQL `#47` (`go/log-injection` / CWE-117) in Fleet Hub logging.
- Resolved 4 upstream `postcss` OSV advisories in `web/package-lock.json` (`npm audit` = `0 vulnerabilities`).

## [v2.5.0] - 2026-12-05

### Added
- Automatic `xdp_generic` (SKB) selection on paravirtualized KVM/Hyper-V/VMware/Xen NICs running game servers to eliminate native XDP RX queue reset packet drops.
- Bounded-LRU **Active Player Shield** (`internal/respond/players.go`) protecting connected normal-rate players with immediate revocation on flood (`>= 300 PPS`).
- Automatic CGNAT-safe `/32` mode (`disable_subnet_expansion`) on game hosts and configurable `protected_ports`.
- 1-click remote `Observe-Only / Enable Active` toggle (`observe_on` / `observe_off`) and safety badges in `NodeDrawer.tsx`.

## [v2.4.0] - 2026-12-05

### Added
- Dynamic Multi-Game Workload Auto-Discovery & Auto-Scaling (`internal/discovery/workloads.go`) for CS 1.6, CS2, Rust, Minecraft Java/Bedrock, World of Warcraft, FiveM, and Pterodactyl containers.
- Automatic scaling of host Volumetric/Egress PPS floors, per-port UDP floors, and TCP game SYN floors plus `firewall.Guard.SetGamePorts`.

## [v2.3.1] - 2026-12-05

### Fixed
- Fixed live CS 1.6 `SZ_GetSpace: overflow` false positives by gating cold-start baseline confidence, forbidding blind port-wide UDP rate-limits, adding per-port baseline learning, raising single-IP flood floor to `300 PPS`, and enforcing strict 148-byte WireGuard handshake matching.

## [v2.3.0] - 2026-12-05

### Added
- Hub Dead Man's Switch offline/recovery Discord Components V2 alerts, `NodeDrawer.tsx` per-node sparklines and remote commands, Explainability + Audit Log + CSV/JSON export, Geo/ASN Analytics, Global Fleet Whitelist, Bulk Ban, `Ctrl+K` Command Palette, and Read-Only Viewer RBAC.

## [v2.2.0] - 2026-12-05

### Added
- `adarga join` / `adarga join --leave`, 1-line VPS onboarding installer (`deploy/join.sh`), hardened `deploy/adarga-hub.service`, and interactive `ConnectGuide.tsx`.

## [v2.1.0] - 2026-12-05

### Added
- Embedded Next.js 15 + React 19 + TypeScript + Tailwind CSS v4 Fleet SOC Web Dashboard statically exported into `internal/fleet/dist/`.

## [v2.0.0] - 2026-12-05

### Added
- Multi-VPS Fleet Hub (`adarga hub`), parallel bounded service probing, `adarga doctor`, zero-dep pure-Go MaxMind `.mmdb` GeoIP/ASN reader, FiveM/RakNet/WireGuard detectors, Cloudflare API Under Attack Mode auto-escalation, zero-CGO `journald` stream, and Grafana dashboard (`deploy/grafana-dashboard.json`).
