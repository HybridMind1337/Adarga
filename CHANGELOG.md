# Changelog

All notable changes to **Adarga** are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [2.6.0](https://github.com/HybridMind1337/Adarga/compare/v2.5.0...v2.6.0) (2026-12-06)


### Features

* **v2.6:** XDP game query shield, GeoShield, live SSE, Hub persistence, PCAPs, Telegram/Webhook & threat model ([4647c0a](https://github.com/HybridMind1337/Adarga/commit/4647c0aee622f4ba75a705c3b53559e9b65c97be))
* **v2.7:** wire auto PCAP/signatures/live alerts/intel, hot-path cache, fleet bulk controls & doctor sysctl ([1373fb1](https://github.com/HybridMind1337/Adarga/commit/1373fb1517ecddf654534dfd94031d5b4e81c70e))
* **v2.8:** conntrack regulars, per-port shadow warm-up, outbound peer trust, FP auto-tune & SOC telemetry ([a910a10](https://github.com/HybridMind1337/Adarga/commit/a910a103e194bb340f5bf05b7ef066823ffb0bf4))
* **v3.0.0:** Enterprise Edition (adarga top, Level 5 upstream, multi-tenant RBAC) ([a2fa4bd](https://github.com/HybridMind1337/Adarga/commit/a2fa4bd00871827c7de70f7b980b4cb926523b5c))


### Bug Fixes

* **fleet:** sanitize nodeName against log injection (CWE-117 / CodeQL [#47](https://github.com/HybridMind1337/Adarga/issues/47)) ([e1a1613](https://github.com/HybridMind1337/Adarga/commit/e1a1613b008a51aeac09caf8a335ae10ab91087d))
* **host:** require TCP SYN for egress scan & allowlist game/bot/web/db high-CPU procs ([715fc89](https://github.com/HybridMind1337/Adarga/commit/715fc898ccdbfcfcd3501bafbf26056dd7c86b34))
* **test:** align netns rate-limit test with UDP game guard & update README ([5fd86cc](https://github.com/HybridMind1337/Adarga/commit/5fd86ccb76a1a3edea6235673fbccd5535ea6f56))
* **v2.8.2:** eliminate PortScan DNS/game-browser, Web L7 visitor, SYN flood, and ShieldMode FPs ([80d85cd](https://github.com/HybridMind1337/Adarga/commit/80d85cd84c959195614cbf8c3731e37b9f568bee))
* **web:** override postcss to ^8.5.34 to resolve 4 OSV advisories ([396e028](https://github.com/HybridMind1337/Adarga/commit/396e0281b82b331ddf55ed981aba3501249c363e))

## [v3.0.0] - 2026-12-06

### Added
- **Live SSH Terminal Monitor (`adarga top`) & Enriched `adarga status`:** Added real-time 1-second terminal dashboard (`adarga top --interval 1s` / `--once`) displaying datapath mode, live ingress/egress/dropped PPS & Mbps, conntrack utilization bar, XDP filter count, Self-Learning maturity, Active Player Shield, Regulars, Outbound Peers, Shadow Warm-Up ports, and active kernel bans with live TTL countdowns.
- **Datacenter / Upstream Level 5 Escalators (`internal/respond/upstream.go`):** Automatic fail-open upstream mitigation on `CategoryOverCapacity` (`>= 90%` NIC link saturation) supporting **Hetzner Cloud Firewall API** (tightens ingress to allowlisted ports and restores original rules on TTL expiry), **ExaBGP RTBH FIFO Pipe** (`announce route <prefix> next-hop self community <comm>` + automatic `withdraw route`), and **HMAC-SHA256 Signed Scrubbing Webhooks** (`X-Adarga-Signature` activate/deactivate lifecycle for OVH/Voxility/custom scrubbing).
- **Multi-Tenant Fleet Groups & Scoped Read-Only Viewer RBAC:** Added `fleet.group` (`adarga join --group`, `deploy/join.sh --group`, `ADARGA_FLEET_GROUP`), Hub `--tenant-viewers` / `ADARGA_FLEET_TENANT_VIEWERS` (`actor:group:token` entries) enforcing strict per-group isolation across snapshots, bans, incidents, and forensic PCAP downloads (`HTTP 403` cross-tenant), plus a **Group / Location Filter Bar**, scope indicator, and group badges in the embedded Next.js SOC Dashboard.
- **Zeus & Thor Production Rollout Playbook (`docs/production-rollout-zeus-thor.md`):** Step-by-step copy-paste deployment runbook covering central Hub TLS setup, sysctl tuning, multi-tenant node onboarding, upstream Level 5 configuration, and emergency rollback.

### Fixed
- **Minecraft SYN Flood Per-IP Safety (`internal/detect/net/game.go`):** Applied `MinSingleIPSYNFloodPPS` (`40 PPS`) floor to `evalMinecraftService` source selection so legitimate Minecraft players joining during a distributed handshake flood are never swept into IP bans.

## [v2.8.2] - 2026-12-06

### Fixed
- **PortScan False-Positive Hardening (`internal/detect/net/conntrack_scan.go`):** Ignored inbound UDP replies on ephemeral local ports (`>= 32768`, e.g. Cloudflare/Google DNS `1.1.1.1`/`8.8.8.8`, NTP, Discord voice, Steam Master) and server-browser refreshes across discovered multiplayer game ports so neither DNS resolvers nor game players are ever falsely banned as port scanners.
- **Nginx/Apache Distributed L7 Visitor Protection (`internal/detect/log/web.go`):** Distributed URL and User-Agent L7 findings now only add an IP to `Sources` if that specific IP personally sent `>= 60 req/min`, preventing normal 6-req/min Chrome visitors on popular pages from ever being banned, and ignored RFC1918 internal proxy/Docker IPs.
- **SYN Flood Per-IP Floor (`internal/detect/net/syn_flood.go`):** Required `>= 40 PPS` (`MinSingleIPSYNFloodPPS`) per source before including an IP in SYN flood ban targets so normal HTTPS/Minecraft/WoW users opening 1–5 connections are never swept into bans.
- **ShieldMode & Host Integrity Safety (`internal/respond/escalate.go`, `internal/detect/host/integrity.go`):** Restricted TCP port-wide shield rate-limiting strictly to L4 `CategorySYNFlood` (never throttling Nginx/Apache L7 HTTPS traffic or host integrity advisories), made `CategoryHostCompromise`/`CategoryConntrack` strictly advisory (`LevelObserve`), and stopped allowlisted game/web/bot/db daemons from spamming repeat `new listening port` warnings.

## [v2.8.1] - 2026-12-06

### Fixed
- **Zero False-Positive Egress Scan on Game & Web Servers (`internal/detect/host/egress.go`):** Restricted `EvaluateEgressScan` strictly to pure outbound TCP SYN probes (`SYNPPS > 0`), eliminating false outbound port-scan alerts caused by outbound UDP/TCP reply traffic to 30+ connected game players or Nginx/Apache visitors on ephemeral client ports.
- **Expanded Legitimate Workload High-CPU Allowlist (`internal/detect/host/integrity.go`):** Added `RustDedicated`, `worldserver`, `authserver`, `FXServer`, `bedrock_server`, `wings`, `nginx`, `apache2`, `httpd`, `caddy`, `php-fpm`, `node`, `bun`, `python3`, `dotnet`, `mysqld`, `mariadbd`, `postgres`, and `redis-server` so legitimate game servers, Discord bots, web servers, and databases never trigger false cryptominer alerts on CPU spikes.

## [v2.8.0] - 2026-12-06

### Added
- **Live Linux Conntrack Handshake Verification & Persistent Regular Reputation:** Wired `learn.ConntrackHandshakeSource` (`ESTABLISHED + IPS_ASSURED` TCP flows) and live `learn.ReadConntrackStats()` utilization directly into the agent loop and `NodeDrawer.tsx` conntrack gauge; handshake-verified regulars accumulate persistent trust in `bbolt` and are shielded from false-positive traffic bans.
- **Per-Port Shadow Warm-Up (`learn.PortWarmupTracker`):** Newly discovered service/container ports automatically enter an isolated 15-minute shadow-learning observe window while all existing ports stay at 100% active protection.
- **Self-Healing False-Positive Feedback Loop (`learn.FeedbackAutoTuner`):** Manual operator `Unban` of an automated ban records persisted false-positive feedback for that exact `(serviceID, detector)` pair, gently relaxing its anomaly threshold (bounded at `2.0x`) without affecting any other port or detector.
- **Outbound-Initiated Peer Auto-Trust (`learn.OutboundPeerTrust`):** Automatically learns clean external peers contacted by this VPS (e.g. Steam Master, FastDL, DNS, MySQL, APIs) in a bounded LRU so replies are never mistaken for inbound floods (immediately revoked if the IP floods).
- **Autonomous Self-Learning Telemetry in SOC UI:** `NodeDrawer.tsx` now displays live Baseline Maturity %, Trusted Regulars, Trusted Outbound Peers, Active Shadow Warm-Up Ports, and Self-Healed Auto-Tune adjustments.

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
