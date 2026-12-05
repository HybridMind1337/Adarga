# Adarga Threat Model & Attack Surface Analysis

This document summarizes Adarga's trust boundaries, threat model (STRIDE), and concrete mitigations across the Linux VPS agent (`adarga`), embedded eBPF/XDP programs (`bpf/`), Multi-VPS Fleet Hub (`adarga hub`), and embedded SOC Web Dashboard (`web/`).

---

## 1. System Assets & Trust Boundaries

| Boundary | Components | Trust Level |
| --- | --- | --- |
| **Untrusted Wire** | Ingress/egress packets on public NIC (`eth0`/`ens3`), game servers, HTTP/SSH services | Completely untrusted (spoofed source IPs, malformed payloads, amplification floods) |
| **Kernel Datapath** | eBPF XDP ingress (`adarga_xdp.c`), TC egress (`adarga_tc_egress.c`), `nftables` / `iptables+ipset` | High privilege; bounded by Linux eBPF verifier & `firewall.Guard` invariants |
| **Local Control Plane** | `/run/adarga/adarga.sock` (`0600`, `root`, `SO_PEERCRED`), `127.0.0.1:9477` read-only Prometheus | Local root operator only for mutations |
| **Fleet Control Plane** | `adarga hub` HTTP API (`/api/v1/*`), SSE stream (`/api/v1/events`), embedded Next.js UI | Authenticated via TLS + Bearer tokens (Admin/Named Operators vs Read-Only Viewer) |
| **Release Supply Chain** | GitHub Releases, GoReleaser, `adarga update` self-updater | Cryptographically verified via minisign Ed25519 + SHA-256 + SLSA Provenance |

---

## 2. STRIDE Analysis & Mitigations

### Spoofing & Self-DoS (Weaponizing Auto-Mitigation)
- **Threat:** Attacker spoofs source IP of an admin workstation, gateway, or connected game player to trick Adarga into banning legitimate users or locking out SSH.
- **Mitigations:**
  - `firewall.Guard` + kernel allow sets (`adarga_allow_v4` / `adarga_allow_v6`) unconditionally protect admin sessions, host IPs, gateways, and operator whitelists.
  - Broad rules and `SYNPROXY` are unconditionally forbidden on discovered SSH ports.
  - Spoofed findings disable IPv4 `/32 -> /24` subnet expansion and trigger the ban-rate circuit breaker (`60 bans/min`).
  - Game hosts auto-enable CGNAT-safe `/32` mode (`disable_subnet_expansion`), **Active Player Shield** (bounded LRU immunity for connected players), and forbid blind port-wide UDP rate-limits.
  - Distributed UDP game query floods (`A2S_INFO/PLAYER/RULES`, `FiveM`, `RakNet`) are mitigated via narrow XDP payload-match filters that match only connectionless query headers, never connected gameplay packets.

### Tampering & Baseline Poisoning
- **Threat:** Slow-ramp traffic increases gradually poison seasonal baselines so future floods go undetected; or malicious Fleet Hub compromises inject permanent bans.
- **Mitigations:**
  - 3-layer baseline poisoning guard: freeze updates during confirmed attacks, reject statistical outliers (`> 3 * MAD`), and cap slow-ramp growth.
  - Every receiving node validates all Fleet Hub bans through its own local `firewall.Guard`, local whitelist, and `defaults.MaxRuleTTL` (24h hard ceiling).
  - Self-updater enforces minisign Ed25519 signature verification, SHA-256 checksums, and strict SemVer anti-downgrade.

### Information Disclosure & Log/Header Injection
- **Threat:** Unsanitized node names or filenames cause log forging (CWE-117), path traversal on PCAP downloads, or secret leakage in logs/URLs.
- **Mitigations:**
  - All user/node-supplied strings logged on Hub or Agent are stripped of `\r` / `\n` (`sanitizeLogField`).
  - SSE streams authenticate strictly via `Authorization: Bearer` header (never query string tokens).
  - PCAP upload/download IDs are strictly matched against `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$` and served from a bounded in-memory map (no filesystem path construction from request IDs).
  - Telegram/Webhook/Fleet errors pass through secret redaction (`logx.RedactString` + bot token scrubbing).

### Denial of Service (Agent / Hub Resource Exhaustion)
- **Threat:** Randomized spoofed IP floods exhaust agent RAM, kernel BPF maps, or Hub storage.
- **Mitigations:**
  - Kernel maps use fixed capacities (`BPF_MAP_TYPE_LRU_HASH`, `65536` talkers; `BPF_MAP_TYPE_PERCPU_HASH`, `4096` ports; rate-capped ring buffer).
  - Userspace maps (`PlayerShield`, reputation, offense history) use hard-bounded LRUs.
  - Hub bounds all collections (`MaxFleetNodes = 512`, `MaxFleetBans = 10000`, `MaxFleetIncidents = 200`, `MaxHistorySamples = 360`, `MaxHubPCAPs = 16`, `MaxHubPCAPBytes = 2 MiB`, `MaxSSEClients = 64`).
  - All kernel bans and XDP filters carry mandatory fail-open TTLs (`nftables` timeout, `ipset` timeout, `bpf_ktime_get_ns()` monotonic expiry).

### Elevation of Privilege
- **Threat:** Unprivileged local user invokes `adarga panic` or `adarga whitelist add`; or read-only SOC viewer attempts mutations.
- **Mitigations:**
  - Control socket `/run/adarga/adarga.sock` enforces `0600` permissions and `SO_PEERCRED` `UID == 0` check.
  - Hub RBAC uses `crypto/subtle.ConstantTimeCompare` and returns HTTP `403 Forbidden` on any mutation attempted with `RoleViewer`.
  - All GitHub Actions workflows default to `permissions: {}` with minimal per-job permissions and SHA-pinned actions.

---

## 3. Continuous Verification

- Static analysis: `golangci-lint` (including `gosec`), GitHub CodeQL (Go & TypeScript), `govulncheck`, `npm audit`.
- Dynamic analysis: `go test -race`, continuous Go fuzzing (`FuzzParseValveAndMinecraft`, `FuzzIntelFeedParsers`), and live Linux network-namespace integration tests executing real eBPF/XDP/TC programs through the Linux kernel verifier alongside `nftables` and `iptables+ipset`.
