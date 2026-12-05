# Security Policy

## Supported Versions & Lifecycle

Adarga follows Semantic Versioning (`vMAJOR.MINOR.PATCH`). Security patches are backported and released for the latest minor version on `main`. Previous minor versions receive no further security updates once a newer minor release is published, and users should upgrade promptly via signed binaries or `adarga update`.

| Version | Supported | Security Updates |
| ------- | --------- | ---------------- |
| `v2.6.x` / `main` | Yes | Active (critical fixes within 48h target) |
| `<= v2.5.x` | No | End-of-life — upgrade to latest `v2.6.x` |

## Reporting a Vulnerability

If you discover a security vulnerability in Adarga (including eBPF verifier/bounds issues, firewall bypasses, whitelist bypasses, privilege escalation over the local control socket, Fleet Hub RBAC/SSE/PCAP flaws, or self-updater verification flaws), please report it privately rather than opening a public issue.

- **Preferred channel:** GitHub Private Vulnerability Reporting under **Security -> Advisories -> Report a vulnerability**.
- **Direct security contact:** `security@hybridmarket.org`

Please include:

1. A clear description of the vulnerability and its impact.
2. Steps to reproduce, proof-of-concept input, or packet capture if applicable.
3. Kernel version, distribution, firewall backend (`nftables` / `iptables+ipset`), and capture mode (`xdp_native` / `xdp_generic` / `af_packet_tpacket_v3`).

We commit to acknowledging vulnerability reports within **48 hours** and publishing a remediation timeline after triage.

## Built-In Safety Invariants

Adarga treats operator safety as a security boundary:

- Every kernel ban and XDP drop filter carries a mandatory kernel-enforced TTL (fail-open).
- Whitelist prefixes are enforced both in userspace (`firewall.Guard`) and directly inside kernel allow sets (`adarga_allow_v4` / `adarga_allow_v6`) at the top of every Adarga chain.
- Mutating local control API commands execute exclusively over `/run/adarga/adarga.sock` (`0600`, `root`, `SO_PEERCRED` verified).
- Fleet Hub authentication uses constant-time comparison (`crypto/subtle.ConstantTimeCompare`), strictly separates Admin/Operator and Read-Only Viewer roles, and never accepts tokens in query strings.
- Adarga operates strictly within owned tables/chains/sets and never modifies foreign firewall rules.
- Emergency rollback (`adarga panic`) works both online and offline and persists a disabled state across restarts until explicit `adarga resume`.
- Full threat model and attack-surface analysis: [docs/threat-model.md](../docs/threat-model.md).
