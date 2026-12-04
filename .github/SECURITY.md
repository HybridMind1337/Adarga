# Security Policy

## Supported Versions

Adarga is currently under active v1 development on the `main` branch. Security fixes are applied directly to `main` and released via signed binaries.

| Version | Supported |
| ------- | --------- |
| `main`  | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in Adarga (including eBPF verifier/bounds issues, firewall bypasses, whitelist bypasses, privilege escalation over the local control socket, or self-updater verification flaws), please report it privately rather than opening a public issue.

- **Preferred channel:** GitHub Private Vulnerability Reporting under the repository **Security -> Advisories -> Report a vulnerability** tab.
- **Direct contact:** `hybridmind1337@gmail.com`

Please include:

1. A clear description of the vulnerability and its impact.
2. Steps to reproduce, proof-of-concept input, or packet capture if applicable.
3. Kernel version, distribution, firewall backend (`nftables` / `iptables+ipset`), and capture mode (`xdp_native` / `xdp_generic` / `af_packet_tpacket_v3`).

We aim to acknowledge reports within 48 hours and provide a fix timeline after triage.

## Built-In Safety Invariants

Adarga treats operator safety as a security boundary:

- Every kernel ban and XDP drop filter carries a mandatory kernel-enforced TTL (fail-open).
- Whitelist prefixes are enforced both in userspace (`firewall.Guard`) and directly inside kernel allow sets (`adarga_allow_v4` / `adarga_allow_v6`) at the top of every Adarga chain.
- Mutating local control API commands execute exclusively over `/run/adarga/adarga.sock` (`0600`, `root`, `SO_PEERCRED` verified).
- Adarga operates strictly within owned tables/chains/sets and never modifies foreign firewall rules.
- Emergency rollback (`adarga panic`) works both online and offline and persists a disabled state across restarts until explicit `adarga resume`.
