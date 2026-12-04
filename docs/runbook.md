# Adarga Operator Runbook

## 1. Installation & Initial Verification

1. Build or download a signed static Linux release (`adarga`).
2. Connect over SSH from your primary administration IP (so Adarga locks your active session into the persistent `admin_session` whitelist).
3. Run the installer:
   ```bash
   sudo ./deploy/install.sh ./bin/adarga
   ```
4. Add your Discord webhook URLs in `/etc/adarga/config.json` (`0600`, root-only) and restart:
   ```bash
   sudo systemctl restart adarga
   sudo adarga notify test
   ```
5. Review the first Discord discovery summary:
   - Confirm active `Whitelisted Admin Sessions`.
   - Historical IPs from `auth.log` are listed under `Suggested Admin IPs` and are **not** auto-whitelisted. Approve additional admin IPs explicitly:
     ```bash
     sudo adarga whitelist add <ip>/32 --reason "secondary admin"
     ```

## 2. Daily Operations

| Command | Purpose |
| --- | --- |
| `sudo adarga status` | Inspect daemon uptime, active capture mode (`xdp_native`/`xdp_generic`/`af_packet_tpacket_v3`), firewall backend, observe-only/disabled flags, and ban counts |
| `sudo adarga discover` | Run live zero-config host, NIC, Docker/Pterodactyl container, service, and log discovery |
| `sudo adarga bans` | List active Adarga-owned kernel bans with TTL expiry and reason |
| `sudo adarga ban <ip> --ttl 15m` | Manually ban an IP or CIDR (`--direction ingress|egress`); IPv6 automatically normalized to minimum `/64` |
| `sudo adarga unban <ip>` | Remove an active ban immediately |
| `sudo adarga whitelist list` | Inspect system-protected and operator whitelist entries |
| `sudo adarga whitelist remove <ip> --confirm-admin` | Remove a stale `admin_session` entry (the last remaining admin entry can never be removed) |
| `sudo adarga incidents` | View recent incidents, peak PPS/BPS, blocked counts, and forensic `.pcap` paths |
| `sudo adarga notify test` | Test configured Discord channels (`--channel critical|warning|info|all`) |
| `sudo adarga update` | Check and apply minisign-verified releases |

## 3. Emergency Rollback (`panic` & `resume`)

If you ever suspect a false positive or want all Adarga rules removed immediately:

```bash
sudo adarga panic
```

- Works **online** (via `/run/adarga/adarga.sock`) and **offline** (directly flushing `table inet adarga` / `ADARGA_*` chains & ipsets even if the daemon is stopped or hung).
- Persists `protection_disabled=true` in `/var/lib/adarga/adarga.db` so rules stay off across restarts and reboots.
- Never touches foreign Docker, Pterodactyl, or UFW firewall rules.

Once ready to re-enable mitigation:

```bash
sudo adarga resume
```

## 4. Monitoring & Dead Man's Switch

- Scrape strictly read-only Prometheus metrics on `127.0.0.1:9477/metrics` (never exposed on public interfaces).
- Configure an external heartbeat / dead man's switch per [docs/heartbeat.md](heartbeat.md) so you are alerted if the VPS loses power or uplink completely.

## 5. Troubleshooting

- **Daemon starts in `observe_only=true`**: Check `journalctl -u adarga -n 50`. Common causes: no active admin whitelist entry persisted yet (run `sudo adarga whitelist add <your-ip>/32`), or neither `nftables` nor `iptables+ipset` is available in the container/kernel.
- **XDP falls back to `xdp_generic` or `af_packet_tpacket_v3`**: Normal on some KVM virtio NICs without multi-queue XDP or unprivileged LXC/OpenVZ containers. Mitigation remains enforced via `nftables` / `iptables+ipset`.
- **Docker/Pterodactyl traffic**: Adarga filters ingress pre-DNAT in `raw PREROUTING (-300)` by host port and egress in `FORWARD` + `OUTPUT`, keeping Docker chains intact.
