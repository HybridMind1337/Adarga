# Production Rollout Playbook: Zeus (Hub) & Thor (Game/Service VPS)

This runbook covers a zero-downtime deployment of **Adarga v3.0.0** across:
- **`Zeus`**: Central Multi-VPS Fleet Hub (`adarga-hub.service`) + Embedded Next.js SOC Dashboard behind TLS reverse proxy.
- **`Thor`** (and any additional game/web/bot VPS nodes): Protected Linux agent (`adarga.service`) hosting multiplayer game servers (CS 1.6, CS2, Rust, Minecraft, WoW, FiveM), Discord bots, Nginx/Apache, Docker/Pterodactyl, and databases.

---

## 1. Deploy Central Fleet Hub on `Zeus`

### 1.1 Install the v3.0.0 Debian/Ubuntu package

```bash
VER="3.0.0"
curl -fsSLO "https://github.com/HybridMind1337/Adarga/releases/download/v${VER}/adarga_${VER}_linux_amd64.deb"
sudo dpkg -i "adarga_${VER}_linux_amd64.deb"
adarga version
```

### 1.2 Generate strong tokens & configure `/etc/adarga/hub.env`

Generate separate cryptographically random tokens for agents/root, named operators, and optional per-group read-only tenant viewers:

```bash
sudo install -d -m 0700 /etc/adarga
cat <<EOF | sudo tee /etc/adarga/hub.env >/dev/null
ADARGA_FLEET_TOKEN=$(openssl rand -hex 32)
ADARGA_FLEET_OPERATORS=enriko:$(openssl rand -hex 32)
ADARGA_FLEET_VIEWER_TOKEN=$(openssl rand -hex 32)
# Optional scoped multi-tenant read-only viewers ("actor:group:token"):
# ADARGA_FLEET_TENANT_VIEWERS=client-bg:BG-Sofia:$(openssl rand -hex 32),client-de:DE-Falkenstein:$(openssl rand -hex 32)
ADARGA_DISCORD_CRITICAL_URL=
ADARGA_DISCORD_WARNING_URL=
ADARGA_DISCORD_INFO_URL=
ADARGA_TELEGRAM_BOT_TOKEN=
ADARGA_TELEGRAM_CHAT_ID=
EOF
sudo chmod 0600 /etc/adarga/hub.env
```

### 1.3 Enable `adarga-hub.service` on loopback (`127.0.0.1:9478`)

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now adarga-hub.service
sudo systemctl status adarga-hub.service --no-pager
```

### 1.4 Terminate TLS with Caddy or Nginx

Copy one of the included production templates (both enable TLS, disable proxy buffering for `/api/v1/events` SSE, and apply strict rate limiting):
- Caddy: [deploy/Caddyfile.example](../deploy/Caddyfile.example)
- Nginx: [deploy/nginx-hub.conf.example](../deploy/nginx-hub.conf.example)

Verify the Hub health endpoint:

```bash
curl -fsS https://soc.hybridmarket.org/api/v1/health
```

---

## 2. Deploy & Onboard `Thor` (Game & Service VPS)

### 2.1 Install Adarga v3.0.0 & apply recommended kernel sysctl tuning

```bash
VER="3.0.0"
curl -fsSLO "https://github.com/HybridMind1337/Adarga/releases/download/v${VER}/adarga_${VER}_linux_amd64.deb"
sudo dpkg -i "adarga_${VER}_linux_amd64.deb"

# Run diagnostics and apply DDoS/SYNPROXY/conntrack/socket-buffer sysctls:
sudo adarga doctor
sudo adarga doctor --apply-sysctl
```

### 2.2 Run zero-config install (locks in your current SSH session)

```bash
sudo adarga install
```

Verify that your admin IP is locked into the whitelist and that all game servers, Discord bots, Nginx/Apache, and containers are auto-discovered:

```bash
sudo adarga whitelist list
sudo adarga discover
```

### 2.3 Join `Thor` to `Zeus` with a Multi-Tenant Group Tag

```bash
sudo adarga join \
  --hub https://soc.hybridmarket.org \
  --token "<ADARGA_FLEET_TOKEN_FROM_ZEUS>" \
  --name thor \
  --group BG-Sofia
```

Or use the 1-line remote installer on any brand-new VPS:

```bash
curl -fsSL https://raw.githubusercontent.com/HybridMind1337/Adarga/main/deploy/join.sh | \
  sudo bash -s -- \
    --hub https://soc.hybridmarket.org \
    --token "<ADARGA_FLEET_TOKEN_FROM_ZEUS>" \
    --name vps-de-01 \
    --group DE-Falkenstein
```

### 2.4 Optional: Enable Upstream Level 5 Escalation (Hetzner / ExaBGP / Scrubbing Webhook)

If `Thor` or another edge VPS runs on Hetzner Cloud, a BGP-enabled rack with ExaBGP, or behind a scrubbing provider (OVH/Voxility/custom), add the `upstream` block to `/etc/adarga/config.json` (mode `0600`) and restart `adarga.service`:

```json
"upstream": {
  "hetzner_api_token": "",
  "hetzner_firewall_id": "",
  "hetzner_allowed_ports": ["22/tcp", "80/tcp", "443/tcp", "27015/udp"],
  "exabgp_pipe": "",
  "bgp_community": "65535:666",
  "target_prefix": "203.0.113.10/32",
  "scrub_webhook_url": "",
  "scrub_webhook_secret": "",
  "default_ttl_seconds": 900
}
```

When ingress exceeds `>= 90%` of the detected NIC link capacity (`CategoryOverCapacity`), Adarga automatically activates the configured upstream escalator and **automatically restores / withdraws** it after `default_ttl_seconds` (fail-open).

---

## 3. Live Verification & First-Hour Checks

### 3.1 Verify on `Thor` via SSH

```bash
# Quick snapshot (capture mode, self-learning maturity, player shield, warmup ports):
sudo adarga status

# Live 1-second SSH terminal monitor (Ctrl+C to exit):
sudo adarga top
```

Check that:
- `Capture`: `xdp_generic` on KVM game VPS (zero RX queue drop) or `xdp_native` on bare-metal NICs.
- `Firewall`: `nftables` (with `table inet adarga` isolated from Docker/UFW).
- `Self-Learn`: `Baseline Maturity` climbs smoothly toward `100%`, `Player Shield` counts active connected players, and `Outbound Peers` auto-learns Steam/Discord/DNS/DB peers.
- Newly started game or web ports automatically appear in `Shadow Warm` for 15 minutes before any automated banning applies to that port.

### 3.2 Verify in the `Zeus` SOC Web Dashboard

1. Open `https://soc.hybridmarket.org` and sign in with your named operator token (`ADARGA_FLEET_OPERATORS`).
2. Confirm **`LIVE SSE`** indicator is green and **`thor`** appears with its **`BG-Sofia`** group badge.
3. Click **`thor`** to open `NodeDrawer`: verify live sparkline, real Kernel Conntrack %, Auto-Scaled Workload Protection, and Autonomous Self-Learning telemetry.
4. Test **Observe-Only** toggle and **Discord/Telegram Test** notification directly from `NodeDrawer`.

---

## 4. Instant Rollback / Emergency Procedures

- **Instant local rule flush (online or offline):**
  ```bash
  sudo adarga panic
  ```
  Flushes all Adarga-owned firewall rules and XDP filters immediately and persists `disabled=true` across restarts until you run `sudo adarga resume`.
- **Instant remote fleet-wide pause:** Use **`Observe All`** in the SOC Dashboard `Fleet Nodes` tab to switch every node to non-blocking telemetry mode without losing visibility.
- **Zero-downtime rolling updates:** Once a new GitHub Release is published, click **`Update All`** in the SOC Dashboard (or run `sudo adarga update` locally) to verify the Ed25519 minisign signature and atomically swap binaries.
