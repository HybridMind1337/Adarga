# External Heartbeat & Dead Man's Switch

## Why Adarga Cannot Report Its Own Death

Adarga can emit Discord alerts for clean shutdowns, updates, and live attacks,
but **no local agent can reliably alert when the VPS loses power, suffers a
kernel panic, is OOM-killed, or has its uplink completely blackholed**.

To detect silent agent or host failure, pair Adarga with an **external dead
man's switch** that alerts when expected check-ins stop arriving.

---

## Option 1: Healthchecks.io / Uptime Kuma Push Monitor (Recommended)

Create a Push monitor with a 5-minute period and 2-minute grace window, then
attach a lightweight systemd timer on the VPS that pings ONLY while
`adarga.service` is active and responsive:

```ini
# /etc/systemd/system/adarga-heartbeat.service
[Unit]
Description=Adarga dead-man's-switch heartbeat ping
After=network-online.target adarga.service

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'systemctl is-active --quiet adarga.service && curl -fsS -m 10 --retry 2 https://hc-ping.com/<YOUR-CHECK-UUID>'
```

```ini
# /etc/systemd/system/adarga-heartbeat.timer
[Unit]
Description=Run Adarga heartbeat ping every 2 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=2min
RandomizedDelaySec=15s

[Install]
WantedBy=timers.target
```

Enable the timer:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now adarga-heartbeat.timer
```

If the VPS freezes, its uplink is saturated, or `adarga.service` crashes,
pings stop and Healthchecks.io / Uptime Kuma sends a Discord outage alert from
outside the affected network.

---

## Option 2: External Prometheus Scrape Alert

Adarga exposes strictly read-only Prometheus metrics on `127.0.0.1:9477/metrics`
(tunnel via WireGuard/Tailscale or reverse proxy with mTLS to your external
monitoring host). Configure an Alertmanager rule:

```yaml
groups:
  - name: adarga-liveness
    rules:
      - alert: AdargaDown
        expr: up{job="adarga"} == 0
        for: 2m
        labels:
          severity: critical
        annotations:
          summary: "Adarga unreachable on {{ $labels.instance }}"
          description: "No metrics scraped from Adarga for 2 minutes (daemon crash, host down, or uplink blackhole)."
```

---

## Verifying Alert Channels

Test all configured Discord channels from the VPS at any time:

```bash
sudo adarga notify test
sudo adarga notify test --channel critical
```
