"use client";

import React, { useMemo, useState } from "react";
import {
  Check,
  Copy,
  Eye,
  EyeOff,
  FileCode2,
  Server,
  ShieldCheck,
  Terminal,
  Zap,
} from "lucide-react";

interface ConnectGuideProps {
  hubOrigin: string;
  sessionToken: string;
}

type InstallTab = "oneliner" | "existing" | "json" | "hub";

function shellQuote(val: string): string {
  return `'${val.replace(/'/g, "'\\''")}'`;
}

export function ConnectGuide({ hubOrigin, sessionToken }: ConnectGuideProps) {
  const [nodeName, setNodeName] = useState("Odin");
  const [hubURL, setHubURL] = useState(hubOrigin || "http://<HUB-IP>:9478");
  const [shareBans, setShareBans] = useState(true);
  const [embedToken, setEmbedToken] = useState(false);
  const [tab, setTab] = useState<InstallTab>("oneliner");
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const effectiveHub = hubURL.trim().replace(/\/+$/, "") || "http://<HUB-IP>:9478";
  const effectiveName = nodeName.trim() || "vps-edge-01";
  const effectiveToken = embedToken && sessionToken ? sessionToken : "<ADARGA_FLEET_TOKEN>";

  const snippets = useMemo(() => {
    const shareFlag = shareBans ? "" : " --no-share-bans";
    const oneLiner = `curl -fsSL https://raw.githubusercontent.com/HybridMind1337/Adarga/main/deploy/join.sh | \\
  sudo bash -s -- \\
    --hub ${shellQuote(effectiveHub)} \\
    --name ${shellQuote(effectiveName)} \\
    --token ${shellQuote(effectiveToken)}${shareFlag}`;

    const existingJoin = `sudo adarga join \\
  --hub ${shellQuote(effectiveHub)} \\
  --name ${shellQuote(effectiveName)} \\
  --token ${shellQuote(effectiveToken)} \\
  --share-bans=${shareBans ? "true" : "false"}`;

    const jsonCfg = JSON.stringify(
      {
        fleet: {
          hub_url: effectiveHub,
          token: effectiveToken,
          node_name: effectiveName,
          share_bans: shareBans,
          sync_interval_seconds: 15,
        },
      },
      null,
      2
    );

    const hubService = `sudo install -d -m 0700 /etc/adarga
cat <<'EOF' | sudo tee /etc/adarga/hub.env >/dev/null
ADARGA_FLEET_TOKEN=${effectiveToken}
# Optional read-only viewer token for teammates:
# ADARGA_FLEET_VIEWER_TOKEN=<viewer-secret>
# Optional Dead Man's Switch Discord webhook (alerts if any VPS goes OFFLINE):
# ADARGA_HUB_DISCORD_URL=https://discord.com/api/webhooks/...
# Optional MaxMind GeoLite2 MMDB paths:
# ADARGA_GEOIP_ASN_PATH=/etc/adarga/GeoLite2-ASN.mmdb
# ADARGA_GEOIP_COUNTRY_PATH=/etc/adarga/GeoLite2-Country.mmdb
EOF
sudo chmod 0600 /etc/adarga/hub.env
sudo systemctl enable --now adarga-hub.service
sudo systemctl status adarga-hub.service --no-pager`;

    return { oneLiner, existingJoin, jsonCfg, hubService };
  }, [effectiveHub, effectiveName, effectiveToken, shareBans]);

  const activeCode =
    tab === "oneliner"
      ? snippets.oneLiner
      : tab === "existing"
        ? snippets.existingJoin
        : tab === "json"
          ? snippets.jsonCfg
          : snippets.hubService;

  const copy = (id: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  };

  return (
    <div className="space-y-5">
      {/* Interactive Command Generator Card */}
      <div className="rounded-xl border border-hairline bg-surface-1 p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <Zap className="h-4 w-4 text-primary" />
              <h2 className="text-sm font-semibold tracking-[-0.01em] text-ink">
                One-Click VPS Agent Onboarding
              </h2>
            </div>
            <p className="mt-1 text-xs text-ink-tertiary">
              Worker VPS hosts run only the lightweight{" "}
              <code className="font-mono text-ink-secondary">adarga.service</code>{" "}
              agent and connect outbound to this Hub — no inbound port or root SSH access required.
            </p>
          </div>
        </div>

        {/* Parameters Row */}
        <div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label className="mb-1 block text-[11px] font-medium text-ink-tertiary">
              New VPS Node Name
            </label>
            <input
              type="text"
              value={nodeName}
              onChange={(e) => setNodeName(e.target.value)}
              placeholder="Odin"
              className="w-full rounded-lg border border-hairline-strong bg-surface-2 px-3 py-2 font-mono text-xs text-ink placeholder:text-ink-quaternary focus:border-primary focus:outline-none"
            />
          </div>

          <div className="lg:col-span-2">
            <label className="mb-1 block text-[11px] font-medium text-ink-tertiary">
              Reachable Fleet Hub URL
            </label>
            <input
              type="url"
              value={hubURL}
              onChange={(e) => setHubURL(e.target.value)}
              placeholder="http://<HUB-IP>:9478"
              className="w-full rounded-lg border border-hairline-strong bg-surface-2 px-3 py-2 font-mono text-xs text-ink placeholder:text-ink-quaternary focus:border-primary focus:outline-none"
            />
          </div>

          <div className="flex flex-col justify-end gap-1.5">
            <button
              type="button"
              onClick={() => setEmbedToken((v) => !v)}
              className={`inline-flex items-center justify-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium transition-colors ${
                embedToken
                  ? "border-primary/40 bg-primary/15 text-primary-hover"
                  : "border-hairline-strong bg-surface-2 text-ink-secondary hover:text-ink"
              }`}
            >
              {embedToken ? (
                <>
                  <EyeOff className="h-3.5 w-3.5" />
                  Token Embedded
                </>
              ) : (
                <>
                  <Eye className="h-3.5 w-3.5" />
                  Include Active Token
                </>
              )}
            </button>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-3 border-b border-hairline pb-4">
          <div className="inline-flex flex-wrap rounded-lg border border-hairline bg-surface-2 p-0.5 text-xs">
            {(
              [
                { id: "oneliner", label: "New VPS (1-Line Install)", icon: Terminal },
                { id: "existing", label: "Existing Agent (adarga join)", icon: Server },
                { id: "json", label: "Manual JSON", icon: FileCode2 },
                { id: "hub", label: "Hub systemd Service", icon: ShieldCheck },
              ] as const
            ).map((t) => {
              const Icon = t.icon;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setTab(t.id)}
                  className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 font-medium transition-colors ${
                    tab === t.id
                      ? "bg-surface-3 text-ink"
                      : "text-ink-tertiary hover:text-ink-secondary"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {t.label}
                </button>
              );
            })}
          </div>

          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-ink-secondary">
            <input
              type="checkbox"
              checked={shareBans}
              onChange={(e) => setShareBans(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-hairline-strong bg-surface-2 accent-primary"
            />
            Share locally confirmed bans with Fleet
          </label>
        </div>

        {/* Generated Command Preview */}
        <div className="mt-4">
          <div className="mb-2 flex items-center justify-between">
            <span className="text-xs text-ink-tertiary">
              {tab === "oneliner" &&
                "Run on a fresh Linux VPS — downloads the latest release, locks in your SSH admin IP, joins this Hub, and starts adarga.service."}
              {tab === "existing" &&
                "Run on a VPS where Adarga is already installed — updates /etc/adarga/config.json (0600) while preserving Discord/Cloudflare settings."}
              {tab === "json" &&
                "Merge into /etc/adarga/config.json (mode 0600) and run: sudo systemctl restart adarga.service"}
              {tab === "hub" &&
                "Run on your central Hub server to keep adarga hub running permanently via hardened systemd (adarga-hub.service)."}
            </span>
            <button
              type="button"
              onClick={() => copy("active", activeCode)}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-primary px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-primary-hover"
            >
              {copiedId === "active" ? (
                <>
                  <Check className="h-3.5 w-3.5" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  Copy Command
                </>
              )}
            </button>
          </div>
          <pre className="overflow-x-auto rounded-lg border border-hairline bg-canvas p-4 font-mono text-xs leading-relaxed text-ink-secondary">
            {activeCode}
          </pre>
        </div>
      </div>

      {/* Zero-Trust Guarantees */}
      <div className="rounded-xl border border-hairline bg-surface-1 p-5">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-semantic-success" />
          <h3 className="text-sm font-semibold text-ink">
            Zero-Trust Fleet Safety Guarantees
          </h3>
        </div>
        <div className="mt-3 grid gap-4 text-xs leading-relaxed text-ink-tertiary md:grid-cols-3">
          <div className="rounded-lg border border-hairline bg-surface-2/60 p-3.5">
            <div className="font-medium text-ink-secondary">Local Guard Precedence</div>
            <p className="mt-1">
              Every peer-shared ban passes through each VPS&apos;s own{" "}
              <code className="font-mono text-ink-secondary">firewall.Guard</code>{" "}
              and local whitelist — no remote node can ever lock out your SSH admin IP.
            </p>
          </div>
          <div className="rounded-lg border border-hairline bg-surface-2/60 p-3.5">
            <div className="font-medium text-ink-secondary">Fail-Open Kernel TTLs</div>
            <p className="mt-1">
              All fleet bans enforce bounded kernel timeouts (max 24h) and expire automatically in kernel even if the Hub or agent goes offline.
            </p>
          </div>
          <div className="rounded-lg border border-hairline bg-surface-2/60 p-3.5">
            <div className="font-medium text-ink-secondary">No Hub SSH Keys Needed</div>
            <p className="mt-1">
              Agents pull state outbound over Bearer-authenticated HTTP(S). Place the Hub behind WireGuard, Tailscale, or a TLS reverse proxy for encrypted transport.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
