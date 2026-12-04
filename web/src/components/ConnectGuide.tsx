"use client";

import React, { useState } from "react";
import { Check, Copy, ShieldCheck, Terminal } from "lucide-react";

interface ConnectGuideProps {
  hubOrigin: string;
}

export function ConnectGuide({ hubOrigin }: ConnectGuideProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const resolvedHub = hubOrigin || "http://<your-hub-ip>:9478";

  const configSnippet = JSON.stringify(
    {
      fleet: {
        hub_url: resolvedHub,
        token: "<ADARGA_FLEET_TOKEN>",
        node_name: "vps-edge-01",
        share_bans: true,
        sync_interval_seconds: 15,
      },
    },
    null,
    2
  );

  const verifyCmds = `sudo systemctl restart adarga.service
sudo adarga status
sudo adarga doctor`;

  const copy = (id: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  };

  return (
    <div className="grid gap-5 lg:grid-cols-2">
      <div className="rounded-xl border border-hairline bg-surface-1 p-5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-primary" />
            <h2 className="text-sm font-semibold text-ink">
              1. Configure Agent Fleet Sync
            </h2>
          </div>
          <button
            type="button"
            onClick={() => copy("cfg", configSnippet)}
            className="inline-flex items-center gap-1.5 rounded-md border border-hairline-strong bg-surface-2 px-2.5 py-1 text-xs font-medium text-ink-secondary transition-colors hover:text-ink"
          >
            {copiedId === "cfg" ? (
              <>
                <Check className="h-3.5 w-3.5 text-semantic-success" />
                Copied
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                Copy JSON
              </>
            )}
          </button>
        </div>
        <p className="mt-1.5 text-xs text-ink-tertiary">
          Add the <code className="font-mono text-ink-secondary">fleet</code>{" "}
          block to <code className="font-mono text-ink-secondary">/etc/adarga/config.json</code>{" "}
          (mode <code className="font-mono text-ink-secondary">0600</code>) on each Linux VPS node.
        </p>
        <pre className="mt-4 overflow-x-auto rounded-lg border border-hairline bg-canvas p-4 font-mono text-xs leading-relaxed text-ink-secondary">
          {configSnippet}
        </pre>
      </div>

      <div className="space-y-5">
        <div className="rounded-xl border border-hairline bg-surface-1 p-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Terminal className="h-4 w-4 text-primary" />
              <h2 className="text-sm font-semibold text-ink">
                2. Restart & Verify Node Health
              </h2>
            </div>
            <button
              type="button"
              onClick={() => copy("cmds", verifyCmds)}
              className="inline-flex items-center gap-1.5 rounded-md border border-hairline-strong bg-surface-2 px-2.5 py-1 text-xs font-medium text-ink-secondary transition-colors hover:text-ink"
            >
              {copiedId === "cmds" ? (
                <>
                  <Check className="h-3.5 w-3.5 text-semantic-success" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  Copy Commands
                </>
              )}
            </button>
          </div>
          <p className="mt-1.5 text-xs text-ink-tertiary">
            Run on the target VPS to connect and verify XDP/firewall/sysctl readiness.
          </p>
          <pre className="mt-4 overflow-x-auto rounded-lg border border-hairline bg-canvas p-4 font-mono text-xs leading-relaxed text-ink-secondary">
            {verifyCmds}
          </pre>
        </div>

        <div className="rounded-xl border border-hairline bg-surface-1 p-5">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-semantic-success" />
            <h3 className="text-sm font-semibold text-ink">
              Zero-Trust Fleet Safety Guarantees
            </h3>
          </div>
          <ul className="mt-3 space-y-2 text-xs leading-relaxed text-ink-tertiary">
            <li>
              Every peer-shared ban passes through the receiving VPS&apos;s own{" "}
              <code className="font-mono text-ink-secondary">firewall.Guard</code>{" "}
              and local whitelist — no remote node can ever lock out your SSH admin IP.
            </li>
            <li>
              All shared bans carry bounded kernel fail-open TTLs (maximum 24h) and expire automatically in kernel even if the Hub or agent goes offline.
            </li>
            <li>
              Bind the Fleet Hub behind WireGuard, Tailscale, or a TLS reverse proxy for encrypted transport across data centers.
            </li>
          </ul>
        </div>
      </div>
    </div>
  );
}
