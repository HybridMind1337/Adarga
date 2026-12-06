"use client";

import React, { useMemo, useState } from "react";
import {
  ArrowUpCircle,
  Cpu,
  Flame,
  Play,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  WifiOff,
} from "lucide-react";
import {
  bpsToMbps,
  formatMbps,
  formatNumber,
  formatUptime,
  type NodeHeartbeat,
} from "@/lib/types";

interface NodesTableProps {
  nodes: NodeHeartbeat[];
  hubVersion: string;
  canWrite: boolean;
  compact?: boolean;
  onSelectNode: (node: NodeHeartbeat) => void;
  onRequestCommand: (node: NodeHeartbeat, action: "panic" | "resume") => void;
}

type FilterMode = "all" | "online" | "panic" | "offline";

export function NodesTable({
  nodes,
  hubVersion,
  canWrite,
  compact = false,
  onSelectNode,
  onRequestCommand,
}: NodesTableProps) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<FilterMode>("all");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return nodes.filter((n) => {
      if (filter === "online" && !n.online) return false;
      if (filter === "offline" && n.online) return false;
      if (filter === "panic" && !n.protection_disabled) return false;
      if (!q) return true;
      return (
        n.name.toLowerCase().includes(q) ||
        (n.group ?? "").toLowerCase().includes(q) ||
        (n.host_ip ?? "").toLowerCase().includes(q) ||
        n.capture_mode.toLowerCase().includes(q) ||
        n.firewall_backend.toLowerCase().includes(q)
      );
    });
  }, [nodes, query, filter]);

  return (
    <div className="rounded-xl border border-hairline bg-surface-1">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline px-5 py-4">
        <div className="flex items-center gap-2">
          <Server className="h-4 w-4 text-primary" />
          <h2 className="text-sm font-semibold tracking-[-0.01em] text-ink">
            Connected VPS Fleet
          </h2>
          <span className="rounded-md border border-hairline bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-ink-tertiary tabular-nums">
            {filtered.length}
          </span>
        </div>

        {!compact && (
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-ink-quaternary" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter node, IP, XDP..."
                className="w-48 rounded-lg border border-hairline-strong bg-surface-2 py-1.5 pr-3 pl-8 text-xs text-ink placeholder:text-ink-quaternary focus:border-primary focus:outline-none sm:w-56"
              />
            </div>

            <div className="inline-flex rounded-lg border border-hairline bg-surface-2 p-0.5 text-xs">
              {(["all", "online", "panic", "offline"] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setFilter(f)}
                  className={`rounded-md px-2.5 py-1 capitalize transition-colors ${
                    filter === f
                      ? "bg-surface-3 font-medium text-ink"
                      : "text-ink-tertiary hover:text-ink-secondary"
                  }`}
                >
                  {f}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left">
          <thead>
            <tr className="border-b border-hairline bg-surface-2/60 text-[11px] font-medium tracking-wider text-ink-tertiary uppercase">
              <th className="px-5 py-2.5">Node</th>
              <th className="px-4 py-2.5">Status</th>
              <th className="px-4 py-2.5">Datapath</th>
              <th className="px-4 py-2.5">Firewall</th>
              <th className="px-4 py-2.5 text-right">Ingress</th>
              <th className="px-4 py-2.5 text-right">Bans</th>
              <th className="px-4 py-2.5 text-right">Uptime</th>
              {canWrite && <th className="px-5 py-2.5 text-right">Control</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-hairline text-[13px]">
            {filtered.length === 0 ? (
              <tr>
                <td
                  colSpan={canWrite ? 8 : 7}
                  className="px-5 py-12 text-center text-xs text-ink-tertiary"
                >
                  No VPS nodes match the current filter. Use{" "}
                  <code className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-ink-secondary">
                    Connect Node
                  </code>{" "}
                  to generate a 1-click join command.
                </td>
              </tr>
            ) : (
              filtered.map((n) => {
                const action = n.protection_disabled ? "resume" : "panic";
                const hasUpdate =
                  Boolean(hubVersion) &&
                  Boolean(n.version) &&
                  n.version !== "dev" &&
                  hubVersion !== "dev" &&
                  n.version.replace(/^v/, "") !== hubVersion.replace(/^v/, "");
                return (
                  <tr
                    key={n.name}
                    onClick={() => onSelectNode(n)}
                    className="cursor-pointer transition-colors hover:bg-surface-2/70"
                  >
                    <td className="px-5 py-3.5">
                      <div className="flex flex-col">
                        <div className="flex items-center gap-1.5">
                          <span className="font-mono text-[13px] font-medium text-ink">
                            {n.name}
                          </span>
                          {n.group && (
                            <span className="rounded border border-hairline-strong bg-surface-3 px-1.5 py-px font-mono text-[10px] text-ink-secondary">
                              {n.group}
                            </span>
                          )}
                          {hasUpdate && (
                            <span
                              title={`Update available (${hubVersion})`}
                              className="inline-flex items-center gap-0.5 rounded border border-primary/35 bg-primary/15 px-1.5 py-px font-mono text-[9px] text-primary-hover"
                            >
                              <ArrowUpCircle className="h-2.5 w-2.5" />
                              UPD
                            </span>
                          )}
                        </div>
                        <span className="font-mono text-[11px] text-ink-quaternary">
                          {n.host_ip || "unknown"} · {n.version || "dev"}
                          {n.workload && n.workload.game_servers > 0
                            ? ` · ${n.workload.game_servers} game`
                            : ""}
                        </span>
                      </div>
                    </td>

                    <td className="px-4 py-3.5">
                      <NodeStatusBadge node={n} />
                    </td>

                    <td className="px-4 py-3.5">
                      <span className="inline-flex items-center gap-1.5 rounded-md border border-hairline bg-surface-2 px-2 py-0.5 font-mono text-[11px] text-ink-secondary">
                        <Cpu className="h-3 w-3 text-brand-secure" />
                        {n.capture_mode || "none"} / {n.egress_mode || "none"}
                      </span>
                    </td>

                    <td className="px-4 py-3.5 font-mono text-xs text-ink-secondary">
                      {n.firewall_backend || "none"}
                    </td>

                    <td className="px-4 py-3.5 text-right font-mono tabular-nums">
                      <div className="text-[13px] text-ink">
                        {formatNumber(n.ingress_pps)} pps
                      </div>
                      <div className="text-[11px] text-ink-quaternary">
                        {formatMbps(bpsToMbps(n.ingress_bps))}
                      </div>
                    </td>

                    <td className="px-4 py-3.5 text-right font-mono text-[13px] text-ink-secondary tabular-nums">
                      {n.active_bans}
                    </td>

                    <td className="px-4 py-3.5 text-right font-mono text-xs text-ink-tertiary tabular-nums">
                      {formatUptime(n.uptime_seconds)}
                    </td>

                    {canWrite && (
                      <td
                        className="px-5 py-3.5 text-right"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          onClick={() => onRequestCommand(n, action)}
                          className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                            action === "resume"
                              ? "border-primary/40 bg-primary/15 text-primary-hover hover:bg-primary/25"
                              : "border-semantic-danger/35 bg-semantic-danger/10 text-semantic-danger hover:bg-semantic-danger/20"
                          }`}
                        >
                          {action === "resume" ? (
                            <>
                              <Play className="h-3 w-3" />
                              Resume
                            </>
                          ) : (
                            <>
                              <Flame className="h-3 w-3" />
                              Panic
                            </>
                          )}
                        </button>
                      </td>
                    )}
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function NodeStatusBadge({ node }: { node: NodeHeartbeat }) {
  if (node.protection_disabled) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-semantic-danger/30 bg-semantic-danger/10 px-2.5 py-0.5 text-[11px] font-medium text-semantic-danger">
        <ShieldOff className="h-3 w-3" />
        PANIC
      </span>
    );
  }
  if (!node.online) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-hairline-strong bg-surface-3 px-2.5 py-0.5 text-[11px] font-medium text-ink-tertiary">
        <WifiOff className="h-3 w-3" />
        OFFLINE
      </span>
    );
  }
  if (node.observe_only) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-semantic-warning/30 bg-semantic-warning/10 px-2.5 py-0.5 text-[11px] font-medium text-semantic-warning">
        <ShieldAlert className="h-3 w-3" />
        OBSERVE
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-semantic-success/30 bg-semantic-success/10 px-2.5 py-0.5 text-[11px] font-medium text-semantic-success">
      <ShieldCheck className="h-3 w-3" />
      ACTIVE
    </span>
  );
}
