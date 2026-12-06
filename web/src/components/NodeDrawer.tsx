"use client";

import React from "react";
import {
  Activity,
  ArrowUpCircle,
  Bell,
  Box,
  Cpu,
  Download,
  Eye,
  Flame,
  Gauge,
  Network,
  Play,
  Server,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  X,
} from "lucide-react";
import {
  bpsToMbps,
  formatMbps,
  formatNumber,
  formatUptime,
  type NodeCommandAction,
  type NodeHeartbeat,
  type TelemetryPoint,
} from "@/lib/types";

interface NodeDrawerProps {
  node: NodeHeartbeat;
  hubVersion: string;
  history: TelemetryPoint[];
  canWrite: boolean;
  onClose: () => void;
  onCommand: (node: NodeHeartbeat, action: NodeCommandAction) => void;
}

export function NodeDrawer({
  node,
  hubVersion,
  history,
  canWrite,
  onClose,
  onCommand,
}: NodeDrawerProps) {
  const services = node.services ?? [];
  const conntrackPct = Math.min(
    100,
    Math.max(0, Math.round((node.conntrack_utilization ?? 0) * 100))
  );
  const hasUpdate =
    Boolean(hubVersion) &&
    Boolean(node.version) &&
    node.version !== "dev" &&
    hubVersion !== "dev" &&
    node.version.replace(/^v/, "") !== hubVersion.replace(/^v/, "");

  const width = 460;
  const height = 104;
  const maxPPS = Math.max(50, ...history.map((h) => h.pps)) * 1.15;
  const pts = history.map((h, i) => {
    const x = history.length <= 1 ? width : (i / (history.length - 1)) * width;
    const y = height - 8 - (h.pps / maxPPS) * (height - 16);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/60 backdrop-blur-xs">
      <div
        className="flex h-full w-full max-w-xl flex-col border-l border-hairline-strong bg-surface-1"
        role="dialog"
        aria-modal="true"
        aria-label={`Node ${node.name} details`}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-hairline px-6 py-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <Server className="h-4 w-4 text-primary" />
              <h2 className="truncate font-mono text-base font-semibold text-ink">
                {node.name}
              </h2>
              {node.group && (
                <span className="rounded border border-hairline-strong bg-surface-3 px-1.5 py-0.5 font-mono text-[10px] text-ink-secondary">
                  {node.group}
                </span>
              )}
              {node.protection_disabled ? (
                <span className="inline-flex items-center gap-1 rounded-full border border-semantic-danger/30 bg-semantic-danger/10 px-2 py-0.5 text-[10px] font-medium text-semantic-danger">
                  <ShieldOff className="h-3 w-3" />
                  PANIC
                </span>
              ) : node.observe_only ? (
                <span className="inline-flex items-center gap-1 rounded-full border border-semantic-warning/30 bg-semantic-warning/10 px-2 py-0.5 text-[10px] font-medium text-semantic-warning">
                  <ShieldAlert className="h-3 w-3" />
                  OBSERVE
                </span>
              ) : node.online ? (
                <span className="inline-flex items-center gap-1 rounded-full border border-semantic-success/30 bg-semantic-success/10 px-2 py-0.5 text-[10px] font-medium text-semantic-success">
                  <ShieldCheck className="h-3 w-3" />
                  ACTIVE
                </span>
              ) : null}
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-[11px] text-ink-tertiary">
              <span>{node.host_ip || "unknown IP"}</span>
              <span>·</span>
              <span>{node.version || "dev"}</span>
              <span>·</span>
              <span>Uptime {formatUptime(node.uptime_seconds)}</span>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close drawer"
            className="rounded-lg p-1.5 text-ink-tertiary transition-colors hover:bg-surface-3 hover:text-ink"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 space-y-5 overflow-y-auto p-6">
          {/* Metric Grid */}
          <div className="grid grid-cols-2 gap-3">
            <div className="rounded-lg border border-hairline bg-surface-2 p-3.5">
              <div className="flex items-center justify-between text-[11px] text-ink-tertiary">
                <span>Ingress Throughput</span>
                <Activity className="h-3.5 w-3.5 text-primary-hover" />
              </div>
              <div className="mt-1.5 font-mono text-lg font-semibold text-ink tabular-nums">
                {formatNumber(node.ingress_pps)} pps
              </div>
              <div className="font-mono text-[11px] text-ink-quaternary">
                {formatMbps(bpsToMbps(node.ingress_bps))}
              </div>
            </div>

            <div className="rounded-lg border border-hairline bg-surface-2 p-3.5">
              <div className="flex items-center justify-between text-[11px] text-ink-tertiary">
                <span>Kernel Dropped / XDP</span>
                <Cpu className="h-3.5 w-3.5 text-brand-secure" />
              </div>
              <div className="mt-1.5 font-mono text-lg font-semibold text-ink tabular-nums">
                {formatNumber(node.dropped_pps ?? 0)} pps
              </div>
              <div className="font-mono text-[11px] text-ink-quaternary">
                {node.active_xdp_filters ?? 0} XDP filters · {node.active_bans} bans
              </div>
            </div>
          </div>

          {/* Datapath & Conntrack */}
          <div className="rounded-lg border border-hairline bg-surface-2 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="text-ink-tertiary">Datapath & Firewall</span>
              <span className="font-mono text-ink-secondary">
                {node.capture_mode || "none"} / {node.egress_mode || "none"} ·{" "}
                {node.firewall_backend || "none"}
              </span>
            </div>

            <div>
              <div className="mb-1 flex items-center justify-between text-[11px]">
                <span className="inline-flex items-center gap-1 text-ink-tertiary">
                  <Gauge className="h-3 w-3" />
                  Kernel Conntrack Utilization
                </span>
                <span className="font-mono text-ink-secondary tabular-nums">
                  {conntrackPct}%
                </span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-3">
                <div
                  className={`h-full rounded-full transition-all ${
                    conntrackPct >= 80
                      ? "bg-semantic-danger"
                      : conntrackPct >= 60
                        ? "bg-semantic-warning"
                        : "bg-primary"
                  }`}
                  style={{ width: `${conntrackPct}%` }}
                />
              </div>
            </div>
          </div>

          {/* Auto-Scaled Game Workload Profile */}
          {node.workload && (
            <div className="rounded-lg border border-hairline bg-surface-2 p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-ink-secondary">
                  <ShieldCheck className="h-3.5 w-3.5 text-semantic-success" />
                  Auto-Scaled Workload Protection
                </span>
                <div className="flex items-center gap-1.5">
                  {node.workload.subnet_expansion_disabled && (
                    <span className="rounded-full border border-semantic-success/30 bg-semantic-success/10 px-2 py-0.5 font-mono text-[10px] text-semantic-success">
                      CGNAT-SAFE (/32)
                    </span>
                  )}
                  <span className="rounded-full border border-hairline-strong bg-surface-3 px-2 py-0.5 font-mono text-[10px] text-ink-secondary tabular-nums">
                    {node.workload.game_servers} game server
                    {node.workload.game_servers === 1 ? "" : "s"}
                  </span>
                </div>
              </div>

              {node.workload.by_protocol &&
                Object.keys(node.workload.by_protocol).length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {Object.entries(node.workload.by_protocol)
                      .sort(([a], [b]) => a.localeCompare(b))
                      .map(([proto, count]) => (
                        <span
                          key={proto}
                          className="rounded border border-primary/30 bg-primary/10 px-2 py-0.5 font-mono text-[11px] text-primary-hover"
                        >
                          {proto} ×{count}
                        </span>
                      ))}
                  </div>
                )}

              <div className="grid grid-cols-2 gap-2 font-mono text-[11px] tabular-nums sm:grid-cols-4">
                <div className="rounded border border-hairline bg-surface-1 px-2.5 py-1.5">
                  <div className="text-[10px] text-ink-quaternary">INGRESS FLOOR</div>
                  <div className="text-ink">
                    {formatNumber(node.workload.volumetric_floor_pps)} pps
                  </div>
                </div>
                <div className="rounded border border-hairline bg-surface-1 px-2.5 py-1.5">
                  <div className="text-[10px] text-ink-quaternary">EGRESS FLOOR</div>
                  <div className="text-ink">
                    {formatNumber(node.workload.egress_floor_pps)} pps
                  </div>
                </div>
                <div className="rounded border border-hairline bg-surface-1 px-2.5 py-1.5">
                  <div className="text-[10px] text-ink-quaternary">SAFE PORTS</div>
                  <div className="text-ink">{node.workload.protected_ports}</div>
                </div>
                <div className="rounded border border-hairline bg-surface-1 px-2.5 py-1.5">
                  <div className="text-[10px] text-ink-quaternary">PLAYER SHIELD</div>
                  <div className="text-semantic-success">
                    {node.workload.protected_players ?? 0}
                  </div>
                </div>
              </div>

              {/* Autonomous Self-Learning Status */}
              <div className="border-t border-hairline pt-2.5 space-y-2">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-ink-tertiary">
                    Autonomous Self-Learning Baseline
                  </span>
                  <span className="font-mono text-ink-secondary tabular-nums">
                    {node.workload.baseline_readiness_pct ?? 0}% mature
                  </span>
                </div>
                <div className="grid grid-cols-3 gap-2 font-mono text-[11px] tabular-nums">
                  <div className="rounded border border-hairline bg-surface-1 px-2.5 py-1.5">
                    <div className="text-[10px] text-ink-quaternary">REGULARS</div>
                    <div className="text-ink">
                      {node.workload.trusted_regulars ?? 0}
                    </div>
                  </div>
                  <div className="rounded border border-hairline bg-surface-1 px-2.5 py-1.5">
                    <div className="text-[10px] text-ink-quaternary">TRUSTED PEERS</div>
                    <div className="text-ink">
                      {node.workload.outbound_peers ?? 0}
                    </div>
                  </div>
                  <div className="rounded border border-hairline bg-surface-1 px-2.5 py-1.5">
                    <div className="text-[10px] text-ink-quaternary">AUTO-TUNED</div>
                    <div className="text-brand-secure">
                      {node.workload.auto_tune_adjustments ?? 0}
                    </div>
                  </div>
                </div>
                {(node.workload.warmup_ports ?? []).length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                    <span className="text-semantic-warning">Shadow Warm-Up:</span>
                    {(node.workload.warmup_ports ?? []).map((p) => (
                      <span
                        key={p}
                        className="rounded border border-semantic-warning/35 bg-semantic-warning/10 px-1.5 py-0.5 font-mono text-[10px] text-semantic-warning"
                      >
                        port:{p}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Per-node Live Sparkline */}
          <div className="rounded-lg border border-hairline bg-surface-2 p-4">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-medium text-ink-secondary">
                Node Live Ingress PPS
              </span>
              <span className="font-mono text-[11px] text-ink-quaternary">
                {history.length} samples
              </span>
            </div>
            <svg
              viewBox={`0 0 ${width} ${height}`}
              className="h-[104px] w-full overflow-visible"
            >
              <line
                x1="0"
                x2={width}
                y1={height - 8}
                y2={height - 8}
                stroke="#23252a"
                strokeWidth="1"
              />
              {pts.length > 1 && (
                <polyline
                  fill="none"
                  stroke="#5e6ad2"
                  strokeWidth="2"
                  strokeLinejoin="round"
                  strokeLinecap="round"
                  points={pts.join(" ")}
                />
              )}
            </svg>
          </div>

          {/* Remote Actions */}
          {canWrite && (
            <div className="rounded-lg border border-hairline bg-surface-2 p-4">
              <div className="mb-3 flex items-center justify-between">
                <span className="text-xs font-medium text-ink-secondary">
                  Remote Node Actions
                </span>
                {hasUpdate && (
                  <span className="rounded-full border border-primary/35 bg-primary/15 px-2 py-0.5 font-mono text-[10px] text-primary-hover">
                    Hub {hubVersion} available
                  </span>
                )}
              </div>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() =>
                    onCommand(node, node.observe_only ? "observe_off" : "observe_on")
                  }
                  className={`inline-flex items-center justify-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium transition-colors ${
                    node.observe_only
                      ? "border-semantic-success/40 bg-semantic-success/15 text-semantic-success hover:bg-semantic-success/25"
                      : "border-semantic-warning/35 bg-semantic-warning/10 text-semantic-warning hover:bg-semantic-warning/20"
                  }`}
                >
                  {node.observe_only ? (
                    <>
                      <ShieldCheck className="h-3.5 w-3.5" />
                      Enable Active
                    </>
                  ) : (
                    <>
                      <Eye className="h-3.5 w-3.5" />
                      Observe-Only
                    </>
                  )}
                </button>

                <button
                  type="button"
                  onClick={() =>
                    onCommand(node, node.protection_disabled ? "resume" : "panic")
                  }
                  className={`inline-flex items-center justify-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium transition-colors ${
                    node.protection_disabled
                      ? "border-primary/40 bg-primary/15 text-primary-hover hover:bg-primary/25"
                      : "border-semantic-danger/35 bg-semantic-danger/10 text-semantic-danger hover:bg-semantic-danger/20"
                  }`}
                >
                  {node.protection_disabled ? (
                    <>
                      <Play className="h-3.5 w-3.5" />
                      Resume
                    </>
                  ) : (
                    <>
                      <Flame className="h-3.5 w-3.5" />
                      Panic
                    </>
                  )}
                </button>

                <button
                  type="button"
                  onClick={() => onCommand(node, "notify_test")}
                  className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-hairline-strong bg-surface-3 px-3 py-2 text-xs font-medium text-ink-secondary transition-colors hover:text-ink"
                >
                  <Bell className="h-3.5 w-3.5" />
                  Discord Test
                </button>

                <button
                  type="button"
                  onClick={() => onCommand(node, "update")}
                  className={`inline-flex items-center justify-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium transition-colors ${
                    hasUpdate
                      ? "border-primary/40 bg-primary/15 text-primary-hover hover:bg-primary/25"
                      : "border-hairline-strong bg-surface-3 text-ink-secondary hover:text-ink"
                  }`}
                >
                  <ArrowUpCircle className="h-3.5 w-3.5" />
                  Update
                </button>

                <button
                  type="button"
                  onClick={() => onCommand(node, "upload_pcap")}
                  className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-hairline-strong bg-surface-3 px-3 py-2 text-xs font-medium text-ink-secondary transition-colors hover:text-ink sm:col-span-3"
                >
                  <Download className="h-3.5 w-3.5" />
                  Fetch Latest Forensic PCAP
                </button>
              </div>
            </div>
          )}

          {/* Discovered Services & Containers */}
          <div className="rounded-lg border border-hairline bg-surface-2">
            <div className="flex items-center justify-between border-b border-hairline px-4 py-3">
              <div className="flex items-center gap-2">
                <Network className="h-3.5 w-3.5 text-primary" />
                <span className="text-xs font-medium text-ink-secondary">
                  Auto-Discovered Services & Containers
                </span>
              </div>
              <span className="font-mono text-[11px] text-ink-quaternary tabular-nums">
                {services.length}
              </span>
            </div>

            {services.length === 0 ? (
              <div className="px-4 py-6 text-center text-xs text-ink-quaternary">
                No discovered services reported yet (requires agent v2.3+).
              </div>
            ) : (
              <div className="divide-y divide-hairline">
                {services.map((s) => (
                  <div
                    key={s.id}
                    className="flex items-center justify-between gap-2 px-4 py-2.5 text-xs"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span className="rounded border border-hairline-strong bg-surface-3 px-1.5 py-0.5 font-mono text-[11px] text-ink">
                        {s.transport.toUpperCase()}:{s.port}
                      </span>
                      <span className="truncate font-mono text-ink-secondary">
                        {s.protocol}
                      </span>
                      {s.process && (
                        <span className="truncate text-ink-quaternary">
                          ({s.process})
                        </span>
                      )}
                    </div>
                    {s.container && (
                      <span className="inline-flex shrink-0 items-center gap-1 rounded border border-primary/30 bg-primary/10 px-2 py-0.5 font-mono text-[10px] text-primary-hover">
                        <Box className="h-3 w-3" />
                        {s.container}
                      </span>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
