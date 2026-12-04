export interface NodeHeartbeat {
  name: string;
  host_ip?: string;
  version: string;
  firewall_backend: string;
  capture_mode: string;
  egress_mode: string;
  observe_only: boolean;
  protection_disabled: boolean;
  ingress_pps: number;
  ingress_bps: number;
  egress_pps: number;
  active_bans: number;
  uptime_seconds: number;
  last_seen: string;
  online: boolean;
}

export interface SharedBan {
  prefix: string;
  direction: string;
  reason: string;
  source_node: string;
  created_at: string;
  expires_at: string;
}

export interface FleetSnapshot {
  hub_version: string;
  server_time: string;
  nodes: NodeHeartbeat[];
  bans: SharedBan[];
}

export interface TelemetryPoint {
  ts: number;
  label: string;
  pps: number;
  mbps: number;
  egressPps: number;
}

export type NavView = "overview" | "nodes" | "bans" | "connect";

export function formatNumber(n: number): string {
  if (!Number.isFinite(n)) return "0";
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 10_000) return `${(n / 1_000).toFixed(1)}k`;
  return Math.round(n).toLocaleString("en-US");
}

export function bpsToMbps(bps: number): number {
  if (!Number.isFinite(bps) || bps <= 0) return 0;
  return (bps * 8) / 1_000_000;
}

export function formatMbps(mbps: number): string {
  if (!Number.isFinite(mbps) || mbps <= 0) return "0.0";
  if (mbps >= 1000) return `${(mbps / 1000).toFixed(2)} Gbps`;
  return `${mbps.toFixed(1)} Mbps`;
}

export function formatUptime(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return "0m";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${Math.max(1, m)}m`;
}

export function formatRemaining(expiresAt: string, nowMs: number): string {
  const diffSec = Math.floor((new Date(expiresAt).getTime() - nowMs) / 1000);
  if (diffSec <= 0) return "Expired";
  const h = Math.floor(diffSec / 3600);
  const m = Math.floor((diffSec % 3600) / 60);
  const s = diffSec % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}
