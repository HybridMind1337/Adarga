export interface NodeService {
  id: string;
  port: number;
  transport: string;
  protocol: string;
  process?: string;
  container?: string;
  confirmed: boolean;
}

export interface NodeWorkload {
  game_servers: number;
  by_protocol?: Record<string, number>;
  volumetric_floor_pps: number;
  egress_floor_pps: number;
  protected_ports: number;
  protected_players?: number;
  subnet_expansion_disabled?: boolean;
  baseline_readiness_pct?: number;
  trusted_regulars?: number;
  outbound_peers?: number;
  warmup_ports?: number[];
  auto_tune_adjustments?: number;
}

export interface NodeHeartbeat {
  name: string;
  group?: string;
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
  dropped_pps?: number;
  active_bans: number;
  active_xdp_filters?: number;
  conntrack_utilization?: number;
  uptime_seconds: number;
  services?: NodeService[];
  workload?: NodeWorkload;
  last_seen: string;
  online: boolean;
}

export interface SharedBan {
  prefix: string;
  direction: string;
  reason: string;
  source_node: string;
  country?: string;
  asn?: number;
  as_org?: string;
  created_at: string;
  expires_at: string;
}

export interface SharedIncident {
  id: string;
  node_name: string;
  detector: string;
  category: string;
  severity: string;
  service_id?: string;
  dst_port?: number;
  observed: number;
  baseline: number;
  baseline_mad: number;
  threshold: number;
  confidence: number;
  summary: string;
  top_sources?: string[];
  country?: string;
  asn?: number;
  as_org?: string;
  started_at: string;
}

export interface WhitelistEntry {
  prefix: string;
  reason: string;
  added_by: string;
  added_at: string;
}

export interface AuditEntry {
  id: string;
  action: string;
  target: string;
  actor: string;
  detail: string;
  timestamp: string;
}

export type FleetRole = "admin" | "viewer";
export type NodeCommandAction =
  | "panic"
  | "resume"
  | "notify_test"
  | "update"
  | "observe_on"
  | "observe_off"
  | "upload_pcap";

export interface GeoShieldPolicy {
  active: boolean;
  allowed_countries?: string[];
  allowed_asns?: number[];
  expires_at?: string;
  issued_by?: string;
  reason?: string;
}

export interface HubTelemetrySample {
  timestamp: string;
  ingress_pps: number;
  ingress_bps: number;
  egress_pps: number;
  dropped_pps: number;
  nodes_online: number;
}

export interface PCAPMeta {
  id: string;
  node_name: string;
  filename: string;
  size_bytes: number;
  created_at: string;
}

export interface FleetSnapshot {
  hub_version: string;
  role: FleetRole;
  actor?: string;
  scope_group?: string;
  geoip_enabled: boolean;
  geo_shield?: GeoShieldPolicy;
  server_time: string;
  nodes: NodeHeartbeat[];
  bans: SharedBan[];
  incidents: SharedIncident[];
  whitelist: WhitelistEntry[];
  audit: AuditEntry[];
  history?: HubTelemetrySample[];
  pcaps?: PCAPMeta[];
}

export interface TelemetryPoint {
  ts: number;
  label: string;
  pps: number;
  mbps: number;
  egressPps: number;
}

export type NavView =
  | "overview"
  | "nodes"
  | "incidents"
  | "bans"
  | "whitelist"
  | "connect";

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
  if (!Number.isFinite(mbps) || mbps <= 0) return "0.0 Mbps";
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

export function downloadTextFile(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function csvEscape(val: unknown): string {
  const s = String(val ?? "");
  if (s.includes(",") || s.includes('"') || s.includes("\n")) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}
