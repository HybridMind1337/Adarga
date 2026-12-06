"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertCircle,
  ArrowUpCircle,
  CheckCircle2,
  Command,
  Eye,
  Gauge,
  Layers,
  LayoutDashboard,
  Lock,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Terminal,
  Volume2,
  VolumeX,
} from "lucide-react";
import { AdargaMark } from "@/components/AdargaMark";
import { AuthGate } from "@/components/AuthGate";
import { BansPanel } from "@/components/BansPanel";
import { CommandPalette } from "@/components/CommandPalette";
import { NodeCommandModal, QuickBanModal } from "@/components/ConfirmModal";
import { ConnectGuide } from "@/components/ConnectGuide";
import { GeoAnalytics } from "@/components/GeoAnalytics";
import { GeoShieldCard } from "@/components/GeoShieldCard";
import { IncidentsPanel } from "@/components/IncidentsPanel";
import { NodeDrawer } from "@/components/NodeDrawer";
import { NodesTable } from "@/components/NodesTable";
import { TelemetryChart } from "@/components/TelemetryChart";
import { WhitelistPanel } from "@/components/WhitelistPanel";
import { AuthError, FleetAPI } from "@/lib/api";
import {
  bpsToMbps,
  formatMbps,
  formatNumber,
  type FleetSnapshot,
  type NavView,
  type NodeCommandAction,
  type NodeHeartbeat,
  type PCAPMeta,
  type TelemetryPoint,
} from "@/lib/types";

const TOKEN_STORAGE_KEY = "adarga_fleet_token";
const URL_STORAGE_KEY = "adarga_fleet_base_url";
const MAX_TELEMETRY_POINTS = 48;

interface Toast {
  id: number;
  kind: "success" | "error";
  message: string;
}

export default function FleetDashboardPage() {
  const [token, setToken] = useState<string>("");
  const [baseURL, setBaseURL] = useState<string>(
    process.env.NEXT_PUBLIC_HUB_URL ?? ""
  );
  const [hydrated, setHydrated] = useState(false);

  const [snapshot, setSnapshot] = useState<FleetSnapshot | null>(null);
  const [history, setHistory] = useState<TelemetryPoint[]>([]);
  const [nodeHistories, setNodeHistories] = useState<
    Record<string, TelemetryPoint[]>
  >({});
  const [view, setView] = useState<NavView>("overview");
  const [pollMs, setPollMs] = useState<number>(5000);
  const [paused, setPaused] = useState(false);
  const [loading, setLoading] = useState(false);
  const [authError, setAuthError] = useState("");
  const [degraded, setDegraded] = useState(false);
  const [sseLive, setSseLive] = useState(false);
  const [soundEnabled, setSoundEnabled] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const lastIncidentIdRef = useRef<string | null>(null);

  const [selectedNodeName, setSelectedNodeName] = useState<string | null>(null);
  const [selectedGroup, setSelectedGroup] = useState<string>("all");
  const [pendingCmd, setPendingCmd] = useState<{
    node: NodeHeartbeat;
    action: "panic" | "resume";
  } | null>(null);
  const [showQuickBan, setShowQuickBan] = useState(false);
  const [showPalette, setShowPalette] = useState(false);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const toastSeq = useRef(0);

  const pushToast = useCallback((kind: "success" | "error", message: string) => {
    const id = ++toastSeq.current;
    setToasts((prev) => [...prev.slice(-3), { id, kind, message }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3600);
  }, []);

  useEffect(() => {
    try {
      const savedToken = sessionStorage.getItem(TOKEN_STORAGE_KEY) ?? "";
      const savedURL =
        sessionStorage.getItem(URL_STORAGE_KEY) ??
        process.env.NEXT_PUBLIC_HUB_URL ??
        "";
      if (savedToken) setToken(savedToken);
      if (savedURL) setBaseURL(savedURL);
    } catch {
      // Ignore storage access restrictions.
    }
    setHydrated(true);
  }, []);

  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  // Global Ctrl+K / Cmd+K Command Palette shortcut.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setShowPalette((v) => !v);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const api = useMemo(
    () => (token ? new FleetAPI(token, baseURL) : null),
    [token, baseURL]
  );

  const lockSession = useCallback((reason = "") => {
    try {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    } catch {
      // Ignore.
    }
    setToken("");
    setSnapshot(null);
    setHistory([]);
    setNodeHistories({});
    setSelectedNodeName(null);
    setSelectedGroup("all");
    setAuthError(reason);
    setDegraded(false);
  }, []);

  const fetchSnapshot = useCallback(
    async (client: FleetAPI) => {
      setLoading(true);
      try {
        const snap = await client.snapshot();
        setSnapshot(snap);
        setAuthError("");
        setDegraded(false);

        const allNodes = snap.nodes ?? [];
        const onlineNodes = allNodes.filter((n) => n.online);
        const totalPPS = onlineNodes.reduce((a, n) => a + (n.ingress_pps || 0), 0);
        const totalMbps = onlineNodes.reduce(
          (a, n) => a + bpsToMbps(n.ingress_bps || 0),
          0
        );
        const totalEgress = onlineNodes.reduce(
          (a, n) => a + (n.egress_pps || 0),
          0
        );
        const ts = new Date(snap.server_time).getTime() || Date.now();
        const label = new Date(ts).toLocaleTimeString([], {
          hour12: false,
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        });

        setHistory((prev) => {
          if (prev.length === 0 && snap.history && snap.history.length > 0) {
            const hydratedPts: TelemetryPoint[] = snap.history
              .slice(-MAX_TELEMETRY_POINTS)
              .map((h) => {
                const hts = new Date(h.timestamp).getTime() || ts;
                return {
                  ts: hts,
                  label: new Date(hts).toLocaleTimeString([], {
                    hour12: false,
                    hour: "2-digit",
                    minute: "2-digit",
                    second: "2-digit",
                  }),
                  pps: h.ingress_pps || 0,
                  mbps: bpsToMbps(h.ingress_bps || 0),
                  egressPps: h.egress_pps || 0,
                };
              });
            return hydratedPts;
          }
          return [
            ...prev,
            { ts, label, pps: totalPPS, mbps: totalMbps, egressPps: totalEgress },
          ].slice(-MAX_TELEMETRY_POINTS);
        });

        setNodeHistories((prev) => {
          const next = { ...prev };
          for (const n of allNodes) {
            const pt: TelemetryPoint = {
              ts,
              label,
              pps: n.online ? n.ingress_pps || 0 : 0,
              mbps: n.online ? bpsToMbps(n.ingress_bps || 0) : 0,
              egressPps: n.online ? n.egress_pps || 0 : 0,
            };
            next[n.name] = [...(next[n.name] ?? []), pt].slice(
              -MAX_TELEMETRY_POINTS
            );
          }
          return next;
        });
      } catch (err) {
        if (err instanceof AuthError) {
          lockSession("Invalid or expired Fleet Hub token.");
        } else {
          setDegraded(true);
        }
      } finally {
        setLoading(false);
      }
    },
    [lockSession]
  );

  useEffect(() => {
    if (!api) return;
    void fetchSnapshot(api);
  }, [api, fetchSnapshot]);

  useEffect(() => {
    if (!api || paused) return;
    const id = setInterval(() => {
      void fetchSnapshot(api);
    }, pollMs);
    return () => clearInterval(id);
  }, [api, paused, pollMs, fetchSnapshot]);

  // Live SSE push stream (keeps Bearer token strictly in HTTP headers).
  useEffect(() => {
    if (!api || paused) {
      setSseLive(false);
      return;
    }
    const ctrl = new AbortController();
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    const run = async () => {
      while (!ctrl.signal.aborted) {
        await api.streamEvents(
          () => {
            void fetchSnapshot(api);
          },
          (ok) => setSseLive(ok),
          ctrl.signal
        );
        if (ctrl.signal.aborted) break;
        await new Promise<void>((resolve) => {
          reconnectTimer = setTimeout(resolve, 4000);
        });
      }
    };
    void run();
    return () => {
      ctrl.abort();
      if (reconnectTimer) clearTimeout(reconnectTimer);
      setSseLive(false);
    };
  }, [api, paused, fetchSnapshot]);

  const handleAuthenticate = (nextToken: string, nextBaseURL: string) => {
    try {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, nextToken);
      sessionStorage.setItem(URL_STORAGE_KEY, nextBaseURL);
    } catch {
      // Ignore.
    }
    setAuthError("");
    setBaseURL(nextBaseURL);
    setToken(nextToken);
  };

  const handleAddBan = async (
    prefix: string,
    ttlSeconds: number,
    reason: string
  ) => {
    if (!api) return;
    try {
      await api.addBan(prefix, ttlSeconds, reason);
      pushToast("success", `Fleet ban propagated for ${prefix}`);
      await fetchSnapshot(api);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Failed to add ban");
    }
  };

  const handleBulkAddBan = async (
    prefixes: string[],
    ttlSeconds: number,
    reason: string
  ) => {
    if (!api) return;
    try {
      const res = await api.bulkAddBan(prefixes, ttlSeconds, reason);
      const suffix =
        res.invalid && res.invalid.length > 0
          ? ` (${res.invalid.length} skipped)`
          : "";
      pushToast("success", `Propagated ${res.added} bulk fleet ban(s)${suffix}`);
      await fetchSnapshot(api);
    } catch (err) {
      pushToast(
        "error",
        err instanceof Error ? err.message : "Bulk ban failed"
      );
    }
  };

  const handleRemoveBan = async (prefix: string) => {
    if (!api) return;
    try {
      await api.removeBan(prefix);
      pushToast("success", `Removed fleet ban ${prefix}`);
      await fetchSnapshot(api);
    } catch (err) {
      pushToast(
        "error",
        err instanceof Error ? err.message : "Failed to remove ban"
      );
    }
  };

  const handleAddWhitelist = async (prefix: string, reason: string) => {
    if (!api) return;
    try {
      await api.addWhitelist(prefix, reason);
      pushToast("success", `Whitelisted ${prefix} across fleet`);
      await fetchSnapshot(api);
    } catch (err) {
      pushToast(
        "error",
        err instanceof Error ? err.message : "Failed to add whitelist"
      );
    }
  };

  const handleRemoveWhitelist = async (prefix: string) => {
    if (!api) return;
    try {
      await api.removeWhitelist(prefix);
      pushToast("success", `Removed ${prefix} from fleet whitelist`);
      await fetchSnapshot(api);
    } catch (err) {
      pushToast(
        "error",
        err instanceof Error ? err.message : "Failed to remove whitelist"
      );
    }
  };

  const handleNodeAction = async (
    node: NodeHeartbeat,
    action: NodeCommandAction
  ) => {
    if (action === "panic" || action === "resume") {
      setPendingCmd({ node, action });
      return;
    }
    if (!api) return;
    try {
      await api.sendNodeCommand(node.name, action);
      pushToast("success", `Queued ${action.toUpperCase()} for ${node.name}`);
      await fetchSnapshot(api);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Command failed");
    }
  };

  const handleEnableGeoShield = async (
    countries: string[],
    asns: number[],
    ttlSeconds: number,
    reason: string
  ) => {
    if (!api) return;
    try {
      await api.setGeoShield(countries, asns, ttlSeconds, reason);
      pushToast(
        "success",
        `GeoShield engaged (${countries.join(", ") || "ASNs"})`
      );
      await fetchSnapshot(api);
    } catch (err) {
      pushToast(
        "error",
        err instanceof Error ? err.message : "Failed to engage GeoShield"
      );
    }
  };

  const handleDisableGeoShield = async () => {
    if (!api) return;
    try {
      await api.disableGeoShield();
      pushToast("success", "GeoIP/ASN Emergency Shield disabled");
      await fetchSnapshot(api);
    } catch (err) {
      pushToast(
        "error",
        err instanceof Error ? err.message : "Failed to disable GeoShield"
      );
    }
  };

  const handleDownloadPCAP = async (pcap: PCAPMeta) => {
    if (!api) return;
    try {
      await api.downloadPCAP(pcap.id, pcap.filename);
      pushToast("success", `Downloaded ${pcap.filename}`);
    } catch (err) {
      pushToast(
        "error",
        err instanceof Error ? err.message : "PCAP download failed"
      );
    }
  };

  const playAlertChime = useCallback(() => {
    try {
      const AudioCtx =
        window.AudioContext ||
        (window as unknown as { webkitAudioContext: typeof AudioContext })
          .webkitAudioContext;
      const ctx = new AudioCtx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "triangle";
      osc.frequency.setValueAtTime(880, ctx.currentTime);
      osc.frequency.setValueAtTime(660, ctx.currentTime + 0.12);
      gain.gain.setValueAtTime(0.08, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.32);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.32);
    } catch {
      // Browser autoplay restriction or unsupported AudioContext.
    }
  }, []);

  useEffect(() => {
    const newest = snapshot?.incidents?.[0];
    if (!newest) return;
    if (lastIncidentIdRef.current === null) {
      lastIncidentIdRef.current = newest.id;
      return;
    }
    if (newest.id !== lastIncidentIdRef.current) {
      lastIncidentIdRef.current = newest.id;
      const sev = newest.severity.toLowerCase();
      if (soundEnabled && (sev === "critical" || sev === "high")) {
        playAlertChime();
      }
    }
  }, [snapshot?.incidents, soundEnabled, playAlertChime]);

  const handleBulkFleetCommand = async (action: NodeCommandAction) => {
    if (!api) return;
    try {
      const res = await api.sendBulkNodeCommand(action);
      pushToast(
        "success",
        `Queued ${action.toUpperCase()} across ${res.queued} node(s)`
      );
      await fetchSnapshot(api);
    } catch (err) {
      pushToast(
        "error",
        err instanceof Error ? err.message : "Fleet bulk command failed"
      );
    }
  };

  const handleConfirmNodeCmd = async () => {
    if (!api || !pendingCmd) return;
    const { node, action } = pendingCmd;
    try {
      await api.sendNodeCommand(node.name, action);
      pushToast("success", `Queued ${action.toUpperCase()} for ${node.name}`);
      setPendingCmd(null);
      await fetchSnapshot(api);
    } catch (err) {
      pushToast("error", err instanceof Error ? err.message : "Command failed");
    }
  };

  if (!hydrated) {
    return <div className="min-h-screen bg-canvas" />;
  }

  if (!token || (!snapshot && authError)) {
    return (
      <AuthGate
        initialBaseURL={baseURL}
        error={authError}
        loading={loading}
        onAuthenticate={handleAuthenticate}
      />
    );
  }

  const allNodes = snapshot?.nodes ?? [];
  const allBans = snapshot?.bans ?? [];
  const allIncidents = snapshot?.incidents ?? [];
  const allPCAPs = snapshot?.pcaps ?? [];
  const whitelist = snapshot?.whitelist ?? [];
  const audit = snapshot?.audit ?? [];
  const canWrite = (snapshot?.role ?? "admin") === "admin";
  const scopeGroup = snapshot?.scope_group ?? "";
  const hubVersion = snapshot?.hub_version || "v3.0.0";

  const availableGroups = Array.from(
    new Set(allNodes.map((n) => (n.group ?? "").trim()).filter(Boolean))
  ).sort((a, b) => a.localeCompare(b));
  const activeGroup =
    selectedGroup !== "all" && availableGroups.includes(selectedGroup)
      ? selectedGroup
      : "all";

  const nodes =
    activeGroup === "all"
      ? allNodes
      : allNodes.filter((n) => (n.group ?? "").trim() === activeGroup);
  const visibleNodeNames = new Set(nodes.map((n) => n.name));
  const bans =
    activeGroup === "all"
      ? allBans
      : allBans.filter((b) => visibleNodeNames.has(b.source_node));
  const incidents =
    activeGroup === "all"
      ? allIncidents
      : allIncidents.filter((inc) => visibleNodeNames.has(inc.node_name));
  const pcaps =
    activeGroup === "all"
      ? allPCAPs
      : allPCAPs.filter((p) => visibleNodeNames.has(p.node_name));

  const selectedNode =
    selectedNodeName !== null
      ? nodes.find((n) => n.name === selectedNodeName) ?? null
      : null;

  const onlineCount = nodes.filter((n) => n.online).length;
  const xdpCount = nodes.filter(
    (n) => n.online && n.capture_mode.startsWith("xdp")
  ).length;
  const totalPPS = nodes.reduce(
    (a, n) => a + (n.online ? n.ingress_pps || 0 : 0),
    0
  );
  const totalMbps = nodes.reduce(
    (a, n) => a + (n.online ? bpsToMbps(n.ingress_bps || 0) : 0),
    0
  );
  const hubOrigin =
    baseURL || (typeof window !== "undefined" ? window.location.origin : "");

  const navItems: {
    id: NavView;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    badge?: number;
  }[] = [
    { id: "overview", label: "Overview", icon: LayoutDashboard },
    { id: "nodes", label: "Fleet Nodes", icon: Server, badge: nodes.length },
    {
      id: "incidents",
      label: "Incidents & Audit",
      icon: ShieldAlert,
      badge: incidents.length,
    },
    { id: "bans", label: "Shared Banlist", icon: ShieldBan, badge: bans.length },
    {
      id: "whitelist",
      label: "Fleet Whitelist",
      icon: ShieldCheck,
      badge: whitelist.length,
    },
    { id: "connect", label: "Connect Node", icon: Terminal },
  ];

  return (
    <div className="flex min-h-screen bg-canvas text-ink">
      {/* Left Navigation Sidebar */}
      <aside className="hidden w-60 shrink-0 flex-col border-r border-hairline bg-surface-1 md:flex">
        <div className="flex h-14 items-center gap-2.5 border-b border-hairline px-4">
          <AdargaMark className="h-6 w-6 shrink-0" />
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="text-[13px] font-semibold tracking-tight text-ink">
                ADARGA
              </span>
              <span className="rounded border border-hairline-strong bg-surface-3 px-1.5 py-px font-mono text-[10px] text-ink-tertiary">
                HUB
              </span>
            </div>
            <div className="truncate font-mono text-[10px] text-ink-quaternary">
              {hubVersion} · Control Plane
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = view === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setView(item.id)}
                className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-[13px] font-medium transition-colors ${
                  active
                    ? "bg-surface-3 text-ink"
                    : "text-ink-tertiary hover:bg-surface-2 hover:text-ink-secondary"
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon
                    className={`h-4 w-4 ${
                      active ? "text-primary-hover" : "text-ink-tertiary"
                    }`}
                  />
                  {item.label}
                </span>
                {item.badge !== undefined && (
                  <span className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-ink-tertiary tabular-nums">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="space-y-2.5 border-t border-hairline p-3">
          <div className="rounded-lg border border-hairline bg-surface-2 p-2.5">
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-ink-tertiary">Sync cadence</span>
              <button
                type="button"
                onClick={() => setPaused((p) => !p)}
                className="inline-flex items-center gap-1 font-mono text-ink-secondary hover:text-ink"
              >
                {paused ? (
                  <>
                    <Play className="h-3 w-3 text-semantic-warning" /> Paused
                  </>
                ) : (
                  <>
                    <Pause className="h-3 w-3 text-semantic-success" />{" "}
                    {pollMs / 1000}s
                  </>
                )}
              </button>
            </div>
            <div className="mt-2 grid grid-cols-3 gap-1">
              {[3000, 5000, 10000].map((ms) => (
                <button
                  key={ms}
                  type="button"
                  onClick={() => {
                    setPollMs(ms);
                    setPaused(false);
                  }}
                  className={`rounded py-0.5 font-mono text-[11px] transition-colors ${
                    !paused && pollMs === ms
                      ? "bg-surface-3 text-ink"
                      : "text-ink-quaternary hover:text-ink-secondary"
                  }`}
                >
                  {ms / 1000}s
                </button>
              ))}
            </div>
          </div>

          <button
            type="button"
            onClick={() => lockSession()}
            className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-hairline-strong bg-surface-2 px-3 py-2 text-xs font-medium text-ink-secondary transition-colors hover:border-hairline-tertiary hover:text-ink"
          >
            <Lock className="h-3.5 w-3.5" />
            Lock Session
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-3 border-b border-hairline bg-canvas/90 px-4 backdrop-blur-md sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex items-center gap-2 md:hidden">
              <AdargaMark className="h-5 w-5" />
              <span className="text-xs font-semibold">ADARGA</span>
            </div>

            <div className="hidden items-center gap-2 text-xs md:flex">
              <span className="text-ink-quaternary">Fleet Hub</span>
              <span className="text-ink-quaternary">/</span>
              <span className="font-medium text-ink">
                {navItems.find((n) => n.id === view)?.label}
              </span>
            </div>

            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[10px] font-medium ${
                degraded
                  ? "border-semantic-danger/30 bg-semantic-danger/10 text-semantic-danger"
                  : "border-semantic-success/30 bg-semantic-success/10 text-semantic-success"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  degraded
                    ? "bg-semantic-danger"
                    : "animate-pulse bg-semantic-success"
                }`}
              />
              {degraded
                ? "HUB UNREACHABLE"
                : sseLive
                  ? "LIVE SSE"
                  : "LIVE TELEMETRY"}
            </span>

            {snapshot?.actor && (
              <span className="hidden rounded-full border border-hairline-strong bg-surface-2 px-2 py-0.5 font-mono text-[10px] text-ink-secondary sm:inline-flex">
                {snapshot.actor}
              </span>
            )}

            {scopeGroup && (
              <span className="inline-flex items-center gap-1 rounded-full border border-primary/35 bg-primary/10 px-2 py-0.5 font-mono text-[10px] font-medium text-primary-hover">
                <Layers className="h-3 w-3" />
                SCOPE: {scopeGroup}
              </span>
            )}

            {!canWrite && (
              <span className="inline-flex items-center gap-1 rounded-full border border-semantic-warning/30 bg-semantic-warning/10 px-2 py-0.5 font-mono text-[10px] font-medium text-semantic-warning">
                <Eye className="h-3 w-3" />
                READ-ONLY VIEWER
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setShowPalette(true)}
              className="hidden items-center gap-2 rounded-lg border border-hairline-strong bg-surface-1 px-2.5 py-1.5 text-xs text-ink-tertiary transition-colors hover:border-hairline-tertiary hover:text-ink-secondary sm:inline-flex"
            >
              <Command className="h-3.5 w-3.5" />
              <span>Command</span>
              <kbd className="rounded border border-hairline bg-surface-2 px-1 font-mono text-[10px]">
                Ctrl K
              </kbd>
            </button>

            <button
              type="button"
              onClick={() => setSoundEnabled((v) => !v)}
              title={
                soundEnabled
                  ? "Mute critical attack alerts"
                  : "Enable audio alert chime on critical attacks"
              }
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                soundEnabled
                  ? "border-semantic-warning/40 bg-semantic-warning/10 text-semantic-warning"
                  : "border-hairline-strong bg-surface-1 text-ink-tertiary hover:text-ink-secondary"
              }`}
            >
              {soundEnabled ? (
                <Volume2 className="h-3.5 w-3.5" />
              ) : (
                <VolumeX className="h-3.5 w-3.5" />
              )}
              <span className="hidden lg:inline">
                {soundEnabled ? "Sound On" : "Muted"}
              </span>
            </button>

            <button
              type="button"
              onClick={() => api && void fetchSnapshot(api)}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-lg border border-hairline-strong bg-surface-1 px-2.5 py-1.5 text-xs font-medium text-ink-secondary transition-colors hover:border-hairline-tertiary hover:text-ink"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
              />
              <span className="hidden sm:inline">Refresh</span>
            </button>

            {canWrite && (
              <button
                type="button"
                onClick={() => setShowQuickBan(true)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-primary-hover"
              >
                <Plus className="h-3.5 w-3.5" />
                Fleet Ban
              </button>
            )}
          </div>
        </header>

        {/* Mobile navigation strip */}
        <div className="flex gap-1 overflow-x-auto border-b border-hairline bg-surface-1 px-3 py-2 md:hidden">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = view === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setView(item.id)}
                className={`inline-flex shrink-0 items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium ${
                  active ? "bg-surface-3 text-ink" : "text-ink-tertiary"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {item.label}
              </button>
            );
          })}
        </div>

        <main className="mx-auto w-full max-w-[1360px] flex-1 space-y-5 p-4 sm:p-6">
          {!scopeGroup && availableGroups.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 rounded-xl border border-hairline bg-surface-1 px-3.5 py-2.5">
              <span className="mr-1 inline-flex items-center gap-1.5 text-[11px] font-medium text-ink-tertiary">
                <Layers className="h-3.5 w-3.5 text-primary" />
                Group / Location
              </span>
              <button
                type="button"
                onClick={() => setSelectedGroup("all")}
                className={`rounded-md px-2.5 py-1 font-mono text-[11px] transition-colors ${
                  activeGroup === "all"
                    ? "bg-primary/20 font-medium text-primary-hover"
                    : "bg-surface-2 text-ink-tertiary hover:text-ink-secondary"
                }`}
              >
                All ({allNodes.length})
              </button>
              {availableGroups.map((grp) => {
                const count = allNodes.filter(
                  (n) => (n.group ?? "").trim() === grp
                ).length;
                return (
                  <button
                    key={grp}
                    type="button"
                    onClick={() => setSelectedGroup(grp)}
                    className={`rounded-md px-2.5 py-1 font-mono text-[11px] transition-colors ${
                      activeGroup === grp
                        ? "bg-primary/20 font-medium text-primary-hover"
                        : "bg-surface-2 text-ink-tertiary hover:text-ink-secondary"
                    }`}
                  >
                    {grp} ({count})
                  </button>
                );
              })}
            </div>
          )}

          {view === "overview" && (
            <>
              <div className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
                <KPICard
                  icon={Server}
                  label="Online VPS Nodes"
                  value={`${onlineCount} / ${nodes.length}`}
                  sub={`${xdpCount} running kernel XDP`}
                  accent="text-semantic-success"
                />
                <KPICard
                  icon={Activity}
                  label="Fleet Ingress Rate"
                  value={`${formatNumber(totalPPS)} pps`}
                  sub="Aggregated packet throughput"
                  accent="text-primary-hover"
                />
                <KPICard
                  icon={Gauge}
                  label="Fleet Bandwidth"
                  value={formatMbps(totalMbps)}
                  sub="Live wire-rate ingress"
                  accent="text-brand-secure"
                />
                <KPICard
                  icon={ShieldBan}
                  label="Shared Bans / Incidents"
                  value={`${bans.length} / ${incidents.length}`}
                  sub="Fail-open TTL synchronized"
                  accent="text-semantic-danger"
                />
              </div>

              <TelemetryChart points={history} />

              <GeoShieldCard
                policy={snapshot?.geo_shield}
                nowMs={nowMs}
                canWrite={canWrite}
                onEnable={handleEnableGeoShield}
                onDisable={handleDisableGeoShield}
              />

              <GeoAnalytics
                bans={bans}
                incidents={incidents}
                geoIPEnabled={Boolean(snapshot?.geoip_enabled)}
              />

              <div className="grid gap-5 xl:grid-cols-12">
                <div className="xl:col-span-7">
                  <NodesTable
                    nodes={nodes}
                    hubVersion={hubVersion}
                    canWrite={canWrite}
                    compact
                    onSelectNode={(n) => setSelectedNodeName(n.name)}
                    onRequestCommand={(node, action) =>
                      setPendingCmd({ node, action })
                    }
                  />
                </div>
                <div className="xl:col-span-5">
                  <BansPanel
                    bans={bans}
                    nowMs={nowMs}
                    canWrite={canWrite}
                    compact
                    onAddBan={handleAddBan}
                    onBulkAddBan={handleBulkAddBan}
                    onRemoveBan={handleRemoveBan}
                  />
                </div>
              </div>
            </>
          )}

          {view === "nodes" && (
            <div className="space-y-4">
              {canWrite && nodes.length > 0 && (
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-hairline bg-surface-1 px-4 py-3">
                  <div className="text-xs text-ink-secondary">
                    <span className="font-semibold text-ink">
                      Fleet-Wide Bulk Controls
                    </span>{" "}
                    · Apply an action across all {nodes.length} registered VPS
                    node(s)
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void handleBulkFleetCommand("observe_on")}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-semantic-warning/35 bg-semantic-warning/10 px-3 py-1.5 text-xs font-medium text-semantic-warning transition-colors hover:bg-semantic-warning/20"
                    >
                      <Eye className="h-3.5 w-3.5" />
                      Observe All
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleBulkFleetCommand("observe_off")}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-semantic-success/35 bg-semantic-success/10 px-3 py-1.5 text-xs font-medium text-semantic-success transition-colors hover:bg-semantic-success/20"
                    >
                      <Play className="h-3.5 w-3.5" />
                      Active All
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleBulkFleetCommand("update")}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-primary/35 bg-primary/10 px-3 py-1.5 text-xs font-medium text-primary-hover transition-colors hover:bg-primary/20"
                    >
                      <ArrowUpCircle className="h-3.5 w-3.5" />
                      Update All
                    </button>
                  </div>
                </div>
              )}
              <NodesTable
                nodes={nodes}
                hubVersion={hubVersion}
                canWrite={canWrite}
                onSelectNode={(n) => setSelectedNodeName(n.name)}
                onRequestCommand={(node, action) =>
                  setPendingCmd({ node, action })
                }
              />
            </div>
          )}

          {view === "incidents" && (
            <IncidentsPanel
              incidents={incidents}
              audit={audit}
              pcaps={pcaps}
              onDownloadPCAP={(p) => void handleDownloadPCAP(p)}
            />
          )}

          {view === "bans" && (
            <BansPanel
              bans={bans}
              nowMs={nowMs}
              canWrite={canWrite}
              onAddBan={handleAddBan}
              onBulkAddBan={handleBulkAddBan}
              onRemoveBan={handleRemoveBan}
            />
          )}

          {view === "whitelist" && (
            <WhitelistPanel
              entries={whitelist}
              canWrite={canWrite}
              onAdd={handleAddWhitelist}
              onRemove={handleRemoveWhitelist}
            />
          )}

          {view === "connect" && (
            <ConnectGuide
              hubOrigin={hubOrigin}
              sessionToken={canWrite ? token : ""}
            />
          )}
        </main>
      </div>

      {/* Node Detail Slide-Over Drawer */}
      {selectedNode && (
        <NodeDrawer
          node={selectedNode}
          hubVersion={hubVersion}
          history={nodeHistories[selectedNode.name] ?? []}
          canWrite={canWrite}
          onClose={() => setSelectedNodeName(null)}
          onCommand={(node, action) => void handleNodeAction(node, action)}
        />
      )}

      {/* Command Palette (Ctrl+K) */}
      <CommandPalette
        open={showPalette}
        nodes={nodes}
        canWrite={canWrite}
        onClose={() => setShowPalette(false)}
        onNavigate={(next) => setView(next)}
        onSelectNode={(n) => setSelectedNodeName(n.name)}
        onQuickBan={() => setShowQuickBan(true)}
        onRefresh={() => api && void fetchSnapshot(api)}
        onLock={() => lockSession()}
      />

      {/* Confirmation Modals */}
      {pendingCmd && (
        <NodeCommandModal
          node={pendingCmd.node}
          action={pendingCmd.action}
          onCancel={() => setPendingCmd(null)}
          onConfirm={handleConfirmNodeCmd}
        />
      )}

      {showQuickBan && canWrite && (
        <QuickBanModal
          onCancel={() => setShowQuickBan(false)}
          onSubmit={handleAddBan}
        />
      )}

      {/* Toast Notifications */}
      {toasts.length > 0 && (
        <div className="fixed right-4 bottom-4 z-50 flex flex-col gap-2">
          {toasts.map((t) => (
            <div
              key={t.id}
              className="flex items-center gap-2 rounded-lg border border-hairline-strong bg-surface-4 px-3.5 py-2.5 text-xs text-ink"
            >
              {t.kind === "success" ? (
                <CheckCircle2 className="h-4 w-4 text-semantic-success" />
              ) : (
                <AlertCircle className="h-4 w-4 text-semantic-danger" />
              )}
              <span>{t.message}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function KPICard({
  icon: Icon,
  label,
  value,
  sub,
  accent,
}: {
  icon: React.ComponentType<{ className?: string }>;
  label: string;
  value: string;
  sub: string;
  accent: string;
}) {
  return (
    <div className="rounded-xl border border-hairline bg-surface-1 p-4 transition-colors hover:border-hairline-strong">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-ink-tertiary">{label}</span>
        <Icon className={`h-4 w-4 ${accent}`} />
      </div>
      <div className="mt-2.5 font-mono text-2xl font-semibold tracking-[-0.025em] text-ink tabular-nums">
        {value}
      </div>
      <div className="mt-1 text-[11px] text-ink-quaternary">{sub}</div>
    </div>
  );
}
