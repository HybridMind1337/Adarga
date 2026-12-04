"use client";

import React, { useEffect, useMemo, useState } from "react";
import {
  LayoutDashboard,
  Lock,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import type { NavView, NodeHeartbeat } from "@/lib/types";

interface CommandPaletteProps {
  open: boolean;
  nodes: NodeHeartbeat[];
  canWrite: boolean;
  onClose: () => void;
  onNavigate: (view: NavView) => void;
  onSelectNode: (node: NodeHeartbeat) => void;
  onQuickBan: () => void;
  onRefresh: () => void;
  onLock: () => void;
}

interface PaletteItem {
  id: string;
  group: string;
  label: string;
  hint?: string;
  icon: React.ComponentType<{ className?: string }>;
  action: () => void;
}

export function CommandPalette({
  open,
  nodes,
  canWrite,
  onClose,
  onNavigate,
  onSelectNode,
  onQuickBan,
  onRefresh,
  onLock,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);

  useEffect(() => {
    if (open) {
      setQuery("");
      setActiveIdx(0);
    }
  }, [open]);

  const items = useMemo<PaletteItem[]>(() => {
    const base: PaletteItem[] = [
      {
        id: "nav-overview",
        group: "Navigation",
        label: "Go to Overview",
        icon: LayoutDashboard,
        action: () => onNavigate("overview"),
      },
      {
        id: "nav-nodes",
        group: "Navigation",
        label: "Go to Fleet Nodes",
        icon: Server,
        action: () => onNavigate("nodes"),
      },
      {
        id: "nav-incidents",
        group: "Navigation",
        label: "Go to Incidents & Audit Log",
        icon: ShieldAlert,
        action: () => onNavigate("incidents"),
      },
      {
        id: "nav-bans",
        group: "Navigation",
        label: "Go to Shared Banlist",
        icon: ShieldBan,
        action: () => onNavigate("bans"),
      },
      {
        id: "nav-whitelist",
        group: "Navigation",
        label: "Go to Fleet Whitelist",
        icon: ShieldCheck,
        action: () => onNavigate("whitelist"),
      },
      {
        id: "nav-connect",
        group: "Navigation",
        label: "Connect New VPS Node",
        icon: Terminal,
        action: () => onNavigate("connect"),
      },
      {
        id: "act-refresh",
        group: "Actions",
        label: "Refresh Live Telemetry",
        icon: RefreshCw,
        action: onRefresh,
      },
      {
        id: "act-lock",
        group: "Actions",
        label: "Lock Hub Session",
        icon: Lock,
        action: onLock,
      },
    ];

    if (canWrite) {
      base.splice(6, 0, {
        id: "act-ban",
        group: "Actions",
        label: "Propagate Fleet-Wide Ban",
        hint: "IP or CIDR",
        icon: ShieldBan,
        action: onQuickBan,
      });
    }

    const nodeItems: PaletteItem[] = nodes.map((n) => ({
      id: `node-${n.name}`,
      group: "VPS Fleet",
      label: `Inspect ${n.name}`,
      hint: `${n.host_ip || ""} · ${n.online ? "ONLINE" : "OFFLINE"}`,
      icon: Server,
      action: () => onSelectNode(n),
    }));

    const all = [...nodeItems, ...base];
    const q = query.trim().toLowerCase();
    if (!q) return all;
    return all.filter(
      (i) =>
        i.label.toLowerCase().includes(q) ||
        (i.hint ?? "").toLowerCase().includes(q) ||
        i.group.toLowerCase().includes(q)
    );
  }, [
    nodes,
    canWrite,
    query,
    onNavigate,
    onSelectNode,
    onQuickBan,
    onRefresh,
    onLock,
  ]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query]);

  if (!open) return null;

  const execute = (item?: PaletteItem) => {
    if (!item) return;
    onClose();
    item.action();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 px-4 pt-24 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        className="w-full max-w-lg overflow-hidden rounded-xl border border-hairline-strong bg-surface-2"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 border-b border-hairline px-4 py-3">
          <Search className="h-4 w-4 text-ink-tertiary" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") onClose();
              else if (e.key === "ArrowDown") {
                e.preventDefault();
                setActiveIdx((i) => Math.min(items.length - 1, i + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActiveIdx((i) => Math.max(0, i - 1));
              } else if (e.key === "Enter") {
                e.preventDefault();
                execute(items[activeIdx]);
              }
            }}
            placeholder="Jump to VPS node, view, or command..."
            autoFocus
            className="w-full bg-transparent text-sm text-ink placeholder:text-ink-quaternary focus:outline-none"
          />
          <kbd className="rounded border border-hairline-strong bg-surface-3 px-1.5 py-0.5 font-mono text-[10px] text-ink-tertiary">
            ESC
          </kbd>
        </div>

        <div className="max-h-80 overflow-y-auto p-2">
          {items.length === 0 ? (
            <div className="py-8 text-center text-xs text-ink-quaternary">
              No matching commands or VPS nodes.
            </div>
          ) : (
            items.map((item, idx) => {
              const Icon = item.icon;
              const selected = idx === activeIdx;
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setActiveIdx(idx)}
                  onClick={() => execute(item)}
                  className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs transition-colors ${
                    selected
                      ? "bg-surface-3 text-ink"
                      : "text-ink-secondary hover:bg-surface-3/60"
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon
                      className={`h-3.5 w-3.5 ${
                        selected ? "text-primary-hover" : "text-ink-tertiary"
                      }`}
                    />
                    <span className="font-medium">{item.label}</span>
                  </span>
                  <span className="font-mono text-[10px] text-ink-quaternary">
                    {item.hint || item.group}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
