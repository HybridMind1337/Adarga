"use client";

import React, { useMemo, useState } from "react";
import {
  Check,
  Clock,
  Copy,
  Download,
  Globe,
  ListPlus,
  Plus,
  Search,
  ShieldBan,
  Trash2,
} from "lucide-react";
import {
  csvEscape,
  downloadTextFile,
  formatRemaining,
  type SharedBan,
} from "@/lib/types";

interface BansPanelProps {
  bans: SharedBan[];
  nowMs: number;
  canWrite: boolean;
  compact?: boolean;
  onAddBan: (prefix: string, ttlSeconds: number, reason: string) => Promise<void>;
  onBulkAddBan?: (
    prefixes: string[],
    ttlSeconds: number,
    reason: string
  ) => Promise<void>;
  onRemoveBan: (prefix: string) => Promise<void>;
}

const TTL_PRESETS = [
  { label: "15m", seconds: 900 },
  { label: "30m", seconds: 1800 },
  { label: "1h", seconds: 3600 },
  { label: "6h", seconds: 21600 },
  { label: "24h", seconds: 86400 },
];

export function BansPanel({
  bans,
  nowMs,
  canWrite,
  compact = false,
  onAddBan,
  onBulkAddBan,
  onRemoveBan,
}: BansPanelProps) {
  const [prefix, setPrefix] = useState("");
  const [bulkMode, setBulkMode] = useState(false);
  const [bulkText, setBulkText] = useState("");
  const [ttlSeconds, setTtlSeconds] = useState(1800);
  const [reason, setReason] = useState("operator fleet ban");
  const [submitting, setSubmitting] = useState(false);
  const [search, setSearch] = useState("");
  const [copiedPrefix, setCopiedPrefix] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return bans;
    return bans.filter(
      (b) =>
        b.prefix.toLowerCase().includes(q) ||
        b.source_node.toLowerCase().includes(q) ||
        b.reason.toLowerCase().includes(q) ||
        (b.country ?? "").toLowerCase().includes(q) ||
        (b.as_org ?? "").toLowerCase().includes(q)
    );
  }, [bans, search]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting || !canWrite) return;
    setSubmitting(true);
    try {
      if (bulkMode && onBulkAddBan) {
        const list = bulkText
          .split(/[\s,;]+/)
          .map((s) => s.trim())
          .filter(Boolean);
        if (list.length > 0) {
          await onBulkAddBan(
            list,
            ttlSeconds,
            reason.trim() || "operator bulk fleet ban"
          );
          setBulkText("");
        }
      } else if (prefix.trim()) {
        await onAddBan(
          prefix.trim(),
          ttlSeconds,
          reason.trim() || "operator fleet ban"
        );
        setPrefix("");
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleCopy = (val: string) => {
    navigator.clipboard?.writeText(val).catch(() => {});
    setCopiedPrefix(val);
    setTimeout(() => setCopiedPrefix(null), 1500);
  };

  const exportCSV = () => {
    const headers = [
      "prefix",
      "source_node",
      "country",
      "asn",
      "as_org",
      "reason",
      "expires_at",
    ];
    const rows = filtered.map((b) =>
      [
        b.prefix,
        b.source_node,
        b.country ?? "",
        b.asn ?? "",
        b.as_org ?? "",
        b.reason,
        b.expires_at,
      ]
        .map(csvEscape)
        .join(",")
    );
    downloadTextFile(
      `adarga-fleet-bans-${new Date().toISOString().slice(0, 10)}.csv`,
      [headers.join(","), ...rows].join("\n"),
      "text/csv"
    );
  };

  const exportJSON = () => {
    downloadTextFile(
      `adarga-fleet-bans-${new Date().toISOString().slice(0, 10)}.json`,
      JSON.stringify(filtered, null, 2),
      "application/json"
    );
  };

  return (
    <div className="rounded-xl border border-hairline bg-surface-1">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline px-5 py-4">
        <div className="flex items-center gap-2">
          <ShieldBan className="h-4 w-4 text-semantic-danger" />
          <h2 className="text-sm font-semibold tracking-[-0.01em] text-ink">
            Shared Fleet Banlist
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
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search CIDR, country, ASN..."
                className="w-52 rounded-lg border border-hairline-strong bg-surface-2 py-1.5 pr-3 pl-8 text-xs text-ink placeholder:text-ink-quaternary focus:border-primary focus:outline-none"
              />
            </div>

            {canWrite && onBulkAddBan && (
              <button
                type="button"
                onClick={() => setBulkMode((v) => !v)}
                className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                  bulkMode
                    ? "border-primary/40 bg-primary/15 text-primary-hover"
                    : "border-hairline-strong bg-surface-2 text-ink-secondary hover:text-ink"
                }`}
              >
                <ListPlus className="h-3.5 w-3.5" />
                Bulk
              </button>
            )}

            <button
              type="button"
              onClick={exportCSV}
              className="inline-flex items-center gap-1 rounded-lg border border-hairline-strong bg-surface-2 px-2.5 py-1.5 text-xs text-ink-secondary hover:text-ink"
            >
              <Download className="h-3.5 w-3.5" />
              CSV
            </button>
            <button
              type="button"
              onClick={exportJSON}
              className="inline-flex items-center gap-1 rounded-lg border border-hairline-strong bg-surface-2 px-2.5 py-1.5 text-xs text-ink-secondary hover:text-ink"
            >
              <Download className="h-3.5 w-3.5" />
              JSON
            </button>
          </div>
        )}
      </div>

      {!compact && canWrite && (
        <form
          onSubmit={handleSubmit}
          className="space-y-2.5 border-b border-hairline bg-surface-2/40 px-5 py-3.5"
        >
          {bulkMode ? (
            <textarea
              rows={3}
              value={bulkText}
              onChange={(e) => setBulkText(e.target.value)}
              placeholder="Paste multiple IPs or CIDRs separated by newlines, spaces, or commas..."
              required
              className="w-full rounded-lg border border-hairline-strong bg-surface-2 p-3 font-mono text-xs text-ink placeholder:text-ink-quaternary focus:border-primary focus:outline-none"
            />
          ) : null}

          <div className="flex flex-wrap items-center gap-2.5">
            {!bulkMode && (
              <input
                type="text"
                value={prefix}
                onChange={(e) => setPrefix(e.target.value)}
                placeholder="IP or CIDR (e.g. 198.51.100.42 or 203.0.113.0/24)"
                required
                className="min-w-[230px] flex-1 rounded-lg border border-hairline-strong bg-surface-2 px-3 py-2 font-mono text-xs text-ink placeholder:text-ink-quaternary focus:border-primary focus:outline-none"
              />
            )}

            <div className="inline-flex rounded-lg border border-hairline-strong bg-surface-2 p-0.5">
              {TTL_PRESETS.map((p) => (
                <button
                  key={p.seconds}
                  type="button"
                  onClick={() => setTtlSeconds(p.seconds)}
                  className={`rounded-md px-2 py-1 font-mono text-[11px] transition-colors ${
                    ttlSeconds === p.seconds
                      ? "bg-surface-3 font-medium text-ink"
                      : "text-ink-tertiary hover:text-ink-secondary"
                  }`}
                >
                  {p.label}
                </button>
              ))}
            </div>

            <input
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Reason"
              className="min-w-[160px] flex-1 rounded-lg border border-hairline-strong bg-surface-2 px-3 py-2 text-xs text-ink placeholder:text-ink-quaternary focus:border-primary focus:outline-none"
            />

            <button
              type="submit"
              disabled={submitting || (bulkMode ? !bulkText.trim() : !prefix.trim())}
              className="inline-flex items-center gap-1.5 rounded-lg border border-semantic-danger/40 bg-semantic-danger/15 px-3.5 py-2 text-xs font-medium text-semantic-danger transition-colors hover:bg-semantic-danger/25 disabled:opacity-50"
            >
              <Plus className="h-3.5 w-3.5" />
              {submitting
                ? "Propagating..."
                : bulkMode
                  ? "Bulk Ban Fleet"
                  : "Ban Across Fleet"}
            </button>
          </div>
        </form>
      )}

      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left">
          <thead>
            <tr className="border-b border-hairline bg-surface-2/60 text-[11px] font-medium tracking-wider text-ink-tertiary uppercase">
              <th className="px-5 py-2.5">Prefix / IP</th>
              <th className="px-4 py-2.5">Origin / GeoIP</th>
              <th className="px-4 py-2.5">Reason</th>
              <th className="px-4 py-2.5 text-right">Fail-Open TTL</th>
              {canWrite && <th className="px-5 py-2.5 text-right">Action</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-hairline text-[13px]">
            {filtered.length === 0 ? (
              <tr>
                <td
                  colSpan={canWrite ? 5 : 4}
                  className="px-5 py-10 text-center text-xs text-ink-tertiary"
                >
                  No active shared fleet bans. Local node whitelists and SSH guards remain enforced independently on every VPS.
                </td>
              </tr>
            ) : (
              filtered.map((b) => (
                <tr
                  key={b.prefix}
                  className="transition-colors hover:bg-surface-2/60"
                >
                  <td className="px-5 py-3">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[13px] font-medium text-ink">
                        {b.prefix}
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy(b.prefix)}
                        aria-label={`Copy ${b.prefix}`}
                        className="rounded p-1 text-ink-quaternary transition-colors hover:bg-surface-3 hover:text-ink-secondary"
                      >
                        {copiedPrefix === b.prefix ? (
                          <Check className="h-3 w-3 text-semantic-success" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                      </button>
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="rounded-md border border-hairline bg-surface-2 px-2 py-0.5 font-mono text-[11px] text-ink-secondary">
                        {b.source_node}
                      </span>
                      {(b.country || b.asn) && (
                        <span
                          title={b.as_org || ""}
                          className="inline-flex items-center gap-1 rounded-md border border-hairline bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] text-ink-tertiary"
                        >
                          <Globe className="h-2.5 w-2.5 text-brand-secure" />
                          {b.country || "??"}
                          {b.asn ? ` · AS${b.asn}` : ""}
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="max-w-xs truncate px-4 py-3 text-xs text-ink-secondary">
                    {b.reason}
                  </td>
                  <td className="px-4 py-3 text-right font-mono text-xs text-ink-tertiary tabular-nums">
                    <span className="inline-flex items-center gap-1">
                      <Clock className="h-3 w-3 text-ink-quaternary" />
                      {formatRemaining(b.expires_at, nowMs)}
                    </span>
                  </td>
                  {canWrite && (
                    <td className="px-5 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => onRemoveBan(b.prefix)}
                        className="inline-flex items-center gap-1 rounded-md border border-hairline-strong bg-surface-2 px-2.5 py-1 text-xs font-medium text-ink-secondary transition-colors hover:border-hairline-tertiary hover:text-ink"
                      >
                        <Trash2 className="h-3 w-3" />
                        Unban
                      </button>
                    </td>
                  )}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
