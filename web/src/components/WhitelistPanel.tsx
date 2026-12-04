"use client";

import React, { useMemo, useState } from "react";
import {
  Check,
  Copy,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import type { WhitelistEntry } from "@/lib/types";

interface WhitelistPanelProps {
  entries: WhitelistEntry[];
  canWrite: boolean;
  onAdd: (prefix: string, reason: string) => Promise<void>;
  onRemove: (prefix: string) => Promise<void>;
}

export function WhitelistPanel({
  entries,
  canWrite,
  onAdd,
  onRemove,
}: WhitelistPanelProps) {
  const [prefix, setPrefix] = useState("");
  const [reason, setReason] = useState("trusted operator infrastructure");
  const [search, setSearch] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter(
      (e) =>
        e.prefix.toLowerCase().includes(q) ||
        e.reason.toLowerCase().includes(q) ||
        e.added_by.toLowerCase().includes(q)
    );
  }, [entries, search]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!prefix.trim() || submitting || !canWrite) return;
    setSubmitting(true);
    try {
      await onAdd(prefix.trim(), reason.trim() || "operator fleet whitelist");
      setPrefix("");
    } finally {
      setSubmitting(false);
    }
  };

  const handleCopy = (val: string) => {
    navigator.clipboard?.writeText(val).catch(() => {});
    setCopied(val);
    setTimeout(() => setCopied(null), 1500);
  };

  return (
    <div className="rounded-xl border border-hairline bg-surface-1">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline px-5 py-4">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-semantic-success" />
          <h2 className="text-sm font-semibold tracking-[-0.01em] text-ink">
            Global Fleet Whitelist
          </h2>
          <span className="rounded-md border border-hairline bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-ink-tertiary tabular-nums">
            {filtered.length}
          </span>
        </div>

        <div className="relative">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-ink-quaternary" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter whitelisted CIDR..."
            className="w-52 rounded-lg border border-hairline-strong bg-surface-2 py-1.5 pr-3 pl-8 text-xs text-ink placeholder:text-ink-quaternary focus:border-primary focus:outline-none"
          />
        </div>
      </div>

      {canWrite && (
        <form
          onSubmit={handleSubmit}
          className="flex flex-wrap items-center gap-2.5 border-b border-hairline bg-surface-2/40 px-5 py-3.5"
        >
          <input
            type="text"
            value={prefix}
            onChange={(e) => setPrefix(e.target.value)}
            placeholder="Trusted IP or CIDR (e.g. 203.0.113.5/32)"
            required
            className="min-w-[230px] flex-1 rounded-lg border border-hairline-strong bg-surface-2 px-3 py-2 font-mono text-xs text-ink placeholder:text-ink-quaternary focus:border-primary focus:outline-none"
          />
          <input
            type="text"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Reason (office bastion, Prometheus scraper...)"
            className="min-w-[200px] flex-1 rounded-lg border border-hairline-strong bg-surface-2 px-3 py-2 text-xs text-ink placeholder:text-ink-quaternary focus:border-primary focus:outline-none"
          />
          <button
            type="submit"
            disabled={submitting || !prefix.trim()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-semantic-success/40 bg-semantic-success/15 px-3.5 py-2 text-xs font-medium text-semantic-success transition-colors hover:bg-semantic-success/25 disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" />
            {submitting ? "Syncing..." : "Whitelist Across Fleet"}
          </button>
        </form>
      )}

      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left">
          <thead>
            <tr className="border-b border-hairline bg-surface-2/60 text-[11px] font-medium tracking-wider text-ink-tertiary uppercase">
              <th className="px-5 py-2.5">Prefix / IP</th>
              <th className="px-4 py-2.5">Reason</th>
              <th className="px-4 py-2.5">Added By</th>
              <th className="px-4 py-2.5">Synced At</th>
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
                  No global fleet whitelist entries yet. Each VPS automatically preserves its own local SSH admin session and loopback protections.
                </td>
              </tr>
            ) : (
              filtered.map((entry) => (
                <tr key={entry.prefix} className="hover:bg-surface-2/60">
                  <td className="px-5 py-3">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[13px] font-medium text-ink">
                        {entry.prefix}
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy(entry.prefix)}
                        aria-label={`Copy ${entry.prefix}`}
                        className="rounded p-1 text-ink-quaternary hover:bg-surface-3 hover:text-ink-secondary"
                      >
                        {copied === entry.prefix ? (
                          <Check className="h-3 w-3 text-semantic-success" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                      </button>
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs text-ink-secondary">
                    {entry.reason}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-ink-tertiary">
                    {entry.added_by}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-ink-quaternary">
                    {new Date(entry.added_at).toLocaleString()}
                  </td>
                  {canWrite && (
                    <td className="px-5 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => onRemove(entry.prefix)}
                        className="inline-flex items-center gap-1 rounded-md border border-hairline-strong bg-surface-2 px-2.5 py-1 text-xs font-medium text-ink-secondary hover:text-ink"
                      >
                        <Trash2 className="h-3 w-3" />
                        Remove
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
