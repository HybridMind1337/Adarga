"use client";

import React, { useMemo, useState } from "react";
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Download,
  Globe,
  History,
  Search,
  ShieldAlert,
} from "lucide-react";
import {
  csvEscape,
  downloadTextFile,
  formatNumber,
  type AuditEntry,
  type PCAPMeta,
  type SharedIncident,
} from "@/lib/types";

interface IncidentsPanelProps {
  incidents: SharedIncident[];
  audit: AuditEntry[];
  pcaps?: PCAPMeta[];
  onDownloadPCAP?: (pcap: PCAPMeta) => void;
}

export function IncidentsPanel({
  incidents,
  audit,
  pcaps = [],
  onDownloadPCAP,
}: IncidentsPanelProps) {
  const [subTab, setSubTab] = useState<"incidents" | "audit">("incidents");
  const [query, setQuery] = useState("");
  const [sevFilter, setSevFilter] = useState<string>("all");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const filteredIncidents = useMemo(() => {
    const q = query.trim().toLowerCase();
    return incidents.filter((inc) => {
      if (sevFilter !== "all" && inc.severity.toLowerCase() !== sevFilter) {
        return false;
      }
      if (!q) return true;
      return (
        inc.node_name.toLowerCase().includes(q) ||
        inc.category.toLowerCase().includes(q) ||
        inc.summary.toLowerCase().includes(q) ||
        (inc.country ?? "").toLowerCase().includes(q) ||
        (inc.as_org ?? "").toLowerCase().includes(q) ||
        (inc.top_sources ?? []).some((s) => s.toLowerCase().includes(q))
      );
    });
  }, [incidents, query, sevFilter]);

  const filteredAudit = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return audit;
    return audit.filter(
      (a) =>
        a.action.toLowerCase().includes(q) ||
        a.target.toLowerCase().includes(q) ||
        a.actor.toLowerCase().includes(q) ||
        a.detail.toLowerCase().includes(q)
    );
  }, [audit, query]);

  const exportJSON = () => {
    downloadTextFile(
      `adarga-incidents-${new Date().toISOString().slice(0, 10)}.json`,
      JSON.stringify(filteredIncidents, null, 2),
      "application/json"
    );
  };

  const exportCSV = () => {
    const headers = [
      "started_at",
      "node",
      "severity",
      "category",
      "service_id",
      "observed",
      "baseline",
      "threshold",
      "confidence",
      "country",
      "asn",
      "summary",
    ];
    const rows = filteredIncidents.map((i) =>
      [
        i.started_at,
        i.node_name,
        i.severity,
        i.category,
        i.service_id ?? "",
        i.observed,
        i.baseline,
        i.threshold,
        i.confidence,
        i.country ?? "",
        i.asn ?? "",
        i.summary,
      ]
        .map(csvEscape)
        .join(",")
    );
    downloadTextFile(
      `adarga-incidents-${new Date().toISOString().slice(0, 10)}.csv`,
      [headers.join(","), ...rows].join("\n"),
      "text/csv"
    );
  };

  return (
    <div className="space-y-4">
      {pcaps.length > 0 && (
        <div className="rounded-xl border border-hairline bg-surface-1 p-4">
          <div className="mb-2.5 flex items-center justify-between">
            <span className="inline-flex items-center gap-2 text-xs font-semibold text-ink">
              <Download className="h-3.5 w-3.5 text-brand-secure" />
              Captured Forensic PCAPs (Wireshark)
            </span>
            <span className="font-mono text-[11px] text-ink-quaternary tabular-nums">
              {pcaps.length} file(s)
            </span>
          </div>
          <div className="flex flex-wrap gap-2">
            {pcaps.map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => onDownloadPCAP?.(p)}
                className="inline-flex items-center gap-2 rounded-lg border border-hairline-strong bg-surface-2 px-3 py-1.5 font-mono text-[11px] text-ink-secondary transition-colors hover:border-primary/40 hover:text-ink"
              >
                <Download className="h-3 w-3 text-primary-hover" />
                <span>{p.node_name}</span>
                <span className="text-ink-quaternary">/</span>
                <span className="text-ink">{p.filename}</span>
                <span className="text-ink-quaternary">
                  ({Math.max(1, Math.round(p.size_bytes / 1024))} KB)
                </span>
              </button>
            ))}
          </div>
        </div>
      )}
    <div className="rounded-xl border border-hairline bg-surface-1">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline px-5 py-4">
        <div className="inline-flex rounded-lg border border-hairline bg-surface-2 p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setSubTab("incidents")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors ${
              subTab === "incidents"
                ? "bg-surface-3 text-ink"
                : "text-ink-tertiary hover:text-ink-secondary"
            }`}
          >
            <ShieldAlert className="h-3.5 w-3.5 text-semantic-danger" />
            Attack Incidents
            <span className="font-mono text-[11px] text-ink-quaternary tabular-nums">
              {incidents.length}
            </span>
          </button>
          <button
            type="button"
            onClick={() => setSubTab("audit")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors ${
              subTab === "audit"
                ? "bg-surface-3 text-ink"
                : "text-ink-tertiary hover:text-ink-secondary"
            }`}
          >
            <History className="h-3.5 w-3.5 text-primary" />
            Operator & Health Audit
            <span className="font-mono text-[11px] text-ink-quaternary tabular-nums">
              {audit.length}
            </span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-ink-quaternary" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search node, IP, ASN, category..."
              className="w-52 rounded-lg border border-hairline-strong bg-surface-2 py-1.5 pr-3 pl-8 text-xs text-ink placeholder:text-ink-quaternary focus:border-primary focus:outline-none"
            />
          </div>

          {subTab === "incidents" && (
            <>
              <div className="inline-flex rounded-lg border border-hairline bg-surface-2 p-0.5 text-xs">
                {(["all", "critical", "high", "medium"] as const).map((s) => (
                  <button
                    key={s}
                    type="button"
                    onClick={() => setSevFilter(s)}
                    className={`rounded-md px-2 py-1 capitalize transition-colors ${
                      sevFilter === s
                        ? "bg-surface-3 font-medium text-ink"
                        : "text-ink-tertiary hover:text-ink-secondary"
                    }`}
                  >
                    {s}
                  </button>
                ))}
              </div>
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
            </>
          )}
        </div>
      </div>

      {subTab === "incidents" ? (
        <div className="divide-y divide-hairline">
          {filteredIncidents.length === 0 ? (
            <div className="px-5 py-12 text-center text-xs text-ink-tertiary">
              No attack incidents recorded in the current fleet window. All VPS nodes are operating within learned seasonal baselines.
            </div>
          ) : (
            filteredIncidents.map((inc) => {
              const open = expandedId === inc.id;
              return (
                <div key={inc.id} className="transition-colors hover:bg-surface-2/50">
                  <button
                    type="button"
                    onClick={() => setExpandedId(open ? null : inc.id)}
                    className="flex w-full items-center justify-between gap-3 px-5 py-3.5 text-left"
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      {open ? (
                        <ChevronDown className="h-4 w-4 shrink-0 text-ink-quaternary" />
                      ) : (
                        <ChevronRight className="h-4 w-4 shrink-0 text-ink-quaternary" />
                      )}
                      <SeverityPill severity={inc.severity} />
                      <span className="rounded border border-hairline bg-surface-2 px-2 py-0.5 font-mono text-[11px] text-ink-secondary">
                        {inc.node_name}
                      </span>
                      <span className="font-mono text-xs font-medium text-ink">
                        {inc.category}
                      </span>
                      <span className="hidden truncate text-xs text-ink-tertiary md:inline">
                        {inc.summary}
                      </span>
                    </div>

                    <div className="flex shrink-0 items-center gap-3 font-mono text-[11px] text-ink-tertiary tabular-nums">
                      {(inc.country || inc.asn) && (
                        <span className="inline-flex items-center gap-1 rounded border border-hairline bg-surface-2 px-1.5 py-0.5 text-[10px] text-ink-secondary">
                          <Globe className="h-3 w-3 text-brand-secure" />
                          {inc.country || "??"}
                          {inc.asn ? ` · AS${inc.asn}` : ""}
                        </span>
                      )}
                      <span>{new Date(inc.started_at).toLocaleTimeString()}</span>
                    </div>
                  </button>

                  {open && (
                    <div className="border-t border-hairline bg-canvas/70 px-12 py-4 text-xs">
                      <p className="text-ink-secondary">{inc.summary}</p>
                      <div className="mt-3 grid gap-2.5 sm:grid-cols-4">
                        <ExplainBox
                          label="Observed"
                          value={formatNumber(inc.observed)}
                        />
                        <ExplainBox
                          label="Seasonal Baseline"
                          value={`${formatNumber(inc.baseline)} (±${formatNumber(inc.baseline_mad)})`}
                        />
                        <ExplainBox
                          label="Trigger Threshold"
                          value={formatNumber(inc.threshold)}
                        />
                        <ExplainBox
                          label="Confidence / Target"
                          value={`${Math.round(inc.confidence * 100)}% · ${inc.service_id || `port:${inc.dst_port ?? 0}`}`}
                        />
                      </div>
                      {inc.top_sources && inc.top_sources.length > 0 && (
                        <div className="mt-3 flex flex-wrap items-center gap-1.5">
                          <span className="text-ink-quaternary">Top Sources:</span>
                          {inc.top_sources.map((src) => (
                            <code
                              key={src}
                              className="rounded border border-hairline bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-ink-secondary"
                            >
                              {src}
                            </code>
                          ))}
                          {inc.as_org && (
                            <span className="text-ink-tertiary">({inc.as_org})</span>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className="border-b border-hairline bg-surface-2/60 text-[11px] font-medium tracking-wider text-ink-tertiary uppercase">
                <th className="px-5 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">Action</th>
                <th className="px-4 py-2.5">Target</th>
                <th className="px-4 py-2.5">Actor</th>
                <th className="px-5 py-2.5">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline text-xs">
              {filteredAudit.length === 0 ? (
                <tr>
                  <td
                    colSpan={5}
                    className="px-5 py-10 text-center text-ink-tertiary"
                  >
                    No audit events recorded yet.
                  </td>
                </tr>
              ) : (
                filteredAudit.map((a) => (
                  <tr key={a.id} className="hover:bg-surface-2/50">
                    <td className="px-5 py-3 font-mono text-[11px] text-ink-quaternary tabular-nums">
                      {new Date(a.timestamp).toLocaleString()}
                    </td>
                    <td className="px-4 py-3">
                      <span className="rounded border border-hairline-strong bg-surface-2 px-2 py-0.5 font-mono text-[11px] text-ink">
                        {a.action}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-ink-secondary">
                      {a.target}
                    </td>
                    <td className="px-4 py-3 font-mono text-ink-tertiary">
                      {a.actor}
                    </td>
                    <td className="px-5 py-3 text-ink-tertiary">{a.detail}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}
      </div>
    </div>
  );
}

function SeverityPill({ severity }: { severity: string }) {
  const s = severity.toLowerCase();
  const cls =
    s === "critical"
      ? "border-semantic-danger/35 bg-semantic-danger/10 text-semantic-danger"
      : s === "high"
        ? "border-semantic-warning/35 bg-semantic-warning/10 text-semantic-warning"
        : "border-primary/35 bg-primary/10 text-primary-hover";
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-medium uppercase ${cls}`}
    >
      <AlertTriangle className="h-2.5 w-2.5" />
      {s}
    </span>
  );
}

function ExplainBox({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg border border-hairline bg-surface-1 px-3 py-2">
      <div className="text-[10px] text-ink-quaternary uppercase">{label}</div>
      <div className="mt-0.5 font-mono text-xs font-medium text-ink tabular-nums">
        {value}
      </div>
    </div>
  );
}
