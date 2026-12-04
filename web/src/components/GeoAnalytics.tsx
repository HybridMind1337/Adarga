"use client";

import React, { useMemo } from "react";
import { Crosshair, Globe } from "lucide-react";
import type { SharedBan, SharedIncident } from "@/lib/types";

interface GeoAnalyticsProps {
  bans: SharedBan[];
  incidents: SharedIncident[];
  geoIPEnabled: boolean;
}

interface RankRow {
  label: string;
  sub?: string;
  count: number;
}

export function GeoAnalytics({
  bans,
  incidents,
  geoIPEnabled,
}: GeoAnalyticsProps) {
  const topNetworks = useMemo(() => {
    const map = new Map<string, RankRow>();
    const add = (country?: string, asn?: number, org?: string) => {
      if (!country && !asn) return;
      const key = `${country || "??"}|${asn || 0}`;
      const label = asn
        ? `${country || "??"} · AS${asn}`
        : `${country || "Unknown"}`;
      const prev = map.get(key);
      if (prev) {
        prev.count += 1;
      } else {
        map.set(key, { label, sub: org || undefined, count: 1 });
      }
    };
    bans.forEach((b) => add(b.country, b.asn, b.as_org));
    incidents.forEach((i) => add(i.country, i.asn, i.as_org));
    return [...map.values()].sort((a, b) => b.count - a.count).slice(0, 6);
  }, [bans, incidents]);

  const topTargets = useMemo(() => {
    const map = new Map<string, RankRow>();
    incidents.forEach((inc) => {
      const label =
        inc.service_id ||
        (inc.dst_port ? `port:${inc.dst_port}` : inc.category);
      const prev = map.get(label);
      if (prev) {
        prev.count += 1;
      } else {
        map.set(label, { label, sub: inc.category, count: 1 });
      }
    });
    return [...map.values()].sort((a, b) => b.count - a.count).slice(0, 6);
  }, [incidents]);

  const maxNet = Math.max(1, ...topNetworks.map((r) => r.count));
  const maxTgt = Math.max(1, ...topTargets.map((r) => r.count));

  return (
    <div className="grid gap-5 lg:grid-cols-2">
      <div className="rounded-xl border border-hairline bg-surface-1 p-5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Globe className="h-4 w-4 text-brand-secure" />
            <h2 className="text-sm font-semibold text-ink">
              Top Attacking Countries & ASNs
            </h2>
          </div>
          <span
            className={`rounded-full border px-2 py-0.5 font-mono text-[10px] ${
              geoIPEnabled
                ? "border-semantic-success/30 bg-semantic-success/10 text-semantic-success"
                : "border-hairline-strong bg-surface-2 text-ink-quaternary"
            }`}
          >
            {geoIPEnabled ? "MMDB ACTIVE" : "MMDB OPTIONAL"}
          </span>
        </div>

        {topNetworks.length === 0 ? (
          <p className="mt-5 text-xs text-ink-quaternary">
            {geoIPEnabled
              ? "No GeoIP-enriched bans or incidents recorded yet."
              : "Configure --geoip-asn and --geoip-country (.mmdb) on adarga hub to enrich bans & attacks with ASN/Country."}
          </p>
        ) : (
          <div className="mt-4 space-y-3">
            {topNetworks.map((row) => (
              <div key={row.label}>
                <div className="mb-1 flex items-center justify-between text-xs">
                  <div className="min-w-0 truncate">
                    <span className="font-mono font-medium text-ink">
                      {row.label}
                    </span>
                    {row.sub && (
                      <span className="ml-2 text-ink-tertiary">{row.sub}</span>
                    )}
                  </div>
                  <span className="ml-2 shrink-0 font-mono text-ink-secondary tabular-nums">
                    {row.count}
                  </span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-3">
                  <div
                    className="h-full rounded-full bg-primary"
                    style={{ width: `${(row.count / maxNet) * 100}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="rounded-xl border border-hairline bg-surface-1 p-5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Crosshair className="h-4 w-4 text-semantic-danger" />
            <h2 className="text-sm font-semibold text-ink">
              Top Targeted Services & Ports
            </h2>
          </div>
          <span className="font-mono text-[11px] text-ink-quaternary tabular-nums">
            {incidents.length} events
          </span>
        </div>

        {topTargets.length === 0 ? (
          <p className="mt-5 text-xs text-ink-quaternary">
            No targeted service attacks recorded yet. Incidents from all connected VPS agents appear here automatically.
          </p>
        ) : (
          <div className="mt-4 space-y-3">
            {topTargets.map((row) => (
              <div key={row.label}>
                <div className="mb-1 flex items-center justify-between text-xs">
                  <div className="min-w-0 truncate">
                    <span className="font-mono font-medium text-ink">
                      {row.label}
                    </span>
                    {row.sub && (
                      <span className="ml-2 text-ink-tertiary">{row.sub}</span>
                    )}
                  </div>
                  <span className="ml-2 shrink-0 font-mono text-ink-secondary tabular-nums">
                    {row.count}
                  </span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-3">
                  <div
                    className="h-full rounded-full bg-semantic-danger/80"
                    style={{ width: `${(row.count / maxTgt) * 100}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
