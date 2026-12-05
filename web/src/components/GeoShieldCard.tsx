"use client";

import React, { useState } from "react";
import { Globe, ShieldAlert, ShieldCheck, ShieldOff } from "lucide-react";
import { formatRemaining, type GeoShieldPolicy } from "@/lib/types";

interface GeoShieldCardProps {
  policy?: GeoShieldPolicy;
  nowMs: number;
  canWrite: boolean;
  onEnable: (
    countries: string[],
    asns: number[],
    ttlSeconds: number,
    reason: string
  ) => Promise<void>;
  onDisable: () => Promise<void>;
}

const PRESETS: { label: string; countries: string[] }[] = [
  { label: "BG Only", countries: ["BG"] },
  { label: "BG + Balkans", countries: ["BG", "RO", "GR", "RS", "MK", "TR"] },
  {
    label: "EU Core",
    countries: ["BG", "DE", "NL", "FR", "PL", "RO", "GR", "AT", "CZ", "IT"],
  },
];

export function GeoShieldCard({
  policy,
  nowMs,
  canWrite,
  onEnable,
  onDisable,
}: GeoShieldCardProps) {
  const [countriesInput, setCountriesInput] = useState("BG, DE, RO, GR, NL");
  const [asnsInput, setAsnsInput] = useState("");
  const [ttlSeconds, setTtlSeconds] = useState(900);
  const [reason, setReason] = useState("Emergency foreign botnet shield");
  const [busy, setBusy] = useState(false);

  const active = Boolean(
    policy?.active &&
      policy.expires_at &&
      new Date(policy.expires_at).getTime() > nowMs
  );

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canWrite || busy) return;
    const countries = countriesInput
      .split(/[\s,;]+/)
      .map((s) => s.trim().toUpperCase())
      .filter((s) => s.length === 2);
    const asns = asnsInput
      .split(/[\s,;]+/)
      .map((s) => Number.parseInt(s.replace(/^AS/i, ""), 10))
      .filter((n) => Number.isFinite(n) && n > 0);
    if (countries.length === 0 && asns.length === 0) return;

    setBusy(true);
    try {
      await onEnable(countries, asns, ttlSeconds, reason);
    } finally {
      setBusy(false);
    }
  };

  const handleDisable = async () => {
    if (!canWrite || busy) return;
    setBusy(true);
    try {
      await onDisable();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className={`rounded-xl border p-5 transition-colors ${
        active
          ? "border-semantic-warning/40 bg-semantic-warning/5"
          : "border-hairline bg-surface-1"
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          {active ? (
            <ShieldAlert className="h-4 w-4 text-semantic-warning" />
          ) : (
            <Globe className="h-4 w-4 text-brand-secure" />
          )}
          <div>
            <h2 className="text-sm font-semibold text-ink">
              GeoIP / ASN Emergency Shield (Soft Mode)
            </h2>
            <p className="text-[11px] text-ink-tertiary">
              Temporarily blocks non-allowed foreign flooders across all nodes
              with fail-open TTL. Connected players (Active Player Shield) and
              whitelists are never blocked.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {active && policy?.expires_at ? (
            <>
              <span className="rounded-full border border-semantic-warning/40 bg-semantic-warning/15 px-2.5 py-0.5 font-mono text-[11px] font-medium text-semantic-warning tabular-nums">
                ACTIVE · {formatRemaining(policy.expires_at, nowMs)}
              </span>
              {canWrite && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleDisable()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-semantic-danger/40 bg-semantic-danger/10 px-3 py-1.5 text-xs font-medium text-semantic-danger transition-colors hover:bg-semantic-danger/20"
                >
                  <ShieldOff className="h-3.5 w-3.5" />
                  Disable Shield
                </button>
              )}
            </>
          ) : (
            <span className="rounded-full border border-hairline-strong bg-surface-2 px-2.5 py-0.5 font-mono text-[10px] text-ink-quaternary">
              STANDBY
            </span>
          )}
        </div>
      </div>

      {active && policy ? (
        <div className="mt-4 flex flex-wrap items-center gap-3 rounded-lg border border-semantic-warning/30 bg-surface-2 px-3.5 py-2.5 text-xs">
          <span className="inline-flex items-center gap-1.5 font-medium text-semantic-success">
            <ShieldCheck className="h-3.5 w-3.5" />
            Allowed Countries:
          </span>
          <span className="font-mono text-ink">
            {(policy.allowed_countries ?? []).join(", ") || "none"}
          </span>
          {(policy.allowed_asns ?? []).length > 0 && (
            <>
              <span className="text-ink-quaternary">·</span>
              <span className="font-mono text-ink-secondary">
                ASNs: {(policy.allowed_asns ?? []).map((a) => `AS${a}`).join(", ")}
              </span>
            </>
          )}
          {policy.issued_by && (
            <span className="ml-auto font-mono text-[11px] text-ink-tertiary">
              by {policy.issued_by}
            </span>
          )}
        </div>
      ) : (
        canWrite && (
          <form onSubmit={(e) => void handleSubmit(e)} className="mt-4 space-y-3">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-ink-quaternary">Presets:</span>
              {PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => setCountriesInput(p.countries.join(", "))}
                  className="rounded-md border border-hairline-strong bg-surface-2 px-2 py-0.5 font-mono text-[11px] text-ink-secondary transition-colors hover:border-primary/40 hover:text-ink"
                >
                  {p.label}
                </button>
              ))}
            </div>

            <div className="grid gap-2.5 sm:grid-cols-12">
              <input
                type="text"
                value={countriesInput}
                onChange={(e) => setCountriesInput(e.target.value)}
                placeholder="Allowed ISO-2 countries (e.g. BG, DE, NL)"
                className="rounded-lg border border-hairline-strong bg-surface-2 px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-quaternary focus:border-primary focus:outline-none sm:col-span-4"
              />
              <input
                type="text"
                value={asnsInput}
                onChange={(e) => setAsnsInput(e.target.value)}
                placeholder="Optional ASNs (e.g. 6802, 8866)"
                className="rounded-lg border border-hairline-strong bg-surface-2 px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-quaternary focus:border-primary focus:outline-none sm:col-span-3"
              />
              <select
                value={ttlSeconds}
                onChange={(e) => setTtlSeconds(Number(e.target.value))}
                className="rounded-lg border border-hairline-strong bg-surface-2 px-2.5 py-1.5 font-mono text-xs text-ink focus:border-primary focus:outline-none sm:col-span-2"
              >
                <option value={300}>5m TTL</option>
                <option value={900}>15m TTL</option>
                <option value={1800}>30m TTL</option>
                <option value={3600}>1h TTL</option>
              </select>
              <button
                type="submit"
                disabled={busy}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-semantic-warning px-3 py-1.5 text-xs font-semibold text-canvas transition-opacity hover:opacity-90 disabled:opacity-50 sm:col-span-3"
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                Engage GeoShield
              </button>
            </div>
            <input
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Audit reason"
              className="w-full rounded-lg border border-hairline bg-surface-2 px-3 py-1 text-[11px] text-ink-secondary placeholder:text-ink-quaternary focus:border-primary focus:outline-none"
            />
          </form>
        )
      )}
    </div>
  );
}
