"use client";

import React, { useState } from "react";
import { AlertTriangle, Flame, Play, ShieldBan, X } from "lucide-react";
import type { NodeHeartbeat } from "@/lib/types";

interface NodeCommandModalProps {
  node: NodeHeartbeat;
  action: "panic" | "resume";
  onCancel: () => void;
  onConfirm: () => Promise<void>;
}

export function NodeCommandModal({
  node,
  action,
  onCancel,
  onConfirm,
}: NodeCommandModalProps) {
  const [busy, setBusy] = useState(false);
  const isPanic = action === "panic";

  const handleConfirm = async () => {
    setBusy(true);
    try {
      await onConfirm();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs">
      <div
        role="dialog"
        aria-modal="true"
        className="w-full max-w-md rounded-xl border border-hairline-strong bg-surface-2 p-6"
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div
              className={`flex h-9 w-9 items-center justify-center rounded-lg border ${
                isPanic
                  ? "border-semantic-danger/35 bg-semantic-danger/15 text-semantic-danger"
                  : "border-primary/35 bg-primary/15 text-primary-hover"
              }`}
            >
              {isPanic ? (
                <AlertTriangle className="h-4 w-4" />
              ) : (
                <Play className="h-4 w-4" />
              )}
            </div>
            <div>
              <h3 className="text-sm font-semibold text-ink">
                {isPanic ? "Trigger Emergency Panic" : "Resume Active Protection"}
              </h3>
              <p className="font-mono text-xs text-ink-tertiary">{node.name}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onCancel}
            className="rounded-md p-1 text-ink-tertiary hover:bg-surface-3 hover:text-ink"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="mt-4 text-xs leading-relaxed text-ink-secondary">
          {isPanic
            ? `Queueing PANIC on ${node.name} will immediately flush all Adarga-owned firewall rules and XDP filters on its next heartbeat and persist protection_disabled=true until explicitly resumed.`
            : `Queueing RESUME on ${node.name} will re-enable autonomous mitigation and shared fleet ban enforcement on its next sync cycle.`}
        </p>

        <div className="mt-6 flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={onCancel}
            disabled={busy}
            className="rounded-lg border border-hairline-strong bg-surface-3 px-3.5 py-2 text-xs font-medium text-ink-secondary hover:text-ink"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={handleConfirm}
            disabled={busy}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium text-white transition-colors disabled:opacity-50 ${
              isPanic
                ? "bg-semantic-danger hover:bg-semantic-danger/90"
                : "bg-primary hover:bg-primary-hover"
            }`}
          >
            {isPanic ? <Flame className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
            {busy ? "Queueing..." : isPanic ? "Confirm Panic" : "Confirm Resume"}
          </button>
        </div>
      </div>
    </div>
  );
}

interface QuickBanModalProps {
  onCancel: () => void;
  onSubmit: (prefix: string, ttlSeconds: number, reason: string) => Promise<void>;
}

export function QuickBanModal({ onCancel, onSubmit }: QuickBanModalProps) {
  const [prefix, setPrefix] = useState("");
  const [ttlSeconds, setTtlSeconds] = useState(1800);
  const [reason, setReason] = useState("operator fleet ban");
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!prefix.trim() || busy) return;
    setBusy(true);
    try {
      await onSubmit(prefix.trim(), ttlSeconds, reason.trim() || "operator fleet ban");
      onCancel();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs">
      <div
        role="dialog"
        aria-modal="true"
        className="w-full max-w-md rounded-xl border border-hairline-strong bg-surface-2 p-6"
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-semantic-danger/35 bg-semantic-danger/15 text-semantic-danger">
              <ShieldBan className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-ink">
                Propagate Fleet-Wide Ban
              </h3>
              <p className="text-xs text-ink-tertiary">
                Enforced on every connected VPS via local guard & fail-open TTL
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onCancel}
            className="rounded-md p-1 text-ink-tertiary hover:bg-surface-3 hover:text-ink"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-3.5">
          <div>
            <label className="mb-1 block text-xs font-medium text-ink-secondary">
              IP Address or CIDR
            </label>
            <input
              type="text"
              value={prefix}
              onChange={(e) => setPrefix(e.target.value)}
              placeholder="198.51.100.42 or 203.0.113.0/24"
              autoFocus
              required
              className="w-full rounded-lg border border-hairline-strong bg-surface-1 px-3 py-2 font-mono text-xs text-ink placeholder:text-ink-quaternary focus:border-primary focus:outline-none"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-ink-secondary">
              Fail-Open TTL (seconds, max 86400)
            </label>
            <input
              type="number"
              min={60}
              max={86400}
              value={ttlSeconds}
              onChange={(e) => setTtlSeconds(Number(e.target.value) || 1800)}
              className="w-full rounded-lg border border-hairline-strong bg-surface-1 px-3 py-2 font-mono text-xs text-ink focus:border-primary focus:outline-none"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-ink-secondary">
              Audit Reason
            </label>
            <input
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Confirmed volumetric attacker"
              className="w-full rounded-lg border border-hairline-strong bg-surface-1 px-3 py-2 text-xs text-ink placeholder:text-ink-quaternary focus:border-primary focus:outline-none"
            />
          </div>

          <div className="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onCancel}
              className="rounded-lg border border-hairline-strong bg-surface-3 px-3.5 py-2 text-xs font-medium text-ink-secondary hover:text-ink"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy || !prefix.trim()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-semantic-danger px-3.5 py-2 text-xs font-medium text-white hover:bg-semantic-danger/90 disabled:opacity-50"
            >
              <ShieldBan className="h-3.5 w-3.5" />
              {busy ? "Propagating..." : "Ban Across Fleet"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
