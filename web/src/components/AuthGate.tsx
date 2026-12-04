"use client";

import React, { useState } from "react";
import { ArrowRight, Eye, EyeOff, KeyRound, Lock, ShieldCheck } from "lucide-react";
import { AdargaMark } from "./AdargaMark";

interface AuthGateProps {
  initialBaseURL: string;
  error: string;
  loading: boolean;
  onAuthenticate: (token: string, baseURL: string) => void;
}

export function AuthGate({
  initialBaseURL,
  error,
  loading,
  onAuthenticate,
}: AuthGateProps) {
  const [token, setToken] = useState("");
  const [baseURL, setBaseURL] = useState(initialBaseURL);
  const [showToken, setShowToken] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(Boolean(initialBaseURL));

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!token.trim()) return;
    onAuthenticate(token.trim(), baseURL.trim());
  };

  return (
    <div className="relative flex min-h-screen flex-col items-center justify-center overflow-hidden bg-canvas px-4 py-12">
      {/* Subtle Linear ambient glow */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute top-0 left-1/2 h-[420px] w-[720px] -translate-x-1/2 -translate-y-1/2 rounded-full opacity-25 blur-[120px]"
        style={{
          background:
            "radial-gradient(circle, rgba(94,106,210,0.45) 0%, rgba(1,1,2,0) 70%)",
        }}
      />

      <div className="relative z-10 w-full max-w-[420px]">
        <div className="mb-7 flex flex-col items-center text-center">
          <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-hairline-strong bg-surface-1">
            <AdargaMark className="h-7 w-7" />
          </div>
          <div className="inline-flex items-center gap-1.5 rounded-full border border-hairline bg-surface-1 px-2.5 py-0.5 font-mono text-[11px] font-medium tracking-wider text-ink-tertiary uppercase">
            <ShieldCheck className="h-3 w-3 text-primary" />
            Adarga Control Plane
          </div>
          <h1 className="mt-3 text-2xl font-semibold tracking-[-0.025em] text-ink">
            Fleet Hub Sign In
          </h1>
          <p className="mt-1.5 text-[13px] leading-relaxed text-ink-tertiary">
            Authenticate with your shared Bearer token configured on{" "}
            <code className="rounded bg-surface-3 px-1.5 py-0.5 font-mono text-[12px] text-ink-secondary">
              adarga hub
            </code>
            .
          </p>
        </div>

        <div className="rounded-xl border border-hairline bg-surface-1 p-6">
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label
                htmlFor="hub-token"
                className="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-ink-secondary"
              >
                <KeyRound className="h-3.5 w-3.5 text-ink-tertiary" />
                Fleet Bearer Token
              </label>
              <div className="relative">
                <input
                  id="hub-token"
                  type={showToken ? "text" : "password"}
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder="Enter ADARGA_FLEET_TOKEN"
                  autoComplete="off"
                  autoFocus
                  required
                  className="w-full rounded-lg border border-hairline-strong bg-surface-2 py-2.5 pr-10 pl-3 font-mono text-[13px] text-ink placeholder:text-ink-quaternary focus:border-primary focus:ring-2 focus:ring-primary/25 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowToken((v) => !v)}
                  aria-label={showToken ? "Hide token" : "Show token"}
                  className="absolute top-1/2 right-2.5 -translate-y-1/2 rounded p-1 text-ink-tertiary transition-colors hover:text-ink"
                >
                  {showToken ? (
                    <EyeOff className="h-4 w-4" />
                  ) : (
                    <Eye className="h-4 w-4" />
                  )}
                </button>
              </div>
            </div>

            <div>
              <button
                type="button"
                onClick={() => setShowAdvanced((v) => !v)}
                className="text-xs font-medium text-ink-tertiary transition-colors hover:text-ink-secondary"
              >
                {showAdvanced ? "Hide custom Hub endpoint" : "Use custom Hub endpoint"}
              </button>

              {showAdvanced && (
                <div className="mt-2">
                  <label
                    htmlFor="hub-url"
                    className="mb-1 block text-xs font-medium text-ink-tertiary"
                  >
                    Hub API URL (leave empty for same-origin)
                  </label>
                  <input
                    id="hub-url"
                    type="url"
                    value={baseURL}
                    onChange={(e) => setBaseURL(e.target.value)}
                    placeholder="https://hub.example.com"
                    className="w-full rounded-lg border border-hairline-strong bg-surface-2 px-3 py-2 font-mono text-[12px] text-ink placeholder:text-ink-quaternary focus:border-primary focus:ring-2 focus:ring-primary/25 focus:outline-none"
                  />
                </div>
              )}
            </div>

            {error && (
              <div
                role="alert"
                className="rounded-lg border border-semantic-danger/30 bg-semantic-danger/10 px-3 py-2 text-xs text-semantic-danger"
              >
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={loading || !token.trim()}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-primary px-4 py-2.5 text-[13px] font-medium text-white transition-colors hover:bg-primary-hover disabled:cursor-not-allowed disabled:opacity-50"
            >
              <span>{loading ? "Verifying session..." : "Connect to Fleet Hub"}</span>
              <ArrowRight className="h-4 w-4" />
            </button>
          </form>
        </div>

        <div className="mt-5 flex items-center justify-center gap-2 text-[11px] text-ink-quaternary">
          <Lock className="h-3 w-3" />
          <span>Token is held in browser sessionStorage only and never persisted to disk.</span>
        </div>
      </div>
    </div>
  );
}
