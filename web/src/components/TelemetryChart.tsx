"use client";

import React, { useMemo, useState } from "react";
import { Activity, ArrowDownLeft, ArrowUpRight } from "lucide-react";
import { formatMbps, formatNumber, type TelemetryPoint } from "@/lib/types";

interface TelemetryChartProps {
  points: TelemetryPoint[];
}

export function TelemetryChart({ points }: TelemetryChartProps) {
  const [metric, setMetric] = useState<"pps" | "mbps">("pps");
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const width = 760;
  const height = 210;
  const padX = 12;
  const padTop = 18;
  const padBottom = 26;
  const innerW = width - padX * 2;
  const innerH = height - padTop - padBottom;

  const series = useMemo(() => {
    const vals = points.map((p) => (metric === "pps" ? p.pps : p.mbps));
    const maxVal = Math.max(metric === "pps" ? 100 : 1, ...vals) * 1.15;
    const peak = vals.length ? Math.max(...vals) : 0;
    const current = vals.length ? vals[vals.length - 1] : 0;
    const avg = vals.length ? vals.reduce((a, b) => a + b, 0) / vals.length : 0;

    const coords = points.map((p, idx) => {
      const x =
        points.length <= 1
          ? padX + innerW
          : padX + (idx / (points.length - 1)) * innerW;
      const v = metric === "pps" ? p.pps : p.mbps;
      const y = padTop + innerH - (v / maxVal) * innerH;
      return { x, y, v, point: p };
    });

    const linePath = coords
      .map((c, i) => `${i === 0 ? "M" : "L"} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`)
      .join(" ");

    const areaPath =
      coords.length > 0
        ? `${linePath} L ${coords[coords.length - 1].x.toFixed(1)} ${(padTop + innerH).toFixed(1)} L ${coords[0].x.toFixed(1)} ${(padTop + innerH).toFixed(1)} Z`
        : "";

    return { coords, linePath, areaPath, maxVal, peak, current, avg };
  }, [points, metric, innerW, innerH]);

  const active =
    hoverIdx !== null && series.coords[hoverIdx]
      ? series.coords[hoverIdx]
      : series.coords[series.coords.length - 1] ?? null;

  const formatMetric = (v: number) =>
    metric === "pps" ? `${formatNumber(v)} pps` : formatMbps(v);

  return (
    <div className="rounded-xl border border-hairline bg-surface-1 p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-primary" />
            <h2 className="text-sm font-semibold tracking-[-0.01em] text-ink">
              Live Fleet Traffic Telemetry
            </h2>
          </div>
          <p className="mt-0.5 text-xs text-ink-tertiary">
            Aggregated kernel ingress across online VPS nodes (rolling window)
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="hidden items-center gap-4 border-r border-hairline pr-4 text-xs sm:flex">
            <div>
              <span className="text-ink-quaternary">Current </span>
              <span className="font-mono font-medium text-ink tabular-nums">
                {formatMetric(series.current)}
              </span>
            </div>
            <div>
              <span className="text-ink-quaternary">Peak </span>
              <span className="font-mono font-medium text-ink-secondary tabular-nums">
                {formatMetric(series.peak)}
              </span>
            </div>
            <div>
              <span className="text-ink-quaternary">Avg </span>
              <span className="font-mono font-medium text-ink-secondary tabular-nums">
                {formatMetric(series.avg)}
              </span>
            </div>
          </div>

          <div className="inline-flex rounded-lg border border-hairline bg-surface-2 p-0.5">
            <button
              type="button"
              onClick={() => setMetric("pps")}
              className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                metric === "pps"
                  ? "bg-surface-3 text-ink"
                  : "text-ink-tertiary hover:text-ink-secondary"
              }`}
            >
              PPS
            </button>
            <button
              type="button"
              onClick={() => setMetric("mbps")}
              className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                metric === "mbps"
                  ? "bg-surface-3 text-ink"
                  : "text-ink-tertiary hover:text-ink-secondary"
              }`}
            >
              Bandwidth
            </button>
          </div>
        </div>
      </div>

      <div className="relative mt-4">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="h-[210px] w-full overflow-visible"
          onMouseLeave={() => setHoverIdx(null)}
        >
          <defs>
            <linearGradient id="adargaAreaGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#5e6ad2" stopOpacity="0.28" />
              <stop offset="100%" stopColor="#5e6ad2" stopOpacity="0.0" />
            </linearGradient>
          </defs>

          {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
            const y = padTop + innerH * (1 - ratio);
            const val = series.maxVal * ratio;
            return (
              <g key={ratio}>
                <line
                  x1={padX}
                  x2={width - padX}
                  y1={y}
                  y2={y}
                  stroke="#23252a"
                  strokeWidth="1"
                  strokeDasharray={ratio === 0 ? undefined : "3 3"}
                />
                <text
                  x={width - padX}
                  y={y - 4}
                  textAnchor="end"
                  className="fill-ink-quaternary font-mono text-[10px]"
                >
                  {metric === "pps" ? formatNumber(val) : `${val.toFixed(1)}M`}
                </text>
              </g>
            );
          })}

          {series.areaPath && (
            <path d={series.areaPath} fill="url(#adargaAreaGrad)" />
          )}
          {series.linePath && (
            <path
              d={series.linePath}
              fill="none"
              stroke="#5e6ad2"
              strokeWidth="2"
              strokeLinejoin="round"
              strokeLinecap="round"
            />
          )}

          {active && (
            <g>
              <line
                x1={active.x}
                x2={active.x}
                y1={padTop}
                y2={padTop + innerH}
                stroke="#3e3e44"
                strokeWidth="1"
                strokeDasharray="2 2"
              />
              <circle
                cx={active.x}
                cy={active.y}
                r="4"
                fill="#828fff"
                stroke="#0f1011"
                strokeWidth="2"
              />
            </g>
          )}

          {series.coords.map((c, idx) => {
            const step =
              series.coords.length > 1
                ? innerW / (series.coords.length - 1)
                : innerW;
            return (
              <rect
                key={c.point.ts}
                x={Math.max(padX, c.x - step / 2)}
                y={padTop}
                width={Math.max(8, step)}
                height={innerH}
                fill="transparent"
                onMouseEnter={() => setHoverIdx(idx)}
              />
            );
          })}

          {series.coords.length > 0 && (
            <>
              <text
                x={padX}
                y={height - 6}
                className="fill-ink-quaternary font-mono text-[10px]"
              >
                {series.coords[0].point.label}
              </text>
              <text
                x={width - padX}
                y={height - 6}
                textAnchor="end"
                className="fill-ink-quaternary font-mono text-[10px]"
              >
                {series.coords[series.coords.length - 1].point.label}
              </text>
            </>
          )}
        </svg>

        {active && (
          <div className="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-hairline pt-3 text-xs text-ink-tertiary">
            <div className="flex items-center gap-4 font-mono tabular-nums">
              <span className="inline-flex items-center gap-1.5 text-ink-secondary">
                <ArrowDownLeft className="h-3.5 w-3.5 text-primary" />
                Ingress: {formatNumber(active.point.pps)} pps (
                {formatMbps(active.point.mbps)})
              </span>
              <span className="inline-flex items-center gap-1.5 text-ink-tertiary">
                <ArrowUpRight className="h-3.5 w-3.5 text-semantic-success" />
                Egress: {formatNumber(active.point.egressPps)} pps
              </span>
            </div>
            <span className="font-mono text-[11px] text-ink-quaternary">
              Sampled at {active.point.label}
            </span>
          </div>
        )}
      </div>
    </div>
  );
}
