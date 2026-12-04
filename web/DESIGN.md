# Adarga Fleet Hub — Design System (`DESIGN.md`)

Inspired by the Linear dark precision design system from `VoltAgent/awesome-design-md`, adapted for a high-density Linux DDoS & Network Security Operations Center (SOC).

## Color Palette

### Canvas & Surface Ladder (Dark Only)
- `canvas`: `#010102` — Deep obsidian page base
- `surface-1`: `#0f1011` — Sidebar, primary panels, metric cards
- `surface-2`: `#141516` — Elevated controls, table headers, hover surfaces, modals
- `surface-3`: `#18191a` — Active navigation pills, recessed code/badge surfaces
- `surface-4`: `#191a1b` — Highest elevated overlays and tooltips

### Hairline Borders (1px Structural Depth, No Heavy Shadows)
- `hairline`: `#23252a` — Primary card and panel boundaries
- `hairline-strong`: `#34343a` — Interactive controls, inputs, focusable surfaces
- `hairline-tertiary`: `#3e3e44` — Active/hover border highlights

### Brand & Semantic Security Accents
- `primary`: `#5e6ad2` — Primary CTA, active indicators, focus rings
- `primary-hover`: `#828fff` — Hover highlight
- `brand-secure`: `#7a7fad` — Security metadata accent
- `success`: `#27a644` — Online nodes, active XDP/TCX, mitigation healthy
- `warning`: `#f59e0b` — Observe-only mode, elevated traffic
- `danger`: `#e5484d` — Panic state, active fleet bans, destructive actions

### Ink Hierarchy
- `ink`: `#f7f8f8` — Headings, KPI values, primary identifiers
- `ink-secondary`: `#d0d6e0` — Body copy, table cells
- `ink-tertiary`: `#8a8f98` — Secondary labels, metadata, column headers
- `ink-quaternary`: `#62666d` — Timestamps, disabled states, placeholders

## Typography
- **UI / Display**: `Inter`, `-apple-system`, `BlinkMacSystemFont`, `Segoe UI`, `Roboto`, `sans-serif` with tight negative tracking (`-0.02em`) on headings.
- **Technical / Telemetry**: `JetBrains Mono`, `Geist Mono`, `ui-monospace`, `SFMono-Regular`, `Menlo`, `monospace` with `tabular-nums` on all PPS, BPS, CIDR, IP, and countdown figures.

## Iconography & Rules
- Strictly crisp **Lucide** stroke icons (`1.75px` stroke weight, `14px`–`18px`).
- **Zero emojis** anywhere in the UI.
- Subtle `1px` borders and micro-contrast surface elevation instead of noisy gradients or drop shadows.
