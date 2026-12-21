import * as stylex from "@stylexjs/stylex"

const DARK = "@media (prefers-color-scheme: dark)"

/**
 * Canonical OpenMSP Design Tokens (`@openmsp/ui/tokens.stylex`).
 * Built for high-density Nordic SRE operations with automatic system dark mode,
 * WCAG 2.2 AA contrast (>= 4.5:1 text, >= 3:1 UI boundaries), and explicit
 * `stylex.createTheme` overrides in `themes.stylex.ts`.
 */
export const tokens = stylex.defineVars({
  bgCanvas: {
    default: "#F6F8FA",
    [DARK]: "#0B0F14",
  },
  bgSurface: {
    default: "#FFFFFF",
    [DARK]: "#111720",
  },
  bgSubtle: {
    default: "#EEF2F6",
    [DARK]: "#17202C",
  },
  bgSelected: {
    default: "#E6F4F1",
    [DARK]: "#112829",
  },
  bgOverlay: {
    default: "rgba(15, 23, 42, 0.48)",
    [DARK]: "rgba(3, 7, 12, 0.72)",
  },
  borderDefault: {
    default: "#D8E0E8",
    [DARK]: "#263445",
  },
  borderStrong: {
    default: "#94A3B8",
    [DARK]: "#475B73",
  },
  textPrimary: {
    default: "#0F172A",
    [DARK]: "#F1F5F9",
  },
  textSecondary: {
    default: "#475569",
    [DARK]: "#CBD5E1",
  },
  textMuted: {
    default: "#526277",
    [DARK]: "#94A3B8",
  },
  accent: {
    default: "#0F766E",
    [DARK]: "#2DD4BF",
  },
  accentFg: {
    default: "#FFFFFF",
    [DARK]: "#042F2E",
  },
  accentSubtle: {
    default: "#CCFBF1",
    [DARK]: "#133534",
  },
  criticalText: {
    default: "#B91C1C",
    [DARK]: "#FCA5A5",
  },
  criticalBg: {
    default: "#FEE2E2",
    [DARK]: "#351317",
  },
  criticalBorder: {
    default: "#FECACA",
    [DARK]: "#682026",
  },
  warningText: {
    default: "#B45309",
    [DARK]: "#FCD34D",
  },
  warningBg: {
    default: "#FEF3C7",
    [DARK]: "#33240B",
  },
  warningBorder: {
    default: "#FDE68A",
    [DARK]: "#634510",
  },
  healthyText: {
    default: "#15803D",
    [DARK]: "#86EFAC",
  },
  healthyBg: {
    default: "#DCFCE7",
    [DARK]: "#102E1D",
  },
  healthyBorder: {
    default: "#BBF7D0",
    [DARK]: "#1C5332",
  },
  focusRing: {
    default: "#0D9488",
    [DARK]: "#5EEAD4",
  },
  fontSans:
    '-apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, Helvetica, Arial, sans-serif',
  fontMono:
    '"JetBrains Mono", "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace',
  radiusSm: "0.25rem",
  radiusMd: "0.375rem",
  radiusLg: "0.5rem",
})
