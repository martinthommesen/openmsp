import * as stylex from "@stylexjs/stylex"

import { tokens } from "./tokens.stylex"

export const lightTheme = stylex.createTheme(tokens, {
  bgCanvas: "#F6F8FA",
  bgSurface: "#FFFFFF",
  bgSubtle: "#EEF2F6",
  bgSelected: "#E6F4F1",
  bgOverlay: "rgba(15, 23, 42, 0.48)",
  borderDefault: "#D8E0E8",
  borderStrong: "#94A3B8",
  textPrimary: "#0F172A",
  textSecondary: "#475569",
  textMuted: "#526277",
  accent: "#0F766E",
  accentFg: "#FFFFFF",
  accentSubtle: "#CCFBF1",
  criticalText: "#B91C1C",
  criticalBg: "#FEE2E2",
  criticalBorder: "#FECACA",
  warningText: "#B45309",
  warningBg: "#FEF3C7",
  warningBorder: "#FDE68A",
  healthyText: "#15803D",
  healthyBg: "#DCFCE7",
  healthyBorder: "#BBF7D0",
  focusRing: "#0D9488",
  fontSans:
    '-apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, Helvetica, Arial, sans-serif',
  fontMono:
    '"JetBrains Mono", "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace',
  radiusSm: "0.25rem",
  radiusMd: "0.375rem",
  radiusLg: "0.5rem",
})

export const darkTheme = stylex.createTheme(tokens, {
  bgCanvas: "#0B0F14",
  bgSurface: "#111720",
  bgSubtle: "#17202C",
  bgSelected: "#112829",
  bgOverlay: "rgba(3, 7, 12, 0.72)",
  borderDefault: "#263445",
  borderStrong: "#475B73",
  textPrimary: "#F1F5F9",
  textSecondary: "#CBD5E1",
  textMuted: "#94A3B8",
  accent: "#2DD4BF",
  accentFg: "#042F2E",
  accentSubtle: "#133534",
  criticalText: "#FCA5A5",
  criticalBg: "#351317",
  criticalBorder: "#682026",
  warningText: "#FCD34D",
  warningBg: "#33240B",
  warningBorder: "#634510",
  healthyText: "#86EFAC",
  healthyBg: "#102E1D",
  healthyBorder: "#1C5332",
  focusRing: "#5EEAD4",
  fontSans:
    '-apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, Helvetica, Arial, sans-serif',
  fontMono:
    '"JetBrains Mono", "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace',
  radiusSm: "0.25rem",
  radiusMd: "0.375rem",
  radiusLg: "0.5rem",
})
