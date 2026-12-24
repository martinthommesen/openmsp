import * as stylex from "@stylexjs/stylex"

// Native controls, page chrome and tenant palettes follow the same
// inherited color-scheme, including explicit light and dark preferences.
export const tokens = stylex.defineVars({
  bgCanvas: "light-dark(#F6F8FA, #0B0F14)",
  bgSurface: "light-dark(#FFFFFF, #111720)",
  bgSubtle: "light-dark(#EEF2F6, #17202C)",
  bgSelected: "light-dark(#E6F4F1, #112829)",
  bgOverlay: "light-dark(rgba(15, 23, 42, 0.48), rgba(3, 7, 12, 0.72))",
  borderDefault: "light-dark(#D8E0E8, #263445)",
  borderStrong: "light-dark(#718298, #6A809A)",
  textPrimary: "light-dark(#0F172A, #F1F5F9)",
  textSecondary: "light-dark(#475569, #CBD5E1)",
  textMuted: "light-dark(#526277, #94A3B8)",
  accent: "light-dark(#0F766E, #2DD4BF)",
  accentFg: "light-dark(#FFFFFF, #042F2E)",
  accentSubtle: "light-dark(#CCFBF1, #133534)",
  criticalText: "light-dark(#B91C1C, #FCA5A5)",
  criticalBg: "light-dark(#FEE2E2, #351317)",
  criticalBorder: "light-dark(#FECACA, #682026)",
  warningText: "light-dark(#984408, #FCD34D)",
  warningBg: "light-dark(#FEF3C7, #33240B)",
  warningBorder: "light-dark(#FDE68A, #634510)",
  healthyText: "light-dark(#126835, #86EFAC)",
  healthyBg: "light-dark(#DCFCE7, #102E1D)",
  healthyBorder: "light-dark(#BBF7D0, #1C5332)",
  focusRing: "light-dark(#0D9488, #5EEAD4)",
  fontSans:
    '-apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, Helvetica, Arial, sans-serif',
  fontMono:
    '"JetBrains Mono", "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace',
  radiusSm: "0.375rem",
  radiusMd: "0.5rem",
  radiusLg: "0.75rem",
})
