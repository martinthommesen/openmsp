import * as stylex from "@stylexjs/stylex"
import type { StyleXStyles } from "@stylexjs/stylex"
import { Either, Schema } from "effect"
import React, { useEffect, useId, useRef } from "react"

import { darkTheme, lightTheme } from "./themes.stylex"
import { tokens } from "./tokens.stylex"

export type ColorSchemePreference = "system" | "light" | "dark"

const HexColorSchema = Schema.String.pipe(Schema.pattern(/^#[0-9A-Fa-f]{6}$/))

type RgbTuple = readonly [number, number, number]

const parseHexRgb = (hex: string): RgbTuple => [
  Number.parseInt(hex.slice(1, 3), 16),
  Number.parseInt(hex.slice(3, 5), 16),
  Number.parseInt(hex.slice(5, 7), 16),
]

const toHexByte = (n: number): string =>
  Math.max(0, Math.min(255, Math.round(n)))
    .toString(16)
    .padStart(2, "0")
    .toUpperCase()

const rgbToHex = ([r, g, b]: RgbTuple): string =>
  `#${toHexByte(r)}${toHexByte(g)}${toHexByte(b)}`

const srgbChannelToLinear = (c8: number): number => {
  const c = c8 / 255
  return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
}

/** IEC 61966-2-1 / WCAG 2.2 relative luminance in [0, 1]. */
export const computeRelativeLuminance = (hexOrRgb: string | RgbTuple): number => {
  const [r, g, b] = typeof hexOrRgb === "string" ? parseHexRgb(hexOrRgb) : hexOrRgb
  return (
    0.2126 * srgbChannelToLinear(r) +
    0.7152 * srgbChannelToLinear(g) +
    0.0722 * srgbChannelToLinear(b)
  )
}

/** WCAG 2.2 contrast ratio in [1, 21]. */
export const computeWcagContrastRatio = (
  colorA: string | RgbTuple,
  colorB: string | RgbTuple,
): number => {
  const lumA = computeRelativeLuminance(colorA)
  const lumB = computeRelativeLuminance(colorB)
  const lighter = Math.max(lumA, lumB)
  const darker = Math.min(lumA, lumB)
  return (lighter + 0.05) / (darker + 0.05)
}

const mixRgb = (from: RgbTuple, target: RgbTuple, weight: number): RgbTuple => [
  from[0] + (target[0] - from[0]) * weight,
  from[1] + (target[1] - from[1]) * weight,
  from[2] + (target[2] - from[2]) * weight,
]

const DARK_INK: RgbTuple = [15, 23, 42] // #0F172A
const PURE_WHITE: RgbTuple = [255, 255, 255] // #FFFFFF
const DARK_SURFACE: RgbTuple = [17, 23, 32] // #111720
const LIGHT_SURFACE: RgbTuple = [255, 255, 255] // #FFFFFF

const pickAccessibleForeground = (bg: RgbTuple): { fg: string; ratio: number } => {
  const whiteRatio = computeWcagContrastRatio(bg, PURE_WHITE)
  const darkRatio = computeWcagContrastRatio(bg, DARK_INK)
  return darkRatio >= whiteRatio
    ? { fg: "#0F172A", ratio: darkRatio }
    : { fg: "#FFFFFF", ratio: whiteRatio }
}

/**
 * Validates an untrusted runtime tenant `WhiteLabelConfig.primaryColorHex` via
 * Effect Schema and computes WCAG 2.2 AA (>= 4.5:1) foreground & dark-mode-lifted
 * accent palettes bound via CSS `light-dark()`.
 */
export const resolvePortalBrandPalette = (rawHex: string | undefined) => {
  const decoded = Schema.decodeUnknownEither(HexColorSchema)(rawHex ?? "")
  const baseHex = (Either.isRight(decoded) ? decoded.right : "#0F766E").toUpperCase()
  let lightRgb = parseHexRgb(baseHex)

  // Ensure light-mode accent achieves >= 3:1 against light surface (#FFFFFF) AND >= 4.5:1 with its foreground
  if (computeWcagContrastRatio(lightRgb, LIGHT_SURFACE) < 3.0) {
    for (let step = 1; step <= 20; step++) {
      const candidate = mixRgb(lightRgb, DARK_INK, step / 20)
      if (computeWcagContrastRatio(candidate, LIGHT_SURFACE) >= 3.1) {
        lightRgb = candidate
        break
      }
    }
  }

  let lightPick = pickAccessibleForeground(lightRgb)
  if (lightPick.ratio < 4.5) {
    for (let step = 1; step <= 20; step++) {
      const candidate = mixRgb(lightRgb, DARK_INK, step / 20)
      const pick = pickAccessibleForeground(candidate)
      if (pick.ratio >= 4.5) {
        lightRgb = candidate
        lightPick = pick
        break
      }
    }
  }

  // Ensure dark-mode accent achieves >= 4.5:1 against dark surface (#111720) so borders, marks, and accents never vanish
  let darkRgb = lightRgb
  if (computeWcagContrastRatio(darkRgb, DARK_SURFACE) < 4.5) {
    for (let step = 1; step <= 25; step++) {
      const candidate = mixRgb(lightRgb, PURE_WHITE, step / 25)
      if (computeWcagContrastRatio(candidate, DARK_SURFACE) >= 4.55) {
        darkRgb = candidate
        break
      }
    }
  }
  let darkPick = pickAccessibleForeground(darkRgb)
  if (darkPick.ratio < 4.5) {
    for (let step = 1; step <= 20; step++) {
      const candidate = mixRgb(darkRgb, PURE_WHITE, step / 20)
      const pick = pickAccessibleForeground(candidate)
      if (pick.ratio >= 4.5) {
        darkRgb = candidate
        darkPick = pick
        break
      }
    }
  }

  const accent = rgbToHex(lightRgb)
  const accentFg = lightPick.fg
  const accentDark = rgbToHex(darkRgb)
  const accentFgDark = darkPick.fg

  const [lr, lg, lb] = lightRgb.map((c) => Math.round(c)) as [number, number, number]
  const [dr, dg, db] = darkRgb.map((c) => Math.round(c)) as [number, number, number]
  const subtleLight = `rgba(${lr}, ${lg}, ${lb}, 0.14)`
  const subtleDark = `rgba(${dr}, ${dg}, ${db}, 0.18)`

  return {
    accent,
    accentFg,
    accentDark,
    accentFgDark,
    accentCss: `light-dark(${accent}, ${accentDark})`,
    accentFgCss: `light-dark(${accentFg}, ${accentFgDark})`,
    accentSubtle: `light-dark(${subtleLight}, ${subtleDark})`,
    lightContrastRatio: lightPick.ratio,
    darkSurfaceContrastRatio: computeWcagContrastRatio(darkRgb, DARK_SURFACE),
    darkFgContrastRatio: darkPick.ratio,
  }
}

const styles = stylex.create({
  rootShell: {
    boxSizing: "border-box",
    minHeight: "100dvh",
    margin: 0,
    backgroundColor: tokens.bgCanvas,
    color: tokens.textPrimary,
    fontFamily: tokens.fontSans,
    fontSize: "0.8125rem",
    lineHeight: 1.45,
    WebkitFontSmoothing: "antialiased",
  },
  schemeSystem: {
    colorScheme: "light dark",
  },
  schemeLight: {
    colorScheme: "light",
  },
  schemeDark: {
    colorScheme: "dark",
  },
  portalBrandScope: (accent: string, accentFg: string, accentSubtle: string) => ({
    [tokens.accent]: accent,
    [tokens.accentFg]: accentFg,
    [tokens.accentSubtle]: accentSubtle,
  }),
  buttonBase: {
    boxSizing: "border-box",
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "center",
    gap: "0.375rem",
    minHeight: "2rem",
    paddingBlock: "0.3125rem",
    paddingInline: "0.75rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    fontFamily: tokens.fontSans,
    fontSize: "0.78125rem",
    fontWeight: 550,
    lineHeight: 1.2,
    cursor: "pointer",
    textDecoration: "none",
    whiteSpace: "nowrap",
    transitionProperty: "background-color, border-color, color",
    transitionDuration: "120ms",
    outlineOffset: "2px",
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
    ":disabled": {
      opacity: 0.48,
      cursor: "not-allowed",
    },
  },
  buttonPrimary: {
    backgroundColor: tokens.accent,
    borderColor: tokens.accent,
    color: tokens.accentFg,
  },
  buttonSecondary: {
    backgroundColor: tokens.bgSurface,
    borderColor: tokens.borderDefault,
    color: tokens.textPrimary,
    ":hover": {
      backgroundColor: tokens.bgSubtle,
      borderColor: tokens.borderStrong,
    },
  },
  buttonDanger: {
    backgroundColor: tokens.criticalBg,
    borderColor: tokens.criticalBorder,
    color: tokens.criticalText,
  },
  buttonCompact: {
    minHeight: "1.75rem",
    paddingBlock: "0.1875rem",
    paddingInline: "0.5rem",
    fontSize: "0.75rem",
  },
  badgeBase: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.25rem",
    paddingBlock: "0.125rem",
    paddingInline: "0.4375rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    fontSize: "0.6875rem",
    fontWeight: 600,
    fontVariantNumeric: "tabular-nums",
    letterSpacing: "0.01em",
    whiteSpace: "nowrap",
  },
  badgeNeutral: {
    backgroundColor: tokens.bgSubtle,
    borderColor: tokens.borderDefault,
    color: tokens.textSecondary,
  },
  badgeCritical: {
    backgroundColor: tokens.criticalBg,
    borderColor: tokens.criticalBorder,
    color: tokens.criticalText,
  },
  badgeWarning: {
    backgroundColor: tokens.warningBg,
    borderColor: tokens.warningBorder,
    color: tokens.warningText,
  },
  badgeHealthy: {
    backgroundColor: tokens.healthyBg,
    borderColor: tokens.healthyBorder,
    color: tokens.healthyText,
  },
  badgeAccent: {
    backgroundColor: tokens.accentSubtle,
    borderColor: tokens.accent,
    color: tokens.textPrimary,
  },
  kbd: {
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "center",
    minWidth: "1.125rem",
    paddingBlock: "0.0625rem",
    paddingInline: "0.3125rem",
    borderRadius: "0.1875rem",
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgSubtle,
    color: tokens.textSecondary,
    fontFamily: tokens.fontMono,
    fontSize: "0.6875rem",
    fontWeight: 500,
    lineHeight: 1.3,
  },
  dialogReset: {
    position: "fixed",
    inset: 0,
    width: "100%",
    height: "100dvh",
    maxWidth: "none",
    maxHeight: "none",
    margin: 0,
    padding: 0,
    borderWidth: 0,
    backgroundColor: "transparent",
    color: tokens.textPrimary,
    overscrollBehavior: "contain",
  },
  dialogOverlay: {
    boxSizing: "border-box",
    width: "100%",
    height: "100%",
    display: "flex",
    alignItems: "flex-start",
    justifyContent: "center",
    paddingTop: "9vh",
    paddingInline: "1rem",
    paddingBottom: "1.5rem",
    backgroundColor: tokens.bgOverlay,
    overscrollBehavior: "contain",
    overflowY: "auto",
  },
  dialogPanel: {
    boxSizing: "border-box",
    width: "100%",
    maxWidth: "35rem",
    backgroundColor: tokens.bgSurface,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderStrong,
    borderRadius: tokens.radiusLg,
    overflow: "hidden",
  },
  dialogHeader: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.75rem",
    paddingBlock: "0.75rem",
    paddingInline: "1rem",
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  dialogTitle: {
    margin: 0,
    fontSize: "0.875rem",
    fontWeight: 600,
    color: tokens.textPrimary,
  },
  dialogBody: {
    padding: "1rem",
  },
  tableRegion: {
    overflowX: "auto",
    overflowY: "auto",
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    borderRadius: tokens.radiusMd,
    backgroundColor: tokens.bgSurface,
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  tableRegionMaxHeight: (maxHeight: string) => ({
    maxHeight,
  }),
  th: {
    position: "sticky",
    top: 0,
    zIndex: 1,
    padding: 0,
    textAlign: "left",
    backgroundColor: tokens.bgSubtle,
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
    fontSize: "0.75rem",
    fontWeight: 600,
    color: tokens.textSecondary,
    whiteSpace: "nowrap",
  },
  thStaticInner: {
    paddingBlock: "0.5rem",
    paddingInline: "0.75rem",
  },
  sortButton: {
    boxSizing: "border-box",
    width: "100%",
    minHeight: "2.25rem",
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.375rem",
    paddingBlock: "0.5rem",
    paddingInline: "0.75rem",
    borderWidth: 0,
    backgroundColor: "transparent",
    color: "inherit",
    fontFamily: "inherit",
    fontSize: "inherit",
    fontWeight: "inherit",
    cursor: "pointer",
    textAlign: "left",
    ":hover": {
      color: tokens.textPrimary,
      backgroundColor: tokens.bgSelected,
    },
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineOffset: "-2px",
      outlineColor: tokens.focusRing,
    },
  },
  srOnly: {
    position: "absolute",
    width: "1px",
    height: "1px",
    padding: 0,
    margin: "-1px",
    overflow: "hidden",
    clipPath: "inset(50%)",
    whiteSpace: "nowrap",
    borderWidth: 0,
  },
  drawerOverlay: {
    boxSizing: "border-box",
    width: "100%",
    height: "100%",
    display: "flex",
    justifyContent: "flex-end",
    backgroundColor: tokens.bgOverlay,
    overscrollBehavior: "contain",
  },
  drawerPanel: {
    boxSizing: "border-box",
    width: "min(34rem, 94vw)",
    height: "100%",
    display: "flex",
    flexDirection: "column",
    backgroundColor: tokens.bgSurface,
    borderLeftWidth: "1px",
    borderLeftStyle: "solid",
    borderLeftColor: tokens.borderStrong,
    overflow: "hidden",
  },
  drawerBody: {
    flex: 1,
    overflowY: "auto",
    overscrollBehavior: "contain",
    padding: "1rem",
    display: "flex",
    flexDirection: "column",
    gap: "0.75rem",
  },
  drawerHeaderActions: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.5rem",
  },
  progressWrap: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    width: "100%",
  },
  progressHeader: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
    fontVariantNumeric: "tabular-nums",
  },
  progressEl: {
    inlineSize: "100%",
    blockSize: "0.5rem",
    accentColor: tokens.accent,
    borderRadius: tokens.radiusSm,
    overflow: "hidden",
  },
  tabList: {
    display: "flex",
    alignItems: "center",
    gap: "0.25rem",
    flexWrap: "nowrap",
    overflowX: "auto",
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  tabButton: {
    boxSizing: "border-box",
    flex: "none",
    display: "inline-flex",
    alignItems: "center",
    gap: "0.375rem",
    minHeight: "2.25rem",
    paddingBlock: "0.375rem",
    paddingInline: "0.75rem",
    marginBottom: "-1px",
    borderTopWidth: 0,
    borderLeftWidth: 0,
    borderRightWidth: 0,
    borderBottomWidth: "2px",
    borderBottomStyle: "solid",
    borderBottomColor: "transparent",
    backgroundColor: "transparent",
    color: tokens.textSecondary,
    fontFamily: tokens.fontSans,
    fontSize: "0.78125rem",
    fontWeight: 550,
    cursor: "pointer",
    whiteSpace: "nowrap",
    ":hover": {
      color: tokens.textPrimary,
      backgroundColor: tokens.bgSubtle,
    },
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineOffset: "-2px",
      outlineColor: tokens.focusRing,
    },
  },
  tabButtonSelected: {
    color: tokens.textPrimary,
    fontWeight: 650,
    borderBottomColor: tokens.accent,
  },
  tabPanel: {
    display: "flex",
    flexDirection: "column",
    gap: "0.75rem",
    paddingTop: "0.75rem",
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  tabPanelHidden: {
    display: "none",
  },
  alertBase: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.75rem",
    flexWrap: "wrap",
    padding: "0.625rem 0.75rem",
    borderRadius: tokens.radiusMd,
    borderWidth: "1px",
    borderStyle: "solid",
    fontSize: "0.8125rem",
  },
  alertError: {
    backgroundColor: tokens.criticalBg,
    borderColor: tokens.criticalBorder,
    color: tokens.criticalText,
  },
  alertWarning: {
    backgroundColor: tokens.warningBg,
    borderColor: tokens.warningBorder,
    color: tokens.warningText,
  },
  alertHealthy: {
    backgroundColor: tokens.healthyBg,
    borderColor: tokens.healthyBorder,
    color: tokens.healthyText,
  },
  alertInfo: {
    backgroundColor: tokens.bgSubtle,
    borderColor: tokens.borderStrong,
    color: tokens.textPrimary,
  },
})

export function AppThemeRoot(props: {
  readonly scheme: ColorSchemePreference
  readonly children: React.ReactNode
}) {
  useEffect(() => {
    const cssScheme = props.scheme === "system" ? "light dark" : props.scheme
    document.documentElement.style.margin = "0"
    document.body.style.margin = "0"
    document.documentElement.style.colorScheme = cssScheme
    let meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]')
    if (!meta) {
      meta = document.createElement("meta")
      meta.name = "color-scheme"
      document.head.appendChild(meta)
    }
    meta.content = cssScheme
  }, [props.scheme])

  return (
    <div
      {...stylex.props(
        styles.rootShell,
        props.scheme === "system" && styles.schemeSystem,
        props.scheme === "light" && [styles.schemeLight, lightTheme],
        props.scheme === "dark" && [styles.schemeDark, darkTheme],
      )}
    >
      {props.children}
    </div>
  )
}

export function ClientPortalBrandScope(props: {
  readonly primaryColorHex: string | undefined
  readonly children: React.ReactNode
}) {
  const palette = resolvePortalBrandPalette(props.primaryColorHex)
  return (
    <div
      {...stylex.props(
        styles.portalBrandScope(
          palette.accentCss,
          palette.accentFgCss,
          palette.accentSubtle,
        ),
      )}
    >
      {props.children}
    </div>
  )
}

export type AllowedLayoutStyle = StyleXStyles<{
  marginTop?: string | 0
  alignSelf?: "flex-start" | "center" | "flex-end" | "stretch"
}>

export function Button(
  props: React.ButtonHTMLAttributes<HTMLButtonElement> & {
    readonly variant?: "primary" | "secondary" | "danger"
    readonly compact?: boolean
    readonly xstyle?: AllowedLayoutStyle
  },
) {
  const {
    variant = "secondary",
    compact = false,
    xstyle,
    type = "button",
    ...rest
  } = props
  return (
    <button
      type={type}
      {...rest}
      {...stylex.props(
        styles.buttonBase,
        variant === "primary" && styles.buttonPrimary,
        variant === "secondary" && styles.buttonSecondary,
        variant === "danger" && styles.buttonDanger,
        compact && styles.buttonCompact,
        xstyle,
      )}
    />
  )
}

export function StatusBadge(props: {
  readonly tone?: "neutral" | "critical" | "warning" | "healthy" | "accent"
  readonly children: React.ReactNode
}) {
  const tone = props.tone ?? "neutral"
  return (
    <span
      {...stylex.props(
        styles.badgeBase,
        tone === "neutral" && styles.badgeNeutral,
        tone === "critical" && styles.badgeCritical,
        tone === "warning" && styles.badgeWarning,
        tone === "healthy" && styles.badgeHealthy,
        tone === "accent" && styles.badgeAccent,
      )}
    >
      {props.children}
    </span>
  )
}

export function KbdShortcut(props: { readonly keys: string }) {
  return <kbd {...stylex.props(styles.kbd)}>{props.keys}</kbd>
}

/**
 * Modern HTML5 `<dialog>` modal following Modern Web Guidance:
 *   - Imperative `showModal()` / `close()` for top-layer focus trapping & Escape handling
 *   - `closedby="any"` (or `"closerequest"` for form modals) + drag-safe pointerdown/up
 *     backdrop light-dismiss fallback so selecting text inside inputs never dismisses early
 *   - Post-`showModal()` focus handoff to `[autofocus], [data-autofocus]` descendants
 *   - Single-fire close notification guard so programmatic `close()` never double-invokes `onClose`
 */
export function ModalDialog(props: {
  readonly open: boolean
  readonly onClose: () => void
  readonly title: string
  readonly allowBackdropDismiss?: boolean
  readonly children: React.ReactNode
}) {
  const allowBackdrop = props.allowBackdropDismiss ?? true
  const dialogRef = useRef<HTMLDialogElement | null>(null)
  const panelRef = useRef<HTMLDivElement | null>(null)
  const closeBtnRef = useRef<HTMLButtonElement | null>(null)
  const pointerStartedOutsideRef = useRef(false)
  const closingProgrammaticallyRef = useRef(false)
  const titleId = useId()

  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return
    if (props.open && !dialog.open) {
      closingProgrammaticallyRef.current = false
      if (typeof dialog.showModal === "function") {
        dialog.showModal()
      } else {
        dialog.setAttribute("open", "")
      }
      queueMicrotask(() => {
        const autoTarget = dialog.querySelector<HTMLElement>(
          "[autofocus], [data-autofocus]",
        )
        if (autoTarget) {
          autoTarget.focus()
        } else {
          closeBtnRef.current?.focus()
        }
      })
    } else if (!props.open && dialog.open) {
      closingProgrammaticallyRef.current = true
      if (typeof dialog.close === "function") {
        dialog.close()
      } else {
        dialog.removeAttribute("open")
      }
      queueMicrotask(() => {
        closingProgrammaticallyRef.current = false
      })
    }
  }, [props.open])

  const isPointOutsidePanel = (clientX: number, clientY: number): boolean => {
    const panel = panelRef.current
    if (!panel) return false
    const rect = panel.getBoundingClientRect()
    return !(
      rect.top <= clientY &&
      clientY <= rect.top + rect.height &&
      rect.left <= clientX &&
      clientX <= rect.left + rect.width
    )
  }

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      {...({
        closedby: allowBackdrop ? "any" : "closerequest",
      } as React.DialogHTMLAttributes<HTMLDialogElement>)}
      onCancel={(e) => {
        e.preventDefault()
        props.onClose()
      }}
      onClose={() => {
        if (closingProgrammaticallyRef.current) {
          closingProgrammaticallyRef.current = false
          return
        }
        if (props.open) {
          props.onClose()
        }
      }}
      {...stylex.props(styles.dialogReset)}
    >
      {props.open ? (
        <div
          onPointerDown={(e) => {
            pointerStartedOutsideRef.current = isPointOutsidePanel(
              e.clientX,
              e.clientY,
            )
          }}
          onPointerUp={(e) => {
            if (
              allowBackdrop &&
              pointerStartedOutsideRef.current &&
              isPointOutsidePanel(e.clientX, e.clientY)
            ) {
              pointerStartedOutsideRef.current = false
              props.onClose()
            } else {
              pointerStartedOutsideRef.current = false
            }
          }}
          {...stylex.props(styles.dialogOverlay)}
        >
          <div ref={panelRef} {...stylex.props(styles.dialogPanel)}>
            <div {...stylex.props(styles.dialogHeader)}>
              <h2 id={titleId} {...stylex.props(styles.dialogTitle)}>
                {props.title}
              </h2>
              <button
                ref={closeBtnRef}
                type="button"
                onClick={props.onClose}
                {...stylex.props(
                  styles.buttonBase,
                  styles.buttonSecondary,
                  styles.buttonCompact,
                )}
              >
                Close
              </button>
            </div>
            <div {...stylex.props(styles.dialogBody)}>{props.children}</div>
          </div>
        </div>
      ) : null}
    </dialog>
  )
}

export function ResponsiveTableRegion(props: {
  readonly ariaLabelledBy: string
  readonly maxHeight?: string
  readonly containerRef?: React.RefObject<HTMLDivElement | null>
  readonly children: React.ReactNode
}) {
  return (
    <div
      ref={props.containerRef}
      tabIndex={0}
      role="region"
      aria-labelledby={props.ariaLabelledBy}
      {...stylex.props(
        styles.tableRegion,
        props.maxHeight ? styles.tableRegionMaxHeight(props.maxHeight) : null,
      )}
    >
      {props.children}
    </div>
  )
}

export function SortableTh(props: {
  readonly label: string
  readonly sortDirection: "ascending" | "descending" | "none"
  readonly onToggleSort?: () => void
}) {
  if (!props.onToggleSort) {
    return (
      <th scope="col" {...stylex.props(styles.th)}>
        <div {...stylex.props(styles.thStaticInner)}>{props.label}</div>
      </th>
    )
  }
  const indicator =
    props.sortDirection === "ascending"
      ? "▲"
      : props.sortDirection === "descending"
        ? "▼"
        : "⇅"
  const ariaSort =
    props.sortDirection === "none" ? undefined : props.sortDirection

  return (
    <th scope="col" aria-sort={ariaSort} {...stylex.props(styles.th)}>
      <button
        type="button"
        aria-description="Sortable"
        onClick={props.onToggleSort}
        {...stylex.props(styles.sortButton)}
      >
        <span>{props.label}</span>
        <span aria-hidden="true">{indicator}</span>
      </button>
    </th>
  )
}

export function VisuallyHidden(props: {
  readonly id?: string
  readonly as?: "span" | "caption"
  readonly children: React.ReactNode
}) {
  if (props.as === "caption") {
    return (
      <caption id={props.id} {...stylex.props(styles.srOnly)}>
        {props.children}
      </caption>
    )
  }
  return (
    <span id={props.id} {...stylex.props(styles.srOnly)}>
      {props.children}
    </span>
  )
}

export function LiveStatusRegion(props: { readonly message: string }) {
  return (
    <div role="status" aria-live="polite" {...stylex.props(styles.srOnly)}>
      {props.message}
    </div>
  )
}

/**
 * Top-layer HTML5 `<dialog>` right-side slide-over drawer (`showModal()` / `close()`),
 * providing native inert background, Escape dismissal, safe Close-button initial focus,
 * and opener focus restoration.
 */
export function SlideOverDrawer(props: {
  readonly open: boolean
  readonly onClose: () => void
  readonly title: string
  readonly headerActions?: React.ReactNode
  readonly children: React.ReactNode
}) {
  const dialogRef = useRef<HTMLDialogElement | null>(null)
  const panelRef = useRef<HTMLDivElement | null>(null)
  const closeBtnRef = useRef<HTMLButtonElement | null>(null)
  const pointerStartedOutsideRef = useRef(false)
  const closingProgrammaticallyRef = useRef(false)
  const titleId = useId()

  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return
    if (props.open && !dialog.open) {
      closingProgrammaticallyRef.current = false
      if (typeof dialog.showModal === "function") {
        dialog.showModal()
      } else {
        dialog.setAttribute("open", "")
      }
      queueMicrotask(() => {
        const autoTarget = dialog.querySelector<HTMLElement>(
          "[autofocus], [data-autofocus]",
        )
        if (autoTarget) {
          autoTarget.focus()
        } else {
          closeBtnRef.current?.focus()
        }
      })
    } else if (!props.open && dialog.open) {
      closingProgrammaticallyRef.current = true
      if (typeof dialog.close === "function") {
        dialog.close()
      } else {
        dialog.removeAttribute("open")
      }
      queueMicrotask(() => {
        closingProgrammaticallyRef.current = false
      })
    }
  }, [props.open])

  const isPointOutsidePanel = (clientX: number, clientY: number): boolean => {
    const panel = panelRef.current
    if (!panel) return false
    const rect = panel.getBoundingClientRect()
    return !(
      rect.top <= clientY &&
      clientY <= rect.top + rect.height &&
      rect.left <= clientX &&
      clientX <= rect.left + rect.width
    )
  }

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      {...({
        closedby: "any",
      } as React.DialogHTMLAttributes<HTMLDialogElement>)}
      onCancel={(e) => {
        e.preventDefault()
        props.onClose()
      }}
      onClose={() => {
        if (closingProgrammaticallyRef.current) {
          closingProgrammaticallyRef.current = false
          return
        }
        if (props.open) {
          props.onClose()
        }
      }}
      {...stylex.props(styles.dialogReset)}
    >
      {props.open ? (
        <div
          onPointerDown={(e) => {
            pointerStartedOutsideRef.current = isPointOutsidePanel(
              e.clientX,
              e.clientY,
            )
          }}
          onPointerUp={(e) => {
            if (
              pointerStartedOutsideRef.current &&
              isPointOutsidePanel(e.clientX, e.clientY)
            ) {
              pointerStartedOutsideRef.current = false
              props.onClose()
            } else {
              pointerStartedOutsideRef.current = false
            }
          }}
          {...stylex.props(styles.drawerOverlay)}
        >
          <div ref={panelRef} {...stylex.props(styles.drawerPanel)}>
            <div {...stylex.props(styles.dialogHeader)}>
              <h2 id={titleId} {...stylex.props(styles.dialogTitle)}>
                {props.title}
              </h2>
              <div {...stylex.props(styles.drawerHeaderActions)}>
                {props.headerActions}
                <button
                  ref={closeBtnRef}
                  type="button"
                  onClick={props.onClose}
                  {...stylex.props(
                    styles.buttonBase,
                    styles.buttonSecondary,
                    styles.buttonCompact,
                  )}
                >
                  Close
                </button>
              </div>
            </div>
            <div {...stylex.props(styles.drawerBody)}>{props.children}</div>
          </div>
        </div>
      ) : null}
    </dialog>
  )
}

/**
 * Semantic native `<progress>` bar with explicit label association.
 * Omits `value` when `indeterminate` is true and never embeds fallback text inside `<progress>`.
 */
export function ProgressBar(props: {
  readonly label: string
  readonly value?: number
  readonly max?: number
  readonly indeterminate?: boolean
}) {
  const progressId = useId()
  const max = props.max ?? 100
  const clamped =
    props.value !== undefined
      ? Math.max(0, Math.min(max, Math.round(props.value)))
      : undefined
  const pct =
    !props.indeterminate && clamped !== undefined && max > 0
      ? Math.round((clamped / max) * 100)
      : null

  return (
    <div {...stylex.props(styles.progressWrap)}>
      <div {...stylex.props(styles.progressHeader)}>
        <label htmlFor={progressId}>{props.label}</label>
        {pct !== null ? <span>{pct}%</span> : null}
      </div>
      {props.indeterminate ? (
        <progress id={progressId} max={max} {...stylex.props(styles.progressEl)} />
      ) : (
        <progress
          id={progressId}
          value={clamped ?? 0}
          max={max}
          {...stylex.props(styles.progressEl)}
        />
      )}
    </div>
  )
}

export interface TabItem<Id extends string = string> {
  readonly id: Id
  readonly label: string
  readonly count?: number
}

/**
 * WAI-ARIA in-page Tabs (`role="tablist"` + roving-tabindex Left/Right/Home/End)
 * strictly for switching views within a single page (never for URL navigation).
 */
export function TabBar<Id extends string>(props: {
  readonly ariaLabel: string
  readonly idPrefix: string
  readonly tabs: ReadonlyArray<TabItem<Id>>
  readonly activeTab: Id
  readonly onSelectTab: (tabId: Id) => void
}) {
  const buttonRefs = useRef<Map<Id, HTMLButtonElement>>(new Map())
  const effectiveActiveId = props.tabs.some((t) => t.id === props.activeTab)
    ? props.activeTab
    : props.tabs[0]?.id

  const moveFocusAndActivate = (nextIdx: number) => {
    const target = props.tabs[nextIdx]
    if (!target) return
    props.onSelectTab(target.id)
    const btn = buttonRefs.current.get(target.id)
    btn?.focus()
    if (typeof btn?.scrollIntoView === "function") {
      btn.scrollIntoView({ block: "nearest", inline: "nearest" })
    }
  }

  return (
    <div
      role="tablist"
      aria-label={props.ariaLabel}
      {...stylex.props(styles.tabList)}
    >
      {props.tabs.map((tab, idx) => {
        const isSelected = tab.id === effectiveActiveId
        return (
          <button
            key={tab.id}
            ref={(el) => {
              if (el) buttonRefs.current.set(tab.id, el)
              else buttonRefs.current.delete(tab.id)
            }}
            id={`${props.idPrefix}-tab-${tab.id}`}
            type="button"
            role="tab"
            aria-selected={isSelected}
            aria-controls={`${props.idPrefix}-panel-${tab.id}`}
            tabIndex={isSelected ? 0 : -1}
            onClick={() => props.onSelectTab(tab.id)}
            onKeyDown={(e) => {
              if (e.key === "ArrowRight") {
                e.preventDefault()
                moveFocusAndActivate((idx + 1) % props.tabs.length)
              } else if (e.key === "ArrowLeft") {
                e.preventDefault()
                moveFocusAndActivate(
                  (idx - 1 + props.tabs.length) % props.tabs.length,
                )
              } else if (e.key === "Home") {
                e.preventDefault()
                moveFocusAndActivate(0)
              } else if (e.key === "End") {
                e.preventDefault()
                moveFocusAndActivate(props.tabs.length - 1)
              }
            }}
            {...stylex.props(
              styles.tabButton,
              isSelected && styles.tabButtonSelected,
            )}
          >
            <span>{tab.label}</span>
            {tab.count !== undefined ? (
              <StatusBadge tone={isSelected ? "accent" : "neutral"}>
                {tab.count}
              </StatusBadge>
            ) : null}
          </button>
        )
      })}
    </div>
  )
}

export function TabPanel<Id extends string>(props: {
  readonly idPrefix: string
  readonly tabId: Id
  readonly activeTab: Id
  readonly children: React.ReactNode
}) {
  const isActive = props.tabId === props.activeTab
  return (
    <div
      id={`${props.idPrefix}-panel-${props.tabId}`}
      role="tabpanel"
      aria-labelledby={`${props.idPrefix}-tab-${props.tabId}`}
      tabIndex={isActive ? 0 : undefined}
      hidden={!isActive}
      {...stylex.props(styles.tabPanel, !isActive && styles.tabPanelHidden)}
    >
      {props.children}
    </div>
  )
}

export function InlineAlert(props: {
  readonly tone: "error" | "warning" | "healthy" | "info"
  readonly message: string
  readonly onDismiss?: () => void
}) {
  return (
    <div
      role={props.tone === "error" ? "alert" : "status"}
      {...stylex.props(
        styles.alertBase,
        props.tone === "error" && styles.alertError,
        props.tone === "warning" && styles.alertWarning,
        props.tone === "healthy" && styles.alertHealthy,
        props.tone === "info" && styles.alertInfo,
      )}
    >
      <span>{props.message}</span>
      {props.onDismiss ? (
        <Button compact variant="secondary" onClick={props.onDismiss}>
          Dismiss
        </Button>
      ) : null}
    </div>
  )
}

