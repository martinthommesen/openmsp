import { Either, Schema } from "effect"

const HexColorSchema = Schema.String.pipe(Schema.pattern(/^#[0-9A-Fa-f]{6}$/))
const decodeHexColor = Schema.decodeUnknownEither(HexColorSchema)

export type RgbTuple = readonly [number, number, number]

export interface PortalBrandPalette {
  readonly accent: string
  readonly accentFg: string
  readonly accentDark: string
  readonly accentFgDark: string
  readonly accentCss: string
  readonly accentFgCss: string
  readonly accentSubtle: string
  readonly lightContrastRatio: number
  readonly darkSurfaceContrastRatio: number
  readonly darkFgContrastRatio: number
}

const DARK_INK_HEX = "#0F172A"
const PURE_WHITE_HEX = "#FFFFFF"
const DARK_SURFACE_HEX = "#111720"
const LIGHT_SURFACE_HEX = "#FFFFFF"
const DEFAULT_BRAND_HEX = "#0F766E"

const DARK_INK_RGB: RgbTuple = [15, 23, 42]
const PURE_WHITE_RGB: RgbTuple = [255, 255, 255]

const parseHexRgb = (hex: string): RgbTuple => [
  Number.parseInt(hex.slice(1, 3), 16),
  Number.parseInt(hex.slice(3, 5), 16),
  Number.parseInt(hex.slice(5, 7), 16),
]

const quantizeChannel = (n: number): number => Math.max(0, Math.min(255, Math.round(n)))

const toHexByte = (n: number): string =>
  quantizeChannel(n).toString(16).padStart(2, "0").toUpperCase()

const rgbToHex = ([r, g, b]: RgbTuple): string =>
  `#${toHexByte(r)}${toHexByte(g)}${toHexByte(b)}`

const SRGB_LINEAR_LUT = Float64Array.from({ length: 256 }, (_, c8) => {
  const c = c8 / 255
  return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
})

const srgbChannelToLinear = (c8: number): number => {
  if (Number.isInteger(c8) && c8 >= 0 && c8 <= 255) {
    return SRGB_LINEAR_LUT[c8]!
  }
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

const DARK_INK_LUM = computeRelativeLuminance(DARK_INK_RGB)
const PURE_WHITE_LUM = computeRelativeLuminance(PURE_WHITE_RGB)
const DARK_SURFACE_LUM = computeRelativeLuminance([17, 23, 32])
const LIGHT_SURFACE_LUM = PURE_WHITE_LUM

const contrastFromLuminance = (lumA: number, lumB: number): number => {
  const lighter = lumA >= lumB ? lumA : lumB
  const darker = lumA >= lumB ? lumB : lumA
  return (lighter + 0.05) / (darker + 0.05)
}

/** WCAG 2.2 contrast ratio in [1, 21]. */
export const computeWcagContrastRatio = (
  colorA: string | RgbTuple,
  colorB: string | RgbTuple,
): number =>
  contrastFromLuminance(computeRelativeLuminance(colorA), computeRelativeLuminance(colorB))

const quantizeMixedRgb = (from: RgbTuple, target: RgbTuple, weight: number): RgbTuple => [
  quantizeChannel(from[0] + (target[0] - from[0]) * weight),
  quantizeChannel(from[1] + (target[1] - from[1]) * weight),
  quantizeChannel(from[2] + (target[2] - from[2]) * weight),
]

const quantizedLuminance = ([r, g, b]: RgbTuple): number =>
  0.2126 * SRGB_LINEAR_LUT[r]! + 0.7152 * SRGB_LINEAR_LUT[g]! + 0.0722 * SRGB_LINEAR_LUT[b]!

const bestForegroundContrastFromLum = (bgLum: number): number => {
  const whiteRatio = contrastFromLuminance(bgLum, PURE_WHITE_LUM)
  const darkRatio = contrastFromLuminance(bgLum, DARK_INK_LUM)
  return darkRatio >= whiteRatio ? darkRatio : whiteRatio
}

const pickAccessibleForeground = (bgHex: string): { readonly fg: string; readonly ratio: number } => {
  const whiteRatio = computeWcagContrastRatio(bgHex, PURE_WHITE_HEX)
  const darkRatio = computeWcagContrastRatio(bgHex, DARK_INK_HEX)
  return darkRatio >= whiteRatio
    ? { fg: DARK_INK_HEX, ratio: darkRatio }
    : { fg: PURE_WHITE_HEX, ratio: whiteRatio }
}

/**
 * Validates an untrusted runtime tenant `WhiteLabelConfig.primaryColorHex` via
 * Effect Schema and computes WCAG 2.2 AA (>= 4.5:1) foreground and dark-mode-lifted
 * accent palettes bound via CSS `light-dark()`.
 *
 * Every candidate color is quantized to its final 8-bit `#RRGGBB` channels before
 * WCAG contrast evaluation, and every reported contrast ratio is computed strictly
 * from the final emitted hex pair (`W21`).
 */
export const resolvePortalBrandPalette = (rawHex: string | undefined): PortalBrandPalette => {
  const decoded = decodeHexColor(rawHex ?? "")
  const baseHex = (Either.isRight(decoded) ? decoded.right : DEFAULT_BRAND_HEX).toUpperCase()
  const baseRgb = parseHexRgb(baseHex)

  // Ensure quantized light-mode accent achieves >= 3.0:1 against #FFFFFF AND >= 4.5:1 with its foreground.
  let lightRgb: RgbTuple = baseRgb
  const baseLum = quantizedLuminance(lightRgb)
  if (
    contrastFromLuminance(baseLum, LIGHT_SURFACE_LUM) < 3.0 ||
    bestForegroundContrastFromLum(baseLum) < 4.5
  ) {
    let found: RgbTuple = DARK_INK_RGB
    for (let step = 1; step <= 100; step += 1) {
      const candidate = quantizeMixedRgb(baseRgb, DARK_INK_RGB, step / 100)
      const lum = quantizedLuminance(candidate)
      if (
        contrastFromLuminance(lum, LIGHT_SURFACE_LUM) >= 3.0 &&
        bestForegroundContrastFromLum(lum) >= 4.5
      ) {
        found = candidate
        break
      }
    }
    lightRgb = found
  }
  const accent = rgbToHex(lightRgb)
  const accentFg = pickAccessibleForeground(accent).fg

  // Ensure quantized dark-mode accent achieves >= 4.5:1 against #111720 AND >= 4.5:1 with its foreground.
  let darkRgb: RgbTuple = lightRgb
  const lightLum = quantizedLuminance(darkRgb)
  if (
    contrastFromLuminance(lightLum, DARK_SURFACE_LUM) < 4.5 ||
    bestForegroundContrastFromLum(lightLum) < 4.5
  ) {
    // Mixing toward #FFFFFF increases luminance monotonically, so binary search finds the exact minimum lift.
    let lo = 1
    let hi = 100
    let found: RgbTuple = PURE_WHITE_RGB
    while (lo <= hi) {
      const mid = (lo + hi) >> 1
      const candidate = quantizeMixedRgb(lightRgb, PURE_WHITE_RGB, mid / 100)
      const lum = quantizedLuminance(candidate)
      if (
        contrastFromLuminance(lum, DARK_SURFACE_LUM) >= 4.5 &&
        bestForegroundContrastFromLum(lum) >= 4.5
      ) {
        found = candidate
        hi = mid - 1
      } else {
        lo = mid + 1
      }
    }
    darkRgb = found
  }
  const accentDark = rgbToHex(darkRgb)
  const accentFgDark = pickAccessibleForeground(accentDark).fg

  const [lr, lg, lb] = parseHexRgb(accent)
  const [dr, dg, db] = parseHexRgb(accentDark)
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
    lightContrastRatio: computeWcagContrastRatio(accent, accentFg),
    darkSurfaceContrastRatio: computeWcagContrastRatio(accentDark, DARK_SURFACE_HEX),
    darkFgContrastRatio: computeWcagContrastRatio(accentDark, accentFgDark),
  }
}
