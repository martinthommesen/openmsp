import { describe, expect, it } from "vitest"

import {
  computeRelativeLuminance,
  computeWcagContrastRatio,
  resolvePortalBrandPalette,
} from "../src/palette"

const DARK_SURFACE_HEX = "#111720"
const LIGHT_SURFACE_HEX = "#FFFFFF"

describe("@openmsp/ui WCAG 2.2 AA brand palette quantization (W21)", () => {
  it("resolves #000073 to quantized hex pairs with >= 4.5:1 measured contrast", () => {
    const palette = resolvePortalBrandPalette("#000073")
    expect(palette.accent).toBe("#000073")
    expect(palette.accentFg).toBe("#FFFFFF")
    // Previously emitted #7A7AB6 against #0F172A measuring 4.49443 < 4.5 after 8-bit rounding.
    expect(palette.accentDark).not.toBe("#7A7AB6")

    const measuredLight = computeWcagContrastRatio(palette.accent, palette.accentFg)
    const measuredDarkSurface = computeWcagContrastRatio(palette.accentDark, DARK_SURFACE_HEX)
    const measuredDarkFg = computeWcagContrastRatio(palette.accentDark, palette.accentFgDark)

    expect(measuredLight).toBeGreaterThanOrEqual(4.5)
    expect(measuredDarkSurface).toBeGreaterThanOrEqual(4.5)
    expect(measuredDarkFg).toBeGreaterThanOrEqual(4.5)
    // Reported ratios MUST equal the recomputed contrast of the emitted hex strings exactly.
    expect(palette.lightContrastRatio).toBe(measuredLight)
    expect(palette.darkSurfaceContrastRatio).toBe(measuredDarkSurface)
    expect(palette.darkFgContrastRatio).toBe(measuredDarkFg)
  })

  it("handles extreme, dead-zone, lowercase, and untrusted brand inputs safely", () => {
    const boundaryColors = [
      "#000000",
      "#FFFFFF",
      "#000073",
      "#000072",
      "#000074",
      "#767676",
      "#777777",
      "#787878",
      "#7A7AB6",
      "#FFFF00",
      "#00FF00",
      "#00FFFF",
      "#FF00FF",
      "#1D4ED8",
      "#334155",
      "#0f766e",
    ]

    for (const hex of boundaryColors) {
      const p = resolvePortalBrandPalette(hex)
      expect(p.accent).toMatch(/^#[0-9A-F]{6}$/)
      expect(p.accentDark).toMatch(/^#[0-9A-F]{6}$/)

      const lightSurface = computeWcagContrastRatio(p.accent, LIGHT_SURFACE_HEX)
      const lightFg = computeWcagContrastRatio(p.accent, p.accentFg)
      const darkSurface = computeWcagContrastRatio(p.accentDark, DARK_SURFACE_HEX)
      const darkFg = computeWcagContrastRatio(p.accentDark, p.accentFgDark)

      expect(lightSurface, `${hex} light surface`).toBeGreaterThanOrEqual(3.0)
      expect(lightFg, `${hex} light fg`).toBeGreaterThanOrEqual(4.5)
      expect(darkSurface, `${hex} dark surface`).toBeGreaterThanOrEqual(4.5)
      expect(darkFg, `${hex} dark fg`).toBeGreaterThanOrEqual(4.5)
      expect(p.lightContrastRatio).toBe(lightFg)
      expect(p.darkSurfaceContrastRatio).toBe(darkSurface)
      expect(p.darkFgContrastRatio).toBe(darkFg)
    }

    // Preserves already-accessible brand accents untouched
    expect(resolvePortalBrandPalette("#1D4ED8").accent).toBe("#1D4ED8")
    expect(resolvePortalBrandPalette("#0F766E").accent).toBe("#0F766E")

    // Rejects CSS injection and undefined inputs to safe default
    expect(
      resolvePortalBrandPalette("red; background-image: url(https://evil.example)").accent,
    ).toBe("#0F766E")
    expect(resolvePortalBrandPalette(undefined).accent).toBe("#0F766E")

    // Sanity check relative luminance endpoints
    expect(computeRelativeLuminance("#000000")).toBe(0)
    expect(computeRelativeLuminance("#FFFFFF")).toBe(1)
  })

  it("guarantees >= 4.5:1 on emitted hex pairs across the dense 3D RGB probe grid (palette.cjs parity)", () => {
    const failures: Array<string> = []
    let checked = 0
    for (let r = 0; r <= 255; r += 5) {
      for (let g = 0; g <= 255; g += 5) {
        for (let b = 0; b <= 255; b += 5) {
          checked += 1
          const hex = `#${r.toString(16).padStart(2, "0")}${g.toString(16).padStart(2, "0")}${b.toString(16).padStart(2, "0")}`
          const p = resolvePortalBrandPalette(hex)
          const lightFg = computeWcagContrastRatio(p.accent, p.accentFg)
          const darkFg = computeWcagContrastRatio(p.accentDark, p.accentFgDark)
          const darkSurface = computeWcagContrastRatio(p.accentDark, DARK_SURFACE_HEX)
          const lightSurface = computeWcagContrastRatio(p.accent, LIGHT_SURFACE_HEX)

          if (
            lightFg < 4.5 ||
            darkFg < 4.5 ||
            darkSurface < 4.5 ||
            lightSurface < 3.0 ||
            p.lightContrastRatio !== lightFg ||
            p.darkFgContrastRatio !== darkFg ||
            p.darkSurfaceContrastRatio !== darkSurface
          ) {
            failures.push(
              `${hex} -> light=${p.accent}/${p.accentFg} (${lightFg.toFixed(5)}, surf=${lightSurface.toFixed(5)}), dark=${p.accentDark}/${p.accentFgDark} (${darkFg.toFixed(5)}, surf=${darkSurface.toFixed(5)})`,
            )
            if (failures.length >= 10) break
          }
        }
        if (failures.length >= 10) break
      }
      if (failures.length >= 10) break
    }
    expect(checked).toBe(52 * 52 * 52)
    expect(failures).toEqual([])
  })
})
