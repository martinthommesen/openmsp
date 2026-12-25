// The kernel stores signed 64-bit integers. Use bigint only when a Number
// cannot carry the value from the form or JSON token to the next service.
export const isInt64 = (value: unknown): value is bigint =>
  typeof value === "bigint" && BigInt.asIntN(64, value) === value

export const isPortableNumber = (value: unknown): value is number =>
  typeof value === "number" &&
  Number.isFinite(value) &&
  (!Number.isInteger(value) || Number.isSafeInteger(value))

export function parseFieldNumber(
  text: string,
  integer: boolean,
): number | bigint | undefined {
  const value = text.trim()
  const match = /^([+-]?)(\d*)(?:\.(\d*))?(?:[eE]([+-]?\d+))?$/.exec(value)
  if (!match || !(match[2] || match[3])) return
  const number = Number(value)
  if (!Number.isFinite(number)) return
  if (!Number.isInteger(number)) return integer ? undefined : number

  // A rounded fraction must not become a whole number. Move the decimal
  // point on the input digits before deciding whether this is an integer.
  const decimals = match[3] ?? ""
  const digits = (match[2] + decimals).replace(/^0+/, "")
  if (!digits) return 0
  const places = digits.length + Number(match[4] ?? 0) - decimals.length
  if (places < 1 || places > 19 || /[1-9]/.test(digits.slice(places))) return
  if (Number.isSafeInteger(number)) return number
  const exact = BigInt(
    (match[1] === "-" ? "-" : "") + digits.slice(0, places).padEnd(places, "0"),
  )
  if (isInt64(exact)) return exact
}

export function parseBlueprintPayload(raw: string): Record<string, unknown> {
  const result: unknown = JSON.parse(
    raw,
    (_key: string, value: unknown, context?: { source?: string }) => {
      if (typeof value !== "number") return value
      if (!Number.isFinite(value))
        throw new RangeError("Expected a finite number.")
      if (!Number.isInteger(value)) return value
      if (!context?.source && Number.isSafeInteger(value)) return value
      const exact = context?.source
        ? parseFieldNumber(context.source, true)
        : undefined
      if (exact === undefined)
        throw new RangeError("Cannot read the original signed 64-bit integer.")
      return exact
    },
  )
  if (result === null || typeof result !== "object" || Array.isArray(result)) {
    throw new TypeError("Blueprint payload must be a JSON object.")
  }
  return result as Record<string, unknown>
}

export function stringifyBlueprintPayload(
  fields: Record<string, unknown>,
): string {
  return JSON.stringify(fields, (_key, value: unknown) => {
    if (typeof value === "number" && !isPortableNumber(value)) {
      throw new RangeError(
        "Use a bigint for integers outside the safe number range.",
      )
    }
    if (typeof value !== "bigint") return value
    if (!isInt64(value))
      throw new RangeError("Integer is outside the signed 64-bit range.")
    const { rawJSON } = JSON as JSON & { rawJSON?: (source: string) => unknown }
    if (!rawJSON)
      throw new Error(
        "This runtime needs JSON.rawJSON to send exact 64-bit integers.",
      )
    return rawJSON(value.toString())
  })
}
