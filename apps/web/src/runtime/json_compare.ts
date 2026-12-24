export const canonicalizeJsonForCompare = (value: unknown): string => {
  if (Array.isArray(value)) {
    return `[${value.map(canonicalizeJsonForCompare).join(",")}]`
  }
  if (typeof value === "object" && value !== null) {
    const entries = Object.entries(value as Record<string, unknown>).sort(
      ([a], [b]) => (a < b ? -1 : a > b ? 1 : 0),
    )
    return `{${entries
      .map(([k, v]) => `${JSON.stringify(k)}:${canonicalizeJsonForCompare(v)}`)
      .join(",")}}`
  }
  return JSON.stringify(value)
}

// Protobuf JSON represents 64-bit fields as decimal strings. Compare a
// draft by value even when a map has been rebuilt in a different order.
export function commandPayload(value: object) {
  const json = JSON.stringify(value, (_, entry) =>
    typeof entry === "bigint" ? entry.toString() : entry,
  )
  return canonicalizeJsonForCompare(JSON.parse(json))
}
