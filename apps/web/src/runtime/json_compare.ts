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
