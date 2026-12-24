export const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

export const parsePropertiesRecord = (
  rawJson: string | undefined,
): Record<string, unknown> => {
  if (!rawJson || !rawJson.trim()) {
    return {}
  }
  try {
    const parsed = JSON.parse(rawJson) as unknown
    return typeof parsed === "object" &&
      parsed !== null &&
      !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {}
  } catch {
    return {}
  }
}
