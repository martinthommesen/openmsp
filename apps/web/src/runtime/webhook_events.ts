import catalog from "../../../../schemas/webhooks/catalog.json"

export const hubApis = catalog.apis
type Choice = { type: string; label: string }
const byTopic: Record<string, Choice[]> = catalog.events

export function webhookEvents(code: string) {
  const api = hubApis.find((entry) => entry.code === code)
  return api ? (byTopic[api.topic] ?? []) : []
}

export function eventQuery(eventType: string, text: string) {
  const query = new URLSearchParams()
  if (eventType) query.set("eventType", eventType)
  if (text.trim()) query.set("contains", text.trim())
  return query.toString()
}

// Unrecognized stored subscriptions still have inspectable delivery history.
// A missing rule must never look like a subscription to every event.
export function describeEvents(code: string, raw: string) {
  const events = webhookEvents(code)
  if (!events.length) return
  const query = new URLSearchParams(raw)
  // URLSearchParams accepts broken percent escapes and semicolon separators.
  if (raw.startsWith("?") || raw.includes(";") || (raw && !query.size)) return
  try {
    decodeURIComponent(raw)
  } catch {
    return
  }
  for (const [key, value] of query) {
    if (
      (key !== "eventType" && key !== "contains") ||
      query.getAll(key).length !== 1 ||
      !value.trim()
    )
      return
  }
  const eventType = query.get("eventType")
  const event = eventType ? events.find((e) => e.type === eventType) : undefined
  if (eventType && !event) return
  const label =
    event?.label ?? (events.length === 1 ? events[0]!.label : "All event types")
  const text = query.get("contains")
  return text ? label + " · Data contains “" + text + "”" : label
}
