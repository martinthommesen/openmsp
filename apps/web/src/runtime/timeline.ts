import type { TimelineEntry } from "@openmsp/rpc-contracts"
import type { OidcPersonaRole } from "./persona"
import { canViewTier, type TicketScope } from "./visibility"
import { loadZonedClock } from "./zoned_time"

export async function orderedTimeline(
  rows: TimelineEntry[],
  scope: TicketScope,
  role: OidcPersonaRole,
) {
  const clock = await loadZonedClock()
  const events = rows
    .filter(
      (e) =>
        !!e.id &&
        e.tenantId === scope.tenantId &&
        e.workItemId === scope.workItemId &&
        canViewTier(role, e.visibility),
    )
    .map((entry) => {
      const t = entry.createdAt
      const at =
        t &&
        clock.Instant.fromEpochNanoseconds(
          t.seconds * 1_000_000_000n + BigInt(t.nanos),
        )
      return { entry, at }
    })
  events.sort((a, b) => {
    if (a.at && b.at) {
      const byTime = clock.Instant.compare(b.at, a.at)
      if (byTime) return byTime
    } else if (a.at || b.at) return a.at ? -1 : 1
    return a.entry.id > b.entry.id ? -1 : a.entry.id < b.entry.id ? 1 : 0
  })
  return events
}

export async function timelineEvents(
  rows: TimelineEntry[],
  scope: TicketScope,
  role: OidcPersonaRole,
) {
  const events = await orderedTimeline(rows, scope, role)
  const formatter = new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
    timeZoneName: "short",
  })
  return events.map(({ entry, at }) => ({
    entry,
    timestamp: at?.toString(),
    when: at && formatter.format(at.epochMilliseconds),
  }))
}
