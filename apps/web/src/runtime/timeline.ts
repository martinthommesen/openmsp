import { eventTime } from "./time"
import type { TimelineEntry } from "@openmsp/rpc-contracts"
import type { OidcPersonaRole } from "./persona"
import { canViewTier, type TicketScope } from "./visibility"
import { orderedEvents } from "./event_time"

export function visibleTimeline(
  rows: TimelineEntry[],
  scope: TicketScope,
  role: OidcPersonaRole,
) {
  return rows.filter(
    (e) =>
      !!e.id &&
      e.tenantId === scope.tenantId &&
      e.workItemId === scope.workItemId &&
      canViewTier(role, e.visibility),
  )
}
export async function timelineEvents(
  rows: TimelineEntry[],
  scope: TicketScope,
  role: OidcPersonaRole,
) {
  const events = await orderedEvents(
    visibleTimeline(rows, scope, role),
    (entry) => entry.createdAt,
  )
  return events.map(({ entry, at }) => ({
    entry,
    timestamp: at?.toString(),
    when: at && eventTime.format(at.epochMilliseconds),
  }))
}
