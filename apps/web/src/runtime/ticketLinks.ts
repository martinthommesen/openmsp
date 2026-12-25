import type { WorkItemLink } from "@openmsp/rpc-contracts"
import type { WorkItemRow } from "./openmsp_data"

export type TicketLabel = Pick<
  WorkItemRow,
  "id" | "displayKey" | "tenantId" | "title"
>

// Read from the active ticket in both directions. On the wire the source
// always precedes the relationship and the target.
export const relationships: ReadonlyMap<string, readonly [string, string]> =
  new Map([
    ["blocks", ["blocks", "is blocked by"]],
    ["duplicate_of", ["is a duplicate of", "has a duplicate in"]],
    ["caused_by", ["is caused by", "causes"]],
    ["mitigated_by", ["is mitigated by", "mitigates"]],
    ["known_error_for", ["is a known error for", "has a known error in"]],
  ] as const)

export const directions = [...relationships].flatMap(([linkKind, labels]) =>
  labels.map((label, index) => ({ label, linkKind, reverse: index === 1 })),
)

export function linkRequest(
  active: TicketLabel,
  other: TicketLabel,
  direction: (typeof directions)[number],
) {
  if (active.tenantId !== other.tenantId || active.id === other.id)
    throw new Error("Choose another ticket in this tenant.")
  const [source, target] = direction.reverse ? [other, active] : [active, other]
  return {
    tenantId: active.tenantId,
    sourceWorkItemId: source.id,
    linkKind: direction.linkKind,
    targetWorkItemId: target.id,
  }
}

export function relatedTicket(active: TicketLabel, link: WorkItemLink) {
  const reverse = link.targetWorkItemId === active.id
  const label = directions.find(
    (d) => d.linkKind === link.linkKind && d.reverse === reverse,
  )?.label
  const id = reverse ? link.sourceWorkItemId : link.targetWorkItemId
  const current = reverse ? link.targetDisplayKey : link.sourceDisplayKey
  const displayKey = reverse ? link.sourceDisplayKey : link.targetDisplayKey
  if (
    !label ||
    !link.id ||
    !id ||
    id === active.id ||
    !displayKey ||
    current !== active.displayKey ||
    (!reverse && link.sourceWorkItemId !== active.id)
  )
    throw new Error("Unexpected relationship for this ticket.")
  return { linkId: link.id, label, id, displayKey }
}

export function candidateTickets(
  items: readonly TicketLabel[],
  filter: string,
) {
  const text = filter.trim().toLowerCase()
  const matches: TicketLabel[] = []
  for (const item of items) {
    if (
      !text ||
      [item.displayKey, item.title, item.id].some((field) =>
        field.toLowerCase().includes(text),
      )
    ) {
      if (
        item.displayKey.toLowerCase() === text ||
        item.id.toLowerCase() === text
      )
        matches.unshift(item)
      else matches.push(item)
    }
  }
  return matches
}
