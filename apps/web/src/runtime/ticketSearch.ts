import type { WorkItemRow } from "./openmsp_data"

export type TicketLabel = Pick<
  WorkItemRow,
  "id" | "displayKey" | "tenantId" | "title"
>

export function candidateTickets<T extends TicketLabel>(
  items: readonly T[],
  filter: string,
) {
  const text = filter.trim().toLowerCase()
  const matches: T[] = []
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
