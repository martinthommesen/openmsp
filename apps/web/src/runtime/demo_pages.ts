import type { Timestamp } from "@bufbuild/protobuf/wkt"
import { orderedEvents } from "./event_time"
import { loadZonedClock } from "./zoned_time"
import { Code, ConnectError } from "@connectrpc/connect"
import {
  type PageRequest,
  isUuid,
  type ListWorkItemsRequest,
  type WorkItem,
  WorkItemKind,
} from "@openmsp/rpc-contracts"

function pageOffset(token: string) {
  let value: string
  try {
    value = atob(token)
  } catch {
    throw new ConnectError("Invalid page token", Code.InvalidArgument)
  }
  if (!/^off:\d+$/.test(value))
    throw new ConnectError("Invalid page token", Code.InvalidArgument)
  const offset = Number(value.slice(4))
  if (!Number.isSafeInteger(offset))
    throw new ConnectError("Invalid page token", Code.InvalidArgument)
  return offset
}

export function demoPage<T>(
  all: readonly T[],
  page: PageRequest | undefined,
  defaultSize = 0,
) {
  const offset = page?.pageToken
    ? pageOffset(page.pageToken)
    : (page?.offset ?? 0)
  const size = Math.min(page?.pageSize || defaultSize, 500)
  if ((page?.offset ?? 0) < 0 || size < 0)
    throw new ConnectError("Invalid offset or page size", Code.InvalidArgument)
  const rows = all.slice(offset, size ? offset + size : undefined)
  const end = offset + rows.length
  return {
    rows,
    page: {
      nextPageToken:
        end < all.length ? btoa("off:" + end).replace(/=+$/, "") : "",
      totalCount: BigInt(all.length),
    },
  }
}

const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)

export function demoWorkItemPage(
  visible: WorkItem[],
  req: ListWorkItemsRequest,
) {
  const kinds = new Set<WorkItemKind>(
    req.kinds.filter((k) => k !== WorkItemKind.UNSPECIFIED),
  )
  for (const k of kinds)
    if (!WorkItemKind[k])
      throw new ConnectError("Unknown work item kind", Code.InvalidArgument)
  const states = new Set(
    req.lifecycleStates.map((s) => s.trim().toUpperCase()).filter(Boolean),
  )
  const team = req.assignedTeamId.trim()
  const requester = req.requesterPseudonymId.trim()
  const assignee = req.assigneePseudonymId.trim()
  const cfs = req.impactedCfsUri.trim()
  const needle = req.searchQuery.trim().toLowerCase()
  const items = visible.filter(
    (wi) =>
      (!kinds.size || kinds.has(wi.kind)) &&
      (!states.size || states.has(wi.lifecycleState)) &&
      (!team || wi.assignedTeamId === team) &&
      (!requester || wi.requesterPseudonymId === requester) &&
      (!assignee || wi.assigneePseudonymId === assignee) &&
      (!cfs || wi.impactedCfsUris.includes(cfs)) &&
      (!req.onlySlaBreached || wi.slaTimers.some((timer) => timer.breached)) &&
      (!needle ||
        [
          wi.displayKey,
          wi.title,
          wi.descriptionTokenizedMd,
          wi.primaryResourceUri,
        ].some((value) => value.toLowerCase().includes(needle))),
  )
  items.sort(
    (a, b) =>
      a.priority - b.priority ||
      compare(a.tenantId, b.tenantId) ||
      compare(a.displayKey, b.displayKey) ||
      compare(a.id, b.id),
  )
  const { rows, page } = demoPage(items, req.page)
  return { items: rows, page }
}

// Use the last trigger time and ID even if the row no longer matches the
// status filter when the next request arrives.
export async function demoEventPage<T extends { id: string }>(
  visible: readonly T[],
  page: PageRequest | undefined,
  time: (entry: T) => Timestamp | undefined,
) {
  const size = Math.min(page?.pageSize || 100, 500)
  const offset = page?.offset ?? 0
  if (size < 0 || offset < 0 || (page?.pageToken && offset))
    throw new ConnectError("Invalid offset or page size", Code.InvalidArgument)
  let events = await orderedEvents(visible, time)
  if (page?.pageToken) {
    const clock = await loadZonedClock()
    try {
      const [stamp, id, ...extra] = atob(
        page.pageToken.replaceAll("-", "+").replaceAll("_", "/"),
      ).split("|")
      if (!stamp || !id || !isUuid(id) || extra.length) throw new Error()
      const instant = clock.Instant.from(stamp)
      events = events.filter(({ entry, at }) => {
        const cmp = at ? clock.Instant.compare(at, instant) : -1
        return cmp < 0 || (cmp === 0 && entry.id < id)
      })
    } catch {
      throw new ConnectError("Invalid event page token", Code.InvalidArgument)
    }
  }
  const selected = events.slice(offset, offset + size)
  const last = selected.at(-1)
  return {
    rows: selected.map(({ entry }) => entry),
    page: {
      totalCount: page?.includeTotalCount ? BigInt(visible.length) : 0n,
      nextPageToken:
        last?.at && offset + size < events.length
          ? btoa(last.at.toString() + "|" + last.entry.id)
              .replaceAll("+", "-")
              .replaceAll("/", "_")
              .replace(/=+$/, "")
          : "",
    },
  }
}
