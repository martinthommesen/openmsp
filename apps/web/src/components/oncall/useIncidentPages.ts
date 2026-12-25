import type { IncidentPage } from "@openmsp/rpc-contracts"
import { useInfiniteQuery } from "@tanstack/react-query"
import { collectEvents, type EventPage } from "../../runtime/event_pages"
import { runWithResilientRpc } from "../../runtime/openmsp_data"

export const poll = 10_000
const groups = {
  open: ["TRIGGERED", "ACKNOWLEDGED", "EXHAUSTED"],
  resolved: ["RESOLVED"],
}
const method = "OperationsService.ListIncidentPages"

function selectPages({ pages }: { pages: EventPage<IncidentPage>[] }) {
  return {
    ...collectEvents(pages, (row) => row.id, "The incident list"),
    pageCount: pages.length,
  }
}
export function useIncidentPages(
  scope: readonly string[],
  tenantId: string,
  group: keyof typeof groups,
) {
  const open = group === "open"
  const statuses = groups[group]
  return useInfiniteQuery({
    queryKey: [...scope, method, group],
    enabled: !!tenantId,
    retry: false,
    gcTime: 0,
    refetchInterval: open ? poll : false,
    refetchOnWindowFocus: "always",
    initialPageParam: "",
    queryFn: async ({
      pageParam,
      signal,
    }): Promise<EventPage<IncidentPage>> => {
      const page = {
        pageSize: open ? 25 : 15,
        pageToken: pageParam,
        includeTotalCount: !pageParam,
      }
      const res = await runWithResilientRpc(
        method,
        (c, s) =>
          c.operations.listIncidentPages(
            { tenantId, statuses, page },
            { signal: s },
          ),
        signal,
      )
      if (
        res.pages.some(
          (row) => row.tenantId !== tenantId || !statuses.includes(row.status),
        )
      )
        throw new Error(
          "Unexpected incident list. Refresh to check this tenant.",
        )
      return {
        events: res.pages,
        next: res.page?.nextPageToken ?? "",
        total: Number(res.page?.totalCount ?? res.pages.length),
      }
    },
    getNextPageParam: (page) => page.next || undefined,
    select: selectPages,
  })
}
