import type { OpenMspClients } from "@openmsp/rpc-contracts"
import { useQuery } from "@tanstack/react-query"
import { useShellContext } from "../../router"
import { runWithResilientRpc } from "../../runtime/openmsp_data"
import { tenantRows } from "../../runtime/tenant_rows"

function useScheduleList<T>(
  tenant: string,
  method: string,
  load: (c: OpenMspClients, signal: AbortSignal) => Promise<T>,
) {
  const { persona } = useShellContext()
  return useQuery({
    queryKey: ["schedules", persona.actorId, persona.role, tenant, method],
    enabled: !!tenant,
    refetchOnWindowFocus: "always",
    retry: false,
    queryFn: ({ signal }) => runWithResilientRpc(method, load, signal),
  })
}

export function useSchedules(tenantId: string) {
  const calendars = useScheduleList(
    tenantId,
    "CatalogService.ListBusinessCalendars",
    (c, signal) =>
      tenantRows(tenantId, async (page) => {
        const result = await c.catalog.listBusinessCalendars(
          { tenantId, page },
          { signal },
        )
        return { rows: result.calendars, page: result.page }
      }),
  )
  const policies = useScheduleList(
    tenantId,
    "CatalogService.ListSlaPolicies",
    (c, signal) =>
      tenantRows(tenantId, async (page) => {
        const result = await c.catalog.listSlaPolicies(
          { tenantId, page },
          { signal },
        )
        return { rows: result.slaPolicies, page: result.page }
      }),
  )
  const maintenance = useScheduleList(
    tenantId,
    "CatalogService.ListMaintenanceWindows",
    (c, signal) =>
      tenantRows(tenantId, async (page) => {
        const result = await c.catalog.listMaintenanceWindows(
          { tenantId, page },
          { signal },
        )
        return { rows: result.windows, page: result.page }
      }),
  )
  return { calendars, policies, maintenance }
}
