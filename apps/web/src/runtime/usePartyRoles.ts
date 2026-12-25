import { useQuery } from "@tanstack/react-query"
import { type ActivePersona, runWithResilientRpc } from "./openmsp_data"
import { tenantRows } from "./tenant_rows"

const method = "PartyService.ListPartyRoles"
export const partyRolesKey = (persona: ActivePersona, tenantId: string) =>
  [method, persona.actorId, persona.role, tenantId] as const

export function usePartyRoles(persona: ActivePersona, tenantId: string) {
  return useQuery({
    queryKey: partyRolesKey(persona, tenantId),
    enabled: !!tenantId,
    retry: false,
    gcTime: 0,
    refetchInterval: 60_000,
    refetchOnWindowFocus: "always",
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        method,
        (client, rpcSignal) =>
          tenantRows(tenantId, async (page) => {
            const result = await client.party.listPartyRoles(
              { tenantId, page },
              { signal: rpcSignal },
            )
            return { rows: result.partyRoles, page: result.page }
          }),
        signal,
      ),
  })
}
