import type {
  JitAccessTarget,
  ListAuthorizedTenantsResponse,
  Tenant,
} from "@openmsp/rpc-contracts"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useEffect } from "react"

import {
  type ActivePersona,
  registerUiQueryCachePurgeListener,
  runWithResilientRpc,
} from "./openmsp_data"

export interface TenantDirectory {
  readonly authorizedTenants: ReadonlyArray<Tenant>
  readonly jitTargets: ReadonlyArray<JitAccessTarget>
  readonly directoryStatus: "pending" | "success" | "error"
  readonly refreshDirectory: (expectedTenant?: string) => Promise<boolean>
}

const directories = { queryKey: ["tenants"] }

export function useTenantDirectory(
  persona: ActivePersona,
  enabled: boolean,
): TenantDirectory {
  const client = useQueryClient()
  const query = useQuery({
    queryKey: [
      ...directories.queryKey,
      persona.actorId,
      persona.role,
      persona.boundTenantId,
    ],
    enabled,
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "PartyService.ListAuthorizedTenants",
        (c, rpcSignal) =>
          c.party.listAuthorizedTenants({}, { signal: rpcSignal }),
        { signal },
      ),
    // An approval can arrive on another device. Refresh the available
    // choices even if this tab is using the polling transport.
    refetchInterval: (q) => (q.state.data?.jitTargets?.length ? 30_000 : false),
  })

  useEffect(
    () =>
      registerUiQueryCachePurgeListener((scope) => {
        if (scope.type === "all") {
          if (scope.cause === "session") {
            client.clear()
          } else {
            // Keep the active directory observer attached during stream
            // recovery, including grants approved on another device.
            client.removeQueries({
              predicate: (query) => query.queryKey[0] !== "tenants",
            })
            void client.invalidateQueries(directories)
          }
          return
        }
        const { tenantId } = scope
        client.removeQueries({
          predicate: (q) =>
            q.queryKey[0] !== "tenants" && q.queryKey.includes(tenantId),
        })
        // A late directory response must not reinstate a revoked scope, even
        // if the next refresh fails or the browser is offline.
        void client.cancelQueries(directories)
        client.setQueriesData<ListAuthorizedTenantsResponse>(
          directories,
          (previous) =>
            previous && {
              ...previous,
              tenants: previous.tenants.filter((t) => t.id !== tenantId),
              jitTargets:
                previous.jitTargets?.filter((t) => t.id !== tenantId) ?? [],
            },
        )
        void client.invalidateQueries(directories)
      }),
    [client],
  )

  return {
    authorizedTenants: query.data?.tenants ?? [],
    jitTargets: query.data?.jitTargets ?? [],
    directoryStatus: query.status,
    refreshDirectory: async (expectedTenant) => {
      const result = await query.refetch()
      return (
        result.isSuccess &&
        (!expectedTenant ||
          result.data.tenants.some((t) => t.id === expectedTenant))
      )
    },
  }
}
