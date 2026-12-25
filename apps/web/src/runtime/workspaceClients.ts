import { DbClient } from "@tanstack/react-db"
import { QueryClient } from "@tanstack/react-query"

// Each mounted workspace owns its live query identities and request cache.
export function createWorkspaceClients() {
  return {
    dbClient: new DbClient(),
    queryClient: new QueryClient({
      defaultOptions: { queries: { staleTime: 10_000, retry: false } },
    }),
  }
}
