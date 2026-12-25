import { eq, useLiveQuery } from "@tanstack/react-db"
import { workItemsCollection } from "./openmsp_data"

export function useTenantTickets(tenantId: string) {
  const { data, isLoading, isLoadingError } = useLiveQuery({
    queryKey: [workItemsCollection.id, "tenant", tenantId],
    query: (q) =>
      q
        .from({ ticket: workItemsCollection })
        .where(({ ticket }) => eq(ticket.tenantId, tenantId)),
  })
  return { data, isLoading, isLoadingError }
}
