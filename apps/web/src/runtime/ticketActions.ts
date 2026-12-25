import {
  type WorkItem,
  type WorkItemKind,
  type VisibilityTier,
} from "@openmsp/rpc-contracts"
import {
  isStaleReview,
  projectWorkItemMutationResponse,
  runWithResilientRpc,
  type WorkItemRow,
} from "./openmsp_data"

const reasons = {
  IN_PROGRESS: "Work started",
  AWAITING_CLIENT_INFO: "Waiting for customer information",
  AWAITING_CLIENT_SIGN_OFF: "Waiting for customer sign-off",
  WAITING_CUSTOMER: "Waiting for the customer",
  COMPLETED: "Change completed",
  RESOLVED: "Issue resolved",
}

export type TicketStatus = keyof typeof reasons

export function statusRequest(
  ticket: WorkItemRow,
  state: TicketStatus,
  reason = "",
) {
  return {
    tenantId: ticket.tenantId,
    workItemId: ticket.id,
    expectedVersion: ticket.version,
    targetLifecycleState: state,
    statusChangeReason: reason.trim() || reasons[state],
  }
}

export function confirmedCreation(
  request: {
    tenantId?: string | undefined
    kind?: WorkItemKind | undefined
    visibility?: VisibilityTier | undefined
  },
  item: WorkItem | undefined,
) {
  if (
    item?.id &&
    item.displayKey &&
    item.version === 1n &&
    item.kind === request.kind &&
    item.visibility === request.visibility &&
    item.tenantId === request.tenantId
  )
    return item
}

function sameTicket(
  target: WorkItemRow,
  item: WorkItem | undefined,
): item is WorkItem {
  return (
    !!item &&
    item.id === target.id &&
    item.tenantId === target.tenantId &&
    item.kind === target.kind &&
    item.displayKey === target.displayKey
  )
}

export function confirmedStatus(
  target: WorkItemRow,
  state: TicketStatus,
  item: WorkItem | undefined,
) {
  if (
    sameTicket(target, item) &&
    item.lifecycleState === state &&
    item.version === target.version + 1n
  )
    return item
}

export async function submitStatus(
  target: WorkItemRow,
  request: ReturnType<typeof statusRequest> & { idempotencyKey: string },
  signal: AbortSignal,
) {
  const projection = { ephemeralRamOnly: target.ephemeralRamOnly ?? false }
  let result
  try {
    result = await runWithResilientRpc(
      "OperationsService.TransitionWorkItem",
      (c, s) => c.operations.transitionWorkItem(request, { signal: s }),
      signal,
    )
  } catch (error) {
    if (!isStaleReview(error)) throw error
    try {
      const { workItem } = await runWithResilientRpc(
        "OperationsService.GetWorkItem",
        (c, s) =>
          c.operations.getWorkItem(
            { tenantId: target.tenantId, idOrDisplayKey: target.id },
            { signal: s },
          ),
        signal,
      )
      if (
        !signal.aborted &&
        sameTicket(target, workItem) &&
        workItem.version > target.version
      ) {
        await projectWorkItemMutationResponse(workItem, projection)
        return "changed" as const
      }
    } catch {
      // The change was rejected. A failed reload must not turn it into an ambiguous write.
    }
    return "unavailable" as const
  }
  const item = confirmedStatus(
    target,
    request.targetLifecycleState,
    result.workItem,
  )
  if (!item) throw new Error("The server did not confirm the requested status.")
  signal.throwIfAborted()
  const applied = await projectWorkItemMutationResponse(item, projection)
  return applied ? ("saved" as const) : ("confirmed" as const)
}
