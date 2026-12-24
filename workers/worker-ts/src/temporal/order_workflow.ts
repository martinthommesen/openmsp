import {
  ActivityCancellationType,
  ApplicationFailure,
  CancellationScope,
  executeChild,
  isCancellation,
  proxyActivities,
  workflowInfo,
} from "@temporalio/workflow"

import {
  planServiceOrderTopologicalWaves,
  type OpenMspTemporalActivities,
  type ServiceOrderItemChildInput,
  type ServiceOrderItemChildOutput,
  type ServiceOrderItemSpec,
  type ServiceOrderWorkflowInput,
  type ServiceOrderWorkflowOutput,
} from "./contracts.js"

const step = proxyActivities<
  Pick<OpenMspTemporalActivities, "applyOrderStepActivity">
>({
  startToCloseTimeout: "3 minutes",
  scheduleToCloseTimeout: "12 minutes",
  retry: {
    initialInterval: "1 second",
    maximumInterval: "10 seconds",
    maximumAttempts: 4,
  },
  // Wait for the write and its receipt before starting an inverse operation.
  cancellationType: ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
})
const state = proxyActivities<
  Pick<
    OpenMspTemporalActivities,
    | "startOrderRunActivity"
    | "finishOrderRunActivity"
    | "transitionServiceOrderItemStateActivity"
    | "transitionServiceOrderStateActivity"
  >
>({
  startToCloseTimeout: "1 minute",
  retry: { initialInterval: "1 second", maximumInterval: "1 minute" },
  scheduleToCloseTimeout: "24 hours",
})

export async function serviceOrderItemChildWorkflow(
  input: ServiceOrderItemChildInput,
): Promise<ServiceOrderItemChildOutput> {
  const { workflowId, runId } = workflowInfo()
  const agentExecutionId = await CancellationScope.nonCancellable(() =>
    state.startOrderRunActivity({ ...input, workflowId, runId }),
  )
  const run = { ...input, agentExecutionId }
  let output: ServiceOrderItemChildOutput
  try {
    output = await step.applyOrderStepActivity(run)
  } catch (error) {
    await CancellationScope.nonCancellable(() =>
      state.finishOrderRunActivity({ ...run, failed: true }),
    )
    throw error
  }
  await CancellationScope.nonCancellable(async () => {
    await state.finishOrderRunActivity({ ...run, failed: false })
    await state.transitionServiceOrderItemStateActivity({
      tenantId: input.tenantId,
      workItemId: input.workItemId,
      itemCode: input.item.itemCode,
      targetItemState: input.compensate ? "CANCELLED" : "COMPLETED",
      idempotencyKey: "order-item-" + runId,
    })
  })
  return output
}

export async function serviceOrderFulfillmentWorkflow(
  input: ServiceOrderWorkflowInput,
): Promise<ServiceOrderWorkflowOutput> {
  const { tenantId, workItemId } = input
  const { workflowId, runId } = workflowInfo()
  const order = { tenantId, workItemId }
  if (!input.items?.length)
    throw ApplicationFailure.nonRetryable(
      "A service order needs at least one item",
      "EmptyServiceOrder",
    )
  let waves: ReturnType<typeof planServiceOrderTopologicalWaves>
  try {
    waves = planServiceOrderTopologicalWaves(input.items)
  } catch {
    throw ApplicationFailure.nonRetryable(
      "Invalid service order dependencies",
      "InvalidServiceOrderDag",
    )
  }

  const transition = (targetState: string, reason: string, commentMd: string) =>
    state.transitionServiceOrderStateActivity({
      ...order,
      targetState,
      reason,
      commentMd,
      idempotencyKey: "order-" + runId + "-" + targetState,
    })
  const execute = (item: ServiceOrderItemSpec, compensate: boolean) =>
    executeChild(serviceOrderItemChildWorkflow, {
      workflowId:
        workflowId +
        "-item-" +
        item.itemCode +
        (compensate ? ":compensate" : ""),
      args: [{ ...order, item, compensate }],
    })

  const started: ServiceOrderItemSpec[] = []
  const completedItemCodes: string[] = []
  const compensatedItemCodes: string[] = []
  const failedCompensationItemCodes: string[] = []
  const result = { ...order, completedItemCodes, compensatedItemCodes }
  await transition(
    "IN_PROGRESS",
    "Fulfilling service order",
    "Started fulfillment for " +
      input.items.length +
      (input.items.length === 1 ? " item." : " items."),
  )

  try {
    for (const wave of waves) {
      // A rejected child may already have a provider receipt. Journal every
      // start and let the wave settle before reversing dependencies.
      started.push(...wave)
      const settled = await Promise.allSettled(
        wave.map((item) => execute(item, false)),
      )
      for (const child of settled)
        if (child.status === "fulfilled")
          completedItemCodes.push(child.value.itemCode)
      const failure = settled.find((child) => child.status === "rejected")
      if (failure) throw failure.reason
    }
  } catch (error) {
    return CancellationScope.nonCancellable(async () => {
      const reason = isCancellation(error)
        ? "Fulfillment was cancelled."
        : "An order item failed."
      // Keep dependencies in place when a dependent may still be live.
      // The reverse topological traversal propagates this to all ancestors.
      const held = new Set<string>()
      for (const item of started.reverse()) {
        if (held.has(item.itemCode)) {
          failedCompensationItemCodes.push(item.itemCode)
          for (const dep of item.reliesOnItemCodes) held.add(dep)
          continue
        }
        if (
          item.orderAction === "noChange" &&
          completedItemCodes.includes(item.itemCode)
        )
          continue
        try {
          const outcome = await execute(item, true)
          if (outcome.mutated) compensatedItemCodes.push(item.itemCode)
        } catch {
          for (const dep of item.reliesOnItemCodes) held.add(dep)
          failedCompensationItemCodes.push(item.itemCode)
        }
      }
      // Mark items after all rollback attempts so a status write never
      // prevents cleanup of an independent provider change.
      const failed = failedCompensationItemCodes.length
      const untouched = input.items.filter((item) => !started.includes(item))
      const updates = await Promise.allSettled(
        [
          ...failedCompensationItemCodes.map((itemCode) => ({
            itemCode,
            targetItemState: "COMPENSATION_FAILED",
          })),
          ...untouched.map(({ itemCode }) => ({
            itemCode,
            targetItemState: "CANCELLED",
          })),
        ].map((cmd) =>
          state.transitionServiceOrderItemStateActivity({
            ...order,
            ...cmd,
            idempotencyKey: "order-stop-" + runId + "-" + cmd.itemCode,
          }),
        ),
      )
      if (failed || updates.some((update) => update.status === "rejected")) {
        const failureReason = reason + " Rollback needs operator review."
        await transition(
          "COMPENSATION_FAILED",
          failureReason,
          failed
            ? "Check provider receipts for " +
                failedCompensationItemCodes.join(", ") +
                "."
            : "Some item states could not be confirmed.",
        )
        return {
          ...result,
          status: "COMPENSATION_FAILED" as const,
          failedCompensationItemCodes,
          failureReason,
        }
      }
      await transition(
        "CANCELLED",
        reason + " All confirmed changes were reversed.",
        compensatedItemCodes.length
          ? "Rolled back " + compensatedItemCodes.join(", ") + "."
          : "No provider or inventory changes needed reversal.",
      )
      return {
        ...result,
        status: "ROLLED_BACK" as const,
        failureReason: reason,
      }
    })
  }
  // A lost completion reply must never roll back a fulfilled order.
  await CancellationScope.nonCancellable(() =>
    transition(
      "COMPLETED",
      "All service order items fulfilled",
      "Fulfilled " + completedItemCodes.join(", ") + ".",
    ),
  )
  return { ...result, status: "FULFILLED" }
}
