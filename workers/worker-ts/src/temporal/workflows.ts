import {
  ApplicationFailure,
  CancellationScope,
  condition,
  continueAsNew,
  defineSignal,
  executeChild,
  isCancellation,
  proxyActivities,
  setHandler,
  log,
  workflowInfo,
} from "@temporalio/workflow"

import { remediateIncident } from "./remediation_workflow.js"
import {
  type ApprovalDecisionSignalPayload,
  type ConnectorDiscoverySyncInput,
  type ConnectorDiscoverySyncOutput,
  DEFAULT_TOPOLOGY_REFRESH_INTERVAL_SECONDS,
  type EdgeCompletionSignalPayload,
  type IncidentTriageWorkflowInput,
  type IncidentTriageWorkflowOutput,
  MAX_TOPOLOGY_REFRESH_INTERVAL_SECONDS,
  MIN_TOPOLOGY_REFRESH_INTERVAL_SECONDS,
  type OnCallAckSignalPayload,
  type OnCallEscalationWorkflowInput,
  type OnCallEscalationWorkflowOutput,
  type OpenMspTemporalActivities,
  planServiceOrderTopologicalWaves,
  type ServiceOrderItemChildInput,
  type ServiceOrderItemChildOutput,
  type ServiceOrderItemSpec,
  type ServiceOrderWorkflowInput,
  type ServiceOrderWorkflowOutput,
  SIGNAL_ALARM_CORRELATED,
  SIGNAL_APPROVAL_DECIDED,
  SIGNAL_DISCOVERY_CHANGED,
  SIGNAL_EDGE_COMPLETED,
  SIGNAL_ONCALL_ACK,
  type TopologyDiscoveryRefreshInput,
  type TopologyDiscoveryRefreshOutput,
} from "./contracts.js"

const activities = proxyActivities<OpenMspTemporalActivities>({
  startToCloseTimeout: "2 minutes",
  retry: {
    initialInterval: "1 second",
    backoffCoefficient: 2,
    maximumInterval: "20 seconds",
    maximumAttempts: 4,
  },
})

export const approvalDecidedSignal = defineSignal<[ApprovalDecisionSignalPayload]>(
  SIGNAL_APPROVAL_DECIDED,
)
export const edgeCompletedSignal = defineSignal<[EdgeCompletionSignalPayload]>(
  SIGNAL_EDGE_COMPLETED,
)
export const alarmCorrelatedSignal = defineSignal<[IncidentTriageWorkflowInput]>(
  SIGNAL_ALARM_CORRELATED,
)

const MAX_BUFFERED_SIGNALS = 32
const MAX_CORRELATED_ALARM_IDS = 256

const isNoChangeOrderAction = (rawAction: string): boolean => {
  const lower = rawAction.trim().toLowerCase()
  return (
    lower === "nochange" ||
    lower === "no_change" ||
    lower === "no-change" ||
    lower === "order_item_action_no_change"
  )
}

// Install handlers before evaluation. Approval, edge and correlation
// signals can arrive while an activity is running.
export async function incidentTriageWorkflow(
  input: IncidentTriageWorkflowInput,
): Promise<IncidentTriageWorkflowOutput> {
  const info = workflowInfo()
  const approvalBuffer: Array<ApprovalDecisionSignalPayload> = []
  const edgeBuffer: Array<EdgeCompletionSignalPayload> = []
  const correlatedAlarmIds = new Set<string>(
    input.alarmId ? [input.alarmId] : [],
  )
  let activeAgentExecutionId = ""

  setHandler(approvalDecidedSignal, (payload) => {
    if (
      !payload ||
      payload.tenantId !== input.tenantId ||
      payload.workItemId !== input.workItemId
    ) {
      return
    }
    if (approvalBuffer.length >= MAX_BUFFERED_SIGNALS) {
      approvalBuffer.shift()
    }
    approvalBuffer.push(payload)
  })

  setHandler(edgeCompletedSignal, (payload) => {
    if (!payload || payload.tenantId !== input.tenantId) {
      return
    }
    if (edgeBuffer.length >= MAX_BUFFERED_SIGNALS) {
      edgeBuffer.shift()
    }
    edgeBuffer.push(payload)
  })

  setHandler(alarmCorrelatedSignal, (payload) => {
    if (
      !payload ||
      payload.tenantId !== input.tenantId ||
      payload.workItemId !== input.workItemId
    ) {
      return
    }
    if (
      payload.alarmId &&
      correlatedAlarmIds.size < MAX_CORRELATED_ALARM_IDS
    ) {
      correlatedAlarmIds.add(payload.alarmId)
    }
  })

  const findMatchingApproval = (
    agentExecutionId: string,
    expectedApprovalRequestId: string,
  ): ApprovalDecisionSignalPayload | undefined => {
    for (let i = approvalBuffer.length - 1; i >= 0; i -= 1) {
      const candidate = approvalBuffer[i]!
      if (candidate.agentExecutionId !== agentExecutionId) {
        continue
      }
      if (
        expectedApprovalRequestId &&
        candidate.approvalRequestId !== expectedApprovalRequestId
      ) {
        continue
      }
      return candidate
    }
    return undefined
  }

  try {
    const evalRes = await activities.prepareAndEvaluateTriageActivity({
      ...input,
      workflowId: info.workflowId,
      runId: info.runId,
    })
    activeAgentExecutionId = evalRes.agentExecutionId

    if (evalRes.gateOutcome === "OBSERVE_ONLY_UNCONFIGURED") {
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: evalRes.agentExecutionId,
        status: "OBSERVE_ONLY_UNCONFIGURED",
        detail: evalRes.denyReasons.join(", ") || "OBSERVE_ONLY_UNCONFIGURED",
      }
    }

    if (evalRes.gateOutcome === "OBSERVED_NO_ACTION") {
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: evalRes.agentExecutionId,
        status: "OBSERVED_NO_ACTION",
        detail: evalRes.denyReasons.join(", ") || "observe_only_no_mutation_proposed",
      }
    }

    if (evalRes.gateOutcome === "OBSERVE_ONLY_OR_DENIED") {
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: evalRes.agentExecutionId,
        status: "OBSERVE_ONLY_OR_DENIED",
        detail: evalRes.denyReasons.join(", ") || "policy_denied",
      }
    }

    if (evalRes.gateOutcome === "ALLOW_AUTO") {
      return await remediateIncident(input, evalRes, correlatedAlarmIds, edgeBuffer)
    }

    // REQUIRE_HUMAN_APPROVAL -> suspend cleanly awaiting Four-Eyes Quorum signal (`45m` aligned TTL)
    const quorumArrived = await condition(
      () =>
        findMatchingApproval(
          evalRes.agentExecutionId,
          evalRes.approvalRequestId,
        ) !== undefined,
      "45 minutes",
    )
    const matchedApproval = findMatchingApproval(
      evalRes.agentExecutionId,
      evalRes.approvalRequestId,
    )
    // K09: Distinguish APPROVAL_EXPIRED vs APPROVAL_REJECTED cleanly; NEVER call cleanupCancelledExecutionActivity!
    if (!quorumArrived || !matchedApproval) {
      const reason = "Four-Eyes Approval quorum expired after 45m"
      await activities.recordApprovalRejectionActivity({
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: evalRes.agentExecutionId,
        approvalRequestId: evalRes.approvalRequestId,
        outcome: "APPROVAL_EXPIRED",
        reason,
      })
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: evalRes.agentExecutionId,
        status: "APPROVAL_EXPIRED",
        detail: reason,
      }
    }

    if (!matchedApproval.approved) {
      const reason =
        matchedApproval.decisionReason || "Rejected by human reviewer"
      await activities.recordApprovalRejectionActivity({
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: evalRes.agentExecutionId,
        approvalRequestId: evalRes.approvalRequestId,
        outcome: "APPROVAL_REJECTED",
        reason,
      })
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: evalRes.agentExecutionId,
        status: "APPROVAL_REJECTED",
        detail: reason,
      }
    }

    return await remediateIncident(input, evalRes, correlatedAlarmIds, edgeBuffer, matchedApproval)
  } catch (err) {
    if (isCancellation(err)) {
      if (activeAgentExecutionId) {
        await CancellationScope.nonCancellable(async () => {
          await activities.cleanupCancelledExecutionActivity({
            tenantId: input.tenantId,
            workItemId: input.workItemId,
            agentExecutionId: activeAgentExecutionId,
            reason: "Temporal workflow cancelled",
          })
        })
      }
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: activeAgentExecutionId,
        status: "CANCELLED",
        detail: "workflow_cancelled",
      }
    }
    throw err
  }
}

/**
 * Child Workflow executing a single `ServiceOrderItemSpec` inside a DAG wave (`M3-Q4`).
 */
export async function serviceOrderItemChildWorkflow(
  input: ServiceOrderItemChildInput,
): Promise<ServiceOrderItemChildOutput> {
  const info = workflowInfo()
  return await activities.fulfillServiceOrderItemActivity({
    ...input,
    childWorkflowId: info.workflowId,
  })
}

interface StartedOrderItemEntry {
  readonly item: ServiceOrderItemSpec
  readonly childWorkflowId: string
  status: "IN_FLIGHT" | "COMPLETED" | "FAILED" | "CANCELLED"
  childOut?: ServiceOrderItemChildOutput
}

/**
 * Multi-Item Topological DAG TMF641 Service Order Fulfillment Workflow with
 * Action-Distinct Provisioners (`K03`), In-Flight Sibling Reconciliation & `COMPENSATION_FAILED`
 * Recovery Semantics (`K11`, `C-06`).
 */
export async function serviceOrderFulfillmentWorkflow(
  input: ServiceOrderWorkflowInput,
): Promise<ServiceOrderWorkflowOutput> {
  const info = workflowInfo()
  if (!input.items || input.items.length === 0) {
    throw ApplicationFailure.nonRetryable(
      "ServiceOrder must contain at least one explicit ServiceOrderItem",
      "EmptyServiceOrder",
    )
  }
  const effectiveItems = input.items

  let waves: ReadonlyArray<ReadonlyArray<ServiceOrderItemSpec>>
  try {
    waves = planServiceOrderTopologicalWaves(effectiveItems)
  } catch (dagErr) {
    throw ApplicationFailure.nonRetryable(
      dagErr instanceof Error ? dagErr.message : String(dagErr),
      "InvalidServiceOrderDag",
    )
  }

  await activities.transitionServiceOrderStateActivity({
    tenantId: input.tenantId,
    workItemId: input.workItemId,
    targetState: "IN_PROGRESS",
    reason: `Executing ${effectiveItems.length} service order item(s) across ${waves.length} topological wave(s)`,
    commentMd: `Started TMF641 Service Order DAG orchestration (\`${info.workflowId}\`).`,
    idempotencyKey: `so-state-${info.workflowId}-${info.runId}-IN_PROGRESS`,
  })

  // K11: Track every child item in the started/in-flight journal BEFORE awaiting its promise
  // so cancellation races mid-flight STILL run compensation/reconciliation!
  const startedJournal: Array<StartedOrderItemEntry> = []
  const completedItems: Array<ServiceOrderItemSpec> = []

  try {
    for (const wave of waves) {
      let waveFirstError: unknown = undefined
      const waveScope = new CancellationScope()
      const settled = await waveScope.run(() =>
        Promise.allSettled(
          wave.map(async (item) => {
            const childWorkflowId = `${info.workflowId}-item-${item.itemCode}`
            const journalEntry: StartedOrderItemEntry = {
              item,
              childWorkflowId,
              status: "IN_FLIGHT",
            }
            startedJournal.push(journalEntry)
            try {
              const childOut = await executeChild(serviceOrderItemChildWorkflow, {
                workflowId: childWorkflowId,
                args: [
                  {
                    tenantId: input.tenantId,
                    workItemId: input.workItemId,
                    parentWorkflowId: info.workflowId,
                    ...(input.connectorBindingId
                      ? { connectorBindingId: input.connectorBindingId }
                      : {}),
                    item,
                  },
                ],
              })
              journalEntry.status = "COMPLETED"
              journalEntry.childOut = childOut
              return { item, childOut }
            } catch (itemErr) {
              if (isCancellation(itemErr)) {
                journalEntry.status = "CANCELLED"
              } else {
                journalEntry.status = "FAILED"
                if (waveFirstError === undefined) {
                  waveFirstError = itemErr
                  waveScope.cancel()
                }
              }
              throw itemErr
            }
          }),
        ),
      )

      for (const res of settled) {
        if (res.status === "fulfilled") {
          completedItems.push(res.value.item)
        } else if (waveFirstError === undefined) {
          waveFirstError = res.reason
        }
      }
      if (waveFirstError !== undefined) {
        throw waveFirstError
      }
    }

    await activities.transitionServiceOrderStateActivity({
      tenantId: input.tenantId,
      workItemId: input.workItemId,
      targetState: "RESOLVED",
      reason: "All TMF641 service order items fulfilled",
      commentMd: `Fulfilled items: ${completedItems.map((i) => `\`${i.itemCode}\``).join(", ")}.`,
      idempotencyKey: `so-state-${info.workflowId}-${info.runId}-RESOLVED`,
    })

    return {
      tenantId: input.tenantId,
      workItemId: input.workItemId,
      status: "FULFILLED",
      completedItemCodes: completedItems.map((i) => i.itemCode),
      compensatedItemCodes: [],
    }
  } catch (err) {
    const baseFailureReason = err instanceof Error ? err.message : String(err)
    const compensatedCodes: Array<string> = []
    const failedCompensationCodes: Array<string> = []
    const compensationErrors: Array<string> = []

    // Compensate every COMPLETED item AND every IN_FLIGHT / CANCELLED sibling (`K11`),
    // skipping read-only `noChange` items (`K03`).
    const compensationTargets = startedJournal.filter(
      (entry) =>
        (entry.status === "COMPLETED" ||
          entry.status === "IN_FLIGHT" ||
          entry.status === "CANCELLED") &&
        entry.childOut?.mutated !== false &&
        !isNoChangeOrderAction(entry.item.orderAction),
    )

    await CancellationScope.nonCancellable(async () => {
      for (const target of [...compensationTargets].reverse()) {
        try {
          const comp = await activities.compensateServiceOrderItemActivity({
            tenantId: input.tenantId,
            workItemId: input.workItemId,
            ...(input.connectorBindingId
              ? { connectorBindingId: input.connectorBindingId }
              : {}),
            item: target.item,
            ...(target.childOut?.priorSnapshot
              ? { priorSnapshot: target.childOut.priorSnapshot }
              : {}),
            reconcileInFlight: target.status !== "COMPLETED",
            reason: baseFailureReason,
          })
          if (!comp.skippedNoChange) {
            compensatedCodes.push(comp.compensatedItemCode)
          }
        } catch (compErr) {
          failedCompensationCodes.push(target.item.itemCode)
          compensationErrors.push(
            `${target.item.itemCode}: ${compErr instanceof Error ? compErr.message : String(compErr)}`,
          )
          // K11: Explicitly mark the failed item COMPENSATION_FAILED!
          if (typeof activities.transitionServiceOrderItemStateActivity === "function") {
            try {
              await activities.transitionServiceOrderItemStateActivity({
                tenantId: input.tenantId,
                workItemId: input.workItemId,
                itemCode: target.item.itemCode,
                targetItemState: "COMPENSATION_FAILED",
                idempotencyKey: `so-item-comp-failed-${info.workflowId}-${info.runId}-${target.item.itemCode}`,
              })
            } catch {
              // Preserve primary compensation error and continue parent transition
            }
          }
        }
      }

      const combinedReason =
        compensationErrors.length > 0
          ? `${baseFailureReason}; compensation errors: ${compensationErrors.join("; ")}`
          : baseFailureReason

      // K11: Transition parent order to COMPENSATION_FAILED (NEVER CANCELLED!) if ANY compensation failed!
      if (compensationErrors.length > 0) {
        await activities.transitionServiceOrderStateActivity({
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          targetState: "COMPENSATION_FAILED",
          reason: `Service Order compensation incomplete (${compensatedCodes.length}/${compensationTargets.length} rolled back; failed: ${failedCompensationCodes.join(", ")})`,
          commentMd: `Saga compensation failed after order failure: ${combinedReason}. Failed item compensations: ${failedCompensationCodes.map((c) => `\`${c}\``).join(", ")}.`,
          idempotencyKey: `so-state-${info.workflowId}-${info.runId}-COMPENSATION_FAILED`,
        })
      } else {
        await activities.transitionServiceOrderStateActivity({
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          targetState: "CANCELLED",
          reason: `Service Order failed and executed reverse-order Saga compensation (${compensatedCodes.length}/${compensationTargets.length} item(s) rolled back)`,
          commentMd: `Saga rollback triggered due to failure: ${combinedReason}. Compensated items in reverse order: ${compensatedCodes.map((c) => `\`${c}\``).join(", ") || "none"}.`,
          idempotencyKey: `so-state-${info.workflowId}-${info.runId}-CANCELLED`,
        })
      }
    })

    const finalFailureReason =
      compensationErrors.length > 0
        ? `${baseFailureReason} (compensation errors: ${compensationErrors.join("; ")})`
        : baseFailureReason

    // K11: Return COMPENSATION_FAILED (NEVER ROLLED_BACK!) when any compensation failed!
    if (compensationErrors.length > 0) {
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        status: "COMPENSATION_FAILED",
        completedItemCodes: completedItems.map((i) => i.itemCode),
        compensatedItemCodes: compensatedCodes,
        failedCompensationItemCodes: failedCompensationCodes,
        failureReason: finalFailureReason,
      }
    }

    return {
      tenantId: input.tenantId,
      workItemId: input.workItemId,
      status: "ROLLED_BACK",
      completedItemCodes: completedItems.map((i) => i.itemCode),
      compensatedItemCodes: compensatedCodes,
      failureReason: finalFailureReason,
    }
  }
}

const executeSingleDiscoveryPass = async (params: {
  readonly input: ConnectorDiscoverySyncInput
  readonly workflowId: string
  readonly runId: string
  readonly findEdgeCompletion: (
    agentExecutionId: string,
    edgeTaskId: string,
  ) => EdgeCompletionSignalPayload | undefined
  readonly onActiveExecutionId: (id: string) => void
}): Promise<ConnectorDiscoverySyncOutput> => {
  if (params.input.executionPlane !== "EDGE_MTLS") {
    return await activities.runConnectorTopologyDiscoveryActivity({
      ...params.input,
      workflowId: params.workflowId,
      runId: params.runId,
    })
  }

  const enq = await activities.enqueueEdgeTopologyDiscoveryActivity({
    ...params.input,
    workflowId: params.workflowId,
    runId: params.runId,
  })
  params.onActiveExecutionId(enq.agentExecutionId)

  const done = await condition(
    () =>
      params.findEdgeCompletion(enq.agentExecutionId, enq.edgeTaskId) !==
      undefined,
    "10 minutes",
  )
  const matched = params.findEdgeCompletion(enq.agentExecutionId, enq.edgeTaskId)
  if (!done || !matched) {
    await activities.cleanupCancelledExecutionActivity({
      tenantId: params.input.tenantId,
      workItemId: "",
      agentExecutionId: enq.agentExecutionId,
      reason: "Edge topology discovery timed out after 10m",
    })
    throw ApplicationFailure.nonRetryable(
      `Edge topology discovery timed out after 10m for zone "${enq.edgeZone}"`,
      "EdgeDiscoveryTimeout",
    )
  }

  if (!matched.succeeded) {
    throw ApplicationFailure.nonRetryable(
      matched.errorMessage ||
        `Edge topology discovery failed (${matched.status})`,
      "EdgeDiscoveryFailed",
    )
  }

  let assertionsIngested = 0
  if (matched.outputSummary) {
    try {
      const parsed = JSON.parse(matched.outputSummary) as {
        acceptedAssertions?: unknown
      }
      if (
        typeof parsed.acceptedAssertions === "number" &&
        Number.isFinite(parsed.acceptedAssertions)
      ) {
        assertionsIngested = parsed.acceptedAssertions
      }
    } catch {
      assertionsIngested = 0
    }
  }

  return {
    tenantId: params.input.tenantId,
    connectorBindingId: params.input.connectorBindingId,
    assertionsIngested,
    agentExecutionId: enq.agentExecutionId,
  }
}

export const discoveryChangedSignal = defineSignal<
  [TopologyDiscoveryRefreshInput]
>(SIGNAL_DISCOVERY_CHANGED)

// One pass per run keeps history bounded and edge signals addressed to the
// actual Temporal run. Only the binding identity crosses the run boundary.
export async function topologyDiscoveryRefreshWorkflow(
  input: TopologyDiscoveryRefreshInput,
): Promise<TopologyDiscoveryRefreshOutput> {
  const info = workflowInfo()
  const edgeBuffer: Array<EdgeCompletionSignalPayload> = []
  let activeAgentExecutionId = ""

  setHandler(edgeCompletedSignal, (payload) => {
    if (!payload || payload.tenantId !== input.tenantId) {
      return
    }
    if (edgeBuffer.length >= MAX_BUFFERED_SIGNALS) {
      edgeBuffer.shift()
    }
    edgeBuffer.push(payload)
  })

  const findEdgeCompletion = (
    agentExecutionId: string,
    edgeTaskId: string,
  ): EdgeCompletionSignalPayload | undefined => {
    for (let i = edgeBuffer.length - 1; i >= 0; i -= 1) {
      const c = edgeBuffer[i]!
      if (c.agentExecutionId !== agentExecutionId) {
        continue
      }
      if (edgeTaskId && c.rawTaskTokenId && c.rawTaskTokenId !== edgeTaskId) {
        continue
      }
      return c
    }
    return undefined
  }

  const { tenantId, connectorBindingId } = input
  const interval = input.refreshIntervalSeconds
  const refreshIntervalSeconds =
    typeof interval === "number" && Number.isFinite(interval)
      ? Math.max(
          MIN_TOPOLOGY_REFRESH_INTERVAL_SECONDS,
          Math.min(MAX_TOPOLOGY_REFRESH_INTERVAL_SECONDS, Math.trunc(interval)),
        )
      : DEFAULT_TOPOLOGY_REFRESH_INTERVAL_SECONDS
  let changed = false
  setHandler(discoveryChangedSignal, (event) => {
    if (
      event.tenantId === tenantId &&
      event.connectorBindingId === connectorBindingId
    )
      changed = true
  })
  // Consume signals already buffered by SignalWithStart. Any signal that
  // arrives during the read or pass schedules a fresh read immediately.
  changed = false
  const start = Date.now()
  try {
    try {
      const binding = await activities.loadDiscoveryBindingActivity({
        tenantId,
        connectorBindingId,
      })
      if (binding) {
        await executeSingleDiscoveryPass({
          input: binding,
          workflowId: info.workflowId,
          runId: info.runId,
          findEdgeCompletion,
          onActiveExecutionId: (id) => {
            activeAgentExecutionId = id
          },
        })
      } else if (!changed) {
        return {
          tenantId,
          connectorBindingId,
          stoppedReason: "DISABLED_OR_REMOVED",
        }
      }
    } catch (err) {
      if (isCancellation(err)) throw err
      log.warn("Topology refresh failed. Retrying on the next pass.", {
        tenantId,
        connectorBindingId,
      })
    }
    const remaining = refreshIntervalSeconds * 1000 - (Date.now() - start)
    if (remaining > 0 && !changed) await condition(() => changed, remaining)
  } catch (err) {
    if (!isCancellation(err)) throw err
    if (activeAgentExecutionId) {
      await CancellationScope.nonCancellable(async () => {
        await activities.cleanupCancelledExecutionActivity({
          tenantId,
          workItemId: "",
          agentExecutionId: activeAgentExecutionId,
          reason: "Topology discovery cancelled",
        })
      })
    }
    return { tenantId, connectorBindingId, stoppedReason: "CANCELLED" }
  }
  return continueAsNew<typeof topologyDiscoveryRefreshWorkflow>({
    tenantId,
    connectorBindingId,
    refreshIntervalSeconds,
  })
}

export const onCallAckSignal =
  defineSignal<[OnCallAckSignalPayload]>(SIGNAL_ONCALL_ACK)

// A step's delay precedes its dispatch. The final timeout follows the last
// delivery of each cycle, including the cycle that ends in exhaustion.
export async function onCallEscalationWorkflow(
  input: OnCallEscalationWorkflowInput,
): Promise<OnCallEscalationWorkflowOutput> {
  let ackPayload: OnCallAckSignalPayload | undefined
  setHandler(onCallAckSignal, (payload) => {
    if (!payload || payload.tenantId !== input.tenantId || payload.pageId !== input.pageId) {
      return
    }
    ackPayload = payload
  })

  const { finalStepTimeoutSeconds, pinnedPolicyVersion, steps } = input
  if (
    steps.length === 0 ||
    !Number.isSafeInteger(finalStepTimeoutSeconds) ||
    finalStepTimeoutSeconds <= 0 ||
    !Number.isSafeInteger(pinnedPolicyVersion) ||
    pinnedPolicyVersion <= 0
  ) {
    throw ApplicationFailure.nonRetryable(
      "Invalid on-call policy snapshot",
      "InvalidOnCallPolicy",
    )
  }

  const schedule = [...steps].sort((a, b) => a.stepNumber - b.stepNumber)
  const end =
    (Math.max(0, Math.min(5, input.repeatCycles)) + 1) * schedule.length
  let lastStep = schedule[0]!.stepNumber
  const finish = (
    finalStatus: OnCallEscalationWorkflowOutput["finalStatus"],
  ): OnCallEscalationWorkflowOutput => ({
    tenantId: input.tenantId,
    pageId: input.pageId,
    finalStep: lastStep,
    finalStatus,
  })
  const acknowledged = async (seconds: number) => {
    if (!ackPayload && seconds > 0) {
      await condition(() => ackPayload !== undefined, seconds * 1000)
    }
    if (ackPayload)
      return finish(ackPayload.resolved ? "RESOLVED" : "ACKNOWLEDGED")
    return undefined
  }

  // The trigger atomically queues operation zero. Confirm that same receipt
  // before starting the next timer when a receiver was configured.
  for (
    let position = input.resumeAt ?? (input.awaitInitialDelivery ? 0 : 1);
    position <= end;
    position++
  ) {
    const exhausted = position === end
    const index = exhausted ? end - 1 : position
    const cycleIndex = Math.floor(index / schedule.length)
    const step = schedule[index % schedule.length]!
    const betweenCycles = position > 0 && position % schedule.length === 0
    const delay =
      (betweenCycles ? finalStepTimeoutSeconds : 0) +
      (position === 0 || exhausted ? 0 : Math.max(0, step.delaySeconds))
    const stopped = await acknowledged(position === input.resumeAt ? 0 : delay)
    if (stopped) return stopped
    lastStep = step.stepNumber
    const operationId = `${input.pageId}:c${cycleIndex}:s${lastStep}${exhausted ? ":exhausted" : ""}`
    for (;;) {
      try {
        const result = await activities.advanceOnCallEscalationStepActivity({
          tenantId: input.tenantId,
          pageId: input.pageId,
          stepNumber: lastStep,
          cycleIndex,
          operationId,
          exhausted,
          pinnedPolicyVersion,
          pinnedTarget: {
            targetKind: step.targetKind,
            targetId: step.targetId,
          },
        })
        if (result.alreadyTerminal) {
          lastStep = result.currentStep
          if (result.status === "RESOLVED" || result.status === "ACKNOWLEDGED")
            return finish(result.status)
          return finish("EXHAUSTED")
        }
        break
      } catch (error) {
        const cause = error instanceof Error ? error.cause : undefined
        if (
          isCancellation(error) ||
          (cause instanceof ApplicationFailure && cause.nonRetryable) ||
          (error instanceof ApplicationFailure && error.nonRetryable)
        )
          throw error
        // Activity retries cover short outages. Preserve the same operation
        // across longer ones and let an acknowledgement interrupt the wait.
        log.warn("Waiting for on-call delivery confirmation", { operationId })
        const stopped = await acknowledged(60)
        if (stopped) return stopped
        if (workflowInfo().continueAsNewSuggested) {
          return continueAsNew<typeof onCallEscalationWorkflow>({
            ...input,
            resumeAt: position,
          })
        }
      }
    }
  }
  return finish("EXHAUSTED")
}
