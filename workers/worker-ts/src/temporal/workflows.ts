import {
  ApplicationFailure,
  CancellationScope,
  condition,
  continueAsNew,
  defineSignal,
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

export { serviceOrderFulfillmentWorkflow, serviceOrderItemChildWorkflow } from "./order_workflow.js"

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
