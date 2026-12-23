import {
  ApplicationFailure,
  CancellationScope,
  condition,
  defineSignal,
  executeChild,
  isCancellation,
  proxyActivities,
  setHandler,
  workflowInfo,
} from "@temporalio/workflow"

import {
  type ApprovalDecisionSignalPayload,
  type ConnectorDiscoverySyncInput,
  type ConnectorDiscoverySyncOutput,
  type EdgeCompletionSignalPayload,
  type IncidentTriageWorkflowInput,
  type IncidentTriageWorkflowOutput,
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
  SIGNAL_EDGE_COMPLETED,
  SIGNAL_ONCALL_ACK,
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

/**
 * Deterministic Tier 0-3 Closed-Loop Incident Triage Workflow (`M3-Q4` + `M3H-Q3` + `M3H-Q9`):
 * Suspends cleanly on Four-Eyes Quorum (`openmsp.approval.decided`) and/or Customer-VPC
 * SPIFFE mTLS Edge execution (`openmsp.edge.completed`), delegating 100% of I/O, AI, OPA,
 * and MCP execution to Effect-TS Activities.
 */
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

  const findMatchingEdgeCompletion = (
    agentExecutionId: string,
    expectedEdgeTaskId?: string,
  ): EdgeCompletionSignalPayload | undefined => {
    for (let i = edgeBuffer.length - 1; i >= 0; i -= 1) {
      const candidate = edgeBuffer[i]!
      if (candidate.agentExecutionId !== agentExecutionId) {
        continue
      }
      if (
        expectedEdgeTaskId &&
        candidate.rawTaskTokenId &&
        candidate.rawTaskTokenId !== expectedEdgeTaskId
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

    if (evalRes.gateOutcome === "OBSERVE_ONLY_OR_DENIED") {
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: evalRes.agentExecutionId,
        status: "OBSERVE_ONLY_OR_DENIED",
        detail: evalRes.denyReasons.join(", ") || "observe_only",
      }
    }

    if (evalRes.gateOutcome === "ALLOW_AUTO") {
      if (evalRes.executionPlane === "CONTROL_PLANE") {
        const execOut = await activities.executeControlPlaneRemediationActivity({
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          alarmId: input.alarmId,
          agentExecutionId: evalRes.agentExecutionId,
          connectorBindingId: evalRes.connectorBindingId,
          secretRefUri: evalRes.secretRefUri,
          mcpToolName: evalRes.proposedMcpTool,
          toolInputJson: evalRes.proposedToolInputJson,
          actionCapabilityToken: evalRes.actionCapabilityToken,
          capabilityTokenJti: evalRes.capabilityTokenJti,
          rootCauseMarkdown: evalRes.rootCauseMarkdown,
        })
        return {
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          agentExecutionId: evalRes.agentExecutionId,
          status: "AUTO_REMEDIATED",
          detail: execOut.syncedRevision,
        }
      }

      // ALLOW_AUTO on EDGE_MTLS -> enqueue EdgeTask & await `openmsp.edge.completed` signal (`10m` aligned TTL)
      const enqueuedEdge = await activities.enqueueAutoEdgeRemediationActivity({
        tenantId: input.tenantId,
        agentExecutionId: evalRes.agentExecutionId,
        edgeZone: evalRes.edgeZone || "default-edge",
        connectorBindingId: evalRes.connectorBindingId,
        secretRefUri: evalRes.secretRefUri,
        mcpToolName: evalRes.proposedMcpTool,
        toolInputJson: evalRes.proposedToolInputJson,
        actionCapabilityToken: evalRes.actionCapabilityToken,
        capabilityTokenJti: evalRes.capabilityTokenJti,
        expectedPreconditionRevision: evalRes.expectedPreconditionRevision,
      })

      const edgeArrived = await condition(
        () =>
          findMatchingEdgeCompletion(
            evalRes.agentExecutionId,
            enqueuedEdge.edgeTaskId,
          ) !== undefined,
        "10 minutes",
      )
      const matchedEdge = findMatchingEdgeCompletion(
        evalRes.agentExecutionId,
        enqueuedEdge.edgeTaskId,
      )
      if (!edgeArrived || !matchedEdge) {
        const timeoutReason =
          "Edge Worker execution timed out after 10m without completion signal"
        await activities.recordApprovalRejectionActivity({
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          agentExecutionId: evalRes.agentExecutionId,
          approvalRequestId: "",
          reason: timeoutReason,
        })
        await activities.cleanupCancelledExecutionActivity({
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          agentExecutionId: evalRes.agentExecutionId,
          reason: timeoutReason,
        })
        return {
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          agentExecutionId: evalRes.agentExecutionId,
          status: "EDGE_FAILED",
          detail: "edge_timeout",
        }
      }

      await activities.finalizeEdgeRemediationActivity({
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        alarmId: input.alarmId,
        agentExecutionId: evalRes.agentExecutionId,
        rootCauseMarkdown: evalRes.rootCauseMarkdown,
        edgeSignal: matchedEdge,
      })
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: evalRes.agentExecutionId,
        status: matchedEdge.succeeded ? "EDGE_REMEDIATED" : "EDGE_FAILED",
        detail:
          matchedEdge.outputSummary ||
          matchedEdge.errorMessage ||
          matchedEdge.status,
      }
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
    if (!quorumArrived || !matchedApproval || !matchedApproval.approved) {
      const reason = !quorumArrived
        ? "Four-Eyes Approval quorum expired after 45m"
        : matchedApproval?.decisionReason || "Rejected by human reviewer"
      await activities.recordApprovalRejectionActivity({
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: evalRes.agentExecutionId,
        approvalRequestId: evalRes.approvalRequestId,
        reason,
      })
      await activities.cleanupCancelledExecutionActivity({
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: evalRes.agentExecutionId,
        reason,
      })
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: evalRes.agentExecutionId,
        status: "APPROVAL_REJECTED_OR_EXPIRED",
        detail: reason,
      }
    }

    // Quorum APPROVED! Check whether Go Control Plane dispatched an EDGE_MTLS task or sealed a CONTROL_PLANE capability token
    if (
      evalRes.executionPlane === "EDGE_MTLS" ||
      (matchedApproval.dispatchedEdgeTaskId ?? "") !== ""
    ) {
      const expectedEdgeId = matchedApproval.dispatchedEdgeTaskId || undefined
      const edgeDone = await condition(
        () =>
          findMatchingEdgeCompletion(
            evalRes.agentExecutionId,
            expectedEdgeId,
          ) !== undefined,
        "10 minutes",
      )
      const matchedPostApprovalEdge = findMatchingEdgeCompletion(
        evalRes.agentExecutionId,
        expectedEdgeId,
      )
      if (!edgeDone || !matchedPostApprovalEdge) {
        const timeoutReason =
          "Quorum-approved Edge Worker task timed out after 10m"
        await activities.recordApprovalRejectionActivity({
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          agentExecutionId: evalRes.agentExecutionId,
          approvalRequestId: evalRes.approvalRequestId,
          reason: timeoutReason,
        })
        await activities.cleanupCancelledExecutionActivity({
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          agentExecutionId: evalRes.agentExecutionId,
          reason: timeoutReason,
        })
        return {
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          agentExecutionId: evalRes.agentExecutionId,
          status: "EDGE_FAILED",
          detail: "edge_timeout_after_approval",
        }
      }

      await activities.finalizeEdgeRemediationActivity({
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        alarmId: input.alarmId,
        agentExecutionId: evalRes.agentExecutionId,
        rootCauseMarkdown: evalRes.rootCauseMarkdown,
        edgeSignal: matchedPostApprovalEdge,
      })
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: evalRes.agentExecutionId,
        status: matchedPostApprovalEdge.succeeded
          ? "EDGE_REMEDIATED"
          : "EDGE_FAILED",
        detail:
          matchedPostApprovalEdge.outputSummary ||
          matchedPostApprovalEdge.errorMessage ||
          matchedPostApprovalEdge.status,
      }
    }

    // Quorum-approved CONTROL_PLANE remediation: redeems `sealed_capability_token` inside Activity RAM (`M3H-Q3`)
    const approvedExec = await activities.executeControlPlaneRemediationActivity({
      tenantId: input.tenantId,
      workItemId: input.workItemId,
      alarmId: input.alarmId,
      agentExecutionId: evalRes.agentExecutionId,
      connectorBindingId: evalRes.connectorBindingId,
      secretRefUri: evalRes.secretRefUri,
      mcpToolName: evalRes.proposedMcpTool,
      toolInputJson:
        matchedApproval.approvedPayloadJson || evalRes.proposedToolInputJson,
      actionCapabilityToken:
        matchedApproval.actionCapabilityToken || evalRes.actionCapabilityToken,
      capabilityTokenJti:
        matchedApproval.capabilityTokenJti || evalRes.capabilityTokenJti,
      approvalRequestId:
        matchedApproval.approvalRequestId || evalRes.approvalRequestId,
      rootCauseMarkdown: evalRes.rootCauseMarkdown,
    })

    return {
      tenantId: input.tenantId,
      workItemId: input.workItemId,
      agentExecutionId: evalRes.agentExecutionId,
      status: "QUORUM_APPROVED_AND_REMEDIATED",
      detail: `${approvedExec.syncedRevision} (correlated=${Math.max(1, correlatedAlarmIds.size)})`,
    }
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

/**
 * Multi-Item Topological DAG TMF641 Service Order Fulfillment Workflow with
 * Complete Wave-Sibling Tracking & Reverse-Order Saga Compensation (`M3-Q4` + `M3H-Q4` / `C-06`).
 */
export async function serviceOrderFulfillmentWorkflow(
  input: ServiceOrderWorkflowInput,
): Promise<ServiceOrderWorkflowOutput> {
  const info = workflowInfo()
  const effectiveItems: ReadonlyArray<ServiceOrderItemSpec> =
    input.items && input.items.length > 0
      ? input.items
      : [
          {
            itemCode: "default-item-1",
            orderAction: "ADD",
            blueprintId: input.blueprintId ?? "default-blueprint",
            targetCfsUri:
              input.targetResourceUri ?? `sid:cfs:${input.tenantId}:catalog-order`,
            serviceCharacteristicsJson: "{}",
            reliesOnItemCodes: [],
          },
        ]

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

  const completedItems: Array<ServiceOrderItemSpec> = []

  try {
    for (const wave of waves) {
      let waveFirstError: unknown = undefined
      const waveScope = new CancellationScope()
      const settled = await waveScope.run(() =>
        Promise.allSettled(
          wave.map(async (item) => {
            try {
              const childOut = await executeChild(serviceOrderItemChildWorkflow, {
                workflowId: `${info.workflowId}-item-${item.itemCode}`,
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
              return { item, childOut }
            } catch (itemErr) {
              if (waveFirstError === undefined && !isCancellation(itemErr)) {
                waveFirstError = itemErr
                waveScope.cancel()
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
    const compensationErrors: Array<string> = []

    await CancellationScope.nonCancellable(async () => {
      for (const completed of [...completedItems].reverse()) {
        try {
          const comp = await activities.compensateServiceOrderItemActivity({
            tenantId: input.tenantId,
            workItemId: input.workItemId,
            ...(input.connectorBindingId
              ? { connectorBindingId: input.connectorBindingId }
              : {}),
            item: completed,
            reason: baseFailureReason,
          })
          compensatedCodes.push(comp.compensatedItemCode)
        } catch (compErr) {
          compensationErrors.push(
            `${completed.itemCode}: ${compErr instanceof Error ? compErr.message : String(compErr)}`,
          )
        }
      }

      const combinedReason =
        compensationErrors.length > 0
          ? `${baseFailureReason}; compensation errors: ${compensationErrors.join("; ")}`
          : baseFailureReason

      await activities.transitionServiceOrderStateActivity({
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        targetState: "CANCELLED",
        reason: `Service Order failed and executed reverse-order Saga compensation (${compensatedCodes.length}/${completedItems.length} item(s) rolled back)`,
        commentMd: `Saga rollback triggered due to failure: ${combinedReason}. Compensated items in reverse order: ${compensatedCodes.map((c) => `\`${c}\``).join(", ") || "none"}.`,
        idempotencyKey: `so-state-${info.workflowId}-${info.runId}-CANCELLED`,
      })
    })

    const finalFailureReason =
      compensationErrors.length > 0
        ? `${baseFailureReason} (compensation errors: ${compensationErrors.join("; ")})`
        : baseFailureReason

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

/**
 * Periodic / On-Demand Connector Topology Discovery Workflow (`M3-Q4` + `M3H-Q4` / `C-03`):
 * Routes `EDGE_MTLS` discovery via a `read_only` `openmsp.discoverTopology` Edge task streaming
 * assertions over `:8444` `StreamEdgeAssertions`, while executing `CONTROL_PLANE` discovery locally.
 */
export async function connectorDiscoverySyncWorkflow(
  input: ConnectorDiscoverySyncInput,
): Promise<ConnectorDiscoverySyncOutput> {
  if (input.executionPlane !== "EDGE_MTLS") {
    return await activities.runConnectorTopologyDiscoveryActivity(input)
  }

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

  try {
    const enq = await activities.enqueueEdgeTopologyDiscoveryActivity({
      ...input,
      workflowId: info.workflowId,
      runId: info.runId,
    })
    activeAgentExecutionId = enq.agentExecutionId

    const done = await condition(
      () =>
        findEdgeCompletion(enq.agentExecutionId, enq.edgeTaskId) !== undefined,
      "10 minutes",
    )
    const matched = findEdgeCompletion(enq.agentExecutionId, enq.edgeTaskId)
    if (!done || !matched) {
      await activities.cleanupCancelledExecutionActivity({
        tenantId: input.tenantId,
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
      tenantId: input.tenantId,
      connectorBindingId: input.connectorBindingId,
      assertionsIngested,
    }
  } catch (err) {
    if (isCancellation(err) && activeAgentExecutionId) {
      await CancellationScope.nonCancellable(async () => {
        await activities.cleanupCancelledExecutionActivity({
          tenantId: input.tenantId,
          workItemId: "",
          agentExecutionId: activeAgentExecutionId,
          reason: "Edge topology discovery workflow cancelled",
        })
      })
    }
    throw err
  }
}

export const onCallAckSignal = defineSignal<[OnCallAckSignalPayload]>(SIGNAL_ONCALL_ACK)

/**
 * Durable Multi-Step On-Call Escalation Workflow (`v1.0.0` GA):
 * Executes `L1 Primary -> L2 Secondary -> Shift Lead` escalation steps across
 * `repeatCycles + 1` cycles using Temporal durable timers and `openmsp.oncall.ack` signals.
 */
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

  const effectiveSteps =
    input.steps.length > 0
      ? input.steps
      : [
          {
            stepNumber: 1,
            delaySeconds: 300,
            targetKind: "team_lead",
            targetId: input.teamId,
          },
        ]
  const totalCycles = Math.max(0, Math.min(5, input.repeatCycles)) + 1
  let lastStepNumber = effectiveSteps[0]!.stepNumber || 1

  for (let cycle = 0; cycle < totalCycles; cycle += 1) {
    for (let idx = 0; idx < effectiveSteps.length; idx += 1) {
      if (ackPayload !== undefined) {
        return {
          tenantId: input.tenantId,
          pageId: input.pageId,
          finalStatus: ackPayload.resolved ? "RESOLVED" : "ACKNOWLEDGED",
          finalStep: lastStepNumber,
        }
      }

      const step = effectiveSteps[idx]!
      const stepNum = step.stepNumber > 0 ? step.stepNumber : idx + 1
      lastStepNumber = stepNum

      // Step 1 of cycle 0 was already paged synchronously by TriggerIncidentPage
      if (!(cycle === 0 && idx === 0)) {
        const adv = await activities.advanceOnCallEscalationStepActivity({
          tenantId: input.tenantId,
          pageId: input.pageId,
          stepNumber: stepNum,
          cycleIndex: cycle,
          exhausted: false,
        })
        if (adv.alreadyTerminal) {
          const termStatus =
            adv.status === "RESOLVED"
              ? "RESOLVED"
              : adv.status === "EXHAUSTED"
                ? "EXHAUSTED"
                : "ACKNOWLEDGED"
          return {
            tenantId: input.tenantId,
            pageId: input.pageId,
            finalStatus: termStatus,
            finalStep: adv.currentStep || stepNum,
          }
        }
      }

      const nextStepDelay =
        idx + 1 < effectiveSteps.length && effectiveSteps[idx + 1]!.delaySeconds > 0
          ? effectiveSteps[idx + 1]!.delaySeconds
          : 300
      const effectiveDelaySecs =
        step.delaySeconds > 0 ? step.delaySeconds : nextStepDelay
      const waitMs = Math.max(1, effectiveDelaySecs) * 1000
      const acked = await condition(() => ackPayload !== undefined, waitMs)
      if (acked && ackPayload !== undefined) {
        const settledPayload: OnCallAckSignalPayload = ackPayload
        return {
          tenantId: input.tenantId,
          pageId: input.pageId,
          finalStatus: settledPayload.resolved ? "RESOLVED" : "ACKNOWLEDGED",
          finalStep: stepNum,
        }
      }
    }
  }

  const exhaustedRes = await activities.advanceOnCallEscalationStepActivity({
    tenantId: input.tenantId,
    pageId: input.pageId,
    stepNumber: lastStepNumber,
    cycleIndex: totalCycles - 1,
    exhausted: true,
  })
  if (exhaustedRes.alreadyTerminal) {
    const termStatus =
      exhaustedRes.status === "RESOLVED"
        ? "RESOLVED"
        : exhaustedRes.status === "EXHAUSTED"
          ? "EXHAUSTED"
          : "ACKNOWLEDGED"
    return {
      tenantId: input.tenantId,
      pageId: input.pageId,
      finalStatus: termStatus,
      finalStep: exhaustedRes.currentStep || lastStepNumber,
    }
  }
  return {
    tenantId: input.tenantId,
    pageId: input.pageId,
    finalStatus: "EXHAUSTED",
    finalStep: lastStepNumber,
  }
}

