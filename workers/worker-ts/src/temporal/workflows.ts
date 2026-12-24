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
  sleep,
  workflowInfo,
} from "@temporalio/workflow"

import {
  type ApprovalDecisionSignalPayload,
  type ConnectorDiscoverySyncInput,
  type ConnectorDiscoverySyncOutput,
  DEFAULT_ONCALL_FINAL_STEP_TIMEOUT_SECONDS,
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

/**
 * Dedicated proxy for Phase 1 external provider mutation submission (`K04`).
 * Strictly separated from convergence polling and finalization so retrying health checks
 * or control-plane finalization NEVER replays external POST/PATCH/DELETE mutations!
 */
const submitActivities = proxyActivities<
  Pick<OpenMspTemporalActivities, "submitProviderRemediationActivity">
>({
  startToCloseTimeout: "90 seconds",
  retry: {
    initialInterval: "2 seconds",
    backoffCoefficient: 2,
    maximumInterval: "15 seconds",
    maximumAttempts: 2,
  },
})

/**
 * Dedicated proxy for Phase 2 strictly read-only convergence polling (`K01`, `K22`, `K23`).
 */
const convergenceActivities = proxyActivities<
  Pick<OpenMspTemporalActivities, "verifyRemediationConvergenceActivity">
>({
  startToCloseTimeout: "1 minute",
  retry: {
    initialInterval: "2 seconds",
    backoffCoefficient: 1.5,
    maximumInterval: "15 seconds",
    maximumAttempts: 12,
  },
})

/**
 * Dedicated proxy for Phase 3 control-plane alarm clearing, WorkItem state transition,
 * and terminal trace emission (`K01`, `K10`, `K15`).
 */
const finalizeActivities = proxyActivities<
  Pick<OpenMspTemporalActivities, "finalizeRemediationOutcomeActivity">
>({
  startToCloseTimeout: "2 minutes",
  retry: {
    initialInterval: "1 second",
    backoffCoefficient: 2,
    maximumInterval: "20 seconds",
    maximumAttempts: 5,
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

/**
 * Deterministic Tier 0-3 Closed-Loop Incident Triage Workflow (`M3-Q4` + `v1.0.1` GA Hardening):
 *   - Splits control-plane remediation cleanly into 3 independent Temporal activities:
 *     (1) `submitProviderRemediationActivity`, (2) `verifyRemediationConvergenceActivity`,
 *     and (3) `finalizeRemediationOutcomeActivity` (`K01`, `K04`, `K10`, `K15`, `K22`, `K23`)
 *   - Preserves distinct terminal statuses (`OBSERVED_NO_ACTION`, `OBSERVE_ONLY_UNCONFIGURED`,
 *     `OBSERVE_ONLY_OR_DENIED`, `APPROVAL_REJECTED`, `APPROVAL_EXPIRED`, `WAITING_CHANGE`,
 *     `REMEDIATION_FAILED`, `CANCELLED`) without self-cancelling on rejection (`K02`, `K09`)
 *   - Reconciles ALL correlated active alarm IDs collected across workflow execution (`K10`)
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

  const executeControlPlaneThreePhase = async (params: {
    readonly agentExecutionId: string
    readonly connectorBindingId: string
    readonly secretRefUri: string
    readonly mcpToolName: string
    readonly toolInputJson: string
    readonly actionCapabilityToken: string
    readonly capabilityTokenJti: string
    readonly expectedPreconditionRevision?: string
    readonly approvalRequestId?: string
    readonly rootCauseMarkdown: string
    readonly successStatus: "AUTO_REMEDIATED" | "QUORUM_APPROVED_AND_REMEDIATED"
  }): Promise<IncidentTriageWorkflowOutput> => {
    // Phase 1: Submit provider mutation (idempotency-receipt guarded!)
    const submission = await submitActivities.submitProviderRemediationActivity({
      tenantId: input.tenantId,
      workItemId: input.workItemId,
      agentExecutionId: params.agentExecutionId,
      connectorBindingId: params.connectorBindingId,
      secretRefUri: params.secretRefUri,
      mcpToolName: params.mcpToolName,
      toolInputJson: params.toolInputJson,
      actionCapabilityToken: params.actionCapabilityToken,
      capabilityTokenJti: params.capabilityTokenJti,
      ...(params.approvalRequestId
        ? { approvalRequestId: params.approvalRequestId }
        : {}),
      ...(params.expectedPreconditionRevision
        ? { expectedPreconditionRevision: params.expectedPreconditionRevision }
        : {}),
    })

    // GitHub PR / GitLab MR (`K15`): keep alarms active and transition WorkItem to WAITING_CHANGE!
    if (
      submission.outcome === "CHANGE_SUBMITTED" ||
      submission.awaitingExternalMerge === true
    ) {
      await finalizeActivities.finalizeRemediationOutcomeActivity({
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        correlatedAlarmIds: Array.from(correlatedAlarmIds),
        agentExecutionId: params.agentExecutionId,
        mcpToolName: params.mcpToolName,
        capabilityTokenJti: params.capabilityTokenJti,
        rootCauseMarkdown: params.rootCauseMarkdown,
        outcome: "WAITING_CHANGE",
        ...(submission.pullRequestUrl
          ? { pullRequestUrl: submission.pullRequestUrl }
          : {}),
        summary: `Opened revert change request (${submission.pullRequestUrl ?? submission.providerReceipt}) awaiting external merge`,
        detailJson: submission.providerOutputJson,
        executionPlane: "CONTROL_PLANE",
      })
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: params.agentExecutionId,
        status: "WAITING_CHANGE",
        detail: submission.pullRequestUrl ?? submission.providerReceipt,
      }
    }

    if (submission.outcome === "FAILED") {
      const failSummary =
        submission.failureReason ||
        `Provider submission failed for ${params.mcpToolName}`
      await finalizeActivities.finalizeRemediationOutcomeActivity({
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        correlatedAlarmIds: Array.from(correlatedAlarmIds),
        agentExecutionId: params.agentExecutionId,
        mcpToolName: params.mcpToolName,
        capabilityTokenJti: params.capabilityTokenJti,
        rootCauseMarkdown: params.rootCauseMarkdown,
        outcome: "FAILED",
        summary: failSummary,
        detailJson: submission.providerOutputJson,
        executionPlane: "CONTROL_PLANE",
      })
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: params.agentExecutionId,
        status: "REMEDIATION_FAILED",
        detail: failSummary,
      }
    }

    // Phase 2: Read-only retryable convergence verification (`K01`, `K22`, `K23`, `K10`)
    try {
      const verifyOut = await convergenceActivities.verifyRemediationConvergenceActivity({
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: params.agentExecutionId,
        connectorBindingId: params.connectorBindingId,
        secretRefUri: params.secretRefUri,
        mcpToolName: params.mcpToolName,
        toolInputJson: params.toolInputJson,
        submission,
        correlatedAlarmIds: Array.from(correlatedAlarmIds),
      })

      if (verifyOut.outcome === "WAITING_CHANGE") {
        await finalizeActivities.finalizeRemediationOutcomeActivity({
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          correlatedAlarmIds: Array.from(correlatedAlarmIds),
          agentExecutionId: params.agentExecutionId,
          mcpToolName: params.mcpToolName,
          capabilityTokenJti: params.capabilityTokenJti,
          rootCauseMarkdown: params.rootCauseMarkdown,
          outcome: "WAITING_CHANGE",
          ...(submission.pullRequestUrl
            ? { pullRequestUrl: submission.pullRequestUrl }
            : {}),
          summary: verifyOut.summary,
          detailJson: verifyOut.detailJson,
          executionPlane: "CONTROL_PLANE",
        })
        return {
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          agentExecutionId: params.agentExecutionId,
          status: "WAITING_CHANGE",
          detail: verifyOut.verifiedRevision || verifyOut.summary,
        }
      }

      if (!verifyOut.converged || verifyOut.outcome !== "CONVERGED") {
        await finalizeActivities.finalizeRemediationOutcomeActivity({
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          correlatedAlarmIds: Array.from(correlatedAlarmIds),
          agentExecutionId: params.agentExecutionId,
          mcpToolName: params.mcpToolName,
          capabilityTokenJti: params.capabilityTokenJti,
          rootCauseMarkdown: params.rootCauseMarkdown,
          outcome: "FAILED",
          summary: verifyOut.summary,
          detailJson: verifyOut.detailJson,
          executionPlane: "CONTROL_PLANE",
        })
        return {
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          agentExecutionId: params.agentExecutionId,
          status: "REMEDIATION_FAILED",
          detail: verifyOut.summary,
        }
      }

      // Phase 3: Verified finalization — clear ALL correlated active alarms + resolve WorkItem -> emit COMPLETE!
      const allAlarmIds = Array.from(
        new Set([...correlatedAlarmIds, ...verifyOut.recoverableAlarmIds]),
      )
      await finalizeActivities.finalizeRemediationOutcomeActivity({
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        correlatedAlarmIds: allAlarmIds,
        agentExecutionId: params.agentExecutionId,
        mcpToolName: params.mcpToolName,
        capabilityTokenJti: params.capabilityTokenJti,
        rootCauseMarkdown: params.rootCauseMarkdown,
        outcome: "CONVERGED",
        verifiedRevision: verifyOut.verifiedRevision,
        summary: verifyOut.summary,
        detailJson: verifyOut.detailJson,
        executionPlane: "CONTROL_PLANE",
      })

      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: params.agentExecutionId,
        status: params.successStatus,
        detail:
          params.successStatus === "QUORUM_APPROVED_AND_REMEDIATED"
            ? `${verifyOut.verifiedRevision} (correlated=${Math.max(1, allAlarmIds.length)})`
            : verifyOut.verifiedRevision,
      }
    } catch (verifyErr) {
      if (isCancellation(verifyErr)) {
        throw verifyErr
      }
      const errMsg =
        verifyErr instanceof Error ? verifyErr.message : String(verifyErr)
      await finalizeActivities.finalizeRemediationOutcomeActivity({
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        correlatedAlarmIds: Array.from(correlatedAlarmIds),
        agentExecutionId: params.agentExecutionId,
        mcpToolName: params.mcpToolName,
        capabilityTokenJti: params.capabilityTokenJti,
        rootCauseMarkdown: params.rootCauseMarkdown,
        outcome: "FAILED",
        summary: errMsg,
        executionPlane: "CONTROL_PLANE",
      })
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: params.agentExecutionId,
        status: "REMEDIATION_FAILED",
        detail: errMsg,
      }
    }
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
      if (evalRes.executionPlane === "CONTROL_PLANE") {
        return await executeControlPlaneThreePhase({
          agentExecutionId: evalRes.agentExecutionId,
          connectorBindingId: evalRes.connectorBindingId,
          secretRefUri: evalRes.secretRefUri,
          mcpToolName: evalRes.proposedMcpTool,
          toolInputJson: evalRes.proposedToolInputJson,
          actionCapabilityToken: evalRes.actionCapabilityToken,
          capabilityTokenJti: evalRes.capabilityTokenJti,
          expectedPreconditionRevision: evalRes.expectedPreconditionRevision,
          rootCauseMarkdown: evalRes.rootCauseMarkdown,
          successStatus: "AUTO_REMEDIATED",
        })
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
        await finalizeActivities.finalizeRemediationOutcomeActivity({
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          correlatedAlarmIds: Array.from(correlatedAlarmIds),
          agentExecutionId: evalRes.agentExecutionId,
          mcpToolName: evalRes.proposedMcpTool,
          rootCauseMarkdown: evalRes.rootCauseMarkdown,
          outcome: "FAILED",
          summary: timeoutReason,
          executionPlane: "EDGE_MTLS",
          edgeZone: evalRes.edgeZone || "default-edge",
        })
        return {
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          agentExecutionId: evalRes.agentExecutionId,
          status: "EDGE_FAILED",
          detail: "edge_timeout",
        }
      }

      const edgeFin = await activities.finalizeEdgeRemediationActivity({
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        alarmId: input.alarmId,
        correlatedAlarmIds: Array.from(correlatedAlarmIds),
        agentExecutionId: evalRes.agentExecutionId,
        rootCauseMarkdown: evalRes.rootCauseMarkdown,
        edgeSignal: matchedEdge,
      })
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: evalRes.agentExecutionId,
        status:
          edgeFin.outcome === "WAITING_CHANGE"
            ? "WAITING_CHANGE"
            : edgeFin.resolved
              ? "EDGE_REMEDIATED"
              : "EDGE_FAILED",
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
        await finalizeActivities.finalizeRemediationOutcomeActivity({
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          correlatedAlarmIds: Array.from(correlatedAlarmIds),
          agentExecutionId: evalRes.agentExecutionId,
          mcpToolName: evalRes.proposedMcpTool,
          rootCauseMarkdown: evalRes.rootCauseMarkdown,
          outcome: "FAILED",
          summary: timeoutReason,
          executionPlane: "EDGE_MTLS",
          edgeZone: evalRes.edgeZone || "default-edge",
        })
        return {
          tenantId: input.tenantId,
          workItemId: input.workItemId,
          agentExecutionId: evalRes.agentExecutionId,
          status: "EDGE_FAILED",
          detail: "edge_timeout_after_approval",
        }
      }

      const edgeFin = await activities.finalizeEdgeRemediationActivity({
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        alarmId: input.alarmId,
        correlatedAlarmIds: Array.from(correlatedAlarmIds),
        agentExecutionId: evalRes.agentExecutionId,
        rootCauseMarkdown: evalRes.rootCauseMarkdown,
        edgeSignal: matchedPostApprovalEdge,
      })
      return {
        tenantId: input.tenantId,
        workItemId: input.workItemId,
        agentExecutionId: evalRes.agentExecutionId,
        status:
          edgeFin.outcome === "WAITING_CHANGE"
            ? "WAITING_CHANGE"
            : edgeFin.resolved
              ? "EDGE_REMEDIATED"
              : "EDGE_FAILED",
        detail:
          matchedPostApprovalEdge.outputSummary ||
          matchedPostApprovalEdge.errorMessage ||
          matchedPostApprovalEdge.status,
      }
    }

    // Quorum-approved CONTROL_PLANE remediation: 3-phase verified execution (`K01`, `K04`, `K10`, `K15`, `K22`, `K23`)
    return await executeControlPlaneThreePhase({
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
      expectedPreconditionRevision: evalRes.expectedPreconditionRevision,
      approvalRequestId:
        matchedApproval.approvalRequestId || evalRes.approvalRequestId,
      rootCauseMarkdown: evalRes.rootCauseMarkdown,
      successStatus: "QUORUM_APPROVED_AND_REMEDIATED",
    })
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

/**
 * Single-Run Connector Topology Discovery Workflow (`M3-Q4` + `C-03` + `K20`):
 * Routes `EDGE_MTLS` discovery via a `read_only` `openmsp.discoverTopology` Edge task streaming
 * assertions over `:8444` `StreamEdgeAssertions`, while executing `CONTROL_PLANE` discovery with
 * a tracked `DISCOVERY` `AgentExecution` for OpenBao secret leasing.
 */
export async function connectorDiscoverySyncWorkflow(
  input: ConnectorDiscoverySyncInput,
): Promise<ConnectorDiscoverySyncOutput> {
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
    return await executeSingleDiscoveryPass({
      input,
      workflowId: info.workflowId,
      runId: info.runId,
      findEdgeCompletion,
      onActiveExecutionId: (id) => {
        activeAgentExecutionId = id
      },
    })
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

/**
 * Recurring Connector Topology Discovery Refresh Workflow (`K13`):
 * Periodically refreshes active connector bindings strictly within the `900s` heartbeat TTL
 * (default `600s`, clamped to `[30s, 840s]`) using `sleep` + `continueAsNew` so Temporal history
 * stays bounded and transient upstream outages retain last-known-good topology without killing the schedule.
 */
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

  const rawInterval =
    input.refreshIntervalSeconds ?? DEFAULT_TOPOLOGY_REFRESH_INTERVAL_SECONDS
  const intervalSeconds = Math.max(
    MIN_TOPOLOGY_REFRESH_INTERVAL_SECONDS,
    Math.min(MAX_TOPOLOGY_REFRESH_INTERVAL_SECONDS, Math.trunc(rawInterval)),
  )
  const batchLimit = Math.max(
    1,
    Math.trunc(input.continueAsNewEveryIterations ?? 1),
  )
  let iteration = Math.max(0, Math.trunc(input.iteration ?? 0))
  let lastAssertionsIngested = 0

  try {
    for (let step = 0; step < batchLimit; step += 1) {
      activeAgentExecutionId = ""
      try {
        const res = await executeSingleDiscoveryPass({
          input,
          workflowId: info.workflowId,
          runId: `${info.runId}-iter-${iteration}`,
          findEdgeCompletion,
          onActiveExecutionId: (id) => {
            activeAgentExecutionId = id
          },
        })
        lastAssertionsIngested = res.assertionsIngested
      } catch (passErr) {
        if (isCancellation(passErr)) {
          throw passErr
        }
        // Retain last-known-good topology on transient discovery failure and wait for next refresh cycle
      }

      iteration += 1
      if (
        input.maxIterations !== undefined &&
        input.maxIterations > 0 &&
        iteration >= input.maxIterations
      ) {
        return {
          tenantId: input.tenantId,
          connectorBindingId: input.connectorBindingId,
          completedIterations: iteration,
          lastAssertionsIngested,
          stoppedReason: "MAX_ITERATIONS_REACHED",
        }
      }

      await sleep(intervalSeconds * 1000)
    }

    await continueAsNew<typeof topologyDiscoveryRefreshWorkflow>({
      ...input,
      refreshIntervalSeconds: intervalSeconds,
      iteration,
    })

    // Unreachable under real Temporal `continueAsNew`, returned cleanly in unit tests that mock `continueAsNew`
    return {
      tenantId: input.tenantId,
      connectorBindingId: input.connectorBindingId,
      completedIterations: iteration,
      lastAssertionsIngested,
      stoppedReason: "MAX_ITERATIONS_REACHED",
    }
  } catch (err) {
    if (isCancellation(err)) {
      if (activeAgentExecutionId) {
        await CancellationScope.nonCancellable(async () => {
          await activities.cleanupCancelledExecutionActivity({
            tenantId: input.tenantId,
            workItemId: "",
            agentExecutionId: activeAgentExecutionId,
            reason: "Recurring topology discovery refresh workflow cancelled",
          })
        })
      }
      return {
        tenantId: input.tenantId,
        connectorBindingId: input.connectorBindingId,
        completedIterations: iteration,
        lastAssertionsIngested,
        stoppedReason: "CANCELLED",
      }
    }
    throw err
  }
}

export const onCallAckSignal = defineSignal<[OnCallAckSignalPayload]>(SIGNAL_ONCALL_ACK)

/**
 * Durable Multi-Step On-Call Escalation Workflow (`v1.0.1` GA Hardened — `K25–K28`):
 *   - `step[i].delaySeconds` strictly means the wait BEFORE dispatching `step[i]`
 *     (step 1 of cycle 0 is already paged synchronously by `TriggerIncidentPage` at `t = 0s`).
 *   - `finalStepTimeoutSeconds` (default `300s`) governs the wait after the final step of each
 *     cycle before repeating the next cycle or marking `EXHAUSTED`.
 *   - Sends deterministic `operationId` (`${pageId}:c${cycleIndex}:s${stepNumber}` / `:exhausted`)
 *     and `pinnedTarget` + `pinnedPolicyVersion` on every step callback.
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
      ? [...input.steps].sort((a, b) => a.stepNumber - b.stepNumber)
      : [
          {
            stepNumber: 1,
            delaySeconds: 0,
            targetKind: "team_lead",
            targetId: input.teamId,
          },
        ]
  const totalCycles = Math.max(0, Math.min(5, input.repeatCycles)) + 1
  const finalStepTimeoutSeconds =
    input.finalStepTimeoutSeconds !== undefined &&
    Number.isFinite(input.finalStepTimeoutSeconds) &&
    input.finalStepTimeoutSeconds > 0
      ? Math.trunc(input.finalStepTimeoutSeconds)
      : DEFAULT_ONCALL_FINAL_STEP_TIMEOUT_SECONDS

  let lastStep = effectiveSteps[0]!
  let lastStepNumber = lastStep.stepNumber > 0 ? lastStep.stepNumber : 1

  const waitForAckOrDelay = async (
    delaySecs: number,
  ): Promise<OnCallAckSignalPayload | undefined> => {
    if (ackPayload !== undefined) {
      return ackPayload
    }
    if (delaySecs <= 0) {
      return undefined
    }
    const acked = await condition(() => ackPayload !== undefined, delaySecs * 1000)
    if (acked && ackPayload !== undefined) {
      return ackPayload
    }
    return undefined
  }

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

      // Step 1 of cycle 0 was already paged synchronously by TriggerIncidentPage at t = 0s
      if (cycle === 0 && idx === 0) {
        lastStep = step
        lastStepNumber = stepNum
        continue
      }

      // K28: `step[i].delaySeconds` strictly means wait BEFORE dispatching step `i`!
      const preDispatchDelaySecs = Math.max(0, Math.trunc(step.delaySeconds))
      const ackDuringWait = await waitForAckOrDelay(preDispatchDelaySecs)
      if (ackDuringWait !== undefined) {
        return {
          tenantId: input.tenantId,
          pageId: input.pageId,
          finalStatus: ackDuringWait.resolved ? "RESOLVED" : "ACKNOWLEDGED",
          finalStep: lastStepNumber,
        }
      }

      lastStep = step
      lastStepNumber = stepNum
      const operationId = `${input.pageId}:c${cycle}:s${stepNum}`
      const adv = await activities.advanceOnCallEscalationStepActivity({
        tenantId: input.tenantId,
        pageId: input.pageId,
        stepNumber: stepNum,
        cycleIndex: cycle,
        operationId,
        exhausted: false,
        ...(input.pinnedPolicyVersion !== undefined
          ? { pinnedPolicyVersion: input.pinnedPolicyVersion }
          : {}),
        pinnedTarget: {
          targetKind: step.targetKind,
          targetId: step.targetId,
        },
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

    // K28: After the final step of a cycle, wait `finalStepTimeoutSeconds` before either
    // starting the next repeat cycle or marking the page EXHAUSTED!
    const ackDuringFinalWait = await waitForAckOrDelay(finalStepTimeoutSeconds)
    if (ackDuringFinalWait !== undefined) {
      return {
        tenantId: input.tenantId,
        pageId: input.pageId,
        finalStatus: ackDuringFinalWait.resolved ? "RESOLVED" : "ACKNOWLEDGED",
        finalStep: lastStepNumber,
      }
    }
  }

  const finalCycle = totalCycles - 1
  const exhaustedRes = await activities.advanceOnCallEscalationStepActivity({
    tenantId: input.tenantId,
    pageId: input.pageId,
    stepNumber: lastStepNumber,
    cycleIndex: finalCycle,
    operationId: `${input.pageId}:c${finalCycle}:s${lastStepNumber}:exhausted`,
    exhausted: true,
    ...(input.pinnedPolicyVersion !== undefined
      ? { pinnedPolicyVersion: input.pinnedPolicyVersion }
      : {}),
    pinnedTarget: {
      targetKind: lastStep.targetKind,
      targetId: lastStep.targetId,
    },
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
