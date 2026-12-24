import {
  ApplicationFailure,
  condition,
  isCancellation,
  proxyActivities,
} from "@temporalio/workflow"

import type {
  ApprovedAction,
  EdgeCompletionSignalPayload,
  FinalizeRemediationOutcomeInput,
  IncidentTriageWorkflowInput,
  IncidentTriageWorkflowOutput,
  OpenMspTemporalActivities,
  TriageEvaluationActivityResult,
  VerifyRemediationConvergenceResult,
  SubmitProviderRemediationResult,
} from "./contracts.js"
import { parsePropertiesRecord } from "./properties.js"

// The submission activity journals each provider write before returning.
const submitActivities = proxyActivities<
  Pick<
    OpenMspTemporalActivities,
    "submitProviderRemediationActivity" | "enqueueAutoEdgeRemediationActivity"
  >
>({
  startToCloseTimeout: "90 seconds",
  retry: {
    initialInterval: "2 seconds",
    backoffCoefficient: 2,
    maximumInterval: "15 seconds",
    maximumAttempts: 2,
  },
})

// Read-only checks can retry more often than provider submissions.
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

// Keep retrying a transient completion outage without submitting another change.
const finalizeActivities = proxyActivities<
  Pick<OpenMspTemporalActivities, "finalizeRemediationOutcomeActivity">
>({
  startToCloseTimeout: "2 minutes",
  retry: {
    initialInterval: "1 second",
    backoffCoefficient: 2,
    maximumInterval: "1 minute",
  },
  scheduleToCloseTimeout: "24 hours",
})

type Decision = Pick<
  FinalizeRemediationOutcomeInput,
  "outcome" | "summary" | "verifiedRevision" | "pullRequestUrl"
>

// Only explicit refusals establish that the provider rejected a submission.
// A lost response, unconfirmed receipt or exhausted read is inconclusive.
const refusals = new Set([
  "CapabilityRedeemDenied",
  "ConnectorUnconfigured",
  "ConnectorToolNonRetryable",
  "InvalidToolInputJson",
  "MissingCapabilityToken",
  "SecretResolutionFailed",
  "SsrfBlockedUrl",
  "EdgeEnqueueDenied",
])
const confirmedFailures = new Set([
  "ArgoConvergenceDegradedOrFailed",
  "KubernetesRolloutFailed",
  "KubernetesReplacementPodFailed",
  "RemediationSubmissionFailed",
])

function failedPhase(
  err: unknown,
  phase: "submission" | "verification",
): Decision {
  if (isCancellation(err)) throw err
  const cause = err instanceof Error && err.cause ? err.cause : err
  const type = cause instanceof ApplicationFailure ? (cause.type ?? "") : ""
  const definite = (phase === "submission" ? refusals : confirmedFailures).has(
    type,
  )
  return definite
    ? {
        outcome: "FAILED",
        summary:
          "Provider " + phase + " failed (" + type + "). Alarms remain open.",
      }
    : {
        outcome: "RECONCILIATION_REQUIRED",
        summary:
          "Provider " +
          phase +
          " could not be confirmed. Check provider state before retrying.",
      }
}

export async function remediateIncident(
  input: IncidentTriageWorkflowInput,
  evaluation: TriageEvaluationActivityResult,
  correlated: ReadonlySet<string>,
  edgeBuffer: ReadonlyArray<EdgeCompletionSignalPayload>,
  approval?: ApprovedAction,
): Promise<IncidentTriageWorkflowOutput> {
  const { tenantId, workItemId } = input
  const {
    agentExecutionId,
    connectorBindingId,
    secretRefUri,
    proposedMcpTool: mcpToolName,
    rootCauseMarkdown,
    expectedPreconditionRevision,
    edgeZone,
  } = evaluation
  const identity = { tenantId, workItemId, agentExecutionId }
  const tool = {
    ...identity,
    connectorBindingId,
    secretRefUri,
    mcpToolName,
    toolInputJson: approval
      ? approval.approvedPayloadJson
      : evaluation.proposedToolInputJson,
  }
  const authorization = {
    actionCapabilityToken: approval ? "" : evaluation.actionCapabilityToken,
    capabilityTokenJti: approval ? "" : evaluation.capabilityTokenJti,
  }
  const edge = evaluation.executionPlane === "EDGE_MTLS"

  async function finish(
    decision: Decision,
    recovered: ReadonlyArray<string> = [],
  ): Promise<IncidentTriageWorkflowOutput> {
    const ids = new Set([...correlated, ...recovered])
    // Signal handlers can run at every await. The workflow bounds the signal
    // set, while the transaction checks all active links without a size cap.
    for (;;) {
      const receipt =
        await finalizeActivities.finalizeRemediationOutcomeActivity({
          ...identity,
          mcpToolName,
          rootCauseMarkdown,
          ...decision,
          executionPlane: edge ? "EDGE_MTLS" : "CONTROL_PLANE",
          ...(edge ? { edgeZone } : {}),
          correlatedAlarmIds: Array.from(ids),
        })
      const success = decision.outcome === "CONVERGED"
      if (
        receipt.tenantId !== tenantId ||
        receipt.resolved !== success ||
        receipt.outcome !== (success ? "RESOLVED" : decision.outcome)
      ) {
        throw ApplicationFailure.nonRetryable(
          "Inconsistent incident completion receipt",
          "InvalidIncidentReceipt",
        )
      }
      if (success) {
        const prior = ids.size
        const cleared = new Set(receipt.clearedAlarmIds)
        for (const id of correlated) if (!cleared.has(id)) ids.add(id)
        if (ids.size !== prior) continue
      }
      return {
        ...identity,
        status:
          decision.outcome === "FAILED"
            ? edge
              ? "EDGE_FAILED"
              : "REMEDIATION_FAILED"
            : decision.outcome === "CONVERGED"
              ? edge
                ? "EDGE_REMEDIATED"
                : approval
                  ? "QUORUM_APPROVED_AND_REMEDIATED"
                  : "AUTO_REMEDIATED"
              : decision.outcome,
        detail:
          decision.pullRequestUrl ||
          decision.verifiedRevision ||
          decision.summary,
      }
    }
  }

  if (
    approval &&
    (!approval.approvedPayloadJson.trim() ||
      approval.approvalRequestId !== evaluation.approvalRequestId ||
      edge !== Boolean(approval.dispatchedEdgeTaskId))
  ) {
    return finish({
      outcome: "RECONCILIATION_REQUIRED",
      summary:
        "The recorded approval does not match the evaluated action. Check the request and dispatch before retrying.",
    })
  }
  if (edge) {
    let taskId = approval?.dispatchedEdgeTaskId
    if (!approval) {
      try {
        const result =
          await submitActivities.enqueueAutoEdgeRemediationActivity({
            ...tool,
            ...authorization,
            edgeZone,
            expectedPreconditionRevision,
          })
        taskId = result.edgeTaskId
      } catch (err) {
        return finish(failedPhase(err, "submission"))
      }
    }
    if (!taskId)
      return finish({
        outcome: "RECONCILIATION_REQUIRED",
        summary:
          "Missing edge dispatch receipt. Check the task before retrying.",
      })
    const find = () =>
      edgeBuffer.find(
        (msg) =>
          msg.agentExecutionId === agentExecutionId &&
          msg.rawTaskTokenId === taskId &&
          msg.mcpToolName === mcpToolName &&
          msg.edgeZone === edgeZone,
      )
    await condition(() => find() !== undefined, "10 minutes")
    const signal = find()
    if (
      !signal ||
      signal.status === "LEASE_EXPIRED_UNKNOWN_OUTCOME" ||
      signal.status === "RETRYABLE_ERROR"
    ) {
      return finish({
        outcome: "RECONCILIATION_REQUIRED",
        summary:
          "Edge task outcome is unknown. Inspect the provider before retrying.",
      })
    }
    if (!signal.succeeded)
      return finish({
        outcome: "FAILED",
        summary:
          "Edge remediation failed (" +
          signal.status +
          "). Alarms remain open.",
      })
    const meta = parsePropertiesRecord(signal.outputSummary)
    if (
      meta["awaitingExternalMerge"] === true ||
      meta["outcome"] === "CHANGE_SUBMITTED" ||
      mcpToolName === "catalog.createRollbackPullRequest" ||
      mcpToolName === "catalog.createRevertMergeRequest"
    ) {
      const url = meta["pullRequestUrl"] ?? meta["webUrl"]
      return finish({
        outcome: "WAITING_CHANGE",
        summary: "Awaiting merge and deployment.",
        verifiedRevision: taskId,
        ...(typeof url === "string" && url ? { pullRequestUrl: url } : {}),
      })
    }
    if (meta["outcome"] !== "CONVERGED" || meta["converged"] !== true) {
      return finish({
        outcome: "RECONCILIATION_REQUIRED",
        summary:
          "The edge report omitted convergence evidence. Check the provider.",
      })
    }
    const revision =
      meta["observedRevision"] ||
      meta["replacementPodName"] ||
      meta["resourceVersion"] ||
      meta["observedGeneration"]
    return finish({
      outcome: "CONVERGED",
      summary: "Verified edge remediation.",
      verifiedRevision:
        typeof revision === "string" || typeof revision === "number"
          ? String(revision)
          : taskId,
    })
  }

  let submission: SubmitProviderRemediationResult
  try {
    submission = await submitActivities.submitProviderRemediationActivity({
      ...tool,
      connectorBindingVersion: evaluation.connectorBindingVersion,
      ...authorization,
      ...(approval ? { approvalRequestId: approval.approvalRequestId } : {}),
      ...(expectedPreconditionRevision ? { expectedPreconditionRevision } : {}),
    })
  } catch (err) {
    return finish(failedPhase(err, "submission"))
  }
  if (
    submission.outcome === "CHANGE_SUBMITTED" ||
    submission.awaitingExternalMerge
  ) {
    return finish({
      outcome: "WAITING_CHANGE",
      summary: "Awaiting merge and deployment.",
      verifiedRevision: submission.operationId,
      ...(submission.pullRequestUrl
        ? { pullRequestUrl: submission.pullRequestUrl }
        : {}),
    })
  }
  if (submission.outcome === "FAILED")
    return finish({
      outcome: "FAILED",
      summary: submission.failureReason || "Provider submission failed.",
    })

  let verification: VerifyRemediationConvergenceResult
  try {
    verification =
      await convergenceActivities.verifyRemediationConvergenceActivity({
        ...tool,
        submission,
        correlatedAlarmIds: Array.from(correlated),
      })
  } catch (err) {
    return finish(failedPhase(err, "verification"))
  }

  // An exhausted completion write must never change the provider decision.
  const { outcome, verifiedRevision, summary, converged, recoverableAlarmIds } =
    verification
  if (outcome === "WAITING_CHANGE")
    return finish({ outcome, verifiedRevision, summary })
  if (!converged || outcome !== "CONVERGED")
    return finish({ outcome: "FAILED", summary })
  return finish({ outcome, verifiedRevision, summary }, recoverableAlarmIds)
}
