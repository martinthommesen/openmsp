import {
  AlarmLifecycleState,
  OpenMspRpc,
  VisibilityTier,
  callRpc,
} from "@openmsp/rpc-contracts"
import { ApplicationFailure } from "@temporalio/common"
import { Effect } from "effect"

import type { FinalizeRemediationOutcomeInput } from "./contracts.js"

type Incident = Pick<FinalizeRemediationOutcomeInput, "tenantId" | "workItemId">

const activeStates = [AlarmLifecycleState.RAISED, AlarmLifecycleState.UPDATED]

// A failed page is an incomplete read. Returning an empty or partial result
// would allow the workflow to treat an unavailable control plane as healthy.
export function readActiveAlarms(
  rpc: OpenMspRpc["Type"],
  { tenantId, workItemId }: Incident,
) {
  return Effect.gen(function* () {
    if (!workItemId)
      return yield* Effect.fail(
        ApplicationFailure.nonRetryable(
          "Missing incident for remediation",
          "MissingIncident",
        ),
      )
    const ids = new Set<string>()
    const pages = new Set<string>()
    let pageToken = ""
    do {
      if (pages.has(pageToken))
        return yield* Effect.fail(new Error("Repeated alarm page token"))
      pages.add(pageToken)
      const result = yield* callRpc("OperationsService.ListAlarms", (signal) =>
        rpc.operations.listAlarms(
          {
            tenantIds: [tenantId],
            workItemId,
            states: activeStates,
            page: { pageSize: 200, pageToken },
          },
          { signal },
        ),
      )
      for (const alarm of result.alarms) {
        if (
          !alarm.id ||
          alarm.tenantId !== tenantId ||
          alarm.workItemId !== workItemId ||
          !activeStates.includes(alarm.alarmState)
        ) {
          return yield* Effect.fail(
            new Error("Invalid active alarm returned for incident"),
          )
        }
        ids.add(alarm.id)
      }
      pageToken = result.page?.nextPageToken ?? ""
    } while (pageToken)
    return ids
  })
}

// The server locks the incident and reads its membership again before committing
// ticket, alarms, execution and receipt. Keep the request stable across late signals.
export function commitIncident(
  rpc: OpenMspRpc["Type"],
  input: FinalizeRemediationOutcomeInput,
) {
  return Effect.gen(function* () {
    const {
      tenantId,
      workItemId,
      agentExecutionId,
      mcpToolName,
      verifiedRevision,
      pullRequestUrl,
      edgeZone,
    } = input
    const waiting = input.outcome === "WAITING_CHANGE"
    const target = waiting ? ("WAITING_CHANGE" as const) : ("RESOLVED" as const)
    const response = yield* callRpc(
      "OperationsService.TransitionWorkItem",
      (signal) =>
        rpc.operations.transitionWorkItem(
          {
            tenantId,
            workItemId,
            idempotencyKey: "remediation-" + agentExecutionId + "-" + target,
            targetLifecycleState: target,
            statusChangeReason: waiting
              ? "Change submitted via " +
                mcpToolName +
                ". Awaiting merge and deployment."
              : "Verified remediation via " +
                mcpToolName +
                " (" +
                verifiedRevision +
                ")",
            commentVisibility: VisibilityTier.TENANT_INTERNAL,
            commentMd: input.rootCauseMarkdown,
            remediation: {
              agentExecutionId,
              mcpToolName,
              verifiedRevision: verifiedRevision ?? "",
              pullRequestUrl: pullRequestUrl ?? "",
              edgeZone: edgeZone ?? "",
            },
          },
          { signal },
        ),
    )
    if (
      response.workItem?.id !== workItemId ||
      response.workItem.tenantId !== tenantId ||
      response.workItem.lifecycleState !== target
    ) {
      return yield* Effect.fail(
        new Error("Missing incident transition receipt"),
      )
    }
    const cleared = new Set(response.clearedAlarmIds)
    if (!waiting && input.correlatedAlarmIds.some((id) => !cleared.has(id))) {
      // A stale signal may describe an already cleared alarm. Check the
      // authoritative active set instead of clearing signal-supplied IDs.
      const remaining = yield* readActiveAlarms(rpc, input)
      if (remaining.size > 0)
        return yield* Effect.fail(new Error("Incident still has active alarms"))
    }
    return {
      tenantId,
      resolved: !waiting,
      outcome: target,
      clearedAlarmIds: response.clearedAlarmIds,
    }
  })
}
