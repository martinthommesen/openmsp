import { Code } from "@connectrpc/connect"
import {
  AlarmAckState,
  AlarmLifecycleState,
  RpcCallError,
  SeverityLevel,
  type Alarm,
} from "@openmsp/rpc-contracts"
import {
  isStaleReview,
  projectAlarmMutationResponse,
  runWithResilientRpc,
  type AlarmRow,
} from "./openmsp_data"

export type AlarmAction = "acknowledge" | "release" | "clear"
export type AlarmReview = { alarm: AlarmRow; action: AlarmAction }

export const alarmId = (alarm: Pick<AlarmRow, "id">) =>
  `ALM-${alarm.id.slice(-6).toUpperCase()}`

export function activeAlarm(row: AlarmRow) {
  return (
    row.state === AlarmLifecycleState.RAISED ||
    row.state === AlarmLifecycleState.UPDATED
  )
}

export function alarmRequest({ alarm, action }: AlarmReview, reason: string) {
  const target = {
    tenantId: alarm.tenantId,
    alarmId: alarm.id,
    expectedVersion: alarm.version,
  }
  return action === "clear"
    ? { ...target, clearReason: reason.trim() }
    : { ...target, acknowledged: action === "acknowledge" }
}

function sameTarget(row: AlarmRow, alarm: Alarm | undefined): alarm is Alarm {
  return (
    !!alarm &&
    alarm.id === row.id &&
    alarm.tenantId === row.tenantId &&
    alarm.workItemId === row.workItemId
  )
}

// A committed reply can describe a revision older than the live collection.
// Validate what this action committed, then let the projection order updates.
export function confirmedAlarm(
  { alarm: row, action }: AlarmReview,
  result: { alarm?: Alarm; auditSeal?: { entryHash: string } },
) {
  const { alarm } = result
  if (
    !result.auditSeal?.entryHash ||
    !sameTarget(row, alarm) ||
    alarm.version !== row.version + 1n
  )
    return
  if (action === "clear")
    return alarm.alarmState === AlarmLifecycleState.CLEARED &&
      alarm.perceivedSeverity === SeverityLevel.CLEARED &&
      alarm.clearedAt
      ? alarm
      : undefined
  if (alarm.alarmState !== row.state) return
  if (action === "acknowledge")
    return alarm.ackState === AlarmAckState.ACKNOWLEDGED &&
      alarm.ackActorPseudonymId &&
      alarm.ackAt
      ? alarm
      : undefined
  return alarm.ackState === AlarmAckState.UNACKNOWLEDGED &&
    !alarm.ackActorPseudonymId &&
    !alarm.ackAt
    ? alarm
    : undefined
}

export async function submitAlarm(
  review: AlarmReview,
  request: ReturnType<typeof alarmRequest> & { idempotencyKey: string },
  signal: AbortSignal,
) {
  const row = review.alarm
  let result
  try {
    result =
      "clearReason" in request
        ? await runWithResilientRpc(
            "OperationsService.ClearAlarm",
            (c, s) => c.operations.clearAlarm(request, { signal: s }),
            signal,
          )
        : await runWithResilientRpc(
            "OperationsService.AcknowledgeAlarm",
            (c, s) => c.operations.acknowledgeAlarm(request, { signal: s }),
            signal,
          )
  } catch (error) {
    if (
      !isStaleReview(error) &&
      !(error instanceof RpcCallError && error.code === Code.FailedPrecondition)
    )
      throw error
    // Refresh under the command's original scope. Never apply a rejected
    // mutation to a newer version without another review.
    try {
      const fresh = await runWithResilientRpc(
        "OperationsService.GetAlarm",
        (c, s) =>
          c.operations.getAlarm(
            { tenantId: row.tenantId, alarmId: row.id },
            { signal: s },
          ),
        signal,
      )
      if (
        !signal.aborted &&
        sameTarget(row, fresh.alarm) &&
        fresh.alarm.version > row.version
      ) {
        await projectAlarmMutationResponse(fresh.alarm)
        return "changed" as const
      }
    } catch {
      // The command failed definitively. Reloading the state is a separate read.
    }
    return "unavailable" as const
  }
  const alarm = confirmedAlarm(review, result)
  if (!alarm) throw new Error("Alarm change could not be verified")
  if (!signal.aborted) await projectAlarmMutationResponse(alarm)
  return "saved" as const
}
