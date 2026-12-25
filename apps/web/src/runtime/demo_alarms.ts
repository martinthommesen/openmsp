import { create } from "@bufbuild/protobuf"
import { timestampFromMs, timestampNow } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import {
  AlarmAckState,
  AlarmLifecycleState,
  AlarmSchema,
  newUuidV7,
  SeverityLevel,
  type AcknowledgeAlarmRequest,
  type ClearAlarmRequest,
  type OperationsService,
} from "@openmsp/rpc-contracts"
import type { DemoCommand } from "./demo_commands"
import type { AlarmRow } from "./openmsp_data"
import { isWorkspaceEligibleRole, type OidcPersonaRole } from "./persona"

export function demoAlarms(
  seeds: readonly AlarmRow[],
  roleFor: (tenant: string) => OidcPersonaRole | undefined,
  actorId: () => string,
  command: DemoCommand,
  resolve: (target: { tenantId: string; alarmId: string }) => void,
) {
  const rows = new Map(
    seeds.map((row) => [
      row.id,
      create(AlarmSchema, {
        id: row.id,
        tenantId: row.tenantId,
        version: row.version,
        alarmType: row.alarmType,
        perceivedSeverity: row.severity,
        alarmState: row.state,
        ackState: row.ackState,
        probableCause: row.probableCause,
        specificProblem: row.specificProblem,
        affectedResourceUri: row.affectedResourceUri,
        workItemId: row.workItemId,
        sourceConnectorBindingId: row.sourceConnectorBindingId ?? "",
        ackActorPseudonymId: row.ackActorPseudonymId ?? "",
        ...(row.ackAtMs != null && { ackAt: timestampFromMs(row.ackAtMs) }),
        ...(row.clearedAtMs != null && {
          clearedAt: timestampFromMs(row.clearedAtMs),
        }),
      }),
    ]),
  )
  function read(req: { alarmId: string; tenantId: string }, write = false) {
    const role = roleFor(req.tenantId)
    if (
      !role ||
      !(isWorkspaceEligibleRole(role) || (!write && role === "client_approver"))
    )
      throw new ConnectError(
        "Operational access required",
        Code.PermissionDenied,
      )
    const alarm = rows.get(req.alarmId.trim().toLowerCase())
    if (!alarm || alarm.tenantId !== req.tenantId)
      throw new ConnectError("Alarm not found", Code.NotFound)
    return alarm
  }
  function update(req: AcknowledgeAlarmRequest | ClearAlarmRequest) {
    const current = read(req, true)
    return command(req, () => {
      if (req.expectedVersion <= 0n)
        throw new ConnectError("Review the alarm version", Code.InvalidArgument)
      if (req.expectedVersion !== current.version)
        throw new ConnectError("The alarm changed", Code.Aborted)
      if (current.alarmState === AlarmLifecycleState.CLEARED)
        throw new ConnectError("Alarm already cleared", Code.FailedPrecondition)
      const now = timestampNow()
      const alarm = {
        ...current,
        version: current.version + 1n,
        updatedAt: now,
      }
      if ("clearReason" in req) {
        if (!req.clearReason.trim())
          throw new ConnectError("Provide a reason", Code.InvalidArgument)
        alarm.perceivedSeverity = SeverityLevel.CLEARED
        alarm.alarmState = AlarmLifecycleState.CLEARED
        alarm.clearedAt = now
        resolve({ tenantId: alarm.tenantId, alarmId: alarm.id })
      } else {
        if (req.acknowledged === undefined)
          throw new ConnectError(
            "Specify the new acknowledgement state",
            Code.InvalidArgument,
          )
        if (
          req.acknowledged ===
          (current.ackState === AlarmAckState.ACKNOWLEDGED)
        )
          throw new ConnectError(
            "Acknowledgement unchanged",
            Code.FailedPrecondition,
          )
        alarm.ackState = req.acknowledged
          ? AlarmAckState.ACKNOWLEDGED
          : AlarmAckState.UNACKNOWLEDGED
        alarm.ackActorPseudonymId = req.acknowledged ? actorId() : ""
        if (req.acknowledged) alarm.ackAt = now
        else delete alarm.ackAt
      }
      rows.set(alarm.id, alarm)
      return { alarm, auditSeal: { entryHash: newUuidV7() } }
    })
  }
  return {
    rows,
    operations: {
      getAlarm: (req) => ({ alarm: read(req) }),
      acknowledgeAlarm: update,
      clearAlarm: update,
    } satisfies Partial<ServiceImpl<typeof OperationsService>>,
  }
}
