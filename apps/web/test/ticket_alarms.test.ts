import { Code } from "@connectrpc/connect"
import {
  AlarmAckState,
  AlarmLifecycleState,
  DEMO_IDS,
  SyncCollection,
  SeverityLevel,
} from "@openmsp/rpc-contracts"
import { expect, it } from "vitest"
import { alarmRequest, confirmedAlarm } from "../src/runtime/alarmActions"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import {
  PERSONA_PRESETS,
  projectAlarmFromProto,
} from "../src/runtime/openmsp_data"

const lead = PERSONA_PRESETS.find((p) => p.role === "msp_lead")!
const tenantId = DEMO_IDS.tenantFjordBank
const target = { tenantId, alarmId: DEMO_IDS.alarm9001 }

function setup() {
  let persona = lead
  const { operations, sync } = createDemoFallbackClients({
    getCurrentPersona: () => persona,
  })
  return {
    operations,
    read: async () =>
      projectAlarmFromProto((await operations.getAlarm(target)).alarm!),
    snapshot: () =>
      sync.bootstrapSyncSnapshot({
        tenantIds: [tenantId],
        subscribedCollections: [
          SyncCollection.ALARMS,
          SyncCollection.CFS_HEALTH,
          SyncCollection.WORK_ITEMS,
        ],
      }),
    requester: () => {
      persona = PERSONA_PRESETS.find((p) => p.role === "client_requester")!
    },
  }
}

it("replays a lost alarm acknowledgement without undoing recovery or resolving the ticket", async () => {
  const { operations, read, snapshot, requester } = setup()
  const page = async () =>
    (await operations.listIncidentPages({ tenantId })).pages.find(
      (p) => p.alarmId === target.alarmId,
    )
  const before = await read()
  const release = { alarm: before, action: "release" } as const
  const result = await operations.acknowledgeAlarm({
    ...alarmRequest(release, ""),
    idempotencyKey: "release",
  })
  expect(confirmedAlarm(release, result)).toMatchObject({
    ackState: AlarmAckState.UNACKNOWLEDGED,
    ackActorPseudonymId: "",
  })
  const review = { alarm: await read(), action: "acknowledge" } as const
  const request = { ...alarmRequest(review, ""), idempotencyKey: "ack" }
  const reply = await operations.acknowledgeAlarm(request)
  expect(confirmedAlarm(review, reply)?.ackActorPseudonymId).toBe(lead.actorId)
  expect((await page())?.status).toBe("TRIGGERED")
  await expect(
    operations.clearAlarm({
      ...target,
      expectedVersion: before.version,
      clearReason: "late",
      idempotencyKey: "late",
    }),
  ).rejects.toMatchObject({ code: Code.Aborted })
  const clear = { alarm: await read(), action: "clear" } as const
  const body = alarmRequest(clear, "  Failover verified  ")
  expect(body).toMatchObject({
    clearReason: "Failover verified",
    expectedVersion: 3n,
  })
  const receipt = await operations.clearAlarm({
    ...body,
    idempotencyKey: "clear",
  })
  expect(confirmedAlarm(clear, receipt)).toMatchObject({
    alarmState: AlarmLifecycleState.CLEARED,
    perceivedSeverity: SeverityLevel.CLEARED,
  })
  expect((await page())?.status).toBe("RESOLVED")
  expect(await operations.acknowledgeAlarm(request)).toEqual(reply)
  const after = await read()
  expect(after).toMatchObject({
    state: AlarmLifecycleState.CLEARED,
    version: 4n,
  })
  expect(after.clearedAtMs).toBeGreaterThan(0)
  const snap = await snapshot()
  expect(snap.alarms.find((a) => a.id === target.alarmId)).toEqual(
    receipt.alarm,
  )
  expect(snap.cfsHealth[0]?.activeAlarmCount).toBe(1)
  expect(
    snap.workItems.find((w) => w.id === before.workItemId)?.lifecycleState,
  ).not.toMatch(/RESOLVED|CLOSED/)
  requester()
  await expect(operations.acknowledgeAlarm(request)).rejects.toMatchObject({
    code: Code.PermissionDenied,
  })
  await expect(operations.getAlarm(target)).rejects.toMatchObject({
    code: Code.PermissionDenied,
  })
  expect((await snapshot()).alarms).toHaveLength(0)
})

it("requires an explicit action and a complete receipt matching the reviewed row", async () => {
  const { operations, read } = setup()
  const row = await read()
  const req = { ...target, expectedVersion: row.version, idempotencyKey: "one" }
  await expect(operations.acknowledgeAlarm(req)).rejects.toMatchObject({
    code: Code.InvalidArgument,
  })
  await expect(
    operations.clearAlarm({ ...req, clearReason: "  " }),
  ).rejects.toMatchObject({ code: Code.InvalidArgument })
  const release = { alarm: row, action: "release" } as const
  const result = await operations.acknowledgeAlarm({
    ...req,
    acknowledged: false,
  })
  expect(confirmedAlarm(release, { alarm: result.alarm! })).toBeUndefined()
  expect(
    confirmedAlarm({ ...release, action: "acknowledge" }, result),
  ).toBeUndefined()
  for (const mismatch of [
    { tenantId: "other" },
    { workItemId: "other" },
    { id: "other" },
    { version: row.version },
    { version: row.version + 2n },
    { ackActorPseudonymId: "operator" },
    { alarmState: AlarmLifecycleState.CLEARED },
  ]) {
    expect(
      confirmedAlarm(release, {
        ...result,
        alarm: { ...result.alarm!, ...mismatch },
      }),
    ).toBeUndefined()
  }
  await expect(
    operations.acknowledgeAlarm({ ...req, acknowledged: true }),
  ).rejects.toMatchObject({ code: Code.AlreadyExists })
  expect((await read()).version).toBe(row.version + 1n)
})
