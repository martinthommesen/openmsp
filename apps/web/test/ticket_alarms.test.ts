import { Code } from "@connectrpc/connect"
import {
  AlarmAckState,
  AlarmLifecycleState,
  DEMO_IDS,
  SyncCollection,
  SeverityLevel,
  WorkItemKind,
  VisibilityTier,
} from "@openmsp/rpc-contracts"
import { expect, it } from "vitest"
import { pageReceipt } from "../src/runtime/incidentPages"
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

it("pages only a matching open target and replays the original receipt after recovery", async () => {
  const { operations, read } = setup()
  const alarm = await read()
  const page = (await operations.listIncidentPages({ tenantId })).pages.find(
    (p) => p.alarmId === alarm.id,
  )!
  const { workItem: other } = await operations.createWorkItem({
    tenantId,
    title: "Other payment issue",
    kind: WorkItemKind.TROUBLE_TICKET,
    priority: 2,
    visibility: VisibilityTier.TENANT_INTERNAL,
  })
  const req = {
    ...target,
    workItemId: alarm.workItemId.toUpperCase(),
    escalationPolicyId: page.escalationPolicyId,
    summary: "Check the payment queue",
    expectedPolicyVersion: 1n,
    expectedTeamVersion: 1n,
    idempotencyKey: "same-page",
  }
  for (const workItemId of [other!.id, ""]) {
    await expect(
      operations.triggerIncidentPage({ ...req, workItemId }),
    ).rejects.toMatchObject({ code: Code.NotFound })
  }
  const result = await operations.triggerIncidentPage(req)
  expect(result.page?.id).toBe(page.id)
  expect(result.reusedActivePage).toBe(true)
  const submitted = {
    ...req,
    workItemId: alarm.workItemId,
    expectedPolicyVersion: 3n,
  }
  expect(pageReceipt(submitted, page.teamId, result)?.reusedActivePage).toBe(
    true,
  )
  expect(
    pageReceipt(submitted, page.teamId, { ...result, reusedActivePage: false }),
  ).toBeUndefined()
  for (const mismatch of [
    { teamId: "other" },
    { tenantId: "other" },
    { workItemId: other!.id, alarmId: "" },
  ]) {
    expect(
      pageReceipt(submitted, page.teamId, {
        ...result,
        page: { ...page, ...mismatch },
      }),
    ).toBeUndefined()
  }
  await operations.clearAlarm({
    ...target,
    expectedVersion: alarm.version,
    idempotencyKey: "recover",
    clearReason: "Healthy",
  })
  await expect(
    operations.triggerIncidentPage({ ...req, idempotencyKey: "after" }),
  ).rejects.toMatchObject({ code: Code.FailedPrecondition })
  expect(await operations.triggerIncidentPage(req)).toEqual(result)
  const pages = (await operations.listIncidentPages({ tenantId })).pages.filter(
    (p) => p.alarmId === alarm.id,
  )
  expect(pages).toHaveLength(1)
  expect(pages[0]).toMatchObject({
    status: "RESOLVED",
    acknowledgedByPseudonymId: lead.actorId,
  })
})

it("keeps the page and acknowledgement private if the actor moves to a client role", async () => {
  let persona = lead
  const { operations } = createDemoFallbackClients({
    getCurrentPersona: () => persona,
  })
  const { workItem } = await operations.createWorkItem({
    tenantId,
    idempotencyKey: "ticket",
    title: "Infrastructure",
    kind: WorkItemKind.TROUBLE_TICKET,
    priority: 2,
    visibility: VisibilityTier.MSP_INTERNAL,
  })
  const policy = (await operations.listEscalationPolicies({ tenantId }))
    .policies[0]!
  const trigger = {
    tenantId,
    idempotencyKey: "page",
    workItemId: workItem!.id,
    summary: "Provider only",
    escalationPolicyId: policy.id,
    expectedTeamVersion: 1n,
    expectedPolicyVersion: policy.version,
  }
  const { page } = await operations.triggerIncidentPage(trigger)
  const ack = { tenantId, idempotencyKey: "ack", pageId: page!.id }
  const { page: confirmed } = await operations.acknowledgeIncidentPage(ack)
  expect(confirmed?.status).toBe("ACKNOWLEDGED")
  persona = { ...lead, role: "client_it_staff", boundTenantId: tenantId }
  await expect(operations.triggerIncidentPage(trigger)).rejects.toMatchObject({
    code: Code.NotFound,
  })
  await expect(operations.acknowledgeIncidentPage(ack)).rejects.toMatchObject({
    code: Code.NotFound,
  })
  expect(
    (await operations.listIncidentPages({ tenantId })).pages.map((p) => p.id),
  ).not.toContain(page!.id)
})

it("keeps the open list cursor usable when its last entry has since resolved", async () => {
  const { operations } = setup()
  const seeded = (await operations.listIncidentPages({ tenantId })).pages[0]!
  const request = {
    tenantId,
    escalationPolicyId: seeded.escalationPolicyId,
    summary: "New report",
    expectedPolicyVersion: 1n,
    expectedTeamVersion: 1n,
    idempotencyKey: "first-event",
  }
  const receipt = await operations.triggerIncidentPage(request)
  expect(receipt.reusedActivePage).toBe(false)
  const statuses = ["TRIGGERED", "ACKNOWLEDGED"]
  const before = await operations.listIncidentPages({
    tenantId,
    statuses,
    page: { pageSize: 1, includeTotalCount: true },
  })
  expect(before.pages.map((p) => p.id)).toEqual([receipt.page!.id])
  expect(before.page?.totalCount).toBe(2n)
  await operations.acknowledgeIncidentPage({
    tenantId,
    pageId: receipt.page!.id,
    idempotencyKey: "finish",
    resolve: true,
  })
  await operations.triggerIncidentPage({
    ...request,
    idempotencyKey: "another-event",
  })
  const next = await operations.listIncidentPages({
    tenantId,
    statuses,
    page: { pageToken: before.page!.nextPageToken },
  })
  expect(next.pages.map((p) => p.id)).toEqual([seeded.id])
  expect(next.page?.nextPageToken).toBe("")
  await expect(
    operations.listIncidentPages({ tenantId, statuses: ["ANY"] }),
  ).rejects.toMatchObject({ code: Code.InvalidArgument })
})
