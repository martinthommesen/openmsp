import { Code } from "@connectrpc/connect"
import { DEMO_IDS, VisibilityTier, WorkItemKind } from "@openmsp/rpc-contracts"
import { it, expect } from "vitest"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import {
  PERSONA_PRESETS,
  type ActivePersona,
} from "../src/runtime/openmsp_data"

const maja = PERSONA_PRESETS.find((p) => p.role === "client_requester")!
const tenantId = maja.boundTenantId!
const ticket = {
  tenantId,
  kind: WorkItemKind.TROUBLE_TICKET,
  title: "Printer 32%_queue",
  visibility: VisibilityTier.PUBLIC_REQUESTER,
  priority: 1,
  primaryResourceUri: "sid:resource:printer",
  impactedCfsUris: ["sid:cfs:oslologistics:fleet-routing"],
}

it("checks every selected service against the requester’s current subscriptions", async () => {
  const { topology, operations } = createDemoFallbackClients({
    getCurrentPersona: () => maja,
  })
  const { services } = await topology.listPortalServices({ tenantId })
  expect(services.map((s) => s.sidUri)).toEqual(ticket.impactedCfsUris)
  await expect(
    operations.createWorkItem({
      ...ticket,
      impactedCfsUris: [...ticket.impactedCfsUris, "sid:cfs:other"],
    }),
  ).rejects.toMatchObject({ code: Code.FailedPrecondition })
  expect((await operations.listWorkItems({})).items).toHaveLength(1)
})

it("filters the visible tickets before taking a stable page", async () => {
  const { operations } = createDemoFallbackClients({
    getCurrentPersona: () => maja,
  })
  const { workItem } = await operations.createWorkItem(ticket)
  expect(workItem?.requesterPseudonymId).toBe(maja.actorId)
  const first = await operations.listWorkItems({ page: { pageSize: 1 } })
  expect(first.items.map((row) => row.id)).toEqual([workItem!.id])
  expect(first.page?.totalCount).toBe(2n)
  expect(first.page?.nextPageToken).toBeTruthy()
  const last = await operations.listWorkItems({
    page: { pageSize: 1, pageToken: first.page!.nextPageToken },
  })
  expect(last.items.map((row) => row.id)).toEqual([
    DEMO_IDS.workItemOsloOrder2018,
  ])
  expect(last.page?.nextPageToken).toBe("")
  const matches = await operations.listWorkItems({
    tenantIds: [tenantId],
    kinds: [ticket.kind, WorkItemKind.SERVICE_ORDER],
    lifecycleStates: [" open "],
    searchQuery: "%_",
    requesterPseudonymId: maja.actorId,
    impactedCfsUri: "sid:cfs:oslologistics:fleet-routing",
  })
  expect(matches.items.map((row) => row.id)).toEqual([workItem!.id])
  expect(matches.page?.totalCount).toBe(1n)
  expect(
    (await operations.listWorkItems({ searchQuery: "SID:resource:printer" }))
      .items,
  ).toHaveLength(1)
  expect(
    (await operations.listWorkItems({ onlySlaBreached: true })).items,
  ).toHaveLength(0)
  const beyond = await operations.listWorkItems({
    page: { offset: 22, pageSize: 1 },
  })
  expect(beyond.items).toHaveLength(0)
  expect(beyond.page?.totalCount).toBe(2n)
  await expect(
    operations.listWorkItems({ page: { pageToken: "invalid" } }),
  ).rejects.toMatchObject({ code: Code.InvalidArgument })
})

it("keeps a requester scoped to their own tickets through persona changes", async () => {
  let current: ActivePersona = maja
  const { operations } = createDemoFallbackClients({
    getCurrentPersona: () => current,
  })
  const opened = await operations.createWorkItem(ticket)
  current = { ...maja, actorId: DEMO_IDS.actorErik }
  expect(
    (await operations.listWorkItems({ tenantIds: [tenantId] })).items,
  ).toEqual([])
  await expect(
    operations.getWorkItem({ tenantId, idOrDisplayKey: opened.workItem!.id }),
  ).rejects.toMatchObject({ code: Code.NotFound })
  await expect(
    operations.createWorkItem({
      ...ticket,
      tenantId: DEMO_IDS.tenantFjordBank,
    }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
  const other = await operations.createWorkItem(ticket)
  expect(
    (await operations.listWorkItems({})).items.map((row) => row.id),
  ).toEqual([other.workItem!.id])
  current = maja
  expect((await operations.listWorkItems({})).items).toHaveLength(2)
})

it("replays the creation receipt without opening another ticket", async () => {
  const { operations } = createDemoFallbackClients({
    getCurrentPersona: () => maja,
  })
  const req = { tenantId, title: "No paper", idempotencyKey: "paper" }
  const saved = await operations.createWorkItem(req)
  expect(
    await operations.createWorkItem({
      ...req,
      kind: WorkItemKind.TROUBLE_TICKET,
    }),
  ).toEqual(saved)
  expect(saved.workItem).toMatchObject({
    kind: WorkItemKind.TROUBLE_TICKET,
    priority: 2,
    visibility: VisibilityTier.PUBLIC_REQUESTER,
    requesterPseudonymId: maja.actorId,
    version: 1n,
  })
  await expect(
    operations.createWorkItem({ ...req, title: "Jammed" }),
  ).rejects.toMatchObject({ code: Code.AlreadyExists })
  expect(
    (await operations.listWorkItems({ searchQuery: "paper" })).items.map(
      (w) => w.id,
    ),
  ).toEqual([saved.workItem!.id])
})

it("checks the current persona before returning a saved ticket", async () => {
  let current: ActivePersona = { ...maja, role: "msp_lead" }
  const { operations } = createDemoFallbackClients({
    getCurrentPersona: () => current,
  })
  const req = {
    ...ticket,
    requesterPseudonymId: DEMO_IDS.actorErik,
    idempotencyKey: "open-for-erik",
  }
  const created = await operations.createWorkItem(req)
  expect(created.workItem?.requesterPseudonymId).toBe(DEMO_IDS.actorErik)
  current = maja
  await expect(operations.createWorkItem(req)).rejects.toMatchObject({
    code: Code.NotFound,
  })
  for (const patch of [
    { kind: WorkItemKind.CHANGE },
    { kind: WorkItemKind.PROBLEM },
    { assignedTeamId: "ops" },
    { assigneePseudonymId: maja.actorId },
  ])
    await expect(
      operations.createWorkItem({ ...ticket, ...patch }),
    ).rejects.toMatchObject({ code: Code.PermissionDenied })
  current = { ...maja, role: "client_admin" }
  await expect(
    operations.createWorkItem({
      ...ticket,
      visibility: VisibilityTier.MSP_INTERNAL,
    }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
  for (const patch of [{ kind: 99 }, { priority: 6 }, { severity: 99 }])
    await expect(
      operations.createWorkItem({ ...ticket, ...patch }),
    ).rejects.toMatchObject({ code: Code.InvalidArgument })
})

it("only applies a reviewed, valid transition and pauses the targeted SLA", async () => {
  const lead = PERSONA_PRESETS.find((p) => p.role === "msp_lead")!
  const { operations } = createDemoFallbackClients({
    getCurrentPersona: () => lead,
  })
  const tenantId = DEMO_IDS.tenantFjordBank
  const { workItem } = await operations.createWorkItem({
    ...ticket,
    tenantId,
    idempotencyKey: "start",
  })
  const req = {
    tenantId,
    workItemId: workItem!.id,
    targetLifecycleState: "IN_PROGRESS",
    idempotencyKey: "move",
    expectedVersion: 1n,
  }
  for (const patch of [
    { expectedVersion: 0n },
    { expectedVersion: -1n },
    { targetLifecycleState: "ABORTED" },
    { targetLifecycleState: "" },
    { targetLifecycleState: "UNKNOWN" },
  ]) {
    await expect(
      operations.transitionWorkItem({ ...req, ...patch }),
    ).rejects.toMatchObject({ code: Code.InvalidArgument })
  }
  const moved = await operations.transitionWorkItem(req)
  expect(moved.workItem?.version).toBe(2n)
  const timer = (item: typeof moved.workItem, metric: string) =>
    item?.slaTimers.find((t) => t.metricKind === metric)
  expect(timer(moved.workItem, "first_response")?.completedAt).toBeDefined()
  expect(timer(moved.workItem, "resolution")?.clockRunning).toBe(true)
  await expect(
    operations.transitionWorkItem({ ...req, idempotencyKey: "stale" }),
  ).rejects.toMatchObject({ code: Code.Aborted })
  const status = (targetLifecycleState: string, expectedVersion: bigint) =>
    operations.transitionWorkItem({
      ...req,
      targetLifecycleState,
      expectedVersion,
      idempotencyKey: targetLifecycleState,
    })
  const vendor = await status("WAITING_VENDOR", 2n)
  expect(timer(vendor.workItem, "resolution")?.clockRunning).toBe(true)
  const sign = await status("AWAITING_CLIENT_SIGN_OFF", 3n)
  expect(timer(sign.workItem, "resolution")?.clockRunning).toBe(false)
  expect(timer(sign.workItem, "resolution")?.completedAt).toBeUndefined()
  const close = await status("RESOLVED", 4n)
  expect(timer(close.workItem, "resolution")?.completedAt).toBeDefined()
  expect(timer(close.workItem, "first_response")?.completedAt).toEqual(
    timer(moved.workItem, "first_response")?.completedAt,
  )
  expect(await operations.transitionWorkItem(req)).toEqual(moved)
  expect(
    (
      await operations.listTimelineEntries({
        tenantId,
        workItemId: workItem!.id,
      })
    ).entries,
  ).toHaveLength(4)
})

it("requires an organization for local keys and retains valid change attributes", async () => {
  const operator = PERSONA_PRESETS.find((p) => p.role === "msp_lead")!
  const { operations } = createDemoFallbackClients({
    getCurrentPersona: () => operator,
  })
  const change = {
    ...ticket,
    kind: WorkItemKind.CHANGE,
    changeType: " Normal ",
    riskLevel: "HIGH",
  }
  for (const invalid of [
    { ...ticket, riskLevel: "medium" },
    { ...change, riskLevel: "severe" },
    { ...change, changeType: "minor" },
  ])
    await expect(operations.createWorkItem(invalid)).rejects.toMatchObject({
      code: Code.InvalidArgument,
    })
  const { workItem } = await operations.createWorkItem(change)
  expect(workItem).toMatchObject({ riskLevel: "high", changeType: "normal" })
  const idOrDisplayKey = workItem!.displayKey
  await expect(
    operations.getWorkItem({ idOrDisplayKey }),
  ).rejects.toMatchObject({ code: Code.InvalidArgument })
  for (const request of [
    { tenantId, idOrDisplayKey },
    { idOrDisplayKey: workItem!.id },
  ])
    expect((await operations.getWorkItem(request)).workItem).toEqual(workItem)
})
