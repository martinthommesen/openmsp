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
  impactedCfsUris: ["sid:cfs:print"],
}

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
    impactedCfsUri: "sid:cfs:print",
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
