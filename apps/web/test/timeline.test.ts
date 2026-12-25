import { create } from "@bufbuild/protobuf"
import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import { Code } from "@connectrpc/connect"
import {
  TimelineEntrySchema,
  VisibilityTier,
  WorkItemKind,
} from "@openmsp/rpc-contracts"
import { it, expect } from "vitest"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import { PERSONA_PRESETS } from "../src/runtime/openmsp_data"
import { timelineEvents } from "../src/runtime/timeline"

const publicNote = VisibilityTier.PUBLIC_REQUESTER
const internal = VisibilityTier.TENANT_INTERNAL

it("keeps same-millisecond updates in order and rejects entries for another ticket, tenant or audience", async () => {
  const scope = { tenantId: "a", workItemId: "t" }
  const instant = timestampFromMs(Date.UTC(2026, 3, 18, 10))
  const rows = [
    { id: "z", createdAt: { ...instant, nanos: 456 } },
    { id: "a", createdAt: { ...instant, nanos: 457 } },
    { id: "b", createdAt: { ...instant, nanos: 457 } },
    { id: "c", createdAt: instant, tenantId: "b" },
    { id: "d", createdAt: instant, workItemId: "u" },
    { id: "e", createdAt: instant, visibility: internal },
    { id: "f", createdAt: instant, visibility: VisibilityTier.MSP_INTERNAL },
    { id: "g", createdAt: instant, visibility: VisibilityTier.UNSPECIFIED },
  ].map((row) =>
    create(TimelineEntrySchema, { ...scope, visibility: publicNote, ...row }),
  )
  const visible = await timelineEvents(rows, scope, "client_requester")
  expect(visible.map((e) => e.entry.id)).toEqual(["b", "a", "z"])
  expect(visible[0]?.timestamp).toBe("2026-04-18T10:00:00.000000457Z")
  expect(visible[0]?.when).toBeTruthy()
  expect(
    (await timelineEvents(rows, scope, "client_approver")).map(
      (e) => e.entry.id,
    ),
  ).toEqual(["b", "a", "z", "e"])
})

it("retains demo comments and state changes across refresh and counts only visible entries", async () => {
  const customer = PERSONA_PRESETS.find((p) => p.role === "client_requester")!
  let current = customer
  const tenantId = customer.boundTenantId!
  const { operations } = createDemoFallbackClients({
    getCurrentPersona: () => current,
  })
  const { workItem } = await operations.createWorkItem({
    tenantId,
    kind: WorkItemKind.TROUBLE_TICKET,
    title: "Help",
    visibility: publicNote,
    idempotencyKey: "ticket",
  })
  const scope = { tenantId, workItemId: workItem!.id }
  const req = {
    ...scope,
    bodyMd: "  Help needed  ",
    visibility: publicNote,
    idempotencyKey: "customer-note",
  }
  await expect(
    operations.appendTimelineEntry({ ...req, visibility: internal }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
  const sent = await operations.appendTimelineEntry(req)
  expect(sent.entry?.createdAt).toBeDefined()
  expect(sent.entry?.entryType).toBe("COMMENT")
  expect(await operations.appendTimelineEntry(req)).toEqual(sent)
  await expect(
    operations.appendTimelineEntry({ ...req, bodyMd: "different" }),
  ).rejects.toMatchObject({ code: Code.AlreadyExists })
  await expect(
    operations.listTimelineEntries({ ...scope, tenantId: "other" }),
  ).rejects.toMatchObject({ code: Code.NotFound })
  current = PERSONA_PRESETS.find((p) => p.role === "msp_lead")!
  await operations.appendTimelineEntry({
    ...scope,
    visibility: internal,
    bodyMd: "Staff update",
    idempotencyKey: "diagnostic",
  })
  const change = {
    ...scope,
    targetLifecycleState: "IN_PROGRESS",
    statusChangeReason: "Investigation started",
    commentMd: "Working on it",
    commentVisibility: publicNote,
    idempotencyKey: "status",
    expectedVersion: workItem!.version,
  }
  await expect(
    operations.transitionWorkItem({
      ...change,
      commentVisibility: VisibilityTier.UNSPECIFIED,
    }),
  ).rejects.toMatchObject({ code: Code.InvalidArgument })
  const changed = await operations.transitionWorkItem(change)
  expect(await operations.transitionWorkItem(change)).toEqual(changed)
  expect((await operations.listTimelineEntries(scope)).entries).toHaveLength(3)
  current = customer
  const page = await operations.listTimelineEntries({
    ...scope,
    page: { pageSize: 1, includeTotalCount: true },
  })
  expect(page.page?.totalCount).toBe(2n)
  expect(page.entries).toHaveLength(1)
  await operations.appendTimelineEntry({
    ...req,
    bodyMd: "New reply",
    idempotencyKey: "later",
  })
  const second = await operations.listTimelineEntries({
    ...scope,
    page: { pageToken: page.page!.nextPageToken },
  })
  expect(second.entries).toHaveLength(1)
  expect(second.entries[0]?.bodyTokenizedMd).toBe("Help needed")
  expect(second.page?.nextPageToken).toBe("")
  expect(page.entries[0]).toMatchObject({
    entryType: "STATE_TRANSITION",
    fromLifecycleState: workItem!.lifecycleState,
    toLifecycleState: "IN_PROGRESS",
    statusChangeReason: "Investigation started",
    bodyTokenizedMd: "Working on it",
  })
})
