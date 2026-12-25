import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import { Code } from "@connectrpc/connect"
import { DEMO_IDS, OrderItemAction, WorkItemKind } from "@openmsp/rpc-contracts"
import { it, expect } from "vitest"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import { PERSONA_PRESETS } from "../src/runtime/openmsp_data"
import {
  draftWindow,
  readHolidays,
  readHours,
  writeHours,
  describeHours,
} from "../src/runtime/business_hours"
import {
  policyDates,
  readTargets,
  targetDraft,
  utcInput,
} from "../src/runtime/sla_targets"
import { tenantRows } from "../src/runtime/tenant_rows"

it("retains full days, cross-midnight shifts and valid leap days", async () => {
  const raw =
    '[{"days":[1,2,3,4,5],"start":"00:00","end":"24:00"},{"days":[7],"start":"23:20","end":"05:00"}]'
  const windows = readHours(raw)!
  expect(windows.map(describeHours)).toEqual([
    "Mon to Fri · All day",
    "Sun · 23:20 – 05:00 next day",
  ])
  expect(writeHours(windows.map((w, i) => draftWindow(i, w)))).toBe(raw)
  expect(readHours("[]")).toEqual([])
  expect(readHours(raw.replace("[7]", "[0]"))).toBeNull()
  expect(readHours(raw.replace("23:20", "24:00"))).toBeNull()
  expect(() => writeHours([{ ...draftWindow(0), days: [] }])).toThrow("weekday")
  await expect(readHolidays("2026-02-29")).rejects.toThrow("holiday")
  await expect(
    readHolidays("2028-02-29, 2027-01-01 2028-02-29"),
  ).resolves.toEqual(["2027-01-01", "2028-02-29"])
})

it("preserves microseconds, optional targets and arbitrary whole seconds on unrelated edits", () => {
  const original = {
    validFrom: {
      ...timestampFromMs(Date.UTC(2026, 1, 2, 9, 0)),
      nanos: 123456000,
    },
    validUntil: {
      ...timestampFromMs(Date.UTC(2027, 2, 1, 0, 13, 45)),
      nanos: 999999000,
    },
  }
  const from = utcInput(original.validFrom)
  const end = utcInput(original.validUntil)
  expect(from).toBe("2026-02-02T09:00")
  expect(end).toBe("2027-03-01T00:13:45")
  expect(policyDates(from, end, original)).toEqual(original)
  expect(policyDates(from, "", original).validUntil).toBeUndefined()
  expect(() => policyDates(end, from)).toThrow("after")
  const rule = {
    kind: WorkItemKind.CHANGE,
    priority: 2,
    responseTargetSecs: 0,
    resolutionTargetSecs: 63,
  }
  const draft = targetDraft(0, rule)
  expect(draft.scale).toBe(1)
  expect(targetDraft(1).scale).toBe(60)
  expect(readTargets([draft])).toEqual([rule])
  expect(() => readTargets([draft, { ...draft, key: 1 }])).toThrow("repeats")
  for (const resolution of ["", "0", "-1", "2147483648", "1.1"])
    expect(() => readTargets([{ ...draft, resolution }])).toThrow("target 1")
})

it("rejects changed or incomplete directories instead of presenting partial results", async () => {
  const a = { id: "one", tenantId: "t" }
  const b = { id: "two", tenantId: "other" }
  const fetch = async ({ pageToken }: { pageToken: string }) =>
    pageToken
      ? { rows: [b], page: { totalCount: 2n } }
      : { rows: [a], page: { totalCount: 2n, nextPageToken: "more" } }
  await expect(tenantRows("t", fetch)).resolves.toEqual([a])
  await expect(
    tenantRows("t", async ({ pageToken }) =>
      pageToken ? { rows: [a] } : fetch({ pageToken }),
    ),
  ).rejects.toThrow("changed")
  await expect(
    tenantRows("t", async () => ({ rows: [a], page: { totalCount: 2n } })),
  ).rejects.toThrow("changed")
  await expect(
    tenantRows("t", async ({ pageToken }) => ({
      rows: [pageToken ? b : a],
      page: { nextPageToken: "more" },
    })),
  ).rejects.toThrow("Repeated")
})

it("edits once, retains the winning version and enforces references in the demo", async () => {
  let current = PERSONA_PRESETS.find((p) => p.role === "msp_lead")!
  const { catalog, operations } = createDemoFallbackClients({
    getCurrentPersona: () => current,
  })
  const tenantId = DEMO_IDS.tenantOsloLogistics
  const hours = {
    tenantId,
    name: "Early",
    ianaTimezone: "UTC",
    idempotencyKey: "hours",
  }
  const { calendar } = await catalog.upsertBusinessCalendar(hours)
  expect(calendar?.version).toBe(1n)
  const calendarId = calendar!.id
  const edit = {
    ...hours,
    calendarId,
    name: "Weekday hours",
    expectedVersion: 1n,
    idempotencyKey: "edit",
  }
  const saved = await catalog.upsertBusinessCalendar(edit)
  expect(saved.calendar?.version).toBe(2n)
  expect(await catalog.upsertBusinessCalendar(edit)).toEqual(saved)
  await expect(
    catalog.upsertBusinessCalendar({ ...edit, idempotencyKey: "late" }),
  ).rejects.toMatchObject({ code: Code.Aborted })
  const { slaPolicy } = await catalog.upsertSlaPolicy({
    tenantId,
    calendarId,
    name: "Orders",
    idempotencyKey: "new",
    targetRules: [
      { priority: 1, resolutionTargetSecs: 120 },
      { kind: WorkItemKind.SERVICE_ORDER, responseTargetSecs: 69 },
    ],
  })
  const { workItem } = await operations.createWorkItem({
    tenantId,
    kind: WorkItemKind.SERVICE_ORDER,
    priority: 1,
    title: "Review",
    orderItems: [
      {
        itemCode: "account",
        orderAction: OrderItemAction.ADD,
        blueprintId: "account",
      },
    ],
  })
  expect(workItem?.slaPolicyId).toBe(slaPolicy?.id)
  expect(
    workItem?.slaTimers.map((t) => [t.metricKind, t.targetDurationSecs]),
  ).toEqual([["first_response", 69]])
  await expect(
    catalog.deleteBusinessCalendar({
      tenantId,
      calendarId,
      idempotencyKey: "delete",
      expectedVersion: 2n,
    }),
  ).rejects.toMatchObject({ code: Code.FailedPrecondition })
  await expect(
    catalog.deleteSlaPolicy({
      tenantId,
      slaPolicyId: slaPolicy!.id,
      idempotencyKey: "delete",
      expectedVersion: 1n,
    }),
  ).rejects.toMatchObject({ code: Code.FailedPrecondition })
  current = PERSONA_PRESETS.find((p) => p.role === "client_requester")!
  await expect(catalog.upsertBusinessCalendar(edit)).rejects.toMatchObject({
    code: Code.PermissionDenied,
  })
})
