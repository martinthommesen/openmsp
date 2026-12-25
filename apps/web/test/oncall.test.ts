import { timestampFromMs, timestampMs } from "@bufbuild/protobuf/wkt"
import { Code } from "@connectrpc/connect"
import { DEMO_IDS } from "@openmsp/rpc-contracts"
import { it, expect } from "vitest"
import { shiftAt } from "../src/runtime/rotation"
import { loadZonedClock } from "../src/runtime/zoned_time"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import { PERSONA_PRESETS } from "../src/runtime/openmsp_data"

const tenantId = DEMO_IDS.tenantFjordBank
const teamId = DEMO_IDS.teamSrePayments
const participantPseudonymIds = [DEMO_IDS.actorAstrid, DEMO_IDS.actorErik]
const layer = {
  name: "Primary",
  handoffHourLocal: 9,
  rotationIntervalHours: 24,
  participantPseudonymIds,
}
const create = {
  tenantId,
  teamId,
  layers: [layer],
  name: "Weekdays",
  ianaTimezone: "Europe/Oslo",
  idempotencyKey: "start",
}

// Keep the unsaved browser preview in sync with internal/oncall/rotation_test.go.
it.each([
  [
    "UTC",
    4,
    9,
    "2026-11-01T19:30Z",
    "2026-11-01T21:00Z",
    1,
    "2026-11-02T01:00Z",
  ],
  [
    "Europe/Oslo",
    24,
    9,
    "2026-03-28T08:00Z",
    "2026-03-28T23:00Z",
    0,
    "2026-03-29T07:00Z",
  ],
  [
    "Europe/Oslo",
    24,
    9,
    "2026-10-24T07:00Z",
    "2026-10-25T07:30Z",
    0,
    "2026-10-25T08:00Z",
  ],
  [
    "Europe/Oslo",
    24,
    2,
    "2026-10-24T00:00Z",
    "2026-10-25T00:15Z",
    1,
    "2026-10-26T01:00Z",
  ],
  [
    "America/New_York",
    24,
    2,
    "2026-03-07T07:00Z",
    "2026-03-08T06:50Z",
    0,
    "2026-03-08T07:00Z",
  ],
  [
    "Australia/Lord_Howe",
    24,
    2,
    "2026-10-02T15:30Z",
    "2026-10-03T15:00Z",
    0,
    "2026-10-03T15:30Z",
  ],
  [
    "UTC",
    24,
    9,
    "2027-01-05T09:00Z",
    "2027-01-04T12:00Z",
    null,
    "2027-01-05T09:00Z",
  ],
] as const)(
  "previews %s every %i hours at %i from %s at %s",
  async (
    zone,
    rotationIntervalHours,
    handoffHourLocal,
    start,
    at,
    slot,
    end,
  ) => {
    const clock = await loadZonedClock()
    const result = shiftAt(
      clock,
      {
        rotationIntervalHours,
        handoffHourLocal,
        effectiveFrom: timestampFromMs(Date.parse(start)),
      },
      zone,
      Date.parse(at),
    )
    expect(result).toEqual({ slot, next: Date.parse(end) })
  },
)

it("keeps roster previews and demo overrides on a single versioned rotation", async () => {
  const { operations: op } = createDemoFallbackClients({
    getCurrentPersona: () => PERSONA_PRESETS[0]!,
  })
  const { schedule: sc } = await op.upsertOnCallSchedule(create)
  expect(sc?.version).toBe(1n)
  expect((await op.upsertOnCallSchedule(create)).schedule).toEqual(sc)
  await expect(
    op.upsertOnCallSchedule({ ...create, idempotencyKey: "copy" }),
  ).rejects.toMatchObject({ code: Code.AlreadyExists })
  const scope = { tenantId, scheduleId: sc!.id }
  const at = Date.now()
  const override = {
    ...scope,
    expectedScheduleVersion: 1n,
    responderPseudonymId: DEMO_IDS.actorErik,
    startsAt: timestampFromMs(at + 1000),
    endsAt: timestampFromMs(at + 3600000),
    idempotencyKey: "swap",
  }
  const response = await op.createOnCallOverride(override)
  expect(response.scheduleVersion).toBe(2n)
  expect((await op.createOnCallOverride(override)).override?.id).toBe(
    response.override?.id,
  )
  const roster = async (ms: number) => {
    const { responders } = await op.resolveCurrentOnCall({
      ...scope,
      atTime: timestampFromMs(ms),
    })
    expect(responders).toHaveLength(1)
    return responders[0]!
  }
  expect(timestampMs((await roster(at)).shiftEndsAt!)).toBe(at + 1000)
  expect(await roster(at + 1000)).toMatchObject({
    activeOverride: true,
    primaryResponderPseudonymId: DEMO_IDS.actorErik,
    secondaryResponderPseudonymId: DEMO_IDS.actorAstrid,
  })
  expect((await roster(at + 3600000)).activeOverride).toBe(false)
  const remove = {
    tenantId,
    overrideId: response.override!.id,
    expectedScheduleVersion: 1n,
    idempotencyKey: "remove",
  }
  await expect(op.deleteOnCallOverride(remove)).rejects.toMatchObject({
    code: Code.Aborted,
  })
  const { scheduleVersion } = await op.deleteOnCallOverride({
    ...remove,
    expectedScheduleVersion: 2n,
    idempotencyKey: "end",
  })
  expect(scheduleVersion).toBe(3n)
  await expect(
    op.upsertOnCallSchedule({
      ...create,
      ...scope,
      expectedVersion: 1n,
      idempotencyKey: "edit",
    }),
  ).rejects.toMatchObject({ code: Code.Aborted })
  await op.deleteOnCallSchedule({
    ...scope,
    expectedVersion: 3n,
    idempotencyKey: "delete",
  })
  expect((await op.resolveCurrentOnCall(scope)).responders).toEqual([])
})

it("keeps pinned targets until resolution and only replays to the same active demo persona", async () => {
  let persona = PERSONA_PRESETS[0]!
  const { operations: op } = createDemoFallbackClients({
    getCurrentPersona: () => persona,
  })
  const { schedule } = await op.upsertOnCallSchedule(create)
  const scheduleId = schedule!.id
  const remove = {
    tenantId,
    scheduleId,
    expectedVersion: 1n,
    idempotencyKey: "remove",
  }
  const steps = [
    { stepNumber: 1, targetKind: "schedule", targetId: scheduleId },
  ]
  const input = {
    tenantId,
    teamId,
    steps,
    name: "After hours",
    idempotencyKey: "policy",
  }
  const { policy } = await op.upsertEscalationPolicy(input)
  const policyId = policy!.id
  const request = {
    tenantId,
    escalationPolicyId: policyId,
    expectedTeamVersion: 1n,
    expectedPolicyVersion: 1n,
    summary: "Offline",
    idempotencyKey: "page",
  }
  const { page } = await op.triggerIncidentPage(request)
  expect(page?.pinnedPolicyVersion).toBe(1n)
  await op.upsertEscalationPolicy({
    ...input,
    policyId,
    expectedVersion: 1n,
    idempotencyKey: "revise",
    steps: [{ targetKind: "team_lead", targetId: teamId, stepNumber: 1 }],
  })
  await expect(
    op.triggerIncidentPage({ ...request, idempotencyKey: "stale" }),
  ).rejects.toMatchObject({ code: Code.Aborted })
  await expect(op.deleteOnCallSchedule(remove)).rejects.toMatchObject({
    code: Code.FailedPrecondition,
  })
  const retire = {
    tenantId,
    policyId,
    expectedVersion: 2n,
    idempotencyKey: "retire",
  }
  await expect(op.deleteEscalationPolicy(retire)).rejects.toMatchObject({
    code: Code.FailedPrecondition,
  })
  await op.acknowledgeIncidentPage({
    tenantId,
    pageId: page!.id,
    resolve: true,
    idempotencyKey: "resolved",
  })
  await op.deleteEscalationPolicy({ ...retire, idempotencyKey: "archive" })
  await op.deleteOnCallSchedule({ ...remove, idempotencyKey: "clean" })
  expect((await op.triggerIncidentPage(request)).page?.id).toBe(page!.id)
  expect(
    (await op.listIncidentPages({ tenantId })).pages.find(
      (p) => p.id === page!.id,
    )?.status,
  ).toBe("RESOLVED")
  persona = PERSONA_PRESETS.find((p) => p.role === "client_requester")!
  await expect(op.triggerIncidentPage(request)).rejects.toMatchObject({
    code: Code.PermissionDenied,
  })
})
