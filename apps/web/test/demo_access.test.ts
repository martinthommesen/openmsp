import { timestampMs } from "@bufbuild/protobuf/wkt"
import { Code } from "@connectrpc/connect"
import { DEMO_IDS, JitGrantState } from "@openmsp/rpc-contracts"
import { expect, it, vi } from "vitest"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import {
  type ActivePersona,
  PERSONA_PRESETS,
} from "../src/runtime/openmsp_data"

const tenantId = DEMO_IDS.tenantNordicDefense
const operator = PERSONA_PRESETS.find((p) => p.role === "msp_operator")!
const request = {
  tenantId,
  verifiedWorkItemId: "ND-SEC-881",
  justification: "Diagnose the reported failure",
  idempotencyKey: "open",
}

function setup() {
  let actor: ActivePersona = operator
  const { party, operations } = createDemoFallbackClients({
    getCurrentPersona: () => actor,
  })
  const active = async () =>
    (await party.listAuthorizedTenants({})).tenants.some(
      (t) => t.id === tenantId,
    )
  return {
    party,
    operations,
    active,
    signIn: (current: ActivePersona) => {
      actor = current
    },
  }
}

it("replays a lost reply without activating an expired grant or revoking a newer one", async () => {
  vi.useFakeTimers({ toFake: ["Date"] })
  try {
    const { party, active } = setup()
    expect(await active()).toBe(false)
    const grant = await party.requestJitElevation(request)
    expect(grant.state).toBe(JitGrantState.ACTIVE)
    expect(timestampMs(grant.expiresAt!)).toBe(Date.now() + 1800_000)
    expect(await active()).toBe(true)
    vi.setSystemTime(timestampMs(grant.expiresAt!))
    expect(await party.requestJitElevation(request)).toEqual(grant)
    expect(await active()).toBe(false)
    const next = { ...request, idempotencyKey: "again", durationSeconds: 10800 }
    const longer = await party.requestJitElevation(next)
    expect(timestampMs(longer.expiresAt!)).toBe(Date.now() + 3600_000)
    const end = { tenantId, idempotencyKey: "end" }
    await party.revokeJitElevation(end)
    expect(await active()).toBe(false)
    await party.requestJitElevation({ ...request, idempotencyKey: "newer" })
    await party.revokeJitElevation(end)
    expect(await active()).toBe(true)
    await expect(
      party.requestJitElevation({ ...next, durationSeconds: 200 }),
    ).rejects.toMatchObject({ code: Code.AlreadyExists })
  } finally {
    vi.useRealTimers()
  }
})

it("rechecks the selected ticket for each new grant and rechecks the caller for every reply", async () => {
  const { party, operations, signIn, active } = setup()
  for (const patch of [
    { idempotencyKey: "" },
    { durationSeconds: -1 },
    { justification: "" },
    { verifiedWorkItemId: " " },
  ]) {
    await expect(
      party.requestJitElevation({ ...request, ...patch }),
    ).rejects.toMatchObject({ code: Code.InvalidArgument })
  }
  await expect(
    party.requestJitElevation({
      ...request,
      verifiedWorkItemId: "FB-INC-1042",
    }),
  ).rejects.toMatchObject({ code: Code.FailedPrecondition })
  const grant = await party.requestJitElevation(request)
  const id = DEMO_IDS.workItemNordicSec881
  await operations.transitionWorkItem({
    tenantId,
    workItemId: id,
    idempotencyKey: "resolve",
    expectedVersion: 1n,
    targetLifecycleState: "RESOLVED",
    statusChangeReason: "Restored service",
  })
  await party.revokeJitElevation({ tenantId, idempotencyKey: "end" })
  expect(await party.requestJitElevation(request)).toEqual(grant)
  expect(await active()).toBe(false)
  await expect(
    party.requestJitElevation({
      ...request,
      idempotencyKey: "new",
      verifiedWorkItemId: id,
    }),
  ).rejects.toMatchObject({ code: Code.FailedPrecondition })
  signIn({ ...operator, role: "client_requester", boundTenantId: tenantId })
  await expect(party.requestJitElevation(request)).rejects.toMatchObject({
    code: Code.PermissionDenied,
  })
  await expect(
    party.revokeJitElevation({ tenantId, idempotencyKey: "end" }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
})

it("counts a requestable tenant once across directory pages and scopes revocation to the caller", async () => {
  const { party, signIn, active } = setup()
  const second = { ...operator, actorId: "second-operator" }
  await party.requestJitElevation(request)
  signIn(second)
  expect(await active()).toBe(false)
  const directory = async () => {
    const pages = []
    let pageToken = ""
    do {
      const page = await party.listAuthorizedTenants({
        page: { pageSize: 1, pageToken },
      })
      expect(page.page?.totalCount).toBe(4n)
      const ids = new Set(
        [...page.tenants, ...page.jitTargets].map((t) => t.id),
      )
      expect(ids.size).toBe(1)
      pages.push(page)
      expect(pages.length).toBeLessThanOrEqual(4)
      pageToken = page.page!.nextPageToken
    } while (pageToken)
    expect(pages).toHaveLength(4)
    return pages.find((p) => p.jitTargets.length)!
  }
  const before = await directory()
  expect(before.tenants).toEqual([])
  expect(before.jitTargets[0]).toMatchObject({ id: tenantId, active: false })
  await party.requestJitElevation(request)
  const after = await directory()
  expect(after.tenants[0]?.id).toBe(tenantId)
  expect(after.jitTargets[0]?.active).toBe(true)
  await party.revokeJitElevation({ tenantId, idempotencyKey: "leave" })
  expect(await active()).toBe(false)
  signIn(operator)
  expect(await active()).toBe(true)
  signIn({ ...second, role: "client_admin", boundTenantId: tenantId })
  await party.revokeJitElevation({ tenantId, idempotencyKey: "close-all" })
  signIn(operator)
  expect(await active()).toBe(false)
})
