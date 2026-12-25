import { Code } from "@connectrpc/connect"
import { DEMO_IDS, TEMPORAL_WORKER_ID } from "@openmsp/rpc-contracts"
import { it, expect } from "vitest"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import { PERSONA_PRESETS } from "../src/runtime/openmsp_data"

it("scopes subject lookup, erasure and replay to the active tenant and reviewed profile", async () => {
  let persona = PERSONA_PRESETS[0]!
  const { party } = createDemoFallbackClients({
    getCurrentPersona: () => persona,
  })
  const tenantId = DEMO_IDS.tenantFjordBank
  const pid = DEMO_IDS.actorHenrik
  const lookup = { tenantId, lookupByEmail: " HENRIK.SOLBERG@FJORDBANK.NO " }
  expect((await party.batchResolveSubjects({ tenantId })).subjects).toEqual([])
  expect(
    (
      await party.batchResolveSubjects({
        ...lookup,
        tenantId: DEMO_IDS.tenantOsloLogistics,
      })
    ).subjects,
  ).toEqual([])
  expect(
    (
      await party.batchResolveSubjects({
        ...lookup,
        subjectPseudonymIds: [pid, pid],
      })
    ).subjects,
  ).toMatchObject([{ subjectPseudonymId: pid, profileVersion: 1n }])
  const request = {
    tenantId,
    subjectPseudonymId: pid,
    expectedProfileVersion: 1n,
    idempotencyKey: "privacy",
    gdprRequestReference: "CASE-42",
  }
  await expect(
    party.eraseSubjectPii({ ...request, expectedProfileVersion: 3n }),
  ).rejects.toMatchObject({ code: Code.Aborted })
  const erased = await party.eraseSubjectPii(request)
  expect(erased.dekShredded).toBe(true)
  const rows = (await party.listPartyRoles({ tenantId })).partyRoles
  expect(rows.find((row) => row.engagedSubjectId === pid)).toMatchObject({
    roleName: "",
    status: "revoked",
  })
  expect(
    rows.find((row) => row.engagedSubjectId === DEMO_IDS.actorAstrid),
  ).toMatchObject({ roleName: "Lead SRE", status: "approved" })
  expect(await party.eraseSubjectPii(request)).toEqual(erased)
  expect((await party.batchResolveSubjects(lookup)).subjects).toEqual([])
  expect(
    (await party.batchResolveSubjects({ tenantId, subjectPseudonymIds: [pid] }))
      .subjects,
  ).toMatchObject([{ isShredded: true, profileVersion: 2n, email: "" }])
  persona = PERSONA_PRESETS.find((p) => p.role === "client_requester")!
  await expect(party.eraseSubjectPii(request)).rejects.toMatchObject({
    code: Code.PermissionDenied,
  })
  await expect(party.batchResolveSubjects(lookup)).rejects.toMatchObject({
    code: Code.PermissionDenied,
  })
})

it("pages tenant grants and preserves a direct worker assignment until its own ID is withdrawn", async () => {
  const tenantId = DEMO_IDS.tenantFjordBank
  let persona = PERSONA_PRESETS[0]!
  const { party } = createDemoFallbackClients({
    getCurrentPersona: () => persona,
  })
  const req = {
    tenantId,
    engagedSubjectId: TEMPORAL_WORKER_ID.toUpperCase(),
    spicedbRelation: "active_agent",
    roleName: "Automation",
    createOnly: true,
    idempotencyKey: "worker",
  }
  const created = await party.upsertPartyRole(req)
  expect(created.partyRoleId).toBeTruthy()
  const saved = expect.objectContaining({
    id: created.partyRoleId,
    engagedSubjectId: TEMPORAL_WORKER_ID,
    status: "approved",
    roleName: "Automation",
  })
  expect(await party.upsertPartyRole(req)).toEqual(created)
  await expect(
    party.upsertPartyRole({
      ...req,
      idempotencyKey: "competing",
      roleName: "Replaced",
    }),
  ).rejects.toMatchObject({ code: Code.AlreadyExists })
  const first = await party.listPartyRoles({ tenantId, page: { pageSize: 1 } })
  expect(first.partyRoles).toHaveLength(1)
  expect(first.page?.nextPageToken).toBeTruthy()
  const rest = await party.listPartyRoles({
    tenantId,
    page: { pageToken: first.page!.nextPageToken },
  })
  expect(rest.partyRoles).toContainEqual(saved)
  expect(BigInt(rest.partyRoles.length + 1)).toBe(first.page?.totalCount)
  expect(
    (await party.listPartyRoles({ tenantId: DEMO_IDS.tenantOsloLogistics }))
      .partyRoles,
  ).not.toContainEqual(saved)
  const withdraw = {
    tenantId,
    partyRoleId: created.partyRoleId,
    idempotencyKey: "withdraw",
  }
  await party.revokePartyRole(withdraw)
  const next = await party.upsertPartyRole({
    ...req,
    idempotencyKey: "reassign",
  })
  expect(next.partyRoleId).not.toEqual(created.partyRoleId)
  await expect(
    party.revokePartyRole({ ...withdraw, idempotencyKey: "stale" }),
  ).rejects.toMatchObject({ code: Code.NotFound })
  persona = { ...persona, role: "client_admin", boundTenantId: tenantId }
  await expect(
    party.upsertPartyRole({
      ...req,
      idempotencyKey: "peer",
      spicedbRelation: "msp_jit_peer_approver",
    }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
  persona = { ...persona, role: "client_approver" }
  expect(
    (await party.listPartyRoles({ tenantId })).partyRoles.filter(
      (role) => role.status === "approved",
    ),
  ).toContainEqual(expect.objectContaining({ id: next.partyRoleId }))
  await expect(
    party.revokePartyRole({ ...withdraw, partyRoleId: next.partyRoleId }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
  for (const role of ["client_requester", "compliance_auditor"] as const) {
    persona = { ...persona, role }
    await expect(party.listPartyRoles({ tenantId })).rejects.toMatchObject({
      code: Code.PermissionDenied,
    })
  }
})
