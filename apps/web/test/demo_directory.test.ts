import { Code } from "@connectrpc/connect"
import { DEMO_IDS } from "@openmsp/rpc-contracts"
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
