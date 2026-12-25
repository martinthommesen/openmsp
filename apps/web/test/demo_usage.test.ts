import { Code } from "@connectrpc/connect"
import { DEMO_IDS } from "@openmsp/rpc-contracts"
import { it, expect } from "vitest"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import { PERSONA_PRESETS } from "../src/runtime/openmsp_data"

const tenantId = DEMO_IDS.tenantOsloLogistics
const operator = PERSONA_PRESETS[0]!

it("continues through immutable usage history after issuance and binds receipts to the exact request", async () => {
  const { catalog } = createDemoFallbackClients({
    getCurrentPersona: () => operator,
  })
  const issue = { tenantId, billingPeriod: "2027-04", idempotencyKey: "first" }
  const first = await catalog.generateTenantUsageStatement(issue)
  expect(await catalog.generateTenantUsageStatement(issue)).toEqual(first)
  await expect(
    catalog.generateTenantUsageStatement({ ...issue, allowNewRevision: true }),
  ).rejects.toMatchObject({ code: Code.AlreadyExists })
  const next = await catalog.generateTenantUsageStatement({
    ...issue,
    idempotencyKey: "second",
    allowNewRevision: true,
  })
  const page = await catalog.listTenantUsageStatements({
    tenantId,
    page: { pageSize: 1, includeTotalCount: true },
  })
  expect(page.statements).toEqual([next.statement])
  expect(page.page?.totalCount).toBe(3n)
  const pageToken = page.page!.nextPageToken
  expect(atob(pageToken)).toBe(tenantId + "|2027-04|2")
  await catalog.generateTenantUsageStatement({
    ...issue,
    idempotencyKey: "third",
    allowNewRevision: true,
  })
  const older = await catalog.listTenantUsageStatements({
    tenantId,
    page: { pageToken },
  })
  expect(older.statements).toHaveLength(2)
  expect(older.statements[0]).toEqual(first.statement)
  expect(older.page?.totalCount).toBe(0n)
  expect(older.page?.nextPageToken).toBe("")
  for (const wrong of [
    { tenantId: DEMO_IDS.tenantFjordBank, page: { pageToken } },
    { tenantId, page: { pageToken, offset: 1 } },
    { tenantId, page: { pageToken: "invalid-token" } },
  ]) {
    await expect(
      catalog.listTenantUsageStatements(wrong),
    ).rejects.toMatchObject({ code: Code.InvalidArgument })
  }
})

it("checks tenant access on each usage read, issuance and verification", async () => {
  let persona = operator
  const { catalog } = createDemoFallbackClients({
    getCurrentPersona: () => persona,
  })
  const issue = { tenantId, idempotencyKey: "issue", billingPeriod: "2027-01" }
  const { statement } = await catalog.generateTenantUsageStatement(issue)
  const detail = { tenantId, statementId: statement!.id.toUpperCase() }
  await expect(catalog.listTenantUsageStatements({})).rejects.toMatchObject({
    code: Code.InvalidArgument,
  })
  await expect(
    catalog.generateTenantUsageStatement({
      ...issue,
      tenantId: DEMO_IDS.tenantNordicDefense,
    }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
  persona = {
    actorId: DEMO_IDS.actorAuditor,
    displayName: "Compliance auditor",
    role: "compliance_auditor",
  }
  expect(
    (await catalog.verifyUsageStatementSignature(detail)).statement,
  ).toEqual(statement)
  expect(
    (await catalog.listTenantUsageStatements({ tenantId })).statements,
  ).toHaveLength(2)
  await expect(
    catalog.generateTenantUsageStatement(issue),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
  persona = PERSONA_PRESETS.find((p) => p.role === "client_requester")!
  await expect(
    catalog.listTenantUsageStatements({ tenantId }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
  await expect(
    catalog.verifyUsageStatementSignature(detail),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
})
