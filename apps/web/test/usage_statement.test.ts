import { create } from "@bufbuild/protobuf"
import { timestampFromDate } from "@bufbuild/protobuf/wkt"
import {
  TenantUsageStatementSchema,
  VerifyUsageStatementSignatureResponseSchema,
} from "@openmsp/rpc-contracts"
import { describe, expect, it } from "vitest"

import {
  formatCompliance,
  formatSignedStatementCsv,
  requireSignedStatement,
  usageStatementSchema,
  validBillingPeriod,
  verificationMatches,
} from "../src/runtime/usage_statement"

const start = timestampFromDate(new Date("2024-02-01T00:00:00Z"))
const end = timestampFromDate(new Date("2024-03-01T00:00:00Z"))
const row = create(TenantUsageStatementSchema, {
  statementSchema: usageStatementSchema,
  id: "stmt",
  tenantId: "t",
  providerId: "p",
  statementRevision: 2n,
  billingPeriod: "2024-02",
  periodStart: start,
  periodEnd: end,
  generatedAt: end,
  llmPromptTokensTotal: 9007199254740993n,
  slaComplianceBasisPoints: 10000,
  jcsStatementSha256: "a".repeat(64),
  openbaoTransitHmac: "vault:v1:sample",
})

describe("billing statements", () => {
  it("exports the complete signed document without rounding or changing units", () => {
    const [header, line, rest] = formatSignedStatementCsv(row).split("\r\n")
    const columns = header!.split(",")
    expect(columns).toHaveLength(29)
    expect(new Set(columns).size).toBe(columns.length)
    const cells = line!.split(",")
    expect(cells).toHaveLength(columns.length)
    expect(rest).toBe("")
    expect(
      Object.fromEntries(
        columns.map((column, index) => [column, cells[index]]),
      ),
    ).toMatchObject({
      statement_id: "stmt",
      statement_revision: "2",
      statement_schema: usageStatementSchema,
      llm_prompt_tokens_total: "9007199254740993",
      period_start: "2024-02-01T00:00:00Z",
      period_end: "2024-03-01T00:00:00Z",
      generated_at: "2024-03-01T00:00:00Z",
      sla_evaluated_count: "0",
      sla_met_count: "0",
      sla_breached_count: "0",
      sla_compliance_basis_points: "10000",
      agent_tier0_tier1_count: "0",
      openbao_transit_hmac: row.openbaoTransitHmac,
      jcs_statement_sha256: row.jcsStatementSha256,
    })
    expect(formatCompliance(row)).toBe("No completed SLA timers")
    expect(
      formatCompliance({
        ...row,
        slaEvaluatedCount: 3n,
        slaComplianceBasisPoints: 6666,
      }),
    ).toBe("66.66%")
  })
  it("quotes commas, newlines and formula cells", () => {
    const exported = formatSignedStatementCsv({
      ...row,
      id: '  =IF(1,2,"3")',
      providerId: "\n+1",
    })
    expect(exported).toContain('"\'  =IF(1,2,""3"")",t,"\'\n+1"')
  })
  it("accepts verification only for the returned document, proof and counts", () => {
    const result = create(VerifyUsageStatementSignatureResponseSchema, {
      statement: row,
      signatureValid: true,
      jcsDigestValid: true,
      computedJcsSha256: row.jcsStatementSha256,
    })
    expect(verificationMatches(row, result)).toBe(true)
    expect(
      verificationMatches(
        row,
        create(VerifyUsageStatementSignatureResponseSchema, {
          signatureValid: true,
          jcsDigestValid: true,
          computedJcsSha256: row.jcsStatementSha256,
        }),
      ),
    ).toBe(false)
    expect(
      verificationMatches(row, { ...result, computedJcsSha256: "different" }),
    ).toBe(false)
    for (const change of [
      { id: "else" },
      { tenantId: "other" },
      { openbaoTransitHmac: "changed" },
      { workItemsTotal: 1n },
      { statementRevision: 1n },
      { statementSchema: "other" },
    ]) {
      expect(
        verificationMatches(row, {
          ...result,
          statement: { ...row, ...change },
        }),
      ).toBe(false)
    }
  })
  it("rejects malformed months, cross-tenant responses and statements without a revision", () => {
    for (const period of ["0000-01", "9999-12", "2026-13", "2026-2"])
      expect(validBillingPeriod(period)).toBe(false)
    expect(requireSignedStatement(row, "t")).toBe(row)
    expect(() => requireSignedStatement(row, "other")).toThrow()
    expect(() => requireSignedStatement(row, "t", "2024-03")).toThrow()
    expect(() =>
      requireSignedStatement({ ...row, statementRevision: 0n }, "t"),
    ).toThrow()
    expect(() =>
      requireSignedStatement({ ...row, statementSchema: "" }, "t"),
    ).toThrow()
  })
})
