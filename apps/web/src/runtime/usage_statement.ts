import { equals, toJson, type JsonObject } from "@bufbuild/protobuf"
import {
  TenantUsageStatementSchema,
  type TenantUsageStatement,
  type VerifyUsageStatementSignatureResponse,
} from "@openmsp/rpc-contracts"

export const usageStatementSchema = "openmsp.tmf635.usage_statement.v2"
export const billingPeriodPattern = "[0-9]{4}-(0[1-9]|1[0-2])"

export function validBillingPeriod(period: string) {
  return (
    new RegExp("^" + billingPeriodPattern + "$").test(period) &&
    period >= "0001-01" &&
    period < "9999-12"
  )
}

export function requireSignedStatement(
  statement: TenantUsageStatement | undefined,
  tenantId: string,
  period = statement?.billingPeriod,
): TenantUsageStatement {
  if (
    !statement ||
    !statement.id ||
    !tenantId ||
    statement.tenantId !== tenantId ||
    !statement.providerId ||
    statement.billingPeriod !== period ||
    !validBillingPeriod(statement.billingPeriod) ||
    statement.statementSchema !== usageStatementSchema ||
    statement.statementRevision < 1n ||
    !statement.periodStart ||
    !statement.periodEnd ||
    !statement.generatedAt ||
    !statement.openbaoTransitHmac ||
    !statement.jcsStatementSha256
  ) {
    throw new Error(
      "The server returned an incomplete or unexpected billing statement. Refresh statements before continuing.",
    )
  }
  return statement
}

export function verificationMatches(
  row: TenantUsageStatement,
  response: VerifyUsageStatementSignatureResponse,
) {
  return (
    response.signatureValid &&
    response.jcsDigestValid &&
    response.computedJcsSha256 === row.jcsStatementSha256 &&
    !!response.statement &&
    equals(TenantUsageStatementSchema, row, response.statement)
  )
}

export const formatCompliance = (statement: TenantUsageStatement) =>
  statement.slaEvaluatedCount === 0n
    ? "No completed SLA timers"
    : (statement.slaComplianceBasisPoints / 100).toFixed(2) + "%"

function csvCell(value: string) {
  const cell = /^ *[=+\-@\t\r\n]/.test(value) ? "'" + value : value
  return /[",\r\n]/.test(cell) || /^\s/.test(cell)
    ? '"' + cell.replace(/"/g, '""') + '"'
    : cell
}

// Both the browser and TMF635 export follow protobuf declaration order.
// ProtoJSON preserves 64-bit counts as decimal strings.
export function formatSignedStatementCsv(statement: TenantUsageStatement) {
  const fields = TenantUsageStatementSchema.fields
  const json = toJson(TenantUsageStatementSchema, statement, {
    alwaysEmitImplicit: true,
    useProtoFieldName: true,
  }) as JsonObject
  const header = fields.map(({ name }) =>
    name === "id" ? "statement_id" : name,
  )
  const row = fields.map(({ name }) => csvCell(String(json[name] ?? "")))
  return header.join(",") + "\r\n" + row.join(",") + "\r\n"
}
