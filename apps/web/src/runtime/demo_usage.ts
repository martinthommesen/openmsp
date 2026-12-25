import { timestampDate, timestampFromDate } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import {
  DEMO_IDS,
  isUuid,
  newUuidV7,
  type CatalogService,
  type TenantUsageStatement,
} from "@openmsp/rpc-contracts"
import type { DemoCommand } from "./demo_commands"
import { decodeCursor, demoCursorPage } from "./demo_pages"
import { isMspRole, type OidcPersonaRole } from "./persona"
import { usageStatementSchema, validBillingPeriod } from "./usage_statement"

const statementDates = (period: string, generatedAt: Date) => {
  const start = new Date(period + "-01T00:00:00Z")
  const end = new Date(start)
  end.setUTCMonth(end.getUTCMonth() + 1)
  return {
    statementSchema: usageStatementSchema,
    periodStart: timestampFromDate(start),
    periodEnd: timestampFromDate(end),
    generatedAt: timestampFromDate(generatedAt),
  }
}

export function demoUsage(
  resolve: (
    tenant: string,
  ) => { tenantId: string; role: OidcPersonaRole } | undefined,
  command: DemoCommand,
) {
  function authorize(tenant: string, write: boolean) {
    if (!tenant.trim())
      throw new ConnectError("A tenant is required", Code.InvalidArgument)
    const scope = resolve(tenant)
    if (
      !scope ||
      scope.role === "client_requester" ||
      (write && !isMspRole(scope.role))
    )
      throw new ConnectError(
        "No access to this tenant’s billing statements",
        Code.PermissionDenied,
      )
    return scope.tenantId
  }

  const localUsageStatements: Array<TenantUsageStatement> = [
    {
      $typeName: "openmsp.v1.TenantUsageStatement",
      id: "23a9df4b-1b4c-5f0d-8e1a-900000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      providerId: DEMO_IDS.providerNordicCloud,
      billingPeriod: "2026-12",
      ...statementDates("2026-12", new Date("2027-01-01T00:00:00Z")),
      activeSubjectSeats: 18n,
      workItemsTotal: 24n,
      troubleTicketsCount: 9n,
      serviceOrdersCount: 11n,
      changesCount: 3n,
      problemsCount: 1n,
      p1P2IncidentsCount: 2n,
      slaEvaluatedCount: 22n,
      slaMetCount: 22n,
      slaBreachedCount: 0n,
      slaComplianceBasisPoints: 10000,
      slaBreachedMinutesTotal: 0n,
      agentExecutionsTotal: 31n,
      agentTier0Tier1Count: 14n,
      agentTier2Tier3AutonomousCount: 17n,
      llmPromptTokensTotal: 184200n,
      llmCompletionTokensTotal: 42650n,
      discoveredSidResourcesCount: 64n,
      jcsStatementSha256:
        "6f2a9c08e1d47b35a90c1234567890abcdef1234567890abcdef1234567890ab",
      openbaoTransitHmac:
        "vault:v1:hmac-sha256-openmsp-tmf635-fjordbank-2026-12-verified",
      statementRevision: 1n,
    },
    {
      $typeName: "openmsp.v1.TenantUsageStatement",
      id: "23a9df4b-1b4c-5f0d-8e1a-900000000102",
      tenantId: DEMO_IDS.tenantOsloLogistics,
      providerId: DEMO_IDS.providerNordicCloud,
      billingPeriod: "2026-12",
      ...statementDates("2026-12", new Date("2027-01-01T00:00:00Z")),
      activeSubjectSeats: 11n,
      workItemsTotal: 15n,
      troubleTicketsCount: 4n,
      serviceOrdersCount: 9n,
      changesCount: 2n,
      problemsCount: 0n,
      p1P2IncidentsCount: 1n,
      slaEvaluatedCount: 14n,
      slaMetCount: 14n,
      slaBreachedCount: 0n,
      slaComplianceBasisPoints: 10000,
      slaBreachedMinutesTotal: 0n,
      agentExecutionsTotal: 19n,
      agentTier0Tier1Count: 5n,
      agentTier2Tier3AutonomousCount: 14n,
      llmPromptTokensTotal: 96400n,
      llmCompletionTokensTotal: 21800n,
      discoveredSidResourcesCount: 38n,
      jcsStatementSha256:
        "9c1b8e74a5d320f6b81e2345678901bcdefa2345678901bcdefa2345678901bc",
      openbaoTransitHmac:
        "vault:v1:hmac-sha256-openmsp-tmf635-oslologistics-2026-12-verified",
      statementRevision: 1n,
    },
  ]

  return {
    generateTenantUsageStatement: (req) => {
      const tenantId = authorize(req.tenantId, true)
      return command({ ...req, tenantId }, () => {
        const period =
          req.billingPeriod.trim() ||
          (req.periodStart ? timestampDate(req.periodStart) : new Date())
            .toISOString()
            .slice(0, 7)
        if (!validBillingPeriod(period))
          throw new ConnectError(
            "Enter a UTC month in YYYY-MM format",
            Code.InvalidArgument,
          )
        const dates = statementDates(period, new Date())
        if (
          (req.periodStart || req.periodEnd) &&
          (!req.periodStart ||
            !req.periodEnd ||
            req.periodStart.seconds !== dates.periodStart.seconds ||
            req.periodStart.nanos !== 0 ||
            req.periodEnd.seconds !== dates.periodEnd.seconds ||
            req.periodEnd.nanos !== 0)
        )
          throw new ConnectError(
            "Use both UTC calendar month boundaries",
            Code.InvalidArgument,
          )
        const existingForPeriod = localUsageStatements.filter(
          (s) => s.tenantId === tenantId && s.billingPeriod === period,
        )
        if (existingForPeriod.length > 0 && !req.allowNewRevision) {
          throw new ConnectError(
            `Statement for ${period} already exists; confirm allowNewRevision to append a new immutable revision`,
            Code.AlreadyExists,
          )
        }
        const nextRev =
          existingForPeriod.reduce(
            (max, s) => (s.statementRevision > max ? s.statementRevision : max),
            0n,
          ) + 1n
        const stmt: TenantUsageStatement = {
          $typeName: "openmsp.v1.TenantUsageStatement",
          id: newUuidV7(),
          tenantId,
          providerId: DEMO_IDS.providerNordicCloud,
          billingPeriod: period,
          ...dates,
          activeSubjectSeats: 18n,
          workItemsTotal: 25n,
          troubleTicketsCount: 10n,
          serviceOrdersCount: 11n,
          changesCount: 3n,
          problemsCount: 1n,
          p1P2IncidentsCount: 2n,
          slaEvaluatedCount: 23n,
          slaMetCount: 23n,
          slaBreachedCount: 0n,
          slaComplianceBasisPoints: 10000,
          slaBreachedMinutesTotal: 0n,
          agentExecutionsTotal: 32n,
          agentTier0Tier1Count: 14n,
          agentTier2Tier3AutonomousCount: 18n,
          llmPromptTokensTotal: 192400n,
          llmCompletionTokensTotal: 45120n,
          discoveredSidResourcesCount: 68n,
          jcsStatementSha256: (newUuidV7() + newUuidV7()).replaceAll("-", ""),
          openbaoTransitHmac: `vault:v1:hmac-sha256-openmsp-tmf635-${period}-rev${nextRev}-verified`,
          statementRevision: nextRev,
        }
        localUsageStatements.push(stmt)
        return {
          statement: stmt,
          auditSeal: { entryHash: stmt.jcsStatementSha256.slice(0, 32) },
        }
      })
    },
    listTenantUsageStatements: (req) => {
      const tenantId = authorize(req.tenantId, false)
      const all = localUsageStatements.filter((s) => s.tenantId === tenantId)
      let candidates = all
      if (req.page?.pageToken) {
        const [tid, month, rev, ...extra] = decodeCursor(req.page.pageToken)
        if (
          tid !== tenantId ||
          !month ||
          !validBillingPeriod(month) ||
          !rev ||
          !/^[1-9][0-9]{0,18}$/.test(rev) ||
          BigInt(rev) > 9223372036854775807n ||
          extra.length
        )
          throw new ConnectError(
            "Invalid statement page token for this tenant",
            Code.InvalidArgument,
          )
        const revision = BigInt(rev)
        candidates = all.filter(
          (s) =>
            s.billingPeriod < month ||
            (s.billingPeriod === month && s.statementRevision < revision),
        )
      }
      candidates.sort(
        (a, b) =>
          b.billingPeriod.localeCompare(a.billingPeriod) ||
          Number(b.statementRevision - a.statementRevision),
      )
      const { rows, page } = demoCursorPage(
        candidates,
        all.length,
        req.page,
        (s) => [tenantId, s.billingPeriod, s.statementRevision].join("|"),
      )
      return { statements: rows, page }
    },
    verifyUsageStatementSignature: (req) => {
      const tenantId = authorize(req.tenantId, false)
      const id = req.statementId.trim().toLowerCase()
      if (!isUuid(id))
        throw new ConnectError(
          "A statement ID is required",
          Code.InvalidArgument,
        )
      const stmt = localUsageStatements.find(
        (s) => s.id === id && s.tenantId === tenantId,
      )
      if (!stmt) {
        throw new ConnectError("Usage statement not found", Code.NotFound)
      }
      return {
        signatureValid: true,
        jcsDigestValid: true,
        computedJcsSha256: stmt.jcsStatementSha256,
        statement: stmt,
      }
    },
  } satisfies Partial<ServiceImpl<typeof CatalogService>>
}
