import {
  type GetMerkleProofResponse,
  JitGrantState,
  type TenantUsageStatement,
} from "@openmsp/rpc-contracts"
import {
  Button,
  InlineAlert,
  LiveStatusRegion,
  ResponsiveTableRegion,
  SortableTh,
  StatusBadge,
  TabBar,
  TabPanel,
  VisuallyHidden,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import React, { useEffect, useId, useState } from "react"

import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import {
  purgeTenantScopeFromClient,
  refreshCollectionsFromStream,
  runWithResilientRpc,
} from "../runtime/openmsp_data"

export type GovernanceTab = "audit" | "metering" | "scim" | "jit" | "gdpr"

const styles = stylex.create({
  page: {
    display: "flex",
    flexDirection: "column",
    minHeight: "100dvh",
  },
  main: {
    display: "flex",
    flexDirection: "column",
    gap: "0.875rem",
    padding: "0.875rem 1rem",
    flex: 1,
  },
  twoCol: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(22rem, 1fr))",
    gap: "0.875rem",
    alignItems: "start",
  },
  card: {
    display: "flex",
    flexDirection: "column",
    gap: "0.75rem",
    padding: "0.875rem",
    backgroundColor: tokens.bgSurface,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    borderRadius: tokens.radiusMd,
  },
  cardHeader: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    flexWrap: "wrap",
    paddingBottom: "0.5rem",
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  heading: {
    margin: 0,
    fontSize: "0.875rem",
    fontWeight: 650,
  },
  buttonRow: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  table: {
    width: "100%",
    borderCollapse: "collapse",
  },
  tr: {
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  td: {
    paddingBlock: "0.4375rem",
    paddingInline: "0.75rem",
    fontSize: "0.78125rem",
    fontVariantNumeric: "tabular-nums",
    verticalAlign: "middle",
  },
  mono: {
    fontFamily: tokens.fontMono,
    fontSize: "0.725rem",
    color: tokens.textSecondary,
    wordBreak: "break-all",
  },
  proofBox: {
    display: "flex",
    flexDirection: "column",
    gap: "0.5rem",
    padding: "0.75rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
  },
  fieldLabel: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
  },
  input: {
    boxSizing: "border-box",
    width: "100%",
    minHeight: "2.0625rem",
    paddingBlock: "0.3125rem",
    paddingInline: "0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
    color: tokens.textPrimary,
    fontFamily: tokens.fontSans,
    fontSize: "0.8125rem",
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  formStack: {
    display: "flex",
    flexDirection: "column",
    gap: "0.625rem",
  },
  itemRow: {
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
    padding: "0.625rem 0.75rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
  },
  rowBetween: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  metricGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(9rem, 1fr))",
    gap: "0.5rem",
  },
  metricCell: {
    display: "flex",
    flexDirection: "column",
    gap: "0.125rem",
    padding: "0.5rem 0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
    fontVariantNumeric: "tabular-nums",
  },
  metricLabel: {
    fontSize: "0.6875rem",
    color: tokens.textSecondary,
  },
  metricValue: {
    fontSize: "0.9375rem",
    fontWeight: 650,
    color: tokens.textPrimary,
  },
})

const formatBasisPointsPercent = (bps: number): string =>
  `${(bps / 100).toFixed(2)}%`

const escapeSafeCsvCell = (raw: string): string => {
  const trimmedLeading = raw.replace(/^[ ]+/, "")
  const needsFormulaGuard = /^[=+\-@\t\r]/.test(trimmedLeading)
  const neutralized = needsFormulaGuard ? `'${raw}` : raw
  if (
    needsFormulaGuard ||
    neutralized.includes(",") ||
    neutralized.includes('"') ||
    neutralized.includes("\n") ||
    neutralized.includes("\r")
  ) {
    return `"${neutralized.replace(/"/g, '""')}"`
  }
  return neutralized
}

const formatSignedStatementCsv = (s: TenantUsageStatement): string => {
  const header = [
    "statement_id",
    "provider_id",
    "tenant_id",
    "billing_period",
    "active_subject_seats",
    "work_items_total",
    "trouble_tickets_count",
    "service_orders_count",
    "changes_count",
    "problems_count",
    "p1_p2_incidents_count",
    "sla_compliance_percent",
    "sla_breached_minutes_total",
    "agent_executions_total",
    "llm_prompt_tokens_total",
    "llm_completion_tokens_total",
    "discovered_sid_resources_count",
    "jcs_statement_sha256",
    "openbao_transit_hmac",
  ].join(",")
  const row = [
    escapeSafeCsvCell(s.id),
    escapeSafeCsvCell(s.providerId),
    escapeSafeCsvCell(s.tenantId),
    escapeSafeCsvCell(s.billingPeriod),
    String(s.activeSubjectSeats),
    String(s.workItemsTotal),
    String(s.troubleTicketsCount),
    String(s.serviceOrdersCount),
    String(s.changesCount),
    String(s.problemsCount),
    String(s.p1P2IncidentsCount),
    (s.slaComplianceBasisPoints / 100).toFixed(2),
    String(s.slaBreachedMinutesTotal),
    String(s.agentExecutionsTotal),
    String(s.llmPromptTokensTotal),
    String(s.llmCompletionTokensTotal),
    String(s.discoveredSidResourcesCount),
    escapeSafeCsvCell(s.jcsStatementSha256),
    escapeSafeCsvCell(s.openbaoTransitHmac),
  ].join(",")
  return `${header}\n${row}\n`
}

export function GovernanceAuditWorkspace(props: {
  readonly initialTab?: GovernanceTab
}) {
  const queryClient = useQueryClient()
  const {
    persona,
    selectedTenantId,
    setSelectedTenantId,
    authorizedTenants,
    effectiveTenantId,
  } = useShellContext()

  const tabPrefix = useId()
  const ledgerCaptionId = useId()
  const meteringCaptionId = useId()
  const billingPeriodInputId = useId()
  const scimDescInputId = useId()
  const scimGroupKeyInputId = useId()
  const scimRelationSelectId = useId()
  const jitTenantId = useId()
  const jitTicketId = useId()
  const jitReasonId = useId()
  const emailLookupId = useId()
  const gdprRefId = useId()

  const [activeTab, setActiveTab] = useState<GovernanceTab>(
    props.initialTab ?? "audit",
  )
  const [activeProof, setActiveProof] =
    useState<GetMerkleProofResponse | null>(null)
  const [billingPeriodInput, setBillingPeriodInput] = useState("2026-12")
  const [verifiedStatementIds, setVerifiedStatementIds] = useState<
    ReadonlySet<string>
  >(new Set())
  const [exportedCsvPreview, setExportedCsvPreview] = useState<string | null>(
    null,
  )

  const [scimTokenDesc, setScimTokenDesc] = useState(
    "Okta Workforce SCIM 2.0 Directory Sync",
  )
  const [issuedPlaintextScimToken, setIssuedPlaintextScimToken] = useState<
    string | null
  >(null)
  const [scimGroupKey, setScimGroupKey] = useState("SecOps-Tenant-Admins")
  const [scimRelation, setScimRelation] = useState("client_admin")

  const [jitTargetTenant, setJitTargetTenant] = useState<string>("")
  const [jitTicket, setJitTicket] = useState("ND-SEC-881")
  const [jitJustification, setJitJustification] = useState(
    "Investigate sovereign HSM diode parity alert ND-SEC-881",
  )
  const [lookupEmail, setLookupEmail] = useState("")
  const [gdprRef, setGdprRef] = useState("GDPR-ART17-2026-041")
  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "error"
    readonly message: string
  } | null>(null)

  const isMsp = persona.role === "msp_operator"
  const canManageScim = isMsp || persona.role === "client_admin"

  useEffect(() => {
    if (jitTargetTenant !== "") return
    const locked =
      authorizedTenants.find((t) => t.autonomyGovernance?.requireJitForMsp)
        ?.id ?? effectiveTenantId
    if (locked) {
      setJitTargetTenant(locked)
    }
  }, [jitTargetTenant, authorizedTenants, effectiveTenantId])

  const auditEntriesQuery = useQuery({
    queryKey: ["gov-audit-entries", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc("AuditService.ListAuditEntries", (c, signal) =>
        c.audit.listAuditEntries(
          { tenantId: effectiveTenantId, fromSeq: 1n, toSeq: 100n },
          { signal },
        ),
      ),
  })

  const anchorsQuery = useQuery({
    queryKey: ["gov-merkle-anchors", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc("AuditService.ListMerkleAnchors", (c, signal) =>
        c.audit.listMerkleAnchors({ tenantId: effectiveTenantId }, { signal }),
      ),
  })

  const usageStatementsQuery = useQuery({
    queryKey: ["gov-usage-statements", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc(
        "CatalogService.ListTenantUsageStatements",
        (c, signal) =>
          c.catalog.listTenantUsageStatements(
            { tenantId: effectiveTenantId },
            { signal },
          ),
      ),
  })

  const scimTokensQuery = useQuery({
    queryKey: ["gov-scim-tokens", persona.actorId, effectiveTenantId],
    enabled: canManageScim && Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc("PartyService.ListScimTokens", (c, signal) =>
        c.party.listScimTokens({ tenantId: effectiveTenantId }, { signal }),
      ),
  })

  const scimMappingsQuery = useQuery({
    queryKey: ["gov-scim-mappings", persona.actorId, effectiveTenantId],
    enabled: canManageScim && Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc(
        "PartyService.ListScimGroupRoleMappings",
        (c, signal) =>
          c.party.listScimGroupRoleMappings(
            { tenantId: effectiveTenantId },
            { signal },
          ),
      ),
  })

  const subjectsQuery = useQuery({
    queryKey: [
      "gov-subjects",
      persona.actorId,
      effectiveTenantId,
      lookupEmail,
    ],
    enabled: isMsp && Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc("PartyService.BatchResolveSubjects", (c, signal) =>
        c.party.batchResolveSubjects(
          {
            tenantId: effectiveTenantId,
            lookupByEmail: lookupEmail.trim(),
          },
          { signal },
        ),
      ),
  })

  const entries = auditEntriesQuery.data?.entries ?? []
  const anchors = anchorsQuery.data?.anchors ?? []
  const statements = usageStatementsQuery.data?.statements ?? []
  const scimTokens = scimTokensQuery.data?.tokens ?? []
  const scimMappings = scimMappingsQuery.data?.mappings ?? []
  const subjects = subjectsQuery.data?.subjects ?? []

  const availableTabs: ReadonlyArray<{
    readonly id: GovernanceTab
    readonly label: string
    readonly count?: number
  }> = [
    {
      id: "audit",
      label: "Audit & WORM Merkle Proofs",
      count: anchors.length,
    },
    {
      id: "metering",
      label: "Usage & SLA Metering (TMF635)",
      count: statements.length,
    },
    ...(canManageScim
      ? [
          {
            id: "scim" as const,
            label: "SCIM 2.0 Provisioning",
            count: scimTokens.length,
          },
        ]
      : []),
    ...(isMsp
      ? [
          {
            id: "jit" as const,
            label: "JIT Lockbox & Elevation",
          },
          {
            id: "gdpr" as const,
            label: "GDPR Subject Privacy",
            count: subjects.length,
          },
        ]
      : []),
  ]

  const safeActiveTab = availableTabs.some((t) => t.id === activeTab)
    ? activeTab
    : "audit"

  useEffect(() => {
    setIssuedPlaintextScimToken(null)
  }, [effectiveTenantId, safeActiveTab, persona.actorId])

  const handleVerifyChainAndWorm = async () => {
    try {
      const res = await runWithResilientRpc(
        "AuditService.VerifyAuditChain",
        (c, signal) =>
          c.audit.verifyAuditChain({ tenantId: effectiveTenantId }, { signal }),
      )
      const allOk =
        res.chainIntact &&
        res.openbaoHmacsVerified &&
        res.wormAnchorsVerified
      setStatusMsg("Completed cryptographic audit & WORM Merkle verification")
      setBanner({
        tone: allOk ? "info" : "error",
        message: `Audit Chain (${effectiveTenantId}): chain_intact=${String(res.chainIntact)}, openbao_hmacs=${String(res.openbaoHmacsVerified)}, entries=${String(res.verifiedEntryCount)}, WORM Merkle anchors=${String(res.verifiedAnchorCount)} (worm_verified=${String(res.wormAnchorsVerified)}).`,
      })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Audit verification failed",
      })
    }
  }

  const handleSealMerkleAnchor = async () => {
    try {
      const res = await runWithResilientRpc(
        "AuditService.SealMerkleAnchor",
        (c, signal) =>
          c.audit.sealMerkleAnchor(
            {
              tenantId: effectiveTenantId,
              maxBatchEntries: 512,
            },
            { signal },
          ),
      )
      setStatusMsg("Sealed S3 Object Lock WORM Merkle anchor")
      setBanner({
        tone: "info",
        message: res.noUnanchoredEntries
          ? "All audit ledger entries are already sealed in S3 Object Lock WORM anchors."
          : `Sealed RFC-6962 WORM Merkle root ${res.anchor?.merkleRootSha256.slice(0, 18) ?? ""} to ${res.anchor?.wormObjectUri ?? ""}.`,
      })
      await queryClient.invalidateQueries({
        queryKey: ["gov-merkle-anchors"],
      })
      await queryClient.invalidateQueries({ queryKey: ["gov-audit-entries"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Failed to seal Merkle anchor",
      })
    }
  }

  const handleInspectProof = async (seq: bigint) => {
    try {
      const res = await runWithResilientRpc(
        "AuditService.GetMerkleProof",
        (c, signal) =>
          c.audit.getMerkleProof(
            {
              tenantId: effectiveTenantId,
              tenantSeq: seq,
            },
            { signal },
          ),
      )
      setActiveProof(res)
      setStatusMsg(`Loaded RFC-6962 inclusion proof for sequence ${String(seq)}`)
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error
            ? err.message
            : "Sequence is not yet sealed in a WORM Merkle anchor; seal an anchor first.",
      })
    }
  }

  const handleGenerateStatement = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      const res = await runWithResilientRpc(
        "CatalogService.GenerateTenantUsageStatement",
        (c, signal) =>
          c.catalog.generateTenantUsageStatement(
            {
              tenantId: effectiveTenantId,
              billingPeriod: billingPeriodInput.trim(),
            },
            { signal },
          ),
      )
      setStatusMsg(
        `Generated signed TMF635 usage statement for ${res.statement?.billingPeriod ?? billingPeriodInput}`,
      )
      setBanner({
        tone: "info",
        message: `Generated OpenBao-HMAC-signed TMF635 statement for ${res.statement?.billingPeriod ?? billingPeriodInput} (JCS SHA-256 ${res.statement?.jcsStatementSha256.slice(0, 16) ?? ""}).`,
      })
      await queryClient.invalidateQueries({
        queryKey: ["gov-usage-statements"],
      })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error
            ? err.message
            : "Failed to generate usage statement",
      })
    }
  }

  const handleVerifyStatement = async (statementId: string) => {
    try {
      const res = await runWithResilientRpc(
        "CatalogService.VerifyUsageStatementSignature",
        (c, signal) =>
          c.catalog.verifyUsageStatementSignature(
            {
              tenantId: effectiveTenantId,
              statementId,
            },
            { signal },
          ),
      )
      const ok = res.signatureValid && res.jcsDigestValid
      if (ok) {
        setVerifiedStatementIds((prev) => new Set([...prev, statementId]))
      }
      setStatusMsg(
        ok
          ? `Verified OpenBao Transit HMAC for statement ${statementId}`
          : `Signature mismatch on statement ${statementId}`,
      )
      setBanner({
        tone: ok ? "info" : "error",
        message: `TMF635 Statement Verification: signature_valid=${String(res.signatureValid)}, jcs_digest_valid=${String(res.jcsDigestValid)} (${res.computedJcsSha256.slice(0, 18)}).`,
      })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Statement verification failed",
      })
    }
  }

  const handleExportStatementCsv = (stmt: TenantUsageStatement) => {
    const csvText = formatSignedStatementCsv(stmt)
    setExportedCsvPreview(csvText)
    if (
      typeof URL !== "undefined" &&
      typeof URL.createObjectURL === "function" &&
      typeof document !== "undefined"
    ) {
      try {
        const blob = new Blob([csvText], { type: "text/csv;charset=utf-8" })
        const url = URL.createObjectURL(blob)
        const a = document.createElement("a")
        a.href = url
        a.download = `openmsp-tmf635-${stmt.tenantId}-${stmt.billingPeriod}.csv`
        a.click()
        URL.revokeObjectURL(url)
      } catch {
        // Headless test environment without Blob download navigation
      }
    }
    setStatusMsg(`Exported signed TMF635 CSV for ${stmt.billingPeriod}`)
  }

  const handleCreateScimToken = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      const res = await runWithResilientRpc(
        "PartyService.CreateScimToken",
        (c, signal) =>
          c.party.createScimToken(
            {
              tenantId: effectiveTenantId,
              description: scimTokenDesc.trim(),
              ttlSeconds: 0n,
            },
            { signal },
          ),
      )
      setIssuedPlaintextScimToken(res.plaintextBearerToken)
      setStatusMsg("Issued SHA-256-hashed SCIM 2.0 bearer token")
      setBanner({
        tone: "info",
        message:
          "Issued new SCIM 2.0 bearer token. Copy the one-time secret below; only its SHA-256 digest is stored on the Control Plane.",
      })
      await queryClient.invalidateQueries({ queryKey: ["gov-scim-tokens"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "SCIM token creation rejected",
      })
    }
  }

  const handleRevokeScimToken = async (tokenId: string) => {
    try {
      await runWithResilientRpc("PartyService.RevokeScimToken", (c, signal) =>
        c.party.revokeScimToken(
          {
            tenantId: effectiveTenantId,
            tokenId,
          },
          { signal },
        ),
      )
      setIssuedPlaintextScimToken(null)
      setStatusMsg(`Revoked SCIM 2.0 token ${tokenId}`)
      await queryClient.invalidateQueries({ queryKey: ["gov-scim-tokens"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Failed to revoke SCIM token",
      })
    }
  }

  const handleUpsertScimMapping = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await runWithResilientRpc(
        "PartyService.UpsertScimGroupRoleMapping",
        (c, signal) =>
          c.party.upsertScimGroupRoleMapping(
            {
              tenantId: effectiveTenantId,
              scimGroupKey: scimGroupKey.trim(),
              spicedbRelation: scimRelation,
            },
            { signal },
          ),
      )
      setStatusMsg(`Saved SCIM group mapping for ${scimGroupKey.trim()}`)
      await queryClient.invalidateQueries({ queryKey: ["gov-scim-mappings"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "SCIM group mapping rejected",
      })
    }
  }

  const handleDeleteScimMapping = async (mappingId: string) => {
    try {
      await runWithResilientRpc(
        "PartyService.DeleteScimGroupRoleMapping",
        (c, signal) =>
          c.party.deleteScimGroupRoleMapping(
            {
              tenantId: effectiveTenantId,
              mappingId,
            },
            { signal },
          ),
      )
      setStatusMsg("Deleted SCIM group role mapping")
      await queryClient.invalidateQueries({ queryKey: ["gov-scim-mappings"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Failed to delete SCIM mapping",
      })
    }
  }

  const handleRequestJit = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      const res = await runWithResilientRpc(
        "PartyService.RequestJitElevation",
        (c, signal) =>
          c.party.requestJitElevation(
            {
              tenantId: jitTargetTenant,
              verifiedWorkItemId: jitTicket.trim(),
              durationSeconds: 1800,
              justification: jitJustification.trim(),
            },
            { signal },
          ),
      )
      setBanner({
        tone: "info",
        message:
          res.state === JitGrantState.ACTIVE
            ? `JIT Break-Glass active on ${res.tenantId} (RAM-only vault scope enabled).`
            : `Customer Lockbox request ${res.pendingApprovalRequestId} queued on ${res.tenantId}.`,
      })
      if (res.state === JitGrantState.ACTIVE) {
        setSelectedTenantId(jitTargetTenant)
      }
      await queryClient.invalidateQueries({ queryKey: ["tenants"] })
      await refreshCollectionsFromStream()
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "JIT elevation rejected",
      })
    }
  }

  const handleRevokeJit = async () => {
    try {
      await runWithResilientRpc(
        "PartyService.RevokeJitElevation",
        (c, signal) =>
          c.party.revokeJitElevation(
            { tenantId: jitTargetTenant },
            { signal },
          ),
      )
      await purgeTenantScopeFromClient(jitTargetTenant)
      if (selectedTenantId === jitTargetTenant) {
        setSelectedTenantId("ALL")
      }
      setStatusMsg(`Revoked JIT grant and purged RAM rows for ${jitTargetTenant}`)
      setBanner({
        tone: "info",
        message: `Revoked JIT grant on ${jitTargetTenant} and evicted ephemeral RAM slices.`,
      })
      await queryClient.invalidateQueries({ queryKey: ["tenants"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "JIT revocation failed",
      })
    }
  }

  const handleErasePii = async (subjectId: string) => {
    try {
      const res = await runWithResilientRpc(
        "PartyService.EraseSubjectPii",
        (c, signal) =>
          c.party.eraseSubjectPii(
            {
              tenantId: effectiveTenantId,
              subjectPseudonymId: subjectId,
              gdprRequestReference: gdprRef.trim() || "GDPR-ART17",
            },
            { signal },
          ),
      )
      setStatusMsg(`Executed GDPR Art. 17 erasure for ${subjectId}`)
      setBanner({
        tone: "info",
        message: res.deferredByNis2ForensicHold
          ? `Erasure deferred by active NIS2 forensic hold for ${subjectId}.`
          : `Shredded per-subject DEK for ${subjectId} (${gdprRef}); audit hash chain remains intact.`,
      })
      await queryClient.invalidateQueries({ queryKey: ["gov-subjects"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "GDPR erasure rejected",
      })
    }
  }

  return (
    <div {...stylex.props(styles.page)}>
      <LiveStatusRegion message={statusMsg} />
      <OperatorShellHeader onBannerMessage={setBanner} />

      <main {...stylex.props(styles.main)}>
        {banner ? (
          <InlineAlert
            tone={banner.tone === "error" ? "error" : "healthy"}
            message={banner.message}
            onDismiss={() => setBanner(null)}
          />
        ) : null}

        <TabBar<GovernanceTab>
          ariaLabel="Governance, audit, metering, SCIM, and privacy sections"
          idPrefix={tabPrefix}
          activeTab={safeActiveTab}
          onSelectTab={setActiveTab}
          tabs={availableTabs}
        />

        <TabPanel
          idPrefix={tabPrefix}
          tabId="audit"
          activeTab={safeActiveTab}
        >
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.heading)}>
                  Hash-Chained Audit Ledger ({entries.length})
                </h2>
                <div {...stylex.props(styles.buttonRow)}>
                  <Button compact onClick={() => void handleVerifyChainAndWorm()}>
                    Verify Chain &amp; WORM
                  </Button>
                  {isMsp ? (
                    <Button
                      compact
                      variant="primary"
                      onClick={() => void handleSealMerkleAnchor()}
                    >
                      Seal WORM Merkle Anchor
                    </Button>
                  ) : null}
                </div>
              </div>

              <ResponsiveTableRegion
                ariaLabelledBy={ledgerCaptionId}
                maxHeight="16rem"
              >
                <table {...stylex.props(styles.table)}>
                  <VisuallyHidden as="caption" id={ledgerCaptionId}>
                    Per-tenant OpenBao HMAC audit ledger entries
                  </VisuallyHidden>
                  <thead>
                    <tr>
                      <SortableTh label="Seq" sortDirection="none" />
                      <SortableTh label="Action" sortDirection="none" />
                      <SortableTh label="Entry Hash" sortDirection="none" />
                      <SortableTh label="Proof" sortDirection="none" />
                    </tr>
                  </thead>
                  <tbody>
                    {entries.map((entry) => {
                      const seq = entry.seal?.tenantSeq ?? 0n
                      return (
                        <tr key={String(seq)} {...stylex.props(styles.tr)}>
                          <td {...stylex.props(styles.td)}>#{String(seq)}</td>
                          <td {...stylex.props(styles.td)}>
                            {entry.seal?.action}
                          </td>
                          <td {...stylex.props(styles.td, styles.mono)}>
                            {(entry.seal?.entryHash ?? "").slice(0, 18)}…
                          </td>
                          <td {...stylex.props(styles.td)}>
                            <Button
                              compact
                              aria-label={`Inspect Proof for sequence ${String(seq)}`}
                              onClick={() => void handleInspectProof(seq)}
                            >
                              Inspect Proof
                            </Button>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </ResponsiveTableRegion>
            </section>

            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.heading)}>
                  S3 Object Lock WORM Merkle Anchors ({anchors.length})
                </h2>
                <StatusBadge tone="healthy">RFC-6962 COMPLIANCE</StatusBadge>
              </div>

              {anchors.map((a) => (
                <div key={String(a.id)} {...stylex.props(styles.itemRow)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>
                      Anchor #{String(a.id)} (seq {String(a.fromSeq)}..
                      {String(a.toSeq)})
                    </strong>
                    <StatusBadge tone="accent">WORM Locked</StatusBadge>
                  </div>
                  <div {...stylex.props(styles.mono)}>
                    Root: {a.merkleRootSha256}
                  </div>
                  <div {...stylex.props(styles.mono)}>{a.wormObjectUri}</div>
                </div>
              ))}

              {activeProof ? (
                <div {...stylex.props(styles.proofBox)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>
                      RFC-6962 Inclusion Proof (Seq #
                      {String(activeProof.tenantSeq)})
                    </strong>
                    <StatusBadge
                      tone={
                        activeProof.proofVerified &&
                        activeProof.wormObjectVerified
                          ? "healthy"
                          : "critical"
                      }
                    >
                      {activeProof.proofVerified &&
                      activeProof.wormObjectVerified
                        ? "Root + WORM Verified"
                        : "Verification Mismatch"}
                    </StatusBadge>
                  </div>
                  <div {...stylex.props(styles.mono)}>
                    Leaf (0x00 || entry_hash): {activeProof.leafHashSha256}
                  </div>
                  {activeProof.proofPath.map((step, idx) => (
                    <div key={idx} {...stylex.props(styles.mono)}>
                      Level {idx + 1} (0x01,{" "}
                      {step.siblingIsLeft ? "left sibling" : "right sibling"}):{" "}
                      {step.siblingHashSha256}
                    </div>
                  ))}
                  <div {...stylex.props(styles.mono)}>
                    Transit Sig:{" "}
                    {activeProof.anchor?.openbaoTransitSig ?? "n/a"}
                  </div>
                </div>
              ) : null}
            </section>
          </div>
        </TabPanel>

        <TabPanel
          idPrefix={tabPrefix}
          tabId="metering"
          activeTab={safeActiveTab}
        >
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.heading)}>
                  Signed TMF635 Usage &amp; SLA Statements ({statements.length})
                </h2>
                <StatusBadge tone="healthy">OpenBao Transit HMAC</StatusBadge>
              </div>

              <ResponsiveTableRegion
                ariaLabelledBy={meteringCaptionId}
                maxHeight="15rem"
              >
                <table {...stylex.props(styles.table)}>
                  <VisuallyHidden as="caption" id={meteringCaptionId}>
                    Per-period OpenBao-HMAC-signed TMF635 tenant usage and SLA
                    statements
                  </VisuallyHidden>
                  <thead>
                    <tr>
                      <SortableTh label="Period" sortDirection="none" />
                      <SortableTh label="Seats / Items" sortDirection="none" />
                      <SortableTh label="SLA Compliance" sortDirection="none" />
                      <SortableTh label="Actions" sortDirection="none" />
                    </tr>
                  </thead>
                  <tbody>
                    {statements.map((stmt) => {
                      const isVerified = verifiedStatementIds.has(stmt.id)
                      const verifyText = isVerified
                        ? "HMAC Verified"
                        : "Verify HMAC"
                      return (
                        <tr key={stmt.id} {...stylex.props(styles.tr)}>
                          <td {...stylex.props(styles.td)}>
                            <strong>{stmt.billingPeriod}</strong>
                          </td>
                          <td {...stylex.props(styles.td)}>
                            {String(stmt.activeSubjectSeats)} seats /{" "}
                            {String(stmt.workItemsTotal)} items
                          </td>
                          <td {...stylex.props(styles.td)}>
                            <StatusBadge
                              tone={
                                stmt.slaBreachedCount > 0n
                                  ? "warning"
                                  : "healthy"
                              }
                            >
                              {formatBasisPointsPercent(
                                stmt.slaComplianceBasisPoints,
                              )}
                            </StatusBadge>
                          </td>
                          <td {...stylex.props(styles.td)}>
                            <div {...stylex.props(styles.buttonRow)}>
                              <Button
                                compact
                                variant={isVerified ? "secondary" : "primary"}
                                aria-label={`${verifyText} for ${stmt.billingPeriod}`}
                                onClick={() =>
                                  void handleVerifyStatement(stmt.id)
                                }
                              >
                                {verifyText}
                              </Button>
                              <Button
                                compact
                                aria-label={`Export CSV for ${stmt.billingPeriod}`}
                                onClick={() => handleExportStatementCsv(stmt)}
                              >
                                Export CSV
                              </Button>
                            </div>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </ResponsiveTableRegion>

              {statements[0] ? (
                <>
                  <div {...stylex.props(styles.metricGrid)}>
                    <div {...stylex.props(styles.metricCell)}>
                      <span {...stylex.props(styles.metricLabel)}>
                        Active Subject Seats
                      </span>
                      <span {...stylex.props(styles.metricValue)}>
                        {String(statements[0].activeSubjectSeats)}
                      </span>
                    </div>
                    <div {...stylex.props(styles.metricCell)}>
                      <span {...stylex.props(styles.metricLabel)}>
                        SLA Breached Minutes
                      </span>
                      <span {...stylex.props(styles.metricValue)}>
                        {String(statements[0].slaBreachedMinutesTotal)}m
                      </span>
                    </div>
                    <div {...stylex.props(styles.metricCell)}>
                      <span {...stylex.props(styles.metricLabel)}>
                        Autonomous Agent Runs
                      </span>
                      <span {...stylex.props(styles.metricValue)}>
                        {String(statements[0].agentExecutionsTotal)}
                      </span>
                    </div>
                    <div {...stylex.props(styles.metricCell)}>
                      <span {...stylex.props(styles.metricLabel)}>
                        Discovered SID Nodes
                      </span>
                      <span {...stylex.props(styles.metricValue)}>
                        {String(statements[0].discoveredSidResourcesCount)}
                      </span>
                    </div>
                  </div>
                  <div {...stylex.props(styles.proofBox)}>
                    <div {...stylex.props(styles.mono)}>
                      JCS SHA-256: {statements[0].jcsStatementSha256}
                    </div>
                    <div {...stylex.props(styles.mono)}>
                      OpenBao HMAC: {statements[0].openbaoTransitHmac}
                    </div>
                  </div>
                </>
              ) : null}

              {exportedCsvPreview ? (
                <div {...stylex.props(styles.proofBox)}>
                  <strong>Signed RFC-4180 CSV Export</strong>
                  <div {...stylex.props(styles.mono)}>{exportedCsvPreview}</div>
                </div>
              ) : null}
            </section>

            {isMsp ? (
              <section {...stylex.props(styles.card)}>
                <h2 {...stylex.props(styles.heading)}>
                  Generate Billing Period Statement
                </h2>
                <form
                  onSubmit={handleGenerateStatement}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={billingPeriodInputId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Billing Period (YYYY-MM)</span>
                    <input
                      id={billingPeriodInputId}
                      type="text"
                      required
                      pattern="^[0-9]{4}-(0[1-9]|1[0-2])$"
                      placeholder="2026-12"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={billingPeriodInput}
                      onChange={(e) => setBillingPeriodInput(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={!effectiveTenantId}
                    >
                      Generate Signed Statement
                    </Button>
                  </div>
                </form>
              </section>
            ) : null}
          </div>
        </TabPanel>

        {canManageScim ? (
          <TabPanel
            idPrefix={tabPrefix}
            tabId="scim"
            activeTab={safeActiveTab}
          >
            <div {...stylex.props(styles.twoCol)}>
              <section {...stylex.props(styles.card)}>
                <div {...stylex.props(styles.cardHeader)}>
                  <h2 {...stylex.props(styles.heading)}>
                    SCIM 2.0 Bearer Tokens ({scimTokens.length})
                  </h2>
                  <StatusBadge tone="accent">/scim/v2/Users</StatusBadge>
                </div>

                {issuedPlaintextScimToken ? (
                  <div {...stylex.props(styles.proofBox)}>
                    <div {...stylex.props(styles.rowBetween)}>
                      <strong>One-Time SCIM 2.0 Bearer Secret</strong>
                      <Button
                        compact
                        onClick={() => setIssuedPlaintextScimToken(null)}
                      >
                        Clear Secret
                      </Button>
                    </div>
                    <div {...stylex.props(styles.mono)}>
                      {issuedPlaintextScimToken}
                    </div>
                  </div>
                ) : null}

                {scimTokens.map((tok) => (
                  <div key={tok.id} {...stylex.props(styles.itemRow)}>
                    <div {...stylex.props(styles.rowBetween)}>
                      <strong>{tok.description}</strong>
                      <Button
                        compact
                        variant="danger"
                        aria-label={`Revoke Token ${tok.description}`}
                        onClick={() => void handleRevokeScimToken(tok.id)}
                      >
                        Revoke Token
                      </Button>
                    </div>
                    <div {...stylex.props(styles.mono)}>
                      Prefix: {tok.tokenPrefix}… (SHA-256 stored)
                    </div>
                  </div>
                ))}

                <form
                  onSubmit={handleCreateScimToken}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={scimDescInputId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>IdP Directory Connector Label</span>
                    <input
                      id={scimDescInputId}
                      type="text"
                      required
                      value={scimTokenDesc}
                      onChange={(e) => setScimTokenDesc(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={!effectiveTenantId}
                    >
                      Issue SCIM 2.0 Token
                    </Button>
                  </div>
                </form>
              </section>

              <section {...stylex.props(styles.card)}>
                <div {...stylex.props(styles.cardHeader)}>
                  <h2 {...stylex.props(styles.heading)}>
                    SCIM Group Role Mappings ({scimMappings.length})
                  </h2>
                  <StatusBadge tone="neutral">SpiceDB ReBAC</StatusBadge>
                </div>

                {scimMappings.map((m) => (
                  <div key={m.id} {...stylex.props(styles.itemRow)}>
                    <div {...stylex.props(styles.rowBetween)}>
                      <strong>{m.scimGroupKey}</strong>
                      <div {...stylex.props(styles.buttonRow)}>
                        <StatusBadge tone="healthy">
                          {m.spicedbRelation}
                        </StatusBadge>
                        <Button
                          compact
                          variant="danger"
                          aria-label={`Remove ${m.scimGroupKey} mapping`}
                          onClick={() => void handleDeleteScimMapping(m.id)}
                        >
                          Remove
                        </Button>
                      </div>
                    </div>
                  </div>
                ))}

                <form
                  onSubmit={handleUpsertScimMapping}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={scimGroupKeyInputId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>IdP SCIM Group Display Name or External ID</span>
                    <input
                      id={scimGroupKeyInputId}
                      type="text"
                      required
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={scimGroupKey}
                      onChange={(e) => setScimGroupKey(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={scimRelationSelectId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Target Tenant SpiceDB Relation</span>
                    <select
                      id={scimRelationSelectId}
                      value={scimRelation}
                      onChange={(e) => setScimRelation(e.target.value)}
                      {...stylex.props(styles.input)}
                    >
                      <option value="client_admin">
                        client_admin (Client Admin)
                      </option>
                      <option value="client_operator">
                        client_operator (Client IT Operator)
                      </option>
                      <option value="client_approver">
                        client_approver (Production Co-Sign Approver)
                      </option>
                      <option value="client_requester">
                        client_requester (Portal Requester)
                      </option>
                      <option value="client_lockbox_approver">
                        client_lockbox_approver (Customer Lockbox Approver)
                      </option>
                    </select>
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={!effectiveTenantId}
                    >
                      Save Group Role Mapping
                    </Button>
                  </div>
                </form>
              </section>
            </div>
          </TabPanel>
        ) : null}

        {isMsp ? (
          <TabPanel idPrefix={tabPrefix} tabId="jit" activeTab={safeActiveTab}>
            <div {...stylex.props(styles.twoCol)}>
              <section {...stylex.props(styles.card)}>
                <h2 {...stylex.props(styles.heading)}>
                  Request Ticket-Verified JIT / Customer Lockbox
                </h2>
                <form
                  onSubmit={handleRequestJit}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={jitTenantId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Restricted Tenant ID</span>
                    <input
                      id={jitTenantId}
                      type="text"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={jitTargetTenant}
                      onChange={(e) => setJitTargetTenant(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={jitTicketId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Active Incident Display Key</span>
                    <input
                      id={jitTicketId}
                      type="text"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={jitTicket}
                      onChange={(e) => setJitTicket(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={jitReasonId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Audit Justification</span>
                    <input
                      id={jitReasonId}
                      type="text"
                      value={jitJustification}
                      onChange={(e) => setJitJustification(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div {...stylex.props(styles.buttonRow)}>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={!jitTargetTenant.trim()}
                    >
                      Request 30m JIT Elevation
                    </Button>
                    <Button
                      variant="danger"
                      disabled={!jitTargetTenant.trim()}
                      onClick={() => void handleRevokeJit()}
                    >
                      Revoke JIT &amp; Evict RAM Scope
                    </Button>
                  </div>
                </form>
              </section>
            </div>
          </TabPanel>
        ) : null}

        {isMsp ? (
          <TabPanel idPrefix={tabPrefix} tabId="gdpr" activeTab={safeActiveTab}>
            <div {...stylex.props(styles.twoCol)}>
              <section {...stylex.props(styles.card)}>
                <div {...stylex.props(styles.cardHeader)}>
                  <h2 {...stylex.props(styles.heading)}>
                    Subject Vault &amp; Crypto-Shredding ({subjects.length})
                  </h2>
                </div>

                <search>
                  <label
                    htmlFor={emailLookupId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Blind-Index Exact Email Lookup</span>
                    <input
                      id={emailLookupId}
                      type="search"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={lookupEmail}
                      onChange={(e) => setLookupEmail(e.target.value)}
                      placeholder="henrik.solberg@fjordbank.no"
                      {...stylex.props(styles.input)}
                    />
                  </label>
                </search>

                <label htmlFor={gdprRefId} {...stylex.props(styles.fieldLabel)}>
                  <span>GDPR Art. 17 Request Reference</span>
                  <input
                    id={gdprRefId}
                    type="text"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    value={gdprRef}
                    onChange={(e) => setGdprRef(e.target.value)}
                    {...stylex.props(styles.input)}
                  />
                </label>

                {subjects.map((sub) => (
                  <div
                    key={sub.subjectPseudonymId}
                    {...stylex.props(styles.itemRow)}
                  >
                    <div {...stylex.props(styles.rowBetween)}>
                      <strong>{sub.displayName}</strong>
                      <StatusBadge
                        tone={sub.isShredded ? "critical" : "healthy"}
                      >
                        {sub.isShredded ? "DEK Shredded" : "Encrypted Vault"}
                      </StatusBadge>
                    </div>
                    <div {...stylex.props(styles.mono)}>
                      Pseudonym: {sub.subjectPseudonymId}
                      {sub.email ? ` | ${sub.email}` : ""}
                    </div>
                    {!sub.isShredded ? (
                      <div>
                        <Button
                          compact
                          variant="danger"
                          aria-label={`Shred Subject DEK for ${sub.displayName}`}
                          onClick={() =>
                            void handleErasePii(sub.subjectPseudonymId)
                          }
                        >
                          Shred Subject DEK
                        </Button>
                      </div>
                    ) : null}
                  </div>
                ))}
              </section>
            </div>
          </TabPanel>
        ) : null}
      </main>
    </div>
  )
}
