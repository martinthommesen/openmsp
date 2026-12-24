import {
  type GetMerkleProofResponse,
  JitGrantState,
  type TenantUsageStatement,
} from "@openmsp/rpc-contracts"
import {
  Button,
  InlineAlert,
  LiveStatusRegion,
  ModalDialog,
  ResponsiveTableRegion,
  SortableTh,
  StatusBadge,
  TabBar,
  TabPanel,
  VisuallyHidden,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import {
  useInfiniteQuery,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query"
import React, { useEffect, useId, useMemo, useRef, useState } from "react"

import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import {
  purgeTenantScopeFromClient,
  refreshCollectionsFromStream,
  runWithResilientRpc,
} from "../runtime/openmsp_data"

export type GovernanceTab = "audit" | "metering" | "scim" | "jit" | "gdpr"

const AUDIT_PAGE_WINDOW = 100n
const USAGE_PAGE_SIZE = 50

const currentUtcBillingPeriod = (): string =>
  new Date().toISOString().slice(0, 7)

const linkAbortSignals = (
  primary: AbortSignal,
  secondary?: AbortSignal,
): AbortSignal => {
  if (!secondary) return primary
  if (typeof AbortSignal.any === "function") {
    return AbortSignal.any([primary, secondary])
  }
  if (primary.aborted) return primary
  if (secondary.aborted) return secondary
  const ac = new AbortController()
  const onAbort = () => ac.abort()
  primary.addEventListener("abort", onAbort, { once: true })
  secondary.addEventListener("abort", onAbort, { once: true })
  return ac.signal
}

const statementRevisionOf = (s: TenantUsageStatement): bigint =>
  s.statementRevision && s.statementRevision > 0n ? s.statementRevision : 1n

const statementVerificationKey = (
  tenantId: string,
  s: TenantUsageStatement,
): string =>
  `${tenantId}|${s.id}|${String(statementRevisionOf(s))}|${s.jcsStatementSha256}`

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
  scopeBar: {
    display: "flex",
    alignItems: "flex-end",
    justifyContent: "space-between",
    gap: "0.75rem",
    flexWrap: "wrap",
    padding: "0.625rem 0.875rem",
    backgroundColor: tokens.bgSurface,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    borderRadius: tokens.radiusMd,
  },
  scopeSelectWrap: {
    minWidth: "16rem",
    flex: "0 1 24rem",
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
  rangeControlsRow: {
    display: "flex",
    alignItems: "flex-end",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  rangeInputWrap: {
    width: "7.5rem",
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
  trSelected: {
    backgroundColor: tokens.bgSelected,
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
  metaText: {
    margin: 0,
    fontSize: "0.78125rem",
    color: tokens.textSecondary,
  },
  errorText: {
    margin: 0,
    fontSize: "0.75rem",
    color: tokens.criticalText,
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
    "statement_revision",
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
    "agent_tier2_tier3_autonomous_count",
    "llm_prompt_tokens_total",
    "llm_completion_tokens_total",
    "discovered_sid_resources_count",
    "jcs_statement_sha256",
    "openbao_transit_hmac",
  ].join(",")
  const row = [
    escapeSafeCsvCell(s.id),
    String(statementRevisionOf(s)),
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
    String(s.agentTier2Tier3AutonomousCount),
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
  const { persona, selectedTenantId, setSelectedTenantId, authorizedTenants } =
    useShellContext()

  const isAggregateScope =
    selectedTenantId === "ALL" && !persona.boundTenantId
  const [explicitTargetTenantId, setExplicitTargetTenantId] = useState("")
  const [pendingTenantSwitch, setPendingTenantSwitch] = useState<string | null>(
    null,
  )

  const activeTenantId = useMemo(() => {
    if (persona.boundTenantId) return persona.boundTenantId
    if (!isAggregateScope) {
      if (
        authorizedTenants.length === 0 ||
        authorizedTenants.some((t) => t.id === selectedTenantId)
      ) {
        return selectedTenantId
      }
      return ""
    }
    if (
      explicitTargetTenantId &&
      authorizedTenants.some((t) => t.id === explicitTargetTenantId)
    ) {
      return explicitTargetTenantId
    }
    return ""
  }, [
    persona.boundTenantId,
    isAggregateScope,
    authorizedTenants,
    selectedTenantId,
    explicitTargetTenantId,
  ])

  const tabPrefix = useId()
  const targetTenantSelectId = useId()
  const ledgerCaptionId = useId()
  const auditFromSeqId = useId()
  const auditToSeqId = useId()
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
  const gdprRefHintId = useId()

  const [activeTab, setActiveTab] = useState<GovernanceTab>(
    props.initialTab ?? "audit",
  )

  // W17: Explicit sequence range controls + Latest mode + tenant/range-keyed Merkle proof
  const [auditRangeMode, setAuditRangeMode] = useState<"latest" | "range">(
    "latest",
  )
  const [fromSeqInput, setFromSeqInput] = useState("1")
  const [toSeqInput, setToSeqInput] = useState("100")
  const [appliedFromSeq, setAppliedFromSeq] = useState<bigint>(1n)
  const [appliedToSeq, setAppliedToSeq] = useState<bigint>(100n)
  const [activeProofState, setActiveProofState] = useState<{
    readonly tenantId: string
    readonly rangeKey: string
    readonly seq: bigint
    readonly proof: GetMerkleProofResponse
  } | null>(null)

  // W28 & W31: Dynamic current UTC month + revision-keyed verification + tenant-scoped CSV preview
  const [billingPeriodInput, setBillingPeriodInput] = useState<string>(() =>
    currentUtcBillingPeriod(),
  )
  const [pendingNewRevisionPeriod, setPendingNewRevisionPeriod] = useState<{
    readonly billingPeriod: string
    readonly existingRevision: bigint
  } | null>(null)
  const [generatingStatement, setGeneratingStatement] = useState(false)
  const [selectedStatementKey, setSelectedStatementKey] = useState<string>("")
  const [verifiedStatementKeys, setVerifiedStatementKeys] = useState<
    ReadonlySet<string>
  >(new Set())
  const [exportedCsvState, setExportedCsvState] = useState<{
    readonly tenantId: string
    readonly statementKey: string
    readonly csvText: string
  } | null>(null)

  const [scimTokenDesc, setScimTokenDesc] = useState(
    "Okta Workforce SCIM 2.0 Directory Sync",
  )
  const [issuedPlaintextScimToken, setIssuedPlaintextScimToken] = useState<
    string | null
  >(null)
  const [scimGroupKey, setScimGroupKey] = useState("SecOps-Tenant-Admins")
  const [scimRelation, setScimRelation] = useState("client_admin")

  const [jitTargetTenant, setJitTargetTenant] = useState<string>("")
  const [jitTicket, setJitTicket] = useState("")
  const [jitJustification, setJitJustification] = useState("")

  // W11: Blank GDPR request reference by default + confirmation dialog + pending lock
  const [lookupEmail, setLookupEmail] = useState("")
  const [gdprRef, setGdprRef] = useState("")
  const [pendingErasureSubject, setPendingErasureSubject] = useState<{
    readonly tenantId: string
    readonly subjectPseudonymId: string
    readonly displayName: string
    readonly email: string
  } | null>(null)
  const [erasurePendingSubjectId, setErasurePendingSubjectId] = useState<
    string | null
  >(null)

  const [formDirty, setFormDirty] = useState(false)
  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "warning" | "error" | "healthy"
    readonly message: string
  } | null>(null)

  const isMsp = persona.role === "msp_operator"
  const canManageScim = isMsp || persona.role === "client_admin"

  const auditRangeKey =
    auditRangeMode === "latest"
      ? "latest"
      : `${String(appliedFromSeq)}..${String(appliedToSeq)}`

  const activeTenantRef = useRef(activeTenantId)
  activeTenantRef.current = activeTenantId
  const auditRangeKeyRef = useRef(auditRangeKey)
  auditRangeKeyRef.current = auditRangeKey
  const proofReqSeqRef = useRef(0)
  const tenantGenRef = useRef(0)
  const verifyReqTokenRef = useRef<Map<string, number>>(new Map())

  const resetDraftsAndTransientScope = () => {
    setActiveProofState(null)
    setExportedCsvState(null)
    setVerifiedStatementKeys(new Set())
    setSelectedStatementKey("")
    setIssuedPlaintextScimToken(null)
    setPendingNewRevisionPeriod(null)
    setPendingErasureSubject(null)
    setGdprRef("")
    setLookupEmail("")
    setBillingPeriodInput(currentUtcBillingPeriod())
    setScimTokenDesc("Okta Workforce SCIM 2.0 Directory Sync")
    setScimGroupKey("SecOps-Tenant-Admins")
    setScimRelation("client_admin")
    setFormDirty(false)
    proofReqSeqRef.current += 1
    tenantGenRef.current += 1
    verifyReqTokenRef.current.clear()
  }

  const prevTenantRef = useRef(activeTenantId)
  const formDirtyRef = useRef(formDirty)
  formDirtyRef.current = formDirty

  // W17 & W28: Immediately clear proofs, CSV previews, HMAC verified badges, and discard stale requests on tenant/persona switch.
  useEffect(() => {
    if (prevTenantRef.current !== activeTenantId) {
      const hadPrev = prevTenantRef.current !== ""
      prevTenantRef.current = activeTenantId
      const hadDirty = formDirtyRef.current
      resetDraftsAndTransientScope()
      if (hadPrev && hadDirty) {
        setBanner({
          tone: "warning",
          message:
            "Target tenant changed. Unsaved governance drafts, Merkle proofs, CSV previews, and verification states were cleared.",
        })
      }
    }
  }, [activeTenantId])

  useEffect(() => {
    setActiveProofState(null)
    proofReqSeqRef.current += 1
  }, [auditRangeKey, persona.actorId])

  useEffect(() => {
    setIssuedPlaintextScimToken(null)
  }, [activeTenantId, activeTab, persona.actorId])

  useEffect(() => {
    if (!isAggregateScope) {
      setExplicitTargetTenantId("")
    }
  }, [isAggregateScope])

  const requestTargetTenantChange = (nextTenantId: string) => {
    if (nextTenantId === activeTenantId) return
    if (formDirty) {
      setPendingTenantSwitch(nextTenantId)
      return
    }
    if (isAggregateScope) {
      setExplicitTargetTenantId(nextTenantId)
    } else if (nextTenantId) {
      setSelectedTenantId(nextTenantId)
    }
  }

  const confirmTargetTenantSwitch = () => {
    if (pendingTenantSwitch === null) return
    const next = pendingTenantSwitch
    setPendingTenantSwitch(null)
    resetDraftsAndTransientScope()
    if (isAggregateScope) {
      setExplicitTargetTenantId(next)
    } else if (next) {
      setSelectedTenantId(next)
    }
    setStatusMsg("Discarded governance drafts and switched target tenant")
  }

  const auditEntriesQuery = useQuery({
    queryKey: [
      "gov-audit-entries",
      persona.actorId,
      activeTenantId,
      auditRangeMode,
      String(appliedFromSeq),
      String(appliedToSeq),
    ],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "AuditService.ListAuditEntries",
        (c, rpcSignal) =>
          c.audit.listAuditEntries(
            {
              tenantId: activeTenantId,
              fromSeq: auditRangeMode === "latest" ? 0n : appliedFromSeq,
              toSeq: auditRangeMode === "latest" ? 0n : appliedToSeq,
            },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const anchorsQuery = useQuery({
    queryKey: ["gov-merkle-anchors", persona.actorId, activeTenantId],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "AuditService.ListMerkleAnchors",
        (c, rpcSignal) =>
          c.audit.listMerkleAnchors(
            { tenantId: activeTenantId },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  // W31: Infinite cursor-based pagination via nextPageToken so >50 billing periods remain accessible.
  const usageStatementsQuery = useInfiniteQuery({
    queryKey: ["gov-usage-statements", persona.actorId, activeTenantId],
    enabled: Boolean(activeTenantId),
    initialPageParam: "",
    queryFn: ({ pageParam, signal: querySignal }) =>
      runWithResilientRpc(
        "CatalogService.ListTenantUsageStatements",
        (c, rpcSignal) =>
          c.catalog.listTenantUsageStatements(
            {
              tenantId: activeTenantId,
              page: {
                pageSize: USAGE_PAGE_SIZE,
                pageToken: pageParam,
              },
            },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
    getNextPageParam: (lastPage) =>
      lastPage.page?.nextPageToken ? lastPage.page.nextPageToken : undefined,
  })

  const scimTokensQuery = useQuery({
    queryKey: ["gov-scim-tokens", persona.actorId, activeTenantId],
    enabled: canManageScim && Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "PartyService.ListScimTokens",
        (c, rpcSignal) =>
          c.party.listScimTokens(
            { tenantId: activeTenantId },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const scimMappingsQuery = useQuery({
    queryKey: ["gov-scim-mappings", persona.actorId, activeTenantId],
    enabled: canManageScim && Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "PartyService.ListScimGroupRoleMappings",
        (c, rpcSignal) =>
          c.party.listScimGroupRoleMappings(
            { tenantId: activeTenantId },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const subjectsQuery = useQuery({
    queryKey: [
      "gov-subjects",
      persona.actorId,
      activeTenantId,
      lookupEmail,
    ],
    enabled: isMsp && Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "PartyService.BatchResolveSubjects",
        (c, rpcSignal) =>
          c.party.batchResolveSubjects(
            {
              tenantId: activeTenantId,
              lookupByEmail: lookupEmail.trim(),
            },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const rawEntries = activeTenantId
    ? (auditEntriesQuery.data?.entries ?? [])
    : []
  const entries = useMemo(() => {
    if (auditRangeMode === "latest" && rawEntries.length > 100) {
      return rawEntries.slice(rawEntries.length - 100)
    }
    return rawEntries
  }, [rawEntries, auditRangeMode])

  const highestObservedSeq = useMemo(() => {
    let maxSeq = 0n
    for (const e of rawEntries) {
      const seq = e.seal?.tenantSeq ?? 0n
      if (seq > maxSeq) maxSeq = seq
    }
    for (const a of anchorsQuery.data?.anchors ?? []) {
      if (a.toSeq > maxSeq) maxSeq = a.toSeq
    }
    return maxSeq
  }, [rawEntries, anchorsQuery.data?.anchors])

  const anchors = activeTenantId ? (anchorsQuery.data?.anchors ?? []) : []
  const statements = useMemo(() => {
    if (!activeTenantId) return []
    return (
      usageStatementsQuery.data?.pages.flatMap((page) => page.statements) ?? []
    )
  }, [activeTenantId, usageStatementsQuery.data?.pages])

  const totalStatementsCount = useMemo(() => {
    const pages = usageStatementsQuery.data?.pages ?? []
    const lastTotal = pages[pages.length - 1]?.page?.totalCount
    return lastTotal && lastTotal > BigInt(statements.length)
      ? Number(lastTotal)
      : statements.length
  }, [usageStatementsQuery.data?.pages, statements.length])

  const inspectedStatement = useMemo(() => {
    if (statements.length === 0) return undefined
    if (selectedStatementKey) {
      const found = statements.find(
        (s) => statementVerificationKey(activeTenantId, s) === selectedStatementKey,
      )
      if (found) return found
    }
    return statements[0]
  }, [statements, selectedStatementKey, activeTenantId])

  const scimTokens = activeTenantId ? (scimTokensQuery.data?.tokens ?? []) : []
  const scimMappings = activeTenantId
    ? (scimMappingsQuery.data?.mappings ?? [])
    : []
  const subjects = activeTenantId ? (subjectsQuery.data?.subjects ?? []) : []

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
      count: totalStatementsCount,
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

  const handleApplyAuditRange = (e: React.FormEvent) => {
    e.preventDefault()
    const parsedFrom = BigInt(Math.max(1, Number(fromSeqInput) || 1))
    const parsedToRaw = Number(toSeqInput) || 0
    const parsedTo =
      parsedToRaw > 0
        ? BigInt(Math.max(Number(parsedFrom), parsedToRaw))
        : 0n
    setAuditRangeMode("range")
    setAppliedFromSeq(parsedFrom)
    setAppliedToSeq(parsedTo)
    setFromSeqInput(String(parsedFrom))
    setToSeqInput(parsedTo > 0n ? String(parsedTo) : "")
  }

  const handleShiftAuditRange = (direction: "prev" | "next" | "latest") => {
    if (direction === "latest") {
      setAuditRangeMode("latest")
      return
    }
    if (auditRangeMode === "latest") {
      const head = highestObservedSeq > 0n ? highestObservedSeq : AUDIT_PAGE_WINDOW
      if (direction === "prev") {
        const nextTo = head > AUDIT_PAGE_WINDOW ? head - AUDIT_PAGE_WINDOW : 1n
        const nextFrom =
          nextTo >= AUDIT_PAGE_WINDOW ? nextTo - AUDIT_PAGE_WINDOW + 1n : 1n
        setAuditRangeMode("range")
        setAppliedFromSeq(nextFrom)
        setAppliedToSeq(nextTo)
        setFromSeqInput(String(nextFrom))
        setToSeqInput(String(nextTo))
      } else {
        const nextFrom = head + 1n
        const nextTo = nextFrom + AUDIT_PAGE_WINDOW - 1n
        setAuditRangeMode("range")
        setAppliedFromSeq(nextFrom)
        setAppliedToSeq(nextTo)
        setFromSeqInput(String(nextFrom))
        setToSeqInput(String(nextTo))
      }
      return
    }
    if (direction === "prev") {
      const nextFrom =
        appliedFromSeq > AUDIT_PAGE_WINDOW
          ? appliedFromSeq - AUDIT_PAGE_WINDOW
          : 1n
      const nextTo = nextFrom + AUDIT_PAGE_WINDOW - 1n
      setAppliedFromSeq(nextFrom)
      setAppliedToSeq(nextTo)
      setFromSeqInput(String(nextFrom))
      setToSeqInput(String(nextTo))
    } else {
      const nextFrom =
        appliedToSeq > 0n
          ? appliedToSeq + 1n
          : appliedFromSeq + AUDIT_PAGE_WINDOW
      const nextTo = nextFrom + AUDIT_PAGE_WINDOW - 1n
      setAppliedFromSeq(nextFrom)
      setAppliedToSeq(nextTo)
      setFromSeqInput(String(nextFrom))
      setToSeqInput(String(nextTo))
    }
  }

  const handleVerifyChainAndWorm = async () => {
    if (!activeTenantId) return
    const reqTenant = activeTenantId
    try {
      const res = await runWithResilientRpc(
        "AuditService.VerifyAuditChain",
        (c, signal) =>
          c.audit.verifyAuditChain({ tenantId: reqTenant }, { signal }),
      )
      if (activeTenantRef.current !== reqTenant) return
      const allOk =
        res.chainIntact &&
        res.openbaoHmacsVerified &&
        res.wormAnchorsVerified
      setStatusMsg("Completed cryptographic audit & WORM Merkle verification")
      setBanner({
        tone: allOk ? "healthy" : "error",
        message: `Audit Chain (${tenantNameById(reqTenant)}): chain_intact=${String(res.chainIntact)}, openbao_hmacs=${String(res.openbaoHmacsVerified)}, entries=${String(res.verifiedEntryCount)}, WORM Merkle anchors=${String(res.verifiedAnchorCount)} (worm_verified=${String(res.wormAnchorsVerified)}).`,
      })
    } catch (err) {
      if (activeTenantRef.current !== reqTenant) return
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Audit verification failed",
      })
    }
  }

  const handleSealMerkleAnchor = async () => {
    if (!activeTenantId) return
    const reqTenant = activeTenantId
    try {
      const res = await runWithResilientRpc(
        "AuditService.SealMerkleAnchor",
        (c, signal) =>
          c.audit.sealMerkleAnchor(
            {
              tenantId: reqTenant,
              maxBatchEntries: 512,
            },
            { signal },
          ),
      )
      if (activeTenantRef.current !== reqTenant) return
      setStatusMsg("Sealed S3 Object Lock WORM Merkle anchor")
      setBanner({
        tone: "healthy",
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

  // W17: Key proofs by (tenantId, rangeKey), clear prior proof on failure, discard late responses on switch.
  const handleInspectProof = async (seq: bigint) => {
    if (!activeTenantId) return
    const reqTenant = activeTenantId
    const reqRange = auditRangeKey
    const reqSeq = ++proofReqSeqRef.current
    try {
      const res = await runWithResilientRpc(
        "AuditService.GetMerkleProof",
        (c, signal) =>
          c.audit.getMerkleProof(
            {
              tenantId: reqTenant,
              tenantSeq: seq,
            },
            { signal },
          ),
      )
      if (
        reqSeq !== proofReqSeqRef.current ||
        activeTenantRef.current !== reqTenant ||
        auditRangeKeyRef.current !== reqRange
      ) {
        return
      }
      setActiveProofState({
        tenantId: reqTenant,
        rangeKey: reqRange,
        seq,
        proof: res,
      })
      setStatusMsg(`Loaded RFC-6962 inclusion proof for sequence ${String(seq)}`)
    } catch (err) {
      if (
        reqSeq !== proofReqSeqRef.current ||
        activeTenantRef.current !== reqTenant
      ) {
        return
      }
      setActiveProofState(null)
      setBanner({
        tone: "error",
        message:
          err instanceof Error
            ? err.message
            : "Sequence is not yet sealed in a WORM Merkle anchor; seal an anchor first.",
      })
    }
  }

  const executeGenerateStatement = async (
    period: string,
    allowNewRevision: boolean,
  ) => {
    if (!activeTenantId || generatingStatement) return
    const reqTenant = activeTenantId
    setGeneratingStatement(true)
    try {
      const res = await runWithResilientRpc(
        "CatalogService.GenerateTenantUsageStatement",
        (c, signal) =>
          c.catalog.generateTenantUsageStatement(
            {
              tenantId: reqTenant,
              billingPeriod: period,
              allowNewRevision,
            },
            { signal },
          ),
      )
      if (activeTenantRef.current !== reqTenant) return
      setPendingNewRevisionPeriod(null)
      setFormDirty(false)
      // W28: Immediately invalidate prior HMAC verification badges for this tenant/statement on regeneration.
      const created = res.statement
      if (created) {
        setVerifiedStatementKeys((prev) => {
          const next = new Set<string>()
          for (const k of prev) {
            if (!k.startsWith(`${reqTenant}|${created.id}|`)) {
              next.add(k)
            }
          }
          return next
        })
        setSelectedStatementKey(statementVerificationKey(reqTenant, created))
      }
      const revNum = created ? String(statementRevisionOf(created)) : "1"
      const msg = `Generated OpenBao-HMAC-signed TMF635 statement for ${created?.billingPeriod ?? period} (rev ${revNum}, JCS SHA-256 ${created?.jcsStatementSha256.slice(0, 16) ?? ""}).`
      setStatusMsg(msg)
      setBanner({ tone: "healthy", message: msg })
      await queryClient.invalidateQueries({
        queryKey: ["gov-usage-statements"],
      })
    } catch (err) {
      if (activeTenantRef.current !== reqTenant) return
      const message =
        err instanceof Error
          ? err.message
          : "Failed to generate usage statement"
      if (
        !allowNewRevision &&
        /already exists|revision|allow_new_revision/i.test(message)
      ) {
        setPendingNewRevisionPeriod({
          billingPeriod: period,
          existingRevision: 1n,
        })
      } else {
        setBanner({ tone: "error", message })
      }
    } finally {
      setGeneratingStatement(false)
    }
  }

  // W31: Confirm before creating a new revision for an already-generated month.
  const handleGenerateStatementSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeTenantId || generatingStatement) return
    const period = billingPeriodInput.trim()
    if (!/^[0-9]{4}-(0[1-9]|1[0-2])$/.test(period)) {
      setBanner({
        tone: "error",
        message: "Billing period must follow canonical YYYY-MM UTC format.",
      })
      return
    }
    const existingForPeriod = statements.filter(
      (s) => s.tenantId === activeTenantId && s.billingPeriod === period,
    )
    if (existingForPeriod.length > 0) {
      let maxRev = 1n
      for (const s of existingForPeriod) {
        const rev = statementRevisionOf(s)
        if (rev > maxRev) maxRev = rev
      }
      setPendingNewRevisionPeriod({
        billingPeriod: period,
        existingRevision: maxRev,
      })
      return
    }
    await executeGenerateStatement(period, false)
  }

  // W28: Key verification strictly by (tenantId, statementId, statementRevision, jcsStatementSha256),
  // clear on failure, and discard stale out-of-order responses.
  const handleVerifyStatement = async (stmt: TenantUsageStatement) => {
    if (!activeTenantId) return
    const reqTenant = activeTenantId
    const reqGen = tenantGenRef.current
    const targetKey = statementVerificationKey(reqTenant, stmt)
    const nextToken = (verifyReqTokenRef.current.get(stmt.id) ?? 0) + 1
    verifyReqTokenRef.current.set(stmt.id, nextToken)

    try {
      const res = await runWithResilientRpc(
        "CatalogService.VerifyUsageStatementSignature",
        (c, signal) =>
          c.catalog.verifyUsageStatementSignature(
            {
              tenantId: reqTenant,
              statementId: stmt.id,
            },
            { signal },
          ),
      )
      if (
        reqGen !== tenantGenRef.current ||
        activeTenantRef.current !== reqTenant ||
        verifyReqTokenRef.current.get(stmt.id) !== nextToken
      ) {
        return
      }
      const returnedMatchesRow =
        !res.statement ||
        (res.statement.jcsStatementSha256 === stmt.jcsStatementSha256 &&
          statementRevisionOf(res.statement) === statementRevisionOf(stmt))
      const ok =
        res.signatureValid && res.jcsDigestValid && returnedMatchesRow
      setVerifiedStatementKeys((prev) => {
        const next = new Set(prev)
        for (const existing of prev) {
          if (existing.startsWith(`${reqTenant}|${stmt.id}|`)) {
            next.delete(existing)
          }
        }
        if (ok) {
          next.add(targetKey)
        }
        return next
      })
      const msg = ok
        ? `TMF635 Statement Verification (${stmt.billingPeriod} rev ${String(statementRevisionOf(stmt))}): signature_valid=true, jcs_digest_valid=true (${res.computedJcsSha256.slice(0, 18)}).`
        : !returnedMatchesRow
          ? `Statement ${stmt.billingPeriod} changed on the server while verifying; refresh statements and re-verify the latest revision.`
          : `TMF635 Statement Verification FAILED (${stmt.billingPeriod} rev ${String(statementRevisionOf(stmt))}): signature_valid=${String(res.signatureValid)}, jcs_digest_valid=${String(res.jcsDigestValid)}.`
      setStatusMsg(msg)
      setBanner({ tone: ok ? "healthy" : "error", message: msg })
    } catch (err) {
      if (
        reqGen !== tenantGenRef.current ||
        activeTenantRef.current !== reqTenant ||
        verifyReqTokenRef.current.get(stmt.id) !== nextToken
      ) {
        return
      }
      setVerifiedStatementKeys((prev) => {
        const next = new Set(prev)
        for (const existing of prev) {
          if (existing.startsWith(`${reqTenant}|${stmt.id}|`)) {
            next.delete(existing)
          }
        }
        return next
      })
      const msg =
        err instanceof Error ? err.message : "Statement verification failed"
      setStatusMsg(msg)
      setBanner({ tone: "error", message: msg })
    }
  }

  // W17: Key CSV preview strictly by (tenantId, statementKey).
  const handleExportStatementCsv = (stmt: TenantUsageStatement) => {
    if (!activeTenantId) return
    const csvText = formatSignedStatementCsv(stmt)
    const stmtKey = statementVerificationKey(activeTenantId, stmt)
    setExportedCsvState({
      tenantId: activeTenantId,
      statementKey: stmtKey,
      csvText,
    })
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
        a.download = `openmsp-tmf635-${stmt.tenantId}-${stmt.billingPeriod}-rev${String(statementRevisionOf(stmt))}.csv`
        a.click()
        URL.revokeObjectURL(url)
      } catch {
        // Headless test environment without Blob download navigation
      }
    }
    setStatusMsg(
      `Exported signed TMF635 CSV for ${stmt.billingPeriod} rev ${String(statementRevisionOf(stmt))}`,
    )
  }

  const handleCreateScimToken = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeTenantId) return
    try {
      const res = await runWithResilientRpc(
        "PartyService.CreateScimToken",
        (c, signal) =>
          c.party.createScimToken(
            {
              tenantId: activeTenantId,
              description: scimTokenDesc.trim(),
              ttlSeconds: 0n,
            },
            { signal },
          ),
      )
      setIssuedPlaintextScimToken(res.plaintextBearerToken)
      setFormDirty(false)
      setStatusMsg("Issued SHA-256-hashed SCIM 2.0 bearer token")
      setBanner({
        tone: "healthy",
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
    if (!activeTenantId) return
    try {
      await runWithResilientRpc("PartyService.RevokeScimToken", (c, signal) =>
        c.party.revokeScimToken(
          {
            tenantId: activeTenantId,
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
    if (!activeTenantId) return
    try {
      await runWithResilientRpc(
        "PartyService.UpsertScimGroupRoleMapping",
        (c, signal) =>
          c.party.upsertScimGroupRoleMapping(
            {
              tenantId: activeTenantId,
              scimGroupKey: scimGroupKey.trim(),
              spicedbRelation: scimRelation,
            },
            { signal },
          ),
      )
      setFormDirty(false)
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
    if (!activeTenantId) return
    try {
      await runWithResilientRpc(
        "PartyService.DeleteScimGroupRoleMapping",
        (c, signal) =>
          c.party.deleteScimGroupRoleMapping(
            {
              tenantId: activeTenantId,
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
    const targetJit = jitTargetTenant.trim()
    if (!targetJit) return
    try {
      const res = await runWithResilientRpc(
        "PartyService.RequestJitElevation",
        (c, signal) =>
          c.party.requestJitElevation(
            {
              tenantId: targetJit,
              verifiedWorkItemId: jitTicket.trim(),
              durationSeconds: 1800,
              justification: jitJustification.trim(),
            },
            { signal },
          ),
      )
      setBanner({
        tone: "healthy",
        message:
          res.state === JitGrantState.ACTIVE
            ? `JIT Break-Glass active on ${res.tenantId} (RAM-only vault scope enabled).`
            : `Customer Lockbox request ${res.pendingApprovalRequestId} queued on ${res.tenantId}.`,
      })
      if (res.state === JitGrantState.ACTIVE) {
        setSelectedTenantId(targetJit)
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
    const targetJit = jitTargetTenant.trim()
    if (!targetJit) return
    try {
      await runWithResilientRpc(
        "PartyService.RevokeJitElevation",
        (c, signal) =>
          c.party.revokeJitElevation({ tenantId: targetJit }, { signal }),
      )
      await purgeTenantScopeFromClient(targetJit)
      if (selectedTenantId === targetJit) {
        setSelectedTenantId("ALL")
      }
      setStatusMsg(`Revoked JIT grant and purged RAM rows for ${targetJit}`)
      setBanner({
        tone: "healthy",
        message: `Revoked JIT grant on ${targetJit} and evicted ephemeral RAM slices.`,
      })
      await queryClient.invalidateQueries({ queryKey: ["tenants"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "JIT revocation failed",
      })
    }
  }

  // W11: Require non-empty GDPR reference, confirmation modal, pending lock, and truthful DEFERRED vs EXECUTED announcement.
  const handleConfirmErasePii = async () => {
    if (!pendingErasureSubject || erasurePendingSubjectId !== null) return
    const trimmedRef = gdprRef.trim()
    if (!trimmedRef) {
      setBanner({
        tone: "error",
        message:
          "Enter a non-empty GDPR Art. 17 request reference before executing subject erasure.",
      })
      setPendingErasureSubject(null)
      return
    }
    const target = pendingErasureSubject
    setErasurePendingSubjectId(target.subjectPseudonymId)
    try {
      const res = await runWithResilientRpc(
        "PartyService.EraseSubjectPii",
        (c, signal) =>
          c.party.eraseSubjectPii(
            {
              tenantId: target.tenantId,
              subjectPseudonymId: target.subjectPseudonymId,
              gdprRequestReference: trimmedRef,
            },
            { signal },
          ),
      )
      setPendingErasureSubject(null)
      const isDeferred =
        Boolean(res.deferredByNis2ForensicHold) || !res.dekShredded
      if (isDeferred) {
        const msg = `GDPR Art. 17 erasure DEFERRED under active NIS2 forensic hold for subject ${target.subjectPseudonymId} (ref ${trimmedRef}).`
        setStatusMsg(msg)
        setBanner({ tone: "warning", message: msg })
      } else {
        const msg = `GDPR Art. 17 erasure EXECUTED: shredded per-subject DEK for subject ${target.subjectPseudonymId} (ref ${trimmedRef}); audit hash chain remains intact.`
        setStatusMsg(msg)
        setBanner({ tone: "healthy", message: msg })
      }
      await queryClient.invalidateQueries({ queryKey: ["gov-subjects"] })
    } catch (err) {
      setPendingErasureSubject(null)
      const msg =
        err instanceof Error ? err.message : "GDPR erasure rejected"
      setStatusMsg(msg)
      setBanner({ tone: "error", message: msg })
    } finally {
      setErasurePendingSubjectId(null)
    }
  }

  const visibleProof =
    activeProofState &&
    activeProofState.tenantId === activeTenantId &&
    activeProofState.rangeKey === auditRangeKey
      ? activeProofState.proof
      : null

  const visibleCsvPreview =
    exportedCsvState && exportedCsvState.tenantId === activeTenantId
      ? exportedCsvState.csvText
      : null

  const tenantNameById = (id: string) =>
    authorizedTenants.find((t) => t.id === id)?.displayName ??
    (id || "Aggregate Read-Only")

  return (
    <div {...stylex.props(styles.page)}>
      <LiveStatusRegion message={statusMsg} />
      <OperatorShellHeader onBannerMessage={(msg) => setBanner(msg)} />

      <main {...stylex.props(styles.main)}>
        {banner ? (
          <InlineAlert
            tone={banner.tone}
            message={banner.message}
            onDismiss={() => setBanner(null)}
          />
        ) : null}

        <section
          aria-label="Target tenant scope"
          {...stylex.props(styles.scopeBar)}
        >
          <div {...stylex.props(styles.scopeSelectWrap)}>
            <label
              htmlFor={targetTenantSelectId}
              {...stylex.props(styles.fieldLabel)}
            >
              <span>Target Tenant</span>
              <select
                id={targetTenantSelectId}
                value={activeTenantId}
                disabled={Boolean(persona.boundTenantId)}
                onChange={(e) => requestTargetTenantChange(e.target.value)}
                {...stylex.props(styles.input)}
              >
                {isAggregateScope ? (
                  <option value="">
                    Select target tenant (aggregate view is read-only)
                  </option>
                ) : null}
                {authorizedTenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.displayName} ({t.id.slice(0, 8)})
                  </option>
                ))}
              </select>
            </label>
          </div>
          <StatusBadge tone={activeTenantId ? "healthy" : "warning"}>
            {activeTenantId
              ? `Scoped: ${tenantNameById(activeTenantId)}`
              : "Aggregate Read-Only"}
          </StatusBadge>
        </section>

        {!activeTenantId ? (
          <InlineAlert
            tone="info"
            message="Header scope is All Authorized Tenants. Select an explicit Target Tenant above to inspect audit chains, billing statements, SCIM provisioning, or GDPR records."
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
                  Hash-Chained Audit Ledger ({entries.length}
                  {highestObservedSeq > 0n
                    ? `, head #${String(highestObservedSeq)}`
                    : ""}
                  )
                </h2>
                <div {...stylex.props(styles.buttonRow)}>
                  <Button
                    compact
                    disabled={!activeTenantId}
                    onClick={() => void handleVerifyChainAndWorm()}
                  >
                    Verify Chain &amp; WORM
                  </Button>
                  {isMsp ? (
                    <Button
                      compact
                      variant="primary"
                      disabled={!activeTenantId}
                      onClick={() => void handleSealMerkleAnchor()}
                    >
                      Seal WORM Merkle Anchor
                    </Button>
                  ) : null}
                </div>
              </div>

              <form
                onSubmit={handleApplyAuditRange}
                {...stylex.props(styles.rangeControlsRow)}
              >
                <div {...stylex.props(styles.rangeInputWrap)}>
                  <label
                    htmlFor={auditFromSeqId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>From Seq</span>
                    <input
                      id={auditFromSeqId}
                      type="number"
                      min={1}
                      value={fromSeqInput}
                      onChange={(e) => setFromSeqInput(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                </div>
                <div {...stylex.props(styles.rangeInputWrap)}>
                  <label
                    htmlFor={auditToSeqId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>To Seq</span>
                    <input
                      id={auditToSeqId}
                      type="number"
                      min={0}
                      placeholder="latest"
                      value={toSeqInput}
                      onChange={(e) => setToSeqInput(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                </div>
                <div {...stylex.props(styles.buttonRow)}>
                  <Button type="submit" compact disabled={!activeTenantId}>
                    Apply Range
                  </Button>
                  <Button
                    compact
                    variant={
                      auditRangeMode === "latest" ? "primary" : "secondary"
                    }
                    disabled={!activeTenantId}
                    onClick={() => handleShiftAuditRange("latest")}
                  >
                    Latest
                  </Button>
                  <Button
                    compact
                    disabled={!activeTenantId}
                    onClick={() => handleShiftAuditRange("prev")}
                  >
                    Previous 100
                  </Button>
                  <Button
                    compact
                    disabled={!activeTenantId}
                    onClick={() => handleShiftAuditRange("next")}
                  >
                    Next 100
                  </Button>
                </div>
              </form>

              {auditEntriesQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    auditEntriesQuery.error instanceof Error
                      ? auditEntriesQuery.error.message
                      : "Failed to load audit ledger entries."
                  }
                />
              ) : null}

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
                            {(entry.seal?.entryHash ?? "").slice(0, 18)}...
                          </td>
                          <td {...stylex.props(styles.td)}>
                            <Button
                              compact
                              disabled={!activeTenantId}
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

              {anchorsQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    anchorsQuery.error instanceof Error
                      ? anchorsQuery.error.message
                      : "Failed to load WORM Merkle anchors."
                  }
                />
              ) : null}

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

              {visibleProof ? (
                <div {...stylex.props(styles.proofBox)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>
                      RFC-6962 Inclusion Proof (Seq #
                      {String(visibleProof.tenantSeq)},{" "}
                      {tenantNameById(activeTenantId)})
                    </strong>
                    <StatusBadge
                      tone={
                        visibleProof.proofVerified &&
                        visibleProof.wormObjectVerified
                          ? "healthy"
                          : "critical"
                      }
                    >
                      {visibleProof.proofVerified &&
                      visibleProof.wormObjectVerified
                        ? "Root + WORM Verified"
                        : "Verification Mismatch"}
                    </StatusBadge>
                  </div>
                  <div {...stylex.props(styles.mono)}>
                    Leaf (0x00 || entry_hash): {visibleProof.leafHashSha256}
                  </div>
                  {visibleProof.proofPath.map((step, idx) => (
                    <div key={idx} {...stylex.props(styles.mono)}>
                      Level {idx + 1} (0x01,{" "}
                      {step.siblingIsLeft ? "left sibling" : "right sibling"}):{" "}
                      {step.siblingHashSha256}
                    </div>
                  ))}
                  <div {...stylex.props(styles.mono)}>
                    Transit Sig:{" "}
                    {visibleProof.anchor?.openbaoTransitSig ?? "n/a"}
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
                  Signed TMF635 Usage &amp; SLA Statements ({statements.length}
                  {totalStatementsCount > statements.length
                    ? ` of ${totalStatementsCount}`
                    : ""}
                  )
                </h2>
                <StatusBadge tone="healthy">OpenBao Transit HMAC</StatusBadge>
              </div>

              {usageStatementsQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    usageStatementsQuery.error instanceof Error
                      ? usageStatementsQuery.error.message
                      : "Failed to load usage statements."
                  }
                />
              ) : null}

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
                      const stmtKey = statementVerificationKey(
                        activeTenantId,
                        stmt,
                      )
                      const isVerified = verifiedStatementKeys.has(stmtKey)
                      const isSelected =
                        inspectedStatement &&
                        statementVerificationKey(
                          activeTenantId,
                          inspectedStatement,
                        ) === stmtKey
                      const verifyText = isVerified
                        ? "HMAC Verified"
                        : "Verify HMAC"
                      return (
                        <tr
                          key={stmtKey}
                          onClick={() => setSelectedStatementKey(stmtKey)}
                          {...stylex.props(
                            styles.tr,
                            isSelected && styles.trSelected,
                          )}
                        >
                          <td {...stylex.props(styles.td)}>
                            <strong>{stmt.billingPeriod}</strong>
                            <div {...stylex.props(styles.mono)}>
                              rev {String(statementRevisionOf(stmt))}
                            </div>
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
                                disabled={!activeTenantId}
                                aria-label={`${verifyText} for ${stmt.billingPeriod} rev ${String(statementRevisionOf(stmt))}`}
                                onClick={(e) => {
                                  e.stopPropagation()
                                  void handleVerifyStatement(stmt)
                                }}
                              >
                                {verifyText}
                              </Button>
                              <Button
                                compact
                                disabled={!activeTenantId}
                                aria-label={`Export CSV for ${stmt.billingPeriod} rev ${String(statementRevisionOf(stmt))}`}
                                onClick={(e) => {
                                  e.stopPropagation()
                                  handleExportStatementCsv(stmt)
                                }}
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

              {usageStatementsQuery.hasNextPage ? (
                <div>
                  <Button
                    compact
                    disabled={usageStatementsQuery.isFetchingNextPage}
                    onClick={() => void usageStatementsQuery.fetchNextPage()}
                  >
                    {usageStatementsQuery.isFetchingNextPage
                      ? "Loading Older Statements..."
                      : "Load Older Statements"}
                  </Button>
                </div>
              ) : null}

              {inspectedStatement ? (
                <>
                  <div {...stylex.props(styles.metricGrid)}>
                    <div {...stylex.props(styles.metricCell)}>
                      <span {...stylex.props(styles.metricLabel)}>
                        Active Subject Seats
                      </span>
                      <span {...stylex.props(styles.metricValue)}>
                        {String(inspectedStatement.activeSubjectSeats)}
                      </span>
                    </div>
                    <div {...stylex.props(styles.metricCell)}>
                      <span {...stylex.props(styles.metricLabel)}>
                        SLA Breached Minutes
                      </span>
                      <span {...stylex.props(styles.metricValue)}>
                        {String(inspectedStatement.slaBreachedMinutesTotal)}m
                      </span>
                    </div>
                    <div {...stylex.props(styles.metricCell)}>
                      <span {...stylex.props(styles.metricLabel)}>
                        Autonomous Agent Runs
                      </span>
                      <span {...stylex.props(styles.metricValue)}>
                        {String(
                          inspectedStatement.agentTier2Tier3AutonomousCount,
                        )}
                      </span>
                    </div>
                    <div {...stylex.props(styles.metricCell)}>
                      <span {...stylex.props(styles.metricLabel)}>
                        Total Agent Runs
                      </span>
                      <span {...stylex.props(styles.metricValue)}>
                        {String(inspectedStatement.agentExecutionsTotal)}
                      </span>
                    </div>
                    <div {...stylex.props(styles.metricCell)}>
                      <span {...stylex.props(styles.metricLabel)}>
                        Discovered SID Nodes
                      </span>
                      <span {...stylex.props(styles.metricValue)}>
                        {String(inspectedStatement.discoveredSidResourcesCount)}
                      </span>
                    </div>
                  </div>
                  <div {...stylex.props(styles.proofBox)}>
                    <div {...stylex.props(styles.mono)}>
                      Period: {inspectedStatement.billingPeriod} | Revision:{" "}
                      {String(statementRevisionOf(inspectedStatement))}
                    </div>
                    <div {...stylex.props(styles.mono)}>
                      JCS SHA-256: {inspectedStatement.jcsStatementSha256}
                    </div>
                    <div {...stylex.props(styles.mono)}>
                      OpenBao HMAC: {inspectedStatement.openbaoTransitHmac}
                    </div>
                  </div>
                </>
              ) : null}

              {visibleCsvPreview ? (
                <div {...stylex.props(styles.proofBox)}>
                  <strong>Signed RFC-4180 CSV Export</strong>
                  <div {...stylex.props(styles.mono)}>{visibleCsvPreview}</div>
                </div>
              ) : null}
            </section>

            {isMsp ? (
              <section {...stylex.props(styles.card)}>
                <h2 {...stylex.props(styles.heading)}>
                  Generate Billing Period Statement
                </h2>
                <form
                  onSubmit={handleGenerateStatementSubmit}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={billingPeriodInputId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Billing Period (YYYY-MM UTC)</span>
                    <input
                      id={billingPeriodInputId}
                      type="text"
                      required
                      pattern="^[0-9]{4}-(0[1-9]|1[0-2])$"
                      placeholder={currentUtcBillingPeriod()}
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={billingPeriodInput}
                      onChange={(e) => {
                        setBillingPeriodInput(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={!activeTenantId || generatingStatement}
                    >
                      {generatingStatement
                        ? "Generating..."
                        : "Generate Signed Statement"}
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

                {scimTokensQuery.isError ? (
                  <InlineAlert
                    tone="error"
                    message={
                      scimTokensQuery.error instanceof Error
                        ? scimTokensQuery.error.message
                        : "Failed to load SCIM tokens."
                    }
                  />
                ) : null}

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
                        disabled={!activeTenantId}
                        aria-label={`Revoke Token ${tok.description}`}
                        onClick={() => void handleRevokeScimToken(tok.id)}
                      >
                        Revoke Token
                      </Button>
                    </div>
                    <div {...stylex.props(styles.mono)}>
                      Prefix: {tok.tokenPrefix}... (SHA-256 stored)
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
                      onChange={(e) => {
                        setScimTokenDesc(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={!activeTenantId}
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

                {scimMappingsQuery.isError ? (
                  <InlineAlert
                    tone="error"
                    message={
                      scimMappingsQuery.error instanceof Error
                        ? scimMappingsQuery.error.message
                        : "Failed to load SCIM mappings."
                    }
                  />
                ) : null}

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
                          disabled={!activeTenantId}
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
                      onChange={(e) => {
                        setScimGroupKey(e.target.value)
                        setFormDirty(true)
                      }}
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
                      onChange={(e) => {
                        setScimRelation(e.target.value)
                        setFormDirty(true)
                      }}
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
                      disabled={!activeTenantId}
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
                    <span>Restricted Tenant</span>
                    <select
                      id={jitTenantId}
                      value={jitTargetTenant}
                      onChange={(e) => {
                        setJitTargetTenant(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    >
                      <option value="">
                        Select restricted tenant explicitly
                      </option>
                      {authorizedTenants.map((t) => (
                        <option key={t.id} value={t.id}>
                          {t.displayName} (
                          {t.autonomyGovernance?.requireJitForMsp
                            ? "JIT Lockbox Required"
                            : "Standard"}
                          )
                        </option>
                      ))}
                    </select>
                  </label>
                  <label
                    htmlFor={jitTicketId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Active Incident Display Key</span>
                    <input
                      id={jitTicketId}
                      type="text"
                      required
                      placeholder="ND-SEC-881"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={jitTicket}
                      onChange={(e) => {
                        setJitTicket(e.target.value)
                        setFormDirty(true)
                      }}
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
                      required
                      placeholder="Document incident scope and access justification"
                      value={jitJustification}
                      onChange={(e) => {
                        setJitJustification(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div {...stylex.props(styles.buttonRow)}>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={
                        !jitTargetTenant.trim() ||
                        !jitTicket.trim() ||
                        !jitJustification.trim()
                      }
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

                {subjectsQuery.isError ? (
                  <InlineAlert
                    tone="error"
                    message={
                      subjectsQuery.error instanceof Error
                        ? subjectsQuery.error.message
                        : "Failed to resolve tenant subjects."
                    }
                  />
                ) : null}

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
                  <span>GDPR Art. 17 Request Reference (Required)</span>
                  <span id={gdprRefHintId} {...stylex.props(styles.metaText)}>
                    Enter an authorized privacy ticket or legal request
                    reference before initiating irreversible subject erasure.
                  </span>
                  <input
                    id={gdprRefId}
                    type="text"
                    required
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    aria-describedby={gdprRefHintId}
                    placeholder="e.g. GDPR-ART17-2026-041"
                    value={gdprRef}
                    onChange={(e) => {
                      setGdprRef(e.target.value)
                      setFormDirty(true)
                    }}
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
                          disabled={
                            !activeTenantId ||
                            !gdprRef.trim() ||
                            erasurePendingSubjectId !== null
                          }
                          aria-label={`Shred Subject DEK for ${sub.displayName}`}
                          onClick={() =>
                            setPendingErasureSubject({
                              tenantId: activeTenantId,
                              subjectPseudonymId: sub.subjectPseudonymId,
                              displayName: sub.displayName,
                              email: sub.email,
                            })
                          }
                        >
                          {erasurePendingSubjectId === sub.subjectPseudonymId
                            ? "Processing Erasure..."
                            : "Shred Subject DEK"}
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

      <ModalDialog
        open={pendingErasureSubject !== null}
        onClose={() => {
          if (erasurePendingSubjectId === null) {
            setPendingErasureSubject(null)
          }
        }}
        title="Confirm Irreversible GDPR Art. 17 Erasure"
        allowBackdropDismiss={false}
      >
        {pendingErasureSubject ? (
          <div {...stylex.props(styles.formStack)}>
            <p {...stylex.props(styles.metaText)}>
              Crypto-shredding permanently destroys the per-subject DEK unless a
              NIS2 forensic hold defers execution. Verify the target pseudonym
              and request reference carefully.
            </p>
            <div {...stylex.props(styles.proofBox)}>
              <div {...stylex.props(styles.mono)}>
                Tenant: {tenantNameById(pendingErasureSubject.tenantId)} (
                {pendingErasureSubject.tenantId})
              </div>
              <div {...stylex.props(styles.mono)}>
                Subject: {pendingErasureSubject.displayName}
              </div>
              <div {...stylex.props(styles.mono)}>
                Target Pseudonym: {pendingErasureSubject.subjectPseudonymId}
              </div>
              <div {...stylex.props(styles.mono)}>
                GDPR Reference: {gdprRef.trim()}
              </div>
            </div>
            <div {...stylex.props(styles.buttonRow)}>
              <Button
                data-autofocus="true"
                disabled={erasurePendingSubjectId !== null}
                onClick={() => setPendingErasureSubject(null)}
              >
                Cancel
              </Button>
              <Button
                variant="danger"
                disabled={erasurePendingSubjectId !== null || !gdprRef.trim()}
                onClick={() => void handleConfirmErasePii()}
              >
                {erasurePendingSubjectId !== null
                  ? "Submitting Erasure..."
                  : "Confirm Irreversible Erasure"}
              </Button>
            </div>
          </div>
        ) : null}
      </ModalDialog>

      <ModalDialog
        open={pendingNewRevisionPeriod !== null}
        onClose={() => {
          if (!generatingStatement) setPendingNewRevisionPeriod(null)
        }}
        title="Create New Usage Statement Revision?"
        allowBackdropDismiss={false}
      >
        {pendingNewRevisionPeriod ? (
          <div {...stylex.props(styles.formStack)}>
            <p {...stylex.props(styles.metaText)}>
              A signed TMF635 statement already exists for{" "}
              <strong>{pendingNewRevisionPeriod.billingPeriod}</strong> (latest
              revision rev {String(pendingNewRevisionPeriod.existingRevision)}).
              Proceeding will append a new immutable revision (
              <code>allow_new_revision=true</code>) and clear prior HMAC
              verification indicators for this period until re-verified.
            </p>
            <div {...stylex.props(styles.buttonRow)}>
              <Button
                data-autofocus="true"
                disabled={generatingStatement}
                onClick={() => setPendingNewRevisionPeriod(null)}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                disabled={generatingStatement}
                onClick={() =>
                  void executeGenerateStatement(
                    pendingNewRevisionPeriod.billingPeriod,
                    true,
                  )
                }
              >
                {generatingStatement
                  ? "Creating Revision..."
                  : "Create New Revision"}
              </Button>
            </div>
          </div>
        ) : null}
      </ModalDialog>

      <ModalDialog
        open={pendingTenantSwitch !== null}
        onClose={() => setPendingTenantSwitch(null)}
        title="Discard Unsaved Governance Drafts?"
        allowBackdropDismiss={false}
      >
        <p {...stylex.props(styles.metaText)}>
          You have unsaved governance form changes for{" "}
          {tenantNameById(activeTenantId)}. Switching Target Tenant to{" "}
          {tenantNameById(pendingTenantSwitch ?? "")} will discard those drafts
          and clear tenant-scoped verification proofs.
        </p>
        <div {...stylex.props(styles.buttonRow)}>
          <Button
            data-autofocus="true"
            onClick={() => setPendingTenantSwitch(null)}
          >
            Keep Editing
          </Button>
          <Button variant="danger" onClick={confirmTargetTenantSwitch}>
            Discard Drafts &amp; Switch
          </Button>
        </div>
      </ModalDialog>
    </div>
  )
}
