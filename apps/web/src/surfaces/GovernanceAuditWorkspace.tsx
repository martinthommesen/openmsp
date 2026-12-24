import { isMspRole } from "../runtime/persona"
import { type GetMerkleProofResponse } from "@openmsp/rpc-contracts"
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
import { useQuery, useQueryClient } from "@tanstack/react-query"
import React, { useEffect, useId, useMemo, useRef, useState } from "react"

import { ui } from "../components/workspace.styles"
import {
  TenantWorkspace,
  WorkspaceHeading,
  type TenantScope,
  useTenantSwitch,
  useDraft,
} from "../components/TenantWorkspace"
import { UsageStatements, useUsageHistory } from "../components/UsageStatements"
import { PeerAccessRequests } from "../components/PeerAccessRequests"
import { JitAccessForm } from "../components/JitAccessForm"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { useShellContext } from "../router"
import { listAuditLedger, runWithResilientRpc } from "../runtime/openmsp_data"

export type GovernanceTab = "audit" | "metering" | "scim" | "jit" | "gdpr"

const AUDIT_PAGE_WINDOW = 100n
const styles = stylex.create({
  buttonRow: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  rangeInputWrap: {
    width: "7.5rem",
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
})

export function GovernanceAuditWorkspace(props: {
  readonly initialTab?: GovernanceTab
}) {
  return (
    <TenantWorkspace>
      {(scope) => <GovernanceAuditEditor {...props} scope={scope} />}
    </TenantWorkspace>
  )
}

function GovernanceAuditEditor(
  props: { readonly scope: TenantScope } & {
    readonly initialTab?: GovernanceTab
  },
) {
  const { activeTenantId } = props.scope
  const queryClient = useQueryClient()
  const { persona, authorizedTenants } = useShellContext()

  const tabPrefix = useId()
  const ledgerCaptionId = useId()
  const auditFromSeqId = useId()
  const auditToSeqId = useId()
  const scimDescInputId = useId()
  const scimGroupKeyInputId = useId()
  const scimRelationSelectId = useId()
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

  const [scimTokenDesc, setScimTokenDesc] = useState(
    "Okta Workforce SCIM 2.0 Directory Sync",
  )
  const [issuedPlaintextScimToken, setIssuedPlaintextScimToken] = useState<
    string | null
  >(null)
  const [scimGroupKey, setScimGroupKey] = useState("SecOps-Tenant-Admins")
  const [scimRelation, setScimRelation] = useState("client_admin")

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

  const statementDraft = useDraft()
  const tokenDraft = useDraft()
  const mappingDraft = useDraft()
  const [jitDirty, setJitDirty] = useState(false)
  const erasureDraft = useDraft()
  const erasures = useCommandAttempts(activeTenantId)
  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "warning" | "error" | "healthy"
    readonly message: string
  } | null>(null)

  const isMsp = isMspRole(persona.role)
  const canManageScim = isMsp || persona.role === "client_admin"

  const auditRangeKey =
    auditRangeMode === "latest"
      ? "latest"
      : `${String(appliedFromSeq)}..${String(appliedToSeq)}`

  const activeTenantRef = useRef(activeTenantId)
  const auditRangeKeyRef = useRef(auditRangeKey)
  auditRangeKeyRef.current = auditRangeKey
  const proofReqSeqRef = useRef(0)
  useEffect(() => {
    activeTenantRef.current = activeTenantId
    return () => {
      activeTenantRef.current = ""
    }
  }, [activeTenantId])

  useEffect(() => {
    setActiveProofState(null)
    proofReqSeqRef.current += 1
  }, [auditRangeKey, persona.actorId])

  useEffect(() => {
    setIssuedPlaintextScimToken(null)
  }, [activeTenantId, activeTab, persona.actorId])

  const { requestTargetTenantChange, requestHeaderTenantChange, switchDialog } =
    useTenantSwitch(
      props.scope,
      statementDraft.dirty ||
        tokenDraft.dirty ||
        mappingDraft.dirty ||
        jitDirty ||
        erasureDraft.dirty,
      "Governance",
    )

  const latest = auditRangeMode === "latest"
  const auditEntriesQuery = useQuery({
    queryKey: [
      "gov-audit-entries",
      persona.actorId,
      persona.role,
      activeTenantId,
      auditRangeKey,
      Number(AUDIT_PAGE_WINDOW),
    ],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal }) =>
      listAuditLedger(
        {
          tenantId: activeTenantId,
          fromSeq: latest ? 0n : appliedFromSeq,
          toSeq: latest ? 0n : appliedToSeq,
          descending: latest,
          pageSize: Number(AUDIT_PAGE_WINDOW),
        },
        signal,
      ),
  })

  const anchorsQuery = useQuery({
    queryKey: [
      "gov-merkle-anchors",
      persona.actorId,
      persona.role,
      activeTenantId,
    ],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "AuditService.ListMerkleAnchors",
        (c, rpcSignal) =>
          c.audit.listMerkleAnchors(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const usage = useUsageHistory(activeTenantId)

  const scimTokensQuery = useQuery({
    queryKey: [
      "gov-scim-tokens",
      persona.actorId,
      persona.role,
      activeTenantId,
    ],
    enabled: canManageScim && Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "PartyService.ListScimTokens",
        (c, rpcSignal) =>
          c.party.listScimTokens(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const scimMappingsQuery = useQuery({
    queryKey: [
      "gov-scim-mappings",
      persona.actorId,
      persona.role,
      activeTenantId,
    ],
    enabled: canManageScim && Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "PartyService.ListScimGroupRoleMappings",
        (c, rpcSignal) =>
          c.party.listScimGroupRoleMappings(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const subjectsQuery = useQuery({
    queryKey: ["gov-subjects", persona.actorId, activeTenantId, lookupEmail],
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
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const entries = useMemo(() => {
    const page = auditEntriesQuery.data?.entries ?? []
    return latest ? page.toReversed() : page
  }, [auditEntriesQuery.data, latest])
  const highestObservedSeq = auditEntriesQuery.data?.headSeq ?? 0n
  const firstVisible = entries[0]?.seal?.tenantSeq ?? appliedFromSeq
  const lastVisible = entries.at(-1)?.seal?.tenantSeq ?? 0n

  const anchors = activeTenantId ? (anchorsQuery.data?.anchors ?? []) : []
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
      count: usage.total,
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

  const applyWindow = (from: bigint, to: bigint) => {
    setAuditRangeMode("range")
    setAppliedFromSeq(from)
    setAppliedToSeq(to)
    setFromSeqInput(String(from))
    setToSeqInput(String(to))
  }

  const handleApplyAuditRange = (e: React.FormEvent) => {
    e.preventDefault()
    const max = 9223372036854775807n
    const parse = (value: string) =>
      /^\d{1,19}$/.test(value) ? BigInt(value) : -1n
    const from = parse(fromSeqInput)
    const to = toSeqInput ? parse(toSeqInput) : 0n
    if (
      from < 1n ||
      from > max ||
      to < 0n ||
      to > max ||
      (to !== 0n && to < from)
    ) {
      setBanner({
        tone: "error",
        message: "Enter a valid sequence range starting at 1 or higher.",
      })
      return
    }
    const end = from + AUDIT_PAGE_WINDOW - 1n
    applyWindow(from, to > 0n && to < end ? to : end > max ? max : end)
  }

  const handleShiftAuditRange = (direction: "prev" | "next" | "latest") => {
    if (direction === "latest") {
      setAuditRangeMode("latest")
      if (latest) void auditEntriesQuery.refetch()
    } else if (direction === "prev") {
      applyWindow(
        firstVisible > AUDIT_PAGE_WINDOW
          ? firstVisible - AUDIT_PAGE_WINDOW
          : 1n,
        firstVisible - 1n,
      )
    } else {
      const end = lastVisible + AUDIT_PAGE_WINDOW
      applyWindow(
        lastVisible + 1n,
        end > highestObservedSeq ? highestObservedSeq : end,
      )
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
        res.chainIntact && res.openbaoHmacsVerified && res.wormAnchorsVerified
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
      setStatusMsg(
        `Loaded RFC-6962 inclusion proof for sequence ${String(seq)}`,
      )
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
      tokenDraft.saved()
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
      mappingDraft.saved()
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
      const res = await erasures.run(
        target.subjectPseudonymId,
        {
          tenantId: target.tenantId,
          subjectPseudonymId: target.subjectPseudonymId,
          gdprRequestReference: trimmedRef,
        },
        (body, signal) =>
          runWithResilientRpc(
            "PartyService.EraseSubjectPii",
            (c, rpcSignal) => c.party.eraseSubjectPii(body, { signal: rpcSignal }),
            { signal },
          ),
      )
      if (!res) return
      erasureDraft.saved()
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
      const msg = err instanceof Error ? err.message : "GDPR erasure rejected"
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

  const tenantNameById = (id: string) =>
    authorizedTenants.find((t) => t.id === id)?.displayName ??
    (id || "Aggregate Read-Only")

  return (
    <div {...stylex.props(ui.page)}>
      <LiveStatusRegion message={statusMsg} />
      <OperatorShellHeader
        onTenantChange={requestHeaderTenantChange}
        onBannerMessage={(msg) => setBanner(msg)}
      />

      <main {...stylex.props(ui.main)}>
        {banner ? (
          <InlineAlert
            tone={banner.tone}
            message={banner.message}
            onDismiss={() => setBanner(null)}
          />
        ) : null}

        {safeActiveTab === "jit" ? (
          <h1 {...stylex.props(ui.title)}>Governance &amp; Audit</h1>
        ) : (
          <WorkspaceHeading
            title="Governance & Audit"
            scope={props.scope}
            onTargetChange={requestTargetTenantChange}
          />
        )}

        {!activeTenantId && safeActiveTab !== "jit" ? (
          <InlineAlert
            tone="info"
            message="Choose a target tenant to inspect audit history, billing statements, SCIM provisioning or GDPR records."
          />
        ) : null}

        <TabBar<GovernanceTab>
          ariaLabel="Governance, audit, metering, SCIM, and privacy sections"
          idPrefix={tabPrefix}
          activeTab={safeActiveTab}
          onSelectTab={setActiveTab}
          tabs={availableTabs}
        />

        <TabPanel idPrefix={tabPrefix} tabId="audit" activeTab={safeActiveTab}>
          <div {...stylex.props(ui.columns)}>
            <section {...stylex.props(ui.panel)}>
              <div {...stylex.props(ui.panelHeader)}>
                <h2 {...stylex.props(ui.heading)}>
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
                {...stylex.props(ui.fieldRow)}
              >
                <div {...stylex.props(styles.rangeInputWrap)}>
                  <label htmlFor={auditFromSeqId} {...stylex.props(ui.label)}>
                    <span>From Seq</span>
                    <input
                      id={auditFromSeqId}
                      name="fromSeq"
                      required
                      type="number"
                      min={1}
                      value={fromSeqInput}
                      onChange={(e) => setFromSeqInput(e.target.value)}
                      {...stylex.props(ui.field, ui.full)}
                    />
                  </label>
                </div>
                <div {...stylex.props(styles.rangeInputWrap)}>
                  <label htmlFor={auditToSeqId} {...stylex.props(ui.label)}>
                    <span>To Seq</span>
                    <input
                      id={auditToSeqId}
                      name="toSeq"
                      type="number"
                      min={0}
                      placeholder="latest"
                      value={toSeqInput}
                      onChange={(e) => setToSeqInput(e.target.value)}
                      {...stylex.props(ui.field, ui.full)}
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
                    disabled={
                      !activeTenantId ||
                      auditEntriesQuery.isPending ||
                      firstVisible <= 1n
                    }
                    onClick={() => handleShiftAuditRange("prev")}
                  >
                    Previous 100
                  </Button>
                  <Button
                    compact
                    disabled={
                      !activeTenantId ||
                      auditEntriesQuery.isPending ||
                      lastVisible === 0n ||
                      lastVisible >= highestObservedSeq
                    }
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
                <table {...stylex.props(ui.table)}>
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
                        <tr key={String(seq)} {...stylex.props(ui.tableRow)}>
                          <td {...stylex.props(ui.cell)}>#{String(seq)}</td>
                          <td {...stylex.props(ui.cell)}>
                            {entry.seal?.action}
                          </td>
                          <td {...stylex.props(ui.cell, ui.mono)}>
                            {(entry.seal?.entryHash ?? "").slice(0, 18)}...
                          </td>
                          <td {...stylex.props(ui.cell)}>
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

            <section {...stylex.props(ui.panel)}>
              <div {...stylex.props(ui.panelHeader)}>
                <h2 {...stylex.props(ui.heading)}>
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
                <div key={String(a.id)} {...stylex.props(ui.listItem)}>
                  <div {...stylex.props(ui.rowBetween)}>
                    <strong>
                      Anchor #{String(a.id)} (seq {String(a.fromSeq)}..
                      {String(a.toSeq)})
                    </strong>
                    <StatusBadge tone="accent">WORM Locked</StatusBadge>
                  </div>
                  <div {...stylex.props(ui.mono)}>
                    Root: {a.merkleRootSha256}
                  </div>
                  <div {...stylex.props(ui.mono)}>{a.wormObjectUri}</div>
                </div>
              ))}

              {visibleProof ? (
                <div {...stylex.props(styles.proofBox)}>
                  <div {...stylex.props(ui.rowBetween)}>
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
                  <div {...stylex.props(ui.mono)}>
                    Leaf (0x00 || entry_hash): {visibleProof.leafHashSha256}
                  </div>
                  {visibleProof.proofPath.map((step, idx) => (
                    <div key={idx} {...stylex.props(ui.mono)}>
                      Level {idx + 1} (0x01,{" "}
                      {step.siblingIsLeft ? "left sibling" : "right sibling"}):{" "}
                      {step.siblingHashSha256}
                    </div>
                  ))}
                  <div {...stylex.props(ui.mono)}>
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
          <UsageStatements
            history={usage}
            tenantId={activeTenantId}
            tenantName={tenantNameById(activeTenantId)}
            draft={statementDraft}
          />
        </TabPanel>

        {canManageScim ? (
          <TabPanel idPrefix={tabPrefix} tabId="scim" activeTab={safeActiveTab}>
            <div {...stylex.props(ui.columns)}>
              <section {...stylex.props(ui.panel)}>
                <div {...stylex.props(ui.panelHeader)}>
                  <h2 {...stylex.props(ui.heading)}>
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
                    <div {...stylex.props(ui.rowBetween)}>
                      <strong>One-Time SCIM 2.0 Bearer Secret</strong>
                      <Button
                        compact
                        onClick={() => setIssuedPlaintextScimToken(null)}
                      >
                        Clear Secret
                      </Button>
                    </div>
                    <div {...stylex.props(ui.mono)}>
                      {issuedPlaintextScimToken}
                    </div>
                  </div>
                ) : null}

                {scimTokens.map((tok) => (
                  <div key={tok.id} {...stylex.props(ui.listItem)}>
                    <div {...stylex.props(ui.rowBetween)}>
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
                    <div {...stylex.props(ui.mono)}>
                      Prefix: {tok.tokenPrefix}... (SHA-256 stored)
                    </div>
                  </div>
                ))}

                <form
                  onChange={tokenDraft.edit}
                  onSubmit={handleCreateScimToken}
                  {...stylex.props(ui.formStack)}
                >
                  <label htmlFor={scimDescInputId} {...stylex.props(ui.label)}>
                    <span>IdP Directory Connector Label</span>
                    <input
                      id={scimDescInputId}
                      type="text"
                      required
                      value={scimTokenDesc}
                      onChange={(e) => {
                        setScimTokenDesc(e.target.value)
                      }}
                      {...stylex.props(ui.field, ui.full)}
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

              <section {...stylex.props(ui.panel)}>
                <div {...stylex.props(ui.panelHeader)}>
                  <h2 {...stylex.props(ui.heading)}>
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
                  <div key={m.id} {...stylex.props(ui.listItem)}>
                    <div {...stylex.props(ui.rowBetween)}>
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
                  onChange={mappingDraft.edit}
                  onSubmit={handleUpsertScimMapping}
                  {...stylex.props(ui.formStack)}
                >
                  <label
                    htmlFor={scimGroupKeyInputId}
                    {...stylex.props(ui.label)}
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
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    />
                  </label>
                  <label
                    htmlFor={scimRelationSelectId}
                    {...stylex.props(ui.label)}
                  >
                    <span>Target Tenant SpiceDB Relation</span>
                    <select
                      id={scimRelationSelectId}
                      value={scimRelation}
                      onChange={(e) => {
                        setScimRelation(e.target.value)
                      }}
                      {...stylex.props(ui.field, ui.full)}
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
            <div {...stylex.props(ui.columns)}>
              <section {...stylex.props(ui.panel)}>
                <h2 {...stylex.props(ui.heading)}>Temporary access</h2>
                <JitAccessForm
                  onDirty={setJitDirty}
                  onResult={({ message, active }) => {
                    setStatusMsg(message)
                    setBanner({ tone: active ? "healthy" : "info", message })
                  }}
                />
              </section>
              {safeActiveTab === "jit" && (
                <PeerAccessRequests
                  tenantId={props.scope.isAggregateScope ? "" : activeTenantId}
                  onResult={(message) => {
                    setStatusMsg(message)
                    setBanner({ tone: "healthy", message })
                  }}
                />
              )}
            </div>
          </TabPanel>
        ) : null}

        {isMsp ? (
          <TabPanel idPrefix={tabPrefix} tabId="gdpr" activeTab={safeActiveTab}>
            <div {...stylex.props(ui.columns)}>
              <section {...stylex.props(ui.panel)}>
                <div {...stylex.props(ui.panelHeader)}>
                  <h2 {...stylex.props(ui.heading)}>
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
                  <label htmlFor={emailLookupId} {...stylex.props(ui.label)}>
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
                      {...stylex.props(ui.field, ui.full)}
                    />
                  </label>
                </search>

                <label htmlFor={gdprRefId} {...stylex.props(ui.label)}>
                  <span>GDPR Art. 17 Request Reference (Required)</span>
                  <span id={gdprRefHintId} {...stylex.props(ui.meta)}>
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
                      erasureDraft.edit()
                    }}
                    {...stylex.props(ui.field, ui.full)}
                  />
                </label>

                {subjects.map((sub) => (
                  <div
                    key={sub.subjectPseudonymId}
                    {...stylex.props(ui.listItem)}
                  >
                    <div {...stylex.props(ui.rowBetween)}>
                      <strong>{sub.displayName}</strong>
                      <StatusBadge
                        tone={sub.isShredded ? "critical" : "healthy"}
                      >
                        {sub.isShredded ? "DEK Shredded" : "Encrypted Vault"}
                      </StatusBadge>
                    </div>
                    <div {...stylex.props(ui.mono)}>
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
          <div {...stylex.props(ui.formStack)}>
            <p {...stylex.props(ui.meta)}>
              Crypto-shredding permanently destroys the per-subject DEK unless a
              NIS2 forensic hold defers execution. Verify the target pseudonym
              and request reference carefully.
            </p>
            <div {...stylex.props(styles.proofBox)}>
              <div {...stylex.props(ui.mono)}>
                Tenant: {tenantNameById(pendingErasureSubject.tenantId)} (
                {pendingErasureSubject.tenantId})
              </div>
              <div {...stylex.props(ui.mono)}>
                Subject: {pendingErasureSubject.displayName}
              </div>
              <div {...stylex.props(ui.mono)}>
                Target Pseudonym: {pendingErasureSubject.subjectPseudonymId}
              </div>
              <div {...stylex.props(ui.mono)}>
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

      {switchDialog}
    </div>
  )
}
