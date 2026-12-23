import {
  DEMO_IDS,
  type GetMerkleProofResponse,
  JitGrantState,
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
import React, { useId, useState } from "react"

import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import {
  purgeTenantScopeFromClient,
  refreshCollectionsFromStream,
  runWithResilientRpc,
} from "../runtime/openmsp_data"

type GovernanceTab = "audit" | "jit" | "gdpr"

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
})

export function GovernanceAuditWorkspace(props: {
  readonly initialTab?: GovernanceTab
}) {
  const queryClient = useQueryClient()
  const { persona, selectedTenantId, setSelectedTenantId } = useShellContext()
  const effectiveTenantId =
    selectedTenantId !== "ALL"
      ? selectedTenantId
      : (persona.boundTenantId ?? DEMO_IDS.tenantFjordBank)

  const tabPrefix = useId()
  const ledgerCaptionId = useId()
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
  const [jitTargetTenant, setJitTargetTenant] = useState<string>(
    DEMO_IDS.tenantNordicDefense,
  )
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

  const auditEntriesQuery = useQuery({
    queryKey: ["gov-audit-entries", persona.actorId, effectiveTenantId],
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
    queryFn: () =>
      runWithResilientRpc("AuditService.ListMerkleAnchors", (c, signal) =>
        c.audit.listMerkleAnchors({ tenantId: effectiveTenantId }, { signal }),
      ),
  })

  const isMsp = persona.role === "msp_operator"

  const subjectsQuery = useQuery({
    queryKey: [
      "gov-subjects",
      persona.actorId,
      effectiveTenantId,
      lookupEmail,
    ],
    enabled: isMsp,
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
  const subjects = subjectsQuery.data?.subjects ?? []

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
          ariaLabel="Governance, audit, and privacy sections"
          idPrefix={tabPrefix}
          activeTab={isMsp ? activeTab : "audit"}
          onSelectTab={setActiveTab}
          tabs={
            isMsp
              ? [
                  {
                    id: "audit",
                    label: "Audit & WORM Merkle Proofs",
                    count: anchors.length,
                  },
                  {
                    id: "jit",
                    label: "JIT Lockbox & Elevation",
                  },
                  {
                    id: "gdpr",
                    label: "GDPR Subject Privacy",
                    count: subjects.length,
                  },
                ]
              : [
                  {
                    id: "audit",
                    label: "Audit & WORM Merkle Proofs",
                    count: anchors.length,
                  },
                ]
          }
        />

        <TabPanel
          idPrefix={tabPrefix}
          tabId="audit"
          activeTab={isMsp ? activeTab : "audit"}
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

        <TabPanel idPrefix={tabPrefix} tabId="jit" activeTab={activeTab}>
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
                  <Button type="submit" variant="primary">
                    Request 30m JIT Elevation
                  </Button>
                  <Button
                    variant="danger"
                    onClick={() => void handleRevokeJit()}
                  >
                    Revoke JIT &amp; Evict RAM Scope
                  </Button>
                </div>
              </form>
            </section>
          </div>
        </TabPanel>

        <TabPanel idPrefix={tabPrefix} tabId="gdpr" activeTab={activeTab}>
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
      </main>
    </div>
  )
}
