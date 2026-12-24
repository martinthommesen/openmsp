import {
  AssertionKind,
  FreshnessPolicy,
  SidEntityLayer,
} from "@openmsp/rpc-contracts"
import {
  Button,
  InlineAlert,
  LiveStatusRegion,
  ModalDialog,
  ResponsiveTableRegion,
  SortableTh,
  StatusBadge,
  VisuallyHidden,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import React, { useEffect, useId, useMemo, useRef, useState } from "react"

import { BlastRadiusGraph } from "../components/BlastRadiusGraph"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import { runWithResilientRpc } from "../runtime/openmsp_data"

const DEFAULT_ORIGIN_URI = "sid:resource:k8s:deploy/checkout-api"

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

const isCompleteTargetUri = (raw: string): boolean => {
  const trimmed = raw.trim()
  if (!trimmed || /\s/.test(trimmed)) return false
  if (trimmed.startsWith("sid:")) {
    const parts = trimmed.split(":")
    return (
      parts.length >= 4 &&
      parts.slice(1).every((seg) => seg.trim().length > 0)
    )
  }
  return /^[a-zA-Z][a-zA-Z0-9+.-]*:[^\s]+$/.test(trimmed)
}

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
  filterRow: {
    display: "flex",
    alignItems: "flex-end",
    gap: "0.625rem",
    flexWrap: "wrap",
  },
  fieldLabel: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
    flex: "1 1 11rem",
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
  table: {
    width: "100%",
    borderCollapse: "collapse",
  },
  tr: {
    cursor: "pointer",
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
    ":hover": {
      backgroundColor: tokens.bgSubtle,
    },
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineOffset: "-2px",
      outlineColor: tokens.focusRing,
    },
  },
  trSelected: {
    backgroundColor: tokens.bgSelected,
  },
  td: {
    paddingBlock: "0.4375rem",
    paddingInline: "0.75rem",
    fontSize: "0.78125rem",
  },
  mono: {
    fontFamily: tokens.fontMono,
    fontSize: "0.75rem",
  },
  formGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(11rem, 1fr))",
    gap: "0.5rem",
    alignItems: "end",
  },
  buttonRow: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.5rem",
    flexWrap: "wrap",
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

export function TopologyWorkspace(props: {
  readonly initialTargetUri?: string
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

  const targetTenantSelectId = useId()
  const targetUriId = useId()
  const targetUriHintId = useId()
  const layerSelectId = useId()
  const nodesCaptionId = useId()
  const aliasCaptionId = useId()
  const aliasUriId = useId()
  const canonicalUriId = useId()
  const sourceConnId = useId()
  const assertUriId = useId()
  const assertSubtypeId = useId()

  const initialUri = props.initialTargetUri?.trim() || DEFAULT_ORIGIN_URI
  // W23: Keep typed URI input separate from submitted URI so intermediate keystrokes never fire graph queries.
  const [targetUriInput, setTargetUriInput] = useState(initialUri)
  const [submittedTargetUri, setSubmittedTargetUri] = useState(initialUri)
  const [uriInputError, setUriInputError] = useState<string | null>(null)

  const [layerFilter, setLayerFilter] = useState<SidEntityLayer>(
    SidEntityLayer.UNSPECIFIED,
  )
  const [aliasUri, setAliasUri] = useState("")
  const [canonicalUri, setCanonicalUri] = useState(DEFAULT_ORIGIN_URI)
  const [sourceConnector, setSourceConnector] = useState("argocd-gitops")
  const [assertUri, setAssertUri] = useState("")
  const [assertSubtype, setAssertSubtype] = useState("KubernetesDeployment")
  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "warning" | "error" | "healthy"
    readonly message: string
  } | null>(null)

  const isFormDirty = aliasUri.trim() !== "" || assertUri.trim() !== ""

  const resetFormDrafts = () => {
    setAliasUri("")
    setCanonicalUri(DEFAULT_ORIGIN_URI)
    setSourceConnector("argocd-gitops")
    setAssertUri("")
    setAssertSubtype("KubernetesDeployment")
  }

  // W19: Sync target URI whenever route search params (?uri=...) change.
  useEffect(() => {
    if (
      props.initialTargetUri !== undefined &&
      props.initialTargetUri.trim() !== ""
    ) {
      const next = props.initialTargetUri.trim()
      setTargetUriInput(next)
      setSubmittedTargetUri(next)
      setUriInputError(null)
    }
  }, [props.initialTargetUri])

  const prevTenantRef = useRef(activeTenantId)
  const isDirtyRef = useRef(isFormDirty)
  isDirtyRef.current = isFormDirty

  useEffect(() => {
    if (prevTenantRef.current !== activeTenantId) {
      const hadPrev = prevTenantRef.current !== ""
      prevTenantRef.current = activeTenantId
      if (hadPrev && isDirtyRef.current) {
        resetFormDrafts()
        setBanner({
          tone: "warning",
          message:
            "Target tenant changed. Unsaved SID assertion and alias drafts were discarded.",
        })
      }
    }
  }, [activeTenantId])

  useEffect(() => {
    if (!isAggregateScope) {
      setExplicitTargetTenantId("")
    }
  }, [isAggregateScope])

  const requestTargetTenantChange = (nextTenantId: string) => {
    if (nextTenantId === activeTenantId) return
    if (isFormDirty) {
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
    resetFormDrafts()
    if (isAggregateScope) {
      setExplicitTargetTenantId(next)
    } else if (next) {
      setSelectedTenantId(next)
    }
    setStatusMsg("Discarded topology drafts and switched target tenant")
  }

  const nodesQuery = useQuery({
    queryKey: [
      "topology-nodes",
      persona.actorId,
      activeTenantId,
      layerFilter,
    ],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "TopologyService.ListNodes",
        (c, rpcSignal) =>
          c.topology.listNodes(
            {
              tenantId: activeTenantId,
              sidLayer: layerFilter,
            },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const hasValidSubmittedUri = isCompleteTargetUri(submittedTargetUri)

  const blastQuery = useQuery({
    queryKey: [
      "topology-blast",
      persona.actorId,
      activeTenantId,
      submittedTargetUri,
    ],
    enabled: Boolean(activeTenantId) && hasValidSubmittedUri,
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "TopologyService.GetBlastRadius",
        (c, rpcSignal) =>
          c.topology.getBlastRadius(
            {
              targetTenantId: activeTenantId,
              targetSidUris: [submittedTargetUri.trim()],
            },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const changesQuery = useQuery({
    queryKey: [
      "topology-changes",
      persona.actorId,
      activeTenantId,
      submittedTargetUri,
    ],
    enabled: Boolean(activeTenantId) && hasValidSubmittedUri,
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "TopologyService.CorrelateRecentChanges",
        (c, rpcSignal) =>
          c.topology.correlateRecentChanges(
            {
              tenantId: activeTenantId,
              originSidUri: submittedTargetUri.trim(),
              lookbackSeconds: 7200,
              maxHops: 4,
            },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const aliasesQuery = useQuery({
    queryKey: ["topology-aliases", persona.actorId, activeTenantId],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "TopologyService.ListEntityAliases",
        (c, rpcSignal) =>
          c.topology.listEntityAliases(
            { tenantId: activeTenantId },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const handleInspectUriSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    const trimmed = targetUriInput.trim()
    if (!isCompleteTargetUri(trimmed)) {
      setUriInputError(
        "Enter a complete SID URI (for example sid:resource:k8s:deploy/checkout-api) before running blast-radius analysis.",
      )
      return
    }
    setUriInputError(null)
    setSubmittedTargetUri(trimmed)
    setStatusMsg(`Inspecting blast radius for ${trimmed}`)
  }

  const handleSelectInventoryNode = (sidUri: string) => {
    setTargetUriInput(sidUri)
    setSubmittedTargetUri(sidUri)
    setUriInputError(null)
    setStatusMsg(`Selected topology node ${sidUri}`)
  }

  const handleUpsertAlias = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeTenantId || !aliasUri.trim() || !canonicalUri.trim()) return
    try {
      await runWithResilientRpc(
        "TopologyService.UpsertEntityAliases",
        (c, signal) =>
          c.topology.upsertEntityAliases(
            {
              tenantId: activeTenantId,
              aliases: [
                {
                  aliasUri: aliasUri.trim(),
                  canonicalSidUri: canonicalUri.trim(),
                  sourceConnector: sourceConnector.trim() || "manual",
                },
              ],
            },
            { signal },
          ),
      )
      const savedAlias = aliasUri.trim()
      setAliasUri("")
      setStatusMsg("Saved entity alias mapping")
      setBanner({
        tone: "healthy",
        message: `Mapped alias ${savedAlias} to ${canonicalUri.trim()}.`,
      })
      await queryClient.invalidateQueries({ queryKey: ["topology-aliases"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "Failed to save alias",
      })
    }
  }

  const handleIngestAssertion = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeTenantId || !assertUri.trim()) return
    try {
      const res = await runWithResilientRpc(
        "TopologyService.IngestAssertions",
        (c, signal) =>
          c.topology.ingestAssertions(
            {
              tenantId: activeTenantId,
              assertions: [
                {
                  assertionKind: AssertionKind.NODE_UPSERT,
                  subjectLayer: SidEntityLayer.RESOURCE,
                  subjectUri: assertUri.trim(),
                  subjectSubtype: assertSubtype.trim() || "Resource",
                  attributesJson: JSON.stringify({
                    display_name: assertUri.trim().split(":").pop(),
                  }),
                  freshnessPolicy: FreshnessPolicy.HUMAN_ATTESTED,
                  confidence: 1.0,
                },
              ],
            },
            { signal },
          ),
      )
      setAssertUri("")
      setStatusMsg("Ingested SID assertion")
      setBanner({
        tone: "healthy",
        message: `Accepted ${res.acceptedCount} topology assertion (JetStream seq ${String(res.latestJetstreamSeq)}).`,
      })
      await queryClient.invalidateQueries({ queryKey: ["topology-nodes"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Assertion ingestion rejected",
      })
    }
  }

  const nodes = activeTenantId ? (nodesQuery.data?.nodes ?? []) : []
  const aliases = activeTenantId ? (aliasesQuery.data?.aliases ?? []) : []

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
            message="Header scope is All Authorized Tenants. Choose an explicit Target Tenant above to inspect SID topology and submit assertions or aliases."
          />
        ) : null}

        <div {...stylex.props(styles.twoCol)}>
          <section {...stylex.props(styles.card)}>
            <div {...stylex.props(styles.cardHeader)}>
              <h2 {...stylex.props(styles.heading)}>
                Blast Radius &amp; Changes
              </h2>
              <StatusBadge
                tone={
                  blastQuery.isError
                    ? "critical"
                    : blastQuery.isLoading
                      ? "neutral"
                      : "accent"
                }
              >
                {blastQuery.isError
                  ? "Query Failed"
                  : !activeTenantId
                    ? "Select Tenant"
                    : blastQuery.isLoading
                      ? "Evaluating..."
                      : `${(blastQuery.data?.authorizedImpactedServices ?? []).length} Services`}
              </StatusBadge>
            </div>

            <search>
              <form
                onSubmit={handleInspectUriSubmit}
                {...stylex.props(styles.filterRow)}
              >
                <label
                  htmlFor={targetUriId}
                  {...stylex.props(styles.fieldLabel)}
                >
                  <span>Origin SID Resource URI</span>
                  <span id={targetUriHintId} {...stylex.props(styles.metaText)}>
                    Press Enter or click Inspect Blast Radius to query the
                    graph, or select a node from SID Inventory.
                  </span>
                  <input
                    id={targetUriId}
                    type="search"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    aria-describedby={targetUriHintId}
                    aria-invalid={Boolean(uriInputError)}
                    value={targetUriInput}
                    onChange={(e) => {
                      setTargetUriInput(e.target.value)
                      if (uriInputError) setUriInputError(null)
                    }}
                    {...stylex.props(styles.input)}
                  />
                </label>
                <Button type="submit" variant="primary" disabled={!activeTenantId}>
                  Inspect Blast Radius
                </Button>
              </form>
            </search>

            {uriInputError ? (
              <p {...stylex.props(styles.errorText)}>{uriInputError}</p>
            ) : null}

            {blastQuery.isError ? (
              <div {...stylex.props(styles.buttonRow)}>
                <InlineAlert
                  tone="error"
                  message={
                    blastQuery.error instanceof Error
                      ? blastQuery.error.message
                      : "Failed to evaluate blast radius."
                  }
                />
                <Button compact onClick={() => void blastQuery.refetch()}>
                  Retry Blast Radius
                </Button>
              </div>
            ) : null}

            {changesQuery.isError ? (
              <InlineAlert
                tone="error"
                message={
                  changesQuery.error instanceof Error
                    ? changesQuery.error.message
                    : "Failed to correlate recent changes."
                }
              />
            ) : null}

            <BlastRadiusGraph
              nodes={activeTenantId ? (blastQuery.data?.subgraphNodes ?? []) : []}
              edges={activeTenantId ? (blastQuery.data?.subgraphEdges ?? []) : []}
              impactedServices={
                activeTenantId
                  ? (blastQuery.data?.authorizedImpactedServices ?? [])
                  : []
              }
              redactedSummary={
                activeTenantId ? blastQuery.data?.redactedSummary : undefined
              }
              correlatedChanges={
                activeTenantId ? (changesQuery.data?.changes ?? []) : []
              }
              primaryResourceUri={submittedTargetUri}
            />
          </section>

          <section {...stylex.props(styles.card)}>
            <div {...stylex.props(styles.cardHeader)}>
              <h2 {...stylex.props(styles.heading)}>
                SID Inventory ({nodes.length})
              </h2>
              <label
                htmlFor={layerSelectId}
                {...stylex.props(styles.fieldLabel)}
              >
                <span>Layer</span>
                <select
                  id={layerSelectId}
                  value={layerFilter}
                  onChange={(e) =>
                    setLayerFilter(Number(e.target.value) as SidEntityLayer)
                  }
                  {...stylex.props(styles.input)}
                >
                  <option value={SidEntityLayer.UNSPECIFIED}>All Layers</option>
                  <option value={SidEntityLayer.CUSTOMER_FACING_SERVICE}>
                    Customer-Facing Services (CFS)
                  </option>
                  <option value={SidEntityLayer.RESOURCE_FACING_SERVICE}>
                    Resource-Facing Services (RFS)
                  </option>
                  <option value={SidEntityLayer.RESOURCE}>Resources</option>
                </select>
              </label>
            </div>

            {nodesQuery.isError ? (
              <InlineAlert
                tone="error"
                message={
                  nodesQuery.error instanceof Error
                    ? nodesQuery.error.message
                    : "Failed to load SID inventory."
                }
              />
            ) : null}

            <ResponsiveTableRegion
              ariaLabelledBy={nodesCaptionId}
              maxHeight="14rem"
            >
              <table {...stylex.props(styles.table)}>
                <VisuallyHidden as="caption" id={nodesCaptionId}>
                  Tenant SID graph nodes
                </VisuallyHidden>
                <thead>
                  <tr>
                    <SortableTh label="Display Name" sortDirection="none" />
                    <SortableTh label="SID URI" sortDirection="none" />
                    <SortableTh label="Subtype" sortDirection="none" />
                  </tr>
                </thead>
                <tbody>
                  {nodes.map((n) => (
                    <tr
                      key={n.sidUri}
                      tabIndex={0}
                      data-selected={
                        submittedTargetUri === n.sidUri ? "true" : undefined
                      }
                      onClick={() => handleSelectInventoryNode(n.sidUri)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault()
                          handleSelectInventoryNode(n.sidUri)
                        }
                      }}
                      {...stylex.props(
                        styles.tr,
                        submittedTargetUri === n.sidUri && styles.trSelected,
                      )}
                    >
                      <td {...stylex.props(styles.td)}>{n.displayName}</td>
                      <td {...stylex.props(styles.td, styles.mono)}>
                        {n.sidUri}
                      </td>
                      <td {...stylex.props(styles.td)}>{n.subtype}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </ResponsiveTableRegion>

            <form
              onSubmit={handleIngestAssertion}
              {...stylex.props(styles.formGrid)}
            >
              <label htmlFor={assertUriId} {...stylex.props(styles.fieldLabel)}>
                <span>Attest Resource SID URI</span>
                <input
                  id={assertUriId}
                  type="text"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder="sid:resource:k8s:deploy/ledger-worker"
                  value={assertUri}
                  onChange={(e) => setAssertUri(e.target.value)}
                  {...stylex.props(styles.input)}
                />
              </label>
              <label
                htmlFor={assertSubtypeId}
                {...stylex.props(styles.fieldLabel)}
              >
                <span>Subtype</span>
                <input
                  id={assertSubtypeId}
                  type="text"
                  value={assertSubtype}
                  onChange={(e) => setAssertSubtype(e.target.value)}
                  {...stylex.props(styles.input)}
                />
              </label>
              <Button
                type="submit"
                variant="primary"
                disabled={!activeTenantId || !assertUri.trim()}
              >
                Attest Node
              </Button>
            </form>
          </section>
        </div>

        <section {...stylex.props(styles.card)}>
          <div {...stylex.props(styles.cardHeader)}>
            <h2 {...stylex.props(styles.heading)}>
              Entity Alias Reconciliation ({aliases.length})
            </h2>
          </div>

          {aliasesQuery.isError ? (
            <InlineAlert
              tone="error"
              message={
                aliasesQuery.error instanceof Error
                  ? aliasesQuery.error.message
                  : "Failed to load entity aliases."
              }
            />
          ) : null}

          <ResponsiveTableRegion
            ariaLabelledBy={aliasCaptionId}
            maxHeight="11rem"
          >
            <table {...stylex.props(styles.table)}>
              <VisuallyHidden as="caption" id={aliasCaptionId}>
                External telemetry alias to canonical SID URI mappings
              </VisuallyHidden>
              <thead>
                <tr>
                  <SortableTh label="External Alias URI" sortDirection="none" />
                  <SortableTh label="Canonical SID URI" sortDirection="none" />
                  <SortableTh label="Source Connector" sortDirection="none" />
                </tr>
              </thead>
              <tbody>
                {aliases.map((al) => (
                  <tr key={al.aliasUri} {...stylex.props(styles.tr)}>
                    <td {...stylex.props(styles.td, styles.mono)}>
                      {al.aliasUri}
                    </td>
                    <td {...stylex.props(styles.td, styles.mono)}>
                      {al.canonicalSidUri}
                    </td>
                    <td {...stylex.props(styles.td)}>{al.sourceConnector}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ResponsiveTableRegion>

          <form onSubmit={handleUpsertAlias} {...stylex.props(styles.formGrid)}>
            <label htmlFor={aliasUriId} {...stylex.props(styles.fieldLabel)}>
              <span>External Telemetry URI</span>
              <input
                id={aliasUriId}
                type="text"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder="prom://eu-north/prod/pod-1"
                value={aliasUri}
                onChange={(e) => setAliasUri(e.target.value)}
                {...stylex.props(styles.input)}
              />
            </label>
            <label
              htmlFor={canonicalUriId}
              {...stylex.props(styles.fieldLabel)}
            >
              <span>Canonical SID URI</span>
              <input
                id={canonicalUriId}
                type="text"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={canonicalUri}
                onChange={(e) => setCanonicalUri(e.target.value)}
                {...stylex.props(styles.input)}
              />
            </label>
            <label htmlFor={sourceConnId} {...stylex.props(styles.fieldLabel)}>
              <span>Connector</span>
              <input
                id={sourceConnId}
                type="text"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={sourceConnector}
                onChange={(e) => setSourceConnector(e.target.value)}
                {...stylex.props(styles.input)}
              />
            </label>
            <Button
              type="submit"
              variant="primary"
              disabled={
                !activeTenantId || !aliasUri.trim() || !canonicalUri.trim()
              }
            >
              Save Alias Mapping
            </Button>
          </form>
        </section>
      </main>

      <ModalDialog
        open={pendingTenantSwitch !== null}
        onClose={() => setPendingTenantSwitch(null)}
        title="Discard Unsaved Topology Drafts?"
        allowBackdropDismiss={false}
      >
        <p {...stylex.props(styles.metaText)}>
          You have unsaved SID assertion or alias drafts for{" "}
          {tenantNameById(activeTenantId)}. Switching Target Tenant to{" "}
          {tenantNameById(pendingTenantSwitch ?? "")} will discard them.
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
