import {
  AssertionKind,
  FreshnessPolicy,
  SidEntityLayer,
} from "@openmsp/rpc-contracts"
import {
  Button,
  InlineAlert,
  LiveStatusRegion,
  ResponsiveTableRegion,
  SortableTh,
  StatusBadge,
  VisuallyHidden,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import React, { useEffect, useId, useState } from "react"

import { ui } from "../components/workspace.styles"
import { BlastRadiusGraph } from "../components/BlastRadiusGraph"
import {
  TenantWorkspace,
  WorkspaceHeading,
  type TenantScope,
  useTenantSwitch,
} from "../components/TenantWorkspace"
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
      parts.length >= 4 && parts.slice(1).every((seg) => seg.trim().length > 0)
    )
  }
  return /^[a-zA-Z][a-zA-Z0-9+.-]*:[^\s]+$/.test(trimmed)
}

const styles = stylex.create({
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
    gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 11rem), 1fr))",
    gap: "0.5rem",
    alignItems: "end",
  },
  buttonRow: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
})

export function TopologyWorkspace(props: {
  readonly initialTargetUri?: string
}) {
  return (
    <TenantWorkspace>
      {(scope) => <TopologyEditor {...props} scope={scope} />}
    </TenantWorkspace>
  )
}

function TopologyEditor(
  props: { readonly scope: TenantScope } & {
    readonly initialTargetUri?: string
  },
) {
  const { activeTenantId } = props.scope
  const queryClient = useQueryClient()
  const { persona } = useShellContext()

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

  const isFormDirty =
    aliasUri.trim() !== "" ||
    assertUri.trim() !== "" ||
    canonicalUri !== DEFAULT_ORIGIN_URI ||
    sourceConnector !== "argocd-gitops" ||
    assertSubtype !== "KubernetesDeployment"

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

  const { requestTargetTenantChange, requestHeaderTenantChange, switchDialog } =
    useTenantSwitch(props.scope, isFormDirty, "Topology")

  const nodesQuery = useQuery({
    queryKey: ["topology-nodes", persona.actorId, activeTenantId, layerFilter],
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
    queryKey: [
      "topology-aliases",
      persona.actorId,
      persona.role,
      activeTenantId,
    ],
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

        <WorkspaceHeading
          title="Topology"
          scope={props.scope}
          onTargetChange={requestTargetTenantChange}
        />

        {!activeTenantId ? (
          <InlineAlert
            tone="info"
            message="Header scope is All Authorized Tenants. Choose an explicit Target Tenant above to inspect SID topology and submit assertions or aliases."
          />
        ) : null}

        <div {...stylex.props(ui.columns)}>
          <section {...stylex.props(ui.panel)}>
            <div {...stylex.props(ui.panelHeader)}>
              <h2 {...stylex.props(ui.heading)}>Blast Radius &amp; Changes</h2>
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
                {...stylex.props(ui.fieldRow)}
              >
                <label
                  htmlFor={targetUriId}
                  {...stylex.props(ui.label, ui.grow)}
                >
                  <span>Origin SID Resource URI</span>
                  <span id={targetUriHintId} {...stylex.props(ui.meta)}>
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
                    {...stylex.props(ui.field, ui.full)}
                  />
                </label>
                <Button
                  type="submit"
                  variant="primary"
                  disabled={!activeTenantId}
                >
                  Inspect Blast Radius
                </Button>
              </form>
            </search>

            {uriInputError ? (
              <p {...stylex.props(ui.error)}>{uriInputError}</p>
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
              nodes={
                activeTenantId ? (blastQuery.data?.subgraphNodes ?? []) : []
              }
              edges={
                activeTenantId ? (blastQuery.data?.subgraphEdges ?? []) : []
              }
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

          <section {...stylex.props(ui.panel)}>
            <div {...stylex.props(ui.panelHeader)}>
              <h2 {...stylex.props(ui.heading)}>
                SID Inventory ({nodes.length})
              </h2>
              <label
                htmlFor={layerSelectId}
                {...stylex.props(ui.label, ui.grow)}
              >
                <span>Layer</span>
                <select
                  id={layerSelectId}
                  value={layerFilter}
                  onChange={(e) =>
                    setLayerFilter(Number(e.target.value) as SidEntityLayer)
                  }
                  {...stylex.props(ui.field, ui.full)}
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
              <table {...stylex.props(ui.table)}>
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
                        ui.selectableRow,
                        submittedTargetUri === n.sidUri && ui.selectedRow,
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
              <label htmlFor={assertUriId} {...stylex.props(ui.label, ui.grow)}>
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
                  {...stylex.props(ui.field, ui.full)}
                />
              </label>
              <label
                htmlFor={assertSubtypeId}
                {...stylex.props(ui.label, ui.grow)}
              >
                <span>Subtype</span>
                <input
                  id={assertSubtypeId}
                  type="text"
                  value={assertSubtype}
                  onChange={(e) => setAssertSubtype(e.target.value)}
                  {...stylex.props(ui.field, ui.full)}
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

        <section {...stylex.props(ui.panel)}>
          <div {...stylex.props(ui.panelHeader)}>
            <h2 {...stylex.props(ui.heading)}>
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
            <table {...stylex.props(ui.table)}>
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
                  <tr key={al.aliasUri} {...stylex.props(ui.selectableRow)}>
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
            <label htmlFor={aliasUriId} {...stylex.props(ui.label, ui.grow)}>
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
                {...stylex.props(ui.field, ui.full)}
              />
            </label>
            <label
              htmlFor={canonicalUriId}
              {...stylex.props(ui.label, ui.grow)}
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
                {...stylex.props(ui.field, ui.full)}
              />
            </label>
            <label htmlFor={sourceConnId} {...stylex.props(ui.label, ui.grow)}>
              <span>Connector</span>
              <input
                id={sourceConnId}
                type="text"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={sourceConnector}
                onChange={(e) => setSourceConnector(e.target.value)}
                {...stylex.props(ui.field, ui.full)}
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

      {switchDialog}
    </div>
  )
}
