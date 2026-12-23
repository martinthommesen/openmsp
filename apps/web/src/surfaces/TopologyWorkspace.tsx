import {
  AssertionKind,
  DEMO_IDS,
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
import React, { useId, useState } from "react"

import { BlastRadiusGraph } from "../components/BlastRadiusGraph"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import { runWithResilientRpc } from "../runtime/openmsp_data"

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
})

export function TopologyWorkspace(props: {
  readonly initialTargetUri?: string
}) {
  const queryClient = useQueryClient()
  const { persona, selectedTenantId } = useShellContext()
  const effectiveTenantId =
    selectedTenantId !== "ALL"
      ? selectedTenantId
      : (persona.boundTenantId ?? DEMO_IDS.tenantFjordBank)

  const targetUriId = useId()
  const layerSelectId = useId()
  const nodesCaptionId = useId()
  const aliasCaptionId = useId()
  const aliasUriId = useId()
  const canonicalUriId = useId()
  const sourceConnId = useId()
  const assertUriId = useId()
  const assertSubtypeId = useId()

  const [targetUri, setTargetUri] = useState(
    props.initialTargetUri || "sid:resource:k8s:deploy/checkout-api",
  )
  const [layerFilter, setLayerFilter] = useState<SidEntityLayer>(
    SidEntityLayer.UNSPECIFIED,
  )
  const [aliasUri, setAliasUri] = useState("")
  const [canonicalUri, setCanonicalUri] = useState(
    "sid:resource:k8s:deploy/checkout-api",
  )
  const [sourceConnector, setSourceConnector] = useState("argocd-gitops")
  const [assertUri, setAssertUri] = useState("")
  const [assertSubtype, setAssertSubtype] = useState("KubernetesDeployment")
  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "error"
    readonly message: string
  } | null>(null)

  const nodesQuery = useQuery({
    queryKey: [
      "topology-nodes",
      persona.actorId,
      effectiveTenantId,
      layerFilter,
    ],
    queryFn: () =>
      runWithResilientRpc("TopologyService.ListNodes", (c, signal) =>
        c.topology.listNodes(
          {
            tenantId: effectiveTenantId,
            sidLayer: layerFilter,
          },
          { signal },
        ),
      ),
  })

  const blastQuery = useQuery({
    queryKey: [
      "topology-blast",
      persona.actorId,
      effectiveTenantId,
      targetUri,
    ],
    enabled: Boolean(targetUri.trim()),
    queryFn: () =>
      runWithResilientRpc("TopologyService.GetBlastRadius", (c, signal) =>
        c.topology.getBlastRadius(
          {
            targetTenantId: effectiveTenantId,
            targetSidUris: [targetUri.trim()],
          },
          { signal },
        ),
      ),
  })

  const changesQuery = useQuery({
    queryKey: [
      "topology-changes",
      persona.actorId,
      effectiveTenantId,
      targetUri,
    ],
    enabled: Boolean(targetUri.trim()),
    queryFn: () =>
      runWithResilientRpc(
        "TopologyService.CorrelateRecentChanges",
        (c, signal) =>
          c.topology.correlateRecentChanges(
            {
              tenantId: effectiveTenantId,
              originSidUri: targetUri.trim(),
              lookbackSeconds: 7200,
              maxHops: 4,
            },
            { signal },
          ),
      ),
  })

  const aliasesQuery = useQuery({
    queryKey: ["topology-aliases", persona.actorId, effectiveTenantId],
    queryFn: () =>
      runWithResilientRpc("TopologyService.ListEntityAliases", (c, signal) =>
        c.topology.listEntityAliases(
          { tenantId: effectiveTenantId },
          { signal },
        ),
      ),
  })

  const handleUpsertAlias = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!aliasUri.trim() || !canonicalUri.trim()) return
    try {
      await runWithResilientRpc(
        "TopologyService.UpsertEntityAliases",
        (c, signal) =>
          c.topology.upsertEntityAliases(
            {
              tenantId: effectiveTenantId,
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
      setAliasUri("")
      setStatusMsg("Saved entity alias mapping")
      setBanner({
        tone: "info",
        message: `Mapped alias ${aliasUri.trim()} to ${canonicalUri.trim()}.`,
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
    if (!assertUri.trim()) return
    try {
      const res = await runWithResilientRpc(
        "TopologyService.IngestAssertions",
        (c, signal) =>
          c.topology.ingestAssertions(
            {
              tenantId: effectiveTenantId,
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
        tone: "info",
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

  const nodes = nodesQuery.data?.nodes ?? []
  const aliases = aliasesQuery.data?.aliases ?? []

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

        <div {...stylex.props(styles.twoCol)}>
          <section {...stylex.props(styles.card)}>
            <div {...stylex.props(styles.cardHeader)}>
              <h2 {...stylex.props(styles.heading)}>Blast Radius &amp; Changes</h2>
              <StatusBadge tone="accent">
                {(blastQuery.data?.authorizedImpactedServices ?? []).length}{" "}
                Services
              </StatusBadge>
            </div>

            <search>
              <div {...stylex.props(styles.filterRow)}>
                <label
                  htmlFor={targetUriId}
                  {...stylex.props(styles.fieldLabel)}
                >
                  <span>Origin SID Resource URI</span>
                  <input
                    id={targetUriId}
                    type="search"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    value={targetUri}
                    onChange={(e) => setTargetUri(e.target.value)}
                    {...stylex.props(styles.input)}
                  />
                </label>
              </div>
            </search>

            <BlastRadiusGraph
              nodes={blastQuery.data?.subgraphNodes ?? []}
              edges={blastQuery.data?.subgraphEdges ?? []}
              impactedServices={
                blastQuery.data?.authorizedImpactedServices ?? []
              }
              redactedSummary={blastQuery.data?.redactedSummary}
              correlatedChanges={changesQuery.data?.changes ?? []}
              primaryResourceUri={targetUri}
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
                      data-selected={targetUri === n.sidUri ? "true" : undefined}
                      onClick={() => setTargetUri(n.sidUri)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault()
                          setTargetUri(n.sidUri)
                        }
                      }}
                      {...stylex.props(
                        styles.tr,
                        targetUri === n.sidUri && styles.trSelected,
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
              <Button type="submit" variant="primary">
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
            <Button type="submit" variant="primary">
              Save Alias Mapping
            </Button>
          </form>
        </section>
      </main>
    </div>
  )
}
