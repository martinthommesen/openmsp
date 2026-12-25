import {
  type AnonymizedBlastRadiusSummary,
  type CorrelatedChangeEvent,
  type ImpactedCustomerService,
  SidEntityLayer,
  type SidGraphEdge,
  type SidGraphNode,
} from "@openmsp/rpc-contracts"
import { InlineAlert, StatusBadge, VisuallyHidden } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import React, { useId, useState } from "react"

import { EventTime } from "./EventTime"
import { ui } from "./workspace.styles"

export const layerNames: Record<SidEntityLayer, string> = {
  [SidEntityLayer.UNSPECIFIED]: "All layers",
  [SidEntityLayer.PARTY]: "Party",
  [SidEntityLayer.AGREEMENT]: "Agreement",
  [SidEntityLayer.CUSTOMER_FACING_SERVICE]: "Customer service",
  [SidEntityLayer.RESOURCE_FACING_SERVICE]: "Resource service",
  [SidEntityLayer.RESOURCE]: "Resource",
  [SidEntityLayer.IDENTITY]: "Identity",
  [SidEntityLayer.CHANGE_EVENT]: "Change event",
  [SidEntityLayer.ALARM]: "Alarm",
}

const styles = stylex.create({
  list: {
    padding: 0,
    margin: 0,
    listStyle: "none",
    display: "grid",
    gap: "0.625rem",
    minInlineSize: 0,
  },
  relationship: {
    display: "grid",
    gridTemplateColumns: {
      default: "minmax(0,1fr) minmax(6rem, 25%) minmax(0,1fr)",
      "@container (inline-size < 26rem)": "minmax(0, 1fr)",
    },
    alignItems: "stretch",
    minInlineSize: 0,
    overflowWrap: "anywhere",
  },
  link: {
    display: "grid",
    alignSelf: "center",
    justifyItems: "center",
    gridTemplateColumns: {
      default: "1fr auto 1fr",
      "@container (inline-size < 26rem)": "1fr",
    },
    alignItems: "center",
    textAlign: "center",
    gap: "0.25rem",
    fontSize: "0.75rem",
    fontWeight: 600,
    color: tokens.textSecondary,
  },
  line: {
    inlineSize: { default: "100%", "@container (inline-size < 26rem)": "1px" },
    blockSize: { default: "1px", "@container (inline-size < 26rem)": "0.5rem" },
    backgroundColor: tokens.borderStrong,
  },
  node: {
    minInlineSize: 0,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderStrong,
    borderRadius: tokens.radiusSm,
    fontFamily: tokens.fontSans,
    color: tokens.textPrimary,
    padding: "0.5rem 0.625rem",
    backgroundColor: tokens.bgCanvas,
    cursor: "pointer",
    textAlign: "start",
    fontSize: "0.875rem",
    lineHeight: 1.35,
    overflowWrap: "anywhere",
    ":hover": { borderColor: tokens.accent },
    ":focus-visible": {
      outlineColor: tokens.focusRing,
      outlineStyle: "solid",
      outlineWidth: "2px",
      outlineOffset: "2px",
    },
  },
  active: {
    borderColor: tokens.accent,
    backgroundColor: tokens.bgSelected,
    outline: "1px solid",
    outlineColor: tokens.accent,
    outlineOffset: "-2px",
    ":focus-visible": {
      outlineColor: tokens.focusRing,
      outlineOffset: "2px",
      outlineWidth: "2px",
    },
  },
  record: {
    fontSize: "0.875rem",
    minInlineSize: 0,
    paddingBlock: "0.75rem",
    borderTopWidth: "1px",
    borderTopStyle: "solid",
    borderTopColor: tokens.borderDefault,
    display: "grid",
    gap: "0.375rem",
    overflowWrap: "anywhere",
  },
  summary: {
    fontSize: "0.8125rem",
    fontWeight: 600,
    paddingBlock: "0.375rem",
    textDecorationLine: "underline",
    textUnderlineOffset: "0.2em",
    cursor: "pointer",
    ":hover": { color: tokens.textSecondary },
    ":focus-visible": {
      outlineStyle: "solid",
      outlineWidth: "2px",
      outlineColor: tokens.focusRing,
      outlineOffset: "2px",
    },
  },
  facts: {
    display: "grid",
    gap: "0.5rem",
    fontSize: "0.8125rem",
    marginBlock: "0.375rem 0",
    marginInline: 0,
    minInlineSize: 0,
  },
  fact: {
    minInlineSize: 0,
    display: "grid",
    gap: "0.25rem",
    alignItems: "baseline",
    gridTemplateColumns: {
      default: "7.5rem minmax(0,1fr)",
      "@container (inline-size < 26rem)": "minmax(0,1fr)",
    },
  },
  value: { margin: 0, minInlineSize: 0, display: "grid", gap: "0.25rem" },
  item: { fontSize: "0.875rem", overflowWrap: "anywhere" },
})

const ref = (tenantId: string, uri: string) => JSON.stringify([tenantId, uri])
const distance = (hops: number) => (hops === 1 ? "1 hop" : `${hops} hops`)

function Fact({ label, values }: { label: string; values: readonly string[] }) {
  if (!values.length) return null
  return (
    <div {...stylex.props(styles.fact)}>
      <dt>{label}</dt>
      <dd {...stylex.props(styles.value)}>
        {values.map((v) => (
          <code key={v} {...stylex.props(ui.mono)}>
            {v}
          </code>
        ))}
      </dd>
    </div>
  )
}

export function CorrelatedChanges({
  changes,
  tenantId,
}: {
  readonly changes: readonly CorrelatedChangeEvent[]
  readonly tenantId: string
}) {
  return (
    <>
      {changes.length === 15 && (
        <p {...stylex.props(ui.meta)}>
          Showing up to 15 changes, nearest dependencies first.
        </p>
      )}
      <ol {...stylex.props(styles.list)}>
        {changes.map((change) => {
          const id = change.commitOrRunId || change.changeUri
          const count = change.modifiedNodeUris.length
          return (
            <li
              key={ref(change.changeTenantId, change.changeUri)}
              {...stylex.props(styles.record)}
            >
              <div {...stylex.props(ui.rowBetween)}>
                <strong>
                  {change.changeKind} {id}
                </strong>
                {change.occurredAt && (
                  <span {...stylex.props(ui.meta)}>
                    <EventTime at={change.occurredAt} />
                  </span>
                )}
              </div>
              <div {...stylex.props(ui.actions, ui.meta)}>
                {change.dependencyHopsFromOrigin === 0
                  ? "Modified this node"
                  : `${distance(change.dependencyHopsFromOrigin)} from target`}
                {change.anyModifiedNodeStale && (
                  <StatusBadge tone="warning">Stale node data</StatusBadge>
                )}
              </div>
              {change.changeTenantId !== tenantId && (
                <div {...stylex.props(ui.meta)}>
                  Tenant{" "}
                  <code {...stylex.props(ui.mono)}>
                    {change.changeTenantId}
                  </code>
                </div>
              )}
              {change.rollbackTarget && (
                <div {...stylex.props(ui.meta)}>
                  Rollback target{" "}
                  <code {...stylex.props(ui.mono)}>
                    {change.rollbackTarget}
                  </code>
                </div>
              )}
              <details>
                <summary {...stylex.props(styles.summary)}>
                  {count
                    ? `${count} modified ${count === 1 ? "node" : "nodes"}`
                    : "Change details"}
                  <VisuallyHidden> for {id}</VisuallyHidden>
                </summary>
                <dl {...stylex.props(styles.facts)}>
                  <Fact label="Change" values={[change.changeUri]} />
                  {change.authorIdentityUri && (
                    <Fact label="Author" values={[change.authorIdentityUri]} />
                  )}
                  {change.repoUrl && (
                    <Fact label="Repository" values={[change.repoUrl]} />
                  )}
                  <Fact
                    label="Modified nodes"
                    values={change.modifiedNodeUris}
                  />
                </dl>
              </details>
            </li>
          )
        })}
      </ol>
    </>
  )
}

export function BlastRadiusGraph({
  nodes,
  edges,
  impactedServices,
  redactedSummary,
  primaryResourceUri,
  primaryTenantId,
}: {
  readonly nodes: ReadonlyArray<SidGraphNode>
  readonly edges: ReadonlyArray<SidGraphEdge>
  readonly impactedServices: ReadonlyArray<ImpactedCustomerService>
  readonly redactedSummary?: AnonymizedBlastRadiusSummary
  readonly primaryResourceUri: string
  readonly primaryTenantId: string
}) {
  const heading = useId()
  const [selected, select] = useState("")
  const byId = new Map(nodes.map((n) => [ref(n.tenantId, n.sidUri), n]))
  const connected = new Set(
    edges.flatMap((e) => [
      ref(e.subjectTenantId, e.sourceUri),
      ref(e.objectTenantId, e.targetUri),
    ]),
  )
  const active =
    byId.get(selected) ?? byId.get(ref(primaryTenantId, primaryResourceUri))
  const redacted = redactedSummary?.redactedTotalCfsCount ?? 0

  function endpoint(tenantId: string, uri: string) {
    const id = ref(tenantId, uri)
    const node = byId.get(id)
    if (!node) return <code {...stylex.props(ui.mono)}>{uri}</code>
    return (
      <button
        key={id}
        type="button"
        aria-pressed={active === node}
        onClick={() => select(id)}
        {...stylex.props(styles.node, active === node && styles.active)}
      >
        <span {...stylex.props(ui.meta)}>
          {layerNames[node.sidLayer]}
          {node.isStale && " (stale)"}
        </span>
        <br />
        <strong>{node.displayName || uri}</strong>
        {node.displayName && node.displayName !== uri && (
          <VisuallyHidden> {uri}</VisuallyHidden>
        )}
        {tenantId !== primaryTenantId && (
          <span {...stylex.props(ui.mono)}> · {tenantId}</span>
        )}
      </button>
    )
  }

  return (
    <>
      {redacted > 0 && (
        <InlineAlert
          tone="warning"
          message={`The total includes ${redacted} ${redacted === 1 ? "service" : "services"} with restricted details in other tenants.`}
        />
      )}
      {impactedServices.map((service) => (
        <div
          key={ref(service.tenantId, service.cfsUri)}
          {...stylex.props(styles.record)}
        >
          <div {...stylex.props(ui.rowBetween)}>
            <strong>{service.cfsName || service.cfsUri}</strong>
            <span {...stylex.props(ui.meta)}>
              {distance(service.minHopDistance)}
            </span>
          </div>
          <div {...stylex.props(ui.actions, ui.meta)}>
            {[
              service.environment,
              service.slaTier,
              service.businessCriticality?.replaceAll("_", " "),
            ]
              .filter(Boolean)
              .join(" · ")}
            {service.vipSubscriber && <StatusBadge>VIP</StatusBadge>}
            {service.requireClientProdCosign && (
              <StatusBadge tone="warning">Client co-sign required</StatusBadge>
            )}
            {service.hasStaleTopologyHop && (
              <StatusBadge tone="warning">Stale dependency</StatusBadge>
            )}
          </div>
          {service.tenantId !== primaryTenantId && (
            <span {...stylex.props(ui.mono)}>Tenant {service.tenantId}</span>
          )}
        </div>
      ))}
      {(nodes.length > 0 || edges.length > 0) && (
        <section aria-labelledby={heading} {...stylex.props(ui.formStack)}>
          <h3 id={heading} {...stylex.props(ui.heading)}>
            Dependencies ({edges.length})
          </h3>
          {active && (
            <div role="status" {...stylex.props(ui.formStack, styles.item)}>
              <div {...stylex.props(ui.actions)}>
                <strong>
                  {active.displayName || active.subtype || "Selected node"}
                </strong>
                {active.isStale && (
                  <StatusBadge tone="warning">Stale data</StatusBadge>
                )}
                {active.requireClientProdCosign && (
                  <StatusBadge tone="warning">
                    Client co-sign required
                  </StatusBadge>
                )}
              </div>
              <code {...stylex.props(ui.mono)}>{active.sidUri}</code>
              {active.tenantId !== primaryTenantId && (
                <span {...stylex.props(ui.mono)}>Tenant {active.tenantId}</span>
              )}
            </div>
          )}
          {edges.length > 0 && (
            <ul {...stylex.props(styles.list)}>
              {edges.map((edge) => (
                <li
                  key={JSON.stringify([
                    edge.subjectTenantId,
                    edge.sourceUri,
                    edge.predicate,
                    edge.objectTenantId,
                    edge.targetUri,
                  ])}
                  {...stylex.props(styles.relationship)}
                >
                  {endpoint(edge.subjectTenantId, edge.sourceUri)}
                  <span {...stylex.props(styles.link)}>
                    <span {...stylex.props(styles.line)} />
                    <span>
                      <VisuallyHidden>{edge.predicate}</VisuallyHidden>
                      <span aria-hidden="true">
                        {edge.predicate.toLowerCase().replaceAll("_", " ")}
                      </span>
                    </span>
                    <span {...stylex.props(styles.line)} />
                  </span>
                  {endpoint(edge.objectTenantId, edge.targetUri)}
                </li>
              ))}
            </ul>
          )}
          {(nodes.length > 1 || !active) &&
            nodes
              .filter((n) => !connected.has(ref(n.tenantId, n.sidUri)))
              .map((n) => endpoint(n.tenantId, n.sidUri))}
        </section>
      )}
    </>
  )
}
