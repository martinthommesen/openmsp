import { Button, InlineAlert, StatusBadge } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useQuery } from "@tanstack/react-query"
import React from "react"

import { useShellContext } from "../router"
import { runWithResilientRpc } from "../runtime/openmsp_data"
import { topologyScope } from "../runtime/topology"
import { BlastRadiusGraph, CorrelatedChanges } from "./BlastRadiusGraph"
import { ui } from "./workspace.styles"

export function useTopologyImpact(tenantId: string, uri: string) {
  const { persona } = useShellContext()
  const scope = topologyScope(persona, tenantId)
  const enabled = !!tenantId && !!uri && persona.role !== "client_requester"
  const target = [...scope, "impact", uri]
  const blast = useQuery({
    queryKey: [...target, "services"],
    enabled,
    staleTime: 0,
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "TopologyService.GetBlastRadius",
        (c, rpcSignal) =>
          c.topology.getBlastRadius(
            { targetTenantId: tenantId, targetSidUris: [uri] },
            { signal: rpcSignal },
          ),
        { signal },
      ),
  })
  const changes = useQuery({
    queryKey: [...target, "changes"],
    enabled,
    staleTime: 0,
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "TopologyService.CorrelateRecentChanges",
        (c, rpcSignal) =>
          c.topology.correlateRecentChanges(
            { tenantId, originSidUri: uri, lookbackSeconds: 7200, maxHops: 4 },
            { signal: rpcSignal },
          ),
        { signal },
      ),
  })
  const data =
    enabled && blast.isSuccess && !blast.isPaused ? blast.data : undefined
  return {
    tenantId,
    uri,
    enabled,
    target,
    blast,
    changes,
    data,
    matched: data?.matchedTargetSidUris[0],
  }
}

export function TicketImpact({
  tenantId,
  uri,
}: {
  tenantId: string
  uri: string
}) {
  const impact = useTopologyImpact(tenantId, uri)
  return <TopologyImpact impact={impact} />
}

export function TopologyImpact({
  impact,
  children,
}: {
  readonly impact: ReturnType<typeof useTopologyImpact>
  readonly children?: React.ReactNode
}) {
  const { tenantId, uri, enabled, target, blast, changes, data, matched } =
    impact
  const report = React.useRef<HTMLHeadingElement>(null)
  const history = React.useRef<HTMLHeadingElement>(null)
  const summary = data?.redactedSummary
  const unknown = (summary?.unresolvedTargetCount ?? 0) > 0
  const count =
    (data?.authorizedImpactedServices?.length ?? 0) +
    (summary?.redactedTotalCfsCount ?? 0)
  return (
    <section {...stylex.props(ui.panel)}>
      <div {...stylex.props(ui.panelHeader)}>
        <h2 ref={report} tabIndex={-1} {...stylex.props(ui.heading)}>
          {children ? "Blast Radius & Changes" : "Topology Blast Radius"}
        </h2>
        {enabled && (
          <span role="status">
            {blast.isPaused ? (
              "Impact unavailable offline"
            ) : blast.isError ? (
              <StatusBadge tone="critical">Impact Query Failed</StatusBadge>
            ) : blast.isPending || blast.isFetching ? (
              "Checking impact…"
            ) : unknown ? (
              <StatusBadge tone="warning">Unknown target</StatusBadge>
            ) : data?.targetIsStale && !count ? (
              <StatusBadge tone="warning">Stale impact data</StatusBadge>
            ) : (
              <StatusBadge tone={count ? "critical" : "neutral"}>
                {count === 0
                  ? "No known impact"
                  : count === 1
                    ? "1 service impacted"
                    : `${count} services impacted`}
              </StatusBadge>
            )}
          </span>
        )}
      </div>
      {children}
      {!enabled ? (
        <p {...stylex.props(ui.meta)}>
          {!tenantId
            ? "Choose a target tenant to inspect its inventory and dependencies."
            : children
              ? "Select an inventory node or enter a SID or alias to check which services it affects."
              : "Link a resource to this work item to see affected services and recent changes."}
        </p>
      ) : (
        <>
          <div {...stylex.props(ui.meta)}>
            Results for <code {...stylex.props(ui.mono)}>{uri}</code>
            {matched && matched !== uri && (
              <div>
                Resolved target{" "}
                <code {...stylex.props(ui.mono)}>{matched}</code>
              </div>
            )}
          </div>
          {blast.isPaused ? (
            <InlineAlert
              tone="warning"
              message="Reconnect to check service impact. The graph will refresh automatically."
            />
          ) : blast.isError ? (
            <QueryFailure
              label="impact"
              error={blast.error}
              retry={() => blast.refetch()}
              destination={report}
              pending={blast.isFetching}
            />
          ) : unknown ? (
            <InlineAlert
              tone="warning"
              message="The graph could not resolve this URI. Check the tenant, inventory and alias mappings. Service impact is unknown."
            />
          ) : (
            data && (
              <>
                {data.targetIsStale && (
                  <InlineAlert
                    tone="warning"
                    message="The target or graph snapshot is stale. Verify current dependencies before acting."
                  />
                )}
                <BlastRadiusGraph
                  key={JSON.stringify([...target, matched])}
                  nodes={data.subgraphNodes ?? []}
                  edges={data.subgraphEdges ?? []}
                  impactedServices={data.authorizedImpactedServices ?? []}
                  redactedSummary={summary}
                  primaryResourceUri={matched ?? uri}
                  primaryTenantId={tenantId}
                />
              </>
            )
          )}
          <h3 ref={history} tabIndex={-1} {...stylex.props(ui.heading)}>
            Changes in the last 2 hours
          </h3>
          {changes.isPaused ? (
            <p {...stylex.props(ui.meta)}>Reconnect to load recent changes.</p>
          ) : changes.isError ? (
            <QueryFailure
              label="changes"
              error={changes.error}
              retry={() => changes.refetch()}
              destination={history}
              pending={changes.isFetching}
            />
          ) : changes.isPending || changes.isFetching ? (
            <p role="status" {...stylex.props(ui.meta)}>
              Checking recent changes…
            </p>
          ) : changes.data.changes?.length ? (
            <CorrelatedChanges
              changes={changes.data.changes}
              tenantId={tenantId}
            />
          ) : blast.isPaused ||
            blast.isPending ||
            blast.isFetching ? null : !unknown && !blast.isError && data ? (
            <p {...stylex.props(ui.meta)}>No changes found within four hops.</p>
          ) : (
            <p {...stylex.props(ui.meta)}>
              No changes returned. Verify the target before ruling out a recent
              change.
            </p>
          )}
        </>
      )}
    </section>
  )
}

export function QueryFailure({
  label,
  error,
  retry,
  destination,
  pending,
}: {
  readonly label: string
  readonly error: unknown
  readonly retry: () => Promise<unknown>
  readonly destination: React.RefObject<HTMLElement | null>
  readonly pending: boolean
}) {
  return (
    <>
      <InlineAlert
        tone="error"
        message={`Could not load ${label}. ${error instanceof Error ? error.message : "Try again."}`}
      />
      <div {...stylex.props(ui.actions)}>
        <Button
          compact
          disabled={pending}
          onClick={() => {
            // The retry control can unmount as soon as a new request starts.
            destination.current?.focus()
            void retry()
          }}
        >
          Retry {label}
        </Button>
      </div>
    </>
  )
}
