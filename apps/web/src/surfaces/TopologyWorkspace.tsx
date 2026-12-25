import { SidEntityLayer, type PageResponse } from "@openmsp/rpc-contracts"
import { Button, InlineAlert, StatusBadge } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import {
  useInfiniteQuery,
  useQueryClient,
  type UseInfiniteQueryResult,
} from "@tanstack/react-query"
import React, { useEffect, useId, useRef, useState } from "react"

import { layerNames } from "../components/BlastRadiusGraph"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import {
  TenantWorkspace,
  WorkspaceHeading,
  type TenantScope,
  useTenantSwitch,
} from "../components/TenantWorkspace"
import {
  TopologyCommand,
  type TopologyEdit,
} from "../components/TopologyCommand"
import { LoadMore } from "../components/LoadMore"
import {
  TopologyImpact,
  useTopologyImpact,
  QueryFailure,
} from "../components/TopologyImpact"
import { EventTime } from "../components/EventTime"
import { ui } from "../components/workspace.styles"
import { useShellContext } from "../router"
import { runWithResilientRpc } from "../runtime/openmsp_data"
import { isWorkspaceEligibleRole } from "../runtime/persona"
import { isTargetUri, topologyScope } from "../runtime/topology"

const styles = stylex.create({
  entries: {
    fontSize: "0.875rem",
    padding: 0,
    margin: 0,
    listStyle: "none",
    overflowWrap: "anywhere",
  },
  entry: {
    padding: "0.625rem 0",
    borderBottomWidth: "1px",
    borderBottomColor: tokens.borderDefault,
    borderBottomStyle: "solid",
  },
  node: {
    boxSizing: "border-box",
    inlineSize: "100%",
    font: "inherit",
    color: tokens.textPrimary,
    backgroundColor: "transparent",
    borderWidth: 0,
    padding: "0.625rem",
    textAlign: "start",
    overflowWrap: "anywhere",
    cursor: "pointer",
    ":hover": { backgroundColor: tokens.bgSubtle },
    ":focus-visible": {
      outline: "2px solid",
      outlineColor: tokens.focusRing,
      outlineOffset: "1px",
    },
  },
  selected: {
    backgroundColor: tokens.bgSelected,
    outlineColor: tokens.accent,
    outlineStyle: "solid",
    outlineWidth: "1px",
    outlineOffset: "-1px",
    borderRadius: tokens.radiusSm,
    ":hover": { backgroundColor: tokens.bgSelected },
    ":focus-visible": {
      outlineColor: tokens.focusRing,
      outlineOffset: "1px",
      outlineWidth: "2px",
    },
  },
})

const paging = {
  initialPageParam: "",
  getNextPageParam: (
    last: { page?: PageResponse },
    _all: unknown[],
    _token: string,
    seen: string[],
  ) => {
    const next = last.page?.nextPageToken
    return next && !seen.includes(next) ? next : undefined
  },
}
const page = (pageToken: string) => ({
  pageSize: 25,
  pageToken,
  includeTotalCount: !pageToken,
})

function PageControls({
  query,
  heading,
  list,
  label,
  empty,
  count,
  total,
}: {
  heading: React.RefObject<HTMLHeadingElement | null>
  list: React.RefObject<HTMLUListElement | null>
  query: UseInfiniteQueryResult
  label: "nodes" | "aliases"
  empty: string
  count: number
  total?: bigint
}) {
  const showTotal =
    query.hasNextPage && total !== undefined && total > BigInt(count)
  const noun =
    count === 1 && !showTotal ? (label === "nodes" ? "node" : "alias") : label
  return (
    <>
      {query.isError && !query.isFetchNextPageError && (
        <QueryFailure
          label={label}
          retry={() => query.refetch()}
          destination={heading}
          error={query.error}
          pending={query.isFetching}
        />
      )}
      <div {...stylex.props(ui.rowBetween)}>
        <span role="status" {...stylex.props(ui.meta)}>
          {query.isPaused
            ? "Waiting for a connection"
            : query.isPending
              ? `Loading ${label}…`
              : count
                ? `${count}${showTotal ? ` of ${total}` : ""} ${noun}`
                : query.isError
                  ? ""
                  : empty}
        </span>
        <LoadMore
          query={query}
          count={count}
          noun={label}
          active={!query.isPaused}
          focus={(i) =>
            list.current?.children[i]?.querySelector("button")?.focus()
          }
        />
      </div>
    </>
  )
}

export function TopologyWorkspace({
  initialTargetUri = "",
}: {
  readonly initialTargetUri?: string
}) {
  return (
    <TenantWorkspace>
      {(scope) => (
        <TopologyEditor scope={scope} initial={initialTargetUri.trim()} />
      )}
    </TenantWorkspace>
  )
}

function TopologyEditor({
  scope,
  initial,
}: {
  scope: TenantScope
  initial: string
}) {
  const { activeTenantId: tenantId } = scope
  const { persona, authorizedTenants } = useShellContext()
  const tenantName =
    authorizedTenants.find((t) => t.id === tenantId)?.displayName ?? tenantId
  const canEdit = isWorkspaceEligibleRole(persona.role)
  const queryClient = useQueryClient()
  const key = topologyScope(persona, tenantId)
  const [layer, setLayer] = useState(SidEntityLayer.UNSPECIFIED)
  const [draft, setDraft] = useState(initial)
  const [submitted, setSubmitted] = useState(initial)
  const [edit, setEdit] = useState<TopologyEdit | null>(null)
  const [banner, setBanner] = useState<{
    tone: "info" | "error" | "healthy" | "warning"
    message: string
  } | null>(null)
  const search = useRef<HTMLInputElement>(null)
  const nodeList = useRef<HTMLUListElement>(null)
  const aliasList = useRef<HTMLUListElement>(null)
  const nodeHeading = useRef<HTMLHeadingElement>(null)
  const aliasHeading = useRef<HTMLHeadingElement>(null)
  const inputId = useId()
  const errorId = useId()
  const { requestTargetTenantChange, requestHeaderTenantChange, switchDialog } =
    useTenantSwitch(scope, !!edit, "Topology")
  const invalid = submitted !== "" && !isTargetUri(submitted)
  const showError = invalid && draft.trim() === submitted
  const uri = invalid ? "" : submitted

  useEffect(() => {
    setDraft(initial)
    setSubmitted(initial)
  }, [initial])

  const impact = useTopologyImpact(tenantId, uri)
  const selected = impact.matched ?? uri
  const inventory = useInfiniteQuery({
    ...paging,
    queryKey: [...key, "inventory", layer],
    enabled: !!tenantId,
    queryFn: ({ pageParam, signal }) =>
      runWithResilientRpc(
        "TopologyService.ListNodes",
        (c, s) =>
          c.topology.listNodes(
            { tenantId, sidLayer: layer, page: page(pageParam) },
            { signal: s },
          ),
        signal,
      ),
  })
  const mappings = useInfiniteQuery({
    ...paging,
    queryKey: [...key, "aliases"],
    enabled: !!tenantId,
    queryFn: ({ pageParam, signal }) =>
      runWithResilientRpc(
        "TopologyService.ListEntityAliases",
        (c, s) =>
          c.topology.listEntityAliases(
            { tenantId, page: page(pageParam) },
            { signal: s },
          ),
        signal,
      ),
  })
  const nodes = (inventory.data?.pages.flatMap((p) => p.nodes) ?? []).filter(
    (n) => n.tenantId === tenantId,
  )
  const aliases = mappings.data?.pages.flatMap((p) => p.aliases) ?? []
  function inspect(value: string) {
    setDraft(value)
    setSubmitted(value)
    if (uri && value === uri)
      void queryClient.invalidateQueries({ queryKey: [...key, "impact", uri] })
    search.current?.focus()
  }

  return (
    <div {...stylex.props(ui.page)}>
      <OperatorShellHeader
        onTenantChange={requestHeaderTenantChange}
        onBannerMessage={setBanner}
      />
      <main {...stylex.props(ui.main)}>
        <WorkspaceHeading
          title="Topology"
          scope={scope}
          onTargetChange={requestTargetTenantChange}
          aggregateLabel="Select a tenant"
        />
        {banner && (
          <InlineAlert {...banner} onDismiss={() => setBanner(null)} />
        )}
        <div {...stylex.props(ui.columns)}>
          <TopologyImpact impact={impact}>
            <form
              hidden={!tenantId}
              onSubmit={(e) => {
                e.preventDefault()
                inspect(draft.trim())
              }}
            >
              <div {...stylex.props(ui.fieldRow)}>
                <label htmlFor={inputId} {...stylex.props(ui.label, ui.grow)}>
                  Origin SID Resource URI
                  <input
                    ref={search}
                    id={inputId}
                    value={draft}
                    required
                    spellCheck={false}
                    aria-invalid={showError}
                    aria-describedby={showError ? errorId : undefined}
                    onChange={(e) => setDraft(e.target.value)}
                    {...stylex.props(ui.field)}
                  />
                </label>
                <Button
                  type="submit"
                  variant="primary"
                  disabled={!draft.trim()}
                >
                  Inspect impact
                </Button>
              </div>
              {showError && (
                <p id={errorId} role="alert" {...stylex.props(ui.error)}>
                  Enter a complete URI such as
                  sid:resource:cluster:deployment/api or a mapped external URI.
                </p>
              )}
            </form>
          </TopologyImpact>
          {tenantId && (
            <section {...stylex.props(ui.panel)}>
              <div {...stylex.props(ui.panelHeader)}>
                <h2
                  ref={nodeHeading}
                  tabIndex={-1}
                  {...stylex.props(ui.heading)}
                >
                  SID inventory
                </h2>
                {canEdit && (
                  <Button compact onClick={() => setEdit({ kind: "attest" })}>
                    Attest resource
                  </Button>
                )}
              </div>
              <label {...stylex.props(ui.control)}>
                Layer
                <select
                  value={layer}
                  onChange={(e) => setLayer(Number(e.target.value))}
                  {...stylex.props(ui.field, ui.grow)}
                >
                  {Object.entries(layerNames).map(([id, name]) => (
                    <option key={id} value={id}>
                      {name}
                    </option>
                  ))}
                </select>
              </label>
              {nodes.length > 0 && (
                <ul ref={nodeList} {...stylex.props(styles.entries)}>
                  {nodes.map((n) => (
                    <li key={n.sidUri}>
                      <button
                        type="button"
                        aria-pressed={n.sidUri === selected}
                        onClick={() => inspect(n.sidUri)}
                        {...stylex.props(
                          ui.formStack,
                          styles.entry,
                          styles.node,
                          n.sidUri === selected && styles.selected,
                        )}
                      >
                        <span {...stylex.props(ui.rowBetween, ui.full)}>
                          <strong>
                            {n.displayName || layerNames[n.sidLayer]}
                          </strong>
                          {n.isStale && (
                            <StatusBadge tone="warning">Stale</StatusBadge>
                          )}
                          <span {...stylex.props(ui.meta)}>
                            {n.subtype || layerNames[n.sidLayer]}
                          </span>
                        </span>
                        <code {...stylex.props(ui.mono)}>{n.sidUri}</code>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
              <PageControls
                query={inventory}
                heading={nodeHeading}
                list={nodeList}
                key={layer}
                label="nodes"
                empty={
                  layer
                    ? "No nodes in this layer. Select another layer to continue."
                    : "No inventory yet. Connect a source or attest a resource to populate this tenant."
                }
                count={nodes.length}
                total={inventory.data?.pages[0]?.page?.totalCount}
              />
            </section>
          )}
        </div>
        {tenantId && (
          <section {...stylex.props(ui.panel)}>
            <div {...stylex.props(ui.panelHeader)}>
              <h2
                ref={aliasHeading}
                tabIndex={-1}
                {...stylex.props(ui.heading)}
              >
                Entity aliases
              </h2>
              {canEdit && (
                <Button
                  compact
                  onClick={() =>
                    setEdit({
                      kind: "create",
                      canonical: uri.startsWith("sid:") ? uri : "",
                    })
                  }
                >
                  Add alias
                </Button>
              )}
            </div>
            {aliases.length > 0 && (
              <ul ref={aliasList} {...stylex.props(styles.entries)}>
                {aliases.map((a) => (
                  <li
                    key={a.aliasUri}
                    {...stylex.props(ui.rowBetween, styles.entry)}
                  >
                    <div {...stylex.props(ui.grow, ui.formStack)}>
                      <strong {...stylex.props(ui.mono)}>{a.aliasUri}</strong>
                      <span {...stylex.props(ui.meta)}>
                        Resolves to{" "}
                        <code {...stylex.props(ui.mono)}>
                          {a.canonicalSidUri}
                        </code>
                      </span>
                      <span {...stylex.props(ui.meta)}>
                        {a.sourceConnector}
                        {a.updatedAt && (
                          <>
                            {" "}
                            · <EventTime at={a.updatedAt} />
                          </>
                        )}
                      </span>
                    </div>
                    <div {...stylex.props(ui.buttonRow)}>
                      <Button
                        compact
                        aria-label={`Inspect ${a.aliasUri}`}
                        onClick={() => inspect(a.aliasUri)}
                      >
                        Inspect
                      </Button>
                      {canEdit && (
                        <>
                          <Button
                            compact
                            aria-label={`Edit ${a.aliasUri}`}
                            onClick={() => setEdit({ kind: "edit", alias: a })}
                          >
                            Edit
                          </Button>
                          <Button
                            compact
                            aria-label={`Delete ${a.aliasUri}`}
                            onClick={() =>
                              setEdit({ kind: "delete", alias: a })
                            }
                          >
                            Delete
                          </Button>
                        </>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
            <PageControls
              query={mappings}
              heading={aliasHeading}
              list={aliasList}
              label="aliases"
              empty="No aliases yet. An alias connects an external telemetry URI to a canonical SID."
              count={aliases.length}
              total={mappings.data?.pages[0]?.page?.totalCount}
            />
          </section>
        )}
      </main>
      {switchDialog}
      {edit && canEdit && (
        <TopologyCommand
          edit={edit}
          tenantId={tenantId}
          tenantName={tenantName}
          onClose={() => setEdit(null)}
          conflict={() => void queryClient.invalidateQueries({ queryKey: key })}
          saved={(message) => {
            setEdit(null)
            setBanner({ tone: "healthy", message })
            void queryClient.invalidateQueries({ queryKey: key })
          }}
        />
      )}
    </div>
  )
}
