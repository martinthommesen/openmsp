import { timestampDate } from "@bufbuild/protobuf/wkt"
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
import {
  TopologyImpact,
  topologyScope,
  QueryFailure,
} from "../components/TopologyImpact"
import { ui } from "../components/workspace.styles"
import { useShellContext } from "../router"
import { runWithResilientRpc } from "../runtime/openmsp_data"
import { isWorkspaceEligibleRole } from "../runtime/persona"
import { targetUri } from "../runtime/topology"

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
    boxShadow: `inset 3px 0 0 ${tokens.accent}`,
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
  includeTotalCount: true,
})

function PageControls({
  query,
  label,
  empty,
  count,
  total,
}: {
  query: UseInfiniteQueryResult
  label: "nodes" | "aliases"
  empty: string
  count: number
  total?: bigint
}) {
  const noun =
    count === 1 && Number(total ?? 1) <= 1
      ? label === "nodes"
        ? "node"
        : "alias"
      : label
  const more = () => {
    if (!query.isFetching) void query.fetchNextPage({ cancelRefetch: false })
  }
  return (
    <>
      {query.isError && (
        <QueryFailure
          label={label}
          retry={query.isFetchNextPageError ? more : () => void query.refetch()}
          error={query.error}
          pending={query.isFetching}
        />
      )}
      <div {...stylex.props(ui.rowBetween)}>
        <span role="status" {...stylex.props(ui.meta)}>
          {query.isPending
            ? `Loading ${label}…`
            : count
              ? `${count}${Number(total) > count ? ` of ${total}` : ""} ${noun}`
              : query.isError
                ? ""
                : empty}
        </span>
        {query.hasNextPage && !query.isError && (
          <Button compact disabled={query.isFetching} onClick={more}>
            {query.isFetchingNextPage ? "Loading…" : `Load more ${label}`}
          </Button>
        )}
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
  const inputId = useId()
  const errorId = useId()
  const { requestTargetTenantChange, requestHeaderTenantChange, switchDialog } =
    useTenantSwitch(scope, !!edit, "Topology")
  const invalid = submitted !== "" && !targetUri(submitted)
  const showError = invalid && draft.trim() === submitted
  const uri = invalid ? "" : submitted

  useEffect(() => {
    setDraft(initial)
    setSubmitted(initial)
  }, [initial])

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
          <TopologyImpact tenantId={tenantId} uri={uri}>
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
                <h2 {...stylex.props(ui.heading)}>SID inventory</h2>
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
                <ul {...stylex.props(styles.entries)}>
                  {nodes.map((n) => (
                    <li key={n.sidUri}>
                      <button
                        type="button"
                        aria-pressed={n.sidUri === uri}
                        onClick={() => inspect(n.sidUri)}
                        {...stylex.props(
                          ui.formStack,
                          styles.entry,
                          styles.node,
                          n.sidUri === uri && styles.selected,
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
                label="nodes"
                empty={
                  layer
                    ? "No nodes in this layer. Select another layer to continue."
                    : "No inventory yet. Connect a source or attest a resource to populate this tenant."
                }
                count={nodes.length}
                total={inventory.data?.pages.at(-1)?.page?.totalCount}
              />
            </section>
          )}
        </div>
        {tenantId && (
          <section {...stylex.props(ui.panel)}>
            <div {...stylex.props(ui.panelHeader)}>
              <h2 {...stylex.props(ui.heading)}>Entity aliases</h2>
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
              <ul {...stylex.props(styles.entries)}>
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
                            ·{" "}
                            <time
                              dateTime={timestampDate(
                                a.updatedAt,
                              ).toISOString()}
                            >
                              {timestampDate(a.updatedAt).toLocaleString()}
                            </time>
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
              label="aliases"
              empty="No aliases yet. An alias connects an external telemetry URI to a canonical SID."
              count={aliases.length}
              total={mappings.data?.pages.at(-1)?.page?.totalCount}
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
