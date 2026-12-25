import type { PageResponse } from "@openmsp/rpc-contracts"
import { Button, InlineAlert } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query"
import { useLayoutEffect, useRef, type Ref } from "react"
import { useShellContext } from "../router"
import { runWithResilientRpc } from "../runtime/openmsp_data"
import { ui } from "./workspace.styles"

type Item = { id: string; tenantId: string }
type Request = {
  pageToken: string
  pageSize: number
  includeTotalCount: boolean
}

function useInventory<T extends Item>(
  tenantId: string,
  active: boolean,
  name: string,
  load: (
    page: Request,
    signal: AbortSignal,
  ) => Promise<{ rows: T[]; page: PageResponse | undefined }>,
) {
  const { persona } = useShellContext()
  const client = useQueryClient()
  const queryKey = [name, persona.actorId, persona.role, tenantId]
  const query = useInfiniteQuery({
    queryKey,
    enabled: active && !!tenantId,
    initialPageParam: "",
    gcTime: 0,
    staleTime: 0,
    refetchOnWindowFocus: "always",
    queryFn: async ({ pageParam, signal }) => {
      const { rows, page } = await load(
        { pageToken: pageParam, pageSize: 20, includeTotalCount: true },
        signal,
      )
      const next = page?.nextPageToken || undefined
      if (
        rows.some((r) => !r.id || r.tenantId !== tenantId) ||
        (next && (!rows.length || next === pageParam))
      )
        throw new Error(
          "The server returned an inconsistent inventory. Refresh to start again.",
        )
      return { rows, next, total: page?.totalCount }
    },
    getNextPageParam: (last) => last.next,
  })
  const items = query.data?.pages.flatMap((p) => p.rows) ?? []
  const total = query.data?.pages.at(-1)?.total
  return {
    items,
    total,
    query,
    reload: () => client.invalidateQueries({ queryKey }),
    stale: query.isRefetchError || query.isRefetching,
  }
}

export function useIntegrationInventory(
  tenantId: string,
  tab: "connectors" | "webhooks",
) {
  const connectors = useInventory(
    tenantId,
    tab === "connectors",
    "integrations-connectors",
    async (page, signal) => {
      const result = await runWithResilientRpc(
        "ConnectorService.ListConnectorBindings",
        (c, s) =>
          c.connector.listConnectorBindings({ tenantId, page }, { signal: s }),
        signal,
      )
      return { rows: result.bindings, page: result.page }
    },
  )
  const subscriptions = useInventory(
    tenantId,
    tab === "webhooks",
    "integrations-hub-subs",
    async (page, signal) => {
      const result = await runWithResilientRpc(
        "EventHubService.ListHubSubscriptions",
        (c, s) =>
          c.eventHub.listHubSubscriptions({ tenantId, page }, { signal: s }),
        signal,
      )
      return { rows: result.subscriptions, page: result.page }
    },
  )
  return { connectors, subscriptions }
}

export const inventoryStyles = stylex.create({
  list: {
    display: "grid",
    gap: "0.875rem",
    minInlineSize: 0,
    padding: 0,
    listStyleType: "none",
    margin: 0,
  },
  row: {
    minInlineSize: 0,
    display: "grid",
    gap: "0.375rem",
    overflowWrap: "anywhere",
    paddingBlockStart: { default: "0.875rem", ":first-child": 0 },
    borderTopColor: tokens.borderDefault,
    borderTopStyle: "solid",
    borderTopWidth: { default: "1px", ":first-child": 0 },
  },
  name: { fontSize: "0.9375rem", margin: 0, lineHeight: 1.35, fontWeight: 650 },
  jump: {
    display: { default: "none", "@media (max-width: 50rem)": "inline-flex" },
  },
})

type Inventory = ReturnType<typeof useIntegrationInventory>[
  "connectors" | "subscriptions"]

export function InventoryHeader({
  title,
  noun,
  inventory,
  tenantId,
  headingRef,
  registrationId,
}: {
  title: string
  noun: string
  inventory: Inventory
  tenantId: string
  headingRef: Ref<HTMLHeadingElement>
  registrationId?: string | undefined
}) {
  const { query, items, total } = inventory
  const count = items.length
  return (
    <>
      <div {...stylex.props(ui.panelHeader)}>
        <h2 ref={headingRef} tabIndex={-1} {...stylex.props(ui.heading)}>
          {title}
        </h2>
        {!!tenantId && (
          <div {...stylex.props(ui.buttonRow)}>
            {registrationId && (
              <span {...stylex.props(inventoryStyles.jump)}>
                <Button
                  compact
                  onClick={() =>
                    document.getElementById(registrationId)?.focus()
                  }
                >
                  Go to registration
                </Button>
              </span>
            )}
            <Button
              compact
              disabled={query.isFetching}
              aria-label={
                query.isRefetchError || query.isLoadingError
                  ? "Retry " + noun
                  : "Refresh " + noun
              }
              onClick={() => void query.refetch({ cancelRefetch: false })}
            >
              {query.isRefetching
                ? "Refreshing…"
                : query.isRefetchError || query.isLoadingError
                  ? "Retry"
                  : "Refresh"}
            </Button>
          </div>
        )}
      </div>
      {tenantId &&
        (query.isLoadingError || query.isRefetchError ? (
          <InlineAlert
            tone="error"
            message={
              count
                ? `Could not refresh ${noun}. Showing saved results. Retry before making changes.`
                : `Could not load ${noun}. Retry to see current results.`
            }
          />
        ) : query.isLoading ? (
          <p role="status" {...stylex.props(ui.meta)}>
            Loading {noun}…
          </p>
        ) : !count ? (
          <p {...stylex.props(ui.meta)}>
            No {noun} registered for this tenant.
          </p>
        ) : (
          <p {...stylex.props(ui.meta)}>
            {query.hasNextPage && total !== undefined && total > BigInt(count)
              ? `Showing ${count} of ${total}`
              : `${count} ${count === 1 ? noun.slice(0, -1) : noun}`}
            {count > 1 && " · Newest first"}
          </p>
        ))}
    </>
  )
}

type MoreQuery = {
  hasNextPage: boolean
  isFetching: boolean
  isFetchingNextPage: boolean
  isFetchNextPageError: boolean
  isRefetchError: boolean
  fetchNextPage: (options: { cancelRefetch: boolean }) => Promise<unknown>
}

export function LoadMore({
  query,
  count,
  noun,
  active,
  focus,
}: {
  query: MoreQuery
  count: number
  noun: string
  active: boolean
  focus: (firstNewIndex: number) => void
}) {
  const pending = useRef<{ index: number; button: HTMLButtonElement } | null>(
    null,
  )
  useLayoutEffect(() => {
    if (!active) pending.current = null
    const request = pending.current
    if (!request || query.isFetching) return
    pending.current = null
    const current = document.activeElement
    if (current !== request.button && current !== document.body) return
    if (count > request.index) focus(request.index)
    else request.button.focus()
  }, [active, count, query.isFetching, focus])
  if (!query.hasNextPage) return null
  return (
    <div {...stylex.props(ui.formStack)}>
      {query.isFetchNextPageError && (
        <InlineAlert
          tone="error"
          message={`Could not load more ${noun}. The items above are still available.`}
        />
      )}
      <div>
        <Button
          compact
          disabled={query.isFetching || query.isRefetchError}
          onClick={(e) => {
            pending.current = { index: count, button: e.currentTarget }
            void query.fetchNextPage({ cancelRefetch: false })
          }}
        >
          {query.isFetchingNextPage
            ? "Loading…"
            : query.isFetchNextPageError
              ? "Retry loading " + noun
              : "Load more " + noun}
        </Button>
      </div>
    </div>
  )
}
