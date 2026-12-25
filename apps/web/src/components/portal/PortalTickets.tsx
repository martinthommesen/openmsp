import { useLayoutEffect, useMemo, useRef, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { WorkItemKind } from "@openmsp/rpc-contracts"
import { Button, InlineAlert, StatusBadge } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useShellContext } from "../../router"
import {
  type WorkItemRow,
  isTerminalWorkItemState,
  reconcileRequesterWorkItems,
  workItemKindName,
  workItemStateLabel,
  workItemTone,
} from "../../runtime/openmsp_data"
import { candidateTickets } from "../../runtime/ticketSearch"
import { OrderProgress } from "../OrderProgress"
import { TicketTimeline } from "../TicketTimeline"
import { WorkItemAttachmentsPanel } from "../WorkItemAttachmentsPanel"
import { type useTicketNotes } from "../useTicketNotes"
import { ui } from "../workspace.styles"

const styles = stylex.create({
  list: { listStyleType: "none", margin: 0, padding: 0 },
  row: {
    minInlineSize: 0,
    paddingBlock: "0.75rem",
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  title: {
    margin: 0,
    fontSize: "0.9375rem",
    fontWeight: 600,
    lineHeight: 1.4,
    overflowWrap: "anywhere",
  },
  key: {
    fontFamily: tokens.fontMono,
    fontWeight: 550,
    fontSize: "0.8125rem",
    color: tokens.textSecondary,
  },
  body: { display: "grid", gap: "0.45rem", minInlineSize: 0 },
  about: {
    display: "flex",
    alignItems: "baseline",
    flexWrap: "wrap",
    gap: "0.25rem 0.625rem",
  },
  heading: {
    flex: "1 1 15rem",
    minInlineSize: 0,
    scrollMarginBlockStart: "1rem",
  },
  controls: { gap: "0.375rem" },

  expanded: { paddingBottom: "1rem" },
})

const batch = 5
const byKey = new Intl.Collator("en", { numeric: true, sensitivity: "base" })

export function PortalTickets({
  tenantId,
  items,
  createdId,
  notesFor,
  waiting,
}: {
  tenantId: string
  items: readonly WorkItemRow[]
  createdId: string | null
  notesFor: ReturnType<typeof useTicketNotes>
  waiting: boolean
}) {
  const { persona, syncStatus } = useShellContext()
  const requester = persona.role === "client_requester"
  const refresh = useQuery({
    queryKey: ["requester-tickets", persona.actorId, persona.role, tenantId],
    enabled: requester,
    refetchOnMount: "always",
    refetchOnWindowFocus: "always",
    queryFn: async ({ signal }) => {
      await reconcileRequesterWorkItems(tenantId, signal)
      // TanStack DB owns the rows. Query tracks the refresh, including failures.
      return null
    },
  })
  const [files, setFiles] = useState(createdId)
  const [history, setHistory] = useState<string>()
  const [filter, setFilter] = useState("")
  const [limit, setLimit] = useState(batch)
  const input = useRef<HTMLInputElement>(null)
  const list = useRef<HTMLUListElement>(null)
  const firstNew = useRef<number | null>(null)
  useLayoutEffect(() => {
    if (!createdId) return
    setFilter("")
    setLimit(batch)
    setFiles(createdId)
    setHistory(undefined)
  }, [createdId])
  useLayoutEffect(() => {
    if (firstNew.current === null) return
    list.current?.children.item(firstNew.current)?.querySelector("h3")?.focus()
    firstNew.current = null
  }, [limit])
  const sorted = useMemo(
    () =>
      [...items].sort(
        (a, b) =>
          Number(b.id === createdId) - Number(a.id === createdId) ||
          Number(isTerminalWorkItemState(a.lifecycleState)) -
            Number(isTerminalWorkItemState(b.lifecycleState)) ||
          byKey.compare(b.displayKey, a.displayKey) ||
          a.id.localeCompare(b.id),
      ),
    [items, createdId],
  )
  const matches = useMemo(
    () => candidateTickets(sorted, filter),
    [sorted, filter],
  )
  const pending =
    waiting || (requester ? refresh.isPending : syncStatus.status === "LOADING")
  const stale = requester
    ? refresh.isError
    : syncStatus.status === "SYNC_ERROR" || syncStatus.status === "STALE"
  const searchable = items.length > batch || !!filter
  const heading = useRef<HTMLHeadingElement>(null)
  return (
    <section {...stylex.props(ui.panel)}>
      <div {...stylex.props(ui.panelHeader)}>
        <h2
          ref={heading}
          id="portal-tickets"
          tabIndex={-1}
          {...stylex.props(ui.heading)}
        >
          Tickets and orders
        </h2>
        {requester && (
          <Button
            compact
            disabled={refresh.isFetching}
            onClick={() => void refresh.refetch()}
          >
            {refresh.isFetching ? "Refreshing…" : "Refresh"}
          </Button>
        )}
      </div>
      {stale && (
        <InlineAlert
          tone="error"
          message={
            requester
              ? "Could not refresh tickets. Select Refresh to try again."
              : "Ticket updates are delayed. Check that your connection is working."
          }
        />
      )}
      {!items.length && !stale && (
        <p role="status" {...stylex.props(ui.description)}>
          {pending
            ? "Loading tickets and orders…"
            : "No tickets or orders to show for this organization."}
        </p>
      )}
      {searchable && (
        <search aria-label="Tickets and orders">
          <label {...stylex.props(ui.label)}>
            Find a ticket or order
            <input
              ref={input}
              type="search"
              value={filter}
              placeholder="Key, title or ID"
              onChange={(e) => {
                setFilter(e.target.value)
                setLimit(batch)
              }}
              {...stylex.props(ui.field, ui.full)}
            />
          </label>
        </search>
      )}
      {searchable && (
        <div {...stylex.props(ui.rowBetween)}>
          <p role="status" {...stylex.props(ui.meta)}>
            {matches.length
              ? `Showing ${Math.min(limit, matches.length)} of ${matches.length}${filter.trim() ? " matches" : ""}`
              : "No matching tickets or orders."}
          </p>
          {filter && (
            <Button
              compact
              onClick={() => {
                const target = items.length > batch ? input : heading
                target.current?.focus()
                setFilter("")
                setLimit(batch)
              }}
            >
              Clear search
            </Button>
          )}
        </div>
      )}
      {matches.length > 0 && (
        <ul ref={list} role="list" {...stylex.props(styles.list)}>
          {matches.slice(0, limit).map((wi) => {
            const historyOpen = history === wi.id
            const filesOpen = files === wi.id
            return (
              <li
                key={wi.id}
                {...stylex.props(
                  styles.row,
                  (filesOpen || historyOpen) && styles.expanded,
                )}
              >
                <div {...stylex.props(styles.body)}>
                  <div {...stylex.props(ui.rowBetween)}>
                    <div {...stylex.props(styles.about, ui.wrap)}>
                      <span {...stylex.props(styles.key)}>{wi.displayKey}</span>
                      <span {...stylex.props(ui.meta)}>
                        {workItemKindName(wi.kind)}
                      </span>
                    </div>
                    <StatusBadge tone={workItemTone(wi.lifecycleState)}>
                      {workItemStateLabel(wi.lifecycleState)}
                    </StatusBadge>
                  </div>
                  <div {...stylex.props(ui.rowBetween)}>
                    <h3
                      tabIndex={-1}
                      {...stylex.props(styles.title, styles.heading)}
                    >
                      {wi.title}
                    </h3>
                    <div {...stylex.props(ui.actions, styles.controls)}>
                      <Button
                        compact
                        aria-expanded={historyOpen}
                        aria-label={`History for ${wi.displayKey}`}
                        onClick={() =>
                          setHistory(historyOpen ? undefined : wi.id)
                        }
                      >
                        History
                      </Button>
                      <Button
                        compact
                        aria-expanded={filesOpen}
                        aria-label={`Files for ${wi.displayKey}`}
                        onClick={() => setFiles(filesOpen ? null : wi.id)}
                      >
                        Files
                      </Button>
                    </div>
                  </div>
                  {wi.kind === WorkItemKind.SERVICE_ORDER && (
                    <OrderProgress order={wi} />
                  )}
                  {historyOpen && <TicketTimeline notes={notesFor(wi)} />}
                  {filesOpen && (
                    <WorkItemAttachmentsPanel
                      tenantId={wi.tenantId}
                      workItemId={wi.id}
                      displayKey={wi.displayKey}
                      persona={persona}
                    />
                  )}
                </div>
              </li>
            )
          })}
        </ul>
      )}
      {matches.length > limit && (
        <Button
          onClick={() => {
            firstNew.current = limit
            setLimit(limit + batch)
          }}
        >
          Show {Math.min(batch, matches.length - limit)} more
        </Button>
      )}
    </section>
  )
}
