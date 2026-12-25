import { type TimelineEntry } from "@openmsp/rpc-contracts"
import { Button, InlineAlert } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery } from "@tanstack/react-query"
import { useId } from "react"
import {
  runWithResilientRpc,
  workItemStateLabel,
} from "../runtime/openmsp_data"
import { tenantRows } from "../runtime/tenant_rows"
import { timelineEvents } from "../runtime/timeline"
import { canViewTier, ticketAudiences } from "../runtime/visibility"
import { InlineMarkdown } from "./InlineMarkdown"
import type { TicketNotes } from "./useTicketNotes"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  timeline: {
    inlineSize: "100%",
    minInlineSize: 0,
    overflowWrap: "anywhere",
    display: "flex",
    flexDirection: "column",
    gap: "0.625rem",
  },
  heading: { margin: 0, fontWeight: 650, fontSize: "0.9375rem" },
  entries: {
    listStyle: "none",
    padding: 0,
    margin: 0,
  },
  entry: {
    borderTopWidth: "1px",
    borderTopColor: tokens.borderDefault,
    borderTopStyle: "solid",
    paddingBlock: "0.75rem",
    display: "grid",
    minInlineSize: 0,
    gap: "0.375rem",
    fontSize: "0.875rem",
    lineHeight: 1.5,
    ":last-child": { paddingBottom: 0 },
  },
  event: { fontSize: "0.875rem", margin: 0, fontWeight: 600 },
  text: {
    whiteSpace: "pre-wrap",
    overflowWrap: "anywhere",
    margin: 0,
  },
  earlier: {
    cursor: "pointer",
    color: tokens.textPrimary,
    fontWeight: 600,
    fontSize: "0.875rem",
    paddingBlock: "0.5rem",
    ":hover": { textDecorationLine: "underline" },
  },
  byline: {
    display: "flex",
    flexWrap: "wrap",
    alignItems: "baseline",
    columnGap: "0.5rem",
    rowGap: "0.125rem",
  },
  note: {
    minInlineSize: 0,
    paddingTop: "0.75rem",
    borderTopWidth: "1px",
    borderTopColor: tokens.borderDefault,
    borderTopStyle: "solid",
  },
  input: {
    fieldSizing: "content",
    height: "auto",
    minBlockSize: "4.5lh",
    maxBlockSize: "10lh",
    inlineSize: "100%",
  },
})

type EventRow = Awaited<ReturnType<typeof timelineEvents>>[number]

function author(entry: TimelineEntry, actorId: string) {
  if (entry.authorPseudonymId === actorId) return "You"
  if (entry.authorKind === "system") return "System"
  if (entry.authorKind === "ai_agent") return "AI agent"
  return entry.authorPseudonymId
    ? "Member " + entry.authorPseudonymId.slice(-8)
    : "Member"
}

function eventLabel(entry: TimelineEntry) {
  const from = entry.fromLifecycleState
  const to = entry.toLifecycleState
  if (to)
    return from
      ? `${workItemStateLabel(from)} to ${workItemStateLabel(to)}`
      : `Status changed to ${workItemStateLabel(to)}`
  switch (entry.entryType) {
    case "APPROVAL_EVENT":
      return "Approval"
    case "SWARM_BROADCAST":
      return "Incident update"
    case "AGENT_DIAGNOSTIC":
      return "Diagnostic"
    default:
      return ""
  }
}

function Updates({ rows, actorId }: { rows: EventRow[]; actorId: string }) {
  return (
    <ol
      role="list"
      aria-label="Ticket updates, newest first"
      {...stylex.props(styles.entries)}
    >
      {rows.map(({ entry, timestamp, when }) => {
        const event = eventLabel(entry)
        const reason = entry.statusChangeReason.trim()
        return (
          <li key={entry.id} {...stylex.props(styles.entry)}>
            <div {...stylex.props(styles.byline)}>
              <strong>{author(entry, actorId)}</strong>
              {timestamp && (
                <time dateTime={timestamp} {...stylex.props(ui.meta)}>
                  {when}
                </time>
              )}
            </div>
            {event && <p {...stylex.props(styles.event)}>{event}</p>}
            {reason && reason !== entry.bodyTokenizedMd.trim() && (
              <p {...stylex.props(styles.text)}>{reason}</p>
            )}
            {entry.bodyTokenizedMd && (
              <p {...stylex.props(styles.text)}>
                <InlineMarkdown text={entry.bodyTokenizedMd} />
              </p>
            )}
            <span {...stylex.props(ui.meta)}>
              {ticketAudiences.get(entry.visibility)}
            </span>
          </li>
        )
      })}
    </ol>
  )
}

export function TicketTimeline({ notes }: { notes: TicketNotes }) {
  const { ticket, persona, key, draft, edit, pending, post } = notes
  const label = useId()
  const audience = useId()
  const field = useId()
  const tiers = [...ticketAudiences].filter(([tier]) =>
    canViewTier(persona.role, tier),
  )
  const history = useQuery({
    queryKey: key,
    gcTime: 0,
    refetchOnWindowFocus: "always",
    retry: false,
    queryFn: async ({ signal }) => {
      const scope = { tenantId: ticket.tenantId, workItemId: ticket.id }
      const rows = await runWithResilientRpc(
        "OperationsService.ListTimelineEntries",
        (c, s) =>
          tenantRows(scope.tenantId, async (page) => {
            const result = await c.operations.listTimelineEntries(
              { ...scope, page },
              { signal: s },
            )
            return { rows: result.entries, page: result.page }
          }),
        signal,
      )
      return timelineEvents(rows, scope, persona.role)
    },
  })
  const events = history.isError ? [] : (history.data ?? [])
  const recent = 5
  return (
    <div {...stylex.props(styles.timeline)}>
      <div {...stylex.props(ui.rowBetween)}>
        <h3 {...stylex.props(styles.heading)}>Ticket updates</h3>
        <Button
          compact
          aria-label={`Refresh updates for ${ticket.displayKey}`}
          disabled={history.isFetching}
          onClick={() => void history.refetch()}
        >
          Refresh
        </Button>
      </div>
      {history.isLoading ? (
        <p {...stylex.props(ui.meta)}>Loading ticket updates…</p>
      ) : history.isError ? (
        <InlineAlert
          tone="error"
          message={
            history.error instanceof Error
              ? history.error.message
              : "Could not load ticket updates. Select Refresh to try again."
          }
        />
      ) : events.length ? (
        <>
          <Updates rows={events.slice(0, recent)} actorId={persona.actorId} />
          {events.length > recent && (
            <details>
              <summary {...stylex.props(styles.earlier)}>
                Earlier updates ({events.length - recent})
              </summary>
              <Updates rows={events.slice(recent)} actorId={persona.actorId} />
            </details>
          )}
        </>
      ) : (
        <p {...stylex.props(ui.meta)}>No updates yet.</p>
      )}
      <form
        aria-busy={pending}
        onSubmit={(e) => {
          e.preventDefault()
          void post()
        }}
        {...stylex.props(ui.formStack, styles.note)}
      >
        <label htmlFor={field} {...stylex.props(ui.label)}>
          Note
        </label>
        {tiers.length === 1 && (
          <span id={label} {...stylex.props(ui.meta)}>
            Everyone with ticket access can read this note.
          </span>
        )}
        <textarea
          id={field}
          required
          rows={3}
          placeholder="Diagnostic finding or client update"
          aria-describedby={tiers.length === 1 ? label : undefined}
          value={draft.body}
          onChange={(e) => edit({ body: e.currentTarget.value })}
          {...stylex.props(ui.field, ui.textarea, styles.input)}
        />
        <div {...stylex.props(ui.fieldRow)}>
          {tiers.length > 1 && (
            <label htmlFor={audience} {...stylex.props(ui.label, ui.grow)}>
              Who can read this note
              <select
                id={audience}
                value={draft.visibility}
                onChange={(e) =>
                  edit({ visibility: Number(e.currentTarget.value) })
                }
                {...stylex.props(ui.field)}
              >
                {tiers.map(([tier, name]) => (
                  <option key={tier} value={tier}>
                    {name}
                  </option>
                ))}
              </select>
            </label>
          )}
          <Button
            type="submit"
            variant="primary"
            disabled={
              pending ||
              !draft.body.trim() ||
              !canViewTier(persona.role, draft.visibility)
            }
          >
            {pending ? "Posting…" : "Post Note"}
          </Button>
        </div>
        {draft.notice && <InlineAlert {...draft.notice} />}
      </form>
    </div>
  )
}
