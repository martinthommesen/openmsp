import { Code } from "@connectrpc/connect"
import { RpcCallError } from "@openmsp/rpc-contracts"
import { Button, InlineAlert } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Link } from "@tanstack/react-router"
import { useId, useMemo, useRef, useState } from "react"
import { useShellContext } from "../router"
import { isStaleReview, runWithResilientRpc } from "../runtime/openmsp_data"
import {
  relatedTicket,
  type linkRequest,
  type TicketLabel,
} from "../runtime/ticketLinks"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { CommandReview } from "./CommandReview"
import { LinkTicketDialog } from "./LinkTicketDialog"
import { ui } from "./workspace.styles"

type Relationship = ReturnType<typeof relatedTicket>
type Notice = { tone: "healthy" | "warning"; message: string }

const styles = stylex.create({
  list: { margin: 0, padding: 0, listStyle: "none" },
  row: {
    display: "flex",
    alignItems: "baseline",
    flexWrap: "wrap",
    gap: "0.375rem 0.75rem",
    ":not(:first-child)": {
      paddingTop: "0.625rem",
      borderTopWidth: "1px",
      borderTopColor: tokens.borderDefault,
      borderTopStyle: "solid",
    },
  },
  detail: {
    flex: "1 1 11rem",
    minInlineSize: 0,
    fontSize: "0.875rem",
    lineHeight: 1.5,
    overflowWrap: "anywhere",
  },
  link: {
    display: "inline-block",
    color: tokens.accent,
    fontWeight: 650,
    textUnderlineOffset: "0.2em",
    maxInlineSize: "100%",
    minHeight: "1.5rem",
  },
})

export function TicketLinks({
  ticket,
  tenant,
  items,
}: {
  ticket: TicketLabel
  tenant: string
  items: readonly TicketLabel[]
}) {
  const { persona } = useShellContext()
  const scope = [
    "ticket-links",
    persona.actorId,
    persona.role,
    ticket.tenantId,
  ] as const
  const queryKey = [...scope, ticket.id]
  const commands = useCommandAttempts(JSON.stringify(queryKey))
  const pending = commands.pending("relationship")
  const client = useQueryClient()
  const links = useQuery({
    queryKey,
    gcTime: 0,
    refetchOnWindowFocus: "always",
    retry: false,
    queryFn: async ({ signal }) => {
      const res = await runWithResilientRpc(
        "OperationsService.ListWorkItemLinks",
        (c, s) =>
          c.operations.listWorkItemLinks(
            { tenantId: ticket.tenantId, workItemId: ticket.id },
            { signal: s },
          ),
        signal,
      )
      return res.links.map((link) => relatedTicket(ticket, link))
    },
  })
  const tickets = useMemo(
    () =>
      items.filter(
        (row) => row.tenantId === ticket.tenantId && row.id !== ticket.id,
      ),
    [items, ticket.tenantId, ticket.id],
  )
  const visible = useMemo(
    () => new Map(tickets.map((row) => [row.id, row])),
    [tickets],
  )
  const rows = links.isSuccess
    ? links.data.filter(
        (row) => visible.get(row.id)?.displayKey === row.displayKey,
      )
    : []
  const [editing, setEditing] = useState<"new" | Relationship>()
  const [error, setError] = useState("")
  const [notice, setNotice] = useState<Notice>()
  const heading = useId()
  const title = useRef<HTMLHeadingElement>(null)
  function edit(next?: "new" | Relationship) {
    setEditing(next)
    setNotice(undefined)
    setError("")
  }
  async function save(
    change: ReturnType<typeof linkRequest> | { linkId: string },
  ) {
    setError("")
    const remove = "linkId" in change
    try {
      const committed = remove
        ? await commands.run(
            "relationship",
            { tenantId: ticket.tenantId, linkId: change.linkId },
            async (req, signal) => {
              const result = await runWithResilientRpc(
                "OperationsService.UnlinkWorkItems",
                (c, s) => c.operations.unlinkWorkItems(req, { signal: s }),
                signal,
              )
              if (!result.auditSeal) throw new Error("Missing removal receipt")
              return true
            },
          )
        : await commands.run("relationship", change, async (req, signal) => {
            const result = await runWithResilientRpc(
              "OperationsService.LinkWorkItems",
              (c, s) => c.operations.linkWorkItems(req, { signal: s }),
              signal,
            )
            const link = result.link
            if (
              !link?.id ||
              !result.auditSeal ||
              link.sourceWorkItemId !== req.sourceWorkItemId ||
              link.targetWorkItemId !== req.targetWorkItemId ||
              link.linkKind !== req.linkKind
            )
              throw new Error("Missing link receipt")
            return true
          })
      if (!committed) return
      setNotice({
        tone: "healthy",
        message: remove
          ? "Link removed. Both tickets are unchanged."
          : "Tickets linked.",
      })
    } catch (e) {
      if (
        isStaleReview(e) ||
        (e instanceof RpcCallError && e.code === Code.AlreadyExists)
      ) {
        setNotice({
          tone: "warning",
          message: isStaleReview(e)
            ? "A ticket or link is no longer available. Review the latest list."
            : "These tickets already have that relationship.",
        })
      } else {
        setError(
          e instanceof RpcCallError && e.code === Code.PermissionDenied
            ? "You no longer have permission to manage both tickets."
            : "Could not confirm the change. Retry with the same details to check the result.",
        )
        return
      }
    }
    setEditing(undefined)
    await client.invalidateQueries({ queryKey: scope })
    if (remove && document.activeElement === document.body)
      title.current?.focus()
  }

  return (
    <section aria-labelledby={heading} {...stylex.props(ui.panel, ui.wrap)}>
      <div {...stylex.props(ui.panelHeader)}>
        <h2
          id={heading}
          tabIndex={-1}
          ref={title}
          {...stylex.props(ui.heading)}
        >
          Related tickets
        </h2>
        {tickets.length > 0 && links.isSuccess && (
          <Button compact disabled={pending} onClick={() => edit("new")}>
            Link ticket
          </Button>
        )}
      </div>
      {notice && (
        <InlineAlert {...notice} onDismiss={() => setNotice(undefined)} />
      )}
      {links.isPending ? (
        <p role="status" {...stylex.props(ui.meta)}>
          Loading related tickets…
        </p>
      ) : links.isError ? (
        <>
          <InlineAlert tone="error" message="Could not load related tickets." />
          <div>
            <Button
              compact
              disabled={links.isFetching}
              onClick={() => void links.refetch()}
            >
              Retry links
            </Button>
          </div>
        </>
      ) : rows.length === 0 ? (
        <p {...stylex.props(ui.meta)}>
          {tickets.length
            ? `No links for ${ticket.displayKey}.`
            : `No other tickets visible in ${tenant}.`}
        </p>
      ) : (
        <ul {...stylex.props(ui.formStack, styles.list)}>
          {rows.map((row) => (
            <li key={row.linkId} {...stylex.props(styles.row)}>
              <div {...stylex.props(styles.detail)}>
                {row.label.slice(0, 1).toUpperCase() + row.label.slice(1)}{" "}
                <Link
                  to="/triage"
                  search={{ item: row.id }}
                  hash={`ticket-${row.id}`}
                  {...stylex.props(styles.link)}
                >
                  {row.displayKey}
                </Link>
                <p {...stylex.props(ui.meta)}>{visible.get(row.id)?.title}</p>
              </div>
              <Button
                compact
                aria-label={`Remove link · ${ticket.displayKey} ${row.label} ${row.displayKey}`}
                disabled={pending}
                onClick={() => edit(row)}
              >
                Remove
              </Button>
            </li>
          ))}
        </ul>
      )}
      {editing === "new" ? (
        <LinkTicketDialog
          ticket={ticket}
          tenant={tenant}
          tickets={tickets}
          pending={pending}
          onClose={() => edit()}
          submit={(request) => void save(request)}
          error={error}
          clearError={() => setError("")}
        />
      ) : (
        editing && (
          <CommandReview
            title="Remove ticket link?"
            action="Remove link"
            danger
            busy={pending}
            blocked={false}
            onClose={() => edit()}
            onConfirm={() => void save({ linkId: editing.linkId })}
          >
            <p {...stylex.props(ui.description)}>
              {tenant} · <strong>{ticket.displayKey}</strong> {editing.label}{" "}
              <strong>{editing.displayKey}</strong>
            </p>
            <p {...stylex.props(ui.description)}>
              Only the link will be removed. Both tickets will keep their status
              and history.
            </p>
            {error && <InlineAlert tone="error" message={error} />}
          </CommandReview>
        )
      )}
    </section>
  )
}
