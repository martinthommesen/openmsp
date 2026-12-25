import {
  type Blueprint,
  type KnowledgeEntrySummary,
  WorkItemKind,
} from "@openmsp/rpc-contracts"
import { Button, InlineAlert } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useId, useLayoutEffect, useRef, useState } from "react"
import { useShellContext } from "../../router"
import { isVisibleArticle } from "../../runtime/knowledge"
import { runWithResilientRpc } from "../../runtime/openmsp_data"
import { ArticleReader, ArticleResult } from "../KnowledgeArticle"
import { InlineMarkdown } from "../InlineMarkdown"
import { ui } from "../workspace.styles"

const styles = stylex.create({
  citation: {
    overflow: "hidden",
    borderRadius: tokens.radiusMd,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgSurface,
  },
  citationActions: { paddingInline: "0.75rem", paddingBottom: "0.75rem" },
  field: { flex: "1 1 14rem", minInlineSize: 0 },
  answer: { fontSize: "0.875rem", lineHeight: 1.55, overflowWrap: "anywhere" },
})

type Recommendation = {
  entry: Blueprint
  fields?: Record<string, unknown> | undefined
}
type HelpResult = {
  text: string
  articles?: readonly KnowledgeEntrySummary[]
  replacement?: Recommendation | undefined
}

function readFields(json: string) {
  if (!json) return undefined
  let fields: unknown
  try {
    fields = JSON.parse(json)
  } catch {
    fields = undefined
  }
  if (!fields || typeof fields !== "object" || Array.isArray(fields))
    throw new Error("The suggested fields could not be read.")
  return fields as Record<string, unknown>
}

export function PortalHelp({
  tenantId,
  query,
  onEdit,
  busy,
  catalog,
  orderRevision,
  ticketVisible,
  hasTicketDraft,
  hasOrderDraft,
  openTicket,
  openOrder,
}: {
  tenantId: string
  query: string
  onEdit: (query: string) => void
  busy: boolean
  catalog: readonly Blueprint[]
  orderRevision: string
  ticketVisible: boolean
  hasTicketDraft: boolean
  hasOrderDraft: boolean
  openTicket: (summary: string) => void
  openOrder: (order: Recommendation) => void
}) {
  const { persona } = useShellContext()
  const inputId = useId()
  const input = useRef<HTMLInputElement>(null)
  const feedback = useRef<HTMLDivElement>(null)
  const focusFeedback = useRef(false)
  const [result, setResult] = useState<HelpResult>()
  const [reading, setReading] = useState<string>()
  const [failure, setFailure] = useState<string>()
  const [searching, setSearching] = useState(false)
  const pending = useRef<AbortController | null>(null)
  // A response is a suggestion for the form as it was when the user asked.
  // Switching modes or starting to type in a blank draft takes precedence.
  useLayoutEffect(() => {
    setSearching(false)
    if (busy) {
      setResult(undefined)
      setFailure(undefined)
    }
    return () => {
      pending.current?.abort()
      pending.current = null
    }
  }, [busy, query, orderRevision, ticketVisible, hasTicketDraft, hasOrderDraft])
  useLayoutEffect(() => {
    if (focusFeedback.current) feedback.current?.focus()
    focusFeedback.current = false
  }, [result])
  function finish(text: string) {
    focusFeedback.current = true
    setResult({ text })
  }
  const utterance = query.trim()
  async function find() {
    if (!utterance || busy || pending.current) return
    const request = new AbortController()
    pending.current = request
    setSearching(true)
    setFailure(undefined)
    setResult(undefined)
    try {
      const answer = await runWithResilientRpc(
        "CatalogService.RouteConversationalIntent",
        (client, signal) =>
          client.catalog.routeConversationalIntent(
            { tenantId, userUtterance: utterance },
            { signal },
          ),
        { signal: request.signal },
      )
      if (request.signal.aborted) return
      const help: HelpResult = {
        text: answer.assistantReplyMd,
        articles: answer.citedKnowledge.filter((article) =>
          isVisibleArticle(article, persona.role, tenantId),
        ),
      }
      if (answer.recommendedWorkItemKind === WorkItemKind.TROUBLE_TICKET) {
        openTicket(utterance)
        if (hasTicketDraft)
          help.text += " Your existing ticket draft is unchanged."
        else if (!help.text.trim()) help.text = "Review the ticket below."
      } else if (answer.recommendedBlueprintId) {
        const entry = catalog.find(
          (bp) => bp.id === answer.recommendedBlueprintId,
        )
        if (!entry || entry.orderUnavailableReason)
          help.text += " This service is unavailable in the current catalog."
        else {
          const order = {
            entry,
            fields: readFields(answer.prefilledFieldsJson),
          }
          if (hasOrderDraft) help.replacement = order
          else openOrder(order)
        }
      }
      if (!help.text.trim() && !help.articles?.length && !help.replacement)
        help.text = answer.recommendedBlueprintId
          ? "Review the suggested service below."
          : "No suggestions found. You can open a ticket for help."
      setResult(help)
    } catch (error) {
      if (!request.signal.aborted)
        setFailure(
          error instanceof Error
            ? error.message
            : "Could not find help. Try again.",
        )
    } finally {
      if (pending.current === request) {
        pending.current = null
        setSearching(false)
      }
    }
  }
  const replacement = result?.replacement
  return (
    <>
      <search aria-label="Find a solution">
        <form
          method="post"
          onSubmit={(e) => {
            e.preventDefault()
            void find()
          }}
          {...stylex.props(ui.formStack)}
        >
          <label htmlFor={inputId} {...stylex.props(ui.label)}>
            What do you need help with?
          </label>
          <div {...stylex.props(ui.actions)}>
            <div {...stylex.props(styles.field)}>
              <input
                ref={input}
                id={inputId}
                name="intent"
                required
                type="search"
                value={query}
                placeholder="Request a staging namespace"
                onChange={(e) => {
                  setResult(undefined)
                  setFailure(undefined)
                  onEdit(e.target.value)
                }}
                {...stylex.props(ui.field, ui.full)}
              />
            </div>
            <Button type="submit" disabled={!utterance || busy || searching}>
              {searching ? "Searching…" : "Find help"}
            </Button>
          </div>
        </form>
      </search>
      {failure && (
        <InlineAlert
          tone="error"
          message={failure}
          onDismiss={() => setFailure(undefined)}
        />
      )}
      {result?.text && (
        <div
          ref={feedback}
          tabIndex={-1}
          role="status"
          {...stylex.props(styles.answer)}
        >
          <InlineMarkdown text={result.text} />
        </div>
      )}
      {replacement && catalog.includes(replacement.entry) && (
        <div {...stylex.props(ui.listItem, ui.wrap)}>
          <p {...stylex.props(ui.description)}>
            Using the suggestion for <strong>{replacement.entry.title}</strong>{" "}
            will replace the current order details. Check Tickets and orders
            first if you’re waiting for confirmation.
          </p>
          <div {...stylex.props(ui.actions)}>
            <Button
              compact
              disabled={busy}
              onClick={() => {
                input.current?.focus()
                setResult(undefined)
              }}
            >
              Keep draft
            </Button>
            <Button
              compact
              disabled={busy}
              onClick={() => {
                openOrder(replacement)
                finish("Review the suggested service below.")
              }}
            >
              Replace order draft
            </Button>
          </div>
        </div>
      )}
      {result?.articles?.map((article) => (
        <article key={article.id} {...stylex.props(styles.citation)}>
          <ArticleResult
            article={article}
            onRead={() => setReading(article.id)}
          />
          <div {...stylex.props(ui.actions, styles.citationActions)}>
            <Button
              compact
              variant="primary"
              disabled={busy}
              onClick={() => finish("No new ticket was opened.")}
            >
              This solved my issue
            </Button>
            <Button
              compact
              disabled={busy}
              onClick={() => {
                openTicket(utterance)
                finish(
                  hasTicketDraft
                    ? "Your existing ticket draft is unchanged."
                    : "Review the ticket below.",
                )
              }}
            >
              I still need help
            </Button>
          </div>
        </article>
      ))}
      {reading && (
        <ArticleReader
          tenantId={tenantId}
          id={reading}
          onClose={() => setReading(undefined)}
        />
      )}
    </>
  )
}
