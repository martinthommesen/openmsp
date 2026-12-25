import { WorkItemKind } from "@openmsp/rpc-contracts"
import { Button, InlineAlert } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useQueryClient } from "@tanstack/react-query"
import { useId, useLayoutEffect, useRef, useState } from "react"
import {
  isTerminalWorkItemState,
  personaCacheKey,
  type WorkItemRow,
  workItemStateLabel,
} from "../runtime/openmsp_data"
import {
  statusRequest,
  submitStatus,
  type TicketStatus,
} from "../runtime/ticketActions"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { isWorkspaceEligibleRole } from "../runtime/persona"
import { useShellContext } from "../router"
import { CommandReview } from "./CommandReview"
import { timelineKey } from "./useTicketNotes"
import { ui } from "./workspace.styles"

type Review = { ticket: WorkItemRow; state: TicketStatus; reason: string }
type Notice = { error: boolean; message: string }
const requestFor = ({ ticket, state, reason }: Review) =>
  statusRequest(ticket, state, reason)

export function useTicketActions(
  ticket: WorkItemRow | undefined,
  tenant: string,
  activeAlarms: number,
) {
  const { persona } = useShellContext()
  const scope = JSON.stringify([
    personaCacheKey(persona),
    ticket?.tenantId,
    ticket?.id,
  ])
  const commands = useCommandAttempts(scope)
  const query = useQueryClient()
  const [review, setReview] = useState<Review>()
  const [notice, setNotice] = useState<Notice>()
  const hint = useId()
  const status = useRef<HTMLDivElement>(null)
  const restoreFocus = useRef(false)
  const busy = commands.pending("status")
  const canEdit = isWorkspaceEligibleRole(persona.role)
  const terminal = !!ticket && isTerminalWorkItemState(ticket.lifecycleState)
  const retry = review && commands.isRetry("status", requestFor(review))
  const stale = review && review.ticket.version !== ticket?.version
  useLayoutEffect(() => {
    setReview(undefined)
    setNotice(undefined)
  }, [scope])
  useLayoutEffect(() => {
    if (review || busy) restoreFocus.current = true
    else if (restoreFocus.current) {
      restoreFocus.current = false
      if (document.activeElement === document.body) {
        const target =
          status.current ?? document.getElementById(`ticket-${ticket?.id}`)
        target?.focus()
      }
    }
  }, [review, busy, ticket?.id, notice])

  async function apply(intent: Review) {
    if (
      busy ||
      !canEdit ||
      !ticket ||
      ticket.id !== intent.ticket.id ||
      ticket.tenantId !== intent.ticket.tenantId
    )
      return
    const request = requestFor(intent)
    if (
      intent.ticket.version !== ticket.version &&
      !commands.isRetry("status", request)
    )
      return
    setNotice(undefined)
    try {
      const result = await commands.run("status", request, (body, signal) =>
        submitStatus(intent.ticket, body, signal),
      )
      if (!result) return
      setReview(undefined)
      const key = intent.ticket.displayKey
      if (result === "changed" || result === "unavailable") {
        setNotice({
          error: true,
          message:
            result === "changed"
              ? `${key} changed before you saved. Review the latest status and try again.`
              : `Could not update ${key}. Refresh the queue to check your access and the current status.`,
        })
      } else {
        setNotice({
          error: false,
          message:
            result === "saved"
              ? `${key} · ${workItemStateLabel(intent.state)}`
              : `Status change confirmed for ${key}. Check the queue for the latest status.`,
        })
      }
      void query.invalidateQueries({
        queryKey: timelineKey(persona, intent.ticket),
      })
    } catch {
      setNotice({
        error: true,
        message: `Could not confirm the change to ${intent.ticket.displayKey}. Retry with the same details to check the original request.`,
      })
    }
  }
  function start() {
    if (
      !ticket ||
      terminal ||
      review ||
      busy ||
      ticket.kind === WorkItemKind.SERVICE_ORDER ||
      ticket.lifecycleState === "IN_PROGRESS"
    )
      return
    restoreFocus.current = true
    void apply({ ticket, state: "IN_PROGRESS", reason: "" })
  }
  if (!canEdit || !ticket || ticket.kind === WorkItemKind.SERVICE_ORDER)
    return { start, controls: null }
  const change = ticket.kind === WorkItemKind.CHANGE
  const waiting =
    ticket.lifecycleState.startsWith("WAITING_") ||
    ticket.lifecycleState.startsWith("AWAITING_") ||
    ticket.lifecycleState === "HELD" ||
    ticket.lifecycleState === "PENDING"
  const awaitingCustomer = [
    "WAITING_CUSTOMER",
    "AWAITING_CLIENT_INFO",
    "AWAITING_CLIENT_SIGN_OFF",
  ].includes(ticket.lifecycleState)
  const finish = review?.state === "RESOLVED" || review?.state === "COMPLETED"
  const action = finish
    ? change
      ? "Complete change"
      : "Resolve ticket"
    : "Await customer"
  function edit(next?: Review) {
    setNotice(undefined)
    setReview(next)
  }
  const feedback = notice && (
    <InlineAlert
      tone={notice.error ? "error" : "healthy"}
      message={notice.message}
      onDismiss={() => setNotice(undefined)}
    />
  )
  const controls = (
    <>
      {!terminal && (
        <div {...stylex.props(ui.actions)}>
          {ticket.lifecycleState !== "IN_PROGRESS" && (
            <Button compact variant="primary" disabled={busy} onClick={start}>
              {busy && !review
                ? "Saving…"
                : waiting
                  ? "Resume work"
                  : "Start work"}
            </Button>
          )}
          {!awaitingCustomer && (
            <Button
              compact
              disabled={busy}
              onClick={() =>
                edit({
                  ticket,
                  state: change ? "WAITING_CUSTOMER" : "AWAITING_CLIENT_INFO",
                  reason: "",
                })
              }
            >
              Await customer…
            </Button>
          )}
          <Button
            compact
            disabled={busy}
            onClick={() =>
              edit({
                ticket,
                state: change ? "COMPLETED" : "RESOLVED",
                reason: "",
              })
            }
          >
            {change ? "Complete change…" : "Resolve ticket…"}
          </Button>
        </div>
      )}
      {!review && notice && (
        <div tabIndex={-1} ref={status} {...stylex.props(ui.wrap)}>
          {feedback}
        </div>
      )}
      {review && (
        <CommandReview
          title={action}
          action={retry ? "Retry change" : action}
          busy={busy}
          danger={false}
          blocked={!!stale && !retry}
          onClose={() => edit()}
          onConfirm={() => void apply(review)}
        >
          <div>
            <div {...stylex.props(ui.meta)}>
              {tenant} · {review.ticket.displayKey}
            </div>
            <strong>{review.ticket.title}</strong>
          </div>
          <p {...stylex.props(ui.description)}>
            Change status from{" "}
            {workItemStateLabel(review.ticket.lifecycleState)} to{" "}
            {workItemStateLabel(review.state)}.
          </p>
          {finish ? (
            <p {...stylex.props(ui.description)}>
              This stops SLA timers and resolves any linked on-call pages.{" "}
              {activeAlarms > 0
                ? `${activeAlarms} active ${activeAlarms === 1 ? "alarm stays" : "alarms stay"} open.`
                : "Alarms are managed separately."}
            </p>
          ) : (
            !change && (
              <label {...stylex.props(ui.label)}>
                Waiting for
                <select
                  value={review.state}
                  disabled={busy || stale}
                  onChange={(e) =>
                    edit({
                      ...review,
                      state:
                        e.currentTarget.value === "AWAITING_CLIENT_SIGN_OFF"
                          ? "AWAITING_CLIENT_SIGN_OFF"
                          : "AWAITING_CLIENT_INFO",
                    })
                  }
                  {...stylex.props(ui.field)}
                >
                  <option value="AWAITING_CLIENT_INFO">
                    Customer information
                  </option>
                  <option value="AWAITING_CLIENT_SIGN_OFF">
                    Customer sign-off
                  </option>
                </select>
              </label>
            )
          )}
          <label {...stylex.props(ui.label)}>
            {finish
              ? "Resolution summary (optional)"
              : "Reason for waiting (optional)"}
            <textarea
              value={review.reason}
              disabled={busy || stale}
              aria-describedby={hint}
              placeholder={
                statusRequest(review.ticket, review.state).statusChangeReason
              }
              onChange={(e) =>
                edit({ ...review, reason: e.currentTarget.value })
              }
              {...stylex.props(ui.field, ui.textarea)}
            />
          </label>
          <div id={hint} {...stylex.props(ui.meta)}>
            Everyone with access to this ticket can read this update.
          </div>
          {stale && !busy && (
            <p role="status" {...stylex.props(ui.description)}>
              {retry
                ? "The ticket changed. Retry to check the original request, or cancel to see the current status."
                : "This ticket changed. Cancel and review the latest status before continuing."}
            </p>
          )}
          {feedback}
        </CommandReview>
      )}
    </>
  )
  return { start, controls }
}
