import { Code } from "@connectrpc/connect"
import {
  AlarmAckState,
  AlarmLifecycleState,
  RpcCallError,
} from "@openmsp/rpc-contracts"
import { Button, VisuallyHidden } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { and, eq, useLiveQuery } from "@tanstack/react-db"
import { useQueryClient } from "@tanstack/react-query"
import { useId, useLayoutEffect, useRef, useState } from "react"
import { useShellContext } from "../router"
import {
  activeAlarm,
  alarmRequest,
  submitAlarm,
  type AlarmReview,
} from "../runtime/alarmActions"
import { alarmsCollection, type AlarmRow } from "../runtime/openmsp_data"
import { isWorkspaceEligibleRole } from "../runtime/persona"
import type { TicketLabel } from "../runtime/ticketLinks"
import { eventTime } from "../runtime/time"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { CommandReview } from "./CommandReview"
import { SeverityBadge } from "./TicketStatus"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  section: { lineHeight: 1.5 },
  jump: {
    display: { default: "none", "@media (max-width: 46rem)": "inline-flex" },
  },
  empty: { position: "absolute" },
  alertText: { margin: 0, fontSize: "0.8125rem", color: tokens.textPrimary },
  list: { padding: 0, margin: 0, listStyle: "none" },
  item: {
    display: "grid",
    gridTemplateColumns: "minmax(0,1fr)",
    minInlineSize: 0,
    gap: "0.375rem",
    ":not(:first-child)": {
      borderTopWidth: "1px",
      borderTopColor: tokens.borderDefault,
      borderTopStyle: "solid",
      paddingTop: "0.875rem",
      marginTop: "0.875rem",
    },
  },
  summary: {
    cursor: "pointer",
    fontSize: "0.875rem",
    paddingBlock: "0.5rem",
    color: tokens.textPrimary,
    fontWeight: 550,
  },
  problem: { fontSize: "0.9375rem", fontWeight: 600 },
  identity: {
    fontSize: "0.75rem",
    fontFamily: tokens.fontMono,
    color: tokens.textSecondary,
  },
  context: { margin: 0, fontSize: "0.875rem" },
})
const actions = {
  acknowledge: {
    label: "Acknowledge alarm",
    effect:
      "Records you as the responder. Any on-call page still needs a separate acknowledgement.",
    success: "Acknowledgement recorded.",
  },
  release: {
    label: "Release acknowledgement",
    effect:
      "Removes the current acknowledgement so another responder can take over. The alarm stays active.",
    success: "Acknowledgement released.",
  },
  clear: {
    label: "Clear alarm",
    effect:
      "Closes the alarm and resolves any page linked to it. The ticket stays unchanged. A recurrence starts a new alarm.",
    success: "Alarm cleared. The ticket is unchanged.",
  },
} as const

const alarmId = (alarm: AlarmRow) => `ALM-${alarm.id.slice(-6).toUpperCase()}`

function AlarmSummary({ alarm, actor }: { alarm: AlarmRow; actor: string }) {
  const acknowledged = alarm.ackState === AlarmAckState.ACKNOWLEDGED
  const cleared = alarm.state === AlarmLifecycleState.CLEARED
  const when = cleared ? alarm.clearedAtMs : alarm.ackAtMs
  return (
    <>
      <div {...stylex.props(ui.actions, ui.meta)}>
        <SeverityBadge severity={alarm.severity} />
        {!cleared && (
          <span>
            {acknowledged
              ? alarm.ackActorPseudonymId === actor
                ? "Acknowledged by you"
                : "Acknowledged"
              : "Unacknowledged"}
          </span>
        )}
        {when != null && Number.isFinite(new Date(when).getTime()) && (
          <time dateTime={new Date(when).toISOString()}>
            {eventTime.format(when)}
          </time>
        )}
        {!cleared && alarm.suppressedByMaintId && (
          <span>Suppressed during maintenance</span>
        )}
      </div>
      <strong {...stylex.props(styles.problem)}>
        <bdi>
          {alarm.specificProblem || alarm.probableCause || alarm.alarmType}
        </bdi>
      </strong>
      {alarm.affectedResourceUri && (
        <bdi {...stylex.props(styles.identity)}>
          {alarm.affectedResourceUri}
        </bdi>
      )}
      <div {...stylex.props(ui.actions, ui.meta)}>
        <span>{alarmId(alarm)}</span>
        {alarm.sourceConnectorBindingId && (
          <span>Source …{alarm.sourceConnectorBindingId.slice(-8)}</span>
        )}
        {alarm.probableCause && alarm.specificProblem && (
          <bdi>{alarm.probableCause}</bdi>
        )}
      </div>
    </>
  )
}

export function useTicketAlarms(ticket: TicketLabel | undefined | null) {
  const headingId = useId()
  const page = useLiveQuery({
    query: (q) =>
      q
        .from({ alarm: alarmsCollection })
        .where(({ alarm }) =>
          and(
            eq(alarm.tenantId, ticket?.tenantId ?? ""),
            eq(alarm.workItemId, ticket?.id ?? ""),
          ),
        ),
  })
  const rows = page.data ?? []
  const active = rows.filter(activeAlarm)
  const history = rows.filter(
    (row) => row.state === AlarmLifecycleState.CLEARED,
  )
  return {
    isLoading: page.isLoading,
    isLoadingError: page.isLoadingError,
    headingId,
    active,
    history,
  }
}

type TicketAlarmData = ReturnType<typeof useTicketAlarms>

export function AlarmJump({ data }: { data: TicketAlarmData }) {
  if (!data.active.length && !data.history.length) return null
  return (
    <span {...stylex.props(styles.jump)}>
      <Button
        compact
        aria-controls={data.headingId}
        onClick={() => {
          const target = document.getElementById(data.headingId)
          target?.focus({ preventScroll: true })
          target?.scrollIntoView({ block: "center" })
        }}
      >
        View alarms ({data.active.length} active)
      </Button>
    </span>
  )
}

export function TicketAlarms({
  ticket,
  tenant,
  data: { isLoading, isLoadingError, headingId, active, history },
}: {
  ticket: TicketLabel
  tenant: string
  data: TicketAlarmData
}) {
  const { persona } = useShellContext()
  const canEdit = isWorkspaceEligibleRole(persona.role)
  const queryClient = useQueryClient()
  const scope = [persona.actorId, persona.role, ticket.tenantId] as const
  const commands = useCommandAttempts(JSON.stringify([...scope, ticket.id]))
  const [review, setReview] = useState<AlarmReview>()
  const [reason, setReason] = useState("")
  const [invalid, setInvalid] = useState(false)
  const [error, setError] = useState("")
  const [notice, setNotice] = useState("")
  const textarea = useRef<HTMLTextAreaElement>(null)
  const heading = useRef<HTMLHeadingElement>(null)
  const hintId = useId()
  const pending = commands.pending("alarm")
  const retry =
    review && commands.isRetry("alarm", alarmRequest(review, reason))
  const stale =
    !!review &&
    !active.some(
      (row) =>
        row.id === review.alarm.id && row.version === review.alarm.version,
    )

  // A clear or live update may remove the button that opened the dialog.
  const restoring = useRef(false)
  useLayoutEffect(() => {
    if (review) restoring.current = true
    else if (restoring.current) {
      restoring.current = false
      if (document.activeElement === document.body) heading.current?.focus()
    }
  }, [review])

  function edit(next?: AlarmReview) {
    setReview(next)
    setReason("")
    setInvalid(false)
    setError("")
    setNotice("")
  }

  async function save() {
    if (!review || pending || !canEdit || (stale && !retry)) return
    if (review.action === "clear" && !reason.trim()) {
      setInvalid(true)
      textarea.current?.focus()
      return
    }
    setError("")
    try {
      const result = await commands.run(
        "alarm",
        alarmRequest(review, reason),
        (req, signal) => submitAlarm(review, req, signal),
      )
      if (!result) return
      edit()
      if (result === "saved") {
        setNotice(
          `${alarmId(review.alarm)} · ${actions[review.action].success}${retry ? " Showing the current status." : ""}`,
        )
        await Promise.all(
          ["on-call", "gov-audit-entries"].map((key) =>
            queryClient.invalidateQueries({ queryKey: [key, ...scope] }),
          ),
        )
      } else {
        setNotice(
          result === "changed"
            ? "This alarm changed. Review its latest status before trying again."
            : "This alarm is no longer available for that change. Refresh to check its status.",
        )
      }
    } catch (e) {
      setError(
        e instanceof RpcCallError && e.code === Code.PermissionDenied
          ? "You no longer have permission to change this alarm."
          : "Could not confirm the change. Retry with the same details to check the result.",
      )
    }
  }
  if (!review && !notice) {
    if (isLoading)
      return (
        <p role="status" {...stylex.props(ui.meta)}>
          Loading alarms…
        </p>
      )
    if (isLoadingError)
      return (
        <p role="alert" {...stylex.props(ui.error)}>
          Could not load alarms. Refresh this ticket.
        </p>
      )
    if (!active.length && !history.length) return null
  }

  return (
    <section
      aria-labelledby={headingId}
      {...stylex.props(ui.panel, ui.wrap, styles.section)}
    >
      <div {...stylex.props(ui.panelHeader)}>
        <h2
          ref={heading}
          tabIndex={-1}
          id={headingId}
          {...stylex.props(ui.heading)}
        >
          Alarms
        </h2>
        <span {...stylex.props(ui.meta)}>
          {active.length ? `${active.length} active` : "No active alarms"}
        </span>
      </div>
      <div
        role="status"
        {...stylex.props(notice ? styles.alertText : styles.empty)}
      >
        {notice}
      </div>
      {active.length > 0 && (
        <ul {...stylex.props(styles.list)}>
          {active.map((alarm) => (
            <li key={alarm.id} {...stylex.props(styles.item)}>
              <AlarmSummary alarm={alarm} actor={persona.actorId} />
              {canEdit && alarm.version > 0n && (
                <div {...stylex.props(ui.actions)}>
                  <Button
                    compact
                    onClick={() =>
                      edit({
                        alarm,
                        action:
                          alarm.ackState === AlarmAckState.ACKNOWLEDGED
                            ? "release"
                            : "acknowledge",
                      })
                    }
                  >
                    {alarm.ackState === AlarmAckState.ACKNOWLEDGED
                      ? "Release"
                      : "Acknowledge"}
                    <VisuallyHidden> {alarmId(alarm)}</VisuallyHidden>
                  </Button>
                  <Button
                    compact
                    onClick={() => edit({ alarm, action: "clear" })}
                  >
                    Clear alarm
                    <VisuallyHidden> {alarmId(alarm)}</VisuallyHidden>
                  </Button>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      {history.length > 0 && (
        <details>
          <summary {...stylex.props(styles.summary)}>
            Cleared alarms ({history.length})
          </summary>
          <ul {...stylex.props(styles.list)}>
            {history.map((alarm) => (
              <li key={alarm.id} {...stylex.props(styles.item)}>
                <AlarmSummary alarm={alarm} actor={persona.actorId} />
              </li>
            ))}
          </ul>
        </details>
      )}
      {review && (
        <CommandReview
          title={actions[review.action].label}
          action={retry ? "Retry change" : actions[review.action].label}
          danger={review.action === "clear"}
          busy={pending}
          blocked={!canEdit || (stale && !retry)}
          onClose={() => edit()}
          onConfirm={() => void save()}
        >
          <p {...stylex.props(styles.context)}>
            <strong>{tenant}</strong> · {ticket.displayKey}
          </p>
          <AlarmSummary alarm={review.alarm} actor={persona.actorId} />
          <p {...stylex.props(ui.description)}>
            {actions[review.action].effect}
          </p>
          {review.action === "clear" && (
            <>
              <label {...stylex.props(ui.label)}>
                Recovery evidence (required)
                <textarea
                  ref={textarea}
                  required
                  disabled={pending}
                  value={reason}
                  aria-invalid={invalid || undefined}
                  aria-describedby={hintId}
                  onChange={(e) => {
                    setReason(e.currentTarget.value)
                    setInvalid(false)
                    setError("")
                  }}
                  onBlur={() => setInvalid(!reason.trim())}
                  {...stylex.props(ui.field, ui.textarea)}
                />
              </label>
              <p id={hintId} {...stylex.props(invalid ? ui.error : ui.meta)}>
                {invalid
                  ? "Describe how you confirmed recovery."
                  : "The reason is recorded in the audit log."}
              </p>
            </>
          )}
          {!pending && stale && !retry && (
            <p role="alert" {...stylex.props(ui.error)}>
              This alarm changed. Cancel and review its latest status.
            </p>
          )}
          {error && (
            <p role="alert" {...stylex.props(ui.error)}>
              {error}
            </p>
          )}
          {pending && (
            <p role="status" {...stylex.props(ui.meta)}>
              Saving the alarm change…
            </p>
          )}
        </CommandReview>
      )}
    </section>
  )
}
