import { timestampMs } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError } from "@connectrpc/connect"
import {
  type MaintenanceWindow,
  MaintenanceWindowKind as Kind,
} from "@openmsp/rpc-contracts"
import { Button, InlineAlert, ModalDialog, StatusBadge } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery } from "@tanstack/react-query"
import { useId, useMemo, useState } from "react"

import {
  describeWindow,
  loadZonedClock,
  resolveWindow,
  upcomingRange,
  windowEffect,
  windowStatus,
  zones,
  type ZonedClock,
} from "../runtime/maintenance"
import { runWithResilientRpc } from "../runtime/openmsp_data"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { useDeadlineClock } from "../runtime/useDeadlineClock"
import { CommandForm } from "./CommandForm"
import type { useDraft } from "./TenantWorkspace"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  entry: {
    borderTopWidth: "1px",
    borderTopStyle: "solid",
    borderTopColor: tokens.borderDefault,
    paddingBlock: "0.875rem",
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
    overflowWrap: "anywhere",
  },
  toggle: {
    display: "flex",
    alignItems: "center",
    gap: "0.5rem",
    minBlockSize: "2.75rem",
    fontSize: "0.875rem",
    cursor: "pointer",
  },
  dates: {
    display: "grid",
    gap: "0.625rem",
    gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 14rem), 1fr))",
  },
  preview: {
    backgroundColor: tokens.bgSubtle,
    borderRadius: tokens.radiusSm,
    fontSize: "0.875rem",
    fontVariantNumeric: "tabular-nums",
    lineHeight: 1.5,
    padding: "0.75rem",
    overflowWrap: "anywhere",
  },
})

type EditorProps = {
  tenantId: string
  tenantName: string
  draft: ReturnType<typeof useDraft>
  refresh: () => Promise<unknown>
}

type Props = EditorProps & {
  windows: readonly MaintenanceWindow[]
  canManage: boolean
  loading: boolean
  error: unknown
  active: boolean
}

function targets(w: MaintenanceWindow) {
  return w.affectedSidUris.length
    ? w.affectedSidUris.join(", ")
    : "All resources in this tenant"
}

function isConflict(error: unknown) {
  return (
    error instanceof ConnectError &&
    (error.code === Code.Aborted ||
      error.code === Code.FailedPrecondition ||
      error.code === Code.NotFound)
  )
}

function ScheduleList({
  windows,
  loading,
  error,
  canManage,
  tenantName,
  tenantId,
  refresh,
}: Props) {
  const [history, setHistory] = useState(false)
  const [limit, setLimit] = useState(6)
  const [selected, setSelected] = useState<MaintenanceWindow | null>(null)
  const [failure, setFailure] = useState("")
  const [notice, setNotice] = useState("")
  const commands = useCommandAttempts(tenantId)
  const pending = commands.pending("cancel")
  const now = useDeadlineClock(
    windows.flatMap((w) =>
      w.cancelledAt || !w.startsAt || !w.endsAt
        ? []
        : [timestampMs(w.startsAt), timestampMs(w.endsAt)],
    ),
  )
  const entries = windows
    .filter((w) => {
      const status = windowStatus(w, now)
      return history
        ? status === "Ended" || status === "Cancelled"
        : status === "Scheduled" || status === "Active"
    })
    .sort((a, b) => {
      const diff = timestampMs(a.startsAt!) - timestampMs(b.startsAt!)
      return (history ? -diff : diff) || a.id.localeCompare(b.id)
    })
  const current = selected && windows.find((w) => w.id === selected.id)
  const changed =
    selected &&
    (selected.version !== current?.version ||
      windowStatus(selected, now) === "Ended")
  async function cancel() {
    if (!selected || pending || changed) return
    setFailure("")
    try {
      const result = await commands.run(
        "cancel",
        {
          tenantId,
          maintenanceWindowId: selected.id,
          expectedVersion: selected.version,
        },
        (body, signal) =>
          runWithResilientRpc(
            "CatalogService.CancelMaintenanceWindow",
            (c, rpcSignal) =>
              c.catalog.cancelMaintenanceWindow(body, { signal: rpcSignal }),
            signal,
          ),
      )
      if (!result) return
      setNotice("Cancelled " + selected.title + " for " + tenantName + ".")
      setSelected(null)
      await refresh()
    } catch (err) {
      setFailure(
        isConflict(err)
          ? "This window changed. Close this dialog and review the current schedule."
          : err instanceof Error
            ? err.message
            : "Could not cancel this window.",
      )
      if (isConflict(err)) await refresh()
    }
  }
  return (
    <section {...stylex.props(ui.panel)}>
      <div {...stylex.props(ui.rowBetween)}>
        <h2 {...stylex.props(ui.heading)}>
          {history ? "Window history" : "Active and upcoming"}
        </h2>
        <Button
          compact
          aria-pressed={history}
          onClick={() => {
            setHistory(!history)
            setLimit(6)
          }}
        >
          {history ? "Show schedule" : "Show history"}
        </Button>
      </div>
      {notice && (
        <InlineAlert
          tone="healthy"
          message={notice}
          onDismiss={() => setNotice("")}
        />
      )}
      {loading ? (
        <p role="status" {...stylex.props(ui.meta)}>
          Loading windows…
        </p>
      ) : error ? (
        <>
          <InlineAlert
            tone="error"
            message={
              error instanceof Error
                ? error.message
                : "Could not load maintenance windows."
            }
          />
          <Button onClick={() => void refresh()}>Try again</Button>
        </>
      ) : entries.length === 0 ? (
        <p {...stylex.props(ui.meta)}>
          {history
            ? "No past or cancelled windows for "
            : "No active or upcoming windows for "}
          {tenantName}.
        </p>
      ) : (
        <div>
          {entries.slice(0, limit).map((w) => {
            const status = windowStatus(w, now)
            return (
              <article key={w.id} {...stylex.props(styles.entry)}>
                <div {...stylex.props(ui.rowBetween)}>
                  <strong>{w.title}</strong>
                  <StatusBadge
                    tone={status === "Active" ? "warning" : "neutral"}
                  >
                    {status}
                  </StatusBadge>
                </div>
                <p {...stylex.props(ui.description)}>{describeWindow(w)}</p>
                <p {...stylex.props(ui.meta)}>{windowEffect(w.windowKind)}</p>
                <div {...stylex.props(ui.rowBetween)}>
                  <span {...stylex.props(ui.mono)}>{targets(w)}</span>
                  {canManage && !history && (
                    <Button
                      compact
                      aria-label={"Cancel window " + w.title}
                      onClick={() => {
                        setFailure("")
                        setNotice("")
                        setSelected(w)
                      }}
                    >
                      Cancel window
                    </Button>
                  )}
                </div>
              </article>
            )
          })}
        </div>
      )}
      {!error && entries.length > limit && (
        <Button onClick={() => setLimit(limit + 6)}>Show more windows</Button>
      )}
      <ModalDialog
        open={!!selected}
        title="Cancel maintenance window?"
        onClose={() => {
          if (!pending) setSelected(null)
        }}
        allowBackdropDismiss={false}
      >
        {selected && (
          <div {...stylex.props(ui.formStack)}>
            <strong>{selected.title}</strong>
            <p {...stylex.props(ui.description)}>
              {tenantName} · {windowEffect(selected.windowKind)}
            </p>
            <span {...stylex.props(ui.mono)}>{targets(selected)}</span>
            <p {...stylex.props(ui.meta)}>{describeWindow(selected)}</p>
            <p {...stylex.props(ui.description)}>
              {selected.windowKind === Kind.CHANGE_FREEZE
                ? "This freeze will stop applying immediately. Other policies and freezes still apply."
                : "New and repeated alerts can open incidents and page responders immediately. Other suppression windows still apply."}
            </p>
            {(changed || failure) && (
              <InlineAlert
                tone="error"
                message={
                  changed
                    ? "This window changed or ended. Close this dialog and review the schedule."
                    : failure
                }
              />
            )}
            <div {...stylex.props(ui.actions)}>
              <Button disabled={pending} onClick={() => setSelected(null)}>
                {changed ? "Close" : "Keep window"}
              </Button>
              <Button
                variant="danger"
                disabled={pending || !!changed}
                onClick={() => void cancel()}
              >
                {pending ? "Cancelling…" : "Cancel window"}
              </Button>
            </div>
          </div>
        )}
      </ModalDialog>
    </section>
  )
}

function WindowEditor({
  tenantId,
  tenantName,
  draft,
  refresh,
  clock,
}: EditorProps & { clock: ZonedClock }) {
  const prefix = useId()
  const commands = useCommandAttempts(tenantId)
  const zoneChoices = useMemo(zones, [])
  const [title, setTitle] = useState("")
  const [kind, setKind] = useState(Kind.SUPPRESS_ALARMS)
  const [target, setTarget] = useState("")
  const [tenantWide, setTenantWide] = useState(false)
  const [zone, setZone] = useState(zoneChoices[0] ?? "UTC")
  const [range, setRange] = useState(() => upcomingRange(clock, zone))
  const [touched, setTouched] = useState({ start: false, end: false })
  const [notice, setNotice] = useState<{
    tone: "error" | "healthy"
    message: string
  } | null>(null)
  const pending = commands.pending("schedule")
  const interval = useMemo(
    () => resolveWindow(clock, range, zone),
    [clock, range, zone],
  )
  const endMs = "endsAt" in interval ? timestampMs(interval.endsAt) : 0
  const now = useDeadlineClock([endMs])
  const problem =
    "field" in interval
      ? interval
      : endMs <= now
        ? {
            field: "end" as const,
            message: "Choose an end time in the future.",
          }
        : null
  const shownProblem = problem && touched[problem.field] ? problem : null
  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (
      pending ||
      !title.trim() ||
      (!tenantWide && !target.trim()) ||
      "field" in interval
    )
      return
    if (endMs <= Date.now()) {
      setTouched({ start: true, end: true })
      return
    }
    setNotice(null)
    try {
      const result = await commands.run(
        "schedule",
        {
          tenantId,
          title: title.trim(),
          windowKind: kind,
          tenantWide,
          affectedSidUris: tenantWide ? [] : [target.trim()],
          ...interval,
        },
        (body, signal) =>
          runWithResilientRpc(
            "CatalogService.UpsertMaintenanceWindow",
            (c, rpcSignal) =>
              c.catalog.upsertMaintenanceWindow(body, { signal: rpcSignal }),
            signal,
          ),
      )
      if (!result) return
      draft.saved()
      setNotice({
        tone: "healthy",
        message:
          "Scheduled " +
          title.trim() +
          " for " +
          tenantName +
          ". " +
          describeWindow(interval) +
          ".",
      })
      setTitle("")
      setTarget("")
      setTenantWide(false)
      setTouched({ start: false, end: false })
      setRange(upcomingRange(clock, zone))
      await refresh()
    } catch (err) {
      setNotice({
        tone: "error",
        message:
          err instanceof Error
            ? err.message
            : "Could not schedule this window.",
      })
    }
  }
  return (
    <CommandForm
      onSubmit={submit}
      pending={pending}
      onChange={() => {
        draft.edit()
        setNotice(null)
      }}
    >
      <label htmlFor={prefix + "title"} {...stylex.props(ui.label)}>
        Window title
        <input
          id={prefix + "title"}
          name="title"
          autoComplete="off"
          required
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          {...stylex.props(ui.field, ui.full)}
        />
      </label>
      <label htmlFor={prefix + "kind"} {...stylex.props(ui.label)}>
        Effect
        <select
          id={prefix + "kind"}
          name="kind"
          value={kind}
          onChange={(e) => {
            setKind(Number(e.target.value))
            setTenantWide(false)
          }}
          {...stylex.props(ui.field, ui.full)}
        >
          <option value={Kind.SUPPRESS_ALARMS}>Suppress alarms</option>
          <option value={Kind.CHANGE_FREEZE}>Freeze changes</option>
        </select>
      </label>
      {kind === Kind.CHANGE_FREEZE ? (
        <label {...stylex.props(styles.toggle)}>
          <input
            type="checkbox"
            name="tenantWide"
            checked={tenantWide}
            onChange={(e) => setTenantWide(e.target.checked)}
          />
          Apply to all resources in {tenantName}
        </label>
      ) : null}
      {!tenantWide && (
        <label htmlFor={prefix + "target"} {...stylex.props(ui.label)}>
          Affected SID URI
          <input
            id={prefix + "target"}
            name="affectedSidUri"
            required
            type="text"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            placeholder="sid:resource:rds:payments"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            {...stylex.props(ui.field, ui.full)}
          />
        </label>
      )}
      <label htmlFor={prefix + "zone"} {...stylex.props(ui.label)}>
        Time zone
        <select
          id={prefix + "zone"}
          name="zone"
          value={zone}
          onChange={(e) => {
            setZone(e.target.value)
            setTouched({ start: true, end: true })
          }}
          {...stylex.props(ui.field, ui.full)}
        >
          {zoneChoices.map((z) => (
            <option key={z} value={z}>
              {z}
            </option>
          ))}
        </select>
      </label>
      <div {...stylex.props(styles.dates)}>
        {(["start", "end"] as const).map((field) => {
          const invalid = shownProblem?.field === field
          return (
            <label
              key={field}
              htmlFor={prefix + field}
              {...stylex.props(ui.label)}
            >
              {field === "start" ? "Starts" : "Ends"}
              <input
                id={prefix + field}
                name={field}
                type="datetime-local"
                required
                value={range[field]}
                onChange={(e) =>
                  setRange({ ...range, [field]: e.target.value })
                }
                onBlur={() => setTouched((v) => ({ ...v, [field]: true }))}
                aria-invalid={invalid || undefined}
                aria-describedby={invalid ? prefix + "time-error" : undefined}
                {...stylex.props(ui.field, ui.full)}
              />
            </label>
          )
        })}
      </div>
      {shownProblem && (
        <p id={prefix + "time-error"} role="alert" {...stylex.props(ui.error)}>
          {shownProblem.message}
        </p>
      )}
      <div {...stylex.props(styles.preview)}>
        {"startsAt" in interval && !problem && (
          <div>
            <strong>{describeWindow(interval)}</strong>
          </div>
        )}
        {kind === Kind.CHANGE_FREEZE
          ? "Automatic changes will require review. Alarms will still open incidents."
          : "Matching alerts will be recorded without opening new incidents or paging responders."}
      </div>
      {notice && <InlineAlert tone={notice.tone} message={notice.message} />}
      <div {...stylex.props(ui.actions)}>
        <Button
          type="submit"
          variant="primary"
          disabled={
            !title.trim() ||
            (!tenantWide && !target.trim()) ||
            !!problem ||
            pending
          }
        >
          {pending
            ? "Scheduling…"
            : tenantWide
              ? "Freeze all resources"
              : "Schedule window"}
        </Button>
      </div>
    </CommandForm>
  )
}

export function MaintenanceSchedule(props: Props) {
  const clock = useQuery({
    queryKey: ["zoned-clock"],
    queryFn: loadZonedClock,
    enabled: props.active && props.canManage && !!props.tenantId,
    staleTime: Infinity,
    retry: false,
  })
  if (!props.tenantId)
    return (
      <p {...stylex.props(ui.meta)}>
        Select a target tenant to see its schedule.
      </p>
    )
  return (
    <div {...stylex.props(ui.columns)}>
      <ScheduleList {...props} />
      {props.canManage && (
        <section {...stylex.props(ui.panel)}>
          <h2 {...stylex.props(ui.heading)}>Schedule a one-time window</h2>
          {clock.data ? (
            <WindowEditor {...props} clock={clock.data} />
          ) : clock.isError ? (
            <>
              <InlineAlert
                tone="error"
                message="Time zone support could not load."
              />
              <Button onClick={() => void clock.refetch()}>Try again</Button>
            </>
          ) : (
            <p role="status" {...stylex.props(ui.meta)}>
              Loading time zones…
            </p>
          )}
        </section>
      )}
    </div>
  )
}
