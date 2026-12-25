import {
  WorkItemKind,
  type BusinessCalendar,
  type SlaPolicy,
} from "@openmsp/rpc-contracts"
import { Button, InlineAlert, StatusBadge } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useRef, useState } from "react"
import { runWithResilientRpc } from "../../runtime/openmsp_data"
import { ui } from "../workspace.styles"
import { schedule } from "./editor.styles"
import {
  type Editor,
  ScheduleForm,
  SchedulePanel,
  type ScheduleProps,
  type Submit,
} from "./SchedulePanel"
import {
  describeTarget,
  kinds,
  policyDates,
  priorityName,
  targetDraft,
  type TargetDraft,
  readTargets,
  utcInput,
} from "../../runtime/sla_targets"

type CalendarList = ScheduleProps<BusinessCalendar>["query"]
const tiers = {
  platinum: "Platinum",
  gold: "Gold",
  silver: "Silver",
  bronze: "Bronze",
}
const fallback = "Unmatched work has a one-hour resolution target."
const continuous = "Continuous (24 hours a day)"

function PolicySummary({
  row,
  calendars,
}: {
  row: SlaPolicy
  calendars: CalendarList
}) {
  const calendar = calendars.data?.find((c) => c.id === row.calendarId)
  const start = utcInput(row.validFrom).replace("T", " ")
  const end = utcInput(row.validUntil).replace("T", " ")
  return (
    <div {...stylex.props(schedule.detail)}>
      <div {...stylex.props(ui.actions)}>
        <StatusBadge tone="neutral">{row.tierCode.toUpperCase()}</StatusBadge>
        <span {...stylex.props(ui.meta)}>
          {row.calendarId
            ? (calendar?.name ??
              (calendars.isLoading
                ? "Loading calendar…"
                : "Calendar unavailable"))
            : continuous}
        </span>
      </div>
      {(start || end) && (
        <p {...stylex.props(ui.meta)}>
          {start ? `From ${start} UTC` : "No start date"}
          {end && ` until ${end} UTC`}
        </p>
      )}
      {row.targetRules.map((rule, i) => (
        <p key={i} {...stylex.props(schedule.line)}>
          {describeTarget(rule)}
        </p>
      ))}
      {!row.targetRules.some((r) => !r.kind && !r.priority) && (
        <p {...stylex.props(ui.meta)}>{fallback}</p>
      )}
      <p {...stylex.props(ui.meta)}>
        {row.pauseOnStates.length
          ? "Pause on " + row.pauseOnStates.join(", ")
          : "Pause on all holds"}
      </p>
    </div>
  )
}

function TargetFields({
  index,
  row,
  update,
  remove,
}: {
  index: number
  row: TargetDraft
  update: (patch: Partial<TargetDraft>) => void
  remove: () => void
}) {
  const unit = row.scale === 60 ? "minutes" : "seconds"
  return (
    <div {...stylex.props(schedule.divider)}>
      <fieldset {...stylex.props(schedule.group, ui.formStack)}>
        <legend {...stylex.props(schedule.legend)}>Target {index + 1}</legend>
        <div {...stylex.props(schedule.fields)}>
          <label {...stylex.props(ui.label)}>
            Work type
            <select
              value={row.kind}
              onChange={(e) => update({ kind: Number(e.currentTarget.value) })}
              {...stylex.props(ui.field)}
            >
              {Object.entries(kinds).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label {...stylex.props(ui.label)}>
            Priority
            <select
              value={row.priority}
              onChange={(e) =>
                update({ priority: Number(e.currentTarget.value) })
              }
              {...stylex.props(ui.field)}
            >
              {[0, 1, 2, 3, 4, 5].map((n) => (
                <option key={n} value={n}>
                  {priorityName(n)}
                </option>
              ))}
            </select>
          </label>
        </div>
        <div {...stylex.props(schedule.fields)}>
          {(["response", "resolution"] as const).map((field) => (
            <label key={field} {...stylex.props(ui.label)}>
              {field === "response" ? "First response" : "Resolution"} ({unit})
              <input
                type="number"
                inputMode="numeric"
                min={1}
                step={1}
                max={Math.floor(2147483647 / row.scale)}
                value={row[field]}
                onChange={(e) => update({ [field]: e.currentTarget.value })}
                {...stylex.props(ui.field)}
              />
            </label>
          ))}
        </div>
        <div>
          <Button compact onClick={remove}>
            Remove target {index + 1}
          </Button>
        </div>
      </fieldset>
    </div>
  )
}

function PolicyEditor({
  state,
  calendars,
}: {
  state: Editor<SlaPolicy>
  calendars: CalendarList
}) {
  const { tenantId, record } = state
  const [name, setName] = useState(record?.name ?? "")
  const [tier, setTier] = useState(record?.tierCode ?? "gold")
  const [calendarId, setCalendar] = useState(record?.calendarId ?? "")
  const [from, setFrom] = useState(() => utcInput(record?.validFrom))
  const [until, setUntil] = useState(() => utcInput(record?.validUntil))
  const [paused, setPaused] = useState(record?.pauseOnStates.join("\n") ?? "")
  const [targets, setTargets] = useState(() =>
    record
      ? record.targetRules.map((rule, i) => targetDraft(i, rule))
      : [targetDraft(0)],
  )
  const nextKey = useRef(targets.length)
  const missing =
    !!calendarId && !calendars.data?.some((c) => c.id === calendarId)
  const submit: Submit = async (commands) => {
    if (!name.trim()) throw new Error("Enter a policy name.")
    if (missing)
      throw new Error(
        "Refresh the calendar list and select an available calendar.",
      )
    const request = {
      tenantId,
      name: name.trim(),
      tierCode: tier,
      calendarId,
      ...(record && {
        slaPolicyId: record.id,
        expectedVersion: record.version,
      }),
      ...policyDates(from, until, record),
      targetRules: readTargets(targets),
      pauseOnStates:
        paused === record?.pauseOnStates.join("\n")
          ? record.pauseOnStates
          : paused
              .split("\n")
              .map((s) => s.trim())
              .filter(Boolean),
      breachRoutingSpecJson: record?.breachRoutingSpecJson ?? "{}",
    }
    return commands.run("policy", request, (body, signal) =>
      runWithResilientRpc(
        "CatalogService.UpsertSlaPolicy",
        (c, s) => c.catalog.upsertSlaPolicy(body, { signal: s }),
        signal,
      ),
    )
  }
  return (
    <ScheduleForm
      state={state}
      submit={submit}
      disabled={calendars.isLoading || calendars.isError || missing}
    >
      <label {...stylex.props(ui.label)}>
        Policy Name
        <input
          required
          value={name}
          onChange={(e) => setName(e.currentTarget.value)}
          {...stylex.props(ui.field)}
        />
      </label>
      <div {...stylex.props(schedule.fields)}>
        <label {...stylex.props(ui.label)}>
          Business Calendar
          <select
            disabled={calendars.isLoading || calendars.isError}
            value={calendarId}
            onChange={(e) => setCalendar(e.currentTarget.value)}
            {...stylex.props(ui.field)}
          >
            <option value="">{continuous}</option>
            {missing && (
              <option value={calendarId} disabled>
                Calendar unavailable
              </option>
            )}
            {calendars.data?.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name} ({c.ianaTimezone})
              </option>
            ))}
          </select>
        </label>
        <label {...stylex.props(ui.label)}>
          SLA Tier
          <select
            value={tier}
            onChange={(e) => setTier(e.currentTarget.value)}
            {...stylex.props(ui.field)}
          >
            {Object.entries(tiers).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </label>
      </div>
      {calendars.isLoading ? (
        <span role="status" {...stylex.props(ui.meta)}>
          Loading calendars…
        </span>
      ) : (
        (missing || calendars.isError) && (
          <>
            <InlineAlert
              tone="warning"
              message={
                calendars.isError
                  ? "Could not load calendars. Refresh before saving."
                  : "The selected calendar is unavailable. Check the calendar or select another option."
              }
            />
            <div>
              <Button
                onClick={() => void calendars.refetch()}
                disabled={calendars.isFetching}
              >
                Refresh calendars
              </Button>
            </div>
          </>
        )
      )}
      <p {...stylex.props(ui.meta)}>
        Set a response time, a resolution time or both. A matching work type
        takes precedence over a priority match. {fallback}
      </p>
      {targets.map((target, i) => (
        <TargetFields
          key={target.key}
          row={target}
          index={i}
          update={(patch) =>
            setTargets(
              targets.map((r) =>
                r.key === target.key ? { ...r, ...patch } : r,
              ),
            )
          }
          remove={() => {
            setTargets(targets.filter((r) => r.key !== target.key))
            state.edit()
          }}
        />
      ))}
      <div>
        <Button
          compact
          onClick={() => {
            setTargets([
              ...targets,
              targetDraft(nextKey.current++, {
                kind: WorkItemKind.UNSPECIFIED,
                priority: 0,
                responseTargetSecs: 0,
                resolutionTargetSecs: 3600,
              }),
            ])
            state.edit()
          }}
        >
          Add target
        </Button>
      </div>
      <div {...stylex.props(schedule.divider, ui.formStack)}>
        <div {...stylex.props(schedule.fields)}>
          <label {...stylex.props(ui.label)}>
            Valid from (UTC)
            <input
              type="datetime-local"
              step={1}
              min="0001-01-01T00:00"
              max="9999-12-31T23:59:59"
              value={from}
              onChange={(e) => setFrom(e.currentTarget.value)}
              {...stylex.props(ui.field)}
            />
          </label>
          <label {...stylex.props(ui.label)}>
            Valid until (UTC)
            <input
              type="datetime-local"
              step={1}
              min="0001-01-01T00:00"
              max="9999-12-31T23:59:59"
              value={until}
              onChange={(e) => setUntil(e.currentTarget.value)}
              {...stylex.props(ui.field)}
            />
          </label>
        </div>
        <p {...stylex.props(ui.meta)}>
          Leave the start blank to begin on save. A blank end keeps the policy
          active. Expiry stops new assignments.
        </p>
        <label {...stylex.props(ui.label)}>
          Pause states (optional)
          <textarea
            rows={2}
            value={paused}
            onChange={(e) => setPaused(e.currentTarget.value)}
            {...stylex.props(ui.field)}
          />
        </label>
        <p {...stylex.props(ui.meta)}>
          Leave blank to pause on all holds. For selected states, enter one per
          line, such as AWAITING_CLIENT_SIGN_OFF.
        </p>
      </div>
    </ScheduleForm>
  )
}

export function SlaPolicies({
  calendars,
  ...props
}: ScheduleProps<SlaPolicy> & { calendars: CalendarList }) {
  return (
    <SchedulePanel
      {...props}
      title="SLA Policy"
      plural="SLA Policies"
      summary={(row) => <PolicySummary row={row} calendars={calendars} />}
      editor={(state) => <PolicyEditor state={state} calendars={calendars} />}
      remove={(row, commands) =>
        commands.run(
          "delete",
          {
            tenantId: props.tenantId,
            slaPolicyId: row.id,
            expectedVersion: row.version,
          },
          (body, signal) =>
            runWithResilientRpc(
              "CatalogService.DeleteSlaPolicy",
              (c, s) => c.catalog.deleteSlaPolicy(body, { signal: s }),
              signal,
            ),
        )
      }
    />
  )
}
