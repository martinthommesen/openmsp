import { timestampFromMs, timestampMs } from "@bufbuild/protobuf/wkt"
import type { OnCallSchedule } from "@openmsp/rpc-contracts"
import { Button, InlineAlert } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useState, type FormEvent } from "react"
import { runWithResilientRpc } from "../../runtime/openmsp_data"
import { formatShift } from "../../runtime/rotation"
import {
  resolveWindow,
  upcomingRange,
  type ZonedClock,
} from "../../runtime/zoned_time"
import { CommandForm } from "../CommandForm"
import { ui } from "../workspace.styles"
import {
  Choice,
  CountField,
  PeopleOptions,
  validCount,
  problem,
  type Draft,
} from "./Controls"
import { layout } from "./layout.stylex"
import type { OnCall } from "./useOnCall"

export function OverrideForm({
  data,
  draft,
  close,
  schedule,
  clock,
}: {
  data: OnCall
  draft: Draft
  close: (message?: string) => void
  schedule: OnCallSchedule
  clock: ZonedClock
}) {
  const [person, choose] = useState("")
  const [reason, setReason] = useState("")
  const [when, setWhen] = useState("now")
  const [duration, setDuration] = useState("4")
  const [range, setRange] = useState(() =>
    upcomingRange(clock, schedule.ianaTimezone),
  )
  const [failure, fail] = useState("")
  const [submittedAt, freeze] = useState<number>()
  const slot = "override"
  const busy = data.commands.pending(slot)
  const eligible = data.people
    .choices(schedule.teamId)
    .some((r) => r.id === person)
  const stale = !data.schedules.some(
    (s) => s.id === schedule.id && s.version === schedule.version,
  )
  const now = when === "now"
  const zone = when === "utc" ? "UTC" : schedule.ianaTimezone
  const planned = resolveWindow(clock, range, zone)
  const durationValid = validCount(duration, 1, 744)
  const window = now || "field" in planned ? null : planned
  const expired = !!window && timestampMs(window.endsAt) <= Date.now()
  const long =
    !!window &&
    timestampMs(window.endsAt) - timestampMs(window.startsAt) > 31 * 86400000
  const request = (at: number) => ({
    tenantId: data.tenant,
    scheduleId: schedule.id,
    expectedScheduleVersion: schedule.version,
    responderPseudonymId: person,
    reason: reason.trim(),
    ...(window ?? {
      startsAt: timestampFromMs(at),
      endsAt: timestampFromMs(
        at + (durationValid ? Number(duration) : 0) * 3600000,
      ),
    }),
  })
  const retry =
    submittedAt !== undefined &&
    data.commands.isRetry(slot, request(submittedAt))
  const ready =
    !busy &&
    (retry ||
      (!stale &&
        eligible &&
        data.ready &&
        data.overrideList.isSuccess &&
        (now ? durationValid : !!window && !expired && !long)))
  async function save(e: FormEvent) {
    e.preventDefault()
    if (!ready) return
    // A timeout followed by a later click must not extend the coverage window.
    const at = submittedAt ?? Date.now()
    freeze(at)
    try {
      const saved = await data.commands.run(
        slot,
        request(at),
        async (body, signal) => {
          const result = await runWithResilientRpc(
            "OperationsService.CreateOnCallOverride",
            (c, s) => c.operations.createOnCallOverride(body, { signal: s }),
            signal,
          )
          const saved = result.override
          if (
            !saved?.id ||
            saved.scheduleId !== schedule.id ||
            result.scheduleVersion !== schedule.version + 1n ||
            saved.tenantId !== data.tenant
          )
            throw new Error(
              "Could not confirm the override. Refresh the rotation before trying again.",
            )
          return saved
        },
      )
      if (!saved) return
      close("Saved temporary coverage for “" + schedule.name + "”.")
    } catch (err) {
      fail(problem(err))
      void data.refresh()
    }
  }
  return (
    <CommandForm
      pending={busy}
      onChange={() => {
        draft.edit()
        freeze(undefined)
        fail("")
      }}
      onSubmit={save}
    >
      <p {...stylex.props(ui.description)}>
        {data.teamName(schedule.teamId)} · {schedule.name} v
        {schedule.version.toString()}
      </p>
      <Choice
        label="Covering responder"
        value={person}
        onChange={choose}
        prompt="Choose a responder"
      >
        {person && !eligible && (
          <option disabled value={person}>
            Responder unavailable
          </option>
        )}
        <PeopleOptions data={data} team={schedule.teamId} />
      </Choice>
      <div {...stylex.props(layout.formGrid)}>
        <Choice label="Coverage period" value={when} onChange={setWhen}>
          <option value="now">Start now</option>
          <option value="local">Schedule in {schedule.ianaTimezone}</option>
          {schedule.ianaTimezone !== "UTC" && (
            <option value="utc">Schedule in UTC</option>
          )}
        </Choice>
        {now && (
          <CountField
            label="Duration (hours)"
            value={duration}
            onChange={setDuration}
            min={1}
            max={744}
          />
        )}
      </div>
      {!now && (
        <>
          <div {...stylex.props(layout.formGrid)}>
            {(["start", "end"] as const).map((field) => (
              <label key={field} {...stylex.props(ui.label)}>
                {field === "start" ? "Start" : "End"} in {zone}
                <input
                  type="datetime-local"
                  required
                  value={range[field]}
                  onChange={(e) =>
                    setRange({ ...range, [field]: e.currentTarget.value })
                  }
                  {...stylex.props(ui.field)}
                />
              </label>
            ))}
          </div>
          {("field" in planned || expired || long) && (
            <p role="alert" {...stylex.props(ui.error)}>
              {"field" in planned
                ? planned.message
                : expired
                  ? "Choose an end in the future."
                  : "Coverage can last up to 31 days."}
            </p>
          )}
        </>
      )}
      <label {...stylex.props(ui.label)}>
        Reason (optional)
        <input
          value={reason}
          onChange={(e) => setReason(e.currentTarget.value)}
          {...stylex.props(ui.field)}
        />
      </label>
      <div {...stylex.props(layout.preview)}>
        {eligible && ((now && durationValid) || window) && (
          <p {...stylex.props(layout.name)}>
            {data.people.label(person)}
            {window
              ? " · " +
                formatShift(timestampMs(window.startsAt), zone) +
                " to " +
                formatShift(timestampMs(window.endsAt), zone)
              : " · " + duration + " hours from submission"}
          </p>
        )}
        A new override takes priority over earlier overrides for this rotation.
        The rotation order stays the same.
      </div>
      {stale && (
        <InlineAlert
          tone="warning"
          message="Coverage changed. Review the rotation again before making another change."
        />
      )}
      {failure && <InlineAlert tone="error" message={failure} />}
      <div {...stylex.props(ui.actions)}>
        <Button type="submit" variant="primary" disabled={!ready}>
          {busy ? "Saving…" : retry ? "Retry override" : "Save override"}
        </Button>
        <Button onClick={() => close()}>
          {draft.dirty ? "Discard draft" : "Cancel"}
        </Button>
      </div>
    </CommandForm>
  )
}
