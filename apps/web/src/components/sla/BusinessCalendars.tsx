import type { BusinessCalendar } from "@openmsp/rpc-contracts"
import { Button, InlineAlert } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useId, useRef, useState } from "react"
import { runWithResilientRpc } from "../../runtime/openmsp_data"
import { TimeZoneField } from "../TimeZoneField"
import { ui } from "../workspace.styles"
import { schedule } from "./editor.styles"
import {
  describeHours,
  draftWindow,
  readHolidays,
  readHours,
  weekdays,
  type WindowDraft,
  writeHours,
} from "../../runtime/business_hours"
import {
  type Editor,
  type Submit,
  ScheduleForm,
  SchedulePanel,
  type ScheduleProps,
} from "./SchedulePanel"

const styles = stylex.create({
  choice: {
    fontSize: "0.875rem",
    minBlockSize: { default: "2rem", "@media (pointer: coarse)": "2.75rem" },
    cursor: "pointer",
  },
  days: {
    display: "grid",
    gridTemplateColumns: {
      default: "repeat(7,minmax(0,1fr))",
      "@container (max-width: 30rem)": "repeat(4,minmax(0,1fr))",
    },
    gap: "0.25rem",
  },
  day: {
    justifyContent: "center",
    fontSize: "0.8125rem",
    paddingInline: "0.125rem",
    borderRadius: tokens.radiusSm,
    backgroundColor: tokens.bgSubtle,
    ":has(:checked)": { backgroundColor: tokens.bgSelected },
    ":focus-within": {
      outlineColor: tokens.focusRing,
      outlineStyle: "solid",
      outlineWidth: "2px",
    },
  },
  box: { margin: 0, flexShrink: 0 },
})

function CalendarHours({ row }: { row: BusinessCalendar }) {
  const windows = readHours(row.weeklyWindowsJson)
  return (
    <div {...stylex.props(schedule.detail)}>
      <span {...stylex.props(ui.meta)}>{row.ianaTimezone}</span>
      {!windows ? (
        <InlineAlert
          tone="error"
          message="Unable to read these operating hours."
        />
      ) : windows.length ? (
        windows.map((w, i) => (
          <p key={i} {...stylex.props(schedule.line)}>
            {describeHours(w)}
          </p>
        ))
      ) : (
        <p {...stylex.props(schedule.line)}>Open all day, every day</p>
      )}
      {row.holidayIsoDates.length > 0 && (
        <p {...stylex.props(ui.meta)}>
          Closed on {row.holidayIsoDates.join(", ")}
        </p>
      )}
    </div>
  )
}

function WindowFields({
  index,
  window,
  update,
  remove,
}: {
  index: number
  window: WindowDraft
  update: (patch: Partial<WindowDraft>) => void
  remove: (() => void) | undefined
}) {
  const { days, allDay, start, end } = window
  return (
    <fieldset {...stylex.props(schedule.group, ui.formStack)}>
      <legend {...stylex.props(schedule.legend)}>Window {index + 1}</legend>
      <div {...stylex.props(styles.days)}>
        {weekdays.map((name, i) => {
          const iso = i + 1
          return (
            <label
              key={name}
              {...stylex.props(ui.control, styles.choice, styles.day)}
            >
              <input
                type="checkbox"
                checked={days.includes(iso)}
                {...stylex.props(styles.box)}
                onChange={(e) =>
                  update({
                    days: e.currentTarget.checked
                      ? [...days, iso]
                      : days.filter((n) => n !== iso),
                  })
                }
              />
              {name}
            </label>
          )
        })}
      </div>
      {!allDay && (
        <div {...stylex.props(schedule.fields)}>
          <label {...stylex.props(ui.label)}>
            Opens at
            <input
              type="time"
              required
              step={60}
              value={start}
              onChange={(e) => update({ start: e.currentTarget.value })}
              {...stylex.props(ui.field)}
            />
          </label>
          <label {...stylex.props(ui.label)}>
            Closes at
            <input
              type="time"
              required
              step={60}
              value={end}
              onChange={(e) => update({ end: e.currentTarget.value })}
              {...stylex.props(ui.field)}
            />
          </label>
        </div>
      )}
      <div {...stylex.props(ui.rowBetween)}>
        <label {...stylex.props(ui.control, styles.choice)}>
          <input
            type="checkbox"
            checked={allDay}
            onChange={(e) => update({ allDay: e.currentTarget.checked })}
            {...stylex.props(styles.box)}
          />
          All day
        </label>
        {!allDay && start && end && start > end && (
          <span {...stylex.props(ui.meta)}>Closes the next day</span>
        )}
        {remove && (
          <Button compact onClick={remove}>
            Remove window {index + 1}
          </Button>
        )}
      </div>
    </fieldset>
  )
}

function CalendarEditor({ state }: { state: Editor<BusinessCalendar> }) {
  const holidayHelp = useId()
  const { record, tenantId } = state
  const [name, setName] = useState(record?.name ?? "")
  const [zone, setZone] = useState(
    () =>
      record?.ianaTimezone ?? Intl.DateTimeFormat().resolvedOptions().timeZone,
  )
  const [holidays, setHolidays] = useState(
    record?.holidayIsoDates.join(", ") ?? "",
  )
  const [initial] = useState(() =>
    record ? readHours(record.weeklyWindowsJson) : [],
  )
  const [continuous, setContinuous] = useState(
    !!record && initial?.length === 0,
  )
  const [windows, setWindows] = useState(() =>
    initial?.length
      ? initial.map((w, i) => draftWindow(i, w))
      : [draftWindow(0)],
  )
  const nextKey = useRef(windows.length)
  const submit: Submit = async (commands) => {
    if (!name.trim()) throw new Error("Enter a calendar name.")
    const request = {
      tenantId,
      calendarId: record?.id ?? "",
      expectedVersion: record?.version ?? 0n,
      name: name.trim(),
      ianaTimezone: zone,
      weeklyWindowsJson: continuous ? "[]" : writeHours(windows),
      holidayIsoDates: await readHolidays(holidays),
    }
    return commands.run("calendar", request, (body, signal) =>
      runWithResilientRpc(
        "CatalogService.UpsertBusinessCalendar",
        (c, s) => c.catalog.upsertBusinessCalendar(body, { signal: s }),
        signal,
      ),
    )
  }
  if (!initial)
    return (
      <>
        <InlineAlert
          tone="error"
          message="These operating hours could not be loaded. Correct the stored windows before editing."
        />
        <div>
          <Button onClick={state.cancel}>Cancel edit</Button>
        </div>
      </>
    )
  return (
    <ScheduleForm state={state} submit={submit}>
      <label {...stylex.props(ui.label)}>
        Calendar Name
        <input
          required
          value={name}
          onChange={(e) => setName(e.currentTarget.value)}
          {...stylex.props(ui.field)}
        />
      </label>
      <TimeZoneField
        label="Calendar time zone"
        value={zone}
        onChange={setZone}
      />
      <label {...stylex.props(ui.control, styles.choice)}>
        <input
          type="checkbox"
          checked={continuous}
          onChange={(e) => setContinuous(e.currentTarget.checked)}
          {...stylex.props(styles.box)}
        />
        Open all day, every day except holidays
      </label>
      {!continuous && (
        <>
          {windows.map((w, i) => (
            <div key={w.key} {...stylex.props(schedule.divider)}>
              <WindowFields
                index={i}
                window={w}
                update={(patch) =>
                  setWindows(
                    windows.map((row) =>
                      row.key === w.key ? { ...row, ...patch } : row,
                    ),
                  )
                }
                remove={
                  windows.length === 1
                    ? undefined
                    : () => {
                        setWindows(windows.filter((row) => row.key !== w.key))
                        state.edit()
                      }
                }
              />
            </div>
          ))}
          <div>
            <Button
              compact
              onClick={() => {
                setWindows([
                  ...windows,
                  draftWindow(nextKey.current++, {
                    days: [6, 7],
                    start: "09:00",
                    end: "13:00",
                  }),
                ])
                state.edit()
              }}
            >
              Add window
            </Button>
          </div>
        </>
      )}
      <div {...stylex.props(schedule.divider, schedule.detail)}>
        <label {...stylex.props(ui.label)}>
          Holidays (optional)
          <input
            value={holidays}
            aria-describedby={holidayHelp}
            onChange={(e) => setHolidays(e.currentTarget.value)}
            {...stylex.props(ui.field)}
          />
        </label>
        <span id={holidayHelp} {...stylex.props(ui.meta)}>
          Enter local dates as YYYY-MM-DD, separated by commas.
        </span>
      </div>
    </ScheduleForm>
  )
}

export function BusinessCalendars(props: ScheduleProps<BusinessCalendar>) {
  return (
    <SchedulePanel
      {...props}
      title="Business Calendar"
      plural="Business Calendars"
      summary={(row) => <CalendarHours row={row} />}
      editor={(state) => <CalendarEditor state={state} />}
      remove={(row, commands) =>
        commands.run(
          "delete",
          {
            tenantId: props.tenantId,
            calendarId: row.id,
            expectedVersion: row.version,
          },
          (body, signal) =>
            runWithResilientRpc(
              "CatalogService.DeleteBusinessCalendar",
              (c, s) => c.catalog.deleteBusinessCalendar(body, { signal: s }),
              signal,
            ),
        )
      }
    />
  )
}
