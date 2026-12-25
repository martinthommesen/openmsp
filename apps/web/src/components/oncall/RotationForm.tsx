import {
  timestampFromMs,
  timestampMs,
  type Timestamp,
} from "@bufbuild/protobuf/wkt"
import {
  newUuidV7,
  type OnCallRotationLayer,
  type OnCallSchedule,
} from "@openmsp/rpc-contracts"
import { Button, InlineAlert } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useLayoutEffect, useRef, useState, type FormEvent } from "react"
import { runWithResilientRpc } from "../../runtime/openmsp_data"
import { formatShift, shiftAt } from "../../runtime/rotation"
import { resolveLocal, zones, type ZonedClock } from "../../runtime/zoned_time"
import { CommandForm } from "../CommandForm"
import { ui } from "../workspace.styles"
import {
  Choice,
  CountField,
  PeopleOptions,
  TeamChoice,
  validCount,
  problem,
  type Draft,
} from "./Controls"
import { layout } from "./layout.stylex"
import type { OnCall } from "./useOnCall"

type Layer = {
  key: string
  name: string
  ids: string[]
  interval: string
  handoff: string
  start: "now" | "local" | "keep"
  original: Timestamp | undefined
  local: string
}
function layer(index: number, stored?: OnCallRotationLayer): Layer {
  return {
    key: newUuidV7(),
    name:
      stored?.name ??
      ["L1 Primary Rotation", "L2 Secondary Backup"][index] ??
      "Layer " + (index + 1),
    ids: stored?.participantPseudonymIds ?? [],
    interval: String(stored?.rotationIntervalHours ?? 168),
    handoff: String(stored?.handoffHourLocal ?? 9),
    start: stored?.effectiveFrom ? "keep" : "now",
    original: stored?.effectiveFrom,
    local: "",
  }
}

function prepare(row: Layer, clock: ZonedClock, zone: string) {
  let effectiveFrom = row.start === "keep" ? row.original : undefined
  if (row.start === "local") {
    if (!row.local) return { problem: "", value: null }
    const input = resolveLocal(clock, row.local, zone, "start")
    if ("field" in input) return { problem: input.message, value: null }
    effectiveFrom = timestampFromMs(input.epochMilliseconds)
  }
  if (
    !row.ids.length ||
    !row.name.trim() ||
    !validCount(row.interval, 1, 8760) ||
    !validCount(row.handoff, 0, 23)
  )
    return { problem: "", value: null }
  const value = {
    name: row.name.trim(),
    participantPseudonymIds: row.ids,
    rotationIntervalHours: Number(row.interval),
    handoffHourLocal: Number(row.handoff),
    ...(effectiveFrom ? { effectiveFrom } : {}),
  }
  try {
    const start = effectiveFrom ? timestampMs(effectiveFrom) : Date.now()
    const first = shiftAt(clock, value, zone, start)
    if (first.next >= 253402300800000)
      return { problem: "Choose an earlier start year.", value: null }
    const current = shiftAt(clock, value, zone, Math.max(start, Date.now()))
    return { problem: "", value, current }
  } catch {
    return {
      problem: "Check the time zone, interval and handoff hour.",
      value: null,
    }
  }
}

function layerLabel(index: number) {
  return ["Primary", "Backup"][index] ?? "Layer " + (index + 1)
}

function Participants({
  row,
  update,
  data,
  team,
  index,
}: {
  row: Layer
  update: (patch: Partial<Layer>) => void
  data: OnCall
  team: string
  index: number
}) {
  const [selected, setSelected] = useState("")
  const label = layerLabel(index)
  const options = data.people.choices(team).map((person) => person.id)
  const addable = options.filter((id) => !row.ids.includes(id))
  const candidate = addable.includes(selected) ? selected : ""
  const panel = useRef<HTMLDivElement>(null)
  const [announcement, announce] = useState("")
  const focus = useRef<{
    index: number
    action: "up" | "down" | "remove"
  } | null>(null)
  useLayoutEffect(() => {
    if (!focus.current || !panel.current) return
    const { index, action } = focus.current
    focus.current = null
    const entry = panel.current.querySelectorAll("li")[index]
    // At a boundary the clicked button is now disabled. Keep focus on the
    // same person, or the nearest remaining person after removal.
    const target =
      entry?.querySelector<HTMLButtonElement>(
        '[data-action="' + action + '"]:enabled',
      ) ??
      entry?.querySelector<HTMLButtonElement>("button:enabled") ??
      panel.current.querySelector("select")
    target?.focus()
  }, [row.ids])
  const move = (position: number, offset: number) => {
    const ids = [...row.ids]
    ids.splice(position + offset, 0, ...ids.splice(position, 1))
    focus.current = {
      index: position + offset,
      action: offset < 0 ? "up" : "down",
    }
    announce(
      data.people.label(row.ids[position]!) +
        " moved to position " +
        (position + offset + 1) +
        " in " +
        label +
        ".",
    )
    update({ ids })
  }
  return (
    <div ref={panel} {...stylex.props(ui.formStack)}>
      <div role="status" {...stylex.props(layout.silent)}>
        {announcement}
      </div>
      <div {...stylex.props(ui.fieldRow)}>
        <Choice
          label={"Eligible " + label + " Responder"}
          prompt={
            !team
              ? "Choose a team first"
              : addable.length
                ? "Choose a responder"
                : "No more eligible responders"
          }
          value={candidate}
          disabled={!addable.length}
          grow
          required={false}
          onChange={setSelected}
        >
          <PeopleOptions data={data} team={team} exclude={row.ids} />
        </Choice>
        <Button
          disabled={!candidate}
          onClick={() => {
            if (candidate) {
              focus.current = {
                index: addable.length === 1 ? row.ids.length : -1,
                action: "remove",
              }
              announce(
                data.people.label(candidate) + " added to " + label + ".",
              )
              update({ ids: [...row.ids, candidate] })
              setSelected("")
            }
          }}
        >
          Add to {label}
        </Button>
      </div>
      {team && !options.length && (
        <p {...stylex.props(layout.muted)}>
          No eligible responders. Check the approved operator roles for this
          tenant.
        </p>
      )}
      {!!row.ids.length && (
        <ol aria-label={label + " order"} {...stylex.props(layout.list)}>
          {row.ids.map((id, i) => {
            const name = data.people.label(id)
            const unavailable = !options.includes(id)
            return (
              <li key={id} {...stylex.props(layout.item, layout.row)}>
                <span
                  {...stylex.props(
                    ui.grow,
                    layout.small,
                    unavailable && layout.warning,
                  )}
                >
                  {i + 1}. <bdi>{name}</bdi>
                  {unavailable ? " (unavailable)" : ""}
                </span>
                <div {...stylex.props(ui.actions)}>
                  {row.ids.length > 1 && (
                    <>
                      <Button
                        compact
                        data-action="up"
                        disabled={i === 0}
                        aria-label={"Move " + name + " up in " + label}
                        onClick={() => move(i, -1)}
                      >
                        Up
                      </Button>
                      <Button
                        compact
                        data-action="down"
                        disabled={i === row.ids.length - 1}
                        aria-label={"Move " + name + " down in " + label}
                        onClick={() => move(i, 1)}
                      >
                        Down
                      </Button>
                    </>
                  )}
                  <Button
                    compact
                    aria-label={"Remove " + name + " from " + label}
                    data-action="remove"
                    onClick={() => {
                      const ids = row.ids.filter((pid) => pid !== id)
                      focus.current = {
                        index: Math.min(i, ids.length - 1),
                        action: "remove",
                      }
                      announce(name + " removed from " + label + ".")
                      update({ ids })
                    }}
                  >
                    Remove
                  </Button>
                </div>
              </li>
            )
          })}
        </ol>
      )}
    </div>
  )
}

type Props = {
  data: OnCall
  draft: Draft
  close: (message?: string) => void
  schedule?: OnCallSchedule
  clock: ZonedClock
}
export function RotationForm({ data, draft, close, schedule, clock }: Props) {
  const [team, setTeam] = useState(schedule?.teamId ?? "")
  const [name, setName] = useState(schedule?.name ?? "")
  const [zone, setZone] = useState(
    schedule?.ianaTimezone ??
      Intl.DateTimeFormat().resolvedOptions().timeZone ??
      "UTC",
  )
  const [layers, setLayers] = useState(() =>
    schedule ? schedule.layers.map((l, i) => layer(i, l)) : [layer(0)],
  )
  const [failure, setFailure] = useState("")
  const slot = "save-rotation"
  const busy = data.commands.pending(slot)
  const parsed = layers.map((l) => prepare(l, clock, zone))
  const candidates = new Set(data.people.choices(team).map((p) => p.id))
  const invalid = layers.some((l) => l.ids.some((id) => !candidates.has(id)))
  const current = schedule && data.schedules.find((s) => s.id === schedule.id)
  const stale = schedule && current?.version !== schedule.version
  const request = {
    tenantId: data.tenant,
    teamId: team,
    name: name.trim(),
    ianaTimezone: zone,
    ...(schedule ? { scheduleId: schedule.id } : {}),
    expectedVersion: schedule?.version ?? 0n,
    layers: parsed.flatMap((r) => (r.value ? [r.value] : [])),
  }
  const retry = data.commands.isRetry(slot, request)
  const ready =
    !busy &&
    !!request.name &&
    request.layers.length > 0 &&
    request.layers.length === layers.length &&
    (retry ||
      (!stale &&
        !invalid &&
        data.ready &&
        data.teams.some((t) => t.id === team)))
  function change(next: Layer[]) {
    setLayers(next)
    draft.edit()
    setFailure("")
  }
  async function submit(e: FormEvent) {
    e.preventDefault()
    if (!ready) return
    try {
      const saved = await data.commands.run(
        slot,
        request,
        async (body, signal) => {
          const response = await runWithResilientRpc(
            "OperationsService.UpsertOnCallSchedule",
            (c, s) => c.operations.upsertOnCallSchedule(body, { signal: s }),
            signal,
          )
          const saved = response.schedule
          if (
            !saved?.id ||
            saved.version !== request.expectedVersion + 1n ||
            saved.tenantId !== data.tenant ||
            saved.teamId !== team ||
            (schedule && saved.id !== schedule.id)
          )
            throw new Error(
              "The rotation could not be confirmed. Refresh before saving again.",
            )
          return saved
        },
      )
      if (!saved) return
      close("Saved “" + saved.name + "” for " + data.teamName(team) + ".")
    } catch (err) {
      setFailure(problem(err))
      void data.scheduleList.refetch()
    }
  }
  return (
    <CommandForm
      pending={busy}
      onChange={() => {
        draft.edit()
        setFailure("")
      }}
      onSubmit={submit}
    >
      <div {...stylex.props(layout.formGrid)}>
        <TeamChoice
          data={data}
          value={team}
          onChange={setTeam}
          locked={!!schedule}
          label="Rotation team"
        />
        <label {...stylex.props(ui.label)}>
          Rotation name
          <input
            required
            value={name}
            onChange={(e) => setName(e.currentTarget.value)}
            {...stylex.props(ui.field)}
          />
        </label>
      </div>
      <Choice label="Time zone" value={zone} onChange={setZone}>
        {[...new Set([zone, ...zones()])].map((z) => (
          <option key={z} value={z}>
            {z}
          </option>
        ))}
      </Choice>
      {layers.map((row, i) => {
        const update = (patch: Partial<Layer>) =>
          change(
            layers.map((l) => (l.key === row.key ? { ...l, ...patch } : l)),
          )
        const result = parsed[i]!
        const label = layerLabel(i)
        return (
          <div {...stylex.props(layout.divided)} key={row.key}>
            <fieldset {...stylex.props(layout.section, ui.formStack)}>
              <legend {...stylex.props(layout.legend)}>{label}</legend>
              <div {...stylex.props(ui.fieldRow)}>
                <label {...stylex.props(ui.label, ui.grow)}>
                  Layer name
                  <input
                    required
                    value={row.name}
                    onChange={(e) => update({ name: e.currentTarget.value })}
                    {...stylex.props(ui.field)}
                  />
                </label>
                <CountField
                  label="Interval (hours)"
                  min={1}
                  max={8760}
                  value={row.interval}
                  onChange={(interval) => update({ interval })}
                />
                <Choice
                  grow
                  label="Local handoff"
                  value={row.handoff}
                  onChange={(handoff) => update({ handoff })}
                >
                  {Array.from({ length: 24 }, (_, h) => (
                    <option value={h} key={h}>
                      {String(h).padStart(2, "0")}:00
                    </option>
                  ))}
                </Choice>
              </div>
              <div {...stylex.props(layout.formGrid)}>
                <Choice
                  label="Start rotation"
                  value={row.start}
                  onChange={(v) => update({ start: v as Layer["start"] })}
                >
                  {row.original && (
                    <option value="keep">Keep original start</option>
                  )}
                  <option value="now">
                    {row.original ? "Restart on save" : "When saved"}
                  </option>
                  <option value="local">Choose date and time</option>
                </Choice>
                {row.start === "local" && (
                  <label {...stylex.props(ui.label)}>
                    Start in {zone}
                    <input
                      required
                      type="datetime-local"
                      value={row.local}
                      onChange={(e) => update({ local: e.currentTarget.value })}
                      {...stylex.props(ui.field)}
                    />
                  </label>
                )}
              </div>
              {row.start === "keep" && row.original && (
                <span {...stylex.props(layout.muted)}>
                  Started from {formatShift(timestampMs(row.original), zone)}.
                  Changing the order can change who is on call now.
                </span>
              )}
              {result.problem && (
                <p role="alert" {...stylex.props(ui.error)}>
                  {result.problem}
                </p>
              )}
              <Participants
                key={team}
                {...{ row, update, data, team, index: i }}
              />
              {result.value && (
                <div {...stylex.props(layout.preview)}>
                  <strong>
                    {row.start === "keep"
                      ? "Scheduled coverage"
                      : "First scheduled handoff"}
                  </strong>
                  <div>
                    {data.people.label(
                      row.ids[result.current.slot! % row.ids.length]!,
                    )}{" "}
                    until {formatShift(result.current.next, zone)}
                  </div>
                  <div {...stylex.props(layout.muted)}>
                    {row.ids.length > 1
                      ? "Next · " +
                        data.people.label(
                          row.ids[(result.current.slot! + 1) % row.ids.length]!,
                        )
                      : "One responder covers every shift."}
                  </div>
                </div>
              )}
              {i > 0 && (
                <div>
                  <Button
                    compact
                    onClick={() => change(layers.filter((l) => l !== row))}
                  >
                    Remove {label.toLowerCase()} layer
                  </Button>
                </div>
              )}
            </fieldset>
          </div>
        )
      })}
      <div>
        <Button onClick={() => change([...layers, layer(layers.length)])}>
          {layers.length === 1 ? "Add backup layer" : "Add layer"}
        </Button>
      </div>
      {invalid && data.ready && (
        <InlineAlert
          tone="warning"
          message="Remove or replace unavailable responders before saving."
        />
      )}
      {stale && (
        <InlineAlert
          tone="warning"
          message="This rotation changed. Close this draft and review the latest version."
        />
      )}
      {failure && <InlineAlert tone="error" message={failure} />}
      <div {...stylex.props(ui.actions, layout.divided)}>
        <Button variant="primary" type="submit" disabled={!ready}>
          {busy ? "Saving…" : retry ? "Retry save" : "Save rotation"}
        </Button>
        <Button onClick={() => close()}>
          {draft.dirty ? "Discard draft" : "Cancel"}
        </Button>
      </div>
    </CommandForm>
  )
}
