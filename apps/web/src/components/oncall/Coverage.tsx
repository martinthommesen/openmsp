import { timestampMs } from "@bufbuild/protobuf/wkt"
import type { OnCallSchedule, OnCallOverride } from "@openmsp/rpc-contracts"
import { Button, StatusBadge } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { runWithResilientRpc } from "../../runtime/openmsp_data"
import { formatShift } from "../../runtime/rotation"
import { useDeadlineClock } from "../../runtime/useDeadlineClock"
import { ui } from "../workspace.styles"
import {
  Outcome,
  ReadState,
  useEditor,
  useReview,
  type Draft,
} from "./Controls"
import { layout } from "./layout.stylex"
import { OverrideForm } from "./OverrideForm"
import { RotationForm } from "./RotationForm"
import type { OnCall } from "./useOnCall"

type Editor =
  { kind: "new" } | { kind: "edit" | "override"; schedule: OnCallSchedule }
function interval(hours: number) {
  if (hours === 24) return "Daily"
  if (hours === 168) return "Weekly"
  if (hours % 24 === 0) return "Every " + hours / 24 + " days"
  return hours === 1 ? "Hourly" : "Every " + hours + " hours"
}
export function Coverage({ data, draft }: { data: OnCall; draft: Draft }) {
  const { editing, feedback, notify, title, list, open, close } =
    useEditor<Editor>(data, draft)
  const { show, dialog } = useReview(data, notify)
  const { commands, tenant, teamName, people, overrides, clock } = data
  const now = useDeadlineClock(
    overrides.flatMap((o) =>
      o.startsAt && o.endsAt
        ? [timestampMs(o.startsAt), timestampMs(o.endsAt)]
        : [],
    ),
  )
  const ready = !!clock.data && data.ready && !editing
  function remove(sc: OnCallSchedule) {
    show({
      title: "Delete rotation?",
      submit: "Delete rotation",
      text:
        "Delete “" +
        sc.name +
        "” v" +
        sc.version +
        " for " +
        teamName(sc.teamId) +
        "? This removes its coverage. A rotation with overrides, active policies or open pages cannot be deleted.",
      run: async () => {
        const result = await commands.run(
          "delete-" + sc.id,
          { tenantId: tenant, scheduleId: sc.id, expectedVersion: sc.version },
          (body, signal) =>
            runWithResilientRpc(
              "OperationsService.DeleteOnCallSchedule",
              (c, s) => c.operations.deleteOnCallSchedule(body, { signal: s }),
              signal,
            ),
        )
        if (result)
          return { tone: "success", message: "Deleted “" + sc.name + "”." }
      },
    })
  }
  function cancel(
    sc: OnCallSchedule,
    ov: OnCallOverride,
    time: string,
    active: boolean,
  ) {
    show({
      title: active ? "End temporary coverage?" : "Remove this override?",
      submit: active ? "End override" : "Remove override",
      text:
        people.label(ov.responderPseudonymId) +
        " · " +
        sc.name +
        " · " +
        time +
        ". " +
        (active
          ? "The next applicable override or scheduled responder takes over immediately."
          : "This removes the override from this rotation."),
      run: async () => {
        const result = await commands.run(
          "remove-" + ov.id,
          {
            tenantId: tenant,
            overrideId: ov.id,
            expectedScheduleVersion: sc.version,
          },
          (body, signal) =>
            runWithResilientRpc(
              "OperationsService.DeleteOnCallOverride",
              (c, s) => c.operations.deleteOnCallOverride(body, { signal: s }),
              signal,
            ),
        )
        if (result)
          return {
            tone: "success",
            message: "Removed the override for “" + sc.name + "”.",
          }
      },
    })
  }
  return (
    <div {...stylex.props(editing ? layout.editor : layout.desk)}>
      <section {...stylex.props(ui.panel)}>
        <div {...stylex.props(ui.panelHeader)}>
          <h2 ref={list} tabIndex={-1} {...stylex.props(ui.heading)}>
            Rotations
          </h2>
          {data.canManage && (
            <Button
              variant="primary"
              disabled={!ready || !data.teams.length}
              onClick={(e) => open({ kind: "new" }, e.currentTarget)}
            >
              New rotation
            </Button>
          )}
        </div>
        <Outcome value={feedback} />
        <ReadState read={data.scheduleList} name="Rotations" />
        {data.canManage && <ReadState read={clock} name="Time zones" />}
        {data.teamList.isSuccess && !data.teams.length && (
          <p {...stylex.props(ui.description)}>
            Set up a team for this tenant before creating a rotation.
          </p>
        )}
        {data.scheduleList.isSuccess &&
          !data.schedules.length &&
          !!data.teams.length && (
            <p {...stylex.props(ui.description)}>
              No rotations yet. Start with a team, its responders and the local
              handoff hour.
            </p>
          )}
        <ul {...stylex.props(layout.list)}>
          {data.schedules.map((sc) => {
            const count = overrides.filter((o) => o.scheduleId === sc.id).length
            return (
              <li key={sc.id} {...stylex.props(layout.item)}>
                <div {...stylex.props(layout.row)}>
                  <h3 {...stylex.props(layout.name)}>{sc.name}</h3>
                  <span {...stylex.props(layout.muted)}>
                    v{sc.version.toString()}
                  </span>
                </div>
                <p {...stylex.props(layout.muted)}>
                  {teamName(sc.teamId)} · {sc.ianaTimezone}
                </p>
                {sc.layers.map((l, i) => (
                  <div key={i} {...stylex.props(layout.small)}>
                    <strong>{l.name}</strong> ·{" "}
                    {interval(l.rotationIntervalHours)} at{" "}
                    {String(l.handoffHourLocal).padStart(2, "0")}:00
                    <div {...stylex.props(layout.muted)}>
                      {l.participantPseudonymIds.map(people.label).join(" · ")}
                    </div>
                  </div>
                ))}
                {data.canManage && (
                  <div {...stylex.props(ui.actions)}>
                    <Button
                      compact
                      disabled={!ready}
                      aria-label={"Edit " + sc.name}
                      onClick={(e) =>
                        open({ kind: "edit", schedule: sc }, e.currentTarget)
                      }
                    >
                      Edit
                    </Button>
                    <Button
                      compact
                      disabled={!ready || !data.overrideList.isSuccess}
                      aria-label={"Add override for " + sc.name}
                      onClick={(e) =>
                        open(
                          { kind: "override", schedule: sc },
                          e.currentTarget,
                        )
                      }
                    >
                      Add override
                    </Button>
                    <Button
                      compact
                      disabled={
                        !!editing || count > 0 || !data.overrideList.isSuccess
                      }
                      aria-label={"Delete " + sc.name}
                      onClick={() => remove(sc)}
                    >
                      Delete
                    </Button>
                  </div>
                )}
                {!!count && (
                  <span {...stylex.props(layout.muted)}>
                    Remove {count} {count === 1 ? "override" : "overrides"}{" "}
                    before deletion.
                  </span>
                )}
              </li>
            )
          })}
        </ul>
      </section>
      {editing && clock.data ? (
        <section {...stylex.props(ui.panel)}>
          <h2
            ref={title}
            tabIndex={-1}
            {...stylex.props(ui.heading, layout.focus)}
          >
            {editing.kind === "override"
              ? "Temporary coverage"
              : editing.kind === "new"
                ? "New rotation"
                : "Edit rotation"}
          </h2>
          {editing.kind === "override" ? (
            <OverrideForm
              data={data}
              draft={draft}
              schedule={editing.schedule}
              clock={clock.data}
              close={close}
            />
          ) : (
            <RotationForm
              data={data}
              draft={draft}
              clock={clock.data}
              close={close}
              {...(editing.kind === "edit"
                ? { schedule: editing.schedule }
                : {})}
            />
          )}
        </section>
      ) : (
        <section {...stylex.props(ui.panel)}>
          <div {...stylex.props(ui.panelHeader)}>
            <h2 {...stylex.props(ui.heading)}>Overrides</h2>
          </div>
          <ReadState read={data.overrideList} name="Overrides" />
          {data.overrideList.isSuccess && !overrides.length && (
            <p {...stylex.props(ui.description)}>
              No overrides. Choose a rotation to arrange temporary coverage.
            </p>
          )}
          <ul {...stylex.props(layout.list)}>
            {overrides.map((ov) => {
              const sc = data.schedules.find((s) => s.id === ov.scheduleId)
              const zone = sc?.ianaTimezone || "UTC"
              const started = !!ov.startsAt && timestampMs(ov.startsAt) <= now
              const ended = !!ov.endsAt && timestampMs(ov.endsAt) <= now
              const active =
                started &&
                !ended &&
                data.roster.data?.some(
                  (row) => row.activeOverrideId === ov.id,
                ) === true
              const time =
                ov.startsAt && ov.endsAt
                  ? formatShift(timestampMs(ov.startsAt), zone) +
                    " to " +
                    formatShift(timestampMs(ov.endsAt), zone)
                  : "Timing unavailable"
              return (
                <li key={ov.id} {...stylex.props(layout.item)}>
                  <div {...stylex.props(layout.row)}>
                    <h3 {...stylex.props(layout.name)}>
                      {people.label(ov.responderPseudonymId)}
                    </h3>
                    <StatusBadge
                      tone={active ? "healthy" : ended ? "neutral" : "accent"}
                    >
                      {ended
                        ? "Ended"
                        : active
                          ? "On call"
                          : started
                            ? "In window"
                            : "Planned"}
                    </StatusBadge>
                  </div>
                  <strong {...stylex.props(layout.small)}>
                    {sc?.name ?? "Rotation unavailable"}
                  </strong>
                  <p {...stylex.props(layout.muted, layout.data)}>{time}</p>
                  {ov.reason && (
                    <p {...stylex.props(ui.description)}>{ov.reason}</p>
                  )}
                  {data.canManage && sc && (
                    <div>
                      <Button
                        compact
                        disabled={
                          !data.overrideList.isSuccess ||
                          !data.scheduleList.isSuccess
                        }
                        onClick={() => cancel(sc, ov, time, started && !ended)}
                      >
                        {started && !ended ? "End override" : "Remove override"}
                      </Button>
                    </div>
                  )}
                </li>
              )
            })}
          </ul>
        </section>
      )}
      {dialog}
    </div>
  )
}
