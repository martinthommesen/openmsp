import {
  newUuidV7,
  type EscalationPolicy,
  type EscalationStep,
} from "@openmsp/rpc-contracts"
import { Button, InlineAlert } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useState, type FormEvent } from "react"
import { runWithResilientRpc } from "../../runtime/openmsp_data"
import { formatDuration } from "../../runtime/time"
import { CommandForm } from "../CommandForm"
import { ui } from "../workspace.styles"
import {
  Choice,
  CountField,
  Outcome,
  PeopleOptions,
  ReadState,
  TeamChoice,
  useEditor,
  useReview,
  validCount,
  problem,
  type Draft,
} from "./Controls"
import { layout } from "./layout.stylex"
import type { OnCall } from "./useOnCall"

type Editor = { policy?: EscalationPolicy }
function step(original?: EscalationStep) {
  return {
    key: newUuidV7(),
    targetKind: original?.targetKind ?? "schedule",
    targetId: original?.targetId ?? "",
    delay: String(original?.delaySeconds || 300),
  }
}
type Step = ReturnType<typeof step>
function trigger(priority: number) {
  if (priority === 0) return "Off"
  if (priority === 1) return "P1 and critical alarms"
  return "P1 to P" + priority + ", critical and major alarms"
}

function PolicyForm({
  data,
  draft,
  policy,
  close,
}: Editor & { data: OnCall; draft: Draft; close: (message?: string) => void }) {
  const [team, setTeam] = useState(policy?.teamId ?? "")
  const [name, setName] = useState(policy?.name ?? "")
  const [steps, setSteps] = useState(() =>
    policy ? policy.steps.map(step) : [step()],
  )
  const [cycles, setCycles] = useState(String(policy?.repeatCycles ?? 0))
  const [priority, setPriority] = useState(
    String(policy?.autoTriggerMaxPriority ?? 0),
  )
  const [sla, setSla] = useState(policy?.triggerOnSlaWarning ?? false)
  const [timeout, setTimeoutSeconds] = useState(
    String(policy?.finalStepTimeoutSeconds || 300),
  )
  const [error, fail] = useState("")
  const slot = "policy"
  const busy = data.commands.pending(slot)
  const stale =
    policy &&
    !data.policies.some(
      (p) => p.id === policy.id && p.version === policy.version,
    )
  const options = data.schedules.filter((s) => s.teamId === team)
  const people = data.people.choices(team)
  const available = (s: Step) => {
    if (s.targetKind === "schedule")
      return options.some((o) => o.id === s.targetId)
    if (s.targetKind === "team_lead")
      return data.teams.some((t) => t.id === s.targetId)
    return s.targetKind === "subject" && people.some((p) => p.id === s.targetId)
  }
  const request = {
    tenantId: data.tenant,
    teamId: team,
    name: name.trim(),
    ...(policy ? { policyId: policy.id } : {}),
    expectedVersion: policy?.version ?? 0n,
    steps: steps.map((row, i) => ({
      stepNumber: i + 1,
      delaySeconds: i ? Number(row.delay) : 0,
      targetKind: row.targetKind,
      targetId: row.targetId,
    })),
    repeatCycles: Number(cycles),
    autoTriggerMaxPriority: Number(priority),
    triggerOnSlaWarning: sla,
    finalStepTimeoutSeconds: Number(timeout),
  }
  const retry = data.commands.isRetry(slot, request)
  const validTimes =
    validCount(cycles, 0, 5) &&
    validCount(priority, 0, 5) &&
    validCount(timeout, 1, 86400) &&
    steps.every((s, i) => !i || validCount(s.delay, 1, 86400))
  const ready =
    !busy &&
    !!request.name &&
    validTimes &&
    steps.length > 0 &&
    (retry ||
      (!stale &&
        data.ready &&
        data.policyList.isSuccess &&
        data.teams.some((t) => t.id === team) &&
        steps.every(available)))
  function modify(next: Step[]) {
    draft.edit()
    setSteps(next)
    fail("")
  }
  function owner(next: string) {
    setTeam(next)
    modify(
      steps.map((row) => ({
        ...row,
        targetId: row.targetKind === "team_lead" ? next : "",
      })),
    )
  }
  async function save(e: FormEvent) {
    e.preventDefault()
    if (!ready) return
    try {
      const saved = await data.commands.run(
        slot,
        request,
        async (body, signal) => {
          const response = await runWithResilientRpc(
            "OperationsService.UpsertEscalationPolicy",
            (c, s) => c.operations.upsertEscalationPolicy(body, { signal: s }),
            signal,
          )
          const saved = response.policy
          if (
            !saved?.id ||
            saved.version !== request.expectedVersion + 1n ||
            saved.tenantId !== data.tenant ||
            saved.teamId !== team ||
            (policy && saved.id !== policy.id)
          )
            throw new Error(
              "The policy could not be confirmed. Refresh before saving again.",
            )
          return saved
        },
      )
      if (!saved) return
      close("Saved “" + saved.name + "” for " + data.teamName(team) + ".")
    } catch (err) {
      fail(problem(err))
      void data.policyList.refetch()
    }
  }
  return (
    <CommandForm
      pending={busy}
      onChange={() => {
        draft.edit()
        fail("")
      }}
      onSubmit={save}
    >
      <div {...stylex.props(layout.formGrid)}>
        <TeamChoice
          data={data}
          label="Policy team"
          value={team}
          onChange={owner}
          locked={!!policy}
        />
        <label {...stylex.props(ui.label)}>
          Policy name
          <input
            required
            {...stylex.props(ui.field)}
            value={name}
            onChange={(e) => setName(e.currentTarget.value)}
          />
        </label>
      </div>
      {steps.map((s, i) => {
        const patch = (change: Partial<Step>) =>
          modify(steps.map((row) => (row === s ? { ...row, ...change } : row)))
        const title = "Step " + (i + 1)
        return (
          <div {...stylex.props(layout.divided)} key={s.key}>
            <fieldset {...stylex.props(layout.section, ui.formStack)}>
              <legend {...stylex.props(layout.legend)}>
                {title}
                {!i ? " · Sent immediately" : ""}
              </legend>
              <div {...stylex.props(layout.formGrid)}>
                <Choice
                  label={title + " target"}
                  value={s.targetKind}
                  onChange={(targetKind) =>
                    patch({
                      targetKind,
                      targetId: targetKind === "team_lead" ? team : "",
                    })
                  }
                >
                  <option value="schedule">Rotation</option>
                  <option value="team_lead">Team lead</option>
                  <option value="subject">Responder</option>
                </Choice>
                {s.targetKind === "team_lead" ? (
                  <TeamChoice
                    label={title + " lead team"}
                    data={data}
                    value={s.targetId}
                    onChange={(targetId) => patch({ targetId })}
                  />
                ) : (
                  <Choice
                    label={
                      title +
                      (s.targetKind === "schedule" ? " rotation" : " responder")
                    }
                    value={s.targetId}
                    prompt={team ? "Choose a target" : "Choose a team first"}
                    onChange={(targetId) => patch({ targetId })}
                    disabled={!team}
                  >
                    {s.targetId && !available(s) && (
                      <option value={s.targetId} disabled>
                        Target unavailable
                      </option>
                    )}
                    {s.targetKind === "schedule" ? (
                      options.map((sc) => (
                        <option key={sc.id} value={sc.id}>
                          {sc.name}
                        </option>
                      ))
                    ) : (
                      <PeopleOptions data={data} team={team} />
                    )}
                  </Choice>
                )}
                {i > 0 && (
                  <CountField
                    label={"Wait before step " + (i + 1) + " (seconds)"}
                    value={s.delay}
                    min={1}
                    max={86400}
                    onChange={(delay) => patch({ delay })}
                  />
                )}
              </div>
              {team && s.targetKind === "schedule" && options.length === 0 && (
                <p {...stylex.props(layout.muted)}>
                  This team has no rotations. Add one or choose a different
                  target.
                </p>
              )}
              {team && s.targetKind === "subject" && !people.length && (
                <p {...stylex.props(layout.muted)}>
                  No eligible responders for this team.
                </p>
              )}
              {s.targetId && !available(s) && (
                <p role="alert" {...stylex.props(ui.error)}>
                  Choose an available target for {title.toLowerCase()}.
                </p>
              )}
              {steps.length > 1 && (
                <div>
                  <Button
                    compact
                    onClick={() => modify(steps.filter((row) => row !== s))}
                  >
                    Remove step {i + 1}
                  </Button>
                </div>
              )}
            </fieldset>
          </div>
        )
      })}
      <div>
        <Button
          onClick={() =>
            modify([
              ...steps,
              { ...step(), targetKind: "team_lead", targetId: team },
            ])
          }
        >
          Add step
        </Button>
      </div>
      <div {...stylex.props(ui.fieldRow, layout.divided)}>
        <CountField
          label="Final wait (seconds)"
          value={timeout}
          min={1}
          max={86400}
          onChange={setTimeoutSeconds}
        />
        <CountField
          label="Additional cycles"
          value={cycles}
          min={0}
          max={5}
          onChange={setCycles}
        />
      </div>
      <Choice label="Automatic paging" value={priority} onChange={setPriority}>
        {[0, 1, 2, 3, 4, 5].map((n) => (
          <option key={n} value={n}>
            {trigger(n)}
          </option>
        ))}
      </Choice>
      <label {...stylex.props(ui.control, layout.small)}>
        <input
          type="checkbox"
          checked={sla}
          onChange={(e) => setSla(e.currentTarget.checked)}
        />
        Page at 90% of the SLA target and on breach
      </label>
      {validTimes && (
        <div {...stylex.props(layout.preview)}>
          <strong>
            {steps.length * (Number(cycles) + 1)} maximum attempts
          </strong>
          <div>
            Wait {formatDuration(Number(timeout))} after the last step before{" "}
            {Number(cycles) ? "repeating or ending" : "ending"} escalation.
          </div>
          {policy && <div>Open incidents keep their original steps.</div>}
        </div>
      )}
      {stale && (
        <InlineAlert
          tone="warning"
          message="This policy changed. Close the draft and review its current version."
        />
      )}
      {error && <InlineAlert tone="error" message={error} />}
      <div {...stylex.props(ui.actions, layout.divided)}>
        <Button type="submit" variant="primary" disabled={!ready}>
          {busy ? "Saving…" : retry ? "Retry save" : "Save policy"}
        </Button>
        <Button onClick={() => close()}>
          {draft.dirty ? "Discard draft" : "Cancel"}
        </Button>
      </div>
    </CommandForm>
  )
}

export function Policies({ data, draft }: { data: OnCall; draft: Draft }) {
  const { editing, feedback, notify, title, list, open, close } =
    useEditor<Editor>(data, draft)
  const { show, dialog } = useReview(data, notify)
  const ready = !editing && data.ready && data.policyList.isSuccess
  function retire(p: EscalationPolicy) {
    show({
      title: "Retire policy?",
      submit: "Retire policy",
      text:
        "Stop new pages through “" +
        p.name +
        "” v" +
        p.version +
        " for " +
        data.teamName(p.teamId) +
        ". Resolve any open pages first. Past pages keep their history.",
      run: async () => {
        const result = await data.commands.run(
          "retire-" + p.id,
          { tenantId: data.tenant, policyId: p.id, expectedVersion: p.version },
          (body, signal) =>
            runWithResilientRpc(
              "OperationsService.DeleteEscalationPolicy",
              (c, s) =>
                c.operations.deleteEscalationPolicy(body, { signal: s }),
              signal,
            ),
        )
        if (result)
          return { tone: "success", message: "Retired “" + p.name + "”." }
      },
    })
  }
  return (
    <div {...stylex.props(editing ? layout.editor : layout.desk)}>
      <section {...stylex.props(ui.panel)}>
        <div {...stylex.props(ui.panelHeader)}>
          <h2 ref={list} tabIndex={-1} {...stylex.props(ui.heading)}>
            Escalation policies
          </h2>
          {data.canManage && (
            <Button
              variant="primary"
              disabled={!ready || !data.teams.length}
              onClick={(e) => open({}, e.currentTarget)}
            >
              New policy
            </Button>
          )}
        </div>
        <Outcome value={feedback} />
        <ReadState read={data.policyList} name="Policies" />
        {data.scheduleList.isError && (
          <ReadState read={data.scheduleList} name="Rotations" />
        )}
        {data.policyList.isSuccess && !data.policies.length && (
          <p {...stylex.props(ui.description)}>
            No policies yet.{" "}
            {data.teams.length
              ? "Choose which team to page and what happens if no one responds."
              : "Set up a team first."}
          </p>
        )}
        <ul {...stylex.props(layout.list)}>
          {data.policies.map((p) => (
            <li key={p.id} {...stylex.props(layout.item)}>
              <div {...stylex.props(layout.row)}>
                <h3 {...stylex.props(layout.name)}>{p.name}</h3>
                <span {...stylex.props(layout.muted)}>
                  v{p.version.toString()}
                </span>
              </div>
              <p {...stylex.props(layout.muted)}>
                {data.teamName(p.teamId)} · Automatic paging ·{" "}
                {trigger(p.autoTriggerMaxPriority)}
                {p.triggerOnSlaWarning ? " · SLA alerts" : ""}
              </p>
              <ol {...stylex.props(layout.list)}>
                {p.steps.map((s) => (
                  <li
                    key={s.stepNumber}
                    {...stylex.props(layout.inline, layout.small)}
                  >
                    <strong>
                      {s.stepNumber}. {data.target(s)}
                    </strong>
                    <span {...stylex.props(layout.muted)}>
                      {s.delaySeconds
                        ? "after " + formatDuration(s.delaySeconds)
                        : "immediately"}
                    </span>
                  </li>
                ))}
              </ol>
              <p {...stylex.props(layout.muted)}>
                Final wait {formatDuration(p.finalStepTimeoutSeconds)} ·{" "}
                {p.repeatCycles === 0
                  ? "No repeats"
                  : p.repeatCycles === 1
                    ? "Repeat once"
                    : "Repeat " + p.repeatCycles + " times"}
              </p>
              {data.canManage && (
                <div {...stylex.props(ui.actions)}>
                  <Button
                    compact
                    disabled={!ready}
                    aria-label={"Edit " + p.name}
                    onClick={(e) => open({ policy: p }, e.currentTarget)}
                  >
                    Edit
                  </Button>
                  <Button
                    compact
                    disabled={!!editing || !data.policyList.isSuccess}
                    aria-label={"Retire " + p.name}
                    onClick={() => retire(p)}
                  >
                    Retire
                  </Button>
                </div>
              )}
            </li>
          ))}
        </ul>
      </section>
      {editing ? (
        <section {...stylex.props(ui.panel)}>
          <h2
            ref={title}
            tabIndex={-1}
            {...stylex.props(ui.heading, layout.focus)}
          >
            {editing.policy ? "Edit policy" : "New policy"}
          </h2>
          <PolicyForm data={data} draft={draft} close={close} {...editing} />
        </section>
      ) : (
        <section {...stylex.props(ui.panel)}>
          <h2 {...stylex.props(ui.heading)}>How pages are routed</h2>
          <p {...stylex.props(ui.description)}>
            Assigned tickets use their team’s policies. Unassigned work can use
            any eligible policy in this tenant. If several qualify, the first by
            name wins.
          </p>
          <p {...stylex.props(ui.description)}>
            The first step starts immediately. Acknowledging a page stops
            escalation. The team webhook handles notifications for all steps.
          </p>
        </section>
      )}
      {dialog}
    </div>
  )
}
