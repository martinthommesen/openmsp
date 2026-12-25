import { timestampMs } from "@bufbuild/protobuf/wkt"
import type {
  IncidentPage,
  EscalationPolicy,
  Team,
} from "@openmsp/rpc-contracts"
import { Button, InlineAlert, StatusBadge } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useState, type FormEvent } from "react"
import {
  runWithResilientRpc,
  usingDemoClients,
} from "../../runtime/openmsp_data"
import { formatShift } from "../../runtime/rotation"
import { CommandForm } from "../CommandForm"
import { ui } from "../workspace.styles"
import {
  Choice,
  Outcome,
  problem,
  ReadState,
  useReview,
  type Draft,
  type Feedback,
} from "./Controls"
import { layout } from "./layout.stylex"
import type { OnCall } from "./useOnCall"

function delivery(page: IncidentPage): Feedback {
  switch (page.deliveryStatus) {
    case "DELIVERED":
      return { tone: "success", message: "delivery confirmed" }
    case "SKIPPED":
      return { tone: "warning", message: "no notification sent" }
    case "DELIVERY_FAILED":
      return { tone: "warning", message: "delivery failed, retrying" }
    default:
      return { tone: "warning", message: "delivery pending confirmation" }
  }
}

function destination(team: Team | undefined) {
  if (!team) return "Team unavailable."
  if (usingDemoClients())
    return "Demo mode. No notification will leave this workspace."
  return team.pagingWebhookHost
    ? "The team webhook at " +
        team.pagingWebhookHost +
        " will receive this summary."
    : "No webhook configured. This records a page without sending a notification."
}

type Selection = { policy: EscalationPolicy; team: Team | undefined }

function PageForm({ data, draft }: { data: OnCall; draft: Draft }) {
  const [feedback, notify] = useState<Feedback | null>(null)
  const { commands, policies, policyList, tenant } = data
  const [review, setReview] = useState<Selection | null>(null)
  const selection = review?.policy
  const teamFor = (id: string) => data.teams.find((t) => t.id === id)
  function select(policy: EscalationPolicy | null) {
    setReview(policy ? { policy, team: teamFor(policy.teamId) } : null)
  }
  const [summary, setSummary] = useState("")
  const slot = "manual-page"
  const submitting = commands.pending(slot)
  const current = policies.find((p) => p.id === selection?.id)
  const currentTeam = current && teamFor(current.teamId)
  const policyChanged =
    !!selection && (!current || current.version !== selection.version)
  const teamChanged =
    !!selection && currentTeam?.version !== review?.team?.version
  const changed = policyChanged || teamChanged
  const request = {
    tenantId: tenant,
    escalationPolicyId: selection?.id ?? "",
    expectedPolicyVersion: selection?.version ?? 0n,
    expectedTeamVersion: review?.team?.version ?? 0n,
    summary: summary.trim(),
    triggerReason: "manual_operator_page",
  }
  const retry = commands.isRetry(slot, request)
  const ready =
    !submitting &&
    !!request.summary &&
    !!selection &&
    (retry ||
      (!changed &&
        !!currentTeam &&
        request.expectedTeamVersion > 0n &&
        data.teamList.fetchStatus !== "paused" &&
        policyList.fetchStatus !== "paused" &&
        selection.version > 0n &&
        policyList.isSuccess &&
        data.teamList.isSuccess))
  async function send(e: FormEvent) {
    e.preventDefault()
    if (!ready) return
    try {
      const page = await commands.run(
        slot,
        request,
        async (message, signal) => {
          const response = await runWithResilientRpc(
            "OperationsService.TriggerIncidentPage",
            (c, s) => c.operations.triggerIncidentPage(message, { signal: s }),
            signal,
          )
          const page = response.page
          if (
            !page?.id ||
            page.pinnedPolicyVersion !== request.expectedPolicyVersion ||
            page.tenantId !== tenant ||
            page.escalationPolicyId !== request.escalationPolicyId
          )
            throw new Error(
              "The page could not be confirmed. Refresh incidents before trying again.",
            )
          return page
        },
      )
      if (!page) return
      const outcome = delivery(page)
      notify(
        page.status === "RESOLVED"
          ? { tone: "warning", message: "The incident is already resolved." }
          : {
              tone: outcome.tone,
              message:
                "Page saved for “" +
                request.summary +
                "”, " +
                outcome.message +
                ".",
            },
      )
      draft.saved()
      select(null)
      setSummary("")
      void data.refresh()
    } catch (error) {
      notify({ tone: "error", message: problem(error) })
      void data.refresh()
    }
  }
  return (
    <section {...stylex.props(ui.panel)}>
      <h2 {...stylex.props(ui.heading)}>Page a team</h2>
      <ReadState name="Policies" read={policyList} />
      {policyList.isSuccess && !policies.length && (
        <p {...stylex.props(ui.meta)}>
          Create an escalation policy to page a team.
        </p>
      )}
      <CommandForm
        pending={submitting}
        onChange={() => {
          draft.edit()
          notify(null)
        }}
        onSubmit={send}
      >
        <Choice
          label="Escalation Policy"
          prompt="Choose a policy"
          value={selection?.id ?? ""}
          onChange={(id) => {
            select(policies.find((p) => p.id === id) ?? null)
          }}
        >
          {selection && !current && (
            <option disabled value={selection.id}>
              {selection.name} (unavailable)
            </option>
          )}
          {policies.map((p) => (
            <option value={p.id} key={p.id}>
              {p.name}
            </option>
          ))}
        </Choice>
        {selection && (
          <div {...stylex.props(layout.preview, ui.formStack)}>
            <strong>
              {review?.team?.displayName || selection.teamId} · {selection.name}{" "}
              v{selection.version.toString()}
            </strong>
            <span>First step · {data.target(selection.steps[0])}</span>
            <span>{destination(review?.team)}</span>
            {changed && (
              <div {...stylex.props(ui.formStack)}>
                <span {...stylex.props(layout.warning)}>
                  {policyChanged
                    ? "This policy changed while you were writing."
                    : "The paging team changed while you were writing."}
                </span>
                <div>
                  <Button
                    onClick={() => {
                      select(current ?? null)
                      notify(null)
                      draft.edit()
                    }}
                  >
                    {current
                      ? policyChanged
                        ? "Review version " + current.version
                        : "Review destination"
                      : "Clear selection"}
                  </Button>
                </div>
              </div>
            )}
          </div>
        )}
        <label {...stylex.props(ui.label)}>
          Incident Page Summary
          <input
            value={summary}
            required
            onChange={(e) => setSummary(e.currentTarget.value)}
            {...stylex.props(ui.field)}
          />
        </label>
        <Outcome value={feedback} />
        <div {...stylex.props(ui.actions)}>
          <Button type="submit" variant="primary" disabled={!ready}>
            {submitting ? "Sending…" : retry ? "Retry page" : "Send page"}
          </Button>
          {draft.dirty && (
            <Button
              onClick={() => {
                draft.saved()
                select(null)
                setSummary("")
                notify(null)
              }}
            >
              Clear draft
            </Button>
          )}
        </div>
      </CommandForm>
    </section>
  )
}

function Roster({ data }: { data: OnCall }) {
  const { roster, people, teamName, schedules } = data
  return (
    <section {...stylex.props(ui.panel)}>
      <div {...stylex.props(ui.panelHeader)}>
        <h2 {...stylex.props(ui.heading)}>On call now</h2>
        {roster.isSuccess && (
          <span {...stylex.props(ui.meta)}>
            {roster.data.length}{" "}
            {roster.data.length === 1 ? "rotation" : "rotations"}
          </span>
        )}
      </div>
      <ReadState read={roster} name="Roster" />
      {roster.isSuccess && !roster.data.length && (
        <p {...stylex.props(ui.meta)}>No rotations for this tenant.</p>
      )}
      {!!roster.data?.length && (
        <>
          {roster.isError && (
            <p {...stylex.props(layout.warning)}>
              Last known coverage. Confirm with the team.
            </p>
          )}
          <ul {...stylex.props(layout.list)}>
            {roster.data.map((row) => {
              const sc = schedules.find((s) => s.id === row.scheduleId)
              const backup = row.secondaryResponderPseudonymId
              const empty = !row.primaryResponderPseudonymId
              return (
                <li key={row.scheduleId} {...stylex.props(layout.item)}>
                  <div {...stylex.props(layout.row)}>
                    <h3 {...stylex.props(layout.name)}>{row.scheduleName}</h3>
                    {empty ? (
                      <StatusBadge tone="warning">Unstaffed</StatusBadge>
                    ) : row.activeOverride ? (
                      <StatusBadge tone="accent">Override</StatusBadge>
                    ) : null}
                  </div>
                  {teamName(row.teamId) !== row.scheduleName && (
                    <p {...stylex.props(layout.muted)}>
                      {teamName(row.teamId)}
                    </p>
                  )}
                  <dl {...stylex.props(layout.detail)}>
                    <dt {...stylex.props(layout.term)}>Primary</dt>
                    <dd
                      {...stylex.props(
                        layout.value,
                        layout.strong,
                        empty && layout.warning,
                      )}
                    >
                      {people.label(row.primaryResponderPseudonymId)}
                    </dd>
                    <dt {...stylex.props(layout.term)}>Backup</dt>
                    <dd {...stylex.props(layout.value)}>
                      {people.label(backup)}
                    </dd>
                  </dl>
                  {row.shiftEndsAt && (
                    <div {...stylex.props(layout.muted, layout.data)}>
                      Next coverage check ·{" "}
                      {formatShift(
                        timestampMs(row.shiftEndsAt),
                        sc?.ianaTimezone || "UTC",
                      )}
                    </div>
                  )}
                </li>
              )
            })}
          </ul>
        </>
      )}
    </section>
  )
}

export function IncidentDesk({ data, draft }: { data: OnCall; draft: Draft }) {
  const [feedback, notify] = useState<Feedback | null>(null)
  const { show, dialog } = useReview(data, notify)
  const { pageList, pages, commands } = data
  const open = pages.filter((p) => p.status !== "RESOLVED")
  const history = pages.filter((p) => p.status === "RESOLVED")
  const [limit, setLimit] = useState(15)
  async function update(
    page: IncidentPage,
    resolve: boolean,
  ): Promise<Feedback | undefined> {
    const row = await commands.run(
      "incident-" + page.id,
      { tenantId: data.tenant, pageId: page.id, resolve },
      async (body, signal) => {
        const response = await runWithResilientRpc(
          "OperationsService.AcknowledgeIncidentPage",
          (c, s) => c.operations.acknowledgeIncidentPage(body, { signal: s }),
          signal,
        )
        const row = response.page
        if (!row || row.tenantId !== data.tenant || row.id !== page.id)
          throw new Error(
            "The response did not identify this incident. Refresh to check its status.",
          )
        return row
      },
    )
    if (!row) return
    if (row.status === "RESOLVED")
      return {
        tone: "success",
        message: resolve
          ? "Resolved “" + page.summary + "”."
          : "“" + page.summary + "” is already resolved.",
      }
    if (row.status === "EXHAUSTED")
      return {
        tone: "warning",
        message:
          "Escalation already ended for “" +
          page.summary +
          "”. Resolve the incident when it is closed.",
      }
    if (row.status === "ACKNOWLEDGED")
      return {
        tone: "success",
        message: "Acknowledged “" + page.summary + "”.",
      }
    return {
      tone: "warning",
      message: "Check this incident. Its status is " + row.status + ".",
    }
  }
  async function acknowledge(page: IncidentPage) {
    try {
      const result = await update(page, false)
      if (result) {
        notify(result)
        void data.pageList.refetch()
      }
    } catch (error) {
      notify({ tone: "error", message: problem(error) })
      void data.pageList.refetch()
    }
  }
  function entry(page: IncidentPage) {
    const busy = commands.pending("incident-" + page.id)
    const done = page.status === "RESOLVED"
    const ack = page.status === "ACKNOWLEDGED"
    const ended = page.status === "EXHAUSTED"
    const summary = page.summary || page.id
    const status = done
      ? "Resolved"
      : ack
        ? "Acknowledged"
        : ended
          ? "Exhausted"
          : page.status === "TRIGGERED"
            ? "Triggered"
            : page.status
    const note = delivery(page)
    const owner = data.people.label(page.currentResponderPseudonymId)
    return (
      <li key={page.id} {...stylex.props(layout.item)}>
        <div {...stylex.props(layout.row)}>
          <h3 {...stylex.props(layout.name, ui.grow)}>{summary}</h3>
          <StatusBadge tone={done ? "neutral" : ack ? "accent" : "critical"}>
            {status}
          </StatusBadge>
        </div>
        <p {...stylex.props(layout.muted, layout.data)}>
          {data.teamName(page.teamId)}
          {page.triggeredAt &&
            " · " + formatShift(timestampMs(page.triggeredAt), "UTC")}
        </p>
        <div {...stylex.props(layout.row)}>
          <div {...stylex.props(ui.grow, layout.small)}>
            {done || ack ? (
              <span>
                {page.acknowledgedByPseudonymId
                  ? "Acknowledged by " +
                    data.people.label(page.acknowledgedByPseudonymId)
                  : status}
              </span>
            ) : (
              <>
                <span>
                  {page.currentCycle > 0 &&
                    "Cycle " + (page.currentCycle + 1) + " · "}
                  Step {page.currentStep || 1} ·{" "}
                  <bdi {...stylex.props(layout.strong)}>{owner}</bdi>
                </span>
                <div
                  {...stylex.props(
                    layout.muted,
                    note.tone === "warning" && layout.warning,
                  )}
                >
                  {note.message[0]?.toUpperCase()}
                  {note.message.slice(1)}
                </div>
              </>
            )}
          </div>
          {data.canManage && !done && (
            <div {...stylex.props(ui.actions)}>
              {page.status === "TRIGGERED" && (
                <Button
                  compact
                  disabled={busy || !pageList.isSuccess}
                  aria-label={"Acknowledge " + summary}
                  variant="primary"
                  onClick={() => void acknowledge(page)}
                >
                  {busy ? "Saving…" : "Acknowledge"}
                </Button>
              )}
              <Button
                compact
                disabled={busy || !pageList.isSuccess}
                aria-label={"Resolve " + summary}
                onClick={() =>
                  show({
                    title: "Resolve this incident?",
                    submit: "Resolve incident",
                    text:
                      "“" +
                      summary +
                      "” will move to history. This stops any further escalation for " +
                      data.teamName(page.teamId) +
                      ".",
                    run: () => update(page, true),
                  })
                }
              >
                Resolve
              </Button>
            </div>
          )}
        </div>
      </li>
    )
  }
  return (
    <div {...stylex.props(layout.desk)}>
      <div {...stylex.props(ui.formStack)}>
        <section {...stylex.props(ui.panel)}>
          <div {...stylex.props(ui.panelHeader)}>
            <h2 {...stylex.props(ui.heading)}>Open incidents</h2>
            {pageList.isSuccess && (
              <span {...stylex.props(ui.meta)}>Updates every 10 seconds</span>
            )}
          </div>
          <Outcome value={feedback} />
          <ReadState name="Pages" read={pageList} />
          {pageList.isError && !!pages.length && (
            <InlineAlert
              tone="warning"
              message="These are the last known incident statuses. Refresh before acting."
            />
          )}
          {pageList.isSuccess && !open.length && (
            <p {...stylex.props(ui.description)}>
              No open incidents for this tenant.
            </p>
          )}
          {!!open.length && (
            <ul {...stylex.props(layout.list)}>{open.map(entry)}</ul>
          )}
          {!!history.length && (
            <details {...stylex.props(layout.divided)}>
              <summary {...stylex.props(layout.summary)}>
                Resolved incidents ({history.length})
              </summary>
              <ul {...stylex.props(layout.list)}>
                {history.slice(0, limit).map(entry)}
              </ul>
              {limit < history.length && (
                <Button onClick={() => setLimit(limit + 15)}>
                  Show more resolved incidents
                </Button>
              )}
            </details>
          )}
        </section>
        {data.canManage && <PageForm data={data} draft={draft} />}
      </div>
      <Roster data={data} />
      {dialog}
    </div>
  )
}
