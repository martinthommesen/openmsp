import { focusHeading } from "../focusHeading"
import type { EscalationPolicy, Team } from "@openmsp/rpc-contracts"
import { Button } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useState, type FormEvent } from "react"
import { activePageFor, pageReceipt } from "../../runtime/incidentPages"
import {
  runWithResilientRpc,
  usingDemoClients,
} from "../../runtime/openmsp_data"
import { CommandForm } from "../CommandForm"
import { ui } from "../workspace.styles"
import {
  Choice,
  Outcome,
  problem,
  ReadState,
  type Draft,
  type Feedback,
} from "./Controls"
import { layout } from "./layout.stylex"
import { delivery } from "./pageDelivery"
import type { OnCall } from "./useOnCall"
import { targetKey, type PageTargets } from "./usePageTargets"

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

export function PageForm({
  data,
  draft,
  targets,
}: {
  data: OnCall
  draft: Draft
  targets: PageTargets
}) {
  const [choice, choose] = useState<ReturnType<PageTargets["find"]>>()
  const key = choice ? targetKey(choice) : ""
  const currentTarget = targets.find(key)
  const missing =
    !!choice && (!currentTarget || targets.failed || targets.loading)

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
    workItemId: choice?.workItemId ?? "",
    alarmId: choice?.alarmId ?? "",
    escalationPolicyId: selection?.id ?? "",
    expectedPolicyVersion: selection?.version ?? 0n,
    expectedTeamVersion: review?.team?.version ?? 0n,
    summary: summary.trim(),
    triggerReason: "manual_operator_page",
  }
  const retry = commands.isRetry(slot, request)
  const existing = activePageFor(data.pageList.data?.rows ?? [], request)
  const showExisting =
    !!existing && !retry && !missing && data.pageList.isSuccess
  const ready =
    !submitting &&
    !!request.summary &&
    !!selection &&
    (retry ||
      (!changed &&
        !showExisting &&
        !missing &&
        !!currentTeam &&
        request.expectedTeamVersion > 0n &&
        data.teamList.fetchStatus !== "paused" &&
        policyList.fetchStatus !== "paused" &&
        selection.version > 0n &&
        policyList.isSuccess &&
        data.teamList.isSuccess))
  function reset() {
    draft.saved()
    choose(undefined)
    select(null)
    setSummary("")
  }
  async function send(e: FormEvent) {
    e.preventDefault()
    if (!ready || !selection) return
    try {
      const receipt = await commands.run(
        slot,
        request,
        async (message, signal) => {
          const response = await runWithResilientRpc(
            "OperationsService.TriggerIncidentPage",
            (c, s) => c.operations.triggerIncidentPage(message, { signal: s }),
            signal,
          )
          const receipt = pageReceipt(request, selection.teamId, response)
          if (!receipt)
            throw new Error(
              "The page could not be confirmed. Refresh incidents before trying again.",
            )
          return receipt
        },
      )
      if (!receipt) return
      const { page, reusedActivePage } = receipt
      if (reusedActivePage) {
        notify({
          tone: "warning",
          message: `“${page.summary}” already covers this target. Your new summary was not sent.`,
        })
        void data.refresh()
        return
      }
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
      reset()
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
        <div {...stylex.props(layout.formGrid)}>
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
          <Choice
            label="Page target (optional)"
            prompt="Independent page"
            value={key}
            required={false}
            onChange={(value) => choose(targets.find(value))}
          >
            {choice && !currentTarget && (
              <option value={key} disabled>
                Unavailable target
              </option>
            )}
            {targets.options.map(
              ({ group, items }) =>
                items.length > 0 && (
                  <optgroup key={group} label={group}>
                    {items.map((option) => (
                      <option key={targetKey(option)} value={targetKey(option)}>
                        {option.label}
                      </option>
                    ))}
                  </optgroup>
                ),
            )}
          </Choice>
        </div>
        {targets.failed ? (
          <p role="alert" {...stylex.props(layout.warning)}>
            Tickets and alarms are unavailable. You can still send an
            independent page.
          </p>
        ) : targets.loading ? (
          <p role="status" {...stylex.props(ui.meta)}>
            Loading tickets and alarms…
          </p>
        ) : (
          missing && (
            <p role="alert" {...stylex.props(layout.warning)}>
              This target is no longer available. Review the ticket and alarm
              before paging.
            </p>
          )
        )}
        {currentTarget && !missing && !showExisting && (
          <div {...stylex.props(layout.small)}>
            {currentTarget.alarmId ? (
              <>
                <bdi>{currentTarget.label}</bdi>. Clearing this alarm resolves
                the linked page.
              </>
            ) : (
              <>
                Resolving{" "}
                <bdi>{targets.labels.get(currentTarget.workItemId)}</bdi> also
                closes the linked page.
              </>
            )}
            {currentTarget.suppressed && (
              <p {...stylex.props(layout.warning)}>
                Maintenance has paused automatic paging. Sending now overrides
                that pause.
              </p>
            )}
          </div>
        )}
        {selection && !showExisting && (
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
        {showExisting && (
          <div {...stylex.props(layout.preview, ui.formStack)}>
            {!feedback && (
              <span role="status">
                This policy already has an active page for this target.
              </span>
            )}
            <div>
              <Button
                aria-controls={`incident-${existing.id}`}
                onClick={() => focusHeading(`incident-${existing.id}`)}
              >
                View active page
              </Button>
            </div>
          </div>
        )}
        {showExisting ? (
          summary.trim() && (
            <p {...stylex.props(ui.description)}>
              Unsent draft · <bdi>{summary}</bdi>
            </p>
          )
        ) : (
          <label {...stylex.props(ui.label)}>
            Incident Page Summary
            <input
              value={summary}
              required
              onChange={(e) => setSummary(e.currentTarget.value)}
              {...stylex.props(ui.field)}
            />
          </label>
        )}
        <Outcome value={feedback} />
        <div {...stylex.props(ui.actions)}>
          {!showExisting && (
            <Button type="submit" variant="primary" disabled={!ready}>
              {submitting ? "Sending…" : retry ? "Retry page" : "Send page"}
            </Button>
          )}
          {draft.dirty && (
            <Button
              onClick={() => {
                reset()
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
