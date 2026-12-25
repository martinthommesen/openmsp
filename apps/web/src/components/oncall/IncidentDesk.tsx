import { useIncidentPages, poll } from "./useIncidentPages"
import { timestampMs } from "@bufbuild/protobuf/wkt"
import type { IncidentPage } from "@openmsp/rpc-contracts"
import { alarmId } from "../../runtime/alarmActions"
import { TicketReference } from "../TicketReference"
import { PageForm } from "./PageForm"
import { delivery } from "./pageDelivery"
import { usePageTargets } from "./usePageTargets"
import { Button, InlineAlert, StatusBadge } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useState, type ReactNode } from "react"
import { runWithResilientRpc } from "../../runtime/openmsp_data"
import { formatShift } from "../../runtime/rotation"
import { ui } from "../workspace.styles"
import {
  Outcome,
  problem,
  ReadState,
  useReview,
  type Draft,
  type Feedback,
} from "./Controls"
import { layout } from "./layout.stylex"
import type { OnCall } from "./useOnCall"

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

type IncidentQuery = ReturnType<typeof useIncidentPages>
function IncidentList({
  query,
  entry,
  kind,
}: {
  query: IncidentQuery
  entry: (p: IncidentPage) => ReactNode
  kind: "open" | "resolved"
}) {
  const unavailable = !query.isSuccess || query.fetchStatus === "paused"
  const rows = query.data?.rows ?? []
  return (
    <>
      <ReadState
        name={kind === "open" ? "Pages" : "Resolved incidents"}
        read={query}
      />
      {unavailable && rows.length > 0 && (
        <InlineAlert
          tone="warning"
          message="These are the last known incident statuses. Refresh before acting."
        />
      )}
      {query.isSuccess && !rows.length && (
        <p {...stylex.props(ui.description)}>
          No {kind} incidents for this tenant.
        </p>
      )}
      {rows.length > 0 && (
        <ul {...stylex.props(layout.list)}>{rows.map(entry)}</ul>
      )}
      {(query.hasNextPage || (query.data?.pageCount ?? 0) > 1) && (
        <div {...stylex.props(ui.rowBetween)}>
          <span role="status" {...stylex.props(ui.meta)}>
            {rows.length} of {Math.max(rows.length, query.data?.total ?? 0)}{" "}
            {kind} incidents
          </span>
          {query.hasNextPage && (
            <Button
              disabled={unavailable || query.isFetching}
              onClick={() => void query.fetchNextPage({ cancelRefetch: false })}
            >
              {query.isFetchingNextPage
                ? "Loading…"
                : "Show more " + kind + " incidents"}
            </Button>
          )}
        </div>
      )}
    </>
  )
}
function ResolvedIncidents({
  data,
  entry,
}: {
  data: OnCall
  entry: (p: IncidentPage) => ReactNode
}) {
  const query = useIncidentPages(data.scope, data.tenant, "resolved")
  return <IncidentList query={query} entry={entry} kind="resolved" />
}

export function IncidentDesk({ data, draft }: { data: OnCall; draft: Draft }) {
  const [feedback, notify] = useState<Feedback | null>(null)
  const { show, dialog } = useReview(data, notify)
  const { pageList, commands } = data
  const targets = usePageTargets(data.tenant)
  const [showHistory, setShowHistory] = useState(false)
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
    const ticket = targets.labels.get(page.workItemId)
    const note = delivery(page)
    const unavailable =
      busy || !pageList.isSuccess || pageList.fetchStatus === "paused"
    const owner = data.people.label(page.currentResponderPseudonymId)
    return (
      <li key={page.id} {...stylex.props(layout.item)}>
        <div {...stylex.props(layout.row)}>
          <h3
            id={`incident-${page.id}`}
            tabIndex={-1}
            {...stylex.props(layout.name, ui.grow)}
          >
            {summary}
          </h3>
          <StatusBadge tone={done ? "neutral" : ack ? "accent" : "critical"}>
            {status}
          </StatusBadge>
        </div>
        <p {...stylex.props(layout.muted, layout.data)}>
          {ticket && (
            <>
              <TicketReference id={page.workItemId} displayKey={ticket} />{" "}
              ·{" "}
            </>
          )}
          {page.alarmId && <>{alarmId({ id: page.alarmId })} · </>}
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
                  disabled={unavailable}
                  aria-label={"Acknowledge " + summary}
                  variant="primary"
                  onClick={() => void acknowledge(page)}
                >
                  {busy ? "Saving…" : "Acknowledge"}
                </Button>
              )}
              <Button
                compact
                disabled={unavailable}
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
                      "." +
                      (page.workItemId || page.alarmId
                        ? " Linked tickets and alarms stay open."
                        : ""),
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
            {pageList.isSuccess && pageList.fetchStatus !== "paused" && (
              <span {...stylex.props(ui.meta)}>
                Updates every {poll / 1000} seconds
              </span>
            )}
          </div>
          <Outcome value={feedback} />
          <IncidentList query={pageList} entry={entry} kind="open" />
          <details
            {...stylex.props(layout.divided)}
            onToggle={(event) => setShowHistory(event.currentTarget.open)}
          >
            <summary {...stylex.props(layout.summary)}>
              Resolved incidents
            </summary>
            {showHistory && <ResolvedIncidents data={data} entry={entry} />}
          </details>
        </section>
        {data.canManage && (
          <PageForm data={data} draft={draft} targets={targets} />
        )}
      </div>
      <Roster data={data} />
      {dialog}
    </div>
  )
}
