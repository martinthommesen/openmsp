import { timestampDate } from "@bufbuild/protobuf/wkt"
import { type AgentExecution } from "@openmsp/rpc-contracts"
import { Button, InlineAlert, SlideOverDrawer, StatusBadge } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import {
  useInfiniteQuery,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query"
import {
  type ComponentProps,
  type Ref,
  useCallback,
  useLayoutEffect,
  useRef,
  useState,
} from "react"
import {
  type RunScope,
  runKey,
  listRuns,
  getRun,
  cancelRun,
  canKeepHistory,
} from "../runtime/agentRuns"
import { refreshCollectionsFromStream } from "../runtime/openmsp_data"
import { eventTime } from "../runtime/time"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { TraceSteps } from "./TraceSteps"
import { ui } from "./workspace.styles"

type Status = {
  label: string
  tone: NonNullable<ComponentProps<typeof StatusBadge>["tone"]>
  cancellable?: boolean
  instruction?: string
}
const statuses: Record<string, Status> = {
  RUNNING: { label: "Running", tone: "accent", cancellable: true },
  AWAITING_HUMAN_APPROVAL: {
    label: "Awaiting approval",
    tone: "warning",
    cancellable: true,
  },
  APPROVED_READY_FOR_WORKER: {
    label: "Approved",
    tone: "accent",
    cancellable: true,
  },
  DISPATCHED_TO_EDGE: {
    label: "Sent to edge",
    tone: "accent",
    cancellable: true,
  },
  WAITING_CHANGE: {
    label: "Awaiting deployment",
    tone: "warning",
    instruction:
      "Confirm the change has merged and the deployment is healthy before resolving the incident.",
  },
  RECONCILIATION_REQUIRED: {
    label: "Outcome unknown",
    tone: "critical",
    instruction:
      "Check the operation in the provider’s logs before retrying. The provider may already have applied the change.",
  },
  REMEDIATION_FAILED: {
    label: "Remediation failed",
    tone: "critical",
    instruction:
      "Review the failed step in the trace. The agent left the incident open.",
  },
  CANCELLED: { label: "Cancelled", tone: "neutral" },
  COMPLETED: { label: "Completed", tone: "healthy" },
  DENIED_BY_POLICY: { label: "Denied by policy", tone: "warning" },
  APPROVAL_REJECTED: { label: "Rejected", tone: "warning" },
  APPROVAL_EXPIRED: { label: "Approval expired", tone: "warning" },
  OBSERVED_NO_ACTION: { label: "No action taken", tone: "neutral" },
  FAILED: { label: "Failed", tone: "critical" },
}

const styles = stylex.create({
  status: { display: "grid", gap: "0.375rem", minInlineSize: 0 },
  summary: {
    cursor: "pointer",
    paddingBlock: "0.625rem",
    fontSize: "0.875rem",
    fontWeight: 600,
  },
  identity: {
    display: "grid",
    gap: "0.25rem",
    minInlineSize: 0,
    overflowWrap: "anywhere",
  },
})

function statusOf(run: AgentExecution): Status {
  if (Object.hasOwn(statuses, run.status)) return statuses[run.status]!
  return {
    tone: "neutral",
    label: run.status.replaceAll("_", " ").toLowerCase() || "Unknown status",
  }
}
function following(run: AgentExecution) {
  return (
    !run.completedAt &&
    (!!statusOf(run).cancellable || run.status === "WAITING_CHANGE")
  )
}
function started(run: AgentExecution) {
  return run.createdAt ? eventTime.format(timestampDate(run.createdAt)) : run.id
}

function ExecutionStatus({
  status,
  ref,
}: {
  status: Status
  ref?: Ref<HTMLDivElement>
}) {
  return (
    <div
      role="status"
      ref={ref}
      tabIndex={ref ? -1 : undefined}
      {...stylex.props(styles.status)}
    >
      <div {...stylex.props(ui.actions)}>
        <StatusBadge tone={status.tone}>{status.label}</StatusBadge>
      </div>
      {status.instruction && (
        <p {...stylex.props(ui.description)}>{status.instruction}</p>
      )}
    </div>
  )
}

type Props = RunScope & {
  displayKey: string
  ticketClosed: boolean
  onOpenChange: (open: boolean) => void
}
type Runs = Awaited<ReturnType<typeof listRuns>>

export function AgentActivity(props: Props) {
  const { onOpenChange, ticketClosed } = props
  const [chosen, select] = useState("")
  const cache = useQueryClient()
  const key = runKey(props)
  const commands = useCommandAttempts(JSON.stringify(key))
  const query = useQuery({
    queryKey: [...key, "latest"],
    queryFn: ({ signal }) => listRuns(props, "", signal),
    refetchInterval: ({ state }) => {
      const latest = state.data?.runs[0]
      if (latest && following(latest)) return 15000
      return ticketClosed ? false : 30000
    },
    refetchOnWindowFocus: true,
    gcTime: 0,
  })
  const latest = canKeepHistory(query.error) ? query.data?.runs[0] : undefined
  const open = !!latest && !!chosen
  useLayoutEffect(() => {
    if (!open) return
    onOpenChange(true)
    return () => onOpenChange(false)
  }, [onOpenChange, open])
  useLayoutEffect(() => {
    if (!latest) select("")
  }, [latest])
  if (query.isPending)
    return (
      <p role="status" {...stylex.props(ui.meta)}>
        Loading agent activity…
      </p>
    )
  if (!latest) {
    if (query.isError)
      return (
        <div {...stylex.props(ui.rowBetween)}>
          <StatusBadge tone="critical">Execution Query Failed</StatusBadge>
          <InlineAlert tone="error" message={query.error.message} />
          <Button
            compact
            disabled={query.isFetching}
            onClick={() => void query.refetch()}
          >
            Retry
          </Button>
        </div>
      )
    return (
      <p {...stylex.props(ui.meta)}>No agent executions for this ticket.</p>
    )
  }

  return (
    <>
      <div {...stylex.props(ui.rowBetween)}>
        <ExecutionStatus status={statusOf(latest)} />
        <Button compact onClick={() => select(latest.id)}>
          View trace
        </Button>
      </div>
      {query.isRefetchError && (
        <InlineAlert
          tone="warning"
          message="Showing the last known execution. Refresh failed."
        />
      )}
      <SlideOverDrawer
        open={open}
        onClose={() => select("")}
        title={"Agent trace · " + props.displayKey}
      >
        {open && (
          <RunViewer
            scope={props}
            selected={chosen}
            latest={latest}
            history={query.data?.next}
            select={select}
            pending={commands.pending(chosen)}
            cancel={async () => {
              const result = await commands.run(
                chosen,
                {
                  tenantId: props.tenantId,
                  agentExecutionId: chosen,
                  reason: "Cancelled by the operator from the agent trace.",
                },
                (body, signal) => cancelRun(props, body, signal),
              )
              if (!result) return
              cache.setQueryData([...key, "run", chosen], result)
              void cache.invalidateQueries({ queryKey: key })
              void refreshCollectionsFromStream().catch(() => {
                // The cancellation is final. The sync indicator reports a delayed refresh.
              })
            }}
          />
        )}
      </SlideOverDrawer>
    </>
  )
}

interface ViewerProps {
  scope: RunScope
  selected: string
  latest: AgentExecution
  history: string | undefined
  select: (id: string) => void
  pending: boolean
  cancel: () => Promise<void>
}

function RunViewer(props: ViewerProps) {
  const { scope, selected, latest, history, pending, select } = props
  const [restricted, setRestricted] = useState(false)
  const deny = useCallback(() => setRestricted(true), [])
  const query = useQuery({
    queryKey: [...runKey(scope), "run", selected],
    enabled: !restricted,
    queryFn: ({ signal }) => getRun(scope, selected, signal),
    refetchInterval: ({ state }) =>
      state.data && following(state.data) ? 15000 : false,
    gcTime: 0,
  })
  const available = !restricted && canKeepHistory(query.error)
  const current = available ? query.data : undefined
  return (
    <>
      {available && (history || selected !== latest.id) && (
        <RunSelector
          scope={scope}
          current={current}
          latest={latest}
          history={history}
          selected={selected}
          select={select}
          pending={pending}
        />
      )}
      {query.isPending ? (
        <p role="status" {...stylex.props(ui.meta)}>
          Loading selected run…
        </p>
      ) : current ? (
        <RunDetail
          key={selected}
          run={current}
          stale={query.isRefetchError}
          refresh={query.refetch}
          pending={pending}
          cancel={props.cancel}
          deny={deny}
        />
      ) : (
        <div {...stylex.props(ui.rowBetween)}>
          <InlineAlert
            tone="error"
            message={
              restricted && !query.error
                ? "This trace is no longer available. Check your access before retrying."
                : query.error?.message || "The selected run is unavailable."
            }
          />
          <Button
            compact
            disabled={query.isFetching}
            onClick={async () => {
              const result = await query.refetch()
              if (result.isSuccess) setRestricted(false)
            }}
          >
            Retry run
          </Button>
        </div>
      )}
    </>
  )
}

function RunSelector({
  scope,
  selected,
  latest,
  history,
  select,
  pending,
  current,
}: Omit<ViewerProps, "cancel"> & { current: AgentExecution | undefined }) {
  const picker = useRef<HTMLSelectElement>(null)
  const earlier = useInfiniteQuery({
    queryKey: [...runKey(scope), "earlier", history],
    enabled: !!history,
    initialPageParam: history ?? "",
    queryFn: ({ pageParam, signal }) => listRuns(scope, pageParam, signal),
    getNextPageParam: (page: Runs, _all, _token, seen) =>
      page.next && !seen.includes(page.next) ? page.next : undefined,
    gcTime: 0,
  })
  const runs = new Map([[latest.id, latest]])
  if (canKeepHistory(earlier.error))
    for (const page of earlier.data?.pages ?? [])
      for (const run of page.runs) runs.set(run.id, run)
  if (current) runs.set(current.id, current)
  function loadMore() {
    if (pending || earlier.isFetching) return
    picker.current?.focus()
    if (earlier.isError && !earlier.isFetchNextPageError) void earlier.refetch()
    else void earlier.fetchNextPage()
  }
  return (
    <div {...stylex.props(styles.status)}>
      <label {...stylex.props(ui.label)}>
        Run
        <select
          ref={picker}
          {...stylex.props(ui.field, ui.full)}
          value={selected}
          disabled={pending}
          onChange={(e) => select(e.currentTarget.value)}
        >
          {!runs.has(selected) && (
            <option value={selected}>
              Selected run · {selected.slice(-8)}
            </option>
          )}
          {[...runs.values()].map((run) => (
            <option value={run.id} key={run.id}>
              {run.id === latest.id ? "Latest · " : ""}
              {run.id.slice(-8)} · {statusOf(run).label} · {started(run)}
            </option>
          ))}
        </select>
      </label>
      <div {...stylex.props(ui.rowBetween)}>
        {selected !== latest.id && (
          <Button
            compact
            disabled={pending}
            onClick={() => {
              picker.current?.focus()
              select(latest.id)
            }}
          >
            View latest run
          </Button>
        )}
        <span role="status" {...stylex.props(ui.meta)}>
          {earlier.isLoading || earlier.isFetchingNextPage
            ? "Loading earlier runs…"
            : runs.size + (runs.size === 1 ? " run loaded" : " runs loaded")}
        </span>
        {earlier.isError && (
          <InlineAlert tone="warning" message="Could not load earlier runs." />
        )}
        {(earlier.isError || earlier.hasNextPage) && (
          <Button
            compact
            disabled={pending || earlier.isFetching}
            onClick={loadMore}
          >
            {earlier.isError ? "Retry history" : "Load earlier runs"}
          </Button>
        )}
      </div>
    </div>
  )
}

function RunDetail({
  run,
  stale,
  refresh,
  pending,
  cancel,
  deny,
}: Pick<ViewerProps, "pending" | "cancel"> & {
  run: AgentExecution
  stale: boolean
  refresh: () => void
  deny: () => void
}) {
  const statusRef = useRef<HTMLDivElement>(null)
  const status = statusOf(run)
  const [error, setError] = useState("")
  async function confirm() {
    if (stale || pending) return
    statusRef.current?.focus()
    setError("")
    try {
      await cancel()
    } catch (e) {
      setError(
        e instanceof Error
          ? e.message
          : "Cancellation failed. Refresh the run and try again.",
      )
      refresh()
    }
  }
  return (
    <>
      <ExecutionStatus ref={statusRef} status={status} />
      <div {...stylex.props(styles.identity)}>
        {run.createdAt && (
          <p {...stylex.props(ui.meta)}>
            Started{" "}
            <time dateTime={timestampDate(run.createdAt).toISOString()}>
              {started(run)}
            </time>
          </p>
        )}
        <span {...stylex.props(ui.mono)}>Execution {run.id}</span>
        {run.llmProviderModel && (
          <span {...stylex.props(ui.mono)}>{run.llmProviderModel}</span>
        )}
      </div>
      {run.rootCauseTokenizedMd && (
        <p {...stylex.props(ui.description, ui.wrap)}>
          {run.rootCauseTokenizedMd}
        </p>
      )}
      {stale && (
        <div {...stylex.props(ui.rowBetween)}>
          <InlineAlert
            tone="warning"
            message="The run status may have changed. Refresh before cancelling."
          />
          <Button
            compact
            onClick={() => {
              statusRef.current?.focus()
              refresh()
            }}
          >
            Refresh status
          </Button>
        </div>
      )}
      {status.cancellable && !run.completedAt && (
        <details>
          <summary {...stylex.props(styles.summary)}>Cancel execution</summary>
          <p {...stylex.props(ui.description)}>
            Cancellation stops further steps and expires pending approvals for
            this run. Changes already accepted by a provider may still take
            effect.
          </p>
          <Button
            compact
            variant="danger"
            disabled={stale || pending}
            onClick={() => void confirm()}
          >
            {pending ? "Cancelling…" : "Confirm cancellation"}
          </Button>
        </details>
      )}
      {error && <InlineAlert tone="error" message={error} />}
      <TraceSteps
        tenantId={run.tenantId}
        id={run.id}
        follow={following(run)}
        deny={deny}
        refresh={refresh}
      />
    </>
  )
}
