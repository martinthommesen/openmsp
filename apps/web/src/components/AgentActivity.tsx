import { timestampDate } from "@bufbuild/protobuf/wkt"
import {
  type AgentExecution,
  type AgentTraceFrame,
  TracePhase,
} from "@openmsp/rpc-contracts"
import { Button, InlineAlert, SlideOverDrawer, StatusBadge } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { type ComponentProps, useEffect, useState } from "react"

import { type ActivePersona, getClients, runWithResilientRpc } from "../runtime/openmsp_data"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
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

const phases: Partial<Record<TracePhase, string>> = {
  [TracePhase.OBSERVE]: "Observation",
  [TracePhase.GRAPH_CORRELATE]: "Related changes",
  [TracePhase.OPA_GATE]: "Policy check",
  [TracePhase.AWAITING_APPROVAL]: "Approval",
  [TracePhase.ACT_MCP]: "Action",
  [TracePhase.COMPLETE]: "Completed",
  [TracePhase.ERROR]: "Error",
}

const styles = stylex.create({
  status: { display: "grid", gap: "0.375rem", minInlineSize: 0 },
  steps: {
    display: "grid",
    gap: "1rem",
    listStyle: "none",
    padding: 0,
    margin: 0,
    minInlineSize: 0,
    overflowWrap: "anywhere",
  },
  step: {
    display: "grid",
    gap: "0.375rem",
    minInlineSize: 0,
    borderTopWidth: "1px",
    borderTopStyle: "solid",
    borderTopColor: tokens.borderDefault,
    paddingTop: "0.75rem",
  },
  summary: {
    cursor: "pointer",
    paddingBlock: "0.75rem",
    fontSize: "0.8125rem",
    fontWeight: 600,
    color: tokens.textPrimary,
  },
})

interface Props {
  persona: Pick<ActivePersona, "actorId" | "role">
  tenantId: string
  workItemId: string
  displayKey: string
  ticketClosed: boolean
  traceId: string
  setTraceId: (id: string) => void
}

function ExecutionStatus({ status }: { status: Status }) {
  return (
    <div role="status" {...stylex.props(styles.status)}>
      <div {...stylex.props(ui.actions)}>
        <StatusBadge tone={status.tone}>{status.label}</StatusBadge>
      </div>
      {status.instruction && (
        <p {...stylex.props(ui.description)}>{status.instruction}</p>
      )}
    </div>
  )
}

export function AgentActivity({
  persona,
  tenantId,
  workItemId,
  displayKey,
  ticketClosed,
  traceId,
  setTraceId,
}: Props) {
  const cache = useQueryClient()
  const key = [
    "agent-executions",
    persona.actorId,
    persona.role,
    tenantId,
    workItemId,
  ] as const
  const query = useQuery({
    queryKey: key,
    queryFn: async ({ signal }) => {
      const result = await runWithResilientRpc(
        "IntelligenceService.ListAgentExecutions",
        (rpc, request) =>
          rpc.intelligence.listAgentExecutions(
            { tenantId, workItemId, page: { pageSize: 1 } },
            { signal: request },
          ),
        signal,
      )
      const execution = result.executions[0]
      if (
        execution &&
        (!execution.id ||
          execution.tenantId !== tenantId ||
          execution.workItemId !== workItemId)
      )
        throw new Error("The returned execution belongs to another ticket.")
      return execution ?? null
    },
    refetchInterval: ({ state }) => {
      if (ticketClosed) return false
      return state.data && !state.data.completedAt ? 15000 : 30000
    },
    refetchOnWindowFocus: true,
  })
  const execution = query.data
  const commands = useCommandAttempts(execution?.id ?? "")
  const open = !!execution && execution.id === traceId
  useEffect(() => () => setTraceId(""), [setTraceId])
  useEffect(() => {
    if (traceId && !open) setTraceId("")
  }, [open, traceId, setTraceId])
  if (query.isPending)
    return (
      <p role="status" {...stylex.props(ui.meta)}>
        Loading agent activity…
      </p>
    )
  if (query.isError && !execution)
    return (
      <div {...stylex.props(ui.rowBetween)}>
        <StatusBadge tone="critical">Execution Query Failed</StatusBadge>
        <Button
          compact
          disabled={query.isFetching}
          onClick={() => void query.refetch()}
        >
          Retry
        </Button>
        <InlineAlert tone="error" message={query.error.message} />
      </div>
    )
  if (!execution)
    return (
      <p {...stylex.props(ui.meta)}>No agent executions for this ticket.</p>
    )
  const status: Status = Object.hasOwn(statuses, execution.status)
    ? statuses[execution.status]!
    : {
        tone: "neutral",
        label:
          execution.status.replaceAll("_", " ").toLowerCase() ||
          "Unknown status",
      }
  return (
    <>
      <div {...stylex.props(ui.rowBetween)}>
        <ExecutionStatus status={status} />
        <Button compact onClick={() => setTraceId(execution.id)}>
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
        onClose={() => setTraceId("")}
        title={"Agent trace · " + displayKey}
      >
        {open && (
          <Trace
            key={execution.id}
            execution={execution}
            commands={commands}
            status={status}
            stale={query.isRefetchError}
            refresh={query.refetch}
            cancelled={(updated) => {
              cache.setQueryData<AgentExecution | null>(key, (old) =>
                old?.id === updated.id ? updated : old,
              )
            }}
          />
        )}
      </SlideOverDrawer>
    </>
  )
}

function Trace({
  commands,
  execution,
  status,
  stale,
  refresh,
  cancelled,
}: {
  execution: AgentExecution
  commands: ReturnType<typeof useCommandAttempts>
  status: Status
  stale: boolean
  refresh: () => void
  cancelled: (execution: AgentExecution) => void
}) {
  const { id, tenantId } = execution
  const [frames, setFrames] = useState<AgentTraceFrame[]>([])
  const [failure, setFailure] = useState("")
  const [attempt, retry] = useState(0)
  const [busy, setBusy] = useState(true)
  const [cancelError, setCancelError] = useState("")
  const cancelling = commands.pending(id)
  const active = !!status.cancellable && !execution.completedAt
  useEffect(() => {
    const ctrl = new AbortController()
    const { signal } = ctrl
    setFailure("")
    setBusy(true)
    void (async () => {
      try {
        const steps = new Map<bigint, AgentTraceFrame>()
        for await (const msg of getClients().intelligence.streamAgentTrace(
          { tenantId, agentExecutionId: id },
          {
            signal,
            ...(!active
              ? { headers: { "X-OpenMSP-Stream-Mode": "catchup_once" } }
              : {}),
          },
        )) {
          if (signal.aborted) return
          if (!msg.frame) continue
          steps.set(msg.frame.stepIndex, msg.frame)
          setFrames(
            [...steps.values()].sort((a, b) =>
              Number(a.stepIndex - b.stepIndex),
            ),
          )
          setBusy(false)
        }
        if (signal.aborted) return
        if (!steps.size) setFrames([])
        if (active) refresh()
      } catch {
        if (!signal.aborted)
          setFailure("The trace disconnected. Retry to load the latest steps.")
      } finally {
        if (!signal.aborted) setBusy(false)
      }
    })()
    return () => ctrl.abort()
  }, [tenantId, id, active, attempt, refresh])

  async function cancel() {
    if (!active || stale) return
    setCancelError("")
    try {
      const result = await commands.run(
        id,
        {
          tenantId,
          agentExecutionId: id,
          reason: "Cancelled by the operator from the agent trace.",
        },
        async (body, signal) => {
          const res = await runWithResilientRpc(
            "IntelligenceService.CancelAgentExecution",
            (rpc, request) =>
              rpc.intelligence.cancelAgentExecution(body, { signal: request }),
            signal,
          )
          const updated = res.execution
          if (
            !updated ||
            updated.id !== id ||
            updated.tenantId !== tenantId ||
            updated.workItemId !== execution.workItemId ||
            updated.status !== "CANCELLED"
          )
            throw new Error("The server did not confirm cancellation.")
          return updated
        },
      )
      if (result) cancelled(result)
    } catch (error) {
      setCancelError(
        error instanceof Error ? error.message : "Cancellation failed.",
      )
    } finally {
      refresh()
    }
  }

  return (
    <>
      <ExecutionStatus status={status} />
      {stale && (
        <InlineAlert
          tone="warning"
          message="Execution status could not be refreshed. Check the latest status before cancelling."
        />
      )}
      <div {...stylex.props(ui.mono)}>
        Execution {id}
        <br />
        {execution.llmProviderModel}
      </div>
      {execution.rootCauseTokenizedMd && (
        <p {...stylex.props(ui.description)}>
          {execution.rootCauseTokenizedMd}
        </p>
      )}
      {active && (
        <details>
          <summary {...stylex.props(styles.summary)}>Cancel execution</summary>
          <p {...stylex.props(ui.description)}>
            Cancellation stops further steps. Changes already accepted by a
            provider may still take effect.
          </p>
          <Button
            compact
            variant="danger"
            disabled={cancelling || stale}
            onClick={() => void cancel()}
          >
            {cancelling ? "Cancelling…" : "Confirm cancellation"}
          </Button>
        </details>
      )}
      {cancelError && <InlineAlert tone="error" message={cancelError} />}
      {failure ? (
        <div {...stylex.props(ui.rowBetween)}>
          <InlineAlert tone="error" message={failure} />
          <Button
            compact
            onClick={() => {
              retry((n) => n + 1)
              refresh()
            }}
          >
            Retry trace
          </Button>
        </div>
      ) : (
        !frames.length && (
          <p role="status" {...stylex.props(ui.meta)}>
            {busy ? "Waiting for trace steps…" : "No trace steps recorded."}
          </p>
        )
      )}
      <ol {...stylex.props(styles.steps)}>
        {frames.map((frame) => (
          <li key={String(frame.stepIndex)} {...stylex.props(styles.step)}>
            <div {...stylex.props(ui.rowBetween)}>
              <strong {...stylex.props(ui.meta)}>
                Step {String(frame.stepIndex)} ·{" "}
                {phases[frame.phase] ?? "Event"}
              </strong>
              {frame.timestamp && (
                <time
                  {...stylex.props(ui.mono)}
                  dateTime={timestampDate(frame.timestamp).toISOString()}
                >
                  {timestampDate(frame.timestamp).toLocaleString()}
                </time>
              )}
            </div>
            <p {...stylex.props(ui.description)}>{frame.summary}</p>
            {frame.tokenizedDetailJson &&
              frame.tokenizedDetailJson !== "{}" && (
                <details>
                  <summary {...stylex.props(styles.summary)}>
                    Step {String(frame.stepIndex)} data
                  </summary>
                  <pre {...stylex.props(ui.codeBlock)}>
                    {frame.tokenizedDetailJson}
                  </pre>
                </details>
              )}
          </li>
        ))}
      </ol>
    </>
  )
}
