import { timestampDate } from "@bufbuild/protobuf/wkt"
import { type AgentTraceFrame, TracePhase } from "@openmsp/rpc-contracts"
import { Button, InlineAlert } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useCallback, useEffect, useRef, useState } from "react"

import { canKeepHistory } from "../runtime/agentRuns"
import { getClients } from "../runtime/openmsp_data"
import { eventTime } from "../runtime/time"
import { ui } from "./workspace.styles"

const phases: Partial<Record<TracePhase, string>> = {
  [TracePhase.OBSERVE]: "Observation",
  [TracePhase.GRAPH_CORRELATE]: "Related changes",
  [TracePhase.OPA_GATE]: "Policy check",
  [TracePhase.AWAITING_APPROVAL]: "Approval",
  [TracePhase.ACT_MCP]: "Action",
  [TracePhase.COMPLETE]: "Step finished",
  [TracePhase.ERROR]: "Error",
}

const styles = stylex.create({
  heading: { fontSize: "0.9375rem", margin: 0, fontWeight: 600 },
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
    paddingBlock: "0.625rem",
    fontSize: "0.8125rem",
    fontWeight: 600,
    color: tokens.textPrimary,
  },
})

const pageSize = 25
type Props = {
  tenantId: string
  id: string
  follow: boolean
  refresh: () => void
  deny: () => void
}

function useSteps({ tenantId, id, follow, refresh, deny }: Props) {
  // One ordered buffer per mounted run. Keep the reading position stable
  // when steps arrive and only copy the visible page into React state.
  const frames = useRef<AgentTraceFrame[]>([])
  const position = useRef(0)
  const [view, setView] = useState({
    rows: [] as AgentTraceFrame[],
    offset: 0,
    total: 0,
  })
  const [failure, setFailure] = useState("")
  const [busy, setBusy] = useState(true)
  const [attempt, retry] = useState(0)
  const show = useCallback((offset = position.current) => {
    position.current = offset
    const rows = frames.current
    setView({
      rows: rows.slice(offset, offset + pageSize),
      offset,
      total: rows.length,
    })
  }, [])
  useEffect(() => {
    const ctrl = new AbortController()
    const { signal } = ctrl
    let paint: number | undefined
    setFailure("")
    setBusy(true)
    const publish = () => {
      paint = undefined
      show()
      setBusy(false)
    }
    void (async () => {
      const steps = frames.current
      let sinceStepIndex = steps.at(-1)?.stepIndex ?? 0n
      try {
        for await (const {
          frame,
        } of getClients().intelligence.streamAgentTrace(
          { tenantId, agentExecutionId: id, sinceStepIndex },
          {
            signal,
            ...(!follow
              ? { headers: { "X-OpenMSP-Stream-Mode": "catchup_once" } }
              : {}),
          },
        )) {
          if (signal.aborted) return
          if (!frame || frame.stepIndex <= sinceStepIndex) continue
          if (frame.stepIndex !== sinceStepIndex + 1n)
            throw new Error("Missing trace steps")
          steps.push(frame)
          sinceStepIndex = frame.stepIndex
          if (!globalThis.requestAnimationFrame) publish()
          else if (paint === undefined) paint = requestAnimationFrame(publish)
        }
        if (follow && !signal.aborted) refresh()
      } catch (error) {
        if (signal.aborted) return
        if (!canKeepHistory(error)) {
          deny()
        } else {
          setFailure(
            steps.length
              ? "The trace disconnected. Retry to load the remaining steps."
              : "Could not load the trace. Retry to reconnect.",
          )
        }
      } finally {
        if (!signal.aborted) {
          if (paint !== undefined) cancelAnimationFrame(paint)
          publish()
        }
      }
    })()
    return () => {
      ctrl.abort()
      if (paint !== undefined) cancelAnimationFrame(paint)
    }
  }, [tenantId, id, follow, attempt, refresh, show, deny])
  return {
    view,
    show,
    failure,
    busy,
    retry: () => {
      retry((n) => n + 1)
      refresh()
    },
  }
}

export function TraceSteps(props: Props) {
  const {
    view: { offset, rows, total },
    show,
    busy,
    failure,
    retry,
  } = useSteps(props)
  const title = useRef<HTMLHeadingElement>(null)
  const last = offset + rows.length
  function move(start: number) {
    show(start)
    title.current?.focus()
  }
  return (
    <>
      <div {...stylex.props(ui.rowBetween)}>
        <h3 ref={title} tabIndex={-1} {...stylex.props(styles.heading)}>
          Trace steps
        </h3>
        {!!total && (
          <span role="status" {...stylex.props(ui.meta)}>
            {total > pageSize
              ? `${offset + 1}–${last} of ${total}`
              : `${total} ${total === 1 ? "step" : "steps"}`}
          </span>
        )}
      </div>
      {failure && (
        <div {...stylex.props(ui.rowBetween)}>
          <InlineAlert tone="error" message={failure} />
          <Button
            compact
            onClick={() => {
              title.current?.focus()
              retry()
            }}
          >
            Retry trace
          </Button>
        </div>
      )}
      {!total && !failure && (
        <p role="status" {...stylex.props(ui.meta)}>
          {busy ? "Waiting for trace steps…" : "No trace steps recorded."}
        </p>
      )}
      {total > 0 && (
        <>
          {total > pageSize && (
            <div {...stylex.props(ui.actions)}>
              <Button
                compact
                disabled={!offset}
                onClick={() => move(offset - pageSize)}
              >
                Previous steps
              </Button>
              <Button
                compact
                disabled={last === total}
                onClick={() => move(last)}
              >
                Next steps
              </Button>
              {total > last + pageSize && (
                <Button
                  compact
                  onClick={() =>
                    move(Math.floor((total - 1) / pageSize) * pageSize)
                  }
                >
                  Latest steps
                </Button>
              )}
            </div>
          )}
          <ol {...stylex.props(styles.steps)}>
            {rows.map((frame) => (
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
                      {eventTime.format(timestampDate(frame.timestamp))}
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
          {total > pageSize && (
            <div {...stylex.props(ui.actions)}>
              <Button compact onClick={() => title.current?.focus()}>
                Back to trace controls
              </Button>
            </div>
          )}
        </>
      )}
    </>
  )
}
