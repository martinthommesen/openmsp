import { create } from "@bufbuild/protobuf"
import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import { SlaTimerSnapshotSchema } from "@openmsp/rpc-contracts"
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"

import { SlaStatus } from "../src/components/SlaStatus"
import { nextDeadlineSeconds, projectSlaTimers } from "../src/runtime/sla"

const now = Date.UTC(2026, 7, 7, 15)
const response = create(SlaTimerSnapshotSchema, {
  metricKind: "FIRST_RESPONSE",
  targetDurationSecs: 60,
  clockRunning: true,
  projectedBreachAt: timestampFromMs(now + 1_500),
})
const resolution = create(SlaTimerSnapshotSchema, {
  metricKind: "resolution",
  targetDurationSecs: 600,
  clockRunning: true,
  projectedBreachAt: timestampFromMs(now + 230_000_000),
})

describe("ticket deadlines", () => {
  it("uses projected instants including the weekend, and keeps both obligations", () => {
    const timers = projectSlaTimers([resolution, response], now)
    expect(timers.map((t) => t.metric)).toEqual([
      "first_response",
      "resolution",
    ])
    expect(nextDeadlineSeconds(timers, now)).toBe(2)
    expect(nextDeadlineSeconds(timers.slice(1), now)).toBe(230_000)
    expect(nextDeadlineSeconds(timers, now + 2_000)).toBe(0)
    const render = (breached: boolean) =>
      renderToStaticMarkup(
        <SlaStatus timer={{ ...timers[0]!, breached }} nowMs={now + 2_000} />,
      )
    expect(render(false)).toContain("First response due now")
    expect(render(true)).toContain("First response breached")
  })

  it("orders current breaches first, then running, paused and completed timers", () => {
    const paused = {
      ...response,
      clockRunning: false,
      accumulatedActiveSecs: 55,
    }
    const completed = { ...response, completedAt: timestampFromMs(now) }
    const breached = { ...resolution, breached: true }
    const timers = projectSlaTimers(
      [completed, paused, resolution, breached],
      now,
    )
    expect(timers[0]?.breached).toBe(true)
    expect(timers[1]?.metric).toBe("resolution")
    expect(nextDeadlineSeconds(timers.slice(2), now + 55_000)).toBe(5)
    expect(nextDeadlineSeconds(timers.slice(3), now)).toBeUndefined()
    expect(
      renderToStaticMarkup(<SlaStatus timer={timers[3]} nowMs={now} />),
    ).toContain("First response met")
  })
})
