import type { SlaTimerSnapshot } from "@openmsp/rpc-contracts"

import { protoTimestampToMs } from "./time"

export interface SlaTimer {
  readonly metric: string
  readonly targetSeconds: number
  readonly remainingSeconds: number
  readonly deadlineMs: number | null
  readonly completedMs: number | null
  readonly breached: boolean
}

// The server's projected instant already accounts for calendars, holidays
// and DST. Only paused timers display remaining business time.
export function remainingSeconds(timer: SlaTimer, nowMs: number) {
  if (timer.breached) return 0
  if (timer.deadlineMs === null) return timer.remainingSeconds
  return Math.max(0, Math.ceil((timer.deadlineMs - nowMs) / 1000))
}

function urgency(timer: SlaTimer) {
  if (timer.completedMs !== null) return timer.breached ? 3 : 4
  if (timer.breached) return 0
  return timer.deadlineMs !== null ? 1 : 2
}

export function projectSlaTimers(
  snapshots: readonly SlaTimerSnapshot[],
  nowMs = Date.now(),
): SlaTimer[] {
  return snapshots
    .map((s) => {
      const remaining = Math.max(
        0,
        s.targetDurationSecs - s.accumulatedActiveSecs,
      )
      const completedMs = protoTimestampToMs(s.completedAt)
      const deadlineMs =
        s.clockRunning && completedMs === null
          ? (protoTimestampToMs(s.projectedBreachAt) ??
            (protoTimestampToMs(s.lastResumedAt) ?? nowMs) + remaining * 1000)
          : null
      return {
        metric: s.metricKind.trim().toLowerCase(),
        targetSeconds: s.targetDurationSecs,
        remainingSeconds: remaining,
        deadlineMs,
        completedMs,
        breached: s.breached,
      }
    })
    .sort(
      (a, b) =>
        urgency(a) - urgency(b) ||
        remainingSeconds(a, nowMs) - remainingSeconds(b, nowMs) ||
        a.metric.localeCompare(b.metric),
    )
}

export function nextDeadlineSeconds(
  timers: readonly SlaTimer[],
  nowMs: number,
) {
  const next = timers[0]
  return next && next.completedMs === null
    ? remainingSeconds(next, nowMs)
    : undefined
}
