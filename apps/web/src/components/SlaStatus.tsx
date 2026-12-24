import { StatusBadge } from "@openmsp/ui"
import { remainingSeconds, type SlaTimer } from "../runtime/sla"

import { formatDuration } from "../runtime/time"

export function SlaStatus({
  timer,
  nowMs,
}: {
  readonly timer: SlaTimer | undefined
  readonly nowMs: number
}) {
  if (!timer) return "No SLA"
  const label =
    timer.metric === "first_response"
      ? "First response"
      : timer.metric === "resolution"
        ? "Resolution"
        : timer.metric || "SLA"
  if (timer.breached)
    return <StatusBadge tone="critical">{label} breached</StatusBadge>
  if (timer.completedMs !== null)
    return <StatusBadge tone="healthy">{label} met</StatusBadge>
  const remaining = remainingSeconds(timer, nowMs)
  if (timer.deadlineMs === null)
    return (
      <span>
        {label} paused · {formatDuration(remaining)} left
      </span>
    )
  if (remaining === 0)
    return <StatusBadge tone="warning">{label} due now</StatusBadge>
  return (
    <span>
      {label} in {formatDuration(remaining)}
    </span>
  )
}
