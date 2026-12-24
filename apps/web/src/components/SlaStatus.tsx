import { StatusBadge } from "@openmsp/ui"
import { remainingSeconds, type SlaTimer } from "../runtime/sla"

const durationUnit = (unit: string) =>
  new Intl.NumberFormat(undefined, {
    style: "unit",
    unit,
    unitDisplay: "narrow",
  })
const hours = durationUnit("hour")
const minutes = durationUnit("minute")
const seconds = durationUnit("second")

function duration(total: number) {
  return [
    total >= 3600 && hours.format(Math.floor(total / 3600)),
    total >= 60 && minutes.format(Math.floor(total / 60) % 60),
    seconds.format(total % 60),
  ]
    .filter(Boolean)
    .join("\u00a0")
}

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
        {label} paused · {duration(remaining)} left
      </span>
    )
  if (remaining === 0)
    return <StatusBadge tone="warning">{label} due now</StatusBadge>
  return (
    <span>
      {label} in {duration(remaining)}
    </span>
  )
}
