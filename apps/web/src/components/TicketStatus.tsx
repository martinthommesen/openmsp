import { SeverityLevel } from "@openmsp/rpc-contracts"
import { StatusBadge, VisuallyHidden } from "@openmsp/ui"

// A missing proto3 scalar is zero. It must never outrank an actual P1.
export function priorityRank(value: number) {
  return Number.isInteger(value) && value >= 1 && value <= 5 ? value : undefined
}

export function PriorityBadge({ priority }: { readonly priority: number }) {
  const rank = priorityRank(priority)
  const tone = rank === 1 ? "critical" : rank === 2 ? "warning" : "neutral"
  return (
    <StatusBadge tone={tone}>
      {rank === undefined ? "No priority" : `P${rank}`}
    </StatusBadge>
  )
}

const severityLabels = {
  [SeverityLevel.CRITICAL]: ["Critical", "critical"],
  [SeverityLevel.MAJOR]: ["Major", "critical"],
  [SeverityLevel.MINOR]: ["Minor", "warning"],
  [SeverityLevel.WARNING]: ["Warning", "warning"],
  [SeverityLevel.CLEARED]: ["Cleared", "healthy"],
  [SeverityLevel.INDETERMINATE]: ["Indeterminate", "neutral"],
  [SeverityLevel.UNSPECIFIED]: ["Unknown", "neutral"],
} as const

export function SeverityBadge({
  severity,
}: {
  readonly severity: SeverityLevel
}) {
  const [label, tone] =
    severityLabels[severity] ?? severityLabels[SeverityLevel.UNSPECIFIED]
  return (
    <StatusBadge tone={tone}>
      {label === "Unknown" ? (
        "Unknown severity"
      ) : (
        <>
          <VisuallyHidden>Severity </VisuallyHidden>
          {label}
        </>
      )}
    </StatusBadge>
  )
}
