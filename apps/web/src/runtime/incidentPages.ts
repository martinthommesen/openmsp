import type {
  IncidentPage,
  TriggerIncidentPageResponse,
} from "@openmsp/rpc-contracts"

export type PageTarget = { workItemId: string; alarmId: string }
type PolicyTarget = PageTarget & {
  tenantId: string
  escalationPolicyId: string
}
export const isActivePage = (p: IncidentPage) =>
  p.status === "TRIGGERED" || p.status === "ACKNOWLEDGED"

function sharesTarget(page: IncidentPage, target: PageTarget) {
  return (
    (!!target.workItemId && page.workItemId === target.workItemId) ||
    (!!target.alarmId && page.alarmId === target.alarmId)
  )
}

// A page created before correlation may only carry an alarm ID. Prefer
// the ticket when both active records exist.
export function activePageFor(
  pages: readonly IncidentPage[],
  target: PolicyTarget,
) {
  if (!target.workItemId && !target.alarmId) return
  let byAlarm: IncidentPage | undefined
  for (const row of pages) {
    if (
      !isActivePage(row) ||
      row.tenantId !== target.tenantId ||
      row.escalationPolicyId !== target.escalationPolicyId ||
      !sharesTarget(row, target)
    )
      continue
    if (target.workItemId && row.workItemId === target.workItemId) return row
    byAlarm = row
  }
  return byAlarm
}

export function pageReceipt(
  req: PolicyTarget & { expectedPolicyVersion: bigint; summary: string },
  teamId: string,
  receipt: TriggerIncidentPageResponse,
) {
  const { page, reusedActivePage } = receipt
  if (
    !page?.id ||
    page.tenantId !== req.tenantId ||
    page.teamId !== teamId ||
    page.escalationPolicyId !== req.escalationPolicyId ||
    page.pinnedPolicyVersion <= 0n
  )
    return
  if (reusedActivePage) {
    if (!sharesTarget(page, req)) return
  } else if (
    page.workItemId !== req.workItemId ||
    page.alarmId !== req.alarmId ||
    page.pinnedPolicyVersion !== req.expectedPolicyVersion ||
    page.summary !== req.summary
  )
    return
  return { page, reusedActivePage }
}
