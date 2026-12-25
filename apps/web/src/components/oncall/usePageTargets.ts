import { eq, useLiveQuery } from "@tanstack/react-db"
import { useMemo } from "react"
import { activeAlarm, alarmId } from "../../runtime/alarmActions"
import type { PageTarget } from "../../runtime/incidentPages"
import {
  alarmsCollection,
  workItemsCollection,
  isTerminalWorkItemState,
} from "../../runtime/openmsp_data"

type TargetOption = PageTarget & { label: string; suppressed: boolean }
export const targetKey = (t: PageTarget) =>
  t.alarmId
    ? `alarm-${t.alarmId}-${t.workItemId}`
    : t.workItemId
      ? `ticket-${t.workItemId}`
      : ""

export function usePageTargets(tenantId: string) {
  const tickets = useLiveQuery({
    query: (q) =>
      q
        .from({ ticket: workItemsCollection })
        .where(({ ticket }) => eq(ticket.tenantId, tenantId)),
  })
  const alarms = useLiveQuery({
    query: (q) =>
      q
        .from({ alarm: alarmsCollection })
        .where(({ alarm }) => eq(alarm.tenantId, tenantId)),
  })
  const targets = useMemo(() => {
    const labels = new Map<string, string>()
    const open = new Map<string, TargetOption>()
    for (const row of tickets.data ?? []) {
      if (row.tenantId !== tenantId) continue
      labels.set(row.id, row.displayKey)
      if (!isTerminalWorkItemState(row.lifecycleState))
        open.set(row.id, {
          workItemId: row.id,
          alarmId: "",
          label: row.displayKey + " · " + row.title,
          suppressed: false,
        })
    }
    const alerts: TargetOption[] = []
    for (const alarm of alarms.data ?? []) {
      if (
        alarm.tenantId !== tenantId ||
        !activeAlarm(alarm) ||
        (alarm.workItemId && !open.has(alarm.workItemId))
      )
        continue
      const ticket = labels.get(alarm.workItemId)
      const label = [
        alarmId(alarm),
        ticket,
        alarm.specificProblem ||
          alarm.probableCause ||
          alarm.affectedResourceUri,
      ]
        .filter(Boolean)
        .join(" · ")
      alerts.push({
        workItemId: alarm.workItemId,
        alarmId: alarm.id,
        label,
        suppressed: !!alarm.suppressedByMaintId,
      })
    }
    const byLabel = (a: TargetOption, b: TargetOption) =>
      a.label.localeCompare(b.label)
    const options = [
      { group: "Open tickets", items: [...open.values()].sort(byLabel) },
      { group: "Active alarms", items: alerts.sort(byLabel) },
    ]
    const byKey = new Map(
      options.flatMap((g) => g.items).map((t) => [targetKey(t), t]),
    )
    return { labels, options, find: (key: string) => byKey.get(key) }
  }, [tenantId, tickets.data, alarms.data])
  return {
    ...targets,
    loading: tickets.isLoading || alarms.isLoading,
    failed: tickets.isLoadingError || alarms.isLoadingError,
  }
}

export type PageTargets = ReturnType<typeof usePageTargets>
