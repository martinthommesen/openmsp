import type {
  OpenMspClients,
  PartyRole,
  OnCallSchedule,
  EscalationStep,
} from "@openmsp/rpc-contracts"
import { timestampMs } from "@bufbuild/protobuf/wkt"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useEffect, useMemo, useRef } from "react"
import { useShellContext } from "../../router"
import { isWorkspaceEligibleRole } from "../../runtime/persona"
import { runWithResilientRpc } from "../../runtime/openmsp_data"
import { useCommandAttempts } from "../../runtime/useCommandAttempts"
import { loadZonedClock } from "../../runtime/zoned_time"

const poll = 10000

function useRead<T>(
  scope: readonly string[],
  tenant: string,
  method: string,
  call: (client: OpenMspClients, signal: AbortSignal) => Promise<T>,
  live = false,
) {
  return useQuery({
    queryKey: [...scope, method],
    enabled: !!tenant,
    retry: false,
    refetchInterval: live ? poll : 60_000,
    refetchOnWindowFocus: "always",
    queryFn: ({ signal }) => runWithResilientRpc(method, call, signal),
  })
}

async function directory<T extends { id: string; tenantId: string }>(
  tenant: string,
  fetch: (page: {
    pageToken: string
    pageSize: number
  }) => Promise<{ rows: readonly T[]; next: string | undefined }>,
) {
  const result = new Map<string, T>()
  const seen = new Set<string>()
  let pageToken = ""
  do {
    if (seen.has(pageToken))
      throw new Error("Directory repeated a page. Refresh to try again.")
    seen.add(pageToken)
    const { rows, next } = await fetch({ pageToken, pageSize: 250 })
    for (const row of rows) if (row.tenantId === tenant) result.set(row.id, row)
    pageToken = next ?? ""
  } while (pageToken)
  return [...result.values()]
}

const operatorRoles = new Set([
  "client_admin",
  "client_operator",
  "eligible_jit_operator",
])
export function responderDirectory(
  roles: readonly PartyRole[],
  schedules: readonly OnCallSchedule[],
) {
  const labels = new Map<string, string>()
  const operators = new Set<string>()
  const known = new Set<string>()
  for (const role of roles) {
    const id = role.engagedSubjectId
    if (!id) continue
    known.add(id)
    const active = role.status === "approved"
    const canRespond = active && operatorRoles.has(role.spicedbRelation)
    if (canRespond) operators.add(id)
    if (role.roleName.trim() && (canRespond || !labels.has(id)))
      labels.set(id, role.roleName.trim())
  }
  const label = (id: string) => (id ? (labels.get(id) ?? id) : "Unassigned")
  const choices = (team: string) => {
    if (!team) return []
    const ids = new Set(operators)
    // A provider participant can be recorded on this team's schedule before
    // joining a directory. Never turn a revoked role back into a candidate.
    for (const sc of schedules)
      if (sc.teamId === team)
        for (const layer of sc.layers)
          for (const id of layer.participantPseudonymIds)
            if (!known.has(id) && id) ids.add(id)
    return Array.from(ids, (id) => ({ id, label: label(id) })).sort(
      (a, b) => a.label.localeCompare(b.label) || a.id.localeCompare(b.id),
    )
  }
  return { label, choices }
}

export function useOnCall(tenant: string) {
  const { persona, authorizedTenants } = useShellContext()
  const client = useQueryClient()
  const canManage = isWorkspaceEligibleRole(persona.role)
  const scope = useMemo(
    () => ["on-call", persona.actorId, persona.role, tenant],
    [persona.actorId, persona.role, tenant],
  )
  const commands = useCommandAttempts(JSON.stringify(scope))
  const teamList = useRead(
    scope,
    tenant,
    "PartyService.ListTeams",
    (c, signal) =>
      directory(tenant, async (page) => {
        const res = await c.party.listTeams(
          { tenantId: tenant, page },
          { signal },
        )
        return { rows: res.teams, next: res.page?.nextPageToken }
      }),
  )
  const roleList = useRead(
    scope,
    tenant,
    "PartyService.ListPartyRoles",
    (c, signal) =>
      directory(tenant, async (page) => {
        const res = await c.party.listPartyRoles(
          { tenantId: tenant, page },
          { signal },
        )
        return { rows: res.partyRoles, next: res.page?.nextPageToken }
      }),
  )
  const scheduleList = useRead(
    scope,
    tenant,
    "OperationsService.ListOnCallSchedules",
    async (c, signal) =>
      (
        await c.operations.listOnCallSchedules({ tenantId: tenant }, { signal })
      ).schedules.filter((s) => s.tenantId === tenant),
    true,
  )
  const overrideList = useRead(
    scope,
    tenant,
    "OperationsService.ListOnCallOverrides",
    async (c, signal) =>
      (
        await c.operations.listOnCallOverrides({ tenantId: tenant }, { signal })
      ).overrides.filter((o) => o.tenantId === tenant),
    true,
  )
  const roster = useRead(
    scope,
    tenant,
    "OperationsService.ResolveCurrentOnCall",
    async (c, signal) =>
      (
        await c.operations.resolveCurrentOnCall(
          { tenantId: tenant },
          { signal },
        )
      ).responders,
    true,
  )
  const policyList = useRead(
    scope,
    tenant,
    "OperationsService.ListEscalationPolicies",
    async (c, signal) =>
      (
        await c.operations.listEscalationPolicies(
          { tenantId: tenant },
          { signal },
        )
      ).policies.filter((p) => p.tenantId === tenant && !p.archivedAt),
    true,
  )
  const pageList = useRead(
    scope,
    tenant,
    "OperationsService.ListIncidentPages",
    async (c, signal) =>
      (
        await c.operations.listIncidentPages({ tenantId: tenant }, { signal })
      ).pages.filter((p) => p.tenantId === tenant),
    true,
  )
  const clock = useQuery({
    queryKey: ["zoned-clock"],
    queryFn: loadZonedClock,
    enabled: !!tenant && canManage,
    staleTime: Infinity,
    retry: false,
  })

  // Polling covers remote edits. A nearer handoff deserves an exact refresh.
  // Only retry each expired boundary once if a stale response comes back.
  const lastBoundary = useRef<number | null>(null)
  useEffect(() => {
    if (!tenant || !roster.data) return
    const now = Date.now()
    const time = roster.data.reduce((earliest, r) => {
      if (!r.shiftEndsAt) return earliest
      const edge = timestampMs(r.shiftEndsAt)
      return edge > (lastBoundary.current ?? -Infinity) || edge > now
        ? Math.min(edge, earliest)
        : earliest
    }, Infinity)
    if (time - now > poll) return
    const timer = window.setTimeout(
      () => {
        lastBoundary.current = time
        void client.invalidateQueries({
          queryKey: [...scope, "OperationsService.ResolveCurrentOnCall"],
          exact: true,
        })
      },
      Math.max(0, time - now) + 50,
    )
    return () => window.clearTimeout(timer)
  }, [scope, tenant, client, roster.data, roster.dataUpdatedAt])

  const teams = teamList.data ?? []
  const schedules = scheduleList.data ?? []
  const policies = policyList.data ?? []
  const pages = pageList.data ?? []
  const overrides = overrideList.data ?? []
  const people = useMemo(
    () => responderDirectory(roleList.data ?? [], scheduleList.data ?? []),
    [roleList.data, scheduleList.data],
  )
  const teamName = (id: string) =>
    teams.find((t) => t.id === id)?.displayName || id || "No team"
  const target = (step?: EscalationStep) => {
    if (step?.targetKind === "schedule")
      return (
        schedules.find((s) => s.id === step.targetId)?.name ??
        "Schedule unavailable"
      )
    if (step?.targetKind === "team_lead")
      return teamName(step.targetId) + " lead"
    if (step?.targetKind === "subject") return people.label(step.targetId)
    return "Target unavailable"
  }
  const refresh = () => client.invalidateQueries({ queryKey: scope })
  const tenantName =
    authorizedTenants.find((t) => t.id === tenant)?.displayName || tenant
  const ready =
    !!tenant && [roleList, teamList, scheduleList].every((q) => q.isSuccess)
  return {
    tenant,
    tenantName,
    canManage,
    commands,
    refresh,
    teams,
    schedules,
    policies,
    pages,
    overrides,
    people,
    teamName,
    target,
    clock,
    ready,
    teamList,
    roleList,
    scheduleList,
    overrideList,
    roster,
    policyList,
    pageList,
  }
}
export type OnCall = ReturnType<typeof useOnCall>
