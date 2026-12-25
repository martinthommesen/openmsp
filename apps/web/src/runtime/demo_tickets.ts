import { create } from "@bufbuild/protobuf"
import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import {
  isUuid,
  newUuidV7,
  type OperationsService,
  OrderItemAction,
  SeverityLevel,
  SlaTimerSnapshotSchema,
  type Team,
  VisibilityTier,
  WorkItemKind,
  WorkItemSchema,
} from "@openmsp/rpc-contracts"
import type { DemoCommand } from "./demo_commands"
import { demoWorkItemPage } from "./demo_pages"
import type { demoSla } from "./demo_sla"
import { demoTimeline } from "./demo_timeline"
import {
  isTerminalWorkItemState,
  type ActivePersona,
  type WorkItemRow,
} from "./openmsp_data"
import {
  isMspRole,
  isPortalOnlyRole,
  isWorkspaceEligibleRole,
  type OidcPersonaRole,
} from "./persona"
import { remainingSeconds, type SlaTimer } from "./sla"
import { canViewTier } from "./visibility"

export function resolutionTimer(
  targetSeconds: number,
  remaining: number,
  running: boolean,
): SlaTimer {
  return {
    metric: "resolution",
    targetSeconds,
    remainingSeconds: remaining,
    deadlineMs: running ? Date.now() + remaining * 1000 : null,
    completedMs: null,
    breached: false,
  }
}

export type DemoWorkItem = WorkItemRow & {
  readonly changeType?: string
  readonly riskLevel?: string
  readonly requesterPseudonymId: string
  readonly assigneePseudonymId?: string
  readonly slaPolicyId?: string
}

export const toWorkItemProto = (row: DemoWorkItem) =>
  create(WorkItemSchema, {
    id: row.id,
    tenantId: row.tenantId,
    displayKey: row.displayKey,
    kind: row.kind,
    title: row.title,
    descriptionTokenizedMd: row.descriptionMd,
    lifecycleState: row.lifecycleState,
    severity: row.severity,
    priority: row.priority,
    changeType: row.changeType ?? "",
    riskLevel: row.riskLevel ?? "",
    visibility: row.visibility,
    assignedTeamId: row.assignedTeamId,
    requesterPseudonymId: row.requesterPseudonymId,
    assigneePseudonymId: row.assigneePseudonymId ?? "",
    primaryResourceUri: row.primaryResourceUri,
    impactedCfsUris: [...row.impactedCfsUris],
    orderItems: [...row.orderItems],
    version: row.version,
    slaPolicyId: row.slaPolicyId ?? "",
    slaTimers: row.slaTimers.map((t) =>
      create(SlaTimerSnapshotSchema, {
        metricKind: t.metric,
        targetDurationSecs: t.targetSeconds,
        accumulatedActiveSecs:
          t.targetSeconds - remainingSeconds(t, Date.now()),
        clockRunning: t.deadlineMs !== null,
        projectedBreachAt:
          t.deadlineMs === null ? undefined : timestampFromMs(t.deadlineMs),
        completedAt:
          t.completedMs === null ? undefined : timestampFromMs(t.completedMs),
        breached: t.breached,
      }),
    ),
  })

export function canReadTicket(
  actor: ActivePersona,
  item: Pick<DemoWorkItem, "visibility" | "requesterPseudonymId">,
) {
  return (
    canViewTier(actor.role, item.visibility) &&
    (actor.role !== "client_requester" ||
      item.requesterPseudonymId === actor.actorId)
  )
}

const prefix = new Map([
  [WorkItemKind.TROUBLE_TICKET, "INC"],
  [WorkItemKind.SERVICE_ORDER, "ORD"],
  [WorkItemKind.CHANGE, "CHG"],
  [WorkItemKind.PROBLEM, "PRB"],
])

const sharedStates = [
  "IN_PROGRESS",
  "WAITING_CUSTOMER",
  "WAITING_VENDOR",
  "WAITING_CHANGE",
  "CLOSED",
  "CANCELLED",
]
const incidentStates = new Set([
  ...sharedStates,
  "OPEN",
  "HELD",
  "PENDING",
  "AWAITING_CLIENT_INFO",
  "AWAITING_CLIENT_SIGN_OFF",
  "RESOLVED",
  "REJECTED",
])
const changeStates = new Set([
  ...sharedStates,
  "SCHEDULED",
  "ABORTED",
  "COMPLETED",
])

function transitionTarget(kind: WorkItemKind, raw: string) {
  if (kind === WorkItemKind.SERVICE_ORDER)
    throw new ConnectError(
      "Fulfillment manages order status.",
      Code.PermissionDenied,
    )
  const change = kind === WorkItemKind.CHANGE
  const state = raw.trim().toUpperCase()
  if (state === "OPEN" || state === "ACKNOWLEDGED")
    return change ? "SCHEDULED" : "OPEN"
  if (state === "RESOLVED" && change) return "COMPLETED"
  if (!(change ? changeStates : incidentStates).has(state))
    throw new ConnectError(
      "Choose a status for this work item type.",
      Code.InvalidArgument,
    )
  return state
}

interface TicketContext {
  persona: () => ActivePersona
  roleFor: (tenant: string) => OidcPersonaRole | undefined
  rows: Map<string, DemoWorkItem>
  teams: readonly Team[]
  visible: (tenants?: readonly string[]) => DemoWorkItem[]
  find: (tenant: string, id: string) => DemoWorkItem
  sla: Pick<ReturnType<typeof demoSla>, "assign" | "paused">
  resolve: (target: { tenantId: string; workItemId: string }) => void
  subscribed: (tenant: string, uri: string) => boolean
  command: DemoCommand
}

export function demoTickets({
  persona,
  roleFor,
  rows,
  teams,
  visible,
  find,
  sla,
  resolve,
  subscribed,
  command,
}: TicketContext) {
  let nextTicket = 3000
  const timeline = demoTimeline(persona, find, command)
  return {
    getWorkItem(req) {
      const tenantId = req.tenantId.trim().toLowerCase()
      const key = req.idOrDisplayKey.trim()
      if (!tenantId && !isUuid(key))
        throw new ConnectError(
          "Select an organization for a display key or use the work item UUID.",
          Code.InvalidArgument,
        )
      return {
        workItem: toWorkItemProto(
          find(tenantId, isUuid(key) ? key.toLowerCase() : key),
        ),
      }
    },
    listWorkItems: (req) =>
      demoWorkItemPage(visible(req.tenantIds).map(toWorkItemProto), req),
    ...timeline.operations,
    transitionWorkItem: (req) => {
      const existing = find(req.tenantId, req.workItemId)
      if (!isWorkspaceEligibleRole(persona().role))
        throw new ConnectError(
          "Only operators can change ticket status.",
          Code.PermissionDenied,
        )
      return command(req, () => {
        if (req.expectedVersion <= 0n)
          throw new ConnectError(
            "Review the current revision before changing status.",
            Code.InvalidArgument,
          )
        if (existing.version !== req.expectedVersion) {
          throw new ConnectError(
            `Work item version conflict: expected ${req.expectedVersion}, current ${existing.version}`,
            Code.Aborted,
          )
        }
        if (req.remediation)
          throw new ConnectError(
            "Only a worker can finish a remediation.",
            Code.PermissionDenied,
          )
        const lifecycleState = transitionTarget(
          existing.kind,
          req.targetLifecycleState,
        )
        const terminal = isTerminalWorkItemState(lifecycleState)
        const paused = sla.paused(
          existing.tenantId,
          existing.slaPolicyId,
          lifecycleState,
        )
        const now = Date.now()
        const updated: DemoWorkItem = {
          ...existing,
          assigneePseudonymId:
            req.assigneePseudonymId ?? existing.assigneePseudonymId ?? "",
          lifecycleState,
          slaTimers: existing.slaTimers.map((t) => {
            if (t.completedMs !== null) return t
            const completed =
              terminal ||
              (t.metric === "first_response" &&
                lifecycleState === "IN_PROGRESS")
            const remaining = remainingSeconds(t, now)
            return {
              ...t,
              remainingSeconds: remaining,
              completedMs: completed ? now : null,
              breached: t.breached || remaining === 0,
              deadlineMs:
                completed || paused
                  ? null
                  : (t.deadlineMs ?? now + remaining * 1000),
            }
          }),
          version: existing.version + 1n,
        }
        timeline.transition(existing, {
          ...req,
          targetLifecycleState: lifecycleState,
        })
        if (terminal)
          resolve({ tenantId: existing.tenantId, workItemId: existing.id })
        rows.set(updated.id, updated)
        return { workItem: toWorkItemProto(updated) }
      })
    },

    createWorkItem(req) {
      const role = roleFor(req.tenantId)
      const kind = req.kind || WorkItemKind.TROUBLE_TICKET
      const visibility = req.visibility || VisibilityTier.PUBLIC_REQUESTER
      if (!role || !canViewTier(role, visibility))
        throw new ConnectError(
          "Choose an accessible organization and audience.",
          Code.PermissionDenied,
        )
      if (
        role === "client_requester" &&
        (kind === WorkItemKind.CHANGE || kind === WorkItemKind.PROBLEM)
      )
        throw new ConnectError(
          "Requesters can submit tickets and service orders only.",
          Code.PermissionDenied,
        )
      const ref = req.assignedTeamId.trim().toLowerCase()
      if (
        !isWorkspaceEligibleRole(role) &&
        (ref ||
          req.assigneePseudonymId.trim() ||
          req.orderItems.some(
            (i) =>
              i.orderAction === OrderItemAction.MODIFY ||
              i.orderAction === OrderItemAction.DELETE,
          ))
      )
        throw new ConnectError(
          "Only operators can assign work or change existing services.",
          Code.PermissionDenied,
        )
      const apply = () => {
        if (
          isPortalOnlyRole(role) &&
          req.impactedCfsUris.some((uri) => !subscribed(req.tenantId, uri))
        )
          throw new ConnectError(
            "A selected service is no longer subscribed. Refresh services and review the request.",
            Code.FailedPrecondition,
          )
        const code = prefix.get(kind)
        if (!code)
          throw new ConnectError(
            "Unknown work item kind.",
            Code.InvalidArgument,
          )
        const changeType = req.changeType.trim().toLowerCase()
        const riskLevel = req.riskLevel.trim().toLowerCase()
        if (kind !== WorkItemKind.CHANGE && (changeType || riskLevel))
          throw new ConnectError(
            "Change type and risk level apply only to changes.",
            Code.InvalidArgument,
          )
        if (
          changeType &&
          !["standard", "normal", "emergency"].includes(changeType)
        )
          throw new ConnectError(
            "Choose standard, normal or emergency.",
            Code.InvalidArgument,
          )
        if (
          riskLevel &&
          !["low", "medium", "high", "critical"].includes(riskLevel)
        )
          throw new ConnectError(
            "Choose low, medium, high or critical risk.",
            Code.InvalidArgument,
          )
        const priority = req.priority || 2
        if (priority < 1 || priority > 5)
          throw new ConnectError(
            "Choose a priority from 1 to 5.",
            Code.InvalidArgument,
          )
        const severity = req.severity || SeverityLevel.MINOR
        if (!SeverityLevel[severity])
          throw new ConnectError("Unknown severity.", Code.InvalidArgument)
        if ((kind === WorkItemKind.SERVICE_ORDER) !== req.orderItems.length > 0)
          throw new ConnectError(
            "Supply order items for service orders only.",
            Code.InvalidArgument,
          )
        const team = ref
          ? teams.find(
              (t) =>
                t.tenantId === req.tenantId && (t.id === ref || t.slug === ref),
            )
          : undefined
        if (ref && !team)
          throw new ConnectError(
            "Team not found in this organization.",
            Code.InvalidArgument,
          )
        const { slaPolicyId, targets } = sla.assign(
          req.tenantId,
          req.slaPolicyId,
          kind,
          priority,
        )
        const id = newUuidV7()
        const displayKey = `${code}-${nextTicket++}`
        const created: DemoWorkItem = {
          id,
          displayKey,
          tenantId: req.tenantId,
          kind,
          changeType,
          riskLevel,
          title: req.title,
          descriptionMd: req.descriptionMd,
          lifecycleState: kind === WorkItemKind.CHANGE ? "SCHEDULED" : "OPEN",
          severity,
          priority,
          visibility,
          requesterPseudonymId:
            isMspRole(role) && req.requesterPseudonymId
              ? req.requesterPseudonymId
              : persona().actorId,
          assignedTeamId: team?.id ?? "",
          assigneePseudonymId: req.assigneePseudonymId,
          primaryResourceUri: req.primaryResourceUri,
          impactedCfsUris: [...req.impactedCfsUris],
          slaPolicyId,
          slaTimers: targets.map(({ metric, seconds }) => ({
            ...resolutionTimer(seconds, seconds, true),
            metric,
          })),
          orderItems: req.orderItems.map(({ itemCode, orderAction }) => ({
            itemCode,
            orderAction,
            itemState: "ACKNOWLEDGED",
          })),
          version: 1n,
        }
        rows.set(id, created)
        return { workItem: toWorkItemProto(created) }
      }

      const request = { ...req, kind }
      const response = req.idempotencyKey.trim()
        ? command(request, apply)
        : apply()
      find(req.tenantId, response.workItem.id)
      if (!canReadTicket(persona(), response.workItem))
        throw new ConnectError("Ticket not found", Code.NotFound)
      return response
    },
  } satisfies Partial<ServiceImpl<typeof OperationsService>>
}
