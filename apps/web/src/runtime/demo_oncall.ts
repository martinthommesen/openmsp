import { activePageFor, isActivePage } from "./incidentPages"
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import { timestampFromMs, timestampMs } from "@bufbuild/protobuf/wkt"
import {
  DEMO_IDS,
  newUuidV7,
  isUuid,
  VisibilityTier,
  AlarmLifecycleState,
  type Alarm,
  type WorkItem,
  type Team,
  type OnCallSchedule,
  type EscalationPolicy,
  type IncidentPage,
  type OnCallOverride,
  type OperationsService,
} from "@openmsp/rpc-contracts"
import { demoEventPage } from "./demo_pages"
import type { DemoCommand } from "./demo_commands"
import { isTerminalWorkItemState, type ActivePersona } from "./openmsp_data"
import { isWorkspaceEligibleRole } from "./persona"
import { canViewTier } from "./visibility"
import { previewRotation } from "./rotation"
import { loadZonedClock } from "./zoned_time"

function invalid(reason: string): never {
  throw new ConnectError(reason, Code.InvalidArgument)
}
function stale(): never {
  throw new ConnectError("The reviewed version has changed", Code.Aborted)
}
function used(): never {
  throw new ConnectError(
    "Finish open pages and remove references before deleting",
    Code.FailedPrecondition,
  )
}

type Visible = {
  tenants: Set<string>
  workItems: readonly Pick<
    WorkItem,
    "id" | "tenantId" | "visibility" | "lifecycleState"
  >[]
  alarms: readonly Pick<
    Alarm,
    "id" | "tenantId" | "workItemId" | "alarmState"
  >[]
}

export function demoOnCall(
  persona: () => ActivePersona,
  teams: readonly Team[],
  visible: () => Visible,
  command: DemoCommand,
  erased: (tenant: string, id: string) => boolean,
) {
  const defaultScheduleId = "23a9df4b-1b4c-5f0d-8e1a-800000000101"
  const defaultPolicyId = "23a9df4b-1b4c-5f0d-8e1a-800000000201"
  const localOnCallSchedules: Array<OnCallSchedule> = [
    {
      $typeName: "openmsp.v1.OnCallSchedule",
      id: defaultScheduleId,
      tenantId: DEMO_IDS.tenantFjordBank,
      teamId: DEMO_IDS.teamSrePayments,
      name: "Payments SRE 24x7 Primary & Backup",
      ianaTimezone: "Europe/Oslo",
      layers: [
        {
          $typeName: "openmsp.v1.OnCallRotationLayer",
          name: "L1 Primary Rotation",
          participantPseudonymIds: [DEMO_IDS.actorAstrid, DEMO_IDS.actorErik],
          rotationIntervalHours: 168,
          handoffHourLocal: 9,
          effectiveFrom: timestampFromMs(Date.UTC(2026, 0, 5, 8)),
        },
        {
          $typeName: "openmsp.v1.OnCallRotationLayer",
          name: "L2 Secondary Backup",
          participantPseudonymIds: [DEMO_IDS.actorErik, DEMO_IDS.actorAstrid],
          rotationIntervalHours: 168,
          handoffHourLocal: 9,
          effectiveFrom: timestampFromMs(Date.UTC(2026, 0, 5, 8)),
        },
      ],
      version: 1n,
    },
  ]
  const localOnCallOverrides: Array<OnCallOverride> = []
  const localEscalationPolicies: Array<EscalationPolicy> = [
    {
      $typeName: "openmsp.v1.EscalationPolicy",
      id: defaultPolicyId,
      tenantId: DEMO_IDS.tenantFjordBank,
      teamId: DEMO_IDS.teamSrePayments,
      name: "Payments Critical P1/P2 Escalation",
      steps: [
        {
          $typeName: "openmsp.v1.EscalationStep",
          stepNumber: 1,
          delaySeconds: 0,
          targetKind: "schedule",
          targetId: defaultScheduleId,
        },
        {
          $typeName: "openmsp.v1.EscalationStep",
          stepNumber: 2,
          delaySeconds: 300,
          targetKind: "team_lead",
          targetId: DEMO_IDS.teamSrePayments,
        },
      ],
      repeatCycles: 2,
      autoTriggerMaxPriority: 2,
      triggerOnSlaWarning: true,
      version: 1n,
      finalStepTimeoutSeconds: 300,
    },
  ]
  const localIncidentPages: Array<IncidentPage> = [
    {
      $typeName: "openmsp.v1.IncidentPage",
      id: "23a9df4b-1b4c-5f0d-8e1a-800000000301",
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: DEMO_IDS.workItemFjordBank1042,
      alarmId: DEMO_IDS.alarm9001,
      escalationPolicyId: defaultPolicyId,
      teamId: DEMO_IDS.teamSrePayments,
      status: "TRIGGERED",
      currentStep: 1,
      currentResponderPseudonymId: DEMO_IDS.actorAstrid,
      temporalWorkflowId: `wf-oncall-${DEMO_IDS.tenantFjordBank}-fb1042`,
      summary: "FB-INC-1042: Checkout API HTTP 5xx Surge (38.4%)",
      triggerReason: "priority_p1_incident",
      acknowledgedByPseudonymId: "",
      visibility: VisibilityTier.TENANT_INTERNAL,
      currentCycle: 1,
      deliveryStatus: "SKIPPED",
      triggeredAt: timestampFromMs(Date.now() - 420000),
      pinnedPolicyVersion: 1n,
    },
  ]
  const pins = new Map([
    [localIncidentPages[0]!.id, localEscalationPolicies[0]!.steps],
  ])
  function access(tenant: string) {
    const scope = visible()
    if (!scope.tenants.has(tenant) || !isWorkspaceEligibleRole(persona().role))
      throw new ConnectError("Tenant unavailable", Code.PermissionDenied)
    return scope
  }
  function checkEdit<
    T extends {
      id: string
      tenantId: string
      teamId: string
      version: bigint
      name: string
      archivedAt?: unknown
    },
  >(
    rows: T[],
    key: string | undefined,
    req: {
      tenantId: string
      teamId: string
      expectedVersion: bigint
      name: string
    },
  ) {
    if (
      !req.name.trim() ||
      !teams.some((t) => t.id === req.teamId && t.tenantId === req.tenantId)
    )
      invalid("Select a team and enter a name")
    const active = rows.filter(
      (r) => r.tenantId === req.tenantId && !r.archivedAt,
    )
    if (active.some((r) => r.name === req.name.trim() && r.id !== key))
      throw new ConnectError("Name is in use", Code.AlreadyExists)
    if (key === undefined && req.expectedVersion === 0n) return newUuidV7()
    if (
      !active.some(
        (r) =>
          r.id === key &&
          r.version === req.expectedVersion &&
          r.teamId === req.teamId,
      )
    )
      stale()
    return key!
  }
  function rotation(tenant: string, key: string, version: bigint) {
    const schedule = localOnCallSchedules.find(
      (s) => s.tenantId === tenant && s.id === key,
    )
    if (!schedule || schedule.version !== version) stale()
    return schedule
  }
  const canSee = (p: IncidentPage) => canViewTier(persona().role, p.visibility)
  function visibleReceipt<T extends { page: IncidentPage }>(receipt: T) {
    if (!canSee(receipt.page))
      throw new ConnectError("Page not found", Code.NotFound)
    return receipt
  }
  function checkResponder(tenant: string, id: string) {
    if (!isUuid(id)) invalid("Choose a responder")
    if (erased(tenant, id))
      throw new ConnectError(
        "Choose an active responder",
        Code.FailedPrecondition,
      )
  }
  function bump(sc: OnCallSchedule) {
    const next = {
      ...sc,
      version: sc.version + 1n,
      updatedAt: timestampFromMs(Date.now()),
    }
    localOnCallSchedules[localOnCallSchedules.indexOf(sc)] = next
    return next.version
  }
  function targeted(kind: "team_lead" | "schedule", id: string) {
    const references = (steps: EscalationPolicy["steps"]) =>
      steps.some((s) => s.targetKind === kind && s.targetId === id)
    return (
      localEscalationPolicies.some(
        (p) => !p.archivedAt && references(p.steps),
      ) ||
      localIncidentPages.some(
        (p) => isActivePage(p) && references(pins.get(p.id) ?? []),
      )
    )
  }
  function usesTeam(id: string) {
    return (
      targeted("team_lead", id) ||
      localOnCallSchedules.some((s) => s.teamId === id) ||
      localEscalationPolicies.some((p) => p.teamId === id) ||
      localIncidentPages.some((p) => p.teamId === id)
    )
  }
  const operations = {
    listOnCallSchedules(req) {
      access(req.tenantId)
      return {
        schedules: localOnCallSchedules.filter(
          (s) =>
            s.tenantId === req.tenantId &&
            (!req.teamId || s.teamId === req.teamId),
        ),
      }
    },
    upsertOnCallSchedule(req) {
      access(req.tenantId)
      return command(req, () => {
        const id = checkEdit(localOnCallSchedules, req.scheduleId, req)
        const zone = req.ianaTimezone.trim() || "UTC"
        try {
          new Intl.DateTimeFormat(undefined, { timeZone: zone })
        } catch {
          invalid("Invalid time zone")
        }
        if (!req.layers.length) invalid("Add a layer")
        const updatedAt = timestampFromMs(Date.now())
        const layers = req.layers.map((layer, i) => {
          const ids = layer.participantPseudonymIds
          if (!ids.length || new Set(ids).size !== ids.length)
            invalid("Choose distinct participants")
          ids.forEach((pid) => checkResponder(req.tenantId, pid))
          if (
            layer.handoffHourLocal < 0 ||
            layer.handoffHourLocal > 23 ||
            layer.rotationIntervalHours < 0 ||
            layer.rotationIntervalHours > 8760
          )
            invalid("Invalid rotation timing")
          return {
            ...layer,
            name: layer.name.trim() || "Layer " + (i + 1),
            rotationIntervalHours: layer.rotationIntervalHours || 168,
            effectiveFrom: layer.effectiveFrom ?? updatedAt,
          }
        })
        const schedule: OnCallSchedule = {
          $typeName: "openmsp.v1.OnCallSchedule",
          id,
          tenantId: req.tenantId,
          teamId: req.teamId,
          name: req.name.trim(),
          ianaTimezone: zone,
          layers,
          updatedAt,
          version: req.expectedVersion + 1n,
        }
        const idx = localOnCallSchedules.findIndex((s) => s.id === id)
        if (idx < 0) localOnCallSchedules.push(schedule)
        else localOnCallSchedules[idx] = schedule
        return { schedule }
      })
    },
    deleteOnCallSchedule(req) {
      access(req.tenantId)
      return command(req, () => {
        const sc = rotation(req.tenantId, req.scheduleId, req.expectedVersion)
        if (
          localOnCallOverrides.some((o) => o.scheduleId === sc.id) ||
          targeted("schedule", sc.id)
        )
          used()
        localOnCallSchedules.splice(localOnCallSchedules.indexOf(sc), 1)
        return {}
      })
    },
    listOnCallOverrides(req) {
      access(req.tenantId)
      return {
        overrides: localOnCallOverrides.filter(
          (o) =>
            o.tenantId === req.tenantId &&
            (!req.scheduleId || req.scheduleId === o.scheduleId),
        ),
      }
    },
    createOnCallOverride(req) {
      access(req.tenantId)
      return command(req, () => {
        const sc = rotation(
          req.tenantId,
          req.scheduleId,
          req.expectedScheduleVersion,
        )
        checkResponder(req.tenantId, req.responderPseudonymId)
        if (!req.startsAt || !req.endsAt) invalid("Choose a start and end")
        const ends = timestampMs(req.endsAt)
        const span = ends - timestampMs(req.startsAt)
        if (ends <= Date.now() || span <= 0 || span > 31 * 86400000)
          invalid("Choose an upcoming end within 31 days")
        const override: OnCallOverride = {
          $typeName: "openmsp.v1.OnCallOverride",
          id: newUuidV7(),
          tenantId: req.tenantId,
          scheduleId: sc.id,
          responderPseudonymId: req.responderPseudonymId,
          reason: req.reason.trim(),
          startsAt: req.startsAt,
          endsAt: req.endsAt,
          createdAt: timestampFromMs(Date.now()),
          createdByPseudonymId: persona().actorId,
        }
        localOnCallOverrides.unshift(override)
        return { override, scheduleVersion: bump(sc) }
      })
    },
    deleteOnCallOverride(req) {
      access(req.tenantId)
      return command(req, () => {
        const ov = localOnCallOverrides.find(
          (o) => o.tenantId === req.tenantId && o.id === req.overrideId,
        )
        if (!ov) throw new ConnectError("Override not found", Code.NotFound)
        const sc = rotation(
          req.tenantId,
          ov.scheduleId,
          req.expectedScheduleVersion,
        )
        localOnCallOverrides.splice(localOnCallOverrides.indexOf(ov), 1)
        return { scheduleVersion: bump(sc) }
      })
    },
    async resolveCurrentOnCall(req) {
      const clock = await loadZonedClock()
      access(req.tenantId)
      const at = req.atTime ? timestampMs(req.atTime) : Date.now()
      return {
        responders: localOnCallSchedules
          .filter(
            (s) =>
              s.tenantId === req.tenantId &&
              (!req.teamId || s.teamId === req.teamId) &&
              (!req.scheduleId || s.id === req.scheduleId),
          )
          .map((s) =>
            previewRotation(clock, s, at, localOnCallOverrides, (id) =>
              erased(req.tenantId, id),
            ),
          ),
      }
    },
    listEscalationPolicies(req) {
      access(req.tenantId)
      return {
        policies: localEscalationPolicies.filter(
          (p) =>
            !p.archivedAt &&
            p.tenantId === req.tenantId &&
            (!req.teamId || req.teamId === p.teamId),
        ),
      }
    },
    upsertEscalationPolicy(req) {
      access(req.tenantId)
      return command(req, () => {
        const id = checkEdit(localEscalationPolicies, req.policyId, req)
        const steps = req.steps
          .map((s, i) => ({
            ...s,
            stepNumber: s.stepNumber || i + 1,
            targetId:
              s.targetKind === "team_lead" && !s.targetId
                ? req.teamId
                : s.targetId,
          }))
          .sort((a, b) => a.stepNumber - b.stepNumber)
        if (
          !steps.length ||
          req.repeatCycles < 0 ||
          req.repeatCycles > 5 ||
          req.autoTriggerMaxPriority < 0 ||
          req.autoTriggerMaxPriority > 5 ||
          req.finalStepTimeoutSeconds < 0 ||
          req.finalStepTimeoutSeconds > 86400
        )
          invalid("Invalid escalation policy")
        steps.forEach((step, i) => {
          if (
            step.stepNumber < 1 ||
            steps[i - 1]?.stepNumber === step.stepNumber ||
            step.delaySeconds > 86400 ||
            (i === 0 ? step.delaySeconds !== 0 : step.delaySeconds < 1)
          )
            invalid("Check the escalation steps")
          switch (step.targetKind) {
            case "schedule":
              if (
                !localOnCallSchedules.some(
                  (s) =>
                    s.id === step.targetId &&
                    s.tenantId === req.tenantId &&
                    s.teamId === req.teamId,
                )
              )
                invalid("Choose this team's rotation")
              break
            case "team_lead":
              if (
                !teams.some(
                  (t) => t.id === step.targetId && t.tenantId === req.tenantId,
                )
              )
                invalid("Choose a team")
              break
            case "subject":
              checkResponder(req.tenantId, step.targetId)
              break
            default:
              invalid("Unknown target kind")
          }
        })
        const policy: EscalationPolicy = {
          $typeName: "openmsp.v1.EscalationPolicy",
          id,
          tenantId: req.tenantId,
          teamId: req.teamId,
          name: req.name.trim(),
          steps,
          autoTriggerMaxPriority: req.autoTriggerMaxPriority,
          triggerOnSlaWarning: req.triggerOnSlaWarning,
          finalStepTimeoutSeconds: req.finalStepTimeoutSeconds || 300,
          repeatCycles: req.repeatCycles,
          version: req.expectedVersion + 1n,
          updatedAt: timestampFromMs(Date.now()),
        }
        const idx = localEscalationPolicies.findIndex((p) => p.id === id)
        if (idx < 0) localEscalationPolicies.push(policy)
        else localEscalationPolicies[idx] = policy
        return { policy }
      })
    },
    deleteEscalationPolicy(req) {
      access(req.tenantId)
      return command(req, () => {
        const p = localEscalationPolicies.find(
          (p) =>
            p.id === req.policyId &&
            p.tenantId === req.tenantId &&
            !p.archivedAt,
        )
        if (!p || p.version !== req.expectedVersion) stale()
        const history = localIncidentPages.filter(
          (row) => row.escalationPolicyId === p.id,
        )
        if (history.some(isActivePage)) used()
        const index = localEscalationPolicies.indexOf(p)
        if (history.length)
          localEscalationPolicies[index] = {
            ...p,
            version: p.version + 1n,
            archivedAt: timestampFromMs(Date.now()),
          }
        else localEscalationPolicies.splice(index, 1)
        return {}
      })
    },
    async listIncidentPages(req) {
      access(req.tenantId)
      const statuses = new Set(req.statuses)
      for (const status of statuses) {
        if (
          !["TRIGGERED", "ACKNOWLEDGED", "EXHAUSTED", "RESOLVED"].includes(
            status,
          )
        )
          invalid("Invalid incident page status")
      }
      const visible = localIncidentPages.filter(
        (p) =>
          p.tenantId === req.tenantId &&
          canSee(p) &&
          (!statuses.size || statuses.has(p.status)),
      )
      const { rows, page } = await demoEventPage(
        visible,
        req.page,
        (row) => row.triggeredAt,
      )
      return { pages: rows, page }
    },
    async triggerIncidentPage(req) {
      const clock = await loadZonedClock()
      const scope = access(req.tenantId)
      const workItemId = req.workItemId.trim().toLowerCase()
      const alarmId = req.alarmId.trim().toLowerCase()
      if ((workItemId && !isUuid(workItemId)) || (alarmId && !isUuid(alarmId)))
        invalid("Work item and alarm IDs must be UUIDs")
      return visibleReceipt(
        command(req, () => {
          const work = scope.workItems.find(
            (w) => w.tenantId === req.tenantId && w.id === workItemId,
          )
          const alarm = scope.alarms.find(
            (a) =>
              a.tenantId === req.tenantId &&
              a.id === alarmId &&
              a.workItemId === workItemId,
          )
          if ((workItemId && !work) || (alarmId && !alarm))
            throw new ConnectError("Page target unavailable", Code.NotFound)
          if (
            (work && isTerminalWorkItemState(work.lifecycleState)) ||
            alarm?.alarmState === AlarmLifecycleState.CLEARED
          )
            throw new ConnectError(
              "A page requires an open ticket and an active alarm when specified",
              Code.FailedPrecondition,
            )
          const p = localEscalationPolicies.find(
            (p) =>
              p.tenantId === req.tenantId &&
              p.id === req.escalationPolicyId &&
              !p.archivedAt,
          )
          if (req.expectedTeamVersion <= 0n)
            invalid("Review the paging destination.")
          if (
            !p ||
            p.version !== req.expectedPolicyVersion ||
            !teams.some(
              (t) =>
                t.id === p.teamId &&
                t.tenantId === req.tenantId &&
                t.version === req.expectedTeamVersion,
            )
          )
            stale()
          const existing = activePageFor(localIncidentPages, {
            tenantId: req.tenantId,
            escalationPolicyId: p.id,
            workItemId,
            alarmId,
          })
          if (existing) return { page: existing, reusedActivePage: true }
          const first = p.steps[0]!
          const at = Date.now()
          let responder = ""
          if (first.targetKind === "subject") responder = first.targetId
          else {
            const sc = localOnCallSchedules.find(
              (s) =>
                s.tenantId === req.tenantId &&
                (first.targetKind === "schedule"
                  ? s.id === first.targetId
                  : s.teamId === first.targetId),
            )
            if (sc) {
              const row = previewRotation(
                clock,
                sc,
                at,
                localOnCallOverrides,
                (id) => erased(req.tenantId, id),
              )
              responder =
                (first.targetKind === "team_lead" &&
                  row.secondaryResponderPseudonymId) ||
                row.primaryResponderPseudonymId
            }
          }
          const page: IncidentPage = {
            $typeName: "openmsp.v1.IncidentPage",
            id: newUuidV7(),
            tenantId: req.tenantId,
            teamId: p.teamId,
            escalationPolicyId: p.id,
            workItemId,
            alarmId,
            status: "TRIGGERED",
            currentCycle: 0,
            currentStep: first.stepNumber,
            pinnedPolicyVersion: p.version,
            currentResponderPseudonymId: erased(req.tenantId, responder)
              ? ""
              : responder,
            temporalWorkflowId: "",
            summary: req.summary.trim() || "Operational page",
            triggerReason: req.triggerReason || "manual_trigger",
            acknowledgedByPseudonymId: "",
            visibility: work?.visibility ?? VisibilityTier.TENANT_INTERNAL,
            deliveryStatus: "SKIPPED",
            triggeredAt: timestampFromMs(at),
            updatedAt: timestampFromMs(at),
          }
          pins.set(page.id, p.steps)
          localIncidentPages.unshift(page)
          return { page }
        }),
      )
    },
    acknowledgeIncidentPage(req) {
      access(req.tenantId)
      const pageId = req.pageId.trim().toLowerCase()
      if (!isUuid(pageId)) invalid("A page UUID is required")
      return visibleReceipt(
        command(req, () => {
          const index = localIncidentPages.findIndex(
            (row) =>
              row.tenantId === req.tenantId && row.id === pageId && canSee(row),
          )
          const p = localIncidentPages[index]
          if (!p) throw new ConnectError("Page not found", Code.NotFound)
          if (
            p.status === "RESOLVED" ||
            (!req.resolve && p.status !== "TRIGGERED")
          )
            return { page: p }
          const now = timestampFromMs(Date.now())
          const page = {
            ...p,
            status: req.resolve ? "RESOLVED" : "ACKNOWLEDGED",
            acknowledgedByPseudonymId:
              p.acknowledgedByPseudonymId || persona().actorId,
            acknowledgedAt: p.acknowledgedAt ?? now,
            updatedAt: now,
            ...(req.resolve ? { resolvedAt: now } : {}),
          }
          localIncidentPages[index] = page
          return { page }
        }),
      )
    },
  } satisfies Partial<ServiceImpl<typeof OperationsService>>
  function resolve(
    target: { tenantId: string } & (
      { workItemId: string } | { alarmId: string }
    ),
  ) {
    const now = timestampFromMs(Date.now())
    for (const [index, page] of localIncidentPages.entries()) {
      if (
        (!isActivePage(page) && page.status !== "EXHAUSTED") ||
        page.tenantId !== target.tenantId
      )
        continue
      if (
        "workItemId" in target
          ? page.workItemId !== target.workItemId
          : page.alarmId !== target.alarmId
      )
        continue
      localIncidentPages[index] = {
        ...page,
        status: "RESOLVED",
        acknowledgedByPseudonymId:
          page.acknowledgedByPseudonymId || persona().actorId,
        acknowledgedAt: page.acknowledgedAt ?? now,
        resolvedAt: now,
        updatedAt: now,
      }
    }
  }
  return { operations, usesTeam, resolve }
}
