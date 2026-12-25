import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import {
  AlarmLifecycleState,
  AutonomyTier,
  DEMO_IDS,
  JitApprovalMode,
  JitGrantState,
  TenantStatus,
  type Alarm,
  type PartyService,
} from "@openmsp/rpc-contracts"
import type { DemoCommand } from "./demo_commands"
import { demoPage } from "./demo_pages"
import type { DemoWorkItem } from "./demo_tickets"
import { isTerminalWorkItemState, type ActivePersona } from "./openmsp_data"
import { isMspRole } from "./persona"

const organizations = [
  {
    id: DEMO_IDS.tenantFjordBank,
    providerId: DEMO_IDS.providerNordicCloud,
    slug: "fjordbank-asa",
    displayName: "FjordBank ASA",
    status: TenantStatus.ACTIVE,
    defaultAutonomyTier: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
    autonomyGovernance: {
      requireClientProductionSignoff: true,
      requireJitForMsp: false,
    },
    whiteLabelConfig: {
      brandName: "FjordBank Service Hub",
      customDomain: "service.fjordbank.no",
      primaryColorHex: "#1D4ED8",
    },
  },
  {
    id: DEMO_IDS.tenantOsloLogistics,
    providerId: DEMO_IDS.providerNordicCloud,
    slug: "oslo-logistics",
    displayName: "Oslo Logistics AS",
    status: TenantStatus.ACTIVE,
    defaultAutonomyTier: AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
    autonomyGovernance: {
      requireClientProductionSignoff: false,
      requireJitForMsp: false,
    },
    whiteLabelConfig: {
      brandName: "Oslo Logistics IT Portal",
      customDomain: "it.oslologistics.no",
      primaryColorHex: "#0369A1",
    },
  },
  {
    id: DEMO_IDS.tenantBergenEnergy,
    providerId: DEMO_IDS.providerNordicCloud,
    slug: "bergen-energy",
    displayName: "Bergen Energy Grid",
    status: TenantStatus.ACTIVE,
    defaultAutonomyTier: AutonomyTier.AUTONOMY_TIER_3_AUTONOMOUS,
    autonomyGovernance: {
      requireClientProductionSignoff: false,
      requireJitForMsp: false,
    },
    whiteLabelConfig: {
      brandName: "Bergen Grid Operations",
      customDomain: "support.bergengrid.no",
      primaryColorHex: "#15803D",
    },
  },
  {
    id: DEMO_IDS.tenantNordicDefense,
    providerId: DEMO_IDS.providerNordicCloud,
    slug: "nordic-defense",
    displayName: "Nordic Defense Systems",
    status: TenantStatus.ACTIVE,
    defaultAutonomyTier: AutonomyTier.AUTONOMY_TIER_0_OBSERVE,
    autonomyGovernance: {
      requireClientProductionSignoff: true,
      requireJitForMsp: true,
      jitApprovalMode: JitApprovalMode.SELF_SERVICE_TICKET_VERIFIED,
      maxJitDurationSecs: 3600,
    },
    whiteLabelConfig: {
      brandName: "Nordic Defense Support",
      customDomain: "portal.nordicdefense.no",
      primaryColorHex: "#334155",
    },
  },
]

type Organization = (typeof organizations)[number]

function findTenant(raw: string) {
  const key = raw.trim().toLowerCase()
  return organizations.find((t) => t.id === key || t.slug === key)
}

export function demoAccess(persona: () => ActivePersona, command: DemoCommand) {
  const grants = new Map<string, Map<string, number>>()
  function accessible(tenant: Organization, actor: ActivePersona) {
    if (isMspRole(actor.role)) {
      return (
        !tenant.autonomyGovernance.requireJitForMsp ||
        (grants.get(tenant.id)?.get(actor.actorId) ?? 0) > Date.now()
      )
    }
    return (
      actor.role !== "compliance_auditor" && actor.boundTenantId === tenant.id
    )
  }

  function activeOrganizations(requested: readonly string[] = []) {
    const actor = persona()
    const filter = new Set(requested.map((t) => t.trim().toLowerCase()))
    return organizations.filter(
      (t) =>
        (!filter.size || filter.has(t.id) || filter.has(t.slug)) &&
        accessible(t, actor),
    )
  }

  function roleFor(tenantId: string) {
    const actor = persona()
    const tenant = organizations.find((t) => t.id === tenantId)
    if (tenant && accessible(tenant, actor)) return actor.role
  }

  function reportingScope(raw: string) {
    const tenant = findTenant(raw)
    const actor = persona()
    if (
      tenant &&
      (actor.role === "compliance_auditor" || accessible(tenant, actor))
    )
      return { tenantId: tenant.id, role: actor.role }
  }

  function services(
    tickets: ReadonlyMap<string, DemoWorkItem>,
    alarms: ReadonlyMap<string, Alarm>,
  ) {
    function activeReference(tenantId: string, ref: string) {
      const alarm = alarms.get(ref.toLowerCase())
      if (
        alarm?.tenantId === tenantId &&
        (alarm.alarmState === AlarmLifecycleState.RAISED ||
          alarm.alarmState === AlarmLifecycleState.UPDATED)
      )
        return true
      for (const ticket of tickets.values()) {
        if (
          ticket.tenantId === tenantId &&
          (ticket.id === ref.toLowerCase() || ticket.displayKey === ref) &&
          !isTerminalWorkItemState(ticket.lifecycleState)
        )
          return true
      }
      return false
    }
    return {
      listAuthorizedTenants: (req) => {
        const actor = persona()
        const audit = actor.role === "compliance_auditor"
        const operator = isMspRole(actor.role)
        const visible = organizations.filter(
          (t) => operator || audit || accessible(t, actor),
        )
        visible.sort((a, b) => a.displayName.localeCompare(b.displayName, "en"))
        // A requestable tenant occupies one position, including during a grant.
        const { rows, page } = demoPage(visible, req.page)
        const tenants = []
        const jitTargets = []
        for (const tenant of rows) {
          const { id, displayName, autonomyGovernance: policy } = tenant
          if (operator && policy.requireJitForMsp) {
            const active = accessible(tenant, actor)
            jitTargets.push({
              id,
              displayName,
              maxJitDurationSecs: policy.maxJitDurationSecs,
              active,
            })
            if (!active) continue
          }
          tenants.push(audit ? { id, displayName } : tenant)
        }
        return { tenants, jitTargets, page }
      },
      requestJitElevation: (req) => {
        const actor = persona()
        if (!isMspRole(actor.role))
          throw new ConnectError(
            "Only operators can request temporary access.",
            Code.PermissionDenied,
          )
        const ref = req.verifiedWorkItemId.trim()
        if (!ref || !req.justification.trim() || req.durationSeconds < 0)
          throw new ConnectError(
            "Provide a reference, a justification and a nonnegative duration.",
            Code.InvalidArgument,
          )
        const tenant = findTenant(req.tenantId)
        if (!tenant) throw new ConnectError("Tenant not found.", Code.NotFound)
        const policy = tenant.autonomyGovernance
        if (!policy.requireJitForMsp)
          throw new ConnectError(
            "Temporary access is not required for this tenant.",
            Code.FailedPrecondition,
          )
        return command(req, () => {
          if (!activeReference(tenant.id, ref))
            throw new ConnectError(
              "Temporary access requires an active ticket or alarm in the selected tenant.",
              Code.FailedPrecondition,
            )
          const duration = Math.min(
            req.durationSeconds || 1800,
            policy.maxJitDurationSecs || 3600,
          )
          const expiresAt = Date.now() + duration * 1000
          const byActor = grants.get(tenant.id) ?? new Map<string, number>()
          byActor.set(actor.actorId, expiresAt)
          grants.set(tenant.id, byActor)
          return {
            tenantId: tenant.id,
            state: JitGrantState.ACTIVE,
            expiresAt: timestampFromMs(expiresAt),
            auditSeal: { entryHash: "9f0c81b3a12e7744c0b8f391a6d2e418" },
          }
        })
      },
      revokeJitElevation: (req) => {
        const actor = persona()
        const tenant = findTenant(req.tenantId)
        if (!tenant) throw new ConnectError("Tenant not found.", Code.NotFound)
        const admin =
          actor.role === "client_admin" && actor.boundTenantId === tenant.id
        if (!admin && !isMspRole(actor.role))
          throw new ConnectError(
            "You cannot revoke temporary access.",
            Code.PermissionDenied,
          )
        return command(req, () => {
          if (admin) grants.delete(tenant.id)
          else grants.get(tenant.id)?.delete(actor.actorId)
          return {
            auditSeal: { entryHash: "c41d90a8b7e6f51234098765fedcba11" },
          }
        })
      },
    } satisfies Partial<ServiceImpl<typeof PartyService>>
  }
  return { roleFor, activeOrganizations, reportingScope, services }
}
