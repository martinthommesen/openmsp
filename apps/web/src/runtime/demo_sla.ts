import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import { timestampFromMs, timestampMs } from "@bufbuild/protobuf/wkt"
import {
  type BusinessCalendar,
  type SlaPolicy,
  WorkItemKind,
  type CatalogService,
  DEMO_IDS,
  newUuidV7,
} from "@openmsp/rpc-contracts"
import type { DemoCommand } from "./demo_commands"
import { demoPage } from "./demo_pages"
import type { ActivePersona } from "./openmsp_data"
import { isMspRole } from "./persona"
import { readHolidays, readHours } from "./business_hours"
import { kinds, readTargets, targetDraft } from "./sla_targets"

export const bankingPolicyID = "23a9df4b-1b4c-5f0d-8e1a-300000000201"

function invalid(message: string): never {
  throw new ConnectError(message, Code.InvalidArgument)
}
function checkRevision(
  row: BusinessCalendar | SlaPolicy | undefined,
  id: string,
  version: bigint,
) {
  if (!id || version < 1n) invalid("Specify a record and positive version.")
  if (!row || row.version !== version)
    throw new ConnectError(
      "This record changed. Refresh the list.",
      Code.Aborted,
    )
}

function save<T extends BusinessCalendar | SlaPolicy>(rows: T[], row: T) {
  const index = rows.findIndex(
    (r) => r.tenantId === row.tenantId && r.id === row.id,
  )
  if (row.id || row.version) checkRevision(rows[index], row.id, row.version)
  if (!row.name) invalid("A name is required.")
  if (
    rows.some(
      (r) =>
        r.tenantId === row.tenantId && r.id !== row.id && r.name === row.name,
    )
  )
    throw new ConnectError(
      "A record with that name already exists.",
      Code.AlreadyExists,
    )
  row.id ||= newUuidV7()
  row.version++
  rows[index < 0 ? rows.length : index] = row
  rows.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  return row
}
function remove(
  rows: Array<BusinessCalendar | SlaPolicy>,
  tenant: string,
  id: string,
  version: bigint,
  inUse: boolean,
) {
  const index = rows.findIndex(
    (row) => row.tenantId === tenant && row.id === id,
  )
  checkRevision(rows[index], id, version)
  if (inUse)
    throw new ConnectError(
      "Reassign the tickets or policies using this record before deleting it.",
      Code.FailedPrecondition,
    )
  rows.splice(index, 1)
  return {}
}

export function demoSla(
  roleFor: (tenantId: string) => ActivePersona["role"] | undefined,
  inUse: (id: string) => boolean,
  command: DemoCommand,
) {
  const calendars: Array<BusinessCalendar> = [
    {
      $typeName: "openmsp.v1.BusinessCalendar",
      version: 1n,
      id: "23a9df4b-1b4c-5f0d-8e1a-300000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      name: "Nordic Banking 24x7 Platinum",
      ianaTimezone: "Europe/Oslo",
      weeklyWindowsJson: JSON.stringify([
        { days: [1, 2, 3, 4, 5, 6, 7], start: "00:00", end: "24:00" },
      ]),
      holidayIsoDates: [],
    },
    {
      $typeName: "openmsp.v1.BusinessCalendar",
      version: 1n,
      id: "23a9df4b-1b4c-5f0d-8e1a-300000000102",
      tenantId: DEMO_IDS.tenantOsloLogistics,
      name: "Oslo Business Hours (08:00-17:00 CET)",
      ianaTimezone: "Europe/Oslo",
      weeklyWindowsJson: JSON.stringify([
        { days: [1, 2, 3, 4, 5], start: "08:00", end: "17:00" },
      ]),
      holidayIsoDates: ["2026-05-17", "2026-12-25"],
    },
  ]
  const policies: Array<SlaPolicy> = [
    {
      $typeName: "openmsp.v1.SlaPolicy",
      id: bankingPolicyID,
      tenantId: DEMO_IDS.tenantFjordBank,
      calendarId: "23a9df4b-1b4c-5f0d-8e1a-300000000101",
      name: "Platinum Instant Payments SLA",
      tierCode: "platinum",
      validFrom: timestampFromMs(Date.UTC(2025, 0, 1)),
      targetRules: [
        {
          $typeName: "openmsp.v1.SlaTargetRule",
          kind: WorkItemKind.TROUBLE_TICKET,
          priority: 1,
          responseTargetSecs: 300,
          resolutionTargetSecs: 1800,
        },
      ],
      pauseOnStates: ["AWAITING_CLIENT_SIGN_OFF"],
      breachRoutingSpecJson: '{"escalate_team":"sre-payments-lead"}',
      version: 1n,
    },
  ]
  function access(tenant: string, write = false) {
    const role = roleFor(tenant)
    if (
      !role ||
      role === "client_requester" ||
      (write && !isMspRole(role) && role !== "client_admin")
    )
      throw new ConnectError(
        "No access to this tenant's schedule.",
        Code.PermissionDenied,
      )
  }

  const catalog = {
    listBusinessCalendars(req) {
      access(req.tenantId)
      const { rows, page } = demoPage(
        calendars.filter((c) => c.tenantId === req.tenantId),
        req.page,
      )
      return { calendars: rows, page }
    },
    listSlaPolicies(req) {
      access(req.tenantId)
      const { rows, page } = demoPage(
        policies.filter((p) => p.tenantId === req.tenantId),
        req.page,
      )
      return { slaPolicies: rows, page }
    },
    getSlaPolicy(req) {
      access(req.tenantId)
      const slaPolicy = policies.find(
        (p) => p.id === req.slaPolicyId && p.tenantId === req.tenantId,
      )
      if (!slaPolicy) throw new ConnectError("Policy not found.", Code.NotFound)
      return { slaPolicy }
    },
    async upsertBusinessCalendar(req) {
      const { tenantId, holidayIsoDates } = req
      const ianaTimezone = req.ianaTimezone.trim()
      const weeklyWindowsJson = req.weeklyWindowsJson.trim() || "[]"
      access(tenantId, true)
      if (!readHours(weeklyWindowsJson)) invalid("Enter valid weekly hours.")
      try {
        new Intl.DateTimeFormat(undefined, { timeZone: ianaTimezone })
        if (holidayIsoDates.some((day) => !/^\d{4}-\d\d-\d\d$/.test(day)))
          invalid("Invalid holiday.")
        await readHolidays(holidayIsoDates.join(","))
      } catch {
        invalid("Check the time zone and holiday dates.")
      }
      access(tenantId, true)
      return command(req, () => ({
        calendar: save(calendars, {
          $typeName: "openmsp.v1.BusinessCalendar",
          id: req.calendarId,
          version: req.expectedVersion,
          tenantId,
          name: req.name.trim(),
          weeklyWindowsJson,
          ianaTimezone,
          holidayIsoDates,
        }),
      }))
    },
    upsertSlaPolicy(req) {
      const { tenantId, validUntil, calendarId, targetRules, pauseOnStates } =
        req
      access(tenantId, true)
      return command(req, () => {
        const validFrom = req.validFrom ?? timestampFromMs(Date.now())
        const tierCode = req.tierCode.trim().toLowerCase() || "silver"
        const breachRoutingSpecJson = req.breachRoutingSpecJson.trim() || "{}"
        if (
          validUntil &&
          (validUntil.seconds < validFrom.seconds ||
            (validUntil.seconds === validFrom.seconds &&
              validUntil.nanos <= validFrom.nanos))
        )
          invalid("Choose an end after the start.")
        if (!["platinum", "gold", "silver", "bronze"].includes(tierCode))
          invalid("Unknown service tier.")
        if (
          calendarId &&
          !calendars.some((c) => c.id === calendarId && c.tenantId === tenantId)
        )
          throw new ConnectError("Calendar not found.", Code.NotFound)
        if (
          pauseOnStates.some((s) => !s.trim()) ||
          targetRules.some(
            (r) => !(r.kind in kinds) || r.priority < 0 || r.priority > 5,
          )
        )
          invalid("Invalid state or target.")
        try {
          if (!breachRoutingSpecJson.startsWith("{"))
            invalid("Expected a JSON object.")
          JSON.parse(breachRoutingSpecJson)
          readTargets(targetRules.map((t, i) => targetDraft(i, t)))
        } catch {
          invalid("Check target rules and routing.")
        }
        return {
          slaPolicy: save(policies, {
            $typeName: "openmsp.v1.SlaPolicy",
            tenantId,
            id: req.slaPolicyId,
            version: req.expectedVersion ?? 0n,
            name: req.name.trim(),
            validFrom,
            validUntil,
            tierCode,
            calendarId,
            targetRules,
            pauseOnStates: pauseOnStates.map((s) => s.trim()),
            breachRoutingSpecJson,
          }),
        }
      })
    },
    deleteBusinessCalendar(req) {
      access(req.tenantId, true)
      return command(req, () =>
        remove(
          calendars,
          req.tenantId,
          req.calendarId,
          req.expectedVersion,
          policies.some((p) => p.calendarId === req.calendarId),
        ),
      )
    },
    deleteSlaPolicy(req) {
      access(req.tenantId, true)
      return command(req, () =>
        remove(
          policies,
          req.tenantId,
          req.slaPolicyId,
          req.expectedVersion,
          inUse(req.slaPolicyId),
        ),
      )
    },
  } satisfies Partial<ServiceImpl<typeof CatalogService>>

  function assign(
    tenant: string,
    id: string,
    kind: WorkItemKind,
    priority: number,
  ) {
    const now = Date.now()
    const policy = policies.find(
      (p) =>
        p.tenantId === tenant &&
        (!id || p.id === id) &&
        (!p.validFrom || timestampMs(p.validFrom) <= now) &&
        (!p.validUntil || timestampMs(p.validUntil) > now),
    )
    if (id && !policy) invalid("Choose an active policy from this tenant.")
    const best = policy?.targetRules
      .filter(
        (r) =>
          (!r.kind || r.kind === kind) &&
          (!r.priority || r.priority === priority),
      )
      .sort(
        (a, b) =>
          Number(!!b.kind) - Number(!!a.kind) ||
          Number(!!b.priority) - Number(!!a.priority),
      )[0]
    const targets = [
      { metric: "first_response", seconds: best?.responseTargetSecs ?? 0 },
      { metric: "resolution", seconds: best?.resolutionTargetSecs ?? 3600 },
    ].filter((t) => t.seconds > 0)
    return { slaPolicyId: policy?.id ?? "", targets }
  }
  function paused(tenant: string, policyId: string | undefined, state: string) {
    const rules = policies.find(
      (p) => p.tenantId === tenant && p.id === policyId,
    )?.pauseOnStates
    const held =
      state === "HELD" ||
      state === "PENDING" ||
      state === "WAITING_CUSTOMER" ||
      state.startsWith("AWAITING_")
    if (!rules?.length) return held
    const token = state.replaceAll("_", "")
    return rules.some((value) => {
      const rule = value.trim().toUpperCase().replace(/[_-]/g, "")
      return rule === token || (held && (rule === "HELD" || rule === "PENDING"))
    })
  }

  return { catalog, assign, paused }
}
