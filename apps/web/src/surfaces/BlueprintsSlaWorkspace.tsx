import { timestampFromDate } from "@bufbuild/protobuf/wkt"
import {
  AutonomyTier,
  type Blueprint,
  BlueprintKind,
  BlueprintStatus,
  WorkItemKind,
} from "@openmsp/rpc-contracts"
import {
  Button,
  InlineAlert,
  LiveStatusRegion,
  ModalDialog,
  StatusBadge,
  TabBar,
  TabPanel,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import React, { useId, useMemo, useState } from "react"

import { ui } from "../components/workspace.styles"
import { CommandForm } from "../components/CommandForm"
import { DynamicBlueprintForm } from "../components/DynamicBlueprintForm"
import {
  TenantWorkspace,
  WorkspaceHeading,
  type TenantScope,
  useTenantSwitch,
  useDraft,
} from "../components/TenantWorkspace"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import {
  fulfillmentOptions,
  invalidateEffectiveCatalog,
} from "../runtime/catalog"
import { runWithResilientRpc } from "../runtime/openmsp_data"

type StudioTab = "blueprints" | "calendars" | "sla" | "maintenance"
type SlaTierCode = "platinum" | "gold" | "silver" | "bronze"
type MaintenanceWindowKind = "maintenance_suppress_alarms" | "change_freeze"

interface WeeklyWindowDraft {
  readonly id: string
  readonly days: ReadonlyArray<number>
  readonly start: string
  readonly end: string
}

const ISO_WEEKDAYS: ReadonlyArray<{
  readonly iso: number
  readonly label: string
}> = [
  { iso: 1, label: "Mon" },
  { iso: 2, label: "Tue" },
  { iso: 3, label: "Wed" },
  { iso: 4, label: "Thu" },
  { iso: 5, label: "Fri" },
  { iso: 6, label: "Sat" },
  { iso: 7, label: "Sun" },
]

const DEFAULT_WEEKLY_WINDOWS: ReadonlyArray<WeeklyWindowDraft> = [
  {
    id: "win-weekday",
    days: [1, 2, 3, 4, 5],
    start: "08:00",
    end: "17:00",
  },
]

const formatDatetimeLocalInput = (date: Date): string => {
  const pad = (n: number) => String(n).padStart(2, "0")
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`
}

const defaultMaintenanceRange = (): {
  readonly start: string
  readonly end: string
} => {
  const start = new Date()
  start.setMinutes(0, 0, 0)
  start.setHours(start.getHours() + 1)
  const end = new Date(start.getTime() + 2 * 3600 * 1000)
  return {
    start: formatDatetimeLocalInput(start),
    end: formatDatetimeLocalInput(end),
  }
}

const blueprintRevisionId = (bp: Blueprint): string =>
  `${bp.ownerTenantId || "provider"}::${bp.key}::${bp.majorVersion}::${bp.minorVersion}`

const isValidHHMM = (raw: string): boolean => {
  const m = /^([0-2]\d):([0-5]\d)$/.exec(raw.trim())
  if (!m) return false
  const hh = Number(m[1])
  const mm = Number(m[2])
  if (hh > 24 || (hh === 24 && mm > 0)) return false
  return true
}

const styles = stylex.create({
  select: { ":user-invalid": { borderColor: tokens.criticalText } },
  checkboxLabel: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.3125rem",
    fontSize: "0.75rem",
    color: tokens.textPrimary,
  },
})

function editorValues(revision?: Blueprint) {
  return {
    selectedRevisionId: revision ? blueprintRevisionId(revision) : "",
    bpOwnerTenantId: revision?.ownerTenantId ?? "",
    bpKey: revision?.key ?? "",
    bpMajorVersion: revision?.majorVersion ?? 1,
    bpMinorVersion: revision?.minorVersion ?? 0,
    bpKind: revision?.kind ?? BlueprintKind.CATALOG_SPEC,
    bpStatus: revision?.status ?? BlueprintStatus.PUBLISHED,
    bpTitle: revision?.title ?? "",
    bpDescription: revision?.description ?? "",
    bpSchema: revision?.jsonSchema ?? '{"type":"object","properties":{}}',
    bpFormLayoutJson: revision?.uiFormLayoutJson ?? "",
    bpUiVisibilityCel: revision?.celRules?.uiVisibilityExpr ?? "",
    bpPriorityCel: revision?.celRules?.priorityCalcExpr ?? "",
    bpTeamRoutingCel: revision?.celRules?.teamRoutingExpr ?? "",
    bpTransitionGuardCel: revision?.celRules?.transitionGuardExpr ?? "",
    bpFulfillmentWorkflow: revision?.fulfillmentWorkflowName ?? "",
    bpMaxAutonomyTier:
      revision?.maxAutonomyTier ??
      AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
  }
}

export function BlueprintsSlaWorkspace() {
  return (
    <TenantWorkspace>
      {(scope) => <BlueprintsSlaEditor scope={scope} />}
    </TenantWorkspace>
  )
}

function BlueprintsSlaEditor(props: { readonly scope: TenantScope }) {
  const { activeTenantId } = props.scope
  const queryClient = useQueryClient()
  const { persona, authorizedTenants } = useShellContext()
  const isMsp = persona.role === "msp_operator"
  const canManageTenantCatalog = isMsp || persona.role === "client_admin"

  const tabPrefix = useId()
  const bpRevisionSelectId = useId()
  const bpOwnerScopeId = useId()
  const bpKeyId = useId()
  const bpMajorId = useId()
  const bpMinorId = useId()
  const bpTitleId = useId()
  const bpDescId = useId()
  const workflowId = useId()
  const bpSchemaId = useId()
  const bpLayoutId = useId()
  const bpCelId = useId()
  const bpTeamRoutingId = useId()
  const bpAutonomyId = useId()
  const bpUnlockGitopsId = useId()
  const ovPatchId = useId()
  const calNameId = useId()
  const calTzId = useId()
  const calHolidaysId = useId()
  const slaNameId = useId()
  const slaCalendarId = useId()
  const slaTierId = useId()
  const maintTitleId = useId()
  const maintKindId = useId()
  const maintUriId = useId()
  const maintStartsAtId = useId()
  const maintEndsAtId = useId()

  const initialMaint = useMemo(() => defaultMaintenanceRange(), [])

  const [activeTab, setActiveTab] = useState<StudioTab>("blueprints")
  const [selectedPreviewKey, setSelectedPreviewKey] = useState(
    "k8s.namespace.provision",
  )

  const [editor, setEditor] = useState(() => editorValues())
  const {
    selectedRevisionId,
    bpOwnerTenantId,
    bpKey,
    bpMajorVersion,
    bpMinorVersion,
    bpKind,
    bpStatus,
    bpTitle,
    bpDescription,
    bpSchema,
    bpFormLayoutJson,
    bpUiVisibilityCel,
    bpPriorityCel,
    bpTeamRoutingCel,
    bpTransitionGuardCel,
    bpFulfillmentWorkflow,
    bpMaxAutonomyTier,
  } = editor
  const fulfillment = fulfillmentOptions.find(
    (option) => option.name === bpFulfillmentWorkflow,
  )
  const commands = useCommandAttempts(activeTenantId)
  const publishing = commands.pending("blueprint")
  const changeEditor = (patch: Partial<typeof editor>) => {
    setEditor((current) => ({ ...current, ...patch }))
  }
  const [breakGitopsLock, setBreakGitopsLock] = useState(false)
  const [pendingGitopsConfirm, setPendingGitopsConfirm] = useState(false)

  const [overridePatch, setOverridePatch] = useState("")
  const [overrideTarget, setOverrideTarget] = useState("")

  // W09: Business Calendar typed weekly windows state
  const [calName, setCalName] = useState("Nordic Weekday Operations")
  const [calTz, setCalTz] = useState("Europe/Oslo")
  const [calWindows, setCalWindows] = useState<
    ReadonlyArray<WeeklyWindowDraft>
  >(DEFAULT_WEEKLY_WINDOWS)
  const [calHolidaysText, setCalHolidaysText] = useState("2026-05-17")

  // W09: SLA Policy explicit calendar selector & 4 SQL-valid tiers
  const [slaName, setSlaName] = useState("Gold Managed Platform SLA")
  const [slaSelectedCalendarId, setSlaSelectedCalendarId] = useState("")
  const [slaTier, setSlaTier] = useState<SlaTierCode>("gold")

  const [maintTitle, setMaintTitle] = useState("")
  const [maintWindowKind, setMaintWindowKind] = useState<MaintenanceWindowKind>(
    "maintenance_suppress_alarms",
  )
  const [maintUri, setMaintUri] = useState("")
  const [maintStartsAt, setMaintStartsAt] = useState(initialMaint.start)
  const [maintEndsAt, setMaintEndsAt] = useState(initialMaint.end)

  const blueprintDraft = useDraft()
  const overrideDraft = useDraft()
  const calendarDraft = useDraft()
  const slaDraft = useDraft()
  const maintenanceDraft = useDraft()
  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "warning" | "error" | "healthy"
    readonly message: string
  } | null>(null)

  const { requestTargetTenantChange, requestHeaderTenantChange, switchDialog } =
    useTenantSwitch(
      props.scope,
      blueprintDraft.dirty ||
        overrideDraft.dirty ||
        calendarDraft.dirty ||
        slaDraft.dirty ||
        maintenanceDraft.dirty,
      "Studio",
    )

  const allBlueprintsQuery = useQuery({
    queryKey: [
      "studio-all-blueprints",
      persona.actorId,
      persona.role,
      activeTenantId,
    ],
    enabled: persona.role !== "compliance_auditor",
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "CatalogService.ListBlueprints",
        (c, rpcSignal) =>
          c.catalog.listBlueprints(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const effectiveCatalogQuery = useQuery({
    queryKey: ["studio-catalog", persona.actorId, persona.role, activeTenantId],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "CatalogService.ResolveEffectiveCatalog",
        (c, rpcSignal) =>
          c.catalog.resolveEffectiveCatalog(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const overridesQuery = useQuery({
    queryKey: [
      "studio-overrides",
      persona.actorId,
      persona.role,
      activeTenantId,
    ],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "CatalogService.ListTenantBlueprintOverrides",
        (c, rpcSignal) =>
          c.catalog.listTenantBlueprintOverrides(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const calendarsQuery = useQuery({
    queryKey: [
      "studio-calendars",
      persona.actorId,
      persona.role,
      activeTenantId,
    ],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "CatalogService.ListBusinessCalendars",
        (c, rpcSignal) =>
          c.catalog.listBusinessCalendars(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const slaQuery = useQuery({
    queryKey: ["studio-sla", persona.actorId, persona.role, activeTenantId],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "CatalogService.ListSlaPolicies",
        (c, rpcSignal) =>
          c.catalog.listSlaPolicies(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const maintQuery = useQuery({
    queryKey: ["studio-maint", persona.actorId, persona.role, activeTenantId],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "CatalogService.ListMaintenanceWindows",
        (c, rpcSignal) =>
          c.catalog.listMaintenanceWindows(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const inScope = (bp: Blueprint) =>
    !bp.ownerTenantId || bp.ownerTenantId === activeTenantId
  const allRevisions = useMemo(() => {
    const map = new Map<string, Blueprint>()
    for (const bp of allBlueprintsQuery.data?.blueprints ?? []) {
      map.set(blueprintRevisionId(bp), bp)
    }
    for (const bp of effectiveCatalogQuery.data?.effectiveCatalogSpecs ?? []) {
      if (!map.has(blueprintRevisionId(bp))) {
        map.set(blueprintRevisionId(bp), bp)
      }
    }
    return Array.from(map.values())
      .filter(inScope)
      .sort((a, b) => {
        if (a.key !== b.key) return a.key.localeCompare(b.key)
        if (a.ownerTenantId !== b.ownerTenantId) {
          return a.ownerTenantId.localeCompare(b.ownerTenantId)
        }
        if (a.majorVersion !== b.majorVersion) {
          return b.majorVersion - a.majorVersion
        }
        return b.minorVersion - a.minorVersion
      })
  }, [
    activeTenantId,
    allBlueprintsQuery.data?.blueprints,
    effectiveCatalogQuery.data?.effectiveCatalogSpecs,
  ])

  const specs = activeTenantId
    ? (effectiveCatalogQuery.data?.effectiveCatalogSpecs ?? []).filter(inScope)
    : (allBlueprintsQuery.data?.blueprints ?? []).filter(
        (b) => !b.ownerTenantId,
      )
  const previewBp = specs.find((s) => s.key === selectedPreviewKey) ?? specs[0]

  const overrideMismatch = Boolean(
    overrideTarget &&
    (!previewBp || overrideTarget !== blueprintRevisionId(previewBp)),
  )

  const matchingRevisionsForKeyAndOwner = useMemo(() => {
    const trimmedKey = bpKey.trim()
    if (!trimmedKey) return []
    return allRevisions.filter(
      (bp) => bp.key === trimmedKey && bp.ownerTenantId === bpOwnerTenantId,
    )
  }, [allRevisions, bpKey, bpOwnerTenantId])

  const managedRevisionsForKeyAndOwner = useMemo(
    () => matchingRevisionsForKeyAndOwner.filter((bp) => bp.gitopsManaged),
    [matchingRevisionsForKeyAndOwner],
  )

  const sameMajorManagedRevision = useMemo(
    () =>
      managedRevisionsForKeyAndOwner.find(
        (bp) => bp.majorVersion === bpMajorVersion,
      ),
    [managedRevisionsForKeyAndOwner, bpMajorVersion],
  )

  const otherMajorManagedRevisions = useMemo(
    () =>
      managedRevisionsForKeyAndOwner.filter(
        (bp) => bp.majorVersion !== bpMajorVersion,
      ),
    [managedRevisionsForKeyAndOwner, bpMajorVersion],
  )

  const isTargetGitopsLocked = managedRevisionsForKeyAndOwner.length > 0

  const loadBlueprintRevisionIntoEditor = (bp?: Blueprint) => {
    if (bp?.ownerTenantId && bp.ownerTenantId !== activeTenantId) return
    setEditor(editorValues(bp))
    setBreakGitopsLock(false)
    setPendingGitopsConfirm(false)
    blueprintDraft.edit()
    setStatusMsg(
      bp
        ? `Loaded ${bp.key}@v${bp.majorVersion}.${bp.minorVersion} (${bp.ownerTenantId ? "tenant-owned" : "provider-wide"}) into editor`
        : "Started a new blueprint",
    )
  }

  const executeApplyBlueprint = async () => {
    if (publishing || !bpKey.trim() || !bpTitle.trim()) return
    if (bpKind === BlueprintKind.CATALOG_SPEC && !fulfillment) {
      setBanner({
        tone: "error",
        message: "Choose how to fulfill catalog orders.",
      })
      return
    }
    if (bpOwnerTenantId && bpOwnerTenantId !== activeTenantId) {
      setBanner({
        tone: "error",
        message: "The blueprint owner must match the target tenant.",
      })
      return
    }
    const safeMajor = Math.max(1, Math.trunc(bpMajorVersion || 1))
    const safeMinor = Math.max(0, Math.trunc(bpMinorVersion || 0))
    try {
      const res = await commands.run(
        "blueprint",
        {
          ownerTenantId: bpOwnerTenantId,
          key: bpKey.trim(),
          majorVersion: safeMajor,
          minorVersion: safeMinor,
          kind: bpKind,
          status: bpStatus,
          title: bpTitle,
          description: bpDescription,
          jsonSchema: bpSchema,
          uiFormLayoutJson: bpFormLayoutJson,
          celRules: {
            uiVisibilityExpr: bpUiVisibilityCel,
            priorityCalcExpr: bpPriorityCel,
            teamRoutingExpr: bpTeamRoutingCel,
            transitionGuardExpr: bpTransitionGuardCel,
          },
          fulfillmentWorkflowName: bpFulfillmentWorkflow,
          maxAutonomyTier: bpMaxAutonomyTier,
          breakGitopsLock: isTargetGitopsLocked && breakGitopsLock,
        },
        (body, signal) =>
          runWithResilientRpc(
            "CatalogService.ApplyBlueprint",
            (client, rpcSignal) =>
              client.catalog.applyBlueprint(body, { signal: rpcSignal }),
            signal,
          ),
      )
      if (!res) return
      setBreakGitopsLock(false)
      setPendingGitopsConfirm(false)
      blueprintDraft.saved()
      const pubMajor = res.blueprint?.majorVersion ?? safeMajor
      const pubMinor = res.blueprint?.minorVersion ?? safeMinor
      setSelectedPreviewKey(res.blueprint?.key ?? bpKey.trim())
      const msg = `Published ${bpKey.trim()}@v${pubMajor}.${pubMinor} (${bpOwnerTenantId ? tenantNameById(bpOwnerTenantId) : "Provider-Wide"}).`
      setStatusMsg(msg)
      setBanner({ tone: "healthy", message: msg })
      await Promise.all([
        invalidateEffectiveCatalog(queryClient),
        queryClient.invalidateQueries({ queryKey: ["studio-all-blueprints"] }),
      ])
    } catch (err) {
      setPendingGitopsConfirm(false)
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Blueprint validation rejected",
      })
    }
  }

  const handleApplyBlueprintSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (isTargetGitopsLocked && !breakGitopsLock) {
      setBanner({
        tone: "error",
        message:
          "Blueprint is GitOps-managed. Load the exact revision and check Unlock GitOps drift lock before publishing.",
      })
      return
    }
    if (isTargetGitopsLocked && breakGitopsLock) {
      setPendingGitopsConfirm(true)
      return
    }
    await executeApplyBlueprint()
  }

  const handleApplyOverride = async (e: React.FormEvent) => {
    e.preventDefault()
    if (
      !activeTenantId ||
      !previewBp ||
      overrideMismatch ||
      !overridePatch.trim()
    )
      return
    try {
      const res = await commands.run(
        "override",
        {
          tenantId: activeTenantId,
          blueprintKey: previewBp.key,
          compatibleMajorVersion: previewBp.majorVersion,
          schemaSubtypePatchJson: overridePatch,
          autonomyCap: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
          enabled: true,
        },
        (body, signal) =>
          runWithResilientRpc(
            "CatalogService.ApplyTenantBlueprintOverride",
            (client, rpcSignal) =>
              client.catalog.applyTenantBlueprintOverride(body, {
                signal: rpcSignal,
              }),
            signal,
          ),
      )
      if (!res) return
      overrideDraft.saved()
      setOverrideTarget("")
      setOverridePatch("")
      setStatusMsg(`Applied Layer-2 tenant override for ${previewBp.key}`)
      setBanner({
        tone: "healthy",
        message: `Applied Layer-2 subtype narrowing override on ${previewBp.key}@v${previewBp.majorVersion} for ${tenantNameById(activeTenantId)}.`,
      })
      await Promise.all([
        invalidateEffectiveCatalog(queryClient),
        queryClient.invalidateQueries({ queryKey: ["studio-overrides"] }),
      ])
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Layer-2 override rejected",
      })
    }
  }

  const calendarWindowsValidationError = useMemo(() => {
    if (calWindows.length === 0) {
      return "Add at least one weekly operating window."
    }
    for (let i = 0; i < calWindows.length; i += 1) {
      const w = calWindows[i]!
      if (w.days.length === 0) {
        return `Window ${i + 1} must select at least one weekday.`
      }
      if (!isValidHHMM(w.start) || !isValidHHMM(w.end)) {
        return `Window ${i + 1} must use valid HH:MM times.`
      }
      if (w.start.trim() === w.end.trim()) {
        return `Window ${i + 1} start and end times cannot be identical.`
      }
    }
    const holidays = calHolidaysText
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    for (const h of holidays) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(h)) {
        return `Holiday "${h}" must use ISO YYYY-MM-DD format.`
      }
    }
    return null
  }, [calWindows, calHolidaysText])

  const handleToggleWindowDay = (winId: string, isoDay: number) => {
    setCalWindows((prev) =>
      prev.map((w) => {
        if (w.id !== winId) return w
        const has = w.days.includes(isoDay)
        const nextDays = has
          ? w.days.filter((d) => d !== isoDay)
          : [...w.days, isoDay].sort((a, b) => a - b)
        return { ...w, days: nextDays }
      }),
    )
    calendarDraft.edit()
  }

  const handleUpdateWindowTime = (
    winId: string,
    field: "start" | "end",
    value: string,
  ) => {
    setCalWindows((prev) =>
      prev.map((w) => (w.id === winId ? { ...w, [field]: value } : w)),
    )
    calendarDraft.edit()
  }

  const handleAddCalendarWindow = () => {
    setCalWindows((prev) => [
      ...prev,
      {
        id: `win-${Date.now()}-${prev.length + 1}`,
        days: [6, 7],
        start: "09:00",
        end: "13:00",
      },
    ])
    calendarDraft.edit()
  }

  const handleRemoveCalendarWindow = (winId: string) => {
    setCalWindows((prev) => prev.filter((w) => w.id !== winId))
    calendarDraft.edit()
  }

  const handleCreateCalendar = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeTenantId || calendarWindowsValidationError) {
      if (calendarWindowsValidationError) {
        setBanner({ tone: "error", message: calendarWindowsValidationError })
      }
      return
    }
    const serializedWindows = JSON.stringify(
      calWindows.map((w) => ({
        days: [...w.days].sort((a, b) => a - b),
        start: w.start.trim(),
        end: w.end.trim(),
      })),
    )
    const holidays = calHolidaysText
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    try {
      const res = await commands.run(
        "calendar",
        {
          tenantId: activeTenantId,
          name: calName.trim(),
          ianaTimezone: calTz.trim(),
          weeklyWindowsJson: serializedWindows,
          holidayIsoDates: holidays,
        },
        (body, signal) =>
          runWithResilientRpc(
            "CatalogService.UpsertBusinessCalendar",
            (client, rpcSignal) =>
              client.catalog.upsertBusinessCalendar(body, {
                signal: rpcSignal,
              }),
            signal,
          ),
      )
      if (!res) return
      calendarDraft.saved()
      setStatusMsg(`Saved business calendar ${calName}`)
      setBanner({
        tone: "healthy",
        message: `Saved business calendar "${calName.trim()}" (${calTz.trim()}) with ${calWindows.length} weekly window(s).`,
      })
      await queryClient.invalidateQueries({ queryKey: ["studio-calendars"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "Calendar save failed",
      })
    }
  }

  const handleCreateSla = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeTenantId) return
    try {
      const res = await commands.run(
        "sla",
        {
          tenantId: activeTenantId,
          calendarId: slaSelectedCalendarId,
          name: slaName.trim(),
          tierCode: slaTier,
          targetRules: [
            {
              kind: WorkItemKind.TROUBLE_TICKET,
              priority: 1,
              responseTargetSecs: 600,
              resolutionTargetSecs: 3600,
            },
          ],
          pauseOnStates: ["AWAITING_CLIENT_SIGN_OFF"],
          breachRoutingSpecJson: '{"escalate":"sre-oncall"}',
        },
        (body, signal) =>
          runWithResilientRpc(
            "CatalogService.UpsertSlaPolicy",
            (client, rpcSignal) =>
              client.catalog.upsertSlaPolicy(body, { signal: rpcSignal }),
            signal,
          ),
      )
      if (!res) return
      slaDraft.saved()
      setStatusMsg(`Saved SLA policy ${slaName}`)
      setBanner({
        tone: "healthy",
        message: `Saved ${slaTier.toUpperCase()} SLA policy "${slaName.trim()}".`,
      })
      await queryClient.invalidateQueries({ queryKey: ["studio-sla"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "SLA policy save failed",
      })
    }
  }

  const maintenanceTimeError = useMemo(() => {
    if (!maintStartsAt || !maintEndsAt) {
      return "Both start and end timestamps are required."
    }
    const startDate = new Date(maintStartsAt)
    const endDate = new Date(maintEndsAt)
    if (Number.isNaN(startDate.getTime()) || Number.isNaN(endDate.getTime())) {
      return "Enter valid start and end date-time values."
    }
    if (endDate.getTime() <= startDate.getTime()) {
      return "Maintenance window end time must be strictly after start time."
    }
    return null
  }, [maintStartsAt, maintEndsAt])

  const handleCreateMaint = async (e: React.FormEvent) => {
    e.preventDefault()
    if (
      !activeTenantId ||
      !maintTitle.trim() ||
      !maintUri.trim() ||
      maintenanceTimeError
    ) {
      if (maintenanceTimeError) {
        setBanner({ tone: "error", message: maintenanceTimeError })
      }
      return
    }
    const startDate = new Date(maintStartsAt)
    const endDate = new Date(maintEndsAt)
    try {
      const res = await commands.run(
        "maintenance",
        {
          tenantId: activeTenantId,
          title: maintTitle.trim(),
          windowKind: maintWindowKind,
          affectedSidUris: [maintUri.trim()],
          startsAt: timestampFromDate(startDate),
          endsAt: timestampFromDate(endDate),
        },
        (body, signal) =>
          runWithResilientRpc(
            "CatalogService.UpsertMaintenanceWindow",
            (client, rpcSignal) =>
              client.catalog.upsertMaintenanceWindow(body, {
                signal: rpcSignal,
              }),
            signal,
          ),
      )
      if (!res) return
      maintenanceDraft.saved()
      setStatusMsg(`Scheduled maintenance window ${maintTitle}`)
      setBanner({
        tone: "healthy",
        message: `Scheduled ${maintWindowKind} maintenance window "${maintTitle.trim()}" (${startDate.toISOString()} to ${endDate.toISOString()}).`,
      })
      await queryClient.invalidateQueries({ queryKey: ["studio-maint"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Maintenance window save failed",
      })
    }
  }

  const calendars = activeTenantId ? (calendarsQuery.data?.calendars ?? []) : []
  const slaPolicies = activeTenantId ? (slaQuery.data?.slaPolicies ?? []) : []
  const maintWindows = activeTenantId ? (maintQuery.data?.windows ?? []) : []

  const tenantNameById = (id: string) =>
    authorizedTenants.find((t) => t.id === id)?.displayName ??
    (id || "Aggregate Read-Only")

  return (
    <div {...stylex.props(ui.page)}>
      <LiveStatusRegion message={statusMsg} />
      <OperatorShellHeader
        onTenantChange={requestHeaderTenantChange}
        onBannerMessage={(msg) => setBanner(msg)}
      />

      <main {...stylex.props(ui.main)}>
        {banner ? (
          <InlineAlert
            tone={banner.tone}
            message={banner.message}
            onDismiss={() => setBanner(null)}
          />
        ) : null}

        <WorkspaceHeading
          title="Blueprints & SLA"
          scope={props.scope}
          onTargetChange={requestTargetTenantChange}
        />

        {!activeTenantId ? (
          <InlineAlert
            tone="info"
            message="Header scope is All Authorized Tenants. Select an explicit Target Tenant above to manage tenant overrides, calendars, SLA policies, or maintenance windows."
          />
        ) : null}

        <TabBar<StudioTab>
          ariaLabel="Blueprint and SLA management sections"
          idPrefix={tabPrefix}
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          tabs={[
            {
              id: "blueprints",
              label: "Blueprints & Overrides",
              count: specs.length,
            },
            {
              id: "calendars",
              label: "Business Calendars",
              count: calendars.length,
            },
            {
              id: "sla",
              label: "SLA Policies",
              count: slaPolicies.length,
            },
            {
              id: "maintenance",
              label: "Maintenance Windows",
              count: maintWindows.length,
            },
          ]}
        />

        <TabPanel idPrefix={tabPrefix} tabId="blueprints" activeTab={activeTab}>
          <div {...stylex.props(ui.columns)}>
            <section {...stylex.props(ui.panel)}>
              <div {...stylex.props(ui.panelHeader)}>
                <h2 {...stylex.props(ui.heading)}>
                  Effective Tenant Catalog &amp; Form Preview
                </h2>
              </div>

              {allBlueprintsQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    allBlueprintsQuery.error instanceof Error
                      ? allBlueprintsQuery.error.message
                      : "Failed to load blueprint catalog."
                  }
                />
              ) : null}

              {effectiveCatalogQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    effectiveCatalogQuery.error instanceof Error
                      ? effectiveCatalogQuery.error.message
                      : "Failed to resolve effective tenant catalog."
                  }
                />
              ) : null}

              {specs.map((bp) => (
                <div key={bp.id} {...stylex.props(ui.listItem)}>
                  <div {...stylex.props(ui.rowBetween)}>
                    <strong>{bp.title}</strong>
                    <div {...stylex.props(ui.buttonRow)}>
                      {bp.gitopsManaged ? (
                        <StatusBadge tone="accent">GitOps Managed</StatusBadge>
                      ) : null}
                      <Button
                        compact
                        variant={
                          previewBp?.key === bp.key &&
                          previewBp?.majorVersion === bp.majorVersion
                            ? "primary"
                            : "secondary"
                        }
                        aria-label={`Preview Form for ${bp.title}`}
                        onClick={() => setSelectedPreviewKey(bp.key)}
                      >
                        Preview Form
                      </Button>
                      {isMsp ? (
                        <Button
                          compact
                          aria-label={`Edit Revision ${bp.key} v${bp.majorVersion}.${bp.minorVersion}`}
                          disabled={publishing}
                          onClick={() => loadBlueprintRevisionIntoEditor(bp)}
                        >
                          Edit Revision
                        </Button>
                      ) : null}
                    </div>
                  </div>
                  {bp.orderUnavailableReason && (
                    <div {...stylex.props(ui.meta)}>
                      Ordering unavailable. {bp.orderUnavailableReason}
                    </div>
                  )}
                  <span {...stylex.props(ui.mono)}>
                    {bp.key}@v{bp.majorVersion}.{bp.minorVersion}
                    {bp.ownerTenantId
                      ? ` | tenant=${bp.ownerTenantId.slice(0, 8)}`
                      : " | provider-wide"}
                    {bp.gitopsManaged && bp.gitopsManifestSha256
                      ? ` | sha256:${bp.gitopsManifestSha256.slice(0, 12)}`
                      : ""}
                  </span>
                </div>
              ))}

              {previewBp ? (
                <>
                  <div {...stylex.props(ui.panelHeader)}>
                    <h3 {...stylex.props(ui.heading)}>
                      Live Dynamic Form: {previewBp.title}
                    </h3>
                  </div>
                  <DynamicBlueprintForm
                    blueprintKey={previewBp.key}
                    key={JSON.stringify([
                      previewBp.id,
                      previewBp.jsonSchema,
                      previewBp.uiFormLayoutJson,
                    ])}
                    jsonSchema={previewBp.jsonSchema}
                    uiFormLayoutJson={previewBp.uiFormLayoutJson}
                    submitLabel="Validate Sample Payload"
                    onSubmitValidated={(payload) => {
                      setBanner({
                        tone: "healthy",
                        message: `Validated ${previewBp.key} payload: ${JSON.stringify(payload)}`,
                      })
                    }}
                  />
                </>
              ) : null}
            </section>

            {canManageTenantCatalog ? (
              <section {...stylex.props(ui.panel)}>
                <div {...stylex.props(ui.panelHeader)}>
                  <h2 {...stylex.props(ui.heading)}>
                    {isMsp
                      ? "Publish Layer-1 Blueprint & Layer-2 Override"
                      : "Layer-2 Tenant Blueprint Override"}
                  </h2>
                </div>

                {isMsp ? (
                  <CommandForm
                    pending={commands.pending("blueprint")}
                    onChange={blueprintDraft.edit}
                    onSubmit={handleApplyBlueprintSubmit}
                  >
                    <label
                      htmlFor={bpRevisionSelectId}
                      {...stylex.props(ui.label)}
                    >
                      <span>Load Existing Blueprint Revision</span>
                      <select
                        id={bpRevisionSelectId}
                        name="revision"
                        value={selectedRevisionId}
                        onChange={(e) => {
                          const nextId = e.target.value
                          const found = allRevisions.find(
                            (b) => blueprintRevisionId(b) === nextId,
                          )
                          loadBlueprintRevisionIntoEditor(found)
                        }}
                        {...stylex.props(ui.field, ui.full)}
                      >
                        <option value="">
                          New blueprint or select exact revision to edit/unlock
                        </option>
                        {allRevisions.map((rev) => (
                          <option
                            key={blueprintRevisionId(rev)}
                            value={blueprintRevisionId(rev)}
                          >
                            {rev.key}@v{rev.majorVersion}.{rev.minorVersion} (
                            {rev.ownerTenantId
                              ? `Tenant ${tenantNameById(rev.ownerTenantId)}`
                              : "Provider-Wide"}
                            {rev.gitopsManaged ? ", GitOps Managed" : ""})
                          </option>
                        ))}
                      </select>
                    </label>

                    <div {...stylex.props(ui.metrics)}>
                      <label
                        htmlFor={bpOwnerScopeId}
                        {...stylex.props(ui.label)}
                      >
                        <span>Owner Scope</span>
                        <select
                          id={bpOwnerScopeId}
                          name="ownerScope"
                          disabled={Boolean(selectedRevisionId)}
                          value={bpOwnerTenantId ? "tenant" : "provider"}
                          onChange={(e) => {
                            changeEditor({
                              bpOwnerTenantId:
                                e.target.value === "tenant"
                                  ? activeTenantId
                                  : "",
                            })
                            setBreakGitopsLock(false)
                          }}
                          {...stylex.props(ui.field, ui.full)}
                        >
                          <option value="provider">Provider-Wide</option>
                          <option value="tenant" disabled={!activeTenantId}>
                            Target Tenant (
                            {activeTenantId
                              ? tenantNameById(activeTenantId)
                              : "select tenant first"}
                            )
                          </option>
                        </select>
                      </label>

                      <label htmlFor={bpMajorId} {...stylex.props(ui.label)}>
                        <span>Major Version</span>
                        <input
                          id={bpMajorId}
                          name="majorVersion"
                          type="number"
                          min={1}
                          required
                          value={bpMajorVersion}
                          onChange={(e) => {
                            changeEditor({
                              bpMajorVersion: Math.max(
                                1,
                                Number(e.target.value) || 1,
                              ),
                            })
                          }}
                          {...stylex.props(ui.field, ui.full)}
                        />
                      </label>

                      <label htmlFor={bpMinorId} {...stylex.props(ui.label)}>
                        <span>Minor Version</span>
                        <input
                          id={bpMinorId}
                          name="minorVersion"
                          aria-describedby={bpMinorId + "-hint"}
                          type="number"
                          min={0}
                          required
                          value={bpMinorVersion}
                          onChange={(e) => {
                            changeEditor({
                              bpMinorVersion: Math.max(
                                0,
                                Number(e.target.value) || 0,
                              ),
                            })
                          }}
                          {...stylex.props(ui.field, ui.full)}
                        />
                      </label>
                    </div>
                    <p id={bpMinorId + "-hint"} {...stylex.props(ui.meta)}>
                      Choose a new minor version to change published content.
                      Unlocking GitOps keeps published revisions intact.
                    </p>

                    <label htmlFor={bpKeyId} {...stylex.props(ui.label)}>
                      <span>Blueprint Key</span>
                      <input
                        id={bpKeyId}
                        name="key"
                        type="text"
                        required
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        value={bpKey}
                        onChange={(e) => {
                          const nextKey = e.target.value
                          changeEditor({ bpKey: nextKey })
                          setBreakGitopsLock(false)
                          const exactMatches = allRevisions.filter(
                            (b) =>
                              b.key === nextKey.trim() &&
                              b.ownerTenantId === bpOwnerTenantId,
                          )
                          if (exactMatches.length === 1 && exactMatches[0]) {
                            loadBlueprintRevisionIntoEditor(exactMatches[0])
                          }
                        }}
                        {...stylex.props(ui.field, ui.full)}
                      />
                    </label>

                    <label htmlFor={bpTitleId} {...stylex.props(ui.label)}>
                      <span>Blueprint Title</span>
                      <input
                        id={bpTitleId}
                        name="title"
                        type="text"
                        required
                        value={bpTitle}
                        onChange={(e) => {
                          changeEditor({ bpTitle: e.target.value })
                        }}
                        {...stylex.props(ui.field, ui.full)}
                      />
                    </label>

                    <label htmlFor={bpDescId} {...stylex.props(ui.label)}>
                      <span>Description</span>
                      <input
                        id={bpDescId}
                        type="text"
                        value={bpDescription}
                        onChange={(e) => {
                          changeEditor({ bpDescription: e.target.value })
                        }}
                        {...stylex.props(ui.field, ui.full)}
                      />
                    </label>

                    {bpKind === BlueprintKind.CATALOG_SPEC && (
                      <div>
                        <label htmlFor={workflowId} {...stylex.props(ui.label)}>
                          Order fulfillment
                          <select
                            required
                            name="fulfillmentWorkflowName"
                            id={workflowId}
                            aria-describedby={workflowId + "-hint"}
                            value={fulfillment?.name ?? ""}
                            onChange={(e) =>
                              changeEditor({
                                bpFulfillmentWorkflow: e.target.value,
                              })
                            }
                            {...stylex.props(ui.field, ui.full, styles.select)}
                          >
                            <option value="" disabled>
                              Choose how to fulfill orders
                            </option>
                            {fulfillmentOptions.map(({ name, label }) => (
                              <option key={name} value={name}>
                                {label}
                              </option>
                            ))}
                          </select>
                        </label>
                        <div
                          id={workflowId + "-hint"}
                          {...stylex.props(ui.meta)}
                        >
                          {fulfillment?.hint ??
                            (bpFulfillmentWorkflow
                              ? "This workflow is unavailable. Choose a supported workflow before publishing."
                              : "Choose inventory only for services that need no provider changes.")}
                          {fulfillment &&
                            fulfillment.name !== "recordInventoryWorkflow" &&
                            " Assign this blueprint key to one control-plane connector per tenant in Integrations."}
                        </div>
                      </div>
                    )}

                    <label htmlFor={bpSchemaId} {...stylex.props(ui.label)}>
                      <span>Deterministic JSON Schema</span>
                      <textarea
                        id={bpSchemaId}
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        value={bpSchema}
                        onChange={(e) => {
                          changeEditor({ bpSchema: e.target.value })
                        }}
                        {...stylex.props(ui.field, ui.textarea, ui.codeInput)}
                      />
                    </label>

                    <label htmlFor={bpLayoutId} {...stylex.props(ui.label)}>
                      <span>UI Form Layout JSON</span>
                      <textarea
                        id={bpLayoutId}
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        value={bpFormLayoutJson}
                        onChange={(e) => {
                          changeEditor({ bpFormLayoutJson: e.target.value })
                        }}
                        {...stylex.props(ui.field, ui.textarea, ui.codeInput)}
                      />
                    </label>

                    <div {...stylex.props(ui.metrics)}>
                      <label htmlFor={bpCelId} {...stylex.props(ui.label)}>
                        <span>CEL Priority Expression</span>
                        <input
                          id={bpCelId}
                          type="text"
                          autoCorrect="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          value={bpPriorityCel}
                          onChange={(e) => {
                            changeEditor({ bpPriorityCel: e.target.value })
                          }}
                          {...stylex.props(ui.field, ui.full)}
                        />
                      </label>

                      <label
                        htmlFor={bpTeamRoutingId}
                        {...stylex.props(ui.label)}
                      >
                        <span>CEL Team Routing Expression</span>
                        <input
                          id={bpTeamRoutingId}
                          type="text"
                          autoCorrect="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          value={bpTeamRoutingCel}
                          onChange={(e) => {
                            changeEditor({ bpTeamRoutingCel: e.target.value })
                          }}
                          {...stylex.props(ui.field, ui.full)}
                        />
                      </label>
                    </div>

                    <label htmlFor={bpAutonomyId} {...stylex.props(ui.label)}>
                      <span>Max Autonomy Tier</span>
                      <select
                        id={bpAutonomyId}
                        value={bpMaxAutonomyTier}
                        onChange={(e) => {
                          changeEditor({
                            bpMaxAutonomyTier: Number(
                              e.target.value,
                            ) as AutonomyTier,
                          })
                        }}
                        {...stylex.props(ui.field, ui.full)}
                      >
                        <option value={AutonomyTier.AUTONOMY_TIER_DISABLED}>
                          Disabled
                        </option>
                        <option value={AutonomyTier.AUTONOMY_TIER_0_OBSERVE}>
                          Tier 0 Observe Only
                        </option>
                        <option value={AutonomyTier.AUTONOMY_TIER_1_SUPERVISED}>
                          Tier 1 Supervised
                        </option>
                        <option
                          value={AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT}
                        >
                          Tier 2 Catalog Autopilot
                        </option>
                        <option value={AutonomyTier.AUTONOMY_TIER_3_AUTONOMOUS}>
                          Tier 3 Autonomous
                        </option>
                      </select>
                    </label>

                    {isTargetGitopsLocked ? (
                      <div {...stylex.props(ui.listItem)}>
                        <p {...stylex.props(ui.meta)}>
                          GitOps drift lock active for{" "}
                          <strong>{bpKey.trim()}</strong> (owner:{" "}
                          {bpOwnerTenantId
                            ? tenantNameById(bpOwnerTenantId)
                            : "Provider-Wide"}
                          ). Managed versions:{" "}
                          {managedRevisionsForKeyAndOwner
                            .map((m) => `v${m.majorVersion}.${m.minorVersion}`)
                            .join(", ")}
                          .
                        </p>
                        {!sameMajorManagedRevision &&
                        otherMajorManagedRevisions.length > 0 ? (
                          <p {...stylex.props(ui.error)}>
                            Warning: target major v{bpMajorVersion} differs from
                            managed major(s){" "}
                            {otherMajorManagedRevisions
                              .map(
                                (m) => `v${m.majorVersion}.${m.minorVersion}`,
                              )
                              .join(", ")}
                            . Load an existing revision above before unlocking.
                          </p>
                        ) : null}
                        <label
                          htmlFor={bpUnlockGitopsId}
                          {...stylex.props(styles.checkboxLabel)}
                        >
                          <input
                            id={bpUnlockGitopsId}
                            type="checkbox"
                            checked={breakGitopsLock}
                            onChange={(e) =>
                              setBreakGitopsLock(e.target.checked)
                            }
                          />
                          <span>
                            Unlock GitOps Layer-1 drift lock on v
                            {bpMajorVersion} (requires confirmation &amp; audit
                            seal)
                          </span>
                        </label>
                      </div>
                    ) : null}

                    <div>
                      <Button
                        type="submit"
                        variant="primary"
                        disabled={
                          (isTargetGitopsLocked && !breakGitopsLock) ||
                          (Boolean(bpOwnerTenantId) &&
                            bpOwnerTenantId !== activeTenantId)
                        }
                      >
                        {publishing
                          ? "Publishing…"
                          : "Publish Layer-1 Blueprint"}
                      </Button>
                    </div>
                  </CommandForm>
                ) : null}

                <CommandForm
                  pending={commands.pending("override")}
                  onChange={overrideDraft.edit}
                  onSubmit={handleApplyOverride}
                >
                  {overrideMismatch && (
                    <div {...stylex.props(ui.formStack)}>
                      <span {...stylex.props(ui.meta)}>
                        This draft belongs to another revision. Return to that
                        preview or discard the draft before editing.
                      </span>
                      <div>
                        <Button
                          type="button"
                          onClick={() => {
                            setOverrideTarget("")
                            setOverridePatch("")
                            overrideDraft.saved()
                          }}
                        >
                          Discard override draft
                        </Button>
                      </div>
                    </div>
                  )}
                  <label htmlFor={ovPatchId} {...stylex.props(ui.label)}>
                    <span>
                      Layer-2 Subtype Narrowing Patch (
                      {previewBp?.key ?? "none"}, active overrides:{" "}
                      {(overridesQuery.data?.overrides ?? []).length})
                    </span>
                    <textarea
                      id={ovPatchId}
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      required
                      disabled={overrideMismatch}
                      value={overridePatch}
                      onChange={(e) => {
                        setOverridePatch(e.target.value)
                        setOverrideTarget(
                          e.target.value && previewBp
                            ? blueprintRevisionId(previewBp)
                            : "",
                        )
                      }}
                      {...stylex.props(ui.field, ui.textarea, ui.codeInput)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      disabled={
                        !activeTenantId || !previewBp || overrideMismatch
                      }
                    >
                      Apply Tenant Override
                    </Button>
                  </div>
                </CommandForm>
              </section>
            ) : null}
          </div>
        </TabPanel>

        <TabPanel idPrefix={tabPrefix} tabId="calendars" activeTab={activeTab}>
          <div {...stylex.props(ui.columns)}>
            <section {...stylex.props(ui.panel)}>
              <h2 {...stylex.props(ui.heading)}>Business Calendars</h2>
              {calendarsQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    calendarsQuery.error instanceof Error
                      ? calendarsQuery.error.message
                      : "Failed to load business calendars."
                  }
                />
              ) : null}
              {!activeTenantId ? (
                <p {...stylex.props(ui.meta)}>
                  Select a Target Tenant to inspect business calendars.
                </p>
              ) : calendars.length === 0 && !calendarsQuery.isLoading ? (
                <p {...stylex.props(ui.meta)}>
                  No business calendars configured for this tenant.
                </p>
              ) : null}
              {calendars.map((cal) => (
                <div key={cal.id} {...stylex.props(ui.listItem)}>
                  <div {...stylex.props(ui.rowBetween)}>
                    <strong>{cal.name}</strong>
                    <StatusBadge tone="neutral">{cal.ianaTimezone}</StatusBadge>
                  </div>
                  <span {...stylex.props(ui.mono)}>
                    {cal.weeklyWindowsJson}
                  </span>
                </div>
              ))}
            </section>
            {canManageTenantCatalog ? (
              <section {...stylex.props(ui.panel)}>
                <h2 {...stylex.props(ui.heading)}>Create Business Calendar</h2>
                <CommandForm
                  pending={commands.pending("calendar")}
                  onChange={calendarDraft.edit}
                  onSubmit={handleCreateCalendar}
                >
                  <label htmlFor={calNameId} {...stylex.props(ui.label)}>
                    <span>Calendar Name</span>
                    <input
                      id={calNameId}
                      type="text"
                      required
                      value={calName}
                      onChange={(e) => {
                        setCalName(e.target.value)
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    />
                  </label>
                  <label htmlFor={calTzId} {...stylex.props(ui.label)}>
                    <span>IANA Timezone</span>
                    <input
                      id={calTzId}
                      type="text"
                      required
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={calTz}
                      onChange={(e) => {
                        setCalTz(e.target.value)
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    />
                  </label>

                  <div {...stylex.props(ui.formStack)}>
                    <div {...stylex.props(ui.rowBetween)}>
                      <span {...stylex.props(ui.label)}>
                        Weekly Operating Windows (ISO Days 1-7, HH:MM)
                      </span>
                      <Button compact onClick={handleAddCalendarWindow}>
                        Add Weekly Window
                      </Button>
                    </div>
                    {calWindows.map((win, idx) => (
                      <div key={win.id} {...stylex.props(ui.listItem)}>
                        <div {...stylex.props(ui.rowBetween)}>
                          <strong>Window {idx + 1}</strong>
                          {calWindows.length > 1 ? (
                            <Button
                              compact
                              variant="danger"
                              aria-label={`Remove weekly window ${idx + 1}`}
                              onClick={() => handleRemoveCalendarWindow(win.id)}
                            >
                              Remove
                            </Button>
                          ) : null}
                        </div>
                        <div {...stylex.props(ui.actions)}>
                          {ISO_WEEKDAYS.map((day) => (
                            <label
                              key={day.iso}
                              {...stylex.props(styles.checkboxLabel)}
                            >
                              <input
                                type="checkbox"
                                checked={win.days.includes(day.iso)}
                                onChange={() =>
                                  handleToggleWindowDay(win.id, day.iso)
                                }
                              />
                              <span>{day.label}</span>
                            </label>
                          ))}
                        </div>
                        <div {...stylex.props(ui.metrics)}>
                          <label {...stylex.props(ui.label)}>
                            <span>Start Time (HH:MM)</span>
                            <input
                              type="time"
                              required
                              value={win.start}
                              onChange={(e) =>
                                handleUpdateWindowTime(
                                  win.id,
                                  "start",
                                  e.target.value,
                                )
                              }
                              {...stylex.props(ui.field, ui.full)}
                            />
                          </label>
                          <label {...stylex.props(ui.label)}>
                            <span>End Time (HH:MM)</span>
                            <input
                              type="time"
                              required
                              value={win.end}
                              onChange={(e) =>
                                handleUpdateWindowTime(
                                  win.id,
                                  "end",
                                  e.target.value,
                                )
                              }
                              {...stylex.props(ui.field, ui.full)}
                            />
                          </label>
                        </div>
                      </div>
                    ))}
                  </div>

                  <label htmlFor={calHolidaysId} {...stylex.props(ui.label)}>
                    <span>Holiday ISO Dates (comma-separated YYYY-MM-DD)</span>
                    <input
                      id={calHolidaysId}
                      type="text"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={calHolidaysText}
                      onChange={(e) => {
                        setCalHolidaysText(e.target.value)
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    />
                  </label>

                  {calendarWindowsValidationError ? (
                    <p {...stylex.props(ui.error)}>
                      {calendarWindowsValidationError}
                    </p>
                  ) : null}

                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={
                        !activeTenantId ||
                        Boolean(calendarWindowsValidationError)
                      }
                    >
                      Save Business Calendar
                    </Button>
                  </div>
                </CommandForm>
              </section>
            ) : null}
          </div>
        </TabPanel>

        <TabPanel idPrefix={tabPrefix} tabId="sla" activeTab={activeTab}>
          <div {...stylex.props(ui.columns)}>
            <section {...stylex.props(ui.panel)}>
              <h2 {...stylex.props(ui.heading)}>TMF651 SLA Policies</h2>
              {slaQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    slaQuery.error instanceof Error
                      ? slaQuery.error.message
                      : "Failed to load SLA policies."
                  }
                />
              ) : null}
              {!activeTenantId ? (
                <p {...stylex.props(ui.meta)}>
                  Select a Target Tenant to inspect SLA policies.
                </p>
              ) : slaPolicies.length === 0 && !slaQuery.isLoading ? (
                <p {...stylex.props(ui.meta)}>
                  No SLA policies configured for this tenant.
                </p>
              ) : null}
              {slaPolicies.map((pol) => (
                <div key={pol.id} {...stylex.props(ui.listItem)}>
                  <div {...stylex.props(ui.rowBetween)}>
                    <strong>{pol.name}</strong>
                    <StatusBadge tone="accent">{pol.tierCode}</StatusBadge>
                  </div>
                  <span {...stylex.props(ui.mono)}>
                    Calendar:{" "}
                    {pol.calendarId
                      ? (calendars.find((c) => c.id === pol.calendarId)?.name ??
                        pol.calendarId)
                      : "24x7 (no calendar)"}{" "}
                    | Pause states: {pol.pauseOnStates.join(", ") || "none"}
                  </span>
                </div>
              ))}
            </section>
            {canManageTenantCatalog ? (
              <section {...stylex.props(ui.panel)}>
                <h2 {...stylex.props(ui.heading)}>Create SLA Policy</h2>
                <CommandForm
                  pending={commands.pending("sla")}
                  onChange={slaDraft.edit}
                  onSubmit={handleCreateSla}
                >
                  <label htmlFor={slaNameId} {...stylex.props(ui.label)}>
                    <span>Policy Name</span>
                    <input
                      id={slaNameId}
                      type="text"
                      required
                      value={slaName}
                      onChange={(e) => {
                        setSlaName(e.target.value)
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    />
                  </label>
                  <label htmlFor={slaCalendarId} {...stylex.props(ui.label)}>
                    <span>Business Calendar</span>
                    <select
                      id={slaCalendarId}
                      value={slaSelectedCalendarId}
                      onChange={(e) => {
                        setSlaSelectedCalendarId(e.target.value)
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    >
                      <option value="">None (24x7 continuous SLA clock)</option>
                      {calendars.map((cal) => (
                        <option key={cal.id} value={cal.id}>
                          {cal.name} ({cal.ianaTimezone})
                        </option>
                      ))}
                    </select>
                  </label>
                  <label htmlFor={slaTierId} {...stylex.props(ui.label)}>
                    <span>SLA Tier</span>
                    <select
                      id={slaTierId}
                      value={slaTier}
                      onChange={(e) => {
                        setSlaTier(e.target.value as SlaTierCode)
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    >
                      <option value="platinum">Platinum (24x7)</option>
                      <option value="gold">Gold</option>
                      <option value="silver">Silver</option>
                      <option value="bronze">Bronze</option>
                    </select>
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={!activeTenantId}
                    >
                      Save SLA Policy
                    </Button>
                  </div>
                </CommandForm>
              </section>
            ) : null}
          </div>
        </TabPanel>

        <TabPanel
          idPrefix={tabPrefix}
          tabId="maintenance"
          activeTab={activeTab}
        >
          <div {...stylex.props(ui.columns)}>
            <section {...stylex.props(ui.panel)}>
              <h2 {...stylex.props(ui.heading)}>
                Scheduled Maintenance Windows
              </h2>
              {maintQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    maintQuery.error instanceof Error
                      ? maintQuery.error.message
                      : "Failed to load maintenance windows."
                  }
                />
              ) : null}
              {!activeTenantId ? (
                <p {...stylex.props(ui.meta)}>
                  Select a Target Tenant to inspect maintenance windows.
                </p>
              ) : maintWindows.length === 0 && !maintQuery.isLoading ? (
                <p {...stylex.props(ui.meta)}>
                  No maintenance windows scheduled for this tenant.
                </p>
              ) : null}
              {maintWindows.map((win) => (
                <div key={win.id} {...stylex.props(ui.listItem)}>
                  <div {...stylex.props(ui.rowBetween)}>
                    <strong>{win.title}</strong>
                    <StatusBadge tone="warning">{win.windowKind}</StatusBadge>
                  </div>
                  <span {...stylex.props(ui.mono)}>
                    {win.affectedSidUris.join(", ")} |{" "}
                    {win.icalRrule || "One-off"}
                  </span>
                </div>
              ))}
            </section>
            {canManageTenantCatalog ? (
              <section {...stylex.props(ui.panel)}>
                <h2 {...stylex.props(ui.heading)}>
                  Schedule Maintenance Window
                </h2>
                <CommandForm
                  pending={commands.pending("maintenance")}
                  onChange={maintenanceDraft.edit}
                  onSubmit={handleCreateMaint}
                >
                  <label htmlFor={maintTitleId} {...stylex.props(ui.label)}>
                    <span>Window Title</span>
                    <input
                      id={maintTitleId}
                      name="title"
                      type="text"
                      required
                      value={maintTitle}
                      onChange={(e) => {
                        setMaintTitle(e.target.value)
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    />
                  </label>
                  <label htmlFor={maintKindId} {...stylex.props(ui.label)}>
                    <span>Window Kind</span>
                    <select
                      id={maintKindId}
                      name="windowKind"
                      value={maintWindowKind}
                      onChange={(e) => {
                        setMaintWindowKind(
                          e.target.value as MaintenanceWindowKind,
                        )
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    >
                      <option value="maintenance_suppress_alarms">
                        Planned Maintenance (Suppress Alarms)
                      </option>
                      <option value="change_freeze">
                        Emergency / Change Freeze
                      </option>
                    </select>
                  </label>
                  <label htmlFor={maintUriId} {...stylex.props(ui.label)}>
                    <span>Affected SID URI</span>
                    <input
                      id={maintUriId}
                      name="affectedSidUri"
                      type="text"
                      required
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={maintUri}
                      onChange={(e) => {
                        setMaintUri(e.target.value)
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    />
                  </label>
                  <div {...stylex.props(ui.metrics)}>
                    <label
                      htmlFor={maintStartsAtId}
                      {...stylex.props(ui.label)}
                    >
                      <span>Starts At</span>
                      <input
                        id={maintStartsAtId}
                        name="startsAt"
                        type="datetime-local"
                        required
                        value={maintStartsAt}
                        onChange={(e) => {
                          setMaintStartsAt(e.target.value)
                        }}
                        {...stylex.props(ui.field, ui.full)}
                      />
                    </label>
                    <label htmlFor={maintEndsAtId} {...stylex.props(ui.label)}>
                      <span>Ends At</span>
                      <input
                        id={maintEndsAtId}
                        name="endsAt"
                        type="datetime-local"
                        required
                        value={maintEndsAt}
                        onChange={(e) => {
                          setMaintEndsAt(e.target.value)
                        }}
                        {...stylex.props(ui.field, ui.full)}
                      />
                    </label>
                  </div>
                  {maintenanceTimeError ? (
                    <p {...stylex.props(ui.error)}>{maintenanceTimeError}</p>
                  ) : null}
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={
                        !activeTenantId ||
                        !maintTitle.trim() ||
                        !maintUri.trim() ||
                        Boolean(maintenanceTimeError)
                      }
                    >
                      Schedule Maintenance
                    </Button>
                  </div>
                </CommandForm>
              </section>
            ) : null}
          </div>
        </TabPanel>
      </main>

      <ModalDialog
        open={pendingGitopsConfirm}
        onClose={() => {
          if (!publishing) setPendingGitopsConfirm(false)
        }}
        title="Confirm GitOps Drift Lock Override"
        allowBackdropDismiss={false}
      >
        <div {...stylex.props(ui.formStack)}>
          <p {...stylex.props(ui.meta)}>
            You are breaking the GitOps management lock on blueprint{" "}
            <strong>
              {bpKey.trim()}@v{bpMajorVersion}.{bpMinorVersion}
            </strong>{" "}
            owned by{" "}
            <strong>
              {bpOwnerTenantId
                ? tenantNameById(bpOwnerTenantId)
                : "Provider-Wide"}
            </strong>
            .
          </p>
          <div {...stylex.props(ui.listItem)}>
            <strong>Affected Managed Revisions</strong>
            <div {...stylex.props(ui.mono)}>
              Target Major: v{bpMajorVersion} (publishing v{bpMajorVersion}.
              {bpMinorVersion})
            </div>
            <div {...stylex.props(ui.mono)}>
              Currently GitOps-managed:{" "}
              {managedRevisionsForKeyAndOwner
                .map(
                  (m) =>
                    `v${m.majorVersion}.${m.minorVersion} (${m.ownerTenantId ? m.ownerTenantId.slice(0, 8) : "provider"})`,
                )
                .join(", ")}
            </div>
          </div>
          <div {...stylex.props(ui.buttonRow)}>
            <Button
              data-autofocus="true"
              disabled={publishing}
              onClick={() => setPendingGitopsConfirm(false)}
            >
              Cancel
            </Button>
            <Button
              variant="danger"
              disabled={publishing}
              onClick={() => void executeApplyBlueprint()}
            >
              Confirm Break GitOps Lock &amp; Publish v{bpMajorVersion}.
              {bpMinorVersion}
            </Button>
          </div>
        </div>
      </ModalDialog>

      {switchDialog}
    </div>
  )
}
