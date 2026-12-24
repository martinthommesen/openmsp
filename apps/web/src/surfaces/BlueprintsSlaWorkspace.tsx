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

import { DynamicBlueprintForm } from "../components/DynamicBlueprintForm"
import {
  TenantWorkspace,
  type TenantScope,
  useTenantSwitch,
  useDraft,
} from "../components/TenantWorkspace"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import {
  K8S_NAMESPACE_JSON_SCHEMA,
  runWithResilientRpc,
} from "../runtime/openmsp_data"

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

const linkAbortSignals = (
  primary: AbortSignal,
  secondary?: AbortSignal,
): AbortSignal => {
  if (!secondary) return primary
  if (typeof AbortSignal.any === "function") {
    return AbortSignal.any([primary, secondary])
  }
  if (primary.aborted) return primary
  if (secondary.aborted) return secondary
  const ac = new AbortController()
  const onAbort = () => ac.abort()
  primary.addEventListener("abort", onAbort, { once: true })
  secondary.addEventListener("abort", onAbort, { once: true })
  return ac.signal
}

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
  page: {
    display: "flex",
    flexDirection: "column",
    minHeight: "100dvh",
  },
  main: {
    display: "flex",
    flexDirection: "column",
    gap: "0.875rem",
    padding: "0.875rem 1rem",
    flex: 1,
  },
  scopeBar: {
    display: "flex",
    alignItems: "flex-end",
    justifyContent: "space-between",
    gap: "0.75rem",
    flexWrap: "wrap",
    padding: "0.625rem 0.875rem",
    backgroundColor: tokens.bgSurface,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    borderRadius: tokens.radiusMd,
  },
  scopeSelectWrap: {
    minWidth: "16rem",
    flex: "0 1 24rem",
  },
  twoCol: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(22rem, 1fr))",
    gap: "0.875rem",
    alignItems: "start",
  },
  card: {
    display: "flex",
    flexDirection: "column",
    gap: "0.75rem",
    padding: "0.875rem",
    backgroundColor: tokens.bgSurface,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    borderRadius: tokens.radiusMd,
  },
  cardHeader: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    flexWrap: "wrap",
    paddingBottom: "0.5rem",
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  heading: {
    margin: 0,
    fontSize: "0.875rem",
    fontWeight: 650,
  },
  listItem: {
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
    padding: "0.625rem 0.75rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
  },
  rowBetween: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  buttonRow: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.375rem",
    flexWrap: "wrap",
  },
  inlineGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(9rem, 1fr))",
    gap: "0.5rem",
  },
  dayChipsRow: {
    display: "flex",
    alignItems: "center",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  checkboxLabel: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.3125rem",
    fontSize: "0.75rem",
    color: tokens.textPrimary,
  },
  fieldLabel: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
  },
  input: {
    boxSizing: "border-box",
    width: "100%",
    minHeight: "2.0625rem",
    paddingBlock: "0.3125rem",
    paddingInline: "0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
    color: tokens.textPrimary,
    fontFamily: tokens.fontSans,
    fontSize: "0.8125rem",
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  codeArea: {
    boxSizing: "border-box",
    width: "100%",
    minHeight: "5.5rem",
    padding: "0.5rem 0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
    color: tokens.textPrimary,
    fontFamily: tokens.fontMono,
    fontSize: "0.75rem",
    resize: "vertical",
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  formStack: {
    display: "flex",
    flexDirection: "column",
    gap: "0.625rem",
  },
  mono: {
    fontFamily: tokens.fontMono,
    fontSize: "0.75rem",
    color: tokens.textSecondary,
    wordBreak: "break-all",
  },
  metaText: {
    margin: 0,
    fontSize: "0.78125rem",
    color: tokens.textSecondary,
  },
  errorText: {
    margin: 0,
    fontSize: "0.75rem",
    color: tokens.criticalText,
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
  const { activeTenantId, isAggregateScope } = props.scope
  const queryClient = useQueryClient()
  const { persona, authorizedTenants } = useShellContext()
  const isMsp = persona.role === "msp_operator"
  const canManageTenantCatalog = isMsp || persona.role === "client_admin"

  const tabPrefix = useId()
  const targetTenantSelectId = useId()
  const bpRevisionSelectId = useId()
  const bpOwnerScopeId = useId()
  const bpKeyId = useId()
  const bpMajorId = useId()
  const bpMinorId = useId()
  const bpTitleId = useId()
  const bpDescId = useId()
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
  const changeEditor = (patch: Partial<typeof editor>) => {
    setEditor((current) => ({ ...current, ...patch }))
  }
  const [breakGitopsLock, setBreakGitopsLock] = useState(false)
  const [pendingGitopsConfirm, setPendingGitopsConfirm] = useState(false)

  const [overridePatch, setOverridePatch] = useState(
    '{"properties":{"cpu_quota_cores":{"type":"integer","minimum":2,"maximum":24}}}',
  )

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
            { signal: linkAbortSignals(rpcSignal, querySignal) },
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
            { signal: linkAbortSignals(rpcSignal, querySignal) },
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
            { signal: linkAbortSignals(rpcSignal, querySignal) },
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
            { signal: linkAbortSignals(rpcSignal, querySignal) },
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
            { signal: linkAbortSignals(rpcSignal, querySignal) },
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
            { signal: linkAbortSignals(rpcSignal, querySignal) },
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
    if (!bpKey.trim() || !bpTitle.trim()) return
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
      const res = await runWithResilientRpc(
        "CatalogService.ApplyBlueprint",
        (c, signal) =>
          c.catalog.applyBlueprint(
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
            { signal },
          ),
      )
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
        queryClient.invalidateQueries({ queryKey: ["studio-catalog"] }),
        queryClient.invalidateQueries({ queryKey: ["studio-all-blueprints"] }),
        queryClient.invalidateQueries({ queryKey: ["portal-catalog"] }),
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
    if (!activeTenantId || !previewBp) return
    try {
      await runWithResilientRpc(
        "CatalogService.ApplyTenantBlueprintOverride",
        (c, signal) =>
          c.catalog.applyTenantBlueprintOverride(
            {
              tenantId: activeTenantId,
              blueprintKey: previewBp.key,
              compatibleMajorVersion: previewBp.majorVersion,
              schemaSubtypePatchJson: overridePatch,
              autonomyCap: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
              enabled: true,
            },
            { signal },
          ),
      )
      overrideDraft.saved()
      setStatusMsg(`Applied Layer-2 tenant override for ${previewBp.key}`)
      setBanner({
        tone: "healthy",
        message: `Applied Layer-2 subtype narrowing override on ${previewBp.key}@v${previewBp.majorVersion} for ${tenantNameById(activeTenantId)}.`,
      })
      await queryClient.invalidateQueries({ queryKey: ["studio-catalog"] })
      await queryClient.invalidateQueries({ queryKey: ["studio-overrides"] })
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
      await runWithResilientRpc(
        "CatalogService.UpsertBusinessCalendar",
        (c, signal) =>
          c.catalog.upsertBusinessCalendar(
            {
              tenantId: activeTenantId,
              name: calName.trim(),
              ianaTimezone: calTz.trim(),
              weeklyWindowsJson: serializedWindows,
              holidayIsoDates: holidays,
            },
            { signal },
          ),
      )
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
      await runWithResilientRpc("CatalogService.UpsertSlaPolicy", (c, signal) =>
        c.catalog.upsertSlaPolicy(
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
          { signal },
        ),
      )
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
      await runWithResilientRpc(
        "CatalogService.UpsertMaintenanceWindow",
        (c, signal) =>
          c.catalog.upsertMaintenanceWindow(
            {
              tenantId: activeTenantId,
              title: maintTitle.trim(),
              windowKind: maintWindowKind,
              affectedSidUris: [maintUri.trim()],
              startsAt: timestampFromDate(startDate),
              endsAt: timestampFromDate(endDate),
            },
            { signal },
          ),
      )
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
    <div {...stylex.props(styles.page)}>
      <LiveStatusRegion message={statusMsg} />
      <OperatorShellHeader
        onTenantChange={requestHeaderTenantChange}
        onBannerMessage={(msg) => setBanner(msg)}
      />

      <main {...stylex.props(styles.main)}>
        {banner ? (
          <InlineAlert
            tone={banner.tone}
            message={banner.message}
            onDismiss={() => setBanner(null)}
          />
        ) : null}

        <section
          aria-label="Target tenant scope"
          {...stylex.props(styles.scopeBar)}
        >
          <div {...stylex.props(styles.scopeSelectWrap)}>
            <label
              htmlFor={targetTenantSelectId}
              {...stylex.props(styles.fieldLabel)}
            >
              <span>Target Tenant</span>
              <select
                id={targetTenantSelectId}
                value={activeTenantId}
                disabled={Boolean(persona.boundTenantId)}
                onChange={(e) => requestTargetTenantChange(e.target.value)}
                {...stylex.props(styles.input)}
              >
                {isAggregateScope ? (
                  <option value="">
                    Select target tenant (aggregate view is read-only)
                  </option>
                ) : null}
                {authorizedTenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.displayName} ({t.id.slice(0, 8)})
                  </option>
                ))}
              </select>
            </label>
          </div>
          <StatusBadge tone={activeTenantId ? "healthy" : "warning"}>
            {activeTenantId
              ? `Scoped: ${tenantNameById(activeTenantId)}`
              : "Aggregate Read-Only"}
          </StatusBadge>
        </section>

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
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.heading)}>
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
                <div key={bp.id} {...stylex.props(styles.listItem)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>{bp.title}</strong>
                    <div {...stylex.props(styles.buttonRow)}>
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
                          aria-label={`Load Revision ${bp.key} v${bp.majorVersion}.${bp.minorVersion} Into Editor`}
                          onClick={() => loadBlueprintRevisionIntoEditor(bp)}
                        >
                          Edit Revision
                        </Button>
                      ) : null}
                    </div>
                  </div>
                  <span {...stylex.props(styles.mono)}>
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
                  <div {...stylex.props(styles.cardHeader)}>
                    <h3 {...stylex.props(styles.heading)}>
                      Live Dynamic Form: {previewBp.title}
                    </h3>
                  </div>
                  <DynamicBlueprintForm
                    blueprintKey={previewBp.key}
                    jsonSchema={
                      previewBp.jsonSchema || K8S_NAMESPACE_JSON_SCHEMA
                    }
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
              <section {...stylex.props(styles.card)}>
                <div {...stylex.props(styles.cardHeader)}>
                  <h2 {...stylex.props(styles.heading)}>
                    {isMsp
                      ? "Publish Layer-1 Blueprint & Layer-2 Override"
                      : "Layer-2 Tenant Blueprint Override"}
                  </h2>
                </div>

                {isMsp ? (
                  <form
                    onChange={blueprintDraft.edit}
                    onSubmit={handleApplyBlueprintSubmit}
                    {...stylex.props(styles.formStack)}
                  >
                    <label
                      htmlFor={bpRevisionSelectId}
                      {...stylex.props(styles.fieldLabel)}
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
                        {...stylex.props(styles.input)}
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

                    <div {...stylex.props(styles.inlineGrid)}>
                      <label
                        htmlFor={bpOwnerScopeId}
                        {...stylex.props(styles.fieldLabel)}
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
                          {...stylex.props(styles.input)}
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

                      <label
                        htmlFor={bpMajorId}
                        {...stylex.props(styles.fieldLabel)}
                      >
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
                          {...stylex.props(styles.input)}
                        />
                      </label>

                      <label
                        htmlFor={bpMinorId}
                        {...stylex.props(styles.fieldLabel)}
                      >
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
                          {...stylex.props(styles.input)}
                        />
                      </label>
                    </div>
                    <p
                      id={bpMinorId + "-hint"}
                      {...stylex.props(styles.metaText)}
                    >
                      Choose a new minor version to change published content.
                      Unlocking GitOps keeps published revisions intact.
                    </p>

                    <label
                      htmlFor={bpKeyId}
                      {...stylex.props(styles.fieldLabel)}
                    >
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
                        {...stylex.props(styles.input)}
                      />
                    </label>

                    <label
                      htmlFor={bpTitleId}
                      {...stylex.props(styles.fieldLabel)}
                    >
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
                        {...stylex.props(styles.input)}
                      />
                    </label>

                    <label
                      htmlFor={bpDescId}
                      {...stylex.props(styles.fieldLabel)}
                    >
                      <span>Description</span>
                      <input
                        id={bpDescId}
                        type="text"
                        value={bpDescription}
                        onChange={(e) => {
                          changeEditor({ bpDescription: e.target.value })
                        }}
                        {...stylex.props(styles.input)}
                      />
                    </label>

                    <label
                      htmlFor={bpSchemaId}
                      {...stylex.props(styles.fieldLabel)}
                    >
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
                        {...stylex.props(styles.codeArea)}
                      />
                    </label>

                    <label
                      htmlFor={bpLayoutId}
                      {...stylex.props(styles.fieldLabel)}
                    >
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
                        {...stylex.props(styles.codeArea)}
                      />
                    </label>

                    <div {...stylex.props(styles.inlineGrid)}>
                      <label
                        htmlFor={bpCelId}
                        {...stylex.props(styles.fieldLabel)}
                      >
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
                          {...stylex.props(styles.input)}
                        />
                      </label>

                      <label
                        htmlFor={bpTeamRoutingId}
                        {...stylex.props(styles.fieldLabel)}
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
                          {...stylex.props(styles.input)}
                        />
                      </label>
                    </div>

                    <label
                      htmlFor={bpAutonomyId}
                      {...stylex.props(styles.fieldLabel)}
                    >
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
                        {...stylex.props(styles.input)}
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
                      <div {...stylex.props(styles.listItem)}>
                        <p {...stylex.props(styles.metaText)}>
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
                          <p {...stylex.props(styles.errorText)}>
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
                          !bpKey.trim() ||
                          !bpTitle.trim() ||
                          (Boolean(bpOwnerTenantId) &&
                            bpOwnerTenantId !== activeTenantId)
                        }
                      >
                        Publish Layer-1 Blueprint
                      </Button>
                    </div>
                  </form>
                ) : null}

                <form
                  onChange={overrideDraft.edit}
                  onSubmit={handleApplyOverride}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={ovPatchId}
                    {...stylex.props(styles.fieldLabel)}
                  >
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
                      value={overridePatch}
                      onChange={(e) => {
                        setOverridePatch(e.target.value)
                      }}
                      {...stylex.props(styles.codeArea)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      disabled={!activeTenantId || !previewBp}
                    >
                      Apply Tenant Override
                    </Button>
                  </div>
                </form>
              </section>
            ) : null}
          </div>
        </TabPanel>

        <TabPanel idPrefix={tabPrefix} tabId="calendars" activeTab={activeTab}>
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <h2 {...stylex.props(styles.heading)}>Business Calendars</h2>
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
                <p {...stylex.props(styles.metaText)}>
                  Select a Target Tenant to inspect business calendars.
                </p>
              ) : calendars.length === 0 && !calendarsQuery.isLoading ? (
                <p {...stylex.props(styles.metaText)}>
                  No business calendars configured for this tenant.
                </p>
              ) : null}
              {calendars.map((cal) => (
                <div key={cal.id} {...stylex.props(styles.listItem)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>{cal.name}</strong>
                    <StatusBadge tone="neutral">{cal.ianaTimezone}</StatusBadge>
                  </div>
                  <span {...stylex.props(styles.mono)}>
                    {cal.weeklyWindowsJson}
                  </span>
                </div>
              ))}
            </section>
            {canManageTenantCatalog ? (
              <section {...stylex.props(styles.card)}>
                <h2 {...stylex.props(styles.heading)}>
                  Create Business Calendar
                </h2>
                <form
                  onChange={calendarDraft.edit}
                  onSubmit={handleCreateCalendar}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={calNameId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Calendar Name</span>
                    <input
                      id={calNameId}
                      type="text"
                      required
                      value={calName}
                      onChange={(e) => {
                        setCalName(e.target.value)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label htmlFor={calTzId} {...stylex.props(styles.fieldLabel)}>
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
                      {...stylex.props(styles.input)}
                    />
                  </label>

                  <div {...stylex.props(styles.formStack)}>
                    <div {...stylex.props(styles.rowBetween)}>
                      <span {...stylex.props(styles.fieldLabel)}>
                        Weekly Operating Windows (ISO Days 1-7, HH:MM)
                      </span>
                      <Button compact onClick={handleAddCalendarWindow}>
                        Add Weekly Window
                      </Button>
                    </div>
                    {calWindows.map((win, idx) => (
                      <div key={win.id} {...stylex.props(styles.listItem)}>
                        <div {...stylex.props(styles.rowBetween)}>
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
                        <div {...stylex.props(styles.dayChipsRow)}>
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
                        <div {...stylex.props(styles.inlineGrid)}>
                          <label {...stylex.props(styles.fieldLabel)}>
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
                              {...stylex.props(styles.input)}
                            />
                          </label>
                          <label {...stylex.props(styles.fieldLabel)}>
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
                              {...stylex.props(styles.input)}
                            />
                          </label>
                        </div>
                      </div>
                    ))}
                  </div>

                  <label
                    htmlFor={calHolidaysId}
                    {...stylex.props(styles.fieldLabel)}
                  >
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
                      {...stylex.props(styles.input)}
                    />
                  </label>

                  {calendarWindowsValidationError ? (
                    <p {...stylex.props(styles.errorText)}>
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
                </form>
              </section>
            ) : null}
          </div>
        </TabPanel>

        <TabPanel idPrefix={tabPrefix} tabId="sla" activeTab={activeTab}>
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <h2 {...stylex.props(styles.heading)}>TMF651 SLA Policies</h2>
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
                <p {...stylex.props(styles.metaText)}>
                  Select a Target Tenant to inspect SLA policies.
                </p>
              ) : slaPolicies.length === 0 && !slaQuery.isLoading ? (
                <p {...stylex.props(styles.metaText)}>
                  No SLA policies configured for this tenant.
                </p>
              ) : null}
              {slaPolicies.map((pol) => (
                <div key={pol.id} {...stylex.props(styles.listItem)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>{pol.name}</strong>
                    <StatusBadge tone="accent">{pol.tierCode}</StatusBadge>
                  </div>
                  <span {...stylex.props(styles.mono)}>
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
              <section {...stylex.props(styles.card)}>
                <h2 {...stylex.props(styles.heading)}>Create SLA Policy</h2>
                <form
                  onChange={slaDraft.edit}
                  onSubmit={handleCreateSla}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={slaNameId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Policy Name</span>
                    <input
                      id={slaNameId}
                      type="text"
                      required
                      value={slaName}
                      onChange={(e) => {
                        setSlaName(e.target.value)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={slaCalendarId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Business Calendar</span>
                    <select
                      id={slaCalendarId}
                      value={slaSelectedCalendarId}
                      onChange={(e) => {
                        setSlaSelectedCalendarId(e.target.value)
                      }}
                      {...stylex.props(styles.input)}
                    >
                      <option value="">None (24x7 continuous SLA clock)</option>
                      {calendars.map((cal) => (
                        <option key={cal.id} value={cal.id}>
                          {cal.name} ({cal.ianaTimezone})
                        </option>
                      ))}
                    </select>
                  </label>
                  <label
                    htmlFor={slaTierId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>SLA Tier</span>
                    <select
                      id={slaTierId}
                      value={slaTier}
                      onChange={(e) => {
                        setSlaTier(e.target.value as SlaTierCode)
                      }}
                      {...stylex.props(styles.input)}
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
                </form>
              </section>
            ) : null}
          </div>
        </TabPanel>

        <TabPanel
          idPrefix={tabPrefix}
          tabId="maintenance"
          activeTab={activeTab}
        >
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <h2 {...stylex.props(styles.heading)}>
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
                <p {...stylex.props(styles.metaText)}>
                  Select a Target Tenant to inspect maintenance windows.
                </p>
              ) : maintWindows.length === 0 && !maintQuery.isLoading ? (
                <p {...stylex.props(styles.metaText)}>
                  No maintenance windows scheduled for this tenant.
                </p>
              ) : null}
              {maintWindows.map((win) => (
                <div key={win.id} {...stylex.props(styles.listItem)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>{win.title}</strong>
                    <StatusBadge tone="warning">{win.windowKind}</StatusBadge>
                  </div>
                  <span {...stylex.props(styles.mono)}>
                    {win.affectedSidUris.join(", ")} |{" "}
                    {win.icalRrule || "One-off"}
                  </span>
                </div>
              ))}
            </section>
            {canManageTenantCatalog ? (
              <section {...stylex.props(styles.card)}>
                <h2 {...stylex.props(styles.heading)}>
                  Schedule Maintenance Window
                </h2>
                <form
                  onChange={maintenanceDraft.edit}
                  onSubmit={handleCreateMaint}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={maintTitleId}
                    {...stylex.props(styles.fieldLabel)}
                  >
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
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={maintKindId}
                    {...stylex.props(styles.fieldLabel)}
                  >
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
                      {...stylex.props(styles.input)}
                    >
                      <option value="maintenance_suppress_alarms">
                        Planned Maintenance (Suppress Alarms)
                      </option>
                      <option value="change_freeze">
                        Emergency / Change Freeze
                      </option>
                    </select>
                  </label>
                  <label
                    htmlFor={maintUriId}
                    {...stylex.props(styles.fieldLabel)}
                  >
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
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div {...stylex.props(styles.inlineGrid)}>
                    <label
                      htmlFor={maintStartsAtId}
                      {...stylex.props(styles.fieldLabel)}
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
                        {...stylex.props(styles.input)}
                      />
                    </label>
                    <label
                      htmlFor={maintEndsAtId}
                      {...stylex.props(styles.fieldLabel)}
                    >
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
                        {...stylex.props(styles.input)}
                      />
                    </label>
                  </div>
                  {maintenanceTimeError ? (
                    <p {...stylex.props(styles.errorText)}>
                      {maintenanceTimeError}
                    </p>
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
                </form>
              </section>
            ) : null}
          </div>
        </TabPanel>
      </main>

      <ModalDialog
        open={pendingGitopsConfirm}
        onClose={() => setPendingGitopsConfirm(false)}
        title="Confirm GitOps Drift Lock Override"
        allowBackdropDismiss={false}
      >
        <div {...stylex.props(styles.formStack)}>
          <p {...stylex.props(styles.metaText)}>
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
          <div {...stylex.props(styles.listItem)}>
            <strong>Affected Managed Revisions</strong>
            <div {...stylex.props(styles.mono)}>
              Target Major: v{bpMajorVersion} (publishing v{bpMajorVersion}.
              {bpMinorVersion})
            </div>
            <div {...stylex.props(styles.mono)}>
              Currently GitOps-managed:{" "}
              {managedRevisionsForKeyAndOwner
                .map(
                  (m) =>
                    `v${m.majorVersion}.${m.minorVersion} (${m.ownerTenantId ? m.ownerTenantId.slice(0, 8) : "provider"})`,
                )
                .join(", ")}
            </div>
          </div>
          <div {...stylex.props(styles.buttonRow)}>
            <Button
              data-autofocus="true"
              onClick={() => setPendingGitopsConfirm(false)}
            >
              Cancel
            </Button>
            <Button
              variant="danger"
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
