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
import React, { useEffect, useId, useMemo, useRef, useState } from "react"

import { DynamicBlueprintForm } from "../components/DynamicBlueprintForm"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import {
  K8S_NAMESPACE_FORM_LAYOUT,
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

const ISO_WEEKDAYS: ReadonlyArray<{ readonly iso: number; readonly label: string }> = [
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

const defaultMaintenanceRange = (): { readonly start: string; readonly end: string } => {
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

export function BlueprintsSlaWorkspace() {
  const queryClient = useQueryClient()
  const { persona, selectedTenantId, setSelectedTenantId, authorizedTenants } =
    useShellContext()
  const isMsp = persona.role === "msp_operator"
  const canManageTenantCatalog = isMsp || persona.role === "client_admin"

  const isAggregateScope =
    selectedTenantId === "ALL" && !persona.boundTenantId
  const [explicitTargetTenantId, setExplicitTargetTenantId] = useState("")
  const [pendingTenantSwitch, setPendingTenantSwitch] = useState<string | null>(
    null,
  )

  const activeTenantId = useMemo(() => {
    if (persona.boundTenantId) return persona.boundTenantId
    if (!isAggregateScope) {
      if (
        authorizedTenants.length === 0 ||
        authorizedTenants.some((t) => t.id === selectedTenantId)
      ) {
        return selectedTenantId
      }
      return ""
    }
    if (
      explicitTargetTenantId &&
      authorizedTenants.some((t) => t.id === explicitTargetTenantId)
    ) {
      return explicitTargetTenantId
    }
    return ""
  }, [
    persona.boundTenantId,
    isAggregateScope,
    authorizedTenants,
    selectedTenantId,
    explicitTargetTenantId,
  ])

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

  // Blueprint editor state (W30: tracks exact ownerTenantId, major, minor, layout, routing, autonomy, CEL)
  const [selectedRevisionId, setSelectedRevisionId] = useState("")
  const [bpOwnerTenantId, setBpOwnerTenantId] = useState("")
  const [bpKey, setBpKey] = useState("redis.cache.provision")
  const [bpMajorVersion, setBpMajorVersion] = useState(1)
  const [bpMinorVersion, setBpMinorVersion] = useState(0)
  const [bpKind, setBpKind] = useState<BlueprintKind>(BlueprintKind.CATALOG_SPEC)
  const [bpStatus, setBpStatus] = useState<BlueprintStatus>(
    BlueprintStatus.PUBLISHED,
  )
  const [bpTitle, setBpTitle] = useState("Provision Managed Valkey Cluster")
  const [bpDescription, setBpDescription] = useState(
    "Declarative catalog blueprint redis.cache.provision",
  )
  const [bpSchema, setBpSchema] = useState(K8S_NAMESPACE_JSON_SCHEMA)
  const [bpFormLayoutJson, setBpFormLayoutJson] = useState(
    K8S_NAMESPACE_FORM_LAYOUT,
  )
  const [bpUiVisibilityCel, setBpUiVisibilityCel] = useState("true")
  const [bpPriorityCel, setBpPriorityCel] = useState(
    'custom_fields.environment == "production" ? 2 : 3',
  )
  const [bpTeamRoutingCel, setBpTeamRoutingCel] = useState('"platform-k8s"')
  const [bpTransitionGuardCel, setBpTransitionGuardCel] = useState("true")
  const [bpFulfillmentWorkflow, setBpFulfillmentWorkflow] = useState("")
  const [bpMaxAutonomyTier, setBpMaxAutonomyTier] = useState<AutonomyTier>(
    AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
  )
  const [breakGitopsLock, setBreakGitopsLock] = useState(false)
  const [pendingGitopsConfirm, setPendingGitopsConfirm] = useState(false)

  const [overridePatch, setOverridePatch] = useState(
    '{"properties":{"cpu_quota_cores":{"type":"integer","minimum":2,"maximum":24}}}',
  )

  // W09: Business Calendar typed weekly windows state
  const [calName, setCalName] = useState("Nordic Weekday Operations")
  const [calTz, setCalTz] = useState("Europe/Oslo")
  const [calWindows, setCalWindows] = useState<ReadonlyArray<WeeklyWindowDraft>>(
    DEFAULT_WEEKLY_WINDOWS,
  )
  const [calHolidaysText, setCalHolidaysText] = useState("2026-05-17")

  // W09: SLA Policy explicit calendar selector & 4 SQL-valid tiers
  const [slaName, setSlaName] = useState("Gold Managed Platform SLA")
  const [slaSelectedCalendarId, setSlaSelectedCalendarId] = useState("")
  const [slaTier, setSlaTier] = useState<SlaTierCode>("gold")

  // W09: Maintenance Window SQL-valid kinds + explicit start/end timestamps
  const [maintTitle, setMaintTitle] = useState(
    "Quarterly Istio Mesh mTLS Root Rotation",
  )
  const [maintWindowKind, setMaintWindowKind] =
    useState<MaintenanceWindowKind>("maintenance_suppress_alarms")
  const [maintUri, setMaintUri] = useState(
    "sid:rfs:fjordbank:payment-gateway",
  )
  const [maintStartsAt, setMaintStartsAt] = useState(initialMaint.start)
  const [maintEndsAt, setMaintEndsAt] = useState(initialMaint.end)

  const [formDirty, setFormDirty] = useState(false)
  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "warning" | "error" | "healthy"
    readonly message: string
  } | null>(null)

  const resetTenantDrafts = () => {
    setOverridePatch(
      '{"properties":{"cpu_quota_cores":{"type":"integer","minimum":2,"maximum":24}}}',
    )
    setCalName("Nordic Weekday Operations")
    setCalTz("Europe/Oslo")
    setCalWindows(DEFAULT_WEEKLY_WINDOWS)
    setCalHolidaysText("2026-05-17")
    setSlaName("Gold Managed Platform SLA")
    setSlaSelectedCalendarId("")
    setSlaTier("gold")
    const range = defaultMaintenanceRange()
    setMaintTitle("Quarterly Istio Mesh mTLS Root Rotation")
    setMaintWindowKind("maintenance_suppress_alarms")
    setMaintUri("sid:rfs:fjordbank:payment-gateway")
    setMaintStartsAt(range.start)
    setMaintEndsAt(range.end)
    setBreakGitopsLock(false)
    setPendingGitopsConfirm(false)
    setFormDirty(false)
  }

  const prevTenantRef = useRef(activeTenantId)
  const formDirtyRef = useRef(formDirty)
  formDirtyRef.current = formDirty

  useEffect(() => {
    if (prevTenantRef.current !== activeTenantId) {
      const hadPrev = prevTenantRef.current !== ""
      prevTenantRef.current = activeTenantId
      setSlaSelectedCalendarId("")
      if (hadPrev && formDirtyRef.current) {
        resetTenantDrafts()
        setBanner({
          tone: "warning",
          message:
            "Target tenant changed. Unsaved catalog, calendar, SLA, and maintenance drafts were discarded.",
        })
      }
    }
  }, [activeTenantId])

  useEffect(() => {
    if (!isAggregateScope) {
      setExplicitTargetTenantId("")
    }
  }, [isAggregateScope])

  const requestTargetTenantChange = (nextTenantId: string) => {
    if (nextTenantId === activeTenantId) return
    if (formDirty) {
      setPendingTenantSwitch(nextTenantId)
      return
    }
    if (isAggregateScope) {
      setExplicitTargetTenantId(nextTenantId)
    } else if (nextTenantId) {
      setSelectedTenantId(nextTenantId)
    }
  }

  const confirmTargetTenantSwitch = () => {
    if (pendingTenantSwitch === null) return
    const next = pendingTenantSwitch
    setPendingTenantSwitch(null)
    resetTenantDrafts()
    if (isAggregateScope) {
      setExplicitTargetTenantId(next)
    } else if (next) {
      setSelectedTenantId(next)
    }
    setStatusMsg("Discarded drafts and switched target tenant")
  }

  const allBlueprintsQuery = useQuery({
    queryKey: ["studio-all-blueprints", persona.actorId, activeTenantId],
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
    queryKey: ["studio-catalog", persona.actorId, activeTenantId],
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
    queryKey: ["studio-overrides", persona.actorId, activeTenantId],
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
    queryKey: ["studio-calendars", persona.actorId, activeTenantId],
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
    queryKey: ["studio-sla", persona.actorId, activeTenantId],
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
    queryKey: ["studio-maint", persona.actorId, activeTenantId],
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
    return Array.from(map.values()).sort((a, b) => {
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
    allBlueprintsQuery.data?.blueprints,
    effectiveCatalogQuery.data?.effectiveCatalogSpecs,
  ])

  const specs = activeTenantId
    ? (effectiveCatalogQuery.data?.effectiveCatalogSpecs ?? [])
    : (allBlueprintsQuery.data?.blueprints ?? []).filter(
        (b) => !b.ownerTenantId,
      )
  const previewBp =
    specs.find((s) => s.key === selectedPreviewKey) ?? specs[0]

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

  // W30: Load exact (ownerTenantId, key, majorVersion, minorVersion) into editor preserving all fields.
  const loadBlueprintRevisionIntoEditor = (bp: Blueprint) => {
    setSelectedRevisionId(blueprintRevisionId(bp))
    setBpOwnerTenantId(bp.ownerTenantId)
    setBpKey(bp.key)
    setBpMajorVersion(bp.majorVersion)
    setBpMinorVersion(bp.minorVersion)
    setBpKind(bp.kind || BlueprintKind.CATALOG_SPEC)
    setBpStatus(bp.status || BlueprintStatus.PUBLISHED)
    setBpTitle(bp.title)
    setBpDescription(bp.description)
    setBpSchema(bp.jsonSchema)
    setBpFormLayoutJson(bp.uiFormLayoutJson)
    setBpUiVisibilityCel(bp.celRules?.uiVisibilityExpr ?? "true")
    setBpPriorityCel(bp.celRules?.priorityCalcExpr ?? "")
    setBpTeamRoutingCel(bp.celRules?.teamRoutingExpr ?? "")
    setBpTransitionGuardCel(bp.celRules?.transitionGuardExpr ?? "true")
    setBpFulfillmentWorkflow(bp.fulfillmentWorkflowName ?? "")
    setBpMaxAutonomyTier(
      bp.maxAutonomyTier || AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
    )
    setBreakGitopsLock(false)
    setPendingGitopsConfirm(false)
    setFormDirty(true)
    setStatusMsg(
      `Loaded exact blueprint revision ${bp.key}@v${bp.majorVersion}.${bp.minorVersion} (${bp.ownerTenantId ? "tenant-owned" : "provider-wide"}) into editor`,
    )
  }

  const executeApplyBlueprint = async () => {
    if (bpOwnerTenantId && !activeTenantId) {
      setBanner({
        tone: "error",
        message: "Select an explicit Target Tenant before publishing a tenant-owned blueprint.",
      })
      return
    }
    const targetOwner = bpOwnerTenantId ? activeTenantId : ""
    const safeMajor = Math.max(1, Math.trunc(bpMajorVersion || 1))
    const safeMinor = Math.max(0, Math.trunc(bpMinorVersion || 0))
    try {
      const res = await runWithResilientRpc(
        "CatalogService.ApplyBlueprint",
        (c, signal) =>
          c.catalog.applyBlueprint(
            {
              ownerTenantId: targetOwner,
              key: bpKey.trim(),
              majorVersion: safeMajor,
              minorVersion: safeMinor,
              kind: bpKind,
              status: bpStatus,
              title: bpTitle.trim(),
              description:
                bpDescription.trim() ||
                `Declarative catalog blueprint ${bpKey.trim()}`,
              jsonSchema: bpSchema,
              uiFormLayoutJson: bpFormLayoutJson,
              celRules: {
                uiVisibilityExpr: bpUiVisibilityCel || "true",
                priorityCalcExpr: bpPriorityCel,
                teamRoutingExpr: bpTeamRoutingCel,
                transitionGuardExpr: bpTransitionGuardCel || "true",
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
      setFormDirty(false)
      const pubMajor = res.blueprint?.majorVersion ?? safeMajor
      const pubMinor = res.blueprint?.minorVersion ?? safeMinor
      setSelectedPreviewKey(res.blueprint?.key ?? bpKey.trim())
      const msg = `Published ${bpKey.trim()}@v${pubMajor}.${pubMinor} (${targetOwner ? tenantNameById(targetOwner) : "Provider-Wide"}).`
      setStatusMsg(msg)
      setBanner({ tone: "healthy", message: msg })
      await queryClient.invalidateQueries({ queryKey: ["studio-catalog"] })
      await queryClient.invalidateQueries({
        queryKey: ["studio-all-blueprints"],
      })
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
      setFormDirty(false)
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
    setFormDirty(true)
  }

  const handleUpdateWindowTime = (
    winId: string,
    field: "start" | "end",
    value: string,
  ) => {
    setCalWindows((prev) =>
      prev.map((w) => (w.id === winId ? { ...w, [field]: value } : w)),
    )
    setFormDirty(true)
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
    setFormDirty(true)
  }

  const handleRemoveCalendarWindow = (winId: string) => {
    setCalWindows((prev) => prev.filter((w) => w.id !== winId))
    setFormDirty(true)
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
      setFormDirty(false)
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
      await runWithResilientRpc(
        "CatalogService.UpsertSlaPolicy",
        (c, signal) =>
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
      setFormDirty(false)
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
    if (!activeTenantId || maintenanceTimeError) {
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
              icalRrule: "FREQ=MONTHLY;BYDAY=1SU",
            },
            { signal },
          ),
      )
      setFormDirty(false)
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
          err instanceof Error
            ? err.message
            : "Maintenance window save failed",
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
      <OperatorShellHeader onBannerMessage={(msg) => setBanner(msg)} />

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

        <TabPanel
          idPrefix={tabPrefix}
          tabId="blueprints"
          activeTab={activeTab}
        >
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
                        value={selectedRevisionId}
                        onChange={(e) => {
                          const nextId = e.target.value
                          setSelectedRevisionId(nextId)
                          const found = allRevisions.find(
                            (b) => blueprintRevisionId(b) === nextId,
                          )
                          if (found) {
                            loadBlueprintRevisionIntoEditor(found)
                          }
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
                          value={bpOwnerTenantId ? "tenant" : "provider"}
                          onChange={(e) => {
                            setBpOwnerTenantId(
                              e.target.value === "tenant" ? activeTenantId : "",
                            )
                            setBreakGitopsLock(false)
                            setFormDirty(true)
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
                          type="number"
                          min={1}
                          required
                          value={bpMajorVersion}
                          onChange={(e) => {
                            setBpMajorVersion(
                              Math.max(1, Number(e.target.value) || 1),
                            )
                            setFormDirty(true)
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
                          type="number"
                          min={0}
                          required
                          value={bpMinorVersion}
                          onChange={(e) => {
                            setBpMinorVersion(
                              Math.max(0, Number(e.target.value) || 0),
                            )
                            setFormDirty(true)
                          }}
                          {...stylex.props(styles.input)}
                        />
                      </label>
                    </div>

                    <label
                      htmlFor={bpKeyId}
                      {...stylex.props(styles.fieldLabel)}
                    >
                      <span>Blueprint Key</span>
                      <input
                        id={bpKeyId}
                        type="text"
                        required
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        value={bpKey}
                        onChange={(e) => {
                          const nextKey = e.target.value
                          setBpKey(nextKey)
                          setBreakGitopsLock(false)
                          setFormDirty(true)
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
                        type="text"
                        required
                        value={bpTitle}
                        onChange={(e) => {
                          setBpTitle(e.target.value)
                          setFormDirty(true)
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
                          setBpDescription(e.target.value)
                          setFormDirty(true)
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
                          setBpSchema(e.target.value)
                          setFormDirty(true)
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
                          setBpFormLayoutJson(e.target.value)
                          setFormDirty(true)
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
                            setBpPriorityCel(e.target.value)
                            setFormDirty(true)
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
                            setBpTeamRoutingCel(e.target.value)
                            setFormDirty(true)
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
                          setBpMaxAutonomyTier(
                            Number(e.target.value) as AutonomyTier,
                          )
                          setFormDirty(true)
                        }}
                        {...stylex.props(styles.input)}
                      >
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
                              .map((m) => `v${m.majorVersion}.${m.minorVersion}`)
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
                          (Boolean(bpOwnerTenantId) && !activeTenantId)
                        }
                      >
                        Publish Layer-1 Blueprint
                      </Button>
                    </div>
                  </form>
                ) : null}

                <form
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
                        setFormDirty(true)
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

        <TabPanel
          idPrefix={tabPrefix}
          tabId="calendars"
          activeTab={activeTab}
        >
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
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={calTzId}
                    {...stylex.props(styles.fieldLabel)}
                  >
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
                        setFormDirty(true)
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
                        setFormDirty(true)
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
                        setFormDirty(true)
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
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    >
                      <option value="">
                        None (24x7 continuous SLA clock)
                      </option>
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
                        setFormDirty(true)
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
                    {win.affectedSidUris.join(", ")} | {win.icalRrule}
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
                      type="text"
                      required
                      value={maintTitle}
                      onChange={(e) => {
                        setMaintTitle(e.target.value)
                        setFormDirty(true)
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
                      value={maintWindowKind}
                      onChange={(e) => {
                        setMaintWindowKind(
                          e.target.value as MaintenanceWindowKind,
                        )
                        setFormDirty(true)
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
                      type="text"
                      required
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={maintUri}
                      onChange={(e) => {
                        setMaintUri(e.target.value)
                        setFormDirty(true)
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
                        type="datetime-local"
                        required
                        value={maintStartsAt}
                        onChange={(e) => {
                          setMaintStartsAt(e.target.value)
                          setFormDirty(true)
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
                        type="datetime-local"
                        required
                        value={maintEndsAt}
                        onChange={(e) => {
                          setMaintEndsAt(e.target.value)
                          setFormDirty(true)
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
                        !activeTenantId || Boolean(maintenanceTimeError)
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

      <ModalDialog
        open={pendingTenantSwitch !== null}
        onClose={() => setPendingTenantSwitch(null)}
        title="Discard Unsaved Studio Drafts?"
        allowBackdropDismiss={false}
      >
        <p {...stylex.props(styles.metaText)}>
          You have unsaved studio form changes for{" "}
          {tenantNameById(activeTenantId)}. Switching Target Tenant to{" "}
          {tenantNameById(pendingTenantSwitch ?? "")} will discard them.
        </p>
        <div {...stylex.props(styles.buttonRow)}>
          <Button
            data-autofocus="true"
            onClick={() => setPendingTenantSwitch(null)}
          >
            Keep Editing
          </Button>
          <Button variant="danger" onClick={confirmTargetTenantSwitch}>
            Discard Drafts &amp; Switch
          </Button>
        </div>
      </ModalDialog>
    </div>
  )
}
