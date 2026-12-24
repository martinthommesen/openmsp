import { timestampFromDate } from "@bufbuild/protobuf/wkt"
import {
  type IncidentPage,
  newUuidV7,
} from "@openmsp/rpc-contracts"
import {
  Button,
  InlineAlert,
  LiveStatusRegion,
  ModalDialog,
  ResponsiveTableRegion,
  SortableTh,
  StatusBadge,
  TabBar,
  TabPanel,
  VisuallyHidden,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import React, { useEffect, useId, useMemo, useRef, useState } from "react"

import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import { runWithResilientRpc } from "../runtime/openmsp_data"

type OnCallTab = "pages" | "schedules" | "policies"
type StepTargetKind = "schedule" | "team_lead" | "subject"
type Step2TargetKind = StepTargetKind | "none"

const LIVE_POLL_INTERVAL_MS = 10_000
const MAX_TIMEOUT_MS = 2_147_000_000

const NON_RESPONDER_RELATIONS = new Set([
  "active_agent",
  "client_requester",
  "customer_requester",
  "requester",
  "compliance_auditor",
  "client_approver",
  "client_lockbox_approver",
])

const EXPLICIT_RESPONDER_RELATIONS = new Set([
  "msp_operator",
  "msp_lead",
  "client_admin",
  "client_operator",
  "client_it_staff",
  "oncall_responder",
  "team_member",
  "team_lead",
])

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

const protoTimestampToMs = (
  ts?: { readonly seconds: bigint; readonly nanos: number } | null,
): number | null => {
  if (!ts) return null
  const ms = Number(ts.seconds) * 1000 + Math.floor(ts.nanos / 1_000_000)
  return Number.isFinite(ms) && ms > 0 ? ms : null
}

const formatTimestampInZone = (ms: number, ianaTz: string): string => {
  const date = new Date(ms)
  try {
    return new Intl.DateTimeFormat("en-GB", {
      timeZone: ianaTz || "UTC",
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      timeZoneName: "short",
    }).format(date)
  } catch {
    return date.toISOString()
  }
}

const computeNextHandoffPreviewMs = (
  handoffHourLocal: number,
  intervalHours: number,
): number => {
  const now = new Date()
  const safeHour = Math.max(0, Math.min(23, Math.trunc(handoffHourLocal || 0)))
  const safeInterval = Math.max(
    1,
    Math.min(8760, Math.trunc(intervalHours || 168)),
  )
  const candidate = new Date(now.getTime())
  candidate.setMinutes(0, 0, 0)
  candidate.setHours(safeHour)
  if (candidate.getTime() <= now.getTime()) {
    return candidate.getTime() + safeInterval * 3600 * 1000
  }
  return candidate.getTime()
}

const describeTriggerOutcome = (
  page: IncidentPage | undefined,
  fallbackSummary: string,
): { readonly tone: "healthy" | "warning" | "error" | "info"; readonly message: string } => {
  if (!page) {
    return {
      tone: "error",
      message: "Trigger RPC completed without returning a page record. Refresh to verify state.",
    }
  }
  const summary = page.summary || fallbackSummary
  const status = (page.status || "").trim().toUpperCase()
  const delivery = (page.deliveryStatus || "").trim().toUpperCase()
  const cycleText =
    page.currentCycle && page.currentCycle > 0
      ? `cycle ${page.currentCycle}, `
      : ""

  if (status === "RESOLVED") {
    return {
      tone: "info",
      message: `Incident page "${summary}" is already resolved (${status}).`,
    }
  }
  if (delivery === "DELIVERED") {
    return {
      tone: "healthy",
      message: `Incident page "${summary}" is ${status} (${cycleText}step L${page.currentStep}): notification delivery confirmed.`,
    }
  }
  if (delivery === "FAILED" || delivery === "DELIVERY_FAILED") {
    return {
      tone: "error",
      message: `Page saved (${status}) for "${summary}", but notification delivery failed and is retrying via outbox.`,
    }
  }
  if (delivery === "SKIPPED") {
    return {
      tone: "warning",
      message: `Page saved (${status}) for "${summary}", notification delivery skipped.`,
    }
  }
  return {
    tone: "warning",
    message: `Page saved (${status}) for "${summary}", delivery pending confirmation (${delivery || "PENDING"}).`,
  }
}

const describeAckOrResolveOutcome = (
  page: IncidentPage | undefined,
  requestedResolve: boolean,
  fallbackId: string,
): { readonly tone: "healthy" | "warning" | "info"; readonly message: string } => {
  const label = page?.summary || fallbackId
  const returnedStatus = (page?.status || "").trim().toUpperCase()

  if (!requestedResolve && returnedStatus === "RESOLVED") {
    return {
      tone: "info",
      message: `Page "${label}" is already resolved; no acknowledgement signal was needed.`,
    }
  }
  if (returnedStatus === "RESOLVED") {
    return {
      tone: "healthy",
      message: `Incident page "${label}" is now RESOLVED.`,
    }
  }
  if (returnedStatus === "ACKNOWLEDGED") {
    return {
      tone: "healthy",
      message: `Incident page "${label}" is now ACKNOWLEDGED (step L${page?.currentStep ?? 1}).`,
    }
  }
  return {
    tone: "warning",
    message: `Incident page "${label}" status is ${returnedStatus || "UNKNOWN"}.`,
  }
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
  subHeading: {
    margin: 0,
    fontSize: "0.8125rem",
    fontWeight: 600,
  },
  table: {
    width: "100%",
    borderCollapse: "collapse",
  },
  tr: {
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  td: {
    paddingBlock: "0.4375rem",
    paddingInline: "0.75rem",
    fontSize: "0.78125rem",
    fontVariantNumeric: "tabular-nums",
    verticalAlign: "middle",
  },
  itemRow: {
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
  inlineAddRow: {
    display: "flex",
    alignItems: "flex-end",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  flexGrow: {
    flex: "1 1 12rem",
  },
  fieldLabel: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
  },
  checkboxLabel: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.5rem",
    fontSize: "0.78125rem",
    color: tokens.textPrimary,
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
  formStack: {
    display: "flex",
    flexDirection: "column",
    gap: "0.625rem",
  },
  orderedList: {
    margin: 0,
    paddingLeft: "1.125rem",
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
  },
  mono: {
    fontFamily: tokens.fontMono,
    fontSize: "0.725rem",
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

export function OnCallWorkspace(props: { readonly initialTab?: OnCallTab }) {
  const queryClient = useQueryClient()
  const { persona, selectedTenantId, setSelectedTenantId, authorizedTenants } =
    useShellContext()
  const canManageOnCall =
    persona.role === "msp_operator" ||
    persona.role === "client_admin" ||
    persona.role === "client_it_staff"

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
  const pagesTableCaptionId = useId()
  const pageSummaryId = useId()
  const pagePolicySelectId = useId()
  const schedTeamSelectId = useId()
  const schedNameId = useId()
  const schedTzId = useId()
  const schedIntervalId = useId()
  const schedHandoffId = useId()
  const primaryAddSelectId = useId()
  const secondaryAddSelectId = useId()
  const ovScheduleSelectId = useId()
  const ovResponderSelectId = useId()
  const ovHoursId = useId()
  const ovReasonId = useId()
  const polTeamSelectId = useId()
  const polNameId = useId()
  const polStep1KindId = useId()
  const polStep1TargetId = useId()
  const polStep1DelayId = useId()
  const polStep2KindId = useId()
  const polStep2TargetId = useId()
  const polDelayId = useId()
  const polFinalTimeoutId = useId()
  const polRepeatCyclesId = useId()
  const polMaxPrioId = useId()
  const polSlaWarnId = useId()

  const [activeTab, setActiveTab] = useState<OnCallTab>(
    props.initialTab ?? "pages",
  )
  const [pageSummary, setPageSummary] = useState(
    "Database replica lag exceeded 30s in eu-north-1",
  )
  const [selectedPolicyId, setSelectedPolicyId] = useState("")
  const [isTriggeringPage, setIsTriggeringPage] = useState(false)
  const [pendingPageActionIds, setPendingPageActionIds] = useState<
    ReadonlySet<string>
  >(new Set())

  const [schedTeamId, setSchedTeamId] = useState("")
  const [schedName, setSchedName] = useState("Platform Kubernetes 24x7")
  const [schedTz, setSchedTz] = useState("Europe/Oslo")
  const [schedIntervalHours, setSchedIntervalHours] = useState(168)
  const [schedHandoffHour, setSchedHandoffHour] = useState(9)
  // W24: Explicit independent per-layer participant selection and ordering
  const [primaryLayerIds, setPrimaryLayerIds] = useState<ReadonlyArray<string>>(
    [],
  )
  const [secondaryLayerIds, setSecondaryLayerIds] = useState<
    ReadonlyArray<string>
  >([])
  const [primaryCandidateId, setPrimaryCandidateId] = useState("")
  const [secondaryCandidateId, setSecondaryCandidateId] = useState("")

  const [ovScheduleId, setOvScheduleId] = useState("")
  const [ovResponderId, setOvResponderId] = useState<string>("")
  const [ovDurationHours, setOvDurationHours] = useState(4)
  const [ovReason, setOvReason] = useState("Planned shift swap coverage")

  // W25: Team-scoped escalation policy builder with explicit step targets + finalStepTimeoutSeconds
  const [polTeamId, setPolTeamId] = useState("")
  const [polName, setPolName] = useState("Platform K8s P1/P2 Policy")
  const [polStep1Kind, setPolStep1Kind] = useState<StepTargetKind>("schedule")
  const [polStep1ScheduleId, setPolStep1ScheduleId] = useState("")
  const [polStep1SubjectId, setPolStep1SubjectId] = useState("")
  const [polStep1DelaySecs, setPolStep1DelaySecs] = useState(0)
  const [polStep2Kind, setPolStep2Kind] =
    useState<Step2TargetKind>("team_lead")
  const [polStep2ScheduleId, setPolStep2ScheduleId] = useState("")
  const [polStep2SubjectId, setPolStep2SubjectId] = useState("")
  const [polStep2DelaySecs, setPolStep2DelaySecs] = useState(300)
  const [polFinalStepTimeoutSecs, setPolFinalStepTimeoutSecs] = useState(300)
  const [polRepeatCycles, setPolRepeatCycles] = useState(2)
  const [polAutoMaxPriority, setPolAutoMaxPriority] = useState(2)
  const [polTriggerOnSlaWarning, setPolTriggerOnSlaWarning] = useState(true)

  const [formDirty, setFormDirty] = useState(false)
  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "warning" | "error" | "healthy"
    readonly message: string
  } | null>(null)

  // W27: Synchronous lock + deterministic per-attempt idempotency key
  const triggerInFlightRef = useRef(false)
  const manualPageIdempotencyKeyRef = useRef<string>("")

  const resetFormDrafts = () => {
    setSelectedPolicyId("")
    setSchedTeamId("")
    setPrimaryLayerIds([])
    setSecondaryLayerIds([])
    setPrimaryCandidateId("")
    setSecondaryCandidateId("")
    setOvScheduleId("")
    setOvResponderId("")
    setPolTeamId("")
    setPolStep1ScheduleId("")
    setPolStep1SubjectId("")
    setPolStep2ScheduleId("")
    setPolStep2SubjectId("")
    manualPageIdempotencyKeyRef.current = ""
    setFormDirty(false)
  }

  const prevTenantRef = useRef(activeTenantId)
  const formDirtyRef = useRef(formDirty)
  formDirtyRef.current = formDirty

  useEffect(() => {
    if (prevTenantRef.current !== activeTenantId) {
      const hadPrev = prevTenantRef.current !== ""
      prevTenantRef.current = activeTenantId
      const hadDirty = formDirtyRef.current
      resetFormDrafts()
      if (hadPrev && hadDirty) {
        setBanner({
          tone: "warning",
          message:
            "Target tenant changed. Unsaved on-call schedule, override, and escalation policy drafts were discarded.",
        })
      }
    }
  }, [activeTenantId])

  useEffect(() => {
    if (!isAggregateScope) {
      setExplicitTargetTenantId("")
    }
  }, [isAggregateScope])

  // Reset per-attempt idempotency key when operator changes manual page intent.
  useEffect(() => {
    manualPageIdempotencyKeyRef.current = ""
  }, [activeTenantId, selectedPolicyId, pageSummary])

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
    resetFormDrafts()
    if (isAggregateScope) {
      setExplicitTargetTenantId(next)
    } else if (next) {
      setSelectedTenantId(next)
    }
    setStatusMsg("Discarded on-call drafts and switched target tenant")
  }

  const teamsQuery = useQuery({
    queryKey: ["oncall-teams", persona.actorId, activeTenantId],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "PartyService.ListTeams",
        (c, rpcSignal) =>
          c.party.listTeams(
            { tenantId: activeTenantId },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const partyRolesQuery = useQuery({
    queryKey: ["oncall-party-roles", persona.actorId, activeTenantId],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "PartyService.ListPartyRoles",
        (c, rpcSignal) =>
          c.party.listPartyRoles(
            { tenantId: activeTenantId },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const schedulesQuery = useQuery({
    queryKey: ["oncall-schedules", persona.actorId, activeTenantId],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "OperationsService.ListOnCallSchedules",
        (c, rpcSignal) =>
          c.operations.listOnCallSchedules(
            { tenantId: activeTenantId },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  // W26: Continuing live poll on overrides, roster, and active incident pages
  const overridesQuery = useQuery({
    queryKey: ["oncall-overrides", persona.actorId, activeTenantId],
    enabled: Boolean(activeTenantId),
    refetchInterval: activeTenantId ? LIVE_POLL_INTERVAL_MS : false,
    refetchOnWindowFocus: true,
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "OperationsService.ListOnCallOverrides",
        (c, rpcSignal) =>
          c.operations.listOnCallOverrides(
            { tenantId: activeTenantId },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const rosterQuery = useQuery({
    queryKey: ["oncall-roster", persona.actorId, activeTenantId],
    enabled: Boolean(activeTenantId),
    refetchInterval: activeTenantId ? LIVE_POLL_INTERVAL_MS : false,
    refetchOnWindowFocus: true,
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "OperationsService.ResolveCurrentOnCall",
        (c, rpcSignal) =>
          c.operations.resolveCurrentOnCall(
            { tenantId: activeTenantId },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const policiesQuery = useQuery({
    queryKey: ["oncall-policies", persona.actorId, activeTenantId],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "OperationsService.ListEscalationPolicies",
        (c, rpcSignal) =>
          c.operations.listEscalationPolicies(
            { tenantId: activeTenantId },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const pagesQuery = useQuery({
    queryKey: ["oncall-pages", persona.actorId, activeTenantId],
    enabled: Boolean(activeTenantId),
    refetchInterval: activeTenantId ? LIVE_POLL_INTERVAL_MS : false,
    refetchOnWindowFocus: true,
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "OperationsService.ListIncidentPages",
        (c, rpcSignal) =>
          c.operations.listIncidentPages(
            { tenantId: activeTenantId },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const teams = activeTenantId ? (teamsQuery.data?.teams ?? []) : []
  const partyRoles = activeTenantId
    ? (partyRolesQuery.data?.partyRoles ?? [])
    : []
  const schedules = activeTenantId ? (schedulesQuery.data?.schedules ?? []) : []
  const overrides = activeTenantId ? (overridesQuery.data?.overrides ?? []) : []
  const responders = activeTenantId ? (rosterQuery.data?.responders ?? []) : []
  const policies = activeTenantId ? (policiesQuery.data?.policies ?? []) : []
  const activePolicies = useMemo(
    () => policies.filter((p) => !p.archivedAt),
    [policies],
  )
  const pages = activeTenantId ? (pagesQuery.data?.pages ?? []) : []

  // W26: Schedule exact refresh at the earliest upcoming shiftEndsAt or override boundary!
  useEffect(() => {
    if (!activeTenantId) return
    const nowMs = Date.now()
    let earliestBoundaryMs: number | null = null
    const consider = (ms: number | null) => {
      if (ms !== null && ms > nowMs) {
        if (earliestBoundaryMs === null || ms < earliestBoundaryMs) {
          earliestBoundaryMs = ms
        }
      }
    }
    for (const r of responders) {
      consider(protoTimestampToMs(r.shiftEndsAt))
    }
    for (const ov of overrides) {
      consider(protoTimestampToMs(ov.startsAt))
      consider(protoTimestampToMs(ov.endsAt))
    }
    if (earliestBoundaryMs === null) return
    const delayMs = Math.max(
      50,
      Math.min(MAX_TIMEOUT_MS, earliestBoundaryMs - nowMs + 250),
    )
    const timer = window.setTimeout(() => {
      void Promise.all([
        queryClient.invalidateQueries({ queryKey: ["oncall-roster"] }),
        queryClient.invalidateQueries({ queryKey: ["oncall-overrides"] }),
        queryClient.invalidateQueries({ queryKey: ["oncall-pages"] }),
      ])
    }, delayMs)
    return () => {
      window.clearTimeout(timer)
    }
  }, [activeTenantId, responders, overrides, queryClient])

  const activeSchedTeamId =
    schedTeamId && teams.some((t) => t.id === schedTeamId)
      ? schedTeamId
      : (teams[0]?.id ?? "")
  const activePolTeamId =
    polTeamId && teams.some((t) => t.id === polTeamId)
      ? polTeamId
      : (teams[0]?.id ?? "")
  const activePolicyId =
    selectedPolicyId && activePolicies.some((p) => p.id === selectedPolicyId)
      ? selectedPolicyId
      : (activePolicies[0]?.id ?? "")
  const activeOverrideScheduleId =
    ovScheduleId && schedules.some((s) => s.id === ovScheduleId)
      ? ovScheduleId
      : (schedules[0]?.id ?? "")

  // Display label lookup (includes all known subjects for rendering historical records)
  const responderLabelMap = useMemo(() => {
    const byId = new Map<string, string>()
    for (const pr of partyRoles) {
      const subj = pr.engagedSubjectId.trim()
      if (subj && !byId.has(subj)) {
        const rel = pr.spicedbRelation.trim()
        const base = pr.roleName.trim() || `${subj.slice(0, 12)}...`
        byId.set(subj, rel ? `${base} (${rel})` : base)
      }
    }
    for (const sched of schedules) {
      for (const layer of sched.layers) {
        for (const subjId of layer.participantPseudonymIds) {
          if (subjId && !byId.has(subjId)) {
            byId.set(subjId, `${subjId.slice(0, 12)}...`)
          }
        }
      }
    }
    return byId
  }, [partyRoles, schedules])

  // W24: Eligible responders ONLY: strictly excludes revoked roles, customer/client requesters,
  // auditors, approvers, agents, and participants belonging exclusively to unrelated teams' schedules!
  const eligibleResponders = useMemo(() => {
    const byId = new Map<string, string>()
    const excludedSubjects = new Set<string>()
    for (const pr of partyRoles) {
      const subj = pr.engagedSubjectId.trim()
      if (!subj) continue
      const st = pr.status.trim().toLowerCase()
      const rel = pr.spicedbRelation.trim().toLowerCase()
      const roleNameLower = pr.roleName.trim().toLowerCase()
      if (st === "revoked") {
        excludedSubjects.add(subj)
        continue
      }
      if (NON_RESPONDER_RELATIONS.has(rel)) {
        excludedSubjects.add(subj)
        continue
      }
      const looksNonResponder =
        !EXPLICIT_RESPONDER_RELATIONS.has(rel) &&
        /(requester|customer|auditor|agent|approver)/i.test(roleNameLower)
      if (looksNonResponder) {
        excludedSubjects.add(subj)
        continue
      }
      if (!byId.has(subj)) {
        const label = pr.roleName.trim() || `${subj.slice(0, 12)}...`
        byId.set(subj, rel ? `${label} (${rel})` : label)
      }
    }
    // Only consider existing participants from schedules of the SELECTED team (never unrelated teams!).
    if (activeSchedTeamId) {
      for (const sched of schedules) {
        if (sched.teamId !== activeSchedTeamId) continue
        for (const layer of sched.layers) {
          for (const subjId of layer.participantPseudonymIds) {
            if (subjId && !byId.has(subjId) && !excludedSubjects.has(subjId)) {
              byId.set(subjId, `${subjId.slice(0, 12)}...`)
            }
          }
        }
      }
    }
    return Array.from(byId.entries()).map(([id, label]) => ({ id, label }))
  }, [partyRoles, schedules, activeSchedTeamId])

  const eligibleResponderIdSet = useMemo(
    () => new Set(eligibleResponders.map((r) => r.id)),
    [eligibleResponders],
  )

  // Keep per-layer selected IDs valid if eligible responders or team changes
  const validPrimaryLayerIds = useMemo(
    () => primaryLayerIds.filter((id) => eligibleResponderIdSet.has(id)),
    [primaryLayerIds, eligibleResponderIdSet],
  )
  const validSecondaryLayerIds = useMemo(
    () => secondaryLayerIds.filter((id) => eligibleResponderIdSet.has(id)),
    [secondaryLayerIds, eligibleResponderIdSet],
  )

  const formatResponderLabel = (pseudonymId: string): string => {
    if (!pseudonymId) return "Unassigned"
    return responderLabelMap.get(pseudonymId) ?? `${pseudonymId.slice(0, 12)}...`
  }

  const activeOvResponderId =
    ovResponderId && eligibleResponders.some((r) => r.id === ovResponderId)
      ? ovResponderId
      : (eligibleResponders[0]?.id ?? "")

  // W25: Filter escalation policy schedule choices strictly to activePolTeamId (NEVER another team!)
  const selectedTeamSchedules = useMemo(
    () => schedules.filter((s) => s.teamId === activePolTeamId),
    [schedules, activePolTeamId],
  )

  const activePolStep1ScheduleId =
    polStep1ScheduleId &&
    selectedTeamSchedules.some((s) => s.id === polStep1ScheduleId)
      ? polStep1ScheduleId
      : (selectedTeamSchedules[0]?.id ?? "")
  const activePolStep1SubjectId =
    polStep1SubjectId &&
    eligibleResponders.some((r) => r.id === polStep1SubjectId)
      ? polStep1SubjectId
      : (eligibleResponders[0]?.id ?? "")

  const activePolStep2ScheduleId =
    polStep2ScheduleId &&
    selectedTeamSchedules.some((s) => s.id === polStep2ScheduleId)
      ? polStep2ScheduleId
      : (selectedTeamSchedules[0]?.id ?? "")
  const activePolStep2SubjectId =
    polStep2SubjectId &&
    eligibleResponders.some((r) => r.id === polStep2SubjectId)
      ? polStep2SubjectId
      : (eligibleResponders[0]?.id ?? "")

  const step1RequiresMissingTeamSchedule =
    polStep1Kind === "schedule" && selectedTeamSchedules.length === 0
  const step2RequiresMissingTeamSchedule =
    polStep2Kind === "schedule" && selectedTeamSchedules.length === 0

  const invalidateAllOnCall = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["oncall-teams"] }),
      queryClient.invalidateQueries({ queryKey: ["oncall-party-roles"] }),
      queryClient.invalidateQueries({ queryKey: ["oncall-schedules"] }),
      queryClient.invalidateQueries({ queryKey: ["oncall-overrides"] }),
      queryClient.invalidateQueries({ queryKey: ["oncall-roster"] }),
      queryClient.invalidateQueries({ queryKey: ["oncall-policies"] }),
      queryClient.invalidateQueries({ queryKey: ["oncall-pages"] }),
    ])
  }

  // W27 & W32: Single-flight lock, deterministic per-attempt idempotencyKey, and server-derived banner/live-region.
  const handleTriggerPage = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeTenantId || !activePolicyId || !pageSummary.trim()) {
      if (!activePolicyId) {
        setBanner({
          tone: "error",
          message: "Create an active escalation policy before triggering a page.",
        })
      }
      return
    }
    if (triggerInFlightRef.current || isTriggeringPage) {
      return
    }
    triggerInFlightRef.current = true
    setIsTriggeringPage(true)

    if (!manualPageIdempotencyKeyRef.current) {
      manualPageIdempotencyKeyRef.current = newUuidV7()
    }
    const idempotencyKey = manualPageIdempotencyKeyRef.current

    try {
      const res = await runWithResilientRpc(
        "OperationsService.TriggerIncidentPage",
        (c, signal) =>
          c.operations.triggerIncidentPage(
            {
              idempotencyKey,
              tenantId: activeTenantId,
              escalationPolicyId: activePolicyId,
              summary: pageSummary.trim(),
              triggerReason: "manual_operator_page",
            },
            { signal },
          ),
      )
      // Reset idempotency key after confirmed success so a fresh future intent starts a new page.
      manualPageIdempotencyKeyRef.current = ""
      const outcome = describeTriggerOutcome(res.page, pageSummary.trim())
      setStatusMsg(outcome.message)
      setBanner({ tone: outcome.tone, message: outcome.message })
      await invalidateAllOnCall()
    } catch (err) {
      // Preserve manualPageIdempotencyKeyRef on failure so retrying the same form deduplicates server-side!
      const msg =
        err instanceof Error ? err.message : "Failed to trigger incident page"
      setStatusMsg(msg)
      setBanner({ tone: "error", message: msg })
    } finally {
      triggerInFlightRef.current = false
      setIsTriggeringPage(false)
    }
  }

  // W32: Derive banner & aria-live strictly from returned page.status (never claim ack on already-RESOLVED page).
  const handleAckOrResolvePage = async (pageId: string, resolve: boolean) => {
    if (!activeTenantId || pendingPageActionIds.has(pageId)) return
    setPendingPageActionIds((prev) => new Set([...prev, pageId]))
    try {
      const res = await runWithResilientRpc(
        "OperationsService.AcknowledgeIncidentPage",
        (c, signal) =>
          c.operations.acknowledgeIncidentPage(
            {
              idempotencyKey: newUuidV7(),
              tenantId: activeTenantId,
              pageId,
              resolve,
              note: resolve
                ? "Resolved from On-Call Console"
                : "Acknowledged from On-Call Console",
            },
            { signal },
          ),
      )
      const outcome = describeAckOrResolveOutcome(res.page, resolve, pageId)
      setStatusMsg(outcome.message)
      setBanner({ tone: outcome.tone, message: outcome.message })
      await invalidateAllOnCall()
    } catch (err) {
      const msg =
        err instanceof Error ? err.message : "Incident page update failed"
      setStatusMsg(msg)
      setBanner({ tone: "error", message: msg })
    } finally {
      setPendingPageActionIds((prev) => {
        const next = new Set(prev)
        next.delete(pageId)
        return next
      })
    }
  }

  const addResponderToLayer = (layer: "primary" | "secondary", id: string) => {
    if (!id || !eligibleResponderIdSet.has(id)) return
    if (layer === "primary") {
      setPrimaryLayerIds((prev) => (prev.includes(id) ? prev : [...prev, id]))
    } else {
      setSecondaryLayerIds((prev) =>
        prev.includes(id) ? prev : [...prev, id],
      )
    }
    setFormDirty(true)
  }

  const moveResponderInLayer = (
    layer: "primary" | "secondary",
    idx: number,
    delta: -1 | 1,
  ) => {
    const updater = (prev: ReadonlyArray<string>): ReadonlyArray<string> => {
      const targetIdx = idx + delta
      if (targetIdx < 0 || targetIdx >= prev.length) return prev
      const copy = [...prev]
      const temp = copy[idx]!
      copy[idx] = copy[targetIdx]!
      copy[targetIdx] = temp
      return copy
    }
    if (layer === "primary") {
      setPrimaryLayerIds(updater)
    } else {
      setSecondaryLayerIds(updater)
    }
    setFormDirty(true)
  }

  const removeResponderFromLayer = (
    layer: "primary" | "secondary",
    id: string,
  ) => {
    if (layer === "primary") {
      setPrimaryLayerIds((prev) => prev.filter((item) => item !== id))
    } else {
      setSecondaryLayerIds((prev) => prev.filter((item) => item !== id))
    }
    setFormDirty(true)
  }

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeTenantId || !activeSchedTeamId) {
      setBanner({
        tone: "error",
        message:
          "Select a Target Tenant and team before creating an on-call schedule.",
      })
      return
    }
    if (validPrimaryLayerIds.length === 0) {
      setBanner({
        tone: "error",
        message:
          "Select at least one eligible responder for Layer 1 (Primary Rotation) before saving.",
      })
      return
    }
    const clampedHours = Math.max(
      1,
      Math.min(8760, Math.trunc(schedIntervalHours || 168)),
    )
    const clampedHandoff = Math.max(
      0,
      Math.min(23, Math.trunc(schedHandoffHour || 0)),
    )
    const nowTs = timestampFromDate(new Date())
    const layers = [
      {
        name: "L1 Primary Rotation",
        participantPseudonymIds: [...validPrimaryLayerIds],
        rotationIntervalHours: clampedHours,
        handoffHourLocal: clampedHandoff,
        effectiveFrom: nowTs,
      },
      ...(validSecondaryLayerIds.length > 0
        ? [
            {
              name: "L2 Secondary Backup",
              participantPseudonymIds: [...validSecondaryLayerIds],
              rotationIntervalHours: clampedHours,
              handoffHourLocal: clampedHandoff,
              effectiveFrom: nowTs,
            },
          ]
        : []),
    ]
    try {
      const res = await runWithResilientRpc(
        "OperationsService.UpsertOnCallSchedule",
        (c, signal) =>
          c.operations.upsertOnCallSchedule(
            {
              idempotencyKey: newUuidV7(),
              tenantId: activeTenantId,
              teamId: activeSchedTeamId,
              name: schedName.trim(),
              ianaTimezone: schedTz.trim() || "Europe/Oslo",
              layers,
            },
            { signal },
          ),
      )
      setFormDirty(false)
      setStatusMsg(`Saved on-call schedule ${res.schedule?.name ?? schedName}`)
      setBanner({
        tone: "healthy",
        message: `Saved rotation schedule "${res.schedule?.name ?? schedName}" (${schedTz}) with ${validPrimaryLayerIds.length} primary and ${validSecondaryLayerIds.length} backup responder(s).`,
      })
      await invalidateAllOnCall()
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "Schedule save rejected",
      })
    }
  }

  const handleCreateOverride = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeTenantId || !activeOverrideScheduleId || !activeOvResponderId) {
      return
    }
    try {
      const now = new Date()
      const ends = new Date(
        now.getTime() + Math.max(1, ovDurationHours) * 3600 * 1000,
      )
      await runWithResilientRpc(
        "OperationsService.CreateOnCallOverride",
        (c, signal) =>
          c.operations.createOnCallOverride(
            {
              idempotencyKey: newUuidV7(),
              tenantId: activeTenantId,
              scheduleId: activeOverrideScheduleId,
              responderPseudonymId: activeOvResponderId,
              reason: ovReason.trim(),
              startsAt: timestampFromDate(now),
              endsAt: timestampFromDate(ends),
            },
            { signal },
          ),
      )
      setFormDirty(false)
      setStatusMsg("Activated time-boxed on-call override")
      setBanner({
        tone: "healthy",
        message: `Activated ${ovDurationHours}h on-call override for ${formatResponderLabel(activeOvResponderId)}.`,
      })
      await invalidateAllOnCall()
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "Override save rejected",
      })
    }
  }

  const handleDeleteOverride = async (overrideId: string) => {
    if (!activeTenantId) return
    try {
      await runWithResilientRpc(
        "OperationsService.DeleteOnCallOverride",
        (c, signal) =>
          c.operations.deleteOnCallOverride(
            {
              tenantId: activeTenantId,
              overrideId,
            },
            { signal },
          ),
      )
      setStatusMsg("Removed on-call override")
      await invalidateAllOnCall()
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Failed to remove override",
      })
    }
  }

  const handleCreatePolicy = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeTenantId || !activePolTeamId) {
      setBanner({
        tone: "error",
        message:
          "Select a Target Tenant and team before creating an escalation policy.",
      })
      return
    }
    if (step1RequiresMissingTeamSchedule || step2RequiresMissingTeamSchedule) {
      setBanner({
        tone: "error",
        message:
          "Selected team has no on-call schedule. Create a schedule for this team first or choose Team Lead / Specific Responder.",
      })
      return
    }
    const resolveStepTargetId = (
      kind: StepTargetKind,
      schedChoice: string,
      subjChoice: string,
    ): string => {
      if (kind === "schedule") return schedChoice
      if (kind === "subject") return subjChoice
      return activePolTeamId
    }
    const step1TargetId = resolveStepTargetId(
      polStep1Kind,
      activePolStep1ScheduleId,
      activePolStep1SubjectId,
    )
    if (!step1TargetId) {
      setBanner({
        tone: "error",
        message: "Select a valid target for Escalation Step 1.",
      })
      return
    }
    const steps: Array<{
      readonly stepNumber: number
      readonly delaySeconds: number
      readonly targetKind: string
      readonly targetId: string
    }> = [
      {
        stepNumber: 1,
        delaySeconds: Math.max(0, Math.min(86400, Math.trunc(polStep1DelaySecs || 0))),
        targetKind: polStep1Kind,
        targetId: step1TargetId,
      },
    ]
    if (polStep2Kind !== "none") {
      const step2TargetId = resolveStepTargetId(
        polStep2Kind,
        activePolStep2ScheduleId,
        activePolStep2SubjectId,
      )
      if (!step2TargetId) {
        setBanner({
          tone: "error",
          message: "Select a valid target for Escalation Step 2.",
        })
        return
      }
      steps.push({
        stepNumber: 2,
        delaySeconds: Math.max(
          1,
          Math.min(86400, Math.trunc(polStep2DelaySecs || 300)),
        ),
        targetKind: polStep2Kind,
        targetId: step2TargetId,
      })
    }

    try {
      const res = await runWithResilientRpc(
        "OperationsService.UpsertEscalationPolicy",
        (c, signal) =>
          c.operations.upsertEscalationPolicy(
            {
              idempotencyKey: newUuidV7(),
              tenantId: activeTenantId,
              teamId: activePolTeamId,
              name: polName.trim(),
              steps,
              repeatCycles: Math.max(
                0,
                Math.min(20, Math.trunc(polRepeatCycles || 0)),
              ),
              autoTriggerMaxPriority: polAutoMaxPriority,
              triggerOnSlaWarning: polTriggerOnSlaWarning,
              finalStepTimeoutSeconds: Math.max(
                1,
                Math.min(86400, Math.trunc(polFinalStepTimeoutSecs || 300)),
              ),
            },
            { signal },
          ),
      )
      setFormDirty(false)
      setStatusMsg(`Saved escalation policy ${res.policy?.name ?? polName}`)
      setBanner({
        tone: "healthy",
        message: `Saved team-scoped escalation policy "${res.policy?.name ?? polName}" (${steps.length} step(s), final step wait ${polFinalStepTimeoutSecs}s).`,
      })
      await invalidateAllOnCall()
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error
            ? err.message
            : "Escalation policy save failed",
      })
    }
  }

  const nextHandoffPreviewMs = useMemo(
    () => computeNextHandoffPreviewMs(schedHandoffHour, schedIntervalHours),
    [schedHandoffHour, schedIntervalHours],
  )

  const tenantNameById = (id: string) =>
    authorizedTenants.find((t) => t.id === id)?.displayName ??
    (id || "Aggregate Read-Only")

  const primaryAddable = eligibleResponders.filter(
    (r) => !validPrimaryLayerIds.includes(r.id),
  )
  const secondaryAddable = eligibleResponders.filter(
    (r) => !validSecondaryLayerIds.includes(r.id),
  )
  const effectivePrimaryCandidateId =
    primaryCandidateId && primaryAddable.some((r) => r.id === primaryCandidateId)
      ? primaryCandidateId
      : (primaryAddable[0]?.id ?? "")
  const effectiveSecondaryCandidateId =
    secondaryCandidateId &&
    secondaryAddable.some((r) => r.id === secondaryCandidateId)
      ? secondaryCandidateId
      : (secondaryAddable[0]?.id ?? "")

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
            message="Header scope is All Authorized Tenants. Select an explicit Target Tenant above to view live on-call rosters, manage schedules, or trigger pages."
          />
        ) : null}

        <TabBar<OnCallTab>
          ariaLabel="On-call rosters, schedules, and escalation policies"
          idPrefix={tabPrefix}
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          tabs={[
            {
              id: "pages",
              label: "Active Pages & Live Roster",
              count: pages.filter((p) => p.status !== "RESOLVED").length,
            },
            {
              id: "schedules",
              label: "Rotations & Overrides",
              count: schedules.length,
            },
            {
              id: "policies",
              label: "Escalation Policies",
              count: activePolicies.length,
            },
          ]}
        />

        <TabPanel idPrefix={tabPrefix} tabId="pages" activeTab={activeTab}>
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.heading)}>
                  Incident Pages &amp; Durable Escalations ({pages.length})
                </h2>
                <StatusBadge
                  tone={pagesQuery.isError ? "critical" : "accent"}
                >
                  {pagesQuery.isError
                    ? "Pages Sync Error"
                    : "Live Poll (10s)"}
                </StatusBadge>
              </div>

              {pagesQuery.isError ? (
                <div {...stylex.props(styles.formStack)}>
                  <InlineAlert
                    tone="error"
                    message={
                      pagesQuery.error instanceof Error
                        ? pagesQuery.error.message
                        : "Failed to load incident pages."
                    }
                  />
                  <div>
                    <Button compact onClick={() => void pagesQuery.refetch()}>
                      Retry Pages
                    </Button>
                  </div>
                </div>
              ) : null}

              {!activeTenantId ? (
                <p {...stylex.props(styles.metaText)}>
                  Select a Target Tenant to inspect active incident pages.
                </p>
              ) : pagesQuery.isLoading ? (
                <p {...stylex.props(styles.metaText)}>
                  Loading incident pages...
                </p>
              ) : pages.length === 0 && !pagesQuery.isError ? (
                <p {...stylex.props(styles.metaText)}>
                  No incident pages recorded for this tenant.
                </p>
              ) : null}

              <ResponsiveTableRegion
                ariaLabelledBy={pagesTableCaptionId}
                maxHeight="18rem"
              >
                <table {...stylex.props(styles.table)}>
                  <VisuallyHidden as="caption" id={pagesTableCaptionId}>
                    Incident pages and active escalation states
                  </VisuallyHidden>
                  <thead>
                    <tr>
                      <SortableTh label="Summary" sortDirection="none" />
                      <SortableTh label="Status & Delivery" sortDirection="none" />
                      <SortableTh label="Step & Responder" sortDirection="none" />
                      <SortableTh label="Actions" sortDirection="none" />
                    </tr>
                  </thead>
                  <tbody>
                    {pages.map((p) => {
                      const actionPending = pendingPageActionIds.has(p.id)
                      const deliveryLabel = (p.deliveryStatus || "").toUpperCase()
                      return (
                        <tr key={p.id} {...stylex.props(styles.tr)}>
                          <td {...stylex.props(styles.td)}>
                            <strong>{p.summary}</strong>
                            <div {...stylex.props(styles.mono)}>
                              {p.temporalWorkflowId}
                            </div>
                          </td>
                          <td {...stylex.props(styles.td)}>
                            <div {...stylex.props(styles.buttonRow)}>
                              <StatusBadge
                                tone={
                                  p.status === "RESOLVED"
                                    ? "healthy"
                                    : p.status === "ACKNOWLEDGED"
                                      ? "warning"
                                      : "critical"
                                }
                              >
                                {p.status}
                              </StatusBadge>
                              {deliveryLabel ? (
                                <StatusBadge
                                  tone={
                                    deliveryLabel === "DELIVERED"
                                      ? "healthy"
                                      : deliveryLabel.includes("FAIL")
                                        ? "critical"
                                        : "warning"
                                  }
                                >
                                  {deliveryLabel}
                                </StatusBadge>
                              ) : null}
                            </div>
                          </td>
                          <td {...stylex.props(styles.td)}>
                            L{p.currentStep}
                            {p.currentCycle > 0 ? ` (C${p.currentCycle})` : ""}:{" "}
                            {formatResponderLabel(p.currentResponderPseudonymId)}
                          </td>
                          <td {...stylex.props(styles.td)}>
                            {canManageOnCall ? (
                              <div {...stylex.props(styles.buttonRow)}>
                                {p.status === "TRIGGERED" ? (
                                  <Button
                                    compact
                                    variant="primary"
                                    disabled={!activeTenantId || actionPending}
                                    aria-label={`Acknowledge ${p.summary}`}
                                    onClick={() =>
                                      void handleAckOrResolvePage(p.id, false)
                                    }
                                  >
                                    Acknowledge
                                  </Button>
                                ) : null}
                                {p.status !== "RESOLVED" ? (
                                  <Button
                                    compact
                                    disabled={!activeTenantId || actionPending}
                                    aria-label={`Resolve ${p.summary}`}
                                    onClick={() =>
                                      void handleAckOrResolvePage(p.id, true)
                                    }
                                  >
                                    Resolve
                                  </Button>
                                ) : null}
                              </div>
                            ) : null}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </ResponsiveTableRegion>

              {canManageOnCall ? (
                <form
                  onSubmit={handleTriggerPage}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={pagePolicySelectId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Escalation Policy</span>
                    <select
                      id={pagePolicySelectId}
                      value={activePolicyId}
                      onChange={(e) => {
                        setSelectedPolicyId(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    >
                      {activePolicies.length === 0 ? (
                        <option value="">No active escalation policies</option>
                      ) : null}
                      {activePolicies.map((pol) => (
                        <option key={pol.id} value={pol.id}>
                          {pol.name}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label
                    htmlFor={pageSummaryId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Incident Page Summary</span>
                    <input
                      id={pageSummaryId}
                      type="text"
                      required
                      value={pageSummary}
                      onChange={(e) => {
                        setPageSummary(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={
                        !activeTenantId ||
                        !activePolicyId ||
                        !pageSummary.trim() ||
                        isTriggeringPage
                      }
                    >
                      {isTriggeringPage
                        ? "Triggering Page..."
                        : "Trigger Incident Page"}
                    </Button>
                  </div>
                </form>
              ) : null}
            </section>

            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.heading)}>
                  Who Is On Call ({responders.length})
                </h2>
                <StatusBadge
                  tone={rosterQuery.isError ? "critical" : "healthy"}
                >
                  {rosterQuery.isError
                    ? "Roster Read Failed"
                    : "Live Rotation"}
                </StatusBadge>
              </div>

              {rosterQuery.isError ? (
                <div {...stylex.props(styles.formStack)}>
                  <InlineAlert
                    tone="error"
                    message={
                      rosterQuery.error instanceof Error
                        ? rosterQuery.error.message
                        : "Failed to resolve live on-call roster."
                    }
                  />
                  <div>
                    <Button compact onClick={() => void rosterQuery.refetch()}>
                      Retry Roster
                    </Button>
                  </div>
                </div>
              ) : null}

              {!activeTenantId ? (
                <p {...stylex.props(styles.metaText)}>
                  Select a Target Tenant to view active responders.
                </p>
              ) : rosterQuery.isLoading ? (
                <p {...stylex.props(styles.metaText)}>
                  Resolving live on-call roster...
                </p>
              ) : responders.length === 0 && !rosterQuery.isError ? (
                <p {...stylex.props(styles.metaText)}>
                  No active on-call schedules resolving for this tenant.
                </p>
              ) : null}

              {responders.map((r) => {
                const shiftEndMs = protoTimestampToMs(r.shiftEndsAt)
                return (
                  <div key={r.scheduleId} {...stylex.props(styles.itemRow)}>
                    <div {...stylex.props(styles.rowBetween)}>
                      <strong>{r.scheduleName}</strong>
                      <StatusBadge
                        tone={r.activeOverride ? "warning" : "healthy"}
                      >
                        {r.activeOverride
                          ? "Override Active"
                          : "Scheduled Shift"}
                      </StatusBadge>
                    </div>
                    <div>
                      Primary:{" "}
                      <strong>
                        {formatResponderLabel(r.primaryResponderPseudonymId)}
                      </strong>
                    </div>
                    <div {...stylex.props(styles.mono)}>
                      Backup:{" "}
                      {formatResponderLabel(r.secondaryResponderPseudonymId)}
                    </div>
                    {shiftEndMs ? (
                      <div {...stylex.props(styles.mono)}>
                        Next Handoff:{" "}
                        {formatTimestampInZone(shiftEndMs, "UTC")}
                      </div>
                    ) : null}
                  </div>
                )
              })}
            </section>
          </div>
        </TabPanel>

        <TabPanel idPrefix={tabPrefix} tabId="schedules" activeTab={activeTab}>
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.heading)}>
                  Rotation Schedules ({schedules.length}) &amp; Overrides (
                  {overrides.length})
                </h2>
              </div>

              {schedulesQuery.isError ? (
                <div {...stylex.props(styles.formStack)}>
                  <InlineAlert
                    tone="error"
                    message={
                      schedulesQuery.error instanceof Error
                        ? schedulesQuery.error.message
                        : "Failed to load on-call schedules."
                    }
                  />
                  <div>
                    <Button
                      compact
                      onClick={() => void schedulesQuery.refetch()}
                    >
                      Retry Schedules
                    </Button>
                  </div>
                </div>
              ) : null}

              {overridesQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    overridesQuery.error instanceof Error
                      ? overridesQuery.error.message
                      : "Failed to load shift overrides."
                  }
                />
              ) : null}

              {schedules.map((s) => (
                <div key={s.id} {...stylex.props(styles.itemRow)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>{s.name}</strong>
                    <StatusBadge tone="neutral">{s.ianaTimezone}</StatusBadge>
                  </div>
                  <div {...stylex.props(styles.mono)}>
                    Team:{" "}
                    {teams.find((t) => t.id === s.teamId)?.displayName ??
                      s.teamId}{" "}
                    | Layers: {s.layers.map((l) => l.name).join(", ")} (interval{" "}
                    {s.layers[0]?.rotationIntervalHours ?? 168}h, handoff{" "}
                    {String(s.layers[0]?.handoffHourLocal ?? 9).padStart(
                      2,
                      "0",
                    )}
                    :00)
                  </div>
                </div>
              ))}

              {overrides.map((ov) => (
                <div key={ov.id} {...stylex.props(styles.itemRow)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>
                      Override: {formatResponderLabel(ov.responderPseudonymId)}
                    </strong>
                    {canManageOnCall ? (
                      <Button
                        compact
                        variant="danger"
                        disabled={!activeTenantId}
                        aria-label={`Remove Override for ${formatResponderLabel(ov.responderPseudonymId)}`}
                        onClick={() => void handleDeleteOverride(ov.id)}
                      >
                        Remove Override
                      </Button>
                    ) : null}
                  </div>
                  <div {...stylex.props(styles.mono)}>Reason: {ov.reason}</div>
                </div>
              ))}
            </section>

            {canManageOnCall ? (
              <section {...stylex.props(styles.card)}>
                <h2 {...stylex.props(styles.heading)}>
                  Create Rotation Schedule
                </h2>

                {teamsQuery.isError ? (
                  <InlineAlert
                    tone="error"
                    message={
                      teamsQuery.error instanceof Error
                        ? teamsQuery.error.message
                        : "Failed to load tenant teams."
                    }
                  />
                ) : null}
                {partyRolesQuery.isError ? (
                  <InlineAlert
                    tone="error"
                    message={
                      partyRolesQuery.error instanceof Error
                        ? partyRolesQuery.error.message
                        : "Failed to load eligible responders."
                    }
                  />
                ) : null}

                <form
                  onSubmit={handleCreateSchedule}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={schedTeamSelectId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Assigned Team</span>
                    <select
                      id={schedTeamSelectId}
                      value={activeSchedTeamId}
                      onChange={(e) => {
                        setSchedTeamId(e.target.value)
                        setPrimaryLayerIds([])
                        setSecondaryLayerIds([])
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    >
                      {teams.length === 0 ? (
                        <option value="">No teams available</option>
                      ) : null}
                      {teams.map((tm) => (
                        <option key={tm.id} value={tm.id}>
                          {tm.displayName} ({tm.slug})
                        </option>
                      ))}
                    </select>
                  </label>
                  <label
                    htmlFor={schedNameId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Schedule Name</span>
                    <input
                      id={schedNameId}
                      type="text"
                      required
                      value={schedName}
                      onChange={(e) => {
                        setSchedName(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={schedTzId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>IANA Timezone</span>
                    <input
                      id={schedTzId}
                      type="text"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={schedTz}
                      onChange={(e) => {
                        setSchedTz(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={schedIntervalId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Rotation Interval (Hours, 1 to 8760)</span>
                    <input
                      id={schedIntervalId}
                      type="number"
                      min={1}
                      max={8760}
                      value={schedIntervalHours}
                      onChange={(e) => {
                        setSchedIntervalHours(Number(e.target.value) || 168)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={schedHandoffId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Local Handoff Hour (0 to 23)</span>
                    <input
                      id={schedHandoffId}
                      type="number"
                      min={0}
                      max={23}
                      value={schedHandoffHour}
                      onChange={(e) => {
                        setSchedHandoffHour(Number(e.target.value) || 0)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>

                  {/* W24: Explicit L1 Primary Layer responder picker & ordering */}
                  <div {...stylex.props(styles.itemRow)}>
                    <h3 {...stylex.props(styles.subHeading)}>
                      Layer 1: Primary Rotation Responders (
                      {validPrimaryLayerIds.length})
                    </h3>
                    <div {...stylex.props(styles.inlineAddRow)}>
                      <div {...stylex.props(styles.flexGrow)}>
                        <label
                          htmlFor={primaryAddSelectId}
                          {...stylex.props(styles.fieldLabel)}
                        >
                          <span>Eligible Primary Responder</span>
                          <select
                            id={primaryAddSelectId}
                            value={effectivePrimaryCandidateId}
                            onChange={(e) =>
                              setPrimaryCandidateId(e.target.value)
                            }
                            {...stylex.props(styles.input)}
                          >
                            {primaryAddable.length === 0 ? (
                              <option value="">
                                No additional eligible responders
                              </option>
                            ) : null}
                            {primaryAddable.map((resp) => (
                              <option key={resp.id} value={resp.id}>
                                {resp.label}
                              </option>
                            ))}
                          </select>
                        </label>
                      </div>
                      <Button
                        compact
                        disabled={!effectivePrimaryCandidateId}
                        onClick={() =>
                          addResponderToLayer(
                            "primary",
                            effectivePrimaryCandidateId,
                          )
                        }
                      >
                        Add to Primary
                      </Button>
                    </div>
                    {validPrimaryLayerIds.length > 0 ? (
                      <ol {...stylex.props(styles.orderedList)}>
                        {validPrimaryLayerIds.map((id, idx) => (
                          <li key={id}>
                            <div {...stylex.props(styles.rowBetween)}>
                              <span>{formatResponderLabel(id)}</span>
                              <div {...stylex.props(styles.buttonRow)}>
                                <Button
                                  compact
                                  disabled={idx === 0}
                                  aria-label={`Move ${formatResponderLabel(id)} up in Primary layer`}
                                  onClick={() =>
                                    moveResponderInLayer("primary", idx, -1)
                                  }
                                >
                                  Up
                                </Button>
                                <Button
                                  compact
                                  disabled={
                                    idx === validPrimaryLayerIds.length - 1
                                  }
                                  aria-label={`Move ${formatResponderLabel(id)} down in Primary layer`}
                                  onClick={() =>
                                    moveResponderInLayer("primary", idx, 1)
                                  }
                                >
                                  Down
                                </Button>
                                <Button
                                  compact
                                  variant="danger"
                                  aria-label={`Remove ${formatResponderLabel(id)} from Primary layer`}
                                  onClick={() =>
                                    removeResponderFromLayer("primary", id)
                                  }
                                >
                                  Remove
                                </Button>
                              </div>
                            </div>
                          </li>
                        ))}
                      </ol>
                    ) : (
                      <p {...stylex.props(styles.metaText)}>
                        Add at least one eligible responder (customer requesters
                        and other teams&apos; schedules are excluded).
                      </p>
                    )}
                  </div>

                  {/* W24: Independent L2 Secondary / Backup Layer responder picker & ordering */}
                  <div {...stylex.props(styles.itemRow)}>
                    <h3 {...stylex.props(styles.subHeading)}>
                      Layer 2: Secondary Backup Responders (Optional,{" "}
                      {validSecondaryLayerIds.length})
                    </h3>
                    <div {...stylex.props(styles.inlineAddRow)}>
                      <div {...stylex.props(styles.flexGrow)}>
                        <label
                          htmlFor={secondaryAddSelectId}
                          {...stylex.props(styles.fieldLabel)}
                        >
                          <span>Eligible Backup Responder</span>
                          <select
                            id={secondaryAddSelectId}
                            value={effectiveSecondaryCandidateId}
                            onChange={(e) =>
                              setSecondaryCandidateId(e.target.value)
                            }
                            {...stylex.props(styles.input)}
                          >
                            {secondaryAddable.length === 0 ? (
                              <option value="">
                                No additional eligible responders
                              </option>
                            ) : null}
                            {secondaryAddable.map((resp) => (
                              <option key={resp.id} value={resp.id}>
                                {resp.label}
                              </option>
                            ))}
                          </select>
                        </label>
                      </div>
                      <Button
                        compact
                        disabled={!effectiveSecondaryCandidateId}
                        onClick={() =>
                          addResponderToLayer(
                            "secondary",
                            effectiveSecondaryCandidateId,
                          )
                        }
                      >
                        Add to Backup
                      </Button>
                    </div>
                    {validSecondaryLayerIds.length > 0 ? (
                      <ol {...stylex.props(styles.orderedList)}>
                        {validSecondaryLayerIds.map((id, idx) => (
                          <li key={id}>
                            <div {...stylex.props(styles.rowBetween)}>
                              <span>{formatResponderLabel(id)}</span>
                              <div {...stylex.props(styles.buttonRow)}>
                                <Button
                                  compact
                                  disabled={idx === 0}
                                  aria-label={`Move ${formatResponderLabel(id)} up in Backup layer`}
                                  onClick={() =>
                                    moveResponderInLayer("secondary", idx, -1)
                                  }
                                >
                                  Up
                                </Button>
                                <Button
                                  compact
                                  disabled={
                                    idx === validSecondaryLayerIds.length - 1
                                  }
                                  aria-label={`Move ${formatResponderLabel(id)} down in Backup layer`}
                                  onClick={() =>
                                    moveResponderInLayer("secondary", idx, 1)
                                  }
                                >
                                  Down
                                </Button>
                                <Button
                                  compact
                                  variant="danger"
                                  aria-label={`Remove ${formatResponderLabel(id)} from Backup layer`}
                                  onClick={() =>
                                    removeResponderFromLayer("secondary", id)
                                  }
                                >
                                  Remove
                                </Button>
                              </div>
                            </div>
                          </li>
                        ))}
                      </ol>
                    ) : (
                      <p {...stylex.props(styles.metaText)}>
                        Leave empty for a primary-only rotation, or add
                        independent backup responders.
                      </p>
                    )}
                  </div>

                  {/* W24: First Scheduled Handoff Preview */}
                  {validPrimaryLayerIds.length > 0 ? (
                    <div {...stylex.props(styles.itemRow)}>
                      <strong>First Scheduled Handoff Preview</strong>
                      <div {...stylex.props(styles.mono)}>
                        Initial Shift: Primary ={" "}
                        {formatResponderLabel(validPrimaryLayerIds[0]!)}
                        {validSecondaryLayerIds[0]
                          ? ` | Backup = ${formatResponderLabel(validSecondaryLayerIds[0])}`
                          : " | Backup = None"}
                      </div>
                      <div {...stylex.props(styles.mono)}>
                        First Handoff At:{" "}
                        {formatTimestampInZone(nextHandoffPreviewMs, schedTz)}
                      </div>
                      <div {...stylex.props(styles.mono)}>
                        After Handoff: Primary ={" "}
                        {formatResponderLabel(
                          validPrimaryLayerIds[1] ?? validPrimaryLayerIds[0]!,
                        )}
                        {validSecondaryLayerIds.length > 0
                          ? ` | Backup = ${formatResponderLabel(validSecondaryLayerIds[1] ?? validSecondaryLayerIds[0]!)}`
                          : ""}
                      </div>
                    </div>
                  ) : null}

                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={
                        !activeTenantId ||
                        !activeSchedTeamId ||
                        validPrimaryLayerIds.length === 0
                      }
                    >
                      Save Rotation Schedule
                    </Button>
                  </div>
                </form>

                <div {...stylex.props(styles.cardHeader)}>
                  <h3 {...stylex.props(styles.heading)}>
                    Add Time-Boxed Shift Override
                  </h3>
                </div>

                <form
                  onSubmit={handleCreateOverride}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={ovScheduleSelectId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Target Schedule</span>
                    <select
                      id={ovScheduleSelectId}
                      value={activeOverrideScheduleId}
                      onChange={(e) => {
                        setOvScheduleId(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    >
                      {schedules.length === 0 ? (
                        <option value="">No schedules available</option>
                      ) : null}
                      {schedules.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.name}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label
                    htmlFor={ovResponderSelectId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Replacement Responder</span>
                    <select
                      id={ovResponderSelectId}
                      value={activeOvResponderId}
                      onChange={(e) => {
                        setOvResponderId(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    >
                      {eligibleResponders.length === 0 ? (
                        <option value="">No eligible responders</option>
                      ) : null}
                      {eligibleResponders.map((resp) => (
                        <option key={resp.id} value={resp.id}>
                          {resp.label}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label
                    htmlFor={ovHoursId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Duration (Hours)</span>
                    <input
                      id={ovHoursId}
                      type="number"
                      min={1}
                      max={168}
                      value={ovDurationHours}
                      onChange={(e) => {
                        setOvDurationHours(Number(e.target.value) || 4)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={ovReasonId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Override Reason</span>
                    <input
                      id={ovReasonId}
                      type="text"
                      required
                      value={ovReason}
                      onChange={(e) => {
                        setOvReason(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      disabled={
                        !activeTenantId ||
                        !activeOverrideScheduleId ||
                        !activeOvResponderId
                      }
                    >
                      Activate Shift Override
                    </Button>
                  </div>
                </form>
              </section>
            ) : null}
          </div>
        </TabPanel>

        <TabPanel idPrefix={tabPrefix} tabId="policies" activeTab={activeTab}>
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <h2 {...stylex.props(styles.heading)}>
                Escalation Policies ({policies.length})
              </h2>
              {policiesQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    policiesQuery.error instanceof Error
                      ? policiesQuery.error.message
                      : "Failed to load escalation policies."
                  }
                />
              ) : null}
              {policies.map((pol) => (
                <div key={pol.id} {...stylex.props(styles.itemRow)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>{pol.name}</strong>
                    <div {...stylex.props(styles.buttonRow)}>
                      {pol.archivedAt ? (
                        <StatusBadge tone="neutral">Archived</StatusBadge>
                      ) : null}
                      <StatusBadge tone="accent">
                        {pol.steps.length} Steps ({pol.repeatCycles} Cycles)
                      </StatusBadge>
                    </div>
                  </div>
                  <div {...stylex.props(styles.mono)}>
                    Team:{" "}
                    {teams.find((t) => t.id === pol.teamId)?.displayName ??
                      pol.teamId}{" "}
                    | Auto-page up to P{pol.autoTriggerMaxPriority} | Final step
                    wait: {pol.finalStepTimeoutSeconds || 300}s | SLA warning:{" "}
                    {pol.triggerOnSlaWarning ? "Enabled" : "Disabled"}
                  </div>
                </div>
              ))}
            </section>

            {canManageOnCall ? (
              <section {...stylex.props(styles.card)}>
                <h2 {...stylex.props(styles.heading)}>
                  Create Escalation Policy
                </h2>
                <form
                  onSubmit={handleCreatePolicy}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={polTeamSelectId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Assigned Team</span>
                    <select
                      id={polTeamSelectId}
                      value={activePolTeamId}
                      onChange={(e) => {
                        setPolTeamId(e.target.value)
                        setPolStep1ScheduleId("")
                        setPolStep2ScheduleId("")
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    >
                      {teams.length === 0 ? (
                        <option value="">No teams available</option>
                      ) : null}
                      {teams.map((tm) => (
                        <option key={tm.id} value={tm.id}>
                          {tm.displayName} ({tm.slug})
                        </option>
                      ))}
                    </select>
                  </label>
                  <label
                    htmlFor={polNameId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Policy Name</span>
                    <input
                      id={polNameId}
                      type="text"
                      required
                      value={polName}
                      onChange={(e) => {
                        setPolName(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>

                  {/* W25: Explicit Step 1 target strictly scoped to activePolTeamId */}
                  <label
                    htmlFor={polStep1KindId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Step 1 Target Kind</span>
                    <select
                      id={polStep1KindId}
                      value={polStep1Kind}
                      onChange={(e) => {
                        setPolStep1Kind(e.target.value as StepTargetKind)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    >
                      <option value="schedule">
                        Team On-Call Schedule ({selectedTeamSchedules.length}{" "}
                        available for selected team)
                      </option>
                      <option value="team_lead">Selected Team Lead</option>
                      <option value="subject">
                        Specific Eligible Responder
                      </option>
                    </select>
                  </label>

                  {polStep1Kind === "schedule" ? (
                    <label
                      htmlFor={polStep1TargetId}
                      {...stylex.props(styles.fieldLabel)}
                    >
                      <span>Step 1 Team Schedule</span>
                      <select
                        id={polStep1TargetId}
                        value={activePolStep1ScheduleId}
                        onChange={(e) => {
                          setPolStep1ScheduleId(e.target.value)
                          setFormDirty(true)
                        }}
                        {...stylex.props(styles.input)}
                      >
                        {selectedTeamSchedules.length === 0 ? (
                          <option value="">
                            No schedule configured for selected team
                          </option>
                        ) : null}
                        {selectedTeamSchedules.map((sc) => (
                          <option key={sc.id} value={sc.id}>
                            {sc.name} ({sc.ianaTimezone})
                          </option>
                        ))}
                      </select>
                    </label>
                  ) : polStep1Kind === "subject" ? (
                    <label
                      htmlFor={polStep1TargetId}
                      {...stylex.props(styles.fieldLabel)}
                    >
                      <span>Step 1 Responder</span>
                      <select
                        id={polStep1TargetId}
                        value={activePolStep1SubjectId}
                        onChange={(e) => {
                          setPolStep1SubjectId(e.target.value)
                          setFormDirty(true)
                        }}
                        {...stylex.props(styles.input)}
                      >
                        {eligibleResponders.map((resp) => (
                          <option key={resp.id} value={resp.id}>
                            {resp.label}
                          </option>
                        ))}
                      </select>
                    </label>
                  ) : null}

                  {step1RequiresMissingTeamSchedule ? (
                    <p {...stylex.props(styles.errorText)}>
                      Selected team has no on-call rotation schedule yet. Create
                      a schedule for this team first, or explicitly select
                      Selected Team Lead or Specific Eligible Responder for Step
                      1.
                    </p>
                  ) : null}

                  <label
                    htmlFor={polStep1DelayId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Wait before dispatching step 1 (Seconds)</span>
                    <input
                      id={polStep1DelayId}
                      type="number"
                      min={0}
                      max={86400}
                      value={polStep1DelaySecs}
                      onChange={(e) => {
                        setPolStep1DelaySecs(
                          Math.max(0, Number(e.target.value) || 0),
                        )
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>

                  <label
                    htmlFor={polStep2KindId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Step 2 Target Kind</span>
                    <select
                      id={polStep2KindId}
                      value={polStep2Kind}
                      onChange={(e) => {
                        setPolStep2Kind(e.target.value as Step2TargetKind)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    >
                      <option value="team_lead">Selected Team Lead</option>
                      <option value="schedule">
                        Team On-Call Schedule ({selectedTeamSchedules.length}{" "}
                        available)
                      </option>
                      <option value="subject">
                        Specific Eligible Responder
                      </option>
                      <option value="none">None (Single-Step Policy)</option>
                    </select>
                  </label>

                  {polStep2Kind === "schedule" ? (
                    <label
                      htmlFor={polStep2TargetId}
                      {...stylex.props(styles.fieldLabel)}
                    >
                      <span>Step 2 Team Schedule</span>
                      <select
                        id={polStep2TargetId}
                        value={activePolStep2ScheduleId}
                        onChange={(e) => {
                          setPolStep2ScheduleId(e.target.value)
                          setFormDirty(true)
                        }}
                        {...stylex.props(styles.input)}
                      >
                        {selectedTeamSchedules.length === 0 ? (
                          <option value="">
                            No schedule configured for selected team
                          </option>
                        ) : null}
                        {selectedTeamSchedules.map((sc) => (
                          <option key={sc.id} value={sc.id}>
                            {sc.name} ({sc.ianaTimezone})
                          </option>
                        ))}
                      </select>
                    </label>
                  ) : polStep2Kind === "subject" ? (
                    <label
                      htmlFor={polStep2TargetId}
                      {...stylex.props(styles.fieldLabel)}
                    >
                      <span>Step 2 Responder</span>
                      <select
                        id={polStep2TargetId}
                        value={activePolStep2SubjectId}
                        onChange={(e) => {
                          setPolStep2SubjectId(e.target.value)
                          setFormDirty(true)
                        }}
                        {...stylex.props(styles.input)}
                      >
                        {eligibleResponders.map((resp) => (
                          <option key={resp.id} value={resp.id}>
                            {resp.label}
                          </option>
                        ))}
                      </select>
                    </label>
                  ) : null}

                  {polStep2Kind !== "none" ? (
                    <label
                      htmlFor={polDelayId}
                      {...stylex.props(styles.fieldLabel)}
                    >
                      <span>Wait before dispatching step 2 (Seconds)</span>
                      <input
                        id={polDelayId}
                        type="number"
                        min={1}
                        max={86400}
                        value={polStep2DelaySecs}
                        onChange={(e) => {
                          setPolStep2DelaySecs(
                            Math.max(1, Number(e.target.value) || 300),
                          )
                          setFormDirty(true)
                        }}
                        {...stylex.props(styles.input)}
                      />
                    </label>
                  ) : null}

                  <label
                    htmlFor={polFinalTimeoutId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>
                      Final Step Wait Before Repeat or Exhaustion (Seconds)
                    </span>
                    <input
                      id={polFinalTimeoutId}
                      type="number"
                      min={1}
                      max={86400}
                      value={polFinalStepTimeoutSecs}
                      onChange={(e) => {
                        setPolFinalStepTimeoutSecs(
                          Math.max(1, Number(e.target.value) || 300),
                        )
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>

                  <label
                    htmlFor={polRepeatCyclesId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Repeat Cycles</span>
                    <input
                      id={polRepeatCyclesId}
                      type="number"
                      min={0}
                      max={20}
                      value={polRepeatCycles}
                      onChange={(e) => {
                        setPolRepeatCycles(
                          Math.max(0, Number(e.target.value) || 0),
                        )
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>

                  <label
                    htmlFor={polMaxPrioId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>
                      Auto-Trigger Max Priority (1 = P1 only, 2 = P1/P2)
                    </span>
                    <input
                      id={polMaxPrioId}
                      type="number"
                      min={0}
                      max={4}
                      value={polAutoMaxPriority}
                      onChange={(e) => {
                        setPolAutoMaxPriority(Number(e.target.value) || 0)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={polSlaWarnId}
                    {...stylex.props(styles.checkboxLabel)}
                  >
                    <input
                      id={polSlaWarnId}
                      type="checkbox"
                      checked={polTriggerOnSlaWarning}
                      onChange={(e) => {
                        setPolTriggerOnSlaWarning(e.target.checked)
                        setFormDirty(true)
                      }}
                    />
                    <span>Auto-trigger page on SLA breach warning</span>
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={
                        !activeTenantId ||
                        !activePolTeamId ||
                        step1RequiresMissingTeamSchedule ||
                        step2RequiresMissingTeamSchedule
                      }
                    >
                      Save Escalation Policy
                    </Button>
                  </div>
                </form>
              </section>
            ) : null}
          </div>
        </TabPanel>
      </main>

      <ModalDialog
        open={pendingTenantSwitch !== null}
        onClose={() => setPendingTenantSwitch(null)}
        title="Discard Unsaved On-Call Drafts?"
        allowBackdropDismiss={false}
      >
        <p {...stylex.props(styles.metaText)}>
          You have unsaved on-call schedule, override, or escalation policy
          changes for {tenantNameById(activeTenantId)}. Switching Target Tenant
          to {tenantNameById(pendingTenantSwitch ?? "")} will discard them.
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
