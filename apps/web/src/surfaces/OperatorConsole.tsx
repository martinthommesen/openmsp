import {
  Button,
  type ColorSchemePreference,
  KbdShortcut,
  LiveStatusRegion,
  ModalDialog,
  ResponsiveTableRegion,
  SortableTh,
  StatusBadge,
  VisuallyHidden,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import {
  AutonomyTier,
  DEMO_IDS,
  JitGrantState,
  SeverityLevel,
  TracePhase,
  VisibilityTier,
  WorkItemKind,
} from "@openmsp/rpc-contracts"
import * as stylex from "@stylexjs/stylex"
import { useLiveQuery } from "@tanstack/react-db"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Link } from "@tanstack/react-router"
import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  type SortingState,
  useReactTable,
} from "@tanstack/react-table"
import { useVirtualizer } from "@tanstack/react-virtual"
import React, { useEffect, useId, useMemo, useRef, useState } from "react"

import { BlastRadiusGraph } from "../components/BlastRadiusGraph"
import { useShellContext } from "../router"
import {
  alarmsCollection,
  approvalsCollection,
  type BrowserRamSessionVault,
  getClients,
  PERSONA_PRESETS,
  refreshCollectionsFromStream,
  runWithResilientRpc,
  upsertCollectionRow,
  type WorkItemRow,
  workItemsCollection,
} from "../runtime/openmsp_data"

const collator = new Intl.Collator("en", { numeric: true, sensitivity: "base" })

/**
 * Safe React inline Markdown token renderer (`**bold**` and `` `code` ``)
 * without `dangerouslySetInnerHTML`.
 */
function renderInlineMarkdown(text: string): React.ReactNode {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g)
  return parts.map((segment, idx) => {
    if (segment.startsWith("**") && segment.endsWith("**") && segment.length > 4) {
      return <strong key={idx}>{segment.slice(2, -2)}</strong>
    }
    if (segment.startsWith("`") && segment.endsWith("`") && segment.length > 2) {
      return (
        <code key={idx} {...stylex.props(styles.inlineCode)}>
          {segment.slice(1, -1)}
        </code>
      )
    }
    return <React.Fragment key={idx}>{segment}</React.Fragment>
  })
}

const styles = stylex.create({
  page: {
    display: "flex",
    flexDirection: "column",
    minHeight: "100dvh",
  },
  topBar: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.75rem",
    flexWrap: "wrap",
    paddingBlock: "0.625rem",
    paddingInline: "1rem",
    backgroundColor: tokens.bgSurface,
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  brandCluster: {
    display: "flex",
    alignItems: "center",
    gap: "0.75rem",
    flexWrap: "wrap",
  },
  appTitle: {
    margin: 0,
    fontSize: "0.9375rem",
    fontWeight: 700,
    letterSpacing: "-0.01em",
  },
  controlCluster: {
    display: "flex",
    alignItems: "center",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  inlineControlGroup: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.375rem",
  },
  inlineControlLabel: {
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
    whiteSpace: "nowrap",
  },
  select: {
    minHeight: "2rem",
    paddingBlock: "0.25rem",
    paddingInline: "0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgSurface,
    color: tokens.textPrimary,
    fontFamily: tokens.fontSans,
    fontSize: "0.78125rem",
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  input: {
    boxSizing: "border-box",
    width: "100%",
    minHeight: "2.125rem",
    paddingBlock: "0.375rem",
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
  textarea: {
    boxSizing: "border-box",
    width: "100%",
    minHeight: "5.25rem",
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
  mainBody: {
    display: "flex",
    flexDirection: "column",
    gap: "0.75rem",
    padding: "0.875rem 1rem",
    flex: 1,
  },
  queueSection: {
    display: "flex",
    flexDirection: "column",
    gap: "0.5rem",
  },
  sectionBar: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.75rem",
    flexWrap: "wrap",
  },
  sectionHeading: {
    margin: 0,
    fontSize: "0.8125rem",
    fontWeight: 650,
  },
  shortcutBar: {
    display: "flex",
    alignItems: "center",
    gap: "0.625rem",
    color: tokens.textSecondary,
    fontSize: "0.75rem",
    flexWrap: "wrap",
  },
  table: {
    width: "100%",
    minWidth: "47.5rem",
    borderCollapse: "collapse",
    tableLayout: "fixed",
  },
  tr: {
    cursor: "pointer",
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
    ":hover": {
      backgroundColor: tokens.bgSubtle,
    },
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineOffset: "-2px",
      outlineColor: tokens.focusRing,
    },
  },
  trSelected: {
    backgroundColor: tokens.bgSelected,
  },
  td: {
    paddingBlock: "0.5rem",
    paddingInline: "0.75rem",
    fontSize: "0.78125rem",
    overflow: "hidden",
    textOverflow: "ellipsis",
    whiteSpace: "nowrap",
    fontVariantNumeric: "tabular-nums",
  },
  monoKey: {
    fontFamily: tokens.fontMono,
    fontSize: "0.75rem",
    fontWeight: 600,
  },
  inlineCode: {
    fontFamily: tokens.fontMono,
    fontSize: "0.75rem",
    paddingInline: "0.25rem",
    paddingBlock: "0.0625rem",
    borderRadius: "0.1875rem",
    backgroundColor: tokens.bgSubtle,
  },
  spacerTd: (heightPx: number) => ({
    height: `${heightPx}px`,
    padding: 0,
    borderWidth: 0,
  }),
  threePaneGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(20.625rem, 1fr))",
    gap: "0.75rem",
    alignItems: "start",
  },
  pane: {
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
  paneHeader: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    paddingBottom: "0.5rem",
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  paneTitle: {
    margin: 0,
    fontSize: "0.8125rem",
    fontWeight: 650,
  },
  descriptionText: {
    margin: 0,
    fontSize: "0.8125rem",
    color: tokens.textPrimary,
  },
  timelineList: {
    display: "flex",
    flexDirection: "column",
    gap: "0.5rem",
    maxHeight: "17.5rem",
    overflowY: "auto",
  },
  timelineCard: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    padding: "0.5rem 0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
  },
  timelineMeta: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    fontSize: "0.6875rem",
    color: tokens.textSecondary,
  },
  formStack: {
    display: "flex",
    flexDirection: "column",
    gap: "0.5rem",
  },
  buttonRow: {
    display: "flex",
    alignItems: "center",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  quorumBox: {
    display: "flex",
    flexDirection: "column",
    gap: "0.5rem",
    padding: "0.625rem 0.75rem",
    borderRadius: tokens.radiusMd,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.warningBorder,
    backgroundColor: tokens.warningBg,
  },
  errorBanner: {
    display: "flex",
    flexDirection: "column",
    gap: "0.5rem",
    padding: "0.625rem 0.75rem",
    borderRadius: tokens.radiusMd,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.criticalBorder,
    backgroundColor: tokens.criticalBg,
    color: tokens.criticalText,
  },
  infoBanner: {
    display: "flex",
    flexDirection: "column",
    gap: "0.5rem",
    padding: "0.625rem 0.75rem",
    borderRadius: tokens.radiusMd,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.healthyBorder,
    backgroundColor: tokens.healthyBg,
    color: tokens.healthyText,
  },
  codeBlock: {
    margin: 0,
    padding: "0.5rem 0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
    color: tokens.textPrimary,
    fontFamily: tokens.fontMono,
    fontSize: "0.6875rem",
    overflowX: "auto",
    whiteSpace: "pre-wrap",
    wordBreak: "break-all",
  },
  navLink: {
    display: "inline-flex",
    alignItems: "center",
    minHeight: "2rem",
    paddingInline: "0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    color: tokens.textPrimary,
    textDecoration: "none",
    fontSize: "0.78125rem",
    fontWeight: 550,
    ":hover": {
      backgroundColor: tokens.bgSubtle,
    },
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  paletteList: {
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
    marginTop: "0.625rem",
  },
  fieldLabel: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
  },
})

const formatDuration = (secs: number) => {
  const m = Math.floor(secs / 60)
  const s = secs % 60
  return `${m}m ${String(s).padStart(2, "0")}s`
}

const formatTierShort = (tier: AutonomyTier | undefined) => {
  switch (tier) {
    case AutonomyTier.AUTONOMY_TIER_0_OBSERVE:
      return "Tier 0 Observe"
    case AutonomyTier.AUTONOMY_TIER_1_SUPERVISED:
      return "Tier 1 Supervised"
    case AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT:
      return "Tier 2 Autopilot"
    case AutonomyTier.AUTONOMY_TIER_3_AUTONOMOUS:
      return "Tier 3 Autonomous"
    default:
      return "Disabled"
  }
}

const severityTone = (sev: SeverityLevel) => {
  if (sev === SeverityLevel.CRITICAL || sev === SeverityLevel.MAJOR) return "critical" as const
  if (sev === SeverityLevel.MINOR || sev === SeverityLevel.WARNING) return "warning" as const
  return "healthy" as const
}

const visibilityLabel = (v: VisibilityTier) => {
  if (v === VisibilityTier.MSP_INTERNAL) return "MSP Internal"
  if (v === VisibilityTier.TENANT_INTERNAL) return "Tenant IT"
  return "Public Requester"
}

const columnHelper = createColumnHelper<WorkItemRow>()

export function OperatorConsole(props: {
  readonly scheme: ColorSchemePreference
  readonly onChangeScheme: (next: ColorSchemePreference) => void
  readonly sessionVault: BrowserRamSessionVault | null
}) {
  const queryClient = useQueryClient()
  const { persona, devAuthEnabled, switchPersona } = useShellContext()

  const headingId = useId()
  const tableCaptionId = useId()
  const personaSelectId = useId()
  const tenantSelectId = useId()
  const schemeSelectId = useId()
  const noteVisSelectId = useId()
  const noteTextareaId = useId()
  const paletteInputId = useId()
  const jitTicketInputId = useId()
  const jitReasonInputId = useId()
  const modifyPayloadId = useId()

  const tableContainerRef = useRef<HTMLDivElement | null>(null)
  const quorumSectionRef = useRef<HTMLDivElement | null>(null)

  const [selectedTenantId, setSelectedTenantId] = useState<string>("ALL")
  const [selectedWorkItemId, setSelectedWorkItemId] = useState<string>(
    DEMO_IDS.workItemFjordBank1042,
  )
  const [sorting, setSorting] = useState<SortingState>([{ id: "priority", desc: false }])
  const [liveStatus, setLiveStatus] = useState<string>("")

  // Modals (all native HTML5 <dialog> via @openmsp/ui ModalDialog)
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [paletteQuery, setPaletteQuery] = useState("")
  const [jitModalTenantId, setJitModalTenantId] = useState<string | null>(null)
  const [jitTicketKey, setJitTicketKey] = useState("ND-SEC-881")
  const [jitReason, setJitReason] = useState(
    "Investigate sovereign airgap alert ND-SEC-881",
  )
  const [modifyModalAprId, setModifyModalAprId] = useState<string | null>(null)
  const [modifiedPayloadDraft, setModifiedPayloadDraft] = useState("")

  // Timeline composer
  const [noteBody, setNoteBody] = useState("")
  const [noteVisibility, setNoteVisibility] = useState<VisibilityTier>(
    VisibilityTier.TENANT_INTERNAL,
  )
  const [bannerState, setBannerState] = useState<{
    readonly tone: "info" | "error"
    readonly message: string
  } | null>(null)

  useEffect(() => {
    if (persona.role === "client_requester") {
      setNoteVisibility(VisibilityTier.PUBLIC_REQUESTER)
    } else if (
      persona.role !== "msp_operator" &&
      noteVisibility === VisibilityTier.MSP_INTERNAL
    ) {
      setNoteVisibility(VisibilityTier.TENANT_INTERNAL)
    }
    if (persona.boundTenantId) {
      setSelectedTenantId(persona.boundTenantId)
    } else {
      setSelectedTenantId("ALL")
    }
  }, [persona])

  const { data: liveWorkItems } = useLiveQuery(workItemsCollection)
  const { data: liveAlarms } = useLiveQuery(alarmsCollection)
  const { data: liveApprovals } = useLiveQuery(approvalsCollection)

  const tenantsQuery = useQuery({
    queryKey: ["tenants", persona.actorId, persona.role],
    queryFn: () =>
      runWithResilientRpc("PartyService.ListAuthorizedTenants", (c, signal) =>
        c.party.listAuthorizedTenants({}, { signal }),
      ),
  })

  const tenants = tenantsQuery.data?.tenants ?? []
  const tenantNameById = useMemo(() => {
    const m = new Map<string, string>()
    for (const t of tenants) m.set(t.id, t.displayName)
    return m
  }, [tenants])

  const filteredItems = useMemo(() => {
    return (liveWorkItems ?? []).filter((item) => {
      if (selectedTenantId !== "ALL" && item.tenantId !== selectedTenantId) {
        return false
      }
      if (
        persona.role !== "msp_operator" &&
        persona.boundTenantId &&
        item.tenantId !== persona.boundTenantId
      ) {
        return false
      }
      if (
        persona.role === "client_requester" &&
        item.visibility !== VisibilityTier.PUBLIC_REQUESTER
      ) {
        return false
      }
      if (
        persona.role !== "msp_operator" &&
        item.visibility === VisibilityTier.MSP_INTERNAL
      ) {
        return false
      }
      return true
    })
  }, [liveWorkItems, selectedTenantId, persona])

  const activeWorkItem =
    filteredItems.find((w) => w.id === selectedWorkItemId) ?? filteredItems[0]

  const columns = useMemo(
    () => [
      columnHelper.accessor("displayKey", {
        header: "Key",
        sortingFn: (a, b) =>
          collator.compare(a.original.displayKey, b.original.displayKey),
        cell: (info) => <span {...stylex.props(styles.monoKey)}>{info.getValue()}</span>,
      }),
      columnHelper.accessor("tenantId", {
        header: "Tenant",
        sortingFn: (a, b) =>
          collator.compare(
            tenantNameById.get(a.original.tenantId) ?? a.original.tenantId,
            tenantNameById.get(b.original.tenantId) ?? b.original.tenantId,
          ),
        cell: (info) => tenantNameById.get(info.getValue()) ?? info.getValue(),
      }),
      columnHelper.accessor("priority", {
        header: "Priority",
        cell: (info) => (
          <StatusBadge tone={severityTone(info.row.original.severity)}>
            P{info.getValue()}
          </StatusBadge>
        ),
      }),
      columnHelper.accessor("kind", {
        header: "Type",
        cell: (info) =>
          info.getValue() === WorkItemKind.SERVICE_ORDER
            ? "Service Order"
            : "Incident Ticket",
      }),
      columnHelper.accessor("title", {
        header: "Summary",
        sortingFn: (a, b) => collator.compare(a.original.title, b.original.title),
        cell: (info) => info.getValue(),
      }),
      columnHelper.accessor("lifecycleState", {
        header: "State",
        sortingFn: (a, b) =>
          collator.compare(a.original.lifecycleState, b.original.lifecycleState),
        cell: (info) => (
          <StatusBadge
            tone={info.getValue() === "RESOLVED" ? "healthy" : "neutral"}
          >
            {info.getValue()}
          </StatusBadge>
        ),
      }),
      columnHelper.accessor("slaRemainingSecs", {
        header: "SLA Clock",
        cell: (info) =>
          `${formatDuration(info.getValue())} ${info.row.original.slaClockRunning ? "active" : "paused"}`,
      }),
    ],
    [tenantNameById],
  )

  const table = useReactTable({
    data: filteredItems,
    columns,
    state: { sorting },
    onSortingChange: (updater) => {
      const next = typeof updater === "function" ? updater(sorting) : updater
      setSorting(next)
      if (next[0]) {
        setLiveStatus(
          `Sorted triage queue by ${next[0].id}, ${next[0].desc ? "descending" : "ascending"}, ${filteredItems.length} rows`,
        )
      }
    },
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  })

  const { rows } = table.getRowModel()
  const rowVirtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => tableContainerRef.current,
    estimateSize: () => 38,
    overscan: 6,
  })
  const virtualRows = rowVirtualizer.getVirtualItems()
  const totalSize = rowVirtualizer.getTotalSize()
  const paddingTop = virtualRows.length > 0 ? (virtualRows[0]?.start ?? 0) : 0
  const paddingBottom =
    virtualRows.length > 0
      ? totalSize - (virtualRows[virtualRows.length - 1]?.end ?? 0)
      : 0

  const anyModalOpen =
    paletteOpen || jitModalTenantId !== null || modifyModalAprId !== null

  // Active Incident Queries (all scoped by persona.actorId & persona.role)
  const timelineQuery = useQuery({
    queryKey: [
      "timeline",
      persona.actorId,
      persona.role,
      activeWorkItem?.tenantId,
      activeWorkItem?.id,
    ],
    enabled: Boolean(activeWorkItem),
    queryFn: () =>
      runWithResilientRpc("OperationsService.ListTimelineEntries", (c, signal) =>
        c.operations.listTimelineEntries(
          {
            tenantId: activeWorkItem!.tenantId,
            workItemId: activeWorkItem!.id,
          },
          { signal },
        ),
      ),
  })

  const blastQuery = useQuery({
    queryKey: [
      "blast-radius",
      persona.actorId,
      persona.role,
      activeWorkItem?.tenantId,
      activeWorkItem?.primaryResourceUri,
    ],
    enabled: Boolean(activeWorkItem?.primaryResourceUri) && persona.role !== "client_requester",
    queryFn: () =>
      runWithResilientRpc("TopologyService.GetBlastRadius", (c, signal) =>
        c.topology.getBlastRadius(
          {
            targetTenantId: activeWorkItem!.tenantId,
            targetSidUris: [activeWorkItem!.primaryResourceUri],
          },
          { signal },
        ),
      ),
  })

  const changesQuery = useQuery({
    queryKey: [
      "recent-changes",
      persona.actorId,
      persona.role,
      activeWorkItem?.tenantId,
      activeWorkItem?.primaryResourceUri,
    ],
    enabled: Boolean(activeWorkItem?.primaryResourceUri) && persona.role !== "client_requester",
    queryFn: () =>
      runWithResilientRpc("TopologyService.CorrelateRecentChanges", (c, signal) =>
        c.topology.correlateRecentChanges(
          {
            tenantId: activeWorkItem!.tenantId,
            originSidUri: activeWorkItem!.primaryResourceUri,
            lookbackSeconds: 7200,
            maxHops: 4,
          },
          { signal },
        ),
      ),
  })

  const agentExecQuery = useQuery({
    queryKey: [
      "agent-executions",
      persona.actorId,
      persona.role,
      activeWorkItem?.tenantId,
      activeWorkItem?.id,
    ],
    enabled: Boolean(activeWorkItem) && persona.role !== "client_requester",
    queryFn: async ({ signal }) => {
      const list = await runWithResilientRpc(
        "IntelligenceService.ListAgentExecutions",
        (c, innerSignal) =>
          c.intelligence.listAgentExecutions(
            {
              tenantId: activeWorkItem!.tenantId,
              workItemId: activeWorkItem!.id,
            },
            { signal: innerSignal },
          ),
      )
      const first = list.executions[0]
      if (!first) return { execution: null, frames: [] }
      const frames = []
      try {
        for await (const msg of getClients().intelligence.streamAgentTrace(
          {
            tenantId: first.tenantId,
            agentExecutionId: first.id,
          },
          { signal },
        )) {
          if (msg.frame) frames.push(msg.frame)
        }
      } catch {
        // Aborted or stream closed cleanly
      }
      return { execution: first, frames }
    },
  })

  const activeApproval = (liveApprovals ?? []).find(
    (a) => a.workItemId === activeWorkItem?.id,
  )
  const activeAlarms = (liveAlarms ?? []).filter(
    (a) => a.workItemId === activeWorkItem?.id,
  )

  const handleTransitionState = async (targetState: string, reason: string) => {
    if (!activeWorkItem) return
    try {
      await runWithResilientRpc("OperationsService.TransitionWorkItem", (c, signal) =>
        c.operations.transitionWorkItem(
          {
            tenantId: activeWorkItem.tenantId,
            workItemId: activeWorkItem.id,
            targetLifecycleState: targetState,
            statusChangeReason: reason,
            commentMd: `Transitioned to ${targetState}: ${reason}`,
            commentVisibility:
              persona.role === "client_requester"
                ? VisibilityTier.PUBLIC_REQUESTER
                : VisibilityTier.TENANT_INTERNAL,
          },
          { signal },
        ),
      )
      upsertCollectionRow(workItemsCollection, {
        ...activeWorkItem,
        lifecycleState: targetState,
        slaClockRunning:
          !targetState.startsWith("AWAITING_") &&
          targetState !== "RESOLVED" &&
          targetState !== "CLOSED",
      })
      setLiveStatus(`${activeWorkItem.displayKey} transitioned to ${targetState}`)
      await queryClient.invalidateQueries({ queryKey: ["timeline"] })
    } catch (err) {
      setBannerState({
        tone: "error",
        message: err instanceof Error ? err.message : "State transition rejected",
      })
    }
  }

  // Keyboard Triage Shortcuts: J / K / A / S / Cmd+K (with modifier & modal guards)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === "k") {
        e.preventDefault()
        setPaletteOpen((prev) => !prev)
        return
      }
      if (anyModalOpen || e.metaKey || e.ctrlKey || e.altKey) {
        return
      }
      const targetEl = e.target as HTMLElement | null
      const tag = targetEl?.tagName
      if (
        tag === "INPUT" ||
        tag === "TEXTAREA" ||
        tag === "SELECT" ||
        tag === "BUTTON" ||
        targetEl?.isContentEditable
      ) {
        return
      }
      if (e.key === "j" || e.key === "k") {
        if (rows.length === 0) return
        e.preventDefault()
        const idx = rows.findIndex((r) => r.original.id === activeWorkItem?.id)
        const baseIdx = idx === -1 ? 0 : idx
        const nextIdx =
          e.key === "j"
            ? Math.min(rows.length - 1, baseIdx + 1)
            : Math.max(0, baseIdx - 1)
        const target = rows[nextIdx]?.original
        if (target) {
          setSelectedWorkItemId(target.id)
          rowVirtualizer.scrollToIndex(nextIdx, { align: "auto" })
          setLiveStatus(`Selected ${target.displayKey}`)
        }
      } else if (e.key === "s") {
        quorumSectionRef.current?.scrollIntoView({ behavior: "smooth" })
      } else if (e.key === "a" && activeWorkItem) {
        void handleTransitionState("IN_PROGRESS", "Acknowledged via keyboard shortcut")
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [rows, activeWorkItem, anyModalOpen, rowVirtualizer])

  const handleTenantSelect = (nextTenantId: string) => {
    if (nextTenantId !== "ALL") {
      const tenant = tenants.find((t) => t.id === nextTenantId)
      if (
        persona.role === "msp_operator" &&
        tenant?.autonomyGovernance?.requireJitForMsp
      ) {
        setJitModalTenantId(nextTenantId)
        return
      }
    }
    setSelectedTenantId(nextTenantId)
  }

  const handleRequestJit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!jitModalTenantId) return
    try {
      const res = await runWithResilientRpc(
        "PartyService.RequestJitElevation",
        (c, signal) =>
          c.party.requestJitElevation(
            {
              tenantId: jitModalTenantId,
              verifiedWorkItemId: jitTicketKey,
              durationSeconds: 1800,
              justification: jitReason,
            },
            { signal },
          ),
      )
      const isPending = res.state !== JitGrantState.ACTIVE
      setLiveStatus(
        isPending
          ? `JIT break-glass approval queued for ${res.tenantId}`
          : `JIT break-glass active for ${res.tenantId}`,
      )
      setBannerState({
        tone: "info",
        message: isPending
          ? `JIT Break-Glass pending approval (${res.pendingApprovalRequestId}) on ${res.tenantId}.`
          : `JIT Break-Glass granted on ${res.tenantId} (audit seal ${res.auditSeal?.entryHash.slice(0, 14) ?? "verified"}).`,
      })
      if (!isPending) {
        setSelectedTenantId(jitModalTenantId)
      }
      setJitModalTenantId(null)
      await queryClient.invalidateQueries({ queryKey: ["tenants"] })
      await refreshCollectionsFromStream()
    } catch (err) {
      setBannerState({
        tone: "error",
        message:
          err instanceof Error ? err.message : "JIT break-glass verification failed",
      })
    }
  }

  const handleAppendNote = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeWorkItem || !noteBody.trim()) return
    try {
      await runWithResilientRpc("OperationsService.AppendTimelineEntry", (c, signal) =>
        c.operations.appendTimelineEntry(
          {
            tenantId: activeWorkItem.tenantId,
            workItemId: activeWorkItem.id,
            entryType: "OPERATOR_NOTE",
            visibility: noteVisibility,
            bodyMd: noteBody.trim(),
          },
          { signal },
        ),
      )
      setNoteBody("")
      setLiveStatus("Posted timeline note")
      await queryClient.invalidateQueries({ queryKey: ["timeline"] })
    } catch (err) {
      setBannerState({
        tone: "error",
        message: err instanceof Error ? err.message : "Failed to post timeline note",
      })
    }
  }

  const handleDecideApproval = async (
    approved: boolean,
    modifiedPayload?: string,
  ) => {
    if (!activeApproval) return
    try {
      const res = await runWithResilientRpc(
        "IntelligenceService.DecideApprovalRequest",
        (c, signal) =>
          c.intelligence.decideApprovalRequest(
            {
              tenantId: activeApproval.tenantId,
              approvalRequestId: activeApproval.id,
              expectedPayloadJcsSha256: activeApproval.currentPayloadJcsSha256,
              approved,
              modifiedPayloadJson: modifiedPayload,
              decisionReason:
                modifiedPayload && modifiedPayload.trim() !== ""
                  ? `Modified payload by ${persona.displayName}`
                  : approved
                    ? `Signed by ${persona.displayName}`
                    : `Rejected by ${persona.displayName}`,
            },
            { signal },
          ),
      )
      if (res.approval) {
        upsertCollectionRow(approvalsCollection, {
          id: res.approval.id,
          tenantId: res.approval.tenantId,
          workItemId: res.approval.workItemId,
          agentExecutionId: res.approval.agentExecutionId,
          mcpToolName: res.approval.mcpToolName,
          currentPayloadJson: res.approval.currentPayloadJson,
          currentPayloadJcsSha256: res.approval.currentPayloadJcsSha256,
          requireClientProdCosign:
            res.approval.quorum?.requireClientProdCosign ?? true,
          decisionCount: res.approval.decisions.length,
          status: res.approval.status,
          lastModifierPseudonymId: res.approval.lastModifierPseudonymId ?? "",
        })
      }
      if (modifiedPayload && modifiedPayload.trim() !== "") {
        setBannerState({
          tone: "info",
          message: `Payload updated and re-validated via OPA + CypherGuard. Prior votes cleared; two independent approvers other than ${persona.displayName} must now sign.`,
        })
      } else {
        setBannerState({
          tone: "info",
          message: res.quorumFullySatisfied
            ? `Four-eyes quorum satisfied (${activeApproval.id}). Minted single-use JTI ${res.capabilityTokenJti || "token"} and released execution.`
            : !approved
              ? `Rejected approval request ${activeApproval.id}.`
              : `Recorded vote from ${persona.displayName}. Awaiting second co-signer to complete quorum.`,
        })
      }
      setModifyModalAprId(null)
      await queryClient.invalidateQueries({ queryKey: ["agent-executions"] })
      await queryClient.invalidateQueries({ queryKey: ["timeline"] })
      await refreshCollectionsFromStream()
    } catch (err) {
      setBannerState({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Approval decision rejected",
      })
    }
  }

  const handleVerifyAuditLedger = async () => {
    const targetTenant = activeWorkItem?.tenantId ?? DEMO_IDS.tenantFjordBank
    try {
      const res = await runWithResilientRpc(
        "AuditService.VerifyAuditChain",
        (c, signal) =>
          c.audit.verifyAuditChain({ tenantId: targetTenant }, { signal }),
      )
      setBannerState({
        tone: res.chainIntact && res.openbaoHmacsVerified ? "info" : "error",
        message: `Audit Ledger (${targetTenant}): Chain intact=${String(res.chainIntact)}, OpenBao Transit HMACs verified=${String(res.openbaoHmacsVerified)}, entries=${String(res.verifiedEntryCount)}.`,
      })
    } catch (err) {
      setBannerState({
        tone: "error",
        message: err instanceof Error ? err.message : "Audit verification failed",
      })
    }
  }

  const impactedCount = (blastQuery.data?.authorizedImpactedServices ?? []).length
  const isCurrentPersonaModifier =
    Boolean(activeApproval?.lastModifierPseudonymId) &&
    activeApproval?.lastModifierPseudonymId === persona.actorId

  return (
    <div {...stylex.props(styles.page)}>
      <LiveStatusRegion message={liveStatus} />

      <header {...stylex.props(styles.topBar)}>
        <div {...stylex.props(styles.brandCluster)}>
          <h1 {...stylex.props(styles.appTitle)}>OpenMSP Command Console</h1>
          <StatusBadge
            tone={
              props.sessionVault === null
                ? "neutral"
                : props.sessionVault.connectionMode === "live-connectrpc"
                  ? "accent"
                  : "neutral"
            }
          >
            {props.sessionVault === null
              ? "Connecting Sync"
              : props.sessionVault.connectionMode === "live-connectrpc"
                ? "ConnectRPC Live"
                : "Offline Demo Fallback"}
          </StatusBadge>
          <StatusBadge
            tone={props.sessionVault?.cryptoKeyPresent ? "healthy" : "neutral"}
          >
            {props.sessionVault?.cryptoKeyPresent
              ? "RAM AES-256-GCM Vault"
              : "RAM Vault Pending"}
          </StatusBadge>
        </div>

        <div {...stylex.props(styles.controlCluster)}>
          {devAuthEnabled ? (
            <div {...stylex.props(styles.inlineControlGroup)}>
              <label
                htmlFor={personaSelectId}
                {...stylex.props(styles.inlineControlLabel)}
              >
                Persona
              </label>
              <select
                id={personaSelectId}
                value={persona.actorId}
                onChange={(e) => {
                  const next =
                    PERSONA_PRESETS.find((p) => p.actorId === e.target.value) ??
                    PERSONA_PRESETS[0]!
                  void switchPersona(next)
                }}
                {...stylex.props(styles.select)}
              >
                {PERSONA_PRESETS.map((p) => (
                  <option key={p.actorId} value={p.actorId}>
                    {p.displayName}
                  </option>
                ))}
              </select>
            </div>
          ) : (
            <StatusBadge tone="neutral">{persona.displayName}</StatusBadge>
          )}

          <div {...stylex.props(styles.inlineControlGroup)}>
            <label
              htmlFor={tenantSelectId}
              {...stylex.props(styles.inlineControlLabel)}
            >
              Tenant
            </label>
            <select
              id={tenantSelectId}
              value={selectedTenantId}
              onChange={(e) => handleTenantSelect(e.target.value)}
              {...stylex.props(styles.select)}
            >
              {persona.role === "msp_operator" ? (
                <option value="ALL">All Authorized Tenants</option>
              ) : null}
              {tenants.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.displayName} ({formatTierShort(t.defaultAutonomyTier)}
                  {t.autonomyGovernance?.requireJitForMsp ? ", JIT Lockbox" : ""})
                </option>
              ))}
            </select>
          </div>

          {persona.role === "msp_operator" ? (
            <Button compact onClick={handleVerifyAuditLedger}>
              Verify Audit Chain
            </Button>
          ) : null}

          <Button compact onClick={() => setPaletteOpen(true)}>
            Commands <KbdShortcut keys="⌘K" />
          </Button>

          <Link to="/portal" {...stylex.props(styles.navLink)}>
            Client Portal
          </Link>

          <div {...stylex.props(styles.inlineControlGroup)}>
            <label
              htmlFor={schemeSelectId}
              {...stylex.props(styles.inlineControlLabel)}
            >
              Theme
            </label>
            <select
              id={schemeSelectId}
              value={props.scheme}
              onChange={(e) =>
                props.onChangeScheme(e.target.value as ColorSchemePreference)
              }
              {...stylex.props(styles.select)}
            >
              <option value="system">System</option>
              <option value="light">Light</option>
              <option value="dark">Dark</option>
            </select>
          </div>
        </div>
      </header>

      <main {...stylex.props(styles.mainBody)}>
        {bannerState ? (
          <div
            role={bannerState.tone === "error" ? "alert" : "status"}
            {...stylex.props(
              bannerState.tone === "error"
                ? styles.errorBanner
                : styles.infoBanner,
            )}
          >
            <div {...stylex.props(styles.sectionBar)}>
              <span>{bannerState.message}</span>
              <Button compact onClick={() => setBannerState(null)}>
                Dismiss
              </Button>
            </div>
          </div>
        ) : null}

        <section
          aria-labelledby={headingId}
          {...stylex.props(styles.queueSection)}
        >
          <div {...stylex.props(styles.sectionBar)}>
            <h2 id={headingId} {...stylex.props(styles.sectionHeading)}>
              Triage Queue ({rows.length})
            </h2>
            <div {...stylex.props(styles.shortcutBar)}>
              <span>
                <KbdShortcut keys="J" /> / <KbdShortcut keys="K" /> Select
              </span>
              <span>
                <KbdShortcut keys="A" /> Acknowledge
              </span>
              <span>
                <KbdShortcut keys="S" /> Quorum
              </span>
            </div>
          </div>

          <ResponsiveTableRegion
            ariaLabelledBy={tableCaptionId}
            maxHeight="14rem"
            containerRef={tableContainerRef}
          >
            <table {...stylex.props(styles.table)}>
              <VisuallyHidden as="caption" id={tableCaptionId}>
                Cross-tenant incident and service order triage queue
              </VisuallyHidden>
              <thead>
                {table.getHeaderGroups().map((hg) => (
                  <tr key={hg.id}>
                    {hg.headers.map((header) => {
                      const sorted = header.column.getIsSorted()
                      const dir =
                        sorted === "asc"
                          ? "ascending"
                          : sorted === "desc"
                            ? "descending"
                            : "none"
                      return (
                        <SortableTh
                          key={header.id}
                          label={String(header.column.columnDef.header)}
                          sortDirection={dir}
                          onToggleSort={
                            header.column.getCanSort()
                              ? () => header.column.toggleSorting()
                              : undefined
                          }
                        />
                      )
                    })}
                  </tr>
                ))}
              </thead>
              <tbody>
                {paddingTop > 0 ? (
                  <tr aria-hidden="true">
                    <td
                      colSpan={columns.length}
                      {...stylex.props(styles.spacerTd(paddingTop))}
                    />
                  </tr>
                ) : null}
                {(virtualRows.length > 0
                  ? virtualRows.map((vr) => rows[vr.index]!)
                  : rows
                ).map((row) => {
                  const isSelected = row.original.id === activeWorkItem?.id
                  return (
                    <tr
                      key={row.id}
                      tabIndex={0}
                      aria-selected={isSelected}
                      onClick={() => setSelectedWorkItemId(row.original.id)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault()
                          setSelectedWorkItemId(row.original.id)
                        }
                      }}
                      {...stylex.props(styles.tr, isSelected && styles.trSelected)}
                    >
                      {row.getVisibleCells().map((cell) => (
                        <td key={cell.id} {...stylex.props(styles.td)}>
                          {flexRender(
                            cell.column.columnDef.cell,
                            cell.getContext(),
                          )}
                        </td>
                      ))}
                    </tr>
                  )
                })}
                {paddingBottom > 0 ? (
                  <tr aria-hidden="true">
                    <td
                      colSpan={columns.length}
                      {...stylex.props(styles.spacerTd(paddingBottom))}
                    />
                  </tr>
                ) : null}
              </tbody>
            </table>
          </ResponsiveTableRegion>
        </section>

        {activeWorkItem ? (
          <div {...stylex.props(styles.threePaneGrid)}>
            {/* Pane 1: 3-Tier Timeline & SLA Controls */}
            <section {...stylex.props(styles.pane)}>
              <div {...stylex.props(styles.paneHeader)}>
                <h3 {...stylex.props(styles.paneTitle)}>
                  {activeWorkItem.displayKey} Timeline
                </h3>
                <StatusBadge
                  tone={activeWorkItem.slaClockRunning ? "warning" : "neutral"}
                >
                  SLA {formatDuration(activeWorkItem.slaRemainingSecs)}{" "}
                  {activeWorkItem.slaClockRunning ? "Running" : "Paused"}
                </StatusBadge>
              </div>

              <p {...stylex.props(styles.descriptionText)}>
                {renderInlineMarkdown(activeWorkItem.descriptionMd)}
              </p>

              {persona.role !== "client_requester" ? (
                <div {...stylex.props(styles.buttonRow)}>
                  <Button
                    compact
                    onClick={() =>
                      handleTransitionState(
                        "AWAITING_CLIENT_SIGN_OFF",
                        "Paused SLA awaiting client window confirmation",
                      )
                    }
                  >
                    Pause SLA
                  </Button>
                  <Button
                    compact
                    onClick={() =>
                      handleTransitionState(
                        "IN_PROGRESS",
                        "Resumed active investigation",
                      )
                    }
                  >
                    Resume Active
                  </Button>
                  <Button
                    compact
                    variant="primary"
                    onClick={() =>
                      handleTransitionState(
                        "RESOLVED",
                        "Service SLO restored and verified",
                      )
                    }
                  >
                    Mark Resolved
                  </Button>
                </div>
              ) : null}

              {activeAlarms.length > 0 ? (
                <div>
                  <strong>Correlated Alarms ({activeAlarms.length})</strong>
                  <div {...stylex.props(styles.timelineList)}>
                    {activeAlarms.map((al) => (
                      <div key={al.id} {...stylex.props(styles.timelineCard)}>
                        <div {...stylex.props(styles.timelineMeta)}>
                          <span>{al.probableCause}</span>
                          <StatusBadge tone={severityTone(al.severity)}>
                            ALM-{al.id.slice(-6).toUpperCase()}
                          </StatusBadge>
                        </div>
                        <span>{al.specificProblem}</span>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}

              <div {...stylex.props(styles.timelineList)}>
                {(timelineQuery.data?.entries ?? []).map((entry) => (
                  <div key={entry.id} {...stylex.props(styles.timelineCard)}>
                    <div {...stylex.props(styles.timelineMeta)}>
                      <strong>{entry.authorPseudonymId}</strong>
                      <StatusBadge
                        tone={
                          entry.visibility === VisibilityTier.MSP_INTERNAL
                            ? "warning"
                            : "neutral"
                        }
                      >
                        {visibilityLabel(entry.visibility)}
                      </StatusBadge>
                    </div>
                    <div>{renderInlineMarkdown(entry.bodyTokenizedMd)}</div>
                  </div>
                ))}
              </div>

              <form onSubmit={handleAppendNote} {...stylex.props(styles.formStack)}>
                <div {...stylex.props(styles.sectionBar)}>
                  <div {...stylex.props(styles.inlineControlGroup)}>
                    <label
                      htmlFor={noteVisSelectId}
                      {...stylex.props(styles.inlineControlLabel)}
                    >
                      Visibility
                    </label>
                    <select
                      id={noteVisSelectId}
                      value={noteVisibility}
                      onChange={(e) =>
                        setNoteVisibility(Number(e.target.value) as VisibilityTier)
                      }
                      {...stylex.props(styles.select)}
                    >
                      {persona.role === "msp_operator" ? (
                        <option value={VisibilityTier.MSP_INTERNAL}>
                          MSP Internal Only
                        </option>
                      ) : null}
                      {persona.role !== "client_requester" ? (
                        <option value={VisibilityTier.TENANT_INTERNAL}>
                          Tenant IT Staff
                        </option>
                      ) : null}
                      <option value={VisibilityTier.PUBLIC_REQUESTER}>
                        Public Requester
                      </option>
                    </select>
                  </div>
                  <Button type="submit" compact variant="primary">
                    Post Note
                  </Button>
                </div>
                <label htmlFor={noteTextareaId} {...stylex.props(styles.fieldLabel)}>
                  <span>Note</span>
                  <textarea
                    id={noteTextareaId}
                    placeholder="Diagnostic finding or client update"
                    value={noteBody}
                    onChange={(e) => setNoteBody(e.target.value)}
                    {...stylex.props(styles.textarea)}
                  />
                </label>
              </form>
            </section>

            {/* Pane 2: Interactive SID Blast-Radius & Change Correlation Graph */}
            <section {...stylex.props(styles.pane)}>
              <div {...stylex.props(styles.paneHeader)}>
                <h3 {...stylex.props(styles.paneTitle)}>Topology Blast Radius</h3>
                <StatusBadge tone={impactedCount > 0 ? "critical" : "neutral"}>
                  {impactedCount} Services Impacted
                </StatusBadge>
              </div>

              <BlastRadiusGraph
                nodes={blastQuery.data?.subgraphNodes ?? []}
                edges={blastQuery.data?.subgraphEdges ?? []}
                impactedServices={
                  blastQuery.data?.authorizedImpactedServices ?? []
                }
                redactedSummary={blastQuery.data?.redactedSummary}
                correlatedChanges={changesQuery.data?.changes ?? []}
                primaryResourceUri={activeWorkItem.primaryResourceUri}
              />
            </section>

            {/* Pane 3: AI Flight Recorder & Four-Eyes Approval Quorum */}
            <section ref={quorumSectionRef} {...stylex.props(styles.pane)}>
              <div {...stylex.props(styles.paneHeader)}>
                <h3 {...stylex.props(styles.paneTitle)}>
                  Flight Recorder &amp; Quorum
                </h3>
                <StatusBadge tone="accent">
                  {agentExecQuery.data?.execution?.status ?? "IDLE"}
                </StatusBadge>
              </div>

              {activeApproval ? (
                <div {...stylex.props(styles.quorumBox)}>
                  <div {...stylex.props(styles.sectionBar)}>
                    <strong>Quorum: {activeApproval.mcpToolName}</strong>
                    <StatusBadge
                      tone={
                        activeApproval.status === "APPROVED"
                          ? "healthy"
                          : activeApproval.status === "REJECTED"
                            ? "critical"
                            : "warning"
                      }
                    >
                      {activeApproval.status} ({activeApproval.decisionCount} votes)
                    </StatusBadge>
                  </div>
                  <div>
                    JCS SHA-256:{" "}
                    <code {...stylex.props(styles.inlineCode)}>
                      {activeApproval.currentPayloadJcsSha256.slice(0, 20)}…
                    </code>
                  </div>
                  <div>
                    Required: MSP SRE +{" "}
                    {activeApproval.requireClientProdCosign
                      ? "Client Production Owner"
                      : "MSP Peer"}
                  </div>
                  {activeApproval.lastModifierPseudonymId ? (
                    <div>
                      Edited by{" "}
                      <code {...stylex.props(styles.inlineCode)}>
                        {activeApproval.lastModifierPseudonymId}
                      </code>{" "}
                      (independent approvers required)
                    </div>
                  ) : null}
                  <pre {...stylex.props(styles.codeBlock)}>
                    {activeApproval.currentPayloadJson}
                  </pre>

                  {activeApproval.status === "PENDING" &&
                  persona.role !== "client_requester" ? (
                    <div {...stylex.props(styles.buttonRow)}>
                      <Button
                        compact
                        variant="primary"
                        disabled={isCurrentPersonaModifier}
                        onClick={() => handleDecideApproval(true)}
                      >
                        {isCurrentPersonaModifier
                          ? "Edited by You (Co-Signer Needed)"
                          : `Approve as ${persona.role === "msp_operator" ? "MSP SRE" : "Client Owner"}`}
                      </Button>
                      <Button
                        compact
                        onClick={() => {
                          setModifiedPayloadDraft(activeApproval.currentPayloadJson)
                          setModifyModalAprId(activeApproval.id)
                        }}
                      >
                        Modify Payload
                      </Button>
                      <Button
                        compact
                        variant="danger"
                        onClick={() => handleDecideApproval(false)}
                      >
                        Reject
                      </Button>
                    </div>
                  ) : null}
                </div>
              ) : null}

              <div {...stylex.props(styles.timelineList)}>
                {(agentExecQuery.data?.frames ?? []).map((frame) => (
                  <div
                    key={String(frame.stepIndex)}
                    {...stylex.props(styles.timelineCard)}
                  >
                    <div {...stylex.props(styles.timelineMeta)}>
                      <span>Step {String(frame.stepIndex)}</span>
                      <StatusBadge
                        tone={
                          frame.phase === TracePhase.COMPLETE
                            ? "healthy"
                            : frame.phase === TracePhase.ERROR
                              ? "critical"
                              : frame.phase === TracePhase.AWAITING_APPROVAL
                                ? "warning"
                                : "neutral"
                        }
                      >
                        {TracePhase[frame.phase]}
                      </StatusBadge>
                    </div>
                    <div>{renderInlineMarkdown(frame.summary)}</div>
                  </div>
                ))}
              </div>
            </section>
          </div>
        ) : null}
      </main>

      {/* Native <dialog> 1: Command Palette (Cmd+K) */}
      <ModalDialog
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        title="Command Palette"
      >
        <search>
          <label htmlFor={paletteInputId} {...stylex.props(styles.fieldLabel)}>
            <span>Filter work items or audit commands</span>
            <input
              id={paletteInputId}
              type="search"
              autoFocus
              value={paletteQuery}
              onChange={(e) => setPaletteQuery(e.target.value)}
              {...stylex.props(styles.input)}
            />
          </label>
        </search>
        <div {...stylex.props(styles.paletteList)}>
          {filteredItems
            .filter((item) =>
              `${item.displayKey} ${item.title}`
                .toLowerCase()
                .includes(paletteQuery.toLowerCase()),
            )
            .map((item) => (
              <Button
                key={item.id}
                onClick={() => {
                  setSelectedWorkItemId(item.id)
                  setPaletteOpen(false)
                }}
              >
                Inspect {item.displayKey}: {item.title}
              </Button>
            ))}
          {persona.role === "msp_operator" ? (
            <Button
              onClick={() => {
                setPaletteOpen(false)
                void handleVerifyAuditLedger()
              }}
            >
              Verify RFC-8785 JCS + OpenBao HMAC Audit Chain
            </Button>
          ) : null}
        </div>
      </ModalDialog>

      {/* Native <dialog> 2: Ticket-Verified / Customer Lockbox JIT Break-Glass */}
      <ModalDialog
        open={jitModalTenantId !== null}
        onClose={() => setJitModalTenantId(null)}
        allowBackdropDismiss={false}
        title="Request JIT Break-Glass Elevation"
      >
        <form onSubmit={handleRequestJit} {...stylex.props(styles.formStack)}>
          <p
            id={`${jitTicketInputId}-hint`}
            {...stylex.props(styles.descriptionText)}
          >
            Tenant{" "}
            <strong>
              {tenantNameById.get(jitModalTenantId ?? "") ?? jitModalTenantId}
            </strong>{" "}
            enforces zero standing MSP privileges. Enter an active incident key
            (such as <code {...stylex.props(styles.inlineCode)}>ND-SEC-881</code>)
            to open a time-boxed, audit-sealed grant.
          </p>
          <label htmlFor={jitTicketInputId} {...stylex.props(styles.fieldLabel)}>
            <span>Active Ticket or Alarm Key</span>
            <input
              id={jitTicketInputId}
              aria-describedby={`${jitTicketInputId}-hint`}
              required
              autoFocus
              value={jitTicketKey}
              onChange={(e) => setJitTicketKey(e.target.value)}
              {...stylex.props(styles.input)}
            />
          </label>
          <label htmlFor={jitReasonInputId} {...stylex.props(styles.fieldLabel)}>
            <span>Forensic Justification (at least 10 characters)</span>
            <textarea
              id={jitReasonInputId}
              required
              minLength={10}
              value={jitReason}
              onChange={(e) => setJitReason(e.target.value)}
              {...stylex.props(styles.textarea)}
            />
          </label>
          <div {...stylex.props(styles.buttonRow)}>
            <Button type="submit" variant="primary">
              Request 30m JIT Elevation
            </Button>
            <Button onClick={() => setJitModalTenantId(null)}>Cancel</Button>
          </div>
        </form>
      </ModalDialog>

      {/* Native <dialog> 3: Modify & Re-Validate MCP Payload (Decision #4 Four-Eyes Rule) */}
      <ModalDialog
        open={modifyModalAprId !== null}
        onClose={() => setModifyModalAprId(null)}
        allowBackdropDismiss={false}
        title="Modify Payload & Re-Validate Policy"
      >
        <div {...stylex.props(styles.formStack)}>
          <p {...stylex.props(styles.descriptionText)}>
            Saving a modified JSON payload re-runs CypherGuard blast-radius and OPA
            Rego v1 checks, resets prior votes, and records you as co-author so
            independent approvers must sign the updated digest.
          </p>
          <label htmlFor={modifyPayloadId} {...stylex.props(styles.fieldLabel)}>
            <span>MCP Tool Input JSON</span>
            <textarea
              id={modifyPayloadId}
              autoFocus
              value={modifiedPayloadDraft}
              onChange={(e) => setModifiedPayloadDraft(e.target.value)}
              {...stylex.props(styles.textarea)}
            />
          </label>
          <div {...stylex.props(styles.buttonRow)}>
            <Button
              variant="primary"
              onClick={() => handleDecideApproval(true, modifiedPayloadDraft)}
            >
              Save Modified Payload &amp; Reset Votes
            </Button>
            <Button onClick={() => setModifyModalAprId(null)}>Cancel</Button>
          </div>
        </div>
      </ModalDialog>
    </div>
  )
}
