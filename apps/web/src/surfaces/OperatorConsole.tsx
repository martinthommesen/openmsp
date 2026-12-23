import {
  type AgentTraceFrame,
  DEMO_IDS,
  SeverityLevel,
  TracePhase,
  VisibilityTier,
  WorkItemKind,
} from "@openmsp/rpc-contracts"
import {
  Button,
  InlineAlert,
  KbdShortcut,
  LiveStatusRegion,
  ModalDialog,
  ResponsiveTableRegion,
  SlideOverDrawer,
  SortableTh,
  StatusBadge,
  VisuallyHidden,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useLiveQuery } from "@tanstack/react-db"
import { useQuery, useQueryClient } from "@tanstack/react-query"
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
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { WorkItemAttachmentsPanel } from "../components/WorkItemAttachmentsPanel"
import { useShellContext } from "../router"
import {
  alarmsCollection,
  approvalsCollection,
  getClients,
  refreshCollectionsFromStream,
  runWithResilientRpc,
  upsertCollectionRow,
  type WorkItemRow,
  workItemsCollection,
} from "../runtime/openmsp_data"

const collator = new Intl.Collator("en", { numeric: true, sensitivity: "base" })

function renderInlineMarkdown(text: string): React.ReactNode {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g)
  return parts.map((segment, idx) => {
    if (
      segment.startsWith("**") &&
      segment.endsWith("**") &&
      segment.length > 4
    ) {
      return <strong key={idx}>{segment.slice(2, -2)}</strong>
    }
    if (
      segment.startsWith("`") &&
      segment.endsWith("`") &&
      segment.length > 2
    ) {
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
  filterBar: {
    display: "flex",
    alignItems: "flex-end",
    gap: "0.625rem",
    flexWrap: "wrap",
  },
  filterField: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
    flex: "1 1 13rem",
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
    minHeight: "2rem",
    paddingBlock: "0.3125rem",
    paddingInline: "0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgSurface,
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

const severityTone = (sev: SeverityLevel) => {
  if (sev === SeverityLevel.CRITICAL || sev === SeverityLevel.MAJOR)
    return "critical" as const
  if (sev === SeverityLevel.MINOR || sev === SeverityLevel.WARNING)
    return "warning" as const
  return "healthy" as const
}

const visibilityLabel = (v: VisibilityTier) => {
  if (v === VisibilityTier.MSP_INTERNAL) return "MSP Internal"
  if (v === VisibilityTier.TENANT_INTERNAL) return "Tenant IT"
  return "Public Requester"
}

const columnHelper = createColumnHelper<WorkItemRow>()

export function OperatorConsole(props?: {
  readonly initialSelectedItemId?: string
  readonly initialSearchQuery?: string
  readonly onSearchSync?: (next: {
    readonly q: string
    readonly item: string
  }) => void
}) {
  const queryClient = useQueryClient()
  const { persona, selectedTenantId } = useShellContext()

  const headingId = useId()
  const tableCaptionId = useId()
  const searchInputId = useId()
  const noteVisSelectId = useId()
  const noteTextareaId = useId()
  const modifyPayloadId = useId()

  const tableContainerRef = useRef<HTMLDivElement | null>(null)
  const quorumSectionRef = useRef<HTMLDivElement | null>(null)

  const [searchFilter, setSearchFilter] = useState<string>(
    props?.initialSearchQuery ?? "",
  )
  const [selectedWorkItemId, setSelectedWorkItemId] = useState<string>(
    props?.initialSelectedItemId || DEMO_IDS.workItemFjordBank1042,
  )
  const [sorting, setSorting] = useState<SortingState>([
    { id: "priority", desc: false },
  ])
  const [liveStatus, setLiveStatus] = useState<string>("")

  const [modifyModalAprId, setModifyModalAprId] = useState<string | null>(null)
  const [modifiedPayloadDraft, setModifiedPayloadDraft] = useState("")
  const [traceDrawerOpen, setTraceDrawerOpen] = useState(false)
  const [liveDrawerFrames, setLiveDrawerFrames] = useState<
    ReadonlyArray<AgentTraceFrame>
  >([])

  const [noteBody, setNoteBody] = useState("")
  const [noteVisibility, setNoteVisibility] = useState<VisibilityTier>(
    VisibilityTier.TENANT_INTERNAL,
  )
  const [bannerState, setBannerState] = useState<{
    readonly tone: "info" | "error"
    readonly message: string
  } | null>(null)

  useEffect(() => {
    if (props?.initialSelectedItemId) {
      setSelectedWorkItemId(props.initialSelectedItemId)
    }
  }, [props?.initialSelectedItemId])

  useEffect(() => {
    if (persona.role === "client_requester") {
      setNoteVisibility(VisibilityTier.PUBLIC_REQUESTER)
    } else if (
      persona.role !== "msp_operator" &&
      noteVisibility === VisibilityTier.MSP_INTERNAL
    ) {
      setNoteVisibility(VisibilityTier.TENANT_INTERNAL)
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
    const needle = searchFilter.trim().toLowerCase()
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
      if (
        needle !== "" &&
        !`${item.displayKey} ${item.title} ${item.primaryResourceUri}`
          .toLowerCase()
          .includes(needle)
      ) {
        return false
      }
      return true
    })
  }, [liveWorkItems, selectedTenantId, persona, searchFilter])

  const activeWorkItem =
    filteredItems.find((w) => w.id === selectedWorkItemId) ?? filteredItems[0]

  const selectWorkItem = (itemId: string) => {
    setSelectedWorkItemId(itemId)
    props?.onSearchSync?.({ q: searchFilter, item: itemId })
  }

  const columns = useMemo(
    () => [
      columnHelper.accessor("displayKey", {
        header: "Key",
        sortingFn: (a, b) =>
          collator.compare(a.original.displayKey, b.original.displayKey),
        cell: (info) => (
          <span {...stylex.props(styles.monoKey)}>{info.getValue()}</span>
        ),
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
        sortingFn: (a, b) =>
          collator.compare(a.original.title, b.original.title),
        cell: (info) => info.getValue(),
      }),
      columnHelper.accessor("lifecycleState", {
        header: "State",
        sortingFn: (a, b) =>
          collator.compare(
            a.original.lifecycleState,
            b.original.lifecycleState,
          ),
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

  const anyModalOpen = modifyModalAprId !== null || traceDrawerOpen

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
      runWithResilientRpc(
        "OperationsService.ListTimelineEntries",
        (c, signal) =>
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
    enabled:
      Boolean(activeWorkItem?.primaryResourceUri) &&
      persona.role !== "client_requester",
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
    enabled:
      Boolean(activeWorkItem?.primaryResourceUri) &&
      persona.role !== "client_requester",
    queryFn: () =>
      runWithResilientRpc(
        "TopologyService.CorrelateRecentChanges",
        (c, signal) =>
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
      if (!first) return { execution: null, frames: [] as Array<AgentTraceFrame> }
      const frames: Array<AgentTraceFrame> = []
      try {
        for await (const msg of getClients().intelligence.streamAgentTrace(
          {
            tenantId: first.tenantId,
            agentExecutionId: first.id,
          },
          {
            signal,
            headers: { "X-OpenMSP-Stream-Mode": "catchup_once" },
          },
        )) {
          if (msg.frame) frames.push(msg.frame)
        }
      } catch {
        // Stream closed cleanly
      }
      return { execution: first, frames }
    },
  })

  // On-demand live WAL-to-JetStream `StreamAgentTrace` tailing inside SlideOverDrawer
  useEffect(() => {
    const exec = agentExecQuery.data?.execution
    if (!traceDrawerOpen || !exec) {
      return
    }
    const ctrl = new AbortController()
    setLiveDrawerFrames(agentExecQuery.data?.frames ?? [])
    void (async () => {
      try {
        const collected = new Map<string, AgentTraceFrame>()
        for (const f of agentExecQuery.data?.frames ?? []) {
          collected.set(String(f.stepIndex), f)
        }
        for await (const msg of getClients().intelligence.streamAgentTrace(
          {
            tenantId: exec.tenantId,
            agentExecutionId: exec.id,
          },
          { signal: ctrl.signal },
        )) {
          if (ctrl.signal.aborted) return
          if (msg.frame) {
            collected.set(String(msg.frame.stepIndex), msg.frame)
            setLiveDrawerFrames(
              Array.from(collected.values()).sort(
                (a, b) => Number(a.stepIndex) - Number(b.stepIndex),
              ),
            )
          }
        }
      } catch {
        // Closed on drawer close or terminal execution status
      }
    })()
    return () => ctrl.abort()
  }, [traceDrawerOpen, agentExecQuery.data?.execution?.id])

  const activeApproval = (liveApprovals ?? []).find(
    (a) => a.workItemId === activeWorkItem?.id,
  )
  const activeAlarms = (liveAlarms ?? []).filter(
    (a) => a.workItemId === activeWorkItem?.id,
  )

  const handleTransitionState = async (targetState: string, reason: string) => {
    if (!activeWorkItem) return
    try {
      await runWithResilientRpc(
        "OperationsService.TransitionWorkItem",
        (c, signal) =>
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
      setLiveStatus(
        `${activeWorkItem.displayKey} transitioned to ${targetState}`,
      )
      await queryClient.invalidateQueries({ queryKey: ["timeline"] })
    } catch (err) {
      setBannerState({
        tone: "error",
        message:
          err instanceof Error ? err.message : "State transition rejected",
      })
    }
  }

  const handleCancelAgentExecution = async () => {
    const exec = agentExecQuery.data?.execution
    if (!exec) return
    try {
      await runWithResilientRpc(
        "IntelligenceService.CancelAgentExecution",
        (c, signal) =>
          c.intelligence.cancelAgentExecution(
            {
              tenantId: exec.tenantId,
              agentExecutionId: exec.id,
              reason: "Operator invoked Flight Recorder kill switch",
            },
            { signal },
          ),
      )
      setLiveStatus(`Cancelled agent execution ${exec.id}`)
      setBannerState({
        tone: "info",
        message: `Cancelled agent workflow ${exec.temporalWorkflowId} and sealed kill-switch audit entry.`,
      })
      await queryClient.invalidateQueries({ queryKey: ["agent-executions"] })
    } catch (err) {
      setBannerState({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Failed to cancel execution",
      })
    }
  }

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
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
          selectWorkItem(target.id)
          rowVirtualizer.scrollToIndex(nextIdx, { align: "auto" })
          setLiveStatus(`Selected ${target.displayKey}`)
        }
      } else if (e.key === "s") {
        quorumSectionRef.current?.scrollIntoView({ behavior: "smooth" })
      } else if (e.key === "a" && activeWorkItem) {
        void handleTransitionState(
          "IN_PROGRESS",
          "Acknowledged via keyboard shortcut",
        )
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [rows, activeWorkItem, anyModalOpen, rowVirtualizer])

  const handleAppendNote = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeWorkItem || !noteBody.trim()) return
    try {
      await runWithResilientRpc(
        "OperationsService.AppendTimelineEntry",
        (c, signal) =>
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
        message:
          err instanceof Error ? err.message : "Failed to post timeline note",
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

  const impactedCount = (blastQuery.data?.authorizedImpactedServices ?? [])
    .length
  const isCurrentPersonaModifier =
    Boolean(activeApproval?.lastModifierPseudonymId) &&
    activeApproval?.lastModifierPseudonymId === persona.actorId
  const currentExecution = agentExecQuery.data?.execution
  const canCancelExecution =
    Boolean(currentExecution) &&
    currentExecution?.status !== "COMPLETED" &&
    currentExecution?.status !== "CANCELLED"

  return (
    <div {...stylex.props(styles.page)}>
      <LiveStatusRegion message={liveStatus} />
      <OperatorShellHeader onBannerMessage={setBannerState} />

      <main {...stylex.props(styles.mainBody)}>
        {bannerState ? (
          <InlineAlert
            tone={bannerState.tone === "error" ? "error" : "healthy"}
            message={bannerState.message}
            onDismiss={() => setBannerState(null)}
          />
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

          <search>
            <div {...stylex.props(styles.filterBar)}>
              <label
                htmlFor={searchInputId}
                {...stylex.props(styles.filterField)}
              >
                <span>Filter incidents &amp; service orders</span>
                <input
                  id={searchInputId}
                  type="search"
                  value={searchFilter}
                  onChange={(e) => {
                    const nextQ = e.target.value
                    setSearchFilter(nextQ)
                    props?.onSearchSync?.({
                      q: nextQ,
                      item: selectedWorkItemId,
                    })
                  }}
                  placeholder="Filter by display key, summary, or SID URI"
                  {...stylex.props(styles.input)}
                />
              </label>
            </div>
          </search>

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
                      data-selected={isSelected ? "true" : undefined}
                      onClick={() => selectWorkItem(row.original.id)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault()
                          selectWorkItem(row.original.id)
                        }
                      }}
                      {...stylex.props(
                        styles.tr,
                        isSelected && styles.trSelected,
                      )}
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
            {/* Pane 1: 3-Tier Timeline, SLA Controls & Verified S3 Attachments */}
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

              <form
                onSubmit={handleAppendNote}
                {...stylex.props(styles.formStack)}
              >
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
                        setNoteVisibility(
                          Number(e.target.value) as VisibilityTier,
                        )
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
                <label
                  htmlFor={noteTextareaId}
                  {...stylex.props(styles.fieldLabel)}
                >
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

              <WorkItemAttachmentsPanel
                tenantId={activeWorkItem.tenantId}
                workItemId={activeWorkItem.id}
                persona={persona}
                onStatusMessage={(msg) => setLiveStatus(msg)}
              />
            </section>

            {/* Pane 2: Interactive SID Blast-Radius & Change Correlation Graph */}
            <section {...stylex.props(styles.pane)}>
              <div {...stylex.props(styles.paneHeader)}>
                <h3 {...stylex.props(styles.paneTitle)}>
                  Topology Blast Radius
                </h3>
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
                <div {...stylex.props(styles.buttonRow)}>
                  <StatusBadge tone="accent">
                    {currentExecution?.status ?? "IDLE"}
                  </StatusBadge>
                  {currentExecution ? (
                    <Button compact onClick={() => setTraceDrawerOpen(true)}>
                      Live Trace
                    </Button>
                  ) : null}
                </div>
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
                      {activeApproval.status} ({activeApproval.decisionCount}{" "}
                      votes)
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
                          setModifiedPayloadDraft(
                            activeApproval.currentPayloadJson,
                          )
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

      {/* Modify Payload & Re-Validate Modal */}
      <ModalDialog
        open={modifyModalAprId !== null}
        onClose={() => setModifyModalAprId(null)}
        allowBackdropDismiss={false}
        title="Modify Proposed Tool Payload"
      >
        <form
          onSubmit={(e) => {
            e.preventDefault()
            void handleDecideApproval(true, modifiedPayloadDraft)
          }}
          {...stylex.props(styles.formStack)}
        >
          <label htmlFor={modifyPayloadId} {...stylex.props(styles.fieldLabel)}>
            <span>JSON Tool Input (re-hashed as RFC 8785 JCS)</span>
            <textarea
              id={modifyPayloadId}
              autoFocus
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              value={modifiedPayloadDraft}
              onChange={(e) => setModifiedPayloadDraft(e.target.value)}
              {...stylex.props(styles.textarea)}
            />
          </label>
          <div {...stylex.props(styles.buttonRow)}>
            <Button type="submit" variant="primary">
              Re-Validate &amp; Reset Quorum
            </Button>
            <Button onClick={() => setModifyModalAprId(null)}>Cancel</Button>
          </div>
        </form>
      </ModalDialog>

      {/* On-Demand Live WAL-to-JetStream Agent Flight Recorder Drawer */}
      <SlideOverDrawer
        open={traceDrawerOpen}
        onClose={() => setTraceDrawerOpen(false)}
        title={`Agent Flight Recorder (${currentExecution?.temporalWorkflowId ?? "idle"})`}
        headerActions={
          canCancelExecution && persona.role === "msp_operator" ? (
            <Button
              compact
              variant="danger"
              onClick={() => void handleCancelAgentExecution()}
            >
              Kill Execution
            </Button>
          ) : undefined
        }
      >
        {currentExecution ? (
          <>
            <div {...stylex.props(styles.sectionBar)}>
              <StatusBadge tone="accent">{currentExecution.status}</StatusBadge>
              <span {...stylex.props(styles.monoKey)}>
                {currentExecution.llmProviderModel}
              </span>
            </div>
            {currentExecution.rootCauseTokenizedMd ? (
              <p {...stylex.props(styles.descriptionText)}>
                {renderInlineMarkdown(currentExecution.rootCauseTokenizedMd)}
              </p>
            ) : null}
            {liveDrawerFrames.map((frame) => (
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
                {frame.tokenizedDetailJson ? (
                  <pre {...stylex.props(styles.codeBlock)}>
                    {frame.tokenizedDetailJson}
                  </pre>
                ) : null}
              </div>
            ))}
          </>
        ) : null}
      </SlideOverDrawer>
    </div>
  )
}
