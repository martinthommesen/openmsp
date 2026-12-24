import {
  type AgentTraceFrame,
  newUuidV7,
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
  computeLiveSlaRemainingSecs,
  getClients,
  isTerminalWorkItemState,
  projectApprovalMutationResponse,
  projectWorkItemMutationResponse,
  refreshCollectionsFromStream,
  runWithResilientRpc,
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

const canonicalizeJsonForCompare = (value: unknown): string => {
  if (Array.isArray(value)) {
    return `[${value.map(canonicalizeJsonForCompare).join(",")}]`
  }
  if (typeof value === "object" && value !== null) {
    const entries = Object.entries(value as Record<string, unknown>).sort(
      ([a], [b]) => (a < b ? -1 : a > b ? 1 : 0),
    )
    return `{${entries
      .map(([k, v]) => `${JSON.stringify(k)}:${canonicalizeJsonForCompare(v)}`)
      .join(",")}}`
  }
  return JSON.stringify(value)
}

interface PinnedModifyApproval {
  readonly approvalRequestId: string
  readonly tenantId: string
  readonly expectedPayloadJcsSha256: string
  readonly originalPayloadJson: string
  readonly mcpToolName: string
}

const validateAmendmentDraft = (
  draft: string,
  originalJson: string,
): { readonly valid: boolean; readonly errorMessage: string | null } => {
  const trimmed = draft.trim()
  if (trimmed === "") {
    return {
      valid: false,
      errorMessage: "Amended payload JSON cannot be empty.",
    }
  }
  let parsedDraft: unknown
  try {
    parsedDraft = JSON.parse(trimmed)
  } catch {
    return {
      valid: false,
      errorMessage: "Amended payload must be valid JSON.",
    }
  }
  if (
    typeof parsedDraft !== "object" ||
    parsedDraft === null ||
    Array.isArray(parsedDraft)
  ) {
    return {
      valid: false,
      errorMessage: "Amended payload must be a JSON object.",
    }
  }
  try {
    const parsedOriginal = JSON.parse(originalJson) as unknown
    if (
      canonicalizeJsonForCompare(parsedDraft) ===
      canonicalizeJsonForCompare(parsedOriginal)
    ) {
      return {
        valid: false,
        errorMessage:
          "Modify at least one payload field before amending and resetting quorum.",
      }
    }
  } catch {
    if (trimmed === originalJson.trim()) {
      return {
        valid: false,
        errorMessage:
          "Modify at least one payload field before amending and resetting quorum.",
      }
    }
  }
  return { valid: true, errorMessage: null }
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
  emptyStateCell: {
    padding: "1rem",
    textAlign: "center",
    fontSize: "0.8125rem",
    color: tokens.textSecondary,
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
  mutedText: {
    margin: 0,
    fontSize: "0.75rem",
    color: tokens.textSecondary,
  },
  validationError: {
    margin: 0,
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.criticalText,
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
  const clamped = Math.max(0, Math.floor(secs))
  const m = Math.floor(clamped / 60)
  const s = clamped % 60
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
  const { persona, selectedTenantId, syncStatus, retryBootstrap } =
    useShellContext()

  const headingId = useId()
  const tableCaptionId = useId()
  const searchInputId = useId()
  const noteVisSelectId = useId()
  const noteTextareaId = useId()
  const modifyPayloadId = useId()
  const modifyPayloadErrId = useId()

  const tableContainerRef = useRef<HTMLDivElement | null>(null)
  const quorumSectionRef = useRef<HTMLElement | null>(null)
  const rowRefs = useRef<Map<string, HTMLTableRowElement>>(new Map())
  const pendingFocusRowIdRef = useRef<string | null>(null)

  const [searchFilter, setSearchFilter] = useState<string>(
    props?.initialSearchQuery ?? "",
  )
  const [selectedWorkItemId, setSelectedWorkItemId] = useState<string>(
    props?.initialSelectedItemId ?? "",
  )
  const [explicitRouteItemId, setExplicitRouteItemId] = useState<string | null>(
    props?.initialSelectedItemId ?? null,
  )
  const [sorting, setSorting] = useState<SortingState>([
    { id: "priority", desc: false },
  ])
  const [liveStatus, setLiveStatus] = useState<string>("")
  const [slaNowMs, setSlaNowMs] = useState<number>(() => Date.now())

  // W01: Pin exact approval snapshot (ID + JCS SHA-256 + original JSON) when opening Modify Payload modal
  const [pinnedModifyApproval, setPinnedModifyApproval] =
    useState<PinnedModifyApproval | null>(null)
  const [modifiedPayloadDraft, setModifiedPayloadDraft] = useState("")
  const [amendSubmitting, setAmendSubmitting] = useState(false)

  const [traceDrawerOpen, setTraceDrawerOpen] = useState(false)
  const [liveDrawerFrames, setLiveDrawerFrames] = useState<
    ReadonlyArray<AgentTraceFrame>
  >([])

  // W07: Key note drafts & note visibility strictly by (actorId, tenantId, itemId)
  const [noteDraftsByKey, setNoteDraftsByKey] = useState<
    Record<string, string>
  >({})
  const [noteVisByKey, setNoteVisByKey] = useState<
    Record<string, VisibilityTier>
  >({})

  const [bannerState, setBannerState] = useState<{
    readonly tone: "info" | "error"
    readonly message: string
  } | null>(null)

  const { data: liveWorkItems } = useLiveQuery(workItemsCollection)
  const { data: liveAlarms } = useLiveQuery(alarmsCollection)
  const { data: liveApprovals } = useLiveQuery(approvalsCollection)

  const tenantsQuery = useQuery({
    queryKey: ["tenants", persona.actorId, persona.role],
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "PartyService.ListAuthorizedTenants",
        (c, rpcSignal) =>
          c.party.listAuthorizedTenants({}, { signal: rpcSignal }),
        { signal },
      ),
  })

  const tenants = tenantsQuery.data?.tenants ?? []
  const tenantNameById = useMemo(() => {
    const m = new Map<string, string>()
    for (const t of tenants) m.set(t.id, t.displayName)
    return m
  }, [tenants])

  const scopeAuthorizedItems = useMemo(() => {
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

  // W19: Synchronize route query & Command Palette selection cleanly, clearing incompatible filters!
  useEffect(() => {
    if (props?.initialSearchQuery !== undefined) {
      setSearchFilter(props.initialSearchQuery)
    }
  }, [props?.initialSearchQuery])

  useEffect(() => {
    if (!props?.initialSelectedItemId) {
      setExplicitRouteItemId(null)
      return
    }
    const targetId = props.initialSelectedItemId
    setSelectedWorkItemId(targetId)
    setExplicitRouteItemId(targetId)

    // If the target item exists in authorized scope but is hidden by current local searchFilter, clear it!
    const inScope = scopeAuthorizedItems.find((w) => w.id === targetId)
    if (inScope && searchFilter.trim() !== "") {
      const needle = searchFilter.trim().toLowerCase()
      const matchesCurrentFilter =
        `${inScope.displayKey} ${inScope.title} ${inScope.primaryResourceUri}`
          .toLowerCase()
          .includes(needle)
      if (!matchesCurrentFilter) {
        setSearchFilter("")
      }
    }
  }, [props?.initialSelectedItemId, scopeAuthorizedItems])

  const filteredItems = useMemo(() => {
    const needle = searchFilter.trim().toLowerCase()
    if (needle === "") {
      return scopeAuthorizedItems
    }
    return scopeAuthorizedItems.filter((item) =>
      `${item.displayKey} ${item.title} ${item.primaryResourceUri}`
        .toLowerCase()
        .includes(needle),
    )
  }, [scopeAuthorizedItems, searchFilter])

  // W05: Live ticking 1-second SLA countdown when any visible item has a running SLA clock
  const hasRunningSla = useMemo(
    () =>
      filteredItems.some(
        (item) => item.slaClockRunning && item.slaHasTimer !== false,
      ),
    [filteredItems],
  )

  useEffect(() => {
    if (!hasRunningSla) return
    setSlaNowMs(Date.now())
    const timer = setInterval(() => {
      setSlaNowMs(Date.now())
    }, 1000)
    return () => clearInterval(timer)
  }, [hasRunningSla])

  const explicitTargetMissing =
    explicitRouteItemId !== null &&
    explicitRouteItemId !== "" &&
    syncStatus.status !== "LOADING" &&
    !filteredItems.some((w) => w.id === explicitRouteItemId)

  const activeWorkItem = explicitTargetMissing
    ? undefined
    : (filteredItems.find((w) => w.id === selectedWorkItemId) ??
      filteredItems[0])

  const selectWorkItem = (itemId: string) => {
    setSelectedWorkItemId(itemId)
    setExplicitRouteItemId(null)
    props?.onSearchSync?.({ q: searchFilter, item: itemId })
  }

  const defaultNoteVisibility =
    persona.role === "client_requester"
      ? VisibilityTier.PUBLIC_REQUESTER
      : VisibilityTier.TENANT_INTERNAL

  const activeNoteDraftKey = activeWorkItem
    ? `${persona.actorId}|${activeWorkItem.tenantId}|${activeWorkItem.id}`
    : ""
  const activeNoteBody = activeNoteDraftKey
    ? (noteDraftsByKey[activeNoteDraftKey] ?? "")
    : ""
  const activeNoteVisibility = (() => {
    const stored = activeNoteDraftKey
      ? noteVisByKey[activeNoteDraftKey]
      : undefined
    const candidate = stored ?? defaultNoteVisibility
    if (persona.role === "client_requester") {
      return VisibilityTier.PUBLIC_REQUESTER
    }
    if (
      persona.role !== "msp_operator" &&
      candidate === VisibilityTier.MSP_INTERNAL
    ) {
      return VisibilityTier.TENANT_INTERNAL
    }
    return candidate
  })()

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
            tone={isTerminalWorkItemState(info.getValue()) ? "healthy" : "neutral"}
          >
            {info.getValue()}
          </StatusBadge>
        ),
      }),
      columnHelper.accessor("slaRemainingSecs", {
        header: "SLA Clock",
        cell: (info) => {
          const liveSecs = computeLiveSlaRemainingSecs(
            info.row.original,
            slaNowMs,
          )
          if (liveSecs === null) {
            return "No SLA"
          }
          return `${formatDuration(liveSecs)} ${info.row.original.slaClockRunning ? "active" : "paused"}`
        },
      }),
    ],
    [tenantNameById, slaNowMs],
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

  // W20: Move real DOM focus once virtualized row mounts after J/K traversal
  useEffect(() => {
    const targetId = pendingFocusRowIdRef.current
    if (!targetId) return
    const el = rowRefs.current.get(targetId)
    if (el) {
      el.focus()
      pendingFocusRowIdRef.current = null
    }
  }, [virtualRows, activeWorkItem?.id])

  const anyModalOpen = pinnedModifyApproval !== null || traceDrawerOpen

  const timelineQuery = useQuery({
    queryKey: [
      "timeline",
      persona.actorId,
      persona.role,
      activeWorkItem?.tenantId,
      activeWorkItem?.id,
    ],
    enabled: Boolean(activeWorkItem),
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "OperationsService.ListTimelineEntries",
        (c, rpcSignal) =>
          c.operations.listTimelineEntries(
            {
              tenantId: activeWorkItem!.tenantId,
              workItemId: activeWorkItem!.id,
            },
            { signal: rpcSignal },
          ),
        { signal },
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
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "TopologyService.GetBlastRadius",
        (c, rpcSignal) =>
          c.topology.getBlastRadius(
            {
              targetTenantId: activeWorkItem!.tenantId,
              targetSidUris: [activeWorkItem!.primaryResourceUri],
            },
            { signal: rpcSignal },
          ),
        { signal },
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
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "TopologyService.CorrelateRecentChanges",
        (c, rpcSignal) =>
          c.topology.correlateRecentChanges(
            {
              tenantId: activeWorkItem!.tenantId,
              originSidUri: activeWorkItem!.primaryResourceUri,
              lookbackSeconds: 7200,
              maxHops: 4,
            },
            { signal: rpcSignal },
          ),
        { signal },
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
        { signal },
      )
      const first = list.executions[0]
      if (!first) {
        return { execution: null, frames: [] as Array<AgentTraceFrame> }
      }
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
          collected.set(f.frameId || String(f.stepIndex), f)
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
            collected.set(
              msg.frame.frameId || String(msg.frame.stepIndex),
              msg.frame,
            )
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

  // W01: Prefer active PENDING approval for the work item (never letting an older closed approval shadow a newer pending one)
  const activeApproval = useMemo(() => {
    if (!activeWorkItem) return undefined
    const matching = (liveApprovals ?? []).filter(
      (a) => a.workItemId === activeWorkItem.id,
    )
    if (matching.length === 0) return undefined
    const pending = matching.filter((a) => a.status === "PENDING")
    if (pending.length > 0) {
      return pending[pending.length - 1]
    }
    return matching[matching.length - 1]
  }, [liveApprovals, activeWorkItem])

  const activeAlarms = (liveAlarms ?? []).filter(
    (a) => a.workItemId === activeWorkItem?.id,
  )

  // W05 & W12: Send expectedVersion and project the canonical server-returned WorkItem state!
  const handleTransitionState = async (
    targetState: string,
    reason: string,
    itemOverride?: WorkItemRow,
  ) => {
    const targetItem = itemOverride ?? activeWorkItem
    if (!targetItem) return
    try {
      const res = await runWithResilientRpc(
        "OperationsService.TransitionWorkItem",
        (c, signal) =>
          c.operations.transitionWorkItem(
            {
              idempotencyKey: newUuidV7(),
              tenantId: targetItem.tenantId,
              workItemId: targetItem.id,
              expectedVersion: targetItem.version,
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
      if (res.workItem) {
        await projectWorkItemMutationResponse(res.workItem, {
          ephemeralRamOnly: targetItem.ephemeralRamOnly,
        })
      }
      const canonicalState = res.workItem?.lifecycleState || targetState
      setLiveStatus(`${targetItem.displayKey} transitioned to ${canonicalState}`)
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

  // W20: Scope J/K/A/S shortcuts strictly to the focused triage queue region (NEVER global window!)
  const handleQueueKeyDown = (e: React.KeyboardEvent<HTMLTableElement>) => {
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
    const keyLower = e.key.toLowerCase()
    if (
      keyLower === "j" ||
      keyLower === "k" ||
      e.key === "ArrowDown" ||
      e.key === "ArrowUp"
    ) {
      if (rows.length === 0) return
      e.preventDefault()
      const idx = rows.findIndex((r) => r.original.id === activeWorkItem?.id)
      const baseIdx = idx === -1 ? 0 : idx
      const moveDown = keyLower === "j" || e.key === "ArrowDown"
      const nextIdx = moveDown
        ? Math.min(rows.length - 1, baseIdx + 1)
        : Math.max(0, baseIdx - 1)
      const target = rows[nextIdx]?.original
      if (target) {
        selectWorkItem(target.id)
        pendingFocusRowIdRef.current = target.id
        rowVirtualizer.scrollToIndex(nextIdx, { align: "auto" })
        const existingEl = rowRefs.current.get(target.id)
        if (existingEl) {
          existingEl.focus()
          pendingFocusRowIdRef.current = null
        }
        setLiveStatus(`Selected ${target.displayKey}`)
      }
    } else if (keyLower === "s") {
      e.preventDefault()
      quorumSectionRef.current?.scrollIntoView({ behavior: "smooth" })
      quorumSectionRef.current?.focus()
    } else if (keyLower === "a" && activeWorkItem) {
      e.preventDefault()
      void handleTransitionState(
        "IN_PROGRESS",
        "Acknowledged via queue keyboard shortcut",
        activeWorkItem,
      )
    }
  }

  // W07: Pin work item & draft key before async submit so switching rows never cross-posts or clears the wrong draft
  const handleAppendNote = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeWorkItem || !activeNoteDraftKey) return
    const trimmedBody = activeNoteBody.trim()
    if (!trimmedBody) return

    const capturedItem = activeWorkItem
    const capturedDraftKey = activeNoteDraftKey
    const capturedVisibility = activeNoteVisibility

    try {
      await runWithResilientRpc(
        "OperationsService.AppendTimelineEntry",
        (c, signal) =>
          c.operations.appendTimelineEntry(
            {
              tenantId: capturedItem.tenantId,
              workItemId: capturedItem.id,
              entryType: "OPERATOR_NOTE",
              visibility: capturedVisibility,
              bodyMd: trimmedBody,
            },
            { signal },
          ),
      )
      setNoteDraftsByKey((prev) => {
        const next = { ...prev }
        delete next[capturedDraftKey]
        return next
      })
      setLiveStatus(`Posted timeline note to ${capturedItem.displayKey}`)
      await queryClient.invalidateQueries({
        queryKey: [
          "timeline",
          persona.actorId,
          persona.role,
          capturedItem.tenantId,
          capturedItem.id,
        ],
      })
    } catch (err) {
      setBannerState({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Failed to post timeline note",
      })
    }
  }

  // W01: Explicit vote-only handler (never accepts a modified payload)
  const handleVoteApproval = async (approved: boolean) => {
    if (!activeApproval) return
    const targetApproval = activeApproval
    try {
      const res = await runWithResilientRpc(
        "IntelligenceService.DecideApprovalRequest",
        (c, signal) =>
          c.intelligence.decideApprovalRequest(
            {
              idempotencyKey: newUuidV7(),
              tenantId: targetApproval.tenantId,
              approvalRequestId: targetApproval.id,
              expectedPayloadJcsSha256: targetApproval.currentPayloadJcsSha256,
              approved,
              amendOnly: false,
              decisionReason: approved
                ? `Signed by ${persona.displayName}`
                : `Rejected by ${persona.displayName}`,
            },
            { signal },
          ),
      )
      if (res.approval) {
        await projectApprovalMutationResponse(res.approval, {
          ephemeralRamOnly: targetApproval.ephemeralRamOnly,
        })
      }
      setBannerState({
        tone: "info",
        message: res.quorumFullySatisfied
          ? `Four-eyes quorum satisfied (${targetApproval.id}). Minted single-use JTI ${res.capabilityTokenJti || "token"} and released execution.`
          : !approved
            ? `Rejected approval request ${targetApproval.id}.`
            : `Recorded vote from ${persona.displayName}. Awaiting second co-signer to complete quorum.`,
      })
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

  // W01: Dedicated amend-only mutation pinning approvalRequestId & expectedPayloadJcsSha256
  const amendValidation = useMemo(
    () =>
      pinnedModifyApproval
        ? validateAmendmentDraft(
            modifiedPayloadDraft,
            pinnedModifyApproval.originalPayloadJson,
          )
        : { valid: false, errorMessage: null },
    [pinnedModifyApproval, modifiedPayloadDraft],
  )

  const handleAmendApprovalPayload = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!pinnedModifyApproval || amendSubmitting) return
    const check = validateAmendmentDraft(
      modifiedPayloadDraft,
      pinnedModifyApproval.originalPayloadJson,
    )
    if (!check.valid) {
      setBannerState({
        tone: "error",
        message: check.errorMessage ?? "Invalid payload amendment.",
      })
      return
    }
    const pinned = pinnedModifyApproval
    const trimmedPayload = modifiedPayloadDraft.trim()
    setAmendSubmitting(true)
    try {
      const res = await runWithResilientRpc(
        "IntelligenceService.DecideApprovalRequest",
        (c, signal) =>
          c.intelligence.decideApprovalRequest(
            {
              idempotencyKey: newUuidV7(),
              tenantId: pinned.tenantId,
              approvalRequestId: pinned.approvalRequestId,
              expectedPayloadJcsSha256: pinned.expectedPayloadJcsSha256,
              approved: false,
              amendOnly: true,
              modifiedPayloadJson: trimmedPayload,
              decisionReason: `Amended payload by ${persona.displayName}`,
            },
            { signal },
          ),
      )
      if (res.approval) {
        await projectApprovalMutationResponse(res.approval)
      }
      setBannerState({
        tone: "info",
        message: `Payload amended and re-validated via OPA + CypherGuard (${pinned.approvalRequestId}). Prior votes cleared; two independent approvers other than ${persona.displayName} must now sign.`,
      })
      setPinnedModifyApproval(null)
      setModifiedPayloadDraft("")
      await queryClient.invalidateQueries({ queryKey: ["agent-executions"] })
      await queryClient.invalidateQueries({ queryKey: ["timeline"] })
      await refreshCollectionsFromStream()
    } catch (err) {
      setBannerState({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Payload amendment rejected",
      })
    } finally {
      setAmendSubmitting(false)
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

  const activeWorkItemLiveSlaSecs = activeWorkItem
    ? computeLiveSlaRemainingSecs(activeWorkItem, slaNowMs)
    : null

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

        {syncStatus.status === "SYNC_ERROR" ? (
          <InlineAlert
            tone="error"
            message={`Queue synchronization failed: ${syncStatus.errorMessage ?? "Control plane sync stream is unreachable."}`}
          />
        ) : syncStatus.status === "STALE" ? (
          <InlineAlert
            tone="warning"
            message={`Queue synchronization is stale${syncStatus.lastSyncedAtMs ? ` (last synced ${new Date(syncStatus.lastSyncedAtMs).toISOString()})` : ""}. ${syncStatus.errorMessage ?? "Reconnecting..."}`}
          />
        ) : null}

        {explicitTargetMissing ? (
          <InlineAlert
            tone="warning"
            message={`Requested work item ${explicitRouteItemId} is unavailable in the current tenant or filter scope.`}
            onDismiss={() => {
              setExplicitRouteItemId(null)
              if (filteredItems[0]) {
                selectWorkItem(filteredItems[0].id)
              }
            }}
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
              <span>Queue focused:</span>
              <span>
                <KbdShortcut keys="J" /> / <KbdShortcut keys="K" /> Select
              </span>
              <span>
                <KbdShortcut keys="A" /> Acknowledge
              </span>
              <span>
                <KbdShortcut keys="S" /> Quorum
              </span>
              {syncStatus.status === "SYNC_ERROR" ||
              syncStatus.status === "STALE" ? (
                <Button compact onClick={() => void retryBootstrap()}>
                  Retry Sync
                </Button>
              ) : null}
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
            <table
              onKeyDown={handleQueueKeyDown}
              {...stylex.props(styles.table)}
            >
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
                {rows.length === 0 ? (
                  <tr>
                    <td
                      colSpan={columns.length}
                      {...stylex.props(styles.emptyStateCell)}
                    >
                      {syncStatus.status === "LOADING"
                        ? "Loading triage queue from control plane..."
                        : syncStatus.status === "SYNC_ERROR"
                          ? "Unable to load work items while sync is offline."
                          : "No matching work items in this scope."}
                    </td>
                  </tr>
                ) : (
                  <>
                    {paddingTop > 0 ? (
                      <tr aria-hidden="true">
                        <td
                          colSpan={columns.length}
                          {...stylex.props(styles.spacerTd(paddingTop))}
                        />
                      </tr>
                    ) : null}
                    {(virtualRows.length > 0
                      ? virtualRows.map((vr) => ({
                          row: rows[vr.index]!,
                          rowIndex: vr.index,
                        }))
                      : rows.map((row, rowIndex) => ({ row, rowIndex }))
                    ).map(({ row, rowIndex }) => {
                      const isSelected = row.original.id === activeWorkItem?.id
                      const isFocusable =
                        isSelected || (!activeWorkItem && rowIndex === 0)
                      return (
                        <tr
                          key={row.id}
                          ref={(el) => {
                            if (el) {
                              rowRefs.current.set(row.original.id, el)
                            } else {
                              rowRefs.current.delete(row.original.id)
                            }
                          }}
                          tabIndex={isFocusable ? 0 : -1}
                          aria-selected={isSelected ? "true" : "false"}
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
                  </>
                )}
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
                  tone={
                    activeWorkItemLiveSlaSecs === null
                      ? "neutral"
                      : activeWorkItem.slaClockRunning
                        ? "warning"
                        : "neutral"
                  }
                >
                  {activeWorkItemLiveSlaSecs === null
                    ? "No SLA Timer"
                    : `SLA ${formatDuration(activeWorkItemLiveSlaSecs)} ${activeWorkItem.slaClockRunning ? "Running" : "Paused"}`}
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
                      void handleTransitionState(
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
                      void handleTransitionState(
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
                      void handleTransitionState(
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

              {timelineQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    timelineQuery.error instanceof Error
                      ? timelineQuery.error.message
                      : "Failed to load timeline entries."
                  }
                />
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
                onSubmit={(e) => void handleAppendNote(e)}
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
                      value={activeNoteVisibility}
                      onChange={(e) => {
                        const nextVis = Number(
                          e.target.value,
                        ) as VisibilityTier
                        if (activeNoteDraftKey) {
                          setNoteVisByKey((prev) => ({
                            ...prev,
                            [activeNoteDraftKey]: nextVis,
                          }))
                        }
                      }}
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
                    value={activeNoteBody}
                    onChange={(e) => {
                      const nextText = e.target.value
                      if (activeNoteDraftKey) {
                        setNoteDraftsByKey((prev) => ({
                          ...prev,
                          [activeNoteDraftKey]: nextText,
                        }))
                      }
                    }}
                    {...stylex.props(styles.textarea)}
                  />
                </label>
              </form>

              <WorkItemAttachmentsPanel
                key={`${persona.actorId}|${activeWorkItem.tenantId}|${activeWorkItem.id}`}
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
                {!activeWorkItem.primaryResourceUri ? (
                  <StatusBadge tone="neutral">No Linked Resource</StatusBadge>
                ) : blastQuery.isPending ? (
                  <StatusBadge tone="neutral">Loading Impact</StatusBadge>
                ) : blastQuery.isError ? (
                  <StatusBadge tone="critical">Impact Query Failed</StatusBadge>
                ) : (
                  <StatusBadge
                    tone={impactedCount > 0 ? "critical" : "neutral"}
                  >
                    {impactedCount} Services Impacted
                  </StatusBadge>
                )}
              </div>

              {blastQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    blastQuery.error instanceof Error
                      ? blastQuery.error.message
                      : "Blast radius query failed."
                  }
                />
              ) : null}

              {changesQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    changesQuery.error instanceof Error
                      ? changesQuery.error.message
                      : "Change correlation query failed."
                  }
                />
              ) : null}

              {!blastQuery.isError ? (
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
              ) : (
                <div {...stylex.props(styles.buttonRow)}>
                  <Button compact onClick={() => void blastQuery.refetch()}>
                    Retry Impact Query
                  </Button>
                </div>
              )}
            </section>

            {/* Pane 3: AI Flight Recorder & Four-Eyes Approval Quorum */}
            <section
              ref={quorumSectionRef}
              tabIndex={-1}
              {...stylex.props(styles.pane)}
            >
              <div {...stylex.props(styles.paneHeader)}>
                <h3 {...stylex.props(styles.paneTitle)}>
                  Flight Recorder &amp; Quorum
                </h3>
                <div {...stylex.props(styles.buttonRow)}>
                  {agentExecQuery.isPending ? (
                    <StatusBadge tone="neutral">Loading</StatusBadge>
                  ) : agentExecQuery.isError ? (
                    <StatusBadge tone="critical">
                      Execution Query Failed
                    </StatusBadge>
                  ) : (
                    <StatusBadge tone="accent">
                      {currentExecution?.status ?? "NO_EXECUTIONS"}
                    </StatusBadge>
                  )}
                  {currentExecution ? (
                    <Button compact onClick={() => setTraceDrawerOpen(true)}>
                      Live Trace
                    </Button>
                  ) : null}
                </div>
              </div>

              {agentExecQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    agentExecQuery.error instanceof Error
                      ? agentExecQuery.error.message
                      : "Failed to load agent execution history."
                  }
                />
              ) : null}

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
                      {activeApproval.currentPayloadJcsSha256.slice(0, 20)}...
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
                        onClick={() => void handleVoteApproval(true)}
                      >
                        {isCurrentPersonaModifier
                          ? "Edited by You (Co-Signer Needed)"
                          : `Approve as ${persona.role === "msp_operator" ? "MSP SRE" : "Client Owner"}`}
                      </Button>
                      <Button
                        compact
                        onClick={() => {
                          setPinnedModifyApproval({
                            approvalRequestId: activeApproval.id,
                            tenantId: activeApproval.tenantId,
                            expectedPayloadJcsSha256:
                              activeApproval.currentPayloadJcsSha256,
                            originalPayloadJson:
                              activeApproval.currentPayloadJson,
                            mcpToolName: activeApproval.mcpToolName,
                          })
                          setModifiedPayloadDraft(
                            activeApproval.currentPayloadJson,
                          )
                        }}
                      >
                        Modify Payload
                      </Button>
                      <Button
                        compact
                        variant="danger"
                        onClick={() => void handleVoteApproval(false)}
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
                    key={frame.frameId || String(frame.stepIndex)}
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

      {/* W01: Dedicated Amend-Only Modal pinning exact approval ID + JCS SHA-256 */}
      <ModalDialog
        open={pinnedModifyApproval !== null}
        onClose={() => {
          setPinnedModifyApproval(null)
          setModifiedPayloadDraft("")
        }}
        allowBackdropDismiss={false}
        title="Modify Proposed Tool Payload"
      >
        <form
          onSubmit={(e) => void handleAmendApprovalPayload(e)}
          {...stylex.props(styles.formStack)}
        >
          {pinnedModifyApproval ? (
            <p {...stylex.props(styles.mutedText)}>
              Pinned approval{" "}
              <code {...stylex.props(styles.inlineCode)}>
                {pinnedModifyApproval.approvalRequestId}
              </code>{" "}
              (revision{" "}
              <code {...stylex.props(styles.inlineCode)}>
                {pinnedModifyApproval.expectedPayloadJcsSha256.slice(0, 16)}...
              </code>
              ). Submitting an amendment resets votes and never casts an
              approval vote.
            </p>
          ) : null}
          <label htmlFor={modifyPayloadId} {...stylex.props(styles.fieldLabel)}>
            <span>JSON Tool Input (re-hashed as RFC 8785 JCS)</span>
            <textarea
              id={modifyPayloadId}
              autoFocus
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              value={modifiedPayloadDraft}
              aria-invalid={!amendValidation.valid ? "true" : "false"}
              aria-describedby={
                amendValidation.errorMessage ? modifyPayloadErrId : undefined
              }
              onChange={(e) => setModifiedPayloadDraft(e.target.value)}
              {...stylex.props(styles.textarea)}
            />
          </label>
          {amendValidation.errorMessage ? (
            <p
              id={modifyPayloadErrId}
              {...stylex.props(styles.validationError)}
            >
              {amendValidation.errorMessage}
            </p>
          ) : null}
          <div {...stylex.props(styles.buttonRow)}>
            <Button
              type="submit"
              variant="primary"
              disabled={!amendValidation.valid || amendSubmitting}
            >
              {amendSubmitting
                ? "Amending Payload..."
                : "Amend Payload & Reset Quorum"}
            </Button>
            <Button
              onClick={() => {
                setPinnedModifyApproval(null)
                setModifiedPayloadDraft("")
              }}
            >
              Cancel
            </Button>
          </div>
        </form>
      </ModalDialog>

      {/* On-Demand Live WAL-to-JetStream Agent Flight Recorder Drawer */}
      <SlideOverDrawer
        open={traceDrawerOpen}
        onClose={() => setTraceDrawerOpen(false)}
        title={`Agent Flight Recorder (${currentExecution?.temporalWorkflowId ?? "none"})`}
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
                key={frame.frameId || String(frame.stepIndex)}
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
