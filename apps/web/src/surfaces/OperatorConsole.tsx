import { canonicalizeJsonForCompare } from "../runtime/json_compare"
import {
  type AgentTraceFrame,
  WorkItemKind,
  TracePhase,
  VisibilityTier,
} from "@openmsp/rpc-contracts"
import {
  Button,
  InlineAlert,
  KbdShortcut,
  LiveStatusRegion,
  ModalDialog,
  SlideOverDrawer,
  StatusBadge,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useLiveQuery } from "@tanstack/react-db"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import React, { useEffect, useId, useMemo, useRef, useState } from "react"

import {
  TriageQueue,
  formatDuration,
  severityTone,
} from "../components/TriageQueue"
import { ui } from "../components/workspace.styles"
import { BlastRadiusGraph } from "../components/BlastRadiusGraph"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { WorkItemAttachmentsPanel } from "../components/WorkItemAttachmentsPanel"
import { useApprovalDecision } from "../runtime/useApprovalDecision"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { useShellContext } from "../router"
import {
  alarmsCollection,
  approvalsCollection,
  computeLiveSlaRemainingSecs,
  getClients,
  isTerminalWorkItemState,
  projectWorkItemMutationResponse,
  runWithResilientRpc,
  workItemsCollection,
} from "../runtime/openmsp_data"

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
  shortcutBar: {
    display: "flex",
    alignItems: "center",
    gap: "0.625rem",
    color: tokens.textSecondary,
    fontSize: "0.75rem",
    flexWrap: "wrap",
  },
  shortcutKeys: {
    display: { default: "contents", "@media (max-width: 38rem)": "none" },
  },
  filterField: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
    minInlineSize: 0,
    flex: "1 1 13rem",
  },
  inlineCode: {
    fontFamily: tokens.fontMono,
    fontSize: "0.75rem",
    paddingInline: "0.25rem",
    paddingBlock: "0.0625rem",
    borderRadius: "0.1875rem",
    backgroundColor: tokens.bgSubtle,
  },
  threePaneGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 20.625rem), 1fr))",
    gap: "0.75rem",
    alignItems: "start",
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
})

const visibilityLabel = (v: VisibilityTier) => {
  if (v === VisibilityTier.MSP_INTERNAL) return "MSP Internal"
  if (v === VisibilityTier.TENANT_INTERNAL) return "Tenant IT"
  return "Public Requester"
}

export function OperatorConsole(props?: {
  readonly initialSelectedItemId?: string
  readonly initialSearchQuery?: string
  readonly onSearchSync?: (next: {
    readonly q: string
    readonly item: string
  }) => void
}) {
  const queryClient = useQueryClient()
  const {
    persona,
    selectedTenantId,
    syncStatus,
    retryBootstrap,
    authorizedTenants: tenants,
  } = useShellContext()

  const commands = useCommandAttempts(persona.actorId)
  const decisions = useApprovalDecision(persona.actorId)
  const headingId = useId()

  const searchInputId = useId()
  const noteVisSelectId = useId()
  const noteTextareaId = useId()
  const modifyPayloadId = useId()
  const modifyPayloadErrId = useId()

  const quorumSectionRef = useRef<HTMLElement | null>(null)

  const [searchFilter, setSearchFilter] = useState<string>(
    props?.initialSearchQuery ?? "",
  )
  const [selectedWorkItemId, setSelectedWorkItemId] = useState<string>(
    props?.initialSelectedItemId ?? "",
  )
  const [explicitRouteItemId, setExplicitRouteItemId] = useState<string | null>(
    props?.initialSelectedItemId ?? null,
  )
  const [liveStatus, setLiveStatus] = useState<string>("")
  const [slaNowMs, setSlaNowMs] = useState<number>(() => Date.now())

  const [pinnedModifyApproval, setPinnedModifyApproval] =
    useState<PinnedModifyApproval | null>(null)
  const [modifiedPayloadDraft, setModifiedPayloadDraft] = useState("")
  const amendSubmitting =
    !!pinnedModifyApproval &&
    decisions.pending(pinnedModifyApproval.approvalRequestId)
  const [amendError, setAmendError] = useState("")

  const [traceId, setTraceId] = useState("")
  const [traceError, setTraceError] = useState("")
  const [cancelError, setCancelError] = useState("")
  const [liveDrawerFrames, setLiveDrawerFrames] = useState<
    ReadonlyArray<AgentTraceFrame>
  >([])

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
    enabled: Boolean(activeWorkItem) && persona.role === "msp_operator",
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
      } catch (err) {
        signal.throwIfAborted()
        return {
          execution: first,
          frames,
          traceError:
            err instanceof Error
              ? err.message
              : "Trace history could not be loaded.",
        }
      }
      return { execution: first, frames }
    },
  })

  const currentExecution = agentExecQuery.data?.execution
  const traceDrawerOpen = !!traceId && currentExecution?.id === traceId
  const cancelling = commands.pending("cancel:" + traceId)
  const canCancelExecution =
    !!currentExecution &&
    !currentExecution.completedAt &&
    [
      "RUNNING",
      "AWAITING_HUMAN_QUORUM",
      "AWAITING_HUMAN_APPROVAL",
      "WAITING_CHANGE",
      "APPROVED_READY_FOR_WORKER",
      "DISPATCHED_TO_EDGE",
    ].includes(currentExecution.status)

  // Trace frames and cancellation must belong to the execution the operator opened.
  useEffect(() => {
    const exec = agentExecQuery.data?.execution
    if (!traceDrawerOpen || !exec) {
      setTraceId("")
      setTraceError("")
      setLiveDrawerFrames([])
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
        if (!ctrl.signal.aborted && canCancelExecution) {
          void queryClient.invalidateQueries({ queryKey: ["agent-executions"] })
        }
      } catch (err) {
        if (!ctrl.signal.aborted)
          setTraceError(
            err instanceof Error ? err.message : "The live trace disconnected.",
          )
      }
    })()
    return () => ctrl.abort()
  }, [traceDrawerOpen, traceId, canCancelExecution, queryClient])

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

  const transitioning =
    !!activeWorkItem && commands.pending("state:" + activeWorkItem.id)
  const posting = commands.pending("note:" + activeNoteDraftKey)
  const deciding = !!activeApproval && decisions.pending(activeApproval.id)

  const handleTransitionState = async (
    targetState: string,
    reason: string,
    target = activeWorkItem,
  ) => {
    if (
      !target ||
      isTerminalWorkItemState(target.lifecycleState) ||
      target.lifecycleState === targetState
    )
      return
    try {
      const updated = await commands.run(
        "state:" + target.id,
        {
          tenantId: target.tenantId,
          workItemId: target.id,
          expectedVersion: target.version,
          targetLifecycleState: targetState,
          statusChangeReason: reason,
          commentMd: reason,
          commentVisibility: VisibilityTier.TENANT_INTERNAL,
        },
        async (body, signal) => {
          const res = await runWithResilientRpc(
            "OperationsService.TransitionWorkItem",
            (c, rpcSignal) =>
              c.operations.transitionWorkItem(body, { signal: rpcSignal }),
            signal,
          )
          if (
            !res.workItem ||
            res.workItem.id !== target.id ||
            res.workItem.tenantId !== target.tenantId ||
            !res.workItem.lifecycleState
          )
            throw new Error(
              "The ticket change could not be confirmed. Refresh and retry.",
            )
          await projectWorkItemMutationResponse(res.workItem, {
            ephemeralRamOnly: target.ephemeralRamOnly,
          })
          return res.workItem
        },
      )
      if (!updated) return
      setLiveStatus(
        target.displayKey + " transitioned to " + updated.lifecycleState,
      )
      await queryClient.invalidateQueries({
        queryKey: [
          "timeline",
          persona.actorId,
          persona.role,
          target.tenantId,
          target.id,
        ],
      })
    } catch (err) {
      setBannerState({
        tone: "error",
        message:
          err instanceof Error ? err.message : "State transition rejected",
      })
    }
  }

  const handleCancelAgentExecution = async () => {
    const exec = currentExecution
    if (!exec || !traceDrawerOpen || !canCancelExecution) return
    setCancelError("")
    try {
      const cancelled = await commands.run(
        "cancel:" + traceId,
        {
          tenantId: exec.tenantId,
          agentExecutionId: exec.id,
          reason: "Operator cancelled the execution from the flight recorder",
        },
        async (body, signal) => {
          const res = await runWithResilientRpc(
            "IntelligenceService.CancelAgentExecution",
            (c, rpcSignal) =>
              c.intelligence.cancelAgentExecution(body, { signal: rpcSignal }),
            signal,
          )
          if (
            !res.execution ||
            res.execution.id !== exec.id ||
            res.execution.tenantId !== exec.tenantId ||
            res.execution.status !== "CANCELLED"
          )
            throw new Error("The server did not confirm cancellation.")
          return res.execution
        },
      )
      if (!cancelled) return
      const message = "Recorded cancellation for execution " + exec.id + "."
      setLiveStatus(message)
      setBannerState({ tone: "info", message })
    } catch (err) {
      setCancelError(
        err instanceof Error ? err.message : "Failed to cancel execution.",
      )
    } finally {
      void queryClient.invalidateQueries({ queryKey: ["agent-executions"] })
    }
  }

  const handleAppendNote = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeWorkItem || !activeNoteDraftKey) return
    const trimmedBody = activeNoteBody.trim()
    if (!trimmedBody) return

    const capturedItem = activeWorkItem
    const capturedDraftKey = activeNoteDraftKey
    const capturedVisibility = activeNoteVisibility

    try {
      const entry = await commands.run(
        "note:" + capturedDraftKey,
        {
          tenantId: capturedItem.tenantId,
          workItemId: capturedItem.id,
          entryType: "OPERATOR_NOTE",
          visibility: capturedVisibility,
          bodyMd: trimmedBody,
        },
        async (body, signal) => {
          const res = await runWithResilientRpc(
            "OperationsService.AppendTimelineEntry",
            (c, rpcSignal) =>
              c.operations.appendTimelineEntry(body, { signal: rpcSignal }),
            signal,
          )
          if (
            !res.entry?.id ||
            res.entry.workItemId !== capturedItem.id ||
            res.entry.tenantId !== capturedItem.tenantId
          )
            throw new Error(
              "The note could not be confirmed. Retry the unchanged draft.",
            )
          return res.entry
        },
      )
      if (!entry) return
      setNoteDraftsByKey((prev) => {
        if (prev[capturedDraftKey] !== activeNoteBody) return prev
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

  const handleVoteApproval = async (approved: boolean) => {
    if (!activeApproval || activeApproval.status !== "PENDING" || deciding)
      return
    try {
      const res = await decisions.decide({
        tenantId: activeApproval.tenantId,
        approvalRequestId: activeApproval.id,
        expectedPayloadJcsSha256: activeApproval.currentPayloadJcsSha256,
        approved,
        amendOnly: false,
        decisionReason: approved
          ? "Approved by " + persona.displayName
          : "Rejected by " + persona.displayName,
      })
      if (!res) return
      setBannerState({
        tone: "info",
        message: !approved
          ? "Rejected request " + activeApproval.id + "."
          : res.quorumFullySatisfied
            ? "Approval complete for " + activeApproval.id + "."
            : "Vote recorded. Awaiting the remaining approvals.",
      })
    } catch (err) {
      setBannerState({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Approval decision rejected",
      })
    }
  }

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
      setAmendError(check.errorMessage ?? "Invalid payload amendment.")
      return
    }
    const pinned = pinnedModifyApproval
    const trimmedPayload = modifiedPayloadDraft.trim()
    setAmendError("")
    try {
      const res = await decisions.decide({
        tenantId: pinned.tenantId,
        approvalRequestId: pinned.approvalRequestId,
        expectedPayloadJcsSha256: pinned.expectedPayloadJcsSha256,
        approved: false,
        amendOnly: true,
        modifiedPayloadJson: trimmedPayload,
        decisionReason: "Amended payload by " + persona.displayName,
      })
      if (!res) return
      setBannerState({
        tone: "info",
        message:
          "Payload amended for " +
          pinned.approvalRequestId +
          ". Prior votes were cleared.",
      })
      setPinnedModifyApproval((current) =>
        current === pinned ? null : current,
      )
    } catch (err) {
      setAmendError(
        err instanceof Error ? err.message : "Payload amendment rejected",
      )
    }
  }

  const impactedCount = (blastQuery.data?.authorizedImpactedServices ?? [])
    .length
  const isCurrentPersonaModifier =
    Boolean(activeApproval?.lastModifierPseudonymId) &&
    activeApproval?.lastModifierPseudonymId === persona.actorId
  const terminal =
    !!activeWorkItem && isTerminalWorkItemState(activeWorkItem.lifecycleState)
  const needsCompletion =
    activeWorkItem?.kind === WorkItemKind.SERVICE_ORDER ||
    activeWorkItem?.kind === WorkItemKind.CHANGE
  const waitState =
    activeWorkItem?.kind === WorkItemKind.CHANGE
      ? "WAITING_CUSTOMER"
      : "AWAITING_CLIENT_SIGN_OFF"
  const activeWorkItemLiveSlaSecs = activeWorkItem
    ? computeLiveSlaRemainingSecs(activeWorkItem, slaNowMs)
    : null

  return (
    <div {...stylex.props(ui.page)}>
      <LiveStatusRegion message={liveStatus} />
      <OperatorShellHeader onBannerMessage={setBannerState} />

      <main {...stylex.props(ui.main)}>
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
            <h1 id={headingId} {...stylex.props(ui.title)}>
              Triage Queue ({filteredItems.length})
            </h1>
            <div {...stylex.props(styles.shortcutBar)}>
              <div {...stylex.props(styles.shortcutKeys)}>
                <span>Queue shortcuts</span>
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
              {syncStatus.status === "SYNC_ERROR" ||
              syncStatus.status === "STALE" ? (
                <Button compact onClick={() => void retryBootstrap()}>
                  Retry Sync
                </Button>
              ) : null}
            </div>
          </div>

          <search>
            <div {...stylex.props(ui.fieldRow)}>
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
                  {...stylex.props(ui.field, ui.full)}
                />
              </label>
            </div>
          </search>

          <TriageQueue
            filteredItems={filteredItems}
            activeWorkItem={activeWorkItem}
            tenantNameById={tenantNameById}
            slaNowMs={slaNowMs}
            syncState={syncStatus.status}
            anyModalOpen={pinnedModifyApproval !== null || traceDrawerOpen}
            selectWorkItem={selectWorkItem}
            setLiveStatus={setLiveStatus}
            onAcknowledge={(item) =>
              void handleTransitionState(
                "IN_PROGRESS",
                "Acknowledged via queue keyboard shortcut",
                item,
              )
            }
            onFocusQuorum={() => quorumSectionRef.current?.focus()}
          />
        </section>

        {activeWorkItem ? (
          <div {...stylex.props(styles.threePaneGrid)}>
            {/* Pane 1: 3-Tier Timeline, SLA Controls & Verified S3 Attachments */}
            <section {...stylex.props(ui.panel)}>
              <div {...stylex.props(ui.panelHeader)}>
                <h2 {...stylex.props(ui.heading)}>
                  {activeWorkItem.displayKey} Timeline
                </h2>
                <StatusBadge
                  tone={activeWorkItem.slaBreached ? "critical" : "neutral"}
                >
                  {activeWorkItemLiveSlaSecs === null
                    ? "No SLA timer"
                    : activeWorkItem.slaBreached
                      ? "SLA breached"
                      : "SLA " +
                        formatDuration(activeWorkItemLiveSlaSecs) +
                        (terminal
                          ? " left"
                          : activeWorkItem.slaClockRunning
                            ? " running"
                            : " paused")}
                </StatusBadge>
              </div>
              {activeWorkItem.descriptionMd.trim() && (
                <p {...stylex.props(ui.description)}>
                  {renderInlineMarkdown(activeWorkItem.descriptionMd)}
                </p>
              )}
              {persona.role !== "client_requester" && !terminal && (
                <div {...stylex.props(ui.actions)}>
                  {activeWorkItem.lifecycleState !== waitState && (
                    <Button
                      compact
                      disabled={transitioning}
                      onClick={() =>
                        void handleTransitionState(
                          waitState,
                          "Waiting for customer confirmation",
                        )
                      }
                    >
                      Await customer
                    </Button>
                  )}
                  {activeWorkItem.lifecycleState !== "IN_PROGRESS" && (
                    <Button
                      compact
                      disabled={transitioning}
                      onClick={() =>
                        void handleTransitionState(
                          "IN_PROGRESS",
                          "Operator started work",
                        )
                      }
                    >
                      {activeWorkItem.lifecycleState === waitState
                        ? "Resume work"
                        : "Start work"}
                    </Button>
                  )}
                  <Button
                    compact
                    variant="primary"
                    disabled={transitioning}
                    onClick={() =>
                      void handleTransitionState(
                        needsCompletion ? "COMPLETED" : "RESOLVED",
                        needsCompletion
                          ? "Operator marked work complete"
                          : "Operator marked the ticket resolved",
                      )
                    }
                  >
                    {needsCompletion ? "Mark complete" : "Mark Resolved"}
                  </Button>
                </div>
              )}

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
                {...stylex.props(ui.formStack)}
              >
                <div {...stylex.props(styles.sectionBar)}>
                  <div {...stylex.props(ui.control)}>
                    <label
                      htmlFor={noteVisSelectId}
                      {...stylex.props(ui.controlLabel)}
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
                      {...stylex.props(ui.field)}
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
                  <Button
                    type="submit"
                    compact
                    variant="primary"
                    disabled={posting || !activeNoteBody.trim()}
                  >
                    {posting ? "Posting…" : "Post Note"}
                  </Button>
                </div>
                <label htmlFor={noteTextareaId} {...stylex.props(ui.label)}>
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
                    {...stylex.props(ui.field, ui.textarea)}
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
            <section {...stylex.props(ui.panel)}>
              <div {...stylex.props(ui.panelHeader)}>
                <h2 {...stylex.props(ui.heading)}>Topology Blast Radius</h2>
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

              {!activeWorkItem.primaryResourceUri ? (
                <p {...stylex.props(ui.meta)}>
                  Link a resource to this work item to see affected services and
                  recent changes.
                </p>
              ) : blastQuery.isLoading ? (
                <p role="status" {...stylex.props(ui.meta)}>
                  Loading affected services…
                </p>
              ) : !blastQuery.isError ? (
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
                <div {...stylex.props(ui.actions)}>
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
              {...stylex.props(ui.panel)}
            >
              <div {...stylex.props(ui.panelHeader)}>
                <h2 {...stylex.props(ui.heading)}>
                  {persona.role === "msp_operator"
                    ? "Flight Recorder & Quorum"
                    : "Approvals"}
                </h2>
                <div {...stylex.props(ui.actions)}>
                  {persona.role !==
                  "msp_operator" ? null : agentExecQuery.isPending ? (
                    <StatusBadge tone="neutral">Loading</StatusBadge>
                  ) : agentExecQuery.isError ? (
                    <StatusBadge tone="critical">
                      Execution Query Failed
                    </StatusBadge>
                  ) : (
                    <StatusBadge tone={currentExecution ? "accent" : "neutral"}>
                      {currentExecution?.status || "No executions"}
                    </StatusBadge>
                  )}
                  {currentExecution ? (
                    <Button
                      compact
                      onClick={() => {
                        setCancelError("")
                        setTraceId(currentExecution.id)
                      }}
                    >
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

              {agentExecQuery.data?.traceError && (
                <InlineAlert
                  tone="error"
                  message={agentExecQuery.data.traceError}
                />
              )}
              {!activeApproval && persona.role !== "msp_operator" && (
                <p {...stylex.props(ui.meta)}>
                  No approval requests for this item.
                </p>
              )}
              {activeApproval ? (
                <div {...stylex.props(styles.quorumBox)}>
                  <div {...stylex.props(styles.sectionBar)}>
                    <strong>
                      {activeApproval.mcpToolName || "Approval required"}
                    </strong>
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
                  <pre {...stylex.props(ui.codeBlock)}>
                    {activeApproval.currentPayloadJson}
                  </pre>

                  {activeApproval.status === "PENDING" &&
                  persona.role !== "client_requester" ? (
                    <div {...stylex.props(ui.actions)}>
                      <Button
                        compact
                        variant="primary"
                        disabled={isCurrentPersonaModifier || deciding}
                        onClick={() => void handleVoteApproval(true)}
                      >
                        {isCurrentPersonaModifier
                          ? "Edited by You (Co-Signer Needed)"
                          : `Approve as ${persona.role === "msp_operator" ? "MSP SRE" : "Client Owner"}`}
                      </Button>
                      <Button
                        compact
                        disabled={deciding}
                        onClick={() => {
                          setAmendError("")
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
                        disabled={deciding}
                        onClick={() => void handleVoteApproval(false)}
                      >
                        Reject
                      </Button>
                    </div>
                  ) : null}
                </div>
              ) : null}

              <div {...stylex.props(styles.timelineList)}>
                <TraceFrames frames={agentExecQuery.data?.frames ?? []} />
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
          {...stylex.props(ui.formStack)}
        >
          {pinnedModifyApproval ? (
            <p {...stylex.props(ui.meta)}>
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
          <label htmlFor={modifyPayloadId} {...stylex.props(ui.label)}>
            <span>JSON Tool Input (re-hashed as RFC 8785 JCS)</span>
            <textarea
              id={modifyPayloadId}
              autoFocus
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              disabled={amendSubmitting}
              value={modifiedPayloadDraft}
              aria-invalid={!amendValidation.valid ? "true" : "false"}
              aria-describedby={
                amendValidation.errorMessage ? modifyPayloadErrId : undefined
              }
              onChange={(e) => setModifiedPayloadDraft(e.target.value)}
              {...stylex.props(ui.field, ui.textarea, ui.codeInput)}
            />
          </label>
          {amendError && <InlineAlert tone="error" message={amendError} />}
          {amendValidation.errorMessage ? (
            <p
              id={modifyPayloadErrId}
              {...stylex.props(styles.validationError)}
            >
              {amendValidation.errorMessage}
            </p>
          ) : null}
          <div {...stylex.props(ui.actions)}>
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
        onClose={() => setTraceId("")}
        title={`Agent Flight Recorder (${currentExecution?.temporalWorkflowId ?? "none"})`}
        headerActions={
          canCancelExecution && persona.role === "msp_operator" ? (
            <Button
              compact
              variant="danger"
              disabled={cancelling}
              onClick={() => void handleCancelAgentExecution()}
            >
              {cancelling ? "Cancelling…" : "Cancel execution"}
            </Button>
          ) : undefined
        }
      >
        {currentExecution ? (
          <>
            <div {...stylex.props(styles.sectionBar)}>
              <StatusBadge tone="accent">{currentExecution.status}</StatusBadge>
              <span {...stylex.props(ui.mono)}>
                {currentExecution.llmProviderModel}
              </span>
            </div>
            {cancelError && <InlineAlert tone="error" message={cancelError} />}
            {traceError && <InlineAlert tone="error" message={traceError} />}
            {currentExecution.rootCauseTokenizedMd ? (
              <p {...stylex.props(ui.description)}>
                {renderInlineMarkdown(currentExecution.rootCauseTokenizedMd)}
              </p>
            ) : null}
            <TraceFrames frames={liveDrawerFrames} details />
          </>
        ) : null}
      </SlideOverDrawer>
    </div>
  )
}

function TraceFrames({
  frames,
  details = false,
}: {
  frames: ReadonlyArray<AgentTraceFrame>
  details?: boolean
}) {
  return frames.map((frame) => (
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
      {details && frame.tokenizedDetailJson ? (
        <pre {...stylex.props(ui.codeBlock)}>{frame.tokenizedDetailJson}</pre>
      ) : null}
    </div>
  ))
}
