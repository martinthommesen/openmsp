import { isMspRole } from "../runtime/persona"
import { validateAmendmentDraft } from "../runtime/approval_payload"
import {
  WorkItemKind,
  VisibilityTier,
} from "@openmsp/rpc-contracts"
import {
  Button,
  InlineAlert,
  KbdShortcut,
  LiveStatusRegion,
  ModalDialog,
  StatusBadge,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useLiveQuery } from "@tanstack/react-db"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import React, { useEffect, useId, useMemo, useRef, useState } from "react"

import { AgentActivity } from "../components/AgentActivity"
import { TriageQueue } from "../components/TriageQueue"
import { PriorityBadge, priorityRank, SeverityBadge } from "../components/TicketStatus"
import { SlaStatus } from "../components/SlaStatus"
import { ui } from "../components/workspace.styles"
import { TopologyImpact } from "../components/TopologyImpact"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { OrderProgress } from "../components/OrderProgress"
import { WorkItemAttachmentsPanel } from "../components/WorkItemAttachmentsPanel"
import { useApprovalDecision } from "../runtime/useApprovalDecision"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { ApprovalInbox } from "../components/ApprovalInbox"
import { isAccessRequest, sameRevision, useApprovalClock, deadline } from "../runtime/approvals"
import { useShellContext } from "../router"
import {
  type ApprovalRow,
  type WorkItemRow,
  workItemStateLabel,
  alarmsCollection,
  approvalsCollection,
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
  ticketSummary: {
    minInlineSize: 0,
    display: "grid",
    gap:"0.375rem",
    overflowWrap: "anywhere",
  },
  ticketTitle:{
    fontSize:"1rem",
    lineHeight:1.4,
    textWrap:"pretty",
    fontWeight:600,
  },
  ticketContext:{
    color:tokens.textSecondary,
    fontSize:"0.8125rem",
    lineHeight:1.5,
    gap:"0.375rem 0.625rem",
    overflowWrap:"anywhere",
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
    flexWrap: "wrap",
    overflowWrap: "anywhere",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    fontSize: "0.75rem",
    color: tokens.textSecondary,
  },
})

const visibilityLabel = (v: VisibilityTier) => {
  if (v === VisibilityTier.MSP_INTERNAL) return "MSP Internal"
  if (v === VisibilityTier.TENANT_INTERNAL) return "Tenant IT"
  return "Public Requester"
}

export type QueueSearch = { q?: string; item?: string }

function matchesFilter(item: WorkItemRow, query: string) {
  const needle = query.trim().toLowerCase()
  return (
    !needle ||
    [item.displayKey, item.title, item.primaryResourceUri].some((field) =>
      field.toLowerCase().includes(needle),
    )
  )
}

// Keep the automatic selection stable as new incidents arrive. An
// explicit link can only open that ticket, even while the queue loads.
function useQueueSelection(items: WorkItemRow[], requestedId?: string) {
  const [implicitId, setImplicitId] = useState<string>()
  const selected = useMemo(() => {
    if (requestedId) return items.find((item) => item.id === requestedId)
    let candidate = items[0]
    for (const item of items) {
      if (item.id === implicitId) return item
      if (
        !candidate ||
        (priorityRank(item.priority) ?? Infinity) <
          (priorityRank(candidate.priority) ?? Infinity)
      ) {
        candidate = item
      }
    }
    return candidate
  }, [items, requestedId, implicitId])
  const nextId = requestedId ? undefined : selected?.id
  useEffect(() => setImplicitId(nextId), [nextId])
  return selected
}

export function OperatorConsole({
  search,
  onSearchChange,
}: {
  readonly search: QueueSearch
  readonly onSearchChange: (next: QueueSearch) => void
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

  const searchFilter = search.q ?? ""
  const [liveStatus, setLiveStatus] = useState<string>("")
  const [slaNowMs, setSlaNowMs] = useState<number>(() => Date.now())

  const [pinnedModifyApproval, setPinnedModifyApproval] =
    useState<ApprovalRow | null>(null)
  const [modifiedPayloadDraft, setModifiedPayloadDraft] = useState("")
  const amendSubmitting =
    !!pinnedModifyApproval && decisions.pending(pinnedModifyApproval.id)
  const [amendError, setAmendError] = useState("")

  const [traceId, setTraceId] = useState("")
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
        !isMspRole(persona.role) &&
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
        !isMspRole(persona.role) &&
        item.visibility === VisibilityTier.MSP_INTERNAL
      ) {
        return false
      }
      return true
    })
  }, [liveWorkItems, selectedTenantId, persona])

  const filteredItems = useMemo(
    () =>
      searchFilter.trim()
        ? scopeAuthorizedItems.filter((item) =>
            matchesFilter(item, searchFilter),
          )
        : scopeAuthorizedItems,
    [scopeAuthorizedItems, searchFilter],
  )

  const hasRunningSla = useMemo(
    () =>
      filteredItems.some((item) =>
        item.slaTimers.some(
          (timer) => timer.deadlineMs !== null && !timer.breached,
        ),
      ),
    [filteredItems],
  )

  useEffect(() => {
    if (!hasRunningSla) return
    const tick = () => setSlaNowMs(Date.now())
    let timer: number | undefined
    const syncVisibility = () => {
      window.clearInterval(timer)
      if (document.hidden) return
      tick()
      timer = window.setInterval(tick, 1000)
    }
    syncVisibility()
    document.addEventListener("visibilitychange", syncVisibility)
    return () => {
      document.removeEventListener("visibilitychange", syncVisibility)
      window.clearInterval(timer)
    }
  }, [hasRunningSla])

  const activeWorkItem = useQueueSelection(filteredItems, search.item)
  const explicitTargetMissing =
    search.item && !activeWorkItem && syncStatus.status !== "LOADING"

  function selectWorkItem(item: string) {
    onSearchChange({ ...(searchFilter && { q: searchFilter }), item })
  }

  function filterQueue(q: string) {
    const keepSelection =
      search.item && activeWorkItem && matchesFilter(activeWorkItem, q)
    onSearchChange({
      ...(q && { q }),
      ...(keepSelection && { item: search.item }),
    })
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
    if (!isMspRole(persona.role) && candidate === VisibilityTier.MSP_INTERNAL) {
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

  const ticketApprovals = useMemo(
    () =>
      (liveApprovals ?? [])
        .filter(
          (apr) =>
            apr.workItemId === activeWorkItem?.id &&
            apr.tenantId === activeWorkItem.tenantId,
        )
        .sort(
          (a, b) =>
            (b.createdAtMs ?? 0) - (a.createdAtMs ?? 0) ||
            b.id.localeCompare(a.id),
        ),
    [liveApprovals, activeWorkItem],
  )
  const proposals = ticketApprovals.filter(
    (apr) => apr.status === "PENDING" && !isAccessRequest(apr),
  )
  const reviews = ticketApprovals.filter(
    (apr) => apr.status !== "PENDING" || isAccessRequest(apr),
  )
  const approvalNow = useApprovalClock(proposals)
  const canEdit = isMspRole(persona.role) || persona.role === "client_admin"
  const editable =
    pinnedModifyApproval &&
    canEdit &&
    proposals.find((apr) => sameRevision(apr, pinnedModifyApproval))
  const staleDraft =
    !!pinnedModifyApproval &&
    (!editable ||
      !deadline(editable) ||
      !editable.expiresAtMs ||
      editable.expiresAtMs <= approvalNow)

  const activeAlarms = (liveAlarms ?? []).filter(
    (a) => a.workItemId === activeWorkItem?.id,
  )

  const transitioning =
    !!activeWorkItem && commands.pending("state:" + activeWorkItem.id)
  const posting = commands.pending("note:" + activeNoteDraftKey)

  const handleTransitionState = async (
    targetState: string,
    reason: string,
    target = activeWorkItem,
  ) => {
    if (
      !target ||
      target.kind === WorkItemKind.SERVICE_ORDER ||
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
            res.workItem.version <= target.version ||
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
        target.displayKey +
          " is now " +
          workItemStateLabel(updated.lifecycleState),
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

  const amendValidation = useMemo(
    () =>
      pinnedModifyApproval
        ? validateAmendmentDraft(
            modifiedPayloadDraft,
            pinnedModifyApproval.currentPayloadJson,
          )
        : { valid: false, errorMessage: null },
    [pinnedModifyApproval, modifiedPayloadDraft],
  )

  const handleAmendApprovalPayload = async (e: React.FormEvent) => {
    e.preventDefault()
    if (
      !pinnedModifyApproval ||
      amendSubmitting ||
      staleDraft ||
      !editable ||
      !editable.expiresAtMs ||
      editable.expiresAtMs <= Date.now()
    )
      return
    if (!amendValidation.valid) return
    const pinned = pinnedModifyApproval
    const trimmedPayload = modifiedPayloadDraft.trim()
    setAmendError("")
    try {
      const res = await decisions.decide({
        tenantId: pinned.tenantId,
        approvalRequestId: pinned.id,
        expectedPayloadJcsSha256: pinned.currentPayloadJcsSha256,
        approved: false,
        amendOnly: true,
        modifiedPayloadJson: trimmedPayload,
        decisionReason: "Amended payload by " + persona.displayName,
      })
      if (!res) return
      setBannerState({
        tone: "info",
        message:
          "Payload amended for " + pinned.id + ". Prior votes were cleared.",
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

  const terminal =
    !!activeWorkItem && isTerminalWorkItemState(activeWorkItem.lifecycleState)
  const needsCompletion = activeWorkItem?.kind === WorkItemKind.CHANGE
  const waitState =
    activeWorkItem?.kind === WorkItemKind.CHANGE
      ? "WAITING_CUSTOMER"
      : "AWAITING_CLIENT_SIGN_OFF"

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
            message={`Requested work item ${search.item} is unavailable in the current tenant or filter scope.`}
            onDismiss={() =>
              onSearchChange(searchFilter ? { q: searchFilter } : {})
            }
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
                <span>Filter work items</span>
                <input
                  id={searchInputId}
                  type="search"
                  value={searchFilter}
                  onChange={(e) => filterQueue(e.target.value)}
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
            anyModalOpen={pinnedModifyApproval !== null || !!traceId}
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
                <div {...stylex.props(ui.actions)}>
                  {activeWorkItem.slaTimers.length === 0
                    ? "No SLA"
                    : activeWorkItem.slaTimers.map((timer) => (
                        <SlaStatus
                          key={timer.metric}
                          timer={timer}
                          nowMs={slaNowMs}
                        />
                      ))}
                </div>
              </div>
              <div {...stylex.props(styles.ticketSummary)}>
                <strong {...stylex.props(styles.ticketTitle)}>
                  {activeWorkItem.title}
                </strong>
                <div {...stylex.props(ui.actions, styles.ticketContext)}>
                  <span>
                    {tenantNameById.get(activeWorkItem.tenantId) ??
                      activeWorkItem.tenantId}
                  </span>
                  <span>
                    {workItemStateLabel(activeWorkItem.lifecycleState)}
                  </span>
                  <PriorityBadge priority={activeWorkItem.priority} />
                  {activeWorkItem.kind !== WorkItemKind.SERVICE_ORDER && (
                    <SeverityBadge severity={activeWorkItem.severity} />
                  )}
                </div>
              </div>
              {activeWorkItem.descriptionMd.trim() && (
                <p {...stylex.props(ui.description)}>
                  {renderInlineMarkdown(activeWorkItem.descriptionMd)}
                </p>
              )}
              {activeWorkItem.kind === WorkItemKind.SERVICE_ORDER ? (
                <OrderProgress
                  key={activeWorkItem.id}
                  order={activeWorkItem}
                  expanded
                />
              ) : (
                persona.role !== "client_requester" &&
                !terminal && (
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
                )
              )}

              {activeAlarms.length > 0 ? (
                <div>
                  <strong>Correlated Alarms ({activeAlarms.length})</strong>
                  <div {...stylex.props(styles.timelineList)}>
                    {activeAlarms.map((al) => (
                      <div key={al.id} {...stylex.props(styles.timelineCard)}>
                        <div {...stylex.props(styles.timelineMeta)}>
                          <span>ALM-{al.id.slice(-6).toUpperCase()}</span>
                          <SeverityBadge severity={al.severity} />
                          <span>{al.probableCause}</span>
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
                        const nextVis = Number(e.target.value) as VisibilityTier
                        if (activeNoteDraftKey) {
                          setNoteVisByKey((prev) => ({
                            ...prev,
                            [activeNoteDraftKey]: nextVis,
                          }))
                        }
                      }}
                      {...stylex.props(ui.field)}
                    >
                      {isMspRole(persona.role) ? (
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
                displayKey={activeWorkItem.displayKey}
                tenantId={activeWorkItem.tenantId}
                workItemId={activeWorkItem.id}
                persona={persona}
              />
            </section>

            <TopologyImpact
              tenantId={activeWorkItem.tenantId}
              uri={activeWorkItem.primaryResourceUri}
            />

            <section
              ref={quorumSectionRef}
              tabIndex={-1}
              {...stylex.props(ui.panel)}
            >
              <div {...stylex.props(ui.panelHeader)}>
                <h2 {...stylex.props(ui.heading)}>
                  {isMspRole(persona.role)
                    ? "Agent activity & approvals"
                    : "Approvals"}
                </h2>
              </div>
              {isMspRole(persona.role) && (
                <AgentActivity
                  key={
                    persona.actorId +
                    ":" +
                    activeWorkItem.tenantId +
                    ":" +
                    activeWorkItem.id
                  }
                  persona={persona}
                  tenantId={activeWorkItem.tenantId}
                  workItemId={activeWorkItem.id}
                  displayKey={activeWorkItem.displayKey}
                  ticketClosed={terminal}
                  traceId={traceId}
                  setTraceId={setTraceId}
                />
              )}
              {!ticketApprovals.length && (
                <p {...stylex.props(ui.meta)}>
                  No approval requests for this item.
                </p>
              )}
              <ApprovalInbox
                key={activeWorkItem.id}
                requests={proposals}
                canReview={canEdit}
                onResult={(message) =>
                  setBannerState({ tone: "info", message })
                }
                refreshing={amendSubmitting}
                onAmend={(apr) => {
                  setAmendError("")
                  setPinnedModifyApproval(apr)
                  setModifiedPayloadDraft(apr.currentPayloadJson)
                }}
              />
              {reviews.map((apr) => (
                <div key={apr.id} {...stylex.props(ui.rowBetween)}>
                  <div {...stylex.props(ui.grow)}>
                    <strong>
                      {isAccessRequest(apr)
                        ? "Temporary access"
                        : apr.mcpToolName}
                    </strong>
                    <div {...stylex.props(ui.meta)}>{apr.id}</div>
                    {apr.status === "PENDING" && (
                      <p {...stylex.props(ui.meta)}>
                        {apr.requireClientProdCosign
                          ? "Client approvers can review this request in the portal."
                          : "MSP peers can review this request in Governance under JIT Lockbox & Elevation."}
                      </p>
                    )}
                  </div>
                  <StatusBadge
                    tone={
                      apr.status === "APPROVED"
                        ? "healthy"
                        : apr.status === "REJECTED"
                          ? "critical"
                          : apr.status === "PENDING"
                            ? "warning"
                            : "neutral"
                    }
                  >
                    {apr.status}
                  </StatusBadge>
                </div>
              ))}
            </section>
          </div>
        ) : null}
      </main>

      <ModalDialog
        open={pinnedModifyApproval !== null}
        onClose={() => {
          setPinnedModifyApproval(null)
          setModifiedPayloadDraft("")
        }}
        allowBackdropDismiss={false}
        title="Edit proposal"
      >
        <form
          onSubmit={(e) => void handleAmendApprovalPayload(e)}
          {...stylex.props(ui.formStack)}
        >
          {pinnedModifyApproval ? (
            <p {...stylex.props(ui.meta)}>
              {tenants.find((t) => t.id === pinnedModifyApproval.tenantId)
                ?.displayName || pinnedModifyApproval.tenantId}{" "}
              · {pinnedModifyApproval.mcpToolName}
              <br />
              Proposal{" "}
              <code {...stylex.props(styles.inlineCode)}>
                {pinnedModifyApproval.id}
              </code>{" "}
              (revision{" "}
              <code {...stylex.props(styles.inlineCode)}>
                {pinnedModifyApproval.currentPayloadJcsSha256.slice(0, 16)}...
              </code>
              ). Saving clears all votes. Another reviewer must approve the
              changes. Keep the same target and expected revision.
            </p>
          ) : null}
          <label htmlFor={modifyPayloadId} {...stylex.props(ui.label)}>
            <span>Tool input (JSON)</span>
            <textarea
              id={modifyPayloadId}
              rows={7}
              autoFocus
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              disabled={amendSubmitting}
              value={modifiedPayloadDraft}
              aria-invalid={!!amendValidation.errorMessage}
              aria-describedby={
                amendValidation.errorMessage ? modifyPayloadErrId : undefined
              }
              onChange={(e) => {
                setAmendError("")
                setModifiedPayloadDraft(e.target.value)
              }}
              {...stylex.props(ui.field, ui.textarea, ui.codeInput)}
            />
          </label>
          {staleDraft && (
            <InlineAlert
              tone="warning"
              message="This proposal changed, expired or left the current ticket. Close this draft and review the current request."
            />
          )}
          {amendError && <InlineAlert tone="error" message={amendError} />}
          {amendValidation.errorMessage ? (
            <p
              id={modifyPayloadErrId}
              role="status"
              {...stylex.props(styles.validationError)}
            >
              {amendValidation.errorMessage}
            </p>
          ) : null}
          <div {...stylex.props(ui.actions)}>
            <Button
              type="submit"
              variant="primary"
              disabled={!amendValidation.valid || amendSubmitting || staleDraft}
            >
              {amendSubmitting ? "Saving changes..." : "Save and reset votes"}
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
    </div>
  )
}
