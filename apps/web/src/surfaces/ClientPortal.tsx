import { formatCompliance } from "../runtime/usage_statement"
import {
  BlueprintKind,
  type Blueprint,
  type KnowledgeEntrySummary,
  OrderItemAction,
  SeverityLevel,
  type OpenMspClients,
  VisibilityTier,
  WorkItemKind,
} from "@openmsp/rpc-contracts"
import {
  Button,
  ClientPortalBrandScope,
  InlineAlert,
  LiveStatusRegion,
  ModalDialog,
  StatusBadge,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useLiveQuery } from "@tanstack/react-db"
import { useQuery } from "@tanstack/react-query"
import { Link } from "@tanstack/react-router"
import React, {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
} from "react"

import { AccountControls } from "../components/AccountControls"
import { ui } from "../components/workspace.styles"
import { DynamicBlueprintForm } from "../components/DynamicBlueprintForm"
import { OrderProgress } from "../components/OrderProgress"
import { WorkItemAttachmentsPanel } from "../components/WorkItemAttachmentsPanel"
import { useApprovalDecision } from "../runtime/useApprovalDecision"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { useShellContext } from "../router"
import {
  approvalsCollection,
  type ApprovalRow,
  workItemKindName,
  workItemStateLabel,
  workItemTone,
  getControlPlaneAuthConfig,
  isTerminalWorkItemState,
  isWorkspaceEligibleRole,
  projectWorkItemMutationResponse,
  reconcileRequesterWorkItems,
  listTenantUsageStatements,
  runWithResilientRpc,
  workItemsCollection,
} from "../runtime/openmsp_data"

const styles = stylex.create({
  portalShell: {
    minHeight: "100dvh",
    display: "flex",
    flexDirection: "column",
    backgroundColor: tokens.bgCanvas,
  },
  header: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.75rem",
    flexWrap: "wrap",
    paddingBlock: "0.75rem",
    paddingInline: "clamp(0.75rem, 2vw, 1.5rem)",
    backgroundColor: tokens.bgSurface,
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  brandTitle: {
    margin: 0,
    fontSize: "1.25rem",
    fontWeight: 700,
  },
  domainText: {
    fontFamily: tokens.fontMono,
    fontSize: "0.75rem",
    color: tokens.textSecondary,
  },
  navLink: {
    display: "inline-flex",
    alignItems: "center",
    minHeight: { default: "2.125rem", "@media (pointer: coarse)": "2.625rem" },
    paddingInline: "0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderStrong,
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
  container: {
    maxWidth: "77.5rem",
    width: "100%",
    boxSizing: "border-box",
    marginInline: "auto",
    padding: "clamp(0.75rem, 2vw, 1.5rem)",
    display: "flex",
    flexDirection: "column",
    gap: "1rem",
  },
  cfsRow: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.625rem",
    flexWrap: "wrap",
    padding: "0.625rem 0.75rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
  },
  cfsRowSelected: {
    backgroundColor: tokens.bgSelected,
    borderColor: tokens.accent,
  },
  citationCard: {
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
    padding: "0.625rem 0.75rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.accent,
    backgroundColor: tokens.accentSubtle,
  },
  citationSnippet: {
    margin: 0,
    fontSize: "0.78125rem",
    color: tokens.textPrimary,
  },
  intentStack: {
    display: "flex",
    flexDirection: "column",
    gap: "0.5rem",
  },
  intentRow: {
    display: "flex",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  intentInputWrap: {
    flex: "1 1 14rem",
  },
})

function ServiceAssociation({
  label,
  services,
  value,
  disabled,
  onChange,
}: {
  label: string
  services: ReadonlyArray<{ sidUri: string; displayName: string }>
  value: string
  disabled: boolean
  onChange: (uri: string) => void
}) {
  const hint = useId()
  if (!services.length) return null
  return (
    <label {...stylex.props(ui.label)}>
      <span>{label} (optional)</span>
      <select
        value={value}
        disabled={disabled}
        onChange={(e) => onChange(e.target.value)}
        aria-describedby={hint}
        {...stylex.props(ui.field, ui.full)}
      >
        <option value="">No specific service</option>
        {services.map((cfs) => (
          <option key={cfs.sidUri} value={cfs.sidUri}>
            {cfs.displayName || cfs.sidUri}
          </option>
        ))}
      </select>
      <span id={hint} {...stylex.props(ui.meta)}>
        Links this request to an existing service. The service stays unchanged.
      </span>
    </label>
  )
}

interface PortalScopedDraft {
  readonly intentInput: string
  readonly supportTitle: string
  readonly supportDescription: string
  readonly relatedService: string
  readonly affectedService: string
}

const DEFAULT_PORTAL_DRAFT: PortalScopedDraft = {
  intentInput: "",
  supportTitle: "",
  supportDescription: "",
  relatedService: "",
  affectedService: "",
}

export function ClientPortal() {
  const { persona } = useShellContext()
  const submissions = useCommandAttempts(persona.actorId)
  const decisions = useApprovalDecision(persona.actorId)
  const [review, setReview] = useState<ApprovalRow>()
  const [decisionError, setDecisionError] = useState("")
  const authCfg = getControlPlaneAuthConfig()

  const orgSelectId = useId()
  const intentInputId = useId()
  const blueprintSelectId = useId()
  const ticketTitleId = useId()
  const ticketDescId = useId()
  const catalogHintId = useId()

  const [tenantId, setTenantId] = useState<string>(persona.boundTenantId ?? "")
  const [selection, setSelection] = useState<{
    scope: string
    id: string
    revision: string
  }>()
  const [submittedOrder, setSubmittedOrder] = useState<string>()
  const [searching, setSearching] = useState(false)
  const [suggestion, setSuggestion] = useState<{
    revision: string
    fields: Record<string, unknown>
  }>()
  const pendingIntent = useRef<AbortController | null>(null)
  const activeScope = useRef("")
  const [citedKnowledge, setCitedKnowledge] = useState<
    ReadonlyArray<KnowledgeEntrySummary>
  >([])
  const [showSupportTicketComposer, setShowSupportTicketComposer] =
    useState(false)
  const [selectedWorkItemForFiles, setSelectedWorkItemForFiles] = useState<
    string | null
  >(null)

  const [draftsByScope, setDraftsByScope] = useState<
    Record<string, PortalScopedDraft>
  >({})

  const [intentFeedback, setIntentFeedback] = useState<string | null>(null)
  const [formError, setFormError] = useState<string | null>(null)
  const [statusMsg, setStatusMsg] = useState<string>("")

  useEffect(() => {
    if (persona.boundTenantId) {
      setTenantId(persona.boundTenantId)
    }
  }, [persona.boundTenantId])

  const { data: liveWorkItems } = useLiveQuery(workItemsCollection)
  const { data: liveApprovals } = useLiveQuery(approvalsCollection)

  const tenantsQuery = useQuery({
    queryKey: ["portal-tenants", persona.actorId, persona.role],
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "PartyService.ListAuthorizedTenants",
        (c, rpcSignal) =>
          c.party.listAuthorizedTenants({}, { signal: rpcSignal }),
        { signal },
      ),
  })

  const portalTenants = (tenantsQuery.data?.tenants ?? []).filter(
    (t) => !t.isProviderRootInfra && !t.autonomyGovernance?.requireJitForMsp,
  )
  const activeTenant =
    portalTenants.find((t) => t.id === tenantId) ?? portalTenants[0]
  const effectiveTenantId = activeTenant?.id ?? persona.boundTenantId ?? ""

  const draftScopeKey = JSON.stringify([
    persona.actorId,
    persona.role,
    effectiveTenantId,
  ])
  const ticketSubmitting = submissions.pending(draftScopeKey)
  const currentDraft = draftsByScope[draftScopeKey] ?? DEFAULT_PORTAL_DRAFT

  const patchCurrentDraft = useCallback(
    (patch: Partial<PortalScopedDraft>, scopeOverride?: string) => {
      const targetScope = scopeOverride ?? draftScopeKey
      setDraftsByScope((prev) => ({
        ...prev,
        [targetScope]: {
          ...(prev[targetScope] ?? DEFAULT_PORTAL_DRAFT),
          ...patch,
        },
      }))
    },
    [draftScopeKey],
  )

  useLayoutEffect(() => {
    activeScope.current = draftScopeKey
    setSelectedWorkItemForFiles(null)
    setSuggestion(undefined)
    setSelection(undefined)
    setSubmittedOrder(undefined)
    setSearching(false)
    setStatusMsg("")
    setReview(undefined)
    setCitedKnowledge([])
    setIntentFeedback(null)
    setFormError(null)
    return () => {
      activeScope.current = ""
    }
  }, [draftScopeKey])

  const cfsQuery = useQuery({
    queryKey: ["portal-cfs", persona.actorId, persona.role, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "TopologyService.ListPortalServices",
        (c, rpcSignal) =>
          c.topology.listPortalServices(
            {
              tenantId: effectiveTenantId,
            },
            { signal: rpcSignal },
          ),
        { signal },
      ),
  })

  const subscribedServices = cfsQuery.data?.services ?? []

  const serviceFor = (uri: string) =>
    subscribedServices.some((service) => service.sidUri === uri) ? uri : ""
  const relatedService = serviceFor(currentDraft.relatedService)
  const affectedService = serviceFor(currentDraft.affectedService)

  const ticketRefresh = useQuery({
    queryKey: [
      "requester-tickets",
      persona.actorId,
      persona.role,
      effectiveTenantId,
    ],
    enabled: persona.role === "client_requester" && !!effectiveTenantId,
    refetchOnMount: "always",
    refetchOnWindowFocus: "always",
    queryFn: async ({ signal }) => {
      await reconcileRequesterWorkItems(effectiveTenantId, signal)
      // TanStack DB owns ticket data. Keep only the refresh state here.
      return null
    },
  })

  const catalogQuery = useQuery({
    queryKey: [
      "portal-catalog",
      persona.actorId,
      persona.role,
      effectiveTenantId,
    ],
    enabled: Boolean(effectiveTenantId),
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "CatalogService.ResolveEffectiveCatalog",
        (c, rpcSignal) =>
          c.catalog.resolveEffectiveCatalog(
            { tenantId: effectiveTenantId },
            { signal: rpcSignal },
          ),
        { signal },
      ),
  })

  const usageStatementsQuery = useQuery({
    queryKey: [
      "usage-statements",
      effectiveTenantId,
      persona.actorId,
      persona.role,
      "latest",
    ],
    enabled: Boolean(effectiveTenantId) && persona.role !== "client_requester",
    queryFn: ({ signal }) =>
      listTenantUsageStatements(
        { tenantId: effectiveTenantId, pageSize: 1 },
        signal,
      ),
  })
  const latestUsageStatement = usageStatementsQuery.data?.statements[0]

  const catalogSpecs = (catalogQuery.data?.effectiveCatalogSpecs ?? []).filter(
    (bp) => bp.kind === BlueprintKind.CATALOG_SPEC,
  )
  const revisionFor = (bp: Blueprint | undefined) =>
    JSON.stringify([
      draftScopeKey,
      bp?.id,
      bp?.majorVersion,
      bp?.minorVersion,
      bp?.jsonSchema,
      bp?.uiFormLayoutJson,
      bp?.fulfillmentWorkflowName,
    ])
  const pinned = selection?.scope === draftScopeKey ? selection : undefined
  const selected = pinned
    ? catalogSpecs.find((b) => b.id === pinned.id)
    : (catalogSpecs.find((b) => !b.orderUnavailableReason) ?? catalogSpecs[0])
  const orderRevision = revisionFor(selected)
  const catalogChanged = !!pinned && pinned.revision !== orderRevision
  const activeBlueprint = catalogChanged ? undefined : selected
  const orderSubmitting = submissions.pending(pinned?.revision ?? orderRevision)
  const choose = (entry: Blueprint) => {
    setSelection({
      scope: draftScopeKey,
      id: entry.id,
      revision: revisionFor(entry),
    })
    setSubmittedOrder(undefined)
    setSuggestion(undefined)
    setFormError(null)
  }
  // A background refetch must never switch the service underneath a draft.
  useLayoutEffect(() => {
    if (!pinned && selected)
      setSelection({
        scope: draftScopeKey,
        id: selected.id,
        revision: orderRevision,
      })
  }, [pinned, selected, draftScopeKey, orderRevision])

  useLayoutEffect(
    () => () => pendingIntent.current?.abort(),
    [orderRevision, currentDraft.intentInput],
  )

  const handleRouteIntent = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!effectiveTenantId || !currentDraft.intentInput.trim()) return
    const capturedScope = draftScopeKey
    const utterance = currentDraft.intentInput.trim()
    pendingIntent.current?.abort()
    const intent = new AbortController()
    pendingIntent.current = intent
    setSearching(true)
    setFormError(null)
    try {
      const routed = await runWithResilientRpc(
        "CatalogService.RouteConversationalIntent",
        (c, signal) =>
          c.catalog.routeConversationalIntent(
            { tenantId: effectiveTenantId, userUtterance: utterance },
            { signal },
          ),
        { signal: intent.signal },
      )
      if (intent.signal.aborted) return
      setIntentFeedback(routed.assistantReplyMd)
      setCitedKnowledge(routed.citedKnowledge ?? [])
      if (routed.recommendedWorkItemKind === WorkItemKind.TROUBLE_TICKET) {
        setShowSupportTicketComposer(true)
        patchCurrentDraft(
          {
            supportTitle: utterance.slice(0, 96),
            supportDescription: utterance,
          },
          capturedScope,
        )
      }
      const recommended = routed.recommendedBlueprintId
        ? catalogSpecs.find((bp) => bp.id === routed.recommendedBlueprintId)
        : undefined
      if (
        recommended &&
        routed.recommendedWorkItemKind !== WorkItemKind.TROUBLE_TICKET
      ) {
        choose(recommended)
        setShowSupportTicketComposer(false)
        if (routed.prefilledFieldsJson) {
          const fields: unknown = JSON.parse(routed.prefilledFieldsJson)
          if (!fields || typeof fields !== "object" || Array.isArray(fields))
            throw new Error("The suggested fields could not be read.")
          setSuggestion({
            revision: revisionFor(recommended),
            fields: fields as Record<string, unknown>,
          })
        }
      }
    } catch (err) {
      if (intent.signal.aborted) return
      setFormError(
        err instanceof Error
          ? err.message
          : "Conversational intent routing failed. Your input has been preserved.",
      )
    } finally {
      if (pendingIntent.current === intent) setSearching(false)
    }
  }

  const submitWorkItem = async (
    request: Parameters<OpenMspClients["operations"]["createWorkItem"]>[0],
    slot: string,
  ) => {
    const item = await submissions.run(slot, request, async (body, signal) => {
      const { workItem } = await runWithResilientRpc(
        "OperationsService.CreateWorkItem",
        (c, rpcSignal) =>
          c.operations.createWorkItem(body, { signal: rpcSignal }),
        signal,
      )
      if (!workItem?.id || workItem.tenantId !== request.tenantId)
        throw new Error("The server did not confirm creation. Please retry.")
      await projectWorkItemMutationResponse(workItem)
      return workItem
    })
    if (!item || activeScope.current !== draftScopeKey) return
    setSelectedWorkItemForFiles(item.id)
    return item
  }

  const handleSubmitDynamicCatalogOrder = async (
    validatedFields: Record<string, unknown>,
  ) => {
    if (
      !activeBlueprint ||
      activeBlueprint.orderUnavailableReason ||
      !effectiveTenantId ||
      orderSubmitting ||
      submittedOrder ||
      catalogQuery.isError
    )
      return
    setFormError(null)
    const impactedUris = relatedService ? [relatedService] : []
    const charsJson = JSON.stringify(validatedFields)
    const primarySlug =
      String(
        validatedFields["namespace_slug"] ??
          validatedFields["role_slug"] ??
          activeBlueprint.key,
      ) || activeBlueprint.key
    const orderTitle = `${activeBlueprint.title}: ${primarySlug}`
    const orderDescription = `Ordered ${activeBlueprint.key}@v${activeBlueprint.majorVersion}.${activeBlueprint.minorVersion} from ${activeTenant?.whiteLabelConfig?.brandName ?? "Service Portal"}.`

    try {
      const item = await submitWorkItem(
        {
          tenantId: effectiveTenantId,
          kind: WorkItemKind.SERVICE_ORDER,
          title: orderTitle,
          descriptionMd: orderDescription,
          severity: SeverityLevel.MINOR,
          visibility: VisibilityTier.PUBLIC_REQUESTER,
          blueprintId: activeBlueprint.id,
          customFieldsJson: charsJson,
          impactedCfsUris: impactedUris,
          orderItems: [
            {
              itemCode: "service",
              orderAction: OrderItemAction.ADD,
              blueprintId: activeBlueprint.id,
              serviceCharacteristicsJson: charsJson,
            },
          ],
        },
        orderRevision,
      )
      if (item) {
        setSubmittedOrder(item.displayKey || item.id)
        setSuggestion(undefined)
        patchCurrentDraft({ relatedService: "" })
        setIntentFeedback(null)
        setStatusMsg(`Submitted service order ${item.displayKey}`)
      }
    } catch (err) {
      if (activeScope.current !== draftScopeKey) return
      throw new Error(
        "Could not confirm the order. Your entries are saved in this form. " +
          (err instanceof Error ? err.message : "Try again."),
        { cause: err },
      )
    }
  }

  const handleCreateSupportTicket = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!effectiveTenantId || ticketSubmitting) return
    const trimmedTitle = currentDraft.supportTitle.trim()
    if (!trimmedTitle) return

    const capturedScope = draftScopeKey
    const capturedDescription =
      currentDraft.supportDescription.trim() || trimmedTitle
    const impactedUris = affectedService ? [affectedService] : []

    setFormError(null)
    try {
      const item = await submitWorkItem(
        {
          tenantId: effectiveTenantId,
          kind: WorkItemKind.TROUBLE_TICKET,
          title: trimmedTitle,
          descriptionMd: capturedDescription,
          severity: SeverityLevel.MINOR,
          priority: 3,
          visibility: VisibilityTier.PUBLIC_REQUESTER,
          impactedCfsUris: impactedUris,
        },
        capturedScope,
      )
      if (!item) return
      setShowSupportTicketComposer(false)
      patchCurrentDraft(
        {
          supportTitle: "",
          supportDescription: "",
          affectedService: "",
        },
        capturedScope,
      )
      setIntentFeedback(
        `Opened Support Ticket ${item.displayKey}. You can attach diagnostic files below.`,
      )
      setStatusMsg(`Opened support ticket ${item.displayKey}`)
    } catch (err) {
      if (activeScope.current !== capturedScope) return
      setFormError(
        err instanceof Error
          ? `Support ticket could not be submitted (${err.message}). Your draft has been preserved; retry when connectivity returns.`
          : "Support ticket could not be submitted. Your draft has been preserved; retry when connectivity returns.",
      )
    }
  }

  const clientVisibleItems = (liveWorkItems ?? []).filter((wi) => {
    if (wi.tenantId !== effectiveTenantId) return false
    if (wi.visibility === VisibilityTier.MSP_INTERNAL) return false
    if (
      persona.role === "client_requester" &&
      wi.visibility !== VisibilityTier.PUBLIC_REQUESTER
    ) {
      return false
    }
    return true
  })

  const activeFileWorkItem =
    clientVisibleItems.find((w) => w.id === selectedWorkItemForFiles) ??
    clientVisibleItems[0]

  const pendingClientApprovals =
    persona.role === "client_requester"
      ? []
      : (liveApprovals ?? []).filter(
          (apr) =>
            apr.tenantId === effectiveTenantId &&
            apr.requireClientProdCosign &&
            apr.status === "PENDING",
        )

  const canSign =
    persona.role === "client_approver" &&
    persona.boundTenantId === effectiveTenantId
  const currentReview =
    review &&
    pendingClientApprovals.find(
      (apr) =>
        apr.id === review.id &&
        apr.tenantId === review.tenantId &&
        apr.currentPayloadJcsSha256 === review.currentPayloadJcsSha256 &&
        apr.currentPayloadJson === review.currentPayloadJson,
    )
  const signing = !!review && decisions.pending(review.id)
  const handleClientCosign = async () => {
    if (
      !currentReview ||
      !canSign ||
      signing ||
      currentReview.lastModifierPseudonymId === persona.actorId
    )
      return
    try {
      setDecisionError("")
      const res = await decisions.decide({
        tenantId: currentReview.tenantId,
        approvalRequestId: currentReview.id,
        expectedPayloadJcsSha256: currentReview.currentPayloadJcsSha256,
        approved: true,
        amendOnly: false,
        decisionReason:
          "Client production owner co-signature from the service portal",
      })
      if (!res || activeScope.current !== draftScopeKey) return
      setReview((previous) => (previous === review ? undefined : previous))
      setIntentFeedback(
        res.quorumFullySatisfied
          ? "Approval complete for " + currentReview.id + "."
          : "Your vote was recorded. Waiting for the remaining approvals.",
      )
    } catch (err) {
      if (activeScope.current === draftScopeKey)
        setDecisionError(
          err instanceof Error
            ? err.message
            : "Could not confirm the co-signature.",
        )
    }
  }

  return (
    <ClientPortalBrandScope
      primaryColorHex={activeTenant?.whiteLabelConfig?.primaryColorHex}
    >
      <div {...stylex.props(styles.portalShell)}>
        <LiveStatusRegion message={statusMsg} />

        <header {...stylex.props(styles.header)}>
          <div {...stylex.props(ui.brand)}>
            <h1 {...stylex.props(styles.brandTitle)}>
              {activeTenant?.whiteLabelConfig?.brandName ??
                activeTenant?.displayName ??
                "Service Portal"}
            </h1>
            <span {...stylex.props(styles.domainText)}>
              {activeTenant?.whiteLabelConfig?.customDomain ?? ""}
            </span>
          </div>

          <div {...stylex.props(ui.actions)}>
            {portalTenants.length > 1 ? (
              <div {...stylex.props(ui.control)}>
                <label htmlFor={orgSelectId} {...stylex.props(ui.controlLabel)}>
                  Organization
                </label>
                <select
                  id={orgSelectId}
                  value={effectiveTenantId}
                  onChange={(e) => {
                    setTenantId(e.target.value)
                  }}
                  {...stylex.props(ui.field)}
                >
                  {portalTenants.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.displayName}
                    </option>
                  ))}
                </select>
              </div>
            ) : null}

            <AccountControls onError={setFormError} />
            {isWorkspaceEligibleRole(persona.role) &&
            authCfg.operator_console_enabled !== false ? (
              <Link to="/triage" {...stylex.props(styles.navLink)}>
                Operator Console
              </Link>
            ) : null}
          </div>
        </header>

        <main {...stylex.props(styles.container)}>
          {tenantsQuery.isError ? (
            <InlineAlert
              tone="error"
              message={
                tenantsQuery.error instanceof Error
                  ? `Unable to load authorized organizations: ${tenantsQuery.error.message}`
                  : "Unable to load authorized organizations."
              }
            />
          ) : null}

          {intentFeedback ? (
            <InlineAlert
              tone="healthy"
              message={intentFeedback}
              onDismiss={() => setIntentFeedback(null)}
            />
          ) : null}

          {formError ? (
            <InlineAlert
              tone="error"
              message={formError}
              onDismiss={() => setFormError(null)}
            />
          ) : null}

          <div {...stylex.props(ui.columns)}>
            {/* Left Column: Subscribed Services + Prod Co-Sign Queue + Active Requests & Attachments */}
            <section {...stylex.props(ui.panel)}>
              <div {...stylex.props(ui.panelHeader)}>
                <h2 {...stylex.props(ui.heading)}>Subscribed Services</h2>
                {cfsQuery.isPending ? (
                  <StatusBadge tone="neutral">Loading</StatusBadge>
                ) : cfsQuery.isError ? (
                  <StatusBadge tone="critical">Query Failed</StatusBadge>
                ) : (
                  <StatusBadge tone="accent">
                    {subscribedServices.length} Active
                  </StatusBadge>
                )}
              </div>

              {cfsQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    cfsQuery.error instanceof Error
                      ? cfsQuery.error.message
                      : "Failed to load subscribed services."
                  }
                />
              ) : null}

              {!cfsQuery.isPending &&
              !cfsQuery.isError &&
              subscribedServices.length === 0 ? (
                <p {...stylex.props(ui.meta)}>
                  This organization has no subscriptions yet.
                </p>
              ) : null}

              {subscribedServices.map((cfs) => {
                const hasActiveIncident = clientVisibleItems.some(
                  (wi) =>
                    !isTerminalWorkItemState(wi.lifecycleState) &&
                    wi.kind === WorkItemKind.TROUBLE_TICKET &&
                    wi.impactedCfsUris.includes(cfs.sidUri),
                )
                return (
                  <div key={cfs.sidUri} {...stylex.props(styles.cfsRow)}>
                    <div>
                      <strong>{cfs.displayName}</strong>
                      <div {...stylex.props(styles.domainText)}>
                        {cfs.sidUri}
                      </div>
                    </div>
                    <StatusBadge
                      tone={hasActiveIncident ? "critical" : "healthy"}
                    >
                      {hasActiveIncident ? "Degraded" : "Operational"}
                    </StatusBadge>
                  </div>
                )
              })}

              {pendingClientApprovals.length > 0 ? (
                <>
                  <div {...stylex.props(ui.panelHeader)}>
                    <h3 {...stylex.props(ui.heading)}>
                      Production Changes Awaiting Co-Sign
                    </h3>
                    <StatusBadge tone="warning">
                      {pendingClientApprovals.length} Pending
                    </StatusBadge>
                  </div>
                  {pendingClientApprovals.map((apr) => {
                    const blockedByOwnEdit =
                      Boolean(apr.lastModifierPseudonymId) &&
                      apr.lastModifierPseudonymId === persona.actorId
                    return (
                      <div key={apr.id} {...stylex.props(styles.cfsRow)}>
                        <div>
                          <strong>{apr.mcpToolName}</strong>
                          <div {...stylex.props(styles.domainText)}>
                            JCS {apr.currentPayloadJcsSha256.slice(0, 16)}...
                          </div>
                        </div>
                        {canSign && !blockedByOwnEdit ? (
                          <Button
                            compact
                            disabled={decisions.pending(apr.id)}
                            onClick={() => {
                              setDecisionError("")
                              setReview(apr)
                            }}
                          >
                            Review change
                          </Button>
                        ) : (
                          <span {...stylex.props(ui.meta)}>
                            {blockedByOwnEdit
                              ? "An independent approver must sign your edit."
                              : "Awaiting a client approver."}
                          </span>
                        )}
                      </div>
                    )
                  })}
                </>
              ) : null}

              <div {...stylex.props(ui.panelHeader)}>
                <h3 {...stylex.props(ui.heading)}>
                  Tickets and orders ({clientVisibleItems.length})
                </h3>
                {persona.role === "client_requester" ? (
                  <Button
                    compact
                    disabled={ticketRefresh.isFetching}
                    onClick={() => void ticketRefresh.refetch()}
                  >
                    {ticketRefresh.isFetching ? "Refreshing…" : "Refresh"}
                  </Button>
                ) : null}
              </div>

              {ticketRefresh.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    ticketRefresh.error.message ||
                    "Could not refresh support tickets."
                  }
                />
              ) : null}

              {clientVisibleItems.map((wi) => {
                const isSelected = activeFileWorkItem?.id === wi.id
                return (
                  <div
                    key={wi.id}
                    {...stylex.props(
                      styles.cfsRow,
                      isSelected && styles.cfsRowSelected,
                    )}
                  >
                    <div>
                      <strong>
                        {wi.displayKey}: {wi.title}
                      </strong>
                      {wi.kind === WorkItemKind.SERVICE_ORDER ? (
                        <OrderProgress order={wi} />
                      ) : (
                        <div {...stylex.props(styles.domainText)}>
                          {workItemKindName(wi.kind)}
                        </div>
                      )}
                    </div>
                    <div {...stylex.props(ui.actions)}>
                      <StatusBadge tone={workItemTone(wi.lifecycleState)}>
                        {workItemStateLabel(wi.lifecycleState)}
                      </StatusBadge>
                      <Button
                        compact
                        aria-pressed={isSelected}
                        aria-label={`Files for ${wi.displayKey}`}
                        onClick={() => setSelectedWorkItemForFiles(wi.id)}
                      >
                        Files
                      </Button>
                    </div>
                  </div>
                )
              })}

              {activeFileWorkItem ? (
                <WorkItemAttachmentsPanel
                  key={`${persona.actorId}|${activeFileWorkItem.tenantId}|${activeFileWorkItem.id}`}
                  tenantId={activeFileWorkItem.tenantId}
                  workItemId={activeFileWorkItem.id}
                  persona={persona}
                  onStatusMessage={(msg) => setStatusMsg(msg)}
                />
              ) : null}

              {usageStatementsQuery.isError &&
              persona.role !== "client_requester" ? (
                <InlineAlert
                  tone="error"
                  message="Could not load the latest usage statement. Refresh to try again."
                />
              ) : null}
              {latestUsageStatement && persona.role !== "client_requester" ? (
                <>
                  <div {...stylex.props(ui.panelHeader)}>
                    <h3 {...stylex.props(ui.heading)}>
                      Usage &amp; SLA Statement (
                      {latestUsageStatement.billingPeriod})
                    </h3>
                    <StatusBadge tone="healthy">
                      OpenBao HMAC Signed
                    </StatusBadge>
                  </div>
                  <div {...stylex.props(styles.cfsRow)}>
                    <div>
                      <strong>
                        SLA Compliance: {formatCompliance(latestUsageStatement)}
                      </strong>
                      <div {...stylex.props(styles.domainText)}>
                        {String(latestUsageStatement.activeSubjectSeats)} active
                        seats | {String(latestUsageStatement.workItemsTotal)}{" "}
                        work items |{" "}
                        {String(latestUsageStatement.slaBreachedMinutesTotal)}m
                        breached
                      </div>
                      <div {...stylex.props(styles.domainText)}>
                        JCS SHA-256:{" "}
                        {latestUsageStatement.jcsStatementSha256.slice(0, 18)}
                        ...
                      </div>
                    </div>
                    <StatusBadge tone="accent">TMF635 v5</StatusBadge>
                  </div>
                </>
              ) : null}
            </section>

            {/* Right Column: RAG Conversational Deflection + Dynamic Blueprint Catalog Ordering */}
            <section {...stylex.props(ui.panel)}>
              <div {...stylex.props(ui.panelHeader)}>
                <h2 {...stylex.props(ui.heading)}>
                  {showSupportTicketComposer
                    ? "Support ticket"
                    : "Service catalog"}
                </h2>
                <Button
                  compact
                  disabled={ticketSubmitting || orderSubmitting}
                  onClick={() => {
                    pendingIntent.current?.abort()
                    setFormError(null)
                    setShowSupportTicketComposer((prev) => !prev)
                  }}
                >
                  {showSupportTicketComposer
                    ? "Browse catalog"
                    : "Open a ticket"}
                </Button>
              </div>

              <search>
                <form
                  method="post"
                  aria-label="Find a solution"
                  onSubmit={(e) => void handleRouteIntent(e)}
                  {...stylex.props(styles.intentStack)}
                >
                  <label htmlFor={intentInputId} {...stylex.props(ui.label)}>
                    <span>What do you need help with?</span>
                  </label>
                  <div {...stylex.props(styles.intentRow)}>
                    <div {...stylex.props(styles.intentInputWrap)}>
                      <input
                        id={intentInputId}
                        name="intent"
                        required
                        type="search"
                        value={currentDraft.intentInput}
                        placeholder="Request a staging namespace"
                        onChange={(e) =>
                          patchCurrentDraft({ intentInput: e.target.value })
                        }
                        {...stylex.props(ui.field, ui.full)}
                      />
                    </div>
                    <Button
                      type="submit"
                      variant="secondary"
                      disabled={
                        !currentDraft.intentInput.trim() ||
                        ticketSubmitting ||
                        orderSubmitting ||
                        searching
                      }
                    >
                      {searching ? "Searching…" : "Find help"}
                    </Button>
                  </div>
                </form>
              </search>

              {citedKnowledge.length > 0 ? (
                <>
                  {citedKnowledge.map((cite) => (
                    <article
                      key={cite.id}
                      {...stylex.props(styles.citationCard)}
                    >
                      <div {...stylex.props(ui.actions)}>
                        <strong>{cite.title}</strong>
                        <StatusBadge tone="accent">
                          Match {Math.round(cite.similarityScore * 100)}%
                        </StatusBadge>
                      </div>
                      <p {...stylex.props(styles.citationSnippet)}>
                        {cite.snippetMd}
                      </p>
                      <div {...stylex.props(ui.actions)}>
                        <Button
                          compact
                          variant="primary"
                          onClick={() => {
                            setCitedKnowledge([])
                            setShowSupportTicketComposer(false)
                            setIntentFeedback(
                              `Marked “${cite.title}” as helpful. No ticket was opened.`,
                            )
                            setStatusMsg("Resolved via knowledge article")
                          }}
                        >
                          Resolved by Article
                        </Button>
                        <Button
                          compact
                          onClick={() => {
                            setShowSupportTicketComposer(true)
                            patchCurrentDraft({
                              supportTitle: currentDraft.intentInput.slice(
                                0,
                                96,
                              ),
                              supportDescription: currentDraft.intentInput,
                            })
                          }}
                        >
                          Still Need Support Ticket
                        </Button>
                      </div>
                    </article>
                  ))}
                </>
              ) : null}

              {showSupportTicketComposer ? (
                <form
                  method="post"
                  aria-label="Open a support ticket"
                  onSubmit={(e) => void handleCreateSupportTicket(e)}
                  {...stylex.props(styles.intentStack)}
                >
                  <label htmlFor={ticketTitleId} {...stylex.props(ui.label)}>
                    <span>Support Ticket Summary (required)</span>
                    <input
                      id={ticketTitleId}
                      disabled={ticketSubmitting}
                      name="title"
                      type="text"
                      required
                      value={currentDraft.supportTitle}
                      onChange={(e) =>
                        patchCurrentDraft({ supportTitle: e.target.value })
                      }
                      placeholder="API gateway timeout in staging"
                      {...stylex.props(ui.field, ui.full)}
                    />
                  </label>
                  <label htmlFor={ticketDescId} {...stylex.props(ui.label)}>
                    <span>Impact &amp; Reproduction Details</span>
                    <textarea
                      id={ticketDescId}
                      name="description"
                      disabled={ticketSubmitting}
                      value={currentDraft.supportDescription}
                      onChange={(e) =>
                        patchCurrentDraft({
                          supportDescription: e.target.value,
                        })
                      }
                      placeholder="Include request IDs or affected endpoints"
                      {...stylex.props(ui.field, ui.textarea)}
                    />
                  </label>
                  <ServiceAssociation
                    label="Affected service"
                    services={subscribedServices}
                    value={affectedService}
                    disabled={ticketSubmitting}
                    onChange={(affectedService) =>
                      patchCurrentDraft({ affectedService })
                    }
                  />
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={
                        ticketSubmitting ||
                        !effectiveTenantId ||
                        !currentDraft.supportTitle.trim()
                      }
                    >
                      {ticketSubmitting
                        ? "Submitting Support Ticket..."
                        : "Create Support Ticket"}
                    </Button>
                  </div>
                </form>
              ) : (
                <>
                  {catalogQuery.isPending && effectiveTenantId && (
                    <p role="status" {...stylex.props(ui.meta)}>
                      Loading catalog…
                    </p>
                  )}
                  {catalogQuery.isSuccess && !catalogSpecs.length && (
                    <p {...stylex.props(ui.description)}>
                      This organization has no services to order yet. Open a
                      ticket to request help.
                    </p>
                  )}
                  {catalogQuery.isError && (
                    <div {...stylex.props(ui.formStack)}>
                      <InlineAlert
                        tone="error"
                        message="We couldn’t check the latest service catalog. Refresh it before placing an order."
                      />
                      <Button
                        disabled={catalogQuery.isFetching}
                        onClick={() => void catalogQuery.refetch()}
                      >
                        {catalogQuery.isFetching
                          ? "Refreshing…"
                          : "Refresh catalog"}
                      </Button>
                    </div>
                  )}
                  {catalogSpecs.length > 0 && (
                    <>
                      <label
                        htmlFor={blueprintSelectId}
                        {...stylex.props(ui.label)}
                      >
                        <span>Service to order</span>
                        <select
                          id={blueprintSelectId}
                          value={activeBlueprint?.id ?? ""}
                          disabled={orderSubmitting}
                          onChange={(e) => {
                            const next = catalogSpecs.find(
                              (bp) => bp.id === e.target.value,
                            )
                            if (next) choose(next)
                          }}
                          aria-describedby={catalogHintId}
                          {...stylex.props(ui.field, ui.full)}
                        >
                          {catalogChanged && (
                            <option value="" disabled>
                              Choose a current service
                            </option>
                          )}
                          {catalogSpecs.map((bp) => (
                            <option key={bp.id} value={bp.id}>
                              {bp.title} · v{bp.majorVersion}.{bp.minorVersion}
                              {bp.orderUnavailableReason
                                ? " (unavailable)"
                                : ""}
                            </option>
                          ))}
                        </select>
                      </label>
                      <div id={catalogHintId} {...stylex.props(ui.description)}>
                        {catalogChanged
                          ? "The offering changed or was removed. Select a service to review the current form."
                          : activeBlueprint?.description}
                      </div>
                    </>
                  )}
                  {submittedOrder ? (
                    <div {...stylex.props(ui.formStack)}>
                      <InlineAlert
                        tone="healthy"
                        message={`Order ${submittedOrder} was submitted. Check its progress in Tickets and orders.`}
                      />
                      <Button onClick={() => setSubmittedOrder(undefined)}>
                        Place another order
                      </Button>
                    </div>
                  ) : activeBlueprint?.orderUnavailableReason ? (
                    <div {...stylex.props(ui.formStack)}>
                      <p role="status" {...stylex.props(ui.description)}>
                        Ordering is unavailable for{" "}
                        {activeTenant?.displayName || "this organization"}. Ask
                        support to check the setup for {activeBlueprint.title}.
                      </p>
                      <div {...stylex.props(ui.actions)}>
                        <Button
                          disabled={catalogQuery.isFetching}
                          onClick={() => void catalogQuery.refetch()}
                        >
                          {catalogQuery.isFetching
                            ? "Checking…"
                            : "Check availability"}
                        </Button>
                        <Button
                          onClick={() => {
                            if (!currentDraft.supportTitle)
                              patchCurrentDraft({
                                supportTitle: `Help ordering ${activeBlueprint.title}`,
                              })
                            setShowSupportTicketComposer(true)
                          }}
                        >
                          Ask support
                        </Button>
                      </div>
                    </div>
                  ) : activeBlueprint ? (
                    <>
                      {activeBlueprint.fulfillmentWorkflowName ===
                        "recordInventoryWorkflow" && (
                        <p {...stylex.props(ui.description)}>
                          This order records an inventory entry only. It won’t
                          create or change infrastructure.
                        </p>
                      )}
                      <ServiceAssociation
                        label="Related service"
                        value={relatedService}
                        services={subscribedServices}
                        disabled={orderSubmitting}
                        onChange={(relatedService) =>
                          patchCurrentDraft({ relatedService })
                        }
                      />
                      <DynamicBlueprintForm
                        key={orderRevision}
                        blueprintKey={activeBlueprint.key}
                        jsonSchema={activeBlueprint.jsonSchema}
                        uiFormLayoutJson={activeBlueprint.uiFormLayoutJson}
                        prefilledValues={
                          suggestion?.revision === orderRevision
                            ? suggestion.fields
                            : undefined
                        }
                        submitLabel="Place order"
                        disabled={
                          catalogQuery.isError || orderSubmitting || searching
                        }
                        onSubmitValidated={handleSubmitDynamicCatalogOrder}
                      />
                    </>
                  ) : null}
                </>
              )}
            </section>
          </div>
        </main>
        <ModalDialog
          open={!!review}
          title="Review production change"
          onClose={() => setReview(undefined)}
          allowBackdropDismiss={false}
        >
          {review && (
            <div {...stylex.props(ui.formStack)}>
              <strong>
                {activeTenant?.displayName} · {review.mcpToolName}
              </strong>
              <span {...stylex.props(ui.meta)}>Proposal {review.id}</span>
              <pre {...stylex.props(ui.codeBlock)}>
                {review.currentPayloadJson}
              </pre>
              <p {...stylex.props(ui.description)}>
                Co-signing this revision may authorize immediate execution.
              </p>
              {!currentReview && (
                <InlineAlert
                  tone="warning"
                  message="This proposal changed or closed. Return to the list to review the current revision."
                />
              )}
              {decisionError && (
                <InlineAlert tone="error" message={decisionError} />
              )}
              <div {...stylex.props(ui.actions)}>
                <Button data-autofocus="" onClick={() => setReview(undefined)}>
                  Back to list
                </Button>
                <Button
                  variant="primary"
                  disabled={
                    !currentReview ||
                    !canSign ||
                    signing ||
                    !review.currentPayloadJson.trim() ||
                    !review.currentPayloadJcsSha256 ||
                    currentReview.lastModifierPseudonymId === persona.actorId
                  }
                  onClick={() => void handleClientCosign()}
                >
                  {signing ? "Signing…" : "Co-sign change"}
                </Button>
              </div>
            </div>
          )}
        </ModalDialog>
      </div>
    </ClientPortalBrandScope>
  )
}
