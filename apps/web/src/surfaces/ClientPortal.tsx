import {
  TicketComposer,
  type SupportDraft,
} from "../components/portal/TicketComposer"
import { PortalTickets } from "../components/portal/PortalTickets"
import { UsageSummary } from "../components/portal/UsageSummary"
import { canViewTier } from "../runtime/visibility"
import { useTicketNotes } from "../components/useTicketNotes"
import { PortalHelp } from "../components/portal/PortalHelp"
import {
  SubscriptionList,
  ServiceAssociation,
  usePortalServices,
} from "../components/portal/Subscriptions"
import { isMspRole } from "../runtime/persona"
import {
  BlueprintKind,
  type Blueprint,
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
  StatusBadge,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { eq, useLiveQuery } from "@tanstack/react-db"
import { useQuery } from "@tanstack/react-query"
import { Link } from "@tanstack/react-router"
import React, {
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react"

import { AccountControls } from "../components/AccountControls"
import { ui } from "../components/workspace.styles"
import { DynamicBlueprintForm } from "../components/DynamicBlueprintForm"
import { ApprovalInbox } from "../components/ApprovalInbox"
import { confirmedCreation } from "../runtime/ticketActions"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { useShellContext } from "../router"
import {
  approvalsCollection,
  getControlPlaneAuthConfig,
  isWorkspaceEligibleRole,
  personaCacheKey,
  projectWorkItemMutationResponse,
  runWithResilientRpc,
  workItemsCollection,
} from "../runtime/openmsp_data"

const styles = stylex.create({
  reviewPanel: { display: { default: "flex", ":empty": "none" } },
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
  stack: {
    display: "flex",
    flexDirection: "column",
    gap: "0.875rem",
    minInlineSize: 0,
  },
  jump: {
    color: tokens.accent,
    fontWeight: 600,
    fontSize: "0.875rem",
    display: "inline-flex",
    alignItems: "center",
    minHeight: { default: "2rem", "@media (pointer: coarse)": "2.75rem" },
    textUnderlineOffset: "0.2em",
  },
  links: {
    display: "flex",
    alignItems: "center",
    gap: "0 1.25rem",
    flexWrap: "wrap",
  },
})

interface PortalScopedDraft extends SupportDraft {
  readonly intentInput: string
  readonly relatedService: string
}

const DEFAULT_PORTAL_DRAFT: PortalScopedDraft = {
  intentInput: "",
  supportTitle: "",
  supportDescription: "",
  relatedService: "",
  affectedService: "",
}

function focusReceipt(element: HTMLDivElement | null) {
  if (document.activeElement === document.body) element?.focus()
}

export function ClientPortal() {
  const {
    persona,
    authorizedTenants,
    directoryStatus,
    refreshDirectory,
    selectedTenantId,
  } = useShellContext()
  const notesFor = useTicketNotes()
  const submissions = useCommandAttempts(personaCacheKey(persona))
  const { cancel } = submissions
  const authCfg = getControlPlaneAuthConfig()

  const orgSelectId = useId()
  const blueprintSelectId = useId()
  const catalogHintId = useId()

  const [tenantId, setTenantId] = useState<string>(
    persona.boundTenantId ??
      (selectedTenantId === "ALL" ? "" : selectedTenantId),
  )
  const [selection, setSelection] = useState<{
    scope: string
    id: string
    revision: string
  }>()
  const [submittedOrder, setSubmittedOrder] = useState<string>()
  const [dirtyRevision, setDirtyRevision] = useState<string>()
  const [suggestion, setSuggestion] = useState<{
    revision: string
    fields: Record<string, unknown>
  }>()

  const [ticketError, setTicketError] = useState<string>()
  const [showSupportTicketComposer, setShowSupportTicketComposer] =
    useState(false)
  const [createdId, setCreatedId] = useState<string | null>(null)

  const [draftsByScope, setDraftsByScope] = useState<
    Record<string, PortalScopedDraft>
  >({})

  const [receipt, setReceipt] = useState<string | null>(null)

  const portalTenants = authorizedTenants.filter(
    (t) =>
      !t.isProviderRootInfra &&
      (isMspRole(persona.role) || t.id === persona.boundTenantId),
  )
  // Pin the initial choice. A refresh or a revocation must not move a
  // draft into the next available organization.
  const activeTenant = tenantId
    ? portalTenants.find((t) => t.id === tenantId)
    : portalTenants[0]
  const effectiveTenantId = activeTenant?.id ?? ""
  useEffect(() => {
    if (!tenantId && effectiveTenantId) setTenantId(effectiveTenantId)
  }, [tenantId, effectiveTenantId])

  const draftScopeKey = JSON.stringify([
    persona.actorId,
    persona.role,
    effectiveTenantId,
  ])
  useEffect(() => {
    if (directoryStatus === "pending") return
    const visible = new Set(
      authorizedTenants.map((tenant) =>
        JSON.stringify([persona.actorId, persona.role, tenant.id]),
      ),
    )
    setDraftsByScope((previous) => {
      const stale = Object.keys(previous).filter((key) => !visible.has(key))
      if (!stale.length) return previous
      const next = { ...previous }
      for (const key of stale) delete next[key]
      return next
    })
  }, [directoryStatus, authorizedTenants, persona.actorId, persona.role])

  const draft = useMemo(() => ({ key: draftScopeKey }), [draftScopeKey])
  const activeScope = useRef<typeof draft | null>(null)
  const ticketSubmitting = submissions.pending(draftScopeKey)
  const currentDraft = draftsByScope[draftScopeKey] ?? DEFAULT_PORTAL_DRAFT
  const hasTicketDraft = !!(
    currentDraft.supportTitle ||
    currentDraft.supportDescription ||
    currentDraft.affectedService
  )

  const patchCurrentDraft = (patch: Partial<PortalScopedDraft>) => {
    setDraftsByScope((prev) => ({
      ...prev,
      [draftScopeKey]: {
        ...(prev[draftScopeKey] ?? DEFAULT_PORTAL_DRAFT),
        ...patch,
      },
    }))
  }

  useLayoutEffect(() => {
    activeScope.current = draft
    setTicketError(undefined)
    setCreatedId(null)
    setSuggestion(undefined)
    setSelection(undefined)
    setSubmittedOrder(undefined)
    setDirtyRevision(undefined)
    setReceipt(null)
    return () => {
      activeScope.current = null
      cancel(draft.key)
    }
  }, [draft, cancel])

  const subscriptions = usePortalServices(persona, effectiveTenantId)
  const relatedService = subscriptions.association(currentDraft.relatedService)
  const affectedService = subscriptions.association(
    currentDraft.affectedService,
  )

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

  const catalogSpecs = (catalogQuery.data?.effectiveCatalogSpecs ?? []).filter(
    (bp) => bp.kind === BlueprintKind.CATALOG_SPEC,
  )
  const revisionFor = (bp: Blueprint | undefined) =>
    JSON.stringify([
      draftScopeKey,
      bp?.id,
      bp?.key,
      bp?.title,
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
  const orderSlot = pinned?.revision ?? orderRevision
  const orderSubmitting = submissions.pending(orderSlot)
  useLayoutEffect(() => () => cancel(orderSlot), [cancel, orderSlot])
  const choose = (entry: Blueprint) => {
    setSelection({
      scope: draftScopeKey,
      id: entry.id,
      revision: revisionFor(entry),
    })
    setSubmittedOrder(undefined)
    setDirtyRevision(undefined)
    setSuggestion(undefined)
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

  const submitWorkItem = async (
    request: Parameters<OpenMspClients["operations"]["createWorkItem"]>[0],
    slot: string,
  ) => {
    if (activeScope.current !== draft) return
    const item = await submissions.run(slot, request, async (body, signal) => {
      const { workItem } = await runWithResilientRpc(
        "OperationsService.CreateWorkItem",
        (c, rpcSignal) =>
          c.operations.createWorkItem(body, { signal: rpcSignal }),
        signal,
      )
      signal.throwIfAborted()
      const saved = confirmedCreation(request, workItem)
      if (!saved)
        throw new Error("The server did not confirm creation. Please retry.")
      await projectWorkItemMutationResponse(saved)
      return saved
    })
    if (!item || activeScope.current !== draft) return
    setCreatedId(item.id)
    return item
  }

  const handleSubmitDynamicCatalogOrder = async (
    validatedFields: Record<string, unknown>,
  ) => {
    if (
      showSupportTicketComposer ||
      !activeBlueprint ||
      activeBlueprint.orderUnavailableReason ||
      !effectiveTenantId ||
      orderSubmitting ||
      submittedOrder ||
      relatedService.problem ||
      catalogQuery.isError
    )
      return

    const impactedUris = relatedService.uri ? [relatedService.uri] : []
    const charsJson = JSON.stringify(validatedFields)
    const primarySlug =
      String(
        validatedFields["namespace_slug"] ??
          validatedFields["role_slug"] ??
          activeBlueprint.key,
      ) || activeBlueprint.key
    const orderTitle = `${activeBlueprint.title}: ${primarySlug}`
    const orderDescription = `Ordered ${activeBlueprint.key}@v${activeBlueprint.majorVersion}.${activeBlueprint.minorVersion} from the service portal.`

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
        setDirtyRevision(undefined)
        setSuggestion(undefined)
        patchCurrentDraft({ relatedService: "" })
        setReceipt(null)
      }
    } catch (err) {
      if (activeScope.current !== draft) return
      throw new Error(
        "Could not confirm the order. Check Tickets and orders or retry without edits to avoid a duplicate. " +
          (err instanceof Error ? err.message : "Try again."),
        { cause: err },
      )
    }
  }

  const handleCreateSupportTicket = async () => {
    if (
      !showSupportTicketComposer ||
      !effectiveTenantId ||
      ticketSubmitting ||
      affectedService.problem
    )
      return
    const trimmedTitle = currentDraft.supportTitle.trim()
    if (!trimmedTitle) return

    setTicketError(undefined)
    const capturedDescription =
      currentDraft.supportDescription.trim() || trimmedTitle
    const impactedUris = affectedService.uri ? [affectedService.uri] : []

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
        draftScopeKey,
      )
      if (!item) return
      setShowSupportTicketComposer(false)
      patchCurrentDraft({
        supportTitle: "",
        supportDescription: "",
        affectedService: "",
      })
      setReceipt(
        `Opened Support Ticket ${item.displayKey}. See Tickets and orders for updates and files.`,
      )
    } catch (err) {
      if (activeScope.current !== draft) return
      setTicketError(
        "Could not confirm the ticket. Your draft is here. Retry without changing it to avoid opening a second ticket." +
          (err instanceof Error ? ` ${err.message}` : ""),
      )
    }
  }

  const tickets = useLiveQuery({
    query: (q) =>
      q
        .from({ item: workItemsCollection })
        .where(({ item }) => eq(item.tenantId, effectiveTenantId)),
  })
  const { data: liveApprovals } = useLiveQuery({
    query: (q) =>
      q
        .from({ review: approvalsCollection })
        .where(({ review }) => eq(review.tenantId, effectiveTenantId)),
  })
  const clientVisibleItems = useMemo(
    () =>
      (tickets.data ?? []).filter(
        (item) =>
          item.tenantId === effectiveTenantId &&
          item.visibility !== VisibilityTier.MSP_INTERNAL &&
          canViewTier(persona.role, item.visibility),
      ),
    [tickets.data, effectiveTenantId, persona.role],
  )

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
    (persona.role === "client_approver" || persona.role === "client_admin") &&
    persona.boundTenantId === effectiveTenantId

  return (
    <ClientPortalBrandScope
      primaryColorHex={activeTenant?.whiteLabelConfig?.primaryColorHex}
    >
      <div {...stylex.props(styles.portalShell)}>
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
            {portalTenants.length > 1 ||
            (portalTenants.length === 1 && !activeTenant) ? (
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
                  {!activeTenant && (
                    <option value="">Choose an organization</option>
                  )}
                  {portalTenants.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.displayName}
                    </option>
                  ))}
                </select>
              </div>
            ) : null}

            <AccountControls />
            {isWorkspaceEligibleRole(persona.role) &&
            authCfg.operator_console_enabled !== false ? (
              <Link to="/triage" {...stylex.props(styles.navLink)}>
                Operator Console
              </Link>
            ) : null}
          </div>
        </header>

        <main {...stylex.props(styles.container)}>
          {directoryStatus === "error" && (
            <div {...stylex.props(ui.actions)}>
              <InlineAlert
                tone="error"
                message="Could not refresh your organizations."
              />
              <Button onClick={() => void refreshDirectory()}>Try again</Button>
            </div>
          )}
          {!activeTenant && directoryStatus !== "error" && (
            <p role="status" {...stylex.props(ui.description)}>
              {directoryStatus === "pending"
                ? "Loading your organizations…"
                : portalTenants.length
                  ? "Access to this organization has ended. Choose another organization to continue."
                  : "You have no organizations available in this portal."}
            </p>
          )}
          {receipt ? (
            <div
              key={receipt}
              ref={focusReceipt}
              tabIndex={-1}
              {...stylex.props(ui.wrap)}
            >
              <InlineAlert
                tone="healthy"
                message={receipt}
                onDismiss={() => setReceipt(null)}
              />
            </div>
          ) : null}

          {activeTenant && (
            <>
              <nav
                aria-label="In this organization"
                {...stylex.props(styles.links)}
              >
                {pendingClientApprovals.length > 0 && (
                  <a href="#portal-review" {...stylex.props(styles.jump)}>
                    Pending reviews ({pendingClientApprovals.length})
                  </a>
                )}
                <a href="#portal-form" {...stylex.props(styles.jump)}>
                  Request help
                </a>
                <a href="#portal-tickets" {...stylex.props(styles.jump)}>
                  Tickets and orders ({clientVisibleItems.length})
                </a>
                <a href="#portal-services" {...stylex.props(styles.jump)}>
                  Subscriptions
                </a>
              </nav>
              <div key={draftScopeKey} {...stylex.props(ui.columns)}>
                <div {...stylex.props(styles.stack)}>
                  <section {...stylex.props(ui.panel)}>
                    <div {...stylex.props(ui.panelHeader)}>
                      <h2
                        id="portal-form"
                        tabIndex={-1}
                        {...stylex.props(ui.heading)}
                      >
                        {showSupportTicketComposer
                          ? "Support ticket"
                          : "Service catalog"}
                      </h2>
                      <Button
                        compact
                        disabled={ticketSubmitting || orderSubmitting}
                        onClick={() => {
                          setTicketError(undefined)
                          setShowSupportTicketComposer((prev) => !prev)
                        }}
                      >
                        {showSupportTicketComposer
                          ? "Browse catalog"
                          : "Open a ticket"}
                      </Button>
                    </div>

                    <PortalHelp
                      tenantId={effectiveTenantId}
                      query={currentDraft.intentInput}
                      onEdit={(intentInput) =>
                        patchCurrentDraft({ intentInput })
                      }
                      busy={ticketSubmitting || orderSubmitting}
                      catalog={catalogSpecs}
                      orderRevision={orderRevision}
                      ticketVisible={showSupportTicketComposer}
                      hasTicketDraft={hasTicketDraft}
                      hasOrderDraft={
                        dirtyRevision === orderRevision ||
                        !!suggestion ||
                        !!currentDraft.relatedService
                      }
                      openTicket={(text) => {
                        if (!hasTicketDraft)
                          patchCurrentDraft({
                            supportTitle: Array.from(text)
                              .slice(0, 96)
                              .join(""),
                            supportDescription: text,
                          })
                        setShowSupportTicketComposer(true)
                      }}
                      openOrder={({ entry, fields }) => {
                        choose(entry)
                        patchCurrentDraft({ relatedService: "" })
                        setSuggestion({
                          revision: revisionFor(entry),
                          fields: fields ?? {},
                        })
                        setShowSupportTicketComposer(false)
                      }}
                    />

                    {showSupportTicketComposer && (
                      <TicketComposer
                        draft={currentDraft}
                        service={affectedService}
                        pending={ticketSubmitting}
                        error={ticketError}
                        onEdit={(patch) => {
                          setTicketError(undefined)
                          patchCurrentDraft(patch)
                        }}
                        onDismiss={() => setTicketError(undefined)}
                        onSubmit={handleCreateSupportTicket}
                      />
                    )}
                    <div hidden={showSupportTicketComposer}>
                      <div {...stylex.props(ui.formStack)}>
                        {catalogQuery.isPending && effectiveTenantId && (
                          <p role="status" {...stylex.props(ui.meta)}>
                            Loading catalog…
                          </p>
                        )}
                        {catalogQuery.isSuccess && !catalogSpecs.length && (
                          <p {...stylex.props(ui.description)}>
                            This organization has no services to order yet. Open
                            a ticket to request help.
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
                                    {bp.title} · v{bp.majorVersion}.
                                    {bp.minorVersion}
                                    {bp.orderUnavailableReason
                                      ? " (unavailable)"
                                      : ""}
                                  </option>
                                ))}
                              </select>
                            </label>
                            <div
                              id={catalogHintId}
                              {...stylex.props(ui.description)}
                            >
                              {catalogChanged
                                ? "The offering changed or was removed. Select a service to review the current form."
                                : activeBlueprint?.description}
                            </div>
                          </>
                        )}
                        {submittedOrder ? (
                          <div
                            ref={focusReceipt}
                            tabIndex={-1}
                            {...stylex.props(ui.formStack)}
                          >
                            <InlineAlert
                              tone="healthy"
                              message={`Order ${submittedOrder} was submitted. Check its progress in Tickets and orders.`}
                            />
                            <Button
                              onClick={() => setSubmittedOrder(undefined)}
                            >
                              Place another order
                            </Button>
                          </div>
                        ) : activeBlueprint?.orderUnavailableReason ? (
                          <div {...stylex.props(ui.formStack)}>
                            <p role="status" {...stylex.props(ui.description)}>
                              Ordering is unavailable for{" "}
                              {activeTenant?.displayName || "this organization"}
                              . Ask support to check the setup for{" "}
                              {activeBlueprint.title}.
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
                                  if (!hasTicketDraft)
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
                                This order records an inventory entry only. It
                                won’t create or change infrastructure.
                              </p>
                            )}
                            <ServiceAssociation
                              label="Related service"
                              selection={relatedService}
                              disabled={orderSubmitting}
                              onChange={(relatedService) =>
                                patchCurrentDraft({ relatedService })
                              }
                            />
                            <div
                              onChangeCapture={() =>
                                setDirtyRevision(orderRevision)
                              }
                            >
                              <DynamicBlueprintForm
                                key={orderRevision}
                                blueprintKey={activeBlueprint.key}
                                jsonSchema={activeBlueprint.jsonSchema}
                                uiFormLayoutJson={
                                  activeBlueprint.uiFormLayoutJson
                                }
                                prefilledValues={
                                  suggestion?.revision === orderRevision
                                    ? suggestion.fields
                                    : undefined
                                }
                                submitLabel="Place order"
                                disabled={
                                  catalogQuery.isError ||
                                  orderSubmitting ||
                                  showSupportTicketComposer
                                }
                                submitDisabled={!!relatedService.problem}
                                onSubmitValidated={
                                  handleSubmitDynamicCatalogOrder
                                }
                              />
                            </div>
                          </>
                        ) : null}
                      </div>
                    </div>
                  </section>
                  <section {...stylex.props(ui.panel)}>
                    <SubscriptionList
                      subscriptions={subscriptions}
                      tickets={clientVisibleItems}
                    />
                  </section>
                </div>
                <div {...stylex.props(styles.stack)}>
                  <section {...stylex.props(ui.panel, styles.reviewPanel)}>
                    {pendingClientApprovals.length > 0 && (
                      <div {...stylex.props(ui.panelHeader)}>
                        <h2
                          id="portal-review"
                          tabIndex={-1}
                          {...stylex.props(ui.heading)}
                        >
                          Awaiting client review
                        </h2>
                        <StatusBadge tone="warning">
                          {pendingClientApprovals.length} pending
                        </StatusBadge>
                      </div>
                    )}
                    {/* The live queue can empty before the last decision returns. */}
                    <ApprovalInbox
                      key={draftScopeKey}
                      requests={pendingClientApprovals}
                      canReview={canSign}
                      onResult={setReceipt}
                    />
                  </section>

                  <PortalTickets
                    tenantId={effectiveTenantId}
                    items={clientVisibleItems}
                    createdId={createdId}
                    waiting={tickets.isLoading}
                    notesFor={notesFor}
                  />
                  {persona.role !== "client_requester" && (
                    <UsageSummary
                      tenantId={effectiveTenantId}
                      persona={persona}
                    />
                  )}
                </div>
              </div>
            </>
          )}
        </main>
      </div>
    </ClientPortalBrandScope>
  )
}
