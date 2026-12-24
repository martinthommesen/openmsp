import {
  BlueprintKind,
  type KnowledgeEntrySummary,
  newUuidV7,
  OrderItemAction,
  SeverityLevel,
  type OpenMspClients,
  VisibilityTier,
  WorkItemKind,
} from "@openmsp/rpc-contracts"
import {
  Button,
  ClientPortalBrandScope,
  type ColorSchemePreference,
  InlineAlert,
  LiveStatusRegion,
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
  useMemo,
  useRef,
  useState,
} from "react"

import { DynamicBlueprintForm } from "../components/DynamicBlueprintForm"
import { WorkItemAttachmentsPanel } from "../components/WorkItemAttachmentsPanel"
import { useShellContext } from "../router"
import {
  approvalsCollection,
  beginOidcPkceAuthorizeFlow,
  getControlPlaneAuthConfig,
  isTerminalWorkItemState,
  isWorkspaceEligibleRole,
  JIT_ROLE_FORM_LAYOUT,
  JIT_ROLE_JSON_SCHEMA,
  K8S_NAMESPACE_FORM_LAYOUT,
  K8S_NAMESPACE_JSON_SCHEMA,
  PERSONA_PRESETS,
  projectApprovalMutationResponse,
  projectWorkItemMutationResponse,
  reconcileRequesterWorkItems,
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
    paddingInline: "1.25rem",
    backgroundColor: tokens.bgSurface,
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  brandGroup: {
    display: "flex",
    alignItems: "center",
    gap: "0.625rem",
    flexWrap: "wrap",
  },
  brandTitle: {
    margin: 0,
    fontSize: "0.9375rem",
    fontWeight: 700,
  },
  domainText: {
    fontFamily: tokens.fontMono,
    fontSize: "0.75rem",
    color: tokens.textSecondary,
  },
  controls: {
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
  container: {
    maxWidth: "77.5rem",
    width: "100%",
    boxSizing: "border-box",
    marginInline: "auto",
    padding: "1.25rem",
    display: "flex",
    flexDirection: "column",
    gap: "1rem",
  },
  gridTwo: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(22rem, 1fr))",
    gap: "1rem",
    alignItems: "start",
  },
  card: {
    display: "flex",
    flexDirection: "column",
    gap: "0.75rem",
    padding: "1rem",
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
  cardTitle: {
    margin: 0,
    fontSize: "0.875rem",
    fontWeight: 650,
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
  label: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
  },
  mutedText: {
    margin: 0,
    fontSize: "0.75rem",
    color: tokens.textSecondary,
  },
  buttonRow: {
    display: "flex",
    alignItems: "center",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
})

interface PortalScopedDraft {
  readonly intentInput: string
  readonly supportTitle: string
  readonly supportDescription: string
  readonly selectedServiceUri: string
}

const DEFAULT_PORTAL_DRAFT: PortalScopedDraft = {
  intentInput: "",
  supportTitle: "",
  supportDescription: "",
  selectedServiceUri: "",
}

export function ClientPortal(props: {
  readonly scheme: ColorSchemePreference
  readonly onChangeScheme: (next: ColorSchemePreference) => void
}) {
  const { persona, devAuthEnabled, sessionVault, switchPersona, signOut } =
    useShellContext()
  const authCfg = getControlPlaneAuthConfig()
  const personaSelectId = useId()

  const orgSelectId = useId()
  const schemeSelectId = useId()
  const intentInputId = useId()
  const blueprintSelectId = useId()
  const ticketTitleId = useId()
  const ticketDescId = useId()
  const ticketServiceSelectId = useId()
  const orderServiceSelectId = useId()

  const [tenantId, setTenantId] = useState<string>(persona.boundTenantId ?? "")
  const [selection, setSelection] = useState<{ scope: string; id: string }>()
  const [suggestion, setSuggestion] = useState<{
    revision: string
    fields: Record<string, unknown>
  }>()
  const pendingIntent = useRef<AbortController | null>(null)
  const activeScope = useRef("")
  const submissions = useRef(
    new Map<string, { payload: string; key: string }>(),
  )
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
  const [ticketSubmitting, setTicketSubmitting] = useState(false)
  const [reconcilingTickets, setReconcilingTickets] = useState(false)
  const [reconcileError, setReconcileError] = useState<string | null>(null)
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
    setStatusMsg("")
    setTicketSubmitting(false)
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

  // Validate selectedServiceUri belongs to the current tenant's real subscribed services (or "" for no association)
  const validSelectedServiceUri = useMemo(() => {
    if (!currentDraft.selectedServiceUri) return ""
    return subscribedServices.some(
      (s) => s.sidUri === currentDraft.selectedServiceUri,
    )
      ? currentDraft.selectedServiceUri
      : ""
  }, [currentDraft.selectedServiceUri, subscribedServices])

  // W15: Reconcile complete requester work-item list on tenant change & window focus (removing vanished items)
  const runRequesterReconcile = useCallback(async () => {
    if (persona.role !== "client_requester" || !effectiveTenantId) {
      return
    }
    setReconcilingTickets(true)
    setReconcileError(null)
    try {
      await reconcileRequesterWorkItems(effectiveTenantId)
    } catch (err) {
      setReconcileError(
        err instanceof Error
          ? err.message
          : "Failed to refresh support tickets.",
      )
    } finally {
      setReconcilingTickets(false)
    }
  }, [persona.role, effectiveTenantId])

  useEffect(() => {
    if (persona.role !== "client_requester" || !effectiveTenantId) {
      return
    }
    void runRequesterReconcile()
    const onFocus = () => {
      void runRequesterReconcile()
    }
    window.addEventListener("focus", onFocus)
    return () => window.removeEventListener("focus", onFocus)
  }, [persona.role, effectiveTenantId, runRequesterReconcile])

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
      "portal-usage-statements",
      persona.actorId,
      persona.role,
      effectiveTenantId,
    ],
    enabled: Boolean(effectiveTenantId) && persona.role !== "client_requester",
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "CatalogService.ListTenantUsageStatements",
        (c, rpcSignal) =>
          c.catalog.listTenantUsageStatements(
            { tenantId: effectiveTenantId },
            { signal: rpcSignal },
          ),
        { signal },
      ),
  })
  const latestUsageStatement = usageStatementsQuery.data?.statements[0]

  const catalogSpecs = (catalogQuery.data?.effectiveCatalogSpecs ?? []).filter(
    (bp) => bp.kind === BlueprintKind.CATALOG_SPEC,
  )
  const selectedBlueprintId =
    selection?.scope === draftScopeKey ? selection.id : ""
  const activeBlueprint =
    catalogSpecs.find((b) => b.id === selectedBlueprintId) ?? catalogSpecs[0]
  const revisionFor = (bp: typeof activeBlueprint) =>
    JSON.stringify([
      draftScopeKey,
      bp?.id,
      bp?.majorVersion,
      bp?.minorVersion,
      bp?.jsonSchema,
    ])
  const orderRevision = revisionFor(activeBlueprint)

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
        : activeBlueprint
      setSuggestion(undefined)
      if (recommended) {
        setSelection({ scope: capturedScope, id: recommended.id })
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
    }
  }

  // Keep one unresolved command per draft. Losing the response must not
  // change the server's operation identity when the user retries.
  const submitWorkItem = async (
    request: Parameters<OpenMspClients["operations"]["createWorkItem"]>[0],
    scope: string,
  ) => {
    const slot = JSON.stringify([scope, request.kind])
    const payload = JSON.stringify(request)
    const previous = submissions.current.get(slot)
    const attempt =
      previous?.payload === payload ? previous : { payload, key: newUuidV7() }
    submissions.current.set(slot, attempt)
    const created = await runWithResilientRpc(
      "OperationsService.CreateWorkItem",
      (c, signal) =>
        c.operations.createWorkItem(
          { ...request, idempotencyKey: attempt.key },
          { signal },
        ),
    )
    if (!created.workItem)
      throw new Error("The server did not confirm creation. Please retry.")
    if (activeScope.current !== draftScopeKey) return
    await projectWorkItemMutationResponse(created.workItem, {
      ephemeralRamOnly: false,
    })
    if (
      submissions.current.get(slot) !== attempt ||
      activeScope.current !== draftScopeKey
    )
      return
    submissions.current.delete(slot)
    setSelectedWorkItemForFiles(created.workItem.id)
    return created.workItem
  }

  const handleSubmitDynamicCatalogOrder = async (
    validatedFields: Record<string, unknown>,
  ) => {
    if (!activeBlueprint || !effectiveTenantId) return
    setFormError(null)
    const targetCfs = validSelectedServiceUri
    const impactedUris = targetCfs ? [targetCfs] : []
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
          priority: 3,
          visibility: VisibilityTier.PUBLIC_REQUESTER,
          blueprintId: activeBlueprint.id,
          customFieldsJson: charsJson,
          impactedCfsUris: impactedUris,
          orderItems: [
            {
              itemCode: `item-${primarySlug}`,
              orderAction: OrderItemAction.ADD,
              blueprintId: activeBlueprint.id,
              targetCfsUri: targetCfs,
              serviceCharacteristicsJson: charsJson,
            },
          ],
        },
        orderRevision,
      )
      if (item) {
        setIntentFeedback(
          `Submitted Service Order ${item.displayKey} (${item.orderItems.length} item queued).`,
        )
        setStatusMsg(`Submitted service order ${item.displayKey}`)
      }
    } catch (err) {
      if (activeScope.current !== draftScopeKey) return
      const msg =
        err instanceof Error
          ? `${err.message} Your order form inputs have been preserved; retry once the service is available.`
          : "Service order submission failed. Your form inputs have been preserved."
      setFormError(msg)
      throw err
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
    const targetCfs = validSelectedServiceUri
    const impactedUris = targetCfs ? [targetCfs] : []

    setFormError(null)
    setTicketSubmitting(true)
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
    } finally {
      if (activeScope.current === capturedScope) setTicketSubmitting(false)
    }
  }

  const handleClientCosign = async (aprId: string, expectedJcs: string) => {
    setFormError(null)
    try {
      if (persona.role !== "client_approver") {
        if (!devAuthEnabled) {
          setFormError(
            "Sign in with a Client Production Approver account to co-sign production changes.",
          )
          return
        }
        const approverPreset = PERSONA_PRESETS.find(
          (p) =>
            p.role === "client_approver" &&
            p.boundTenantId === effectiveTenantId,
        ) ?? {
          actorId: newUuidV7(),
          displayName: `Client Production Approver (${activeTenant?.displayName ?? effectiveTenantId})`,
          role: "client_approver" as const,
          boundTenantId: effectiveTenantId,
        }
        await switchPersona(approverPreset)
      }

      const res = await runWithResilientRpc(
        "IntelligenceService.DecideApprovalRequest",
        (c, signal) =>
          c.intelligence.decideApprovalRequest(
            {
              idempotencyKey: newUuidV7(),
              tenantId: effectiveTenantId,
              approvalRequestId: aprId,
              expectedPayloadJcsSha256: expectedJcs,
              approved: true,
              amendOnly: false,
              decisionReason:
                "Client Production Owner co-sign from Service Portal",
            },
            { signal },
          ),
      )
      if (res.approval) {
        await projectApprovalMutationResponse(res.approval)
      }
      setIntentFeedback(
        res.quorumFullySatisfied
          ? `Production co-sign complete for ${aprId}. Quorum satisfied and automated remediation released.`
          : `Recorded Client Production Owner signature on ${aprId}. Waiting for MSP SRE co-signature.`,
      )
    } catch (err) {
      setFormError(
        err instanceof Error ? err.message : "Client co-sign rejected",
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

  const resolvedSchema =
    activeBlueprint?.jsonSchema && activeBlueprint.jsonSchema.trim() !== ""
      ? activeBlueprint.jsonSchema
      : activeBlueprint?.key === "iam.zitadel.jit-group"
        ? JIT_ROLE_JSON_SCHEMA
        : K8S_NAMESPACE_JSON_SCHEMA

  const resolvedLayout =
    activeBlueprint?.uiFormLayoutJson &&
    activeBlueprint.uiFormLayoutJson.trim() !== ""
      ? activeBlueprint.uiFormLayoutJson
      : activeBlueprint?.key === "iam.zitadel.jit-group"
        ? JIT_ROLE_FORM_LAYOUT
        : K8S_NAMESPACE_FORM_LAYOUT

  return (
    <ClientPortalBrandScope
      primaryColorHex={activeTenant?.whiteLabelConfig?.primaryColorHex}
    >
      <div {...stylex.props(styles.portalShell)}>
        <LiveStatusRegion message={statusMsg} />

        <header {...stylex.props(styles.header)}>
          <div {...stylex.props(styles.brandGroup)}>
            <h1 {...stylex.props(styles.brandTitle)}>
              {activeTenant?.whiteLabelConfig?.brandName ??
                activeTenant?.displayName ??
                "Service Portal"}
            </h1>
            <span {...stylex.props(styles.domainText)}>
              {activeTenant?.whiteLabelConfig?.customDomain ?? ""}
            </span>
          </div>

          <div {...stylex.props(styles.controls)}>
            {portalTenants.length > 1 ? (
              <div {...stylex.props(styles.inlineControlGroup)}>
                <label
                  htmlFor={orgSelectId}
                  {...stylex.props(styles.inlineControlLabel)}
                >
                  Organization
                </label>
                <select
                  id={orgSelectId}
                  value={effectiveTenantId}
                  onChange={(e) => {
                    setTenantId(e.target.value)
                  }}
                  {...stylex.props(styles.select)}
                >
                  {portalTenants.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.displayName}
                    </option>
                  ))}
                </select>
              </div>
            ) : null}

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
                      PERSONA_PRESETS.find(
                        (p) => p.actorId === e.target.value,
                      ) ?? PERSONA_PRESETS[0]!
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
            ) : sessionVault?.oidcAuthenticated ? (
              <div {...stylex.props(styles.inlineControlGroup)}>
                <StatusBadge tone="healthy">{persona.displayName}</StatusBadge>
                <Button compact onClick={() => void signOut()}>
                  Sign Out
                </Button>
              </div>
            ) : (
              <Button
                compact
                variant="primary"
                onClick={() => {
                  void (async () => {
                    try {
                      const flow = await beginOidcPkceAuthorizeFlow({
                        redirectUri: `${window.location.origin}/auth/callback`,
                        returnToPath: "/portal",
                      })
                      window.location.assign(flow.authorizationUrl)
                    } catch (err) {
                      setFormError(
                        err instanceof Error
                          ? err.message
                          : "OIDC sign-in failed to start",
                      )
                    }
                  })()
                }}
              >
                Sign in with OIDC
              </Button>
            )}

            {isWorkspaceEligibleRole(persona.role) &&
            authCfg.operator_console_enabled !== false ? (
              <Link to="/triage" {...stylex.props(styles.navLink)}>
                Operator Console
              </Link>
            ) : null}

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

          <div {...stylex.props(styles.gridTwo)}>
            {/* Left Column: Subscribed Services + Prod Co-Sign Queue + Active Requests & Attachments */}
            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.cardTitle)}>Subscribed Services</h2>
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
                <p {...stylex.props(styles.mutedText)}>
                  No subscribed customer-facing services are currently attached
                  to this organization.
                </p>
              ) : null}

              {subscribedServices.map((cfs) => {
                // W15: Share canonical terminal-state rule (RESOLVED, CLOSED, COMPLETED, CANCELLED are NOT degraded!)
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
                  <div {...stylex.props(styles.cardHeader)}>
                    <h3 {...stylex.props(styles.cardTitle)}>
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
                        <Button
                          compact
                          variant="primary"
                          disabled={blockedByOwnEdit}
                          onClick={() =>
                            void handleClientCosign(
                              apr.id,
                              apr.currentPayloadJcsSha256,
                            )
                          }
                        >
                          {blockedByOwnEdit
                            ? "Edited by You"
                            : persona.role === "client_approver"
                              ? "Co-Sign Production Change"
                              : "Switch to Approver & Co-Sign"}
                        </Button>
                      </div>
                    )
                  })}
                </>
              ) : null}

              <div {...stylex.props(styles.cardHeader)}>
                <h3 {...stylex.props(styles.cardTitle)}>
                  Tickets &amp; Service Orders ({clientVisibleItems.length})
                </h3>
                {persona.role === "client_requester" ? (
                  <Button
                    compact
                    disabled={reconcilingTickets}
                    onClick={() => void runRequesterReconcile()}
                  >
                    {reconcilingTickets ? "Refreshing..." : "Refresh"}
                  </Button>
                ) : null}
              </div>

              {reconcileError ? (
                <InlineAlert
                  tone="error"
                  message={reconcileError}
                  onDismiss={() => setReconcileError(null)}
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
                      <div {...stylex.props(styles.domainText)}>
                        {wi.kind === WorkItemKind.SERVICE_ORDER
                          ? `Service Order (${wi.orderItemCount} items)`
                          : "Support Ticket"}
                      </div>
                    </div>
                    <div {...stylex.props(styles.buttonRow)}>
                      <StatusBadge
                        tone={
                          isTerminalWorkItemState(wi.lifecycleState)
                            ? "healthy"
                            : "neutral"
                        }
                      >
                        {wi.lifecycleState}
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

              {latestUsageStatement && persona.role !== "client_requester" ? (
                <>
                  <div {...stylex.props(styles.cardHeader)}>
                    <h3 {...stylex.props(styles.cardTitle)}>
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
                        SLA Compliance:{" "}
                        {(
                          latestUsageStatement.slaComplianceBasisPoints / 100
                        ).toFixed(2)}
                        %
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
            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.cardTitle)}>
                  Conversational Intake &amp; Catalog
                </h2>
                <Button
                  compact
                  onClick={() => setShowSupportTicketComposer((prev) => !prev)}
                >
                  {showSupportTicketComposer
                    ? "Order From Catalog"
                    : "Open Support Ticket"}
                </Button>
              </div>

              <search>
                <form
                  method="post"
                  aria-label="Find a solution"
                  onSubmit={(e) => void handleRouteIntent(e)}
                  {...stylex.props(styles.intentStack)}
                >
                  <label
                    htmlFor={intentInputId}
                    {...stylex.props(styles.label)}
                  >
                    <span>
                      Describe your request or issue for instant knowledge
                      matching
                    </span>
                  </label>
                  <div {...stylex.props(styles.intentRow)}>
                    <div {...stylex.props(styles.intentInputWrap)}>
                      <input
                        id={intentInputId}
                        name="intent"
                        required
                        type="search"
                        value={currentDraft.intentInput}
                        placeholder="Provision a staging Kubernetes namespace for payments-sandbox"
                        onChange={(e) =>
                          patchCurrentDraft({ intentInput: e.target.value })
                        }
                        {...stylex.props(styles.input)}
                      />
                    </div>
                    <Button type="submit" variant="secondary">
                      Find Solution or Blueprint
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
                      <div {...stylex.props(styles.buttonRow)}>
                        <strong>{cite.title}</strong>
                        <StatusBadge tone="accent">
                          Match {Math.round(cite.similarityScore * 100)}%
                        </StatusBadge>
                      </div>
                      <p {...stylex.props(styles.citationSnippet)}>
                        {cite.snippetMd}
                      </p>
                      <div {...stylex.props(styles.buttonRow)}>
                        <Button
                          compact
                          variant="primary"
                          onClick={() => {
                            setCitedKnowledge([])
                            setShowSupportTicketComposer(false)
                            setIntentFeedback(
                              `Deflected request via knowledge article "${cite.title}".`,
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
                  <label
                    htmlFor={ticketTitleId}
                    {...stylex.props(styles.label)}
                  >
                    <span>Support Ticket Summary (required)</span>
                    <input
                      id={ticketTitleId}
                      name="title"
                      type="text"
                      required
                      value={currentDraft.supportTitle}
                      onChange={(e) =>
                        patchCurrentDraft({ supportTitle: e.target.value })
                      }
                      placeholder="API gateway timeout in staging"
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label htmlFor={ticketDescId} {...stylex.props(styles.label)}>
                    <span>Impact &amp; Reproduction Details</span>
                    <input
                      id={ticketDescId}
                      name="description"
                      type="text"
                      value={currentDraft.supportDescription}
                      onChange={(e) =>
                        patchCurrentDraft({
                          supportDescription: e.target.value,
                        })
                      }
                      placeholder="Include request IDs or affected endpoints"
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={ticketServiceSelectId}
                    {...stylex.props(styles.label)}
                  >
                    <span>Affected Subscribed Service (Optional)</span>
                    <select
                      id={ticketServiceSelectId}
                      name="service"
                      value={validSelectedServiceUri}
                      onChange={(e) =>
                        patchCurrentDraft({
                          selectedServiceUri: e.target.value,
                        })
                      }
                      {...stylex.props(styles.select)}
                    >
                      <option value="">No specific service</option>
                      {subscribedServices.map((cfs) => (
                        <option key={cfs.sidUri} value={cfs.sidUri}>
                          {cfs.displayName} ({cfs.sidUri})
                        </option>
                      ))}
                    </select>
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={ticketSubmitting || !effectiveTenantId}
                    >
                      {ticketSubmitting
                        ? "Submitting Support Ticket..."
                        : "Create Support Ticket"}
                    </Button>
                  </div>
                </form>
              ) : (
                <>
                  {catalogQuery.isError ? (
                    <InlineAlert
                      tone="error"
                      message={
                        catalogQuery.error instanceof Error
                          ? catalogQuery.error.message
                          : "Failed to resolve tenant service catalog."
                      }
                    />
                  ) : null}

                  <label
                    htmlFor={orderServiceSelectId}
                    {...stylex.props(styles.label)}
                  >
                    <span>Target Subscribed Service (Optional)</span>
                    <select
                      id={orderServiceSelectId}
                      value={validSelectedServiceUri}
                      onChange={(e) =>
                        patchCurrentDraft({
                          selectedServiceUri: e.target.value,
                        })
                      }
                      {...stylex.props(styles.select)}
                    >
                      <option value="">No specific service</option>
                      {subscribedServices.map((cfs) => (
                        <option key={cfs.sidUri} value={cfs.sidUri}>
                          {cfs.displayName} ({cfs.sidUri})
                        </option>
                      ))}
                    </select>
                  </label>

                  <label
                    htmlFor={blueprintSelectId}
                    {...stylex.props(styles.label)}
                  >
                    <span>Catalog Blueprint</span>
                    <select
                      id={blueprintSelectId}
                      value={activeBlueprint?.id ?? selectedBlueprintId}
                      onChange={(e) => {
                        setSelection({
                          scope: draftScopeKey,
                          id: e.target.value,
                        })
                        setSuggestion(undefined)
                        setFormError(null)
                      }}
                      {...stylex.props(styles.select)}
                    >
                      {catalogSpecs.map((bp) => (
                        <option key={bp.id} value={bp.id}>
                          {bp.title} (v{bp.majorVersion}.{bp.minorVersion})
                        </option>
                      ))}
                    </select>
                  </label>

                  {activeBlueprint ? (
                    <DynamicBlueprintForm
                      key={orderRevision}
                      blueprintKey={activeBlueprint.key}
                      jsonSchema={resolvedSchema}
                      uiFormLayoutJson={resolvedLayout}
                      prefilledValues={
                        suggestion?.revision === orderRevision
                          ? suggestion.fields
                          : undefined
                      }
                      submitLabel="Submit Service Order"
                      onSubmitValidated={handleSubmitDynamicCatalogOrder}
                    />
                  ) : null}
                </>
              )}
            </section>
          </div>
        </main>
      </div>
    </ClientPortalBrandScope>
  )
}
