import {
  JitRoleAccessCharacteristics,
  K8sNamespaceCharacteristics,
} from "@openmsp/blueprint-sdk"
import {
  BlueprintKind,
  DEMO_IDS,
  newUuidV7,
  OrderItemAction,
  SeverityLevel,
  SidEntityLayer,
  VisibilityTier,
  WorkItemKind,
} from "@openmsp/rpc-contracts"
import {
  Button,
  ClientPortalBrandScope,
  type ColorSchemePreference,
  LiveStatusRegion,
  StatusBadge,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useLiveQuery } from "@tanstack/react-db"
import { useForm } from "@tanstack/react-form"
import { useQuery } from "@tanstack/react-query"
import { Link } from "@tanstack/react-router"
import { Either, Schema } from "effect"
import React, { useEffect, useId, useState } from "react"

import { useShellContext } from "../router"
import {
  approvalsCollection,
  PERSONA_PRESETS,
  runWithResilientRpc,
  upsertCollectionRow,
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
  formBox: {
    display: "flex",
    flexDirection: "column",
    gap: "0.75rem",
    paddingTop: "0.5rem",
    borderTopWidth: "1px",
    borderTopStyle: "solid",
    borderTopColor: tokens.borderDefault,
  },
  cardHeader: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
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
  intentStack: {
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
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
  fieldGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(10.5rem, 1fr))",
    gap: "0.625rem",
  },
  label: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
  },
  noticeBox: {
    padding: "0.625rem 0.75rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.accent,
    backgroundColor: tokens.accentSubtle,
    fontSize: "0.78125rem",
  },
  errorText: {
    color: tokens.criticalText,
    fontSize: "0.75rem",
  },
})

export function ClientPortal(props: {
  readonly scheme: ColorSchemePreference
  readonly onChangeScheme: (next: ColorSchemePreference) => void
}) {
  const { persona, devAuthEnabled, switchPersona } = useShellContext()

  const orgSelectId = useId()
  const schemeSelectId = useId()
  const intentInputId = useId()

  const [tenantId, setTenantId] = useState<string>(
    persona.boundTenantId ?? DEMO_IDS.tenantFjordBank,
  )
  const [selectedBlueprintId, setSelectedBlueprintId] = useState<string>(
    DEMO_IDS.blueprintK8sNamespace,
  )
  const [intentInput, setIntentInput] = useState<string>(
    "Provision a staging Kubernetes namespace for payments-sandbox",
  )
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
    queryFn: () =>
      runWithResilientRpc("PartyService.ListAuthorizedTenants", (c, signal) =>
        c.party.listAuthorizedTenants({}, { signal }),
      ),
  })

  const portalTenants = (tenantsQuery.data?.tenants ?? []).filter(
    (t) => !t.isProviderRootInfra && !t.autonomyGovernance?.requireJitForMsp,
  )
  const activeTenant =
    portalTenants.find((t) => t.id === tenantId) ?? portalTenants[0]
  const effectiveTenantId = activeTenant?.id ?? tenantId

  const cfsQuery = useQuery({
    queryKey: ["portal-cfs", persona.actorId, persona.role, effectiveTenantId],
    enabled: Boolean(effectiveTenantId) && persona.role !== "client_requester",
    queryFn: () =>
      runWithResilientRpc("TopologyService.ListNodes", (c, signal) =>
        c.topology.listNodes(
          {
            tenantId: effectiveTenantId,
            sidLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
          },
          { signal },
        ),
      ),
  })

  const catalogQuery = useQuery({
    queryKey: ["portal-catalog", persona.actorId, persona.role, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc("CatalogService.ResolveEffectiveCatalog", (c, signal) =>
        c.catalog.resolveEffectiveCatalog(
          { tenantId: effectiveTenantId },
          { signal },
        ),
      ),
  })

  const catalogSpecs = (catalogQuery.data?.effectiveCatalogSpecs ?? []).filter(
    (bp) => bp.kind === BlueprintKind.CATALOG_SPEC,
  )

  const orderForm = useForm({
    defaultValues: {
      blueprintId: DEMO_IDS.blueprintK8sNamespace as string,
      // K8sNamespaceCharacteristics fields
      namespaceSlug: "payments-sandbox",
      environment: "staging" as "dev" | "staging" | "production",
      cpuQuotaCores: 12,
      costCenter: "CC-4410",
      // JitRoleAccessCharacteristics fields
      roleSlug: "logs-investigator" as
        | "db-readonly"
        | "logs-investigator"
        | "release-approver",
      durationHours: 4,
      businessReason: "Investigate checkout gateway latency",
    },
    onSubmit: async ({ value }) => {
      setFormError(null)
      const targetCfs =
        cfsQuery.data?.nodes[0]?.sidUri ?? `sid:cfs:${effectiveTenantId}:default`

      let orderTitle: string
      let orderDescription: string
      let itemCode: string
      let charsJson: string

      const activeBp = catalogSpecs.find((b) => b.id === value.blueprintId)
      const isJitRole =
        value.blueprintId === DEMO_IDS.blueprintJitRoleAccess ||
        activeBp?.key === "iam.zitadel.jit-group"

      if (isJitRole) {
        const validated = Schema.decodeUnknownEither(JitRoleAccessCharacteristics)({
          role_slug: value.roleSlug,
          duration_hours: Number(value.durationHours),
          business_reason: value.businessReason,
        })
        if (Either.isLeft(validated)) {
          setFormError(
            "Role grant validation failed: duration must be 1 to 24 hours and business reason at least 8 characters.",
          )
          return
        }
        charsJson = JSON.stringify(validated.right)
        orderTitle = `Grant ${validated.right.role_slug} Role (${validated.right.duration_hours}h)`
        orderDescription = `Requested from ${activeTenant?.whiteLabelConfig?.brandName ?? "Service Portal"}: ${validated.right.business_reason}`
        itemCode = `role-${validated.right.role_slug}`
      } else {
        const validated = Schema.decodeUnknownEither(K8sNamespaceCharacteristics)({
          namespace_slug: value.namespaceSlug,
          environment: value.environment,
          cpu_quota_cores: Number(value.cpuQuotaCores),
          cost_center: value.costCenter,
        })
        if (Either.isLeft(validated)) {
          setFormError(
            "Namespace validation failed: slug must be 3 to 32 lowercase alphanumeric/hyphen characters, CPU quota 2 to 64 cores, and cost center at least 3 characters.",
          )
          return
        }
        charsJson = JSON.stringify(validated.right)
        orderTitle = `Provision Namespace ${validated.right.namespace_slug} (${validated.right.environment})`
        orderDescription = `Submitted from ${activeTenant?.whiteLabelConfig?.brandName ?? "Service Portal"} under cost center ${validated.right.cost_center}.`
        itemCode = `ns-${validated.right.namespace_slug}`
      }

      try {
        const created = await runWithResilientRpc(
          "OperationsService.CreateWorkItem",
          (c, signal) =>
            c.operations.createWorkItem(
              {
                tenantId: effectiveTenantId,
                kind: WorkItemKind.SERVICE_ORDER,
                title: orderTitle,
                descriptionMd: orderDescription,
                severity: SeverityLevel.MINOR,
                priority: 3,
                visibility: VisibilityTier.PUBLIC_REQUESTER,
                blueprintId: value.blueprintId,
                customFieldsJson: charsJson,
                impactedCfsUris: [targetCfs],
                orderItems: [
                  {
                    itemCode,
                    orderAction: OrderItemAction.ADD,
                    blueprintId: value.blueprintId,
                    targetCfsUri: targetCfs,
                    serviceCharacteristicsJson: charsJson,
                  },
                ],
              },
              { signal },
            ),
        )

        if (created.workItem) {
          upsertCollectionRow(workItemsCollection, {
            id: created.workItem.id,
            displayKey: created.workItem.displayKey,
            tenantId: created.workItem.tenantId,
            kind: WorkItemKind.SERVICE_ORDER,
            title: created.workItem.title,
            descriptionMd: created.workItem.descriptionTokenizedMd,
            lifecycleState: created.workItem.lifecycleState,
            severity: created.workItem.severity,
            priority: created.workItem.priority,
            visibility: VisibilityTier.PUBLIC_REQUESTER,
            assignedTeamId:
              created.workItem.assignedTeamId || DEMO_IDS.teamPlatformK8s,
            primaryResourceUri: targetCfs,
            impactedCfsUris: [targetCfs],
            slaRemainingSecs: 7200,
            slaClockRunning: true,
            orderItemCount: created.workItem.orderItems.length,
            version: created.workItem.version,
          })
          setIntentFeedback(
            `Submitted Service Order ${created.workItem.displayKey} (${created.workItem.orderItems.length} item queued).`,
          )
          setStatusMsg(`Submitted service order ${created.workItem.displayKey}`)
        }
      } catch (err) {
        setFormError(
          err instanceof Error ? err.message : "Service order submission failed",
        )
      }
    },
  })

  const handleRouteIntent = async (e: React.FormEvent) => {
    e.preventDefault()
    setFormError(null)
    try {
      const routed = await runWithResilientRpc(
        "CatalogService.RouteConversationalIntent",
        (c, signal) =>
          c.catalog.routeConversationalIntent(
            { tenantId: effectiveTenantId, userUtterance: intentInput },
            { signal },
          ),
      )
      setIntentFeedback(routed.assistantReplyMd)
      if (routed.recommendedBlueprintId) {
        orderForm.setFieldValue("blueprintId", routed.recommendedBlueprintId)
        setSelectedBlueprintId(routed.recommendedBlueprintId)
      }
      const parsed = JSON.parse(routed.prefilledFieldsJson) as Record<
        string,
        unknown
      >
      if (typeof parsed["namespace_slug"] === "string") {
        orderForm.setFieldValue("namespaceSlug", parsed["namespace_slug"])
      }
      if (
        parsed["environment"] === "dev" ||
        parsed["environment"] === "staging" ||
        parsed["environment"] === "production"
      ) {
        orderForm.setFieldValue("environment", parsed["environment"])
      }
      if (typeof parsed["cpu_quota_cores"] === "number") {
        orderForm.setFieldValue("cpuQuotaCores", parsed["cpu_quota_cores"])
      }
      if (typeof parsed["cost_center"] === "string") {
        orderForm.setFieldValue("costCenter", parsed["cost_center"])
      }
      if (
        parsed["role_slug"] === "db-readonly" ||
        parsed["role_slug"] === "logs-investigator" ||
        parsed["role_slug"] === "release-approver"
      ) {
        orderForm.setFieldValue("roleSlug", parsed["role_slug"])
      }
      if (typeof parsed["duration_hours"] === "number") {
        orderForm.setFieldValue("durationHours", parsed["duration_hours"])
      }
      if (typeof parsed["business_reason"] === "string") {
        orderForm.setFieldValue("businessReason", parsed["business_reason"])
      }
    } catch {
      // Keep current form values if intent routing fails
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
        const approverPreset =
          PERSONA_PRESETS.find(
            (p) =>
              p.role === "client_approver" && p.boundTenantId === effectiveTenantId,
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
              tenantId: effectiveTenantId,
              approvalRequestId: aprId,
              expectedPayloadJcsSha256: expectedJcs,
              approved: true,
              decisionReason: "Client Production Owner co-sign from Service Portal",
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
          requireClientProdCosign: true,
          decisionCount: res.approval.decisions.length,
          status: res.approval.status,
          lastModifierPseudonymId: res.approval.lastModifierPseudonymId ?? "",
        })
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

  // Filter strictly by tenant and role visibility (never MSP_INTERNAL; PUBLIC_REQUESTER only for client_requester)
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

  const pendingClientApprovals =
    persona.role === "client_requester"
      ? []
      : (liveApprovals ?? []).filter(
          (apr) =>
            apr.tenantId === effectiveTenantId &&
            apr.requireClientProdCosign &&
            apr.status === "PENDING",
        )

  const activeBpMeta = catalogSpecs.find((b) => b.id === selectedBlueprintId)
  const showJitRoleFields =
    selectedBlueprintId === DEMO_IDS.blueprintJitRoleAccess ||
    activeBpMeta?.key === "iam.zitadel.jit-group"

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
                    setIntentFeedback(null)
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

            <Link to="/" {...stylex.props(styles.navLink)}>
              Operator Console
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

        <main {...stylex.props(styles.container)}>
          {intentFeedback ? (
            <div role="status" {...stylex.props(styles.noticeBox)}>
              {intentFeedback}
            </div>
          ) : null}

          <div {...stylex.props(styles.gridTwo)}>
            {/* Left Column: Subscribed Services + Production Co-Sign Queue + Active Requests */}
            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.cardTitle)}>Subscribed Services</h2>
                <StatusBadge tone="accent">
                  {(cfsQuery.data?.nodes ?? []).length} Active
                </StatusBadge>
              </div>

              {(cfsQuery.data?.nodes ?? []).map((cfs) => {
                const hasActiveIncident = clientVisibleItems.some(
                  (wi) =>
                    wi.lifecycleState !== "RESOLVED" &&
                    wi.kind === WorkItemKind.TROUBLE_TICKET &&
                    wi.impactedCfsUris.includes(cfs.sidUri),
                )
                return (
                  <div key={cfs.sidUri} {...stylex.props(styles.cfsRow)}>
                    <div>
                      <strong>{cfs.displayName}</strong>
                      <div {...stylex.props(styles.domainText)}>{cfs.sidUri}</div>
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
                            JCS {apr.currentPayloadJcsSha256.slice(0, 16)}…
                          </div>
                        </div>
                        <Button
                          compact
                          variant="primary"
                          disabled={blockedByOwnEdit}
                          onClick={() =>
                            handleClientCosign(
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
              </div>
              {clientVisibleItems.map((wi) => (
                <div key={wi.id} {...stylex.props(styles.cfsRow)}>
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
                  <StatusBadge
                    tone={wi.lifecycleState === "RESOLVED" ? "healthy" : "neutral"}
                  >
                    {wi.lifecycleState}
                  </StatusBadge>
                </div>
              ))}
            </section>

            {/* Right Column: Conversational Intake + Dynamic Blueprint Catalog Ordering */}
            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.cardTitle)}>Service Catalog</h2>
              </div>

              <form onSubmit={handleRouteIntent} {...stylex.props(styles.intentStack)}>
                <label htmlFor={intentInputId} {...stylex.props(styles.label)}>
                  <span>Describe what you need provisioned or granted</span>
                </label>
                <div {...stylex.props(styles.intentRow)}>
                  <div {...stylex.props(styles.intentInputWrap)}>
                    <input
                      id={intentInputId}
                      value={intentInput}
                      onChange={(e) => setIntentInput(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </div>
                  <Button type="submit" variant="secondary">
                    Match Blueprint
                  </Button>
                </div>
              </form>

              <form
                onSubmit={(e) => {
                  e.preventDefault()
                  e.stopPropagation()
                  void orderForm.handleSubmit()
                }}
                {...stylex.props(styles.formBox)}
              >
                <orderForm.Field
                  name="blueprintId"
                  children={(field) => (
                    <label {...stylex.props(styles.label)}>
                      <span>Catalog Blueprint</span>
                      <select
                        value={field.state.value}
                        onChange={(e) => {
                          field.handleChange(e.target.value)
                          setSelectedBlueprintId(e.target.value)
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
                  )}
                />

                {showJitRoleFields ? (
                  <div {...stylex.props(styles.fieldGrid)}>
                    <orderForm.Field
                      name="roleSlug"
                      children={(field) => (
                        <label {...stylex.props(styles.label)}>
                          <span>Role</span>
                          <select
                            value={field.state.value}
                            onChange={(e) =>
                              field.handleChange(
                                e.target.value as
                                  | "db-readonly"
                                  | "logs-investigator"
                                  | "release-approver",
                              )
                            }
                            {...stylex.props(styles.select)}
                          >
                            <option value="db-readonly">db-readonly</option>
                            <option value="logs-investigator">logs-investigator</option>
                            <option value="release-approver">release-approver</option>
                          </select>
                        </label>
                      )}
                    />

                    <orderForm.Field
                      name="durationHours"
                      children={(field) => (
                        <label {...stylex.props(styles.label)}>
                          <span>Duration (1 to 24 hours)</span>
                          <input
                            type="number"
                            min={1}
                            max={24}
                            value={field.state.value}
                            onChange={(e) =>
                              field.handleChange(Number(e.target.value))
                            }
                            {...stylex.props(styles.input)}
                          />
                        </label>
                      )}
                    />

                    <orderForm.Field
                      name="businessReason"
                      children={(field) => (
                        <label {...stylex.props(styles.label)}>
                          <span>Business Reason</span>
                          <input
                            required
                            minLength={8}
                            value={field.state.value}
                            onChange={(e) => field.handleChange(e.target.value)}
                            {...stylex.props(styles.input)}
                          />
                        </label>
                      )}
                    />
                  </div>
                ) : (
                  <div {...stylex.props(styles.fieldGrid)}>
                    <orderForm.Field
                      name="namespaceSlug"
                      children={(field) => (
                        <label {...stylex.props(styles.label)}>
                          <span>Namespace Slug</span>
                          <input
                            required
                            value={field.state.value}
                            onChange={(e) => field.handleChange(e.target.value)}
                            {...stylex.props(styles.input)}
                          />
                        </label>
                      )}
                    />

                    <orderForm.Field
                      name="environment"
                      children={(field) => (
                        <label {...stylex.props(styles.label)}>
                          <span>Environment</span>
                          <select
                            value={field.state.value}
                            onChange={(e) =>
                              field.handleChange(
                                e.target.value as "dev" | "staging" | "production",
                              )
                            }
                            {...stylex.props(styles.select)}
                          >
                            <option value="dev">dev</option>
                            <option value="staging">staging</option>
                            <option value="production">production</option>
                          </select>
                        </label>
                      )}
                    />

                    <orderForm.Field
                      name="cpuQuotaCores"
                      children={(field) => (
                        <label {...stylex.props(styles.label)}>
                          <span>CPU Quota (2 to 64 cores)</span>
                          <input
                            type="number"
                            min={2}
                            max={64}
                            value={field.state.value}
                            onChange={(e) =>
                              field.handleChange(Number(e.target.value))
                            }
                            {...stylex.props(styles.input)}
                          />
                        </label>
                      )}
                    />

                    <orderForm.Field
                      name="costCenter"
                      children={(field) => (
                        <label {...stylex.props(styles.label)}>
                          <span>Cost Center</span>
                          <input
                            required
                            value={field.state.value}
                            onChange={(e) => field.handleChange(e.target.value)}
                            {...stylex.props(styles.input)}
                          />
                        </label>
                      )}
                    />
                  </div>
                )}

                {formError ? (
                  <div role="alert" {...stylex.props(styles.errorText)}>
                    {formError}
                  </div>
                ) : null}

                <Button type="submit" variant="primary">
                  Submit Service Order
                </Button>
              </form>
            </section>
          </div>
        </main>
      </div>
    </ClientPortalBrandScope>
  )
}
