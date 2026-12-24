import {
  Button,
  InlineAlert,
  LiveStatusRegion,
  ModalDialog,
  StatusBadge,
  TabBar,
  TabPanel,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import React, { useEffect, useId, useMemo, useRef, useState } from "react"

import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import { runWithResilientRpc } from "../runtime/openmsp_data"

type IntegrationsTab = "connectors" | "webhooks"
type ExecutionPlane = "EDGE_MTLS" | "CONTROL_PLANE"

const DEFAULT_CONN_NAME = "Edge Kubernetes SID & Remediation"
const DEFAULT_CONN_TYPE = "cloud.kubernetes"
const DEFAULT_CONN_PLANE: ExecutionPlane = "EDGE_MTLS"
const DEFAULT_CONN_ZONE = "no-oslo-vpc-prod"
const DEFAULT_CONN_CONFIG =
  '{"auth_mode":"in_cluster_service_account","cluster_name":"fjord-prod-osl1","namespaces":["prod-payments","default"]}'
const DEFAULT_HUB_API = "TMF621"
const DEFAULT_HUB_URL = "https://pager.fjordbank.no/tmf621-events"
const DEFAULT_HUB_FILTER = "eventType=TroubleTicketCreateEvent"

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

const isValidTenantOpenBaoRef = (tenantId: string, ref: string): boolean => {
  const trimmed = ref.trim()
  if (!trimmed) return true
  if (!tenantId) return false
  const prefix = `openbao://tenants/${tenantId}/`
  return (
    trimmed.startsWith(prefix) &&
    trimmed.length > prefix.length &&
    !trimmed.includes("..") &&
    !trimmed.includes("\\") &&
    !trimmed.includes("%")
  )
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
  fieldLabel: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
  },
  hintText: {
    margin: 0,
    fontSize: "0.725rem",
    color: tokens.textSecondary,
  },
  errorText: {
    margin: 0,
    fontSize: "0.75rem",
    color: tokens.criticalText,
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
  mono: {
    fontFamily: tokens.fontMono,
    fontSize: "0.75rem",
    color: tokens.textSecondary,
    wordBreak: "break-all",
  },
  emptyText: {
    margin: 0,
    fontSize: "0.8125rem",
    color: tokens.textSecondary,
  },
})

export function IntegrationsWorkspace() {
  const queryClient = useQueryClient()
  const { persona, selectedTenantId, setSelectedTenantId, authorizedTenants } =
    useShellContext()
  const canManageIntegrations =
    persona.role === "msp_operator" || persona.role === "client_admin"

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
  const connNameId = useId()
  const connTypeId = useId()
  const connPlaneId = useId()
  const connZoneId = useId()
  const connSecretId = useId()
  const connInboundHmacId = useId()
  const connInboundHmacHintId = useId()
  const connConfigId = useId()
  const hubApiId = useId()
  const hubUrlId = useId()
  const hubQueryId = useId()
  const hubSecretId = useId()
  const hubSecretHintId = useId()

  const [activeTab, setActiveTab] = useState<IntegrationsTab>("connectors")
  const [connName, setConnName] = useState(DEFAULT_CONN_NAME)
  const [connType, setConnType] = useState(DEFAULT_CONN_TYPE)
  const [connPlane, setConnPlane] = useState<ExecutionPlane>(DEFAULT_CONN_PLANE)
  const [connZone, setConnZone] = useState(DEFAULT_CONN_ZONE)
  const [connSecret, setConnSecret] = useState("")
  const [connInboundHmacRef, setConnInboundHmacRef] = useState("")
  const [connConfigJson, setConnConfigJson] = useState(DEFAULT_CONN_CONFIG)
  const [hubApiCode, setHubApiCode] = useState(DEFAULT_HUB_API)
  const [hubCallbackUrl, setHubCallbackUrl] = useState(DEFAULT_HUB_URL)
  const [hubFilter, setHubFilter] = useState(DEFAULT_HUB_FILTER)
  const [hubHmacSecret, setHubHmacSecret] = useState("")
  const [formDirty, setFormDirty] = useState(false)
  const [submittingConn, setSubmittingConn] = useState(false)
  const [submittingHub, setSubmittingHub] = useState(false)
  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "warning" | "error" | "healthy"
    readonly message: string
  } | null>(null)

  const resetFormDrafts = () => {
    setConnName(DEFAULT_CONN_NAME)
    setConnType(DEFAULT_CONN_TYPE)
    setConnPlane(DEFAULT_CONN_PLANE)
    setConnZone(DEFAULT_CONN_ZONE)
    setConnSecret("")
    setConnInboundHmacRef("")
    setConnConfigJson(DEFAULT_CONN_CONFIG)
    setHubApiCode(DEFAULT_HUB_API)
    setHubCallbackUrl(DEFAULT_HUB_URL)
    setHubFilter(DEFAULT_HUB_FILTER)
    setHubHmacSecret("")
    setFormDirty(false)
  }

  const prevTenantRef = useRef(activeTenantId)
  const formDirtyRef = useRef(formDirty)
  formDirtyRef.current = formDirty

  useEffect(() => {
    if (prevTenantRef.current !== activeTenantId) {
      const hadPrev = prevTenantRef.current !== ""
      prevTenantRef.current = activeTenantId
      if (hadPrev && formDirtyRef.current) {
        resetFormDrafts()
        setBanner({
          tone: "warning",
          message:
            "Target tenant changed. Unsaved connector and webhook drafts were discarded to prevent cross-tenant writes.",
        })
      }
    }
  }, [activeTenantId])

  useEffect(() => {
    if (!isAggregateScope) {
      setExplicitTargetTenantId("")
    }
  }, [isAggregateScope])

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
    setStatusMsg("Discarded drafts and switched target tenant")
  }

  const connectorsQuery = useQuery({
    queryKey: ["integrations-connectors", persona.actorId, activeTenantId],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "ConnectorService.ListConnectorBindings",
        (c, rpcSignal) =>
          c.connector.listConnectorBindings(
            { tenantId: activeTenantId },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const hubSubsQuery = useQuery({
    queryKey: ["integrations-hub-subs", persona.actorId, activeTenantId],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "EventHubService.ListHubSubscriptions",
        (c, rpcSignal) =>
          c.eventHub.listHubSubscriptions(
            { tenantId: activeTenantId },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const deliveriesQuery = useQuery({
    queryKey: ["integrations-deliveries", persona.actorId, activeTenantId],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "EventHubService.ListWebhookDeliveries",
        (c, rpcSignal) =>
          c.eventHub.listWebhookDeliveries(
            { tenantId: activeTenantId },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const bindings = activeTenantId ? (connectorsQuery.data?.bindings ?? []) : []
  const subscriptions = activeTenantId
    ? (hubSubsQuery.data?.subscriptions ?? [])
    : []
  const deliveries = activeTenantId
    ? (deliveriesQuery.data?.deliveries ?? [])
    : []

  const inboundHmacValid = isValidTenantOpenBaoRef(
    activeTenantId,
    connInboundHmacRef,
  )
  const hubHmacValid = isValidTenantOpenBaoRef(activeTenantId, hubHmacSecret)
  const controlPlaneSecretValid =
    connPlane !== "CONTROL_PLANE" ||
    isValidTenantOpenBaoRef(activeTenantId, connSecret)
  const k8sControlPlaneError = useMemo(() => {
    if (connPlane !== "CONTROL_PLANE" || connType.trim() !== "cloud.kubernetes") {
      return null
    }
    if (!connSecret.trim()) {
      return `CONTROL_PLANE cloud.kubernetes bindings require a secret reference under openbao://tenants/${activeTenantId || "<tenant-id>"}/...`
    }
    try {
      const parsed = JSON.parse(connConfigJson || "{}") as Record<
        string,
        unknown
      >
      if (parsed["auth_mode"] === "in_cluster_service_account") {
        return 'in_cluster_service_account auth_mode is restricted strictly to EDGE_MTLS bindings; use "kubeconfig_bearer_secret" for CONTROL_PLANE.'
      }
    } catch {
      return "Discovery & Remediation Scope JSON must be a valid JSON object."
    }
    return null
  }, [connPlane, connType, connSecret, connConfigJson, activeTenantId])

  const applyKubernetesPreset = () => {
    setConnName(DEFAULT_CONN_NAME)
    setConnType(DEFAULT_CONN_TYPE)
    setConnPlane("EDGE_MTLS")
    setConnZone(DEFAULT_CONN_ZONE)
    setConnSecret("")
    setConnInboundHmacRef("")
    setConnConfigJson(DEFAULT_CONN_CONFIG)
    setFormDirty(true)
    setStatusMsg("Loaded Kubernetes Live SID & Remediation EDGE_MTLS preset")
  }

  const applyControlPlanePreset = () => {
    setConnName("Control-Plane Telemetry Connector")
    setConnType("observability.prometheus-alertmanager")
    setConnPlane("CONTROL_PLANE")
    setConnZone("")
    setConnSecret(
      activeTenantId ? `openbao://tenants/${activeTenantId}/prom-api` : "",
    )
    setConnInboundHmacRef("")
    setConnConfigJson('{"endpoint_url":"https://prom.example.com"}')
    setFormDirty(true)
    setStatusMsg("Loaded CONTROL_PLANE telemetry connector preset")
  }

  const handleRegisterConnector = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeTenantId || submittingConn) return
    if (!inboundHmacValid) {
      setBanner({
        tone: "error",
        message: `Inbound HMAC secret reference must be blank or start with openbao://tenants/${activeTenantId}/ without path traversal.`,
      })
      return
    }
    if (!controlPlaneSecretValid) {
      setBanner({
        tone: "error",
        message: `CONTROL_PLANE secret reference must start with openbao://tenants/${activeTenantId}/ without path traversal.`,
      })
      return
    }
    if (k8sControlPlaneError) {
      setBanner({ tone: "error", message: k8sControlPlaneError })
      return
    }
    if (connPlane === "EDGE_MTLS" && !connZone.trim()) {
      setBanner({
        tone: "error",
        message: "SPIFFE Edge Zone is required for EDGE_MTLS connectors.",
      })
      return
    }
    setSubmittingConn(true)
    try {
      const res = await runWithResilientRpc(
        "ConnectorService.RegisterConnectorBinding",
        (c, signal) =>
          c.connector.registerConnectorBinding(
            {
              tenantId: activeTenantId,
              connectorType: connType.trim(),
              name: connName.trim(),
              executionPlane: connPlane,
              edgeZone: connPlane === "EDGE_MTLS" ? connZone.trim() : "",
              secretRefUri: connSecret.trim(),
              inboundHmacRef: connInboundHmacRef.trim(),
              configPayloadJson: connConfigJson.trim() || "{}",
            },
            { signal },
          ),
      )
      setFormDirty(false)
      setStatusMsg(`Registered connector ${res.binding?.name ?? connName}`)
      setBanner({
        tone: "healthy",
        message: `Registered ${connPlane} connector "${res.binding?.name ?? connName}" (${connType.trim()}).`,
      })
      await queryClient.invalidateQueries({
        queryKey: ["integrations-connectors"],
      })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error
            ? err.message
            : "Connector registration rejected",
      })
    } finally {
      setSubmittingConn(false)
    }
  }

  const handleToggleConnector = async (
    bindingId: string,
    expectedVersion: bigint,
    nextEnabled: boolean,
  ) => {
    if (!activeTenantId) return
    try {
      await runWithResilientRpc(
        "ConnectorService.UpdateConnectorBinding",
        (c, signal) =>
          c.connector.updateConnectorBinding(
            {
              tenantId: activeTenantId,
              connectorBindingId: bindingId,
              expectedVersion,
              enabled: nextEnabled,
            },
            { signal },
          ),
      )
      setStatusMsg(nextEnabled ? "Enabled connector" : "Paused connector")
      await queryClient.invalidateQueries({
        queryKey: ["integrations-connectors"],
      })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Failed to update connector",
      })
    }
  }

  const handleDeleteConnector = async (bindingId: string) => {
    if (!activeTenantId) return
    try {
      await runWithResilientRpc(
        "ConnectorService.DeleteConnectorBinding",
        (c, signal) =>
          c.connector.deleteConnectorBinding(
            {
              tenantId: activeTenantId,
              connectorBindingId: bindingId,
            },
            { signal },
          ),
      )
      setStatusMsg("Deleted connector binding")
      await queryClient.invalidateQueries({
        queryKey: ["integrations-connectors"],
      })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Failed to delete connector",
      })
    }
  }

  const handleRegisterHubSub = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeTenantId || submittingHub) return
    if (!hubHmacValid) {
      setBanner({
        tone: "error",
        message: `HMAC signing secret reference must be blank or start with openbao://tenants/${activeTenantId}/ without path traversal.`,
      })
      return
    }
    setSubmittingHub(true)
    try {
      const res = await runWithResilientRpc(
        "EventHubService.RegisterHubSubscription",
        (c, signal) =>
          c.eventHub.registerHubSubscription(
            {
              tenantId: activeTenantId,
              tmfApiCode: hubApiCode,
              callbackUrl: hubCallbackUrl.trim(),
              queryFilter: hubFilter.trim(),
              hmacSecretRefUri: hubHmacSecret.trim(),
            },
            { signal },
          ),
      )
      setFormDirty(false)
      setStatusMsg(`Registered TMF /hub webhook ${res.subscription?.id ?? ""}`)
      setBanner({
        tone: "healthy",
        message: `Registered ${hubApiCode} /hub subscription to ${hubCallbackUrl.trim()} (DNS-pinned SSRF guard active).`,
      })
      await queryClient.invalidateQueries({
        queryKey: ["integrations-hub-subs"],
      })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Webhook registration rejected",
      })
    } finally {
      setSubmittingHub(false)
    }
  }

  const handleReplayDlq = async (subscriptionId?: string) => {
    if (!activeTenantId) return
    try {
      const res = await runWithResilientRpc(
        "EventHubService.ReplayDeadLetterDeliveries",
        (c, signal) =>
          c.eventHub.replayDeadLetterDeliveries(
            {
              tenantId: activeTenantId,
              subscriptionId: subscriptionId ?? "",
            },
            { signal },
          ),
      )
      setStatusMsg(`Requeued ${res.requeuedCount} dead-letter webhooks`)
      setBanner({
        tone: "healthy",
        message: `Requeued ${res.requeuedCount} dead-letter webhook delivery records.`,
      })
      await queryClient.invalidateQueries({
        queryKey: ["integrations-deliveries"],
      })
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "DLQ replay failed",
      })
    }
  }

  const tenantNameById = (id: string) =>
    authorizedTenants.find((t) => t.id === id)?.displayName ??
    (id || "Aggregate Read-Only")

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
            message="Header scope is All Authorized Tenants. Choose an explicit Target Tenant above to inspect tenant integrations and enable single-tenant writes."
          />
        ) : null}

        <TabBar<IntegrationsTab>
          ariaLabel="Connector and webhook sections"
          idPrefix={tabPrefix}
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          tabs={[
            {
              id: "connectors",
              label: "Connectors & SPIFFE Edge Zones",
              count: bindings.length,
            },
            {
              id: "webhooks",
              label: "TMF688 Event Hub Webhooks",
              count: subscriptions.length,
            },
          ]}
        />

        <TabPanel
          idPrefix={tabPrefix}
          tabId="connectors"
          activeTab={activeTab}
        >
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.heading)}>
                  Connector Bindings ({bindings.length})
                </h2>
              </div>

              {connectorsQuery.isError ? (
                <div {...stylex.props(styles.formStack)}>
                  <InlineAlert
                    tone="error"
                    message={
                      connectorsQuery.error instanceof Error
                        ? connectorsQuery.error.message
                        : "Failed to load connector bindings."
                    }
                  />
                  <div>
                    <Button
                      compact
                      onClick={() => void connectorsQuery.refetch()}
                    >
                      Retry Connectors
                    </Button>
                  </div>
                </div>
              ) : null}

              {!activeTenantId ? (
                <p {...stylex.props(styles.emptyText)}>
                  Select a Target Tenant to inspect connector bindings.
                </p>
              ) : connectorsQuery.isLoading ? (
                <p {...stylex.props(styles.emptyText)}>
                  Loading connector bindings...
                </p>
              ) : bindings.length === 0 && !connectorsQuery.isError ? (
                <p {...stylex.props(styles.emptyText)}>
                  No connector bindings registered for this tenant.
                </p>
              ) : null}

              {bindings.map((b) => (
                <div key={b.id} {...stylex.props(styles.itemRow)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>{b.name}</strong>
                    <div {...stylex.props(styles.buttonRow)}>
                      <StatusBadge
                        tone={
                          b.executionPlane === "EDGE_MTLS"
                            ? "accent"
                            : "neutral"
                        }
                      >
                        {b.executionPlane}
                      </StatusBadge>
                      <StatusBadge tone={b.enabled ? "healthy" : "warning"}>
                        {b.enabled ? "Active" : "Paused"}
                      </StatusBadge>
                    </div>
                  </div>
                  <div {...stylex.props(styles.mono)}>
                    {b.connectorType}
                    {b.edgeZone ? ` | spiffe-zone=${b.edgeZone}` : ""}
                    {b.secretRefUri ? ` | ${b.secretRefUri}` : ""}
                    {b.inboundHmacRef ? ` | hmac=${b.inboundHmacRef}` : ""}
                  </div>
                  {canManageIntegrations ? (
                    <div {...stylex.props(styles.buttonRow)}>
                      <Button
                        compact
                        disabled={!activeTenantId}
                        aria-label={`${b.enabled ? "Pause Connector" : "Enable Connector"} ${b.name}`}
                        onClick={() =>
                          void handleToggleConnector(b.id, b.version, !b.enabled)
                        }
                      >
                        {b.enabled ? "Pause Connector" : "Enable Connector"}
                      </Button>
                      <Button
                        compact
                        variant="danger"
                        disabled={!activeTenantId}
                        aria-label={`Delete Binding ${b.name}`}
                        onClick={() => void handleDeleteConnector(b.id)}
                      >
                        Delete Binding
                      </Button>
                    </div>
                  ) : null}
                </div>
              ))}
            </section>

            {canManageIntegrations ? (
              <section {...stylex.props(styles.card)}>
                <div {...stylex.props(styles.cardHeader)}>
                  <h2 {...stylex.props(styles.heading)}>
                    Register MCP / Telemetry Connector
                  </h2>
                  <div {...stylex.props(styles.buttonRow)}>
                    <Button compact onClick={applyKubernetesPreset}>
                      Kubernetes SID Preset
                    </Button>
                    <Button compact onClick={applyControlPlanePreset}>
                      Control Plane Preset
                    </Button>
                  </div>
                </div>

                <form
                  onSubmit={handleRegisterConnector}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={connNameId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Binding Name</span>
                    <input
                      id={connNameId}
                      type="text"
                      required
                      value={connName}
                      onChange={(e) => {
                        setConnName(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={connTypeId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Connector Type</span>
                    <input
                      id={connTypeId}
                      type="text"
                      required
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={connType}
                      onChange={(e) => {
                        setConnType(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={connPlaneId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Execution Plane</span>
                    <select
                      id={connPlaneId}
                      value={connPlane}
                      onChange={(e) => {
                        setConnPlane(e.target.value as ExecutionPlane)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    >
                      <option value="EDGE_MTLS">
                        EDGE_MTLS (Outbound SPIFFE Edge Worker)
                      </option>
                      <option value="CONTROL_PLANE">
                        CONTROL_PLANE (Control Plane DNS-Pinned Egress)
                      </option>
                    </select>
                  </label>
                  {connPlane === "EDGE_MTLS" ? (
                    <label
                      htmlFor={connZoneId}
                      {...stylex.props(styles.fieldLabel)}
                    >
                      <span>SPIFFE Edge Zone</span>
                      <input
                        id={connZoneId}
                        type="text"
                        required
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        value={connZone}
                        onChange={(e) => {
                          setConnZone(e.target.value)
                          setFormDirty(true)
                        }}
                        {...stylex.props(styles.input)}
                      />
                    </label>
                  ) : null}
                  <label
                    htmlFor={connSecretId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>
                      Secret Reference URI (leave blank for EDGE_MTLS in-cluster
                      SA)
                    </span>
                    <input
                      id={connSecretId}
                      type="text"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      placeholder={
                        connPlane === "CONTROL_PLANE"
                          ? `openbao://tenants/${activeTenantId || "<tenant-id>"}/connector-secret`
                          : "edge-secret://cluster-token"
                      }
                      aria-invalid={!controlPlaneSecretValid}
                      value={connSecret}
                      onChange={(e) => {
                        setConnSecret(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  {!controlPlaneSecretValid ? (
                    <p {...stylex.props(styles.errorText)}>
                      CONTROL_PLANE secret reference must start with{" "}
                      {`openbao://tenants/${activeTenantId}/`} without path
                      traversal.
                    </p>
                  ) : null}
                  <label
                    htmlFor={connInboundHmacId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Inbound Webhook HMAC Secret Reference (Optional)</span>
                    <span
                      id={connInboundHmacHintId}
                      {...stylex.props(styles.hintText)}
                    >
                      Leave blank unless verifying inbound webhooks. When set,
                      must match{" "}
                      {`openbao://tenants/${activeTenantId || "<tenant-id>"}/<key>`}
                      .
                    </span>
                    <input
                      id={connInboundHmacId}
                      type="text"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      aria-describedby={connInboundHmacHintId}
                      aria-invalid={!inboundHmacValid}
                      placeholder={`openbao://tenants/${activeTenantId || "<tenant-id>"}/inbound-hmac`}
                      value={connInboundHmacRef}
                      onChange={(e) => {
                        setConnInboundHmacRef(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  {!inboundHmacValid ? (
                    <p {...stylex.props(styles.errorText)}>
                      Inbound HMAC reference must begin with{" "}
                      {`openbao://tenants/${activeTenantId}/`} and cannot
                      contain .., \, or %.
                    </p>
                  ) : null}
                  <label
                    htmlFor={connConfigId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Discovery &amp; Remediation Scope JSON</span>
                    <input
                      id={connConfigId}
                      type="text"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={connConfigJson}
                      onChange={(e) => {
                        setConnConfigJson(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  {k8sControlPlaneError ? (
                    <p {...stylex.props(styles.errorText)}>
                      {k8sControlPlaneError}
                    </p>
                  ) : null}
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={
                        !activeTenantId ||
                        submittingConn ||
                        !inboundHmacValid ||
                        !controlPlaneSecretValid ||
                        Boolean(k8sControlPlaneError)
                      }
                    >
                      {submittingConn
                        ? "Registering..."
                        : "Register Connector Binding"}
                    </Button>
                  </div>
                </form>
              </section>
            ) : null}
          </div>
        </TabPanel>

        <TabPanel idPrefix={tabPrefix} tabId="webhooks" activeTab={activeTab}>
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.heading)}>
                  Subscriptions &amp; Delivery Queue
                </h2>
                {canManageIntegrations ? (
                  <Button
                    compact
                    disabled={!activeTenantId}
                    onClick={() => void handleReplayDlq()}
                  >
                    Replay Dead Letters
                  </Button>
                ) : null}
              </div>

              {hubSubsQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    hubSubsQuery.error instanceof Error
                      ? hubSubsQuery.error.message
                      : "Failed to load webhook subscriptions."
                  }
                />
              ) : null}
              {deliveriesQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    deliveriesQuery.error instanceof Error
                      ? deliveriesQuery.error.message
                      : "Failed to load webhook delivery queue."
                  }
                />
              ) : null}

              {!activeTenantId ? (
                <p {...stylex.props(styles.emptyText)}>
                  Select a Target Tenant to inspect TMF688 webhook subscriptions
                  and deliveries.
                </p>
              ) : subscriptions.length === 0 &&
                deliveries.length === 0 &&
                !hubSubsQuery.isLoading &&
                !hubSubsQuery.isError ? (
                <p {...stylex.props(styles.emptyText)}>
                  No TMF688 webhook subscriptions registered for this tenant.
                </p>
              ) : null}

              {subscriptions.map((sub) => (
                <div key={sub.id} {...stylex.props(styles.itemRow)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>{sub.tmfApiCode}</strong>
                    <StatusBadge tone={sub.active ? "healthy" : "neutral"}>
                      {sub.active ? "Active" : "Paused"}
                    </StatusBadge>
                  </div>
                  <div {...stylex.props(styles.mono)}>{sub.callbackUrl}</div>
                  <div {...stylex.props(styles.mono)}>{sub.queryFilter}</div>
                </div>
              ))}

              {deliveries.map((deliv) => (
                <div key={String(deliv.id)} {...stylex.props(styles.itemRow)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <span>
                      Delivery #{String(deliv.id)} (seq{" "}
                      {String(deliv.jetstreamSeq)})
                    </span>
                    <StatusBadge
                      tone={
                        deliv.status === "DELIVERED"
                          ? "healthy"
                          : deliv.status === "DEAD_LETTER"
                            ? "critical"
                            : "warning"
                      }
                    >
                      {deliv.status} (HTTP {deliv.lastHttpStatus})
                    </StatusBadge>
                  </div>
                </div>
              ))}
            </section>

            {canManageIntegrations ? (
              <section {...stylex.props(styles.card)}>
                <div {...stylex.props(styles.cardHeader)}>
                  <h2 {...stylex.props(styles.heading)}>
                    Register TMF688 /hub Subscription
                  </h2>
                </div>

                <form
                  onSubmit={handleRegisterHubSub}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={hubApiId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>TMF Open API v5 Code</span>
                    <select
                      id={hubApiId}
                      value={hubApiCode}
                      onChange={(e) => {
                        setHubApiCode(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    >
                      <option value="TMF621">TMF621 Trouble Ticket</option>
                      <option value="TMF641">TMF641 Service Ordering</option>
                      <option value="TMF642">TMF642 Alarm Management</option>
                      <option value="TMF638">TMF638 Service Inventory</option>
                      <option value="TMF639">TMF639 Resource Inventory</option>
                      <option value="TMF635">TMF635 Usage Management</option>
                      <option value="TMF655">TMF655 Change Management</option>
                      <option value="TMF656">TMF656 Service Problem</option>
                    </select>
                  </label>
                  <label
                    htmlFor={hubUrlId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>HTTPS Callback URL</span>
                    <input
                      id={hubUrlId}
                      type="url"
                      required
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={hubCallbackUrl}
                      onChange={(e) => {
                        setHubCallbackUrl(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={hubQueryId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Event Filter Query</span>
                    <input
                      id={hubQueryId}
                      type="text"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={hubFilter}
                      onChange={(e) => {
                        setHubFilter(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={hubSecretId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>HMAC Signing Secret Reference (Optional)</span>
                    <span
                      id={hubSecretHintId}
                      {...stylex.props(styles.hintText)}
                    >
                      Leave blank for unsigned callbacks, or specify a
                      tenant-scoped OpenBao URI:{" "}
                      {`openbao://tenants/${activeTenantId || "<tenant-id>"}/hub/signing-key`}
                    </span>
                    <input
                      id={hubSecretId}
                      type="text"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      aria-describedby={hubSecretHintId}
                      aria-invalid={!hubHmacValid}
                      placeholder={`openbao://tenants/${activeTenantId || "<tenant-id>"}/hub/signing-key`}
                      value={hubHmacSecret}
                      onChange={(e) => {
                        setHubHmacSecret(e.target.value)
                        setFormDirty(true)
                      }}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  {!hubHmacValid ? (
                    <p {...stylex.props(styles.errorText)}>
                      HMAC signing secret reference must begin with{" "}
                      {`openbao://tenants/${activeTenantId}/`} without path
                      traversal.
                    </p>
                  ) : null}
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={
                        !activeTenantId || submittingHub || !hubHmacValid
                      }
                    >
                      {submittingHub
                        ? "Registering..."
                        : "Register Hub Subscription"}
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
        title="Discard Unsaved Integration Drafts?"
        allowBackdropDismiss={false}
      >
        <p {...stylex.props(styles.emptyText)}>
          You have unsaved form changes for {tenantNameById(activeTenantId)}.
          Switching Target Tenant to {tenantNameById(pendingTenantSwitch ?? "")}{" "}
          will discard those drafts so they cannot be submitted to the wrong
          tenant.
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
