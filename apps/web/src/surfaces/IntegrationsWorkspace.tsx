import {
  Button,
  InlineAlert,
  LiveStatusRegion,
  StatusBadge,
  TabBar,
  TabPanel,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import React, { useId, useState } from "react"

import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import { runWithResilientRpc } from "../runtime/openmsp_data"

type IntegrationsTab = "connectors" | "webhooks"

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
})

export function IntegrationsWorkspace() {
  const queryClient = useQueryClient()
  const { persona, effectiveTenantId } = useShellContext()
  const canManageIntegrations =
    persona.role === "msp_operator" || persona.role === "client_admin"

  const tabPrefix = useId()
  const connNameId = useId()
  const connTypeId = useId()
  const connPlaneId = useId()
  const connZoneId = useId()
  const connSecretId = useId()
  const connConfigId = useId()
  const hubApiId = useId()
  const hubUrlId = useId()
  const hubQueryId = useId()
  const hubSecretId = useId()

  const [activeTab, setActiveTab] = useState<IntegrationsTab>("connectors")
  const [connName, setConnName] = useState(
    "FjordBank Edge Kubernetes SID & Remediation",
  )
  const [connType, setConnType] = useState("cloud.kubernetes")
  const [connPlane, setConnPlane] = useState<"EDGE_MTLS" | "CLOUD_DIRECT">(
    "EDGE_MTLS",
  )
  const [connZone, setConnZone] = useState("no-oslo-vpc-prod")
  const [connSecret, setConnSecret] = useState("")
  const [connConfigJson, setConnConfigJson] = useState(
    '{"auth_mode":"in_cluster_service_account","cluster_name":"fjord-prod-osl1","namespaces":["prod-payments","default"]}',
  )
  const [hubApiCode, setHubApiCode] = useState("TMF621")
  const [hubCallbackUrl, setHubCallbackUrl] = useState(
    "https://pager.fjordbank.no/tmf621-events",
  )
  const [hubFilter, setHubFilter] = useState(
    "eventType=TroubleTicketCreateEvent",
  )
  const [hubHmacSecret, setHubHmacSecret] = useState(
    "openbao://transit/hmac/fjordbank-hub",
  )
  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "error"
    readonly message: string
  } | null>(null)

  const connectorsQuery = useQuery({
    queryKey: ["integrations-connectors", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc(
        "ConnectorService.ListConnectorBindings",
        (c, signal) =>
          c.connector.listConnectorBindings(
            { tenantId: effectiveTenantId },
            { signal },
          ),
      ),
  })

  const hubSubsQuery = useQuery({
    queryKey: ["integrations-hub-subs", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc(
        "EventHubService.ListHubSubscriptions",
        (c, signal) =>
          c.eventHub.listHubSubscriptions(
            { tenantId: effectiveTenantId },
            { signal },
          ),
      ),
  })

  const deliveriesQuery = useQuery({
    queryKey: ["integrations-deliveries", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc(
        "EventHubService.ListWebhookDeliveries",
        (c, signal) =>
          c.eventHub.listWebhookDeliveries(
            { tenantId: effectiveTenantId },
            { signal },
          ),
      ),
  })

  const bindings = connectorsQuery.data?.bindings ?? []
  const subscriptions = hubSubsQuery.data?.subscriptions ?? []
  const deliveries = deliveriesQuery.data?.deliveries ?? []

  const applyKubernetesPreset = () => {
    setConnName("FjordBank Edge Kubernetes SID & Remediation")
    setConnType("cloud.kubernetes")
    setConnPlane("EDGE_MTLS")
    setConnZone("no-oslo-vpc-prod")
    setConnSecret("")
    setConnConfigJson(
      '{"auth_mode":"in_cluster_service_account","cluster_name":"fjord-prod-osl1","namespaces":["prod-payments","default"]}',
    )
    setStatusMsg("Loaded Kubernetes Live SID & Remediation preset")
  }

  const handleRegisterConnector = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      const res = await runWithResilientRpc(
        "ConnectorService.RegisterConnectorBinding",
        (c, signal) =>
          c.connector.registerConnectorBinding(
            {
              tenantId: effectiveTenantId,
              connectorType: connType.trim(),
              name: connName.trim(),
              executionPlane: connPlane,
              edgeZone: connPlane === "EDGE_MTLS" ? connZone.trim() : "",
              secretRefUri: connSecret.trim(),
              inboundHmacRef: "openbao://transit/hmac/default-connector",
              configPayloadJson: connConfigJson.trim() || "{}",
            },
            { signal },
          ),
      )
      setStatusMsg(`Registered connector ${res.binding?.name ?? connName}`)
      setBanner({
        tone: "info",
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
    }
  }

  const handleToggleConnector = async (
    bindingId: string,
    expectedVersion: bigint,
    nextEnabled: boolean,
  ) => {
    try {
      await runWithResilientRpc(
        "ConnectorService.UpdateConnectorBinding",
        (c, signal) =>
          c.connector.updateConnectorBinding(
            {
              tenantId: effectiveTenantId,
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
    try {
      await runWithResilientRpc(
        "ConnectorService.DeleteConnectorBinding",
        (c, signal) =>
          c.connector.deleteConnectorBinding(
            {
              tenantId: effectiveTenantId,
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
    try {
      const res = await runWithResilientRpc(
        "EventHubService.RegisterHubSubscription",
        (c, signal) =>
          c.eventHub.registerHubSubscription(
            {
              tenantId: effectiveTenantId,
              tmfApiCode: hubApiCode,
              callbackUrl: hubCallbackUrl.trim(),
              queryFilter: hubFilter.trim(),
              hmacSecretRefUri: hubHmacSecret.trim(),
            },
            { signal },
          ),
      )
      setStatusMsg(`Registered TMF /hub webhook ${res.subscription?.id ?? ""}`)
      setBanner({
        tone: "info",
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
    }
  }

  const handleReplayDlq = async (subscriptionId?: string) => {
    try {
      const res = await runWithResilientRpc(
        "EventHubService.ReplayDeadLetterDeliveries",
        (c, signal) =>
          c.eventHub.replayDeadLetterDeliveries(
            {
              tenantId: effectiveTenantId,
              subscriptionId: subscriptionId ?? "",
            },
            { signal },
          ),
      )
      setStatusMsg(`Requeued ${res.requeuedCount} dead-letter webhooks`)
      setBanner({
        tone: "info",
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

  return (
    <div {...stylex.props(styles.page)}>
      <LiveStatusRegion message={statusMsg} />
      <OperatorShellHeader onBannerMessage={setBanner} />

      <main {...stylex.props(styles.main)}>
        {banner ? (
          <InlineAlert
            tone={banner.tone === "error" ? "error" : "healthy"}
            message={banner.message}
            onDismiss={() => setBanner(null)}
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
                  </div>
                  {canManageIntegrations ? (
                    <div {...stylex.props(styles.buttonRow)}>
                      <Button
                        compact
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
                  <Button compact onClick={applyKubernetesPreset}>
                    Kubernetes SID Preset
                  </Button>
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
                      onChange={(e) => setConnName(e.target.value)}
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
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={connType}
                      onChange={(e) => setConnType(e.target.value)}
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
                      onChange={(e) =>
                        setConnPlane(
                          e.target.value as "EDGE_MTLS" | "CLOUD_DIRECT",
                        )
                      }
                      {...stylex.props(styles.input)}
                    >
                      <option value="EDGE_MTLS">
                        EDGE_MTLS (Outbound SPIFFE Edge Worker Port 8444)
                      </option>
                      <option value="CLOUD_DIRECT">
                        CLOUD_DIRECT (Control Plane DNS-Pinned Egress)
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
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        value={connZone}
                        onChange={(e) => setConnZone(e.target.value)}
                        {...stylex.props(styles.input)}
                      />
                    </label>
                  ) : null}
                  <label
                    htmlFor={connSecretId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>
                      Secret Reference URI (leave blank for in-cluster SA)
                    </span>
                    <input
                      id={connSecretId}
                      type="text"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={connSecret}
                      onChange={(e) => setConnSecret(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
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
                      onChange={(e) => setConnConfigJson(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={!effectiveTenantId}
                    >
                      Register Connector Binding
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
                  <Button compact onClick={() => void handleReplayDlq()}>
                    Replay Dead Letters
                  </Button>
                ) : null}
              </div>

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
                      onChange={(e) => setHubApiCode(e.target.value)}
                      {...stylex.props(styles.input)}
                    >
                      <option value="TMF621">TMF621 Trouble Ticket</option>
                      <option value="TMF641">TMF641 Service Ordering</option>
                      <option value="TMF642">TMF642 Alarm Management</option>
                      <option value="TMF638">TMF638 Service Inventory</option>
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
                      onChange={(e) => setHubCallbackUrl(e.target.value)}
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
                      onChange={(e) => setHubFilter(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={hubSecretId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>HMAC Signing Secret Reference</span>
                    <input
                      id={hubSecretId}
                      type="text"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={hubHmacSecret}
                      onChange={(e) => setHubHmacSecret(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={!effectiveTenantId}
                    >
                      Register Hub Subscription
                    </Button>
                  </div>
                </form>
              </section>
            ) : null}
          </div>
        </TabPanel>
      </main>
    </div>
  )
}
