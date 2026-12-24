import { Code } from "@connectrpc/connect"
import { RpcCallError, type ConnectorBinding } from "@openmsp/rpc-contracts"
import { ConnectorForm, SubscriptionForm } from "../components/IntegrationForms"
import { WebhookDeliveries } from "../components/WebhookDeliveries"
import { readScope } from "../runtime/integration_config"
import { invalidateEffectiveCatalog } from "../runtime/catalog"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import {
  Button,
  ModalDialog,
  InlineAlert,
  LiveStatusRegion,
  StatusBadge,
  TabBar,
  TabPanel,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useId, useState } from "react"

import { ui } from "../components/workspace.styles"
import {
  TenantWorkspace,
  WorkspaceHeading,
  type TenantScope,
  useTenantSwitch,
  useDraft,
} from "../components/TenantWorkspace"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import { isMspRole } from "../runtime/persona"
import { topologyScope } from "../runtime/topology"
import { runWithResilientRpc } from "../runtime/openmsp_data"

type IntegrationsTab = "connectors" | "webhooks"
const styles = stylex.create({
  emptyText: {
    margin: 0,
    fontSize: "0.8125rem",
    color: tokens.textSecondary,
  },
})

export function IntegrationsWorkspace() {
  return (
    <TenantWorkspace>
      {(scope) => <IntegrationsEditor scope={scope} />}
    </TenantWorkspace>
  )
}

function IntegrationsEditor(props: { readonly scope: TenantScope }) {
  const { activeTenantId } = props.scope
  const queryClient = useQueryClient()
  const { persona, authorizedTenants } = useShellContext()
  const tenantName =
    authorizedTenants.find((t) => t.id === activeTenantId)?.displayName ||
    activeTenantId
  const canManageIntegrations =
    isMspRole(persona.role) || persona.role === "client_admin"

  const tabPrefix = useId()
  const [activeTab, setActiveTab] = useState<IntegrationsTab>("connectors")
  const [selection, select] = useState("")
  const [deleting, reviewDeletion] = useState<ConnectorBinding | null>(null)
  const [deleteError, setDeleteError] = useState("")
  const commands = useCommandAttempts(activeTenantId)
  const deletingNow = !!deleting && commands.pending(deleting.id)
  const connectorDraft = useDraft()
  const webhookDraft = useDraft()
  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "warning" | "error" | "healthy"
    readonly message: string
  } | null>(null)

  const { requestTargetTenantChange, requestHeaderTenantChange, switchDialog } =
    useTenantSwitch(
      props.scope,
      connectorDraft.dirty || webhookDraft.dirty,
      "Integration",
    )

  const owner = [persona.actorId, persona.role, activeTenantId]
  const bindingsKey = ["integrations-connectors", ...owner]
  const subscriptionsKey = ["integrations-hub-subs", ...owner]
  const refreshBindings = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: bindingsKey }),
      invalidateEffectiveCatalog(queryClient),
    ])
  }
  const connectorsQuery = useQuery({
    queryKey: bindingsKey,
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "ConnectorService.ListConnectorBindings",
        (c, rpcSignal) =>
          c.connector.listConnectorBindings(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const hubSubsQuery = useQuery({
    queryKey: subscriptionsKey,
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "EventHubService.ListHubSubscriptions",
        (c, rpcSignal) =>
          c.eventHub.listHubSubscriptions(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const bindings =
    connectorsQuery.data?.bindings.filter(
      (binding) => binding.tenantId === activeTenantId,
    ) ?? []
  const subscriptions =
    hubSubsQuery.data?.subscriptions.filter(
      (subscription) => subscription.tenantId === activeTenantId,
    ) ?? []

  async function change(
    binding: ConnectorBinding,
    action: "toggle" | "delete",
  ) {
    if (
      !activeTenantId ||
      !canManageIntegrations ||
      binding.tenantId !== activeTenantId ||
      commands.pending(binding.id)
    )
      return
    setBanner(null)
    setDeleteError("")
    const target = {
      tenantId: activeTenantId,
      connectorBindingId: binding.id,
      expectedVersion: binding.version,
    }
    try {
      if (action === "delete") {
        const result = await commands.run(binding.id, target, (body, signal) =>
          runWithResilientRpc(
            "ConnectorService.DeleteConnectorBinding",
            (c, rpcSignal) =>
              c.connector.deleteConnectorBinding(body, { signal: rpcSignal }),
            signal,
          ),
        )
        if (!result) return
        reviewDeletion(null)
      } else {
        const result = await commands.run(
          binding.id,
          { ...target, enabled: !binding.enabled },
          async (body, signal) => {
            const { binding: next } = await runWithResilientRpc(
              "ConnectorService.UpdateConnectorBinding",
              (c, rpcSignal) =>
                c.connector.updateConnectorBinding(body, { signal: rpcSignal }),
              signal,
            )
            if (
              !next ||
              next.id !== binding.id ||
              next.tenantId !== activeTenantId ||
              next.version <= binding.version ||
              next.enabled !== body.enabled
            )
              throw new Error(
                "The server did not confirm this change. Refresh the binding.",
              )
            return next
          },
        )
        if (!result) return
      }
      const message =
        (action === "delete"
          ? "Deleted "
          : binding.enabled
            ? "Paused "
            : "Enabled ") +
        binding.name +
        "."
      setStatusMsg(message)
      setBanner({ tone: "healthy", message })
      await Promise.all([
        refreshBindings(),
        action === "delete" &&
          queryClient.invalidateQueries({
            queryKey: topologyScope(persona, activeTenantId),
          }),
      ])
    } catch (err) {
      if (
        err instanceof RpcCallError &&
        (err.code === Code.Aborted || err.code === Code.NotFound)
      ) {
        reviewDeletion(null)
        setBanner({
          tone: "warning",
          message:
            binding.name +
            " changed or was removed. Review the latest bindings before trying again.",
        })
        await refreshBindings()
        return
      }
      const message =
        err instanceof Error
          ? err.message
          : "Binding change failed. Refresh and retry."
      if (action === "delete") setDeleteError(message)
      else setBanner({ tone: "error", message })
    }
  }
  return (
    <div {...stylex.props(ui.page)}>
      <LiveStatusRegion message={statusMsg} />
      <OperatorShellHeader
        onTenantChange={requestHeaderTenantChange}
        onBannerMessage={(msg) => setBanner(msg)}
      />

      <main {...stylex.props(ui.main)}>
        {banner ? (
          <InlineAlert
            tone={banner.tone}
            message={banner.message}
            onDismiss={() => setBanner(null)}
          />
        ) : null}

        <WorkspaceHeading
          title="Integrations"
          scope={props.scope}
          onTargetChange={requestTargetTenantChange}
        />

        {!activeTenantId ? (
          <InlineAlert
            tone="info"
            message="Choose a target tenant to see its integrations and register new destinations."
          />
        ) : null}

        <TabBar<IntegrationsTab>
          ariaLabel="Connector and webhook sections"
          idPrefix={tabPrefix}
          activeTab={activeTab}
          onSelectTab={(tab) => {
            setBanner(null)
            setActiveTab(tab)
          }}
          tabs={[
            {
              id: "connectors",
              label: "Connectors",
              count: bindings.length,
            },
            {
              id: "webhooks",
              label: "Webhooks",
              count: subscriptions.length,
            },
          ]}
        />

        <TabPanel idPrefix={tabPrefix} tabId="connectors" activeTab={activeTab}>
          <div {...stylex.props(ui.columns)}>
            <section {...stylex.props(ui.panel)}>
              <div {...stylex.props(ui.panelHeader)}>
                <h2 {...stylex.props(ui.heading)}>
                  Connector Bindings ({bindings.length})
                </h2>
              </div>

              {connectorsQuery.isError ? (
                <div {...stylex.props(ui.formStack)}>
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
                <div key={b.id} {...stylex.props(ui.listItem)}>
                  <div {...stylex.props(ui.rowBetween)}>
                    <strong>{b.name}</strong>
                    <div {...stylex.props(ui.buttonRow)}>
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
                  <div {...stylex.props(ui.mono)}>
                    {b.connectorType} · v{String(b.version)}
                  </div>
                  {b.edgeZone && (
                    <div {...stylex.props(ui.meta)}>
                      Edge zone · {b.edgeZone}
                    </div>
                  )}
                  {b.connectorType === "cloud.kubernetes" && (
                    <ClusterScope binding={b} />
                  )}
                  <div {...stylex.props(ui.meta)}>
                    {b.secretRefUri
                      ? "Secret reference set"
                      : b.connectorType === "cloud.kubernetes"
                        ? "Local service account"
                        : "No secret reference"}
                    {b.inboundHmacRef ? " · Inbound signing key set" : ""}
                  </div>
                  {canManageIntegrations ? (
                    <div {...stylex.props(ui.buttonRow)}>
                      <Button
                        compact
                        disabled={
                          commands.pending(b.id) || connectorsQuery.isError
                        }
                        aria-label={`${b.enabled ? "Pause Connector" : "Enable Connector"} ${b.name}`}
                        onClick={() => void change(b, "toggle")}
                      >
                        {b.enabled ? "Pause Connector" : "Enable Connector"}
                      </Button>
                      <Button
                        compact
                        variant="danger"
                        disabled={
                          commands.pending(b.id) || connectorsQuery.isError
                        }
                        aria-label={`Delete Binding ${b.name}`}
                        onClick={() => {
                          setDeleteError("")
                          reviewDeletion(b)
                        }}
                      >
                        Delete Binding
                      </Button>
                    </div>
                  ) : null}
                </div>
              ))}
            </section>

            {canManageIntegrations && (
              <ConnectorForm
                tenantId={activeTenantId}
                draft={connectorDraft}
                announce={setStatusMsg}
                saved={refreshBindings}
              />
            )}
          </div>
        </TabPanel>

        <TabPanel idPrefix={tabPrefix} tabId="webhooks" activeTab={activeTab}>
          <div {...stylex.props(ui.columns)}>
            <section {...stylex.props(ui.panel)}>
              <div {...stylex.props(ui.panelHeader)}>
                <h2 {...stylex.props(ui.heading)}>
                  TMF688 subscriptions ({subscriptions.length})
                </h2>
              </div>
              {hubSubsQuery.isError ? (
                <>
                  <InlineAlert
                    tone="error"
                    message="Could not refresh webhook subscriptions."
                  />
                  <Button compact onClick={() => void hubSubsQuery.refetch()}>
                    Retry subscriptions
                  </Button>
                </>
              ) : !activeTenantId ? (
                <p {...stylex.props(ui.meta)}>
                  Choose a tenant to see webhook subscriptions.
                </p>
              ) : hubSubsQuery.isLoading ? (
                <p {...stylex.props(ui.meta)}>Loading subscriptions…</p>
              ) : subscriptions.length === 0 ? (
                <p {...stylex.props(ui.meta)}>
                  No webhook subscriptions registered for this tenant.
                </p>
              ) : (
                <WebhookDeliveries
                  tenantId={activeTenantId}
                  tenantName={tenantName}
                  active={activeTab === "webhooks"}
                  canManage={canManageIntegrations}
                  subscriptions={subscriptions}
                  selection={
                    selection ||
                    (subscriptions.length === 1 ? subscriptions[0]!.id : "")
                  }
                  onSelect={select}
                  announce={setStatusMsg}
                />
              )}
            </section>
            {canManageIntegrations && (
              <SubscriptionForm
                tenantId={activeTenantId}
                draft={webhookDraft}
                announce={setStatusMsg}
                saved={async (id) => {
                  select(id)
                  await queryClient.invalidateQueries({
                    queryKey: subscriptionsKey,
                  })
                }}
              />
            )}
          </div>
        </TabPanel>
      </main>
      <ModalDialog
        open={!!deleting}
        title="Delete connector binding?"
        allowBackdropDismiss={false}
        onClose={() => {
          if (!deletingNow) reviewDeletion(null)
        }}
      >
        {deleting && (
          <div {...stylex.props(ui.formStack)}>
            <p>
              Delete <strong>{deleting.name}</strong> from{" "}
              <strong>{tenantName}</strong>? New tasks will stop. Work already
              submitted may finish. The stored secret stays in place.
            </p>
            <p>
              OpenMSP will remove the nodes and links reported only by this
              binding. Shared items keep the data from their other sources.
            </p>
            <div {...stylex.props(ui.mono)}>
              {deleting.connectorType} · v{String(deleting.version)} ·{" "}
              {deleting.id}
            </div>
            {deleteError && <InlineAlert tone="error" message={deleteError} />}
            <div {...stylex.props(ui.buttonRow)}>
              <Button
                data-autofocus
                disabled={deletingNow}
                onClick={() => reviewDeletion(null)}
              >
                Cancel
              </Button>
              <Button
                variant="danger"
                disabled={deletingNow}
                onClick={() => void change(deleting, "delete")}
              >
                {deletingNow ? "Deleting…" : "Confirm deletion"}
              </Button>
            </div>
          </div>
        )}
      </ModalDialog>
      {switchDialog}
    </div>
  )
}

function ClusterScope({ binding }: { binding: ConnectorBinding }) {
  const { scope } = readScope(
    binding.connectorType,
    binding.executionPlane === "CONTROL_PLANE" ? "CONTROL_PLANE" : "EDGE_MTLS",
    binding.configPayloadJson,
  )
  if (!scope)
    return (
      <p {...stylex.props(ui.error)}>
        Check the saved Kubernetes configuration before enabling remediation.
      </p>
    )
  return (
    <div {...stylex.props(ui.meta)}>
      Cluster · {scope.clusterName}
      <br />
      Namespaces ·{" "}
      {scope.namespaces.length
        ? scope.namespaces.join(", ")
        : "All accessible namespaces"}
    </div>
  )
}
