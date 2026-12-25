import type { ConnectorBinding } from "@openmsp/rpc-contracts"
import {
  ConnectorForm,
  SubscriptionForm,
  useRegistrationDraft,
} from "../components/IntegrationForms"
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
import {
  InventoryHeader,
  inventoryStyles,
  useIntegrationInventory,
} from "../components/IntegrationInventory"
import { LoadMore } from "../components/LoadMore"
import * as stylex from "@stylexjs/stylex"
import { useQueryClient } from "@tanstack/react-query"
import { useId, useRef, useState } from "react"

import { ui } from "../components/workspace.styles"
import {
  TabbedTenantWorkspace,
  WorkspaceHeading,
  type TenantTabProps,
  useTenantSwitch,
} from "../components/TenantWorkspace"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import { canAdministerTenant } from "../runtime/persona"
import { topologyScope } from "../runtime/topology"
import { isStaleReview, runWithResilientRpc } from "../runtime/openmsp_data"

type IntegrationsTab = "connectors" | "webhooks"
export function IntegrationsWorkspace() {
  return (
    <TabbedTenantWorkspace<IntegrationsTab>
      initialTab={"connectors"}
      editor={IntegrationsEditor}
    />
  )
}

function IntegrationsEditor(props: TenantTabProps<IntegrationsTab>) {
  const { activeTab, setActiveTab } = props
  const { activeTenantId } = props.scope
  const queryClient = useQueryClient()
  const { persona, authorizedTenants } = useShellContext()
  const tenantName =
    authorizedTenants.find((t) => t.id === activeTenantId)?.displayName ||
    activeTenantId
  const canManageIntegrations = canAdministerTenant(persona.role)

  const tabPrefix = useId()
  const [selection, select] = useState<string | null>(null)
  const connectorHeading = useRef<HTMLHeadingElement>(null)
  const subscriptionHeading = useRef<HTMLHeadingElement>(null)
  const list = useRef<HTMLOListElement>(null)
  const connectorRegistration = useId()
  const webhookRegistration = useId()
  const [deleting, reviewDeletion] = useState<ConnectorBinding | null>(null)
  const [deleteError, setDeleteError] = useState("")
  const commands = useCommandAttempts(activeTenantId)
  const deletingNow = !!deleting && commands.pending(deleting.id)
  const connectorDraft = useRegistrationDraft()
  const webhookDraft = useRegistrationDraft()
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

  const { connectors, subscriptions } = useIntegrationInventory(
    activeTenantId,
    activeTab,
  )
  const refreshBindings = async () => {
    await Promise.all([
      connectors.reload(),
      invalidateEffectiveCatalog(queryClient),
    ])
  }
  const soleSubscription =
    !subscriptions.query.hasNextPage && subscriptions.items.length === 1
      ? subscriptions.items[0]!.id
      : ""
  const currentBinding =
    deleting && connectors.items.find((b) => b.id === deleting.id)
  const changed = deleting && currentBinding?.version !== deleting.version

  async function change(
    binding: ConnectorBinding,
    action: "toggle" | "delete",
  ) {
    if (
      !activeTenantId ||
      !canManageIntegrations ||
      binding.tenantId !== activeTenantId ||
      connectors.stale ||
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
        const result = await commands.run(
          binding.id,
          target,
          async (body, signal) => {
            const { auditSeal } = await runWithResilientRpc(
              "ConnectorService.DeleteConnectorBinding",
              (c, s) => c.connector.deleteConnectorBinding(body, { signal: s }),
              signal,
            )
            if (
              auditSeal?.tenantId !== activeTenantId ||
              auditSeal.action !== "connector.deleted" ||
              auditSeal.targetUri !== "openmsp://connector/" + binding.id
            )
              throw new Error(
                "Deletion was not confirmed. Retry with the same binding or refresh the list.",
              )
            return auditSeal
          },
        )
        if (!result) return
        connectorDraft.removed(binding.id)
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
              next.version !== binding.version + 1n ||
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
      if (action === "delete" && document.activeElement === document.body)
        connectorHeading.current?.focus()
    } catch (err) {
      if (isStaleReview(err)) {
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
            },
            {
              id: "webhooks",
              label: "Webhooks",
            },
          ]}
        />

        <TabPanel idPrefix={tabPrefix} tabId="connectors" activeTab={activeTab}>
          <div {...stylex.props(ui.columns)}>
            <section {...stylex.props(ui.panel)}>
              <InventoryHeader
                title="Connector Bindings"
                noun="connectors"
                inventory={connectors}
                headingRef={connectorHeading}
                tenantId={activeTenantId}
                registrationId={
                  canManageIntegrations ? connectorRegistration : undefined
                }
              />
              {connectors.items.length > 0 && (
                <ol
                  ref={list}
                  role="list"
                  aria-label="Connector bindings"
                  {...stylex.props(inventoryStyles.list)}
                >
                  {connectors.items.map((b) => (
                    <li
                      key={b.id}
                      tabIndex={-1}
                      {...stylex.props(inventoryStyles.row)}
                    >
                      <div {...stylex.props(ui.rowBetween)}>
                        <h3 {...stylex.props(inventoryStyles.name)}>
                          {b.name}
                        </h3>
                        <div {...stylex.props(ui.buttonRow)}>
                          <StatusBadge tone={b.enabled ? "healthy" : "warning"}>
                            {b.enabled ? "Active" : "Paused"}
                          </StatusBadge>
                        </div>
                      </div>
                      <div {...stylex.props(ui.mono)}>
                        {b.connectorType} · v{String(b.version)}
                      </div>
                      <div {...stylex.props(ui.meta)}>
                        {b.executionPlane === "EDGE_MTLS"
                          ? "Edge worker · " + b.edgeZone
                          : "Control plane"}
                      </div>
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
                              commands.pending(b.id) || connectors.stale
                            }
                            aria-label={`${b.enabled ? "Pause Connector" : "Enable Connector"} ${b.name}`}
                            onClick={() => void change(b, "toggle")}
                          >
                            {b.enabled ? "Pause Connector" : "Enable Connector"}
                          </Button>
                          <Button
                            compact
                            disabled={
                              commands.pending(b.id) || connectors.stale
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
                    </li>
                  ))}
                </ol>
              )}
              <LoadMore
                query={connectors.query}
                count={connectors.items.length}
                noun="connectors"
                active={activeTab === "connectors"}
                focus={(index) =>
                  list.current?.querySelectorAll("li")[index]?.focus()
                }
              />
            </section>

            {canManageIntegrations && (
              <ConnectorForm
                headingId={connectorRegistration}
                tenantId={activeTenantId}
                draft={connectorDraft}
                announce={setStatusMsg}
                saved={async () => {
                  setBanner(null)
                  await refreshBindings()
                }}
              />
            )}
          </div>
        </TabPanel>

        <TabPanel idPrefix={tabPrefix} tabId="webhooks" activeTab={activeTab}>
          <div {...stylex.props(ui.columns)}>
            <section {...stylex.props(ui.panel)}>
              <InventoryHeader
                title="Webhook subscriptions"
                noun="subscriptions"
                inventory={subscriptions}
                headingRef={subscriptionHeading}
                tenantId={activeTenantId}
                registrationId={
                  canManageIntegrations ? webhookRegistration : undefined
                }
              />
              {subscriptions.items.length > 0 && (
                <WebhookDeliveries
                  tenantId={activeTenantId}
                  tenantName={tenantName}
                  active={activeTab === "webhooks"}
                  canManage={canManageIntegrations}
                  inventory={subscriptions}
                  selection={selection ?? soleSubscription}
                  onSelect={select}
                  onRemove={async (id) => {
                    webhookDraft.removed(id)
                    select("")
                    setBanner({
                      tone: "healthy",
                      message:
                        "Subscription removed. Its delivery history was deleted.",
                    })
                    await subscriptions.reload()
                    if (document.activeElement === document.body)
                      subscriptionHeading.current?.focus()
                  }}
                  announce={setStatusMsg}
                />
              )}
            </section>
            {canManageIntegrations && (
              <SubscriptionForm
                headingId={webhookRegistration}
                tenantId={activeTenantId}
                draft={webhookDraft}
                announce={setStatusMsg}
                saved={async (id) => {
                  setBanner(null)
                  select(id)
                  await subscriptions.reload()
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
            {(connectors.query.isRefetchError || changed) && (
              <InlineAlert
                tone="warning"
                message="Close this dialog and refresh the binding before deleting it."
              />
            )}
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
                disabled={deletingNow || !!changed || connectors.stale}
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
