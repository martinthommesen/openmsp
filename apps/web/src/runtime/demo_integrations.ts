import { create } from "@bufbuild/protobuf"
import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import {
  ConnectorBindingSchema,
  HubSubscriptionSchema,
  PageRequestSchema,
  DEMO_IDS,
  newUuidV7,
  isUuid,
  type ApprovalRequestSummary,
  type ConnectorBinding,
  type HubSubscription,
  type WebhookDeliveryRecord,
  type ListWebhookDeliveriesRequest,
  type ConnectorService,
  type EventHubService,
} from "@openmsp/rpc-contracts"
import { demoEventPage, demoCursorPage, decodeCursor } from "./demo_pages"
import type { DemoCommand } from "./demo_commands"
import { canAdministerTenant, type OidcPersonaRole } from "./persona"
import {
  bindingSecretError,
  callbackError,
  readScope,
  secretError,
} from "./integration_config"
import { describeEvents, webhookEvents } from "./webhook_events"

function invalid(message: string): never {
  throw new ConnectError(message, Code.InvalidArgument)
}

function key(value: string) {
  if (!isUuid(value)) invalid("Provide a valid ID.")
  return value.trim().toLowerCase()
}

function priority(type: string) {
  if (/argocd|terraform|gitops/i.test(type)) return 95
  if (/otel|trace|discovery/i.test(type)) return 40
  if (/prometheus|cloudevents|observability/i.test(type)) return 80
  return 85
}

function validateBinding(b: ConnectorBinding) {
  const { tenantId, executionPlane: plane, connectorType: type } = b
  if (!b.name || !type) invalid("Enter a connector name and type.")
  if (plane !== "EDGE_MTLS" && plane !== "CONTROL_PLANE")
    invalid("Select an execution plane.")
  if (plane === "EDGE_MTLS" && !b.edgeZone) invalid("Specify the edge zone.")
  const cfg = readScope(type, plane, b.configPayloadJson)
  const problem =
    cfg.problem ||
    bindingSecretError(tenantId, plane, b.secretRefUri, !!cfg.local) ||
    secretError(tenantId, b.inboundHmacRef)
  if (problem) invalid(problem)
  if (!cfg.local && !b.secretRefUri) invalid("Specify a secret reference.")
}

function apiCode(text: string) {
  const code = text.trim().toUpperCase()
  if (!webhookEvents(code).length) invalid("Choose a supported TMF API.")
  return code
}

function deliveryPage(
  rows: WebhookDeliveryRecord[],
  subID: string,
  req: ListWebhookDeliveriesRequest,
) {
  const { page, status } = req
  if (
    !["", "pending", "delivered", "dead_letter"].includes(status) ||
    page?.offset
  )
    invalid("Choose a valid delivery status and use the returned page token.")
  const prefix = subID + ":" + status + ":"
  let before: bigint | undefined
  if (page?.pageToken) {
    const [token, ...extra] = decodeCursor(page.pageToken)
    const suffix = token?.slice(prefix.length) ?? ""
    if (
      !token?.startsWith(prefix) ||
      extra.length ||
      !/^[1-9]\d{0,18}$/.test(suffix) ||
      BigInt(suffix) > 9223372036854775807n
    )
      invalid("Invalid token for this subscription and status.")
    before = BigInt(suffix)
  }
  const matching = rows
    .filter(
      (row) =>
        row.subscriptionId === subID && (!status || row.status === status),
    )
    .reverse()
  const result = demoCursorPage(
    matching.filter((row) => before === undefined || row.id < before),
    matching.length,
    page?.pageSize
      ? page
      : create(PageRequestSchema, {
          pageSize: 50,
          includeTotalCount: page?.includeTotalCount ?? false,
        }),
    (row) => prefix + row.id,
  )
  return { deliveries: result.rows, page: result.page }
}

export function demoIntegrations(
  roleFor: (tenant: string) => OidcPersonaRole | undefined,
  command: DemoCommand,
) {
  const started = timestampFromMs(Date.now() - 3600000)
  const subscriptionID = "23a9df4b-1b4c-5f0d-8e1a-600000000101"
  const localConnectors: Array<ConnectorBinding> = [
    {
      $typeName: "openmsp.v1.ConnectorBinding",
      id: DEMO_IDS.connectorFjordBankArgo,
      tenantId: DEMO_IDS.tenantFjordBank,
      connectorType: "gitops.argocd",
      name: "FjordBank Prod Payments Edge ArgoCD",
      maxSourcePrio: 95,
      executionPlane: "EDGE_MTLS",
      edgeZone: "no-oslo-vpc-prod",
      secretRefUri: `edge-secret://argocd-token`,
      inboundHmacRef: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd-hmac`,
      configPayloadJson: '{"server":"https://argocd.internal.fjordbank.no"}',
      enabled: true,
      version: 1n,
      createdAt: started,
      updatedAt: started,
    },
    {
      $typeName: "openmsp.v1.ConnectorBinding",
      id: DEMO_IDS.connectorFjordBankProm,
      tenantId: DEMO_IDS.tenantFjordBank,
      connectorType: "observability.prometheus-alertmanager",
      name: "FjordBank Control Plane Alertmanager",
      maxSourcePrio: 80,
      executionPlane: "CONTROL_PLANE",
      edgeZone: "",
      secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/prom-bearer`,
      inboundHmacRef: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/prom-hmac`,
      configPayloadJson: '{"scrape_interval":"15s"}',
      enabled: true,
      version: 1n,
      createdAt: started,
      updatedAt: started,
    },
  ]
  const localHubSubs: Array<HubSubscription> = [
    {
      $typeName: "openmsp.v1.HubSubscription",
      id: subscriptionID,
      tenantId: DEMO_IDS.tenantFjordBank,
      tmfApiCode: "TMF621",
      callbackUrl: "https://siem.fjordbank.no/webhooks/tmf621",
      queryFilter: "eventType=io.openmsp.v1.work_item.upserted",
      active: true,
      createdAt: started,
    },
  ]
  const localDeliveries: Array<WebhookDeliveryRecord> = [
    {
      $typeName: "openmsp.v1.WebhookDeliveryRecord",
      id: 101n,
      subscriptionId: subscriptionID,
      jetstreamSeq: 18n,
      attemptCount: 1,
      status: "delivered",
      lastHttpStatus: 200,
    },
    {
      $typeName: "openmsp.v1.WebhookDeliveryRecord",
      id: 102n,
      subscriptionId: subscriptionID,
      jetstreamSeq: 19n,
      attemptCount: 5,
      status: "dead_letter",
      lastHttpStatus: 503,
    },
  ]

  function access(tenantId: string, write = false) {
    const role = roleFor(tenantId)
    if (
      !role ||
      role === "client_requester" ||
      role === "compliance_auditor" ||
      (write && !canAdministerTenant(role))
    )
      throw new ConnectError(
        "You cannot access these integrations.",
        Code.PermissionDenied,
      )
  }

  function hasCurrentBinding(apr: ApprovalRequestSummary) {
    return localConnectors.some(
      (b) =>
        b.tenantId === apr.tenantId &&
        b.id === apr.connectorBindingId &&
        b.enabled &&
        b.version === apr.connectorBindingVersion,
    )
  }

  function bindingIndex(req: {
    tenantId: string
    connectorBindingId: string
    expectedVersion?: bigint
  }) {
    const id = key(req.connectorBindingId)
    const index = localConnectors.findIndex(
      (b) => b.id === id && b.tenantId === req.tenantId,
    )
    if (req.expectedVersion !== undefined) {
      if (req.expectedVersion < 1n)
        invalid("Specify a positive binding version.")
      if (localConnectors[index]?.version !== req.expectedVersion)
        throw new ConnectError("Connector binding changed.", Code.Aborted)
    }
    if (index < 0)
      throw new ConnectError("Connector binding not found.", Code.NotFound)
    return index
  }

  function subscription(req: { tenantId: string; subscriptionId: string }) {
    const id = key(req.subscriptionId)
    const sub = localHubSubs.find(
      (s) => s.id === id && s.tenantId === req.tenantId,
    )
    if (!sub) throw new ConnectError("Subscription not found.", Code.NotFound)
    return sub
  }

  const connector = {
    async listConnectorBindings(req) {
      access(req.tenantId)
      const { rows, page } = await demoEventPage(
        localConnectors.filter((b) => b.tenantId === req.tenantId),
        req.page,
        (b) => b.createdAt,
      )
      return { bindings: rows, page }
    },
    getConnectorBinding(req) {
      access(req.tenantId)
      return { binding: localConnectors[bindingIndex(req)]! }
    },
    registerConnectorBinding(req) {
      access(req.tenantId, true)
      return command(req, () => {
        const now = timestampFromMs(Date.now())
        const binding = create(ConnectorBindingSchema, {
          id: newUuidV7(),
          tenantId: req.tenantId,
          connectorType: req.connectorType.trim(),
          name: req.name.trim(),
          maxSourcePrio: priority(req.connectorType),
          executionPlane: req.executionPlane.trim(),
          edgeZone:
            req.executionPlane.trim() === "CONTROL_PLANE"
              ? ""
              : req.edgeZone.trim(),
          secretRefUri: req.secretRefUri.trim(),
          inboundHmacRef: req.inboundHmacRef.trim(),
          configPayloadJson: req.configPayloadJson.trim() || "{}",
          enabled: true,
          version: 1n,
          createdAt: now,
          updatedAt: now,
        })
        validateBinding(binding)
        if (
          localConnectors.some(
            (b) =>
              b.tenantId === binding.tenantId &&
              b.connectorType === binding.connectorType &&
              b.name === binding.name,
          )
        )
          throw new ConnectError(
            "Choose a different name for this connector type.",
            Code.AlreadyExists,
          )
        localConnectors.push(binding)
        return { binding }
      })
    },
    updateConnectorBinding(req) {
      access(req.tenantId, true)
      return command(req, () => {
        const idx = bindingIndex(req)
        const prev = localConnectors[idx]!
        if (
          req.secretRefUri === undefined &&
          req.inboundHmacRef === undefined &&
          req.configPayloadJson === undefined &&
          req.enabled === undefined
        )
          invalid("Specify a binding change.")
        const binding = {
          ...prev,
          secretRefUri: req.secretRefUri?.trim() ?? prev.secretRefUri,
          inboundHmacRef: req.inboundHmacRef?.trim() ?? prev.inboundHmacRef,
          configPayloadJson:
            req.configPayloadJson?.trim() ?? prev.configPayloadJson,
          enabled: req.enabled ?? prev.enabled,
          version: prev.version + 1n,
          updatedAt: timestampFromMs(Date.now()),
        }
        validateBinding(binding)
        localConnectors[idx] = binding
        return { binding }
      })
    },
    deleteConnectorBinding(req) {
      access(req.tenantId, true)
      return command(req, () => {
        const [removed] = localConnectors.splice(bindingIndex(req), 1)
        return {
          auditSeal: {
            tenantId: req.tenantId,
            action: "connector.deleted",
            targetUri: "openmsp://connector/" + removed!.id,
          },
        }
      })
    },
  } satisfies ServiceImpl<typeof ConnectorService>

  const hub = {
    async listHubSubscriptions(req) {
      access(req.tenantId)
      const code = req.tmfApiCode.trim() && apiCode(req.tmfApiCode)
      const { rows, page } = await demoEventPage(
        localHubSubs.filter(
          (s) =>
            s.tenantId === req.tenantId && (!code || s.tmfApiCode === code),
        ),
        req.page,
        (s) => s.createdAt,
      )
      return { subscriptions: rows, page }
    },
    getHubSubscription(req) {
      access(req.tenantId)
      return { subscription: subscription(req) }
    },
    registerHubSubscription(req) {
      access(req.tenantId, true)
      return command(req, () => {
        const callbackUrl = req.callbackUrl.trim()
        if (!callbackUrl) invalid("Provide a callback URL.")
        const problem =
          callbackError(callbackUrl) ||
          secretError(req.tenantId, req.hmacSecretRefUri)
        if (problem) invalid(problem)
        const code = apiCode(req.tmfApiCode)
        if (!describeEvents(code, req.queryFilter))
          invalid(
            "Choose an event published by this API and provide a valid event filter.",
          )
        const sub = create(HubSubscriptionSchema, {
          id: newUuidV7(),
          tenantId: req.tenantId,
          tmfApiCode: code,
          callbackUrl,
          queryFilter: req.queryFilter,
          active: true,
          createdAt: timestampFromMs(Date.now()),
        })
        localHubSubs.push(sub)
        return { subscription: sub }
      })
    },
    unregisterHubSubscription(req) {
      access(req.tenantId, true)
      return command(req, () => {
        const sub = subscription(req)
        localHubSubs.splice(localHubSubs.indexOf(sub), 1)
        for (let i = localDeliveries.length - 1; i >= 0; i--)
          if (localDeliveries[i]!.subscriptionId === sub.id)
            localDeliveries.splice(i, 1)
        return {
          auditSeal: {
            tenantId: req.tenantId,
            action: "hub.unsubscribed",
            targetUri: "openmsp://hub/" + sub.id,
          },
        }
      })
    },
    listWebhookDeliveries(req) {
      access(req.tenantId)
      return deliveryPage(localDeliveries, subscription(req).id, req)
    },
    replayDeadLetterDeliveries(req) {
      access(req.tenantId, true)
      return command(req, () => {
        const sub = subscription(req)
        let requeuedCount = 0
        const nextAttemptAt = timestampFromMs(Date.now())
        for (const [i, d] of localDeliveries.entries()) {
          if (d.status === "dead_letter" && d.subscriptionId === sub.id) {
            localDeliveries[i] = {
              ...d,
              status: "pending",
              attemptCount: 0,
              lastHttpStatus: 0,
              nextAttemptAt,
            }
            requeuedCount++
          }
        }
        return { requeuedCount }
      })
    },
  } satisfies ServiceImpl<typeof EventHubService>
  return { connector, hub, hasCurrentBinding }
}
