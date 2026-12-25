import {
  parseBlueprintPayload,
  stringifyBlueprintPayload,
} from "@openmsp/blueprint-sdk"
import { create } from "@bufbuild/protobuf"
import {
  ConnectorHttpTransportConfig,
  safeConnectorFetch,
  SecretVault,
  validateOutboundEndpointUrl,
  resolveKubernetesClusterAccess,
} from "@openmsp/connector-sdk"
import {
  type AdvanceServiceOrderOperationResponse as State,
  type OpenMspRpc,
  type ServiceOrderReceipt,
  ServiceOrderReceiptSchema,
} from "@openmsp/rpc-contracts"
import { ApplicationFailure } from "@temporalio/common"
import { Effect, Redacted } from "effect"
import { requireControlPlaneBinding } from "./bindings.js"
import type { OrderRun } from "./contracts.js"
import { prepareKubernetesOrder } from "./order_kubernetes.js"
import { parsePropertiesRecord } from "./properties.js"

export type Checkpoint = (
  receipt: ServiceOrderReceipt,
) => Effect.Effect<void, Error, OpenMspRpc>
export type SendOrder = (
  state: State,
  checkpoint: Checkpoint,
) => Effect.Effect<ServiceOrderReceipt, Error, OpenMspRpc>
const invalid = (message: string) =>
  ApplicationFailure.nonRetryable(message, "OrderProviderUnavailable")

function webhook(run: OrderRun, endpoint: string, token: string): SendOrder {
  return (state) =>
    Effect.gen(function* () {
      const { item, tenantId, workItemId, compensate } = run
      const action = compensate
        ? item.orderAction === "add"
          ? "delete"
          : item.orderAction === "delete"
            ? "add"
            : "modify"
        : item.orderAction
      const operation = state.operationId + (compensate ? "-reverse" : "-apply")
      const grant = state.grant
      if (
        state.provisioner === "role_grant" &&
        (!grant?.requesterPseudonymId || !grant.expiresAt)
      )
        return yield* Effect.fail(invalid("Missing role recipient or expiry."))
      const prior = state.prior
      const originalReference = compensate
        ? state.receipt?.reference
        : prior?.receipt?.reference
      if ((compensate || action !== "add") && !originalReference?.trim())
        return yield* Effect.fail(
          invalid("Missing original webhook reference."),
        )
      const restore = compensate && action !== "delete"
      const raw = restore
        ? prior?.characteristicsJson
        : state.item?.serviceCharacteristicsJson
      if (!raw?.trim())
        return yield* Effect.fail(invalid("Missing order characteristics."))
      const requestBody = yield* Effect.try({
        try: () =>
          stringifyBlueprintPayload({
            operation_id: operation,
            action,
            tenant_id: tenantId,
            work_item_id: workItemId,
            item_code: item.itemCode,
            blueprint_id: item.blueprintId,
            target_cfs_uri: item.targetCfsUri,
            characteristics: parseBlueprintPayload(raw),
            ...(grant
              ? {
                  requester_pseudonym_id: grant.requesterPseudonymId,
                  expires_at: grant.expiresAt,
                }
              : {}),
            ...(originalReference ? { reference: originalReference } : {}),
            ...(compensate ? { reverses: state.operationId + "-apply" } : {}),
          }),
        catch: () => invalid("Invalid order characteristics."),
      })
      const response = yield* safeConnectorFetch({
        url: endpoint,
        plane: "CONTROL_PLANE",
        connectorId: state.connectorBindingId,
        toolName: "provisioner.webhook." + action,
        method:
          action === "add" ? "POST" : action === "delete" ? "DELETE" : "PATCH",
        maxRedirects: 0,
        idempotent: false,
        maxResponseBytes: 65536,
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer " + token,
          "X-OpenMSP-Idempotency-Key": operation,
        },
        body: requestBody,
      })
      const body = parsePropertiesRecord(response.bodyText)
      if (body["operation_id"] !== operation)
        return yield* Effect.fail(
          invalid("The webhook did not confirm this operation."),
        )
      if (
        !compensate &&
        response.status >= 400 &&
        response.status < 500 &&
        body["outcome"] === "rejected"
      )
        return create(ServiceOrderReceiptSchema, { rejected: true })
      const reference = body["reference"]
      if (
        response.status < 200 ||
        response.status >= 300 ||
        body["outcome"] !== "applied" ||
        typeof reference !== "string" ||
        !reference.trim() ||
        reference.length > 512
      )
        return yield* Effect.fail(
          invalid(
            "The webhook outcome is uncertain. Check the provider receipt.",
          ),
        )
      // A confirmed grant with a missing or mismatched expiry still needs
      // its receipt recorded so the parent can revoke it immediately.
      const partial =
        !compensate &&
        !!grant &&
        (body["expires_at"] !== grant.expiresAt ||
          body["requester_pseudonym_id"] !== grant.requesterPseudonymId)
      return create(ServiceOrderReceiptSchema, { reference, partial })
    })
}

export function prepareProvider(
  run: OrderRun,
  state: State,
  k8sEnabled: boolean,
) {
  return Effect.gen(function* () {
    const isWebhook =
      state.provisioner === "webhook" || state.provisioner === "role_grant"
    if (
      !isWebhook &&
      (!k8sEnabled || !["kubernetes", "gitops"].includes(state.provisioner))
    )
      return yield* Effect.fail(
        invalid("The catalog provisioner is not enabled."),
      )
    const { tenantId, agentExecutionId } = run
    const { connectorBindingId } = state
    const toolName = "provisioner." + state.provisioner
    const binding = yield* requireControlPlaneBinding(
      { tenantId, connectorBindingId, mcpToolName: toolName },
      (cb) =>
        cb.version === state.connectorBindingVersion &&
        cb.connectorType ===
          (isWebhook ? "catalog.webhook" : "cloud.kubernetes") &&
        !!cb.secretRefUri.trim(),
    )
    const config = parsePropertiesRecord(binding.configPayloadJson)
    const endpoint = config[isWebhook ? "endpoint_url" : "api_server_url"]
    if (typeof endpoint !== "string" || !endpoint.trim())
      return yield* Effect.fail(invalid("The order connector has no endpoint."))
    if (!isWebhook) {
      const send = yield* prepareKubernetesOrder(run, state, config)
      const access = yield* resolveKubernetesClusterAccess(
        {
          tenantId,
          agentExecutionId,
          connectorBindingId,
          secretRefUri: binding.secretRefUri,
          executionPlane: "CONTROL_PLANE",
          configuredEndpointUrl: endpoint,
          authMode: "kubeconfig_bearer_secret",
        },
        { toolName, requireAgentExecutionId: true },
      )
      return send(access)
    }
    const ambient = yield* Effect.serviceOption(ConnectorHttpTransportConfig)
    const local =
      ambient._tag === "Some" &&
      ambient.value.allowLoopbackForLocalTest === true
    yield* validateOutboundEndpointUrl(endpoint, "CONTROL_PLANE", {
      allowLoopbackForLocalTest: local,
    })
    if (!local && !endpoint.startsWith("https://"))
      return yield* Effect.fail(invalid("The order webhook requires HTTPS."))
    const vault = yield* SecretVault
    const lease = yield* vault.leaseSecret(
      tenantId,
      binding.secretRefUri,
      "CONTROL_PLANE",
      { agentExecutionId, connectorBindingId },
    )
    const token = Redacted.value(lease.value)["token"]?.trim()
    if (!token || /\s/.test(token))
      return yield* Effect.fail(invalid("A webhook bearer token is required."))
    return webhook(run, endpoint, token)
  })
}
