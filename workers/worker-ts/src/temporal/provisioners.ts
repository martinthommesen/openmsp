import {
  ConnectorToolError,
  ConnectorUnconfiguredError,
  type ExecutionPlane,
  safeConnectorFetch,
  SecretVault,
  SsrfBlockedUrlError,
  validateOutboundEndpointUrl,
} from "@openmsp/connector-sdk"
import { callRpc, OpenMspRpc, RpcCallError } from "@openmsp/rpc-contracts"
import { ApplicationFailure } from "@temporalio/common"
import { Effect, Option, Redacted } from "effect"

import type {
  NormalizedOrderItemAction,
  ServiceOrderItemSpec,
  ServiceOrderPriorSnapshot,
  ServiceOrderProvisionerKind,
} from "./contracts.js"

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

export const REGISTERED_PROVISIONER_KINDS: ReadonlyArray<ServiceOrderProvisionerKind> =
  ["kubernetes", "gitops", "webhook", "inventory_ledger"] as const

export const isServiceOrderProvisionerKind = (
  value: string,
): value is ServiceOrderProvisionerKind =>
  (REGISTERED_PROVISIONER_KINDS as ReadonlyArray<string>).includes(value)

export const normalizeOrderItemAction = (
  rawAction: string,
): NormalizedOrderItemAction | "FAIL_PROVISION" => {
  const clean = rawAction.trim()
  const lower = clean.toLowerCase()
  if (lower === "fail_provision") {
    return "FAIL_PROVISION"
  }
  if (lower === "add" || lower === "order_item_action_add") {
    return "add"
  }
  if (lower === "modify" || lower === "order_item_action_modify") {
    return "modify"
  }
  if (lower === "delete" || lower === "order_item_action_delete") {
    return "delete"
  }
  if (
    lower === "nochange" ||
    lower === "no_change" ||
    lower === "no-change" ||
    lower === "order_item_action_no_change"
  ) {
    return "noChange"
  }
  throw ApplicationFailure.nonRetryable(
    `Unsupported TMF641 ServiceOrderItem orderAction "${rawAction}"`,
    "UnsupportedOrderAction",
  )
}

export const resolveProvisionerKind = (
  item: ServiceOrderItemSpec,
  characteristics: Readonly<Record<string, unknown>>,
): ServiceOrderProvisionerKind => {
  const explicit =
    typeof characteristics["provisioner"] === "string"
      ? characteristics["provisioner"].trim().toLowerCase()
      : ""
  if (explicit) {
    if (!isServiceOrderProvisionerKind(explicit)) {
      throw ApplicationFailure.nonRetryable(
        `Unregistered ServiceOrder provisioner "${explicit}" on item "${item.itemCode}"`,
        "UnregisteredServiceOrderProvisioner",
      )
    }
    return explicit
  }

  const bp = item.blueprintId.trim().toLowerCase()
  if (bp.startsWith("k8s.") || bp.startsWith("kubernetes.")) {
    return "kubernetes"
  }
  if (
    bp.startsWith("gitops.") ||
    bp.startsWith("argocd.") ||
    bp.startsWith("github.") ||
    bp.startsWith("gitlab.")
  ) {
    return "gitops"
  }
  if (bp.startsWith("webhook.") || bp.startsWith("http.")) {
    return "webhook"
  }
  return "inventory_ledger"
}

export interface ServiceOrderProvisionerContext {
  readonly tenantId: string
  readonly workItemId: string
  readonly childWorkflowId?: string
  readonly item: ServiceOrderItemSpec
  readonly normalizedAction: NormalizedOrderItemAction
  readonly targetUri: string
  readonly characteristics: Readonly<Record<string, unknown>>
  readonly connectorBindingId?: string
  readonly priorSnapshot?: ServiceOrderPriorSnapshot
  readonly reason?: string
  readonly allowLoopbackForLocalTest?: boolean
  readonly k8sConnectorEnabled?: boolean
}

export interface ServiceOrderProvisionerResult {
  readonly provisionerKind: ServiceOrderProvisionerKind
  readonly providerReference?: string
  readonly providerStateJson?: string
  readonly mergedAttributes: Readonly<Record<string, unknown>>
}

export interface ServiceOrderProvisioner {
  readonly kind: ServiceOrderProvisionerKind
  readonly execute: (
    ctx: ServiceOrderProvisionerContext,
  ) => Effect.Effect<
    ServiceOrderProvisionerResult,
    | Error
    | RpcCallError
    | ConnectorToolError
    | ConnectorUnconfiguredError
    | SsrfBlockedUrlError,
    OpenMspRpc | SecretVault
  >
  readonly compensate: (
    ctx: ServiceOrderProvisionerContext,
  ) => Effect.Effect<
    void,
    | Error
    | RpcCallError
    | ConnectorToolError
    | ConnectorUnconfiguredError
    | SsrfBlockedUrlError,
    OpenMspRpc | SecretVault
  >
}

export const parsePropertiesRecord = (
  rawJson: string | undefined,
): Record<string, unknown> => {
  if (!rawJson || !rawJson.trim()) {
    return {}
  }
  try {
    const parsed = JSON.parse(rawJson) as unknown
    return isRecord(parsed) ? { ...parsed } : {}
  } catch {
    return {}
  }
}

const buildMergedAttributes = (
  ctx: ServiceOrderProvisionerContext,
  extra?: Readonly<Record<string, unknown>>,
): Record<string, unknown> => {
  const priorAttrs =
    ctx.normalizedAction === "modify" && ctx.priorSnapshot
      ? parsePropertiesRecord(ctx.priorSnapshot.propertiesJson)
      : {}
  const baseDisplayName =
    (typeof ctx.characteristics["display_name"] === "string" &&
    ctx.characteristics["display_name"].trim() !== ""
      ? ctx.characteristics["display_name"].trim()
      : undefined) ??
    (ctx.normalizedAction === "modify" && ctx.priorSnapshot?.displayName
      ? ctx.priorSnapshot.displayName
      : `${ctx.item.itemCode} (${ctx.item.blueprintId})`)

  return {
    ...priorAttrs,
    ...ctx.characteristics,
    display_name: baseDisplayName,
    item_code: ctx.item.itemCode,
    order_action: ctx.normalizedAction,
    ...(ctx.childWorkflowId ? { temporal_child_wf_id: ctx.childWorkflowId } : {}),
    environment: String(
      ctx.characteristics["environment"] ?? priorAttrs["environment"] ?? "production",
    ),
    ...(extra ?? {}),
  }
}

const extractConfiguredBindingEndpoint = (
  rawJson: string | undefined,
): string | undefined => {
  const rec = parsePropertiesRecord(rawJson)
  const cand =
    rec["api_server_url"] ??
    rec["server"] ??
    rec["endpoint_url"] ??
    rec["webhook_url"] ??
    rec["url"]
  return typeof cand === "string" && cand.trim() !== "" ? cand.trim() : undefined
}

const resolveBindingEndpointAndHeaders = (
  ctx: ServiceOrderProvisionerContext,
  kind: ServiceOrderProvisionerKind,
  fallbackCharacteristicKey?: string,
) =>
  Effect.gen(function* () {
    const rpc = yield* OpenMspRpc
    const bindingOpt = ctx.connectorBindingId
      ? yield* callRpc("ConnectorService.GetConnectorBinding", (signal) =>
          rpc.connector.getConnectorBinding(
            {
              tenantId: ctx.tenantId,
              connectorBindingId: ctx.connectorBindingId!,
            },
            { signal },
          ),
        ).pipe(Effect.option)
      : Option.none()
    const binding = Option.isSome(bindingOpt) ? bindingOpt.value.binding : undefined
    if (binding && !binding.enabled) {
      return yield* Effect.fail(
        new ConnectorUnconfiguredError({
          connectorId: binding.id,
          toolName: `provisioner.${kind}`,
          message: `ConnectorBinding "${binding.id}" for "${kind}" provisioner is disabled`,
          retryable: false,
        }),
      )
    }

    const fromBinding = extractConfiguredBindingEndpoint(binding?.configPayloadJson)
    const fromChar =
      !fromBinding &&
      fallbackCharacteristicKey &&
      typeof ctx.characteristics[fallbackCharacteristicKey] === "string"
        ? (ctx.characteristics[fallbackCharacteristicKey] as string).trim()
        : undefined
    const endpoint = (fromBinding || fromChar || "").trim()
    if (!endpoint) {
      return yield* Effect.fail(
        new ConnectorUnconfiguredError({
          connectorId: binding?.id || ctx.connectorBindingId || `provisioner.${kind}`,
          toolName: `provisioner.${kind}`,
          message: `ServiceOrder provisioner "${kind}" has no configured endpoint (fail-closed)`,
          retryable: false,
        }),
      )
    }

    const plane: ExecutionPlane =
      binding?.executionPlane === "EDGE_MTLS" ? "EDGE_MTLS" : "CONTROL_PLANE"
    yield* validateOutboundEndpointUrl(endpoint, plane, {
      allowLoopbackForLocalTest: ctx.allowLoopbackForLocalTest === true,
    })

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    }
    const secretRef = binding?.secretRefUri?.trim() ?? ""
    if (secretRef) {
      const vault = yield* SecretVault
      const lease = yield* vault
        .leaseSecret(ctx.tenantId, secretRef, plane, {
          connectorBindingId: binding?.id || ctx.connectorBindingId || "",
        })
        .pipe(Effect.option)
      if (Option.isSome(lease)) {
        const secrets = Redacted.value(lease.value.value)
        const tok =
          secrets["token"] ??
          secrets["bearer_token"] ??
          secrets["api_key"] ??
          Object.values(secrets)[0]
        if (tok) {
          headers["Authorization"] = tok.includes(" ") ? tok : `Bearer ${tok}`
        }
      }
    }

    return {
      endpoint: endpoint.replace(/\/+$/, ""),
      plane,
      connectorId: binding?.id || ctx.connectorBindingId || `provisioner.${kind}`,
      headers,
    }
  })

const createInventoryLedgerProvisioner = (): ServiceOrderProvisioner => ({
  kind: "inventory_ledger",
  execute: (ctx) =>
    Effect.succeed({
      provisionerKind: "inventory_ledger",
      providerReference: `ledger:${ctx.targetUri}`,
      mergedAttributes: buildMergedAttributes(ctx, {
        provisioner: "inventory_ledger",
      }),
    }),
  compensate: (_ctx) => Effect.void,
})

const createWebhookProvisioner = (): ServiceOrderProvisioner => ({
  kind: "webhook",
  execute: (ctx) =>
    Effect.scoped(
      Effect.gen(function* () {
        if (ctx.normalizedAction === "noChange") {
          return {
            provisionerKind: "webhook" as const,
            providerReference: `webhook:noChange:${ctx.targetUri}`,
            mergedAttributes: buildMergedAttributes(ctx, { provisioner: "webhook" }),
          }
        }
        const { endpoint, plane, connectorId, headers } =
          yield* resolveBindingEndpointAndHeaders(ctx, "webhook", "webhook_url")
        const method =
          ctx.normalizedAction === "add"
            ? "POST"
            : ctx.normalizedAction === "modify"
              ? "PATCH"
              : "DELETE"
        const res = yield* safeConnectorFetch({
          url: endpoint,
          plane,
          connectorId,
          toolName: `provisioner.webhook.${ctx.normalizedAction}`,
          method,
          idempotent: false,
          headers: {
            ...headers,
            "X-OpenMSP-Idempotency-Key": `so-${ctx.workItemId}-${ctx.item.itemCode}-${ctx.normalizedAction}`,
          },
          body: JSON.stringify({
            action: ctx.normalizedAction,
            tenant_id: ctx.tenantId,
            work_item_id: ctx.workItemId,
            item_code: ctx.item.itemCode,
            blueprint_id: ctx.item.blueprintId,
            target_cfs_uri: ctx.targetUri,
            characteristics: ctx.characteristics,
            ...(ctx.priorSnapshot ? { prior_snapshot: ctx.priorSnapshot } : {}),
          }),
        })
        if (res.status < 200 || res.status >= 300) {
          return yield* Effect.fail(
            new ConnectorToolError({
              connectorId,
              toolName: `provisioner.webhook.${ctx.normalizedAction}`,
              message: `Webhook provisioner ${method} failed with HTTP ${res.status}`,
              retryable: res.status >= 500 || res.status === 429,
            }),
          )
        }
        return {
          provisionerKind: "webhook" as const,
          providerReference: `webhook:${endpoint}`,
          providerStateJson: res.bodyText || "{}",
          mergedAttributes: buildMergedAttributes(ctx, {
            provisioner: "webhook",
            provider_reference: endpoint,
          }),
        }
      }),
    ),
  compensate: (ctx) =>
    Effect.scoped(
      Effect.gen(function* () {
        if (ctx.normalizedAction === "noChange") {
          return
        }
        const { endpoint, plane, connectorId, headers } =
          yield* resolveBindingEndpointAndHeaders(ctx, "webhook", "webhook_url")
        const inverseAction =
          ctx.normalizedAction === "add"
            ? "delete"
            : ctx.normalizedAction === "modify"
              ? "modify"
              : "add"
        const method =
          inverseAction === "delete"
            ? "DELETE"
            : inverseAction === "modify"
              ? "PATCH"
              : "POST"
        const res = yield* safeConnectorFetch({
          url: endpoint,
          plane,
          connectorId,
          toolName: `provisioner.webhook.compensate.${ctx.normalizedAction}`,
          method,
          idempotent: true,
          headers: {
            ...headers,
            "X-OpenMSP-Idempotency-Key": `so-comp-${ctx.workItemId}-${ctx.item.itemCode}`,
          },
          body: JSON.stringify({
            action: inverseAction,
            compensating: true,
            original_action: ctx.normalizedAction,
            tenant_id: ctx.tenantId,
            work_item_id: ctx.workItemId,
            item_code: ctx.item.itemCode,
            target_cfs_uri: ctx.targetUri,
            reason: ctx.reason ?? "",
            ...(ctx.priorSnapshot ? { restore_snapshot: ctx.priorSnapshot } : {}),
          }),
        })
        if (res.status < 200 || res.status >= 300) {
          return yield* Effect.fail(
            new ConnectorToolError({
              connectorId,
              toolName: `provisioner.webhook.compensate.${ctx.normalizedAction}`,
              message: `Webhook compensation ${method} failed with HTTP ${res.status}`,
              retryable: res.status >= 500 || res.status === 429,
            }),
          )
        }
      }),
    ),
})

const createKubernetesProvisioner = (): ServiceOrderProvisioner => ({
  kind: "kubernetes",
  execute: (ctx) =>
    Effect.scoped(
      Effect.gen(function* () {
        if (ctx.k8sConnectorEnabled === false) {
          return yield* Effect.fail(
            new ConnectorUnconfiguredError({
              connectorId: ctx.connectorBindingId || "cloud.kubernetes",
              toolName: "provisioner.kubernetes",
              message:
                "Kubernetes connector is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)",
              retryable: false,
            }),
          )
        }
        if (ctx.normalizedAction === "noChange") {
          return {
            provisionerKind: "kubernetes" as const,
            providerReference: `k8s:noChange:${ctx.targetUri}`,
            mergedAttributes: buildMergedAttributes(ctx, {
              provisioner: "kubernetes",
            }),
          }
        }
        const { endpoint, plane, connectorId, headers } =
          yield* resolveBindingEndpointAndHeaders(ctx, "kubernetes", "api_server_url")
        const namespaceSlug =
          typeof ctx.characteristics["namespace_slug"] === "string" &&
          ctx.characteristics["namespace_slug"].trim() !== ""
            ? ctx.characteristics["namespace_slug"].trim()
            : ctx.item.itemCode.replace(/[^a-z0-9-]/gi, "-").toLowerCase()
        const method =
          ctx.normalizedAction === "add"
            ? "POST"
            : ctx.normalizedAction === "modify"
              ? "PATCH"
              : "DELETE"
        const path =
          ctx.normalizedAction === "add"
            ? "/api/v1/namespaces"
            : `/api/v1/namespaces/${encodeURIComponent(namespaceSlug)}`
        const res = yield* safeConnectorFetch({
          url: `${endpoint}${path}`,
          plane,
          connectorId,
          toolName: `provisioner.kubernetes.${ctx.normalizedAction}`,
          method,
          idempotent: false,
          headers: {
            ...headers,
            ...(method === "PATCH"
              ? { "Content-Type": "application/merge-patch+json" }
              : {}),
          },
          ...(method !== "DELETE"
            ? {
                body: JSON.stringify({
                  apiVersion: "v1",
                  kind: "Namespace",
                  metadata: {
                    name: namespaceSlug,
                    labels: {
                      "openmsp.io/tenant-id": ctx.tenantId,
                      "openmsp.io/item-code": ctx.item.itemCode,
                      "openmsp.io/environment": String(
                        ctx.characteristics["environment"] ?? "production",
                      ),
                    },
                  },
                }),
              }
            : {}),
        })
        if (res.status < 200 || res.status >= 300) {
          return yield* Effect.fail(
            new ConnectorToolError({
              connectorId,
              toolName: `provisioner.kubernetes.${ctx.normalizedAction}`,
              message: `Kubernetes provisioner ${method} ${path} failed with HTTP ${res.status}`,
              retryable: res.status >= 500 || res.status === 429,
            }),
          )
        }
        return {
          provisionerKind: "kubernetes" as const,
          providerReference: `k8s:namespace/${namespaceSlug}`,
          providerStateJson: res.bodyText || "{}",
          mergedAttributes: buildMergedAttributes(ctx, {
            provisioner: "kubernetes",
            namespace_slug: namespaceSlug,
          }),
        }
      }),
    ),
  compensate: (ctx) =>
    Effect.scoped(
      Effect.gen(function* () {
        if (ctx.normalizedAction === "noChange") {
          return
        }
        const { endpoint, plane, connectorId, headers } =
          yield* resolveBindingEndpointAndHeaders(ctx, "kubernetes", "api_server_url")
        const namespaceSlug =
          typeof ctx.characteristics["namespace_slug"] === "string" &&
          ctx.characteristics["namespace_slug"].trim() !== ""
            ? ctx.characteristics["namespace_slug"].trim()
            : ctx.item.itemCode.replace(/[^a-z0-9-]/gi, "-").toLowerCase()
        const priorAttrs = parsePropertiesRecord(ctx.priorSnapshot?.propertiesJson)
        if (ctx.normalizedAction === "add") {
          const res = yield* safeConnectorFetch({
            url: `${endpoint}/api/v1/namespaces/${encodeURIComponent(namespaceSlug)}`,
            plane,
            connectorId,
            toolName: "provisioner.kubernetes.compensate.add",
            method: "DELETE",
            idempotent: true,
            headers,
          })
          if (res.status !== 404 && (res.status < 200 || res.status >= 300)) {
            return yield* Effect.fail(
              new ConnectorToolError({
                connectorId,
                toolName: "provisioner.kubernetes.compensate.add",
                message: `Kubernetes compensation DELETE failed with HTTP ${res.status}`,
                retryable: res.status >= 500 || res.status === 429,
              }),
            )
          }
          return
        }

        // Inverse of modify -> PATCH prior state; inverse of delete -> POST recreate prior state
        const method = ctx.normalizedAction === "modify" ? "PATCH" : "POST"
        const path =
          ctx.normalizedAction === "modify"
            ? `/api/v1/namespaces/${encodeURIComponent(namespaceSlug)}`
            : "/api/v1/namespaces"
        const res = yield* safeConnectorFetch({
          url: `${endpoint}${path}`,
          plane,
          connectorId,
          toolName: `provisioner.kubernetes.compensate.${ctx.normalizedAction}`,
          method,
          idempotent: true,
          headers: {
            ...headers,
            ...(method === "PATCH"
              ? { "Content-Type": "application/merge-patch+json" }
              : {}),
          },
          body: JSON.stringify({
            apiVersion: "v1",
            kind: "Namespace",
            metadata: {
              name: namespaceSlug,
              labels: {
                "openmsp.io/tenant-id": ctx.tenantId,
                "openmsp.io/environment": String(
                  priorAttrs["environment"] ?? "production",
                ),
              },
            },
          }),
        })
        if (res.status < 200 || res.status >= 300) {
          return yield* Effect.fail(
            new ConnectorToolError({
              connectorId,
              toolName: `provisioner.kubernetes.compensate.${ctx.normalizedAction}`,
              message: `Kubernetes compensation ${method} ${path} failed with HTTP ${res.status}`,
              retryable: res.status >= 500 || res.status === 429,
            }),
          )
        }
      }),
    ),
})

const createGitOpsProvisioner = (): ServiceOrderProvisioner => ({
  kind: "gitops",
  execute: (ctx) =>
    Effect.scoped(
      Effect.gen(function* () {
        if (ctx.normalizedAction === "noChange") {
          return {
            provisionerKind: "gitops" as const,
            providerReference: `gitops:noChange:${ctx.targetUri}`,
            mergedAttributes: buildMergedAttributes(ctx, { provisioner: "gitops" }),
          }
        }
        const { endpoint, plane, connectorId, headers } =
          yield* resolveBindingEndpointAndHeaders(ctx, "gitops", "endpoint_url")
        const appName =
          typeof ctx.characteristics["application"] === "string" &&
          ctx.characteristics["application"].trim() !== ""
            ? ctx.characteristics["application"].trim()
            : ctx.item.itemCode
        const method =
          ctx.normalizedAction === "add"
            ? "POST"
            : ctx.normalizedAction === "modify"
              ? "PATCH"
              : "DELETE"
        const path =
          ctx.normalizedAction === "add"
            ? "/api/v1/applications"
            : `/api/v1/applications/${encodeURIComponent(appName)}`
        const res = yield* safeConnectorFetch({
          url: `${endpoint}${path}`,
          plane,
          connectorId,
          toolName: `provisioner.gitops.${ctx.normalizedAction}`,
          method,
          idempotent: false,
          headers,
          ...(method !== "DELETE"
            ? {
                body: JSON.stringify({
                  metadata: { name: appName },
                  spec: {
                    characteristics: ctx.characteristics,
                    targetCfsUri: ctx.targetUri,
                  },
                }),
              }
            : {}),
        })
        if (res.status < 200 || res.status >= 300) {
          return yield* Effect.fail(
            new ConnectorToolError({
              connectorId,
              toolName: `provisioner.gitops.${ctx.normalizedAction}`,
              message: `GitOps provisioner ${method} ${path} failed with HTTP ${res.status}`,
              retryable: res.status >= 500 || res.status === 429,
            }),
          )
        }
        return {
          provisionerKind: "gitops" as const,
          providerReference: `gitops:app/${appName}`,
          providerStateJson: res.bodyText || "{}",
          mergedAttributes: buildMergedAttributes(ctx, {
            provisioner: "gitops",
            application: appName,
          }),
        }
      }),
    ),
  compensate: (ctx) =>
    Effect.scoped(
      Effect.gen(function* () {
        if (ctx.normalizedAction === "noChange") {
          return
        }
        const { endpoint, plane, connectorId, headers } =
          yield* resolveBindingEndpointAndHeaders(ctx, "gitops", "endpoint_url")
        const appName =
          typeof ctx.characteristics["application"] === "string" &&
          ctx.characteristics["application"].trim() !== ""
            ? ctx.characteristics["application"].trim()
            : ctx.item.itemCode
        const priorAttrs = parsePropertiesRecord(ctx.priorSnapshot?.propertiesJson)
        if (ctx.normalizedAction === "add") {
          const res = yield* safeConnectorFetch({
            url: `${endpoint}/api/v1/applications/${encodeURIComponent(appName)}`,
            plane,
            connectorId,
            toolName: "provisioner.gitops.compensate.add",
            method: "DELETE",
            idempotent: true,
            headers,
          })
          if (res.status !== 404 && (res.status < 200 || res.status >= 300)) {
            return yield* Effect.fail(
              new ConnectorToolError({
                connectorId,
                toolName: "provisioner.gitops.compensate.add",
                message: `GitOps compensation DELETE failed with HTTP ${res.status}`,
                retryable: res.status >= 500 || res.status === 429,
              }),
            )
          }
          return
        }

        const method = ctx.normalizedAction === "modify" ? "PATCH" : "POST"
        const path =
          ctx.normalizedAction === "modify"
            ? `/api/v1/applications/${encodeURIComponent(appName)}`
            : "/api/v1/applications"
        const res = yield* safeConnectorFetch({
          url: `${endpoint}${path}`,
          plane,
          connectorId,
          toolName: `provisioner.gitops.compensate.${ctx.normalizedAction}`,
          method,
          idempotent: true,
          headers,
          body: JSON.stringify({
            metadata: { name: appName },
            spec: {
              characteristics: priorAttrs,
              targetCfsUri: ctx.targetUri,
            },
          }),
        })
        if (res.status < 200 || res.status >= 300) {
          return yield* Effect.fail(
            new ConnectorToolError({
              connectorId,
              toolName: `provisioner.gitops.compensate.${ctx.normalizedAction}`,
              message: `GitOps compensation ${method} ${path} failed with HTTP ${res.status}`,
              retryable: res.status >= 500 || res.status === 429,
            }),
          )
        }
      }),
    ),
})

export const createDefaultServiceOrderProvisioners = (
  overrides?: Partial<Record<ServiceOrderProvisionerKind, ServiceOrderProvisioner>>,
): ReadonlyMap<ServiceOrderProvisionerKind, ServiceOrderProvisioner> => {
  const map = new Map<ServiceOrderProvisionerKind, ServiceOrderProvisioner>([
    ["inventory_ledger", createInventoryLedgerProvisioner()],
    ["webhook", createWebhookProvisioner()],
    ["kubernetes", createKubernetesProvisioner()],
    ["gitops", createGitOpsProvisioner()],
  ])
  if (overrides) {
    for (const [k, v] of Object.entries(overrides)) {
      if (v && isServiceOrderProvisionerKind(k)) {
        map.set(k, v)
      }
    }
  }
  return map
}
