import { existsSync, readFileSync } from "node:fs"

import type { MessageInitShape } from "@bufbuild/protobuf"
import {
  AssertionKind,
  FreshnessPolicy,
  type GraphAssertionInputSchema,
  SidEntityLayer,
} from "@openmsp/rpc-contracts"
import { Effect, Either, Redacted, Schema, type Scope } from "effect"

import { ConnectorHttpTransportConfig, safeConnectorFetch } from "./http_pinned.js"
import {
  ConnectorToolError,
  defineConnector,
  defineMcpTool,
  type ExecutionPlane,
  KubernetesDiscoveryError,
  type KubernetesNamespaceDiscoveryReadSummary,
  resolvePinnedConnectorEndpointUrl,
  sanitizeCollisionSafeSidSegment,
  SecretResolutionError,
  SecretVault,
  type ToolExecutionContext,
  validateOutboundEndpointUrl,
} from "./index.js"

const K8S_NAME_PATTERN = /^[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?$/
const K8S_NAMESPACE_PATTERN = /^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$/
const RESOURCE_VERSION_PATTERN = /^[0-9A-Za-z._:-]{1,64}$/

const DEFAULT_SA_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"
const DEFAULT_SA_CA_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
const SYSTEM_NAMESPACES = new Set([
  "kube-system",
  "kube-public",
  "kube-node-lease",
])
const CONTROLLER_OWNER_KINDS = new Set([
  "ReplicaSet",
  "StatefulSet",
  "DaemonSet",
])

const FORBIDDEN_K8S_PATH_SEGMENTS = [
  "/secrets",
  "/tokenreviews",
  "/subjectaccessreviews",
  "/selfsubjectrulesreviews",
  "/certificatesigningrequests",
  "/clusterroles",
  "/clusterrolebindings",
  "/roles",
  "/rolebindings",
  "/exec",
  "/attach",
  "/portforward",
  "/ephemeralcontainers",
  "/proxy",
] as const

const isProtectedMutationNamespace = (ns: string): boolean => {
  const clean = ns.trim().toLowerCase()
  if (SYSTEM_NAMESPACES.has(clean) || clean === "openmsp") {
    return true
  }
  const configuredProtected = (
    process.env["OPENMSP_K8S_PROTECTED_NAMESPACE"] ?? ""
  )
    .trim()
    .toLowerCase()
  return configuredProtected !== "" && clean === configuredProtected
}

export const assertAllowedKubernetesApiPath = (
  connectorId: string,
  toolName: string,
  apiPath: string,
  options?: { readonly method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" },
): Effect.Effect<string, ConnectorToolError> =>
  Effect.suspend(() => {
    const clean = apiPath.trim()
    if (
      !clean.startsWith("/") ||
      clean.includes("\\") ||
      clean.includes("#") ||
      clean.includes("\r") ||
      clean.includes("\n")
    ) {
      return Effect.fail(
        new ConnectorToolError({
          connectorId,
          toolName,
          message: `Disallowed Kubernetes API path "${apiPath}"`,
          retryable: false,
        }),
      )
    }
    const qParts = clean.split("?")
    if (qParts.length > 2) {
      return Effect.fail(
        new ConnectorToolError({
          connectorId,
          toolName,
          message: `Malformed Kubernetes API query string in "${apiPath}"`,
          retryable: false,
        }),
      )
    }
    const rawPath = qParts[0] ?? ""
    if (
      rawPath.includes("..") ||
      rawPath.includes("//") ||
      rawPath.includes("%")
    ) {
      return Effect.fail(
        new ConnectorToolError({
          connectorId,
          toolName,
          message: `Disallowed Kubernetes API path "${apiPath}"`,
          retryable: false,
        }),
      )
    }
    if (qParts[1] !== undefined && qParts[1].length > 0) {
      const allowedQueryKeys = new Set([
        "labelSelector",
        "tailLines",
        "limitBytes",
        "gracePeriodSeconds",
        "container",
        "limit",
      ])
      const qp = new URLSearchParams(qParts[1])
      for (const k of qp.keys()) {
        if (!allowedQueryKeys.has(k)) {
          return Effect.fail(
            new ConnectorToolError({
              connectorId,
              toolName,
              message: `Disallowed Kubernetes API query parameter "${k}" in "${apiPath}"`,
              retryable: false,
            }),
          )
        }
      }
    }
    if (rawPath !== rawPath.toLowerCase()) {
      return Effect.fail(
        new ConnectorToolError({
          connectorId,
          toolName,
          message: `Kubernetes API resource paths must be canonical lowercase ("${rawPath}")`,
          retryable: false,
        }),
      )
    }
    const segments = rawPath.slice(1).split("/")
    if (segments.some((seg) => seg === "" || seg === "." || seg === "..")) {
      return Effect.fail(
        new ConnectorToolError({
          connectorId,
          toolName,
          message: `Disallowed dot or empty segment in Kubernetes API path "${apiPath}"`,
          retryable: false,
        }),
      )
    }

    for (const forbidden of FORBIDDEN_K8S_PATH_SEGMENTS) {
      if (
        rawPath === forbidden ||
        rawPath.endsWith(forbidden) ||
        rawPath.includes(`${forbidden}/`)
      ) {
        return Effect.fail(
          new ConnectorToolError({
            connectorId,
            toolName,
            message: `Kubernetes security policy blocks access to "${forbidden}" endpoints`,
            retryable: false,
          }),
        )
      }
    }

    const nsSeg = "[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"
    const nameSeg = "[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?"
    const coreMatch = new RegExp(
      `^/api/v1/namespaces/(${nsSeg})/(pods|services|events)(?:/(${nameSeg})(?:(/log))?)?$`,
    ).exec(rawPath)
    const appsMatch = new RegExp(
      `^/apis/apps/v1/namespaces/(${nsSeg})/(deployments|statefulsets|daemonsets|replicasets)(?:/(${nameSeg})(?:(/scale))?)?$`,
    ).exec(rawPath)
    const ingressMatch = new RegExp(
      `^/apis/networking\\.k8s\\.io/v1/namespaces/(${nsSeg})/ingresses(?:/(${nameSeg}))?$`,
    ).exec(rawPath)
    const gwMatch = new RegExp(
      `^/apis/gateway\\.networking\\.k8s\\.io/v1/namespaces/(${nsSeg})/httproutes(?:/(${nameSeg}))?$`,
    ).exec(rawPath)

    const isNamespacesList = rawPath === "/api/v1/namespaces"
    const coreSubresourceOk =
      !coreMatch || !coreMatch[4] || coreMatch[2] === "pods"
    const appsSubresourceOk =
      !appsMatch ||
      !appsMatch[4] ||
      appsMatch[2] === "deployments" ||
      appsMatch[2] === "statefulsets"

    if (
      (!isNamespacesList && !coreMatch && !appsMatch && !ingressMatch && !gwMatch) ||
      !coreSubresourceOk ||
      !appsSubresourceOk
    ) {
      return Effect.fail(
        new ConnectorToolError({
          connectorId,
          toolName,
          message: `Kubernetes API path "${rawPath}" is outside the OpenMSP typed workload allowlist`,
          retryable: false,
        }),
      )
    }

    const extractedNs =
      coreMatch?.[1] ?? appsMatch?.[1] ?? ingressMatch?.[1] ?? gwMatch?.[1]
    const method = (options?.method ?? "GET").toUpperCase()
    if (method !== "GET") {
      if (!extractedNs || isProtectedMutationNamespace(extractedNs)) {
        return Effect.fail(
          new ConnectorToolError({
            connectorId,
            toolName,
            message: `Kubernetes mutations in protected or system namespace "${extractedNs ?? "cluster"}" are strictly forbidden`,
            retryable: false,
          }),
        )
      }
    }

    return Effect.succeed(clean)
  })

export interface ResolvedKubernetesAccess {
  readonly baseUrl: string
  readonly origin: string
  readonly basePathname: string
  readonly bearerToken: string
  readonly tlsCaPem?: string
  readonly allowLoopback: boolean
}

const resolveInClusterApiUrl = (): string => {
  const host = (process.env["KUBERNETES_SERVICE_HOST"] ?? "").trim()
  const port = (process.env["KUBERNETES_SERVICE_PORT"] ?? "443").trim()
  if (host !== "") {
    const formattedHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host
    return `https://${formattedHost}:${port}`
  }
  return "https://kubernetes.default.svc"
}

const validateKubernetesBaseApiUrl = (params: {
  readonly connectorId: string
  readonly toolName: string
  readonly rawBaseUrl: string
  readonly allowLoopback: boolean
}): Effect.Effect<
  { readonly cleanBaseUrl: string; readonly origin: string; readonly basePathname: string },
  ConnectorToolError
> =>
  Effect.suspend(() => {
    let parsed: URL
    try {
      parsed = new URL(params.rawBaseUrl.trim())
    } catch {
      return Effect.fail(
        new ConnectorToolError({
          connectorId: params.connectorId,
          toolName: params.toolName,
          message: `Invalid Kubernetes API server URL "${params.rawBaseUrl}"`,
          retryable: false,
        }),
      )
    }
    if (
      parsed.search !== "" ||
      parsed.hash !== "" ||
      parsed.username !== "" ||
      parsed.password !== ""
    ) {
      return Effect.fail(
        new ConnectorToolError({
          connectorId: params.connectorId,
          toolName: params.toolName,
          message:
            "Kubernetes API server base URL must not contain query parameters, URL fragments, or userinfo",
          retryable: false,
        }),
      )
    }
    const isAllowedScheme =
      parsed.protocol === "https:" ||
      (params.allowLoopback && parsed.protocol === "http:")
    if (!isAllowedScheme) {
      return Effect.fail(
        new ConnectorToolError({
          connectorId: params.connectorId,
          toolName: params.toolName,
          message: `Kubernetes API server URL must use https:// (got "${parsed.protocol}")`,
          retryable: false,
        }),
      )
    }
    const rawPathname = parsed.pathname.replace(/\/+$/, "")
    if (
      rawPathname !== "" &&
      !/^\/k8s\/clusters\/[a-zA-Z0-9._-]+$/.test(rawPathname)
    ) {
      return Effect.fail(
        new ConnectorToolError({
          connectorId: params.connectorId,
          toolName: params.toolName,
          message: `Kubernetes API server base URL contains disallowed subpath "${rawPathname}"`,
          retryable: false,
        }),
      )
    }
    return Effect.succeed({
      cleanBaseUrl: `${parsed.origin}${rawPathname}`,
      origin: parsed.origin,
      basePathname: rawPathname,
    })
  })

export const resolveKubernetesClusterAccess = (
  ctx: ToolExecutionContext,
  options: {
    readonly toolName: string
    readonly explicitEndpointUrl?: string | undefined
    readonly authMode?: "in_cluster_service_account" | "kubeconfig_bearer_secret" | undefined
    readonly requireAgentExecutionId?: boolean | undefined
  },
): Effect.Effect<
  ResolvedKubernetesAccess,
  ConnectorToolError | SecretResolutionError,
  SecretVault | Scope.Scope
> =>
  Effect.gen(function* () {
    const ambientOpt = yield* Effect.serviceOption(ConnectorHttpTransportConfig)
    const ambient = ambientOpt._tag === "Some" ? ambientOpt.value : undefined
    const allowLoopback = ambient?.allowLoopbackForLocalTest === true

    const hasSecretRef = Boolean(ctx.secretRefUri && ctx.secretRefUri.trim() !== "")
    const effectiveMode: "in_cluster_service_account" | "kubeconfig_bearer_secret" =
      options.authMode ?? ctx.authMode ?? "kubeconfig_bearer_secret"

    if (effectiveMode === "in_cluster_service_account") {
      // Security invariant 1: multi-tenant CONTROL_PLANE workers MUST NEVER read their own pod's
      // Kubernetes ServiceAccount token on behalf of a tenant ConnectorBinding!
      if (ctx.executionPlane !== "EDGE_MTLS") {
        return yield* Effect.fail(
          new SecretResolutionError({
            secretRefUri: "in_cluster_service_account",
            reason:
              "in_cluster_service_account authentication is restricted strictly to EDGE_MTLS workers; CONTROL_PLANE bindings must supply an explicit secret_ref_uri",
          }),
        )
      }
      // Security invariant 2: Edge workers must explicitly opt in via OPENMSP_EDGE_IN_CLUSTER_K8S_ENABLED=true!
      if (process.env["OPENMSP_EDGE_IN_CLUSTER_K8S_ENABLED"] !== "true") {
        return yield* Effect.fail(
          new SecretResolutionError({
            secretRefUri: "in_cluster_service_account",
            reason:
              "in_cluster_service_account is disabled on this Edge worker (set OPENMSP_EDGE_IN_CLUSTER_K8S_ENABLED=true to enable local cluster access)",
          }),
        )
      }
      const inClusterRaw = (
        allowLoopback && ambient?.inClusterApiUrlForLocalTest
          ? ambient.inClusterApiUrlForLocalTest
          : resolveInClusterApiUrl()
      ).replace(/\/+$/, "")

      const validatedInCluster = yield* validateKubernetesBaseApiUrl({
        connectorId: ctx.connectorBindingId,
        toolName: options.toolName,
        rawBaseUrl: inClusterRaw,
        allowLoopback,
      })

      // Security invariant 3: in_cluster_service_account is strictly pinned to the local in-cluster
      // API server; any external configuredEndpointUrl / explicitEndpointUrl is rejected so the pod's
      // projected ServiceAccount JWT can NEVER be exfiltrated to an external host!
      for (const candidate of [ctx.configuredEndpointUrl, options.explicitEndpointUrl]) {
        const trimmed = candidate?.trim()
        if (trimmed) {
          const checkedCandidate = yield* validateKubernetesBaseApiUrl({
            connectorId: ctx.connectorBindingId,
            toolName: options.toolName,
            rawBaseUrl: trimmed,
            allowLoopback,
          })
          if (checkedCandidate.cleanBaseUrl !== validatedInCluster.cleanBaseUrl) {
            return yield* Effect.fail(
              new ConnectorToolError({
                connectorId: ctx.connectorBindingId,
                toolName: options.toolName,
                message: `in_cluster_service_account is locked to local cluster API "${validatedInCluster.cleanBaseUrl}" and forbids external api_server_url "${trimmed}"`,
                retryable: false,
              }),
            )
          }
        }
      }

      yield* validateOutboundEndpointUrl(
        validatedInCluster.cleanBaseUrl,
        ctx.executionPlane,
        { allowLoopbackForLocalTest: allowLoopback },
      ).pipe(
        Effect.mapError(
          (err) =>
            new ConnectorToolError({
              connectorId: ctx.connectorBindingId,
              toolName: options.toolName,
              message: err.reason || err.message,
              retryable: false,
            }),
        ),
      )

      const tokenPath =
        allowLoopback && ambient?.serviceAccountTokenFileForLocalTest
          ? ambient.serviceAccountTokenFileForLocalTest
          : DEFAULT_SA_TOKEN_PATH
      const caPath =
        allowLoopback && ambient?.serviceAccountCaFileForLocalTest
          ? ambient.serviceAccountCaFileForLocalTest
          : DEFAULT_SA_CA_PATH

      if (!existsSync(tokenPath)) {
        return yield* Effect.fail(
          new SecretResolutionError({
            secretRefUri: tokenPath,
            reason: `Kubernetes ServiceAccount token file not found at "${tokenPath}"`,
          }),
        )
      }
      const bearerToken = readFileSync(tokenPath, "utf8").trim()
      if (!bearerToken) {
        return yield* Effect.fail(
          new SecretResolutionError({
            secretRefUri: tokenPath,
            reason: "Kubernetes ServiceAccount token file is empty",
          }),
        )
      }
      const tlsCaPem = existsSync(caPath) ? readFileSync(caPath, "utf8") : undefined
      return {
        baseUrl: validatedInCluster.cleanBaseUrl,
        origin: validatedInCluster.origin,
        basePathname: validatedInCluster.basePathname,
        bearerToken,
        ...(tlsCaPem ? { tlsCaPem } : {}),
        allowLoopback,
      }
    }

    const pinnedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
      ctx,
      options.explicitEndpointUrl,
      options.toolName,
    ).pipe(
      Effect.mapError((err) =>
        err instanceof ConnectorToolError
          ? err
          : new ConnectorToolError({
              connectorId: ctx.connectorBindingId,
              toolName: options.toolName,
              message: err.reason || err.message,
              retryable: false,
            }),
      ),
    )

    if (!pinnedEndpoint) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: ctx.connectorBindingId,
          toolName: options.toolName,
          message: "Kubernetes connector requires api_server_url / endpoint_url in binding config",
          retryable: false,
        }),
      )
    }

    const validatedBase = yield* validateKubernetesBaseApiUrl({
      connectorId: ctx.connectorBindingId,
      toolName: options.toolName,
      rawBaseUrl: pinnedEndpoint,
      allowLoopback,
    })

    yield* validateOutboundEndpointUrl(validatedBase.cleanBaseUrl, ctx.executionPlane, {
      allowLoopbackForLocalTest: allowLoopback,
    }).pipe(
      Effect.mapError(
        (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: options.toolName,
            message: err.reason || err.message,
            retryable: false,
          }),
      ),
    )

    if (!hasSecretRef) {
      return yield* Effect.fail(
        new SecretResolutionError({
          secretRefUri: "missing",
          reason:
            "Kubernetes kubeconfig_bearer_secret mode requires a non-empty secret_ref_uri (or explicit auth_mode: \"in_cluster_service_account\" on EDGE_MTLS)",
        }),
      )
    }

    const agentExecutionId = (ctx.agentExecutionId ?? "").trim()
    const requireExecId =
      options.requireAgentExecutionId ?? options.toolName === "k8s.discoverTopology"
    if (ctx.executionPlane === "CONTROL_PLANE" && requireExecId && !agentExecutionId) {
      return yield* Effect.fail(
        new SecretResolutionError({
          secretRefUri: ctx.secretRefUri,
          reason:
            "Control-plane Kubernetes secret lease requires a non-empty agentExecutionId",
        }),
      )
    }

    const vault = yield* SecretVault
    const lease = yield* vault.leaseSecret(
      ctx.tenantId,
      ctx.secretRefUri,
      ctx.executionPlane,
      {
        connectorBindingId: ctx.connectorBindingId,
        ...(agentExecutionId ? { agentExecutionId } : {}),
      },
    )
    const secrets = { ...Redacted.value(lease.value) }

    const bearerToken = (
      secrets["token"] ??
      secrets["bearer_token"] ??
      secrets["service_account_token"] ??
      ""
    ).trim()
    if (!bearerToken) {
      return yield* Effect.fail(
        new SecretResolutionError({
          secretRefUri: ctx.secretRefUri,
          reason: "Kubernetes secret bundle must contain a non-empty 'token' or 'bearer_token'",
        }),
      )
    }
    const tlsCaPem = secrets["ca_pem"] ?? secrets["ca.crt"]
    return {
      baseUrl: validatedBase.cleanBaseUrl,
      origin: validatedBase.origin,
      basePathname: validatedBase.basePathname,
      bearerToken,
      ...(tlsCaPem ? { tlsCaPem } : {}),
      allowLoopback,
    }
  })

const buildVerifiedKubernetesRequestUrl = (params: {
  readonly access: ResolvedKubernetesAccess
  readonly connectorId: string
  readonly toolName: string
  readonly method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
  readonly apiPath: string
}): Effect.Effect<{ readonly safePath: string; readonly fullUrl: string }, ConnectorToolError> =>
  Effect.gen(function* () {
    const safePath = yield* assertAllowedKubernetesApiPath(
      params.connectorId,
      params.toolName,
      params.apiPath,
      { method: params.method },
    )
    let parsedFull: URL
    try {
      parsedFull = new URL(`${params.access.baseUrl}${safePath}`)
    } catch {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.connectorId,
          toolName: params.toolName,
          message: `Failed to construct Kubernetes request URL for "${safePath}"`,
          retryable: false,
        }),
      )
    }
    if (
      parsedFull.origin !== params.access.origin ||
      parsedFull.hash !== "" ||
      !parsedFull.pathname.startsWith(`${params.access.basePathname}/`)
    ) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.connectorId,
          toolName: params.toolName,
          message: `Resolved Kubernetes URL escaped pinned base path "${params.access.baseUrl}"`,
          retryable: false,
        }),
      )
    }
    const strippedApiPath = `${parsedFull.pathname.slice(params.access.basePathname.length)}${parsedFull.search}`
    yield* assertAllowedKubernetesApiPath(
      params.connectorId,
      params.toolName,
      strippedApiPath,
      { method: params.method },
    )
    return {
      safePath,
      fullUrl: parsedFull.toString(),
    }
  })

const k8sRequestJson = <T>(params: {
  readonly access: ResolvedKubernetesAccess
  readonly plane: ExecutionPlane
  readonly connectorId: string
  readonly toolName: string
  readonly method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
  readonly apiPath: string
  readonly contentType?: string
  readonly body?: string
}): Effect.Effect<T, ConnectorToolError> =>
  Effect.gen(function* () {
    const verified = yield* buildVerifiedKubernetesRequestUrl({
      access: params.access,
      connectorId: params.connectorId,
      toolName: params.toolName,
      method: params.method,
      apiPath: params.apiPath,
    })
    const headers: Record<string, string> = {
      Authorization: `Bearer ${params.access.bearerToken}`,
      Accept: "application/json",
      ...(params.contentType ? { "Content-Type": params.contentType } : {}),
    }
    const res = yield* safeConnectorFetch({
      url: verified.fullUrl,
      plane: params.plane,
      connectorId: params.connectorId,
      toolName: params.toolName,
      method: params.method,
      idempotent: params.method === "GET",
      headers,
      ...(params.body !== undefined ? { body: params.body } : {}),
      ...(params.access.tlsCaPem ? { tlsCaPem: params.access.tlsCaPem } : {}),
      allowLoopbackForLocalTest: params.access.allowLoopback,
      maxRedirects: 0,
      timeoutMs: 10_000,
    }).pipe(
      Effect.mapError((err) =>
        err instanceof ConnectorToolError
          ? err
          : new ConnectorToolError({
              connectorId: params.connectorId,
              toolName: params.toolName,
              message: err.reason || err.message,
              retryable: false,
            }),
      ),
    )
    if (res.status < 200 || res.status >= 300) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.connectorId,
          toolName: params.toolName,
          message: `Kubernetes ${params.method} ${verified.safePath} failed with HTTP ${res.status}: ${res.bodyText.slice(0, 240)}`,
          retryable: res.status >= 500 || res.status === 429,
        }),
      )
    }
    return yield* Effect.try({
      try: () => {
        const parsed = JSON.parse(res.bodyText || "{}") as unknown
        if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
          throw new Error("Expected JSON object")
        }
        return parsed as T
      },
      catch: (err) =>
        new ConnectorToolError({
          connectorId: params.connectorId,
          toolName: params.toolName,
          message: `Malformed Kubernetes JSON response from ${verified.safePath}: ${err instanceof Error ? err.message : String(err)}`,
          retryable: false,
        }),
    })
  })

const workloadPlural = (
  kind: "Deployment" | "StatefulSet" | "DaemonSet",
): "deployments" | "statefulsets" | "daemonsets" => {
  switch (kind) {
    case "Deployment":
      return "deployments"
    case "StatefulSet":
      return "statefulsets"
    case "DaemonSet":
      return "daemonsets"
  }
}

const workloadSidPrefix = (
  kind: "Deployment" | "StatefulSet" | "DaemonSet",
): "deploy" | "sts" | "ds" => {
  switch (kind) {
    case "Deployment":
      return "deploy"
    case "StatefulSet":
      return "sts"
    case "DaemonSet":
      return "ds"
  }
}

export const sanitizeKubernetesSidSegment = (s: string): string =>
  sanitizeCollisionSafeSidSegment(s, 64)

const sanitizeSidSegment = sanitizeKubernetesSidSegment

const verifyWorkloadSidBinding = (params: {
  readonly connectorId: string
  readonly toolName: string
  readonly targetSidUri: string
  readonly namespace: string
  readonly kind: "Deployment" | "StatefulSet" | "DaemonSet"
  readonly name: string
}): Effect.Effect<void, ConnectorToolError> =>
  Effect.suspend(() => {
    const m = /^sid:resource:k8s:([a-zA-Z0-9._-]+):([a-z0-9-]+)\/(deploy|sts|ds)\/([a-zA-Z0-9._-]+)$/.exec(
      params.targetSidUri.trim(),
    )
    const expectedPrefix = workloadSidPrefix(params.kind)
    const expectedName = sanitizeSidSegment(params.name)
    const matchesName = m?.[4] === expectedName || m?.[4] === params.name
    if (!m || m[2] !== params.namespace || m[3] !== expectedPrefix || !matchesName) {
      return Effect.fail(
        new ConnectorToolError({
          connectorId: params.connectorId,
          toolName: params.toolName,
          message: `target_sid_uri "${params.targetSidUri}" does not match Kubernetes workload "${params.namespace}/${expectedPrefix}/${expectedName}"`,
          retryable: false,
        }),
      )
    }
    return Effect.void
  })

const verifyPodSidBinding = (params: {
  readonly connectorId: string
  readonly toolName: string
  readonly targetSidUri: string
  readonly namespace: string
  readonly podName: string
}): Effect.Effect<
  { readonly workloadPrefix?: "deploy" | "sts" | "ds"; readonly workloadName?: string },
  ConnectorToolError
> =>
  Effect.suspend(() => {
    const trimmed = params.targetSidUri.trim()
    const wlMatch = /^sid:resource:k8s:([a-zA-Z0-9._-]+):([a-z0-9-]+)\/(deploy|sts|ds)\/([a-zA-Z0-9._-]+)$/.exec(
      trimmed,
    )
    if (wlMatch && wlMatch[2] === params.namespace && wlMatch[3] && wlMatch[4]) {
      return Effect.succeed({
        workloadPrefix: wlMatch[3] as "deploy" | "sts" | "ds",
        workloadName: wlMatch[4],
      })
    }
    const podMatch = /^sid:resource:k8s:([a-zA-Z0-9._-]+):([a-z0-9-]+)\/pod\/([a-zA-Z0-9._-]+)$/.exec(
      trimmed,
    )
    if (
      podMatch &&
      podMatch[2] === params.namespace &&
      (podMatch[3] === sanitizeSidSegment(params.podName) || podMatch[3] === params.podName)
    ) {
      return Effect.succeed({})
    }
    return Effect.fail(
      new ConnectorToolError({
        connectorId: params.connectorId,
        toolName: params.toolName,
        message: `target_sid_uri "${params.targetSidUri}" does not match namespace "${params.namespace}" or Pod "${params.podName}"`,
        retryable: false,
      }),
    )
  })

const truncateUtf8CodepointSafe = (
  text: string,
  maxBytes: number,
): { readonly sliced: string; readonly truncatedBytes: number } => {
  const fullBuf = Buffer.from(text, "utf8")
  if (fullBuf.byteLength <= maxBytes) {
    return { sliced: text, truncatedBytes: 0 }
  }
  let end = maxBytes
  // Step back over UTF-8 continuation bytes (0b10xxxxxx)
  while (end > 0 && (fullBuf[end]! & 0xc0) === 0x80) {
    end -= 1
  }
  if (end > 0) {
    const lead = fullBuf[end]!
    const seqLen =
      (lead & 0x80) === 0
        ? 1
        : (lead & 0xe0) === 0xc0
          ? 2
          : (lead & 0xf0) === 0xe0
            ? 3
            : (lead & 0xf8) === 0xf0
              ? 4
              : 1
    if (end + seqLen > maxBytes) {
      // Check if full sequence starts at `end` and overflows `maxBytes`
      end = end
    } else {
      end += seqLen
    }
  }
  const sliced = fullBuf.subarray(0, end).toString("utf8")
  return {
    sliced,
    truncatedBytes: Math.max(0, fullBuf.byteLength - Buffer.byteLength(sliced, "utf8")),
  }
}

interface K8sMetadata {
  readonly name?: string
  readonly namespace?: string
  readonly uid?: string
  readonly generation?: number
  readonly resourceVersion?: string
  readonly deletionTimestamp?: string
  readonly labels?: Readonly<Record<string, string>>
  readonly annotations?: Readonly<Record<string, string>>
}

interface K8sWorkloadObject {
  readonly metadata?: K8sMetadata
  readonly spec?: {
    readonly replicas?: number
    readonly selector?: { readonly matchLabels?: Readonly<Record<string, string>> }
    readonly template?: {
      readonly metadata?: K8sMetadata
      readonly spec?: {
        readonly containers?: ReadonlyArray<{
          readonly name?: string
          readonly image?: string
        }>
      }
    }
  }
  readonly status?: {
    readonly observedGeneration?: number
    readonly replicas?: number
    readonly readyReplicas?: number
    readonly availableReplicas?: number
    readonly updatedReplicas?: number
    readonly currentReplicas?: number
    readonly desiredNumberScheduled?: number
    readonly updatedNumberScheduled?: number
    readonly numberReady?: number
    readonly numberAvailable?: number
    readonly currentRevision?: string
    readonly updateRevision?: string
    readonly conditions?: ReadonlyArray<{
      readonly type?: string
      readonly status?: string
      readonly reason?: string
      readonly message?: string
    }>
  }
}

interface K8sContainerState {
  readonly waiting?: { readonly reason?: string; readonly message?: string }
  readonly terminated?: {
    readonly reason?: string
    readonly exitCode?: number
    readonly message?: string
  }
  readonly running?: { readonly startedAt?: string }
}

interface K8sContainerStatus {
  readonly name?: string
  readonly ready?: boolean
  readonly restartCount?: number
  readonly state?: K8sContainerState
  readonly lastState?: K8sContainerState
}

interface K8sPodOwnerReference {
  readonly kind?: string
  readonly name?: string
  readonly uid?: string
  readonly controller?: boolean
}

interface K8sPodObject {
  readonly metadata?: K8sMetadata & {
    readonly ownerReferences?: ReadonlyArray<K8sPodOwnerReference>
  }
  readonly status?: {
    readonly phase?: string
    readonly reason?: string
    readonly message?: string
    readonly conditions?: ReadonlyArray<{
      readonly type?: string
      readonly status?: string
      readonly reason?: string
    }>
    readonly initContainerStatuses?: ReadonlyArray<K8sContainerStatus>
    readonly containerStatuses?: ReadonlyArray<K8sContainerStatus>
  }
}

const UNHEALTHY_CONTAINER_REASONS = new Set([
  "CrashLoopBackOff",
  "ImagePullBackOff",
  "ErrImagePull",
  "OOMKilled",
  "Error",
  "CreateContainerConfigError",
  "CreateContainerError",
  "RunContainerError",
])

const findFailingContainerReason = (pod: K8sPodObject): string | null => {
  const statuses = [
    ...(pod.status?.initContainerStatuses ?? []),
    ...(pod.status?.containerStatuses ?? []),
  ]
  for (const cs of statuses) {
    const waitReason = (cs.state?.waiting?.reason ?? "").trim()
    if (UNHEALTHY_CONTAINER_REASONS.has(waitReason)) {
      return `${cs.name ?? "container"}:${waitReason}`
    }
    const termReason = (cs.state?.terminated?.reason ?? "").trim()
    if (UNHEALTHY_CONTAINER_REASONS.has(termReason)) {
      return `${cs.name ?? "container"}:${termReason}`
    }
    const exitCode = cs.state?.terminated?.exitCode
    if (typeof exitCode === "number" && exitCode !== 0) {
      return `${cs.name ?? "container"}:ExitCode(${exitCode})`
    }
  }
  return null
}

const isPodHealthyAndReady = (pod: K8sPodObject): boolean => {
  if (!pod.status || pod.metadata?.deletionTimestamp) {
    return false
  }
  const phase = (pod.status.phase ?? "").trim()
  if (phase !== "Running") {
    return false
  }
  const readyCond = (pod.status.conditions ?? []).find((c) => c.type === "Ready")
  if (readyCond?.status !== "True") {
    return false
  }
  if (findFailingContainerReason(pod) !== null) {
    return false
  }
  const statuses = [
    ...(pod.status.initContainerStatuses ?? []),
    ...(pod.status.containerStatuses ?? []),
  ]
  if (statuses.some((cs) => cs.ready === false)) {
    return false
  }
  return true
}

const evaluatePodUnhealthyForDeletion = (
  pod: K8sPodObject,
): { readonly allowed: boolean; readonly reason: string } => {
  if (!pod.status) {
    return {
      allowed: false,
      reason: "Pod status is missing; refusing blind deletion without live failure evidence",
    }
  }
  const phase = (pod.status.phase ?? "").trim()
  const statusReason = (pod.status.reason ?? "").trim()
  const failingContainer = findFailingContainerReason(pod)
  const readyCond = (pod.status.conditions ?? []).find((c) => c.type === "Ready")
  const statuses = [
    ...(pod.status.initContainerStatuses ?? []),
    ...(pod.status.containerStatuses ?? []),
  ]
  const hasUnreadyContainer = statuses.some((cs) => cs.ready === false)

  if (phase === "Running" && readyCond?.status === "True" && !failingContainer && !hasUnreadyContainer) {
    return {
      allowed: false,
      reason: "Pod is currently Running and Ready with no failing containers",
    }
  }
  if (phase === "Succeeded") {
    return {
      allowed: false,
      reason: "Pod completed with phase Succeeded",
    }
  }
  if (statusReason === "Evicted") {
    return { allowed: true, reason: "Evicted" }
  }
  if (phase === "Failed") {
    return { allowed: true, reason: statusReason || "PhaseFailed" }
  }
  if (failingContainer) {
    return { allowed: true, reason: failingContainer }
  }
  if (phase === "Running" && (readyCond?.status === "False" || hasUnreadyContainer)) {
    return {
      allowed: true,
      reason: readyCond?.reason ? `Unready:${readyCond.reason}` : "UnreadyRunningPod",
    }
  }
  if (phase === "Unknown") {
    return { allowed: true, reason: "PhaseUnknown" }
  }
  return {
    allowed: false,
    reason: `Pod phase "${phase || "empty"}" is not in a confirmed unhealthy failure state`,
  }
}

// =============================================================================
// 1. Read-Only Kubernetes Inspection & Taint-Fenced Log Tools
// =============================================================================

export const k8sDescribeWorkloadTool = defineMcpTool({
  name: "k8s.describeWorkload",
  description:
    "Reads live Kubernetes Deployment, StatefulSet, or DaemonSet status, replica readiness, container images, and current metadata.resourceVersion precondition",
  mutationClass: "read_only",
  inputSchema: Schema.Struct({
    namespace: Schema.String.pipe(Schema.pattern(K8S_NAMESPACE_PATTERN)),
    kind: Schema.Literal("Deployment", "StatefulSet", "DaemonSet"),
    name: Schema.String.pipe(Schema.pattern(K8S_NAME_PATTERN)),
    target_sid_uri: Schema.String,
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    namespace: Schema.String,
    kind: Schema.Literal("Deployment", "StatefulSet", "DaemonSet"),
    name: Schema.String,
    resourceVersion: Schema.String,
    desiredReplicas: Schema.Number,
    readyReplicas: Schema.Number,
    containerImages: Schema.Array(Schema.String),
    healthy: Schema.Boolean,
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      yield* verifyWorkloadSidBinding({
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.describeWorkload",
        targetSidUri: input.target_sid_uri,
        namespace: input.namespace,
        kind: input.kind,
        name: input.name,
      })
      const access = yield* resolveKubernetesClusterAccess(ctx, {
        toolName: "k8s.describeWorkload",
        explicitEndpointUrl: input.endpoint_url,
      })
      const plural = workloadPlural(input.kind)
      const wl = yield* k8sRequestJson<K8sWorkloadObject>({
        access,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.describeWorkload",
        method: "GET",
        apiPath: `/apis/apps/v1/namespaces/${input.namespace}/${plural}/${input.name}`,
      })
      const rv = (wl.metadata?.resourceVersion ?? "").trim()
      if (!rv) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "k8s.describeWorkload",
            message: "Kubernetes workload response omitted metadata.resourceVersion",
            retryable: false,
          }),
        )
      }
      const desired =
        input.kind === "DaemonSet"
          ? (wl.status?.desiredNumberScheduled ?? 0)
          : (wl.spec?.replicas ?? wl.status?.replicas ?? 0)
      const ready =
        input.kind === "DaemonSet"
          ? (wl.status?.numberReady ?? 0)
          : (wl.status?.readyReplicas ?? 0)
      const images = (wl.spec?.template?.spec?.containers ?? [])
        .map((c) => c.image ?? "")
        .filter((img) => img !== "")
      return {
        namespace: input.namespace,
        kind: input.kind,
        name: input.name,
        resourceVersion: rv,
        desiredReplicas: desired,
        readyReplicas: ready,
        containerImages: images,
        healthy: desired === 0 || ready >= desired,
      }
    }),
})

export const k8sGetPodLogsTool = defineMcpTool({
  name: "k8s.getPodLogs",
  description:
    "Fetches a bounded tail of Kubernetes Pod container logs (max 500 lines / 64 KiB) marked tainted_untrusted_input for prompt-injection safety",
  mutationClass: "read_only",
  inputSchema: Schema.Struct({
    namespace: Schema.String.pipe(Schema.pattern(K8S_NAMESPACE_PATTERN)),
    pod_name: Schema.String.pipe(Schema.pattern(K8S_NAME_PATTERN)),
    container: Schema.optional(Schema.String.pipe(Schema.pattern(K8S_NAME_PATTERN))),
    tail_lines: Schema.optional(Schema.Number.pipe(Schema.int(), Schema.between(1, 500))),
    previous: Schema.optional(Schema.Boolean),
    target_sid_uri: Schema.String,
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    namespace: Schema.String,
    podName: Schema.String,
    logTail: Schema.String,
    truncatedBytes: Schema.Number,
    taintedUntrustedOutput: Schema.Literal(true),
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      yield* verifyPodSidBinding({
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.getPodLogs",
        targetSidUri: input.target_sid_uri,
        namespace: input.namespace,
        podName: input.pod_name,
      })
      const access = yield* resolveKubernetesClusterAccess(ctx, {
        toolName: "k8s.getPodLogs",
        explicitEndpointUrl: input.endpoint_url,
      })
      const tailLines = input.tail_lines ?? 120
      const limitBytes = 65_536
      const qs = new URLSearchParams({
        tailLines: String(tailLines),
        limitBytes: String(limitBytes),
      })
      if (input.container) {
        qs.set("container", input.container)
      }
      if (input.previous === true) {
        qs.set("previous", "true")
      }
      const rawPath = `/api/v1/namespaces/${input.namespace}/pods/${input.pod_name}/log?${qs.toString()}`
      const verified = yield* buildVerifiedKubernetesRequestUrl({
        access,
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.getPodLogs",
        method: "GET",
        apiPath: rawPath,
      })
      const res = yield* safeConnectorFetch({
        url: verified.fullUrl,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.getPodLogs",
        method: "GET",
        headers: {
          Authorization: `Bearer ${access.bearerToken}`,
          Accept: "text/plain, */*",
        },
        ...(access.tlsCaPem ? { tlsCaPem: access.tlsCaPem } : {}),
        allowLoopbackForLocalTest: access.allowLoopback,
        maxRedirects: 0,
        maxResponseBytes: limitBytes + 4096,
        timeoutMs: 10_000,
      })
      if (res.status < 200 || res.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "k8s.getPodLogs",
            message: `Kubernetes GET pod logs failed with HTTP ${res.status}`,
            retryable: res.status >= 500,
          }),
        )
      }
      const { sliced, truncatedBytes } = truncateUtf8CodepointSafe(res.bodyText, limitBytes)
      return {
        namespace: input.namespace,
        podName: input.pod_name,
        logTail: sliced,
        truncatedBytes,
        taintedUntrustedOutput: true as const,
      }
    }),
})

// =============================================================================
// 2. Strictly Typed Capability-Gated Kubernetes Remediation Tools
//    (Explicitly zero `pods/exec` and zero arbitrary raw manifest apply!)
// =============================================================================

const verifyWorkloadResourceVersionPrecondition = (params: {
  readonly ctx: ToolExecutionContext
  readonly access: ResolvedKubernetesAccess
  readonly toolName: string
  readonly namespace: string
  readonly kind: "Deployment" | "StatefulSet" | "DaemonSet"
  readonly name: string
  readonly expectedResourceVersion: string
}): Effect.Effect<K8sWorkloadObject, ConnectorToolError> =>
  Effect.gen(function* () {
    if (
      params.ctx.expectedPreconditionRevision !== undefined &&
      params.ctx.expectedPreconditionRevision !== "" &&
      params.ctx.expectedPreconditionRevision !== params.expectedResourceVersion
    ) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.ctx.connectorBindingId,
          toolName: params.toolName,
          message: `Capability precondition mismatch: expected resourceVersion "${params.ctx.expectedPreconditionRevision}", input had "${params.expectedResourceVersion}"`,
          retryable: false,
        }),
      )
    }
    const plural = workloadPlural(params.kind)
    const live = yield* k8sRequestJson<K8sWorkloadObject>({
      access: params.access,
      plane: params.ctx.executionPlane,
      connectorId: params.ctx.connectorBindingId,
      toolName: params.toolName,
      method: "GET",
      apiPath: `/apis/apps/v1/namespaces/${params.namespace}/${plural}/${params.name}`,
    })
    const liveRv = (live.metadata?.resourceVersion ?? "").trim()
    if (!liveRv || liveRv !== params.expectedResourceVersion) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.ctx.connectorBindingId,
          toolName: params.toolName,
          message: `Optimistic concurrency precondition failed on ${params.kind}/${params.name}: expected resourceVersion "${params.expectedResourceVersion}", live is "${liveRv || "empty"}"`,
          retryable: false,
        }),
      )
    }
    return live
  })

export type KubernetesRolloutConvergenceOutcome =
  | "CONVERGED"
  | "PROGRESSING"
  | "DEGRADED"
  | "FAILED"

export interface KubernetesWorkloadReadinessResult {
  readonly namespace: string
  readonly kind: "Deployment" | "StatefulSet" | "DaemonSet"
  readonly name: string
  readonly targetGeneration: number
  readonly observedGeneration: number
  readonly resourceVersion: string
  readonly desiredReplicas: number
  readonly updatedReplicas: number
  readonly readyReplicas: number
  readonly availableReplicas: number
  readonly ready: boolean
  readonly converged: boolean
  readonly outcome: KubernetesRolloutConvergenceOutcome
  readonly reason?: string
}

export interface KubernetesPodReplacementReadinessResult {
  readonly namespace: string
  readonly deletedPodName: string
  readonly deletedPodUid?: string
  readonly controllerOwnerKind: "ReplicaSet" | "StatefulSet" | "DaemonSet"
  readonly controllerOwnerName: string
  readonly replacementPodName?: string
  readonly replacementPodUid?: string
  readonly replacementReady: boolean
  readonly converged: boolean
  readonly outcome: "CONVERGED" | "PROGRESSING" | "FAILED"
  readonly reason?: string
}

const matchesControllerWorkloadSid = (params: {
  readonly owner: K8sPodOwnerReference
  readonly workloadPrefix: "deploy" | "sts" | "ds"
  readonly expectedWorkloadSegment: string
}): boolean => {
  const rawName = (params.owner.name ?? "").trim()
  if (!rawName) {
    return false
  }
  const ownerSlug = sanitizeSidSegment(rawName)
  const expected = params.expectedWorkloadSegment
  if (params.workloadPrefix === "deploy") {
    if (params.owner.kind !== "ReplicaSet") {
      return false
    }
    const lastDash = rawName.lastIndexOf("-")
    const rsParentCandidate = lastDash > 0 ? rawName.slice(0, lastDash) : rawName
    return (
      ownerSlug === expected ||
      ownerSlug.startsWith(`${expected}-`) ||
      rawName === expected ||
      rawName.startsWith(`${expected}-`) ||
      sanitizeSidSegment(rsParentCandidate) === expected
    )
  }
  if (params.workloadPrefix === "sts") {
    return (
      params.owner.kind === "StatefulSet" &&
      (ownerSlug === expected || rawName === expected)
    )
  }
  return (
    params.owner.kind === "DaemonSet" &&
    (ownerSlug === expected || rawName === expected)
  )
}

/**
 * Read-only Kubernetes rollout convergence check (`K22`):
 * Verifies `status.observedGeneration >= targetGeneration`, `spec.replicas`,
 * `updatedReplicas === replicas`, `readyReplicas === replicas`, and `availableReplicas === replicas`
 * (`replicas > 0` by default for restart/undo). Never reports ready on stale generation or 0 ready replicas.
 */
export const verifyKubernetesWorkloadReady = (
  ctx: ToolExecutionContext,
  input: {
    readonly namespace: string
    readonly kind: "Deployment" | "StatefulSet" | "DaemonSet"
    readonly name: string
    readonly targetGeneration: number
    readonly targetSidUri?: string
    readonly endpointUrl?: string
    readonly requirePositiveReplicas?: boolean
    readonly expectedReplicas?: number
  },
): Effect.Effect<
  KubernetesWorkloadReadinessResult,
  ConnectorToolError | SecretResolutionError,
  SecretVault | Scope.Scope
> =>
  Effect.gen(function* () {
    if (input.targetSidUri) {
      yield* verifyWorkloadSidBinding({
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.verifyWorkloadReady",
        targetSidUri: input.targetSidUri,
        namespace: input.namespace,
        kind: input.kind,
        name: input.name,
      })
    }
    const access = yield* resolveKubernetesClusterAccess(ctx, {
      toolName: "k8s.verifyWorkloadReady",
      explicitEndpointUrl: input.endpointUrl,
    })
    const plural = workloadPlural(input.kind)
    const wl = yield* k8sRequestJson<K8sWorkloadObject>({
      access,
      plane: ctx.executionPlane,
      connectorId: ctx.connectorBindingId,
      toolName: "k8s.verifyWorkloadReady",
      method: "GET",
      apiPath: `/apis/apps/v1/namespaces/${input.namespace}/${plural}/${input.name}`,
    })

    const resourceVersion = (wl.metadata?.resourceVersion ?? "").trim()
    const liveMetadataGen =
      typeof wl.metadata?.generation === "number" ? wl.metadata.generation : 0
    const requiredGeneration = Math.max(input.targetGeneration, liveMetadataGen)
    const observedGeneration =
      typeof wl.status?.observedGeneration === "number"
        ? wl.status.observedGeneration
        : 0

    const conditions = wl.status?.conditions ?? []
    const deadlineExceeded = conditions.find(
      (c) =>
        c.type === "Progressing" &&
        (c.status === "False" || c.reason === "ProgressDeadlineExceeded"),
    )
    const replicaFailure = conditions.find(
      (c) => c.type === "ReplicaFailure" && c.status === "True",
    )

    const requirePositive =
      input.requirePositiveReplicas ??
      (input.expectedReplicas === undefined || input.expectedReplicas > 0)

    let desiredReplicas = 0
    let updatedReplicas = 0
    let readyReplicas = 0
    let availableReplicas = 0
    let extraCheckOk = true
    let extraReason = ""

    if (input.kind === "DaemonSet") {
      desiredReplicas = wl.status?.desiredNumberScheduled ?? 0
      updatedReplicas = wl.status?.updatedNumberScheduled ?? 0
      readyReplicas = wl.status?.numberReady ?? 0
      availableReplicas = wl.status?.numberAvailable ?? wl.status?.numberReady ?? 0
    } else if (input.kind === "StatefulSet") {
      desiredReplicas = wl.spec?.replicas ?? wl.status?.replicas ?? 0
      updatedReplicas = wl.status?.updatedReplicas ?? 0
      readyReplicas = wl.status?.readyReplicas ?? 0
      availableReplicas = wl.status?.availableReplicas ?? wl.status?.readyReplicas ?? 0
      if (
        wl.status?.currentRevision &&
        wl.status?.updateRevision &&
        wl.status.currentRevision !== wl.status.updateRevision
      ) {
        extraCheckOk = false
        extraReason = `StatefulSet currentRevision "${wl.status.currentRevision}" != updateRevision "${wl.status.updateRevision}"`
      }
    } else {
      desiredReplicas = wl.spec?.replicas ?? wl.status?.replicas ?? 0
      updatedReplicas = wl.status?.updatedReplicas ?? 0
      readyReplicas = wl.status?.readyReplicas ?? 0
      availableReplicas = wl.status?.availableReplicas ?? 0
      if (
        typeof wl.status?.replicas === "number" &&
        wl.status.replicas !== desiredReplicas
      ) {
        extraCheckOk = false
        extraReason = `status.replicas (${wl.status.replicas}) != spec.replicas (${desiredReplicas})`
      }
    }

    if (deadlineExceeded || replicaFailure) {
      const failReason =
        deadlineExceeded?.message ||
        deadlineExceeded?.reason ||
        replicaFailure?.message ||
        replicaFailure?.reason ||
        "Kubernetes rollout failed"
      return {
        namespace: input.namespace,
        kind: input.kind,
        name: input.name,
        targetGeneration: requiredGeneration,
        observedGeneration,
        resourceVersion,
        desiredReplicas,
        updatedReplicas,
        readyReplicas,
        availableReplicas,
        ready: false,
        converged: false,
        outcome: "FAILED",
        reason: failReason,
      }
    }

    const generationOk = observedGeneration >= requiredGeneration
    const expectedReplicasOk =
      input.expectedReplicas === undefined || desiredReplicas === input.expectedReplicas
    const positiveOk = !requirePositive || desiredReplicas > 0
    const updatedOk = updatedReplicas === desiredReplicas
    const readyOk = readyReplicas === desiredReplicas
    const availableOk = availableReplicas === desiredReplicas

    const converged =
      generationOk &&
      expectedReplicasOk &&
      positiveOk &&
      updatedOk &&
      readyOk &&
      availableOk &&
      extraCheckOk

    if (converged) {
      return {
        namespace: input.namespace,
        kind: input.kind,
        name: input.name,
        targetGeneration: requiredGeneration,
        observedGeneration,
        resourceVersion,
        desiredReplicas,
        updatedReplicas,
        readyReplicas,
        availableReplicas,
        ready: true,
        converged: true,
        outcome: "CONVERGED",
      }
    }

    const reasons: Array<string> = []
    if (!generationOk) {
      reasons.push(
        `observedGeneration (${observedGeneration}) < targetGeneration (${requiredGeneration})`,
      )
    }
    if (!expectedReplicasOk) {
      reasons.push(
        `desiredReplicas (${desiredReplicas}) != expectedReplicas (${input.expectedReplicas})`,
      )
    }
    if (!positiveOk) {
      reasons.push(`desiredReplicas (${desiredReplicas}) must be > 0`)
    }
    if (!updatedOk) {
      reasons.push(`updatedReplicas (${updatedReplicas}) != desired (${desiredReplicas})`)
    }
    if (!readyOk) {
      reasons.push(`readyReplicas (${readyReplicas}) != desired (${desiredReplicas})`)
    }
    if (!availableOk) {
      reasons.push(`availableReplicas (${availableReplicas}) != desired (${desiredReplicas})`)
    }
    if (!extraCheckOk && extraReason) {
      reasons.push(extraReason)
    }

    return {
      namespace: input.namespace,
      kind: input.kind,
      name: input.name,
      targetGeneration: requiredGeneration,
      observedGeneration,
      resourceVersion,
      desiredReplicas,
      updatedReplicas,
      readyReplicas,
      availableReplicas,
      ready: false,
      converged: false,
      outcome: "PROGRESSING",
      reason: reasons.join("; "),
    }
  })

/**
 * Read-only replacement Pod verification after `k8s.deletePod` (`K23`):
 * Confirms that the owning ReplicaSet/StatefulSet/DaemonSet has brought up a non-terminating,
 * distinct (`uid` or `name`) replacement Pod that is `Running` and `Ready === "True"` with no failing containers.
 */
export const verifyControllerPodReplacementReady = (
  ctx: ToolExecutionContext,
  input: {
    readonly namespace: string
    readonly deletedPodName: string
    readonly deletedPodUid?: string
    readonly controllerOwnerKind: "ReplicaSet" | "StatefulSet" | "DaemonSet"
    readonly controllerOwnerName: string
    readonly endpointUrl?: string
  },
): Effect.Effect<
  KubernetesPodReplacementReadinessResult,
  ConnectorToolError | SecretResolutionError,
  SecretVault | Scope.Scope
> =>
  Effect.gen(function* () {
    const access = yield* resolveKubernetesClusterAccess(ctx, {
      toolName: "k8s.verifyControllerPodReplacementReady",
      explicitEndpointUrl: input.endpointUrl,
    })
    const podList = yield* k8sRequestJson<{
      readonly items?: ReadonlyArray<K8sPodObject>
    }>({
      access,
      plane: ctx.executionPlane,
      connectorId: ctx.connectorBindingId,
      toolName: "k8s.verifyControllerPodReplacementReady",
      method: "GET",
      apiPath: `/api/v1/namespaces/${input.namespace}/pods`,
    })

    const ownedCandidates = (podList.items ?? []).filter((pod) => {
      if (pod.metadata?.deletionTimestamp) {
        return false
      }
      const owners = pod.metadata?.ownerReferences ?? []
      const ownedByController = owners.some(
        (o) =>
          o.kind === input.controllerOwnerKind &&
          o.name === input.controllerOwnerName &&
          o.controller !== false,
      )
      if (!ownedByController) {
        return false
      }
      const uid = (pod.metadata?.uid ?? "").trim()
      const name = (pod.metadata?.name ?? "").trim()
      if (input.deletedPodUid && uid && uid === input.deletedPodUid) {
        return false
      }
      if (!input.deletedPodUid && input.controllerOwnerKind !== "StatefulSet" && name === input.deletedPodName) {
        return false
      }
      return true
    })

    const readyReplacement = ownedCandidates.find((pod) => isPodHealthyAndReady(pod))
    if (readyReplacement) {
      const replacementName = (readyReplacement.metadata?.name ?? "").trim()
      const replacementUid = (readyReplacement.metadata?.uid ?? "").trim()
      return {
        namespace: input.namespace,
        deletedPodName: input.deletedPodName,
        ...(input.deletedPodUid ? { deletedPodUid: input.deletedPodUid } : {}),
        controllerOwnerKind: input.controllerOwnerKind,
        controllerOwnerName: input.controllerOwnerName,
        ...(replacementName ? { replacementPodName: replacementName } : {}),
        ...(replacementUid ? { replacementPodUid: replacementUid } : {}),
        replacementReady: true,
        converged: true,
        outcome: "CONVERGED",
      }
    }

    const failingReplacement = ownedCandidates.find(
      (pod) =>
        pod.status?.phase === "Failed" || findFailingContainerReason(pod) !== null,
    )
    if (failingReplacement) {
      const failReason =
        findFailingContainerReason(failingReplacement) ??
        failingReplacement.status?.reason ??
        "ReplacementPodFailed"
      return {
        namespace: input.namespace,
        deletedPodName: input.deletedPodName,
        ...(input.deletedPodUid ? { deletedPodUid: input.deletedPodUid } : {}),
        controllerOwnerKind: input.controllerOwnerKind,
        controllerOwnerName: input.controllerOwnerName,
        ...(failingReplacement.metadata?.name
          ? { replacementPodName: failingReplacement.metadata.name }
          : {}),
        ...(failingReplacement.metadata?.uid
          ? { replacementPodUid: failingReplacement.metadata.uid }
          : {}),
        replacementReady: false,
        converged: false,
        outcome: "FAILED",
        reason: `Replacement pod "${failingReplacement.metadata?.name ?? "unknown"}" is failing (${failReason})`,
      }
    }

    return {
      namespace: input.namespace,
      deletedPodName: input.deletedPodName,
      ...(input.deletedPodUid ? { deletedPodUid: input.deletedPodUid } : {}),
      controllerOwnerKind: input.controllerOwnerKind,
      controllerOwnerName: input.controllerOwnerName,
      replacementReady: false,
      converged: false,
      outcome: "PROGRESSING",
      reason:
        ownedCandidates.length === 0
          ? `No active replacement Pod scheduled yet for ${input.controllerOwnerKind}/${input.controllerOwnerName}`
          : `Replacement Pod for ${input.controllerOwnerKind}/${input.controllerOwnerName} is not yet Running and Ready`,
    }
  })

export const k8sDeletePodTool = defineMcpTool({
  name: "k8s.deletePod",
  description:
    "Inspects live Pod status, fails closed on healthy Running/Ready Pods, and gracefully deletes an unhealthy evicted/crash-looping controller-managed Pod (must be followed by verifyControllerPodReplacementReady)",
  mutationClass: "low_risk_catalog",
  inputSchema: Schema.Struct({
    namespace: Schema.String.pipe(Schema.pattern(K8S_NAMESPACE_PATTERN)),
    pod_name: Schema.String.pipe(Schema.pattern(K8S_NAME_PATTERN)),
    grace_period_seconds: Schema.optional(
      Schema.Number.pipe(Schema.int(), Schema.between(1, 300)),
    ),
    target_sid_uri: Schema.String,
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    namespace: Schema.String,
    deletedPodName: Schema.String,
    deletedPodUid: Schema.optional(Schema.String),
    controllerOwnerKind: Schema.Literal("ReplicaSet", "StatefulSet", "DaemonSet"),
    controllerOwnerName: Schema.String,
    unhealthyReason: Schema.String,
    gracePeriodSeconds: Schema.Number,
    outcome: Schema.Literal("SUBMITTED"),
    converged: Schema.Literal(false),
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      const sidBinding = yield* verifyPodSidBinding({
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.deletePod",
        targetSidUri: input.target_sid_uri,
        namespace: input.namespace,
        podName: input.pod_name,
      })
      if (isProtectedMutationNamespace(input.namespace)) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "k8s.deletePod",
            message: `Kubernetes mutations in protected or system namespace "${input.namespace}" are strictly forbidden`,
            retryable: false,
          }),
        )
      }
      const access = yield* resolveKubernetesClusterAccess(ctx, {
        toolName: "k8s.deletePod",
        explicitEndpointUrl: input.endpoint_url,
      })
      const grace = input.grace_period_seconds ?? 30
      const podObj = yield* k8sRequestJson<K8sPodObject>({
        access,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.deletePod",
        method: "GET",
        apiPath: `/api/v1/namespaces/${input.namespace}/pods/${input.pod_name}`,
      })
      const controllerOwners = (podObj.metadata?.ownerReferences ?? []).filter(
        (o) =>
          typeof o.kind === "string" &&
          CONTROLLER_OWNER_KINDS.has(o.kind) &&
          typeof o.name === "string" &&
          o.name.trim() !== "" &&
          o.controller !== false,
      )
      if (controllerOwners.length === 0) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "k8s.deletePod",
            message: `Refusing to delete Pod "${input.namespace}/${input.pod_name}" without a workload controller ownerReference (ReplicaSet, StatefulSet, or DaemonSet)`,
            retryable: false,
          }),
        )
      }
      let primaryOwner = controllerOwners[0]!
      if (sidBinding.workloadPrefix && sidBinding.workloadName) {
        const matchedOwner = controllerOwners.find((o) =>
          matchesControllerWorkloadSid({
            owner: o,
            workloadPrefix: sidBinding.workloadPrefix!,
            expectedWorkloadSegment: sidBinding.workloadName!,
          }),
        )
        if (!matchedOwner) {
          return yield* Effect.fail(
            new ConnectorToolError({
              connectorId: ctx.connectorBindingId,
              toolName: "k8s.deletePod",
              message: `Pod "${input.namespace}/${input.pod_name}" ownerReferences do not belong to approved target_sid_uri "${input.target_sid_uri}"`,
              retryable: false,
            }),
          )
        }
        primaryOwner = matchedOwner
      }

      // Live Pod health gate (`K23`): FAIL CLOSED if the pod is healthy or lacks failure evidence!
      const unhealthyCheck = evaluatePodUnhealthyForDeletion(podObj)
      if (!unhealthyCheck.allowed) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "k8s.deletePod",
            message: `Refusing to delete healthy or unverified Pod "${input.namespace}/${input.pod_name}": ${unhealthyCheck.reason}`,
            retryable: false,
          }),
        )
      }

      const podUid = (podObj.metadata?.uid ?? "").trim()
      const podRv = (podObj.metadata?.resourceVersion ?? "").trim()
      yield* k8sRequestJson<Record<string, unknown>>({
        access,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.deletePod",
        method: "DELETE",
        contentType: "application/json",
        apiPath: `/api/v1/namespaces/${input.namespace}/pods/${input.pod_name}?gracePeriodSeconds=${grace}`,
        body: JSON.stringify({
          apiVersion: "v1",
          kind: "DeleteOptions",
          gracePeriodSeconds: grace,
          ...(podUid || podRv
            ? {
                preconditions: {
                  ...(podUid ? { uid: podUid } : {}),
                  ...(podRv ? { resourceVersion: podRv } : {}),
                },
              }
            : {}),
        }),
      })
      return {
        namespace: input.namespace,
        deletedPodName: input.pod_name,
        ...(podUid ? { deletedPodUid: podUid } : {}),
        controllerOwnerKind: primaryOwner.kind as "ReplicaSet" | "StatefulSet" | "DaemonSet",
        controllerOwnerName: primaryOwner.name!.trim(),
        unhealthyReason: unhealthyCheck.reason,
        gracePeriodSeconds: grace,
        outcome: "SUBMITTED" as const,
        converged: false as const,
      }
    }),
})

export const k8sRolloutRestartTool = defineMcpTool({
  name: "k8s.rolloutRestart",
  description:
    "Submits a zero-downtime rolling restart on a Deployment, StatefulSet, or DaemonSet after verifying live metadata.resourceVersion (returns SUBMITTED; verify readiness via verifyKubernetesWorkloadReady)",
  mutationClass: "state_mutation",
  inputSchema: Schema.Struct({
    namespace: Schema.String.pipe(Schema.pattern(K8S_NAMESPACE_PATTERN)),
    kind: Schema.Literal("Deployment", "StatefulSet", "DaemonSet"),
    name: Schema.String.pipe(Schema.pattern(K8S_NAME_PATTERN)),
    expected_resource_version: Schema.String.pipe(Schema.pattern(RESOURCE_VERSION_PATTERN)),
    target_sid_uri: Schema.String,
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    namespace: Schema.String,
    kind: Schema.Literal("Deployment", "StatefulSet", "DaemonSet"),
    name: Schema.String,
    newResourceVersion: Schema.String,
    resourceVersion: Schema.String,
    targetGeneration: Schema.Number,
    restartedAt: Schema.String,
    outcome: Schema.Literal("SUBMITTED"),
    converged: Schema.Literal(false),
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      yield* verifyWorkloadSidBinding({
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.rolloutRestart",
        targetSidUri: input.target_sid_uri,
        namespace: input.namespace,
        kind: input.kind,
        name: input.name,
      })
      const access = yield* resolveKubernetesClusterAccess(ctx, {
        toolName: "k8s.rolloutRestart",
        explicitEndpointUrl: input.endpoint_url,
      })
      const live = yield* verifyWorkloadResourceVersionPrecondition({
        ctx,
        access,
        toolName: "k8s.rolloutRestart",
        namespace: input.namespace,
        kind: input.kind,
        name: input.name,
        expectedResourceVersion: input.expected_resource_version,
      })
      const previousGeneration = live.metadata?.generation ?? 0
      const restartedAt = new Date().toISOString()
      const plural = workloadPlural(input.kind)
      const patched = yield* k8sRequestJson<K8sWorkloadObject>({
        access,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.rolloutRestart",
        method: "PATCH",
        contentType: "application/merge-patch+json",
        apiPath: `/apis/apps/v1/namespaces/${input.namespace}/${plural}/${input.name}`,
        body: JSON.stringify({
          metadata: { resourceVersion: input.expected_resource_version },
          spec: {
            template: {
              metadata: {
                annotations: {
                  "kubectl.kubernetes.io/restartedAt": restartedAt,
                },
              },
            },
          },
        }),
      })
      const newResourceVersion =
        (patched.metadata?.resourceVersion ?? "").trim() || input.expected_resource_version
      const targetGeneration =
        typeof patched.metadata?.generation === "number" && patched.metadata.generation > 0
          ? patched.metadata.generation
          : previousGeneration > 0
            ? previousGeneration + 1
            : 1
      return {
        namespace: input.namespace,
        kind: input.kind,
        name: input.name,
        newResourceVersion,
        resourceVersion: newResourceVersion,
        targetGeneration,
        restartedAt,
        outcome: "SUBMITTED" as const,
        converged: false as const,
      }
    }),
})

export const k8sRolloutUndoTool = defineMcpTool({
  name: "k8s.rolloutUndo",
  description:
    "Submits a Deployment rollback to the previous (or explicitly specified) ReplicaSet revision after verifying live metadata.resourceVersion (returns SUBMITTED; verify readiness via verifyKubernetesWorkloadReady)",
  mutationClass: "state_mutation",
  inputSchema: Schema.Struct({
    namespace: Schema.String.pipe(Schema.pattern(K8S_NAMESPACE_PATTERN)),
    deployment_name: Schema.String.pipe(Schema.pattern(K8S_NAME_PATTERN)),
    expected_resource_version: Schema.String.pipe(Schema.pattern(RESOURCE_VERSION_PATTERN)),
    to_revision: Schema.optional(Schema.Number.pipe(Schema.int(), Schema.greaterThanOrEqualTo(1))),
    target_sid_uri: Schema.String,
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    namespace: Schema.String,
    deploymentName: Schema.String,
    restoredRevision: Schema.Number,
    newResourceVersion: Schema.String,
    resourceVersion: Schema.String,
    targetGeneration: Schema.Number,
    outcome: Schema.Literal("SUBMITTED"),
    converged: Schema.Literal(false),
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      yield* verifyWorkloadSidBinding({
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.rolloutUndo",
        targetSidUri: input.target_sid_uri,
        namespace: input.namespace,
        kind: "Deployment",
        name: input.deployment_name,
      })
      const access = yield* resolveKubernetesClusterAccess(ctx, {
        toolName: "k8s.rolloutUndo",
        explicitEndpointUrl: input.endpoint_url,
      })
      const liveDeploy = yield* verifyWorkloadResourceVersionPrecondition({
        ctx,
        access,
        toolName: "k8s.rolloutUndo",
        namespace: input.namespace,
        kind: "Deployment",
        name: input.deployment_name,
        expectedResourceVersion: input.expected_resource_version,
      })
      const previousGeneration = liveDeploy.metadata?.generation ?? 0
      const deployUid = (liveDeploy.metadata?.uid ?? "").trim()
      if (!deployUid) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "k8s.rolloutUndo",
            message: `Deployment "${input.namespace}/${input.deployment_name}" response omitted metadata.uid required for strict ReplicaSet ownership verification`,
            retryable: false,
          }),
        )
      }
      const matchLabels = liveDeploy.spec?.selector?.matchLabels ?? {}
      const labelEntries = Object.entries(matchLabels).filter(
        ([k, v]) =>
          /^[a-zA-Z0-9._/-]+$/.test(k) && /^[a-zA-Z0-9._-]+$/.test(v),
      )
      const rsQuery =
        labelEntries.length > 0
          ? `?${new URLSearchParams({
              labelSelector: labelEntries.map(([k, v]) => `${k}=${v}`).join(","),
            }).toString()}`
          : ""
      const rsList = yield* k8sRequestJson<{
        readonly items?: ReadonlyArray<{
          readonly metadata?: K8sMetadata & {
            readonly ownerReferences?: ReadonlyArray<{
              readonly kind?: string
              readonly name?: string
              readonly uid?: string
            }>
          }
          readonly spec?: {
            readonly template?: Record<string, unknown>
          }
        }>
      }>({
        access,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.rolloutUndo",
        method: "GET",
        apiPath: `/apis/apps/v1/namespaces/${input.namespace}/replicasets${rsQuery}`,
      })
      const owned = (rsList.items ?? [])
        .filter((rs) =>
          (rs.metadata?.ownerReferences ?? []).some(
            (o) =>
              o.kind === "Deployment" &&
              o.name === input.deployment_name &&
              o.uid === deployUid,
          ),
        )
        .map((rs) => {
          const revRaw = rs.metadata?.annotations?.["deployment.kubernetes.io/revision"] ?? "0"
          const rev = Number.parseInt(revRaw, 10)
          return {
            revision: Number.isFinite(rev) ? rev : 0,
            template: rs.spec?.template,
          }
        })
        .filter((entry) => entry.revision > 0 && entry.template !== undefined)
        .sort((a, b) => b.revision - a.revision)

      const targetEntry =
        input.to_revision !== undefined
          ? owned.find((e) => e.revision === input.to_revision)
          : owned[1]

      if (!targetEntry || !targetEntry.template) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "k8s.rolloutUndo",
            message: `No eligible target ReplicaSet revision found for Deployment "${input.namespace}/${input.deployment_name}"`,
            retryable: false,
          }),
        )
      }

      const templateCopy = { ...targetEntry.template } as Record<string, unknown>
      if (typeof templateCopy["metadata"] === "object" && templateCopy["metadata"] !== null) {
        const metaCopy = { ...(templateCopy["metadata"] as Record<string, unknown>) }
        if (typeof metaCopy["labels"] === "object" && metaCopy["labels"] !== null) {
          const lbls = { ...(metaCopy["labels"] as Record<string, unknown>) }
          delete lbls["pod-template-hash"]
          metaCopy["labels"] = lbls
        }
        templateCopy["metadata"] = metaCopy
      }

      // Atomic RFC 6902 JSON-Patch: tests `metadata.resourceVersion` and replaces `/spec/template`
      // completely so bad env vars/volumes/annotations introduced in the faulty revision are cleanly removed!
      const patched = yield* k8sRequestJson<K8sWorkloadObject>({
        access,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.rolloutUndo",
        method: "PATCH",
        contentType: "application/json-patch+json",
        apiPath: `/apis/apps/v1/namespaces/${input.namespace}/deployments/${input.deployment_name}`,
        body: JSON.stringify([
          {
            op: "test",
            path: "/metadata/resourceVersion",
            value: input.expected_resource_version,
          },
          {
            op: "replace",
            path: "/spec/template",
            value: templateCopy,
          },
        ]),
      })
      const newResourceVersion =
        (patched.metadata?.resourceVersion ?? "").trim() || input.expected_resource_version
      const targetGeneration =
        typeof patched.metadata?.generation === "number" && patched.metadata.generation > 0
          ? patched.metadata.generation
          : previousGeneration > 0
            ? previousGeneration + 1
            : 1
      return {
        namespace: input.namespace,
        deploymentName: input.deployment_name,
        restoredRevision: targetEntry.revision,
        newResourceVersion,
        resourceVersion: newResourceVersion,
        targetGeneration,
        outcome: "SUBMITTED" as const,
        converged: false as const,
      }
    }),
})

export const k8sScaleWorkloadTool = defineMcpTool({
  name: "k8s.scaleWorkload",
  description:
    "Submits a bounded [0..64] replica scale request on a Deployment or StatefulSet after verifying live metadata.resourceVersion (returns SUBMITTED; verify readiness via verifyKubernetesWorkloadReady)",
  mutationClass: "state_mutation",
  inputSchema: Schema.Struct({
    namespace: Schema.String.pipe(Schema.pattern(K8S_NAMESPACE_PATTERN)),
    kind: Schema.Literal("Deployment", "StatefulSet"),
    name: Schema.String.pipe(Schema.pattern(K8S_NAME_PATTERN)),
    target_replicas: Schema.Number.pipe(Schema.int(), Schema.between(0, 64)),
    max_allowed_replicas: Schema.optional(
      Schema.Number.pipe(Schema.int(), Schema.between(1, 64)),
    ),
    expected_resource_version: Schema.String.pipe(Schema.pattern(RESOURCE_VERSION_PATTERN)),
    target_sid_uri: Schema.String,
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    namespace: Schema.String,
    kind: Schema.Literal("Deployment", "StatefulSet"),
    name: Schema.String,
    previousReplicas: Schema.Number,
    newReplicas: Schema.Number,
    newResourceVersion: Schema.String,
    resourceVersion: Schema.String,
    targetGeneration: Schema.Number,
    outcome: Schema.Literal("SUBMITTED"),
    converged: Schema.Literal(false),
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      yield* verifyWorkloadSidBinding({
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.scaleWorkload",
        targetSidUri: input.target_sid_uri,
        namespace: input.namespace,
        kind: input.kind,
        name: input.name,
      })
      const cap = input.max_allowed_replicas ?? 32
      if (input.target_replicas > cap) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "k8s.scaleWorkload",
            message: `target_replicas (${input.target_replicas}) exceeds max_allowed_replicas guardrail (${cap})`,
            retryable: false,
          }),
        )
      }
      const access = yield* resolveKubernetesClusterAccess(ctx, {
        toolName: "k8s.scaleWorkload",
        explicitEndpointUrl: input.endpoint_url,
      })
      const live = yield* verifyWorkloadResourceVersionPrecondition({
        ctx,
        access,
        toolName: "k8s.scaleWorkload",
        namespace: input.namespace,
        kind: input.kind,
        name: input.name,
        expectedResourceVersion: input.expected_resource_version,
      })
      const previousReplicas = live.spec?.replicas ?? live.status?.replicas ?? 0
      const previousGeneration = live.metadata?.generation ?? 0
      const liveUid = (live.metadata?.uid ?? "").trim()
      const plural = workloadPlural(input.kind)
      const scaled = yield* k8sRequestJson<{
        readonly metadata?: K8sMetadata
        readonly spec?: { readonly replicas?: number }
      }>({
        access,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "k8s.scaleWorkload",
        method: "PUT",
        contentType: "application/json",
        apiPath: `/apis/apps/v1/namespaces/${input.namespace}/${plural}/${input.name}/scale`,
        body: JSON.stringify({
          apiVersion: "autoscaling/v1",
          kind: "Scale",
          metadata: {
            name: input.name,
            namespace: input.namespace,
            resourceVersion: input.expected_resource_version,
            ...(liveUid ? { uid: liveUid } : {}),
          },
          spec: {
            replicas: input.target_replicas,
          },
        }),
      })
      const newResourceVersion =
        (scaled.metadata?.resourceVersion ?? "").trim() || input.expected_resource_version
      const targetGeneration =
        typeof scaled.metadata?.generation === "number" && scaled.metadata.generation > 0
          ? scaled.metadata.generation
          : previousGeneration > 0
            ? previousGeneration + 1
            : 1
      return {
        namespace: input.namespace,
        kind: input.kind,
        name: input.name,
        previousReplicas,
        newReplicas: scaled.spec?.replicas ?? input.target_replicas,
        newResourceVersion,
        resourceVersion: newResourceVersion,
        targetGeneration,
        outcome: "SUBMITTED" as const,
        converged: false as const,
      }
    }),
})

// =============================================================================
// 3. Live Kubernetes -> TM Forum SID Graph Topology Discovery
//    (Explicitly enumerates Namespaces, Workloads, Services, Ingresses & Events;
//     NEVER touches `/api/v1/.../secrets`!)
// =============================================================================

const labelsIncludeSelector = (
  podLabels: Readonly<Record<string, string>> | undefined,
  selector: Readonly<Record<string, string>> | undefined,
): boolean => {
  if (!podLabels || !selector) {
    return false
  }
  const entries = Object.entries(selector)
  if (entries.length === 0) {
    return false
  }
  return entries.every(([k, v]) => podLabels[k] === v)
}

export interface KubernetesConnectorConfig {
  readonly cluster_name: string
  readonly api_server_url?: string
  readonly auth_mode?: "in_cluster_service_account" | "kubeconfig_bearer_secret"
  readonly namespaces?: ReadonlyArray<string>
  readonly include_system_namespaces?: boolean
}

export const kubernetesConnector = defineConnector<KubernetesConnectorConfig>({
  id: "cloud.kubernetes",
  displayName: "Kubernetes Live SID Topology & Typed Remediation",
  category: "cloud",
  defaultMaxSourcePriority: 92,
  supportedPlanes: ["EDGE_MTLS", "CONTROL_PLANE"],
  configSchema: Schema.Struct({
    cluster_name: Schema.String.pipe(Schema.pattern(K8S_NAME_PATTERN)),
    api_server_url: Schema.optional(Schema.String),
    auth_mode: Schema.optional(
      Schema.Literal("in_cluster_service_account", "kubeconfig_bearer_secret"),
    ),
    namespaces: Schema.optional(
      Schema.Array(Schema.String.pipe(Schema.pattern(K8S_NAMESPACE_PATTERN))),
    ),
    include_system_namespaces: Schema.optional(Schema.Boolean),
  }),
  mcpTools: [
    k8sDescribeWorkloadTool,
    k8sGetPodLogsTool,
    k8sDeletePodTool,
    k8sRolloutRestartTool,
    k8sRolloutUndoTool,
    k8sScaleWorkloadTool,
  ],
  discoverTopology: (ctx, config) =>
    Effect.scoped(
      Effect.gen(function* () {
        const access = yield* resolveKubernetesClusterAccess(ctx, {
          toolName: "k8s.discoverTopology",
          explicitEndpointUrl: config.api_server_url,
          authMode: config.auth_mode,
          requireAgentExecutionId: ctx.executionPlane === "CONTROL_PLANE",
        })

        const clusterSlug = sanitizeSidSegment(config.cluster_name)
        let targetNamespaces: Array<string> = []
        if (config.namespaces && config.namespaces.length > 0) {
          targetNamespaces = [...config.namespaces]
        } else {
          const nsListEither = yield* Effect.either(
            k8sRequestJson<{
              readonly items?: ReadonlyArray<{ readonly metadata?: K8sMetadata }>
            }>({
              access,
              plane: ctx.executionPlane,
              connectorId: ctx.connectorBindingId,
              toolName: "k8s.discoverTopology",
              method: "GET",
              apiPath: "/api/v1/namespaces",
            }),
          )
          if (Either.isLeft(nsListEither)) {
            return yield* Effect.fail(
              new KubernetesDiscoveryError({
                connectorId: ctx.connectorBindingId,
                clusterName: config.cluster_name,
                message: `Kubernetes namespace listing failed: ${nsListEither.left.message}`,
                retryable: nsListEither.left.retryable,
                assertionsReturned: 0,
                failedReads: [`namespaces: ${nsListEither.left.message}`],
              }),
            )
          }
          for (const item of nsListEither.right.items ?? []) {
            const nsName = (item.metadata?.name ?? "").trim()
            if (!nsName || !K8S_NAMESPACE_PATTERN.test(nsName)) {
              continue
            }
            if (!config.include_system_namespaces && SYSTEM_NAMESPACES.has(nsName)) {
              continue
            }
            targetNamespaces.push(nsName)
          }
        }

        if (targetNamespaces.length === 0) {
          return []
        }

        const assertions: Array<MessageInitShape<typeof GraphAssertionInputSchema>> = []
        const namespaceSummaries: Array<KubernetesNamespaceDiscoveryReadSummary> = []
        const allFailedReads: Array<string> = []
        let totalSucceededCoreReads = 0
        let anyRetryableFailure = false

        for (const ns of targetNamespaces) {
          const nsUri = `sid:rfs:k8s:${clusterSlug}:ns/${ns}`
          const nsAssertions: Array<MessageInitShape<typeof GraphAssertionInputSchema>> = []
          let succeededCoreReads = 0
          const failedCoreReads: Array<string> = []

          // Fetch Warning Events in namespace (optional graceful degradation on RBAC 403)
          const eventsEither = yield* Effect.either(
            k8sRequestJson<{
              readonly items?: ReadonlyArray<{
                readonly type?: string
                readonly reason?: string
                readonly message?: string
                readonly involvedObject?: {
                  readonly kind?: string
                  readonly name?: string
                }
              }>
            }>({
              access,
              plane: ctx.executionPlane,
              connectorId: ctx.connectorBindingId,
              toolName: "k8s.discoverTopology",
              method: "GET",
              apiPath: `/api/v1/namespaces/${ns}/events`,
            }),
          )
          const warningReasonsByObject = new Map<string, Array<string>>()
          const eventsSucceeded = Either.isRight(eventsEither)
          const eventsError = Either.isLeft(eventsEither)
            ? eventsEither.left.message
            : undefined
          if (Either.isRight(eventsEither)) {
            for (const ev of eventsEither.right.items ?? []) {
              if (ev.type === "Warning" && ev.reason && ev.involvedObject?.name) {
                const key = `${ev.involvedObject.kind ?? "Pod"}/${ev.involvedObject.name}`
                const cur = warningReasonsByObject.get(key) ?? []
                if (!cur.includes(ev.reason)) {
                  cur.push(ev.reason)
                }
                warningReasonsByObject.set(key, cur)
              }
            }
          }

          const discoveredWorkloads: Array<{
            readonly uri: string
            readonly podLabels: Readonly<Record<string, string>> | undefined
          }> = []

          const workloadSpecs: ReadonlyArray<{
            readonly kind: "Deployment" | "StatefulSet" | "DaemonSet"
            readonly subtype: string
            readonly prefix: string
          }> = [
            { kind: "Deployment", subtype: "KubernetesDeployment", prefix: "deploy" },
            { kind: "StatefulSet", subtype: "KubernetesStatefulSet", prefix: "sts" },
            { kind: "DaemonSet", subtype: "KubernetesDaemonSet", prefix: "ds" },
          ]

          for (const spec of workloadSpecs) {
            const plural = workloadPlural(spec.kind)
            const listEither = yield* Effect.either(
              k8sRequestJson<{ readonly items?: ReadonlyArray<K8sWorkloadObject> }>({
                access,
                plane: ctx.executionPlane,
                connectorId: ctx.connectorBindingId,
                toolName: "k8s.discoverTopology",
                method: "GET",
                apiPath: `/apis/apps/v1/namespaces/${ns}/${plural}`,
              }),
            )
            if (Either.isLeft(listEither)) {
              const errMsg = `${ns}/${plural}: ${listEither.left.message}`
              failedCoreReads.push(errMsg)
              allFailedReads.push(errMsg)
              if (listEither.left.retryable) {
                anyRetryableFailure = true
              }
              continue
            }
            succeededCoreReads += 1
            for (const item of listEither.right.items ?? []) {
              const wName = (item.metadata?.name ?? "").trim()
              if (!wName) {
                continue
              }
              const wlUri = `sid:resource:k8s:${clusterSlug}:${ns}/${spec.prefix}/${sanitizeSidSegment(wName)}`
              const desired =
                spec.kind === "DaemonSet"
                  ? (item.status?.desiredNumberScheduled ?? 0)
                  : (item.spec?.replicas ?? item.status?.replicas ?? 0)
              const ready =
                spec.kind === "DaemonSet"
                  ? (item.status?.numberReady ?? 0)
                  : (item.status?.readyReplicas ?? 0)
              const warnings = warningReasonsByObject.get(`${spec.kind}/${wName}`) ?? []
              const podLabels =
                item.spec?.template?.metadata?.labels ?? item.spec?.selector?.matchLabels
              const images = (item.spec?.template?.spec?.containers ?? [])
                .map((c) => c.image ?? "")
                .filter((img) => img !== "")

              discoveredWorkloads.push({ uri: wlUri, podLabels })

              nsAssertions.push({
                assertionKind: AssertionKind.NODE_UPSERT,
                subjectLayer: SidEntityLayer.RESOURCE,
                subjectUri: wlUri,
                subjectSubtype: spec.subtype,
                attributesJson: JSON.stringify({
                  display_name: `${ns}/${spec.prefix}/${wName}`,
                  cluster: config.cluster_name,
                  namespace: ns,
                  kind: spec.kind,
                  name: wName,
                  resource_version: item.metadata?.resourceVersion ?? "",
                  desired_replicas: desired,
                  ready_replicas: ready,
                  healthy: (desired === 0 || ready >= desired) && warnings.length === 0,
                  warning_reasons: warnings,
                  images,
                }),
                freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
                ttlSeconds: 900,
                confidence: 1.0,
              })

              nsAssertions.push({
                assertionKind: AssertionKind.EDGE_UPSERT,
                subjectLayer: SidEntityLayer.RESOURCE_FACING_SERVICE,
                subjectUri: nsUri,
                predicate: "DEPENDS_ON",
                objectTenantId: ctx.tenantId,
                objectLayer: SidEntityLayer.RESOURCE,
                objectUri: wlUri,
                freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
                ttlSeconds: 900,
                confidence: 1.0,
              })
            }
          }

          // Discover Kubernetes Services and link `Service -> REALIZED_BY -> Workload` via label selector
          const svcUriByName = new Map<string, string>()
          const svcListEither = yield* Effect.either(
            k8sRequestJson<{
              readonly items?: ReadonlyArray<{
                readonly metadata?: K8sMetadata
                readonly spec?: {
                  readonly type?: string
                  readonly selector?: Readonly<Record<string, string>>
                  readonly ports?: ReadonlyArray<{ readonly port?: number }>
                }
              }>
            }>({
              access,
              plane: ctx.executionPlane,
              connectorId: ctx.connectorBindingId,
              toolName: "k8s.discoverTopology",
              method: "GET",
              apiPath: `/api/v1/namespaces/${ns}/services`,
            }),
          )
          if (Either.isLeft(svcListEither)) {
            const errMsg = `${ns}/services: ${svcListEither.left.message}`
            failedCoreReads.push(errMsg)
            allFailedReads.push(errMsg)
            if (svcListEither.left.retryable) {
              anyRetryableFailure = true
            }
          } else {
            succeededCoreReads += 1
            for (const svc of svcListEither.right.items ?? []) {
              const sName = (svc.metadata?.name ?? "").trim()
              if (!sName) {
                continue
              }
              const svcUri = `sid:rfs:k8s:${clusterSlug}:${ns}/svc/${sanitizeSidSegment(sName)}`
              svcUriByName.set(sName, svcUri)
              nsAssertions.push({
                assertionKind: AssertionKind.NODE_UPSERT,
                subjectLayer: SidEntityLayer.RESOURCE_FACING_SERVICE,
                subjectUri: svcUri,
                subjectSubtype: "KubernetesService",
                attributesJson: JSON.stringify({
                  display_name: `${ns}/svc/${sName}`,
                  cluster: config.cluster_name,
                  namespace: ns,
                  service_type: svc.spec?.type ?? "ClusterIP",
                  ports: (svc.spec?.ports ?? []).map((p) => p.port).filter(Boolean),
                }),
                freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
                ttlSeconds: 900,
                confidence: 1.0,
              })
              for (const wl of discoveredWorkloads) {
                if (labelsIncludeSelector(wl.podLabels, svc.spec?.selector)) {
                  nsAssertions.push({
                    assertionKind: AssertionKind.EDGE_UPSERT,
                    subjectLayer: SidEntityLayer.RESOURCE_FACING_SERVICE,
                    subjectUri: svcUri,
                    predicate: "REALIZED_BY",
                    objectTenantId: ctx.tenantId,
                    objectLayer: SidEntityLayer.RESOURCE,
                    objectUri: wl.uri,
                    freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
                    ttlSeconds: 900,
                    confidence: 1.0,
                  })
                }
              }
            }
          }

          // Discover Kubernetes Ingresses and link `Ingress -> DEPENDS_ON -> Service`
          const ingListEither = yield* Effect.either(
            k8sRequestJson<{
              readonly items?: ReadonlyArray<{
                readonly metadata?: K8sMetadata
                readonly spec?: {
                  readonly rules?: ReadonlyArray<{
                    readonly host?: string
                    readonly http?: {
                      readonly paths?: ReadonlyArray<{
                        readonly path?: string
                        readonly backend?: {
                          readonly service?: { readonly name?: string }
                        }
                      }>
                    }
                  }>
                }
              }>
            }>({
              access,
              plane: ctx.executionPlane,
              connectorId: ctx.connectorBindingId,
              toolName: "k8s.discoverTopology",
              method: "GET",
              apiPath: `/apis/networking.k8s.io/v1/namespaces/${ns}/ingresses`,
            }),
          )
          if (Either.isLeft(ingListEither)) {
            const errMsg = `${ns}/ingresses: ${ingListEither.left.message}`
            failedCoreReads.push(errMsg)
            allFailedReads.push(errMsg)
            if (ingListEither.left.retryable) {
              anyRetryableFailure = true
            }
          } else {
            succeededCoreReads += 1
            for (const ing of ingListEither.right.items ?? []) {
              const iName = (ing.metadata?.name ?? "").trim()
              if (!iName) {
                continue
              }
              const ingUri = `sid:rfs:k8s:${clusterSlug}:${ns}/ing/${sanitizeSidSegment(iName)}`
              const hosts: Array<string> = []
              const backendServices = new Set<string>()
              for (const rule of ing.spec?.rules ?? []) {
                if (rule.host) {
                  hosts.push(rule.host)
                }
                for (const p of rule.http?.paths ?? []) {
                  if (p.backend?.service?.name) {
                    backendServices.add(p.backend.service.name)
                  }
                }
              }
              nsAssertions.push({
                assertionKind: AssertionKind.NODE_UPSERT,
                subjectLayer: SidEntityLayer.RESOURCE_FACING_SERVICE,
                subjectUri: ingUri,
                subjectSubtype: "KubernetesIngress",
                attributesJson: JSON.stringify({
                  display_name: `${ns}/ing/${iName}`,
                  cluster: config.cluster_name,
                  namespace: ns,
                  hosts,
                }),
                freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
                ttlSeconds: 900,
                confidence: 1.0,
              })
              for (const svcName of backendServices) {
                const targetSvcUri = svcUriByName.get(svcName)
                if (targetSvcUri) {
                  nsAssertions.push({
                    assertionKind: AssertionKind.EDGE_UPSERT,
                    subjectLayer: SidEntityLayer.RESOURCE_FACING_SERVICE,
                    subjectUri: ingUri,
                    predicate: "DEPENDS_ON",
                    objectTenantId: ctx.tenantId,
                    objectLayer: SidEntityLayer.RESOURCE_FACING_SERVICE,
                    objectUri: targetSvcUri,
                    freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
                    ttlSeconds: 900,
                    confidence: 1.0,
                  })
                }
              }
            }
          }

          namespaceSummaries.push({
            namespace: ns,
            succeededCoreReads,
            failedCoreReads,
            eventsSucceeded,
            ...(eventsError ? { eventsError } : {}),
          })
          totalSucceededCoreReads += succeededCoreReads

          // Never pre-emit a namespace node unless >= 1 core inventory read actually succeeded (`K21`)!
          if (succeededCoreReads > 0) {
            const confidence =
              failedCoreReads.length === 0
                ? 1.0
                : Number((succeededCoreReads / 5).toFixed(2))
            assertions.push({
              assertionKind: AssertionKind.NODE_UPSERT,
              subjectLayer: SidEntityLayer.RESOURCE_FACING_SERVICE,
              subjectUri: nsUri,
              subjectSubtype: "KubernetesNamespace",
              attributesJson: JSON.stringify({
                display_name: `${config.cluster_name}/${ns}`,
                cluster: config.cluster_name,
                namespace: ns,
                core_reads_succeeded: succeededCoreReads,
                core_reads_total: 5,
                partial_read_failures: failedCoreReads,
                events_available: eventsSucceeded,
              }),
              freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
              ttlSeconds: 900,
              confidence,
            })
            assertions.push(...nsAssertions)
          }
        }

        if (totalSucceededCoreReads === 0) {
          return yield* Effect.fail(
            new KubernetesDiscoveryError({
              connectorId: ctx.connectorBindingId,
              clusterName: config.cluster_name,
              message: `Kubernetes discovery failed across all ${targetNamespaces.length} namespace(s): ${allFailedReads.slice(0, 3).join("; ")}`,
              retryable: anyRetryableFailure,
              assertionsReturned: 0,
              failedReads: allFailedReads,
              namespaceSummaries,
            }),
          )
        }

        return assertions
      }),
    ),
})
