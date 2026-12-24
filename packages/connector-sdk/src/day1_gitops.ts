import type { MessageInitShape } from "@bufbuild/protobuf"
import {
  AssertionKind,
  FreshnessPolicy,
  type GraphAssertionInputSchema,
  SidEntityLayer,
} from "@openmsp/rpc-contracts"
import { Effect, Either, Redacted, Schema, type Scope } from "effect"

import {
  cloudEventsConnector,
  datadogConnector,
  grafanaOtelConnector,
  prometheusAlertmanagerConnector,
} from "./day1_observability.js"
import { kubernetesConnector } from "./day2_kubernetes.js"
import { ConnectorHttpTransportConfig, safeConnectorFetch } from "./http_pinned.js"
import {
  type ConnectorDefinition,
  ConnectorDiscoveryError,
  ConnectorToolError,
  ConnectorUnconfiguredError,
  defineConnector,
  defineMcpTool,
  type McpToolDefinition,
  resolvePinnedConnectorEndpointUrl,
  SecretResolutionError,
  SecretVault,
  SsrfBlockedUrlError,
  type ToolExecutionContext,
  validateOutboundEndpointUrl,
} from "./index.js"

import {
  kubernetesResourceSid,
  sanitizeCollisionSafeSidSegment,
} from "./sid.js"

const GIT_SHA_PATTERN = /^[a-f0-9]{7,40}$/
const GIT_REF_OR_SHA_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/
const GITHUB_REPO_PATTERN =
  /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/
const GITLAB_PROJECT_PATH_PATTERN =
  /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}(?:\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99})+$/
const SLUG_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/
const HTTP_URL_PATTERN = /^https?:\/\/[^\s]+$/i

const isPlainRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

const isSafeGitBranchName = (branch: string): boolean =>
  GIT_REF_OR_SHA_PATTERN.test(branch) &&
  !branch.includes("..") &&
  !branch.startsWith("/") &&
  !branch.endsWith("/") &&
  !branch.endsWith(".lock")

const leaseOptionalSecretMap = (ctx: ToolExecutionContext) =>
  Effect.gen(function* () {
    if (!ctx.secretRefUri || ctx.secretRefUri.trim() === "") {
      return {} as Record<string, string>
    }
    const vault = yield* SecretVault
    const lease = yield* vault.leaseSecret(
      ctx.tenantId,
      ctx.secretRefUri,
      ctx.executionPlane,
      {
        connectorBindingId: ctx.connectorBindingId,
        ...(ctx.agentExecutionId ? { agentExecutionId: ctx.agentExecutionId } : {}),
      },
    )
    return { ...Redacted.value(lease.value) }
  })

const buildBearerAuthHeaders = (
  secrets: Readonly<Record<string, string>>,
  extra?: Readonly<Record<string, string>>,
): Record<string, string> => {
  const tok =
    secrets["token"] ??
    secrets["bearer_token"] ??
    secrets["api_key"] ??
    Object.values(secrets)[0]
  return {
    ...(tok ? { Authorization: tok.includes(" ") ? tok : `Bearer ${tok}` } : {}),
    ...(extra ?? {}),
  }
}

// =============================================================================
// 1. ArgoCD GitOps Connector (Live HTTP Topology Discovery + Verified Rollback)
// =============================================================================

export type ArgoConvergenceOutcome =
  | "SUBMITTED"
  | "CONVERGED"
  | "DEGRADED"
  | "PROGRESSING"
  | "FAILED"

export interface ArgoApplicationConvergenceResult {
  readonly application: string
  readonly expectedRevision: string
  readonly observedRevision: string
  readonly syncStatus: string
  readonly healthStatus: string
  readonly operationPhase?: string
  readonly observedOperationId?: string
  readonly converged: boolean
  readonly outcome: ArgoConvergenceOutcome
  readonly reason?: string
}

const operationMarker = "openmsp-operation-id"

interface ArgoOperation {
  readonly sync?: { readonly revision?: string }
  readonly info?: ReadonlyArray<{
    readonly name?: string
    readonly value?: string
  }>
}

interface ArgoApplicationPayload {
  readonly operation?: ArgoOperation
  readonly metadata?: {
    readonly name?: string
    readonly namespace?: string
    readonly resourceVersion?: string
    readonly labels?: Readonly<Record<string, string>>
  }
  readonly spec?: {
    readonly destination?: {
      readonly name?: string
      readonly server?: string
      readonly namespace?: string
    }
  }
  readonly status?: {
    readonly sync?: {
      readonly status?: string
      readonly revision?: string
    }
    readonly health?: {
      readonly status?: string
      readonly message?: string
    }
    readonly operationState?: {
      readonly operation?: ArgoOperation
      readonly phase?: string
      readonly message?: string
      readonly startedAt?: string
      readonly finishedAt?: string
    }
    readonly history?: ReadonlyArray<{ readonly revision?: string }>
    readonly changedParameters?: ReadonlyArray<string>
    readonly resources?: ReadonlyArray<{
      readonly kind?: string
      readonly namespace?: string
      readonly name?: string
      readonly group?: string
      readonly version?: string
    }>
  }
}

const parseStrictArgoJsonObject = (
  bodyText: string,
  connectorId: string,
  toolName: string,
  contextLabel: string,
): Effect.Effect<ArgoApplicationPayload, ConnectorToolError> =>
  Effect.suspend(() => {
    const trimmed = bodyText.trim()
    if (!trimmed) {
      return Effect.fail(
        new ConnectorToolError({
          connectorId,
          toolName,
          message: `Empty ${contextLabel} JSON body from ArgoCD`,
          retryable: false,
        }),
      )
    }
    try {
      const parsed = JSON.parse(trimmed) as unknown
      if (!isPlainRecord(parsed)) {
        return Effect.fail(
          new ConnectorToolError({
            connectorId,
            toolName,
            message: `Malformed ${contextLabel} JSON from ArgoCD: expected object`,
            retryable: false,
          }),
        )
      }
      return Effect.succeed(parsed as ArgoApplicationPayload)
    } catch (err) {
      return Effect.fail(
        new ConnectorToolError({
          connectorId,
          toolName,
          message: `Malformed ${contextLabel} JSON from ArgoCD: ${err instanceof Error ? err.message : String(err)}`,
          retryable: false,
        }),
      )
    }
  })

const evaluateArgoApplicationState = (
  application: string,
  expectedRevision: string,
  payload: ArgoApplicationPayload,
  mode: "submit" | "verify",
): ArgoApplicationConvergenceResult => {
  const observedRevision = (payload.status?.sync?.revision ?? "").trim()
  const syncStatus = (payload.status?.sync?.status ?? "").trim() || "Unknown"
  const healthStatus = (payload.status?.health?.status ?? "").trim() || "Unknown"
  const operationPhase = (payload.status?.operationState?.phase ?? "").trim()
  const opMessage = (payload.status?.operationState?.message ?? "").trim()
  const healthMessage = (payload.status?.health?.message ?? "").trim()

  if (operationPhase === "Failed" || operationPhase === "Error") {
    return {
      application,
      expectedRevision,
      observedRevision,
      syncStatus,
      healthStatus,
      operationPhase,
      converged: false,
      outcome: "FAILED",
      reason: opMessage || `ArgoCD operation phase is ${operationPhase}`,
    }
  }

  if (healthStatus === "Degraded" || healthStatus === "Missing") {
    return {
      application,
      expectedRevision,
      observedRevision,
      syncStatus,
      healthStatus,
      ...(operationPhase ? { operationPhase } : {}),
      converged: false,
      outcome: "DEGRADED",
      reason: healthMessage || `ArgoCD application health is ${healthStatus}`,
    }
  }

  if (mode === "submit") {
    if (healthStatus === "Progressing" || operationPhase === "Running") {
      return {
        application,
        expectedRevision,
        observedRevision,
        syncStatus,
        healthStatus,
        ...(operationPhase ? { operationPhase } : {}),
        converged: false,
        outcome: "PROGRESSING",
        reason: "ArgoCD sync submitted and currently progressing",
      }
    }
    return {
      application,
      expectedRevision,
      observedRevision,
      syncStatus,
      healthStatus,
      ...(operationPhase ? { operationPhase } : {}),
      converged: false,
      outcome: "SUBMITTED",
      reason:
        "ArgoCD sync submitted; read-only convergence verification is required before closing incident",
    }
  }

  // Strict read-only convergence verification (`K01`):
  // Requires `status.sync.status === "Synced"`, `status.sync.revision === expectedRevision`,
  // AND `status.health.status === "Healthy"` (with non-failing operation phase).
  const revisionMatches = observedRevision !== "" && observedRevision === expectedRevision
  const syncHealthy = syncStatus === "Synced"
  const appHealthy = healthStatus === "Healthy"
  const operationDone = !operationPhase || operationPhase === "Succeeded"

  if (syncHealthy && revisionMatches && appHealthy && operationDone) {
    return {
      application,
      expectedRevision,
      observedRevision,
      syncStatus,
      healthStatus,
      ...(operationPhase ? { operationPhase } : {}),
      converged: true,
      outcome: "CONVERGED",
    }
  }

  if (healthStatus === "Suspended") {
    return {
      application,
      expectedRevision,
      observedRevision,
      syncStatus,
      healthStatus,
      ...(operationPhase ? { operationPhase } : {}),
      converged: false,
      outcome: "DEGRADED",
      reason: "ArgoCD application health is Suspended",
    }
  }

  const reasons: Array<string> = []
  if (!syncHealthy) {
    reasons.push(`sync.status=${syncStatus} (expected Synced)`)
  }
  if (!revisionMatches) {
    reasons.push(
      `sync.revision=${observedRevision || "<empty>"} (expected ${expectedRevision})`,
    )
  }
  if (!appHealthy) {
    reasons.push(`health.status=${healthStatus} (expected Healthy)`)
  }
  if (!operationDone) {
    reasons.push(`operationState.phase=${operationPhase}`)
  }

  return {
    application,
    expectedRevision,
    observedRevision,
    syncStatus,
    healthStatus,
    ...(operationPhase ? { operationPhase } : {}),
    converged: false,
    outcome: "PROGRESSING",
    reason: reasons.join("; "),
  }
}

/**
 * Read-only ArgoCD application convergence check (`K01`).
 * Never transforms `Degraded`, `Progressing`, stale revision, or malformed JSON into `"Healthy"`.
 */
export const verifyArgoApplicationConvergence = (
  ctx: ToolExecutionContext,
  input: {
    readonly application: string
    readonly expectedRevision: string
    readonly endpointUrl?: string
  },
): Effect.Effect<
  ArgoApplicationConvergenceResult,
  | ConnectorToolError
  | ConnectorUnconfiguredError
  | SecretResolutionError
  | SsrfBlockedUrlError,
  SecretVault | Scope.Scope
> =>
  Effect.gen(function* () {
    const resolvedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
      ctx,
      input.endpointUrl,
      "argocd.verifyConvergence",
    )
    if (!resolvedEndpoint) {
      return yield* Effect.fail(
        new ConnectorUnconfiguredError({
          connectorId: ctx.connectorBindingId,
          toolName: "argocd.verifyConvergence",
          message:
            "ArgoCD connector endpoint is not configured; cannot verify live application convergence",
          retryable: false,
        }),
      )
    }

    const secrets = yield* leaseOptionalSecretMap(ctx)
    const base = resolvedEndpoint.replace(/\/+$/, "")
    const res = yield* safeConnectorFetch({
      url: `${base}/api/v1/applications/${encodeURIComponent(input.application)}`,
      plane: ctx.executionPlane,
      connectorId: ctx.connectorBindingId,
      toolName: "argocd.verifyConvergence",
      method: "GET",
      headers: buildBearerAuthHeaders(secrets),
    })

    if (res.status < 200 || res.status >= 300) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: ctx.connectorBindingId,
          toolName: "argocd.verifyConvergence",
          message: `ArgoCD convergence GET /api/v1/applications/${input.application} failed with HTTP ${res.status}`,
          retryable: res.status >= 500 || res.status === 429,
        }),
      )
    }

    const parsed = yield* parseStrictArgoJsonObject(
      res.bodyText,
      ctx.connectorBindingId,
      "argocd.verifyConvergence",
      "Application",
    )

    const result = evaluateArgoApplicationState(
      input.application,
      input.expectedRevision,
      parsed,
      "verify",
    )
    // Argo copies ApplicationSyncRequest.infos into the live operation,
    // then into status.operationState.operation after the controller picks it up.
    const operation =
      parsed.operation ?? parsed.status?.operationState?.operation
    if (
      parsed.metadata?.name !== input.application ||
      operation?.sync?.revision !== input.expectedRevision ||
      !Array.isArray(operation.info)
    )
      return result
    const markers = operation.info.filter(
      (entry) => entry?.name === operationMarker,
    )
    const observedOperationId =
      markers.length === 1 ? markers[0]?.value : undefined
    return observedOperationId ? { ...result, observedOperationId } : result
  })

export interface SubmitArgoApplicationSyncResult {
  readonly application: string
  readonly targetRevision: string
  readonly syncedRevision: string
  readonly observedRevision: string
  readonly syncStatus: string
  readonly healthStatus: string
  readonly converged: false
  readonly outcome: "SUBMITTED" | "DEGRADED" | "PROGRESSING" | "FAILED"
  readonly providerOperationId?: string
}

/**
 * Submits an ArgoCD revision sync / rollback (`K01`, `K04`).
 * Separated strictly from `verifyArgoApplicationConvergence`: always returns `converged: false`
 * with explicit `outcome` (`"SUBMITTED" | "PROGRESSING" | "DEGRADED" | "FAILED"`).
 */
export const submitArgoApplicationSync = (
  ctx: ToolExecutionContext,
  input: {
    readonly application: string
    readonly targetRevision: string
    readonly expectedCurrentRevision?: string
    readonly endpointUrl?: string
    readonly prune?: boolean
    readonly toolName?: string
  },
): Effect.Effect<
  SubmitArgoApplicationSyncResult,
  | ConnectorToolError
  | ConnectorUnconfiguredError
  | SecretResolutionError
  | SsrfBlockedUrlError,
  SecretVault | Scope.Scope
> =>
  Effect.gen(function* () {
    const toolName = input.toolName ?? "argocd.rollbackToRevision"
    const resolvedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
      ctx,
      input.endpointUrl,
      toolName,
    )

    if (
      input.expectedCurrentRevision !== undefined &&
      ctx.expectedPreconditionRevision !== undefined &&
      ctx.expectedPreconditionRevision !== "" &&
      ctx.expectedPreconditionRevision !== input.expectedCurrentRevision
    ) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: ctx.connectorBindingId,
          toolName,
          message: `Precondition failed: cluster moved from ${input.expectedCurrentRevision} to ${ctx.expectedPreconditionRevision}`,
          retryable: false,
        }),
      )
    }

    if (!resolvedEndpoint) {
      return yield* Effect.fail(
        new ConnectorUnconfiguredError({
          connectorId: ctx.connectorBindingId,
          toolName,
          message:
            "ArgoCD connector endpoint is not configured; refusing synthetic rollout result",
          retryable: false,
        }),
      )
    }

    const secrets = yield* leaseOptionalSecretMap(ctx)
    const base = resolvedEndpoint.replace(/\/+$/, "")
    const authHeaders = buildBearerAuthHeaders(secrets, {
      "Content-Type": "application/json",
      ...(ctx.idempotencyKey ? { "X-OpenMSP-Idempotency-Key": ctx.idempotencyKey } : {}),
    })

    // Step 1: Live precondition check against ArgoCD Application revision BEFORE mutating!
    if (input.expectedCurrentRevision !== undefined) {
      const getRes = yield* safeConnectorFetch({
        url: `${base}/api/v1/applications/${encodeURIComponent(input.application)}`,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName,
        method: "GET",
        headers: authHeaders,
      })

      if (getRes.status < 200 || getRes.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName,
            message: `ArgoCD live precondition GET failed with HTTP ${getRes.status}`,
            retryable: getRes.status >= 500 || getRes.status === 429,
          }),
        )
      }

      const appState = yield* parseStrictArgoJsonObject(
        getRes.bodyText,
        ctx.connectorBindingId,
        toolName,
        "precondition Application",
      )

      // Fail closed (`M3H-Q4` / `H-07`): an empty or missing live sync revision MUST reject mutation!
      const liveRevision = (appState.status?.sync?.revision ?? "").trim()
      if (liveRevision === "" || liveRevision !== input.expectedCurrentRevision) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName,
            message: `Precondition failed: live ArgoCD revision moved from ${input.expectedCurrentRevision} to ${liveRevision || "<empty>"}`,
            retryable: false,
          }),
        )
      }
    }

    // Step 2: Execute pinned Git revision sync / rollback (non-idempotent POST: never replayed blindly on failover!)
    const syncRes = yield* safeConnectorFetch({
      url: `${base}/api/v1/applications/${encodeURIComponent(input.application)}/sync`,
      plane: ctx.executionPlane,
      connectorId: ctx.connectorBindingId,
      toolName,
      method: "POST",
      idempotent: false,
      headers: authHeaders,
      body: JSON.stringify({
        revision: input.targetRevision,
        prune: input.prune === true,
        ...(ctx.idempotencyKey
          ? { infos: [{ name: operationMarker, value: ctx.idempotencyKey }] }
          : {}),
      }),
    })

    if (syncRes.status < 200 || syncRes.status >= 300) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: ctx.connectorBindingId,
          toolName,
          message: `ArgoCD sync/rollback POST failed with HTTP ${syncRes.status}`,
          retryable: syncRes.status >= 500 || syncRes.status === 429,
        }),
      )
    }

    const syncJson = yield* parseStrictArgoJsonObject(
      syncRes.bodyText,
      ctx.connectorBindingId,
      toolName,
      "sync response",
    )

    const evaluated = evaluateArgoApplicationState(
      input.application,
      input.targetRevision,
      syncJson,
      "submit",
    )
    const providerOperationId = (
      syncJson.status?.operationState?.startedAt ??
      syncJson.metadata?.resourceVersion ??
      ""
    ).trim()

    return {
      application: input.application,
      targetRevision: input.targetRevision,
      syncedRevision: evaluated.observedRevision,
      observedRevision: evaluated.observedRevision,
      syncStatus: evaluated.syncStatus,
      healthStatus: evaluated.healthStatus,
      converged: false as const,
      outcome: evaluated.outcome as
        | "SUBMITTED"
        | "DEGRADED"
        | "PROGRESSING"
        | "FAILED",
      ...(providerOperationId ? { providerOperationId } : {}),
    }
  })

export const argoCdInspectDiffTool = defineMcpTool({
  name: "argocd.inspectAppDiff",
  description: "Reads live vs desired Kubernetes manifest diff and current sync revision",
  mutationClass: "read_only",
  inputSchema: Schema.Struct({
    application: Schema.String.pipe(Schema.pattern(SLUG_PATTERN)),
    target_sid_uri: Schema.String,
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    currentRevision: Schema.String.pipe(Schema.pattern(GIT_REF_OR_SHA_PATTERN)),
    previousHealthyRevision: Schema.String.pipe(Schema.pattern(GIT_REF_OR_SHA_PATTERN)),
    changedParameters: Schema.Array(Schema.String),
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      const resolvedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
        ctx,
        input.endpoint_url,
        "argocd.inspectAppDiff",
      )
      if (!resolvedEndpoint) {
        return yield* Effect.fail(
          new ConnectorUnconfiguredError({
            connectorId: ctx.connectorBindingId,
            toolName: "argocd.inspectAppDiff",
            message:
              "ArgoCD connector endpoint is not configured; refusing synthetic diff output",
            retryable: false,
          }),
        )
      }

      const secrets = yield* leaseOptionalSecretMap(ctx)
      const base = resolvedEndpoint.replace(/\/+$/, "")
      const res = yield* safeConnectorFetch({
        url: `${base}/api/v1/applications/${encodeURIComponent(input.application)}`,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "argocd.inspectAppDiff",
        method: "GET",
        headers: buildBearerAuthHeaders(secrets),
      })

      if (res.status < 200 || res.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "argocd.inspectAppDiff",
            message: `ArgoCD GET /api/v1/applications/${input.application} failed with HTTP ${res.status}`,
            retryable: res.status >= 500 || res.status === 429,
          }),
        )
      }

      const parsed = yield* parseStrictArgoJsonObject(
        res.bodyText,
        ctx.connectorBindingId,
        "argocd.inspectAppDiff",
        "Application",
      )

      const currentRev = (parsed.status?.sync?.revision ?? "").trim()
      if (!currentRev || !GIT_REF_OR_SHA_PATTERN.test(currentRev)) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "argocd.inspectAppDiff",
            message: `ArgoCD Application "${input.application}" omitted a valid status.sync.revision`,
            retryable: false,
          }),
        )
      }
      const history = parsed.status?.history ?? []
      const previousRev =
        [...history]
          .reverse()
          .map((h) => h.revision)
          .find((rev) => rev && rev !== currentRev && GIT_REF_OR_SHA_PATTERN.test(rev)) ??
        currentRev

      return {
        currentRevision: currentRev,
        previousHealthyRevision: previousRev,
        changedParameters: [...(parsed.status?.changedParameters ?? [])],
      }
    }),
})

export const argoCdRollbackTool = defineMcpTool({
  name: "argocd.rollbackToRevision",
  description:
    "Submits a pinned Git revision rollback on an ArgoCD Application after checking mandatory expected_current_revision against live cluster state (must be followed by verifyArgoApplicationConvergence)",
  mutationClass: "state_mutation",
  inputSchema: Schema.Struct({
    application: Schema.String.pipe(Schema.pattern(SLUG_PATTERN)),
    target_sid_uri: Schema.String,
    target_revision: Schema.String.pipe(Schema.pattern(GIT_SHA_PATTERN)),
    expected_current_revision: Schema.String.pipe(Schema.pattern(GIT_SHA_PATTERN)),
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    application: Schema.String,
    targetRevision: Schema.String,
    syncedRevision: Schema.String,
    observedRevision: Schema.String,
    syncStatus: Schema.String,
    healthStatus: Schema.String,
    converged: Schema.Boolean,
    outcome: Schema.Literal(
      "SUBMITTED",
      "CONVERGED",
      "DEGRADED",
      "PROGRESSING",
      "FAILED",
    ),
    providerOperationId: Schema.optional(Schema.String),
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    submitArgoApplicationSync(ctx, {
      application: input.application,
      targetRevision: input.target_revision,
      expectedCurrentRevision: input.expected_current_revision,
      ...(input.endpoint_url ? { endpointUrl: input.endpoint_url } : {}),
      prune: false,
      toolName: "argocd.rollbackToRevision",
    }),
})

const deriveArgoClusterSlug = (params: {
  readonly app: ArgoApplicationPayload
  readonly configClusterName?: string
  readonly pinnedServer: string
  readonly connectorBindingId: string
}): { readonly rawCluster: string; readonly clusterSlug: string } => {
  const destName = (params.app.spec?.destination?.name ?? "").trim()
  if (destName) {
    return {
      rawCluster: destName,
      clusterSlug: sanitizeCollisionSafeSidSegment(destName, 64),
    }
  }
  const destServer = (params.app.spec?.destination?.server ?? "").trim()
  if (destServer) {
    try {
      const parsed = new URL(destServer)
      const host = parsed.hostname.toLowerCase()
      const label =
        host === "kubernetes.default.svc" || host === "kubernetes.default.svc.cluster.local"
          ? "in-cluster"
          : parsed.host
      return {
        rawCluster: destServer,
        clusterSlug: sanitizeCollisionSafeSidSegment(label, 64),
      }
    } catch {
      return {
        rawCluster: destServer,
        clusterSlug: sanitizeCollisionSafeSidSegment(destServer, 64),
      }
    }
  }
  if (params.configClusterName && params.configClusterName.trim() !== "") {
    const clean = params.configClusterName.trim()
    return {
      rawCluster: clean,
      clusterSlug: sanitizeCollisionSafeSidSegment(clean, 64),
    }
  }
  try {
    const parsedServer = new URL(params.pinnedServer)
    const fallback = `${parsedServer.hostname}-${params.connectorBindingId}`
    return {
      rawCluster: parsedServer.host,
      clusterSlug: sanitizeCollisionSafeSidSegment(fallback, 64),
    }
  } catch {
    return {
      rawCluster: params.connectorBindingId,
      clusterSlug: sanitizeCollisionSafeSidSegment(params.connectorBindingId, 64),
    }
  }
}

export const argoCdConnector = defineConnector<{
  readonly server: string
  readonly cluster_name?: string
  readonly grpc_web?: boolean
  readonly live_discovery?: boolean
}>({
  id: "gitops.argocd",
  displayName: "ArgoCD GitOps Controller",
  category: "gitops",
  defaultMaxSourcePriority: 95,
  supportedPlanes: ["CONTROL_PLANE", "EDGE_MTLS"],
  configSchema: Schema.Struct({
    server: Schema.String.pipe(Schema.minLength(1)),
    cluster_name: Schema.optional(Schema.String.pipe(Schema.minLength(1))),
    grpc_web: Schema.optional(Schema.Boolean),
    live_discovery: Schema.optional(Schema.Boolean),
  }),
  discoverTopology: (ctx, config) =>
    Effect.gen(function* () {
      const ambientOpt = yield* Effect.serviceOption(ConnectorHttpTransportConfig)
      const allowLoopback =
        ambientOpt._tag === "Some" && ambientOpt.value.allowLoopbackForLocalTest === true

      const pinnedServer = (
        (yield* resolvePinnedConnectorEndpointUrl(
          ctx,
          config.server,
          "argocd.discoverTopology",
        )) ?? config.server
      ).trim()

      if (!pinnedServer) {
        return yield* Effect.fail(
          new ConnectorUnconfiguredError({
            connectorId: ctx.connectorBindingId,
            toolName: "argocd.discoverTopology",
            message:
              "ArgoCD server endpoint is not configured; refusing synthetic topology discovery",
            retryable: false,
          }),
        )
      }

      yield* validateOutboundEndpointUrl(pinnedServer, ctx.executionPlane, {
        allowLoopbackForLocalTest: allowLoopback,
      })

      // Never swallow vault lease errors (`K06`, `K20`): propagate SecretResolutionError directly!
      if (
        ctx.executionPlane === "CONTROL_PLANE" &&
        ctx.secretRefUri.trim() !== "" &&
        (!ctx.agentExecutionId || ctx.agentExecutionId.trim() === "")
      ) {
        return yield* Effect.fail(
          new SecretResolutionError({
            secretRefUri: ctx.secretRefUri,
            reason:
              "Control-plane ArgoCD topology discovery requires a non-empty agentExecutionId for OpenBao secret leasing",
          }),
        )
      }
      const secrets = yield* leaseOptionalSecretMap(ctx)

      const base = pinnedServer.replace(/\/+$/, "")
      const liveAttempt = yield* Effect.either(
        safeConnectorFetch({
          url: `${base}/api/v1/applications`,
          plane: ctx.executionPlane,
          connectorId: ctx.connectorBindingId,
          toolName: "argocd.discoverTopology",
          method: "GET",
          headers: buildBearerAuthHeaders(secrets),
          timeoutMs: 5_000,
        }),
      )

      if (Either.isLeft(liveAttempt)) {
        if (liveAttempt.left instanceof SsrfBlockedUrlError) {
          return yield* Effect.fail(liveAttempt.left)
        }
        return yield* Effect.fail(
          new ConnectorDiscoveryError({
            connectorId: ctx.connectorBindingId,
            connectorType: "gitops.argocd",
            message: liveAttempt.left.message,
            retryable: liveAttempt.left.retryable,
            assertionsReturned: 0,
          }),
        )
      }

      const res = liveAttempt.right
      if (res.status < 200 || res.status >= 300) {
        return yield* Effect.fail(
          new ConnectorDiscoveryError({
            connectorId: ctx.connectorBindingId,
            connectorType: "gitops.argocd",
            message: `ArgoCD topology discovery failed with HTTP ${res.status}`,
            retryable: res.status >= 500 || res.status === 429,
            statusCode: res.status,
            assertionsReturned: 0,
          }),
        )
      }

      const parsed = yield* Effect.try({
        try: () => {
          const raw = JSON.parse(res.bodyText) as unknown
          if (!isPlainRecord(raw)) {
            throw new Error("Expected JSON object from ArgoCD /api/v1/applications")
          }
          if (
            raw["items"] !== undefined &&
            raw["items"] !== null &&
            !Array.isArray(raw["items"])
          ) {
            throw new Error("Expected 'items' to be an array")
          }
          return raw as { readonly items?: ReadonlyArray<ArgoApplicationPayload> | null }
        },
        catch: (err) =>
          new ConnectorDiscoveryError({
            connectorId: ctx.connectorBindingId,
            connectorType: "gitops.argocd",
            message: `Malformed ArgoCD applications list JSON: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
            assertionsReturned: 0,
          }),
      })

      // Genuine empty inventory (`200 { items: [] }`): return 0 assertions, NEVER fabricated demo nodes!
      const apps = parsed.items ?? []
      if (apps.length === 0) {
        return []
      }

      const assertions: Array<MessageInitShape<typeof GraphAssertionInputSchema>> = []
      for (const app of apps) {
        const rawAppName = (app.metadata?.name ?? "").trim()
        if (!rawAppName) {
          continue
        }
        const { rawCluster, clusterSlug } = deriveArgoClusterSlug({
          app,
          ...(config.cluster_name ? { configClusterName: config.cluster_name } : {}),
          pinnedServer,
          connectorBindingId: ctx.connectorBindingId,
        })
        const appNamespace =
          (app.spec?.destination?.namespace ?? app.metadata?.namespace ?? "default").trim() ||
          "default"
        const appNamespaceSlug = sanitizeCollisionSafeSidSegment(appNamespace, 64)
        const appNameSlug = sanitizeCollisionSafeSidSegment(rawAppName, 64)
        const env = app.metadata?.labels?.["environment"] ?? "production"
        const rfsUri = `sid:rfs:argocd:${clusterSlug}:${appNamespaceSlug}/${appNameSlug}`

        assertions.push({
          assertionKind: AssertionKind.NODE_UPSERT,
          subjectLayer: SidEntityLayer.RESOURCE_FACING_SERVICE,
          subjectUri: rfsUri,
          subjectSubtype: "ArgoCdApplication",
          attributesJson: JSON.stringify({
            display_name: rawAppName,
            cluster: rawCluster,
            namespace: appNamespace,
            environment: env,
            sync_revision: (app.status?.sync?.revision ?? "").trim(),
            sync_status: (app.status?.sync?.status ?? "").trim() || "Unknown",
            health_status: (app.status?.health?.status ?? "").trim() || "Unknown",
          }),
          freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
          ttlSeconds: 900,
          confidence: 1.0,
        })

        for (const r of app.status?.resources ?? []) {
          const rawKind = (r.kind ?? "Deployment").trim() || "Deployment"
          const rawName = (r.name ?? "").trim()
          if (!rawName) {
            continue
          }
          const rawResNamespace =
            (r.namespace ?? appNamespace).trim() || "default"
          const { uri: workloadUri, segment: kindSlug } = kubernetesResourceSid(
            clusterSlug,
            rawResNamespace,
            rawKind,
            rawName,
          )

          assertions.push({
            assertionKind: AssertionKind.NODE_UPSERT,
            subjectLayer: SidEntityLayer.RESOURCE,
            subjectUri: workloadUri,
            subjectSubtype: `Kubernetes${rawKind}`,
            attributesJson: JSON.stringify({
              display_name: `${rawResNamespace}/${kindSlug}/${rawName}`,
              cluster: rawCluster,
              namespace: rawResNamespace,
              kind: rawKind,
              name: rawName,
              environment: env,
            }),
            freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
            ttlSeconds: 900,
            confidence: 1.0,
          })
          assertions.push({
            assertionKind: AssertionKind.EDGE_UPSERT,
            subjectLayer: SidEntityLayer.RESOURCE_FACING_SERVICE,
            subjectUri: rfsUri,
            predicate: "DEPENDS_ON",
            objectTenantId: ctx.tenantId,
            objectLayer: SidEntityLayer.RESOURCE,
            objectUri: workloadUri,
            freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
            ttlSeconds: 900,
            confidence: 1.0,
          })
        }
      }

      return assertions
    }),
  mcpTools: [argoCdInspectDiffTool, argoCdRollbackTool],
})

// =============================================================================
// 2. GitHub App GitOps Connector (Verified Revert Branch + Live Pull Request)
// =============================================================================

export const githubCreateRollbackPrTool = defineMcpTool({
  name: "catalog.createRollbackPullRequest",
  description:
    "Verifies the prepared revert branch and opens a signed Git revert Pull Request awaiting external merge (WAITING_CHANGE)",
  mutationClass: "low_risk_catalog",
  inputSchema: Schema.Struct({
    target_sid_uri: Schema.String,
    repo: Schema.String.pipe(Schema.pattern(GITHUB_REPO_PATTERN)),
    revert_commit_sha: Schema.String.pipe(Schema.pattern(GIT_SHA_PATTERN)),
    base_branch: Schema.optional(Schema.String),
    head_branch: Schema.optional(Schema.String),
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    pullRequestNumber: Schema.Number,
    pullRequestUrl: Schema.String,
    headBranch: Schema.String,
    baseBranch: Schema.String,
    headCommitSha: Schema.String,
    outcome: Schema.Literal("CHANGE_SUBMITTED"),
    awaitingExternalMerge: Schema.Literal(true),
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      const resolvedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
        ctx,
        input.endpoint_url,
        "catalog.createRollbackPullRequest",
      )
      if (!resolvedEndpoint) {
        return yield* Effect.fail(
          new ConnectorUnconfiguredError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRollbackPullRequest",
            message:
              "GitHub connector endpoint is not configured; refusing synthetic pull request creation",
            retryable: false,
          }),
        )
      }

      const headBranch = (
        input.head_branch ?? `openmsp/revert-${input.revert_commit_sha.slice(0, 7)}`
      ).trim()
      const baseBranch = (input.base_branch ?? "main").trim()
      if (!isSafeGitBranchName(headBranch) || !isSafeGitBranchName(baseBranch)) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRollbackPullRequest",
            message: `Invalid GitHub branch name (head="${headBranch}", base="${baseBranch}")`,
            retryable: false,
          }),
        )
      }
      if (headBranch === baseBranch) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRollbackPullRequest",
            message: `GitHub source revert branch "${headBranch}" must differ from base branch "${baseBranch}"`,
            retryable: false,
          }),
        )
      }

      const secrets = yield* leaseOptionalSecretMap(ctx)
      const base = resolvedEndpoint.replace(/\/+$/, "")
      const [repoOwner, repoName] = input.repo.split("/")
      const ghHeaders = buildBearerAuthHeaders(secrets, {
        "Content-Type": "application/json",
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
      })

      // Step 1 (`K15`): Verify that the source revert branch exists and carries a valid commit SHA!
      const encodedBranchPath = headBranch.split("/").map(encodeURIComponent).join("/")
      const branchRes = yield* safeConnectorFetch({
        url: `${base}/repos/${encodeURIComponent(repoOwner!)}/${encodeURIComponent(repoName!)}/branches/${encodedBranchPath}`,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "catalog.createRollbackPullRequest",
        method: "GET",
        headers: ghHeaders,
      })

      if (branchRes.status < 200 || branchRes.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRollbackPullRequest",
            message: `Source revert branch "${headBranch}" could not be verified on GitHub repo "${input.repo}" (HTTP ${branchRes.status})`,
            retryable: branchRes.status >= 500 || branchRes.status === 429,
          }),
        )
      }

      const branchParsed = yield* Effect.try({
        try: () => {
          const obj = JSON.parse(branchRes.bodyText) as unknown
          if (!isPlainRecord(obj)) {
            throw new Error("Expected JSON object for branch metadata")
          }
          return obj as { readonly name?: string; readonly commit?: { readonly sha?: string } }
        },
        catch: (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRollbackPullRequest",
            message: `Malformed GitHub branch JSON: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      const headCommitSha = (branchParsed.commit?.sha ?? "").trim()
      if (!headCommitSha || !GIT_SHA_PATTERN.test(headCommitSha)) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRollbackPullRequest",
            message: `GitHub branch "${headBranch}" verification response omitted a valid commit.sha`,
            retryable: false,
          }),
        )
      }

      // Step 2: Open Pull Request (non-idempotent POST)
      const res = yield* safeConnectorFetch({
        url: `${base}/repos/${encodeURIComponent(repoOwner!)}/${encodeURIComponent(repoName!)}/pulls`,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "catalog.createRollbackPullRequest",
        method: "POST",
        idempotent: false,
        headers: ghHeaders,
        body: JSON.stringify({
          title: `revert: rollback ${input.revert_commit_sha.slice(0, 7)} on ${input.target_sid_uri}`,
          head: headBranch,
          base: baseBranch,
          body: `Automated OpenMSP GitOps rollback PR reverting commit \`${input.revert_commit_sha}\` (branch \`${headBranch}\` @ \`${headCommitSha}\`) affecting \`${input.target_sid_uri}\`.`,
        }),
      })

      if (res.status < 200 || res.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRollbackPullRequest",
            message: `GitHub POST /repos/${input.repo}/pulls failed with HTTP ${res.status}`,
            retryable: res.status >= 500 || res.status === 429,
          }),
        )
      }

      const parsed = yield* Effect.try({
        try: () => {
          const obj = JSON.parse(res.bodyText) as unknown
          if (!isPlainRecord(obj)) {
            throw new Error("Expected JSON object for pull request response")
          }
          return obj as { readonly number?: unknown; readonly html_url?: unknown }
        },
        catch: (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRollbackPullRequest",
            message: `Invalid GitHub PR JSON: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      // Fail closed (`K15`): NEVER default missing PR number to `1` or synthesize html_url!
      if (
        typeof parsed.number !== "number" ||
        !Number.isInteger(parsed.number) ||
        parsed.number <= 0
      ) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRollbackPullRequest",
            message:
              "GitHub Pull Request response omitted a valid positive integer 'number'",
            retryable: false,
          }),
        )
      }
      const pullRequestUrl =
        typeof parsed.html_url === "string" ? parsed.html_url.trim() : ""
      if (!pullRequestUrl || !HTTP_URL_PATTERN.test(pullRequestUrl)) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRollbackPullRequest",
            message: "GitHub Pull Request response omitted a valid 'html_url'",
            retryable: false,
          }),
        )
      }

      return {
        pullRequestNumber: parsed.number,
        pullRequestUrl,
        headBranch,
        baseBranch,
        headCommitSha,
        outcome: "CHANGE_SUBMITTED" as const,
        awaitingExternalMerge: true as const,
      }
    }),
})

export const githubGitopsConnector = defineConnector<{
  readonly org: string
  readonly repo: string
  readonly endpoint_url?: string
}>({
  id: "gitops.github",
  displayName: "GitHub App GitOps",
  category: "gitops",
  defaultMaxSourcePriority: 90,
  supportedPlanes: ["CONTROL_PLANE"],
  configSchema: Schema.Struct({
    org: Schema.String.pipe(Schema.pattern(SLUG_PATTERN)),
    repo: Schema.String.pipe(Schema.pattern(SLUG_PATTERN)),
    endpoint_url: Schema.optional(Schema.String.pipe(Schema.minLength(1))),
  }),
  mcpTools: [githubCreateRollbackPrTool],
})

// =============================================================================
// 3. GitLab GitOps Connector (Verified Revert Branch + Live Merge Request)
// =============================================================================

export const gitlabCreateRevertMrTool = defineMcpTool({
  name: "catalog.createRevertMergeRequest",
  description:
    "Verifies the prepared revert branch and opens a GitLab revert Merge Request awaiting external merge (WAITING_CHANGE)",
  mutationClass: "low_risk_catalog",
  inputSchema: Schema.Struct({
    target_sid_uri: Schema.String,
    project_path: Schema.String.pipe(Schema.pattern(GITLAB_PROJECT_PATH_PATTERN)),
    revert_commit_sha: Schema.String.pipe(Schema.pattern(GIT_SHA_PATTERN)),
    target_branch: Schema.optional(Schema.String),
    source_branch: Schema.optional(Schema.String),
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    mergeRequestIid: Schema.Number,
    webUrl: Schema.String,
    sourceBranch: Schema.String,
    targetBranch: Schema.String,
    sourceCommitSha: Schema.String,
    outcome: Schema.Literal("CHANGE_SUBMITTED"),
    awaitingExternalMerge: Schema.Literal(true),
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      const resolvedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
        ctx,
        input.endpoint_url,
        "catalog.createRevertMergeRequest",
      )
      if (!resolvedEndpoint) {
        return yield* Effect.fail(
          new ConnectorUnconfiguredError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRevertMergeRequest",
            message:
              "GitLab connector endpoint is not configured; refusing synthetic merge request creation",
            retryable: false,
          }),
        )
      }

      const sourceBranch = (
        input.source_branch ?? `openmsp/revert-${input.revert_commit_sha.slice(0, 7)}`
      ).trim()
      const targetBranch = (input.target_branch ?? "main").trim()
      if (!isSafeGitBranchName(sourceBranch) || !isSafeGitBranchName(targetBranch)) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRevertMergeRequest",
            message: `Invalid GitLab branch name (source="${sourceBranch}", target="${targetBranch}")`,
            retryable: false,
          }),
        )
      }
      if (sourceBranch === targetBranch) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRevertMergeRequest",
            message: `GitLab source revert branch "${sourceBranch}" must differ from target branch "${targetBranch}"`,
            retryable: false,
          }),
        )
      }

      const secrets = yield* leaseOptionalSecretMap(ctx)
      const privateTok = secrets["private_token"] ?? secrets["token"] ?? ""
      const base = resolvedEndpoint.replace(/\/+$/, "")
      const encodedProj = encodeURIComponent(input.project_path)
      const glHeaders: Record<string, string> = {
        ...buildBearerAuthHeaders(secrets, { "Content-Type": "application/json" }),
        ...(privateTok ? { "PRIVATE-TOKEN": privateTok } : {}),
      }

      // Step 1 (`K15`): Verify that the source revert branch exists and carries a valid commit ID!
      const branchRes = yield* safeConnectorFetch({
        url: `${base}/api/v4/projects/${encodedProj}/repository/branches/${encodeURIComponent(sourceBranch)}`,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "catalog.createRevertMergeRequest",
        method: "GET",
        headers: glHeaders,
      })

      if (branchRes.status < 200 || branchRes.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRevertMergeRequest",
            message: `Source revert branch "${sourceBranch}" could not be verified on GitLab project "${input.project_path}" (HTTP ${branchRes.status})`,
            retryable: branchRes.status >= 500 || branchRes.status === 429,
          }),
        )
      }

      const branchParsed = yield* Effect.try({
        try: () => {
          const obj = JSON.parse(branchRes.bodyText) as unknown
          if (!isPlainRecord(obj)) {
            throw new Error("Expected JSON object for GitLab branch metadata")
          }
          return obj as { readonly name?: string; readonly commit?: { readonly id?: string } }
        },
        catch: (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRevertMergeRequest",
            message: `Malformed GitLab branch JSON: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      const sourceCommitSha = (branchParsed.commit?.id ?? "").trim()
      if (!sourceCommitSha || !GIT_SHA_PATTERN.test(sourceCommitSha)) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRevertMergeRequest",
            message: `GitLab branch "${sourceBranch}" verification response omitted a valid commit.id`,
            retryable: false,
          }),
        )
      }

      // Step 2: Open Merge Request (non-idempotent POST)
      const res = yield* safeConnectorFetch({
        url: `${base}/api/v4/projects/${encodedProj}/merge_requests`,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "catalog.createRevertMergeRequest",
        method: "POST",
        idempotent: false,
        headers: glHeaders,
        body: JSON.stringify({
          source_branch: sourceBranch,
          target_branch: targetBranch,
          title: `Revert ${input.revert_commit_sha.slice(0, 7)} on ${input.target_sid_uri}`,
          remove_source_branch: true,
        }),
      })

      if (res.status < 200 || res.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRevertMergeRequest",
            message: `GitLab Merge Request POST failed with HTTP ${res.status}`,
            retryable: res.status >= 500 || res.status === 429,
          }),
        )
      }

      const parsed = yield* Effect.try({
        try: () => {
          const obj = JSON.parse(res.bodyText) as unknown
          if (!isPlainRecord(obj)) {
            throw new Error("Expected JSON object for merge request response")
          }
          return obj as { readonly iid?: unknown; readonly web_url?: unknown }
        },
        catch: (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRevertMergeRequest",
            message: `Invalid GitLab MR JSON: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      // Fail closed (`K15`): NEVER default missing MR iid to `1` or synthesize web_url!
      if (
        typeof parsed.iid !== "number" ||
        !Number.isInteger(parsed.iid) ||
        parsed.iid <= 0
      ) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRevertMergeRequest",
            message:
              "GitLab Merge Request response omitted a valid positive integer 'iid'",
            retryable: false,
          }),
        )
      }
      const webUrl = typeof parsed.web_url === "string" ? parsed.web_url.trim() : ""
      if (!webUrl || !HTTP_URL_PATTERN.test(webUrl)) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRevertMergeRequest",
            message: "GitLab Merge Request response omitted a valid 'web_url'",
            retryable: false,
          }),
        )
      }

      return {
        mergeRequestIid: parsed.iid,
        webUrl,
        sourceBranch,
        targetBranch,
        sourceCommitSha,
        outcome: "CHANGE_SUBMITTED" as const,
        awaitingExternalMerge: true as const,
      }
    }),
})

export const gitlabGitopsConnector = defineConnector<{
  readonly project_path: string
  readonly endpoint_url?: string
}>({
  id: "gitops.gitlab",
  displayName: "GitLab GitOps Integration",
  category: "gitops",
  defaultMaxSourcePriority: 90,
  supportedPlanes: ["CONTROL_PLANE", "EDGE_MTLS"],
  configSchema: Schema.Struct({
    project_path: Schema.String.pipe(Schema.pattern(GITLAB_PROJECT_PATH_PATTERN)),
    endpoint_url: Schema.optional(Schema.String.pipe(Schema.minLength(1))),
  }),
  mcpTools: [gitlabCreateRevertMrTool],
})

// =============================================================================
// 4. OpenTofu IaC State & Drift Connector (Live TFE/Terrakube State/Drift API)
// =============================================================================

export const openTofuInspectDriftTool = defineMcpTool({
  name: "opentofu.inspectDrift",
  description:
    "Runs a read-only OpenTofu refresh-only plan check to detect out-of-band drift",
  mutationClass: "read_only",
  inputSchema: Schema.Struct({
    target_sid_uri: Schema.String,
    workspace: Schema.String.pipe(Schema.pattern(SLUG_PATTERN)),
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    driftedResources: Schema.Number,
    summary: Schema.String,
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      const resolvedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
        ctx,
        input.endpoint_url,
        "opentofu.inspectDrift",
      )
      if (!resolvedEndpoint) {
        return yield* Effect.fail(
          new ConnectorUnconfiguredError({
            connectorId: ctx.connectorBindingId,
            toolName: "opentofu.inspectDrift",
            message:
              "OpenTofu connector endpoint is not configured; refusing synthetic drift report",
            retryable: false,
          }),
        )
      }

      const secrets = yield* leaseOptionalSecretMap(ctx)
      const base = resolvedEndpoint.replace(/\/+$/, "")
      const res = yield* safeConnectorFetch({
        url: `${base}/api/v2/workspaces/${encodeURIComponent(input.workspace)}/drift`,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "opentofu.inspectDrift",
        method: "GET",
        headers: buildBearerAuthHeaders(secrets, {
          Accept: "application/vnd.api+json, application/json",
        }),
      })

      if (res.status < 200 || res.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "opentofu.inspectDrift",
            message: `OpenTofu drift query failed with HTTP ${res.status}`,
            retryable: res.status >= 500 || res.status === 429,
          }),
        )
      }

      const parsed = yield* Effect.try({
        try: () => {
          const obj = JSON.parse(res.bodyText) as unknown
          if (!isPlainRecord(obj)) {
            throw new Error("Expected JSON object for OpenTofu drift response")
          }
          return obj as {
            driftedResources?: number
            drifted_resources?: number
            summary?: string
          }
        },
        catch: (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "opentofu.inspectDrift",
            message: `Invalid OpenTofu drift JSON: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      const drifted = parsed.driftedResources ?? parsed.drifted_resources ?? 0
      return {
        driftedResources: drifted,
        summary:
          parsed.summary ??
          (drifted === 0
            ? `Workspace ${input.workspace} matches declared OpenTofu state`
            : `Workspace ${input.workspace} reported ${drifted} drifted resources`),
      }
    }),
})

export const openTofuConnector = defineConnector<{
  readonly workspace: string
  readonly endpoint_url?: string
}>({
  id: "gitops.opentofu",
  displayName: "OpenTofu IaC & Drift Inspector",
  category: "gitops",
  defaultMaxSourcePriority: 85,
  supportedPlanes: ["CONTROL_PLANE", "EDGE_MTLS"],
  configSchema: Schema.Struct({
    workspace: Schema.String.pipe(Schema.pattern(SLUG_PATTERN)),
    endpoint_url: Schema.optional(Schema.String.pipe(Schema.minLength(1))),
  }),
  mcpTools: [openTofuInspectDriftTool],
})

export const DAY1_CONNECTOR_REGISTRY: ReadonlyArray<ConnectorDefinition<any, any>> = [
  prometheusAlertmanagerConnector,
  grafanaOtelConnector,
  datadogConnector,
  cloudEventsConnector,
  argoCdConnector,
  githubGitopsConnector,
  gitlabGitopsConnector,
  openTofuConnector,
  kubernetesConnector,
]

export const DAY1_MCP_TOOLS_BY_NAME: ReadonlyMap<
  string,
  McpToolDefinition<any, any, any, any>
> = new Map<string, McpToolDefinition<any, any, any, any>>(
  DAY1_CONNECTOR_REGISTRY.flatMap((c) =>
    c.mcpTools.map((t) => [t.name, t] as const),
  ),
)
