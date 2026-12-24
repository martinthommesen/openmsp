import { Code } from "@connectrpc/connect"
import {
  CapabilityVerifier,
  chunkGraphAssertions,
  type ConnectorDefinition,
  ConnectorDiscoveryError,
  ConnectorHttpTransportConfig,
  ConnectorToolError,
  ConnectorUnconfiguredError,
  DAY1_CONNECTOR_REGISTRY,
  DAY1_MCP_TOOLS_BY_NAME,
  type ExecutionPlane,
  executeGatedMcpTool,
  isValidSidUri,
  KubernetesDiscoveryError,
  makeRpcCapabilityVerifierLayer,
  type McpToolDefinition,
  MissingCapabilityTokenError,
  SecretResolutionError,
  SecretVault,
  SsrfBlockedUrlError,
  verifyArgoApplicationConvergence,
  verifyControllerPodReplacementReady,
  verifyKubernetesWorkloadReady,
} from "@openmsp/connector-sdk"
import {
  AssertionKind,
  callRpc,
  type ConnectorBinding,
  FreshnessPolicy,
  newUuidV7,
  OpenMspRpc,
  PolicyOutcome,
  RpcCallError,
  SidEntityLayer,
  TracePhase,
  VisibilityTier,
} from "@openmsp/rpc-contracts"
import { ApplicationFailure } from "@temporalio/common"
import { Cause, Effect, Exit, Layer, Option, Redacted, Schema } from "effect"

import { UNCONFIGURED_REASONING_MODEL_ID } from "../ai/reasoning.js"
import { TriageReasoningModel } from "../workflows/triage_and_fulfill.js"
import type {
  NormalizedOrderItemAction,
  OpenMspTemporalActivities,
  ServiceOrderPriorSnapshot,
  ServiceOrderProvisionerKind,
  SubmitProviderRemediationResult,
} from "./contracts.js"
import {
  createDefaultServiceOrderProvisioners,
  normalizeOrderItemAction,
  parsePropertiesRecord,
  resolveProvisionerKind,
  type ServiceOrderProvisioner,
} from "./provisioners.js"

export interface StoredProviderSubmissionReceipt {
  readonly state: "ambiguous_in_flight" | "completed"
  readonly result?: SubmitProviderRemediationResult
  readonly traced?: boolean
  readonly startedAtEpochMs: number
}

export interface TemporalActivityRuntimeOptions {
  readonly runtimeLayer: Layer.Layer<
    OpenMspRpc | TriageReasoningModel | SecretVault,
    never,
    never
  >
  readonly controlPlaneUrl: string
  readonly getBearerToken: () => string | Promise<string>
  readonly toolRegistry?: ReadonlyMap<string, McpToolDefinition<any, any, any, any>>
  readonly connectorRegistry?: ReadonlyArray<ConnectorDefinition<any, any>>
  readonly serviceOrderProvisioners?: Partial<
    Record<ServiceOrderProvisionerKind, ServiceOrderProvisioner>
  >
  readonly submissionReceiptStore?: Map<string, StoredProviderSubmissionReceipt>
  readonly priorSnapshotStore?: Map<string, ServiceOrderPriorSnapshot>
  readonly allowLoopbackForLocalTest?: boolean
  readonly k8sConnectorEnabled?: boolean
  readonly fetchFn?: typeof globalThis.fetch
}

const NON_RETRYABLE_RPC_CODES = new Set<number>([
  3, // INVALID_ARGUMENT
  5, // NOT_FOUND
  7, // PERMISSION_DENIED
  9, // FAILED_PRECONDITION
  12, // UNIMPLEMENTED
  16, // UNAUTHENTICATED
])

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

export const isKubernetesConnectorEnabledFromEnv = (
  override?: boolean,
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean => {
  if (override !== undefined) {
    return override
  }
  const raw = (env["OPENMSP_K8S_CONNECTOR_ENABLED"] ?? "").trim().toLowerCase()
  if (raw === "false" || raw === "0" || raw === "no") {
    return false
  }
  return true
}

export const extractEndpointFromBindingConfig = (
  rawJson: string | undefined,
): string | undefined => {
  if (!rawJson || !rawJson.trim()) {
    return undefined
  }
  try {
    const parsed = JSON.parse(rawJson) as Record<string, unknown>
    const candidate =
      parsed["api_server_url"] ??
      parsed["server"] ??
      parsed["endpoint_url"] ??
      parsed["url"] ??
      parsed["otlp_endpoint"]
    return typeof candidate === "string" && candidate.trim() !== ""
      ? candidate.trim()
      : undefined
  } catch {
    return undefined
  }
}

export const extractAuthModeFromBindingConfig = (
  rawJson: string | undefined,
): "in_cluster_service_account" | "kubeconfig_bearer_secret" | undefined => {
  if (!rawJson || !rawJson.trim()) {
    return undefined
  }
  try {
    const parsed = JSON.parse(rawJson) as Record<string, unknown>
    const mode = parsed["auth_mode"]
    return mode === "in_cluster_service_account" || mode === "kubeconfig_bearer_secret"
      ? mode
      : undefined
  } catch {
    return undefined
  }
}

const mapActivityErrorToTemporal = (err: unknown): Error => {
  if (err instanceof ApplicationFailure) {
    return err
  }
  if (err instanceof ConnectorUnconfiguredError) {
    return ApplicationFailure.nonRetryable(err.message, "ConnectorUnconfigured")
  }
  if (err instanceof ConnectorToolError && !err.retryable) {
    return ApplicationFailure.nonRetryable(err.message, "ConnectorToolNonRetryable")
  }
  if (err instanceof ConnectorDiscoveryError && !err.retryable) {
    return ApplicationFailure.nonRetryable(
      err.message,
      "ConnectorDiscoveryNonRetryable",
    )
  }
  if (err instanceof KubernetesDiscoveryError && !err.retryable) {
    return ApplicationFailure.nonRetryable(
      err.message,
      "KubernetesDiscoveryNonRetryable",
    )
  }
  if (err instanceof SsrfBlockedUrlError) {
    return ApplicationFailure.nonRetryable(
      err.reason || err.message,
      "SsrfBlockedUrl",
    )
  }
  if (err instanceof SecretResolutionError) {
    return ApplicationFailure.nonRetryable(
      err.reason || err.message,
      "SecretResolutionFailed",
    )
  }
  if (err instanceof MissingCapabilityTokenError) {
    return ApplicationFailure.nonRetryable(
      err.reason || err.message,
      "MissingCapabilityToken",
    )
  }
  if (err instanceof RpcCallError && NON_RETRYABLE_RPC_CODES.has(err.code)) {
    return ApplicationFailure.nonRetryable(
      err.message,
      `RpcNonRetryable_${err.code}`,
    )
  }
  return err instanceof Error ? err : new Error(String(err))
}

/**
 * Unwraps Effect `Exit` at the Temporal Activity promise boundary (`K08`),
 * ensuring `ApplicationFailure` (and its `nonRetryable` classification) is NEVER hidden
 * inside Effect's `FiberFailure` wrapper.
 */
export const runEffectActivity = async <A, E, R>(
  eff: Effect.Effect<A, E, R>,
  layer: Layer.Layer<R, never, never>,
): Promise<A> => {
  const exit = await Effect.runPromiseExit(
    eff.pipe(
      Effect.provide(layer),
      Effect.mapError(mapActivityErrorToTemporal),
    ),
  )
  if (Exit.isSuccess(exit)) {
    return exit.value
  }
  if (Cause.isInterruptedOnly(exit.cause)) {
    throw new Error("Temporal activity Effect fiber interrupted")
  }
  const squashed = Cause.squash(exit.cause)
  if (squashed instanceof ApplicationFailure) {
    throw squashed
  }
  if (squashed instanceof Error) {
    throw squashed
  }
  throw new Error(String(squashed))
}

const extractSidTargetHints = (
  targetResourceUri: string,
  toolInput: Readonly<Record<string, unknown>>,
): {
  readonly cluster?: string
  readonly namespace?: string
  readonly application?: string
  readonly repo?: string
  readonly projectPath?: string
} => {
  const uri = targetResourceUri.trim()
  let cluster: string | undefined
  let namespace: string | undefined
  let application: string | undefined

  // `sid:resource:k8s:<cluster>:<namespace>/<kind>/<name>` or `sid:rfs:argocd:<cluster>:<namespace>/<app>`
  const k8sOrArgo = /^sid:(?:resource|rfs):(?:k8s|argocd):([^:/]+):([^/]+)\/(.+)$/.exec(
    uri,
  )
  if (k8sOrArgo) {
    cluster = k8sOrArgo[1]?.trim()
    namespace = k8sOrArgo[2]?.trim()
    if (uri.startsWith("sid:rfs:argocd:")) {
      application = k8sOrArgo[3]?.trim()
    }
  } else {
    // Legacy `sid:resource:k8s:<cluster>:deploy/<name>`
    const legacyCluster = /^sid:resource:k8s:([^:/]+):(?:deploy|sts|ds|pod)\//.exec(uri)
    if (legacyCluster) {
      cluster = legacyCluster[1]?.trim()
    }
  }

  if (typeof toolInput["namespace"] === "string" && toolInput["namespace"].trim()) {
    namespace = toolInput["namespace"].trim()
  }
  if (typeof toolInput["application"] === "string" && toolInput["application"].trim()) {
    application = toolInput["application"].trim()
  }
  const repo =
    typeof toolInput["repo"] === "string" && toolInput["repo"].trim()
      ? toolInput["repo"].trim()
      : undefined
  const projectPath =
    typeof toolInput["project_path"] === "string" && toolInput["project_path"].trim()
      ? toolInput["project_path"].trim()
      : undefined

  return {
    ...(cluster ? { cluster } : {}),
    ...(namespace ? { namespace } : {}),
    ...(application ? { application } : {}),
    ...(repo ? { repo } : {}),
    ...(projectPath ? { projectPath } : {}),
  }
}

const scoreRemediationBindingCandidate = (
  binding: ConnectorBinding,
  targetResourceUri: string,
  toolInput: Readonly<Record<string, unknown>>,
): number => {
  const cfg = parsePropertiesRecord(binding.configPayloadJson)
  const hints = extractSidTargetHints(targetResourceUri, toolInput)
  let score = 0

  const sidPrefixes = cfg["target_sid_prefixes"] ?? cfg["sid_prefixes"]
  if (Array.isArray(sidPrefixes)) {
    for (const p of sidPrefixes) {
      if (
        typeof p === "string" &&
        p.trim() !== "" &&
        targetResourceUri.startsWith(p.trim())
      ) {
        score += 100
      }
    }
  }
  if (
    typeof cfg["target_sid_uri"] === "string" &&
    cfg["target_sid_uri"].trim() === targetResourceUri.trim()
  ) {
    score += 150
  }

  const cfgCluster =
    typeof cfg["cluster_name"] === "string" ? cfg["cluster_name"].trim() : ""
  if (cfgCluster && hints.cluster) {
    if (cfgCluster.toLowerCase() === hints.cluster.toLowerCase()) {
      score += 50
    } else {
      score -= 10
    }
  }

  const cfgNamespaces = cfg["namespaces"] ?? cfg["allowed_namespaces"]
  if (Array.isArray(cfgNamespaces) && hints.namespace) {
    const lowerNs = hints.namespace.toLowerCase()
    const matchesNs = cfgNamespaces.some(
      (n) => typeof n === "string" && n.trim().toLowerCase() === lowerNs,
    )
    score += matchesNs ? 40 : -10
  }

  const cfgApps = cfg["applications"] ?? (cfg["application"] ? [cfg["application"]] : undefined)
  if (Array.isArray(cfgApps) && hints.application) {
    const lowerApp = hints.application.toLowerCase()
    const matchesApp = cfgApps.some(
      (a) => typeof a === "string" && a.trim().toLowerCase() === lowerApp,
    )
    score += matchesApp ? 60 : -10
  }

  if (hints.repo) {
    const cfgOrg = typeof cfg["org"] === "string" ? cfg["org"].trim() : ""
    const cfgRepo = typeof cfg["repo"] === "string" ? cfg["repo"].trim() : ""
    if (
      cfgOrg &&
      cfgRepo &&
      `${cfgOrg}/${cfgRepo}`.toLowerCase() === hints.repo.toLowerCase()
    ) {
      score += 80
    }
  }

  if (
    hints.projectPath &&
    typeof cfg["project_path"] === "string" &&
    cfg["project_path"].trim().toLowerCase() === hints.projectPath.toLowerCase()
  ) {
    score += 80
  }

  return score
}

export type RemediationBindingResolutionResult =
  | {
      readonly ok: true
      readonly binding?: ConnectorBinding
      readonly sourceConnectorBindingId: string
    }
  | {
      readonly ok: false
      readonly reason: string
      readonly sourceConnectorBindingId: string
    }

/**
 * Dynamically resolves the authoritative remediation `ConnectorBinding` for
 * `(tenantId, targetResourceUri, proposedToolName)` while preserving observability alert-source
 * bindings strictly for provenance (`K05`). Never relies on alphabetical `binding.name` ordering!
 */
export const resolveRemediationConnectorBinding = (params: {
  readonly tenantId: string
  readonly initialConnectorBindingId: string
  readonly initialSourceConnectorBindingId?: string
  readonly initialBinding?: ConnectorBinding
  readonly targetResourceUri: string
  readonly proposedToolName: string
  readonly toolInput: Readonly<Record<string, unknown>>
  readonly connectorRegistry: ReadonlyArray<ConnectorDefinition<any, any>>
  readonly k8sConnectorEnabled: boolean
}): Effect.Effect<RemediationBindingResolutionResult, never, OpenMspRpc> =>
  Effect.gen(function* () {
    const rpc = yield* OpenMspRpc
    const initialId = params.initialConnectorBindingId.trim()
    let sourceBindingId = (params.initialSourceConnectorBindingId ?? "").trim()

    const compatibleConnectors = params.connectorRegistry.filter(
      (c) =>
        c.category !== "observability" &&
        (params.k8sConnectorEnabled || c.id !== "cloud.kubernetes") &&
        c.mcpTools.some((t) => t.name === params.proposedToolName),
    )
    const compatibleTypes = new Set(compatibleConnectors.map((c) => c.id))

    const initialConnectorDef = params.initialBinding?.connectorType
      ? params.connectorRegistry.find(
          (c) => c.id === params.initialBinding!.connectorType,
        )
      : undefined

    const initialIsObservability =
      initialConnectorDef?.category === "observability" ||
      (params.initialBinding?.connectorType ?? "").startsWith("observability.")

    if (initialIsObservability && initialId && !sourceBindingId) {
      sourceBindingId = initialId
    }

    // 1. If caller explicitly pinned a compatible non-observability binding, honour it strictly!
    if (params.initialBinding && !initialIsObservability) {
      if (!params.initialBinding.enabled) {
        return {
          ok: false as const,
          reason: "connector_binding_disabled",
          sourceConnectorBindingId: sourceBindingId,
        }
      }
      if (
        params.initialBinding.connectorType === "cloud.kubernetes" &&
        !params.k8sConnectorEnabled
      ) {
        return {
          ok: false as const,
          reason: "connector_disabled:cloud.kubernetes",
          sourceConnectorBindingId: sourceBindingId,
        }
      }
      if (
        params.initialBinding.connectorType &&
        compatibleTypes.size > 0 &&
        !compatibleTypes.has(params.initialBinding.connectorType)
      ) {
        return {
          ok: false as const,
          reason: `tool_connector_type_mismatch:${params.proposedToolName}!=${params.initialBinding.connectorType}`,
          sourceConnectorBindingId: sourceBindingId,
        }
      }
      return {
        ok: true as const,
        binding: params.initialBinding,
        sourceConnectorBindingId: sourceBindingId,
      }
    }

    // 2. Otherwise (empty binding from NormalizedInboundAlarm OR observability alert-source binding),
    //    discover eligible enabled remediation bindings for this tenant via ConnectorService.ListConnectorBindings!
    if (compatibleTypes.size === 0) {
      return {
        ok: false as const,
        reason: `no_compatible_remediation_connector_for_tool:${params.proposedToolName}`,
        sourceConnectorBindingId: sourceBindingId,
      }
    }

    const listOpt =
      rpc.connector && typeof rpc.connector.listConnectorBindings === "function"
        ? yield* callRpc("ConnectorService.ListConnectorBindings", (signal) =>
            rpc.connector.listConnectorBindings(
              { tenantId: params.tenantId },
              { signal },
            ),
          ).pipe(Effect.option)
        : Option.none()

    if (Option.isNone(listOpt)) {
      if (initialIsObservability) {
        return {
          ok: false as const,
          reason: `no_remediation_connector_binding_for_tool:${params.proposedToolName}`,
          sourceConnectorBindingId: sourceBindingId,
        }
      }
      return {
        ok: true as const,
        ...(params.initialBinding ? { binding: params.initialBinding } : {}),
        sourceConnectorBindingId: sourceBindingId,
      }
    }

    const candidates = listOpt.value.bindings.filter(
      (b) =>
        b.enabled &&
        !b.connectorType.startsWith("observability.") &&
        compatibleTypes.has(b.connectorType),
    )

    if (candidates.length === 0) {
      return {
        ok: false as const,
        reason: `no_remediation_connector_binding_for_tool:${params.proposedToolName}`,
        sourceConnectorBindingId: sourceBindingId,
      }
    }

    if (candidates.length === 1) {
      return {
        ok: true as const,
        binding: candidates[0]!,
        sourceConnectorBindingId: sourceBindingId,
      }
    }

    const scored = candidates
      .map((binding) => ({
        binding,
        score: scoreRemediationBindingCandidate(
          binding,
          params.targetResourceUri,
          params.toolInput,
        ),
      }))
      .sort((a, b) => b.score - a.score)

    const best = scored[0]!
    const runnerUp = scored[1]!
    if (best.score > runnerUp.score) {
      return {
        ok: true as const,
        binding: best.binding,
        sourceConnectorBindingId: sourceBindingId,
      }
    }

    // Multiple bindings qualify with equal specificity (never pick arbitrarily by binding.name!)
    const tiedIds = scored
      .filter((s) => s.score === best.score)
      .map((s) => s.binding.id)
      .sort()
    return {
      ok: false as const,
      reason: `ambiguous_remediation_connector_bindings:${tiedIds.join(",")}`,
      sourceConnectorBindingId: sourceBindingId,
    }
  })

const parseEdgeOutputMeta = (
  outputSummary: string | undefined,
): {
  readonly awaitingExternalMerge: boolean
  readonly pullRequestUrl?: string
  readonly outcome?: string
} => {
  if (!outputSummary || !outputSummary.trim()) {
    return { awaitingExternalMerge: false }
  }
  try {
    const parsed = JSON.parse(outputSummary) as unknown
    if (!isRecord(parsed)) {
      return { awaitingExternalMerge: false }
    }
    const outcome =
      typeof parsed["outcome"] === "string" ? parsed["outcome"].trim() : undefined
    const awaitingExternalMerge =
      parsed["awaitingExternalMerge"] === true || outcome === "CHANGE_SUBMITTED"
    const pullRequestUrl =
      typeof parsed["pullRequestUrl"] === "string"
        ? parsed["pullRequestUrl"].trim()
        : typeof parsed["webUrl"] === "string"
          ? parsed["webUrl"].trim()
          : undefined
    return {
      awaitingExternalMerge,
      ...(pullRequestUrl ? { pullRequestUrl } : {}),
      ...(outcome ? { outcome } : {}),
    }
  } catch {
    return { awaitingExternalMerge: false }
  }
}

export const createOpenMspTemporalActivities = (
  options: TemporalActivityRuntimeOptions,
): OpenMspTemporalActivities => {
  const baseUrl = options.controlPlaneUrl.replace(/\/+$/, "")
  const doFetch = options.fetchFn ?? globalThis.fetch
  const k8sEnabled = isKubernetesConnectorEnabledFromEnv(options.k8sConnectorEnabled)
  const connectorRegistry = options.connectorRegistry ?? DAY1_CONNECTOR_REGISTRY
  const registry = options.toolRegistry ?? DAY1_MCP_TOOLS_BY_NAME
  const provisioners = createDefaultServiceOrderProvisioners(
    options.serviceOrderProvisioners,
  )
  const submissionReceiptStore =
    options.submissionReceiptStore ?? new Map<string, StoredProviderSubmissionReceipt>()
  const priorSnapshotStore =
    options.priorSnapshotStore ?? new Map<string, ServiceOrderPriorSnapshot>()

  const transportLayer = options.allowLoopbackForLocalTest
    ? Layer.succeed(ConnectorHttpTransportConfig, {
        allowLoopbackForLocalTest: true,
      })
    : Layer.empty

  const fullLayer = Layer.mergeAll(options.runtimeLayer, transportLayer)

  const runActivityEffect = <A, E>(
    eff: Effect.Effect<A, E, OpenMspRpc | TriageReasoningModel | SecretVault>,
  ): Promise<A> => runEffectActivity(eff, fullLayer)

  const appendTraceFrame = (
    rpc: OpenMspRpc["Type"],
    params: {
      readonly tenantId: string
      readonly agentExecutionId: string
      readonly stepIndex: bigint
      readonly phase: TracePhase
      readonly summary: string
      readonly tokenizedDetailJson: string
      readonly frameId: string
    },
  ) =>
    callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
      rpc.intelligence.appendAgentTraceFrames(
        {
          tenantId: params.tenantId,
          agentExecutionId: params.agentExecutionId,
          frames: [
            {
              stepIndex: params.stepIndex,
              phase: params.phase,
              summary: params.summary,
              tokenizedDetailJson: params.tokenizedDetailJson,
              frameId: params.frameId,
            },
          ],
        },
        { signal },
      ),
    )

  const bestEffortTransitionOrderItem = (
    rpc: OpenMspRpc["Type"],
    req: {
      readonly idempotencyKey: string
      readonly tenantId: string
      readonly orderWorkItemId: string
      readonly itemCode: string
      readonly targetItemState: string
      readonly provisionedTargetCfsUri?: string
    },
  ) => {
    if (
      !req.orderWorkItemId ||
      !rpc.operations ||
      typeof rpc.operations.transitionServiceOrderItem !== "function"
    ) {
      return Effect.void
    }
    return callRpc("OperationsService.TransitionServiceOrderItem", (signal) =>
      rpc.operations.transitionServiceOrderItem(req, { signal }),
    ).pipe(
      Effect.asVoid,
      Effect.catchIf(
        (err): err is RpcCallError =>
          err instanceof RpcCallError && (err.code === 5 || err.code === 12),
        () => Effect.void,
      ),
    )
  }

  return {
    prepareAndEvaluateTriageActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          const model = yield* TriageReasoningModel

          const created = yield* callRpc(
            "IntelligenceService.CreateAgentExecution",
            (signal) =>
              rpc.intelligence.createAgentExecution(
                {
                  idempotencyKey: `exec-${input.workflowId}-${input.runId}`,
                  tenantId: input.tenantId,
                  workItemId: input.workItemId,
                  temporalWorkflowId: input.workflowId,
                  temporalRunId: input.runId,
                  taintedUntrustedInput: input.taintedUntrustedInput,
                  llmProviderModel: model.modelId,
                },
                { signal },
              ),
          )
          const agentExecutionId = created.execution?.id ?? ""
          if (!agentExecutionId) {
            return yield* Effect.fail(
              new Error("Control plane returned empty agent_execution_id"),
            )
          }

          yield* appendTraceFrame(rpc, {
            tenantId: input.tenantId,
            agentExecutionId,
            stepIndex: 1n,
            phase: TracePhase.OBSERVE,
            summary: `Temporal workflow ${input.workflowId} observing alarm ${input.alarmId} on ${input.affectedResourceUri}`,
            tokenizedDetailJson: JSON.stringify({
              alarmId: input.alarmId,
              probableCause: input.probableCause,
              severity: input.severity,
              ...(input.sourceConnectorBindingId
                ? { sourceConnectorBindingId: input.sourceConnectorBindingId }
                : {}),
            }),
            frameId: `${agentExecutionId}:observe`,
          })

          const [blastRadius, recentChanges, initialBindingOpt] = yield* Effect.all(
            [
              callRpc("TopologyService.GetBlastRadius", (signal) =>
                rpc.topology.getBlastRadius(
                  {
                    targetTenantId: input.tenantId,
                    targetSidUris: [input.affectedResourceUri],
                  },
                  { signal },
                ),
              ),
              callRpc("TopologyService.CorrelateRecentChanges", (signal) =>
                rpc.topology.correlateRecentChanges(
                  {
                    tenantId: input.tenantId,
                    originSidUri: input.affectedResourceUri,
                    lookbackSeconds: 7200,
                    maxHops: 4,
                  },
                  { signal },
                ),
              ),
              input.connectorBindingId &&
              rpc.connector &&
              typeof rpc.connector.getConnectorBinding === "function"
                ? callRpc("ConnectorService.GetConnectorBinding", (signal) =>
                    rpc.connector.getConnectorBinding(
                      {
                        tenantId: input.tenantId,
                        connectorBindingId: input.connectorBindingId,
                      },
                      { signal },
                    ),
                  ).pipe(Effect.option)
                : Effect.succeed(Option.none()),
            ],
            { concurrency: 3 },
          )

          const hypothesis = yield* model.synthesizeRemediation({
            tenantId: input.tenantId,
            alarmProblem:
              input.specificProblem || input.probableCause || "Service degradation",
            affectedResourceUri: input.affectedResourceUri,
            impactedServices: blastRadius.authorizedImpactedServices,
            recentChanges: recentChanges.changes,
          })

          const initialBinding = Option.isSome(initialBindingOpt)
            ? initialBindingOpt.value.binding
            : undefined

          // C-02: Strip any untrusted `endpoint_url` proposed by the LLM; base origin is strictly
          // locked to PostgreSQL `ConnectorBinding.configPayloadJson`!
          const { endpoint_url: _strippedUntrustedEndpoint, ...sanitizedModelInput } =
            hypothesis.proposedToolInput

          const proposedTargetUri =
            typeof sanitizedModelInput["target_sid_uri"] === "string"
              ? sanitizedModelInput["target_sid_uri"].trim()
              : ""
          const expectedResourceUri = input.affectedResourceUri.trim()
          const proposedToolName = hypothesis.proposedMcpTool.trim()

          yield* appendTraceFrame(rpc, {
            tenantId: input.tenantId,
            agentExecutionId,
            stepIndex: 2n,
            phase: TracePhase.GRAPH_CORRELATE,
            summary: hypothesis.rootCauseMarkdown,
            tokenizedDetailJson: JSON.stringify({
              impactedCfsCount: blastRadius.authorizedImpactedServices.length,
              correlatedChanges: recentChanges.changes.length,
              confidence: hypothesis.confidence,
              proposedMcpTool: proposedToolName,
            }),
            frameId: `${agentExecutionId}:correlate`,
          })

          const returnTerminalObserve = (params: {
            readonly gateOutcome:
              | "OBSERVED_NO_ACTION"
              | "OBSERVE_ONLY_UNCONFIGURED"
              | "OBSERVE_ONLY_OR_DENIED"
            readonly executionStatus: "OBSERVED_NO_ACTION" | "DENIED_BY_POLICY"
            readonly reasons: ReadonlyArray<string>
            readonly sourceConnectorBindingId: string
            readonly remediationBinding?: ConnectorBinding
            readonly summary: string
            readonly frameSuffix: string
          }) =>
            Effect.gen(function* () {
              yield* appendTraceFrame(rpc, {
                tenantId: input.tenantId,
                agentExecutionId,
                stepIndex: 3n,
                phase: TracePhase.COMPLETE,
                summary: params.summary,
                tokenizedDetailJson: JSON.stringify({
                  executionStatus: params.executionStatus,
                  outcome: params.gateOutcome,
                  denyReasons: params.reasons,
                  ...(params.sourceConnectorBindingId
                    ? { sourceConnectorBindingId: params.sourceConnectorBindingId }
                    : {}),
                }),
                frameId: `${agentExecutionId}:${params.frameSuffix}`,
              })
              const b = params.remediationBinding
              const plane: ExecutionPlane =
                b?.executionPlane === "EDGE_MTLS" ? "EDGE_MTLS" : "CONTROL_PLANE"
              return {
                tenantId: input.tenantId,
                agentExecutionId,
                connectorBindingId: b?.id || "",
                ...(params.sourceConnectorBindingId
                  ? { sourceConnectorBindingId: params.sourceConnectorBindingId }
                  : {}),
                executionPlane: plane,
                edgeZone: b?.edgeZone || "",
                secretRefUri: b?.secretRefUri || "",
                rootCauseMarkdown: hypothesis.rootCauseMarkdown,
                proposedMcpTool: "",
                proposedToolInputJson: "{}",
                expectedPreconditionRevision: "",
                gateOutcome: params.gateOutcome,
                actionCapabilityToken: "",
                capabilityTokenJti: "",
                approvalRequestId: "",
                denyReasons: params.reasons,
              }
            })

          const fallbackSourceId =
            (input.sourceConnectorBindingId ?? "").trim() ||
            (initialBinding?.connectorType?.startsWith("observability.")
              ? initialBinding.id
              : "")

          // K02: Fail closed when LLM API URL is unconfigured
          if (
            hypothesis.observeOnlyReason === "OBSERVE_ONLY_UNCONFIGURED" ||
            model.modelId === UNCONFIGURED_REASONING_MODEL_ID
          ) {
            return yield* returnTerminalObserve({
              gateOutcome: "OBSERVE_ONLY_UNCONFIGURED",
              executionStatus: "OBSERVED_NO_ACTION",
              reasons: ["OBSERVE_ONLY_UNCONFIGURED"],
              sourceConnectorBindingId: fallbackSourceId,
              summary:
                "Triage completed observe-only: LLM reasoning endpoint is unconfigured (OBSERVE_ONLY_UNCONFIGURED)",
              frameSuffix: "observe-unconfigured",
            })
          }

          // K09: Explicit terminal OBSERVED_NO_ACTION frame when model proposes no mutation
          if (!proposedToolName) {
            return yield* returnTerminalObserve({
              gateOutcome: "OBSERVED_NO_ACTION",
              executionStatus: "OBSERVED_NO_ACTION",
              reasons: ["observe_only_no_mutation_proposed"],
              sourceConnectorBindingId: fallbackSourceId,
              summary:
                "Triage completed observe-only: no automated remediation action proposed (OBSERVED_NO_ACTION)",
              frameSuffix: "observed-no-action",
            })
          }

          // H-10: Prevent prompt-injected telemetry from redirecting remediation onto a different SID URI!
          if (
            proposedTargetUri !== "" &&
            expectedResourceUri !== "" &&
            proposedTargetUri !== expectedResourceUri
          ) {
            return yield* returnTerminalObserve({
              gateOutcome: "OBSERVE_ONLY_OR_DENIED",
              executionStatus: "DENIED_BY_POLICY",
              reasons: ["target_sid_uri_mismatch_with_affected_resource"],
              sourceConnectorBindingId: fallbackSourceId,
              summary:
                "Remediation proposal downgraded: target_sid_uri mismatch with affected resource",
              frameSuffix: "denied-target-mismatch",
            })
          }

          // C-05: Reject unregistered tools and `read_only` tools masquerading as remediations
          const candidateTool = registry.get(proposedToolName)
          if (!candidateTool) {
            return yield* returnTerminalObserve({
              gateOutcome: "OBSERVE_ONLY_OR_DENIED",
              executionStatus: "DENIED_BY_POLICY",
              reasons: [`unregistered_mcp_tool:${proposedToolName}`],
              sourceConnectorBindingId: fallbackSourceId,
              summary: `Remediation proposal downgraded: unregistered tool "${proposedToolName}"`,
              frameSuffix: "denied-unregistered-tool",
            })
          }
          if (candidateTool.mutationClass === "read_only") {
            return yield* returnTerminalObserve({
              gateOutcome: "OBSERVE_ONLY_OR_DENIED",
              executionStatus: "DENIED_BY_POLICY",
              reasons: [`read_only_tool_not_valid_remediation:${proposedToolName}`],
              sourceConnectorBindingId: fallbackSourceId,
              summary: `Remediation proposal downgraded: read_only tool "${proposedToolName}" cannot mutate`,
              frameSuffix: "denied-readonly-tool",
            })
          }
          if (proposedToolName.startsWith("k8s.") && !k8sEnabled) {
            return yield* returnTerminalObserve({
              gateOutcome: "OBSERVE_ONLY_OR_DENIED",
              executionStatus: "DENIED_BY_POLICY",
              reasons: ["connector_disabled:cloud.kubernetes"],
              sourceConnectorBindingId: fallbackSourceId,
              summary:
                "Remediation proposal downgraded: Kubernetes connector is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)",
              frameSuffix: "denied-k8s-disabled",
            })
          }

          // K05: Resolve remediation connector binding dynamically by (tenantId, targetResourceUri, proposedToolName),
          // preserving alert-source observability binding separately for provenance!
          const bindingResolution = yield* resolveRemediationConnectorBinding({
            tenantId: input.tenantId,
            initialConnectorBindingId: input.connectorBindingId,
            ...(input.sourceConnectorBindingId
              ? { initialSourceConnectorBindingId: input.sourceConnectorBindingId }
              : {}),
            ...(initialBinding ? { initialBinding } : {}),
            targetResourceUri: expectedResourceUri,
            proposedToolName,
            toolInput: sanitizedModelInput,
            connectorRegistry,
            k8sConnectorEnabled: k8sEnabled,
          })

          if (!bindingResolution.ok) {
            return yield* returnTerminalObserve({
              gateOutcome: "OBSERVE_ONLY_OR_DENIED",
              executionStatus: "DENIED_BY_POLICY",
              reasons: [bindingResolution.reason],
              sourceConnectorBindingId: bindingResolution.sourceConnectorBindingId,
              summary: `Remediation proposal downgraded: ${bindingResolution.reason}`,
              frameSuffix: "denied-binding-resolution",
            })
          }

          const binding = bindingResolution.binding
          const sourceConnectorBindingId = bindingResolution.sourceConnectorBindingId
          const executionPlane: ExecutionPlane =
            binding?.executionPlane === "EDGE_MTLS" ? "EDGE_MTLS" : "CONTROL_PLANE"
          const edgeZone = binding?.edgeZone || ""
          const secretRefUri = binding?.secretRefUri || ""
          const configuredEndpoint = extractEndpointFromBindingConfig(
            binding?.configPayloadJson,
          )

          const enrichedToolInput: Record<string, unknown> = {
            ...sanitizedModelInput,
            ...(expectedResourceUri !== "" &&
            sanitizedModelInput["target_sid_uri"] === undefined
              ? { target_sid_uri: expectedResourceUri }
              : {}),
            ...(configuredEndpoint ? { endpoint_url: configuredEndpoint } : {}),
          }
          const proposedToolInputJson = JSON.stringify(enrichedToolInput)
          const expectedPreconditionRevision =
            typeof enrichedToolInput["expected_current_revision"] === "string" &&
            enrichedToolInput["expected_current_revision"].trim() !== ""
              ? enrichedToolInput["expected_current_revision"].trim()
              : typeof enrichedToolInput["expected_resource_version"] === "string" &&
                  enrichedToolInput["expected_resource_version"].trim() !== ""
                ? enrichedToolInput["expected_resource_version"].trim()
                : ""

          const effectiveBindingId =
            binding?.id ||
            (sourceConnectorBindingId === input.connectorBindingId.trim()
              ? ""
              : input.connectorBindingId.trim())

          const decision = yield* callRpc(
            "IntelligenceService.EvaluateAgentAction",
            (signal) =>
              rpc.intelligence.evaluateAgentAction(
                {
                  idempotencyKey: `eval-${input.workflowId}-${input.runId}`,
                  tenantId: input.tenantId,
                  agentExecutionId,
                  workItemId: input.workItemId,
                  mcpToolName: proposedToolName,
                  proposedToolInputJson,
                  modelReportedConfidence: hypothesis.confidence,
                  connectorBindingId: effectiveBindingId,
                  expectedTargetPreconditionRevision: expectedPreconditionRevision,
                },
                { signal },
              ),
          )

          if (decision.outcome === PolicyOutcome.ALLOW_AUTO) {
            return {
              tenantId: input.tenantId,
              agentExecutionId,
              connectorBindingId: effectiveBindingId,
              ...(sourceConnectorBindingId ? { sourceConnectorBindingId } : {}),
              executionPlane,
              edgeZone,
              secretRefUri,
              rootCauseMarkdown: hypothesis.rootCauseMarkdown,
              proposedMcpTool: proposedToolName,
              proposedToolInputJson,
              expectedPreconditionRevision,
              gateOutcome: "ALLOW_AUTO" as const,
              actionCapabilityToken: decision.actionCapabilityToken,
              capabilityTokenJti: decision.capabilityTokenJti,
              approvalRequestId: "",
              denyReasons: [],
            }
          }

          if (decision.outcome === PolicyOutcome.REQUIRE_HUMAN_APPROVAL) {
            yield* appendTraceFrame(rpc, {
              tenantId: input.tenantId,
              agentExecutionId,
              stepIndex: 3n,
              phase: TracePhase.AWAITING_APPROVAL,
              summary: `Paused on Four-Eyes Quorum (${decision.approvalRequestId}) awaiting signal openmsp.approval.decided`,
              tokenizedDetailJson: JSON.stringify({
                approvalRequestId: decision.approvalRequestId,
                executionPlane,
                remediationConnectorBindingId: effectiveBindingId,
                ...(sourceConnectorBindingId ? { sourceConnectorBindingId } : {}),
              }),
              frameId: `${agentExecutionId}:awaiting-approval:${decision.approvalRequestId}`,
            })
            return {
              tenantId: input.tenantId,
              agentExecutionId,
              connectorBindingId: effectiveBindingId,
              ...(sourceConnectorBindingId ? { sourceConnectorBindingId } : {}),
              executionPlane,
              edgeZone,
              secretRefUri,
              rootCauseMarkdown: hypothesis.rootCauseMarkdown,
              proposedMcpTool: proposedToolName,
              proposedToolInputJson,
              expectedPreconditionRevision,
              gateOutcome: "REQUIRE_HUMAN_APPROVAL" as const,
              actionCapabilityToken: "",
              capabilityTokenJti: "",
              approvalRequestId: decision.approvalRequestId,
              denyReasons: [],
            }
          }

          const reasons =
            decision.denyReasons.length > 0 ? decision.denyReasons : ["policy_denied"]
          return yield* returnTerminalObserve({
            gateOutcome: "OBSERVE_ONLY_OR_DENIED",
            executionStatus: "DENIED_BY_POLICY",
            reasons,
            sourceConnectorBindingId,
            ...(binding ? { remediationBinding: binding } : {}),
            summary: `Action denied by OPA policy (${reasons.join(", ")})`,
            frameSuffix: "policy-denied",
          })
        }),
      ),

    submitProviderRemediationActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          const ambientVerifier = yield* Effect.serviceOption(CapabilityVerifier)
          const receiptKey = `${input.tenantId}|${input.agentExecutionId}|${input.approvalRequestId ?? ""}|${input.mcpToolName}`
          const traceFrameId = `${input.agentExecutionId}:act-mcp:${input.approvalRequestId || "auto"}`

          const emitSubmissionTrace = (res: SubmitProviderRemediationResult) =>
            appendTraceFrame(rpc, {
              tenantId: input.tenantId,
              agentExecutionId: input.agentExecutionId,
              stepIndex: 4n,
              phase: TracePhase.ACT_MCP,
              summary:
                res.outcome === "CHANGE_SUBMITTED"
                  ? `Submitted external change request via ${input.mcpToolName} (${res.pullRequestUrl ?? res.providerReceipt}) awaiting merge`
                  : `Submitted ${input.mcpToolName} (${res.providerReceipt}) under single-use JTI ${input.capabilityTokenJti}`,
              tokenizedDetailJson: JSON.stringify({
                outcome: res.outcome,
                providerReceipt: res.providerReceipt,
                ...(res.targetRevision ? { targetRevision: res.targetRevision } : {}),
                ...(res.targetGeneration !== undefined
                  ? { targetGeneration: res.targetGeneration }
                  : {}),
                ...(res.pullRequestUrl ? { pullRequestUrl: res.pullRequestUrl } : {}),
                ...(res.awaitingExternalMerge ? { awaitingExternalMerge: true } : {}),
              }),
              frameId: traceFrameId,
            })

          const existingReceipt = submissionReceiptStore.get(receiptKey)
          if (existingReceipt?.state === "completed" && existingReceipt.result) {
            if (!existingReceipt.traced) {
              yield* emitSubmissionTrace(existingReceipt.result)
              submissionReceiptStore.set(receiptKey, {
                ...existingReceipt,
                traced: true,
              })
            }
            return existingReceipt.result
          }

          if (input.mcpToolName.startsWith("k8s.") && !k8sEnabled) {
            return yield* Effect.fail(
              new ConnectorUnconfiguredError({
                connectorId: input.connectorBindingId,
                toolName: input.mcpToolName,
                message:
                  "Kubernetes connector is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)",
                retryable: false,
              }),
            )
          }

          const resolvedTool = registry.get(input.mcpToolName)
          if (!resolvedTool) {
            return yield* Effect.fail(
              new ConnectorToolError({
                connectorId: input.connectorBindingId,
                toolName: input.mcpToolName,
                message: `Unregistered MCP tool "${input.mcpToolName}"`,
                retryable: false,
              }),
            )
          }
          if (resolvedTool.mutationClass === "read_only") {
            return yield* Effect.fail(
              new ConnectorToolError({
                connectorId: input.connectorBindingId,
                toolName: input.mcpToolName,
                message: `read_only MCP tool "${input.mcpToolName}" cannot execute as a mutating remediation`,
                retryable: false,
              }),
            )
          }

          // Load authoritative ConnectorBinding to pin outbound origin (`C-02`) and verify `CONTROL_PLANE`!
          const bindingOpt =
            input.connectorBindingId &&
            rpc.connector &&
            typeof rpc.connector.getConnectorBinding === "function"
              ? yield* callRpc("ConnectorService.GetConnectorBinding", (signal) =>
                  rpc.connector.getConnectorBinding(
                    {
                      tenantId: input.tenantId,
                      connectorBindingId: input.connectorBindingId,
                    },
                    { signal },
                  ),
                ).pipe(Effect.option)
              : Option.none()
          const binding = Option.isSome(bindingOpt) ? bindingOpt.value.binding : undefined
          if (binding && (!binding.enabled || binding.executionPlane === "EDGE_MTLS")) {
            return yield* Effect.fail(
              new ConnectorToolError({
                connectorId: input.connectorBindingId,
                toolName: input.mcpToolName,
                message: `ConnectorBinding "${input.connectorBindingId}" is disabled or bound to EDGE_MTLS and cannot run on CONTROL_PLANE`,
                retryable: false,
              }),
            )
          }
          if (binding?.connectorType) {
            const ownerConnector = connectorRegistry.find(
              (c) => c.id === binding.connectorType,
            )
            if (
              ownerConnector &&
              !ownerConnector.mcpTools.some((t) => t.name === input.mcpToolName)
            ) {
              return yield* Effect.fail(
                new ConnectorToolError({
                  connectorId: input.connectorBindingId,
                  toolName: input.mcpToolName,
                  message: `Tool "${input.mcpToolName}" is incompatible with ConnectorBinding type "${binding.connectorType}"`,
                  retryable: false,
                }),
              )
            }
          }

          const configuredEndpoint = extractEndpointFromBindingConfig(
            binding?.configPayloadJson,
          )
          const configuredAuthMode = extractAuthModeFromBindingConfig(
            binding?.configPayloadJson,
          )
          const effectiveSecretRefUri = binding?.secretRefUri || input.secretRefUri

          let parsedInput: Record<string, unknown>
          try {
            const raw = JSON.parse(input.toolInputJson || "{}") as unknown
            parsedInput = isRecord(raw) ? raw : {}
          } catch (err) {
            return yield* Effect.fail(
              ApplicationFailure.nonRetryable(
                `Invalid toolInputJson: ${err instanceof Error ? err.message : String(err)}`,
                "InvalidToolInputJson",
              ),
            )
          }

          const toolEndpoint =
            configuredEndpoint ??
            (typeof parsedInput["endpoint_url"] === "string"
              ? parsedInput["endpoint_url"].trim()
              : undefined)

          // K04: If a previous attempt crashed/lost its HTTP response mid-flight after sending a mutation,
          // reconcile read-only against the provider BEFORE ever issuing a duplicate POST/PATCH!
          if (existingReceipt?.state === "ambiguous_in_flight") {
            const readOnlyCtx = {
              tenantId: input.tenantId,
              agentExecutionId: input.agentExecutionId,
              connectorBindingId: input.connectorBindingId,
              executionPlane: "CONTROL_PLANE" as const,
              secretRefUri: effectiveSecretRefUri,
              ...(configuredEndpoint ? { configuredEndpointUrl: configuredEndpoint } : {}),
              ...(configuredAuthMode ? { authMode: configuredAuthMode } : {}),
            }

            if (resolvedTool.name === "argocd.rollbackToRevision") {
              const app = String(parsedInput["application"] ?? "")
              const targetRev = String(parsedInput["target_revision"] ?? "")
              const probeOpt = yield* Effect.scoped(
                verifyArgoApplicationConvergence(readOnlyCtx, {
                  application: app,
                  expectedRevision: targetRev,
                  ...(toolEndpoint ? { endpointUrl: toolEndpoint } : {}),
                }),
              ).pipe(Effect.option)
              if (
                Option.isSome(probeOpt) &&
                (probeOpt.value.observedRevision === targetRev ||
                  probeOpt.value.operationPhase === "Running" ||
                  probeOpt.value.operationPhase === "Succeeded" ||
                  probeOpt.value.converged)
              ) {
                const reconciled: SubmitProviderRemediationResult = {
                  tenantId: input.tenantId,
                  agentExecutionId: input.agentExecutionId,
                  connectorBindingId: input.connectorBindingId,
                  mcpToolName: resolvedTool.name,
                  outcome: "SUBMITTED",
                  providerReceipt: `reconciled:argocd:${app}:${targetRev}:${input.agentExecutionId}`,
                  providerOutputJson: JSON.stringify(probeOpt.value),
                  syncedRevision: probeOpt.value.observedRevision,
                  targetRevision: targetRev,
                }
                submissionReceiptStore.set(receiptKey, {
                  state: "completed",
                  result: reconciled,
                  traced: false,
                  startedAtEpochMs: existingReceipt.startedAtEpochMs,
                })
                yield* emitSubmissionTrace(reconciled)
                submissionReceiptStore.set(receiptKey, {
                  state: "completed",
                  result: reconciled,
                  traced: true,
                  startedAtEpochMs: existingReceipt.startedAtEpochMs,
                })
                return reconciled
              }
            }

            return yield* Effect.fail(
              ApplicationFailure.nonRetryable(
                `Refusing duplicate external mutation for "${resolvedTool.name}" after an ambiguous in-flight submission; manual reconciliation required`,
                "AmbiguousProviderSubmission",
              ),
            )
          }

          // M3H-Q3 / C-07: Zero-token WAL/NATS bus redemption
          let effectiveCapabilityToken = input.actionCapabilityToken.trim()
          if (
            !effectiveCapabilityToken &&
            input.approvalRequestId &&
            input.approvalRequestId.trim() !== ""
          ) {
            const jwt = yield* Effect.tryPromise({
              try: async () => (await options.getBearerToken()).trim(),
              catch: (err) =>
                new Error(
                  `Failed to acquire worker Bearer JWT: ${err instanceof Error ? err.message : String(err)}`,
                ),
            })
            const redeemRes = yield* Effect.tryPromise({
              try: () =>
                doFetch(`${baseUrl}/internal/v1/kms/capability/redeem`, {
                  method: "POST",
                  headers: {
                    "Content-Type": "application/json",
                    ...(jwt ? { Authorization: `Bearer ${jwt}` } : {}),
                  },
                  signal: AbortSignal.timeout(5_000),
                  body: JSON.stringify({
                    tenant_id: input.tenantId,
                    approval_request_id: input.approvalRequestId!.trim(),
                    agent_execution_id: input.agentExecutionId,
                  }),
                }),
              catch: (err) =>
                new Error(
                  `Capability redeem request failed: ${err instanceof Error ? err.message : String(err)}`,
                ),
            })
            if (!redeemRes.ok) {
              const errText = yield* Effect.tryPromise({
                try: () => redeemRes.text(),
                catch: () => new Error("HTTP error"),
              })
              const msg = `Capability redeem failed (HTTP ${redeemRes.status}): ${errText.slice(0, 200)}`
              if (redeemRes.status >= 400 && redeemRes.status < 500) {
                return yield* Effect.fail(
                  ApplicationFailure.nonRetryable(msg, "CapabilityRedeemDenied"),
                )
              }
              return yield* Effect.fail(new Error(msg))
            }
            const redeemJson = yield* Effect.tryPromise({
              try: () =>
                redeemRes.json() as Promise<{ action_capability_token?: string }>,
              catch: (err) => new Error(String(err)),
            })
            effectiveCapabilityToken = (
              redeemJson.action_capability_token ?? ""
            ).trim()
          }

          const verifierLayer = Option.isSome(ambientVerifier)
            ? Layer.succeed(CapabilityVerifier, ambientVerifier.value)
            : Layer.provide(
                makeRpcCapabilityVerifierLayer,
                Layer.succeed(OpenMspRpc, rpc),
              )

          const startedAtEpochMs = Date.now()
          submissionReceiptStore.set(receiptKey, {
            state: "ambiguous_in_flight",
            startedAtEpochMs,
          })

          const rawOutput: unknown = yield* executeGatedMcpTool(
            resolvedTool,
            {
              tenantId: input.tenantId,
              agentExecutionId: input.agentExecutionId,
              connectorBindingId: input.connectorBindingId,
              executionPlane: "CONTROL_PLANE",
              secretRefUri: effectiveSecretRefUri,
              ...(configuredEndpoint
                ? { configuredEndpointUrl: configuredEndpoint }
                : {}),
              ...(configuredAuthMode ? { authMode: configuredAuthMode } : {}),
              ...(input.expectedPreconditionRevision
                ? { expectedPreconditionRevision: input.expectedPreconditionRevision }
                : {}),
              idempotencyKey: `act-mcp-${input.agentExecutionId}`,
              actionCapabilityToken: Redacted.make(effectiveCapabilityToken),
            },
            parsedInput,
          ).pipe(
            Effect.provide(verifierLayer),
            Effect.tapError((err) =>
              Effect.sync(() => {
                // Clean pre-flight / client-side failures never mutated upstream -> clear in-flight marker
                if (
                  err instanceof ConnectorUnconfiguredError ||
                  err instanceof SsrfBlockedUrlError ||
                  err instanceof SecretResolutionError ||
                  err instanceof MissingCapabilityTokenError ||
                  (err instanceof ConnectorToolError && !err.retryable)
                ) {
                  submissionReceiptStore.delete(receiptKey)
                }
              }),
            ),
          )

          const outObj = isRecord(rawOutput) ? rawOutput : {}
          const rawOutcome =
            typeof outObj["outcome"] === "string" ? outObj["outcome"].trim() : ""
          const awaitingExternalMerge =
            outObj["awaitingExternalMerge"] === true ||
            rawOutcome === "CHANGE_SUBMITTED" ||
            resolvedTool.name === "catalog.createRollbackPullRequest" ||
            resolvedTool.name === "catalog.createRevertMergeRequest"

          let submission: SubmitProviderRemediationResult

          if (awaitingExternalMerge) {
            const pullRequestUrl =
              typeof outObj["pullRequestUrl"] === "string"
                ? outObj["pullRequestUrl"]
                : typeof outObj["webUrl"] === "string"
                  ? outObj["webUrl"]
                  : undefined
            const pullRequestNumber =
              typeof outObj["pullRequestNumber"] === "number"
                ? outObj["pullRequestNumber"]
                : typeof outObj["mergeRequestIid"] === "number"
                  ? outObj["mergeRequestIid"]
                  : undefined
            submission = {
              tenantId: input.tenantId,
              agentExecutionId: input.agentExecutionId,
              connectorBindingId: input.connectorBindingId,
              mcpToolName: resolvedTool.name,
              outcome: "CHANGE_SUBMITTED",
              providerReceipt: `${resolvedTool.name}:${pullRequestNumber ?? "change"}:${pullRequestUrl ?? input.agentExecutionId}`,
              providerOutputJson: JSON.stringify(outObj),
              ...(pullRequestUrl ? { pullRequestUrl } : {}),
              ...(pullRequestNumber !== undefined ? { pullRequestNumber } : {}),
              awaitingExternalMerge: true,
            }
          } else if (rawOutcome === "FAILED") {
            const reason =
              typeof outObj["reason"] === "string"
                ? outObj["reason"]
                : `Provider submission for "${resolvedTool.name}" returned FAILED`
            submission = {
              tenantId: input.tenantId,
              agentExecutionId: input.agentExecutionId,
              connectorBindingId: input.connectorBindingId,
              mcpToolName: resolvedTool.name,
              outcome: "FAILED",
              providerReceipt: `${resolvedTool.name}:failed:${input.agentExecutionId}`,
              providerOutputJson: JSON.stringify(outObj),
              failureReason: reason,
            }
          } else if (resolvedTool.name === "argocd.rollbackToRevision") {
            const targetRevision =
              typeof outObj["targetRevision"] === "string" && outObj["targetRevision"]
                ? outObj["targetRevision"]
                : typeof parsedInput["target_revision"] === "string"
                  ? parsedInput["target_revision"]
                  : ""
            const syncedRevision =
              typeof outObj["syncedRevision"] === "string"
                ? outObj["syncedRevision"]
                : typeof outObj["observedRevision"] === "string"
                  ? outObj["observedRevision"]
                  : ""
            const providerOpId =
              typeof outObj["providerOperationId"] === "string" &&
              outObj["providerOperationId"]
                ? outObj["providerOperationId"]
                : `argocd:${String(outObj["application"] ?? parsedInput["application"] ?? "app")}:${targetRevision}:${input.agentExecutionId}`
            submission = {
              tenantId: input.tenantId,
              agentExecutionId: input.agentExecutionId,
              connectorBindingId: input.connectorBindingId,
              mcpToolName: resolvedTool.name,
              outcome: "SUBMITTED",
              providerReceipt: providerOpId,
              providerOutputJson: JSON.stringify(outObj),
              syncedRevision,
              targetRevision,
            }
          } else if (
            resolvedTool.name === "k8s.rolloutRestart" ||
            resolvedTool.name === "k8s.rolloutUndo" ||
            resolvedTool.name === "k8s.scaleWorkload"
          ) {
            const namespace = String(
              outObj["namespace"] ?? parsedInput["namespace"] ?? "",
            )
            const workloadKind = (
              resolvedTool.name === "k8s.rolloutUndo"
                ? "Deployment"
                : String(outObj["kind"] ?? parsedInput["kind"] ?? "Deployment")
            ) as "Deployment" | "StatefulSet" | "DaemonSet"
            const workloadName = String(
              resolvedTool.name === "k8s.rolloutUndo"
                ? (outObj["deploymentName"] ?? parsedInput["deployment_name"] ?? "")
                : (outObj["name"] ?? parsedInput["name"] ?? ""),
            )
            const targetGeneration =
              typeof outObj["targetGeneration"] === "number"
                ? outObj["targetGeneration"]
                : 1
            const newRv =
              typeof outObj["newResourceVersion"] === "string"
                ? outObj["newResourceVersion"]
                : typeof outObj["resourceVersion"] === "string"
                  ? outObj["resourceVersion"]
                  : ""
            const expectedReplicas =
              resolvedTool.name === "k8s.scaleWorkload" &&
              typeof parsedInput["target_replicas"] === "number"
                ? parsedInput["target_replicas"]
                : typeof outObj["newReplicas"] === "number"
                  ? outObj["newReplicas"]
                  : undefined
            submission = {
              tenantId: input.tenantId,
              agentExecutionId: input.agentExecutionId,
              connectorBindingId: input.connectorBindingId,
              mcpToolName: resolvedTool.name,
              outcome: "SUBMITTED",
              providerReceipt: `k8s:${namespace}/${workloadKind}/${workloadName}:gen=${targetGeneration}:rv=${newRv}`,
              providerOutputJson: JSON.stringify(outObj),
              syncedRevision: newRv,
              targetGeneration,
              namespace,
              workloadKind,
              workloadName,
              ...(expectedReplicas !== undefined ? { expectedReplicas } : {}),
            }
          } else if (resolvedTool.name === "k8s.deletePod") {
            const namespace = String(
              outObj["namespace"] ?? parsedInput["namespace"] ?? "",
            )
            const deletedPodName = String(
              outObj["deletedPodName"] ?? parsedInput["pod_name"] ?? "",
            )
            const deletedPodUid =
              typeof outObj["deletedPodUid"] === "string" &&
              outObj["deletedPodUid"].trim() !== ""
                ? outObj["deletedPodUid"].trim()
                : undefined
            const controllerOwnerKind = String(
              outObj["controllerOwnerKind"] ?? "ReplicaSet",
            ) as "ReplicaSet" | "StatefulSet" | "DaemonSet"
            const controllerOwnerName = String(outObj["controllerOwnerName"] ?? "")
            submission = {
              tenantId: input.tenantId,
              agentExecutionId: input.agentExecutionId,
              connectorBindingId: input.connectorBindingId,
              mcpToolName: resolvedTool.name,
              outcome: "SUBMITTED",
              providerReceipt: `k8s:deletePod:${namespace}/${deletedPodName}:${deletedPodUid ?? "no-uid"}`,
              providerOutputJson: JSON.stringify(outObj),
              namespace,
              deletedPodName,
              ...(deletedPodUid ? { deletedPodUid } : {}),
              controllerOwnerKind,
              controllerOwnerName,
            }
          } else {
            submission = {
              tenantId: input.tenantId,
              agentExecutionId: input.agentExecutionId,
              connectorBindingId: input.connectorBindingId,
              mcpToolName: resolvedTool.name,
              outcome: "SUBMITTED",
              providerReceipt: `${resolvedTool.name}:${input.agentExecutionId}`,
              providerOutputJson: JSON.stringify(outObj),
              ...(typeof outObj["syncedRevision"] === "string"
                ? { syncedRevision: outObj["syncedRevision"] }
                : {}),
            }
          }

          // Persist provider receipt BEFORE emitting trace frame (`K04`) so a transient trace RPC
          // failure + Temporal retry returns the cached receipt and NEVER replays the mutation!
          submissionReceiptStore.set(receiptKey, {
            state: "completed",
            result: submission,
            traced: false,
            startedAtEpochMs,
          })

          yield* emitSubmissionTrace(submission)

          submissionReceiptStore.set(receiptKey, {
            state: "completed",
            result: submission,
            traced: true,
            startedAtEpochMs,
          })

          return submission
        }),
      ),

    verifyRemediationConvergenceActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          const sub = input.submission

          if (sub.outcome === "CHANGE_SUBMITTED" || sub.awaitingExternalMerge === true) {
            return {
              tenantId: input.tenantId,
              agentExecutionId: input.agentExecutionId,
              converged: false,
              outcome: "WAITING_CHANGE" as const,
              verifiedRevision: sub.pullRequestUrl ?? sub.providerReceipt,
              summary: `External change request submitted (${sub.pullRequestUrl ?? sub.providerReceipt}); awaiting merge and deployment convergence`,
              detailJson: sub.providerOutputJson,
              recoverableAlarmIds: [],
            }
          }

          if (sub.outcome === "FAILED") {
            return yield* Effect.fail(
              ApplicationFailure.nonRetryable(
                sub.failureReason ||
                  `Remediation submission for "${input.mcpToolName}" failed`,
                "RemediationSubmissionFailed",
              ),
            )
          }

          const bindingOpt =
            input.connectorBindingId &&
            rpc.connector &&
            typeof rpc.connector.getConnectorBinding === "function"
              ? yield* callRpc("ConnectorService.GetConnectorBinding", (signal) =>
                  rpc.connector.getConnectorBinding(
                    {
                      tenantId: input.tenantId,
                      connectorBindingId: input.connectorBindingId,
                    },
                    { signal },
                  ),
                ).pipe(Effect.option)
              : Option.none()
          const binding = Option.isSome(bindingOpt) ? bindingOpt.value.binding : undefined
          const configuredEndpoint = extractEndpointFromBindingConfig(
            binding?.configPayloadJson,
          )
          const configuredAuthMode = extractAuthModeFromBindingConfig(
            binding?.configPayloadJson,
          )
          const effectiveSecretRefUri = binding?.secretRefUri || input.secretRefUri
          const parsedInput = parsePropertiesRecord(input.toolInputJson)
          const explicitEndpoint =
            configuredEndpoint ??
            (typeof parsedInput["endpoint_url"] === "string" &&
            parsedInput["endpoint_url"].trim() !== ""
              ? parsedInput["endpoint_url"].trim()
              : undefined)

          const toolCtx = {
            tenantId: input.tenantId,
            agentExecutionId: input.agentExecutionId,
            connectorBindingId: input.connectorBindingId,
            executionPlane: "CONTROL_PLANE" as const,
            secretRefUri: effectiveSecretRefUri,
            ...(configuredEndpoint ? { configuredEndpointUrl: configuredEndpoint } : {}),
            ...(configuredAuthMode ? { authMode: configuredAuthMode } : {}),
          }

          // Collect all correlated alarms passed from workflow + best-effort active alarms on same resource (`K10`)
          const alarmSet = new Set<string>(
            input.correlatedAlarmIds.map((id) => id.trim()).filter(Boolean),
          )
          const targetSidUri =
            typeof parsedInput["target_sid_uri"] === "string"
              ? parsedInput["target_sid_uri"].trim()
              : ""
          if (
            input.workItemId &&
            rpc.operations &&
            typeof rpc.operations.listAlarms === "function"
          ) {
            const alarmsOpt = yield* callRpc("OperationsService.ListAlarms", (signal) =>
              rpc.operations.listAlarms(
                {
                  tenantIds: [input.tenantId],
                  workItemId: input.workItemId,
                  ...(targetSidUri ? { affectedResourceUri: targetSidUri } : {}),
                },
                { signal },
              ),
            ).pipe(Effect.option)
            if (Option.isSome(alarmsOpt)) {
              for (const al of alarmsOpt.value.alarms) {
                if (
                  al.id &&
                  (!targetSidUri || al.affectedResourceUri === targetSidUri)
                ) {
                  alarmSet.add(al.id)
                }
              }
            }
          }
          const recoverableAlarmIds = Array.from(alarmSet)

          // 1. ArgoCD Rollback Convergence (`K01`): Synced at expectedRevision AND Healthy!
          if (input.mcpToolName === "argocd.rollbackToRevision") {
            const application = String(parsedInput["application"] ?? "")
            const expectedRevision = String(
              sub.targetRevision ?? parsedInput["target_revision"] ?? "",
            )
            const ver = yield* Effect.scoped(
              verifyArgoApplicationConvergence(toolCtx, {
                application,
                expectedRevision,
                ...(explicitEndpoint ? { endpointUrl: explicitEndpoint } : {}),
              }),
            )
            if (ver.converged && ver.outcome === "CONVERGED") {
              return {
                tenantId: input.tenantId,
                agentExecutionId: input.agentExecutionId,
                converged: true,
                outcome: "CONVERGED" as const,
                verifiedRevision: ver.observedRevision,
                summary: `ArgoCD application "${application}" converged: Synced@${ver.observedRevision} and Healthy`,
                detailJson: JSON.stringify(ver),
                recoverableAlarmIds,
              }
            }
            if (ver.outcome === "DEGRADED" || ver.outcome === "FAILED") {
              return yield* Effect.fail(
                ApplicationFailure.nonRetryable(
                  `ArgoCD convergence failed (${ver.outcome}) for "${application}": ${ver.reason ?? `health=${ver.healthStatus}, sync=${ver.syncStatus}`}`,
                  "ArgoConvergenceDegradedOrFailed",
                ),
              )
            }
            // Still Progressing / not yet synced to expectedRevision -> retryable poll error!
            return yield* Effect.fail(
              new ConnectorToolError({
                connectorId: input.connectorBindingId,
                toolName: input.mcpToolName,
                message: `ArgoCD application "${application}" still progressing: ${ver.reason ?? `sync=${ver.syncStatus}, health=${ver.healthStatus}`}`,
                retryable: true,
              }),
            )
          }

          // 2. Kubernetes Rollout Restart / Undo / Scale Convergence (`K22`)
          if (
            input.mcpToolName === "k8s.rolloutRestart" ||
            input.mcpToolName === "k8s.rolloutUndo" ||
            input.mcpToolName === "k8s.scaleWorkload"
          ) {
            const namespace = String(sub.namespace ?? parsedInput["namespace"] ?? "")
            const kind = (sub.workloadKind ??
              (input.mcpToolName === "k8s.rolloutUndo"
                ? "Deployment"
                : String(parsedInput["kind"] ?? "Deployment"))) as
              | "Deployment"
              | "StatefulSet"
              | "DaemonSet"
            const name = String(
              sub.workloadName ??
                (input.mcpToolName === "k8s.rolloutUndo"
                  ? (parsedInput["deployment_name"] ?? "")
                  : (parsedInput["name"] ?? "")),
            )
            const targetGeneration = sub.targetGeneration ?? 1
            const expectedReplicas =
              input.mcpToolName === "k8s.scaleWorkload"
                ? (sub.expectedReplicas ??
                  (typeof parsedInput["target_replicas"] === "number"
                    ? parsedInput["target_replicas"]
                    : undefined))
                : undefined
            const requirePositiveReplicas =
              input.mcpToolName !== "k8s.scaleWorkload" || (expectedReplicas ?? 1) > 0

            const ver = yield* Effect.scoped(
              verifyKubernetesWorkloadReady(toolCtx, {
                namespace,
                kind,
                name,
                targetGeneration,
                ...(targetSidUri ? { targetSidUri } : {}),
                ...(explicitEndpoint ? { endpointUrl: explicitEndpoint } : {}),
                requirePositiveReplicas,
                ...(expectedReplicas !== undefined ? { expectedReplicas } : {}),
              }),
            )

            if (ver.converged && ver.outcome === "CONVERGED") {
              return {
                tenantId: input.tenantId,
                agentExecutionId: input.agentExecutionId,
                converged: true,
                outcome: "CONVERGED" as const,
                verifiedRevision: ver.resourceVersion || String(ver.observedGeneration),
                summary: `Kubernetes ${kind}/${name} in ${namespace} converged: gen=${ver.observedGeneration}, ready=${ver.readyReplicas}/${ver.desiredReplicas}`,
                detailJson: JSON.stringify(ver),
                recoverableAlarmIds,
              }
            }
            if (ver.outcome === "FAILED") {
              return yield* Effect.fail(
                ApplicationFailure.nonRetryable(
                  `Kubernetes ${kind}/${name} rollout failed: ${ver.reason ?? "deadline exceeded"}`,
                  "KubernetesRolloutFailed",
                ),
              )
            }
            return yield* Effect.fail(
              new ConnectorToolError({
                connectorId: input.connectorBindingId,
                toolName: input.mcpToolName,
                message: `Kubernetes ${kind}/${name} not yet converged: ${ver.reason ?? `ready=${ver.readyReplicas}/${ver.desiredReplicas}`}`,
                retryable: true,
              }),
            )
          }

          // 3. Kubernetes DeletePod Replacement Convergence (`K23`)
          if (input.mcpToolName === "k8s.deletePod") {
            const namespace = String(sub.namespace ?? parsedInput["namespace"] ?? "")
            const deletedPodName = String(
              sub.deletedPodName ?? parsedInput["pod_name"] ?? "",
            )
            const controllerOwnerKind = (sub.controllerOwnerKind ?? "ReplicaSet") as
              | "ReplicaSet"
              | "StatefulSet"
              | "DaemonSet"
            const controllerOwnerName = String(sub.controllerOwnerName ?? "")

            const ver = yield* Effect.scoped(
              verifyControllerPodReplacementReady(toolCtx, {
                namespace,
                deletedPodName,
                ...(sub.deletedPodUid ? { deletedPodUid: sub.deletedPodUid } : {}),
                controllerOwnerKind,
                controllerOwnerName,
                ...(explicitEndpoint ? { endpointUrl: explicitEndpoint } : {}),
              }),
            )
            if (ver.converged && ver.outcome === "CONVERGED") {
              return {
                tenantId: input.tenantId,
                agentExecutionId: input.agentExecutionId,
                converged: true,
                outcome: "CONVERGED" as const,
                verifiedRevision: ver.replacementPodName ?? ver.deletedPodName,
                summary: `Replacement Pod "${ver.replacementPodName ?? "ready"}" for ${controllerOwnerKind}/${controllerOwnerName} is Running and Ready`,
                detailJson: JSON.stringify(ver),
                recoverableAlarmIds,
              }
            }
            if (ver.outcome === "FAILED") {
              return yield* Effect.fail(
                ApplicationFailure.nonRetryable(
                  `Replacement Pod verification failed after deleting ${namespace}/${deletedPodName}: ${ver.reason ?? "replacement failed"}`,
                  "KubernetesReplacementPodFailed",
                ),
              )
            }
            return yield* Effect.fail(
              new ConnectorToolError({
                connectorId: input.connectorBindingId,
                toolName: input.mcpToolName,
                message: `Replacement Pod for ${namespace}/${deletedPodName} not yet Ready: ${ver.reason ?? "pending"}`,
                retryable: true,
              }),
            )
          }

          // Fail closed for any tool without positive convergence evidence (NEVER default missing health to Healthy!)
          const subOut = parsePropertiesRecord(sub.providerOutputJson)
          if (subOut["converged"] === true && subOut["outcome"] === "CONVERGED") {
            return {
              tenantId: input.tenantId,
              agentExecutionId: input.agentExecutionId,
              converged: true,
              outcome: "CONVERGED" as const,
              verifiedRevision: sub.syncedRevision || sub.providerReceipt,
              summary: `Verified convergence for ${input.mcpToolName}`,
              detailJson: sub.providerOutputJson,
              recoverableAlarmIds,
            }
          }

          return yield* Effect.fail(
            ApplicationFailure.nonRetryable(
              `No convergence verifier registered for tool "${input.mcpToolName}" and provider did not assert CONVERGED`,
              "MissingConvergenceVerification",
            ),
          )
        }),
      ),

    finalizeRemediationOutcomeActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          const alarmIds = Array.from(
            new Set(input.correlatedAlarmIds.map((id) => id.trim()).filter(Boolean)),
          )

          // 1. PR/MR Change Submitted (`K15`): Transition WorkItem to WAITING_CHANGE; NEVER clear alarms or resolve!
          if (input.outcome === "WAITING_CHANGE") {
            if (input.workItemId) {
              yield* callRpc("OperationsService.TransitionWorkItem", (signal) =>
                rpc.operations.transitionWorkItem(
                  {
                    idempotencyKey: `temporal-waiting-change-${input.agentExecutionId}`,
                    tenantId: input.tenantId,
                    workItemId: input.workItemId,
                    targetLifecycleState: "WAITING_CHANGE",
                    statusChangeReason: `Opened revert change request via ${input.mcpToolName} (${input.pullRequestUrl ?? input.verifiedRevision ?? "pending merge"}); awaiting external merge and deployment verification`,
                    commentMd: `${input.rootCauseMarkdown}\n\nSubmitted \`${input.mcpToolName}\` change request: ${input.pullRequestUrl ?? input.summary}. Alarms remain active until merge and rollout health converge.`,
                    commentVisibility: VisibilityTier.TENANT_INTERNAL,
                  },
                  { signal },
                ),
              )
            }
            yield* appendTraceFrame(rpc, {
              tenantId: input.tenantId,
              agentExecutionId: input.agentExecutionId,
              stepIndex: 5n,
              phase: TracePhase.COMPLETE,
              summary: `WorkItem moved to WAITING_CHANGE (${input.pullRequestUrl ?? input.summary}); alarms retained until external merge`,
              tokenizedDetailJson: JSON.stringify({
                executionStatus: "OBSERVED_NO_ACTION",
                outcome: "WAITING_CHANGE",
                workItemLifecycleState: "WAITING_CHANGE",
                awaitingExternalMerge: true,
                ...(input.pullRequestUrl ? { pullRequestUrl: input.pullRequestUrl } : {}),
                retainedAlarmIds: alarmIds,
              }),
              frameId: `${input.agentExecutionId}:waiting-change`,
            })
            return {
              tenantId: input.tenantId,
              outcome: "WAITING_CHANGE" as const,
              resolved: false,
              clearedAlarmIds: [],
            }
          }

          // 2. Remediation Failed (`K01`, `K22`, `K23`): Record TracePhase.ERROR; NEVER clear alarms or resolve!
          if (input.outcome === "FAILED") {
            yield* appendTraceFrame(rpc, {
              tenantId: input.tenantId,
              agentExecutionId: input.agentExecutionId,
              stepIndex: 5n,
              phase: TracePhase.ERROR,
              summary: `Remediation did not converge: ${input.summary}`,
              tokenizedDetailJson: JSON.stringify({
                executionStatus: "FAILED",
                outcome: "FAILED",
                mcpToolName: input.mcpToolName,
                reason: input.summary,
                retainedAlarmIds: alarmIds,
              }),
              frameId: `${input.agentExecutionId}:error:remediation-failed`,
            })
            return {
              tenantId: input.tenantId,
              outcome: "FAILED" as const,
              resolved: false,
              clearedAlarmIds: [],
            }
          }

          // 3. Verified CONVERGED (`K01`, `K10`):
          //    Step A: Clear ALL correlated active alarms (propagating ANY failure — NEVER Effect.ignore!)
          const revLabel = input.verifiedRevision || "verified"
          for (const alarmId of alarmIds) {
            yield* callRpc("OperationsService.ClearAlarm", (signal) =>
              rpc.operations.clearAlarm(
                {
                  tenantId: input.tenantId,
                  alarmId,
                  clearReason: `Verified remediation convergence via ${input.mcpToolName} (${revLabel})`,
                },
                { signal },
              ),
            )
          }

          //    Step B: Resolve WorkItem (`RESOLVED`)
          if (input.workItemId) {
            yield* callRpc("OperationsService.TransitionWorkItem", (signal) =>
              rpc.operations.transitionWorkItem(
                {
                  idempotencyKey: `temporal-resolve-${input.agentExecutionId}`,
                  tenantId: input.tenantId,
                  workItemId: input.workItemId,
                  targetLifecycleState: "RESOLVED",
                  statusChangeReason: `Verified convergence via ${input.mcpToolName} (${revLabel})`,
                  commentMd: `${input.rootCauseMarkdown}\n\nExecuted \`${input.mcpToolName}\`${input.capabilityTokenJti ? ` (JTI \`${input.capabilityTokenJti}\`)` : ""}: ${input.summary}`,
                  commentVisibility: VisibilityTier.TENANT_INTERNAL,
                },
                { signal },
              ),
            )
          }

          //    Step C: ONLY AFTER all alarm clears and WorkItem resolution succeed, emit terminal COMPLETE trace frame!
          yield* appendTraceFrame(rpc, {
            tenantId: input.tenantId,
            agentExecutionId: input.agentExecutionId,
            stepIndex: 5n,
            phase: TracePhase.COMPLETE,
            summary: `Post-remediation convergence verified (${revLabel}); cleared ${alarmIds.length} alarm(s) and resolved WorkItem`,
            tokenizedDetailJson: JSON.stringify({
              executionStatus: "COMPLETED",
              outcome: "CONVERGED",
              verifiedRevision: revLabel,
              clearedAlarmIds: alarmIds,
              ...(input.executionPlane ? { executionPlane: input.executionPlane } : {}),
              ...(input.edgeZone ? { edgeZone: input.edgeZone } : {}),
            }),
            frameId: `${input.agentExecutionId}:complete`,
          })

          return {
            tenantId: input.tenantId,
            outcome: "RESOLVED" as const,
            resolved: true,
            clearedAlarmIds: alarmIds,
          }
        }),
      ),

    enqueueAutoEdgeRemediationActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          const jwt = yield* Effect.tryPromise({
            try: async () => (await options.getBearerToken()).trim(),
            catch: (err) =>
              new Error(
                `Failed to acquire worker Bearer JWT: ${err instanceof Error ? err.message : String(err)}`,
              ),
          })

          const res = yield* Effect.tryPromise({
            try: () =>
              doFetch(`${baseUrl}/internal/v1/edge/enqueue`, {
                method: "POST",
                headers: {
                  "Content-Type": "application/json",
                  ...(jwt ? { Authorization: `Bearer ${jwt}` } : {}),
                },
                signal: AbortSignal.timeout(5_000),
                body: JSON.stringify({
                  tenant_id: input.tenantId,
                  edge_zone: input.edgeZone,
                  agent_execution_id: input.agentExecutionId,
                  idempotency_key: `edge-auto-${input.agentExecutionId}-${input.capabilityTokenJti}`,
                  connector_binding_id: input.connectorBindingId,
                  mcp_tool_name: input.mcpToolName,
                  secret_ref_uri: input.secretRefUri,
                  tool_input_json: input.toolInputJson,
                  action_capability_token: input.actionCapabilityToken,
                  expected_target_precondition_revision:
                    input.expectedPreconditionRevision,
                }),
              }),
            catch: (err) =>
              new Error(
                `Edge enqueue request failed: ${err instanceof Error ? err.message : String(err)}`,
              ),
          })

          if (!res.ok) {
            const text = yield* Effect.tryPromise({
              try: () => res.text(),
              catch: () => new Error("HTTP error"),
            })
            const msg = `Control plane /internal/v1/edge/enqueue failed (HTTP ${res.status}): ${text.slice(0, 200)}`
            if (res.status >= 400 && res.status < 500) {
              return yield* Effect.fail(
                ApplicationFailure.nonRetryable(msg, "EdgeEnqueueDenied"),
              )
            }
            return yield* Effect.fail(new Error(msg))
          }

          const json = yield* Effect.tryPromise({
            try: () => res.json() as Promise<{ edge_task_id?: string }>,
            catch: (err) => new Error(String(err)),
          })
          const edgeTaskId = (json.edge_task_id ?? "").trim()
          if (!edgeTaskId) {
            return yield* Effect.fail(
              new Error(
                "Control plane /internal/v1/edge/enqueue returned empty edge_task_id",
              ),
            )
          }

          yield* appendTraceFrame(rpc, {
            tenantId: input.tenantId,
            agentExecutionId: input.agentExecutionId,
            stepIndex: 3n,
            phase: TracePhase.ACT_MCP,
            summary: `Enqueued EDGE_MTLS task ${edgeTaskId} for zone ${input.edgeZone}`,
            tokenizedDetailJson: JSON.stringify({
              edgeTaskId,
              edgeZone: input.edgeZone,
              mcpToolName: input.mcpToolName,
            }),
            frameId: `${input.agentExecutionId}:edge-enqueue:${edgeTaskId}`,
          })

          return {
            tenantId: input.tenantId,
            edgeTaskId,
          }
        }),
      ),

    finalizeEdgeRemediationActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          const alarmIds = Array.from(
            new Set(
              [...(input.correlatedAlarmIds ?? []), input.alarmId ?? ""]
                .map((id) => id.trim())
                .filter(Boolean),
            ),
          )

          const edgeMeta = parseEdgeOutputMeta(input.edgeSignal.outputSummary)
          const isWaitingChange =
            edgeMeta.awaitingExternalMerge ||
            input.edgeSignal.status === "CHANGE_SUBMITTED" ||
            input.edgeSignal.mcpToolName === "catalog.createRollbackPullRequest" ||
            input.edgeSignal.mcpToolName === "catalog.createRevertMergeRequest"

          if (!input.edgeSignal.succeeded) {
            yield* appendTraceFrame(rpc, {
              tenantId: input.tenantId,
              agentExecutionId: input.agentExecutionId,
              stepIndex: 5n,
              phase: TracePhase.ERROR,
              summary: `Edge Worker (${input.edgeSignal.edgeZone}) failed ${input.edgeSignal.mcpToolName}: ${input.edgeSignal.errorMessage ?? input.edgeSignal.status}`,
              tokenizedDetailJson: JSON.stringify({
                executionStatus: "FAILED",
                outcome: "FAILED",
                edgeSignal: input.edgeSignal,
                retainedAlarmIds: alarmIds,
              }),
              frameId: `${input.agentExecutionId}:edge-error`,
            })
            return {
              tenantId: input.tenantId,
              outcome: "FAILED" as const,
              resolved: false,
              clearedAlarmIds: [],
            }
          }

          // K15: Edge-executed PR/MR rollback awaits external merge -> WAITING_CHANGE, keep alarms active!
          if (isWaitingChange) {
            if (input.workItemId) {
              yield* callRpc("OperationsService.TransitionWorkItem", (signal) =>
                rpc.operations.transitionWorkItem(
                  {
                    idempotencyKey: `temporal-edge-waiting-change-${input.agentExecutionId}`,
                    tenantId: input.tenantId,
                    workItemId: input.workItemId,
                    targetLifecycleState: "WAITING_CHANGE",
                    statusChangeReason: `Edge Worker opened revert change request via ${input.edgeSignal.mcpToolName} (${edgeMeta.pullRequestUrl ?? input.edgeSignal.edgeZone})`,
                    commentMd: `${input.rootCauseMarkdown}\n\nEdge Worker (\`${input.edgeSignal.edgeZone}\`) submitted \`${input.edgeSignal.mcpToolName}\`: ${edgeMeta.pullRequestUrl ?? input.edgeSignal.outputSummary ?? "awaiting merge"}. Alarms remain active until merge and deployment converge.`,
                    commentVisibility: VisibilityTier.TENANT_INTERNAL,
                  },
                  { signal },
                ),
              )
            }
            yield* appendTraceFrame(rpc, {
              tenantId: input.tenantId,
              agentExecutionId: input.agentExecutionId,
              stepIndex: 5n,
              phase: TracePhase.COMPLETE,
              summary: `Edge Worker (${input.edgeSignal.edgeZone}) opened change request via ${input.edgeSignal.mcpToolName}; WorkItem moved to WAITING_CHANGE`,
              tokenizedDetailJson: JSON.stringify({
                executionStatus: "OBSERVED_NO_ACTION",
                outcome: "WAITING_CHANGE",
                workItemLifecycleState: "WAITING_CHANGE",
                awaitingExternalMerge: true,
                ...(edgeMeta.pullRequestUrl
                  ? { pullRequestUrl: edgeMeta.pullRequestUrl }
                  : {}),
                edgeSignal: input.edgeSignal,
                retainedAlarmIds: alarmIds,
              }),
              frameId: `${input.agentExecutionId}:edge-waiting-change`,
            })
            return {
              tenantId: input.tenantId,
              outcome: "WAITING_CHANGE" as const,
              resolved: false,
              clearedAlarmIds: [],
            }
          }

          // K10: Clear ALL correlated active alarms BEFORE resolving WorkItem & emitting COMPLETE; propagate errors!
          for (const alarmId of alarmIds) {
            yield* callRpc("OperationsService.ClearAlarm", (signal) =>
              rpc.operations.clearAlarm(
                {
                  tenantId: input.tenantId,
                  alarmId,
                  clearReason: `Edge Worker remediated via ${input.edgeSignal.mcpToolName} in zone ${input.edgeSignal.edgeZone}`,
                },
                { signal },
              ),
            )
          }

          if (input.workItemId) {
            yield* callRpc("OperationsService.TransitionWorkItem", (signal) =>
              rpc.operations.transitionWorkItem(
                {
                  idempotencyKey: `temporal-edge-resolve-${input.agentExecutionId}`,
                  tenantId: input.tenantId,
                  workItemId: input.workItemId,
                  targetLifecycleState: "RESOLVED",
                  statusChangeReason: `SPIFFE Edge Worker remediation succeeded (${input.edgeSignal.edgeZone})`,
                  commentMd: `${input.rootCauseMarkdown}\n\nExecuted \`${input.edgeSignal.mcpToolName}\` on customer-VPC Edge Worker (\`${input.edgeSignal.edgeZone}\`): ${input.edgeSignal.outputSummary ?? "OK"}`,
                  commentVisibility: VisibilityTier.TENANT_INTERNAL,
                },
                { signal },
              ),
            )
          }

          // Emit terminal COMPLETE frame ONLY AFTER alarms cleared and WorkItem resolved!
          yield* appendTraceFrame(rpc, {
            tenantId: input.tenantId,
            agentExecutionId: input.agentExecutionId,
            stepIndex: 5n,
            phase: TracePhase.COMPLETE,
            summary: `Edge Worker (${input.edgeSignal.edgeZone}) completed ${input.edgeSignal.mcpToolName}: ${input.edgeSignal.outputSummary ?? "OK"}`,
            tokenizedDetailJson: JSON.stringify({
              executionStatus: "COMPLETED",
              outcome: "CONVERGED",
              clearedAlarmIds: alarmIds,
              edgeSignal: input.edgeSignal,
            }),
            frameId: `${input.agentExecutionId}:edge-complete`,
          })

          return {
            tenantId: input.tenantId,
            outcome: "RESOLVED" as const,
            resolved: true,
            clearedAlarmIds: alarmIds,
          }
        }),
      ),

    recordApprovalRejectionActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          const outcome = input.outcome ?? "APPROVAL_REJECTED"
          const frameSuffix =
            outcome === "APPROVAL_EXPIRED"
              ? `approval-expired:${input.approvalRequestId || "none"}`
              : `approval-rejected:${input.approvalRequestId || "none"}`
          yield* appendTraceFrame(rpc, {
            tenantId: input.tenantId,
            agentExecutionId: input.agentExecutionId,
            stepIndex: 4n,
            phase: TracePhase.COMPLETE,
            summary:
              outcome === "APPROVAL_EXPIRED"
                ? `Four-Eyes Approval expired: ${input.reason}`
                : `Four-Eyes Approval rejected: ${input.reason}`,
            tokenizedDetailJson: JSON.stringify({
              executionStatus: outcome,
              outcome,
              approvalRequestId: input.approvalRequestId,
              reason: input.reason,
            }),
            frameId: `${input.agentExecutionId}:${frameSuffix}`,
          })
          return {
            tenantId: input.tenantId,
            recorded: true,
            outcome,
          }
        }),
      ),

    cleanupCancelledExecutionActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          if (!input.agentExecutionId) {
            return { tenantId: input.tenantId, cancelled: false }
          }
          yield* appendTraceFrame(rpc, {
            tenantId: input.tenantId,
            agentExecutionId: input.agentExecutionId,
            stepIndex: 6n,
            phase: TracePhase.ERROR,
            summary: `Execution cancelled: ${input.reason}`,
            tokenizedDetailJson: JSON.stringify({
              executionStatus: "CANCELLED",
              outcome: "CANCELLED",
              reason: input.reason,
            }),
            frameId: `${input.agentExecutionId}:cancelled`,
          }).pipe(Effect.ignore)

          yield* callRpc("IntelligenceService.CancelAgentExecution", (signal) =>
            rpc.intelligence.cancelAgentExecution(
              {
                idempotencyKey: `cancel-${input.agentExecutionId}`,
                tenantId: input.tenantId,
                agentExecutionId: input.agentExecutionId,
                reason: input.reason,
              },
              { signal },
            ),
          ).pipe(
            Effect.catchIf(
              (err): err is RpcCallError =>
                err instanceof RpcCallError && (err.code === 5 || err.code === 9),
              () => Effect.void,
            ),
          )
          return { tenantId: input.tenantId, cancelled: true }
        }),
      ),

    transitionServiceOrderStateActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          if (input.workItemId) {
            const idemKey =
              input.idempotencyKey && input.idempotencyKey.trim() !== ""
                ? input.idempotencyKey.trim()
                : `so-state-${input.workItemId}-${input.targetState}`
            yield* callRpc("OperationsService.TransitionWorkItem", (signal) =>
              rpc.operations.transitionWorkItem(
                {
                  idempotencyKey: idemKey,
                  tenantId: input.tenantId,
                  workItemId: input.workItemId,
                  targetLifecycleState: input.targetState,
                  statusChangeReason: input.reason,
                  commentMd: input.commentMd,
                  commentVisibility: VisibilityTier.PUBLIC_REQUESTER,
                },
                { signal },
              ),
            )
          }
          return { tenantId: input.tenantId, state: input.targetState }
        }),
      ),

    transitionServiceOrderItemStateActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          const idemKey =
            input.idempotencyKey && input.idempotencyKey.trim() !== ""
              ? input.idempotencyKey.trim()
              : `so-item-state-${input.workItemId}-${input.itemCode}-${input.targetItemState}`
          yield* bestEffortTransitionOrderItem(rpc, {
            idempotencyKey: idemKey,
            tenantId: input.tenantId,
            orderWorkItemId: input.workItemId,
            itemCode: input.itemCode,
            targetItemState: input.targetItemState,
            ...(input.provisionedTargetCfsUri
              ? { provisionedTargetCfsUri: input.provisionedTargetCfsUri }
              : {}),
          })
          return {
            tenantId: input.tenantId,
            itemCode: input.itemCode,
            state: input.targetItemState,
          }
        }),
      ),

    fulfillServiceOrderItemActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          let characteristics: Record<string, unknown> = {}
          try {
            const parsed = JSON.parse(
              input.item.serviceCharacteristicsJson || "{}",
            ) as unknown
            if (isRecord(parsed)) {
              characteristics = parsed
            }
          } catch {
            return yield* Effect.fail(
              ApplicationFailure.nonRetryable(
                `Invalid serviceCharacteristicsJson on item "${input.item.itemCode}"`,
                "InvalidServiceCharacteristics",
              ),
            )
          }

          const normalizedOrFail = yield* Effect.try({
            try: () => normalizeOrderItemAction(input.item.orderAction),
            catch: (err) => (err instanceof Error ? err : new Error(String(err))),
          })

          if (
            characteristics["simulateFailure"] === true ||
            normalizedOrFail === "FAIL_PROVISION"
          ) {
            return yield* Effect.fail(
              ApplicationFailure.nonRetryable(
                `Provisioning failed for service order item "${input.item.itemCode}"`,
                "ServiceOrderProvisioningFailed",
              ),
            )
          }

          const normalizedAction: NormalizedOrderItemAction = normalizedOrFail
          const provisionerKind = yield* Effect.try({
            try: () => resolveProvisionerKind(input.item, characteristics),
            catch: (err) => (err instanceof Error ? err : new Error(String(err))),
          })
          const provisioner = provisioners.get(provisionerKind)
          if (!provisioner) {
            return yield* Effect.fail(
              ApplicationFailure.nonRetryable(
                `No registered provisioner found for "${provisionerKind}"`,
                "UnregisteredServiceOrderProvisioner",
              ),
            )
          }

          const targetUri = isValidSidUri(input.item.targetCfsUri)
            ? input.item.targetCfsUri
            : `sid:cfs:${input.tenantId}:order-${input.workItemId}-${input.item.itemCode}`
          const snapshotKey = `${input.tenantId}|${input.workItemId}|${input.item.itemCode}`

          let priorSnapshot: ServiceOrderPriorSnapshot = {
            existed: false,
            sidUri: targetUri,
            sidLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
            subtype: "ProvisionedServiceOrderItem",
            displayName: "",
            propertiesJson: "{}",
          }

          // K03: Verify target existence & snapshot exact prior graph state BEFORE modify/delete/noChange!
          if (
            normalizedAction === "modify" ||
            normalizedAction === "delete" ||
            normalizedAction === "noChange"
          ) {
            if (!rpc.topology || typeof rpc.topology.getNode !== "function") {
              return yield* Effect.fail(
                ApplicationFailure.nonRetryable(
                  `TopologyService.GetNode is required to verify existing target "${targetUri}" for "${normalizedAction}"`,
                  "ServiceOrderTargetVerificationUnavailable",
                ),
              )
            }
            const nodeRes = yield* callRpc("TopologyService.GetNode", (signal) =>
              rpc.topology.getNode(
                {
                  tenantId: input.tenantId,
                  sidUri: targetUri,
                },
                { signal },
              ),
            ).pipe(
              Effect.catchIf(
                (err): err is RpcCallError =>
                  err instanceof RpcCallError && err.code === 5,
                () => Effect.succeed({ node: undefined }),
              ),
            )
            const existing = nodeRes.node
            if (!existing || !existing.sidUri) {
              return yield* Effect.fail(
                ApplicationFailure.nonRetryable(
                  `Cannot execute "${normalizedAction}" on missing target resource "${targetUri}"`,
                  "ServiceOrderTargetNotFound",
                ),
              )
            }
            priorSnapshot = {
              existed: true,
              sidUri: existing.sidUri,
              sidLayer: existing.sidLayer || SidEntityLayer.CUSTOMER_FACING_SERVICE,
              subtype: existing.subtype || "ProvisionedServiceOrderItem",
              displayName: existing.displayName || "",
              propertiesJson: existing.propertiesJson || "{}",
            }
            priorSnapshotStore.set(snapshotKey, priorSnapshot)
          }

          const provResult = yield* provisioner.execute({
            tenantId: input.tenantId,
            workItemId: input.workItemId,
            childWorkflowId: input.childWorkflowId,
            item: input.item,
            normalizedAction,
            targetUri,
            characteristics,
            ...(input.connectorBindingId
              ? { connectorBindingId: input.connectorBindingId }
              : {}),
            priorSnapshot,
            allowLoopbackForLocalTest: options.allowLoopbackForLocalTest === true,
            k8sConnectorEnabled: k8sEnabled,
          })

          if (provResult.providerStateJson) {
            priorSnapshot = {
              ...priorSnapshot,
              providerStateJson: provResult.providerStateJson,
            }
            if (priorSnapshot.existed) {
              priorSnapshotStore.set(snapshotKey, priorSnapshot)
            }
          }

          // K03: Action-distinct graph mutations:
          //   - `add`: NODE_UPSERT
          //   - `modify`: NODE_UPSERT preserving prior sidLayer & subtype with merged attributes
          //   - `delete`: NODE_RETIRE
          //   - `noChange`: ZERO mutations!
          if (normalizedAction === "add" || normalizedAction === "modify") {
            yield* callRpc("TopologyService.IngestAssertions", (signal) =>
              rpc.topology.ingestAssertions(
                {
                  idempotencyKey: `so-fulfill-${input.childWorkflowId}`,
                  tenantId: input.tenantId,
                  connectorBindingId: input.connectorBindingId ?? "",
                  assertions: [
                    {
                      assertionKind: AssertionKind.NODE_UPSERT,
                      subjectLayer:
                        normalizedAction === "modify"
                          ? (priorSnapshot.sidLayer as SidEntityLayer)
                          : SidEntityLayer.CUSTOMER_FACING_SERVICE,
                      subjectUri: targetUri,
                      subjectSubtype:
                        normalizedAction === "modify"
                          ? priorSnapshot.subtype
                          : "ProvisionedServiceOrderItem",
                      attributesJson: JSON.stringify(provResult.mergedAttributes),
                      freshnessPolicy: FreshnessPolicy.HUMAN_ATTESTED,
                      confidence: 1.0,
                    },
                  ],
                },
                { signal },
              ),
            )
          } else if (normalizedAction === "delete") {
            yield* callRpc("TopologyService.IngestAssertions", (signal) =>
              rpc.topology.ingestAssertions(
                {
                  idempotencyKey: `so-fulfill-${input.childWorkflowId}`,
                  tenantId: input.tenantId,
                  connectorBindingId: input.connectorBindingId ?? "",
                  assertions: [
                    {
                      assertionKind: AssertionKind.NODE_RETIRE,
                      subjectLayer: priorSnapshot.sidLayer as SidEntityLayer,
                      subjectUri: targetUri,
                      subjectSubtype: priorSnapshot.subtype,
                      attributesJson: JSON.stringify({
                        order_action: "delete",
                        item_code: input.item.itemCode,
                        temporal_child_wf_id: input.childWorkflowId,
                      }),
                      freshnessPolicy: FreshnessPolicy.HUMAN_ATTESTED,
                      confidence: 1.0,
                    },
                  ],
                },
                { signal },
              ),
            )
          }

          yield* bestEffortTransitionOrderItem(rpc, {
            idempotencyKey: `so-item-completed-${input.childWorkflowId}`,
            tenantId: input.tenantId,
            orderWorkItemId: input.workItemId,
            itemCode: input.item.itemCode,
            targetItemState: "COMPLETED",
            provisionedTargetCfsUri: targetUri,
          })

          return {
            tenantId: input.tenantId,
            itemCode: input.item.itemCode,
            childWorkflowId: input.childWorkflowId,
            provisionedResourceUri: targetUri,
            normalizedAction,
            provisionerKind,
            priorSnapshot,
            ...(provResult.providerReference
              ? { providerReference: provResult.providerReference }
              : {}),
            mutated: normalizedAction !== "noChange",
          }
        }),
      ),

    compensateServiceOrderItemActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          const characteristics = parsePropertiesRecord(
            input.item.serviceCharacteristicsJson,
          )
          const normalizedOrFail = yield* Effect.try({
            try: () => normalizeOrderItemAction(input.item.orderAction),
            catch: (err) => (err instanceof Error ? err : new Error(String(err))),
          })
          if (normalizedOrFail === "FAIL_PROVISION") {
            return {
              tenantId: input.tenantId,
              compensatedItemCode: input.item.itemCode,
              skippedNoChange: true,
            }
          }
          const normalizedAction: NormalizedOrderItemAction = normalizedOrFail

          // K03: `noChange` has ZERO mutations and ZERO compensation!
          if (normalizedAction === "noChange") {
            return {
              tenantId: input.tenantId,
              compensatedItemCode: input.item.itemCode,
              skippedNoChange: true,
            }
          }

          const provisionerKind = yield* Effect.try({
            try: () => resolveProvisionerKind(input.item, characteristics),
            catch: (err) => (err instanceof Error ? err : new Error(String(err))),
          })
          const provisioner = provisioners.get(provisionerKind)
          if (!provisioner) {
            return yield* Effect.fail(
              ApplicationFailure.nonRetryable(
                `No registered provisioner found for compensation "${provisionerKind}"`,
                "UnregisteredServiceOrderProvisioner",
              ),
            )
          }

          const targetUri = isValidSidUri(input.item.targetCfsUri)
            ? input.item.targetCfsUri
            : `sid:cfs:${input.tenantId}:order-${input.workItemId}-${input.item.itemCode}`
          const snapshotKey = `${input.tenantId}|${input.workItemId}|${input.item.itemCode}`
          const effectivePriorSnapshot =
            input.priorSnapshot ?? priorSnapshotStore.get(snapshotKey)

          // K11: For cancelled in-flight items, reconcile whether the forward write actually landed
          if (input.reconcileInFlight) {
            if (normalizedAction === "add") {
              if (rpc.topology && typeof rpc.topology.getNode === "function") {
                const probe = yield* callRpc("TopologyService.GetNode", (signal) =>
                  rpc.topology.getNode(
                    { tenantId: input.tenantId, sidUri: targetUri },
                    { signal },
                  ),
                ).pipe(
                  Effect.catchIf(
                    (err): err is RpcCallError =>
                      err instanceof RpcCallError && err.code === 5,
                    () => Effect.succeed({ node: undefined }),
                  ),
                )
                if (!probe.node || !probe.node.sidUri) {
                  return {
                    tenantId: input.tenantId,
                    compensatedItemCode: input.item.itemCode,
                    skippedNoChange: true,
                  }
                }
              }
            } else if (!effectivePriorSnapshot) {
              // Forward `modify`/`delete` never even passed snapshot capture before cancellation -> safe no-op!
              return {
                tenantId: input.tenantId,
                compensatedItemCode: input.item.itemCode,
                skippedNoChange: true,
              }
            }
          }

          if (
            (normalizedAction === "modify" || normalizedAction === "delete") &&
            (!effectivePriorSnapshot || !effectivePriorSnapshot.existed)
          ) {
            return yield* Effect.fail(
              ApplicationFailure.nonRetryable(
                `Cannot safely compensate "${normalizedAction}" for "${input.item.itemCode}" without captured prior state snapshot`,
                "MissingPriorSnapshotForRollback",
              ),
            )
          }

          const doCompensate = Effect.gen(function* () {
            yield* provisioner.compensate({
              tenantId: input.tenantId,
              workItemId: input.workItemId,
              item: input.item,
              normalizedAction,
              targetUri,
              characteristics,
              ...(input.connectorBindingId
                ? { connectorBindingId: input.connectorBindingId }
                : {}),
              ...(effectivePriorSnapshot
                ? { priorSnapshot: effectivePriorSnapshot }
                : {}),
              reason: input.reason,
              allowLoopbackForLocalTest: options.allowLoopbackForLocalTest === true,
              k8sConnectorEnabled: k8sEnabled,
            })

            // Inverse graph assertions (`K03`):
            //   - `add` -> NODE_RETIRE newly created node
            //   - `modify` -> NODE_UPSERT restoring EXACT prior properties (NEVER NODE_RETIRE!)
            //   - `delete` -> NODE_UPSERT restoring EXACT prior node!
            if (normalizedAction === "add") {
              yield* callRpc("TopologyService.IngestAssertions", (signal) =>
                rpc.topology.ingestAssertions(
                  {
                    idempotencyKey: `so-compensate-${input.workItemId}-${input.item.itemCode}`,
                    tenantId: input.tenantId,
                    connectorBindingId: input.connectorBindingId ?? "",
                    assertions: [
                      {
                        assertionKind: AssertionKind.NODE_RETIRE,
                        subjectLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
                        subjectUri: targetUri,
                        subjectSubtype: "ProvisionedServiceOrderItem",
                        attributesJson: JSON.stringify({
                          rollback_reason: input.reason,
                        }),
                        freshnessPolicy: FreshnessPolicy.HUMAN_ATTESTED,
                        confidence: 1.0,
                      },
                    ],
                  },
                  { signal },
                ),
              )
            } else {
              const snap = effectivePriorSnapshot!
              const restoredProps = parsePropertiesRecord(snap.propertiesJson)
              if (snap.displayName && restoredProps["display_name"] === undefined) {
                restoredProps["display_name"] = snap.displayName
              }
              yield* callRpc("TopologyService.IngestAssertions", (signal) =>
                rpc.topology.ingestAssertions(
                  {
                    idempotencyKey: `so-compensate-${input.workItemId}-${input.item.itemCode}`,
                    tenantId: input.tenantId,
                    connectorBindingId: input.connectorBindingId ?? "",
                    assertions: [
                      {
                        assertionKind: AssertionKind.NODE_UPSERT,
                        subjectLayer: snap.sidLayer as SidEntityLayer,
                        subjectUri: snap.sidUri,
                        subjectSubtype: snap.subtype,
                        attributesJson: JSON.stringify(restoredProps),
                        freshnessPolicy: FreshnessPolicy.HUMAN_ATTESTED,
                        confidence: 1.0,
                      },
                    ],
                  },
                  { signal },
                ),
              )
            }
          })

          yield* doCompensate.pipe(
            Effect.tapError(() =>
              bestEffortTransitionOrderItem(rpc, {
                idempotencyKey: `so-item-comp-failed-${input.workItemId}-${input.item.itemCode}`,
                tenantId: input.tenantId,
                orderWorkItemId: input.workItemId,
                itemCode: input.item.itemCode,
                targetItemState: "COMPENSATION_FAILED",
              }).pipe(Effect.ignore),
            ),
          )

          yield* bestEffortTransitionOrderItem(rpc, {
            idempotencyKey: `so-item-cancelled-${input.workItemId}-${input.item.itemCode}`,
            tenantId: input.tenantId,
            orderWorkItemId: input.workItemId,
            itemCode: input.item.itemCode,
            targetItemState: "CANCELLED",
          })

          priorSnapshotStore.delete(snapshotKey)

          return {
            tenantId: input.tenantId,
            compensatedItemCode: input.item.itemCode,
          }
        }),
      ),

    loadDiscoveryBindingActivity: ({ tenantId, connectorBindingId }) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          const result = yield* callRpc(
            "ConnectorService.GetConnectorBinding",
            (signal) =>
              rpc.connector.getConnectorBinding(
                { tenantId, connectorBindingId },
                { signal },
              ),
          ).pipe(
            Effect.catchIf(
              (err) => err.code === Code.NotFound,
              () => Effect.succeed(null),
            ),
          )
          if (result === null) return null
          const binding = result.binding
          if (
            !binding ||
            binding.id !== connectorBindingId ||
            binding.tenantId !== tenantId
          ) {
            return yield* Effect.fail(
              new Error("Unexpected connector binding in discovery response"),
            )
          }
          if (!binding.enabled) return null
          return {
            tenantId,
            connectorBindingId,
            connectorType: binding.connectorType,
            executionPlane: binding.executionPlane,
            edgeZone: binding.edgeZone,
            secretRefUri: binding.secretRefUri,
            configPayloadJson: binding.configPayloadJson,
          }
        }),
      ),

    runConnectorTopologyDiscoveryActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          if (input.executionPlane === "EDGE_MTLS") {
            return yield* Effect.fail(
              ApplicationFailure.nonRetryable(
                "EDGE_MTLS topology discovery must execute on customer-VPC @openmsp/edge-worker via openmsp.discoverTopology",
                "InvalidDiscoveryPlane",
              ),
            )
          }

          if (input.connectorType === "cloud.kubernetes" && !k8sEnabled) {
            return yield* Effect.fail(
              new ConnectorUnconfiguredError({
                connectorId: input.connectorBindingId,
                toolName: "openmsp.discoverTopology",
                message:
                  "Kubernetes connector is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)",
                retryable: false,
              }),
            )
          }

          const rpc = yield* OpenMspRpc
          const connector = connectorRegistry.find(
            (c) => c.id === input.connectorType,
          )
          if (!connector || !connector.discoverTopology) {
            return {
              tenantId: input.tenantId,
              connectorBindingId: input.connectorBindingId,
              assertionsIngested: 0,
              submittedCount: 0,
            }
          }

          let parsedConfig: Record<string, unknown> = {}
          if (input.configPayloadJson && input.configPayloadJson.trim() !== "") {
            try {
              const obj = JSON.parse(input.configPayloadJson) as unknown
              if (isRecord(obj)) {
                parsedConfig = obj
              } else {
                return yield* Effect.fail(
                  new ConnectorToolError({
                    connectorId: input.connectorBindingId,
                    toolName: "openmsp.discoverTopology",
                    message: "ConnectorBinding configPayloadJson must be a JSON object",
                    retryable: false,
                  }),
                )
              }
            } catch (err) {
              return yield* Effect.fail(
                new ConnectorToolError({
                  connectorId: input.connectorBindingId,
                  toolName: "openmsp.discoverTopology",
                  message: `Invalid ConnectorBinding configPayloadJson: ${err instanceof Error ? err.message : String(err)}`,
                  retryable: false,
                }),
              )
            }
          }

          // K02 / K06: NEVER synthesize a fake default ArgoCD endpoint!
          if (
            connector.id === "gitops.argocd" &&
            (typeof parsedConfig["server"] !== "string" ||
              parsedConfig["server"].trim() === "")
          ) {
            return yield* Effect.fail(
              new ConnectorUnconfiguredError({
                connectorId: input.connectorBindingId,
                toolName: "argocd.discoverTopology",
                message:
                  "ArgoCD connector binding is missing required 'server' endpoint URL (fail-closed)",
                retryable: false,
              }),
            )
          }

          const validatedCfg = yield* Schema.decodeUnknown(connector.configSchema)(
            parsedConfig,
            { onExcessProperty: "error" },
          ).pipe(
            Effect.mapError(
              (err) =>
                new ConnectorToolError({
                  connectorId: input.connectorBindingId,
                  toolName: "openmsp.discoverTopology",
                  message: `Invalid configSchema for ${connector.id}: ${err.message}`,
                  retryable: false,
                }),
            ),
          )
          const rawJsonStr = JSON.stringify(parsedConfig)
          const configuredEndpoint = extractEndpointFromBindingConfig(rawJsonStr)
          const configuredAuthMode = extractAuthModeFromBindingConfig(rawJsonStr)

          // K20: Create a tracked DISCOVERY AgentExecution BEFORE invoking discovery / OpenBao lease!
          const effectiveWorkflowId =
            (input.workflowId ?? "").trim() ||
            `wf-disc-${input.tenantId}-${input.connectorBindingId}`
          const effectiveRunId = (input.runId ?? "").trim() || newUuidV7()

          const createdExec = yield* callRpc(
            "IntelligenceService.CreateAgentExecution",
            (signal) =>
              rpc.intelligence.createAgentExecution(
                {
                  idempotencyKey: `disc-cp-exec-${effectiveWorkflowId}-${effectiveRunId}`,
                  tenantId: input.tenantId,
                  workItemId: "",
                  temporalWorkflowId: effectiveWorkflowId,
                  temporalRunId: effectiveRunId,
                  taintedUntrustedInput: false,
                  llmProviderModel: `system/topology-discovery:${connector.id}`,
                },
                { signal },
              ),
          )
          const agentExecutionId = createdExec.execution?.id ?? ""
          if (!agentExecutionId) {
            return yield* Effect.fail(
              new Error(
                "Control plane returned empty agent_execution_id for CONTROL_PLANE topology discovery",
              ),
            )
          }

          const discoveryFlow = Effect.gen(function* () {
            const assertions = yield* Effect.scoped(
              connector.discoverTopology!(
                {
                  tenantId: input.tenantId,
                  agentExecutionId,
                  connectorBindingId: input.connectorBindingId,
                  executionPlane: "CONTROL_PLANE",
                  secretRefUri: input.secretRefUri ?? "",
                  ...(configuredEndpoint
                    ? { configuredEndpointUrl: configuredEndpoint }
                    : {}),
                  ...(configuredAuthMode ? { authMode: configuredAuthMode } : {}),
                },
                validatedCfg,
              ),
            )

            // K06: Count actual `acceptedCount` reported by Go's IngestAssertions (NOT submittedCount!)
            let acceptedTotal = 0
            for (const [idx, chunk] of chunkGraphAssertions(assertions, 250).entries()) {
              const ingestRes = yield* callRpc(
                "TopologyService.IngestAssertions",
                (signal) =>
                  rpc.topology.ingestAssertions(
                    {
                      idempotencyKey: `disc-${input.tenantId}-${input.connectorBindingId}-${effectiveRunId}-chunk-${idx}`,
                      tenantId: input.tenantId,
                      connectorBindingId: input.connectorBindingId,
                      assertions: [...chunk],
                    },
                    { signal },
                  ),
              )
              acceptedTotal += Number(ingestRes.acceptedCount ?? 0)
            }

            yield* appendTraceFrame(rpc, {
              tenantId: input.tenantId,
              agentExecutionId,
              stepIndex: 1n,
              phase: TracePhase.COMPLETE,
              summary: `Control-plane topology discovery (${connector.id}) completed: accepted ${acceptedTotal}/${assertions.length} assertions`,
              tokenizedDetailJson: JSON.stringify({
                executionKind: "DISCOVERY",
                executionStatus: "COMPLETED",
                connectorBindingId: input.connectorBindingId,
                connectorType: connector.id,
                submittedCount: assertions.length,
                acceptedCount: acceptedTotal,
              }),
              frameId: `${agentExecutionId}:disc-complete`,
            })

            return {
              tenantId: input.tenantId,
              connectorBindingId: input.connectorBindingId,
              assertionsIngested: acceptedTotal,
              submittedCount: assertions.length,
              agentExecutionId,
            }
          })

          // K06 / K20 / K21: Mark DISCOVERY AgentExecution FAILED on discovery/lease/ingest error
          // and propagate ConnectorDiscoveryError / KubernetesDiscoveryError without fabricating assertions!
          return yield* discoveryFlow.pipe(
            Effect.tapError((err) =>
              appendTraceFrame(rpc, {
                tenantId: input.tenantId,
                agentExecutionId,
                stepIndex: 1n,
                phase: TracePhase.ERROR,
                summary: `Control-plane topology discovery (${connector.id}) failed: ${err instanceof Error ? err.message : String(err)}`,
                tokenizedDetailJson: JSON.stringify({
                  executionKind: "DISCOVERY",
                  executionStatus: "FAILED",
                  connectorBindingId: input.connectorBindingId,
                  connectorType: connector.id,
                  error: err instanceof Error ? err.message : String(err),
                }),
                frameId: `${agentExecutionId}:disc-error`,
              }).pipe(Effect.ignore),
            ),
          )
        }),
      ),

    enqueueEdgeTopologyDiscoveryActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          const effectiveEdgeZone = input.edgeZone?.trim()
          const effectiveConnectorType = input.connectorType.trim()
          const effectiveSecretRef = input.secretRefUri?.trim()
          const effectiveConfigJson = input.configPayloadJson
          if (
            !effectiveEdgeZone ||
            !effectiveSecretRef ||
            input.executionPlane !== "EDGE_MTLS"
          ) {
            return yield* Effect.fail(
              new Error("Edge discovery requires a current edge binding"),
            )
          }

          if (effectiveConnectorType === "cloud.kubernetes" && !k8sEnabled) {
            return yield* Effect.fail(
              new ConnectorUnconfiguredError({
                connectorId: input.connectorBindingId,
                toolName: "openmsp.discoverTopology",
                message:
                  "Kubernetes connector is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)",
                retryable: false,
              }),
            )
          }

          const created = yield* callRpc(
            "IntelligenceService.CreateAgentExecution",
            (signal) =>
              rpc.intelligence.createAgentExecution(
                {
                  idempotencyKey: `disc-exec-${input.workflowId}-${input.runId}`,
                  tenantId: input.tenantId,
                  workItemId: "",
                  temporalWorkflowId: input.workflowId,
                  temporalRunId: input.runId,
                  taintedUntrustedInput: false,
                  llmProviderModel: "system/edge-topology-discovery",
                },
                { signal },
              ),
          )
          const agentExecutionId = created.execution?.id ?? ""
          if (!agentExecutionId) {
            return yield* Effect.fail(
              new Error(
                "Control plane returned empty agent_execution_id for EDGE_MTLS discovery",
              ),
            )
          }

          const jwt = yield* Effect.tryPromise({
            try: async () => (await options.getBearerToken()).trim(),
            catch: (err) =>
              new Error(
                `Failed to acquire worker Bearer JWT: ${err instanceof Error ? err.message : String(err)}`,
              ),
          })

          const res = yield* Effect.tryPromise({
            try: () =>
              doFetch(`${baseUrl}/internal/v1/edge/enqueue`, {
                method: "POST",
                headers: {
                  "Content-Type": "application/json",
                  ...(jwt ? { Authorization: `Bearer ${jwt}` } : {}),
                },
                signal: AbortSignal.timeout(5_000),
                body: JSON.stringify({
                  tenant_id: input.tenantId,
                  edge_zone: effectiveEdgeZone,
                  agent_execution_id: agentExecutionId,
                  idempotency_key: `edge-disc-${input.workflowId}-${input.runId}`,
                  connector_binding_id: input.connectorBindingId,
                  mcp_tool_name: "openmsp.discoverTopology",
                  secret_ref_uri: effectiveSecretRef,
                  tool_input_json: JSON.stringify({
                    connector_type: effectiveConnectorType,
                    config_payload_json: effectiveConfigJson,
                  }),
                  action_capability_token: "",
                  expected_target_precondition_revision: "",
                }),
              }),
            catch: (err) =>
              new Error(
                `Edge discovery enqueue failed: ${err instanceof Error ? err.message : String(err)}`,
              ),
          })

          if (!res.ok) {
            const text = yield* Effect.tryPromise({
              try: () => res.text(),
              catch: () => new Error("HTTP error"),
            })
            const msg = `Control plane /internal/v1/edge/enqueue (discoverTopology) failed (HTTP ${res.status}): ${text.slice(0, 200)}`
            if (res.status >= 400 && res.status < 500) {
              return yield* Effect.fail(
                ApplicationFailure.nonRetryable(msg, "EdgeDiscoveryEnqueueDenied"),
              )
            }
            return yield* Effect.fail(new Error(msg))
          }

          const json = yield* Effect.tryPromise({
            try: () => res.json() as Promise<{ edge_task_id?: string }>,
            catch: (err) => new Error(String(err)),
          })
          const edgeTaskId = (json.edge_task_id ?? "").trim()
          if (!edgeTaskId) {
            return yield* Effect.fail(
              new Error(
                "Control plane /internal/v1/edge/enqueue returned empty edge_task_id for discovery",
              ),
            )
          }

          return {
            tenantId: input.tenantId,
            agentExecutionId,
            edgeTaskId,
            edgeZone: effectiveEdgeZone,
          }
        }),
      ),

    advanceOnCallEscalationStepActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const operationId =
            input.operationId.trim() ||
            (input.exhausted
              ? `${input.pageId}:c${input.cycleIndex}:s${input.stepNumber}:exhausted`
              : `${input.pageId}:c${input.cycleIndex}:s${input.stepNumber}`)

          const jwt = yield* Effect.tryPromise({
            try: async () => (await options.getBearerToken()).trim(),
            catch: (err) => new Error(String(err)),
          })
          const res = yield* Effect.tryPromise({
            try: () =>
              doFetch(`${baseUrl}/internal/v1/oncall/advance-step`, {
                method: "POST",
                headers: {
                  "Content-Type": "application/json",
                  "X-OpenMSP-Operation-Id": operationId,
                  ...(jwt ? { Authorization: `Bearer ${jwt}` } : {}),
                },
                signal: AbortSignal.timeout(15_000),
                body: JSON.stringify({
                  tenant_id: input.tenantId,
                  page_id: input.pageId,
                  step_number: input.stepNumber,
                  cycle_index: input.cycleIndex,
                  operation_id: operationId,
                  exhausted: input.exhausted,
                  pinned_policy_version: input.pinnedPolicyVersion,
                  ...(input.pinnedTarget
                    ? {
                        pinned_target: {
                          target_kind: input.pinnedTarget.targetKind,
                          target_id: input.pinnedTarget.targetId,
                        },
                      }
                    : {}),
                }),
              }),
            catch: (err) =>
              new Error(
                `On-call escalation step advance failed: ${err instanceof Error ? err.message : String(err)}`,
              ),
          })

          if (!res.ok) {
            const text = yield* Effect.tryPromise({
              try: () => res.text(),
              catch: () => new Error("HTTP error"),
            })
            const msg = `Control plane /internal/v1/oncall/advance-step failed (HTTP ${res.status}): ${text.slice(0, 200)}`
            // 408 / 429 / 5xx (including pager 503!) MUST remain retryable (`K25`)!
            if (res.status === 408 || res.status === 429 || res.status >= 500) {
              return yield* Effect.fail(new Error(msg))
            }
            if (res.status === 409) {
              try {
                const conflictJson = JSON.parse(text) as {
                  status?: string
                  current_step?: number
                  current_cycle?: number
                  already_terminal?: boolean
                }
                if (
                  conflictJson.already_terminal === true &&
                  (conflictJson.status === "ACKNOWLEDGED" ||
                    conflictJson.status === "RESOLVED")
                ) {
                  return {
                    tenantId: input.tenantId,
                    pageId: input.pageId,
                    operationId,
                    status: conflictJson.status ?? "ACKNOWLEDGED",
                    currentStep: conflictJson.current_step ?? input.stepNumber,
                    ...(typeof conflictJson.current_cycle === "number"
                      ? { currentCycle: conflictJson.current_cycle }
                      : {}),
                    alreadyTerminal: true,
                  }
                }
              } catch {
                // Fall through to non-retryable conflict error
              }
              return yield* Effect.fail(
                ApplicationFailure.nonRetryable(msg, "OnCallEscalationStaleTransition"),
              )
            }
            return yield* Effect.fail(
              ApplicationFailure.nonRetryable(msg, "OnCallEscalationStepDenied"),
            )
          }

          const json = yield* Effect.tryPromise({
            try: () =>
              res.json() as Promise<{
                status?: string
                operation_id?: string
                delivery_status?: string
                delivery_failed?: boolean
                current_step?: number
                current_cycle?: number
                already_terminal?: boolean
                deduplicated?: boolean
              }>,
            catch: (err) => new Error(String(err)),
          })

          const alreadyTerminal = json.already_terminal === true
          const deliveryStatus = (json.delivery_status ?? "").trim()
          const upperDelivery = deliveryStatus.toUpperCase()

          const status = json.status
          const stopped =
            alreadyTerminal &&
            (status === "ACKNOWLEDGED" || status === "RESOLVED")
          if (
            !stopped &&
            ((upperDelivery !== "DELIVERED" && upperDelivery !== "SKIPPED") ||
              json.delivery_failed === true ||
              json.operation_id !== operationId ||
              status !== (input.exhausted ? "EXHAUSTED" : "TRIGGERED") ||
              json.current_step !== input.stepNumber ||
              json.current_cycle !== input.cycleIndex)
          ) {
            return yield* Effect.fail(
              new Error(
                `No matching on-call delivery receipt for ${operationId}`,
              ),
            )
          }

          return {
            tenantId: input.tenantId,
            pageId: input.pageId,
            operationId,
            status: json.status ?? "TRIGGERED",
            ...(deliveryStatus ? { deliveryStatus } : {}),
            currentStep: json.current_step ?? input.stepNumber,
            ...(typeof json.current_cycle === "number"
              ? { currentCycle: json.current_cycle }
              : {}),
            alreadyTerminal,
            ...(json.deduplicated === true ? { deduplicated: true } : {}),
          }
        }),
      ),
  }
}
