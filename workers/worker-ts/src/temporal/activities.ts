import {
  CapabilityVerifier,
  chunkGraphAssertions,
  ConnectorHttpTransportConfig,
  ConnectorToolError,
  DAY1_CONNECTOR_REGISTRY,
  DAY1_MCP_TOOLS_BY_NAME,
  type ExecutionPlane,
  executeGatedMcpTool,
  isValidSidUri,
  makeRpcCapabilityVerifierLayer,
  type McpToolDefinition,
  MissingCapabilityTokenError,
  SecretResolutionError,
  SecretVault,
  SsrfBlockedUrlError,
} from "@openmsp/connector-sdk"
import {
  AssertionKind,
  callRpc,
  FreshnessPolicy,
  OpenMspRpc,
  PolicyOutcome,
  RpcCallError,
  SidEntityLayer,
  TracePhase,
  VisibilityTier,
} from "@openmsp/rpc-contracts"
import { ApplicationFailure } from "@temporalio/common"
import { Effect, Layer, Option, Redacted, Schema } from "effect"

import { TriageReasoningModel } from "../workflows/triage_and_fulfill.js"
import type { OpenMspTemporalActivities } from "./contracts.js"

export interface TemporalActivityRuntimeOptions {
  readonly runtimeLayer: Layer.Layer<
    OpenMspRpc | TriageReasoningModel | SecretVault,
    never,
    never
  >
  readonly controlPlaneUrl: string
  readonly getBearerToken: () => string | Promise<string>
  readonly toolRegistry?: ReadonlyMap<string, McpToolDefinition<any, any, any, any>>
  readonly allowLoopbackForLocalTest?: boolean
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

export const createOpenMspTemporalActivities = (
  options: TemporalActivityRuntimeOptions,
): OpenMspTemporalActivities => {
  const baseUrl = options.controlPlaneUrl.replace(/\/+$/, "")
  const doFetch = options.fetchFn ?? globalThis.fetch
  const registry = options.toolRegistry ?? DAY1_MCP_TOOLS_BY_NAME

  const transportLayer = options.allowLoopbackForLocalTest
    ? Layer.succeed(ConnectorHttpTransportConfig, {
        allowLoopbackForLocalTest: true,
      })
    : Layer.empty

  const fullLayer = Layer.mergeAll(options.runtimeLayer, transportLayer)

  const runActivityEffect = <A, E>(
    eff: Effect.Effect<A, E, OpenMspRpc | TriageReasoningModel | SecretVault>,
  ): Promise<A> =>
    Effect.runPromise(
      eff.pipe(
        Effect.provide(fullLayer),
        Effect.mapError((err) => {
          if (err instanceof ApplicationFailure) {
            return err
          }
          if (err instanceof ConnectorToolError && !err.retryable) {
            return ApplicationFailure.nonRetryable(
              err.message,
              "ConnectorToolNonRetryable",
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
          if (
            err instanceof RpcCallError &&
            NON_RETRYABLE_RPC_CODES.has(err.code)
          ) {
            return ApplicationFailure.nonRetryable(
              err.message,
              `RpcNonRetryable_${err.code}`,
            )
          }
          return err instanceof Error ? err : new Error(String(err))
        }),
      ),
    )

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

          yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
            rpc.intelligence.appendAgentTraceFrames(
              {
                tenantId: input.tenantId,
                agentExecutionId,
                frames: [
                  {
                    stepIndex: 1n,
                    phase: TracePhase.OBSERVE,
                    summary: `Temporal workflow ${input.workflowId} observing alarm ${input.alarmId} on ${input.affectedResourceUri}`,
                    tokenizedDetailJson: JSON.stringify({
                      alarmId: input.alarmId,
                      probableCause: input.probableCause,
                      severity: input.severity,
                    }),
                  },
                ],
              },
              { signal },
            ),
          )

          const [blastRadius, recentChanges, bindingOpt] = yield* Effect.all(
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
              input.connectorBindingId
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

          const binding = Option.isSome(bindingOpt) ? bindingOpt.value.binding : undefined
          const executionPlane: ExecutionPlane =
            binding?.executionPlane === "EDGE_MTLS" ? "EDGE_MTLS" : "CONTROL_PLANE"
          const edgeZone = binding?.edgeZone || ""
          const secretRefUri = binding?.secretRefUri || ""
          const configuredEndpoint = extractEndpointFromBindingConfig(
            binding?.configPayloadJson,
          )

          // C-02: Strip any untrusted `endpoint_url` proposed by the LLM; base origin is strictly
          // locked to PostgreSQL `ConnectorBinding.configPayloadJson`!
          const { endpoint_url: _strippedUntrustedEndpoint, ...sanitizedModelInput } =
            hypothesis.proposedToolInput

          const proposedTargetUri =
            typeof sanitizedModelInput["target_sid_uri"] === "string"
              ? sanitizedModelInput["target_sid_uri"].trim()
              : ""
          const expectedResourceUri = input.affectedResourceUri.trim()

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

          const proposedToolName = hypothesis.proposedMcpTool.trim()

          yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
            rpc.intelligence.appendAgentTraceFrames(
              {
                tenantId: input.tenantId,
                agentExecutionId,
                frames: [
                  {
                    stepIndex: 2n,
                    phase: TracePhase.GRAPH_CORRELATE,
                    summary: hypothesis.rootCauseMarkdown,
                    tokenizedDetailJson: JSON.stringify({
                      impactedCfsCount: blastRadius.authorizedImpactedServices.length,
                      correlatedChanges: recentChanges.changes.length,
                      confidence: hypothesis.confidence,
                      proposedMcpTool: proposedToolName,
                    }),
                  },
                ],
              },
              { signal },
            ),
          )

          const returnObserveOnly = (reasons: ReadonlyArray<string>) =>
            Effect.gen(function* () {
              if (
                reasons[0] !== "observe_only_no_mutation_proposed" &&
                reasons.length > 0
              ) {
                yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
                  rpc.intelligence.appendAgentTraceFrames(
                    {
                      tenantId: input.tenantId,
                      agentExecutionId,
                      frames: [
                        {
                          stepIndex: 3n,
                          phase: TracePhase.COMPLETE,
                          summary: `Remediation proposal downgraded to observe-only (${reasons.join(", ")})`,
                          tokenizedDetailJson: JSON.stringify({ denyReasons: reasons }),
                        },
                      ],
                    },
                    { signal },
                  ),
                )
              }
              return {
                tenantId: input.tenantId,
                agentExecutionId,
                connectorBindingId: binding?.id || input.connectorBindingId,
                executionPlane,
                edgeZone,
                secretRefUri,
                rootCauseMarkdown: hypothesis.rootCauseMarkdown,
                proposedMcpTool: "",
                proposedToolInputJson: "{}",
                expectedPreconditionRevision: "",
                gateOutcome: "OBSERVE_ONLY_OR_DENIED" as const,
                actionCapabilityToken: "",
                capabilityTokenJti: "",
                approvalRequestId: "",
                denyReasons: reasons,
              }
            })

          if (!proposedToolName) {
            return yield* returnObserveOnly(["observe_only_no_mutation_proposed"])
          }

          // H-10: Prevent prompt-injected telemetry from redirecting remediation onto a different SID URI!
          if (
            proposedTargetUri !== "" &&
            expectedResourceUri !== "" &&
            proposedTargetUri !== expectedResourceUri
          ) {
            return yield* returnObserveOnly([
              "target_sid_uri_mismatch_with_affected_resource",
            ])
          }

          // C-05: Reject unregistered tools, `read_only` diagnostic tools masquerading as remediations,
          // and tools incompatible with `binding.connectorType` BEFORE minting capability tokens!
          const candidateTool = registry.get(proposedToolName)
          if (!candidateTool) {
            return yield* returnObserveOnly([
              `unregistered_mcp_tool:${proposedToolName}`,
            ])
          }
          if (candidateTool.mutationClass === "read_only") {
            return yield* returnObserveOnly([
              `read_only_tool_not_valid_remediation:${proposedToolName}`,
            ])
          }
          if (binding && !binding.enabled) {
            return yield* returnObserveOnly(["connector_binding_disabled"])
          }
          if (binding?.connectorType) {
            const ownerConnector = DAY1_CONNECTOR_REGISTRY.find(
              (c) => c.id === binding.connectorType,
            )
            if (
              ownerConnector &&
              !ownerConnector.mcpTools.some((t) => t.name === proposedToolName)
            ) {
              return yield* returnObserveOnly([
                `tool_connector_type_mismatch:${proposedToolName}!=${binding.connectorType}`,
              ])
            }
          }

          const effectiveBindingId = binding?.id || input.connectorBindingId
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
              connectorBindingId: binding?.id || input.connectorBindingId,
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
            yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
              rpc.intelligence.appendAgentTraceFrames(
                {
                  tenantId: input.tenantId,
                  agentExecutionId,
                  frames: [
                    {
                      stepIndex: 3n,
                      phase: TracePhase.AWAITING_APPROVAL,
                      summary: `Paused on Four-Eyes Quorum (${decision.approvalRequestId}) awaiting signal openmsp.approval.decided`,
                      tokenizedDetailJson: JSON.stringify({
                        approvalRequestId: decision.approvalRequestId,
                        executionPlane,
                      }),
                    },
                  ],
                },
                { signal },
              ),
            )
            return {
              tenantId: input.tenantId,
              agentExecutionId,
              connectorBindingId: binding?.id || input.connectorBindingId,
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
          yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
            rpc.intelligence.appendAgentTraceFrames(
              {
                tenantId: input.tenantId,
                agentExecutionId,
                frames: [
                  {
                    stepIndex: 3n,
                    phase: TracePhase.COMPLETE,
                    summary: `Action denied by OPA policy (${reasons.join(", ")})`,
                    tokenizedDetailJson: JSON.stringify({ denyReasons: reasons }),
                  },
                ],
              },
              { signal },
            ),
          )
          return {
            tenantId: input.tenantId,
            agentExecutionId,
            connectorBindingId: binding?.id || input.connectorBindingId,
            executionPlane,
            edgeZone,
            secretRefUri,
            rootCauseMarkdown: hypothesis.rootCauseMarkdown,
            proposedMcpTool: proposedToolName,
            proposedToolInputJson,
            expectedPreconditionRevision,
            gateOutcome: "OBSERVE_ONLY_OR_DENIED" as const,
            actionCapabilityToken: "",
            capabilityTokenJti: "",
            approvalRequestId: "",
            denyReasons: reasons,
          }
        }),
      ),

    executeControlPlaneRemediationActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          const ambientVerifier = yield* Effect.serviceOption(CapabilityVerifier)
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

          // Load authoritative `ConnectorBinding` to pin outbound origin (`C-02`) and verify `CONTROL_PLANE`!
          const bindingOpt = input.connectorBindingId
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
          const configuredEndpoint = extractEndpointFromBindingConfig(
            binding?.configPayloadJson,
          )
          const configuredAuthMode = extractAuthModeFromBindingConfig(
            binding?.configPayloadJson,
          )
          const effectiveSecretRefUri = binding?.secretRefUri || input.secretRefUri

          // M3H-Q3 / C-07: Zero-token WAL/NATS bus redemption — when Quorum approval completes,
          // no bearer token rides WAL/NATS; redeem `sealed_capability_token` directly into Activity RAM!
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

          const parsedInput = JSON.parse(input.toolInputJson || "{}") as unknown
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
              idempotencyKey: `act-mcp-${input.agentExecutionId}`,
              actionCapabilityToken: Redacted.make(effectiveCapabilityToken),
            },
            parsedInput,
          ).pipe(Effect.provide(verifierLayer))

          const outObj = isRecord(rawOutput) ? rawOutput : {}
          const healthStatus =
            typeof outObj["healthStatus"] === "string"
              ? outObj["healthStatus"]
              : "Healthy"
          if (healthStatus !== "Healthy") {
            return yield* Effect.fail(
              new ConnectorToolError({
                connectorId: input.connectorBindingId,
                toolName: resolvedTool.name,
                message: `Target health check returned "${healthStatus}"`,
                retryable: true,
              }),
            )
          }

          const syncedRevision =
            typeof outObj["syncedRevision"] === "string"
              ? outObj["syncedRevision"]
              : typeof outObj["newResourceVersion"] === "string"
                ? outObj["newResourceVersion"]
                : "applied"

          yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
            rpc.intelligence.appendAgentTraceFrames(
              {
                tenantId: input.tenantId,
                agentExecutionId: input.agentExecutionId,
                frames: [
                  {
                    stepIndex: 4n,
                    phase: TracePhase.ACT_MCP,
                    summary: `Executed ${resolvedTool.name} (${syncedRevision}) under single-use JTI ${input.capabilityTokenJti}`,
                    tokenizedDetailJson: JSON.stringify(outObj),
                  },
                  {
                    stepIndex: 5n,
                    phase: TracePhase.COMPLETE,
                    summary: "Post-remediation health verified; resolving WorkItem",
                    tokenizedDetailJson: JSON.stringify({ healthStatus }),
                  },
                ],
              },
              { signal },
            ),
          )

          if (input.alarmId) {
            yield* callRpc("OperationsService.ClearAlarm", (signal) =>
              rpc.operations.clearAlarm(
                {
                  tenantId: input.tenantId,
                  alarmId: input.alarmId,
                  clearReason: `Remediated via ${resolvedTool.name} (${syncedRevision})`,
                },
                { signal },
              ),
            ).pipe(Effect.ignore)
          }

          if (input.workItemId) {
            yield* callRpc("OperationsService.TransitionWorkItem", (signal) =>
              rpc.operations.transitionWorkItem(
                {
                  idempotencyKey: `temporal-resolve-${input.agentExecutionId}`,
                  tenantId: input.tenantId,
                  workItemId: input.workItemId,
                  targetLifecycleState: "RESOLVED",
                  statusChangeReason: `Remediated via ${resolvedTool.name} (${syncedRevision})`,
                  commentMd: `${input.rootCauseMarkdown}\n\nExecuted \`${resolvedTool.name}\` (JTI \`${input.capabilityTokenJti}\`).`,
                  commentVisibility: VisibilityTier.TENANT_INTERNAL,
                },
                { signal },
              ),
            )
          }

          return {
            tenantId: input.tenantId,
            syncedRevision,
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

          yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
            rpc.intelligence.appendAgentTraceFrames(
              {
                tenantId: input.tenantId,
                agentExecutionId: input.agentExecutionId,
                frames: [
                  {
                    stepIndex: 3n,
                    phase: TracePhase.ACT_MCP,
                    summary: `Enqueued EDGE_MTLS task ${json.edge_task_id ?? ""} for zone ${input.edgeZone}`,
                    tokenizedDetailJson: JSON.stringify({
                      edgeTaskId: json.edge_task_id,
                      edgeZone: input.edgeZone,
                      mcpToolName: input.mcpToolName,
                    }),
                  },
                ],
              },
              { signal },
            ),
          )

          return {
            tenantId: input.tenantId,
            edgeTaskId: json.edge_task_id ?? "",
          }
        }),
      ),

    finalizeEdgeRemediationActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc

          yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
            rpc.intelligence.appendAgentTraceFrames(
              {
                tenantId: input.tenantId,
                agentExecutionId: input.agentExecutionId,
                frames: [
                  {
                    stepIndex: 5n,
                    phase: input.edgeSignal.succeeded
                      ? TracePhase.COMPLETE
                      : TracePhase.ERROR,
                    summary: input.edgeSignal.succeeded
                      ? `Edge Worker (${input.edgeSignal.edgeZone}) completed ${input.edgeSignal.mcpToolName}: ${input.edgeSignal.outputSummary ?? "OK"}`
                      : `Edge Worker (${input.edgeSignal.edgeZone}) failed ${input.edgeSignal.mcpToolName}: ${input.edgeSignal.errorMessage ?? input.edgeSignal.status}`,
                    tokenizedDetailJson: JSON.stringify(input.edgeSignal),
                  },
                ],
              },
              { signal },
            ),
          )

          if (!input.edgeSignal.succeeded) {
            return { tenantId: input.tenantId, resolved: false }
          }

          if (input.alarmId) {
            yield* callRpc("OperationsService.ClearAlarm", (signal) =>
              rpc.operations.clearAlarm(
                {
                  tenantId: input.tenantId,
                  alarmId: input.alarmId,
                  clearReason: `Edge Worker remediated via ${input.edgeSignal.mcpToolName} in zone ${input.edgeSignal.edgeZone}`,
                },
                { signal },
              ),
            ).pipe(Effect.ignore)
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

          return { tenantId: input.tenantId, resolved: true }
        }),
      ),

    recordApprovalRejectionActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
            rpc.intelligence.appendAgentTraceFrames(
              {
                tenantId: input.tenantId,
                agentExecutionId: input.agentExecutionId,
                frames: [
                  {
                    stepIndex: 4n,
                    phase: TracePhase.COMPLETE,
                    summary: `Remediation halted: ${input.reason}`,
                    tokenizedDetailJson: JSON.stringify({
                      approvalRequestId: input.approvalRequestId,
                      reason: input.reason,
                    }),
                  },
                ],
              },
              { signal },
            ),
          )
          return { tenantId: input.tenantId, recorded: true }
        }),
      ),

    cleanupCancelledExecutionActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          if (!input.agentExecutionId) {
            return { tenantId: input.tenantId, cancelled: false }
          }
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

          if (
            characteristics["simulateFailure"] === true ||
            input.item.orderAction.toUpperCase() === "FAIL_PROVISION"
          ) {
            return yield* Effect.fail(
              ApplicationFailure.nonRetryable(
                `Provisioning failed for service order item "${input.item.itemCode}"`,
                "ServiceOrderProvisioningFailed",
              ),
            )
          }

          const targetUri = isValidSidUri(input.item.targetCfsUri)
            ? input.item.targetCfsUri
            : `sid:cfs:${input.tenantId}:order-${input.workItemId}-${input.item.itemCode}`

          yield* callRpc("TopologyService.IngestAssertions", (signal) =>
            rpc.topology.ingestAssertions(
              {
                idempotencyKey: `so-fulfill-${input.childWorkflowId}`,
                tenantId: input.tenantId,
                connectorBindingId: input.connectorBindingId ?? "",
                assertions: [
                  {
                    assertionKind: AssertionKind.NODE_UPSERT,
                    subjectLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
                    subjectUri: targetUri,
                    subjectSubtype: "ProvisionedServiceOrderItem",
                    attributesJson: JSON.stringify({
                      display_name: `${input.item.itemCode} (${input.item.blueprintId})`,
                      item_code: input.item.itemCode,
                      temporal_child_wf_id: input.childWorkflowId,
                      environment: String(characteristics["environment"] ?? "production"),
                    }),
                    freshnessPolicy: FreshnessPolicy.HUMAN_ATTESTED,
                    confidence: 1.0,
                  },
                ],
              },
              { signal },
            ),
          )

          return {
            tenantId: input.tenantId,
            itemCode: input.item.itemCode,
            childWorkflowId: input.childWorkflowId,
            provisionedResourceUri: targetUri,
          }
        }),
      ),

    compensateServiceOrderItemActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          const targetUri = isValidSidUri(input.item.targetCfsUri)
            ? input.item.targetCfsUri
            : `sid:cfs:${input.tenantId}:order-${input.workItemId}-${input.item.itemCode}`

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

          return {
            tenantId: input.tenantId,
            compensatedItemCode: input.item.itemCode,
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

          const rpc = yield* OpenMspRpc
          const connector = DAY1_CONNECTOR_REGISTRY.find(
            (c) => c.id === input.connectorType,
          )
          if (!connector || !connector.discoverTopology) {
            return {
              tenantId: input.tenantId,
              connectorBindingId: input.connectorBindingId,
              assertionsIngested: 0,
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
          if (
            connector.id === "gitops.argocd" &&
            (typeof parsedConfig["server"] !== "string" || !parsedConfig["server"])
          ) {
            parsedConfig["server"] = "https://argocd.internal.openmsp.example"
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

          const assertions = yield* Effect.scoped(
            connector.discoverTopology(
              {
                tenantId: input.tenantId,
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

          let ingested = 0
          for (const [idx, chunk] of chunkGraphAssertions(assertions, 250).entries()) {
            yield* callRpc("TopologyService.IngestAssertions", (signal) =>
              rpc.topology.ingestAssertions(
                {
                  idempotencyKey: `disc-${input.tenantId}-${input.connectorBindingId}-chunk-${idx}`,
                  tenantId: input.tenantId,
                  connectorBindingId: input.connectorBindingId,
                  assertions: [...chunk],
                },
                { signal },
              ),
            )
            ingested += chunk.length
          }

          return {
            tenantId: input.tenantId,
            connectorBindingId: input.connectorBindingId,
            assertionsIngested: ingested,
          }
        }),
      ),

    enqueueEdgeTopologyDiscoveryActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
          const rpc = yield* OpenMspRpc
          const bindingOpt = input.connectorBindingId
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
          const effectiveEdgeZone = (
            binding?.edgeZone ||
            input.edgeZone ||
            "default-edge"
          ).trim()
          const effectiveConnectorType = (
            binding?.connectorType || input.connectorType
          ).trim()
          const effectiveSecretRef = (
            binding?.secretRefUri ||
            input.secretRefUri ||
            ""
          ).trim()
          const effectiveConfigJson =
            binding?.configPayloadJson || input.configPayloadJson || "{}"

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

          return {
            tenantId: input.tenantId,
            agentExecutionId,
            edgeTaskId: json.edge_task_id ?? "",
            edgeZone: effectiveEdgeZone,
          }
        }),
      ),

    advanceOnCallEscalationStepActivity: (input) =>
      runActivityEffect(
        Effect.gen(function* () {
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
                  ...(jwt ? { Authorization: `Bearer ${jwt}` } : {}),
                },
                signal: AbortSignal.timeout(5_000),
                body: JSON.stringify({
                  tenant_id: input.tenantId,
                  page_id: input.pageId,
                  step_number: input.stepNumber,
                  cycle_index: input.cycleIndex,
                  exhausted: input.exhausted,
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
            if (res.status >= 400 && res.status < 500) {
              return yield* Effect.fail(
                ApplicationFailure.nonRetryable(msg, "OnCallEscalationStepDenied"),
              )
            }
            return yield* Effect.fail(new Error(msg))
          }
          const json = yield* Effect.tryPromise({
            try: () =>
              res.json() as Promise<{
                status?: string
                current_step?: number
                already_terminal?: boolean
              }>,
            catch: (err) => new Error(String(err)),
          })
          return {
            tenantId: input.tenantId,
            pageId: input.pageId,
            status: json.status ?? "TRIGGERED",
            currentStep: json.current_step ?? input.stepNumber,
            alreadyTerminal: json.already_terminal === true,
          }
        }),
      ),
  }
}
