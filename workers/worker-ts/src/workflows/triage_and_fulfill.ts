import type { MessageInitShape } from "@bufbuild/protobuf"
import {
  CapabilityVerifier,
  ConnectorToolError,
  ConnectorUnconfiguredError,
  DAY1_CONNECTOR_REGISTRY,
  DAY1_MCP_TOOLS_BY_NAME,
  type ExecutionPlane,
  executeGatedMcpTool,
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
  callRpc,
  type CorrelatedChangeEvent,
  type ImpactedCustomerService,
  type IngestAlarmRequestSchema,
  OpenMspRpc,
  PolicyOutcome,
  RpcCallError,
  TracePhase,
  VisibilityTier,
} from "@openmsp/rpc-contracts"
import { Cause, Context, Effect, Layer, Option, Redacted } from "effect"

import {
  argoCdInspectDiffTool,
  argoCdRollbackTool,
  githubCreateRollbackPrTool,
  gitlabCreateRevertMrTool,
  openTofuInspectDriftTool,
} from "../connectors/gitops.js"
import {
  grafanaInspectSloBurnTool,
  prometheusQueryRangeTool,
} from "../connectors/observability.js"
import {
  bindingKubernetesContext,
  extractAuthModeFromBindingConfig,
  extractEndpointFromBindingConfig,
  isKubernetesConnectorEnabledFromEnv,
  resolveRemediationConnectorBinding,
} from "../temporal/bindings.js"

const DEFAULT_DAY1_MCP_TOOLS: ReadonlyMap<
  string,
  McpToolDefinition<any, any, any, any>
> = new Map<string, McpToolDefinition<any, any, any, any>>([
  ...DAY1_MCP_TOOLS_BY_NAME.entries(),
  [prometheusQueryRangeTool.name, prometheusQueryRangeTool],
  [grafanaInspectSloBurnTool.name, grafanaInspectSloBurnTool],
  [argoCdInspectDiffTool.name, argoCdInspectDiffTool],
  [argoCdRollbackTool.name, argoCdRollbackTool],
  [githubCreateRollbackPrTool.name, githubCreateRollbackPrTool],
  [gitlabCreateRevertMrTool.name, gitlabCreateRevertMrTool],
  [openTofuInspectDriftTool.name, openTofuInspectDriftTool],
])

export interface TriageHypothesis {
  readonly rootCauseMarkdown: string
  readonly confidence: number
  readonly proposedMcpTool: string
  readonly proposedToolInput: Record<string, unknown>
  readonly observeOnlyReason?: string
}

/**
 * Effect AI Reasoning Service Abstraction (`@effect/ai` compatible layer):
 * Supports local sovereign Ollama / vLLM in production & deterministic CI providers.
 */
export class TriageReasoningModel extends Context.Tag("@openmsp/TriageReasoningModel")<
  TriageReasoningModel,
  {
    readonly modelId: string
    readonly synthesizeRemediation: (ctx: {
      readonly tenantId?: string
      readonly alarmProblem: string
      readonly affectedResourceUri: string
      readonly impactedServices: ReadonlyArray<ImpactedCustomerService>
      readonly recentChanges: ReadonlyArray<CorrelatedChangeEvent>
      readonly ragSnippets?: ReadonlyArray<{
        readonly id: string
        readonly title: string
        readonly summaryMarkdown: string
      }>
    }) => Effect.Effect<TriageHypothesis>
  }
>() {}

/**
 * Explicit test-only deterministic reasoning adapter.
 * Production workers default to `makeUnconfiguredObserveOnlyReasoningLayer` whenever
 * `OPENMSP_LLM_API_URL` is absent (`K02`).
 */
export const DeterministicSreReasoningLayer: Layer.Layer<TriageReasoningModel> =
  Layer.succeed(TriageReasoningModel, {
    modelId: "ollama-eu-north/qwen2.5-coder:32b",
    synthesizeRemediation: ({ alarmProblem, affectedResourceUri, recentChanges }) =>
      Effect.sync(() => {
        const suspect = recentChanges[0]
        const rollbackRev = suspect?.rollbackTarget || "7f3d901"
        const commitId = suspect?.commitOrRunId || "a81f2c9"
        return {
          rootCauseMarkdown: `Correlated alarm (${alarmProblem}) on \`${affectedResourceUri}\` with recent GitOps ChangeEvent \`${commitId}\`. Recommending rollback to verified revision \`${rollbackRev}\`.`,
          confidence: 0.96,
          proposedMcpTool: argoCdRollbackTool.name,
          proposedToolInput: {
            application: "payments-checkout",
            target_sid_uri: affectedResourceUri,
            target_revision: rollbackRev,
            expected_current_revision: commitId,
          },
        }
      }),
  })

export interface EdgeTaskEnqueueRequest {
  readonly tenantId: string
  readonly edgeZone: string
  readonly agentExecutionId: string
  readonly idempotencyKey: string
  readonly connectorBindingId: string
  readonly mcpToolName: string
  readonly secretRefUri: string
  readonly toolInputJson: string
  readonly actionCapabilityToken: string
  readonly expectedPreconditionRevision: string
}

export type TriageWorkflowResult =
  | {
      readonly status: "AUTO_REMEDIATED"
      readonly workItemId: string
      readonly agentExecutionId: string
      readonly capabilityTokenJti: string
      readonly syncedRevision: string
    }
  | {
      readonly status: "WAITING_CHANGE"
      readonly workItemId: string
      readonly agentExecutionId: string
      readonly capabilityTokenJti: string
      readonly pullRequestUrl: string
    }
  | {
      readonly status: "DISPATCHED_TO_EDGE"
      readonly workItemId: string
      readonly agentExecutionId: string
      readonly capabilityTokenJti: string
      readonly edgeZone: string
      readonly edgeTaskId: string
    }
  | {
      readonly status: "PAUSED_FOR_HUMAN_QUORUM"
      readonly workItemId: string
      readonly agentExecutionId: string
      readonly approvalRequestId: string
      readonly temporalSignalName: string
    }
  | {
      readonly status: "OBSERVE_ONLY_UNCONFIGURED"
      readonly workItemId: string
      readonly agentExecutionId: string
      readonly denyReasons: ReadonlyArray<string>
    }
  | {
      readonly status: "OBSERVED_NO_ACTION"
      readonly workItemId: string
      readonly agentExecutionId: string
      readonly denyReasons: ReadonlyArray<string>
    }
  | {
      readonly status: "OBSERVE_ONLY_OR_DENIED"
      readonly workItemId: string
      readonly agentExecutionId: string
      readonly denyReasons: ReadonlyArray<string>
    }

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

/**
 * End-to-End Closed-Loop Tier 0-3 Incident Triage Helper (`K18` aligned with production Temporal workflow):
 *   1. Ingests normalized TMF642 alarm & correlates/opens WorkItem
 *   2. Queries SID Blast Radius, Recent GitOps ChangeEvents, and resolves remediation ConnectorBinding separately from observability source (`K05`)
 *   3. Synthesizes root-cause hypothesis via `TriageReasoningModel`
 *   4. Enforces `ConnectorBinding` origin locking (`C-02`), `target_sid_uri` binding (`H-10`),
 *      and `read_only` tool rejection (`C-05`) before `IntelligenceService.EvaluateAgentAction`
 *   5. On `EDGE_MTLS`, requires a real `edgeTaskId` receipt from `enqueueEdgeTask` / `/internal/v1/edge/enqueue` (`K18`);
 *      on `CONTROL_PLANE`, verifies live provider convergence (`K01`, `K22`, `K23`) or transitions PR/MR actions to `WAITING_CHANGE` (`K15`),
 *      and emits terminal `COMPLETE` trace frames ONLY AFTER alarm clear and WorkItem transition succeed (`K09`, `K10`).
 */
export const runClosedLoopIncidentTriageWorkflow = (params: {
  readonly alarmRequest: MessageInitShape<typeof IngestAlarmRequestSchema>
  readonly connectorBindingId: string
  readonly sourceConnectorBindingId?: string
  readonly secretRefUri: string
  readonly workflowRunId?: string
  readonly taintedUntrustedInput?: boolean
  readonly toolRegistry?: ReadonlyMap<string, McpToolDefinition<any, any, any, any>>
  readonly controlPlaneUrl?: string
  readonly getBearerToken?: () => string | Promise<string>
  readonly fetchFn?: typeof globalThis.fetch
  readonly enqueueEdgeTask?: (
    req: EdgeTaskEnqueueRequest,
  ) => Effect.Effect<{ readonly edgeTaskId: string }, ConnectorToolError | Error>
}): Effect.Effect<
  TriageWorkflowResult,
  | RpcCallError
  | ConnectorToolError
  | ConnectorUnconfiguredError
  | MissingCapabilityTokenError
  | SecretResolutionError
  | SsrfBlockedUrlError,
  OpenMspRpc | TriageReasoningModel | SecretVault
> =>
  Effect.gen(function* () {
    const rpc = yield* OpenMspRpc
    const model = yield* TriageReasoningModel
    const ambientVerifier = yield* Effect.serviceOption(CapabilityVerifier)
    const tenantId = params.alarmRequest.tenantId ?? ""
    const registry = params.toolRegistry ?? DEFAULT_DAY1_MCP_TOOLS
    const k8sEnabled = isKubernetesConnectorEnabledFromEnv()

    // Step 1: Ingest TMF642 Alarm & correlate WorkItem
    const ingested = yield* callRpc("OperationsService.IngestAlarm", (signal) =>
      rpc.operations.ingestAlarm(params.alarmRequest, { signal }),
    )
    const workItemId = ingested.correlatedWorkItemId
    const resourceUri =
      ingested.alarm?.affectedResourceUri ??
      params.alarmRequest.affectedResourceUri ??
      ""

    const deterministicRunId =
      params.workflowRunId ??
      `run-${params.alarmRequest.idempotencyKey || workItemId || "default"}`
    const canonicalWorkflowId = `wf-triage-${tenantId}-${workItemId}`

    // Step 2: Register AgentExecution (default taintedUntrustedInput = true for inbound webhooks)
    const createdExec = yield* callRpc(
      "IntelligenceService.CreateAgentExecution",
      (signal) =>
        rpc.intelligence.createAgentExecution(
          {
            idempotencyKey: `exec-${canonicalWorkflowId}-${deterministicRunId}`,
            tenantId,
            workItemId,
            temporalWorkflowId: canonicalWorkflowId,
            temporalRunId: deterministicRunId,
            taintedUntrustedInput: params.taintedUntrustedInput ?? true,
            llmProviderModel: model.modelId,
          },
          { signal },
        ),
    )
    const execId = createdExec.execution?.id
    if (!execId) {
      return yield* Effect.fail(
        new RpcCallError({
          procedure: "IntelligenceService.CreateAgentExecution",
          code: 13,
          message: "control plane returned empty agent_execution_id",
        }),
      )
    }
    let latestStep = 0n

    const postExecFlow = Effect.gen(function* () {
      latestStep = 1n
      yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
        rpc.intelligence.appendAgentTraceFrames(
          {
            tenantId,
            agentExecutionId: execId,
            frames: [
              {
                stepIndex: latestStep,
                phase: TracePhase.OBSERVE,
                summary: `Ingested TMF642 alarm ${ingested.alarm?.id ?? ""} on ${resourceUri}`,
                tokenizedDetailJson: JSON.stringify({
                  alarmId: ingested.alarm?.id,
                  deduplicated: ingested.deduplicated,
                }),
                frameId: `${execId}:observe`,
              },
            ],
          },
          { signal },
        ),
      )

      // Step 3: Query SID Topology Blast Radius, Recent Changes, and ConnectorBinding plane
      const [blastRadius, recentChanges, initialBindingOpt] = yield* Effect.all(
        [
          callRpc("TopologyService.GetBlastRadius", (signal) =>
            rpc.topology.getBlastRadius(
              { targetTenantId: tenantId, targetSidUris: [resourceUri] },
              { signal },
            ),
          ),
          callRpc("TopologyService.CorrelateRecentChanges", (signal) =>
            rpc.topology.correlateRecentChanges(
              {
                tenantId,
                originSidUri: resourceUri,
                lookbackSeconds: 7200,
                maxHops: 4,
              },
              { signal },
            ),
          ),
          params.connectorBindingId &&
          rpc.connector &&
          typeof rpc.connector.getConnectorBinding === "function"
            ? callRpc("ConnectorService.GetConnectorBinding", (signal) =>
                rpc.connector.getConnectorBinding(
                  {
                    tenantId,
                    connectorBindingId: params.connectorBindingId,
                  },
                  { signal },
                ),
              ).pipe(Effect.option)
            : Effect.succeed(Option.none()),
        ],
        { concurrency: 3 },
      )

      const hypothesis = yield* model.synthesizeRemediation({
        tenantId,
        alarmProblem: params.alarmRequest.specificProblem ?? "Service degradation",
        affectedResourceUri: resourceUri,
        impactedServices: blastRadius.authorizedImpactedServices,
        recentChanges: recentChanges.changes,
      })

      const initialBinding = Option.isSome(initialBindingOpt)
        ? initialBindingOpt.value.binding
        : undefined
      const { endpoint_url: _strippedEndpoint, ...sanitizedModelInput } =
        hypothesis.proposedToolInput
      const proposedTargetUri =
        typeof sanitizedModelInput["target_sid_uri"] === "string"
          ? sanitizedModelInput["target_sid_uri"].trim()
          : ""
      const expectedResourceUri = resourceUri.trim()
      const proposedToolName = hypothesis.proposedMcpTool.trim()

      latestStep = 2n
      yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
        rpc.intelligence.appendAgentTraceFrames(
          {
            tenantId,
            agentExecutionId: execId,
            frames: [
              {
                stepIndex: latestStep,
                phase: TracePhase.GRAPH_CORRELATE,
                summary: hypothesis.rootCauseMarkdown,
                tokenizedDetailJson: JSON.stringify({
                  impactedCfsCount: blastRadius.authorizedImpactedServices.length,
                  correlatedChanges: recentChanges.changes.length,
                  confidence: hypothesis.confidence,
                  proposedMcpTool: proposedToolName,
                }),
                frameId: `${execId}:correlate`,
              },
            ],
          },
          { signal },
        ),
      )

      const emitObserveTerminal = (
        status:
          | "OBSERVE_ONLY_UNCONFIGURED"
          | "OBSERVED_NO_ACTION"
          | "OBSERVE_ONLY_OR_DENIED",
        executionStatus: "OBSERVED_NO_ACTION" | "DENIED_BY_POLICY",
        reasons: ReadonlyArray<string>,
        summary: string,
        frameSuffix: string,
      ) =>
        Effect.gen(function* () {
          latestStep = 3n
          yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
            rpc.intelligence.appendAgentTraceFrames(
              {
                tenantId,
                agentExecutionId: execId,
                frames: [
                  {
                    stepIndex: latestStep,
                    phase: TracePhase.COMPLETE,
                    summary,
                    tokenizedDetailJson: JSON.stringify({
                      executionStatus,
                      outcome: status,
                      denyReasons: reasons,
                    }),
                    frameId: `${execId}:${frameSuffix}`,
                  },
                ],
              },
              { signal },
            ),
          )
          return {
            status,
            workItemId,
            agentExecutionId: execId,
            denyReasons: reasons,
          } as const
        })

      if (hypothesis.observeOnlyReason === "OBSERVE_ONLY_UNCONFIGURED") {
        return yield* emitObserveTerminal(
          "OBSERVE_ONLY_UNCONFIGURED",
          "OBSERVED_NO_ACTION",
          ["OBSERVE_ONLY_UNCONFIGURED"],
          "Observe-only diagnostic: LLM endpoint is unconfigured (OBSERVE_ONLY_UNCONFIGURED)",
          "observe-unconfigured",
        )
      }

      if (!proposedToolName) {
        return yield* emitObserveTerminal(
          "OBSERVED_NO_ACTION",
          "OBSERVED_NO_ACTION",
          ["observe_only_no_mutation_proposed"],
          "Observe-only diagnostic: no mutation proposed (OBSERVED_NO_ACTION)",
          "observed-no-action",
        )
      }

      if (
        proposedTargetUri !== "" &&
        expectedResourceUri !== "" &&
        proposedTargetUri !== expectedResourceUri
      ) {
        return yield* emitObserveTerminal(
          "OBSERVE_ONLY_OR_DENIED",
          "DENIED_BY_POLICY",
          ["target_sid_uri_mismatch_with_affected_resource"],
          "Downgraded: target_sid_uri mismatch with affected resource",
          "denied-target-mismatch",
        )
      }

      const candidateTool = registry.get(proposedToolName)
      if (!candidateTool) {
        return yield* emitObserveTerminal(
          "OBSERVE_ONLY_OR_DENIED",
          "DENIED_BY_POLICY",
          [`unregistered_mcp_tool:${proposedToolName}`],
          `Downgraded: unregistered MCP tool "${proposedToolName}"`,
          "denied-unregistered-tool",
        )
      }
      if (candidateTool.mutationClass === "read_only") {
        return yield* emitObserveTerminal(
          "OBSERVE_ONLY_OR_DENIED",
          "DENIED_BY_POLICY",
          [`read_only_tool_not_valid_remediation:${proposedToolName}`],
          `Downgraded: read_only tool "${proposedToolName}" is not a remediation`,
          "denied-readonly-tool",
        )
      }

      const bindingRes = yield* resolveRemediationConnectorBinding({
        tenantId,
        initialConnectorBindingId: params.connectorBindingId,
        ...(params.sourceConnectorBindingId
          ? { initialSourceConnectorBindingId: params.sourceConnectorBindingId }
          : {}),
        ...(initialBinding ? { initialBinding } : {}),
        targetResourceUri: expectedResourceUri,
        proposedToolName,
        toolInput: sanitizedModelInput,
        connectorRegistry: DAY1_CONNECTOR_REGISTRY,
        k8sConnectorEnabled: k8sEnabled,
      })
      if (!bindingRes.ok) {
        return yield* emitObserveTerminal(
          "OBSERVE_ONLY_OR_DENIED",
          "DENIED_BY_POLICY",
          [bindingRes.reason],
          `Downgraded: ${bindingRes.reason}`,
          "denied-binding-resolution",
        )
      }

      const binding = bindingRes.binding
      const effectiveBindingId = binding?.id || params.connectorBindingId
      const configuredEndpoint = extractEndpointFromBindingConfig(
        binding?.configPayloadJson,
      )
      const configuredAuthMode = extractAuthModeFromBindingConfig(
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
      const expectedPreconditionRevision =
        typeof enrichedToolInput["expected_current_revision"] === "string"
          ? enrichedToolInput["expected_current_revision"].trim()
          : typeof enrichedToolInput["expected_resource_version"] === "string"
            ? enrichedToolInput["expected_resource_version"].trim()
            : ""

      // Step 4: Server-side OPA Rego v1 Autonomy Gate
      const decision = yield* callRpc("IntelligenceService.EvaluateAgentAction", (signal) =>
        rpc.intelligence.evaluateAgentAction(
          {
            idempotencyKey: `eval-${canonicalWorkflowId}-${deterministicRunId}`,
            tenantId,
            agentExecutionId: execId,
            workItemId,
            mcpToolName: proposedToolName,
            proposedToolInputJson: JSON.stringify(enrichedToolInput),
            modelReportedConfidence: hypothesis.confidence,
            connectorBindingId: effectiveBindingId,
            expectedTargetPreconditionRevision: expectedPreconditionRevision,
          },
          { signal },
        ),
      )

      switch (decision.outcome) {
        case PolicyOutcome.ALLOW_AUTO: {
          const resolvedTool = candidateTool
          const executionPlane: ExecutionPlane =
            binding?.executionPlane === "EDGE_MTLS" ? "EDGE_MTLS" : "CONTROL_PLANE"
          const effectiveSecretRef = binding?.secretRefUri || params.secretRefUri

          // K18: Real EdgeTask enqueueing requiring a real non-empty `edgeTaskId` receipt!
          if (executionPlane === "EDGE_MTLS") {
            const edgeZone = binding?.edgeZone || "default-edge"
            const enqueuePayload: EdgeTaskEnqueueRequest = {
              tenantId,
              edgeZone,
              agentExecutionId: execId,
              idempotencyKey: `edge-auto-${execId}-${decision.capabilityTokenJti}`,
              connectorBindingId: effectiveBindingId,
              mcpToolName: resolvedTool.name,
              secretRefUri: effectiveSecretRef,
              toolInputJson: JSON.stringify(enrichedToolInput),
              actionCapabilityToken: decision.actionCapabilityToken,
              expectedPreconditionRevision,
            }

            let edgeTaskId = ""
            if (params.enqueueEdgeTask) {
              const enq = yield* params.enqueueEdgeTask(enqueuePayload).pipe(
                Effect.mapError((err) =>
                  err instanceof ConnectorToolError
                    ? err
                    : new ConnectorToolError({
                        connectorId: effectiveBindingId,
                        toolName: resolvedTool.name,
                        message: `Edge task enqueue failed: ${err.message}`,
                        retryable: true,
                      }),
                ),
              )
              edgeTaskId = (enq.edgeTaskId ?? "").trim()
            } else if (params.controlPlaneUrl && params.controlPlaneUrl.trim() !== "") {
              const cpBase = params.controlPlaneUrl.trim().replace(/\/+$/, "")
              const doFetch = params.fetchFn ?? globalThis.fetch
              const jwt = params.getBearerToken
                ? yield* Effect.tryPromise({
                    try: async () => (await params.getBearerToken!()).trim(),
                    catch: (err) =>
                      new ConnectorToolError({
                        connectorId: effectiveBindingId,
                        toolName: resolvedTool.name,
                        message: `Failed to acquire worker Bearer JWT: ${err instanceof Error ? err.message : String(err)}`,
                        retryable: true,
                      }),
                  })
                : ""
              const res = yield* Effect.tryPromise({
                try: () =>
                  doFetch(`${cpBase}/internal/v1/edge/enqueue`, {
                    method: "POST",
                    headers: {
                      "Content-Type": "application/json",
                      ...(jwt ? { Authorization: `Bearer ${jwt}` } : {}),
                    },
                    signal: AbortSignal.timeout(5_000),
                    body: JSON.stringify({
                      tenant_id: enqueuePayload.tenantId,
                      edge_zone: enqueuePayload.edgeZone,
                      agent_execution_id: enqueuePayload.agentExecutionId,
                      idempotency_key: enqueuePayload.idempotencyKey,
                      connector_binding_id: enqueuePayload.connectorBindingId,
                      mcp_tool_name: enqueuePayload.mcpToolName,
                      secret_ref_uri: enqueuePayload.secretRefUri,
                      tool_input_json: enqueuePayload.toolInputJson,
                      action_capability_token: enqueuePayload.actionCapabilityToken,
                      expected_target_precondition_revision:
                        enqueuePayload.expectedPreconditionRevision,
                    }),
                  }),
                catch: (err) =>
                  new ConnectorToolError({
                    connectorId: effectiveBindingId,
                    toolName: resolvedTool.name,
                    message: `Control plane /internal/v1/edge/enqueue request failed: ${err instanceof Error ? err.message : String(err)}`,
                    retryable: true,
                  }),
              })
              if (!res.ok) {
                const bodyText = yield* Effect.tryPromise({
                  try: () => res.text(),
                  catch: () =>
                    new ConnectorToolError({
                      connectorId: effectiveBindingId,
                      toolName: resolvedTool.name,
                      message: `Edge enqueue failed (HTTP ${res.status})`,
                      retryable: res.status >= 500,
                    }),
                })
                return yield* Effect.fail(
                  new ConnectorToolError({
                    connectorId: effectiveBindingId,
                    toolName: resolvedTool.name,
                    message: `Control plane /internal/v1/edge/enqueue failed (HTTP ${res.status}): ${bodyText.slice(0, 200)}`,
                    retryable: res.status >= 500 || res.status === 429,
                  }),
                )
              }
              const parsed = yield* Effect.tryPromise({
                try: () => res.json() as Promise<{ edge_task_id?: string }>,
                catch: (err) =>
                  new ConnectorToolError({
                    connectorId: effectiveBindingId,
                    toolName: resolvedTool.name,
                    message: `Malformed /internal/v1/edge/enqueue JSON: ${err instanceof Error ? err.message : String(err)}`,
                    retryable: false,
                  }),
              })
              edgeTaskId = (parsed.edge_task_id ?? "").trim()
            } else {
              return yield* Effect.fail(
                new ConnectorToolError({
                  connectorId: effectiveBindingId,
                  toolName: resolvedTool.name,
                  message:
                    "EDGE_MTLS dispatch requires controlPlaneUrl or enqueueEdgeTask callback to obtain a real edgeTaskId receipt (K18 fail-closed)",
                  retryable: false,
                }),
              )
            }

            if (!edgeTaskId) {
              return yield* Effect.fail(
                new ConnectorToolError({
                  connectorId: effectiveBindingId,
                  toolName: resolvedTool.name,
                  message:
                    "Edge task enqueue returned an empty edgeTaskId receipt (K18 fail-closed)",
                  retryable: false,
                }),
              )
            }

            latestStep = 3n
            yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
              rpc.intelligence.appendAgentTraceFrames(
                {
                  tenantId,
                  agentExecutionId: execId,
                  frames: [
                    {
                      stepIndex: latestStep,
                      phase: TracePhase.ACT_MCP,
                      summary: `OPA ALLOW_AUTO (JTI ${decision.capabilityTokenJti}). Enqueued EDGE_MTLS task ${edgeTaskId} (${resolvedTool.name}) for zone ${edgeZone}.`,
                      tokenizedDetailJson: JSON.stringify({
                        tool: resolvedTool.name,
                        edgeZone,
                        edgeTaskId,
                        jti: decision.capabilityTokenJti,
                      }),
                      frameId: `${execId}:edge-enqueue:${edgeTaskId}`,
                    },
                  ],
                },
                { signal },
              ),
            )
            return {
              status: "DISPATCHED_TO_EDGE",
              workItemId,
              agentExecutionId: execId,
              capabilityTokenJti: decision.capabilityTokenJti,
              edgeZone,
              edgeTaskId,
            } as const
          }

          const verifierLayer = Option.isSome(ambientVerifier)
            ? Layer.succeed(CapabilityVerifier, ambientVerifier.value)
            : Layer.provide(
                makeRpcCapabilityVerifierLayer,
                Layer.succeed(OpenMspRpc, rpc),
              )

          const toolCtx = {
            ...bindingKubernetesContext(binding),
            tenantId,
            agentExecutionId: execId,
            connectorBindingId: effectiveBindingId,
            executionPlane,
            secretRefUri: effectiveSecretRef,
            ...(configuredEndpoint
              ? { configuredEndpointUrl: configuredEndpoint }
              : {}),
            ...(configuredAuthMode ? { authMode: configuredAuthMode } : {}),
            idempotencyKey: `act-mcp-${execId}`,
            actionCapabilityToken: Redacted.make(decision.actionCapabilityToken),
          }

          const rawOutput: unknown = yield* executeGatedMcpTool(
            resolvedTool,
            toolCtx,
            enrichedToolInput,
          ).pipe(Effect.provide(verifierLayer))

          const outputObj = isRecord(rawOutput) ? rawOutput : {}
          const awaitingMerge =
            outputObj["awaitingExternalMerge"] === true ||
            outputObj["outcome"] === "CHANGE_SUBMITTED" ||
            resolvedTool.name === "catalog.createRollbackPullRequest" ||
            resolvedTool.name === "catalog.createRevertMergeRequest"

          // K15: PR/MR rollback transitions to WAITING_CHANGE and leaves alarm active!
          if (awaitingMerge) {
            const prUrl =
              typeof outputObj["pullRequestUrl"] === "string"
                ? outputObj["pullRequestUrl"]
                : typeof outputObj["webUrl"] === "string"
                  ? outputObj["webUrl"]
                  : ""
            if (workItemId) {
              yield* callRpc("OperationsService.TransitionWorkItem", (signal) =>
                rpc.operations.transitionWorkItem(
                  {
                    idempotencyKey: `triage-waiting-change-${execId}`,
                    tenantId,
                    workItemId,
                    targetLifecycleState: "WAITING_CHANGE",
                    statusChangeReason: `Opened revert change request via ${resolvedTool.name} (${prUrl})`,
                    commentMd: `${hypothesis.rootCauseMarkdown}\n\nSubmitted \`${resolvedTool.name}\`: ${prUrl}. Alarms remain active until merge and deployment converge.`,
                    commentVisibility: VisibilityTier.TENANT_INTERNAL,
                  },
                  { signal },
                ),
              )
            }
            latestStep = 4n
            yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
              rpc.intelligence.appendAgentTraceFrames(
                {
                  tenantId,
                  agentExecutionId: execId,
                  frames: [
                    {
                      stepIndex: 3n,
                      phase: TracePhase.ACT_MCP,
                      summary: `Opened revert change request via ${resolvedTool.name} (${prUrl}).`,
                      tokenizedDetailJson: JSON.stringify(outputObj),
                      frameId: `${execId}:act-mcp`,
                    },
                    {
                      stepIndex: 4n,
                      phase: TracePhase.COMPLETE,
                      summary:
                        "Change request submitted; WorkItem moved to WAITING_CHANGE awaiting external merge.",
                      tokenizedDetailJson: JSON.stringify({
                        executionStatus: "OBSERVED_NO_ACTION",
                        outcome: "WAITING_CHANGE",
                        awaitingExternalMerge: true,
                        pullRequestUrl: prUrl,
                      }),
                      frameId: `${execId}:waiting-change`,
                    },
                  ],
                },
                { signal },
              ),
            )
            return {
              status: "WAITING_CHANGE",
              workItemId,
              agentExecutionId: execId,
              capabilityTokenJti: decision.capabilityTokenJti,
              pullRequestUrl: prUrl,
            } as const
          }

          // K01 / K22 / K23: Verify live convergence instead of defaulting missing health to Healthy!
          let verifiedRevision = ""
          if (resolvedTool.name === "argocd.rollbackToRevision") {
            const ver = yield* Effect.scoped(
              verifyArgoApplicationConvergence(toolCtx, {
                application: String(enrichedToolInput["application"] ?? ""),
                expectedRevision: String(
                  outputObj["targetRevision"] ??
                    enrichedToolInput["target_revision"] ??
                    "",
                ),
                ...(configuredEndpoint ? { endpointUrl: configuredEndpoint } : {}),
              }),
            )
            if (!ver.converged || ver.outcome !== "CONVERGED") {
              return yield* Effect.fail(
                new ConnectorToolError({
                  connectorId: effectiveBindingId,
                  toolName: resolvedTool.name,
                  message: `ArgoCD convergence not verified (${ver.outcome}): ${ver.reason ?? ver.healthStatus}`,
                  retryable: ver.outcome === "PROGRESSING",
                }),
              )
            }
            verifiedRevision = ver.observedRevision
          } else if (
            resolvedTool.name === "k8s.rolloutRestart" ||
            resolvedTool.name === "k8s.rolloutUndo" ||
            resolvedTool.name === "k8s.scaleWorkload"
          ) {
            const ver = yield* Effect.scoped(
              verifyKubernetesWorkloadReady(toolCtx, {
                targetSidUri: expectedResourceUri,
                namespace: String(
                  outputObj["namespace"] ?? enrichedToolInput["namespace"] ?? "",
                ),
                kind: (resolvedTool.name === "k8s.rolloutUndo"
                  ? "Deployment"
                  : String(outputObj["kind"] ?? enrichedToolInput["kind"] ?? "Deployment")) as
                  | "Deployment"
                  | "StatefulSet"
                  | "DaemonSet",
                name: String(
                  resolvedTool.name === "k8s.rolloutUndo"
                    ? (outputObj["deploymentName"] ??
                        enrichedToolInput["deployment_name"] ??
                        "")
                    : (outputObj["name"] ?? enrichedToolInput["name"] ?? ""),
                ),
                targetGeneration:
                  typeof outputObj["targetGeneration"] === "number"
                    ? outputObj["targetGeneration"]
                    : 1,
                ...(configuredEndpoint ? { endpointUrl: configuredEndpoint } : {}),
              }),
            )
            if (!ver.converged || ver.outcome !== "CONVERGED") {
              return yield* Effect.fail(
                new ConnectorToolError({
                  connectorId: effectiveBindingId,
                  toolName: resolvedTool.name,
                  message: `Kubernetes rollout not converged (${ver.outcome}): ${ver.reason ?? ""}`,
                  retryable: ver.outcome === "PROGRESSING",
                }),
              )
            }
            verifiedRevision = ver.resourceVersion || String(ver.observedGeneration)
          } else if (resolvedTool.name === "k8s.deletePod") {
            const ver = yield* Effect.scoped(
              verifyControllerPodReplacementReady(toolCtx, {
                targetSidUri: expectedResourceUri,
                namespace: String(
                  outputObj["namespace"] ?? enrichedToolInput["namespace"] ?? "",
                ),
                deletedPodName: String(
                  outputObj["deletedPodName"] ?? enrichedToolInput["pod_name"] ?? "",
                ),
                ...(typeof outputObj["deletedPodUid"] === "string"
                  ? { deletedPodUid: outputObj["deletedPodUid"] }
                  : {}),
                controllerOwnerKind: String(
                  outputObj["controllerOwnerKind"] ?? "ReplicaSet",
                ) as "ReplicaSet" | "StatefulSet" | "DaemonSet",
                controllerOwnerName: String(outputObj["controllerOwnerName"] ?? ""),
                ...(configuredEndpoint ? { endpointUrl: configuredEndpoint } : {}),
              }),
            )
            if (!ver.converged || ver.outcome !== "CONVERGED") {
              return yield* Effect.fail(
                new ConnectorToolError({
                  connectorId: effectiveBindingId,
                  toolName: resolvedTool.name,
                  message: `Replacement pod not Ready (${ver.outcome}): ${ver.reason ?? ""}`,
                  retryable: ver.outcome === "PROGRESSING",
                }),
              )
            }
            verifiedRevision = ver.replacementPodName ?? ver.deletedPodName
          } else if (outputObj["converged"] === true && outputObj["outcome"] === "CONVERGED") {
            verifiedRevision =
              typeof outputObj["syncedRevision"] === "string"
                ? outputObj["syncedRevision"]
                : "verified"
          } else {
            return yield* Effect.fail(
              new ConnectorToolError({
                connectorId: effectiveBindingId,
                toolName: resolvedTool.name,
                message: `Post-action convergence could not be verified for "${resolvedTool.name}"`,
                retryable: false,
              }),
            )
          }

          // Clear alarm & resolve WorkItem BEFORE emitting terminal COMPLETE trace frame (`K10`)!
          if (ingested.alarm?.id) {
            yield* callRpc("OperationsService.ClearAlarm", (signal) =>
              rpc.operations.clearAlarm(
                {
                  tenantId,
                  alarmId: ingested.alarm!.id,
                  clearReason: `Auto-remediated via ${resolvedTool.name} (${verifiedRevision})`,
                },
                { signal },
              ),
            )
          }

          if (workItemId) {
            yield* callRpc("OperationsService.TransitionWorkItem", (signal) =>
              rpc.operations.transitionWorkItem(
                {
                  idempotencyKey: `triage-resolve-${execId}`,
                  tenantId,
                  workItemId,
                  targetLifecycleState: "RESOLVED",
                  statusChangeReason: `Tier-3 Autonomous remediation (${verifiedRevision})`,
                  commentMd: `${hypothesis.rootCauseMarkdown}\n\nExecuted \`${resolvedTool.name}\` under single-use JTI \`${decision.capabilityTokenJti}\`.`,
                  commentVisibility: VisibilityTier.TENANT_INTERNAL,
                },
                { signal },
              ),
            )
          }

          latestStep = 4n
          yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
            rpc.intelligence.appendAgentTraceFrames(
              {
                tenantId,
                agentExecutionId: execId,
                frames: [
                  {
                    stepIndex: 3n,
                    phase: TracePhase.ACT_MCP,
                    summary: `OPA ALLOW_AUTO (JTI ${decision.capabilityTokenJti}). Executed ${resolvedTool.name} (${verifiedRevision}).`,
                    tokenizedDetailJson: JSON.stringify(outputObj),
                    frameId: `${execId}:act-mcp`,
                  },
                  {
                    stepIndex: 4n,
                    phase: TracePhase.COMPLETE,
                    summary:
                      "Auto-remediation verified converged; cleared alarms and resolved incident.",
                    tokenizedDetailJson: JSON.stringify({
                      executionStatus: "COMPLETED",
                      outcome: "CONVERGED",
                      verifiedRevision,
                    }),
                    frameId: `${execId}:complete`,
                  },
                ],
              },
              { signal },
            ),
          )

          return {
            status: "AUTO_REMEDIATED",
            workItemId,
            agentExecutionId: execId,
            capabilityTokenJti: decision.capabilityTokenJti,
            syncedRevision: verifiedRevision,
          } as const
        }

        case PolicyOutcome.REQUIRE_HUMAN_APPROVAL: {
          latestStep = 3n
          yield* callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
            rpc.intelligence.appendAgentTraceFrames(
              {
                tenantId,
                agentExecutionId: execId,
                frames: [
                  {
                    stepIndex: latestStep,
                    phase: TracePhase.AWAITING_APPROVAL,
                    summary: `Paused on Four-Eyes Quorum (${decision.approvalRequestId}) via Temporal signal ${decision.temporalApprovalSignalName}.`,
                    tokenizedDetailJson: JSON.stringify({
                      approvalRequestId: decision.approvalRequestId,
                      requireClientProdCosign:
                        decision.requiredQuorum?.requireClientProdCosign ?? false,
                    }),
                    frameId: `${execId}:awaiting-approval:${decision.approvalRequestId}`,
                  },
                ],
              },
              { signal },
            ),
          )

          return {
            status: "PAUSED_FOR_HUMAN_QUORUM",
            workItemId,
            agentExecutionId: execId,
            approvalRequestId: decision.approvalRequestId,
            temporalSignalName: decision.temporalApprovalSignalName,
          } as const
        }

        case PolicyOutcome.DENY:
        case PolicyOutcome.UNSPECIFIED:
        default: {
          const reasons =
            decision.denyReasons.length > 0
              ? decision.denyReasons
              : [
                  decision.outcome === PolicyOutcome.DENY
                    ? "policy_denied"
                    : "policy_outcome_unspecified_fail_closed",
                ]
          return yield* emitObserveTerminal(
            "OBSERVE_ONLY_OR_DENIED",
            "DENIED_BY_POLICY",
            reasons,
            `Enrichment recorded without mutation (${reasons.join(", ")}).`,
            "policy-denied",
          )
        }
      }
    })

    return yield* postExecFlow.pipe(
      Effect.tapErrorCause((cause) =>
        callRpc("IntelligenceService.AppendAgentTraceFrames", (signal) =>
          rpc.intelligence.appendAgentTraceFrames(
            {
              tenantId,
              agentExecutionId: execId,
              frames: [
                {
                  stepIndex: latestStep + 1n,
                  phase: TracePhase.ERROR,
                  summary: `Triage workflow failed: ${Cause.pretty(cause).slice(0, 240)}`,
                  tokenizedDetailJson: JSON.stringify({
                    executionStatus: "FAILED",
                    failedStep: Number(latestStep),
                  }),
                  frameId: `${execId}:error:${Number(latestStep)}`,
                },
              ],
            },
            { signal },
          ),
        ).pipe(Effect.ignore),
      ),
    )
  })
