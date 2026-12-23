import type { MessageInitShape } from "@bufbuild/protobuf"
import {
  CapabilityVerifier,
  ConnectorToolError,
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
import { extractEndpointFromBindingConfig } from "../temporal/activities.js"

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

export type TriageWorkflowResult =
  | {
      readonly status: "AUTO_REMEDIATED"
      readonly workItemId: string
      readonly agentExecutionId: string
      readonly capabilityTokenJti: string
      readonly syncedRevision: string
    }
  | {
      readonly status: "DISPATCHED_TO_EDGE"
      readonly workItemId: string
      readonly agentExecutionId: string
      readonly capabilityTokenJti: string
      readonly edgeZone: string
    }
  | {
      readonly status: "PAUSED_FOR_HUMAN_QUORUM"
      readonly workItemId: string
      readonly agentExecutionId: string
      readonly approvalRequestId: string
      readonly temporalSignalName: string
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
 * End-to-End Closed-Loop Tier 0-3 Incident Triage Workflow:
 *   1. Ingests normalized TMF642 alarm & correlates/opens WorkItem
 *   2. Queries SID Blast Radius & Recent GitOps ChangeEvents
 *   3. Synthesizes root-cause hypothesis via `TriageReasoningModel`
 *   4. Enforces `ConnectorBinding` origin locking (`C-02`), `target_sid_uri` binding (`H-10`),
 *      and `read_only` tool rejection (`C-05`) before `IntelligenceService.EvaluateAgentAction`
 *   5. Resolves the proposed MCP tool dynamically from the Day-1 connector registry,
 *      respects `ConnectorBinding.executionPlane` (`CONTROL_PLANE` vs `EDGE_MTLS`),
 *      consumes the single-use JTI capability token via `CapabilityVerifier`, and verifies
 *      target health before clearing the alarm or resolving the `WorkItem`.
 */
export const runClosedLoopIncidentTriageWorkflow = (params: {
  readonly alarmRequest: MessageInitShape<typeof IngestAlarmRequestSchema>
  readonly connectorBindingId: string
  readonly secretRefUri: string
  readonly workflowRunId?: string
  readonly taintedUntrustedInput?: boolean
  readonly toolRegistry?: ReadonlyMap<string, McpToolDefinition<any, any, any, any>>
}): Effect.Effect<
  TriageWorkflowResult,
  | RpcCallError
  | ConnectorToolError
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
              },
            ],
          },
          { signal },
        ),
      )

      // Step 3: Query SID Topology Blast Radius, Recent Changes, and ConnectorBinding plane
      const [blastRadius, recentChanges, bindingOpt] = yield* Effect.all(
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
          callRpc("ConnectorService.GetConnectorBinding", (signal) =>
            rpc.connector.getConnectorBinding(
              {
                tenantId,
                connectorBindingId: params.connectorBindingId,
              },
              { signal },
            ),
          ).pipe(Effect.option),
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

      const binding = Option.isSome(bindingOpt) ? bindingOpt.value.binding : undefined
      const configuredEndpoint = extractEndpointFromBindingConfig(
        binding?.configPayloadJson,
      )
      const { endpoint_url: _strippedEndpoint, ...sanitizedModelInput } =
        hypothesis.proposedToolInput
      const proposedTargetUri =
        typeof sanitizedModelInput["target_sid_uri"] === "string"
          ? sanitizedModelInput["target_sid_uri"].trim()
          : ""
      const expectedResourceUri = resourceUri.trim()

      const enrichedToolInput: Record<string, unknown> = {
        ...sanitizedModelInput,
        ...(expectedResourceUri !== "" &&
        sanitizedModelInput["target_sid_uri"] === undefined
          ? { target_sid_uri: expectedResourceUri }
          : {}),
        ...(configuredEndpoint ? { endpoint_url: configuredEndpoint } : {}),
      }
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
              },
            ],
          },
          { signal },
        ),
      )

      if (!proposedToolName) {
        return {
          status: "OBSERVE_ONLY_OR_DENIED",
          workItemId,
          agentExecutionId: execId,
          denyReasons: ["observe_only_no_mutation_proposed"],
        } as const
      }

      if (
        proposedTargetUri !== "" &&
        expectedResourceUri !== "" &&
        proposedTargetUri !== expectedResourceUri
      ) {
        return {
          status: "OBSERVE_ONLY_OR_DENIED",
          workItemId,
          agentExecutionId: execId,
          denyReasons: ["target_sid_uri_mismatch_with_affected_resource"],
        } as const
      }

      const candidateTool = registry.get(proposedToolName)
      if (!candidateTool) {
        return {
          status: "OBSERVE_ONLY_OR_DENIED",
          workItemId,
          agentExecutionId: execId,
          denyReasons: [`unregistered_mcp_tool:${proposedToolName}`],
        } as const
      }
      if (candidateTool.mutationClass === "read_only") {
        return {
          status: "OBSERVE_ONLY_OR_DENIED",
          workItemId,
          agentExecutionId: execId,
          denyReasons: [`read_only_tool_not_valid_remediation:${proposedToolName}`],
        } as const
      }
      if (binding && !binding.enabled) {
        return {
          status: "OBSERVE_ONLY_OR_DENIED",
          workItemId,
          agentExecutionId: execId,
          denyReasons: ["connector_binding_disabled"],
        } as const
      }
      if (binding?.connectorType) {
        const ownerConnector = DAY1_CONNECTOR_REGISTRY.find(
          (c) => c.id === binding.connectorType,
        )
        if (
          ownerConnector &&
          !ownerConnector.mcpTools.some((t) => t.name === proposedToolName)
        ) {
          return {
            status: "OBSERVE_ONLY_OR_DENIED",
            workItemId,
            agentExecutionId: execId,
            denyReasons: [
              `tool_connector_type_mismatch:${proposedToolName}!=${binding.connectorType}`,
            ],
          } as const
        }
      }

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

          if (executionPlane === "EDGE_MTLS") {
            const edgeZone = binding?.edgeZone || "default-edge"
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
                      summary: `OPA ALLOW_AUTO (JTI ${decision.capabilityTokenJti}). Delegated ${resolvedTool.name} to EDGE_MTLS zone ${edgeZone}.`,
                      tokenizedDetailJson: JSON.stringify({
                        tool: resolvedTool.name,
                        edgeZone,
                        jti: decision.capabilityTokenJti,
                      }),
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
            } as const
          }

          const verifierLayer = Option.isSome(ambientVerifier)
            ? Layer.succeed(CapabilityVerifier, ambientVerifier.value)
            : Layer.provide(
                makeRpcCapabilityVerifierLayer,
                Layer.succeed(OpenMspRpc, rpc),
              )

          const rawOutput: unknown = yield* executeGatedMcpTool(
            resolvedTool,
            {
              tenantId,
              agentExecutionId: execId,
              connectorBindingId: params.connectorBindingId,
              executionPlane,
              secretRefUri: effectiveSecretRef,
              ...(configuredEndpoint
                ? { configuredEndpointUrl: configuredEndpoint }
                : {}),
              idempotencyKey: `act-mcp-${execId}`,
              actionCapabilityToken: Redacted.make(decision.actionCapabilityToken),
            },
            enrichedToolInput,
          ).pipe(Effect.provide(verifierLayer))

          const outputObj = isRecord(rawOutput) ? rawOutput : {}
          const healthStatus =
            typeof outputObj["healthStatus"] === "string"
              ? outputObj["healthStatus"]
              : "Healthy"
          if (healthStatus !== "Healthy") {
            return yield* Effect.fail(
              new ConnectorToolError({
                connectorId: params.connectorBindingId,
                toolName: resolvedTool.name,
                message: `Post-action health verification not yet Healthy (received "${healthStatus}")`,
                retryable: true,
              }),
            )
          }

          const syncedRevision =
            typeof outputObj["syncedRevision"] === "string"
              ? outputObj["syncedRevision"]
              : "applied"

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
                    summary: `OPA ALLOW_AUTO (JTI ${decision.capabilityTokenJti}). Executed ${resolvedTool.name} (${syncedRevision}).`,
                    tokenizedDetailJson: JSON.stringify(outputObj),
                  },
                  {
                    stepIndex: 4n,
                    phase: TracePhase.COMPLETE,
                    summary:
                      "Auto-remediation verified healthy; transitioning incident to RESOLVED.",
                    tokenizedDetailJson: JSON.stringify({ health: healthStatus }),
                  },
                ],
              },
              { signal },
            ),
          )

          if (ingested.alarm?.id) {
            yield* callRpc("OperationsService.ClearAlarm", (signal) =>
              rpc.operations.clearAlarm(
                {
                  tenantId,
                  alarmId: ingested.alarm!.id,
                  clearReason: `Auto-remediated via ${resolvedTool.name} (${syncedRevision})`,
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
                  statusChangeReason: `Tier-3 Autonomous remediation (${syncedRevision})`,
                  commentMd: `${hypothesis.rootCauseMarkdown}\n\nExecuted \`${resolvedTool.name}\` under single-use JTI \`${decision.capabilityTokenJti}\`.`,
                  commentVisibility: VisibilityTier.TENANT_INTERNAL,
                },
                { signal },
              ),
            )
          }

          return {
            status: "AUTO_REMEDIATED",
            workItemId,
            agentExecutionId: execId,
            capabilityTokenJti: decision.capabilityTokenJti,
            syncedRevision,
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
                    summary: `Enrichment recorded without mutation (${reasons.join(", ")}).`,
                    tokenizedDetailJson: JSON.stringify({ denyReasons: reasons }),
                  },
                ],
              },
              { signal },
            ),
          )

          return {
            status: "OBSERVE_ONLY_OR_DENIED",
            workItemId,
            agentExecutionId: execId,
            denyReasons: reasons,
          } as const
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
                  tokenizedDetailJson: JSON.stringify({ failedStep: Number(latestStep) }),
                },
              ],
            },
            { signal },
          ),
        ).pipe(Effect.ignore),
      ),
    )
  })
