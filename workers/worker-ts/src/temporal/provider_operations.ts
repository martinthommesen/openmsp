import {
  CapabilityVerifier,
  computeJcsSha256Hex,
  executeGatedMcpTool,
  makeRpcCapabilityVerifierLayer,
  verifyArgoApplicationConvergence,
  type ConnectorDefinition,
  type McpToolDefinition,
  type ToolExecutionContext,
} from "@openmsp/connector-sdk"
import { callRpc, newUuidV7, OpenMspRpc } from "@openmsp/rpc-contracts"
import { ApplicationFailure } from "@temporalio/common"
import { Effect, Layer, Option, Redacted, Schema } from "effect"

import {
  bindingKubernetesContext,
  extractEndpointFromBindingConfig,
  extractAuthModeFromBindingConfig,
  loadControlPlaneBinding,
} from "./bindings.js"
import type {
  SubmitProviderRemediationInput,
  SubmitProviderRemediationResult,
  VerifyRemediationConvergenceInput,
} from "./contracts.js"
import { isRecord } from "./properties.js"

type Tool = McpToolDefinition<any, any, any, any>

function invalidReceipt() {
  return ApplicationFailure.nonRetryable(
    "The provider receipt does not match the requested operation",
    "InvalidProviderReceipt",
  )
}

export function verifySubmission(input: VerifyRemediationConvergenceInput) {
  return Effect.try({
    try: () => {
      const { submission } = input
      if (
        submission.tenantId !== input.tenantId ||
        submission.agentExecutionId !== input.agentExecutionId ||
        submission.connectorBindingId !== input.connectorBindingId ||
        submission.mcpToolName !== input.mcpToolName ||
        !submission.operationId ||
        submission.inputDigest !== computeJcsSha256Hex(input.toolInputJson)
      )
        throw invalidReceipt()
      const request: unknown = JSON.parse(input.toolInputJson)
      if (!isRecord(request)) throw invalidReceipt()
      if (
        input.mcpToolName === "argocd.rollbackToRevision" &&
        (!submission.targetRevision ||
          submission.targetRevision !== request["target_revision"])
      )
        throw invalidReceipt()
      return request
    },
    catch: invalidReceipt,
  })
}

function describeSubmission(
  input: SubmitProviderRemediationInput,
  operationId: string,
  bindingVersion: string,
  request: Record<string, unknown>,
  output: Record<string, unknown>,
): SubmitProviderRemediationResult {
  const { tenantId, agentExecutionId, connectorBindingId, mcpToolName } = input
  const base = {
    tenantId,
    agentExecutionId,
    connectorBindingId,
    mcpToolName,
    operationId,
    bindingVersion,
    inputDigest: computeJcsSha256Hex(request),
    providerOutputJson: JSON.stringify(output),
  }
  if (output["outcome"] === "FAILED") {
    return {
      ...base,
      outcome: "FAILED",
      failureReason:
        typeof output["reason"] === "string"
          ? output["reason"]
          : "Provider submission failed",
    }
  }
  if (
    output["awaitingExternalMerge"] === true ||
    output["outcome"] === "CHANGE_SUBMITTED" ||
    mcpToolName === "catalog.createRollbackPullRequest" ||
    mcpToolName === "catalog.createRevertMergeRequest"
  ) {
    const url = output["pullRequestUrl"] ?? output["webUrl"]
    const number = output["pullRequestNumber"] ?? output["mergeRequestIid"]
    return {
      ...base,
      outcome: "CHANGE_SUBMITTED",
      awaitingExternalMerge: true,
      ...(typeof url === "string" ? { pullRequestUrl: url } : {}),
      ...(typeof number === "number" ? { pullRequestNumber: number } : {}),
    }
  }
  const submitted = { ...base, outcome: "SUBMITTED" as const }
  if (mcpToolName === "argocd.rollbackToRevision") {
    const revision = request["target_revision"]
    if (
      typeof revision !== "string" ||
      !revision ||
      output["targetRevision"] !== revision ||
      output["application"] !== request["application"]
    )
      throw invalidReceipt()
    return { ...submitted, targetRevision: revision }
  }
  if (
    mcpToolName === "k8s.rolloutRestart" ||
    mcpToolName === "k8s.rolloutUndo" ||
    mcpToolName === "k8s.scaleWorkload"
  ) {
    const targetGeneration = output["targetGeneration"]
    const undo = mcpToolName === "k8s.rolloutUndo"
    if (
      typeof targetGeneration !== "number" ||
      !Number.isSafeInteger(targetGeneration) ||
      targetGeneration < 1 ||
      output["namespace"] !== request["namespace"] ||
      (undo
        ? output["deploymentName"] !== request["deployment_name"]
        : output["name"] !== request["name"] ||
          output["kind"] !== request["kind"]) ||
      (mcpToolName === "k8s.scaleWorkload" &&
        output["newReplicas"] !== request["target_replicas"])
    )
      throw invalidReceipt()
    return { ...submitted, targetGeneration }
  }
  return submitted
}

// A missing receipt is ambiguous. Require evidence of this exact operation,
// including when the application happens to be healthy at the requested SHA.
function reconcileSubmission(
  ctx: ToolExecutionContext,
  tool: Tool,
  request: Record<string, unknown>,
  operationId: string,
) {
  return Effect.gen(function* () {
    if (tool.name === "argocd.rollbackToRevision") {
      const application = String(request["application"] ?? "")
      const targetRevision = String(request["target_revision"] ?? "")
      const result = yield* Effect.scoped(
        verifyArgoApplicationConvergence(ctx, {
          targetSidUri: String(request["target_sid_uri"] ?? ""),
          application,
          expectedRevision: targetRevision,
          ...(typeof request["endpoint_url"] === "string"
            ? { endpointUrl: request["endpoint_url"] }
            : {}),
        }),
      )
      if (result.observedOperationId === operationId) {
        return {
          application,
          targetRevision,
          syncedRevision: result.observedRevision,
          observedRevision: result.observedRevision,
          syncStatus: result.syncStatus,
          healthStatus: result.healthStatus,
          converged: false,
          outcome: "SUBMITTED" as const,
          providerOperationId: operationId,
        }
      }
    }
    return yield* Effect.fail(
      ApplicationFailure.nonRetryable(
        "Cannot confirm provider operation " +
          operationId +
          " for " +
          tool.name +
          ". Inspect the provider before authorizing another change.",
        "AmbiguousProviderSubmission",
      ),
    )
  })
}

export function submitRemediation(
  input: SubmitProviderRemediationInput,
  tool: Tool,
  registry: ReadonlyArray<ConnectorDefinition<any, any>>,
  capability: Effect.Effect<string, Error>,
) {
  return Effect.gen(function* () {
    const rpc = yield* OpenMspRpc
    const binding = yield* loadControlPlaneBinding(input, registry)
    if (binding.version.toString() !== input.connectorBindingVersion) {
      return yield* Effect.fail(
        ApplicationFailure.nonRetryable(
          "The connector changed after evaluation. Review the provider before creating a new request.",
          "StaleRemediationBinding",
        ),
      )
    }
    const configuredEndpointUrl = extractEndpointFromBindingConfig(
      binding.configPayloadJson,
    )
    const authMode = extractAuthModeFromBindingConfig(binding.configPayloadJson)
    const request = yield* Effect.try({
      try: () => {
        const raw: unknown = JSON.parse(input.toolInputJson)
        if (!isRecord(raw)) throw new Error("Expected a JSON object")
        return raw
      },
      catch: () =>
        ApplicationFailure.nonRetryable(
          "Malformed provider input",
          "InvalidToolInputJson",
        ),
    })
    const { tenantId, agentExecutionId, connectorBindingId } = input
    const attemptId = newUuidV7()
    const operation = yield* callRpc(
      "IntelligenceService.ReserveProviderOperation",
      (signal) =>
        rpc.intelligence.reserveProviderOperation(
          {
            tenantId,
            agentExecutionId,
            connectorBindingId,
            workItemId: input.workItemId,
            operationName: tool.name,
            inputJson: input.toolInputJson,
            connectorBindingVersion: binding.version,
            attemptId,
            capabilityTokenJti: input.capabilityTokenJti,
            approvalRequestId: input.approvalRequestId ?? "",
            expectedPreconditionRevision:
              input.expectedPreconditionRevision ?? "",
          },
          { signal },
        ),
    )
    const { operationId, providerOutputJson } = operation
    if (!operationId || (operation.acquired && providerOutputJson))
      return yield* Effect.fail(invalidReceipt())
    const ctx: ToolExecutionContext = {
      tenantId,
      agentExecutionId,
      connectorBindingId,
      executionPlane: "CONTROL_PLANE",
      secretRefUri: binding.secretRefUri,
      ...bindingKubernetesContext(binding),
      ...(configuredEndpointUrl ? { configuredEndpointUrl } : {}),
      ...(authMode ? { authMode } : {}),
      idempotencyKey: operationId,
      ...(input.expectedPreconditionRevision
        ? { expectedPreconditionRevision: input.expectedPreconditionRevision }
        : {}),
    }

    let raw: unknown
    if (providerOutputJson) {
      raw = yield* Effect.try({
        try: () => JSON.parse(providerOutputJson) as unknown,
        catch: invalidReceipt,
      })
    } else if (!operation.acquired) {
      raw = yield* reconcileSubmission(ctx, tool, request, operationId)
    } else {
      const token = yield* capability
      const ambient = yield* Effect.serviceOption(CapabilityVerifier)
      const verifier = Option.isSome(ambient)
        ? Layer.succeed(CapabilityVerifier, ambient.value)
        : Layer.provide(
            makeRpcCapabilityVerifierLayer,
            Layer.succeed(OpenMspRpc, rpc),
          )
      raw = yield* executeGatedMcpTool(
        tool,
        { ...ctx, actionCapabilityToken: Redacted.make(token) },
        request,
      ).pipe(Effect.provide(verifier))
    }
    const output: unknown = yield* Schema.validate(tool.outputSchema)(raw).pipe(
      Effect.mapError(invalidReceipt),
    )
    if (!isRecord(output)) return yield* Effect.fail(invalidReceipt())
    const submission = yield* Effect.try({
      try: () =>
        describeSubmission(
          input,
          operationId,
          binding.version.toString(),
          request,
          output,
        ),
      catch: invalidReceipt,
    })
    if (!providerOutputJson) {
      yield* callRpc("IntelligenceService.RecordProviderOutcome", (signal) =>
        rpc.intelligence.recordProviderOutcome(
          {
            tenantId,
            agentExecutionId,
            operationId,
            providerOutputJson: submission.providerOutputJson,
          },
          { signal },
        ),
      )
    }
    return submission
  })
}
