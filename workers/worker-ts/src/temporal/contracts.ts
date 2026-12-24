/**
 * Pure Temporal Workflow & Activity Contracts (`M3-Q4` + `v1.0.1` GA Hardening).
 * IMPORTANT: This module runs inside Temporal's deterministic V8 Workflow Isolate AND
 * Node.js Activity workers — it MUST NOT import `node:*` or `effect` runtime I/O modules.
 */

export const TASK_QUEUE_TRIAGE = "openmsp.core.triage"
export const TASK_QUEUE_CATALOG = "openmsp.core.catalog"
export const TASK_QUEUE_DISCOVERY = "openmsp.connectors.cloud"

export const SIGNAL_APPROVAL_DECIDED = "openmsp.approval.decided"
export const SIGNAL_EDGE_COMPLETED = "openmsp.edge.completed"
export const SIGNAL_ALARM_CORRELATED = "openmsp.alarm.correlated"
export const SIGNAL_ONCALL_ACK = "openmsp.oncall.ack"

export const DEFAULT_TOPOLOGY_REFRESH_INTERVAL_SECONDS = 600
export const MAX_TOPOLOGY_REFRESH_INTERVAL_SECONDS = 840
export const MIN_TOPOLOGY_REFRESH_INTERVAL_SECONDS = 30
export const DEFAULT_ONCALL_FINAL_STEP_TIMEOUT_SECONDS = 300

export interface IncidentTriageWorkflowInput {
  readonly tenantId: string
  readonly workItemId: string
  readonly alarmId: string
  /**
   * Remediation connector binding ID if explicitly pinned.
   * Empty or observability provenance bindings are separated from remediation routing (`K05`).
   */
  readonly connectorBindingId: string
  /**
   * Alert-source observability connector binding ID preserved strictly for provenance (`K05`).
   */
  readonly sourceConnectorBindingId?: string
  readonly affectedResourceUri: string
  readonly probableCause: string
  readonly specificProblem: string
  readonly severity: string
  readonly taintedUntrustedInput: boolean
}

export interface ApprovalDecisionSignalPayload {
  readonly tenantId: string
  readonly approvalRequestId: string
  readonly agentExecutionId: string
  readonly workItemId: string
  readonly approved: boolean
  readonly approvedPayloadJson: string
  readonly approvedPayloadJcsSha256: string
  readonly actionCapabilityToken?: string
  readonly capabilityTokenJti?: string
  readonly dispatchedEdgeTaskId?: string
  readonly decisionReason?: string
}

export interface EdgeCompletionSignalPayload {
  readonly tenantId: string
  readonly agentExecutionId: string
  readonly edgeZone: string
  readonly rawTaskTokenId: string
  readonly mcpToolName: string
  readonly succeeded: boolean
  readonly status: string
  readonly outputSummary?: string
  readonly errorMessage?: string
}

export type IncidentTriageWorkflowStatus =
  | "AUTO_REMEDIATED"
  | "QUORUM_APPROVED_AND_REMEDIATED"
  | "EDGE_REMEDIATED"
  | "WAITING_CHANGE"
  | "REMEDIATION_FAILED"
  | "EDGE_FAILED"
  | "OBSERVED_NO_ACTION"
  | "OBSERVE_ONLY_UNCONFIGURED"
  | "OBSERVE_ONLY_OR_DENIED"
  | "APPROVAL_REJECTED"
  | "APPROVAL_EXPIRED"
  | "CANCELLED"

export interface IncidentTriageWorkflowOutput {
  readonly tenantId: string
  readonly workItemId: string
  readonly agentExecutionId: string
  readonly status: IncidentTriageWorkflowStatus
  readonly detail: string
}

export type NormalizedOrderItemAction = "add" | "modify" | "delete" | "noChange"

export type ServiceOrderProvisionerKind =
  | "kubernetes"
  | "gitops"
  | "webhook"
  | "inventory_ledger"

export interface ServiceOrderPriorSnapshot {
  readonly existed: boolean
  readonly sidUri: string
  readonly sidLayer: number
  readonly subtype: string
  readonly displayName: string
  readonly propertiesJson: string
  readonly providerStateJson?: string
}

export interface ServiceOrderItemSpec {
  readonly itemCode: string
  readonly orderAction: string
  readonly blueprintId: string
  readonly targetCfsUri: string
  readonly serviceCharacteristicsJson: string
  readonly reliesOnItemCodes?: ReadonlyArray<string>
}

export interface ServiceOrderWorkflowInput {
  readonly tenantId: string
  readonly workItemId: string
  readonly title: string
  readonly blueprintId?: string
  readonly targetResourceUri?: string
  readonly connectorBindingId?: string
  readonly items: ReadonlyArray<ServiceOrderItemSpec>
}

export interface ServiceOrderItemChildInput {
  readonly tenantId: string
  readonly workItemId: string
  readonly parentWorkflowId: string
  readonly connectorBindingId?: string
  readonly item: ServiceOrderItemSpec
}

export interface ServiceOrderItemChildOutput {
  readonly tenantId: string
  readonly itemCode: string
  readonly childWorkflowId: string
  readonly provisionedResourceUri: string
  readonly normalizedAction: NormalizedOrderItemAction
  readonly provisionerKind: ServiceOrderProvisionerKind
  readonly priorSnapshot?: ServiceOrderPriorSnapshot
  readonly providerReference?: string
  readonly mutated: boolean
}

export interface ServiceOrderWorkflowOutput {
  readonly tenantId: string
  readonly workItemId: string
  readonly status: "FULFILLED" | "ROLLED_BACK" | "COMPENSATION_FAILED"
  readonly completedItemCodes: ReadonlyArray<string>
  readonly compensatedItemCodes: ReadonlyArray<string>
  readonly failedCompensationItemCodes?: ReadonlyArray<string>
  readonly failureReason?: string
}

export interface ConnectorDiscoverySyncInput {
  readonly tenantId: string
  readonly connectorBindingId: string
  readonly connectorType: string
  readonly executionPlane: string
  readonly edgeZone?: string
  readonly secretRefUri?: string
  readonly configPayloadJson?: string
  readonly workflowId?: string
  readonly runId?: string
}

export interface ConnectorDiscoverySyncOutput {
  readonly tenantId: string
  readonly connectorBindingId: string
  readonly assertionsIngested: number
  readonly submittedCount?: number
  readonly agentExecutionId?: string
}

export interface TopologyDiscoveryRefreshInput extends ConnectorDiscoverySyncInput {
  /**
   * Recurring refresh interval in seconds; strictly clamped to `[30, 840]` (`< 900s` heartbeat TTL, `K13`).
   * Defaults to `600` seconds.
   */
  readonly refreshIntervalSeconds?: number
  /**
   * Optional maximum iteration count (used in bounded tests; omit or `0` for continuous refresh).
   */
  readonly maxIterations?: number
  /**
   * Cumulative iteration counter propagated across `continueAsNew`.
   */
  readonly iteration?: number
  /**
   * How many iterations to execute before calling `continueAsNew` (default `1` to keep history bounded).
   */
  readonly continueAsNewEveryIterations?: number
}

export interface TopologyDiscoveryRefreshOutput {
  readonly tenantId: string
  readonly connectorBindingId: string
  readonly completedIterations: number
  readonly lastAssertionsIngested: number
  readonly stoppedReason: "MAX_ITERATIONS_REACHED" | "CANCELLED"
}

export interface TriageEvaluationActivityResult {
  readonly tenantId: string
  readonly agentExecutionId: string
  /**
   * Authoritative remediation connector binding ID resolved by `(tenantId, targetResourceUri, proposedToolName)` (`K05`).
   */
  readonly connectorBindingId: string
  /**
   * Alert-source observability connector binding ID preserved strictly for provenance (`K05`).
   */
  readonly sourceConnectorBindingId?: string
  readonly executionPlane: "CONTROL_PLANE" | "EDGE_MTLS"
  readonly edgeZone: string
  readonly secretRefUri: string
  readonly rootCauseMarkdown: string
  readonly proposedMcpTool: string
  readonly proposedToolInputJson: string
  readonly expectedPreconditionRevision: string
  readonly gateOutcome:
    | "ALLOW_AUTO"
    | "REQUIRE_HUMAN_APPROVAL"
    | "OBSERVED_NO_ACTION"
    | "OBSERVE_ONLY_UNCONFIGURED"
    | "OBSERVE_ONLY_OR_DENIED"
  readonly actionCapabilityToken: string
  readonly capabilityTokenJti: string
  readonly approvalRequestId: string
  readonly denyReasons: ReadonlyArray<string>
}

export interface SubmitProviderRemediationInput {
  readonly tenantId: string
  readonly workItemId: string
  readonly agentExecutionId: string
  readonly connectorBindingId: string
  readonly secretRefUri: string
  readonly mcpToolName: string
  readonly toolInputJson: string
  readonly actionCapabilityToken: string
  readonly capabilityTokenJti: string
  readonly approvalRequestId?: string
  readonly expectedPreconditionRevision?: string
}

export interface SubmitProviderRemediationResult {
  readonly tenantId: string
  readonly agentExecutionId: string
  readonly connectorBindingId: string
  readonly mcpToolName: string
  readonly outcome: "SUBMITTED" | "CHANGE_SUBMITTED" | "FAILED"
  readonly providerReceipt: string
  readonly providerOutputJson: string
  readonly syncedRevision?: string
  readonly targetRevision?: string
  readonly targetGeneration?: number
  readonly namespace?: string
  readonly workloadKind?: "Deployment" | "StatefulSet" | "DaemonSet"
  readonly workloadName?: string
  readonly expectedReplicas?: number
  readonly deletedPodName?: string
  readonly deletedPodUid?: string
  readonly controllerOwnerKind?: "ReplicaSet" | "StatefulSet" | "DaemonSet"
  readonly controllerOwnerName?: string
  readonly pullRequestUrl?: string
  readonly pullRequestNumber?: number
  readonly awaitingExternalMerge?: boolean
  readonly failureReason?: string
}

export interface VerifyRemediationConvergenceInput {
  readonly tenantId: string
  readonly workItemId: string
  readonly agentExecutionId: string
  readonly connectorBindingId: string
  readonly secretRefUri: string
  readonly mcpToolName: string
  readonly toolInputJson: string
  readonly submission: SubmitProviderRemediationResult
  readonly correlatedAlarmIds: ReadonlyArray<string>
}

export interface VerifyRemediationConvergenceResult {
  readonly tenantId: string
  readonly agentExecutionId: string
  readonly converged: boolean
  readonly outcome: "CONVERGED" | "WAITING_CHANGE" | "DEGRADED" | "FAILED"
  readonly verifiedRevision: string
  readonly summary: string
  readonly detailJson: string
  readonly recoverableAlarmIds: ReadonlyArray<string>
}

export interface FinalizeRemediationOutcomeInput {
  readonly tenantId: string
  readonly workItemId: string
  readonly correlatedAlarmIds: ReadonlyArray<string>
  readonly agentExecutionId: string
  readonly mcpToolName: string
  readonly capabilityTokenJti?: string
  readonly rootCauseMarkdown: string
  readonly outcome: "CONVERGED" | "WAITING_CHANGE" | "FAILED"
  readonly verifiedRevision?: string
  readonly pullRequestUrl?: string
  readonly summary: string
  readonly detailJson?: string
  readonly executionPlane?: "CONTROL_PLANE" | "EDGE_MTLS"
  readonly edgeZone?: string
}

export interface FinalizeRemediationOutcomeResult {
  readonly tenantId: string
  readonly outcome: "RESOLVED" | "WAITING_CHANGE" | "FAILED"
  readonly resolved: boolean
  readonly clearedAlarmIds: ReadonlyArray<string>
}

export interface PinnedOnCallTarget {
  readonly targetKind: string
  readonly targetId: string
}

export interface AdvanceOnCallEscalationStepInput {
  readonly tenantId: string
  readonly pageId: string
  readonly stepNumber: number
  readonly cycleIndex: number
  readonly operationId: string
  readonly exhausted: boolean
  readonly pinnedPolicyVersion?: number
  readonly pinnedTarget?: PinnedOnCallTarget
}

export interface AdvanceOnCallEscalationStepResult {
  readonly tenantId: string
  readonly pageId: string
  readonly operationId: string
  readonly status: string
  readonly deliveryStatus?: string
  readonly currentStep: number
  readonly currentCycle?: number
  readonly alreadyTerminal: boolean
  readonly deduplicated?: boolean
}

export interface OpenMspTemporalActivities {
  prepareAndEvaluateTriageActivity(
    input: IncidentTriageWorkflowInput & {
      readonly workflowId: string
      readonly runId: string
    },
  ): Promise<TriageEvaluationActivityResult>

  /**
   * Phase 1 (`K04`, `K23`): Checks/persists provider submission receipt, redeems capability token,
   * executes the external mutation exactly once, and returns explicit submission receipt metadata.
   */
  submitProviderRemediationActivity(
    input: SubmitProviderRemediationInput,
  ): Promise<SubmitProviderRemediationResult>

  /**
   * Phase 2 (`K01`, `K22`, `K23`, `K10`): Strictly read-only retryable convergence check verifying
   * ArgoCD Synced+Healthy at target revision or Kubernetes rollout/replacement readiness.
   */
  verifyRemediationConvergenceActivity(
    input: VerifyRemediationConvergenceInput,
  ): Promise<VerifyRemediationConvergenceResult>

  /**
   * Phase 3 (`K01`, `K10`, `K15`): Transitions WorkItem to `WAITING_CHANGE` (for PR/MR) or clears
   * ALL correlated alarms + resolves WorkItem (`RESOLVED`) before emitting terminal `COMPLETE` trace.
   */
  finalizeRemediationOutcomeActivity(
    input: FinalizeRemediationOutcomeInput,
  ): Promise<FinalizeRemediationOutcomeResult>

  enqueueAutoEdgeRemediationActivity(input: {
    readonly tenantId: string
    readonly agentExecutionId: string
    readonly edgeZone: string
    readonly connectorBindingId: string
    readonly secretRefUri: string
    readonly mcpToolName: string
    readonly toolInputJson: string
    readonly actionCapabilityToken: string
    readonly capabilityTokenJti: string
    readonly expectedPreconditionRevision: string
  }): Promise<{ readonly tenantId: string; readonly edgeTaskId: string }>

  finalizeEdgeRemediationActivity(input: {
    readonly tenantId: string
    readonly workItemId: string
    readonly alarmId?: string
    readonly correlatedAlarmIds?: ReadonlyArray<string>
    readonly agentExecutionId: string
    readonly rootCauseMarkdown: string
    readonly edgeSignal: EdgeCompletionSignalPayload
  }): Promise<FinalizeRemediationOutcomeResult>

  recordApprovalRejectionActivity(input: {
    readonly tenantId: string
    readonly workItemId: string
    readonly agentExecutionId: string
    readonly approvalRequestId: string
    readonly outcome?: "APPROVAL_REJECTED" | "APPROVAL_EXPIRED"
    readonly reason: string
  }): Promise<{
    readonly tenantId: string
    readonly recorded: boolean
    readonly outcome: "APPROVAL_REJECTED" | "APPROVAL_EXPIRED"
  }>

  cleanupCancelledExecutionActivity(input: {
    readonly tenantId: string
    readonly workItemId: string
    readonly agentExecutionId: string
    readonly reason: string
  }): Promise<{ readonly tenantId: string; readonly cancelled: boolean }>

  transitionServiceOrderStateActivity(input: {
    readonly tenantId: string
    readonly workItemId: string
    readonly targetState: string
    readonly reason: string
    readonly commentMd: string
    readonly idempotencyKey?: string
  }): Promise<{ readonly tenantId: string; readonly state: string }>

  transitionServiceOrderItemStateActivity(input: {
    readonly tenantId: string
    readonly workItemId: string
    readonly itemCode: string
    readonly targetItemState: string
    readonly provisionedTargetCfsUri?: string
    readonly idempotencyKey?: string
  }): Promise<{
    readonly tenantId: string
    readonly itemCode: string
    readonly state: string
  }>

  fulfillServiceOrderItemActivity(
    input: ServiceOrderItemChildInput & { readonly childWorkflowId: string },
  ): Promise<ServiceOrderItemChildOutput>

  compensateServiceOrderItemActivity(input: {
    readonly tenantId: string
    readonly workItemId: string
    readonly connectorBindingId?: string
    readonly item: ServiceOrderItemSpec
    readonly priorSnapshot?: ServiceOrderPriorSnapshot
    readonly reconcileInFlight?: boolean
    readonly reason: string
  }): Promise<{
    readonly tenantId: string
    readonly compensatedItemCode: string
    readonly skippedNoChange?: boolean
  }>

  runConnectorTopologyDiscoveryActivity(
    input: ConnectorDiscoverySyncInput,
  ): Promise<ConnectorDiscoverySyncOutput>

  enqueueEdgeTopologyDiscoveryActivity(
    input: ConnectorDiscoverySyncInput & {
      readonly workflowId: string
      readonly runId: string
    },
  ): Promise<{
    readonly tenantId: string
    readonly agentExecutionId: string
    readonly edgeTaskId: string
    readonly edgeZone: string
  }>

  advanceOnCallEscalationStepActivity(
    input: AdvanceOnCallEscalationStepInput,
  ): Promise<AdvanceOnCallEscalationStepResult>
}

export interface OnCallStepSpec {
  readonly stepNumber: number
  readonly delaySeconds: number
  readonly targetKind: string
  readonly targetId: string
}

export interface OnCallEscalationWorkflowInput {
  readonly tenantId: string
  readonly pageId: string
  readonly escalationPolicyId: string
  readonly pinnedPolicyVersion?: number
  readonly teamId: string
  readonly workItemId?: string
  readonly alarmId?: string
  readonly summary: string
  readonly repeatCycles: number
  /**
   * Wait window (in seconds) after the final step of a cycle before starting the next cycle
   * or marking the page `EXHAUSTED` (`K28`, matches `EscalationPolicy.final_step_timeout_seconds`).
   * Defaults to `300` seconds.
   */
  readonly finalStepTimeoutSeconds?: number
  readonly steps: ReadonlyArray<OnCallStepSpec>
}

export interface OnCallAckSignalPayload {
  readonly tenantId: string
  readonly pageId: string
  readonly acknowledgedByPseudonymId: string
  readonly resolved: boolean
  readonly note?: string
}

export interface OnCallEscalationWorkflowOutput {
  readonly tenantId: string
  readonly pageId: string
  readonly finalStatus: "ACKNOWLEDGED" | "RESOLVED" | "EXHAUSTED"
  readonly finalStep: number
}

/**
 * Pure deterministic Kahn topological wave planner over `ServiceOrderItemSpec.reliesOnItemCodes` (`M3-Q4`).
 * Detects unknown item references and dependency cycles before any provisioning side effects run.
 */
export const planServiceOrderTopologicalWaves = (
  items: ReadonlyArray<ServiceOrderItemSpec>,
): ReadonlyArray<ReadonlyArray<ServiceOrderItemSpec>> => {
  if (items.length === 0) {
    return []
  }

  const byCode = new Map<string, ServiceOrderItemSpec>()
  for (const item of items) {
    const code = item.itemCode.trim()
    if (!code) {
      throw new Error("Service order item is missing itemCode")
    }
    if (byCode.has(code)) {
      throw new Error(`Duplicate service order itemCode "${code}"`)
    }
    byCode.set(code, item)
  }

  const inDegree = new Map<string, number>()
  const dependents = new Map<string, Array<string>>()
  for (const [code, item] of byCode.entries()) {
    const deps = (item.reliesOnItemCodes ?? [])
      .map((d) => d.trim())
      .filter((d) => d.length > 0)
    const uniqueDeps = Array.from(new Set(deps))
    for (const dep of uniqueDeps) {
      if (!byCode.has(dep)) {
        throw new Error(
          `Service order item "${code}" relies on unknown itemCode "${dep}"`,
        )
      }
      if (dep === code) {
        throw new Error(`Service order item "${code}" cannot depend on itself`)
      }
      const list = dependents.get(dep) ?? []
      list.push(code)
      dependents.set(dep, list)
    }
    inDegree.set(code, uniqueDeps.length)
  }

  const waves: Array<ReadonlyArray<ServiceOrderItemSpec>> = []
  let visited = 0

  while (visited < byCode.size) {
    const readyCodes = Array.from(inDegree.entries())
      .filter(([, deg]) => deg === 0)
      .map(([code]) => code)
      .sort()

    if (readyCodes.length === 0) {
      throw new Error("Cycle detected in service order item reliesOnItemCodes DAG")
    }

    const waveItems: Array<ServiceOrderItemSpec> = []
    for (const code of readyCodes) {
      inDegree.delete(code)
      visited += 1
      waveItems.push(byCode.get(code)!)
    }
    for (const code of readyCodes) {
      for (const childCode of dependents.get(code) ?? []) {
        const current = inDegree.get(childCode)
        if (current !== undefined) {
          inDegree.set(childCode, current - 1)
        }
      }
    }
    waves.push(waveItems)
  }

  return waves
}
