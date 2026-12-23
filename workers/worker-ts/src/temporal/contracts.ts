/**
 * Pure Temporal Workflow & Activity Contracts (`M3-Q4`).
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

export interface IncidentTriageWorkflowInput {
  readonly tenantId: string
  readonly workItemId: string
  readonly alarmId: string
  readonly connectorBindingId: string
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

export interface IncidentTriageWorkflowOutput {
  readonly tenantId: string
  readonly workItemId: string
  readonly agentExecutionId: string
  readonly status:
    | "AUTO_REMEDIATED"
    | "QUORUM_APPROVED_AND_REMEDIATED"
    | "EDGE_REMEDIATED"
    | "EDGE_FAILED"
    | "APPROVAL_REJECTED_OR_EXPIRED"
    | "OBSERVE_ONLY_OR_DENIED"
    | "CANCELLED"
  readonly detail: string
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
}

export interface ServiceOrderWorkflowOutput {
  readonly tenantId: string
  readonly workItemId: string
  readonly status: "FULFILLED" | "ROLLED_BACK"
  readonly completedItemCodes: ReadonlyArray<string>
  readonly compensatedItemCodes: ReadonlyArray<string>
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
}

export interface ConnectorDiscoverySyncOutput {
  readonly tenantId: string
  readonly connectorBindingId: string
  readonly assertionsIngested: number
}

export interface TriageEvaluationActivityResult {
  readonly tenantId: string
  readonly agentExecutionId: string
  readonly connectorBindingId: string
  readonly executionPlane: "CONTROL_PLANE" | "EDGE_MTLS"
  readonly edgeZone: string
  readonly secretRefUri: string
  readonly rootCauseMarkdown: string
  readonly proposedMcpTool: string
  readonly proposedToolInputJson: string
  readonly expectedPreconditionRevision: string
  readonly gateOutcome: "ALLOW_AUTO" | "REQUIRE_HUMAN_APPROVAL" | "OBSERVE_ONLY_OR_DENIED"
  readonly actionCapabilityToken: string
  readonly capabilityTokenJti: string
  readonly approvalRequestId: string
  readonly denyReasons: ReadonlyArray<string>
}

export interface OpenMspTemporalActivities {
  prepareAndEvaluateTriageActivity(
    input: IncidentTriageWorkflowInput & {
      readonly workflowId: string
      readonly runId: string
    },
  ): Promise<TriageEvaluationActivityResult>

  executeControlPlaneRemediationActivity(input: {
    readonly tenantId: string
    readonly workItemId: string
    readonly alarmId: string
    readonly agentExecutionId: string
    readonly connectorBindingId: string
    readonly secretRefUri: string
    readonly mcpToolName: string
    readonly toolInputJson: string
    readonly actionCapabilityToken: string
    readonly capabilityTokenJti: string
    readonly approvalRequestId?: string
    readonly rootCauseMarkdown: string
  }): Promise<{ readonly tenantId: string; readonly syncedRevision: string }>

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
    readonly alarmId: string
    readonly agentExecutionId: string
    readonly rootCauseMarkdown: string
    readonly edgeSignal: EdgeCompletionSignalPayload
  }): Promise<{ readonly tenantId: string; readonly resolved: boolean }>

  recordApprovalRejectionActivity(input: {
    readonly tenantId: string
    readonly workItemId: string
    readonly agentExecutionId: string
    readonly approvalRequestId: string
    readonly reason: string
  }): Promise<{ readonly tenantId: string; readonly recorded: boolean }>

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

  fulfillServiceOrderItemActivity(
    input: ServiceOrderItemChildInput & { readonly childWorkflowId: string },
  ): Promise<ServiceOrderItemChildOutput>

  compensateServiceOrderItemActivity(input: {
    readonly tenantId: string
    readonly workItemId: string
    readonly connectorBindingId?: string
    readonly item: ServiceOrderItemSpec
    readonly reason: string
  }): Promise<{ readonly tenantId: string; readonly compensatedItemCode: string }>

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

  advanceOnCallEscalationStepActivity(input: {
    readonly tenantId: string
    readonly pageId: string
    readonly stepNumber: number
    readonly cycleIndex: number
    readonly exhausted: boolean
  }): Promise<{
    readonly tenantId: string
    readonly pageId: string
    readonly status: string
    readonly currentStep: number
    readonly alreadyTerminal: boolean
  }>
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
  readonly teamId: string
  readonly workItemId?: string
  readonly alarmId?: string
  readonly summary: string
  readonly repeatCycles: number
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
