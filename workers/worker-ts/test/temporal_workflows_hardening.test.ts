import { readFileSync } from "node:fs"
import { DEMO_IDS } from "@openmsp/rpc-contracts"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type {
  OnCallEscalationWorkflowInput,
  OpenMspTemporalActivities,
  ServiceOrderItemChildInput,
} from "../src/temporal/contracts.js"

const onCallFixture = (): OnCallEscalationWorkflowInput =>
  JSON.parse(
    readFileSync(
      new URL(
        "../../../internal/server/testdata/oncall-dispatch.json",
        import.meta.url,
      ),
      "utf8",
    ),
  )

const mockActivities: Record<string, ReturnType<typeof vi.fn>> = {
  prepareAndEvaluateTriageActivity: vi.fn(),
  submitProviderRemediationActivity: vi.fn(),
  verifyRemediationConvergenceActivity: vi.fn(),
  finalizeRemediationOutcomeActivity: vi.fn(),
  enqueueAutoEdgeRemediationActivity: vi.fn(),
  recordApprovalRejectionActivity: vi.fn(),
  cleanupCancelledExecutionActivity: vi.fn(),
  transitionServiceOrderStateActivity: vi.fn(),
  transitionServiceOrderItemStateActivity: vi.fn(),
  fulfillServiceOrderItemActivity: vi.fn(),
  compensateServiceOrderItemActivity: vi.fn(),
  loadDiscoveryBindingActivity: vi.fn(),
  runConnectorTopologyDiscoveryActivity: vi.fn(),
  enqueueEdgeTopologyDiscoveryActivity: vi.fn(),
  advanceOnCallEscalationStepActivity: vi.fn(),
}

let signalHandlers = new Map<string, (payload: unknown) => void>()
let nextConditionResult = true
let currentWorkflowId = `wf-order-${DEMO_IDS.tenantFjordBank}-wi-1`
let simulatedElapsedMs = 0
let continueAsNewCalls: Array<unknown> = []

class MockCancellationError extends Error {
  readonly isMockCancellation = true
  constructor(message = "Cancelled") {
    super(message)
    this.name = "CancelledFailure"
  }
}

vi.mock("@temporalio/workflow", () => {
  class MockApplicationFailure extends Error {
    readonly type: string
    readonly nonRetryable: boolean
    constructor(message: string, type: string, nonRetryable: boolean) {
      super(message)
      this.type = type
      this.nonRetryable = nonRetryable
    }
    static nonRetryable(message: string, type = "ApplicationFailure") {
      return new MockApplicationFailure(message, type, true)
    }
  }

  class MockCancellationScope {
    cancelled = false
    cancel() {
      this.cancelled = true
    }
    async run<T>(fn: () => Promise<T>): Promise<T> {
      return await fn()
    }
    static async nonCancellable<T>(fn: () => Promise<T>): Promise<T> {
      return await fn()
    }
  }

  return {
    ApplicationFailure: MockApplicationFailure,
    log: { warn: vi.fn() },
    CancellationScope: MockCancellationScope,
    proxyActivities: () => mockActivities as unknown as OpenMspTemporalActivities,
    defineSignal: (name: string) => name,
    setHandler: (sigName: string, handler: (payload: unknown) => void) => {
      signalHandlers.set(sigName, handler)
    },
    condition: async (pred: () => boolean, timeout?: number | string) => {
      if (pred()) {
        return true
      }
      if (!nextConditionResult) {
        if (typeof timeout === "number" && Number.isFinite(timeout)) {
          simulatedElapsedMs += timeout
        }
        return false
      }
      return pred()
    },
    continueAsNew: async (...args: Array<unknown>) => {
      continueAsNewCalls.push(args[0])
    },
    isCancellation: (err: unknown) =>
      err instanceof MockCancellationError ||
      (typeof err === "object" &&
        err !== null &&
        "isMockCancellation" in err &&
        (err as { isMockCancellation?: unknown }).isMockCancellation === true),
    workflowInfo: () => ({
      workflowId: currentWorkflowId,
      runId: "run-unit-1",
    }),
    executeChild: async (
      childFn: (arg: ServiceOrderItemChildInput) => Promise<unknown>,
      opts: { workflowId: string; args: [ServiceOrderItemChildInput] },
    ) => {
      const saved = currentWorkflowId
      currentWorkflowId = opts.workflowId
      try {
        return await childFn(opts.args[0])
      } finally {
        currentWorkflowId = saved
      }
    },
  }
})

describe("v1.0.1 Hardened Temporal Workflows: 3-Phase Remediation, Saga K03/K11, K09 Statuses, K13 Refresh & K25-K28 Escalation", () => {
  beforeEach(() => {
    signalHandlers = new Map()
    nextConditionResult = true
    currentWorkflowId = `wf-order-${DEMO_IDS.tenantFjordBank}-wi-1`
    simulatedElapsedMs = 0
    continueAsNewCalls = []
    for (const fn of Object.values(mockActivities)) {
      fn.mockReset()
    }
  })

  it("rolls back completed same-wave siblings in reverse order and skips noChange items (C-06, K03)", async () => {
    const { serviceOrderFulfillmentWorkflow } = await import(
      "../src/temporal/workflows.js"
    )

    mockActivities["transitionServiceOrderStateActivity"]!.mockResolvedValue({
      tenantId: DEMO_IDS.tenantFjordBank,
      state: "OK",
    })
    // Wave 1: vpc-net (add) & audit-check (noChange) succeed
    // Wave 2: pg-primary (modify) succeeds, while sibling redis-cache fails in the SAME parallel wave!
    mockActivities["fulfillServiceOrderItemActivity"]!.mockImplementation(
      async (input: ServiceOrderItemChildInput & { childWorkflowId: string }) => {
        if (input.item.itemCode === "redis-cache") {
          throw new Error("Redis cluster quota exceeded in wave 2")
        }
        const isNoChange = input.item.orderAction === "noChange"
        return {
          tenantId: input.tenantId,
          itemCode: input.item.itemCode,
          childWorkflowId: input.childWorkflowId,
          provisionedResourceUri: input.item.targetCfsUri,
          normalizedAction: isNoChange ? "noChange" : input.item.orderAction.toLowerCase(),
          provisionerKind: "inventory_ledger",
          mutated: !isNoChange,
          priorSnapshot: {
            existed: input.item.orderAction !== "ADD",
            sidUri: input.item.targetCfsUri,
            sidLayer: 1,
            subtype: "ProvisionedServiceOrderItem",
            displayName: input.item.itemCode,
            propertiesJson: JSON.stringify({ tier: "gold" }),
          },
        }
      },
    )

    const compensatedOrder: Array<string> = []
    mockActivities["compensateServiceOrderItemActivity"]!.mockImplementation(
      async (input: { item: { itemCode: string } }) => {
        compensatedOrder.push(input.item.itemCode)
        return {
          tenantId: DEMO_IDS.tenantFjordBank,
          compensatedItemCode: input.item.itemCode,
        }
      },
    )

    const out = await serviceOrderFulfillmentWorkflow({
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: DEMO_IDS.workItemFjordBank1042,
      title: "Provision Checkout Stack",
      items: [
        {
          itemCode: "vpc-net",
          orderAction: "ADD",
          blueprintId: "bp-vpc",
          targetCfsUri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:vpc`,
          serviceCharacteristicsJson: "{}",
          reliesOnItemCodes: [],
        },
        {
          itemCode: "audit-check",
          orderAction: "noChange",
          blueprintId: "bp-audit",
          targetCfsUri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:audit`,
          serviceCharacteristicsJson: "{}",
          reliesOnItemCodes: [],
        },
        {
          itemCode: "pg-primary",
          orderAction: "modify",
          blueprintId: "bp-pg",
          targetCfsUri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:pg`,
          serviceCharacteristicsJson: "{}",
          reliesOnItemCodes: ["vpc-net"],
        },
        {
          itemCode: "redis-cache",
          orderAction: "ADD",
          blueprintId: "bp-redis",
          targetCfsUri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:redis`,
          serviceCharacteristicsJson: "{}",
          reliesOnItemCodes: ["vpc-net"],
        },
      ],
    })

    expect(out.status).toBe("ROLLED_BACK")
    expect(out.completedItemCodes).toEqual(["audit-check", "vpc-net", "pg-primary"])
    // `noChange` item `audit-check` MUST NOT be compensated; mutated items roll back in reverse order!
    expect(compensatedOrder).toEqual(["pg-primary", "vpc-net"])
    expect(out.compensatedItemCodes).toEqual(["pg-primary", "vpc-net"])
  })

  it("transitions item & parent order to COMPENSATION_FAILED (never CANCELLED / ROLLED_BACK) on compensation error and reconciles cancelled in-flight siblings (K11)", async () => {
    const { serviceOrderFulfillmentWorkflow } = await import(
      "../src/temporal/workflows.js"
    )

    const stateTransitions: Array<string> = []
    mockActivities["transitionServiceOrderStateActivity"]!.mockImplementation(
      async (input: { targetState: string }) => {
        stateTransitions.push(input.targetState)
        return { tenantId: DEMO_IDS.tenantFjordBank, state: input.targetState }
      },
    )
    const itemStateTransitions: Array<{ itemCode: string; state: string }> = []
    mockActivities["transitionServiceOrderItemStateActivity"]!.mockImplementation(
      async (input: { itemCode: string; targetItemState: string }) => {
        itemStateTransitions.push({
          itemCode: input.itemCode,
          state: input.targetItemState,
        })
        return {
          tenantId: DEMO_IDS.tenantFjordBank,
          itemCode: input.itemCode,
          state: input.targetItemState,
        }
      },
    )

    // Wave 1: `first` succeeds
    // Wave 2: `in-flight-sibling` is cancelled mid-flight while `second-fails` fails!
    mockActivities["fulfillServiceOrderItemActivity"]!.mockImplementation(
      async (input: ServiceOrderItemChildInput & { childWorkflowId: string }) => {
        if (input.item.itemCode === "in-flight-sibling") {
          throw new MockCancellationError("Cancelled mid-flight after provider commit")
        }
        if (input.item.itemCode === "second-fails") {
          throw new Error("fixture child failure")
        }
        return {
          tenantId: input.tenantId,
          itemCode: input.item.itemCode,
          childWorkflowId: input.childWorkflowId,
          provisionedResourceUri: input.item.targetCfsUri,
          normalizedAction: "add",
          provisionerKind: "inventory_ledger",
          mutated: true,
        }
      },
    )

    const compCalls: Array<{ itemCode: string; reconcileInFlight?: boolean }> = []
    mockActivities["compensateServiceOrderItemActivity"]!.mockImplementation(
      async (input: { item: { itemCode: string }; reconcileInFlight?: boolean }) => {
        compCalls.push({
          itemCode: input.item.itemCode,
          reconcileInFlight: input.reconcileInFlight,
        })
        if (input.item.itemCode === "first") {
          throw new Error("fixture failed compensation")
        }
        return {
          tenantId: DEMO_IDS.tenantFjordBank,
          compensatedItemCode: input.item.itemCode,
        }
      },
    )

    const out = await serviceOrderFulfillmentWorkflow({
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: DEMO_IDS.workItemFjordBank1042,
      title: "K11 Incomplete Compensation & Cancellation Race",
      items: [
        {
          itemCode: "first",
          orderAction: "add",
          blueprintId: "bp-1",
          targetCfsUri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:first`,
          serviceCharacteristicsJson: "{}",
          reliesOnItemCodes: [],
        },
        {
          itemCode: "in-flight-sibling",
          orderAction: "add",
          blueprintId: "bp-2",
          targetCfsUri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:inflight`,
          serviceCharacteristicsJson: "{}",
          reliesOnItemCodes: ["first"],
        },
        {
          itemCode: "second-fails",
          orderAction: "add",
          blueprintId: "bp-3",
          targetCfsUri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:second`,
          serviceCharacteristicsJson: "{}",
          reliesOnItemCodes: ["first"],
        },
      ],
    })

    // Cancelled mid-flight sibling MUST be reconciled with `reconcileInFlight: true`!
    expect(compCalls).toEqual([
      { itemCode: "in-flight-sibling", reconcileInFlight: true },
      { itemCode: "first", reconcileInFlight: false },
    ])
    // Failed compensation MUST set item state AND parent order state to COMPENSATION_FAILED (NOT CANCELLED / ROLLED_BACK)!
    expect(itemStateTransitions).toEqual([
      { itemCode: "first", state: "COMPENSATION_FAILED" },
    ])
    expect(stateTransitions).toEqual(["IN_PROGRESS", "COMPENSATION_FAILED"])
    expect(out.status).toBe("COMPENSATION_FAILED")
    expect(out.failedCompensationItemCodes).toEqual(["first"])
    expect(out.compensatedItemCodes).toEqual(["in-flight-sibling"])
  })

  it("enforces distinct APPROVAL_EXPIRED, APPROVAL_REJECTED, OBSERVED_NO_ACTION, OBSERVE_ONLY_UNCONFIGURED, and CANCELLED states without self-cancelling on rejection (K09, H-09)", async () => {
    const { incidentTriageWorkflow } = await import("../src/temporal/workflows.js")
    const { SIGNAL_APPROVAL_DECIDED } = await import("../src/temporal/contracts.js")

    currentWorkflowId = `wf-triage-${DEMO_IDS.tenantFjordBank}-${DEMO_IDS.workItemFjordBank1042}`

    const baseInput = {
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: DEMO_IDS.workItemFjordBank1042,
      alarmId: DEMO_IDS.alarm9001,
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      affectedResourceUri:
        "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
      probableCause: "5xx",
      specificProblem: "5xx",
      severity: "CRITICAL",
      taintedUntrustedInput: true,
    }

    // 1. OBSERVE_ONLY_UNCONFIGURED
    mockActivities["prepareAndEvaluateTriageActivity"]!.mockResolvedValueOnce({
      tenantId: DEMO_IDS.tenantFjordBank,
      agentExecutionId: "exec-unconf-1",
      connectorBindingId: "",
      executionPlane: "CONTROL_PLANE",
      edgeZone: "",
      secretRefUri: "",
      rootCauseMarkdown: "Unconfigured LLM",
      proposedMcpTool: "",
      proposedToolInputJson: "{}",
      expectedPreconditionRevision: "",
      gateOutcome: "OBSERVE_ONLY_UNCONFIGURED",
      actionCapabilityToken: "",
      capabilityTokenJti: "",
      approvalRequestId: "",
      denyReasons: ["OBSERVE_ONLY_UNCONFIGURED"],
    })
    const unconfOut = await incidentTriageWorkflow(baseInput)
    expect(unconfOut.status).toBe("OBSERVE_ONLY_UNCONFIGURED")

    // 2. OBSERVED_NO_ACTION
    mockActivities["prepareAndEvaluateTriageActivity"]!.mockResolvedValueOnce({
      tenantId: DEMO_IDS.tenantFjordBank,
      agentExecutionId: "exec-obs-1",
      connectorBindingId: "",
      executionPlane: "CONTROL_PLANE",
      edgeZone: "",
      secretRefUri: "",
      rootCauseMarkdown: "Observed only",
      proposedMcpTool: "",
      proposedToolInputJson: "{}",
      expectedPreconditionRevision: "",
      gateOutcome: "OBSERVED_NO_ACTION",
      actionCapabilityToken: "",
      capabilityTokenJti: "",
      approvalRequestId: "",
      denyReasons: ["observe_only_no_mutation_proposed"],
    })
    const obsOut = await incidentTriageWorkflow(baseInput)
    expect(obsOut.status).toBe("OBSERVED_NO_ACTION")

    // 3. Spoofed signals ignored -> 45m expiry yields APPROVAL_EXPIRED and NEVER calls cleanupCancelledExecutionActivity!
    mockActivities["prepareAndEvaluateTriageActivity"]!.mockImplementationOnce(
      async () => {
        signalHandlers.get(SIGNAL_APPROVAL_DECIDED)?.({
          tenantId: DEMO_IDS.tenantOsloLogistics,
          approvalRequestId: "apr-legit-1",
          agentExecutionId: "exec-legit-1",
          workItemId: DEMO_IDS.workItemFjordBank1042,
          approved: true,
          approvedPayloadJson: "{}",
          approvedPayloadJcsSha256: "abc",
        })
        signalHandlers.get(SIGNAL_APPROVAL_DECIDED)?.({
          tenantId: DEMO_IDS.tenantFjordBank,
          approvalRequestId: "apr-stale-wrong",
          agentExecutionId: "exec-legit-1",
          workItemId: DEMO_IDS.workItemFjordBank1042,
          approved: true,
          approvedPayloadJson: "{}",
          approvedPayloadJcsSha256: "abc",
        })
        return {
          tenantId: DEMO_IDS.tenantFjordBank,
          agentExecutionId: "exec-legit-1",
          connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
          executionPlane: "CONTROL_PLANE",
          edgeZone: "",
          secretRefUri: "",
          rootCauseMarkdown: "Hypothesis",
          proposedMcpTool: "argocd.rollbackToRevision",
          proposedToolInputJson: "{}",
          expectedPreconditionRevision: "a81f2c9",
          gateOutcome: "REQUIRE_HUMAN_APPROVAL",
          actionCapabilityToken: "",
          capabilityTokenJti: "",
          approvalRequestId: "apr-legit-1",
          denyReasons: [],
        }
      },
    )
    mockActivities["recordApprovalRejectionActivity"]!.mockResolvedValue({
      tenantId: DEMO_IDS.tenantFjordBank,
      recorded: true,
      outcome: "APPROVAL_EXPIRED",
    })
    nextConditionResult = false
    const expiredOut = await incidentTriageWorkflow(baseInput)
    expect(expiredOut.status).toBe("APPROVAL_EXPIRED")
    expect(mockActivities["recordApprovalRejectionActivity"]).toHaveBeenCalledWith(
      expect.objectContaining({ outcome: "APPROVAL_EXPIRED" }),
    )
    expect(mockActivities["cleanupCancelledExecutionActivity"]).not.toHaveBeenCalled()

    // 4. Explicit human rejection yields APPROVAL_REJECTED and NEVER calls cleanupCancelledExecutionActivity!
    mockActivities["recordApprovalRejectionActivity"]!.mockClear()
    mockActivities["prepareAndEvaluateTriageActivity"]!.mockImplementationOnce(
      async () => {
        signalHandlers.get(SIGNAL_APPROVAL_DECIDED)?.({
          tenantId: DEMO_IDS.tenantFjordBank,
          approvalRequestId: "apr-rej-2",
          agentExecutionId: "exec-rej-2",
          workItemId: DEMO_IDS.workItemFjordBank1042,
          approved: false,
          approvedPayloadJson: "{}",
          approvedPayloadJcsSha256: "abc",
          decisionReason: "Maintenance window active",
        })
        return {
          tenantId: DEMO_IDS.tenantFjordBank,
          agentExecutionId: "exec-rej-2",
          connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
          executionPlane: "CONTROL_PLANE",
          edgeZone: "",
          secretRefUri: "",
          rootCauseMarkdown: "Hypothesis",
          proposedMcpTool: "argocd.rollbackToRevision",
          proposedToolInputJson: "{}",
          expectedPreconditionRevision: "a81f2c9",
          gateOutcome: "REQUIRE_HUMAN_APPROVAL",
          actionCapabilityToken: "",
          capabilityTokenJti: "",
          approvalRequestId: "apr-rej-2",
          denyReasons: [],
        }
      },
    )
    nextConditionResult = true
    const rejOut = await incidentTriageWorkflow(baseInput)
    expect(rejOut.status).toBe("APPROVAL_REJECTED")
    expect(mockActivities["recordApprovalRejectionActivity"]).toHaveBeenCalledWith(
      expect.objectContaining({
        outcome: "APPROVAL_REJECTED",
        reason: "Maintenance window active",
      }),
    )
    expect(mockActivities["cleanupCancelledExecutionActivity"]).not.toHaveBeenCalled()

    // 5. Genuine cancellation invokes cleanupCancelledExecutionActivity and returns CANCELLED
    mockActivities["prepareAndEvaluateTriageActivity"]!.mockResolvedValueOnce({
      tenantId: DEMO_IDS.tenantFjordBank,
      agentExecutionId: "exec-cancel-3",
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      executionPlane: "CONTROL_PLANE",
      edgeZone: "",
      secretRefUri: "",
      rootCauseMarkdown: "Hypothesis",
      proposedMcpTool: "argocd.rollbackToRevision",
      proposedToolInputJson: "{}",
      expectedPreconditionRevision: "a81f2c9",
      gateOutcome: "ALLOW_AUTO",
      actionCapabilityToken: "tok",
      capabilityTokenJti: "jti",
      approvalRequestId: "",
      denyReasons: [],
    })
    mockActivities["submitProviderRemediationActivity"]!.mockRejectedValueOnce(
      new MockCancellationError("Operator cancelled workflow"),
    )
    mockActivities["cleanupCancelledExecutionActivity"]!.mockResolvedValueOnce({
      tenantId: DEMO_IDS.tenantFjordBank,
      cancelled: true,
    })
    const cancelOut = await incidentTriageWorkflow(baseInput)
    expect(cancelOut.status).toBe("CANCELLED")
    expect(mockActivities["cleanupCancelledExecutionActivity"]).toHaveBeenCalledTimes(1)
  })

  it("executes 3-phase control-plane remediation forwarding ALL correlated alarms (K10) and transitions PR rollbacks to WAITING_CHANGE (K15)", async () => {
    const { incidentTriageWorkflow } = await import("../src/temporal/workflows.js")
    const { SIGNAL_ALARM_CORRELATED } = await import("../src/temporal/contracts.js")

    currentWorkflowId = `wf-triage-${DEMO_IDS.tenantFjordBank}-${DEMO_IDS.workItemFjordBank1042}`
    const baseInput = {
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: DEMO_IDS.workItemFjordBank1042,
      alarmId: "alarm-primary-1",
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      affectedResourceUri: "sid:resource:k8s:prod:payments/deploy/checkout",
      probableCause: "5xx",
      specificProblem: "5xx",
      severity: "CRITICAL",
      taintedUntrustedInput: false,
    }

    // 1. Correlated alarm arrives during evaluation -> BOTH alarms forwarded to verify & finalize!
    mockActivities["prepareAndEvaluateTriageActivity"]!.mockImplementationOnce(
      async () => {
        signalHandlers.get(SIGNAL_ALARM_CORRELATED)?.({
          ...baseInput,
          alarmId: "alarm-correlated-2",
        })
        return {
          tenantId: DEMO_IDS.tenantFjordBank,
          agentExecutionId: "exec-3phase-1",
          connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
          executionPlane: "CONTROL_PLANE",
          edgeZone: "",
          secretRefUri: "",
          rootCauseMarkdown: "Root cause",
          proposedMcpTool: "argocd.rollbackToRevision",
          proposedToolInputJson: "{}",
          expectedPreconditionRevision: "a81f2c9",
          gateOutcome: "ALLOW_AUTO",
          actionCapabilityToken: "cap-tok",
          capabilityTokenJti: "jti-1",
          approvalRequestId: "",
          denyReasons: [],
        }
      },
    )
    mockActivities["submitProviderRemediationActivity"]!.mockResolvedValueOnce({
      tenantId: DEMO_IDS.tenantFjordBank,
      agentExecutionId: "exec-3phase-1",
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      mcpToolName: "argocd.rollbackToRevision",
      outcome: "SUBMITTED",
      operationId: "argocd:checkout:7f3d901",
      providerOutputJson: "{}",
      targetRevision: "7f3d901",
    })
    mockActivities["verifyRemediationConvergenceActivity"]!.mockResolvedValueOnce({
      tenantId: DEMO_IDS.tenantFjordBank,
      agentExecutionId: "exec-3phase-1",
      converged: true,
      outcome: "CONVERGED",
      verifiedRevision: "7f3d901",
      summary: "Synced@7f3d901 Healthy",
      detailJson: "{}",
      recoverableAlarmIds: ["alarm-primary-1", "alarm-correlated-2"],
    })
    mockActivities["finalizeRemediationOutcomeActivity"]!.mockResolvedValueOnce({
      tenantId: DEMO_IDS.tenantFjordBank,
      outcome: "RESOLVED",
      resolved: true,
      clearedAlarmIds: ["alarm-primary-1", "alarm-correlated-2"],
    })

    const okOut = await incidentTriageWorkflow(baseInput)
    expect(okOut.status).toBe("AUTO_REMEDIATED")
    expect(mockActivities["verifyRemediationConvergenceActivity"]).toHaveBeenCalledWith(
      expect.objectContaining({
        correlatedAlarmIds: ["alarm-primary-1", "alarm-correlated-2"],
      }),
    )
    expect(mockActivities["finalizeRemediationOutcomeActivity"]).toHaveBeenCalledWith(
      expect.objectContaining({
        outcome: "CONVERGED",
        correlatedAlarmIds: ["alarm-primary-1", "alarm-correlated-2"],
      }),
    )

    // 2. GitHub PR rollback -> CHANGE_SUBMITTED -> skips convergence poll and transitions to WAITING_CHANGE!
    mockActivities["verifyRemediationConvergenceActivity"]!.mockClear()
    mockActivities["finalizeRemediationOutcomeActivity"]!.mockClear()
    mockActivities["prepareAndEvaluateTriageActivity"]!.mockResolvedValueOnce({
      tenantId: DEMO_IDS.tenantFjordBank,
      agentExecutionId: "exec-pr-2",
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      executionPlane: "CONTROL_PLANE",
      edgeZone: "",
      secretRefUri: "",
      rootCauseMarkdown: "Opening rollback PR",
      proposedMcpTool: "catalog.createRollbackPullRequest",
      proposedToolInputJson: "{}",
      expectedPreconditionRevision: "",
      gateOutcome: "ALLOW_AUTO",
      actionCapabilityToken: "cap-tok",
      capabilityTokenJti: "jti-2",
      approvalRequestId: "",
      denyReasons: [],
    })
    mockActivities["submitProviderRemediationActivity"]!.mockResolvedValueOnce({
      tenantId: DEMO_IDS.tenantFjordBank,
      agentExecutionId: "exec-pr-2",
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      mcpToolName: "catalog.createRollbackPullRequest",
      outcome: "CHANGE_SUBMITTED",
      operationId: "catalog.createRollbackPullRequest:904",
      providerOutputJson: "{}",
      pullRequestUrl: "https://github.com/fjordbank/gitops/pull/904",
      pullRequestNumber: 904,
      awaitingExternalMerge: true,
    })
    mockActivities["finalizeRemediationOutcomeActivity"]!.mockResolvedValueOnce({
      tenantId: DEMO_IDS.tenantFjordBank,
      outcome: "WAITING_CHANGE",
      resolved: false,
      clearedAlarmIds: [],
    })

    const prOut = await incidentTriageWorkflow(baseInput)
    expect(prOut.status).toBe("WAITING_CHANGE")
    expect(mockActivities["verifyRemediationConvergenceActivity"]).not.toHaveBeenCalled()
    expect(mockActivities["finalizeRemediationOutcomeActivity"]).toHaveBeenCalledWith(
      expect.objectContaining({
        outcome: "WAITING_CHANGE",
        pullRequestUrl: "https://github.com/fjordbank/gitops/pull/904",
      }),
    )
  })

  function incident(plane = "CONTROL_PLANE") {
    const tenantId = DEMO_IDS.tenantFjordBank
    const workItemId = DEMO_IDS.workItemFjordBank1042
    const connectorBindingId = DEMO_IDS.connectorFjordBankArgo
    const input = {
      tenantId,
      workItemId,
      connectorBindingId,
      alarmId: "first",
      affectedResourceUri: "sid:resource:k8s:prod:payments/deploy/checkout",
      probableCause: "5xx",
      specificProblem: "down",
      severity: "CRITICAL",
      taintedUntrustedInput: false,
    }
    const evaluation = {
      tenantId,
      agentExecutionId: "execution",
      connectorBindingId,
      executionPlane: plane,
      edgeZone: "zone",
      gateOutcome: "ALLOW_AUTO",
      proposedMcpTool: "argocd.rollbackToRevision",
      proposedToolInputJson: "{}",
      rootCauseMarkdown: "Problem",
      actionCapabilityToken: "token",
      capabilityTokenJti: "jti",
      secretRefUri: "secret",
      expectedPreconditionRevision: "abc1234",
    }
    mockActivities["prepareAndEvaluateTriageActivity"]!.mockResolvedValue(
      evaluation,
    )
    const submit = mockActivities[
      "submitProviderRemediationActivity"
    ]!.mockResolvedValue({ outcome: "SUBMITTED", operationId: "op" })
    const verify = mockActivities[
      "verifyRemediationConvergenceActivity"
    ]!.mockResolvedValue({
      converged: true,
      outcome: "CONVERGED",
      verifiedRevision: "7f3d901",
      summary: "ready",
      recoverableAlarmIds: ["second"],
    })
    const finish = mockActivities[
      "finalizeRemediationOutcomeActivity"
    ]!.mockImplementation(async ({ outcome, correlatedAlarmIds }) => ({
      tenantId,
      outcome: outcome === "CONVERGED" ? "RESOLVED" : outcome,
      resolved: outcome === "CONVERGED",
      clearedAlarmIds: outcome === "CONVERGED" ? correlatedAlarmIds : [],
    }))
    return { input, submit, verify, finish, evaluation }
  }

  it("reconciles signals delivered during finalization without another provider call", async () => {
    const { incidentTriageWorkflow } =
      await import("../src/temporal/workflows.js")
    const { SIGNAL_ALARM_CORRELATED } =
      await import("../src/temporal/contracts.js")
    const { input, submit, verify, finish } = incident()
    finish.mockImplementationOnce(async () => {
      signalHandlers.get(SIGNAL_ALARM_CORRELATED)?.({
        ...input,
        alarmId: "third",
      })
      signalHandlers.get(SIGNAL_ALARM_CORRELATED)?.({
        ...input,
        tenantId: "other",
        alarmId: "unrelated",
      })
      return {
        tenantId: input.tenantId,
        resolved: true,
        outcome: "RESOLVED",
        clearedAlarmIds: ["first", "second"],
      }
    })
    expect((await incidentTriageWorkflow(input)).status).toBe("AUTO_REMEDIATED")
    expect(finish).toHaveBeenCalledTimes(2)
    expect(finish).toHaveBeenLastCalledWith(
      expect.objectContaining({
        correlatedAlarmIds: ["first", "second", "third"],
      }),
    )
    expect(submit).toHaveBeenCalledOnce()
    expect(verify).toHaveBeenCalledOnce()
  })

  it.each([
    ["ConnectorToolNonRetryable", "FAILED", "REMEDIATION_FAILED"],
    [
      "AmbiguousProviderSubmission",
      "RECONCILIATION_REQUIRED",
      "RECONCILIATION_REQUIRED",
    ],
    ["timeout", "RECONCILIATION_REQUIRED", "RECONCILIATION_REQUIRED"],
  ])(
    "records a terminal outcome on submission error %s",
    async (type, outcome, status) => {
      const { incidentTriageWorkflow } =
        await import("../src/temporal/workflows.js")
      const { ApplicationFailure } = await import("@temporalio/workflow")
      const { input, submit, verify, finish } = incident()
      submit.mockRejectedValueOnce(
        new Error("Activity failed", {
          cause: ApplicationFailure.nonRetryable("provider detail", type),
        }),
      )
      expect((await incidentTriageWorkflow(input)).status).toBe(status)
      expect(verify).not.toHaveBeenCalled()
      expect(finish).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({ outcome, correlatedAlarmIds: ["first"] }),
      )
    },
  )

  it("keeps alarms open after verification reads exhaust retries", async () => {
    const { incidentTriageWorkflow } =
      await import("../src/temporal/workflows.js")
    const { input, verify, finish } = incident()
    verify.mockRejectedValueOnce(new Error("alarm lookup failed"))
    expect((await incidentTriageWorkflow(input)).status).toBe(
      "RECONCILIATION_REQUIRED",
    )
    expect(finish).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ outcome: "RECONCILIATION_REQUIRED" }),
    )
  })

  it("propagates a failed completion without a contradictory provider decision", async () => {
    const { incidentTriageWorkflow } =
      await import("../src/temporal/workflows.js")
    const { input, finish } = incident()
    finish.mockRejectedValueOnce(new Error("trace unavailable"))
    await expect(incidentTriageWorkflow(input)).rejects.toThrow(
      /trace unavailable/,
    )
    expect(finish).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ outcome: "CONVERGED" }),
    )
    finish.mockResolvedValueOnce({
      tenantId: input.tenantId,
      resolved: false,
      outcome: "FAILED",
      clearedAlarmIds: [],
    })
    await expect(incidentTriageWorkflow(input)).rejects.toThrow(
      /Inconsistent incident/,
    )
  })

  it.each([
    [
      { outcome: "CONVERGED", converged: true, observedRevision: "7654321" },
      "EDGE_REMEDIATED",
    ],
    [
      { outcome: "CHANGE_SUBMITTED", webUrl: "https://example.test/pull/1" },
      "WAITING_CHANGE",
    ],
    [{}, "RECONCILIATION_REQUIRED"],
  ])("requires edge convergence evidence for %j", async (meta, status) => {
    const { incidentTriageWorkflow } =
      await import("../src/temporal/workflows.js")
    const { SIGNAL_EDGE_COMPLETED } =
      await import("../src/temporal/contracts.js")
    const { input, finish, evaluation, submit } = incident("EDGE_MTLS")
    mockActivities[
      "enqueueAutoEdgeRemediationActivity"
    ]!.mockImplementationOnce(async () => {
      signalHandlers.get(SIGNAL_EDGE_COMPLETED)?.({
        ...evaluation,
        rawTaskTokenId: "edge",
        mcpToolName: evaluation.proposedMcpTool,
        status: "SUCCEEDED",
        succeeded: true,
        outputSummary: JSON.stringify(meta),
      })
      return { tenantId: input.tenantId, edgeTaskId: "edge" }
    })
    expect((await incidentTriageWorkflow(input)).status).toBe(status)
    expect(submit).not.toHaveBeenCalled()
    expect(finish).toHaveBeenCalledOnce()
  })

  it("refreshes edge topology using the active run for completion signals", async () => {
    const { topologyDiscoveryRefreshWorkflow } =
      await import("../src/temporal/workflows.js")
    const { SIGNAL_EDGE_COMPLETED } =
      await import("../src/temporal/contracts.js")

    currentWorkflowId = `wf-disc-${DEMO_IDS.tenantBergenEnergy}-${DEMO_IDS.connectorBergenEdgeArgo}`
    nextConditionResult = true
    mockActivities["enqueueEdgeTopologyDiscoveryActivity"]!.mockImplementation(
      async () => {
        signalHandlers.get(SIGNAL_EDGE_COMPLETED)?.({
          tenantId: DEMO_IDS.tenantBergenEnergy,
          agentExecutionId: "exec-disc-edge-1",
          edgeZone: "bergen-grid-edge",
          rawTaskTokenId: "edge-task-disc-1",
          mcpToolName: "openmsp.discoverTopology",
          succeeded: true,
          status: "SUCCEEDED",
          outputSummary: JSON.stringify({
            acceptedAssertions: 7,
            connectorType: "gitops.argocd",
          }),
        })
        return {
          tenantId: DEMO_IDS.tenantBergenEnergy,
          agentExecutionId: "exec-disc-edge-1",
          edgeTaskId: "edge-task-disc-1",
          edgeZone: "bergen-grid-edge",
        }
      },
    )

    const identity = {
      tenantId: DEMO_IDS.tenantBergenEnergy,
      connectorBindingId: DEMO_IDS.connectorBergenEdgeArgo,
    }
    mockActivities["loadDiscoveryBindingActivity"]!.mockResolvedValueOnce({
      ...identity,
      connectorType: "gitops.argocd",
      executionPlane: "EDGE_MTLS",
      edgeZone: "bergen-grid-edge",
    })
    await topologyDiscoveryRefreshWorkflow(identity)
    expect(
      mockActivities["runConnectorTopologyDiscoveryActivity"],
    ).not.toHaveBeenCalled()
    expect(
      mockActivities["enqueueEdgeTopologyDiscoveryActivity"],
    ).toHaveBeenCalledWith(
      expect.objectContaining({
        runId: "run-unit-1",
        edgeZone: "bergen-grid-edge",
      }),
    )
    expect(
      mockActivities["cleanupCancelledExecutionActivity"],
    ).not.toHaveBeenCalled()
    expect(continueAsNewCalls).toEqual([
      { ...identity, refreshIntervalSeconds: 600 },
    ])
  })

  it("reloads discovery settings across two heartbeat lifetimes and stops on disable", async () => {
    const { topologyDiscoveryRefreshWorkflow } =
      await import("../src/temporal/workflows.js")
    const identity = {
      tenantId: DEMO_IDS.tenantFjordBank,
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
    }
    nextConditionResult = false
    const load = mockActivities["loadDiscoveryBindingActivity"]!
    const discover = mockActivities["runConnectorTopologyDiscoveryActivity"]!
    discover.mockResolvedValue({ ...identity, assertionsIngested: 5 })
    const now = vi
      .spyOn(Date, "now")
      .mockImplementation(() => simulatedElapsedMs)
    try {
      for (let i = 0; i < 4; i++) {
        load.mockResolvedValueOnce({
          ...identity,
          connectorType: "gitops.argocd",
          executionPlane: "CONTROL_PLANE",
          secretRefUri: "new-" + i,
        })
        await topologyDiscoveryRefreshWorkflow({
          ...identity,
          refreshIntervalSeconds: 1200,
        })
        expect(discover).toHaveBeenNthCalledWith(
          i + 1,
          expect.objectContaining({
            secretRefUri: "new-" + i,
            runId: "run-unit-1",
          }),
        )
        expect(simulatedElapsedMs).toBe(840_000 * (i + 1))
        expect(continueAsNewCalls[i]).toEqual({
          ...identity,
          refreshIntervalSeconds: 840,
        })
      }
      load.mockResolvedValueOnce(null)
      expect(await topologyDiscoveryRefreshWorkflow(identity)).toMatchObject({
        stoppedReason: "DISABLED_OR_REMOVED",
      })
      expect(continueAsNewCalls).toHaveLength(4)
      expect(discover).toHaveBeenCalledTimes(4)
    } finally {
      now.mockRestore()
    }
  })

  it("honors the final timeout and policy revision serialized by the Go dispatcher", async () => {
    const { onCallEscalationWorkflow } =
      await import("../src/temporal/workflows.js")
    const { SIGNAL_ONCALL_ACK } = await import("../src/temporal/contracts.js")

    nextConditionResult = false
    const observedCalls: Array<{
      stepNumber: number
      cycleIndex: number
      exhausted: boolean
      elapsedSeconds: number
      operationId: string
      pinnedTarget?: { targetKind: string; targetId: string }
    }> = []

    mockActivities["advanceOnCallEscalationStepActivity"]!.mockImplementation(
      async (input: {
        stepNumber: number
        cycleIndex: number
        exhausted: boolean
        operationId: string
        pinnedTarget?: { targetKind: string; targetId: string }
      }) => {
        observedCalls.push({
          stepNumber: input.stepNumber,
          cycleIndex: input.cycleIndex,
          exhausted: input.exhausted,
          elapsedSeconds: simulatedElapsedMs / 1000,
          operationId: input.operationId,
          ...(input.pinnedTarget ? { pinnedTarget: input.pinnedTarget } : {}),
        })
        return {
          tenantId: DEMO_IDS.tenantFjordBank,
          pageId: "page-checkout",
          operationId: input.operationId,
          status: input.exhausted ? "EXHAUSTED" : "TRIGGERED",
          currentStep: input.stepNumber,
          alreadyTerminal: false,
        }
      },
    )

    const input = onCallFixture()
    const exhaustedOut = await onCallEscalationWorkflow(input)
    for (const [call] of mockActivities["advanceOnCallEscalationStepActivity"]!
      .mock.calls) {
      expect(call.pinnedPolicyVersion).toBe(3)
    }
    expect(exhaustedOut.finalStatus).toBe("EXHAUSTED")
    expect(exhaustedOut.finalStep).toBe(3)
    expect(observedCalls.map((c) => c.elapsedSeconds)).toEqual([60, 660, 840])
    expect(observedCalls).toEqual([
      {
        stepNumber: 2,
        cycleIndex: 0,
        exhausted: false,
        elapsedSeconds: 60,
        operationId: "page-checkout:c0:s2",
        pinnedTarget: { targetKind: "schedule", targetId: "sched-l2" },
      },
      {
        stepNumber: 3,
        cycleIndex: 0,
        exhausted: false,
        elapsedSeconds: 660,
        operationId: "page-checkout:c0:s3",
        pinnedTarget: {
          targetKind: "team_lead",
          targetId: DEMO_IDS.teamSrePayments,
        },
      },
      {
        stepNumber: 3,
        cycleIndex: 0,
        exhausted: true,
        elapsedSeconds: 840,
        operationId: "page-checkout:c0:s3:exhausted",
        pinnedTarget: {
          targetKind: "team_lead",
          targetId: DEMO_IDS.teamSrePayments,
        },
      },
    ])

    // Ack during Step 2 stops immediately without dispatching Step 3 or EXHAUSTED!
    simulatedElapsedMs = 0
    nextConditionResult = false
    mockActivities["advanceOnCallEscalationStepActivity"]!.mockReset()
    mockActivities["advanceOnCallEscalationStepActivity"]!.mockImplementation(
      async (input: { stepNumber: number; exhausted: boolean; operationId: string }) => {
        if (input.stepNumber === 2 && !input.exhausted) {
          signalHandlers.get(SIGNAL_ONCALL_ACK)?.({
            tenantId: DEMO_IDS.tenantFjordBank,
            pageId: "page-ack-1",
            acknowledgedByPseudonymId: DEMO_IDS.actorAstrid,
            resolved: false,
            note: "Investigating checkout latency",
          })
          nextConditionResult = true
        }
        return {
          tenantId: DEMO_IDS.tenantFjordBank,
          pageId: "page-ack-1",
          operationId: input.operationId,
          status: "TRIGGERED",
          currentStep: input.stepNumber,
          alreadyTerminal: false,
        }
      },
    )

    const ackOut = await onCallEscalationWorkflow({
      tenantId: DEMO_IDS.tenantFjordBank,
      pageId: "page-ack-1",
      escalationPolicyId: "pol-001",
      pinnedPolicyVersion: 2,
      finalStepTimeoutSeconds: 180,
      awaitInitialDelivery: false,
      teamId: DEMO_IDS.teamSrePayments,
      summary: "P1 Checkout outage",
      repeatCycles: 1,
      steps: [
        { stepNumber: 1, delaySeconds: 0, targetKind: "schedule", targetId: "sched-1" },
        { stepNumber: 2, delaySeconds: 120, targetKind: "team_lead", targetId: DEMO_IDS.teamSrePayments },
      ],
    })
    expect(ackOut.finalStatus).toBe("ACKNOWLEDGED")
    expect(ackOut.finalStep).toBe(2)
    expect(simulatedElapsedMs).toBe(120_000)
    expect(
      mockActivities["advanceOnCallEscalationStepActivity"],
    ).toHaveBeenCalledTimes(1)
  })
  it("recovers after complete activity retry windows without skipping or restarting timers", async () => {
    const { onCallEscalationWorkflow } =
      await import("../src/temporal/workflows.js")
    const input = onCallFixture()
    nextConditionResult = false
    const calls: Array<[string, number]> = []
    const remainingFailures = new Map([
      ["s1", 1],
      ["s2", 2],
      ["exhausted", 1],
    ])
    mockActivities["advanceOnCallEscalationStepActivity"]!.mockImplementation(
      async ({ operationId, stepNumber, exhausted }) => {
        const key = operationId.split(":").pop()
        calls.push([key, simulatedElapsedMs / 1000])
        const failures = remainingFailures.get(key) ?? 0
        if (failures > 0) {
          remainingFailures.set(key, failures - 1)
          throw new Error("Activity failed after four attempts")
        }
        return {
          operationId,
          currentStep: stepNumber,
          status: exhausted ? "EXHAUSTED" : "TRIGGERED",
          deliveryStatus: "DELIVERED",
          alreadyTerminal: exhausted,
        }
      },
    )
    const out = await onCallEscalationWorkflow({
      ...input,
      awaitInitialDelivery: true,
    })
    expect(out.finalStatus).toBe("EXHAUSTED")
    expect(calls).toEqual([
      ["s1", 0],
      ["s1", 60],
      ["s2", 120],
      ["s2", 180],
      ["s2", 240],
      ["s3", 840],
      ["exhausted", 1020],
      ["exhausted", 1080],
    ])
  })

  it("stops retrying when the page resolves during an outage", async () => {
    const { onCallEscalationWorkflow } =
      await import("../src/temporal/workflows.js")
    const { SIGNAL_ONCALL_ACK } = await import("../src/temporal/contracts.js")
    const input = onCallFixture()
    const advance = mockActivities["advanceOnCallEscalationStepActivity"]!
    advance.mockImplementationOnce(async () => {
      signalHandlers.get(SIGNAL_ONCALL_ACK)?.({
        tenantId: input.tenantId,
        pageId: input.pageId,
        resolved: true,
      })
      throw new Error("Pager unavailable")
    })
    expect((await onCallEscalationWorkflow(input)).finalStatus).toBe("RESOLVED")
    expect(advance).toHaveBeenCalledTimes(1)
  })
})
