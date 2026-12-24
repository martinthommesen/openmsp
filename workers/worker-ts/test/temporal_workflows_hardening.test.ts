import { readFileSync } from "node:fs"
import { DEMO_IDS } from "@openmsp/rpc-contracts"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type {
  OnCallEscalationWorkflowInput,
  OpenMspTemporalActivities,
  ServiceOrderItemChildInput,
  ServiceOrderItemSpec,
  OrderRun,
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
  getActionApprovalDecisionActivity: vi.fn(),
  recordApprovalExpiryActivity: vi.fn(),
  cleanupCancelledExecutionActivity: vi.fn(),
  transitionServiceOrderStateActivity: vi.fn(),
  transitionServiceOrderItemStateActivity: vi.fn(),
  startOrderRunActivity: vi.fn(),
  applyOrderStepActivity: vi.fn(),
  finishOrderRunActivity: vi.fn(),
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
    ActivityCancellationType: { WAIT_CANCELLATION_COMPLETED: 1 },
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
        return childFn(opts.args[0])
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

  const item = (
    itemCode: string,
    reliesOnItemCodes: string[] = [],
    orderAction: ServiceOrderItemSpec["orderAction"] = "add",
  ): ServiceOrderItemSpec => ({
    itemCode,
    orderAction,
    reliesOnItemCodes,
    blueprintId: "bp-" + itemCode,
    targetCfsUri: "sid:cfs:" + DEMO_IDS.tenantFjordBank + ":" + itemCode,
    plan: { provisioner: "inventory_ledger" },
  })
  async function fulfill(...items: ServiceOrderItemSpec[]) {
    const { serviceOrderFulfillmentWorkflow } =
      await import("../src/temporal/workflows.js")
    mockActivities["startOrderRunActivity"]!.mockImplementation(
      async ({ workflowId }) => "execution-" + workflowId,
    )
    return serviceOrderFulfillmentWorkflow({
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: DEMO_IDS.workItemFjordBank1042,
      title: "Checkout stack",
      items,
    })
  }

  it("checks failed children and reverses the completed wave before its dependencies", async () => {
    const attempts: string[] = []
    mockActivities["applyOrderStepActivity"]!.mockImplementation(
      async (run: OrderRun) => {
        const { itemCode, orderAction } = run.item
        expect(run.agentExecutionId).toBe(
          "execution-wf-order-" +
            DEMO_IDS.tenantFjordBank +
            "-wi-1-item-" +
            itemCode +
            (run.compensate ? ":compensate" : ""),
        )
        if (run.compensate) attempts.push(itemCode)
        else if (itemCode === "redis-cache")
          throw Error("quota exceeded before submission")
        return {
          itemCode,
          mutated: orderAction !== "noChange" && itemCode !== "redis-cache",
        }
      },
    )
    const out = await fulfill(
      item("vpc-net"),
      item("audit-check", [], "noChange"),
      item("pg-primary", ["vpc-net"], "modify"),
      item("redis-cache", ["vpc-net"]),
      item("ui", ["redis-cache"]),
    )
    expect(out.status).toBe("ROLLED_BACK")
    expect(out.completedItemCodes).toEqual([
      "audit-check",
      "vpc-net",
      "pg-primary",
    ])
    expect(attempts).toEqual(["redis-cache", "pg-primary", "vpc-net"])
    expect(out.compensatedItemCodes).toEqual(["pg-primary", "vpc-net"])
    expect(
      mockActivities["transitionServiceOrderItemStateActivity"],
    ).toHaveBeenCalledWith(
      expect.objectContaining({ itemCode: "ui", targetItemState: "CANCELLED" }),
    )
  })

  it("reverses even a single failed child that has a durable provider receipt", async () => {
    mockActivities["applyOrderStepActivity"]!.mockImplementation(
      async (run: OrderRun) => {
        if (!run.compensate) throw Error("could not publish to inventory")
        return { itemCode: run.item.itemCode, mutated: true }
      },
    )
    const out = await fulfill(item("webhook"))
    expect(out.status).toBe("ROLLED_BACK")
    expect(out.compensatedItemCodes).toEqual(["webhook"])
    expect(mockActivities["finishOrderRunActivity"]).toHaveBeenCalledWith(
      expect.objectContaining({ compensate: false, failed: true }),
    )
    expect(mockActivities["finishOrderRunActivity"]).toHaveBeenCalledWith(
      expect.objectContaining({ compensate: true, failed: false }),
    )
  })

  it("reports incomplete compensation and reconciles cancelled siblings", async () => {
    const attempts: string[] = []
    mockActivities["applyOrderStepActivity"]!.mockImplementation(
      async (run: OrderRun) => {
        const { itemCode } = run.item
        if (run.compensate) {
          attempts.push(itemCode)
          if (itemCode === "first") throw Error("compensation failed")
        } else {
          if (itemCode === "in-flight")
            throw new MockCancellationError("Cancelled after commit")
          if (itemCode === "second") throw Error("fixture failure")
        }
        return { itemCode, mutated: itemCode !== "second" }
      },
    )
    const out = await fulfill(
      item("first"),
      item("in-flight", ["first"]),
      item("second", ["first"]),
    )
    expect(attempts).toEqual(["second", "in-flight", "first"])
    expect(out.status).toBe("COMPENSATION_FAILED")
    expect(out.failedCompensationItemCodes).toEqual(["first"])
    expect(out.compensatedItemCodes).toEqual(["in-flight"])
    expect(
      mockActivities["transitionServiceOrderItemStateActivity"],
    ).toHaveBeenCalledWith(
      expect.objectContaining({
        itemCode: "first",
        targetItemState: "COMPENSATION_FAILED",
      }),
    )
    expect(
      mockActivities["transitionServiceOrderStateActivity"]!.mock.calls.map(
        ([input]) => input.targetState,
      ),
    ).toEqual(["IN_PROGRESS", "COMPENSATION_FAILED"])
  })

  it("keeps ancestors of an uncertain child and still reverses independent work", async () => {
    const reversed: string[] = []
    mockActivities["applyOrderStepActivity"]!.mockImplementation(
      async (run: OrderRun) => {
        const { itemCode } = run.item
        if (run.compensate) reversed.push(itemCode)
        if (itemCode === "app") throw Error("provider status unknown")
        return { itemCode, mutated: true }
      },
    )
    const result = await fulfill(
      item("network"),
      item("namespace", ["network"]),
      item("app", ["namespace"]),
      item("sibling"),
    )
    expect(result.status).toBe("COMPENSATION_FAILED")
    expect(result.failedCompensationItemCodes).toEqual([
      "app",
      "namespace",
      "network",
    ])
    expect(reversed).toEqual(["app", "sibling"])
  })

  it("never compensates a fulfilled order after a lost completion reply", async () => {
    mockActivities["applyOrderStepActivity"]!.mockResolvedValue({
      itemCode: "provision",
      mutated: true,
    })
    mockActivities["transitionServiceOrderStateActivity"]!.mockImplementation(
      async ({ targetState }) => {
        if (targetState === "COMPLETED") throw Error("completion reply lost")
      },
    )
    await expect(fulfill(item("provision"))).rejects.toThrow(
      "completion reply lost",
    )
    expect(mockActivities["applyOrderStepActivity"]).toHaveBeenCalledTimes(1)
  })

  it("reports an unconfirmed rollback state instead of returning success", async () => {
    mockActivities["applyOrderStepActivity"]!.mockRejectedValueOnce(
      Error("cannot fulfill"),
    ).mockResolvedValue({ itemCode: "provision", mutated: true })
    mockActivities[
      "transitionServiceOrderItemStateActivity"
    ]!.mockRejectedValue(Error("status unavailable"))
    const out = await fulfill(item("provision"))
    expect(out.status).toBe("COMPENSATION_FAILED")
  })

  it("enforces distinct APPROVAL_EXPIRED, APPROVAL_REJECTED, OBSERVED_NO_ACTION, OBSERVE_ONLY_UNCONFIGURED, and CANCELLED states without self-cancelling on rejection (K09, H-09)", async () => {
    const { incidentTriageWorkflow } =
      await import("../src/temporal/workflows.js")
    const { SIGNAL_APPROVAL_DECIDED } =
      await import("../src/temporal/contracts.js")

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
    mockActivities["getActionApprovalDecisionActivity"]!.mockResolvedValueOnce({
      outcome: "EXPIRED",
    })
    nextConditionResult = false
    const expiredOut = await incidentTriageWorkflow(baseInput)
    expect(expiredOut.status).toBe("APPROVAL_EXPIRED")
    expect(mockActivities["recordApprovalExpiryActivity"]).toHaveBeenCalledWith(
      expect.objectContaining({ approvalRequestId: "apr-legit-1" }),
    )
    expect(
      mockActivities["cleanupCancelledExecutionActivity"],
    ).not.toHaveBeenCalled()

    // 4. Explicit human rejection yields APPROVAL_REJECTED and NEVER calls cleanupCancelledExecutionActivity!
    mockActivities["recordApprovalExpiryActivity"]!.mockClear()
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
    mockActivities["getActionApprovalDecisionActivity"]!.mockResolvedValueOnce({
      outcome: "REJECTED",
      reason: "Maintenance window active",
    })
    nextConditionResult = true
    const rejOut = await incidentTriageWorkflow(baseInput)
    expect(rejOut.status).toBe("APPROVAL_REJECTED")
    expect(rejOut.detail).toBe("Maintenance window active")
    expect(
      mockActivities["recordApprovalExpiryActivity"],
    ).not.toHaveBeenCalled()
    expect(
      mockActivities["cleanupCancelledExecutionActivity"],
    ).not.toHaveBeenCalled()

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
    expect(
      mockActivities["cleanupCancelledExecutionActivity"],
    ).toHaveBeenCalledTimes(1)
  })

  it("uses the stored edit after an early notification and a lost final signal", async () => {
    const { incidentTriageWorkflow } =
      await import("../src/temporal/workflows.js")
    const { SIGNAL_APPROVAL_DECIDED } =
      await import("../src/temporal/contracts.js")
    const identity = {
      tenantId: "tenant",
      workItemId: "ticket",
      agentExecutionId: "execution",
    }
    const input = {
      ...identity,
      alarmId: "alarm",
      connectorBindingId: "binding",
      affectedResourceUri: "sid:resource:k8s:prod:payments/deploy/checkout",
      probableCause: "5xx",
      specificProblem: "sample",
      severity: "MAJOR",
      taintedUntrustedInput: true,
    }
    const review = { ...identity, approvalRequestId: "request" }
    const evalResult = {
      ...review,
      connectorBindingId: "binding",
      connectorBindingVersion: "5",
      gateOutcome: "REQUIRE_HUMAN_APPROVAL",
      executionPlane: "CONTROL_PLANE",
      proposedMcpTool: "k8s.scaleDeployment",
      proposedToolInputJson: '{"replicas":4}',
      expectedPreconditionRevision: "rv30",
      secretRefUri: "openbao://payments",
      rootCauseMarkdown: "Insufficient capacity",
    }
    const edited = '{"replicas":3}'
    mockActivities["prepareAndEvaluateTriageActivity"]!.mockImplementationOnce(
      async () => {
        // Even a matching notification cannot select a payload or grant.
        signalHandlers.get(SIGNAL_APPROVAL_DECIDED)?.({
          ...review,
          approved: true,
          approvedPayloadJson: '{"replicas":100}',
          actionCapabilityToken: "unused",
        })
        return evalResult
      },
    )
    const lookup = mockActivities["getActionApprovalDecisionActivity"]!
    lookup
      .mockResolvedValueOnce({ outcome: "PENDING", remainingMs: 125 })
      .mockResolvedValueOnce({
        outcome: "APPROVED",
        approvalRequestId: "request",
        approvedPayloadJson: edited,
        dispatchedEdgeTaskId: "",
      })
    nextConditionResult = false
    const submit = mockActivities["submitProviderRemediationActivity"]!
    submit.mockResolvedValueOnce({
      ...identity,
      outcome: "SUBMITTED",
      operationId: "op",
    })
    mockActivities[
      "verifyRemediationConvergenceActivity"
    ]!.mockResolvedValueOnce({
      ...identity,
      converged: true,
      outcome: "CONVERGED",
      recoverableAlarmIds: [],
      summary: "Ready",
    })
    mockActivities["finalizeRemediationOutcomeActivity"]!.mockResolvedValueOnce(
      {
        ...identity,
        resolved: true,
        outcome: "RESOLVED",
        clearedAlarmIds: ["alarm"],
      },
    )
    const result = await incidentTriageWorkflow(input)
    expect(result.status).toBe("QUORUM_APPROVED_AND_REMEDIATED")
    expect(lookup).toHaveBeenCalledTimes(2)
    expect(lookup).toHaveBeenLastCalledWith(review)
    expect(simulatedElapsedMs).toBe(125)
    expect(submit).toHaveBeenCalledTimes(1)
    expect(submit).toHaveBeenCalledWith(
      expect.objectContaining({
        approvalRequestId: "request",
        toolInputJson: edited,
        connectorBindingVersion: "5",
        expectedPreconditionRevision: "rv30",
        actionCapabilityToken: "",
      }),
    )
    expect(
      mockActivities["recordApprovalExpiryActivity"],
    ).not.toHaveBeenCalled()
  })

  it("executes 3-phase control-plane remediation forwarding ALL correlated alarms (K10) and transitions PR rollbacks to WAITING_CHANGE (K15)", async () => {
    const { incidentTriageWorkflow } =
      await import("../src/temporal/workflows.js")
    const { SIGNAL_ALARM_CORRELATED } =
      await import("../src/temporal/contracts.js")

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
    mockActivities[
      "verifyRemediationConvergenceActivity"
    ]!.mockResolvedValueOnce({
      tenantId: DEMO_IDS.tenantFjordBank,
      agentExecutionId: "exec-3phase-1",
      converged: true,
      outcome: "CONVERGED",
      verifiedRevision: "7f3d901",
      summary: "Synced@7f3d901 Healthy",
      detailJson: "{}",
      recoverableAlarmIds: ["alarm-primary-1", "alarm-correlated-2"],
    })
    mockActivities["finalizeRemediationOutcomeActivity"]!.mockResolvedValueOnce(
      {
        tenantId: DEMO_IDS.tenantFjordBank,
        outcome: "RESOLVED",
        resolved: true,
        clearedAlarmIds: ["alarm-primary-1", "alarm-correlated-2"],
      },
    )

    const okOut = await incidentTriageWorkflow(baseInput)
    expect(okOut.status).toBe("AUTO_REMEDIATED")
    expect(
      mockActivities["verifyRemediationConvergenceActivity"],
    ).toHaveBeenCalledWith(
      expect.objectContaining({
        correlatedAlarmIds: ["alarm-primary-1", "alarm-correlated-2"],
      }),
    )
    expect(
      mockActivities["finalizeRemediationOutcomeActivity"],
    ).toHaveBeenCalledWith(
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
    mockActivities["finalizeRemediationOutcomeActivity"]!.mockResolvedValueOnce(
      {
        tenantId: DEMO_IDS.tenantFjordBank,
        outcome: "WAITING_CHANGE",
        resolved: false,
        clearedAlarmIds: [],
      },
    )

    const prOut = await incidentTriageWorkflow(baseInput)
    expect(prOut.status).toBe("WAITING_CHANGE")
    expect(
      mockActivities["verifyRemediationConvergenceActivity"],
    ).not.toHaveBeenCalled()
    expect(
      mockActivities["finalizeRemediationOutcomeActivity"],
    ).toHaveBeenCalledWith(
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
