import { DEMO_IDS } from "@openmsp/rpc-contracts"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type {
  OpenMspTemporalActivities,
  ServiceOrderItemChildInput,
} from "../src/temporal/contracts.js"

const mockActivities: Record<string, ReturnType<typeof vi.fn>> = {
  prepareAndEvaluateTriageActivity: vi.fn(),
  executeControlPlaneRemediationActivity: vi.fn(),
  enqueueAutoEdgeRemediationActivity: vi.fn(),
  finalizeEdgeRemediationActivity: vi.fn(),
  recordApprovalRejectionActivity: vi.fn(),
  cleanupCancelledExecutionActivity: vi.fn(),
  transitionServiceOrderStateActivity: vi.fn(),
  fulfillServiceOrderItemActivity: vi.fn(),
  compensateServiceOrderItemActivity: vi.fn(),
  runConnectorTopologyDiscoveryActivity: vi.fn(),
  enqueueEdgeTopologyDiscoveryActivity: vi.fn(),
  advanceOnCallEscalationStepActivity: vi.fn(),
}

let signalHandlers = new Map<string, (payload: unknown) => void>()
let nextConditionResult = true
let currentWorkflowId = `wf-order-${DEMO_IDS.tenantFjordBank}-wi-1`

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
    CancellationScope: MockCancellationScope,
    proxyActivities: () => mockActivities as unknown as OpenMspTemporalActivities,
    defineSignal: (name: string) => name,
    setHandler: (sigName: string, handler: (payload: unknown) => void) => {
      signalHandlers.set(sigName, handler)
    },
    condition: async (pred: () => boolean) => {
      if (pred()) {
        return true
      }
      return nextConditionResult && pred()
    },
    isCancellation: () => false,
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

describe("Milestone 3 Hardened Temporal Workflows: Partial-Wave Saga Rollback, Signal Validation & EDGE_MTLS Discovery", () => {
  beforeEach(() => {
    signalHandlers = new Map()
    nextConditionResult = true
    currentWorkflowId = `wf-order-${DEMO_IDS.tenantFjordBank}-wi-1`
    for (const fn of Object.values(mockActivities)) {
      fn.mockReset()
    }
  })

  it("rolls back completed same-wave sibling items and continues Saga rollback even if one compensation fails (C-06)", async () => {
    const { serviceOrderFulfillmentWorkflow } = await import(
      "../src/temporal/workflows.js"
    )

    mockActivities["transitionServiceOrderStateActivity"]!.mockResolvedValue({
      tenantId: DEMO_IDS.tenantFjordBank,
      state: "OK",
    })
    // Wave 1: vpc-net succeeds
    // Wave 2: pg-primary succeeds, while sibling redis-cache fails in the SAME parallel wave!
    mockActivities["fulfillServiceOrderItemActivity"]!.mockImplementation(
      async (input: ServiceOrderItemChildInput & { childWorkflowId: string }) => {
        if (input.item.itemCode === "redis-cache") {
          throw new Error("Redis cluster quota exceeded in wave 2")
        }
        return {
          tenantId: input.tenantId,
          itemCode: input.item.itemCode,
          childWorkflowId: input.childWorkflowId,
          provisionedResourceUri: input.item.targetCfsUri,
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
          itemCode: "pg-primary",
          orderAction: "ADD",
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
    // Both wave-1 `vpc-net` AND wave-2 sibling `pg-primary` MUST be recorded & rolled back in reverse order!
    expect(out.completedItemCodes).toEqual(["vpc-net", "pg-primary"])
    expect(compensatedOrder).toEqual(["pg-primary", "vpc-net"])
    expect(out.compensatedItemCodes).toEqual(["pg-primary", "vpc-net"])
  })

  it("rejects spoofed cross-tenant / wrong-execution approval signals, cleans up orphans on timeout, and routes EDGE_MTLS discovery via openmsp.discoverTopology (H-09, C-03)", async () => {
    const {
      connectorDiscoverySyncWorkflow,
      incidentTriageWorkflow,
    } = await import("../src/temporal/workflows.js")
    const {
      SIGNAL_APPROVAL_DECIDED,
      SIGNAL_EDGE_COMPLETED,
    } = await import("../src/temporal/contracts.js")

    currentWorkflowId = `wf-triage-${DEMO_IDS.tenantFjordBank}-${DEMO_IDS.workItemFjordBank1042}`
    mockActivities["prepareAndEvaluateTriageActivity"]!.mockImplementation(
      async () => {
        // Send a spoofed cross-tenant approval signal AND a wrong-approvalRequestId signal BEFORE returning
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
          proposedMcpTool: "argocd.rollbackApplication",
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
    })
    mockActivities["cleanupCancelledExecutionActivity"]!.mockResolvedValue({
      tenantId: DEMO_IDS.tenantFjordBank,
      cancelled: true,
    })

    // Simulate 45m quorum timeout because neither spoofed signal matched `(tenantId, agentExecutionId, approvalRequestId)`!
    nextConditionResult = false
    const triageOut = await incidentTriageWorkflow({
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: DEMO_IDS.workItemFjordBank1042,
      alarmId: DEMO_IDS.alarm9001,
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      affectedResourceUri: "sid:resource:k8s:deploy/checkout-api",
      probableCause: "5xx",
      specificProblem: "5xx",
      severity: "CRITICAL",
      taintedUntrustedInput: true,
    })
    expect(triageOut.status).toBe("APPROVAL_REJECTED_OR_EXPIRED")
    // Both recordApprovalRejectionActivity AND cleanupCancelledExecutionActivity MUST be called!
    expect(mockActivities["recordApprovalRejectionActivity"]).toHaveBeenCalledTimes(1)
    expect(mockActivities["cleanupCancelledExecutionActivity"]).toHaveBeenCalledTimes(1)

    // EDGE_MTLS connectorDiscoverySyncWorkflow routes via enqueueEdgeTopologyDiscoveryActivity (`C-03`)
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

    const discOut = await connectorDiscoverySyncWorkflow({
      tenantId: DEMO_IDS.tenantBergenEnergy,
      connectorBindingId: DEMO_IDS.connectorBergenEdgeArgo,
      connectorType: "gitops.argocd",
      executionPlane: "EDGE_MTLS",
      edgeZone: "bergen-grid-edge",
    })
    expect(mockActivities["runConnectorTopologyDiscoveryActivity"]).not.toHaveBeenCalled()
    expect(mockActivities["enqueueEdgeTopologyDiscoveryActivity"]).toHaveBeenCalledTimes(1)
    expect(discOut.assertionsIngested).toBe(7)
  })

  it("advances multi-step On-Call escalation timers and stops immediately upon openmsp.oncall.ack signal", async () => {
    const { onCallEscalationWorkflow } = await import("../src/temporal/workflows.js")
    const { SIGNAL_ONCALL_ACK } = await import("../src/temporal/contracts.js")

    nextConditionResult = false
    mockActivities["advanceOnCallEscalationStepActivity"]!.mockImplementation(
      async (input: { stepNumber: number; exhausted: boolean }) => {
        if (input.stepNumber === 2 && !input.exhausted) {
          signalHandlers.get(SIGNAL_ONCALL_ACK)?.({
            tenantId: DEMO_IDS.tenantFjordBank,
            pageId: "page-001",
            acknowledgedByPseudonymId: DEMO_IDS.actorAstrid,
            resolved: false,
            note: "Investigating checkout latency",
          })
          nextConditionResult = true
        }
        return {
          tenantId: DEMO_IDS.tenantFjordBank,
          pageId: "page-001",
          status: "TRIGGERED",
          currentStep: input.stepNumber,
          alreadyTerminal: false,
        }
      },
    )

    const out = await onCallEscalationWorkflow({
      tenantId: DEMO_IDS.tenantFjordBank,
      pageId: "page-001",
      escalationPolicyId: "pol-001",
      teamId: DEMO_IDS.teamSrePayments,
      summary: "P1 Checkout outage",
      repeatCycles: 1,
      steps: [
        { stepNumber: 1, delaySeconds: 60, targetKind: "schedule", targetId: "sched-1" },
        { stepNumber: 2, delaySeconds: 120, targetKind: "team_lead", targetId: DEMO_IDS.teamSrePayments },
      ],
    })
    expect(out.finalStatus).toBe("ACKNOWLEDGED")
    expect(out.finalStep).toBe(2)
    expect(mockActivities["advanceOnCallEscalationStepActivity"]).toHaveBeenCalledTimes(1)
  })
})

