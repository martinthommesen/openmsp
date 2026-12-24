import {
  callRpc,
  newUuidV7,
  OpenMspRpc,
  OrderItemAction,
  OrderOperationCommand as Command,
  OrderOperationPhase as Phase,
  TracePhase,
  type AdvanceServiceOrderOperationResponse as State,
  type ServiceOrderReceipt,
} from "@openmsp/rpc-contracts"
import { ApplicationFailure } from "@temporalio/common"
import { Effect } from "effect"
import type { OrderRun, ServiceOrderItemChildInput } from "./contracts.js"
import { prepareProvider } from "./provisioners.js"
import { appendTraceFrame } from "./trace.js"

const actions = {
  add: OrderItemAction.ADD,
  modify: OrderItemAction.MODIFY,
  delete: OrderItemAction.DELETE,
  noChange: OrderItemAction.NO_CHANGE,
} as const

function invalid(message: string) {
  return ApplicationFailure.nonRetryable(message, "OrderOperationConflict")
}

function verify(input: OrderRun, s: State) {
  const { item } = input
  return (
    !!s.operationId &&
    s.item?.id === s.operationId &&
    s.item.itemCode === item.itemCode &&
    s.item.blueprintId === item.blueprintId &&
    s.item.targetCfsUri === item.targetCfsUri &&
    s.item.orderAction === actions[item.orderAction] &&
    s.provisioner === item.plan.provisioner &&
    s.connectorBindingId === (item.plan.connectorBindingId ?? "") &&
    String(s.connectorBindingVersion) ===
      (item.plan.connectorBindingVersion ?? "0")
  )
}

const advance = (
  run: OrderRun,
  attemptId: string,
  command: Command,
  receipt?: ServiceOrderReceipt,
) =>
  Effect.gen(function* () {
    const rpc = yield* OpenMspRpc
    const state = yield* callRpc(
      "OperationsService.AdvanceServiceOrderOperation",
      (signal) =>
        rpc.operations.advanceServiceOrderOperation(
          {
            tenantId: run.tenantId,
            orderWorkItemId: run.workItemId,
            itemCode: run.item.itemCode,
            agentExecutionId: run.agentExecutionId,
            compensate: run.compensate,
            attemptId,
            command,
            ...(receipt ? { receipt } : {}),
          },
          { signal },
        ),
    )
    if (!verify(run, state))
      return yield* Effect.fail(
        invalid(
          "The order or its binding no longer matches the accepted plan.",
        ),
      )
    return state
  })

export const startOrderRun = (
  input: ServiceOrderItemChildInput & { workflowId: string; runId: string },
) =>
  Effect.gen(function* () {
    const rpc = yield* OpenMspRpc
    const { execution } = yield* callRpc(
      "IntelligenceService.CreateAgentExecution",
      (signal) =>
        rpc.intelligence.createAgentExecution(
          {
            idempotencyKey: "order-run-" + input.runId,
            tenantId: input.tenantId,
            workItemId: input.workItemId,
            temporalWorkflowId: input.workflowId,
            temporalRunId: input.runId,
          },
          { signal },
        ),
    )
    if (
      !execution?.id ||
      execution.tenantId !== input.tenantId ||
      execution.workItemId !== input.workItemId ||
      execution.temporalWorkflowId !== input.workflowId ||
      execution.temporalRunId !== input.runId
    )
      return yield* Effect.fail(
        invalid("The control plane did not confirm this order execution."),
      )
    return execution.id
  })

function needsReservation(phase: Phase, reverse: boolean) {
  if (reverse)
    return (
      phase === Phase.READY ||
      phase === Phase.REJECTED ||
      phase === Phase.FULFILLED ||
      phase === Phase.APPLIED ||
      phase === Phase.PARTIAL
    )
  return phase === Phase.READY
}

export function applyOrderStep(run: OrderRun, k8sEnabled: boolean) {
  return Effect.scoped(
    Effect.gen(function* () {
      // New for each activity invocation. Redeliveries can only continue from
      // recorded evidence, including on a process with no local state.
      const attemptId = newUuidV7()
      const reverse = run.compensate
      let state = yield* advance(run, attemptId, Command.INSPECT)
      if (needsReservation(state.phase, reverse)) {
        const providerNeeded =
          run.item.plan.provisioner !== "inventory_ledger" &&
          run.item.orderAction !== "noChange" &&
          !(
            reverse &&
            (state.phase === Phase.READY || state.phase === Phase.REJECTED)
          )
        // Validate the binding and obtain credentials before claiming a write.
        const send = providerNeeded
          ? yield* prepareProvider(run, state, k8sEnabled)
          : undefined
        state = yield* advance(run, attemptId, Command.RESERVE)
        if (state.admitted) {
          if (
            !send ||
            state.phase !== (reverse ? Phase.REVERSING : Phase.SUBMITTING)
          )
            return yield* Effect.fail(
              invalid("The provider reservation was not expected."),
            )
          const receipt = yield* send(state, (partial) =>
            advance(run, attemptId, Command.CHECKPOINT, partial).pipe(
              Effect.asVoid,
            ),
          )
          state = yield* advance(run, attemptId, Command.RECORD, receipt).pipe(
            Effect.retry({
              times: 2,
              while: (err) => !(err instanceof ApplicationFailure),
            }),
          )
        }
      }
      if (state.phase === (reverse ? Phase.REVERSED : Phase.APPLIED))
        state = yield* advance(run, attemptId, Command.PUBLISH)
      if (state.phase !== (reverse ? Phase.COMPENSATED : Phase.FULFILLED)) {
        const reason =
          state.phase === Phase.REJECTED
            ? "The provider rejected the operation."
            : state.phase === Phase.PARTIAL
              ? "The provider confirmed only part of the operation."
              : "The order outcome requires reconciliation."
        return yield* Effect.fail(invalid(reason))
      }
      return {
        itemCode: run.item.itemCode,
        mutated:
          state.inventoryPublished ||
          !!(state.receipt && !state.receipt.rejected),
      }
    }),
  )
}

export const finishOrderRun = (run: OrderRun & { failed: boolean }) =>
  Effect.gen(function* () {
    const rpc = yield* OpenMspRpc
    const { tenantId, agentExecutionId, item } = run
    const state = yield* advance(run, newUuidV7(), Command.INSPECT)
    const unknown =
      state.phase === Phase.SUBMITTING || state.phase === Phase.REVERSING
    const success =
      state.phase === (run.compensate ? Phase.COMPENSATED : Phase.FULFILLED)
    const status = success
      ? "COMPLETED"
      : unknown
        ? "RECONCILIATION_REQUIRED"
        : "FAILED"
    const action = run.compensate ? "Rollback" : "Fulfillment"
    const summary =
      action +
      " of " +
      item.itemCode +
      (success
        ? " completed."
        : unknown
          ? " needs provider confirmation."
          : " failed.")
    yield* appendTraceFrame(rpc, {
      tenantId,
      agentExecutionId,
      stepIndex: 1n,
      frameId: agentExecutionId + ":result",
      phase: success ? TracePhase.COMPLETE : TracePhase.ERROR,
      summary,
      tokenizedDetailJson: JSON.stringify({
        executionStatus: status,
        operationId: state.operationId,
        itemCode: item.itemCode,
        provisioner: state.provisioner,
        phase: Phase[state.phase],
      }),
    })
    if (!run.failed && !success)
      return yield* Effect.fail(
        invalid("The operation did not reach the expected final state."),
      )
  })
