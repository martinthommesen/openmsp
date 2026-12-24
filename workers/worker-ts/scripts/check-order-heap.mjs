// Exercise one long-lived activity runtime with independent modify orders.
// Each response carries a unique prior snapshot to make retention observable.
import assert from "node:assert/strict"
import { randomBytes } from "node:crypto"
import { setImmediate } from "node:timers/promises"
import { createRouterTransport } from "@connectrpc/connect"
import { makeScopedMemorySecretVaultLayer } from "@openmsp/connector-sdk"
import {
  makeClientsFromTransport,
  newUuidV7,
  OpenMspRpc,
  OperationsService,
  OrderItemAction,
  OrderOperationCommand as Command,
  OrderOperationPhase as Phase,
} from "@openmsp/rpc-contracts"
import { Layer } from "effect"
import { createOpenMspTemporalActivities } from "../dist/temporal/activities.js"
import { makeUnconfiguredObserveOnlyReasoningLayer } from "../dist/ai/reasoning.js"

const tenantId = newUuidV7()
const item = {
  itemCode: "inventory",
  blueprintId: newUuidV7(),
  orderAction: "modify",
  plan: { provisioner: "inventory_ledger" },
  reliesOnItemCodes: [],
  targetCfsUri: "sid:cfs:test:inventory",
}
let snapshot
const transport = createRouterTransport(({ service }) =>
  service(OperationsService, {
    advanceServiceOrderOperation(request) {
      const phase = {
        [Command.INSPECT]: Phase.READY,
        [Command.RESERVE]: Phase.APPLIED,
        [Command.PUBLISH]: Phase.FULFILLED,
      }[request.command]
      assert(phase)
      return {
        phase,
        operationId: request.orderWorkItemId,
        provisioner: item.plan.provisioner,
        inventoryPublished: phase === Phase.FULFILLED,
        prior:
          phase === Phase.READY
            ? undefined
            : { operationId: newUuidV7(), characteristicsJson: snapshot },
        item: {
          itemCode: item.itemCode,
          id: request.orderWorkItemId,
          orderAction: OrderItemAction.MODIFY,
          targetCfsUri: item.targetCfsUri,
          blueprintId: item.blueprintId,
        },
      }
    },
  }),
)
const activities = createOpenMspTemporalActivities({
  controlPlaneUrl: "https://unused.invalid",
  getBearerToken: () => "",
  runtimeLayer: Layer.mergeAll(
    Layer.succeed(OpenMspRpc, makeClientsFromTransport(transport)),
    makeUnconfiguredObserveOnlyReasoningLayer(),
    makeScopedMemorySecretVaultLayer({}),
  ),
})

async function sample(count) {
  for (let i = 0; i < count; i++) {
    snapshot = JSON.stringify({ old: randomBytes(12288).toString("base64") })
    const result = await activities.applyOrderStepActivity({
      tenantId,
      item,
      agentExecutionId: newUuidV7(),
      workItemId: newUuidV7(),
      compensate: false,
    })
    assert.equal(result.mutated, true)
  }
  await setImmediate()
  global.gc()
  await setImmediate()
  global.gc()
  return process.memoryUsage().heapUsed
}

const before = await sample(200)
const after = await sample(1600)
const growth = after - before
console.log(
  JSON.stringify({
    warmup: 200,
    orders: 1600,
    priorBytesPerOrder: 16384,
    before,
    after,
    growth,
  }),
)
// Allow normal JIT/runtime fluctuation while detecting a retained 25 MiB.
assert(growth < 8 * 1024 * 1024, "prior snapshots grew with completed orders")
