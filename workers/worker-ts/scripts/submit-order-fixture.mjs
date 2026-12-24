// A single attempt in a fresh process. Read the real dispatch and short-lived
// machine token from stdin, including on redelivery and compensation.
import { readFileSync } from "node:fs"
import { Layer } from "effect"
import { createOpenMspTemporalActivities } from "../dist/temporal/activities.js"
import { makeWebRpcLayer } from "@openmsp/rpc-contracts"
import { makeControlPlaneSecretVaultLayer } from "@openmsp/connector-sdk"

const { url, jwt, dispatch, runId, compensate, finish } = JSON.parse(
  readFileSync(0, "utf8"),
)
if (
  dispatch.taskQueue !== "TEMPORAL_TASK_QUEUE_CATALOG_V3" ||
  dispatch.workflowName !== "serviceOrderFulfillmentWorkflow"
)
  throw Error("unexpected order dispatch")
const { tenantId, workItemId, items } = dispatch.serviceOrderInput
const item = items[0]
const input = { tenantId, workItemId, item, compensate }
const workflowId =
  dispatch.workflowId +
  "-item-" +
  item.itemCode +
  (compensate ? ":compensate" : "")
const auth = { controlPlaneUrl: url, getBearerToken: () => jwt }
const worker = createOpenMspTemporalActivities({
  ...auth,
  k8sConnectorEnabled: true,
  allowLoopbackForLocalTest: true,
  runtimeLayer: Layer.mergeAll(
    makeWebRpcLayer({
      baseUrl: url,
      getHeaders: () => ({ Authorization: "Bearer " + jwt }),
    }),
    makeControlPlaneSecretVaultLayer(auth),
  ),
})

const agentExecutionId = await worker.startOrderRunActivity({
  ...input,
  workflowId,
  runId,
})
const run = { ...input, agentExecutionId }
let result
let error
try {
  result = await worker.applyOrderStepActivity(run)
} catch (e) {
  error = e?.message?.slice(0, 300) || "unknown error"
}
if (finish)
  await worker.finishOrderRunActivity({ ...run, failed: Boolean(error) })
console.log(JSON.stringify({ agentExecutionId, result, error }))
