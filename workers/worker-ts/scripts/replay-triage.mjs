import assert from "node:assert/strict"
import { fileURLToPath } from "node:url"

import { Worker } from "@temporalio/worker"

import { workerTaskQueues } from "../dist/temporal/queues.js"

// Keep the recorded queue and activity names independent of the current bundle.
// A workflow task that is still open forces replay of the submission command.
const taskQueue = {
  name: "TEMPORAL_TASK_QUEUE_TRIAGE_V3",
  kind: "TASK_QUEUE_KIND_NORMAL",
}
const runId = "1099fb19-4da2-453e-aa0a-43f5fec3f907"
const payload = (data) => ({
  payloads: [
    {
      metadata: { encoding: Buffer.from("json/plain").toString("base64") },
      data: Buffer.from(JSON.stringify(data)).toString("base64"),
    },
  ],
})
const events = []
function add(type, attributes) {
  const eventId = String(events.length + 1)
  events.push({
    eventId,
    eventTime: new Date(
      Date.UTC(2026, 4, 19, 1, 0, events.length),
    ).toISOString(),
    eventType: "EVENT_TYPE_" + type.replace(/([A-Z])/g, "_$1").toUpperCase(),
    [type + "EventAttributes"]: attributes,
  })
  return eventId
}
function task(complete = true) {
  const scheduledEventId = add("workflowTaskScheduled", {
    taskQueue,
    startToCloseTimeout: "10s",
    attempt: 1,
  })
  const startedEventId = add("workflowTaskStarted", {
    scheduledEventId,
    identity: "replay",
  })
  if (complete) {
    return add("workflowTaskCompleted", {
      scheduledEventId,
      startedEventId,
      sdkMetadata: { coreUsedFlags: [1, 2, 3] },
      identity: "replay",
    })
  }
}
function activity(id, name, result) {
  const scheduledEventId = add("activityTaskScheduled", {
    activityId: String(id),
    activityType: { name },
    taskQueue,
    startToCloseTimeout: "120s",
    workflowTaskCompletedEventId: task(),
  })
  const startedEventId = add("activityTaskStarted", {
    scheduledEventId,
    identity: "replay",
    attempt: 1,
  })
  add("activityTaskCompleted", {
    scheduledEventId,
    startedEventId,
    result: payload(result),
  })
}
add("workflowExecutionStarted", {
  workflowType: { name: "incidentTriageWorkflow" },
  taskQueue,
  input: payload({
    tenantId: "t",
    workItemId: "wi",
    alarmId: "a",
    connectorBindingId: "b",
    affectedResourceUri: "sid:resource:r:test",
  }),
  workflowTaskTimeout: "10s",
  originalExecutionRunId: runId,
  firstExecutionRunId: runId,
  attempt: 1,
})
activity(1, "prepareAndEvaluateTriageActivity", {
  gateOutcome: "ALLOW_AUTO",
  executionPlane: "CONTROL_PLANE",
  agentExecutionId: "ex",
  connectorBindingId: "b",
  proposedMcpTool: "argocd.rollbackToRevision",
  proposedToolInputJson: "{}",
  actionCapabilityToken: "fixture",
  capabilityTokenJti: "test",
  rootCauseMarkdown: "example",
})
activity(2, "submitProviderRemediationActivity", {
  outcome: "SUBMITTED",
  operationId: "operation-1",
})
activity(3, "verifyRemediationConvergenceActivity", {
  outcome: "CONVERGED",
  converged: true,
  verifiedRevision: "7654321",
  recoverableAlarmIds: ["alarm-1"],
  summary: "Application synced and healthy",
})
task(false)
assert.deepEqual(workerTaskQueues([taskQueue.name]), [taskQueue.name])
const codePath = fileURLToPath(
  new URL("../dist/temporal/workflow-bundle.js", import.meta.url),
)
await Worker.runReplayHistory(
  { workflowBundle: { codePath } },
  { events },
  "wf-triage-t-wi",
)
console.log(`Replayed ${events.length} triage events from ${taskQueue.name}`)
