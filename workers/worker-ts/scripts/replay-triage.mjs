import assert from "node:assert/strict"
import { fileURLToPath } from "node:url"

import { Worker } from "@temporalio/worker"

import { workerTaskQueues } from "../dist/temporal/queues.js"

// Keep the recorded queue and activity names independent of the current bundle.
// A workflow task that is still open forces replay of the submission command.
const taskQueue = {
  name: "TEMPORAL_TASK_QUEUE_TRIAGE_V4",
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
function triageHistory(supervised) {
  const events = []
  let seconds = 0
  function add(type, attributes) {
    const eventId = String(events.length + 1)
    events.push({
      eventId,
      eventTime: new Date(Date.UTC(2026, 4, 19, 1, 0, seconds++)).toISOString(),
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
    gateOutcome: supervised ? "REQUIRE_HUMAN_APPROVAL" : "ALLOW_AUTO",
    approvalRequestId: supervised ? "review-1" : "",
    connectorBindingVersion: "3",
    executionPlane: "CONTROL_PLANE",
    agentExecutionId: "ex",
    connectorBindingId: "b",
    proposedMcpTool: "argocd.rollbackToRevision",
    proposedToolInputJson: "{}",
    actionCapabilityToken: supervised ? "" : "fixture",
    capabilityTokenJti: supervised ? "" : "test",
    rootCauseMarkdown: "example",
  })
  let nextId = 2
  if (supervised) {
    // No signal arrives. A recovery timer must request the stored decision
    // before the workflow can issue a command to the provider.
    const startedEventId = add("timerStarted", {
      timerId: "1",
      startToFireTimeout: "300s",
      workflowTaskCompletedEventId: task(),
    })
    seconds += 299
    add("timerFired", { timerId: "1", startedEventId })
    activity(nextId++, "getActionApprovalDecisionActivity", {
      outcome: "APPROVED",
      approvalRequestId: "review-1",
      approvedPayloadJson: JSON.stringify({ revision: "7654321" }),
      dispatchedEdgeTaskId: "",
    })
  }
  activity(nextId++, "submitProviderRemediationActivity", {
    outcome: "SUBMITTED",
    operationId: "operation-1",
  })
  activity(nextId, "verifyRemediationConvergenceActivity", {
    outcome: "CONVERGED",
    converged: true,
    verifiedRevision: "7654321",
    recoverableAlarmIds: ["alarm-1"],
    summary: "Application synced and healthy",
  })
  task(false)
  return { events }
}

assert.deepEqual(workerTaskQueues([taskQueue.name]), [taskQueue.name])
const codePath = fileURLToPath(
  new URL("../dist/temporal/workflow-bundle.js", import.meta.url),
)
for (const supervised of [false, true]) {
  const history = triageHistory(supervised)
  await Worker.runReplayHistory(
    { workflowBundle: { codePath } },
    history,
    "wf-triage-t-wi",
  )
  console.log(
    `Replayed ${history.events.length} triage events from ${taskQueue.name}`,
  )
}
