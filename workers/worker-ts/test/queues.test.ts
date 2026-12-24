import { expect, it } from "vitest"

import { workerTaskQueues } from "../src/temporal/queues.js"

it("rejects incompatible task queues before polling any history", () => {
  const current = workerTaskQueues()
  expect(current).toEqual([
    "TEMPORAL_TASK_QUEUE_TRIAGE_V3",
    "TEMPORAL_TASK_QUEUE_CATALOG_V3",
    "TEMPORAL_TASK_QUEUE_DISCOVERY_V2",
  ])
  expect(workerTaskQueues([current[0]!, current[0]!])).toEqual([current[0]])
  for (const old of [
    "openmsp.core.triage",
    "openmsp.core.catalog",
    "openmsp.connectors.cloud",
  ]) {
    expect(() => workerTaskQueues([...current, old])).toThrow(old)
  }
})
