import { enumToJson } from "@bufbuild/protobuf"
import {
  TemporalTaskQueue,
  TemporalTaskQueueSchema,
} from "@openmsp/rpc-contracts"

// Each bundle polls only queues for histories it can replay.
export const workerTaskQueues = (
  requested: readonly string[] = [],
): string[] => {
  const current = [
    TemporalTaskQueue.TRIAGE_V3,
    TemporalTaskQueue.CATALOG_V3,
    TemporalTaskQueue.DISCOVERY_V2,
  ].map((value) => String(enumToJson(TemporalTaskQueueSchema, value)))
  if (requested.length === 0) return current
  for (const name of requested) {
    if (!current.includes(name)) {
      throw new Error(
        `Worker cannot replay task queue "${name}". Supported queues are ${current.join(", ")}.`,
      )
    }
  }
  return [...new Set(requested)]
}
