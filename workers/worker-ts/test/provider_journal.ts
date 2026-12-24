import { Code, ConnectError } from "@connectrpc/connect"
import { computeJcsSha256Hex } from "@openmsp/connector-sdk"
import {
  type ReserveProviderOperationRequest,
  type RecordProviderOutcomeRequest,
  newUuidV7,
} from "@openmsp/rpc-contracts"

// One control plane shared by multiple independent worker runtimes.
export function providerJournal() {
  const rows = new Map<
    string,
    { operationId: string; intent: string; output: string }
  >()
  const key = (req: { tenantId: string; agentExecutionId: string }) =>
    req.tenantId + "/" + req.agentExecutionId
  return {
    reserveProviderOperation: (req: ReserveProviderOperationRequest) => {
      const intent = computeJcsSha256Hex([
        req.connectorBindingId,
        String(req.connectorBindingVersion),
        req.operationName,
        req.capabilityTokenJti,
        req.approvalRequestId,
        JSON.parse(req.inputJson),
        req.expectedPreconditionRevision,
        req.workItemId,
      ])
      const existing = rows.get(key(req))
      if (existing) {
        if (existing.intent !== intent)
          throw new ConnectError("changed provider intent", Code.AlreadyExists)
        return {
          operationId: existing.operationId,
          acquired: false,
          providerOutputJson: existing.output,
        }
      }
      const operationId = newUuidV7()
      rows.set(key(req), { operationId, intent, output: "" })
      return { operationId, acquired: true }
    },
    recordProviderOutcome: (req: RecordProviderOutcomeRequest) => {
      const entry = rows.get(key(req))
      if (
        !entry ||
        entry.operationId !== req.operationId ||
        (entry.output && entry.output !== req.providerOutputJson)
      )
        throw new ConnectError(
          "unknown operation or conflicting outcome",
          Code.AlreadyExists,
        )
      entry.output = req.providerOutputJson
      return {}
    },
  }
}
