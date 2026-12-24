import type { OpenMspClients } from "@openmsp/rpc-contracts"
import { useQueryClient } from "@tanstack/react-query"

import {
  projectApprovalMutationResponse,
  refreshCollectionsFromStream,
  runWithResilientRpc,
} from "./openmsp_data"
import { useCommandAttempts } from "./useCommandAttempts"

type Decision = Parameters<
  OpenMspClients["intelligence"]["decideApprovalRequest"]
>[0] & {
  tenantId: string
  approvalRequestId: string
  expectedPayloadJcsSha256: string
}

export function useApprovalDecision(actorId: string) {
  const commands = useCommandAttempts(actorId)
  const query = useQueryClient()
  const decide = async (request: Decision) => {
    if (!request.expectedPayloadJcsSha256.trim()) {
      throw new Error(
        "This proposal has no revision. Refresh it before deciding.",
      )
    }
    const result = await commands.run(
      request.approvalRequestId,
      request,
      async (body, signal) => {
        const response = await runWithResilientRpc(
          "IntelligenceService.DecideApprovalRequest",
          (clients, rpcSignal) =>
            clients.intelligence.decideApprovalRequest(body, {
              signal: rpcSignal,
            }),
          signal,
        )
        const approval = response.approval
        if (
          !approval ||
          approval.id !== request.approvalRequestId ||
          approval.tenantId !== request.tenantId
        ) {
          throw new Error(
            "The decision could not be confirmed for this proposal. Retry with the same details.",
          )
        }
        // A peer may review an access request without a tenant cache grant.
        if (
          approval.subjectKind !== "JIT_BREAK_GLASS" ||
          approval.quorum?.requireClientProdCosign
        )
          await projectApprovalMutationResponse(approval)
        return response
      },
    )
    if (
      result?.approval?.subjectKind === "JIT_BREAK_GLASS" &&
      !result.approval.quorum?.requireClientProdCosign
    ) {
      void query.invalidateQueries({ queryKey: ["jit-peer-requests", actorId] })
      return result
    }
    if (result) {
      void query.invalidateQueries({ queryKey: ["agent-executions"] })
      void query.invalidateQueries({ queryKey: ["timeline"] })
      void refreshCollectionsFromStream().catch(() => {
        // The recorded decision is final. A failed sync is reported by the stream.
      })
    }
    return result
  }
  return { decide, pending: commands.pending }
}
