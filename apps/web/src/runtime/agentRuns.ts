import { Code, ConnectError } from "@connectrpc/connect"
import { type AgentExecution, RpcCallError } from "@openmsp/rpc-contracts"
import { runWithResilientRpc, type ActivePersona } from "./openmsp_data"

export type RunScope = {
  persona: Pick<ActivePersona, "actorId" | "role">
  tenantId: string
  workItemId: string
}

export function runKey({ persona, tenantId, workItemId }: RunScope) {
  return [
    "agent-executions",
    persona.actorId,
    persona.role,
    tenantId,
    workItemId,
  ] as const
}

class UnexpectedRun extends Error {}

export function canKeepHistory(error: unknown) {
  if (error instanceof UnexpectedRun) return false
  if (error instanceof RpcCallError || error instanceof ConnectError)
    return ![
      Code.PermissionDenied,
      Code.Unauthenticated,
      Code.NotFound,
    ].includes(error.code)
  return true
}

function checkRun(
  scope: RunScope,
  run: AgentExecution | undefined,
  id?: string,
) {
  if (
    !run?.id ||
    run.tenantId !== scope.tenantId ||
    run.workItemId !== scope.workItemId
  )
    throw new UnexpectedRun("The returned execution belongs to another ticket.")
  if (id && run.id !== id)
    throw new UnexpectedRun("The response did not match the selected run.")
  return run
}

export async function listRuns(
  scope: RunScope,
  token: string,
  signal: AbortSignal,
) {
  const { tenantId, workItemId } = scope
  const result = await runWithResilientRpc(
    "IntelligenceService.ListAgentExecutions",
    (rpc, request) =>
      rpc.intelligence.listAgentExecutions(
        {
          tenantId,
          workItemId,
          page: { pageSize: token ? 10 : 1, pageToken: token },
        },
        { signal: request },
      ),
    signal,
  )
  const next = result.page?.nextPageToken || undefined
  if (next === token)
    throw new Error("The server repeated this page. Refresh the run history.")
  return { runs: result.executions.map((row) => checkRun(scope, row)), next }
}

export async function getRun(scope: RunScope, id: string, signal: AbortSignal) {
  const data = await runWithResilientRpc(
    "IntelligenceService.GetAgentExecution",
    (rpc, request) =>
      rpc.intelligence.getAgentExecution(
        { tenantId: scope.tenantId, agentExecutionId: id },
        { signal: request },
      ),
    signal,
  )
  return checkRun(scope, data.execution, id)
}

export async function cancelRun(
  scope: RunScope,
  command: {
    tenantId: string
    agentExecutionId: string
    reason: string
    idempotencyKey: string
  },
  signal: AbortSignal,
) {
  const data = await runWithResilientRpc(
    "IntelligenceService.CancelAgentExecution",
    (rpc, request) =>
      rpc.intelligence.cancelAgentExecution(command, { signal: request }),
    signal,
  )
  const updated = checkRun(scope, data.execution, command.agentExecutionId)
  if (updated.status !== "CANCELLED")
    throw new Error("The server did not confirm cancellation.")
  return updated
}
