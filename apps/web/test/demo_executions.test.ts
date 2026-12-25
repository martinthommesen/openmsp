import { Code } from "@connectrpc/connect"
import { DEMO_IDS } from "@openmsp/rpc-contracts"
import { expect, it } from "vitest"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import { PERSONA_PRESETS } from "../src/runtime/openmsp_data"

const {
  tenantFjordBank: tenantId,
  workItemFjordBank1042: workItemId,
  agentExec701: agentExecutionId,
} = DEMO_IDS
const operator = PERSONA_PRESETS.find((p) => p.role === "msp_lead")!
const run = { tenantId, agentExecutionId }

it("keeps a cancelled demo run and its approval closed after retries", async () => {
  let current = operator
  const { intelligence } = createDemoFallbackClients({
    getCurrentPersona: () => current,
  })
  const get = () => intelligence.getAgentExecution(run)
  const list = () =>
    intelligence.listAgentExecutions({
      tenantId,
      workItemId,
      page: { pageSize: 1 },
    })
  const approval = async () =>
    (
      await intelligence.listApprovalRequests({ tenantIds: [tenantId] })
    ).items.find((a) => a.agentExecutionId === agentExecutionId)!
  const before = await approval()
  const cmd = { ...run, idempotencyKey: "stop", reason: "Stop this deployment" }
  const stopped = await intelligence.cancelAgentExecution(cmd)
  expect((await approval()).status).toBe("EXPIRED")
  expect((await approval()).version).toBe(before.version + 1n)
  expect(await intelligence.cancelAgentExecution(cmd)).toEqual(stopped)
  expect(stopped.execution?.completedAt).toBeDefined()
  expect((await get()).execution).toEqual(stopped.execution)
  expect((await list()).executions).toEqual([stopped.execution])
  await expect(
    intelligence.decideApprovalRequest({
      tenantId,
      approvalRequestId: before.id,
      idempotencyKey: "late",
      approved: true,
      expectedPayloadJcsSha256: before.currentPayloadJcsSha256,
    }),
  ).rejects.toMatchObject({ code: Code.FailedPrecondition })
  await expect(
    intelligence.cancelAgentExecution({ ...cmd, idempotencyKey: "again" }),
  ).rejects.toMatchObject({ code: Code.FailedPrecondition })
  current = PERSONA_PRESETS.find((p) => p.role === "client_approver")!
  for (const load of [
    get,
    list,
    () => intelligence.cancelAgentExecution(cmd),
  ]) {
    await expect(load()).rejects.toMatchObject({ code: Code.PermissionDenied })
  }
})

it("resumes demo trace steps and wakes a live reader on cancellation", async () => {
  const { intelligence } = createDemoFallbackClients({
    getCurrentPersona: () => operator,
  })
  const req = { ...run, sinceStepIndex: 3n }
  const seen: bigint[] = []
  for await (const { frame } of intelligence.streamAgentTrace(req, {
    headers: { "X-OpenMSP-Stream-Mode": "catchup_once" },
  }))
    seen.push(frame!.stepIndex)
  expect(seen).toEqual([4n])
  const read = intelligence.streamAgentTrace(req)[Symbol.asyncIterator]()
  expect((await read.next()).value?.frame.stepIndex).toBe(4n)
  const pending = read.next()
  await intelligence.cancelAgentExecution({
    ...run,
    idempotencyKey: "finish",
    reason: "Customer request",
  })
  expect(await pending).toMatchObject({
    done: false,
    value: { frame: { stepIndex: 5n, summary: "Cancelled by the operator." } },
  })
  expect((await read.next()).done).toBe(true)
})

it("checks the current reviewer's authority before replaying a demo decision", async () => {
  let current = { ...operator, actorId: "reviewer" }
  const { intelligence } = createDemoFallbackClients({
    getCurrentPersona: () => current,
  })
  const proposal = (
    await intelligence.listApprovalRequests({ tenantIds: [tenantId] })
  ).items.find((entry) => entry.agentExecutionId === agentExecutionId)!
  const decision = {
    approvalRequestId: proposal.id,
    tenantId,
    approved: false,
    expectedPayloadJcsSha256: proposal.currentPayloadJcsSha256,
    idempotencyKey: "reject",
  }
  expect(
    (await intelligence.decideApprovalRequest(decision)).approval?.status,
  ).toBe("REJECTED")
  current = { ...current, role: "client_requester" }
  await expect(
    intelligence.decideApprovalRequest(decision),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
})
