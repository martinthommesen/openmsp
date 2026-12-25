import { timestampMs } from "@bufbuild/protobuf/wkt"
import { Code } from "@connectrpc/connect"
import { DEMO_IDS } from "@openmsp/rpc-contracts"
import { expect, it, vi } from "vitest"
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

it("starts a fresh decision interval for each demo and expires the proposal and live trace together", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout"] })
  try {
    vi.setSystemTime(Date.now() + 2 * 3600_000)
    const { intelligence, sync } = createDemoFallbackClients({
      getCurrentPersona: () => operator,
    })
    const list = (status: string) =>
      intelligence.listApprovalRequests({
        tenantIds: [tenantId],
        status,
        page: { includeTotalCount: true },
      })
    const pending = await list("pending")
    expect(pending.page?.totalCount).toBe(1n)
    const request = pending.items[0]!
    const deadline = timestampMs(request.expiresAt!)
    expect(deadline - Date.now()).toBe(45 * 60_000)
    const byId = { tenantId, approvalRequestId: request.id }
    expect((await intelligence.getApprovalRequest(byId)).approval).toEqual(
      request,
    )
    const live = intelligence
      .streamAgentTrace({ ...run, sinceStepIndex: 3n })
      [Symbol.asyncIterator]()
    expect((await live.next()).value?.frame.stepIndex).toBe(4n)
    const next = live.next()
    await vi.advanceTimersByTimeAsync(deadline - Date.now() - 1)
    expect((await list("PENDING")).items).toEqual([request])
    await vi.advanceTimersByTimeAsync(1)
    expect(await next).toMatchObject({
      done: false,
      value: { frame: { stepIndex: 5n, timestamp: request.expiresAt } },
    })
    expect((await live.next()).done).toBe(true)
    expect((await list("PENDING")).items).toHaveLength(0)
    const expired = {
      ...request,
      status: "EXPIRED",
      version: 2n,
      resolvedAt: request.expiresAt,
    }
    expect((await list("EXPIRED")).items).toEqual([expired])
    expect((await intelligence.getApprovalRequest(byId)).approval).toEqual(
      expired,
    )
    expect(
      (await sync.bootstrapSyncSnapshot({ tenantIds: [tenantId] })).approvals,
    ).toEqual([expired])
    expect((await intelligence.getAgentExecution(run)).execution).toMatchObject(
      { status: "APPROVAL_EXPIRED", completedAt: request.expiresAt },
    )
    await expect(
      intelligence.cancelAgentExecution({ ...run, idempotencyKey: "late" }),
    ).rejects.toMatchObject({ code: Code.FailedPrecondition })
    expect(vi.getTimerCount()).toBe(0)
  } finally {
    vi.useRealTimers()
  }
})

it("keeps the review queue scoped and records each independent vote once", async () => {
  let current = operator
  const { intelligence } = createDemoFallbackClients({
    getCurrentPersona: () => current,
  })
  const list = (page = {}) =>
    intelligence.listApprovalRequests({ tenantIds: [tenantId], page })
  expect((await list()).page?.totalCount).toBe(0n)
  expect((await list({ offset: 1 })).items).toEqual([])
  await expect(list({ pageToken: "unreadable" })).rejects.toMatchObject({
    code: Code.InvalidArgument,
  })
  const proposal = (await list()).items[0]!
  const byId = { tenantId, approvalRequestId: proposal.id }
  const command = {
    ...byId,
    idempotencyKey: "review",
    approved: true,
    decisionReason: "Verified the deployment",
    expectedPayloadJcsSha256: proposal.currentPayloadJcsSha256,
  }
  const voted = await intelligence.decideApprovalRequest(command)
  expect(voted.approval?.status).toBe("PENDING")
  expect(voted.approval?.decisions[0]).toMatchObject({
    decisionReason: command.decisionReason,
    decidedAt: expect.anything(),
    approverIsClientRole: false,
  })
  await expect(
    intelligence.decideApprovalRequest({ ...command, idempotencyKey: "again" }),
  ).rejects.toMatchObject({ code: Code.AlreadyExists })
  current = {
    ...operator,
    role: "client_approver",
    boundTenantId: tenantId,
    actorId: "production-owner",
  }
  await expect(
    intelligence.listApprovalRequests({ forJitPeerReview: true }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
  const approved = await intelligence.decideApprovalRequest({
    ...command,
    decisionReason: "Owner reviewed service",
  })
  expect(approved.approval).toMatchObject({
    status: "APPROVED",
    version: 3n,
    quorum: { satisfiedCfsUris: proposal.quorum!.allProductionCfsUris },
  })
  expect(approved.approval?.decisions).toHaveLength(2)
  current = operator
  expect(await intelligence.decideApprovalRequest(command)).toEqual(voted)
  expect((await intelligence.getApprovalRequest(byId)).approval).toEqual(
    approved.approval,
  )
  expect((await intelligence.getAgentExecution(run)).execution?.status).toBe(
    "COMPLETED",
  )
  current = { ...operator, role: "client_requester", boundTenantId: tenantId }
  await expect(list()).rejects.toMatchObject({ code: Code.PermissionDenied })
  await expect(intelligence.getApprovalRequest(byId)).rejects.toMatchObject({
    code: Code.PermissionDenied,
  })
})
