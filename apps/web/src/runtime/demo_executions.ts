import { create } from "@bufbuild/protobuf"
import {
  timestampFromMs,
  timestampMs,
  timestampNow,
  type Timestamp,
} from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import {
  AgentExecutionSchema,
  type ApprovalRequestSummary,
  AutonomyTier,
  type IntelligenceService,
  TracePhase,
} from "@openmsp/rpc-contracts"
import type { DemoCommand } from "./demo_commands"
import { demoEventPage } from "./demo_pages"
import { isMspRole, type OidcPersonaRole } from "./persona"

export function demoExecutions(
  roleFor: (tenant: string) => OidcPersonaRole | undefined,
  proposal: ApprovalRequestSummary,
  command: DemoCommand,
) {
  const { agentExecutionId: id, tenantId, workItemId } = proposal
  const created = timestampMs(proposal.createdAt!) - 60000
  let run = create(AgentExecutionSchema, {
    id,
    tenantId,
    workItemId,
    temporalWorkflowId: "wf-triage-fb-inc-1042",
    temporalRunId: "triage-1042-1",
    effectiveTier: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
    llmProviderModel: "ollama-eu-north/qwen2.5-coder:32b",
    status: "AWAITING_HUMAN_APPROVAL",
    rootCauseTokenizedMd:
      "ArgoCD commit a81f2c9 increased DB_POOL_MAX to 60 across 6 pods, exhausting cnpg/payments-pg-primary (max_connections=200).",
    createdAt: timestampFromMs(created),
  })
  const steps = [
    {
      phase: TracePhase.OBSERVE,
      summary:
        "Prometheus reported 199 active connections out of 200 on the primary database.",
    },
    {
      phase: TracePhase.GRAPH_CORRELATE,
      summary:
        "A change to Argo CD revision a81f2c9 preceded the alert by seven minutes.",
    },
    {
      phase: TracePhase.OPA_GATE,
      summary:
        "Policy requires human approval to roll back the Argo CD revision.",
    },
    {
      phase: TracePhase.AWAITING_APPROVAL,
      summary:
        "Requested signatures from an MSP operator and the FjordBank production owner.",
    },
  ].map((step, i) => ({
    ...step,
    stepIndex: BigInt(i + 1),
    frameId: "frame-" + (i + 1),
    timestamp: timestampFromMs(created + i * 20000),
  }))
  const waiters = new Set<() => void>()
  function finish(
    status:
      "COMPLETED" | "CANCELLED" | "APPROVAL_REJECTED" | "APPROVAL_EXPIRED",
    summary: string,
    completedAt = timestampNow(),
  ) {
    run = { ...run, status, completedAt }
    steps.push({
      stepIndex: BigInt(steps.length + 1),
      frameId: "result",
      timestamp: completedAt,
      phase:
        status === "APPROVAL_EXPIRED" ? TracePhase.ERROR : TracePhase.COMPLETE,
      summary,
    })
    for (const wake of waiters) wake()
  }

  // Each demo has one supervised action. Queries, snapshots and the stream
  // advance it against the same deadline, even after a suspended browser tab.
  const deadline = timestampMs(proposal.expiresAt!)
  function closePending(at: Timestamp) {
    if (proposal.status === "PENDING") {
      proposal = {
        ...proposal,
        version: proposal.version + 1n,
        status: "EXPIRED",
        resolvedAt: at,
      }
    }
  }

  function currentApproval() {
    if (proposal.status === "PENDING" && Date.now() >= deadline) {
      closePending(proposal.expiresAt!)
      finish(
        "APPROVAL_EXPIRED",
        "The decision deadline passed without approval.",
        proposal.expiresAt,
      )
    }
    return proposal
  }

  function requireOperator(tenant: string) {
    const role = roleFor(tenant)
    if (!role || !isMspRole(role))
      throw new ConnectError(
        "Agent execution access required.",
        Code.PermissionDenied,
      )
  }
  function requireRun(req: { tenantId: string; agentExecutionId: string }) {
    requireOperator(req.tenantId)
    if (req.tenantId !== tenantId || req.agentExecutionId !== id)
      throw new ConnectError("Execution not found.", Code.NotFound)
    currentApproval()
  }

  const methods = {
    listAgentExecutions: async (req) => {
      requireOperator(req.tenantId)
      currentApproval()
      const matching =
        req.tenantId === tenantId &&
        (!req.workItemId || req.workItemId === workItemId)
      const { rows, page } = await demoEventPage(
        matching ? [run] : [],
        req.page,
        (execution) => execution.createdAt,
      )
      return { executions: rows, page }
    },
    getAgentExecution: (req) => {
      requireRun(req)
      return { execution: run }
    },
    cancelAgentExecution: (req) => {
      requireRun(req)
      return command(req, () => {
        if (run.completedAt)
          throw new ConnectError(
            "Execution already finished.",
            Code.FailedPrecondition,
          )
        finish("CANCELLED", "Cancelled by the operator.")
        closePending(run.completedAt!)
        return {
          execution: run,
          auditSeal: { entryHash: "ca9ce11ed000112233445566778899aa" },
        }
      })
    },
    streamAgentTrace: async function* (req, ctx) {
      requireRun(req)
      if (req.sinceStepIndex < 0n)
        throw new ConnectError("Invalid trace position.", Code.InvalidArgument)
      const once =
        ctx.requestHeader.get("X-OpenMSP-Stream-Mode") === "catchup_once"
      let cursor = req.sinceStepIndex
      while (!ctx.signal.aborted) {
        requireRun(req)
        const last = steps.length
        for (const frame of steps.slice(0, last)) {
          if (frame.stepIndex > cursor) {
            cursor = frame.stepIndex
            yield { frame }
          }
        }
        if (once || ctx.signal.aborted) return
        if (steps.length !== last) continue
        if (run.completedAt) return
        await new Promise<void>((resolve) => {
          const wake = () => {
            clearTimeout(timer)
            waiters.delete(wake)
            ctx.signal.removeEventListener("abort", wake)
            resolve()
          }
          const timer = setTimeout(wake, Math.max(1, deadline - Date.now()))
          waiters.add(wake)
          ctx.signal.addEventListener("abort", wake, { once: true })
        })
      }
    },
  } satisfies Partial<ServiceImpl<typeof IntelligenceService>>
  function recordDecision(approval: ApprovalRequestSummary) {
    proposal = approval
    if (approval.status === "APPROVED")
      finish(
        "COMPLETED",
        "Rollback verified after approval.",
        approval.resolvedAt,
      )
    if (approval.status === "REJECTED")
      finish("APPROVAL_REJECTED", "Approval rejected.", approval.resolvedAt)
  }
  return { methods, currentApproval, recordDecision }
}
