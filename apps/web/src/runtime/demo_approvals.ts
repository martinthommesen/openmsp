import { create, clone } from "@bufbuild/protobuf"
import { timestampFromMs, timestampNow } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import {
  ApprovalDecisionRecordSchema,
  ApprovalRequestSummarySchema,
  DEMO_IDS,
  newUuidV7,
  TEMPORAL_WORKER_ID,
  type ApprovalRequestSummary,
  type IntelligenceService,
} from "@openmsp/rpc-contracts"
import type { ActivePersona } from "./openmsp_data"
import { isMspRole, type OidcPersonaRole } from "./persona"
import { validateAmendmentDraft } from "./approval_payload"
import { computeBytesSha256Hex } from "./digest"
import type { DemoCommand } from "./demo_commands"
import { demoExecutions } from "./demo_executions"
import { demoEventPage } from "./demo_pages"

export const paymentsBinding = "23a9df4b-1b4c-5f0d-8e1a-500000000101"
const payload =
  '{"application":"payments-checkout","target_sid_uri":"sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api","target_revision":"7f3d901","expected_current_revision":"a81f2c9"}'

export function demoProposal() {
  const created = Date.now()
  return create(ApprovalRequestSummarySchema, {
    id: DEMO_IDS.approvalApr501,
    version: 1n,
    subjectKind: "AGENT_MCP_ACTION",
    requesterPseudonymId: TEMPORAL_WORKER_ID,
    createdAt: timestampFromMs(created),
    expiresAt: timestampFromMs(created + 45 * 60_000),
    tenantId: DEMO_IDS.tenantFjordBank,
    workItemId: DEMO_IDS.workItemFjordBank1042,
    agentExecutionId: DEMO_IDS.agentExec701,
    mcpToolName: "argocd.rollbackToRevision",
    connectorBindingId: paymentsBinding,
    connectorBindingVersion: 1n,
    expectedTargetPreconditionRevision: "a81f2c9",
    targetResourceUris: [
      "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
    ],
    currentPayloadJson: payload,
    currentPayloadJcsSha256:
      "70299ca5de240a879b0d4bac38e24a9249a9d804320f9e7b520f138c96a9ecd5",
    quorum: {
      requireClientProdCosign: true,
      enforceFourEyes: true,
      allProductionCfsUris: ["sid:cfs:fjordbank:instant-payments"],
    },
    status: "PENDING",
  })
}

export function demoApprovals(
  persona: () => ActivePersona,
  roleFor: (tenant: string) => OidcPersonaRole | undefined,
  bindingCurrent: (apr: ApprovalRequestSummary) => boolean,
  command: DemoCommand,
) {
  const execution = demoExecutions(roleFor, demoProposal(), command)
  const { currentApproval, recordDecision } = execution

  function requireReader(peer = false) {
    const { role } = persona()
    if (
      role === "client_requester" ||
      role === "compliance_auditor" ||
      (peer && !isMspRole(role))
    )
      throw new ConnectError(
        "You cannot inspect this approval queue.",
        Code.PermissionDenied,
      )
  }

  function read({
    tenantId,
    approvalRequestId,
  }: {
    tenantId: string
    approvalRequestId: string
  }) {
    requireReader()
    if (!roleFor(tenantId))
      throw new ConnectError(
        "This tenant is unavailable.",
        Code.PermissionDenied,
      )
    const apr = currentApproval()
    if (apr.tenantId !== tenantId || apr.id !== approvalRequestId)
      throw new ConnectError("Approval not found.", Code.NotFound)
    return apr
  }

  const methods = {
    ...execution.methods,
    getApprovalRequest: (req) => ({ approval: read(req) }),
    listApprovalRequests: async (req) => {
      requireReader(req.forJitPeerReview)
      const status = req.status.trim().toUpperCase()
      if (req.forJitPeerReview && status && status !== "PENDING")
        throw new ConnectError(
          "Peer review only lists pending requests.",
          Code.InvalidArgument,
        )
      const apr = currentApproval()
      // The demo tenant grants temporary access against an active ticket.
      // Its supervised rollback is never a peer access request.
      const visible =
        !req.forJitPeerReview &&
        roleFor(apr.tenantId) &&
        (!req.tenantIds.length || req.tenantIds.includes(apr.tenantId)) &&
        (!status || status === apr.status)
      const { rows, page } = await demoEventPage(
        visible ? [apr] : [],
        req.page,
        (a) => a.createdAt,
      )
      return { items: rows, page }
    },
    decideApprovalRequest: async (req) => {
      const reviewer = persona()
      const modifying = req.amendOnly || req.modifiedPayloadJson !== undefined
      const client =
        reviewer.role === "client_admin" || reviewer.role === "client_approver"
      if (
        (!client && !isMspRole(reviewer.role)) ||
        (modifying && reviewer.role === "client_approver")
      )
        throw new ConnectError(
          "You cannot review this proposal.",
          Code.PermissionDenied,
        )
      const previous = read(req)
      let amendment: { canonical: string; digest: string } | undefined
      if (
        modifying &&
        previous.currentPayloadJcsSha256 === req.expectedPayloadJcsSha256
      ) {
        const parsed = validateAmendmentDraft(
          req.modifiedPayloadJson ?? "",
          previous.currentPayloadJson,
        )
        if (!parsed.valid)
          throw new ConnectError(
            parsed.errorMessage ?? "Make a change before saving.",
            Code.InvalidArgument,
          )
        const digest = await computeBytesSha256Hex(
          new TextEncoder().encode(parsed.canonical),
        )
        amendment = { canonical: parsed.canonical, digest }
      }

      const user = persona()
      if (
        user.actorId !== reviewer.actorId ||
        user.role !== reviewer.role ||
        user.boundTenantId !== reviewer.boundTenantId
      )
        throw new ConnectError(
          "The reviewer changed. Reopen the proposal.",
          Code.FailedPrecondition,
        )
      const apr = read(req)
      return command(req, () => {
        if (
          apr.status !== "PENDING" ||
          apr.currentPayloadJcsSha256 !== req.expectedPayloadJcsSha256
        )
          throw new ConnectError(
            "This proposal changed or closed. Review the current revision.",
            Code.FailedPrecondition,
          )
        if ((modifying || req.approved) && !bindingCurrent(apr))
          throw new ConnectError(
            "The connector changed. Request a new evaluation.",
            Code.FailedPrecondition,
          )
        const approval = clone(ApprovalRequestSummarySchema, apr)
        approval.version++
        if (modifying) {
          if (!amendment)
            throw new ConnectError(
              "Refresh the proposal.",
              Code.FailedPrecondition,
            )
          approval.currentPayloadJson = amendment.canonical
          approval.currentPayloadJcsSha256 = amendment.digest
          approval.lastModifierPseudonymId = user.actorId
          if (!approval.modifierPseudonymIds.includes(user.actorId))
            approval.modifierPseudonymIds.push(user.actorId)
          if (approval.quorum) approval.quorum.satisfiedCfsUris = []
          approval.decisions = []
          recordDecision(approval)
          return { quorumFullySatisfied: false, approval }
        }

        if (
          apr.modifierPseudonymIds.includes(user.actorId) ||
          apr.requesterPseudonymId === user.actorId
        )
          throw new ConnectError(
            "An independent reviewer is required.",
            Code.PermissionDenied,
          )
        if (apr.decisions.some((d) => d.approverPseudonymId === user.actorId))
          throw new ConnectError(
            "You already voted on this revision.",
            Code.AlreadyExists,
          )
        const satisfied =
          req.approved &&
          (!apr.quorum?.requireClientProdCosign ||
            apr.decisions.some(
              (d) => d.approved && d.approverIsClientRole !== client,
            ))
        const services = apr.quorum?.allProductionCfsUris ?? []
        approval.status = !req.approved
          ? "REJECTED"
          : satisfied
            ? "APPROVED"
            : "PENDING"
        if (approval.quorum && satisfied)
          approval.quorum.satisfiedCfsUris = [...services]
        const decidedAt = timestampNow()
        approval.decisions.push(
          create(ApprovalDecisionRecordSchema, {
            id: newUuidV7(),
            approverPseudonymId: user.actorId,
            approved: req.approved,
            approverIsClientRole: client,
            approvedPayloadJcsSha256: apr.currentPayloadJcsSha256,
            satisfiedCfsUris: services,
            decidedAt,
            decisionReason: req.decisionReason,
          }),
        )
        if (approval.status !== "PENDING") approval.resolvedAt = decidedAt
        recordDecision(approval)
        return {
          quorumFullySatisfied: satisfied,
          capabilityTokenJti: satisfied ? newUuidV7() : "",
          approval,
        }
      })
    },
  } satisfies Partial<ServiceImpl<typeof IntelligenceService>>

  function snapshot(tenants: ReadonlySet<string>) {
    const apr = currentApproval()
    return tenants.has(apr.tenantId) && persona().role !== "client_requester"
      ? [apr]
      : []
  }
  return { methods, snapshot }
}
