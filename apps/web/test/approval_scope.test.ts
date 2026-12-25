import { Code } from "@connectrpc/connect"
import { describe, expect, it } from "vitest"
import { validateAmendmentDraft } from "../src/runtime/approval_payload"
import { sameRevision } from "../src/runtime/approvals"
import { demoProposal } from "../src/runtime/demo_approvals"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import { projectApprovalFromProto } from "../src/runtime/openmsp_data"
import { computeBytesSha256Hex } from "../src/runtime/digest"
import { canonicalizeJsonForCompare } from "../src/runtime/json_compare"

const proposal = projectApprovalFromProto(demoProposal())
const payload = JSON.parse(proposal.currentPayloadJson) as Record<
  string,
  string
>

describe("review scope", () => {
  it("invalidates an open review if routing, reviewers, or the affected ticket change", () => {
    for (const change of [
      { connectorBindingVersion: 2n },
      { connectorBindingId: "other" },
      { expectedTargetPreconditionRevision: "after" },
      { targetResourceUris: ["another"] },
      { workItemId: "unrelated" },
      { requiredServices: [] },
      { expiresAtMs: 0 },
    ]) {
      expect(sameRevision(proposal, { ...proposal, ...change })).toBe(false)
    }
    expect(
      sameRevision(proposal, { ...proposal, decisionCount: 1, version: 2n }),
    ).toBe(true)
  })

  it("preserves the target and the observed revision when editing tool input", () => {
    for (const draft of [
      "null",
      "[]",
      "{",
      " ",
      JSON.stringify(payload, null, 2),
      JSON.stringify({ ...payload, target_tenant_id: "new" }),
      JSON.stringify({ ...payload, target_sid_uri: "new" }),
      JSON.stringify({ ...payload, expected_current_revision: undefined }),
      JSON.stringify({ ...payload, expected_resource_version: "other" }),
    ]) {
      expect(
        validateAmendmentDraft(draft, proposal.currentPayloadJson).valid,
      ).toBe(false)
    }
    expect(
      validateAmendmentDraft(
        JSON.stringify({ ...payload, target_revision: "abc1234" }),
        proposal.currentPayloadJson,
      ).valid,
    ).toBe(true)
  })

  it("keeps the demo revision consistent across an edit, retry, and stale vote", async () => {
    const { intelligence } = createDemoFallbackClients({
      getCurrentPersona: () => ({
        role: "msp_operator",
        actorId: "demo-reviewer",
        displayName: "Demo reviewer",
      }),
    })
    const hash = (data: unknown) =>
      computeBytesSha256Hex(
        new TextEncoder().encode(canonicalizeJsonForCompare(data)),
      )
    expect(proposal.currentPayloadJcsSha256).toBe(await hash(payload))
    const next = { ...payload, target_revision: "abc1234" }
    const scope = {
      tenantId: proposal.tenantId,
      approvalRequestId: proposal.id,
      expectedPayloadJcsSha256: proposal.currentPayloadJcsSha256,
    }
    const edit = {
      ...scope,
      idempotencyKey: "edit",
      amendOnly: true,
      modifiedPayloadJson: JSON.stringify(next),
    }
    const edited = await intelligence.decideApprovalRequest(edit)
    expect(edited.approval?.currentPayloadJcsSha256).toBe(await hash(next))
    expect(edited.approval?.connectorBindingVersion).toBe(1n)
    expect(edited.approval?.decisions).toEqual([])
    expect(
      (await intelligence.decideApprovalRequest(edit)).approval?.version,
    ).toBe(2n)
    await expect(
      intelligence.decideApprovalRequest({
        ...scope,
        idempotencyKey: "stale",
        approved: true,
      }),
    ).rejects.toMatchObject({ code: Code.FailedPrecondition })
  })
})
