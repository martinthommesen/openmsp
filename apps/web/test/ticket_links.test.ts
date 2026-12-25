import { Code } from "@connectrpc/connect"
import { DEMO_IDS, WorkItemKind, VisibilityTier } from "@openmsp/rpc-contracts"
import { expect, it } from "vitest"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import { PERSONA_PRESETS } from "../src/runtime/openmsp_data"
import {
  directions,
  linkRequest,
  relatedTicket,
} from "../src/runtime/ticketLinks"
import { candidateTickets } from "../src/runtime/ticketSearch"

const lead = PERSONA_PRESETS.find((p) => p.role === "msp_lead")!
const requester = PERSONA_PRESETS.find((p) => p.role === "client_requester")!
const tenantId = requester.boundTenantId!

async function linkedPair() {
  let persona = lead
  const { operations } = createDemoFallbackClients({
    getCurrentPersona: () => persona,
  })
  const create = async (title: string) => {
    const { workItem } = await operations.createWorkItem({
      tenantId,
      title,
      kind: WorkItemKind.TROUBLE_TICKET,
      priority: 2,
      visibility: VisibilityTier.PUBLIC_REQUESTER,
    })
    return workItem!
  }
  const first = await create("Point of sale"),
    second = await create("Warehouse outage")
  return {
    first,
    second,
    operations,
    requesterView() {
      persona = requester
    },
  }
}

it.each([
  ["blocks", "is blocked by", "blocks"],
  ["is a duplicate of", "has a duplicate in", "duplicate_of"],
  ["is caused by", "causes", "caused_by"],
  ["is mitigated by", "mitigates", "mitigated_by"],
  ["is a known error for", "has a known error in", "known_error_for"],
])(
  "shows both directions of %s and records the intended source",
  async (forward, inverse, kind) => {
    const { first, second, operations } = await linkedPair()
    const request = linkRequest(
      first,
      second,
      directions.find((d) => d.label === forward)!,
    )
    const reverse = linkRequest(
      second,
      first,
      directions.find((d) => d.label === inverse)!,
    )
    expect(request).toEqual({
      tenantId,
      sourceWorkItemId: first.id,
      linkKind: kind,
      targetWorkItemId: second.id,
    })
    expect(reverse).toEqual(request)
    const result = await operations.linkWorkItems({
      ...request,
      idempotencyKey: "join",
    })
    for (const [active, other, label] of [
      [first, second, forward],
      [second, first, inverse],
    ] as const) {
      const { links } = await operations.listWorkItemLinks({
        tenantId,
        workItemId: active.displayKey,
      })
      expect(links).toEqual([result.link])
      expect(relatedTicket(active, links[0]!)).toEqual({
        linkId: result.link!.id,
        label,
        displayKey: other.displayKey,
        id: other.id,
      })
    }
  },
)

it("keeps a replacement link through a lost reply and rejects unrelated endpoints", async () => {
  const { first, second, operations, requesterView } = await linkedPair()
  const command = linkRequest(first, second, directions[0]!)
  const link = (idempotencyKey: string) =>
    operations.linkWorkItems({ ...command, idempotencyKey })
  const reply = await link("first")
  expect(await link("first")).toEqual(reply)
  await expect(link("duplicate")).rejects.toMatchObject({
    code: Code.AlreadyExists,
  })
  await expect(
    operations.linkWorkItems({
      ...command,
      idempotencyKey: "x",
      targetWorkItemId: DEMO_IDS.workItemFjordBank1042,
    }),
  ).rejects.toMatchObject({ code: Code.NotFound })
  await expect(
    operations.linkWorkItems({
      ...command,
      idempotencyKey: "x",
      targetWorkItemId: first.displayKey,
    }),
  ).rejects.toMatchObject({ code: Code.InvalidArgument })
  const remove = { tenantId, idempotencyKey: "remove", linkId: reply.link!.id }
  const receipt = await operations.unlinkWorkItems(remove)
  const replacement = await link("rejoin")
  expect(replacement.link!.id).not.toBe(reply.link!.id)
  expect(await operations.unlinkWorkItems(remove)).toEqual(receipt)
  await expect(
    operations.unlinkWorkItems({ ...remove, idempotencyKey: "late" }),
  ).rejects.toMatchObject({ code: Code.NotFound })
  expect(
    (await operations.listWorkItemLinks({ tenantId, workItemId: first.id }))
      .links,
  ).toEqual([replacement.link])
  expect(() =>
    relatedTicket(first, { ...reply.link!, sourceWorkItemId: "unrelated" }),
  ).toThrow()
  expect(() =>
    relatedTicket(first, { ...reply.link!, linkKind: "unknown" }),
  ).toThrow()
  expect(() =>
    linkRequest(first, { ...second, tenantId: "another" }, directions[0]!),
  ).toThrow()
  requesterView()
  await expect(
    operations.listWorkItemLinks({ tenantId, workItemId: first.id }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
  await expect(link("first")).rejects.toMatchObject({
    code: Code.PermissionDenied,
  })
})

it("keeps an exact key match above partial results", () => {
  const items = Array.from({ length: 20 }, (_, index) => ({
    tenantId,
    id: "t" + index,
    displayKey: "OPS-" + (20 - index),
    title: "Review",
  }))
  expect(candidateTickets(items, " ops-1 ")[0]?.displayKey).toBe("OPS-1")
  expect(candidateTickets(items, "T19")).toEqual([items.at(-1)])
  expect(candidateTickets(items, "other")).toEqual([])
})
