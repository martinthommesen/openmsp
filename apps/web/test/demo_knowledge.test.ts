import { Code } from "@connectrpc/connect"
import { DEMO_IDS, VisibilityTier } from "@openmsp/rpc-contracts"
import { it, expect } from "vitest"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import { PERSONA_PRESETS } from "../src/runtime/openmsp_data"

const tenantId = DEMO_IDS.tenantOsloLogistics
const requester = PERSONA_PRESETS.find((p) => p.role === "client_requester")!
const operator = PERSONA_PRESETS[0]!

it("limits article search, portal citations and direct reads to the same tenant and audience", async () => {
  let persona = operator
  const { catalog } = createDemoFallbackClients({
    getCurrentPersona: () => persona,
  })
  const saved = await catalog.upsertKnowledgeEntry({
    tenantId,
    title: "Kubernetes quotas internal",
    entryKind: "runbook",
    bodyMarkdown: "Available to staff.",
    idempotencyKey: "new",
  })
  persona = requester
  const { results } = await catalog.searchKnowledgeEntries({
    tenantId,
    queryText: "quotas",
  })
  expect(results).toHaveLength(1)
  expect(results[0]).toMatchObject({
    tenantId,
    visibility: VisibilityTier.PUBLIC_REQUESTER,
  })
  const { citedKnowledge } = await catalog.routeConversationalIntent({
    tenantId,
    userUtterance: "quotas",
  })
  expect(citedKnowledge).toEqual(results)
  const direct = await catalog.getKnowledgeEntry({
    tenantId,
    knowledgeEntryId: results[0]!.id,
  })
  expect(direct.entry?.id).toBe(results[0]!.id)
  expect(direct.providerDraft).toBeUndefined()
  await expect(
    catalog.getKnowledgeEntry({
      tenantId,
      knowledgeEntryId: saved.knowledgeEntryId,
    }),
  ).rejects.toMatchObject({ code: Code.NotFound })
  await expect(
    catalog.searchKnowledgeEntries({ tenantId: DEMO_IDS.tenantFjordBank }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
  await expect(
    catalog.deleteKnowledgeEntry({
      tenantId,
      knowledgeEntryId: results[0]!.id,
      idempotencyKey: "delete",
      expectedVersion: results[0]!.version,
    }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
})

it("replays article commands and protects the reviewed source and its separate provider copy", async () => {
  const { catalog } = createDemoFallbackClients({
    getCurrentPersona: () => operator,
  })
  const article = {
    tenantId,
    title: "Restore service for example@tenant.test",
    entryKind: "runbook",
    bodyMarkdown: "  Verify the primary. {{subject:private}}",
    idempotencyKey: "article",
  }
  const entry = await catalog.upsertKnowledgeEntry(article)
  const ref = { tenantId, knowledgeEntryId: entry.knowledgeEntryId }
  const read = () => catalog.getKnowledgeEntry(ref)
  const initial = await read()
  expect(initial.providerDraft?.title).not.toContain("@")
  expect(initial.providerDraft?.bodyMarkdown).not.toContain("private")
  const edit = {
    ...article,
    ...ref,
    idempotencyKey: "changes",
    title: "Recovery steps",
    expectedVersion: entry.version,
  }
  const updated = await catalog.upsertKnowledgeEntry(edit)
  expect(await catalog.upsertKnowledgeEntry(edit)).toEqual(updated)
  expect(updated.version).toBe(entry.version + 1n)
  const remove = {
    ...ref,
    expectedVersion: entry.version,
    idempotencyKey: "delete",
  }
  await expect(catalog.deleteKnowledgeEntry(remove)).rejects.toMatchObject({
    code: Code.Aborted,
  })
  const publish = {
    knowledgeEntryId: entry.knowledgeEntryId,
    sourceTenantId: tenantId,
    expectedSourceVersion: entry.version,
    idempotencyKey: "share",
    sanitizedTitle: "Review procedure",
    sanitizedBodyMarkdown: "  Check the primary",
  }
  await expect(catalog.promoteKnowledgeEntry(publish)).rejects.toMatchObject({
    code: Code.Aborted,
  })
  const current = {
    ...publish,
    idempotencyKey: "share-new",
    expectedSourceVersion: updated.version,
  }
  const shared = await catalog.promoteKnowledgeEntry(current)
  expect(await catalog.promoteKnowledgeEntry(current)).toEqual(shared)
  const { entry: providerEntry } = await catalog.getKnowledgeEntry({
    tenantId,
    knowledgeEntryId: shared.knowledgeEntryId,
  })
  expect(providerEntry).toMatchObject({
    tenantId: "",
    visibility: VisibilityTier.MSP_INTERNAL,
    bodyTokenizedMarkdown: "  Check the primary",
  })
  const deletion = {
    ...remove,
    idempotencyKey: "delete-current",
    expectedVersion: updated.version,
  }
  await catalog.deleteKnowledgeEntry(deletion)
  await catalog.deleteKnowledgeEntry(deletion)
  await expect(read()).rejects.toMatchObject({ code: Code.NotFound })
  await expect(
    catalog.deleteKnowledgeEntry({
      ...remove,
      knowledgeEntryId: providerEntry!.id,
      idempotencyKey: "delete-provider",
    }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
  const results = await catalog.searchKnowledgeEntries({
    tenantId,
    queryText: "Review procedure",
  })
  expect(results.results.map((e) => e.id)).toEqual([providerEntry!.id])
})
