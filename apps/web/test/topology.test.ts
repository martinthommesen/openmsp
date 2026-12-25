import { Code } from "@connectrpc/connect"
import {
  AssertionKind,
  DEMO_IDS,
  FreshnessPolicy,
  SidEntityLayer,
} from "@openmsp/rpc-contracts"
import { it, expect } from "vitest"

import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import { PERSONA_PRESETS } from "../src/runtime/openmsp_data"

const operator = PERSONA_PRESETS.find((p) => p.role === "msp_lead")!
const bank = DEMO_IDS.tenantFjordBank
const oslo = DEMO_IDS.tenantOsloLogistics
const demo = () =>
  createDemoFallbackClients({ getCurrentPersona: () => operator }).topology
const aliasUri = "monitor://payments/latency"
const canonicalSidUri = "sid:resource:edge-1"

it("uses the requested demo inventory, page, layer and alias for every graph lookup", async () => {
  const api = demo()
  const first = await api.listNodes({
    tenantId: bank,
    sidLayer: SidEntityLayer.RESOURCE,
    page: { pageSize: 1, includeTotalCount: true },
  })
  expect(first.page?.totalCount).toBe(2n)
  const second = await api.listNodes({
    tenantId: bank,
    sidLayer: SidEntityLayer.RESOURCE,
    page: { pageSize: 1, pageToken: first.page!.nextPageToken },
  })
  expect(first.nodes[0]!.sidUri).not.toBe(second.nodes[0]!.sidUri)
  for (const n of [...first.nodes, ...second.nodes]) {
    expect(n.sidLayer).toBe(SidEntityLayer.RESOURCE)
    expect(n.tenantId).toBe(bank)
  }
  const alias = (await api.listEntityAliases({ tenantId: bank })).aliases[0]!
  expect(alias.revision).toBeTruthy()
  const targetSidUris = [alias.aliasUri]
  expect(
    (await api.getBlastRadius({ targetTenantId: bank, targetSidUris }))
      .authorizedImpactedServices[0]?.tenantId,
  ).toBe(bank)
  expect(
    (
      await api.correlateRecentChanges({
        tenantId: bank,
        originSidUri: alias.aliasUri,
      })
    ).changes,
  ).toHaveLength(1)
  for (const [tenantId, originSidUri] of [
    [bank, "sid:party:unknown"],
    [oslo, alias.aliasUri],
  ] as const) {
    const result = await api.getBlastRadius({
      targetTenantId: tenantId,
      targetSidUris: [originSidUri],
    })
    expect(result.redactedSummary?.unresolvedTargetCount).toBe(1)
    expect(result.subgraphNodes).toEqual([])
    expect(result.authorizedImpactedServices).toEqual([])
    expect(
      (await api.correlateRecentChanges({ tenantId, originSidUri })).changes,
    ).toEqual([])
  }
  await expect(
    api.listNodes({ tenantId: DEMO_IDS.tenantNordicDefense }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
})

it("continues after the last UTF-8 alias even when earlier mappings change", async () => {
  const api = demo()
  const tenantId = oslo
  const add = (idempotencyKey: string, names: string[]) =>
    api.upsertEntityAliases({
      tenantId,
      idempotencyKey,
      aliases: names.map((name) => ({
        aliasUri: "monitor://" + name,
        canonicalSidUri,
      })),
    })
  await add("unicode", ["🚚", "ß", "ø", "\uE000", "a"])
  const read = { tenantId, canonicalSidUri }
  const first = await api.listEntityAliases({ ...read, page: { pageSize: 2 } })
  expect(first.aliases.map((a) => a.aliasUri)).toEqual([
    "monitor://a",
    "monitor://ß",
  ])
  expect(first.page?.totalCount).toBe(0n)
  const last = first.aliases.at(-1)!
  const page = {
    pageSize: 2,
    pageToken: first.page!.nextPageToken,
    includeTotalCount: true,
  }
  await api.deleteEntityAlias({
    tenantId,
    aliasUri: last.aliasUri,
    expectedRevision: last.revision,
    idempotencyKey: "remove",
  })
  const again = () => api.listEntityAliases({ ...read, page })
  const second = await again()
  expect(second.aliases.map((a) => a.aliasUri)).toEqual([
    "monitor://ø",
    "monitor://\uE000",
  ])
  expect(second.page?.totalCount).toBe(4n)
  await add("earlier", ["Z", "B"])
  const updated = await again()
  expect(updated.aliases).toEqual(second.aliases)
  expect(updated.page?.totalCount).toBe(6n)
  const end = await api.listEntityAliases({
    ...read,
    page: { pageToken: updated.page!.nextPageToken },
  })
  expect(end.aliases.map((a) => a.aliasUri)).toEqual(["monitor://🚚"])
  expect(end.page?.nextPageToken).toBe("")
  for (const request of [
    () => api.listEntityAliases({ tenantId, page }),
    () => api.listEntityAliases({ ...read, tenantId: bank, page }),
    () => api.listNodes({ tenantId, page }),
    () => api.listEntityAliases({ ...read, page: { ...page, offset: 1 } }),
  ])
    await expect(request()).rejects.toMatchObject({
      code: Code.InvalidArgument,
    })
})

it("bounds the default demo inventory and keeps the node token scoped to its filters", async () => {
  const api = demo()
  const tenantId = oslo
  const subtype = "Probe"
  const sidLayer = SidEntityLayer.RESOURCE
  const ids = Array.from(
    { length: 103 },
    (_, i) => "sid:resource:probe-" + String(i).padStart(3, "0"),
  )
  await api.ingestAssertions({
    tenantId,
    idempotencyKey: "many",
    assertions: ids.map((subjectUri) => ({
      assertionKind: AssertionKind.NODE_UPSERT,
      subjectUri,
      subjectLayer: sidLayer,
      subjectSubtype: subtype,
      freshnessPolicy: FreshnessPolicy.HUMAN_ATTESTED,
      attributesJson: JSON.stringify({ display_name: subjectUri }),
    })),
  })
  const list = { tenantId, subtype, sidLayer }
  const first = await api.listNodes(list)
  expect(first.nodes.map((n) => n.sidUri)).toEqual(ids.slice(0, 100))
  const page = { pageToken: first.page!.nextPageToken }
  expect(
    (await api.listNodes({ ...list, page })).nodes.map((n) => n.sidUri),
  ).toEqual(ids.slice(100))
  for (const request of [
    { tenantId, subtype },
    { tenantId, sidLayer },
  ]) {
    await expect(api.listNodes({ ...request, page })).rejects.toMatchObject({
      code: Code.InvalidArgument,
    })
  }
})

it("keeps alias mutations tenant-local, atomic, idempotent and conditional on the displayed revision", async () => {
  const api = demo()
  const create = {
    tenantId: oslo,
    idempotencyKey: "create",
    aliases: [{ aliasUri, canonicalSidUri }],
  }
  const read = async () =>
    (await api.listEntityAliases({ tenantId: oslo })).aliases
  await api.upsertEntityAliases(create)
  const [saved] = await read()
  await api.upsertEntityAliases(create)
  expect(await read()).toEqual([saved])
  expect(
    (await api.listEntityAliases({ tenantId: bank, canonicalSidUri })).aliases,
  ).toEqual([])
  await expect(
    api.upsertEntityAliases({
      ...create,
      idempotencyKey: "conflict",
      aliases: [
        { aliasUri: "https://new", canonicalSidUri },
        ...create.aliases,
      ],
    }),
  ).rejects.toMatchObject({ code: Code.Aborted })
  await expect(
    api.upsertEntityAliases({
      ...create,
      idempotencyKey: "chain",
      aliases: [
        { aliasUri: canonicalSidUri, canonicalSidUri: "sid:resource:base" },
      ],
    }),
  ).rejects.toMatchObject({ code: Code.InvalidArgument })
  expect(await read()).toEqual([saved])
  await api.upsertEntityAliases({
    ...create,
    idempotencyKey: "edit",
    aliases: [{ ...saved!, canonicalSidUri: "sid:resource:replacement" }],
  })
  const [current] = await read()
  const remove = {
    tenantId: oslo,
    idempotencyKey: "delete",
    aliasUri,
    expectedRevision: current!.revision,
  }
  await expect(
    api.deleteEntityAlias({ ...remove, expectedRevision: saved!.revision }),
  ).rejects.toMatchObject({ code: Code.Aborted })
  await api.deleteEntityAlias(remove)
  await api.deleteEntityAlias(remove)
  expect(await read()).toEqual([])
})

it("distinguishes a newly attested resource with no dependencies from an unresolved URI", async () => {
  const api = demo()
  const tenantId = oslo
  const a = {
    assertionKind: AssertionKind.NODE_UPSERT,
    subjectLayer: SidEntityLayer.RESOURCE,
    subjectUri: canonicalSidUri,
    subjectSubtype: "Probe",
    freshnessPolicy: FreshnessPolicy.HUMAN_ATTESTED,
    attributesJson: JSON.stringify({ display_name: "Remote probe" }),
  }
  const payload = { tenantId, idempotencyKey: "attest", assertions: [a] }
  await expect(
    api.ingestAssertions({
      ...payload,
      assertions: [a, { ...a, attributesJson: "!" }],
    }),
  ).rejects.toMatchObject({ code: Code.InvalidArgument })
  await expect(
    api.getNode({ tenantId, sidUri: canonicalSidUri }),
  ).rejects.toMatchObject({ code: Code.NotFound })
  await api.ingestAssertions(payload)
  const result = await api.getBlastRadius({
    targetTenantId: tenantId,
    targetSidUris: [canonicalSidUri],
  })
  expect(result.redactedSummary?.unresolvedTargetCount).toBe(0)
  expect(result.authorizedImpactedServices).toEqual([])
  expect(result.subgraphNodes[0]?.displayName).toBe("Remote probe")
})

it("walks dependency paths for impact and history and all edges for a bounded subgraph", async () => {
  const api = demo()
  const tenantId = bank
  const { aliases } = await api.listEntityAliases({ tenantId })
  const { aliasUri, canonicalSidUri } = aliases[0]!
  const database = "sid:resource:rds:payments-pg-primary"
  const party = "sid:party:fjordbank-retail"
  const service = (await api.listPortalServices({ tenantId })).services[0]!
    .sidUri
  const impact = (...targetSidUris: string[]) =>
    api.getBlastRadius({ targetTenantId: tenantId, targetSidUris })
  const selected = await impact(
    aliasUri,
    canonicalSidUri,
    "  " + aliasUri + " ",
  )
  expect(selected.matchedTargetSidUris).toEqual([canonicalSidUri])
  expect(selected.authorizedImpactedServices[0]?.minHopDistance).toBe(2)
  expect(
    (await impact(database)).authorizedImpactedServices[0]?.minHopDistance,
  ).toBe(3)
  expect((await impact(party)).authorizedImpactedServices).toEqual([])
  const history = async (
    originSidUri: string,
    maxHops = 0,
    lookbackSeconds = 0,
  ) =>
    (
      await api.correlateRecentChanges({
        tenantId,
        originSidUri,
        maxHops,
        lookbackSeconds,
      })
    ).changes
  expect((await history(aliasUri))[0]?.dependencyHopsFromOrigin).toBe(0)
  expect((await history(database))[0]?.dependencyHopsFromOrigin).toBe(1)
  expect(await history(service, 1)).toEqual([])
  expect((await history(service, 2))[0]?.dependencyHopsFromOrigin).toBe(2)
  expect(await history(service, 2, 3)).toEqual([])
  expect(await history(party)).toEqual([])
  const group = await api.getServiceSubgraph({
    tenantId,
    rootSidUri: party,
    maxDepth: 1,
  })
  expect(group.nodes.map((n) => n.sidUri)).toEqual([service, party])
  expect(group.edges.map((e) => e.predicate)).toEqual(["SUBSCRIBES_TO"])
  const aroundAlias = await api.getServiceSubgraph({
    tenantId,
    rootSidUri: aliasUri,
    maxDepth: 1,
  })
  expect(aroundAlias.edges).toHaveLength(3)
  expect(aroundAlias.nodes.map((n) => n.sidUri)).toContain(canonicalSidUri)
  expect(aroundAlias.nodes.map((n) => n.sidUri)).not.toContain(service)
  expect(
    (
      await api.getServiceSubgraph({
        tenantId,
        rootSidUri: "sid:resource:unknown",
      })
    ).nodes,
  ).toEqual([])
  for (const request of [
    () => history(aliasUri, 7),
    () => history(aliasUri, -1),
    () => history(aliasUri, 1, 604801),
    () => history(aliasUri, 1, -1),
    () => history("   "),
    () => api.getNode({ tenantId, sidUri: "  " }),
    () =>
      api.getServiceSubgraph({ tenantId, rootSidUri: aliasUri, maxDepth: 7 }),
    () => api.getServiceSubgraph({ tenantId, rootSidUri: "  " }),
  ])
    await expect(request()).rejects.toMatchObject({
      code: Code.InvalidArgument,
    })
})
