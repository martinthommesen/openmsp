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
    page: { pageSize: 1 },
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
