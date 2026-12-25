import { Code } from "@connectrpc/connect"
import { DEMO_IDS } from "@openmsp/rpc-contracts"
import { it, expect } from "vitest"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import { PERSONA_PRESETS } from "../src/runtime/openmsp_data"
import {
  parseEntryRange,
  entryProof,
  sealedBatch,
  ledgerPage,
  batchPage,
} from "../src/runtime/audit_history"

const tenantId = DEMO_IDS.tenantFjordBank
const other = DEMO_IDS.tenantOsloLogistics

it("keeps sequence bounds exact through the last int64 and rejects ambiguous or oversized ranges", () => {
  const max = 9223372036854775807n
  expect(parseEntryRange("9007199254740993", "")).toEqual({
    fromSeq: 9007199254740993n,
    toSeq: 9007199254741092n,
  })
  expect(parseEntryRange(" 9223372036854775806 ", "")).toEqual({
    fromSeq: max - 1n,
    toSeq: max,
  })
  for (const from of ["0", "-1", "", "1e3", "1.0", "9223372036854775808"])
    expect(parseEntryRange(from, "")).toMatchObject({ field: "from" })
  for (const to of ["0", "101", "202", "200.1", "-5"])
    expect(parseEntryRange("102", to)).toMatchObject({ field: "to" })
  expect(parseEntryRange("102", "201")).toEqual({ fromSeq: 102n, toSeq: 201n })
})

it("scopes sample batches, cursors, payloads and retry receipts to the selected tenant", async () => {
  let actor = PERSONA_PRESETS[0]!
  const { audit } = createDemoFallbackClients({
    getCurrentPersona: () => actor,
  })
  const read = await audit.listAuditEntries({
    tenantId,
    metadataOnly: true,
    descending: true,
  })
  const { seals, headSeq } = ledgerPage(tenantId, null, read)
  expect(
    read.entries.every((row) => row.decryptedForensicPayloadJson === ""),
  ).toBe(true)
  expect(seals.at(-1)?.tenantSeq).toBe(headSeq)
  expect(() => ledgerPage(other, null, read)).toThrow()
  const request = { tenantId, tenantSeq: headSeq }
  await expect(audit.getMerkleProof(request)).rejects.toMatchObject({
    code: Code.NotFound,
  })
  const cmd = { tenantId, idempotencyKey: "manual" }
  const receipt = await audit.sealMerkleAnchor(cmd)
  expect(sealedBatch(tenantId, receipt)).toMatchObject({
    fromSeq: 5n,
    toSeq: 5n,
  })
  expect(() => sealedBatch(other, receipt)).toThrow()
  expect(() =>
    sealedBatch(tenantId, { ...receipt, noUnanchoredEntries: true }),
  ).toThrow()
  const empty = await audit.sealMerkleAnchor({ ...cmd, idempotencyKey: "next" })
  expect(sealedBatch(tenantId, empty)).toBeNull()
  expect(await audit.sealMerkleAnchor(cmd)).toEqual(receipt)
  expect((await audit.listAuditEntries({ tenantId })).headSeq).toBe(headSeq)
  const proof = await audit.getMerkleProof(request)
  expect(entryProof(seals.at(-1)!, proof).anchor).toEqual(receipt.anchor)
  expect(() => entryProof(seals[0]!, proof)).toThrow()
  expect(() =>
    entryProof(seals.at(-1)!, { ...proof, entryHashSha256: "unexpected" }),
  ).toThrow()
  const page = await audit.listMerkleAnchors({
    tenantId,
    page: { pageSize: 1, includeTotalCount: true },
  })
  const first = batchPage(tenantId, "", page)
  expect(first.total).toBe(2n)
  expect(first.next).toBeTruthy()
  const resume = { pageToken: first.next, includeTotalCount: true }
  const next = await audit.listMerkleAnchors({ tenantId, page: resume })
  expect(batchPage(tenantId, first.next, next).anchors[0]?.toSeq).toBe(4n)
  expect(
    (await audit.listMerkleAnchors({ tenantId: other })).anchors,
  ).toHaveLength(0)
  await expect(
    audit.listMerkleAnchors({ tenantId: other, page: resume }),
  ).rejects.toMatchObject({ code: Code.InvalidArgument })
  await expect(
    audit.listAuditEntries({ tenantId, page: resume }),
  ).rejects.toMatchObject({ code: Code.InvalidArgument })
  const verified = await audit.verifyAuditChain({ tenantId })
  expect(verified).toMatchObject({
    verifiedEntryCount: headSeq,
    verifiedAnchorCount: 2n,
    chainIntact: false,
  })
  actor = PERSONA_PRESETS[2]!
  expect(
    (await audit.listAuditEntries({ tenantId })).entries[0]
      ?.decryptedForensicPayloadJson,
  ).toBe("")
  await expect(audit.sealMerkleAnchor(cmd)).rejects.toMatchObject({
    code: Code.PermissionDenied,
  })
  await expect(
    audit.listAuditEntries({ tenantId: other }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
})
