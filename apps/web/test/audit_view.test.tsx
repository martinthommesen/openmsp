// @vitest-environment jsdom
import {
  Code,
  ConnectError,
  createRouterTransport,
  type ServiceImpl,
} from "@connectrpc/connect"
import {
  AuditService,
  DEMO_IDS,
  makeClientsFromTransport,
} from "@openmsp/rpc-contracts"
import { act } from "react"
import { afterEach, expect, it } from "vitest"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import { PERSONA_PRESETS } from "../src/runtime/openmsp_data"
import {
  actions,
  waitFor,
  waitForText,
  findLabeledControl,
  setControlValue,
} from "./dom"
import {
  cleanupTestSession,
  setupTestSessionWithClients,
  mountAppAt,
  selectTargetTenant,
} from "./workspace"

afterEach(cleanupTestSession)

const tenantId = DEMO_IDS.tenantFjordBank
const anchor = {
  id: 1n,
  tenantId,
  fromSeq: 1n,
  toSeq: 1n,
  merkleRootSha256: "root",
  wormObjectUri: "s3://archive/batch",
}
const seal = {
  tenantId,
  tenantSeq: 1n,
  action: "tenant.created",
  entryHash: "entry-one",
}
async function openLedger(methods: Partial<ServiceImpl<typeof AuditService>>) {
  const demo = createDemoFallbackClients({
    getCurrentPersona: () => PERSONA_PRESETS[0]!,
  })
  const { audit } = makeClientsFromTransport(
    createRouterTransport(({ service }) =>
      service(AuditService, {
        listAuditEntries: () => ({ headSeq: 1n, entries: [{ seal }] }),
        listMerkleAnchors: () => ({ anchors: [] }),
        ...methods,
      }),
    ),
  )
  await setupTestSessionWithClients({ ...demo, audit })
  const { host } = await mountAppAt("/governance-audit")
  await selectTargetTenant(host, tenantId)
  await waitForText(host, seal.action)
  return { host, ...actions(host) }
}

it("recovers the reserved batch with the same key and never confirms an incomplete receipt", async () => {
  const keys: string[] = []
  const { host, press, button } = await openLedger({
    sealMerkleAnchor(req) {
      keys.push(req.idempotencyKey)
      if (keys.length === 1)
        throw new ConnectError("Reply lost", Code.Unavailable)
      if (keys.length === 2) return {}
      if (keys.length === 3) return { anchor }
      return { noUnanchoredEntries: true }
    },
    listMerkleAnchors: () =>
      keys.length >= 3 ? { anchors: [anchor], page: { totalCount: 1n } } : {},
  })
  await press("Seal next batch")
  expect(host.querySelector("dialog[open]")?.textContent).toContain(tenantId)
  expect(keys).toEqual([])
  await press("Seal batch")
  await waitForText(host, "Reply lost")
  await press("Recover result")
  await waitForText(host, "incomplete or conflicting receipt")
  expect(host.textContent).not.toContain("Sealed batch #1")
  await press("Cancel")
  await press("Retry sealing")
  const recover = button("Recover result")
  await act(async () => {
    recover.click()
    recover.click()
  })
  await waitForText(host, "Sealed batch #1 covers")
  await waitForText(host, "Sealed batches (1)")
  expect(keys[0]).toBeTruthy()
  expect(keys).toEqual([keys[0], keys[0], keys[0]])
  await press("Seal next batch")
  await press("Seal batch")
  await waitForText(host, "had no entries awaiting sealing")
  expect(keys[3]).toBeTruthy()
  expect(keys[3]).not.toBe(keys[0])
})

it("rejects unrelated proofs and hides prior results on verification and refresh failures", async () => {
  let count = 0
  let fail = false
  let metadataOnly = false
  const { host, press } = await openLedger({
    listAuditEntries(req) {
      metadataOnly = req.metadataOnly
      if (fail) throw new ConnectError("Reload failed", Code.Unavailable)
      return { entries: [{ seal }], headSeq: 1n }
    },
    getMerkleProof: () => ({
      anchor,
      tenantSeq: 1n,
      entryHashSha256: "other",
      leafHashSha256: "do-not-render",
      proofVerified: true,
      wormObjectVerified: true,
    }),
    verifyAuditChain() {
      return {
        chainIntact: true,
        openbaoHmacsVerified: true,
        verifiedEntryCount: 1n,
        verifiedAnchorCount: 1n,
        wormAnchorsVerified: ++count === 1,
      }
    },
  })
  expect(metadataOnly).toBe(true)
  await press("Inspect Proof for sequence 1")
  await waitForText(host, "proof does not match")
  expect(host.textContent).not.toContain("do-not-render")
  await press("Close")
  await press("Verify full ledger")
  await waitForText(host, "Verified 1 entry and 1 sealed batch.")
  await press("Verify full ledger")
  await waitForText(host, "Stored batch verification failed")
  expect(host.textContent).not.toContain("Verified 1 entry")
  fail = true
  await press("Latest")
  await waitForText(host, "Reload failed")
  expect(host.textContent).not.toContain(seal.action)
  expect(host.textContent).not.toContain("Stored batch verification failed")
  fail = false
  await press("Reload entries")
  await waitForText(host, seal.action)
  expect(host.textContent).not.toContain("Verified 1 entry")
})

it("focuses the invalid range and reads back an exact sequence above the safe integer limit", async () => {
  const headSeq = 9007199254740995n
  let fromSeq = 0n
  const { host, press } = await openLedger({
    listAuditEntries(req) {
      fromSeq = req.fromSeq
      return {
        headSeq,
        entries: Array.from({ length: req.descending ? 100 : 1 }, (_, i) => ({
          seal: {
            ...seal,
            tenantSeq: req.descending ? headSeq - BigInt(i) : fromSeq,
          },
        })),
      }
    },
  })
  const from = findLabeledControl<HTMLInputElement>(
    host,
    "From sequence",
    "input",
  )
  const to = findLabeledControl<HTMLInputElement>(host, "To sequence", "input")
  await act(async () => {
    from.closest("details")!.open = true
    setControlValue(from, "9007199254740993")
    setControlValue(to, "0")
  })
  await press("Show entries")
  expect(document.activeElement).toBe(to)
  expect(to.getAttribute("aria-invalid")).toBe("true")
  expect(
    document
      .getElementById(to.getAttribute("aria-describedby")!)
      ?.getAttribute("role"),
  ).toBe("alert")
  expect(fromSeq).toBe(0n)
  await act(async () => setControlValue(to, from.value))
  expect(to.hasAttribute("aria-invalid")).toBe(false)
  await press("Show entries")
  await waitForText(host, "Entries #9007199254740993–#9007199254740993")
  expect(fromSeq).toBe(9007199254740993n)
  expect(document.activeElement?.textContent).toContain(
    "head #9007199254740995",
  )
})
