import { create } from "@bufbuild/protobuf"
import {
  DeltaKind,
  DEMO_IDS,
  EntityDeltaSchema,
  newUuidV7,
  SeverityLevel,
  SyncCollection,
  VisibilityTier,
  WorkItemKind,
  WorkItemSchema,
} from "@openmsp/rpc-contracts"
import {
  computeWcagContrastRatio,
  resolvePortalBrandPalette,
} from "@openmsp/ui"
import { describe, expect, it } from "vitest"

import {
  alarmsCollection,
  applyEntityDelta,
  approvalsCollection,
  bootstrapSyncEngine,
  inspectEncryptedEnvelopeMirror,
  PERSONA_PRESETS,
  switchActivePersonaAndPurgeCaches,
  unsealEncryptedEnvelope,
  type WorkItemRow,
  workItemsCollection,
} from "../src/runtime/openmsp_data"

describe("@openmsp/web StyleX WCAG 2.2, Encrypted Sync Cache & TanStack DB runtime", () => {
  it("computes WCAG 2.2 AA (>= 4.5:1) foreground and dark-mode lifted brand palettes while rejecting CSS injection", () => {
    const validFjordBank = resolvePortalBrandPalette("#1D4ED8")
    expect(validFjordBank.accent).toBe("#1D4ED8")
    expect(validFjordBank.accentFg).toBe("#FFFFFF")
    expect(validFjordBank.lightContrastRatio).toBeGreaterThanOrEqual(4.5)
    expect(validFjordBank.darkSurfaceContrastRatio).toBeGreaterThanOrEqual(4.5)
    expect(validFjordBank.darkFgContrastRatio).toBeGreaterThanOrEqual(4.5)
    expect(validFjordBank.accentCss).toContain("light-dark(")

    // Dark slate (#334155) must automatically lift in dark mode so it never vanishes on #111720
    const nordicDefense = resolvePortalBrandPalette("#334155")
    expect(
      computeWcagContrastRatio(nordicDefense.accentDark, "#111720"),
    ).toBeGreaterThanOrEqual(4.5)
    expect(nordicDefense.darkFgContrastRatio).toBeGreaterThanOrEqual(4.5)

    const injectedAttempt = resolvePortalBrandPalette(
      "red; background-image: url(https://evil.example)",
    )
    expect(injectedAttempt.accent).toBe("#0F766E")
  })

  it("seals durable deltas with RAM WebCrypto AES-256-GCM, keeps JIT ephemeral rows strictly in RAM, and evicts on TOMBSTONE_SCOPE & persona switch", async () => {
    const vault = await bootstrapSyncEngine()
    expect(vault.cryptoKeyPresent).toBe(true)
    expect(workItemsCollection.has(DEMO_IDS.workItemFjordBank1042)).toBe(true)
    expect(alarmsCollection.has(DEMO_IDS.alarm9001)).toBe(true)
    expect(approvalsCollection.has(DEMO_IDS.approvalApr501)).toBe(true)

    // Durable envelopes must store AES-256-GCM ciphertext (zero plaintext title on disk)
    const envelopes = inspectEncryptedEnvelopeMirror()
    const fbEnv = envelopes.find(
      (e) => e.entityId === DEMO_IDS.workItemFjordBank1042,
    )
    expect(fbEnv).toBeDefined()
    expect(fbEnv?.ciphertextBase64).not.toContain("Checkout API")
    const decrypted = await unsealEncryptedEnvelope<WorkItemRow>(fbEnv!)
    expect(decrypted?.displayKey).toBe("FB-INC-1042")

    const ephemeralId = newUuidV7()
    // Ephemeral JIT Break-Glass delta (ephemeralRamOnly: true) MUST live in RAM only and NEVER enter encrypted disk cache
    await applyEntityDelta(
      create(EntityDeltaSchema, {
        jetstreamSeq: 50n,
        tenantId: DEMO_IDS.tenantNordicDefense,
        collection: SyncCollection.WORK_ITEMS,
        entityId: ephemeralId,
        entityVersion: 1n,
        kind: DeltaKind.UPSERT,
        ephemeralRamOnly: true,
        payload: {
          case: "workItem",
          value: create(WorkItemSchema, {
            id: ephemeralId,
            tenantId: DEMO_IDS.tenantNordicDefense,
            displayKey: "ND-JIT-99",
            kind: WorkItemKind.TROUBLE_TICKET,
            title: "Sovereign Lockbox RAM-Only Incident",
            lifecycleState: "IN_PROGRESS",
            severity: SeverityLevel.CRITICAL,
            priority: 1,
            visibility: VisibilityTier.TENANT_INTERNAL,
            version: 1n,
          }),
        },
      }),
    )
    expect(workItemsCollection.has(ephemeralId)).toBe(true)
    expect(
      inspectEncryptedEnvelopeMirror().some((e) => e.entityId === ephemeralId),
    ).toBe(false)

    // Mid-stream JIT expiry (TOMBSTONE_SCOPE) immediately purges tenant rows from RAM
    await applyEntityDelta(
      create(EntityDeltaSchema, {
        jetstreamSeq: 51n,
        tenantId: DEMO_IDS.tenantNordicDefense,
        collection: SyncCollection.WORK_ITEMS,
        kind: DeltaKind.TOMBSTONE_SCOPE,
      }),
    )
    expect(workItemsCollection.has(ephemeralId)).toBe(false)

    // Switching persona to Oslo Logistics requester purges FjordBank & TENANT_INTERNAL rows
    const majaRequester = PERSONA_PRESETS.find(
      (p) => p.role === "client_requester",
    )!
    await switchActivePersonaAndPurgeCaches(majaRequester)
    expect(workItemsCollection.has(DEMO_IDS.workItemFjordBank1042)).toBe(false)
    expect(workItemsCollection.has(DEMO_IDS.workItemBergen3009)).toBe(false)
    expect(workItemsCollection.has(DEMO_IDS.workItemOsloOrder2018)).toBe(true)

    // Restore default MSP operator persona
    await switchActivePersonaAndPurgeCaches(PERSONA_PRESETS[0]!)
  })
})
