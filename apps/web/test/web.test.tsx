import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import { nextDeadlineSeconds } from "../src/runtime/sla"
import { create } from "@bufbuild/protobuf"
import {
  DeltaEnvelopeKind,
  DeltaKind,
  DEMO_IDS,
  EntityDeltaSchema,
  newUuidV7,
  ScopeCollectionCursorSchema,
  SeverityLevel,
  SlaTimerSnapshotSchema,
  SyncCollection,
  VisibilityTier,
  WorkItemKind,
  WorkItemSchema,
} from "@openmsp/rpc-contracts"
import {
  computeWcagContrastRatio,
  resolvePortalBrandPalette,
} from "@openmsp/ui"
import { afterEach, describe, expect, it } from "vitest"

import {
  alarmsCollection,
  applyEntityDelta,
  approvalsCollection,
  bootstrapSyncEngine,
  buildIdbCacheKey,
  commitStreamBatchAtomically,
  enableTestDemoMode,
  getSessionState,
  getSyncRuntimeStatus,
  inspectEncryptedEnvelopeMirror,
  MultiTabSyncCoordinator,
  PERSONA_PRESETS,
  purgeAllSessionStateOnUnauthorizedOrLogout,
  resetIdbConnectionForTests,
  runWithResilientRpc,
  setCustomRpcClientsForTests,
  switchActivePersonaAndPurgeCaches,
  unsealEncryptedEnvelope,
  type WorkItemRow,
  workItemsCollection,
} from "../src/runtime/openmsp_data"

afterEach(async () => {
  setCustomRpcClientsForTests(null)
  resetIdbConnectionForTests()
  await enableTestDemoMode(false)
})

describe("@openmsp/web StyleX WCAG 2.2, Fail-Closed Sync Cache, Atomic IDB & Monotonic Projector", () => {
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

  it("fails closed on HTTP 503 control plane outage without falling back to demo fixtures (W02, W14, W16)", async () => {
    await purgeAllSessionStateOnUnauthorizedOrLogout({ broadcast: false })
    await enableTestDemoMode(false)
    const origFetch = globalThis.fetch
    globalThis.fetch = (async () =>
      new Response("Service Unavailable", { status: 503 })) as typeof fetch
    try {
      await expect(bootstrapSyncEngine({ force: true })).rejects.toThrow(
        /503|unavailable/i,
      )
      expect(getSessionState().status).toBe("ERROR")
      expect(getSyncRuntimeStatus().status).toBe("SYNC_ERROR")
      expect(workItemsCollection.size).toBe(0)
    } finally {
      globalThis.fetch = origFetch
    }
  })

  it("seals durable deltas with RAM WebCrypto AES-256-GCM in explicit demo mode, keeps JIT ephemeral rows strictly in RAM, and evicts on TOMBSTONE_SCOPE & persona switch", async () => {
    await enableTestDemoMode(true)
    const vault = await bootstrapSyncEngine({ force: true })
    expect(vault.cryptoKeyPresent).toBe(true)
    expect(workItemsCollection.has(DEMO_IDS.workItemFjordBank1042)).toBe(true)
    expect(alarmsCollection.has(DEMO_IDS.alarm9001)).toBe(true)
    expect(approvalsCollection.has(DEMO_IDS.approvalApr501)).toBe(true)

    // Durable envelopes must store AES-256-GCM ciphertext partitioned by (actor, epoch, tenant, collection, entityId) (W13)
    const envelopes = inspectEncryptedEnvelopeMirror()
    const fbEnv = envelopes.find(
      (e) => e.entityId === DEMO_IDS.workItemFjordBank1042,
    )
    expect(fbEnv).toBeDefined()
    expect(fbEnv?.cacheKey).toBe(
      buildIdbCacheKey(
        PERSONA_PRESETS[0]!.actorId,
        vault.storeEpochId,
        DEMO_IDS.tenantFjordBank,
        "work-items",
        DEMO_IDS.workItemFjordBank1042,
      ),
    )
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

  it("bootstraps cold start via SyncService.BootstrapSyncSnapshot and resumes StreamDeltas from snapshot watermark cursors (W03)", async () => {
    await purgeAllSessionStateOnUnauthorizedOrLogout({ broadcast: false })
    const snapItemId = newUuidV7()
    const capturedStreamCursors: Array<bigint> = []
    let snapshotCalled = false

    setCustomRpcClientsForTests({
      sync: {
        issueBrowserCacheSessionKey: async () => ({
          leaseExpiresAt: timestampFromMs(Date.now() + 900_000),
          aes256GcmKeyMaterial: new Uint8Array(32).fill(9),
          storeEpochId: "epoch-snap-v1",
          tenantScopes: [
            { tenantId: DEMO_IDS.tenantFjordBank, ephemeralRamOnly: false },
          ],
        }),
        bootstrapSyncSnapshot: async () => {
          snapshotCalled = true
          return {
            storeEpochId: "epoch-snap-v1",
            cursors: [
              create(ScopeCollectionCursorSchema, {
                tenantId: DEMO_IDS.tenantFjordBank,
                collection: SyncCollection.WORK_ITEMS,
                lastJetstreamSeq: 55n,
              }),
              create(ScopeCollectionCursorSchema, {
                tenantId: DEMO_IDS.tenantFjordBank,
                collection: SyncCollection.ALARMS,
                lastJetstreamSeq: 55n,
              }),
              create(ScopeCollectionCursorSchema, {
                tenantId: DEMO_IDS.tenantFjordBank,
                collection: SyncCollection.APPROVALS,
                lastJetstreamSeq: 55n,
              }),
              create(ScopeCollectionCursorSchema, {
                tenantId: DEMO_IDS.tenantFjordBank,
                collection: SyncCollection.CFS_HEALTH,
                lastJetstreamSeq: 55n,
              }),
            ],
            workItems: [
              create(WorkItemSchema, {
                id: snapItemId,
                tenantId: DEMO_IDS.tenantFjordBank,
                displayKey: "SNAP-100",
                kind: WorkItemKind.TROUBLE_TICKET,
                title: "Authoritative SQL Snapshot Item",
                lifecycleState: "IN_PROGRESS",
                severity: SeverityLevel.MAJOR,
                priority: 2,
                visibility: VisibilityTier.TENANT_INTERNAL,
                version: 3n,
                slaTimers: [
                  create(SlaTimerSnapshotSchema, {
                    metricKind: "resolution",
                    targetDurationSecs: 3600,
                    accumulatedActiveSecs: 600,
                    clockRunning: true,
                  }),
                ],
              }),
            ],
            alarms: [],
            approvals: [],
            cfsHealth: [],
          }
        },
        streamDeltas: async function* (req: {
          cursors: ReadonlyArray<{ lastJetstreamSeq: bigint }>
        }) {
          for (const c of req.cursors) {
            capturedStreamCursors.push(c.lastJetstreamSeq)
          }
          yield {
            deltas: [],
            updatedCursors: [],
            consistency: { storeEpochId: "epoch-snap-v1" },
          }
        },
      },
    } as never)

    const vault = await bootstrapSyncEngine({ force: true })
    await new Promise((r) => setTimeout(r, 40))

    expect(snapshotCalled).toBe(true)
    expect(vault.storeEpochId).toBe("epoch-snap-v1")
    const loaded = workItemsCollection.get(snapItemId)
    expect(loaded?.displayKey).toBe("SNAP-100")
    expect(loaded?.slaTimers[0]?.deadlineMs).toEqual(expect.any(Number))
    expect(loaded?.slaTimers[0]?.remainingSeconds).toBe(3000)
    expect(capturedStreamCursors).toContain(55n)

    await purgeAllSessionStateOnUnauthorizedOrLogout({ broadcast: false })
  })

  it("normalizes lowercase SLA timers, handles SLA_TIMER_UPDATE & RECORD_POINTER deltas, and enforces monotonic versions & tombstones (W05, W12)", async () => {
    await enableTestDemoMode(true)
    await bootstrapSyncEngine({ force: true })

    const itemId = newUuidV7()
    const pointerId = newUuidV7()
    const noSlaId = newUuidV7()

    // 1. Lowercase "resolution" SLA timer + live countdown calculation
    await applyEntityDelta(
      create(EntityDeltaSchema, {
        jetstreamSeq: 100n,
        tenantId: DEMO_IDS.tenantFjordBank,
        collection: SyncCollection.WORK_ITEMS,
        entityId: itemId,
        entityVersion: 3n,
        kind: DeltaKind.UPSERT,
        envelopeKind: DeltaEnvelopeKind.RECORD_FULL,
        payload: {
          case: "workItem",
          value: create(WorkItemSchema, {
            id: itemId,
            tenantId: DEMO_IDS.tenantFjordBank,
            displayKey: "ITEM-456",
            kind: WorkItemKind.SERVICE_ORDER,
            title: "Live SLA Item",
            lifecycleState: "IN_PROGRESS",
            severity: SeverityLevel.MAJOR,
            priority: 2,
            visibility: VisibilityTier.TENANT_INTERNAL,
            version: 3n,
            slaTimers: [
              create(SlaTimerSnapshotSchema, {
                metricKind: "resolution",
                targetDurationSecs: 3600,
                accumulatedActiveSecs: 600,
                clockRunning: true,
              }),
            ],
          }),
        },
      }),
    )

    const projected = workItemsCollection.get(itemId)!
    const currentTimer = projected.slaTimers[0]!
    expect(currentTimer.deadlineMs).toEqual(expect.any(Number))
    expect(currentTimer.remainingSeconds).toBe(3000)
    expect(
      nextDeadlineSeconds(
        projected.slaTimers,
        currentTimer.deadlineMs! - 2_990_000,
      ),
    ).toBe(2990)

    // 2. Empty slaTimers must NOT fabricate 1800s (30m paused)
    await applyEntityDelta(
      create(EntityDeltaSchema, {
        jetstreamSeq: 101n,
        tenantId: DEMO_IDS.tenantFjordBank,
        collection: SyncCollection.WORK_ITEMS,
        entityId: noSlaId,
        entityVersion: 1n,
        kind: DeltaKind.UPSERT,
        payload: {
          case: "workItem",
          value: create(WorkItemSchema, {
            id: noSlaId,
            tenantId: DEMO_IDS.tenantFjordBank,
            displayKey: "ITEM-NOSLA",
            kind: WorkItemKind.TROUBLE_TICKET,
            title: "Ticket Without SLA",
            lifecycleState: "OPEN",
            severity: SeverityLevel.MINOR,
            priority: 3,
            visibility: VisibilityTier.PUBLIC_REQUESTER,
            version: 1n,
            slaTimers: [],
          }),
        },
      }),
    )
    expect(workItemsCollection.get(noSlaId)?.slaTimers).toEqual([])
    expect(
      nextDeadlineSeconds(
        workItemsCollection.get(noSlaId)!.slaTimers,
        Date.now(),
      ),
    ).toBeUndefined()

    // 3. SLA_TIMER_UPDATE updates timer without wiping title or regressing version
    await applyEntityDelta(
      create(EntityDeltaSchema, {
        jetstreamSeq: 102n,
        tenantId: DEMO_IDS.tenantFjordBank,
        collection: SyncCollection.WORK_ITEMS,
        entityId: itemId,
        entityVersion: 3n,
        kind: DeltaKind.UPSERT,
        envelopeKind: DeltaEnvelopeKind.SLA_TIMER_UPDATE,
        slaTimers: [
          create(SlaTimerSnapshotSchema, {
            metricKind: "resolution",
            targetDurationSecs: 3600,
            accumulatedActiveSecs: 1200,
            clockRunning: false,
          }),
        ],
      }),
    )
    const afterTimerUpdate = workItemsCollection.get(itemId)!
    expect(afterTimerUpdate.title).toBe("Live SLA Item")
    expect(afterTimerUpdate.version).toBe(3n)
    expect(afterTimerUpdate.slaTimers[0]?.deadlineMs).toBeNull()
    expect(afterTimerUpdate.slaTimers[0]?.remainingSeconds).toBe(2400)

    // 4. Stale older v2 upsert MUST NOT overwrite v3
    await applyEntityDelta(
      create(EntityDeltaSchema, {
        jetstreamSeq: 103n,
        tenantId: DEMO_IDS.tenantFjordBank,
        collection: SyncCollection.WORK_ITEMS,
        entityId: itemId,
        entityVersion: 2n,
        kind: DeltaKind.UPSERT,
        payload: {
          case: "workItem",
          value: create(WorkItemSchema, {
            id: itemId,
            tenantId: DEMO_IDS.tenantFjordBank,
            displayKey: "ITEM-456",
            title: "STALE REGRESSION TITLE",
            lifecycleState: "OPEN",
            version: 2n,
          }),
        },
      }),
    )
    expect(workItemsCollection.get(itemId)?.title).toBe("Live SLA Item")

    // 5. DELETE tombstone blocks older replay resurrection
    await applyEntityDelta(
      create(EntityDeltaSchema, {
        jetstreamSeq: 105n,
        tenantId: DEMO_IDS.tenantFjordBank,
        collection: SyncCollection.WORK_ITEMS,
        entityId: itemId,
        entityVersion: 4n,
        kind: DeltaKind.DELETE,
      }),
    )
    expect(workItemsCollection.has(itemId)).toBe(false)
    await applyEntityDelta(
      create(EntityDeltaSchema, {
        jetstreamSeq: 104n,
        tenantId: DEMO_IDS.tenantFjordBank,
        collection: SyncCollection.WORK_ITEMS,
        entityId: itemId,
        entityVersion: 3n,
        kind: DeltaKind.UPSERT,
        payload: {
          case: "workItem",
          value: create(WorkItemSchema, {
            id: itemId,
            tenantId: DEMO_IDS.tenantFjordBank,
            displayKey: "ITEM-456",
            title: "Resurrected Stale Item",
            version: 3n,
          }),
        },
      }),
    )
    expect(workItemsCollection.has(itemId)).toBe(false)

    // 6. RECORD_POINTER hydrates full record via OperationsService.GetWorkItem instead of blank v0
    setCustomRpcClientsForTests({
      operations: {
        getWorkItem: async (req: { idOrDisplayKey: string }) => ({
          workItem: create(WorkItemSchema, {
            id: req.idOrDisplayKey,
            tenantId: DEMO_IDS.tenantFjordBank,
            displayKey: "PTR-700",
            kind: WorkItemKind.TROUBLE_TICKET,
            title: "Hydrated Oversized Payload Record",
            lifecycleState: "IN_PROGRESS",
            severity: SeverityLevel.CRITICAL,
            priority: 1,
            visibility: VisibilityTier.TENANT_INTERNAL,
            version: 7n,
          }),
        }),
      },
    } as never)

    await applyEntityDelta(
      create(EntityDeltaSchema, {
        jetstreamSeq: 106n,
        tenantId: DEMO_IDS.tenantFjordBank,
        collection: SyncCollection.WORK_ITEMS,
        entityId: pointerId,
        entityVersion: 7n,
        kind: DeltaKind.UPSERT,
        envelopeKind: DeltaEnvelopeKind.RECORD_POINTER,
      }),
    )
    expect(workItemsCollection.get(pointerId)?.title).toBe(
      "Hydrated Oversized Payload Record",
    )
    expect(workItemsCollection.get(pointerId)?.version).toBe(7n)
  })

  it("commits rows and cursors in ONE atomic IndexedDB transaction and rejects/rolls back on QuotaExceededError tx.onabort (W13)", async () => {
    await enableTestDemoMode(true)
    await bootstrapSyncEngine({ force: true })

    // Install a fake IndexedDB whose readwrite transaction aborts with QuotaExceededError
    const origIdb = globalThis.indexedDB
    const failedRowId = newUuidV7()
    const fakeStore = {
      put: () => {},
      delete: () => {},
      clear: () => {},
      getAll: () => {
        const req = { result: [], onsuccess: null as (() => void) | null }
        setTimeout(() => req.onsuccess?.(), 0)
        return req
      },
    }
    const fakeDb = {
      objectStoreNames: { contains: () => true },
      createObjectStore: () => fakeStore,
      close: () => {},
      transaction: (_name: string, mode: string) => {
        const tx = {
          error: new DOMException("Quota exceeded", "QuotaExceededError"),
          oncomplete: null as (() => void) | null,
          onerror: null as (() => void) | null,
          onabort: null as (() => void) | null,
          objectStore: () => fakeStore,
        }
        if (mode === "readwrite") {
          setTimeout(() => tx.onabort?.(), 5)
        }
        return tx
      },
    }
    Object.defineProperty(globalThis, "indexedDB", {
      configurable: true,
      value: {
        open: () => {
          const req = {
            result: fakeDb,
            onupgradeneeded: null as (() => void) | null,
            onsuccess: null as (() => void) | null,
            onerror: null as (() => void) | null,
          }
          setTimeout(() => req.onsuccess?.(), 0)
          return req
        },
      },
    })
    resetIdbConnectionForTests()

    try {
      await expect(
        commitStreamBatchAtomically({
          deltas: [
            create(EntityDeltaSchema, {
              jetstreamSeq: 999n,
              tenantId: DEMO_IDS.tenantFjordBank,
              collection: SyncCollection.WORK_ITEMS,
              entityId: failedRowId,
              entityVersion: 1n,
              kind: DeltaKind.UPSERT,
              payload: {
                case: "workItem",
                value: create(WorkItemSchema, {
                  id: failedRowId,
                  tenantId: DEMO_IDS.tenantFjordBank,
                  displayKey: "FAIL-IDB",
                  title: "Must Not Commit On Quota Abort",
                  lifecycleState: "OPEN",
                  version: 1n,
                }),
              },
            }),
          ],
          updatedCursors: [
            create(ScopeCollectionCursorSchema, {
              tenantId: DEMO_IDS.tenantFjordBank,
              collection: SyncCollection.WORK_ITEMS,
              lastJetstreamSeq: 999n,
            }),
          ],
        }),
      ).rejects.toThrow(/Quota exceeded|aborted/i)

      // Neither RAM collection NOR mirror NOR durable cursor advanced!
      expect(workItemsCollection.has(failedRowId)).toBe(false)
      expect(
        inspectEncryptedEnvelopeMirror().some(
          (e) => e.entityId === failedRowId,
        ),
      ).toBe(false)
    } finally {
      Object.defineProperty(globalThis, "indexedDB", {
        configurable: true,
        value: origIdb,
      })
      resetIdbConnectionForTests()
    }
  })

  it("runs continuing sync fallback when navigator.locks is unavailable (W14) and forwards AbortSignal on RPC calls (W23)", async () => {
    let streamOpenedCount = 0
    const coord = new MultiTabSyncCoordinator({
      tabId: "no-locks-tab",
      acquireLock: null,
      channelFactory: () => null,
      adapter: {
        getActorId: () => DEMO_IDS.actorAstrid,
        getStoreEpochId: () => "epoch-fallback",
        commitStreamBatch: async () => ({
          projectedRows: [],
          committedCursors: [],
          resetRequired: false,
          tombstonedTenants: new Set<string>(),
        }),
        applyFollowerBatch: async () => {},
        onRemoteEpochReset: async () => {},
        restoreOnTakeover: async () => null,
        onEpochOrResetRequired: async () => {
          throw new Error("Unexpected reset")
        },
        openDeltaStream: async function* (_cursors, signal) {
          streamOpenedCount++
          yield { deltas: [], updatedCursors: [] }
          await new Promise<void>((resolve) => {
            signal.addEventListener("abort", () => resolve(), { once: true })
          })
        },
        onRemoteSessionPurged: async () => {},
      },
    })

    coord.start()
    await new Promise((r) => setTimeout(r, 30))
    expect(coord.isLeader).toBe(true)
    expect(coord.isUsingPollingFallback).toBe(true)
    expect(streamOpenedCount).toBe(1)
    coord.stop()

    // W23: AbortSignal forwarding into callRpc
    const ac = new AbortController()
    let observedAborted = false
    setCustomRpcClientsForTests({
      party: {
        listAuthorizedTenants: async (
          _req: unknown,
          opts?: { signal?: AbortSignal },
        ) => {
          observedAborted = Boolean(opts?.signal?.aborted)
          return { tenants: [] }
        },
      },
    } as never)
    ac.abort(new Error("caller canceled"))
    await expect(
      runWithResilientRpc(
        "PartyService.ListAuthorizedTenants",
        (c, signal) => c.party.listAuthorizedTenants({}, { signal }),
        { signal: ac.signal },
      ),
    ).rejects.toThrow(/aborted|canceled/i)
    expect(observedAborted).toBe(false)
  })
})
