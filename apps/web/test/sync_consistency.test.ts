import { timestampFromMs, type Timestamp } from "@bufbuild/protobuf/wkt"
import { ProjectionBatch, upsert } from "../src/runtime/sync_batch"
import { create } from "@bufbuild/protobuf"
import { Code, ConnectError } from "@connectrpc/connect"
import {
  AlarmSchema,
  ApprovalRequestSummarySchema,
  BootstrapSyncSnapshotResponseSchema,
  CfsHealthSummarySchema,
  DeltaEnvelopeKind,
  DeltaKind,
  EntityDeltaSchema,
  ScopeCollectionCursorSchema,
  SyncCollection,
  WorkItemSchema,
  type EntityDelta,
  type ScopeCollectionCursor,
  type WorkItem,
} from "@openmsp/rpc-contracts"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import type {
  BroadcastChannelLike,
  SyncBroadcastMessage,
  PortableCursorSnapshot,
} from "../src/runtime/leader_sync"
import {
  activateJitScope,
  getActiveRamCryptoKey,
  registerUiQueryCachePurgeListener,
  getSessionState,
  purgeTenantScopeFromClient,
  alarmsCollection,
  approvalsCollection,
  bootstrapSyncEngine,
  cfsHealthCollection,
  commitEncryptedBatchAtomically,
  commitStreamBatchAtomically,
  createSingletonTabSyncCoordinator,
  enableTestDemoMode,
  handleSyncResetAndRebootstrap,
  inspectEncryptedEnvelopeMirror,
  PERSONA_PRESETS,
  projectApprovalMutationResponse,
  projectWorkItemFromProto,
  projectWorkItemMutationResponse,
  reconcileRequesterWorkItems,
  purgeAllSessionStateOnUnauthorizedOrLogout,
  serializeRowWithBigInt,
  setActiveRpcPersona,
  setCustomRpcClientsForTests,
  unsealEncryptedEnvelope,
  workItemsCollection,
} from "../src/runtime/openmsp_data"

const tenantId = "tenant-a"
const coll = SyncCollection.WORK_ITEMS
const work = (version: bigint, title: string) =>
  create(WorkItemSchema, { tenantId, id: "item", title, version })
const cursor = (lastJetstreamSeq: bigint, collection: SyncCollection = coll) =>
  create(ScopeCollectionCursorSchema, {
    tenantId,
    collection,
    lastJetstreamSeq,
  })
const delta = (jetstreamSeq: bigint, entityVersion: bigint, title?: string) =>
  create(EntityDeltaSchema, {
    tenantId,
    collection: coll,
    jetstreamSeq,
    entityId: "item",
    entityVersion,
    kind: title ? DeltaKind.UPSERT : DeltaKind.DELETE,
    payload: title
      ? { case: "workItem", value: work(entityVersion, title) }
      : undefined,
  })
const commit = (deltas: EntityDelta[], seq: bigint) =>
  commitStreamBatchAtomically({ deltas, updatedCursors: [cursor(seq)] })
const stored = () =>
  inspectEncryptedEnvelopeMirror().filter(
    (e) => e.collection === "work-items" && e.tenantId === tenantId,
  )
const checkpoint = async () => {
  const env = inspectEncryptedEnvelopeMirror().find(
    (e) => e.entityId === tenantId + ":" + coll,
  )!
  return (await unsealEncryptedEnvelope<PortableCursorSnapshot>(env))
    ?.lastJetstreamSeq
}
const boot = () => bootstrapSyncEngine({ force: true })
function fixture() {
  const tenantScopes = [{ tenantId, ephemeralRamOnly: false }]
  const getWorkItem = vi.fn<() => Promise<{ workItem: WorkItem }>>()
  const listWorkItems =
    vi.fn<
      () => Promise<{
        items: WorkItem[]
        page: { totalCount: bigint; nextPageToken?: string }
      }>
    >()
  const snapshot = vi.fn(async () =>
    create(BootstrapSyncSnapshotResponseSchema, {
      storeEpochId: "test",
      workItems: tenantScopes.map(({ tenantId: tid }) => ({
        ...work(3n, "original"),
        tenantId: tid,
        id: tid === tenantId ? "item" : "other",
      })),
      cursors: tenantScopes.flatMap((scope) =>
        [
          coll,
          SyncCollection.ALARMS,
          SyncCollection.APPROVALS,
          SyncCollection.CFS_HEALTH,
        ].map((collection) => ({ ...cursor(10n, collection), ...scope })),
      ),
    }),
  )
  const issue = vi.fn(async () => ({
    aes256GcmKeyMaterial: new Uint8Array(32).fill(9),
    leaseExpiresAt: timestampFromMs(Date.now() + 900_000) as
      Timestamp | undefined,
    storeEpochId: "test",
    tenantScopes,
  }))
  const open = vi.fn()
  setCustomRpcClientsForTests({
    operations: { getWorkItem, listWorkItems },
    sync: {
      issueBrowserCacheSessionKey: issue,
      bootstrapSyncSnapshot: snapshot,
      streamDeltas: async function* (
        req: { cursors: ScopeCollectionCursor[]; resumeSnapshot: boolean },
        { signal }: { signal: AbortSignal },
      ) {
        open(req.cursors, req.resumeSnapshot)
        if (!signal.aborted)
          await new Promise<void>((resolve) =>
            signal.addEventListener("abort", () => resolve(), { once: true }),
          )
      },
    },
  } as never)
  return { issue, tenantScopes, snapshot, getWorkItem, listWorkItems, open }
}

beforeEach(async () => {
  await enableTestDemoMode(false)
  setActiveRpcPersona(PERSONA_PRESETS[0]!)
})
afterEach(async () => {
  await purgeAllSessionStateOnUnauthorizedOrLogout()
  setCustomRpcClientsForTests(null)
})

describe("authoritative sync checkpoints", () => {
  it("retains the last stream position across local mutations and deletions", () => {
    const batch = new ProjectionBatch(() => undefined, new Map())
    const add = (seq: bigint) =>
      batch.stage(
        upsert(
          "work-items",
          projectWorkItemFromProto(work(3n, "open"), { jetstreamSeq: seq }),
        ),
      )
    const remove = (seq: bigint) =>
      batch.stage({
        collection: "work-items",
        tenantId,
        id: "item",
        version: 3n,
        seq,
      })
    expect(add(22n)).toBe(true)
    expect(add(0n)).toBe(true)
    expect(remove(21n)).toBe(false)
    expect(remove(0n)).toBe(true)
    expect(add(22n)).toBe(false)
    expect(add(23n)).toBe(true)
  })

  it("restores a requester ticket when visibility returns at the same revision", async () => {
    const { listWorkItems } = fixture()
    await boot()
    listWorkItems.mockResolvedValueOnce({ items: [], page: { totalCount: 0n } })
    await reconcileRequesterWorkItems(tenantId)
    expect(workItemsCollection.has("item")).toBe(false)
    listWorkItems.mockResolvedValueOnce({
      items: [work(3n, "visible again")],
      page: { totalCount: 1n },
    })
    await reconcileRequesterWorkItems(tenantId)
    expect(workItemsCollection.get("item")?.title).toBe("visible again")
  })

  it("rejects unscoped requester results and never publishes a partial list", async () => {
    const { listWorkItems } = fixture()
    await boot()
    listWorkItems.mockResolvedValueOnce({
      page: { totalCount: 1n },
      items: [
        create(WorkItemSchema, {
          tenantId: "other",
          id: "unrelated",
          version: 4n,
        }),
      ],
    })
    await expect(reconcileRequesterWorkItems(tenantId)).rejects.toThrow(/scope/)
    expect(workItemsCollection.has("unrelated")).toBe(false)
    expect(workItemsCollection.get("item")?.title).toBe("original")
    const partial = {
      items: [work(5n, "partial")],
      page: { nextPageToken: "next", totalCount: 2n },
    }
    listWorkItems
      .mockResolvedValueOnce(partial)
      .mockRejectedValueOnce(new Error("incomplete list"))
    await expect(reconcileRequesterWorkItems(tenantId)).rejects.toThrow(
      /incomplete list/,
    )
    expect(workItemsCollection.get("item")?.title).toBe("original")
    listWorkItems.mockResolvedValueOnce(partial).mockResolvedValueOnce({
      page: { totalCount: 2n },
      items: [create(WorkItemSchema, { tenantId, id: "second", version: 3n })],
    })
    await reconcileRequesterWorkItems(tenantId)
    expect(workItemsCollection.get("item")?.title).toBe("partial")
    expect(workItemsCollection.has("second")).toBe(true)
  })

  it("retains the last complete requester list when pages shrink, repeat, or stop early", async () => {
    const { listWorkItems } = fixture()
    await boot()
    for (const last of [
      { totalCount: 2n },
      { totalCount: 1n },
      { totalCount: 2n, nextPageToken: "next" },
    ]) {
      listWorkItems
        .mockResolvedValueOnce({
          items: [work(9n, "incomplete")],
          page: { totalCount: 2n, nextPageToken: "next" },
        })
        .mockResolvedValueOnce({ items: [], page: last })
      await expect(reconcileRequesterWorkItems(tenantId)).rejects.toThrow(
        /ticket list/i,
      )
      expect(workItemsCollection.get("item")?.title).toBe("original")
    }
    expect(listWorkItems).toHaveBeenCalledTimes(6)
  })

  it("keeps a ticket created while an older requester list is in flight", async () => {
    const { listWorkItems } = fixture()
    await boot()
    let release!: (value: {
      items: WorkItem[]
      page: { totalCount: bigint }
    }) => void
    listWorkItems.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          release = resolve
        }),
    )
    const reading = reconcileRequesterWorkItems(tenantId)
    await vi.waitFor(() => expect(listWorkItems).toHaveBeenCalledTimes(1))
    const creating = projectWorkItemMutationResponse(
      create(WorkItemSchema, {
        tenantId,
        id: "new",
        version: 1n,
        title: "created",
      }),
    )
    release({ items: [], page: { totalCount: 0n } })
    await Promise.all([reading, creating])
    expect(workItemsCollection.get("new")?.title).toBe("created")
    expect(workItemsCollection.has("item")).toBe(false)
  })

  it("loads pre-existing JIT tickets, keeps them off disk and evicts them on revocation", async () => {
    const { tenantScopes } = fixture()
    const { signal } = new AbortController()
    await boot()
    await expect(activateJitScope("new", signal)).rejects.toThrow(/not active/)
    tenantScopes.push({ tenantId: "new", ephemeralRamOnly: true })
    await activateJitScope("new", signal)
    expect(workItemsCollection.get("other")?.ephemeralRamOnly).toBe(true)
    expect(
      inspectEncryptedEnvelopeMirror().some((e) => e.tenantId === "new"),
    ).toBe(false)
    await purgeTenantScopeFromClient("new")
    expect(workItemsCollection.has("other")).toBe(false)
    expect(workItemsCollection.has("item")).toBe(true)
    await activateJitScope("new", signal)
    expect(workItemsCollection.has("other")).toBe(true)
  })

  it("enforces withdrawals and RAM-only storage when the JIT snapshot fails", async () => {
    const { tenantScopes, snapshot } = fixture()
    tenantScopes.push({ tenantId: "departing", ephemeralRamOnly: false })
    await boot()
    expect(workItemsCollection.size).toBe(2)
    expect(inspectEncryptedEnvelopeMirror().length).toBeGreaterThan(0)
    tenantScopes.pop()
    tenantScopes[0]!.ephemeralRamOnly = true
    tenantScopes.push({ tenantId: "new", ephemeralRamOnly: true })
    snapshot.mockRejectedValueOnce(
      new ConnectError("snapshot unavailable", Code.Internal),
    )
    const { signal } = new AbortController()
    await expect(activateJitScope("new", signal)).rejects.toThrow()
    expect.soft(workItemsCollection.has("other")).toBe(false)
    expect.soft(inspectEncryptedEnvelopeMirror()).toHaveLength(0)
    await activateJitScope("new", signal)
    expect(workItemsCollection.get("other")?.tenantId).toBe("new")
    expect(workItemsCollection.get("item")?.ephemeralRamOnly).toBe(true)
    expect(inspectEncryptedEnvelopeMirror()).toHaveLength(0)
  })

  it("keeps an in-flight stream response out of storage after another tab receives a RAM-only lease", async () => {
    const messages: SyncBroadcastMessage[] = []
    let tab!: BroadcastChannelLike
    vi.stubGlobal(
      "BroadcastChannel",
      class implements BroadcastChannelLike {
        onmessage: BroadcastChannelLike["onmessage"] = null
        constructor() {
          tab = this
        }
        postMessage(msg: SyncBroadcastMessage) {
          if (msg.type === "TAB_DELTAS") messages.push(msg)
        }
        close() {}
      },
    )
    try {
      const { tenantScopes, snapshot } = fixture()
      await boot()
      tenantScopes[0]!.ephemeralRamOnly = true
      tenantScopes.push({ tenantId: "new", ephemeralRamOnly: true })
      snapshot.mockRejectedValueOnce(
        new ConnectError("snapshot unavailable", Code.Internal),
      )
      await expect(
        activateJitScope("new", new AbortController().signal),
      ).rejects.toThrow()
      const restrictions = messages.splice(0)

      // Replay the broadcast in a tab that still has the earlier lease.
      await purgeAllSessionStateOnUnauthorizedOrLogout()
      setActiveRpcPersona(PERSONA_PRESETS[0]!)
      fixture()
      await boot()
      expect(stored()).toHaveLength(1)
      for (const data of restrictions) tab.onmessage!({ data })
      await vi.waitFor(() => expect(stored()).toHaveLength(0))
      await commit([delta(11n, 4n, "in flight")], 11n)
      expect(workItemsCollection.get("item")?.title).toBe("in flight")
      expect(inspectEncryptedEnvelopeMirror()).toHaveLength(0)
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it("withdraws a tenant removed between the lease and its snapshot", async () => {
    const { tenantScopes, snapshot } = fixture()
    const remaining = await snapshot()
    tenantScopes.push({ tenantId: "departing", ephemeralRamOnly: false })
    await boot()
    expect(workItemsCollection.has("other")).toBe(true)
    const purge = vi.fn()
    const stop = registerUiQueryCachePurgeListener(purge)
    try {
      tenantScopes.push({ tenantId: "new", ephemeralRamOnly: true })
      snapshot.mockResolvedValueOnce(remaining)
      await expect(
        activateJitScope("new", new AbortController().signal),
      ).rejects.toThrow(/not active/)
      expect(workItemsCollection.has("item")).toBe(true)
      expect(workItemsCollection.has("other")).toBe(false)
      expect(purge).toHaveBeenCalledWith({
        type: "tenant",
        tenantId: "departing",
      })
      expect(
        inspectEncryptedEnvelopeMirror().every(
          (env) => env.tenantId === tenantId,
        ),
      ).toBe(true)
    } finally {
      stop()
    }
  })

  it("uses a separate checkpoint for every grant and excludes RAM-only scopes before the first seal and on reset", async () => {
    const { tenantScopes, snapshot, open } = fixture()
    await boot()
    await boot()
    expect(snapshot).toHaveBeenCalledTimes(1)
    tenantScopes.push({ tenantId: "tenant-b", ephemeralRamOnly: false })
    await boot()
    expect(snapshot).toHaveBeenCalledTimes(2)
    expect(workItemsCollection.get("other")?.tenantId).toBe("tenant-b")
    expect(
      inspectEncryptedEnvelopeMirror().filter((e) => e.tenantId === "tenant-b"),
    ).toHaveLength(5)
    tenantScopes[1]!.ephemeralRamOnly = true
    await boot()
    await vi.waitFor(() => expect(open.mock.calls.at(-1)?.[0]).toHaveLength(8))
    expect(open.mock.calls.at(-1)?.[1]).toBe(true)
    for (const reset of [false, true]) {
      if (reset) await handleSyncResetAndRebootstrap()
      expect(workItemsCollection.get("other")?.ephemeralRamOnly).toBe(true)
      expect(
        inspectEncryptedEnvelopeMirror().some((e) => e.tenantId === "tenant-b"),
      ).toBe(false)
      expect(stored()).toHaveLength(1)
    }
    tenantScopes.pop()
    await boot()
    expect(workItemsCollection.has("other")).toBe(false)
  })

  it.each(["missing", "corrupt", "missing-cursor"])(
    "repairs a %s cache entry from a new snapshot",
    async (damage) => {
      const { snapshot } = fixture()
      await boot()
      const row = stored()[0]!
      const service = inspectEncryptedEnvelopeMirror().find(
        (e) => e.entityId === tenantId + ":" + SyncCollection.CFS_HEALTH,
      )!
      await commitEncryptedBatchAtomically(
        damage === "corrupt"
          ? { puts: [{ ...row, ciphertextBase64: "eA==" }] }
          : {
              deletes: [damage === "missing" ? row.cacheKey : service.cacheKey],
            },
      )
      await boot()
      expect(snapshot).toHaveBeenCalledTimes(2)
      expect(workItemsCollection.get("item")?.title).toBe("original")
    },
  )

  it("fetches the missing ticket revision before accepting newer timer data", async () => {
    const { getWorkItem } = fixture()
    await boot()
    getWorkItem.mockResolvedValueOnce({ workItem: work(5n, "newer ticket") })
    await commit(
      [
        create(EntityDeltaSchema, {
          tenantId,
          entityId: "item",
          collection: coll,
          kind: DeltaKind.UPSERT,
          jetstreamSeq: 11n,
          entityVersion: 4n,
          envelopeKind: DeltaEnvelopeKind.SLA_TIMER_UPDATE,
          slaTimers: [{ metricKind: "resolution", breached: true }],
        }),
      ],
      11n,
    )
    expect(getWorkItem).toHaveBeenCalledTimes(1)
    expect(workItemsCollection.get("item")).toMatchObject({
      title: "newer ticket",
      version: 5n,
      slaTimers: [],
    })
  })

  it("folds same-batch patches, deletion and reinsertion into the final durable row", async () => {
    const { snapshot } = fixture()
    await boot()
    const timer = create(EntityDeltaSchema, {
      tenantId,
      entityId: "item",
      collection: coll,
      kind: DeltaKind.UPSERT,
      jetstreamSeq: 12n,
      entityVersion: 4n,
      envelopeKind: DeltaEnvelopeKind.SLA_TIMER_UPDATE,
      slaTimers: [
        {
          metricKind: "resolution",
          targetDurationSecs: 7200,
          clockRunning: true,
        },
      ],
    })
    const result = await commit([delta(11n, 4n, "changed"), timer], 12n)
    expect(result.projectedRows).toHaveLength(1)
    await boot()
    expect(workItemsCollection.get("item")).toMatchObject({
      version: 4n,
      title: "changed",
      slaTimers: [{ targetSeconds: 7200 }],
    })
    await commit([delta(13n, 5n, "departing"), delta(14n, 5n)], 14n)
    expect(stored()).toHaveLength(0)
    await boot()
    expect(workItemsCollection.has("item")).toBe(false)
    await commit([delta(15n, 6n), delta(16n, 7n, "back")], 16n)
    await boot()
    expect(workItemsCollection.get("item")?.title).toBe("back")
    expect(snapshot).toHaveBeenCalledOnce()
    expect(await checkpoint()).toBe("16")
  })

  it("retries failed pointers and serializes overlapping refreshes without publishing a partial batch", async () => {
    const { getWorkItem } = fixture()
    await boot()
    const pointer = create(EntityDeltaSchema, {
      ...delta(12n, 5n),
      kind: DeltaKind.UPSERT,
      envelopeKind: DeltaEnvelopeKind.RECORD_POINTER,
    })
    getWorkItem.mockRejectedValueOnce(
      new ConnectError("temporarily unavailable", Code.Unavailable),
    )
    await expect(
      commit([delta(11n, 4n, "partial"), pointer], 12n),
    ).rejects.toThrow("temporarily unavailable")
    expect(await checkpoint()).toBe("10")
    expect(workItemsCollection.get("item")?.title).toBe("original")
    await boot()
    let release!: (response: { workItem: WorkItem }) => void
    getWorkItem.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          release = resolve
        }),
    )
    const older = commit([pointer], 12n)
    await vi.waitFor(() => expect(getWorkItem).toHaveBeenCalledTimes(2))
    const newer = commit([delta(13n, 6n, "latest")], 13n)
    release({ workItem: work(5n, "restored") })
    await Promise.all([older, newer])
    await commit([delta(12n, 6n)], 12n)
    await boot()
    expect(workItemsCollection.get("item")?.title).toBe("latest")
    expect(await checkpoint()).toBe("13")
  })

  it("fails closed on an unrecognized scope and discards pending point reads after logout", async () => {
    const { getWorkItem } = fixture()
    await boot()
    const other = create(ScopeCollectionCursorSchema, {
      ...cursor(11n),
      tenantId: "another",
    })
    await expect(
      commitStreamBatchAtomically({ deltas: [], updatedCursors: [other] }),
    ).rejects.toMatchObject({ code: Code.FailedPrecondition })
    expect(await checkpoint()).toBe("10")
    let release!: (response: { workItem: WorkItem }) => void
    getWorkItem.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          release = resolve
        }),
    )
    const pointer = create(EntityDeltaSchema, {
      ...delta(12n, 5n),
      kind: DeltaKind.UPSERT,
      envelopeKind: DeltaEnvelopeKind.RECORD_POINTER,
    })
    const pending = commit([pointer], 12n)
    await vi.waitFor(() => expect(getWorkItem).toHaveBeenCalledOnce())
    await purgeAllSessionStateOnUnauthorizedOrLogout()
    release({ workItem: work(5n, "no longer visible") })
    await expect(pending).rejects.toMatchObject({ name: "AbortError" })
    expect(workItemsCollection.size).toBe(0)
    expect(inspectEncryptedEnvelopeMirror()).toHaveLength(0)
  })

  it("orders alarm updates by stored version even when producer clocks disagree", async () => {
    fixture()
    await boot()
    const collection = SyncCollection.ALARMS
    const event = (
      seq: bigint,
      version: bigint,
      seconds: bigint,
      entityVersion = version,
    ) =>
      create(EntityDeltaSchema, {
        tenantId,
        collection,
        entityId: "db",
        kind: DeltaKind.UPSERT,
        jetstreamSeq: seq,
        entityVersion,
        payload: {
          case: "alarm",
          value: create(AlarmSchema, {
            tenantId,
            id: "db",
            version,
            updatedAt: { seconds },
          }),
        },
      })
    await commitStreamBatchAtomically({
      deltas: [
        event(12n, 1n, 800n),
        event(13n, 3n, 700n),
        event(14n, 2n, 900n),
      ],
      updatedCursors: [cursor(14n, collection)],
    })
    expect(alarmsCollection.get("db")?.version).toBe(3n)
    await expect(
      commitStreamBatchAtomically({
        deltas: [event(15n, 3n, 905n, 4n)],
        updatedCursors: [cursor(15n, collection)],
      }),
    ).rejects.toMatchObject({ code: Code.FailedPrecondition })
    await commitStreamBatchAtomically({
      deltas: [event(15n, 4n, 650n)],
      updatedCursors: [cursor(15n, collection)],
    })
    expect(alarmsCollection.get("db")?.version).toBe(4n)
  })

  it("keeps amended approvals ahead of delayed votes and rejects a mismatched stream revision", async () => {
    fixture()
    await boot()
    const collection = SyncCollection.APPROVALS
    const current = create(ApprovalRequestSummarySchema, {
      tenantId,
      id: "proposal",
      status: "PENDING",
      version: 3n,
      currentPayloadJcsSha256: "amended",
      modifierPseudonymIds: ["editor"],
    })
    const previous = create(ApprovalRequestSummarySchema, {
      tenantId,
      id: "proposal",
      status: "PENDING",
      version: 2n,
      currentPayloadJcsSha256: "old",
      decisions: [{ approverPseudonymId: "reviewer", approved: true }],
    })
    const event = (
      value: typeof current,
      seq: bigint,
      entityVersion = value.version,
    ) =>
      create(EntityDeltaSchema, {
        tenantId,
        collection,
        entityId: value.id,
        kind: DeltaKind.UPSERT,
        jetstreamSeq: seq,
        entityVersion,
        payload: { case: "approval", value },
      })
    await projectApprovalMutationResponse(current)
    await commitStreamBatchAtomically({
      deltas: [event(previous, 12n)],
      updatedCursors: [cursor(12n, collection)],
    })
    expect(approvalsCollection.get(current.id)).toMatchObject({
      version: 3n,
      decisionCount: 0,
      modifierPseudonymIds: ["editor"],
    })
    await expect(
      commitStreamBatchAtomically({
        deltas: [event(previous, 14n, 4n)],
        updatedCursors: [cursor(14n, collection)],
      }),
    ).rejects.toMatchObject({ code: Code.FailedPrecondition })
    await commitStreamBatchAtomically({
      deltas: [event({ ...current, version: 4n, status: "EXPIRED" }, 14n)],
      updatedCursors: [cursor(14n, collection)],
    })
    await projectApprovalMutationResponse(current)
    expect(approvalsCollection.get(current.id)).toMatchObject({
      version: 4n,
      status: "EXPIRED",
    })
  })

  it("buffers broadcasts during startup and discards stale deletes across all collections", async () => {
    fixture()
    await boot()
    const channel: BroadcastChannelLike = {
      onmessage: null,
      close() {},
      postMessage() {},
    }
    const follower = createSingletonTabSyncCoordinator({
      channelFactory: () => channel,
      acquireLock: async (_name, _signal, _held, queued) => queued(),
    })
    let finish!: () => void
    const held = new Promise<void>((resolve) => {
      finish = resolve
    })
    const ready = follower.start(() => held)
    const broadcast = (
      rows: Extract<
        Parameters<BroadcastChannelLike["postMessage"]>[0],
        { type: "TAB_DELTAS" }
      >["rows"],
    ) => {
      channel.onmessage!({
        data: {
          type: "TAB_DELTAS",
          actorId: PERSONA_PRESETS[0]!.actorId,
          storeEpochId: "test",
          sourceTabId: "other",
          rows,
          cursors: [],
        },
      })
    }
    const original = workItemsCollection.get("item")!
    broadcast([
      {
        tenantId,
        entityId: "item",
        kind: "upsert",
        collection: "work-items",
        ephemeralRamOnly: false,
        jetstreamSeq: "11",
        serializedRowJson: serializeRowWithBigInt({
          ...original,
          title: "buffered",
          lastSeq: 11n,
          version: 4n,
        }),
      },
    ])
    expect(workItemsCollection.get("item")?.title).toBe("original")
    finish()
    await ready
    await vi.waitFor(() =>
      expect(workItemsCollection.get("item")?.title).toBe("buffered"),
    )
    const entries = [
      {
        col: SyncCollection.ALARMS,
        name: "alarms",
        payload: {
          case: "alarm",
          value: create(AlarmSchema, { tenantId, id: "a", version: 7n }),
        },
        id: "a",
      },
      {
        col: SyncCollection.APPROVALS,
        name: "approvals",
        payload: {
          case: "approval",
          value: create(ApprovalRequestSummarySchema, {
            tenantId,
            id: "p",
            version: 7n,
          }),
        },
        id: "p",
      },
      {
        col: SyncCollection.CFS_HEALTH,
        name: "cfs-health",
        payload: {
          case: "cfsHealth",
          value: create(CfsHealthSummarySchema, { tenantId, cfsUri: "s" }),
        },
        id: "s",
      },
    ] as const
    const deltas = entries.map(({ col, payload, id }) =>
      create(EntityDeltaSchema, {
        tenantId,
        collection: col,
        entityId: id,
        kind: DeltaKind.UPSERT,
        jetstreamSeq: 14n,
        entityVersion: 7n,
        payload,
      }),
    )
    await commitStreamBatchAtomically({ deltas, updatedCursors: [] })
    await commitStreamBatchAtomically({
      deltas: entries.map(({ col, id }) =>
        create(EntityDeltaSchema, {
          tenantId,
          collection: col,
          entityId: id,
          kind: DeltaKind.DELETE,
          jetstreamSeq: 15n,
          entityVersion: 6n,
        }),
      ),
      updatedCursors: [],
    })
    broadcast(
      entries.map(({ name, id }) => ({
        tenantId,
        collection: name,
        entityId: id === "s" ? tenantId + "|s" : id,
        kind: "delete",
        entityVersion: "7",
        jetstreamSeq: "13",
        ephemeralRamOnly: false,
      })),
    )
    broadcast([
      {
        tenantId,
        entityId: "item",
        kind: "delete",
        collection: "work-items",
        ephemeralRamOnly: false,
        entityVersion: "5",
        jetstreamSeq: "16",
      },
    ])
    await vi.waitFor(() => expect(workItemsCollection.has("item")).toBe(false))
    expect(alarmsCollection.has("a")).toBe(true)
    expect(approvalsCollection.has("p")).toBe(true)
    expect(cfsHealthCollection.has(tenantId + "|s")).toBe(true)
    follower.stop()
  })
})

describe("browser cache lease", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] })
  })

  afterEach(async () => {
    await purgeAllSessionStateOnUnauthorizedOrLogout()
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  it.each([undefined, timestampFromMs(1)])(
    "rejects an absent or expired deadline before reading a checkpoint",
    async (leaseExpiresAt) => {
      const { issue, snapshot } = fixture()
      const aes256GcmKeyMaterial = new Uint8Array(32).fill(8)
      issue.mockResolvedValueOnce({
        tenantScopes: [],
        storeEpochId: "test",
        aes256GcmKeyMaterial,
        leaseExpiresAt,
      })
      await expect(boot()).rejects.toThrow(/lease/i)
      expect(snapshot).not.toHaveBeenCalled()
      expect(getActiveRamCryptoKey()).toBeNull()
      expect(aes256GcmKeyMaterial.every((b) => b === 0)).toBe(true)
    },
  )

  it("renews without a new snapshot and stops on logout", async () => {
    const { issue, snapshot } = fixture()
    await boot()
    const key = getActiveRamCryptoKey()
    await commit([delta(11n, 4n, "updated")], 11n)
    await vi.advanceTimersByTimeAsync(14 * 60_000)
    await vi.waitFor(() => expect(issue).toHaveBeenCalledTimes(2))
    await vi.waitFor(() => expect(getActiveRamCryptoKey()).not.toBe(key))
    await vi.advanceTimersByTimeAsync(61_000)
    expect(getActiveRamCryptoKey()).not.toBeNull()
    expect(getSessionState().status).toBe("AUTHENTICATED")
    expect(workItemsCollection.get("item")?.title).toBe("updated")
    expect(snapshot).toHaveBeenCalledTimes(1)
    await purgeAllSessionStateOnUnauthorizedOrLogout()
    await vi.advanceTimersByTimeAsync(60 * 60_000)
    expect(issue).toHaveBeenCalledTimes(2)
  })

  it("honors the original deadline during a stalled renewal and ignores late material", async () => {
    const { issue } = fixture()
    await boot()
    const cached = stored()[0]!
    let release!: () => void
    const late = new Uint8Array(32).fill(9)
    issue.mockImplementationOnce(async () => {
      await new Promise<void>((resolve) => {
        release = resolve
      })
      return {
        tenantScopes: [{ tenantId, ephemeralRamOnly: false }],
        storeEpochId: "test",
        aes256GcmKeyMaterial: late,
        leaseExpiresAt: timestampFromMs(Date.now() + 900_000),
      }
    })
    await vi.advanceTimersByTimeAsync(840_000)
    await vi.waitFor(() => expect(release).toBeTypeOf("function"))
    await vi.advanceTimersByTimeAsync(60_000)
    expect(getActiveRamCryptoKey()).toBeNull()
    expect(getSessionState().status).toBe("PAUSED")
    expect(workItemsCollection.size).toBe(0)
    await expect(unsealEncryptedEnvelope(cached)).resolves.toBeNull()
    release()
    await vi.waitFor(() => expect(late[0]).toBe(0))
    expect(getActiveRamCryptoKey()).toBeNull()
  })

  it("retires a session if the key changed within its epoch", async () => {
    const { issue } = fixture()
    await boot()
    issue.mockImplementationOnce(async () => ({
      tenantScopes: [{ tenantId, ephemeralRamOnly: false }],
      storeEpochId: "test",
      aes256GcmKeyMaterial: new Uint8Array(32).fill(8),
      leaseExpiresAt: timestampFromMs(Date.now() + 900_000),
    }))
    await vi.advanceTimersByTimeAsync(840_000)
    await vi.waitFor(() => expect(getSessionState().status).toBe("EXPIRED"))
    expect(workItemsCollection.size).toBe(0)
    expect(getActiveRamCryptoKey()).toBeNull()
  })

  it("checks the wall-clock deadline when a suspended page resumes", async () => {
    const { issue } = fixture()
    vi.stubGlobal("window", new EventTarget())
    vi.stubGlobal("document", new EventTarget())
    await boot()
    vi.setSystemTime(Date.now() + 901_000)
    expect(getActiveRamCryptoKey()).toBeNull()
    window.dispatchEvent(new Event("pageshow"))
    expect(getSessionState().status).toBe("PAUSED")
    expect(workItemsCollection.size).toBe(0)
    await boot()
    expect(getSessionState().status).toBe("AUTHENTICATED")
    expect(workItemsCollection.size).toBe(1)
    expect(issue).toHaveBeenCalledTimes(2)
  })
  it("recovers from an interrupted renewal before the old lease expires", async () => {
    const { issue, snapshot } = fixture()
    await boot()
    const key = getActiveRamCryptoKey()
    issue.mockRejectedValueOnce(new ConnectError("Retry", Code.Unavailable))
    await vi.advanceTimersByTimeAsync(840_000)
    await vi.waitFor(() => expect(issue).toHaveBeenCalledTimes(2))
    expect(getActiveRamCryptoKey()).toBe(key)
    expect(workItemsCollection.size).toBe(1)
    await vi.advanceTimersByTimeAsync(5_001)
    await vi.waitFor(() => expect(getActiveRamCryptoKey()).not.toBe(key))
    await vi.advanceTimersByTimeAsync(60_000)
    expect(issue).toHaveBeenCalledTimes(3)
    expect(snapshot).toHaveBeenCalledTimes(1)
    expect(getSessionState().status).toBe("AUTHENTICATED")
    expect(workItemsCollection.size).toBe(1)
  })
  it("retires the key and renewal when the initial snapshot contains an unleased tenant", async () => {
    const { issue, snapshot } = fixture()
    snapshot.mockResolvedValueOnce(
      create(BootstrapSyncSnapshotResponseSchema, {
        storeEpochId: "test",
        cursors: [{ ...cursor(5n), tenantId: "missing-grant" }],
      }),
    )
    await expect(boot()).rejects.toThrow(/outside current grants/i)
    expect(workItemsCollection.size).toBe(0)
    expect(getActiveRamCryptoKey()).toBeNull()
    await vi.advanceTimersByTimeAsync(900_000)
    expect(issue).toHaveBeenCalledTimes(1)
  })

  it("evicts revoked grants and enforces new RAM-only policy at renewal", async () => {
    const { tenantScopes } = fixture()
    tenantScopes.push({ tenantId: "tenant-b", ephemeralRamOnly: false })
    await boot()
    expect(workItemsCollection.size).toBe(2)
    expect(stored().length).toBeGreaterThan(0)
    tenantScopes.pop()
    tenantScopes[0]!.ephemeralRamOnly = true
    await vi.advanceTimersByTimeAsync(840_000)
    await vi.waitFor(() => expect(workItemsCollection.size).toBe(1))
    expect(workItemsCollection.get("item")?.tenantId).toBe(tenantId)
    await vi.waitFor(() =>
      expect(inspectEncryptedEnvelopeMirror()).toHaveLength(0),
    )
    expect(getSessionState().status).toBe("AUTHENTICATED")
  })
})
