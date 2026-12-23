import { create } from "@bufbuild/protobuf"
import { Code, ConnectError } from "@connectrpc/connect"
import {
  DeltaKind,
  type EntityDelta,
  type ScopeCollectionCursor,
  ScopeCollectionCursorSchema,
  SyncCollection,
} from "@openmsp/rpc-contracts"

export interface PortableCursorSnapshot {
  readonly tenantId: string
  readonly collection: SyncCollection
  readonly lastJetstreamSeq: string
}

export interface PortableRowSnapshot {
  readonly collection: "work-items" | "alarms" | "approvals"
  readonly kind: "upsert" | "delete" | "tombstone_scope" | "reset_required"
  readonly tenantId: string
  readonly entityId: string
  readonly ephemeralRamOnly: boolean
  readonly serializedRowJson?: string
}

export type SyncBroadcastMessage =
  | {
      readonly type: "TAB_DELTAS"
      readonly sourceTabId: string
      readonly actorId: string
      readonly storeEpochId: string
      readonly rows: ReadonlyArray<PortableRowSnapshot>
      readonly cursors: ReadonlyArray<PortableCursorSnapshot>
    }
  | {
      readonly type: "CURSOR_HEARTBEAT"
      readonly sourceTabId: string
      readonly actorId: string
      readonly storeEpochId: string
      readonly cursors: ReadonlyArray<PortableCursorSnapshot>
    }
  | {
      readonly type: "SESSION_PURGED"
      readonly sourceTabId: string
    }

export interface BroadcastChannelLike {
  postMessage(message: SyncBroadcastMessage): void
  onmessage: ((event: { readonly data: SyncBroadcastMessage }) => void) | null
  close(): void
}

export type WebLockAcquireFn = (
  lockName: string,
  signal: AbortSignal,
  heldCallback: (leaderSignal: AbortSignal) => Promise<void>,
) => Promise<void>

export const defaultBrowserBroadcastChannelFactory = (
  channelName: string,
): BroadcastChannelLike | null => {
  if (typeof globalThis.BroadcastChannel === "undefined") {
    return null
  }
  const ch = new globalThis.BroadcastChannel(channelName)
  return {
    postMessage: (msg) => ch.postMessage(msg),
    set onmessage(
      fn: ((event: { readonly data: SyncBroadcastMessage }) => void) | null,
    ) {
      ch.onmessage = fn as ((ev: MessageEvent) => unknown) | null
    },
    get onmessage() {
      return ch.onmessage as
        | ((event: { readonly data: SyncBroadcastMessage }) => void)
        | null
    },
    close: () => ch.close(),
  }
}

export const defaultNavigatorWebLockAcquire: WebLockAcquireFn | null =
  typeof globalThis.navigator !== "undefined" &&
  typeof globalThis.navigator.locks?.request === "function"
    ? async (lockName, signal, heldCallback) => {
        try {
          await globalThis.navigator.locks.request(
            lockName,
            { mode: "exclusive", signal },
            async () => {
              if (signal.aborted) return
              await heldCallback(signal)
            },
          )
        } catch {
          // Aborted lock wait on tab close or persona switch
        }
      }
    : null

export interface StreamBatchChunk {
  readonly deltas: ReadonlyArray<EntityDelta>
  readonly updatedCursors: ReadonlyArray<ScopeCollectionCursor>
}

export interface MultiTabSyncAdapter {
  readonly getActorId: () => string
  readonly getStoreEpochId: () => string
  readonly isEphemeralTenant: (tenantId: string) => boolean
  readonly applyDeltaAndProjectRow: (
    delta: EntityDelta,
  ) => Promise<PortableRowSnapshot | null>
  readonly applyProjectedFollowerRow: (row: PortableRowSnapshot) => Promise<void>
  readonly sealDurableCursor: (cursor: PortableCursorSnapshot) => Promise<void>
  readonly loadSealedDurableCursors: () => Promise<
    ReadonlyArray<PortableCursorSnapshot>
  >
  readonly openDeltaStream: (
    cursors: ReadonlyArray<ScopeCollectionCursor>,
    signal: AbortSignal,
  ) => AsyncIterable<StreamBatchChunk>
  readonly onRemoteSessionPurged: () => Promise<void>
}

const cursorKey = (tenantId: string, collection: SyncCollection): string =>
  `${tenantId}|${collection}`

export class MultiTabSyncCoordinator {
  readonly tabId: string
  private readonly channelName: string
  private readonly channelFactory: (name: string) => BroadcastChannelLike | null
  private readonly acquireLock: WebLockAcquireFn | null
  private readonly adapter: MultiTabSyncAdapter
  private readonly baseBackoffMs: number
  private readonly maxBackoffMs: number

  private channel: BroadcastChannelLike | null = null
  private loopAbort: AbortController | null = null
  private isLeaderTab = false
  private readonly cursors = new Map<string, PortableCursorSnapshot>()

  constructor(opts: {
    readonly tabId: string
    readonly adapter: MultiTabSyncAdapter
    readonly channelName?: string
    readonly channelFactory?: (name: string) => BroadcastChannelLike | null
    readonly acquireLock?: WebLockAcquireFn | null
    readonly baseBackoffMs?: number
    readonly maxBackoffMs?: number
  }) {
    this.tabId = opts.tabId
    this.adapter = opts.adapter
    this.channelName = opts.channelName ?? "openmsp-sync-v1"
    this.channelFactory =
      opts.channelFactory ?? defaultBrowserBroadcastChannelFactory
    this.acquireLock =
      opts.acquireLock === undefined
        ? defaultNavigatorWebLockAcquire
        : opts.acquireLock
    this.baseBackoffMs = opts.baseBackoffMs ?? 200
    this.maxBackoffMs = opts.maxBackoffMs ?? 5_000
  }

  get isLeader(): boolean {
    return this.isLeaderTab
  }

  getCursors(): ReadonlyArray<ScopeCollectionCursor> {
    return Array.from(this.cursors.values()).map((c) =>
      create(ScopeCollectionCursorSchema, {
        tenantId: c.tenantId,
        collection: c.collection,
        lastJetstreamSeq: BigInt(c.lastJetstreamSeq),
      }),
    )
  }

  recordCursor(cur: ScopeCollectionCursor | PortableCursorSnapshot): boolean {
    const seqBig =
      typeof cur.lastJetstreamSeq === "bigint"
        ? cur.lastJetstreamSeq
        : BigInt(cur.lastJetstreamSeq)
    const key = cursorKey(cur.tenantId, cur.collection)
    const existing = this.cursors.get(key)
    if (existing && BigInt(existing.lastJetstreamSeq) >= seqBig) {
      return false
    }
    this.cursors.set(key, {
      tenantId: cur.tenantId,
      collection: cur.collection,
      lastJetstreamSeq: seqBig.toString(),
    })
    return true
  }

  clearCursorsForTenant(tenantId: string) {
    for (const k of Array.from(this.cursors.keys())) {
      if (k.startsWith(`${tenantId}|`)) {
        this.cursors.delete(k)
      }
    }
  }

  clearAllCursors() {
    this.cursors.clear()
  }

  start(): void {
    this.stop()
    const ch = this.channelFactory(this.channelName)
    this.channel = ch
    if (ch) {
      ch.onmessage = (ev) => {
        void this.handleBroadcastMessage(ev.data)
      }
    }

    if (!this.acquireLock) {
      return
    }
    const ctrl = new AbortController()
    this.loopAbort = ctrl
    const lockName = `openmsp:sync-leader:${this.adapter.getActorId()}`
    void this.acquireLock(lockName, ctrl.signal, async (leaderSignal) => {
      this.isLeaderTab = true
      try {
        await this.hydrateDurableCursorsBeforeStreaming()
        await this.runPersistentLeaderStream(leaderSignal)
      } finally {
        this.isLeaderTab = false
      }
    })
  }

  stop(): void {
    this.loopAbort?.abort()
    this.loopAbort = null
    this.isLeaderTab = false
    if (this.channel) {
      this.channel.onmessage = null
      this.channel.close()
      this.channel = null
    }
  }

  broadcastSessionPurged(): void {
    this.channel?.postMessage({
      type: "SESSION_PURGED",
      sourceTabId: this.tabId,
    })
  }

  private async hydrateDurableCursorsBeforeStreaming(): Promise<void> {
    const sealed = await this.adapter.loadSealedDurableCursors()
    for (const cur of sealed) {
      if (!this.adapter.isEphemeralTenant(cur.tenantId)) {
        this.recordCursor(cur)
      }
    }
  }

  private async handleBroadcastMessage(msg: SyncBroadcastMessage): Promise<void> {
    if (!msg || msg.sourceTabId === this.tabId) {
      return
    }
    if (msg.type === "SESSION_PURGED") {
      this.clearAllCursors()
      await this.adapter.onRemoteSessionPurged()
      return
    }
    if (
      msg.actorId !== this.adapter.getActorId() ||
      msg.storeEpochId !== this.adapter.getStoreEpochId()
    ) {
      return
    }
    if (msg.type === "TAB_DELTAS") {
      let resetInBatch = false
      const tombstonedTenants = new Set<string>()
      for (const row of msg.rows) {
        if (row.kind === "reset_required") {
          resetInBatch = true
          this.clearAllCursors()
        } else if (row.kind === "tombstone_scope") {
          if (row.tenantId) {
            tombstonedTenants.add(row.tenantId)
            this.clearCursorsForTenant(row.tenantId)
          }
        }
        await this.adapter.applyProjectedFollowerRow(row)
      }
      if (!resetInBatch) {
        for (const cur of msg.cursors) {
          if (
            !tombstonedTenants.has(cur.tenantId) &&
            !this.adapter.isEphemeralTenant(cur.tenantId)
          ) {
            this.recordCursor(cur)
          }
        }
      }
    } else if (msg.type === "CURSOR_HEARTBEAT") {
      for (const cur of msg.cursors) {
        if (!this.adapter.isEphemeralTenant(cur.tenantId)) {
          this.recordCursor(cur)
        }
      }
    }
  }

  private async runPersistentLeaderStream(signal: AbortSignal): Promise<void> {
    let attempt = 0
    while (!signal.aborted) {
      try {
        const stream = this.adapter.openDeltaStream(this.getCursors(), signal)
        for await (const chunk of stream) {
          if (signal.aborted) return
          attempt = 0

          let resetInChunk = false
          const tombstonedTenantsInChunk = new Set<string>()
          const projectedRows: Array<PortableRowSnapshot> = []
          for (const d of chunk.deltas) {
            if (d.kind === DeltaKind.RESET_REQUIRED) {
              resetInChunk = true
              this.clearAllCursors()
            } else if (d.kind === DeltaKind.TOMBSTONE_SCOPE && d.tenantId) {
              tombstonedTenantsInChunk.add(d.tenantId)
              this.clearCursorsForTenant(d.tenantId)
            }
            const snap = await this.adapter.applyDeltaAndProjectRow(d)
            if (snap) {
              projectedRows.push(snap)
            }
          }

          const updatedPortable: Array<PortableCursorSnapshot> = []
          if (!resetInChunk) {
            for (const cur of chunk.updatedCursors) {
              if (tombstonedTenantsInChunk.has(cur.tenantId)) {
                this.clearCursorsForTenant(cur.tenantId)
                continue
              }
              const advanced = this.recordCursor(cur)
              const snap: PortableCursorSnapshot = {
                tenantId: cur.tenantId,
                collection: cur.collection,
                lastJetstreamSeq: cur.lastJetstreamSeq.toString(),
              }
              if (!this.adapter.isEphemeralTenant(cur.tenantId)) {
                updatedPortable.push(snap)
                if (advanced) {
                  await this.adapter.sealDurableCursor(snap)
                }
              }
            }
          }

          if (projectedRows.length > 0 || updatedPortable.length > 0) {
            this.channel?.postMessage({
              type: "TAB_DELTAS",
              sourceTabId: this.tabId,
              actorId: this.adapter.getActorId(),
              storeEpochId: this.adapter.getStoreEpochId(),
              rows: projectedRows,
              cursors: updatedPortable,
            })
          }
        }
      } catch (err) {
        if (signal.aborted) return
        const connectCode =
          err instanceof ConnectError
            ? err.code
            : typeof (err as { code?: unknown })?.code === "number"
              ? ((err as { code: number }).code as Code)
              : null
        if (connectCode === Code.Unauthenticated) {
          this.clearAllCursors()
          await this.adapter.onRemoteSessionPurged()
          return
        }
        if (connectCode === Code.PermissionDenied) {
          return
        }
      }

      if (signal.aborted) return
      attempt++
      const exp = Math.min(
        this.maxBackoffMs,
        this.baseBackoffMs * 2 ** Math.min(attempt - 1, 5),
      )
      const jitter = Math.floor(Math.random() * Math.max(25, exp * 0.25))
      await new Promise<void>((resolve) => {
        const onAbort = () => {
          clearTimeout(timer)
          resolve()
        }
        const timer = setTimeout(() => {
          signal.removeEventListener("abort", onAbort)
          resolve()
        }, exp + jitter)
        signal.addEventListener("abort", onAbort, { once: true })
      })
    }
  }
}
