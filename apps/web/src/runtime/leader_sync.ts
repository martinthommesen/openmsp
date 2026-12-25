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
  readonly ephemeralRamOnly?: boolean
}

export interface PortableRowSnapshot {
  readonly collection: "work-items" | "alarms" | "approvals" | "cfs-health"
  readonly kind:
    | "upsert"
    | "delete"
    | "tombstone_scope"
    | "ram_only_scope"
    | "reset_required"
  readonly tenantId: string
  readonly entityId: string
  readonly ephemeralRamOnly: boolean
  readonly serializedRowJson?: string
  readonly entityVersion?: string
  readonly jetstreamSeq?: string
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
      readonly type: "EPOCH_RESET"
      readonly sourceTabId: string
      readonly actorId: string
      readonly storeEpochId: string
      readonly rows: ReadonlyArray<PortableRowSnapshot>
      readonly cursors: ReadonlyArray<PortableCursorSnapshot>
    }
  | {
      readonly type: "SESSION_PURGED"
      readonly sourceTabId: string
      readonly reason?: "expired" | "signed_out" | "unauthorized"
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
  onQueued: () => void,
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
        ((event: { readonly data: SyncBroadcastMessage }) => void) | null
    },
    close: () => ch.close(),
  }
}

export const defaultNavigatorWebLockAcquire: WebLockAcquireFn | null =
  typeof globalThis.navigator !== "undefined" &&
  typeof globalThis.navigator.locks?.request === "function"
    ? async (lockName, signal, heldCallback, onQueued) => {
        const locks = globalThis.navigator.locks
        // Decide write ownership before opening the cache. A follower can
        // finish loading while waiting to inherit the stream.
        const acquired = await locks.request(
          lockName,
          { ifAvailable: true },
          async (lock) => {
            if (!lock) return false
            if (!signal.aborted) await heldCallback(signal)
            return true
          },
        )
        if (acquired || signal.aborted) return
        onQueued()
        await locks.request(lockName, { signal }, async () => {
          if (!signal.aborted) await heldCallback(signal)
        })
      }
    : null

export interface StreamBatchChunk {
  readonly deltas: ReadonlyArray<EntityDelta>
  readonly updatedCursors: ReadonlyArray<ScopeCollectionCursor>
  readonly consistency?: { readonly storeEpochId?: string }
}

export interface AtomicStreamBatchCommitResult {
  readonly projectedRows: ReadonlyArray<PortableRowSnapshot>
  readonly committedCursors: ReadonlyArray<PortableCursorSnapshot>
  readonly resetRequired: boolean
  readonly tombstonedTenants: ReadonlySet<string>
}

export interface EpochResetRecoveryResult {
  readonly storeEpochId: string
  readonly rows: ReadonlyArray<PortableRowSnapshot>
  readonly cursors: ReadonlyArray<PortableCursorSnapshot>
}

export interface SyncTransportHealthUpdate {
  readonly status: "CONNECTING" | "LIVE" | "STALE" | "SYNC_ERROR"
  readonly errorMessage?: string
  readonly lastSyncedAtMs?: number
  readonly usingPollingFallback?: boolean
}

export interface MultiTabSyncAdapter {
  readonly getActorId: () => string
  readonly getStoreEpochId: () => string
  readonly applyFollowerBatch: (
    rows: ReadonlyArray<PortableRowSnapshot>,
    cursors: ReadonlyArray<PortableCursorSnapshot>,
    epoch: string,
  ) => Promise<void>
  readonly openDeltaStream: (
    cursors: ReadonlyArray<ScopeCollectionCursor>,
    signal: AbortSignal,
  ) => AsyncIterable<StreamBatchChunk>
  readonly onRemoteSessionPurged: (
    reason?: "expired" | "signed_out" | "unauthorized",
  ) => Promise<void>
  readonly commitStreamBatch: (
    chunk: StreamBatchChunk,
  ) => Promise<AtomicStreamBatchCommitResult>
  readonly restoreOnTakeover: () => Promise<EpochResetRecoveryResult | null>
  readonly onEpochOrResetRequired: (
    observedStoreEpochId?: string,
  ) => Promise<EpochResetRecoveryResult>
  readonly onRemoteEpochReset: (msg: {
    readonly storeEpochId: string
    readonly rows: ReadonlyArray<PortableRowSnapshot>
    readonly cursors: ReadonlyArray<PortableCursorSnapshot>
  }) => Promise<void>
  readonly onSyncStateChange?: (update: SyncTransportHealthUpdate) => void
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
  private usingFallbackLoop = false
  private streamGeneration = 0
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

  get isUsingPollingFallback(): boolean {
    return this.usingFallbackLoop
  }

  get currentStreamGeneration(): number {
    return this.streamGeneration
  }

  getCursors(): ReadonlyArray<ScopeCollectionCursor> {
    return Array.from(this.cursors.values()).map((c) =>
      create(ScopeCollectionCursorSchema, {
        tenantId: c.tenantId,
        collection: c.collection,
        lastJetstreamSeq: BigInt(c.lastJetstreamSeq),
        ephemeralRamOnly: Boolean(c.ephemeralRamOnly),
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
      ephemeralRamOnly: Boolean(cur.ephemeralRamOnly),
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

  broadcastProjectedRows(
    rows: ReadonlyArray<PortableRowSnapshot>,
    cursors: ReadonlyArray<PortableCursorSnapshot>,
  ): void {
    if (rows.length === 0 && cursors.length === 0) return
    this.channel?.postMessage({
      type: "TAB_DELTAS",
      sourceTabId: this.tabId,
      actorId: this.adapter.getActorId(),
      storeEpochId: this.adapter.getStoreEpochId(),
      rows,
      cursors,
    })
  }

  async start(initialize?: () => Promise<void>): Promise<void> {
    this.stop()
    const ctrl = new AbortController()
    this.loopAbort = ctrl
    const ch = this.channelFactory(this.channelName)
    this.channel = ch
    // Subscribe before starting the snapshot. Delivery is ordered behind it,
    // so a follower cannot skip a write that raced its initial read.
    let assignRole!: (leader: boolean) => void
    let rejectRole!: (reason: unknown) => void
    const role = new Promise<boolean>((resolve, reject) => {
      assignRole = resolve
      rejectRole = reject
    })
    ctrl.signal.addEventListener("abort", () => assignRole(false), {
      once: true,
    })
    const initialized = role.then(async (leader) => {
      ctrl.signal.throwIfAborted()
      this.isLeaderTab = leader
      await initialize?.()
    })
    let ready = initialized
    if (ch) {
      ch.onmessage = ({ data }) => {
        if (!data || data.sourceTabId === this.tabId || ctrl.signal.aborted)
          return
        if (data.type === "SESSION_PURGED") {
          this.clearAllCursors()
          void this.adapter.onRemoteSessionPurged(data.reason)
          return
        }
        ready = ready
          .then(async () => {
            if (
              ctrl.signal.aborted ||
              data.actorId !== this.adapter.getActorId()
            )
              return
            await this.receive(data, ctrl.signal)
          })
          .catch((err) => {
            if (!ctrl.signal.aborted) this.reportError(err)
          })
      }
    }
    this.usingFallbackLoop = !this.acquireLock || !ch
    const lead = async (signal: AbortSignal) => {
      assignRole(true)
      await initialized
      await ready
      if (signal.aborted || ctrl.signal.aborted) return
      // On takeover the persisted projection can differ from the follower's
      // snapshot or manual refresh. Re-establish a complete durable base.
      const takingOver = !this.isLeaderTab
      this.isLeaderTab = true
      try {
        await this.runPersistentLeaderStream(signal, takingOver)
      } finally {
        if (this.loopAbort === ctrl) this.isLeaderTab = false
      }
    }
    const startStream = async () => {
      if (this.acquireLock && ch) {
        const name =
          "openmsp:sync-leader:" +
          this.channelName +
          ":" +
          this.adapter.getActorId()
        await this.acquireLock(name, ctrl.signal, lead, () => assignRole(false))
      } else {
        this.adapter.onSyncStateChange?.({
          status: "CONNECTING",
          usingPollingFallback: true,
        })
        await lead(ctrl.signal)
      }
    }
    void startStream().catch((err) => {
      if (ctrl.signal.aborted) return
      rejectRole(err)
      this.reportError(err, "SYNC_ERROR")
    })
    try {
      await initialized
    } catch (err) {
      if (this.loopAbort === ctrl) this.stop()
      throw err
    }
  }

  stop(): void {
    this.streamGeneration++
    this.loopAbort?.abort()
    this.loopAbort = null
    this.isLeaderTab = false
    this.usingFallbackLoop = false
    if (this.channel) {
      this.channel.onmessage = null
      this.channel.close()
      this.channel = null
    }
  }

  broadcastSessionPurged(
    reason?: "expired" | "signed_out" | "unauthorized",
  ): void {
    this.channel?.postMessage({
      type: "SESSION_PURGED",
      sourceTabId: this.tabId,
      reason,
    })
  }

  broadcastReset(recovery: EpochResetRecoveryResult) {
    this.clearAllCursors()
    for (const cursor of recovery.cursors) this.recordCursor(cursor)
    this.channel?.postMessage({
      type: "EPOCH_RESET",
      sourceTabId: this.tabId,
      actorId: this.adapter.getActorId(),
      ...recovery,
    })
  }

  private async receive(
    msg: Exclude<SyncBroadcastMessage, { type: "SESSION_PURGED" }>,
    signal: AbortSignal,
  ) {
    if (msg.type === "EPOCH_RESET") {
      await this.adapter.onRemoteEpochReset(msg)
      if (signal.aborted || msg.storeEpochId !== this.adapter.getStoreEpochId())
        return
      this.clearAllCursors()
    } else {
      if (msg.storeEpochId !== this.adapter.getStoreEpochId()) return
      await this.adapter.applyFollowerBatch(
        msg.rows,
        msg.cursors,
        msg.storeEpochId,
      )
      if (signal.aborted || msg.storeEpochId !== this.adapter.getStoreEpochId())
        return
    }
    const removed = new Set(
      msg.rows
        .filter((row) => row.kind === "tombstone_scope")
        .map((row) => row.tenantId),
    )
    for (const tid of removed) this.clearCursorsForTenant(tid)
    for (const cursor of msg.cursors)
      if (!removed.has(cursor.tenantId)) this.recordCursor(cursor)
    this.reportLive()
  }

  private reportLive() {
    this.adapter.onSyncStateChange?.({
      status: "LIVE",
      lastSyncedAtMs: Date.now(),
      usingPollingFallback: this.usingFallbackLoop,
    })
  }

  private reportError(err: unknown, status: "STALE" | "SYNC_ERROR" = "STALE") {
    this.adapter.onSyncStateChange?.({
      status,
      errorMessage:
        err instanceof Error ? err.message : "Sync stream interrupted",
      usingPollingFallback: this.usingFallbackLoop,
    })
  }

  private async sleepWithAbort(ms: number, signal: AbortSignal): Promise<void> {
    if (signal.aborted || ms <= 0) return
    await new Promise<void>((resolve) => {
      const onAbort = () => {
        clearTimeout(timer)
        resolve()
      }
      const timer = setTimeout(() => {
        signal.removeEventListener("abort", onAbort)
        resolve()
      }, ms)
      signal.addEventListener("abort", onAbort, { once: true })
    })
  }

  private async runPersistentLeaderStream(
    signal: AbortSignal,
    takingOver: boolean,
  ): Promise<void> {
    let recovering = takingOver
    let attempt = 0
    let live = false
    let observedEpoch: string | undefined
    while (!signal.aborted) {
      const gen = ++this.streamGeneration
      const stream = new AbortController()
      const abort = () => stream.abort()
      signal.addEventListener("abort", abort, { once: true })
      try {
        if (recovering) {
          const tryCache = takingOver
          takingOver = false
          const restored = tryCache
            ? await this.adapter.restoreOnTakeover()
            : null
          const recovery =
            restored ??
            (await this.adapter.onEpochOrResetRequired(observedEpoch))
          if (signal.aborted || gen !== this.streamGeneration) return
          this.broadcastReset(recovery)
          recovering = false
          observedEpoch = undefined
        }
        const epoch = this.adapter.getStoreEpochId()
        for await (const chunk of this.adapter.openDeltaStream(
          this.getCursors(),
          stream.signal,
        )) {
          if (signal.aborted || gen !== this.streamGeneration) return
          if (epoch !== this.adapter.getStoreEpochId()) break
          const observed = chunk.consistency?.storeEpochId?.trim()
          if (
            (observed && observed !== epoch) ||
            chunk.deltas.some((d) => d.kind === DeltaKind.RESET_REQUIRED)
          ) {
            observedEpoch = observed
            recovering = true
            this.reportError(new Error("Refreshing the active sync snapshot"))
            break
          }
          const committed = await this.adapter.commitStreamBatch(chunk)
          if (signal.aborted || gen !== this.streamGeneration) return
          for (const tid of committed.tombstonedTenants)
            this.clearCursorsForTenant(tid)
          for (const cur of committed.committedCursors)
            if (!committed.tombstonedTenants.has(cur.tenantId))
              this.recordCursor(cur)
          this.broadcastProjectedRows(
            committed.projectedRows,
            committed.committedCursors,
          )
          live = true
          attempt = 0
          this.reportLive()
        }
      } catch (err) {
        if (signal.aborted) return
        if (err instanceof ConnectError) {
          if (err.code === Code.Unauthenticated) {
            this.clearAllCursors()
            await this.adapter.onRemoteSessionPurged("unauthorized")
            return
          }
          if (err.code === Code.PermissionDenied) {
            this.reportError(err, "SYNC_ERROR")
            return
          }
          if (err.code === Code.FailedPrecondition) recovering = true
        }
        this.reportError(err, live ? "STALE" : "SYNC_ERROR")
      } finally {
        signal.removeEventListener("abort", abort)
        stream.abort()
      }
      if (signal.aborted) return
      const exp = Math.min(
        this.maxBackoffMs,
        this.baseBackoffMs * 2 ** Math.min(attempt++, 5),
      )
      const jitter = Math.floor(Math.random() * Math.max(25, exp * 0.25))
      await this.sleepWithAbort(exp + jitter, signal)
    }
  }
}
