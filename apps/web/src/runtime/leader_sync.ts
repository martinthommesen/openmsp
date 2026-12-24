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
  readonly collection: "work-items" | "alarms" | "approvals" | "cfs-health"
  readonly kind: "upsert" | "delete" | "tombstone_scope" | "reset_required"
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
      readonly type: "CURSOR_HEARTBEAT"
      readonly sourceTabId: string
      readonly actorId: string
      readonly storeEpochId: string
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
  readonly onRemoteSessionPurged: (
    reason?: "expired" | "signed_out" | "unauthorized",
  ) => Promise<void>
  readonly commitStreamBatch?: (
    chunk: StreamBatchChunk,
  ) => Promise<AtomicStreamBatchCommitResult>
  readonly onEpochOrResetRequired?: (
    observedStoreEpochId?: string,
  ) => Promise<EpochResetRecoveryResult | void>
  readonly onRemoteEpochReset?: (msg: {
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

  start(): void {
    this.stop()
    const ch = this.channelFactory(this.channelName)
    this.channel = ch
    if (ch) {
      ch.onmessage = (ev) => {
        void this.handleBroadcastMessage(ev.data)
      }
    }

    const ctrl = new AbortController()
    this.loopAbort = ctrl

    // W14: When navigator.locks is unavailable, run a continuing bounded direct sync loop
    // instead of returning early without syncing.
    if (!this.acquireLock) {
      this.usingFallbackLoop = true
      this.isLeaderTab = true
      this.adapter.onSyncStateChange?.({
        status: "CONNECTING",
        usingPollingFallback: true,
      })
      void (async () => {
        try {
          await this.hydrateDurableCursorsBeforeStreaming()
          await this.runPersistentLeaderStream(ctrl.signal)
        } finally {
          this.isLeaderTab = false
        }
      })()
      return
    }

    this.usingFallbackLoop = false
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

  private async hydrateDurableCursorsBeforeStreaming(): Promise<void> {
    const sealed = await this.adapter.loadSealedDurableCursors()
    for (const cur of sealed) {
      if (!this.adapter.isEphemeralTenant(cur.tenantId)) {
        this.recordCursor(cur)
      }
    }
  }

  private async handleBroadcastMessage(
    msg: SyncBroadcastMessage,
  ): Promise<void> {
    if (!msg || msg.sourceTabId === this.tabId) {
      return
    }
    if (msg.type === "SESSION_PURGED") {
      this.clearAllCursors()
      await this.adapter.onRemoteSessionPurged(msg.reason)
      return
    }
    if (msg.actorId !== this.adapter.getActorId()) {
      return
    }
    if (msg.type === "EPOCH_RESET") {
      this.clearAllCursors()
      if (this.adapter.onRemoteEpochReset) {
        await this.adapter.onRemoteEpochReset({
          storeEpochId: msg.storeEpochId,
          rows: msg.rows,
          cursors: msg.cursors,
        })
      } else {
        for (const row of msg.rows) {
          await this.adapter.applyProjectedFollowerRow(row)
        }
      }
      for (const cur of msg.cursors) {
        if (!this.adapter.isEphemeralTenant(cur.tenantId)) {
          this.recordCursor(cur)
        }
      }
      this.adapter.onSyncStateChange?.({
        status: "LIVE",
        lastSyncedAtMs: Date.now(),
        usingPollingFallback: this.usingFallbackLoop,
      })
      return
    }
    if (msg.storeEpochId !== this.adapter.getStoreEpochId()) {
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
      this.adapter.onSyncStateChange?.({
        status: "LIVE",
        lastSyncedAtMs: Date.now(),
        usingPollingFallback: this.usingFallbackLoop,
      })
    } else if (msg.type === "CURSOR_HEARTBEAT") {
      for (const cur of msg.cursors) {
        if (!this.adapter.isEphemeralTenant(cur.tenantId)) {
          this.recordCursor(cur)
        }
      }
    }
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

  private async runPersistentLeaderStream(signal: AbortSignal): Promise<void> {
    let attempt = 0
    let hasSyncedOnce = false

    while (!signal.aborted) {
      const gen = ++this.streamGeneration
      const streamAbort = new AbortController()
      const onParentAbort = () => streamAbort.abort()
      signal.addEventListener("abort", onParentAbort, { once: true })

      let resetTriggered = false
      try {
        const stream = this.adapter.openDeltaStream(
          this.getCursors(),
          streamAbort.signal,
        )
        for await (const chunk of stream) {
          if (signal.aborted || gen !== this.streamGeneration) {
            return
          }

          const currentEpoch = this.adapter.getStoreEpochId()
          const observedEpoch = chunk.consistency?.storeEpochId?.trim() ?? ""
          const epochMismatch =
            observedEpoch !== "" &&
            currentEpoch !== "" &&
            observedEpoch !== currentEpoch
          const hasResetDelta = chunk.deltas.some(
            (d) => d.kind === DeltaKind.RESET_REQUIRED,
          )

          // W04: Immediately terminate the old stream generation, NEVER reset backoff
          // on repeated reset chunks, refresh the session key + epoch + snapshot, and
          // reconnect with the new storeEpochId.
          if (hasResetDelta || epochMismatch) {
            resetTriggered = true
            this.streamGeneration++
            streamAbort.abort()
            this.clearAllCursors()
            this.adapter.onSyncStateChange?.({
              status: "STALE",
              errorMessage:
                "Sync stream reset required; refreshing session epoch and snapshot",
              usingPollingFallback: this.usingFallbackLoop,
            })

            if (this.adapter.onEpochOrResetRequired) {
              const recovery = await this.adapter.onEpochOrResetRequired(
                observedEpoch || undefined,
              )
              if (signal.aborted) return
              if (recovery) {
                for (const cur of recovery.cursors) {
                  if (!this.adapter.isEphemeralTenant(cur.tenantId)) {
                    this.recordCursor(cur)
                  }
                }
                this.channel?.postMessage({
                  type: "EPOCH_RESET",
                  sourceTabId: this.tabId,
                  actorId: this.adapter.getActorId(),
                  storeEpochId: recovery.storeEpochId,
                  rows: recovery.rows,
                  cursors: recovery.cursors,
                })
              } else {
                await this.hydrateDurableCursorsBeforeStreaming()
                this.channel?.postMessage({
                  type: "EPOCH_RESET",
                  sourceTabId: this.tabId,
                  actorId: this.adapter.getActorId(),
                  storeEpochId: this.adapter.getStoreEpochId(),
                  rows: [],
                  cursors: this.getCursors().map((c) => ({
                    tenantId: c.tenantId,
                    collection: c.collection,
                    lastJetstreamSeq: c.lastJetstreamSeq.toString(),
                  })),
                })
              }
            } else {
              for (const d of chunk.deltas) {
                if (d.kind === DeltaKind.RESET_REQUIRED) {
                  const snap = await this.adapter.applyDeltaAndProjectRow(d)
                  if (snap) {
                    this.channel?.postMessage({
                      type: "TAB_DELTAS",
                      sourceTabId: this.tabId,
                      actorId: this.adapter.getActorId(),
                      storeEpochId: this.adapter.getStoreEpochId(),
                      rows: [snap],
                      cursors: [],
                    })
                  }
                }
              }
            }
            break
          }

          let projectedRows: ReadonlyArray<PortableRowSnapshot> = []
          let updatedPortable: ReadonlyArray<PortableCursorSnapshot> = []

          if (this.adapter.commitStreamBatch) {
            const committed = await this.adapter.commitStreamBatch(chunk)
            if (signal.aborted || gen !== this.streamGeneration) return
            for (const tid of committed.tombstonedTenants) {
              this.clearCursorsForTenant(tid)
            }
            for (const cur of committed.committedCursors) {
              if (
                !committed.tombstonedTenants.has(cur.tenantId) &&
                !this.adapter.isEphemeralTenant(cur.tenantId)
              ) {
                this.recordCursor(cur)
              }
            }
            projectedRows = committed.projectedRows
            updatedPortable = committed.committedCursors
          } else {
            const tombstonedTenantsInChunk = new Set<string>()
            const rowAccumulator: Array<PortableRowSnapshot> = []
            for (const d of chunk.deltas) {
              if (d.kind === DeltaKind.TOMBSTONE_SCOPE && d.tenantId) {
                tombstonedTenantsInChunk.add(d.tenantId)
                this.clearCursorsForTenant(d.tenantId)
              }
              const snap = await this.adapter.applyDeltaAndProjectRow(d)
              if (snap) {
                rowAccumulator.push(snap)
              }
            }

            const cursorAccumulator: Array<PortableCursorSnapshot> = []
            for (const cur of chunk.updatedCursors) {
              if (tombstonedTenantsInChunk.has(cur.tenantId)) {
                this.clearCursorsForTenant(cur.tenantId)
                continue
              }
              const snap: PortableCursorSnapshot = {
                tenantId: cur.tenantId,
                collection: cur.collection,
                lastJetstreamSeq: cur.lastJetstreamSeq.toString(),
              }
              if (!this.adapter.isEphemeralTenant(cur.tenantId)) {
                const existing = this.cursors.get(
                  cursorKey(cur.tenantId, cur.collection),
                )
                const shouldAdvance =
                  !existing ||
                  BigInt(existing.lastJetstreamSeq) < cur.lastJetstreamSeq
                if (shouldAdvance) {
                  await this.adapter.sealDurableCursor(snap)
                  this.recordCursor(cur)
                }
                cursorAccumulator.push(snap)
              }
            }
            projectedRows = rowAccumulator
            updatedPortable = cursorAccumulator
          }

          attempt = 0
          hasSyncedOnce = true
          this.adapter.onSyncStateChange?.({
            status: "LIVE",
            lastSyncedAtMs: Date.now(),
            usingPollingFallback: this.usingFallbackLoop,
          })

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
        if (!resetTriggered) {
          const connectCode =
            err instanceof ConnectError
              ? err.code
              : typeof (err as { code?: unknown })?.code === "number"
                ? ((err as { code: number }).code as Code)
                : null
          if (connectCode === Code.Unauthenticated) {
            this.clearAllCursors()
            await this.adapter.onRemoteSessionPurged("unauthorized")
            return
          }
          if (connectCode === Code.PermissionDenied) {
            this.adapter.onSyncStateChange?.({
              status: "SYNC_ERROR",
              errorMessage:
                err instanceof Error ? err.message : "Sync permission denied",
              usingPollingFallback: this.usingFallbackLoop,
            })
            return
          }
          if (
            connectCode === Code.FailedPrecondition &&
            this.adapter.onEpochOrResetRequired
          ) {
            resetTriggered = true
            this.clearAllCursors()
            try {
              const recovery = await this.adapter.onEpochOrResetRequired()
              if (recovery) {
                for (const cur of recovery.cursors) {
                  if (!this.adapter.isEphemeralTenant(cur.tenantId)) {
                    this.recordCursor(cur)
                  }
                }
                this.channel?.postMessage({
                  type: "EPOCH_RESET",
                  sourceTabId: this.tabId,
                  actorId: this.adapter.getActorId(),
                  storeEpochId: recovery.storeEpochId,
                  rows: recovery.rows,
                  cursors: recovery.cursors,
                })
              }
            } catch (recoveryErr) {
              this.adapter.onSyncStateChange?.({
                status: hasSyncedOnce ? "STALE" : "SYNC_ERROR",
                errorMessage:
                  recoveryErr instanceof Error
                    ? recoveryErr.message
                    : "Epoch recovery failed",
                usingPollingFallback: this.usingFallbackLoop,
              })
            }
          } else {
            this.adapter.onSyncStateChange?.({
              status: hasSyncedOnce ? "STALE" : "SYNC_ERROR",
              errorMessage:
                err instanceof Error ? err.message : "Sync stream disconnected",
              usingPollingFallback: this.usingFallbackLoop,
            })
          }
        }
      } finally {
        signal.removeEventListener("abort", onParentAbort)
      }

      if (signal.aborted) return
      attempt++
      const exp = Math.min(
        this.maxBackoffMs,
        this.baseBackoffMs * 2 ** Math.min(attempt - 1, 5),
      )
      const jitter = Math.floor(Math.random() * Math.max(25, exp * 0.25))
      await this.sleepWithAbort(exp + jitter, signal)
    }
  }
}
