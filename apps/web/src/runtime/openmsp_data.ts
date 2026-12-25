import {
  importCacheLease,
  watchCacheLease,
  type CacheLease,
} from "./cache_lease"
import { projectSlaTimers, type SlaTimer } from "./sla"
import { protoTimestampToMs } from "./time"
import { requireSignedStatement } from "./usage_statement"
import { create } from "@bufbuild/protobuf"
import { Code, ConnectError } from "@connectrpc/connect"
import { createConnectTransport } from "@connectrpc/connect-web"
import {
  type Alarm,
  AlarmAckState,
  AlarmLifecycleState,
  type ApprovalRequestSummary,
  type BootstrapSyncSnapshotResponse,
  callRpc,
  type CallRpcOptions,
  RpcCallError,
  type CfsHealthSummary,
  DeltaEnvelopeKind,
  DeltaKind,
  DEMO_IDS,
  type EntityDelta,
  type ListWorkItemsResponse,
  makeClientsFromTransport,
  newUuidV7,
  type OpenMspClients,
  type ServiceOrderItem,
  type ScopeCollectionCursor,
  ScopeCollectionCursorSchema,
  SeverityLevel,
  SyncCollection,
  VisibilityTier,
  type WorkItem,
  WorkItemKind,
} from "@openmsp/rpc-contracts"
import {
  createCollection,
  localOnlyCollectionOptions,
} from "@tanstack/react-db"
import { Effect } from "effect"

import {
  type AtomicStreamBatchCommitResult,
  type BroadcastChannelLike,
  type EpochResetRecoveryResult,
  MultiTabSyncCoordinator,
  type PortableCursorSnapshot,
  type PortableRowSnapshot,
  type StreamBatchChunk,
  type SyncBroadcastMessage,
  type WebLockAcquireFn,
} from "./leader_sync"
import {
  ProjectionBatch,
  type Change,
  type SyncRow,
  type CollectionName,
  collections,
  collectionName,
  upsert,
} from "./sync_batch"
import {
  clearOidcRamSession,
  type ControlPlaneAuthConfig,
  decodeControlPlaneAuthConfig,
  extractPersonaClaimsFromJwt,
  getControlPlaneAuthConfig,
  getOidcRamSession,
  getValidOidcRamAccessToken,
  type OidcRamTokenSet,
  type OidcSessionPurgeReason,
  registerOidcSessionPurgeHook,
  setControlPlaneAuthConfig,
} from "./oidc_pkce"

import { type OidcPersonaRole, normalizePersonaRoleString } from "./persona"

export * from "./persona"
export * from "./attachments"
export * from "./leader_sync"
export * from "./oidc_pkce"

export type ActivePersona = {
  readonly actorId: string
  readonly displayName: string
  readonly role: OidcPersonaRole
  readonly boundTenantId?: string
}

const terminalStates = new Map<string, "healthy" | "critical" | "neutral">([
  ["RESOLVED", "healthy"],
  ["CLOSED", "healthy"],
  ["COMPLETED", "healthy"],
  ["CANCELLED", "neutral"],
  ["REJECTED", "critical"],
  ["FAILED", "critical"],
  ["ABORTED", "critical"],
  ["COMPENSATION_FAILED", "critical"],
])

export const isTerminalWorkItemState = (state: string): boolean =>
  terminalStates.has(state.trim().toUpperCase())

export const workItemTone = (state: string) =>
  terminalStates.get(state.trim().toUpperCase()) ?? "neutral"

export function workItemStateLabel(state: string) {
  if (state === "COMPENSATION_FAILED") return "Rollback needs review"
  if (state === "ACKNOWLEDGED") return "Accepted"
  if (state === "AWAITING_CLIENT_SIGN_OFF") return "Awaiting customer sign-off"
  const label = state.trim().toLowerCase().replaceAll("_", " ")
  return label ? label[0]!.toUpperCase() + label.slice(1) : "Unknown"
}

export function workItemKindName(kind: WorkItemKind) {
  switch (kind) {
    case WorkItemKind.TROUBLE_TICKET:
      return "Incident Ticket"
    case WorkItemKind.SERVICE_ORDER:
      return "Service Order"
    case WorkItemKind.CHANGE:
      return "Change"
    case WorkItemKind.PROBLEM:
      return "Problem"
    default:
      return "Work item"
  }
}

export const PERSONA_PRESETS: ReadonlyArray<ActivePersona> = [
  {
    actorId: DEMO_IDS.actorAstrid,
    displayName: "Astrid Lindqvist (MSP Lead SRE)",
    role: "msp_lead",
  },
  {
    actorId: DEMO_IDS.actorErik,
    displayName: "Erik Nygaard (MSP Peer SRE)",
    role: "msp_operator",
  },
  {
    actorId: DEMO_IDS.actorHenrik,
    displayName: "Henrik Solberg (FjordBank Prod Approver)",
    role: "client_approver",
    boundTenantId: DEMO_IDS.tenantFjordBank,
  },
  {
    actorId: DEMO_IDS.actorMaja,
    displayName: "Maja Berg (Oslo Logistics Requester)",
    role: "client_requester",
    boundTenantId: DEMO_IDS.tenantOsloLogistics,
  },
]

export interface WorkItemRow {
  readonly id: string
  readonly displayKey: string
  readonly tenantId: string
  readonly kind: WorkItemKind
  readonly title: string
  readonly descriptionMd: string
  readonly lifecycleState: string
  readonly severity: SeverityLevel
  readonly priority: number
  readonly visibility: VisibilityTier
  readonly assignedTeamId: string
  readonly primaryResourceUri: string
  readonly impactedCfsUris: ReadonlyArray<string>
  readonly slaTimers: readonly SlaTimer[]
  readonly orderItems: readonly Pick<
    ServiceOrderItem,
    "itemCode" | "orderAction" | "itemState"
  >[]
  readonly version: bigint
  readonly lastSeq?: bigint
  readonly ephemeralRamOnly?: boolean
}

export interface AlarmRow {
  readonly id: string
  readonly tenantId: string
  readonly alarmType: string
  readonly severity: SeverityLevel
  readonly state: AlarmLifecycleState
  readonly ackState: AlarmAckState
  readonly ackActorPseudonymId?: string
  readonly ackAtMs?: number | null
  readonly clearedAtMs?: number | null
  readonly sourceConnectorBindingId?: string
  readonly suppressedByMaintId?: string
  readonly probableCause: string
  readonly specificProblem: string
  readonly affectedResourceUri: string
  readonly workItemId: string
  readonly version: bigint
  readonly lastSeq?: bigint
  readonly ephemeralRamOnly?: boolean
}

export interface ApprovalRow {
  readonly id: string
  readonly tenantId: string
  readonly workItemId: string
  readonly agentExecutionId: string
  readonly mcpToolName: string
  readonly targetResourceUris: readonly string[]
  readonly expectedTargetPreconditionRevision: string
  readonly connectorBindingId: string
  readonly connectorBindingVersion: bigint
  readonly currentPayloadJson: string
  readonly currentPayloadJcsSha256: string
  readonly requireClientProdCosign: boolean
  readonly decisionCount: number
  readonly status: string
  readonly lastModifierPseudonymId: string
  readonly subjectKind: string
  readonly requesterPseudonymId: string
  readonly modifierPseudonymIds: readonly string[]
  readonly voterIds: readonly string[]
  readonly requiredServices: readonly string[]
  readonly coveredServices: readonly string[]
  readonly createdAtMs: number | null
  readonly expiresAtMs: number | null
  readonly version: bigint
  readonly lastSeq?: bigint
  readonly ephemeralRamOnly?: boolean
}

export interface CfsHealthRow {
  readonly id: string
  readonly tenantId: string
  readonly version?: bigint
  readonly cfsUri: string
  readonly cfsName: string
  readonly healthState: string
  readonly activeAlarmCount: number
  readonly slaAtRisk: boolean
  readonly lastSeq?: bigint
  readonly ephemeralRamOnly?: boolean
}

export const workItemsCollection = createCollection(
  localOnlyCollectionOptions({
    id: "openmsp-work-items",
    getKey: (row: WorkItemRow) => row.id,
    initialData: [],
  }),
)

export const alarmsCollection = createCollection(
  localOnlyCollectionOptions({
    id: "openmsp-alarms",
    getKey: (row: AlarmRow) => row.id,
    initialData: [],
  }),
)

export const approvalsCollection = createCollection(
  localOnlyCollectionOptions({
    id: "openmsp-approvals",
    getKey: (row: ApprovalRow) => row.id,
    initialData: [],
  }),
)

export const cfsHealthCollection = createCollection(
  localOnlyCollectionOptions({
    id: "openmsp-cfs-health",
    getKey: (row: CfsHealthRow) => row.id,
    initialData: [],
  }),
)

export function upsertCollectionRow<T extends { readonly id: string }>(
  col: {
    has: (key: string) => boolean
    update: (key: string, updater: (draft: T) => void) => unknown
    insert: (item: T) => unknown
  },
  row: T,
) {
  if (col.has(row.id)) {
    col.update(row.id, (draft) => {
      Object.assign(draft, row)
    })
  } else {
    col.insert(row)
  }
}

function deleteCollectionRowIfPresent(
  col: {
    has: (key: string) => boolean
    delete: (key: string) => unknown
  },
  id: string,
) {
  if (col.has(id)) {
    col.delete(id)
  }
}

// =============================================================================
// RAM-Only AES-256-GCM Session Key + Partitioned Atomic IndexedDB Cache
// =============================================================================

export interface BrowserRamSessionVault {
  readonly storeEpochId: string
  readonly cryptoKeyPresent: boolean
  readonly connectionMode: "live-connectrpc" | "embedded-fallback"
  readonly devAuthEnabled: boolean
  readonly encryptedSnapshotsCount: number
  readonly oidcAuthenticated?: boolean
}

export type BrowserSessionLifecycle =
  | "PENDING"
  | "AUTHENTICATED"
  | "PAUSED"
  | "EXPIRED"
  | "ERROR"
  | "SIGNING_OUT"
  | "SIGNED_OUT"

export interface BrowserSessionState {
  readonly status: BrowserSessionLifecycle
  readonly persona: ActivePersona
  readonly devAuthEnabled: boolean
  readonly demoMode: boolean
  readonly oidcAuthenticated: boolean
  readonly errorMessage: string | null
  readonly vault: BrowserRamSessionVault | null
}

export type SyncHealthStatus =
  "LOADING" | "LIVE" | "STALE" | "SYNC_ERROR" | "VERIFIED_EMPTY" | "DEMO"

export interface SyncRuntimeStatus {
  readonly status: SyncHealthStatus
  readonly connectionMode: "live-connectrpc" | "embedded-demo" | "disconnected"
  readonly lastSyncedAtMs: number | null
  readonly errorMessage: string | null
  readonly storeEpochId: string
  readonly cryptoKeyPresent: boolean
  readonly usingPollingFallback: boolean
}

export interface EncryptedEnvelopeRecord {
  readonly cacheKey: string
  readonly tenantId: string
  readonly collection:
    "work-items" | "alarms" | "approvals" | "cfs-health" | "__cursor__"
  readonly entityId: string
  readonly storeEpochId: string
  readonly actorId: string
  readonly ivBase64: string
  readonly ciphertextBase64: string
}

export type UiQueryCachePurgeScope =
  | { readonly type: "all"; readonly cause: "session" | "sync" }
  | { readonly type: "tenant"; readonly tenantId: string }

let activeLease: CacheLease | null = null
let stopWatchingLease: (() => void) | null = null
const ephemeralTenantIds = new Set<string>()
const inMemoryEncryptedEnvelopeMirror = new Map<
  string,
  EncryptedEnvelopeRecord
>()
const uiQueryCachePurgeListeners = new Set<
  (scope: UiQueryCachePurgeScope) => void
>()

export const registerUiQueryCachePurgeListener = (
  listener: (scope: UiQueryCachePurgeScope) => void,
): (() => void) => {
  uiQueryCachePurgeListeners.add(listener)
  return () => {
    uiQueryCachePurgeListeners.delete(listener)
  }
}

const notifyUiQueryCachePurge = (scope: UiQueryCachePurgeScope) => {
  for (const listener of uiQueryCachePurgeListeners) {
    try {
      listener(scope)
    } catch {
      // Ignore UI observer failures during teardown
    }
  }
}

export const getActiveRamCryptoKey = () =>
  activeLease && activeLease.remaining() > 0 ? activeLease.key : null
export const getActiveStoreEpochId = () => activeLease?.epoch ?? ""
export const getEncryptedEnvelopeSnapshotCount = () =>
  inMemoryEncryptedEnvelopeMirror.size
export const inspectEncryptedEnvelopeMirror =
  (): ReadonlyArray<EncryptedEnvelopeRecord> =>
    Array.from(inMemoryEncryptedEnvelopeMirror.values())
export const markTenantEphemeralInRam = (tenantId: string) => {
  if (tenantId) {
    ephemeralTenantIds.add(tenantId)
  }
}
export const isTenantEphemeralInRam = (tenantId: string): boolean =>
  ephemeralTenantIds.has(tenantId)

export const buildIdbCacheKey = (
  actorId: string,
  storeEpochId: string,
  tenantId: string,
  collection: EncryptedEnvelopeRecord["collection"],
  entityId: string,
): string => `${actorId}|${storeEpochId}|${tenantId}|${collection}|${entityId}`

const bytesToBase64 = (bytes: Uint8Array): string => {
  let bin = ""
  for (let i = 0; i < bytes.byteLength; i++) {
    bin += String.fromCharCode(bytes[i]!)
  }
  return btoa(bin)
}

const base64ToBytes = (b64: string): Uint8Array => {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i)
  }
  return out
}

export const serializeRowWithBigInt = (row: unknown): string =>
  JSON.stringify(row, (_k, v) =>
    typeof v === "bigint"
      ? { __openmsp_bigint__: v.toString() }
      : (v as unknown),
  )

export const deserializeRowWithBigInt = <T>(json: string): T =>
  JSON.parse(json, (_k, v) => {
    if (
      typeof v === "object" &&
      v !== null &&
      "__openmsp_bigint__" in (v as Record<string, unknown>)
    ) {
      return BigInt(
        String((v as Record<string, unknown>)["__openmsp_bigint__"]),
      )
    }
    return v as unknown
  }) as T

const IDB_DB_NAME = "openmsp-encrypted-sync-v1"
const IDB_STORE_NAME = "envelopes"

let sharedIdbPromise: Promise<IDBDatabase | null> | null = null

export const resetIdbConnectionForTests = () => {
  sharedIdbPromise = null
}

const openEncryptedIdb = (): Promise<IDBDatabase | null> => {
  if (typeof globalThis.indexedDB === "undefined") {
    return Promise.resolve(null)
  }
  if (sharedIdbPromise !== null) {
    return sharedIdbPromise
  }
  sharedIdbPromise = new Promise<IDBDatabase | null>((resolve) => {
    try {
      const req = globalThis.indexedDB.open(IDB_DB_NAME, 1)
      req.onupgradeneeded = () => {
        const db = req.result
        if (!db.objectStoreNames.contains(IDB_STORE_NAME)) {
          db.createObjectStore(IDB_STORE_NAME, { keyPath: "cacheKey" })
        }
      }
      req.onsuccess = () => {
        const db = req.result
        db.onversionchange = () => {
          db.close()
          sharedIdbPromise = null
        }
        db.onclose = () => {
          sharedIdbPromise = null
        }
        resolve(db)
      }
      req.onerror = () => {
        sharedIdbPromise = null
        resolve(null)
      }
    } catch {
      sharedIdbPromise = null
      resolve(null)
    }
  })
  return sharedIdbPromise
}

const readAllIdbEnvelopes = async (
  signal: AbortSignal,
): Promise<ReadonlyArray<EncryptedEnvelopeRecord>> => {
  const db = await openEncryptedIdb()
  if (db) {
    const records = await new Promise<ReadonlyArray<EncryptedEnvelopeRecord>>(
      (resolve, reject) => {
        try {
          const tx = db.transaction(IDB_STORE_NAME, "readonly")
          const req = tx.objectStore(IDB_STORE_NAME).getAll()
          req.onsuccess = () =>
            resolve(
              Array.isArray(req.result)
                ? (req.result as Array<EncryptedEnvelopeRecord>)
                : [],
            )
          req.onerror = () =>
            reject(req.error ?? new Error("IndexedDB read error"))
          tx.onerror = () =>
            reject(tx.error ?? new Error("IndexedDB read transaction error"))
          tx.onabort = () =>
            reject(tx.error ?? new Error("IndexedDB read transaction aborted"))
        } catch (err) {
          sharedIdbPromise = null
          reject(err instanceof Error ? err : new Error(String(err)))
        }
      },
    )
    signal.throwIfAborted()
    inMemoryEncryptedEnvelopeMirror.clear()
    for (const rec of records) {
      if (rec && typeof rec.cacheKey === "string") {
        inMemoryEncryptedEnvelopeMirror.set(rec.cacheKey, rec)
      }
    }
  }
  return Array.from(inMemoryEncryptedEnvelopeMirror.values())
}

// Commit rows and checkpoints together. The mirror advances only after
// IndexedDB confirms that the entire transaction completed.
export const commitEncryptedBatchAtomically = async (ops: {
  readonly puts?: ReadonlyArray<EncryptedEnvelopeRecord>
  readonly deletes?: ReadonlyArray<string>
  readonly clearAll?: boolean
  readonly signal?: AbortSignal
}): Promise<void> => {
  const puts = ops.puts ?? []
  const deletes = ops.deletes ?? []
  const clearAll = ops.clearAll === true
  if (!clearAll && puts.length === 0 && deletes.length === 0) {
    return
  }

  const db = await openEncryptedIdb()
  ops.signal?.throwIfAborted()
  if (db) {
    await new Promise<void>((resolve, reject) => {
      try {
        const tx = db.transaction(IDB_STORE_NAME, "readwrite")
        const store = tx.objectStore(IDB_STORE_NAME)
        const cancel = () => {
          try {
            tx.abort()
          } catch (err) {
            if (!(
              err instanceof DOMException && err.name === "InvalidStateError"
            ))
              throw err
          }
        }
        ops.signal?.addEventListener("abort", cancel, { once: true })
        let settled = false
        const fail = (err: unknown) => {
          if (settled) return
          ops.signal?.removeEventListener("abort", cancel)
          settled = true
          reject(
            err instanceof Error
              ? err
              : new Error(String(err || "IndexedDB write transaction failed")),
          )
        }
        tx.oncomplete = () => {
          if (settled) return
          ops.signal?.removeEventListener("abort", cancel)
          settled = true
          resolve()
        }
        tx.onerror = () =>
          fail(tx.error ?? new Error("IndexedDB write transaction error"))
        tx.onabort = () =>
          fail(tx.error ?? new Error("IndexedDB write transaction aborted"))

        try {
          if (clearAll) store.clear()
          for (const key of deletes) store.delete(key)
          for (const env of puts) store.put(env)
        } catch (err) {
          // A synchronous DataError after enqueuing deletes does not itself
          // roll back the transaction.
          cancel()
          fail(err)
        }
      } catch (err) {
        sharedIdbPromise = null
        reject(err instanceof Error ? err : new Error(String(err)))
      }
    })
  }

  ops.signal?.throwIfAborted()
  if (clearAll) {
    inMemoryEncryptedEnvelopeMirror.clear()
  }
  for (const key of deletes) {
    inMemoryEncryptedEnvelopeMirror.delete(key)
  }
  for (const env of puts) {
    inMemoryEncryptedEnvelopeMirror.set(env.cacheKey, env)
  }
}

const buildEnvelopeAad = (
  epochId: string,
  actorId: string,
  tenantId: string,
  collection: string,
  entityId: string,
): Uint8Array =>
  new TextEncoder().encode(
    `openmsp.idb.v2|${epochId}|${actorId}|${tenantId}|${collection}|${entityId}`,
  )

const encryptEnvelopeRecord = async (params: {
  readonly collection: EncryptedEnvelopeRecord["collection"]
  readonly tenantId: string
  readonly entityId: string
  readonly payload: unknown
}): Promise<EncryptedEnvelopeRecord | null> => {
  const key = getActiveRamCryptoKey()
  if (!key || typeof globalThis.crypto?.subtle === "undefined") {
    return null
  }
  const actorId = currentPersona.actorId
  const epochId = getActiveStoreEpochId()
  const cacheKey = buildIdbCacheKey(
    actorId,
    epochId,
    params.tenantId,
    params.collection,
    params.entityId,
  )
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12))
  const aad = buildEnvelopeAad(
    epochId,
    actorId,
    params.tenantId,
    params.collection,
    params.entityId,
  )
  const plaintext = new TextEncoder().encode(
    serializeRowWithBigInt(params.payload),
  )
  const ciphertextBuf = await globalThis.crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: iv as BufferSource,
      additionalData: aad as BufferSource,
    },
    key,
    plaintext as BufferSource,
  )
  if (key !== getActiveRamCryptoKey()) return null
  return {
    cacheKey,
    tenantId: params.tenantId,
    collection: params.collection,
    entityId: params.entityId,
    storeEpochId: epochId,
    actorId,
    ivBase64: bytesToBase64(iv),
    ciphertextBase64: bytesToBase64(new Uint8Array(ciphertextBuf)),
  }
}

export const unsealEncryptedEnvelope = async <T>(
  env: EncryptedEnvelopeRecord,
): Promise<T | null> => {
  const key = getActiveRamCryptoKey()
  if (!key || typeof globalThis.crypto?.subtle === "undefined") {
    return null
  }
  try {
    const iv = base64ToBytes(env.ivBase64)
    const ct = base64ToBytes(env.ciphertextBase64)
    const aad = buildEnvelopeAad(
      env.storeEpochId,
      env.actorId,
      env.tenantId,
      env.collection,
      env.entityId,
    )
    const ptBuf = await globalThis.crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: iv as BufferSource,
        additionalData: aad as BufferSource,
      },
      key,
      ct as BufferSource,
    )
    if (key !== getActiveRamCryptoKey()) return null
    return deserializeRowWithBigInt<T>(new TextDecoder().decode(ptBuf))
  } catch {
    return null
  }
}

// =============================================================================
// Reactive Session & Sync Status Store
// =============================================================================

let currentPersona: ActivePersona = PERSONA_PRESETS[0]!
let devAuthEnabled = false
let testDemoModeOptIn = false
let customTestClients: OpenMspClients | null = null

type DemoFixturesModule = typeof import("./demo_fixtures")
let loadedDemoModule: DemoFixturesModule | null = null
let loadedDemoClients: OpenMspClients | null = null

export const isDemoModeEnabled = (): boolean => {
  if (testDemoModeOptIn) {
    return true
  }
  const envFlag = (
    import.meta as unknown as { env?: Record<string, string | undefined> }
  ).env?.["VITE_OPENMSP_DEMO_MODE"]
  return envFlag === "true"
}

export const setCustomRpcClientsForTests = (clients: OpenMspClients | null) => {
  customTestClients = clients
}

const ensureDemoModuleLoaded = async (): Promise<DemoFixturesModule> => {
  if (!loadedDemoModule) {
    loadedDemoModule = await import("./demo_fixtures")
  }
  return loadedDemoModule
}

const ensureDemoClientsLoaded = async (): Promise<OpenMspClients> => {
  if (loadedDemoClients) {
    return loadedDemoClients
  }
  const mod = await ensureDemoModuleLoaded()
  loadedDemoClients = mod.createDemoFallbackClients({
    getCurrentPersona: () => currentPersona,
  })
  return loadedDemoClients
}

/**
 * Explicit opt-in demo mode toggle strictly for unit tests.
 * Production runtimes NEVER auto-enable demo mode on HTTP 503 or unreachable APIs.
 */
export const enableTestDemoMode = async (enabled: boolean): Promise<void> => {
  testDemoModeOptIn = enabled
  if (enabled) {
    devAuthEnabled = true
    await ensureDemoClientsLoaded()
  } else {
    loadedDemoClients = null
  }
  updateSessionState({ demoMode: isDemoModeEnabled() })
}

let currentSessionState: BrowserSessionState = {
  status: "PENDING",
  persona: currentPersona,
  devAuthEnabled: false,
  demoMode: isDemoModeEnabled(),
  oidcAuthenticated: false,
  errorMessage: null,
  vault: null,
}

let currentSyncStatus: SyncRuntimeStatus = {
  status: "LOADING",
  connectionMode: "disconnected",
  lastSyncedAtMs: null,
  errorMessage: null,
  storeEpochId: "",
  cryptoKeyPresent: false,
  usingPollingFallback: false,
}

const authStateListeners = new Set<() => void>()
const syncStatusListeners = new Set<() => void>()

const notifyAuthStateListeners = () => {
  for (const listener of authStateListeners) {
    try {
      listener()
    } catch {
      // Ignore subscriber errors during teardown
    }
  }
}

const notifySyncStatusListeners = () => {
  for (const listener of syncStatusListeners) {
    try {
      listener()
    } catch {
      // Ignore subscriber errors during teardown
    }
  }
}

const updateSessionState = (patch: Partial<BrowserSessionState>) => {
  currentSessionState = {
    ...currentSessionState,
    ...patch,
    persona: currentPersona,
    devAuthEnabled,
    demoMode: isDemoModeEnabled(),
  }
  notifyAuthStateListeners()
}

const updateSyncStatus = (patch: Partial<SyncRuntimeStatus>) => {
  currentSyncStatus = {
    ...currentSyncStatus,
    ...patch,
    storeEpochId: getActiveStoreEpochId(),
    cryptoKeyPresent: getActiveRamCryptoKey() !== null,
  }
  notifySyncStatusListeners()
}

export const subscribeAuthState = (listener: () => void): (() => void) => {
  authStateListeners.add(listener)
  return () => {
    authStateListeners.delete(listener)
  }
}

export const subscribeSessionState = subscribeAuthState
export const getSessionState = (): BrowserSessionState => currentSessionState

export const subscribeSyncStatus = (listener: () => void): (() => void) => {
  syncStatusListeners.add(listener)
  return () => {
    syncStatusListeners.delete(listener)
  }
}
export const getSyncRuntimeStatus = (): SyncRuntimeStatus => currentSyncStatus

const devTokenCache = new Map<
  string,
  { readonly token: string; readonly expiresAtMs: number }
>()

export const getActivePersona = (): ActivePersona => currentPersona
export const isDevAuthEnabled = (): boolean => devAuthEnabled

// Cross-tab auth signal (BroadcastChannel + zero-footprint storage event pulse)
const AUTH_CHANNEL_NAME = "openmsp-auth-v1"
const SESSION_STORAGE_EVENT_KEY = "openmsp:session-event"
const localRuntimeTabId = newUuidV7()
let authBroadcastChannel: BroadcastChannel | null = null

const emitCrossTabSessionPurgeSignal = (reason: OidcSessionPurgeReason) => {
  try {
    authBroadcastChannel?.postMessage({
      type: "SESSION_PURGED",
      sourceTabId: localRuntimeTabId,
      reason,
    })
  } catch {
    // BroadcastChannel closed or unavailable
  }
  try {
    const payload = JSON.stringify({
      type: "SESSION_PURGED",
      sourceTabId: localRuntimeTabId,
      reason,
      ts: Date.now(),
    })
    globalThis.localStorage.setItem(SESSION_STORAGE_EVENT_KEY, payload)
    globalThis.localStorage.removeItem(SESSION_STORAGE_EVENT_KEY)
  } catch {
    // Storage may be blocked even when accessing the property itself.
  }
}

if (typeof globalThis.BroadcastChannel !== "undefined") {
  try {
    authBroadcastChannel = new globalThis.BroadcastChannel(AUTH_CHANNEL_NAME)
    authBroadcastChannel.onmessage = (ev: MessageEvent) => {
      const data = ev.data as {
        readonly type?: string
        readonly sourceTabId?: string
        readonly reason?: OidcSessionPurgeReason
      } | null
      if (
        data &&
        data.type === "SESSION_PURGED" &&
        data.sourceTabId !== localRuntimeTabId
      ) {
        void purgeAllSessionStateOnUnauthorizedOrLogout({
          broadcast: false,
          reason: data.reason ?? "signed_out",
        })
      }
    }
  } catch {
    authBroadcastChannel = null
  }
}

if (typeof globalThis.window !== "undefined") {
  globalThis.window.addEventListener("storage", (ev: StorageEvent) => {
    if (ev.key !== SESSION_STORAGE_EVENT_KEY || !ev.newValue) {
      return
    }
    try {
      const data = JSON.parse(ev.newValue) as {
        readonly type?: string
        readonly sourceTabId?: string
        readonly reason?: OidcSessionPurgeReason
      }
      if (
        data.type === "SESSION_PURGED" &&
        data.sourceTabId !== localRuntimeTabId
      ) {
        void purgeAllSessionStateOnUnauthorizedOrLogout({
          broadcast: false,
          reason: data.reason ?? "signed_out",
        })
      }
    } catch {
      // Ignore malformed external storage noise
    }
  })
}

const resolveApiBaseUrl = (): string => {
  const configured = (
    import.meta as unknown as { env?: Record<string, string | undefined> }
  ).env?.["VITE_OPENMSP_API_URL"]
  if (configured && configured.trim() !== "") {
    return configured.trim()
  }
  if (
    typeof window !== "undefined" &&
    (window.location.protocol === "http:" ||
      window.location.protocol === "https:") &&
    window.location.port !== "5173" &&
    window.location.hostname !== ""
  ) {
    return window.location.origin
  }
  return "http://localhost:8080"
}

export const API_BASE_URL = resolveApiBaseUrl()

export const personaCacheKey = (p: ActivePersona): string =>
  `${p.actorId}|${p.role}|${p.boundTenantId ?? ""}`

async function sessionBearer(
  persona: ActivePersona,
  signal: AbortSignal,
): Promise<string> {
  signal.throwIfAborted()
  if (!devAuthEnabled) {
    const token = await getValidOidcRamAccessToken()
    signal.throwIfAborted()
    if (!token)
      throw new Error(
        "Could not refresh your session. Check your connection and try again.",
      )
    return token
  }
  const key = personaCacheKey(persona)
  const cached = devTokenCache.get(key)
  if (cached && cached.expiresAtMs - Date.now() > 60_000) return cached.token
  devTokenCache.delete(key)
  const res = await fetch(`${API_BASE_URL}/auth/dev/token`, {
    signal,
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      actor_id: persona.actorId,
      role: persona.role,
      tenant_id: persona.boundTenantId ?? "",
    }),
  })
  if (!res.ok)
    throw new Error(
      `Could not start a session for ${persona.displayName} (HTTP ${res.status}).`,
    )
  const body = (await res.json()) as {
    access_token?: string
    expires_in?: number
  }
  signal.throwIfAborted()
  if (!body.access_token)
    throw new Error("The development server did not return a session token.")
  const claims = extractPersonaClaimsFromJwt(body.access_token)
  const expiresAtMs =
    claims.expSeconds !== undefined
      ? claims.expSeconds * 1000
      : Date.now() + (body.expires_in ?? 900) * 1000
  devTokenCache.set(key, { token: body.access_token, expiresAtMs })
  return body.access_token
}

const probeControlPlaneAuthConfig = async (
  signal: AbortSignal,
): Promise<{
  readonly ok: boolean
  readonly errorMessage?: string
}> => {
  try {
    const headers: Record<string, string> = {}
    const session = getOidcRamSession()
    if (session)
      headers["Authorization"] =
        `Bearer ${await sessionBearer(currentPersona, signal)}`
    signal.throwIfAborted()
    const res = await fetch(`${API_BASE_URL}/auth/config`, {
      method: "GET",
      signal,
      headers,
    })
    if (!res.ok) {
      return {
        ok: false,
        errorMessage: `Control plane auth config unavailable (HTTP ${res.status}).`,
      }
    }
    const rawJson: unknown = await res.json()
    const cfg: ControlPlaneAuthConfig = decodeControlPlaneAuthConfig(rawJson)
    signal.throwIfAborted()
    setControlPlaneAuthConfig(cfg)
    devAuthEnabled = !session && cfg.dev_token_endpoint_enabled === true
    if (session) {
      if (!cfg.authenticated_subject_id || !cfg.authenticated_role) {
        await purgeAllSessionStateOnUnauthorizedOrLogout({
          broadcast: true,
          reason: "unauthorized",
        })
        return { ok: false }
      }
      // OIDC subjects may map to a different internal actor or tenant via SCIM.
      // Keep this identity until the next bootstrap, including across token renewals.
      currentPersona = {
        actorId: cfg.authenticated_subject_id,
        displayName: session.displayName,
        role: normalizePersonaRoleString(cfg.authenticated_role),
        boundTenantId: cfg.authenticated_tenant_id,
      }
    }
    if (devAuthEnabled) await sessionBearer(currentPersona, signal)
    return { ok: true }
  } catch (err) {
    return {
      ok: false,
      errorMessage:
        err instanceof Error
          ? err.message
          : "Control plane endpoint is unreachable.",
    }
  }
}

const liveWebClients = makeClientsFromTransport(
  createConnectTransport({
    baseUrl: API_BASE_URL,
    interceptors: [
      (next) => async (req) => {
        const { signal } = syncSession
        const jwt = await sessionBearer(currentPersona, signal)
        signal.throwIfAborted()
        req.header.set("Authorization", `Bearer ${jwt}`)
        try {
          const response = await next({
            ...req,
            signal: AbortSignal.any([req.signal, signal]),
          })
          signal.throwIfAborted()
          return response
        } catch (err) {
          if (
            !signal.aborted &&
            err instanceof ConnectError &&
            err.code === Code.Unauthenticated
          ) {
            await purgeAllSessionStateOnUnauthorizedOrLogout({
              broadcast: true,
              reason: "expired",
            })
          }
          throw err
        }
      },
    ],
  }),
)

export const getClients = (): OpenMspClients => {
  if (customTestClients) {
    return customTestClients
  }
  if (isDemoModeEnabled() && loadedDemoClients) {
    return loadedDemoClients
  }
  return liveWebClients
}

// A new review is required when the selected record changed or disappeared.
// Transient failures retain the current intent and idempotency key.
export function isStaleReview(error: unknown): boolean {
  return (
    error instanceof RpcCallError &&
    (error.code === Code.Aborted || error.code === Code.NotFound)
  )
}

// Transport failures never select the demo client.
export const runWithResilientRpc = async <A>(
  procedure: string,
  fn: (clients: OpenMspClients, signal: AbortSignal) => Promise<A>,
  options?: CallRpcOptions | AbortSignal,
): Promise<A> => {
  if (usingDemoClients() && !loadedDemoClients) {
    await ensureDemoClientsLoaded()
  }
  const result = await Effect.runPromise(
    Effect.either(
      callRpc(procedure, (signal) => fn(getClients(), signal), options),
    ),
  )
  if (result._tag === "Right") return result.right
  if (result.left.code === Code.Unauthenticated) {
    await purgeAllSessionStateOnUnauthorizedOrLogout({
      broadcast: true,
      reason: "expired",
    })
  }
  throw result.left
}

// =============================================================================
// Typed ConnectRPC Read/Write Wrappers Forwarding AbortSignal
// =============================================================================

export const getKnowledgeEntry = (
  tenantId: string,
  knowledgeEntryId: string,
  signal?: AbortSignal,
) =>
  runWithResilientRpc(
    "CatalogService.GetKnowledgeEntry",
    (c, rpcSignal) =>
      c.catalog.getKnowledgeEntry(
        { tenantId, knowledgeEntryId },
        { signal: rpcSignal },
      ),
    signal ? { signal } : undefined,
  )

export const searchKnowledgeEntries = (
  params: {
    readonly tenantId: string
    readonly queryText: string
    readonly topK?: number
  },
  signal?: AbortSignal,
) =>
  runWithResilientRpc(
    "CatalogService.SearchKnowledgeEntries",
    (c, rpcSignal) =>
      c.catalog.searchKnowledgeEntries(
        {
          tenantId: params.tenantId,
          queryText: params.queryText,
          topK: params.topK ?? 10,
        },
        { signal: rpcSignal },
      ),
    signal ? { signal } : undefined,
  )

export const listTenantUsageStatements = (
  params: {
    readonly tenantId: string
    readonly pageSize: number
    readonly pageToken?: string
    readonly includeTotalCount?: boolean
  },
  signal?: AbortSignal,
) =>
  runWithResilientRpc(
    "CatalogService.ListTenantUsageStatements",
    (c, rpcSignal) =>
      c.catalog.listTenantUsageStatements(
        {
          tenantId: params.tenantId,
          page: {
            pageSize: params.pageSize,
            pageToken: params.pageToken ?? "",
            includeTotalCount: params.includeTotalCount ?? false,
          },
        },
        { signal: rpcSignal },
      ),
    signal ? { signal } : undefined,
  ).then((response) => {
    for (const statement of response.statements) {
      requireSignedStatement(statement, params.tenantId)
    }
    return response
  })

export const verifyUsageStatementSignature = (
  params: {
    readonly tenantId: string
    readonly statementId: string
  },
  signal?: AbortSignal,
) =>
  runWithResilientRpc(
    "CatalogService.VerifyUsageStatementSignature",
    (c, rpcSignal) =>
      c.catalog.verifyUsageStatementSignature(
        {
          tenantId: params.tenantId,
          statementId: params.statementId,
        },
        { signal: rpcSignal },
      ),
    signal ? { signal } : undefined,
  )

export const listAuditLedger = async (
  params: {
    readonly tenantId: string
    readonly fromSeq?: bigint
    readonly toSeq?: bigint
    readonly pageSize?: number
    readonly pageToken?: string
    readonly descending?: boolean
  },
  signal?: AbortSignal,
) => {
  return runWithResilientRpc(
    "AuditService.ListAuditEntries",
    (c, rpcSignal) =>
      c.audit.listAuditEntries(
        {
          tenantId: params.tenantId,
          metadataOnly: true,
          fromSeq: params.fromSeq ?? 0n,
          toSeq: params.toSeq ?? 0n,
          descending: params.descending ?? false,
          page: {
            pageSize: params.pageSize ?? 100,
            pageToken: params.pageToken ?? "",
          },
        },
        { signal: rpcSignal },
      ),
    signal ? { signal } : undefined,
  )
}

// =============================================================================
// Version-aware projections
// =============================================================================

export const projectWorkItemFromProto = (
  wi: WorkItem,
  opts?: {
    readonly ephemeralRamOnly?: boolean
    readonly jetstreamSeq?: bigint
    readonly nowMs?: number
  },
): WorkItemRow => {
  return {
    id: wi.id,
    displayKey: wi.displayKey,
    tenantId: wi.tenantId,
    kind: wi.kind,
    title: wi.title,
    descriptionMd: wi.descriptionTokenizedMd,
    lifecycleState: wi.lifecycleState,
    severity: wi.severity,
    priority: wi.priority,
    visibility: wi.visibility,
    assignedTeamId: wi.assignedTeamId,
    primaryResourceUri: wi.primaryResourceUri,
    impactedCfsUris: [...wi.impactedCfsUris],
    slaTimers: projectSlaTimers(wi.slaTimers, opts?.nowMs),
    orderItems: wi.orderItems.map(({ itemCode, orderAction, itemState }) => ({
      itemCode,
      orderAction,
      itemState,
    })),
    version: wi.version,
    lastSeq: opts?.jetstreamSeq,
    ephemeralRamOnly:
      opts?.ephemeralRamOnly ?? isTenantEphemeralInRam(wi.tenantId),
  }
}

export const projectAlarmFromProto = (
  al: Alarm,
  opts?: {
    readonly ephemeralRamOnly?: boolean
    readonly jetstreamSeq?: bigint
  },
): AlarmRow => ({
  id: al.id,
  tenantId: al.tenantId,
  alarmType: al.alarmType,
  severity: al.perceivedSeverity,
  state: al.alarmState,
  ackState: al.ackState,
  ackActorPseudonymId: al.ackActorPseudonymId,
  ackAtMs: protoTimestampToMs(al.ackAt),
  clearedAtMs: protoTimestampToMs(al.clearedAt),
  sourceConnectorBindingId: al.sourceConnectorBindingId,
  suppressedByMaintId: al.suppressedByMaintId,
  probableCause: al.probableCause,
  specificProblem: al.specificProblem,
  affectedResourceUri: al.affectedResourceUri,
  workItemId: al.workItemId,
  version: al.version,
  lastSeq: opts?.jetstreamSeq,
  ephemeralRamOnly:
    opts?.ephemeralRamOnly ?? isTenantEphemeralInRam(al.tenantId),
})

export const projectApprovalFromProto = (
  apr: ApprovalRequestSummary,
  opts?: {
    readonly ephemeralRamOnly?: boolean
    readonly jetstreamSeq?: bigint
  },
): ApprovalRow => ({
  id: apr.id,
  tenantId: apr.tenantId,
  workItemId: apr.workItemId,
  agentExecutionId: apr.agentExecutionId,
  mcpToolName: apr.mcpToolName,
  targetResourceUris: apr.targetResourceUris,
  expectedTargetPreconditionRevision: apr.expectedTargetPreconditionRevision,
  connectorBindingId: apr.connectorBindingId,
  connectorBindingVersion: apr.connectorBindingVersion,
  currentPayloadJson: apr.currentPayloadJson,
  currentPayloadJcsSha256: apr.currentPayloadJcsSha256,
  requireClientProdCosign: apr.quorum?.requireClientProdCosign ?? false,
  decisionCount: apr.decisions?.length ?? 0,
  status: apr.status,
  lastModifierPseudonymId: apr.lastModifierPseudonymId ?? "",
  subjectKind: apr.subjectKind,
  requesterPseudonymId: apr.requesterPseudonymId,
  modifierPseudonymIds: apr.modifierPseudonymIds,
  voterIds: apr.decisions.map((vote) => vote.approverPseudonymId),
  requiredServices: apr.quorum?.allProductionCfsUris ?? [],
  coveredServices: apr.quorum?.satisfiedCfsUris ?? [],
  createdAtMs: protoTimestampToMs(apr.createdAt),
  expiresAtMs: protoTimestampToMs(apr.expiresAt),
  version: apr.version,
  lastSeq: opts?.jetstreamSeq,
  ephemeralRamOnly:
    opts?.ephemeralRamOnly ?? isTenantEphemeralInRam(apr.tenantId),
})

export const projectCfsHealthFromProto = (
  cfs: CfsHealthSummary,
  opts?: {
    readonly ephemeralRamOnly?: boolean
    readonly jetstreamSeq?: bigint
  },
): CfsHealthRow => ({
  id: `${cfs.tenantId}|${cfs.cfsUri}`,
  tenantId: cfs.tenantId,
  cfsUri: cfs.cfsUri,
  cfsName: cfs.cfsName,
  healthState: cfs.healthState,
  activeAlarmCount: cfs.activeAlarmCount,
  slaAtRisk: cfs.slaAtRisk,
  lastSeq: opts?.jetstreamSeq,
  ephemeralRamOnly:
    opts?.ephemeralRamOnly ?? isTenantEphemeralInRam(cfs.tenantId),
})

const entityTombstones = new Map<string, Change>()
const revokedTenants = new Set<string>()
let syncSession = new AbortController()

// Direct-to-storage fetches need the same logout and role-switch
// cancellation as Connect requests.
export const sessionSignal = () => syncSession.signal
export const usingDemoClients = () => isDemoModeEnabled() && !customTestClients
let syncTail = Promise.resolve()

function endSyncSession() {
  stopWatchingLease?.()
  stopWatchingLease = null
  activeLease = null
  syncSession.abort()
  syncSession = new AbortController()
  syncTail = Promise.resolve()
  activeStreamAbort?.abort()
  activeStreamAbort = null
  activeTabSyncCoordinator?.stop()
  activeTabSyncCoordinator = null
  ephemeralTenantIds.clear()
  grantedTenants.clear()
  syncCursors.clear()
  wipeAllLocalCollections()
  revokedTenants.clear()
  inFlightEpochRecoveryPromise = null
  inFlightBootstrapPromise = null
}

// All readers of the live projection queue their whole read-modify-write cycle.
// A failed materialization leaves the next job free to retry from the last commit.
function enqueueSync<T>(job: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const { signal } = syncSession
  const next = syncTail.then(() => {
    signal.throwIfAborted()
    checkSessionDeadline()
    return job(signal)
  })
  syncTail = next.then(
    () => {},
    () => {},
  )
  return next
}

async function projectMutation<T extends WorkItemRow | ApprovalRow | AlarmRow>(
  name: "work-items" | "approvals" | "alarms",
  row: T,
): Promise<T | null> {
  return enqueueSync(async (signal) => {
    if (!getActiveRamCryptoKey() || !grantedTenants.has(row.tenantId))
      return null
    if (row.ephemeralRamOnly) await markRamOnly(row.tenantId, signal)
    const batch = newBatch()
    if (!batch.stage(upsert(name, row))) return null
    const committed = await commitProjection(signal, batch, [])
    activeTabSyncCoordinator?.broadcastProjectedRows(
      committed.projectedRows,
      [],
    )
    return row
  })
}

export const projectWorkItemMutationResponse = (
  wi: WorkItem,
  opts?: { readonly ephemeralRamOnly?: boolean },
) => projectMutation("work-items", projectWorkItemFromProto(wi, opts))

export const projectAlarmMutationResponse = (
  alarm: Alarm,
  opts?: { readonly ephemeralRamOnly?: boolean },
) => projectMutation("alarms", projectAlarmFromProto(alarm, opts))

export const projectApprovalMutationResponse = (
  apr: ApprovalRequestSummary,
  opts?: { readonly ephemeralRamOnly?: boolean },
) => projectMutation("approvals", projectApprovalFromProto(apr, opts))

const syncCursors = new Map<string, ScopeCollectionCursor>()
let activeStreamAbort: AbortController | null = null
let activeTabSyncCoordinator: MultiTabSyncCoordinator | null = null
let inFlightBootstrapPromise: Promise<BrowserRamSessionVault> | null = null
let inFlightEpochRecoveryPromise: Promise<EpochResetRecoveryResult> | null =
  null

const SUBSCRIBED_OPERATOR_COLLECTIONS = Object.values(collections)

const cursorMapKey = (tenantId: string, col: SyncCollection): string =>
  `${tenantId}|${col}`

const advanceCursorMonotonicInMemory = (
  cur: ScopeCollectionCursor | PortableCursorSnapshot,
): boolean => {
  const seq =
    typeof cur.lastJetstreamSeq === "bigint"
      ? cur.lastJetstreamSeq
      : BigInt(cur.lastJetstreamSeq)
  const key = cursorMapKey(cur.tenantId, cur.collection)
  const existing = syncCursors.get(key)
  if (existing && existing.lastJetstreamSeq >= seq) {
    return false
  }
  const protoCursor = create(ScopeCollectionCursorSchema, {
    tenantId: cur.tenantId,
    collection: cur.collection,
    lastJetstreamSeq: seq,
    ephemeralRamOnly: Boolean(cur.ephemeralRamOnly),
  })
  syncCursors.set(key, protoCursor)
  activeTabSyncCoordinator?.recordCursor(protoCursor)
  return true
}

const wipeAllLocalCollections = () => {
  for (const collection of Object.values(rowCollections)) {
    for (const key of Array.from(collection.keys())) collection.delete(key)
  }
  entityTombstones.clear()
  rowCounts.clear()
}

function retireBrowserSession() {
  clearBrowserCacheSession()
  clearOidcRamSession()
  devTokenCache.clear()
  const { signal } = syncSession
  return {
    signal,
    cleared: commitEncryptedBatchAtomically({ clearAll: true, signal }).catch(
      () => {
        // The RAM key and projection are already gone. IndexedDB may be unavailable.
      },
    ),
  }
}

function startSessionPurge(
  reason: OidcSessionPurgeReason,
  broadcast: boolean,
  status: "EXPIRED" | "SIGNED_OUT" | "SIGNING_OUT",
) {
  if (broadcast) {
    emitCrossTabSessionPurgeSignal(reason)
    try {
      activeTabSyncCoordinator?.broadcastSessionPurged(reason)
    } catch {
      // A closing channel must never prevent local retirement.
    }
  }
  const retired = retireBrowserSession()
  updateSessionState({
    status,
    oidcAuthenticated: false,
    errorMessage:
      status === "EXPIRED"
        ? "Sign in again to continue where you left off."
        : null,
    vault: null,
  })
  updateSyncStatus({
    status: "LOADING",
    connectionMode: "disconnected",
    lastSyncedAtMs: null,
    errorMessage: null,
  })
  return retired
}

export const purgeAllSessionStateOnUnauthorizedOrLogout = async (opts?: {
  readonly broadcast?: boolean
  readonly reason?: OidcSessionPurgeReason
}): Promise<void> => {
  const reason = opts?.reason ?? "signed_out"
  await startSessionPurge(
    reason,
    !!opts?.broadcast,
    reason === "signed_out" ? "SIGNED_OUT" : "EXPIRED",
  ).cleared
}

export const logoutAndShredBrowserSession = async (
  fetchImpl: typeof fetch = globalThis.fetch,
): Promise<void> => {
  const bearer =
    getOidcRamSession()?.accessToken ??
    devTokenCache.get(personaCacheKey(currentPersona))?.token
  let confirmed = !bearer || isDemoModeEnabled()
  // Keep only the bearer needed for this one request. Remove local access
  // immediately, even if shared invalidation is slow or the network is down.
  const { signal, cleared } = startSessionPurge(
    "signed_out",
    true,
    "SIGNING_OUT",
  )
  if (!confirmed) {
    try {
      const response = await fetchImpl(`${API_BASE_URL}/auth/logout`, {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}` },
        signal: AbortSignal.any([signal, AbortSignal.timeout(3_000)]),
      })
      confirmed = response.ok && (await response.json())?.revoked === true
    } catch {
      // Local sign-out still works offline.
    }
  }
  if (!signal.aborted)
    updateSessionState({
      status: "SIGNED_OUT",
      errorMessage: confirmed
        ? null
        : "Signed out on this device. The server could not confirm clearing the shared cache. Close any other OpenMSP tabs.",
    })
  await cleared
}

registerOidcSessionPurgeHook((reason) =>
  purgeAllSessionStateOnUnauthorizedOrLogout({
    broadcast: true,
    reason: reason ?? "expired",
  }),
)

export const applyOidcCallbackSession = async (
  session: OidcRamTokenSet,
): Promise<ActivePersona> => {
  if (getOidcRamSession() !== session)
    throw new Error("This sign-in has expired. Start again.")
  devTokenCache.clear()
  notifyUiQueryCachePurge({ type: "all", cause: "session" })
  const nextPersona: ActivePersona = {
    actorId: session.subjectId,
    displayName: session.displayName,
    role: session.role,
    boundTenantId: session.boundTenantId,
  }
  currentPersona = nextPersona
  devAuthEnabled = false
  updateSessionState({
    status: "PENDING",
    oidcAuthenticated: true,
    errorMessage: null,
  })
  await bootstrapSyncEngine({ force: true })
  return currentPersona
}

let grantedTenants = new Set<string>()

function coversAllScopes(
  cursors: Iterable<ScopeCollectionCursor | PortableCursorSnapshot>,
  grants: ReadonlySet<string>,
) {
  const keys = new Set(
    Array.from(cursors, (c) => cursorMapKey(c.tenantId, c.collection)),
  )
  return (
    grants.size > 0 &&
    keys.size === grants.size * SUBSCRIBED_OPERATOR_COLLECTIONS.length &&
    Array.from(grants).every((tenantId) =>
      SUBSCRIBED_OPERATOR_COLLECTIONS.every((col) =>
        keys.has(cursorMapKey(tenantId, col)),
      ),
    )
  )
}

function mayKeepEnvelope(env: EncryptedEnvelopeRecord) {
  return (
    env.storeEpochId === getActiveStoreEpochId() &&
    grantedTenants.has(env.tenantId) &&
    !isTenantEphemeralInRam(env.tenantId)
  )
}

// Verify the complete snapshot before exposing any cached row. A partial
// checkpoint cannot recover an older row outside the retained stream window.
async function restoreCheckpoint(signal: AbortSignal) {
  if (!getActiveRamCryptoKey()) return null
  let envelopes: ReadonlyArray<EncryptedEnvelopeRecord>
  try {
    envelopes = await readAllIdbEnvelopes(signal)
  } catch {
    // No cached progress can be trusted if the transaction failed.
    signal.throwIfAborted()
    return null
  }
  const remove: string[] = []
  const cursors = new Map<string, SealedCheckpoint>()
  let valid = true
  const batch = newBatch(true)
  for (const env of envelopes) {
    signal.throwIfAborted()
    if (env.actorId !== currentPersona.actorId) continue
    if (!mayKeepEnvelope(env)) {
      remove.push(env.cacheKey)
      continue
    }
    if (
      env.cacheKey !==
      buildIdbCacheKey(
        env.actorId,
        env.storeEpochId,
        env.tenantId,
        env.collection,
        env.entityId,
      )
    ) {
      valid = false
      continue
    }
    if (env.collection === "__cursor__") {
      const cur = await unsealEncryptedEnvelope<SealedCheckpoint>(env)
      if (
        !cur ||
        cur.role !== currentPersona.role ||
        cur.tenantId !== env.tenantId ||
        cur.ephemeralRamOnly ||
        cur.tenantId + ":" + cur.collection !== env.entityId ||
        !/^\d+$/.test(cur.lastJetstreamSeq) ||
        !Number.isSafeInteger(cur.rowCount)
      ) {
        valid = false
        continue
      }
      cursors.set(cursorMapKey(cur.tenantId, cur.collection), cur)
    } else {
      const row = await unsealEncryptedEnvelope<SyncRow>(env)
      if (
        !row ||
        row.ephemeralRamOnly ||
        row.tenantId !== env.tenantId ||
        row.id !== env.entityId ||
        !hasProjectionFields(env.collection, row) ||
        !Object.hasOwn(collections, env.collection)
      ) {
        valid = false
        continue
      }
      batch.stage(upsert(env.collection, row))
    }
  }
  signal.throwIfAborted()
  if (remove.length)
    await commitEncryptedBatchAtomically({ deletes: remove, signal })
  const counts = updateCounts(batch, true)
  for (const [key, cur] of cursors)
    if (cur.rowCount !== (counts.get(key) ?? 0)) valid = false
  if (!valid || !coversAllScopes(cursors.values(), grantedTenants)) return null
  for (const [key, previous] of syncCursors) {
    const cached = cursors.get(key)
    if (!cached || BigInt(cached.lastJetstreamSeq) < previous.lastJetstreamSeq)
      return null
  }
  const committed = await commitProjection(
    signal,
    batch,
    Array.from(cursors.values()),
    {
      replace: true,
      follower: true,
    },
  )
  return {
    storeEpochId: getActiveStoreEpochId(),
    rows: committed.projectedRows,
    cursors: committed.committedCursors,
  }
}

async function deleteEnvelopes(
  signal: AbortSignal,
  matches: (env: EncryptedEnvelopeRecord) => boolean,
) {
  const actorId = currentPersona.actorId
  const records = await readAllIdbEnvelopes(signal)
  signal.throwIfAborted()
  const deletes = records
    .filter((e) => e.actorId === actorId && matches(e))
    .map((e) => e.cacheKey)
  if (deletes.length) await commitEncryptedBatchAtomically({ deletes, signal })
}

function withdrawTenant(tenantId: string) {
  revokedTenants.add(tenantId)
  grantedTenants.delete(tenantId)
  for (const col of Object.values(rowCollections)) {
    for (const [id, row] of col.entries())
      if (row.tenantId === tenantId) col.delete(id)
  }
  for (const [key, change] of entityTombstones)
    if (change.tenantId === tenantId) entityTombstones.delete(key)
  for (const col of SUBSCRIBED_OPERATOR_COLLECTIONS) {
    const key = cursorMapKey(tenantId, col)
    syncCursors.delete(key)
    rowCounts.delete(key)
  }
  activeTabSyncCoordinator?.clearCursorsForTenant(tenantId)
  notifyUiQueryCachePurge({ type: "tenant", tenantId })
}

// A new access decision stands even if the snapshot fails or the form
// closes. Only ending the entire session can cancel the storage cleanup.
async function enforceCachePolicy(withdrawn: string[], signal: AbortSignal) {
  const session = syncSession.signal
  for (const id of withdrawn) withdrawTenant(id)
  broadcastCacheRestrictions(withdrawn)
  await deleteEnvelopes(session, (env) => !mayKeepEnvelope(env))
  signal.throwIfAborted()
}

async function evictTenant(tenantId: string, signal: AbortSignal) {
  withdrawTenant(tenantId)
  await deleteEnvelopes(signal, (env) => env.tenantId === tenantId)
}

function scopeChange(
  tenantId: string,
  kind: "tombstone_scope" | "ram_only_scope",
): PortableRowSnapshot {
  return {
    kind,
    collection: "work-items",
    tenantId,
    entityId: "",
    ephemeralRamOnly: true,
  }
}

// A tab can learn about a stricter lease while the stream owner still has
// a response in flight. Share restrictions without advancing any cursor.
function broadcastCacheRestrictions(withdrawn: string[]) {
  const changes = withdrawn.map((id) => scopeChange(id, "tombstone_scope"))
  for (const id of ephemeralTenantIds) {
    if (grantedTenants.has(id)) changes.push(scopeChange(id, "ram_only_scope"))
  }
  activeTabSyncCoordinator?.broadcastProjectedRows(changes, [])
}

export const purgeTenantScopeFromClient = (tenantId: string) =>
  enqueueSync(async (signal) => {
    activeTabSyncCoordinator?.broadcastProjectedRows(
      [scopeChange(tenantId, "tombstone_scope")],
      [],
    )
    await evictTenant(tenantId, signal)
  })

const rowCollections = {
  "work-items": workItemsCollection,
  alarms: alarmsCollection,
  approvals: approvalsCollection,
  "cfs-health": cfsHealthCollection,
}

function readRow(collection: CollectionName, id: string) {
  return rowCollections[collection].get(id)
}

const newBatch = (replace = false) =>
  new ProjectionBatch(
    replace ? () => undefined : readRow,
    replace ? new Map() : entityTombstones,
  )

function applyChanges(batch: ProjectionBatch) {
  for (const [key, change] of batch.changes) {
    const { collection, id, row } = change
    if (!row) {
      entityTombstones.set(key, change)
      deleteCollectionRowIfPresent(rowCollections[collection], id)
      continue
    }
    entityTombstones.delete(key)
    switch (collection) {
      case "work-items":
        upsertCollectionRow(workItemsCollection, row as WorkItemRow)
        break
      case "alarms":
        upsertCollectionRow(alarmsCollection, row as AlarmRow)
        break
      case "approvals":
        upsertCollectionRow(approvalsCollection, row as ApprovalRow)
        break
      case "cfs-health":
        upsertCollectionRow(cfsHealthCollection, row as CfsHealthRow)
        break
    }
  }
}

function portableChange(change: Change): PortableRowSnapshot {
  const { row, seq, version, tenantId, id, collection } = change
  return {
    collection,
    kind: row ? "upsert" : "delete",
    tenantId,
    entityId: id,
    ephemeralRamOnly: Boolean(
      row?.ephemeralRamOnly || isTenantEphemeralInRam(tenantId),
    ),
    serializedRowJson: row ? serializeRowWithBigInt(row) : undefined,
    entityVersion: version.toString(),
    jetstreamSeq: change.unsequenced ? "0" : seq.toString(),
  }
}

function hasProjectionFields(collection: string, row: SyncRow) {
  if (collection === "alarms")
    return (
      "ackState" in row && typeof row.version === "bigint" && row.version > 0n
    )
  if (collection === "approvals")
    return (
      "subjectKind" in row &&
      typeof row.version === "bigint" &&
      row.version > 0n &&
      typeof row.connectorBindingId === "string" &&
      typeof row.connectorBindingVersion === "bigint" &&
      typeof row.expectedTargetPreconditionRevision === "string" &&
      Array.isArray(row.targetResourceUris) &&
      Array.isArray(row.voterIds) &&
      Array.isArray(row.modifierPseudonymIds) &&
      Array.isArray(row.requiredServices) &&
      Array.isArray(row.coveredServices)
    )
  return (
    collection !== "work-items" ||
    ("slaTimers" in row &&
      Array.isArray(row.slaTimers) &&
      "orderItems" in row &&
      Array.isArray(row.orderItems))
  )
}

async function stageDelta(
  batch: ProjectionBatch,
  d: EntityDelta,
  signal: AbortSignal,
) {
  const { tenantId, entityVersion: version, jetstreamSeq: seq } = d
  const collection = collectionName(d.collection)
  const id =
    collection === "cfs-health" && !d.entityId.startsWith(tenantId + "|")
      ? tenantId + "|" + d.entityId
      : d.entityId
  const cursor = syncCursors.get(cursorMapKey(tenantId, d.collection))
  if (cursor && seq > 0n && seq <= cursor.lastJetstreamSeq) return

  if (d.kind === DeltaKind.DELETE) {
    batch.stage({ collection, id, tenantId, version, seq })
    return
  }
  const opts = {
    ephemeralRamOnly: isTenantEphemeralInRam(tenantId),
    entityVersion: version || undefined,
    jetstreamSeq: seq,
  }
  const { payload } = d
  let row: SyncRow
  if (collection === "work-items") {
    const previous = batch.current(collection, tenantId, id)
    if (
      previous &&
      ((version && previous.version > version) || (seq && previous.seq >= seq))
    )
      return
    const timer = d.envelopeKind === DeltaEnvelopeKind.SLA_TIMER_UPDATE
    // A partial update cannot supply missing ticket fields from a newer version.
    if (timer && previous?.row && previous.version === version) {
      const existing = previous.row as WorkItemRow
      row = {
        ...existing,
        slaTimers: projectSlaTimers(d.slaTimers),
        lastSeq: seq,
        ephemeralRamOnly: opts.ephemeralRamOnly,
      }
    } else if (
      payload.case === "workItem" &&
      d.envelopeKind !== DeltaEnvelopeKind.RECORD_POINTER &&
      !isBlankWorkItemStub(payload.value)
    ) {
      row = projectWorkItemFromProto(payload.value, opts)
    } else {
      let fetched
      try {
        fetched = await getClients().operations.getWorkItem(
          { tenantId, idOrDisplayKey: id },
          { signal },
        )
      } catch (cause) {
        if (cause instanceof ConnectError) {
          if (cause.code === Code.NotFound)
            throw new ConnectError(
              "Work item no longer exists, refreshing the working set",
              Code.FailedPrecondition,
            )
          throw cause
        }
        throw new Error("Failed to fetch a referenced work item", { cause })
      }
      if (
        !fetched.workItem ||
        isBlankWorkItemStub(fetched.workItem) ||
        fetched.workItem.version < version
      ) {
        throw new Error("Referenced work item is missing or behind the stream")
      }
      row = projectWorkItemFromProto(fetched.workItem, opts)
    }
  } else if (
    (collection === "alarms" && payload.case === "alarm") ||
    (collection === "approvals" && payload.case === "approval")
  ) {
    if (version <= 0n || payload.value.version !== version) {
      throw new ConnectError(
        "Record version does not match the stream. A fresh snapshot is required.",
        Code.FailedPrecondition,
      )
    }
    row =
      payload.case === "alarm"
        ? projectAlarmFromProto(payload.value, opts)
        : projectApprovalFromProto(payload.value, opts)
  } else if (collection === "cfs-health" && payload.case === "cfsHealth") {
    row = {
      ...projectCfsHealthFromProto(payload.value, opts),
      version: opts.entityVersion,
    }
  } else {
    throw new ConnectError(
      "A record requires a fresh snapshot",
      Code.FailedPrecondition,
    )
  }
  if (row.tenantId !== tenantId || row.id !== id)
    throw new Error("Sync record does not match its reference")
  batch.stage(upsert(collection, row))
}

function portableCursor(cur: ScopeCollectionCursor): PortableCursorSnapshot {
  return {
    tenantId: cur.tenantId,
    collection: cur.collection,
    lastJetstreamSeq: cur.lastJetstreamSeq.toString(),
    ephemeralRamOnly: isTenantEphemeralInRam(cur.tenantId),
  }
}

// An encrypted count per checkpoint lets hydration detect a missing envelope,
// including a missing last row, without storing any plaintext row manifest.
interface SealedCheckpoint extends PortableCursorSnapshot {
  readonly rowCount: number
  readonly role: ActivePersona["role"]
}

const rowCounts = new Map<string, number>()
function updateCounts(batch: ProjectionBatch, replace = false) {
  const counts = replace ? new Map<string, number>() : new Map(rowCounts)
  for (const change of batch.changes.values()) {
    const key = cursorMapKey(change.tenantId, collections[change.collection])
    const existed = !replace && !!readRow(change.collection, change.id)
    const delta = Number(!!change.row) - Number(existed)
    counts.set(key, (counts.get(key) ?? 0) + delta)
  }
  return counts
}

async function sealCheckpoint(cur: PortableCursorSnapshot, rowCount: number) {
  const payload: SealedCheckpoint = {
    ...cur,
    role: currentPersona.role,
    rowCount,
  }
  return encryptEnvelopeRecord({
    tenantId: cur.tenantId,
    collection: "__cursor__",
    entityId: cur.tenantId + ":" + cur.collection,
    payload,
  })
}

async function commitProjection(
  signal: AbortSignal,
  batch: ProjectionBatch,
  cursors: ReadonlyArray<PortableCursorSnapshot>,
  options: { replace?: boolean; follower?: boolean } = {},
) {
  const counts = updateCounts(batch, options.replace)
  const checkpoints = new Map<string, PortableCursorSnapshot>()
  for (const cur of cursors) {
    const key = cursorMapKey(cur.tenantId, cur.collection)
    const stored = options.replace ? undefined : syncCursors.get(key)
    const previous = checkpoints.get(key) ?? stored
    if (
      !previous ||
      BigInt(cur.lastJetstreamSeq) > BigInt(previous.lastJetstreamSeq)
    )
      checkpoints.set(key, cur)
  }
  const puts: EncryptedEnvelopeRecord[] = []
  const deletes: string[] = []
  signal.throwIfAborted()
  // Only the active stream owner writes the shared cache. A slower tab
  // may have fetched its snapshot before the owner's newest commit.
  if (
    !options.follower &&
    (!activeTabSyncCoordinator || activeTabSyncCoordinator.isLeader)
  ) {
    for (const { collection, id, tenantId, row } of batch.changes.values()) {
      if (isTenantEphemeralInRam(tenantId) || row?.ephemeralRamOnly) continue
      const scope = cursorMapKey(tenantId, collections[collection])
      const cur = syncCursors.get(scope)
      if (
        !options.replace &&
        cur &&
        !checkpoints.has(scope) &&
        counts.get(scope) !== (rowCounts.get(scope) ?? 0)
      )
        checkpoints.set(scope, portableCursor(cur))
      if (!row) {
        deletes.push(
          buildIdbCacheKey(
            currentPersona.actorId,
            getActiveStoreEpochId(),
            tenantId,
            collection,
            id,
          ),
        )
        continue
      }
      const env = await encryptEnvelopeRecord({
        collection,
        entityId: id,
        tenantId,
        payload: row,
      })
      signal.throwIfAborted()
      if (env) puts.push(env)
    }
    for (const [key, cur] of checkpoints) {
      if (isTenantEphemeralInRam(cur.tenantId) || cur.ephemeralRamOnly) continue
      const env = await sealCheckpoint(cur, counts.get(key) ?? 0)
      signal.throwIfAborted()
      if (env) puts.push(env)
    }
    checkSessionDeadline()
    await commitEncryptedBatchAtomically({
      puts,
      deletes,
      clearAll: options.replace,
      signal,
    })
    signal.throwIfAborted()
  }
  checkSessionDeadline()
  if (options.replace) {
    wipeAllLocalCollections()
    syncCursors.clear()
    activeTabSyncCoordinator?.clearAllCursors()
  }
  rowCounts.clear()
  for (const [key, count] of counts) rowCounts.set(key, count)
  applyChanges(batch)
  for (const cur of checkpoints.values()) advanceCursorMonotonicInMemory(cur)
  return {
    projectedRows: Array.from(batch.changes.values(), portableChange),
    committedCursors: Array.from(checkpoints.values()),
  }
}

const isBlankWorkItemStub = (wi: WorkItem): boolean =>
  wi.version === 0n && !wi.title && !wi.displayKey && !wi.lifecycleState

async function markRamOnly(tenantId: string, signal: AbortSignal) {
  if (isTenantEphemeralInRam(tenantId)) return
  markTenantEphemeralInRam(tenantId)
  await deleteEnvelopes(signal, (env) => env.tenantId === tenantId)
}

export const commitStreamBatchAtomically = (
  chunk: StreamBatchChunk,
): Promise<AtomicStreamBatchCommitResult> =>
  enqueueSync(async (signal) => {
    const tombstonedTenants = new Set<string>()
    const projectedRows: PortableRowSnapshot[] = []
    if (chunk.deltas.some((d) => d.kind === DeltaKind.RESET_REQUIRED)) {
      wipeAllLocalCollections()
      syncCursors.clear()
      activeTabSyncCoordinator?.clearAllCursors()
      await commitEncryptedBatchAtomically({ clearAll: true, signal })
      notifyUiQueryCachePurge({ type: "all", cause: "sync" })
      return {
        projectedRows: [
          {
            kind: "reset_required",
            collection: "work-items",
            tenantId: "",
            entityId: "",
            ephemeralRamOnly: false,
          },
        ],
        committedCursors: [],
        resetRequired: true,
        tombstonedTenants,
      }
    }
    for (const d of chunk.deltas) {
      if (d.kind === DeltaKind.TOMBSTONE_SCOPE && d.tenantId)
        tombstonedTenants.add(d.tenantId)
    }
    for (const tenantId of tombstonedTenants) {
      await evictTenant(tenantId, signal)
      signal.throwIfAborted()
      projectedRows.push(scopeChange(tenantId, "tombstone_scope"))
    }
    for (const cursor of chunk.updatedCursors) {
      if (
        activeTabSyncCoordinator &&
        !grantedTenants.has(cursor.tenantId) &&
        !tombstonedTenants.has(cursor.tenantId)
      ) {
        throw new ConnectError(
          "Tenant access changed, refreshing the working set",
          Code.FailedPrecondition,
        )
      }
    }
    for (const item of [...chunk.updatedCursors, ...chunk.deltas]) {
      if (
        item.ephemeralRamOnly &&
        item.tenantId &&
        !tombstonedTenants.has(item.tenantId)
      ) {
        await markRamOnly(item.tenantId, signal)
        signal.throwIfAborted()
      }
    }
    const batch = newBatch()
    for (const d of chunk.deltas.toSorted((a, b) =>
      a.jetstreamSeq < b.jetstreamSeq
        ? -1
        : a.jetstreamSeq > b.jetstreamSeq
          ? 1
          : 0,
    )) {
      if (d.kind !== DeltaKind.UPSERT && d.kind !== DeltaKind.DELETE) continue
      if (tombstonedTenants.has(d.tenantId) || revokedTenants.has(d.tenantId))
        continue
      if (activeTabSyncCoordinator && !grantedTenants.has(d.tenantId))
        throw new ConnectError(
          "Unrecognized sync scope",
          Code.FailedPrecondition,
        )
      await stageDelta(batch, d, signal)
      signal.throwIfAborted()
    }
    const cursors = chunk.updatedCursors
      .filter((cur) => !revokedTenants.has(cur.tenantId))
      .map(portableCursor)
    const committed = await commitProjection(signal, batch, cursors)
    return {
      ...committed,
      projectedRows: projectedRows.concat(committed.projectedRows),
      resetRequired: false,
      tombstonedTenants,
    }
  })

export const applyEntityDelta = async (d: EntityDelta): Promise<void> => {
  await commitStreamBatchAtomically({ deltas: [d], updatedCursors: [] })
}

function applyFollowerBatch(
  rows: ReadonlyArray<PortableRowSnapshot>,
  cursors: ReadonlyArray<PortableCursorSnapshot>,
  epoch: string,
  replace = false,
) {
  return enqueueSync(async (signal) => {
    if (!replace && epoch !== getActiveStoreEpochId()) return
    if (replace) {
      wipeAllLocalCollections()
      syncCursors.clear()
      revokedTenants.clear()
      notifyUiQueryCachePurge({ type: "all", cause: "sync" })
      await fetchAndImportBrowserSessionKey(signal)
      if (epoch !== getActiveStoreEpochId())
        throw new Error("Follower received a different session epoch")
      if (
        (grantedTenants.size || cursors.length) &&
        !coversAllScopes(cursors, grantedTenants)
      )
        throw new Error("Broadcast snapshot does not cover current grants")
    }
    for (const cur of cursors) {
      if (!grantedTenants.has(cur.tenantId))
        throw new Error("Broadcast cursor outside current grants")
    }
    for (const cur of cursors)
      if (cur.ephemeralRamOnly) markTenantEphemeralInRam(cur.tenantId)
    const batch = newBatch(replace)
    for (const snap of rows) {
      const { tenantId, entityId: id, collection } = snap
      if (snap.kind === "tombstone_scope") {
        await evictTenant(tenantId, signal)
        signal.throwIfAborted()
        continue
      }
      if (revokedTenants.has(tenantId) || !grantedTenants.has(tenantId))
        continue
      if (snap.kind === "ram_only_scope") {
        await markRamOnly(tenantId, signal)
        signal.throwIfAborted()
        continue
      }
      if (snap.ephemeralRamOnly) markTenantEphemeralInRam(tenantId)
      const seq = BigInt(snap.jetstreamSeq ?? 0)
      if (
        !replace &&
        seq &&
        (syncCursors.get(cursorMapKey(tenantId, collections[collection]))
          ?.lastJetstreamSeq ?? 0n) >= seq
      )
        continue
      const version = BigInt(snap.entityVersion ?? 0)
      if (snap.kind === "delete")
        batch.stage({ collection, tenantId, id, seq, version })
      if (snap.kind === "upsert" && snap.serializedRowJson) {
        const row = deserializeRowWithBigInt<SyncRow>(snap.serializedRowJson)
        if (
          row.tenantId !== tenantId ||
          row.id !== id ||
          !hasProjectionFields(collection, row) ||
          ((collection === "approvals" || collection === "alarms") &&
            version !== row.version)
        )
          throw new Error("Invalid broadcast row")
        batch.stage({
          collection,
          tenantId,
          id,
          seq,
          version: version || row.version || 0n,
          row: { ...row, ephemeralRamOnly: isTenantEphemeralInRam(tenantId) },
        })
      }
    }
    await commitProjection(
      signal,
      batch,
      cursors.filter((cur) => !revokedTenants.has(cur.tenantId)),
      { replace, follower: true },
    )
  })
}

async function installSnapshot(
  resp: BootstrapSyncSnapshotResponse,
  signal: AbortSignal,
) {
  if (resp.storeEpochId !== getActiveStoreEpochId())
    throw new Error("Snapshot and session key belong to different epochs")
  const tenants = new Set(resp.cursors.map((c) => c.tenantId))
  if (Array.from(tenants).some((id) => !grantedTenants.has(id)))
    throw new Error("Snapshot outside current grants")
  if (tenants.size && !coversAllScopes(resp.cursors, tenants))
    throw new Error("Incomplete sync snapshot")
  // Scope can narrow again between the lease and the snapshot.
  const withdrawn = Array.from(grantedTenants).filter((id) => !tenants.has(id))
  let newlyEphemeral = false
  const positions = new Map<string, bigint>()
  for (const cur of resp.cursors) {
    if (cur.ephemeralRamOnly && !isTenantEphemeralInRam(cur.tenantId)) {
      newlyEphemeral = true
      markTenantEphemeralInRam(cur.tenantId)
    }
    positions.set(
      cursorMapKey(cur.tenantId, cur.collection),
      cur.lastJetstreamSeq,
    )
  }
  if (withdrawn.length || newlyEphemeral)
    await enforceCachePolicy(withdrawn, signal)
  const batch = newBatch(true)
  const nowMs = Date.now()
  const stage = (name: CollectionName, row: SyncRow) => {
    const seq = positions.get(cursorMapKey(row.tenantId, collections[name]))
    if (seq === undefined) throw new Error("Snapshot row has no storage policy")
    if (!hasProjectionFields(name, row))
      throw new Error("Invalid snapshot record")
    batch.stage(upsert(name, { ...row, lastSeq: seq }))
  }
  for (const wi of resp.workItems)
    stage("work-items", projectWorkItemFromProto(wi, { nowMs }))
  for (const alarm of resp.alarms) stage("alarms", projectAlarmFromProto(alarm))
  for (const approval of resp.approvals)
    stage("approvals", projectApprovalFromProto(approval))
  for (const service of resp.cfsHealth)
    stage("cfs-health", projectCfsHealthFromProto(service))
  const committed = await commitProjection(
    signal,
    batch,
    resp.cursors.map(portableCursor),
    { replace: true },
  )
  grantedTenants = tenants
  revokedTenants.clear()
  return {
    projectedRows: committed.projectedRows,
    cursors: committed.committedCursors,
  }
}

function clearBrowserCacheSession() {
  endSyncSession()
  notifyUiQueryCachePurge({ type: "all", cause: "session" })
  inMemoryEncryptedEnvelopeMirror.clear()
}

function expireBrowserCache() {
  clearBrowserCacheSession()
  const errorMessage =
    "We couldn’t refresh your access in time. Reconnect to load the latest records. Unsaved edits may be lost."
  updateSyncStatus({
    status: "SYNC_ERROR",
    connectionMode: "disconnected",
    lastSyncedAtMs: null,
    errorMessage,
  })
  updateSessionState({ status: "PAUSED", vault: null, errorMessage })
}

function checkSessionDeadline() {
  if (activeLease && activeLease.remaining() <= 0) {
    expireBrowserCache()
    throw new Error("The browser cache lease expired.")
  }
}

async function requestCacheLease(signal: AbortSignal) {
  const authCfg = getControlPlaneAuthConfig()
  const boundTenant = currentPersona.boundTenantId
  const lease = await runWithResilientRpc(
    "SyncService.IssueBrowserCacheSessionKey",
    async (c, rpcSignal) =>
      importCacheLease(
        await c.sync.issueBrowserCacheSessionKey(
          {
            browserDeviceFingerprint: `openmsp-web-v101-${authCfg.profile}`,
          },
          { signal: rpcSignal },
        ),
        boundTenant,
        rpcSignal,
      ),
    { signal, timeoutMs: 15_000 },
  )
  signal.throwIfAborted()
  checkSessionDeadline()
  // Logout rotates the actor's cache key across pods without a store reset.
  if (activeLease?.epoch === lease.epoch && activeLease.keyId !== lease.keyId) {
    await purgeAllSessionStateOnUnauthorizedOrLogout({ reason: "expired" })
    throw new Error("The browser session was retired.")
  }
  return lease
}

function installCacheLease(lease: CacheLease) {
  stopWatchingLease?.()
  activeLease = lease
  checkSessionDeadline()
  grantedTenants = new Set(lease.scopes.keys())
  ephemeralTenantIds.clear()
  for (const [tenant, ramOnly] of lease.scopes)
    if (ramOnly) markTenantEphemeralInRam(tenant)
  stopWatchingLease = watchCacheLease(
    lease,
    renewCacheLease,
    expireBrowserCache,
  )
}

async function renewCacheLease(signal: AbortSignal) {
  const lease = await requestCacheLease(signal)
  signal.throwIfAborted()
  const unchanged = () =>
    lease.epoch === getActiveStoreEpochId() &&
    lease.scopes.size === grantedTenants.size &&
    Array.from(lease.scopes).every(
      ([id, ramOnly]) =>
        grantedTenants.has(id) && isTenantEphemeralInRam(id) === ramOnly,
    )
  // Immediately cancel a pending read from a scope we no longer have.
  if (!unchanged()) {
    await restartSync(lease)
    return
  }
  await enqueueSync(async () => {
    signal.throwIfAborted()
    if (lease.remaining() <= 0) throw new Error("The renewed lease expired.")
    if (unchanged()) {
      installCacheLease(lease)
      return
    }
    await restartSync(lease)
  })
}

async function fetchAndImportBrowserSessionKey(
  signal: AbortSignal,
  renewed?: CacheLease,
) {
  const lease = renewed ?? (await requestCacheLease(signal))
  signal.throwIfAborted()
  const previous = activeLease
  const withdrawn = Array.from(grantedTenants).filter(
    (id) => !lease.scopes.has(id),
  )
  installCacheLease(lease)
  if (!previous && !renewed) {
    broadcastCacheRestrictions([])
    return
  }

  if (previous && previous.epoch !== lease.epoch) {
    wipeAllLocalCollections()
    syncCursors.clear()
    activeTabSyncCoordinator?.clearAllCursors()
    notifyUiQueryCachePurge({ type: "all", cause: "sync" })
  }
  await enforceCachePolicy(withdrawn, signal)
}

async function fetchAuthoritativeBootstrapSnapshot(signal: AbortSignal) {
  const snap = await runWithResilientRpc(
    "SyncService.BootstrapSyncSnapshot",
    (c, rpcSignal) =>
      c.sync.bootstrapSyncSnapshot(
        {
          tenantIds: currentPersona.boundTenantId
            ? [currentPersona.boundTenantId]
            : [],
          subscribedCollections: [...SUBSCRIBED_OPERATOR_COLLECTIONS],
          expectedStoreEpochId: getActiveStoreEpochId(),
        },
        { signal: rpcSignal },
      ),
    { signal },
  )
  signal.throwIfAborted()
  return installSnapshot(snap, signal)
}

// The pre-grant cursor set cannot supply existing tickets for the new tenant.
export async function activateJitScope(tenantId: string, signal: AbortSignal) {
  await enqueueSync(async (session) => {
    const request = AbortSignal.any([session, signal])
    await fetchAndImportBrowserSessionKey(request)
    const snap = await fetchAuthoritativeBootstrapSnapshot(request)
    request.throwIfAborted()
    if (!grantedTenants.has(tenantId))
      throw new Error("Access is not active in the current session.")
    activeTabSyncCoordinator?.broadcastReset({
      storeEpochId: getActiveStoreEpochId(),
      rows: snap.projectedRows,
      cursors: snap.cursors,
    })
  })
}

// Stream resets invalidate both the session policy and the projection. All
// concurrent recovery callers share one ordered snapshot and key refresh.
export const handleSyncResetAndRebootstrap = async (
  observedStoreEpochId?: string,
): Promise<EpochResetRecoveryResult> => {
  if (inFlightEpochRecoveryPromise !== null) {
    return inFlightEpochRecoveryPromise
  }
  const run = async (
    signal: AbortSignal,
  ): Promise<EpochResetRecoveryResult> => {
    activeStreamAbort?.abort()
    activeStreamAbort = null

    wipeAllLocalCollections()
    syncCursors.clear()
    activeTabSyncCoordinator?.clearAllCursors()
    notifyUiQueryCachePurge({ type: "all", cause: "sync" })
    if (!activeTabSyncCoordinator || activeTabSyncCoordinator.isLeader)
      await commitEncryptedBatchAtomically({ clearAll: true, signal })
    await fetchAndImportBrowserSessionKey(signal)
    if (
      observedStoreEpochId &&
      observedStoreEpochId !== getActiveStoreEpochId()
    )
      throw new Error("Waiting for the current session epoch")
    const snap = await fetchAuthoritativeBootstrapSnapshot(signal)
    const totalCount =
      workItemsCollection.size +
      alarmsCollection.size +
      approvalsCollection.size
    updateSyncStatus({
      status: isDemoModeEnabled()
        ? "DEMO"
        : totalCount > 0
          ? "LIVE"
          : "VERIFIED_EMPTY",
      connectionMode: isDemoModeEnabled() ? "embedded-demo" : "live-connectrpc",
      lastSyncedAtMs: Date.now(),
      errorMessage: null,
    })
    if (currentSessionState.vault) {
      updateSessionState({
        vault: {
          ...currentSessionState.vault,
          storeEpochId: getActiveStoreEpochId(),
          cryptoKeyPresent: getActiveRamCryptoKey() !== null,
          encryptedSnapshotsCount: inMemoryEncryptedEnvelopeMirror.size,
        },
      })
    }

    return {
      storeEpochId: getActiveStoreEpochId(),
      rows: snap.projectedRows,
      cursors: snap.cursors,
    }
  }

  const p = enqueueSync(run).finally(() => {
    if (inFlightEpochRecoveryPromise === p) {
      inFlightEpochRecoveryPromise = null
    }
  })
  inFlightEpochRecoveryPromise = p
  return p
}

export const createSingletonTabSyncCoordinator = (opts?: {
  readonly tabId?: string
  readonly channelFactory?: (name: string) => BroadcastChannelLike | null
  readonly acquireLock?: WebLockAcquireFn | null
}): MultiTabSyncCoordinator =>
  new MultiTabSyncCoordinator({
    tabId: opts?.tabId ?? newUuidV7(),
    channelName:
      "openmsp-sync:" +
      JSON.stringify([
        currentPersona.actorId,
        currentPersona.role,
        currentPersona.boundTenantId,
      ]),
    channelFactory: opts?.channelFactory,
    acquireLock: opts?.acquireLock,
    adapter: {
      getActorId: () => currentPersona.actorId,
      getStoreEpochId: getActiveStoreEpochId,
      applyFollowerBatch,
      commitStreamBatch: commitStreamBatchAtomically,
      restoreOnTakeover: () =>
        enqueueSync(async (signal) => {
          const epoch = getActiveStoreEpochId()
          await fetchAndImportBrowserSessionKey(signal)
          if (epoch !== getActiveStoreEpochId()) return null
          // The previous lock holder may have committed durable data just
          // before closing, without getting a chance to broadcast the batch.
          return restoreCheckpoint(signal)
        }),
      onEpochOrResetRequired: handleSyncResetAndRebootstrap,
      onRemoteEpochReset: (msg) =>
        applyFollowerBatch(msg.rows, msg.cursors, msg.storeEpochId, true),
      onSyncStateChange: (update) => {
        if (isDemoModeEnabled()) {
          updateSyncStatus({
            status: "DEMO",
            connectionMode: "embedded-demo",
            lastSyncedAtMs: update.lastSyncedAtMs ?? Date.now(),
            errorMessage: null,
            usingPollingFallback: Boolean(update.usingPollingFallback),
          })
          return
        }
        const resolvedStatus: SyncHealthStatus =
          update.status === "LIVE"
            ? workItemsCollection.size +
                alarmsCollection.size +
                approvalsCollection.size >
              0
              ? "LIVE"
              : "VERIFIED_EMPTY"
            : update.status === "CONNECTING"
              ? "LOADING"
              : update.status
        updateSyncStatus({
          status: resolvedStatus,
          connectionMode:
            update.status === "SYNC_ERROR" ? "disconnected" : "live-connectrpc",
          lastSyncedAtMs:
            update.lastSyncedAtMs ?? currentSyncStatus.lastSyncedAtMs,
          errorMessage: update.errorMessage ?? null,
          usingPollingFallback: Boolean(update.usingPollingFallback),
        })
      },
      openDeltaStream: (cursors, signal) =>
        getClients().sync.streamDeltas(
          {
            expectedStoreEpochId: getActiveStoreEpochId(),
            resumeSnapshot: true,
            cursors: [...cursors],
            subscribedCollections: [...SUBSCRIBED_OPERATOR_COLLECTIONS],
          },
          { signal },
        ),
      onRemoteSessionPurged: (reason) =>
        purgeAllSessionStateOnUnauthorizedOrLogout({
          broadcast: false,
          reason: reason ?? "signed_out",
        }),
    },
  })

/**
 * Reconciles the complete requester ticket list from `OperationsService.ListWorkItems`,
 * upserting live records monotonically and removing vanished items.
 */
export const reconcileRequesterWorkItems = async (
  tenantId?: string,
  signal?: AbortSignal,
): Promise<ReadonlyArray<WorkItemRow>> => {
  const tenant = tenantId ?? currentPersona.boundTenantId
  // A requester does not subscribe to the operator stream. Read the complete
  // visible set in the same queue as mutation replies before inferring absence.
  return enqueueSync(async (session) => {
    const request = signal ? AbortSignal.any([session, signal]) : session
    request.throwIfAborted()
    if (!tenant || !grantedTenants.has(tenant))
      throw new Error("Missing ticket scope for this organization.")
    const items = new Map<string, WorkItem>()
    let expectedCount: bigint | undefined
    const seen = new Set<string>()
    let pageToken = ""
    do {
      if (seen.has(pageToken))
        throw new Error("Ticket list repeated a page. Refresh to try again.")
      seen.add(pageToken)
      const listed: ListWorkItemsResponse = await runWithResilientRpc(
        "OperationsService.ListWorkItems",
        (c, rpcSignal) =>
          c.operations.listWorkItems(
            {
              tenantIds: [tenant],
              page: { pageToken, pageSize: 250, includeTotalCount: true },
            },
            { signal: rpcSignal },
          ),
        request,
      )
      request.throwIfAborted()
      for (const item of listed.items) {
        if (!item.id || item.tenantId !== tenant)
          throw new Error(
            "Ticket list contained an item outside the requested scope.",
          )
        if (items.has(item.id))
          throw new Error("Ticket list changed during refresh. Try again.")
        items.set(item.id, item)
      }
      const page = listed.page
      expectedCount ??= page?.totalCount
      pageToken = page?.nextPageToken ?? ""
      if (
        !page ||
        page.totalCount !== expectedCount ||
        (pageToken
          ? !listed.items.length || BigInt(items.size) >= page.totalCount
          : BigInt(items.size) !== page.totalCount)
      )
        throw new Error("Ticket list changed during refresh. Try again.")
    } while (pageToken)
    // Losing visibility is different from deleting the underlying ticket.
    // A fresh authorized list can restore the same version after a grant change.
    const batch = new ProjectionBatch(readRow, new Map())
    const nowMs = Date.now()
    const rows = Array.from(items.values(), (wi) =>
      projectWorkItemFromProto(wi, { nowMs }),
    )
    for (const row of rows) batch.stage(upsert("work-items", row))
    for (const [id, existing] of workItemsCollection.entries()) {
      if (existing.tenantId === tenant && !items.has(id)) {
        batch.stage({
          collection: "work-items",
          tenantId: tenant,
          id,
          version: existing.version,
          seq: 0n,
        })
      }
    }
    await commitProjection(request, batch, [])
    request.throwIfAborted()
    updateSyncStatus({
      status: isDemoModeEnabled()
        ? "DEMO"
        : rows.length > 0
          ? "LIVE"
          : "VERIFIED_EMPTY",
      connectionMode: isDemoModeEnabled() ? "embedded-demo" : "live-connectrpc",
      lastSyncedAtMs: Date.now(),
      errorMessage: null,
    })
    return rows
  })
}

/**
 * Switches the active actor persona, cancelling in-flight streams, purging
 * cross-persona TanStack DB collections, IndexedDB envelopes, React Query caches,
 * and cursors, minting a signed dev JWT (in `k3d-dev`), and re-synchronizing deltas.
 */
export const switchActivePersonaAndPurgeCaches = async (
  next: ActivePersona,
): Promise<void> => {
  const { signal, cleared } = retireBrowserSession()
  currentPersona = next
  updateSessionState({
    status: "PENDING",
    vault: null,
    errorMessage: null,
    oidcAuthenticated: false,
  })
  await cleared
  if (signal.aborted) return
  await bootstrapSyncEngine({ force: true })
}

export const setActiveRpcPersona = (persona: ActivePersona) => {
  currentPersona = persona
  updateSessionState({ persona })
}

const runBootstrapSyncEngineOnce =
  async (renewed?: CacheLease): Promise<BrowserRamSessionVault> => {
    const { signal } = syncSession
    updateSyncStatus({
      status: "LOADING",
      errorMessage: null,
    })
    updateSessionState({
      status: "PENDING",
      errorMessage: null,
    })

    if (usingDemoClients()) {
      devAuthEnabled = true
      await ensureDemoClientsLoaded()
      signal.throwIfAborted()
      await fetchAndImportBrowserSessionKey(signal, renewed)
      signal.throwIfAborted()
      await enqueueSync(fetchAuthoritativeBootstrapSnapshot)
      signal.throwIfAborted()
      const vault: BrowserRamSessionVault = {
        storeEpochId: getActiveStoreEpochId(),
        cryptoKeyPresent: getActiveRamCryptoKey() !== null,
        connectionMode: "embedded-fallback",
        devAuthEnabled: true,
        encryptedSnapshotsCount: inMemoryEncryptedEnvelopeMirror.size,
        oidcAuthenticated: true,
      }
      updateSyncStatus({
        status: "DEMO",
        connectionMode: "embedded-demo",
        lastSyncedAtMs: Date.now(),
        errorMessage: null,
      })
      updateSessionState({
        status: "AUTHENTICATED",
        oidcAuthenticated: true,
        errorMessage: null,
        vault,
      })
      return vault
    }

    // Live mode (fail-closed: NEVER auto-enables embedded demo mode on 503!)
    if (!customTestClients) {
      const probe = await probeControlPlaneAuthConfig(signal)
      signal.throwIfAborted()
      if (!probe.ok) {
        wipeAllLocalCollections()
        const msg =
          probe.errorMessage ??
          "OpenMSP control plane is currently unavailable. Retry when connectivity returns."
        updateSyncStatus({
          status: "SYNC_ERROR",
          connectionMode: "disconnected",
          errorMessage: msg,
        })
        updateSessionState({
          status: "ERROR",
          oidcAuthenticated: Boolean(getOidcRamSession()),
          errorMessage: msg,
          vault: null,
        })
        throw new Error(msg)
      }
    } else {
      devAuthEnabled = true
    }

    const oidcSession = getOidcRamSession()
    if (!devAuthEnabled && !oidcSession) {
      wipeAllLocalCollections()
      const unauthVault: BrowserRamSessionVault = {
        storeEpochId: "",
        cryptoKeyPresent: false,
        connectionMode: "live-connectrpc",
        devAuthEnabled: false,
        encryptedSnapshotsCount: 0,
        oidcAuthenticated: false,
      }
      updateSyncStatus({
        status: "LOADING",
        connectionMode: "disconnected",
        errorMessage: null,
      })
      updateSessionState({
        status: "SIGNED_OUT",
        oidcAuthenticated: false,
        errorMessage: null,
        vault: unauthVault,
      })
      return unauthVault
    }

    if (currentPersona.role === "compliance_auditor") {
      wipeAllLocalCollections()
      const auditorVault: BrowserRamSessionVault = {
        storeEpochId: "",
        cryptoKeyPresent: false,
        connectionMode: "live-connectrpc",
        devAuthEnabled,
        encryptedSnapshotsCount: 0,
        oidcAuthenticated: Boolean(oidcSession),
      }
      updateSyncStatus({
        status: "VERIFIED_EMPTY",
        connectionMode: "live-connectrpc",
        lastSyncedAtMs: Date.now(),
        errorMessage: null,
      })
      updateSessionState({
        status: "AUTHENTICATED",
        oidcAuthenticated: Boolean(oidcSession),
        errorMessage: null,
        vault: auditorVault,
      })
      return auditorVault
    }

    try {
      if (currentPersona.role === "client_requester") {
        await fetchAndImportBrowserSessionKey(signal, renewed)
        // Requester lists are always read from the server and never resume
        // operational checkpoints from another role or a prior grant.
        await commitEncryptedBatchAtomically({ clearAll: true, signal })
        await reconcileRequesterWorkItems(undefined, signal)
        signal.throwIfAborted()
      } else {
        const coordinator = createSingletonTabSyncCoordinator()
        activeTabSyncCoordinator = coordinator
        await coordinator.start(async () => {
          await fetchAndImportBrowserSessionKey(signal, renewed)
          signal.throwIfAborted()
          await enqueueSync(async (current) => {
            if (renewed || !(await restoreCheckpoint(current)))
              await fetchAuthoritativeBootstrapSnapshot(current)
          })
        })
        signal.throwIfAborted()
        const totalRows =
          workItemsCollection.size +
          alarmsCollection.size +
          approvalsCollection.size
        updateSyncStatus({
          status: totalRows > 0 ? "LIVE" : "VERIFIED_EMPTY",
          connectionMode: "live-connectrpc",
          lastSyncedAtMs: Date.now(),
          errorMessage: null,
          usingPollingFallback: activeTabSyncCoordinator.isUsingPollingFallback,
        })
      }

      const vault: BrowserRamSessionVault = {
        storeEpochId: getActiveStoreEpochId(),
        cryptoKeyPresent: getActiveRamCryptoKey() !== null,
        connectionMode: "live-connectrpc",
        devAuthEnabled,
        encryptedSnapshotsCount: inMemoryEncryptedEnvelopeMirror.size,
        oidcAuthenticated: Boolean(oidcSession),
      }
      updateSessionState({
        status: "AUTHENTICATED",
        oidcAuthenticated: Boolean(oidcSession),
        errorMessage: null,
        vault,
      })
      return vault
    } catch (err) {
      signal.throwIfAborted()
      const msg =
        err instanceof Error
          ? err.message
          : "Failed to initialize encrypted sync session."
      updateSyncStatus({
        status: "SYNC_ERROR",
        connectionMode: "disconnected",
        errorMessage: msg,
      })
      updateSessionState({
        status: "ERROR",
        errorMessage: msg,
        vault: null,
      })
      throw err
    }
  }

/**
 * Bootstraps the RAM-only WebCrypto AES-256-GCM session key, discovers `/auth/config`,
 * hydrates encrypted IndexedDB rows/cursors, installs the authoritative SQL snapshot
 * (`SyncService.BootstrapSyncSnapshot`), and starts Web-Lock leader-tab
 * `SyncService.StreamDeltas` synchronization (or bounded fallback when Web Locks are absent).
 */
export const bootstrapSyncEngine = async (opts?: {
  readonly force?: boolean
}): Promise<BrowserRamSessionVault> => {
  if (!opts?.force && inFlightBootstrapPromise !== null) {
    return inFlightBootstrapPromise
  }
  return restartSync()
}

function restartSync(renewed?: CacheLease) {
  if (renewed) clearBrowserCacheSession()
  else endSyncSession()
  const { signal } = syncSession
  const p = runBootstrapSyncEngineOnce(renewed)
    .catch((err) => {
      if (!signal.aborted && activeLease) {
        clearBrowserCacheSession()
        updateSyncStatus({ lastSyncedAtMs: null })
      }
      throw err
    })
    .finally(() => {
      if (inFlightBootstrapPromise === p) {
        inFlightBootstrapPromise = null
      }
    })
  inFlightBootstrapPromise = p
  return p
}

export const refreshCollectionsFromStream = async (): Promise<void> => {
  if (currentPersona.role === "compliance_auditor") {
    return
  }
  if (usingDemoClients()) {
    await ensureDemoClientsLoaded()
    // Demo commands can update other collections without a live delta stream.
    if (getActiveRamCryptoKey())
      await enqueueSync(fetchAuthoritativeBootstrapSnapshot)
    return
  }

  activeStreamAbort?.abort()
  const controller = new AbortController()
  activeStreamAbort = controller

  if (currentPersona.role === "client_requester") {
    try {
      await reconcileRequesterWorkItems(undefined, controller.signal)
    } catch (err) {
      if (!controller.signal.aborted) {
        updateSyncStatus({
          status:
            currentSyncStatus.lastSyncedAtMs !== null ? "STALE" : "SYNC_ERROR",
          errorMessage:
            err instanceof Error
              ? err.message
              : "Failed to refresh requester work items.",
        })
      }
    }
    return
  }

  try {
    if (!coversAllScopes(syncCursors.values(), grantedTenants)) {
      await enqueueSync(fetchAuthoritativeBootstrapSnapshot)
      if (controller.signal.aborted) return
    }

    const stream = getClients().sync.streamDeltas(
      {
        expectedStoreEpochId: getActiveStoreEpochId(),
        resumeSnapshot: true,
        cursors: Array.from(syncCursors.values()),
        subscribedCollections: [...SUBSCRIBED_OPERATOR_COLLECTIONS],
      },
      {
        signal: controller.signal,
        headers: { "X-OpenMSP-Stream-Mode": "catchup_once" },
      },
    )
    for await (const chunk of stream) {
      if (controller.signal.aborted) {
        return
      }
      const observedEpoch = chunk.consistency?.storeEpochId?.trim() ?? ""
      const epochMismatch =
        observedEpoch !== "" &&
        getActiveStoreEpochId() !== "" &&
        observedEpoch !== getActiveStoreEpochId()
      const hasReset = chunk.deltas.some(
        (d) => d.kind === DeltaKind.RESET_REQUIRED,
      )
      if (hasReset || epochMismatch) {
        controller.abort()
        const recovery = await handleSyncResetAndRebootstrap(
          observedEpoch || undefined,
        )
        if (activeTabSyncCoordinator?.isLeader)
          activeTabSyncCoordinator.broadcastReset(recovery)
        return
      }
      const committed = await commitStreamBatchAtomically(chunk)
      if (
        activeTabSyncCoordinator?.isLeader &&
        (committed.projectedRows.length > 0 ||
          committed.committedCursors.length > 0)
      ) {
        activeTabSyncCoordinator.broadcastProjectedRows(
          committed.projectedRows,
          committed.committedCursors,
        )
      }
    }
    const totalRows =
      workItemsCollection.size +
      alarmsCollection.size +
      approvalsCollection.size
    updateSyncStatus({
      status: totalRows > 0 ? "LIVE" : "VERIFIED_EMPTY",
      connectionMode: "live-connectrpc",
      lastSyncedAtMs: Date.now(),
      errorMessage: null,
    })
  } catch (err) {
    if (controller.signal.aborted) return
    const connectCode =
      err instanceof ConnectError
        ? err.code
        : typeof (err as { code?: unknown })?.code === "number"
          ? ((err as { code: number }).code as Code)
          : null
    if (connectCode === Code.FailedPrecondition) {
      const recovery = await handleSyncResetAndRebootstrap()
      if (activeTabSyncCoordinator?.isLeader)
        activeTabSyncCoordinator.broadcastReset(recovery)
      return
    }
    updateSyncStatus({
      status:
        currentSyncStatus.lastSyncedAtMs !== null ? "STALE" : "SYNC_ERROR",
      errorMessage:
        err instanceof Error ? err.message : "Sync stream refresh failed.",
    })
  }
}
