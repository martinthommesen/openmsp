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
  type CfsHealthSummary,
  DeltaEnvelopeKind,
  DeltaKind,
  DEMO_IDS,
  type EntityDelta,
  type EscalationStep,
  makeClientsFromTransport,
  newUuidV7,
  type OpenMspClients,
  type ScopeCollectionCursor,
  ScopeCollectionCursorSchema,
  SeverityLevel,
  type SlaTimerSnapshot,
  SyncCollection,
  VisibilityTier,
  type WorkItem,
  WorkItemKind,
} from "@openmsp/rpc-contracts"
import {
  createCollection,
  DbClient,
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
  clearOidcRamSession,
  type ControlPlaneAuthConfig,
  decodeControlPlaneAuthConfig,
  extractPersonaClaimsFromJwt,
  getControlPlaneAuthConfig,
  getOidcRamSession,
  getValidOidcRamAccessToken,
  normalizePersonaRoleString,
  type OidcPersonaRole,
  type OidcRamTokenSet,
  type OidcSessionPurgeReason,
  registerOidcSessionPurgeHook,
  registerOidcSessionUpdatedHook,
  setControlPlaneAuthConfig,
} from "./oidc_pkce"

export * from "./attachments"
export * from "./leader_sync"
export * from "./oidc_pkce"

export type ActivePersona = {
  readonly actorId: string
  readonly displayName: string
  readonly role: OidcPersonaRole
  readonly boundTenantId?: string
}

export const isWorkspaceEligibleRole = (role: OidcPersonaRole): boolean =>
  role === "msp_operator" ||
  role === "client_admin" ||
  role === "client_it_staff"

export const isPortalOnlyRole = (role: OidcPersonaRole): boolean =>
  role === "client_requester" || role === "client_approver"

export const isComplianceAuditorRole = (role: OidcPersonaRole): boolean =>
  role === "compliance_auditor"

export const TERMINAL_WORK_ITEM_STATES: ReadonlySet<string> = new Set([
  "RESOLVED",
  "CLOSED",
  "COMPLETED",
  "CANCELLED",
])

export const isTerminalWorkItemState = (state: string): boolean =>
  TERMINAL_WORK_ITEM_STATES.has(state.trim().toUpperCase())

export const PERSONA_PRESETS: ReadonlyArray<ActivePersona> = [
  {
    actorId: DEMO_IDS.actorAstrid,
    displayName: "Astrid Lindqvist (MSP Lead SRE)",
    role: "msp_operator",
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
  readonly slaRemainingSecs: number
  readonly slaClockRunning: boolean
  readonly slaHasTimer?: boolean
  readonly slaMetricKind?: string
  readonly slaTargetDurationSecs?: number
  readonly slaAccumulatedActiveSecs?: number
  readonly slaLastResumedAtMs?: number | null
  readonly slaProjectedBreachAtMs?: number | null
  readonly slaBreached?: boolean
  readonly slaSnapshotAtMs?: number
  readonly orderItemCount: number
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
  readonly probableCause: string
  readonly specificProblem: string
  readonly affectedResourceUri: string
  readonly workItemId: string
  readonly version?: bigint
  readonly updatedAtMs?: number
  readonly lastSeq?: bigint
  readonly ephemeralRamOnly?: boolean
}

export interface ApprovalRow {
  readonly id: string
  readonly tenantId: string
  readonly workItemId: string
  readonly agentExecutionId: string
  readonly mcpToolName: string
  readonly currentPayloadJson: string
  readonly currentPayloadJcsSha256: string
  readonly requireClientProdCosign: boolean
  readonly decisionCount: number
  readonly status: string
  readonly lastModifierPseudonymId: string
  readonly version?: bigint
  readonly lastSeq?: bigint
  readonly ephemeralRamOnly?: boolean
}

export interface CfsHealthRow {
  readonly id: string
  readonly tenantId: string
  readonly cfsUri: string
  readonly cfsName: string
  readonly healthState: string
  readonly activeAlarmCount: number
  readonly slaAtRisk: boolean
  readonly lastSeq?: bigint
  readonly ephemeralRamOnly?: boolean
}

export const openMspDbClient = new DbClient()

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
// Blueprint Starter Schemas (Used by Blueprint Studio & Client Portal)
// =============================================================================

export const K8S_NAMESPACE_JSON_SCHEMA = JSON.stringify({
  type: "object",
  additionalProperties: false,
  required: ["namespace_slug", "environment", "cpu_quota_cores", "cost_center"],
  properties: {
    namespace_slug: {
      type: "string",
      title: "Namespace Slug",
      minLength: 3,
      maxLength: 32,
      pattern: "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$",
    },
    environment: {
      type: "string",
      title: "Environment",
      enum: ["dev", "staging", "production"],
    },
    cpu_quota_cores: {
      type: "integer",
      title: "CPU Quota (Cores)",
      minimum: 2,
      maximum: 64,
    },
    cost_center: {
      type: "string",
      title: "Cost Center",
      minLength: 3,
      maxLength: 24,
    },
  },
})

export const K8S_NAMESPACE_FORM_LAYOUT = JSON.stringify({
  sections: [
    {
      title: "Namespace Quota & Isolation",
      fields: [
        "namespace_slug",
        "environment",
        "cpu_quota_cores",
        "cost_center",
      ],
    },
  ],
})

export const JIT_ROLE_JSON_SCHEMA = JSON.stringify({
  type: "object",
  additionalProperties: false,
  required: ["role_slug", "duration_hours", "business_reason"],
  properties: {
    role_slug: {
      type: "string",
      title: "Zitadel OIDC Role",
      enum: ["db-readonly", "logs-investigator", "release-approver"],
    },
    duration_hours: {
      type: "integer",
      title: "Grant Duration (Hours)",
      minimum: 1,
      maximum: 24,
    },
    business_reason: {
      type: "string",
      title: "Business Justification",
      minLength: 8,
      maxLength: 240,
    },
  },
})

export const JIT_ROLE_FORM_LAYOUT = JSON.stringify({
  sections: [
    {
      title: "Temporary Access Scope",
      fields: ["role_slug", "duration_hours", "business_reason"],
    },
  ],
})

// =============================================================================
// RAM-Only AES-256-GCM Session Key + Partitioned Atomic IndexedDB Cache (W13)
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
  | "EXPIRED"
  | "ERROR"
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
  | "LOADING"
  | "LIVE"
  | "STALE"
  | "SYNC_ERROR"
  | "VERIFIED_EMPTY"
  | "DEMO"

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
    | "work-items"
    | "alarms"
    | "approvals"
    | "cfs-health"
    | "__cursor__"
  readonly entityId: string
  readonly storeEpochId: string
  readonly actorId: string
  readonly ivBase64: string
  readonly ciphertextBase64: string
}

export type UiQueryCachePurgeScope =
  | { readonly type: "all" }
  | { readonly type: "tenant"; readonly tenantId: string }

let activeRamCryptoKey: CryptoKey | null = null
let activeStoreEpochId = ""
const ephemeralTenantIds = new Set<string>()
const ephemeralRowKeysByTenant = new Map<string, Set<string>>()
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

export const getActiveRamCryptoKey = () => activeRamCryptoKey
export const getActiveStoreEpochId = () => activeStoreEpochId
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
  ephemeralTenantIds.has(tenantId) ||
  (ephemeralRowKeysByTenant.get(tenantId)?.size ?? 0) > 0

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

export const readAllIdbEnvelopes = async (): Promise<
  ReadonlyArray<EncryptedEnvelopeRecord>
> => {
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
    ).catch(() => [] as ReadonlyArray<EncryptedEnvelopeRecord>)
    for (const rec of records) {
      if (rec && typeof rec.cacheKey === "string") {
        inMemoryEncryptedEnvelopeMirror.set(rec.cacheKey, rec)
      }
    }
  }
  return Array.from(inMemoryEncryptedEnvelopeMirror.values())
}

/**
 * W13: Commits all encrypted row envelopes and cursor envelopes in ONE single
 * IndexedDB `readwrite` transaction and strictly rejects on BOTH `tx.onerror`
 * and `tx.onabort`. The in-memory mirror is updated ONLY after `tx.oncomplete`!
 */
export const commitEncryptedBatchAtomically = async (ops: {
  readonly puts?: ReadonlyArray<EncryptedEnvelopeRecord>
  readonly deletes?: ReadonlyArray<string>
  readonly clearAll?: boolean
}): Promise<void> => {
  const puts = ops.puts ?? []
  const deletes = ops.deletes ?? []
  const clearAll = ops.clearAll === true
  if (!clearAll && puts.length === 0 && deletes.length === 0) {
    return
  }

  const db = await openEncryptedIdb()
  if (db) {
    await new Promise<void>((resolve, reject) => {
      try {
        const tx = db.transaction(IDB_STORE_NAME, "readwrite")
        const store = tx.objectStore(IDB_STORE_NAME)
        let settled = false
        const fail = (err: unknown) => {
          if (settled) return
          settled = true
          reject(
            err instanceof Error
              ? err
              : new Error(String(err || "IndexedDB write transaction failed")),
          )
        }
        tx.oncomplete = () => {
          if (settled) return
          settled = true
          resolve()
        }
        tx.onerror = () =>
          fail(tx.error ?? new Error("IndexedDB write transaction error"))
        tx.onabort = () =>
          fail(tx.error ?? new Error("IndexedDB write transaction aborted"))

        if (clearAll) {
          store.clear()
        }
        for (const key of deletes) {
          store.delete(key)
        }
        for (const env of puts) {
          store.put(env)
        }
      } catch (err) {
        sharedIdbPromise = null
        reject(err instanceof Error ? err : new Error(String(err)))
      }
    })
  }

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

const putIdbEnvelope = async (env: EncryptedEnvelopeRecord): Promise<void> =>
  commitEncryptedBatchAtomically({ puts: [env] })

const deleteIdbEnvelope = async (cacheKey: string): Promise<void> =>
  commitEncryptedBatchAtomically({ deletes: [cacheKey] })

const clearAllIdbEnvelopes = async (): Promise<void> =>
  commitEncryptedBatchAtomically({ clearAll: true })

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
  if (!activeRamCryptoKey || typeof globalThis.crypto?.subtle === "undefined") {
    return null
  }
  const actorId = currentPersona.actorId
  const epochId = activeStoreEpochId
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
    activeRamCryptoKey,
    plaintext as BufferSource,
  )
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

/**
 * Encrypts a non-ephemeral sync row with the non-extractable RAM WebCrypto
 * `AES-256-GCM` session key. Rows marked `ephemeralRamOnly === true` (JIT Break-Glass
 * / Customer Lockbox) strictly bypass disk persistence and stay in volatile JS RAM!
 */
export const sealSyncRowIfDurable = async (params: {
  readonly collection: "work-items" | "alarms" | "approvals" | "cfs-health"
  readonly tenantId: string
  readonly entityId: string
  readonly ephemeralRamOnly: boolean
  readonly row: unknown
}): Promise<void> => {
  const cacheKey = buildIdbCacheKey(
    currentPersona.actorId,
    activeStoreEpochId,
    params.tenantId,
    params.collection,
    params.entityId,
  )
  if (params.ephemeralRamOnly || isTenantEphemeralInRam(params.tenantId)) {
    markTenantEphemeralInRam(params.tenantId)
    const set =
      ephemeralRowKeysByTenant.get(params.tenantId) ?? new Set<string>()
    set.add(cacheKey)
    ephemeralRowKeysByTenant.set(params.tenantId, set)
    await deleteIdbEnvelope(cacheKey)
    return
  }

  const env = await encryptEnvelopeRecord({
    collection: params.collection,
    tenantId: params.tenantId,
    entityId: params.entityId,
    payload: params.row,
  })
  if (env) {
    await putIdbEnvelope(env)
  }
}

export const sealDurableCursorIfEligible = async (
  cursor: PortableCursorSnapshot,
): Promise<void> => {
  if (isTenantEphemeralInRam(cursor.tenantId)) {
    return
  }
  const entityId = `${cursor.tenantId}:${cursor.collection}`
  const env = await encryptEnvelopeRecord({
    collection: "__cursor__",
    tenantId: cursor.tenantId,
    entityId,
    payload: cursor,
  })
  if (env) {
    await putIdbEnvelope(env)
  }
}

export const loadSealedDurableCursors = async (): Promise<
  ReadonlyArray<PortableCursorSnapshot>
> => {
  const envelopes = await readAllIdbEnvelopes()
  const out: Array<PortableCursorSnapshot> = []
  const corruptKeys: Array<string> = []
  for (const env of envelopes) {
    if (
      env.collection === "__cursor__" &&
      env.actorId === currentPersona.actorId &&
      env.storeEpochId === activeStoreEpochId &&
      !isTenantEphemeralInRam(env.tenantId)
    ) {
      const cur = await unsealEncryptedEnvelope<PortableCursorSnapshot>(env)
      if (cur) {
        out.push(cur)
      } else {
        corruptKeys.push(env.cacheKey)
      }
    }
  }
  if (corruptKeys.length > 0) {
    await commitEncryptedBatchAtomically({ deletes: corruptKeys }).catch(
      () => {},
    )
  }
  return out
}

export const unsealEncryptedEnvelope = async <T>(
  env: EncryptedEnvelopeRecord,
): Promise<T | null> => {
  if (!activeRamCryptoKey || typeof globalThis.crypto?.subtle === "undefined") {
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
      activeRamCryptoKey,
      ct as BufferSource,
    )
    return deserializeRowWithBigInt<T>(new TextDecoder().decode(ptBuf))
  } catch {
    return null
  }
}

// =============================================================================
// Reactive Session & Sync Status Store (W02, W14, W16)
// =============================================================================

let currentPersona: ActivePersona = PERSONA_PRESETS[0]!
let devAuthEnabled = false
let activeBearerJwt: string | null = null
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
    onJitWorkItemUnlocked: (row) => {
      void mergeWorkItemRowMonotonic(row, { ephemeralRamOnly: true })
    },
    onJitTenantRevoked: (tenantId) => purgeTenantScopeFromClient(tenantId),
    getWorkItemRow: (id) => workItemsCollection.get(id),
    schemas: {
      k8sNamespaceJsonSchema: K8S_NAMESPACE_JSON_SCHEMA,
      k8sNamespaceFormLayout: K8S_NAMESPACE_FORM_LAYOUT,
      jitRoleJsonSchema: JIT_ROLE_JSON_SCHEMA,
      jitRoleFormLayout: JIT_ROLE_FORM_LAYOUT,
    },
  })
  return loadedDemoClients
}

/**
 * Explicit opt-in demo mode toggle strictly for unit tests (`W02`, `W22`).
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
    storeEpochId: activeStoreEpochId,
    cryptoKeyPresent: activeRamCryptoKey !== null,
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

export const setActiveOidcBearerToken = (jwt: string | null) => {
  activeBearerJwt = jwt
}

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
  if (typeof globalThis.localStorage !== "undefined") {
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
      // Storage restricted
    }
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

const personaCacheKey = (p: ActivePersona): string =>
  `${p.actorId}|${p.role}|${p.boundTenantId ?? ""}`

const ensureSignedBearerJwtForPersona = async (
  persona: ActivePersona,
): Promise<string | null> => {
  if (!devAuthEnabled) {
    const oidcToken = await getValidOidcRamAccessToken()
    return oidcToken ?? activeBearerJwt
  }
  const key = personaCacheKey(persona)
  const cached = devTokenCache.get(key)
  if (cached && cached.expiresAtMs - Date.now() > 60_000) {
    activeBearerJwt = cached.token
    return cached.token
  }
  if (cached) {
    devTokenCache.delete(key)
  }
  try {
    const res = await fetch(`${API_BASE_URL}/auth/dev/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        actor_id: persona.actorId,
        role: persona.role,
        tenant_id: persona.boundTenantId ?? "",
      }),
    })
    if (!res.ok) {
      return activeBearerJwt
    }
    const body = (await res.json()) as {
      access_token?: string
      expires_in?: number
    }
    if (body.access_token) {
      const claims = extractPersonaClaimsFromJwt(body.access_token)
      const expiresAtMs =
        claims.expSeconds !== undefined
          ? claims.expSeconds * 1000
          : Date.now() + Math.max(120, body.expires_in ?? 900) * 1000
      devTokenCache.set(key, {
        token: body.access_token,
        expiresAtMs,
      })
      activeBearerJwt = body.access_token
      return body.access_token
    }
  } catch {
    // Do not silently switch to demo mode; live RPC calls will report errors honestly.
  }
  return activeBearerJwt
}

const probeControlPlaneAuthConfig = async (): Promise<{
  readonly ok: boolean
  readonly errorMessage?: string
}> => {
  try {
    const headers: Record<string, string> = {}
    if (!devAuthEnabled && activeBearerJwt) {
      headers["Authorization"] = `Bearer ${activeBearerJwt}`
    }
    const res = await fetch(`${API_BASE_URL}/auth/config`, {
      method: "GET",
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
    setControlPlaneAuthConfig(cfg)
    devAuthEnabled = cfg.dev_token_endpoint_enabled === true
    if (!devAuthEnabled && cfg.authenticated_role) {
      const resolvedRole = normalizePersonaRoleString(cfg.authenticated_role)
      currentPersona = {
        actorId: cfg.authenticated_subject_id || currentPersona.actorId,
        displayName: currentPersona.displayName,
        role: resolvedRole,
        boundTenantId:
          cfg.authenticated_tenant_id || currentPersona.boundTenantId,
      }
    }
    notifyAuthStateListeners()
    if (devAuthEnabled) {
      await ensureSignedBearerJwtForPersona(currentPersona)
    }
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
        const jwt = await ensureSignedBearerJwtForPersona(currentPersona)
        if (jwt) {
          req.header.set("Authorization", `Bearer ${jwt}`)
        }
        try {
          return await next(req)
        } catch (err) {
          if (err instanceof ConnectError && err.code === Code.Unauthenticated) {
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

/**
 * Executes a ConnectRPC call with optional `AbortSignal` / `timeoutMs` (`W23`),
 * strictly fail-closed in production (NEVER auto-enabling demo mode on HTTP 503!).
 */
export const runWithResilientRpc = async <A>(
  procedure: string,
  fn: (clients: OpenMspClients, signal: AbortSignal) => Promise<A>,
  options?: CallRpcOptions | AbortSignal,
): Promise<A> => {
  if (isDemoModeEnabled() && !customTestClients && !loadedDemoClients) {
    await ensureDemoClientsLoaded()
  }
  return Effect.runPromise(
    callRpc(procedure, (signal) => fn(getClients(), signal), options).pipe(
      Effect.catchAll((err) => {
        if (err.code === Code.Unauthenticated) {
          return Effect.promise(() =>
            purgeAllSessionStateOnUnauthorizedOrLogout({
              broadcast: true,
              reason: "expired",
            }),
          ).pipe(Effect.andThen(Effect.fail(err)))
        }
        return Effect.fail(err)
      }),
    ),
  )
}

// =============================================================================
// Typed ConnectRPC Read/Write Wrappers Forwarding AbortSignal (W23 & Peer Contract)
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

export const promoteKnowledgeEntry = (
  params: {
    readonly idempotencyKey?: string
    readonly sourceTenantId: string
    readonly knowledgeEntryId: string
    readonly sanitizedBodyMarkdown: string
    readonly expectedSourceVersion?: bigint
  },
  signal?: AbortSignal,
) =>
  runWithResilientRpc(
    "CatalogService.PromoteKnowledgeEntry",
    (c, rpcSignal) =>
      c.catalog.promoteKnowledgeEntry(
        {
          idempotencyKey: params.idempotencyKey ?? newUuidV7(),
          sourceTenantId: params.sourceTenantId,
          knowledgeEntryId: params.knowledgeEntryId,
          sanitizedBodyMarkdown: params.sanitizedBodyMarkdown,
          ...(params.expectedSourceVersion !== undefined
            ? { expectedSourceVersion: params.expectedSourceVersion }
            : {}),
        },
        { signal: rpcSignal },
      ),
    signal ? { signal } : undefined,
  )

export const generateTenantUsageStatement = (
  params: {
    readonly idempotencyKey?: string
    readonly tenantId: string
    readonly billingPeriod?: string
    readonly allowNewRevision?: boolean
  },
  signal?: AbortSignal,
) =>
  runWithResilientRpc(
    "CatalogService.GenerateTenantUsageStatement",
    (c, rpcSignal) =>
      c.catalog.generateTenantUsageStatement(
        {
          idempotencyKey: params.idempotencyKey ?? newUuidV7(),
          tenantId: params.tenantId,
          billingPeriod: params.billingPeriod ?? "",
          allowNewRevision: params.allowNewRevision === true,
        },
        { signal: rpcSignal },
      ),
    signal ? { signal } : undefined,
  )

export const listTenantUsageStatements = (
  params: {
    readonly tenantId: string
    readonly pageSize?: number
    readonly pageToken?: string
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
            pageSize: params.pageSize ?? 50,
            pageToken: params.pageToken ?? "",
          },
        },
        { signal: rpcSignal },
      ),
    signal ? { signal } : undefined,
  )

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

export const upsertEscalationPolicy = (
  params: {
    readonly idempotencyKey?: string
    readonly tenantId: string
    readonly policyId?: string
    readonly teamId: string
    readonly name: string
    readonly steps: ReadonlyArray<{
      readonly stepNumber: number
      readonly delaySeconds: number
      readonly targetKind: string
      readonly targetId: string
    }>
    readonly repeatCycles: number
    readonly autoTriggerMaxPriority: number
    readonly triggerOnSlaWarning: boolean
    readonly finalStepTimeoutSeconds?: number
  },
  signal?: AbortSignal,
) =>
  runWithResilientRpc(
    "OperationsService.UpsertEscalationPolicy",
    (c, rpcSignal) =>
      c.operations.upsertEscalationPolicy(
        {
          idempotencyKey: params.idempotencyKey ?? newUuidV7(),
          tenantId: params.tenantId,
          ...(params.policyId ? { policyId: params.policyId } : {}),
          teamId: params.teamId,
          name: params.name,
          steps: params.steps as Array<EscalationStep>,
          repeatCycles: params.repeatCycles,
          autoTriggerMaxPriority: params.autoTriggerMaxPriority,
          triggerOnSlaWarning: params.triggerOnSlaWarning,
          finalStepTimeoutSeconds: params.finalStepTimeoutSeconds ?? 300,
        },
        { signal: rpcSignal },
      ),
    signal ? { signal } : undefined,
  )

export const triggerIncidentPage = (
  params: {
    readonly idempotencyKey: string
    readonly tenantId: string
    readonly escalationPolicyId: string
    readonly workItemId?: string
    readonly alarmId?: string
    readonly summary: string
    readonly triggerReason?: string
  },
  signal?: AbortSignal,
) =>
  runWithResilientRpc(
    "OperationsService.TriggerIncidentPage",
    (c, rpcSignal) =>
      c.operations.triggerIncidentPage(
        {
          idempotencyKey: params.idempotencyKey,
          tenantId: params.tenantId,
          escalationPolicyId: params.escalationPolicyId,
          workItemId: params.workItemId ?? "",
          alarmId: params.alarmId ?? "",
          summary: params.summary,
          triggerReason: params.triggerReason ?? "manual_operator_page",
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
  const res = await runWithResilientRpc(
    "AuditService.ListAuditEntries",
    (c, rpcSignal) =>
      c.audit.listAuditEntries(
        {
          tenantId: params.tenantId,
          fromSeq: params.fromSeq ?? 0n,
          toSeq: params.toSeq ?? 0n,
          page: {
            pageSize: params.pageSize ?? 100,
            pageToken: params.pageToken ?? "",
          },
        },
        { signal: rpcSignal },
      ),
    signal ? { signal } : undefined,
  )
  if (!params.descending) {
    return res
  }
  return {
    ...res,
    entries: [...res.entries].sort((a, b) => {
      const sa = a.seal?.tenantSeq ?? 0n
      const sb = b.seal?.tenantSeq ?? 0n
      return sb > sa ? 1 : sb < sa ? -1 : 0
    }),
  }
}

// =============================================================================
// SLA Timer Normalization & Monotonic Version-Aware Projector (W05, W12)
// =============================================================================

const protoTimestampToMs = (
  ts?: { readonly seconds: bigint; readonly nanos: number },
): number | null => {
  if (!ts) return null
  const ms = Number(ts.seconds) * 1000 + Math.floor(ts.nanos / 1_000_000)
  return Number.isFinite(ms) && ms > 0 ? ms : null
}

export interface NormalizedSlaProjection {
  readonly slaRemainingSecs: number
  readonly slaClockRunning: boolean
  readonly slaHasTimer: boolean
  readonly slaMetricKind?: string
  readonly slaTargetDurationSecs?: number
  readonly slaAccumulatedActiveSecs?: number
  readonly slaLastResumedAtMs: number | null
  readonly slaProjectedBreachAtMs: number | null
  readonly slaBreached: boolean
  readonly slaSnapshotAtMs: number
}

/**
 * Normalizes SLA timer `metricKind` case-insensitively (`"resolution"`, `"RESOLUTION"`,
 * `"first_response"`) and accurately computes remaining seconds without fabricating
 * a fake 30-minute timer when none is attached (`W05`).
 */
export const extractSlaStateFromTimers = (
  timers: ReadonlyArray<SlaTimerSnapshot>,
  nowMs = Date.now(),
): NormalizedSlaProjection => {
  if (!timers || timers.length === 0) {
    return {
      slaRemainingSecs: 0,
      slaClockRunning: false,
      slaHasTimer: false,
      slaLastResumedAtMs: null,
      slaProjectedBreachAtMs: null,
      slaBreached: false,
      slaSnapshotAtMs: nowMs,
    }
  }
  const normalizedKind = (t: SlaTimerSnapshot) =>
    t.metricKind.trim().toLowerCase()
  const chosen =
    timers.find((t) => normalizedKind(t) === "resolution") ??
    timers.find((t) => {
      const k = normalizedKind(t)
      return k === "first_response" || k === "response"
    }) ??
    timers[0]!

  const lastResumedAtMs = protoTimestampToMs(chosen.lastResumedAt)
  const projectedBreachAtMs = protoTimestampToMs(chosen.projectedBreachAt)
  let remainingSecs: number
  if (chosen.clockRunning && projectedBreachAtMs !== null) {
    remainingSecs = Math.max(0, Math.ceil((projectedBreachAtMs - nowMs) / 1000))
  } else if (chosen.clockRunning && lastResumedAtMs !== null) {
    const activeSinceResume = Math.max(
      0,
      Math.floor((nowMs - lastResumedAtMs) / 1000),
    )
    remainingSecs = Math.max(
      0,
      chosen.targetDurationSecs -
        chosen.accumulatedActiveSecs -
        activeSinceResume,
    )
  } else {
    remainingSecs = Math.max(
      0,
      chosen.targetDurationSecs - chosen.accumulatedActiveSecs,
    )
  }

  return {
    slaRemainingSecs: remainingSecs,
    slaClockRunning: chosen.clockRunning,
    slaHasTimer: true,
    slaMetricKind: normalizedKind(chosen),
    slaTargetDurationSecs: chosen.targetDurationSecs,
    slaAccumulatedActiveSecs: chosen.accumulatedActiveSecs,
    slaLastResumedAtMs: lastResumedAtMs,
    slaProjectedBreachAtMs: projectedBreachAtMs,
    slaBreached: chosen.breached || remainingSecs === 0,
    slaSnapshotAtMs: nowMs,
  }
}

export const computeLiveSlaRemainingSecs = (
  row: WorkItemRow,
  nowMs = Date.now(),
): number | null => {
  if (row.slaHasTimer === false) {
    return null
  }
  if (!row.slaClockRunning) {
    return Math.max(0, row.slaRemainingSecs)
  }
  if (
    row.slaProjectedBreachAtMs !== undefined &&
    row.slaProjectedBreachAtMs !== null
  ) {
    return Math.max(0, Math.ceil((row.slaProjectedBreachAtMs - nowMs) / 1000))
  }
  if (row.slaSnapshotAtMs !== undefined) {
    const elapsed = Math.max(0, Math.floor((nowMs - row.slaSnapshotAtMs) / 1000))
    return Math.max(0, row.slaRemainingSecs - elapsed)
  }
  return Math.max(0, row.slaRemainingSecs)
}

interface EntityTombstoneMark {
  readonly version: bigint
  readonly seq: bigint
}

const entityTombstones = new Map<string, EntityTombstoneMark>()
const tombstoneKey = (
  col: "work-items" | "alarms" | "approvals" | "cfs-health",
  id: string,
) => `${col}:${id}`

const isBlockedByNewerTombstone = (
  col: "work-items" | "alarms" | "approvals" | "cfs-health",
  id: string,
  version: bigint,
  seq: bigint,
): boolean => {
  const mark = entityTombstones.get(tombstoneKey(col, id))
  if (!mark) return false
  if (mark.version > 0n && version > 0n) {
    if (mark.version > version) return true
    if (mark.version === version && mark.seq > 0n && seq > 0n && mark.seq >= seq) {
      return true
    }
    if (version > mark.version) {
      entityTombstones.delete(tombstoneKey(col, id))
      return false
    }
  }
  if (mark.seq > 0n && seq > 0n && mark.seq >= seq) {
    return true
  }
  if (seq > mark.seq) {
    entityTombstones.delete(tombstoneKey(col, id))
  }
  return false
}

const approvalStatusRank = (status: string): number => {
  const s = status.trim().toUpperCase()
  if (s === "APPROVED" || s === "REJECTED" || s === "EXPIRED" || s === "CANCELLED") {
    return 2
  }
  return 1
}

export const projectWorkItemFromProto = (
  wi: WorkItem,
  opts?: {
    readonly ephemeralRamOnly?: boolean
    readonly jetstreamSeq?: bigint
    readonly nowMs?: number
  },
): WorkItemRow => {
  const sla = extractSlaStateFromTimers(wi.slaTimers ?? [], opts?.nowMs)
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
    slaRemainingSecs: sla.slaRemainingSecs,
    slaClockRunning: sla.slaClockRunning,
    slaHasTimer: sla.slaHasTimer,
    slaMetricKind: sla.slaMetricKind,
    slaTargetDurationSecs: sla.slaTargetDurationSecs,
    slaAccumulatedActiveSecs: sla.slaAccumulatedActiveSecs,
    slaLastResumedAtMs: sla.slaLastResumedAtMs,
    slaProjectedBreachAtMs: sla.slaProjectedBreachAtMs,
    slaBreached: sla.slaBreached,
    slaSnapshotAtMs: sla.slaSnapshotAtMs,
    orderItemCount: wi.orderItems?.length ?? 0,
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
    readonly entityVersion?: bigint
    readonly jetstreamSeq?: bigint
  },
): AlarmRow => ({
  id: al.id,
  tenantId: al.tenantId,
  alarmType: al.alarmType,
  severity: al.perceivedSeverity,
  state: al.alarmState,
  ackState: al.ackState,
  probableCause: al.probableCause,
  specificProblem: al.specificProblem,
  affectedResourceUri: al.affectedResourceUri,
  workItemId: al.workItemId,
  version: opts?.entityVersion,
  updatedAtMs: protoTimestampToMs(al.updatedAt) ?? undefined,
  lastSeq: opts?.jetstreamSeq,
  ephemeralRamOnly:
    opts?.ephemeralRamOnly ?? isTenantEphemeralInRam(al.tenantId),
})

export const projectApprovalFromProto = (
  apr: ApprovalRequestSummary,
  opts?: {
    readonly ephemeralRamOnly?: boolean
    readonly entityVersion?: bigint
    readonly jetstreamSeq?: bigint
  },
): ApprovalRow => ({
  id: apr.id,
  tenantId: apr.tenantId,
  workItemId: apr.workItemId,
  agentExecutionId: apr.agentExecutionId,
  mcpToolName: apr.mcpToolName,
  currentPayloadJson: apr.currentPayloadJson,
  currentPayloadJcsSha256: apr.currentPayloadJcsSha256,
  requireClientProdCosign: apr.quorum?.requireClientProdCosign ?? false,
  decisionCount: apr.decisions?.length ?? 0,
  status: apr.status,
  lastModifierPseudonymId: apr.lastModifierPseudonymId ?? "",
  version: opts?.entityVersion,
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

/**
 * Pure monotonic comparator shared by `BootstrapSyncSnapshot`, `StreamDeltas`,
 * manual refreshes, mutation responses, and follower `BroadcastChannel` writes (`W05`, `W12`).
 */
export const mergeEntityVersion = <T extends { readonly id: string }>(
  collection: "work-items" | "alarms" | "approvals" | "cfs-health",
  existing: T | undefined,
  incoming: T,
): T | null => {
  const incVersion =
    "version" in incoming && typeof incoming.version === "bigint"
      ? incoming.version
      : 0n
  const incSeq =
    "lastSeq" in incoming && typeof incoming.lastSeq === "bigint"
      ? incoming.lastSeq
      : 0n

  if (isBlockedByNewerTombstone(collection, incoming.id, incVersion, incSeq)) {
    return null
  }
  if (!existing) {
    return incoming
  }

  const extVersion =
    "version" in existing && typeof existing.version === "bigint"
      ? existing.version
      : 0n
  const extSeq =
    "lastSeq" in existing && typeof existing.lastSeq === "bigint"
      ? existing.lastSeq
      : 0n

  if (collection === "work-items") {
    if (extVersion > incVersion) {
      return null
    }
    if (extVersion === incVersion && extSeq > 0n && incSeq > 0n && extSeq > incSeq) {
      return null
    }
    return incoming
  }

  if (collection === "alarms") {
    if (extVersion > 0n && incVersion > 0n && extVersion > incVersion) {
      return null
    }
    const extUpd = (existing as unknown as AlarmRow).updatedAtMs ?? 0
    const incUpd = (incoming as unknown as AlarmRow).updatedAtMs ?? 0
    if (extUpd > 0 && incUpd > 0 && extUpd > incUpd) {
      return null
    }
    if (extSeq > 0n && incSeq > 0n && extSeq > incSeq) {
      return null
    }
    return incoming
  }

  if (collection === "approvals") {
    if (extVersion > 0n && incVersion > 0n && extVersion > incVersion) {
      return null
    }
    if (extSeq > 0n && incSeq > 0n && extSeq > incSeq) {
      return null
    }
    const extApr = existing as unknown as ApprovalRow
    const incApr = incoming as unknown as ApprovalRow
    // If same payload digest and neither has higher version/seq, never regress terminal status or vote count
    if (
      extApr.currentPayloadJcsSha256 === incApr.currentPayloadJcsSha256 &&
      extVersion === incVersion &&
      (extSeq === 0n || incSeq === 0n)
    ) {
      if (approvalStatusRank(extApr.status) > approvalStatusRank(incApr.status)) {
        return null
      }
      if (
        extApr.status === incApr.status &&
        extApr.decisionCount > incApr.decisionCount
      ) {
        return null
      }
    }
    return incoming
  }

  // cfs-health
  if (extSeq > 0n && incSeq > 0n && extSeq > incSeq) {
    return null
  }
  return incoming
}

const mergeWorkItemRowMonotonic = async (
  row: WorkItemRow,
  opts?: { readonly ephemeralRamOnly?: boolean; readonly skipPersist?: boolean },
): Promise<WorkItemRow | null> => {
  const effectiveEphemeral =
    opts?.ephemeralRamOnly ??
    (Boolean(row.ephemeralRamOnly) || isTenantEphemeralInRam(row.tenantId))
  if (effectiveEphemeral) {
    markTenantEphemeralInRam(row.tenantId)
  }
  const normalizedRow: WorkItemRow = {
    ...row,
    ephemeralRamOnly: effectiveEphemeral,
  }
  const accepted = mergeEntityVersion(
    "work-items",
    workItemsCollection.get(row.id),
    normalizedRow,
  )
  if (!accepted) {
    return null
  }
  upsertCollectionRow(workItemsCollection, accepted)
  if (!opts?.skipPersist) {
    await sealSyncRowIfDurable({
      collection: "work-items",
      tenantId: accepted.tenantId,
      entityId: accepted.id,
      ephemeralRamOnly: effectiveEphemeral,
      row: accepted,
    })
  }
  return accepted
}

/**
 * Routes `TransitionWorkItem`, `UpdateWorkItem`, and `CreateWorkItem` responses
 * through the single monotonic version-aware projector (`W05`, `W12`).
 */
export const projectWorkItemMutationResponse = async (
  wi: WorkItem,
  opts?: { readonly ephemeralRamOnly?: boolean },
): Promise<WorkItemRow | null> => {
  const row = projectWorkItemFromProto(wi, opts)
  const accepted = await mergeWorkItemRowMonotonic(row, opts)
  if (accepted && activeTabSyncCoordinator) {
    activeTabSyncCoordinator.broadcastProjectedRows(
      [
        {
          collection: "work-items",
          kind: "upsert",
          tenantId: accepted.tenantId,
          entityId: accepted.id,
          ephemeralRamOnly: Boolean(accepted.ephemeralRamOnly),
          serializedRowJson: serializeRowWithBigInt(accepted),
          entityVersion: accepted.version.toString(),
        },
      ],
      [],
    )
  }
  return accepted
}

/**
 * Routes `DecideApprovalRequest` responses through the single monotonic projector (`W05`, `W12`).
 */
export const projectApprovalMutationResponse = async (
  apr: ApprovalRequestSummary,
  opts?: { readonly ephemeralRamOnly?: boolean },
): Promise<ApprovalRow | null> => {
  const effectiveEphemeral =
    opts?.ephemeralRamOnly ?? isTenantEphemeralInRam(apr.tenantId)
  const row = projectApprovalFromProto(apr, {
    ephemeralRamOnly: effectiveEphemeral,
  })
  const accepted = mergeEntityVersion(
    "approvals",
    approvalsCollection.get(row.id),
    row,
  )
  if (!accepted) {
    return null
  }
  upsertCollectionRow(approvalsCollection, accepted)
  await sealSyncRowIfDurable({
    collection: "approvals",
    tenantId: accepted.tenantId,
    entityId: accepted.id,
    ephemeralRamOnly: effectiveEphemeral,
    row: accepted,
  })
  if (activeTabSyncCoordinator) {
    activeTabSyncCoordinator.broadcastProjectedRows(
      [
        {
          collection: "approvals",
          kind: "upsert",
          tenantId: accepted.tenantId,
          entityId: accepted.id,
          ephemeralRamOnly: effectiveEphemeral,
          serializedRowJson: serializeRowWithBigInt(accepted),
        },
      ],
      [],
    )
  }
  return accepted
}

// =============================================================================
// Composite Sync Cursors, Atomic Delta Batching & Multi-Tab Coordination
// =============================================================================

const syncCursors = new Map<string, ScopeCollectionCursor>()
let activeStreamAbort: AbortController | null = null
let activeTabSyncCoordinator: MultiTabSyncCoordinator | null = null
let inFlightBootstrapPromise: Promise<BrowserRamSessionVault> | null = null
let inFlightEpochRecoveryPromise: Promise<EpochResetRecoveryResult> | null =
  null

const SUBSCRIBED_OPERATOR_COLLECTIONS: ReadonlyArray<SyncCollection> = [
  SyncCollection.WORK_ITEMS,
  SyncCollection.ALARMS,
  SyncCollection.APPROVALS,
  SyncCollection.CFS_HEALTH,
]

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
  })
  syncCursors.set(key, protoCursor)
  activeTabSyncCoordinator?.recordCursor(protoCursor)
  return true
}

const getMergedCursors = (): ReadonlyArray<ScopeCollectionCursor> => {
  const merged = new Map<string, ScopeCollectionCursor>(syncCursors)
  for (const cur of activeTabSyncCoordinator?.getCursors() ?? []) {
    const key = cursorMapKey(cur.tenantId, cur.collection)
    const existing = merged.get(key)
    if (!existing || cur.lastJetstreamSeq > existing.lastJetstreamSeq) {
      merged.set(key, cur)
    }
  }
  return Array.from(merged.values())
}

const wipeAllLocalCollections = () => {
  for (const key of Array.from(workItemsCollection.keys())) {
    workItemsCollection.delete(key)
  }
  for (const key of Array.from(alarmsCollection.keys())) {
    alarmsCollection.delete(key)
  }
  for (const key of Array.from(approvalsCollection.keys())) {
    approvalsCollection.delete(key)
  }
  for (const key of Array.from(cfsHealthCollection.keys())) {
    cfsHealthCollection.delete(key)
  }
  entityTombstones.clear()
}

/**
 * Cryptographically purges the active browser RAM AES-256-GCM key, OIDC RAM tokens,
 * TanStack DB collections, IndexedDB ciphertext envelopes, React Query caches, and
 * BroadcastChannel/storage follower tabs on HTTP `401` / `Code.Unauthenticated` or logout (`W16`).
 */
export const purgeAllSessionStateOnUnauthorizedOrLogout = async (opts?: {
  readonly broadcast?: boolean
  readonly reason?: OidcSessionPurgeReason
}): Promise<void> => {
  const reason: OidcSessionPurgeReason = opts?.reason ?? "signed_out"
  activeStreamAbort?.abort()
  activeStreamAbort = null
  if (opts?.broadcast) {
    activeTabSyncCoordinator?.broadcastSessionPurged(reason)
    emitCrossTabSessionPurgeSignal(reason)
  }
  activeTabSyncCoordinator?.stop()
  activeTabSyncCoordinator = null

  clearOidcRamSession()
  activeBearerJwt = null
  devTokenCache.clear()
  activeRamCryptoKey = null
  activeStoreEpochId = ""
  ephemeralTenantIds.clear()
  ephemeralRowKeysByTenant.clear()
  syncCursors.clear()
  wipeAllLocalCollections()
  notifyUiQueryCachePurge({ type: "all" })
  await clearAllIdbEnvelopes().catch(() => {})

  const nextStatus: BrowserSessionLifecycle =
    reason === "expired" || reason === "unauthorized"
      ? "EXPIRED"
      : "SIGNED_OUT"
  updateSessionState({
    status: nextStatus,
    oidcAuthenticated: false,
    errorMessage:
      nextStatus === "EXPIRED"
        ? "Your session expired or was revoked. Sign in again to continue."
        : null,
    vault: null,
  })
  updateSyncStatus({
    status: "LOADING",
    connectionMode: "disconnected",
    lastSyncedAtMs: null,
    errorMessage: null,
  })
}

/**
 * Rotates/deletes the caller's volatile per-subject cache-key nonce on the Control Plane
 * (`POST /auth/logout`) across all pods before shredding local RAM keys, IndexedDB
 * ciphertexts, and follower tabs.
 */
export const logoutAndShredBrowserSession = async (
  fetchImpl: typeof fetch = globalThis.fetch,
): Promise<void> => {
  const bearer = activeBearerJwt ?? getOidcRamSession()?.accessToken ?? null
  if (bearer && !isDemoModeEnabled()) {
    try {
      const ctrl = new AbortController()
      const timer = setTimeout(() => ctrl.abort(), 3_000)
      try {
        await fetchImpl(`${API_BASE_URL}/auth/logout`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${bearer}`,
          },
          signal: ctrl.signal,
        })
      } finally {
        clearTimeout(timer)
      }
    } catch {
      // Proceed to local cryptographic shred even if network is unreachable
    }
  }
  await purgeAllSessionStateOnUnauthorizedOrLogout({
    broadcast: true,
    reason: "signed_out",
  })
}

registerOidcSessionPurgeHook((reason) =>
  purgeAllSessionStateOnUnauthorizedOrLogout({
    broadcast: true,
    reason: reason ?? "expired",
  }),
)

registerOidcSessionUpdatedHook((session) => {
  activeBearerJwt = session.accessToken
  currentPersona = {
    actorId: session.subjectId,
    displayName: session.displayName,
    role: session.role,
    boundTenantId: session.boundTenantId,
  }
  updateSessionState({
    oidcAuthenticated: true,
  })
})

export const applyOidcCallbackSession = async (
  session: OidcRamTokenSet,
): Promise<ActivePersona> => {
  activeBearerJwt = session.accessToken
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

/**
 * Hydrates previously sealed durable rows and JetStream cursors from `IndexedDB`
 * (`IDBObjectStore.getAll()`) strictly partitioned by `(actorId, storeEpochId, tenantId)`.
 * Envelopes from stale epochs or unseal failures are pruned cleanly (`W13`).
 */
export const hydrateCollectionsAndCursorsFromEncryptedIdb =
  async (): Promise<void> => {
    if (!activeRamCryptoKey) {
      return
    }
    const envelopes = await readAllIdbEnvelopes()
    const keysToDelete: Array<string> = []
    for (const env of envelopes) {
      if (env.actorId !== currentPersona.actorId) {
        continue
      }
      if (env.storeEpochId !== activeStoreEpochId) {
        keysToDelete.push(env.cacheKey)
        continue
      }
      if (isTenantEphemeralInRam(env.tenantId)) {
        keysToDelete.push(env.cacheKey)
        continue
      }
      if (env.collection === "__cursor__") {
        const cur = await unsealEncryptedEnvelope<PortableCursorSnapshot>(env)
        if (!cur) {
          keysToDelete.push(env.cacheKey)
          continue
        }
        advanceCursorMonotonicInMemory(cur)
      } else if (env.collection === "work-items") {
        const row = await unsealEncryptedEnvelope<WorkItemRow>(env)
        if (!row || row.ephemeralRamOnly) {
          keysToDelete.push(env.cacheKey)
          continue
        }
        const accepted = mergeEntityVersion(
          "work-items",
          workItemsCollection.get(row.id),
          row,
        )
        if (accepted) {
          upsertCollectionRow(workItemsCollection, accepted)
        }
      } else if (env.collection === "alarms") {
        const row = await unsealEncryptedEnvelope<AlarmRow>(env)
        if (!row || row.ephemeralRamOnly) {
          keysToDelete.push(env.cacheKey)
          continue
        }
        const accepted = mergeEntityVersion(
          "alarms",
          alarmsCollection.get(row.id),
          row,
        )
        if (accepted) {
          upsertCollectionRow(alarmsCollection, accepted)
        }
      } else if (env.collection === "approvals") {
        const row = await unsealEncryptedEnvelope<ApprovalRow>(env)
        if (!row || row.ephemeralRamOnly) {
          keysToDelete.push(env.cacheKey)
          continue
        }
        const accepted = mergeEntityVersion(
          "approvals",
          approvalsCollection.get(row.id),
          row,
        )
        if (accepted) {
          upsertCollectionRow(approvalsCollection, accepted)
        }
      } else if (env.collection === "cfs-health") {
        const row = await unsealEncryptedEnvelope<CfsHealthRow>(env)
        if (!row || row.ephemeralRamOnly) {
          keysToDelete.push(env.cacheKey)
          continue
        }
        const accepted = mergeEntityVersion(
          "cfs-health",
          cfsHealthCollection.get(row.id),
          row,
        )
        if (accepted) {
          upsertCollectionRow(cfsHealthCollection, accepted)
        }
      }
    }
    if (keysToDelete.length > 0) {
      await commitEncryptedBatchAtomically({ deletes: keysToDelete }).catch(
        () => {},
      )
    }
  }

/**
 * Purges every row for an evicted tenant scope (`TOMBSTONE_SCOPE` on mid-stream
 * JIT Break-Glass expiry or revocation) across RAM collections, IndexedDB envelopes,
 * composite cursors, and UI React Query caches.
 */
export const purgeTenantScopeFromClient = async (
  tenantId: string,
): Promise<void> => {
  const keysToDelete: Array<string> = []
  for (const [id, row] of workItemsCollection.entries()) {
    if (row.tenantId === tenantId) {
      workItemsCollection.delete(id)
      keysToDelete.push(
        buildIdbCacheKey(
          currentPersona.actorId,
          activeStoreEpochId,
          tenantId,
          "work-items",
          id,
        ),
      )
    }
  }
  for (const [id, row] of alarmsCollection.entries()) {
    if (row.tenantId === tenantId) {
      alarmsCollection.delete(id)
      keysToDelete.push(
        buildIdbCacheKey(
          currentPersona.actorId,
          activeStoreEpochId,
          tenantId,
          "alarms",
          id,
        ),
      )
    }
  }
  for (const [id, row] of approvalsCollection.entries()) {
    if (row.tenantId === tenantId) {
      approvalsCollection.delete(id)
      keysToDelete.push(
        buildIdbCacheKey(
          currentPersona.actorId,
          activeStoreEpochId,
          tenantId,
          "approvals",
          id,
        ),
      )
    }
  }
  for (const [id, row] of cfsHealthCollection.entries()) {
    if (row.tenantId === tenantId) {
      cfsHealthCollection.delete(id)
      keysToDelete.push(
        buildIdbCacheKey(
          currentPersona.actorId,
          activeStoreEpochId,
          tenantId,
          "cfs-health",
          id,
        ),
      )
    }
  }
  ephemeralRowKeysByTenant.delete(tenantId)
  for (const k of Array.from(syncCursors.keys())) {
    if (k.startsWith(`${tenantId}|`)) {
      syncCursors.delete(k)
    }
  }
  activeTabSyncCoordinator?.clearCursorsForTenant(tenantId)
  const envelopes = await readAllIdbEnvelopes()
  for (const env of envelopes) {
    if (env.tenantId === tenantId) {
      keysToDelete.push(env.cacheKey)
    }
  }
  if (keysToDelete.length > 0) {
    await commitEncryptedBatchAtomically({
      deletes: Array.from(new Set(keysToDelete)),
    }).catch(() => {})
  }
  notifyUiQueryCachePurge({ type: "tenant", tenantId })
}

interface PreparedDeltaAction {
  readonly applyRam: () => void
  readonly idbPut?: EncryptedEnvelopeRecord
  readonly idbDeleteKey?: string
  readonly snapshot?: PortableRowSnapshot
  readonly tombstoneTenantId?: string
  readonly resetRequired?: boolean
}

const isBlankWorkItemStub = (wi: WorkItem): boolean =>
  wi.version === 0n &&
  wi.title.trim() === "" &&
  wi.displayKey.trim() === "" &&
  wi.lifecycleState.trim() === ""

const prepareEntityDeltaAction = async (
  d: EntityDelta,
): Promise<PreparedDeltaAction | null> => {
  if (d.ephemeralRamOnly && d.tenantId) {
    markTenantEphemeralInRam(d.tenantId)
  }
  if (d.kind === DeltaKind.HEARTBEAT || d.kind === DeltaKind.UNSPECIFIED) {
    return null
  }

  if (d.kind === DeltaKind.RESET_REQUIRED) {
    return {
      resetRequired: true,
      applyRam: () => {
        wipeAllLocalCollections()
        ephemeralTenantIds.clear()
        ephemeralRowKeysByTenant.clear()
        syncCursors.clear()
        notifyUiQueryCachePurge({ type: "all" })
      },
      snapshot: {
        collection: "work-items",
        kind: "reset_required",
        tenantId: "",
        entityId: "",
        ephemeralRamOnly: false,
      },
    }
  }

  if (d.kind === DeltaKind.TOMBSTONE_SCOPE) {
    return {
      tombstoneTenantId: d.tenantId || undefined,
      applyRam: () => {
        if (d.tenantId) {
          markTenantEphemeralInRam(d.tenantId)
        }
      },
      snapshot: {
        collection: "work-items",
        kind: "tombstone_scope",
        tenantId: d.tenantId,
        entityId: "",
        ephemeralRamOnly: true,
      },
    }
  }

  if (d.kind === DeltaKind.DELETE) {
    const colName: "work-items" | "alarms" | "approvals" | "cfs-health" =
      d.collection === SyncCollection.ALARMS
        ? "alarms"
        : d.collection === SyncCollection.APPROVALS
          ? "approvals"
          : d.collection === SyncCollection.CFS_HEALTH
            ? "cfs-health"
            : "work-items"

    // Monotonic delete check: ignore stale delete if live row already has a newer version!
    if (colName === "work-items") {
      const existing = workItemsCollection.get(d.entityId)
      if (existing && d.entityVersion > 0n && existing.version > d.entityVersion) {
        return null
      }
      if (
        existing &&
        existing.lastSeq !== undefined &&
        d.jetstreamSeq > 0n &&
        existing.lastSeq > d.jetstreamSeq
      ) {
        return null
      }
    }

    const idbDeleteKey = buildIdbCacheKey(
      currentPersona.actorId,
      activeStoreEpochId,
      d.tenantId,
      colName,
      d.entityId,
    )
    return {
      idbDeleteKey,
      applyRam: () => {
        entityTombstones.set(tombstoneKey(colName, d.entityId), {
          version: d.entityVersion,
          seq: d.jetstreamSeq,
        })
        if (colName === "work-items") {
          deleteCollectionRowIfPresent(workItemsCollection, d.entityId)
        } else if (colName === "alarms") {
          deleteCollectionRowIfPresent(alarmsCollection, d.entityId)
        } else if (colName === "approvals") {
          deleteCollectionRowIfPresent(approvalsCollection, d.entityId)
        } else {
          deleteCollectionRowIfPresent(cfsHealthCollection, d.entityId)
        }
      },
      snapshot: {
        collection: colName,
        kind: "delete",
        tenantId: d.tenantId,
        entityId: d.entityId,
        ephemeralRamOnly: d.ephemeralRamOnly,
        entityVersion: d.entityVersion.toString(),
        jetstreamSeq: d.jetstreamSeq.toString(),
      },
    }
  }

  const effectiveEphemeral =
    d.ephemeralRamOnly || isTenantEphemeralInRam(d.tenantId)

  // W05 / W12: SLA_TIMER_UPDATE merges updated timers onto existing WorkItem without wiping title/version
  if (
    d.collection === SyncCollection.WORK_ITEMS &&
    (d.envelopeKind === DeltaEnvelopeKind.SLA_TIMER_UPDATE ||
      (d.slaTimers.length > 0 && d.payload.case !== "workItem"))
  ) {
    const existing = workItemsCollection.get(d.entityId)
    if (existing) {
      if (
        d.entityVersion > 0n &&
        existing.version > d.entityVersion
      ) {
        return null
      }
      const sla = extractSlaStateFromTimers(d.slaTimers)
      const merged: WorkItemRow = {
        ...existing,
        slaRemainingSecs: sla.slaRemainingSecs,
        slaClockRunning: sla.slaClockRunning,
        slaHasTimer: sla.slaHasTimer,
        slaMetricKind: sla.slaMetricKind,
        slaTargetDurationSecs: sla.slaTargetDurationSecs,
        slaAccumulatedActiveSecs: sla.slaAccumulatedActiveSecs,
        slaLastResumedAtMs: sla.slaLastResumedAtMs,
        slaProjectedBreachAtMs: sla.slaProjectedBreachAtMs,
        slaBreached: sla.slaBreached,
        slaSnapshotAtMs: sla.slaSnapshotAtMs,
        version:
          d.entityVersion > existing.version
            ? d.entityVersion
            : existing.version,
        lastSeq:
          d.jetstreamSeq > (existing.lastSeq ?? 0n)
            ? d.jetstreamSeq
            : existing.lastSeq,
      }
      const idbPut = effectiveEphemeral
        ? undefined
        : ((await encryptEnvelopeRecord({
            collection: "work-items",
            tenantId: merged.tenantId,
            entityId: merged.id,
            payload: merged,
          })) ?? undefined)
      return {
        idbPut,
        applyRam: () => {
          upsertCollectionRow(workItemsCollection, merged)
        },
        snapshot: {
          collection: "work-items",
          kind: "upsert",
          tenantId: merged.tenantId,
          entityId: merged.id,
          ephemeralRamOnly: effectiveEphemeral,
          serializedRowJson: serializeRowWithBigInt(merged),
          entityVersion: merged.version.toString(),
          jetstreamSeq: d.jetstreamSeq.toString(),
        },
      }
    }
    // Fall through to point GetWorkItem fetch if item isn't cached yet
  }

  // W05 / W12: RECORD_POINTER (or blank v0 shell) resolves via point GetWorkItem fetch instead of storing blank v0!
  const isWorkItemPointer =
    d.collection === SyncCollection.WORK_ITEMS &&
    (d.envelopeKind === DeltaEnvelopeKind.RECORD_POINTER ||
      d.payload.case !== "workItem" ||
      (d.payload.value !== undefined && isBlankWorkItemStub(d.payload.value)))

  if (isWorkItemPointer && d.tenantId && d.entityId) {
    try {
      const fetched = await getClients().operations.getWorkItem({
        tenantId: d.tenantId,
        idOrDisplayKey: d.entityId,
      })
      if (!fetched.workItem) {
        return null
      }
      const row = projectWorkItemFromProto(fetched.workItem, {
        ephemeralRamOnly: effectiveEphemeral,
        jetstreamSeq: d.jetstreamSeq,
      })
      const accepted = mergeEntityVersion(
        "work-items",
        workItemsCollection.get(row.id),
        row,
      )
      if (!accepted) return null
      const idbPut = effectiveEphemeral
        ? undefined
        : ((await encryptEnvelopeRecord({
            collection: "work-items",
            tenantId: accepted.tenantId,
            entityId: accepted.id,
            payload: accepted,
          })) ?? undefined)
      return {
        idbPut,
        applyRam: () => {
          if (effectiveEphemeral) {
            markTenantEphemeralInRam(accepted.tenantId)
          }
          upsertCollectionRow(workItemsCollection, accepted)
        },
        snapshot: {
          collection: "work-items",
          kind: "upsert",
          tenantId: accepted.tenantId,
          entityId: accepted.id,
          ephemeralRamOnly: effectiveEphemeral,
          serializedRowJson: serializeRowWithBigInt(accepted),
          entityVersion: accepted.version.toString(),
          jetstreamSeq: d.jetstreamSeq.toString(),
        },
      }
    } catch {
      // Never store a blank v0 placeholder when pointer hydration fails
      return null
    }
  }

  // DeltaKind.UPSERT RECORD_FULL
  if (d.payload.case === "workItem" && d.payload.value) {
    const wi = d.payload.value
    if (effectiveEphemeral) {
      markTenantEphemeralInRam(wi.tenantId)
    }
    const row = projectWorkItemFromProto(wi, {
      ephemeralRamOnly: effectiveEphemeral,
      jetstreamSeq: d.jetstreamSeq,
    })
    const accepted = mergeEntityVersion(
      "work-items",
      workItemsCollection.get(row.id),
      row,
    )
    if (!accepted) {
      return null
    }
    const idbPut = effectiveEphemeral
      ? undefined
      : ((await encryptEnvelopeRecord({
          collection: "work-items",
          tenantId: accepted.tenantId,
          entityId: accepted.id,
          payload: accepted,
        })) ?? undefined)
    return {
      idbPut,
      applyRam: () => {
        upsertCollectionRow(workItemsCollection, accepted)
      },
      snapshot: {
        collection: "work-items",
        kind: "upsert",
        tenantId: accepted.tenantId,
        entityId: accepted.id,
        ephemeralRamOnly: effectiveEphemeral,
        serializedRowJson: serializeRowWithBigInt(accepted),
        entityVersion: accepted.version.toString(),
        jetstreamSeq: d.jetstreamSeq.toString(),
      },
    }
  }

  if (d.payload.case === "alarm" && d.payload.value) {
    const al = d.payload.value
    if (effectiveEphemeral) {
      markTenantEphemeralInRam(al.tenantId)
    }
    const row = projectAlarmFromProto(al, {
      ephemeralRamOnly: effectiveEphemeral,
      entityVersion: d.entityVersion > 0n ? d.entityVersion : undefined,
      jetstreamSeq: d.jetstreamSeq,
    })
    const accepted = mergeEntityVersion(
      "alarms",
      alarmsCollection.get(row.id),
      row,
    )
    if (!accepted) {
      return null
    }
    const idbPut = effectiveEphemeral
      ? undefined
      : ((await encryptEnvelopeRecord({
          collection: "alarms",
          tenantId: accepted.tenantId,
          entityId: accepted.id,
          payload: accepted,
        })) ?? undefined)
    return {
      idbPut,
      applyRam: () => {
        upsertCollectionRow(alarmsCollection, accepted)
      },
      snapshot: {
        collection: "alarms",
        kind: "upsert",
        tenantId: accepted.tenantId,
        entityId: accepted.id,
        ephemeralRamOnly: effectiveEphemeral,
        serializedRowJson: serializeRowWithBigInt(accepted),
        entityVersion: d.entityVersion.toString(),
        jetstreamSeq: d.jetstreamSeq.toString(),
      },
    }
  }

  if (d.payload.case === "approval" && d.payload.value) {
    const apr = d.payload.value
    if (effectiveEphemeral) {
      markTenantEphemeralInRam(apr.tenantId)
    }
    const row = projectApprovalFromProto(apr, {
      ephemeralRamOnly: effectiveEphemeral,
      entityVersion: d.entityVersion > 0n ? d.entityVersion : undefined,
      jetstreamSeq: d.jetstreamSeq,
    })
    const accepted = mergeEntityVersion(
      "approvals",
      approvalsCollection.get(row.id),
      row,
    )
    if (!accepted) {
      return null
    }
    const idbPut = effectiveEphemeral
      ? undefined
      : ((await encryptEnvelopeRecord({
          collection: "approvals",
          tenantId: accepted.tenantId,
          entityId: accepted.id,
          payload: accepted,
        })) ?? undefined)
    return {
      idbPut,
      applyRam: () => {
        upsertCollectionRow(approvalsCollection, accepted)
      },
      snapshot: {
        collection: "approvals",
        kind: "upsert",
        tenantId: accepted.tenantId,
        entityId: accepted.id,
        ephemeralRamOnly: effectiveEphemeral,
        serializedRowJson: serializeRowWithBigInt(accepted),
        entityVersion: d.entityVersion.toString(),
        jetstreamSeq: d.jetstreamSeq.toString(),
      },
    }
  }

  if (d.payload.case === "cfsHealth" && d.payload.value) {
    const cfs = d.payload.value
    if (effectiveEphemeral) {
      markTenantEphemeralInRam(cfs.tenantId)
    }
    const row = projectCfsHealthFromProto(cfs, {
      ephemeralRamOnly: effectiveEphemeral,
      jetstreamSeq: d.jetstreamSeq,
    })
    const accepted = mergeEntityVersion(
      "cfs-health",
      cfsHealthCollection.get(row.id),
      row,
    )
    if (!accepted) {
      return null
    }
    const idbPut = effectiveEphemeral
      ? undefined
      : ((await encryptEnvelopeRecord({
          collection: "cfs-health",
          tenantId: accepted.tenantId,
          entityId: accepted.id,
          payload: accepted,
        })) ?? undefined)
    return {
      idbPut,
      applyRam: () => {
        upsertCollectionRow(cfsHealthCollection, accepted)
      },
      snapshot: {
        collection: "cfs-health",
        kind: "upsert",
        tenantId: accepted.tenantId,
        entityId: accepted.id,
        ephemeralRamOnly: effectiveEphemeral,
        serializedRowJson: serializeRowWithBigInt(accepted),
        jetstreamSeq: d.jetstreamSeq.toString(),
      },
    }
  }

  return null
}

/**
 * W13: Commits every row upsert/delete AND updated cursor in a stream batch inside
 * ONE atomic IndexedDB transaction. If the transaction fails or aborts, NO cursors
 * advance in IndexedDB or memory!
 */
export const commitStreamBatchAtomically = async (
  chunk: StreamBatchChunk,
): Promise<AtomicStreamBatchCommitResult> => {
  const actions: Array<PreparedDeltaAction> = []
  const tombstonedTenants = new Set<string>()
  let resetRequired = false

  for (const d of chunk.deltas) {
    const action = await prepareEntityDeltaAction(d)
    if (!action) continue
    if (action.resetRequired) {
      resetRequired = true
    }
    if (action.tombstoneTenantId) {
      tombstonedTenants.add(action.tombstoneTenantId)
    }
    actions.push(action)
  }

  if (resetRequired) {
    for (const a of actions) {
      if (a.resetRequired) a.applyRam()
    }
    await clearAllIdbEnvelopes()
    return {
      projectedRows: actions
        .map((a) => a.snapshot)
        .filter((s): s is PortableRowSnapshot => Boolean(s)),
      committedCursors: [],
      resetRequired: true,
      tombstonedTenants,
    }
  }

  const puts: Array<EncryptedEnvelopeRecord> = []
  const deletes: Array<string> = []
  for (const a of actions) {
    if (a.idbPut && !tombstonedTenants.has(a.idbPut.tenantId)) {
      puts.push(a.idbPut)
    }
    if (a.idbDeleteKey) {
      deletes.push(a.idbDeleteKey)
    }
  }

  const committedCursors: Array<PortableCursorSnapshot> = []
  for (const cur of chunk.updatedCursors) {
    if (
      tombstonedTenants.has(cur.tenantId) ||
      isTenantEphemeralInRam(cur.tenantId)
    ) {
      continue
    }
    const snap: PortableCursorSnapshot = {
      tenantId: cur.tenantId,
      collection: cur.collection,
      lastJetstreamSeq: cur.lastJetstreamSeq.toString(),
    }
    const existing = syncCursors.get(cursorMapKey(cur.tenantId, cur.collection))
    if (!existing || cur.lastJetstreamSeq > existing.lastJetstreamSeq) {
      const env = await encryptEnvelopeRecord({
        collection: "__cursor__",
        tenantId: cur.tenantId,
        entityId: `${cur.tenantId}:${cur.collection}`,
        payload: snap,
      })
      if (env) {
        puts.push(env)
      }
    }
    committedCursors.push(snap)
  }

  // Single atomic IndexedDB commit of BOTH entity rows AND updated cursors!
  await commitEncryptedBatchAtomically({ puts, deletes })

  // Only AFTER IDB commit succeeds, apply RAM collections, tombstones, and advance cursors!
  for (const a of actions) {
    a.applyRam()
  }
  for (const tid of tombstonedTenants) {
    await purgeTenantScopeFromClient(tid)
  }
  for (const cur of committedCursors) {
    advanceCursorMonotonicInMemory(cur)
  }

  return {
    projectedRows: actions
      .map((a) => a.snapshot)
      .filter((s): s is PortableRowSnapshot => Boolean(s)),
    committedCursors,
    resetRequired: false,
    tombstonedTenants,
  }
}

export const applyEntityDeltaAndProject = async (
  d: EntityDelta,
): Promise<PortableRowSnapshot | null> => {
  const action = await prepareEntityDeltaAction(d)
  if (!action) return null
  if (action.resetRequired) {
    action.applyRam()
    await clearAllIdbEnvelopes()
    return action.snapshot ?? null
  }
  if (action.tombstoneTenantId) {
    action.applyRam()
    await purgeTenantScopeFromClient(action.tombstoneTenantId)
    return action.snapshot ?? null
  }
  await commitEncryptedBatchAtomically({
    puts: action.idbPut ? [action.idbPut] : [],
    deletes: action.idbDeleteKey ? [action.idbDeleteKey] : [],
  })
  action.applyRam()
  return action.snapshot ?? null
}

export const projectEntityDelta = applyEntityDeltaAndProject

/**
 * Applies a single `EntityDelta` from `SyncService.StreamDeltas` honoring
 * `UPSERT` monotonic versioning, `DELETE`, `TOMBSTONE_SCOPE`, `RESET_REQUIRED`,
 * `DeltaEnvelopeKind`, and `ephemeralRamOnly` disk-bypass rules.
 */
export const applyEntityDelta = async (d: EntityDelta): Promise<void> => {
  await applyEntityDeltaAndProject(d)
}

const applyProjectedFollowerRowToSingleton = async (
  snap: PortableRowSnapshot,
): Promise<void> => {
  if (snap.ephemeralRamOnly && snap.tenantId) {
    markTenantEphemeralInRam(snap.tenantId)
  }
  if (snap.kind === "reset_required") {
    wipeAllLocalCollections()
    ephemeralTenantIds.clear()
    ephemeralRowKeysByTenant.clear()
    syncCursors.clear()
    notifyUiQueryCachePurge({ type: "all" })
    return
  }
  if (snap.kind === "tombstone_scope") {
    if (snap.tenantId) {
      markTenantEphemeralInRam(snap.tenantId)
      await purgeTenantScopeFromClient(snap.tenantId)
    }
    return
  }
  if (snap.kind === "delete") {
    const version = snap.entityVersion ? BigInt(snap.entityVersion) : 0n
    const seq = snap.jetstreamSeq ? BigInt(snap.jetstreamSeq) : 0n
    if (snap.collection === "work-items") {
      const existing = workItemsCollection.get(snap.entityId)
      if (existing && version > 0n && existing.version > version) {
        return
      }
      entityTombstones.set(tombstoneKey("work-items", snap.entityId), {
        version,
        seq,
      })
      deleteCollectionRowIfPresent(workItemsCollection, snap.entityId)
    } else if (snap.collection === "alarms") {
      entityTombstones.set(tombstoneKey("alarms", snap.entityId), {
        version,
        seq,
      })
      deleteCollectionRowIfPresent(alarmsCollection, snap.entityId)
    } else if (snap.collection === "approvals") {
      entityTombstones.set(tombstoneKey("approvals", snap.entityId), {
        version,
        seq,
      })
      deleteCollectionRowIfPresent(approvalsCollection, snap.entityId)
    } else {
      entityTombstones.set(tombstoneKey("cfs-health", snap.entityId), {
        version,
        seq,
      })
      deleteCollectionRowIfPresent(cfsHealthCollection, snap.entityId)
    }
    return
  }
  if (!snap.serializedRowJson) return
  if (snap.collection === "work-items") {
    const row = deserializeRowWithBigInt<WorkItemRow>(snap.serializedRowJson)
    if (row.ephemeralRamOnly) {
      markTenantEphemeralInRam(row.tenantId)
    }
    const accepted = mergeEntityVersion(
      "work-items",
      workItemsCollection.get(row.id),
      row,
    )
    if (accepted) upsertCollectionRow(workItemsCollection, accepted)
  } else if (snap.collection === "alarms") {
    const row = deserializeRowWithBigInt<AlarmRow>(snap.serializedRowJson)
    if (row.ephemeralRamOnly) {
      markTenantEphemeralInRam(row.tenantId)
    }
    const accepted = mergeEntityVersion(
      "alarms",
      alarmsCollection.get(row.id),
      row,
    )
    if (accepted) upsertCollectionRow(alarmsCollection, accepted)
  } else if (snap.collection === "approvals") {
    const row = deserializeRowWithBigInt<ApprovalRow>(snap.serializedRowJson)
    if (row.ephemeralRamOnly) {
      markTenantEphemeralInRam(row.tenantId)
    }
    const accepted = mergeEntityVersion(
      "approvals",
      approvalsCollection.get(row.id),
      row,
    )
    if (accepted) upsertCollectionRow(approvalsCollection, accepted)
  } else {
    const row = deserializeRowWithBigInt<CfsHealthRow>(snap.serializedRowJson)
    if (row.ephemeralRamOnly) {
      markTenantEphemeralInRam(row.tenantId)
    }
    const accepted = mergeEntityVersion(
      "cfs-health",
      cfsHealthCollection.get(row.id),
      row,
    )
    if (accepted) upsertCollectionRow(cfsHealthCollection, accepted)
  }
}

/**
 * W03: Installs an authoritative SQL snapshot (`BootstrapSyncSnapshotResponse`)
 * paired with per-`(tenantId, collection)` watermark cursors inside ONE atomic
 * IndexedDB commit, reconciling away stale rows not present in the snapshot.
 */
export const installBootstrapSyncSnapshot = async (
  resp: BootstrapSyncSnapshotResponse,
  opts?: { readonly replaceExisting?: boolean },
): Promise<{
  readonly projectedRows: ReadonlyArray<PortableRowSnapshot>
  readonly cursors: ReadonlyArray<PortableCursorSnapshot>
  readonly itemCount: number
}> => {
  if (resp.storeEpochId && resp.storeEpochId.trim() !== "") {
    activeStoreEpochId = resp.storeEpochId.trim()
  }

  const puts: Array<EncryptedEnvelopeRecord> = []
  const projectedRows: Array<PortableRowSnapshot> = []
  const workItemRows: Array<WorkItemRow> = []
  const alarmRows: Array<AlarmRow> = []
  const approvalRows: Array<ApprovalRow> = []
  const cfsRows: Array<CfsHealthRow> = []

  const nowMs = Date.now()
  for (const wi of resp.workItems ?? []) {
    const row = projectWorkItemFromProto(wi, { nowMs })
    workItemRows.push(row)
    if (!row.ephemeralRamOnly) {
      const env = await encryptEnvelopeRecord({
        collection: "work-items",
        tenantId: row.tenantId,
        entityId: row.id,
        payload: row,
      })
      if (env) puts.push(env)
    }
    projectedRows.push({
      collection: "work-items",
      kind: "upsert",
      tenantId: row.tenantId,
      entityId: row.id,
      ephemeralRamOnly: Boolean(row.ephemeralRamOnly),
      serializedRowJson: serializeRowWithBigInt(row),
      entityVersion: row.version.toString(),
    })
  }
  for (const al of resp.alarms ?? []) {
    const row = projectAlarmFromProto(al)
    alarmRows.push(row)
    if (!row.ephemeralRamOnly) {
      const env = await encryptEnvelopeRecord({
        collection: "alarms",
        tenantId: row.tenantId,
        entityId: row.id,
        payload: row,
      })
      if (env) puts.push(env)
    }
    projectedRows.push({
      collection: "alarms",
      kind: "upsert",
      tenantId: row.tenantId,
      entityId: row.id,
      ephemeralRamOnly: Boolean(row.ephemeralRamOnly),
      serializedRowJson: serializeRowWithBigInt(row),
    })
  }
  for (const apr of resp.approvals ?? []) {
    const row = projectApprovalFromProto(apr)
    approvalRows.push(row)
    if (!row.ephemeralRamOnly) {
      const env = await encryptEnvelopeRecord({
        collection: "approvals",
        tenantId: row.tenantId,
        entityId: row.id,
        payload: row,
      })
      if (env) puts.push(env)
    }
    projectedRows.push({
      collection: "approvals",
      kind: "upsert",
      tenantId: row.tenantId,
      entityId: row.id,
      ephemeralRamOnly: Boolean(row.ephemeralRamOnly),
      serializedRowJson: serializeRowWithBigInt(row),
    })
  }
  for (const cfs of resp.cfsHealth ?? []) {
    const row = projectCfsHealthFromProto(cfs)
    cfsRows.push(row)
    if (!row.ephemeralRamOnly) {
      const env = await encryptEnvelopeRecord({
        collection: "cfs-health",
        tenantId: row.tenantId,
        entityId: row.id,
        payload: row,
      })
      if (env) puts.push(env)
    }
    projectedRows.push({
      collection: "cfs-health",
      kind: "upsert",
      tenantId: row.tenantId,
      entityId: row.id,
      ephemeralRamOnly: Boolean(row.ephemeralRamOnly),
      serializedRowJson: serializeRowWithBigInt(row),
    })
  }

  const portableCursors: Array<PortableCursorSnapshot> = []
  for (const cur of resp.cursors ?? []) {
    if (isTenantEphemeralInRam(cur.tenantId)) continue
    const snap: PortableCursorSnapshot = {
      tenantId: cur.tenantId,
      collection: cur.collection,
      lastJetstreamSeq: cur.lastJetstreamSeq.toString(),
    }
    const env = await encryptEnvelopeRecord({
      collection: "__cursor__",
      tenantId: cur.tenantId,
      entityId: `${cur.tenantId}:${cur.collection}`,
      payload: snap,
    })
    if (env) puts.push(env)
    portableCursors.push(snap)
  }

  await commitEncryptedBatchAtomically({
    clearAll: opts?.replaceExisting === true,
    puts,
  })

  if (opts?.replaceExisting) {
    wipeAllLocalCollections()
    syncCursors.clear()
  }
  for (const row of workItemRows) {
    const accepted = mergeEntityVersion(
      "work-items",
      workItemsCollection.get(row.id),
      row,
    )
    if (accepted) upsertCollectionRow(workItemsCollection, accepted)
  }
  for (const row of alarmRows) {
    const accepted = mergeEntityVersion(
      "alarms",
      alarmsCollection.get(row.id),
      row,
    )
    if (accepted) upsertCollectionRow(alarmsCollection, accepted)
  }
  for (const row of approvalRows) {
    const accepted = mergeEntityVersion(
      "approvals",
      approvalsCollection.get(row.id),
      row,
    )
    if (accepted) upsertCollectionRow(approvalsCollection, accepted)
  }
  for (const row of cfsRows) {
    const accepted = mergeEntityVersion(
      "cfs-health",
      cfsHealthCollection.get(row.id),
      row,
    )
    if (accepted) upsertCollectionRow(cfsHealthCollection, accepted)
  }
  for (const cur of portableCursors) {
    advanceCursorMonotonicInMemory(cur)
  }

  return {
    projectedRows,
    cursors: portableCursors,
    itemCount: workItemRows.length + alarmRows.length + approvalRows.length,
  }
}

const fetchAndImportBrowserSessionKey = async (): Promise<{
  readonly storeEpochId: string
}> => {
  const authCfg = getControlPlaneAuthConfig()
  const keyRes = await runWithResilientRpc(
    "SyncService.IssueBrowserCacheSessionKey",
    (c, signal) =>
      c.sync.issueBrowserCacheSessionKey(
        {
          browserDeviceFingerprint: `openmsp-web-v101-${authCfg.profile}`,
        },
        { signal },
      ),
  )

  activeStoreEpochId = keyRes.storeEpochId

  if (
    typeof globalThis.crypto?.subtle !== "undefined" &&
    keyRes.aes256GcmKeyMaterial.byteLength === 32
  ) {
    const keyBytes = new Uint8Array(keyRes.aes256GcmKeyMaterial)
    activeRamCryptoKey = await globalThis.crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: "AES-GCM" },
      false,
      ["encrypt", "decrypt"],
    )
    keyBytes.fill(0)
  }
  return { storeEpochId: keyRes.storeEpochId }
}

const fetchAuthoritativeBootstrapSnapshot = async (
  signal?: AbortSignal,
): Promise<{
  readonly supported: boolean
  readonly projectedRows: ReadonlyArray<PortableRowSnapshot>
  readonly cursors: ReadonlyArray<PortableCursorSnapshot>
  readonly itemCount: number
}> => {
  try {
    const snap = await runWithResilientRpc(
      "SyncService.BootstrapSyncSnapshot",
      (c, rpcSignal) =>
        c.sync.bootstrapSyncSnapshot(
          {
            tenantIds: currentPersona.boundTenantId
              ? [currentPersona.boundTenantId]
              : [],
            subscribedCollections: [...SUBSCRIBED_OPERATOR_COLLECTIONS],
            expectedStoreEpochId: activeStoreEpochId,
          },
          { signal: rpcSignal },
        ),
      signal ? { signal } : undefined,
    )
    const hasAuthoritativePayload =
      Boolean(snap.storeEpochId) ||
      (snap.cursors?.length ?? 0) > 0 ||
      (snap.workItems?.length ?? 0) > 0 ||
      (snap.alarms?.length ?? 0) > 0 ||
      (snap.approvals?.length ?? 0) > 0
    const installed = await installBootstrapSyncSnapshot(snap, {
      replaceExisting: hasAuthoritativePayload,
    })
    return {
      supported: true,
      ...installed,
    }
  } catch (err) {
    const code =
      err instanceof ConnectError
        ? err.code
        : typeof (err as { code?: unknown })?.code === "number"
          ? ((err as { code: number }).code as Code)
          : null
    if (code === Code.Unimplemented) {
      return {
        supported: false,
        projectedRows: [],
        cursors: [],
        itemCount: 0,
      }
    }
    throw err
  }
}

/**
 * W04: Handles `DELTA_KIND_RESET_REQUIRED` or `store_epoch_id` mismatch:
 * wipes stale epoch cache, fetches a NEW `IssueBrowserCacheSessionKey` (updating
 * `activeStoreEpochId` + RAM AES key), installs a fresh `BootstrapSyncSnapshot`,
 * and returns the new epoch/rows/cursors for leader & follower convergence.
 */
export const handleSyncResetAndRebootstrap = async (
  observedStoreEpochId?: string,
): Promise<EpochResetRecoveryResult> => {
  if (inFlightEpochRecoveryPromise !== null) {
    return inFlightEpochRecoveryPromise
  }
  const run = async (): Promise<EpochResetRecoveryResult> => {
    activeStreamAbort?.abort()
    activeStreamAbort = null

    const previousEpoch = activeStoreEpochId
    wipeAllLocalCollections()
    ephemeralTenantIds.clear()
    ephemeralRowKeysByTenant.clear()
    syncCursors.clear()
    notifyUiQueryCachePurge({ type: "all" })

    const keyInfo = await fetchAndImportBrowserSessionKey()
    // If key endpoint returned a fresh epoch use it; otherwise if server observed a newer
    // epoch in consistency metadata and key endpoint returned the old one, adopt observed epoch.
    if (
      observedStoreEpochId &&
      observedStoreEpochId !== previousEpoch &&
      keyInfo.storeEpochId === previousEpoch
    ) {
      activeStoreEpochId = observedStoreEpochId
    }

    await clearAllIdbEnvelopes().catch(() => {})

    const snap = await fetchAuthoritativeBootstrapSnapshot()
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
          storeEpochId: activeStoreEpochId,
          cryptoKeyPresent: activeRamCryptoKey !== null,
          encryptedSnapshotsCount: inMemoryEncryptedEnvelopeMirror.size,
        },
      })
    }

    return {
      storeEpochId: activeStoreEpochId,
      rows: snap.projectedRows,
      cursors: snap.cursors,
    }
  }

  const p = run().finally(() => {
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
    channelFactory: opts?.channelFactory,
    acquireLock: opts?.acquireLock,
    adapter: {
      getActorId: () => currentPersona.actorId,
      getStoreEpochId: () => activeStoreEpochId,
      isEphemeralTenant: (tenantId) => isTenantEphemeralInRam(tenantId),
      applyDeltaAndProjectRow: async (d) => applyEntityDeltaAndProject(d),
      applyProjectedFollowerRow: applyProjectedFollowerRowToSingleton,
      sealDurableCursor: sealDurableCursorIfEligible,
      loadSealedDurableCursors,
      commitStreamBatch: commitStreamBatchAtomically,
      onEpochOrResetRequired: (observedEpoch) =>
        handleSyncResetAndRebootstrap(observedEpoch),
      onRemoteEpochReset: async (msg) => {
        wipeAllLocalCollections()
        ephemeralTenantIds.clear()
        ephemeralRowKeysByTenant.clear()
        syncCursors.clear()
        await fetchAndImportBrowserSessionKey().catch(() => {})
        if (msg.storeEpochId) {
          activeStoreEpochId = msg.storeEpochId
        }
        for (const row of msg.rows) {
          await applyProjectedFollowerRowToSingleton(row)
        }
        for (const cur of msg.cursors) {
          advanceCursorMonotonicInMemory(cur)
        }
        notifyUiQueryCachePurge({ type: "all" })
      },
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
            expectedStoreEpochId: activeStoreEpochId,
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
 * upserting live records monotonically AND removing vanished items (`W15`).
 */
export const reconcileRequesterWorkItems = async (
  tenantId?: string,
  signal?: AbortSignal,
): Promise<ReadonlyArray<WorkItemRow>> => {
  const targetTenants = tenantId
    ? [tenantId]
    : currentPersona.boundTenantId
      ? [currentPersona.boundTenantId]
      : []

  const listed = await runWithResilientRpc(
    "OperationsService.ListWorkItems",
    (c, rpcSignal) =>
      c.operations.listWorkItems(
        {
          tenantIds: targetTenants,
        },
        { signal: rpcSignal },
      ),
    signal ? { signal } : undefined,
  )

  const returnedIds = new Set<string>()
  const puts: Array<EncryptedEnvelopeRecord> = []
  const deletes: Array<string> = []
  const projected: Array<WorkItemRow> = []
  const nowMs = Date.now()

  for (const wi of listed.items) {
    returnedIds.add(wi.id)
    const row = projectWorkItemFromProto(wi, { nowMs, ephemeralRamOnly: false })
    projected.push(row)
    const env = await encryptEnvelopeRecord({
      collection: "work-items",
      tenantId: row.tenantId,
      entityId: row.id,
      payload: row,
    })
    if (env) puts.push(env)
  }

  // Reconcile vanished items for the queried tenant scope(s)!
  const vanishedIds: Array<string> = []
  for (const [id, existing] of workItemsCollection.entries()) {
    const inQueriedScope =
      targetTenants.length === 0 || targetTenants.includes(existing.tenantId)
    if (inQueriedScope && !returnedIds.has(id)) {
      vanishedIds.push(id)
      deletes.push(
        buildIdbCacheKey(
          currentPersona.actorId,
          activeStoreEpochId,
          existing.tenantId,
          "work-items",
          id,
        ),
      )
    }
  }

  await commitEncryptedBatchAtomically({ puts, deletes })

  for (const id of vanishedIds) {
    deleteCollectionRowIfPresent(workItemsCollection, id)
  }
  for (const row of projected) {
    const accepted = mergeEntityVersion(
      "work-items",
      workItemsCollection.get(row.id),
      row,
    )
    if (accepted) {
      upsertCollectionRow(workItemsCollection, accepted)
    }
  }

  updateSyncStatus({
    status: isDemoModeEnabled()
      ? "DEMO"
      : projected.length > 0
        ? "LIVE"
        : "VERIFIED_EMPTY",
    connectionMode: isDemoModeEnabled() ? "embedded-demo" : "live-connectrpc",
    lastSyncedAtMs: Date.now(),
    errorMessage: null,
  })
  return projected
}

/**
 * Switches the active actor persona, cancelling in-flight streams, purging
 * cross-persona TanStack DB collections, IndexedDB envelopes, React Query caches,
 * and cursors, minting a signed dev JWT (in `k3d-dev`), and re-synchronizing deltas.
 */
export const switchActivePersonaAndPurgeCaches = async (
  next: ActivePersona,
): Promise<void> => {
  activeStreamAbort?.abort()
  activeStreamAbort = null
  activeTabSyncCoordinator?.stop()
  activeTabSyncCoordinator = null

  currentPersona = next
  activeBearerJwt = null
  ephemeralTenantIds.clear()
  ephemeralRowKeysByTenant.clear()
  syncCursors.clear()
  wipeAllLocalCollections()
  notifyUiQueryCachePurge({ type: "all" })
  await clearAllIdbEnvelopes().catch(() => {})

  updateSessionState({
    persona: next,
  })

  if (isDemoModeEnabled()) {
    const mod = await ensureDemoModuleLoaded()
    await ensureDemoClientsLoaded()
    const seeded = mod.getSeededDemoCollectionsForPersona(next)
    const puts: Array<EncryptedEnvelopeRecord> = []
    for (const wi of seeded.workItems) {
      upsertCollectionRow(workItemsCollection, wi)
      const env = await encryptEnvelopeRecord({
        collection: "work-items",
        tenantId: wi.tenantId,
        entityId: wi.id,
        payload: wi,
      })
      if (env) puts.push(env)
    }
    for (const al of seeded.alarms) {
      upsertCollectionRow(alarmsCollection, al)
    }
    for (const apr of seeded.approvals) {
      upsertCollectionRow(approvalsCollection, apr)
    }
    if (puts.length > 0) {
      await commitEncryptedBatchAtomically({ puts }).catch(() => {})
    }
    updateSyncStatus({
      status: "DEMO",
      connectionMode: "embedded-demo",
      lastSyncedAtMs: Date.now(),
      errorMessage: null,
    })
    return
  }

  await ensureSignedBearerJwtForPersona(next)
  if (currentPersona.role === "compliance_auditor") {
    return
  }
  await refreshCollectionsFromStream()
  if (currentPersona.role !== "client_requester") {
    activeTabSyncCoordinator = createSingletonTabSyncCoordinator()
    for (const cur of syncCursors.values()) {
      if (!isTenantEphemeralInRam(cur.tenantId)) {
        activeTabSyncCoordinator.recordCursor(cur)
      }
    }
    activeTabSyncCoordinator.start()
  }
}

export const setActiveRpcPersona = (persona: ActivePersona) => {
  currentPersona = persona
  updateSessionState({ persona })
}

const hasAllSubscribedCollectionCursors = (): boolean => {
  if (syncCursors.size === 0) return false
  const colsPresent = new Set<SyncCollection>()
  for (const cur of syncCursors.values()) {
    if (cur.lastJetstreamSeq > 0n) {
      colsPresent.add(cur.collection)
    }
  }
  return (
    colsPresent.has(SyncCollection.WORK_ITEMS) &&
    colsPresent.has(SyncCollection.ALARMS) &&
    colsPresent.has(SyncCollection.APPROVALS)
  )
}

const runBootstrapSyncEngineOnce = async (): Promise<BrowserRamSessionVault> => {
  updateSyncStatus({
    status: "LOADING",
    errorMessage: null,
  })
  updateSessionState({
    status: "PENDING",
    errorMessage: null,
  })

  if (isDemoModeEnabled() && !customTestClients) {
    devAuthEnabled = true
    await ensureDemoClientsLoaded()
    const keyInfo = await fetchAndImportBrowserSessionKey()
    await hydrateCollectionsAndCursorsFromEncryptedIdb()
    if (workItemsCollection.size === 0) {
      await fetchAuthoritativeBootstrapSnapshot()
    }
    const vault: BrowserRamSessionVault = {
      storeEpochId: keyInfo.storeEpochId,
      cryptoKeyPresent: activeRamCryptoKey !== null,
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
    const probe = await probeControlPlaneAuthConfig()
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
        oidcAuthenticated: false,
        errorMessage: msg,
        vault: null,
      })
      throw new Error(msg)
    }
  } else {
    devAuthEnabled = true
  }

  const oidcSession = getOidcRamSession()
  if (!devAuthEnabled && !oidcSession && !activeBearerJwt) {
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
      oidcAuthenticated: Boolean(oidcSession || activeBearerJwt),
    }
    updateSyncStatus({
      status: "VERIFIED_EMPTY",
      connectionMode: "live-connectrpc",
      lastSyncedAtMs: Date.now(),
      errorMessage: null,
    })
    updateSessionState({
      status: "AUTHENTICATED",
      oidcAuthenticated: Boolean(oidcSession || activeBearerJwt),
      errorMessage: null,
      vault: auditorVault,
    })
    return auditorVault
  }

  try {
    const keyInfo = await fetchAndImportBrowserSessionKey()
    await hydrateCollectionsAndCursorsFromEncryptedIdb()

    if (currentPersona.role === "client_requester") {
      await reconcileRequesterWorkItems()
    } else {
      // W03 & W12: Bootstrap cold starts or missing-collection cursors via authoritative
      // SQL BootstrapSyncSnapshot BEFORE starting live StreamDeltas from the returned watermark.
      if (!hasAllSubscribedCollectionCursors()) {
        await fetchAuthoritativeBootstrapSnapshot()
      }

      activeTabSyncCoordinator?.stop()
      activeTabSyncCoordinator = createSingletonTabSyncCoordinator()
      for (const cur of syncCursors.values()) {
        if (!isTenantEphemeralInRam(cur.tenantId)) {
          activeTabSyncCoordinator.recordCursor(cur)
        }
      }
      activeTabSyncCoordinator.start()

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
      storeEpochId: keyInfo.storeEpochId,
      cryptoKeyPresent: activeRamCryptoKey !== null,
      connectionMode: "live-connectrpc",
      devAuthEnabled,
      encryptedSnapshotsCount: inMemoryEncryptedEnvelopeMirror.size,
      oidcAuthenticated: Boolean(oidcSession || activeBearerJwt),
    }
    updateSessionState({
      status: "AUTHENTICATED",
      oidcAuthenticated: Boolean(oidcSession || activeBearerJwt),
      errorMessage: null,
      vault,
    })
    return vault
  } catch (err) {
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
  const p = runBootstrapSyncEngineOnce().finally(() => {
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
  if (isDemoModeEnabled() && !customTestClients) {
    await ensureDemoClientsLoaded()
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
    if (!hasAllSubscribedCollectionCursors()) {
      await fetchAuthoritativeBootstrapSnapshot(controller.signal)
      if (controller.signal.aborted) return
    }

    const stream = getClients().sync.streamDeltas(
      {
        expectedStoreEpochId: activeStoreEpochId,
        cursors: [...getMergedCursors()],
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
        activeStoreEpochId !== "" &&
        observedEpoch !== activeStoreEpochId
      const hasReset = chunk.deltas.some(
        (d) => d.kind === DeltaKind.RESET_REQUIRED,
      )
      if (hasReset || epochMismatch) {
        controller.abort()
        await handleSyncResetAndRebootstrap(observedEpoch || undefined)
        return
      }
      const committed = await commitStreamBatchAtomically(chunk)
      if (
        activeTabSyncCoordinator &&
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
      await handleSyncResetAndRebootstrap()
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
