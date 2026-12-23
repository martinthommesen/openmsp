import { create } from "@bufbuild/protobuf"
import { Code, ConnectError, createRouterTransport } from "@connectrpc/connect"
import { createConnectTransport } from "@connectrpc/connect-web"
import {
  AlarmAckState,
  AlarmLifecycleState,
  AssertionKind,
  type Attachment,
  AuditService,
  AutonomyTier,
  type Blueprint,
  BlueprintKind,
  BlueprintStatus,
  type BusinessCalendar,
  callRpc,
  CatalogService,
  type ConnectorBinding,
  ConnectorService,
  DeltaKind,
  DEMO_IDS,
  type EntityAlias,
  type EntityDelta,
  type EscalationPolicy,
  EventHubService,
  FreshnessPolicy,
  type HubSubscription,
  type IncidentPage,
  IntelligenceService,
  JitApprovalMode,
  JitGrantState,
  type KnowledgeEntry,
  type MaintenanceWindow,
  makeClientsFromTransport,
  type MerkleAnchorView,
  newUuidV7,
  type OnCallOverride,
  type OnCallSchedule,
  type OpenMspClients,
  OperationsService,
  OrderItemAction,
  type PartyRole,
  PartyService,
  PolicyOutcome,
  type ScimGroupRoleMapping,
  type ScimToken,
  type ScopeCollectionCursor,
  ScopeCollectionCursorSchema,
  SeverityLevel,
  SidEntityLayer,
  type SlaPolicy,
  SyncCollection,
  SyncService,
  type Team,
  type TenantBlueprintOverride,
  TenantStatus,
  type TenantUsageStatement,
  TopologyService,
  TracePhase,
  VisibilityTier,
  type WebhookDeliveryRecord,
  WorkItemKind,
} from "@openmsp/rpc-contracts"
import {
  createCollection,
  DbClient,
  localOnlyCollectionOptions,
} from "@tanstack/react-db"
import { Effect, Schema } from "effect"

import {
  type BroadcastChannelLike,
  MultiTabSyncCoordinator,
  type PortableCursorSnapshot,
  type PortableRowSnapshot,
  type WebLockAcquireFn,
} from "./leader_sync"
import {
  clearOidcRamSession,
  type ControlPlaneAuthConfig,
  ControlPlaneAuthConfigSchema,
  extractPersonaClaimsFromJwt,
  getControlPlaneAuthConfig,
  getOidcRamSession,
  getValidOidcRamAccessToken,
  normalizePersonaRoleString,
  type OidcPersonaRole,
  type OidcRamTokenSet,
  registerOidcSessionPurgeHook,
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
  readonly orderItemCount: number
  readonly version: bigint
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
  readonly ephemeralRamOnly?: boolean
}

export const openMspDbClient = new DbClient()

const SEEDED_WORK_ITEMS: Array<WorkItemRow> = [
  {
    id: DEMO_IDS.workItemFjordBank1042,
    displayKey: "FB-INC-1042",
    tenantId: DEMO_IDS.tenantFjordBank,
    kind: WorkItemKind.TROUBLE_TICKET,
    title: "Checkout API HTTP 5xx Surge (38.4%) - PG Connection Pool Exhausted",
    descriptionMd:
      "Prometheus alert `HighErrorRate5xx` fired in **prod-payments** 7m after ArgoCD sync `a81f2c9` raised per-pod pool size from 25 to 60 across 6 replicas (360 > 200 `max_connections`).",
    lifecycleState: "IN_PROGRESS",
    severity: SeverityLevel.CRITICAL,
    priority: 1,
    visibility: VisibilityTier.PUBLIC_REQUESTER,
    assignedTeamId: DEMO_IDS.teamSrePayments,
    primaryResourceUri: "sid:resource:k8s:deploy/checkout-api",
    impactedCfsUris: ["sid:cfs:fjordbank:instant-payments"],
    slaRemainingSecs: 1410,
    slaClockRunning: true,
    orderItemCount: 0,
    version: 2n,
  },
  {
    id: DEMO_IDS.workItemOsloOrder2018,
    displayKey: "OL-ORD-2018",
    tenantId: DEMO_IDS.tenantOsloLogistics,
    kind: WorkItemKind.SERVICE_ORDER,
    title: "Provision Staging Namespace & Telemetry Role for Route-Optimizer v3",
    descriptionMd:
      "Multi-item Service Order submitted from Oslo Logistics Portal; eligible for **Tier 2 Catalog Autopilot**.",
    lifecycleState: "IN_PROGRESS",
    severity: SeverityLevel.MINOR,
    priority: 3,
    visibility: VisibilityTier.PUBLIC_REQUESTER,
    assignedTeamId: DEMO_IDS.teamPlatformK8s,
    primaryResourceUri: "sid:resource:k8s:ns/staging-dispatch",
    impactedCfsUris: ["sid:cfs:oslologistics:fleet-routing"],
    slaRemainingSecs: 6120,
    slaClockRunning: true,
    orderItemCount: 2,
    version: 1n,
  },
  {
    id: DEMO_IDS.workItemBergen3009,
    displayKey: "BE-INC-3009",
    tenantId: DEMO_IDS.tenantBergenEnergy,
    kind: WorkItemKind.TROUBLE_TICKET,
    title: "Staging SCADA Telemetry Buffer Consumer Lag > 15s",
    descriptionMd:
      "**Tier 3 Autonomous** remediation scaled consumer partition workers within sliding hourly blast budget (1/6 units used).",
    lifecycleState: "RESOLVED",
    severity: SeverityLevel.WARNING,
    priority: 3,
    visibility: VisibilityTier.TENANT_INTERNAL,
    assignedTeamId: "",
    primaryResourceUri: "sid:resource:k8s:deploy/telemetry-buffer",
    impactedCfsUris: ["sid:cfs:bergenenergy:scada-telemetry"],
    slaRemainingSecs: 3506,
    slaClockRunning: false,
    orderItemCount: 0,
    version: 2n,
  },
]

const SEEDED_ND_SOVEREIGN_WORK_ITEM: WorkItemRow = {
  id: DEMO_IDS.workItemNordicSec881,
  displayKey: "ND-SEC-881",
  tenantId: DEMO_IDS.tenantNordicDefense,
  kind: WorkItemKind.TROUBLE_TICKET,
  title: "Sovereign Airgap Diode Integrity Alert on HSM Boundary",
  descriptionMd:
    "Unidirectional optical diode reported frame parity drift on `sid:resource:hsm:nd-airgap-diode-1`. Requires ticket-verified JIT Break-Glass elevation.",
  lifecycleState: "IN_PROGRESS",
  severity: SeverityLevel.CRITICAL,
  priority: 1,
  visibility: VisibilityTier.TENANT_INTERNAL,
  assignedTeamId: DEMO_IDS.teamSreSovereign,
  primaryResourceUri: "sid:resource:hsm:nd-airgap-diode-1",
  impactedCfsUris: ["sid:cfs:nordicdefense:secure-comms"],
  slaRemainingSecs: 900,
  slaClockRunning: true,
  orderItemCount: 0,
  version: 1n,
  ephemeralRamOnly: true,
}

const SEEDED_ALARMS: Array<AlarmRow> = [
  {
    id: DEMO_IDS.alarm9001,
    tenantId: DEMO_IDS.tenantFjordBank,
    alarmType: "QualityOfServiceAlarm",
    severity: SeverityLevel.CRITICAL,
    state: AlarmLifecycleState.RAISED,
    ackState: AlarmAckState.ACKNOWLEDGED,
    probableCause: "ConnectionPoolExhausted",
    specificProblem:
      "HTTP 5xx error ratio 38.4% on deploy/checkout-api (threshold 2.0%)",
    affectedResourceUri: "sid:resource:k8s:deploy/checkout-api",
    workItemId: DEMO_IDS.workItemFjordBank1042,
  },
  {
    id: DEMO_IDS.alarm9002,
    tenantId: DEMO_IDS.tenantFjordBank,
    alarmType: "ProcessingErrorAlarm",
    severity: SeverityLevel.MAJOR,
    state: AlarmLifecycleState.RAISED,
    ackState: AlarmAckState.UNACKNOWLEDGED,
    probableCause: "UpstreamDependencyFailure",
    specificProblem:
      "Vipps & SEPA Instant Checkout fast-burn SLO budget > 14.4x",
    affectedResourceUri: "sid:rfs:fjordbank:payment-gateway",
    workItemId: DEMO_IDS.workItemFjordBank1042,
  },
]

const INITIAL_PAYLOAD =
  '{"application":"payments-checkout","target_sid_uri":"sid:resource:k8s:deploy/checkout-api","target_revision":"7f3d901","expected_current_revision":"a81f2c9"}'

const SEEDED_APPROVALS: Array<ApprovalRow> = [
  {
    id: DEMO_IDS.approvalApr501,
    tenantId: DEMO_IDS.tenantFjordBank,
    workItemId: DEMO_IDS.workItemFjordBank1042,
    agentExecutionId: DEMO_IDS.agentExec701,
    mcpToolName: "argocd.rollbackToRevision",
    currentPayloadJson: INITIAL_PAYLOAD,
    currentPayloadJcsSha256:
      "6c4c07e939a00676c19f911880a29e37881ef0b04e67969e32f02b922d97e4ab",
    requireClientProdCosign: true,
    decisionCount: 0,
    status: "PENDING",
    lastModifierPseudonymId: "",
  },
]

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
// RAM-Only AES-256-GCM Session Key + Encrypted IndexedDB Sync Cache (Decision #5)
// =============================================================================

export interface BrowserRamSessionVault {
  readonly storeEpochId: string
  readonly cryptoKeyPresent: boolean
  readonly connectionMode: "live-connectrpc" | "embedded-fallback"
  readonly devAuthEnabled: boolean
  readonly encryptedSnapshotsCount: number
  readonly oidcAuthenticated?: boolean
}

export interface EncryptedEnvelopeRecord {
  readonly cacheKey: string
  readonly tenantId: string
  readonly collection: "work-items" | "alarms" | "approvals" | "__cursor__"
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
      (resolve) => {
        try {
          const tx = db.transaction(IDB_STORE_NAME, "readonly")
          const req = tx.objectStore(IDB_STORE_NAME).getAll()
          req.onsuccess = () =>
            resolve(
              Array.isArray(req.result)
                ? (req.result as Array<EncryptedEnvelopeRecord>)
                : [],
            )
          req.onerror = () => resolve([])
        } catch {
          sharedIdbPromise = null
          resolve([])
        }
      },
    )
    for (const rec of records) {
      if (rec && typeof rec.cacheKey === "string") {
        inMemoryEncryptedEnvelopeMirror.set(rec.cacheKey, rec)
      }
    }
  }
  return Array.from(inMemoryEncryptedEnvelopeMirror.values())
}

const putIdbEnvelope = async (env: EncryptedEnvelopeRecord): Promise<void> => {
  inMemoryEncryptedEnvelopeMirror.set(env.cacheKey, env)
  const db = await openEncryptedIdb()
  if (!db) return
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE_NAME, "readwrite")
      tx.objectStore(IDB_STORE_NAME).put(env)
      tx.oncomplete = () => resolve()
      tx.onerror = () => resolve()
    } catch {
      sharedIdbPromise = null
      resolve()
    }
  })
}

const deleteIdbEnvelope = async (cacheKey: string): Promise<void> => {
  inMemoryEncryptedEnvelopeMirror.delete(cacheKey)
  const db = await openEncryptedIdb()
  if (!db) return
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE_NAME, "readwrite")
      tx.objectStore(IDB_STORE_NAME).delete(cacheKey)
      tx.oncomplete = () => resolve()
      tx.onerror = () => resolve()
    } catch {
      sharedIdbPromise = null
      resolve()
    }
  })
}

const clearAllIdbEnvelopes = async (): Promise<void> => {
  inMemoryEncryptedEnvelopeMirror.clear()
  const db = await openEncryptedIdb()
  if (!db) return
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE_NAME, "readwrite")
      tx.objectStore(IDB_STORE_NAME).clear()
      tx.oncomplete = () => resolve()
      tx.onerror = () => resolve()
    } catch {
      sharedIdbPromise = null
      resolve()
    }
  })
}

const buildEnvelopeAad = (
  epochId: string,
  actorId: string,
  collection: string,
  entityId: string,
): Uint8Array =>
  new TextEncoder().encode(
    `openmsp.idb.v1|${epochId}|${actorId}|${collection}|${entityId}`,
  )

/**
 * Encrypts a non-ephemeral sync row with the non-extractable RAM WebCrypto
 * `AES-256-GCM` session key. Rows marked `ephemeralRamOnly === true` (JIT Break-Glass
 * / Customer Lockbox) strictly bypass disk persistence and stay in volatile JS RAM!
 */
export const sealSyncRowIfDurable = async (params: {
  readonly collection: "work-items" | "alarms" | "approvals"
  readonly tenantId: string
  readonly entityId: string
  readonly ephemeralRamOnly: boolean
  readonly row: unknown
}): Promise<void> => {
  const compositeKey = `${params.collection}:${params.entityId}`
  if (params.ephemeralRamOnly || isTenantEphemeralInRam(params.tenantId)) {
    markTenantEphemeralInRam(params.tenantId)
    const set =
      ephemeralRowKeysByTenant.get(params.tenantId) ?? new Set<string>()
    set.add(compositeKey)
    ephemeralRowKeysByTenant.set(params.tenantId, set)
    await deleteIdbEnvelope(compositeKey)
    return
  }

  if (!activeRamCryptoKey || typeof globalThis.crypto?.subtle === "undefined") {
    return
  }

  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12))
  const aad = buildEnvelopeAad(
    activeStoreEpochId,
    currentPersona.actorId,
    params.collection,
    params.entityId,
  )
  const plaintext = new TextEncoder().encode(serializeRowWithBigInt(params.row))
  const ciphertextBuf = await globalThis.crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: iv as BufferSource,
      additionalData: aad as BufferSource,
    },
    activeRamCryptoKey,
    plaintext as BufferSource,
  )

  await putIdbEnvelope({
    cacheKey: compositeKey,
    tenantId: params.tenantId,
    collection: params.collection,
    entityId: params.entityId,
    storeEpochId: activeStoreEpochId,
    actorId: currentPersona.actorId,
    ivBase64: bytesToBase64(iv),
    ciphertextBase64: bytesToBase64(new Uint8Array(ciphertextBuf)),
  })
}

export const sealDurableCursorIfEligible = async (
  cursor: PortableCursorSnapshot,
): Promise<void> => {
  if (isTenantEphemeralInRam(cursor.tenantId)) {
    return
  }
  if (!activeRamCryptoKey || typeof globalThis.crypto?.subtle === "undefined") {
    return
  }
  const entityId = `${cursor.tenantId}:${cursor.collection}`
  const cacheKey = `__cursor__:${entityId}`
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12))
  const aad = buildEnvelopeAad(
    activeStoreEpochId,
    currentPersona.actorId,
    "__cursor__",
    entityId,
  )
  const plaintext = new TextEncoder().encode(serializeRowWithBigInt(cursor))
  const ciphertextBuf = await globalThis.crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: iv as BufferSource,
      additionalData: aad as BufferSource,
    },
    activeRamCryptoKey,
    plaintext as BufferSource,
  )

  await putIdbEnvelope({
    cacheKey,
    tenantId: cursor.tenantId,
    collection: "__cursor__",
    entityId,
    storeEpochId: activeStoreEpochId,
    actorId: currentPersona.actorId,
    ivBase64: bytesToBase64(iv),
    ciphertextBase64: bytesToBase64(new Uint8Array(ciphertextBuf)),
  })
}

export const loadSealedDurableCursors = async (): Promise<
  ReadonlyArray<PortableCursorSnapshot>
> => {
  const envelopes = await readAllIdbEnvelopes()
  const out: Array<PortableCursorSnapshot> = []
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
        await deleteIdbEnvelope(env.cacheKey)
      }
    }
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
// Signed Bearer JWT / OIDC PKCE RAM Auth & Resilient ConnectRPC Client
// =============================================================================

let currentPersona: ActivePersona = PERSONA_PRESETS[0]!
let devAuthEnabled = true
let activeBearerJwt: string | null = null
const authStateListeners = new Set<() => void>()
const notifyAuthStateListeners = () => {
  for (const listener of authStateListeners) {
    listener()
  }
}
export const subscribeAuthState = (listener: () => void): (() => void) => {
  authStateListeners.add(listener)
  return () => {
    authStateListeners.delete(listener)
  }
}
const devTokenCache = new Map<
  string,
  { readonly token: string; readonly expiresAtMs: number }
>()

export const getActivePersona = (): ActivePersona => currentPersona
export const isDevAuthEnabled = (): boolean => devAuthEnabled

export const setActiveOidcBearerToken = (jwt: string | null) => {
  activeBearerJwt = jwt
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
    // Offline fallback mode handled by runWithResilientRpc
  }
  return activeBearerJwt
}

const probeControlPlaneAuthConfig = async (): Promise<boolean> => {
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
      return false
    }
    const rawJson: unknown = await res.json()
    const cfg: ControlPlaneAuthConfig = Schema.decodeUnknownSync(
      ControlPlaneAuthConfigSchema,
    )(rawJson)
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
    return true
  } catch {
    return false
  }
}

// Seeded JSON Schemas & Form Layouts for Blueprint Studio & Dynamic Client Portal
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

const makeOfflineFallbackClients = (): OpenMspClients => {
  const localJitUnlocked = new Set<string>()
  const localVotes = new Map<
    string,
    Array<{
      readonly actorId: string
      readonly role: string
      readonly approved: boolean
    }>
  >()
  const localLastModifier = new Map<string, string>()
  const localAttachments = new Map<string, Attachment>([
    [
      "23a9df4b-1b4c-5f0d-8e1a-100000000801",
      {
        $typeName: "openmsp.v1.Attachment",
        id: "23a9df4b-1b4c-5f0d-8e1a-100000000801",
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        visibility: VisibilityTier.TENANT_INTERNAL,
        uploadStatus: "verified",
        filename: "cnpg-pg-stat-activity.txt",
        contentType: "text/plain",
        byteSize: 4128n,
        sha256Digest:
          "4f91a2c3b4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f",
        uploadedByPseudonymId: DEMO_IDS.actorAstrid,
      },
    ],
  ])
  const localBlueprints: Array<Blueprint> = [
    {
      $typeName: "openmsp.v1.Blueprint",
      id: DEMO_IDS.blueprintK8sNamespace,
      providerId: DEMO_IDS.providerNordicCloud,
      ownerTenantId: "",
      key: "k8s.namespace.provision",
      majorVersion: 1,
      minorVersion: 2,
      kind: BlueprintKind.CATALOG_SPEC,
      status: BlueprintStatus.PUBLISHED,
      title: "Provision Isolated Kubernetes Namespace",
      description:
        "Creates a NetworkPolicy-isolated namespace, OpenBao ExternalSecret binding, and ArgoCD ApplicationSet target.",
      jsonSchema: K8S_NAMESPACE_JSON_SCHEMA,
      uiFormLayoutJson: K8S_NAMESPACE_FORM_LAYOUT,
      celRules: {
        $typeName: "openmsp.v1.BlueprintCelRules",
        uiVisibilityExpr: "true",
        priorityCalcExpr:
          'custom_fields.environment == "production" ? 2 : 3',
        teamRoutingExpr: '"platform-k8s"',
        transitionGuardExpr: "true",
      },
      fulfillmentWorkflowName: "FulfillK8sNamespaceWorkflow",
      maxAutonomyTier: AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
      gitopsSourceRef: "gitops://blueprints/k8s-namespace@v1.2",
      gitopsManaged: true,
      gitopsManifestSha256:
        "a81f2c94d701e3b5c9f1023489ab67cd0123456789abcdef0123456789abcdef",
    },
    {
      $typeName: "openmsp.v1.Blueprint",
      id: DEMO_IDS.blueprintJitRoleAccess,
      providerId: DEMO_IDS.providerNordicCloud,
      ownerTenantId: "",
      key: "iam.zitadel.jit-group",
      majorVersion: 1,
      minorVersion: 1,
      kind: BlueprintKind.CATALOG_SPEC,
      status: BlueprintStatus.PUBLISHED,
      title: "Time-Boxed Zitadel OIDC Role Grant",
      description:
        "Grants temporary OIDC group membership with automatic SpiceDB tuple expiry.",
      jsonSchema: JIT_ROLE_JSON_SCHEMA,
      uiFormLayoutJson: JIT_ROLE_FORM_LAYOUT,
      celRules: {
        $typeName: "openmsp.v1.BlueprintCelRules",
        uiVisibilityExpr: "true",
        priorityCalcExpr: "custom_fields.duration_hours > 8 ? 2 : 3",
        teamRoutingExpr: '"iam-security"',
        transitionGuardExpr: "true",
      },
      fulfillmentWorkflowName: "FulfillZitadelJitGroupWorkflow",
      maxAutonomyTier: AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
      gitopsSourceRef: "gitops://blueprints/iam-zitadel-jit@v1.1",
      gitopsManaged: false,
      gitopsManifestSha256: "",
    },
  ]
  const localOverrides: Array<TenantBlueprintOverride> = [
    {
      $typeName: "openmsp.v1.TenantBlueprintOverride",
      id: "23a9df4b-1b4c-5f0d-8e1a-200000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      providerId: DEMO_IDS.providerNordicCloud,
      blueprintKey: "k8s.namespace.provision",
      compatibleMajorVersion: 1,
      overrideVersion: 1,
      schemaSubtypePatchJson: JSON.stringify({
        properties: {
          cpu_quota_cores: { type: "integer", minimum: 2, maximum: 32 },
        },
      }),
      autonomyCap: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
      enabled: true,
    },
  ]
  const localCalendars: Array<BusinessCalendar> = [
    {
      $typeName: "openmsp.v1.BusinessCalendar",
      id: "23a9df4b-1b4c-5f0d-8e1a-300000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      name: "Nordic Banking 24x7 Platinum",
      ianaTimezone: "Europe/Oslo",
      weeklyWindowsJson: '{"mon_sun":"00:00-24:00"}',
      holidayIsoDates: [],
    },
    {
      $typeName: "openmsp.v1.BusinessCalendar",
      id: "23a9df4b-1b4c-5f0d-8e1a-300000000102",
      tenantId: DEMO_IDS.tenantOsloLogistics,
      name: "Oslo Business Hours (08:00-17:00 CET)",
      ianaTimezone: "Europe/Oslo",
      weeklyWindowsJson: '{"mon_fri":"08:00-17:00"}',
      holidayIsoDates: ["2026-05-17", "2026-12-25"],
    },
  ]
  const localSlaPolicies: Array<SlaPolicy> = [
    {
      $typeName: "openmsp.v1.SlaPolicy",
      id: "23a9df4b-1b4c-5f0d-8e1a-300000000201",
      tenantId: DEMO_IDS.tenantFjordBank,
      calendarId: "23a9df4b-1b4c-5f0d-8e1a-300000000101",
      name: "Platinum Instant Payments SLA",
      tierCode: "PLATINUM_24X7",
      targetRules: [
        {
          $typeName: "openmsp.v1.SlaTargetRule",
          kind: WorkItemKind.TROUBLE_TICKET,
          priority: 1,
          responseTargetSecs: 300,
          resolutionTargetSecs: 1800,
        },
      ],
      pauseOnStates: ["AWAITING_CLIENT_SIGN_OFF"],
      breachRoutingSpecJson: '{"escalate_team":"sre-payments-lead"}',
      version: 1n,
    },
  ]
  const localMaintWindows: Array<MaintenanceWindow> = [
    {
      $typeName: "openmsp.v1.MaintenanceWindow",
      id: "23a9df4b-1b4c-5f0d-8e1a-300000000301",
      tenantId: DEMO_IDS.tenantFjordBank,
      title: "Monthly CloudNativePG Minor Security Patch Window",
      windowKind: "PLANNED_UPGRADE",
      affectedSidUris: ["sid:resource:rds:payments-pg-primary"],
      icalRrule: "FREQ=MONTHLY;BYDAY=1SU;BYHOUR=2",
      createdByPseudonymId: DEMO_IDS.actorAstrid,
    },
  ]
  const localKnowledge: Array<KnowledgeEntry> = [
    {
      $typeName: "openmsp.v1.KnowledgeEntry",
      id: "23a9df4b-1b4c-5f0d-8e1a-400000000101",
      providerId: DEMO_IDS.providerNordicCloud,
      tenantId: DEMO_IDS.tenantFjordBank,
      entryKind: "RUNBOOK",
      visibility: VisibilityTier.TENANT_INTERNAL,
      title: "CloudNativePG Connection Pool Saturation Rollback Runbook",
      bodyTokenizedMarkdown:
        "Verify `pg_stat_activity` backend count against `max_connections`. When saturation correlates with an ArgoCD `DB_POOL_MAX` bump, execute `argocd.rollbackToRevision` with MSP SRE + Client Prod Owner co-sign.",
      sourceWorkItemId: DEMO_IDS.workItemFjordBank1042,
      relatedCfsUris: ["sid:cfs:fjordbank:instant-payments"],
      version: 2n,
    },
    {
      $typeName: "openmsp.v1.KnowledgeEntry",
      id: "23a9df4b-1b4c-5f0d-8e1a-400000000102",
      providerId: DEMO_IDS.providerNordicCloud,
      tenantId: DEMO_IDS.tenantOsloLogistics,
      entryKind: "FAQ",
      visibility: VisibilityTier.PUBLIC_REQUESTER,
      title: "Requesting Isolated Staging Kubernetes Namespaces & Quotas",
      bodyTokenizedMarkdown:
        "Use the `k8s.namespace.provision` catalog item to provision a NetworkPolicy-isolated namespace with default 12 CPU cores and automatic ArgoCD ApplicationSet registration.",
      sourceWorkItemId: DEMO_IDS.workItemOsloOrder2018,
      relatedCfsUris: ["sid:cfs:oslologistics:fleet-routing"],
      version: 1n,
    },
  ]
  const localAliases: Array<EntityAlias> = [
    {
      $typeName: "openmsp.v1.EntityAlias",
      aliasUri: "prom://eu-north-1/prod-payments/deploy/checkout-api",
      canonicalSidUri: "sid:resource:k8s:deploy/checkout-api",
      sourceConnector: "prometheus-alertmanager",
    },
    {
      $typeName: "openmsp.v1.EntityAlias",
      aliasUri: "argocd://fjordbank/payments-checkout",
      canonicalSidUri: "sid:resource:k8s:deploy/checkout-api",
      sourceConnector: "argocd-gitops",
    },
  ]
  const localConnectors: Array<ConnectorBinding> = [
    {
      $typeName: "openmsp.v1.ConnectorBinding",
      id: "23a9df4b-1b4c-5f0d-8e1a-500000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      connectorType: "argocd.mcp",
      name: "FjordBank Prod Payments Edge ArgoCD",
      maxSourcePrio: 90,
      executionPlane: "EDGE_MTLS",
      edgeZone: "no-oslo-vpc-prod",
      secretRefUri: "openbao://kv/tenants/fjordbank/argocd-token",
      inboundHmacRef: "openbao://transit/hmac/fjordbank-argocd",
      configPayloadJson: '{"server":"https://argocd.internal.fjordbank.no"}',
      enabled: true,
      version: 1n,
    },
    {
      $typeName: "openmsp.v1.ConnectorBinding",
      id: "23a9df4b-1b4c-5f0d-8e1a-500000000102",
      tenantId: DEMO_IDS.tenantFjordBank,
      connectorType: "prometheus.alertmanager",
      name: "FjordBank Cloud Direct Alertmanager",
      maxSourcePrio: 80,
      executionPlane: "CLOUD_DIRECT",
      edgeZone: "",
      secretRefUri: "openbao://kv/tenants/fjordbank/prom-bearer",
      inboundHmacRef: "openbao://transit/hmac/fjordbank-prom",
      configPayloadJson: '{"scrape_interval":"15s"}',
      enabled: true,
      version: 1n,
    },
  ]
  const localHubSubs: Array<HubSubscription> = [
    {
      $typeName: "openmsp.v1.HubSubscription",
      id: "23a9df4b-1b4c-5f0d-8e1a-600000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      tmfApiCode: "TMF621",
      callbackUrl: "https://siem.fjordbank.no/webhooks/tmf621",
      queryFilter: "eventType=TroubleTicketStateChangeEvent",
      active: true,
    },
  ]
  const localDeliveries: Array<WebhookDeliveryRecord> = [
    {
      $typeName: "openmsp.v1.WebhookDeliveryRecord",
      id: 101n,
      subscriptionId: "23a9df4b-1b4c-5f0d-8e1a-600000000101",
      jetstreamSeq: 18n,
      attemptCount: 1,
      status: "DELIVERED",
      lastHttpStatus: 200,
    },
    {
      $typeName: "openmsp.v1.WebhookDeliveryRecord",
      id: 102n,
      subscriptionId: "23a9df4b-1b4c-5f0d-8e1a-600000000101",
      jetstreamSeq: 19n,
      attemptCount: 5,
      status: "DEAD_LETTER",
      lastHttpStatus: 503,
    },
  ]
  const localAuditHashes = [
    "3a1f9c02e4b8d1776c9a04e2b3f1d8c7a6b5e4d3c2b1a09f8e7d6c5b4a3f2e1d",
    "7c4e8a91b2d3f405162738495a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7",
    "9f0c81b3a12e7744c0b8f391a6d2e4185566778899aabbccddeeff0011223344",
    "c1d2e3f405162738495a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a",
  ]
  const localMerkleAnchors: Array<MerkleAnchorView> = [
    {
      $typeName: "openmsp.v1.MerkleAnchorView",
      id: 1n,
      tenantId: DEMO_IDS.tenantFjordBank,
      fromSeq: 1n,
      toSeq: 4n,
      merkleRootSha256:
        "e4a8d91c72b6f03519c4e28a7b6d5f4e3c2b1a0987654321fedcba9876543210",
      openbaoTransitSig: "vault:v1:MEUCIQDfjordbankMerkleRootTransitSigBase64==",
      wormObjectUri: `s3://openmsp-audit-worm/merkle-anchors/${DEMO_IDS.tenantFjordBank}/000000000001-000000000004.jcs.json`,
      wormBundleSha256:
        "8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c",
    },
  ]
  const localTeams: Array<Team> = [
    {
      $typeName: "openmsp.v1.Team",
      id: DEMO_IDS.teamSrePayments,
      tenantId: DEMO_IDS.tenantFjordBank,
      slug: "sre-payments",
      displayName: "Payments & Core Banking SRE",
      pagingWebhook: "https://pager.fjordbank.no/cloudevents/sre-payments",
      pagingWebhookSecretRefUri: "",
    },
    {
      $typeName: "openmsp.v1.Team",
      id: "23a9df4b-1b4c-5f0d-8e1a-600000000102",
      tenantId: DEMO_IDS.tenantFjordBank,
      slug: "platform-k8s",
      displayName: "Kubernetes & Mesh Platform",
      pagingWebhook: "https://pager.fjordbank.no/cloudevents/platform-k8s",
      pagingWebhookSecretRefUri: "",
    },
    {
      $typeName: "openmsp.v1.Team",
      id: DEMO_IDS.teamPlatformK8s,
      tenantId: DEMO_IDS.tenantOsloLogistics,
      slug: "platform-k8s",
      displayName: "Oslo Platform Kubernetes Squad",
      pagingWebhook: "https://pager.oslologistics.no/cloudevents/platform-k8s",
      pagingWebhookSecretRefUri: "",
    },
  ]
  const localPartyRoles: Array<PartyRole> = [
    {
      $typeName: "openmsp.v1.PartyRole",
      id: "23a9df4b-1b4c-5f0d-8e1a-610000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      roleName: "Astrid Lindqvist (Lead SRE)",
      engagedSubjectId: DEMO_IDS.actorAstrid,
      spicedbRelation: "eligible_jit_operator",
      status: "approved",
    },
    {
      $typeName: "openmsp.v1.PartyRole",
      id: "23a9df4b-1b4c-5f0d-8e1a-610000000102",
      tenantId: DEMO_IDS.tenantFjordBank,
      roleName: "Erik Nygaard (Peer SRE)",
      engagedSubjectId: DEMO_IDS.actorErik,
      spicedbRelation: "eligible_jit_operator",
      status: "approved",
    },
    {
      $typeName: "openmsp.v1.PartyRole",
      id: "23a9df4b-1b4c-5f0d-8e1a-610000000103",
      tenantId: DEMO_IDS.tenantFjordBank,
      roleName: "Henrik Solberg (Client Prod Approver)",
      engagedSubjectId: DEMO_IDS.actorHenrik,
      spicedbRelation: "client_approver",
      status: "approved",
    },
    {
      $typeName: "openmsp.v1.PartyRole",
      id: "23a9df4b-1b4c-5f0d-8e1a-610000000201",
      tenantId: DEMO_IDS.tenantOsloLogistics,
      roleName: "Astrid Lindqvist (Lead SRE)",
      engagedSubjectId: DEMO_IDS.actorAstrid,
      spicedbRelation: "eligible_jit_operator",
      status: "approved",
    },
  ]
  const localScimTokens: Array<ScimToken> = [
    {
      $typeName: "openmsp.v1.ScimToken",
      id: "23a9df4b-1b4c-5f0d-8e1a-700000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      description: "FjordBank Entra ID SCIM 2.0 Directory Sync",
      tokenPrefix: "omsp_scim_fb01_9a4c",
      createdByPseudonymId: DEMO_IDS.actorAstrid,
    },
  ]
  const localScimMappings: Array<ScimGroupRoleMapping> = [
    {
      $typeName: "openmsp.v1.ScimGroupRoleMapping",
      id: "23a9df4b-1b4c-5f0d-8e1a-700000000201",
      tenantId: DEMO_IDS.tenantFjordBank,
      scimGroupKey: "FjordBank-Prod-Approvers",
      spicedbRelation: "client_approver",
    },
    {
      $typeName: "openmsp.v1.ScimGroupRoleMapping",
      id: "23a9df4b-1b4c-5f0d-8e1a-700000000202",
      tenantId: DEMO_IDS.tenantFjordBank,
      scimGroupKey: "FjordBank-IT-Platform",
      spicedbRelation: "client_operator",
    },
  ]
  const defaultScheduleId = "23a9df4b-1b4c-5f0d-8e1a-800000000101"
  const defaultPolicyId = "23a9df4b-1b4c-5f0d-8e1a-800000000201"
  const localOnCallSchedules: Array<OnCallSchedule> = [
    {
      $typeName: "openmsp.v1.OnCallSchedule",
      id: defaultScheduleId,
      tenantId: DEMO_IDS.tenantFjordBank,
      teamId: DEMO_IDS.teamSrePayments,
      name: "Payments SRE 24x7 Primary & Backup",
      ianaTimezone: "Europe/Oslo",
      layers: [
        {
          $typeName: "openmsp.v1.OnCallRotationLayer",
          name: "L1 Primary Rotation",
          participantPseudonymIds: [DEMO_IDS.actorAstrid, DEMO_IDS.actorErik],
          rotationIntervalHours: 168,
          handoffHourLocal: 9,
        },
        {
          $typeName: "openmsp.v1.OnCallRotationLayer",
          name: "L2 Secondary Backup",
          participantPseudonymIds: [DEMO_IDS.actorErik, DEMO_IDS.actorAstrid],
          rotationIntervalHours: 168,
          handoffHourLocal: 9,
        },
      ],
      version: 1n,
    },
  ]
  const localOnCallOverrides: Array<OnCallOverride> = []
  const localEscalationPolicies: Array<EscalationPolicy> = [
    {
      $typeName: "openmsp.v1.EscalationPolicy",
      id: defaultPolicyId,
      tenantId: DEMO_IDS.tenantFjordBank,
      teamId: DEMO_IDS.teamSrePayments,
      name: "Payments Critical P1/P2 Escalation",
      steps: [
        {
          $typeName: "openmsp.v1.EscalationStep",
          stepNumber: 1,
          delaySeconds: 0,
          targetKind: "schedule",
          targetId: defaultScheduleId,
        },
        {
          $typeName: "openmsp.v1.EscalationStep",
          stepNumber: 2,
          delaySeconds: 300,
          targetKind: "team_lead",
          targetId: DEMO_IDS.teamSrePayments,
        },
      ],
      repeatCycles: 2,
      autoTriggerMaxPriority: 2,
      triggerOnSlaWarning: true,
      version: 1n,
    },
  ]
  const localIncidentPages: Array<IncidentPage> = [
    {
      $typeName: "openmsp.v1.IncidentPage",
      id: "23a9df4b-1b4c-5f0d-8e1a-800000000301",
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: DEMO_IDS.workItemFjordBank1042,
      alarmId: DEMO_IDS.alarm9001,
      escalationPolicyId: defaultPolicyId,
      teamId: DEMO_IDS.teamSrePayments,
      status: "TRIGGERED",
      currentStep: 1,
      currentResponderPseudonymId: DEMO_IDS.actorAstrid,
      temporalWorkflowId: `wf-oncall-${DEMO_IDS.tenantFjordBank}-fb1042`,
      summary: "FB-INC-1042: Checkout API HTTP 5xx Surge (38.4%)",
      triggerReason: "priority_p1_incident",
      acknowledgedByPseudonymId: "",
      visibility: VisibilityTier.TENANT_INTERNAL,
    },
  ]
  const localUsageStatements: Array<TenantUsageStatement> = [
    {
      $typeName: "openmsp.v1.TenantUsageStatement",
      id: "23a9df4b-1b4c-5f0d-8e1a-900000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      providerId: DEMO_IDS.providerNordicCloud,
      billingPeriod: "2026-12",
      activeSubjectSeats: 18n,
      workItemsTotal: 24n,
      troubleTicketsCount: 9n,
      serviceOrdersCount: 11n,
      changesCount: 3n,
      problemsCount: 1n,
      p1P2IncidentsCount: 2n,
      slaEvaluatedCount: 22n,
      slaMetCount: 22n,
      slaBreachedCount: 0n,
      slaComplianceBasisPoints: 10000,
      slaBreachedMinutesTotal: 0n,
      agentExecutionsTotal: 31n,
      agentTier0Tier1Count: 14n,
      agentTier2Tier3AutonomousCount: 17n,
      llmPromptTokensTotal: 184200n,
      llmCompletionTokensTotal: 42650n,
      discoveredSidResourcesCount: 64n,
      jcsStatementSha256:
        "6f2a9c08e1d47b35a90c1234567890abcdef1234567890abcdef1234567890ab",
      openbaoTransitHmac:
        "vault:v1:hmac-sha256-openmsp-tmf635-fjordbank-2026-12-verified",
    },
    {
      $typeName: "openmsp.v1.TenantUsageStatement",
      id: "23a9df4b-1b4c-5f0d-8e1a-900000000102",
      tenantId: DEMO_IDS.tenantOsloLogistics,
      providerId: DEMO_IDS.providerNordicCloud,
      billingPeriod: "2026-12",
      activeSubjectSeats: 11n,
      workItemsTotal: 15n,
      troubleTicketsCount: 4n,
      serviceOrdersCount: 9n,
      changesCount: 2n,
      problemsCount: 0n,
      p1P2IncidentsCount: 1n,
      slaEvaluatedCount: 14n,
      slaMetCount: 14n,
      slaBreachedCount: 0n,
      slaComplianceBasisPoints: 10000,
      slaBreachedMinutesTotal: 0n,
      agentExecutionsTotal: 19n,
      agentTier0Tier1Count: 5n,
      agentTier2Tier3AutonomousCount: 14n,
      llmPromptTokensTotal: 96400n,
      llmCompletionTokensTotal: 21800n,
      discoveredSidResourcesCount: 38n,
      jcsStatementSha256:
        "9c1b8e74a5d320f6b81e2345678901bcdefa2345678901bcdefa2345678901bc",
      openbaoTransitHmac:
        "vault:v1:hmac-sha256-openmsp-tmf635-oslologistics-2026-12-verified",
    },
  ]
  let agentExecStatus = "AWAITING_HUMAN_QUORUM"
  const shreddedSubjects = new Set<string>()

  const transport = createRouterTransport(({ service }) => {
    service(PartyService, {
      getProvider: () => ({
        provider: {
          id: DEMO_IDS.providerNordicCloud,
          slug: "nordiccloud-msp",
          displayName: "NordicCloud Managed Operations",
          rootInfraTenantId: DEMO_IDS.tenantSharedInfra,
          oidcWebClientId: "openmsp-web",
          zitadelProjectId: "zitadel-proj-openmsp-v1",
        },
      }),
      listAuthorizedTenants: () => ({
        tenants: [
          {
            id: DEMO_IDS.tenantFjordBank,
            providerId: DEMO_IDS.providerNordicCloud,
            slug: "fjordbank-asa",
            displayName: "FjordBank ASA",
            status: TenantStatus.ACTIVE,
            defaultAutonomyTier: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
            autonomyGovernance: {
              requireClientProductionSignoff: true,
              requireJitForMsp: false,
            },
            whiteLabelConfig: {
              brandName: "FjordBank Service Hub",
              customDomain: "service.fjordbank.no",
              primaryColorHex: "#1D4ED8",
            },
          },
          {
            id: DEMO_IDS.tenantOsloLogistics,
            providerId: DEMO_IDS.providerNordicCloud,
            slug: "oslo-logistics",
            displayName: "Oslo Logistics AS",
            status: TenantStatus.ACTIVE,
            defaultAutonomyTier:
              AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
            autonomyGovernance: {
              requireClientProductionSignoff: false,
              requireJitForMsp: false,
            },
            whiteLabelConfig: {
              brandName: "Oslo Logistics IT Portal",
              customDomain: "it.oslologistics.no",
              primaryColorHex: "#0369A1",
            },
          },
          {
            id: DEMO_IDS.tenantBergenEnergy,
            providerId: DEMO_IDS.providerNordicCloud,
            slug: "bergen-energy",
            displayName: "Bergen Energy Grid",
            status: TenantStatus.ACTIVE,
            defaultAutonomyTier: AutonomyTier.AUTONOMY_TIER_3_AUTONOMOUS,
            autonomyGovernance: {
              requireClientProductionSignoff: false,
              requireJitForMsp: false,
            },
            whiteLabelConfig: {
              brandName: "Bergen Grid Operations",
              customDomain: "support.bergengrid.no",
              primaryColorHex: "#15803D",
            },
          },
          {
            id: DEMO_IDS.tenantNordicDefense,
            providerId: DEMO_IDS.providerNordicCloud,
            slug: "nordic-defense",
            displayName: "Nordic Defense Systems",
            status: TenantStatus.ACTIVE,
            defaultAutonomyTier: AutonomyTier.AUTONOMY_TIER_0_OBSERVE,
            autonomyGovernance: {
              requireClientProductionSignoff: true,
              requireJitForMsp: !localJitUnlocked.has(
                DEMO_IDS.tenantNordicDefense,
              ),
              jitApprovalMode: JitApprovalMode.SELF_SERVICE_TICKET_VERIFIED,
              maxJitDurationSecs: 3600,
            },
            whiteLabelConfig: {
              brandName: "Nordic Defense Support",
              customDomain: "portal.nordicdefense.no",
              primaryColorHex: "#334155",
            },
          },
        ].filter(
          (t) =>
            currentPersona.role === "msp_operator" ||
            !currentPersona.boundTenantId ||
            t.id === currentPersona.boundTenantId,
        ),
      }),
      requestJitElevation: (req) => {
        const ticket = req.verifiedWorkItemId.trim()
        if (
          ticket !== "ND-SEC-881" &&
          ticket !== DEMO_IDS.workItemNordicSec881
        ) {
          throw new Error(
            `Active incident verification failed: ticket "${ticket}" was not found or is resolved in ${req.tenantId}`,
          )
        }
        localJitUnlocked.add(req.tenantId)
        upsertCollectionRow(workItemsCollection, SEEDED_ND_SOVEREIGN_WORK_ITEM)
        void sealSyncRowIfDurable({
          collection: "work-items",
          tenantId: req.tenantId,
          entityId: SEEDED_ND_SOVEREIGN_WORK_ITEM.id,
          ephemeralRamOnly: true,
          row: SEEDED_ND_SOVEREIGN_WORK_ITEM,
        })
        return {
          tenantId: req.tenantId,
          state: JitGrantState.ACTIVE,
          auditSeal: { entryHash: "9f0c81b3a12e7744c0b8f391a6d2e418" },
        }
      },
      revokeJitElevation: (req) => {
        localJitUnlocked.delete(req.tenantId)
        void purgeTenantScopeFromClient(req.tenantId)
        return {
          auditSeal: { entryHash: "c41d90a8b7e6f51234098765fedcba11" },
        }
      },
      batchResolveSubjects: (req) => ({
        subjects: [
          {
            subjectPseudonymId: DEMO_IDS.actorHenrik,
            displayName: shreddedSubjects.has(DEMO_IDS.actorHenrik)
              ? "[REDACTED GDPR ART.17]"
              : "Henrik Solberg",
            email: shreddedSubjects.has(DEMO_IDS.actorHenrik)
              ? ""
              : "henrik.solberg@fjordbank.no",
            isShredded: shreddedSubjects.has(DEMO_IDS.actorHenrik),
            isExternalGuest: false,
          },
          {
            subjectPseudonymId: DEMO_IDS.actorMaja,
            displayName: shreddedSubjects.has(DEMO_IDS.actorMaja)
              ? "[REDACTED GDPR ART.17]"
              : "Maja Berg",
            email: shreddedSubjects.has(DEMO_IDS.actorMaja)
              ? ""
              : "maja.berg@oslologistics.no",
            isShredded: shreddedSubjects.has(DEMO_IDS.actorMaja),
            isExternalGuest: false,
          },
        ].filter(
          (s) =>
            (!req.lookupByEmail ||
              s.email.toLowerCase() === req.lookupByEmail.toLowerCase()) &&
            (req.subjectPseudonymIds.length === 0 ||
              req.subjectPseudonymIds.includes(s.subjectPseudonymId)),
        ),
      }),
      eraseSubjectPii: (req) => {
        shreddedSubjects.add(req.subjectPseudonymId)
        return {
          dekShredded: true,
          deferredByNis2ForensicHold: false,
          auditSeal: { entryHash: "e177a901b2c3d4e5f60718293a4b5c6d" },
        }
      },
      listTeams: (req) => ({
        teams: localTeams.filter(
          (t) => !req.tenantId || t.tenantId === req.tenantId,
        ),
      }),
      listPartyRoles: (req) => ({
        partyRoles: localPartyRoles.filter(
          (r) => !req.tenantId || r.tenantId === req.tenantId,
        ),
      }),
      upsertPartyRole: (req) => {
        const pr: PartyRole = {
          $typeName: "openmsp.v1.PartyRole",
          id: newUuidV7(),
          tenantId: req.tenantId,
          roleName: req.roleName,
          engagedSubjectId: req.engagedSubjectId,
          spicedbRelation: req.spicedbRelation,
          status: "approved",
        }
        localPartyRoles.push(pr)
        return {
          partyRole: pr,
          auditSeal: { entryHash: "9a877801e5c1a1234567890abcdef123" },
        }
      },
      revokePartyRole: (req) => {
        const found = localPartyRoles.find(
          (r) => r.id === req.partyRoleId && r.tenantId === req.tenantId,
        )
        if (found) {
          found.status = "revoked"
        }
        return {
          auditSeal: { entryHash: "8e704e9a877801234567890abcdef123" },
        }
      },
      createScimToken: (req) => {
        const id = newUuidV7()
        const secretHex = `${id.replace(/-/g, "")}9a8b7c6d5e4f3a2b`
        const plaintext = `omsp_scim_${req.tenantId}_${secretHex}`
        const created: ScimToken = {
          $typeName: "openmsp.v1.ScimToken",
          id,
          tenantId: req.tenantId,
          description: req.description,
          tokenPrefix: plaintext.slice(0, 20),
          createdByPseudonymId: currentPersona.actorId,
        }
        localScimTokens.unshift(created)
        return {
          token: created,
          plaintextBearerToken: plaintext,
          auditSeal: { entryHash: "5c1a704e901234567890abcdef123456" },
        }
      },
      listScimTokens: (req) => ({
        tokens: localScimTokens.filter(
          (t) => !req.tenantId || t.tenantId === req.tenantId,
        ),
      }),
      revokeScimToken: (req) => {
        const idx = localScimTokens.findIndex((t) => t.id === req.tokenId)
        if (idx >= 0) {
          localScimTokens.splice(idx, 1)
        }
        return {
          auditSeal: { entryHash: "8e704e5c1a1234567890abcdef123456" },
        }
      },
      upsertScimGroupRoleMapping: (req) => {
        const allowed = new Set([
          "client_admin",
          "client_operator",
          "client_approver",
          "client_requester",
          "client_lockbox_approver",
        ])
        if (!allowed.has(req.spicedbRelation)) {
          throw new ConnectError(
            `spicedb_relation "${req.spicedbRelation}" is not an assignable tenant SCIM group relation`,
            Code.InvalidArgument,
          )
        }
        const idx = localScimMappings.findIndex(
          (m) =>
            m.tenantId === req.tenantId && m.scimGroupKey === req.scimGroupKey,
        )
        const next: ScimGroupRoleMapping = {
          $typeName: "openmsp.v1.ScimGroupRoleMapping",
          id: idx >= 0 ? localScimMappings[idx]!.id : newUuidV7(),
          tenantId: req.tenantId,
          scimGroupKey: req.scimGroupKey,
          spicedbRelation: req.spicedbRelation,
        }
        if (idx >= 0) localScimMappings[idx] = next
        else localScimMappings.push(next)
        return {
          mapping: next,
          auditSeal: { entryHash: "68009801e5c1a1234567890abcdef123" },
        }
      },
      listScimGroupRoleMappings: (req) => ({
        mappings: localScimMappings.filter(
          (m) => !req.tenantId || m.tenantId === req.tenantId,
        ),
      }),
      deleteScimGroupRoleMapping: (req) => {
        const idx = localScimMappings.findIndex((m) => m.id === req.mappingId)
        if (idx >= 0) localScimMappings.splice(idx, 1)
        return {
          auditSeal: { entryHash: "de168009801e5c1a1234567890abcdef" },
        }
      },
    })

    service(TopologyService, {
      getBlastRadius: () => ({
        authorizedImpactedServices: [
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            cfsUri: "sid:cfs:fjordbank:instant-payments",
            cfsName: "Vipps & SEPA Instant Checkout",
            environment: "production",
            businessCriticality: "mission_critical",
            slaTier: "platinum",
            vipSubscriber: true,
            requireClientProdCosign: true,
            minHopDistance: 2,
          },
        ],
        redactedSummary: {
          redactedTenantCount: 0,
          redactedTotalCfsCount: 0,
        },
        subgraphNodes: [
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            sidUri: "sid:party:fjordbank-retail",
            sidLayer: SidEntityLayer.PARTY,
            subtype: "OrganizationDivision",
            displayName: "FjordBank Retail Banking (VIP)",
          },
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            sidUri: "sid:cfs:fjordbank:instant-payments",
            sidLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
            subtype: "PaymentProcessingCFS",
            displayName: "Vipps & SEPA Instant Checkout",
            requireClientProdCosign: true,
          },
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            sidUri: "sid:rfs:fjordbank:payment-gateway",
            sidLayer: SidEntityLayer.RESOURCE_FACING_SERVICE,
            subtype: "MicroserviceMeshRFS",
            displayName: "Payment Gateway RFS",
          },
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            sidUri: "sid:resource:k8s:deploy/checkout-api",
            sidLayer: SidEntityLayer.RESOURCE,
            subtype: "KubernetesDeployment",
            displayName: "deploy/checkout-api",
          },
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            sidUri: "sid:resource:rds:payments-pg-primary",
            sidLayer: SidEntityLayer.RESOURCE,
            subtype: "CloudNativePGCluster",
            displayName: "cnpg/payments-pg-primary",
          },
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            sidUri: "sid:change:argocd:sync-a81f2c9",
            sidLayer: SidEntityLayer.CHANGE_EVENT,
            subtype: "ArgoCdSync",
            displayName: "ArgoCD Sync #a81f2c9 (-7m)",
          },
        ],
        subgraphEdges: [
          {
            subjectTenantId: DEMO_IDS.tenantFjordBank,
            sourceUri: "sid:party:fjordbank-retail",
            predicate: "SUBSCRIBES_TO",
            objectTenantId: DEMO_IDS.tenantFjordBank,
            targetUri: "sid:cfs:fjordbank:instant-payments",
          },
          {
            subjectTenantId: DEMO_IDS.tenantFjordBank,
            sourceUri: "sid:cfs:fjordbank:instant-payments",
            predicate: "REALIZED_BY",
            objectTenantId: DEMO_IDS.tenantFjordBank,
            targetUri: "sid:rfs:fjordbank:payment-gateway",
          },
          {
            subjectTenantId: DEMO_IDS.tenantFjordBank,
            sourceUri: "sid:rfs:fjordbank:payment-gateway",
            predicate: "DEPENDS_ON",
            objectTenantId: DEMO_IDS.tenantFjordBank,
            targetUri: "sid:resource:k8s:deploy/checkout-api",
          },
          {
            subjectTenantId: DEMO_IDS.tenantFjordBank,
            sourceUri: "sid:resource:k8s:deploy/checkout-api",
            predicate: "DEPENDS_ON",
            objectTenantId: DEMO_IDS.tenantFjordBank,
            targetUri: "sid:resource:rds:payments-pg-primary",
          },
          {
            subjectTenantId: DEMO_IDS.tenantFjordBank,
            sourceUri: "sid:change:argocd:sync-a81f2c9",
            predicate: "MODIFIED",
            objectTenantId: DEMO_IDS.tenantFjordBank,
            targetUri: "sid:resource:k8s:deploy/checkout-api",
          },
        ],
      }),
      correlateRecentChanges: () => ({
        changes: [
          {
            changeTenantId: DEMO_IDS.tenantFjordBank,
            changeUri: "sid:change:argocd:sync-a81f2c9",
            changeKind: "ArgoCdSync",
            commitOrRunId: "a81f2c9",
            repoUrl: "https://github.com/fjordbank/payments-gitops",
            rollbackTarget: "7f3d901",
            modifiedNodeUris: ["sid:resource:k8s:deploy/checkout-api"],
            dependencyHopsFromOrigin: 0,
            authorIdentityUri: "sid:identity:github:dev-release-bot",
          },
        ],
      }),
      listNodes: (req) => ({
        nodes:
          req.tenantId === DEMO_IDS.tenantOsloLogistics
            ? [
                {
                  tenantId: DEMO_IDS.tenantOsloLogistics,
                  sidUri: "sid:cfs:oslologistics:fleet-routing",
                  sidLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
                  subtype: "LogisticsTelemetryCFS",
                  displayName: "Nordic Fleet Dispatch API",
                  freshnessPolicy: FreshnessPolicy.HUMAN_ATTESTED,
                },
              ]
            : req.tenantId === DEMO_IDS.tenantBergenEnergy
              ? [
                  {
                    tenantId: DEMO_IDS.tenantBergenEnergy,
                    sidUri: "sid:cfs:bergenenergy:scada-telemetry",
                    sidLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
                    subtype: "TelemetryIngestionCFS",
                    displayName: "Hydro Substation Telemetry Stream",
                    freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
                  },
                ]
              : [
                  {
                    tenantId: DEMO_IDS.tenantFjordBank,
                    sidUri: "sid:cfs:fjordbank:instant-payments",
                    sidLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
                    subtype: "PaymentProcessingCFS",
                    displayName: "Vipps & SEPA Instant Checkout",
                    requireClientProdCosign: true,
                    freshnessPolicy: FreshnessPolicy.HUMAN_ATTESTED,
                  },
                  ...(req.sidLayer === SidEntityLayer.UNSPECIFIED ||
                  req.sidLayer === SidEntityLayer.RESOURCE
                    ? [
                        {
                          tenantId: DEMO_IDS.tenantFjordBank,
                          sidUri: "sid:resource:k8s:deploy/checkout-api",
                          sidLayer: SidEntityLayer.RESOURCE,
                          subtype: "KubernetesDeployment",
                          displayName: "deploy/checkout-api",
                          freshnessPolicy:
                            FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
                        },
                        {
                          tenantId: DEMO_IDS.tenantFjordBank,
                          sidUri: "sid:resource:rds:payments-pg-primary",
                          sidLayer: SidEntityLayer.RESOURCE,
                          subtype: "CloudNativePGCluster",
                          displayName: "cnpg/payments-pg-primary",
                          freshnessPolicy:
                            FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
                        },
                      ]
                    : []),
                ],
      }),
      listEntityAliases: () => ({
        aliases: localAliases,
      }),
      upsertEntityAliases: (req) => {
        for (const a of req.aliases) {
          const idx = localAliases.findIndex((x) => x.aliasUri === a.aliasUri)
          const next: EntityAlias = {
            $typeName: "openmsp.v1.EntityAlias",
            aliasUri: a.aliasUri,
            canonicalSidUri: a.canonicalSidUri,
            sourceConnector: a.sourceConnector || "operator-studio",
          }
          if (idx >= 0) localAliases[idx] = next
          else localAliases.push(next)
        }
        return { upsertedCount: req.aliases.length }
      },
      ingestAssertions: (req) => ({
        acceptedCount: req.assertions.filter(
          (a) => a.assertionKind !== AssertionKind.UNSPECIFIED,
        ).length,
        latestJetstreamSeq: 42n,
      }),
    })

    service(OperationsService, {
      listWorkItems: () => ({ items: [] }),
      listTimelineEntries: (req) => ({
        entries:
          req.workItemId === DEMO_IDS.workItemFjordBank1042
            ? [
                {
                  id: "23a9df4b-1b4c-5f0d-8e1a-100000000101",
                  tenantId: DEMO_IDS.tenantFjordBank,
                  workItemId: DEMO_IDS.workItemFjordBank1042,
                  entryType: "ALARM_CORRELATED",
                  visibility: VisibilityTier.PUBLIC_REQUESTER,
                  authorPseudonymId: DEMO_IDS.actorSystem,
                  authorKind: "system",
                  bodyTokenizedMd:
                    "Correlated 2 alarms (`HighErrorRate5xx`, `VippsFastBurnSLO`) impacting **Vipps & SEPA Instant Checkout** (Platinum 24x7).",
                },
                ...(currentPersona.role === "msp_operator"
                  ? [
                      {
                        id: "23a9df4b-1b4c-5f0d-8e1a-100000000102",
                        tenantId: DEMO_IDS.tenantFjordBank,
                        workItemId: DEMO_IDS.workItemFjordBank1042,
                        entryType: "INTERNAL_SRE_NOTE",
                        visibility: VisibilityTier.MSP_INTERNAL,
                        authorPseudonymId: DEMO_IDS.actorAstrid,
                        authorKind: "msp_operator",
                        bodyTokenizedMd:
                          "**MSP internal check:** Shared EU-North Envoy Gateway is healthy at `0.01%` error rate; fault is isolated to FjordBank `cnpg/payments-pg-primary` saturation.",
                      },
                    ]
                  : []),
                ...(currentPersona.role !== "client_requester"
                  ? [
                      {
                        id: "23a9df4b-1b4c-5f0d-8e1a-100000000103",
                        tenantId: DEMO_IDS.tenantFjordBank,
                        workItemId: DEMO_IDS.workItemFjordBank1042,
                        entryType: "AGENT_PROPOSAL",
                        visibility: VisibilityTier.TENANT_INTERNAL,
                        authorPseudonymId: DEMO_IDS.actorAgent,
                        authorKind: "agent",
                        bodyTokenizedMd:
                          "**Root-cause match (0.96 confidence):** ArgoCD sync `a81f2c9` modified `deploy/checkout-api` 7m ago. Proposed `argocd.rollbackToRevision` to `7f3d901`.",
                      },
                    ]
                  : []),
              ]
            : [],
      }),
      appendTimelineEntry: (req) => ({
        entry: {
          id: newUuidV7(),
          tenantId: req.tenantId,
          workItemId: req.workItemId,
          entryType: req.entryType,
          visibility: req.visibility,
          authorPseudonymId: currentPersona.actorId,
          authorKind: currentPersona.role,
          bodyTokenizedMd: req.bodyMd,
        },
      }),
      transitionWorkItem: (req) => ({
        workItem: {
          id: req.workItemId,
          tenantId: req.tenantId,
          displayKey: "FB-INC-1042",
          lifecycleState: req.targetLifecycleState,
          title: "Checkout API HTTP 5xx Surge (38.4%)",
          priority: 1,
          severity: SeverityLevel.CRITICAL,
          kind: WorkItemKind.TROUBLE_TICKET,
          visibility: VisibilityTier.PUBLIC_REQUESTER,
        },
      }),
      createWorkItem: (req) => ({
        workItem: {
          id: newUuidV7(),
          tenantId: req.tenantId,
          displayKey: `ORD-${Math.floor(3000 + Math.random() * 900)}`,
          kind: req.kind,
          title: req.title,
          descriptionTokenizedMd: req.descriptionMd,
          lifecycleState: "OPEN",
          severity: req.severity || SeverityLevel.MINOR,
          priority: req.priority || 3,
          visibility: req.visibility || VisibilityTier.PUBLIC_REQUESTER,
          orderItems: req.orderItems.map((oi) => ({
            ...oi,
            id: newUuidV7(),
            orderAction: oi.orderAction || OrderItemAction.ADD,
            itemState: "ACKNOWLEDGED",
          })),
          version: 1n,
        },
      }),
      listAttachments: (req) => ({
        attachments: Array.from(localAttachments.values()).filter(
          (a) =>
            a.tenantId === req.tenantId &&
            a.workItemId === req.workItemId &&
            a.uploadStatus === "verified" &&
            (currentPersona.role === "msp_operator" ||
              a.visibility !== VisibilityTier.MSP_INTERNAL) &&
            (currentPersona.role !== "client_requester" ||
              a.visibility === VisibilityTier.PUBLIC_REQUESTER),
        ),
      }),
      createAttachmentUploadUrl: (req) => {
        const id = newUuidV7()
        localAttachments.set(id, {
          $typeName: "openmsp.v1.Attachment",
          id,
          tenantId: req.tenantId,
          workItemId: req.workItemId,
          visibility: req.visibility || VisibilityTier.PUBLIC_REQUESTER,
          uploadStatus: "pending_upload",
          filename: req.filename,
          contentType: req.contentType,
          byteSize: req.byteSize,
          sha256Digest: req.sha256Digest,
          uploadedByPseudonymId: currentPersona.actorId,
        })
        return {
          attachmentId: id,
          presignedPutUrl: `openmsp-offline-s3://openmsp-attachments/${req.tenantId}/${id}/${encodeURIComponent(req.filename)}`,
        }
      },
      confirmAttachmentUpload: (req) => {
        const existing = localAttachments.get(req.attachmentId)
        if (!existing) {
          throw new Error("Attachment not found")
        }
        const verified: Attachment = {
          ...existing,
          uploadStatus: "verified",
        }
        localAttachments.set(req.attachmentId, verified)
        return {
          attachment: verified,
          auditSeal: { entryHash: verified.sha256Digest.slice(0, 32) },
        }
      },
      createAttachmentDownloadUrl: (req) => {
        const existing = localAttachments.get(req.attachmentId)
        if (!existing) {
          throw new Error("Attachment not found")
        }
        return {
          attachment: existing,
          presignedGetUrl: `data:${existing.contentType};charset=utf-8,${encodeURIComponent(`OpenMSP verified attachment ${existing.filename} (SHA-256 ${existing.sha256Digest})`)}`,
        }
      },
      deleteAttachment: (req) => {
        localAttachments.delete(req.attachmentId)
        return {
          auditSeal: { entryHash: "d31e7ea77ac8901234567890abcdef12" },
        }
      },
      listOnCallSchedules: (req) => ({
        schedules: localOnCallSchedules.filter(
          (s) =>
            (!req.tenantId || s.tenantId === req.tenantId) &&
            (!req.teamId || s.teamId === req.teamId),
        ),
      }),
      upsertOnCallSchedule: (req) => {
        const id = req.scheduleId ?? newUuidV7()
        const idx = localOnCallSchedules.findIndex((s) => s.id === id)
        const next: OnCallSchedule = {
          $typeName: "openmsp.v1.OnCallSchedule",
          id,
          tenantId: req.tenantId,
          teamId: req.teamId || DEMO_IDS.teamSrePayments,
          name: req.name,
          ianaTimezone: req.ianaTimezone || "Europe/Oslo",
          layers: [...req.layers],
          version: idx >= 0 ? localOnCallSchedules[idx]!.version + 1n : 1n,
        }
        if (idx >= 0) localOnCallSchedules[idx] = next
        else localOnCallSchedules.push(next)
        return {
          schedule: next,
          auditSeal: { entryHash: "a11ce09c411000112233445566778899" },
        }
      },
      deleteOnCallSchedule: (req) => {
        const idx = localOnCallSchedules.findIndex(
          (s) => s.id === req.scheduleId,
        )
        if (idx >= 0) localOnCallSchedules.splice(idx, 1)
        return {
          auditSeal: { entryHash: "de109c411000112233445566778899aa" },
        }
      },
      listOnCallOverrides: (req) => ({
        overrides: localOnCallOverrides.filter(
          (o) =>
            (!req.tenantId || o.tenantId === req.tenantId) &&
            (!req.scheduleId || o.scheduleId === req.scheduleId),
        ),
      }),
      createOnCallOverride: (req) => {
        const ov: OnCallOverride = {
          $typeName: "openmsp.v1.OnCallOverride",
          id: newUuidV7(),
          tenantId: req.tenantId,
          scheduleId: req.scheduleId,
          responderPseudonymId: req.responderPseudonymId,
          reason: req.reason,
          startsAt: req.startsAt,
          endsAt: req.endsAt,
          createdByPseudonymId: currentPersona.actorId,
        }
        localOnCallOverrides.unshift(ov)
        return {
          override: ov,
          auditSeal: { entryHash: "07e881de09c411001122334455667788" },
        }
      },
      deleteOnCallOverride: (req) => {
        const idx = localOnCallOverrides.findIndex(
          (o) => o.id === req.overrideId,
        )
        if (idx >= 0) localOnCallOverrides.splice(idx, 1)
        return {
          auditSeal: { entryHash: "de107e881de000112233445566778899" },
        }
      },
      resolveCurrentOnCall: (req) => ({
        responders: localOnCallSchedules
          .filter(
            (s) =>
              (!req.tenantId || s.tenantId === req.tenantId) &&
              (!req.scheduleId || s.id === req.scheduleId) &&
              (!req.teamId || s.teamId === req.teamId),
          )
          .map((s) => {
            const activeOv = localOnCallOverrides.find(
              (o) => o.scheduleId === s.id,
            )
            const l1 =
              s.layers[0]?.participantPseudonymIds[0] ?? DEMO_IDS.actorAstrid
            const l2 =
              s.layers[1]?.participantPseudonymIds[0] ??
              s.layers[0]?.participantPseudonymIds[1] ??
              DEMO_IDS.actorErik
            return {
              scheduleId: s.id,
              scheduleName: s.name,
              teamId: s.teamId,
              primaryResponderPseudonymId:
                activeOv?.responderPseudonymId ?? l1,
              secondaryResponderPseudonymId: l2,
              activeOverride: Boolean(activeOv),
              activeOverrideId: activeOv?.id ?? "",
            }
          }),
      }),
      listEscalationPolicies: (req) => ({
        policies: localEscalationPolicies.filter(
          (p) =>
            (!req.tenantId || p.tenantId === req.tenantId) &&
            (!req.teamId || p.teamId === req.teamId),
        ),
      }),
      upsertEscalationPolicy: (req) => {
        const id = req.policyId ?? newUuidV7()
        const idx = localEscalationPolicies.findIndex((p) => p.id === id)
        const next: EscalationPolicy = {
          $typeName: "openmsp.v1.EscalationPolicy",
          id,
          tenantId: req.tenantId,
          teamId: req.teamId || DEMO_IDS.teamSrePayments,
          name: req.name,
          steps: [...req.steps],
          repeatCycles: req.repeatCycles,
          autoTriggerMaxPriority: req.autoTriggerMaxPriority,
          triggerOnSlaWarning: req.triggerOnSlaWarning,
          version: idx >= 0 ? localEscalationPolicies[idx]!.version + 1n : 1n,
        }
        if (idx >= 0) localEscalationPolicies[idx] = next
        else localEscalationPolicies.push(next)
        return {
          policy: next,
          auditSeal: { entryHash: "e5ca1a7e09c411001122334455667788" },
        }
      },
      deleteEscalationPolicy: (req) => {
        const idx = localEscalationPolicies.findIndex(
          (p) => p.id === req.policyId,
        )
        if (idx >= 0) localEscalationPolicies.splice(idx, 1)
        return {
          auditSeal: { entryHash: "de1e5ca1a7e000112233445566778899" },
        }
      },
      listIncidentPages: (req) => ({
        pages: localIncidentPages.filter(
          (p) =>
            (!req.tenantId || p.tenantId === req.tenantId) &&
            (!req.statusFilter || p.status === req.statusFilter),
        ),
      }),
      triggerIncidentPage: (req) => {
        const policy =
          localEscalationPolicies.find(
            (p) => p.id === req.escalationPolicyId,
          ) ?? localEscalationPolicies[0]
        const pageId = newUuidV7()
        const created: IncidentPage = {
          $typeName: "openmsp.v1.IncidentPage",
          id: pageId,
          tenantId: req.tenantId,
          workItemId: req.workItemId,
          alarmId: req.alarmId,
          escalationPolicyId: policy?.id ?? req.escalationPolicyId,
          teamId: policy?.teamId ?? DEMO_IDS.teamSrePayments,
          status: "TRIGGERED",
          currentStep: 1,
          currentResponderPseudonymId: DEMO_IDS.actorAstrid,
          temporalWorkflowId: `wf-oncall-${req.tenantId}-${pageId.slice(0, 8)}`,
          summary: req.summary,
          triggerReason: req.triggerReason || "manual_operator_page",
          acknowledgedByPseudonymId: "",
          visibility: VisibilityTier.TENANT_INTERNAL,
        }
        localIncidentPages.unshift(created)
        return {
          page: created,
          auditSeal: { entryHash: "9a6e77166e8000112233445566778899" },
        }
      },
      acknowledgeIncidentPage: (req) => {
        const idx = localIncidentPages.findIndex((p) => p.id === req.pageId)
        if (idx < 0) {
          throw new ConnectError("Incident page not found", Code.NotFound)
        }
        const prev = localIncidentPages[idx]!
        const updated: IncidentPage = {
          ...prev,
          status: req.resolve ? "RESOLVED" : "ACKNOWLEDGED",
          acknowledgedByPseudonymId: currentPersona.actorId,
        }
        localIncidentPages[idx] = updated
        return {
          page: updated,
          auditSeal: { entryHash: "ac409c4119a6e0112233445566778899" },
        }
      },
    })

    service(CatalogService, {
      listBlueprints: () => ({
        blueprints: localBlueprints,
      }),
      applyBlueprint: (req) => {
        const major = req.majorVersion || 1
        const existingIdx = localBlueprints.findIndex(
          (b) => b.key === req.key && b.majorVersion === major,
        )
        if (
          existingIdx >= 0 &&
          localBlueprints[existingIdx]!.gitopsManaged &&
          !req.gitopsManaged &&
          !req.breakGitopsLock
        ) {
          throw new ConnectError(
            `Blueprint ${req.key}@v${major} is GitOps-managed; unlock GitOps drift lock or apply via openmsp blueprint apply`,
            Code.FailedPrecondition,
          )
        }
        const created: Blueprint = {
          $typeName: "openmsp.v1.Blueprint",
          id: newUuidV7(),
          providerId: DEMO_IDS.providerNordicCloud,
          ownerTenantId: req.ownerTenantId,
          key: req.key,
          majorVersion: major,
          minorVersion: req.minorVersion || 0,
          kind: req.kind || BlueprintKind.CATALOG_SPEC,
          status: req.status || BlueprintStatus.PUBLISHED,
          title: req.title,
          description: req.description,
          jsonSchema: req.jsonSchema,
          uiFormLayoutJson: req.uiFormLayoutJson,
          celRules: req.celRules,
          fulfillmentWorkflowName: req.fulfillmentWorkflowName,
          maxAutonomyTier:
            req.maxAutonomyTier ||
            AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
          gitopsSourceRef: req.gitopsSourceRef,
          gitopsManaged: req.gitopsManaged && !req.breakGitopsLock,
          gitopsManifestSha256: req.breakGitopsLock
            ? ""
            : req.gitopsManifestSha256,
        }
        if (existingIdx >= 0) {
          localBlueprints[existingIdx] = {
            ...created,
            id: localBlueprints[existingIdx]!.id,
          }
          return {
            blueprint: localBlueprints[existingIdx],
            auditSeal: {
              action: req.breakGitopsLock
                ? "blueprint.gitops_lock_broken"
                : "blueprint.applied",
              entryHash: "b10e98197a9911002233445566778899",
            },
          }
        }
        localBlueprints.push(created)
        return {
          blueprint: created,
          auditSeal: {
            action: "blueprint.applied",
            entryHash: "b10e98197a9911002233445566778899",
          },
        }
      },
      listTenantBlueprintOverrides: (req) => ({
        overrides: localOverrides.filter((o) => o.tenantId === req.tenantId),
      }),
      applyTenantBlueprintOverride: (req) => {
        const next: TenantBlueprintOverride = {
          $typeName: "openmsp.v1.TenantBlueprintOverride",
          id: newUuidV7(),
          tenantId: req.tenantId,
          providerId: DEMO_IDS.providerNordicCloud,
          blueprintKey: req.blueprintKey,
          compatibleMajorVersion: req.compatibleMajorVersion || 1,
          overrideVersion: (req.expectedOverrideVersion ?? 0) + 1,
          schemaSubtypePatchJson: req.schemaSubtypePatchJson,
          celGuardExtensions: req.celGuardExtensions,
          autonomyCap:
            req.autonomyCap ?? AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
          enabled: req.enabled,
        }
        const idx = localOverrides.findIndex(
          (o) =>
            o.tenantId === req.tenantId &&
            o.blueprintKey === req.blueprintKey &&
            o.compatibleMajorVersion === next.compatibleMajorVersion,
        )
        if (idx >= 0) localOverrides[idx] = next
        else localOverrides.push(next)
        return { override: next }
      },
      resolveEffectiveCatalog: (req) => ({
        effectiveCatalogSpecs: localBlueprints
          .filter((b) => b.kind === BlueprintKind.CATALOG_SPEC)
          .map((bp) => {
            const ov = localOverrides.find(
              (o) =>
                o.enabled &&
                o.tenantId === req.tenantId &&
                o.blueprintKey === bp.key &&
                o.compatibleMajorVersion === bp.majorVersion,
            )
            if (!ov || !ov.schemaSubtypePatchJson) {
              return bp
            }
            try {
              const baseObj = JSON.parse(bp.jsonSchema) as {
                properties?: Record<string, Record<string, unknown>>
                required?: Array<string>
              }
              const patchObj = JSON.parse(ov.schemaSubtypePatchJson) as {
                properties?: Record<string, Record<string, unknown>>
                required?: Array<string>
              }
              const mergedProps = { ...(baseObj.properties ?? {}) }
              for (const [k, v] of Object.entries(patchObj.properties ?? {})) {
                mergedProps[k] = { ...(mergedProps[k] ?? {}), ...v }
              }
              const mergedReq = Array.from(
                new Set([
                  ...(baseObj.required ?? []),
                  ...(patchObj.required ?? []),
                ]),
              )
              return {
                ...bp,
                jsonSchema: JSON.stringify({
                  ...baseObj,
                  properties: mergedProps,
                  required: mergedReq,
                }),
                maxAutonomyTier: ov.autonomyCap || bp.maxAutonomyTier,
              }
            } catch {
              return bp
            }
          }),
      }),
      listBusinessCalendars: (req) => ({
        calendars: localCalendars.filter(
          (c) => !req.tenantId || c.tenantId === req.tenantId,
        ),
      }),
      upsertBusinessCalendar: (req) => {
        const cal: BusinessCalendar = {
          $typeName: "openmsp.v1.BusinessCalendar",
          id: newUuidV7(),
          tenantId: req.tenantId,
          name: req.name,
          ianaTimezone: req.ianaTimezone,
          weeklyWindowsJson: req.weeklyWindowsJson,
          holidayIsoDates: [...req.holidayIsoDates],
        }
        localCalendars.push(cal)
        return { calendar: cal }
      },
      listSlaPolicies: (req) => ({
        slaPolicies: localSlaPolicies.filter(
          (p) => !req.tenantId || p.tenantId === req.tenantId,
        ),
      }),
      upsertSlaPolicy: (req) => {
        const pol: SlaPolicy = {
          $typeName: "openmsp.v1.SlaPolicy",
          id: newUuidV7(),
          tenantId: req.tenantId,
          calendarId: req.calendarId,
          name: req.name,
          tierCode: req.tierCode,
          targetRules: [...req.targetRules],
          pauseOnStates: [...req.pauseOnStates],
          breachRoutingSpecJson: req.breachRoutingSpecJson,
          version: 1n,
        }
        localSlaPolicies.push(pol)
        return { slaPolicy: pol }
      },
      listMaintenanceWindows: (req) => ({
        windows: localMaintWindows.filter(
          (w) => !req.tenantId || w.tenantId === req.tenantId,
        ),
      }),
      upsertMaintenanceWindow: (req) => {
        const win: MaintenanceWindow = {
          $typeName: "openmsp.v1.MaintenanceWindow",
          id: req.maintenanceWindowId ?? newUuidV7(),
          tenantId: req.tenantId,
          title: req.title,
          windowKind: req.windowKind,
          affectedSidUris: [...req.affectedSidUris],
          icalRrule: req.icalRrule,
          createdByPseudonymId: currentPersona.actorId,
        }
        localMaintWindows.push(win)
        return { maintenanceWindow: win }
      },
      searchKnowledgeEntries: (req) => {
        const q = req.queryText.trim().toLowerCase()
        const visible = localKnowledge.filter(
          (k) =>
            (!req.tenantId || k.tenantId === req.tenantId || !k.tenantId) &&
            (currentPersona.role === "msp_operator" ||
              k.visibility !== VisibilityTier.MSP_INTERNAL) &&
            (currentPersona.role !== "client_requester" ||
              k.visibility === VisibilityTier.PUBLIC_REQUESTER),
        )
        const scored = visible
          .map((k, idx) => {
            const hay =
              `${k.title} ${k.bodyTokenizedMarkdown} ${k.entryKind}`.toLowerCase()
            const hit =
              q === "" ||
              q
                .split(/\s+/)
                .some((tok) => tok.length >= 2 && hay.includes(tok))
            return {
              id: k.id,
              entryKind: k.entryKind,
              visibility: k.visibility,
              title: k.title,
              snippetMd: k.bodyTokenizedMarkdown,
              similarityScore: hit ? Math.max(0.72, 0.94 - idx * 0.08) : 0.41,
            }
          })
          .sort((a, b) => b.similarityScore - a.similarityScore)
        return { results: scored.slice(0, req.topK || 10) }
      },
      upsertKnowledgeEntry: (req) => {
        const entry: KnowledgeEntry = {
          $typeName: "openmsp.v1.KnowledgeEntry",
          id: req.knowledgeEntryId ?? newUuidV7(),
          providerId: DEMO_IDS.providerNordicCloud,
          tenantId: req.tenantId,
          entryKind: req.entryKind || "RUNBOOK",
          visibility: req.visibility || VisibilityTier.TENANT_INTERNAL,
          title: req.title,
          bodyTokenizedMarkdown: req.bodyMarkdown,
          sourceWorkItemId: req.sourceWorkItemId,
          relatedCfsUris: [...req.relatedCfsUris],
          version: (req.expectedVersion ?? 0n) + 1n,
        }
        const idx = localKnowledge.findIndex((k) => k.id === entry.id)
        if (idx >= 0) localKnowledge[idx] = entry
        else localKnowledge.push(entry)
        return { entry }
      },
      promoteKnowledgeEntry: (req) => {
        const src = localKnowledge.find((k) => k.id === req.knowledgeEntryId)
        const promoted: KnowledgeEntry = {
          $typeName: "openmsp.v1.KnowledgeEntry",
          id: newUuidV7(),
          providerId: DEMO_IDS.providerNordicCloud,
          tenantId: "",
          entryKind: "PROVIDER_RUNBOOK",
          visibility: VisibilityTier.MSP_INTERNAL,
          title: src
            ? `[Provider Shared] ${src.title}`
            : "[Provider Shared] Sanitized Runbook",
          bodyTokenizedMarkdown:
            req.sanitizedBodyMarkdown ||
            src?.bodyTokenizedMarkdown ||
            "Sanitized provider runbook",
          sourceWorkItemId: src?.sourceWorkItemId ?? "",
          relatedCfsUris: [],
          version: 1n,
        }
        localKnowledge.push(promoted)
        return { providerEntry: promoted }
      },
      deleteKnowledgeEntry: (req) => {
        const idx = localKnowledge.findIndex(
          (k) => k.id === req.knowledgeEntryId,
        )
        if (idx >= 0) localKnowledge.splice(idx, 1)
        return {}
      },
      routeConversationalIntent: (req) => {
        const lower = req.userUtterance.toLowerCase()
        const isRole =
          lower.includes("role") ||
          lower.includes("access") ||
          lower.includes("zitadel")
        const isIncident =
          lower.includes("5xx") ||
          lower.includes("error") ||
          lower.includes("outage") ||
          lower.includes("saturation") ||
          lower.includes("slow")
        const cited = localKnowledge
          .filter(
            (k) =>
              currentPersona.role !== "client_requester" ||
              k.visibility === VisibilityTier.PUBLIC_REQUESTER,
          )
          .slice(0, 2)
          .map((k, idx) => ({
            id: k.id,
            entryKind: k.entryKind,
            visibility: k.visibility,
            title: k.title,
            snippetMd: k.bodyTokenizedMarkdown,
            similarityScore: 0.91 - idx * 0.07,
          }))
        return {
          recommendedBlueprintId: isRole
            ? DEMO_IDS.blueprintJitRoleAccess
            : DEMO_IDS.blueprintK8sNamespace,
          recommendedWorkItemKind: isIncident
            ? WorkItemKind.TROUBLE_TICKET
            : WorkItemKind.SERVICE_ORDER,
          prefilledFieldsJson: isRole
            ? '{"role_slug":"logs-investigator","duration_hours":4,"business_reason":"Investigate production checkout latency"}'
            : '{"namespace_slug":"payments-sandbox","environment":"staging","cpu_quota_cores":12,"cost_center":"CC-4410"}',
          citedKnowledge: cited,
          assistantReplyMd: isRole
            ? "Matched Time-Boxed Zitadel OIDC Role Grant (iam.zitadel.jit-group@v1.1) and pre-filled 4h logs-investigator access."
            : "Matched Provision Isolated Kubernetes Namespace (k8s.namespace.provision@v1.2) and pre-filled resource quotas.",
        }
      },
      generateTenantUsageStatement: (req) => {
        if (currentPersona.role !== "msp_operator") {
          throw new ConnectError(
            "TMF635 usage statement generation is restricted to MSP operators",
            Code.PermissionDenied,
          )
        }
        const period = req.billingPeriod.trim() || "2026-12"
        if (!/^[0-9]{4}-(0[1-9]|1[0-2])$/.test(period)) {
          throw new ConnectError(
            "billing_period must follow canonical YYYY-MM UTC calendar month format",
            Code.InvalidArgument,
          )
        }
        const existingIdx = localUsageStatements.findIndex(
          (s) => s.tenantId === req.tenantId && s.billingPeriod === period,
        )
        const stmt: TenantUsageStatement = {
          $typeName: "openmsp.v1.TenantUsageStatement",
          id:
            existingIdx >= 0
              ? localUsageStatements[existingIdx]!.id
              : newUuidV7(),
          tenantId: req.tenantId,
          providerId: DEMO_IDS.providerNordicCloud,
          billingPeriod: period,
          activeSubjectSeats: 18n,
          workItemsTotal: 25n,
          troubleTicketsCount: 10n,
          serviceOrdersCount: 11n,
          changesCount: 3n,
          problemsCount: 1n,
          p1P2IncidentsCount: 2n,
          slaEvaluatedCount: 23n,
          slaMetCount: 23n,
          slaBreachedCount: 0n,
          slaComplianceBasisPoints: 10000,
          slaBreachedMinutesTotal: 0n,
          agentExecutionsTotal: 32n,
          agentTier0Tier1Count: 14n,
          agentTier2Tier3AutonomousCount: 18n,
          llmPromptTokensTotal: 192400n,
          llmCompletionTokensTotal: 45120n,
          discoveredSidResourcesCount: 68n,
          jcsStatementSha256:
            "7a3b1c09e2f58d46b01c2345678901bcdef0123456789abcdef0123456789abc",
          openbaoTransitHmac: `vault:v1:hmac-sha256-openmsp-tmf635-${period}-verified`,
        }
        if (existingIdx >= 0) {
          localUsageStatements[existingIdx] = stmt
        } else {
          localUsageStatements.unshift(stmt)
        }
        return {
          statement: stmt,
          auditSeal: { entryHash: stmt.jcsStatementSha256.slice(0, 32) },
        }
      },
      listTenantUsageStatements: (req) => ({
        statements: localUsageStatements.filter(
          (s) => !req.tenantId || s.tenantId === req.tenantId,
        ),
      }),
      verifyUsageStatementSignature: (req) => {
        const stmt = localUsageStatements.find(
          (s) => s.id === req.statementId && s.tenantId === req.tenantId,
        )
        if (!stmt) {
          throw new ConnectError("Usage statement not found", Code.NotFound)
        }
        return {
          signatureValid: true,
          jcsDigestValid: true,
          computedJcsSha256: stmt.jcsStatementSha256,
          statement: stmt,
        }
      },
    })

    service(IntelligenceService, {
      listAgentExecutions: () => ({
        executions: [
          {
            id: DEMO_IDS.agentExec701,
            tenantId: DEMO_IDS.tenantFjordBank,
            workItemId: DEMO_IDS.workItemFjordBank1042,
            temporalWorkflowId: "wf-triage-fb-inc-1042",
            effectiveTier: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
            llmProviderModel: "ollama-eu-north/qwen2.5-coder:32b",
            status: agentExecStatus,
            rootCauseTokenizedMd:
              "ArgoCD commit a81f2c9 increased DB_POOL_MAX to 60 across 6 pods, exhausting cnpg/payments-pg-primary (max_connections=200).",
          },
        ],
      }),
      cancelAgentExecution: (req) => {
        agentExecStatus = "CANCELLED"
        return {
          execution: {
            id: req.agentExecutionId,
            tenantId: req.tenantId,
            workItemId: DEMO_IDS.workItemFjordBank1042,
            temporalWorkflowId: "wf-triage-fb-inc-1042",
            effectiveTier: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
            llmProviderModel: "ollama-eu-north/qwen2.5-coder:32b",
            status: "CANCELLED",
            rootCauseTokenizedMd: `Cancelled by operator: ${req.reason}`,
          },
          auditSeal: { entryHash: "ca9ce11ed000112233445566778899aa" },
        }
      },
      streamAgentTrace: async function* () {
        const frames = [
          {
            stepIndex: 1n,
            phase: TracePhase.OBSERVE,
            summary:
              "Queried Prometheus MCP (prometheus.queryRange) & CloudNativePG active backend count (199/200 active).",
          },
          {
            stepIndex: 2n,
            phase: TracePhase.GRAPH_CORRELATE,
            summary:
              "CypherGuard matched ChangeEvent sid:change:argocd:sync-a81f2c9 (1 hop, -7m) and Runbook CloudNativePG Connection Saturation.",
          },
          {
            stepIndex: 3n,
            phase: TracePhase.OPA_GATE,
            summary:
              "OPA Rego v1 evaluated argocd.rollbackToRevision -> REQUIRE_HUMAN_APPROVAL (tier_1_supervised, require_client_prod_cosign=true).",
          },
          {
            stepIndex: 4n,
            phase:
              agentExecStatus === "CANCELLED"
                ? TracePhase.ERROR
                : TracePhase.AWAITING_APPROVAL,
            summary:
              agentExecStatus === "CANCELLED"
                ? "Operator invoked kill switch; Temporal workflow cancelled cleanly."
                : `Temporal workflow paused on signal openmsp.approval.${DEMO_IDS.approvalApr501} awaiting MSP SRE + FjordBank Production Owner co-sign.`,
          },
        ]
        for (const frame of frames) {
          yield { frame }
        }
      },
      decideApprovalRequest: (req) => {
        if (currentPersona.role === "client_requester") {
          throw new Error(
            "Permission denied: client_requester cannot vote on approvals",
          )
        }
        const existingVotes = localVotes.get(req.approvalRequestId) ?? []
        let modifier = localLastModifier.get(req.approvalRequestId) ?? ""

        if (req.modifiedPayloadJson && req.modifiedPayloadJson.trim() !== "") {
          JSON.parse(req.modifiedPayloadJson)
          modifier = currentPersona.actorId
          localLastModifier.set(req.approvalRequestId, modifier)
          localVotes.set(req.approvalRequestId, [])
          return {
            quorumFullySatisfied: false,
            approval: {
              id: req.approvalRequestId,
              tenantId: req.tenantId,
              workItemId: DEMO_IDS.workItemFjordBank1042,
              agentExecutionId: DEMO_IDS.agentExec701,
              mcpToolName: "argocd.rollbackToRevision",
              currentPayloadJson: req.modifiedPayloadJson,
              currentPayloadJcsSha256: `jcs-rehashed-${req.modifiedPayloadJson.length}`,
              status: "PENDING",
              lastModifierPseudonymId: modifier,
              quorum: { requireClientProdCosign: true, enforceFourEyes: true },
              decisions: [],
            },
          }
        }

        if (
          req.approved &&
          modifier !== "" &&
          modifier === currentPersona.actorId
        ) {
          throw new Error(
            "Four-eyes violation: payload modifier cannot cast an approval vote on their own edit",
          )
        }

        const deduped = existingVotes.filter(
          (v) => v.actorId !== currentPersona.actorId,
        )
        deduped.push({
          actorId: currentPersona.actorId,
          role: currentPersona.role,
          approved: req.approved,
        })
        localVotes.set(req.approvalRequestId, deduped)

        const hasMsp = deduped.some(
          (v) => v.approved && v.role === "msp_operator",
        )
        const hasClient = deduped.some(
          (v) => v.approved && v.role === "client_approver",
        )
        const satisfied = req.approved && hasMsp && hasClient
        if (satisfied) {
          agentExecStatus = "COMPLETED"
        }

        return {
          quorumFullySatisfied: satisfied,
          capabilityTokenJti: satisfied ? newUuidV7() : "",
          approval: {
            id: req.approvalRequestId,
            tenantId: req.tenantId,
            workItemId: DEMO_IDS.workItemFjordBank1042,
            agentExecutionId: DEMO_IDS.agentExec701,
            mcpToolName: "argocd.rollbackToRevision",
            currentPayloadJson: INITIAL_PAYLOAD,
            currentPayloadJcsSha256: req.expectedPayloadJcsSha256,
            status: !req.approved
              ? "REJECTED"
              : satisfied
                ? "APPROVED"
                : "PENDING",
            lastModifierPseudonymId: modifier,
            quorum: { requireClientProdCosign: true, enforceFourEyes: true },
            decisions: deduped.map((v) => ({
              id: newUuidV7(),
              approverPseudonymId: v.actorId,
              approved: v.approved,
              approverIsClientRole: v.role !== "msp_operator",
            })),
          },
        }
      },
      evaluateAgentAction: () => ({
        outcome: PolicyOutcome.REQUIRE_HUMAN_APPROVAL,
      }),
    })

    service(ConnectorService, {
      listConnectorBindings: (req) => ({
        bindings: localConnectors.filter(
          (b) => !req.tenantId || b.tenantId === req.tenantId,
        ),
      }),
      registerConnectorBinding: (req) => {
        const created: ConnectorBinding = {
          $typeName: "openmsp.v1.ConnectorBinding",
          id: newUuidV7(),
          tenantId: req.tenantId,
          connectorType: req.connectorType,
          name: req.name,
          maxSourcePrio: req.executionPlane === "EDGE_MTLS" ? 90 : 80,
          executionPlane: req.executionPlane || "EDGE_MTLS",
          edgeZone: req.edgeZone,
          secretRefUri: req.secretRefUri,
          inboundHmacRef: req.inboundHmacRef,
          configPayloadJson: req.configPayloadJson || "{}",
          enabled: true,
          version: 1n,
        }
        localConnectors.push(created)
        return { binding: created }
      },
      updateConnectorBinding: (req) => {
        const idx = localConnectors.findIndex(
          (b) => b.id === req.connectorBindingId,
        )
        if (idx < 0) throw new Error("Connector binding not found")
        const prev = localConnectors[idx]!
        const updated: ConnectorBinding = {
          ...prev,
          secretRefUri: req.secretRefUri ?? prev.secretRefUri,
          inboundHmacRef: req.inboundHmacRef ?? prev.inboundHmacRef,
          configPayloadJson: req.configPayloadJson ?? prev.configPayloadJson,
          enabled: req.enabled ?? prev.enabled,
          version: prev.version + 1n,
        }
        localConnectors[idx] = updated
        return { binding: updated }
      },
      deleteConnectorBinding: (req) => {
        const idx = localConnectors.findIndex(
          (b) => b.id === req.connectorBindingId,
        )
        if (idx >= 0) localConnectors.splice(idx, 1)
        return {}
      },
    })

    service(EventHubService, {
      listHubSubscriptions: (req) => ({
        subscriptions: localHubSubs.filter(
          (s) => !req.tenantId || s.tenantId === req.tenantId,
        ),
      }),
      registerHubSubscription: (req) => {
        const created: HubSubscription = {
          $typeName: "openmsp.v1.HubSubscription",
          id: newUuidV7(),
          tenantId: req.tenantId,
          tmfApiCode: req.tmfApiCode || "TMF621",
          callbackUrl: req.callbackUrl,
          queryFilter: req.queryFilter,
          active: true,
        }
        localHubSubs.push(created)
        return { subscription: created }
      },
      unregisterHubSubscription: (req) => {
        const idx = localHubSubs.findIndex((s) => s.id === req.subscriptionId)
        if (idx >= 0) localHubSubs.splice(idx, 1)
        return {}
      },
      listWebhookDeliveries: (req) => ({
        deliveries: localDeliveries.filter(
          (d) =>
            (!req.subscriptionId || d.subscriptionId === req.subscriptionId) &&
            (!req.status || d.status === req.status),
        ),
      }),
      replayDeadLetterDeliveries: (req) => {
        let count = 0
        for (let i = 0; i < localDeliveries.length; i++) {
          const d = localDeliveries[i]!
          if (
            d.status === "DEAD_LETTER" &&
            (!req.subscriptionId || d.subscriptionId === req.subscriptionId)
          ) {
            localDeliveries[i] = { ...d, status: "REQUEUED", attemptCount: 0 }
            count++
          }
        }
        return { requeuedCount: count }
      },
    })

    service(SyncService, {
      issueBrowserCacheSessionKey: () => ({
        aes256GcmKeyMaterial: new Uint8Array(32).fill(7),
        storeEpochId: "2fd10e94-85e4-57bf-9f5c-3ad607257828",
      }),
      streamDeltas: async function* () {
        yield { deltas: [], updatedCursors: [] }
      },
    })

    service(AuditService, {
      listAuditEntries: (req) => ({
        entries: localAuditHashes.map((h, i) => ({
          seal: {
            tenantId: req.tenantId || DEMO_IDS.tenantFjordBank,
            tenantSeq: BigInt(i + 1),
            prevHash: i === 0 ? "GENESIS" : localAuditHashes[i - 1]!,
            entryHash: h,
            openbaoTransitHmac: `vault:v1:hmac-sha256-${h.slice(0, 16)}`,
            action:
              i === 0
                ? "tenant.bootstrap"
                : i === 1
                  ? "alarm.correlate"
                  : i === 2
                    ? "agent.opa_gate"
                    : "approval.quorum_opened",
            actorPseudonymId:
              i < 2 ? DEMO_IDS.actorSystem : DEMO_IDS.actorAstrid,
          },
          spicedbZedToken: `zed-${100 + i}`,
          opaDecisionId: `opa-dec-${200 + i}`,
          decryptedForensicPayloadJson:
            req.tenantId === DEMO_IDS.tenantNordicDefense &&
            !localJitUnlocked.has(DEMO_IDS.tenantNordicDefense)
              ? ""
              : JSON.stringify({ seq: i + 1, verified: true }),
        })),
      }),
      listMerkleAnchors: (req) => ({
        anchors: localMerkleAnchors.filter(
          (a) => !req.tenantId || a.tenantId === req.tenantId,
        ),
      }),
      sealMerkleAnchor: (req) => {
        const nextHash =
          "5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1908172635445362"
        localAuditHashes.push(nextHash)
        const toSeq = BigInt(localAuditHashes.length)
        const anchor: MerkleAnchorView = {
          $typeName: "openmsp.v1.MerkleAnchorView",
          id: BigInt(localMerkleAnchors.length + 1),
          tenantId: req.tenantId || DEMO_IDS.tenantFjordBank,
          fromSeq: toSeq,
          toSeq,
          merkleRootSha256: nextHash,
          openbaoTransitSig: "vault:v1:MEUCIQDsealedMerkleAnchorSigBase64==",
          wormObjectUri: `s3://openmsp-audit-worm/merkle-anchors/${req.tenantId || DEMO_IDS.tenantFjordBank}/${String(toSeq).padStart(12, "0")}-${String(toSeq).padStart(12, "0")}.jcs.json`,
          wormBundleSha256:
            "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
        }
        localMerkleAnchors.push(anchor)
        return {
          anchor,
          noUnanchoredEntries: false,
        }
      },
      getMerkleProof: (req) => {
        const seqNum = Number(req.tenantSeq || 1n)
        const entryHash =
          localAuditHashes[
            Math.max(0, Math.min(localAuditHashes.length - 1, seqNum - 1))
          ]!
        const anchor = localMerkleAnchors[0]!
        return {
          anchor,
          tenantSeq: req.tenantSeq || 1n,
          entryHashSha256: entryHash,
          leafHashSha256: `00${entryHash.slice(2)}`,
          proofPath: [
            {
              siblingHashSha256:
                "7c4e8a91b2d3f405162738495a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7",
              siblingIsLeft: seqNum % 2 === 0,
            },
            {
              siblingHashSha256:
                "9f0c81b3a12e7744c0b8f391a6d2e4185566778899aabbccddeeff0011223344",
              siblingIsLeft: false,
            },
          ],
          proofVerified: true,
          wormObjectVerified: true,
        }
      },
      verifyAuditChain: () => ({
        chainIntact: true,
        openbaoHmacsVerified: true,
        verifiedEntryCount: BigInt(localAuditHashes.length),
        firstCorruptedSeq: 0n,
        wormAnchorsVerified: true,
        verifiedAnchorCount: BigInt(localMerkleAnchors.length),
        corruptedAnchorId: 0n,
      }),
    })
  })

  return makeClientsFromTransport(transport)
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
            })
          }
          throw err
        }
      },
    ],
  }),
)

const fallbackClients = makeOfflineFallbackClients()
let useFallbackMode = false
let liveControlPlaneConfirmed = false

const isOfflineDemoFallbackForbidden = (): boolean => {
  const disableFlag = (
    import.meta as unknown as { env?: Record<string, string | undefined> }
  ).env?.["VITE_OPENMSP_DISABLE_OFFLINE_DEMO"]
  if (disableFlag === "true" || disableFlag === "1") {
    return true
  }
  return (
    liveControlPlaneConfirmed &&
    getControlPlaneAuthConfig().profile === "production-ha"
  )
}

export const getClients = (): OpenMspClients =>
  useFallbackMode ? fallbackClients : liveWebClients

export const runWithResilientRpc = <A>(
  procedure: string,
  fn: (clients: OpenMspClients, signal: AbortSignal) => Promise<A>,
): Promise<A> =>
  Effect.runPromise(
    callRpc(procedure, (signal) => fn(getClients(), signal)).pipe(
      Effect.catchAll((err) => {
        if (
          !useFallbackMode &&
          err.code === -1 &&
          !isOfflineDemoFallbackForbidden()
        ) {
          useFallbackMode = true
          return callRpc(procedure, (signal) => fn(fallbackClients, signal))
        }
        if (err.code === Code.Unauthenticated) {
          return Effect.promise(() =>
            purgeAllSessionStateOnUnauthorizedOrLogout({ broadcast: true }),
          ).pipe(Effect.andThen(Effect.fail(err)))
        }
        return Effect.fail(err)
      }),
    ),
  )

// =============================================================================
// Composite Sync Cursors, Delta Applier & Multi-Tab Leader Coordination
// =============================================================================

const syncCursors = new Map<string, ScopeCollectionCursor>()
let activeStreamAbort: AbortController | null = null
let activeTabSyncCoordinator: MultiTabSyncCoordinator | null = null
let inFlightBootstrapPromise: Promise<BrowserRamSessionVault> | null = null

const cursorMapKey = (tenantId: string, col: SyncCollection): string =>
  `${tenantId}|${col}`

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
}

const seedOfflineCollectionsForPersona = (persona: ActivePersona) => {
  wipeAllLocalCollections()
  if (persona.role === "compliance_auditor") {
    return
  }
  for (const wi of SEEDED_WORK_ITEMS) {
    if (
      persona.role !== "msp_operator" &&
      persona.boundTenantId &&
      wi.tenantId !== persona.boundTenantId
    ) {
      continue
    }
    if (
      persona.role === "client_requester" &&
      wi.visibility !== VisibilityTier.PUBLIC_REQUESTER
    ) {
      continue
    }
    if (
      persona.role !== "msp_operator" &&
      wi.visibility === VisibilityTier.MSP_INTERNAL
    ) {
      continue
    }
    upsertCollectionRow(workItemsCollection, wi)
  }
  if (persona.role === "client_requester") {
    return
  }
  for (const al of SEEDED_ALARMS) {
    if (
      persona.role !== "msp_operator" &&
      persona.boundTenantId &&
      al.tenantId !== persona.boundTenantId
    ) {
      continue
    }
    upsertCollectionRow(alarmsCollection, al)
  }
  for (const apr of SEEDED_APPROVALS) {
    if (
      persona.role !== "msp_operator" &&
      persona.boundTenantId &&
      apr.tenantId !== persona.boundTenantId
    ) {
      continue
    }
    upsertCollectionRow(approvalsCollection, apr)
  }
}

/**
 * Cryptographically purges the active browser RAM AES-256-GCM key, OIDC RAM tokens,
 * TanStack DB collections, IndexedDB ciphertext envelopes, React Query caches, and
 * BroadcastChannel follower tabs on HTTP `401` / `Code.Unauthenticated` or logout.
 */
export const purgeAllSessionStateOnUnauthorizedOrLogout = async (opts?: {
  readonly broadcast?: boolean
}): Promise<void> => {
  activeStreamAbort?.abort()
  activeStreamAbort = null
  if (opts?.broadcast) {
    activeTabSyncCoordinator?.broadcastSessionPurged()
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
  await clearAllIdbEnvelopes()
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
  if (bearer && !useFallbackMode) {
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
  await purgeAllSessionStateOnUnauthorizedOrLogout({ broadcast: true })
}

registerOidcSessionPurgeHook(() =>
  purgeAllSessionStateOnUnauthorizedOrLogout({ broadcast: true }),
)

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
  notifyAuthStateListeners()
  await bootstrapSyncEngine({ force: true })
  return currentPersona
}

/**
 * Hydrates previously sealed durable rows and JetStream cursors from `IndexedDB`
 * (`IDBObjectStore.getAll()`) using the deterministic KMS+NATS-KV session key.
 * Envelopes from other actors/epochs or unseal failures (e.g. rotated logout nonce)
 * are discarded immediately.
 */
export const hydrateCollectionsAndCursorsFromEncryptedIdb =
  async (): Promise<void> => {
    if (!activeRamCryptoKey) {
      return
    }
    const envelopes = await readAllIdbEnvelopes()
    for (const env of envelopes) {
      if (
        env.actorId !== currentPersona.actorId ||
        env.storeEpochId !== activeStoreEpochId
      ) {
        continue
      }
      if (isTenantEphemeralInRam(env.tenantId)) {
        await deleteIdbEnvelope(env.cacheKey)
        continue
      }
      if (env.collection === "__cursor__") {
        const cur = await unsealEncryptedEnvelope<PortableCursorSnapshot>(env)
        if (!cur) {
          await deleteIdbEnvelope(env.cacheKey)
          continue
        }
        syncCursors.set(
          cursorMapKey(cur.tenantId, cur.collection),
          create(ScopeCollectionCursorSchema, {
            tenantId: cur.tenantId,
            collection: cur.collection,
            lastJetstreamSeq: BigInt(cur.lastJetstreamSeq),
          }),
        )
      } else if (env.collection === "work-items") {
        const row = await unsealEncryptedEnvelope<WorkItemRow>(env)
        if (!row || row.ephemeralRamOnly) {
          await deleteIdbEnvelope(env.cacheKey)
          continue
        }
        upsertCollectionRow(workItemsCollection, row)
      } else if (env.collection === "alarms") {
        const row = await unsealEncryptedEnvelope<AlarmRow>(env)
        if (!row || row.ephemeralRamOnly) {
          await deleteIdbEnvelope(env.cacheKey)
          continue
        }
        upsertCollectionRow(alarmsCollection, row)
      } else if (env.collection === "approvals") {
        const row = await unsealEncryptedEnvelope<ApprovalRow>(env)
        if (!row || row.ephemeralRamOnly) {
          await deleteIdbEnvelope(env.cacheKey)
          continue
        }
        upsertCollectionRow(approvalsCollection, row)
      }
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
  for (const [id, row] of workItemsCollection.entries()) {
    if (row.tenantId === tenantId) {
      workItemsCollection.delete(id)
      await deleteIdbEnvelope(`work-items:${id}`)
    }
  }
  for (const [id, row] of alarmsCollection.entries()) {
    if (row.tenantId === tenantId) {
      alarmsCollection.delete(id)
      await deleteIdbEnvelope(`alarms:${id}`)
    }
  }
  for (const [id, row] of approvalsCollection.entries()) {
    if (row.tenantId === tenantId) {
      approvalsCollection.delete(id)
      await deleteIdbEnvelope(`approvals:${id}`)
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
      await deleteIdbEnvelope(env.cacheKey)
    }
  }
  notifyUiQueryCachePurge({ type: "tenant", tenantId })
}

export const applyEntityDeltaAndProject = async (
  d: EntityDelta,
): Promise<PortableRowSnapshot | null> => {
  if (d.ephemeralRamOnly && d.tenantId) {
    markTenantEphemeralInRam(d.tenantId)
  }
  if (d.kind === DeltaKind.HEARTBEAT || d.kind === DeltaKind.UNSPECIFIED) {
    return null
  }

  if (d.kind === DeltaKind.RESET_REQUIRED) {
    wipeAllLocalCollections()
    ephemeralTenantIds.clear()
    ephemeralRowKeysByTenant.clear()
    syncCursors.clear()
    notifyUiQueryCachePurge({ type: "all" })
    await clearAllIdbEnvelopes()
    return {
      collection: "work-items",
      kind: "reset_required",
      tenantId: "",
      entityId: "",
      ephemeralRamOnly: false,
    }
  }

  if (d.kind === DeltaKind.TOMBSTONE_SCOPE) {
    if (d.tenantId) {
      markTenantEphemeralInRam(d.tenantId)
      await purgeTenantScopeFromClient(d.tenantId)
    }
    return {
      collection: "work-items",
      kind: "tombstone_scope",
      tenantId: d.tenantId,
      entityId: "",
      ephemeralRamOnly: true,
    }
  }

  if (d.kind === DeltaKind.DELETE) {
    let colName: "work-items" | "alarms" | "approvals" = "work-items"
    if (d.collection === SyncCollection.WORK_ITEMS) {
      colName = "work-items"
      deleteCollectionRowIfPresent(workItemsCollection, d.entityId)
      await deleteIdbEnvelope(`work-items:${d.entityId}`)
    } else if (d.collection === SyncCollection.ALARMS) {
      colName = "alarms"
      deleteCollectionRowIfPresent(alarmsCollection, d.entityId)
      await deleteIdbEnvelope(`alarms:${d.entityId}`)
    } else if (d.collection === SyncCollection.APPROVALS) {
      colName = "approvals"
      deleteCollectionRowIfPresent(approvalsCollection, d.entityId)
      await deleteIdbEnvelope(`approvals:${d.entityId}`)
    }
    return {
      collection: colName,
      kind: "delete",
      tenantId: d.tenantId,
      entityId: d.entityId,
      ephemeralRamOnly: d.ephemeralRamOnly,
    }
  }

  const effectiveEphemeral =
    d.ephemeralRamOnly || isTenantEphemeralInRam(d.tenantId)

  // DeltaKind.UPSERT
  if (d.payload.case === "workItem" && d.payload.value) {
    const wi = d.payload.value
    if (effectiveEphemeral) {
      markTenantEphemeralInRam(wi.tenantId)
    }
    const existing = workItemsCollection.get(wi.id)
    if (existing && existing.version > wi.version) {
      return null
    }
    const resTimer = wi.slaTimers.find((t) => t.metricKind === "RESOLUTION")
    const row: WorkItemRow = {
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
      impactedCfsUris: wi.impactedCfsUris,
      slaRemainingSecs: resTimer
        ? Math.max(
            0,
            resTimer.targetDurationSecs - resTimer.accumulatedActiveSecs,
          )
        : 1800,
      slaClockRunning: resTimer?.clockRunning ?? false,
      orderItemCount: wi.orderItems.length,
      version: wi.version,
      ephemeralRamOnly: effectiveEphemeral,
    }
    upsertCollectionRow(workItemsCollection, row)
    await sealSyncRowIfDurable({
      collection: "work-items",
      tenantId: wi.tenantId,
      entityId: wi.id,
      ephemeralRamOnly: effectiveEphemeral,
      row,
    })
    return {
      collection: "work-items",
      kind: "upsert",
      tenantId: wi.tenantId,
      entityId: wi.id,
      ephemeralRamOnly: effectiveEphemeral,
      serializedRowJson: serializeRowWithBigInt(row),
    }
  }
  if (d.payload.case === "alarm" && d.payload.value) {
    const al = d.payload.value
    if (effectiveEphemeral) {
      markTenantEphemeralInRam(al.tenantId)
    }
    const row: AlarmRow = {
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
      ephemeralRamOnly: effectiveEphemeral,
    }
    upsertCollectionRow(alarmsCollection, row)
    await sealSyncRowIfDurable({
      collection: "alarms",
      tenantId: al.tenantId,
      entityId: al.id,
      ephemeralRamOnly: effectiveEphemeral,
      row,
    })
    return {
      collection: "alarms",
      kind: "upsert",
      tenantId: al.tenantId,
      entityId: al.id,
      ephemeralRamOnly: effectiveEphemeral,
      serializedRowJson: serializeRowWithBigInt(row),
    }
  }
  if (d.payload.case === "approval" && d.payload.value) {
    const apr = d.payload.value
    if (effectiveEphemeral) {
      markTenantEphemeralInRam(apr.tenantId)
    }
    const row: ApprovalRow = {
      id: apr.id,
      tenantId: apr.tenantId,
      workItemId: apr.workItemId,
      agentExecutionId: apr.agentExecutionId,
      mcpToolName: apr.mcpToolName,
      currentPayloadJson: apr.currentPayloadJson,
      currentPayloadJcsSha256: apr.currentPayloadJcsSha256,
      requireClientProdCosign: apr.quorum?.requireClientProdCosign ?? false,
      decisionCount: apr.decisions.length,
      status: apr.status,
      lastModifierPseudonymId: apr.lastModifierPseudonymId ?? "",
      ephemeralRamOnly: effectiveEphemeral,
    }
    upsertCollectionRow(approvalsCollection, row)
    await sealSyncRowIfDurable({
      collection: "approvals",
      tenantId: apr.tenantId,
      entityId: apr.id,
      ephemeralRamOnly: effectiveEphemeral,
      row,
    })
    return {
      collection: "approvals",
      kind: "upsert",
      tenantId: apr.tenantId,
      entityId: apr.id,
      ephemeralRamOnly: effectiveEphemeral,
      serializedRowJson: serializeRowWithBigInt(row),
    }
  }
  return null
}

/**
 * Applies a single `EntityDelta` from `SyncService.StreamDeltas` honoring
 * `UPSERT` monotonic versioning, `DELETE`, `TOMBSTONE_SCOPE`, `RESET_REQUIRED`,
 * and `ephemeralRamOnly` disk-bypass rules.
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
    if (snap.collection === "work-items") {
      deleteCollectionRowIfPresent(workItemsCollection, snap.entityId)
    } else if (snap.collection === "alarms") {
      deleteCollectionRowIfPresent(alarmsCollection, snap.entityId)
    } else {
      deleteCollectionRowIfPresent(approvalsCollection, snap.entityId)
    }
    return
  }
  if (!snap.serializedRowJson) return
  if (snap.collection === "work-items") {
    const row = deserializeRowWithBigInt<WorkItemRow>(snap.serializedRowJson)
    if (row.ephemeralRamOnly) {
      markTenantEphemeralInRam(row.tenantId)
    }
    upsertCollectionRow(workItemsCollection, row)
  } else if (snap.collection === "alarms") {
    const row = deserializeRowWithBigInt<AlarmRow>(snap.serializedRowJson)
    if (row.ephemeralRamOnly) {
      markTenantEphemeralInRam(row.tenantId)
    }
    upsertCollectionRow(alarmsCollection, row)
  } else {
    const row = deserializeRowWithBigInt<ApprovalRow>(snap.serializedRowJson)
    if (row.ephemeralRamOnly) {
      markTenantEphemeralInRam(row.tenantId)
    }
    upsertCollectionRow(approvalsCollection, row)
  }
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
      openDeltaStream: (cursors, signal) =>
        liveWebClients.sync.streamDeltas(
          {
            expectedStoreEpochId: activeStoreEpochId,
            cursors: [...cursors],
            subscribedCollections: [
              SyncCollection.WORK_ITEMS,
              SyncCollection.ALARMS,
              SyncCollection.APPROVALS,
            ],
          },
          { signal },
        ),
      onRemoteSessionPurged: () =>
        purgeAllSessionStateOnUnauthorizedOrLogout({ broadcast: false }),
    },
  })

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
  notifyAuthStateListeners()
  ephemeralTenantIds.clear()
  ephemeralRowKeysByTenant.clear()
  syncCursors.clear()
  notifyUiQueryCachePurge({ type: "all" })
  await clearAllIdbEnvelopes()

  if (useFallbackMode) {
    seedOfflineCollectionsForPersona(next)
    return
  }

  wipeAllLocalCollections()
  await ensureSignedBearerJwtForPersona(next)
  if (currentPersona.role === "compliance_auditor") {
    return
  }
  await refreshCollectionsFromStream()
  if (currentPersona.role !== "client_requester") {
    activeTabSyncCoordinator = createSingletonTabSyncCoordinator()
    activeTabSyncCoordinator.start()
  }
}

export const setActiveRpcPersona = (persona: ActivePersona) => {
  currentPersona = persona
  notifyAuthStateListeners()
}

const runBootstrapSyncEngineOnce = async (): Promise<BrowserRamSessionVault> => {
  const reachable = await probeControlPlaneAuthConfig()
  if (reachable) {
    liveControlPlaneConfirmed = true
    useFallbackMode = false
    wipeAllLocalCollections()
  } else if (isOfflineDemoFallbackForbidden()) {
    useFallbackMode = false
    wipeAllLocalCollections()
  } else {
    useFallbackMode = true
  }

  const authCfg = getControlPlaneAuthConfig()
  const oidcSession = getOidcRamSession()
  if (!useFallbackMode && !devAuthEnabled && !oidcSession && !activeBearerJwt) {
    wipeAllLocalCollections()
    return {
      storeEpochId: "",
      cryptoKeyPresent: false,
      connectionMode: "live-connectrpc",
      devAuthEnabled: false,
      encryptedSnapshotsCount: 0,
      oidcAuthenticated: false,
    }
  }

  if (!useFallbackMode && currentPersona.role === "compliance_auditor") {
    wipeAllLocalCollections()
    return {
      storeEpochId: "",
      cryptoKeyPresent: false,
      connectionMode: "live-connectrpc",
      devAuthEnabled,
      encryptedSnapshotsCount: 0,
      oidcAuthenticated: Boolean(oidcSession || activeBearerJwt),
    }
  }

  const keyRes = await runWithResilientRpc(
    "SyncService.IssueBrowserCacheSessionKey",
    (c, signal) =>
      c.sync.issueBrowserCacheSessionKey(
        {
          browserDeviceFingerprint: `openmsp-web-v05-${authCfg.profile}`,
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

  await hydrateCollectionsAndCursorsFromEncryptedIdb()

  if (useFallbackMode) {
    if (workItemsCollection.size === 0) {
      seedOfflineCollectionsForPersona(currentPersona)
      for (const wi of workItemsCollection.values()) {
        await sealSyncRowIfDurable({
          collection: "work-items",
          tenantId: wi.tenantId,
          entityId: wi.id,
          ephemeralRamOnly: Boolean(wi.ephemeralRamOnly),
          row: wi,
        })
      }
    }
  } else {
    await refreshCollectionsFromStream()
    if (currentPersona.role !== "client_requester") {
      activeTabSyncCoordinator?.stop()
      activeTabSyncCoordinator = createSingletonTabSyncCoordinator()
      for (const cur of syncCursors.values()) {
        if (!isTenantEphemeralInRam(cur.tenantId)) {
          activeTabSyncCoordinator.recordCursor(cur)
        }
      }
      activeTabSyncCoordinator.start()
    }
  }

  return {
    storeEpochId: keyRes.storeEpochId,
    cryptoKeyPresent: activeRamCryptoKey !== null,
    connectionMode: useFallbackMode ? "embedded-fallback" : "live-connectrpc",
    devAuthEnabled,
    encryptedSnapshotsCount: inMemoryEncryptedEnvelopeMirror.size,
    oidcAuthenticated: Boolean(oidcSession || activeBearerJwt),
  }
}

/**
 * Bootstraps the RAM-only WebCrypto AES-256-GCM session key, discovers `/auth/config`,
 * hydrates encrypted IndexedDB rows/cursors (`IDBObjectStore.getAll()`), exchanges a
 * signed Bearer JWT (in `k3d-dev`) or verifies RAM OIDC PKCE tokens (in `production-ha`),
 * and starts Web-Lock leader-tab `SyncService.StreamDeltas` synchronization.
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
  if (useFallbackMode || currentPersona.role === "compliance_auditor") {
    return
  }
  activeStreamAbort?.abort()
  const controller = new AbortController()
  activeStreamAbort = controller

  if (currentPersona.role === "client_requester") {
    try {
      const listed = await liveWebClients.operations.listWorkItems(
        {
          tenantIds: currentPersona.boundTenantId
            ? [currentPersona.boundTenantId]
            : [],
        },
        { signal: controller.signal },
      )
      if (controller.signal.aborted) {
        return
      }
      for (const wi of listed.items) {
        const resTimer = wi.slaTimers.find(
          (t) => t.metricKind.toUpperCase() === "RESOLUTION",
        )
        const row: WorkItemRow = {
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
          impactedCfsUris: wi.impactedCfsUris,
          slaRemainingSecs: resTimer
            ? Math.max(
                0,
                resTimer.targetDurationSecs - resTimer.accumulatedActiveSecs,
              )
            : 1800,
          slaClockRunning: resTimer?.clockRunning ?? false,
          orderItemCount: wi.orderItems.length,
          version: wi.version,
          ephemeralRamOnly: false,
        }
        upsertCollectionRow(workItemsCollection, row)
        await sealSyncRowIfDurable({
          collection: "work-items",
          tenantId: wi.tenantId,
          entityId: wi.id,
          ephemeralRamOnly: false,
          row,
        })
      }
    } catch {
      // Aborted or unauthorized
    }
    return
  }

  try {
    const stream = liveWebClients.sync.streamDeltas(
      {
        expectedStoreEpochId: activeStoreEpochId,
        cursors: Array.from(syncCursors.values()),
        subscribedCollections: [
          SyncCollection.WORK_ITEMS,
          SyncCollection.ALARMS,
          SyncCollection.APPROVALS,
        ],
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
      const tombstonedInChunk = new Set<string>()
      let resetInChunk = false
      for (const d of chunk.deltas) {
        if (d.kind === DeltaKind.RESET_REQUIRED) {
          resetInChunk = true
        } else if (d.kind === DeltaKind.TOMBSTONE_SCOPE && d.tenantId) {
          tombstonedInChunk.add(d.tenantId)
        }
        await applyEntityDelta(d)
      }
      if (!resetInChunk) {
        for (const cur of chunk.updatedCursors) {
          if (tombstonedInChunk.has(cur.tenantId)) {
            continue
          }
          if (!isTenantEphemeralInRam(cur.tenantId)) {
            syncCursors.set(cursorMapKey(cur.tenantId, cur.collection), cur)
            await sealDurableCursorIfEligible({
              tenantId: cur.tenantId,
              collection: cur.collection,
              lastJetstreamSeq: cur.lastJetstreamSeq.toString(),
            })
          }
        }
      }
    }
  } catch {
    // Aborted or stream closed cleanly
  }
}
