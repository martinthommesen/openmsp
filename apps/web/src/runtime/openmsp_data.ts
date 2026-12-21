import { createRouterTransport } from "@connectrpc/connect"
import { createConnectTransport } from "@connectrpc/connect-web"
import {
  AlarmAckState,
  AlarmLifecycleState,
  AuditService,
  AutonomyTier,
  BlueprintKind,
  BlueprintStatus,
  callRpc,
  CatalogService,
  DeltaKind,
  DEMO_IDS,
  type EntityDelta,
  IntelligenceService,
  JitApprovalMode,
  JitGrantState,
  makeClientsFromTransport,
  newUuidV7,
  type OpenMspClients,
  OperationsService,
  OrderItemAction,
  PartyService,
  PolicyOutcome,
  type ScopeCollectionCursor,
  SeverityLevel,
  SidEntityLayer,
  SyncCollection,
  SyncService,
  TenantStatus,
  TopologyService,
  TracePhase,
  VisibilityTier,
  WorkItemKind,
} from "@openmsp/rpc-contracts"
import {
  createCollection,
  DbClient,
  localOnlyCollectionOptions,
} from "@tanstack/react-db"
import { Effect } from "effect"

export type ActivePersona = {
  readonly actorId: string
  readonly displayName: string
  readonly role: "msp_operator" | "client_approver" | "client_requester"
  readonly boundTenantId?: string
}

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
    specificProblem: "HTTP 5xx error ratio 38.4% on deploy/checkout-api (threshold 2.0%)",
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
    specificProblem: "Vipps & SEPA Instant Checkout fast-burn SLO budget > 14.4x",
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
    initialData: SEEDED_WORK_ITEMS,
  }),
)

export const alarmsCollection = createCollection(
  localOnlyCollectionOptions({
    id: "openmsp-alarms",
    getKey: (row: AlarmRow) => row.id,
    initialData: SEEDED_ALARMS,
  }),
)

export const approvalsCollection = createCollection(
  localOnlyCollectionOptions({
    id: "openmsp-approvals",
    getKey: (row: ApprovalRow) => row.id,
    initialData: SEEDED_APPROVALS,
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
}

export interface EncryptedEnvelopeRecord {
  readonly cacheKey: string
  readonly tenantId: string
  readonly collection: "work-items" | "alarms" | "approvals"
  readonly entityId: string
  readonly storeEpochId: string
  readonly actorId: string
  readonly ivBase64: string
  readonly ciphertextBase64: string
}

let activeRamCryptoKey: CryptoKey | null = null
let activeStoreEpochId = ""
const ephemeralRowKeysByTenant = new Map<string, Set<string>>()
const inMemoryEncryptedEnvelopeMirror = new Map<string, EncryptedEnvelopeRecord>()

export const getActiveRamCryptoKey = () => activeRamCryptoKey
export const getEncryptedEnvelopeSnapshotCount = () =>
  inMemoryEncryptedEnvelopeMirror.size
export const inspectEncryptedEnvelopeMirror = (): ReadonlyArray<EncryptedEnvelopeRecord> =>
  Array.from(inMemoryEncryptedEnvelopeMirror.values())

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

const serializeRowWithBigInt = (row: unknown): string =>
  JSON.stringify(row, (_k, v) =>
    typeof v === "bigint" ? { __openmsp_bigint__: v.toString() } : (v as unknown),
  )

const deserializeRowWithBigInt = <T>(json: string): T =>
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

const openEncryptedIdb = (): Promise<IDBDatabase | null> => {
  if (typeof globalThis.indexedDB === "undefined") {
    return Promise.resolve(null)
  }
  return new Promise((resolve) => {
    try {
      const req = globalThis.indexedDB.open(IDB_DB_NAME, 1)
      req.onupgradeneeded = () => {
        const db = req.result
        if (!db.objectStoreNames.contains(IDB_STORE_NAME)) {
          db.createObjectStore(IDB_STORE_NAME, { keyPath: "cacheKey" })
        }
      }
      req.onsuccess = () => resolve(req.result)
      req.onerror = () => resolve(null)
    } catch {
      resolve(null)
    }
  })
}

const putIdbEnvelope = async (env: EncryptedEnvelopeRecord): Promise<void> => {
  inMemoryEncryptedEnvelopeMirror.set(env.cacheKey, env)
  const db = await openEncryptedIdb()
  if (!db) return
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE_NAME, "readwrite")
      tx.objectStore(IDB_STORE_NAME).put(env)
      tx.oncomplete = () => {
        db.close()
        resolve()
      }
      tx.onerror = () => {
        db.close()
        resolve()
      }
    } catch {
      db.close()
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
      tx.oncomplete = () => {
        db.close()
        resolve()
      }
      tx.onerror = () => {
        db.close()
        resolve()
      }
    } catch {
      db.close()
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
      tx.oncomplete = () => {
        db.close()
        resolve()
      }
      tx.onerror = () => {
        db.close()
        resolve()
      }
    } catch {
      db.close()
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
  if (params.ephemeralRamOnly) {
    // Strictly RAM-only: track under tenant scope and remove any prior durable envelope
    const set = ephemeralRowKeysByTenant.get(params.tenantId) ?? new Set<string>()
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
// Signed Bearer JWT Auth & Resilient ConnectRPC Client (Decision #1 & HIGH-04)
// =============================================================================

let currentPersona: ActivePersona = PERSONA_PRESETS[0]!
let devAuthEnabled = true
let activeBearerJwt: string | null = null
const devTokenCache = new Map<string, string>()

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
    return activeBearerJwt
  }
  const key = personaCacheKey(persona)
  const cached = devTokenCache.get(key)
  if (cached) {
    activeBearerJwt = cached
    return cached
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
    const body = (await res.json()) as { access_token?: string }
    if (body.access_token) {
      devTokenCache.set(key, body.access_token)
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
    const res = await fetch(`${API_BASE_URL}/auth/config`, { method: "GET" })
    if (!res.ok) {
      return false
    }
    const cfg = (await res.json()) as { dev_token_endpoint_enabled?: boolean }
    devAuthEnabled = cfg.dev_token_endpoint_enabled === true
    if (devAuthEnabled) {
      await ensureSignedBearerJwtForPersona(currentPersona)
    }
    return true
  } catch {
    return false
  }
}

const makeOfflineFallbackClients = (): OpenMspClients => {
  const localJitUnlocked = new Set<string>()
  const localVotes = new Map<
    string,
    Array<{ readonly actorId: string; readonly role: string; readonly approved: boolean }>
  >()
  const localLastModifier = new Map<string, string>()

  const transport = createRouterTransport(({ service }) => {
    service(PartyService, {
      getProvider: () => ({
        provider: {
          id: DEMO_IDS.providerNordicCloud,
          slug: "nordiccloud-msp",
          displayName: "NordicCloud Managed Operations",
          rootInfraTenantId: DEMO_IDS.tenantSharedInfra,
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
            defaultAutonomyTier: AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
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
              requireJitForMsp: !localJitUnlocked.has(DEMO_IDS.tenantNordicDefense),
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
                  },
                ],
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
          visibility: VisibilityTier.PUBLIC_REQUESTER,
          orderItems: req.orderItems.map((oi) => ({
            ...oi,
            id: newUuidV7(),
            orderAction: oi.orderAction || OrderItemAction.ADD,
            itemState: "ACKNOWLEDGED",
          })),
          version: 1n,
        },
      }),
    })

    service(CatalogService, {
      resolveEffectiveCatalog: () => ({
        effectiveCatalogSpecs: [
          {
            id: DEMO_IDS.blueprintK8sNamespace,
            key: "k8s.namespace.provision",
            majorVersion: 1,
            minorVersion: 2,
            kind: BlueprintKind.CATALOG_SPEC,
            status: BlueprintStatus.PUBLISHED,
            title: "Provision Isolated Kubernetes Namespace",
            description:
              "Creates a NetworkPolicy-isolated namespace, OpenBao ExternalSecret binding, and ArgoCD ApplicationSet target.",
            maxAutonomyTier: AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
          },
          {
            id: DEMO_IDS.blueprintJitRoleAccess,
            key: "iam.zitadel.jit-group",
            majorVersion: 1,
            minorVersion: 1,
            kind: BlueprintKind.CATALOG_SPEC,
            status: BlueprintStatus.PUBLISHED,
            title: "Time-Boxed Zitadel OIDC Role Grant",
            description:
              "Grants temporary OIDC group membership with automatic SpiceDB tuple expiry.",
            maxAutonomyTier: AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
          },
        ],
      }),
      routeConversationalIntent: (req) => {
        const lower = req.userUtterance.toLowerCase()
        const isRole = lower.includes("role") || lower.includes("access") || lower.includes("zitadel")
        return {
          recommendedBlueprintId: isRole
            ? DEMO_IDS.blueprintJitRoleAccess
            : DEMO_IDS.blueprintK8sNamespace,
          recommendedWorkItemKind: WorkItemKind.SERVICE_ORDER,
          prefilledFieldsJson: isRole
            ? '{"role_slug":"logs-investigator","duration_hours":4,"business_reason":"Investigate production checkout latency"}'
            : '{"namespace_slug":"payments-sandbox","environment":"staging","cpu_quota_cores":12,"cost_center":"CC-4410"}',
          assistantReplyMd: isRole
            ? "Matched Time-Boxed Zitadel OIDC Role Grant (iam.zitadel.jit-group@v1.1) and pre-filled 4h logs-investigator access."
            : "Matched Provision Isolated Kubernetes Namespace (k8s.namespace.provision@v1.2) and pre-filled resource quotas.",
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
            status: "AWAITING_HUMAN_QUORUM",
            rootCauseTokenizedMd:
              "ArgoCD commit a81f2c9 increased DB_POOL_MAX to 60 across 6 pods, exhausting cnpg/payments-pg-primary (max_connections=200).",
          },
        ],
      }),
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
            phase: TracePhase.AWAITING_APPROVAL,
            summary: `Temporal workflow paused on signal openmsp.approval.${DEMO_IDS.approvalApr501} awaiting MSP SRE + FjordBank Production Owner co-sign.`,
          },
        ]
        for (const frame of frames) {
          yield { frame }
        }
      },
      decideApprovalRequest: (req) => {
        if (currentPersona.role === "client_requester") {
          throw new Error("Permission denied: client_requester cannot vote on approvals")
        }
        const existingVotes = localVotes.get(req.approvalRequestId) ?? []
        let modifier = localLastModifier.get(req.approvalRequestId) ?? ""

        // Decision #4: Modifying payload resets votes and treats modifier as co-author (cannot self-approve)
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

        if (req.approved && modifier !== "" && modifier === currentPersona.actorId) {
          throw new Error(
            "Four-eyes violation: payload modifier cannot cast an approval vote on their own edit",
          )
        }

        const deduped = existingVotes.filter((v) => v.actorId !== currentPersona.actorId)
        deduped.push({
          actorId: currentPersona.actorId,
          role: currentPersona.role,
          approved: req.approved,
        })
        localVotes.set(req.approvalRequestId, deduped)

        const hasMsp = deduped.some((v) => v.approved && v.role === "msp_operator")
        const hasClient = deduped.some((v) => v.approved && v.role === "client_approver")
        const satisfied = req.approved && hasMsp && hasClient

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
            status: !req.approved ? "REJECTED" : satisfied ? "APPROVED" : "PENDING",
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
      verifyAuditChain: () => ({
        chainIntact: true,
        openbaoHmacsVerified: true,
        verifiedEntryCount: 6n,
        firstCorruptedSeq: 0n,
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
        return next(req)
      },
    ],
  }),
)

const fallbackClients = makeOfflineFallbackClients()
let useFallbackMode = false

export const getClients = (): OpenMspClients =>
  useFallbackMode ? fallbackClients : liveWebClients

export const runWithResilientRpc = <A>(
  procedure: string,
  fn: (clients: OpenMspClients, signal: AbortSignal) => Promise<A>,
): Promise<A> =>
  Effect.runPromise(
    callRpc(procedure, (signal) => fn(getClients(), signal)).pipe(
      Effect.catchAll((err) => {
        // Fall back strictly on network unreachability (code -1 / Failed to fetch),
        // preserving real ConnectRPC business errors (Unauthenticated, PermissionDenied, FailedPrecondition)!
        if (!useFallbackMode && err.code === -1) {
          useFallbackMode = true
          return callRpc(procedure, (signal) => fn(fallbackClients, signal))
        }
        return Effect.fail(err)
      }),
    ),
  )

// =============================================================================
// Composite Sync Cursors, Delta Applier & Persona Cache Isolation
// =============================================================================

const syncCursors = new Map<string, ScopeCollectionCursor>()
let activeStreamAbort: AbortController | null = null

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
    // Hardening-Q6: client_requester is strictly isolated from operational TMF642 alarms & OPA quorums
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
 * Purges every row for an evicted tenant scope (`TOMBSTONE_SCOPE` on mid-stream
 * JIT Break-Glass expiry or revocation) across RAM collections, IndexedDB envelopes,
 * and composite cursors.
 */
export const purgeTenantScopeFromClient = async (tenantId: string): Promise<void> => {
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
}

/**
 * Applies a single `EntityDelta` from `SyncService.StreamDeltas` honoring
 * `UPSERT` monotonic versioning, `DELETE`, `TOMBSTONE_SCOPE`, `RESET_REQUIRED`,
 * and `ephemeralRamOnly` disk-bypass rules.
 */
export const applyEntityDelta = async (d: EntityDelta): Promise<void> => {
  if (d.kind === DeltaKind.HEARTBEAT || d.kind === DeltaKind.UNSPECIFIED) {
    return
  }

  if (d.kind === DeltaKind.RESET_REQUIRED) {
    wipeAllLocalCollections()
    ephemeralRowKeysByTenant.clear()
    syncCursors.clear()
    await clearAllIdbEnvelopes()
    return
  }

  if (d.kind === DeltaKind.TOMBSTONE_SCOPE) {
    if (d.tenantId) {
      await purgeTenantScopeFromClient(d.tenantId)
    }
    return
  }

  if (d.kind === DeltaKind.DELETE) {
    if (d.collection === SyncCollection.WORK_ITEMS) {
      deleteCollectionRowIfPresent(workItemsCollection, d.entityId)
      await deleteIdbEnvelope(`work-items:${d.entityId}`)
    } else if (d.collection === SyncCollection.ALARMS) {
      deleteCollectionRowIfPresent(alarmsCollection, d.entityId)
      await deleteIdbEnvelope(`alarms:${d.entityId}`)
    } else if (d.collection === SyncCollection.APPROVALS) {
      deleteCollectionRowIfPresent(approvalsCollection, d.entityId)
      await deleteIdbEnvelope(`approvals:${d.entityId}`)
    }
    return
  }

  // DeltaKind.UPSERT
  if (d.payload.case === "workItem" && d.payload.value) {
    const wi = d.payload.value
    const existing = workItemsCollection.get(wi.id)
    if (existing && existing.version > wi.version) {
      return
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
        ? Math.max(0, resTimer.targetDurationSecs - resTimer.accumulatedActiveSecs)
        : 1800,
      slaClockRunning: resTimer?.clockRunning ?? false,
      orderItemCount: wi.orderItems.length,
      version: wi.version,
      ephemeralRamOnly: d.ephemeralRamOnly,
    }
    upsertCollectionRow(workItemsCollection, row)
    await sealSyncRowIfDurable({
      collection: "work-items",
      tenantId: wi.tenantId,
      entityId: wi.id,
      ephemeralRamOnly: d.ephemeralRamOnly,
      row,
    })
  } else if (d.payload.case === "alarm" && d.payload.value) {
    const al = d.payload.value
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
      ephemeralRamOnly: d.ephemeralRamOnly,
    }
    upsertCollectionRow(alarmsCollection, row)
    await sealSyncRowIfDurable({
      collection: "alarms",
      tenantId: al.tenantId,
      entityId: al.id,
      ephemeralRamOnly: d.ephemeralRamOnly,
      row,
    })
  } else if (d.payload.case === "approval" && d.payload.value) {
    const apr = d.payload.value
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
      ephemeralRamOnly: d.ephemeralRamOnly,
    }
    upsertCollectionRow(approvalsCollection, row)
    await sealSyncRowIfDurable({
      collection: "approvals",
      tenantId: apr.tenantId,
      entityId: apr.id,
      ephemeralRamOnly: d.ephemeralRamOnly,
      row,
    })
  }
}

/**
 * Switches the active actor persona, cancelling in-flight streams, purging
 * cross-persona TanStack DB collections, IndexedDB envelopes, and cursors,
 * minting a signed dev JWT (in `k3d-dev`), and re-synchronizing authorized deltas.
 */
export const switchActivePersonaAndPurgeCaches = async (
  next: ActivePersona,
): Promise<void> => {
  activeStreamAbort?.abort()
  activeStreamAbort = null
  currentPersona = next
  activeBearerJwt = null
  ephemeralRowKeysByTenant.clear()
  syncCursors.clear()
  await clearAllIdbEnvelopes()

  if (useFallbackMode) {
    seedOfflineCollectionsForPersona(next)
    return
  }

  wipeAllLocalCollections()
  await ensureSignedBearerJwtForPersona(next)
  await refreshCollectionsFromStream()
}

export const setActiveRpcPersona = (persona: ActivePersona) => {
  currentPersona = persona
}

/**
 * Bootstraps the RAM-only WebCrypto AES-256-GCM session key, discovers `/auth/config`,
 * exchanges a signed Bearer JWT (in `k3d-dev`), and synchronizes `SyncService.StreamDeltas`.
 */
export const bootstrapSyncEngine = async (): Promise<BrowserRamSessionVault> => {
  const reachable = await probeControlPlaneAuthConfig()
  if (!reachable) {
    useFallbackMode = true
  } else {
    useFallbackMode = false
    wipeAllLocalCollections()
  }

  const keyRes = await runWithResilientRpc(
    "SyncService.IssueBrowserCacheSessionKey",
    (c, signal) =>
      c.sync.issueBrowserCacheSessionKey(
        { browserDeviceFingerprint: "openmsp-web-v03" },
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

  if (useFallbackMode) {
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
  } else {
    await refreshCollectionsFromStream()
  }

  return {
    storeEpochId: keyRes.storeEpochId,
    cryptoKeyPresent: activeRamCryptoKey !== null,
    connectionMode: useFallbackMode ? "embedded-fallback" : "live-connectrpc",
    devAuthEnabled,
    encryptedSnapshotsCount: inMemoryEncryptedEnvelopeMirror.size,
  }
}

export const refreshCollectionsFromStream = async (): Promise<void> => {
  if (useFallbackMode) {
    return
  }
  activeStreamAbort?.abort()
  const controller = new AbortController()
  activeStreamAbort = controller

  // Hardening-Q6: client_requester uses unary portal queries (`OperationsService.ListWorkItems`)
  // and never opens an operational `SyncService.StreamDeltas` feed.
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
      for (const d of chunk.deltas) {
        await applyEntityDelta(d)
      }
      for (const cur of chunk.updatedCursors) {
        syncCursors.set(cursorMapKey(cur.tenantId, cur.collection), cur)
      }
    }
  } catch {
    // Aborted or stream closed cleanly
  }
}
