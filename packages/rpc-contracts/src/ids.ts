/**
 * Canonical RFC 9562 UUIDv7 generator and deterministic UUIDv5 fixture constants
 * shared across Go (`internal/id/uuid.go`), Effect-TS workers, and `apps/web`.
 *
 * Pure browser + Node compatible (uses `globalThis.crypto.getRandomValues`, no `node:crypto`).
 */

export const OPENMSP_NAMESPACE_UUID = "8f5d2c10-6e41-4b9a-9c3d-1a2b3c4d5e6f" as const

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export const isUuid = (value: string): boolean => UUID_REGEX.test(value.trim())

let v7LastMs = 0
let v7LastSeq = 0

const fillRandomBytes = (buf: Uint8Array): void => {
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(buf)
    return
  }
  for (let i = 0; i < buf.length; i++) {
    buf[i] = Math.floor(Math.random() * 256)
  }
}

const HEX_TABLE: ReadonlyArray<string> = Array.from({ length: 256 }, (_, i) =>
  i.toString(16).padStart(2, "0"),
)

/**
 * Generates a monotonic RFC 9562 §5.7 time-ordered UUIDv7 string.
 */
export const newUuidV7 = (): string => {
  const b = new Uint8Array(16)
  fillRandomBytes(b)

  let nowMs = Date.now()
  if (nowMs > v7LastMs) {
    v7LastMs = nowMs
    v7LastSeq = (((b[6]! << 8) | b[7]!) & 0x03ff) >>> 0
  } else {
    v7LastSeq++
    if (v7LastSeq >= 0x0fff) {
      v7LastMs++
      v7LastSeq = 0
    }
    nowMs = v7LastMs
  }

  const hi = Math.floor(nowMs / 0x1_0000_0000)
  const lo = nowMs >>> 0
  b[0] = (hi >>> 8) & 0xff
  b[1] = hi & 0xff
  b[2] = (lo >>> 24) & 0xff
  b[3] = (lo >>> 16) & 0xff
  b[4] = (lo >>> 8) & 0xff
  b[5] = lo & 0xff

  // Version 7 (0111) + 12-bit monotonic rand_a sequence
  b[6] = 0x70 | ((v7LastSeq >>> 8) & 0x0f)
  b[7] = v7LastSeq & 0xff

  // RFC 9562 variant (10xx xxxx)
  b[8] = (b[8]! & 0x3f) | 0x80

  return (
    `${HEX_TABLE[b[0]!]!}${HEX_TABLE[b[1]!]!}${HEX_TABLE[b[2]!]!}${HEX_TABLE[b[3]!]!}-` +
    `${HEX_TABLE[b[4]!]!}${HEX_TABLE[b[5]!]!}-` +
    `${HEX_TABLE[b[6]!]!}${HEX_TABLE[b[7]!]!}-` +
    `${HEX_TABLE[b[8]!]!}${HEX_TABLE[b[9]!]!}-` +
    `${HEX_TABLE[b[10]!]!}${HEX_TABLE[b[11]!]!}${HEX_TABLE[b[12]!]!}${HEX_TABLE[b[13]!]!}${HEX_TABLE[b[14]!]!}${HEX_TABLE[b[15]!]!}`
  )
}

/**
 * Generates a collision-free runtime instance identifier (`<prefix>-<36-char-uuidv7>`)
 * using the full RFC 9562 UUIDv7 rather than truncating to the upper timestamp bits.
 */
export const newInstanceId = (prefix = "edge"): string => {
  const normalized = prefix.trim().replace(/[^a-zA-Z0-9._-]/g, "") || "edge"
  return `${normalized}-${newUuidV7()}`
}

/**
 * Generates a collision-free default edge worker identifier (`edge-<36-char-uuidv7>`).
 */
export const newDefaultEdgeWorkerId = (): string => newInstanceId("edge")

// Principal of the internal Temporal worker service account (id.TemporalWorkerID).
export const TEMPORAL_WORKER_ID = "d62207dc-e55d-5d67-9db3-04b8dbcc93c6"

/**
 * Deterministic RFC 9562 UUIDv5 seed constants derived under `OPENMSP_NAMESPACE_UUID`.
 * Every value matches `internal/id/uuid.go` 1:1.
 */
export const DEMO_IDS = {
  providerNordicCloud: "3574ac9d-349b-597a-a24a-b7961a77d005",

  tenantSharedInfra: "d91af40e-6a11-5a1f-8368-ba8de1d5040c",
  tenantFjordBank: "624f6d2b-912d-5e5b-ac07-d6be9e182433",
  tenantOsloLogistics: "38b1292f-06ce-5b85-a1cb-def78898d90d",
  tenantBergenEnergy: "198808d4-43f7-5391-92de-fa3e1c5bda99",
  tenantNordicDefense: "08c12b17-4de5-57e0-9c4c-158e28c9f7eb",

  actorAstrid: "e416eb9b-6c54-598b-9f1a-4144b94a17be",
  actorErik: "ce138021-3ee5-593a-9d13-ca84d6b526f9",
  actorHenrik: "9e6e0d34-bb3a-5a71-9d31-18f3f311ad46",
  actorMaja: "c27ec844-413e-5626-8bb8-7f98850d169a",
  actorAuditor: "c3063ede-ce20-5386-9580-c08a5fd5f8c9",
  actorSystem: "321489f5-b7d9-53c8-93ed-7c39cc443c23",

  teamSrePayments: "008b8442-313f-585a-a903-fd1b78a55ce0",
  teamFjordPlatform: "c8044666-bf2b-5283-b399-2d79c6e87207",
  teamPlatformK8s: "3cabcef2-eae9-5d1e-a384-496688238ae4",
  teamSreSovereign: "25fe82dd-97be-5388-9819-c655338e63a6",

  blueprintK8sNamespace: "821fe71a-a0f2-507e-a72c-6334406ecf72",
  blueprintArgoCdRollback: "c55a4de2-9a57-52e3-af04-c161d61a6135",
  blueprintJitRoleAccess: "357f5dc2-2a30-58a3-b9a9-04bae55c504d",

  workItemFjordBank1042: "66697265-2755-5e2e-aaf4-bf5c5c7e754d",
  workItemOsloOrder2018: "025647d1-9c05-5cec-890c-8ad2ef6f2774",
  workItemBergen3009: "daf8aca2-2f7b-56e3-be6b-ac7e6b17f482",
  workItemNordicSec881: "9d066e6f-d1ab-5009-b13b-c24d19c1ea25",

  alarm9001: "8e0e2e39-f267-5250-b95c-2a418181aacb",
  alarm9002: "af7dfa2a-fd9a-5acf-849a-3ff96b7d1c44",
  alarm9081: "66b62904-c074-57a1-ba1d-af53d62de6e4",

  agentExec701: "93e3e15a-2b87-5155-9d8a-f30341aba6fb",
  approvalApr501: "e2c9f934-8a3d-5563-885a-1cac230f3087",

  connectorFjordBankArgo: "4f281c07-0872-5c6a-ab9f-bdb7171e8518",
  connectorFjordBankProm: "eb2340cc-f012-5137-ba55-0e3e0f663d04",
  connectorBergenEdgeArgo: "5082c05b-4076-5885-a66d-c46aa7597c46",
} as const
