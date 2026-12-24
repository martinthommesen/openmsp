import { createPrivateKey, X509Certificate } from "node:crypto"
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs"
import { createServer, type Server } from "node:http"
import * as https from "node:https"
import * as path from "node:path"
import { pathToFileURL } from "node:url"

import type { MessageInitShape } from "@bufbuild/protobuf"
import {
  type AllowlistedStdioMcpBinary,
  bridgeExternalMcpToolToGatedDefinition,
  CapabilityVerifier,
  chunkGraphAssertions,
  ConnectorDiscoveryError,
  ConnectorHttpTransportConfig,
  ConnectorToolError,
  ConnectorUnconfiguredError,
  DAY1_CONNECTOR_REGISTRY,
  DAY1_MCP_TOOLS_BY_NAME,
  type Ed25519KeyRingInput,
  executeGatedMcpTool,
  KubernetesDiscoveryError,
  makeCompositeEdgeSecretVaultLayer,
  makeEd25519CapabilityVerifierLayer,
  type McpToolDefinition,
  SecretVault,
  type ToolExecutionContext,
  verifyArgoApplicationConvergence,
  verifyControllerPodReplacementReady,
  verifyKubernetesWorkloadReady,
} from "@openmsp/connector-sdk"
import {
  callRpc,
  type EdgeTaskEnvelope,
  EdgeTaskResultStatus,
  type GraphAssertionInputSchema,
  newDefaultEdgeWorkerId,
  newUuidV7,
  OpenMspRpc,
  RpcCallError,
  type StreamEdgeAssertionsResponse,
} from "@openmsp/rpc-contracts"
import {
  createManagedNodeRpcClients,
  type ManagedNodeRpcClients,
  type NodeSpiffeMtlsOptions,
} from "@openmsp/rpc-contracts/node"
import {
  Cause,
  Console,
  type Context,
  Duration,
  Effect,
  Either,
  Exit,
  Fiber,
  Layer,
  Option,
  Redacted,
  Schedule,
  Schema,
} from "effect"

export interface SpiffeIdentity {
  readonly spiffeUri: string
  readonly trustDomain: string
  readonly tenantId: string
  readonly edgeZone: string
}

const SPIFFE_EDGE_URI_REGEX =
  /^spiffe:\/\/([^/]+)\/tenant\/([a-zA-Z0-9._-]+)\/(?:zone|edge)\/([a-zA-Z0-9._-]+)$/

const MAX_READYZ_RESPONSE_BYTES = 64 * 1024

/**
 * Parses the cryptographic SPIFFE X.509 SAN URI (`spiffe://<domain>/tenant/<tenant_id>/zone/<edge_zone>`)
 * directly from an X.509 SVID leaf certificate PEM, enforcing SPIFFE X.509-SVID §3.1/§4.1
 * (leaf `CA:FALSE` and strictly ONE `URI:` Subject Alternative Name).
 */
export const extractSpiffeIdentityFromCertPem = (
  certPem: string | Buffer,
): SpiffeIdentity => {
  const x509 = new X509Certificate(certPem)
  if (x509.ca) {
    throw new Error(
      "X.509-SVID leaf certificate must not assert BasicConstraints CA:TRUE",
    )
  }
  const san = x509.subjectAltName ?? ""
  const uriEntries: Array<string> = []
  for (const rawEntry of san.split(",")) {
    const trimmed = rawEntry.trim()
    if (trimmed.startsWith("URI:")) {
      uriEntries.push(trimmed.slice("URI:".length).trim())
    }
  }
  if (uriEntries.length !== 1) {
    throw new Error(
      `X.509-SVID certificate must contain exactly one URI SAN per SPIFFE §4.1 (found ${uriEntries.length} in "${san}")`,
    )
  }
  const uri = uriEntries[0]!
  const match = SPIFFE_EDGE_URI_REGEX.exec(uri)
  if (match && match[1] && match[2] && match[3]) {
    return {
      spiffeUri: uri,
      trustDomain: match[1],
      tenantId: match[2],
      edgeZone: match[3],
    }
  }
  throw new Error(
    `X.509 certificate does not contain a valid OpenMSP Edge SPIFFE SAN URI (got "${san}")`,
  )
}

export interface SpiffeSvidFilePaths {
  readonly certFile: string
  readonly keyFile: string
  readonly caFile: string
  readonly servername?: string
}

/**
 * Hot-Reloading SPIFFE X.509 SVID mTLS 1.3 Client Manager (`M3-Q5` + `M3H-Q4`):
 *   - Detects SPIRE / cert-manager SVID rotations via `mtimeMs`
 *   - Verifies `x509.checkPrivateKey` so partial cert/key writes during symlink rotation
 *     fall back cleanly to the last-known-good SVID instead of crashing the worker
 *   - Memoizes ONE `Http2SessionManager` (`Layer.succeed`) per SVID fingerprint and drains
 *     retired HTTP/2 sessions on rotation without leaking file descriptors
 */
export class HotReloadingSpiffeRpcManager {
  private readonly paths: SpiffeSvidFilePaths
  private readonly edgeGatewayUrl: string
  private readonly drainGraceMs: number
  private lastFingerprint = ""
  private cachedLayer: Layer.Layer<OpenMspRpc> | null = null
  private cachedManaged: ManagedNodeRpcClients | null = null
  private cachedIdentity: SpiffeIdentity | null = null
  private cachedMtls: NodeSpiffeMtlsOptions | null = null
  private readonly drainingSessions = new Set<ManagedNodeRpcClients>()

  constructor(
    edgeGatewayUrl: string,
    paths: SpiffeSvidFilePaths,
    options?: { readonly drainGraceMs?: number },
  ) {
    this.edgeGatewayUrl = edgeGatewayUrl.replace(/\/+$/, "")
    this.paths = paths
    this.drainGraceMs = options?.drainGraceMs ?? 15_000
  }

  getCurrentIdentity(): SpiffeIdentity | null {
    return this.cachedIdentity
  }

  close(): void {
    if (this.cachedManaged) {
      this.cachedManaged.close()
      this.cachedManaged = null
    }
    for (const old of this.drainingSessions) {
      old.close()
    }
    this.drainingSessions.clear()
  }

  reloadIfNeeded(): {
    readonly rpcLayer: Layer.Layer<OpenMspRpc>
    readonly identity: SpiffeIdentity
    readonly mtls: NodeSpiffeMtlsOptions
  } {
    try {
      const certStat = statSync(this.paths.certFile)
      const keyStat = statSync(this.paths.keyFile)
      const caStat = statSync(this.paths.caFile)
      const fp = `${certStat.mtimeMs}:${certStat.size}|${keyStat.mtimeMs}:${keyStat.size}|${caStat.mtimeMs}:${caStat.size}`

      if (
        fp !== this.lastFingerprint ||
        !this.cachedLayer ||
        !this.cachedIdentity ||
        !this.cachedMtls
      ) {
        const certPem = readFileSync(this.paths.certFile)
        const keyPem = readFileSync(this.paths.keyFile)
        const caPem = readFileSync(this.paths.caFile)
        const x509 = new X509Certificate(certPem)
        const privKey = createPrivateKey(keyPem)
        if (!x509.checkPrivateKey(privKey)) {
          throw new Error(
            "SPIFFE SVID leaf certificate and private key do not match (transient rotation skew)",
          )
        }
        const identity = extractSpiffeIdentityFromCertPem(certPem)
        const mtls: NodeSpiffeMtlsOptions = {
          certPem,
          keyPem,
          caPem,
          ...(this.paths.servername ? { servername: this.paths.servername } : {}),
        }
        const managed = createManagedNodeRpcClients({
          baseUrl: this.edgeGatewayUrl,
          httpVersion: "2",
          mtls,
        })

        const previousManaged = this.cachedManaged
        if (previousManaged) {
          this.drainingSessions.add(previousManaged)
          const timer = setTimeout(() => {
            this.drainingSessions.delete(previousManaged)
            previousManaged.close()
          }, this.drainGraceMs)
          timer.unref()
        }

        this.cachedIdentity = identity
        this.cachedMtls = mtls
        this.cachedManaged = managed
        this.cachedLayer = Layer.succeed(OpenMspRpc, managed.clients)
        this.lastFingerprint = fp
      }
    } catch (reloadErr) {
      if (this.cachedLayer && this.cachedIdentity && this.cachedMtls) {
        return {
          rpcLayer: this.cachedLayer,
          identity: this.cachedIdentity,
          mtls: this.cachedMtls,
        }
      }
      throw reloadErr
    }

    return {
      rpcLayer: this.cachedLayer,
      identity: this.cachedIdentity,
      mtls: this.cachedMtls,
    }
  }
}

export interface EdgeGatewayEd25519KeyAdvertisement {
  readonly activeKid?: string
  readonly defaultPublicKey: string
  readonly publicKeyRing: Readonly<Record<string, string>>
}

/**
 * Fetches `capability_ed25519_public_key` and `capability_ed25519_public_keys` (`kid` ring)
 * over the authenticated SPIFFE mTLS 1.3 `:8444/readyz` channel (bounded to 64 KiB)
 * strictly for `k3d-dev` or explicit TOFU opt-in.
 */
export const fetchEdgeGatewayEd25519KeyRing = (
  edgeGatewayUrl: string,
  mtls: NodeSpiffeMtlsOptions,
): Promise<EdgeGatewayEd25519KeyAdvertisement> =>
  new Promise((resolve, reject) => {
    const parsed = new URL(`${edgeGatewayUrl.replace(/\/+$/, "")}/readyz`)
    let settled = false
    const done = (fn: () => void) => {
      if (!settled) {
        settled = true
        fn()
      }
    }
    const req = https.request(
      {
        hostname: parsed.hostname.replace(/^\[|\]$/g, ""),
        port: parsed.port ? Number.parseInt(parsed.port, 10) : 8444,
        path: parsed.pathname,
        method: "GET",
        cert: mtls.certPem,
        key: mtls.keyPem,
        ca: mtls.caPem,
        minVersion: "TLSv1.3",
        rejectUnauthorized: true,
        ...(mtls.servername ? { servername: mtls.servername } : {}),
        timeout: 5_000,
      },
      (res) => {
        const chunks: Array<Buffer> = []
        let totalBytes = 0
        res.on("data", (c: Buffer) => {
          totalBytes += c.byteLength
          if (totalBytes > MAX_READYZ_RESPONSE_BYTES) {
            req.destroy()
            done(() =>
              reject(
                new Error(
                  `EdgeGateway /readyz exceeded ${MAX_READYZ_RESPONSE_BYTES} byte limit`,
                ),
              ),
            )
            return
          }
          chunks.push(c)
        })
        res.on("end", () => {
          if ((res.statusCode ?? 0) < 200 || (res.statusCode ?? 0) >= 300) {
            done(() =>
              reject(
                new Error(
                  `EdgeGateway /readyz returned HTTP ${res.statusCode ?? 0}`,
                ),
              ),
            )
            return
          }
          try {
            const json = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
              capability_ed25519_active_kid?: string
              capability_ed25519_public_key?: string
              capability_ed25519_public_keys?: Record<string, string>
            }
            if (!json.capability_ed25519_public_key) {
              done(() =>
                reject(
                  new Error(
                    "EdgeGateway /readyz did not advertise capability_ed25519_public_key",
                  ),
                ),
              )
              return
            }
            const pubKey = json.capability_ed25519_public_key
            const ring: Record<string, string> = {}
            if (
              json.capability_ed25519_public_keys &&
              typeof json.capability_ed25519_public_keys === "object"
            ) {
              for (const [k, v] of Object.entries(
                json.capability_ed25519_public_keys,
              )) {
                if (typeof v === "string" && k.trim() !== "" && v.trim() !== "") {
                  ring[k.trim()] = v.trim()
                }
              }
            }
            done(() =>
              resolve({
                ...(json.capability_ed25519_active_kid
                  ? { activeKid: json.capability_ed25519_active_kid }
                  : {}),
                defaultPublicKey: pubKey,
                publicKeyRing: ring,
              }),
            )
          } catch (err) {
            done(() => reject(err))
          }
        })
      },
    )
    req.on("error", (err) => done(() => reject(err)))
    req.on("timeout", () => {
      req.destroy()
      done(() => reject(new Error("EdgeGateway /readyz timed out")))
    })
    req.end()
  })

export const fetchEdgeGatewayEd25519PublicKey = async (
  edgeGatewayUrl: string,
  mtls: NodeSpiffeMtlsOptions,
): Promise<string> => {
  const adv = await fetchEdgeGatewayEd25519KeyRing(edgeGatewayUrl, mtls)
  return adv.defaultPublicKey
}

export const DEFAULT_EDGE_POLL_TIMEOUT_MS = 10_000
export const DEFAULT_EDGE_HEARTBEAT_TIMEOUT_MS = 4_000
export const DEFAULT_EDGE_COMPLETE_TIMEOUT_MS = 8_000
export const DEFAULT_EDGE_STREAM_TIMEOUT_MS = 30_000

/**
 * Generates a unique default Edge Worker instance ID using a full 36-char RFC 9562 UUIDv7 (`K14`),
 * eliminating 8-char timestamp-prefix collisions across simultaneously started replicas.
 */
export const generateDefaultEdgeWorkerId = (): string => newDefaultEdgeWorkerId()

export interface EdgeConvergencePollConfig {
  readonly maxAttempts?: number
  readonly pollIntervalMs?: number
}

export interface EdgeReadinessThresholds {
  readonly maxConsecutivePollErrors?: number
  readonly maxUnackedCompletions?: number
  readonly maxPollStalenessMs?: number
}

export interface EdgeReadinessSnapshot {
  readonly ready: boolean
  readonly reason: string
  readonly lastSuccessfulPollAt: number | null
  readonly consecutivePollErrors: number
  readonly lastPollError: string | null
  readonly unackedCompletionCount: number
  readonly lastCompletionAckError: string | null
}

export interface PendingCompletionReceipt {
  readonly cacheKey: string
  readonly req: {
    readonly aeadSealedTaskToken: Uint8Array
    readonly status: EdgeTaskResultStatus
    readonly outputSummary: Uint8Array
    readonly errorMessage: string
  }
  readonly error: string
  readonly recordedAtMs: number
}

/**
 * Tracks Edge Worker polling and completion acknowledgement health (`K14`).
 * Keeps `/livez` independent while driving `/readyz` HTTP 503 when consecutive poll failures,
 * unacknowledged completion receipts, or sustained poll staleness breach thresholds.
 */
export class EdgeReadinessTracker {
  private readonly maxConsecutivePollErrors: number
  private readonly maxUnackedCompletions: number
  private readonly maxPollStalenessMs: number
  private lastSuccessfulPollAt: number | null = null
  private consecutivePollErrors = 0
  private lastPollError: string | null = null
  private lastCompletionAckError: string | null = null
  private readonly pendingCompletions = new Map<string, PendingCompletionReceipt>()

  constructor(thresholds?: EdgeReadinessThresholds) {
    this.maxConsecutivePollErrors = Math.max(
      1,
      thresholds?.maxConsecutivePollErrors ?? 3,
    )
    this.maxUnackedCompletions = Math.max(
      1,
      thresholds?.maxUnackedCompletions ?? 1,
    )
    this.maxPollStalenessMs = Math.max(
      0,
      thresholds?.maxPollStalenessMs ?? 30_000,
    )
  }

  recordPollSuccess(nowMs: number = Date.now()): void {
    this.lastSuccessfulPollAt = nowMs
    this.consecutivePollErrors = 0
    this.lastPollError = null
  }

  recordPollError(error: string): void {
    this.consecutivePollErrors += 1
    this.lastPollError = error
  }

  recordUnackedCompletion(
    cacheKey: string,
    req: PendingCompletionReceipt["req"],
    error: string,
    nowMs: number = Date.now(),
  ): void {
    this.lastCompletionAckError = error
    this.pendingCompletions.set(cacheKey, {
      cacheKey,
      req,
      error,
      recordedAtMs: nowMs,
    })
  }

  markCompletionAcked(cacheKey: string): void {
    this.pendingCompletions.delete(cacheKey)
    if (this.pendingCompletions.size === 0) {
      this.lastCompletionAckError = null
    }
  }

  getPendingCompletions(): ReadonlyArray<PendingCompletionReceipt> {
    return [...this.pendingCompletions.values()]
  }

  getSnapshot(nowMs: number = Date.now()): EdgeReadinessSnapshot {
    const unackedCompletionCount = this.pendingCompletions.size
    if (this.consecutivePollErrors >= this.maxConsecutivePollErrors) {
      return {
        ready: false,
        reason: `consecutive poll failures (${this.consecutivePollErrors} >= ${this.maxConsecutivePollErrors}): ${this.lastPollError ?? "unknown"}`,
        lastSuccessfulPollAt: this.lastSuccessfulPollAt,
        consecutivePollErrors: this.consecutivePollErrors,
        lastPollError: this.lastPollError,
        unackedCompletionCount,
        lastCompletionAckError: this.lastCompletionAckError,
      }
    }
    if (unackedCompletionCount >= this.maxUnackedCompletions) {
      return {
        ready: false,
        reason: `unacknowledged completion receipts (${unackedCompletionCount} >= ${this.maxUnackedCompletions}): ${this.lastCompletionAckError ?? "pending ack"}`,
        lastSuccessfulPollAt: this.lastSuccessfulPollAt,
        consecutivePollErrors: this.consecutivePollErrors,
        lastPollError: this.lastPollError,
        unackedCompletionCount,
        lastCompletionAckError: this.lastCompletionAckError,
      }
    }
    if (
      this.maxPollStalenessMs > 0 &&
      this.lastSuccessfulPollAt !== null &&
      nowMs - this.lastSuccessfulPollAt > this.maxPollStalenessMs
    ) {
      const ageMs = nowMs - this.lastSuccessfulPollAt
      return {
        ready: false,
        reason: `last successful poll is stale (${ageMs}ms > ${this.maxPollStalenessMs}ms)`,
        lastSuccessfulPollAt: this.lastSuccessfulPollAt,
        consecutivePollErrors: this.consecutivePollErrors,
        lastPollError: this.lastPollError,
        unackedCompletionCount,
        lastCompletionAckError: this.lastCompletionAckError,
      }
    }
    return {
      ready: true,
      reason: "ok",
      lastSuccessfulPollAt: this.lastSuccessfulPollAt,
      consecutivePollErrors: this.consecutivePollErrors,
      lastPollError: this.lastPollError,
      unackedCompletionCount,
      lastCompletionAckError: this.lastCompletionAckError,
    }
  }
}

export interface ExecuteEdgeTaskOptions {
  readonly tenantId: string
  readonly workerInstanceId: string
  readonly task: EdgeTaskEnvelope
  readonly heartbeatIntervalMs?: number
  readonly heartbeatTimeoutMs?: number
  readonly completeTimeoutMs?: number
  readonly completeRetryCount?: number
  readonly completeRetryBaseMs?: number
  readonly convergence?: EdgeConvergencePollConfig
  readonly readinessTracker?: EdgeReadinessTracker
  readonly toolRegistry?: ReadonlyMap<string, McpToolDefinition<any, any, any, any>>
  readonly allowLoopbackForLocalTest?: boolean
}

export interface ExecutedEdgeTaskOutcome {
  readonly status: EdgeTaskResultStatus
  readonly outputSummaryJson: string
  readonly errorMessage: string
  readonly completionAcked?: boolean
}

export type EdgePollCycleResult =
  | { readonly kind: "idle" }
  | { readonly kind: "executed"; readonly outcome: ExecutedEdgeTaskOutcome }
  | { readonly kind: "error"; readonly error: RpcCallError }

const MAX_LOCAL_COMPLETION_CACHE_ENTRIES = 1024
const LOCAL_COMPLETION_CACHE_TTL_MS = 15 * 60 * 1000
const recentCompletedEdgeTasks = new Map<
  string,
  { readonly outcome: ExecutedEdgeTaskOutcome; readonly expiresAtMs: number }
>()
const submittedEdgeReceipts = new Map<
  string,
  { readonly submitOutput: Record<string, unknown>; readonly expiresAtMs: number }
>()

const buildCompletionCacheKey = (tenantId: string, task: EdgeTaskEnvelope): string => {
  const idem = task.idempotencyKey?.trim()
  if (idem && idem.length > 0) {
    return `${tenantId}|idem:${idem}`
  }
  return `${tenantId}|tok:${Buffer.from(task.aeadSealedTaskToken).toString("base64url")}`
}

const getCachedEdgeTaskOutcome = (
  key: string,
  nowMs: number,
): ExecutedEdgeTaskOutcome | null => {
  const hit = recentCompletedEdgeTasks.get(key)
  if (!hit) {
    return null
  }
  if (hit.expiresAtMs < nowMs) {
    recentCompletedEdgeTasks.delete(key)
    return null
  }
  return hit.outcome
}

const recordCachedEdgeTaskOutcome = (
  key: string,
  outcome: ExecutedEdgeTaskOutcome,
  nowMs: number,
): void => {
  for (const [k, entry] of recentCompletedEdgeTasks.entries()) {
    if (entry.expiresAtMs < nowMs) {
      recentCompletedEdgeTasks.delete(k)
    }
  }
  if (recentCompletedEdgeTasks.size >= MAX_LOCAL_COMPLETION_CACHE_ENTRIES) {
    const oldestKey = recentCompletedEdgeTasks.keys().next().value
    if (oldestKey !== undefined) {
      recentCompletedEdgeTasks.delete(oldestKey)
    }
  }
  recentCompletedEdgeTasks.set(key, {
    outcome,
    expiresAtMs: nowMs + LOCAL_COMPLETION_CACHE_TTL_MS,
  })
}

const getSubmittedEdgeReceipt = (
  key: string,
  nowMs: number,
): Record<string, unknown> | null => {
  const hit = submittedEdgeReceipts.get(key)
  if (!hit) {
    return null
  }
  if (hit.expiresAtMs < nowMs) {
    submittedEdgeReceipts.delete(key)
    return null
  }
  return hit.submitOutput
}

const recordSubmittedEdgeReceipt = (
  key: string,
  submitOutput: Record<string, unknown>,
  nowMs: number,
): void => {
  for (const [k, entry] of submittedEdgeReceipts.entries()) {
    if (entry.expiresAtMs < nowMs) {
      submittedEdgeReceipts.delete(k)
    }
  }
  if (submittedEdgeReceipts.size >= MAX_LOCAL_COMPLETION_CACHE_ENTRIES) {
    const oldestKey = submittedEdgeReceipts.keys().next().value
    if (oldestKey !== undefined) {
      submittedEdgeReceipts.delete(oldestKey)
    }
  }
  submittedEdgeReceipts.set(key, {
    submitOutput,
    expiresAtMs: nowMs + LOCAL_COMPLETION_CACHE_TTL_MS,
  })
}

const withBoundedRpcTimeout = <Res>(
  procedure: string,
  timeoutMs: number,
  invoke: (signal: AbortSignal) => Promise<Res>,
): Effect.Effect<Res, RpcCallError> =>
  callRpc(procedure, invoke, { timeoutMs: Math.max(50, timeoutMs) }).pipe(
    Effect.mapError((err) => {
      if (err.code === -1) {
        const lower = err.message.toLowerCase()
        if (lower.includes("timeout") || lower.includes("aborted")) {
          return new RpcCallError({
            procedure,
            code: 4, // DeadlineExceeded
            message: `${procedure} timed out after ${Math.max(50, timeoutMs)}ms`,
            cause: err.cause,
          })
        }
      }
      return err
    }),
  )

const isTransientCompleteRpcError = (err: RpcCallError): boolean =>
  err.code === -1 ||
  err.code === 4 || // DeadlineExceeded
  err.code === 8 || // ResourceExhausted
  err.code === 13 || // Internal
  err.code === 14 // Unavailable

const reportCompleteEdgeTaskWithRetry = (
  rpc: Context.Tag.Service<OpenMspRpc>,
  req: {
    readonly aeadSealedTaskToken: Uint8Array
    readonly status: EdgeTaskResultStatus
    readonly outputSummary: Uint8Array
    readonly errorMessage: string
  },
  options?: {
    readonly cacheKey?: string
    readonly readinessTracker?: EdgeReadinessTracker
    readonly timeoutMs?: number
    readonly retryCount?: number
    readonly retryBaseMs?: number
  },
): Effect.Effect<{ readonly acked: boolean; readonly error?: string }> => {
  const timeoutMs = options?.timeoutMs ?? DEFAULT_EDGE_COMPLETE_TIMEOUT_MS
  const retryCount = Math.max(0, options?.retryCount ?? 4)
  const retryBaseMs = Math.max(10, options?.retryBaseMs ?? 100)

  const attemptRpc = withBoundedRpcTimeout(
    "EdgeGatewayService.CompleteEdgeTask",
    timeoutMs,
    (signal) => rpc.edgeGateway.completeEdgeTask(req, { signal }),
  ).pipe(
    Effect.asVoid,
    Effect.catchIf(
      // Code 6 (AlreadyExists) & Code 9 (FailedPrecondition / stale lease_epoch) are terminal acks
      (err) => err.code === 6 || err.code === 9,
      () => Effect.void,
    ),
    Effect.retry({
      while: isTransientCompleteRpcError,
      schedule: Schedule.exponential(Duration.millis(retryBaseMs)).pipe(
        Schedule.intersect(Schedule.recurs(retryCount)),
      ),
    }),
  )

  return Effect.either(attemptRpc).pipe(
    Effect.map((res) => {
      if (Either.isRight(res)) {
        if (options?.cacheKey) {
          options.readinessTracker?.markCompletionAcked(options.cacheKey)
        }
        return { acked: true }
      }
      const errMsg = `${res.left.procedure} (${res.left.code}): ${res.left.message}`
      if (options?.cacheKey) {
        options.readinessTracker?.recordUnackedCompletion(options.cacheKey, req, errMsg)
      }
      return { acked: false, error: errMsg }
    }),
  )
}

const classifyEdgeFailureStatus = (err: unknown): {
  readonly status: EdgeTaskResultStatus
  readonly message: string
} => {
  if (err instanceof ConnectorUnconfiguredError) {
    return {
      status: EdgeTaskResultStatus.NON_RETRYABLE_ERROR,
      message: err.message,
    }
  }
  if (err instanceof ConnectorDiscoveryError || err instanceof KubernetesDiscoveryError) {
    return {
      status: err.retryable
        ? EdgeTaskResultStatus.RETRYABLE_ERROR
        : EdgeTaskResultStatus.NON_RETRYABLE_ERROR,
      message: err.message,
    }
  }
  if (err instanceof ConnectorToolError) {
    if (err.message.toLowerCase().includes("precondition failed")) {
      return {
        status: EdgeTaskResultStatus.PRECONDITION_FAILED_STALE,
        message: err.message,
      }
    }
    return {
      status: err.retryable
        ? EdgeTaskResultStatus.RETRYABLE_ERROR
        : EdgeTaskResultStatus.NON_RETRYABLE_ERROR,
      message: err.message,
    }
  }
  const msg =
    typeof err === "object" &&
    err !== null &&
    "reason" in err &&
    typeof (err as { reason: unknown }).reason === "string"
      ? `${(err as { _tag?: string })._tag ?? "Error"}: ${(err as { reason: string }).reason}`
      : err instanceof Error
        ? err.message
        : String(err)
  return {
    status: EdgeTaskResultStatus.NON_RETRYABLE_ERROR,
    message: msg,
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

const verifyEdgeRemediationConvergence = (params: {
  readonly toolName: string
  readonly toolCtx: ToolExecutionContext
  readonly parsedInput: unknown
  readonly submitOutput: unknown
  readonly convergence?: EdgeConvergencePollConfig
}): Effect.Effect<
  unknown,
  unknown,
  SecretVault
> =>
  Effect.gen(function* () {
    const submitObj = isRecord(params.submitOutput) ? params.submitOutput : {}
    const inputObj = isRecord(params.parsedInput) ? params.parsedInput : {}
    const maxAttempts = Math.max(1, params.convergence?.maxAttempts ?? 12)
    const pollIntervalMs = Math.max(10, params.convergence?.pollIntervalMs ?? 2_500)
    const inputEndpoint =
      typeof inputObj["endpoint_url"] === "string" && inputObj["endpoint_url"].trim() !== ""
        ? inputObj["endpoint_url"].trim()
        : undefined

    // 1. PR / MR proposals (`K15`): explicitly propagate CHANGE_SUBMITTED (never mark converged!)
    if (
      params.toolName === "catalog.createRollbackPullRequest" ||
      params.toolName === "catalog.createRevertMergeRequest"
    ) {
      return {
        ...submitObj,
        outcome: "CHANGE_SUBMITTED",
        awaitingExternalMerge: true,
        converged: false,
      }
    }

    // 2. ArgoCD Rollback (`K01`): verify Synced + expected revision + Healthy via read-only GET!
    if (params.toolName === "argocd.rollbackToRevision") {
      const submitOutcome =
        typeof submitObj["outcome"] === "string" ? submitObj["outcome"] : ""
      if (submitOutcome === "DEGRADED" || submitOutcome === "FAILED") {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: params.toolCtx.connectorBindingId,
            toolName: params.toolName,
            message: `ArgoCD rollback reported ${submitOutcome} (health=${String(submitObj["healthStatus"] ?? "Unknown")}, sync=${String(submitObj["syncStatus"] ?? "Unknown")}, observedRevision=${String(submitObj["observedRevision"] ?? "")})`,
            retryable: false,
          }),
        )
      }
      const application = String(submitObj["application"] ?? inputObj["application"] ?? "")
      const expectedRevision = String(
        submitObj["targetRevision"] ?? inputObj["target_revision"] ?? "",
      )

      let lastResult:
        | {
            readonly outcome: string
            readonly healthStatus: string
            readonly syncStatus: string
            readonly observedRevision: string
            readonly reason?: string
          }
        | undefined

      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        const ver = yield* Effect.scoped(
          verifyArgoApplicationConvergence(params.toolCtx, {
            application,
            expectedRevision,
            ...(inputEndpoint ? { endpointUrl: inputEndpoint } : {}),
          }),
        )
        lastResult = ver
        if (ver.converged && ver.outcome === "CONVERGED") {
          return {
            ...submitObj,
            ...ver,
            syncedRevision: ver.observedRevision,
            outcome: "CONVERGED",
            converged: true,
          }
        }
        if (ver.outcome === "DEGRADED" || ver.outcome === "FAILED") {
          return yield* Effect.fail(
            new ConnectorToolError({
              connectorId: params.toolCtx.connectorBindingId,
              toolName: params.toolName,
              message: `ArgoCD convergence verification failed with ${ver.outcome}: ${ver.reason ?? `health=${ver.healthStatus}, sync=${ver.syncStatus}`}`,
              retryable: false,
            }),
          )
        }
        if (attempt < maxAttempts) {
          yield* Effect.sleep(Duration.millis(pollIntervalMs))
        }
      }

      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.toolCtx.connectorBindingId,
          toolName: params.toolName,
          message: `ArgoCD application "${application}" did not converge to revision "${expectedRevision}" after ${maxAttempts} check(s) (last outcome=${lastResult?.outcome ?? "PROGRESSING"}, detail=${lastResult?.reason ?? "still progressing"})`,
          retryable: true,
        }),
      )
    }

    const targetSidUri =
      typeof inputObj["target_sid_uri"] === "string"
        ? inputObj["target_sid_uri"]
        : ""
    // 3. Kubernetes workload rollouts (`K22`): verify observedGeneration & replica readiness!
    if (
      params.toolName === "k8s.rolloutRestart" ||
      params.toolName === "k8s.rolloutUndo" ||
      params.toolName === "k8s.scaleWorkload"
    ) {
      const namespace = String(submitObj["namespace"] ?? inputObj["namespace"] ?? "")
      const kind = (
        params.toolName === "k8s.rolloutUndo"
          ? "Deployment"
          : String(submitObj["kind"] ?? inputObj["kind"] ?? "Deployment")
      ) as "Deployment" | "StatefulSet" | "DaemonSet"
      const name = String(
        params.toolName === "k8s.rolloutUndo"
          ? (submitObj["deploymentName"] ?? inputObj["deployment_name"] ?? "")
          : (submitObj["name"] ?? inputObj["name"] ?? ""),
      )
      const targetGeneration =
        typeof submitObj["targetGeneration"] === "number"
          ? submitObj["targetGeneration"]
          : 1
      const expectedReplicas =
        params.toolName === "k8s.scaleWorkload" &&
        typeof inputObj["target_replicas"] === "number"
          ? inputObj["target_replicas"]
          : undefined
      const requirePositiveReplicas =
        params.toolName !== "k8s.scaleWorkload" || (expectedReplicas ?? 1) > 0

      let lastReason = "workload rollout still progressing"
      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        const ver = yield* Effect.scoped(
          verifyKubernetesWorkloadReady(params.toolCtx, {
            namespace,
            kind,
            name,
            targetGeneration,
            targetSidUri,
            ...(inputEndpoint ? { endpointUrl: inputEndpoint } : {}),
            requirePositiveReplicas,
            ...(expectedReplicas !== undefined ? { expectedReplicas } : {}),
          }),
        )
        if (ver.converged && ver.outcome === "CONVERGED") {
          return {
            ...submitObj,
            ...ver,
            outcome: "CONVERGED",
            converged: true,
          }
        }
        if (ver.outcome === "FAILED") {
          return yield* Effect.fail(
            new ConnectorToolError({
              connectorId: params.toolCtx.connectorBindingId,
              toolName: params.toolName,
              message: `Kubernetes ${kind}/${name} rollout failed: ${ver.reason ?? "deadline exceeded"}`,
              retryable: false,
            }),
          )
        }
        lastReason = ver.reason ?? lastReason
        if (attempt < maxAttempts) {
          yield* Effect.sleep(Duration.millis(pollIntervalMs))
        }
      }

      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.toolCtx.connectorBindingId,
          toolName: params.toolName,
          message: `Kubernetes ${kind}/${name} did not converge after ${maxAttempts} check(s): ${lastReason}`,
          retryable: true,
        }),
      )
    }

    // 4. Kubernetes Pod deletion (`K23`): verify controller spawned a healthy Ready replacement Pod!
    if (params.toolName === "k8s.deletePod") {
      const namespace = String(submitObj["namespace"] ?? inputObj["namespace"] ?? "")
      const deletedPodName = String(
        submitObj["deletedPodName"] ?? inputObj["pod_name"] ?? "",
      )
      const deletedPodUid =
        typeof submitObj["deletedPodUid"] === "string" &&
        submitObj["deletedPodUid"].trim() !== ""
          ? submitObj["deletedPodUid"].trim()
          : undefined
      const controllerOwnerKind = String(
        submitObj["controllerOwnerKind"] ?? "ReplicaSet",
      ) as "ReplicaSet" | "StatefulSet" | "DaemonSet"
      const controllerOwnerName = String(submitObj["controllerOwnerName"] ?? "")

      let lastReason = "replacement pod not yet ready"
      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        const ver = yield* Effect.scoped(
          verifyControllerPodReplacementReady(params.toolCtx, {
            targetSidUri,
            namespace,
            deletedPodName,
            ...(deletedPodUid ? { deletedPodUid } : {}),
            controllerOwnerKind,
            controllerOwnerName,
            ...(inputEndpoint ? { endpointUrl: inputEndpoint } : {}),
          }),
        )
        if (ver.converged && ver.outcome === "CONVERGED") {
          return {
            ...submitObj,
            ...ver,
            outcome: "CONVERGED",
            converged: true,
          }
        }
        if (ver.outcome === "FAILED") {
          return yield* Effect.fail(
            new ConnectorToolError({
              connectorId: params.toolCtx.connectorBindingId,
              toolName: params.toolName,
              message: `Replacement pod verification failed after deleting ${namespace}/${deletedPodName}: ${ver.reason ?? "replacement failed"}`,
              retryable: false,
            }),
          )
        }
        lastReason = ver.reason ?? lastReason
        if (attempt < maxAttempts) {
          yield* Effect.sleep(Duration.millis(pollIntervalMs))
        }
      }

      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.toolCtx.connectorBindingId,
          toolName: params.toolName,
          message: `Replacement pod for ${namespace}/${deletedPodName} did not become Ready after ${maxAttempts} check(s): ${lastReason}`,
          retryable: true,
        }),
      )
    }

    return params.submitOutput
  })

const EdgeTopologyDiscoveryInputSchema = Schema.Struct({
  connector_type: Schema.String.pipe(Schema.minLength(1)),
  config_payload_json: Schema.optional(Schema.String),
})

const executeEdgeTopologyDiscoveryTask = (params: {
  readonly tenantId: string
  readonly task: EdgeTaskEnvelope
  readonly parsedInput: unknown
  readonly allowLoopbackForLocalTest: boolean
}): Effect.Effect<
  {
    readonly acceptedAssertions: number
    readonly connectorType: string
  },
  unknown,
  OpenMspRpc | SecretVault
> =>
  Effect.scoped(
    Effect.gen(function* () {
      const decoded = yield* Schema.decodeUnknown(EdgeTopologyDiscoveryInputSchema)(
        params.parsedInput,
      ).pipe(
        Effect.mapError(
          (err) =>
            new ConnectorToolError({
              connectorId: params.task.connectorBindingId,
              toolName: "openmsp.discoverTopology",
              message: `Invalid openmsp.discoverTopology input: ${err.message}`,
              retryable: false,
            }),
        ),
      )

      const connector = DAY1_CONNECTOR_REGISTRY.find(
        (c) => c.id === decoded.connector_type,
      )
      if (!connector || !connector.discoverTopology) {
        return {
          acceptedAssertions: 0,
          connectorType: decoded.connector_type,
        }
      }

      const rawConfig = yield* Effect.try({
        try: () => JSON.parse(decoded.config_payload_json || "{}") as unknown,
        catch: (err) =>
          new ConnectorToolError({
            connectorId: params.task.connectorBindingId,
            toolName: "openmsp.discoverTopology",
            message: `Invalid ConnectorBinding config_payload_json: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      const validatedCfg = yield* Schema.decodeUnknown(connector.configSchema)(
        rawConfig,
        { onExcessProperty: "error" },
      ).pipe(
        Effect.mapError(
          (err) =>
            new ConnectorToolError({
              connectorId: params.task.connectorBindingId,
              toolName: "openmsp.discoverTopology",
              message: `Invalid configSchema for ${connector.id}: ${err.message}`,
              retryable: false,
            }),
        ),
      )

      const transportLayer = params.allowLoopbackForLocalTest
        ? Layer.succeed(ConnectorHttpTransportConfig, {
            allowLoopbackForLocalTest: true,
          })
        : Layer.empty

      const rawCfgMap = (rawConfig ?? {}) as Record<string, unknown>
      const configuredEndpoint =
        params.task.configuredEndpointUrl && params.task.configuredEndpointUrl.trim() !== ""
          ? params.task.configuredEndpointUrl.trim()
          : typeof rawCfgMap["api_server_url"] === "string" && rawCfgMap["api_server_url"].trim() !== ""
            ? rawCfgMap["api_server_url"].trim()
            : typeof rawCfgMap["endpoint_url"] === "string" && rawCfgMap["endpoint_url"].trim() !== ""
              ? rawCfgMap["endpoint_url"].trim()
              : typeof rawCfgMap["server"] === "string" && rawCfgMap["server"].trim() !== ""
                ? rawCfgMap["server"].trim()
                : typeof rawCfgMap["url"] === "string" && rawCfgMap["url"].trim() !== ""
                  ? rawCfgMap["url"].trim()
                  : undefined

      const rawAuthMode = params.task.authMode?.trim() || (typeof rawCfgMap["auth_mode"] === "string" ? rawCfgMap["auth_mode"].trim() : "")
      const resolvedAuthMode =
        rawAuthMode === "in_cluster_service_account" ||
        rawAuthMode === "kubeconfig_bearer_secret"
          ? rawAuthMode
          : undefined

      const assertions = yield* connector
        .discoverTopology(
          {
            tenantId: params.tenantId,
            connectorBindingId: params.task.connectorBindingId,
            executionPlane: "EDGE_MTLS",
            secretRefUri: params.task.secretRefUri,
            ...(configuredEndpoint ? { configuredEndpointUrl: configuredEndpoint } : {}),
            ...(resolvedAuthMode ? { authMode: resolvedAuthMode } : {}),
          },
          validatedCfg,
        )
        .pipe(Effect.provide(transportLayer))

      if (assertions.length === 0) {
        return {
          acceptedAssertions: 0,
          connectorType: connector.id,
        }
      }

      const streamRes = yield* streamEdgeAssertionsToGateway({
        connectorBindingId: params.task.connectorBindingId,
        assertions,
      })

      return {
        acceptedAssertions: streamRes.totalAccepted,
        connectorType: connector.id,
      }
    }),
  )

/**
 * Builds an Edge Worker MCP tool registry combining Day-1 connectors with any operator-pinned
 * `OPENMSP_EDGE_STDIO_ALLOWLIST_JSON` (`stdio.<serverId>`) binaries.
 */
export const buildEdgeToolRegistry = (
  stdioAllowlist?: ReadonlyMap<string, AllowlistedStdioMcpBinary>,
  extraTools?: ReadonlyArray<McpToolDefinition<any, any, any, any>>,
): ReadonlyMap<string, McpToolDefinition<any, any, any, any>> => {
  const merged = new Map<string, McpToolDefinition<any, any, any, any>>(
    DAY1_MCP_TOOLS_BY_NAME,
  )
  if (stdioAllowlist) {
    for (const serverId of stdioAllowlist.keys()) {
      const bridged = bridgeExternalMcpToolToGatedDefinition({
        openMspToolName: `stdio.${serverId}`,
        remoteToolName: serverId,
        description: `Operator-allowlisted Edge stdio MCP tool (${serverId})`,
        mutationClass: "destructive",
        transportSpec: {
          transport: "stdio",
          allowlistedServerId: serverId,
          stdioAllowlist,
        },
      })
      merged.set(bridged.name, bridged)
    }
  }
  if (extraTools) {
    for (const t of extraTools) {
      merged.set(t.name, t)
    }
  }
  return merged
}

/**
 * Executes a single polled `EdgeTaskEnvelope` (`M3-Q5` + `M3H-Q4` + `M3H-Q9` + `K01/K04/K14/K15/K22/K23`):
 *   - Deduplicates against local completion cache (`(tenantId, idempotencyKey)`) AND caches
 *     provider mutation submission receipts so convergence retries never repeat external mutations
 *   - Supports built-in `read_only` `openmsp.discoverTopology` tasks streaming assertions via `StreamEdgeAssertions`
 *   - Verifies the Control Plane's `kid` Ed25519 asymmetric capability signature + RFC-8785 JCS SHA-256 locally
 *   - Leases local customer-VPC secrets (`edge-secret://`, `k8s-secret://`, `edge-openbao://`)
 *   - Verifies live post-mutation convergence (ArgoCD `Synced`+`Healthy`, Kubernetes rollout/replacement readiness)
 *     before reporting `SUCCEEDED`, and propagates `CHANGE_SUBMITTED` for PR/MR tools
 *   - Runs a concurrent `HeartbeatEdgeTask` fiber with bounded RPC timeout that immediately
 *     `Fiber.interrupt`s the tool + convergence fiber if the Control Plane asserts `cancelRequested === true`
 *   - Reports terminal `CompleteEdgeTask` over SPIFFE mTLS `:8444` with bounded timeout and
 *     tracks unacknowledged receipts in `EdgeReadinessTracker` for `/readyz` 503 degradation
 */
export const executePolledEdgeTask = (
  options: ExecuteEdgeTaskOptions,
): Effect.Effect<
  ExecutedEdgeTaskOutcome,
  never,
  OpenMspRpc | SecretVault | CapabilityVerifier
> =>
  Effect.scoped(
    Effect.gen(function* () {
      const rpc = yield* OpenMspRpc
      const registry = options.toolRegistry ?? DAY1_MCP_TOOLS_BY_NAME
      const heartbeatMs = Math.max(25, options.heartbeatIntervalMs ?? 5_000)
      const heartbeatTimeoutMs =
        options.heartbeatTimeoutMs ?? DEFAULT_EDGE_HEARTBEAT_TIMEOUT_MS
      const completeOpts = {
        ...(options.readinessTracker
          ? { readinessTracker: options.readinessTracker }
          : {}),
        ...(options.completeTimeoutMs !== undefined
          ? { timeoutMs: options.completeTimeoutMs }
          : {}),
        ...(options.completeRetryCount !== undefined
          ? { retryCount: options.completeRetryCount }
          : {}),
        ...(options.completeRetryBaseMs !== undefined
          ? { retryBaseMs: options.completeRetryBaseMs }
          : {}),
      }

      const task = options.task
      const cacheKey = buildCompletionCacheKey(options.tenantId, task)
      const cached = getCachedEdgeTaskOutcome(cacheKey, Date.now())
      if (cached) {
        const ack = yield* reportCompleteEdgeTaskWithRetry(
          rpc,
          {
            aeadSealedTaskToken: task.aeadSealedTaskToken,
            status: cached.status,
            outputSummary: cached.outputSummaryJson
              ? new TextEncoder().encode(cached.outputSummaryJson)
              : new Uint8Array(),
            errorMessage: cached.errorMessage,
          },
          { ...completeOpts, cacheKey },
        )
        return { ...cached, completionAcked: ack.acked }
      }

      let parsedInput: unknown = {}
      try {
        parsedInput = JSON.parse(task.toolInputJson || "{}")
      } catch (parseErr) {
        const errMsg = `Malformed EdgeTask tool_input_json: ${parseErr instanceof Error ? parseErr.message : String(parseErr)}`
        const ack = yield* reportCompleteEdgeTaskWithRetry(
          rpc,
          {
            aeadSealedTaskToken: task.aeadSealedTaskToken,
            status: EdgeTaskResultStatus.NON_RETRYABLE_ERROR,
            outputSummary: new Uint8Array(),
            errorMessage: errMsg,
          },
          { ...completeOpts, cacheKey },
        )
        return {
          status: EdgeTaskResultStatus.NON_RETRYABLE_ERROR,
          outputSummaryJson: "",
          errorMessage: errMsg,
          completionAcked: ack.acked,
        }
      }

      const isDiscoveryTask = task.mcpToolName === "openmsp.discoverTopology"
      const tool = isDiscoveryTask ? undefined : registry.get(task.mcpToolName)
      if (!isDiscoveryTask && !tool) {
        const errMsg = `Unregistered Edge MCP tool "${task.mcpToolName}"`
        const ack = yield* reportCompleteEdgeTaskWithRetry(
          rpc,
          {
            aeadSealedTaskToken: task.aeadSealedTaskToken,
            status: EdgeTaskResultStatus.NON_RETRYABLE_ERROR,
            outputSummary: new Uint8Array(),
            errorMessage: errMsg,
          },
          { ...completeOpts, cacheKey },
        )
        return {
          status: EdgeTaskResultStatus.NON_RETRYABLE_ERROR,
          outputSummaryJson: "",
          errorMessage: errMsg,
          completionAcked: ack.acked,
        }
      }

      const ambientTransportOpt = yield* Effect.serviceOption(ConnectorHttpTransportConfig)
      const transportLayer =
        ambientTransportOpt._tag === "Some"
          ? Layer.succeed(ConnectorHttpTransportConfig, {
              ...ambientTransportOpt.value,
              ...(options.allowLoopbackForLocalTest !== undefined
                ? { allowLoopbackForLocalTest: options.allowLoopbackForLocalTest }
                : {}),
            })
          : options.allowLoopbackForLocalTest
            ? Layer.succeed(ConnectorHttpTransportConfig, {
                allowLoopbackForLocalTest: true,
              })
            : Layer.empty

      const taskAuthMode =
        task.authMode === "in_cluster_service_account" ||
        task.authMode === "kubeconfig_bearer_secret"
          ? task.authMode
          : undefined

      const toolCtx: ToolExecutionContext = {
        tenantId: options.tenantId,
        connectorBindingId: task.connectorBindingId,
        executionPlane: "EDGE_MTLS",
        secretRefUri: task.secretRefUri,
        ...(task.kubernetesScope
          ? { kubernetesScope: task.kubernetesScope }
          : {}),
        ...(task.configuredEndpointUrl &&
        task.configuredEndpointUrl.trim() !== ""
          ? { configuredEndpointUrl: task.configuredEndpointUrl.trim() }
          : {}),
        ...(taskAuthMode ? { authMode: taskAuthMode } : {}),
        ...(task.idempotencyKey ? { idempotencyKey: task.idempotencyKey } : {}),
        ...(task.actionCapabilityToken
          ? { actionCapabilityToken: Redacted.make(task.actionCapabilityToken) }
          : {}),
        ...(task.expectedTargetPreconditionRevision
          ? {
              expectedPreconditionRevision:
                task.expectedTargetPreconditionRevision,
            }
          : {}),
      }

      let cancelledByControlPlane = false

      const executionEffect: Effect.Effect<
        unknown,
        unknown,
        OpenMspRpc | SecretVault | CapabilityVerifier
      > = isDiscoveryTask
        ? executeEdgeTopologyDiscoveryTask({
            tenantId: options.tenantId,
            task,
            parsedInput,
            allowLoopbackForLocalTest: options.allowLoopbackForLocalTest === true,
          })
        : Effect.gen(function* () {
            const existingSubmitReceipt = getSubmittedEdgeReceipt(cacheKey, Date.now())
            const submitOutput =
              existingSubmitReceipt ??
              (yield* executeGatedMcpTool(tool!, toolCtx, parsedInput))

            if (isRecord(submitOutput) && tool!.mutationClass !== "read_only") {
              recordSubmittedEdgeReceipt(cacheKey, submitOutput, Date.now())
            }

            return yield* verifyEdgeRemediationConvergence({
              toolName: task.mcpToolName,
              toolCtx,
              parsedInput,
              submitOutput,
              ...(options.convergence ? { convergence: options.convergence } : {}),
            })
          }).pipe(Effect.provide(transportLayer))

      const toolFiber = yield* Effect.forkScoped(executionEffect)

      const heartbeatLoop = Effect.gen(function* () {
        while (true) {
          yield* Effect.sleep(Duration.millis(heartbeatMs))
          const beatOpt = yield* withBoundedRpcTimeout(
            "EdgeGatewayService.HeartbeatEdgeTask",
            heartbeatTimeoutMs,
            (signal) =>
              rpc.edgeGateway.heartbeatEdgeTask(
                {
                  aeadSealedTaskToken: task.aeadSealedTaskToken,
                  progressDetail: `executing:${task.mcpToolName}@${options.workerInstanceId}`,
                },
                { signal },
              ),
          ).pipe(Effect.option)

          if (Option.isSome(beatOpt) && beatOpt.value.cancelRequested) {
            cancelledByControlPlane = true
            yield* Fiber.interrupt(toolFiber)
            return
          }
        }
      })

      const heartbeatFiber = yield* Effect.forkScoped(heartbeatLoop)
      const exit = yield* Fiber.await(toolFiber)
      yield* Fiber.interrupt(heartbeatFiber)

      if (cancelledByControlPlane || Exit.isInterrupted(exit)) {
        const cancelMsg =
          "EdgeTask execution interrupted due to Control Plane cancelRequested"
        const outcome: ExecutedEdgeTaskOutcome = {
          status: EdgeTaskResultStatus.CANCELLED,
          outputSummaryJson: "",
          errorMessage: cancelMsg,
        }
        submittedEdgeReceipts.delete(cacheKey)
        recordCachedEdgeTaskOutcome(cacheKey, outcome, Date.now())
        const ack = yield* reportCompleteEdgeTaskWithRetry(
          rpc,
          {
            aeadSealedTaskToken: task.aeadSealedTaskToken,
            status: EdgeTaskResultStatus.CANCELLED,
            outputSummary: new Uint8Array(),
            errorMessage: cancelMsg,
          },
          { ...completeOpts, cacheKey },
        )
        return { ...outcome, completionAcked: ack.acked }
      }

      if (Exit.isSuccess(exit)) {
        const summaryStr = JSON.stringify(exit.value).slice(0, 16_384)
        const outcome: ExecutedEdgeTaskOutcome = {
          status: EdgeTaskResultStatus.SUCCEEDED,
          outputSummaryJson: summaryStr,
          errorMessage: "",
        }
        submittedEdgeReceipts.delete(cacheKey)
        recordCachedEdgeTaskOutcome(cacheKey, outcome, Date.now())
        const ack = yield* reportCompleteEdgeTaskWithRetry(
          rpc,
          {
            aeadSealedTaskToken: task.aeadSealedTaskToken,
            status: EdgeTaskResultStatus.SUCCEEDED,
            outputSummary: new TextEncoder().encode(summaryStr),
            errorMessage: "",
          },
          { ...completeOpts, cacheKey },
        )
        return { ...outcome, completionAcked: ack.acked }
      }

      const failureOpt = Cause.failureOption(exit.cause)
      const classified = Option.isSome(failureOpt)
        ? classifyEdgeFailureStatus(failureOpt.value)
        : {
            status: EdgeTaskResultStatus.NON_RETRYABLE_ERROR,
            message: Cause.pretty(exit.cause).slice(0, 400),
          }

      const outcome: ExecutedEdgeTaskOutcome = {
        status: classified.status,
        outputSummaryJson: "",
        errorMessage: classified.message,
      }
      if (classified.status !== EdgeTaskResultStatus.RETRYABLE_ERROR) {
        submittedEdgeReceipts.delete(cacheKey)
        recordCachedEdgeTaskOutcome(cacheKey, outcome, Date.now())
      }
      const ack = yield* reportCompleteEdgeTaskWithRetry(
        rpc,
        {
          aeadSealedTaskToken: task.aeadSealedTaskToken,
          status: classified.status,
          outputSummary: new Uint8Array(),
          errorMessage: classified.message.slice(0, 1024),
        },
        { ...completeOpts, cacheKey },
      )

      return { ...outcome, completionAcked: ack.acked }
    }),
  )

/**
 * Reconciles any retained unacknowledged `CompleteEdgeTask` receipts (`K14`).
 */
export const flushPendingEdgeCompletions = (params: {
  readonly readinessTracker: EdgeReadinessTracker
  readonly completeTimeoutMs?: number
}): Effect.Effect<number, never, OpenMspRpc> =>
  Effect.gen(function* () {
    const rpc = yield* OpenMspRpc
    const pending = params.readinessTracker.getPendingCompletions()
    let ackedCount = 0
    for (const entry of pending) {
      const res = yield* reportCompleteEdgeTaskWithRetry(rpc, entry.req, {
        cacheKey: entry.cacheKey,
        readinessTracker: params.readinessTracker,
        timeoutMs: params.completeTimeoutMs ?? DEFAULT_EDGE_COMPLETE_TIMEOUT_MS,
        retryCount: 1,
        retryBaseMs: 50,
      })
      if (res.acked) {
        ackedCount += 1
      }
    }
    return ackedCount
  })

/**
 * Polls once from `EdgeGatewayService.PollEdgeTask` with a bounded RPC deadline (`K14`)
 * and returns a discriminated `EdgePollCycleResult`:
 *   - `{ kind: "idle" }`: poll succeeded and queue was empty
 *   - `{ kind: "executed", outcome }`: poll succeeded and leased task was executed
 *   - `{ kind: "error", error }`: poll failed or timed out (NEVER masked as idle!)
 */
export const pollAndExecuteSingleEdgeTask = (params: {
  readonly tenantId: string
  readonly workerInstanceId: string
  readonly pollTimeoutMs?: number
  readonly heartbeatIntervalMs?: number
  readonly heartbeatTimeoutMs?: number
  readonly completeTimeoutMs?: number
  readonly completeRetryCount?: number
  readonly completeRetryBaseMs?: number
  readonly convergence?: EdgeConvergencePollConfig
  readonly readinessTracker?: EdgeReadinessTracker
  readonly toolRegistry?: ReadonlyMap<string, McpToolDefinition<any, any, any, any>>
  readonly allowLoopbackForLocalTest?: boolean
}): Effect.Effect<
  EdgePollCycleResult,
  never,
  OpenMspRpc | SecretVault | CapabilityVerifier
> =>
  Effect.gen(function* () {
    const rpc = yield* OpenMspRpc
    if (
      params.readinessTracker &&
      params.readinessTracker.getPendingCompletions().length > 0
    ) {
      yield* flushPendingEdgeCompletions({
        readinessTracker: params.readinessTracker,
        ...(params.completeTimeoutMs !== undefined
          ? { completeTimeoutMs: params.completeTimeoutMs }
          : {}),
      })
    }

    const pollTimeoutMs = params.pollTimeoutMs ?? DEFAULT_EDGE_POLL_TIMEOUT_MS
    const polledEither = yield* Effect.either(
      withBoundedRpcTimeout(
        "EdgeGatewayService.PollEdgeTask",
        pollTimeoutMs,
        (signal) =>
          rpc.edgeGateway.pollEdgeTask(
            { workerInstanceId: params.workerInstanceId },
            { signal },
          ),
      ),
    )

    if (Either.isLeft(polledEither)) {
      params.readinessTracker?.recordPollError(polledEither.left.message)
      return {
        kind: "error" as const,
        error: polledEither.left,
      }
    }

    params.readinessTracker?.recordPollSuccess()
    const polled = polledEither.right
    if (!polled.hasTask || !polled.task) {
      return { kind: "idle" as const }
    }

    const outcome = yield* executePolledEdgeTask({
      tenantId: params.tenantId,
      workerInstanceId: params.workerInstanceId,
      task: polled.task,
      ...(params.heartbeatIntervalMs !== undefined
        ? { heartbeatIntervalMs: params.heartbeatIntervalMs }
        : {}),
      ...(params.heartbeatTimeoutMs !== undefined
        ? { heartbeatTimeoutMs: params.heartbeatTimeoutMs }
        : {}),
      ...(params.completeTimeoutMs !== undefined
        ? { completeTimeoutMs: params.completeTimeoutMs }
        : {}),
      ...(params.completeRetryCount !== undefined
        ? { completeRetryCount: params.completeRetryCount }
        : {}),
      ...(params.completeRetryBaseMs !== undefined
        ? { completeRetryBaseMs: params.completeRetryBaseMs }
        : {}),
      ...(params.convergence ? { convergence: params.convergence } : {}),
      ...(params.readinessTracker
        ? { readinessTracker: params.readinessTracker }
        : {}),
      ...(params.toolRegistry ? { toolRegistry: params.toolRegistry } : {}),
      ...(params.allowLoopbackForLocalTest
        ? { allowLoopbackForLocalTest: true }
        : {}),
    })

    return {
      kind: "executed" as const,
      outcome,
    }
  })

/**
 * Streams chunked SID topology assertions over HTTP/2 client-streaming
 * `EdgeGatewayService.StreamEdgeAssertions` (`M3-Q5`) with bounded timeout.
 */
export const streamEdgeAssertionsToGateway = (params: {
  readonly connectorBindingId: string
  readonly assertions: ReadonlyArray<MessageInitShape<typeof GraphAssertionInputSchema>>
  readonly maxChunkSize?: number
  readonly timeoutMs?: number
}): Effect.Effect<StreamEdgeAssertionsResponse, Error, OpenMspRpc> =>
  Effect.gen(function* () {
    const rpc = yield* OpenMspRpc
    const chunks = chunkGraphAssertions(params.assertions, params.maxChunkSize ?? 250)
    const idempotencyPrefix = `edge-stream-${params.connectorBindingId}-${newUuidV7()}`
    const timeoutMs = Math.max(1_000, params.timeoutMs ?? DEFAULT_EDGE_STREAM_TIMEOUT_MS)

    async function* generateFrames() {
      for (const [idx, chunk] of chunks.entries()) {
        yield {
          idempotencyKey: `${idempotencyPrefix}-${idx}`,
          connectorBindingId: params.connectorBindingId,
          chunkIndex: idx,
          assertions: [...chunk],
        }
      }
    }

    return yield* Effect.tryPromise({
      try: (signal) => {
        const timeoutSignal = AbortSignal.timeout(timeoutMs)
        const combined =
          typeof AbortSignal.any === "function"
            ? AbortSignal.any([signal, timeoutSignal])
            : timeoutSignal
        return rpc.edgeGateway.streamEdgeAssertions(generateFrames(), {
          signal: combined,
        })
      },
      catch: (err) => (err instanceof Error ? err : new Error(String(err))),
    })
  })

/**
 * Serves `/livez` (process liveness independent of upstream connectivity) and `/readyz`
 * (HTTP 200 when healthy; HTTP 503 when `EdgeReadinessTracker` reports sustained poll
 * errors, unacknowledged completion receipts, or poll staleness, `K14`).
 */
export const acquireEdgeHealthServer = (
  port: number,
  getMeta?: () => Record<string, unknown>,
  getReadiness?: () => EdgeReadinessSnapshot,
) =>
  Effect.acquireRelease(
    Effect.async<Server, Error>((resume) => {
      const srv = createServer((req, res) => {
        const urlPath = (req.url ?? "/").split("?")[0] ?? "/"
        if (req.method === "GET" && (urlPath === "/livez" || urlPath === "/healthz")) {
          const meta = getMeta ? getMeta() : {}
          res.writeHead(200, {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
          })
          res.end(
            JSON.stringify({
              status: "ok",
              service: "openmsp-edge-worker",
              connectorsReady: DAY1_CONNECTOR_REGISTRY.length,
              ...meta,
            }),
          )
          return
        }
        if (req.method === "GET" && urlPath === "/readyz") {
          const meta = getMeta ? getMeta() : {}
          const readiness = getReadiness ? getReadiness() : undefined
          const isReady =
            readiness !== undefined
              ? readiness.ready
              : meta["ready"] !== false
          res.writeHead(isReady ? 200 : 503, {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
          })
          res.end(
            JSON.stringify({
              status: isReady ? "ok" : "not_ready",
              ready: isReady,
              service: "openmsp-edge-worker",
              connectorsReady: DAY1_CONNECTOR_REGISTRY.length,
              ...(readiness ?? {}),
              ...meta,
            }),
          )
          return
        }
        res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" })
        res.end(JSON.stringify({ error: "not_found" }))
      })
      srv.once("error", (err) => resume(Effect.fail(err)))
      srv.listen(port, "0.0.0.0", () => resume(Effect.succeed(srv)))
    }),
    (srv) =>
      Effect.async<void>((resume) => {
        srv.close(() => resume(Effect.void))
      }),
  )

export const parseStdioAllowlistFromJson = (
  rawJson: string | undefined,
): ReadonlyMap<string, AllowlistedStdioMcpBinary> => {
  if (!rawJson || !rawJson.trim()) {
    return new Map()
  }
  const parsed = JSON.parse(rawJson) as Record<
    string,
    {
      command: string
      args?: Array<string>
      secretEnvMappings?: Record<string, string>
    }
  >
  const out = new Map<string, AllowlistedStdioMcpBinary>()
  for (const [id, entry] of Object.entries(parsed)) {
    if (entry && typeof entry.command === "string" && entry.command.trim() !== "") {
      const cmd = entry.command.trim()
      if (!path.isAbsolute(cmd)) {
        throw new Error(
          `OPENMSP_EDGE_STDIO_ALLOWLIST_JSON entry "${id}" command "${cmd}" must be an absolute filesystem path`,
        )
      }
      out.set(id, {
        command: cmd,
        args: Array.isArray(entry.args) ? entry.args.map(String) : [],
        ...(entry.secretEnvMappings
          ? { secretEnvMappings: entry.secretEnvMappings }
          : {}),
      })
    }
  }
  return out
}

export const resolvePinnedOrTofuEd25519VerifierInput = (params: {
  readonly pinnedPubKeyEnv: string | undefined
  readonly pinnedPubKeyRingEnv: string | undefined
  readonly profileEnv: string | undefined
  readonly allowTofuEnv: string | undefined
  readonly edgeGatewayUrl: string
  readonly mtls: NodeSpiffeMtlsOptions
  readonly fetchKeyRingFn?: typeof fetchEdgeGatewayEd25519KeyRing
}): Effect.Effect<Ed25519KeyRingInput, Error> =>
  Effect.gen(function* () {
    const ringRaw = (params.pinnedPubKeyRingEnv ?? "").trim()
    const singleRaw = (params.pinnedPubKeyEnv ?? "").trim()
    if (ringRaw && singleRaw) {
      return {
        defaultPublicKey: singleRaw,
        publicKeyRing:
          ringRaw.startsWith("{")
            ? (JSON.parse(ringRaw) as Record<string, string>)
            : Object.fromEntries(
                ringRaw
                  .split(",")
                  .map((s) => s.trim())
                  .filter(Boolean)
                  .map((s) => {
                    const idx = s.indexOf(":")
                    return idx > 0
                      ? [s.slice(0, idx).trim(), s.slice(idx + 1).trim()]
                      : ["cap-ed25519-v1", s]
                  }),
              ),
      }
    }
    if (ringRaw) {
      return ringRaw
    }
    if (singleRaw) {
      return singleRaw
    }

    const profile = (params.profileEnv ?? "").trim()
    const allowTofu =
      profile === "k3d-dev" || (params.allowTofuEnv ?? "").trim() === "true"
    if (!allowTofu) {
      return yield* Effect.fail(
        new Error(
          "OPENMSP_CAPABILITY_ED25519_PUBLIC_KEY (or OPENMSP_CAPABILITY_ED25519_PUBLIC_KEYS) must be explicitly pinned on customer-VPC Edge Workers outside k3d-dev",
        ),
      )
    }

    const doFetch = params.fetchKeyRingFn ?? fetchEdgeGatewayEd25519KeyRing
    const advertised = yield* Effect.tryPromise({
      try: () => doFetch(params.edgeGatewayUrl, params.mtls),
      catch: (err) => (err instanceof Error ? err : new Error(String(err))),
    })
    return {
      defaultPublicKey: advertised.defaultPublicKey,
      publicKeyRing: advertised.publicKeyRing,
    }
  })

export const startEdgeWorkerDaemon = Effect.scoped(
  Effect.gen(function* () {
    const edgeGatewayUrl = (
      process.env["OPENMSP_EDGE_GATEWAY_URL"] ?? "https://localhost:8444"
    ).trim()
    const certFile =
      process.env["OPENMSP_EDGE_TLS_CERT_FILE"] ??
      "/var/run/secrets/openmsp-spiffe/tls.crt"
    const keyFile =
      process.env["OPENMSP_EDGE_TLS_KEY_FILE"] ??
      "/var/run/secrets/openmsp-spiffe/tls.key"
    const caFile =
      process.env["OPENMSP_EDGE_SPIFFE_CA_FILE"] ??
      "/var/run/secrets/openmsp-spiffe/ca.crt"
    const tlsServername = (
      process.env["OPENMSP_EDGE_TLS_SERVERNAME"] ?? ""
    ).trim()

    for (const f of [certFile, keyFile, caFile]) {
      if (!existsSync(f)) {
        return yield* Effect.fail(
          new Error(`Required SPIFFE mTLS file does not exist: ${f}`),
        )
      }
    }

    const secretMountDir =
      process.env["OPENMSP_EDGE_SECRET_MOUNT_DIR"] ??
      "/var/run/secrets/openmsp-edge-secrets"
    const edgeOpenBaoAddr = (process.env["OPENMSP_EDGE_OPENBAO_ADDR"] ?? "").trim()
    const edgeOpenBaoTokenFile = (
      process.env["OPENMSP_EDGE_OPENBAO_TOKEN_FILE"] ?? ""
    ).trim()
    const workerInstanceId =
      process.env["OPENMSP_EDGE_WORKER_ID"]?.trim() || generateDefaultEdgeWorkerId()
    const pollIntervalMs = Math.max(
      100,
      Number.parseInt(process.env["OPENMSP_EDGE_POLL_INTERVAL_MS"] ?? "1000", 10) ||
        1000,
    )
    const heartbeatIntervalMs = Math.max(
      250,
      Number.parseInt(
        process.env["OPENMSP_EDGE_HEARTBEAT_INTERVAL_MS"] ?? "5000",
        10,
      ) || 5000,
    )
    const rpcTimeoutMs = Math.max(
      500,
      Number.parseInt(process.env["OPENMSP_EDGE_RPC_TIMEOUT_MS"] ?? "10000", 10) ||
        DEFAULT_EDGE_POLL_TIMEOUT_MS,
    )
    const allowLoopback =
      process.env["OPENMSP_ALLOW_LOOPBACK_FOR_LOCAL_TEST"] === "true"
    const healthPort =
      Number.parseInt(process.env["OPENMSP_EDGE_HEALTH_PORT"] ?? "8082", 10) ||
      8082

    const stdioAllowlist = yield* Effect.try({
      try: () =>
        parseStdioAllowlistFromJson(
          process.env["OPENMSP_EDGE_STDIO_ALLOWLIST_JSON"],
        ),
      catch: (err) => (err instanceof Error ? err : new Error(String(err))),
    })
    const toolRegistry = buildEdgeToolRegistry(stdioAllowlist)
    const readinessTracker = new EdgeReadinessTracker({
      maxConsecutivePollErrors:
        Number.parseInt(
          process.env["OPENMSP_EDGE_MAX_CONSECUTIVE_POLL_ERRORS"] ?? "3",
          10,
        ) || 3,
      maxUnackedCompletions:
        Number.parseInt(
          process.env["OPENMSP_EDGE_MAX_UNACKED_COMPLETIONS"] ?? "1",
          10,
        ) || 1,
      maxPollStalenessMs: Math.max(30_000, pollIntervalMs * 10),
    })

    const spiffeManager = yield* Effect.acquireRelease(
      Effect.sync(
        () =>
          new HotReloadingSpiffeRpcManager(edgeGatewayUrl, {
            certFile,
            keyFile,
            caFile,
            ...(tlsServername ? { servername: tlsServername } : {}),
          }),
      ),
      (mgr) => Effect.sync(() => mgr.close()),
    )

    const initial = spiffeManager.reloadIfNeeded()

    const verifierKeyInput = yield* resolvePinnedOrTofuEd25519VerifierInput({
      pinnedPubKeyEnv: process.env["OPENMSP_CAPABILITY_ED25519_PUBLIC_KEY"],
      pinnedPubKeyRingEnv: process.env["OPENMSP_CAPABILITY_ED25519_PUBLIC_KEYS"],
      profileEnv: process.env["OPENMSP_PROFILE"],
      allowTofuEnv: process.env["OPENMSP_ALLOW_TOFU_CAPABILITY_PUBKEY"],
      edgeGatewayUrl,
      mtls: initial.mtls,
    })

    const verifierLayer = makeEd25519CapabilityVerifierLayer(verifierKeyInput)
    const vaultLayer = makeCompositeEdgeSecretVaultLayer({
      mountRootDir: secretMountDir,
      ...(edgeOpenBaoAddr
        ? {
            edgeOpenBao: {
              openBaoAddr: edgeOpenBaoAddr,
              getVaultToken: () =>
                edgeOpenBaoTokenFile && existsSync(edgeOpenBaoTokenFile)
                  ? readFileSync(edgeOpenBaoTokenFile, "utf8").trim()
                  : (process.env["OPENMSP_EDGE_OPENBAO_TOKEN"] ?? "").trim(),
            },
          }
        : {}),
    })

    // Read cached SPIFFE identity & readiness snapshot from RAM — zero disk I/O on `/livez` & `/readyz`!
    yield* acquireEdgeHealthServer(
      healthPort,
      () => {
        const cached = spiffeManager.getCurrentIdentity() ?? initial.identity
        return {
          workerInstanceId,
          spiffeUri: cached.spiffeUri,
          tenantId: cached.tenantId,
          edgeZone: cached.edgeZone,
          allowlistedStdioTools: stdioAllowlist.size,
        }
      },
      () => readinessTracker.getSnapshot(),
    )

    yield* Console.log(
      JSON.stringify({
        level: "INFO",
        msg: "openmsp-edge-worker_started",
        workerInstanceId,
        edgeGatewayUrl,
        spiffeUri: initial.identity.spiffeUri,
        tenantId: initial.identity.tenantId,
        edgeZone: initial.identity.edgeZone,
        allowlistedStdioTools: stdioAllowlist.size,
        healthPort,
      }),
    )

    const singleCycle = Effect.gen(function* () {
      const current = spiffeManager.reloadIfNeeded()
      const cycleLayer = Layer.mergeAll(
        current.rpcLayer,
        verifierLayer,
        vaultLayer,
      )
      const cycleResult = yield* pollAndExecuteSingleEdgeTask({
        tenantId: current.identity.tenantId,
        workerInstanceId,
        pollTimeoutMs: rpcTimeoutMs,
        heartbeatIntervalMs,
        heartbeatTimeoutMs: Math.min(rpcTimeoutMs, DEFAULT_EDGE_HEARTBEAT_TIMEOUT_MS),
        completeTimeoutMs: rpcTimeoutMs,
        readinessTracker,
        toolRegistry,
        allowLoopbackForLocalTest: allowLoopback,
      }).pipe(Effect.provide(cycleLayer))

      if (cycleResult.kind === "error") {
        yield* Console.error(
          JSON.stringify({
            level: "WARN",
            msg: "openmsp-edge-worker_poll_error",
            workerInstanceId,
            code: cycleResult.error.code,
            error: cycleResult.error.message,
            readiness: readinessTracker.getSnapshot(),
          }),
        )
      }
    })

    yield* Effect.repeat(
      singleCycle,
      Schedule.spaced(Duration.millis(pollIntervalMs)),
    )
  }),
)

const isMainEntry = (): boolean => {
  const entry = process.argv[1]
  if (!entry) {
    return false
  }
  try {
    return import.meta.url === pathToFileURL(realpathSync(entry)).href
  } catch {
    return false
  }
}

if (isMainEntry()) {
  const fiber = Effect.runFork(startEdgeWorkerDaemon)
  const shutdown = () => {
    Effect.runPromise(Fiber.interrupt(fiber)).finally(() => {
      process.exit(0)
    })
  }
  process.once("SIGINT", shutdown)
  process.once("SIGTERM", shutdown)
  Effect.runPromise(Fiber.join(fiber)).catch((err) => {
    console.error(err)
    process.exit(1)
  })
}

