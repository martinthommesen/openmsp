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
  ConnectorHttpTransportConfig,
  ConnectorToolError,
  DAY1_CONNECTOR_REGISTRY,
  DAY1_MCP_TOOLS_BY_NAME,
  type Ed25519KeyRingInput,
  executeGatedMcpTool,
  makeCompositeEdgeSecretVaultLayer,
  makeEd25519CapabilityVerifierLayer,
  type McpToolDefinition,
  SecretVault,
} from "@openmsp/connector-sdk"
import {
  callRpc,
  type EdgeTaskEnvelope,
  EdgeTaskResultStatus,
  type GraphAssertionInputSchema,
  newUuidV7,
  OpenMspRpc,
  type RpcCallError,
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

export interface ExecuteEdgeTaskOptions {
  readonly tenantId: string
  readonly workerInstanceId: string
  readonly task: EdgeTaskEnvelope
  readonly heartbeatIntervalMs?: number
  readonly toolRegistry?: ReadonlyMap<string, McpToolDefinition<any, any, any, any>>
  readonly allowLoopbackForLocalTest?: boolean
}

export interface ExecutedEdgeTaskOutcome {
  readonly status: EdgeTaskResultStatus
  readonly outputSummaryJson: string
  readonly errorMessage: string
}

const MAX_LOCAL_COMPLETION_CACHE_ENTRIES = 1024
const LOCAL_COMPLETION_CACHE_TTL_MS = 15 * 60 * 1000
const recentCompletedEdgeTasks = new Map<
  string,
  { readonly outcome: ExecutedEdgeTaskOutcome; readonly expiresAtMs: number }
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
): Effect.Effect<void> =>
  callRpc("EdgeGatewayService.CompleteEdgeTask", (signal) =>
    rpc.edgeGateway.completeEdgeTask(req, { signal }),
  ).pipe(
    Effect.asVoid,
    Effect.catchIf(
      // Code 6 (AlreadyExists) & Code 9 (FailedPrecondition / stale lease_epoch) are terminal acks
      (err) => err.code === 6 || err.code === 9,
      () => Effect.void,
    ),
    Effect.retry({
      while: isTransientCompleteRpcError,
      schedule: Schedule.exponential(Duration.millis(100)).pipe(
        Schedule.intersect(Schedule.recurs(4)),
      ),
    }),
    Effect.ignore,
  )

const classifyEdgeFailureStatus = (err: unknown): {
  readonly status: EdgeTaskResultStatus
  readonly message: string
} => {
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
  Error | ConnectorToolError,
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
 * Executes a single polled `EdgeTaskEnvelope` (`M3-Q5` + `M3H-Q4` + `M3H-Q9`):
 *   - Deduplicates against local completion cache (`(tenantId, idempotencyKey)`) to prevent
 *     re-executing a completed task if a transient network blip dropped the `CompleteEdgeTask` ack
 *   - Supports built-in `read_only` `openmsp.discoverTopology` tasks streaming assertions via `StreamEdgeAssertions`
 *   - Verifies the Control Plane's `kid` Ed25519 asymmetric capability signature + RFC-8785 JCS SHA-256 locally
 *   - Leases local customer-VPC secrets (`edge-secret://`, `k8s-secret://`, `edge-openbao://`)
 *   - Runs a concurrent `HeartbeatEdgeTask` fiber that immediately `Fiber.interrupt`s the tool
 *     fiber if the Control Plane asserts `cancelRequested === true`
 *   - Reports terminal `CompleteEdgeTask` over SPIFFE mTLS `:8444` with exponential backoff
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
      const task = options.task
      const cacheKey = buildCompletionCacheKey(options.tenantId, task)
      const cached = getCachedEdgeTaskOutcome(cacheKey, Date.now())
      if (cached) {
        yield* reportCompleteEdgeTaskWithRetry(rpc, {
          aeadSealedTaskToken: task.aeadSealedTaskToken,
          status: cached.status,
          outputSummary: cached.outputSummaryJson
            ? new TextEncoder().encode(cached.outputSummaryJson)
            : new Uint8Array(),
          errorMessage: cached.errorMessage,
        })
        return cached
      }

      let parsedInput: unknown = {}
      try {
        parsedInput = JSON.parse(task.toolInputJson || "{}")
      } catch (parseErr) {
        const errMsg = `Malformed EdgeTask tool_input_json: ${parseErr instanceof Error ? parseErr.message : String(parseErr)}`
        yield* reportCompleteEdgeTaskWithRetry(rpc, {
          aeadSealedTaskToken: task.aeadSealedTaskToken,
          status: EdgeTaskResultStatus.NON_RETRYABLE_ERROR,
          outputSummary: new Uint8Array(),
          errorMessage: errMsg,
        })
        return {
          status: EdgeTaskResultStatus.NON_RETRYABLE_ERROR,
          outputSummaryJson: "",
          errorMessage: errMsg,
        }
      }

      const isDiscoveryTask = task.mcpToolName === "openmsp.discoverTopology"
      const tool = isDiscoveryTask ? undefined : registry.get(task.mcpToolName)
      if (!isDiscoveryTask && !tool) {
        const errMsg = `Unregistered Edge MCP tool "${task.mcpToolName}"`
        yield* reportCompleteEdgeTaskWithRetry(rpc, {
          aeadSealedTaskToken: task.aeadSealedTaskToken,
          status: EdgeTaskResultStatus.NON_RETRYABLE_ERROR,
          outputSummary: new Uint8Array(),
          errorMessage: errMsg,
        })
        return {
          status: EdgeTaskResultStatus.NON_RETRYABLE_ERROR,
          outputSummaryJson: "",
          errorMessage: errMsg,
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
        : executeGatedMcpTool(
            tool!,
            {
              tenantId: options.tenantId,
              connectorBindingId: task.connectorBindingId,
              executionPlane: "EDGE_MTLS",
              secretRefUri: task.secretRefUri,
              ...(task.configuredEndpointUrl && task.configuredEndpointUrl.trim() !== ""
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
            },
            parsedInput,
          ).pipe(Effect.provide(transportLayer))

      const toolFiber = yield* Effect.forkScoped(executionEffect)

      const heartbeatLoop = Effect.gen(function* () {
        while (true) {
          yield* Effect.sleep(Duration.millis(heartbeatMs))
          const beatOpt = yield* callRpc(
            "EdgeGatewayService.HeartbeatEdgeTask",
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
        recordCachedEdgeTaskOutcome(cacheKey, outcome, Date.now())
        yield* reportCompleteEdgeTaskWithRetry(rpc, {
          aeadSealedTaskToken: task.aeadSealedTaskToken,
          status: EdgeTaskResultStatus.CANCELLED,
          outputSummary: new Uint8Array(),
          errorMessage: cancelMsg,
        })
        return outcome
      }

      if (Exit.isSuccess(exit)) {
        const summaryStr = JSON.stringify(exit.value).slice(0, 16_384)
        const outcome: ExecutedEdgeTaskOutcome = {
          status: EdgeTaskResultStatus.SUCCEEDED,
          outputSummaryJson: summaryStr,
          errorMessage: "",
        }
        recordCachedEdgeTaskOutcome(cacheKey, outcome, Date.now())
        yield* reportCompleteEdgeTaskWithRetry(rpc, {
          aeadSealedTaskToken: task.aeadSealedTaskToken,
          status: EdgeTaskResultStatus.SUCCEEDED,
          outputSummary: new TextEncoder().encode(summaryStr),
          errorMessage: "",
        })
        return outcome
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
        recordCachedEdgeTaskOutcome(cacheKey, outcome, Date.now())
      }
      yield* reportCompleteEdgeTaskWithRetry(rpc, {
        aeadSealedTaskToken: task.aeadSealedTaskToken,
        status: classified.status,
        outputSummary: new Uint8Array(),
        errorMessage: classified.message.slice(0, 1024),
      })

      return outcome
    }),
  )

/**
 * Polls once from `EdgeGatewayService.PollEdgeTask` and executes any leased task.
 */
export const pollAndExecuteSingleEdgeTask = (params: {
  readonly tenantId: string
  readonly workerInstanceId: string
  readonly heartbeatIntervalMs?: number
  readonly toolRegistry?: ReadonlyMap<string, McpToolDefinition<any, any, any, any>>
  readonly allowLoopbackForLocalTest?: boolean
}): Effect.Effect<
  ExecutedEdgeTaskOutcome | null,
  never,
  OpenMspRpc | SecretVault | CapabilityVerifier
> =>
  Effect.gen(function* () {
    const rpc = yield* OpenMspRpc
    const polledOpt = yield* callRpc("EdgeGatewayService.PollEdgeTask", (signal) =>
      rpc.edgeGateway.pollEdgeTask(
        { workerInstanceId: params.workerInstanceId },
        { signal },
      ),
    ).pipe(Effect.option)

    if (
      Option.isNone(polledOpt) ||
      !polledOpt.value.hasTask ||
      !polledOpt.value.task
    ) {
      return null
    }

    return yield* executePolledEdgeTask({
      tenantId: params.tenantId,
      workerInstanceId: params.workerInstanceId,
      task: polledOpt.value.task,
      ...(params.heartbeatIntervalMs !== undefined
        ? { heartbeatIntervalMs: params.heartbeatIntervalMs }
        : {}),
      ...(params.toolRegistry ? { toolRegistry: params.toolRegistry } : {}),
      ...(params.allowLoopbackForLocalTest
        ? { allowLoopbackForLocalTest: true }
        : {}),
    })
  })

/**
 * Streams chunked SID topology assertions over HTTP/2 client-streaming
 * `EdgeGatewayService.StreamEdgeAssertions` (`M3-Q5`).
 */
export const streamEdgeAssertionsToGateway = (params: {
  readonly connectorBindingId: string
  readonly assertions: ReadonlyArray<MessageInitShape<typeof GraphAssertionInputSchema>>
  readonly maxChunkSize?: number
}): Effect.Effect<StreamEdgeAssertionsResponse, Error, OpenMspRpc> =>
  Effect.gen(function* () {
    const rpc = yield* OpenMspRpc
    const chunks = chunkGraphAssertions(params.assertions, params.maxChunkSize ?? 250)
    const idempotencyPrefix = `edge-stream-${params.connectorBindingId}-${newUuidV7()}`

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
      try: (signal) =>
        rpc.edgeGateway.streamEdgeAssertions(generateFrames(), { signal }),
      catch: (err) => (err instanceof Error ? err : new Error(String(err))),
    })
  })

export const acquireEdgeHealthServer = (
  port: number,
  getMeta?: () => Record<string, unknown>,
) =>
  Effect.acquireRelease(
    Effect.async<Server, Error>((resume) => {
      const srv = createServer((req, res) => {
        if (
          req.method === "GET" &&
          (req.url === "/livez" || req.url === "/readyz" || req.url === "/healthz")
        ) {
          res.writeHead(200, {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
          })
          res.end(
            JSON.stringify({
              status: "ok",
              service: "openmsp-edge-worker",
              connectorsReady: DAY1_CONNECTOR_REGISTRY.length,
              ...(getMeta ? getMeta() : {}),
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
      process.env["OPENMSP_EDGE_WORKER_ID"] ?? `edge-${newUuidV7().slice(0, 8)}`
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

    // Read cached SPIFFE identity from RAM — zero disk I/O on `/livez` & `/readyz`!
    yield* acquireEdgeHealthServer(healthPort, () => {
      const cached = spiffeManager.getCurrentIdentity() ?? initial.identity
      return {
        spiffeUri: cached.spiffeUri,
        tenantId: cached.tenantId,
        edgeZone: cached.edgeZone,
        allowlistedStdioTools: stdioAllowlist.size,
      }
    })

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
      yield* pollAndExecuteSingleEdgeTask({
        tenantId: current.identity.tenantId,
        workerInstanceId,
        heartbeatIntervalMs,
        toolRegistry,
        allowLoopbackForLocalTest: allowLoopback,
      }).pipe(Effect.provide(cycleLayer))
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

