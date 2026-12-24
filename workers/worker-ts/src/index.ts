import { createHash, createPrivateKey, X509Certificate } from "node:crypto"
import {
  existsSync,
  type FSWatcher,
  readFileSync,
  realpathSync,
  statSync,
  watch,
} from "node:fs"
import { readFile, stat } from "node:fs/promises"
import { createServer, type Server } from "node:http"
import * as path from "node:path"
import { fileURLToPath, pathToFileURL } from "node:url"

import {
  type ConnectorDefinition,
  DAY1_CONNECTOR_REGISTRY,
  makeControlPlaneSecretVaultLayer,
  makeScopedMemorySecretVaultLayer,
} from "@openmsp/connector-sdk"
import {
  DEMO_IDS,
  type OpenMspClients,
  OpenMspRpc,
} from "@openmsp/rpc-contracts"
import {
  createManagedNodeRpcClients,
  type ManagedNodeRpcClients,
  type NodeSpiffeMtlsOptions,
} from "@openmsp/rpc-contracts/node"
import { NativeConnection, Worker } from "@temporalio/worker"
import {
  Console,
  Deferred,
  Effect,
  Fiber,
  Layer,
  Redacted,
  Schedule,
} from "effect"

import {
  makeOpenAiCompatibleTriageReasoningLayer,
  makePolicyEnforcingDevReasoningLayer,
  makeUnconfiguredObserveOnlyReasoningLayer,
} from "./ai/reasoning.js"
import {
  createOpenMspTemporalActivities,
  isKubernetesConnectorEnabledFromEnv,
} from "./temporal/activities.js"
import {
  TASK_QUEUE_CATALOG,
  TASK_QUEUE_DISCOVERY,
  TASK_QUEUE_TRIAGE,
} from "./temporal/contracts.js"
import {
  createHttpTemporalDekKmsClient,
  createInternalControlPlaneFetch,
  createTenantContextActivityInterceptor,
  OpenMspTenantPayloadCodec,
  type TemporalDekKmsClient,
} from "./temporal/payload_codec.js"

export * from "./ai/reasoning.js"
export * from "./connectors/gitops.js"
export * from "./connectors/observability.js"
export * from "./temporal/activities.js"
export * from "./temporal/contracts.js"
export * from "./temporal/failure_converter.js"
export * from "./temporal/payload_codec.js"
export * from "./temporal/provisioners.js"
export * from "./workflows/triage_and_fulfill.js"

export { DAY1_CONNECTOR_REGISTRY }
export type { ConnectorDefinition }

export const resolveTemporalWorkflowsPath = (): string => {
  const jsCandidate = fileURLToPath(new URL("./temporal/workflows.js", import.meta.url))
  if (existsSync(jsCandidate)) {
    return jsCandidate
  }
  return fileURLToPath(new URL("./temporal/workflows.ts", import.meta.url))
}

export const resolveTemporalWorkflowBundlePath = (): string | undefined => {
  const colocatedBundle = fileURLToPath(
    new URL("./temporal/workflow-bundle.js", import.meta.url),
  )
  if (existsSync(colocatedBundle)) {
    return colocatedBundle
  }
  const distBundleFromSrc = fileURLToPath(
    new URL("../dist/temporal/workflow-bundle.js", import.meta.url),
  )
  const srcWorkflows = fileURLToPath(
    new URL("./temporal/workflows.ts", import.meta.url),
  )
  if (existsSync(distBundleFromSrc)) {
    if (!existsSync(srcWorkflows)) {
      return distBundleFromSrc
    }
    try {
      const bundleMtime = statSync(distBundleFromSrc).mtimeMs
      const srcMtime = statSync(srcWorkflows).mtimeMs
      if (bundleMtime >= srcMtime) {
        return distBundleFromSrc
      }
    } catch {
      return distBundleFromSrc
    }
  }
  return undefined
}

export const resolveTemporalFailureConverterPath = (): string => {
  const colocatedJs = fileURLToPath(
    new URL("./temporal/failure_converter.js", import.meta.url),
  )
  if (existsSync(colocatedJs)) {
    return colocatedJs
  }
  const distJsFromSrc = fileURLToPath(
    new URL("../dist/temporal/failure_converter.js", import.meta.url),
  )
  if (existsSync(distJsFromSrc)) {
    return distJsFromSrc
  }
  return fileURLToPath(
    new URL("./temporal/failure_converter.ts", import.meta.url),
  )
}

export interface InternalTlsFilePaths {
  readonly certFile?: string
  readonly keyFile?: string
  readonly caFile?: string
  readonly servername?: string
}

export interface InternalTlsReloadEvent {
  readonly generation: number
  readonly fingerprintSha256: string
  readonly serialNumber?: string
}

export interface HotReloadingInternalTlsTransportOptions {
  readonly baseUrl: string
  readonly httpVersion?: "1.1" | "2"
  readonly tlsFiles?: InternalTlsFilePaths
  readonly staticMtls?: NodeSpiffeMtlsOptions
  readonly staticTlsCaPem?: string | Buffer
  readonly getHeaders?: () => Record<string, string> | Promise<Record<string, string>>
  readonly reloadIntervalMs?: number
  readonly drainGraceMs?: number
  readonly onReload?: (event: InternalTlsReloadEvent) => void
  readonly onReloadError?: (err: Error) => void
}

const DEFAULT_INTERNAL_TLS_RELOAD_INTERVAL_MS = 30_000
const DEFAULT_INTERNAL_TLS_DRAIN_GRACE_MS = 15_000

const parseReloadIntervalMs = (raw: string | undefined): number => {
  const parsed = Number.parseInt((raw ?? "").trim(), 10)
  if (Number.isFinite(parsed) && parsed >= 25) {
    return parsed
  }
  return DEFAULT_INTERNAL_TLS_RELOAD_INTERVAL_MS
}

interface LoadedTlsBundle {
  readonly mtls?: NodeSpiffeMtlsOptions
  readonly tlsCaPem?: Buffer
  readonly statKey: string
  readonly fingerprintSha256: string
  readonly serialNumber?: string
}

const loadAndVerifyTlsBundleFromPaths = (
  paths: InternalTlsFilePaths,
): LoadedTlsBundle => {
  const certFile = (paths.certFile ?? "").trim()
  const keyFile = (paths.keyFile ?? "").trim()
  const caFile = (paths.caFile ?? "").trim()
  const servername = (paths.servername ?? "").trim()

  if (caFile !== "" && !existsSync(caFile)) {
    throw new Error(
      `OPENMSP_INTERNAL_TLS_CA_FILE / NODE_EXTRA_CA_CERTS path does not exist: ${caFile}`,
    )
  }

  const statParts: Array<string> = []
  const hash = createHash("sha256")

  let caPem: Buffer | undefined
  if (caFile !== "") {
    const st = statSync(caFile)
    statParts.push(`ca:${st.mtimeMs}:${st.size}:${st.ino}`)
    caPem = readFileSync(caFile)
    hash.update("ca|")
    hash.update(caPem)
  }

  if (certFile !== "" || keyFile !== "") {
    if (!certFile || !keyFile || !caPem) {
      throw new Error(
        "OPENMSP_INTERNAL_TLS_CERT_FILE, OPENMSP_INTERNAL_TLS_KEY_FILE, and OPENMSP_INTERNAL_TLS_CA_FILE are all required when worker SPIFFE mTLS (:8443) is enabled",
      )
    }
    if (!existsSync(certFile) || !existsSync(keyFile)) {
      throw new Error(
        `Worker SPIFFE mTLS certificate/key file missing (cert=${certFile}, key=${keyFile})`,
      )
    }
    const certStat = statSync(certFile)
    const keyStat = statSync(keyFile)
    statParts.push(`cert:${certStat.mtimeMs}:${certStat.size}:${certStat.ino}`)
    statParts.push(`key:${keyStat.mtimeMs}:${keyStat.size}:${keyStat.ino}`)

    const certPem = readFileSync(certFile)
    const keyPem = readFileSync(keyFile)
    const x509 = new X509Certificate(certPem)
    const privKey = createPrivateKey(keyPem)
    if (!x509.checkPrivateKey(privKey)) {
      throw new Error(
        "Worker SPIFFE X.509 certificate public key does not match private key",
      )
    }

    hash.update("|cert|")
    hash.update(certPem)
    hash.update("|key|")
    hash.update(keyPem)

    return {
      mtls: {
        certPem,
        keyPem,
        caPem,
        ...(servername ? { servername } : {}),
      },
      tlsCaPem: caPem,
      statKey: statParts.join("|"),
      fingerprintSha256: hash.digest("hex"),
      serialNumber: x509.serialNumber,
    }
  }

  return {
    ...(caPem ? { tlsCaPem: caPem } : {}),
    statKey: statParts.join("|"),
    fingerprintSha256: hash.digest("hex"),
  }
}

const computeStaticTlsBundle = (
  mtls?: NodeSpiffeMtlsOptions,
  tlsCaPem?: string | Buffer,
): LoadedTlsBundle => {
  const hash = createHash("sha256")
  let serialNumber: string | undefined
  if (mtls) {
    const x509 = new X509Certificate(mtls.certPem)
    serialNumber = x509.serialNumber
    hash.update("static|")
    hash.update(mtls.caPem)
    hash.update("|")
    hash.update(mtls.certPem)
    hash.update("|")
    hash.update(mtls.keyPem)
  } else if (tlsCaPem) {
    hash.update("static-ca|")
    hash.update(tlsCaPem)
  } else {
    hash.update("plaintext")
  }
  const caBuf =
    tlsCaPem === undefined
      ? undefined
      : Buffer.isBuffer(tlsCaPem)
        ? tlsCaPem
        : Buffer.from(tlsCaPem)
  return {
    ...(mtls ? { mtls } : {}),
    ...(caBuf ? { tlsCaPem: caBuf } : {}),
    statKey: "static",
    fingerprintSha256: hash.digest("hex"),
    ...(serialNumber ? { serialNumber } : {}),
  }
}

const OPENMSP_CLIENT_SERVICE_KEYS: ReadonlyArray<keyof OpenMspClients> = [
  "party",
  "topology",
  "operations",
  "catalog",
  "intelligence",
  "sync",
  "connector",
  "edgeGateway",
  "eventHub",
  "audit",
]

/**
 * Hot-Reloading Internal SPIFFE mTLS 1.3 Transport Manager (`D17`):
 *   - Monitors SPIFFE cert/key/CA files via both polling (`OPENMSP_INTERNAL_TLS_RELOAD_INTERVAL_MS`)
 *     and `fs.watch` (parent directories for atomic Kubernetes Secret `..data` symlink rotations)
 *   - Verifies SHA-256 content changes AND `x509.checkPrivateKey(privKey)` before swapping so
 *     partial writes never crash the worker or leave expired startup cert buffers in RAM
 *   - Atomically swaps BOTH the underlying ConnectRPC HTTP/2 transport (`Http2SessionManager`)
 *     and the internal HTTPS `fetch` client while draining previous HTTP/2 sessions cleanly
 */
export class HotReloadingInternalTlsTransportManager {
  private readonly baseUrl: string
  private readonly httpVersion: "1.1" | "2"
  private readonly tlsFiles?: InternalTlsFilePaths
  private readonly getHeaders?: () =>
    | Record<string, string>
    | Promise<Record<string, string>>
  private readonly reloadIntervalMs: number
  private readonly drainGraceMs: number
  private readonly onReload?: (event: InternalTlsReloadEvent) => void
  private readonly onReloadError?: (err: Error) => void

  private currentManaged: ManagedNodeRpcClients
  private currentFetch: typeof globalThis.fetch
  private currentMtls?: NodeSpiffeMtlsOptions
  private currentTlsCaPem?: Buffer
  private lastStatKey: string
  private lastFingerprintSha256: string
  private lastSerialNumber?: string
  private generation = 1
  private closed = false

  private readonly drainingSessions = new Set<{
    readonly managed: ManagedNodeRpcClients
    readonly timer: ReturnType<typeof setTimeout>
  }>()
  private pollTimer: ReturnType<typeof setInterval> | null = null
  private debounceTimer: ReturnType<typeof setTimeout> | null = null
  private readonly watchers: Array<FSWatcher> = []

  readonly clients: OpenMspClients
  readonly fetch: typeof globalThis.fetch

  constructor(options: HotReloadingInternalTlsTransportOptions) {
    this.baseUrl = options.baseUrl.trim()
    this.httpVersion =
      options.httpVersion ?? (this.baseUrl.startsWith("https://") ? "2" : "1.1")
    if (options.tlsFiles) {
      this.tlsFiles = options.tlsFiles
    }
    if (options.getHeaders) {
      this.getHeaders = options.getHeaders
    }
    this.reloadIntervalMs = Math.max(
      25,
      options.reloadIntervalMs ?? DEFAULT_INTERNAL_TLS_RELOAD_INTERVAL_MS,
    )
    this.drainGraceMs = Math.max(
      10,
      options.drainGraceMs ?? DEFAULT_INTERNAL_TLS_DRAIN_GRACE_MS,
    )
    if (options.onReload) {
      this.onReload = options.onReload
    }
    if (options.onReloadError) {
      this.onReloadError = options.onReloadError
    }

    const hasFilePaths = Boolean(
      this.tlsFiles &&
        ((this.tlsFiles.certFile ?? "").trim() !== "" ||
          (this.tlsFiles.keyFile ?? "").trim() !== "" ||
          (this.tlsFiles.caFile ?? "").trim() !== ""),
    )
    const initialBundle = hasFilePaths
      ? loadAndVerifyTlsBundleFromPaths(this.tlsFiles!)
      : computeStaticTlsBundle(options.staticMtls, options.staticTlsCaPem)

    this.currentMtls = initialBundle.mtls
    this.currentTlsCaPem = initialBundle.tlsCaPem
    this.lastStatKey = initialBundle.statKey
    this.lastFingerprintSha256 = initialBundle.fingerprintSha256
    this.lastSerialNumber = initialBundle.serialNumber

    this.currentManaged = this.createManagedClients(initialBundle.mtls)
    this.currentFetch = createInternalControlPlaneFetch({
      ...(initialBundle.mtls ? { mtls: initialBundle.mtls } : {}),
      ...(initialBundle.tlsCaPem ? { tlsCaPem: initialBundle.tlsCaPem } : {}),
    })

    // Build stable service proxies that always delegate to the latest swapped ConnectRPC transport!
    const serviceProxies = {} as Record<keyof OpenMspClients, unknown>
    for (const key of OPENMSP_CLIENT_SERVICE_KEYS) {
      serviceProxies[key] = new Proxy(
        {},
        {
          get: (_target, prop) => {
            const activeSvc = this.currentManaged.clients[key] as unknown as Record<
              PropertyKey,
              unknown
            >
            const val = Reflect.get(activeSvc, prop, activeSvc)
            if (typeof val === "function") {
              return (...args: ReadonlyArray<unknown>) => val.apply(activeSvc, args)
            }
            return val
          },
        },
      )
    }
    this.clients = serviceProxies as unknown as OpenMspClients
    this.fetch = ((
      input: Parameters<typeof globalThis.fetch>[0],
      init?: Parameters<typeof globalThis.fetch>[1],
    ) => this.currentFetch(input, init)) as typeof globalThis.fetch
  }

  private createManagedClients(
    mtls?: NodeSpiffeMtlsOptions,
  ): ManagedNodeRpcClients {
    return createManagedNodeRpcClients({
      baseUrl: this.baseUrl,
      httpVersion: this.httpVersion,
      ...(mtls ? { mtls } : {}),
      ...(this.getHeaders ? { getHeaders: this.getHeaders } : {}),
    })
  }

  getSnapshot(): {
    readonly generation: number
    readonly fingerprintSha256: string
    readonly serialNumber?: string
    readonly mtlsEnabled: boolean
    readonly caConfigured: boolean
    readonly httpVersion: "1.1" | "2"
  } {
    return {
      generation: this.generation,
      fingerprintSha256: this.lastFingerprintSha256,
      ...(this.lastSerialNumber ? { serialNumber: this.lastSerialNumber } : {}),
      mtlsEnabled: Boolean(this.currentMtls),
      caConfigured: Boolean(this.currentTlsCaPem),
      httpVersion: this.httpVersion,
    }
  }

  reloadIfNeeded(options?: { readonly forceHashCheck?: boolean }): boolean {
    if (this.closed || !this.tlsFiles) {
      return false
    }
    const certFile = (this.tlsFiles.certFile ?? "").trim()
    const keyFile = (this.tlsFiles.keyFile ?? "").trim()
    const caFile = (this.tlsFiles.caFile ?? "").trim()
    if (!certFile && !keyFile && !caFile) {
      return false
    }

    try {
      if (!options?.forceHashCheck) {
        const parts: Array<string> = []
        if (caFile && existsSync(caFile)) {
          const st = statSync(caFile)
          parts.push(`ca:${st.mtimeMs}:${st.size}:${st.ino}`)
        }
        if (certFile && existsSync(certFile)) {
          const st = statSync(certFile)
          parts.push(`cert:${st.mtimeMs}:${st.size}:${st.ino}`)
        }
        if (keyFile && existsSync(keyFile)) {
          const st = statSync(keyFile)
          parts.push(`key:${st.mtimeMs}:${st.size}:${st.ino}`)
        }
        const quickKey = parts.join("|")
        if (quickKey === this.lastStatKey) {
          return false
        }
      }

      const nextBundle = loadAndVerifyTlsBundleFromPaths(this.tlsFiles)
      this.lastStatKey = nextBundle.statKey
      if (nextBundle.fingerprintSha256 === this.lastFingerprintSha256) {
        return false
      }

      const nextManaged = this.createManagedClients(nextBundle.mtls)
      const nextFetch = createInternalControlPlaneFetch({
        ...(nextBundle.mtls ? { mtls: nextBundle.mtls } : {}),
        ...(nextBundle.tlsCaPem ? { tlsCaPem: nextBundle.tlsCaPem } : {}),
      })

      const previousManaged = this.currentManaged
      this.currentManaged = nextManaged
      this.currentFetch = nextFetch
      this.currentMtls = nextBundle.mtls
      this.currentTlsCaPem = nextBundle.tlsCaPem
      this.lastFingerprintSha256 = nextBundle.fingerprintSha256
      this.lastSerialNumber = nextBundle.serialNumber
      this.generation += 1

      const drainEntry = {
        managed: previousManaged,
        timer: setTimeout(() => {
          this.drainingSessions.delete(drainEntry)
          previousManaged.close()
        }, this.drainGraceMs),
      }
      drainEntry.timer.unref()
      this.drainingSessions.add(drainEntry)

      this.onReload?.({
        generation: this.generation,
        fingerprintSha256: this.lastFingerprintSha256,
        ...(this.lastSerialNumber ? { serialNumber: this.lastSerialNumber } : {}),
      })
      return true
    } catch (err) {
      this.onReloadError?.(err instanceof Error ? err : new Error(String(err)))
      return false
    }
  }

  startWatching(): void {
    if (this.closed || !this.tlsFiles) {
      return
    }
    const files = [
      this.tlsFiles.certFile?.trim(),
      this.tlsFiles.keyFile?.trim(),
      this.tlsFiles.caFile?.trim(),
    ].filter((f): f is string => Boolean(f))
    if (files.length === 0) {
      return
    }

    if (!this.pollTimer) {
      this.pollTimer = setInterval(() => {
        this.reloadIfNeeded({ forceHashCheck: true })
      }, this.reloadIntervalMs)
      this.pollTimer.unref()
    }

    if (this.watchers.length === 0) {
      const dirs = Array.from(new Set(files.map((f) => path.dirname(f))))
      for (const dir of dirs) {
        try {
          const w = watch(dir, () => {
            if (this.closed) {
              return
            }
            if (this.debounceTimer) {
              clearTimeout(this.debounceTimer)
            }
            this.debounceTimer = setTimeout(() => {
              this.debounceTimer = null
              this.reloadIfNeeded({ forceHashCheck: true })
            }, 25)
            this.debounceTimer.unref()
          })
          w.on("error", () => {
            // Polling timer remains active even if OS fs.watch stops
          })
          w.unref()
          this.watchers.push(w)
        } catch {
          // Directory watching unsupported on some virtual filesystems; polling handles reload
        }
      }
    }
  }

  close(): void {
    if (this.closed) {
      return
    }
    this.closed = true
    if (this.pollTimer) {
      clearInterval(this.pollTimer)
      this.pollTimer = null
    }
    if (this.debounceTimer) {
      clearTimeout(this.debounceTimer)
      this.debounceTimer = null
    }
    for (const w of this.watchers.splice(0)) {
      try {
        w.close()
      } catch {
        // ignore watcher close errors
      }
    }
    for (const entry of this.drainingSessions) {
      clearTimeout(entry.timer)
      entry.managed.close()
    }
    this.drainingSessions.clear()
    this.currentManaged.close()
  }
}

export interface WorkerHealthState {
  temporalReady: boolean
  temporalAddr: string
  fatalError?: string
}

export const acquireWorkerHealthServer = (
  port: number,
  state?: WorkerHealthState,
) =>
  Effect.acquireRelease(
    Effect.async<Server, Error>((resume) => {
      const server = createServer((req, res) => {
        if (
          req.method === "GET" &&
          (req.url === "/livez" || req.url === "/readyz" || req.url === "/healthz")
        ) {
          const hasFatal = Boolean(state?.fatalError)
          const isReadyEndpoint = req.url === "/readyz"
          const healthy = hasFatal
            ? false
            : state
              ? isReadyEndpoint
                ? state.temporalReady
                : true
              : true
          const body = JSON.stringify({
            status: hasFatal ? "error" : healthy ? "ok" : "starting",
            service: "openmsp-worker-ts",
            connectorsReady: DAY1_CONNECTOR_REGISTRY.length,
            ...(state
              ? {
                  temporalReady: state.temporalReady,
                  temporalAddr: state.temporalAddr,
                  ...(state.fatalError ? { fatalError: state.fatalError } : {}),
                }
              : {}),
          })
          res.writeHead(healthy ? 200 : 503, {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
          })
          res.end(body)
          return
        }
        res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" })
        res.end(JSON.stringify({ error: "not_found" }))
      })

      server.once("error", (err) => {
        resume(Effect.fail(err))
      })
      server.listen(port, "0.0.0.0", () => {
        resume(Effect.succeed(server))
      })
    }),
    (server) =>
      Effect.async<void>((resume) => {
        server.close(() => {
          resume(Effect.void)
        })
      }),
  )

export interface StartTemporalWorkersParams {
  readonly temporalAddr: string
  readonly namespace?: string
  readonly controlPlaneUrl: string
  readonly controlPlaneInternalUrl?: string
  readonly internalMtls?: NodeSpiffeMtlsOptions
  readonly internalTlsCaPem?: string | Buffer
  readonly internalTlsFiles?: InternalTlsFilePaths
  readonly internalTlsReloadIntervalMs?: number
  readonly onInternalTlsReload?: (event: InternalTlsReloadEvent) => void
  readonly taskQueues?: ReadonlyArray<string>
  readonly getBearerToken: () => string | Promise<string>
  readonly kmsClient?: TemporalDekKmsClient
  readonly allowLoopbackForLocalTest?: boolean
  readonly k8sConnectorEnabled?: boolean
  readonly llmApiUrl?: string
  readonly llmApiKey?: string
  readonly llmProviderId?: string
  readonly llmModelName?: string
  readonly llmRegion?: string
  /**
   * Explicit test/demo opt-in (`K02`). When `false`/omitted and `llmApiUrl` is absent,
   * the worker fails closed to `OBSERVE_ONLY_UNCONFIGURED` with zero proposed remediations.
   */
  readonly allowSyntheticDevReasoning?: boolean
  readonly onFatalWorkerError?: (err: Error) => void
}

export interface RunningTemporalWorkersHandle {
  readonly connection: NativeConnection
  readonly workers: ReadonlyArray<Worker>
  readonly tlsTransportManager: HotReloadingInternalTlsTransportManager
  readonly shutdown: () => Promise<void>
}

export const startTemporalWorkers = async (
  params: StartTemporalWorkersParams,
): Promise<RunningTemporalWorkersHandle> => {
  const connection = await NativeConnection.connect({
    address: params.temporalAddr,
  })

  const effectiveInternalUrl = (
    params.controlPlaneInternalUrl ?? params.controlPlaneUrl
  ).trim()

  const tlsTransportManager = new HotReloadingInternalTlsTransportManager({
    baseUrl: effectiveInternalUrl,
    ...(params.internalTlsFiles ? { tlsFiles: params.internalTlsFiles } : {}),
    ...(params.internalMtls ? { staticMtls: params.internalMtls } : {}),
    ...(params.internalTlsCaPem ? { staticTlsCaPem: params.internalTlsCaPem } : {}),
    ...(params.internalTlsReloadIntervalMs !== undefined
      ? { reloadIntervalMs: params.internalTlsReloadIntervalMs }
      : {}),
    getHeaders: async (): Promise<Record<string, string>> => {
      const tok = (await params.getBearerToken()).trim()
      const headers: Record<string, string> = {}
      if (tok) {
        headers["Authorization"] = `Bearer ${tok}`
      }
      return headers
    },
    onReload: (ev) => {
      console.log(
        JSON.stringify({
          level: "INFO",
          msg: "openmsp-worker-ts_internal_tls_reloaded",
          generation: ev.generation,
          fingerprintSha256: ev.fingerprintSha256,
          ...(ev.serialNumber ? { serialNumber: ev.serialNumber } : {}),
        }),
      )
      params.onInternalTlsReload?.(ev)
    },
    onReloadError: (err) => {
      console.error(
        JSON.stringify({
          level: "WARN",
          msg: "openmsp-worker-ts_internal_tls_reload_failed",
          error: err.message,
        }),
      )
    },
  })
  tlsTransportManager.startWatching()

  const kmsClient =
    params.kmsClient ??
    createHttpTemporalDekKmsClient({
      controlPlaneUrl: effectiveInternalUrl,
      getBearerToken: params.getBearerToken,
      fetchFn: tlsTransportManager.fetch,
    })
  const payloadCodec = new OpenMspTenantPayloadCodec({ kmsClient })

  const rpcLayer = Layer.succeed(OpenMspRpc, tlsTransportManager.clients)

  const vaultLayer = effectiveInternalUrl
    ? makeControlPlaneSecretVaultLayer({
        controlPlaneUrl: effectiveInternalUrl,
        getBearerToken: params.getBearerToken,
        fetchFn: tlsTransportManager.fetch,
      })
    : makeScopedMemorySecretVaultLayer({}, { allowDevFallback: true })

  // K02: Fail closed to OBSERVE_ONLY_UNCONFIGURED when OPENMSP_LLM_API_URL is absent,
  // unless an explicit test/demo opt-in (`allowSyntheticDevReasoning`) is enabled!
  const allowSyntheticDev =
    params.allowSyntheticDevReasoning === true ||
    process.env["OPENMSP_ALLOW_SYNTHETIC_DEV_REASONING"] === "true"

  const aiLayer = params.llmApiUrl
    ? makeOpenAiCompatibleTriageReasoningLayer({
        apiUrl: params.llmApiUrl,
        ...(params.llmApiKey ? { apiKey: Redacted.make(params.llmApiKey) } : {}),
        ...(params.llmProviderId ? { providerId: params.llmProviderId } : {}),
        ...(params.llmModelName ? { modelName: params.llmModelName } : {}),
        ...(params.llmRegion ? { residencyRegion: params.llmRegion } : {}),
      })
    : allowSyntheticDev
      ? makePolicyEnforcingDevReasoningLayer({
          allowSyntheticDevProposals: true,
          ...(params.llmProviderId ? { providerId: params.llmProviderId } : {}),
          ...(params.llmModelName ? { modelName: params.llmModelName } : {}),
          ...(params.llmRegion ? { residencyRegion: params.llmRegion } : {}),
        })
      : makeUnconfiguredObserveOnlyReasoningLayer()

  const runtimeLayer = Layer.mergeAll(rpcLayer, vaultLayer, aiLayer)
  const activities = createOpenMspTemporalActivities({
    runtimeLayer,
    controlPlaneUrl: effectiveInternalUrl,
    getBearerToken: params.getBearerToken,
    fetchFn: tlsTransportManager.fetch,
    ...(params.allowLoopbackForLocalTest
      ? { allowLoopbackForLocalTest: true }
      : {}),
    ...(params.k8sConnectorEnabled !== undefined
      ? { k8sConnectorEnabled: params.k8sConnectorEnabled }
      : {}),
  })

  const bundlePath = resolveTemporalWorkflowBundlePath()
  const workflowsPath = bundlePath ? undefined : resolveTemporalWorkflowsPath()
  const failureConverterPath = resolveTemporalFailureConverterPath()
  const activityInterceptor = createTenantContextActivityInterceptor()
  const namespace = params.namespace ?? "default"
  const taskQueues =
    params.taskQueues && params.taskQueues.length > 0
      ? params.taskQueues
      : [TASK_QUEUE_TRIAGE, TASK_QUEUE_CATALOG, TASK_QUEUE_DISCOVERY]

  const workers: Array<Worker> = []
  const runPromises: Array<Promise<void>> = []
  let shuttingDown = false

  try {
    for (const taskQueue of taskQueues) {
      const w = await Worker.create({
        connection,
        namespace,
        taskQueue,
        ...(bundlePath
          ? { workflowBundle: { codePath: bundlePath } }
          : { workflowsPath: workflowsPath! }),
        activities,
        interceptors: {
          activity: [activityInterceptor],
        },
        dataConverter: {
          failureConverterPath,
          payloadCodecs: [payloadCodec],
        },
      })
      workers.push(w)
      runPromises.push(
        w.run().catch((err) => {
          const fatal = err instanceof Error ? err : new Error(String(err))
          console.error(
            JSON.stringify({
              level: "FATAL",
              msg: "temporal_worker_stopped_with_error",
              taskQueue,
              error: fatal.message,
            }),
          )
          if (!shuttingDown) {
            params.onFatalWorkerError?.(fatal)
          }
        }),
      )
    }
  } catch (err) {
    shuttingDown = true
    for (const w of workers) {
      try {
        w.shutdown()
      } catch {
        // ignore shutdown error during startup unwind
      }
    }
    tlsTransportManager.close()
    await connection.close().catch(() => undefined)
    throw err
  }

  return {
    connection,
    workers,
    tlsTransportManager,
    shutdown: async () => {
      shuttingDown = true
      for (const w of workers) {
        try {
          w.shutdown()
        } catch {
          // already stopping
        }
      }
      await Promise.allSettled(runPromises)
      tlsTransportManager.close()
      await connection.close().catch(() => undefined)
    },
  }
}

/**
 * Non-blocking cached file/env Bearer JWT resolver (`5s` stat TTL) so Activity RPCs
 * never block the Node.js event loop on synchronous `readFileSync` (`L-05`).
 * In `k3d-dev` (when neither `OPENMSP_WORKER_JWT*` nor `:8443` SPIFFE mTLS is configured),
 * automatically acquires & refreshes (`45m` TTL) a `system_temporal_worker` machine token
 * from `/auth/dev/token` so `tilt up` / `k3d-dev` Helm installs run zero-config (`C-01`).
 */
export const createCachedWorkerJwtResolver = (options?: {
  readonly cacheTtlMs?: number
  readonly k3dDevControlPlaneUrl?: string
}): (() => Promise<string>) => {
  const ttlMs = Math.max(250, options?.cacheTtlMs ?? 5_000)
  const devBaseUrl = (options?.k3dDevControlPlaneUrl ?? "")
    .trim()
    .replace(/\/+$/, "")
  let cachedToken = ""
  let cachedMtimeMs = -1
  let expiresAtMs = 0
  let cachedDevToken = ""
  let devTokenExpiresAtMs = 0

  return async (): Promise<string> => {
    const tokenFile = (process.env["OPENMSP_WORKER_JWT_FILE"] ?? "").trim()
    const now = Date.now()
    if (tokenFile) {
      if (now < expiresAtMs && cachedToken) {
        return cachedToken
      }
      try {
        const st = await stat(tokenFile)
        if (st.mtimeMs !== cachedMtimeMs || !cachedToken) {
          cachedToken = (await readFile(tokenFile, "utf8")).trim()
          cachedMtimeMs = st.mtimeMs
        }
        expiresAtMs = now + ttlMs
        return cachedToken
      } catch {
        const fallbackEnv = (process.env["OPENMSP_WORKER_JWT"] ?? "").trim()
        if (fallbackEnv) {
          return fallbackEnv
        }
      }
    }

    const envJwt = (process.env["OPENMSP_WORKER_JWT"] ?? "").trim()
    if (envJwt) {
      return envJwt
    }

    if (!devBaseUrl) {
      return ""
    }
    if (now < devTokenExpiresAtMs && cachedDevToken) {
      return cachedDevToken
    }
    try {
      const res = await fetch(`${devBaseUrl}/auth/dev/token`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: AbortSignal.timeout(5_000),
        body: JSON.stringify({
          actor_id: DEMO_IDS.actorAgent,
          role: "system_temporal_worker",
          tenant_id: "",
        }),
      })
      if (res.ok) {
        const json = (await res.json()) as { access_token?: string }
        const minted = (json.access_token ?? "").trim()
        if (minted) {
          cachedDevToken = minted
          devTokenExpiresAtMs = now + 45 * 60 * 1000
          return cachedDevToken
        }
      }
    } catch {
      // Transient startup ordering before control-plane is ready; Activity retry will re-attempt
    }
    return cachedDevToken
  }
}

const loadInternalSpiffeMtlsConfigFromEnv = (): {
  readonly tlsFiles?: InternalTlsFilePaths
  readonly reloadIntervalMs: number
  readonly mtlsEnabled: boolean
  readonly caConfigured: boolean
} => {
  const certFile = (process.env["OPENMSP_INTERNAL_TLS_CERT_FILE"] ?? "").trim()
  const keyFile = (process.env["OPENMSP_INTERNAL_TLS_KEY_FILE"] ?? "").trim()
  const caFile = (
    process.env["OPENMSP_INTERNAL_TLS_CA_FILE"] ??
    process.env["NODE_EXTRA_CA_CERTS"] ??
    ""
  ).trim()
  const servername = (
    process.env["OPENMSP_INTERNAL_TLS_SERVER_NAME"] ?? ""
  ).trim()
  const reloadIntervalMs = parseReloadIntervalMs(
    process.env["OPENMSP_INTERNAL_TLS_RELOAD_INTERVAL_MS"],
  )

  if (!certFile && !keyFile && !caFile) {
    return {
      reloadIntervalMs,
      mtlsEnabled: false,
      caConfigured: false,
    }
  }

  const tlsFiles: InternalTlsFilePaths = {
    ...(certFile ? { certFile } : {}),
    ...(keyFile ? { keyFile } : {}),
    ...(caFile ? { caFile } : {}),
    ...(servername ? { servername } : {}),
  }

  // Validate initial TLS files eagerly at startup (failing fast on missing/mismatched keypair!)
  const verified = loadAndVerifyTlsBundleFromPaths(tlsFiles)
  return {
    tlsFiles,
    reloadIntervalMs,
    mtlsEnabled: Boolean(verified.mtls),
    caConfigured: Boolean(verified.tlsCaPem),
  }
}

const parseTaskQueuesEnv = (): ReadonlyArray<string> => {
  const raw = (process.env["OPENMSP_TASK_QUEUES"] ?? "").trim()
  if (!raw) {
    return [TASK_QUEUE_TRIAGE, TASK_QUEUE_CATALOG, TASK_QUEUE_DISCOVERY]
  }
  const parsed = raw
    .split(",")
    .map((q) => q.trim())
    .filter((q) => q.length > 0)
  return parsed.length > 0
    ? parsed
    : [TASK_QUEUE_TRIAGE, TASK_QUEUE_CATALOG, TASK_QUEUE_DISCOVERY]
}

export const startWorkerDaemon = Effect.scoped(
  Effect.gen(function* () {
    const profile = process.env["OPENMSP_PROFILE"] ?? "k3d-dev"
    const tlsConfig = yield* Effect.try({
      try: () => loadInternalSpiffeMtlsConfigFromEnv(),
      catch: (err) => (err instanceof Error ? err : new Error(String(err))),
    })
    const k8sConnectorEnabled = isKubernetesConnectorEnabledFromEnv()

    const controlPlaneUrl =
      process.env["OPENMSP_CONTROL_PLANE_URL"] ?? "http://localhost:8080"
    const controlPlaneInternalUrl = (
      process.env["OPENMSP_CONTROL_PLANE_INTERNAL_URL"] ?? controlPlaneUrl
    ).trim()
    const temporalAddr = (process.env["OPENMSP_TEMPORAL_ADDR"] ?? "").trim()
    const temporalEnabled =
      process.env["OPENMSP_TEMPORAL_ENABLED"] !== "false" && temporalAddr !== ""
    const temporalNamespace =
      process.env["OPENMSP_TEMPORAL_NAMESPACE"] ?? "default"
    const allowLoopback =
      process.env["OPENMSP_ALLOW_LOOPBACK_FOR_LOCAL_TEST"] === "true"
    const taskQueues = parseTaskQueuesEnv()

    const rawPort = Number.parseInt(
      process.env["OPENMSP_WORKER_HEALTH_PORT"] ?? "8081",
      10,
    )
    const healthPort = Number.isFinite(rawPort) && rawPort >= 0 ? rawPort : 8081

    const healthState: WorkerHealthState = {
      temporalReady: !temporalEnabled,
      temporalAddr: temporalAddr || "disabled",
    }

    yield* acquireWorkerHealthServer(healthPort, healthState)

    const fatalDeferred = yield* Deferred.make<never, Error>()
    const getBearerToken = createCachedWorkerJwtResolver({
      ...(profile === "k3d-dev" && !tlsConfig.mtlsEnabled
        ? { k3dDevControlPlaneUrl: controlPlaneUrl }
        : {}),
    })

    if (temporalEnabled) {
      yield* Effect.acquireRelease(
        Effect.tryPromise({
          try: () =>
            startTemporalWorkers({
              temporalAddr,
              namespace: temporalNamespace,
              controlPlaneUrl,
              controlPlaneInternalUrl,
              ...(tlsConfig.tlsFiles ? { internalTlsFiles: tlsConfig.tlsFiles } : {}),
              internalTlsReloadIntervalMs: tlsConfig.reloadIntervalMs,
              taskQueues,
              getBearerToken,
              allowLoopbackForLocalTest: allowLoopback,
              k8sConnectorEnabled,
              onFatalWorkerError: (fatalErr) => {
                healthState.temporalReady = false
                healthState.fatalError = fatalErr.message
                Effect.runSync(Deferred.fail(fatalDeferred, fatalErr))
              },
              ...(process.env["OPENMSP_LLM_API_URL"]
                ? { llmApiUrl: process.env["OPENMSP_LLM_API_URL"] }
                : {}),
              ...(process.env["OPENMSP_LLM_API_KEY"]
                ? { llmApiKey: process.env["OPENMSP_LLM_API_KEY"] }
                : {}),
              ...(process.env["OPENMSP_LLM_PROVIDER_ID"]
                ? { llmProviderId: process.env["OPENMSP_LLM_PROVIDER_ID"] }
                : {}),
              ...(process.env["OPENMSP_LLM_MODEL"]
                ? { llmModelName: process.env["OPENMSP_LLM_MODEL"] }
                : {}),
              ...(process.env["OPENMSP_LLM_REGION"]
                ? { llmRegion: process.env["OPENMSP_LLM_REGION"] }
                : {}),
            }),
          catch: (err) =>
            err instanceof Error ? err : new Error(String(err)),
        }),
        (handle) => Effect.promise(() => handle.shutdown()),
      )
      healthState.temporalReady = true
    }

    yield* Console.log(
      JSON.stringify({
        level: "INFO",
        msg: "openmsp-worker-ts_started",
        profile,
        controlPlaneUrl,
        controlPlaneInternalUrl,
        temporalAddr: temporalAddr || "disabled",
        temporalEnabled,
        healthPort,
        internalSpiffeMtlsEnabled: tlsConfig.mtlsEnabled,
        internalTlsCaConfigured: tlsConfig.caConfigured,
        internalTlsReloadIntervalMs: tlsConfig.reloadIntervalMs,
        k8sConnectorEnabled,
        llmConfigured: Boolean((process.env["OPENMSP_LLM_API_URL"] ?? "").trim()),
        prebundledWorkflowIsolate: Boolean(resolveTemporalWorkflowBundlePath()),
        registeredConnectors: DAY1_CONNECTOR_REGISTRY.map((c) => c.id),
        taskQueues,
      }),
    )

    const heartbeatLoop = Effect.repeat(
      Console.log(
        JSON.stringify({
          level: "DEBUG",
          msg: "openmsp-worker-ts_heartbeat",
          connectorsReady: DAY1_CONNECTOR_REGISTRY.length,
          temporalReady: healthState.temporalReady,
        }),
      ),
      Schedule.spaced("30 seconds"),
    )

    yield* Effect.raceFirst(heartbeatLoop, Deferred.await(fatalDeferred))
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
  const fiber = Effect.runFork(startWorkerDaemon)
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
