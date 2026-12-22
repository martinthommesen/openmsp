import { createPrivateKey, X509Certificate } from "node:crypto"
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs"
import { readFile, stat } from "node:fs/promises"
import { createServer, type Server } from "node:http"
import { fileURLToPath, pathToFileURL } from "node:url"

import {
  type ConnectorDefinition,
  DAY1_CONNECTOR_REGISTRY,
  makeControlPlaneSecretVaultLayer,
  makeScopedMemorySecretVaultLayer,
} from "@openmsp/connector-sdk"
import { DEMO_IDS, OpenMspRpc } from "@openmsp/rpc-contracts"
import {
  createManagedNodeRpcClients,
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
} from "./ai/reasoning.js"
import { createOpenMspTemporalActivities } from "./temporal/activities.js"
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
  readonly taskQueues?: ReadonlyArray<string>
  readonly getBearerToken: () => string | Promise<string>
  readonly kmsClient?: TemporalDekKmsClient
  readonly allowLoopbackForLocalTest?: boolean
  readonly llmApiUrl?: string
  readonly llmApiKey?: string
  readonly llmProviderId?: string
  readonly llmModelName?: string
  readonly llmRegion?: string
  readonly onFatalWorkerError?: (err: Error) => void
}

export interface RunningTemporalWorkersHandle {
  readonly connection: NativeConnection
  readonly workers: ReadonlyArray<Worker>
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
  const internalFetch = createInternalControlPlaneFetch({
    ...(params.internalMtls ? { mtls: params.internalMtls } : {}),
    ...(params.internalTlsCaPem ? { tlsCaPem: params.internalTlsCaPem } : {}),
  })

  const kmsClient =
    params.kmsClient ??
    createHttpTemporalDekKmsClient({
      controlPlaneUrl: effectiveInternalUrl,
      getBearerToken: params.getBearerToken,
      fetchFn: internalFetch,
    })
  const payloadCodec = new OpenMspTenantPayloadCodec({ kmsClient })

  const managedRpc = createManagedNodeRpcClients({
    baseUrl: effectiveInternalUrl,
    httpVersion: "1.1",
    ...(params.internalMtls ? { mtls: params.internalMtls } : {}),
    getHeaders: async (): Promise<Record<string, string>> => {
      const tok = (await params.getBearerToken()).trim()
      const headers: Record<string, string> = {}
      if (tok) {
        headers["Authorization"] = `Bearer ${tok}`
      }
      return headers
    },
  })
  const rpcLayer = Layer.succeed(OpenMspRpc, managedRpc.clients)

  const vaultLayer = effectiveInternalUrl
    ? makeControlPlaneSecretVaultLayer({
        controlPlaneUrl: effectiveInternalUrl,
        getBearerToken: params.getBearerToken,
        fetchFn: internalFetch,
      })
    : makeScopedMemorySecretVaultLayer({}, { allowDevFallback: true })

  const aiLayer = params.llmApiUrl
    ? makeOpenAiCompatibleTriageReasoningLayer({
        apiUrl: params.llmApiUrl,
        ...(params.llmApiKey ? { apiKey: Redacted.make(params.llmApiKey) } : {}),
        ...(params.llmProviderId ? { providerId: params.llmProviderId } : {}),
        ...(params.llmModelName ? { modelName: params.llmModelName } : {}),
        ...(params.llmRegion ? { residencyRegion: params.llmRegion } : {}),
      })
    : makePolicyEnforcingDevReasoningLayer({
        ...(params.llmProviderId ? { providerId: params.llmProviderId } : {}),
        ...(params.llmModelName ? { modelName: params.llmModelName } : {}),
        ...(params.llmRegion ? { residencyRegion: params.llmRegion } : {}),
      })

  const runtimeLayer = Layer.mergeAll(rpcLayer, vaultLayer, aiLayer)
  const activities = createOpenMspTemporalActivities({
    runtimeLayer,
    controlPlaneUrl: effectiveInternalUrl,
    getBearerToken: params.getBearerToken,
    fetchFn: internalFetch,
    ...(params.allowLoopbackForLocalTest
      ? { allowLoopbackForLocalTest: true }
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
    managedRpc.close()
    await connection.close().catch(() => undefined)
    throw err
  }

  return {
    connection,
    workers,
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
      managedRpc.close()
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

const loadInternalSpiffeMtlsFromEnv = (): {
  readonly mtls?: NodeSpiffeMtlsOptions
  readonly tlsCaPem?: Buffer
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

  if (caFile !== "" && !existsSync(caFile)) {
    throw new Error(
      `OPENMSP_INTERNAL_TLS_CA_FILE / NODE_EXTRA_CA_CERTS path does not exist: ${caFile}`,
    )
  }
  const caPem = caFile !== "" ? readFileSync(caFile) : undefined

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
    const certPem = readFileSync(certFile)
    const keyPem = readFileSync(keyFile)
    const x509 = new X509Certificate(certPem)
    const privKey = createPrivateKey(keyPem)
    if (!x509.checkPrivateKey(privKey)) {
      throw new Error(
        "Worker SPIFFE X.509 certificate public key does not match private key",
      )
    }
    return {
      mtls: {
        certPem,
        keyPem,
        caPem,
        ...(servername ? { servername } : {}),
      },
      tlsCaPem: caPem,
    }
  }

  return {
    ...(caPem ? { tlsCaPem: caPem } : {}),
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
    const tlsMaterial = yield* Effect.try({
      try: () => loadInternalSpiffeMtlsFromEnv(),
      catch: (err) => (err instanceof Error ? err : new Error(String(err))),
    })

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
      ...(profile === "k3d-dev" && !tlsMaterial.mtls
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
              ...(tlsMaterial.mtls ? { internalMtls: tlsMaterial.mtls } : {}),
              ...(tlsMaterial.tlsCaPem
                ? { internalTlsCaPem: tlsMaterial.tlsCaPem }
                : {}),
              taskQueues,
              getBearerToken,
              allowLoopbackForLocalTest: allowLoopback,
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
        internalSpiffeMtlsEnabled: Boolean(tlsMaterial.mtls),
        internalTlsCaConfigured: Boolean(tlsMaterial.tlsCaPem),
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
