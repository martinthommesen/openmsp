import {
  Code,
  ConnectError,
  createClient,
  type Client,
  type Transport,
} from "@connectrpc/connect"
import { createConnectTransport } from "@connectrpc/connect-web"
import { Context, Data, Effect, Layer } from "effect"

import { CatalogService } from "./gen/openmsp/v1/catalog_pb.js"
import {
  AuditService,
  ConnectorService,
  EdgeGatewayService,
  EventHubService,
} from "./gen/openmsp/v1/edge_and_hub_pb.js"
import { IntelligenceService } from "./gen/openmsp/v1/intelligence_pb.js"
import { OperationsService } from "./gen/openmsp/v1/operations_pb.js"
import { PartyService } from "./gen/openmsp/v1/party_pb.js"
import { SyncService } from "./gen/openmsp/v1/sync_pb.js"
import { TopologyService } from "./gen/openmsp/v1/topology_pb.js"

export * from "./gen/openmsp/v1/common_pb.js"
export * from "./gen/openmsp/v1/party_pb.js"
export * from "./gen/openmsp/v1/topology_pb.js"
export * from "./gen/openmsp/v1/operations_pb.js"
export * from "./gen/openmsp/v1/catalog_pb.js"
export * from "./gen/openmsp/v1/intelligence_pb.js"
export * from "./gen/openmsp/v1/sync_pb.js"
export * from "./gen/openmsp/v1/edge_and_hub_pb.js"
export * from "./kubernetes.js"
export * from "./ids.js"

export class RpcCallError extends Data.TaggedError("RpcCallError")<{
  readonly procedure: string
  readonly code: number
  readonly message: string
  readonly cause?: unknown
}> {}

export interface OpenMspClients {
  readonly party: Client<typeof PartyService>
  readonly topology: Client<typeof TopologyService>
  readonly operations: Client<typeof OperationsService>
  readonly catalog: Client<typeof CatalogService>
  readonly intelligence: Client<typeof IntelligenceService>
  readonly sync: Client<typeof SyncService>
  readonly connector: Client<typeof ConnectorService>
  readonly edgeGateway: Client<typeof EdgeGatewayService>
  readonly eventHub: Client<typeof EventHubService>
  readonly audit: Client<typeof AuditService>
}

export class OpenMspRpc extends Context.Tag("@openmsp/OpenMspRpc")<
  OpenMspRpc,
  OpenMspClients
>() {}

export interface RpcConfig {
  readonly baseUrl: string
  readonly getHeaders?: () => Record<string, string> | Promise<Record<string, string>>
  readonly defaultTimeoutMs?: number
}

export interface CallRpcOptions {
  readonly signal?: AbortSignal
  readonly timeoutMs?: number
}

export const makeClientsFromTransport = (transport: Transport): OpenMspClients => ({
  party: createClient(PartyService, transport),
  topology: createClient(TopologyService, transport),
  operations: createClient(OperationsService, transport),
  catalog: createClient(CatalogService, transport),
  intelligence: createClient(IntelligenceService, transport),
  sync: createClient(SyncService, transport),
  connector: createClient(ConnectorService, transport),
  edgeGateway: createClient(EdgeGatewayService, transport),
  eventHub: createClient(EventHubService, transport),
  audit: createClient(AuditService, transport),
})

const bytesToHex = (buf: Uint8Array): string => {
  let out = ""
  for (let i = 0; i < buf.length; i += 1) {
    out += buf[i]!.toString(16).padStart(2, "0")
  }
  return out
}

export const generateW3cTraceparent = (): string => {
  const buf = new Uint8Array(24)
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(buf)
  } else {
    for (let i = 0; i < buf.length; i += 1) {
      buf[i] = Math.floor(Math.random() * 256)
    }
  }
  // Ensure neither trace-id nor span-id is all-zero
  if (buf[0] === 0) {
    buf[0] = 1
  }
  if (buf[16] === 0) {
    buf[16] = 1
  }
  const traceId = bytesToHex(buf.subarray(0, 16))
  const spanId = bytesToHex(buf.subarray(16, 24))
  return `00-${traceId}-${spanId}-01`
}

const isAbortSignalLike = (value: unknown): value is AbortSignal =>
  typeof value === "object" &&
  value !== null &&
  "aborted" in value &&
  typeof (value as AbortSignal).addEventListener === "function"

export const makeWebRpcLayer = (config: RpcConfig): Layer.Layer<OpenMspRpc> =>
  Layer.sync(OpenMspRpc, () => {
    const transport = createConnectTransport({
      baseUrl: config.baseUrl,
      ...(config.defaultTimeoutMs !== undefined
        ? { defaultTimeoutMs: config.defaultTimeoutMs }
        : {}),
      interceptors: [
        (next) => async (req) => {
          if (req.signal.aborted) {
            throw new ConnectError("request aborted", Code.Canceled)
          }
          const extra = (await config.getHeaders?.()) ?? {}
          if (req.signal.aborted) {
            throw new ConnectError("request aborted", Code.Canceled)
          }
          for (const [k, v] of Object.entries(extra)) {
            req.header.set(k, v)
          }
          if (!req.header.get("traceparent")) {
            req.header.set("traceparent", generateW3cTraceparent())
          }
          return next(req)
        },
      ],
    })
    return makeClientsFromTransport(transport)
  })

/**
 * Wraps any unary ConnectRPC promise into a typed `Effect<Res, RpcCallError>`,
 * forwarding both Effect fiber interruption and an optional caller `AbortSignal`
 * (e.g. TanStack Query cancellation) plus optional per-call `timeoutMs` into the
 * underlying ConnectRPC transport call.
 */
export const callRpc = <Res>(
  procedure: string,
  invoke: (signal: AbortSignal) => Promise<Res>,
  options?: CallRpcOptions | AbortSignal,
): Effect.Effect<Res, RpcCallError> => {
  const callerSignal = isAbortSignalLike(options) ? options : options?.signal
  const timeoutMs = isAbortSignalLike(options) ? undefined : options?.timeoutMs

  return Effect.tryPromise({
    try: async (effectSignal) => {
      // An Effect can run repeatedly or concurrently. Each invocation owns its deadline.
      const signals = [effectSignal]
      if (callerSignal) signals.push(callerSignal)
      if (timeoutMs !== undefined && timeoutMs > 0) {
        signals.push(AbortSignal.timeout(timeoutMs))
      }
      const signal =
        signals.length === 1 ? effectSignal : AbortSignal.any(signals)
      try {
        signal.throwIfAborted()
        const result = await invoke(signal)
        signal.throwIfAborted()
        return result
      } catch (cause) {
        // Connect can translate an expired deadline to Canceled. Keep the first abort reason.
        if (!signal.aborted) throw cause
        if (signal.reason instanceof ConnectError) throw signal.reason
        if (signal.reason?.name === "TimeoutError") {
          throw new ConnectError(
            `RPC ${procedure} timed out`,
            Code.DeadlineExceeded,
            undefined,
            undefined,
            cause,
          )
        }
        throw new ConnectError(
          "request aborted",
          Code.Canceled,
          undefined,
          undefined,
          cause,
        )
      }
    },
    catch: (cause) =>
      new RpcCallError({
        procedure,
        code:
          cause instanceof ConnectError
            ? cause.code
            : cause instanceof Error && cause.name === "AbortError"
              ? Code.Canceled
              : cause instanceof Error && cause.name === "TimeoutError"
                ? Code.DeadlineExceeded
                : -1,
        message:
          cause instanceof ConnectError
            ? cause.rawMessage
            : cause instanceof Error
              ? cause.message
              : String(cause),
        cause,
      }),
  })
}
