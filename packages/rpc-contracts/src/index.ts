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
  let linkedController: AbortController | undefined

  return Effect.tryPromise({
    try: async (effectSignal) => {
      if (!callerSignal && (timeoutMs === undefined || timeoutMs <= 0)) {
        return invoke(effectSignal)
      }

      const controller = new AbortController()
      linkedController = controller
      const abortFrom = (source: AbortSignal) => {
        if (!controller.signal.aborted) {
          controller.abort(source.reason)
        }
      }

      if (effectSignal.aborted) {
        abortFrom(effectSignal)
      } else if (callerSignal?.aborted) {
        abortFrom(callerSignal)
      }

      const onEffectAbort = () => abortFrom(effectSignal)
      const onCallerAbort = () => {
        if (callerSignal) {
          abortFrom(callerSignal)
        }
      }

      effectSignal.addEventListener("abort", onEffectAbort, { once: true })
      callerSignal?.addEventListener("abort", onCallerAbort, { once: true })

      let timer: ReturnType<typeof setTimeout> | undefined
      if (timeoutMs !== undefined && timeoutMs > 0 && !controller.signal.aborted) {
        timer = setTimeout(() => {
          if (!controller.signal.aborted) {
            controller.abort(
              new ConnectError(
                `RPC ${procedure} timed out after ${timeoutMs}ms`,
                Code.DeadlineExceeded,
              ),
            )
          }
        }, timeoutMs)
      }

      try {
        if (controller.signal.aborted) {
          throw controller.signal.reason instanceof ConnectError
            ? controller.signal.reason
            : new ConnectError("request aborted", Code.Canceled)
        }
        return await invoke(controller.signal)
      } finally {
        if (timer !== undefined) {
          clearTimeout(timer)
        }
        effectSignal.removeEventListener("abort", onEffectAbort)
        callerSignal?.removeEventListener("abort", onCallerAbort)
      }
    },
    catch: (cause) => {
      if (cause instanceof ConnectError) {
        return new RpcCallError({
          procedure,
          code: cause.code,
          message: cause.rawMessage,
          cause,
        })
      }
      if (linkedController?.signal.reason instanceof ConnectError) {
        const reason = linkedController.signal.reason
        return new RpcCallError({
          procedure,
          code: reason.code,
          message: reason.rawMessage,
          cause,
        })
      }
      if (
        (cause instanceof Error && cause.name === "AbortError") ||
        callerSignal?.aborted
      ) {
        return new RpcCallError({
          procedure,
          code: Code.Canceled,
          message: cause instanceof Error ? cause.message : "request aborted",
          cause,
        })
      }
      return new RpcCallError({
        procedure,
        code: -1,
        message: cause instanceof Error ? cause.message : String(cause),
        cause,
      })
    },
  })
}
