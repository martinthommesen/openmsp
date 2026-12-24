import { Code, ConnectError } from "@connectrpc/connect"
import { createConnectTransport, Http2SessionManager } from "@connectrpc/connect-node"
import { Effect, Layer } from "effect"

import {
  generateW3cTraceparent,
  makeClientsFromTransport,
  type OpenMspClients,
  OpenMspRpc,
  type RpcConfig,
} from "./index.js"

export { newDefaultEdgeWorkerId, newInstanceId } from "./ids.js"

export interface NodeSpiffeMtlsOptions {
  readonly certPem: string | Buffer
  readonly keyPem: string | Buffer
  readonly caPem: string | Buffer
  readonly servername?: string
}

export interface NodeRpcConfig extends RpcConfig {
  readonly httpVersion?: "1.1" | "2"
  readonly mtls?: NodeSpiffeMtlsOptions
}

export interface ManagedNodeRpcClients {
  readonly clients: OpenMspClients
  readonly close: () => void
}

/**
 * Creates ConnectRPC Node.js clients backed by an explicit `Http2SessionManager`
 * (when `httpVersion === "2"`) whose `close()` drains/aborts open HTTP/2 sessions
 * during SPIFFE X.509 SVID rotation without leaking file descriptors.
 */
export const createManagedNodeRpcClients = (
  config: NodeRpcConfig,
): ManagedNodeRpcClients => {
  const interceptor =
    (
      next: Parameters<
        NonNullable<Parameters<typeof createConnectTransport>[0]["interceptors"]>[number]
      >[0],
    ) =>
    async (req: Parameters<typeof next>[0]) => {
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
    }

  const nodeOptions = config.mtls
    ? {
        cert: config.mtls.certPem,
        key: config.mtls.keyPem,
        ca: config.mtls.caPem,
        rejectUnauthorized: true,
        minVersion: "TLSv1.3" as const,
        ...(config.mtls.servername ? { servername: config.mtls.servername } : {}),
      }
    : undefined

  let sessionManager: Http2SessionManager | undefined
  const timeoutOpt =
    config.defaultTimeoutMs !== undefined
      ? { defaultTimeoutMs: config.defaultTimeoutMs }
      : {}
  const transport =
    (config.httpVersion ?? "2") === "2"
      ? (() => {
          sessionManager = new Http2SessionManager(
            config.baseUrl,
            {
              pingIntervalMs: 30_000,
              idleConnectionTimeoutMs: 5 * 60 * 1000,
            },
            nodeOptions,
          )
          return createConnectTransport({
            baseUrl: config.baseUrl,
            httpVersion: "2",
            sessionManager,
            ...timeoutOpt,
            ...(nodeOptions ? { nodeOptions } : {}),
            interceptors: [interceptor],
          })
        })()
      : createConnectTransport({
          baseUrl: config.baseUrl,
          httpVersion: "1.1",
          ...timeoutOpt,
          ...(nodeOptions ? { nodeOptions } : {}),
          interceptors: [interceptor],
        })

  let closed = false
  return {
    clients: makeClientsFromTransport(transport),
    close: () => {
      if (!closed) {
        closed = true
        sessionManager?.abort()
      }
    },
  }
}

/**
 * Scoped Node.js ConnectRPC transport Layer that automatically closes the underlying
 * `Http2SessionManager` when the Effect `Layer` scope exits.
 */
export const makeScopedNodeRpcLayer = (
  config: NodeRpcConfig,
): Layer.Layer<OpenMspRpc> =>
  Layer.scoped(
    OpenMspRpc,
    Effect.acquireRelease(
      Effect.sync(() => createManagedNodeRpcClients(config)),
      (managed) => Effect.sync(() => managed.close()),
    ).pipe(Effect.map((managed) => managed.clients)),
  )

/**
 * Node.js ConnectRPC transport Layer supporting HTTP/2 client-streaming
 * (`EdgeGatewayService.StreamEdgeAssertions`) and SPIFFE X.509 mTLS (`:8443`/`:8444`),
 * automatically closing its `Http2SessionManager` when the Layer scope finalizes.
 */
export const makeNodeRpcLayer = (config: NodeRpcConfig): Layer.Layer<OpenMspRpc> =>
  makeScopedNodeRpcLayer(config)


