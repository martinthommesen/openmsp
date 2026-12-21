import { createConnectTransport } from "@connectrpc/connect-node"
import { Layer } from "effect"

import { makeClientsFromTransport, OpenMspRpc, type RpcConfig } from "./index.js"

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

/**
 * Node.js ConnectRPC transport Layer supporting HTTP/2 client-streaming
 * (`EdgeGatewayService.StreamEdgeAssertions`) and SPIFFE X.509 mTLS (`:8444`).
 */
export const makeNodeRpcLayer = (config: NodeRpcConfig): Layer.Layer<OpenMspRpc> =>
  Layer.sync(OpenMspRpc, () => {
    const interceptor =
      (next: Parameters<NonNullable<Parameters<typeof createConnectTransport>[0]["interceptors"]>[number]>[0]) =>
      async (req: Parameters<typeof next>[0]) => {
        const extra = (await config.getHeaders?.()) ?? {}
        for (const [k, v] of Object.entries(extra)) {
          req.header.set(k, v)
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

    const transport =
      (config.httpVersion ?? "2") === "2"
        ? createConnectTransport({
            baseUrl: config.baseUrl,
            httpVersion: "2",
            ...(nodeOptions ? { nodeOptions } : {}),
            interceptors: [interceptor],
          })
        : createConnectTransport({
            baseUrl: config.baseUrl,
            httpVersion: "1.1",
            ...(nodeOptions ? { nodeOptions } : {}),
            interceptors: [interceptor],
          })

    return makeClientsFromTransport(transport)
  })
