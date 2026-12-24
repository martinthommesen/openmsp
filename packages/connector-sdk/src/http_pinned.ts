import * as http from "node:http"
import * as https from "node:https"
import { isIP } from "node:net"
import { StringDecoder } from "node:string_decoder"

import { Context, Effect, Either } from "effect"

import {
  ConnectorToolError,
  type DnsLookupAllFn,
  type ExecutionPlane,
  resolveAndValidateOutboundUrl,
  SsrfBlockedUrlError,
} from "./index.js"

export interface SafeConnectorFetchRequest {
  readonly url: string
  readonly plane: ExecutionPlane
  readonly connectorId?: string
  readonly toolName?: string
  readonly method?: "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string | Uint8Array
  readonly timeoutMs?: number
  readonly maxResponseBytes?: number
  readonly maxRedirects?: number
  readonly dnsLookup?: DnsLookupAllFn
  readonly tlsCaPem?: string | Buffer
  /**
   * Explicitly marks a non-safe HTTP method (`POST`/`PUT`/`PATCH`/`DELETE`) as safely
   * idempotent on the provider side, permitting multi-IP failover before response headers arrive.
   * Defaults to `false` (`K04`) so mutations never replay blindly across alternate IPs after bytes
   * may have been sent or accepted.
   */
  readonly idempotent?: boolean
  /**
   * Optional streaming completion predicate evaluated on each response chunk after headers arrive.
   * Returning `true` resolves immediately with received bytes and closes the stream without
   * waiting for EOF (used for long-lived `text/event-stream` MCP responses, `K16`).
   */
  readonly completeWhen?: (ctx: {
    readonly status: number
    readonly headers: Readonly<Record<string, string>>
    readonly accumulatedText: string
  }) => boolean
  /**
   * Strictly `false` in production; may only be enabled via `ConnectorHttpTransportConfig`
   * in local E2E / unit test harnesses targeting ephemeral `127.0.0.1` mock servers.
   */
  readonly allowLoopbackForLocalTest?: boolean
}

export interface SafeConnectorFetchResponse {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly bodyText: string
  readonly finalUrl: string
}

export class ConnectorHttpTransportConfig extends Context.Tag(
  "@openmsp/ConnectorHttpTransportConfig",
)<
  ConnectorHttpTransportConfig,
  {
    readonly dnsLookup?: DnsLookupAllFn
    readonly allowLoopbackForLocalTest?: boolean
    readonly tlsCaPem?: string | Buffer
    readonly defaultTimeoutMs?: number
    readonly serviceAccountTokenFileForLocalTest?: string
    readonly serviceAccountCaFileForLocalTest?: string
    readonly inClusterApiUrlForLocalTest?: string
  }
>() {}

const SAFE_IDEMPOTENT_HTTP_METHODS = new Set(["GET", "HEAD", "OPTIONS"])

const PRE_CONNECT_SOCKET_ERROR_CODES = new Set([
  "ECONNREFUSED",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "EADDRNOTAVAIL",
])

const CROSS_ORIGIN_SAFE_HEADERS = new Set([
  "accept",
  "accept-language",
  "user-agent",
])

const BODY_ENTITY_HEADERS = new Set([
  "content-type",
  "content-length",
  "content-encoding",
  "transfer-encoding",
])

class PinnedConnectHopError {
  readonly error: ConnectorToolError
  readonly beforeResponse: boolean
  readonly preConnectZeroBytesWritten: boolean
  constructor(
    error: ConnectorToolError,
    beforeResponse: boolean,
    preConnectZeroBytesWritten: boolean,
  ) {
    this.error = error
    this.beforeResponse = beforeResponse
    this.preConnectZeroBytesWritten = preConnectZeroBytesWritten
  }
}

const sanitizeCallerHeaders = (
  headers: Readonly<Record<string, string>>,
): Record<string, string> => {
  const clean: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase().trim()
    if (
      !lower ||
      lower === "host" ||
      lower === "content-length" ||
      lower.includes("\r") ||
      lower.includes("\n") ||
      v.includes("\r") ||
      v.includes("\n")
    ) {
      continue
    }
    clean[k] = v
  }
  return clean
}

const flattenIncomingHeaders = (
  headers: http.IncomingHttpHeaders,
): Record<string, string> => {
  const flatHeaders: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v === "string") {
      flatHeaders[k.toLowerCase()] = v
    } else if (Array.isArray(v)) {
      flatHeaders[k.toLowerCase()] = v.join(", ")
    }
  }
  return flatHeaders
}

const executeSinglePinnedHop = (params: {
  readonly targetUrl: URL
  readonly pinnedAddress: string
  readonly method: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string | Uint8Array
  readonly timeoutMs: number
  readonly maxResponseBytes: number
  readonly tlsCaPem?: string | Buffer
  readonly allowPostWriteFailover: boolean
  readonly completeWhen?: SafeConnectorFetchRequest["completeWhen"]
  readonly connectorId: string
  readonly toolName: string
}): Effect.Effect<
  {
    readonly status: number
    readonly headers: Record<string, string>
    readonly bodyBytes: Buffer
  },
  PinnedConnectHopError
> =>
  Effect.async((resume) => {
    const isHttps = params.targetUrl.protocol === "https:"
    const family = isIP(params.pinnedAddress) === 6 ? 6 : 4
    const cleanHost = params.targetUrl.hostname.replace(/^\[|\]$/g, "")
    const defaultPort = isHttps ? 443 : 80
    const port = params.targetUrl.port
      ? Number.parseInt(params.targetUrl.port, 10)
      : defaultPort

    const sanitizedCaller = sanitizeCallerHeaders(params.headers)
    const reqHeaders: Record<string, string | number> = {
      "User-Agent": "OpenMSP-Connector/0.4",
      Accept: "application/json",
      ...sanitizedCaller,
      // `Host` MUST always come last so caller headers can never spoof virtual-host routing
      Host: params.targetUrl.host,
    }
    const payloadBuf =
      params.body === undefined
        ? undefined
        : typeof params.body === "string"
          ? Buffer.from(params.body, "utf8")
          : Buffer.from(params.body)
    if (payloadBuf !== undefined) {
      reqHeaders["Content-Length"] = payloadBuf.byteLength
    }

    const pinnedLookup = (
      _hostname: string,
      opts: unknown,
      cb: (
        err: NodeJS.ErrnoException | null,
        address: string | Array<{ address: string; family: number }>,
        fam?: number,
      ) => void,
    ) => {
      const allRequested =
        typeof opts === "object" &&
        opts !== null &&
        (opts as { all?: boolean }).all === true
      if (allRequested) {
        cb(null, [{ address: params.pinnedAddress, family }])
      } else {
        cb(null, params.pinnedAddress, family)
      }
    }

    const requestOpts: https.RequestOptions = {
      protocol: params.targetUrl.protocol,
      hostname: cleanHost,
      port,
      method: params.method,
      path: `${params.targetUrl.pathname}${params.targetUrl.search}`,
      headers: reqHeaders,
      timeout: params.timeoutMs,
      agent: false,
      lookup: pinnedLookup as https.RequestOptions["lookup"],
      ...(isHttps
        ? {
            servername: isIP(cleanHost) === 0 ? cleanHost : undefined,
            minVersion: "TLSv1.2",
            ...(params.tlsCaPem ? { ca: params.tlsCaPem } : {}),
          }
        : {}),
    }

    let settled = false
    let socketConnected = false
    let responseReceived = false
    const finish = (
      result: Effect.Effect<
        {
          readonly status: number
          readonly headers: Record<string, string>
          readonly bodyBytes: Buffer
        },
        PinnedConnectHopError
      >,
    ) => {
      if (!settled) {
        settled = true
        resume(result)
      }
    }

    const transportMod = isHttps ? https : http
    const req = transportMod.request(requestOpts, (res) => {
      responseReceived = true
      const status = res.statusCode ?? 0
      const flatHeaders = flattenIncomingHeaders(res.headers)
      const isRedirectWithLocation =
        (status === 301 ||
          status === 302 ||
          status === 303 ||
          status === 307 ||
          status === 308) &&
        Boolean(flatHeaders["location"])
      const decoder =
        params.completeWhen && !isRedirectWithLocation
          ? new StringDecoder("utf8")
          : undefined
      let accumulatedText = ""
      const chunks: Array<Buffer> = []
      let total = 0

      res.on("data", (chunk: Buffer) => {
        if (settled) {
          return
        }
        total += chunk.byteLength
        if (total > params.maxResponseBytes) {
          finish(
            Effect.fail(
              new PinnedConnectHopError(
                new ConnectorToolError({
                  connectorId: params.connectorId,
                  toolName: params.toolName,
                  message: `Outbound HTTP response exceeded ${params.maxResponseBytes} byte ceiling`,
                  retryable: false,
                }),
                false,
                false,
              ),
            ),
          )
          req.destroy()
          return
        }
        chunks.push(chunk)
        if (decoder && params.completeWhen) {
          accumulatedText += decoder.write(chunk)
          if (
            params.completeWhen({
              status,
              headers: flatHeaders,
              accumulatedText,
            })
          ) {
            finish(
              Effect.succeed({
                status,
                headers: flatHeaders,
                bodyBytes: Buffer.concat(chunks),
              }),
            )
            req.destroy()
          }
        }
      })

      res.on("end", () => {
        finish(
          Effect.succeed({
            status,
            headers: flatHeaders,
            bodyBytes: Buffer.concat(chunks),
          }),
        )
      })

      res.on("error", (err) => {
        finish(
          Effect.fail(
            new PinnedConnectHopError(
              new ConnectorToolError({
                connectorId: params.connectorId,
                toolName: params.toolName,
                message: `Outbound HTTP stream error: ${err.message}`,
                retryable: params.allowPostWriteFailover,
              }),
              false,
              false,
            ),
          ),
        )
      })
    })

    req.on("socket", (socket) => {
      if (socket.readyState === "open") {
        socketConnected = true
      }
      socket.once("connect", () => {
        socketConnected = true
      })
      socket.once("secureConnect", () => {
        socketConnected = true
      })
    })

    req.on("timeout", () => {
      req.destroy()
      finish(
        Effect.fail(
          new PinnedConnectHopError(
            new ConnectorToolError({
              connectorId: params.connectorId,
              toolName: params.toolName,
              message: `Outbound HTTP request timed out after ${params.timeoutMs}ms`,
              retryable: params.allowPostWriteFailover,
            }),
            !responseReceived,
            false,
          ),
        ),
      )
    })

    req.on("error", (err) => {
      const errCode = (err as NodeJS.ErrnoException).code ?? ""
      // In Node.js, `socket.bytesWritten` includes queued user-space `writableLength` prior to connect!
      const bytesFlushedToKernel = Math.max(
        0,
        (req.socket?.bytesWritten ?? 0) - (req.socket?.writableLength ?? 0),
      )
      const preConnectZeroBytes =
        !responseReceived &&
        !socketConnected &&
        bytesFlushedToKernel === 0 &&
        PRE_CONNECT_SOCKET_ERROR_CODES.has(errCode)
      finish(
        Effect.fail(
          new PinnedConnectHopError(
            new ConnectorToolError({
              connectorId: params.connectorId,
              toolName: params.toolName,
              message: `Outbound HTTP connection failed: ${err.message}`,
              retryable: params.allowPostWriteFailover || preConnectZeroBytes,
            }),
            !responseReceived,
            preConnectZeroBytes,
          ),
        ),
      )
    })

    if (payloadBuf !== undefined) {
      req.write(payloadBuf)
    }
    req.end()

    return Effect.sync(() => {
      if (!req.destroyed) {
        req.destroy()
      }
    })
  })

/**
 * DNS-Pinned, Redirect-Revalidating SSRF-Safe HTTP Client (`M3-Q6` + `M3H-Q4` + `K04`):
 *   - Resolves and validates all DNS A/AAAA records against the execution plane's blocklists
 *   - Pins the TCP/TLS socket directly to validated IPs with safe multi-IP connect failover
 *     (non-idempotent methods only fail over on pre-connect zero-byte errors like `ECONNREFUSED`)
 *   - Preserves TLS SNI (`servername`) & enforces non-overridable HTTP `Host`
 *   - Re-validates every `3xx` redirect hop and enforces a strict cross-origin header allowlist
 */
export const safeConnectorFetch = (
  request: SafeConnectorFetchRequest,
): Effect.Effect<
  SafeConnectorFetchResponse,
  SsrfBlockedUrlError | ConnectorToolError
> =>
  Effect.gen(function* () {
    const ambientOpt = yield* Effect.serviceOption(ConnectorHttpTransportConfig)
    const ambient = ambientOpt._tag === "Some" ? ambientOpt.value : undefined
    const allowLoopback =
      request.allowLoopbackForLocalTest ?? ambient?.allowLoopbackForLocalTest ?? false
    const dnsLookup = request.dnsLookup ?? ambient?.dnsLookup
    const tlsCaPem = request.tlsCaPem ?? ambient?.tlsCaPem
    const timeoutMs = request.timeoutMs ?? ambient?.defaultTimeoutMs ?? 10_000
    const maxResponseBytes = request.maxResponseBytes ?? 2 * 1024 * 1024
    const maxRedirects = Math.max(0, Math.min(request.maxRedirects ?? 3, 5))
    const connectorId = request.connectorId ?? "connector"
    const toolName = request.toolName ?? "safeConnectorFetch"

    let currentUrlStr = request.url
    let currentMethod = request.method ?? "GET"
    let currentBody = request.body
    let currentHeaders: Record<string, string> = { ...(request.headers ?? {}) }
    let initialOrigin: string | null = null

    for (let hop = 0; hop <= maxRedirects; hop++) {
      const validated = yield* resolveAndValidateOutboundUrl(
        currentUrlStr,
        request.plane,
        dnsLookup,
        { allowLoopbackForLocalTest: allowLoopback },
      )
      const targetUrl = validated.url
      const candidateIps = validated.resolvedAddresses

      if (initialOrigin === null) {
        initialOrigin = targetUrl.origin
      } else if (targetUrl.origin !== initialOrigin) {
        // Strict cross-origin redirect header allowlist: drop ALL auth/session/vendor headers!
        for (const k of Object.keys(currentHeaders)) {
          const lower = k.toLowerCase()
          const keepContentType = lower === "content-type" && currentBody !== undefined
          if (!CROSS_ORIGIN_SAFE_HEADERS.has(lower) && !keepContentType) {
            delete currentHeaders[k]
          }
        }
      }

      const allowPostWriteFailover =
        SAFE_IDEMPOTENT_HTTP_METHODS.has(currentMethod.toUpperCase()) ||
        request.idempotent === true

      let hopRes:
        | {
            readonly status: number
            readonly headers: Record<string, string>
            readonly bodyBytes: Buffer
          }
        | undefined
      let lastHopErr: ConnectorToolError | undefined

      for (const [idx, pinnedIp] of candidateIps.entries()) {
        const attempt = yield* Effect.either(
          executeSinglePinnedHop({
            targetUrl,
            pinnedAddress: pinnedIp,
            method: currentMethod,
            headers: currentHeaders,
            ...(currentBody !== undefined ? { body: currentBody } : {}),
            timeoutMs,
            maxResponseBytes,
            ...(tlsCaPem !== undefined ? { tlsCaPem } : {}),
            allowPostWriteFailover,
            ...(request.completeWhen ? { completeWhen: request.completeWhen } : {}),
            connectorId,
            toolName,
          }),
        )
        if (Either.isRight(attempt)) {
          hopRes = attempt.right
          break
        }
        lastHopErr = attempt.left.error
        const hasMoreCandidates = idx < candidateIps.length - 1
        const canFailoverThisError = allowPostWriteFailover
          ? attempt.left.beforeResponse
          : attempt.left.preConnectZeroBytesWritten
        if (!canFailoverThisError || !hasMoreCandidates) {
          return yield* Effect.fail(attempt.left.error)
        }
      }

      if (!hopRes) {
        return yield* Effect.fail(
          lastHopErr ??
            new ConnectorToolError({
              connectorId,
              toolName,
              message: "Outbound HTTP connection failed across all resolved IPs",
              retryable: allowPostWriteFailover,
            }),
        )
      }

      const isRedirect =
        hopRes.status === 301 ||
        hopRes.status === 302 ||
        hopRes.status === 303 ||
        hopRes.status === 307 ||
        hopRes.status === 308
      const location = hopRes.headers["location"]

      if (isRedirect && location) {
        if (hop === maxRedirects) {
          return yield* Effect.fail(
            new ConnectorToolError({
              connectorId,
              toolName,
              message: `Exceeded maximum redirect limit (${maxRedirects})`,
              retryable: false,
            }),
          )
        }
        let nextUrl: URL
        try {
          nextUrl = new URL(location, targetUrl)
        } catch {
          return yield* Effect.fail(
            new SsrfBlockedUrlError({
              url: location,
              reason: "Malformed HTTP redirect Location header",
            }),
          )
        }
        currentUrlStr = nextUrl.toString()
        if (
          hopRes.status === 303 ||
          ((hopRes.status === 301 || hopRes.status === 302) && currentMethod === "POST")
        ) {
          currentMethod = "GET"
          currentBody = undefined
          for (const k of Object.keys(currentHeaders)) {
            if (BODY_ENTITY_HEADERS.has(k.toLowerCase())) {
              delete currentHeaders[k]
            }
          }
        }
        continue
      }

      return {
        status: hopRes.status,
        headers: hopRes.headers,
        bodyText: hopRes.bodyBytes.toString("utf8"),
        finalUrl: targetUrl.toString(),
      }
    }

    return yield* Effect.fail(
      new ConnectorToolError({
        connectorId,
        toolName,
        message: "Unreachable HTTP redirect loop exit",
        retryable: false,
      }),
    )
  })

