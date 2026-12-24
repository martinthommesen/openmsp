import { spawn } from "node:child_process"
import * as path from "node:path"

import { Effect, Redacted, Schema, Scope } from "effect"

import { safeConnectorFetch } from "./http_pinned.js"
import {
  ConnectorToolError,
  defineMcpTool,
  type McpToolDefinition,
  resolvePinnedConnectorEndpointUrl,
  SecretResolutionError,
  SecretVault,
  SsrfBlockedUrlError,
  type ToolExecutionContext,
  type ToolMutationClass,
} from "./index.js"

export interface AllowlistedStdioMcpBinary {
  readonly command: string
  readonly args: ReadonlyArray<string>
  /**
   * Explicit environment variable names populated from the leased `SecretVault` map.
   * Ambient `process.env` secrets are NEVER inherited!
   */
  readonly secretEnvMappings?: Readonly<Record<string, string>>
}

export type ExternalMcpTransportSpec =
  | {
      readonly transport: "streamable-http"
      readonly endpointUrl: string
      readonly authHeaderName?: string
      readonly secretKeyName?: string
      readonly timeoutMs?: number
    }
  | {
      readonly transport: "stdio"
      /**
       * Symbolic ID resolved strictly against the Edge Worker operator's static
       * `stdioAllowlist` — arbitrary command strings from tenant RPC payloads are NEVER executed!
       */
      readonly allowlistedServerId: string
      readonly stdioAllowlist: ReadonlyMap<string, AllowlistedStdioMcpBinary>
      readonly timeoutMs?: number
    }

export interface ExternalMcpToolDescriptor {
  readonly name: string
  readonly description: string
  readonly inputSchemaJson?: Record<string, unknown>
}

interface JsonRpcResponse {
  readonly jsonrpc?: string
  readonly id?: number | string | null
  readonly result?: unknown
  readonly error?: { readonly code?: number; readonly message?: string }
}

const FORBIDDEN_AUTH_HEADER_NAMES = new Set([
  "host",
  "content-length",
  "content-type",
  "transfer-encoding",
  "mcp-session-id",
])

const FORBIDDEN_STDIO_ENV_VARS = new Set([
  "PATH",
  "HOME",
  "SHELL",
  "IFS",
  "ENV",
  "BASH_ENV",
  "NODE_OPTIONS",
  "NODE_PATH",
  "UV_THREADPOOL_SIZE",
  "PYTHONPATH",
  "PYTHONHOME",
  "PYTHONSTARTUP",
  "PERL5OPT",
  "RUBYOPT",
  "JAVA_TOOL_OPTIONS",
])

const isAllowedStdioEnvVarName = (envVarName: string): boolean => {
  if (!/^[A-Z0-9_]+$/.test(envVarName)) {
    return false
  }
  if (FORBIDDEN_STDIO_ENV_VARS.has(envVarName)) {
    return false
  }
  if (envVarName.startsWith("LD_") || envVarName.startsWith("DYLD_")) {
    return false
  }
  return true
}

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

/**
 * Incrementally parses Server-Sent Events (`text/event-stream`) strictly by `\n\n` event frame
 * boundaries, joining multiline `data:` fields per the WHATWG SSE specification and ignoring
 * keepalive comment lines (`: ...`) (`K16`).
 */
export const parseSseJsonRpcResponse = (
  bodyText: string,
  expectedId: number,
  options?: { readonly includeIncompleteTrailingFrame?: boolean },
): JsonRpcResponse | null => {
  const normalized = bodyText.replace(/\r\n/g, "\n").replace(/\r/g, "\n")
  const includeTrailing = options?.includeIncompleteTrailingFrame ?? true
  const rawFrames = normalized.split("\n\n")
  const frames = includeTrailing ? rawFrames : rawFrames.slice(0, -1)

  for (const frame of frames) {
    if (!frame.trim()) {
      continue
    }
    const dataLines: Array<string> = []
    for (const line of frame.split("\n")) {
      if (line.startsWith(":")) {
        continue
      }
      if (line.startsWith("data:")) {
        dataLines.push(line.startsWith("data: ") ? line.slice(6) : line.slice(5))
      }
    }
    if (dataLines.length === 0) {
      continue
    }
    const payloadStr = dataLines.join("\n").trim()
    if (!payloadStr) {
      continue
    }
    try {
      const parsed = JSON.parse(payloadStr) as unknown
      if (isPlainObject(parsed) && parsed["id"] === expectedId) {
        return parsed as JsonRpcResponse
      }
    } catch {
      // ignore non-JSON keepalive or diagnostic event frames
    }
  }
  return null
}

const isSseContent = (bodyText: string, contentType: string): boolean => {
  const ct = contentType.toLowerCase()
  const trimmed = bodyText.trimStart()
  return (
    ct.includes("text/event-stream") ||
    trimmed.startsWith("event:") ||
    trimmed.startsWith("data:") ||
    trimmed.startsWith(":")
  )
}

const parseStreamableHttpJsonRpc = (
  bodyText: string,
  contentType: string,
  expectedId: number,
): JsonRpcResponse | null => {
  const trimmed = bodyText.trim()
  if (!trimmed) {
    return null
  }
  if (isSseContent(bodyText, contentType)) {
    return parseSseJsonRpcResponse(bodyText, expectedId, {
      includeIncompleteTrailingFrame: true,
    })
  }
  const parsed = JSON.parse(trimmed) as unknown
  if (!isPlainObject(parsed)) {
    throw new Error("Expected JSON-RPC 2.0 response object")
  }
  return parsed["id"] === expectedId ? (parsed as JsonRpcResponse) : null
}

const validateJsonRpcSuccessResult = (params: {
  readonly response: JsonRpcResponse | null
  readonly stage: string
  readonly connectorId: string
  readonly toolName: string
  readonly requireProtocolVersion?: boolean
}): Effect.Effect<Record<string, unknown>, ConnectorToolError> =>
  Effect.suspend(() => {
    const res = params.response
    if (!res) {
      return Effect.fail(
        new ConnectorToolError({
          connectorId: params.connectorId,
          toolName: params.toolName,
          message: `Empty or mismatched-id MCP JSON-RPC 2.0 response during ${params.stage}`,
          retryable: false,
        }),
      )
    }
    if (res.error !== undefined && res.error !== null) {
      const code =
        isPlainObject(res.error) && typeof res.error["code"] === "number"
          ? res.error["code"]
          : -1
      const msg =
        isPlainObject(res.error) && typeof res.error["message"] === "string"
          ? res.error["message"]
          : "unknown"
      return Effect.fail(
        new ConnectorToolError({
          connectorId: params.connectorId,
          toolName: params.toolName,
          message: `MCP ${params.stage} JSON-RPC error (${code}): ${msg}`,
          retryable: false,
        }),
      )
    }
    if (!isPlainObject(res.result)) {
      return Effect.fail(
        new ConnectorToolError({
          connectorId: params.connectorId,
          toolName: params.toolName,
          message: `MCP ${params.stage} response omitted a valid JSON-RPC result object`,
          retryable: false,
        }),
      )
    }
    if (params.requireProtocolVersion) {
      const proto = res.result["protocolVersion"]
      if (typeof proto !== "string" || proto.trim() === "") {
        return Effect.fail(
          new ConnectorToolError({
            connectorId: params.connectorId,
            toolName: params.toolName,
            message:
              "MCP initialize response result omitted a valid non-empty protocolVersion",
            retryable: false,
          }),
        )
      }
    }
    return Effect.succeed(res.result)
  })

const callStreamableHttpMcp = (params: {
  readonly ctx: ToolExecutionContext
  readonly endpointUrl: string
  readonly method: string
  readonly rpcParams: Record<string, unknown>
  readonly authHeaderName?: string
  readonly secretKeyName?: string
  readonly timeoutMs: number
}): Effect.Effect<
  Record<string, unknown>,
  ConnectorToolError | SecretResolutionError | SsrfBlockedUrlError,
  SecretVault | Scope.Scope
> =>
  Effect.gen(function* () {
    const pinnedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
      params.ctx,
      params.endpointUrl,
      `mcp:${params.method}`,
    )
    const targetEndpoint = pinnedEndpoint ?? params.endpointUrl

    const headerName = params.authHeaderName ?? "Authorization"
    if (
      !/^[A-Za-z0-9-]+$/.test(headerName) ||
      FORBIDDEN_AUTH_HEADER_NAMES.has(headerName.toLowerCase())
    ) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.ctx.connectorBindingId,
          toolName: params.method,
          message: `Disallowed MCP authHeaderName "${headerName}"`,
          retryable: false,
        }),
      )
    }

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    }

    if (params.ctx.secretRefUri.trim() !== "") {
      const vault = yield* SecretVault
      const lease = yield* vault.leaseSecret(
        params.ctx.tenantId,
        params.ctx.secretRefUri,
        params.ctx.executionPlane,
        {
          connectorBindingId: params.ctx.connectorBindingId,
          ...(params.ctx.agentExecutionId
            ? { agentExecutionId: params.ctx.agentExecutionId }
            : {}),
        },
      )
      const secretMap = Redacted.value(lease.value)
      const keyName = params.secretKeyName ?? "token"
      const tokenVal =
        secretMap[keyName] ??
        secretMap["api_key"] ??
        secretMap["bearer_token"] ??
        Object.values(secretMap)[0]
      if (tokenVal) {
        headers[headerName] =
          headerName.toLowerCase() === "authorization" && !tokenVal.includes(" ")
            ? `Bearer ${tokenVal}`
            : tokenVal
      }
    }

    const makeSseEarlyComplete =
      (expectedId: number) =>
      (ctx: {
        readonly status: number
        readonly headers: Readonly<Record<string, string>>
        readonly accumulatedText: string
      }): boolean => {
        if (ctx.status < 200 || ctx.status >= 300) {
          return false
        }
        const ct = (ctx.headers["content-type"] ?? "").toLowerCase()
        if (!ct.includes("text/event-stream")) {
          return false
        }
        return (
          parseSseJsonRpcResponse(ctx.accumulatedText, expectedId, {
            includeIncompleteTrailingFrame: false,
          }) !== null
        )
      }

    // Step 1: MCP `initialize` handshake (strictly validate JSON-RPC result BEFORE proceeding, `K16`)
    const initRes = yield* safeConnectorFetch({
      url: targetEndpoint,
      plane: params.ctx.executionPlane,
      connectorId: params.ctx.connectorBindingId,
      toolName: `mcp:${params.method}`,
      method: "POST",
      headers,
      timeoutMs: params.timeoutMs,
      completeWhen: makeSseEarlyComplete(1),
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "openmsp-mcp-bridge", version: "0.4.0" },
        },
      }),
    })

    if (initRes.status < 200 || initRes.status >= 300) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.ctx.connectorBindingId,
          toolName: params.method,
          message: `External MCP server initialize failed with HTTP ${initRes.status}`,
          retryable: initRes.status >= 500 || initRes.status === 429,
        }),
      )
    }

    const parsedInit = yield* Effect.try({
      try: () =>
        parseStreamableHttpJsonRpc(
          initRes.bodyText,
          initRes.headers["content-type"] ?? "application/json",
          1,
        ),
      catch: (err) =>
        new ConnectorToolError({
          connectorId: params.ctx.connectorBindingId,
          toolName: params.method,
          message: `Malformed MCP initialize JSON-RPC 2.0 response: ${err instanceof Error ? err.message : String(err)}`,
          retryable: false,
        }),
    })

    yield* validateJsonRpcSuccessResult({
      response: parsedInit,
      stage: "initialize",
      connectorId: params.ctx.connectorBindingId,
      toolName: params.method,
      requireProtocolVersion: true,
    })

    const sessionId = initRes.headers["mcp-session-id"]
    if (sessionId && !sessionId.includes("\r") && !sessionId.includes("\n")) {
      headers["Mcp-Session-Id"] = sessionId
    }

    // Step 1b: MCP 2025-03-26 `notifications/initialized` notification BEFORE method call (`K16`)
    const notifRes = yield* safeConnectorFetch({
      url: targetEndpoint,
      plane: params.ctx.executionPlane,
      connectorId: params.ctx.connectorBindingId,
      toolName: `mcp:${params.method}`,
      method: "POST",
      headers,
      timeoutMs: params.timeoutMs,
      body: JSON.stringify({
        jsonrpc: "2.0",
        method: "notifications/initialized",
      }),
    })
    if (notifRes.status < 200 || notifRes.status >= 300) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.ctx.connectorBindingId,
          toolName: params.method,
          message: `External MCP server notifications/initialized rejected with HTTP ${notifRes.status}`,
          retryable: notifRes.status >= 500 || notifRes.status === 429,
        }),
      )
    }
    if (notifRes.bodyText.trim().length > 0) {
      const notifBodyErr = yield* Effect.sync(() => {
        try {
          const parsedNotif = JSON.parse(notifRes.bodyText.trim()) as unknown
          if (
            isPlainObject(parsedNotif) &&
            parsedNotif["error"] !== undefined &&
            parsedNotif["error"] !== null
          ) {
            return parsedNotif as JsonRpcResponse
          }
          return null
        } catch {
          return null
        }
      })
      if (notifBodyErr) {
        return yield* validateJsonRpcSuccessResult({
          response: notifBodyErr,
          stage: "notifications/initialized",
          connectorId: params.ctx.connectorBindingId,
          toolName: params.method,
        })
      }
    }

    // Step 2: Execute requested JSON-RPC 2.0 method (`tools/list` or `tools/call`)
    const callRes = yield* safeConnectorFetch({
      url: targetEndpoint,
      plane: params.ctx.executionPlane,
      connectorId: params.ctx.connectorBindingId,
      toolName: `mcp:${params.method}`,
      method: "POST",
      headers,
      timeoutMs: params.timeoutMs,
      completeWhen: makeSseEarlyComplete(2),
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: params.method,
        params: params.rpcParams,
      }),
    })

    if (callRes.status < 200 || callRes.status >= 300) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.ctx.connectorBindingId,
          toolName: params.method,
          message: `External MCP server ${params.method} failed with HTTP ${callRes.status}`,
          retryable: callRes.status >= 500 || callRes.status === 429,
        }),
      )
    }

    const parsed = yield* Effect.try({
      try: () =>
        parseStreamableHttpJsonRpc(
          callRes.bodyText,
          callRes.headers["content-type"] ?? "application/json",
          2,
        ),
      catch: (err) =>
        new ConnectorToolError({
          connectorId: params.ctx.connectorBindingId,
          toolName: params.method,
          message: `Malformed MCP JSON-RPC 2.0 response: ${err instanceof Error ? err.message : String(err)}`,
          retryable: false,
        }),
    })

    return yield* validateJsonRpcSuccessResult({
      response: parsed,
      stage: params.method,
      connectorId: params.ctx.connectorBindingId,
      toolName: params.method,
    })
  })

const callAllowlistedStdioMcp = (params: {
  readonly ctx: ToolExecutionContext
  readonly allowlistedServerId: string
  readonly stdioAllowlist: ReadonlyMap<string, AllowlistedStdioMcpBinary>
  readonly method: string
  readonly rpcParams: Record<string, unknown>
  readonly timeoutMs: number
}): Effect.Effect<
  Record<string, unknown>,
  ConnectorToolError | SecretResolutionError,
  SecretVault | Scope.Scope
> =>
  Effect.gen(function* () {
    // Hard multi-tenant security invariant (`M3-Q6`): `stdio` child processes are
    // strictly forbidden on multi-tenant `CONTROL_PLANE` pods!
    if (params.ctx.executionPlane !== "EDGE_MTLS") {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.ctx.connectorBindingId,
          toolName: params.method,
          message:
            "MCP stdio subprocess execution is strictly forbidden on CONTROL_PLANE (allowed only via operator-pinned allowlist on EDGE_MTLS)",
          retryable: false,
        }),
      )
    }

    const binarySpec = params.stdioAllowlist.get(params.allowlistedServerId)
    if (!binarySpec) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.ctx.connectorBindingId,
          toolName: params.method,
          message: `MCP stdio server ID "${params.allowlistedServerId}" is not present in the Edge Worker operator allowlist`,
          retryable: false,
        }),
      )
    }

    if (!path.isAbsolute(binarySpec.command)) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.ctx.connectorBindingId,
          toolName: params.method,
          message: `MCP stdio binary command "${binarySpec.command}" must be an absolute filesystem path`,
          retryable: false,
        }),
      )
    }

    // Scrubbed child environment — NEVER passes process.env secrets/tokens!
    const scrubbedEnv: Record<string, string> = {
      PATH: "/usr/local/bin:/usr/bin:/bin",
      HOME: "/tmp",
      LANG: "C.UTF-8",
    }

    if (params.ctx.secretRefUri.trim() !== "" && binarySpec.secretEnvMappings) {
      const vault = yield* SecretVault
      const lease = yield* vault.leaseSecret(
        params.ctx.tenantId,
        params.ctx.secretRefUri,
        params.ctx.executionPlane,
        {
          connectorBindingId: params.ctx.connectorBindingId,
          ...(params.ctx.agentExecutionId
            ? { agentExecutionId: params.ctx.agentExecutionId }
            : {}),
        },
      )
      const secretMap = Redacted.value(lease.value)
      for (const [envVarName, secretKey] of Object.entries(
        binarySpec.secretEnvMappings,
      )) {
        if (!isAllowedStdioEnvVarName(envVarName)) {
          return yield* Effect.fail(
            new ConnectorToolError({
              connectorId: params.ctx.connectorBindingId,
              toolName: params.method,
              message: `Disallowed environment variable "${envVarName}" in MCP stdio secretEnvMappings`,
              retryable: false,
            }),
          )
        }
        if (secretMap[secretKey] !== undefined) {
          scrubbedEnv[envVarName] = secretMap[secretKey]!
        }
      }
    }

    return yield* Effect.async<Record<string, unknown>, ConnectorToolError>((resume) => {
      const child = spawn(binarySpec.command, [...binarySpec.args], {
        shell: false,
        stdio: ["pipe", "pipe", "pipe"],
        env: scrubbedEnv,
      })

      // Prevent unhandled `'error'` (`EPIPE`) crashes when the child exits before stdin writes flush
      child.stdin.on("error", () => {})
      child.stdout.setEncoding("utf8")

      let settled = false
      let childExited = false
      let initialized = false
      let stdoutBuffer = ""
      let totalStdoutBytes = 0
      let stderrSnippet = ""
      const maxStdoutBytes = 1024 * 1024

      const terminateChild = () => {
        if (childExited) {
          return
        }
        try {
          child.kill("SIGTERM")
        } catch {
          // ignore already-exited race
        }
        const killTimer = setTimeout(() => {
          if (!childExited) {
            try {
              child.kill("SIGKILL")
            } catch {
              // ignore
            }
          }
        }, 500)
        killTimer.unref()
      }

      const finish = (
        res: Effect.Effect<Record<string, unknown>, ConnectorToolError>,
      ) => {
        if (!settled) {
          settled = true
          clearTimeout(timer)
          terminateChild()
          resume(res)
        }
      }

      const timer = setTimeout(() => {
        try {
          child.kill("SIGKILL")
        } catch {
          // ignore
        }
        finish(
          Effect.fail(
            new ConnectorToolError({
              connectorId: params.ctx.connectorBindingId,
              toolName: params.method,
              message: `MCP stdio subprocess timed out after ${params.timeoutMs}ms`,
              retryable: true,
            }),
          ),
        )
      }, params.timeoutMs)

      child.stderr.on("data", (chunk: Buffer) => {
        if (stderrSnippet.length < 512) {
          stderrSnippet += chunk.toString("utf8").slice(0, 512 - stderrSnippet.length)
        }
      })

      child.stdout.on("data", (chunk: string) => {
        totalStdoutBytes += Buffer.byteLength(chunk, "utf8")
        if (totalStdoutBytes > maxStdoutBytes) {
          finish(
            Effect.fail(
              new ConnectorToolError({
                connectorId: params.ctx.connectorBindingId,
                toolName: params.method,
                message: "MCP stdio subprocess exceeded 1 MiB cumulative stdout limit",
                retryable: false,
              }),
            ),
          )
          return
        }
        stdoutBuffer += chunk

        let newlineIdx = stdoutBuffer.indexOf("\n")
        while (newlineIdx !== -1) {
          const line = stdoutBuffer.slice(0, newlineIdx).trim()
          stdoutBuffer = stdoutBuffer.slice(newlineIdx + 1)
          newlineIdx = stdoutBuffer.indexOf("\n")
          if (!line) {
            continue
          }
          try {
            const parsedRaw = JSON.parse(line) as unknown
            if (!isPlainObject(parsedRaw)) {
              continue
            }
            const msg = parsedRaw as JsonRpcResponse
            if (msg.id === 1) {
              // Strictly validate `initialize` JSON-RPC response BEFORE sending notifications/initialized or tools/call (`K16`)!
              if (msg.error !== undefined && msg.error !== null) {
                const code =
                  isPlainObject(msg.error) && typeof msg.error["code"] === "number"
                    ? msg.error["code"]
                    : -1
                const errMsg =
                  isPlainObject(msg.error) && typeof msg.error["message"] === "string"
                    ? msg.error["message"]
                    : "unknown"
                finish(
                  Effect.fail(
                    new ConnectorToolError({
                      connectorId: params.ctx.connectorBindingId,
                      toolName: params.method,
                      message: `MCP stdio initialize JSON-RPC error (${code}): ${errMsg}`,
                      retryable: false,
                    }),
                  ),
                )
                return
              }
              if (
                !isPlainObject(msg.result) ||
                typeof msg.result["protocolVersion"] !== "string" ||
                msg.result["protocolVersion"].trim() === ""
              ) {
                finish(
                  Effect.fail(
                    new ConnectorToolError({
                      connectorId: params.ctx.connectorBindingId,
                      toolName: params.method,
                      message:
                        "MCP stdio initialize response omitted a valid result object with protocolVersion",
                      retryable: false,
                    }),
                  ),
                )
                return
              }
              initialized = true
              child.stdin.write(
                `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`,
              )
              child.stdin.write(
                `${JSON.stringify({
                  jsonrpc: "2.0",
                  id: 2,
                  method: params.method,
                  params: params.rpcParams,
                })}\n`,
              )
            } else if (msg.id === 2) {
              if (!initialized) {
                finish(
                  Effect.fail(
                    new ConnectorToolError({
                      connectorId: params.ctx.connectorBindingId,
                      toolName: params.method,
                      message:
                        "MCP stdio server responded to method call before initialize handshake succeeded",
                      retryable: false,
                    }),
                  ),
                )
                return
              }
              if (msg.error !== undefined && msg.error !== null) {
                const code =
                  isPlainObject(msg.error) && typeof msg.error["code"] === "number"
                    ? msg.error["code"]
                    : -1
                const errMsg =
                  isPlainObject(msg.error) && typeof msg.error["message"] === "string"
                    ? msg.error["message"]
                    : "unknown"
                finish(
                  Effect.fail(
                    new ConnectorToolError({
                      connectorId: params.ctx.connectorBindingId,
                      toolName: params.method,
                      message: `MCP stdio JSON-RPC error (${code}): ${errMsg}`,
                      retryable: false,
                    }),
                  ),
                )
              } else if (!isPlainObject(msg.result)) {
                finish(
                  Effect.fail(
                    new ConnectorToolError({
                      connectorId: params.ctx.connectorBindingId,
                      toolName: params.method,
                      message: `MCP stdio ${params.method} response omitted a valid JSON-RPC result object`,
                      retryable: false,
                    }),
                  ),
                )
              } else {
                finish(Effect.succeed(msg.result))
              }
              return
            }
          } catch {
            // ignore non-JSON diagnostic lines
          }
        }
      })

      child.on("error", (err) => {
        childExited = true
        finish(
          Effect.fail(
            new ConnectorToolError({
              connectorId: params.ctx.connectorBindingId,
              toolName: params.method,
              message: `Failed to spawn MCP stdio binary "${params.allowlistedServerId}": ${err.message}`,
              retryable: false,
            }),
          ),
        )
      })

      child.on("close", (code) => {
        childExited = true
        if (!settled) {
          finish(
            Effect.fail(
              new ConnectorToolError({
                connectorId: params.ctx.connectorBindingId,
                toolName: params.method,
                message: `MCP stdio binary exited prematurely (code=${code ?? "null"}): ${stderrSnippet.trim()}`,
                retryable: false,
              }),
            ),
          )
        }
      })

      // Kick off MCP JSON-RPC 2.0 `initialize`
      child.stdin.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "openmsp-edge-mcp-bridge", version: "0.4.0" },
          },
        })}\n`,
      )

      return Effect.sync(() => {
        clearTimeout(timer)
        terminateChild()
      })
    })
  })

export const listExternalMcpTools = (
  ctx: ToolExecutionContext,
  spec: ExternalMcpTransportSpec,
): Effect.Effect<
  ReadonlyArray<ExternalMcpToolDescriptor>,
  ConnectorToolError | SecretResolutionError | SsrfBlockedUrlError,
  SecretVault | Scope.Scope
> =>
  Effect.gen(function* () {
    const timeoutMs = spec.timeoutMs ?? 10_000
    const raw =
      spec.transport === "streamable-http"
        ? yield* callStreamableHttpMcp({
            ctx,
            endpointUrl: spec.endpointUrl,
            method: "tools/list",
            rpcParams: {},
            ...(spec.authHeaderName ? { authHeaderName: spec.authHeaderName } : {}),
            ...(spec.secretKeyName ? { secretKeyName: spec.secretKeyName } : {}),
            timeoutMs,
          })
        : yield* callAllowlistedStdioMcp({
            ctx,
            allowlistedServerId: spec.allowlistedServerId,
            stdioAllowlist: spec.stdioAllowlist,
            method: "tools/list",
            rpcParams: {},
            timeoutMs,
          })

    if (!Array.isArray(raw["tools"])) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: ctx.connectorBindingId,
          toolName: "tools/list",
          message: "External MCP tools/list response omitted 'tools' array",
          retryable: false,
        }),
      )
    }

    const toolsArr = raw["tools"] as ReadonlyArray<unknown>
    return toolsArr
      .filter((t): t is Record<string, unknown> => isPlainObject(t))
      .filter((t) => typeof t["name"] === "string" && t["name"].length > 0)
      .map((t) => ({
        name: t["name"] as string,
        description:
          typeof t["description"] === "string" ? t["description"] : "External MCP tool",
        ...(isPlainObject(t["inputSchema"])
          ? { inputSchemaJson: t["inputSchema"] as Record<string, unknown> }
          : {}),
      }))
  })

export const callExternalMcpTool = (
  ctx: ToolExecutionContext,
  spec: ExternalMcpTransportSpec,
  remoteToolName: string,
  toolArguments: Record<string, unknown>,
): Effect.Effect<
  {
    readonly isError: boolean
    readonly contentText: string
    readonly structuredContent?: Record<string, unknown>
  },
  ConnectorToolError | SecretResolutionError | SsrfBlockedUrlError,
  SecretVault | Scope.Scope
> =>
  Effect.gen(function* () {
    const timeoutMs = spec.timeoutMs ?? 15_000
    const raw =
      spec.transport === "streamable-http"
        ? yield* callStreamableHttpMcp({
            ctx,
            endpointUrl: spec.endpointUrl,
            method: "tools/call",
            rpcParams: {
              name: remoteToolName,
              arguments: toolArguments,
            },
            ...(spec.authHeaderName ? { authHeaderName: spec.authHeaderName } : {}),
            ...(spec.secretKeyName ? { secretKeyName: spec.secretKeyName } : {}),
            timeoutMs,
          })
        : yield* callAllowlistedStdioMcp({
            ctx,
            allowlistedServerId: spec.allowlistedServerId,
            stdioAllowlist: spec.stdioAllowlist,
            method: "tools/call",
            rpcParams: {
              name: remoteToolName,
              arguments: toolArguments,
            },
            timeoutMs,
          })

    if (!isPlainObject(raw)) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: ctx.connectorBindingId,
          toolName: remoteToolName,
          message: `External MCP tool "${remoteToolName}" returned missing or non-object result`,
          retryable: false,
        }),
      )
    }

    const resObj = raw
    const hasContent = Array.isArray(resObj["content"])
    const hasStructured = isPlainObject(resObj["structuredContent"])
    if (resObj["content"] !== undefined && !hasContent) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: ctx.connectorBindingId,
          toolName: remoteToolName,
          message: `External MCP tool "${remoteToolName}" returned non-array 'content' field`,
          retryable: false,
        }),
      )
    }
    if (!hasContent && !hasStructured) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: ctx.connectorBindingId,
          toolName: remoteToolName,
          message: `External MCP tool "${remoteToolName}" result omitted both 'content' and 'structuredContent'`,
          retryable: false,
        }),
      )
    }

    const isError = resObj["isError"] === true
    const contentArr = hasContent
      ? (resObj["content"] as ReadonlyArray<unknown>).filter(isPlainObject)
      : []
    const textParts = contentArr
      .map((item) => (typeof item["text"] === "string" ? item["text"] : ""))
      .filter((s) => s.length > 0)
    const contentText = textParts.join("\n")

    if (isError) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: ctx.connectorBindingId,
          toolName: remoteToolName,
          message: `External MCP tool "${remoteToolName}" reported error: ${contentText || "unknown error"}`,
          retryable: false,
        }),
      )
    }

    const structured = hasStructured
      ? (resObj["structuredContent"] as Record<string, unknown>)
      : undefined

    return {
      isError: false,
      contentText,
      ...(structured ? { structuredContent: structured } : {}),
    }
  })

export const ExternalMcpBridgedInputSchema = Schema.Struct({
  target_sid_uri: Schema.String,
  arguments: Schema.Record({ key: Schema.String, value: Schema.Unknown }),
})

export const ExternalMcpBridgedOutputSchema = Schema.Struct({
  contentText: Schema.String,
  structuredContent: Schema.optional(
    Schema.Record({ key: Schema.String, value: Schema.Unknown }),
  ),
})

/**
 * Wraps any external MCP server tool (Streamable-HTTP or `EDGE_MTLS` operator-allowlisted `stdio`)
 * into a standard OpenMSP `McpToolDefinition` so `executeGatedMcpTool` enforces SID URI validation,
 * OPA Blast-Radius Gate single-use JTI capability verification, and scoped `SecretVault` leasing!
 */
export const bridgeExternalMcpToolToGatedDefinition = (params: {
  readonly openMspToolName: string
  readonly remoteToolName: string
  readonly description: string
  readonly mutationClass?: ToolMutationClass
  readonly transportSpec: ExternalMcpTransportSpec
}): McpToolDefinition<
  Schema.Schema.Type<typeof ExternalMcpBridgedInputSchema>,
  Schema.Schema.Type<typeof ExternalMcpBridgedOutputSchema>
> =>
  defineMcpTool({
    name: params.openMspToolName,
    description: params.description,
    // Fail-closed default: external MCP tools default to `destructive` unless explicitly classified!
    mutationClass: params.mutationClass ?? "destructive",
    inputSchema: ExternalMcpBridgedInputSchema,
    outputSchema: ExternalMcpBridgedOutputSchema,
    resolveTargetUris: (input) => [input.target_sid_uri],
    execute: (ctx: ToolExecutionContext, input) =>
      callExternalMcpTool(ctx, params.transportSpec, params.remoteToolName, input.arguments).pipe(
        Effect.map((res) => ({
          contentText: res.contentText,
          ...(res.structuredContent ? { structuredContent: res.structuredContent } : {}),
        })),
      ),
  })

