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

const parseStreamableHttpJsonRpc = (
  bodyText: string,
  contentType: string,
  expectedId: number,
): JsonRpcResponse | null => {
  const trimmed = bodyText.trim()
  if (!trimmed) {
    return null
  }
  if (
    contentType.includes("text/event-stream") ||
    trimmed.startsWith("event:") ||
    trimmed.startsWith("data:")
  ) {
    for (const line of trimmed.split(/\r?\n/)) {
      if (line.startsWith("data:")) {
        const rawData = line.slice("data:".length).trim()
        if (!rawData) {
          continue
        }
        try {
          const parsed = JSON.parse(rawData) as JsonRpcResponse
          if (parsed.id === expectedId) {
            return parsed
          }
        } catch {
          // ignore non-JSON keepalive frames
        }
      }
    }
    return null
  }
  const parsed = JSON.parse(trimmed) as JsonRpcResponse
  return parsed.id === expectedId ? parsed : null
}

const callStreamableHttpMcp = (params: {
  readonly ctx: ToolExecutionContext
  readonly endpointUrl: string
  readonly method: string
  readonly rpcParams: Record<string, unknown>
  readonly authHeaderName?: string
  readonly secretKeyName?: string
  readonly timeoutMs: number
}): Effect.Effect<
  unknown,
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

    // Step 1: MCP `initialize` handshake (captures optional `Mcp-Session-Id`)
    const initRes = yield* safeConnectorFetch({
      url: targetEndpoint,
      plane: params.ctx.executionPlane,
      connectorId: params.ctx.connectorBindingId,
      toolName: `mcp:${params.method}`,
      method: "POST",
      headers,
      timeoutMs: params.timeoutMs,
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
          retryable: initRes.status >= 500,
        }),
      )
    }

    const sessionId = initRes.headers["mcp-session-id"]
    if (sessionId && !sessionId.includes("\r") && !sessionId.includes("\n")) {
      headers["Mcp-Session-Id"] = sessionId
    }

    // Step 1b: MCP 2025-03-26 `notifications/initialized` notification before method call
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
    if (notifRes.status >= 500) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.ctx.connectorBindingId,
          toolName: params.method,
          message: `External MCP server notifications/initialized failed with HTTP ${notifRes.status}`,
          retryable: true,
        }),
      )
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
          retryable: callRes.status >= 500,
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

    if (!parsed) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.ctx.connectorBindingId,
          toolName: params.method,
          message: "Empty or mismatched-id MCP JSON-RPC 2.0 response",
          retryable: false,
        }),
      )
    }
    if (parsed.error) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: params.ctx.connectorBindingId,
          toolName: params.method,
          message: `MCP JSON-RPC error (${parsed.error.code ?? -1}): ${parsed.error.message ?? "unknown"}`,
          retryable: false,
        }),
      )
    }
    return parsed.result
  })

const callAllowlistedStdioMcp = (params: {
  readonly ctx: ToolExecutionContext
  readonly allowlistedServerId: string
  readonly stdioAllowlist: ReadonlyMap<string, AllowlistedStdioMcpBinary>
  readonly method: string
  readonly rpcParams: Record<string, unknown>
  readonly timeoutMs: number
}): Effect.Effect<
  unknown,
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

    return yield* Effect.async<unknown, ConnectorToolError>((resume) => {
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

      const finish = (res: Effect.Effect<unknown, ConnectorToolError>) => {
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
            const msg = JSON.parse(line) as JsonRpcResponse
            if (msg.id === 1) {
              // Initialize acked -> send initialized notification + method call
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
              if (msg.error) {
                finish(
                  Effect.fail(
                    new ConnectorToolError({
                      connectorId: params.ctx.connectorBindingId,
                      toolName: params.method,
                      message: `MCP stdio JSON-RPC error (${msg.error.code ?? -1}): ${msg.error.message ?? "unknown"}`,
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

    const toolsArr =
      typeof raw === "object" &&
      raw !== null &&
      Array.isArray((raw as { tools?: unknown }).tools)
        ? ((raw as { tools: ReadonlyArray<Record<string, unknown>> }).tools ?? [])
        : []

    return toolsArr
      .filter((t) => typeof t["name"] === "string" && t["name"].length > 0)
      .map((t) => ({
        name: t["name"] as string,
        description:
          typeof t["description"] === "string" ? t["description"] : "External MCP tool",
        ...(typeof t["inputSchema"] === "object" && t["inputSchema"] !== null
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

    const resObj =
      typeof raw === "object" && raw !== null ? (raw as Record<string, unknown>) : {}
    const isError = resObj["isError"] === true
    const contentArr = Array.isArray(resObj["content"])
      ? (resObj["content"] as ReadonlyArray<Record<string, unknown>>)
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

    const structured =
      typeof resObj["structuredContent"] === "object" &&
      resObj["structuredContent"] !== null &&
      !Array.isArray(resObj["structuredContent"])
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

