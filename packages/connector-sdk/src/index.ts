import { createHash, createHmac, timingSafeEqual } from "node:crypto"
import { lookup } from "node:dns/promises"
import { BlockList, isIP } from "node:net"

import type { MessageInitShape } from "@bufbuild/protobuf"
import {
  callRpc,
  type GraphAssertionInputSchema,
  type IngestAlarmRequestSchema,
  newUuidV7,
  OpenMspRpc,
} from "@openmsp/rpc-contracts"
import { Clock, Context, Data, Effect, Layer, Redacted, Schema, Scope } from "effect"

export type ExecutionPlane = "CONTROL_PLANE" | "EDGE_MTLS"
export type ConnectorCategory = "observability" | "gitops" | "cloud" | "identity"
export type ToolMutationClass =
  | "read_only"
  | "low_risk_catalog"
  | "state_mutation"
  | "destructive"

export const SID_URI_PATTERN =
  /^sid:(party|agreement|cfs|rfs|resource|identity|change|alarm):[a-zA-Z0-9._:/-]+$/

export const isValidSidUri = (uri: string): boolean =>
  uri.length <= 512 && SID_URI_PATTERN.test(uri)

/**
 * Produces a collision-resistant SID URI path segment (`K24`):
 *   - Preserves short valid names verbatim (`<= maxLength` chars and already SID-safe)
 *   - Appends a deterministic `-<10-char-sha256>` suffix whenever truncation or character
 *     normalization occurs so two >64-char names differing only at char 65 never collide.
 */
export const sanitizeCollisionSafeSidSegment = (
  raw: string,
  maxLength = 64,
): string => {
  const trimmed = raw.trim()
  if (!trimmed) {
    return "default"
  }
  const clean = trimmed.replace(/[^a-zA-Z0-9._-]/g, "-")
  if (clean.length <= maxLength && clean === trimmed) {
    return clean
  }
  const digest = createHash("sha256").update(trimmed, "utf8").digest("hex").slice(0, 10)
  const prefixBudget = Math.max(1, maxLength - 11)
  const prefix = clean.slice(0, prefixBudget).replace(/-+$/, "") || "res"
  return `${prefix}-${digest}`
}

/**
 * Canonical MCP tool risk & read-only classification manifest (`K19`).
 * Must stay 1:1 synchronized with Go `registeredMCPToolClasses` in `internal/server/state.go`.
 * Unknown or unregistered tools fail closed to `"destructive"`.
 */
export const CONNECTOR_TOOL_CLASSIFICATIONS: Readonly<
  Record<string, ToolMutationClass>
> = Object.freeze({
  "openmsp.discoverTopology": "read_only",
  "prometheus.queryRange": "read_only",
  "grafana.inspectSloBurn": "read_only",
  "datadog.queryMetrics": "read_only",
  "cloudevents.verifyEndpoint": "read_only",
  "argocd.inspectAppDiff": "read_only",
  "opentofu.inspectDrift": "read_only",
  "k8s.discoverTopology": "read_only",
  "k8s.describeWorkload": "read_only",
  "k8s.getPodLogs": "read_only",
  "catalog.createRollbackPullRequest": "low_risk_catalog",
  "catalog.createRevertMergeRequest": "low_risk_catalog",
  "catalog.provisionNamespace": "low_risk_catalog",
  "catalog.grantTimeBoxedRole": "low_risk_catalog",
  "k8s.deletePod": "low_risk_catalog",
  "argocd.rollbackToRevision": "state_mutation",
  "k8s.scaleDeployment": "state_mutation",
  "k8s.scaleWorkload": "state_mutation",
  "k8s.rolloutRestart": "state_mutation",
  "k8s.rolloutUndo": "state_mutation",
  "k8s.deleteNamespace": "destructive",
  "opentofu.destroyWorkspace": "destructive",
})

export const classifyConnectorTool = (toolName: string): ToolMutationClass =>
  CONNECTOR_TOOL_CLASSIFICATIONS[toolName.trim()] ?? "destructive"

export type NormalizedInboundAlarm = MessageInitShape<typeof IngestAlarmRequestSchema> & {
  /**
   * Provenance ID of the observability connector binding that ingested this alert (`K05`).
   * Kept separate from `connectorBindingId` so downstream remediation routing never binds
   * an ArgoCD/Kubernetes remediation tool to the alert source's observability binding.
   */
  readonly sourceConnectorBindingId: string
  readonly sourceConnectorType: string
}

export interface KubernetesNamespaceDiscoveryReadSummary {
  readonly namespace: string
  readonly succeededCoreReads: number
  readonly failedCoreReads: ReadonlyArray<string>
  readonly eventsSucceeded: boolean
  readonly eventsError?: string
}

export class SsrfBlockedUrlError extends Data.TaggedError("SsrfBlockedUrlError")<{
  readonly url: string
  readonly reason: string
}> {}

export class MissingCapabilityTokenError extends Data.TaggedError(
  "MissingCapabilityTokenError",
)<{
  readonly toolName: string
  readonly mutationClass: ToolMutationClass
  readonly reason?: string
}> {}

export class ConnectorToolError extends Data.TaggedError("ConnectorToolError")<{
  readonly connectorId: string
  readonly toolName: string
  readonly message: string
  readonly retryable: boolean
}> {}

export class ConnectorUnconfiguredError extends Data.TaggedError(
  "ConnectorUnconfiguredError",
)<{
  readonly connectorId: string
  readonly toolName: string
  readonly message: string
  readonly retryable?: boolean
}> {}

export class ConnectorDiscoveryError extends Data.TaggedError(
  "ConnectorDiscoveryError",
)<{
  readonly connectorId: string
  readonly connectorType: string
  readonly message: string
  readonly retryable: boolean
  readonly statusCode?: number
  readonly assertionsReturned: number
}> {}

export class KubernetesDiscoveryError extends Data.TaggedError(
  "KubernetesDiscoveryError",
)<{
  readonly connectorId: string
  readonly clusterName: string
  readonly message: string
  readonly retryable: boolean
  readonly assertionsReturned: number
  readonly failedReads: ReadonlyArray<string>
  readonly namespaceSummaries?: ReadonlyArray<KubernetesNamespaceDiscoveryReadSummary>
}> {}

export class SecretResolutionError extends Data.TaggedError("SecretResolutionError")<{
  readonly secretRefUri: string
  readonly reason: string
}> {}

// =============================================================================
// RFC-8785 JSON Canonicalization Scheme (JCS) + SHA-256 Digest
// =============================================================================

const hasUnpairedSurrogate = (str: string): boolean => {
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i)
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < str.length ? str.charCodeAt(i + 1) : 0
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1
      } else {
        return true
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true
    }
  }
  return false
}

export const canonicalizeJcs = (value: unknown): string => {
  if (value === null || typeof value === "boolean") {
    return JSON.stringify(value)
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("RFC-8785 JCS forbids NaN and Infinity")
    }
    if (Object.is(value, -0)) {
      return "0"
    }
    return JSON.stringify(value)
  }
  if (typeof value === "string") {
    if (hasUnpairedSurrogate(value)) {
      throw new TypeError("RFC-8785 JCS forbids unpaired UTF-16 surrogates")
    }
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) {
    const items = value.map((item) =>
      item === undefined ? "null" : canonicalizeJcs(item),
    )
    return `[${items.join(",")}]`
  }
  if (typeof value === "object") {
    const rec = value as Record<string, unknown>
    const keys = Object.keys(rec)
      .filter((k) => rec[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    const members = keys.map((k) => {
      if (hasUnpairedSurrogate(k)) {
        throw new TypeError("RFC-8785 JCS forbids unpaired UTF-16 surrogates in object keys")
      }
      return `${JSON.stringify(k)}:${canonicalizeJcs(rec[k])}`
    })
    return `{${members.join(",")}}`
  }
  throw new TypeError(`Unsupported JCS value of type ${typeof value}`)
}

export const computeJcsSha256Hex = (value: unknown): string => {
  const canonical =
    typeof value === "string"
      ? canonicalizeJcs(JSON.parse(value) as unknown)
      : canonicalizeJcs(value)
  return createHash("sha256").update(canonical, "utf8").digest("hex")
}

// =============================================================================
// Scoped SecretVault with Plane Scheme & Tenant Path Isolation
// =============================================================================

export interface LeasedSecret {
  readonly secretRefUri: string
  readonly value: Redacted.Redacted<Record<string, string>>
  readonly expiresAtEpochMs: number
}

export interface SecretLeaseOptions {
  readonly connectorBindingId?: string
  readonly agentExecutionId?: string
}

export class SecretVault extends Context.Tag("@openmsp/SecretVault")<
  SecretVault,
  {
    readonly leaseSecret: (
      tenantId: string,
      secretRefUri: string,
      plane: ExecutionPlane,
      options?: SecretLeaseOptions,
    ) => Effect.Effect<LeasedSecret, SecretResolutionError, Scope.Scope>
  }
>() {}

export const validateSecretUriForTenantAndPlane = (
  tenantId: string,
  secretRefUri: string,
  plane: ExecutionPlane,
): SecretResolutionError | null => {
  const trimmedTenant = tenantId.trim()
  if (!trimmedTenant) {
    return new SecretResolutionError({
      secretRefUri,
      reason: "tenantId is required when leasing a connector secret",
    })
  }
  if (secretRefUri.includes("%") || secretRefUri.includes("\\")) {
    return new SecretResolutionError({
      secretRefUri,
      reason: "URL percent-encoding and backslashes are forbidden in secretRefUri",
    })
  }
  const schemeMatch = /^([a-z0-9+.-]+):\/\/(.+)$/i.exec(secretRefUri)
  if (!schemeMatch) {
    return new SecretResolutionError({
      secretRefUri,
      reason: "Malformed secretRefUri: expected <scheme>://<tenant-scoped-path>",
    })
  }
  const scheme = (schemeMatch[1] ?? "").toLowerCase()
  const rest = schemeMatch[2] ?? ""

  if (plane === "EDGE_MTLS") {
    if (scheme === "control-plane-inline") {
      return new SecretResolutionError({
        secretRefUri,
        reason:
          "EDGE_MTLS workers resolve local k8s/OpenBao secrets in-VPC; inline control-plane secrets are forbidden",
      })
    }
    if (
      scheme !== "openbao" &&
      scheme !== "edge-openbao" &&
      scheme !== "k8s-secret" &&
      scheme !== "edge-secret"
    ) {
      return new SecretResolutionError({
        secretRefUri,
        reason: `Unsupported EDGE_MTLS secret scheme "${scheme}://"`,
      })
    }
    if (scheme === "edge-secret") {
      if (!/^[a-zA-Z0-9._-]+$/.test(rest) || rest.includes("..")) {
        return new SecretResolutionError({
          secretRefUri,
          reason:
            "Malformed edge-secret:// URI: expected single-segment local secret name ^[a-zA-Z0-9._-]+$",
        })
      }
      return null
    }
  } else {
    if (
      scheme === "k8s-secret" ||
      scheme === "edge-openbao" ||
      scheme === "edge-secret"
    ) {
      return new SecretResolutionError({
        secretRefUri,
        reason: `Scheme "${scheme}://" is local to customer EDGE_MTLS zones and forbidden on CONTROL_PLANE`,
      })
    }
    if (scheme !== "openbao" && scheme !== "control-plane-inline") {
      return new SecretResolutionError({
        secretRefUri,
        reason: `Unsupported CONTROL_PLANE secret scheme "${scheme}://"`,
      })
    }
  }

  const segments = rest.split("/").filter((s) => s.length > 0)
  if (segments.some((s) => s === "." || s === "..")) {
    return new SecretResolutionError({
      secretRefUri,
      reason: "Path traversal segments are forbidden in secretRefUri",
    })
  }

  const hasNamespacePrefix =
    (scheme === "openbao" || scheme === "edge-openbao") &&
    (segments[0] === "kv" || segments[0] === "tenants")
  const tenantSegment = hasNamespacePrefix ? segments[1] : segments[0]
  const minRequiredSegments = hasNamespacePrefix ? 3 : 2

  const shortTenantSlug = trimmedTenant.startsWith("tenant-")
    ? trimmedTenant.slice("tenant-".length)
    : trimmedTenant

  if (
    !tenantSegment ||
    (tenantSegment !== trimmedTenant && tenantSegment !== shortTenantSlug)
  ) {
    return new SecretResolutionError({
      secretRefUri,
      reason: `Cross-tenant secret lease denied: secret path segment "${tenantSegment ?? ""}" does not belong to tenant "${trimmedTenant}"`,
    })
  }

  if (segments.length < minRequiredSegments) {
    return new SecretResolutionError({
      secretRefUri,
      reason: "Malformed secretRefUri: missing secret key path segment after tenant scope",
    })
  }

  return null
}

/**
 * In-memory scoped SecretVault Layer using `Effect.acquireRelease`.
 * Fails closed (`SecretResolutionError`) on missing secrets unless `allowDevFallback: true`
 * is explicitly passed for synthetic dev tests.
 */
export const makeScopedMemorySecretVaultLayer = (
  initialSecrets: Record<string, Record<string, string>> = {},
  options?: { readonly allowDevFallback?: boolean },
): Layer.Layer<SecretVault> =>
  Layer.succeed(SecretVault, {
    leaseSecret: (tenantId, secretRefUri, plane) =>
      Effect.acquireRelease(
        Effect.gen(function* () {
          const policyErr = validateSecretUriForTenantAndPlane(
            tenantId,
            secretRefUri,
            plane,
          )
          if (policyErr) {
            return yield* Effect.fail(policyErr)
          }

          let payload: Record<string, string> | undefined
          if (Object.hasOwn(initialSecrets, secretRefUri)) {
            payload = initialSecrets[secretRefUri]
          } else if (options?.allowDevFallback === true) {
            payload = { token: "ephemeral-dev-lease" }
          }

          if (!payload) {
            return yield* Effect.fail(
              new SecretResolutionError({
                secretRefUri,
                reason: `Secret "${secretRefUri}" not found in vault for tenant "${tenantId}"`,
              }),
            )
          }

          const nowMs = yield* Clock.currentTimeMillis
          return {
            secretRefUri,
            value: Redacted.make({ ...payload }),
            expiresAtEpochMs: nowMs + 60_000,
          }
        }),
        (lease) =>
          Effect.sync(() => {
            const raw = Redacted.value(lease.value)
            for (const k of Object.keys(raw)) {
              delete raw[k]
            }
          }),
      ),
  })

// =============================================================================
// Single-Use JTI Action Capability Verification (Decision #3)
// =============================================================================

export class CapabilityVerifier extends Context.Tag("@openmsp/CapabilityVerifier")<
  CapabilityVerifier,
  {
    readonly verifyAndConsume: (params: {
      readonly tenantId: string
      readonly agentExecutionId?: string
      readonly connectorBindingId?: string
      readonly idempotencyKey?: string
      readonly mcpToolName: string
      readonly mutationClass: ToolMutationClass
      readonly canonicalInputJson: string
      readonly capabilityToken: Redacted.Redacted<string>
    }) => Effect.Effect<
      { readonly jti: string; readonly inputSha256: string },
      MissingCapabilityTokenError
    >
    readonly releaseConsumedJti?: (
      tenantId: string,
      jti: string,
    ) => Effect.Effect<void>
  }
>() {}

/**
 * Production CapabilityVerifier Layer backed by `IntelligenceService.ConsumeActionCapability`.
 */
export const makeRpcCapabilityVerifierLayer: Layer.Layer<
  CapabilityVerifier,
  never,
  OpenMspRpc
> = Layer.effect(
  CapabilityVerifier,
  Effect.gen(function* () {
    const rpc = yield* OpenMspRpc
    return {
      verifyAndConsume: ({
        tenantId,
        agentExecutionId,
        idempotencyKey,
        mcpToolName,
        mutationClass,
        canonicalInputJson,
        capabilityToken,
      }) =>
        Effect.gen(function* () {
          const rawTok = Redacted.value(capabilityToken).trim()
          if (!rawTok) {
            return yield* Effect.fail(
              new MissingCapabilityTokenError({
                toolName: mcpToolName,
                mutationClass,
                reason: "Empty action capability token",
              }),
            )
          }
          const callHeaders =
            idempotencyKey && idempotencyKey.trim() !== ""
              ? { "X-OpenMSP-Idempotency-Key": idempotencyKey.trim() }
              : undefined
          const res = yield* callRpc(
            "IntelligenceService.ConsumeActionCapability",
            (signal) =>
              rpc.intelligence.consumeActionCapability(
                {
                  tenantId,
                  agentExecutionId: agentExecutionId ?? "",
                  mcpToolName,
                  toolInputJson: canonicalInputJson,
                  actionCapabilityToken: rawTok,
                },
                {
                  signal,
                  ...(callHeaders ? { headers: callHeaders } : {}),
                },
              ),
          ).pipe(
            Effect.mapError(
              (rpcErr) =>
                new MissingCapabilityTokenError({
                  toolName: mcpToolName,
                  mutationClass,
                  reason: `Capability consumption rejected (${rpcErr.code}): ${rpcErr.message}`,
                }),
            ),
          )
          if (!res.consumed) {
            return yield* Effect.fail(
              new MissingCapabilityTokenError({
                toolName: mcpToolName,
                mutationClass,
                reason: "Control plane did not confirm capability token consumption",
              }),
            )
          }
          return {
            jti: res.capabilityTokenJti,
            inputSha256: res.verifiedInputJcsSha256,
          }
        }),
    }
  }),
)

export interface LocalCapabilityClaims {
  readonly jti?: string
  readonly tenantId: string
  readonly workItemId?: string
  readonly agentExecutionId?: string
  readonly connectorBindingId?: string
  readonly mcpToolName: string
  readonly canonicalInputJson: string
  readonly expiresAtUnixSeconds?: number
}

interface WireCapabilityClaims {
  readonly jti: string
  readonly tenant_id: string
  readonly work_item_id: string
  readonly agent_execution_id: string
  readonly connector_binding_id?: string
  readonly mcp_tool_name: string
  readonly input_sha256: string
  readonly exp: number
}

const buildLengthPrefixedSigningMessage = (claims: WireCapabilityClaims): Buffer => {
  const fields = [
    claims.jti,
    claims.tenant_id,
    claims.work_item_id,
    claims.agent_execution_id,
    claims.mcp_tool_name,
    claims.input_sha256,
    String(claims.exp),
    ...(claims.connector_binding_id ? [claims.connector_binding_id] : []),
  ]
  const chunks: Array<Buffer> = [Buffer.from("openmsp.cap.v2|", "utf8")]
  for (const field of fields) {
    const valBytes = Buffer.from(field, "utf8")
    chunks.push(
      Buffer.from(`${valBytes.byteLength}:`, "utf8"),
      valBytes,
      Buffer.from(";", "utf8"),
    )
  }
  return Buffer.concat(chunks)
}

/**
 * Mints an HMAC-SHA256 single-use JTI capability token matching the Go
 * `crypto.CapabilityAuthority` wire format (`<base64url(claims)>.<base64url(hmac)>`).
 */
export const mintLocalHmacCapabilityToken = (
  secretKey: string | Uint8Array,
  input: LocalCapabilityClaims,
): {
  readonly token: Redacted.Redacted<string>
  readonly jti: string
  readonly inputSha256: string
} => {
  const keyBytes =
    typeof secretKey === "string"
      ? Buffer.from(secretKey, "utf8")
      : Buffer.from(secretKey)
  if (keyBytes.byteLength < 16) {
    throw new Error("HMAC capability signing key must be at least 16 bytes")
  }
  const jti = input.jti ?? newUuidV7()
  const inputSha256 = computeJcsSha256Hex(input.canonicalInputJson)
  const exp = input.expiresAtUnixSeconds ?? Math.floor(Date.now() / 1000) + 300
  const wire: WireCapabilityClaims = {
    jti,
    tenant_id: input.tenantId,
    work_item_id: input.workItemId ?? "",
    agent_execution_id: input.agentExecutionId ?? "",
    ...(input.connectorBindingId
      ? { connector_binding_id: input.connectorBindingId }
      : {}),
    mcp_tool_name: input.mcpToolName,
    input_sha256: inputSha256,
    exp,
  }
  const payloadB64 = Buffer.from(JSON.stringify(wire), "utf8").toString("base64url")
  const sigB64 = createHmac("sha256", keyBytes)
    .update(buildLengthPrefixedSigningMessage(wire))
    .digest("base64url")
  return {
    token: Redacted.make(`${payloadB64}.${sigB64}`),
    jti,
    inputSha256,
  }
}

/**
 * Standalone cryptographic HMAC-SHA256 single-use JTI CapabilityVerifier Layer
 * for isolated SDK and connector tests without requiring a running Go control plane.
 */
export const makeLocalHmacCapabilityVerifierLayer = (
  secretKey: string | Uint8Array,
): Layer.Layer<CapabilityVerifier> => {
  const keyBytes =
    typeof secretKey === "string"
      ? Buffer.from(secretKey, "utf8")
      : Buffer.from(secretKey)
  if (keyBytes.byteLength < 16) {
    throw new Error("HMAC capability signing key must be at least 16 bytes")
  }
  const consumedJtis = new Map<string, { readonly expSec: number; readonly idempotencyKey?: string }>()

  return Layer.succeed(CapabilityVerifier, {
    releaseConsumedJti: (tenantId, jti) =>
      Effect.sync(() => {
        consumedJtis.delete(`${tenantId}|${jti}`)
      }),
    verifyAndConsume: ({
      tenantId,
      agentExecutionId,
      connectorBindingId,
      idempotencyKey,
      mcpToolName,
      mutationClass,
      canonicalInputJson,
      capabilityToken,
    }) =>
      Effect.gen(function* () {
        const rawTok = Redacted.value(capabilityToken).trim()
        const parts = rawTok.split(".")
        if (parts.length !== 2 || !parts[0] || !parts[1]) {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: "Malformed capability token format",
            }),
          )
        }
        let wire: WireCapabilityClaims
        try {
          wire = JSON.parse(
            Buffer.from(parts[0], "base64url").toString("utf8"),
          ) as WireCapabilityClaims
        } catch {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: "Invalid base64url JSON payload in capability token",
            }),
          )
        }

        const providedSig = Buffer.from(parts[1], "base64url")
        const expectedSig = createHmac("sha256", keyBytes)
          .update(buildLengthPrefixedSigningMessage(wire))
          .digest()
        if (
          providedSig.byteLength !== expectedSig.byteLength ||
          !timingSafeEqual(providedSig, expectedSig)
        ) {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: "Capability token HMAC signature mismatch",
            }),
          )
        }

        const nowSec = Math.floor((yield* Clock.currentTimeMillis) / 1000)
        for (const [oldKey, entry] of consumedJtis.entries()) {
          if (entry.expSec < nowSec) {
            consumedJtis.delete(oldKey)
          }
        }

        if (!wire.exp || nowSec > wire.exp) {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: "Capability token has expired",
            }),
          )
        }
        if (wire.tenant_id !== tenantId || wire.mcp_tool_name !== mcpToolName) {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: "Capability token scope mismatch (tenant or tool)",
            }),
          )
        }
        if (
          wire.agent_execution_id &&
          agentExecutionId &&
          wire.agent_execution_id !== agentExecutionId
        ) {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: "Capability token agent_execution_id mismatch",
            }),
          )
        }
        if (
          wire.connector_binding_id &&
          connectorBindingId &&
          wire.connector_binding_id !== connectorBindingId
        ) {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: "Capability token connector_binding_id mismatch",
            }),
          )
        }

        const expectedHash = computeJcsSha256Hex(canonicalInputJson)
        if (wire.input_sha256 !== expectedHash) {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: "Capability token JCS input SHA-256 mismatch",
            }),
          )
        }

        const replayKey = `${tenantId}|${wire.jti}`
        const existing = consumedJtis.get(replayKey)
        if (existing) {
          if (idempotencyKey && existing.idempotencyKey === idempotencyKey) {
            return {
              jti: wire.jti,
              inputSha256: expectedHash,
            }
          }
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: `Single-use JTI "${wire.jti}" was already consumed (replay blocked)`,
            }),
          )
        }
        consumedJtis.set(replayKey, {
          expSec: wire.exp,
          ...(idempotencyKey ? { idempotencyKey } : {}),
        })

        return {
          jti: wire.jti,
          inputSha256: expectedHash,
        }
      }),
  })
}

// =============================================================================
// Hardened SSRF & DNS-Rebinding Guard (ADR 0007 + M3H-Q4)
// =============================================================================

const IMDS_BLOCKLIST = (() => {
  const bl = new BlockList()
  bl.addSubnet("169.254.0.0", 16, "ipv4")
  bl.addAddress("100.100.100.200", "ipv4")
  bl.addAddress("168.63.129.16", "ipv4")
  // Block the entire AWS EKS Pod Identity / EC2 IPv6 IMDS prefix (fd00:ec2::/32 including ::23 & ::254)
  bl.addSubnet("fd00:ec2::", 32, "ipv6")
  bl.addAddress("fe80::a9fe:a9fe", "ipv6")
  return bl
})()

const BOTH_PLANES_LOOPBACK_MULTICAST_BLOCKLIST = (() => {
  const bl = new BlockList()
  bl.addSubnet("0.0.0.0", 8, "ipv4")
  bl.addSubnet("127.0.0.0", 8, "ipv4")
  bl.addSubnet("224.0.0.0", 4, "ipv4")
  bl.addSubnet("240.0.0.0", 4, "ipv4")
  bl.addAddress("::", "ipv6")
  bl.addAddress("::1", "ipv6")
  bl.addSubnet("ff00::", 8, "ipv6")
  return bl
})()

const CONTROL_PLANE_PRIVATE_BLOCKLIST = (() => {
  const bl = new BlockList()
  bl.addSubnet("0.0.0.0", 8, "ipv4")
  bl.addSubnet("127.0.0.0", 8, "ipv4")
  bl.addSubnet("10.0.0.0", 8, "ipv4")
  bl.addSubnet("172.16.0.0", 12, "ipv4")
  bl.addSubnet("192.168.0.0", 16, "ipv4")
  bl.addSubnet("100.64.0.0", 10, "ipv4")
  bl.addSubnet("192.0.0.0", 24, "ipv4")
  bl.addSubnet("198.18.0.0", 15, "ipv4")
  bl.addSubnet("224.0.0.0", 4, "ipv4")
  bl.addSubnet("240.0.0.0", 4, "ipv4")
  bl.addAddress("::", "ipv6")
  bl.addAddress("::1", "ipv6")
  bl.addSubnet("fc00::", 7, "ipv6")
  bl.addSubnet("fe80::", 10, "ipv6")
  bl.addSubnet("ff00::", 8, "ipv6")
  return bl
})()

const ALWAYS_BLOCKED_IMDS_HOSTS = new Set([
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "metadata.azure.com",
  "metadata.tencentyun.com",
])

const CONTROL_PLANE_INTERNAL_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".svc",
  ".cluster.local",
  ".home.arpa",
]

const expandIpv6To16BitGroups = (rawIpv6: string): ReadonlyArray<number> | null => {
  const zoneStripped = (rawIpv6.split("%")[0] ?? "").toLowerCase()
  let working = zoneStripped
  const lastColon = working.lastIndexOf(":")
  if (lastColon !== -1 && working.slice(lastColon + 1).includes(".")) {
    const dotted = working.slice(lastColon + 1)
    const octets = dotted.split(".").map((o) => Number.parseInt(o, 10))
    if (
      octets.length !== 4 ||
      octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)
    ) {
      return null
    }
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16)
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16)
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`
  }

  const dblParts = working.split("::")
  if (dblParts.length > 2) {
    return null
  }
  const left = dblParts[0] ? dblParts[0].split(":").filter((s) => s.length > 0) : []
  const right =
    dblParts.length === 2 && dblParts[1]
      ? dblParts[1].split(":").filter((s) => s.length > 0)
      : []

  const missing = dblParts.length === 2 ? 8 - (left.length + right.length) : 0
  if ((dblParts.length === 2 && missing < 1) || (dblParts.length === 1 && left.length !== 8)) {
    return null
  }

  const fullHex = [
    ...left,
    ...Array.from({ length: missing }, () => "0"),
    ...right,
  ]
  if (fullHex.length !== 8) {
    return null
  }

  const groups: Array<number> = []
  for (const h of fullHex) {
    if (!/^[0-9a-f]{1,4}$/.test(h)) {
      return null
    }
    groups.push(Number.parseInt(h, 16))
  }
  return groups
}

const groupsToDottedIpv4 = (hi16: number, lo16: number): string =>
  `${(hi16 >> 8) & 0xff}.${hi16 & 0xff}.${(lo16 >> 8) & 0xff}.${lo16 & 0xff}`

/**
 * Extracts embedded IPv4 addresses from IPv4-mapped (`::ffff:0:0/96`),
 * SIIT IPv4-translated (`::ffff:0:0:0/96`), IPv4-compatible (`::/96`),
 * NAT64 (`64:ff9b::/96` & `64:ff9b:1::/48`), 6to4 (`2002::/16`),
 * Teredo (`2001:0000::/32` with bitwise-inverted IPv4), and ISATAP (`*:(0000|0200):5efe:*`).
 */
const unwrapEmbeddedIpv4FromIpv6 = (ipv6: string): string | null => {
  const g = expandIpv6To16BitGroups(ipv6)
  if (!g || g.length !== 8) {
    return null
  }
  // ::ffff:a.b.c.d / ::ffff:xxxx:yyyy
  if (
    g[0] === 0 &&
    g[1] === 0 &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0xffff
  ) {
    return groupsToDottedIpv4(g[6]!, g[7]!)
  }
  // SIIT ::ffff:0:a.b.c.d
  if (
    g[0] === 0 &&
    g[1] === 0 &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0xffff &&
    g[5] === 0
  ) {
    return groupsToDottedIpv4(g[6]!, g[7]!)
  }
  // Deprecated IPv4-compatible ::a.b.c.d (excluding :: and ::1)
  if (
    g[0] === 0 &&
    g[1] === 0 &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0 &&
    !(g[6] === 0 && (g[7] === 0 || g[7] === 1))
  ) {
    return groupsToDottedIpv4(g[6]!, g[7]!)
  }
  // Well-known NAT64 64:ff9b::/96 and local NAT64 64:ff9b:1::/48
  if (
    g[0] === 0x0064 &&
    g[1] === 0xff9b &&
    ((g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) || g[2] === 0x0001)
  ) {
    return groupsToDottedIpv4(g[6]!, g[7]!)
  }
  // 6to4 2002:xxxx:yyyy::/48
  if (g[0] === 0x2002) {
    return groupsToDottedIpv4(g[1]!, g[2]!)
  }
  // Teredo 2001:0000::/32 (client IPv4 is XORed with 0xffffffff in the last 32 bits)
  if (g[0] === 0x2001 && g[1] === 0x0000) {
    return groupsToDottedIpv4(g[6]! ^ 0xffff, g[7]! ^ 0xffff)
  }
  // ISATAP *:(0000|0200):5efe:a.b.c.d
  if ((g[4] === 0x0000 || g[4] === 0x0200) && g[5] === 0x5efe) {
    return groupsToDottedIpv4(g[6]!, g[7]!)
  }
  return null
}

const validateIpAddressForPlane = (
  ipRaw: string,
  plane: ExecutionPlane,
  allowLoopbackForLocalTest = false,
): string | null => {
  const cleanIp = (ipRaw.split("%")[0] ?? "").trim()
  const family = isIP(cleanIp)
  if (family === 4) {
    if (IMDS_BLOCKLIST.check(cleanIp, "ipv4")) {
      return "Cloud instance metadata service (IMDS) endpoints are strictly blocked"
    }
    if (
      !allowLoopbackForLocalTest &&
      BOTH_PLANES_LOOPBACK_MULTICAST_BLOCKLIST.check(cleanIp, "ipv4")
    ) {
      return "Loopback, unspecified (0.0.0.0/8), and multicast IPv4 targets are strictly blocked"
    }
    if (
      plane === "CONTROL_PLANE" &&
      !allowLoopbackForLocalTest &&
      CONTROL_PLANE_PRIVATE_BLOCKLIST.check(cleanIp, "ipv4")
    ) {
      return "Private CIDR, loopback, CGNAT, and special-use IPv4 targets require an EDGE_MTLS connector binding"
    }
    return null
  }
  if (family === 6) {
    const embeddedV4 = unwrapEmbeddedIpv4FromIpv6(cleanIp)
    if (embeddedV4) {
      const v4Err = validateIpAddressForPlane(
        embeddedV4,
        plane,
        allowLoopbackForLocalTest,
      )
      if (v4Err) {
        return `${v4Err} (via IPv6 transition address ${cleanIp} -> ${embeddedV4})`
      }
    }
    if (IMDS_BLOCKLIST.check(cleanIp, "ipv6")) {
      return "Cloud instance metadata service (IMDS) IPv6 endpoints are strictly blocked"
    }
    if (
      !allowLoopbackForLocalTest &&
      BOTH_PLANES_LOOPBACK_MULTICAST_BLOCKLIST.check(cleanIp, "ipv6")
    ) {
      return "Loopback (::1), unspecified (::), and multicast IPv6 targets are strictly blocked"
    }
    if (
      plane === "CONTROL_PLANE" &&
      !allowLoopbackForLocalTest &&
      CONTROL_PLANE_PRIVATE_BLOCKLIST.check(cleanIp, "ipv6")
    ) {
      return "Loopback, link-local, ULA, and multicast IPv6 targets require an EDGE_MTLS connector binding"
    }
    return null
  }
  return "Invalid IP literal"
}

const normalizeUrlHostname = (hostname: string): string =>
  hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase()

/**
 * SSRF & Cloud IMDS Guard (ADR 0007 + M3H-Q4):
 * Blocks userinfo credential confusion, trailing-dot FQDN bypasses, IPv4-mapped/NAT64/SIIT/Teredo/ISATAP
 * IPv6 transition bypasses, cloud metadata services (`169.254.0.0/16`, `100.100.100.200`,
 * `168.63.129.16`, `fd00:ec2::/32`, `metadata.google.internal`) and loopback/multicast on ALL planes,
 * plus private/CGNAT/ULA/single-label/cluster-internal targets on `CONTROL_PLANE`.
 */
export const validateOutboundEndpointUrl = (
  rawUrl: string,
  plane: ExecutionPlane = "CONTROL_PLANE",
  options?: { readonly allowLoopbackForLocalTest?: boolean },
): Effect.Effect<URL, SsrfBlockedUrlError> =>
  Effect.gen(function* () {
    const allowLoopback = options?.allowLoopbackForLocalTest === true
    let parsed: URL
    try {
      parsed = new URL(rawUrl)
    } catch {
      return yield* Effect.fail(
        new SsrfBlockedUrlError({ url: rawUrl, reason: "Invalid URL syntax" }),
      )
    }

    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return yield* Effect.fail(
        new SsrfBlockedUrlError({
          url: rawUrl,
          reason: `Disallowed URL scheme "${parsed.protocol}"`,
        }),
      )
    }

    if (parsed.username !== "" || parsed.password !== "") {
      return yield* Effect.fail(
        new SsrfBlockedUrlError({
          url: rawUrl,
          reason: "URL userinfo credentials (username/password) are forbidden",
        }),
      )
    }

    const host = normalizeUrlHostname(parsed.hostname)
    if (!host) {
      return yield* Effect.fail(
        new SsrfBlockedUrlError({ url: rawUrl, reason: "URL hostname cannot be empty" }),
      )
    }

    if (
      ALWAYS_BLOCKED_IMDS_HOSTS.has(host) ||
      host.endsWith(".metadata.google.internal")
    ) {
      return yield* Effect.fail(
        new SsrfBlockedUrlError({
          url: rawUrl,
          reason: "Cloud instance metadata service (IMDS) hostnames are strictly blocked",
        }),
      )
    }

    // Reject raw zone-index IPv6 literals (%25eth0)
    if (host.includes("%")) {
      return yield* Effect.fail(
        new SsrfBlockedUrlError({
          url: rawUrl,
          reason: "IPv6 zone indices are forbidden in outbound connector URLs",
        }),
      )
    }

    if (!allowLoopback && (host === "localhost" || host.endsWith(".localhost"))) {
      return yield* Effect.fail(
        new SsrfBlockedUrlError({
          url: rawUrl,
          reason: "Loopback localhost DNS targets are strictly blocked",
        }),
      )
    }

    const ipFamily = isIP(host)
    if (ipFamily !== 0) {
      const ipBlockReason = validateIpAddressForPlane(host, plane, allowLoopback)
      if (ipBlockReason) {
        return yield* Effect.fail(
          new SsrfBlockedUrlError({ url: rawUrl, reason: ipBlockReason }),
        )
      }
      return parsed
    }

    if (plane === "CONTROL_PLANE" && !allowLoopback) {
      if (
        !host.includes(".") ||
        CONTROL_PLANE_INTERNAL_SUFFIXES.some((suffix) => host.endsWith(suffix))
      ) {
        return yield* Effect.fail(
          new SsrfBlockedUrlError({
            url: rawUrl,
            reason:
              "Single-label, loopback, and Kubernetes cluster-internal DNS targets require an EDGE_MTLS connector binding",
          }),
        )
      }
    }

    return parsed
  })

export type DnsLookupAllFn = (
  hostname: string,
) => Promise<ReadonlyArray<{ readonly address: string; readonly family: number }>>

/**
 * Resolves DNS `A`/`AAAA` records and verifies every resolved IP against the plane's
 * `BlockList` to prevent DNS-rebinding attacks (`attacker.tld -> 169.254.169.254`).
 */
export const resolveAndValidateOutboundUrl = (
  rawUrl: string,
  plane: ExecutionPlane = "CONTROL_PLANE",
  dnsLookup: DnsLookupAllFn = (hostname) => lookup(hostname, { all: true, verbatim: true }),
  options?: { readonly allowLoopbackForLocalTest?: boolean },
): Effect.Effect<
  { readonly url: URL; readonly resolvedAddresses: ReadonlyArray<string> },
  SsrfBlockedUrlError
> =>
  Effect.gen(function* () {
    const allowLoopback = options?.allowLoopbackForLocalTest === true
    const parsed = yield* validateOutboundEndpointUrl(rawUrl, plane, options)
    const host = normalizeUrlHostname(parsed.hostname)
    if (isIP(host) !== 0) {
      return { url: parsed, resolvedAddresses: [host] }
    }
    if (allowLoopback && host === "localhost") {
      return { url: parsed, resolvedAddresses: ["127.0.0.1"] }
    }

    const records = yield* Effect.tryPromise({
      try: () => dnsLookup(host),
      catch: (err) =>
        new SsrfBlockedUrlError({
          url: rawUrl,
          reason: `DNS resolution failed for "${host}": ${err instanceof Error ? err.message : String(err)}`,
        }),
    })

    if (records.length === 0) {
      return yield* Effect.fail(
        new SsrfBlockedUrlError({
          url: rawUrl,
          reason: `DNS resolution returned zero addresses for "${host}"`,
        }),
      )
    }

    const addresses: Array<string> = []
    for (const rec of records) {
      const ipErr = validateIpAddressForPlane(rec.address, plane, allowLoopback)
      if (ipErr) {
        return yield* Effect.fail(
          new SsrfBlockedUrlError({
            url: rawUrl,
            reason: `DNS rebinding blocked for "${host}" -> ${rec.address}: ${ipErr}`,
          }),
        )
      }
      addresses.push(rec.address)
    }

    return { url: parsed, resolvedAddresses: addresses }
  })

/**
 * Enforces `ConnectorBinding` origin pinning (`M3H-Q4` / `C-02`):
 * Whenever `ctx.configuredEndpointUrl` is set from trusted `ConnectorBinding` configuration,
 * any untrusted `candidateEndpointUrl` from LLM/tool input with a different origin (`scheme://host:port`)
 * is rejected BEFORE any `SecretVault` credential lease occurs.
 */
export const resolvePinnedConnectorEndpointUrl = (
  ctx: ToolExecutionContext,
  candidateEndpointUrl: string | undefined,
  toolName: string,
): Effect.Effect<string | undefined, SsrfBlockedUrlError> =>
  Effect.gen(function* () {
    const pinnedRaw = ctx.configuredEndpointUrl?.trim()
    const candidateRaw = candidateEndpointUrl?.trim()
    if (!pinnedRaw) {
      if (candidateRaw && candidateRaw.length > 0) {
        let candidateOnlyUrl: URL
        try {
          candidateOnlyUrl = new URL(candidateRaw)
        } catch {
          return yield* Effect.fail(
            new SsrfBlockedUrlError({
              url: candidateRaw,
              reason: `Invalid endpoint_url syntax for ${toolName}`,
            }),
          )
        }
        if (
          candidateOnlyUrl.search !== "" ||
          candidateOnlyUrl.hash !== "" ||
          candidateOnlyUrl.username !== "" ||
          candidateOnlyUrl.password !== ""
        ) {
          return yield* Effect.fail(
            new SsrfBlockedUrlError({
              url: candidateRaw,
              reason: `Endpoint base URL for ${toolName} must not contain query parameters, fragments, or userinfo`,
            }),
          )
        }
        return candidateRaw.replace(/\/+$/, "")
      }
      return undefined
    }
    let pinnedUrl: URL
    try {
      pinnedUrl = new URL(pinnedRaw)
    } catch {
      return yield* Effect.fail(
        new SsrfBlockedUrlError({
          url: pinnedRaw,
          reason: `Malformed configuredEndpointUrl on ConnectorBinding for ${toolName}`,
        }),
      )
    }
    if (
      pinnedUrl.search !== "" ||
      pinnedUrl.hash !== "" ||
      pinnedUrl.username !== "" ||
      pinnedUrl.password !== ""
    ) {
      return yield* Effect.fail(
        new SsrfBlockedUrlError({
          url: pinnedRaw,
          reason: `Configured endpoint base URL on ConnectorBinding for ${toolName} must not contain query parameters, fragments, or userinfo`,
        }),
      )
    }
    if (candidateRaw && candidateRaw.length > 0) {
      let candidateUrl: URL
      try {
        candidateUrl = new URL(candidateRaw)
      } catch {
        return yield* Effect.fail(
          new SsrfBlockedUrlError({
            url: candidateRaw,
            reason: `Invalid endpoint_url syntax for ${toolName}`,
          }),
        )
      }
      if (
        candidateUrl.search !== "" ||
        candidateUrl.hash !== "" ||
        candidateUrl.username !== "" ||
        candidateUrl.password !== ""
      ) {
        return yield* Effect.fail(
          new SsrfBlockedUrlError({
            url: candidateRaw,
            reason: `Candidate endpoint_url for ${toolName} must not contain query parameters, fragments, or userinfo`,
          }),
        )
      }
      if (candidateUrl.origin !== pinnedUrl.origin) {
        return yield* Effect.fail(
          new SsrfBlockedUrlError({
            url: candidateRaw,
            reason: `Outbound endpoint origin override is forbidden for ${toolName}: expected ConnectorBinding origin "${pinnedUrl.origin}", got "${candidateUrl.origin}"`,
          }),
        )
      }
    }
    return pinnedRaw.replace(/\/+$/, "")
  })

// =============================================================================
// MCP Tool & Connector Execution Contracts
// =============================================================================

export interface ToolExecutionContext {
  readonly tenantId: string
  readonly agentExecutionId?: string
  readonly connectorBindingId: string
  readonly executionPlane: ExecutionPlane
  readonly secretRefUri: string
  readonly configuredEndpointUrl?: string
  readonly authMode?: "in_cluster_service_account" | "kubeconfig_bearer_secret"
  readonly idempotencyKey?: string
  readonly actionCapabilityToken?: Redacted.Redacted<string>
  readonly expectedPreconditionRevision?: string
}

export interface McpToolDefinition<In, Out, InEncoded = In, OutEncoded = Out> {
  readonly name: string
  readonly description: string
  readonly mutationClass: ToolMutationClass
  readonly inputSchema: Schema.Schema<In, InEncoded>
  readonly outputSchema: Schema.Schema<Out, OutEncoded>
  readonly resolveTargetUris: (input: In) => ReadonlyArray<string>
  readonly execute: (
    ctx: ToolExecutionContext,
    input: In,
  ) => Effect.Effect<
    Out,
    | ConnectorToolError
    | ConnectorUnconfiguredError
    | SecretResolutionError
    | SsrfBlockedUrlError,
    SecretVault | Scope.Scope
  >
}

export interface ConnectorDefinition<Cfg, RawPayload = unknown> {
  readonly id: string
  readonly displayName: string
  readonly category: ConnectorCategory
  readonly defaultMaxSourcePriority: number
  readonly supportedPlanes: ReadonlyArray<ExecutionPlane>
  readonly configSchema: Schema.Schema<Cfg, any>
  readonly normalizeInboundAlert?: (
    tenantId: string,
    connectorBindingId: string,
    payload: RawPayload,
  ) => Effect.Effect<NormalizedInboundAlarm, ConnectorToolError>
  readonly normalizeInboundAlerts?: (
    tenantId: string,
    connectorBindingId: string,
    payload: RawPayload,
  ) => Effect.Effect<ReadonlyArray<NormalizedInboundAlarm>, ConnectorToolError>
  readonly discoverTopology?: (
    ctx: ToolExecutionContext,
    config: Cfg,
  ) => Effect.Effect<
    ReadonlyArray<MessageInitShape<typeof GraphAssertionInputSchema>>,
    | ConnectorToolError
    | ConnectorUnconfiguredError
    | ConnectorDiscoveryError
    | KubernetesDiscoveryError
    | SecretResolutionError
    | SsrfBlockedUrlError,
    SecretVault | Scope.Scope
  >
  readonly mcpTools: ReadonlyArray<McpToolDefinition<any, any, any, any>>
}

export function defineMcpTool<In, Out, InE = In, OutE = Out>(
  tool: McpToolDefinition<In, Out, InE, OutE>,
): McpToolDefinition<In, Out, InE, OutE> {
  return tool
}

export function defineConnector<Cfg, RawPayload = unknown>(
  def: ConnectorDefinition<Cfg, RawPayload>,
): ConnectorDefinition<Cfg, RawPayload> {
  return def
}

/**
 * Executes an MCP tool inside an `Effect.scoped` boundary:
 *   1. Decodes input strictly via `Schema.decodeUnknown(tool.inputSchema)` (`onExcessProperty: "error"`)
 *   2. Safely evaluates `resolveTargetUris` and verifies every target matches `sid:<layer>:<id>`
 *   3. Cryptographically verifies and atomically consumes the single-use JTI capability token
 *      + RFC-8785 JCS input SHA-256 via `CapabilityVerifier` for all non-`read_only` tools
 *   4. Executes the tool inside an `Effect.scoped` OpenTelemetry span
 *   5. Validates the decoded return value via `Schema.validate(tool.outputSchema)`
 */
export const executeGatedMcpTool = <In, Out, InE, OutE>(
  tool: McpToolDefinition<In, Out, InE, OutE>,
  ctx: ToolExecutionContext,
  rawInput: unknown,
): Effect.Effect<
  Out,
  | ConnectorToolError
  | ConnectorUnconfiguredError
  | MissingCapabilityTokenError
  | SecretResolutionError
  | SsrfBlockedUrlError,
  SecretVault | CapabilityVerifier
> =>
  Effect.gen(function* () {
    const decoded = yield* Schema.decodeUnknown(tool.inputSchema)(rawInput, {
      onExcessProperty: "error",
    }).pipe(
      Effect.mapError(
        (parseErr) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: tool.name,
            message: `Invalid MCP tool input: ${parseErr.message}`,
            retryable: false,
          }),
      ),
    )

    const targets = yield* Effect.try({
      try: () => tool.resolveTargetUris(decoded),
      catch: (err) =>
        new ConnectorToolError({
          connectorId: ctx.connectorBindingId,
          toolName: tool.name,
          message: `resolveTargetUris threw error: ${err instanceof Error ? err.message : String(err)}`,
          retryable: false,
        }),
    })

    if (targets.length === 0 || targets.some((t) => !isValidSidUri(t))) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: ctx.connectorBindingId,
          toolName: tool.name,
          message:
            "MCP tool failed preflight: must resolve >= 1 canonical target SID URI (sid:<layer>:<id>)",
          retryable: false,
        }),
      )
    }

    let verifierService: Context.Tag.Service<CapabilityVerifier> | undefined
    let consumedJti: string | undefined

    if (tool.mutationClass !== "read_only") {
      if (!ctx.actionCapabilityToken || !Redacted.value(ctx.actionCapabilityToken).trim()) {
        return yield* Effect.fail(
          new MissingCapabilityTokenError({
            toolName: tool.name,
            mutationClass: tool.mutationClass,
            reason: "Mutating MCP tool requires a signed single-use capability token",
          }),
        )
      }

      const encodedInput = yield* Schema.encode(tool.inputSchema)(decoded).pipe(
        Effect.mapError(
          (encErr) =>
            new ConnectorToolError({
              connectorId: ctx.connectorBindingId,
              toolName: tool.name,
              message: `Failed to encode MCP tool input for JCS digest: ${encErr.message}`,
              retryable: false,
            }),
        ),
      )

      const canonicalInputJson = yield* Effect.try({
        try: () => canonicalizeJcs(encodedInput),
        catch: (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: tool.name,
            message: `RFC-8785 JCS canonicalization failed: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      verifierService = yield* CapabilityVerifier
      const consumed = yield* verifierService.verifyAndConsume({
        tenantId: ctx.tenantId,
        ...(ctx.agentExecutionId ? { agentExecutionId: ctx.agentExecutionId } : {}),
        connectorBindingId: ctx.connectorBindingId,
        ...(ctx.idempotencyKey ? { idempotencyKey: ctx.idempotencyKey } : {}),
        mcpToolName: tool.name,
        mutationClass: tool.mutationClass,
        canonicalInputJson,
        capabilityToken: ctx.actionCapabilityToken,
      })
      consumedJti = consumed.jti
    }

    const rawResult = yield* Effect.scoped(
      Effect.withSpan(`openmsp.mcp.${tool.name}`, {
        attributes: {
          "openmsp.tenant_id": ctx.tenantId,
          "openmsp.mutation_class": tool.mutationClass,
          "openmsp.execution_plane": ctx.executionPlane,
        },
      })(tool.execute(ctx, decoded)),
    ).pipe(
      Effect.tapError((err) =>
        (err instanceof SsrfBlockedUrlError ||
          err instanceof SecretResolutionError ||
          err instanceof ConnectorUnconfiguredError) &&
        verifierService?.releaseConsumedJti &&
        consumedJti &&
        !ctx.idempotencyKey
          ? verifierService.releaseConsumedJti(ctx.tenantId, consumedJti)
          : Effect.void,
      ),
    )

    return yield* Schema.validate(tool.outputSchema)(rawResult).pipe(
      Effect.mapError(
        (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: tool.name,
            message: `Invalid MCP tool output: ${err.message}`,
            retryable: false,
          }),
      ),
    )
  })

/**
 * Splits topology assertions into bounded integer frames (default 250 assertions/chunk)
 * for `EdgeGatewayService.StreamEdgeAssertions` client streaming.
 */
export const chunkGraphAssertions = <T>(
  assertions: ReadonlyArray<T>,
  maxChunkSize = 250,
): ReadonlyArray<ReadonlyArray<T>> => {
  const normalized = Number.isFinite(maxChunkSize) ? Math.trunc(maxChunkSize) : 250
  const size = Math.max(1, Math.min(normalized, 500))
  const chunks: Array<ReadonlyArray<T>> = []
  for (let i = 0; i < assertions.length; i += size) {
    chunks.push(assertions.slice(i, i + size))
  }
  return chunks
}

export * from "./day1_gitops.js"
export * from "./day1_observability.js"
export * from "./day2_kubernetes.js"
export * from "./ed25519_verifier.js"
export * from "./http_pinned.js"
export * from "./mcp_client_bridge.js"
export * from "./vaults.js"

