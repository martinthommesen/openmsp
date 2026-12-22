import {
  createHmac,
  createPrivateKey,
  createPublicKey,
  type KeyObject,
  sign,
  verify,
} from "node:crypto"

import { newUuidV7 } from "@openmsp/rpc-contracts"
import { Clock, Effect, Layer, Redacted } from "effect"

import {
  CapabilityVerifier,
  computeJcsSha256Hex,
  type LocalCapabilityClaims,
  MissingCapabilityTokenError,
} from "./index.js"

export const DEFAULT_CAPABILITY_KID = "cap-ed25519-v1"
const ED25519_CAPABILITY_DOMAIN_PREFIX = "openmsp.cap.ed25519.v1."
const MAX_CAPABILITY_TTL_SECS_WITH_SKEW = 15 * 60 + 60 // 15m ceiling + 60s skew
// RFC 8410 SubjectPublicKeyInfo ASN.1 DER prefix for a raw 32-byte Ed25519 public key
const ED25519_SPKI_DER_PREFIX = Buffer.from("302a300506032b6570032100", "hex")
// RFC 8410 PKCS#8 ASN.1 DER prefix for a raw 32-byte Ed25519 private seed
const ED25519_PKCS8_DER_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex")

interface GoDualSignedCapabilityClaims {
  readonly kid?: string
  readonly jti?: string
  readonly tenant_id?: string
  readonly connector_binding_id?: string
  readonly agent_execution_id?: string
  readonly mcp_tool_name?: string
  readonly approved_input_sha256?: string
  readonly input_sha256?: string
  readonly issued_at_unix?: number
  readonly expires_at_unix?: number
  readonly exp?: number
}

export const parseEd25519PublicKey = (rawBase64UrlHexOrPem: string | Uint8Array): KeyObject => {
  if (typeof rawBase64UrlHexOrPem === "string") {
    const trimmed = rawBase64UrlHexOrPem.trim()
    if (trimmed.startsWith("-----BEGIN")) {
      return createPublicKey(trimmed)
    }
    let rawBytes: Buffer
    if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      rawBytes = Buffer.from(trimmed, "hex")
    } else {
      rawBytes = Buffer.from(trimmed.replace(/=+$/, ""), "base64url")
      if (rawBytes.byteLength !== 32) {
        rawBytes = Buffer.from(trimmed, "base64")
      }
    }
    if (rawBytes.byteLength !== 32) {
      throw new Error(
        `Invalid Ed25519 public key length ${rawBytes.byteLength} (expected 32 raw bytes in base64url/base64/hex or PEM)`,
      )
    }
    return createPublicKey({
      key: Buffer.concat([ED25519_SPKI_DER_PREFIX, rawBytes]),
      format: "der",
      type: "spki",
    })
  }
  if (rawBase64UrlHexOrPem.byteLength !== 32) {
    throw new Error(
      `Invalid Ed25519 public key length ${rawBase64UrlHexOrPem.byteLength} (expected 32 bytes)`,
    )
  }
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_DER_PREFIX, Buffer.from(rawBase64UrlHexOrPem)]),
    format: "der",
    type: "spki",
  })
}

export type Ed25519KeyRingInput =
  | string
  | Uint8Array
  | Readonly<Record<string, string | Uint8Array>>
  | {
      readonly defaultPublicKey?: string | Uint8Array
      readonly publicKeyRing: Readonly<Record<string, string | Uint8Array>>
    }

/**
 * Parses a comma-separated `kid=b64_or_hex` (or JSON object `{ "kid": "b64" }` or bare single key)
 * matching Go `crypto.ParseEd25519PublicKeyRing`.
 */
export const parseEd25519PublicKeyRingString = (
  raw: string,
): Record<string, string> => {
  const trimmed = raw.trim()
  if (!trimmed) {
    return {}
  }
  if (trimmed.startsWith("{")) {
    const obj = JSON.parse(trimmed) as Record<string, unknown>
    const out: Record<string, string> = {}
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v === "string" && k.trim() !== "" && v.trim() !== "") {
        out[k.trim()] = v.trim()
      }
    }
    return out
  }
  const out: Record<string, string> = {}
  for (const rawEntry of trimmed.split(",")) {
    const entry = rawEntry.trim()
    if (!entry) {
      continue
    }
    let kid = DEFAULT_CAPABILITY_KID
    let val = entry
    const colonIdx = entry.indexOf(":")
    const eqIdx = entry.indexOf("=")
    if (colonIdx > 0 && !entry.startsWith("-----BEGIN")) {
      kid = entry.slice(0, colonIdx).trim()
      val = entry.slice(colonIdx + 1).trim()
    } else if (eqIdx > 0 && eqIdx < entry.length - 2) {
      const cand = entry.slice(0, eqIdx).trim()
      if (cand.length <= 32 && !cand.includes("+") && !cand.includes("/")) {
        kid = cand
        val = entry.slice(eqIdx + 1).trim()
      }
    }
    out[kid] = val
  }
  return out
}

const normalizeKeyRingInput = (
  input: Ed25519KeyRingInput,
): {
  readonly defaultPubKey: KeyObject | null
  readonly keyRing: ReadonlyMap<string, KeyObject>
} => {
  const ring = new Map<string, KeyObject>()
  if (typeof input === "string") {
    const trimmed = input.trim()
    if (
      !trimmed.startsWith("-----BEGIN") &&
      (trimmed.startsWith("{") || trimmed.includes(",") || trimmed.includes(":"))
    ) {
      const parsedMap = parseEd25519PublicKeyRingString(trimmed)
      for (const [kid, keyRaw] of Object.entries(parsedMap)) {
        ring.set(kid, parseEd25519PublicKey(keyRaw))
      }
      const fallback = ring.get(DEFAULT_CAPABILITY_KID) ?? ([...ring.values()][0] ?? null)
      if (ring.size === 0) {
        throw new Error("Ed25519 public key ring cannot be empty")
      }
      return { defaultPubKey: fallback, keyRing: ring }
    }
    const single = parseEd25519PublicKey(trimmed)
    ring.set(DEFAULT_CAPABILITY_KID, single)
    return { defaultPubKey: single, keyRing: ring }
  }
  if (input instanceof Uint8Array) {
    const single = parseEd25519PublicKey(input)
    ring.set(DEFAULT_CAPABILITY_KID, single)
    return { defaultPubKey: single, keyRing: ring }
  }
  if (
    typeof input === "object" &&
    input !== null &&
    "publicKeyRing" in input &&
    typeof (input as { publicKeyRing?: unknown }).publicKeyRing === "object" &&
    (input as { publicKeyRing?: unknown }).publicKeyRing !== null
  ) {
    const structured = input as {
      readonly defaultPublicKey?: string | Uint8Array
      readonly publicKeyRing: Readonly<Record<string, string | Uint8Array>>
    }
    for (const [kid, keyRaw] of Object.entries(structured.publicKeyRing)) {
      if (kid.trim() !== "") {
        ring.set(kid.trim(), parseEd25519PublicKey(keyRaw))
      }
    }
    const def = structured.defaultPublicKey
      ? parseEd25519PublicKey(structured.defaultPublicKey)
      : (ring.get(DEFAULT_CAPABILITY_KID) ?? null)
    if (!def && ring.size === 0) {
      throw new Error("Ed25519 public key ring cannot be empty")
    }
    return { defaultPubKey: def, keyRing: ring }
  }
  const rec = input as Readonly<Record<string, string | Uint8Array>>
  for (const [kid, keyRaw] of Object.entries(rec)) {
    if (kid.trim() !== "") {
      ring.set(kid.trim(), parseEd25519PublicKey(keyRaw))
    }
  }
  if (ring.size === 0) {
    throw new Error("Ed25519 public key ring cannot be empty")
  }
  return {
    defaultPubKey: ring.get(DEFAULT_CAPABILITY_KID) ?? null,
    keyRing: ring,
  }
}

/**
 * Derives the exact deterministic Ed25519 keypair matching Go `crypto.NewCapabilityAuthority(secret)`
 * (`HMAC-SHA256(secret, "openmsp.cap.ed25519.seed.v1")`), and mints a byte-compatible 3-segment
 * `<b64url_claims>.<b64url_hmac>.<b64url_ed25519>` capability token for cross-language tests.
 */
export const mintDualHmacEd25519CapabilityToken = (
  hmacSecret: string | Uint8Array,
  input: LocalCapabilityClaims & { readonly kid?: string },
): {
  readonly token: Redacted.Redacted<string>
  readonly jti: string
  readonly kid: string
  readonly inputSha256: string
  readonly ed25519PublicKeyBase64Url: string
} => {
  const secretBuf =
    typeof hmacSecret === "string"
      ? Buffer.from(hmacSecret, "utf8")
      : Buffer.from(hmacSecret)
  if (secretBuf.byteLength < 16) {
    throw new Error("Capability signing secret must be at least 16 bytes")
  }
  const seed = createHmac("sha256", secretBuf)
    .update("openmsp.cap.ed25519.seed.v1", "utf8")
    .digest()
  const privKey = createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_DER_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  })
  const pubKeyDer = createPublicKey(privKey).export({
    format: "der",
    type: "spki",
  }) as Buffer
  const rawPub32 = pubKeyDer.subarray(pubKeyDer.byteLength - 32)

  const kid = input.kid?.trim() || DEFAULT_CAPABILITY_KID
  const jti = input.jti ?? newUuidV7()
  const inputSha256 = computeJcsSha256Hex(input.canonicalInputJson)
  const nowSec = Math.floor(Date.now() / 1000)
  const exp = input.expiresAtUnixSeconds ?? nowSec + 300
  const claimsJson = JSON.stringify({
    kid,
    jti,
    tenant_id: input.tenantId,
    ...(input.connectorBindingId
      ? { connector_binding_id: input.connectorBindingId }
      : {}),
    agent_execution_id: input.agentExecutionId ?? "",
    mcp_tool_name: input.mcpToolName,
    approved_input_sha256: inputSha256,
    issued_at_unix: nowSec,
    expires_at_unix: exp,
  })
  const b64 = Buffer.from(claimsJson, "utf8").toString("base64url")
  const hmacSig = createHmac("sha256", secretBuf).update(b64, "utf8").digest("base64url")
  const edSig = sign(
    null,
    Buffer.from(`${ED25519_CAPABILITY_DOMAIN_PREFIX}${b64}`, "utf8"),
    privKey,
  ).toString("base64url")

  return {
    token: Redacted.make(`${b64}.${hmacSig}.${edSig}`),
    jti,
    kid,
    inputSha256,
    ed25519PublicKeyBase64Url: rawPub32.toString("base64url"),
  }
}

/**
 * Zero-Secret Customer-VPC Asymmetric Ed25519 `CapabilityVerifier` Layer (`M3-Q5` + `M3H-Q8`):
 * Verifies the Go Control Plane's Ed25519 signature over `openmsp.cap.ed25519.v1.<b64_claims>`
 * against a `kid`-indexed public-key ring, tenant/connector/execution/tool scope, RFC-8785 JCS
 * SHA-256 payload digest, `<= 15m` max TTL ceiling, and local single-use JTI replay set.
 */
export const makeEd25519CapabilityVerifierLayer = (
  ed25519PublicKeyOrRing: Ed25519KeyRingInput,
): Layer.Layer<CapabilityVerifier> => {
  const { defaultPubKey, keyRing } = normalizeKeyRingInput(ed25519PublicKeyOrRing)
  const consumedJtis = new Map<
    string,
    { readonly expSec: number; readonly idempotencyKey?: string }
  >()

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
        if (
          parts.length !== 3 ||
          !parts[0] ||
          !parts[1] ||
          !parts[2] ||
          parts[0].length > 8192
        ) {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason:
                "Malformed Ed25519 capability token (expected 3 non-empty dot-separated segments)",
            }),
          )
        }

        let claims: GoDualSignedCapabilityClaims
        try {
          claims = JSON.parse(
            Buffer.from(parts[0], "base64url").toString("utf8"),
          ) as GoDualSignedCapabilityClaims
        } catch {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: "Invalid base64url JSON claims in Ed25519 capability token",
            }),
          )
        }

        const claimKid = claims.kid?.trim() ?? ""
        const pubKey =
          (claimKid !== "" ? keyRing.get(claimKid) : undefined) ?? defaultPubKey
        if (!pubKey) {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: `Unknown Ed25519 capability public key kid "${claimKid}"`,
            }),
          )
        }

        const msgBytes = Buffer.from(
          `${ED25519_CAPABILITY_DOMAIN_PREFIX}${parts[0]}`,
          "utf8",
        )
        const sigBytes = Buffer.from(parts[2], "base64url")
        if (sigBytes.byteLength !== 64 || !verify(null, msgBytes, pubKey, sigBytes)) {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: "Capability token Ed25519 public-key signature verification failed",
            }),
          )
        }

        const nowSec = Math.floor((yield* Clock.currentTimeMillis) / 1000)
        for (const [oldKey, entry] of consumedJtis.entries()) {
          if (entry.expSec < nowSec) {
            consumedJtis.delete(oldKey)
          }
        }

        const expUnix = claims.expires_at_unix ?? claims.exp ?? 0
        if (!expUnix || nowSec > expUnix) {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: "Capability token has expired",
            }),
          )
        }
        if (expUnix - nowSec > MAX_CAPABILITY_TTL_SECS_WITH_SKEW) {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: "Capability token TTL exceeds 15-minute maximum ceiling",
            }),
          )
        }

        const jti = (claims.jti ?? "").trim()
        if (!jti || claims.tenant_id !== tenantId || claims.mcp_tool_name !== mcpToolName) {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: "Capability token scope mismatch (tenant_id or mcp_tool_name)",
            }),
          )
        }
        if (
          claims.agent_execution_id &&
          agentExecutionId &&
          claims.agent_execution_id !== agentExecutionId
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
          claims.connector_binding_id &&
          connectorBindingId &&
          claims.connector_binding_id !== connectorBindingId
        ) {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: "Capability token connector_binding_id mismatch",
            }),
          )
        }

        const approvedHash = claims.approved_input_sha256 ?? claims.input_sha256 ?? ""
        const expectedHash = computeJcsSha256Hex(canonicalInputJson)
        if (!approvedHash || approvedHash !== expectedHash) {
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: "Capability token RFC-8785 JCS SHA-256 input digest mismatch",
            }),
          )
        }

        const replayKey = `${tenantId}|${jti}`
        const existing = consumedJtis.get(replayKey)
        if (existing) {
          if (idempotencyKey && existing.idempotencyKey === idempotencyKey) {
            return {
              jti,
              inputSha256: expectedHash,
            }
          }
          return yield* Effect.fail(
            new MissingCapabilityTokenError({
              toolName: mcpToolName,
              mutationClass,
              reason: `Single-use JTI "${jti}" already consumed on Edge Worker (replay blocked)`,
            }),
          )
        }
        consumedJtis.set(replayKey, {
          expSec: expUnix,
          ...(idempotencyKey ? { idempotencyKey } : {}),
        })

        return {
          jti,
          inputSha256: expectedHash,
        }
      }),
  })
}

