import { AsyncLocalStorage } from "node:async_hooks"
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
} from "node:crypto"
import * as http from "node:http"
import * as https from "node:https"

import type { NodeSpiffeMtlsOptions } from "@openmsp/rpc-contracts/node"
import type {
  Payload,
  PayloadCodec,
  SerializationContext,
} from "@temporalio/common"
import temporalProtoPkg from "@temporalio/proto"
import type { ActivityInterceptorsFactory } from "@temporalio/worker"

const { temporal } = temporalProtoPkg

export const METADATA_ENCODING_KEY = "encoding"
export const METADATA_ENCRYPTED_V1 = "binary/openmsp-encrypted-v1"
export const METADATA_NULL_ENCODING = "binary/null"
export const METADATA_TENANT_ID_KEY = "x-openmsp-tenant-id"
export const METADATA_WRAPPED_DEK_KEY = "x-openmsp-wrapped-dek"

export const TEMPORAL_DEK_SIZE = 32
const GCM_NONCE_BYTES = 12
const GCM_TAG_BYTES = 16

const CANONICAL_WORKFLOW_ID_TENANT_REGEX =
  /^wf-(?:triage|order|disc|discovery|oncall)-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[-:].+)?$/i

/**
 * Extracts the canonical `<tenant_uuid>` from OpenMSP deterministic Workflow IDs
 * (`wf-triage-<tenant_uuid>-<work_item_id>`, `wf-order-<tenant_uuid>-<work_item_id>[-item-<code>]`,
 * `wf-disc-<tenant_uuid>-<connector_id>`, `wf-oncall-<tenant_uuid>-<page_id>`), matching Go `temporal.ExtractTenantIDFromWorkflowID`.
 */
export const extractTenantIdFromWorkflowId = (
  workflowId: string | undefined,
): string => {
  if (!workflowId) {
    return ""
  }
  const m = CANONICAL_WORKFLOW_ID_TENANT_REGEX.exec(workflowId.trim())
  return m && m[1] ? m[1].toLowerCase() : ""
}

export const temporalTenantAsyncStorage = new AsyncLocalStorage<{
  readonly tenantId: string
}>()

/**
 * Temporal `ActivityInterceptorsFactory` binding the canonical `<tenant_uuid>` from
 * `ctx.info.workflowExecution.workflowId` (or the activity input payload) into
 * `AsyncLocalStorage` so `OpenMspTenantPayloadCodec` encrypts primitive return values
 * and `Failure` stack traces even if `SerializationContext` is omitted (`M3H-Q2`).
 */
export const createTenantContextActivityInterceptor =
  (): ActivityInterceptorsFactory => (ctx) => ({
    inbound: {
      execute: async (input, next) => {
        const wfTenant = extractTenantIdFromWorkflowId(
          ctx.info.workflowExecution?.workflowId,
        )
        const firstArg = input.args[0]
        const argTenant =
          typeof firstArg === "object" &&
          firstArg !== null &&
          "tenantId" in firstArg &&
          typeof (firstArg as { tenantId?: unknown }).tenantId === "string"
            ? ((firstArg as { tenantId: string }).tenantId ?? "").trim()
            : ""
        if (
          wfTenant &&
          argTenant &&
          wfTenant.toLowerCase() !== argTenant.toLowerCase()
        ) {
          throw new Error(
            `temporal activity interceptor: cross-tenant mismatch between workflowId tenant "${wfTenant}" and activity payload tenant "${argTenant}"`,
          )
        }
        const effectiveTenant = wfTenant || argTenant
        if (!effectiveTenant) {
          return await next(input)
        }
        return await temporalTenantAsyncStorage.run(
          { tenantId: effectiveTenant },
          () => next(input),
        )
      },
    },
  })

/**
 * Creates a `fetch`-compatible HTTP/HTTPS client supporting SPIFFE mTLS 1.3 client
 * certificates (`:8443` `InternalWorkerServer`) and custom CA bundles without mutating
 * global Node/Undici dispatcher state.
 */
export const createInternalControlPlaneFetch = (options?: {
  readonly mtls?: NodeSpiffeMtlsOptions
  readonly tlsCaPem?: string | Buffer
}): typeof globalThis.fetch => {
  if (!options?.mtls && !options?.tlsCaPem) {
    return globalThis.fetch
  }
  const mtls = options.mtls
  const caPem = mtls?.caPem ?? options.tlsCaPem

  return (async (
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    const rawUrl =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url
    const parsed = new URL(rawUrl)
    const isHttps = parsed.protocol === "https:"
    const method = init?.method ?? "GET"
    const headersObj: Record<string, string> = {}
    if (init?.headers) {
      const h = new Headers(init.headers)
      h.forEach((v, k) => {
        headersObj[k] = v
      })
    }
    const bodyBuf =
      typeof init?.body === "string"
        ? Buffer.from(init.body, "utf8")
        : init?.body instanceof Uint8Array
          ? Buffer.from(init.body)
          : undefined
    if (bodyBuf !== undefined && headersObj["content-length"] === undefined) {
      headersObj["Content-Length"] = String(bodyBuf.byteLength)
    }

    return await new Promise<Response>((resolve, reject) => {
      const cleanHost = parsed.hostname.replace(/^\[|\]$/g, "")
      const reqOpts: https.RequestOptions = {
        protocol: parsed.protocol,
        hostname: cleanHost,
        port: parsed.port
          ? Number.parseInt(parsed.port, 10)
          : isHttps
            ? 443
            : 80,
        method,
        path: `${parsed.pathname}${parsed.search}`,
        headers: headersObj,
        ...(isHttps
          ? {
              rejectUnauthorized: true,
              minVersion: mtls ? "TLSv1.3" : "TLSv1.2",
              ...(caPem ? { ca: caPem } : {}),
              ...(mtls
                ? {
                    cert: mtls.certPem,
                    key: mtls.keyPem,
                    ...(mtls.servername ? { servername: mtls.servername } : {}),
                  }
                : {}),
            }
          : {}),
      }

      const mod = isHttps ? https : http
      const req = mod.request(reqOpts, (res) => {
        const chunks: Array<Buffer> = []
        let total = 0
        res.on("data", (c: Buffer) => {
          total += c.byteLength
          if (total > 4 * 1024 * 1024) {
            req.destroy(new Error("Internal control-plane response exceeded 4 MiB"))
            return
          }
          chunks.push(c)
        })
        res.on("end", () => {
          const respHeaders = new Headers()
          for (const [k, v] of Object.entries(res.headers)) {
            if (typeof v === "string") {
              respHeaders.set(k, v)
            } else if (Array.isArray(v)) {
              respHeaders.set(k, v.join(", "))
            }
          }
          resolve(
            new Response(Buffer.concat(chunks), {
              status: res.statusCode ?? 500,
              headers: respHeaders,
            }),
          )
        })
        res.on("error", reject)
      })

      if (init?.signal) {
        if (init.signal.aborted) {
          req.destroy(new Error("Request aborted"))
          reject(new Error("Request aborted"))
          return
        }
        const onAbort = () => {
          req.destroy(new Error("Request aborted"))
          reject(new Error("Request aborted"))
        }
        init.signal.addEventListener("abort", onAbort, { once: true })
        req.on("close", () => init.signal?.removeEventListener("abort", onAbort))
      }

      req.on("error", reject)
      if (bodyBuf !== undefined) {
        req.write(bodyBuf)
      }
      req.end()
    })
  }) as typeof globalThis.fetch
}

const utf8Encode = (s: string): Uint8Array => new TextEncoder().encode(s)
const utf8Decode = (b: Uint8Array | null | undefined): string =>
  b ? new TextDecoder().decode(b) : ""

export const temporalDekAad = (tenantId: string): Buffer =>
  Buffer.from(`temporal:payload:v1|${tenantId.trim()}`, "utf8")

export const temporalPayloadAad = (tenantId: string, wrappedDek: string): Buffer =>
  Buffer.from(`temporal:payload:v1|${tenantId.trim()}|${wrappedDek}`, "utf8")

/**
 * Encrypts a marshaled `temporal.api.common.v1.Payload` protobuf message with a 32-byte
 * AES-256-GCM DEK (`<12-byte nonce> || <ciphertext> || <16-byte GCM tag>`), bound to
 * `AAD = temporal:payload:v1|<tenant_id>|<wrapped_dek>` — 100% byte-compatible with Go
 * `temporal.SealPayloadWithDEK` (`internal/temporal/codec.go`).
 */
export const sealPayloadWithDek = (
  dek32: Uint8Array,
  rawInnerPayloadProto: Uint8Array,
  tenantId: string,
  wrappedDek: string,
): Buffer => {
  if (dek32.byteLength !== TEMPORAL_DEK_SIZE) {
    throw new Error(
      `temporal codec: DEK must be ${TEMPORAL_DEK_SIZE} bytes (got ${dek32.byteLength})`,
    )
  }
  const nonce = randomBytes(GCM_NONCE_BYTES)
  const cipher = createCipheriv("aes-256-gcm", dek32, nonce)
  cipher.setAAD(temporalPayloadAad(tenantId, wrappedDek))
  const ct = Buffer.concat([cipher.update(rawInnerPayloadProto), cipher.final()])
  const tag = cipher.getAuthTag()
  return Buffer.concat([nonce, ct, tag])
}

/**
 * Authenticates and decrypts `<12-byte nonce> || <ciphertext> || <16-byte GCM tag>`
 * under `AAD = temporal:payload:v1|<tenant_id>|<wrapped_dek>` — 100% byte-compatible with Go
 * `temporal.OpenPayloadWithDEK` (`internal/temporal/codec.go`).
 */
export const openPayloadWithDek = (
  dek32: Uint8Array,
  sealed: Uint8Array,
  tenantId: string,
  wrappedDek: string,
): Buffer => {
  if (dek32.byteLength !== TEMPORAL_DEK_SIZE) {
    throw new Error(
      `temporal codec: DEK must be ${TEMPORAL_DEK_SIZE} bytes (got ${dek32.byteLength})`,
    )
  }
  if (sealed.byteLength < GCM_NONCE_BYTES + GCM_TAG_BYTES) {
    throw new Error("temporal codec: truncated AES-256-GCM ciphertext")
  }
  const buf = Buffer.from(sealed.buffer, sealed.byteOffset, sealed.byteLength)
  const nonce = buf.subarray(0, GCM_NONCE_BYTES)
  const tag = buf.subarray(buf.byteLength - GCM_TAG_BYTES)
  const ct = buf.subarray(GCM_NONCE_BYTES, buf.byteLength - GCM_TAG_BYTES)
  const decipher = createDecipheriv("aes-256-gcm", dek32, nonce)
  decipher.setAAD(temporalPayloadAad(tenantId, wrappedDek))
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(ct), decipher.final()])
}

export interface TemporalDekKmsClient {
  readonly wrapDek: (tenantId: string, rawDek32: Uint8Array) => Promise<string>
  readonly unwrapDek: (tenantId: string, wrappedDek: string) => Promise<Buffer>
}

/**
 * Least-Privilege HTTP DEK KMS Client (`M3-Q3` + `M3H-Q1`):
 * Calls `/internal/v1/kms/temporal-dek/{wrap,unwrap}` on the Go Control Plane (`:8443` SPIFFE mTLS
 * or `system_temporal_worker` JWT) — never holding a raw OpenBao Transit token.
 */
export const createHttpTemporalDekKmsClient = (options: {
  readonly controlPlaneUrl: string
  readonly getBearerToken?: () => string | Promise<string>
  readonly fetchFn?: typeof globalThis.fetch
  readonly timeoutMs?: number
}): TemporalDekKmsClient => {
  const baseUrl = options.controlPlaneUrl.replace(/\/+$/, "")
  const doFetch = options.fetchFn ?? globalThis.fetch
  const timeoutMs = options.timeoutMs ?? 5_000

  return {
    wrapDek: async (tenantId, rawDek32) => {
      if (rawDek32.byteLength !== TEMPORAL_DEK_SIZE) {
        throw new Error(`wrapDek expects ${TEMPORAL_DEK_SIZE} bytes`)
      }
      const token = options.getBearerToken
        ? (await options.getBearerToken()).trim()
        : ""
      const res = await doFetch(`${baseUrl}/internal/v1/kms/temporal-dek/wrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        signal: AbortSignal.timeout(timeoutMs),
        body: JSON.stringify({
          tenant_id: tenantId,
          dek_base64: Buffer.from(rawDek32).toString("base64"),
        }),
      })
      if (!res.ok) {
        const text = await res.text().catch(() => "")
        throw new Error(
          `Temporal DEK wrap failed for tenant "${tenantId}" (HTTP ${res.status}): ${text.slice(0, 200)}`,
        )
      }
      const json = (await res.json()) as { tenant_id?: string; wrapped_dek?: string }
      if (!json.wrapped_dek) {
        throw new Error("Control plane returned empty wrapped_dek")
      }
      return json.wrapped_dek
    },

    unwrapDek: async (tenantId, wrappedDek) => {
      const token = options.getBearerToken
        ? (await options.getBearerToken()).trim()
        : ""
      const res = await doFetch(`${baseUrl}/internal/v1/kms/temporal-dek/unwrap`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        signal: AbortSignal.timeout(timeoutMs),
        body: JSON.stringify({
          tenant_id: tenantId,
          wrapped_dek: wrappedDek,
        }),
      })
      if (!res.ok) {
        const text = await res.text().catch(() => "")
        throw new Error(
          `Temporal DEK unwrap failed for tenant "${tenantId}" (HTTP ${res.status}): ${text.slice(0, 200)}`,
        )
      }
      const json = (await res.json()) as { dek_base64?: string }
      if (!json.dek_base64) {
        throw new Error("Control plane returned empty dek_base64")
      }
      const raw = Buffer.from(json.dek_base64, "base64")
      if (raw.byteLength !== TEMPORAL_DEK_SIZE) {
        raw.fill(0)
        throw new Error(`Invalid unwrapped DEK size ${raw.byteLength}`)
      }
      return raw
    },
  }
}

const extractTenantIdFromSerializationContext = (
  context: SerializationContext | undefined,
): string => {
  if (!context) {
    return ""
  }
  if (context.type === "workflow" || context.type === "activity") {
    return extractTenantIdFromWorkflowId(context.workflowId)
  }
  return ""
}

const inferTenantIdFromPayload = (payload: Payload, fallback: string): string => {
  const metaTid = utf8Decode(payload.metadata?.[METADATA_TENANT_ID_KEY]).trim()
  if (metaTid) {
    return metaTid
  }
  const data = payload.data
  if (data && data.byteLength > 2 && (data[0] === 0x7b || data[0] === 0x5b)) {
    try {
      const parsed = JSON.parse(utf8Decode(data)) as unknown
      const candidateObj = Array.isArray(parsed) ? (parsed[0] as unknown) : parsed
      if (typeof candidateObj === "object" && candidateObj !== null) {
        const rec = candidateObj as Record<string, unknown>
        if (typeof rec["tenantId"] === "string" && rec["tenantId"].trim() !== "") {
          return rec["tenantId"].trim()
        }
        if (typeof rec["tenant_id"] === "string" && rec["tenant_id"].trim() !== "") {
          return rec["tenant_id"].trim()
        }
      }
    } catch {
      // Non-JSON payload; fall back below
    }
  }
  return fallback.trim()
}

/**
 * TypeScript `TenantPayloadCodec` implementing `@temporalio/common`'s `PayloadCodec` (`M3-Q3` + `M3H-Q2`):
 *   - Resolves `<tenant_uuid>` from Temporal 1.28 `SerializationContext` (`context.workflowId`),
 *     `AsyncLocalStorage` (`ActivityInboundCallsInterceptor`), and payload properties
 *   - Rejects any cross-tenant mismatch between workflow/activity context and payload metadata/body
 *   - Encrypts every Temporal `Payload` (including `Failure` stack traces via `encodeCommonAttributes: true`)
 *     with a fresh 256-bit `AES-256-GCM` DEK wrapped under `tenant-kek-<tenant_id>`
 */
export class OpenMspTenantPayloadCodec implements PayloadCodec {
  private readonly kmsClient: TemporalDekKmsClient
  private readonly defaultTenantId: string

  constructor(options: {
    readonly kmsClient: TemporalDekKmsClient
    readonly defaultTenantId?: string
  }) {
    this.kmsClient = options.kmsClient
    this.defaultTenantId = (options.defaultTenantId ?? "").trim()
  }

  async encode(
    payloads: Payload[],
    context?: SerializationContext,
  ): Promise<Payload[]> {
    if (payloads.length === 0) {
      return payloads
    }
    const ctxTenant =
      extractTenantIdFromSerializationContext(context) ||
      (temporalTenantAsyncStorage.getStore()?.tenantId ?? "").trim()

    // Batch inference: if multiple arguments are encoded together and arg[0] carries `tenantId`,
    // bind sibling args (unless they carry a conflicting `tenantId`).
    let batchPayloadTenant = ""
    for (const p of payloads) {
      const inferred = inferTenantIdFromPayload(p, "")
      if (inferred) {
        batchPayloadTenant = inferred
        break
      }
    }

    const out: Payload[] = []
    for (const p of payloads) {
      const enc = utf8Decode(p.metadata?.[METADATA_ENCODING_KEY])
      if (enc === METADATA_ENCRYPTED_V1) {
        const existingTid = utf8Decode(p.metadata?.[METADATA_TENANT_ID_KEY]).trim()
        if (
          ctxTenant &&
          existingTid &&
          ctxTenant.toLowerCase() !== existingTid.toLowerCase()
        ) {
          throw new Error(
            `temporal codec: cross-tenant pre-encrypted payload mismatch (workflow="${ctxTenant}", payload="${existingTid}")`,
          )
        }
        out.push(p)
        continue
      }

      const payloadTenant = inferTenantIdFromPayload(p, "")
      if (
        ctxTenant &&
        payloadTenant &&
        ctxTenant.toLowerCase() !== payloadTenant.toLowerCase()
      ) {
        throw new Error(
          `temporal codec: cross-tenant payload mismatch (workflow="${ctxTenant}", payload="${payloadTenant}")`,
        )
      }

      const tenantId =
        ctxTenant || payloadTenant || batchPayloadTenant || this.defaultTenantId
      if (!tenantId) {
        if (enc === METADATA_NULL_ENCODING && (!p.data || p.data.byteLength === 0)) {
          out.push(p)
          continue
        }
        // `@temporalio/worker` `Worker.handleActivation` line 1257 calls `encodeErrorToFailure`
        // without `SerializationContext` when an activation-level error (e.g. transient KMS
        // `ECONNREFUSED`) occurs. Redact `Failure.encoded_attributes` (`{ message, stackTrace }`)
        // to a zero-PII marker so Temporal retries the WorkflowTask cleanly without crashing the worker.
        if (context === undefined && enc === "json/plain" && p.data && p.data.byteLength > 2) {
          try {
            const parsed = JSON.parse(utf8Decode(p.data)) as unknown
            if (
              typeof parsed === "object" &&
              parsed !== null &&
              !Array.isArray(parsed) &&
              "stackTrace" in parsed &&
              Object.keys(parsed).every((k) => k === "message" || k === "stackTrace")
            ) {
              out.push({
                metadata: {
                  [METADATA_ENCODING_KEY]: utf8Encode("json/plain"),
                },
                data: utf8Encode(
                  JSON.stringify({
                    message: "[redacted temporal worker activation error]",
                    stackTrace: "",
                  }),
                ),
              })
              continue
            }
          } catch {
            // Fall through to fail-closed error below
          }
        }
        throw new Error(
          "temporal codec: missing tenantId / x-openmsp-tenant-id for encrypted Temporal payload",
        )
      }

      const rawInnerProto = temporal.api.common.v1.Payload.encode(p).finish()
      const dek = randomBytes(TEMPORAL_DEK_SIZE)
      try {
        const wrappedDek = await this.kmsClient.wrapDek(tenantId, dek)
        const sealedData = sealPayloadWithDek(dek, rawInnerProto, tenantId, wrappedDek)
        out.push({
          metadata: {
            [METADATA_ENCODING_KEY]: utf8Encode(METADATA_ENCRYPTED_V1),
            [METADATA_TENANT_ID_KEY]: utf8Encode(tenantId),
            [METADATA_WRAPPED_DEK_KEY]: utf8Encode(wrappedDek),
          },
          data: sealedData,
        })
      } finally {
        dek.fill(0)
      }
    }
    return out
  }

  async decode(
    payloads: Payload[],
    context?: SerializationContext,
  ): Promise<Payload[]> {
    if (payloads.length === 0) {
      return payloads
    }
    const ctxTenant =
      extractTenantIdFromSerializationContext(context) ||
      (temporalTenantAsyncStorage.getStore()?.tenantId ?? "").trim()

    const out: Payload[] = []
    for (const p of payloads) {
      const enc = utf8Decode(p.metadata?.[METADATA_ENCODING_KEY])
      if (enc !== METADATA_ENCRYPTED_V1) {
        out.push(p)
        continue
      }
      const tenantId = utf8Decode(p.metadata?.[METADATA_TENANT_ID_KEY]).trim()
      const wrappedDek = utf8Decode(p.metadata?.[METADATA_WRAPPED_DEK_KEY]).trim()
      if (!tenantId || !wrappedDek) {
        throw new Error(
          "temporal codec: encrypted payload missing x-openmsp-tenant-id or x-openmsp-wrapped-dek metadata",
        )
      }
      if (ctxTenant && ctxTenant.toLowerCase() !== tenantId.toLowerCase()) {
        throw new Error(
          `temporal codec: cross-tenant encrypted payload replay blocked (context="${ctxTenant}", payload="${tenantId}")`,
        )
      }
      const dek = await this.kmsClient.unwrapDek(tenantId, wrappedDek)
      try {
        const plainProto = openPayloadWithDek(
          dek,
          p.data ?? new Uint8Array(),
          tenantId,
          wrappedDek,
        )
        const decoded = temporal.api.common.v1.Payload.decode(plainProto)
        out.push({
          metadata: decoded.metadata,
          data: decoded.data,
        })
      } finally {
        dek.fill(0)
      }
    }
    return out
  }
}

