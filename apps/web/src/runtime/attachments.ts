import {
  type Attachment,
  type OpenMspClients,
  VisibilityTier,
} from "@openmsp/rpc-contracts"

export const MAX_BROWSER_ATTACHMENT_BYTES = 25 * 1024 * 1024 // 25 MiB

export const ALLOWED_ATTACHMENT_CONTENT_TYPES: ReadonlyArray<string> = [
  "application/pdf",
  "image/png",
  "image/jpeg",
  "image/webp",
  "text/plain",
  "application/json",
  "application/yaml",
  "text/yaml",
  "text/csv",
  "application/zip",
  "application/gzip",
  "application/x-gzip",
]

export const ALLOWED_ATTACHMENT_EXTENSIONS: ReadonlyArray<string> = [
  ".pdf",
  ".png",
  ".jpg",
  ".jpeg",
  ".webp",
  ".zip",
  ".gz",
  ".tgz",
  ".json",
  ".yaml",
  ".yml",
  ".csv",
  ".txt",
  ".log",
]

const EXTENSION_DEFAULT_CONTENT_TYPE: Readonly<Record<string, string>> = {
  ".pdf": "application/pdf",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".zip": "application/zip",
  ".gz": "application/gzip",
  ".tgz": "application/gzip",
  ".json": "application/json",
  ".yaml": "application/yaml",
  ".yml": "application/yaml",
  ".csv": "text/csv",
  ".txt": "text/plain",
  ".log": "text/plain",
}

const DISALLOWED_EXECUTABLE_MIME_TYPES = new Set<string>([
  "image/svg+xml",
  "text/html",
  "application/xhtml+xml",
  "text/xml",
  "application/xml",
  "text/javascript",
  "application/javascript",
  "application/x-javascript",
])

export const extractAttachmentExtension = (filename: string): string => {
  const trimmed = filename.trim().toLowerCase()
  const dot = trimmed.lastIndexOf(".")
  if (dot <= 0 || dot === trimmed.length - 1) {
    return ""
  }
  return trimmed.slice(dot)
}

/**
 * Validates file size, extension allowlist, and MIME safety BEFORE calling `file.arrayBuffer()`
 * so oversized or executable files fail fast without allocating huge browser heap buffers.
 */
export const validateAttachmentFileBeforeRead = (
  file: {
    readonly name: string
    readonly size: number
    readonly type: string
  },
  maxBytes = MAX_BROWSER_ATTACHMENT_BYTES,
): { readonly normalizedContentType: string } => {
  if (file.size <= 0) {
    throw new Error("Attachment file cannot be empty.")
  }
  if (file.size > maxBytes) {
    throw new Error("Attachment exceeds the 25 MiB maximum file size.")
  }
  const ext = extractAttachmentExtension(file.name)
  if (!ext || !ALLOWED_ATTACHMENT_EXTENSIONS.includes(ext)) {
    throw new Error(
      `Unsupported attachment extension (${ext || "none"}). Allowed: ${ALLOWED_ATTACHMENT_EXTENSIONS.join(", ")}.`,
    )
  }
  const rawType = file.type.trim().toLowerCase().split(";")[0]!.trim()
  if (DISALLOWED_EXECUTABLE_MIME_TYPES.has(rawType)) {
    throw new Error(
      `Disallowed executable markup MIME type (${rawType}); use PNG, WebP, PDF, archives, or plain text logs.`,
    )
  }
  const normalizedContentType =
    rawType && rawType !== "application/octet-stream"
      ? rawType
      : (EXTENSION_DEFAULT_CONTENT_TYPE[ext] ?? "application/octet-stream")
  return { normalizedContentType }
}

export const isSafeAttachmentDownloadUrl = (rawUrl: string): boolean => {
  const trimmed = rawUrl.trim()
  if (trimmed === "") return false
  if (trimmed.startsWith("openmsp-offline-s3://")) return true
  try {
    const u = new URL(trimmed)
    return u.protocol === "https:" || u.protocol === "http:"
  } catch {
    return false
  }
}

export const computeBytesSha256Hex = async (
  bytes: Uint8Array,
): Promise<string> => {
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    bytes as BufferSource,
  )
  const arr = new Uint8Array(digest)
  let hex = ""
  for (let i = 0; i < arr.byteLength; i++) {
    hex += arr[i]!.toString(16).padStart(2, "0")
  }
  return hex
}

export const formatAttachmentByteSize = (bytes: bigint | number): string => {
  const n = typeof bytes === "bigint" ? Number(bytes) : bytes
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`
}

export interface UploadVerifiedAttachmentParams {
  readonly tenantId: string
  readonly workItemId: string
  readonly filename: string
  readonly contentType: string
  readonly bytes: Uint8Array
  readonly visibility: VisibilityTier
  readonly runRpc: <A>(
    procedure: string,
    fn: (clients: OpenMspClients, signal: AbortSignal) => Promise<A>,
  ) => Promise<A>
  readonly onProgressPercent?: (pct: number) => void
  readonly fetchImpl?: typeof fetch
}

/**
 * Executes OpenMSP's 2-Phase Verified S3 SigV4 Attachment Upload:
 *   1. Validates extension, size (<= 25 MiB), and MIME allowlist,
 *   2. Computes WebCrypto SHA-256 over the raw attachment bytes,
 *   3. Requests a SigV4-pinned presigned `PUT` URL from `OperationsService.CreateAttachmentUploadUrl`,
 *   4. Uploads bytes directly to S3 / SeaweedFS with pinned `Content-Type` and `X-Amz-Content-Sha256`,
 *   5. Calls `OperationsService.ConfirmAttachmentUpload` so the Control Plane streams
 *      and verifies magic-byte MIME safety + SHA-256 digest before marking `verified`.
 */
export const uploadVerifiedWorkItemAttachment = async (
  params: UploadVerifiedAttachmentParams,
): Promise<Attachment> => {
  const { normalizedContentType } = validateAttachmentFileBeforeRead({
    name: params.filename,
    size: params.bytes.byteLength,
    type: params.contentType,
  })

  params.onProgressPercent?.(10)
  const sha256Digest = await computeBytesSha256Hex(params.bytes)
  params.onProgressPercent?.(25)

  const initRes = await params.runRpc(
    "OperationsService.CreateAttachmentUploadUrl",
    (c, signal) =>
      c.operations.createAttachmentUploadUrl(
        {
          tenantId: params.tenantId,
          workItemId: params.workItemId,
          visibility: params.visibility,
          filename: params.filename,
          contentType: normalizedContentType,
          byteSize: BigInt(params.bytes.byteLength),
          sha256Digest,
        },
        { signal },
      ),
  )

  params.onProgressPercent?.(45)

  // Offline embedded fallback uses `openmsp-offline-s3://` synthetic URIs
  if (!initRes.presignedPutUrl.startsWith("openmsp-offline-s3://")) {
    const fetchFn = params.fetchImpl ?? globalThis.fetch
    const putRes = await fetchFn(initRes.presignedPutUrl, {
      method: "PUT",
      headers: {
        "Content-Type": normalizedContentType,
        "X-Amz-Content-Sha256": sha256Digest,
      },
      body: params.bytes as BodyInit,
    })
    if (!putRes.ok) {
      throw new Error(`Direct S3 PUT failed with HTTP ${putRes.status}`)
    }
  }

  params.onProgressPercent?.(80)

  const confirmed = await params.runRpc(
    "OperationsService.ConfirmAttachmentUpload",
    (c, signal) =>
      c.operations.confirmAttachmentUpload(
        {
          tenantId: params.tenantId,
          attachmentId: initRes.attachmentId,
        },
        { signal },
      ),
  )
  params.onProgressPercent?.(100)

  if (!confirmed.attachment) {
    throw new Error("Attachment verification did not return a verified record.")
  }
  return confirmed.attachment
}
