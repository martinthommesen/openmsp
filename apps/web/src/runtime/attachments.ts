import formats from "../../../../schemas/attachments/formats.json"
import {
  type Attachment,
  AttachmentUploadStatus,
  type OpenMspClients,
  type VisibilityTier,
} from "@openmsp/rpc-contracts"
import { computeBytesSha256Hex } from "./digest"

export const MAX_BROWSER_ATTACHMENT_BYTES = 25 * 1024 * 1024

// Browser MIME guesses vary by OS, particularly for logs and archives.
// Send a stable type with the signed request. Storage checks the bytes.
const fileTypes = new Map(
  formats.flatMap((format) =>
    format.extensions.map((ext) => [ext, format] as const),
  ),
)

export const attachmentAccept = Array.from(fileTypes.keys()).join(",")

export const formatAttachmentByteSize = (bytes: bigint | number): string => {
  const n = Number(bytes)
  if (n < 1024) return `${n} B`
  const scale = n < 1024 * 1024 ? 1024 : 1024 * 1024
  return `${Number((n / scale).toFixed(2))} ${scale === 1024 ? "KiB" : "MiB"}`
}

export function validateAttachmentFileBeforeRead(
  file: Pick<File, "name" | "size" | "type">,
  maxBytes = MAX_BROWSER_ATTACHMENT_BYTES,
) {
  if (!Number.isSafeInteger(file.size) || file.size <= 0) {
    throw new Error("Choose a file that isn’t empty.")
  }
  const limit = Math.min(maxBytes, MAX_BROWSER_ATTACHMENT_BYTES)
  if (file.size > limit) {
    throw new Error(
      `Choose a file of ${formatAttachmentByteSize(limit)} or less.`,
    )
  }
  const name = file.name.trim().toLowerCase()
  const dot = name.lastIndexOf(".")
  const format = dot > 0 && fileTypes.get(name.slice(dot))
  if (!format) {
    throw new Error(
      `Unsupported attachment extension. Choose one of ${attachmentAccept.replaceAll(",", ", ")}.`,
    )
  }
  const type = file.type.split(";", 1)[0]!.trim().toLowerCase()
  if (
    type &&
    type !== "application/octet-stream" &&
    format.type !== type &&
    !format.aliases?.includes(type)
  ) {
    throw new Error(
      "The file type doesn’t match its extension. Choose a different file.",
    )
  }
  return { normalizedContentType: format.type }
}

export function storageUrl(raw: string) {
  const url = URL.canParse(raw) ? new URL(raw) : null
  const local =
    url?.protocol === "http:" &&
    ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) &&
    globalThis.location?.protocol !== "https:"
  if (
    !url ||
    url.username ||
    url.password ||
    url.hash ||
    (!local && url.protocol !== "https:")
  ) {
    throw new Error(
      "The storage link is invalid. Refresh the ticket and try again.",
    )
  }
  return url.href
}

export interface TicketScope {
  readonly tenantId: string
  readonly workItemId: string
}

export function verifiedTicketFile(
  a: Attachment | undefined,
  scope: TicketScope,
): a is Attachment {
  return (
    !!a?.id &&
    a.tenantId === scope.tenantId &&
    a.workItemId === scope.workItemId &&
    a.uploadStatus === AttachmentUploadStatus.VERIFIED
  )
}

export type UploadStage =
  "Reading file" | "Preparing upload" | "Uploading file" | "Verifying file"

interface UploadParams extends TicketScope {
  readonly idempotencyKey: string
  readonly filename: string
  readonly contentType: string
  readonly bytes: Uint8Array
  readonly visibility: VisibilityTier
  readonly signal: AbortSignal
  readonly demo: boolean
  readonly runRpc: <A>(
    procedure: string,
    fn: (clients: OpenMspClients, signal: AbortSignal) => Promise<A>,
    signal: AbortSignal,
  ) => Promise<A>
  readonly onStage?: (stage: UploadStage) => void
  readonly fetchImpl?: typeof fetch
}

export async function uploadVerifiedWorkItemAttachment(
  params: UploadParams,
): Promise<Attachment> {
  const {
    tenantId,
    workItemId,
    visibility,
    filename,
    bytes,
    idempotencyKey,
    signal,
    runRpc,
  } = params
  signal.throwIfAborted()
  const { normalizedContentType: contentType } =
    validateAttachmentFileBeforeRead({
      name: filename,
      size: bytes.byteLength,
      type: params.contentType,
    })
  const sha256Digest = await computeBytesSha256Hex(bytes)
  signal.throwIfAborted()
  const byteSize = BigInt(bytes.byteLength)
  params.onStage?.("Preparing upload")
  const grant = await runRpc(
    "OperationsService.CreateAttachmentUploadUrl",
    (c, rpcSignal) =>
      c.operations.createAttachmentUploadUrl(
        {
          tenantId,
          workItemId,
          idempotencyKey,
          filename,
          visibility,
          contentType,
          sha256Digest,
          byteSize,
        },
        { signal: rpcSignal },
      ),
    signal,
  )
  signal.throwIfAborted()
  const { attachmentId, presignedPutUrl } = grant
  if (!attachmentId)
    throw new Error("The server did not reserve the file. Try again.")
  let file = grant.alreadyVerified
  if (!file) {
    if (params.demo) {
      if (!presignedPutUrl.startsWith("openmsp-offline-s3://"))
        throw new Error("Invalid demo upload.")
    } else {
      const url = storageUrl(presignedPutUrl)
      if (
        !new URL(url).pathname.endsWith(
          `/tenants/${encodeURIComponent(tenantId)}/attachments/${encodeURIComponent(attachmentId)}`,
        )
      ) {
        throw new Error(
          "The upload link belongs to another file. Refresh the ticket.",
        )
      }
      params.onStage?.("Uploading file")
      const result = await (params.fetchImpl ?? globalThis.fetch)(url, {
        method: "PUT",
        credentials: "omit",
        referrerPolicy: "no-referrer",
        redirect: "error",
        headers: {
          "Content-Type": contentType,
          "X-Amz-Content-Sha256": sha256Digest,
        },
        body: bytes as BodyInit,
        signal: AbortSignal.any([signal, AbortSignal.timeout(120_000)]),
      })
      if (!result.ok)
        throw new Error("Storage could not accept this file. Retry the upload.")
    }
    signal.throwIfAborted()
    params.onStage?.("Verifying file")
    const confirmed = await runRpc(
      "OperationsService.ConfirmAttachmentUpload",
      (c, rpcSignal) =>
        c.operations.confirmAttachmentUpload(
          { tenantId, attachmentId },
          { signal: rpcSignal },
        ),
      signal,
    )
    signal.throwIfAborted()
    file = confirmed.attachment
  }
  if (
    !verifiedTicketFile(file, params) ||
    file.id !== attachmentId ||
    file.sha256Digest !== sha256Digest ||
    file.byteSize !== byteSize ||
    file.visibility !== visibility
  ) {
    throw new Error(
      "Could not verify this upload. Refresh the ticket’s files before retrying.",
    )
  }
  return file
}
