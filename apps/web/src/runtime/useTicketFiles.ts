import { Code } from "@connectrpc/connect"
import {
  type Attachment,
  newUuidV7,
  RpcCallError,
  VisibilityTier,
} from "@openmsp/rpc-contracts"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useState } from "react"
import {
  MAX_BROWSER_ATTACHMENT_BYTES,
  type TicketScope,
  type UploadStage,
  storageUrl,
  uploadVerifiedWorkItemAttachment,
  validateAttachmentFileBeforeRead,
  verifiedTicketFile,
} from "./attachments"
import {
  type ActivePersona,
  runWithResilientRpc,
  sessionSignal,
  usingDemoClients,
} from "./openmsp_data"
import { protoTimestampToMs } from "./time"
import { useCommandAttempts } from "./useCommandAttempts"
import { useDeadlineClock } from "./useDeadlineClock"

export interface TicketFilesProps extends TicketScope {
  readonly displayKey: string
  readonly persona: ActivePersona
}

export const ticketFilesKey = ({
  tenantId,
  workItemId,
  persona,
}: TicketFilesProps) =>
  ["attachments", persona.actorId, persona.role, tenantId, workItemId] as const

export const audiences = new Map([
  [VisibilityTier.MSP_INTERNAL, "MSP staff only"],
  [VisibilityTier.TENANT_INTERNAL, "IT, approvers and MSP staff"],
  [VisibilityTier.PUBLIC_REQUESTER, "Everyone with ticket access"],
])

interface Draft {
  readonly file: File
  readonly selection: string
  readonly visibility: VisibilityTier
}

interface FileLink {
  readonly id: string
  readonly url: string
  readonly expires: number
}

function uploadError(err: unknown) {
  if (err instanceof RpcCallError) {
    switch (err.code) {
      case Code.ResourceExhausted:
        return "Too many files are waiting for verification. Try again later."
      case Code.PermissionDenied:
        return "You no longer have permission to attach this file. Refresh the ticket."
      case Code.InvalidArgument:
      case Code.OutOfRange:
        return "The server rejected this file. Check the file type and size."
      case Code.NotFound:
      case Code.FailedPrecondition:
        return "The upload expired or failed verification. Choose the file again or select a different file."
      default:
        return "The server didn’t confirm the file. Retry to check the same upload."
    }
  }
  return err instanceof Error &&
    !(err instanceof TypeError || err instanceof DOMException)
    ? err.message
    : "The upload was interrupted. Check your connection and retry."
}

export function useTicketFiles(props: TicketFilesProps) {
  const { tenantId, workItemId } = props
  const queryKey = ticketFilesKey(props)
  const queryClient = useQueryClient()
  const commands = useCommandAttempts(JSON.stringify(queryKey))
  const demo = usingDemoClients()
  const [draft, setDraft] = useState<Draft>()
  const [stage, setStage] = useState<UploadStage>()
  const [error, setError] = useState("")
  const [notice, setNotice] = useState("")
  const [link, setLink] = useState<FileLink>()
  const now = useDeadlineClock(link ? [link.expires] : [])
  const query = useQuery({
    queryKey,
    gcTime: 0,
    staleTime: 0,
    queryFn: async ({ signal }) => {
      const data = await runWithResilientRpc(
        "OperationsService.ListAttachments",
        (c, rpcSignal) =>
          c.operations.listAttachments(
            { tenantId, workItemId },
            { signal: rpcSignal },
          ),
        signal,
      )
      if (
        !data.attachments.every(
          (a) => verifiedTicketFile(a, props) && audiences.has(a.visibility),
        )
      ) {
        throw new Error("Unexpected file list for this ticket.")
      }
      return data
    },
  })

  const data = query.isError ? undefined : query.data
  const files = data?.attachments ?? []
  const allowed = Array.from(audiences.keys()).filter((t) =>
    data?.uploadVisibilities?.includes(t),
  )
  const limit = Math.min(
    MAX_BROWSER_ATTACHMENT_BYTES,
    Number(data?.maxUploadBytes ?? 0),
  )
  const canUpload = allowed.length > 0 && limit > 0
  const canDelete = (file: Attachment) =>
    !!data?.deletableAttachmentIds?.includes(file.id)
  const linkedFile = link && files.find((file) => file.id === link.id)
  const activeLink = link && linkedFile && link.expires > now ? link : undefined
  const pending = ["upload", "delete", "download"].some(commands.pending)

  const refresh = () => queryClient.invalidateQueries({ queryKey, exact: true })

  function clearMessage() {
    setNotice("")
    setError("")
  }

  function choose(file: File | undefined) {
    clearMessage()
    setDraft(undefined)
    if (!file || !canUpload) return
    try {
      validateAttachmentFileBeforeRead(file, limit)
      setDraft({ file, selection: newUuidV7(), visibility: allowed[0]! })
    } catch (err) {
      setError(uploadError(err))
    }
  }

  function setVisibility(visibility: VisibilityTier) {
    if (draft && allowed.includes(visibility))
      setDraft({ ...draft, visibility })
  }

  async function upload() {
    if (!draft || pending || !canUpload || !allowed.includes(draft.visibility))
      return
    clearMessage()
    const { file, selection, visibility } = draft
    try {
      const uploaded = await commands.run(
        "upload",
        { selection, visibility },
        async ({ idempotencyKey }, attempt) => {
          const signal = AbortSignal.any([attempt, sessionSignal()])
          signal.throwIfAborted()
          validateAttachmentFileBeforeRead(file, limit)
          setStage("Reading file")
          const bytes = new Uint8Array(await file.arrayBuffer())
          signal.throwIfAborted()
          return uploadVerifiedWorkItemAttachment({
            tenantId,
            workItemId,
            idempotencyKey,
            visibility,
            filename: file.name,
            contentType: file.type,
            bytes,
            signal,
            demo,
            runRpc: runWithResilientRpc,
            onStage: setStage,
          })
        },
      )
      if (!uploaded) return
      setStage(undefined)
      setDraft(undefined)
      setNotice(demo ? "Sample file added." : "File verified and attached.")
      await refresh()
    } catch (err) {
      setStage(undefined)
      setError(uploadError(err))
      await refresh()
    }
  }

  function stopUpload() {
    commands.cancel("upload")
    setStage(undefined)
    setNotice("Upload stopped. Retry to resume or discard this file.")
  }

  async function prepareDownload(file: Attachment) {
    if (demo || pending) return
    clearMessage()
    setLink(undefined)
    try {
      const result = await commands.run(
        "download",
        { download: file.id },
        (_, signal) =>
          runWithResilientRpc(
            "OperationsService.CreateAttachmentDownloadUrl",
            (c, rpcSignal) =>
              c.operations.createAttachmentDownloadUrl(
                { tenantId, attachmentId: file.id },
                { signal: rpcSignal },
              ),
            signal,
          ),
      )
      if (!result) return
      const expires = protoTimestampToMs(result.expiresAt)
      if (
        !verifiedTicketFile(result.attachment, props) ||
        result.attachment.id !== file.id ||
        result.attachment.sha256Digest !== file.sha256Digest ||
        !expires ||
        expires <= Date.now()
      ) {
        throw new Error("Invalid download receipt")
      }
      setLink({ id: file.id, url: storageUrl(result.presignedGetUrl), expires })
    } catch {
      setError(
        "Couldn’t prepare this download. Refresh the ticket’s files and try again.",
      )
      await refresh()
    }
  }

  async function remove(file: Attachment) {
    if (!canDelete(file) || pending) return
    clearMessage()
    if (link?.id === file.id) setLink(undefined)
    try {
      const result = await commands.run(
        "delete",
        { remove: file.id },
        (_, signal) =>
          runWithResilientRpc(
            "OperationsService.DeleteAttachment",
            (c, rpcSignal) =>
              c.operations.deleteAttachment(
                { tenantId, attachmentId: file.id },
                { signal: rpcSignal },
              ),
            signal,
          ),
      )
      if (!result) return
      setNotice(
        result.cleanupPending
          ? "File removed from this ticket. Storage cleanup will retry."
          : "File deleted.",
      )
    } catch {
      setError(
        "Couldn’t confirm deletion. Check the refreshed file list before retrying.",
      )
    }
    await refresh()
  }

  return {
    query,
    files,
    demo,
    canUpload,
    canDelete,
    limit,
    allowed,
    pending,
    error,
    notice:
      notice ||
      (linkedFile
        ? activeLink
          ? "Download ready."
          : "Download link expired. Select Download to get a new link."
        : ""),
    draft,
    stage,
    choose,
    setVisibility,
    upload,
    stopUpload,
    activeLink,
    prepareDownload,
    remove,
    clearMessage,
  }
}
