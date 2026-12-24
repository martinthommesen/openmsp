import {
  type Attachment,
  AttachmentUploadStatus,
  DEMO_IDS,
  newUuidV7,
  type OperationsService,
  VisibilityTier,
} from "@openmsp/rpc-contracts"
import { timestampNow } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import { MAX_BROWSER_ATTACHMENT_BYTES, verifiedTicketFile } from "./attachments"
import type { DemoCommand } from "./demo_commands"
import type { ActivePersona } from "./openmsp_data"
import { isMspRole, isWorkspaceEligibleRole } from "./persona"

export function demoAttachments(
  persona: () => ActivePersona,
  ticket: (tenantId: string, id: string) => { id: string; tenantId: string },
  command: DemoCommand,
  erased: (tenantId: string, subjectId: string) => boolean,
) {
  const localAttachments = new Map<string, Attachment>([
    [
      "23a9df4b-1b4c-5f0d-8e1a-100000000801",
      {
        $typeName: "openmsp.v1.Attachment",
        id: "23a9df4b-1b4c-5f0d-8e1a-100000000801",
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        visibility: VisibilityTier.TENANT_INTERNAL,
        uploadStatus: AttachmentUploadStatus.VERIFIED,
        filename: "cnpg-pg-stat-activity.txt",
        contentType: "text/plain",
        byteSize: 4128n,
        sha256Digest:
          "4f91a2c3b4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f",
        uploadedByPseudonymId: DEMO_IDS.actorAstrid,
      },
    ],
  ])

  function audiences() {
    const { role } = persona()
    const tiers = [VisibilityTier.PUBLIC_REQUESTER]
    if (role !== "client_requester") tiers.push(VisibilityTier.TENANT_INTERNAL)
    if (isMspRole(role)) tiers.push(VisibilityTier.MSP_INTERNAL)
    return tiers
  }
  function canDelete(file: Attachment) {
    const { actorId, role } = persona()
    return (
      file.uploadedByPseudonymId === actorId || isWorkspaceEligibleRole(role)
    )
  }
  function accessibleFile(tenantId: string, id: string) {
    const file = localAttachments.get(id)
    if (
      !file ||
      file.tenantId !== tenantId ||
      erased(tenantId, file.uploadedByPseudonymId) ||
      !audiences().includes(file.visibility)
    )
      throw new ConnectError("File not found", Code.NotFound)
    ticket(tenantId, file.workItemId)
    return file
  }

  return {
    listAttachments: (req) => {
      const item = ticket(req.tenantId, req.workItemId)
      const uploadVisibilities = audiences()
      const attachments = Array.from(localAttachments.values()).filter(
        (file) =>
          !erased(item.tenantId, file.uploadedByPseudonymId) &&
          verifiedTicketFile(file, {
            tenantId: item.tenantId,
            workItemId: item.id,
          }) && uploadVisibilities.includes(file.visibility),
      )
      return {
        attachments,
        uploadVisibilities,
        maxUploadBytes: BigInt(MAX_BROWSER_ATTACHMENT_BYTES),
        deletableAttachmentIds: attachments
          .filter(canDelete)
          .map((file) => file.id),
      }
    },
    createAttachmentUploadUrl: (req) => {
      const item = ticket(req.tenantId, req.workItemId)
      if (erased(item.tenantId, persona().actorId))
        throw new ConnectError("Profile erased", Code.FailedPrecondition)
      if (!audiences().includes(req.visibility))
        throw new ConnectError("Invalid file audience", Code.PermissionDenied)
      if (
        req.byteSize < 1n ||
        req.byteSize > BigInt(MAX_BROWSER_ATTACHMENT_BYTES) ||
        !/^[a-f0-9]{64}$/.test(req.sha256Digest)
      )
        throw new ConnectError(
          "Invalid file size or digest",
          Code.InvalidArgument,
        )
      const attachmentId = command(req, () => {
        const id = newUuidV7()
        localAttachments.set(id, {
          $typeName: "openmsp.v1.Attachment",
          id,
          tenantId: item.tenantId,
          workItemId: item.id,
          visibility: req.visibility,
          uploadStatus: AttachmentUploadStatus.PENDING_UPLOAD,
          filename: req.filename,
          contentType: req.contentType,
          byteSize: req.byteSize,
          sha256Digest: req.sha256Digest,
          uploadedByPseudonymId: persona().actorId,
          createdAt: timestampNow(),
        })
        return id
      })
      const file = accessibleFile(item.tenantId, attachmentId)
      if (file.uploadStatus === AttachmentUploadStatus.VERIFIED)
        return { attachmentId, alreadyVerified: file }
      return {
        attachmentId,
        presignedPutUrl: `openmsp-offline-s3://openmsp-attachments/${attachmentId}`,
      }
    },
    confirmAttachmentUpload: (req) => {
      const file = accessibleFile(req.tenantId, req.attachmentId)
      if (
        persona().actorId !== file.uploadedByPseudonymId &&
        !isMspRole(persona().role)
      )
        throw new ConnectError(
          "Only the uploader or an MSP operator can confirm a file",
          Code.PermissionDenied,
        )
      const attachment = {
        ...file,
        uploadStatus: AttachmentUploadStatus.VERIFIED,
      }
      localAttachments.set(file.id, attachment)
      return { attachment }
    },
    createAttachmentDownloadUrl: (req) => {
      accessibleFile(req.tenantId, req.attachmentId)
      throw new ConnectError(
        "Demo files contain metadata only",
        Code.FailedPrecondition,
      )
    },
    deleteAttachment: (req) => {
      const file = accessibleFile(req.tenantId, req.attachmentId)
      if (!canDelete(file))
        throw new ConnectError(
          "You cannot delete this file",
          Code.PermissionDenied,
        )
      localAttachments.delete(file.id)
      return { cleanupPending: false }
    },
  } satisfies Partial<ServiceImpl<typeof OperationsService>>
}
