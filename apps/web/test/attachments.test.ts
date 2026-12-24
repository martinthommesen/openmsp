import { Code } from "@connectrpc/connect"
import {
  AttachmentUploadStatus,
  DEMO_IDS,
  VisibilityTier,
  type OpenMspClients,
} from "@openmsp/rpc-contracts"
import { it, expect, vi } from "vitest"
import {
  storageUrl,
  uploadVerifiedWorkItemAttachment,
  validateAttachmentFileBeforeRead,
} from "../src/runtime/attachments"
import { computeBytesSha256Hex } from "../src/runtime/digest"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import {
  type ActivePersona,
  PERSONA_PRESETS,
} from "../src/runtime/openmsp_data"

const bytes = new TextEncoder().encode("printer offline")
const tenantId = DEMO_IDS.tenantFjordBank
const workItemId = DEMO_IDS.workItemFjordBank1042
const id = "sample-attachment"
const upload = {
  tenantId,
  workItemId,
  idempotencyKey: "attempt",
  filename: "report.log",
  bytes,
  contentType: "text/plain",
  visibility: VisibilityTier.TENANT_INTERNAL,
  demo: false,
}
const url = `https://object.test/bucket/tenants/${tenantId}/attachments/${id}?signed=true`
async function receipt() {
  return {
    ...upload,
    id,
    uploadStatus: AttachmentUploadStatus.VERIFIED,
    byteSize: BigInt(bytes.length),
    sha256Digest: await computeBytesSha256Hex(bytes),
  }
}
function runWith(operations: unknown) {
  return <A>(
    _procedure: string,
    send: (clients: OpenMspClients, signal: AbortSignal) => Promise<A>,
    signal: AbortSignal,
  ) => send({ operations } as OpenMspClients, signal)
}

it("rejects invalid file metadata before reserving an upload", () => {
  const log = {
    name: "report.LOG",
    type: "application/octet-stream",
    size: 512,
  }
  expect(validateAttachmentFileBeforeRead(log).normalizedContentType).toBe(
    "text/plain",
  )
  expect(() => validateAttachmentFileBeforeRead(log, 256)).toThrow(/256 B/)
  expect(() =>
    validateAttachmentFileBeforeRead({ ...log, type: "text/html" }),
  ).toThrow(/type/)
  expect(() => validateAttachmentFileBeforeRead({ ...log, size: 0 })).toThrow(
    /empty/,
  )
})

it("keeps credentials and demo links out of requests to storage", async () => {
  for (const link of [
    "https://user:pass@store.example/",
    "http://store.example/",
    "data:,hello",
    "javascript:void(0)",
    "openmsp-offline-s3://file",
  ]) {
    expect(() => storageUrl(link)).toThrow()
  }
  const fetchImpl = vi.fn<typeof fetch>()
  for (const invalid of [
    url.replace(tenantId, "other-tenant"),
    "openmsp-offline-s3://file",
  ]) {
    await expect(
      uploadVerifiedWorkItemAttachment({
        ...upload,
        signal: new AbortController().signal,
        fetchImpl,
        runRpc: runWith({
          createAttachmentUploadUrl: async () => ({
            attachmentId: id,
            presignedPutUrl: invalid,
          }),
        }),
      }),
    ).rejects.toThrow()
  }
  expect(fetchImpl).not.toHaveBeenCalled()
})

it("stops before confirmation when a ticket is closed during the PUT", async () => {
  const controller = new AbortController()
  const confirmAttachmentUpload = vi.fn()
  const fetchImpl = vi.fn<typeof fetch>(async (_url, options) => {
    expect(options).toMatchObject({
      method: "PUT",
      referrerPolicy: "no-referrer",
      credentials: "omit",
      redirect: "error",
    })
    controller.abort()
    expect(options!.signal!.aborted).toBe(true)
    return new Response(null, { status: 204 })
  })
  await expect(
    uploadVerifiedWorkItemAttachment({
      ...upload,
      signal: controller.signal,
      fetchImpl,
      runRpc: runWith({
        createAttachmentUploadUrl: async () => ({
          attachmentId: id,
          presignedPutUrl: url,
        }),
        confirmAttachmentUpload,
      }),
    }),
  ).rejects.toMatchObject({ name: "AbortError" })
  expect(fetchImpl).toHaveBeenCalledOnce()
  expect(confirmAttachmentUpload).not.toHaveBeenCalled()
})

it("only accepts a verified receipt for these exact bytes, ticket and audience on replay", async () => {
  const file = await receipt()
  const fetchImpl = vi.fn<typeof fetch>()
  const retry = (overrides: object) =>
    uploadVerifiedWorkItemAttachment({
      ...upload,
      signal: new AbortController().signal,
      fetchImpl,
      runRpc: runWith({
        createAttachmentUploadUrl: async (args: { idempotencyKey: string }) => {
          expect(args.idempotencyKey).toBe("attempt")
          return {
            attachmentId: id,
            alreadyVerified: { ...file, ...overrides },
          }
        },
      }),
    })
  await expect(retry({})).resolves.toMatchObject({ id })
  for (const patch of [
    { id: "wrong" },
    { tenantId: "other" },
    { workItemId: "another" },
    { visibility: VisibilityTier.PUBLIC_REQUESTER },
    { byteSize: 1n },
    { sha256Digest: "different" },
    { uploadStatus: AttachmentUploadStatus.PENDING_UPLOAD },
  ]) {
    await expect(retry(patch)).rejects.toThrow(/verify/)
  }
  expect(fetchImpl).not.toHaveBeenCalled()
})

it("honors demo ticket visibility and ownership through file retries and removal", async () => {
  let current: ActivePersona = PERSONA_PRESETS.find(
    (p) => p.role === "client_requester",
  )!
  const original = current
  const clients = createDemoFallbackClients({
    getCurrentPersona: () => current,
  })
  const ops = clients.operations
  const ticket = {
    tenantId: original.boundTenantId!,
    workItemId: DEMO_IDS.workItemOsloOrder2018,
  }
  const prepare = {
    ...ticket,
    visibility: VisibilityTier.PUBLIC_REQUESTER,
    idempotencyKey: "upload",
    contentType: upload.contentType,
    filename: upload.filename,
    byteSize: BigInt(bytes.length),
    sha256Digest: await computeBytesSha256Hex(bytes),
  }
  await expect(
    ops.createAttachmentUploadUrl({
      ...prepare,
      visibility: VisibilityTier.MSP_INTERNAL,
    }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
  const { attachmentId } = await ops.createAttachmentUploadUrl(prepare)
  expect((await ops.listAttachments(ticket)).attachments).toEqual([])
  const scope = { tenantId: ticket.tenantId, attachmentId }
  current = { ...original, actorId: DEMO_IDS.actorErik }
  for (const operation of [
    ops.confirmAttachmentUpload,
    ops.deleteAttachment,
    ops.createAttachmentDownloadUrl,
  ]) {
    await expect(operation(scope)).rejects.toMatchObject({
      code: Code.NotFound,
    })
  }
  current = original
  await ops.confirmAttachmentUpload(scope)
  const summary = await ops.listAttachments(ticket)
  expect(summary.uploadVisibilities).toEqual([VisibilityTier.PUBLIC_REQUESTER])
  expect(summary.deletableAttachmentIds).toEqual([attachmentId])
  expect(
    (await ops.createAttachmentUploadUrl(prepare)).alreadyVerified?.id,
  ).toBe(attachmentId)
  await ops.deleteAttachment(scope)
  await expect(ops.createAttachmentUploadUrl(prepare)).rejects.toMatchObject({
    code: Code.NotFound,
  })
})
