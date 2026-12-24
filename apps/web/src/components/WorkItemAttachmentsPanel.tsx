import { type Attachment, VisibilityTier } from "@openmsp/rpc-contracts"
import { Button, InlineAlert, ProgressBar, StatusBadge } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import React, { useEffect, useId, useRef, useState } from "react"

import {
  type ActivePersona,
  formatAttachmentByteSize,
  isSafeAttachmentDownloadUrl,
  runWithResilientRpc,
  uploadVerifiedWorkItemAttachment,
  validateAttachmentFileBeforeRead,
} from "../runtime/openmsp_data"

const styles = stylex.create({
  box: {
    display: "flex",
    flexDirection: "column",
    gap: "0.5rem",
    paddingTop: "0.5rem",
    borderTopWidth: "1px",
    borderTopStyle: "solid",
    borderTopColor: tokens.borderDefault,
  },
  headerRow: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  title: {
    margin: 0,
    fontSize: "0.78125rem",
    fontWeight: 650,
  },
  uploadRow: {
    display: "flex",
    alignItems: "flex-end",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  fieldLabel: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
    flex: "1 1 11rem",
  },
  fileInput: {
    fontSize: "0.75rem",
    color: tokens.textPrimary,
  },
  select: {
    minHeight: "1.875rem",
    paddingBlock: "0.1875rem",
    paddingInline: "0.5rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgSurface,
    color: tokens.textPrimary,
    fontFamily: tokens.fontSans,
    fontSize: "0.75rem",
  },
  downloadBanner: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.625rem",
    flexWrap: "wrap",
    padding: "0.5rem 0.75rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.healthyBorder,
    backgroundColor: tokens.healthyBg,
    color: tokens.healthyText,
    fontSize: "0.78125rem",
  },
  downloadLink: {
    display: "inline-flex",
    alignItems: "center",
    minHeight: "1.75rem",
    paddingInline: "0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.accent,
    backgroundColor: tokens.accent,
    color: tokens.accentFg,
    textDecoration: "none",
    fontSize: "0.75rem",
    fontWeight: 600,
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineOffset: "2px",
      outlineColor: tokens.focusRing,
    },
  },
  list: {
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
  },
  itemRow: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    flexWrap: "wrap",
    padding: "0.4375rem 0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
    fontSize: "0.75rem",
  },
  meta: {
    fontFamily: tokens.fontMono,
    fontSize: "0.6875rem",
    color: tokens.textSecondary,
  },
  actions: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.375rem",
  },
})

const canPersonaDeleteAttachment = (
  persona: ActivePersona,
  att: Attachment,
): boolean => {
  if (persona.role === "msp_operator") {
    return true
  }
  if (att.visibility === VisibilityTier.MSP_INTERNAL) {
    return false
  }
  if (persona.role === "client_admin" || persona.role === "client_it_staff") {
    return true
  }
  return (
    att.uploadedByPseudonymId !== "" &&
    att.uploadedByPseudonymId === persona.actorId
  )
}

interface ScopedDownloadLink {
  readonly scopeKey: string
  readonly attachmentId: string
  readonly filename: string
  readonly url: string
}

export function WorkItemAttachmentsPanel(props: {
  readonly tenantId: string
  readonly workItemId: string
  readonly persona: ActivePersona
  readonly onStatusMessage?: (msg: string) => void
}) {
  const queryClient = useQueryClient()
  const fileInputId = useId()
  const visSelectId = useId()

  // W07: Scope download links, errors, and upload state strictly by (actorId, tenantId, workItemId)
  const scopeKey = `${props.persona.actorId}|${props.tenantId}|${props.workItemId}`
  const scopeKeyRef = useRef(scopeKey)
  scopeKeyRef.current = scopeKey

  const [visibility, setVisibility] = useState<VisibilityTier>(
    props.persona.role === "client_requester"
      ? VisibilityTier.PUBLIC_REQUESTER
      : VisibilityTier.TENANT_INTERNAL,
  )
  const [uploadPctByScope, setUploadPctByScope] = useState<
    Record<string, number | null>
  >({})
  const [errorByScope, setErrorByScope] = useState<
    Record<string, string | null>
  >({})
  const [downloadByScope, setDownloadByScope] = useState<
    Record<string, ScopedDownloadLink | null>
  >({})

  useEffect(() => {
    if (props.persona.role === "client_requester") {
      setVisibility(VisibilityTier.PUBLIC_REQUESTER)
    } else if (
      props.persona.role !== "msp_operator" &&
      visibility === VisibilityTier.MSP_INTERNAL
    ) {
      setVisibility(VisibilityTier.TENANT_INTERNAL)
    }
  }, [props.persona.role, visibility])

  const uploadPct = uploadPctByScope[scopeKey] ?? null
  const errorMsg = errorByScope[scopeKey] ?? null
  const scopedDownload = downloadByScope[scopeKey] ?? null
  const downloadHref =
    scopedDownload && scopedDownload.scopeKey === scopeKey
      ? scopedDownload
      : null

  const attachmentsQuery = useQuery({
    queryKey: [
      "attachments",
      props.persona.actorId,
      props.persona.role,
      props.tenantId,
      props.workItemId,
    ],
    enabled: Boolean(props.tenantId) && Boolean(props.workItemId),
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "OperationsService.ListAttachments",
        (c, rpcSignal) =>
          c.operations.listAttachments(
            {
              tenantId: props.tenantId,
              workItemId: props.workItemId,
            },
            { signal: rpcSignal },
          ),
        { signal },
      ),
  })

  const attachments = attachmentsQuery.data?.attachments ?? []

  const setScopeError = (targetScope: string, msg: string | null) => {
    setErrorByScope((prev) => ({ ...prev, [targetScope]: msg }))
  }

  const handleFileSelected = async (
    e: React.ChangeEvent<HTMLInputElement>,
  ) => {
    const file = e.target.files?.[0]
    e.target.value = ""
    if (!file) return

    const capturedScope = scopeKey
    const capturedTenantId = props.tenantId
    const capturedWorkItemId = props.workItemId
    const capturedVisibility =
      props.persona.role === "client_requester"
        ? VisibilityTier.PUBLIC_REQUESTER
        : visibility

    setScopeError(capturedScope, null)
    setDownloadByScope((prev) => ({ ...prev, [capturedScope]: null }))

    try {
      // Validate file size (<= 25 MiB), extension allowlist, and MIME BEFORE reading bytes into heap
      const { normalizedContentType } = validateAttachmentFileBeforeRead(file)
      setUploadPctByScope((prev) => ({ ...prev, [capturedScope]: 5 }))
      const buf = await file.arrayBuffer()
      const verified = await uploadVerifiedWorkItemAttachment({
        tenantId: capturedTenantId,
        workItemId: capturedWorkItemId,
        filename: file.name,
        contentType: normalizedContentType,
        bytes: new Uint8Array(buf),
        visibility: capturedVisibility,
        runRpc: runWithResilientRpc,
        onProgressPercent: (pct) =>
          setUploadPctByScope((prev) => ({ ...prev, [capturedScope]: pct })),
      })
      if (scopeKeyRef.current === capturedScope) {
        props.onStatusMessage?.(
          `Verified S3 attachment ${verified.filename} (SHA-256 ${verified.sha256Digest.slice(0, 12)})`,
        )
      }
      await queryClient.invalidateQueries({
        queryKey: [
          "attachments",
          props.persona.actorId,
          props.persona.role,
          capturedTenantId,
          capturedWorkItemId,
        ],
      })
    } catch (err) {
      setScopeError(
        capturedScope,
        err instanceof Error
          ? err.message
          : "Verified attachment upload failed.",
      )
    } finally {
      setUploadPctByScope((prev) => ({ ...prev, [capturedScope]: null }))
    }
  }

  const handleDownload = async (attachmentId: string, filename: string) => {
    const capturedScope = scopeKey
    const capturedTenantId = props.tenantId
    setScopeError(capturedScope, null)
    try {
      const res = await runWithResilientRpc(
        "OperationsService.CreateAttachmentDownloadUrl",
        (c, signal) =>
          c.operations.createAttachmentDownloadUrl(
            {
              tenantId: capturedTenantId,
              attachmentId,
            },
            { signal },
          ),
      )
      if (!isSafeAttachmentDownloadUrl(res.presignedGetUrl)) {
        throw new Error("Received unsafe attachment download URL scheme.")
      }
      // W07: Discard late response if user switched items, tenants, or personas while in flight
      if (scopeKeyRef.current !== capturedScope) {
        return
      }
      setDownloadByScope((prev) => ({
        ...prev,
        [capturedScope]: {
          scopeKey: capturedScope,
          attachmentId,
          filename,
          url: res.presignedGetUrl,
        },
      }))
      props.onStatusMessage?.(`Generated download link for ${filename}`)
    } catch (err) {
      if (scopeKeyRef.current !== capturedScope) {
        return
      }
      setScopeError(
        capturedScope,
        err instanceof Error ? err.message : "Download link request failed.",
      )
    }
  }

  const handleDelete = async (attachmentId: string, filename: string) => {
    const capturedScope = scopeKey
    const capturedTenantId = props.tenantId
    const capturedWorkItemId = props.workItemId
    setScopeError(capturedScope, null)
    try {
      await runWithResilientRpc(
        "OperationsService.DeleteAttachment",
        (c, signal) =>
          c.operations.deleteAttachment(
            {
              tenantId: capturedTenantId,
              attachmentId,
            },
            { signal },
          ),
      )
      setDownloadByScope((prev) =>
        prev[capturedScope]?.attachmentId === attachmentId
          ? { ...prev, [capturedScope]: null }
          : prev,
      )
      if (scopeKeyRef.current === capturedScope) {
        props.onStatusMessage?.(`Deleted attachment ${filename}`)
      }
      await queryClient.invalidateQueries({
        queryKey: [
          "attachments",
          props.persona.actorId,
          props.persona.role,
          capturedTenantId,
          capturedWorkItemId,
        ],
      })
    } catch (err) {
      if (scopeKeyRef.current !== capturedScope) {
        return
      }
      setScopeError(
        capturedScope,
        err instanceof Error ? err.message : "Delete attachment failed.",
      )
    }
  }

  const safeHttpDownloadUrl =
    downloadHref &&
    (downloadHref.url.startsWith("https://") ||
      downloadHref.url.startsWith("http://"))
      ? downloadHref.url
      : null

  return (
    <div {...stylex.props(styles.box)}>
      <div {...stylex.props(styles.headerRow)}>
        <h4 {...stylex.props(styles.title)}>
          Verified Attachments (
          {attachmentsQuery.isPending ? "..." : attachments.length})
        </h4>
        <StatusBadge tone="neutral">SHA-256 + MIME Verified</StatusBadge>
      </div>

      {attachmentsQuery.isError ? (
        <InlineAlert
          tone="error"
          message={
            attachmentsQuery.error instanceof Error
              ? attachmentsQuery.error.message
              : "Failed to load work item attachments."
          }
        />
      ) : null}

      {errorMsg ? (
        <InlineAlert
          tone="error"
          message={errorMsg}
          onDismiss={() => setScopeError(scopeKey, null)}
        />
      ) : null}

      {uploadPct !== null ? (
        <ProgressBar label="Uploading & verifying SHA-256" value={uploadPct} />
      ) : null}

      {downloadHref ? (
        <div role="status" {...stylex.props(styles.downloadBanner)}>
          <span>
            Signed attachment download ready: {downloadHref.filename}
          </span>
          <div {...stylex.props(styles.actions)}>
            {safeHttpDownloadUrl ? (
              <a
                href={safeHttpDownloadUrl}
                download={downloadHref.filename}
                target="_blank"
                rel="noopener noreferrer"
                {...stylex.props(styles.downloadLink)}
              >
                Save {downloadHref.filename}
              </a>
            ) : (
              <StatusBadge tone="healthy">Offline Verified Preview</StatusBadge>
            )}
            <Button
              compact
              variant="secondary"
              onClick={() =>
                setDownloadByScope((prev) => ({ ...prev, [scopeKey]: null }))
              }
            >
              Dismiss
            </Button>
          </div>
        </div>
      ) : null}

      <div {...stylex.props(styles.uploadRow)}>
        <label htmlFor={fileInputId} {...stylex.props(styles.fieldLabel)}>
          <span>Attach diagnostic log, PDF, or screenshot</span>
          <input
            id={fileInputId}
            type="file"
            accept=".pdf,.png,.jpg,.jpeg,.webp,.txt,.log,.json,.yaml,.yml,.csv,.zip,.gz,.tgz"
            onChange={(e) => void handleFileSelected(e)}
            {...stylex.props(styles.fileInput)}
          />
        </label>

        {props.persona.role !== "client_requester" ? (
          <label htmlFor={visSelectId} {...stylex.props(styles.fieldLabel)}>
            <span>Attachment Visibility</span>
            <select
              id={visSelectId}
              value={visibility}
              onChange={(e) =>
                setVisibility(Number(e.target.value) as VisibilityTier)
              }
              {...stylex.props(styles.select)}
            >
              {props.persona.role === "msp_operator" ? (
                <option value={VisibilityTier.MSP_INTERNAL}>
                  MSP Internal Only
                </option>
              ) : null}
              <option value={VisibilityTier.TENANT_INTERNAL}>
                Tenant IT Staff
              </option>
              <option value={VisibilityTier.PUBLIC_REQUESTER}>
                Public Requester
              </option>
            </select>
          </label>
        ) : null}
      </div>

      {attachments.length > 0 ? (
        <div {...stylex.props(styles.list)}>
          {attachments.map((att) => (
            <div key={att.id} {...stylex.props(styles.itemRow)}>
              <div>
                <strong>{att.filename}</strong>
                <div {...stylex.props(styles.meta)}>
                  {formatAttachmentByteSize(att.byteSize)} | SHA-256{" "}
                  {att.sha256Digest.slice(0, 14)}...
                </div>
              </div>
              <div {...stylex.props(styles.actions)}>
                <Button
                  compact
                  onClick={() => void handleDownload(att.id, att.filename)}
                >
                  Download
                </Button>
                {canPersonaDeleteAttachment(props.persona, att) ? (
                  <Button
                    compact
                    variant="danger"
                    onClick={() => void handleDelete(att.id, att.filename)}
                  >
                    Delete
                  </Button>
                ) : null}
              </div>
            </div>
          ))}
        </div>
      ) : null}
    </div>
  )
}
