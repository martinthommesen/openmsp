import { ticketAudiences, type TicketContext } from "../runtime/visibility"
import { type Attachment, type VisibilityTier } from "@openmsp/rpc-contracts"
import { Button, InlineAlert, ModalDialog, ProgressBar } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useId, useLayoutEffect, useRef, useState } from "react"
import {
  formatAttachmentByteSize,
  attachmentAccept,
} from "../runtime/attachments"
import {
  ticketFilesKey,
  useTicketFiles,
} from "../runtime/useTicketFiles"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  panel: {
    display: "flex",
    flexDirection: "column",
    gap: "0.625rem",
    minInlineSize: 0,
    inlineSize: "100%",
    borderTopWidth: "1px",
    borderTopStyle: "solid",
    borderTopColor: tokens.borderDefault,
    paddingBlockStart: "0.625rem",
    overflowWrap: "anywhere",
  },
  heading: {
    fontSize: "0.875rem",
    lineHeight: 1.4,
    fontWeight: 650,
    margin: 0,
  },
  rows: {
    listStyleType: "none",
    padding: 0,
    margin: 0,
    display: "flex",
    flexDirection: "column",
    gap: "0.625rem",
  },
  name: {
    display: "block",
    fontSize: "0.8125rem",
    lineHeight: 1.5,
    fontWeight: 600,
  },
  picker: {
    position: "relative",
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "center",
    backgroundColor: tokens.bgSurface,
    borderWidth: "1px",
    borderColor: tokens.borderStrong,
    borderStyle: "solid",
    borderRadius: tokens.radiusSm,
    color: tokens.textPrimary,
    fontSize: "0.8125rem",
    fontWeight: 600,
    paddingInline: "0.6875rem",
    minBlockSize: {
      default: "2.125rem",
      "@media (pointer: coarse)": "2.75rem",
    },
    ":hover": { borderColor: tokens.accent },
    ":focus-within": {
      outlineColor: tokens.focusRing,
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineOffset: "2px",
    },
  },
  input: {
    position: "absolute",
    inset: 0,
    inlineSize: "100%",
    blockSize: "100%",
    opacity: 0,
    cursor: "pointer",
  },
  help: { flex: "1 1 11rem", lineHeight: 1.45 },
  link: {
    display: "inline-flex",
    alignItems: "center",
    minBlockSize: { default: "2rem", "@media (pointer: coarse)": "2.75rem" },
    color: tokens.accent,
    fontWeight: 650,
    fontSize: "0.8125rem",
    textUnderlineOffset: "0.2em",
    ":focus-visible": {
      outlineColor: tokens.focusRing,
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineOffset: "2px",
    },
  },
})

export function WorkItemAttachmentsPanel(props: TicketContext) {
  return <TicketFiles key={JSON.stringify(ticketFilesKey(props))} {...props} />
}

function TicketFiles(props: TicketContext) {
  const state = useTicketFiles(props)
  const { files, draft, query, stage, demo, pending } = state
  const [deleteId, setDeleteId] = useState("")
  const candidate = files.find((a) => a.id === deleteId && state.canDelete(a))
  const heading = useId()
  const help = useId()
  const picker = useRef<HTMLInputElement>(null)
  const title = useRef<HTMLHeadingElement>(null)
  // Keep keyboard focus in place when a focused control is replaced
  // (a link becomes ready or expires) or disappears after a mutation.
  const lastControl = useRef<HTMLElement | null>(null)
  useLayoutEffect(() => {
    const prior = lastControl.current
    if (
      !prior ||
      document.activeElement !== document.body ||
      (prior.isConnected && !prior.matches(":disabled"))
    )
      return
    const next = prior.id ? document.getElementById(prior.id) : null
    const target = next && !next.matches(":disabled") ? next : title.current
    target?.focus({ preventScroll: true })
  })
  const review = draft && state.allowed.includes(draft.visibility)
  function discard() {
    state.choose(undefined)
    picker.current?.focus()
  }
  function remove(file: Attachment) {
    setDeleteId("")
    void state.remove(file)
  }

  return (
    <section
      aria-labelledby={heading}
      {...stylex.props(styles.panel)}
      onFocusCapture={(event) => {
        lastControl.current = event.target
      }}
      onBlurCapture={(event) => {
        if (
          event.relatedTarget &&
          !event.currentTarget.contains(event.relatedTarget)
        )
          lastControl.current = null
      }}
    >
      <div {...stylex.props(ui.rowBetween)}>
        <h3
          id={heading}
          ref={title}
          tabIndex={-1}
          {...stylex.props(styles.heading)}
        >
          Files for {props.displayKey}
        </h3>
        <Button
          compact
          aria-disabled={pending || query.isFetching}
          onClick={() => {
            if (!pending && !query.isFetching) void query.refetch()
          }}
        >
          {query.isFetching ? "Loading files…" : "Refresh files"}
        </Button>
      </div>
      {query.isError && (
        <InlineAlert
          tone="error"
          message="Couldn’t load files for this ticket. Refresh files to try again."
        />
      )}
      {query.isSuccess && !files.length && (
        <p {...stylex.props(ui.meta)}>No files attached.</p>
      )}
      {demo && (
        <p {...stylex.props(ui.meta)}>
          Demo files show names and sizes only. Their contents stay on this
          device.
        </p>
      )}
      {files.length > 0 && (
        <ul role="list" {...stylex.props(styles.rows)}>
          {files.map((file) => {
            const link =
              state.activeLink?.id === file.id ? state.activeLink : undefined
            return (
              <li key={file.id} {...stylex.props(ui.rowBetween)}>
                <div {...stylex.props(ui.grow)}>
                  <strong {...stylex.props(styles.name)}>
                    <bdi>{file.filename}</bdi>
                  </strong>
                  <div {...stylex.props(ui.meta)}>
                    {formatAttachmentByteSize(file.byteSize)} ·{" "}
                    {ticketAudiences.get(file.visibility)}
                  </div>
                </div>
                <div {...stylex.props(ui.actions)}>
                  {link ? (
                    <a
                      href={link.url}
                      download={file.filename}
                      referrerPolicy="no-referrer"
                      rel="noreferrer"
                      target="_blank"
                      id={`${heading}-download-${file.id}`}
                      aria-label={`Save file ${file.filename}`}
                      onClick={(event) => {
                        if (Date.now() >= link.expires) {
                          event.preventDefault()
                          void state.prepareDownload(file)
                        }
                      }}
                      {...stylex.props(styles.link)}
                    >
                      Save file
                    </a>
                  ) : (
                    !demo && (
                      <Button
                        compact
                        aria-disabled={pending}
                        id={`${heading}-download-${file.id}`}
                        aria-label={`Download ${file.filename}`}
                        onClick={() => void state.prepareDownload(file)}
                      >
                        Download
                      </Button>
                    )
                  )}
                  {state.canDelete(file) && (
                    <Button
                      compact
                      disabled={pending}
                      aria-label={`Delete ${file.filename}`}
                      onClick={() => setDeleteId(file.id)}
                    >
                      Delete
                    </Button>
                  )}
                </div>
                {link && (
                  <span {...stylex.props(ui.meta, ui.full)}>
                    Save before {new Date(link.expires).toLocaleTimeString()}.
                    Keep this link private.
                  </span>
                )}
              </li>
            )
          })}
        </ul>
      )}
      {state.canUpload && (
        <>
          <div {...stylex.props(ui.actions)}>
            <label {...stylex.props(styles.picker)}>
              {draft ? "Change file" : "Choose file"}
              <input
                type="file"
                ref={picker}
                accept={attachmentAccept}
                aria-describedby={help}
                disabled={pending}
                onChange={(e) => {
                  const file = e.currentTarget.files?.[0]
                  if (file) state.choose(file)
                  e.currentTarget.value = ""
                }}
                {...stylex.props(styles.input)}
              />
            </label>
            <span id={help} {...stylex.props(ui.meta, styles.help)}>
              PDF, images, logs, data files or archives up to{" "}
              {formatAttachmentByteSize(state.limit)}.
            </span>
          </div>
          {draft && (
            <div {...stylex.props(ui.listItem)}>
              <span {...stylex.props(styles.name)}>
                <bdi>{draft.file.name}</bdi> ·{" "}
                {formatAttachmentByteSize(draft.file.size)}
              </span>
              {state.allowed.length > 1 ? (
                <label {...stylex.props(ui.label)}>
                  Who can see this file?
                  <select
                    disabled={pending}
                    value={review ? draft.visibility : ""}
                    onChange={(e) =>
                      state.setVisibility(
                        Number(e.currentTarget.value) as VisibilityTier,
                      )
                    }
                    {...stylex.props(ui.field)}
                  >
                    {!review && (
                      <option value="" disabled>
                        Choose an audience
                      </option>
                    )}
                    {state.allowed.map((tier) => (
                      <option key={tier} value={tier}>
                        {ticketAudiences.get(tier)}
                      </option>
                    ))}
                  </select>
                </label>
              ) : review ? (
                <p {...stylex.props(ui.meta)}>
                  {ticketAudiences.get(draft.visibility)} can see this file.
                </p>
              ) : (
                <p role="alert" {...stylex.props(ui.error)}>
                  Your access changed. Choose the file again.
                </p>
              )}
              {stage ? (
                <div {...stylex.props(ui.formStack)}>
                  <ProgressBar indeterminate label={stage} />
                  {stage !== "Verifying file" && (
                    <Button
                      id={`${heading}-transfer`}
                      compact
                      onClick={state.stopUpload}
                    >
                      Stop upload
                    </Button>
                  )}
                </div>
              ) : (
                <div {...stylex.props(ui.actions)}>
                  <Button
                    variant="primary"
                    id={`${heading}-transfer`}
                    disabled={pending || !review}
                    onClick={() => void state.upload()}
                  >
                    {demo ? "Add sample file" : "Upload file"}
                  </Button>
                  <Button disabled={pending} onClick={discard}>
                    Discard
                  </Button>
                </div>
              )}
            </div>
          )}
        </>
      )}
      {state.error && (
        <InlineAlert
          tone="error"
          message={state.error}
          onDismiss={state.clearMessage}
        />
      )}
      <div role="status" {...stylex.props(ui.meta)}>
        {state.notice}
      </div>
      {candidate && (
        <ModalDialog
          open
          onClose={() => setDeleteId("")}
          title={`Delete file from ${props.displayKey}?`}
        >
          <div {...stylex.props(ui.formStack)}>
            <p {...stylex.props(ui.description)}>
              This permanently removes{" "}
              <strong>
                <bdi>{candidate.filename}</bdi>
              </strong>{" "}
              for everyone who can see it on this ticket.
            </p>
            <div {...stylex.props(ui.actions)}>
              <Button data-autofocus onClick={() => setDeleteId("")}>
                Cancel
              </Button>
              <Button variant="danger" onClick={() => remove(candidate)}>
                Delete file
              </Button>
            </div>
          </div>
        </ModalDialog>
      )}
    </section>
  )
}
