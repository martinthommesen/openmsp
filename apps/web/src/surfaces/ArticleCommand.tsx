import { Code } from "@connectrpc/connect"
import {
  RpcCallError,
  VisibilityTier,
  type KnowledgeEntry,
  type ProviderRunbookDraft,
} from "@openmsp/rpc-contracts"
import { Button, InlineAlert, ModalDialog } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useId, useState } from "react"

import { ui } from "../components/workspace.styles"
import { useShellContext } from "../router"
import { articleKinds, audiences, canReadArticle } from "../runtime/knowledge"
import { runWithResilientRpc } from "../runtime/openmsp_data"
import { useCommandAttempts } from "../runtime/useCommandAttempts"

export type ArticleAction =
  | { mode: "create" }
  | { mode: "edit" | "delete"; entry: KnowledgeEntry }
  | { mode: "share"; entry: KnowledgeEntry; draft: ProviderRunbookDraft }

const titles = {
  create: "New article",
  edit: "Edit article",
  delete: "Delete article?",
  share: "Review provider runbook",
}
const submitLabels = {
  create: "Publish article",
  edit: "Save changes",
  delete: "Delete article",
  share: "Share with MSP",
}
const messages = {
  create: "Article published.",
  edit: "Changes saved.",
  delete: "Article deleted.",
  share: "A separate runbook is now available to MSP staff across tenants.",
}

const styles = stylex.create({
  editor: { minHeight: "clamp(10rem,32dvh,22rem)" },
  text: { margin: 0, overflowWrap: "anywhere", lineHeight: 1.5 },
})

function initialFields(action: ArticleAction) {
  if (action.mode === "share")
    return {
      title: action.draft.title,
      body: action.draft.bodyMarkdown,
      visibility: VisibilityTier.MSP_INTERNAL,
      kind: "provider_shared_runbook",
    }
  const entry = action.mode !== "create" ? action.entry : undefined
  return {
    title: entry?.title ?? "",
    body: entry?.bodyTokenizedMarkdown ?? "",
    visibility: entry?.visibility ?? VisibilityTier.TENANT_INTERNAL,
    kind: entry?.entryKind ?? "runbook",
  }
}

export function ArticleCommand({
  action,
  tenantId,
  close,
  complete,
}: {
  action: ArticleAction
  tenantId: string
  close: () => void
  complete: (message: string) => void
}) {
  const { persona, authorizedTenants } = useShellContext()
  const tenantName =
    authorizedTenants.find((t) => t.id === tenantId)?.displayName ?? tenantId
  const { mode } = action
  const titleId = useId(),
    bodyId = useId()
  const [initial] = useState(() => initialFields(action))
  const [fields, setFields] = useState(initial)
  const [discard, confirmDiscard] = useState(false)
  const [error, setError] = useState("")
  const [stale, setStale] = useState(false)
  const { run, pending } = useCommandAttempts(tenantId)
  const busy = pending(mode)
  const dirty =
    fields.title !== initial.title ||
    fields.body !== initial.body ||
    fields.kind !== initial.kind ||
    fields.visibility !== initial.visibility
  const requestClose = () => {
    if (busy) return
    if (dirty) confirmDiscard(true)
    else close()
  }
  const canSubmit =
    !busy &&
    !stale &&
    (mode === "delete" ||
      (fields.title.trim() && fields.body.trim() && (mode !== "edit" || dirty)))

  async function send() {
    if (action.mode === "delete")
      return run(
        mode,
        {
          tenantId,
          knowledgeEntryId: action.entry.id,
          expectedVersion: action.entry.version,
        },
        (request, signal) =>
          runWithResilientRpc(
            "CatalogService.DeleteKnowledgeEntry",
            (c, rpcSignal) =>
              c.catalog.deleteKnowledgeEntry(request, { signal: rpcSignal }),
            { signal },
          ),
      )
    if (action.mode === "share")
      return run(
        mode,
        {
          sourceTenantId: tenantId,
          knowledgeEntryId: action.entry.id,
          expectedSourceVersion: action.entry.version,
          sanitizedTitle: fields.title.trim(),
          sanitizedBodyMarkdown: fields.body,
        },
        (request, signal) =>
          runWithResilientRpc(
            "CatalogService.PromoteKnowledgeEntry",
            (c, rpcSignal) =>
              c.catalog.promoteKnowledgeEntry(request, { signal: rpcSignal }),
            { signal },
          ),
      )
    const prior = action.mode === "edit" ? action.entry : undefined
    return run(
      mode,
      {
        tenantId,
        title: fields.title.trim(),
        entryKind: fields.kind,
        visibility: fields.visibility,
        bodyMarkdown: fields.body,
        ...(prior && {
          knowledgeEntryId: prior.id,
          expectedVersion: prior.version,
          sourceWorkItemId: prior.sourceWorkItemId,
          relatedCfsUris: prior.relatedCfsUris,
        }),
      },
      (request, signal) =>
        runWithResilientRpc(
          "CatalogService.UpsertKnowledgeEntry",
          (c, rpcSignal) =>
            c.catalog.upsertKnowledgeEntry(request, { signal: rpcSignal }),
          { signal },
        ),
    )
  }

  async function submit() {
    if (!canSubmit) return
    setError("")
    try {
      if (await send()) complete(messages[mode])
    } catch (err) {
      if (
        err instanceof RpcCallError &&
        (err.code === Code.Aborted || err.code === Code.NotFound)
      ) {
        setStale(true)
        setError(
          "The article changed or is no longer available. Close this window and reopen the latest version before trying again.",
        )
      } else
        setError(
          err instanceof Error
            ? err.message
            : "Could not complete the request. Try again.",
        )
    }
  }

  return (
    <>
      <ModalDialog
        open
        title={titles[mode]}
        onClose={requestClose}
        allowBackdropDismiss={false}
      >
        <form
          {...stylex.props(ui.formStack)}
          onSubmit={(e) => {
            e.preventDefault()
            void submit()
          }}
        >
          <p {...stylex.props(ui.meta)}>
            {tenantName}
            {action.mode !== "create" && ` · Version ${action.entry.version}`}
          </p>
          {action.mode === "delete" ? (
            <p {...stylex.props(styles.text)}>
              This permanently removes <strong>{action.entry.title}</strong>{" "}
              from {tenantName}. Shared copies remain in the provider library.
            </p>
          ) : (
            <>
              {action.mode === "share" && (
                <p {...stylex.props(styles.text)}>
                  MSP staff across all tenants will receive a separate copy.
                  Remove customer names, addresses, secrets and internal links
                  from both fields. Automatic redaction can miss sensitive
                  information.
                </p>
              )}
              <div {...stylex.props(ui.label)}>
                <label htmlFor={titleId}>Title</label>
                <input
                  id={titleId}
                  required
                  data-autofocus="true"
                  disabled={busy}
                  value={fields.title}
                  onChange={(e) =>
                    setFields({ ...fields, title: e.target.value })
                  }
                  {...stylex.props(ui.field, ui.full)}
                />
              </div>
              {mode !== "share" && (
                <div {...stylex.props(ui.fieldRow)}>
                  <label {...stylex.props(ui.label, ui.grow)}>
                    Article type
                    <select
                      value={fields.kind}
                      disabled={busy}
                      onChange={(e) =>
                        setFields({ ...fields, kind: e.target.value })
                      }
                      {...stylex.props(ui.field)}
                    >
                      {[...articleKinds].map(([value, label]) => (
                        <option key={value} value={value}>
                          {label}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label {...stylex.props(ui.label, ui.grow)}>
                    Who can read it
                    <select
                      value={fields.visibility}
                      disabled={busy}
                      onChange={(e) =>
                        setFields({
                          ...fields,
                          visibility: Number(e.target.value),
                        })
                      }
                      {...stylex.props(ui.field)}
                    >
                      {[...audiences]
                        .filter(([value]) =>
                          canReadArticle(persona.role, value),
                        )
                        .map(([value, label]) => (
                          <option key={value} value={value}>
                            {label}
                          </option>
                        ))}
                    </select>
                  </label>
                </div>
              )}
              <div {...stylex.props(ui.label)}>
                <label htmlFor={bodyId}>Article text (Markdown)</label>
                <textarea
                  id={bodyId}
                  required
                  rows={9}
                  disabled={busy}
                  value={fields.body}
                  onChange={(e) =>
                    setFields({ ...fields, body: e.target.value })
                  }
                  {...stylex.props(
                    ui.field,
                    ui.textarea,
                    ui.codeInput,
                    styles.editor,
                  )}
                />
              </div>
            </>
          )}
          {error && <InlineAlert tone="error" message={error} />}
          <div {...stylex.props(ui.rowBetween)}>
            <Button
              type="button"
              data-autofocus={mode === "delete" ? "true" : undefined}
              disabled={busy}
              onClick={requestClose}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              variant={mode === "delete" ? "danger" : "primary"}
              disabled={!canSubmit}
            >
              {busy ? "Working…" : submitLabels[mode]}
            </Button>
          </div>
        </form>
      </ModalDialog>
      {discard && (
        <ModalDialog
          open
          title="Discard your changes?"
          onClose={() => confirmDiscard(false)}
          allowBackdropDismiss={false}
        >
          <div {...stylex.props(ui.rowBetween)}>
            <Button data-autofocus="true" onClick={() => confirmDiscard(false)}>
              Keep editing
            </Button>
            <Button variant="danger" onClick={close}>
              Discard changes
            </Button>
          </div>
        </ModalDialog>
      )}
    </>
  )
}
