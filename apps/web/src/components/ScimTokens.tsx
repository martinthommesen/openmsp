import { timestampDate, timestampMs } from "@bufbuild/protobuf/wkt"
import { type ScimToken } from "@openmsp/rpc-contracts"
import { Button, InlineAlert, ModalDialog, StatusBadge } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { type FormEvent, useId, useLayoutEffect, useRef, useState } from "react"

import { useShellContext } from "../router"
import { runWithResilientRpc } from "../runtime/openmsp_data"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { useDeadlineClock } from "../runtime/useDeadlineClock"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  inventory: { listStyleType: "none", padding: 0, margin: 0, minInlineSize: 0 },
  item: {
    borderTopWidth: "1px",
    borderTopStyle: "solid",
    borderTopColor: tokens.borderDefault,
    paddingBlock: "0.875rem",
    minInlineSize: 0,
    display: "grid",
    gap: "0.375rem",
    overflowWrap: "anywhere",
  },
  title: {
    fontSize: "0.9375rem",
    fontWeight: "600",
    overflowWrap: "anywhere",
    margin: 0,
    minInlineSize: 0,
  },
  wrap: { minInlineSize: 0, overflowWrap: "anywhere" },
  feedback: { minBlockSize: "1.5em" },
  controls: { alignItems: "end" },
  summary: {
    cursor: "pointer",
    minBlockSize: { default: "1.5rem", "@media (pointer: coarse)": "2.75rem" },
    lineHeight: { default: "1.5rem", "@media (pointer: coarse)": "2.75rem" },
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
      outlineOffset: "2px",
    },
  },
  expiry: { flex: "1 1 8.5rem" },
  value: {
    fontFamily: tokens.fontMono,
    resize: "vertical",
    minBlockSize: "6.75rem",
    overflowWrap: "anywhere",
  },
})

const defaultDays = "90"
const formatDate = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "long",
})

type Handoff = { readonly secret: string; readonly name: string }
function TokenHandoff({
  handoff,
  tenantName,
  onClose,
}: {
  handoff: Handoff
  tenantName: string
  onClose: () => void
}) {
  const [revealed, show] = useState(false)
  const [feedback, setFeedback] = useState("")
  const field = useRef<HTMLTextAreaElement>(null)
  const previous = useRef("")
  const attempt = useRef(0)
  const timer = useRef<number | undefined>(undefined)
  const id = useId()
  useLayoutEffect(
    () => () => {
      attempt.current++
      window.clearTimeout(timer.current)
    },
    [],
  )
  async function copy() {
    const request = ++attempt.current
    let message = "Copied to clipboard"
    try {
      await navigator.clipboard.writeText(handoff.secret)
    } catch {
      message = "Clipboard unavailable. Copy the revealed token manually."
    }
    if (request !== attempt.current) return
    window.clearTimeout(timer.current)
    if (message === previous.current) message += "\u00a0"
    previous.current = message
    setFeedback(message)
    timer.current = window.setTimeout(() => setFeedback(""), 4500)
  }
  useLayoutEffect(() => {
    if (revealed) {
      field.current?.focus()
      field.current?.select()
    }
  }, [revealed])
  return (
    <ModalDialog
      open
      title="Save your SCIM token"
      allowBackdropDismiss={false}
      onClose={onClose}
    >
      <div {...stylex.props(ui.formStack, styles.wrap)}>
        <p {...stylex.props(styles.title)}>
          {handoff.name} · {tenantName}
        </p>
        <p {...stylex.props(ui.description)}>
          Paste this token into your identity provider. Once you close this
          dialog, you can only revoke it and issue a replacement.
        </p>
        <div {...stylex.props(ui.actions)}>
          <Button variant="primary" data-autofocus onClick={() => void copy()}>
            Copy token
          </Button>
          <Button
            aria-expanded={revealed}
            aria-controls={id}
            onClick={() => show(!revealed)}
          >
            {revealed ? "Hide token" : "Show token"}
          </Button>
        </div>
        <div id={id}>
          {revealed && (
            <textarea
              ref={field}
              aria-label="SCIM bearer token"
              value={handoff.secret}
              readOnly
              spellCheck={false}
              autoComplete="off"
              {...stylex.props(ui.field, ui.full, styles.value)}
            />
          )}
        </div>
        <div role="status" {...stylex.props(ui.meta, styles.feedback)}>
          {feedback}
        </div>
        <div>
          <Button onClick={onClose}>Done</Button>
        </div>
      </div>
    </ModalDialog>
  )
}

type Notice = { tone: "error" | "healthy" | "warning"; message: string }
export function ScimTokens({
  tenantId,
  tenantName,
  onDirty,
}: {
  tenantId: string
  tenantName: string
  onDirty: (value: boolean) => void
}) {
  const { persona } = useShellContext()
  const client = useQueryClient()
  const queryKey = ["gov-scim-tokens", persona.actorId, persona.role, tenantId]
  const query = useQuery({
    queryKey,
    staleTime: 0,
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "PartyService.ListScimTokens",
        (c, rpcSignal) =>
          c.party.listScimTokens({ tenantId }, { signal: rpcSignal }),
        signal,
      ),
  })
  const entries = query.data?.tokens ?? []
  const now = useDeadlineClock(
    entries.flatMap((token) =>
      token.expiresAt && !token.revokedAt ? [timestampMs(token.expiresAt)] : [],
    ),
  )
  const [description, describe] = useState("")
  const [days, selectDays] = useState(defaultDays)
  const [handoff, setHandoff] = useState<Handoff | null>(null)
  const [target, review] = useState<ScimToken | null>(null)
  const [notice, notify] = useState<Notice | null>(null)
  const [revokeFailed, failRevoke] = useState(false)
  const nameId = useId()
  const nameField = useRef<HTMLInputElement>(null)
  const returnToName = useRef(false)
  const [missingSecret, setMissingSecret] = useState("")
  const expiryId = useId()
  const commands = useCommandAttempts(tenantId)
  const creating = commands.pending("issue")
  const revoking = commands.pending("revoke")
  const name = description.trim()
  const canIssue = Boolean(name) && !creating && !handoff && query.isSuccess
  // An accepted command disables or removes the button that opened the dialog.
  useLayoutEffect(() => {
    if (!handoff && !target && returnToName.current) {
      returnToName.current = false
      nameField.current?.focus()
    }
  }, [handoff, target, notice])
  useLayoutEffect(() => {
    onDirty(Boolean(name || days !== defaultDays || handoff))
  }, [name, days, handoff, onDirty])
  useLayoutEffect(() => () => onDirty(false), [onDirty])
  function refresh() {
    void client.invalidateQueries({ queryKey, exact: true })
    void client.invalidateQueries({
      queryKey: ["gov-audit-entries", persona.actorId, persona.role, tenantId],
    })
  }
  async function issue(e: FormEvent) {
    e.preventDefault()
    if (!canIssue) return
    notify(null)
    try {
      const reply = await commands.run(
        "issue",
        { tenantId, description: name, ttlSeconds: BigInt(days) * 86400n },
        (body, signal) =>
          runWithResilientRpc(
            "PartyService.CreateScimToken",
            (c, rpcSignal) =>
              c.party.createScimToken(body, { signal: rpcSignal }),
            signal,
          ),
      )
      if (!reply) return
      if (!reply.tokenId) throw new Error("Incomplete receipt")
      returnToName.current = true
      setMissingSecret(reply.plaintextBearerToken ? "" : reply.tokenId)
      if (reply.plaintextBearerToken)
        setHandoff({ name, secret: reply.plaintextBearerToken })
      else
        notify({
          tone: "warning",
          message: `Token ${reply.tokenId} was already issued. If you missed the secret, revoke that token before creating another.`,
        })
      describe("")
      selectDays(defaultDays)
    } catch {
      notify({
        tone: "error",
        message:
          "Issuance could not be confirmed. Check the list or retry without changing the name or expiry.",
      })
    }
    refresh()
  }
  async function revoke(token: ScimToken) {
    failRevoke(false)
    try {
      const reply = await commands.run(
        "revoke",
        { tenantId, tokenId: token.id },
        (body, signal) =>
          runWithResilientRpc(
            "PartyService.RevokeScimToken",
            (c, rpcSignal) =>
              c.party.revokeScimToken(body, { signal: rpcSignal }),
            signal,
          ),
      )
      if (!reply) return
      returnToName.current = true
      if (missingSecret === token.id) setMissingSecret("")
      review(null)
      notify({ tone: "healthy", message: `Revoked ${token.description}.` })
    } catch {
      failRevoke(true)
    }
    refresh()
  }
  return (
    <section {...stylex.props(ui.panel, styles.wrap)}>
      <div {...stylex.props(ui.panelHeader)}>
        <h2 {...stylex.props(ui.heading)}>SCIM tokens</h2>
        <code {...stylex.props(ui.mono)}>/scim/v2</code>
      </div>
      <p {...stylex.props(ui.description)}>
        Connect an identity provider to provision users and groups for{" "}
        <strong>{tenantName}</strong>. Each secret is shown once.
      </p>
      <form onSubmit={issue} {...stylex.props(ui.actions, styles.controls)}>
        <label htmlFor={nameId} {...stylex.props(ui.label, ui.grow)}>
          Token name
          <input
            id={nameId}
            ref={nameField}
            value={description}
            required
            placeholder="e.g. Workforce directory"
            autoComplete="off"
            disabled={creating}
            onChange={(e) => describe(e.target.value)}
            {...stylex.props(ui.field, ui.full)}
          />
        </label>
        <label htmlFor={expiryId} {...stylex.props(ui.label, styles.expiry)}>
          Expires after
          <select
            id={expiryId}
            value={days}
            disabled={creating}
            onChange={(e) => selectDays(e.target.value)}
            {...stylex.props(ui.field, ui.full)}
          >
            {[7, 30, 90, 365].map((n) => (
              <option key={n} value={n}>
                {n} days
              </option>
            ))}
            <option value="0">No expiry</option>
          </select>
        </label>
        <Button type="submit" variant="primary" disabled={!canIssue}>
          {creating ? "Issuing…" : "Issue token"}
        </Button>
      </form>
      {days === "0" && (
        <InlineAlert
          tone="warning"
          message="This token will keep working until you revoke it."
        />
      )}
      {notice && <InlineAlert {...notice} />}
      {query.isPending ? (
        <p role="status" {...stylex.props(ui.meta)}>
          Loading tokens…
        </p>
      ) : query.isError ? (
        <div {...stylex.props(ui.formStack)}>
          <InlineAlert
            tone="error"
            message="Could not load the current credentials. Refresh before issuing a token."
          />
          <div>
            <Button
              onClick={() => void query.refetch()}
              disabled={query.isFetching}
            >
              Refresh tokens
            </Button>
          </div>
        </div>
      ) : entries.length === 0 ? (
        <p {...stylex.props(ui.meta)}>No tokens issued for this tenant.</p>
      ) : (
        <ul aria-label="SCIM tokens" {...stylex.props(styles.inventory)}>
          {entries.map((token) => {
            const expired =
              token.expiresAt && timestampMs(token.expiresAt) <= now
            return (
              <li key={token.id} {...stylex.props(styles.item)}>
                <div {...stylex.props(ui.rowBetween)}>
                  <div {...stylex.props(ui.actions)}>
                    <h3 {...stylex.props(styles.title)}>{token.description}</h3>
                    {token.revokedAt ? (
                      <StatusBadge>Revoked</StatusBadge>
                    ) : expired ? (
                      <StatusBadge tone="warning">Expired</StatusBadge>
                    ) : (
                      <StatusBadge tone="healthy">Active</StatusBadge>
                    )}
                  </div>
                  {!token.revokedAt && !expired && (
                    <Button
                      compact
                      aria-label={`Revoke ${token.description} (${token.tokenPrefix})`}
                      onClick={() => {
                        failRevoke(false)
                        review(token)
                      }}
                    >
                      Revoke
                    </Button>
                  )}
                </div>
                <div {...stylex.props(ui.meta)}>
                  {token.revokedAt
                    ? `Revoked ${formatDate.format(timestampDate(token.revokedAt))}`
                    : token.expiresAt
                      ? `${expired ? "Expired" : "Expires"} ${formatDate.format(timestampDate(token.expiresAt))}`
                      : "No expiry"}{" "}
                  ·{" "}
                  {token.lastUsedAt
                    ? `Last used ${formatDate.format(timestampDate(token.lastUsedAt))}`
                    : "Never used"}
                </div>
                <code {...stylex.props(ui.mono)}>{token.tokenPrefix}</code>
                <details open={missingSecret === token.id || undefined}>
                  <summary
                    aria-label={`Token details for ${token.description} (${token.tokenPrefix})`}
                    {...stylex.props(ui.meta, styles.summary)}
                  >
                    Token details
                  </summary>
                  <div {...stylex.props(ui.mono)}>ID {token.id}</div>
                  {token.createdAt && (
                    <div {...stylex.props(ui.meta)}>
                      Issued {formatDate.format(timestampDate(token.createdAt))}
                    </div>
                  )}
                </details>
              </li>
            )
          })}
        </ul>
      )}
      {handoff && (
        <TokenHandoff
          handoff={handoff}
          tenantName={tenantName}
          onClose={() => setHandoff(null)}
        />
      )}
      <ModalDialog
        open={!!target}
        title="Revoke SCIM token?"
        dismissDisabled={revoking}
        allowBackdropDismiss={false}
        onClose={() => review(null)}
      >
        {target && (
          <div {...stylex.props(ui.formStack, styles.wrap)}>
            <strong>
              {target.description} · {tenantName}
            </strong>
            <code {...stylex.props(ui.mono)}>{target.tokenPrefix}</code>
            <p {...stylex.props(ui.description)}>
              The identity provider using this token will lose access
              immediately. Existing users and groups will remain.
            </p>
            {revokeFailed && (
              <InlineAlert
                tone="error"
                message="Revocation could not be confirmed. Retry or close this dialog to check the token list."
              />
            )}
            <div {...stylex.props(ui.actions)}>
              <Button
                disabled={revoking}
                data-autofocus
                onClick={() => review(null)}
              >
                Cancel
              </Button>
              <Button
                variant="danger"
                disabled={revoking}
                onClick={() => void revoke(target)}
              >
                {revoking ? "Revoking…" : "Revoke token"}
              </Button>
            </div>
          </div>
        )}
      </ModalDialog>
    </section>
  )
}
