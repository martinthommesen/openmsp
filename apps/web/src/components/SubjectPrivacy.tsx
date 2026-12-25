import { timestampDate } from "@bufbuild/protobuf/wkt"
import { Code } from "@connectrpc/connect"
import {
  isUuid,
  RpcCallError,
  type ResolvedSubject,
} from "@openmsp/rpc-contracts"
import { Button, InlineAlert, ModalDialog, StatusBadge } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQueryClient } from "@tanstack/react-query"
import React, { useId, useLayoutEffect, useRef, useState } from "react"

import { useShellContext } from "../router"
import { articleScope } from "../runtime/knowledge"
import { isStaleReview, runWithResilientRpc } from "../runtime/openmsp_data"
import { partyRolesKey } from "../runtime/usePartyRoles"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  workspace: {
    display: "grid",
    gridTemplateColumns: {
      default: "minmax(0, 1.6fr) minmax(16rem, 1fr)",
      "@media (max-width: 55rem)": "minmax(0, 1fr)",
    },
    gap: "clamp(1rem, 2.5vw, 2.5rem)",
    alignItems: "start",
  },
  guidance: {
    maxInlineSize: "48ch",
    display: "flex",
    flexDirection: "column",
    gap: "0.75rem",
    paddingBlock: "0.5rem",
    overflowWrap: "anywhere",
  },
  copy: {
    margin: 0,
    color: tokens.textSecondary,
    fontSize: "0.875rem",
    lineHeight: 1.55,
  },
  result: {
    borderBlockStartWidth: 1,
    borderBlockStartStyle: "solid",
    borderBlockStartColor: tokens.borderDefault,
    paddingBlockStart: "1rem",
    overflowWrap: "anywhere",
  },
  details: {
    display: "grid",
    gridTemplateColumns: "minmax(0,1fr)",
    gap: "0.25rem",
    margin: 0,
    overflowWrap: "anywhere",
  },
  value: { margin: 0, fontSize: "0.9375rem" },
  term: {
    marginBlockStart: "0.375rem",
    fontSize: "0.8125rem",
    color: tokens.textSecondary,
  },
})

type Scope = {
  readonly tenantId: string
  readonly tenantName: string
  readonly onDirty: (dirty: boolean) => void
}
type Notice = {
  readonly tone: "error" | "info" | "warning" | "healthy"
  readonly message: string
}

function Profile({ subject }: { readonly subject: ResolvedSubject }) {
  return (
    <div {...stylex.props(ui.formStack)}>
      <div {...stylex.props(ui.rowBetween)}>
        <strong>
          {subject.isShredded
            ? "Erased profile"
            : subject.displayName || "No name on file"}
        </strong>
        {subject.isExternalGuest && <StatusBadge>External guest</StatusBadge>}
      </div>
      <dl {...stylex.props(styles.details)}>
        {subject.email && (
          <>
            <dt {...stylex.props(ui.meta)}>Email</dt>
            <dd {...stylex.props(styles.value)}>{subject.email}</dd>
          </>
        )}
        <dt {...stylex.props(styles.term)}>Subject ID</dt>
        <dd {...stylex.props(styles.value, ui.mono)}>
          {subject.subjectPseudonymId}
        </dd>
      </dl>
    </div>
  )
}

// Keep private search terms, responses and case references out of query keys,
// persisted caches, browser history and the surrounding workspace.
export function SubjectPrivacy(props: Scope) {
  const { tenantId, tenantName, onDirty } = props
  const searchId = useId()
  const hint = useId()
  const input = useRef<HTMLInputElement>(null)
  const restoreFocus = useRef(false)
  const request = useRef<AbortController | null>(null)
  const [text, setText] = useState("")
  const [loading, setLoading] = useState(false)
  const [subject, setSubject] = useState<ResolvedSubject | null>(null)
  const [notice, setNotice] = useState<Notice | null>(null)
  const [invalid, setInvalid] = useState(false)

  useLayoutEffect(
    () => () => {
      request.current?.abort()
      onDirty(false)
    },
    [onDirty],
  )

  useLayoutEffect(() => {
    if (restoreFocus.current) {
      restoreFocus.current = false
      input.current?.focus()
    }
  }, [subject])

  function reset(next: string, feedback: Notice | null = null) {
    request.current?.abort()
    request.current = null
    setLoading(false)
    setText(next)
    setSubject(null)
    setNotice(feedback)
    setInvalid(false)
    onDirty(false)
  }

  async function find(event: React.FormEvent) {
    event.preventDefault()
    if (request.current || subject) return
    const term = text.trim()
    const byId = isUuid(term)
    if (!byId && !/^[^\s@]+@[^\s@]+$/.test(term)) {
      setInvalid(true)
      setNotice(null)
      input.current?.focus()
      return
    }
    const controller = new AbortController()
    request.current = controller
    setLoading(true)
    setNotice(null)
    try {
      const { subjects } = await runWithResilientRpc(
        "PartyService.BatchResolveSubjects",
        (c, signal) =>
          c.party.batchResolveSubjects(
            {
              tenantId,
              ...(byId
                ? { subjectPseudonymIds: [term] }
                : { lookupByEmail: term }),
            },
            { signal },
          ),
        controller.signal,
      )
      if (controller.signal.aborted) return
      const person = subjects[0]
      if (!person) {
        setNotice({
          tone: "info",
          message: `No match in ${tenantName}. Check the exact email or subject ID.`,
        })
        return
      }
      const matches = byId
        ? person.subjectPseudonymId.toLowerCase() === term.toLowerCase()
        : !person.isShredded &&
          person.email.toLowerCase() === term.toLowerCase()
      if (
        subjects.length !== 1 ||
        !matches ||
        !isUuid(person.subjectPseudonymId) ||
        !(person.profileVersion > 0n)
      ) {
        setNotice({
          tone: "warning",
          message:
            "The directory did not return one verifiable profile. Check the details with a directory administrator.",
        })
        return
      }
      setSubject(person)
    } catch {
      if (!controller.signal.aborted)
        setNotice({
          tone: "error",
          message: "The directory could not complete the search. Try again.",
        })
    } finally {
      if (request.current === controller) {
        request.current = null
        setLoading(false)
      }
    }
  }

  return (
    <div {...stylex.props(styles.workspace)}>
      <section aria-labelledby={searchId} {...stylex.props(ui.panel)}>
        <h2 id={searchId} {...stylex.props(ui.heading)}>
          Find a person in {tenantName}
        </h2>
        <form
          autoComplete="off"
          onSubmit={find}
          noValidate
          {...stylex.props(ui.formStack)}
        >
          <div {...stylex.props(ui.fieldRow)}>
            <label {...stylex.props(ui.label, ui.grow)}>
              Exact email or subject ID
              <input
                ref={input}
                {...stylex.props(ui.field, ui.full)}
                value={text}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                required
                aria-describedby={hint}
                aria-invalid={invalid}
                onChange={(e) => reset(e.currentTarget.value)}
              />
            </label>
            {!subject && (
              <Button type="submit" variant="primary" disabled={loading}>
                {loading ? "Searching…" : "Find person"}
              </Button>
            )}
            {(text || notice || loading) && (
              <Button
                onClick={() => {
                  reset("")
                  input.current?.focus()
                }}
              >
                Clear
              </Button>
            )}
          </div>
          <p
            id={hint}
            {...stylex.props(invalid ? ui.error : ui.meta)}
            role={invalid ? "alert" : undefined}
          >
            {invalid
              ? "Enter a complete email address or a subject UUID."
              : "Leaving this tab clears the search and case reference."}
          </p>
        </form>
        {loading && (
          <p role="status" {...stylex.props(ui.meta)}>
            Checking the tenant directory…
          </p>
        )}
        {notice && <InlineAlert {...notice} />}
        {subject && (
          <div {...stylex.props(ui.formStack, styles.result)}>
            <span role="status" {...stylex.props(ui.meta)}>
              {subject.isShredded
                ? "This profile has already been erased."
                : "One matching profile"}
            </span>
            <Profile subject={subject} />
            {!subject.isShredded && (
              <ErasureReview
                {...props}
                subject={subject}
                onFinish={(message) => {
                  restoreFocus.current = true
                  reset("", message)
                }}
              />
            )}
          </div>
        )}
      </section>
      <aside aria-label="Erasure policy" {...stylex.props(styles.guidance)}>
        <h2 {...stylex.props(ui.heading)}>What erasure changes</h2>
        <p {...stylex.props(styles.copy)}>
          Erasure destroys the profile key, removes this person’s uploads and
          redacts their references in tenant articles. A linked SCIM account
          loses directory access and group memberships.
        </p>
        <p {...stylex.props(styles.copy)}>
          The subject ID and audit history remain. An active NIS2 forensic hold
          blocks erasure until it expires.
        </p>
      </aside>
    </div>
  )
}

function ErasureReview({
  tenantId,
  tenantName,
  onDirty,
  subject,
  onFinish,
}: Scope & {
  readonly subject: ResolvedSubject
  readonly onFinish: (notice: Notice) => void
}) {
  const { persona } = useShellContext()
  const client = useQueryClient()
  const attempts = useCommandAttempts(tenantId)
  const hint = useId()
  const [reference, setReference] = useState("")
  const [open, setOpen] = useState(false)
  const [failure, setFailure] = useState("")
  const pending = attempts.pending("erase")

  async function confirm() {
    if (!reference.trim() || pending) return
    setFailure("")
    try {
      const response = await attempts.run(
        "erase",
        {
          tenantId,
          subjectPseudonymId: subject.subjectPseudonymId,
          expectedProfileVersion: subject.profileVersion,
          gdprRequestReference: reference.trim(),
        },
        (body, signal) =>
          runWithResilientRpc(
            "PartyService.EraseSubjectPii",
            (c, rpcSignal) =>
              c.party.eraseSubjectPii(body, { signal: rpcSignal }),
            signal,
          ),
      )
      if (!response) return
      void client.invalidateQueries({
        queryKey: [
          "gov-audit-entries",
          persona.actorId,
          persona.role,
          tenantId,
        ],
      })
      if (response.deferredByNis2ForensicHold && !response.dekShredded) {
        const expiry =
          response.holdExpiresAt && timestampDate(response.holdExpiresAt)
        const timing =
          expiry && Number.isFinite(expiry.valueOf())
            ? ` until ${expiry.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "long" })}`
            : ""
        onFinish({
          tone: "warning",
          message: `No data was erased. An NIS2 forensic hold applies${timing}. Review the profile again after the hold ends. Erasure is not scheduled.`,
        })
        return
      }

      void client.resetQueries({
        queryKey: partyRolesKey(persona, tenantId),
        exact: true,
      })
      const queryKey = articleScope(persona, tenantId)
      client.removeQueries({ queryKey, type: "inactive" })
      void client.invalidateQueries({ queryKey })
      if (
        !response.dekShredded ||
        response.deferredByNis2ForensicHold ||
        response.holdExpiresAt
      ) {
        onFinish({
          tone: "warning",
          message:
            "The response did not confirm erasure. Check the audit history and look up the subject ID before taking further action.",
        })
        return
      }
      onFinish({
        tone: "healthy",
        message: `Personal data erased in ${tenantName}. The audit history retains the subject ID and case reference.`,
      })
    } catch (error) {
      if (isStaleReview(error)) {
        onFinish({
          tone: "warning",
          message:
            "The profile could not be confirmed. Find the person again and review the latest details.",
        })
        return
      }
      if (
        error instanceof RpcCallError &&
        (error.code === Code.PermissionDenied ||
          error.code === Code.Unauthenticated)
      ) {
        onFinish({
          tone: "error",
          message:
            "Your session cannot erase this profile. Check your tenant access.",
        })
        return
      }
      setFailure(
        "Erasure could not be confirmed. Retry here to check the same request, or check the audit history before starting a new one.",
      )
    }
  }

  return (
    <>
      <label {...stylex.props(ui.label)}>
        GDPR Art. 17 request reference
        <input
          {...stylex.props(ui.field, ui.full)}
          required
          autoComplete="off"
          spellCheck={false}
          autoCapitalize="none"
          aria-describedby={hint}
          value={reference}
          onChange={(e) => {
            setReference(e.currentTarget.value)
            onDirty(!!e.currentTarget.value)
          }}
        />
      </label>
      <p id={hint} {...stylex.props(ui.meta)}>
        Use the case number only. It stays in the audit log, so leave out names
        and email addresses.
      </p>
      <div {...stylex.props(ui.actions)}>
        <Button
          disabled={!reference.trim()}
          onClick={() => {
            setFailure("")
            setOpen(true)
          }}
        >
          Review erasure
        </Button>
      </div>
      <ModalDialog
        open={open}
        title="Erase personal data?"
        allowBackdropDismiss={false}
        dismissDisabled={pending}
        onClose={() => setOpen(false)}
      >
        {open && (
          <div {...stylex.props(ui.formStack, styles.details)}>
            <dl {...stylex.props(styles.details)}>
              <dt {...stylex.props(ui.meta)}>Tenant</dt>
              <dd {...stylex.props(styles.value)}>
                <strong>{tenantName}</strong>
              </dd>
              <dd {...stylex.props(styles.value, ui.mono)}>{tenantId}</dd>
            </dl>
            <Profile subject={subject} />
            <dl {...stylex.props(styles.details)}>
              <dt {...stylex.props(styles.term)}>Case reference</dt>
              <dd {...stylex.props(styles.value)}>{reference.trim()}</dd>
            </dl>
            <p {...stylex.props(styles.copy, styles.result)}>
              This permanently destroys the profile key, removes uploads and
              redacts article references. It also removes the linked SCIM user
              and revokes their tenant grants. An active forensic hold prevents
              these changes.
            </p>
            {failure && <InlineAlert tone="error" message={failure} />}
            <div {...stylex.props(ui.actions)}>
              <Button
                data-autofocus=""
                disabled={pending}
                onClick={() => setOpen(false)}
              >
                Cancel
              </Button>
              <Button
                variant="danger"
                disabled={pending}
                onClick={() => void confirm()}
              >
                {pending
                  ? "Submitting…"
                  : failure
                    ? "Retry same request"
                    : "Erase personal data"}
              </Button>
            </div>
          </div>
        )}
      </ModalDialog>
    </>
  )
}
