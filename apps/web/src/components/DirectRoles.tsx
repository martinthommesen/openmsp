import {
  isUuid,
  TEMPORAL_WORKER_ID,
  type PartyRole,
} from "@openmsp/rpc-contracts"
import { Button, InlineAlert, LiveStatusRegion } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useQueryClient } from "@tanstack/react-query"
import { useId, useLayoutEffect, useMemo, useRef, useState } from "react"

import { useShellContext } from "../router"
import {
  directRole,
  directRoles,
  canAssignDirectRole,
} from "../runtime/client_roles"
import { runWithResilientRpc } from "../runtime/openmsp_data"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { usePartyRoles } from "../runtime/usePartyRoles"
import { directory } from "./directory.styles"
import { RoleReview, RoleCheckPaused } from "./RoleReview"
import { ValidatedField } from "./ValidatedField"
import { ui } from "./workspace.styles"

type Grant = Pick<
  PartyRole,
  "engagedSubjectId" | "spicedbRelation" | "roleName"
> & { id?: string }
const roleName = (grant: Grant) =>
  directRole(grant.spicedbRelation)?.name ?? grant.spicedbRelation
const isWorker = (grant: Grant) => grant.spicedbRelation === "active_agent"
const subjectLabel = (grant: Grant) =>
  isWorker(grant) ? "Worker principal ID" : "Subject ID"
const sameGrant = (a: Grant, b: Grant) =>
  a.engagedSubjectId === b.engagedSubjectId &&
  a.spicedbRelation === b.spicedbRelation

function RoleInventory({
  grants,
  disabled,
  onRemove,
}: {
  grants: PartyRole[]
  disabled: boolean
  onRemove: (grant: Grant) => void
}) {
  const [search, filter] = useState("")
  const needle = search.trim().toLowerCase()
  const matches = grants.filter((grant) =>
    [
      grant.engagedSubjectId,
      grant.roleName,
      grant.spicedbRelation,
      roleName(grant),
    ].some((value) => value.toLowerCase().includes(needle)),
  )
  if (!grants.length)
    return (
      <p {...stylex.props(ui.description)}>
        No direct roles assigned. Group access is listed under SCIM.
      </p>
    )
  return (
    <>
      <label {...stylex.props(ui.label)}>
        Find a role, label or ID
        <input
          type="search"
          autoComplete="off"
          value={search}
          onChange={(e) => filter(e.target.value)}
          {...stylex.props(ui.field)}
        />
      </label>
      <div {...stylex.props(ui.rowBetween)}>
        <span role="status" {...stylex.props(ui.meta)}>
          {!matches.length
            ? "No matching roles"
            : needle
              ? `${matches.length} of ${grants.length} assignments`
              : `${grants.length} ${grants.length === 1 ? "assignment" : "assignments"}`}
        </span>
        {search && (
          <Button compact onClick={() => filter("")}>
            Clear search
          </Button>
        )}
      </div>
      <ul {...stylex.props(directory.inventory)}>
        {matches.map((grant) => (
          <li key={grant.id} {...stylex.props(directory.item)}>
            <div {...stylex.props(ui.rowBetween)}>
              <h3 {...stylex.props(directory.title)}>{roleName(grant)}</h3>
              <Button
                compact
                disabled={disabled}
                aria-label={`Remove ${roleName(grant)} from ${grant.engagedSubjectId}`}
                onClick={() => onRemove(grant)}
              >
                Remove
              </Button>
            </div>
            {grant.roleName && <bdi>{grant.roleName}</bdi>}
            <code {...stylex.props(ui.mono)}>{grant.engagedSubjectId}</code>
          </li>
        ))}
      </ul>
    </>
  )
}

export function DirectRoles({
  tenantId,
  tenantName,
  onDirty,
}: {
  tenantId: string
  tenantName: string
  onDirty: (value: boolean) => void
}) {
  const { persona, refreshDirectory } = useShellContext()
  const client = useQueryClient()
  const scope = [persona.actorId, persona.role, tenantId]
  const commands = useCommandAttempts(JSON.stringify(scope))
  const busy = commands.pending("role")
  const query = usePartyRoles(persona, tenantId)
  const checking = query.fetchStatus !== "idle"
  const ready = query.isSuccess && !checking && !busy
  const grants = useMemo(
    () =>
      (query.data ?? [])
        .filter((item) => item.status === "approved")
        .sort(
          (a, b) =>
            roleName(a).localeCompare(roleName(b)) ||
            a.roleName.localeCompare(b.roleName) ||
            a.engagedSubjectId.localeCompare(b.engagedSubjectId),
        ),
    [query.data],
  )
  const [relation, select] = useState("")
  const [subject, setSubject] = useState("")
  const [label, setLabel] = useState("")
  const [announcement, announce] = useState("")
  const [notice, notify] = useState("")
  const [review, show] = useState<Grant | null>(null)
  const [failed, setFailed] = useState(false)
  const form = useRef<HTMLSelectElement>(null)
  const inventory = useRef<HTMLHeadingElement>(null)
  const focus = useRef<HTMLElement | null>(null)
  const help = useId()
  const draft = {
    engagedSubjectId: subject.trim().toLowerCase(),
    spicedbRelation: relation,
    roleName: label.trim(),
  }
  const selected = directRole(relation)
  const duplicate = grants.some((item) => sameGrant(item, draft))
  const current = review && grants.find((item) => sameGrant(item, review))
  const stale =
    !query.isSuccess ||
    !!(
      review &&
      (review.id !== current?.id ||
        (current && current.roleName !== review.roleName))
    )
  const removing = !!review?.id

  useLayoutEffect(
    () => onDirty(!!(relation || subject || label || review)),
    [relation, subject, label, review, onDirty],
  )
  useLayoutEffect(() => () => onDirty(false), [onDirty])
  useLayoutEffect(() => {
    if (!review) {
      focus.current?.focus()
      focus.current = null
    }
  }, [review])

  function preview(grant: Grant) {
    if (!ready) return
    setFailed(false)
    notify("")
    show(grant)
    void query.refetch()
  }
  function close() {
    if (stale || checking)
      focus.current = removing ? inventory.current : form.current
    show(null)
  }
  async function confirm(grant: Grant) {
    if (!ready || stale) return
    setFailed(false)
    const self =
      !isWorker(grant) &&
      persona.actorId.toLowerCase() === grant.engagedSubjectId
    try {
      const reply = grant.id
        ? await commands.run(
            "role",
            { tenantId, partyRoleId: grant.id },
            (body, signal) =>
              runWithResilientRpc(
                "PartyService.RevokePartyRole",
                (c, s) => c.party.revokePartyRole(body, { signal: s }),
                signal,
              ),
          )
        : await commands.run(
            "role",
            { tenantId, ...grant, createOnly: true },
            (body, signal) =>
              runWithResilientRpc(
                "PartyService.UpsertPartyRole",
                (c, s) => c.party.upsertPartyRole(body, { signal: s }),
                signal,
              ),
          )
      if (!reply) return
      if (
        !grant.id &&
        (!("partyRoleId" in reply) || !isUuid(reply.partyRoleId))
      )
        throw new Error("Missing assignment ID")
      if (!grant.id) {
        select("")
        setSubject("")
        setLabel("")
      }
      focus.current = grant.id ? inventory.current : form.current
      show(null)
      notify(
        `${grant.id ? "Removed" : "Assigned"} ${roleName(grant)} ${grant.id ? "from" : "to"} ${grant.engagedSubjectId}.`,
      )
    } catch {
      setFailed(true)
    }
    await Promise.all([
      query.refetch(),
      client.invalidateQueries({ queryKey: ["gov-audit-entries", ...scope] }),
      self && refreshDirectory(),
    ])
  }

  return (
    <>
      <LiveStatusRegion message={announcement} />
      {notice && (
        <InlineAlert
          tone="healthy"
          message={notice}
          onDismiss={() => notify("")}
        />
      )}
      <div {...stylex.props(ui.columns)}>
        <section {...stylex.props(ui.panel, directory.wrap)}>
          <div {...stylex.props(ui.panelHeader, directory.header)}>
            <h2 {...stylex.props(ui.heading)}>Assign a direct role</h2>
          </div>
          <p {...stylex.props(ui.description)}>
            Grant access to <strong>{tenantName}</strong> independently of SCIM
            groups.
          </p>
          <form
            {...stylex.props(ui.formStack)}
            onSubmit={(e) => {
              e.preventDefault()
              if (
                selected &&
                isUuid(subject) &&
                !duplicate &&
                canAssignDirectRole(persona.role, selected.id)
              )
                preview(draft)
            }}
          >
            <label {...stylex.props(ui.label)}>
              Role
              <select
                required
                ref={form}
                value={relation}
                aria-describedby={selected ? help : undefined}
                onChange={(e) => {
                  const next = e.target.value
                  if ((next === "active_agent") !== isWorker(draft)) {
                    setSubject("")
                    setLabel("")
                  }
                  select(next)
                }}
                {...stylex.props(ui.field)}
              >
                <option value="">Choose a role</option>
                {directRoles
                  .filter((role) => canAssignDirectRole(persona.role, role.id))
                  .map((role) => (
                    <option key={role.id} value={role.id}>
                      {role.name}
                    </option>
                  ))}
              </select>
            </label>
            {selected && (
              <span id={help} {...stylex.props(ui.meta)}>
                {selected.summary}
              </span>
            )}
            <ValidatedField
              key={subjectLabel(draft)}
              label={subjectLabel(draft)}
              value={subject}
              onChange={setSubject}
              announce={announce}
              hint={
                isWorker(draft)
                  ? "Paste the UUID of the worker that runs tenant operations."
                  : "Paste the subject UUID from your directory."
              }
              problem={
                subject && !isUuid(subject)
                  ? "Use a UUID, including its hyphens."
                  : undefined
              }
            />
            {isWorker(draft) && (
              <div {...stylex.props(ui.actions)}>
                <Button compact onClick={() => setSubject(TEMPORAL_WORKER_ID)}>
                  Use OpenMSP worker
                </Button>
              </div>
            )}
            <ValidatedField
              label="Role label"
              optional
              value={label}
              onChange={setLabel}
              announce={announce}
              hint="Use a team or function. Keep names and email addresses out of this label."
            />
            {duplicate && (
              <InlineAlert
                tone="info"
                message="This ID already has the selected direct role."
              />
            )}
            <div {...stylex.props(ui.actions)}>
              <Button
                type="submit"
                variant="primary"
                disabled={!ready || duplicate}
              >
                Review assignment
              </Button>
            </div>
          </form>
        </section>
        <section {...stylex.props(ui.panel, directory.wrap)}>
          <div {...stylex.props(ui.panelHeader, directory.header)}>
            <h2 tabIndex={-1} ref={inventory} {...stylex.props(ui.heading)}>
              Current assignments
            </h2>
            <Button
              compact
              disabled={busy || checking}
              onClick={() => void query.refetch()}
            >
              {query.isFetching ? "Refreshing…" : "Refresh roles"}
            </Button>
          </div>
          {query.isPaused ? (
            <RoleCheckPaused />
          ) : query.isPending ? (
            <p {...stylex.props(ui.meta)} role="status">
              Loading direct roles…
            </p>
          ) : query.isError ? (
            <InlineAlert
              tone="error"
              message="Could not load direct roles. Refresh roles to try again."
            />
          ) : (
            <RoleInventory
              grants={grants}
              disabled={!ready}
              onRemove={preview}
            />
          )}
        </section>
      </div>
      {review && (
        <RoleReview
          source="direct"
          removing={removing}
          fetchStatus={query.fetchStatus}
          stale={stale}
          busy={busy}
          failed={failed}
          onClose={close}
          onConfirm={() => void confirm(review)}
        >
          <strong>
            {roleName(review)} · <bdi>{tenantName}</bdi>
          </strong>
          {review.roleName && <bdi>{review.roleName}</bdi>}
          <code {...stylex.props(ui.mono)}>
            {subjectLabel(review)} {review.engagedSubjectId}
          </code>
          <p {...stylex.props(ui.description)}>
            {removing
              ? isWorker(review)
                ? "This removes the direct grant. The worker may still have automatic access under the tenant’s provider policy."
                : "This removes only the direct grant. Group roles and other assignments stay in place."
              : directRole(review.spicedbRelation)?.summary}
          </p>
          {removing &&
            !isWorker(review) &&
            persona.actorId.toLowerCase() === review.engagedSubjectId && (
              <InlineAlert
                tone="warning"
                message="You are removing your own role. You may lose access to this tenant."
              />
            )}
        </RoleReview>
      )}
    </>
  )
}
