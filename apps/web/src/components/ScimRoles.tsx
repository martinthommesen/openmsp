import type { ScimGroupOption } from "@openmsp/rpc-contracts"
import { Button, InlineAlert, ModalDialog } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { type FormEvent, useId, useLayoutEffect, useRef, useState } from "react"

import { useShellContext } from "../router"
import { clientRole, clientRoles } from "../runtime/client_roles"
import { runWithResilientRpc } from "../runtime/openmsp_data"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { directory } from "./directory.styles"
import { ui } from "./workspace.styles"

type Change = {
  group: ScimGroupOption
  relation: string
  mappingId?: string
}

const styles = stylex.create({
  role: { flex: "1 1 10rem" },
  group: { flex: "1.35 1 12rem" },
  details: { minInlineSize: 0, display: "grid", gap: "0.125rem" },
})

function groupLabel(group: ScimGroupOption) {
  return `${group.displayName} · ${group.externalId || group.id}`
}

export function ScimRoles({
  tenantId,
  tenantName,
  onDirty,
}: {
  readonly tenantId: string
  readonly tenantName: string
  readonly onDirty: (dirty: boolean) => void
}) {
  const { persona } = useShellContext()
  const client = useQueryClient()
  const scope = [persona.actorId, persona.role, tenantId]
  const queryKey = ["gov-scim-mappings", ...scope]
  const query = useQuery({
    queryKey,
    refetchOnMount: "always",
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "PartyService.ListScimGroupRoleMappings",
        (c, rpcSignal) =>
          c.party.listScimGroupRoleMappings(
            { tenantId },
            { signal: rpcSignal },
          ),
        signal,
      ),
  })
  const commands = useCommandAttempts(tenantId)
  const busy = commands.pending("role")
  const [groupId, selectGroup] = useState("")
  const [relation, selectRole] = useState("")
  const [review, showReview] = useState<Change | null>(null)
  const [failed, setFailed] = useState(false)
  const [notice, notify] = useState("")
  const groupField = useRef<HTMLSelectElement>(null)
  const title = useRef<HTMLHeadingElement>(null)
  const focusForm = useRef(false)
  const groupInputId = useId()
  const roleInputId = useId()
  const groups = (query.data?.groups ?? []).toSorted((a, b) =>
    groupLabel(a).localeCompare(groupLabel(b)),
  )
  const byId = new Map(groups.map((group) => [group.id, group]))
  const mappings = (query.data?.mappings ?? []).filter(
    (row) => row.tenantId === tenantId,
  )
  const assignments = mappings
    .flatMap((row) => {
      const group = byId.get(row.groupId)
      return group
        ? [{ group, relation: row.spicedbRelation, mappingId: row.id }]
        : []
    })
    .sort(
      (a, b) =>
        groupLabel(a.group).localeCompare(groupLabel(b.group)) ||
        a.relation.localeCompare(b.relation),
    )
  const current = byId.get(groupId)
  const selected = clientRole(relation)
  const duplicate = mappings.some(
    (row) => row.groupId === groupId && row.spicedbRelation === relation,
  )
  const unavailable = query.isError || assignments.length !== mappings.length
  const ready = query.isSuccess && !query.isFetching && !busy && !unavailable
  const reviewedGroup = review && byId.get(review.group.id)
  const reviewedPair =
    review &&
    mappings.find(
      (row) =>
        row.groupId === review.group.id &&
        row.spicedbRelation === review.relation,
    )
  const changed =
    review &&
    (!reviewedGroup ||
      reviewedGroup.externalId !== review.group.externalId ||
      reviewedGroup.displayName !== review.group.displayName ||
      reviewedPair?.id !== review.mappingId)
  const role = clientRole(review?.relation ?? "")
  const removing = !!review?.mappingId

  useLayoutEffect(() => {
    onDirty(Boolean(groupId || relation || review))
  }, [groupId, relation, review, onDirty])
  useLayoutEffect(() => () => onDirty(false), [onDirty])
  useLayoutEffect(() => {
    if (focusForm.current && !review) {
      focusForm.current = false
      ;(groupField.current ?? title.current)?.focus()
    }
  }, [review])

  function closeReview() {
    if (changed || unavailable) focusForm.current = true
    showReview(null)
  }

  function preview(change: Change) {
    setFailed(false)
    notify("")
    showReview(change)
    void query.refetch()
  }
  function submit(e: FormEvent) {
    e.preventDefault()
    if (current && selected && ready && !duplicate)
      preview({ group: current, relation })
  }

  async function confirm(change: Change) {
    if (!ready || changed) return
    setFailed(false)
    const { mappingId, group, relation } = change
    try {
      const reply = mappingId
        ? await commands.run("role", { tenantId, mappingId }, (body, signal) =>
            runWithResilientRpc(
              "PartyService.DeleteScimGroupRoleMapping",
              (c, rpcSignal) =>
                c.party.deleteScimGroupRoleMapping(body, { signal: rpcSignal }),
              signal,
            ),
          )
        : await commands.run(
            "role",
            { tenantId, groupId: group.id, spicedbRelation: relation },
            (body, signal) =>
              runWithResilientRpc(
                "PartyService.UpsertScimGroupRoleMapping",
                (c, rpcSignal) =>
                  c.party.upsertScimGroupRoleMapping(body, {
                    signal: rpcSignal,
                  }),
                signal,
              ),
          )
      if (!reply) return
      if (!mappingId) {
        selectGroup("")
        selectRole("")
      }
      focusForm.current = true
      showReview(null)
      notify(
        mappingId
          ? `Removed ${role?.name ?? relation} from ${group.displayName}.`
          : `Assigned ${role?.name ?? relation} to ${group.displayName}.`,
      )
    } catch {
      setFailed(true)
    }
    await Promise.all([
      client.invalidateQueries({ queryKey, exact: true }),
      client.invalidateQueries({ queryKey: ["gov-audit-entries", ...scope] }),
    ])
  }

  return (
    <section {...stylex.props(ui.panel, directory.wrap)}>
      <div {...stylex.props(ui.panelHeader, directory.header)}>
        <h2 tabIndex={-1} ref={title} {...stylex.props(ui.heading)}>
          Group roles
        </h2>
        <Button
          compact
          disabled={busy || query.isFetching}
          onClick={() => void query.refetch()}
        >
          {query.isFetching ? "Refreshing…" : "Refresh groups"}
        </Button>
      </div>
      {notice && <InlineAlert tone="healthy" message={notice} />}
      {query.isPending ? (
        <p role="status" {...stylex.props(ui.meta)}>
          Loading groups and roles…
        </p>
      ) : unavailable ? (
        <InlineAlert
          tone="error"
          message="Could not load all group roles. Refresh groups to try again."
        />
      ) : groups.length === 0 ? (
        <p {...stylex.props(ui.description)}>
          Sync a group from your identity provider to{" "}
          <strong>{tenantName}</strong>, then refresh groups to assign a role.
        </p>
      ) : (
        <>
          <p {...stylex.props(ui.description)}>
            Assign a role in <strong>{tenantName}</strong> to current and future
            group members.
          </p>
          <form onSubmit={submit} {...stylex.props(ui.formStack)}>
            <div {...stylex.props(ui.fieldRow)}>
              <label
                htmlFor={groupInputId}
                {...stylex.props(ui.label, styles.group)}
              >
                Directory group
                <select
                  id={groupInputId}
                  ref={groupField}
                  value={current?.id ?? ""}
                  required
                  disabled={busy}
                  onChange={(e) => {
                    selectGroup(e.target.value)
                    notify("")
                  }}
                  {...stylex.props(ui.field, ui.full)}
                >
                  <option value="" disabled>
                    Choose a group
                  </option>
                  {groups.map((group) => (
                    <option key={group.id} value={group.id}>
                      {groupLabel(group)}
                    </option>
                  ))}
                </select>
              </label>
              <label
                htmlFor={roleInputId}
                {...stylex.props(ui.label, styles.role)}
              >
                Tenant role
                <select
                  id={roleInputId}
                  value={relation}
                  required
                  disabled={busy}
                  onChange={(e) => {
                    selectRole(e.target.value)
                    notify("")
                  }}
                  {...stylex.props(ui.field, ui.full)}
                >
                  <option value="" disabled>
                    Choose a role
                  </option>
                  {clientRoles.map((role) => (
                    <option key={role.id} value={role.id}>
                      {role.name}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            {groupId && !current && (
              <InlineAlert
                tone="warning"
                message="The selected group is no longer available. Choose another group."
              />
            )}
            {current && (
              <span {...stylex.props(ui.meta)}>
                <bdi>{groupLabel(current)}</bdi>
              </span>
            )}
            {selected && (
              <span role="status" {...stylex.props(ui.description)}>
                {duplicate
                  ? "This group already has this role."
                  : selected.summary}
              </span>
            )}
            <div {...stylex.props(ui.actions)}>
              <Button
                type="submit"
                variant="primary"
                disabled={!ready || !current || !selected || duplicate}
              >
                Review assignment
              </Button>
              {(groupId || relation) && (
                <Button
                  disabled={busy}
                  onClick={() => {
                    selectGroup("")
                    selectRole("")
                    groupField.current?.focus()
                  }}
                >
                  Clear
                </Button>
              )}
            </div>
          </form>
          {assignments.length === 0 ? (
            <p {...stylex.props(ui.meta)}>No group roles assigned.</p>
          ) : (
            <ul
              aria-label="Assigned group roles"
              {...stylex.props(directory.inventory)}
            >
              {assignments.map((item) => {
                const roleName =
                  clientRole(item.relation)?.name ?? item.relation
                return (
                  <li key={item.mappingId} {...stylex.props(directory.item)}>
                    <div {...stylex.props(ui.rowBetween)}>
                      <div {...stylex.props(styles.details, ui.grow)}>
                        <h3 {...stylex.props(directory.title)}>
                          <bdi>{item.group.displayName}</bdi>
                        </h3>
                        <span {...stylex.props(ui.mono)}>
                          {item.group.externalId || item.group.id}
                        </span>
                      </div>
                      <div {...stylex.props(ui.actions)}>
                        <strong {...stylex.props(ui.description)}>
                          {roleName}
                        </strong>
                        <Button
                          compact
                          disabled={!ready}
                          aria-label={`Remove ${roleName} from ${groupLabel(item.group)}`}
                          onClick={() => preview(item)}
                        >
                          Remove
                        </Button>
                      </div>
                    </div>
                  </li>
                )
              })}
            </ul>
          )}
        </>
      )}
      <ModalDialog
        open={!!review}
        title={removing ? "Remove group role?" : "Assign group role?"}
        dismissDisabled={busy}
        allowBackdropDismiss={false}
        onClose={closeReview}
      >
        {review && (
          <div {...stylex.props(ui.formStack, directory.wrap)}>
            <div {...stylex.props(styles.details)}>
              <strong>
                {role?.name ?? review.relation} · {tenantName}
              </strong>
              <bdi>{groupLabel(review.group)}</bdi>
              <code {...stylex.props(ui.mono)}>Group ID {review.group.id}</code>
            </div>
            <p {...stylex.props(ui.description)}>
              {removing ? (
                "Members lose this assignment. They keep access granted directly or through other groups."
              ) : (
                <>
                  Current and future members will gain this role.{" "}
                  {role?.summary}
                </>
              )}
            </p>
            {!busy && (changed || unavailable) ? (
              <InlineAlert
                tone="warning"
                message="The group or its assignments changed or could not be verified. Close this dialog and review the current list."
              />
            ) : failed ? (
              <InlineAlert
                tone="error"
                message="The change could not be confirmed. Retry this request or close the dialog and refresh groups."
              />
            ) : null}
            <div {...stylex.props(ui.actions)}>
              <Button disabled={busy} data-autofocus onClick={closeReview}>
                Cancel
              </Button>
              <Button
                variant={removing ? "danger" : "primary"}
                disabled={!ready || !!changed}
                onClick={() => void confirm(review)}
              >
                {busy
                  ? "Saving…"
                  : failed
                    ? "Retry"
                    : removing
                      ? "Remove role"
                      : "Assign role"}
              </Button>
            </div>
          </div>
        )}
      </ModalDialog>
    </section>
  )
}
