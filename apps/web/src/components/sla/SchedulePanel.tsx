import { Code } from "@connectrpc/connect"
import { RpcCallError } from "@openmsp/rpc-contracts"
import { Button, InlineAlert, ModalDialog } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import type { UseQueryResult } from "@tanstack/react-query"
import * as stylex from "@stylexjs/stylex"
import {
  Fragment,
  type ReactNode,
  useId,
  useLayoutEffect,
  useRef,
  useState,
} from "react"
import { useCommandAttempts } from "../../runtime/useCommandAttempts"
import { CommandForm } from "../CommandForm"
import type { useDraft } from "../TenantWorkspace"
import { ui } from "../workspace.styles"

const styles = stylex.create({
  list: { margin: 0, padding: 0, listStyle: "none" },
  row: {
    minInlineSize: 0,
    paddingBlock: "0.875rem",
    display: "flex",
    flexDirection: "column",
    gap: "0.5rem",
    borderBottomColor: tokens.borderDefault,
    borderBottomStyle: "solid",
    borderBottomWidth: "1px",
    ":first-child": { paddingTop: 0 },
    ":last-child": { borderBottomWidth: 0, paddingBottom: 0 },
  },
  name: { margin: 0, fontSize: "0.9375rem", fontWeight: 650 },
  focus: { scrollMarginBlock: "1rem" },
})

type Revision = { name: string; id: string; version: bigint }
type Attempts = ReturnType<typeof useCommandAttempts>
export type Submit = (attempts: Attempts) => Promise<unknown>
type Draft = ReturnType<typeof useDraft>

export interface ScheduleProps<T extends Revision> {
  tenantId: string
  tenantName: string
  canManage: boolean
  draft: Draft
  query: UseQueryResult<T[]>
}

export interface Editor<T> {
  tenantId: string
  record: T | undefined
  title: string
  dirty: boolean
  pending: boolean
  stale: boolean
  edit: () => void
  cancel: () => void
  save: (submit: Submit) => Promise<void>
  error: string
}

function errorMessage(e: unknown, fallback: string) {
  return e instanceof Error && e.message ? e.message : fallback
}

export function SchedulePanel<T extends Revision>({
  title,
  plural,
  tenantName,
  tenantId,
  draft,
  canManage,
  query,
  summary,
  editor,
  remove,
}: ScheduleProps<T> & {
  title: string
  plural: string
  summary: (row: T) => ReactNode
  editor: (state: Editor<T>) => ReactNode
  remove: (row: T, attempts: Attempts) => Promise<unknown>
}) {
  const commands = useCommandAttempts(tenantId)
  const [record, setRecord] = useState<T>()
  const [deleting, setDeleting] = useState<T>()
  const [epoch, setEpoch] = useState(0)
  const [error, setError] = useState("")
  const [notice, setNotice] = useState("")
  const [pending, setPending] = useState(false)
  const heading = useRef<HTMLHeadingElement>(null)
  const list = useRef<HTMLHeadingElement>(null)
  const origin = useRef<HTMLButtonElement | null>(null)
  const listId = useId()
  const formId = useId()
  useLayoutEffect(() => {
    if (!epoch) return
    const returnTo = origin.current
    if (record) heading.current?.focus()
    else if (returnTo?.isConnected && !returnTo.disabled) returnTo.focus()
    else list.current?.focus()
  }, [epoch, record])
  const rows = query.data ?? []
  const outdated = (item: T) =>
    rows.find((row) => row.id === item.id)?.version !== item.version
  const stale = !!record && outdated(record)
  const blocked = pending || !!record || draft.dirty || query.isError

  function changeEditor(next?: T) {
    draft.saved()
    setRecord(next)
    setEpoch((n) => n + 1)
    setError("")
    setNotice("")
  }
  async function commit(submit: Submit) {
    if (pending || (deleting ? outdated(deleting) : stale)) return
    setPending(true)
    setError("")
    setNotice("")
    try {
      const result = await submit(commands)
      if (!result) return
      await query.refetch()
      setDeleting(undefined)
      changeEditor()
      setNotice(
        deleting
          ? `Deleted “${deleting.name}”.`
          : `Saved ${title} for ${tenantName}.`,
      )
    } catch (e) {
      if (e instanceof RpcCallError && e.code === Code.Aborted) {
        await query.refetch()
        setError(
          "This revision could not be saved. Review the current list before trying again.",
        )
        return
      }
      setError(
        errorMessage(e, `Could not ${deleting ? "delete" : "save"} ${title}.`),
      )
    } finally {
      setPending(false)
    }
  }

  if (!tenantId) return null
  return (
    <div {...stylex.props(canManage && ui.columns)}>
      <section aria-labelledby={listId} {...stylex.props(ui.panel)}>
        <div {...stylex.props(ui.panelHeader)}>
          <h2
            id={listId}
            ref={list}
            tabIndex={-1}
            {...stylex.props(ui.heading, styles.focus)}
          >
            {plural}
          </h2>
          <Button
            compact
            disabled={pending || query.isFetching}
            onClick={() => void query.refetch()}
          >
            {query.isFetching ? "Refreshing…" : "Refresh"}
          </Button>
        </div>
        {notice && (
          <InlineAlert
            tone="healthy"
            message={notice}
            onDismiss={() => setNotice("")}
          />
        )}
        {query.isError ? (
          <InlineAlert
            tone="error"
            message={errorMessage(
              query.error,
              `Cannot load ${plural}. Refresh to try again.`,
            )}
          />
        ) : query.isLoading ? (
          <p role="status" {...stylex.props(ui.meta)}>
            Loading {plural}…
          </p>
        ) : (
          !rows.length && (
            <p {...stylex.props(ui.meta)}>
              No {plural} for {tenantName}.
            </p>
          )
        )}
        {rows.length > 0 && (
          <ul role="list" {...stylex.props(styles.list)}>
            {rows.map((row) => (
              <li key={row.id} {...stylex.props(styles.row)}>
                <div {...stylex.props(ui.rowBetween)}>
                  <h3 {...stylex.props(styles.name)}>{row.name}</h3>
                  <span {...stylex.props(ui.meta)}>
                    Version {String(row.version)}
                  </span>
                </div>
                {summary(row)}
                {canManage && (
                  <div {...stylex.props(ui.actions)}>
                    <Button
                      compact
                      aria-label={`${record?.id === row.id ? "Editing" : "Edit"} ${row.name}`}
                      disabled={blocked || !row.version}
                      onClick={(e) => {
                        origin.current = e.currentTarget
                        changeEditor(row)
                      }}
                    >
                      {record?.id === row.id ? "Editing" : "Edit"}
                    </Button>
                    <Button
                      compact
                      aria-label={`Delete ${row.name}`}
                      disabled={blocked || !row.version}
                      onClick={() => {
                        origin.current = null
                        setError("")
                        setDeleting(row)
                      }}
                    >
                      Delete
                    </Button>
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>
      {canManage && (
        <section aria-labelledby={formId} {...stylex.props(ui.panel)}>
          <div {...stylex.props(ui.panelHeader)}>
            <h2
              id={formId}
              ref={heading}
              tabIndex={-1}
              {...stylex.props(ui.heading, styles.focus)}
            >
              {record ? "Edit" : "Create"} {title}
            </h2>
            <span {...stylex.props(ui.meta)}>
              {tenantName}
              {record && ` · Version ${record.version}`}
            </span>
          </div>
          {stale && !pending && (
            <InlineAlert
              tone="warning"
              message="This record changed or was deleted. Cancel the edit to review the current list."
            />
          )}
          <Fragment key={epoch}>
            {editor({
              tenantId,
              record,
              title,
              dirty: draft.dirty,
              pending,
              stale,
              edit: () => {
                setError("")
                setNotice("")
                draft.edit()
              },
              cancel: () => changeEditor(),
              save: commit,
              error: deleting ? "" : error,
            })}
          </Fragment>
        </section>
      )}
      {deleting && (
        <ModalDialog
          open
          title={`Delete ${title}?`}
          dismissDisabled={pending}
          onClose={() => {
            setDeleting(undefined)
            setError("")
          }}
        >
          <p>
            Delete “{deleting.name}” (version {String(deleting.version)}) from{" "}
            {tenantName}? This cannot be undone.
          </p>
          {outdated(deleting) && !pending ? (
            <InlineAlert
              tone="warning"
              message="This record changed. Close this dialog to review the current list."
            />
          ) : (
            error && <InlineAlert tone="error" message={error} />
          )}
          <div {...stylex.props(ui.actions)}>
            <Button
              disabled={pending}
              onClick={() => {
                setDeleting(undefined)
                setError("")
              }}
            >
              Cancel
            </Button>
            <Button
              variant="danger"
              disabled={pending || outdated(deleting)}
              onClick={() => void commit((a) => remove(deleting, a))}
            >
              {pending ? "Deleting…" : `Delete ${title}`}
            </Button>
          </div>
        </ModalDialog>
      )}
    </div>
  )
}

export function ScheduleForm<T>({
  state,
  submit,
  children,
  disabled = false,
}: {
  state: Editor<T>
  submit: Submit
  children: ReactNode
  disabled?: boolean
}) {
  const feedback = useRef<HTMLDivElement>(null)
  useLayoutEffect(() => {
    if (state.error) feedback.current?.focus()
  }, [state.error, state.pending])
  return (
    <CommandForm
      pending={state.pending}
      onChange={state.edit}
      onSubmit={(e) => {
        e.preventDefault()
        if (!disabled) void state.save(submit)
      }}
    >
      {children}
      {state.error && (
        <div ref={feedback} tabIndex={-1} {...stylex.props(styles.focus)}>
          <InlineAlert tone="error" message={state.error} />
        </div>
      )}
      <div {...stylex.props(ui.actions)}>
        <Button
          type="submit"
          variant="primary"
          disabled={state.stale || disabled}
        >
          {state.pending ? "Saving…" : `Save ${state.title}`}
        </Button>
        {(state.dirty || !!state.record) && (
          <Button onClick={state.cancel}>
            {state.record ? "Cancel edit" : "Discard draft"}
          </Button>
        )}
      </div>
    </CommandForm>
  )
}
