import { Button, InlineAlert, ModalDialog } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useState, useRef, useLayoutEffect, type ReactNode } from "react"
import { isStaleReview } from "../../runtime/openmsp_data"
import type { useDraft } from "../TenantWorkspace"
import { ui } from "../workspace.styles"
import { layout } from "./layout.stylex"
import type { OnCall } from "./useOnCall"

export type Draft = ReturnType<typeof useDraft>
export type Feedback = {
  tone: "success" | "warning" | "error"
  message: string
}
export type Notify = (state: Feedback | null) => void

export function problem(error: unknown) {
  if (isStaleReview(error))
    return "This selection has changed. Refresh and review the current version before trying again."
  return error instanceof Error ? error.message : String(error)
}

export function Outcome({ value }: { value: Feedback | null }) {
  return value?.tone === "error" ? (
    <InlineAlert tone="error" message={value.message} />
  ) : (
    <div
      role="status"
      aria-live="polite"
      aria-atomic="true"
      {...stylex.props(
        layout.feedback,
        !value && layout.silent,
        value?.tone === "warning" && layout.warning,
      )}
    >
      {value?.message}
    </div>
  )
}

type Read = {
  isError: boolean
  isPending: boolean
  error: unknown
  refetch: () => Promise<unknown>
}
export function ReadState({ read, name }: { read: Read; name: string }) {
  if (read.isError)
    return (
      <div {...stylex.props(ui.formStack)}>
        <InlineAlert
          tone="error"
          message={name + " unavailable. " + problem(read.error)}
        />
        <div>
          <Button onClick={() => void read.refetch()}>Retry {name}</Button>
        </div>
      </div>
    )
  if (read.isPending)
    return (
      <p role="status" {...stylex.props(layout.muted)}>
        Loading {name.toLowerCase()}…
      </p>
    )
  return null
}

export function Choice({
  label,
  value,
  onChange,
  children,
  prompt,
  disabled,
  required = true,
  grow = false,
}: {
  label: string
  value: string
  onChange: (value: string) => void
  children: ReactNode
  prompt?: string
  disabled?: boolean
  required?: boolean
  grow?: boolean
}) {
  return (
    <label {...stylex.props(ui.label, grow && ui.grow)}>
      {label}
      <select
        required={required}
        disabled={disabled}
        value={value}
        onChange={(e) => onChange(e.currentTarget.value)}
        {...stylex.props(ui.field)}
      >
        {prompt !== undefined && <option value="">{prompt}</option>}
        {children}
      </select>
    </label>
  )
}

export function TeamChoice({
  data,
  value,
  onChange,
  locked = false,
  label = "Team",
}: {
  data: OnCall
  value: string
  onChange: (value: string) => void
  locked?: boolean
  label?: string
}) {
  return (
    <Choice
      label={label}
      value={value}
      onChange={onChange}
      disabled={locked || !data.teamList.isSuccess}
      prompt="Choose a team"
    >
      {value && !data.teams.some((t) => t.id === value) && (
        <option disabled value={value}>
          Team unavailable
        </option>
      )}
      {data.teams.map((t) => (
        <option key={t.id} value={t.id}>
          {t.displayName || t.slug || t.id}
          {t.displayName && t.slug && t.displayName !== t.slug
            ? " (" + t.slug + ")"
            : ""}
        </option>
      ))}
    </Choice>
  )
}

export function PeopleOptions({
  data,
  team,
  exclude = [],
}: {
  data: OnCall
  team: string
  exclude?: readonly string[]
}) {
  return (
    <>
      {data.people
        .choices(team)
        .filter((r) => !exclude.includes(r.id))
        .map((r) => (
          <option key={r.id} value={r.id}>
            {r.label}
            {r.label !== r.id ? " · " + r.id.slice(-8) : ""}
          </option>
        ))}
    </>
  )
}

export function CountField({
  label,
  value,
  onChange,
  min,
  max,
}: {
  label: string
  value: string
  onChange: (v: string) => void
  min: number
  max: number
}) {
  return (
    <label {...stylex.props(ui.label, layout.number)}>
      {label}
      <input
        type="number"
        inputMode="numeric"
        min={min}
        max={max}
        step="1"
        required
        value={value}
        onChange={(e) => onChange(e.currentTarget.value)}
        {...stylex.props(ui.field)}
      />
    </label>
  )
}

export const validCount = (v: string, min: number, max: number) =>
  v.trim() !== "" &&
  Number.isInteger(Number(v)) &&
  Number(v) >= min &&
  Number(v) <= max

// Freeze the exact action and its consequences when the operator opens the
// review. A background refresh must never move the confirmation to another row.
export type Review = {
  title: string
  text: string
  submit: string
  run: () => Promise<Feedback | undefined>
}
export function useReview(data: OnCall, notify: Notify) {
  const [review, setReview] = useState<Review | null>(null)
  const [failure, setFailure] = useState("")
  const [busy, setBusy] = useState(false)
  const [stale, setStale] = useState(false)
  function show(next: Review | null) {
    setReview(next)
    setStale(false)
    setFailure("")
  }
  async function confirm() {
    if (!review || busy || stale) return
    setBusy(true)
    try {
      const result = await review.run()
      if (result) {
        show(null)
        notify(result)
        void data.refresh()
      }
    } catch (error) {
      setFailure(problem(error))
      setStale(isStaleReview(error))
      void data.refresh()
    } finally {
      setBusy(false)
    }
  }
  return {
    show,
    dialog: (
      <ModalDialog
        open={!!review}
        title={review?.title ?? ""}
        onClose={() => show(null)}
        allowBackdropDismiss={false}
        dismissDisabled={busy}
      >
        {review && (
          <div {...stylex.props(ui.formStack)}>
            <strong {...stylex.props(layout.name)}>{data.tenantName}</strong>
            <p {...stylex.props(ui.description, layout.value)}>{review.text}</p>
            {failure && <InlineAlert tone="error" message={failure} />}
            <div {...stylex.props(ui.actions)}>
              <Button disabled={busy} data-autofocus onClick={() => show(null)}>
                Cancel
              </Button>
              <Button
                variant="danger"
                disabled={busy || stale}
                onClick={() => void confirm()}
              >
                {busy ? "Saving…" : review.submit}
              </Button>
            </div>
          </div>
        )}
      </ModalDialog>
    ),
  }
}

// Move focus into the editor even when it wraps below a long list. Return
// to the original button on cancellation and to the saved list on success.
export function useEditor<T>(data: OnCall, draft: Draft) {
  const [editing, set] = useState<T | null>(null)
  const [feedback, notify] = useState<Feedback | null>(null)
  const title = useRef<HTMLHeadingElement>(null)
  const list = useRef<HTMLHeadingElement>(null)
  const opener = useRef<HTMLElement | null>(null)
  const focus = useRef<"editor" | "list" | "button" | null>(null)
  useLayoutEffect(() => {
    const target =
      focus.current === "editor"
        ? title.current
        : focus.current === "button" && opener.current?.isConnected
          ? opener.current
          : focus.current
            ? list.current
            : null
    if (target && target.closest("[hidden]") == null) target.focus()
    focus.current = null
  }, [editing])
  function open(row: T, from: HTMLElement) {
    opener.current = from
    notify(null)
    focus.current = "editor"
    set(row)
  }
  function close(message?: string) {
    focus.current = message ? "list" : "button"
    draft.saved()
    set(null)
    if (message) {
      notify({ tone: "success", message })
      void data.refresh()
    }
  }
  return { editing, feedback, notify, title, list, open, close }
}
