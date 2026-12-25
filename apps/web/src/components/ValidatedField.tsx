import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useCallback, useId, useRef, useLayoutEffect, useState } from "react"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  group: {
    ":has(:user-invalid)": { color: tokens.criticalText },
  },
  detail: { fontWeight: 400, overflowWrap: "anywhere" },
  problem: { overflowWrap: "anywhere" },
  input: {
    ":user-invalid": { borderColor: tokens.criticalText },
  },
  json: { fontFamily: tokens.fontMono, lineHeight: 1.5 },
})

type Field = HTMLInputElement | HTMLTextAreaElement

type Props = {
  label: string
  name?: string
  disabled?: boolean
  value: string
  onChange: (value: string) => void
  announce: (message: string) => void
  kind?: "text" | "url" | "json" | "identifier"
  hint?: string | undefined
  placeholder?: string | undefined
  optional?: boolean
  problem?: string | undefined
}

// Let assistive technology finish reading the control that just received
// focus. Cancel a pending message when it is corrected or submission moves focus.
export function useFieldFeedback(announce: (message: string) => void) {
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  const pending = useRef<AbortController | null>(null)
  const cancel = useCallback(() => {
    clearTimeout(timer.current)
    pending.current?.abort()
    pending.current = null
  }, [])
  // A pointer press blurs the previous field before click. Inserting an
  // error in between can move the intended target out from under the pointer.
  const afterPress = (show: () => void) => {
    if (!document.documentElement.matches(":active")) return show()
    cancel()
    const press = new AbortController()
    pending.current = press
    const release = () => {
      press.abort()
      requestAnimationFrame(() => {
        if (pending.current !== press) return
        pending.current = null
        show()
      })
    }
    const options = { signal: press.signal, capture: true }
    window.addEventListener("pointerup", release, options)
    window.addEventListener("pointercancel", release, options)
    window.addEventListener("mouseup", release, options)
    window.addEventListener("blur", release, { signal: press.signal })
  }
  useLayoutEffect(() => cancel, [cancel])
  const schedule = useCallback(
    (label: string, message: string) => {
      cancel()
      announce("")
      const text = message.includes(label) ? message : label + ". " + message
      timer.current = setTimeout(() => announce(text), 500)
    },
    [announce, cancel],
  )
  return { schedule, cancel, afterPress }
}

export function ValidatedField({
  label,
  name,
  disabled,
  value,
  onChange,
  announce,
  hint,
  kind = "identifier",
  optional,
  problem,
  placeholder,
}: Props) {
  const id = useId()
  const field = useRef<Field | null>(null)
  const { schedule, cancel, afterPress } = useFieldFeedback(announce)
  const [shown, setShown] = useState(false)
  const error =
    (!optional && !value.trim() ? label + " is required." : problem) ?? ""
  const invalid = shown && !!error
  const hintId = id + "-hint"
  const errorId = id + "-error"

  useLayoutEffect(() => {
    const el = field.current
    if (!el) return
    el.setCustomValidity(error)
    if (!error) setShown(false)
    else if (el.matches(":user-invalid")) setShown(true)
    return cancel
  }, [value, error, cancel])

  const control = {
    id,
    name,
    disabled,
    value,
    required: !optional,
    placeholder,
    ...(kind === "text"
      ? {}
      : { spellCheck: false, autoCapitalize: "none", autoCorrect: "off" }),
    ref: (el: Field | null) => {
      field.current = el
    },
    "aria-invalid": invalid,
    "aria-describedby":
      [hint && hintId, invalid && errorId].filter(Boolean).join(" ") ||
      undefined,
    onInvalid: () => {
      // Native validation must be able to focus a collapsed control.
      const details = field.current?.closest("details")
      if (details) details.open = true
      cancel()
      setShown(true)
    },
    onBlur: () => {
      if (error && field.current?.matches(":user-invalid")) {
        afterPress(() => {
          setShown(true)
          schedule(label, error)
        })
      }
    },
    onChange: (event: React.ChangeEvent<Field>) => onChange(event.target.value),
  }
  return (
    <div {...stylex.props(ui.label, styles.group)}>
      <label htmlFor={id}>
        {label}
        {optional ? " (optional)" : null}
      </label>
      {hint && (
        <span id={hintId} {...stylex.props(ui.meta, styles.detail)}>
          {hint}
        </span>
      )}
      {invalid && (
        <span id={errorId} {...stylex.props(ui.error, styles.problem)}>
          {error}
        </span>
      )}
      {kind === "json" ? (
        <textarea
          {...control}
          rows={6}
          {...stylex.props(ui.field, ui.textarea, styles.input, styles.json)}
        />
      ) : (
        <input
          {...control}
          type={kind === "identifier" ? "text" : kind}
          {...stylex.props(ui.field, ui.full, styles.input)}
        />
      )}
    </div>
  )
}
