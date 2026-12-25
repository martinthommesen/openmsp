import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useId, useRef, useLayoutEffect, useState } from "react"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  group: {
    ":has(:user-invalid)": { color: tokens.criticalText },
  },
  detail: { fontWeight: 400, overflowWrap: "anywhere" },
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
  const announcement = useRef<ReturnType<typeof setTimeout> | undefined>(
    undefined,
  )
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
    return () => clearTimeout(announcement.current)
  }, [value, error])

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
      clearTimeout(announcement.current)
      setShown(true)
    },
    onBlur: () => {
      if (error && field.current?.matches(":user-invalid")) {
        setShown(true)
        clearTimeout(announcement.current)
        announcement.current = setTimeout(() => announce(error), 500)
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
      {invalid && (
        <span id={errorId} {...stylex.props(ui.error)}>
          {error}
        </span>
      )}
    </div>
  )
}
