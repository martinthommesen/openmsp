import * as stylex from "@stylexjs/stylex"
import { useId, useMemo } from "react"
import { zones } from "../runtime/zoned_time"
import { ui } from "./workspace.styles"

export function TimeZoneField({
  label = "Time zone",
  value,
  onChange,
}: {
  label?: string
  value: string
  onChange: (zone: string) => void
}) {
  const id = useId()
  const choices = useMemo(() => zones(), [])
  const options = useMemo(
    () =>
      choices.map((z) => (
        <option key={z} value={z}>
          {z}
        </option>
      )),
    [choices],
  )
  return (
    <label htmlFor={id} {...stylex.props(ui.label)}>
      {label}
      <select
        id={id}
        name="zone"
        value={value}
        onChange={(e) => onChange(e.currentTarget.value)}
        {...stylex.props(ui.field, ui.full)}
      >
        {!choices.includes(value) && <option value={value}>{value}</option>}
        {options}
      </select>
    </label>
  )
}
