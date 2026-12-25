import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"

export const schedule = stylex.create({
  group: {
    minInlineSize: 0,
    margin: 0,
    padding: 0,
    borderWidth: 0,
    paddingTop: "0.5rem",
  },
  legend: {
    padding: 0,
    fontSize: "0.875rem",
    fontWeight: 650,
    color: tokens.textPrimary,
  },
  divider: {
    borderTopWidth: "1px",
    borderTopColor: tokens.borderDefault,
    borderTopStyle: "solid",
    paddingTop: "0.75rem",
  },
  fields: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit,minmax(min(100%, 11rem),1fr))",
    gap: "0.625rem",
  },
  line: {
    minInlineSize: 0,
    fontSize: "0.875rem",
    lineHeight: 1.5,
    margin: 0,
    fontVariantNumeric: "tabular-nums",
  },
  detail: {
    display: "grid",
    gap: "0.25rem",
  },
})
