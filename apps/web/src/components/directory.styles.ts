import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
export const directory = stylex.create({
  header: {
    minBlockSize: { default: "2rem", "@media (pointer: coarse)": "2.75rem" },
    boxSizing: "content-box",
  },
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
})
