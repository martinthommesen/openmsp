import { Link } from "@tanstack/react-router"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
const styles = stylex.create({
  link: {
    display: "inline-block",
    color: tokens.accent,
    fontWeight: 650,
    textUnderlineOffset: "0.2em",
    maxInlineSize: "100%",
    minHeight: "1.5rem",
  },
})
export function TicketReference({
  id,
  displayKey,
}: {
  id: string
  displayKey: string
}) {
  return (
    <Link
      to="/triage"
      search={{ item: id }}
      hash={`ticket-${id}`}
      {...stylex.props(styles.link)}
    >
      {displayKey}
    </Link>
  )
}
