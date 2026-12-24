import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import React from "react"

import { ui } from "./workspace.styles"

const styles = stylex.create({
  page: {
    minBlockSize: "100dvh",
    display: "grid",
    gridTemplateColumns: "minmax(0, 28rem)",
    placeContent: "center",
    padding: "clamp(1rem, 4vw, 2rem)",
    backgroundColor: tokens.bgCanvas,
  },
  card: {
    padding: "clamp(1rem, 5vw, 2rem)",
    gap: "1rem",
    overflowWrap: "anywhere",
  },
  title: {
    margin: 0,
    lineHeight: 1.2,
    fontSize: "clamp(1.25rem, 4vw, 1.5rem)",
    fontWeight: 650,
    letterSpacing: "-0.02em",
    textWrap: "balance",
  },
  body: {
    margin: 0,
    fontSize: "0.9375rem",
    lineHeight: 1.5,
    color: tokens.textSecondary,
  },
})

export function SessionPage(props: {
  title: string
  description?: string
  children?: React.ReactNode
}) {
  return (
    <main {...stylex.props(styles.page)}>
      <section {...stylex.props(ui.panel, styles.card)}>
        <h1 {...stylex.props(styles.title)}>{props.title}</h1>
        {props.description && (
          <p {...stylex.props(styles.body)}>{props.description}</p>
        )}
        {props.children}
      </section>
    </main>
  )
}
