import * as stylex from "@stylexjs/stylex"
import type { ComponentProps } from "react"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  fields: { margin: 0, padding: 0, borderWidth: 0, minInlineSize: 0 },
})

export function CommandForm({
  pending,
  children,
  ...props
}: Pick<ComponentProps<"form">, "children" | "onChange" | "onSubmit"> & {
  pending: boolean
}) {
  return (
    <form aria-busy={pending} {...props}>
      <fieldset
        disabled={pending}
        {...stylex.props(ui.formStack, styles.fields)}
      >
        {children}
      </fieldset>
    </form>
  )
}
