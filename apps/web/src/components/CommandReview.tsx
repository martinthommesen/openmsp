import { Button, ModalDialog } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import type { ReactNode } from "react"
import { ui } from "./workspace.styles"

export function CommandReview(props: {
  title: string
  action: string
  danger: boolean
  busy: boolean
  blocked: boolean
  onClose: () => void
  onConfirm: () => void
  children: ReactNode
}) {
  return (
    <ModalDialog
      open
      title={props.title}
      dismissDisabled={props.busy}
      allowBackdropDismiss={false}
      onClose={props.onClose}
    >
      <div {...stylex.props(ui.formStack, ui.wrap)}>
        {props.children}
        <div {...stylex.props(ui.actions)}>
          <Button disabled={props.busy} data-autofocus onClick={props.onClose}>
            Cancel
          </Button>
          <Button
            variant={props.danger ? "danger" : "primary"}
            disabled={props.busy || props.blocked}
            onClick={props.onConfirm}
          >
            {props.busy ? "Saving…" : props.action}
          </Button>
        </div>
      </div>
    </ModalDialog>
  )
}
