import { Button, InlineAlert, ModalDialog } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import type { FetchStatus } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { directory } from "./directory.styles"
import { ui } from "./workspace.styles"

export function RoleCheckPaused() {
  return (
    <InlineAlert
      tone="warning"
      message="Waiting for a connection to check current assignments."
    />
  )
}

export function RoleReview(props: {
  source: "direct" | "group"
  removing: boolean
  fetchStatus: FetchStatus
  busy: boolean
  stale: boolean
  failed: boolean
  onClose: () => void
  onConfirm: () => void
  children: ReactNode
}) {
  const { source, removing, fetchStatus, busy, stale, failed } = props
  const checking = fetchStatus !== "idle"
  const action = removing ? "Remove" : "Assign"
  return (
    <ModalDialog
      open
      title={`${action} ${source} role?`}
      dismissDisabled={busy}
      allowBackdropDismiss={false}
      onClose={props.onClose}
    >
      <div {...stylex.props(ui.formStack, directory.wrap)}>
        {props.children}
        {!busy && fetchStatus === "paused" ? (
          <RoleCheckPaused />
        ) : !busy && checking ? (
          <p role="status" {...stylex.props(ui.meta)}>
            Checking current assignments…
          </p>
        ) : !busy && stale ? (
          <InlineAlert
            tone="warning"
            message="The assignment changed or could not be verified. Close this dialog and check the current list."
          />
        ) : failed ? (
          <InlineAlert
            tone="error"
            message="The change could not be confirmed. Retry this request or close the dialog and refresh the list."
          />
        ) : null}
        <div {...stylex.props(ui.actions)}>
          <Button disabled={busy} data-autofocus onClick={props.onClose}>
            Cancel
          </Button>
          <Button
            variant={removing ? "danger" : "primary"}
            disabled={busy || stale || checking}
            onClick={props.onConfirm}
          >
            {busy ? "Saving…" : failed ? "Retry" : `${action} role`}
          </Button>
        </div>
      </div>
    </ModalDialog>
  )
}
