import { InlineAlert } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import type { FetchStatus } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { CommandReview } from "./CommandReview"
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
    <CommandReview
      title={`${action} ${source} role?`}
      action={failed ? "Retry" : `${action} role`}
      danger={removing}
      busy={busy}
      blocked={stale || checking}
      onClose={props.onClose}
      onConfirm={props.onConfirm}
    >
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
    </CommandReview>
  )
}
