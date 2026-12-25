import { useState } from "react"
import { Button, InlineAlert, LiveStatusRegion } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { ValidatedField } from "../ValidatedField"
import { ui } from "../workspace.styles"
import { ServiceAssociation, type ServiceSelection } from "./Subscriptions"

export interface SupportDraft {
  readonly supportTitle: string
  readonly supportDescription: string
  readonly affectedService: string
}

export function TicketComposer({
  draft,
  service,
  pending,
  error,
  onEdit,
  onDismiss,
  onSubmit,
}: {
  draft: SupportDraft
  service: ServiceSelection
  pending: boolean
  error: string | undefined
  onEdit: (patch: Partial<SupportDraft>) => void
  onDismiss: () => void
  onSubmit: () => Promise<void>
}) {
  const [notice, announce] = useState("")
  return (
    <form
      method="post"
      aria-label="Open a support ticket"
      aria-busy={pending}
      onSubmit={(e) => {
        e.preventDefault()
        void onSubmit()
      }}
      {...stylex.props(ui.formStack)}
    >
      <LiveStatusRegion message={notice} />
      <ValidatedField
        label="Support Ticket Summary"
        name="title"
        kind="text"
        disabled={pending}
        placeholder="API gateway timeout in staging"
        value={draft.supportTitle}
        onChange={(supportTitle) => {
          announce("")
          onEdit({ supportTitle })
        }}
        announce={announce}
      />
      <label {...stylex.props(ui.label)}>
        <span>Impact &amp; Reproduction Details (optional)</span>
        <textarea
          name="description"
          disabled={pending}
          value={draft.supportDescription}
          onChange={(e) => onEdit({ supportDescription: e.target.value })}
          placeholder="Who’s affected? Include steps to reproduce the problem."
          {...stylex.props(ui.field, ui.textarea)}
        />
      </label>
      <ServiceAssociation
        label="Affected service"
        selection={service}
        disabled={pending}
        onChange={(affectedService) => onEdit({ affectedService })}
      />
      {error && (
        <InlineAlert tone="error" message={error} onDismiss={onDismiss} />
      )}
      <div {...stylex.props(ui.rowBetween)}>
        <p {...stylex.props(ui.meta, ui.grow)}>
          Only a summary is required. Anyone with ticket access can read these
          details.
        </p>
        <Button
          type="submit"
          variant="primary"
          disabled={pending || !!service.problem}
        >
          {pending ? "Opening ticket…" : "Create Support Ticket"}
        </Button>
      </div>
    </form>
  )
}
