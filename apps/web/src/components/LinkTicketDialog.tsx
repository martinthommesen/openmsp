import { Button, InlineAlert, ModalDialog } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useId, useState } from "react"
import { directions, linkRequest } from "../runtime/ticketLinks"
import { candidateTickets, type TicketLabel } from "../runtime/ticketSearch"
import { CommandForm } from "./CommandForm"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  choices: { margin: 0, padding: 0, borderWidth: 0, minInlineSize: 0 },
  choice: {
    display: "flex",
    alignItems: "baseline",
    gap: "0.625rem",
    padding: "0.5rem",
    minHeight: "2.75rem",
    boxSizing: "border-box",
    borderRadius: tokens.radiusSm,
    cursor: "pointer",
    ":hover": { backgroundColor: tokens.bgCanvas },
    ":has(:checked)": { backgroundColor: tokens.accentSubtle },
  },
  radio: { flexShrink: 0, margin: 0, accentColor: tokens.accent },
  summary: {
    margin: 0,
    display: "block",
    fontSize: "0.875rem",
    lineHeight: 1.45,
    overflowWrap: "anywhere",
  },
})
const limit = 5

export function LinkTicketDialog({
  ticket,
  tenant,
  tickets,
  onClose,
  submit,
  pending,
  error,
  clearError,
}: {
  ticket: TicketLabel
  tenant: string
  tickets: readonly TicketLabel[]
  onClose: () => void
  submit: (request: ReturnType<typeof linkRequest>) => void
  pending: boolean
  error: string
  clearError: () => void
}) {
  const group = useId()
  const [filter, setFilter] = useState("")
  const [chosen, setChosen] = useState("")
  const [label, setLabel] = useState("")
  const direction = directions.find((d) => d.label === label)
  const matches = candidateTickets(tickets, filter)
  const visible = matches.slice(0, limit)
  const other = visible.find((t) => t.id === chosen)
  return (
    <ModalDialog
      title="Link tickets"
      open
      onClose={onClose}
      allowBackdropDismiss={false}
      dismissDisabled={pending}
    >
      <CommandForm
        onChange={clearError}
        pending={pending}
        onSubmit={(event) => {
          event.preventDefault()
          if (other && direction && !pending)
            submit(linkRequest(ticket, other, direction))
        }}
      >
        <p {...stylex.props(styles.summary)}>
          {tenant} · <strong>{ticket.displayKey}</strong> {ticket.title}
        </p>
        <label {...stylex.props(ui.label)}>
          Relationship (required)
          <select
            data-autofocus
            required
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            {...stylex.props(ui.field)}
          >
            <option value="" disabled>
              Select a relationship
            </option>
            {directions.map((d) => (
              <option key={d.label} value={d.label}>
                {d.label}
              </option>
            ))}
          </select>
        </label>
        <label {...stylex.props(ui.label)}>
          Find another ticket
          <input
            type="search"
            autoComplete="off"
            placeholder="Ticket key, ID or title"
            value={filter}
            onChange={(e) => {
              setFilter(e.target.value)
              setChosen("")
            }}
            {...stylex.props(ui.field)}
          />
        </label>
        <fieldset {...stylex.props(styles.choices)}>
          <legend {...stylex.props(ui.controlLabel)}>
            Select a ticket (required)
          </legend>
          <p role="status" {...stylex.props(ui.meta)}>
            {matches.length === 0
              ? "No matching tickets in this tenant."
              : matches.length > limit
                ? `Showing ${limit} of ${matches.length}. Narrow your search for more results.`
                : `${matches.length} ${matches.length === 1 ? "match" : "matches"}`}
          </p>
          {visible.map((item) => (
            <label key={item.id} {...stylex.props(styles.choice)}>
              <input
                type="radio"
                name={group}
                value={item.id}
                required
                checked={chosen === item.id}
                onChange={() => setChosen(item.id)}
                {...stylex.props(styles.radio)}
              />
              <span {...stylex.props(styles.summary)}>
                <strong>{item.displayKey}</strong> {item.title}
              </span>
            </label>
          ))}
        </fieldset>
        {other && direction && (
          <p role="status" {...stylex.props(styles.summary)}>
            <strong>{ticket.displayKey}</strong> {direction.label}{" "}
            <strong>{other.displayKey}</strong>
          </p>
        )}
        {error && <InlineAlert tone="error" message={error} />}
        <div {...stylex.props(ui.actions)}>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="primary"
            type="submit"
            disabled={!direction || !other || pending}
          >
            {pending ? "Linking…" : "Link tickets"}
          </Button>
        </div>
      </CommandForm>
    </ModalDialog>
  )
}
