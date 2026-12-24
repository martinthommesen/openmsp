import { AutonomyTier } from "@openmsp/rpc-contracts"
import { Button, ModalDialog } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import type { ReactNode } from "react"
import type { ruleValues } from "../runtime/catalog"
import type { useDraft } from "./TenantWorkspace"
import { ui } from "./workspace.styles"

export type DraftTracker = ReturnType<typeof useDraft>

const styles = stylex.create({
  summary: {
    minHeight: "2.5rem",
    lineHeight: "2.5rem",
    fontSize: "0.875rem",
    fontWeight: 550,
    cursor: "pointer",
    color: tokens.textPrimary,
  },
  section: {
    borderTopColor: tokens.borderDefault,
    borderTopStyle: "solid",
    borderTopWidth: "1px",
  },
})

const codeProps = {
  spellCheck: false,
  autoCorrect: "off",
  autoCapitalize: "none",
} as const

export function JsonField({
  label,
  value,
  onChange,
  required,
}: {
  label: string
  value: string
  onChange: (value: string) => void
  required?: boolean
}) {
  return (
    <label {...stylex.props(ui.label)}>
      {label}
      <textarea
        {...codeProps}
        value={value}
        required={required}
        rows={4}
        onChange={(event) => onChange(event.target.value)}
        {...stylex.props(ui.field, ui.textarea, ui.codeInput)}
      />
    </label>
  )
}

const expressions = {
  uiVisibilityExpr: "Visibility",
  priorityCalcExpr: "Priority",
  teamRoutingExpr: "Team routing",
  transitionGuardExpr: "Transition guard",
}

type Rules = ReturnType<typeof ruleValues>
export function BlueprintRules({
  value,
  onChange,
  children,
}: {
  value: Rules
  onChange: (rules: Rules) => void
  children?: ReactNode
}) {
  const count = Object.values(value).filter((v) => v.trim()).length
  return (
    <details {...stylex.props(styles.section)}>
      <summary {...stylex.props(styles.summary)}>
        {children ? "Form layout and CEL rules" : "CEL rules"}
        {count > 0 ? ` (${count})` : ""}
      </summary>
      <div {...stylex.props(ui.formStack)}>
        {children ?? (
          <p {...stylex.props(ui.meta)}>
            Visibility and transition checks must pass both sets of rules. A new
            priority or routing expression replaces the base expression.
          </p>
        )}
        {(Object.keys(expressions) as (keyof Rules)[]).map((key) => (
          <label key={key} {...stylex.props(ui.label)}>
            {children
              ? expressions[key]
              : "Override " + expressions[key].toLowerCase()}{" "}
            expression
            <input
              {...codeProps}
              value={value[key]}
              onChange={(e) => onChange({ ...value, [key]: e.target.value })}
              {...stylex.props(ui.field, ui.codeInput)}
            />
          </label>
        ))}
      </div>
    </details>
  )
}

const levels = [
  [AutonomyTier.AUTONOMY_TIER_DISABLED, "Disabled"],
  [AutonomyTier.AUTONOMY_TIER_0_OBSERVE, "0 · Observe"],
  [AutonomyTier.AUTONOMY_TIER_1_SUPERVISED, "1 · Supervised"],
  [AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT, "2 · Catalog autopilot"],
  [AutonomyTier.AUTONOMY_TIER_3_AUTONOMOUS, "3 · Autonomous"],
] as const

export function AutonomyLimit({
  value,
  maximum,
  onChange,
}: {
  value: AutonomyTier
  maximum?: AutonomyTier
  onChange: (value: AutonomyTier) => void
}) {
  return (
    <label {...stylex.props(ui.label, ui.grow)}>
      {maximum === undefined ? "Maximum autonomy" : "Autonomy cap"}
      <select
        value={value}
        onChange={(e) => onChange(Number(e.target.value))}
        {...stylex.props(ui.field)}
      >
        {maximum !== undefined ? (
          <option value={0}>Use blueprint limit</option>
        ) : null}
        {levels.map(([level, label]) =>
          maximum === undefined || level <= maximum || level === value ? (
            <option
              key={level}
              value={level}
              disabled={maximum !== undefined && level > maximum}
            >
              {label}
            </option>
          ) : null,
        )}
      </select>
    </label>
  )
}

export function ConfirmChange({
  title,
  action,
  onCancel,
  onConfirm,
  children,
}: {
  title: string
  action: string
  onCancel: () => void
  onConfirm: () => void
  children: ReactNode
}) {
  return (
    <ModalDialog
      open
      title={title}
      onClose={onCancel}
      allowBackdropDismiss={false}
    >
      <div {...stylex.props(ui.formStack)}>
        <div {...stylex.props(ui.description)}>{children}</div>
        <div {...stylex.props(ui.actions)}>
          <Button data-autofocus="true" onClick={onCancel}>
            Cancel
          </Button>
          <Button variant="danger" onClick={onConfirm}>
            {action}
          </Button>
        </div>
      </div>
    </ModalDialog>
  )
}
