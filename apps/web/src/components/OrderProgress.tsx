import { OrderItemAction } from "@openmsp/rpc-contracts"
import { StatusBadge } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"

import {
  workItemStateLabel,
  workItemTone,
  type WorkItemRow,
} from "../runtime/openmsp_data"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  progress: {
    minInlineSize: 0,
    overflowWrap: "anywhere",
  },
  summary: {
    color: tokens.textSecondary,
    fontSize: "0.875rem",
    fontWeight: 550,
    inlineSize: "fit-content",
    paddingBlock: { default: "0.5rem", "@media (pointer: coarse)": "0.75rem" },
    cursor: "pointer",
  },
  lines: {
    paddingInlineStart: "1.25rem",
    marginBlock: 0,
    fontSize: "0.875rem",
  },
  item: {
    paddingBlock: "0.375rem",
  },
})

const actionLabels: Partial<Record<OrderItemAction, string>> = {
  [OrderItemAction.ADD]: "Add",
  [OrderItemAction.MODIFY]: "Modify",
  [OrderItemAction.DELETE]: "Delete",
  [OrderItemAction.NO_CHANGE]: "Verify",
}

export function OrderProgress({
  order,
  expanded = false,
}: {
  order: WorkItemRow
  expanded?: boolean
}) {
  const count = order.orderItems.length
  if (!count)
    return (
      <span {...stylex.props(ui.meta)}>
        Service order · Item details unavailable
      </span>
    )
  return (
    <details {...stylex.props(styles.progress)} open={expanded}>
      <summary {...stylex.props(styles.summary)}>
        Service order · {count} {count === 1 ? "item" : "items"}
      </summary>
      {order.lifecycleState === "COMPENSATION_FAILED" ? (
        <p {...stylex.props(ui.description)}>
          Some changes may still be in place. Check with support before placing
          another order.
        </p>
      ) : null}
      <ol {...stylex.props(styles.lines)}>
        {order.orderItems.map(({ itemCode, orderAction, itemState }) => (
          <li key={itemCode} {...stylex.props(styles.item)}>
            <div {...stylex.props(ui.rowBetween)}>
              <span>
                {actionLabels[orderAction]} {itemCode}
              </span>
              <StatusBadge tone={workItemTone(itemState)}>
                {workItemStateLabel(itemState)}
              </StatusBadge>
            </div>
          </li>
        ))}
      </ol>
    </details>
  )
}
