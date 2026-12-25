import { useQuery } from "@tanstack/react-query"
import { Button, InlineAlert, StatusBadge } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import {
  listTenantUsageStatements,
  type ActivePersona,
} from "../../runtime/openmsp_data"
import { formatCompliance } from "../../runtime/usage_statement"
import { ui } from "../workspace.styles"

const styles = stylex.create({
  metrics: { margin: 0, display: "grid", gap: "0.375rem" },
  value: { margin: 0, fontWeight: 600, fontVariantNumeric: "tabular-nums" },
  summary: {
    cursor: "pointer",
    fontSize: "0.875rem",
    color: tokens.textSecondary,
    paddingBlock: "0.5rem",
  },
})

export function UsageSummary({
  tenantId,
  persona,
}: {
  tenantId: string
  persona: ActivePersona
}) {
  const query = useQuery({
    queryKey: [
      "usage-statements",
      tenantId,
      persona.actorId,
      persona.role,
      "latest",
    ],
    queryFn: ({ signal }) =>
      listTenantUsageStatements({ tenantId, pageSize: 1 }, signal),
  })
  const statement = query.data?.statements[0]
  if (!statement && query.isSuccess) return null
  return (
    <section {...stylex.props(ui.panel)}>
      <div {...stylex.props(ui.panelHeader)}>
        <h2 {...stylex.props(ui.heading)}>Usage and SLA</h2>
        {statement && (
          <StatusBadge tone="neutral">{statement.billingPeriod}</StatusBadge>
        )}
      </div>
      {query.isPending && (
        <p role="status" {...stylex.props(ui.meta)}>
          Checking for a statement…
        </p>
      )}
      {query.isError && (
        <div {...stylex.props(ui.actions)}>
          <InlineAlert
            tone="error"
            message={
              statement
                ? "Could not refresh the statement. Showing the last available figures."
                : "Could not load the latest usage statement."
            }
          />
          <Button
            compact
            disabled={query.isFetching}
            onClick={() => void query.refetch()}
          >
            {query.isFetching ? "Checking statement…" : "Retry statement"}
          </Button>
        </div>
      )}
      {statement && (
        <>
          <dl {...stylex.props(styles.metrics, ui.description)}>
            {[
              ["SLA compliance", formatCompliance(statement)],
              ["Active seats", String(statement.activeSubjectSeats)],
              ["Work items", String(statement.workItemsTotal)],
              ["Minutes in breach", String(statement.slaBreachedMinutesTotal)],
            ].map(([label, value]) => (
              <div key={label} {...stylex.props(ui.rowBetween)}>
                <dt>{label}</dt>
                <dd {...stylex.props(styles.value)}>{value}</dd>
              </div>
            ))}
          </dl>
          <details>
            <summary {...stylex.props(styles.summary)}>
              Statement details
            </summary>
            <p {...stylex.props(ui.meta)}>
              TMF635 v5 · Revision {String(statement.statementRevision)} ·
              Signed with OpenBao HMAC
            </p>
            <p {...stylex.props(ui.meta, ui.wrap)}>
              JCS SHA-256 <code>{statement.jcsStatementSha256}</code>
            </p>
          </details>
        </>
      )}
    </section>
  )
}
