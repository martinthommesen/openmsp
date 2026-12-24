import { isMspRole } from "../runtime/persona"
import { toJsonString } from "@bufbuild/protobuf"
import { timestampDate } from "@bufbuild/protobuf/wkt"
import { Code } from "@connectrpc/connect"
import {
  RpcCallError,
  TenantUsageStatementSchema,
  type TenantUsageStatement,
} from "@openmsp/rpc-contracts"
import {
  Button,
  InlineAlert,
  ModalDialog,
  ResponsiveTableRegion,
  SortableTh,
  VisuallyHidden,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query"
import React, { useEffect, useId, useRef, useState } from "react"

import { useShellContext } from "../router"
import {
  listTenantUsageStatements,
  runWithResilientRpc,
  verifyUsageStatementSignature,
} from "../runtime/openmsp_data"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import {
  billingPeriodPattern,
  formatCompliance,
  formatSignedStatementCsv,
  requireSignedStatement,
  validBillingPeriod,
  verificationMatches,
} from "../runtime/usage_statement"
import type { useDraft } from "./TenantWorkspace"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  historyCell: {
    paddingInline: {
      default: "0.75rem",
      "@container (inline-size < 24rem)": "0.375rem",
    },
    overflowWrap: "anywhere",
  },
  volume: { display: "block" },
  period: { whiteSpace: "nowrap", fontVariantNumeric: "tabular-nums" },
  metric: {
    display: "flex",
    flexDirection: "column",
    gap: "0.125rem",
    paddingBlock: "0.375rem",
    fontVariantNumeric: "tabular-nums",
    overflowWrap: "anywhere",
  },
  metricValue: {
    fontSize: "1.125rem",
    fontWeight: 650,
    color: tokens.textPrimary,
  },
  evidence: {
    maxInlineSize: "100%",
    cursor: "pointer",
    fontSize: "0.875rem",
    fontWeight: 550,
    paddingBlock: "0.375rem",
  },
  csv: { whiteSpace: "pre-wrap", margin: 0 },
})

export function useUsageHistory(tenantId: string) {
  const { persona } = useShellContext()
  const query = useInfiniteQuery({
    queryKey: [
      "usage-statements",
      tenantId,
      persona.actorId,
      persona.role,
      "history",
    ],
    enabled: Boolean(tenantId),
    initialPageParam: "",
    queryFn: ({ pageParam, signal }) =>
      listTenantUsageStatements(
        { tenantId, pageSize: 50, pageToken: pageParam },
        signal,
      ),
    getNextPageParam: (lastPage) => lastPage.page?.nextPageToken || undefined,
  })
  const pages = query.data?.pages ?? []
  const statements = pages.flatMap((page) => page.statements)
  const total = Math.max(
    statements.length,
    Number(pages.at(-1)?.page?.totalCount ?? 0n),
  )
  return { query, statements, total }
}

type Draft = ReturnType<typeof useDraft>

export function UsageStatements({
  history,
  tenantId,
  tenantName,
  draft,
}: {
  readonly history: ReturnType<typeof useUsageHistory>
  readonly tenantId: string
  readonly tenantName: string
  readonly draft: Draft
}) {
  const caption = useId()
  const { persona } = useShellContext()
  const { query, statements, total } = history
  const [selection, select] = useState("")
  const selected = statements.find((s) => s.id === selection) ?? statements[0]
  return (
    <div {...stylex.props(ui.columns)}>
      <section {...stylex.props(ui.panel)}>
        <div {...stylex.props(ui.panelHeader)}>
          <h2 {...stylex.props(ui.heading)}>
            Signed TMF635 Usage &amp; SLA Statements ({statements.length}
            {total > statements.length ? " of " + total : ""})
          </h2>
          <Button
            compact
            disabled={query.isFetching || !tenantId}
            onClick={() => void query.refetch()}
          >
            {query.isFetching && !query.isFetchingNextPage
              ? "Refreshing…"
              : "Refresh statements"}
          </Button>
        </div>
        {query.isError ? (
          <InlineAlert
            tone="error"
            message={
              query.error.message || "Could not refresh billing statements."
            }
          />
        ) : null}
        {tenantId && !statements.length && query.isSuccess ? (
          <p {...stylex.props(ui.description)}>
            No statements have been issued for {tenantName}.
          </p>
        ) : null}
        {statements.length ? (
          <ResponsiveTableRegion ariaLabelledBy={caption} maxHeight="20rem">
            <table {...stylex.props(ui.table)}>
              <VisuallyHidden as="caption" id={caption}>
                Select a billing period to inspect its signed statement.
              </VisuallyHidden>
              <thead>
                <tr>
                  <SortableTh label="Period" sortDirection="none" />
                  <SortableTh label="Usage" sortDirection="none" />
                  <SortableTh label="SLA" sortDirection="none" />
                </tr>
              </thead>
              <tbody>
                {statements.map((statement) => (
                  <tr
                    key={statement.id}
                    {...stylex.props(
                      ui.tableRow,
                      statement === selected && ui.selectedRow,
                    )}
                  >
                    <td {...stylex.props(ui.cell, styles.historyCell)}>
                      <Button
                        compact
                        aria-pressed={selected === statement}
                        onClick={() => select(statement.id)}
                      >
                        <span>
                          <span {...stylex.props(styles.period)}>
                            {statement.billingPeriod}
                          </span>{" "}
                          <span {...stylex.props(styles.period)}>
                            rev {String(statement.statementRevision)}
                          </span>
                        </span>
                      </Button>
                    </td>
                    <td {...stylex.props(ui.cell, styles.historyCell)}>
                      <span {...stylex.props(styles.volume)}>
                        {String(statement.activeSubjectSeats)} seats
                      </span>
                      <span {...stylex.props(styles.volume)}>
                        {String(statement.workItemsTotal)} items
                      </span>
                    </td>
                    <td {...stylex.props(ui.cell, styles.historyCell)}>
                      {formatCompliance(statement)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ResponsiveTableRegion>
        ) : null}
        {query.hasNextPage ? (
          <Button
            disabled={query.isFetching}
            onClick={() => void query.fetchNextPage()}
          >
            {query.isFetchingNextPage
              ? "Loading older statements…"
              : "Load Older Statements"}
          </Button>
        ) : null}
        {isMspRole(persona.role) ? (
          <GenerateStatement
            tenantId={tenantId}
            tenantName={tenantName}
            statements={statements}
            draft={draft}
            select={select}
          />
        ) : null}
      </section>
      {selected ? (
        <StatementDetails
          key={toJsonString(TenantUsageStatementSchema, selected)}
          statement={selected}
        />
      ) : null}
    </div>
  )
}

function GenerateStatement({
  tenantId,
  tenantName,
  statements,
  draft,
  select,
}: {
  readonly tenantId: string
  readonly tenantName: string
  readonly statements: readonly TenantUsageStatement[]
  readonly draft: Draft
  readonly select: (id: string) => void
}) {
  const { persona } = useShellContext()
  const client = useQueryClient()
  const periodInput = useId()
  const [period, setPeriod] = useState(() =>
    new Date().toISOString().slice(0, 7),
  )
  const [confirming, setConfirming] = useState(false)
  const [error, setError] = useState("")
  const [success, setSuccess] = useState("")
  const commands = useCommandAttempts(persona.actorId)
  const pending = commands.pending("issue") || commands.pending("revise")

  async function generate(allowNewRevision: boolean) {
    if (pending || !tenantId) return
    setError("")
    setSuccess("")
    try {
      const issued = await commands.run(
        allowNewRevision ? "revise" : "issue",
        { tenantId, billingPeriod: period, allowNewRevision },
        async (request, signal) => {
          const result = await runWithResilientRpc(
            "CatalogService.GenerateTenantUsageStatement",
            (c, rpcSignal) =>
              c.catalog.generateTenantUsageStatement(request, {
                signal: rpcSignal,
              }),
            signal,
          )
          return requireSignedStatement(result.statement, tenantId, period)
        },
      )
      if (!issued) return
      setConfirming(false)
      draft.saved()
      select(issued.id)
      setSuccess(
        "Issued " +
          period +
          " revision " +
          issued.statementRevision +
          " for " +
          tenantName +
          ".",
      )
      await client.invalidateQueries({
        queryKey: ["usage-statements", tenantId],
      })
    } catch (err) {
      if (
        !allowNewRevision &&
        err instanceof RpcCallError &&
        err.code === Code.AlreadyExists
      ) {
        setConfirming(true)
        return
      }
      setError(
        err instanceof Error
          ? err.message
          : "Could not issue this statement. Retry with the same month.",
      )
    }
  }
  function submit(event: React.FormEvent) {
    event.preventDefault()
    if (!tenantId || pending) return
    setSuccess("")
    setError("")
    if (!validBillingPeriod(period)) {
      setError("Enter a valid UTC billing month from 0001-01 through 9999-11.")
      return
    }
    if (statements.some((s) => s.billingPeriod === period)) {
      setConfirming(true)
      return
    }
    void generate(false)
  }
  function close() {
    if (pending) return
    setConfirming(false)
    setError("")
  }
  return (
    <>
      <h3 {...stylex.props(ui.heading)}>Generate Billing Period Statement</h3>
      <form
        onChange={draft.edit}
        onSubmit={submit}
        {...stylex.props(ui.formStack)}
      >
        <label htmlFor={periodInput} {...stylex.props(ui.label)}>
          <span>Billing Period (YYYY-MM UTC)</span>
          <input
            id={periodInput}
            type="text"
            required
            pattern={billingPeriodPattern}
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            disabled={pending || !tenantId}
            value={period}
            onChange={(event) => {
              setPeriod(event.target.value)
              setError("")
              setSuccess("")
            }}
            {...stylex.props(ui.field, ui.full)}
          />
        </label>
        <p {...stylex.props(ui.description)}>
          An open month includes only activity recorded so far. Issue another
          revision after month end for final totals.
        </p>
        <div>
          <Button
            type="submit"
            variant="primary"
            disabled={!tenantId || pending}
          >
            {pending ? "Generating…" : "Generate Signed Statement"}
          </Button>
        </div>
        {success ? <InlineAlert tone="healthy" message={success} /> : null}
        {error && !confirming ? (
          <InlineAlert tone="error" message={error} />
        ) : null}
      </form>
      <ModalDialog
        open={confirming}
        title="Create New Usage Statement Revision?"
        onClose={close}
        allowBackdropDismiss={false}
      >
        <div {...stylex.props(ui.formStack)}>
          <p {...stylex.props(ui.description)}>
            <strong>{tenantName}</strong> has a signed statement for{" "}
            <strong>{period}</strong>. This will recalculate usage and sign a
            new, permanent revision. Earlier revisions stay available.
          </p>
          {error ? <InlineAlert tone="error" message={error} /> : null}
          <div {...stylex.props(ui.actions)}>
            <Button data-autofocus="true" disabled={pending} onClick={close}>
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={pending}
              onClick={() => void generate(true)}
            >
              {pending ? "Creating revision…" : "Create New Revision"}
            </Button>
          </div>
        </div>
      </ModalDialog>
    </>
  )
}

function StatementDetails({
  statement: s,
}: {
  readonly statement: TenantUsageStatement
}) {
  const [verification, setVerification] = useState<
    "idle" | "pending" | "verified" | "failed"
  >("idle")
  const [error, setError] = useState("")
  const [csv, setCsv] = useState("")
  const [downloadError, setDownloadError] = useState(false)
  const request = useRef<AbortController | null>(null)
  useEffect(() => () => request.current?.abort(), [])
  const label = s.billingPeriod + " rev " + s.statementRevision
  const verifyLabel =
    verification === "verified"
      ? "HMAC Verified"
      : verification === "pending"
        ? "Verifying…"
        : "Verify HMAC"
  async function verify() {
    if (request.current) return
    const controller = new AbortController()
    request.current = controller
    setVerification("pending")
    setError("")
    try {
      const response = await verifyUsageStatementSignature(
        { tenantId: s.tenantId, statementId: s.id },
        controller.signal,
      )
      if (controller.signal.aborted) return
      if (!verificationMatches(s, response)) {
        throw new Error(
          "Verification FAILED for " +
            label +
            ". Refresh statements and verify this revision again before using it.",
        )
      }
      setVerification("verified")
    } catch (err) {
      if (controller.signal.aborted) return
      setVerification("failed")
      setError(
        err instanceof Error
          ? err.message
          : "Statement verification failed. Try again.",
      )
    } finally {
      request.current = null
    }
  }
  function download() {
    const text = formatSignedStatementCsv(s)
    setDownloadError(false)
    setCsv(text)
    try {
      const url = URL.createObjectURL(
        new Blob([text], { type: "text/csv;charset=utf-8" }),
      )
      try {
        const link = document.createElement("a")
        link.href = url
        link.download =
          "openmsp-tmf635-" +
          s.tenantId +
          "-" +
          s.billingPeriod +
          "-rev" +
          s.statementRevision +
          ".csv"
        link.click()
      } finally {
        URL.revokeObjectURL(url)
      }
    } catch {
      setDownloadError(true)
    }
  }
  const metrics = [
    ["Active Subject Seats", s.activeSubjectSeats],
    ["Work Items", s.workItemsTotal],
    [
      "SLA Timers Met",
      s.slaEvaluatedCount === 0n
        ? "None evaluated"
        : s.slaMetCount + " of " + s.slaEvaluatedCount,
    ],
    ["SLA Breached Minutes", s.slaBreachedMinutesTotal],
    ["Autonomous Agent Runs", s.agentTier2Tier3AutonomousCount],
    ["Total Agent Runs", s.agentExecutionsTotal],
    ["Discovered SID Nodes", s.discoveredSidResourcesCount],
    ["Model Tokens", s.llmPromptTokensTotal + s.llmCompletionTokensTotal],
  ] as const
  return (
    <section {...stylex.props(ui.panel)}>
      <div {...stylex.props(ui.panelHeader)}>
        <h2 {...stylex.props(ui.heading)}>Statement {label}</h2>
        <div {...stylex.props(ui.actions)}>
          <Button
            compact
            variant={verification === "verified" ? "secondary" : "primary"}
            disabled={verification === "pending"}
            aria-label={verifyLabel + " for " + label}
            onClick={() => void verify()}
          >
            {verifyLabel}
          </Button>
          <Button
            compact
            aria-label={"Export CSV for " + label}
            onClick={download}
          >
            Export CSV
          </Button>
        </div>
      </div>
      {verification === "verified" ? (
        <InlineAlert
          tone="healthy"
          message={"OpenBao signature and digest match " + label + "."}
        />
      ) : null}
      {error ? <InlineAlert tone="error" message={error} /> : null}
      <div {...stylex.props(ui.metrics)}>
        {metrics.map(([name, value]) => (
          <div key={name} {...stylex.props(styles.metric)}>
            <span {...stylex.props(ui.meta)}>{name}</span>
            <span {...stylex.props(styles.metricValue)}>{String(value)}</span>
          </div>
        ))}
      </div>
      <details>
        <summary {...stylex.props(styles.evidence)}>
          Signed document details
        </summary>
        <div {...stylex.props(ui.formStack)}>
          {s.generatedAt ? (
            <div {...stylex.props(ui.mono)}>
              Issued {timestampDate(s.generatedAt).toISOString()}
            </div>
          ) : null}
          <div {...stylex.props(ui.mono)}>Statement ID {s.id}</div>
          <div {...stylex.props(ui.mono)}>Schema {s.statementSchema}</div>
          <div {...stylex.props(ui.mono)}>
            JCS SHA-256 {s.jcsStatementSha256}
          </div>
          <div {...stylex.props(ui.mono)}>
            OpenBao HMAC {s.openbaoTransitHmac}
          </div>
        </div>
      </details>
      {csv ? (
        <div {...stylex.props(ui.formStack)}>
          <strong>CSV preview for {label}</strong>
          {downloadError ? (
            <InlineAlert
              tone="error"
              message="Download could not start. Copy the CSV preview below."
            />
          ) : null}
          <pre {...stylex.props(ui.mono, styles.csv)}>{csv}</pre>
        </div>
      ) : null}
    </section>
  )
}
