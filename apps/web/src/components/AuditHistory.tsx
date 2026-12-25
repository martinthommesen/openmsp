import { type AuditSeal } from "@openmsp/rpc-contracts"
import {
  Button,
  InlineAlert,
  ResponsiveTableRegion,
  SortableTh,
  VisuallyHidden,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery } from "@tanstack/react-query"
import React, { useId, useRef, useState } from "react"

import { useShellContext } from "../router"
import {
  type EntryRange,
  entryLimit,
  followingEntries,
  ledgerPage,
  parseEntryRange,
} from "../runtime/audit_history"
import { listAuditLedger } from "../runtime/openmsp_data"
import { eventTime } from "../runtime/time"
import { AuditBatches, type useAuditSeal } from "./AuditBatches"
import { LedgerVerification, ProofDialog } from "./AuditEvidence"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  history: {
    display: "grid",
    gap: "0.875rem",
    minInlineSize: 0,
    alignItems: "start",
    gridTemplateColumns: {
      default: "minmax(0,1fr)",
      "@media (min-width:66rem)": "minmax(0,1.65fr) minmax(21rem,1fr)",
    },
  },
  summary: {
    fontSize: "0.8125rem",
    cursor: "pointer",
    fontWeight: 600,
    paddingBlock: "0.5rem",
  },
  find: {
    borderBlockWidth: "1px",
    borderBlockStyle: "solid",
    borderBlockColor: tokens.borderDefault,
    paddingBlock: "0.125rem",
  },
  fields: {
    display: "flex",
    gap: "0.5rem",
    alignItems: "end",
    flexWrap: "wrap",
    paddingBottom: "0.625rem",
  },
  // Wide sequence numbers must remain readable alongside the proof action.
  stack: {
    display: { default: null, "@container (inline-size < 32rem)": "block" },
  },
  header: {
    display: { default: null, "@container (inline-size < 32rem)": "none" },
  },
  row: {
    display: { default: null, "@container (inline-size < 32rem)": "grid" },
    gridTemplateColumns: "minmax(0,1fr) auto",
    alignItems: "center",
  },
  cell: {
    paddingInline: {
      default: "0.75rem",
      "@container (inline-size < 32rem)": "0.5rem",
    },
    overflowWrap: "anywhere",
    display: { default: null, "@container (inline-size < 32rem)": "block" },
  },
  action: {
    paddingTop: {
      default: null,
      "@container (inline-size < 32rem)": "0.125rem",
    },
  },
  proof: {
    gridColumn: 2,
    gridRow: "1 / 3",
    inlineSize: { default: "1%", "@container (inline-size < 32rem)": "auto" },
    whiteSpace: "nowrap",
    overflowWrap: "normal",
  },
  sequence: {
    inlineSize: { default: "1%", "@container (inline-size < 32rem)": "auto" },
    paddingBottom: { default: null, "@container (inline-size < 32rem)": 0 },
    whiteSpace: {
      default: "nowrap",
      "@container (inline-size < 32rem)": "normal",
    },
    fontWeight: 600,
  },
  mobileLabel: {
    display: { default: "none", "@container (inline-size < 32rem)": "inline" },
  },
  number: { fontVariantNumeric: "tabular-nums", overflowWrap: "anywhere" },
  event: {
    display: "block",
    fontSize: "0.75rem",
    lineHeight: 1.4,
    marginTop: "0.1875rem",
  },
  digest: {
    fontWeight: 400,
    display: {
      default: "block",
      "@container (inline-size < 32rem)": "none",
    },
  },
})

function FindEntries({
  range,
  show,
}: {
  range: EntryRange | null
  show: (range: EntryRange) => void
}) {
  const errorId = useId()
  const from = useRef<HTMLInputElement>(null)
  const to = useRef<HTMLInputElement>(null)
  const [error, setError] = useState<{
    field: "from" | "to"
    message: string
  }>()
  function submit(e: React.FormEvent) {
    e.preventDefault()
    const next = parseEntryRange(from.current!.value, to.current!.value)
    if ("field" in next) {
      setError(next)
      const field = next.field === "from" ? from : to
      field.current?.focus()
      return
    }
    setError(undefined)
    show(next)
  }
  return (
    <details {...stylex.props(styles.find)}>
      <summary {...stylex.props(styles.summary)}>
        Find entries by sequence
      </summary>
      <form noValidate onSubmit={submit} onInput={() => setError(undefined)}>
        <p {...stylex.props(ui.meta)}>
          Enter a starting sequence for up to {String(entryLimit)} entries. Use
          the same number twice for one entry.
        </p>
        <div {...stylex.props(styles.fields)}>
          {(["from", "to"] as const).map((field) => {
            const invalid = error?.field === field
            return (
              <label key={field} {...stylex.props(ui.label, ui.grow)}>
                {field === "from" ? "From sequence" : "To sequence (optional)"}
                <input
                  ref={field === "from" ? from : to}
                  inputMode="numeric"
                  required={field === "from"}
                  defaultValue={
                    range
                      ? String(field === "from" ? range.fromSeq : range.toSeq)
                      : ""
                  }
                  aria-invalid={invalid || undefined}
                  aria-describedby={invalid ? errorId : undefined}
                  {...stylex.props(ui.field, ui.full, styles.number)}
                />
              </label>
            )
          })}
          <Button type="submit" variant="primary">
            Show entries
          </Button>
        </div>
        {error && (
          <p id={errorId} role="alert" {...stylex.props(ui.error)}>
            {error.message}
          </p>
        )}
      </form>
    </details>
  )
}

function EntryTable({
  entries,
  tenantName,
}: {
  entries: AuditSeal[]
  tenantName: string
}) {
  const caption = useId()
  const [entry, setEntry] = useState<AuditSeal>()
  return (
    <>
      <ResponsiveTableRegion
        ariaLabelledBy={caption}
        maxHeight="min(55dvh,36rem)"
      >
        <table {...stylex.props(ui.table, styles.stack)}>
          <VisuallyHidden as="caption" id={caption}>
            Audit entries for {tenantName} in sequence order
          </VisuallyHidden>
          <thead {...stylex.props(styles.header)}>
            <tr>
              <SortableTh label="Entry" sortDirection="none" />
              <SortableTh label="Action" sortDirection="none" />
              <SortableTh label="Proof" sortDirection="none" />
            </tr>
          </thead>
          <tbody {...stylex.props(styles.stack)}>
            {entries.map((seal) => {
              const seq = String(seal.tenantSeq)
              const instant = Number(seal.occurredEpochUs / 1000n)
              return (
                <tr key={seq} {...stylex.props(ui.tableRow, styles.row)}>
                  <td {...stylex.props(ui.cell, styles.cell, styles.sequence)}>
                    <span {...stylex.props(styles.mobileLabel)}>Entry </span>#
                    {seq}
                    <span
                      {...stylex.props(ui.mono, styles.event, styles.digest)}
                    >
                      Hash {seal.entryHash.slice(0, 12)}…
                    </span>
                  </td>
                  <td {...stylex.props(ui.cell, styles.cell, styles.action)}>
                    <span {...stylex.props(styles.mobileLabel)}>Action </span>
                    {seal.action}
                    {instant > 0 &&
                      Number.isSafeInteger(instant) &&
                      instant <= 8640000000000000 && (
                        <time
                          dateTime={new Date(instant).toISOString()}
                          {...stylex.props(ui.meta, styles.event)}
                        >
                          {eventTime.format(instant)}
                        </time>
                      )}
                  </td>
                  <td {...stylex.props(ui.cell, styles.cell, styles.proof)}>
                    <Button
                      compact
                      aria-label={`Inspect Proof for sequence ${seq}`}
                      onClick={() => setEntry(seal)}
                    >
                      Inspect
                    </Button>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </ResponsiveTableRegion>
      {entry && (
        <ProofDialog
          tenantName={tenantName}
          entry={entry}
          onClose={() => setEntry(undefined)}
        />
      )}
    </>
  )
}

export function AuditHistory({
  tenantId,
  tenantName,
  seal,
}: {
  tenantId: string
  tenantName: string
  seal: ReturnType<typeof useAuditSeal>
}) {
  const { persona } = useShellContext()
  const status = useRef<HTMLDivElement>(null)
  const [range, setRange] = useState<EntryRange | null>(null)
  const key = range ? `${range.fromSeq}..${range.toSeq}` : "latest"
  const query = useQuery({
    queryKey: [
      "gov-audit-entries",
      persona.actorId,
      persona.role,
      tenantId,
      key,
    ],
    gcTime: 0,
    refetchOnWindowFocus: false,
    retry: false,
    queryFn: async ({ signal }) =>
      ledgerPage(
        tenantId,
        range,
        await listAuditLedger(
          {
            tenantId,
            ...range,
            descending: range === null,
            pageSize: Number(entryLimit),
          },
          signal,
        ),
      ),
  })
  const page = query.isSuccess && !query.isFetching ? query.data : undefined
  function show(next: EntryRange | null) {
    // A range submission removes the form and paging can disable its own
    // button. Keep the range announcement reachable across both changes.
    status.current?.focus()
    if (range?.fromSeq === next?.fromSeq && range?.toSeq === next?.toSeq)
      void query.refetch()
    else setRange(next)
  }
  const before =
    page && page.first > 1n && page.headSeq > 0n && page.first <= page.headSeq
      ? page.first - 1n
      : 0n
  const after = page && page.last < page.headSeq ? page.last + 1n : 0n
  return (
    <div {...stylex.props(styles.history)}>
      <section {...stylex.props(ui.panel)} aria-label="Audit ledger">
        <div {...stylex.props(ui.panelHeader)}>
          <h2 {...stylex.props(ui.heading)}>Audit ledger</h2>
          <div
            ref={status}
            tabIndex={-1}
            role="status"
            {...stylex.props(ui.meta, styles.number)}
          >
            {page
              ? page.seals.length
                ? `Entries #${page.first}–#${page.last} · head #${page.headSeq}`
                : page.headSeq
                  ? `Ledger head #${page.headSeq}`
                  : "Empty ledger"
              : !query.isError || query.isFetching
                ? "Loading ledger entries…"
                : null}
          </div>
        </div>
        <div {...stylex.props(ui.rowBetween)}>
          <div {...stylex.props(ui.buttonRow)}>
            <Button
              compact
              disabled={!before}
              onClick={() =>
                show({
                  fromSeq: before >= entryLimit ? before - entryLimit + 1n : 1n,
                  toSeq: before,
                })
              }
            >
              Previous {String(entryLimit)}
            </Button>
            <Button
              compact
              disabled={!after}
              onClick={() => show(followingEntries(after))}
            >
              Next {String(entryLimit)}
            </Button>
            <Button compact onClick={() => show(null)}>
              Latest
            </Button>
          </div>
          {page && (
            <LedgerVerification
              viewedAt={query.dataUpdatedAt}
              tenantId={tenantId}
              head={page.headSeq}
            />
          )}
        </div>
        <FindEntries key={key} range={range} show={show} />
        {query.isError && !query.isFetching ? (
          <>
            <InlineAlert
              tone="error"
              message={`Could not load the ledger. ${query.error.message}`}
            />
            <div>
              <Button compact onClick={() => void query.refetch()}>
                Reload entries
              </Button>
            </div>
          </>
        ) : (
          page &&
          (page.seals.length ? (
            <EntryTable entries={page.seals} tenantName={tenantName} />
          ) : (
            <p role="status" {...stylex.props(ui.meta)}>
              {page.headSeq
                ? "No entries in this range. Choose Latest or enter a lower sequence."
                : "This tenant has no audit entries yet."}
            </p>
          ))
        )}
      </section>
      <AuditBatches
        tenantId={tenantId}
        tenantName={tenantName}
        seal={seal}
        onSealed={() => void query.refetch()}
      />
    </div>
  )
}
