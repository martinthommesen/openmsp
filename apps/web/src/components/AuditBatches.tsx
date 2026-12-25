import { Button, InlineAlert, ModalDialog } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery } from "@tanstack/react-query"
import React, { useState } from "react"

import { useShellContext } from "../router"
import { batchPage, sealedBatch } from "../runtime/audit_history"
import { runWithResilientRpc, usingDemoClients } from "../runtime/openmsp_data"
import { isMspRole } from "../runtime/persona"
import { eventTime, protoTimestampToMs } from "../runtime/time"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { BatchDetails } from "./AuditEvidence"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  row: {
    borderTopWidth: "1px",
    borderTopColor: tokens.borderDefault,
    borderTopStyle: "solid",
    minInlineSize: 0,
    overflowWrap: "anywhere",
  },
  summary: {
    cursor: "pointer",
    paddingBlock: "0.75rem",
    fontSize: "0.875rem",
    fontWeight: 600,
    fontVariantNumeric: "tabular-nums",
  },
  date: { display: "block", fontWeight: 400, marginTop: "0.25rem" },
})

// The editor owns unresolved keys across tab changes. A tenant or persona
// change replaces the editor along with its receipts.
export function useAuditSeal(tenantId: string) {
  const { persona } = useShellContext()
  const commands = useCommandAttempts(persona.actorId)
  const request = { tenantId, maxBatchEntries: 512 }
  return {
    pending: commands.pending("seal"),
    retry: commands.isRetry("seal", request),
    size: request.maxBatchEntries,
    run: () =>
      commands.run("seal", request, async (body, signal) => {
        const response = await runWithResilientRpc(
          "AuditService.SealMerkleAnchor",
          (c, s) => c.audit.sealMerkleAnchor(body, { signal: s }),
          signal,
        )
        return sealedBatch(tenantId, response)
      }),
  }
}

export function AuditBatches({
  tenantId,
  tenantName,
  seal,
  onSealed,
}: {
  tenantId: string
  tenantName: string
  seal: ReturnType<typeof useAuditSeal>
  onSealed: () => void
}) {
  const { persona } = useShellContext()
  const demo = usingDemoClients()
  const [cursors, setCursors] = useState<string[]>([])
  const [confirm, setConfirm] = useState(false)
  const [receipt, setReceipt] = useState("")
  const [error, setError] = useState("")
  const token = cursors.at(-1) ?? ""
  const query = useQuery({
    queryKey: [
      "gov-merkle-anchors",
      persona.actorId,
      persona.role,
      tenantId,
      token,
    ],
    gcTime: 0,
    refetchOnWindowFocus: false,
    retry: false,
    queryFn: async ({ signal }) => {
      const page = await runWithResilientRpc(
        "AuditService.ListMerkleAnchors",
        (c, s) =>
          c.audit.listMerkleAnchors(
            {
              tenantId,
              page: { pageSize: 8, pageToken: token, includeTotalCount: true },
            },
            { signal: s },
          ),
        signal,
      )
      const result = batchPage(tenantId, token, page)
      if (result.next && cursors.includes(result.next))
        throw new Error(
          "The server returned a repeated page. Start again at the latest batch.",
        )
      return result
    },
  })
  const data = query.isSuccess && !query.isFetching ? query.data : undefined

  function latest() {
    if (token) setCursors([])
    else void query.refetch()
  }

  async function submit() {
    setError("")
    try {
      const batch = await seal.run()
      if (batch === undefined) return
      setConfirm(false)
      setReceipt(
        batch
          ? `${demo ? "Simulated batch" : "Sealed batch"} #${batch.id} covers entries ${batch.fromSeq}–${batch.toSeq} for ${tenantName}.`
          : `${tenantName} had no entries awaiting sealing when this request ran.`,
      )
      latest()
      onSealed()
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not confirm the batch.",
      )
    }
  }
  return (
    <section {...stylex.props(ui.panel)} aria-label="Sealed batches">
      <div {...stylex.props(ui.panelHeader)}>
        <h2 {...stylex.props(ui.heading)}>
          Sealed batches{data ? ` (${data.total})` : ""}
        </h2>
        {isMspRole(persona.role) && (
          <Button
            compact
            onClick={() => {
              setReceipt("")
              setError("")
              setConfirm(true)
            }}
          >
            {seal.retry
              ? "Retry sealing"
              : demo
                ? "Simulate sealing"
                : "Seal next batch"}
          </Button>
        )}
      </div>
      {demo ? (
        <p {...stylex.props(ui.meta)}>
          Sample records only. No audit files are stored or verified.
        </p>
      ) : (
        <p {...stylex.props(ui.meta)}>
          Each batch records a range of entries in immutable storage. Expand it
          to inspect the Merkle root and object location.
        </p>
      )}
      {receipt && (
        <InlineAlert
          tone={demo ? "info" : "healthy"}
          message={receipt}
          onDismiss={() => setReceipt("")}
        />
      )}
      {seal.retry && !confirm && (
        <InlineAlert
          tone="warning"
          message="The last result is unknown. Retry sealing here to recover the original batch before switching tenants."
        />
      )}
      <div {...stylex.props(ui.actions)}>
        <Button compact disabled={query.isFetching} onClick={latest}>
          Latest batches
        </Button>
        <Button
          compact
          disabled={query.isFetching || !token}
          onClick={() => setCursors(cursors.slice(0, -1))}
        >
          Newer
        </Button>
        <Button
          compact
          disabled={!data?.next}
          onClick={() => {
            if (data?.next) setCursors([...cursors, data.next])
          }}
        >
          Older
        </Button>
      </div>
      {query.isError && !query.isFetching ? (
        <InlineAlert
          tone="error"
          message={`Could not load sealed batches. ${query.error.message}`}
        />
      ) : !data ? (
        <p role="status" {...stylex.props(ui.meta)}>
          Loading sealed batches…
        </p>
      ) : !data.anchors.length ? (
        <p role="status" {...stylex.props(ui.meta)}>
          {token
            ? "No older batches. Return to the latest batches."
            : "No sealed batches yet. Proofs become available after the first seal."}
        </p>
      ) : (
        <div>
          <p role="status" {...stylex.props(ui.meta)}>
            Showing {String(data.anchors.length)} of {String(data.total)}{" "}
            {data.total === 1n ? "batch" : "batches"}
          </p>
          {data.anchors.map((batch) => {
            const when = protoTimestampToMs(batch.anchoredAt)
            return (
              <details key={String(batch.id)} {...stylex.props(styles.row)}>
                <summary {...stylex.props(styles.summary)}>
                  Entries {String(batch.fromSeq)}–{String(batch.toSeq)}
                  <span {...stylex.props(ui.meta, styles.date)}>
                    Batch #{String(batch.id)}
                    {when !== null && ` · ${eventTime.format(when)}`}
                  </span>
                </summary>
                <BatchDetails batch={batch} />
              </details>
            )
          })}
        </div>
      )}
      {confirm && (
        <ModalDialog
          open
          title={
            seal.retry
              ? "Recover the previous result?"
              : demo
                ? "Simulate a seal?"
                : "Seal the next batch?"
          }
          onClose={() => setConfirm(false)}
          dismissDisabled={seal.pending}
          allowBackdropDismiss={false}
        >
          <div {...stylex.props(ui.formStack, ui.wrap)}>
            <strong>{tenantName}</strong>
            <code {...stylex.props(ui.mono)}>{tenantId}</code>
            <p {...stylex.props(ui.description)}>
              {seal.retry
                ? "This reuses the original request key. If sealing completed, the server returns its receipt."
                : `This ${demo ? "simulates sealing" : "permanently archives"} up to ${seal.size} of the oldest unsealed entries. A pending batch resumes its original range. The range shown in the ledger does not change this selection.`}
            </p>
            {error && <InlineAlert tone="error" message={error} />}
            {seal.pending && (
              <p role="status" {...stylex.props(ui.meta)}>
                Waiting for a batch receipt…
              </p>
            )}
            <div {...stylex.props(ui.actions)}>
              <Button
                data-autofocus="true"
                disabled={seal.pending}
                onClick={() => setConfirm(false)}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                disabled={seal.pending}
                onClick={() => void submit()}
              >
                {seal.retry
                  ? "Recover result"
                  : demo
                    ? "Simulate batch"
                    : "Seal batch"}
              </Button>
            </div>
          </div>
        </ModalDialog>
      )}
    </section>
  )
}
