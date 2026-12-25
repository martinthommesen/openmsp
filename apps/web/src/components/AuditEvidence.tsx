import { Code } from "@connectrpc/connect"
import {
  type AuditSeal,
  type MerkleAnchorView,
  RpcCallError,
  type VerifyAuditChainResponse,
} from "@openmsp/rpc-contracts"
import { Button, InlineAlert, ModalDialog } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useQuery } from "@tanstack/react-query"
import React from "react"

import { useShellContext } from "../router"
import { entryProof } from "../runtime/audit_history"
import { runWithResilientRpc, usingDemoClients } from "../runtime/openmsp_data"
import { ui } from "./workspace.styles"

export function BatchDetails({ batch }: { readonly batch: MerkleAnchorView }) {
  return (
    <div {...stylex.props(ui.formStack)}>
      <Evidence label="Merkle root" value={batch.merkleRootSha256} />
      <Evidence label="Bundle digest" value={batch.wormBundleSha256} />
      <Evidence label="Storage location" value={batch.wormObjectUri} />
    </div>
  )
}

function Evidence({ label, value }: { label: string; value: string }) {
  return (
    <div {...stylex.props(ui.meta, ui.wrap)}>
      {label}
      <div {...stylex.props(ui.mono)}>{value || "Unavailable"}</div>
    </div>
  )
}

export function ProofDialog({
  entry,
  tenantName,
  onClose,
}: {
  readonly entry: AuditSeal
  readonly tenantName: string
  readonly onClose: () => void
}) {
  const { persona } = useShellContext()
  const { tenantId, tenantSeq } = entry
  const query = useQuery({
    queryKey: [
      "gov-audit-proof",
      persona.actorId,
      persona.role,
      tenantId,
      String(tenantSeq),
      entry.entryHash,
    ],
    gcTime: 0,
    retry: false,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) =>
      entryProof(
        entry,
        await runWithResilientRpc(
          "AuditService.GetMerkleProof",
          (c, s) =>
            c.audit.getMerkleProof({ tenantId, tenantSeq }, { signal: s }),
          signal,
        ),
      ),
  })
  const missing =
    query.error instanceof RpcCallError && query.error.code === Code.NotFound
  const proof = query.isSuccess && !query.isFetching ? query.data : undefined
  const verified =
    proof?.proofVerified && proof.wormObjectVerified && !!proof.leafHashSha256
  return (
    <ModalDialog open title={`Proof for entry #${tenantSeq}`} onClose={onClose}>
      <div {...stylex.props(ui.formStack, ui.wrap)}>
        <strong>
          {tenantName} · {entry.action}
        </strong>
        <Evidence label="Entry hash" value={entry.entryHash} />
        {query.isFetching || query.isPending ? (
          <p role="status" {...stylex.props(ui.meta)}>
            Checking the entry against its sealed batch…
          </p>
        ) : query.isError ? (
          <>
            <InlineAlert
              tone={missing ? "info" : "error"}
              message={
                missing
                  ? "No sealed batch was found for this entry. Check again after the next seal."
                  : `Could not check this proof. ${query.error.message}`
              }
            />
            <div>
              <Button compact onClick={() => void query.refetch()}>
                Check again
              </Button>
            </div>
          </>
        ) : (
          proof && (
            <>
              {usingDemoClients() ? (
                <InlineAlert
                  tone="info"
                  message="Sample batch only. Proof verification is unavailable in the demo."
                />
              ) : (
                <InlineAlert
                  tone={verified ? "healthy" : "error"}
                  message={
                    verified
                      ? "The inclusion proof and the stored object both passed verification."
                      : "Verification failed. Review the proof and the stored object before relying on this entry."
                  }
                />
              )}
              <strong>
                Batch #{String(proof.anchor.id)} · Entries{" "}
                {String(proof.anchor.fromSeq)}–{String(proof.anchor.toSeq)}
              </strong>
              <BatchDetails batch={proof.anchor} />
              {proof.leafHashSha256 && (
                <Evidence label="Leaf hash" value={proof.leafHashSha256} />
              )}
              {proof.proofPath.map((step, i) => (
                <Evidence
                  key={i}
                  label={`Level ${i + 1} · ${step.siblingIsLeft ? "Left" : "Right"} sibling`}
                  value={step.siblingHashSha256}
                />
              ))}
            </>
          )
        )}
      </div>
    </ModalDialog>
  )
}

function resultMessage(result: VerifyAuditChainResponse, head: bigint) {
  const {
    verifiedEntryCount: entries,
    verifiedAnchorCount: batches,
    firstCorruptedSeq,
    corruptedAnchorId,
  } = result
  const counts = `${entries} ${entries === 1n ? "entry" : "entries"} and ${batches} sealed ${batches === 1n ? "batch" : "batches"}`
  if (usingDemoClients())
    return (
      <InlineAlert
        tone="info"
        message={`Sample ledger with ${counts}. No verification ran.`}
      />
    )
  if (
    !result.chainIntact ||
    !result.openbaoHmacsVerified ||
    firstCorruptedSeq !== 0n
  )
    return (
      <InlineAlert
        tone="error"
        message={`Ledger verification failed${firstCorruptedSeq > 0n ? ` at entry #${firstCorruptedSeq}` : ""}. Review the ledger before using these records.`}
      />
    )
  if (!result.wormAnchorsVerified || corruptedAnchorId !== 0n)
    return (
      <InlineAlert
        tone="error"
        message={`Stored batch verification failed${corruptedAnchorId > 0n ? ` for batch #${corruptedAnchorId}` : ""}. Check the archived objects before relying on this ledger.`}
      />
    )
  if (entries < head || batches < 0n || batches > entries)
    return (
      <InlineAlert
        tone="error"
        message="The verification result does not cover this ledger. Reload the latest entries and check again."
      />
    )
  return (
    <InlineAlert
      tone={entries ? "healthy" : "info"}
      message={
        entries
          ? `Verified ${counts}.`
          : "The ledger was empty at verification."
      }
    />
  )
}

export function LedgerVerification({
  tenantId,
  head,
  viewedAt,
}: {
  tenantId: string
  viewedAt: number
  head: bigint
}) {
  const { persona } = useShellContext()
  const query = useQuery({
    enabled: false,
    retry: false,
    gcTime: 0,
    queryKey: [
      "gov-verify-audit",
      persona.actorId,
      persona.role,
      tenantId,
      String(head),
      viewedAt,
    ],
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "AuditService.VerifyAuditChain",
        (c, s) => c.audit.verifyAuditChain({ tenantId }, { signal: s }),
        signal,
      ),
  })
  return (
    <div {...stylex.props(ui.formStack)}>
      <div {...stylex.props(ui.actions)}>
        <Button
          compact
          aria-disabled={query.isFetching}
          onClick={() => {
            if (!query.isFetching) void query.refetch()
          }}
        >
          {usingDemoClients() ? "Preview verification" : "Verify full ledger"}
        </Button>
        <span {...stylex.props(ui.meta)}>Includes every sealed batch.</span>
      </div>
      {query.isFetching ? (
        <p role="status" {...stylex.props(ui.meta)}>
          Verifying the full ledger and its stored batches…
        </p>
      ) : query.isError ? (
        <InlineAlert
          tone="error"
          message={`Verification could not finish. ${query.error.message}`}
        />
      ) : (
        query.data && resultMessage(query.data, head)
      )}
    </div>
  )
}
