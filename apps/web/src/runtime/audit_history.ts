import type {
  AuditSeal,
  GetMerkleProofResponse,
  ListAuditEntriesResponse,
  ListMerkleAnchorsResponse,
  MerkleAnchorView,
  SealMerkleAnchorResponse,
} from "@openmsp/rpc-contracts"

export const entryLimit = 100n
const lastSequence = 9223372036854775807n
export type EntryRange = { fromSeq: bigint; toSeq: bigint }

export function followingEntries(fromSeq: bigint): EntryRange {
  const end = fromSeq + entryLimit - 1n
  return { fromSeq, toSeq: end > lastSequence ? lastSequence : end }
}

// Keep sequence numbers as decimal text until parsing. Number loses precision
// before the end of the ledger's signed int64 range.
function sequence(input: string) {
  if (!/^\d{1,19}$/.test(input)) return
  const n = BigInt(input)
  if (n > 0n && n <= lastSequence) return n
}

export function parseEntryRange(
  from: string,
  to: string,
): EntryRange | { field: "from" | "to"; message: string } {
  const message = `Enter a whole number from 1 to ${lastSequence}.`
  const fromSeq = sequence(from.trim())
  if (!fromSeq) return { field: "from", message }
  if (!to.trim()) return followingEntries(fromSeq)
  const toSeq = sequence(to.trim())
  if (!toSeq) return { field: "to", message }
  if (toSeq < fromSeq)
    return {
      field: "to",
      message: "The last sequence must be at least the first.",
    }
  if (toSeq - fromSeq >= entryLimit)
    return {
      field: "to",
      message: `Show up to ${entryLimit} entries at a time. End at ${fromSeq + entryLimit - 1n} or earlier.`,
    }
  return { fromSeq, toSeq }
}

export function ledgerPage(
  tenantId: string,
  range: EntryRange | null,
  response: ListAuditEntriesResponse,
) {
  const { headSeq, entries } = response
  const first =
    range?.fromSeq ?? (headSeq >= entryLimit ? headSeq - entryLimit + 1n : 1n)
  const last = range && range.toSeq < headSeq ? range.toSeq : headSeq
  const rows = range ? entries : [...entries].reverse()
  if (
    headSeq < 0n ||
    BigInt(rows.length) !== (last < first ? 0n : last - first + 1n)
  )
    throw new Error("The ledger page is incomplete. Reload the entries.")
  const seals = rows.map(({ seal }, index) => {
    if (
      !seal ||
      seal.tenantId !== tenantId ||
      seal.tenantSeq !== first + BigInt(index) ||
      !seal.entryHash
    )
      throw new Error(
        "The ledger entries do not match this request. Reload the entries.",
      )
    return seal
  })
  return { headSeq, seals, first, last }
}

function matchesTenant(
  a: MerkleAnchorView | undefined,
  tenantId: string,
): a is MerkleAnchorView {
  return (
    !!a &&
    a.tenantId === tenantId &&
    a.id > 0n &&
    a.fromSeq > 0n &&
    a.fromSeq <= a.toSeq &&
    !!a.merkleRootSha256 &&
    !!a.wormObjectUri
  )
}

export function batchPage(
  tenantId: string,
  token: string,
  response: ListMerkleAnchorsResponse,
) {
  const { anchors, page } = response
  const next = page?.nextPageToken ?? ""
  const total = page?.totalCount ?? 0n
  if (
    anchors.some(
      (a, i) =>
        !matchesTenant(a, tenantId) ||
        (i > 0 && a.toSeq >= anchors[i - 1]!.fromSeq),
    ) ||
    total < BigInt(anchors.length) ||
    (next && (token === next || !anchors.length))
  )
    throw new Error(
      "The sealed batches do not match this request. Reload the batches.",
    )
  return { anchors, total, next }
}

export function sealedBatch(
  tenantId: string,
  receipt: SealMerkleAnchorResponse,
) {
  if (receipt.noUnanchoredEntries && !receipt.anchor) return null
  if (!receipt.noUnanchoredEntries && matchesTenant(receipt.anchor, tenantId))
    return receipt.anchor
  throw new Error("The server returned an incomplete or conflicting receipt.")
}

export function entryProof(entry: AuditSeal, response: GetMerkleProofResponse) {
  const { anchor, tenantSeq, entryHashSha256 } = response
  if (
    !matchesTenant(anchor, entry.tenantId) ||
    tenantSeq !== entry.tenantSeq ||
    entryHashSha256 !== entry.entryHash ||
    tenantSeq < anchor.fromSeq ||
    tenantSeq > anchor.toSeq
  )
    throw new Error(
      "The proof does not match this entry. Reload the ledger and check again.",
    )
  return { ...response, anchor }
}
