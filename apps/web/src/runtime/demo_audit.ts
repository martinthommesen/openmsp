import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import {
  type AuditService,
  DEMO_IDS,
  type MerkleAnchorView,
} from "@openmsp/rpc-contracts"
import type { demoAccess } from "./demo_access"
import type { DemoCommand } from "./demo_commands"
import { decodeCursor, demoCursorPage } from "./demo_pages"
import { canAdministerTenant, isMspRole } from "./persona"

const actions = [
  "tenant.bootstrap",
  "alarm.correlate",
  "agent.opa_gate",
  "approval.quorum_opened",
  "work_item.updated",
]

function position(token: string | undefined, collection: string) {
  if (!token) return
  const fields = decodeCursor(token)
  const seq = fields.pop() ?? ""
  if (
    fields.join("|") !== collection ||
    !/^[1-9]\d{0,18}$/.test(seq) ||
    BigInt(seq) > 9223372036854775807n
  )
    throw new ConnectError("Invalid audit page token", Code.InvalidArgument)
  return BigInt(seq)
}

// These samples illustrate sequence ranges. They carry no signatures or
// verification claims and sealing never manufactures new ledger entries.
export function demoAudit(
  resolve: ReturnType<typeof demoAccess>["reportingScope"],
  command: DemoCommand,
) {
  const start = Date.now() - actions.length * 60000
  function sampleBatch(
    tenantId: string,
    id: bigint,
    fromSeq: bigint,
    toSeq: bigint,
    at: number,
  ): MerkleAnchorView {
    return {
      $typeName: "openmsp.v1.MerkleAnchorView",
      id,
      tenantId,
      fromSeq,
      toSeq,
      anchoredAt: timestampFromMs(at),
      merkleRootSha256: `sample-root-${fromSeq}-${toSeq}`,
      openbaoTransitSig: "",
      wormBundleSha256: `sample-bundle-${id}`,
      wormObjectUri: `demo://${tenantId}/batches/${id}`,
    }
  }
  const batches = new Map<string, MerkleAnchorView[]>([
    [
      DEMO_IDS.tenantFjordBank,
      [sampleBatch(DEMO_IDS.tenantFjordBank, 1n, 1n, 4n, start + 190000)],
    ],
  ])
  function ledger(raw: string) {
    const scope = resolve(raw)
    if (!scope || scope.role === "client_requester")
      throw new ConnectError(
        "Audit history is unavailable for this tenant",
        Code.PermissionDenied,
      )
    const { tenantId, role } = scope
    const count = tenantId === DEMO_IDS.tenantFjordBank ? actions.length : 3
    const anchors = batches.get(tenantId) ?? []
    const hash = (seq: bigint) => `sample-${tenantId.slice(0, 8)}-${seq}`
    return { tenantId, role, anchors, head: BigInt(count), hash }
  }
  return {
    listAuditEntries(req) {
      const { tenantId, role, head, hash } = ledger(req.tenantId)
      const { fromSeq, toSeq, descending } = req
      const collection = `${tenantId}|entries|${fromSeq}|${toSeq}|${descending}`
      const next = position(req.page?.pageToken, collection)
      if (
        fromSeq < 0n ||
        toSeq < 0n ||
        (toSeq > 0n && fromSeq > toSeq) ||
        (next !== undefined && (next < fromSeq || (toSeq > 0n && next > toSeq)))
      )
        throw new ConnectError(
          "Invalid audit sequence range",
          Code.InvalidArgument,
        )
      const selected = actions
        .slice(0, Number(head))
        .map((action, index) => ({
          action,
          index,
          seq: BigInt(index + 1),
        }))
        .filter(({ seq }) => seq >= fromSeq && (!toSeq || seq <= toSeq))
      if (descending) selected.reverse()
      const { rows, page } = demoCursorPage(
        selected.filter(
          ({ seq }) =>
            next === undefined || (descending ? seq <= next : seq >= next),
        ),
        selected.length,
        req.page,
        ({ seq }) => `${collection}|${seq + (descending ? -1n : 1n)}`,
      )
      const entries = rows.map(({ action, index, seq }) => ({
        seal: {
          tenantId,
          tenantSeq: seq,
          action,
          prevHash: index === 0 ? "GENESIS" : hash(seq - 1n),
          entryHash: hash(seq),
          occurredEpochUs: BigInt(start + index * 60000) * 1000n,
          actorPseudonymId:
            index < 2 ? DEMO_IDS.actorSystem : DEMO_IDS.actorAstrid,
        },
        decryptedForensicPayloadJson:
          !req.metadataOnly && canAdministerTenant(role)
            ? JSON.stringify({ sample: true, sequence: index + 1 })
            : "",
      }))
      return { entries, headSeq: head, page }
    },
    listMerkleAnchors(req) {
      const { tenantId, anchors } = ledger(req.tenantId)
      const collection = `${tenantId}|batches`
      const before = position(req.page?.pageToken, collection)
      const { rows, page } = demoCursorPage(
        anchors.filter((a) => before === undefined || a.toSeq < before),
        anchors.length,
        req.page,
        (a) => `${collection}|${a.toSeq}`,
      )
      return { anchors: rows, page }
    },
    sealMerkleAnchor(req) {
      const { tenantId, role, anchors, head } = ledger(req.tenantId)
      if (!isMspRole(role))
        throw new ConnectError(
          "Only MSP operators can seal a batch",
          Code.PermissionDenied,
        )
      return command(req, () => {
        const from = (anchors[0]?.toSeq ?? 0n) + 1n
        if (from > head) return { noUnanchoredEntries: true }
        const last =
          from +
          BigInt(req.maxBatchEntries > 0 ? req.maxBatchEntries : 256) -
          1n
        const anchor = sampleBatch(
          tenantId,
          BigInt(anchors.length + 1),
          from,
          last < head ? last : head,
          Date.now(),
        )
        batches.set(tenantId, [anchor, ...anchors])
        return { anchor }
      })
    },
    getMerkleProof(req) {
      const { anchors, hash } = ledger(req.tenantId)
      const { tenantSeq } = req
      if (tenantSeq < 1n)
        throw new ConnectError(
          "Enter a positive sequence",
          Code.InvalidArgument,
        )
      const anchor = anchors.find(
        (a) => a.fromSeq <= tenantSeq && tenantSeq <= a.toSeq,
      )
      if (!anchor)
        throw new ConnectError(
          "This entry has not been sealed yet",
          Code.NotFound,
        )
      return { anchor, tenantSeq, entryHashSha256: hash(tenantSeq) }
    },
    verifyAuditChain(req) {
      const { anchors, head } = ledger(req.tenantId)
      return {
        verifiedEntryCount: head,
        verifiedAnchorCount: BigInt(anchors.length),
      }
    },
  } satisfies ServiceImpl<typeof AuditService>
}
