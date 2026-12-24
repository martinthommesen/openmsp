import { SyncCollection } from "@openmsp/rpc-contracts"

import type { PortableRowSnapshot } from "./leader_sync"
import type {
  WorkItemRow,
  ApprovalRow,
  AlarmRow,
  CfsHealthRow,
} from "./openmsp_data"

export type CollectionName = PortableRowSnapshot["collection"]
export type SyncRow = WorkItemRow | ApprovalRow | AlarmRow | CfsHealthRow

export const collections = {
  "work-items": SyncCollection.WORK_ITEMS,
  alarms: SyncCollection.ALARMS,
  approvals: SyncCollection.APPROVALS,
  "cfs-health": SyncCollection.CFS_HEALTH,
} as const

const names = new Map(
  Object.entries(collections).map(([name, col]) => [
    col as SyncCollection,
    name as CollectionName,
  ]),
)
export function collectionName(col: SyncCollection): CollectionName {
  const name = names.get(col)
  if (!name) throw new Error("Unknown sync collection")
  return name
}

export interface Change {
  readonly collection: CollectionName
  readonly tenantId: string
  readonly id: string
  readonly version: bigint
  // Highest stream position observed, even when the latest input was a local RPC.
  readonly seq: bigint
  readonly unsequenced?: boolean
  readonly row?: SyncRow
}

export function upsert(collection: CollectionName, row: SyncRow): Change {
  return {
    collection,
    tenantId: row.tenantId,
    id: row.id,
    version: row.version ?? 0n,
    seq: row.lastSeq ?? 0n,
    row,
  }
}

function statusRank(status: string) {
  return ["APPROVED", "REJECTED", "EXPIRED", "CANCELLED"].includes(
    status.trim().toUpperCase(),
  )
    ? 2
    : 1
}

function supersedes(previous: Change, next: Change) {
  if (previous.tenantId !== next.tenantId)
    throw new Error("Sync row belongs to a different tenant")
  if (next.seq && previous.seq && next.seq <= previous.seq) return false
  if (previous.version && next.version && previous.version > next.version)
    return false
  if (!previous.row && !next.seq && next.version <= previous.version)
    return false
  if (!next.row) return next.seq > 0n || next.version >= previous.version
  if (!previous.row) return true
  if (next.collection === "work-items" && previous.version > next.version)
    return false

  if (next.collection === "alarms") {
    const before = (previous.row as AlarmRow).updatedAtMs
    const after = (next.row as AlarmRow).updatedAtMs
    if (before && after && before > after) return false
  }
  if (next.collection === "approvals") {
    const before = previous.row as ApprovalRow
    const after = next.row as ApprovalRow
    if (
      before.currentPayloadJcsSha256 === after.currentPayloadJcsSha256 &&
      !next.seq
    ) {
      if (statusRank(before.status) > statusRank(after.status)) return false
      if (
        before.status === after.status &&
        before.decisionCount > after.decisionCount
      )
        return false
    }
  }
  return true
}

function entityKey(collection: CollectionName, tenantId: string, id: string) {
  return JSON.stringify([collection, tenantId, id])
}

// Each key has exactly one final disk operation, RAM operation and broadcast.
// Partial updates read the last staged value, including a staged deletion.
export class ProjectionBatch {
  readonly changes = new Map<string, Change>()

  constructor(
    private readonly read: (
      collection: CollectionName,
      id: string,
    ) => SyncRow | undefined,
    private readonly tombstones: ReadonlyMap<string, Change>,
  ) {}

  current(
    collection: CollectionName,
    tenantId: string,
    id: string,
  ): Change | undefined {
    const key = entityKey(collection, tenantId, id)
    const staged = this.changes.get(key)
    if (staged) return staged
    const row = this.read(collection, id)
    return row ? upsert(collection, row) : this.tombstones.get(key)
  }

  stage(change: Change): boolean {
    const { collection, id, tenantId } = change
    if (
      !tenantId ||
      !id ||
      (change.row && (change.row.id !== id || change.row.tenantId !== tenantId))
    ) {
      throw new Error("Invalid sync row identity")
    }
    const existing = this.current(collection, tenantId, id)
    if (existing && !supersedes(existing, change)) return false
    if (existing && (!change.seq || !change.version)) {
      const seq = change.seq || existing.seq
      const version = change.version || existing.version
      // Keep the bound for stale updates and tombstones. Followers must still
      // receive local changes even if they've passed this stream position.
      change = {
        ...change,
        unsequenced: !change.seq,
        version,
        seq,
        row: change.row && { ...change.row, version, lastSeq: seq },
      }
    }
    this.changes.set(entityKey(collection, tenantId, id), change)
    return true
  }
}
