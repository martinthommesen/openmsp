import { assert, choice, host, test } from "@anomaly/tear/mbt"
import type { WorkItemRow } from "../src/runtime/openmsp_data"
import { ProjectionBatch } from "../src/runtime/sync_batch"
import {
  SeverityLevel,
  VisibilityTier,
  WorkItemKind,
} from "@openmsp/rpc-contracts"

type Action = { op: "live" | "rpc" | "delete" }
const ticket: WorkItemRow = {
  id: "ticket",
  tenantId: "A",
  version: 3n,
  kind: WorkItemKind.TROUBLE_TICKET,
  displayKey: "TT-1",
  title: "Offline",
  descriptionMd: "",
  lifecycleState: "OPEN",
  priority: 3,
  severity: SeverityLevel.MINOR,
  visibility: VisibilityTier.PUBLIC_REQUESTER,
  assignedTeamId: "",
  primaryResourceUri: "",
  impactedCfsUris: [],
  slaClockRunning: false,
  slaRemainingSecs: 0,
  orderItemCount: 0,
}

const batch = host<ProjectionBatch, Action, boolean, { present: boolean }>({
  open: () => new ProjectionBatch(() => undefined, new Map()),
  act: (b, { op }) => {
    const seq = op === "live" ? 22n : op === "delete" ? 21n : 0n
    return b.stage({
      collection: "work-items",
      id: ticket.id,
      tenantId: ticket.tenantId,
      version: ticket.version,
      seq,
      row: op === "delete" ? undefined : { ...ticket, lastSeq: seq },
    })
  },
  observe: (b) => ({
    present: !!b.current("work-items", ticket.tenantId, ticket.id)?.row,
  }),
})

// The latest stream event restores this ticket. Neither an RPC without
// stream coordinates nor a delayed earlier deletion can reverse that event.
export default test<Action, { latestSeen: boolean }, { batch: typeof batch }>({
  id: "ticket-projection",
  maxSteps: 8,
  hosts: { batch },
  state: () => ({ latestSeen: false }),
  choices: () => [
    choice<Action>({ op: "live" }),
    choice<Action>({ op: "rpc" }),
    choice<Action>({ op: "delete" }),
  ],
  act(w, a) {
    if (a.op === "live") w.state.latestSeen = true
    w.hosts.batch.send(a)
  },
  check(w) {
    assert(
      !w.state.latestSeen || w.snapshots.batch.present,
      "newer-ticket-stays-visible",
    )
  },
})
