import { create } from "@bufbuild/protobuf"
import {
  VisibilityTier,
  WorkItemKind,
  WorkItemSchema,
} from "@openmsp/rpc-contracts"
import { it, expect } from "vitest"
import { projectWorkItemFromProto } from "../src/runtime/openmsp_data"
import {
  statusRequest,
  confirmedStatus,
  confirmedCreation,
} from "../src/runtime/ticketActions"

const request = {
  tenantId: "a",
  kind: WorkItemKind.TROUBLE_TICKET,
  visibility: VisibilityTier.PUBLIC_REQUESTER,
}
const original = create(WorkItemSchema, {
  ...request,
  id: "one",
  displayKey: "INC-7",
  lifecycleState: "OPEN",
  version: 1n,
})
const row = projectWorkItemFromProto(original)
it("only accepts the receipt for a newly created ticket of the submitted kind and audience", () => {
  expect(confirmedCreation(request, original)).toBe(original)
  for (const patch of [
    { id: "" },
    { tenantId: "b" },
    { displayKey: "" },
    { version: 0n },
    { version: 2n },
    { kind: WorkItemKind.SERVICE_ORDER },
    { visibility: VisibilityTier.MSP_INTERNAL },
  ]) {
    expect(
      confirmedCreation(request, { ...original, ...patch }),
    ).toBeUndefined()
  }
})
it("publishes the reason once and checks the exact next status and revision", () => {
  expect(statusRequest(row, "RESOLVED", "  Printer online  ")).toEqual({
    tenantId: "a",
    workItemId: "one",
    expectedVersion: 1n,
    targetLifecycleState: "RESOLVED",
    statusChangeReason: "Printer online",
  })
  const receipt = { ...original, lifecycleState: "RESOLVED", version: 2n }
  expect(confirmedStatus(row, "RESOLVED", receipt)).toBe(receipt)
  for (const patch of [
    { id: "two" },
    { tenantId: "b" },
    { displayKey: "INC-8" },
    { version: 1n },
    { version: 3n },
    { kind: WorkItemKind.CHANGE },
    { lifecycleState: "IN_PROGRESS" },
  ]) {
    expect(
      confirmedStatus(row, "RESOLVED", { ...receipt, ...patch }),
    ).toBeUndefined()
  }
})
