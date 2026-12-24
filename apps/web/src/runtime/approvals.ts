import { isMspRole } from "./persona"
import { useDeadlineClock } from "./useDeadlineClock"

import type { ActivePersona, ApprovalRow } from "./openmsp_data"

export function isAccessRequest(apr: ApprovalRow) {
  return apr.subjectKind === "JIT_BREAK_GLASS"
}

export function accessDetails(apr: ApprovalRow) {
  if (!isAccessRequest(apr)) return
  try {
    const request: unknown = JSON.parse(apr.currentPayloadJson)
    if (!request || typeof request !== "object") return
    const {
      tenant_id,
      requester_subject_id,
      duration_seconds: seconds,
      verified_ticket_ref: reference,
      verified_work_item_id,
      justification,
    } = request as Record<string, unknown>
    if (
      !tenant_id ||
      tenant_id !== apr.tenantId ||
      !requester_subject_id ||
      requester_subject_id !== apr.requesterPseudonymId ||
      (verified_work_item_id ?? "") !== apr.workItemId ||
      typeof seconds !== "number" ||
      !Number.isSafeInteger(seconds) ||
      seconds <= 0 ||
      seconds > 2147483647 ||
      typeof reference !== "string" ||
      !reference.trim() ||
      typeof justification !== "string" ||
      !justification.trim()
    )
      return
    return { seconds, reference, justification }
  } catch {
    return
  }
}

function sameScope(left: readonly string[], right: readonly string[]) {
  return (
    left.length === right.length && left.every((value, i) => value === right[i])
  )
}

export function sameRevision(apr: ApprovalRow, reviewed: ApprovalRow) {
  return (
    apr.id === reviewed.id &&
    apr.tenantId === reviewed.tenantId &&
    apr.subjectKind === reviewed.subjectKind &&
    apr.agentExecutionId === reviewed.agentExecutionId &&
    apr.workItemId === reviewed.workItemId &&
    apr.mcpToolName === reviewed.mcpToolName &&
    apr.connectorBindingId === reviewed.connectorBindingId &&
    apr.connectorBindingVersion === reviewed.connectorBindingVersion &&
    apr.expectedTargetPreconditionRevision ===
      reviewed.expectedTargetPreconditionRevision &&
    apr.expiresAtMs === reviewed.expiresAtMs &&
    sameScope(apr.targetResourceUris, reviewed.targetResourceUris) &&
    sameScope(apr.requiredServices, reviewed.requiredServices) &&
    apr.currentPayloadJcsSha256 === reviewed.currentPayloadJcsSha256 &&
    apr.currentPayloadJson === reviewed.currentPayloadJson &&
    apr.requireClientProdCosign === reviewed.requireClientProdCosign &&
    apr.requesterPseudonymId === reviewed.requesterPseudonymId
  )
}

const dateTime = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "long",
})
export function deadline(apr: ApprovalRow) {
  const ms = apr.expiresAtMs
  return ms && Number.isFinite(new Date(ms).getTime())
    ? dateTime.format(ms)
    : null
}

export function useApprovalClock(requests: readonly ApprovalRow[]) {
  return useDeadlineClock(
    requests.map((apr) =>
      apr.status === "PENDING" ? (apr.expiresAtMs ?? 0) : 0,
    ),
  )
}

export function approvalBlock(
  apr: ApprovalRow,
  persona: ActivePersona,
  now: number,
) {
  if (apr.status !== "PENDING") return "This request is closed."
  if (!apr.expiresAtMs || !deadline(apr))
    return "The decision deadline is missing. Refresh this request."
  if (apr.expiresAtMs <= now) return "The decision deadline has passed."
  if (
    !apr.currentPayloadJcsSha256.trim() ||
    !apr.currentPayloadJson.trim() ||
    (isAccessRequest(apr) && !accessDetails(apr))
  )
    return "Some details are missing or inconsistent. Refresh this request."
  if (apr.requesterPseudonymId === persona.actorId)
    return "Another reviewer must decide your request."
  if (apr.modifierPseudonymIds.includes(persona.actorId))
    return "An independent reviewer must decide a proposal you edited."
  if (apr.voterIds.includes(persona.actorId))
    return "Your vote is recorded. Waiting for the other reviewers."
  const client =
    persona.boundTenantId === apr.tenantId &&
    (persona.role === "client_admin" || persona.role === "client_approver")
  const msp = isMspRole(persona.role)
  if (isAccessRequest(apr)) {
    if (apr.requireClientProdCosign && !client)
      return "Waiting for a client approver."
    if (!apr.requireClientProdCosign && !msp) return "Waiting for an MSP peer."
  } else if (!client && !msp) return "Waiting for an authorized reviewer."
}
