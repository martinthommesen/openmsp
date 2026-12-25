import { VisibilityTier } from "@openmsp/rpc-contracts"
import type { ActivePersona } from "./openmsp_data"
import { isMspRole, type OidcPersonaRole } from "./persona"

export interface TicketScope {
  readonly tenantId: string
  readonly workItemId: string
}

export interface TicketContext extends TicketScope {
  readonly displayKey: string
  readonly persona: ActivePersona
}

export const ticketAudiences = new Map([
  [VisibilityTier.MSP_INTERNAL, "MSP staff only"],
  [VisibilityTier.TENANT_INTERNAL, "IT, approvers and MSP staff"],
  [VisibilityTier.PUBLIC_REQUESTER, "Everyone with ticket access"],
])

export const canViewTier = (
  role: OidcPersonaRole,
  visibility: VisibilityTier,
) => {
  switch (visibility) {
    case VisibilityTier.MSP_INTERNAL:
      return isMspRole(role)
    case VisibilityTier.TENANT_INTERNAL:
      return role !== "client_requester" && role !== "compliance_auditor"
    case VisibilityTier.PUBLIC_REQUESTER:
      return role !== "compliance_auditor"
    default:
      return false
  }
}
