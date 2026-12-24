import {
  VisibilityTier,
  type KnowledgeEntry,
  type KnowledgeEntrySummary,
} from "@openmsp/rpc-contracts"
import { isMspRole, type OidcPersonaRole } from "./persona"
import type { ActivePersona } from "./openmsp_data"

export const articleKinds = new Map([
  ["runbook", "Runbook"],
  ["faq", "FAQ"],
  ["known_error", "Known error"],
  ["postmortem", "Postmortem"],
])
export const audiences = new Map([
  [VisibilityTier.TENANT_INTERNAL, "Tenant staff and approvers"],
  [VisibilityTier.MSP_INTERNAL, "MSP only"],
  [VisibilityTier.PUBLIC_REQUESTER, "Everyone in this tenant"],
])

export const articleScope = (persona: ActivePersona, tenantId: string) =>
  ["knowledge", persona.actorId, persona.role, tenantId] as const

export const canReadArticle = (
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

export function isVisibleArticle(
  article: KnowledgeEntry | KnowledgeEntrySummary,
  role: OidcPersonaRole,
  tenantId: string,
) {
  if (!tenantId || !article.id || !canReadArticle(role, article.visibility))
    return false
  return (
    article.tenantId === tenantId ||
    (!article.tenantId &&
      article.entryKind === "provider_shared_runbook" &&
      article.visibility === VisibilityTier.MSP_INTERNAL)
  )
}
