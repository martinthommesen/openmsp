import {
  VisibilityTier,
  type KnowledgeEntry,
  type KnowledgeEntrySummary,
} from "@openmsp/rpc-contracts"
import { canViewTier } from "./visibility"
import type { OidcPersonaRole } from "./persona"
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

export function isVisibleArticle(
  article: KnowledgeEntry | KnowledgeEntrySummary,
  role: OidcPersonaRole,
  tenantId: string,
) {
  if (!tenantId || !article.id || !canViewTier(role, article.visibility))
    return false
  return (
    article.tenantId === tenantId ||
    (!article.tenantId &&
      article.entryKind === "provider_shared_runbook" &&
      article.visibility === VisibilityTier.MSP_INTERNAL)
  )
}
