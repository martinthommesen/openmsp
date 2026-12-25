// Match the role priority used by the control plane for Zitadel claims.
const roles = [
  "msp_lead",
  "msp_operator",
  "compliance_auditor",
  "client_admin",
  "client_it_staff",
  "client_approver",
  "client_requester",
] as const

export type OidcPersonaRole = (typeof roles)[number]

export const isMspRole = (role: OidcPersonaRole) =>
  role === "msp_operator" || role === "msp_lead"

export const canAdministerTenant = (role: OidcPersonaRole) =>
  isMspRole(role) || role === "client_admin"

export const isWorkspaceEligibleRole = (role: OidcPersonaRole) =>
  canAdministerTenant(role) || role === "client_it_staff"

export const isPortalOnlyRole = (role: OidcPersonaRole) =>
  role === "client_requester" || role === "client_approver"

export const isComplianceAuditorRole = (role: OidcPersonaRole) =>
  role === "compliance_auditor"

export const normalizePersonaRoleString = (raw: string): OidcPersonaRole =>
  roles.find((role) => role === raw.trim()) ?? "client_requester"

export function roleFromClaims(
  claims: Record<string, unknown>,
): OidcPersonaRole {
  const direct = claims["role"]
  if (typeof direct === "string" && direct.trim())
    return normalizePersonaRoleString(direct)
  const project = claims["urn:zitadel:iam:org:project:roles"]
  const list = Array.isArray(claims["roles"]) ? claims["roles"] : []
  const candidates = new Set(
    [
      ...list.filter((item): item is string => typeof item === "string"),
      ...(project && typeof project === "object" && !Array.isArray(project)
        ? Object.keys(project)
        : []),
    ].map((value) => value.trim().toLowerCase()),
  )
  const role = roles.find((candidate) => candidates.has(candidate))
  if (role) return role
  if (candidates.has("platform_admin") || candidates.has("provider_admin"))
    return "msp_lead"
  return candidates.has("msp_sre") ? "msp_operator" : "client_requester"
}
