import { isMspRole, type OidcPersonaRole } from "./persona"

// Ordered from everyday requests to tenant administration.
export const clientRoles = [
  {
    id: "client_requester",
    name: "Requester",
    summary: "Members can submit requests and view the client portal.",
  },
  {
    id: "client_operator",
    name: "Operator",
    summary:
      "Members can review operational data and triage tickets and alarms.",
  },
  {
    id: "client_approver",
    name: "Approver",
    summary:
      "Members can review operational data and approve proposed changes.",
  },
  {
    id: "client_lockbox_approver",
    name: "Lockbox approver",
    summary:
      "Members can approve temporary operator access. They also need a role that opens the portal.",
  },
  {
    id: "client_admin",
    name: "Tenant administrator",
    summary:
      "Members can grant access, issue directory tokens, manage integrations and approve changes.",
  },
] as const
export function clientRole(relation: string) {
  return clientRoles.find((role) => role.id === relation)
}

const operatorRoles = [
  {
    id: "eligible_jit_operator",
    name: "JIT requester",
    summary:
      "Can request temporary MSP access. A separate approval is still required.",
  },
  {
    id: "msp_jit_peer_approver",
    name: "JIT peer approver",
    summary:
      "Can approve temporary access for another MSP operator under peer approval.",
  },
] as const

export const directRoles = [
  ...clientRoles,
  ...operatorRoles,
  {
    id: "active_agent",
    name: "Worker",
    summary:
      "Can operate for this tenant even when MSP staff must request temporary access.",
  },
] as const

export function directRole(relation: string) {
  return directRoles.find((role) => role.id === relation)
}

export const canAssignDirectRole = (role: OidcPersonaRole, relation: string) =>
  isMspRole(role) ||
  (role === "client_admin" &&
    !operatorRoles.some((choice) => choice.id === relation))
