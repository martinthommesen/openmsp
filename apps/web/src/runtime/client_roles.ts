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
