import { create } from "@bufbuild/protobuf"
import { timestampNow } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import {
  newUuidV7,
  type OperationsService,
  WorkItemLinkSchema,
  type WorkItemLink,
} from "@openmsp/rpc-contracts"
import type { DemoCommand } from "./demo_commands"
import { isWorkspaceEligibleRole, type OidcPersonaRole } from "./persona"
import { relationships } from "./ticketLinks"
import type { TicketLabel } from "./ticketSearch"

export function demoTicketLinks(
  roleFor: (tenant: string) => OidcPersonaRole | undefined,
  visible: (tenant: string) => readonly TicketLabel[],
  command: DemoCommand,
) {
  const links = new Map<string, WorkItemLink>()
  function access(tenant: string, write: boolean) {
    const role = roleFor(tenant)
    if (
      !role ||
      !(isWorkspaceEligibleRole(role) || (!write && role === "client_approver"))
    )
      throw new ConnectError("Ticket access required.", Code.PermissionDenied)
    const tickets = visible(tenant).filter((item) => item.tenantId === tenant)
    const byId = new Map(tickets.map((row) => [row.id, row]))
    return {
      get(key: string) {
        const needle = key.trim()
        const ticket =
          byId.get(needle.toLowerCase()) ??
          tickets.find((row) => row.displayKey === needle)
        if (!ticket) throw new ConnectError("Ticket not found.", Code.NotFound)
        return ticket
      },
      canRead(link: WorkItemLink) {
        return (
          byId.has(link.sourceWorkItemId) && byId.has(link.targetWorkItemId)
        )
      },
    }
  }
  return {
    listWorkItemLinks(req) {
      const tickets = access(req.tenantId, false)
      const item = tickets.get(req.workItemId)
      return {
        links: [...links.values()].filter(
          (l) =>
            (l.sourceWorkItemId === item.id ||
              l.targetWorkItemId === item.id) &&
            tickets.canRead(l),
        ),
      }
    },
    linkWorkItems(req) {
      const tickets = access(req.tenantId, true)
      const src = tickets.get(req.sourceWorkItemId)
      const dst = tickets.get(req.targetWorkItemId)
      const linkKind = req.linkKind.trim().toLowerCase()
      if (src.id === dst.id || !relationships.has(linkKind))
        throw new ConnectError(
          "Invalid ticket relationship.",
          Code.InvalidArgument,
        )
      return command(req, () => {
        for (const l of links.values())
          if (
            l.sourceWorkItemId === src.id &&
            l.targetWorkItemId === dst.id &&
            l.linkKind === linkKind
          )
            throw new ConnectError(
              "Tickets already linked.",
              Code.AlreadyExists,
            )
        const link = create(WorkItemLinkSchema, {
          id: newUuidV7(),
          sourceWorkItemId: src.id,
          targetWorkItemId: dst.id,
          sourceDisplayKey: src.displayKey,
          targetDisplayKey: dst.displayKey,
          linkKind,
          createdAt: timestampNow(),
        })
        links.set(link.id, link)
        return { link, auditSeal: { entryHash: newUuidV7() } }
      })
    },
    unlinkWorkItems(req) {
      const tickets = access(req.tenantId, true)
      return command(req, () => {
        const link = links.get(req.linkId.trim().toLowerCase())
        if (!link || !tickets.canRead(link))
          throw new ConnectError("Ticket link not found.", Code.NotFound)
        links.delete(link.id)
        return { auditSeal: { entryHash: newUuidV7() } }
      })
    },
  } satisfies Partial<ServiceImpl<typeof OperationsService>>
}
