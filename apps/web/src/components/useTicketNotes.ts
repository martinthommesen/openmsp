import { VisibilityTier } from "@openmsp/rpc-contracts"
import { useQueryClient } from "@tanstack/react-query"
import { useLayoutEffect, useState } from "react"
import { useShellContext } from "../router"
import {
  type ActivePersona,
  type WorkItemRow,
  runWithResilientRpc,
} from "../runtime/openmsp_data"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { canViewTier } from "../runtime/visibility"

type Ticket = Pick<WorkItemRow, "tenantId" | "id" | "displayKey">
type Draft = {
  tenantId: string
  owner: string
  body: string
  visibility: VisibilityTier
  notice?: { tone: "error" | "healthy"; message: string } | undefined
}

export const timelineKey = (persona: ActivePersona, item: Ticket) =>
  ["timeline", persona.actorId, persona.role, item.tenantId, item.id] as const

// Keep drafts in memory when navigating between tickets. The selected ticket
// can change while a post is in flight, and the next note may already be underway.
export function useTicketNotes() {
  const { persona, authorizedTenants, directoryStatus } = useShellContext()
  const owner = JSON.stringify([persona.actorId, persona.role])
  const commands = useCommandAttempts(owner)
  const query = useQueryClient()
  const [drafts, setDrafts] = useState(() => new Map<string, Draft>())
  useLayoutEffect(() => {
    if (directoryStatus === "pending") return
    const visible = new Set(authorizedTenants.map((t) => t.id))
    const expired = [...drafts].filter(
      ([, draft]) => draft.owner !== owner || !visible.has(draft.tenantId),
    )
    if (!expired.length) return
    for (const [slot] of expired) commands.cancel(slot)
    setDrafts((previous) => {
      const next = new Map(previous)
      for (const [slot] of expired) next.delete(slot)
      return next
    })
  }, [authorizedTenants, directoryStatus, owner, drafts, commands])

  return (ticket: Ticket) => {
    const key = timelineKey(persona, ticket)
    const slot = JSON.stringify(key)
    const initial: Draft = {
      owner,
      tenantId: ticket.tenantId,
      body: "",
      visibility:
        persona.role === "client_requester"
          ? VisibilityTier.PUBLIC_REQUESTER
          : VisibilityTier.TENANT_INTERNAL,
    }
    const draft = drafts.get(slot) ?? initial
    function edit(patch: Partial<Pick<Draft, "body" | "visibility">>) {
      setDrafts((prev) =>
        new Map(prev).set(slot, {
          ...(prev.get(slot) ?? initial),
          ...patch,
          notice: undefined,
        }),
      )
    }
    function report(notice: NonNullable<Draft["notice"]>) {
      setDrafts((prev) => {
        const current = prev.get(slot)
        if (!current) return prev
        const clear = notice.tone === "healthy" && current === draft
        return new Map(prev).set(slot, {
          ...(clear ? initial : current),
          notice,
        })
      })
    }
    async function post() {
      const bodyMd = draft.body.trim()
      if (!bodyMd || !canViewTier(persona.role, draft.visibility)) return
      try {
        const result = await commands.run(
          slot,
          {
            tenantId: ticket.tenantId,
            workItemId: ticket.id,
            bodyMd,
            visibility: draft.visibility,
          },
          async (body, signal) => {
            const { entry } = await runWithResilientRpc(
              "OperationsService.AppendTimelineEntry",
              (c, s) => c.operations.appendTimelineEntry(body, { signal: s }),
              signal,
            )
            if (
              !entry?.id ||
              entry.tenantId !== ticket.tenantId ||
              entry.workItemId !== ticket.id ||
              entry.visibility !== draft.visibility ||
              entry.entryType !== "COMMENT"
            )
              throw new Error(
                "The note could not be confirmed. Retry the unchanged draft.",
              )
            return entry
          },
        )
        if (!result) return
        report({
          tone: "healthy",
          message: `Posted timeline note to ${ticket.displayKey}.`,
        })
        await query.invalidateQueries({ queryKey: key })
      } catch (err) {
        report({
          tone: "error",
          message:
            err instanceof Error
              ? err.message
              : "Could not post this note. Retry the unchanged draft.",
        })
      }
    }
    return {
      persona,
      ticket,
      key,
      draft,
      pending: commands.pending(slot),
      edit,
      post,
    }
  }
}

export type TicketNotes = ReturnType<ReturnType<typeof useTicketNotes>>
