// @vitest-environment jsdom
import { create } from "@bufbuild/protobuf"
import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import {
  type ListTimelineEntriesRequest,
  TimelineEntrySchema,
  VisibilityTier,
} from "@openmsp/rpc-contracts"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { it, expect, vi } from "vitest"
import { TicketTimeline } from "../src/components/TicketTimeline"
import { timelineKey } from "../src/components/useTicketNotes"
import { setCustomRpcClientsForTests } from "../src/runtime/openmsp_data"
import { waitForText } from "./dom"

it("loads earlier updates only when opened and rejects a repeated cursor", async () => {
  const ticket = { tenantId: "tenant", id: "ticket", displayKey: "T-1" }
  const persona = {
    actorId: "user",
    role: "client_requester",
    displayName: "Alex",
  } as const
  const visibility = VisibilityTier.PUBLIC_REQUESTER
  const note = (id: number) =>
    create(TimelineEntrySchema, {
      id: String(id),
      tenantId: ticket.tenantId,
      workItemId: ticket.id,
      visibility,
      createdAt: timestampFromMs(1000 * id),
      bodyTokenizedMd: "Update number " + id,
    })
  const history = vi.fn(async ({ page }: ListTimelineEntriesRequest) =>
    page?.pageToken
      ? { entries: [note(1)], page: { nextPageToken: "older" } }
      : {
          entries: [5, 4, 3, 2, 1].map((i) => note(i + 1)),
          page: { totalCount: 6n, nextPageToken: "older" },
        },
  )
  setCustomRpcClientsForTests({
    operations: { listTimelineEntries: history },
  } as never)
  const client = new QueryClient()
  const host = document.createElement("div")
  document.body.appendChild(host)
  const root = createRoot(host)
  try {
    await act(async () =>
      root.render(
        <QueryClientProvider client={client}>
          <TicketTimeline
            notes={{
              ticket,
              persona,
              draft: {
                owner: "user",
                tenantId: ticket.tenantId,
                body: "",
                visibility,
              },
              edit: vi.fn(),
              pending: false,
              post: vi.fn(),
              key: timelineKey(persona, ticket),
            }}
          />
        </QueryClientProvider>,
      ),
    )
    await waitForText(host, "Earlier updates (1)")
    expect(history).toHaveBeenCalledOnce()
    expect(history.mock.calls[0]![0].page?.pageSize).toBe(5)
    expect(host.querySelectorAll("li")).toHaveLength(5)
    expect(host.textContent).not.toContain("Update number 1")
    await act(async () => {
      host.querySelector("summary")!.click()
    })
    await waitForText(host, "Ticket history changed. Refresh to try again.")
    expect(history).toHaveBeenCalledTimes(2)
    expect(history.mock.calls[1]![0].page).toMatchObject({
      pageToken: "older",
      pageSize: 25,
    })
    expect(host.querySelector("li")).toBeNull()
    expect(host.querySelector("textarea")).not.toBeNull()
  } finally {
    await act(async () => root.unmount())
    client.clear()
    host.remove()
    setCustomRpcClientsForTests(null)
  }
})
