// @vitest-environment jsdom
import { Code, ConnectError, createRouterTransport } from "@connectrpc/connect"
import {
  BlueprintKind,
  CatalogService,
  DEMO_IDS,
  makeClientsFromTransport,
  OperationsService,
  PartyService,
  TopologyService,
  type CreateWorkItemRequest,
  WorkItemKind,
} from "@openmsp/rpc-contracts"
import { act } from "react"
import { afterEach, expect, it } from "vitest"
import {
  actions,
  findLabeledControl,
  setControlValue,
  waitFor,
  waitForText,
} from "./dom"
import {
  cleanupTestSession,
  mountAppAt,
  setupTestSessionWithClients,
} from "./workspace"

afterEach(cleanupTestSession)

const tenant = DEMO_IDS.tenantFjordBank
const mail = { sidUri: "sid:cfs:mail", displayName: "Business mail" }
const chat = { sidUri: "sid:cfs:chat", displayName: "Chat" }
async function portal() {
  const requests: CreateWorkItemRequest[] = []
  const data = {
    services: [mail, chat],
    offline: false,
    statementOffline: false,
    recommendTicket: false,
  }
  const transport = createRouterTransport(({ service }) => {
    service(PartyService, {
      listAuthorizedTenants: () => ({
        tenants: [{ id: tenant, displayName: "Bank" }],
      }),
    })
    service(TopologyService, {
      listPortalServices: () => {
        if (data.offline)
          throw new ConnectError("Service unavailable", Code.Internal)
        return { services: data.services }
      },
    })
    service(CatalogService, {
      resolveEffectiveCatalog: () => ({
        effectiveCatalogSpecs: [
          {
            id: "shared",
            key: "namespace",
            title: "Namespace",
            majorVersion: 1,
            kind: BlueprintKind.CATALOG_SPEC,
            jsonSchema: JSON.stringify({
              type: "object",
              properties: {
                namespace_slug: { type: "string", title: "Namespace slug" },
              },
            }),
          },
        ],
      }),
      routeConversationalIntent: () =>
        data.recommendTicket
          ? {
              recommendedWorkItemKind: WorkItemKind.TROUBLE_TICKET,
              assistantReplyMd: "Contact support.",
            }
          : {
              recommendedBlueprintId: "shared",
              prefilledFieldsJson: '{"namespace_slug":"prefilled"}',
            },
      listTenantUsageStatements: () => {
        if (data.statementOffline)
          throw new ConnectError("No statement", Code.Internal)
        return { statements: [], page: { totalCount: 0n } }
      },
    })
    service(OperationsService, {
      createWorkItem: (req) => {
        requests.push(req)
        throw new ConnectError("Reply lost", Code.Internal)
      },
    })
  })
  await setupTestSessionWithClients(makeClientsFromTransport(transport))
  const { host, queryClient } = await mountAppAt("/portal")
  const refresh = () =>
    act(async () => {
      await queryClient.refetchQueries({ type: "active" })
    })
  const input = (name: string) =>
    findLabeledControl<HTMLInputElement>(host, name, "input")
  const select = (name: string) =>
    findLabeledControl<HTMLSelectElement>(host, name, "select")
  await waitForText(host, "Business mail")
  return { host, data, requests, input, select, refresh, ...actions(host) }
}

it.each(["ticket", "order"])(
  "preserves the associated service across a missing %s reply and a subscription change",
  async (kind) => {
    const { press, host, button, requests, data, select, input, refresh } =
      await portal()
    const ticket = kind === "ticket"
    const action = ticket ? "Create Support Ticket" : "Place order"
    const field = ticket ? "Affected service" : "Related service"
    if (ticket) await press("Open a ticket")
    const summary = ticket
      ? input("Support Ticket Summary")
      : input("Namespace slug")
    await act(async () => {
      setControlValue(summary, "accounts")
      setControlValue(select(field), mail.sidUri)
    })
    await press(action)
    await waitForText(host, "Reply lost")
    expect(requests).toHaveLength(1)
    expect(requests[0]?.impactedCfsUris).toEqual([mail.sidUri])
    data.services = [chat]
    await refresh()
    await waitFor(() =>
      expect(host.textContent).toContain("no longer subscribed"),
    )
    expect(select(field).value).toBe(mail.sidUri)
    expect(button(action).disabled).toBe(true)
    await act(async () => {
      summary
        .closest("form")!
        .dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    })
    expect(requests).toHaveLength(1)
    data.services = [mail]
    await refresh()
    await press(action)
    await waitFor(() => expect(requests).toHaveLength(2))
    expect(requests[1]).toEqual(requests[0])
    data.services = []
    await refresh()
    await waitFor(() => expect(button(action).disabled).toBe(true))
    await act(async () => setControlValue(select(field), ""))
    await press(action)
    await waitFor(() => expect(requests).toHaveLength(3))
    expect(requests[2]?.impactedCfsUris).toEqual([])
    expect(requests[2]?.idempotencyKey).not.toBe(requests[1]?.idempotencyKey)
  },
)

it("keeps the draft while subscription and statement refreshes fail independently", async () => {
  const { press, host, button, data, select, refresh } = await portal()
  await act(async () => setControlValue(select("Related service"), mail.sidUri))
  data.offline = true
  data.statementOffline = true
  await refresh()
  await waitFor(() => expect(button("Place order").disabled).toBe(true))
  expect(select("Related service").value).toBe(mail.sidUri)
  data.statementOffline = false
  await press("Retry statement")
  await waitFor(() => expect(host.textContent).not.toContain("Retry statement"))
  expect(button("Place order").disabled).toBe(true)
  data.offline = false
  await press("Refresh services")
  await waitFor(() => expect(button("Place order").disabled).toBe(false))
  expect(select("Related service").value).toBe(mail.sidUri)
})
