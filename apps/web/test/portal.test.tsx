// @vitest-environment jsdom
import { create } from "@bufbuild/protobuf"
import {
  getClients,
  PERSONA_PRESETS,
  projectWorkItemMutationResponse,
  switchActivePersonaAndPurgeCaches,
} from "../src/runtime/openmsp_data"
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
  VisibilityTier,
  WorkItemSchema,
} from "@openmsp/rpc-contracts"
import { act } from "react"
import { afterEach, expect, it } from "vitest"
import {
  actions,
  findLabeledControl,
  linkedDescriptions,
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
async function portal(
  extra: Record<string, unknown> = {},
  required: string[] = [],
  order: string[] = [],
) {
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
            uiFormLayoutJson: order.length
              ? JSON.stringify({
                  sections: [{ title: "Reservation", fields: order }],
                })
              : "",
            jsonSchema: JSON.stringify({
              type: "object",
              required,
              properties: {
                ...extra,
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

it("lets the user review a help suggestion without discarding an order or ticket draft", async () => {
  const { data, host, input, press, requests } = await portal()
  const name = () => input("Namespace slug")
  const intent = () => input("What do you need help with?")
  const title = () => input("Support Ticket Summary")
  await act(async () => {
    setControlValue(name(), "keep-this-name")
    setControlValue(intent(), "A staging namespace")
  })
  await press("Find help")
  await waitForText(host, "Replace order draft")
  expect(name().value).toBe("keep-this-name")
  await press("Open a ticket")
  await act(async () => setControlValue(title(), "Explicit title"))
  data.recommendTicket = true
  await act(async () => setControlValue(intent(), "I cannot connect"))
  await press("Find help")
  await waitForText(host, "Contact support.")
  expect(title().value).toBe("Explicit title")
  await press("Browse catalog")
  expect(name().value).toBe("keep-this-name")
  data.recommendTicket = false
  await press("Find help")
  await press("Replace order draft")
  await waitFor(() => expect(name().value).toBe("prefilled"))
  await press("Open a ticket")
  expect(title().value).toBe("Explicit title")
  expect(requests).toEqual([])
})

it("prefills a new support draft only once and leaves the other form intact", async () => {
  const { data, host, input, press } = await portal()
  data.recommendTicket = true
  await act(async () =>
    setControlValue(
      input("What do you need help with?"),
      "Can’t reach the gateway",
    ),
  )
  await press("Find help")
  await waitForText(host, "Support Ticket Summary")
  const summary = input("Support Ticket Summary")
  expect(summary.value).toBe("Can’t reach the gateway")
  await act(async () =>
    setControlValue(input("What do you need help with?"), "On second thought"),
  )
  await press("Find help")
  await waitForText(host, "Contact support.")
  expect(summary.value).toBe("Can’t reach the gateway")
})

it("lists visible tickets in batches and keeps focus after filtering or showing more", async () => {
  const { host, press, input } = await portal()
  await act(async () => {
    for (let n = 1; n <= 12; n++) {
      await projectWorkItemMutationResponse(
        create(WorkItemSchema, {
          id: "portal-" + n,
          displayKey: "TEST-" + n,
          title: "Report number " + n,
          tenantId: tenant,
          kind: WorkItemKind.TROUBLE_TICKET,
          version: 1n,
          visibility:
            n === 12
              ? VisibilityTier.MSP_INTERNAL
              : VisibilityTier.PUBLIC_REQUESTER,
          lifecycleState: n === 9 ? "RESOLVED" : "OPEN",
        }),
      )
    }
  })
  const find = await waitFor(() => input("Find a ticket or order"))
  const rows = () => Array.from(host.querySelectorAll("li h3"))
  await act(async () => setControlValue(find, "test-"))
  expect(rows()).toHaveLength(5)
  await press("Show 5 more")
  expect(document.activeElement).toBe(rows()[5])
  await press("Show 1 more")
  expect(document.activeElement).toBe(rows()[10])
  expect(document.activeElement?.textContent).toBe("Report number 9")
  expect(host.textContent).not.toContain("Report number 12")
  await act(async () => setControlValue(find, "test-1"))
  expect(rows().map((el) => el.textContent)).toEqual([
    "Report number 1",
    "Report number 11",
    "Report number 10",
  ])
  await act(async () => setControlValue(find, "missing"))
  expect(host.textContent).toContain("No matching tickets or orders.")
  await press("Clear search")
  expect(document.activeElement).toBe(find)
  expect(find.value).toBe("")
  expect(rows()).toHaveLength(5)
})

it("replaces the entire help and ticket forms on each organization switch", async () => {
  await setupTestSessionWithClients(null)
  const { host } = await mountAppAt("/portal")
  const { press } = actions(host)
  const find = (name: string) =>
    findLabeledControl<HTMLInputElement>(host, name, "input")
  await press("Open a ticket")
  const org = findLabeledControl<HTMLSelectElement>(
    host,
    "Organization",
    "select",
  )
  const first = org.value
  const next = Array.from(org.options).find(
    (o) => o.value && o.value !== first,
  )!.value
  await act(async () => {
    setControlValue(find("What do you need help with?"), "Private question")
    setControlValue(find("Support Ticket Summary"), "Private draft")
  })
  for (const id of [next, first, next]) {
    await act(async () => setControlValue(org, id))
    expect(host.querySelectorAll("input[name=intent]")).toHaveLength(1)
    expect(host.querySelectorAll("input[name=title]")).toHaveLength(1)
    expect(find("What do you need help with?").value).toBe(
      id === first ? "Private question" : "",
    )
    expect(find("Support Ticket Summary").value).toBe(
      id === first ? "Private draft" : "",
    )
  }
})

it("confirms the final client vote after the live queue removes its last proposal", async () => {
  await setupTestSessionWithClients(null)
  const { intelligence } = getClients()
  const { approval } = await intelligence.getApprovalRequest({
    tenantId: tenant,
    approvalRequestId: DEMO_IDS.approvalApr501,
  })
  await intelligence.decideApprovalRequest({
    tenantId: tenant,
    approvalRequestId: approval!.id,
    approved: true,
    expectedPayloadJcsSha256: approval!.currentPayloadJcsSha256,
    idempotencyKey: "operator-vote",
  })
  const approver = PERSONA_PRESETS.find((p) => p.role === "client_approver")!
  await switchActivePersonaAndPurgeCaches(approver)
  const { host } = await mountAppAt("/portal")
  const { press } = actions(host)
  await press("Review change")
  await press("Co-sign change")
  await waitFor(() => expect(host.querySelector("#portal-review")).toBeNull())
  await waitForText(host, "Approval complete for FjordBank ASA.")
  expect(host.querySelector("dialog[open]")).toBeNull()
  expect(document.activeElement).not.toBe(document.body)
  expect(document.activeElement?.textContent).toContain("Approval complete")
})

it("keeps integer digits and selected types when sending a catalog order", async () => {
  const { press, host, requests, input, select } = await portal(
    {
      quota: {
        title: "Allocation ID",
        type: "integer",
        description: "Use the whole number on your reservation.",
      },
      hours: { title: "Duration", type: "integer", minimum: 1 },
      mode: { title: "Billing mode", enum: [1, "1", false] },
      notify: { title: "Send notifications", type: "boolean" },
      codes: {
        title: "Plan codes",
        type: "array",
        items: { enum: [0, "0", true] },
        uniqueItems: true,
      },
      renew: { title: "Renew", type: "boolean" },
    },
    ["quota", "mode", "notify"],
  )
  const id = input("Allocation ID")
  expect(id.hasAttribute("inputmode")).toBe(false)
  expect(linkedDescriptions(id)).toEqual([
    "Use the whole number on your reservation.",
  ])
  expect(input("Duration").getAttribute("inputmode")).toEqual("numeric")
  await act(async () => {
    setControlValue(id, "9223372036854775808")
  })
  await press("Place order")
  await waitFor(() => expect(id.getAttribute("aria-invalid")).toBe("true"))
  expect(document.activeElement).toBe(id)
  expect(requests).toEqual([])
  expect(linkedDescriptions(id)[1]).toContain("64-bit")
  await act(async () => {
    setControlValue(id, "9007199254740993")
    setControlValue(select("Billing mode"), "1")
    setControlValue(select("Send notifications"), "false")
    host.querySelector<HTMLInputElement>('input[type="checkbox"]')!.click()
  })
  await waitFor(() => expect(id.getAttribute("aria-invalid")).toBe("false"))
  await press("Place order")
  await waitForText(host, "Reply lost")
  expect(linkedDescriptions(id)).toEqual([
    "Use the whole number on your reservation.",
  ])
  expect(requests).toHaveLength(1)
  const payload = requests[0]!.orderItems[0]!.serviceCharacteristicsJson
  expect(payload).toBe(requests[0]!.customFieldsJson)
  expect(payload).toContain('"quota":9007199254740993')
  expect(payload).toContain('"mode":1')
  expect(payload).toContain('"notify":false')
  expect(payload).toContain('"codes":[0]')
  expect(payload).not.toContain("renew")
})

it("focuses the first visible issue and describes errors without competing alerts", async () => {
  const { press, host, requests, input } = await portal(
    {
      team: { title: "Team name", type: "string" },
      hours: { title: "Duration", minimum: 1, maximum: 8 },
    },
    ["team", "hours"],
    ["hours", "team"],
  )
  const duration = input("Duration")
  const form = duration.form!
  expect(form.querySelectorAll('[aria-invalid="true"]')).toHaveLength(0)
  await press("Place order")
  await waitFor(() =>
    expect(duration.getAttribute("aria-invalid")).toBe("true"),
  )
  expect(document.activeElement).toBe(duration)
  expect(form.querySelectorAll('[role="alert"]')).toHaveLength(0)
  expect(form.querySelector('[aria-live="polite"]')?.textContent).toBe("")
  await act(async () => {
    setControlValue(duration, "4")
    setControlValue(input("Team name"), "Support")
  })
  await press("Place order")
  await waitForText(host, "Reply lost")
  expect(requests).toHaveLength(1)
  expect(JSON.parse(requests[0]!.customFieldsJson)).toEqual({
    team: "Support",
    hours: 4,
  })
})

it("explains the effective bounds and alternatives on a tenant's order", async () => {
  const { host, input, press, requests } = await portal(
    {
      cpu: {
        title: "CPU quota",
        type: "integer",
        minimum: 2,
        maximum: 32,
        anyOf: [{ maximum: 2 }, { minimum: 6 }],
      },
    },
    ["cpu"],
  )
  const quota = input("CPU quota")
  const hint = "Choose a whole number from 2 to 32."
  expect(linkedDescriptions(quota)).toEqual([hint])
  await act(async () => setControlValue(quota, "3"))
  await press("Place order")
  await waitFor(() => expect(quota.getAttribute("aria-invalid")).toBe("true"))
  expect(linkedDescriptions(quota)).toEqual([
    hint,
    "CPU quota must be at most 2 or at least 6",
  ])
  expect(requests).toEqual([])
  await act(async () => setControlValue(quota, "6"))
  expect(linkedDescriptions(quota)).toEqual([hint])
  await press("Place order")
  await waitForText(host, "Reply lost")
  expect(requests).toHaveLength(1)
})
