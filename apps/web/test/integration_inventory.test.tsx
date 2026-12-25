// @vitest-environment jsdom
import {
  Code,
  ConnectError,
  createRouterTransport,
  type ServiceImpl,
} from "@connectrpc/connect"
import {
  ConnectorService,
  EventHubService,
  DEMO_IDS,
  makeClientsFromTransport,
} from "@openmsp/rpc-contracts"
import { act } from "react"
import { it, expect, afterEach } from "vitest"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import { PERSONA_PRESETS } from "../src/runtime/openmsp_data"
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
  selectTargetTenant,
  setupTestSessionWithClients,
} from "./workspace"

afterEach(cleanupTestSession)
const tenantId = DEMO_IDS.tenantFjordBank
const other = DEMO_IDS.tenantOsloLogistics
const binding = (id: string) => ({
  tenantId,
  id,
  name: id,
  version: 2n,
  connectorType: "observability.otel",
  executionPlane: "CONTROL_PLANE",
  enabled: true,
})
const subscription = (id: string) => ({
  tenantId,
  id,
  callbackUrl: "https://events.example.test/" + id + "?token=private",
  tmfApiCode: "TMF621",
  active: true,
})
async function open(
  connector: Partial<ServiceImpl<typeof ConnectorService>>,
  eventHub: Partial<ServiceImpl<typeof EventHubService>> = {},
) {
  const demo = createDemoFallbackClients({
    getCurrentPersona: () => PERSONA_PRESETS[0]!,
  })
  const clients = makeClientsFromTransport(
    createRouterTransport(({ service }) => {
      service(ConnectorService, {
        listConnectorBindings: () => ({ bindings: [] }),
        ...connector,
      })
      service(EventHubService, {
        listHubSubscriptions: () => ({ subscriptions: [] }),
        ...eventHub,
      })
    }),
  )
  await setupTestSessionWithClients({
    ...demo,
    connector: clients.connector,
    eventHub: clients.eventHub,
  })
  const { host } = await mountAppAt("/integrations")
  await selectTargetTenant(host, tenantId)
  return { host, ...actions(host) }
}

it("retains loaded connectors on a later error, focuses the new row and prevents changes when a refresh fails", async () => {
  const calls: string[] = []
  let idleCalls = 0
  let offline = false
  const { host, button, press } = await open(
    {
      listConnectorBindings({ page }) {
        if (!page?.includeTotalCount || !page.pageSize)
          throw new Error("expected a bounded page with total")
        calls.push(page.pageToken)
        if (offline || calls.length === 2)
          throw new ConnectError("Offline", Code.Unavailable)
        return {
          bindings: [binding(page.pageToken ? "Earlier" : "Latest")],
          page: { nextPageToken: page.pageToken ? "" : "next", totalCount: 2n },
        }
      },
    },
    {
      listHubSubscriptions() {
        idleCalls++
        return {}
      },
    },
  )
  await waitForText(host, "Showing 1 of 2")
  expect(idleCalls).toBe(0)
  button("Load more connectors").focus()
  await press("Load more connectors")
  await waitForText(host, "Could not load more connectors")
  expect(host.textContent).toContain("Latest")
  await press("Retry loading connectors")
  await waitForText(host, "Earlier")
  expect(document.activeElement?.querySelector("h3")?.textContent).toBe(
    "Earlier",
  )
  expect(calls).toEqual(["", "next", "next"])
  offline = true
  await press("Refresh connectors")
  await waitForText(host, "Could not refresh connectors")
  expect(button("Pause Connector Latest").disabled).toBe(true)
  expect(button("Delete Binding Earlier").disabled).toBe(true)
  offline = false
  await press("Retry connectors")
  await waitFor(() =>
    expect(button("Delete Binding Earlier").disabled).toBe(false),
  )
  expect(calls.slice(-2)).toEqual(["", "next"])
})

it("never auto-selects one subscription from a partial list or removes a different destination", async () => {
  const reads: string[] = []
  const keys: string[] = []
  let removed = false
  const { host, button, press } = await open(
    {},
    {
      listHubSubscriptions({ page }) {
        if (removed)
          return {
            subscriptions: [subscription("first")],
            page: { totalCount: 1n },
          }
        return {
          subscriptions: [subscription(page?.pageToken ? "second" : "first")],
          page: {
            totalCount: 2n,
            nextPageToken: page?.pageToken ? "" : "older",
          },
        }
      },
      listWebhookDeliveries(req) {
        reads.push(req.subscriptionId)
        return {
          deliveries: [
            {
              id: req.page?.pageToken ? 3n : 4n,
              subscriptionId: req.subscriptionId,
              status: "dead_letter",
            },
          ],
          page: { nextPageToken: req.page?.pageToken ? "" : "more" },
        }
      },
      unregisterHubSubscription(req) {
        expect(req.tenantId).toBe(tenantId)
        expect(req.subscriptionId).toBe("second")
        keys.push(req.idempotencyKey)
        if (keys.length === 1)
          throw new ConnectError("Reply lost", Code.Unavailable)
        const auditSeal = {
          tenantId,
          action: "hub.unsubscribed",
          targetUri: "openmsp://hub/second",
        }
        if (keys.length === 2)
          return { auditSeal: { ...auditSeal, tenantId: other } }
        removed = true
        return { auditSeal }
      },
    },
  )
  await press("Webhooks")
  await waitForText(host, "Showing 1 of 2")
  const select = findLabeledControl<HTMLSelectElement>(
    host,
    "Subscription",
    "select",
  )
  expect(select.value).toBe("")
  expect(reads).toEqual([])
  button("Load more subscriptions").focus()
  await press("Load more subscriptions")
  await waitFor(() => expect(select.options).toHaveLength(3))
  expect(document.activeElement).toBe(select)
  await act(async () => setControlValue(select, "second"))
  await waitForText(host, "Delivery #4")
  button("Load more deliveries").focus()
  await press("Load more deliveries")
  await waitForText(host, "Delivery #3")
  expect(document.activeElement?.textContent).toContain("Delivery #3")
  expect(reads).toEqual(["second", "second"])
  await press("Unsubscribe")
  const dialog = button("Confirm removal").closest("dialog")!
  expect(dialog.textContent).toContain("events.example.test/second")
  expect(dialog.textContent).toContain("delivery history")
  expect(host.textContent).not.toContain("token=private")
  expect(keys).toEqual([])
  await press("Cancel")
  await press("Unsubscribe")
  await press("Confirm removal")
  await waitForText(host, "Reply lost")
  await press("Confirm removal")
  await waitForText(host, "Removal was not confirmed")
  await press("Confirm removal")
  await waitForText(host, "Subscription removed")
  await waitFor(() => expect(select.options).toHaveLength(2))
  expect(select.value).toBe("")
  expect(keys[0]).toBeTruthy()
  expect(keys).toEqual([keys[0], keys[0], keys[0]])
  expect(reads.every((id) => id === "second")).toBe(true)
})

it("keeps the connector draft and original key until the server confirms its exact scope", async () => {
  const keys: string[] = []
  const { host, press } = await open({
    registerConnectorBinding(req) {
      keys.push(req.idempotencyKey)
      const binding = {
        id: "registered",
        tenantId,
        name: req.name,
        connectorType: req.connectorType,
        executionPlane: req.executionPlane,
        edgeZone: req.edgeZone,
        configPayloadJson: keys.length === 1 ? "{}" : req.configPayloadJson,
        enabled: true,
        version: 1n,
      }
      return { binding }
    },
  })
  const zone = findLabeledControl<HTMLInputElement>(
    host,
    "SPIFFE Edge Zone",
    "input",
  )
  const config = findLabeledControl<HTMLTextAreaElement>(
    host,
    "Discovery & Remediation Scope",
    "textarea",
  )
  await act(async () => {
    setControlValue(zone, "payments")
    setControlValue(
      config,
      JSON.stringify({
        cluster_name: "payments",
        auth_mode: "in_cluster_service_account",
      }),
    )
  })
  await press("Register Connector Binding")
  await waitForText(host, "did not confirm")
  expect(zone.value).toBe("payments")
  await press("Register Connector Binding")
  await waitForText(host, "Registered Edge Kubernetes.")
  expect(keys[0]).toBeTruthy()
  expect(keys).toEqual([keys[0], keys[0]])
})

it("keeps the receiver draft after a mismatched registration and clears success when that subscription is removed", async () => {
  const keys: string[] = []
  const added = subscription("registered")
  let exists = false
  const { host, press } = await open(
    {},
    {
      listHubSubscriptions() {
        return { subscriptions: exists ? [added] : [] }
      },
      listWebhookDeliveries() {
        return { deliveries: [] }
      },
      registerHubSubscription(req) {
        keys.push(req.idempotencyKey)
        if (keys.length === 1)
          return {
            subscription: {
              ...added,
              callbackUrl: "https://events.example.test/different",
            },
          }
        exists = true
        return { subscription: added }
      },
      unregisterHubSubscription(req) {
        exists = false
        return {
          auditSeal: {
            tenantId,
            action: "hub.unsubscribed",
            targetUri: "openmsp://hub/" + req.subscriptionId,
          },
        }
      },
    },
  )
  await press("Webhooks")
  const address = findLabeledControl<HTMLInputElement>(
    host,
    "HTTPS Callback URL",
    "input",
  )
  await act(async () => setControlValue(address, added.callbackUrl))
  await press("Register Hub Subscription")
  await waitForText(host, "did not confirm")
  expect(address.value).toBe(added.callbackUrl)
  await press("Register Hub Subscription")
  await waitForText(host, "Webhook registered.")
  expect(keys).toEqual([keys[0], keys[0]])
  await press("Unsubscribe")
  await press("Confirm removal")
  await waitForText(host, "No subscriptions registered")
  expect(host.textContent).not.toContain("Webhook registered.")
})

it("offers only published types and keeps the receiver while switching event source", async () => {
  let registered:
    { tmfApiCode: string; callbackUrl: string; queryFilter: string } | undefined
  const { host, press } = await open(
    {},
    {
      listHubSubscriptions() {
        return {
          subscriptions: registered
            ? [{ ...subscription("active"), ...registered }]
            : [],
        }
      },
      listWebhookDeliveries() {
        return { deliveries: [] }
      },
      registerHubSubscription(req) {
        registered = {
          tmfApiCode: req.tmfApiCode,
          callbackUrl: req.callbackUrl,
          queryFilter: req.queryFilter,
        }
        return { subscription: { ...subscription("active"), ...registered } }
      },
    },
  )
  await press("Webhooks")
  const source = findLabeledControl<HTMLSelectElement>(
    host,
    "Event source",
    "select",
  )
  const type = () =>
    findLabeledControl<HTMLSelectElement>(host, "Event type", "select")
  const text = findLabeledControl<HTMLInputElement>(
    host,
    "Event data contains",
    "input",
  )
  const address = findLabeledControl<HTMLInputElement>(
    host,
    "HTTPS Callback URL",
    "input",
  )
  expect([...source.options].map((o) => o.value)).toEqual([
    "TMF621",
    "TMF635",
    "TMF638",
    "TMF639",
    "TMF641",
    "TMF642",
    "TMF655",
    "TMF656",
  ])
  await act(async () =>
    setControlValue(address, "https://hooks.example.test/events"),
  )
  await act(async () => setControlValue(type(), "io.openmsp.v1.sla.breached"))
  await act(async () => setControlValue(text, " R&D + sales "))
  await act(async () => setControlValue(source, "TMF635"))
  expect(host.textContent).toContain("Statement issued")
  expect(address.value).toBe("https://hooks.example.test/events")
  await act(async () => setControlValue(source, "TMF642"))
  expect(type().value).toBe("")
  expect(type().options).toHaveLength(3)
  await act(async () => setControlValue(type(), "io.openmsp.v1.alarm.updated"))
  await press("Register Hub Subscription")
  await waitForText(host, "Webhook registered.")
  expect(registered).toEqual({
    tmfApiCode: "TMF642",
    callbackUrl: "https://hooks.example.test/events",
    queryFilter:
      "eventType=io.openmsp.v1.alarm.updated&contains=R%26D+%2B+sales",
  })
  await waitForText(host, "Alarm state changed · Data contains “R&D + sales”")
  expect(source.value).toBe("TMF621")
  expect(text.value).toBe("")
  expect(address.value).toBe("")
})

it("keeps unsupported registrations visible for history and removal without promising new events", async () => {
  const { host, press } = await open(
    {},
    {
      listHubSubscriptions: () => ({
        subscriptions: [
          {
            ...subscription("stale"),
            queryFilter: "eventType=AlarmCreateEvent",
          },
        ],
      }),
      listWebhookDeliveries: () => ({
        deliveries: [
          {
            id: 52n,
            subscriptionId: "stale",
            status: "delivered",
            jetstreamSeq: 400n,
          },
        ],
      }),
    },
  )
  await press("Webhooks")
  await waitForText(host, "Needs review")
  await waitForText(host, "Delivery #52")
  expect(host.textContent).not.toContain("token=private")
  await press("Unsubscribe")
  await waitForText(host, "eventType=AlarmCreateEvent")
  await press("Cancel")
})
