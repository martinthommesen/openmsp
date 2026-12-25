import { Code } from "@connectrpc/connect"
import { DEMO_IDS } from "@openmsp/rpc-contracts"
import { it, expect } from "vitest"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import {
  PERSONA_PRESETS,
  type ActivePersona,
} from "../src/runtime/openmsp_data"

const lead = PERSONA_PRESETS.find((p) => p.role === "msp_lead")!
const tenantId = DEMO_IDS.tenantFjordBank
const page = { pageSize: 1, includeTotalCount: true }

it("preserves connector order through removal and checks grants before replaying a receipt", async () => {
  let persona: ActivePersona = lead
  const { connector } = createDemoFallbackClients({
    getCurrentPersona: () => persona,
  })
  const first = await connector.listConnectorBindings({ tenantId, page })
  expect(first.page?.totalCount).toBe(2n)
  expect(first.page?.nextPageToken).toBeTruthy()
  const row = first.bindings[0]!
  const key = { tenantId, connectorBindingId: row.id.toUpperCase() }
  expect((await connector.getConnectorBinding(key)).binding).toEqual(row)
  const remove = {
    ...key,
    idempotencyKey: "remove",
    expectedVersion: row.version,
  }
  await connector.deleteConnectorBinding(remove)
  await connector.deleteConnectorBinding(remove)
  const reg = {
    tenantId,
    idempotencyKey: "register",
    connectorType: "observability.otel",
    name: "Logs",
    configPayloadJson: "{}",
    secretRefUri: "openbao://tenants/" + tenantId + "/logs",
    executionPlane: "CONTROL_PLANE",
  }
  const registered = await connector.registerConnectorBinding(reg)
  expect((await connector.registerConnectorBinding(reg)).binding).toEqual(
    registered.binding,
  )
  const last = await connector.listConnectorBindings({
    tenantId,
    page: { pageSize: 1, pageToken: first.page!.nextPageToken },
  })
  expect(last.bindings).toHaveLength(1)
  expect(last.bindings[0]!.id).not.toBe(row.id)
  expect(last.bindings[0]!.id).not.toBe(registered.binding!.id)
  expect(last.page?.nextPageToken).toBe("")
  await expect(
    connector.registerConnectorBinding({
      ...reg,
      name: "Other",
      idempotencyKey: "edge",
      executionPlane: "EDGE_MTLS",
      edgeZone: "e1",
      secretRefUri: "k8s-secret://other/key",
    }),
  ).rejects.toMatchObject({ code: Code.InvalidArgument })
  persona = { ...lead, role: "client_it_staff", boundTenantId: tenantId }
  await expect(connector.registerConnectorBinding(reg)).rejects.toMatchObject({
    code: Code.PermissionDenied,
  })
  await expect(connector.deleteConnectorBinding(remove)).rejects.toMatchObject({
    code: Code.PermissionDenied,
  })
  await expect(
    connector.listConnectorBindings({ tenantId: DEMO_IDS.tenantOsloLogistics }),
  ).rejects.toMatchObject({ code: Code.PermissionDenied })
})

it("scopes delivery cursors to the subscription and status and retires the queue exactly once", async () => {
  const { eventHub } = createDemoFallbackClients({
    getCurrentPersona: () => lead,
  })
  const existing = await eventHub.listHubSubscriptions({
    tenantId,
    tmfApiCode: " tmf621 ",
    page,
  })
  const target = { tenantId, subscriptionId: existing.subscriptions[0]!.id }
  expect((await eventHub.getHubSubscription(target)).subscription).toEqual(
    existing.subscriptions[0],
  )
  const reg = {
    tenantId,
    tmfApiCode: "tmf642",
    idempotencyKey: "reg",
    callbackUrl: "https://events.example.test/alarms",
  }
  const added = await eventHub.registerHubSubscription(reg)
  expect(added.subscription?.tmfApiCode).toBe("TMF642")
  const after = await eventHub.listHubSubscriptions({ tenantId, page })
  expect(after.subscriptions).toEqual([added.subscription])
  expect(after.page?.totalCount).toBe(2n)
  expect(
    await eventHub.listHubSubscriptions({
      tenantId,
      tmfApiCode: "tmf621",
      page,
    }),
  ).toEqual(existing)
  await expect(
    eventHub.listHubSubscriptions({ tenantId, tmfApiCode: "TMF000" }),
  ).rejects.toMatchObject({ code: Code.InvalidArgument })
  const latest = await eventHub.listWebhookDeliveries({ ...target, page })
  expect(latest.deliveries.map((d) => d.id)).toEqual([102n])
  const more = { pageToken: latest.page!.nextPageToken }
  for (const input of [
    { ...target, status: "delivered" },
    { tenantId, subscriptionId: added.subscription!.id },
  ]) {
    await expect(
      eventHub.listWebhookDeliveries({ ...input, page: more }),
    ).rejects.toMatchObject({ code: Code.InvalidArgument })
  }
  const replay = { ...target, idempotencyKey: "replay" }
  for (let i = 0; i < 2; i++)
    expect(
      (await eventHub.replayDeadLetterDeliveries(replay)).requeuedCount,
    ).toBe(1)
  const earlier = await eventHub.listWebhookDeliveries({
    ...target,
    page: more,
  })
  expect(earlier.deliveries.map((d) => d.id)).toEqual([101n])
  const remove = { ...target, idempotencyKey: "remove" }
  await eventHub.unregisterHubSubscription(remove)
  await eventHub.unregisterHubSubscription(remove)
  await expect(eventHub.listWebhookDeliveries(target)).rejects.toMatchObject({
    code: Code.NotFound,
  })
  await expect(
    eventHub.unregisterHubSubscription({
      ...remove,
      subscriptionId: added.subscription!.id,
    }),
  ).rejects.toMatchObject({ code: Code.AlreadyExists })
})

it("rejects silent APIs and mismatched, empty or malformed webhook filters", async () => {
  const { eventHub } = createDemoFallbackClients({
    getCurrentPersona: () => lead,
  })
  const register = (tmfApiCode: string, queryFilter: string) =>
    eventHub.registerHubSubscription({
      idempotencyKey: "register-" + tmfApiCode + queryFilter,
      tenantId,
      tmfApiCode,
      queryFilter,
      callbackUrl: "https://receiver.example.test/webhooks",
    })
  for (const code of ["TMF632", "TMF633", "TMF669"])
    await expect(register(code, "")).rejects.toMatchObject({
      code: Code.InvalidArgument,
    })
  for (const filter of [
    "eventType=io.openmsp.v1.alarm.updated",
    "contains=",
    "contains=%ZZ",
    "contains=%FF",
    "?contains=stale",
    "a=b",
    "contains=a&contains=b",
  ]) {
    await expect(register("TMF641", filter)).rejects.toMatchObject({
      code: Code.InvalidArgument,
    })
  }
  const query = "eventType=io.openmsp.v1.sla.breached&contains=R%26D"
  const added = await register("TMF641", query)
  expect(added.subscription?.queryFilter).toBe(query)
})
