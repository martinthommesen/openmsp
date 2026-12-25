// @vitest-environment jsdom
import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, createRouterTransport } from "@connectrpc/connect"
import {
  DEMO_IDS,
  SidEntityLayer,
  TopologyService,
  makeClientsFromTransport,
} from "@openmsp/rpc-contracts"
import { act } from "react"
import { afterEach, expect, it } from "vitest"
import { createDemoFallbackClients } from "../src/runtime/demo_fixtures"
import { PERSONA_PRESETS } from "../src/runtime/openmsp_data"
import { actions, waitFor, waitForText } from "./dom"
import {
  cleanupTestSession,
  mountAppAt,
  selectTargetTenant,
  setupTestSessionWithClients,
} from "./workspace"

afterEach(cleanupTestSession)
it("selects the matched alias target across tenant-qualified nodes and keeps the next page in keyboard order", async () => {
  const tenantId = DEMO_IDS.tenantFjordBank
  const other = DEMO_IDS.tenantOsloLogistics
  const aliasUri = "prom://payments/api"
  const sidUri = "sid:resource:payments:api"
  const service = {
    tenantId,
    sidUri: "sid:cfs:payments",
    sidLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
    displayName: "Checkout",
  }
  const node = {
    tenantId,
    sidUri,
    sidLayer: SidEntityLayer.RESOURCE,
    displayName: "Payments API",
  }
  const occurredAt = timestampFromMs(Date.parse("2026-11-24T11:13:14.345Z"))
  const demo = createDemoFallbackClients({
    getCurrentPersona: () => PERSONA_PRESETS[0]!,
  })
  const counts: boolean[] = []
  let pages = 0
  let impactRequests = 0
  const { topology } = makeClientsFromTransport(
    createRouterTransport(({ service: register }) =>
      register(TopologyService, {
        listNodes({ page }) {
          counts.push(!!page?.includeTotalCount)
          if (page?.pageToken && ++pages === 1)
            throw new ConnectError("Try again", Code.Unavailable)
          return {
            nodes: page?.pageToken ? [service] : [node],
            page: {
              nextPageToken: page?.pageToken ? "" : "after-api",
              totalCount: 2n,
            },
          }
        },
        listEntityAliases: ({ page }) => ({
          aliases: page?.pageToken
            ? []
            : [{ aliasUri, canonicalSidUri: sidUri }],
          page: {
            nextPageToken: page?.pageToken ? "" : "after-alias",
            totalCount: page?.includeTotalCount ? 2n : 0n,
          },
        }),
        getBlastRadius: () => {
          if (!impactRequests++)
            throw new ConnectError("Impact unavailable", Code.Unavailable)
          return {
            matchedTargetSidUris: [sidUri],
            subgraphNodes: [
              service,
              { ...node, tenantId: other, displayName: "Another tenant’s API" },
              node,
            ],
            subgraphEdges: [
              {
                predicate: "DEPENDS_ON",
                subjectTenantId: tenantId,
                sourceUri: service.sidUri,
                objectTenantId: tenantId,
                targetUri: sidUri,
              },
            ],
          }
        },
        correlateRecentChanges: () => ({
          changes: [
            {
              changeUri: "sid:change:deployment:34",
              changeTenantId: other,
              authorIdentityUri: "sid:identity:deployment:bot",
              commitOrRunId: "run-34",
              modifiedNodeUris: ["sid:resource:worker:queue", sidUri],
              occurredAt,
            },
          ],
        }),
      }),
    ),
  )
  await setupTestSessionWithClients({ ...demo, topology })
  const { host } = await mountAppAt("/topology")
  await selectTargetTenant(host, tenantId)
  const { press, button } = actions(host)
  await press("Inspect " + aliasUri)
  await waitForText(host, "Retry impact")
  button("Retry impact").focus()
  await press("Retry impact")
  await waitForText(host, "Resolved target")
  expect(document.activeElement?.textContent).toBe("Blast Radius & Changes")
  await waitForText(host, "2 modified nodes")
  const pressed = Array.from(
    host.querySelectorAll('button[aria-pressed="true"]'),
  ).filter((n) => n.textContent?.includes("API"))
  expect(pressed).toHaveLength(2)
  for (const n of pressed) expect(n.textContent).toContain("Payments API")
  const event = host.querySelector("ol li details")!
  expect(event.closest("li")?.textContent).toContain(other)
  expect(event.closest("li")?.querySelector("time")?.dateTime).toBe(
    "2026-11-24T11:13:14.345Z",
  )
  await act(async () => event.querySelector("summary")!.click())
  expect(event.hasAttribute("open")).toBe(true)
  expect(event.textContent).toContain("sid:identity:deployment:bot")
  expect(event.textContent).toContain("sid:resource:worker:queue")
  button("Load more nodes").focus()
  await press("Load more nodes")
  await waitForText(host, "Retry loading nodes")
  expect(document.activeElement).toBe(button("Retry loading nodes"))
  await press("Retry loading nodes")
  await waitFor(() =>
    expect(document.activeElement?.textContent).toContain(service.sidUri),
  )
  expect(pages).toBe(2)
  expect(counts.slice(-3)).toEqual([true, false, false])

  // The next alias can disappear between reads. Keep the cursor in the list
  // when its final page is empty and its paging button is removed.
  await waitForText(host, "1 of 2 aliases")
  button("Load more aliases").focus()
  await press("Load more aliases")
  await waitFor(() =>
    expect(document.activeElement).toBe(button("Inspect " + aliasUri)),
  )
  expect(host.textContent).not.toContain("1 of 2 aliases")
})
