import { create } from "@bufbuild/protobuf"
import { createRouterTransport } from "@connectrpc/connect"
import { kubernetesConnector } from "@openmsp/connector-sdk"
import {
  ConnectorBindingSchema,
  ConnectorService,
  OpenMspRpc,
  makeClientsFromTransport,
  type ConnectorBinding,
  type ListConnectorBindingsRequest,
  type ListConnectorBindingsResponse,
} from "@openmsp/rpc-contracts"
import { Effect } from "effect"
import { expect, it } from "vitest"
import { resolveRemediationConnectorBinding } from "../src/temporal/bindings.js"

const targetResourceUri = "sid:resource:k8s:blue:payments/deploy/api"
const binding = (id: string, cluster: string, namespace = "payments") =>
  create(ConnectorBindingSchema, {
    tenantId: "tenant",
    id,
    enabled: true,
    connectorType: "cloud.kubernetes",
    configPayloadJson: JSON.stringify({
      cluster_name: cluster,
      namespaces: [namespace],
    }),
  })
type List = (req: ListConnectorBindingsRequest) => {
  bindings: ConnectorBinding[]
  page?: Pick<
    NonNullable<ListConnectorBindingsResponse["page"]>,
    "totalCount" | "nextPageToken"
  >
}

const resolve = (
  bindings: ConnectorBinding[] | List,
  initialBinding?: ConnectorBinding,
) => {
  const transport = createRouterTransport(({ service }) =>
    service(ConnectorService, {
      listConnectorBindings:
        typeof bindings === "function"
          ? bindings
          : () => ({ bindings, page: { totalCount: BigInt(bindings.length) } }),
    }),
  )
  return Effect.runPromise(
    resolveRemediationConnectorBinding({
      proposedToolName: "k8s.rolloutRestart",
      tenantId: "tenant",
      initialConnectorBindingId: initialBinding?.id ?? "",
      ...(initialBinding ? { initialBinding } : {}),
      connectorRegistry: [kubernetesConnector],
      k8sConnectorEnabled: true,
      targetResourceUri,
      toolInput: { target_sid_uri: targetResourceUri, namespace: "payments" },
    }).pipe(
      Effect.provideService(OpenMspRpc, makeClientsFromTransport(transport)),
    ),
  )
}

it("requires matching cluster and namespace even for single and explicitly pinned bindings", async () => {
  const eligible = binding("east", "blue")
  for (const wrong of [
    binding("west", "green"),
    binding("blue-west", "blue", "inventory"),
    binding("none", ""),
  ]) {
    expect((await resolve([wrong])).ok).toBe(false)
    expect((await resolve([eligible], wrong)).ok).toBe(false)
    expect(await resolve([wrong, eligible])).toMatchObject({
      ok: true,
      binding: { id: "east" },
    })
  }
  expect(await resolve([eligible, binding("east2", "blue")])).toMatchObject({
    ok: false,
  })
})

it("checks later pages for a matching binding and equally good competitors", async () => {
  const scan = (cluster: string) => {
    const seen: string[] = []
    const list: List = ({ tenantId, page }) => {
      expect(tenantId).toBe("tenant")
      expect(page?.includeTotalCount).toBe(true)
      expect(page?.pageSize).toBeGreaterThan(0)
      expect(page?.pageSize).toBeLessThanOrEqual(500)
      const token = page!.pageToken
      seen.push(token)
      return {
        bindings: [token ? binding("a", "blue") : binding("z", cluster)],
        page: { nextPageToken: token ? "" : "older", totalCount: 2n },
      }
    }
    return resolve(list).then((result) => {
      expect(seen).toEqual(["", "older"])
      return result
    })
  }
  expect(await scan("green")).toMatchObject({ ok: true, binding: { id: "a" } })
  expect(await scan("blue")).toMatchObject({
    ok: false,
    reason: "ambiguous_remediation_connector_bindings:a,z",
  })
})

it("never chooses from a partial, looping or inconsistent connector inventory", async () => {
  const eligible = binding("eligible", "blue")
  const other = binding("other", "green")
  const first = {
    bindings: [eligible],
    page: { nextPageToken: "older", totalCount: 3n },
  }
  const incomplete: List[] = [
    () => {
      throw new Error("offline")
    },
    () => ({ bindings: [other] }),
    () => ({
      bindings: [other],
      page: { nextPageToken: "older", totalCount: 3n },
    }),
    () => ({ bindings: [other], page: { nextPageToken: "", totalCount: 3n } }),
    () => ({ bindings: [other], page: { nextPageToken: "", totalCount: 2n } }),
    () => ({
      bindings: [other, eligible],
      page: { nextPageToken: "", totalCount: 3n },
    }),
  ]
  for (const next of incomplete) {
    let calls = 0
    const result = await resolve((req) => {
      if (++calls > 2) throw new Error("unbounded scan")
      return req.page?.pageToken ? next(req) : first
    })
    expect(result).toMatchObject({
      ok: false,
      reason: "connector_bindings_unavailable",
    })
    expect(calls).toBe(2)
  }
})
