import { create } from "@bufbuild/protobuf"
import { createRouterTransport } from "@connectrpc/connect"
import { kubernetesConnector } from "@openmsp/connector-sdk"
import {
  ConnectorBindingSchema,
  ConnectorService,
  OpenMspRpc,
  makeClientsFromTransport,
  type ConnectorBinding,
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
const resolve = (
  bindings: ConnectorBinding[],
  initialBinding?: ConnectorBinding,
) => {
  const transport = createRouterTransport(({ service }) =>
    service(ConnectorService, {
      listConnectorBindings: () => ({ bindings }),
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
