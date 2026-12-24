import { Effect, Layer } from "effect"
import { it, expect } from "vitest"
import {
  ConnectorHttpTransportConfig,
  makeScopedMemorySecretVaultLayer,
  k8sDeletePodTool,
  verifyControllerPodReplacementReady,
} from "../src/index.js"
import { startMockK8sApiServer } from "./mock_kubernetes.js"

const namespace = "payments"
const original = "api-0"
const kinds = {
  StatefulSet: "sts",
  ReplicaSet: "deploy",
  DaemonSet: "ds",
} as const
type Owner = keyof typeof kinds

const owner = (kind: Owner, uid = "control") => ({
  controller: true,
  kind,
  name: kind === "ReplicaSet" ? "api-rs" : "api",
  uid,
})
const pod = (
  kind: Owner,
  name: string,
  uid: string,
  node: string,
  ready = true,
  controllerUID = "control",
) => ({
  metadata: {
    namespace,
    name,
    uid,
    resourceVersion: "50",
    ownerReferences: [owner(kind, controllerUID)],
  },
  spec: { nodeName: node },
  status: {
    phase: "Running",
    conditions: [{ type: "Ready", status: ready ? "True" : "False" }],
    containerStatuses: [{ name: "api", ready }],
  },
})
const secretRefUri = "openbao://tenants/customer/k8s"
const layer = Layer.mergeAll(
  makeScopedMemorySecretVaultLayer({ [secretRefUri]: { token: "test" } }),
  Layer.succeed(ConnectorHttpTransportConfig, {
    allowLoopbackForLocalTest: true,
  }),
)

it.each(["StatefulSet", "ReplicaSet", "DaemonSet"] as const)(
  "requires an actual, ready replacement under the original %s",
  async (kind) => {
    const deleted = pod(kind, original, "old", "node-a", false)
    const sibling = pod(kind, "api-1", "existing", "node-b")
    const fresh = pod(
      kind,
      kind === "StatefulSet" ? original : "api-new",
      "new",
      "node-a",
    )
    let members = [deleted, sibling]
    let uid = "control"
    let ready = 1
    let generation = 3
    let requests = 0
    let parent = "api"
    let repeatPage = false
    let deletes = 0
    let deletionBody = ""
    const pods = "/api/v1/namespaces/payments/pods"
    const server = await startMockK8sApiServer((req, res) => {
      requests++
      const { pathname, searchParams } = new URL(req.url!, "http://localhost")
      if (req.method === "DELETE" && pathname === pods + "/" + original) {
        deletes++
        req.on("data", (part) => (deletionBody += String(part)))
        req.on("end", () => res.end(JSON.stringify({ status: "Success" })))
      } else if (pathname === pods + "/" + original)
        res.end(JSON.stringify(deleted))
      else if (pathname === pods) {
        const more = members.length > 1 && !searchParams.has("continue")
        res.end(
          JSON.stringify({
            metadata: { continue: repeatPage || more ? "p2" : "" },
            items: more
              ? members.slice(0, 1)
              : searchParams.has("continue")
                ? members.slice(1)
                : members,
          }),
        )
      } else if (
        pathname ===
        "/apis/apps/v1/namespaces/payments/" +
          kind.toLowerCase() +
          "s/" +
          owner(kind).name
      ) {
        res.end(
          JSON.stringify({
            kind,
            metadata: {
              generation,
              namespace,
              name: owner(kind).name,
              uid,
              ownerReferences: [
                {
                  kind: "Deployment",
                  controller: true,
                  uid: "parent",
                  name: parent,
                },
              ],
            },
            spec: { replicas: 2 },
            status: {
              observedGeneration: generation,
              readyReplicas: ready,
              replicas: 2,
              desiredNumberScheduled: 2,
              numberReady: ready,
            },
          }),
        )
      } else res.writeHead(404).end()
    })
    const ctx = {
      kubernetesScope: { clusterName: "blue", namespaces: [namespace] },
      tenantId: "customer",
      connectorBindingId: "east",
      executionPlane: "CONTROL_PLANE" as const,
      secretRefUri,
      configuredEndpointUrl: server.baseUrl,
    }
    const targetSidUri =
      "sid:resource:k8s:blue:payments/" + kinds[kind] + "/api"
    try {
      const submit = (expectedPreconditionRevision = "50") =>
        Effect.runPromise(
          Effect.scoped(
            k8sDeletePodTool.execute(
              { ...ctx, expectedPreconditionRevision },
              { namespace, pod_name: original, target_sid_uri: targetSidUri },
            ),
          ).pipe(Effect.provide(layer)),
        )
      const verify = (receipt: unknown) =>
        Effect.runPromise(
          Effect.scoped(
            verifyControllerPodReplacementReady(ctx, {
              namespace,
              podName: original,
              receipt,
              targetSidUri,
            }),
          ).pipe(Effect.provide(layer)),
        )
      await expect(verify({ deletedPodName: original })).rejects.toThrow(
        /receipt/,
      )
      expect(requests).toBe(0)
      deleted.metadata.resourceVersion = ""
      await expect(submit()).rejects.toThrow(/live identity/)
      deleted.metadata.resourceVersion = "50"
      await expect(submit("49")).rejects.toThrow(/precondition/i)
      if (kind === "ReplicaSet") {
        parent = "api-search"
        await expect(submit()).rejects.toThrow(/approved workload/)
        parent = "api"
      }
      repeatPage = true
      await expect(submit()).rejects.toThrow(
        /complete Kubernetes controller membership/,
      )
      repeatPage = false
      expect(deletes).toBe(0)
      const receipt = await submit()
      expect(deletes).toEqual(1)
      expect(JSON.parse(deletionBody).preconditions).toEqual({
        uid: "old",
        resourceVersion: "50",
      })
      const check = () => verify(receipt)
      members = [sibling]
      expect(await check()).toMatchObject({
        converged: false,
        outcome: "PROGRESSING",
      })
      ready = 2
      members = [sibling, deleted]
      expect((await check()).converged).toBe(false)
      if (kind === "StatefulSet") {
        members = [pod(kind, "api-2", "new", "node-a"), sibling]
        expect((await check()).converged).toBe(false)
      }
      if (kind === "DaemonSet") {
        members = [pod(kind, "api-new", "new", "node-c"), sibling]
        expect((await check()).converged).toBe(false)
      }
      members = [
        pod(kind, fresh.metadata.name, "new", "node-a", true, "other"),
        sibling,
      ]
      expect((await check()).converged).toBe(false)
      members = [sibling, fresh]
      ready = 1
      expect((await check()).converged).toBe(false)
      ready = 2
      const statuses = fresh.status.containerStatuses
      fresh.status.containerStatuses = []
      expect((await check()).converged).toBe(false)
      fresh.status.containerStatuses = statuses
      expect(await check()).toMatchObject({
        outcome: "CONVERGED",
        replacementReady: true,
        replacementPodUid: "new",
      })
      generation = 4
      expect((await check()).outcome).toBe("FAILED")
      generation = 3
      uid = "different"
      expect((await check()).outcome).toBe("FAILED")
      expect(deletes).toBe(1)
    } finally {
      await server.close()
    }
  },
)
