import { create } from "@bufbuild/protobuf"
import {
  type SafeConnectorFetchRequest,
  safeConnectorFetch,
} from "@openmsp/connector-sdk"
import {
  AdvanceServiceOrderOperationResponseSchema,
  makeWebRpcLayer,
  ServiceOrderSnapshotSchema,
  type ServiceOrderReceipt,
  newUuidV7,
} from "@openmsp/rpc-contracts"
import { Effect } from "effect"
import { beforeEach, describe, expect, it, vi } from "vitest"
import type { OrderRun } from "../src/temporal/contracts.js"
import { prepareKubernetesOrder } from "../src/temporal/order_kubernetes.js"

vi.mock("@openmsp/connector-sdk", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@openmsp/connector-sdk")>()),
  safeConnectorFetch: vi.fn(),
}))

const access = {
  origin: "https://kube.example.test",
  baseUrl: "https://kube.example.test",
  basePathname: "",
  bearerToken: "tenant-bearer",
  allowLoopback: false,
}
const config = {
  cluster_name: "demo",
  namespaces: ["team", "argocd"],
  cluster_secret_store: "openbao",
  argo_namespace: "argocd",
  argo_project: "team",
  argo_repo_url: "https://git.example.test/team",
  argo_revision: "main",
  argo_path: "base",
}
const fields = {
  namespace_slug: "team",
  cpu_quota_cores: 4,
  environment: "staging",
  cost_center: "CC-1",
}
const run: OrderRun = {
  tenantId: newUuidV7(),
  workItemId: newUuidV7(),
  agentExecutionId: newUuidV7(),
  compensate: false,
  item: {
    itemCode: "service",
    targetCfsUri: "sid:cfs:tenant:team",
    orderAction: "add",
    blueprintId: newUuidV7(),
    reliesOnItemCodes: [],
    plan: { provisioner: "kubernetes" },
  },
}
const state = create(AdvanceServiceOrderOperationResponseSchema, {
  operationId: newUuidV7(),
  provisioner: "kubernetes",
  connectorBindingId: newUuidV7(),
  item: { serviceCharacteristicsJson: JSON.stringify(fields) },
})

interface KubernetesObject {
  kind: string
  metadata: {
    name: string
    uid: string
    resourceVersion: string
    annotations: Record<string, string>
  }
  preconditions?: { uid: string; resourceVersion: string }
  spec?: unknown
}
const response = (status: number, body: unknown) =>
  Effect.succeed({
    status,
    bodyText: JSON.stringify(body),
    finalUrl: access.baseUrl,
    headers: {},
  })
const objects = new Map<string, KubernetesObject>()
const checkpoints: ServiceOrderReceipt[] = []
const removed: string[] = []
let deny = ""
const api = ({
  url,
  method,
  headers,
  body,
  idempotent,
  maxRedirects,
}: SafeConnectorFetchRequest) => {
  expect(headers?.["Authorization"]).toBe("Bearer tenant-bearer")
  expect(maxRedirects).toBe(0)
  const path = new URL(url).pathname
  const saved = objects.get(path)
  if (method === "GET") {
    return saved
      ? response(200, saved)
      : response(404, {
          kind: "Status",
          code: 404,
          status: "Failure",
          reason: "NotFound",
          details: { name: path.split("/").at(-1) },
        })
  }
  expect(idempotent).toBe(false)
  const obj: KubernetesObject = JSON.parse(String(body))
  if (method === "DELETE") {
    expect(obj.preconditions).toEqual({
      uid: saved?.metadata.uid,
      resourceVersion: saved?.metadata.resourceVersion,
    })
    removed.push(saved!.kind)
    objects.delete(path)
    return response(202, {})
  }
  if (obj.kind === deny)
    return response(403, { kind: "Status", status: "Failure", code: 403 })
  if (method === "PATCH") {
    expect(obj.metadata.uid).toBe(saved?.metadata.uid)
    expect(obj.metadata.resourceVersion).toBe(saved?.metadata.resourceVersion)
    obj.metadata.resourceVersion = "2"
    objects.set(path, obj)
    return response(200, obj)
  }
  expect(method).toBe("POST")
  obj.metadata.uid = newUuidV7()
  obj.metadata.resourceVersion = "1"
  objects.set(path + "/" + obj.metadata.name, obj)
  return response(201, obj)
}
function submit(input = run, data = state) {
  const effect = Effect.flatMap(
    prepareKubernetesOrder(input, data, config),
    (make) =>
      make(access)(data, (receipt) =>
        Effect.sync(() => {
          checkpoints.push(receipt)
        }),
      ),
  )
  return Effect.runPromise(
    effect.pipe(
      Effect.provide(makeWebRpcLayer({ baseUrl: "https://unused.invalid" })),
    ),
  )
}
const namespace = "/api/v1/namespaces/team"

describe("Kubernetes service orders", () => {
  beforeEach(() => {
    objects.clear()
    checkpoints.length = removed.length = 0
    deny = ""
    vi.mocked(safeConnectorFetch).mockReset().mockImplementation(api)
  })
  it("rejects unrelated success bodies without claiming a resource", async () => {
    vi.mocked(safeConnectorFetch).mockImplementationOnce(() =>
      response(201, { number: 19, html_url: "https://example.test/pr" }),
    )
    await expect(submit()).rejects.toThrow(/did not confirm/)
    expect(safeConnectorFetch).toHaveBeenCalledTimes(1)
    expect(checkpoints).toEqual([])
  })
  it.each(["uid", "owner", "policy"])(
    "preserves replacements and ownership drift (%s)",
    async (mismatch) => {
      const receipt = await submit()
      expect(checkpoints.map((c) => c.resources.length)).toEqual([1, 2, 3, 4])
      const ns = objects.get(namespace)!
      if (mismatch === "uid") ns.metadata.uid = newUuidV7()
      else if (mismatch === "owner")
        ns.metadata.annotations["openmsp.io/tenant-id"] = newUuidV7()
      else {
        const policy = Array.from(objects.values()).find(
          (o) => o.kind === "NetworkPolicy",
        )!
        Object.assign(policy.spec as object, { ingress: [{}] })
      }
      await expect(
        submit({ ...run, compensate: true }, { ...state, receipt }),
      ).rejects.toThrow(/did not confirm/)
      expect(removed).toEqual([])
    },
  )
  it("rolls back the confirmed prefix of a rejected creation", async () => {
    deny = "ExternalSecret"
    const receipt = await submit()
    expect(receipt.partial).toBe(true)
    expect(receipt.resources).toHaveLength(3)
    expect(checkpoints.at(-1)).toEqual(receipt)
    await submit({ ...run, compensate: true }, { ...state, receipt })
    expect(removed).toEqual(["Namespace"])
  })
  it("restores quota and environment from the prior managed contribution", async () => {
    const original = await submit()
    const update: OrderRun = {
      ...run,
      item: { ...run.item, orderAction: "modify" },
    }
    const next = {
      ...state,
      operationId: newUuidV7(),
      item: {
        ...state.item!,
        serviceCharacteristicsJson: JSON.stringify({
          ...fields,
          environment: "production",
          cpu_quota_cores: 12,
        }),
      },
      prior: create(ServiceOrderSnapshotSchema, {
        operationId: state.operationId,
        characteristicsJson: JSON.stringify(fields),
        receipt: original,
      }),
    }
    const receipt = await submit(update, next)
    expect(objects.get(namespace)?.metadata).toMatchObject({
      labels: { "openmsp.io/environment": "production" },
    })
    const quota = namespace + "/resourcequotas/order-cpu"
    expect(objects.get(quota)?.spec).toMatchObject({
      hard: { "limits.cpu": "12" },
    })
    await submit({ ...update, compensate: true }, { ...next, receipt })
    expect(objects.get(namespace)?.metadata).toMatchObject({
      uid: original.resources[0]?.uid,
      labels: { "openmsp.io/environment": "staging" },
    })
    expect(objects.get(quota)?.spec).toMatchObject({
      hard: { "limits.cpu": "4" },
    })
    expect(removed).toEqual([])
  })
  it("uses only the approved project and repository for a GitOps application", async () => {
    const input = {
      ...state,
      provisioner: "gitops",
      item: {
        ...state.item!,
        serviceCharacteristicsJson: JSON.stringify({
          namespace_slug: "team",
          application: "billing",
          project: "other",
        }),
      },
    }
    const receipt = await submit(run, input)
    expect(
      objects.get(
        "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/billing",
      )?.spec,
    ).toMatchObject({
      project: "team",
      source: { repoURL: config.argo_repo_url },
      destination: { namespace: "team" },
    })
    await submit({ ...run, compensate: true }, { ...input, receipt })
    expect(removed).toEqual(["Application"])
  })
  it.each(["kube-system", "argocd", "other", "invalid/slug"])(
    "refuses an out-of-scope namespace %s",
    async (namespace_slug) => {
      await expect(
        submit(run, {
          ...state,
          item: {
            ...state.item!,
            serviceCharacteristicsJson: JSON.stringify({
              ...fields,
              namespace_slug,
            }),
          },
        }),
      ).rejects.toThrow()
      expect(safeConnectorFetch).not.toHaveBeenCalled()
    },
  )
})
