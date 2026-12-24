import { create } from "@bufbuild/protobuf"
import {
  safeConnectorFetch,
  type ResolvedKubernetesAccess,
  type SafeConnectorFetchResponse,
} from "@openmsp/connector-sdk"
import {
  ManagedOrderResourceSchema,
  ServiceOrderReceiptSchema,
  type AdvanceServiceOrderOperationResponse as State,
  type ManagedOrderResource as Identity,
} from "@openmsp/rpc-contracts"
import { ApplicationFailure } from "@temporalio/common"
import { Effect } from "effect"
import type { OrderRun } from "./contracts.js"
import {
  invalidResource,
  orderResources,
  type OrderResource,
} from "./order_resources.js"
import { isRecord, parsePropertiesRecord } from "./properties.js"
import type { SendOrder } from "./provisioners.js"

type Response = SafeConnectorFetchResponse
const conflict = () =>
  invalidResource(
    "Kubernetes did not confirm the expected resource and ownership. Check the live objects before continuing.",
  )
const checked = <T>(work: () => T) =>
  Effect.try({
    try: work,
    catch: (error) =>
      error instanceof ApplicationFailure ? error : conflict(),
  })

function contains(actual: unknown, expected: unknown): boolean {
  if (Array.isArray(expected))
    return (
      Array.isArray(actual) &&
      expected.length === actual.length &&
      expected.every((entry, i) => contains(actual[i], entry))
    )
  if (isRecord(expected))
    return (
      isRecord(actual) &&
      Object.entries(expected).every(([key, value]) =>
        contains(actual[key], value),
      )
    )
  return actual === expected
}

// The API server may default fields. Require every requested field, and
// reject a narrowed selector or an allow rule in a default-deny policy.
function identify(
  result: Response,
  resource: OrderResource,
  previous?: Identity,
) {
  return checked(() => {
    const { manifest } = resource
    const value = parsePropertiesRecord(result.bodyText)
    const meta = value["metadata"]
    if (
      !contains(value, manifest) ||
      !isRecord(meta) ||
      meta["deletionTimestamp"]
    )
      throw conflict()
    if (manifest.kind === "NetworkPolicy") {
      const spec = value["spec"]
      if (
        !isRecord(spec) ||
        !isRecord(spec["podSelector"]) ||
        Object.keys(spec["podSelector"]).length ||
        ["ingress", "egress"].some(
          (k) => spec[k] != null && !contains(spec[k], []),
        )
      )
        throw conflict()
    }
    const uid = meta["uid"]
    const resourceVersion = meta["resourceVersion"]
    if (
      typeof uid !== "string" ||
      !uid.trim() ||
      typeof resourceVersion !== "string" ||
      !resourceVersion.trim()
    )
      throw conflict()
    const {
      apiVersion,
      kind,
      metadata: { namespace = "", name },
    } = manifest
    const identity = { apiVersion, kind, namespace, name, uid }
    if (
      (meta["namespace"] ?? "") !== namespace ||
      (previous && !contains(previous, identity))
    )
      throw conflict()
    return create(ManagedOrderResourceSchema, { ...identity, resourceVersion })
  })
}

function statusError(response: Response) {
  const value = parsePropertiesRecord(response.bodyText)
  return value["kind"] === "Status" &&
    value["status"] === "Failure" &&
    value["code"] === response.status
    ? value
    : undefined
}

function missing(response: Response, resource: OrderResource) {
  const value = statusError(response)
  return (
    response.status === 404 &&
    value?.["reason"] === "NotFound" &&
    isRecord(value["details"]) &&
    value["details"]["name"] === resource.manifest.metadata.name
  )
}

function requestFor(access: ResolvedKubernetesAccess, connectorId: string) {
  // Paths only come from our typed manifests. A cluster's response and a
  // persisted receipt never select an endpoint or a resource to delete.
  return (
    resource: OrderResource,
    method: "GET" | "POST" | "PATCH" | "DELETE",
    body?: unknown,
  ) =>
    safeConnectorFetch({
      url:
        access.baseUrl +
        resource.collection +
        (method === "POST" ? "" : "/" + resource.manifest.metadata.name),
      connectorId,
      toolName: "provisioner.kubernetes." + resource.manifest.kind,
      plane: "CONTROL_PLANE",
      method,
      headers: {
        Accept: "application/json",
        Authorization: "Bearer " + access.bearerToken,
        "Content-Type":
          method === "PATCH"
            ? "application/merge-patch+json"
            : "application/json",
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
      tlsCaPem: access.tlsCaPem,
      allowLoopbackForLocalTest: access.allowLoopback,
      maxRedirects: 0,
      idempotent: method === "GET",
      timeoutMs: 10000,
    })
}
type Request = ReturnType<typeof requestFor>

function live(request: Request, resource: OrderResource, saved: Identity) {
  return Effect.gen(function* () {
    const response = yield* request(resource, "GET")
    if (response.status !== 200) return yield* Effect.fail(conflict())
    return yield* identify(response, resource, saved)
  })
}

function remove(request: Request, resource: OrderResource, saved: Identity) {
  return Effect.gen(function* () {
    const { uid, resourceVersion } = yield* live(request, resource, saved)
    const response = yield* request(resource, "DELETE", {
      apiVersion: "v1",
      kind: "DeleteOptions",
      propagationPolicy: "Foreground",
      preconditions: { uid, resourceVersion },
    })
    if (response.status !== 200 && response.status !== 202)
      return yield* Effect.fail(conflict())
    // A 202 only acknowledges the request. Finalizers can still fail.
    for (let attempt = 0; attempt < 20; attempt++) {
      const result = yield* request(resource, "GET")
      if (missing(result, resource)) return
      const meta = parsePropertiesRecord(result.bodyText)["metadata"]
      if (result.status !== 200 || !isRecord(meta) || meta["uid"] !== uid)
        return yield* Effect.fail(conflict())
      yield* Effect.sleep("1 second")
    }
    return yield* Effect.fail(
      invalidResource(
        "Kubernetes deletion is still pending. Check the resource finalizers.",
      ),
    )
  })
}

function priorResources(
  run: OrderRun,
  state: State,
  config: Record<string, unknown>,
) {
  if (!state.prior?.receipt || !state.prior.operationId) throw conflict()
  return {
    saved: state.prior.receipt.resources,
    resources: orderResources(run, state, config, state.prior),
  }
}

export function prepareKubernetesOrder(
  run: OrderRun,
  initial: State,
  config: Record<string, unknown>,
) {
  return checked(() => {
    const desired = orderResources(run, initial, config)
    const reverse = run.compensate
    const modify = run.item.orderAction === "modify"
    if (
      run.item.orderAction !== "add" &&
      !(modify && initial.provisioner === "kubernetes")
    )
      throw conflict()
    return (access: ResolvedKubernetesAccess): SendOrder =>
      (state, checkpoint) =>
        Effect.gen(function* () {
          const request = requestFor(access, state.connectorBindingId)
          const reference =
            "k8s:" +
            desired[0]!.manifest.kind +
            "/" +
            desired[0]!.manifest.metadata.name
          const confirmed: Identity[] = []
          const receipt = (partial = false) =>
            create(ServiceOrderReceiptSchema, {
              reference,
              resources: confirmed.slice(),
              partial,
            })
          const saved = state.receipt?.resources ?? []
          if (
            reverse &&
            (!saved.length ||
              saved.length > desired.length ||
              state.receipt?.reference !== reference)
          )
            return yield* Effect.fail(conflict())
          const count = reverse ? saved.length : desired.length

          if (reverse && !modify) {
            // Check all identities before removing the external controller and
            // finally the namespace. The latter cascades to its local resources.
            for (let i = 0; i < count; i++)
              yield* live(request, desired[i]!, saved[i]!)
            for (let i = count - 1; i >= 0; i--) {
              const target = desired[i]!
              if (
                ["Application", "ApplicationSet", "Namespace"].includes(
                  target.manifest.kind,
                )
              )
                yield* remove(request, target, saved[i]!)
            }
            return receipt()
          }

          const prior = modify
            ? yield* checked(() => priorResources(run, state, config))
            : undefined
          for (let i = 0; i < count; i++) {
            const resource = desired[i]!
            let target = resource
            let body = resource.manifest
            let precondition: Identity | undefined
            if (prior) {
              const previous = prior.resources[i]
              const original = prior.saved[i]
              if (
                !previous ||
                !original ||
                previous.collection !== resource.collection ||
                previous.manifest.metadata.name !==
                  resource.manifest.metadata.name
              )
                return yield* Effect.fail(conflict())
              const current = reverse ? resource : previous
              target = reverse ? previous : resource
              precondition = yield* live(
                request,
                current,
                reverse ? saved[i]! : original,
              )
              const { uid, resourceVersion } = precondition
              const metadata = {
                ...target.manifest.metadata,
                uid,
                resourceVersion,
              }
              body = { ...target.manifest, metadata }
            }
            const response = yield* request(
              target,
              modify ? "PATCH" : "POST",
              body,
            )
            if (
              !reverse &&
              [400, 401, 403, 404, 409, 422].includes(response.status) &&
              statusError(response)
            )
              return confirmed.length
                ? receipt(true)
                : create(ServiceOrderReceiptSchema, { rejected: true })
            if (response.status !== (modify ? 200 : 201))
              return yield* Effect.fail(conflict())
            confirmed.push(yield* identify(response, target, precondition))
            if (!reverse && i + 1 < count) yield* checkpoint(receipt(true))
          }
          return receipt()
        })
  })
}
