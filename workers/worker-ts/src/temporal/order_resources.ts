import {
  kubernetesName,
  kubernetesNamespace,
  parseKubernetesScope,
  type AdvanceServiceOrderOperationResponse,
  type ServiceOrderSnapshot,
} from "@openmsp/rpc-contracts"
import { isProtectedMutationNamespace } from "@openmsp/connector-sdk"
import { ApplicationFailure } from "@temporalio/common"
import type { OrderRun } from "./contracts.js"
import { parsePropertiesRecord } from "./properties.js"

export const invalidResource = (message: string) =>
  ApplicationFailure.nonRetryable(message, "OrderResourceConflict")
type Properties = Record<string, unknown>

export interface OrderResource {
  collection: string
  manifest: {
    apiVersion: string
    kind: string
    metadata: {
      name: string
      namespace?: string
      annotations: Properties
      labels?: Properties
      finalizers?: string[]
    }
    spec?: Properties
  }
}

function required(attrs: Properties, key: string, pattern?: RegExp): string {
  const value = attrs[key]
  if (
    typeof value !== "string" ||
    !value.trim() ||
    value !== value.trim() ||
    (pattern && !pattern.test(value))
  )
    throw invalidResource("Invalid catalog field " + key + ".")
  return value
}

export function orderResources(
  run: OrderRun,
  state: AdvanceServiceOrderOperationResponse,
  config: Properties,
  prior?: ServiceOrderSnapshot,
): OrderResource[] {
  const { tenantId } = run
  const { scope } = parseKubernetesScope(config)
  const fields = parsePropertiesRecord(
    prior?.characteristicsJson ?? state.item?.serviceCharacteristicsJson,
  )
  const namespace = required(fields, "namespace_slug", kubernetesNamespace)
  const argo = required(config, "argo_namespace", kubernetesNamespace)
  if (
    !scope ||
    namespace === argo ||
    [namespace, argo].some(
      (name) =>
        name === "default" ||
        name.startsWith("kube-") ||
        isProtectedMutationNamespace(name) ||
        (scope.namespaces.length && !scope.namespaces.includes(name)),
    )
  )
    throw invalidResource("The order is outside the allowed namespace scope.")

  const operation = prior?.operationId ?? state.operationId
  if (!operation) throw invalidResource("Missing resource owner.")
  const annotations = {
    "openmsp.io/order-operation": operation,
    "openmsp.io/tenant-id": tenantId,
  }
  const applicationSpec = {
    project: required(config, "argo_project", kubernetesName),
    source: {
      repoURL: required(config, "argo_repo_url", /^https:\/\//),
      targetRevision: required(config, "argo_revision"),
      path: required(config, "argo_path"),
    },
    destination: { server: "https://kubernetes.default.svc", namespace },
  }
  const argoVersion = "argoproj.io/v1alpha1"
  const argoRoot = "/apis/" + argoVersion + "/namespaces/" + argo
  if (state.provisioner === "gitops")
    return [
      {
        collection: argoRoot + "/applications",
        manifest: {
          apiVersion: argoVersion,
          kind: "Application",
          metadata: {
            name: required(fields, "application", kubernetesNamespace),
            namespace: argo,
            annotations,
            finalizers: ["resources-finalizer.argocd.argoproj.io"],
          },
          spec: applicationSpec,
        },
      },
    ]

  const cpu = fields["cpu_quota_cores"]
  if (typeof cpu !== "number" || !Number.isInteger(cpu) || cpu < 2 || cpu > 64)
    throw invalidResource("CPU quota must be an integer from 2 to 64.")
  const environment = required(
    fields,
    "environment",
    /^(dev|staging|production)$/,
  )
  const cost = required(fields, "cost_center")
  const mutable: OrderResource[] = [
    {
      collection: "/api/v1/namespaces",
      manifest: {
        apiVersion: "v1",
        kind: "Namespace",
        metadata: {
          name: namespace,
          annotations: { ...annotations, "openmsp.io/cost-center": cost },
          labels: { "openmsp.io/environment": environment },
        },
      },
    },
    {
      collection: "/api/v1/namespaces/" + namespace + "/resourcequotas",
      manifest: {
        apiVersion: "v1",
        kind: "ResourceQuota",
        metadata: { name: "order-cpu", namespace, annotations },
        spec: {
          hard: { "requests.cpu": String(cpu), "limits.cpu": String(cpu) },
        },
      },
    },
  ]
  // Only fields backed by the prior service snapshot are reversible.
  // Reconfiguration of shared infrastructure is a separate operation.
  if (run.item.orderAction === "modify") return mutable

  const app = "order-" + operation
  return [
    ...mutable,
    {
      collection:
        "/apis/networking.k8s.io/v1/namespaces/" +
        namespace +
        "/networkpolicies",
      manifest: {
        apiVersion: "networking.k8s.io/v1",
        kind: "NetworkPolicy",
        metadata: { name: "default-deny", namespace, annotations },
        spec: { podSelector: {}, policyTypes: ["Ingress", "Egress"] },
      },
    },
    {
      collection:
        "/apis/external-secrets.io/v1/namespaces/" +
        namespace +
        "/externalsecrets",
      manifest: {
        apiVersion: "external-secrets.io/v1",
        kind: "ExternalSecret",
        metadata: { name: "namespace-secrets", namespace, annotations },
        spec: {
          secretStoreRef: {
            kind: "ClusterSecretStore",
            name: required(config, "cluster_secret_store", kubernetesName),
          },
          target: { name: "namespace-secrets", creationPolicy: "Owner" },
          dataFrom: [
            {
              extract: {
                key: "tenants/" + tenantId + "/namespaces/" + namespace,
              },
            },
          ],
        },
      },
    },
    {
      collection: argoRoot + "/applicationsets",
      manifest: {
        apiVersion: argoVersion,
        kind: "ApplicationSet",
        metadata: { name: app, namespace: argo, annotations },
        spec: {
          generators: [{ list: { elements: [{ namespace }] } }],
          template: {
            metadata: { name: app, annotations },
            spec: applicationSpec,
          },
        },
      },
    },
  ]
}
