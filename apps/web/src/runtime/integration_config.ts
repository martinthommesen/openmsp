import {
  kubernetesName,
  kubernetesNamespace,
  parseKubernetesScope,
} from "@openmsp/rpc-contracts"

export type ExecutionPlane = "EDGE_MTLS" | "CONTROL_PLANE"

export const hubApis = [
  ["TMF621", "Trouble Ticket"],
  ["TMF632", "Party"],
  ["TMF633", "Service Catalog"],
  ["TMF635", "Usage"],
  ["TMF638", "Service Inventory"],
  ["TMF639", "Resource Inventory"],
  ["TMF641", "Service Ordering"],
  ["TMF642", "Alarm"],
  ["TMF655", "Change"],
  ["TMF656", "Service Problem"],
  ["TMF669", "Party Role"],
] as const

export function secretError(tenantId: string, ref: string) {
  const value = ref.trim()
  if (!value) return
  const prefix = "openbao://tenants/" + tenantId + "/"
  if (
    !tenantId ||
    !value.startsWith(prefix) ||
    value.includes("..") ||
    /[\\%?#\s]/.test(value) ||
    value
      .slice(prefix.length)
      .split("/")
      .some((part) => !part || part === ".")
  ) {
    return "Use a secret reference under " + prefix + " with a valid key path."
  }
}

export function bindingSecretError(
  tenantId: string,
  plane: ExecutionPlane,
  raw: string,
  local: boolean,
) {
  const ref = raw.trim()
  if (!ref) return
  if (local)
    return "Leave the secret blank when using the local service account."
  if (plane === "CONTROL_PLANE" || ref.startsWith("openbao://"))
    return secretError(tenantId, ref)
  const parts = ref.split("://")
  const [scheme, path] = parts
  const segments = path?.split("/") ?? []
  if (
    parts.length !== 2 ||
    ref.includes("..") ||
    segments.some((p) => p === "." || !/^[a-zA-Z0-9._-]+$/.test(p))
  )
    return "Use an edge secret reference with a valid key path."
  if (scheme === "edge-secret")
    return segments.length === 1
      ? undefined
      : "Use one local secret name after edge-secret://."
  if (scheme !== "k8s-secret" && scheme !== "edge-openbao")
    return "Use edge-secret://, k8s-secret://, edge-openbao:// or this tenant’s OpenBao reference."
  const index =
    scheme === "edge-openbao" &&
    (segments[0] === "kv" || segments[0] === "tenants")
      ? 1
      : 0
  if (
    !tenantId ||
    segments.length < index + 2 ||
    (segments[index] !== tenantId &&
      segments[index] !== tenantId.replace(/^tenant-/, ""))
  )
    return "Include the target tenant and key in the edge secret reference."
}

export function callbackError(raw: string) {
  if (!raw.trim()) return
  try {
    const url = new URL(raw.trim())
    if (url.port === "0") return "Choose a port between 1 and 65535."
    if (
      url.protocol === "https:" &&
      url.hostname &&
      !url.username &&
      !url.password &&
      !raw.includes("#") &&
      /^https:\/\//i.test(raw.trim())
    )
      return
  } catch {
    // The message omits the submitted URL, which may include credentials.
  }
  return "Enter a full HTTPS address without embedded credentials or a fragment."
}

function catalogProblem(
  type: string,
  plane: ExecutionPlane,
  cfg: Record<string, unknown>,
) {
  const keys = cfg["catalog_keys"]
  if (keys === undefined && type !== "catalog.webhook") return
  if (type !== "cloud.kubernetes" && type !== "catalog.webhook")
    return "Only cloud.kubernetes and catalog.webhook support catalog_keys."
  if (plane !== "CONTROL_PLANE")
    return "Choose the control plane for catalog orders."
  if (
    !Array.isArray(keys) ||
    !keys.length ||
    keys.some((key) => typeof key !== "string" || !key || key !== key.trim()) ||
    new Set(keys).size !== keys.length
  )
    return "Set catalog_keys to a list of distinct blueprint keys."

  const webhook = type === "catalog.webhook"
  const endpoint = webhook ? "endpoint_url" : "api_server_url"
  const url = cfg[endpoint]
  if (
    typeof url !== "string" ||
    !url.startsWith("https://") ||
    url.trim() !== url
  )
    return "Use an HTTPS address for " + endpoint + "."
  if (webhook) return

  const namespace = cfg["argo_namespace"]
  if (
    typeof namespace !== "string" ||
    !kubernetesNamespace.test(namespace) ||
    namespace === "default" ||
    namespace === "openmsp" ||
    namespace.startsWith("kube-")
  )
    return "Set argo_namespace to the namespace running Argo CD."
  if (
    Array.isArray(cfg["namespaces"]) &&
    cfg["namespaces"].length &&
    !cfg["namespaces"].includes(namespace)
  )
    return "Include argo_namespace in the list of allowed namespaces."
  if (
    Array.isArray(cfg["namespaces"]) &&
    cfg["namespaces"].length &&
    !cfg["namespaces"].some(
      (n) =>
        typeof n === "string" &&
        n !== namespace &&
        n !== "default" &&
        n !== "openmsp" &&
        !n.startsWith("kube-"),
    )
  )
    return "Add at least one allowed target namespace alongside argo_namespace."
  const project = cfg["argo_project"]
  if (typeof project !== "string" || !kubernetesName.test(project))
    return "Set argo_project to the Argo CD project name."
  const repo = cfg["argo_repo_url"]
  if (
    typeof repo !== "string" ||
    !repo.startsWith("https://") ||
    repo !== repo.trim()
  )
    return "Set argo_repo_url to an HTTPS repository address."
  for (const key of ["argo_revision", "argo_path"]) {
    const value = cfg[key]
    if (typeof value !== "string" || !value || value.trim() !== value)
      return "Enter a value for " + key + "."
  }
  const store = cfg["cluster_secret_store"]
  if (
    (store !== undefined || keys.includes("k8s.namespace.provision")) &&
    (typeof store !== "string" || !kubernetesName.test(store))
  )
    return "Set cluster_secret_store to a ClusterSecretStore name for namespace orders."
}

export function readScope(
  connectorType: string,
  plane: ExecutionPlane,
  raw: string,
) {
  let cfg: Record<string, unknown>
  try {
    cfg = JSON.parse(raw)
    if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) throw new Error()
  } catch {
    return { problem: "Enter one JSON object enclosed in braces." }
  }
  const type = connectorType.trim()
  if (
    (type === "cloud.kubernetes" || type === "catalog.webhook") &&
    Object.keys(cfg).some((key) => !/^[a-z0-9_]+$/.test(key))
  )
    return { problem: "Use lowercase configuration keys with underscores." }
  const catalog = "catalog_keys" in cfg
  const problem = catalogProblem(type, plane, cfg)
  if (problem) return { problem, catalog }
  for (const key of [
    "argo_repo_url",
    "api_server_url",
    "endpoint_url",
    "server",
    "url",
    "otlp_endpoint",
  ]) {
    const value = cfg[key]
    if (value === undefined) continue
    try {
      if (typeof value !== "string") throw new Error()
      const u = new URL(value)
      if (
        !["https:", "http:"].includes(u.protocol) ||
        u.username ||
        u.password ||
        /[?#]/.test(value)
      )
        throw new Error()
    } catch {
      return {
        catalog,
        problem:
          "Set " +
          key +
          " to a full HTTP or HTTPS URL without credentials, a query or a fragment.",
      }
    }
  }
  if (connectorType.trim() !== "cloud.kubernetes") return {}
  const local = cfg["auth_mode"] === "in_cluster_service_account"
  if (local && plane !== "EDGE_MTLS")
    return {
      problem:
        "Use kubeconfig_bearer_secret on the control plane. In-cluster authentication requires an edge worker.",
    }
  if (local && cfg["api_server_url"])
    return {
      problem: "Remove api_server_url when using the local service account.",
    }
  if (
    !local &&
    cfg["auth_mode"] !== undefined &&
    cfg["auth_mode"] !== "kubeconfig_bearer_secret"
  )
    return {
      problem:
        "Use in_cluster_service_account or kubeconfig_bearer_secret for Kubernetes.",
    }
  const { error, scope } = parseKubernetesScope(cfg)
  return { problem: error, scope, local, catalog }
}
