import { parseKubernetesScope } from "@openmsp/rpc-contracts"

export type ExecutionPlane = "EDGE_MTLS" | "CONTROL_PLANE"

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

export function callbackError(raw: string) {
  if (!raw.trim()) return
  try {
    const url = new URL(raw.trim())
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
  for (const key of [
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
  return { problem: error, scope, local }
}
