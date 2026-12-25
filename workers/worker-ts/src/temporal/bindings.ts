import {
  type ConnectorDefinition,
  ConnectorToolError,
  parseKubernetesTarget,
  scopedKubernetesTarget,
} from "@openmsp/connector-sdk"
import {
  OpenMspRpc,
  callRpc,
  parseKubernetesScope,
  type ConnectorBinding,
} from "@openmsp/rpc-contracts"
import { Effect, Option } from "effect"
import { parsePropertiesRecord } from "./properties.js"

export function bindingKubernetesContext(binding: ConnectorBinding) {
  if (binding.connectorType !== "cloud.kubernetes") return {}
  const { scope } = parseKubernetesScope(
    parsePropertiesRecord(binding.configPayloadJson),
  )
  return scope ? { kubernetesScope: scope } : {}
}

export function requireControlPlaneBinding(
  input: {
    readonly tenantId: string
    readonly connectorBindingId: string
    readonly mcpToolName: string
  },
  accepts: (binding: ConnectorBinding) => boolean,
) {
  return Effect.gen(function* () {
    const rpc = yield* OpenMspRpc
    const { binding } = yield* callRpc(
      "ConnectorService.GetConnectorBinding",
      (signal) =>
        rpc.connector.getConnectorBinding(
          {
            tenantId: input.tenantId,
            connectorBindingId: input.connectorBindingId,
          },
          { signal },
        ),
    )
    if (
      !binding ||
      !binding.enabled ||
      binding.id !== input.connectorBindingId ||
      binding.tenantId !== input.tenantId ||
      binding.executionPlane !== "CONTROL_PLANE" ||
      !accepts(binding)
    ) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: input.connectorBindingId,
          toolName: input.mcpToolName,
          message:
            "No matching enabled control-plane binding for this tenant and tool",
          retryable: false,
        }),
      )
    }
    return binding
  })
}

export function loadControlPlaneBinding(
  input: {
    readonly tenantId: string
    readonly connectorBindingId: string
    readonly mcpToolName: string
  },
  registry: ReadonlyArray<ConnectorDefinition<any, any>>,
) {
  return requireControlPlaneBinding(input, (binding) =>
    registry.some(
      (c) =>
        c.id === binding.connectorType &&
        c.mcpTools.some((t) => t.name === input.mcpToolName),
    ),
  )
}

export const isKubernetesConnectorEnabledFromEnv = (
  override?: boolean,
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean => {
  if (override !== undefined) {
    return override
  }
  const raw = (env["OPENMSP_K8S_CONNECTOR_ENABLED"] ?? "").trim().toLowerCase()
  if (raw === "false" || raw === "0" || raw === "no") {
    return false
  }
  return true
}

export const extractEndpointFromBindingConfig = (
  rawJson: string | undefined,
): string | undefined => {
  const cfg = parsePropertiesRecord(rawJson)
  for (const key of [
    "api_server_url",
    "endpoint_url",
    "server",
    "url",
    "otlp_endpoint",
  ]) {
    const value = cfg[key]
    if (typeof value === "string" && value.trim()) return value.trim()
  }
  return undefined
}

export const extractAuthModeFromBindingConfig = (
  rawJson: string | undefined,
): "in_cluster_service_account" | "kubeconfig_bearer_secret" | undefined => {
  const mode = parsePropertiesRecord(rawJson)["auth_mode"]
  return mode === "in_cluster_service_account" ||
    mode === "kubeconfig_bearer_secret"
    ? mode
    : undefined
}

const extractSidTargetHints = (
  targetResourceUri: string,
  toolInput: Readonly<Record<string, unknown>>,
): {
  readonly cluster?: string
  readonly namespace?: string
  readonly application?: string
  readonly repo?: string
  readonly projectPath?: string
} => {
  const uri = targetResourceUri.trim()
  const argo = /^sid:rfs:argocd:([^:/]+):([^/]+)\/([^/]+)$/.exec(uri)
  const workload = parseKubernetesTarget(uri)
  const cluster = workload?.cluster ?? argo?.[1]
  let namespace = workload?.namespace ?? argo?.[2]
  let application = argo?.[3]

  if (
    typeof toolInput["namespace"] === "string" &&
    toolInput["namespace"].trim()
  ) {
    namespace = toolInput["namespace"].trim()
  }
  if (
    typeof toolInput["application"] === "string" &&
    toolInput["application"].trim()
  ) {
    application = toolInput["application"].trim()
  }
  const repo =
    typeof toolInput["repo"] === "string" && toolInput["repo"].trim()
      ? toolInput["repo"].trim()
      : undefined
  const projectPath =
    typeof toolInput["project_path"] === "string" &&
    toolInput["project_path"].trim()
      ? toolInput["project_path"].trim()
      : undefined

  return {
    ...(cluster ? { cluster } : {}),
    ...(namespace ? { namespace } : {}),
    ...(application ? { application } : {}),
    ...(repo ? { repo } : {}),
    ...(projectPath ? { projectPath } : {}),
  }
}

const scoreRemediationBindingCandidate = (
  binding: ConnectorBinding,
  targetResourceUri: string,
  toolInput: Readonly<Record<string, unknown>>,
): number => {
  const cfg = parsePropertiesRecord(binding.configPayloadJson)
  const hints = extractSidTargetHints(targetResourceUri, toolInput)
  let score = 0

  const sidPrefixes = cfg["target_sid_prefixes"]
  if (
    Array.isArray(sidPrefixes) &&
    sidPrefixes.some(
      (p: unknown) =>
        typeof p === "string" &&
        p.trim() &&
        targetResourceUri.startsWith(p.trim()),
    )
  ) {
    score += 100
  }
  if (cfg["target_sid_uri"] === targetResourceUri) {
    score += 150
  }
  // Filter by scope before ranking. Prefer an explicit namespace over all
  // namespaces. Equally specific bindings need an operator's selection.
  if (binding.connectorType === "cloud.kubernetes") {
    return (
      score +
      (Array.isArray(cfg["namespaces"]) && cfg["namespaces"].length ? 40 : 0)
    )
  }

  const cfgCluster =
    typeof cfg["cluster_name"] === "string" ? cfg["cluster_name"].trim() : ""
  if (cfgCluster && hints.cluster) {
    if (cfgCluster.toLowerCase() === hints.cluster.toLowerCase()) {
      score += 50
    } else {
      score -= 10
    }
  }

  const cfgNamespaces = cfg["namespaces"]
  if (Array.isArray(cfgNamespaces) && hints.namespace) {
    const lowerNs = hints.namespace.toLowerCase()
    const matchesNs = cfgNamespaces.some(
      (n) => typeof n === "string" && n.trim().toLowerCase() === lowerNs,
    )
    score += matchesNs ? 40 : -10
  }

  const cfgApps =
    cfg["applications"] ??
    (cfg["application"] ? [cfg["application"]] : undefined)
  if (Array.isArray(cfgApps) && hints.application) {
    const lowerApp = hints.application.toLowerCase()
    const matchesApp = cfgApps.some(
      (a) => typeof a === "string" && a.trim().toLowerCase() === lowerApp,
    )
    score += matchesApp ? 60 : -10
  }

  if (hints.repo) {
    const cfgOrg = typeof cfg["org"] === "string" ? cfg["org"].trim() : ""
    const cfgRepo = typeof cfg["repo"] === "string" ? cfg["repo"].trim() : ""
    if (
      cfgOrg &&
      cfgRepo &&
      `${cfgOrg}/${cfgRepo}`.toLowerCase() === hints.repo.toLowerCase()
    ) {
      score += 80
    }
  }

  if (
    hints.projectPath &&
    typeof cfg["project_path"] === "string" &&
    cfg["project_path"].trim().toLowerCase() === hints.projectPath.toLowerCase()
  ) {
    score += 80
  }

  return score
}

export type RemediationBindingResolutionResult =
  | {
      readonly ok: true
      readonly binding: ConnectorBinding
      readonly sourceConnectorBindingId: string
    }
  | {
      readonly ok: false
      readonly reason: string
      readonly sourceConnectorBindingId: string
    }

// A late page can overturn an apparent match. Keep only IDs and ranking
// state, and discard the decision if the inventory changes during the scan.
function scanBindings(
  tenantId: string,
  visit: (binding: ConnectorBinding) => void,
) {
  return Effect.gen(function* () {
    const rpc = yield* OpenMspRpc
    const cursors = new Set<string>()
    const ids = new Set<string>()
    let total: bigint | undefined
    let pageToken = ""
    for (;;) {
      const result = yield* callRpc(
        "ConnectorService.ListConnectorBindings",
        (signal) =>
          rpc.connector.listConnectorBindings(
            {
              tenantId,
              page: { pageToken, pageSize: 500, includeTotalCount: true },
            },
            { signal },
          ),
      ).pipe(Effect.option)
      if (Option.isNone(result)) return false
      const { bindings, page } = result.value
      if (!page) return false
      total ??= page.totalCount
      if (page.totalCount !== total) return false
      for (const binding of bindings) {
        if (!binding.id || binding.tenantId !== tenantId || ids.has(binding.id))
          return false
        ids.add(binding.id)
        visit(binding)
      }
      pageToken = page.nextPageToken
      if (!pageToken) return BigInt(ids.size) === total
      if (
        !bindings.length ||
        BigInt(ids.size) >= total ||
        cursors.has(pageToken)
      )
        return false
      cursors.add(pageToken)
    }
  })
}

// The alarm source is provenance only. Each remediation must have its own
// enabled binding for the tenant, tool and destination.
export const resolveRemediationConnectorBinding = (params: {
  readonly tenantId: string
  readonly initialConnectorBindingId: string
  readonly initialSourceConnectorBindingId?: string
  readonly initialBinding?: ConnectorBinding
  readonly targetResourceUri: string
  readonly proposedToolName: string
  readonly toolInput: Readonly<Record<string, unknown>>
  readonly connectorRegistry: ReadonlyArray<ConnectorDefinition<any, any>>
  readonly k8sConnectorEnabled: boolean
}): Effect.Effect<RemediationBindingResolutionResult, never, OpenMspRpc> =>
  Effect.gen(function* () {
    const initialId = params.initialConnectorBindingId.trim()
    let sourceBindingId = (params.initialSourceConnectorBindingId ?? "").trim()

    const compatibleConnectors = params.connectorRegistry.filter(
      (c) =>
        c.category !== "observability" &&
        (params.k8sConnectorEnabled || c.id !== "cloud.kubernetes") &&
        c.mcpTools.some((t) => t.name === params.proposedToolName),
    )
    const compatibleTypes = new Set(compatibleConnectors.map((c) => c.id))

    const initialConnectorDef = params.initialBinding?.connectorType
      ? params.connectorRegistry.find(
          (c) => c.id === params.initialBinding!.connectorType,
        )
      : undefined

    const initialIsObservability =
      initialConnectorDef?.category === "observability" ||
      (params.initialBinding?.connectorType ?? "").startsWith("observability.")

    if (initialIsObservability && initialId && !sourceBindingId) {
      sourceBindingId = initialId
    }

    const inScope = (binding: ConnectorBinding) => {
      if (binding.tenantId !== params.tenantId || !binding.id) return false
      if (!params.proposedToolName.startsWith("k8s.")) return true
      const requested = params.toolInput["target_sid_uri"]
      if (requested !== undefined && requested !== params.targetResourceUri)
        return false
      return !!scopedKubernetesTarget(
        bindingKubernetesContext(binding).kubernetesScope,
        params.targetResourceUri,
        params.toolInput["namespace"],
      )
    }
    if (initialId && params.initialBinding?.id !== initialId) {
      return {
        ok: false as const,
        reason: "connector_binding_unavailable",
        sourceConnectorBindingId: sourceBindingId,
      }
    }
    // A pinned remediation binding is never replaced by a different one.
    if (params.initialBinding && !initialIsObservability) {
      if (!params.initialBinding.enabled) {
        return {
          ok: false as const,
          reason: "connector_binding_disabled",
          sourceConnectorBindingId: sourceBindingId,
        }
      }
      if (
        params.initialBinding.connectorType === "cloud.kubernetes" &&
        !params.k8sConnectorEnabled
      ) {
        return {
          ok: false as const,
          reason: "connector_disabled:cloud.kubernetes",
          sourceConnectorBindingId: sourceBindingId,
        }
      }
      if (!compatibleTypes.has(params.initialBinding.connectorType)) {
        return {
          ok: false as const,
          reason: `tool_connector_type_mismatch:${params.proposedToolName}!=${params.initialBinding.connectorType}`,
          sourceConnectorBindingId: sourceBindingId,
        }
      }
      if (!inScope(params.initialBinding)) {
        return {
          ok: false as const,
          reason: "connector_binding_outside_target_scope",
          sourceConnectorBindingId: sourceBindingId,
        }
      }
      return {
        ok: true as const,
        binding: params.initialBinding,
        sourceConnectorBindingId: sourceBindingId,
      }
    }

    // An observability source identifies where the signal came from.
    if (compatibleTypes.size === 0) {
      return {
        ok: false as const,
        reason: `no_compatible_remediation_connector_for_tool:${params.proposedToolName}`,
        sourceConnectorBindingId: sourceBindingId,
      }
    }

    let best: ConnectorBinding | undefined
    let bestScore = -1
    let tiedIds: string[] = []
    const complete = yield* scanBindings(params.tenantId, (binding) => {
      if (
        !binding.enabled ||
        !compatibleTypes.has(binding.connectorType) ||
        !inScope(binding)
      )
        return
      const score = scoreRemediationBindingCandidate(
        binding,
        params.targetResourceUri,
        params.toolInput,
      )
      if (score > bestScore) {
        best = binding
        bestScore = score
        tiedIds = [binding.id]
      } else if (score === bestScore) {
        tiedIds.push(binding.id)
      }
    })
    if (!complete || !best) {
      return {
        ok: false as const,
        reason: !complete
          ? "connector_bindings_unavailable"
          : `no_remediation_connector_binding_for_tool:${params.proposedToolName}`,
        sourceConnectorBindingId: sourceBindingId,
      }
    }
    if (tiedIds.length > 1) {
      return {
        ok: false as const,
        reason: `ambiguous_remediation_connector_bindings:${tiedIds.sort().join(",")}`,
        sourceConnectorBindingId: sourceBindingId,
      }
    }
    return {
      ok: true as const,
      binding: best,
      sourceConnectorBindingId: sourceBindingId,
    }
  })
