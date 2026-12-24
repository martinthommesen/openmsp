import {
  AutonomyTier,
  type Blueprint,
  type BlueprintCelRules,
  BlueprintKind,
  BlueprintStatus,
} from "@openmsp/rpc-contracts"
import type { QueryClient } from "@tanstack/react-query"

// Availability depends on the offering, its override and enabled bindings.
export async function invalidateEffectiveCatalog(client: QueryClient) {
  await Promise.all([
    client.invalidateQueries({ queryKey: ["studio-catalog"] }),
    client.invalidateQueries({ queryKey: ["portal-catalog"] }),
  ])
}

export const fulfillmentOptions = [
  {
    name: "provisionK8sNamespaceWorkflow",
    label: "Kubernetes namespace",
    hint: "Creates a namespace, quota, network policy, secret binding and Argo CD application set.",
  },
  {
    name: "provisionArgoApplicationWorkflow",
    label: "Argo CD application",
    hint: "Creates an application from the repository assigned to the Kubernetes connector.",
  },
  {
    name: "grantTimeBoxedRoleWorkflow",
    label: "Temporary role via webhook",
    hint: "The receiving service must revoke the role when the requested duration expires.",
  },
  {
    name: "provisionWebhookWorkflow",
    label: "Provision via webhook",
    hint: "The receiving service must confirm each change and support rollback.",
  },
  {
    name: "recordInventoryWorkflow",
    label: "Inventory only",
    hint: "Records the service in inventory. No infrastructure will be provisioned.",
  },
] as const

// Stored definitions and tenant previews can have the same ID but different
// schema, rules and autonomy limits. Only the former may seed a publication.
export function publishedEditions(
  revisions: readonly Blueprint[],
  tenantId: string,
) {
  const byMajor = new Map<string, Blueprint>()
  for (const bp of revisions) {
    if (
      bp.status !== BlueprintStatus.PUBLISHED ||
      (bp.ownerTenantId && bp.ownerTenantId !== tenantId)
    )
      continue
    const key = `${bp.key}@${bp.majorVersion}`
    const prev = byMajor.get(key)
    if (
      !prev ||
      (!prev.ownerTenantId && bp.ownerTenantId) ||
      (prev.ownerTenantId === bp.ownerTenantId &&
        bp.minorVersion > prev.minorVersion)
    )
      byMajor.set(key, bp)
  }
  return Array.from(byMajor.values()).sort(
    (a, b) => a.key.localeCompare(b.key) || b.majorVersion - a.majorVersion,
  )
}

export function version(bp: Blueprint) {
  return `v${bp.majorVersion}.${bp.minorVersion}`
}

export function sameEdition(
  a: Blueprint,
  b: Pick<Blueprint, "key" | "majorVersion">,
) {
  return a.key === b.key && a.majorVersion === b.majorVersion
}

export function ruleValues(rules?: BlueprintCelRules) {
  return {
    uiVisibilityExpr: rules?.uiVisibilityExpr ?? "",
    priorityCalcExpr: rules?.priorityCalcExpr ?? "",
    teamRoutingExpr: rules?.teamRoutingExpr ?? "",
    transitionGuardExpr: rules?.transitionGuardExpr ?? "",
  }
}

export function definition(bp?: Blueprint) {
  return {
    key: bp?.key ?? "",
    title: bp?.title ?? "",
    description: bp?.description ?? "",
    kind: bp?.kind || BlueprintKind.CATALOG_SPEC,
    jsonSchema: bp?.jsonSchema ?? '{"type":"object","properties":{}}',
    uiFormLayoutJson: bp?.uiFormLayoutJson ?? "",
    celRules: ruleValues(bp?.celRules),
    fulfillmentWorkflowName: bp?.fulfillmentWorkflowName ?? "",
    maxAutonomyTier:
      bp?.maxAutonomyTier ?? AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
  }
}

export function publicationDraft(
  tenantId: string,
  revisions: readonly Blueprint[],
  source?: Blueprint,
) {
  const ownerTenantId = source?.ownerTenantId ?? tenantId
  const major = source?.majorVersion || 1
  const minor =
    source?.status === BlueprintStatus.DRAFT
      ? source.minorVersion
      : source
        ? revisions.reduce(
            (next, bp) =>
              bp.ownerTenantId === ownerTenantId && sameEdition(source, bp)
                ? Math.max(next, bp.minorVersion + 1)
                : next,
            source.minorVersion + 1,
          )
        : 0
  return {
    ...definition(source),
    sourceId: source?.id ?? "",
    ownerTenantId,
    majorVersion: String(major),
    minorVersion: String(minor),
  }
}

export async function refreshStudio(client: QueryClient) {
  await Promise.all([
    invalidateEffectiveCatalog(client),
    client.invalidateQueries({ queryKey: ["studio-overrides"] }),
    client.invalidateQueries({ queryKey: ["studio-all-blueprints"] }),
  ])
}
