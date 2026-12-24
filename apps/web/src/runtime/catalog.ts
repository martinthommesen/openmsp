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
