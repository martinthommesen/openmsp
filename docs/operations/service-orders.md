# Fulfilling a catalog order

An order can make real changes in a tenant’s account. Test new offerings with a separate tenant, a disposable target and limited provider credentials. Follow the [upgrade procedure](stateful-services.md#service-order-cutover) before moving existing installations to this queue.

## Publish and connect an offering

1. In **Blueprints & SLA**, use the [blueprint editor](../architecture/03-surfaces-and-sync.md#blueprint-editor) to choose the owner and publish a new catalog revision. Set **Order fulfillment** explicitly. Existing published revisions are immutable. Apply a tenant override to narrow the schema when needed.
2. In **Integrations**, select the receiving tenant. Register one enabled control-plane connector for each provider-backed offering. Add the exact blueprint key to `catalog_keys`. Ordinary discovery bindings do not accept orders. An empty or ambiguous configuration leaves the offering unavailable.
3. Store a bearer `token` in the tenant’s OpenBao KV entry. Configure its reference as `openbao://tenants/<tenant-uuid>/<path>`. Keep credentials out of connector JSON, order characteristics, URLs and provider receipts. Each submission and rollback requires a successful lease tied to its execution.
4. Open the tenant’s **Service catalog** and check availability. Place a test order. In **Tickets and orders**, open the order to see the individual outcomes. Verify the result at the destination. Related services provide context only.

| Published workflow name | Connector | Result |
| --- | --- | --- |
| `recordInventoryWorkflow` | None | Writes a customer-facing service to the inventory. No provider request is made. |
| `provisionWebhookWorkflow` | `catalog.webhook` | Calls the configured service using the protocol below. |
| `grantTimeBoxedRoleWorkflow` | `catalog.webhook` | Requests a temporary role for the order’s requester. The provider authorizes and expires the grant. |
| `provisionK8sNamespaceWorkflow` | `cloud.kubernetes` | Creates a namespace and four associated resources. |
| `provisionArgoApplicationWorkflow` | `cloud.kubernetes` | Creates one Argo CD Application for an existing destination namespace. |

The control plane accepts a current [effective offering](../architecture/02-extensibility-and-connectors.md#1-blueprint-revisions-and-tenant-overrides) ID or key, validates each line against the tenant’s effective schema and pins the exact revision, override, provisioner and binding version. It rejects unknown dependencies, cycles, duplicate item codes and repeated explicit targets. A missing target for an add gets a unique service URI. Other actions require a target. Only operators can request modifications or deletions. A managed change must match the existing service’s owner, offering and binding version. Changing a binding can prevent later changes and rollback. Drain orders and plan the transfer of existing resources before replacing credentials or editing the binding.

### Order priority and routing

The first line in the submitted order supplies the default blueprint for ticket priority, team routing and transition guards. To choose another, send `blueprint_id` on `CreateWorkItem` or `blueprintId` on TMF641. Use the current ID or key. The order takes its fields from the first line with that resolved blueprint. Changing the display order of saved lines has no effect. Each line still uses its own fulfillment rules.

On Connect you can supply `custom_fields_json` for the order itself. Those fields must satisfy the order blueprint, including when you choose a separate blueprint with no matching line. Explicit priority and team selections take precedence over their respective rules. Confirm that every possible team slug exists in the ordering tenant before enabling an offering.

### Submitting related services over TMF641

Use `POST /tmf-api/serviceOrdering/v5/serviceOrder` with an `Idempotency-Key`. Give each line a distinct `id`, an `action` and a `service.serviceSpecification.id` containing the current offering ID or key. The actions are `add`, `modify`, `delete` and `noChange`. Supply a target `service.id` for all actions except `add`. Provide each characteristic once with a nonempty name and a non-null value.

This example assumes the tenant has two published inventory offerings. The database waits for the network. Either line may appear first in the array. Use the [order blueprint](#order-priority-and-routing) to select the intended routing rules when changing their order.

```json
{
  "tenantId": "acme",
  "name": "Provision a database on the new network",
  "serviceOrderItem": [
    {
      "id": "network",
      "action": "add",
      "service": { "serviceSpecification": { "id": "network.private" } }
    },
    {
      "id": "database",
      "action": "add",
      "service": { "serviceSpecification": { "id": "database.managed" } },
      "serviceOrderItemRelationship": [
        { "relationshipType": "dependency", "orderItem": { "itemId": "network" } }
      ]
    }
  ]
}
```

Use a flat list with one service per line. Omit `quantity` or set it to `1`. Dependencies must reference another line in this order. Unknown, repeated or circular references, nested lines, `modifyPath` instructions and cross-order links return HTTP 400. Responses include line actions, targets, specifications, states and dependencies. Use `GetWorkItem` on Connect to inspect the original characteristics.

## Enter and verify order parameters

Use the values from the reservation or provider. For a list of IDs, separate the numbers with commas. In mixed choices `1` sends a number and `"1"` sends text. **No** sends `false`. **Not specified** omits an optional choice. Correct any highlighted field before submitting.

The [blueprint field contract](../architecture/02-extensibility-and-connectors.md#blueprint-field-contract) allows signed 64-bit IDs. Make sure the receiving provider can read those JSON numbers without rounding. Each characteristics object must fit in 64 KiB. If the portal loses the response, check **Tickets and orders** first. To retry the same request, leave the fields unchanged.

### Upgrading an existing installation

Update TMF641 producers before resuming orders. Supply explicit line IDs and actions. Replace `reliesOn` arrays and direct relationship IDs with `serviceOrderItemRelationship` entries in the format above. Review previously accepted orders against the original dependency graph at the provider. If a dependency was omitted, verify the resulting services before retrying.

Check open orders against the original submission and finish outstanding fulfillment on the previous version. Existing orders keep their recorded rules and fields. A missing order blueprint or field set cannot be reconstructed reliably from the current catalog or the order in which the database returns lines.

Before cutover, check published schemas and active tenant overrides against the field contract. Correct drafts and publish replacements for incompatible revisions. Check each affected tenant’s effective offering. In particular, review null constraints, case-sensitive keywords, large numeric defaults and email fields that include display names. Pause new orders, drain in-flight requests and compare any disputed IDs with provider receipts before retrying or reversing an order. Deploy the kernel, web client, SDK consumers and workers together. This validation change requires no database migration.

## Namespace orders

Enable `workerTs.connectors.gitops.kubernetes`. The cluster must have a network policy implementation, the External Secrets Operator with the v1 API and an approved ClusterSecretStore, and the Argo CD ApplicationSet controller. Limit the Argo CD project to the intended repository and destinations. Pin a reviewed Git revision. Give the credential only the necessary create, read, patch and rollback permissions.

Start with **Namespace orders** and enter the target cluster’s settings. This example permits one application namespace and the Argo CD control namespace.

```json
{
  "catalog_keys": ["k8s.namespace.provision"],
  "cluster_name": "orders-test",
  "namespaces": ["argocd", "route-opt-stg"],
  "api_server_url": "https://api.example.test",
  "auth_mode": "kubeconfig_bearer_secret",
  "cluster_secret_store": "openbao",
  "argo_namespace": "argocd",
  "argo_project": "staging",
  "argo_repo_url": "https://git.example.test/infra/namespaces",
  "argo_revision": "release-2026-12",
  "argo_path": "base"
}
```

An empty or omitted `namespaces` list permits all accessible namespaces. The target must be different from the Argo CD namespace. The default namespace, `openmsp`, names starting with `kube-` and the worker’s protected namespace are off limits.

The namespace offering requires `namespace_slug`, `environment` (dev, staging or production), `cpu_quota_cores` (2–64 whole cores) and `cost_center`. The worker creates the Namespace, a ResourceQuota for requested and limited CPU, a default-deny NetworkPolicy in both directions, an ExternalSecret reading `tenants/<tenant-uuid>/namespaces/<namespace_slug>`, and an ApplicationSet. A modification may adjust the quota, environment and cost center. An application-only offering takes `namespace_slug` and `application` and uses the connector’s repository, path, project and revision.

Completion confirms API writes. Separately check controller status, secret synchronization, network behavior and application health. Keep unrelated workloads out of a new namespace until the entire order completes. Rollback can delete that namespace and its contents. Direct deletion of managed namespaces or applications and modification of standalone applications are unsupported.

## Webhook orders

In **Webhook orders**, configure one endpoint that supports the full lifecycle. Use a distinct connector for a role provider.

```json
{
  "catalog_keys": ["service.testing"],
  "endpoint_url": "https://orders.example.test/services"
}
```

The receiver must authenticate the bearer token, authorize the operation within the specified tenant and deduplicate by `X-OpenMSP-Idempotency-Key`. The key equals `operation_id`, the item UUID followed by `-apply` or `-reverse`. A repeated operation must return its original receipt. The worker sends JSON, follows no redirects and uses POST for add, PATCH for modify and DELETE for delete.

| Field | Meaning |
| --- | --- |
| `tenant_id`, `work_item_id`, `item_code`, `blueprint_id`, `target_cfs_uri` | Accepted order identity and destination |
| `action`, `characteristics` | Requested operation and its inputs |
| `reference` | Prior provider reference for changes to existing services, or the applied receipt’s reference during reversal |
| `reverses` | Original operation ID when undoing a change |

Reply with a 2xx status and an exact matching ID, an `applied` outcome and a nonempty, opaque reference of at most 512 characters. For example,

```json
{
  "operation_id": "01940c57-5050-7000-8020-010203040506-apply",
  "outcome": "applied",
  "reference": "service-815"
}
```

Only send HTTP 4xx with the matching ID and `"outcome": "rejected"` if the request made no changes. A reverse operation must restore the prior service, including the validity of its reference, or remove a newly created one. Keep operation records for reconciliation.

For `iam.zitadel.jit-group`, accept only adds for authorized requesters and the corresponding reversal. Check eligibility independently of the requested role. The control plane supplies the requester’s `requester_pseudonym_id` and a fixed UTC `expires_at` for 1–24 hours. Apply a provider-enforced expiry and echo both fields on success. A confirmed grant with a missing or mismatched echo triggers reversal. Never use this offering as a substitute for OpenMSP’s JIT break-glass approval flow.

## Reconcile an interrupted order

The parent starts items in dependency order. Each child records its operation under the order and item code. PostgreSQL keeps the previous inputs and provider receipts in the worker-only journal. Only the winning reservation can submit a change. A retry after a recorded receipt can finish publishing inventory without repeating the provider write.

- **Completed** means every item finished. For a verification-only line, the worker checked that the service existed.
- **Cancelled** means pending work stopped and all confirmed changes were reversed. A completed verification can remain visible.
- **Rollback needs review** (`COMPENSATION_FAILED`) means a provider outcome, rollback or state transition could not be confirmed. A dependency may be held to avoid disrupting a resource that is still live. Do not submit another order for the target.

In **Triage**, inspect the order items and the execution trace for each forward and compensating child. Match the item UUID with the provider operation ID or the Kubernetes `openmsp.io/order-operation` annotation. Compare tenant, resource kind, name, namespace, UID and live state against receipts. Check pending finalizers and any replacement objects. Never delete by name alone or clear a reservation to force a retry. Confirm the provider outcome with its owner, restore or explicitly retain the affected resources under change control, and record the result on the work item. An uncertain outcome remains reserved for manual reconciliation.
