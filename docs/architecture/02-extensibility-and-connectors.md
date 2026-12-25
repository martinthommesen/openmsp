# Extensibility, Typed CEL Blueprints, Taint-Hardened Connectors & AEAD EdgeGateway (v1.0.1)

---

## 1. Blueprint revisions and tenant overrides

A stored revision belongs to one provider, optional owner tenant, key, major and minor version. Only a draft can change its content. Deprecation is permanent. The database serializes publication for each owner and key. The highest stored minor in a major has `is_latest_in_major`, even when it is a draft.

`ListBlueprints` returns stored definitions visible to the caller. `ResolveEffectiveCatalog` selects the highest **published** minor per key and major for the requested tenant. A tenant-owned publication takes precedence over the provider default. For a key without a major, the system chooses the tenant's latest published major first, then the provider's latest published major if the tenant has none. Pass the revision ID from the effective catalog to request a specific offering. New requests reject superseded IDs.

MSP operators with the required tenant permission can publish tenant-owned definitions. Publishing a provider-wide definition or releasing a GitOps lock also requires an MSP lead. [GitOps publication](../adr/0012-v1-ga-zitadel-scim-k8s-oncall-metering-and-otel.md#5-gitops-blueprint-as-code-cli--server-side-layer-1-drift-lock) and tenant customization are independent.

A tenant administrator can apply a schema patch, typed CEL expressions and an autonomy cap for one key and major. The base sets the fulfillment workflow and maximum autonomy. The schema uses the supported Draft 2020-12 subset with conjunctive local `$ref` siblings. A patch can narrow existing fields or add fields. Both visibility expressions and both transition guards must pass. Nonempty tenant priority and routing expressions replace the corresponding defaults. Disabling the override restores the base behavior. An incompatible patch makes only that edition unavailable until corrected or removed.

### Blueprint field contract

Publish one object schema. A schema and each characteristics document have a separate limit of 65,536 UTF-8 bytes. Use the exact keyword names and JSON types in [the shared contract cases](../../internal/blueprint/testdata/schema.json). The kernel and `@openmsp/blueprint-sdk` test these cases against the same expected outcomes.

- Use `properties` for fields and `required` for mandatory names. A reference resolves inside the same document. Both a reference and its sibling constraints apply. On individual fields, `anyOf` requires at least one match, `oneOf` requires exactly one and `allOf` requires every entry to match. Root-level `allOf` is unsupported.
- Fields can be strings, booleans, integers, numbers or arrays. Omit optional fields that have no value. Explicit `null` is invalid for a declared field. `required` contains distinct nonempty field names.
- `const` and nonempty `enum` lists use string, numeric or boolean literals. `1`, `"1"` and `true` are distinct. `uniqueItems` compares objects by member value regardless of key order. String lengths count Unicode code points.
- Use `email` for a bare ASCII address with a dotted domain, `date` for a calendar date in `YYYY-MM-DD` form and `https-url` for an HTTPS address with a host. Use a pattern supported in both Go and JavaScript. Each pattern is limited to 512 UTF-8 bytes. The supported formats are `date`, `email`, `uuid`, `uri`, `url` and `https-url`. Use integer bounds for integer fields.
- Numeric constraints, literals, defaults and examples must be finite. Schema integers must lie between `-9007199254740991` and `9007199254740991`. Submitted integers can span `-9223372036854775808` through `9223372036854775807`. Fractional values use double precision. An overflow or a nonzero fraction that would silently become an integer is rejected.

Parse received characteristics with `parseBlueprintPayload` and send them with `stringifyBlueprintPayload`. The SDK uses `bigint` outside the safe JavaScript integer range. Give it the original JSON or a `bigint`. Converting an ID to `Number` first can permanently lose digits. The runtime needs JSON parse source text and `JSON.rawJSON` to round-trip large integers. The SDK fails when it cannot read or emit those integers exactly.

Keep numeric limits in the schema. The web form displays the effective bounds after applying tenant rules. In the TypeScript SDK, give a field a description that explains what the value controls. Otherwise Effect may generate a description from a provider limit that no longer applies to a tenant.

### Order form layout

Declare each required field in the resolved `properties` of a published blueprint. Use the field name exactly, including punctuation. For example, `service.name[0]` identifies a single field. The payload validator also accepts undeclared extension values on an open schema, but the order form needs an explicit definition to render a control.

Omit `ui_form_layout` or use `{}` to show the fields as one group. To set the order, supply `sections` as an array. For example, this manifest fragment puts the CPU quota first.

```yaml
ui_form_layout:
  sections:
    - title: Resources
      description: All workloads in the namespace share this quota.
      fields: [cpu_quota_cores]
```

Each section needs a nonempty title and at least one field. A description is optional. A name may appear only once in the whole layout. Unlisted fields, including tenant additions, appear under **Additional parameters**. The layout has a separate 65,536-byte UTF-8 limit. In TypeScript pass this array as `uiSections`. The API accepts the layout object encoded in `ui_form_layout_json`. Use `openmsp blueprint lint --file <manifest>` to check the schema, layout and CEL rules offline. The SDK and kernel share [layout examples](../../internal/blueprint/testdata/layout.json).

### Override writes

Write a schema object even when changing just one field. A patch has its own local `$defs`. It can require a field from the base or introduce and require a new one. Explicitly looser bounds, an incompatible type or format and choices outside the base field’s range are errors. Independent groups of choices stay independent, including on array items. The standalone effective schema must still fit in 64 KiB after resolving references.

For an integer `size` that the provider allows from 1 to 64, this tenant accepts 2 and every size from 6 to 64.

```json
{
  "properties": {
    "size": {
      "minimum": 2,
      "anyOf": [{ "maximum": 2 }, { "minimum": 6 }]
    }
  },
  "required": ["size"]
}
```

Use `mergeBlueprintOverride(baseJson, patchJson)` in the SDK to preview the effective schema. A preview keeps the provider’s root annotations. A field can supply a new title, description, comment, default or list of examples. An empty title, description, comment or list of examples and a null default leave the existing annotation in place. The 65,536-byte limit applies to the expanded UTF-8 JSON, including these annotations. Check saved rules and [existing orders](../operations/stateful-services.md#blueprint-publication-and-ticket-recovery) before changing a tenant’s offering.

- Call `ApplyTenantBlueprintOverride` without either expectation to create a record. A duplicate create fails with `Aborted`.
- For updates and `DeleteTenantBlueprintOverride`, send `expected_override_id` and `expected_override_version` from the same read. Each save increments the version. Recreating a removed override allocates a different ID.
- Use a fresh idempotency key for each intended change. Retry an unchanged request with its original key. After a conflict, retrieve the current override and reconcile the draft before submitting a new change.

The control plane checks the published base while holding the publication locks. PostgreSQL commits the conditional write, audit entry and command receipt together. Tickets and order lines retain their original rule snapshots through later revisions, overrides and removals. See [stateful service upgrades](../operations/stateful-services.md) for recovery.

### Order execution

Acceptance pins a plan for each service order item and commits it with the order, audit entry and Temporal outbox event. Workflow input contains the plan and dependencies. Activities obtain validated characteristics, prior state and provider receipts from the authenticated control plane. The public graph records a display name and operation identity. Rollback restores only the order’s own contribution. See [fulfillment and recovery](../operations/service-orders.md).

## 2. Taint-Hardened Effect-TS + MCP Connector SDK & Single-Use JTI Tokens

Helm exposes one cluster-wide switch, `workerTs.connectors.gitops.kubernetes`. It must be a boolean. The control plane and workers all receive the same setting. Configure individual GitOps providers and observability sources through their tenant bindings and ingestion configuration. Remove any other keys under `workerTs.connectors` before installing the chart. Helm rejects unsupported keys.

1. **Evaluation and review**
   - Untrusted external material such as alerts, logs or requester text sets `tainted_untrusted_input`. Mutating tools require review even at high confidence. The server loads the execution's ticket, pinned blueprint, tenant override, current impact and applicable freezes. A proposed target revision must agree with any explicit precondition.
   - The least permissive of the tenant tier, the ticket's blueprint and its enabled override sets the effective tier. Tier 2 catalog calls use `min_auto_confidence` and `tier2_max_impacted_cfs`. All Tier 3 mutations, including catalog calls, use `min_tier3_confidence` and `tier3_max_impacted_cfs_per_call`. A zero confidence threshold forces review. Zero impacted services still cost one unit. A request without a target or a tenant policy is denied.
   - Production sign-off required by either the tenant or an affected production service always triggers review. The quorum includes every affected production service. VIP, gold, platinum and production services without an SLA also require review.
   - Both tiers charge `max(1, impacted service count)` against `tier3_hourly_cfs_blast_budget`. A zero budget disables unattended mutations. Eligible automatic actions reserve their charge under a tenant lock. Usage counts the preceding hour and drops charges at exactly one hour. If a concurrent reservation would exceed the configured budget, the policy engine recomputes the full human quorum before creating the proposal.
   - The server repeats evaluation for edits and affirmative votes. A proposal cannot change its targets, required production reviewers, connector revision or target precondition. See [approval decisions and cutover](../operations/stateful-services.md#temporary-access-and-approval-decisions).
   - The Temporal approval signal identifies the tenant, ticket, execution and approval. The workflow asks the control plane for the committed decision through `GetActionApprovalDecision` when notified and at intervals of up to five minutes while waiting. Only an approved record supplies the final tool input and any queued edge task ID. The store resolves expiry against the same record, so a delayed notification cannot invalidate an accepted vote.
2. **Single-use action capabilities and verification**
   - A signed capability binds the tenant, execution, connector ID and version, tool, canonical payload digest and a unique `jti`. The control plane checks the current connector before consumption. An approved edge action consumes the grant when queued. For a control-plane action, the worker redeems the sealed grant and uses `ConsumeActionCapability` before provider submission.
   - The worker reserves a provider operation before submission. It polls for independent convergence evidence such as Argo CD reporting `Synced` at the requested revision and `Healthy`, or Kubernetes confirming rollout and replacement readiness. A lost response can require [operator reconciliation](../operations/stateful-services.md#incident-completion-and-manual-checks).
   - `IngestAlarm` groups active notifications by tenant, reporting binding and fingerprint. Different alarms on the same resource can share an incident. Keep `source_connector_binding_id` (monitor) separate from `connector_binding_id` (optional remediation target). Keep the resource and target stable for the life of the alarm. [Delivery and recovery rules](../operations/stateful-services.md#alarm-ingestion-and-source-cutover) cover the SDK and HTTP paths.
   - Verified remediation uses a worker-authenticated `TransitionWorkItem` command with an `IncidentRemediation` message. The control plane locks the incident and execution, then reads all active linked alarms. The transition, alarm clears, timer and page changes, terminal trace and command receipt share a transaction. Alarm ingestion takes the same incident lock before linking an alarm. The worker never clears an alarm solely because its ID appeared in a signal.
   - A submitted pull or merge request leaves the incident and execution in `WAITING_CHANGE`. The submission workflow returns at this point. Merge and health require separate verification. Failed and uncertain provider outcomes leave alarms open.
3. **Discovery ownership and freshness**
   - A discovery pass reads the binding ID and version with the settings it uses. Each `IngestAssertions` request and each `StreamEdgeAssertions` chunk carries both. The server checks the tenant, execution plane, edge zone, enabled state and version under the same lock as the write. It takes the type and priority from the binding. Workers need a binding. Direct operator assertions omit both fields.
   - The graph validates each batch against a common set of SID layers and edge predicates. Only MSP operators can link two tenants, and one endpoint must belong to the provider's infrastructure tenant. A connector cannot submit human attestations.
   - Each binding owns one contribution per canonical node or edge. Higher priority wins per attribute, with ties settled by the latest assertion ID. A retirement removes only its own contribution. The final source retirement closes resource presence and withdraws the service's tenant relationship. [Deleting a binding](../operations/stateful-services.md#connector-bindings) withdraws all its active contributions.
   - The heartbeat deadline of an assertion is capped by `valid_to`. An entity becomes stale when all its active sources are stale. Expiry signals uncertainty and keeps the record available for inspection. Compaction and projection preserve absolute deadlines. See [discovery cutover](../operations/stateful-services.md#discovery-source-cutover).

### Topology identity and impact

Each graph node is identified by its tenant and SID together. Aliases resolve one hop in their own tenant before traversal. PostgreSQL serializes alias changes per tenant and checks every supplied revision and the final set of mappings before writing a batch. Every replacement or recreation assigns a new revision. See the [mapping cutover](../operations/stateful-services.md#topology-mappings-and-impact-checks).

`ListNodes` and `ListEntityAliases` return [URI-ordered pages](../operations/stateful-services.md#inventory-pages). A node token belongs to one tenant, layer and subtype selection. An alias token belongs to one tenant and canonical SID selection. PostgreSQL applies these filters before limiting the result. The TMF inventory routes break ties on URI by tenant ID.

An edge can arrive before its endpoints. It stays in storage until its source withdraws it, but it participates in traversal only while both nodes are active. An edge alone cannot add a node to inventory or revive a retired service. `GetBlastRadius.matched_target_sid_uris` lists the distinct active canonical targets in the requested tenant. Use those SIDs to identify the selection even when the input was an alias. Unresolved targets contribute to the summary.

Blast-radius traversal retains the minimum distance to a service and separately records whether any qualifying path crosses a stale node. A fresh short path cannot hide a stale alternative. Both Neo4j and the snapshot traversal carry tenant-qualified endpoints, including when projecting relationship details for the browser. Rooted subgraphs stop at the requested depth. A failed persistent read returns an error if the snapshot cannot be loaded.

`CorrelateRecentChanges` follows active `DEPENDS_ON` and `REALIZED_BY` edges in either direction, including the starting node at distance zero. Each change must have an active `MODIFIED` edge to a node in the same tenant. An active `AUTHORED_BY` link to an identity in that tenant takes precedence over the `author_uri` attribute. If there are several, the first identity URI in lexical order wins. One event occupies one position even when it modified multiple nodes. The first 15 events are ordered by fewest hops, most recent occurrence, then tenant ID and change URI.

Supply `occurred_at_epoch_ms` as an integer JSON number on a change event. The time must be in UTC years 1 through 9999. Omitting it uses the observation time, so include the actual event time when importing or refreshing historical changes. The inclusive window runs from the requested lookback (default two hours, maximum seven days) to one minute ahead of the server clock. The extra minute allows for clock skew. Change queries and rooted subgraphs default to four hops and accept depths up to six. See [graph snapshot upgrade](../operations/stateful-services.md#graph-observation-times).

---

## 3. AEAD-Sealed `EdgeGateway` & Long-Running Task Heartbeating

1. **Leased edge tasks**
   - Each mutation has one task ID derived from its grant. Retries must match the original action and pinned connector version. Polling issues a token bound to the tenant, edge zone, task ID and lease epoch. Only a read can receive another lease after a missed heartbeat.
2. **Heartbeats and cancellation**
   - The worker renews before starting the tool and monitors `leased_until` during execution. A denied, missing or expired renewal interrupts the operation. The store rejects expired results even before a subsequent poll. In PostgreSQL the terminal transition, trace and workflow signal commit together. [Edge recovery](../operations/stateful-services.md#edge-worker-cutover-and-recovery) covers timeouts and reconciliation.
3. **Single-Source `edgeGateway.{enabled,port}` & Kubernetes `Gateway API` Exposure**:
   - `controlPlane.edgeGateway.enabled` and `controlPlane.edgeGateway.port` drive `OPENMSP_EDGE_ENABLED`, `OPENMSP_EDGE_ADDR`, the `openmsp-edge-gateway` Service, `Gateway`/`TLSRoute` passthrough (`edge.<domain>:443`), `NetworkPolicy` ingress, and the default `openmsp-edge-worker` target URL from one Helm source of truth, while default-deny `NetworkPolicy`s block all non-Control-Plane pods from reaching Temporal `:7233` or Neo4j `:7687`.
