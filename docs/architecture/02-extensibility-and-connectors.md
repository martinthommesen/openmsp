# Extensibility, Typed CEL Blueprints, Taint-Hardened Connectors & AEAD EdgeGateway (v1.0.1)

---

## 1. Typed CEL Blueprints & Upgrade-Safe Layer-2 Overrides

1. **Canonical Typed CEL Rule Slots & Immutable Revisions**:
   - Every Blueprint embeds typed `BlueprintCelRules` (`ui_visibility_expr`, `transition_guard_expr`, `team_routing_expr`, `priority_calc_expr`) alongside JSON Schema Draft 2020-12 compiled from `effect/Schema` (with strict logical conjunction for `$ref` + sibling keywords).
   - `(provider_id, owner_tenant_id, key, major_version, minor_version)` revisions remain immutable with a serialized `is_latest_in_major` head pointer; existing tickets and orders pin `(blueprint_id, major_version, minor_version)` and `tenant_override_version` so newer minor releases never retroactively alter validation rules on in-flight work.
2. **Strict Layer-1 vs. Layer-2 Authority**:
   - Only MSP / Provider roles (`platform_admin` / `triage_operator`) may author Layer-1 `blueprints` (which bind `fulfillment_workflow_name` and `max_autonomy_tier`).
   - `client_admin`s are strictly limited by both SpiceDB and PostgreSQL RLS to Layer-2 `tenant_blueprint_overrides` keyed by `(tenant_id, blueprint_key, compatible_major_version)`—narrowing enums, adding CEL guards, or lowering `autonomy_cap` without ever injecting custom Temporal workflow names.

---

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
   - Verified remediation uses a worker-authenticated `TransitionWorkItem` command with an `IncidentRemediation` message. The control plane locks the incident and execution, then reads all active linked alarms. The transition, alarm clears, timer and page changes, terminal trace and command receipt share a transaction. Alarm ingestion takes the same incident lock before linking an alarm. The worker never clears an alarm solely because its ID appeared in a signal.
   - A submitted pull or merge request leaves the incident and execution in `WAITING_CHANGE`. The submission workflow returns at this point. Merge and health require separate verification. Failed and uncertain provider outcomes leave alarms open.
3. **Server-Derived Connector Source Priority & Cross-Tenant Graph Fence**:
   - `EdgeGateway` and `TopologyService` ignore caller-asserted `source_priority` on untrusted edge streams, deriving maximum `source_priority` and allowed `sid_entity_layer`s from the server-side `connector_bindings` record, and merging per-source contributions transactionally so concurrent discoveries never drop a higher-priority source. Cross-tenant `object_tenant_id <> tenant_id` edges are restricted by SQL constraint strictly to the provider's `root_infra_tenant_id` (blocking sibling-tenant blast-radius DoS poisoning).

---

## 3. AEAD-Sealed `EdgeGateway` & Long-Running Task Heartbeating

1. **Leased edge tasks**
   - The gateway seals each task identifier with the tenant, edge zone and lease epoch. The worker presents `EdgeTaskEnvelope.aead_sealed_task_token` on heartbeat and completion. The gateway verifies that the current lease belongs to the authenticated tenant and zone.
2. **Heartbeats and cancellation**
   - `HeartbeatEdgeTask` extends the lease in the gateway's task store. A cancellation signals the worker to stop. The gateway reports task completion to the workflow. If a mutating attempt loses its lease, inspect the provider before issuing another change.
3. **Single-Source `edgeGateway.{enabled,port}` & Kubernetes `Gateway API` Exposure**:
   - `controlPlane.edgeGateway.enabled` and `controlPlane.edgeGateway.port` drive `OPENMSP_EDGE_ENABLED`, `OPENMSP_EDGE_ADDR`, the `openmsp-edge-gateway` Service, `Gateway`/`TLSRoute` passthrough (`edge.<domain>:443`), `NetworkPolicy` ingress, and the default `openmsp-edge-worker` target URL from one Helm source of truth, while default-deny `NetworkPolicy`s block all non-Control-Plane pods from reaching Temporal `:7233` or Neo4j `:7687`.
