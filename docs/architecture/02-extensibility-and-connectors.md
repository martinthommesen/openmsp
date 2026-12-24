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

1. **Complete Prompt-Injection Taint Enforcement**:
   - Whenever an agent context ingests untrusted external observables (raw logs, external alert strings, Git commit messages, requester free-text), `tainted_untrusted_input = true` pauses **all** LLM-synthesized mutating tool calls (including `low_risk_catalog`!) on `REQUIRE_HUMAN_APPROVAL`, ensuring prompt-injected `confidence: 0.99` scores can never unlock unattended mutations.
2. **Single-Use `jti` Action Capability Tokens & Three-Phase Verified Remediation**:
   - Approved actions mint a short-lived signed capability token carrying a unique `jti` (`UUID`), `approved_payload_jcs_sha256`, and `target_precondition_revision`. Acquiring an OpenBao lease or dispatching an Edge task atomically inserts `(tenant_id, jti)` into `consumed_capability_tokens`, preventing replay attacks.
   - The worker reserves a provider operation before submission. It polls for independent convergence evidence such as Argo CD reporting `Synced` at the requested revision and `Healthy`, or Kubernetes confirming rollout and replacement readiness. A lost response can require [operator reconciliation](../operations/stateful-services.md#incident-completion-and-manual-checks).
   - Verified remediation uses a worker-authenticated `TransitionWorkItem` command with an `IncidentRemediation` message. The control plane locks the incident and execution, then reads all active linked alarms. The transition, alarm clears, timer and page changes, terminal trace and command receipt share a transaction. Alarm ingestion takes the same incident lock before linking an alarm. The worker never clears an alarm solely because its ID appeared in a signal.
   - A submitted pull or merge request leaves the incident and execution in `WAITING_CHANGE`. The submission workflow returns at this point. Merge and health require separate verification. Failed and uncertain provider outcomes leave alarms open.
3. **Server-Derived Connector Source Priority & Cross-Tenant Graph Fence**:
   - `EdgeGateway` and `TopologyService` ignore caller-asserted `source_priority` on untrusted edge streams, deriving maximum `source_priority` and allowed `sid_entity_layer`s from the server-side `connector_bindings` record, and merging per-source contributions transactionally so concurrent discoveries never drop a higher-priority source. Cross-tenant `object_tenant_id <> tenant_id` edges are restricted by SQL constraint strictly to the provider's `root_infra_tenant_id` (blocking sibling-tenant blast-radius DoS poisoning).

---

## 3. AEAD-Sealed `EdgeGateway` & Long-Running Task Heartbeating

1. **AEAD-Sealed `EdgeTaskEnvelope.sealed_task_token`**:
   - Because stock Temporal `task_token` bytes are unsigned within `openmsp-system`, Go `EdgeGateway` encrypts and authenticates `(spiffe_tenant_id, spiffe_edge_zone, raw_temporal_task_token)` using AES-256-GCM before handing tokens to Edge Workers—making cross-tenant task completion/hijacking cryptographically impossible.
2. **Single-Task Streaming Poll + `HeartbeatEdgeTask` + Cancellation Propagation**:
   - `EdgeGatewayService.HeartbeatEdgeTask` relays heartbeats to Temporal `RecordActivityTaskHeartbeat` and returns `cancel_requested = true` whenever an operator cancels an execution, while `state_mutation` and `destructive` MCP tools enforce `MaximumAttempts = 1` + target precondition checks to prevent non-idempotent double-applies across WAN blips.
3. **Single-Source `edgeGateway.{enabled,port}` & Kubernetes `Gateway API` Exposure**:
   - `controlPlane.edgeGateway.enabled` and `controlPlane.edgeGateway.port` drive `OPENMSP_EDGE_ENABLED`, `OPENMSP_EDGE_ADDR`, the `openmsp-edge-gateway` Service, `Gateway`/`TLSRoute` passthrough (`edge.<domain>:443`), `NetworkPolicy` ingress, and the default `openmsp-edge-worker` target URL from one Helm source of truth, while default-deny `NetworkPolicy`s block all non-Control-Plane pods from reaching Temporal `:7233` or Neo4j `:7687`.
