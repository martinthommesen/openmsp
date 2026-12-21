# Extensibility, Typed CEL Blueprints, Taint-Hardened Connectors & AEAD EdgeGateway (v0.3)

---

## 1. Typed CEL Blueprints & Upgrade-Safe Layer-2 Overrides

1. **Canonical Typed CEL Rule Slots**:
   - Every Blueprint embeds typed `BlueprintCelRules` (`ui_visibility_expr`, `transition_guard_expr`, `team_routing_expr`, `priority_calc_expr`) alongside JSON Schema Draft 2020-12 compiled from `effect/Schema`.
2. **Strict Layer-1 vs. Layer-2 Authority**:
   - Only MSP / Provider roles (`platform_admin` / `triage_operator`) may author Layer-1 `blueprints` (which bind `fulfillment_workflow_name` and `max_autonomy_tier`).
   - `client_admin`s are strictly limited by both SpiceDB and PostgreSQL RLS to Layer-2 `tenant_blueprint_overrides` keyed by `(tenant_id, blueprint_key, compatible_major_version)`—narrowing enums, adding CEL guards, or lowering `autonomy_cap` without ever injecting custom Temporal workflow names.

---

## 2. Taint-Hardened Effect-TS + MCP Connector SDK & Single-Use JTI Tokens

1. **Complete Prompt-Injection Taint Enforcement**:
   - Whenever an agent context ingests untrusted external observables (raw logs, external alert strings, Git commit messages, requester free-text), `tainted_untrusted_input = true` pauses **all** LLM-synthesized mutating tool calls (including `low_risk_catalog`!) on `REQUIRE_HUMAN_APPROVAL`, ensuring prompt-injected `confidence: 0.99` scores can never unlock unattended mutations.
2. **Single-Use `jti` Action Capability Tokens**:
   - Approved actions mint a short-lived signed capability token carrying a unique `jti` (`UUID`), `approved_payload_jcs_sha256`, and `target_precondition_revision`. Acquiring an OpenBao lease or dispatching an Edge task atomically inserts `(tenant_id, jti)` into `consumed_capability_tokens`, preventing replay attacks.
3. **Server-Derived Connector Source Priority & Cross-Tenant Graph Fence**:
   - `EdgeGateway` and `TopologyService` ignore caller-asserted `source_priority` on untrusted edge streams, deriving maximum `source_priority` and allowed `sid_entity_layer`s from the server-side `connector_bindings` record. Cross-tenant `object_tenant_id <> tenant_id` edges are restricted by SQL constraint strictly to the provider's `root_infra_tenant_id` (blocking sibling-tenant blast-radius DoS poisoning).

---

## 3. AEAD-Sealed `EdgeGateway` & Long-Running Task Heartbeating

1. **AEAD-Sealed `EdgeTaskEnvelope.sealed_task_token`**:
   - Because stock Temporal `task_token` bytes are unsigned within `openmsp-system`, Go `EdgeGateway` encrypts and authenticates `(spiffe_tenant_id, spiffe_edge_zone, raw_temporal_task_token)` using AES-256-GCM before handing tokens to Edge Workers—making cross-tenant task completion/hijacking cryptographically impossible.
2. **Single-Task Streaming Poll + `HeartbeatEdgeTask` + Cancellation Propagation**:
   - `EdgeGatewayService.HeartbeatEdgeTask` relays heartbeats to Temporal `RecordActivityTaskHeartbeat` and returns `cancel_requested = true` whenever an operator cancels an execution, while `state_mutation` and `destructive` MCP tools enforce `MaximumAttempts = 1` + target precondition checks to prevent non-idempotent double-applies across WAN blips.
3. **Kubernetes `Gateway API` `TLSRoute` Passthrough / L4 Exposure**:
   - In `production-ha`, raw SPIFFE mTLS 1.3 from remote client VPCs reaches `openmsp-edge-gateway` via `Gateway API` `TLSRoute` (`mode: Passthrough` on `edge.<domain>:443`) or dedicated L4 `LoadBalancer`, while default-deny `NetworkPolicy`s block all non-Control-Plane pods from reaching Temporal `:7233` or Neo4j `:7687`.
