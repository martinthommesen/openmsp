# ADR 0010: Domain-Separated Temporal PayloadCodec, Zero-Trust SPIFFE Edge Daemon, DNS-Pinned MCP Bridge & Hybrid `pgvector` RRF RAG

- **Status:** Accepted (Milestone 3 Closed-Loop Execution & Edge Plane — v0.4)
- **Date:** 2026-12-21

## Context

Transitioning OpenMSP from control-plane contract verification (Milestone 2) to live closed-loop orchestration across Temporal, multi-tenant AI/RAG, and customer-VPC Edge Workers surfaces eight security and distributed-systems challenges:

1. **Temporal Non-RLS Shared Storage & Worker Decryption-Oracle Risk**: Temporal Server persists workflow, activity, and signal payloads inside a shared database (`openmsp-pg-platform`) without PostgreSQL Row-Level Security. Giving `openmsp-worker-ts` pods direct all-tenant OpenBao Transit credentials (`transit/decrypt/tenant-kek-*`) would allow a compromised connector pod to decrypt arbitrary tenant envelopes, `audit_ledger` records, or `subject_dek` ciphertexts.
2. **Dual-Write Lost Workflows & Brittle Raw Temporal `TaskToken`s**: Dispatching Temporal workflows or 4-eyes quorum resumes as best-effort RPC side effects risks orphaned tickets/approvals on transient Temporal outages, while raw Temporal Activity `TaskToken`s break across payload-modified approvals and multi-day human quorum waits.
3. **Temporal V8 Isolate Determinism vs. Effect-TS Runtime**: Temporal's TypeScript workflow sandbox prohibits non-deterministic Node I/O, timers, and sockets inside workflow bundles, while `effect` provides typed fibers, scoped resource management (`SecretVault`), and `@effect/ai` structured synthesis in standard Node execution.
4. **Zero-Secret Customer-VPC Capability Verification**: Untrusted customer-VPC Edge Workers connect exclusively to `:8444` (`EdgeGatewayService`) over outbound SPIFFE X.509 mTLS 1.3 and must never hold the Control Plane's symmetric HMAC capability signing secret — yet must still verify locally that every mutating tool input matches an authentic Control-Plane authorization before touching customer infrastructure.
5. **DNS-Rebinding TOCTOU & Multi-Tenant MCP `stdio` RCE**: Pre-flight DNS validation followed by unpinned `fetch(url)` allows short-TTL DNS-rebinding or HTTP `302` redirects to reach cloud IMDS (`169.254.169.254`) or internal networks, while allowing tenant `ConnectorBinding` JSON to specify arbitrary `stdio` MCP commands on `CONTROL_PLANE` pods would create an immediate multi-tenant RCE vector.
6. **Sovereign `LlmRoutingPolicy` Enforcement & `pgvector` HNSW-Under-RLS Starvation**: Tenants declare allowed LLM providers, residency regions, and mandatory PII scrubbing (`LlmRoutingPolicy`), while shared multi-tenant `pgvector` HNSW indexes under PostgreSQL `FORCE ROW LEVEL SECURITY` can return zero rows for smaller tenants when post-index RLS filtering discards the initial `ef_search` candidates.
7. **Multi-Pod SLA Business-Calendar Drift & TMF `/hub` Outbound Signing**: Multi-replica Control Plane pods must advance `work_item_sla_timers` across tenant timezones, business hours, holidays, and `pending_customer`/`held` clock pauses without duplicate `75%`/`90%`/`breach` escalations, and deliver HMAC-signed TMF CloudEvents 1.0 webhooks with dead-letter replay.

## Decision

1. **Transactional WAL/JetStream Temporal Dispatcher + Deterministic Workflow Signals (`M3-Q2`)**:
   - Atomically persist `'start_workflow'` (`IngestAlarm`, `CreateWorkItem` for `service_order`) and `'signal_workflow'` (`DecideApprovalRequest`, `CompleteEdgeTask`, `CancelAgentExecution`) events into `wal_relay_events` inside the PostgreSQL transaction, relayed at-least-once via NATS JetStream with deterministic `WorkflowID`s (`SignalWithStartWorkflow` / `SignalWorkflow`), paired with an immediate inline fast-path kick for sub-10ms happy-path latency.
   - Use deterministic Temporal Workflow Signals (`openmsp.approval.decided`, `openmsp.edge.completed`) rather than raw Activity `TaskToken`s for human quorum and Edge resumes.
2. **Per-Payload `AES-256-GCM` DEK Envelope `PayloadCodec` & SpiceDB-Gated Remote Codec Server (`M3-Q3`)**:
   - Encrypt every Temporal `Payload` (`encoding: binary/openmsp-encrypted-v1`) with a fresh 256-bit `AES-256-GCM` DEK whose 32-byte key is wrapped under `tenant-kek-<tenant_id>` using domain-separated AAD `temporal:payload:v1|<tenant_id>`.
   - `openmsp-worker-ts` never holds OpenBao tokens; it wraps/unwraps only 32-byte Temporal DEKs via an authenticated Control-Plane KMS endpoint bound strictly to `temporal:payload:v1|<tenant_id>` (mathematically unusable against `audit_ledger` or `subject_dek` ciphertexts).
   - `openmsp-control-plane` exposes an OIDC + SpiceDB-authorized (`read_audit_ledger_full`, requiring active `JIT_BREAK_GLASS` / Customer Lockbox on restricted tenants) Temporal Remote Codec Server (`/codec/encode`, `/codec/decode`) that fails closed immediately upon `ShredTenant` KEK deletion.
3. **Thin Deterministic TypeScript Workflows + 100% Effect-TS Activities (`M3-Q4`)**:
   - Keep Temporal V8 workflow bundles pure and thin (`incidentTriageWorkflow`, topological DAG `serviceOrderFulfillmentWorkflow` over `relies_on_item_codes` with child workflows & reverse-order Saga compensation, and `topologyDiscoveryRefreshWorkflow`) with `CancellationScope.nonCancellable` cleanup activities revoking pending approvals and `edge_tasks`, while running all ConnectRPC, `@effect/ai`, Blueprint, and connector logic inside Effect-TS Activities.
   - Each service order item has separate forward and compensation runs. Both use a durable control-plane journal. The parent waits for a wave to settle, then checks all started items on failure, including failed and cancelled children. An uncertain provider outcome holds the affected dependencies and requires operator reconciliation. See [service orders](../operations/service-orders.md).
4. **Minimal `@openmsp/edge-worker` Daemon + Dual HMAC/Ed25519 Capability Tokens (`M3-Q5`)**:
   - Ship a dedicated minimal `@openmsp/edge-worker` Effect-TS daemon (zero Temporal or AI dependencies) pinned by hot-reloaded X.509 SPIFFE SVID to `(tenant_id, edge_zone)` over HTTP/2 TLS 1.3 mTLS to `:8444`.
   - Dual-sign `action_capability_token` with Ed25519 so `@openmsp/edge-worker` verifies the Control Plane's pinned Ed25519 public key + RFC-8785 JCS SHA-256 locally in the customer VPC (holding zero signing secrets), leases `k8s-secret://`, `edge-secret://`, and `edge-openbao://` strictly in-VPC, and renews the lease before execution. A concurrent heartbeat monitor interrupts the tool on cancellation or lease loss.
5. **DNS-Pinned SSRF HTTP Transport, Live Day-1 Connectors & External MCP Bridge (`M3-Q6`)**:
   - Bind outbound HTTP/HTTPS sockets directly to the pre-validated IP address (preserving TLS SNI and re-validating every redirect hop) in `@openmsp/connector-sdk` and Go webhook/embedding clients, upgrading all 8 Day-1 connectors (`Prometheus/Alertmanager`, `Grafana/OTel`, `Datadog`, `CloudEvents`, `ArgoCD`, `GitHub`, `GitLab`, `OpenTofu`) to real API execution with live revision/SHA precondition checks.
   - Add an External MCP JSON-RPC 2.0 Client Bridge supporting Streamable-HTTP on both planes and operator-allowlisted `stdio` binaries (with scrubbed environment variables) strictly on `EDGE_MTLS` — never executing arbitrary command strings from tenant RPC payloads.
6. **`@effect/ai` `LlmRoutingPolicy` Enforcement & `pgvector` (`relaxed_order`) Hybrid RRF RAG (`M3-Q7`)**:
   - Wire `@effect/ai` (`@effect/ai-openai` structured outputs for `vLLM`, `Ollama`, and OpenAI-compatible endpoints) enforcing per-tenant `LlmRoutingPolicy` (`allowed_providers`, `residency_region`, pre-egress PII tokenization, and fail-closed `OBSERVE_ONLY` downgrade when no permitted provider is available).
   - Use `BAAI/bge-m3` for 1024-dimensional embeddings. Remove subject placeholders, recognized email addresses and credential patterns from titles, article text and search terms before sending them to the configured endpoint. Free text still requires human review. PostgreSQL combines vector and full-text ranks using reciprocal rank fusion with `k=60`. A score ranks results and has no probabilistic interpretation.
7. **Multi-Pod-Safe Business-Calendar SLA Engine & OpenBao-Signed TMF `/hub` Webhooks (`M3-Q8`)**:
   - Advance `work_item_sla_timers` under the same parent ticket lock used for lifecycle changes. Scan running and paused tickets separately by ticket ID with `FOR UPDATE SKIP LOCKED`. Persist threshold flags, audit, timeline, relay events and pending delivery in one transaction. A tick crossing multiple thresholds delivers the highest one for each metric and marks earlier thresholds as passed.
   - Deliver `X-OpenMSP-Signature-256` CloudEvents 1.0 webhooks signed with OpenBao KV v2 secrets (`exponential backoff -> dead_letter` + `ReplayDeadLetterDeliveries`).

## Consequences

- Temporal history in `openmsp-pg-platform` is cryptographically isolated per tenant and instantly shredded on `ShredTenant` without granting `worker-ts` cross-tenant decryption power.
- Customer-VPC `@openmsp/edge-worker` daemons operate outbound-only with zero shared signing secrets, local secret residency, and live fiber cancellation.
- Multi-tenant `pgvector` HNSW search never starves small tenants under RLS, sovereign tenants never leak PII or egress to unapproved LLM providers, and every Day-1 and MCP tool call is protected against DNS-rebinding TOCTOU.

---

## Adversarial Hardening Addendum (`M3H-Q1` – `M3H-Q10`)

Following a 5-agent adversarial security, determinism, database, edge-worker, and Kubernetes/Helm audit of Milestone 3, the following refinements are enforced across all planes:

1. **Dedicated `:8443` Internal Worker mTLS & `system_temporal_worker` Machine Identity (`M3H-Q1`, `M3H-Q7`):**
   - `/internal/v1/*` worker endpoints (`temporal-dek/{wrap,unwrap}`, `openbao-secret/lease`, `edge/enqueue`, `capability/redeem`) are isolated onto a dedicated internal mTLS listener (`:8443`, verifying `spiffe://<domain>/ns/<ns>/sa/openmsp-worker-ts`) in `production-ha` and completely omitted from public `:8080`.
   - Human roles (`msp_operator`, `msp_lead`, client roles, `compliance_auditor`) are strictly forbidden on `/internal/v1/*`; human Temporal payload decryption flows exclusively through `/codec/{encode,decode}` gated by `read_audit_ledger_full` with 60-second deduplicated forensic `temporal.codec.decode` `AuditLedger` seals.
   - `/internal/v1/kms/openbao-secret/lease` requires `(tenant_id, connector_binding_id, agent_execution_id)`, resolves `cb.SecretRefUri` strictly from PostgreSQL (`cb.Enabled && cb.ExecutionPlane == "CONTROL_PLANE"`), and enforces SpiceDB `tenant_org#execute_as_tenant_agent` + `connector_binding#acquire_activity_lease`.
   - `TokenAuthority` supports live OIDC JWKS discovery and `kid`-keyed rotation caching (`OPENMSP_OIDC_JWKS_URL`) for `bundled-zitadel` alongside static `>= 2048`-bit RSA / Ed25519 PEM keys.

2. **Canonical Workflow-ID + `AsyncLocalStorage` `PayloadCodec`, Encrypted `Failure` Stack Traces & `kid` Ed25519 Key Ring (`M3H-Q2`, `M3H-Q8`):**
   - Deterministic Workflow IDs embed canonical `<tenant_uuid>` (`wf-<kind>-<tenant_uuid>-<entity_id>`), and `@openmsp/worker-ts` binds `SerializationContext` + an `ActivityInboundCallsInterceptor` `AsyncLocalStorage` tenant context (rejecting cross-tenant mismatches) with `DefaultFailureConverter({ encodeCommonAttributes: true })` so `Failure` messages and stack traces are encrypted under the Tenant KEK.
   - `OpenBaoTransitProvider.ShredTenantKEK` recursively destroys all OpenBao KV v2 `metadata/tenants/<tenant_uuid>/*` secrets alongside the Transit KEK.
   - `CapabilityAuthority` supports an independent `OPENMSP_CAPABILITY_ED25519_PRIVATE_KEY` and `kid`-indexed Ed25519 public-key ring on `@openmsp/edge-worker`, binding `connector_binding_id` and `<= 15m` TTL while failing closed if unpinned outside `k3d-dev`.

3. **Zero Bearer Tokens on WAL/NATS, Idempotent JTI Retries & At-Most-Once `lease_epoch` Edge Fencing (`M3H-Q3`, `M3H-Q9`):**
   - Approved `ActionCapabilityToken`s are never written to `wal_relay_events` or NATS JetStream; they are envelope-encrypted in `public.approval_requests.sealed_capability_token` inside a single atomic PostgreSQL transaction with `EmitWALRelayEventTx` and redeemed over authenticated internal worker RPC.
   - JTI consumption validates `agent_execution_id` *before* DB insertion and allows idempotent retries strictly for matching `(tenant_id, jti, agent_execution_id)`.
   - `public.edge_tasks` enforces monotonic `lease_epoch` fencing and `(tenant_id, idempotency_key)` deduplication; only `read_only` Edge tasks auto-re-lease on heartbeat timeout, whereas unheartbeated mutating tasks fail closed (`failed` / unknown outcome) for at-most-once mutation safety.

4. **Strict Connector Origin Pinning, `openmsp.discoverTopology` Edge Tasks, Fail-Closed `@effect/ai` & Wave Saga Rollback (`M3H-Q4`):**
   - Day-1 connectors lock outbound origins strictly to `ConnectorBinding.configPayloadJson`, block loopback / AWS EKS Pod Identity (`fd00:ec2::/32`) / SIIT / Teredo / ISATAP across both planes, strip non-allowlisted headers on cross-origin redirects, and route `EDGE_MTLS` topology discovery through `read_only` `openmsp.discoverTopology` Edge tasks.
   - `LlmRoutingPolicy` fails closed to `OBSERVE_ONLY` on `GetTenant` errors or empty `allowedProviders`; `read_only` tool proposals never auto-resolve incidents; and `serviceOrderFulfillmentWorkflow` uses `CancellationScope` + `Promise.allSettled` so all completed wave siblings are rolled back on partial failure.

5. **Index-Backed Hybrid RRF, Fail-Safe GDPR Vector `NULL`ing, Whole-Second Paginated SLA Clocks, Hardened `/hub` Webhooks & Pre-Bundled V8 Workflows (`M3H-Q5`, `M3H-Q6`, `M3H-Q10`):**
   - Filter both retrieval branches by tenant and audience before taking candidates. Use `SET LOCAL hnsw.iterative_scan = 'relaxed_order'` for vector queries. With no query, return recent articles ordered by update time and ID. `EraseSubjectPii` removes affected markers from the title and body and resets their vector in the same transaction as key shredding. Unavailable embeddings leave a null vector. See [knowledge upgrades and erasure](../operations/stateful-services.md#knowledge-upgrades-and-erasure).
   - SLA clocks derive `first_response` and `resolution` targets from `SlaPolicy.TargetRules`, and integrate whole-second intervals across overnight and merged windows. `/hub` webhooks block `msp_internal` events and private-IP SSRF across all profiles with `UNIQUE (tenant_id, subscription_id, jetstream_seq)`.
   - `Dockerfile.worker-ts` pre-bundles `workflow-bundle.js` at image build time, eliminating runtime Webpack compilations.
