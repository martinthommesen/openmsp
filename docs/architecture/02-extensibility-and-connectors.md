# Extensibility, CEL Blueprints, MCP Connectors & Zero-Trust Edge Gateway

OpenMSP replaces ServiceNow's database-stored JavaScript (`Business Rules`), heavyweight Java `MID Servers`, and proprietary `IntegrationHub` spokes with **Key-Bound `effect/Schema` + CEL Blueprints**, a **Taint-Aware Effect-TS + MCP Connector SDK**, and a **Zero-Trust Go mTLS `EdgeGateway`**.

---

## 1. Versioned Blueprints, CEL Expressions & Key-Bound Layer-2 Overrides

1. **Declarative Schema + CEL Logic (Zero Arbitrary DB JS)**:
   - Every Blueprint combines a canonical JSON Schema Draft 2020-12 payload (compiled from `effect/Schema`) with side-effect-free, CPU/step-bounded **Common Expression Language (CEL)** expressions (`cel_ui_rules`, `cel_transition_guards`, `cel_routing_expressions`, `cel_priority_calculator`) evaluated identically in Go (`cel-go`) and TypeScript.
2. **Upgrade-Safe 2-Layer Inheritance (`Provider Template -> Key-Bound Tenant Override`)**:
   - `tenant_blueprint_overrides` binds to `(provider_id, blueprint_key)` + `compatible_major_version` rather than a single immutable version row UUID.
   - When an MSP publishes `k8s-namespace-request@v4` (minor/compatible upgrade), all 200 client overrides automatically apply after passing a deterministic **structural subtyping validator** (verifying that tenant patches only narrow optional enums, tighten autonomy caps, or supply defaults—never weakening required fields expected by the Effect-TS Temporal workflow, and never permitting `client_admin`s to override `fulfillment_workflow_name`!).
   - In-flight `work_items` and `service_order_items` pin the exact immutable `(blueprint_id, override_version)` snapshot at creation time so active Temporal workflows remain 100% deterministic across mid-flight catalog updates.

---

## 2. Hardened Effect-TS + MCP Connector SDK

1. **Direct Chunked Streaming Past Temporal's 2 MB Limit**:
   - `DiscoveryCapability.discover` and `@effect/ai` agent traces **never** return bulk resource arrays or raw Loki/PromQL blobs inside Temporal Activity outputs. Workers stream chunked `GraphAssertionBatch`es and `AgentTraceFrame`s directly to Go ConnectRPC ingestion endpoints (`TopologyService.IngestAssertions` / `EdgeGatewayService.StreamEdgeAssertions`), returning only compact `{ batch_count, latest_sync_seq, checksum }` receipts to Temporal.
2. **Authoritative Server-Side Target Pre-Flight & Prompt-Injection Taint Tracking**:
   - The Go Control Plane never trusts caller-supplied `mutation_class`, `target_sid_uris`, or LLM-generated `agent_confidence`.
   - Each registered MCP tool declares a server-verified **Pre-Flight Target & Diff Resolver** (resolving indirect GitOps targets such as ArgoCD App-of-Apps children, repo->service Neo4j mappings, or OpenTofu plan targets—failing closed to `REQUIRE_HUMAN_APPROVAL` on unresolved/wildcard targets).
   - Whenever an agent investigation ingests untrusted external text (raw log lines, external alert strings, third-party PR descriptions/commit messages), the execution context is marked **`tainted_untrusted_input = true`**, capping unattended execution so prompt-injected `confidence: 0.99` outputs cannot unlock unattended production state mutations.
3. **Cryptographic Execution Capability Tokens & Idempotency**:
   - When OPA returns `ALLOW_AUTO` or a human satisfies an `ALL`-impacted-prod-CFS four-eyes quorum (`approver != requester`), the Go Control Plane mints a short-lived signed **Action Capability Token** binding `(tenant_id, execution_id, idempotency_key, mcp_tool_name, sha256(approved_input), target_precondition_hash, exp)` required to acquire the OpenBao lease and execute the MCP tool.
   - If an operator chooses **Modify & Approve**, the modified tool input re-runs full Neo4j blast-radius + OPA validation before minting the capability token.
4. **SSRF-Guarded Cloud Egress**:
   - `cloud_shared` connectors execute all outbound HTTP/gRPC calls through a custom Go/Effect DNS-pinning egress dialer that blocks RFC1918, loopback, link-local (`169.254.169.254` cloud IMDS), and Kubernetes internal `.cluster.local` CIDR ranges.

---

## 3. Zero-Trust Go mTLS `EdgeGateway` (Client-Hosted VPC Threat Model)

Because Edge Workers run inside **client-controlled VPCs** where a compromised client host could extract the worker's mTLS certificate, OpenMSP **never exposes Temporal Frontend (`:7233`) to Edge Workers**:

```mermaid
flowchart LR
    subgraph ClientVPC["Untrusted Client VPC / Kubernetes Cluster"]
        LocalVault["Client Local Secret / Vault\n(edge-secret://* Never Leaves VPC)"]
        Edge["OpenMSP Edge Worker\n(SPIFFE X.509 Cert: tenant.<id>.zone.<z>)"]
        Targets["Private ArgoCD / Prometheus / GitLab / K8s"]
        Edge --> LocalVault
        Edge --> Targets
    end

    subgraph ControlPlane["OpenMSP Control Plane Cluster"]
        EdgeGW["Go mTLS EdgeGateway\n(Strict SAN -> Single Queue Proxy)"]
        Temporal["Internal-Only Temporal Frontend\n(ClusterIP :7233 + OpenBao PayloadCodec)"]
        PG[("CloudNativePG: pg-core")]
    end

    Edge ==>|"Outbound mTLS 1.3 Only\nPollEdgeTasks / CompleteEdgeTask / StreamAssertions"| EdgeGW
    EdgeGW -->|"Scoped TaskQueue Poll/Respond Only"| Temporal
    EdgeGW --> PG
```

- **Strict Method & Queue Containment**: `EdgeGateway` extracts `(tenant_id, edge_zone)` from the OpenBao-PKI X.509 SPIFFE URI SAN and permits **only** polling/responding on `tenant.<tenant_id>.edge.<edge_zone>` and streaming assertions for `tenant_id`—making cross-tenant queue snooping or forged `SignalWorkflowExecution` calls structurally impossible.
- **Partition Stale-Action Protection**: Every mutating Edge task carries a tight `ScheduleToStartTimeout` (default `120s`) plus a `target_precondition_revision` (e.g., expected ArgoCD sync SHA / K8s `resourceVersion`), aborting stale rollbacks cleanly if the client VPC reconnects after a long WAN partition.

---

## 4. Multi-Connector SID Entity Resolution & Outage Staleness

1. **Canonical `graph_entity_aliases` Correlation**: Maps heterogeneous connector identifiers (`arn:aws:...`, `k8s://cluster/ns/deploy/api`, `git://repo/path`, `prom://job/instance`) onto one canonical `sid_uri`.
2. **Per-Connector Source Authority & Independent TTLs**: Active assertions are tracked per `(sid_uri, source_connector)` with deterministic attribute precedence (`OpenTofu/IaC [100] > ArgoCD/GitOps [80] > Cloud/K8s API [70] > Observability Inference [40]`), preventing an expiring 5-minute OTel trace assertion from retiring an OpenTofu-managed database.
3. **Stale-Inclusive Outage Safety**: When a prolonged client VPC outage causes runtime connector TTLs to expire, nodes transition to `is_stale = true` while remaining `active = true` until explicitly retired—ensuring down clusters remain visible in blast-radius queries and causing OPA to treat stale production topologies conservatively.
