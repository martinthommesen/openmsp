# TM Forum Open Digital Architecture (ODA) & SID Mapping

OpenMSP adopts **TM Forum Open Digital Architecture (ODA)** and the **Information Framework (SID)** as its core domain ontology while keeping internal execution ultra-fast through typed **Protobuf / ConnectRPC** and exposing standards-compliant **TMF Open API v5** adapters and **ODA Canvas Component** manifests at the boundary.

---

## 1. Why Hybrid ODA/SID + ConnectRPC?

Pure legacy TMF implementations often use deeply nested polymorphic TMF JSON (`@type`, `@baseType`, `@schemaLocation`, untyped `characteristic` arrays) as their raw internal storage and UI wire format—resulting in brittle code and sluggish multi-second browser loads.

OpenMSP separates **Ontology**, **Internal Wire Speed**, and **External Interoperability**:
1. **Ontology (SID-Aligned)**: Postgres and Neo4j model first-class SID concepts (`Party`, `Agreement`, `CustomerFacingService`, `ResourceFacingService`, `Resource`, `Alarm`, `TroubleTicket`, `ServiceProblem`, `ChangeRequest`, `ServiceSpecification`, `ServiceOrder`).
2. **Internal Wire & Local-First Sync**: Go Control Plane, Effect-TS Temporal workers, and `TanStack DB` communicate over compact, strongly-typed **ConnectRPC / Protobuf** with `effect/Schema`-validated Blueprint extensions.
3. **External B2B / OSS / BSS Boundary**: A stateless Go **TMF Open API v5 Facade** translates incoming/outgoing TMF REST requests and TMF Event Hub subscriptions (`Hub` / CloudEvents 1.0) directly into internal ConnectRPC service calls—preserving identical SpiceDB, Postgres RLS, and OPA guarantees.

---

## 2. SID Graph Ontology (`Party -> CFS -> RFS -> Resource`)

In multi-tenant MSP and enterprise operations, separating *what a client consumes* from *how the provider delivers it* solves multi-tenant impact analysis cleanly:

```mermaid
flowchart LR
    Provider["(:Party:ProviderOrg)\nMSP / Enterprise IT"]
    Client["(:Party:TenantOrg)\nClient Organization"]
    SLA["(:Agreement:SLA)\nTMF651 Gold 99.95%"]
    CFS["(:CustomerFacingService)\nTMF638 Checkout API / Managed K8s"]
    RFS["(:ResourceFacingService)\nTMF638 EU-North Ingress & DB Cluster"]
    Res1["(:Resource:KubernetesWorkload)\nTMF639 payments-deployment"]
    Res2["(:Resource:CloudDatabase)\nTMF639 pg-eu-north-01"]
    Chg["(:ChangeEvent)\nTMF655 ArgoCD Sync #a81f2c"]
    Alm["(:Alarm)\nTMF642 HighErrorRate 5xx"]

    Provider -->|":MANAGES"| Client
    Client -->|":SUBSCRIBES_TO"| CFS
    CFS -->|":GOVERNED_BY"| SLA
    CFS -->|":REALIZED_BY"| RFS
    RFS -->|":DEPENDS_ON"| Res1
    RFS -->|":DEPENDS_ON"| Res2
    Chg -->|":MODIFIED"| Res1
    Alm -->|":RAISED_ON"| Res1
```

### Multi-Tenant Isolation Rules in the SID Graph
- **Dedicated Tenant Nodes**: Client-owned `:CustomerFacingService`, `:ResourceFacingService`, `:Resource`, `:Identity`, `:Alarm`, and `:ChangeEvent` nodes carry an immutable `tenant_id` property.
- **Shared Provider Infrastructure (MSP Shared Services)**: Shared MSP `:ResourceFacingService` or `:Resource` nodes live in the provider namespace (`tenant_id = provider_root_tenant_id`) and link to client `:CustomerFacingService` nodes via explicit cross-boundary `:REALIZED_BY` relationships visible **only** to authorized MSP operators (enforced by SpiceDB + the Go `CypherGuard`). Client portal queries are strictly bounded to `{tenant_id: $client_tenant_id}` and can see their `:CustomerFacingService` health/SLA status without ever seeing underlying shared MSP infrastructure or sibling clients.

---

## 3. TMF Open API v5 Boundary Mapping

| ODA Functional Block | TMF Open API | Internal OpenMSP Primitive | Storage & Execution Backing |
| :--- | :--- | :--- | :--- |
| **Party Management** | **TMF632** Party Management v5<br>**TMF669** Party Role Management v5 | `Provider`, `Tenant`, `SubUnit`, `Actor`, `Team` | Postgres (`providers`, `tenants`), Zitadel Orgs/Users, SpiceDB Tuples, Neo4j `(:Party)` & `(:Identity)` |
| **Core Commerce / Catalog & SLA** | **TMF633** Service Catalog v5<br>**TMF641** Service Ordering v5<br>**TMF651** Agreement Management v5 | `Blueprint` (`kind=catalog_spec`), `WorkItem` (`kind=service_order`), `SlaPolicy` | Postgres (`blueprints`, `work_items`, `sla_policies`) + Temporal Fulfillment Workflows |
| **Production / Inventory** | **TMF638** Service Inventory v5<br>**TMF639** Resource Inventory v5<br>**TMF634** Resource Catalog v5 | `GraphAssertion`, `:CustomerFacingService`, `:ResourceFacingService`, `:Resource` | Postgres (`graph_assertions` + `outbox_events`) projected into Neo4j openCypher |
| **Production / Assurance** | **TMF642** Alarm Management v5<br>**TMF621** Trouble Ticket v5<br>**TMF656** Service Problem v5<br>**TMF655** Change Management v5 | `SignalAlarm`, `WorkItem` (`kind=trouble_ticket` \| `problem` \| `change`) | Postgres (`signals_alarms`, `work_items`) + Neo4j Change/Blast-Radius edges + Temporal SLA & Remediation Workflows |
| **Intelligence Management** | **TMF915** AI Management / Autonomous Operations | `AgentExecution`, `AutonomyPolicy` (Tiers 0–3), `KnowledgeEntry` | Temporal + Effect-TS (`@effect/ai` + MCP), OPA Rego Gate, Postgres `pgvector` |

### TMF Event Hub & CloudEvents 1.0
Every TMF resource lifecycle transition emits an outbox event exposed both as:
- Internal ConnectRPC `SyncService.StreamDeltas` events (for `TanStack DB`), and
- Standard TMF Event Hub webhook notifications (`TroubleTicketCreateEvent`, `TroubleTicketStateChangeEvent`, `AlarmCreateEvent`, `ServiceOrderStateChangeEvent`, `ServiceAttributeValueChangeEvent`) formatted with **CloudEvents 1.0** envelopes (`ce-specversion`, `ce-type`, `ce-source`, `ce-subject`, `ce-time`).

---

## 4. Mapping TMF Autonomous Operations Levels to OpenMSP Agent Tiers

TM Forum's Autonomous Networks / Operations maturity model (L0–L4/L5) maps directly onto OpenMSP's configurable **4-Tier Autonomy Dial** (governed per tenant, environment, and CFS criticality in OPA):

| OpenMSP Autonomy Tier | TMF Autonomous Level | Execution Behavior in OpenMSP |
| :--- | :--- | :--- |
| **Disabled (Manual)** | **L0–L1** Assisted | Deterministic routing and SLA timers only; zero LLM or automated remediation execution. |
| **Tier 0: Observe & Enrich** | **L2** Partial Autonomous | Temporal + Effect-TS agent auto-investigates: runs read-only MCP diagnostics, traverses Neo4j blast radius & recent `TMF655` GitOps changes, retrieves `pgvector` postmortems, and attaches an evidence-backed root-cause summary. |
| **Tier 1: Catalog Autopilot** | **L3** Conditional Autonomous | Agent automatically executes pre-approved, schema-locked catalog runbooks when OPA verifies low Neo4j blast radius and matching confidence thresholds. |
| **Tier 2: Supervised Remediation** | **L3.5** Human-Gated Closed Loop | When Neo4j blast radius touches production `CFS`, VIP `Party` nodes, or elevated risk scores, the Temporal workflow pauses on a durable **Approval Signal** and pushes a 1-click blast-radius diff card to authorized SpiceDB approvers. |
| **Tier 3: Autonomous Autopilot** | **L4+** High/Full Autonomous | Agents dynamically compose and execute multi-step end-to-end remediations across connected MCP systems (e.g., GitOps rollback PR + ArgoCD sync + canary health check), bounded strictly by explicit OPA `deny` guardrails and immutable SHA-256 hash-chained audit logging. |
