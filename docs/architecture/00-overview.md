# OpenMSP: System Architecture Overview

> **First-Principles Thesis:** Legacy service management platforms (ServiceNow, BMC, legacy PSAs) put static web forms, database-stored imperative scripts, and stale manual CMDB tables at the center of operations. **OpenMSP** inverts this model: every operational signal or user intent is anchored to a **live, connector-fed Service & Resource Graph**, orchestrated by **durable Temporal workflows and policy-gated Tier 0–3 AI Agents**, authorized through **Zanzibar ReBAC + OPA**, and surfaced through **sub-50ms local-first interfaces**—while exposing standards-compliant **TM Forum Open Digital Architecture (ODA) / TMF Open API v5** boundaries.

---

## 1. Core Architectural Pillars

1. **Multi-Tenant-First Kernel (`Provider -> Client Org -> Sub-Unit`)**: Built from day zero for both Managed Service Providers (1 operator managing 1..N client organizations) and internal Enterprise IT (1 organization with business units/subsidiaries), without bolting on fragile "Domain Separation" later.
2. **Graph, Event & Agent-First Operations**: Tickets are a projection, not the center of the universe. Observability signals (`TMF642` Alarms), GitOps changes (`TMF655`), and user requests (`TMF641`) attach directly to a live **TMF SID topology graph** (`Party -> Agreement -> CFS -> RFS -> Resource`).
3. **Versioned Blueprints Instead of Database Scripts**: Strongly-typed core tables extended via validated `effect/Schema` / JSON Schema blueprints with 2-layer `Provider -> Tenant` inheritance, editable in the UI and synced via GitOps—eliminating ServiceNow's mutable database JavaScript (`Business Rules`).
4. **Best-of-Breed Distributed Cloud-Native Stack**:
   - **Go Control Plane**: High-throughput ConnectRPC/REST API, TMF Open API v5 edge facade, event ingestion, Postgres outbox projector, mandatory tenant-scoped Cypher query guard, and SpiceDB/OPA policy enforcement.
   - **PostgreSQL (`pgvector` + Row-Level Security)**: System of record for tenants, blueprints, unified work items, temporal graph assertions, transactional outbox (`sync_seq`), vector knowledge memory, and SHA-256 hash-chained audit ledger—plus shared backing persistence for Temporal, SpiceDB, and Zitadel.
   - **openCypher Graph Engine (Neo4j Community default, Memgraph-compatible)**: Deep multi-hop blast-radius, dependency, and root-cause change correlation traversals over Bolt.
   - **Temporal**: Industrial-grade durable execution for catalog fulfillment, SLA timers, Tier 0–3 AI agent loops, human-in-the-loop approval signals, and outbound-only mTLS Edge Workers.
   - **Effect-TS Polyglot Workers & MCP Connector SDK**: Type-safe `Effect<A, E, R>` Temporal activities, `effect/Schema` validation, `@effect/ai` model-agnostic LLM orchestration (cloud APIs + local vLLM/Ollama), and `@effect/opentelemetry` distributed tracing.
   - **Zitadel + SpiceDB + OPA + OpenBao**: Multi-org OIDC/SAML/Passkey/SCIM federation (Zitadel), Zanzibar fine-grained relationship authorization with `ZedToken` consistency and Caveats (SpiceDB), declarative blast-radius & Tier 0–3 agent governance (OPA/Rego), and MSP supply-chain secret isolation (OpenBao + Edge-Local VPC secrets).
   - **Full TanStack + Effect Frontend**: Local-first sub-50ms UX (`TanStack Start/Router`, `TanStack DB`, `TanStack Query`, `TanStack Table`, `TanStack Virtual`, `TanStack Form`) across the **Operator Command Console** and **White-Label Client Portal**, paired with the Go **`openmsp` CLI**.
5. **Kubernetes-Native & TMF ODA Canvas Packaging**: Standardized on Kubernetes primitives from local dev (`k3d` / `Kind`) to HA production (`Helm` + TMF ODA Canvas `Component` CRDs), enabling OpenMSP to dogfood its own GitOps and Observability connectors on day zero.

---

## 2. High-Level System Topology

```mermaid
flowchart TB
    subgraph Surfaces["User, Developer & B2B Surfaces"]
        OpUI["Operator Command Console\n(TanStack DB + Effect SPA)"]
        ClientUI["White-Label Client Portal\n(TanStack + Conversational Catalog)"]
        CLI["openmsp CLI & GitOps Sync\n(Go Binary)"]
        TMFClients["External OSS/BSS & B2B Partners\n(TMF Open API v5 + Event Hub)"]
    end

    subgraph ControlPlane["OpenMSP Go Control Plane (Kubernetes / ODA Component)"]
        ConnectAPI["ConnectRPC & gRPC Gateway\n(Delta Sync + Typed RPC)"]
        TMFFacade["TMF Open API v5 Facade\n(TMF621/632/633/638/639/641/642/651/655/656)"]
        Ingest["Signal & Webhook Ingestor\n(Prometheus, OTel, Datadog, GitOps)"]
        PolicyGate["Unified AuthZ & Blast-Radius Gate\n(SpiceDB ZedToken + Embedded OPA)"]
        OutboxProj["Outbox & Graph Projector\n(Postgres -> Neo4j + Sync Stream)"]
        CypherGuard["Tenant-Scoped Cypher Guard\n(Mandatory tenant_id Injection)"]
    end

    subgraph DataAndSecurity["Stateful & Security Plane"]
        PG[("PostgreSQL 17 + pgvector\nRLS Core, Outbox, Audit Chain\n+ Temporal/SpiceDB/Zitadel DBs")]
        Neo[("Neo4j (openCypher / Bolt)\nSID CFS -> RFS -> Resource Graph")]
        Temp["Temporal Server\nDurable Workflows, SLAs & Signals"]
        Spice["SpiceDB\nZanzibar ReBAC + Caveats"]
        Zit["Zitadel\nMulti-Org OIDC / SAML / Passkeys / SCIM"]
        Bao["OpenBao\nTenant-Namespaced Secret Leases"]
    end

    subgraph Workers["Effect-TS Polyglot Temporal Workers"]
        CloudWorker["Multi-Tenant Cloud Workers\n(Effect-TS + MCP Connector SDK)"]
        AgentWorker["Tier 0-3 AI Agent Workers\n(@effect/ai + BYO-LLM / vLLM)"]
    end

    subgraph ClientVPC["Private Client VPC / On-Prem"]
        EdgeWorker["Outbound-Only mTLS Edge Worker\n(Temporal Task Queue + Local VPC Secrets)"]
    end

    OpUI <-->|"ConnectRPC + StreamDeltas"| ConnectAPI
    ClientUI <-->|"ConnectRPC"| ConnectAPI
    CLI <-->|"ConnectRPC / gRPC"| ConnectAPI
    TMFClients <-->|"REST JSON + CloudEvents"| TMFFacade

    TMFFacade --> PolicyGate
    ConnectAPI --> PolicyGate
    Ingest --> PG

    PolicyGate --> Spice
    PolicyGate --> Zit
    PolicyGate --> PG
    PolicyGate --> CypherGuard
    CypherGuard --> Neo

    PG --> OutboxProj
    OutboxProj --> CypherGuard
    OutboxProj --> ConnectAPI
    OutboxProj --> Temp

    Temp <--> CloudWorker
    Temp <--> AgentWorker
    EdgeWorker -->|"Outbound mTLS Poll Only"| Temp

    CloudWorker --> Bao
    AgentWorker --> ConnectAPI
```

---

## 3. Closed-Loop Autonomous Operations Flow (Day-1 GitOps + Observability Loop)

OpenMSP v1 focuses its Day-1 connectors on **Observability (`TMF642`)** and **GitOps / CI/CD / IaC (`TMF655` + `TMF638/639`)** to deliver an immediate closed-loop remediation workflow:

```mermaid
sequenceDiagram
    autonumber
    participant Argo as ArgoCD / GitHub / OpenTofu
    participant Alert as Prometheus / OTel / Datadog
    participant Go as Go Control Plane
    participant PG as Postgres (RLS + Outbox)
    participant Neo as Neo4j (SID Graph)
    participant Temp as Temporal + Effect-TS Agent
    participant OPA as OPA + SpiceDB Gate
    participant Op as Operator Console (TanStack DB)

    Argo->>Go: Emit Deployment / IaC State & Sync Webhook
    Go->>PG: Append graph_assertions + TMF655 Change + outbox_events
    Go->>Neo: Project (:CustomerFacingService)->(:ResourceFacingService)->(:Resource)<-[:MODIFIED]-(:ChangeEvent)

    Alert->>Go: Fire Alert Webhook / OTel Signal
    Go->>PG: Normalize TMF642 Alarm -> Create/Correlate TMF621 TroubleTicket
    Go-->>Op: Stream delta (sync_seq) -> Sub-50ms UI update in TanStack DB
    Go->>Temp: Start IncidentTriageWorkflow(tenant_id, work_item_id, alarm_id)

    Temp->>Go: Tier 0 MCP Tool: QueryBlastRadiusAndRecentChanges(resource_id, window=2h)
    Go->>Neo: Tenant-Guarded Cypher traversal (CFS impact + upstream MODIFIED edges)
    Neo-->>Temp: Affected CFS (SLA Gold), 2 VIP Parties, suspect ArgoCD commit 11m ago

    Temp->>Go: Propose GitOps Rollback PR / ArgoCD Sync Action
    Go->>OPA: Evaluate (agent, action="gitops.rollback", blast_radius, tenant_tier_policy)
    alt Tier 1 or Tier 3 Allowed (and no explicit OPA deny)
        OPA-->>Temp: Decision = AUTO_EXECUTE
        Temp->>Argo: Execute MCP Rollback Tool (short-lived OpenBao lease)
    else Tier 2 Supervised (Prod CFS / Elevated Blast Radius)
        OPA-->>Temp: Decision = REQUIRE_APPROVAL (approver_relation="cfs#approver")
        Temp-->>Op: Emit ApprovalRequired delta -> 1-click blast-radius diff card
        Op->>Temp: Operator approves (SpiceDB verified) -> Temporal Signal
        Temp->>Argo: Execute MCP Rollback Tool
    end
    Temp->>PG: Record SHA-256 hash-chained audit entry + pgvector postmortem draft
```

---

## 4. Repository Blueprint Structure

Once contracts are locked, the monorepo follows clear domain and runtime boundaries:

```text
openmsp/
├── buf.yaml                         # Buf workspace configuration
├── buf.gen.yaml                     # Go (connect-go), TypeScript (Effect), and OpenAPI v3 codegen
├── docs/
│   ├── architecture/                # System blueprint, TMF ODA mapping, connectors, UI sync
│   └── adr/                         # Architecture Decision Records (0001 - 0006)
├── proto/openmsp/v1/                # Canonical Protobuf / ConnectRPC service & message contracts
├── schemas/
│   ├── postgres/                    # PostgreSQL 17 + pgvector DDL, RLS policies, Outbox, Audit Chain
│   ├── neo4j/                       # openCypher SID constraints, indexes, and tenant-guarded queries
│   └── spicedb/                     # SpiceDB Zanzibar (.zed) schema and JIT caveats
├── policies/
│   └── opa/                         # OPA Rego v1 policies & tests for Tier 0-3 agent governance
├── deploy/
│   ├── k3d/                         # Local Kubernetes dev cluster spec (openmsp dev up)
│   ├── oda-canvas/                  # TM Forum ODA Canvas Component CRD manifests
│   └── helm/openmsp/                # Kubernetes Helm chart for local k3d and HA production
├── cmd/                             # (Next phase) Go binaries: control-plane, projector, openmsp CLI
├── internal/                        # (Next phase) Go domain packages, Cypher guard, TMF v5 facade
├── packages/                        # (Next phase) Shared Effect-TS schemas, Connector SDK, RPC client
├── workers/                         # (Next phase) Effect-TS Temporal AI agent, cloud & edge workers
└── apps/                            # (Next phase) TanStack + Effect Operator Console & Client Portal
```
