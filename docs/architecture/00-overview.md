# OpenMSP: System Architecture Overview (Hardened v0.2)

> **First-Principles Thesis:** Legacy service management platforms (ServiceNow, BMC, legacy PSAs) put static web forms, database-stored imperative scripts, and stale manual CMDB tables at the center of operations. **OpenMSP** inverts this model: every operational signal or user intent is anchored to a **live, connector-fed Service & Resource Graph**, orchestrated by **durable Temporal workflows and taint-aware, policy-gated Tier 0–3 AI Agents**, authorized through **Zanzibar ReBAC + OPA**, and surfaced through **sub-50ms local-first interfaces**—while exposing CTK-grade **TM Forum Open Digital Architecture (ODA) / TMF Open API v5** boundaries.

---

## 1. Core Architectural Pillars

1. **Multi-Tenant-First Kernel (`Provider -> Client Org -> Sub-Unit`)**: Built from day zero for both Managed Service Providers (1 operator managing 1..N client organizations) and internal Enterprise IT (1 organization with business units/subsidiaries). Every tenant-scoped table enforces `FORCE ROW LEVEL SECURITY` under a dedicated `openmsp_app` (`NOSUPERUSER NOBYPASSRLS`) role with composite `(tenant_id, id)` foreign-key fences and requester-aware intra-tenant isolation.
2. **Graph, Event & Agent-First Operations**: Tickets are a projection, not the center of the universe. Observability signals (`TMF642` Alarms), GitOps changes (`TMF655`), and multi-item service orders (`TMF641`) attach directly to a live **TMF SID topology graph** (`Party -> Agreement -> CFS -> RFS -> Resource`) with canonical `graph_entity_aliases` reconciliation, ranked source precedence (`IaC > GitOps > Runtime`), and stale-inclusive outage blast-radius safety.
3. **Versioned Blueprints + Safe CEL Expressions**: Strongly-typed core tables extended via validated `effect/Schema` / JSON Schema blueprints and deterministic **Common Expression Language (CEL)** transition/UI/routing expressions, using key-bound (`blueprint_key` + semver subtype check) 2-layer `Provider -> Tenant` inheritance—eliminating ServiceNow's mutable database JavaScript (`Business Rules`).
4. **Hardened Cloud-Native Stack**:
   - **Go Control Plane & mTLS `EdgeGateway`**: ConnectRPC/gRPC API, CTK-grade TMF Open API v5 facade + stateful `/hub` webhook engine, MVCC `xid8`-ordered outbox projector, mandatory `CypherGuard` (with privileged anonymized cross-tenant blast-radius rollups for shared MSP infra), embedded OPA + server-side taint/target pre-flight evaluator, and an isolated **Go mTLS `EdgeGateway`** so private-VPC Edge Workers never touch Temporal `:7233` directly.
   - **CloudNativePG (`PostgreSQL 17 + pgvector`) + PgBouncer**: Split failure domains in `production-ha` (`pg-core` for RLS domain tables, `xid8` outbox, compacted `graph_snapshots`, 1024d `bge-m3` HNSW knowledge vectors with `hnsw.iterative_scan`, and RFC-8785 JCS SHA-256 hash-chained `audit_ledger`; `pg-platform` for Temporal, SpiceDB, and Zitadel).
   - **Active-Standby openCypher Graph Projectors (`graph-a`, `graph-b`)**: Two or more independent Neo4j Community Edition pods fed in parallel from Postgres `outbox_events` + `graph_snapshots` with sub-second Go health-router failover—eliminating single-node CE SPOFs without paid Enterprise clustering lock-in.
   - **Temporal + Per-Tenant OpenBao `PayloadCodec`**: Durable execution for multi-item `TMF641` fulfillment, pause/resume `TMF651` SLA stopwatches, Tier 0–3 AI agent loops, and human approval `Signal`s—dispatched transactionally via `outbox_events` (`topic = 'workflow.dispatch'`) with encrypted workflow histories.
   - **Effect-TS Polyglot Workers & MCP Connector SDK**: Type-safe `Effect<A, E, R>` activities, `effect/Schema` codecs, `@effect/ai` sovereign-first LLM routing (in-cluster/EU default; external cloud APIs opt-in), and `@effect/opentelemetry` tracing.
   - **Zitadel + SpiceDB + OPA + OpenBao Crypto-Shredding**: Multi-org OIDC/SAML/Passkey/SCIM federation (Zitadel or external ODA Canvas IdP), Zanzibar ReBAC with zero unaudited `platform_admin` JIT bypass and optional 4-eyes JIT co-signing (SpiceDB), taint-aware sliding-budget Tier 0–3 governance (OPA Rego v1), and **Envelope Crypto-Shredding** (1 OpenBao Transit KEK per Tenant wrapping per-subject DEKs + periodic WORM Merkle anchors) for GDPR Art. 17 compliance.
   - **Full TanStack + Effect Surfaces**: Role-split local-first **Operator Command Console** (`TanStack DB` windowed active working set over WebCrypto-encrypted IndexedDB + RAM-only ephemeral JIT slices), **White-Label Client Portal** (SpiceDB-filtered `TanStack Query` RPCs), and Go **`openmsp` CLI**.
5. **100% In-Cluster Kubernetes Parity (`k3d` + Tilt/Skaffold Dev & Helm + ODA Canvas `v1beta4` Prod)**: All containers always run inside Kubernetes across dev and prod, bootstrapped deterministically by an idempotent Go `openmsp-bootstrap` Kubernetes Job.

---

## 2. Hardened System Topology

```mermaid
flowchart TB
    subgraph Surfaces["User, Developer & B2B Surfaces"]
        OpUI["Operator Command Console\n(TanStack DB Windowed Sync + WebCrypto)"]
        ClientUI["White-Label Client Portal\n(TanStack Query + Conversational Intake)"]
        CLI["openmsp CLI & GitOps Sync\n(Go Binary)"]
        TMFClients["External OSS/BSS & ODA Canvas\n(TMF Open API v5 + /hub CloudEvents)"]
    end

    subgraph ControlPlane["OpenMSP Go Control Plane (Kubernetes / ODA v1beta4 Component)"]
        ConnectAPI["ConnectRPC Gateway\n(Typed RPC + xid8 StreamDeltas)"]
        TMFFacade["TMF Open API v5 & /hub Engine\n(TMF621/632/633/634/638/639/641/642/651/655/656)"]
        EdgeGW["Go mTLS EdgeGateway\n(SPIFFE SAN Pinning + Stream Ingest)"]
        PolicyGate["Pre-Flight Taint, SpiceDB & OPA Gate\n(Indirect Target Resolver + Sliding Budget)"]
        OutboxProj["xid8 Outbox, Workflow & Graph Projector"]
        CypherGuard["CypherGuard + HA Graph Router\n(Tenant Guard + Anonymized Shared-Infra Rollup)"]
    end

    subgraph DataAndSecurity["Stateful & Security Plane (CloudNativePG + OpenBao)"]
        PGCore[("CloudNativePG: pg-core\nRLS, xid8 Outbox, Snapshots,\nbge-m3 1024d, JCS Audit Chain")]
        PGPlat[("CloudNativePG: pg-platform\nTemporal + SpiceDB + Zitadel DBs")]
        NeoA[("Neo4j Projector A\n(Active openCypher Pod)")]
        NeoB[("Neo4j Projector B\n(Hot-Standby openCypher Pod)")]
        Temp["Temporal Server\n(OpenBao Per-Tenant PayloadCodec)"]
        Spice["SpiceDB\n(Zanzibar ReBAC + JIT Caveats)"]
        Zit["Zitadel (or External Canvas IdP)\nMulti-Org OIDC / SAML / SCIM"]
        Bao["OpenBao Raft HA\nConnector Leases + Transit KEKs + PKI"]
        Obj[("S3 / MinIO Object Store\nAttachments + WORM Audit Merkle Roots")]
    end

    subgraph Workers["Effect-TS Polyglot Temporal Workers"]
        CloudWorker["Cloud Connector Workers\n(SSRF-Guarded Egress + OpenBao Leases)"]
        AgentWorker["Tier 0-3 AI Agent Workers\n(@effect/ai Sovereign-First BYO-LLM)"]
    end

    subgraph ClientVPC["Untrusted Client Private VPC"]
        EdgeWorker["Outbound-Only mTLS Edge Worker\n(Edge-Local Secrets + Precondition Checks)"]
    end

    OpUI <-->|"ConnectRPC + Per-Scope StreamDeltas"| ConnectAPI
    ClientUI <-->|"ConnectRPC (Requester-Scoped)"| ConnectAPI
    CLI <-->|"ConnectRPC / gRPC"| ConnectAPI
    TMFClients <-->|"TMF v5 REST + /hub Webhooks"| TMFFacade

    TMFFacade --> PolicyGate
    ConnectAPI --> PolicyGate
    PolicyGate --> Spice
    PolicyGate --> Zit
    PolicyGate --> PGCore
    PolicyGate --> CypherGuard

    CypherGuard --> NeoA
    CypherGuard -.->|"Sub-second Read Failover"| NeoB

    PGCore --> OutboxProj
    OutboxProj --> NeoA
    OutboxProj --> NeoB
    OutboxProj --> Temp
    OutboxProj --> ConnectAPI
    OutboxProj --> Obj

    Temp <--> PGPlat
    Spice <--> PGPlat
    Zit <--> PGPlat

    Temp <--> CloudWorker
    Temp <--> AgentWorker
    EdgeWorker ==>|"Outbound mTLS 1.3 Only (No :7233 Access)"| EdgeGW
    EdgeGW --> Temp
    EdgeGW --> PGCore

    CloudWorker --> Bao
    Temp --> Bao
```
