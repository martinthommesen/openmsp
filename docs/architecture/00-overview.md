# OpenMSP: System Architecture Overview (v1.0.1 GA Hardened)

> **First-Principles Thesis:** Legacy service management platforms (ServiceNow, BMC, legacy PSAs) put static web forms, database-stored imperative scripts, and stale manual CMDB tables at the center of operations. **OpenMSP** inverts this model: every operational signal or user intent is anchored to a **live, connector-fed & human-attested Service & Resource Graph**, streamed in physical commit-LSN order over **NATS JetStream**, orchestrated by **durable Temporal workflows and taint-aware Tier 0–3 AI Agents**, authorized through **SpiceDB (Zanzibar) + OPA**, and surfaced through **sub-50ms local-first interfaces**—while exposing **TM Forum Open Digital Architecture (ODA) / TMF Open API v5** boundaries.

---

## 1. Core Architectural Pillars

1. **Multi-Tenant-First Kernel (`Provider -> Client Org -> Sub-Unit`)**: Built from day zero for both Managed Service Providers (1 operator managing 1..N client organizations) and internal Enterprise IT (1 organization with business units/subsidiaries). Every table enforces explicit per-command (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) `FORCE ROW LEVEL SECURITY` under a dedicated `openmsp_app` (`NOSUPERUSER NOBYPASSRLS`) role with composite `(tenant_id, id)` foreign-key fences (using column-targeted `ON DELETE SET NULL (<optional_col>)`) and 6 distinct least-privilege scope modes (`platform_admin`, `triage_operator`, `client_it`, `client_approver`, `client_requester`, `compliance_auditor`, plus background `system_projector`).
2. **Physical Commit-LSN Streaming via Postgres Logical WAL -> NATS JetStream**: A Go WAL relay decodes PostgreSQL 17 `pgoutput` / `pg_logical_emit_message` commits in exact WAL LSN order over a failover-synchronized logical replication slot (`failover = true` + CloudNativePG `replicationSlots.synchronizeReplicas`, `sync_replication_slots`, `hot_standby_feedback`) into **NATS JetStream** (`openmsp.<tenant_id>.<collection>`, with per-pod `server_name: $POD_NAME` in Raft HA), feeding `TanStack DB` `StreamDeltas`, Active-Standby Neo4j projectors, Temporal workflow dispatches, and TMF `/hub` webhooks with zero `BIGSERIAL`/`xid8` inversion and idempotent watermark catch-up after leader handoff or primary promotion.
3. **Versioned Immutable Blueprints + Safe CEL Expressions**: Strongly-typed core tables extended via validated `effect/Schema` / JSON Schema Draft 2020-12 blueprints (with immutable `(provider_id, owner_tenant_id, key, major_version, minor_version)` revisions pinned onto work items and orders) and typed **CEL** rules (`ui_visibility_expr`, `transition_guard_expr`, `team_routing_expr`, `priority_calc_expr`) with key-bound (`blueprint_key` + `compatible_major_version`) Layer-2 overrides.
4. **Hardened Cloud-Native Stack**:
   - **Go Control Plane, WAL Relay & Zero-Trust `EdgeGateway`**: ConnectRPC/gRPC API, TMF Open API v5 facade (reading `graph_snapshots` directly for synchronous TMF638/639 inventory discovery), Postgres-to-NATS WAL relay, `CypherGuard` (with anonymized cross-tenant shared-MSP blast-radius rollups), server-side taint/target pre-flight + embedded OPA (`controlPlane.opa.mode: embedded`), bounded `/readyz` checks against Postgres and SpiceDB (with `/livez` independent and `/metrics` isolated to `:9090`), and an AEAD-token-sealing SPIFFE-mTLS **`EdgeGateway`** driven by a single `controlPlane.edgeGateway.{enabled,port}` source of truth via Kubernetes `Gateway API` `TLSRoute` passthrough / L4 LB.
   - **CloudNativePG (`ghcr.io/cloudnative-pg/postgresql:17.2`) + PgBouncer**: Split HA clusters in production (`openmsp-pg-core` with `pgvector`, PG17 failover slot synchronization, Barman WAL PITR archiving, durable `command_idempotency_ledger`, and OpenBao-HMAC-signed RFC-8785 JCS `audit_ledger`; `openmsp-pg-platform` with its own PgBouncer pooler for Temporal, SpiceDB, and Zitadel). On fresh installs `openmsp-pg-platform` creates `temporal` and `temporal_visibility` via `initdb.postInitSQL` and grants `CREATEDB` to `openmsp_platform`; when enabling bundled Temporal on an already-initialized platform cluster, enable `postgresql.cloudNativePg.declarativeDatabases: true` (CNPG >= 1.25), run `openmsp-bootstrap` (which idempotently provisions missing Temporal databases when granted platform DB creation privileges), or pre-create `temporal` and `temporal_visibility` owned by `openmsp_platform` before `temporal-schema-setup` runs.
   - **Active-Standby Neo4j 5.26 Projectors + Dual Freshness CMDB**: PVC-backed `openmsp-neo4j-projector-0/-1` pods with host pod anti-affinity consuming NATS JetStream independently (reporting per-projector applied sequence lag via `openmsp_neo4j_projector_lag_seq` and automatic `CypherGuard` query-time lag fallback), distinguishing `connector_heartbeat_ttl` from `human_attested` (90d review cycle) business/non-IaC entities.
   - **Quorum HA, OpenBao Auto-Unseal & Storage Availability**: 3-replica Raft quorum StatefulSets (`openmsp-nats` and `openmsp-openbao`) enforce host pod anti-affinity and majority-preserving `PodDisruptionBudget` (`minAvailable: 2`). Bundled `production-ha` OpenBao supports structured `seal` stanzas (`transit`, `awskms`, `gcpckms`, `azurekeyvault`, or `manual`) and runs a pre-bootstrap readiness initContainer (`wait-openbao-ready`) so operators initialize/unseal OpenBao (or point `openbao.deployInCluster: false` at an external HA cluster) before Stage 2 KMS key creation. Dedicated `openmsp-embeddings` (`BAAI/bge-m3` 1024d) isolates inference memory, while Apache-2.0 **SeaweedFS** S3 + Object Lock WORM uses `maxUnavailable: 1` for single-replica planned drains (managed redundant S3 via `objectStore.deploySeaweedFsInCluster: false` + `externalS3Endpoint` is recommended for zero-downtime HA object storage).
   - **Strictly Monotonic Tier 0–3 Autonomy, Client Co-Sign & Customer Lockbox**:
     - `Tier 0`: Observe & Enrich only
     - `Tier 1`: 100% Human-Supervised Proposals (zero unattended mutations)
     - `Tier 2`: Untainted Low-Risk Catalog Autopilot + Supervised State Mutations
     - `Tier 3`: Bounded Autonomous Remediation (sliding 1-hour blast budget, pausing on taint, VIP/Platinum SLAs, or change freezes)
     - Configurable `require_client_production_signoff` and `msp_peer_dual_control` vs. `client_customer_lockbox` JIT modes.
   - **GDPR Art. 17 PII Tokenization + NIS2 Forensic Split**: Tenant-peppered `email_hmac_sha256` blind index + inline `{{pii:<pseudonym>:<jwe>}}` tokenization under Subject DEKs, while technical diffs and Temporal `PayloadCodec` histories use the **Tenant Transit KEK** with compliance hold windows.
5. **100% In-Cluster Kubernetes Parity (`k3d` + `Tiltfile` Dev & Helm `1.0.1` + Default-Deny `NetworkPolicy`s + ODA Canvas `v1beta4` Prod)**: All workloads run inside Kubernetes with strict east-west `NetworkPolicy` isolation, fail-closed `production-ha` Helm validations, and content-hashed non-destructive bootstrap Jobs (with demo seeding strictly isolated behind `--seed-demo` / `OPENMSP_BOOTSTRAP_SEED_DEMO`, forbidden in `production-ha`, and `ttlSecondsAfterFinished` omitted by default for GitOps reconciler safety).

---

## 2. Hardened v1.0.1 System Topology

```mermaid
flowchart TB
    subgraph Surfaces["User, Developer & B2B Surfaces"]
        OpUI["Operator Command Console\n(MSP & Client IT — TanStack DB + Server-RAM Key)"]
        ClientUI["White-Label Client Portal\n(Requesters/Approvers — TanStack Query)"]
        CLI["openmsp CLI & GitOps Sync\n(Go Binary)"]
        TMFClients["External OSS/BSS & ODA Canvas\n(TMF Open API v5 + /hub CloudEvents)"]
    end

    subgraph K8sGateway["Kubernetes Gateway API (North-South)"]
        GW["Gateway: HTTPRoute / GRPCRoute / TLSRoute Passthrough"]
    end

    subgraph ControlPlane["OpenMSP Go Control Plane (Default-Deny NetworkPolicy)"]
        ConnectAPI["ConnectRPC Gateway\n(Typed RPC + JetStream StreamDeltas)"]
        TMFFacade["TMF Open API v5 & /hub Engine\n(Direct graph_snapshots Read-Your-Writes)"]
        WALRelay["Postgres Logical WAL Relay\n(pgoutput Commit LSN -> NATS JetStream)"]
        EdgeGW["Go SPIFFE mTLS EdgeGateway\n(AEAD Task Tokens + HeartbeatEdgeTask)"]
        PolicyGate["Taint, SpiceDB & OPA Gate\n(Monotonic Tiers 0-3 + Single-Use JTI)"]
        CypherGuard["CypherGuard + HA Graph Router"]
    end

    subgraph StreamingAndData["Stateful, Streaming & Security Plane"]
        PGCore[("CloudNativePG: openmsp-pg-core\nPer-Command RLS, Snapshots,\nbge-m3 1024d, HMAC JCS Audit")]
        PGPlat[("CloudNativePG: openmsp-pg-platform\nTemporal + SpiceDB + Zitadel DBs")]
        NATS[["NATS JetStream (Raft HA)\nopenmsp.<tenant>.<collection> + KV Locks"]]
        NeoA[("Neo4j Projector 0 (PVC)\nActive openCypher Pod")]
        NeoB[("Neo4j Projector 1 (PVC)\nStandby openCypher Pod")]
        Temp["Temporal Server\n(Tenant KEK PayloadCodec)"]
        Spice["SpiceDB\n(Zanzibar + Lockbox Caveats)"]
        Zit["Zitadel / Canvas IdP\nMulti-Org OIDC / SAML / SCIM"]
        Bao["OpenBao Raft HA\nLeases + Transit KEKs/HMAC + PKI"]
        Embed["openmsp-embeddings\n(TEI BAAI/bge-m3 1024d / Ollama)"]
        S3[("SeaweedFS / Cloud S3 (WORM)\n2-Phase Attachments + Merkle Anchors")]
    end

    subgraph Workers["Effect-TS Polyglot Temporal Workers"]
        CloudWorker["Cloud Connector Workers"]
        AgentWorker["Tier 0-3 AI Agent Workers"]
    end

    subgraph ClientVPC["Untrusted Client Private VPC"]
        EdgeWorker["Outbound-Only mTLS Edge Worker"]
    end

    OpUI & ClientUI & CLI & TMFClients --> GW
    EdgeWorker ==>|"TLSRoute SNI Passthrough (mTLS 1.3)"| GW
    GW --> ConnectAPI & TMFFacade & EdgeGW & Zit

    ConnectAPI & TMFFacade --> PolicyGate
    PolicyGate --> Spice & PGCore & CypherGuard & Bao
    PGCore ==>|"Logical WAL LSN"| WALRelay
    WALRelay ==> NATS

    NATS --> ConnectAPI
    NATS --> NeoA & NeoB
    NATS --> Temp
    NATS --> TMFFacade

    CypherGuard --> NeoA
    CypherGuard -.->|"Catch-Up-Gated Failover"| NeoB

    EdgeGW --> Temp & PGCore
    Temp <--> CloudWorker & AgentWorker
    AgentWorker --> Embed & ConnectAPI
    CloudWorker --> Bao & S3
```
