# User & Developer Surfaces and Local-First Sync Architecture

OpenMSP replaces ServiceNow's slow, form-heavy browser views with **three coordinated surfaces** built on a single ConnectRPC contract, SpiceDB authorization boundary, and local-first sync protocol.

---

## 1. The Three Coordinated v1 Surfaces

| Surface | Target Persona | Tech Stack | Core Capabilities |
| :--- | :--- | :--- | :--- |
| **1. Operator Command Console** | MSP Technicians, SREs, Incident Commanders, Platform Admins | **Full TanStack** (`TanStack Start/Router`, `TanStack DB`, `TanStack Query`, `TanStack Table`, `TanStack Virtual`, `TanStack Form`) + **Effect** | Cross-tenant unified triage queue, `<16ms` keyboard navigation & `Cmd+K` palette, interactive Neo4j `CFS -> RFS -> Resource` blast-radius canvas, live Temporal AI agent flight-recorder, 1-click Tier-2 approval inbox, Blueprint & OPA Studio, audited JIT break-glass elevation. |
| **2. White-Label Client Portal** | Client Org Engineers, Approvers, Business Stakeholders, Employees | **Full TanStack** + **Effect** (shared UI primitives, per-tenant branding & custom domain routing) | Live `CustomerFacingService (CFS)` & `TMF651` SLA health status, conversational AI intent intake routing directly into `effect/Schema`-validated `TMF633/641` Service Orders or `TMF621` Trouble Tickets, and client-side Tier-2 change/remediation approvals. |
| **3. `openmsp` CLI & GitOps Engine** | SREs, Platform Engineers, CI/CD Pipelines | **Go** (`cobra`, ConnectRPC client, `k3d`/Helm bootstrapper) | `openmsp dev up` (local k3d + ODA Canvas bootstrap), `openmsp apply` (declarative GitOps sync for Blueprints, Catalog Specs, SLAs, and OPA policies), `openmsp triage` / `openmsp trace` (terminal incident & Temporal agent stream), `openmsp break-glass`. |

---

## 2. Sub-50ms Local-First Sync with SpiceDB Consistency

Raw Postgres-to-browser logical replication tools bypass relationship-based access control (Zanzibar), which is unacceptable in a multi-tenant MSP platform where permissions depend on dynamic SpiceDB tuples and time-bounded JIT caveats.

OpenMSP achieves **Linear-speed local-first UX** *and* **strict Zanzibar enforcement** via **Go-Mediated Outbox Delta Streaming into `TanStack DB`**:

```mermaid
sequenceDiagram
    autonumber
    participant Browser as Browser (Effect Fiber + TanStack DB + IndexedDB)
    participant Go as Go SyncService (ConnectRPC)
    participant Spice as SpiceDB (LookupResources @ ZedToken)
    participant PG as Postgres (outbox_events sync_seq)

    Browser->>Go: StreamDeltas(last_sync_seq=104820, last_zed_token="GgMK...")
    Go->>Spice: Resolve accessible (tenant_ids, work_item scopes) at latest ZedToken
    Spice-->>Go: Authorized Scope Set + fresh ZedToken
    alt Permissions Revoked / JIT Caveat Expired Since last_zed_token
        Go-->>Browser: DeltaEvent(kind=TOMBSTONE_SCOPE, revoked_tenant_id="acme")
        Browser->>Browser: Atomic eviction from TanStack DB & IndexedDB
    end
    Go->>PG: Stream outbox_events WHERE sync_seq > 104820 AND tenant_id = ANY($authorized)
    PG-->>Go: Ordered entity mutations + agent trace frames
    Go-->>Browser: Server-Stream DeltaBatch(sync_seq, zed_token, upserts, deletes)
    Browser->>Browser: Apply differential updates to TanStack DB collections (<2ms reactive UI)
```

### Key Properties of the Sync Architecture
1. **Differential Dataflow in the Browser (`TanStack DB`)**: Active collections (`work_items`, `alarms`, `cfs_health`, `pending_approvals`, `tenants`, `blueprints`) live in reactive `TanStack DB` collections backed by IndexedDB persistence. Cross-collection joins, multi-column sorting, and faceted search across 50,000+ cross-client tickets execute locally in `<5ms` via `TanStack Table` + `TanStack Virtual`.
2. **Optimistic Mutations with `Effect` Rollback**: Keyboard shortcuts (`A` assign, `S` state change, `P` priority, `Space` preview blast radius, `Cmd+Enter` approve Tier-2 runbook) apply instant optimistic writes to `TanStack DB` while an `Effect` fiber executes the ConnectRPC mutation—rolling back cleanly with a structured domain toast if OPA or SpiceDB rejects the transition.
3. **Zero Stale-Permission Leakage**: Every delta frame carries the SpiceDB `ZedToken` at which authorization was verified. When an MSP operator's 60-minute JIT break-glass elevation expires, the Go `SyncService` immediately emits a `TOMBSTONE_SCOPE` delta that purges that tenant's cached slices from `TanStack DB` and IndexedDB.

---

## 3. Interactive Blast-Radius Canvas & Agent Flight Recorder

Unlike traditional ticket views consisting of 40 text boxes, the Operator Command Console centers on a **3-Pane Incident & Change Command View**:

1. **Left Pane — Context & Unified Timeline**: Interleaves human comments, `TMF642` correlated alarms, `TMF655` GitOps deployments, SLA countdowns (`TMF651`), and cryptographic audit proofs.
2. **Center Pane — Live SID Blast-Radius Graph**: Queries `TopologyService.GetBlastRadius` to render the affected `:Resource` up through `:ResourceFacingService` to impacted `:CustomerFacingService` and `:Party` nodes—highlighting suspect `:ChangeEvent` commits/ArgoCD syncs pulsed on the timeline.
3. **Right Pane — Temporal Agent Flight Recorder & Approval Card**: Streams every Tier 0–3 `@effect/ai` step, MCP tool invocation, Neo4j traversal result, and OPA Rego decision trace—with a keyboard-accessible diff & 1-click **Approve / Modify / Reject** control for Tier-2 actions.
