# ADR 0005: ConnectRPC + Full TanStack Local-First UI, TMF Open API v5 Edge & Kubernetes/ODA Packaging

- **Status:** Accepted
- **Date:** 2026-12-21

## Context

OpenMSP must simultaneously deliver a sub-50ms "Linear-speed" operator experience, a white-label client portal, enterprise/telco/MSP B2B standards compliance (**TM Forum ODA & Open APIs**), and consistent deployment topology from developer laptops to HA production clusters.

## Decision

1. **Buf / Protobuf + ConnectRPC Internal Contract**: All internal communication (UI <-> Go Control Plane <-> Effect-TS Workers <-> `openmsp` CLI) uses Buf-managed Protobuf schemas over ConnectRPC (supporting gRPC, gRPC-Web, and clean HTTP/JSON).
2. **Full TanStack + Effect Frontend with SpiceDB-Filtered Delta Sync**: Both the Operator Command Console and White-Label Client Portal use `TanStack Start/Router`, `TanStack DB` (local-first differential dataflow collections persisted in IndexedDB), `TanStack Query`, `TanStack Table`, `TanStack Virtual`, and `TanStack Form` wired via **Effect** client layers. `SyncService.StreamDeltas` streams Postgres outbox `sync_seq` deltas filtered through SpiceDB `ZedToken` visibility, emitting `TOMBSTONE_SCOPE` evictions whenever JIT permissions expire.
3. **ODA/SID Core Ontology + TMF Open API v5 Edge Facade**: Core domain semantics follow TMF SID (`Party`, `Agreement`, `CFS -> RFS -> Resource`, `Alarm`, `TroubleTicket`, `ServiceOrder`, `Problem`, `Change`), while verbose polymorphic TMF JSON (`TMF621/632/633/638/639/641/642/651/655/656` + CloudEvents Hub) is translated at a dedicated Go edge facade rather than polluting internal storage or UI sync payloads.
4. **Kubernetes-Native First (`k3d`/`Kind` Dev + Helm & ODA Canvas `Component` CRDs Prod)**: Local development (`openmsp dev up` on `k3d`) and HA production use identical Kubernetes primitives and TMF ODA Canvas `Component` manifests, allowing OpenMSP to dogfood its Day-1 Observability and GitOps connectors against its own cluster.

## Alternatives Rejected

- **Raw Postgres-to-browser logical replication (ElectricSQL/Zero)**: Bypasses SpiceDB relationship tuples and time-bounded JIT caveats.
- **Native TMF JSON everywhere internally**: Degrades UI serialization speed, local-first cache compaction, and TypeScript/Go type ergonomics.
- **Separate Docker Compose vs. Kubernetes architectures**: Diverges local dev from TMF ODA Canvas CRDs and prevents day-zero Kubernetes/ArgoCD self-dogfooding.

## Consequences

- Operators get `<16ms` local triage and keyboard workflows while external OSS/BSS systems integrate via standard TMF Open API v5 endpoints and ODA Canvas components.
