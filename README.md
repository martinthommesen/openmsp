# OpenMSP

**OpenMSP** is a modern, MIT-licensed, open-source alternative and replacement for **ServiceNow** built from first principles for both **Managed Service Providers (MSPs)** and **Enterprise IT / Platform Teams**.

Instead of static web forms, mutable database JavaScript (`Business Rules`), heavyweight Java `MID Servers`, and perpetually stale CMDB tables, OpenMSP anchors every operational signal and user request to a **live TM Forum SID Service & Resource Graph**, orchestrates fulfillment and **Tier 0–3 Autonomous AI Agents** on **Temporal**, governs access and blast radius via **SpiceDB (Zanzibar) + OPA**, and delivers a **sub-50ms local-first `TanStack DB` workspace**—while exposing compliant **TM Forum Open Digital Architecture (ODA) / TMF Open API v5** boundaries.

---

For a production installation or upgrade, follow the [stateful service runbook](docs/operations/stateful-services.md) before enabling bootstrap. To make catalog services orderable, [configure fulfillment and test rollback](docs/operations/service-orders.md).

## Why OpenMSP? (First-Principles Contrast)

| Dimension | Legacy Platforms (ServiceNow / Legacy PSA) | OpenMSP |
| :--- | :--- | :--- |
| **Multi-Tenancy** | Bolted-on recursive "Domain Separation" | Native `Provider -> Client Org -> Sub-Unit` kernel with PostgreSQL `FORCE ROW LEVEL SECURITY` |
| **Core Paradigm** | Static CRUD forms & manual ticket queues | **Graph, Event & Agent-First** closed-loop operations (`Observability <-> Topology <-> GitOps`) |
| **Customization** | Raw JavaScript stored in SQL tables (`Business Rules`) | Versioned **`effect/Schema` Blueprints** with 2-layer `Provider -> Tenant` inheritance & GitOps sync |
| **CMDB / Topology** | 3,000 rigid hardware tables, no temporal causality | **Postgres Temporal Assertion Outbox -> Neo4j openCypher** (`Party -> CFS -> RFS -> Resource`) |
| **Workflows & Edge** | Proprietary Flow Designer + Java MID Servers | **Temporal** durable execution + zero-inbound-port **mTLS Temporal Edge Workers** |
| **AI & Safety** | Opaque bolt-on copilot SKUs | **4-Tier Autonomy Dial (Tier 0–3)** via MCP + BYO-LLM (`vLLM`/Cloud), gated by Neo4j blast radius & **OPA Rego** |
| **AuthN / AuthZ** | Row-by-row scripted JavaScript ACLs | **Zitadel** (Multi-Org OIDC/SAML/Passkeys/SCIM) + **SpiceDB** (Zanzibar `ZedToken`s & JIT Caveats) + **OPA** |
| **Supply-Chain Security** | Centralized long-lived credentials & mutable logs | **OpenBao** short-lived leases, **VPC-local Edge secrets**, and **SHA-256 hash-chained audit ledger** |
| **UI & Standards** | Multi-second server-rendered forms, proprietary lock-in | **Full TanStack (`TanStack DB`) + Effect** (`<16ms` local-first UX) + **TMF Open API v5 & ODA Canvas CRDs** |

---

## Tech Stack

- **Control Plane & CLI:** Go, Buf / Protobuf, ConnectRPC, TMF Open API v5 Facade, Embedded OPA
- **Polyglot Workers & Connectors:** TypeScript with **Effect** (`effect`, `effect/Schema`, `@effect/ai`, `@effect/opentelemetry`), Model Context Protocol (MCP), Temporal SDK
- **Web Surfaces (Operator Command Console & White-Label Client Portal):** Full **TanStack** (`TanStack Router`, `TanStack DB`, `TanStack Query`, `TanStack Table`, `TanStack Virtual`, `TanStack Form`) + **100% StyleX (`@openmsp/ui`)** + **Effect**
- **Data, Streaming, Workflow & Security Plane:** CloudNativePG / PostgreSQL 17 (`pgvector` 1024d `bge-m3` + per-command RLS), **NATS JetStream** (Logical WAL LSN relay), Active-Standby Neo4j 5.26 (openCypher), Temporal, SpiceDB, Zitadel, OpenBao, SeaweedFS S3 (Apache-2.0 WORM), Open Policy Agent (OPA)
- **Packaging:** Kubernetes-native first (`k3d` + [`Tiltfile`](Tiltfile) in-cluster live reload locally, Helm + Default-Deny `NetworkPolicy`s + Kubernetes `Gateway API` + **TMF ODA Canvas `v1beta4` `Component` CRDs** in production)

---

## Architecture, ADRs & Formal Contracts

### Architecture Blueprint
- [00 — System Architecture Overview](docs/architecture/00-overview.md)
- [01 — TM Forum ODA, SID Ontology & TMF Open API v5 Mapping](docs/architecture/01-tmf-oda-mapping.md)
- [02 — Extensibility, Effect-TS Blueprints, MCP Connectors & Edge Workers](docs/architecture/02-extensibility-and-connectors.md)
- [03 — Operator Console, Client Portal, CLI & Local-First Sync](docs/architecture/03-surfaces-and-sync.md)

### Architecture Decision Records (ADRs)
- [ADR 0001 — Bounded Multi-Tenant Hierarchy, Postgres RLS & 2-Layer Blueprints](docs/adr/0001-multi-tenant-rls-and-bounded-hierarchy.md)
- [ADR 0002 — Dual-Store Postgres Temporal Outbox + openCypher SID Graph with Tenant Guard](docs/adr/0002-dual-store-postgres-outbox-and-cypher-graph.md)
- [ADR 0003 — Dedicated Temporal Engine, Go Control Plane & Effect-TS Polyglot Workers](docs/adr/0003-temporal-and-polyglot-go-effect-ts-runtime.md)
- [ADR 0004 — Zitadel IAM, SpiceDB Zanzibar ReBAC, OPA Policy Gate & 4-Tier Agent Autonomy](docs/adr/0004-zitadel-spicedb-opa-and-tiered-agent-autonomy.md)
- [ADR 0005 — ConnectRPC + Full TanStack Local-First UI, TMF Open API v5 Edge & Kubernetes/ODA Packaging](docs/adr/0005-connectrpc-tanstack-db-and-tmf-oda-edge-facade.md)
- [ADR 0006 — OpenBao Leases, Edge-Local Secret Residency & SHA-256 Hash-Chained Audit Ledger](docs/adr/0006-openbao-edge-secret-residency-and-hash-chained-audit.md)
- [ADR 0007 — Zero-Trust Edge Gateway, Envelope Crypto-Shredding & Active-Standby Graph HA](docs/adr/0007-edge-gateway-crypto-shredding-and-active-standby-graph-ha.md)
- [ADR 0008 — NATS JetStream WAL Relay, Monotonic Autonomy Tiers, NIS2/GDPR PII Split & Kubernetes Zero-Trust](docs/adr/0008-nats-jetstream-wal-relay-monotonic-tiers-and-k8s-zero-trust.md)
- [ADR 0009 — 100% StyleX Zero-Global-CSS Design System (`@openmsp/ui`) & Scoped Portal Branding](docs/adr/0009-stylex-design-system-and-theming.md)
- [ADR 0010 — Temporal Payload Encryption Codec, Zero-Trust SPIFFE Edge Workers & Hybrid RRF RAG](docs/adr/0010-temporal-codec-zero-trust-edge-and-hybrid-rag.md)
- [ADR 0011 — Real-Time Local-First Web Surfaces, SeaweedFS S3 Object Lock WORM & RFC-6962 Merkle Anchoring](docs/adr/0011-realtime-web-surfaces-s3-worm-and-merkle-anchoring.md)
- [ADR 0012 — `v1.0.0` Production GA: Zitadel Auto-Bootstrap, SCIM 2.0, Kubernetes Live SID & Remediation, Durable On-Call, Signed `TMF635` Metering, GitOps Drift Lock & OpenTelemetry](docs/adr/0012-v1-ga-zitadel-scim-k8s-oncall-metering-and-otel.md)

### Formal Schemas, Policies & Wire Contracts
- **PostgreSQL 17 + pgvector.** [Ordered SQL migrations](schemas/embed.go) cover tenancy, row-level security, logical replication, SLA timers, webhooks, audit, SCIM, on-call and metering. Follow the [bootstrap and upgrade instructions](docs/operations/stateful-services.md#postgresql-bootstrap) before updating a populated cluster.
- **Neo4j openCypher SID Ontology, Out-of-Order Edge Stubbing & Anonymized Shared-Infra Traversals:** [`schemas/neo4j/001_sid_ontology_and_constraints.cypher`](schemas/neo4j/001_sid_ontology_and_constraints.cypher)
- **SpiceDB Zanzibar ReBAC, Non-Vacuous `.any() & .all()` Quorums & Customer Lockbox Caveats:** [`schemas/spicedb/schema.zed`](schemas/spicedb/schema.zed)
- **OPA Rego v1 Monotonic Tier 0–3 Gate & Unit Tests:** [`policies/opa/agent_autonomy.rego`](policies/opa/agent_autonomy.rego) · [`policies/opa/agent_autonomy_test.rego`](policies/opa/agent_autonomy_test.rego)
- **Buf / ConnectRPC v1 Contracts (Party/SCIM, Topology, Operations/On-Call, Catalog/GitOps/`TMF635`, Intelligence, Sync, EdgeGateway, Audit & EventHub):** [`buf.yaml`](buf.yaml) · [`proto/openmsp/v1/`](proto/openmsp/v1/)
- **Kubernetes (`k3d` + `Tiltfile`), Helm `1.0.0` Stack, `NetworkPolicy`s, `Gateway API`, Live Smoke Gate & TMF ODA Canvas `v1beta4` CRD:** [`Tiltfile`](Tiltfile) · [`scripts/k3d-smoke.sh`](scripts/k3d-smoke.sh) · [`deploy/k3d/k3d-cluster.yaml`](deploy/k3d/k3d-cluster.yaml) · [`deploy/oda-canvas/openmsp-oda-component.yaml`](deploy/oda-canvas/openmsp-oda-component.yaml) · [`deploy/helm/openmsp/`](deploy/helm/openmsp/)

---

## Running checks

Use the Node.js and Go versions in the [CI workflow](.github/workflows/ci.yml) and the pnpm version in `package.json`. Run `pnpm install --frozen-lockfile`, `pnpm build`, `pnpm typecheck` and `pnpm test` from the repository root. Run `go test -short -race ./...` for the short Go suite and `scripts/test-postgres.sh` with Docker for PostgreSQL coverage.

Edit the starter catalog in `packages/blueprint-sdk/src/index.ts` and run `pnpm catalog:gen` to update the catalog embedded by Go. The web demo uses the same SDK definitions. Run `pnpm --filter @openmsp/worker-ts test:order-heap` after building the worker to check for retained order snapshots.

For additional sync coverage, install Bun on your PATH and run `pnpm test:models` after building the packages. Tear generates sequences of stream updates, RPC responses and delayed deletions against the browser's projection code. Reproduce a failure by running the printed `tear test` command with `pnpm exec` in front of it and the same replay token.

## License

MIT © Martin Lammetun Thommesen — see [LICENSE](LICENSE).