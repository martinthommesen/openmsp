# ADR 0002: Dual-Store Postgres Temporal Outbox + openCypher SID Graph with Tenant Guard

- **Status:** Accepted
- **Date:** 2026-12-21

## Context

Legacy CMDBs fail because they use rigid hardware class hierarchies, lose source provenance when humans overwrite discovery fields, and lack temporal history (*"what changed within 2 hops of this broken service in the last 2 hours?"*). Meanwhile, deep multi-hop dependency, blast-radius, and root-cause traversals across TM Forum SID layers (`Party -> Agreement -> CustomerFacingService -> ResourceFacingService -> Resource`) benefit enormously from a native Cypher graph engine—yet open-source graph databases such as Neo4j Community Edition lack PostgreSQL-style Row-Level Security.

## Decision

1. **Postgres as Authoritative Temporal Assertion Log & Outbox**: Connectors never dual-write directly to Neo4j. All discovery facts and `TMF655` change events land atomically in Postgres (`graph_assertions` + `outbox_events`) with `source_connector`, `asserted_at`, `ttl_seconds`, `valid_from`, and `valid_to`.
2. **openCypher / Bolt Graph Projection (Neo4j Community default, Memgraph-compatible)**: A Go `GraphProjector` consumes `outbox_events` idempotently and maintains the live and temporal SID topology in Neo4j over Bolt.
3. **Mandatory Go `CypherGuard`**: No application package or AI agent may execute raw Cypher strings. All traversals pass through `internal/graph/cypherguard`, which parses/validates parameterized templates and enforces `$tenant_id IN $authorized_tenant_ids` predicates on every node/relationship pattern.

## Alternatives Rejected

- **Postgres-only recursive CTE graph**: Simpler operationally, but far less expressive and performant for variable-depth Cypher path queries, shortest-path blast-radius scoring, and graph algorithms at scale.
- **Direct connector writes to Neo4j without Postgres Outbox**: Creates dual-write consistency hazards between work items, audit logs, and topology state, and complicates full graph rebuilds.

## Consequences

- Neo4j can be completely rebuilt or migrated to Memgraph deterministically by replaying `graph_assertions` from Postgres.
- Multi-tenant graph isolation is structurally enforced in one auditable Go package (`cypherguard`).
