# ADR 0001: Bounded Multi-Tenant Hierarchy, Postgres RLS & 2-Layer Blueprints

- **Status:** Accepted
- **Date:** 2026-12-21

## Context

ServiceNow originally targeted single-enterprise internal IT and later bolted on recursive N-level "Domain Separation" alongside runtime database DDL mutations and JavaScript `Business Rules`. That combination caused unpredictable override resolution, fragile upgrades, and accidental cross-tenant leakage for Managed Service Providers (MSPs). OpenMSP must serve **both** MSPs (1 operator managing 1..N client organizations) and internal Enterprise IT (1 organization with 1..N subsidiaries/business units) from a single clean kernel without PSA billing bloat in v1.

## Decision

1. **Bounded Hierarchy (`Provider -> Tenant Org -> Sub-Unit`)**: Every OpenMSP deployment models a top-level `Provider` managing one or more `Tenant` organizations (and optional `Sub-Unit` departments/sites). Single-enterprise IT deployments simply operate as 1 `Provider` with 1..N `Tenant` business units.
2. **Hard Database Isolation via PostgreSQL Row-Level Security (RLS)**: Every tenant-scoped table carries a non-null `tenant_id` enforced by mandatory `FORCE ROW LEVEL SECURITY` policies bound to per-transaction session settings (`app.current_tenant_id`, `app.authorized_tenant_ids`).
3. **Opinionated Kernel + 2-Layer Versioned Blueprints**: Core entities (`tenants`, `blueprints`, `graph_assertions`, `signals_alarms`, `work_items`, `sla_policies`, `agent_executions`, `knowledge_entries`, `audit_ledger`) use fixed relational columns plus JSONB extension payloads validated against versioned `effect/Schema` / JSON Schema **Blueprints**. Blueprints support strictly 2 inheritance layers (`Provider Template -> Tenant Patch`) and declarative GitOps reconciliation—never executable imperative SQL/DB scripts.

## Alternatives Rejected

- **Unlimited N-level recursive domain trees**: Introduces O(depth) override resolution ambiguity and complex query planners with minimal real-world benefit over a bounded hierarchy + SpiceDB team relationships.
- **Database- or Schema-per-Tenant isolation**: Degrades cross-client MSP triage queues (`50,000+` active items across `200` clients) into expensive federated fan-out queries.
- **Dynamic Meta-Table Engine ("Modern Glide")**: Mutating Postgres DDL dynamically from browser admins recreates ServiceNow's migration and indexing fragility.

## Consequences

- Cross-client MSP triage queries run in milliseconds over single indexed tables while client portals and AI agent sessions are strictly fenced at the Postgres storage layer.
- Blueprint upgrades roll out deterministically across hundreds of client tenants without merge-script breakage.
