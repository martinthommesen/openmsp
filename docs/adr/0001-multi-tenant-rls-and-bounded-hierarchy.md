# ADR 0001: Bounded Multi-Tenant Hierarchy, Postgres RLS & 2-Layer Blueprints

- **Status:** Accepted
- **Date:** 2026-12-21

## Context

ServiceNow originally targeted single-enterprise internal IT and later bolted on recursive N-level "Domain Separation" alongside runtime database DDL mutations and JavaScript `Business Rules`. That combination caused unpredictable override resolution, fragile upgrades, and accidental cross-tenant leakage for Managed Service Providers (MSPs). OpenMSP must serve **both** MSPs (1 operator managing 1..N client organizations) and internal Enterprise IT (1 organization with 1..N subsidiaries/business units) from a single clean kernel without PSA billing bloat in v1.

## Decision

1. **Bounded Hierarchy (`Provider -> Tenant Org -> Sub-Unit`)**: Every OpenMSP deployment models a top-level `Provider` managing one or more `Tenant` organizations (and optional `Sub-Unit` departments/sites). Single-enterprise IT deployments simply operate as 1 `Provider` with 1..N `Tenant` business units.
2. **Hard Database Isolation via PostgreSQL Row-Level Security (RLS)**: Every tenant-scoped table runs under a dedicated `openmsp_app` (`NOSUPERUSER NOBYPASSRLS`) role, enforces composite `(tenant_id, id)` foreign keys, and applies mandatory `FORCE ROW LEVEL SECURITY` read/write policies bound to transaction-local GUCs (`SET LOCAL app.write_tenant_id`, `app.authorized_tenant_ids`, `app.current_actor_uri`, `app.current_actor_role`).
3. **Opinionated Kernel + Key-Bound 2-Layer CEL Blueprints**: Core entities use fixed relational columns plus JSONB extension payloads validated against versioned `effect/Schema` / JSON Schema **Blueprints** paired with side-effect-free **CEL** expressions. Layer-2 overrides bind to `(provider_id, blueprint_key)` with structural subtype checks so upstream MSP upgrades never orphan client patches.

## Alternatives Rejected

- **Unlimited N-level recursive domain trees**: Introduces O(depth) override resolution ambiguity and complex query planners with minimal real-world benefit over a bounded hierarchy + SpiceDB team relationships.
- **Database- or Schema-per-Tenant isolation**: Degrades cross-client MSP triage queues (`50,000+` active items across `200` clients) into expensive federated fan-out queries.
- **Dynamic Meta-Table Engine ("Modern Glide")**: Mutating Postgres DDL dynamically from browser admins recreates ServiceNow's migration and indexing fragility.

## Consequences

- Cross-client MSP triage queries run in milliseconds over single indexed tables while client portals and AI agent sessions are strictly fenced at the Postgres storage layer.
- Blueprint upgrades roll out deterministically across hundreds of client tenants without merge-script breakage.
