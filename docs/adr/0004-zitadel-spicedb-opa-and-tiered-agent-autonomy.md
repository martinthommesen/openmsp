# ADR 0004: Zitadel IAM, SpiceDB Zanzibar ReBAC, OPA Policy Gate & 4-Tier Agent Autonomy

- **Status:** Accepted
- **Date:** 2026-12-21

## Context

An MSP managing 100+ client organizations requires per-client OIDC/SAML/SCIM federation, fine-grained relationship permissions across providers/clients/teams/services, audited time-bounded operator break-glass access, and deterministic safety guardrails for AI agents executing MCP tools up to full autonomous remediation.

## Decision

1. **Zitadel for Multi-Org Authentication**: Bundled Go/Postgres-backed Zitadel manages B2B multi-tenant `Organizations`, OIDC, SAML 2.0, WebAuthn Passkeys, and SCIM provisioning—syncing identities into Postgres, SpiceDB, and Neo4j `:Identity` nodes without JVM realm-per-tenant memory overhead.
2. **SpiceDB for Zanzibar ReBAC**: All human, team, service-owner, and agent-principal access checks run through **SpiceDB** using `ZedToken` consistency tokens (preventing stale-permission reads) and **Caveats** (`jit_window_active` for time-bounded MSP break-glass elevation).
3. **OPA (Open Policy Agent / Rego v1) for Blast-Radius & Tier 0–3 Agent Governance**: Before any AI agent executes a tool, OpenMSP computes the target's Neo4j SID blast radius (impacted `CFS` count, SLA tier, VIP `Party` exposure, production status) and evaluates OPA policies enforcing four configurable autonomy tiers:
   - **Tier 0**: Auto-enrich & read-only diagnostics.
   - **Tier 1**: Auto-execute pre-approved low-blast-radius catalog runbooks.
   - **Tier 2**: Pause Temporal workflow on a human approval `Signal` routed to SpiceDB-authorized approvers when blast radius or risk is elevated.
   - **Tier 3**: Dynamically compose and execute end-to-end multi-step remediations across MCP connectors automatically unless blocked by explicit OPA `deny` rules.
4. **Model-Agnostic BYO-LLM**: `@effect/ai` abstracts frontier cloud APIs and self-hosted local inference (`vLLM` / `Ollama`) with per-tenant model routing and data-residency controls.

## Alternatives Rejected

- **Keycloak realm-per-tenant**: Higher JVM memory baseline and operational friction past hundreds of isolated client realms compared to Zitadel's native Postgres multi-org model.
- **Database JavaScript ACLs (ServiceNow model)**: Impossible to statically verify, unit-test, or share across human approvals and AI agent guardrails.

## Consequences

- Security policies are versioned, unit-tested (`opa test` and SpiceDB validation suites), and enforced identically across Web, CLI, TMF APIs, and AI Agents.
