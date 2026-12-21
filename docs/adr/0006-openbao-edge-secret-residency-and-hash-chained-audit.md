# ADR 0006: OpenBao Leases, Edge-Local Secret Residency & SHA-256 Hash-Chained Audit Ledger

- **Status:** Accepted
- **Date:** 2026-12-21

## Context

Because MSP platforms hold high-privilege GitOps, CI/CD, IaC, and observability credentials across dozens or hundreds of client organizations—and Tier-3 agents can execute automated remediations—an MSP platform is a prime supply-chain target. Centralizing raw client VPC credentials or relying on mutable SQL audit tables creates unacceptable blast radius and repudiation risk.

## Decision

1. **OpenBao (Linux Foundation Vault Fork) for Cloud Connector Leases**: Central SaaS/cloud connector secrets reside in tenant-namespaced OpenBao mounts. Temporal activities acquire short-lived, scoped leases via `Effect.scoped` layers and never persist plaintext credentials in Postgres, workflow histories, or logs.
2. **Edge-Local Secret Residency**: Private client infrastructure credentials remain physically inside the client's VPC (local Kubernetes Secrets / client Vault) and are resolved locally by the outbound-only mTLS Temporal Edge Worker. OpenMSP's central database stores only opaque logical handles (`edge-secret://<name>`).
3. **Immutable SHA-256 Hash-Chained Audit Ledger**: Every human mutation, JIT break-glass elevation, OPA policy evaluation, and Tier 0–3 MCP tool call appends an immutable row to `audit_ledger` in Postgres (`entry_hash = SHA256(tenant_id || seq || prev_hash || canonical_payload)`), protected by append-only SQL triggers and linked via W3C OpenTelemetry `trace_id`.

## Alternatives Rejected

- **Storing encrypted private VPC credentials in the central MSP Postgres DB**: Exposes every client's internal network keys if a central master key is ever compromised.
- **Mutable standard audit log tables**: Fails cryptographic non-repudiation requirements for regulated MSP clients and Tier-3 autonomous agent forensics.

## Consequences

- Compromising or inspecting central control-plane storage yields zero private VPC credentials, and any tampering with historical audit rows breaks cryptographic hash-chain verification immediately.
