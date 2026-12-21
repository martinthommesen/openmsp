# ADR 0007: Zero-Trust Edge Gateway, Envelope Crypto-Shredding & Active-Standby Graph HA

- **Status:** Accepted (Post Red-Team Hardening)
- **Date:** 2026-12-21

## Context

An independent four-agent red-team review of the initial v0.1 architecture uncovered six production-critical hazards:
1. **Neo4j Community Edition HA SPOF**: Neo4j CE (GPLv3) is single-node only with no built-in clustering or online backups, while Memgraph HA requires proprietary Enterprise licensing.
2. **Shared MSP Blast-Radius Fail-Open**: Filtering Cypher blast-radius paths strictly by `$authorized_tenant_ids` hid JIT-restricted downstream client `CustomerFacingService` nodes on shared MSP clusters, returning `0 impacted services` to OPA.
3. **Outbox `BIGSERIAL` Skipped-Commit & Laptop `IndexedDB` Risks**: Out-of-order Postgres commits skip `BIGSERIAL` cursors; single global cursors miss mid-stream JIT backfills; and plaintext `IndexedDB` leaks client tickets on lost/deactivated technician laptops.
4. **GDPR Art. 17 vs. Immutable SHA-256 `audit_ledger`**: Plaintext PII inside hash-chained audit rows and Temporal histories blocks individual right-to-erasure and tenant offboarding purges.
5. **Untrusted Client-VPC Edge Workers**: Stock Temporal authorizes per-Namespace (`openmsp-system`), not per-TaskQueue, making direct `:7233` exposure to client-hosted Edge Workers unsafe.
6. **Prompt-Injection `confidence` Spoofing & Multi-Step Tier-3 Blast Accumulation**: Untrusted logs/commits can manipulate LLM confidence scores, and single-call ceilings allow cumulative alert-storm damage.

## Decision

1. **Dual Independent Neo4j CE Read-Model Projectors (`graph-a`, `graph-b`)**: Run 2+ standalone openCypher pods fed independently from Postgres `outbox_events` + compacted `graph_snapshots`, fronted by sub-second Go health-checked read failover. Reconcile multi-connector assertions via `graph_entity_aliases` + source authority rankings (`IaC > GitOps > Runtime`) and keep TTL-expired nodes included (`is_stale = true`) during outages.
2. **Privileged Anonymized Shared-Infra Blast-Radius Rollup**: `CypherGuard` traverses cross-tenant `:REALIZED_BY` edges (`object_tenant_id`) internally and returns redacted aggregate risk counts (`redacted_production_cfs_count`, `redacted_platinum_gold_cfs_count`, `redacted_vip_count`) alongside authorized details so OPA fails closed without leaking sibling client identities.
3. **`xid8` MVCC-Safe Outbox + Role-Split Windowed Sync**: Gate outbox cursor advancement on `tx_xid < pg_snapshot_xmin(pg_current_snapshot())`; use per-tenant cursor maps (`map<string, int64>`) + `store_epoch_id`; encrypt operator `IndexedDB` slices via non-extractable WebCrypto keys (holding JIT break-glass tenants strictly in RAM); and serve `client_requester` portals via SpiceDB-filtered `TanStack Query` RPCs.
4. **Envelope Crypto-Shredding & Sovereign AI Defaults**: Wrap per-subject 32-byte DEKs (`subject_encryption_keys`) under 1 OpenBao Transit KEK per Tenant, encrypt PII fields and Temporal `PayloadCodec` histories, store only pseudonymous IDs and RFC 8785 (JCS) canonical commitments in `audit_ledger` with external WORM Merkle anchors, standardize on in-cluster 1024d `bge-m3` embeddings (`hnsw.iterative_scan`), and default `llm_routing_policy` strictly to sovereign/in-cluster inference.
5. **Go mTLS `EdgeGateway` & Sandboxing**: Never expose Temporal `:7233` to Edge Workers. Terminate SPIFFE X.509 mTLS at a Go `EdgeGateway` pinned to one `(tenant_id, edge_zone)`, stream discovery/trace chunks directly to Go, enforce short `ScheduleToStartTimeout` + target revision preconditions, and enforce SSRF-safe cloud egress + key-bound CEL blueprint subtyping.
6. **Taint-Aware Server Pre-Flight, Sliding Tier-3 Budgets & `ALL`-Prod-CFS Four-Eyes Quorums**: Strip LLM confidence overrides when inputs carry untrusted external taint; enforce a sliding 1-hour Tier-3 CFS blast budget (pausing on VIP/Platinum SLAs); downgrade Change Freezes to Tier-2 human approval; enforce `ALL` impacted production CFS owner groups (`approver != requester`); and remove unaudited `platform_admin` JIT bypasses.

## Consequences

- OpenMSP achieves HA graph reads, GDPR Art. 17 cryptographic erasure, zero-trust private-VPC edge execution, and fail-closed shared-MSP blast-radius governance using 100% open-source infrastructure.
