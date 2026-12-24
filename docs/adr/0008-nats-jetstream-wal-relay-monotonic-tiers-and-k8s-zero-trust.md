# ADR 0008: NATS JetStream WAL Relay, Monotonic Autonomy Tiers, NIS2/GDPR PII Split & Kubernetes Zero-Trust

- **Status:** Accepted (Round-2 Zero-Trust Audit Hardening — v0.3)
- **Date:** 2026-12-21

## Context

A fresh four-agent Round-2 audit of the v0.2 contracts uncovered seven critical distributed-systems, security, compliance, and Kubernetes SRE refinements:
1. **Outbox `xid8` vs. `BIGSERIAL` Non-Monotonicity & Global `pg_snapshot_xmin` Freezes**: Because Postgres assigns `tx_xid` on the first write of a transaction and `BIGSERIAL` later on outbox insert, scalar sequence cursors still skip out-of-order commits, while `pg_snapshot_xmin` stalls real-time UI sync across all 200 tenants whenever any single transaction runs slowly.
2. **Missing "100% Human-Supervised Proposal" Autonomy Tier & Customer Lockbox**: Both `tier_1` and `tier_2` previously allowed unattended `low_risk_catalog` execution, MSP technicians could unilaterally approve client production CFS mutations, and dual-control JIT lacked a mandatory `client_admin` Customer Lockbox mode.
3. **Blind Email Lookup & NIS2/DORA Forensic Preservation Under GDPR Art. 17**: Per-subject DEK encryption without a blind index broke O(1) inbound support email and `TMF632 /individual` lookups, while free-text PII needed tokenization without allowing a rogue insider to erase sabotage forensic diffs.
4. **Human-Attested CMDB Entities vs. Short Connector TTLs**: Requiring short heartbeat TTLs on human-authored `CustomerFacingService`, `Agreement`, and non-IaC assets permanently tripped `has_stale_topology_hop` and disabled automation, while TMF638/639 CTK `POST -> immediate GET` tests raced asynchronous Neo4j projection.
5. **Offline Stolen-Laptop `IndexedDB` Exposure & `client_it_staff` Console Access**: Persisting WebCrypto `CryptoKey`s inside `IndexedDB` left cached slices readable offline on stolen laptops, while Enterprise/Client IT engineers (`client_it_staff`) needed visibility-filtered `StreamDeltas` without seeing `msp_internal` items.
6. **In-Process `BAAI/bge-m3` `OOMKilled` & AGPLv3 MinIO Friction**: `BAAI/bge-m3` (~2 GiB RSS) inside `768Mi` Effect-TS worker pods caused `OOMKilled`, and AGPLv3 MinIO created network-copyleft friction for commercial MSPs.
7. **In-Cluster Zero-Trust, Gateway API & Dev Ergonomics**: Helm needed built-in `k3d-dev` backing manifests, default-deny `NetworkPolicy`s isolating Neo4j `:7687` and Temporal `:7233`, Kubernetes `Gateway API` (`HTTPRoute`/`GRPCRoute`/`TLSRoute` SNI passthrough for `EdgeGateway`), and a canonical `Tiltfile`.

## Decision

1. **PostgreSQL Logical WAL (`pgoutput`) -> NATS JetStream Relay**: A Go WAL relay streams physical commit-LSN-ordered changes into **NATS JetStream** (Apache-2.0, `<30 MiB` RAM in `k3d-dev`, 3-node Raft in `production-ha`) using hierarchical wildcard subjects (`openmsp.<tenant_id>.<collection>`), deduplication headers, KV leader locks for single-writer `graph_snapshots` compaction, and native work-queue retries/DLQs for Temporal dispatch and TMF `/hub` delivery.
   A retained slot resumes at its last confirmed LSN. For a missing slot, the relay records a recovery marker, creates the replacement and publishes pending deliveries through a fixed high-water mark. A deferred trigger takes a transaction lock during commit and assigns each pending event a distinct position. The relay removes these references only after JetStream acknowledgement, so a restart can resume the same recovery. Overlap with the replacement slot is filtered by pending event ID. An interrupted acknowledgement can cause redelivery. Consumers must deduplicate event IDs beyond JetStream's deduplication window.
2. **Strictly Monotonic 4-Tier Autonomy Ladder + Client Prod Co-Sign + Customer Lockbox**:
   - `tier_0_observe` (read-only enrichment, zero mutating proposals)
   - `tier_1_supervised` (**100% Human-Supervised Proposals**, zero unattended `ALLOW_AUTO`)
   - `tier_2_catalog_autopilot` (untainted low-blast-radius catalog auto-exec; supervised state mutations)
   - `tier_3_autonomous` (bounded end-to-end auto-remediation within sliding 1-hour blast budget, pausing on taint, VIP/Platinum SLAs, or change freezes).
   - Add per-CFS `require_client_production_signoff` and two JIT dual-control modes (`msp_peer_dual_control` vs. `client_customer_lockbox`).
3. **Blind Email Index + Inline PII Tokenization + NIS2 Forensic Split**: Add tenant-peppered `email_hmac_sha256` (wiped on erasure) + `BatchResolveSubjects`; tokenize inline PII (`{{pii:<pseudonym>:<jwe>}}`) prior to DB/NATS/Neo4j/`bge-m3` persistence; encrypt operational forensic diffs under the **Tenant Transit KEK** (never Subject DEKs) with OpenBao Transit HMAC audit signing and a compliance hold window for privileged roles.
4. **Dual CMDB Freshness (`connector_heartbeat_ttl` vs. `human_attested`) + Direct `graph_snapshots` TMF638/639 Reads**: Human-authored business/non-IaC nodes remain valid across a configurable attestation review window (default 90d), and single-entity TMF638/639 REST reads query Postgres `graph_snapshots` directly for instant CTK read-your-writes consistency.
5. **Server-Held RAM Key Wrapping `IndexedDB` + `client_it_staff` Scoped `StreamDeltas`**: `IndexedDB` ciphertext is wrapped by a server-fetched session key held strictly in JS heap RAM (unreadable offline; JIT slices stay RAM-only), and `SyncService` streams `(tenant_id, SyncCollection)` JetStream cursors to both `msp_operator` and `client_it_staff` (filtering out `msp_internal` items and emitting synthetic `DELETE` tombstones on visibility downscopes).
6. **Dedicated `openmsp-embeddings` Service + Apache-2.0 SeaweedFS S3/WORM**: Run 1024d `BAAI/bge-m3` out-of-process via `OPENMSP_EMBEDDING_ENDPOINT` (HuggingFace TEI in prod; host Ollama / deterministic mock in `k3d-dev`) and standardize on **SeaweedFS** (Apache-2.0 S3 + Object Lock WORM) in `k3d-dev` / self-hosted prod alongside AWS S3 / GCS / Ceph RGW.
7. **Umbrella `k3d-dev` Backing Pods, Kubernetes `Gateway API`, Default-Deny `NetworkPolicy`s & Canonical `Tiltfile`**: Bundle lightweight `k3d-dev` backing workloads (with external DSN/Operator overrides for `production-ha`), route north-south HTTP/gRPC/mTLS via Kubernetes `Gateway API` (`TLSRoute` passthrough / L4 LB for `EdgeGateway`), lock east-west cluster traffic via default-deny `NetworkPolicy`s, and ship a root `Tiltfile` for `<1s` in-cluster live updates.

## Consequences

- Serializing the outbox commit phase trades write throughput for a recoverable global order. Online writes can continue throughout slot recovery. In addition, laptop offline caches are cryptographically inert without live auth, regulated customers get zero-auto Tier-1 and Customer Lockbox guarantees, and `helm install` + `tilt up` boots a complete, zero-trust Kubernetes stack out of the box.
