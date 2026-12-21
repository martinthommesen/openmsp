# Surfaces, Role-Split Local-First Sync & Laptop Data Security

OpenMSP delivers **three coordinated surfaces** while preventing intra-tenant requester data leaks, `BIGSERIAL` MVCC skipped-commit anomalies, and offline laptop `IndexedDB` exposure.

---

## 1. Role-Split Sync Architecture (Operators vs. Client Requesters)

Inside a client organization, an end-user `client_requester` must **only** see tickets they requested, watch, or manage—never sibling employees' HR/security tickets or `msp_internal` diagnostics.

OpenMSP splits browser data delivery cleanly by role:

1. **Operator Command Console (`triage_operations` holders -> `TanStack DB` Windowed Delta Sync)**:
   - Syncs a **windowed active working set** (all open/active work items, active `TMF642` alarms, pending `approval_requests`, and `CFS` health, plus last 30 days of recently closed items; cold historical archives query Postgres/server search on demand).
   - Uses **typed Protobuf `oneof` deltas** (preserving 64-bit integer precision and generated TypeScript types).
   - **WebCrypto Disk Protection & Ephemeral JIT**: Persisted `IndexedDB` working sets are encrypted via non-extractable session-bound **WebCrypto `AES-GCM`** keys rotated against short-lived Zitadel session leases (auto-wiped on `401`/logout/lease expiry). Any **JIT Break-Glass** tenant slice is flagged `ephemeral_only = true` and held strictly in browser RAM (`TanStack DB` in-memory collection—never written to `IndexedDB`!).
2. **White-Label Client Portal (`client_requester` / `client_approver` -> SpiceDB-Filtered `TanStack Query` RPCs)**:
   - Uses standard ConnectRPC queries (`ListWorkItems`, `GetWorkItem`, `ResolveEffectiveCatalog`, `DecideApprovalRequest`) where Go intersects `SpiceDB LookupResources` (`work_item#view`) with requester-aware PostgreSQL RLS (`visibility IN ('public_requester', 'tenant_internal')`), guaranteeing zero cross-employee or `msp_internal` leakage.
3. **Go `openmsp` CLI & In-Cluster Kubernetes Dev Loop**:
   - `openmsp dev up` provisions the local `127.0.0.1`-bound `k3d` cluster, runs the idempotent Go `openmsp-bootstrap` Job, and launches Tilt/Skaffold live-container sync so Go, Effect-TS, and TanStack always run **100% in-cluster** with authentic Kubernetes & ODA Canvas parity.

---

## 2. Gapless `xid8` MVCC Outbox & Per-Scope Cursor Vectors

PostgreSQL `BIGSERIAL` allocates sequence numbers *before* commit, meaning concurrent transactions (`Tx 101` committing before `Tx 100`) cause naive `WHERE sync_seq > 101` queries to permanently skip `100`.

OpenMSP guarantees **zero skipped events** across out-of-order commits, mid-session JIT elevations, caveat expirations, and Disaster Recovery:

1. **MVCC Snapshot Frontier (`tx_xid xid8`)**:
   - Every `outbox_events` row records `tx_xid xid8 NOT NULL DEFAULT pg_current_xact_id()` alongside `sync_seq`.
   - `SyncService.StreamDeltas` only advances the high-water cursor up to `tx_xid < pg_snapshot_xmin(pg_current_snapshot())` (the lowest in-flight transaction ID), holding back out-of-order higher `sync_seq` rows until earlier in-flight transactions commit or abort.
2. **Per-Scope Cursor Map (`map<string, ScopeCursor>`)**:
   - Clients send `{ tenant_id -> last_safe_sync_seq }` plus `store_epoch_id`.
   - When an operator activates JIT break-glass on Tenant C mid-stream, `scope_cursors["tenant-c"]` is absent (`0`), triggering an atomic initial working-set snapshot backfill for Tenant C followed seamlessly by live deltas.
   - If `since_sync_seq` falls behind the 72-hour partitioned `outbox_events` retention watermark—or if `store_epoch_id` changes after a Postgres PITR restore—the server emits `DELTA_KIND_RESET_REQUIRED`, triggering clean local collection re-hydration.
3. **Wall-Clock JIT Caveat Expiry Timers**:
   - Because SpiceDB `jit_window_active(now, expires_at, ...)` expiry does not mutate tuples or advance `ZedToken`, Go `SyncService` registers exact deadline timers for every active JIT grant on the stream and pushes `DELTA_KIND_TOMBSTONE_SCOPE` at `expires_at` on the dot.
