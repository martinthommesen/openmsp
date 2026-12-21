# Surfaces, NATS JetStream Sync & Offline-Inert Browser Cache (v0.3)

---

## 1. Role-Split Surfaces & Visibility-Scoped Local-First Sync

1. **Operator Command Console (`msp_operator` & `client_it_staff` -> `TanStack DB` via NATS JetStream)**:
   - Serves both cross-tenant MSP technicians and single-tenant Enterprise / Client IT engineers (`client_it_staff`) with `<16ms` local-first triage over a 30-day windowed active working set.
   - **3-Tier Visibility Enforcement & Synthetic Downscope Tombstones**: For `client_it_staff`, `SyncService.StreamDeltas` strips all `VISIBILITY_TIER_MSP_INTERNAL` entities and emits an immediate synthetic `DELTA_KIND_DELETE` tombstone whenever an item's visibility transitions from `tenant_internal`/`public_requester` to `msp_internal`.
   - **Offline-Inert Encrypted `IndexedDB` Cache**: `IndexedDB` working-set slices are encrypted using a session key **fetched from the Go Control Plane over authenticated TLS and held strictly in JS heap RAM** (never persisted as a WebCrypto `CryptoKey` in `IndexedDB`!), plus Web Locks leader-tab coordination and entity `version` monotonicity checks. An offline stolen laptop has zero decryption key material on disk, and JIT break-glass tenant slices (`ephemeral_ram_only = true`) never touch `IndexedDB` at all.
2. **White-Label Client Portal (`client_requester` & `client_approver` -> `TanStack Query` RPCs)**:
   - Uses standard ConnectRPC methods backed by dedicated `'client_requester'` and `'client_approver'` PostgreSQL RLS scope modes, 2-phase verified S3 attachments (`CreateAttachmentUploadUrl` -> `ConfirmAttachmentUpload` -> `CreateAttachmentDownloadUrl`), and `PartyService.BatchResolveSubjects` for PII hydration.
3. **Go `openmsp` CLI & Canonical `Tiltfile` In-Cluster Loop**:
   - `openmsp dev up` creates the `127.0.0.1`-bound `k3d` cluster (preserving k3d's native Linux/macOS `host.k3d.internal` bridge routing) and invokes **`tilt up`** against the root [`Tiltfile`](../../Tiltfile) for `<1s` in-cluster live updates.

---

## 2. Composite `(tenant_id, SyncCollection)` JetStream Cursors

- Clients pass `repeated ScopeCollectionCursor cursors` (`{ tenant_id, collection, last_jetstream_seq }`) plus `expected_store_epoch_id`.
- Subscribing a panel solely to `SYNC_COLLECTION_ALARMS` advances only `(tenant_id, ALARMS)` without skipping `WORK_ITEMS` or `APPROVALS` sequences.
- Newly granted JIT scopes omit cursors (`last_jetstream_seq = 0`), triggering an atomic Postgres working-set snapshot at the current NATS JetStream subject sequence followed seamlessly by live JetStream messages.
