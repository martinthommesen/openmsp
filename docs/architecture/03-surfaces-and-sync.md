# Surfaces, NATS JetStream Sync & Offline-Inert Browser Cache (v1.0.1)

---

## 1. Role-Split Surfaces & Visibility-Scoped Local-First Sync

1. **Operator Command Console (`msp_operator` & `client_it_staff` -> `TanStack DB` via Authoritative Snapshot + NATS JetStream)**:
   - Serves both cross-tenant MSP technicians and single-tenant Enterprise / Client IT engineers (`client_it_staff`) with `<16ms` local-first triage over an authoritative SQL working-set snapshot (`SyncService.BootstrapSyncSnapshot`) followed seamlessly by live JetStream deltas.
   - **Fail-Closed Production Runtime**: Production web images build with `VITE_OPENMSP_DEMO_MODE=false` (`deploy/docker/Dockerfile.web`). Embedded demo fixtures are loaded only when explicitly opted in via `VITE_OPENMSP_DEMO_MODE=true`; HTTP `503` or offline outages surface explicit retryable error states while preserving unsent drafts without minting synthetic ticket IDs.
   - **3-Tier Visibility Enforcement & Synthetic Downscope Tombstones**: For `client_it_staff`, `SyncService.StreamDeltas` strips all `VISIBILITY_TIER_MSP_INTERNAL` entities and emits an immediate synthetic `DELTA_KIND_DELETE` tombstone whenever an item's visibility transitions from `tenant_internal`/`public_requester` to `msp_internal`.
   - **Offline-Inert Encrypted `IndexedDB` Cache**: `IndexedDB` working-set slices and cursors are committed atomically per `(actor_id, epoch, tenant_id)` batch and encrypted using a session key **fetched from the Go Control Plane over authenticated TLS and held strictly in JS heap RAM** (never persisted as a WebCrypto `CryptoKey` in `IndexedDB`!), plus Web Locks leader-tab coordination (with polling fallback when Web Locks are unavailable) and monotonic entity `version` checks. An offline stolen laptop has zero decryption key material on disk, and JIT break-glass tenant slices (`ephemeral_ram_only = true`) never touch `IndexedDB` at all.
2. **White-Label Client Portal (`client_requester` & `client_approver` -> `TanStack Query` RPCs)**:
   - Uses standard ConnectRPC methods backed by dedicated `'client_requester'` and `'client_approver'` PostgreSQL RLS scope modes, 2-phase verified S3 attachments (`CreateAttachmentUploadUrl` -> `ConfirmAttachmentUpload` -> `CreateAttachmentDownloadUrl`), and `PartyService.BatchResolveSubjects` for PII hydration.
3. **Go `openmsp` CLI & Canonical Persistent `k3d` + `Tiltfile` Dev Workflow (vs. Disposable Smoke)**:
   - **Persistent local development (`openmsp dev up`)**: Prints and guides the persistent in-cluster setup (`k3d cluster create --config deploy/k3d/k3d-cluster.yaml` followed by `tilt up` against the root [`Tiltfile`](../../Tiltfile), which auto-creates the `openmsp` namespace and rebuilds read-only containers on source changes) with a single clash-free `127.0.0.1` port map:
     - `http://localhost:8080` — Control Plane ConnectRPC, SCIM 2.0 & TMF Open API v5 (Tilt port-forward)
     - `http://localhost:9090/metrics` — Isolated internal Prometheus metrics (Tilt port-forward)
     - `http://localhost:5173` — Operator Command Console & Client Portal (`openmsp-web` via Tilt port-forward)
     - `http://localhost:8333` — SeaweedFS S3 presigned attachment endpoint (Tilt port-forward)
     - `127.0.0.1:8088` / `127.0.0.1:8443` / `127.0.0.1:7443` — k3d loadbalancer HTTP / HTTPS / Edge mTLS NodePort (`30443`)
   - **Disposable end-to-end smoke verification (`openmsp dev smoke` / `./scripts/k3d-smoke.sh`)**: Builds all 5 images, provisions an ephemeral cluster on randomized ports (or a clearly labeled `[DOCKER-FALLBACK]` topology consuming the exact Helm-rendered env and args on hosts without `/proc/sys/kernel/keys`), verifies readiness, nonzero Prometheus gauges, SCIM, On-Call, TMF v5, and Web CSP headers, and tears everything down on exit.

---

## 2. Composite `(tenant_id, SyncCollection)` Snapshots, Cursors & Typed Envelopes

- Cold starts, newly subscribed collections (`last_jetstream_seq = 0`), and `RESET_REQUIRED` epoch transitions bootstrap from `SyncService.BootstrapSyncSnapshot` returning an authoritative SQL working-set snapshot paired with exact per-`(tenant_id, collection)` watermark cursors and `store_epoch_id`.
- Clients pass `repeated ScopeCollectionCursor cursors` (`{ tenant_id, collection, last_jetstream_seq }`) plus `expected_store_epoch_id` to `SyncService.StreamDeltas`, ensuring each `(tenant_id, collection)` replays from its own exact boundary without skipping older collections.
- Stream deltas carry explicit typed envelopes (`RECORD_FULL`, `RECORD_POINTER` hydrated prior to delivery or via point `GetWorkItem`, and `SLA_TIMER_UPDATE` with normalized timer kinds) routed through one shared monotonic version-aware browser projector.

---

## 3. `@openmsp/ui` 100% StyleX Design System & Scoped Portal Branding (ADR 0009)

- **Zero Global `.css` Files**: All tokens (`tokens.stylex.ts`), light/dark themes (`themes.stylex.ts`), and zero-dependency Modern HTML5 primitives (`ModalDialog` `<dialog closedby="any">`, `SortableTh` `<th aria-sort>`, `ResponsiveTableRegion`, `Button`, `StatusBadge`) live in `@openmsp/ui` and compile at build time via `@stylexjs/unplugin/vite` (`@layer` atomic CSS).
- **Invariant SRE Console vs. Scoped White-Label Portal**: The Operator Command Console uses a fixed light/dark SRE palette, while runtime `WhiteLabelConfig.primaryColorHex` values are validated via Effect `Schema`, quantized to 8-bit `#RRGGBB` before WCAG `4.5:1` contrast verification, and scoped strictly to the Client Self-Service Portal container via StyleX dynamic style functions.
