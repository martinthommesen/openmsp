# TM Forum Open Digital Architecture (ODA) & CTK-Grade v5 Mapping

OpenMSP adopts **TM Forum Open Digital Architecture (ODA)** and the **Information Framework (SID)** as its core domain ontology while keeping internal execution ultra-fast through typed **Protobuf / ConnectRPC** and delivering **CTK-grade TMF Open API v5** compliance and **ODA Canvas `v1beta4` Component** deployment at the boundary.

---

## 1. CTK-Grade TMF Open API v5 Semantics

To ensure OpenMSP passes TM Forum Conformance Test Kits (CTKs) and integrates cleanly with enterprise/telco OSS/BSS ecosystems without polluting internal UI sync speed:

1. **Multi-Item `TMF641` ServiceOrder Decomposition**:
   - A `ServiceOrder` (`work_items` where `kind = 'service_order'`) decomposes into `1..N` **`service_order_items`** rows, each carrying its own `item_id`, `action` (`add` | `modify` | `delete` | `noChange`), canonical TMF641 item state (`acknowledged`, `inProgress`, `pending`, `held`, `completed`, `failed`, `cancelled`, `assessingCancellation`, `pendingCancellation`), `relies_on_item_ids` DAG dependencies, blueprint validation, and target `TMF638` `CustomerFacingService` inventory URI.
   - Order-level lifecycle state computes deterministically (`completed`, `partial`, `failed`, `inProgress`, etc.) across child order items via a parent Temporal workflow spawning child item fulfillment workflows.
2. **Orthogonal `TMF642` Alarm Lifecycle vs. Acknowledge State**:
   - `signals_alarms` strictly separates `alarm_state` (`raised` | `updated` | `cleared`) from `ack_state` (`unacknowledged` | `acknowledged` + `ack_actor_uri`, `ack_at`), includes mandatory `probable_cause`, `is_root_cause`, `correlated_alarm_ids`, and `SEVERITY_LEVEL_CLEARED`, ensuring metric updates never overwrite operator acknowledgements.
3. **Per-Kind Canonical TMF v5 State Machines & Attributes**:
   - **`TMF621` TroubleTicket**: `acknowledged`, `rejected`, `inProgress`, `held`, `pending`, `resolved`, `closed`, `cancelled` + persisted `statusChangeHistory[]` & `statusChangeReason` (driving `TMF651` SLA pause/resume clocks on `held`/`pending`).
   - **`TMF655` ChangeRequest**: `scheduled`, `inProgress`, `completed`, `aborted`, `cancelled`, `closed` + first-class `planned_start_at`, `planned_end_at`, `actual_start_at`, `actual_end_at`, `change_type`, `risk_level`.
   - **`TMF656` ServiceProblem**: `acknowledged`, `rejected`, `inProgress`, `held`, `pending`, `resolved`, `closed`, `cancelled` + `underlying_alarm_ids`, `associated_ticket_ids`, `root_cause_resource_uris`, and **Cross-Tenant Master Problem -> Child Ticket Swarming** fan-out.
4. **Stateful `/hub` Event Subscription & Delivery Engine**:
   - Every exposed TMF v5 API supports `POST /{api}/v5/hub` and `DELETE /{api}/v5/hub/{id}` backed by `tmf_hub_subscriptions` and `tmf_webhook_deliveries` (with TMF query filter evaluation, OpenBao-referenced HMAC signing secrets, exponential retry schedules, and dead-letter queueing).
5. **REST v5 Query, Pagination & Patch Semantics**:
   - The Go TMF v5 Facade natively implements `?offset=N&limit=M` with `X-Total-Count` and `X-Result-Count` headers, `?fields=` attribute projection, RFC 6902 JSON Patch & RFC 7386 Merge Patch, and polymorphic `@type` / `@baseType` / `@schemaLocation` serialization.

---

## 2. Shared MSP Infrastructure & Anonymized Cross-Tenant Blast Radius

In MSP deployments, a shared provider `:ResourceFacingService` or `:Resource` (`tenant_id = provider_root_tenant_id`) can realize dozens of client `:CustomerFacingService` nodes across tenant boundaries via explicit `object_tenant_id`-qualified `:REALIZED_BY` assertions.

To prevent **both** cross-tenant identity leaks **and** fail-open blast-radius blindness:
- **Client Portal Queries**: Strictly fenced to `{tenant_id: $client_tenant_id}`—clients see their `:CustomerFacingService` health and `TMF651` SLA compliance without visibility into underlying shared MSP nodes or sibling clients.
- **Privileged Anonymized Blast-Radius Rollup (`CypherGuard`)**: When an MSP operator or system evaluates blast radius on a shared provider resource, `CypherGuard` traverses all downstream `:REALIZED_BY` edges internally and returns:
  1. Full `ImpactedCustomerService` details (including `tenant_id`) for every tenant currently in the caller's `$authorized_tenant_ids`, **plus**
  2. An `AnonymizedBlastRadiusSummary` (`redacted_tenant_count`, `redacted_production_cfs_count`, `redacted_platinum_gold_cfs_count`, `redacted_vip_count`) for unauthorized/JIT-restricted tenants.
- **OPA Fail-Closed Invariant**: OPA evaluates the union of authorized + redacted counters (so a shared cluster backing 14 JIT-restricted production Platinum clients is never treated as `0 impacted services`!) and forbids tenant-scoped AI agents from mutating `provider_root_tenant_id` resources.

---

## 3. ODA Canvas `v1beta4` & Offline Air-Gapped Readiness

- OpenMSP ships a compliant `oda.tmforum.org/v1beta4` `Component` manifest ([openmsp-oda-component.yaml](../../deploy/oda-canvas/openmsp-oda-component.yaml)) serving **offline, container-bundled OpenAPI v5 specifications** (`http://openmsp-control-plane.openmsp.svc.cluster.local:8080/openapi/tmf/...`) so air-gapped enterprise/telco ODA Canvas API Operators never depend on external `raw.githubusercontent.com` URLs.
- Supports both **Bundled Zitadel** (standalone Kubernetes deployments) and **External ODA Canvas IdP Mode** (`global.iam.mode: external-oidc` federating directly with the Canvas Identity Operator & `TMF669` `partyrole` API).
