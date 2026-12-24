# TM Forum Open Digital Architecture (ODA) & TMF Open API v5 Mapping (v1.0.1)

OpenMSP models its core domain ontology on **TM Forum SID** while using fast typed **Protobuf / ConnectRPC** internally and exposing a **TMF Open API v5** REST facade and a Helm-templated **ODA Canvas `v1beta4` `Component`** at the interoperability boundary.

---

## 1. Delivered TMF Open API v5 Surface & Supported Operations

When `controlPlane.tmfFacade.enabled=true` (default), the Go control plane mounts **11 implemented TMF Open API v5 resources**, their OpenAPI 3.0.3 discovery documents at `/openapi/tmf/TMF6xx-v5.0.0.oas.yaml` (plus lowercase aliases `/openapi/tmf/tmf6xx.yaml`), and per-API `/hub` CloudEvents webhook subscription endpoints. Unimplemented TMF specifications (`TMF634` Resource Catalog and `TMF651` Agreement Management) are intentionally omitted from both the OpenAPI registry and the ODA Canvas `Component` CRD.

| TMF Spec | Base Path (`/tmf-api/...`) | Supported HTTP Methods | Event Hub (`/hub`) & Sources | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **`TMF621`** Trouble Ticket | `/troubleTicket/v5/troubleTicket` | `GET` (list/by-ID), `POST`, `PATCH` | `TroubleTicketCreateEvent`, `TroubleTicketStatusChangeEvent` | Delegates writes to the unified Go command layer; `PATCH` supports RFC 7396 Merge-Patch & RFC 6902 JSON-Patch in one version-guarded transaction. |
| **`TMF632`** Party Management | `/partyManagement/v5/organization`, `/individual` | `GET` (list/by-ID) | Registered `/hub` | Supports O(1) blind-index email lookup (`?contactMedium.emailAddress=...`) via `email_hmac_sha256` without unwrapping Subject DEKs. |
| **`TMF633`** Service Catalog | `/serviceCatalogManagement/v5/serviceSpecification` | `GET` (list/by-ID) | Registered `/hub` | Serves published tenant-visible Layer-1/Layer-2 blueprints. |
| **`TMF635`** Usage Management | `/usageManagement/v5/usage` | `GET` (list/by-ID), `POST` | `UsageCreateEvent`, `UsageStateChangeEvent` | `POST` generates/retrieves immutable revisioned monthly usage statements signed with `X-OpenMSP-Transit-HMAC`. |
| **`TMF638`** Service Inventory | `/serviceInventory/v5/service` | `GET` (list/by-ID) | `ServiceCreateEvent`, `ServiceAttributeValueChangeEvent` | **Projection-backed discovery** reading directly from PostgreSQL `graph_snapshots` (synchronous read-your-writes after `TopologyService.AssertTopologyBatch` or `TMF641` fulfillment). Direct `POST`/`PATCH` on `/service` is not exposed; mutations flow through connectors, topology assertions, or `ServiceOrder` provisioners, which fan out graph-change webhook events to `/hub`. |
| **`TMF639`** Resource Inventory | `/resourceInventory/v5/resource` | `GET` (list/by-ID) | `ResourceCreateEvent`, `ResourceAttributeValueChangeEvent` | **Projection-backed discovery** reading directly from PostgreSQL `graph_snapshots` with graph-change webhook fan-out on `/resourceInventory/v5/hub`. Direct `POST`/`PATCH` on `/resource` is not exposed. |
| **`TMF641`** Service Ordering | `/serviceOrdering/v5/serviceOrder` | `GET` (list/by-ID), `POST` | `ServiceOrderCreateEvent`, `ServiceOrderStateChangeEvent` | `POST /tmf-api/serviceOrdering/v5/serviceOrder` creates a multi-item `ServiceOrder` (`1..N` `service_order_items` with `add`/`modify`/`delete`/`noChange` DAG actions) orchestrated by Temporal provisioners. |
| **`TMF642`** Alarm Management | `/alarmManagement/v5/alarm` | `GET` (list/by-ID) | `AlarmCreateEvent`, `AlarmStateChangeEvent`, `AlarmAckStateChangeEvent` | Alarms are ingested via `/ingest/v1/cloudevents` or `OperationsService.IngestAlarm` with active-alarm deduplication before ticket correlation. |
| **`TMF655`** Change Management | `/changeManagement/v5/changeRequest` | `GET` (list/by-ID), `POST`, `PATCH` | `ChangeRequestCreateEvent`, `ChangeRequestStatusChangeEvent` | Backed by work-item change records and GitOps/ArgoCD change correlation. |
| **`TMF656`** Service Problem | `/serviceProblemManagement/v5/serviceProblem` | `GET` (list/by-ID), `POST`, `PATCH` | `ServiceProblemCreateEvent`, `ServiceProblemStatusChangeEvent` | `POST`/`PATCH` (RFC 7396 & RFC 6902) route through the shared version-guarded command layer. |
| **`TMF669`** Party Role | `/partyRoleManagement/v5/partyRole` | `GET` (list/by-ID) | Registered `/hub` | Synchronized 1:1 with SpiceDB relationships so the ODA Canvas Security Controller (`secon`) can manage `OpenMSPPlatformAdmin`. |

### Additional TMF & ODA Architecture Notes

1. **Dual CMDB Freshness (`connector_heartbeat_ttl` vs. `human_attested`)**:
   - Discovered infrastructure uses short `connector_heartbeat_ttl` intervals (refreshed by recurring Temporal discovery schedules), whereas business-authored `CustomerFacingService`, `Agreement`, VIP `Party`, and non-IaC MSP assets use `human_attested` (default 90-day attestation window) so manual business topology never falsely trips outage-staleness gates.
2. **Helm-Templated ODA Canvas `v1beta4` Component & Gating**:
   - Rendered dynamically via `deploy/helm/openmsp/templates/oda-component.yaml` (and mirrored 1:1 in `deploy/oda-canvas/openmsp-oda-component.yaml`) **only** when both `global.odaCanvas.emitComponentCRD: true` and `controlPlane.tmfFacade.enabled: true`. Disabling `controlPlane.tmfFacade.enabled` suppresses the ODA `Component` manifest so the cluster never advertises an inactive TMF facade.
   - Supports both `global.iam.mode: "bundled-zitadel"` (with `zitadel.deployInCluster: true`, or external OIDC issuer + JWKS when `false`) and `global.iam.mode: "external-oda-canvas"`.
3. **Internal Contract Checks vs. Formal TM Forum Certification**:
   - OpenMSP ships an automated internal Go TMF v5 contract and smoke test suite (`internal/server/tmf_ctk_conformance_test.go`) covering polymorphic `@type`/`@schemaLocation` metadata, RFC 6902/7396 PATCH validation, OpenAPI discovery parity across all 11 advertised ODA URLs, and `/hub` delivery checks.
   - These automated repository tests are **internal engineering conformance checks** and do **not** represent formal independent **TM Forum Open API Certification (official CTK accreditation)**—especially for `TMF638`/`TMF639`, which intentionally operate as projection-backed read/discovery + event-hub surfaces rather than mutable CRUD stores.

---

## 2. Strictly Monotonic 4-Tier Autonomy Ladder <-> TMF Autonomous Levels

| OpenMSP Autonomy Tier | TMF Autonomous Level | Execution Behavior in OpenMSP |
| :--- | :--- | :--- |
| **`disabled`** | **L0–L1** Manual / Assisted | Deterministic routing and SLA stopwatches only; zero AI agent execution. |
| **`tier_0_observe`** | **L2** Partial Autonomous | Agent runs read-only diagnostics, Neo4j blast-radius & GitOps `TMF655` correlation, and `bge-m3` RAG enrichment—zero mutating tool proposals. |
| **`tier_1_supervised`** | **L2.5** 100% Human-Supervised | Agent investigates and stages ready-to-run remediation cards; **100% of mutating tools pause on `REQUIRE_HUMAN_APPROVAL`** (zero unattended `ALLOW_AUTO`). |
| **`tier_2_catalog_autopilot`** | **L3** Conditional Autonomous | Agent auto-executes untainted, pre-approved `low_risk_catalog` actions on non-elevated targets; pauses on `state_mutation` or elevated blast radius. |
| **`tier_3_autonomous`** | **L4+** Bounded High Autonomous | Agent composes and auto-executes untainted multi-step remediations within the tenant's sliding 1-hour blast budget (`max(1, impacted_cfs)` units/call), pausing on VIP/Platinum SLAs, taint, stale hops, or change freezes, and hard-blocked by explicit OPA `deny` rules. |
