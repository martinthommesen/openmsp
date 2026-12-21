# TM Forum Open Digital Architecture (ODA) & CTK-Grade v5 Mapping (v0.3)

OpenMSP models its core domain ontology on **TM Forum SID** while using fast typed **Protobuf / ConnectRPC** internally and exposing **CTK-grade TMF Open API v5** endpoints and a Helm-templated **ODA Canvas `v1beta4` `Component`** at the interoperability boundary.

---

## 1. CTK-Grade TMF Open API v5 & Synchronous Read-Your-Writes

1. **Multi-Item `TMF641` ServiceOrder Decomposition (`service_order_items`)**:
   - Every `ServiceOrder` decomposes into `1..N` `service_order_items` rows keyed by `item_code` with `order_action` (`add` | `modify` | `delete` | `noChange`), canonical TMF641 item state, `relies_on_item_codes` DAG dependencies, and `TransitionServiceOrderItem` RPCs updating target `TMF638` `CustomerFacingService` inventory.
2. **Synchronous `TMF638` / `TMF639` CTK Read-Your-Writes via `graph_snapshots`**:
   - Standard TMF638/639 CTKs execute `POST /service -> immediate GET /service/{id} -> PATCH -> immediate GET` without custom consistency headers. The Go TMF v5 Facade serves single-entity `GET`/`LIST` inventory queries directly from PostgreSQL **`graph_snapshots`** (guaranteed synchronous read-your-writes!) while delegating multi-hop blast-radius and dependency traversals to the Active-Standby Neo4j projectors.
3. **Dual CMDB Freshness (`connector_heartbeat_ttl` vs. `human_attested`)**:
   - Discovered infrastructure uses short `connector_heartbeat_ttl` intervals, whereas business-authored `CustomerFacingService`, `Agreement`, VIP `Party`, and non-IaC MSP assets use `human_attested` (default 90-day attestation window) so manual business topology never falsely trips outage-staleness gates after 1 hour.
4. **`TMF632` Individual/Organization + Blind Email Lookup & `TMF669` `party_roles`**:
   - `subject_encryption_keys` maintains a tenant-peppered `email_hmac_sha256` blind index (wiped on GDPR Art. 17 erasure), enabling O(1) `GET /tmf-api/partyManagement/v5/individual?contactMedium.emailAddress=...` and inbound email sender lookup without unwrapping per-subject DEKs.
   - `party_roles` persists `TMF669` role resources synchronized 1:1 with SpiceDB relationships so the ODA Canvas Security Controller (`secon`) can onboard `OpenMSPPlatformAdmin` cleanly.
5. **Canonical TMF v5 Event Names & Per-API `/hub` Subscriptions**:
   - Emits exact TMF v5 event names (`TroubleTicketStatusChangeEvent`, `ChangeRequestStatusChangeEvent`, `AlarmCreateEvent`, `AlarmAckStateChangeEvent`, `ServiceOrderStateChangeEvent`, `ServiceProblemStatusChangeEvent`, `ServiceAttributeValueChangeEvent`) routed via NATS JetStream to `tmf_hub_subscriptions` & `tmf_webhook_deliveries`.
6. **Helm-Templated ODA Canvas `v1beta4` Component & External IdP Mode**:
   - Rendered dynamically via `deploy/helm/openmsp/templates/oda-component.yaml` when `global.odaCanvas.emitComponentCRD: true` (using release/namespace-aware URLs and Canvas path prefixes), supporting both `global.iam.mode: "bundled-zitadel"` and `global.iam.mode: "external-oda-canvas"`.

---

## 2. Strictly Monotonic 4-Tier Autonomy Ladder <-> TMF Autonomous Levels

| OpenMSP Autonomy Tier | TMF Autonomous Level | Execution Behavior in OpenMSP |
| :--- | :--- | :--- |
| **`disabled`** | **L0–L1** Manual / Assisted | Deterministic routing and SLA stopwatches only; zero AI agent execution. |
| **`tier_0_observe`** | **L2** Partial Autonomous | Agent runs read-only diagnostics, Neo4j blast-radius & GitOps `TMF655` correlation, and `bge-m3` RAG enrichment—zero mutating tool proposals. |
| **`tier_1_supervised`** | **L2.5** 100% Human-Supervised | Agent investigates and stages ready-to-run remediation cards; **100% of mutating tools pause on `REQUIRE_HUMAN_APPROVAL`** (zero unattended `ALLOW_AUTO`). |
| **`tier_2_catalog_autopilot`** | **L3** Conditional Autonomous | Agent auto-executes untainted, pre-approved `low_risk_catalog` actions on non-elevated targets; pauses on `state_mutation` or elevated blast radius. |
| **`tier_3_autonomous`** | **L4+** Bounded High Autonomous | Agent composes and auto-executes untainted multi-step remediations within the tenant's sliding 1-hour blast budget (`max(1, impacted_cfs)` units/call), pausing on VIP/Platinum SLAs, taint, stale hops, or change freezes, and hard-blocked by explicit OPA `deny` rules. |
