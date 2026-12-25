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
| **`TMF635`** Usage Management | `/usageManagement/v5/usage` | `GET` (list/by-ID), `POST` | `UsageCreateEvent`, `UsageStateChangeEvent` | Issue [monthly usage statements](#monthly-usage-statements) with an idempotency key. Read signed revisions as JSON or CSV. |
| **`TMF638`** Service Inventory | `/serviceInventory/v5/service` | `GET` (list/by-ID) | `ServiceCreateEvent`, `ServiceAttributeValueChangeEvent` | **Projection-backed discovery** reading directly from PostgreSQL `graph_snapshots` (synchronous read-your-writes after `TopologyService.IngestAssertions` or `TMF641` fulfillment). Direct `POST`/`PATCH` on `/service` is not exposed; mutations flow through connectors, topology assertions, or `ServiceOrder` provisioners, which fan out graph-change webhook events to `/hub`. |
| **`TMF639`** Resource Inventory | `/resourceInventory/v5/resource` | `GET` (list/by-ID) | `ResourceCreateEvent`, `ResourceAttributeValueChangeEvent` | **Projection-backed discovery** reading directly from PostgreSQL `graph_snapshots` with graph-change webhook fan-out on `/resourceInventory/v5/hub`. Direct `POST`/`PATCH` on `/resource` is not exposed. |
| **`TMF641`** Service Ordering | `/serviceOrdering/v5/serviceOrder` | `GET` (list/by-ID), `POST` | `ServiceOrderCreateEvent`, `ServiceOrderStateChangeEvent` | `POST /tmf-api/serviceOrdering/v5/serviceOrder` creates a multi-item `ServiceOrder` (`1..N` `service_order_items` with `add`/`modify`/`delete`/`noChange` DAG actions) orchestrated by Temporal provisioners. |
| **`TMF642`** Alarm Management | `/alarmManagement/v5/alarm` | `GET` (list/by-ID) | `io.openmsp.v1.alarm.upserted`, `io.openmsp.v1.alarm.updated` | Use [CloudEvents or `OperationsService.IngestAlarm`](../operations/stateful-services.md#alarm-ingestion-and-source-cutover) for notifications and [versioned RPCs](../operations/stateful-services.md#alarm-acknowledgement-and-clearing) for acknowledgement and clearing. Read the payload to determine the resulting lifecycle and acknowledgement state. |
| **`TMF655`** Change Management | `/changeManagement/v5/changeRequest` | `GET` (list/by-ID), `POST`, `PATCH` | `ChangeRequestCreateEvent`, `ChangeRequestStatusChangeEvent` | Backed by work-item change records and GitOps/ArgoCD change correlation. |
| **`TMF656`** Service Problem | `/serviceProblemManagement/v5/serviceProblem` | `GET` (list/by-ID), `POST`, `PATCH` | `ServiceProblemCreateEvent`, `ServiceProblemStatusChangeEvent` | `POST`/`PATCH` (RFC 7396 & RFC 6902) route through the shared version-guarded command layer. |
| **`TMF669`** Party Role | `/partyRoleManagement/v5/partyRole` | `GET` (list/by-ID) | Registered `/hub` | Synchronized 1:1 with SpiceDB relationships so the ODA Canvas Security Controller (`secon`) can manage `OpenMSPPlatformAdmin`. |

### Reading alarms

`GET /tmf-api/alarmManagement/v5/alarm` requires current operational access. Each result includes `tenantId` and the link to its ticket when correlated. Supply one `tenantId` to restrict a list or an individual lookup. Filter the list by `state`, `perceivedSeverity` and `ackState`. The count in `X-Total-Count` reflects all matching rows. `X-Result-Count` covers only this page. Page with `offset` and `limit` (default 50, maximum 250). Results are newest first by time raised, then descending alarm ID. Restart at offset zero to pick up new arrivals. Use `fields` to select response fields.

### Tenant-scoped service and resource inventory

TMF638 and TMF639 inventory links include `tenantId`. Follow the returned `href` to read the same service or resource, including when two organizations use the same SID URI. An unscoped lookup with multiple visible matches returns HTTP 409. Choose an organization from the list and retry with its `tenantId`. An explicit inaccessible tenant returns HTTP 404. Send a single URI path segment with percent encoding applied once. Aliases resolve within each tenant.

### Monthly usage statements

Issue a statement with `CatalogService.GenerateTenantUsageStatement` or `POST /tmf-api/usageManagement/v5/usage` as an MSP operator with access to the tenant. Send an explicit tenant and UTC billing month. An omitted month uses the current UTC month. A request for an open month captures the available data at issuance.

```http
POST /tmf-api/usageManagement/v5/usage HTTP/1.1
Content-Type: application/json
Idempotency-Key: finance-tenant-a-2026-03-issue-1

{"tenantId":"tenant-a","billingPeriod":"2026-03"}
```

Use a fresh key per issuance and retry an uncertain outcome with the same key and body. An existing month requires explicit confirmation with `allowNewRevision: true` and a new key. Each revision gets a new ID. Keep the ID, schema, revision and digest with the invoice. After the 72-hour command receipt window, check the list before retrying an uncertain request.

All periods include the first instant of the month and exclude the first instant of the next month. For March, an event at April 1 00:00 UTC belongs to April.

| Metric | What contributes |
| --- | --- |
| Active seats | One subject with an active, wrapped profile key at the end of the period. Granting a role to a pseudonym or worker before enrollment adds no seat. The first wrapped key starts eligibility. Key rotation preserves it. The last recorded directory status before the boundary must also be active if present. A SCIM deactivation or deletion ends eligibility. |
| Work items | Items created in the period, grouped by kind. P1/P2 counts trouble tickets whose opening priority was 1 or 2. Later promotions leave this count unchanged. |
| SLA | Timers completed in the period, including timers on older work. Compliance is the number met divided by the number completed, rounded down to basis points. An empty denominator stores 10000 and the UI reports no evaluated timers. Breach minutes use the sum of positive seconds over target on breached timers, rounded down once to whole minutes. |
| Agent runs | Executions created in the period, grouped by effective tier. Only tiers 2 and 3 contribute to the autonomous count. |
| Model usage | Prompt and completion token counters on trace frames recorded in the period, including frames from older runs. Missing counts add zero. Each accepted counter is 1 to 18 decimal digits. Each total saturates at the signed 64-bit maximum. |
| Discovered resources | Distinct canonical resource URIs with a positive interval of presence overlapping the period. An interval ending at the period start or beginning at the period end contributes zero. |

The signed schema is `openmsp.tmf635.usage_statement.v2`. Encode the full `TenantUsageStatement` as ProtoJSON with original field names and implicit default values. Omit only `jcs_statement_sha256` and `openbao_transit_hmac`. The 64-bit integers are decimal strings and timestamps are UTC. Hash the RFC 8785 canonical document with SHA-256 and use its lowercase hexadecimal digest. The OpenBao Transit HMAC frame is `openmsp.metering.statement.v2|N:tenant_id|N:billing_period|N:digest`, where each N is the UTF-8 byte length of the following value.

Use `ListTenantUsageStatements` for one tenant. History is ordered by billing month and revision, newest first. Request `page.includeTotalCount` to count all revisions for the tenant. A page holds 100 revisions by default and at most 500. Continue with `nextPageToken` and the same tenant, leaving `offset` unset. Newer months and revisions appear when you refresh from the first page. Each page uses current permissions and can include backdated statements that sort after the cursor.

TMF635 JSON collections use `offset` and `limit` (default 50, maximum 250) and break ties by descending tenant ID. Specify `tenantId` with a tenant ID or slug. An unbound operator who omits it sees authorized organizations. A compliance auditor sees statements for live tenants with audit metadata access. Retained ledger access after shredding does not grant access to billing. Collection CSV exports include every matching revision regardless of JSON pagination.

Use `VerifyUsageStatementSignature` with the tenant and statement ID. Check both verification flags, the computed digest and the exact returned statement against the revision being reviewed. HMAC verification relies on the trusted Transit service. It does not provide public-key non-repudiation. The browser and `GET .../usage/{id}?format=csv` export all fields in protobuf order, with `statement_id` for `id`. The signature covers the canonical document. CSV escaping, spreadsheet formatting and the TMF JSON wrapper are outside that document.

For existing clusters follow the [billing cutover](../operations/stateful-services.md#billing-cutover).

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
| **`tier_2_catalog_autopilot`** | **L3** Conditional Autonomous | The agent may run an untainted `low_risk_catalog` action on a nonproduction target within its impact, confidence and hourly limits. Other mutations require review. |
| **`tier_3_autonomous`** | **L4+** Bounded Autonomous | Catalog and state changes use the Tier 3 confidence and impact limits. Production changes that require client sign-off always pause for review. |

Both unattended tiers share a rolling one-hour budget and pause on stale topology, change freezes, VIP subscribers, high SLA tiers or untrusted input. See [evaluation and approval rules](02-extensibility-and-connectors.md) for the limits and defaults.
