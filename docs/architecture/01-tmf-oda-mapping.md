# TM Forum Open Digital Architecture (ODA) & TMF Open API v5 Mapping (v1.0.1)

OpenMSP models its core domain ontology on **TM Forum SID** while using fast typed **Protobuf / ConnectRPC** internally and exposing a **TMF Open API v5** REST facade and a Helm-templated **ODA Canvas `v1beta4` `Component`** at the interoperability boundary.

---

## 1. Delivered TMF Open API v5 Surface & Supported Operations

When `controlPlane.tmfFacade.enabled=true` (the default), the control plane serves 11 resource families. Download the same OpenAPI 3.0.3 description in YAML (`/openapi/tmf/TMF621-v5.0.0.oas.yaml`) or JSON (`/openapi/tmf/TMF621-v5.0.0.oas.json`) from the running server. Substitute the specification code from the table. TMF634 and TMF651 are absent from discovery and the ODA Canvas component.

Each resource supports list and item `GET` requests. Use the returned `href` for an individual resource. Eight APIs [publish events](#webhook-events) through a sibling `/hub` path. See the [webhook operations guide](../operations/stateful-services.md#webhook-registration-boundary) for delivery, replay and removal.

| API | Resource under the default `/tmf-api` base | Additional methods | Scope |
| --- | --- | --- | --- |
| TMF621 Trouble Ticket | `/troubleTicket/v5/troubleTicket` | POST, PATCH | Requesters see their own tickets and shared tickets. |
| TMF632 Party Management | `/partyManagement/v5/organization` | | Organizations visible to the caller. |
| TMF633 Service Catalog | `/serviceCatalogManagement/v5/serviceSpecification` | | Published service blueprints. |
| TMF635 Usage Management | `/usageManagement/v5/usage` | POST | [Issue and read signed monthly statements](#monthly-usage-statements). |
| TMF638 Service Inventory | `/serviceInventory/v5/service` | | Active customer-facing services. |
| TMF639 Resource Inventory | `/resourceInventory/v5/resource` | | Active resources. |
| TMF641 Service Ordering | `/serviceOrdering/v5/serviceOrder` | POST | [Fulfill service order items and dependencies](../operations/service-orders.md). |
| TMF642 Alarm Management | `/alarmManagement/v5/alarm` | | [Read alarms and linked tickets](#reading-alarms). |
| TMF655 Change Management | `/changeManagement/v5/changeRequest` | POST, PATCH | Change requests, including type, risk and scheduling. |
| TMF656 Service Problem | `/serviceProblemManagement/v5/serviceProblem` | POST, PATCH | Service problems with severity and priority. |
| TMF669 Party Role | `/partyRoleManagement/v5/partyRole` | | Tenant role assignments visible to the caller. |

### Addressing and editing work items

Trouble tickets, service orders, change requests and service problems share the work item store. A display key such as `INC-1` may exist in several organizations. Supply a single `tenantId` (UUID or slug) with a display key, including on `PATCH`. The same parameter restricts a list. On `GetWorkItem` supply `tenant_id` with a display key. A UUID can identify the work item without a tenant. An explicit selection must match the record.

`POST` accepts one JSON object. Supply the organization in `tenantId` or as a customer in `relatedParty`. An account bound to one organization can omit both. A priority from 1 through 5 may be a JSON integer or a string. A change defaults to priority 3, type `standard` and risk `low`. Other work items default to priority 2. A service order with no explicit priority uses the [order blueprint’s priority rule](../operations/service-orders.md#order-priority-and-routing) when present. The response reports the assigned priority as a string. Supply at least one order item. See [Submitting related services over TMF641](../operations/service-orders.md#submitting-related-services-over-tmf641) for the supported line format and dependency rules.

For tickets, changes and problems, use `application/merge-patch+json` for a field map or `application/json-patch+json` for an ordered sequence of `test`, `add`, `replace` and `remove` operations on top-level fields. Use `test` first to check a value from the last read. A failed test returns 409. Operations that require an existing field return 422 if it is absent. An invalid request leaves the stored version unchanged. One successful combined edit and transition produces one revision.

```http
PATCH /tmf-api/troubleTicket/v5/troubleTicket/INC-1?tenantId=customer-a HTTP/1.1
Content-Type: application/json-patch+json

[
  {"op":"test","path":"/status","value":"acknowledged"},
  {"op":"replace","path":"/priority","value":"1"},
  {"op":"replace","path":"/status","value":"inProgress"}
]
```

All three kinds accept `name`, `description`, `priority` and `status`. Trouble tickets and service problems accept `severity` (`critical`, `major`, `minor`, `warning`, `indeterminate` or `cleared`). Changes accept `changeType` (`standard`, `normal` or `emergency`) and `riskLevel` (`low`, `medium`, `high` or `critical`). Remove an optional description or risk level with `remove` or a merge-patch `null`. Service order state is managed by fulfillment.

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

### Webhook events

Use `POST` on the API’s `/hub` path to subscribe to events for one organization. The operation’s `x-openmsp-event-types` in OpenAPI lists the CloudEvents 1.0 types the API can send. TMF632, TMF633 and TMF669 have no publishers. Their resources remain available for reads.

| Subscription | CloudEvents `type` | `data` |
| --- | --- | --- |
| TMF621, TMF641, TMF655, TMF656 | `io.openmsp.v1.work_item.upserted` | Current work item, routed by kind. |
| Same four APIs | `io.openmsp.v1.sla.state_changed`, `io.openmsp.v1.sla.warned_75`, `io.openmsp.v1.sla.warned_90`, `io.openmsp.v1.sla.breached` | Timer snapshot for the identified item. Apply it to the timers only. |
| TMF635 | `io.openmsp.v1.metering.usage_statement.generated` | Signed usage statement revision. |
| TMF638, TMF639 | `io.openmsp.v1.topology.assertion` | Merged graph assertion. Customer-facing service subjects use TMF638. Resource and resource-facing service subjects use TMF639. |
| TMF642 | `io.openmsp.v1.alarm.upserted`, `io.openmsp.v1.alarm.updated` | Reported alarm or a change to its state. |

The event `subject` is the API code. `source` identifies the organization and API. The control plane excludes MSP-internal records. The `data` object uses the OpenMSP event schema. Use the corresponding REST resource to fetch the TMF representation.

Register a receiver for alarm status changes whose data mentions `eu-west`. Include authorization and an `Idempotency-Key` with this request.

```http
POST /tmf-api/alarmManagement/v5/hub HTTP/1.1
Content-Type: application/json

{
  "tenantId": "customer-a",
  "callback": "https://events.example.net/alarms",
  "query": "eventType=io.openmsp.v1.alarm.updated&contains=eu-west"
}
```

In REST `query` or Connect `query_filter`, send a URL-encoded query string. The optional `eventType` matches the complete, case-sensitive envelope type. The optional `contains` searches the serialized JSON in `data`, ignoring case. Both must match when supplied. Encode literal `+` and `&` as `%2B` and `%26`. Omit both fields for all events from this API. Unknown types, unsupported parameters, repeated parameters and empty values are invalid.

See [webhook operations](../operations/stateful-services.md#webhook-registration-boundary) before replacing, removing or replaying subscriptions.

### ODA Canvas integration

The [Helm template](../../deploy/helm/openmsp/templates/oda-component.yaml) renders the `v1beta4` Component when `global.odaCanvas.emitComponentCRD` and `controlPlane.tmfFacade.enabled` are both true. The [standalone manifest](../../deploy/oda-canvas/openmsp-oda-component.yaml) uses the default namespace and paths. Check the rendered component after changing either. The callback at `/ingest/v1/cloudevents` creates or correlates alarms. Use `TopologyService.IngestAssertions` for infrastructure changes.

The chart supports `global.iam.mode` values `bundled-zitadel` and `external-oda-canvas`. In bundled mode, deploy Zitadel with `zitadel.deployInCluster=true` or configure an external issuer and JWKS.

Connector discovery refreshes short `connector_heartbeat_ttl` intervals. Business-authored topology can use `human_attested`, which defaults to a 90-day attestation period.

The [internal contract tests](../../internal/server/tmf_ctk_conformance_test.go) cover resource metadata, PATCH and discovery. [Publisher tests](../../internal/server/tmf_hub_test.go) check the event catalog against the standalone manifest. These checks do not establish formal TM Forum certification.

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
