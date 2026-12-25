# Stateful service startup and upgrades

The production chart runs three members per bundled Raft cluster. Place them on separate nodes. The headless Services `openmsp-openbao` and `openmsp-nats` publish peer DNS before readiness so the members can elect a leader. Configure application clients to use `openmsp-openbao-client:8200` and `openmsp-nats-client:4222`, which route only to ready pods. If supplying TLS material, include these names, their namespace-qualified equivalents and the per-pod DNS names in the certificate. The chart's cert-manager template includes them.

## Existing clusters

1. Back up Raft data and confirm that recovery shares and restore procedures are available. Check the member list and health of each cluster. Pause voluntary disruptions while reconciling the controllers.
2. Inspect `spec.podManagementPolicy` on both StatefulSets. Kubernetes treats it as immutable. If it is `OrderedReady`, arrange a controlled controller replacement with `Parallel` before a normal upgrade. Orphan the running pods and retain all PVCs. Keep names, selectors and claim templates unchanged. Have the new StatefulSet adopt the running pods. Perform this one controller at a time and confirm ownership and quorum before proceeding. Do not force a replacement that deletes the running members.
3. Check the client certificate names before rolling consumers. Verify a JetStream leader and stream replicas, OpenBao Raft membership and a Transit operation before permitting drains. A listening NATS port alone does not establish quorum.

## Fresh bundled OpenBao

1. Start with `bootstrapJob.enabled=false` and configure the seal provider. Set `openbao.autoUnseal.productionMode=manual` if operators will unseal members themselves. Auto-unseal still requires one initial cluster initialization. Leave `openbao.autoInit.enabled=false`. The chart rejects unattended initialization because the operator must take custody of recovery material.
2. Connect directly to pod 0 using its TLS name and trusted CA. Check `bao status`. On an empty cluster the health endpoint returns 501. If the cluster was previously initialized, recover it using its existing materials. Never initialize a second member independently.
3. From an authorized operator console run `bao operator init` once, with your organization's share count and threshold. Secure the initial token and distribute the recovery or unseal shares to their custodians. Keep this material out of Git, application secrets and CI logs. For a manual seal, unseal the initial member and each joining member with the required quorum of shares.
4. Verify the leader and three members using `bao operator raft list-peers`. Enable the Transit mount and issue a scoped application token for the configured Transit operations. Set the `openbao-token` key in `secrets.existingSecretName`. Revoke the initial root token following the cluster's operator procedure.
5. Enable bootstrap. Verify the Job completes and check a test key operation after a controlled restart. Roll one member at a time. The Job name includes the chart version and the complete pod template. A rerun follows the stored tenant policy and only assigns the initial administrator on provider creation. Manage subsequent administrators through the identity system.

For external OpenBao, disable `openbao.deployInCluster`, configure `openbao.externalAddress`, supply trusted TLS and the scoped token, and verify the external service before bootstrap.

## Local checks

With Helm, Docker, Python 3, PyYAML and OpenSSL installed, run `python3 scripts/check-chart.py` and `python3 scripts/check-stateful-images.py` at the repository root. The image test uses one disposable Raft node with test-only shares and an isolated JetStream node. It checks listener startup, manual unsealing, Transit across restart and readiness without a leader. Multi-node failover and disruption budgets must be checked on the target Kubernetes version.

## PostgreSQL bootstrap

Back up the database and use a dedicated session for bootstrap. Point the bootstrap DSN directly at the primary or a session pooler. A session advisory lock serializes concurrent bootstraps until slot setup finishes. Each migration and its checksum commit atomically. The first two files share one transaction because the second creates the ledger. After an interruption, rerun bootstrap with the same image and cutover options.

Bootstrap checks that the ledger is an ordered prefix of the [embedded migrations](../../schemas/embed.go). If the ledger is missing, incomplete or from a newer release, stop writes and verify the target database and image. Restore a consistent backup if necessary. Never fill in missing checksums based on table names alone. Run the documented drains for each pending migration before restarting writers.

### Provider selection and settings

The control plane serves one provider. Set `bootstrapJob.initialProvider.id` to its UUID to pin both the Helm bootstrap job and the control plane. Outside Helm, set `OPENMSP_INITIAL_PROVIDER_ID` for bootstrap and `OPENMSP_PROVIDER_ID` for the control plane. An unpinned process requires exactly one provider with a configured root. Startup checks that the root is active, belongs to that provider and is marked as its infrastructure tenant. If multiple providers have roots, specify the intended provider instead of relying on creation order. A service pin does not isolate background workers or shared infrastructure. Use separate stacks for independent providers.

Before upgrading, back up the database. Check provider and root identities with an authorized maintenance account.

```sql
SELECT p.id, p.slug, p.root_infra_tenant_id, t.status, t.is_provider_root_infra
  FROM public.providers p
  LEFT JOIN public.tenants t
    ON t.id = p.root_infra_tenant_id AND t.provider_id = p.id;
```

If a previous installation used a non-UUID setting, or supplied an uppercase provider UUID and let bootstrap derive the root, set `bootstrapJob.initialProvider.id` and `rootTenantId` to the existing UUIDs from the query. A malformed ID now stops bootstrap. An omitted provider or root ID on a fresh production install uses a deterministic UUID. Existing IDs and grants are unchanged by [migration 051](../../schemas/postgres/051_provider_version.sql), which starts each provider at version 1.

Upgrade clients together. Read `PartyService.GetProvider` before changing the display name. For `UpdateProvider`, copy `provider.id` into `provider_id` and `provider.version` into `expected_version`. Supply the new `display_name` and a fresh `idempotency_key`. Only an MSP lead with platform administration rights can rename a provider. The root tenant is immutable. A successful update increments the provider version and appends `provider.renamed` to the root audit ledger. Retry an uncertain response with exactly the same request. On a version conflict, reload the name and version before deciding whether to submit a new change.

## WAL relay cutover

A database with existing relay events requires a coordinated cutover for migration 008. A fresh database needs no intervention.

1. Back up PostgreSQL and JetStream. Pause ingress, workers, scheduled work and all other writers. Keep the current relay running. Record the primary WAL position after the last application write and confirm the configured slot's `confirmed_flush_lsn` has reached it. Check that all expected event IDs have reached their destinations, including workflow dispatch and webhook consumers. If the slot has been lost, reconcile outstanding events from retained backups and domain records first. Do not infer commit order from timestamps or UUIDs.
2. Stop the relay. With no application writers running, pass `options=-c app.relay_drained=on` in the **migration connection only** (URL query `options=-c%20app.relay_drained%3Don`). Run bootstrap once. The setting attests to the completed drain. Migration 008 retains historical events for pointer resolution, starts an empty delivery queue and rotates the store epoch so readers take fresh snapshots. Remove the connection option after migration.
3. Restart the relay and then the remaining services. Confirm a new write appears in JetStream, the pending queue drains, and projectors have adopted the new epoch. Use the same `postgresql.walReplicationSlot` value for bootstrap and every control-plane instance. Never replace a slot manually behind the relay. If a slot is missing, let bootstrap or the relay create it and resume the durable recovery.

Each pending event holds a reference to its payload until JetStream acknowledges delivery. Monitor queue depth and disk usage during an outage. Keep prepared transactions disabled for application writers. A crash between publish and acknowledgement can result in redelivery, so every consumer must be idempotent by event ID.

## Webhook registration boundary

In **Integrations → Webhooks**, choose the tenant and **Event source**. Choose **Event type** if the API publishes more than one type. For an optional case-insensitive search of the JSON data, enter literal text in **Event data contains**. The console encodes it for the request. To receive all events, leave the type unrestricted and the search empty. Check the receiver’s HTTPS address before registering. Leave the signing reference empty only when the receiver accepts unsigned deliveries. Select a subscription to inspect delivery attempts. **Replay Dead Letters** can immediately resend every dead letter for the selected subscription, including those outside the visible page. Check the tenant and destination before confirming.

**Unsubscribe** permanently removes the subscription, queued deliveries and delivery history. Export any records you need first. Review the tenant, API, subscription ID, filter and receiver before selecting **Confirm removal**. Requests already sent can still arrive. Registering again starts a new subscription with a new cutoff and does not restore earlier events.

Registration stores the last sequence already published to `OPENMSP_WAL`. Only greater sequences are eligible for delivery. If the broker is unavailable, retry registration when it recovers.

The relay queues matching callbacks and releases the pending WAL row in the same PostgreSQL transaction after the JetStream acknowledgement. A retry with a duplicate broker receipt uses the original stream sequence. Callbacks use the stored event data even when the broker receives a pointer. If a queue write fails, the relay keeps the event pending. Check database health and relay errors before restarting a stalled dispatcher. Browser sync and open browser sessions have no role in delivery.

Treat callbacks as at least once. Deduplicate by CloudEvents `source` and `id`, including on manual replay. A successful send followed by a lost HTTP response may lead to another attempt. Requests can arrive out of order.

Send a stable `Idempotency-Key` on REST `POST /hub` to make retries safe. Connect registration, removal and replay require an `idempotency_key`. Use a fresh key for each action and retry an unconfirmed action with the same request and key. See [integration inventory](#integration-inventory) for subscription paging and the rollout sequence.

Use `ListWebhookDeliveries` with a subscription ID, an optional lowercase status (`pending`, `delivered`, `dead_letter`) and the previous response’s `next_page_token`. Each page returns up to 50 records by default, with a maximum of 500. New events appear on refresh. Restart from the newest page when changing filters or upgrading the client. Migration 024 adds an index over existing deliveries. Schedule the index build when dispatchers can tolerate a write pause.

### Background delivery and SLA timers

Migration 058 replaces the paging queue index. Allow a write pause on `oncall_notification_outbox` while PostgreSQL builds the new index. Drain in-flight sends and stop paging writers before applying the migration. Pending notifications keep their delivery state and retry deadlines.

Each control-plane replica checks webhooks and on-call notifications in separate one-second loops. Each loop can spend up to ten seconds per pass. It looks for active tenants with due work, shares up to four concurrent requests across them and attempts at most 16 deliveries per tenant. On-call requests stay sequential within a tenant. Retry delays start when an attempt finishes. Dispatch may take several passes during a backlog. Manual replays target one subscription and run separately.

The SLA loop checks tenants with open timers every two seconds, including paused timers. Each loop keeps its own position in memory. If time runs out, the next pass starts after the last tenant assigned work. A restart resets this position. PostgreSQL retains claims and timer progress.

### Switching to relay-owned webhook delivery

Pause event producers and registration changes. Review the existing subscriptions with a maintenance account. These registrations need a filter or publisher check.

```sql
SELECT tenant_id, id, tmf_api_code, query_filter
FROM public.tmf_hub_subscriptions
WHERE active AND (query_filter <> '' OR tmf_api_code IN ('TMF632', 'TMF633', 'TMF669'));
```

Compare every result with the [published events and filter syntax](../architecture/01-tmf-oda-mapping.md#webhook-events). A subscription with an unsupported API or invalid filter receives no new events. Export history and record the receiver address and signing reference before removing one. Arrange polling for APIs without a publisher. For the remaining APIs, register any required replacements with valid filters after the upgrade and before resuming producers. The console flags unsupported registrations with **Needs review**.

Drain the running relay and dispatchers and keep a record of receiver progress. Stop all old control-plane replicas before bringing up the new ones. Resume producers and verify a fresh notification including its source, ID and payload at each receiver. Confirm that `wal_relay_pending` drains and `tmf_webhook_deliveries` advances. A callback missing from history cannot be replayed from a dead letter. Reconcile historical gaps, including usage and inventory, against the corresponding resource lists before resuming automation.

Before migration 009, inspect `tmf_hub_subscriptions` for subscriptions with `created_seq = 0`. Pause writers and complete webhook dispatch through the drained relay position. Reconcile undelivered events before proceeding. Read `state.last_seq` using `nats stream info OPENMSP_WAL --json` on the application's JetStream account. Pass that integer as `-c app.hub_cutover_seq=<sequence>` in the migration connection's `options`, alongside the relay drain setting if applicable. Use zero only for a stream with no previous messages. Migration 009 anchors subscriptions of unknown origin at this cutoff. Queued deliveries and subscriptions with known positive start positions are preserved.

Before migration 020, pause dispatchers and allow in-flight callbacks to finish. Queued rows retain their attempts and use the cutover time as their event time. Resume with all dispatchers on the same release. A worker can finish a delivery only while its claim is current. A late result cannot overwrite a replacement worker's receipt.

Expect at-least-once delivery. Deduplicate on CloudEvents `source` and `id`. The HTTP `Idempotency-Key` equals the event ID and stays stable across retries and manual replays. Verify each attempt with the delivery timestamp in its header. Event time records enqueue time. A dead-letter replay requeues the selected subscription and may send a first batch immediately. Check the delivery list for the final outcome.

## Ticket assignments and access

Before deploying, pause ticket and directory writers. [Drain authorization deliveries](#command-retries-and-external-delivery) and back up the relationships in SpiceDB. Compare each `work_item` with its row in `public.work_items`. Reconcile only these five relationships. An empty assignment has no relationship. Preserve independent grants such as `watcher`.

| Relationship | Authoritative column | Subject |
| --- | --- | --- |
| `tenant` | `tenant_id` | Tenant organization |
| `requester` | `requester_pseudonym_id` | User |
| `sub_unit` | `sub_unit_id` | Sub-unit |
| `assigned_team` | `assigned_team_id` | Team membership (`team:<id>#membership`) |
| `assignee` | `assignee_pseudonym_id` | User |

Remove stale subjects left by prior reassignments. Check that a former assignee without another grant can no longer read the ticket and that a watcher can still see it. Deploy the API and regenerated clients together and refresh open queues before resuming writes. Each assignment change now removes the previous grant and adds the new one together. While a removal awaits delivery, requesters may temporarily see fewer shared tickets. Direct ownership of a public ticket still applies.

- `CreateWorkItem` accepts a tenant team ID or an unambiguous team slug. Setting a team or assignee explicitly requires permission to manage work items. A sub-unit ID must belong to the same tenant. An unresolved reference rejects the command.
- Priority ranges from P1 (highest) to P5. An omitted priority starts at P2 and can be set by the blueprint. Severity is independent and defaults to minor. `UpdateWorkItem` requires a positive `expected_version`. Reload after a version conflict and review the new values before submitting a new edit. Omit assignment fields to preserve them or send an empty string to clear them.
- `UpsertSubUnit` identifies a sub-unit by tenant and slug. `DeleteSubUnit` requires an `idempotency_key`. Retry the same command with the same key if the reply is lost. Removing a team or sub-unit clears that assignment on every affected ticket, increments the ticket version and publishes the updated ticket.

### Work item API cutover

Update Connect, web and TMF clients with the control plane. Supply a tenant with every display key (`tenant_id` in Connect, `tenantId` in TMF). The same key can refer to a different record in each organization. Prefer the UUID or the returned resource link when storing a reference.

Send one JSON document per request. For TMF tickets, changes and problems, patch `status`. Only service orders expose `state`, which fulfillment controls. Use `standard`, `normal` or `emergency` for change type and `low`, `medium`, `high` or `critical` for risk. Check client mappings and existing custom values before editing. See the [work item fields and patch example](../architecture/01-tmf-oda-mapping.md#addressing-and-editing-work-items). Refresh generated clients from the server’s OpenAPI descriptions.

### Ticket comments and state changes

Deploy the API, regenerated clients and web app together. `AppendTimelineEntry` writes a comment. The service assigns the author, entry type and timestamp. Replace any client-specified `entry_type` with the appropriate domain command for status changes, approvals, diagnostics or swarm updates. Supply `tenant_id`, `work_item_id`, a nonblank `body_md`, an explicit `visibility` and an `idempotency_key`. Retry a lost reply with the original key and request. An email message ID can appear only once per tenant.

Deploy clients that send the reviewed ticket revision with the API. Interactive `TransitionWorkItem` requests require a positive `expected_version`. A missing or negative version returns `INVALID_ARGUMENT`. A mismatch returns `ABORTED`. Reload the ticket and review the change before resubmitting. Only service-order fulfillment and incident remediation workers can omit the version. Those workflows validate the order or remediation evidence against the current ticket.

`TransitionWorkItem` requires `comment_visibility` with a comment. Omit both fields for a state update visible to everyone with ticket access. **The status and `status_change_reason` are ticket fields.** Anyone who can read the ticket can see them even if the accompanying comment is private. Use the comment for restricted details. Check existing ticket reasons and earlier history for private information before reopening customer access. Text processing on new writes does not redact historical records, audit evidence or old command receipts.

`ListTimelineEntries` returns the newest visible records first. Request up to 500 entries at a time. The default is 100. Supply `include_total_count` on the first request if a count is needed. Pass the returned `next_page_token` unchanged with the same ticket and tenant to fetch earlier entries. Omit `offset` with a token. Discard saved page tokens when deploying. The timestamp and entry ID define the order. A new reply at the top does not shift the next page.

### Related tickets and major incident swarms

Use `LinkWorkItems` for two different tickets in one tenant. Supply the source, relationship and target in that order. `A blocks B` makes A the blocker. `A caused_by B` makes B the cause. The other kinds are `mitigated_by`, `duplicate_of` and `known_error_for`. `ListWorkItemLinks` returns incoming and outgoing links with their original direction and display keys. Both tickets must be visible to the operator. A duplicate with a new command key returns `ALREADY_EXISTS`. Refresh before removing a link. `UnlinkWorkItems` takes the tenant and the specific `link_id` returned by the list. A removal cannot delete a replacement link between the same tickets. Neither operation changes the tickets themselves.

Only MSP operators with access to both tenants can manage a major incident swarm. The service uses its configured provider. Supply the master and child tenant IDs and ticket IDs. `AttachToMajorIncidentSwarm` creates a membership when `expected_membership_id` is empty. For a change to `propagate_sanitized_updates`, pass the current ID from `ListSwarmChildren`. Every accepted edit issues a new ID. `DetachFromMajorIncidentSwarm` requires the reviewed `membership_id`. On `ABORTED`, reload the child list and check consent again.

Use a fresh `idempotency_key` for every link and membership change. Retry a lost response with the original key and unchanged request. A replay returns the original receipt even if the relationship has since changed.

Before migration 048, pause link and swarm writers and finish interrupted broadcasts. Review any self-links under the database operator role. The migration stops if either query returns rows. Preserve the evidence and correct the endpoints or explicitly retire the invalid relationships before retrying.

```sql
SELECT tenant_id, source_work_item_id, link_kind
FROM public.work_item_links WHERE source_work_item_id = target_work_item_id;
SELECT provider_id, master_tenant_id, master_work_item_id
FROM public.cross_tenant_incident_swarms WHERE master_work_item_id = child_work_item_id;
```

Migration 048 assigns IDs to existing links and memberships. Allow for table rewrites and index creation. Redeploy the API and clients together, discard outstanding drafts and refresh both lists before resuming writes. Earlier receipts lack relationship IDs. Reconcile unfinished broadcasts against the child timelines before sending another message.

### Blueprint routing in demo installations

The namespace starter routes production orders to `platform-k8s` and other environments to `sre-payments`. Both teams are seeded for FjordBank on a fresh demo install. The bootstrap skips demo data when tickets already exist. On an existing demo, use **On-Call → Teams** to create any missing team in the target tenant or publish a routing override for that tenant. The same slug in another tenant does not satisfy the route. Configure a local test receiver before exercising paging.

## Blueprint publication and ticket recovery

### Check existing schema rules before upgrading

The API, SDK, web client and workers must agree on [field types and how to combine constraints](../architecture/02-extensibility-and-connectors.md#blueprint-field-contract). Pause publication, override changes, ticket edits and order intake. Drain pending sends and reconcile receipts as described in [service orders](service-orders.md#upgrading-an-existing-installation). Back up the catalog and rule snapshots. This check is separate from the numbered database migrations.

1. Review `tenant_blueprint_overrides.schema_subtype_patch`, including disabled overrides. Convert a bare property map such as `{"size":{"minimum":2}}` to `{"properties":{"size":{"minimum":2}}}`. Copy referenced scalar definitions into the patch’s own `$defs` if they currently live only in the base. Use the override API for updates and keep its version checks.
2. Test the base and patch together. Check for wider limits, impossible ranges, references to absent fields, unsupported formats and an expanded schema over 64 KiB. A patch can make an offering unavailable after a new publication. Publish a replacement for an incompatible immutable revision. Verify a valid and an invalid sample in the selected tenant’s preview.
3. Check `override_patch_json` inside `work_items.pinned_effective_schema` and `service_order_items.pinned_effective_schema` for the same representation changes. This member is a JSON string. Use the original pinned schema and override revision, including the original definitions. Preserve the IDs and versions. Verify that representative historical values still pass before committing any conversion. If the rules would change an accepted value, leave the record intact and reconcile it with the owner before resuming edits or fulfillment.
4. Check field descriptions for fixed limits, including the CPU and duration hints in existing starter revisions. The portal displays the current numeric bounds. Publish a new revision with descriptions that explain the field without restating those bounds. Bootstrapping preserves existing revisions.
5. Run `openmsp blueprint lint --file <manifest>` against each published definition, including GitOps-managed revisions. Check [field names and form layouts](../architecture/02-extensibility-and-connectors.md#order-form-layout). Remove repeated or unknown fields, add missing definitions for required fields and fix misspelled keys. Publish replacements and retire invalid revisions before switching clients. For a locked revision, release the lock with the installed version first, then reapply the corrected manifest under a new revision. A form with an invalid layout cannot be submitted.

### Restore publication and ticket snapshots

Publish edits under a new major or minor version. A published revision keeps its original content. It can be retired, and operators can change who manages it. Tickets and service order lines keep the rules used to validate them at creation, including the tenant override.

PostgreSQL adds spaces and expands exponents when reading JSONB. The store compacts oversized reads of schemas, layouts, patches, ticket fields and service characteristics without rounding numbers. No data rewrite is needed. If a transition still reports unreadable custom fields, check the saved `custom_fields` against the original request and the pinned definition. Correct an editable ticket through `UpdateWorkItem`. Restore damaged order data from a verified backup with writers stopped. A transition guard cannot run against unreadable fields.

Before migration 035, stop catalog and ticket writers and back up the database. Deploy updated CLI, SDK and web clients together with the control plane. [Override writes](../architecture/02-extensibility-and-connectors.md#override-writes) now check the original ID and version. GitOps release commands identify the exact set of protected revisions.

Migration 035 retains removed override identities for ticket references, clears their rules and allows a fresh override for the same tenant, key and major. It restores missing references only where a creation-time snapshot can identify the removed override. Review the unresolved pins below before resuming writes. Bootstrap leaves existing starter publications untouched. To adopt revised starter forms on an existing installation, review the generated definitions and publish a new minor under the existing owner and key.

Back up the database before bootstrap. Migration 011 preserves stored rules and copies them to lines for the same offering. Run the following check as the migration owner with visibility across tenants.

```sql
BEGIN READ ONLY;
SET LOCAL app.current_scope_mode = 'system_projector';
SELECT * FROM app.unresolved_blueprint_pins ORDER BY tenant_id, work_item_id, order_item_id;
COMMIT;
```

A null `order_item_id` identifies the ticket itself. Unresolved ticket rules block custom field edits and transitions. For each row, verify the tenant, ticket, offering and exact original rule contents against a trusted creation-time archive. A revision number alone is insufficient because earlier publications could overwrite that revision.

With writers stopped, restore the verified `pinned_effective_schema` in a transaction, following the JSON fields in `internal/blueprint/pin.go`. Include both guard strings, even when empty. Match the blueprint ID, major and minor version and tenant override version columns, and the ticket's pinned override ID and version. Check the view again and verify an edit and transition on a restored copy before reopening traffic. Keep a record of the recovery. Where evidence is missing, retain the original record for inspection and create a replacement under current rules if needed.

For the PostgreSQL tests install Docker, OpenSSL, Go, Node.js and pnpm. Run `pnpm install --frozen-lockfile` and `pnpm --filter "@openmsp/worker-ts..." build` before `scripts/test-postgres.sh -v`. The recovery test launches three Node.js processes and stops the first while a simulated Argo CD sync is in flight. The script runs the storage and server packages in sequence against one disposable pgvector database with separate owner and application credentials. This includes the PostgreSQL subtests shared with the in-memory command suite.

## Ticket files

Before applying [migration 036](../../schemas/postgres/036_attachment_lifecycle.sql), pause new reservations. Let the last signed PUTs expire (15 minutes) and drain in-flight uploads. Finish pending confirmations or allow the existing cleanup worker to retire them after 30 minutes. Back up PostgreSQL. Deploy the migration, control plane, web client and regenerated RPC clients together, then reload open consoles. `Attachment.upload_status` now uses an enum. The migration normalizes existing pending deletions and preserves verified objects at their current keys.

In the portal, select **Files** on a ticket. In triage, open a ticket. Choose a file, review its name and audience, then select **Upload file**. The most restrictive available audience is selected first. The browser uses the lower of 25 MiB and the server limit. The [format list](../../schemas/attachments/formats.json) defines extensions and recognized browser types. The embedded demo stores sample metadata in memory and does not offer downloads.

- Configure `OPENMSP_S3_PUBLIC_ENDPOINT` for browser access over HTTPS. Local development can use loopback HTTP from an HTTP page. Allow the web origin to send PUT requests with `Content-Type` and `X-Amz-Content-Sha256` directly to that endpoint. Keep redirects off the signed path. Use `OPENMSP_S3_INTERNAL_ENDPOINT` for server reads and deletes.
- The reservation limit is 16 pending files per uploader per tenant and 128 across the tenant. Retry an unchanged reservation with the same idempotency key. The server checks current access and returns a fresh PUT valid for up to 15 minutes within the 30-minute reservation. A completed retry returns `already_verified` and no write URL. Start a new reservation for an expired or rejected upload.
- Confirmation checks size, digest, binary signature or text format, and the filename extension. Retry a temporary storage read failure. A rejected file is quarantined before removal. These checks do not scan malware or inspect archive entries.
- Only verified files appear. Download links expire in five minutes. Anyone holding a link can use it until it expires or the object is removed. Keep links out of logs, tickets and chat.
- Deletion hides the file and records the audit entry in one transaction. `cleanup_pending` indicates the worker must finish removal. The reaper retries interrupted deletes and expires unconfirmed uploads after 30 minutes. For new keys it also checks for late writes an hour after reservation, including after subject erasure and tenant retirement. Set the storage upload deadline so writes finish within that window.

If cleanup falls behind, inspect `attachment_orphan_reaper` warnings and the control plane's storage access. Check the oldest outstanding work from a maintenance session with the appropriate row access. Leave the rows in place so retries retain the object references.

```sql
SELECT upload_status, count(*), min(created_at) AS oldest
FROM work_item_attachments
WHERE upload_status IN ('quarantined', 'pending_delete')
   OR (upload_status = 'pending_upload' AND created_at <= now() - interval '30 minutes')
GROUP BY upload_status;

SELECT count(*) AS overdue, min(due_at) AS oldest
FROM attachment_cleanup WHERE due_at <= now();
```

## SLA calendars

A new ticket uses the selected policy's business hours and holidays immediately. An explicit policy must belong to the tenant and be active at assignment. Without an ID, OpenMSP chooses the tenant's first active policy by name in byte order. The start is inclusive and the end exclusive. Expiry prevents new assignments. Existing tickets retain their policy, calendar and targets. A ticket with no policy, or a policy without a calendar, uses continuous time. Tickets created without a policy stay on continuous time if a policy is later added.

Targets match work type and priority. An unspecified type or zero priority matches any value. A matching type takes precedence over a matching priority. An exact pair takes precedence over both. Set at least one positive duration in seconds per rule. Zero omits that metric. Unmatched items get a one-hour resolution target. The tier label does not change these rules. Configure paging in the tenant's escalation policies.

Use local 24-hour `HH:MM` for each window. Day 1 is Monday and 7 is Sunday. An end earlier than the start crosses midnight. Use `00:00` to `24:00` for a full day. Windows that overlap count once. Holidays exclude their entire local date, including the early hours of a shift started the day before. A repeated hour counts twice and a skipped hour contributes no time. An empty window list keeps the whole week open except for holidays.

Changing the policy on a ticket preserves the original target and charges elapsed business time to the previous calendar through the edit. The new hours and pause rules take effect immediately. Set `sla_policy_id` to an empty string to switch that ticket to continuous time. Editing a shared calendar in place takes effect at the next observation from the last recorded clock position.

An empty pause list uses all holds. Explicit pause states also apply when a ticket first opens. A hold before the deadline suspends the projection until the timer resumes. At or after the deadline the monitor records a breach once, even if the ticket just entered a hold. Completion freezes the result even when the ticket reopens.

### Calendar and policy cutover

Stop writers and take a backup before migration `044_sla_revisions.sql`. With visibility across tenants, check for policies that violate the new constraints and correct them with the tenant owner. Check older policy targets for duplicate type and priority pairs or nonpositive durations before editing. The migration preserves existing obligations.

```sql
SELECT tenant_id, id, name, version, valid_from, valid_until
FROM public.sla_policies
WHERE version < 1 OR valid_until <= valid_from;
```

Migration 044 gives each calendar version 1, changes Sunday from 0 to ISO day 7 in existing windows and prevents deletion of referenced calendars and policies. Deploy the server, generated clients and console together. Create with a new idempotency key and no record ID or expected version. To edit or delete, send the saved `calendar_id` or `sla_policy_id`, the positive `expected_version` and a new key. Retry the identical request with its original key after a lost reply. Refresh and review a version conflict before editing again. Names are unique within each tenant and record type. Move references explicitly before deletion.

Before switching releases, stop the old writers, let the relay catch up and reload open consoles. The relay and console use complete, per-ticket timer snapshots at the ticket’s version. A stale local projection without these fields requires a fresh snapshot.

Migration 012 converts empty SLA target objects to lists. Check any other non-list values in `sla_policies.target_matrix` against the intended targets before upgrading. The migration rejects malformed target sets.

## Execution traces

Drain existing execution writers before applying migration 013. It reconciles the last step of each execution with its stored frames. Send a stable, unique `frame_id` for each logical step and reuse it on retries. The server assigns the step number and uses `executionStatus` in the frame details for explicit outcomes. A duplicate leaves the execution unchanged. Later diagnostics can extend a completed trace without changing the outcome.

For existing runs, check for rows with a non-null `completed_at` and an active status such as `running` or `awaiting_approval`. Compare those rows to the original trace and workflow result before correcting their status. The migration preserves the recorded outcome and cannot infer missing history.

## Command retries and external delivery

Drain writers before migration 014. Verify that each previously committed command with `status_code = 'PENDING'` in `public.command_idempotency_ledger` has a known outcome. Reconcile the domain record, audit and provider receipt before retrying an operation. Keep unresolved reservations in place. A timeout alone is insufficient evidence that a write failed. Finish any outstanding capability consumption requests before cutover. The migration wraps saved ticket responses once. Fields that were never recorded, such as the original trace ID, remain absent.

Use a fresh idempotency key for each new command. After a timeout or a response saying delivery is pending, retry the identical request with the same actor, tenant and key. Completed receipts are valid for 72 hours. A receipt with outstanding delivery stays reserved. Commands without a key still commit their database writes together but cannot replay a lost response.

`BroadcastSwarmUpdate` requires an `idempotency_key` and a nonempty sanitized public message. Review the text for all receiving tenants. The first call fixes the list of consenting memberships. Each child ticket commits independently. A partial result returns `ABORTED` with a `BroadcastSwarmUpdateResponse` error detail containing the operation ID and each child's outcome. Retry the same request within 72 hours of the first attempt to resume unfinished children. Completed comments and resolutions count once. Pending recipients whose membership has changed, including a child that opted out and back in or rejoined, are skipped and excluded from the updated count. Children that join later require a new broadcast. With `resolve_all_children`, terminal tickets are skipped. Service orders and tickets whose pinned blueprint rules forbid resolution remain unchanged and report a child failure.

The control plane retries committed authorization changes, object deletions and tenant offboarding for the tenants of its configured provider. Recovery covers inactive tenants so offboarding can finish. Other providers’ deliveries stay queued for their own workers. Inspect backlog age under the database operator role without dumping payloads.

```sql
SELECT t.provider_id, d.tenant_id, count(*) AS pending, now() - min(d.created_at) AS oldest
FROM public.command_deliveries AS d
JOIN public.tenants AS t ON t.id = d.tenant_id
GROUP BY t.provider_id, d.tenant_id ORDER BY oldest DESC;
```

Check the first failed request for each affected tenant. Related authorization requests for that tenant wait for it to protect grant and revoke ordering. Page evaluations use independent ordering keys so a stalled provider operation cannot suppress a page. Restore the affected provider and let recovery acknowledge the request. Do not delete queued rows to unblock a tenant. Confirm that an offboarding tenant reaches `shredded` before treating key destruction as complete.

### Worker assignments and tenant policy

A worker can use the operational APIs only for an active tenant within its identity scope. The configured Temporal service account uses principal `d62207dc-e55d-5d67-9db3-04b8dbcc93c6`. Two independent SpiceDB relationships can authorize that principal.

- The tenant's global provider policy manages `tenant_org#provider_agent`. Customer tenants with global access enabled receive the built-in worker. Requiring JIT removes this automatic grant.
- An approved `active_agent` party role manages `tenant_org#active_agent`. This is an explicit assignment, including on restricted tenants. Removing an assignment leaves the policy grant in effect. Removing the policy grant leaves an approved assignment intact. A temporary human elevation cannot authorize a worker.

Before deploying this schema to an existing installation, pause worker traffic, tenant settings and directory writes. Drain relationship deliveries, back up SpiceDB and list approved worker roles as a migration administrator with visibility across tenants.

```sql
SELECT tenant_id, engaged_subject_id
FROM public.party_roles
WHERE spicedb_relation = 'active_agent' AND status = 'approved'
ORDER BY tenant_id, engaged_subject_id;
```

Apply [the SpiceDB schema](../../schemas/spicedb/schema.zed). Check each old `active_agent` tuple against those rows and the tenant's global access policy. Preserve or restore every approved assignment. Materialize automatic grants separately under `provider_agent` for eligible customers. Check the root tenant's configured automation explicitly. A fresh production root receives no automatic worker at bootstrap. Resolve any unexplained grants with the tenant owner before removing old policy-only tuples. Update the API and worker together. Check `read_operational`, `triage_operations` and `execute_as_tenant_agent` for the expected principal on both restricted and unrestricted tenants before resuming writes.

### Tenant settings and retirement

`UpdateTenant` requires the current `expected_version` from `GetTenant`. A conflicting edit returns `ABORTED`. Reload and reconcile the changes before sending a fresh command. Only MSP operators can bind a Zitadel organization or change status between active and suspended. Supplying an empty `zitadel_org_id` clears the binding. Omission preserves it. Slugs are unique within each provider regardless of case. A Zitadel organization can belong to only one tenant.

`CreateTenant` defaults to supervised execution. Omitting `autonomy_governance` on creation sets the Tier 2 service limit to 1, Tier 3 per-call limit to 3, shared hourly budget to 5 and minimum confidence thresholds to 0.85 and 0.92. A supplied governance object replaces the entire policy. Supply all intended limits, protected resources, denied tools and JIT controls. Zero budget or zero minimum confidence pauses unattended changes. See [agent policy](../architecture/02-extensibility-and-connectors.md).

An MSP lead can retire a customer tenant. Provider root tenants cannot be retired. Record the tenant UUID and review the current `GetTenant` result. Send its version as `expected_version` and a unique `idempotency_key` to `InitiateTenantOffboarding`. Reuse that key only for retries of the identical request. On `ABORTED`, review the new tenant record first.

- Leave `shred_openbao_transit_kek` unset to start offboarding without destroying keys. This step is irreversible. It closes the directory to new profiles, SCIM provisioning and grants, locks settings and blocks worker and codec access. To request destruction later, read the new version and submit a second command with a new key.
- Set `shred_openbao_transit_kek` only when cleared to delete attachments, destroy the tenant key and remove SCIM identities, mappings and credentials. An unexpired forensic hold on any active subject blocks destruction, including during recovery. Wait for the hold to expire. Retained billing facts and audit entries remain subject to their own retention policies.
- Record the returned `status` and `audit_seal`. The control plane uses the [command delivery queue](#command-retries-and-external-delivery) for destruction. If key retirement fails after file deletion, object references remain available for retry. Retrying cannot restore deleted files.

Before upgrading, reconcile pending `shred_tenant` deliveries with retention obligations. Recovery rechecks holds before deleting any files or keys. Review SCIM data retained for previously shredded tenants separately under your deletion policy. Bootstrap provisions a key only on tenant creation. It will not replace a lost key or reseed an offboarding or shredded demo tenant. Disable demo seeding on a retained installation.

### Audit history and manual sealing

Upgrade the API, web app and CLI together. Drop saved page tokens for `ListAuditEntries` and `ListMerkleAnchors` and restart each list from its first page. The RPCs return up to 100 records by default and accept a maximum page size of 500. Set `include_total_count` for the current total. Use either `offset` or `page_token`. Keep the same tenant, sequence bounds and direction when resuming. Each page reads the current head. New records cannot displace the next entry in a descending traversal. Batches are ordered by ending sequence, newest first.

`VerifyAuditChain` always covers the tenant's entire ledger and its sealed batches. Remove `from_seq` and `to_seq` from verification requests. To look up a particular entry, use `ListAuditEntries` with both bounds set to that sequence. Set `metadata_only` to skip forensic payloads, as the browser does. Use `GetMerkleProof` for inclusion in a sealed batch. Entries awaiting sealing have no proof yet.

Manual sealing requires an MSP operator or lead with current full ledger access, including active temporary access on restricted tenants. Run `openmsp audit seal-anchor --tenant <tenant-uuid>`. Record the key printed before the request. If the reply is lost, repeat the same command as the same actor with `--idempotency-key <original-key>`. API callers must supply `idempotency_key` and keep the request unchanged on retry. A retry resumes the original batch even if the background job finished sealing it. An empty receipt describes the original request time. Use a fresh key for the next batch. The CLI requests the server default of 256 entries, the browser requests 512, and the server caps a new batch at 2,048 entries. An existing pending batch keeps its reserved range.

### Audit verification after offboarding

Record the tenant UUID before offboarding. After shredding, a compliance auditor can still verify the chain, check Merkle proofs and read audit metadata for that UUID. The check uses the owning provider’s current `audit_hash_chain_metadata` permission. Keep the provider’s audit keys and anchor objects available. Tenant memberships and forensic payloads are unavailable. Do not restore deleted relationships to run verification.

## Worker health checks

The Temporal worker listens on `OPENMSP_WORKER_HEALTH_PORT` (default `8081`). The edge worker uses `OPENMSP_EDGE_HEALTH_PORT` (default `8082`). Set a decimal port from 1 to 65535 for deployment. A value of `0` requests an ephemeral port for local tests. Both workers report the bound port in the startup log under `healthPort` and reject invalid values at startup.

Use `GET /livez` to decide when to restart a process and `GET /readyz` to check whether it can take work. The Temporal worker stays live during startup and fails both probes after a fatal error. The edge worker reports ready only after its first successful poll. A gateway outage can make it unready again while it continues retrying. Check its outstanding completion receipts before restarting it.

## Temporal worker cutover

A workflow history belongs to the worker generation that started it. The current queues are the nonzero values of `TemporalTaskQueue` in `proto/openmsp/v1/common.proto`. Leave `workerTs.taskQueues` empty to poll all current queues. An explicit subset must contain only current queue names. The worker rejects incompatible values before connecting.

1. Pause new commands and scheduled starts. Keep the existing control plane, relay, dispatcher and workers running until their outbox and JetStream dispatch backlog are empty. Review unacknowledged starts as well as signals.
2. In Temporal, inspect running executions in the affected namespace, including triage, on-call, fulfillment and discovery. Finish outstanding approvals, edge tasks and compensation using the matching workers. Stop recurring runs after their current pass. If a run must be cancelled, record its ID and provider outcome and reconcile external work before issuing a replacement. Cancellation does not undo an accepted mutation.
3. Confirm the previous queues have no open executions or outstanding tasks. Stop the old deployment, back up state, run migrations and deploy the matching dispatcher and worker images. Remove custom queue overrides unless deliberately polling a subset. Verify pollers on all current queues before resuming traffic.
4. A delayed start for a different queue requires the matching deployment. Keep the event pending while reconciling it. Never change a queued event's target to replay it on a new worker.

Before shipping a workflow change, build the worker and run `node workers/worker-ts/scripts/replay-triage.mjs`. The replay covers an automatic remediation and a supervised action whose notification never arrived. Incompatible changes need a new queue and a cutover plan. A successful fresh start alone cannot establish replay safety.

## Integration inventory

Migration 055 builds creation-time indexes on `connector_bindings` and `tmf_hub_subscriptions`. Allow for blocked writes while the indexes build. Pause new remediation and registration work, drain in-flight binding lookups and deploy the control plane, worker and web client together. Restart lists from page one and discard saved offset tokens. A worker that reads a single page can miss a second matching binding.

`ListConnectorBindings` and `ListHubSubscriptions` return the newest registrations first, with descending UUIDs breaking timestamp ties. Both default to 100 rows and cap each page at 500. Continue with `next_page_token` and keep the same tenant and TMF API filter. Use `include_total_count` when a count is needed. A count describes one read. Pages do not share a database snapshot. Refresh from the start for newer registrations.

Automatic remediation checks every page before selecting a connector. If the worker reports `connector_bindings_unavailable`, check the connection to the control plane and confirm the binding inventory has stopped changing. Review the proposed operation again before resubmitting it.

## Connector bindings

Register each binding under a unique name for its tenant and connector type. Supply a fresh `idempotency_key` and reuse it with the same payload if the reply is lost. Control-plane credentials and inbound webhook keys must reference a secret at `openbao://tenants/<tenant-id>/<key>`. Use an edge credential on an edge binding, or select `in_cluster_service_account` for local Kubernetes and leave the credential and API URL empty.

To update or delete a binding, send the `expected_version` shown by the last read and a fresh `idempotency_key`. Retry a lost response with the same request and key. If the server returns `ABORTED`, refresh the binding and review the new version before deciding whether to act. Pausing stops new work and retains inventory. Drain submitted tasks before deletion. Deletion withdraws this binding’s nodes and links, including those of a paused binding. Shared items keep contributions from other sources. The command reports the withdrawal count in its audit entry and removes the binding’s authorization relationships. Before deletion, export any history that must retain the binding UUID. The assertion log keeps the connector type and clears the deleted binding reference. Retire its secret separately in the credential store.

## Edge worker cutover and recovery

Stop new edge dispatches, drain queued and leased tasks and check outstanding provider changes before replacing the gateways and workers together. A task needs the binding revision that authorized it. Heartbeat replies now carry `leased_until` and `CompleteEdgeTask` accepts `output_summary_json`. A worker cannot safely continue a task from another contract. Restart discovery and obtain a new approval for any outstanding change after the rollout.

- Keep node and database clocks synchronized. The gateway issues a sealed token when a worker polls. The worker must renew its lease before opening a secret or calling a tool. Each successful heartbeat grants up to 60 seconds, bounded by the task deadline and the authorization expiry. Neither an expired heartbeat nor a late result can revive a lease.
- Use one idempotency key per action. Keep the same execution, input, target, connector and key on retry. A conflict requires inspecting the queued action. A second key cannot reuse a grant. Drain tasks before pausing, deleting or editing a binding. A changed revision stops renewal.
- A disconnected zone needs no manual queue reset. The gateway checks for expired tasks on poll and the control plane sweeps every 15 seconds. Read-only attempts can be leased again before the absolute deadline. Unclaimed tasks and overdue reads report `EXPIRED`. An unconfirmed mutation reports `LEASE_EXPIRED_UNKNOWN_OUTCOME` and requires reconciliation, including when both deadlines have passed. Inspect the provider and execution trace before issuing another change. Stopping the worker cannot undo a request already sent.
- Check `/readyz` for unacknowledged results. Workers retry transient completion failures and pause polling at the configured backlog limit. After 15 minutes the worker retires an unacknowledged receipt and logs a warning. Inspect the execution trace if this happens. A stale lease is final for that attempt and does not count as success. Preserve the workflow fields in a JSON object within 16,384 UTF-8 bytes and limit error text to 2,048 bytes. Oversized results carry `truncated: true`. The queue retains terminal tasks for 30 minutes. Use the execution trace and audit ledger for longer-lived evidence.

## Subject profiles and SCIM

Pause profile registration, SCIM writes, ticket intake and erasure before applying [migration 040](../../schemas/postgres/040_subject_profiles.sql). Back up the directory and subject key tables according to the tenant retention policy. With a role authorized to read all affected tenants, check for unsupported profiles and duplicate directory identifiers. These checks return identifiers and counts, never names or emails.

```sql
SELECT tenant_id, subject_pseudonym_id
FROM public.subject_encryption_keys
WHERE encrypted_profile_jwe IS NOT NULL
  AND (key_state <> 'active' OR coalesce(wrapped_dek_ciphertext, '') = ''
       OR encrypted_profile_jwe NOT LIKE 'subdek:v1:%');

SELECT tenant_id, resource_kind, count(*) AS conflicting_rows
FROM public.scim_external_identities
GROUP BY tenant_id, resource_kind, lower(scim_external_id)
HAVING count(*) > 1;
```

Resolve every result with the directory owner before rollout. The migration refuses both conditions. Reconcile case variants against the identity provider, including the affected team grants. Verify active profiles read successfully with their original subject keys. A matching prefix cannot establish that a key actually opens its profile. Restore a missing active key from an authorized backup or re-enrol the profile with the owner after assessing any other records encrypted under the missing key. Never reinstate a key for an erased subject. Escalate damaged or previously erased records to the data owner.

Rebuild Go and TypeScript clients together. `UpsertSubject` returns the subject ID and profile version. A lookup accepts exact email, one or more UUIDs, or both. `BatchResolveSubjects` returns each match once. No criteria return no profiles. A directory error means the result is unknown. New registrations reuse the locked key, preserve a later NIS2 hold and reject conflicting identities. Updates cannot restore a shredded pseudonym.

A SCIM User and its profile commit together. A SCIM Group and its team do the same. Duplicate creates return HTTP 409. Read the resource again before updating an existing record. New SCIM User writes keep the display name in the encrypted profile. Provisioning audit entries identify people by pseudonym. Existing sealed entries may still contain external IDs. Include those entries in retention reviews.

Check for old directory copies attached to already erased subjects, including group memberships.

```sql
SELECT DISTINCT k.tenant_id, k.subject_pseudonym_id
FROM public.subject_encryption_keys k
JOIN public.scim_external_identities d ON d.tenant_id = k.tenant_id
WHERE k.key_state = 'shredded'
  AND ((d.resource_kind = 'User' AND d.internal_entity_id = k.subject_pseudonym_id)
       OR (d.resource_kind = 'Group' AND d.raw_groups_json ? k.subject_pseudonym_id::text));
```

For each affected active tenant follow the erasure repair procedure below. Confirm no directory copies remain. Reconcile the original identity provider to prevent repeated provisioning attempts. Preserve historical seat facts and audit seals. An immutable case reference must contain no personal details.

### SCIM credentials

In Governance, select the tenant and open SCIM provisioning. Use a recognizable connection name without personal data or secrets. The default lifetime is 90 days. Select **No expiry** only if you can manage rotation and revocation independently. Save the token in the identity provider over a trusted connection. Confirm that the provider can read `/scim/v2/ServiceProviderConfig` before retiring a working credential. Copying places the secret on the system clipboard. Clear it after transfer, including any clipboard history. If the browser blocks clipboard access, use **Show token** to select and copy the value manually.

- `CreateScimToken` and `RevokeScimToken` each require their own unique `idempotency_key`. A lifetime of zero seconds means no expiry. The creation response contains `token_id`, `audit_seal` and a one-time `plaintext_bearer_token`. Only the original response includes the secret. The list contains metadata, a shortened prefix and last use, which PostgreSQL records at most once per minute.
- If creation times out, repeat the identical request with the original key. An empty bearer on success means issuance already committed. Use the returned ID to find the token under **Token details**. If the secret was lost, revoke that credential before issuing a replacement. If a different session must recover it, verify the list and audit entries first.
- Revocation blocks new SCIM requests using that token. It leaves synced users, memberships and other credentials intact. To verify revocation, check for HTTP 401 using the previous credential. Never log the header or token.

Before [migration 041](../../schemas/postgres/041_scim_token_receipts.sql), stop old writers and reconcile outstanding token requests. Earlier installations may have retained usable bearer values in command receipts, backups and database logs. Review access to those copies, follow retention policy and rotate pre-upgrade credentials. The migration removes completed creation response bodies without changing the tokens themselves. Old requests keep their original keys and expiry and return `FAILED_PRECONDITION` until expiry. Use `ListScimTokens` to reconcile those requests.

### Directory groups and grants

Use the returned SCIM User `id` for every member and the returned Group `id` for role assignment. A group owns the team with that ID. Membership and naming changes go through `/scim/v2/Groups`. Provision users first. Unknown users produce HTTP 400. Inactive users do not join a group. Renaming a group changes the team's display name and preserves its routing slug. Group names can repeat. An external ID identifies a resource at the provider and can be reused after deletion.

`ListScimGroupRoleMappings` returns group choices and assignments from the same snapshot. Use `group_id` and one explicit `spicedb_relation` to assign a role. The available relations are `client_requester`, `client_operator`, `client_approver`, `client_lockbox_approver` and `client_admin`. Several roles can coexist on one group. Remove only the reviewed `mapping_id`. The corresponding team membership grant ends, and direct grants and other groups remain in effect. A group deletion also removes its assignments. An existing ticket, schedule, escalation policy or incident page retains the team without its former membership. Review staffing before the next shift. A recreated group starts with a fresh ID and no roles.

Team, party role and SCIM administration commands require an idempotency key. Send canonical UUIDs for subjects, teams, roles and mappings. Retry the same payload with the same key if the response is lost. A direct tenant grant has one approved row for each subject and relation. Revocation ends that grant. A later approval creates a fresh ID.

For a new [direct assignment](../architecture/03-surfaces-and-sync.md#direct-access), send `create_only = true` to `UpsertPartyRole`. A concurrent grant for the same tenant, subject and relation returns `AlreadyExists` and preserves its label. An ordinary upsert can change that label. The response contains `party_role_id`, consistency metadata and the audit seal. Use `ListPartyRoles` to read current labels and status. Send the reviewed `party_role_id` to `RevokePartyRole`. A previous receipt does not prove that access is still active.

The SCIM HTTP endpoints use the provider resource identity and check the current snapshot when committing an update. After a conflict or an uncertain response, read the current resource and reconcile with the provider. A delivery outage can produce HTTP 503 after a successful database commit. Check `command_deliveries` and service logs. Restore connectivity and let ordered recovery finish before issuing a conflicting change. PostgreSQL commits the directory, audit and pending changes together. The control plane sends up to 1,000 relationship changes per SpiceDB write. Larger batches finish removals before adding members. Keep the SpiceDB write limit at least 1,000.

Disabling a user withdraws tenant user grants and memberships and queues temporary access revocation, cache rotation and stream notification. A SCIM user deletion also drops the directory link. Both leave the encrypted profile in place. A subject remains disabled for client access until the directory reprovisions or reactivates it. Restore required memberships and direct roles explicitly. An erased profile cannot be reactivated. Platform identities and machine assignments have separate lifecycles.

#### Upgrade existing directories

1. Back up the database and the authorization store. Pause provisioning, membership edits and role assignment. Drain relationship deliveries with the previous control plane, then stop old writers. Run the checks below as the migration administrator with visibility across tenants. Migrations [042](../../schemas/postgres/042_directory_groups.sql) and [043](../../schemas/postgres/043_directory_access.sql) refuse partial visibility.
2. Resolve missing teams and unverified group members with the directory owner. Provision the missing users or remove stale memberships. Review groups that predate the seat history in migration 022 against the provider.
3. Review each old mapping that has no unique target. Match it to the intended provisioned group before cutover. Remove duplicate assignments only after confirming ownership and the current SpiceDB relationship. Keep the approved direct role ID that the owner confirmed and revoke redundant rows. Check that the intended direct relationship is still present after cleanup.

```sql
SELECT tenant_id, count(*) AS pending
FROM public.command_deliveries
WHERE payload->>'action' IN ('upsert_relationships', 'delete_relationships', 'withdraw_directory_access')
GROUP BY tenant_id;

SELECT g.tenant_id, g.internal_entity_id AS group_id
FROM public.scim_external_identities g
LEFT JOIN public.teams t ON t.tenant_id = g.tenant_id AND t.id = g.internal_entity_id
WHERE g.resource_kind = 'Group' AND (
  t.id IS NULL OR NOT g.active OR EXISTS (
    SELECT FROM jsonb_array_elements_text(g.raw_groups_json) member(user_id)
    WHERE NOT EXISTS (
      SELECT FROM public.scim_external_identities u
      WHERE u.tenant_id = g.tenant_id AND u.resource_kind = 'User' AND u.active
        AND u.internal_entity_id::text = member.user_id
    )
  )
);

WITH candidates AS (
  SELECT m.tenant_id, m.id, m.spicedb_relation, g.internal_entity_id AS group_id
  FROM public.scim_group_role_mappings m
  LEFT JOIN public.scim_external_identities g ON g.tenant_id = m.tenant_id
    AND g.resource_kind = 'Group' AND g.active
    AND lower(btrim(m.scim_group_key)) IN
        (lower(btrim(g.scim_external_id)), lower(btrim(g.display_label)))
), checks AS (
  SELECT *, count(group_id) OVER (PARTITION BY tenant_id, id) AS targets,
         count(*) OVER (PARTITION BY tenant_id, group_id, spicedb_relation) AS assignments
  FROM candidates
)
SELECT * FROM checks WHERE targets <> 1 OR assignments > 1;

SELECT tenant_id, engaged_subject_id, spicedb_relation, array_agg(id ORDER BY created_at) AS grants
FROM public.party_roles WHERE status = 'approved'
GROUP BY tenant_id, engaged_subject_id, spicedb_relation HAVING count(*) > 1;
```

4. Apply both migrations and deploy the control plane and rebuilt clients together. Earlier mapping receipts keep the key reservation and discard the response. The last directory event seeds the disabled flag. A user deleted before event collection may have left no record. Reconcile those accounts with the identity provider.
5. Compare the returned groups, role pairs and team memberships with the provider and SpiceDB before resuming traffic. Migration does not rewrite SpiceDB. Remove obsolete name-based grants and restore only confirmed relationships. Verify an allowed and a denied action for each affected tenant.

#### Upgrade direct role receipts

Pause directory writes and erasures, then back up the database under your data retention policy. Run [migration 045](../../schemas/postgres/045_role_labels.sql) with the migration owner and visibility across tenants. It empties labels for already shredded subjects, including revoked records. It retires all previous completed `UpsertPartyRole` response bytes and preserves the reservations until expiry. A retry of a retired receipt returns `FailedPrecondition`. Read the current assignments before deciding whether to issue a new command. Deploy the API, regenerated clients and web app together.

Verify that this check returns no rows before resuming writes.

```sql
SELECT r.tenant_id, count(*)
FROM public.party_roles AS r
JOIN public.subject_encryption_keys AS s
  ON s.tenant_id = r.tenant_id AND s.subject_pseudonym_id = r.engaged_subject_id
WHERE s.key_state = 'shredded' AND r.role_name <> ''
GROUP BY r.tenant_id;
```

## Private command receipts

See [direct role receipts](#upgrade-direct-role-receipts) for the separate role label cleanup in migration 045.

Stop old control-plane writers and drain outstanding retries before deploying [migration 039](../../schemas/postgres/039_private_command_receipts.sql). Review completed receipts with a database role that can see all command rows. Do not print the response bytes.

```sql
SELECT rpc_method, status_code, count(*) AS receipts, max(expires_at) AS last_expiry
FROM public.command_idempotency_ledger
WHERE rpc_method IN ('/openmsp.v1.PartyService/UpsertSubject',
                     '/openmsp.v1.CatalogService/UpsertKnowledgeEntry',
                     '/openmsp.v1.CatalogService/PromoteKnowledgeEntry')
GROUP BY rpc_method, status_code;
```

The migration removes the response bytes of old completed requests for those three methods. They may include personal details or obsolete article text. Reconcile any lost responses before upgrading. The migration preserves request hashes, operation IDs, keys and expiry times. Existing domain records and audit entries remain intact. Handle old backups and database logs according to your erasure and retention policy.

An unchanged request against a `REDACTED` receipt returns `FAILED_PRECONDITION` until expiry. Verify the existing subject or article before making a new change. Sending a fresh key without checking could create a duplicate. After migration, confirm that `SELECT count(*) FROM public.command_idempotency_ledger WHERE status_code = 'REDACTED' AND response_bytes IS NOT NULL` returns zero.

Update generated clients together. `UpsertSubject` and `EraseSubjectPii` require an idempotency key. `UpsertSubject` returns `subject_pseudonym_id` and `profile_version`. Read the profile through `BatchResolveSubjects`. Article writes return `knowledge_entry_id`, `version` and the audit seal. Read the current article through `GetKnowledgeEntry` with an authorized tenant. A retry returns the original receipt even if the current record has since changed.

## Knowledge upgrades and erasure

Before [migration 038](../../schemas/postgres/038_knowledge_erasure.sql), pause article writes and erasure requests. Back up the database using the applicable retention and erasure rules. Allow time for the ownership check and index build. Use a database role that can inspect every relevant tenant. This preflight should return no rows.

```sql
SELECT id, tenant_id, entry_kind
FROM public.knowledge_entries
WHERE (tenant_id IS NULL) <> (entry_kind = 'provider_shared_runbook')
   OR (tenant_id IS NULL AND (visibility <> 'msp_internal'
       OR source_work_item IS NOT NULL OR cardinality(related_cfs_uris) > 0));
```

Review each exception with its owner before migrating. Restore the correct tenant and article kind for private material. Only approved MSP runbooks can have a null tenant and their ticket and service links must be empty. Migration 038 stops on a mismatch. It does not publish or delete articles.

Deploy the control plane, web bundle and regenerated catalog clients together. Refresh open tabs. Send an `idempotency_key` for each write and reuse it only for an identical retry. `UpsertKnowledgeEntry` creates when both `knowledge_entry_id` and `expected_version` are absent. An edit supplies both. `DeleteKnowledgeEntry` requires `expected_version`. For `PromoteKnowledgeEntry`, obtain the MSP draft from `GetKnowledgeEntry` and submit the reviewed `sanitized_title` and `sanitized_body_markdown` with `expected_source_version`. A stale version aborts the operation.

An earlier erasure could shred a key while leaving references in an article. After upgrading, run this check before resuming writes. The query returns identifiers without the text of a potentially sensitive article.

```sql
SELECT s.tenant_id, s.subject_pseudonym_id, k.id AS article_id, k.version
FROM public.subject_encryption_keys s
JOIN public.tenants t ON t.id = s.tenant_id
JOIN public.knowledge_entries k ON k.provider_id = t.provider_id
 AND (k.tenant_id = s.tenant_id OR k.tenant_id IS NULL)
WHERE s.key_state = 'shredded'
  AND app.knowledge_references_subject(
      k.title, k.body_tokenized_markdown, k.referenced_subjects, s.subject_pseudonym_id);
```

For each affected subject in an active tenant, have an authorized administrator call `BatchResolveSubjects` with the tenant and pseudonym UUID. Review the result, then pass its `profile_version` as `expected_profile_version` to `EraseSubjectPii` with the original case reference and a **fresh request key**. Reusing the old key returns the previous receipt. Honor any forensic hold and escalate retired tenants to the data owner. Rerun the check until no eligible rows remain. A repair preserves the original shredding timestamp. A concurrent article change can abort the operation. Review the current version and retry the erasure.

Each affected article gets a new version. The transaction replaces the old vector or clears it if the embedding service fails or the two-second indexing budget expires. Full-text search continues to work. After restoring the service, an authorized editor can resubmit the reviewed tenant article with its current version to rebuild a missing vector.

## Topology mappings and impact checks

Migration 037 gives each alias a revision and adds an index on its destination. Pause alias writers, back up `graph_entity_aliases` and reserve time for the table rewrite and index creation. Before upgrading, run this query with read access to every tenant to find chains and cycles.

```sql
SELECT a.tenant_id, a.alias_uri, a.canonical_sid_uri, b.canonical_sid_uri AS next_destination
FROM public.graph_entity_aliases a
JOIN public.graph_entity_aliases b
  ON b.tenant_id = a.tenant_id AND b.alias_uri = a.canonical_sid_uri;
```

Review the results with the inventory owner and map each external URI directly to the intended canonical SID. Resolve cycles explicitly and rerun the query until it returns no rows. Check that aliases include a URI scheme and canonical destinations start with `sid:<layer>:<identifier>`. Deploy the migrated schema, API and clients together. Reload open editors before enabling writes.

In **Topology**, select a tenant and inspect a node or enter a complete URI. The impact total includes restricted services. Only authorized service details are shown. An unknown target or a failed lookup leaves impact undetermined. Verify the tenant, alias destination and discovery state before approving a change. A stale dependency warrants a fresh discovery run. The change list covers the last two hours within four hops, and a failed change query can be retried independently.

To change a mapping, list the aliases and supply the observed `revision` with the replacement. Omit the revision on create. Delete with `expected_revision`. Each write needs its own `idempotency_key`. Retry a lost reply with the same body and key. After a conflict, re-read the mapping and review the new destination before submitting a fresh command. Deleting an alias leaves the node and its recorded assertions in place.

### Graph observation times

Migration 056 changes the stored observation clock to milliseconds for nodes and edges. Back up the database and graph projections before upgrading. Preserve the original export until verification is complete.

1. Pause discovery, direct assertions and topology edits. Drain the WAL relay and graph projectors. Check change-event contributions in all tenants, including contributions with lower priority. The query below should return no rows. For each result, confirm the occurrence with its source and correct or withdraw the contribution through its owner before upgrading.
2. Stop the old kernel and projectors. Apply migration 056 and deploy the kernel, RPC clients and web app together. The migration preserves existing whole-second observations and event attributes. Missing fractional seconds cannot be recovered. The new kernel rejects blank targets, unsupported layers, negative lookbacks and depths, lookbacks over seven days and depths over six.
3. Bring up empty Neo4j projections using the existing PostgreSQL snapshots as the source. Run the projectors and wait for `neo4j_projector_cold_seed_complete` on each pod. Verify the epoch and position on each pod against the current graph watermark. Keep the prior projections offline. They contain neither the new observation clock nor the current rules for pending endpoints.
4. Check an alias and its canonical SID with `GetBlastRadius`. Both should return the same matched URI. Compare `CorrelateRecentChanges` against a recent deployment and an older deployment outside the lookback. Resume writes once the active and standby graphs agree.

```sql
SELECT g.tenant_id, g.sid_uri, source.key AS contribution
FROM public.graph_snapshots g
CROSS JOIN LATERAL jsonb_each(g.active_sources) AS source
CROSS JOIN LATERAL (
  SELECT source.value->'attributes'->'occurred_at_epoch_ms' AS ms
) AS event
WHERE NOT g.is_edge AND g.sid_layer = 'change_event'
  AND event.ms IS NOT NULL
  AND CASE WHEN jsonb_typeof(event.ms) = 'number'
           THEN event.ms::numeric <> trunc(event.ms::numeric)
             OR event.ms::numeric NOT BETWEEN -62135596800000 AND 253402300799999
           ELSE true END;
```

### Inventory pages

Migration 057 adds indexes for the URI order used by `ListNodes` and `ListEntityAliases`. Schedule a pause in graph and alias writes while the indexes build. Deploy the control plane and web app together. Discard stored inventory page tokens and start each list again.

Both RPCs return 100 entries by default and accept up to 500 per page. Pass `next_page_token` as `page_token` on the next request, keeping the tenant and filters unchanged. An offset can start a list but cannot accompany a token. Set `include_total_count` when you need a count of all matches. The count and page reflect the same read, even when the page is empty.

Entries sort by SID URI or alias URI in ascending UTF-8 byte order. Each page starts after the previous page’s final URI, even if that entry was deleted. Refresh from the beginning to see new discoveries or mappings at earlier positions. TMF638 and TMF639 continue to use `offset` and `limit` with `X-Result-Count` and `X-Total-Count`. For URIs shared by multiple tenants, use the returned link with its `tenantId`.

## Connector refresh

Migration 016 starts recurring discovery for enabled Argo CD and Kubernetes bindings in active tenants. Each binding has one workflow named `wf-disc-<tenant UUID>-<binding UUID>`. Registration and updates wake the workflow. Each pass loads the current settings, uses the recorded Temporal run ID for edge completion, and starts a new run after the interval. The default is 600 seconds between pass starts. Long passes consume the wait time. A missing or disabled binding ends the refresh. An unavailable connector or control plane leaves the refresh scheduled. Investigate repeated failures before the 900-second topology heartbeat expires.

### Discovery source cutover

Do this once before switching from connector type to binding ID as the discovery source. Plan for a gap in discovery, temporarily stale impact checks and changes to resource presence while sources are replaced.

1. Pause new discovery runs, drain `wf-disc-*` passes and queued edge work and stop inventory writers. Back up the graph tables and bindings. With read access to every tenant, export the following list. A key matching a connector type may represent several bindings. Another key might belong to a binding that was already removed.

   ```sql
   SELECT g.tenant_id, g.sid_uri, g.is_edge, g.merged_state, src.key, src.value,
          ARRAY(SELECT b.id FROM public.connector_bindings b
                WHERE b.tenant_id = g.tenant_id AND b.connector_type = src.key) AS candidates
   FROM public.graph_snapshots g
   CROSS JOIN LATERAL jsonb_each(g.active_sources) src
   ORDER BY g.tenant_id, g.sid_uri, g.is_edge, src.key;
   ```

2. Have the inventory owner identify the discovered sources. Keep direct, service-order and human contributions separate. Use the previous release to retire the old connector-type contributions with their original binding, edges first, then nodes. Preserve the assertion history. Resolve missing bindings and ambiguous names with the owner before cutover. A numeric priority alone in `active_sources` lacks a source record and a deadline. Reconstruct those entries from the original inventory before upgrading. The new reader rejects incomplete records.
3. Deploy the API, workers and edge gateways together. Start fresh passes with the current binding versions. Check the recovered nodes and links against the export, verify `ListNodeAssertions` and confirm the projectors have caught up. Resume remediation after checking impact and stale paths. Historical assertions without a recorded binding cannot identify its UUID.

Each direct `TopologyService.IngestAssertions` command requires an `idempotency_key` and an explicit kind on every assertion. Supply `connector_binding_id` and `connector_binding_version` together for discovery. An edge worker sends these fields and an idempotency key per chunk. Retry an unchanged write under its original key. After a binding change, reload the settings and perform a new discovery. The submitted validity window must cover the time of ingestion. Omitted confidence defaults to 1 and explicit zero is preserved.

`ListNodeAssertions` accepts a canonical SID or a current alias. It returns the newest IDs first, including edge assertions made by that subject. The default page has 100 records and the maximum is 500. Continue with `next_page_token` and omit `offset`. If an alias is remapped to another subject, restart from the first page. Set `include_total_count` for a fresh total. New records can change the total as you page.

### Kubernetes workload identities

Argo CD and Kubernetes must identify the same destination cluster and namespace. Use the Argo CD destination name as the Kubernetes binding’s `cluster_name`. When only a destination URL is available the Argo CD connector uses the host, or `in-cluster` for the local API. Check both discovery results before enabling remediation. For example, a Deployment, StatefulSet and DaemonSet can have these identities.

- `sid:resource:k8s:prod:payments/deploy/checkout`
- `sid:resource:k8s:prod:payments/sts/ledger`
- `sid:resource:k8s:prod:payments/ds/logs`

Before the cutover, drain remediation and pause discovery. Export aliases and inventory active sources on nodes and edges whose paths still use `deployment`, `statefulset` or `daemonset`. Migration 023 rewrites only fully qualified canonical alias targets. It preserves external names, historical assertions and signed inputs. For an unscoped alias, confirm the destination with its owner and update it with `TopologyService.UpsertEntityAliases`. Do not infer a cluster from a workload name.

Run discovery on both bindings and verify the shared node with `ListNodeAssertions`. Reassert any manually maintained edges under the current names. Use `TopologyService.IngestAssertions` with the original binding and `EDGE_RETIRE` then `NODE_RETIRE` to withdraw the old sources. This closes their metered presence intervals and updates the graph projection. Check affected tickets and recreate pending proposals against the verified identities before resuming automation.

### Argo CD rollback checks

Before upgrading, drain pending rollback requests on both workers. Confirm that Argo CD returns the application's name and destination, and that its live `status.resources` contains each workload selected for remediation. Inventory fallback labels cannot establish a live destination. Refresh discovery and reissue outdated requests using the canonical target.

Inspection, rollback and recovery read the named Application from the configured server. Its destination must match the selected Argo CD service or the selected resource in its inventory. For example, `sid:rfs:argocd:prod:payments/payments-checkout` identifies an application in the `prod` destination, while `sid:resource:k8s:prod:payments/deploy/checkout` identifies a Deployment it manages. Rollback syncs the **whole application**, including other resources in it.

`argocd.inspectAppDiff` reports `previousRevision` only when history identifies a distinct earlier revision. Check that revision's deployment outcome before using it. History alone provides no evidence of health.

The live revision must match the reviewed revision. Wait for a queued or running operation to finish before submitting another one. The worker checks the target again after submission. It waits for the requested revision, `Synced` and `Healthy` with no pending operation, even when the previous operation had already succeeded. If membership changed, review the new destination and the outcome of any submitted operation before retrying.

### Kubernetes remediation scope

Set `cluster_name` to the destination’s lowercase DNS name. Set `namespaces` to an array of namespace names to restrict discovery and remediation. An omitted or empty array allows remediation across **all** namespaces permitted by the credential. The discovery setting `include_system_namespaces` does not restrict remediation. Limit the service account’s permissions separately.

Before updating workers, stop new remediation, finish queued edge tasks and verify each configured cluster name against the actual API server and credentials. Correct incomplete bindings and reissue pending proposals. Deploy the control plane and workers together. Edge tasks carry a scope supplied by the control plane. Workers reject tasks without that scope. For each `k8s.*` operation the binding, `target_sid_uri` and input namespace must agree. If no binding matches or the best matches tie, check the incident and select a verified binding explicitly.

Drain outstanding rollouts and scales on both worker types before changing receipt formats. Stop new submissions, let the current workers finish verification and check unresolved changes directly against the cluster. Do not replay a mutation to manufacture a missing receipt.

For restart, undo and scale, grant `get` on the relevant workloads. Restart and undo also need `patch`. Undo requires `list` on ReplicaSets and a Deployment with a current revision. Only an earlier, uniquely identified revision controlled by that Deployment is eligible. Omit `to_revision` to choose the most recent eligible revision. Scale requires `update` on the workload’s `scale` subresource.

Each new receipt records `namespace`, `kind`, `name`, `workloadUid`, `resourceVersion` and `targetGeneration`. Restart and undo include a digest of the admitted pod template. Scale records the returned replica count. A no-op scale can retain the current generation. Both workers wait for Kubernetes to observe the live generation and report the desired replicas updated, ready and available. An explicit scale to zero must finish removing replicas. A replaced workload, different template on a rollout or changed replica target on a scale requires fresh assessment. Never close an incident on the strength of a successful API submission alone.

For workload-scoped pod logs, grant `get` on pods, pods/log and the owning ReplicaSet, StatefulSet or DaemonSet. For pod replacement, grant `get`, `list` and `delete` on pods and `get` on the same controllers. A Deployment pod must belong to a ReplicaSet whose controlling owner names the approved Deployment. Grant access only in the managed namespaces.

Finish all in-flight pod deletions with the worker that started them before deploying. Each new deletion records the controller UID, generation, desired count and original member UIDs, and supplies the live pod UID and resource version as delete preconditions. The worker refuses to delete when it cannot establish membership within 128 pages of 50 pods or the controller has more than 2,048 members. Earlier receipts lack this evidence. If verification cannot finish, inspect the original controller and pod UIDs before authorizing any new change.

A replacement needs a new UID and all desired members ready under the same controller generation. StatefulSets must restore the original ordinal and DaemonSets must restore the pod on the original node. A concurrent rollout or a changed desired count requires fresh assessment.

## Agent execution history

A tenant, Temporal workflow ID and run ID identify one execution. Retrying that run keeps the execution ID, trace and outcome. Starting another run creates a new execution even when the same incident or discovery schedule reuses the workflow ID. Use both Temporal IDs when locating a run. The API lists the newest executions first.

Stop dispatch and drain active runs before applying migration 025. It replaces the workflow uniqueness constraint under an exclusive lock. Restart the control plane and workers together. Existing rows retain the last recorded run ID. Earlier runs that shared an execution cannot be separated reliably from that trace. Preserve Temporal history for those investigations.

### Paging and streaming runs

Pause execution and trace writers and let the WAL relay drain before applying migrations 052 and 053. Plan for a write lock while PostgreSQL builds the two history indexes and replaces trace triggers. Deploy the control planes together and refresh clients to discard outstanding `ListAgentExecutions` tokens. Existing frames and run IDs are preserved. The internal `openmsp.<tenant_id>.agent_traces` subject now carries one notification per execution update. Consumers that need the summary or details must read `StreamAgentTrace`.

- Send an `idempotency_key` on both `CreateAgentExecution` and `CancelAgentExecution`. Reuse a key only for an identical retry. A supplied `work_item_id` must be a ticket or order UUID in the same tenant. Omit it for standalone discovery.
- Limit history to a ticket with `work_item_id`. Results are ordered by creation time, then execution ID, newest first. The default page size is 100 and the maximum is 500. Follow `page.next_page_token` without an offset for older runs. Request `include_total_count` only when needed.
- Each frame in `AppendAgentTraceFrames` needs a stable `frame_id` and an explicit phase. Supply valid JSON for optional details. Retry the same frame with the same ID. The server assigns the step number and receipt time. It validates the whole batch before applying changes.
- Resume `StreamAgentTrace` with the last received `since_step_index`. The server sends later steps in order. With `X-OpenMSP-Stream-Mode: catchup_once`, it stops at the last step committed when the stream opened. Otherwise it follows an active run until completion, cancellation, or loss of access. Reopen from the last step for any diagnostics logged after the run finished.
- Check `GetAgentExecution` for the current outcome. A completed step can leave the execution awaiting deployment. A cancellation can end a stream without adding another step.

### Control-plane remediation receipts

Deploy migration 026 with the control plane and workers after draining earlier submissions. A previous worker’s local receipts cannot be recovered after shutdown. Review outstanding changes at their original providers before resuming dispatch.

The worker reserves one operation per execution before writing. The reservation binds the work item, connector and version, tool, canonical input, approval or capability ID and revision precondition. Only the winning attempt can submit. PostgreSQL keeps the reservation and the validated outcome with the execution. The worker records the outcome before appending the trace. A repeat of the same request uses that outcome, even after worker replacement.

If a response is lost, the retry checks the Argo CD application's operation for the same `openmsp-operation-id` and target revision. For providers without matching evidence, keep the incident open. Check the operation ID from the failure against provider logs, inspect the actual resource and record the result before considering a new approved run. A reservation alone cannot establish whether a request reached the provider. Never clear it to force a retry.

### Incident completion and manual checks

Drain the previous triage queue, including pending edge tasks, before migration 027. Stop writers while the migration validates execution statuses and builds the incident alarm index. Refresh clients to discard outstanding `ListAlarms` page tokens. The API returns 100 alarms by default and up to 500 per page. Follow `next_page_token` until empty and set `include_total_count` when a count is needed.

In **Triage**, select the ticket and open **Agent activity & approvals → View trace**. The execution ID identifies a single attempt. Use **Run** and **Load earlier runs** to inspect older attempts. A new execution does not change the selected one. Choose **View latest run** to switch. Check the status and start time before authorizing another change.

- Traces show up to 25 steps at a time. New steps update the count without moving your reading position. Use **Next steps** or **Latest steps** to reach the end. Expand a step’s data to inspect its recorded details.
- **Retry trace** resumes after the last received step. If access changes, reopen the run after verifying your tenant and role.
- **Cancel execution** targets the displayed execution ID. Confirm only after checking the ID. Cancellation expires pending approvals for that run and stops subsequent steps. Check the provider for operations already accepted.

| Status | Operator action |
| --- | --- |
| Awaiting deployment (`WAITING_CHANGE`) | Inspect the submitted pull or merge request. The workflow returned with the ticket and alarms open. Confirm merge, deployment and health before resolving the incident. |
| Remediation failed (`REMEDIATION_FAILED`) | Review the refused request or the failed health check. A failure after submission can leave the provider changed. |
| Outcome unknown (`RECONCILIATION_REQUIRED`) | Check the provider or edge task, record what happened on the ticket and reconcile outstanding changes before retrying. The execution has stopped. |
| Completed (`COMPLETED`) | For a verified incident, the server committed the ticket resolution, linked alarm clears and trace together. New failures after the commit open another incident. |

A live edge success report is intermediate evidence for an incident. Standalone discovery tasks have no ticket to resolve.

If completion is unavailable, let Temporal retry the finalization activity with the same receipt key. It retries transient failures for up to 24 hours without resubmitting the provider request. If those retries are exhausted, check the ticket, execution trace and command receipt before resetting the workflow to the finalization task. For a control-plane write with no receipt in the trace, an operator with the appropriate tenant access can look up `operation_id` in `public.provider_operations` by `tenant_id` and `agent_execution_id`.

## Service order cutover

Before migration 028, stop accepting orders and drain the old catalog queue, including retries, compensation and pending workflow dispatches. Check every outstanding provider change while the old workers can still report their local state. Back up PostgreSQL and stop writers. The migration builds a target index on `service_order_items` and creates the tenant-scoped operation journal. Allow for the index build to block writes.

Historical rows remain readable. There is no reliable way to infer their provisioner, credential version, prior service state or resource UIDs, so they receive no operation journal. Do not replay old order histories on new workers. Reconcile existing managed resources separately.

Deploy the control plane, dispatcher, `TEMPORAL_TASK_QUEUE_CATALOG_V3` workers and web client together. [Configure and test fulfillment](service-orders.md) before reopening intake. An offering without an eligible connector cannot be ordered. Use `recordInventoryWorkflow` only for intentionally inventory-only offerings.

## Temporary access and approval decisions

Before migration 029, stop new temporary access requests, resolve pending lockbox and peer requests, then stop old API writers. Pending requests created with a display key do not pin the evidence UUID. Let them expire and submit new requests if necessary. The migration retires the SQL helper that checked ticket status without locking the record. Update the API, CLI and browser client together.

For migration 030, pause approval and execution writers and drain the relay before updating the database. Deploy the API and web client together. Close old tabs and start a new browser session from a fresh sync snapshot. The migration preserves the approval history and initializes each version to one plus the number of retained decisions. It cannot recover past edits or cleared votes. Earlier stream records and local cache rows lack the new version and editor history fields.

Before migration 031, pause new evaluations and let workers finish pending commands. Resolve or expire every pending proposal with a connector and drain outstanding edge tasks and capability grants. Drain the previous triage queue and any pending workflow dispatches using the matching dispatcher and workers. Include running escalations that share the triage queue. Reconcile provider changes for cancelled workflows before retrying. Then stop writers and apply the migration. It refuses to run with pending connector approvals. Historical closed approvals retain their original evidence. A zero connector version on a historical record means no revision was recorded.

Deploy the API, dispatcher, workers and web client together. Start triage workers on `TEMPORAL_TASK_QUEUE_TRIAGE_V4` and refresh the browser snapshot. Do not replay earlier triage histories on this queue.

A proposal pins its tenant, ticket, execution, tool, connector revision, resource targets and observed target revision. Changing a desired value such as a deployment's replica count can be reviewed as an edit. Moving the action to another resource, replacing its connector or changing the observed revision requires a fresh evaluation. If a binding changed while the request was pending, reject the old proposal and request a new evaluation. Rotating the connector also invalidates outstanding grants for its old version.

The server checks current policy, impact and required reviewers on edits and affirmative votes. PostgreSQL supplies a stale snapshot when Neo4j is unavailable. If neither source can provide the impact, retry after restoring the graph or its snapshot. A rejection remains possible without a current impact report. Each production service subject to a co-sign needs coverage from both reviewer roles.

Deploy the generated PartyService bindings, CLI and browser with the control plane. In `ListAuthorizedTenants`, `tenants` preserves the configured governance policy throughout a grant. `jit_targets` carries the tenant ID, display name, maximum duration and active grant status. An inactive target is requestable. Only active targets also appear in `tenants`. Page counts refer to distinct tenants across the two lists.

In development with embedded authorization, the PostgreSQL scope follows the same tenant restrictions as memory mode. An MSP operator needs a current grant for a restricted tenant. Both system and tenant-bound workers need an approved `active_agent` assignment there. Embedded grants are process-local. Multi-pod deployments use SpiceDB.

An active ticket key, ticket ID or active alarm ID can support temporary access. An alarm may be unlinked. The control plane locks the tenant policy and evidence when it creates the request and checks them again when a peer or customer approves it. If the reference has closed, the alarm link has changed, the requester has lost eligibility, or the policy no longer permits the proposed grant, reject the outdated proposal. Request access again with current evidence.

The API defaults to 1,800 seconds and limits the grant to the tenant’s configured maximum, or 3,600 seconds when unset. While an approval is pending, `expires_at` is the decision deadline. Access starts on approval and lasts for the proposed duration. An operator revokes their own active access. A client administrator revokes every active grant in their tenant.

Use `GetApprovalRequest` to review the proposal. Every vote, rejection or amendment requires a fresh `idempotency_key` and the reviewed `current_payload_jcs_sha256` as `expected_payload_jcs_sha256`. Retry a lost reply with the same key and identical request. The server rechecks the reviewer's current access before returning a saved receipt. A stale role in an existing session does not override a managed directory assignment. Only an MSP operator or client administrator can edit a proposed action.

The CLI requires a reason and displays the proposal before interactive confirmation. For scripted decisions, pass the reviewed digest with `--expected-sha256`. Reuse the CLI’s `--idempotency-key` with identical arguments after a lost response. A replayed revocation does not cancel a later grant.

Use `ListApprovalRequests` with `for_jit_peer_review` to list only unexpired peer requests for other operators. The server checks `tenant_org#approve_jit_msp_peer` independently of operational access. A client lockbox request requires `tenant_org#approve_jit_customer_lockbox`. Discard any outstanding `ListApprovalRequests` page tokens when deploying this version. Results are ordered by creation time and request ID, newest first. Pass `page.next_page_token` as `page.page_token` with the same filters to continue past the last displayed request. Set `page.include_total_count` for a count. Start at the first page to see new requests or after changing the tenant or filters. In **Governance & Audit**, open **JIT Lockbox & Elevation** and use **Refresh from start** in **Peer requests** to return to the newest proposals.

Pause approval writers for migration 054 while PostgreSQL builds the deadline and history indexes. The first sweeps after deployment also process overdue requests from before the upgrade. Each control plane checks its provider’s pending approvals every 15 seconds and closes up to 100 unlocked requests per PostgreSQL transaction. If work is backlogged, the pending queue and decision checks still enforce the deadline. Expiry records the deadline as `resolved_at` and publishes one versioned update per request. Expiry never grants access. Pending actions on a cancelled or completed run close at the earlier of the run’s end and the deadline.

The approval `version` increases on each vote, amendment and resolution. A single vote that resolves a request advances it once. The stream envelope and approval carry the same version. Ignore delayed older records, including votes from before a payload edit. Use the payload digest for the reviewer’s decision so two different reviewers can vote on the same proposal.

## Alarm ingestion and source cutover

Stop alarm producers and drain in-flight deliveries before migration 049. Back up the database and reconcile active alarms with the monitoring accounts. Check especially for unbound records, deleted sources, repeated vendor fingerprints and earlier generated keys. A previous merge or a binding ID already erased on deletion cannot be reconstructed from an alarm row. Use the monitoring history to decide which conditions are still active.

Pause writers during the index replacement. Apply migration 049 and update the API, workers, generated clients and connector SDK together. Old delivery keys and generated fingerprints have changed. Do not replay pre-cutover queues into the new API. Use [ClearAlarm](#alarm-acknowledgement-and-clearing) to clear superseded alarms with a recorded reason, then submit still-active conditions with new keys and their actual binding IDs. Recheck the linked tickets and pages before resuming delivery. Retiring a binding now keeps its historical origin. Use `ClearAlarm` for a remaining alarm after disabling the source.

Send one `OperationsService.IngestAlarm` request per notification. Set a distinct `idempotency_key` per event and reuse it only for an identical retry by the same actor. Provide a stable `dedup_fingerprint` or supply `external_alarm_id` for grouping by that ID and resource. Keys and fingerprints each allow 2048 UTF-8 bytes. Keep the resource and any pinned remediation binding unchanged. The API accepts normalized fields only. Keep raw vendor payloads at the producer.

| Producer | Delivery identity within a reporting binding |
| --- | --- |
| Alertmanager | `fingerprint`, effective status and `startsAt`. Call `normalizeInboundAlerts` for a batch. Supply a new start time on recurrence. |
| Grafana | `ruleId`, state and `evalTimestamp` |
| Datadog | Monitor `id` and unique `eventId` |
| CloudEvents | `source` and `id` |

An enabled reporting binding owns its own active fingerprints. Direct unbound notifications share a separate scope in each tenant. An identical retry returns its original receipt even after the source retires. To report a change, send a new event ID. A cleared severity or lifecycle closes the active alarm. A standalone recovery is recorded without opening an incident.

For `POST /ingest/v1/cloudevents`, send one structured CloudEvents 1.0 JSON object with `source`, `id` and `type`. Use `tenantid` or `data.tenantId` unless the token is tenant-bound. If both fields are supplied they must identify the same tenant. The connector SDK requires the configured tenant ID. The active condition is identified by source, subject and `data.sidUri`, using `type` when both subject and SID are absent. Keep those identifiers stable for recovery and use a new event ID with `data.cleared` set to true or severity `ok`, `resolved` or `cleared`.

## Alarm acknowledgement and clearing

Refresh the alarm before acting on it. Send `tenant_id`, `alarm_id`, its current `expected_version` and a fresh `idempotency_key`. `AcknowledgeAlarm` requires an explicit `acknowledged` value. Set it to true to claim the alarm or false to release it. An acknowledgement records the responder and time. It does not silence monitoring, acknowledge a page, or resolve a ticket. A second claim cannot replace the current responder.

Use `ClearAlarm` with a nonempty `clear_reason` after confirming recovery. Clearing stops the alarm and resolves its outstanding pages. The linked ticket stays open for review. A cleared alarm cannot be changed. If the fault recurs, it gets a new alarm ID.

After an uncertain response, retry the same request and key. On `ABORTED`, reload and review the new revision. A receipt describes the revision committed by that request, which may no longer be the latest. Upgrade generated clients with the API and reload open views before sending alarm changes.

## Maintenance and alarm cutover

Before migration 032, stop writers, drain the relay, and back up the database. Use an authorized maintenance session to check for schedules that need an operator decision.

```sql
SELECT tenant_id, id, title, window_kind, affected_sid_uris, starts_at, ends_at, ical_rrule
FROM public.maintenance_windows
WHERE NULLIF(btrim(ical_rrule), '') IS NOT NULL
   OR (window_kind = 'maintenance_suppress_alarms' AND cardinality(affected_sid_uris) = 0);
```

The migration stops if this query finds any rows. Export them before editing. Stored recurrence rules have never triggered additional intervals. Confirm the intended dates with the tenant, clear the reviewed rules, and schedule each additional interval explicitly after cutover. For a suppression window with no targets, assign the intended resources. Keep evidence of earlier configuration and review any still-active windows before resuming alert ingestion. Migration 032 removes `ical_rrule`, retains existing schedules at version 1 and builds indexes under a table lock.

Deploy the API, workers and web client together. `window_kind` is now a `MaintenanceWindowKind` enum. Use `UpsertMaintenanceWindow` with an idempotency key, title, effect, explicit timestamps and SID targets. For a tenant-wide freeze set `tenant_wide` and omit the targets. To edit a future window pass its ID and `expected_version`. Use `CancelMaintenanceWindow` with a fresh key, ID and expected version to end an active or upcoming window. Cancellation preserves earlier alarm references. Refresh the schedule on a version conflict. Replay a lost response with the original key and unchanged request.

Migration 033 starts each existing alarm at version 1. Earlier relay versions cannot reconstruct prior updates. Close old tabs and start a fresh sync session after cutover. Compare the current alarm state and active pages with the monitoring source. A suppressed alarm needs another alert from the source to open an incident when the window ends.

## Tenant settings cutover

Before migration 034, stop tenant edits and back up the database. Check for slugs that differ only in case. Resolve each collision with the owning provider before bootstrap. Review nonnumeric `jit_approval_mode` values in non-shredded tenants. The migration converts the previous SQL default `self_service_ticket_verified` to numeric mode 1 and advances those tenant versions. Confirm the intended review mode on any restricted tenant with that value before upgrading. Modes 2 and 3 require peer and customer review respectively. The migration leaves shredded rows untouched.

```sql
SELECT provider_id, lower(slug), count(*) FROM public.tenants
GROUP BY provider_id, lower(slug) HAVING count(*) > 1;

SELECT id, autonomy_governance->>'jit_approval_mode' AS mode,
       autonomy_governance->>'require_jit_for_msp' AS restricted
FROM public.tenants
WHERE status <> 'shredded' AND autonomy_governance ? 'jit_approval_mode'
  AND jsonb_typeof(autonomy_governance->'jit_approval_mode') <> 'number';
```

Bootstrap enforces case-insensitive slug uniqueness and numeric review modes. Correct incompatible records before retrying. New direct SQL inserts with no governance object require supervision. Use `CreateTenant` for application defaults, identity setup and audit records. Refresh tenant versions before resuming writes.

## On-call rotation timing

Use tenant team and schedule UUIDs as filters. Omit a filter to list all matches. Every layer needs an ordered list of distinct responder UUIDs and a valid IANA time zone on the schedule. Omit `effective_from` to start at save time. The first person covers the activation instant. For a future start, supply the exact instant and verify it with `ResolveCurrentOnCall.at_time`. Before activation the layer contributes no responder.

- A rotation of 24 hours or any whole number of days changes at the chosen local hour on the activation date plus that many calendar days. The default is weekly. A skipped hour moves forward by the clock change. A repeated hour uses its first occurrence. The next handoff returns to the configured hour.
- Other intervals count elapsed hours. The handoff on the activation date sets the alignment. For example, a four-hour rotation aligned to 09:00 UTC that starts at 19:30 UTC changes at 21:00 UTC, then 01:00 UTC.
- Current participants take precedence in layer order. Unfilled places use the next distinct available participant in rotation order. A temporary override includes its start and excludes its end. The newest active override wins, with the larger UUID breaking creation-time ties. The scheduled primary becomes backup if distinct. `shift_ends_at` is the earliest time to check coverage again, including a layer activation or an upcoming override that can take priority.
- Disabling or erasing a responder removes them from current routing, including direct steps and team leads. Their position stays in the rotation so other shifts keep their dates. Roster lookups use current directory eligibility even when inspecting a different date. Check schedules after directory changes and replace departed staff. An unfilled step can still notify the team.

Before rollout, review existing layer start times, sub-day rotations, handoffs during clock changes and steps without explicit schedule targets. Set valid schedule IDs and review any existing rotations that relied on an assumed start date. Stored start times stay in place.

## Team routing and paging destinations

Open **On-Call → Teams** and check the target tenant. Search by name, routing slug, ID or webhook host. To create a team, choose **New team**, enter the name and slug, then review the destination. To edit or remove a manual team, select **Edit**. Team administrators can see the full settings. Other operators see the destination host and port, with the webhook path, query and signing reference omitted.

- Pick a permanent slug of 1–63 ASCII letters and digits with optional internal hyphens. Letters become lowercase. UUIDs are reserved for IDs. Keep slugs unique within a tenant. An existing ticket keeps the team ID when a display name changes.
- Use a public HTTPS webhook without user credentials or a URL fragment. The optional signing reference must point to an OpenBao key under `openbao://tenants/<tenant-uuid>/`. Leave the reference empty for the team's derived key. Never paste a secret value. Clear both fields to record pages without sending notifications.
- Future notifications use the new destination, including new steps on an open incident. Queued deliveries keep their original URL. Before changing a destination, check open incidents and pending deliveries. Coordinate receiver changes with the on-call team.
- Groups marked **Managed by SCIM** belong to the directory. Manage their membership and display name through SCIM. If a group is removed while its team is still in use, the team remains without its directory memberships. Reload the list before editing a retained team.
- Check published blueprint routes before removal. A missing target can block new tickets. Reusing the slug directs future slug-based routes to the new team. Removal clears team membership and team assignments on tickets. A rotation, policy or incident history can prevent removal, including archived policies and resolved pages owned by the team.

For API clients, `PartyService.ListTeams` returns the current `version` and `paging_webhook_host`. Treat an absent `scim_managed` as unavailable management details. Create with `UpsertTeam`, omitting `team_id` and leaving `expected_version` zero. Supply the same slug, exact team ID, full settings and current version for edits. Send the reviewed ID and version with `DeleteTeam`. Reuse the same idempotency key and body to recover an uncertain response. For an aborted write, reload and review the current details before using a new key.

### Team migration 047

Pause team, directory and paging writers, including background jobs, and back up the database. Check existing team and Event Hub webhook URLs for fragments and port numbers outside 1–65535. Correct those destinations before rollout so delivery can continue. Run the following query with visibility across tenants. It reports ambiguous and invalid keys. Review references in blueprints and external integrations before assigning distinct valid slugs to the reported team IDs.

```sql
WITH routes AS (
    SELECT tenant_id, id, slug, lower(btrim(slug) COLLATE "C") AS route
    FROM public.teams
), reviewed AS (
    SELECT *, count(*) OVER (PARTITION BY tenant_id, route) AS uses
    FROM routes
)
SELECT tenant_id, id, slug, route, uses
FROM reviewed
WHERE uses > 1
   OR route !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
   OR route ~ '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
ORDER BY tenant_id, route, id;
```

Migration `047_team_revisions.sql` trims surrounding spaces, lowercases slugs and starts each team at version 1. It stops on collisions or invalid slugs and never merges teams. Roll out the API, browser and other clients together. Discard open team and manual page drafts, reload settings and verify routes before resuming writes.

## Editing rotations and paging policies

Deploy the API, generated clients, web app and smoke scripts together. Refresh open tabs before editing. In **On-Call**, select a single tenant. Check the primary, backup and next coverage check under **Incident pages**. Use **Rotations & Overrides** for recurring coverage and short-term handoffs. In **Escalation Policies**, review each target and wait before saving.

- Send a new `idempotency_key` for each command, including acknowledgement and deletion. Retry a lost reply with the identical key and request, including the original override times. A conflict requires a fresh read and a new decision.
- Create with no `schedule_id` or `policy_id` and `expected_version` zero. Names are unique within each tenant's active rotations or policies. Edit or remove by ID with the version you reviewed. Team ownership cannot change during an edit.
- Override creation and removal require `expected_schedule_version` and return the incremented `schedule_version`. Choose a positive interval up to 31 days with the end still in the future. Removing a current override restores the next eligible coverage immediately.
- A policy can target its own team's rotation, a responder, or a team lead in the tenant. The first step starts immediately. Each later wait is 1 to 86,400 seconds. The final wait (default 300 seconds) precedes a repeat or exhaustion. Set zero to five additional cycles.
- Manual pages require `expected_policy_version` and the owning team’s `expected_team_version` from `ListTeams`. If either changed, review the current policy and the destination before resubmitting. A page keeps its routing steps even after a policy edit. Review the destination before sending the summary. If the team has no paging webhook, the system records the page without sending an external notification.
- Resolve triggered and acknowledged incidents before retiring their policy. Policies with page history are archived. Remove references in active policies and finish pages with pinned references before deleting a rotation or team. Remove all overrides before deleting a rotation.

### Manual page targets

`TriggerIncidentPage` accepts an open `work_item_id`, an active `alarm_id`, or neither for an independent page. For a linked alarm, supply both IDs from the same tenant. A mismatched or omitted ticket on a linked alarm returns `NOT_FOUND`. A cleared alarm or a terminal ticket returns `FAILED_PRECONDITION`. Maintenance suppression stops automatic paging. An operator can still page a suppressed alarm manually.

For each policy, a triggered or acknowledged page for the same ticket or alarm takes precedence over creating a new one. An existing ticket page wins if both match. A page created before an alarm gains a ticket keeps its original target, message and policy revision. Check `reused_active_page` on the response. When true, OpenMSP returned an existing page without sending the new summary. If delivery is uncertain, retry the identical request with the same idempotency key. Refresh the page list for its current status.

### Listing pages

Deploy the generated clients with the API. `ListIncidentPages` requires a tenant ID. Supply `statuses` as a list of `TRIGGERED`, `ACKNOWLEDGED`, `EXHAUSTED` or `RESOLVED`. Omit the list to include all visible pages. Refresh active incidents with the first three statuses. Exhausted pages remain open for resolution even though escalation has ended.

Pages are ordered by trigger time and then by ID, newest first. The default page size is 100 and the maximum is 500. Request `page.include_total_count` for the visible count across the selected statuses. Keep the tenant and statuses unchanged and pass `page.next_page_token` back in `page.page_token` to continue. Use `offset` only on the first request. A new trigger will appear when you refresh the first page. Status changes can move incidents between lists while you are reading.

### Alarm page cutover

Before migration 050, back up PostgreSQL and pause new page requests and automatic paging. As a database operator with visibility into all affected tenants, check for duplicate active pages.

```sql
SELECT tenant_id, alarm_id, escalation_policy_id, count(*) AS active_pages
FROM public.incident_pages
WHERE alarm_id IS NOT NULL AND status IN ('TRIGGERED', 'ACKNOWLEDGED')
GROUP BY tenant_id, alarm_id, escalation_policy_id
HAVING count(*) > 1;
```

For each result, compare the pages and coordinate with responders before resolving redundant ones in On-call or with `AcknowledgeIncidentPage` (`resolve=true`). Keep one active page. Wait for outstanding notifications and workflow signals, stop the remaining writers, rerun the query and apply the migration when it returns no rows. The unique index rejects duplicates and preserves resolved history. Deploy the API and resume paging.

### Automatic paging

For a ticket assigned to a team, only that team's active policies can match. An unassigned ticket or an alarm without a ticket can match across the tenant. The first eligible policy by case-sensitive name in Unicode code point order wins. No match means no automatic page.

Trouble tickets use the policy's priority threshold. A threshold of 2 covers P1 and P2. Critical alarms count as P1 and major alarms as P2. Cleared or maintenance-suppressed alarms do not page. Zero disables priority and alarm paging. The separate SLA setting handles the 90% warning and breach. A linked ticket that has already reached a terminal state does not page. Triggered and acknowledged pages suppress duplicates for the same ticket and policy.

## Paging delivery and recovery

The page, pinned policy, workflow start and initial notification commit together. The workflow waits for the matching notification receipt before starting the next delay. Each cycle ends with the policy's final timeout. Exhaustion has a distinct receipt even when it names the same responder and step. A team without a configured destination records `SKIPPED`.

The API and background processor share a 30-second claim. Acknowledgement, resolution and moving to another step cancel superseded attempts. A request already on the wire can still reach the receiver. Receivers must deduplicate by the stable `Idempotency-Key` (also sent as `X-OpenMSP-Operation-Id`) and return a 2xx response for a previously accepted operation. This covers response loss and process failure after a send. When a responder has been disabled or erased before an attempt, the signed team alert carries an empty `current_responder_pseudonym_id`. Deduplicate by operation ID even if that field has changed.

After five failed deliveries the page shows `DELIVERY_FAILED`. Retries continue with a backoff capped at one minute, and a workflow callback can request an earlier attempt. Check receiver availability, signing credentials and the configured team URL. Queued messages stay bound to their original destination. If it has changed permanently, contact the responder independently, resolve the stale page and create a new page for the current destination.

When a ticket reaches a terminal state, the server resolves its outstanding pages, including exhausted ones. This includes aborted changes and service orders whose rollback failed. A resolution ends the escalation. Check the order record for any remaining manual recovery work. Where a webhook applies, PostgreSQL queues the resolution alongside the ticket change. Check older terminal tickets for unresolved pages and close those manually.

After the last wait and any repeats, an unanswered page becomes `EXHAUSTED`. It can still be resolved. A delayed acknowledgement leaves it exhausted, even if another page has opened for the same ticket and policy.

Before migration 017, drain running escalations as described in the worker cutover. Check any exhausted pages with unconfirmed delivery directly with the responder. The migration retains existing receipts and marks superseded pending operations cancelled. It cannot establish whether an unrecorded final notification was accepted.

## Billing cutover

Restart any in-progress `ListTenantUsageStatements` traversal at the first page after switching to revision cursors. Discard saved offset tokens. Clients that show the history total must set `page.includeTotalCount` on the first request. This pagination change leaves signed statements intact.

Migrations 021 and 022 change the signed statement format and the underlying counters. Upgrade the API, web client and billing consumers together.

1. Stop billing and drain writers before bootstrap. Back up PostgreSQL and retain the OpenBao key versions and original exported statements needed for reconciliation. Record counts per tenant and month, statement IDs, revisions, digests and HMACs from `public.tenant_usage_statements` under an authorized maintenance role.
2. Run bootstrap. Migration 021 preserves the entire original table as `public.tenant_usage_statement_archive`. Only authorized offline maintenance with a role that bypasses row security can read it. Compare it against the backup before issuing replacements. The old rows lack a reliable format identifier. They are unavailable through the live API and the current verifier cannot establish their validity.
3. Check opening priorities and seat history before recomputing a historical period. Migration 022 takes the opening priority from version 1 work items. Older items with later edits have unknown opening priority and do not count toward P1/P2. The migration seeds stored key creation and shredding times and the latest available SCIM status. Earlier directory changes, deleted directory entries and missing usage facts cannot be reconstructed. Reconcile gaps against retained records before billing.
4. Restart the upgraded writers. Issue any needed statements using fresh command keys. The new revision sequence starts at 1 per tenant and period. Verify the exact returned document and keep the link between the original evidence and the replacement in the billing system. See the [metric definitions and verification procedure](../architecture/01-tmf-oda-mapping.md#monthly-usage-statements).

A rollback requires the pre-migration backup and corresponding binaries. Preserve any new documents and reconcile activity since the backup first.

### Correct pre-enrollment seat counts

Before applying [migration 046](../../schemas/postgres/046_meter_registered_keys.sql), pause billing, enrollment and grant writes. Back up the database and export the revisions and digests of statements already issued. Use a migration account that can see all tenants. The upgrade locks the subject key table while it replaces the trigger and appends corrective seat events.

A direct assignment can reserve a subject ID before registration. Previously, the reservation counted as a seat. The new trigger counts the subject from the first wrapped profile key, subject to directory status. For a still-unregistered active row, the migration appends an inactive event at the initial timestamp. The event with the higher ID takes precedence. No signed statements are rewritten.

Verify that this check returns no rows. Then restart the writers and compare affected periods with the enrollment records. For a previously reserved subject who has since enrolled or been erased, the old history cannot always establish the first registration date. Reconcile those intervals separately before issuing any replacement revision.

```sql
WITH latest AS (
    SELECT DISTINCT ON (tenant_id, subject_id) tenant_id, subject_id, active
    FROM public.usage_seat_events
    WHERE source = 'key'
    ORDER BY tenant_id, subject_id, effective_at DESC, id DESC
)
SELECT k.tenant_id, count(*)
FROM public.subject_encryption_keys AS k
LEFT JOIN latest AS e ON e.tenant_id = k.tenant_id AND e.subject_id = k.subject_pseudonym_id
WHERE COALESCE(e.active, false) <>
      (k.key_state = 'active' AND COALESCE(k.wrapped_dek_ciphertext, '') <> '')
GROUP BY k.tenant_id;
```

## Browser cache deployment

Roll out the control plane and web client together. Close existing tabs before switching versions and sign in again afterward. The browser key is scoped to the role and tenant binding. Checkpoints encrypted with the previous key are unusable and rebuild from the authoritative snapshot. This affects only browser caches. Save or submit drafts before closing the page.

If browser session startup fails across pods, check JetStream KV access to `openmsp_browser_cache_nonces` and OpenBao Transit availability. A failed key rotation returns HTTP 503 on `POST /auth/logout`. Restore access to the shared bucket and sign out again to confirm invalidation. Clearing only a pod's local state cannot confirm a shared sign-out.
