# Surfaces, NATS JetStream Sync & Offline-Inert Browser Cache (v1.0.1)

---

## 1. Role-Split Surfaces & Visibility-Scoped Local-First Sync

1. **Operator Command Console (`msp_lead`, `msp_operator`, `client_admin` and `client_it_staff` -> `TanStack DB` via Authoritative Snapshot + NATS JetStream)**:
   - Serves both cross-tenant MSP technicians and single-tenant Enterprise / Client IT engineers (`client_it_staff`) with `<16ms` local-first triage over an authoritative SQL working-set snapshot (`SyncService.BootstrapSyncSnapshot`) followed seamlessly by live JetStream deltas.
   - **Fail-Closed Production Runtime**: Production web images build with `VITE_OPENMSP_DEMO_MODE=false` (`deploy/docker/Dockerfile.web`). Embedded demo fixtures are loaded only when explicitly opted in via `VITE_OPENMSP_DEMO_MODE=true`; HTTP `503` or offline outages surface explicit retryable error states while preserving unsent drafts without minting synthetic ticket IDs.
   - **3-Tier Visibility Enforcement & Synthetic Downscope Tombstones**: For `client_it_staff`, `SyncService.StreamDeltas` strips all `VISIBILITY_TIER_MSP_INTERNAL` entities and emits an immediate synthetic `DELTA_KIND_DELETE` tombstone whenever an item's visibility transitions from `tenant_internal`/`public_requester` to `msp_internal`.
   - **Encrypted browser cache.** The browser commits working rows and cursors to IndexedDB atomically. The control plane issues the key over authenticated TLS. The browser keeps the key in memory. Web Locks elect a leader tab when available. Tabs without the required coordination APIs use polling. Temporary access data stays in memory.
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
- Stream deltas carry explicit typed envelopes (`RECORD_FULL`, `RECORD_POINTER` hydrated prior to delivery or via point `GetWorkItem`, and `SLA_TIMER_UPDATE` with the ticket’s complete set of timer snapshots) routed through one shared monotonic version-aware browser projector. Timer patches apply only at the same ticket version. A missing or older cached ticket requires a fresh read. Each timer carries its own warning, breach and completion state.
- A `CFS_HEALTH` snapshot uses the visible work items and active alarms for each service, even on a health-only subscription. The response includes only the subscribed collections and their cursors. An alarm counts once per service whether it targets the service directly, is linked through a work item, or both. Only unresolved SLA timers on nonterminal work items contribute risk. If the service inventory cannot be read, retry the snapshot.
- Alarm and approval snapshots include the stored version. A delta must carry that same version in its envelope and payload. Browsers reject inconsistent records and ignore older versions even when their timestamps are later. Each new report on an open alarm, acknowledgement change or clear advances the version.

---

## 3. `@openmsp/ui` 100% StyleX Design System & Scoped Portal Branding (ADR 0009)

- **Zero Global `.css` Files**: Paired light and dark tokens (`tokens.stylex.ts`) and native HTML primitives (`ModalDialog` `<dialog closedby="any">`, `SortableTh` `<th aria-sort>`, `ResponsiveTableRegion`, `Button`, `StatusBadge`) live in `@openmsp/ui` and compile at build time via `@stylexjs/unplugin/vite` (`@layer` atomic CSS).
- **Invariant SRE Console vs. Scoped White-Label Portal**: The Operator Command Console uses a fixed light/dark SRE palette, while runtime `WhiteLabelConfig.primaryColorHex` values are validated via Effect `Schema`, quantized to 8-bit `#RRGGBB` before WCAG `4.5:1` contrast verification, and scoped strictly to the Client Self-Service Portal container via StyleX dynamic style functions.

## 4. Operator navigation and queue

The header selects the global tenant. A workspace in aggregate view offers a separate target for tenant operations. Switching the global selection to one tenant also scopes the workspace. The active tab in Governance, Blueprints & SLA and Integrations stays selected when you change tenants. Drafts and review dialogs belong to the originating actor and tenant. Confirming a tenant switch discards unsaved edits. When the navigation links no longer fit, Menu opens the same controls in a native popover. Escape closes it. Ctrl or Command + K opens the command palette outside other dialogs.

Open `/triage` to start with the highest-priority ticket. P1 is highest. Unranked tickets sort last in either direction. Priority and severity appear separately. Sorting the queue or receiving a new incident keeps the selected ticket open while it still matches the filter.

The `q` parameter filters the display key, summary or SID URI. The `item` parameter opens a specific ticket ID. A link outside the tenant or filter shows a warning and leaves ticket actions unavailable until you choose a row or dismiss the warning. Typing a filter that excludes the selected ticket removes `item`. Back and Forward restore each entry’s filter and explicit selection.

The triage queue uses ticket IDs for both Table and Virtual. Rows are measured as text wraps. The wide table uses sortable column headers. At narrow widths each row stacks and a single Sort by selector exposes the same fields and directions. When a row has focus, J/K or the arrow keys move selection, Enter or Space selects, A starts work on the selected ticket and S focuses the approval panel. Orders are managed by fulfillment. The queue shows the next outstanding SLA. An active breach takes priority, followed by the nearest running deadline, then paused obligations. The timeline shows all metrics. Sorting by SLA compares the displayed countdown, with completed and missing timers last. Running countdowns measure time to the projected instant. A paused clock shows remaining business time. “Due now” is a local estimate. Only an explicit breach from the server turns the indicator red. The clock pauses rendering in hidden tabs and refreshes from the current instant on return.

### Change a ticket’s status

Choose **Start work** or **Resume work** to move the selected ticket into progress. To wait for the customer, choose **Await customer**. On incidents and problems, select **Customer information** for a question or **Customer sign-off** for approval. The SLA policy determines whether the clock pauses.

Choose **Resolve ticket** or **Complete change** to review the organization, ticket, and new status. Everyone with ticket access can read the reason. Leave it blank to use the displayed default. A terminal status stops the SLA timers and resolves outstanding on-call pages. Check alarms separately before clearing them.

If another person changes the ticket during review, cancel and review the latest version. If confirmation is lost, **Retry change** sends the original details and revision. A retry cannot overwrite a newer edit.

### Ticket alarms

On the selected ticket, **Alarms** shows the active signals, affected resources, reporting sources and acknowledgement state. On narrow screens, choose **View alarms** to move directly to the list. Expand **Cleared alarms** for earlier recoveries.

- Choose **Acknowledge** to record yourself as responder or **Release** to remove the current acknowledgement. On-call pages have their own acknowledgements.
- Choose **Clear alarm** only after confirming recovery. Check the tenant, ticket and alarm in the dialog. Describe the evidence for the audit log. Clearing resolves pages linked to this alarm and leaves the ticket unchanged.
- If another responder or the monitor updates the alarm during review, cancel and read the new status. If the reply is lost, choose **Retry change** without editing the details. The application uses the same key and preserves any newer state received from the live stream. See [alarm commands](../operations/stateful-services.md#alarm-acknowledgement-and-clearing).

### On-call incidents

Select a tenant and open **On-Call → Incident pages**. The open list includes triggered, acknowledged and exhausted pages. Its tab count covers all visible open incidents. The workspace refreshes open pages every ten seconds. Select **Show more open incidents** for another 25. Expand **Resolved incidents** to load history in groups of 15. Use the linked ticket key to move directly to its timeline in Triage.

Under **Page a team**, choose an escalation policy and review the first responder step and destination. A webhook receives the summary. A team without a webhook records a page locally. Follow the tenant’s disclosure rules when writing the summary.

- Keep **Independent page** for an incident that has no linked ticket or alarm. Each new submission creates a separate page.
- Select an open ticket to stop escalation automatically when the ticket closes. Select an active alarm to include its current ticket, if any. Clearing the alarm resolves the alarm’s page. Manual paging can override maintenance suppression.
- If the policy already has an active page for the selected target, use **View active page**. A concurrent submission can also return an existing page. The draft remains unsent. After a lost reply, choose **Retry page** with the same selection and text to recover the original result.
- **Acknowledge** stops further escalation. **Resolve** moves the page into history. These actions leave the ticket and alarm states unchanged. Check the delivery status before assuming anyone received a notification.

### Related tickets

Use **Related tickets** in Triage to see which incidents block, duplicate, cause or mitigate each other. Each phrase describes the selected ticket. For example, if you see **Is blocked by ITEM-2**, ITEM-2 is the blocker. Follow its key to open the timeline. Following a relationship clears the queue filter, keeps the tenant selection and adds a browser history entry. Use Back to restore the original filter and ticket.

Choose **Link ticket**, pick a relationship, then search for another visible ticket in the same tenant by key, ID or title. The picker shows five results at a time. Enter the full key to bring an exact match to the top. Check the sentence above the confirmation button. **Remove** previews the specific link and keeps both tickets and their histories. Retry an unconfirmed change with the original details. For cross-tenant incident coordination, use the [swarm commands](../operations/stateful-services.md#related-tickets-and-major-incident-swarms).

### Submit a request in the Client Portal

Choose an organization, then **Open a ticket**. Enter a summary, add the impact and affected service if known, then choose **Create Support Ticket**. If submission fails, the form keeps the draft. Retry without changing the details to reuse the request key. Switching organizations cancels the pending browser request. The server might already have accepted it. Return to the same organization and check **Tickets and orders** before changing the draft.

**Find help** can suggest an article, a ticket or an order. A suggestion can prefill a blank form. It leaves an existing ticket draft alone. **Keep draft** keeps your order details. **Replace order draft** fills in the suggested order and clears the optional service link. Review the fields before submitting. You can switch between **Browse catalog** and **Open a ticket** without losing entries for the same offering. Changing organizations closes the order form. Save any needed order details before switching.

**Tickets and orders** puts your last submitted item first, then shows active requests before finished ones. Lists with more than five entries let you search by key, title or ID. An exact key or ID appears first. **Show more** moves keyboard focus to the first additional entry. **History** shows updates and notes. **Files** shows available attachments and actions. For eligible roles, **Usage and SLA** shows the latest statement with its revision and digest under **Statement details**.

### Ticket visibility and refresh

A requester sees public tickets they own or can view through a work item grant in their organization. A grant cannot make an internal ticket public. The ticket list, individual lookup and initial sync snapshot enforce the same visibility rules. The portal keeps its last complete list if a refresh stops early, repeats an item or changes the total between pages. Select **Refresh** to try again.

`OperationsService.ListWorkItems` accepts tenant IDs or slugs. An omitted tenant filter includes every authorized tenant. A filter with no matching authorized tenant returns an empty page. Search matches literal text in the display key, title, description or primary resource URI. Use the lifecycle states displayed by the API, such as `RESOLVED` for a resolved ticket or `COMPLETED` for a completed order.

Visibility and filters apply before pagination. Results sort by priority, tenant ID, display key and item ID. Use the returned page token with the same filters. Each page includes the full matching count, even when the offset is beyond the last item. PostgreSQL reads the page, total and child rows in one transaction. Separate page requests can observe intervening changes.

Use the same idempotency key and unchanged details to retry a ticket creation, edit or status change. A successful retry returns the original revision. Open the ticket or refresh the list for its latest state. If access to the ticket or the recorded revision has changed, the API can return `NOT_FOUND`. Check access before submitting a new request.

### Ticket updates

Select a ticket in Triage or choose **History** beside a ticket in the Client Portal. **Ticket updates** shows the five newest visible entries, including status changes, their reasons and notes. Times use your device's time zone. Open **Earlier updates** for the next 25 entries. Choose **Load earlier updates** to continue. Use **Refresh** to check for new replies.

Check **Who can read this note** before posting. In Triage, the default includes the tenant's IT staff, admins, approvers and MSP staff with ticket access. Select **Everyone with ticket access** to respond to the requester. **MSP staff only** keeps an internal note out of customer views. A requester can only post to everyone with ticket access.

Drafts stay in memory for the current workspace, person, role, tenant and ticket. Reloading discards drafts. If confirmation fails, retry the unchanged draft to reuse the same request key. A reply to an earlier post leaves any newer draft in place.

### Sign-in and sign-out

Sign in with your organization's account. OpenMSP uses OIDC authorization code flow with PKCE. It preserves the local return path and search filters through the redirect. Only the short-lived handshake goes into session storage. Access and refresh tokens stay in memory.

The browser reads the name from the identity token when available. The control plane authenticates the access token and resolves the subject, role and tenant through `/auth/config`. A renewal keeps that resolved actor. A changed subject, role or tenant ends the session. The lead and operator roles have separate permissions, query caches and sync channels. Development persona changes cancel in-flight requests before loading the next workspace.

The control plane uses a shared JetStream KV nonce per subject with a 12-hour TTL. Each store epoch, actor, role and tenant binding has a distinct key. Pods confirm the shared nonce before issuing a key. **Sign out** removes the nonce for every role of that subject and asks other tabs on the same origin to clear their session. The browser drops the RAM key, clears in-memory projections and requests deletion of IndexedDB records before waiting for the server. If OpenMSP cannot confirm shared invalidation, close your other OpenMSP tabs. Sign-out does not end your organization's identity-provider session or revoke issued access tokens.

### Browser cache renewal

Each tab imports a non-extractable key with a 15-minute lease. Renewal starts one minute before a full lease expires. Routine renewal preserves drafts and stream positions. A refresh can withdraw a tenant or change it to memory-only storage. The browser enforces those restrictions before waiting for the new snapshot. It also tells other tabs in the same session to remove withdrawn records and keep memory-only tenants out of IndexedDB. The tab processing stream responses applies those restrictions even if the refresh fails. A storage restriction alone leaves the tenant’s records visible in memory and does not advance the stream cursor. Retry the unchanged request to reload the authorized records. If the store epoch, tenant grants or RAM-only policy change, the tab discards its local projection and reloads the authorized workspace. Requesters reload only their ticket list. A different key in the same epoch ends the session.

When renewal fails, the tab retries until the original deadline. A suspended page checks the deadline when it resumes. The **Workspace paused** screen replaces the workspace on expiry. The browser clears the in-memory key, rows and query results. Select **Retry connection** to obtain a new lease. You can continue if your sign-in is still valid. Save work promptly because a workspace reset can discard unsent drafts.

### Integrations

Choose a target tenant to view **Connectors** or **Webhooks**. The active tab loads 20 registrations at a time, newest first. **Load more connectors** moves keyboard focus to the first added row. **Load more subscriptions** expands the subscription picker and returns focus to it. Narrow screens include **Go to registration** so a long inventory does not block access to the form.

The client fetches the delivery queue only for the selected subscription. It selects a sole result automatically only when the whole list fits on one page. Inspect the destination and ID before replaying deliveries or removing a subscription. The receiver address omits query parameters. Unsubscribing also deletes pending deliveries and past attempts. See [webhook registration](../operations/stateful-services.md#webhook-registration-boundary) for recovery and delivery semantics.

If loading another page fails, retry that page without losing the rows already loaded. If a refresh fails, refresh the saved list before acting on it. Each write has its own request key. Keep the same tenant and unchanged draft or confirmation open to retry an unconfirmed action. Switching tenant clears selections and pending confirmations. See [integration inventory](../operations/stateful-services.md#integration-inventory) for client, worker and kernel rollout.

### Audit history

In **Governance & Audit**, choose a tenant and open **Audit history**. The ledger shows the latest 100 entries in sequence order. Its head is the newest sequence at the time of that read. Choose **Latest** to refresh it, **Previous 100** or **Next 100** to move from the displayed range, or **Find entries by sequence** to look up a particular interval. Enter the same sequence twice for one entry. The browser requests metadata only.

Choose **Inspect** to check an entry against its sealed batch. A recent entry may still be waiting for its first seal. A proof identifies one entry. **Verify full ledger** checks the entire chain and all sealed batches, regardless of the displayed range. A failed check and an unavailable check have separate messages. Expand a sealed batch to see the Merkle root, bundle digest and object location.

**Seal next batch** is available to MSP operators and leads. Review the tenant name and UUID before confirming. This permanently archives the oldest waiting entries, up to 512 for a new batch. A pending batch keeps its original range. After a lost reply, choose **Retry sealing** in the same tenant workspace to recover the result. Switching tenants or leaving the workspace discards the browser's retry key. Check the sealed batches before starting another request. The [operator guide](../operations/stateful-services.md#audit-history-and-manual-sealing) covers CLI recovery. Demo mode simulates the workflow without writing objects or verifying evidence.

### Temporary access

The shell and portal share one tenant directory per actor, role and tenant binding. The primary list contains accessible tenants. A compliance auditor receives only names and IDs. Operators see eligible restricted tenants under **Request temporary access** in the header. Active grants appear with a temporary access label. The portal and workspace selectors only offer accessible tenants. When a selected organization disappears from the portal, choose another one to continue. Revoked organizations lose their local drafts.

Select a restricted tenant in the header or open JIT Lockbox & Elevation in Governance & Audit. Both forms require an active ticket or alarm reference and an audit justification. Requests are capped at the lesser of 30 minutes and the tenant limit. A pending peer or customer approval leaves the current scope unchanged. Only the header switches tenants automatically, after the active grant has been confirmed in a new snapshot.

If a response is lost, retry the unchanged form before closing it. The browser keeps the command ID with that draft in memory. Closing the view stops waiting and can discard that ID. It cannot recall a request the server has already accepted. Check access before submitting a new one. The control plane checks each subscriber’s access when it receives a revocation event. Only a subscriber who lost access receives scope tombstones. Revocation removes that tenant’s rows, cursors and query cache entries and notifies other tabs in the same session. A failed directory refresh leaves the revoked tenant unavailable.

The **Peer requests** queue on the same governance tab lists pending requests by other operators. Select **All authorized tenants** to review across eligible tenants or use a single tenant in the header to narrow the queue. Peer review uses a separate, memory-only query. Reviewing a request gives no access to the underlying ticket or to the tenant’s synchronized data. The request form has its own explicit tenant selection. Each page shows the proposed durations, reasons and local decision deadlines. Choose **Refresh from start** to pick up requests submitted while you were reviewing an older page.

Client approvers and admins review customer lockbox requests in the portal for their own organization. Select **Review access** to check the requester, tenant, ticket or alarm ID, justification, grant duration and decision deadline. Granting access starts the clock immediately. Rejecting an individual request leaves other requests and active grants unchanged.

In the opt-in browser demo, select **Nordic Defense Systems** and enter the active ticket `ND-SEC-881` and a justification. The example policy grants up to one hour. If you resolve the ticket, it can no longer support a new grant. The demo keeps its records in the current page and starts over on a full reload.

### Decisions, drafts and execution history

Triage lists each proposal for a ticket. Select **Review change** to inspect the exact action and its required approvals. The portal offers the same review for proposals that require a customer signature. One rejection closes the request. When co-signing is required, each listed production service needs both an MSP and a client vote. The coverage count includes a service only after it has all required approvals. Switching a development persona never submits a vote.

Use **Edit proposal** to change the desired result. Keep the listed target resources and the expected current revision. **Save and reset votes** clears previous votes and leaves the request pending. A connector change requires a new evaluation. The requester and every editor must leave the decision to independent reviewers. A reviewer who has already voted cannot vote twice on the same revision. If a request changes during review, close the dialog and reopen the current revision. Cancelling or finishing a run expires any still-pending proposals for that execution.

Unchanged order, note and decision retries in the same editor reuse their command IDs. Sending a note preserves any newer text the operator has typed. The flight recorder is available to MSP operators. Cancellation records the requested stop and queues workflow cancellation. A finished execution keeps its original outcome.

To try a co-signature in the browser demo, open `FB-INC-1042` as an MSP operator and review the rollback. After you approve it, switch to Henrik Solberg and review the same request in the portal. The decision window lasts 45 minutes from demo startup. Letting it expire ends the run without applying a change. A single vote leaves the run waiting for the other reviewer.

### Direct access

In **Governance & Audit**, choose **Direct access** and a tenant. MSP operators and tenant administrators can filter the approved assignments by role, label or exact or partial ID. A label can repeat. Check the full UUID before changing access. Group roles appear separately under **SCIM 2.0 Provisioning**.

Choose a role and paste the subject UUID. Only MSP operators can grant JIT requester and peer approver roles. For a worker, paste its principal UUID or choose **Use OpenMSP worker** for the built-in Temporal service account. Changing between people and workers clears the ID and label. Keep personal data out of labels. Choose **Review assignment** to check the tenant, role and ID before committing.

**Remove** withdraws one direct assignment. Other roles, group memberships and [automatic worker access](../operations/stateful-services.md#worker-assignments-and-tenant-policy) may still apply. Review checks the current assignment and pauses while offline. If a concurrent change replaces the grant, close the dialog and check the new record. If the result is uncertain, refresh the list before starting another request.

### Directory provisioning

Select a tenant in **Governance & Audit** and open **SCIM 2.0 Provisioning**. MSP operators and tenant administrators can issue and revoke [SCIM tokens](../operations/stateful-services.md#scim-credentials). Choose a name and expiry. Copy the secret before leaving the dialog. Leaving the tab clears the one-time value and cancels any local wait. The server may still have completed issuance. Check **Token details** and revoke any credential you could not save. The browser caches metadata separately for each tenant, role and operator.

In **Group roles**, select a provisioned group and tenant role. Check the external ID when two groups share a name. **Review assignment** shows the tenant, Group ID and effect on current and future members. The confirmation checks for changes to that assignment. **Remove** ends one assignment and keeps other grants. After a provider sync, use **Refresh groups** to check the new entries. See [directory groups and grants](../operations/stateful-services.md#directory-groups-and-grants) for the API and upgrade checks.

### Personal data and erasure

In **Governance & Audit**, MSP operators can choose a tenant and open **GDPR Subject Privacy**. Enter an exact email address or subject UUID and choose **Find person**. Nothing is searched while typing. A lookup stays local to the tab. Changing the search, tenant or persona or leaving the tab clears the profile and case reference. Enter a non-personal case number, choose **Review erasure** and check the tenant, subject ID and reference before confirming. Cancel is focused first.

The server checks the reviewed profile version under lock. A changed profile requires another lookup. If the reply is lost, **Retry same request** reuses the key and payload. If you leave the tab, check audit history and resolve the subject by UUID before submitting again. A forensic hold leaves the data in place. Review the case after expiry. No automatic erasure is scheduled.

Erasure destroys the profile key, retires the person's tenant uploads and redacts references in tenant knowledge articles. It clears the subject’s direct role labels, including previously revoked assignments. It also withdraws tenant user grants and temporary access, removes any SCIM link and team memberships, and rotates the browser cache nonce. The pseudonym, historical seat counts and sealed audit records remain. [Operations](../operations/stateful-services.md#subject-profiles-and-scim) covers migration, older records and repair.

### Knowledge articles

Choose a tenant in **Knowledge**. An empty search lists up to 50 recent articles. Enter a topic or error to search titles and text, or open `/knowledge?q=…` with a search term. Opening a result or a portal citation fetches the current full text. The 600-character excerpt can omit verification and recovery steps. Use the full article before acting. The browser keeps searches, article text and drafts in memory. Avoid names and secrets in search links because URLs can appear in history and logs.

MSP operators and tenant IT staff can publish and edit tenant articles. Choose the audience explicitly. **Tenant staff and approvers** includes MSP operators and tenant administrators. **Everyone in this tenant** also includes requesters. Only MSP operators can read and write **MSP only** articles. Tenant administrators and MSP operators can delete a tenant article after reviewing it.

Use **Review provider copy** on a tenant runbook or postmortem to share a separate MSP runbook across tenants. Review both the proposed title and body. Remove customer identifiers, internal links, hostnames and operational secrets that automatic redaction missed. The copy excludes ticket and service links. It stays read-only in tenant workspaces and survives later edits or deletion of the original.

Editing, deleting and sharing require the version opened in the reader. On conflict, preserve any needed text locally in accordance with your data policy, reopen the source and review the changes before resubmitting. Retrying an unchanged command in the same editor reuses the request key. See [knowledge upgrades and erasure](../operations/stateful-services.md#knowledge-upgrades-and-erasure) for the wire contract and recovery checks.

### Service catalog and order progress

Use **Open a ticket** to report a problem with an existing service. **Place order** requests a new service. A related service links the request to an existing service without changing it. The catalog and studio preview use the same schema and field validation. If the selected revision changes while editing, review the new revision before submitting.

**Subscribed services** lists the services linked to this organization. **Open incident** means a visible, active incident references the service. This list does not measure uptime. **Refresh services** checks subscriptions without clearing an order or a support draft.

**Affected service** on a ticket and **Related service** on an order are optional. If a subscription check fails or the service disappears, the form keeps the selection and waits for you to refresh, choose another service or explicitly select **No specific service**. Changing a selection changes the request. If the previous attempt did not return a confirmation, check **Tickets and orders** first to avoid a duplicate.

For `CreateWorkItem`, requesters and client approvers can supply only `impacted_cfs_uris` from `ListPortalServices` for the same organization. A missing subscription returns `FailedPrecondition` before creating a new record. A retry of a confirmed command returns its saved receipt after the normal ticket access checks. A subscription change does not rewrite older tickets.

Unavailable services stay visible. **Check availability** refreshes the catalog and **Ask support** opens the ticket form. Operators can check the published workflow and the tenant’s connector in the [fulfillment guide](../operations/service-orders.md).

Expand a service order in the portal or open it in triage to see each item’s action and progress. Fulfillment controls the order state. If rollback fails, check which changes are still in place before requesting the service again.

### Blueprint editor

In **Blueprints & SLA**, choose a tenant to preview its current catalog. **Check sample** validates the form locally. It places no order. The selector keeps the chosen key and major when the published minor changes.

**Load stored revision** copies the original definition, including its layout, workflow and CEL rules. A published source proposes the next unused minor. A stored draft can publish under its own version. Check **Owner scope** before publishing. Provider-wide changes affect all tenants using that default. For a protected source, an MSP lead can review and release the locks for that major. Releasing a lock leaves unsaved edits in place. Publish them separately after reviewing the new version.

**Tenant override** starts from the saved rules and cap. A draft stays attached to its original revision when switching previews. Return to that revision to save. If another administrator changed the override, copy any edits you need, discard the stale draft and reconcile those edits with the current rules. Disabling keeps the override available to edit. Removing it clears the rules for future requests. Existing tickets retain their creation-time rules.

### Business calendars and SLA policies

Select a tenant in **Blueprints & SLA**. Under **Business Calendars**, choose a time zone and enter weekly windows. A closing time earlier than the opening time ends the shift the next day. **All day** covers the selected weekdays. **Open all day, every day except holidays** replaces the windows with continuous coverage. Enter holidays as dates in the calendar’s time zone.

Under **SLA Policies**, select a calendar or continuous coverage, then review the work type, priority and time units of each target. Leave a metric blank to omit it. An empty target list gives every item one hour for resolution. Policy dates are UTC. The start defaults to the save time and a blank end keeps the policy active. Existing tickets keep their target durations.

**Edit** loads the displayed version. **Refresh** preserves the draft, even if another operator changed the record. Cancel a stale edit and review the saved record before starting again. **Delete** asks for confirmation and rejects policies or calendars still in use. See [calendar and policy cutover](../operations/stateful-services.md#calendar-and-policy-cutover) for the API and migration.

### Maintenance windows

In **Blueprints & SLA**, select the target tenant and open **Maintenance Windows**. Set the time zone before entering the local times. Changing the zone keeps the clock values and changes the UTC interval. Check the preview. During a clock change, enter a skipped or ambiguous time in UTC using the intended offset. Each window runs once and applies from its start up to, but excluding, its end.

- **Suppress alarms** records matching alerts for the specified SID URI without opening new incidents or paging responders. Existing incidents remain open. A fresh report after the window can open an incident even when it repeats a known fingerprint. An upstream clear resolves pages for that alarm.
- **Freeze changes** requires human review for automated changes to the named target. Select **Apply to all resources** to freeze the entire tenant. Alerts still open incidents and can page responders.

Select **Cancel window** to stop applying an active or scheduled interval. Other matching windows remain in effect. **Show history** lists ended and cancelled intervals. See [maintenance and alarm cutover](../operations/stateful-services.md#maintenance-and-alarm-cutover) for the API and migration procedure.
