# ADR 0012: `v1.0.0` Production GA — Zitadel Auto-Bootstrap, SCIM 2.0, Kubernetes Live SID & Remediation, Durable On-Call, OpenBao-Signed `TMF635` Metering, GitOps Drift Lock & OpenTelemetry

- **Status:** Accepted (`v1.0.0` Production GA)
- **Date:** 2026-12-23
- **Deciders:** OpenMSP Core Architecture

## Context

Following Milestone 4 (`v0.5.0`), OpenMSP delivered its full multi-tenant kernel (`FORCE ROW LEVEL SECURITY`, Logical WAL -> NATS JetStream, Active-Standby Neo4j 5.26, SpiceDB ReBAC, OpenBao KMS, Embedded OPA Rego v1, SeaweedFS S3 Object Lock WORM RFC-6962 Merkle anchoring, Temporal workflows, and 100% StyleX local-first web surfaces). To cut **`v1.0.0` Production GA** as a turnkey open-source ServiceNow replacement for Managed Service Providers and Enterprise Platform Teams, six production operational pillars remained:

1. **Zero-Touch Identity & Workforce Lifecycle:** Eliminating manual OIDC client registration on first boot and supporting enterprise IdP (Entra ID, Okta, Google Workspace, Zitadel) automated onboarding/offboarding via SCIM 2.0 without breaking NIS2/GDPR cryptographic subject separation.
2. **Native Kubernetes Fleet Operations:** Discovering live Kubernetes cluster workloads into the TM Forum SID graph without ever reading Kubernetes `Secret` objects, and executing bounded, capability-gated Day-2 remediation without opening `pods/exec` or arbitrary raw YAML apply backdoors.
3. **Durable First-Party On-Call & Escalations:** Running timezone-aware SRE rotations, temporary shift overrides, and multi-step escalation timers natively on Temporal rather than requiring external SaaS paging dependencies.
4. **Cryptographically Verifiable MSP Billing & SLA Metering (`TMF635`):** Producing monthly usage and SLA statements that MSP finance teams and authorized client administrators can check through the trusted Transit service.
5. **Blueprint-as-Code GitOps CLI & Drift Prevention:** Preventing ad-hoc UI edits from silently drifting away from GitOps-managed Effect `Schema` / YAML / JSON Layer-1 Blueprints while keeping Layer-2 tenant subtype narrowing open to `client_admin`s.
6. **Zero-PII Production Telemetry, TMF v5 CTK Conformance & Live Kubernetes Smoke Verification:** Exposing OpenTelemetry W3C traces + isolated `:9090/metrics` Prometheus telemetry, RFC 6902 / RFC 7396 TMF v5 CTK semantics, and an automated live `k3d` + Helm `1.0.0` verification gate.

## Decisions

### 1. Stage 2b Zitadel Management API Auto-Bootstrap & Per-Tenant SCIM 2.0 (`/scim/v2/*`)
- **Stage 2b Zitadel Bootstrap (`internal/bootstrap/zitadel.go`):** When `bundled-zitadel` is deployed with an admin PAT/machine token, `openmsp-bootstrap` idempotently provisions the `OpenMSP` Project, all 7 role keys (`msp_lead`, `msp_operator`, `client_admin`, `client_it_staff`, `client_approver`, `client_requester`, `compliance_auditor`) with OIDC role assertions enabled, and a zero-secret PKCE `S256` Web Application (`openmsp-web`), persisting `oidc_web_client_id` and `zitadel_project_id` on `public.providers` so `/auth/config` serves `oidc_client_id` zero-touch.
- [Directory writes and erasure](../operations/stateful-services.md#subject-profiles-and-scim) use the same subject key, version and tenant checks as administrator requests.
- [SCIM credentials](../operations/stateful-services.md#scim-credentials) are scoped to a tenant. The initial response is the only opportunity to retrieve the bearer. The command ledger stores the token ID and seal. PostgreSQL retains a SHA-256 digest, a short prefix and lifecycle metadata. Authentication requires an active tenant and checks expiry and revocation under the credential lock.
- [Directory groups and grants](../operations/stateful-services.md#directory-groups-and-grants) bind each assignment to the tenant and immutable Group ID. Each group controls one team. Renaming a group preserves access. Deleting it clears the assignments and membership while preserving teams referenced by operational records.
- Deactivation and deletion commit the directory change, audit and ordered authorization work together in PostgreSQL. A disabled client cannot regain access from an old role claim. Recovery delivers pending relationship changes, temporary access revocation and browser cache invalidation. Re-enabling an account requires a fresh role or membership grant.

### 2. Kubernetes Live SID Discovery & Capability-Gated Remediation (`cloud.kubernetes`)
- Implemented in `packages/connector-sdk/src/day2_kubernetes.ts`, `kubernetes_workloads.ts` and `kubernetes_pods.ts`.
  - **`in_cluster_service_account`** is permitted exclusively on `EDGE_MTLS` workers (`CONTROL_PLANE` attempts fail closed so customer connectors can never inspect the OpenMSP host cluster). Multi-cluster `CONTROL_PLANE` or `EDGE_MTLS` bindings use **`kubeconfig_bearer_secret`** via OpenBao or projected edge secrets through DNS-pinned SSRF transport guards.
  - **Hard-Coded API Path Allowlist:** Discovery enumerates `Namespace`, `Deployment`, `StatefulSet`, `DaemonSet`, `Service`, `Ingress`, and warning `Event`s into SID `RFS`/`Resource` nodes and `REALIZED_BY`/`DEPENDS_ON` edges. Any path matching `/secrets`, `/exec`, `/attach`, `/portforward`, `/proxy`, or RBAC APIs is structurally blocked.
  - **Typed Capability-Gated Tools:** `k8s.describeWorkload`, `k8s.getPodLogs` (bounded tail, marked `taintedUntrustedOutput: true`), `k8s.deletePod` (requires a live unhealthy member and verifies a new ready pod against the original controller and membership), `k8s.rolloutRestart`, `k8s.rolloutUndo`, and `k8s.scaleWorkload` (verifying `expected_resource_version` and enforcing `[0..max_allowed_replicas]` <= `64`).
  - Both worker types [verify the original workload](../operations/stateful-services.md#kubernetes-remediation-scope) and its submitted template or scale target before declaring convergence. Rollout history stores a template digest so environment values stay out of receipts.

### 3. Temporal-Orchestrated On-Call Rotations, Escalation Policies & `/on-call` Surface
- [Rotation timing, responder eligibility and paging recovery](../operations/stateful-services.md#on-call-rotation-timing) apply to both the live roster and escalation steps.
- Rotation schedules (`public.oncall_schedules`), time-boxed shift overrides (`public.oncall_overrides`), multi-step escalation policies (`public.escalation_policies`), and incident pages (`public.incident_pages`) enforce per-tenant `FORCE ROW LEVEL SECURITY`.
- Temporal runs `onCallEscalationWorkflow` and receives `openmsp.oncall.ack` on `wf-oncall-<tenant_id>-<page_id>`. [Versioned commands and routing rules](../operations/stateful-services.md#editing-rotations-and-paging-policies) govern manual pages, ticket priority changes, critical and major alarms, and SLA warnings and breaches. Configured team webhooks receive signed CloudEvents. Operators can acknowledge a page in one click on `/on-call`.

### 4. OpenBao-Signed `TMF635` Tenant Usage & SLA Breach Metering
- The [monthly usage contract](../architecture/01-tmf-oda-mapping.md#monthly-usage-statements) defines period boundaries, event and snapshot counters, and the signed document. Issuance locks the tenant and month in PostgreSQL before selecting the next revision, reading the counters and signing. The database stores the exact document with its audit entry and command receipt in one transaction.
- Operators can inspect the signed fields, check a revision through OpenBao and download its CSV in Governance. The portal requests the latest statement for the selected organization. Use the [billing cutover](../operations/stateful-services.md#billing-cutover) for existing clusters.

### 5. GitOps Blueprint-as-Code CLI & Server-Side Layer-1 Drift Lock
- `cmd/openmsp` adds `openmsp blueprint compile|lint|diff|apply|export` (compiling `@openmsp/blueprint-sdk` Effect `Schema` `.ts` modules via Node 22 `--experimental-strip-types` as well as `.yaml` and `.json`) and `openmsp jit request|approve|revoke`.
- A published revision keeps its original schema, form layout, CEL rules, fulfillment workflow, autonomy tier and descriptive fields. Publish edits under a new minor version. An identical retry retains the original UUID and creation time. Releasing a GitOps lock only changes management of the targeted major. Deprecation preserves content and is permanent.
- A GitOps publication records the manifest digest in `gitops_manifest_sha256`. A lock on any major of the same owner and key blocks ordinary manual publication. Tenant administrators can still customize published majors.
- An MSP lead releases a major by including its complete map of managed revision IDs to manifest digests in `ApplyBlueprintRequest.release_gitops_locks`. The server checks the set inside the publication lock. A changed set aborts the request. A missing lock fails the precondition. A successful release records `blueprint.gitops_lock_broken` with the affected IDs and digests.
- The editor releases protection with the stored definition. The CLI command `openmsp blueprint apply --file <manifest> --break-gitops-lock` reads the current locks, releases that major and applies the supplied manifest as unmanaged in one operation. Review the manifest and target versions before invoking it. Other majors keep their locks.

### 6. OpenTelemetry (`OTLP` + Isolated `:9090/metrics`), TMF v5 CTK & Live `k3d` Helm `1.0.0` Gate
- W3C `traceparent` spans propagate end-to-end across Web/CLI, Go Control Plane (`internal/telemetry`), and TypeScript workers (`OTEL_EXPORTER_OTLP_ENDPOINT`), while zero-PII Prometheus histograms and operational lag gauges (WAL relay LSN lag, Neo4j projector sequence lag, active SLA breaches, unanchored WORM entries, active On-Call pages) are served exclusively on internal port `:9090/metrics` (fenced by `NetworkPolicy` and omitted from public Gateway `HTTPRoute`s).
- The TMF Open API v5 facade adds `@schemaLocation` JSON Schema resolution, RFC 6902 `application/json-patch+json` (`test`/`replace`/`add`/`remove`), RFC 7396 `application/merge-patch+json`, and `TMF635`/`TMF655`/`TMF656` endpoints, verified alongside `scripts/k3d-smoke.sh` in CI.
