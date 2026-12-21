# Extensibility, Effect-TS Blueprints & MCP Connector Architecture

ServiceNow's greatest strength (deep customization and ecosystem integrations) is coupled to its worst architectural debt: raw JavaScript stored in SQL tables (`Business Rules`, `Client Scripts`), heavyweight Java `MID Servers` inside customer networks, and proprietary `IntegrationHub` spokes.

OpenMSP solves customization, integration, and private-network reachability from first principles using **Versioned `effect/Schema` Blueprints**, a **Unified Effect-TS + MCP Connector SDK**, and **Outbound-Only mTLS Temporal Edge Workers**.

---

## 1. Versioned Blueprints & 2-Layer Tenant Inheritance

Instead of mutating database columns at runtime or evaluating arbitrary scripts inside SQL transactions, OpenMSP separates **Core Primitives** from **Versioned Blueprints**:

- **Core Primitives (Fixed Relational + Graph Kernel)**: `Tenant`, `Blueprint`, `GraphAssertion`, `SignalAlarm`, `WorkItem`, `SlaPolicy`, `AgentExecution`, `KnowledgeEntry`, `AuditLedgerEntry`.
- **Blueprint Kinds**:
  - `catalog_spec` (`TMF633` Service Catalog item input schema, dynamic UI form layout, and target Temporal fulfillment workflow)
  - `work_item_extension` (custom typed fields, lifecycle transition guards, and SLA selectors for `trouble_ticket`, `change`, `problem`, or `service_order`)
  - `graph_node_class` (custom SID `:Resource` or `:CustomerFacingService` subtypes, required attributes, and staleness TTLs)
  - `runbook_workflow` (declarative DAG / Temporal workflow parameters and Tier 1–3 risk annotations)

### 2-Layer Inheritance (`Provider Root -> Client Tenant Override`)
1. **Provider Template**: An MSP (or Enterprise Platform Team) defines a canonical versioned blueprint `k8s-namespace-request@v3` using `effect/Schema` (compiled to canonical JSON Schema Draft 2020-12).
2. **Tenant Override**: Client Organization `acme-corp` inherits `k8s-namespace-request@v3` automatically and may attach a bounded **Tenant Patch** (adding tenant-specific cost-center enum values, tightening approval thresholds, or mapping tenant connector bindings) without forking the upstream blueprint—so MSP-wide upgrades remain deterministic and conflict-free.
3. **GitOps Sync**: Every blueprint is addressable as declarative YAML/TypeScript in Git and reconcilable via `openmsp apply -f ./blueprints/`.

---

## 2. Unified Effect-TS + MCP Connector SDK

All external integrations are built on a single **Effect-TS Connector SDK** (`@openmsp/connector-sdk`) built around `effect`, `effect/Schema`, `@effect/opentelemetry`, and the **Model Context Protocol (MCP)**.

Every connector implements up to three composable capabilities:

```typescript
import { Context, Effect, Layer, Schema } from "effect"

export interface ConnectorManifest {
  readonly id: string                    // e.g. "argocd", "prometheus", "github"
  readonly version: string
  readonly capabilities: ReadonlyArray<"discover" | "ingest" | "act">
  readonly configSchema: Schema.Schema.Any
}

// 1. DISCOVER: Emit SID CFS / RFS / Resource / Identity assertions with provenance & TTL
export interface DiscoveryCapability<Cfg, Err> {
  readonly discover: (
    ctx: TenantExecutionContext,
    config: Cfg
  ) => Effect.Effect<ReadonlyArray<GraphAssertionBatch>, Err, Telemetry | SecretLease>
}

// 2. INGEST: Normalize external webhooks/streams into TMF642 Alarms or TMF655 ChangeEvents
export interface IngestCapability<Payload, Err> {
  readonly normalizeWebhook: (
    ctx: TenantIngestContext,
    rawPayload: Payload
  ) => Effect.Effect<ReadonlyArray<NormalizedSignalOrChange>, Err, Telemetry>
}

// 3. ACT: Expose Schema-validated MCP Tools annotated with blast-radius & mutation class
export interface McpToolDefinition<Input, Output, Err> {
  readonly name: string                  // e.g. "argocd.rollbackApplication"
  readonly mutationClass: "read_only" | "low_risk_catalog" | "state_mutation" | "destructive"
  readonly inputSchema: Schema.Schema<Input>
  readonly outputSchema: Schema.Schema<Output>
  readonly targetResourceResolver: (input: Input) => ReadonlyArray<SidEntityUri>
  readonly execute: (
    ctx: ApprovedActionContext,
    input: Input
  ) => Effect.Effect<Output, Err, Telemetry | SecretLease>
}
```

### Why `Effect` is Mandatory for Connectors & AI Agents
- **Typed Error Channels**: Rate limits (`RateLimitedError`), transient network faults (`UpstreamUnavailableError`), auth expiration (`CredentialExpiredError`), and deterministic policy rejections (`PolicyDeniedError`) are tracked at compile time and mapped cleanly onto Temporal retry policies (`Schedule`).
- **`targetResourceResolver` -> Neo4j Blast Radius**: Before *any* mutating MCP tool runs, the SDK extracts the target `SidEntityUri`s from the validated tool input and calls the Go Control Plane's **Policy & Blast-Radius Gate** (Neo4j traversal + OPA evaluation) so an LLM can never bypass Tier 0–3 authorization.
- **Zero-Leak Secret Leases**: `SecretLease` is provided via an `Effect.scoped` `Layer` that acquires a short-lived, tenant-namespaced credential from **OpenBao** (or local Edge secret store) for the duration of a single Temporal activity and zeroes/revokes it on scope exit.
- **Automatic OpenTelemetry Spans**: `@effect/opentelemetry` propagates the W3C `traceparent` across Go -> Temporal -> Effect-TS Worker -> External API -> Audit Ledger.

---

## 3. Outbound-Only mTLS Temporal Edge Workers (Replacing ServiceNow MID Server)

MSPs routinely manage resources inside private client VPCs, air-gapped Kubernetes clusters, or on-prem networks where opening inbound firewall ports is unacceptable.

```mermaid
flowchart LR
    subgraph PrivateVPC["Client Private VPC / Kubernetes Cluster"]
        LocalVault["Local K8s Secret / Vault\n(Secrets Never Leave VPC)"]
        Edge["OpenMSP Edge Worker\n(Effect-TS / Go Container)"]
        PrivateTargets["Private Targets\nArgoCD, Prometheus, Internal GitLab, K8s API"]
        Edge -->|"Read Scoped Secret"| LocalVault
        Edge -->|"Discover & Act"| PrivateTargets
    end

    subgraph ControlPlaneCluster["OpenMSP Control Plane (MSP Cloud / K8s)"]
        Temporal["Temporal Frontend\n(mTLS gRPC :7233)"]
        GoAPI["Go Control Plane\n(mTLS ConnectRPC)"]
    end

    Edge ==>|"1. Outbound mTLS Poll\ntask_queue = tenant.<id>.edge.<zone>"| Temporal
    Edge ==>|"2. Outbound mTLS Push\nGraph Assertions & Audit Proofs"| GoAPI
```

### Security Invariants of Edge Workers
1. **Zero Inbound Ports**: Edge Workers initiate outbound-only mTLS 1.3 connections using per-edge X.509 client certificates issued via OpenBao PKI and bound to a single `tenant_id` and `edge_zone`.
2. **Strict Task Queue Isolation**: Temporal namespace/task-queue authorization ensures `tenant.acme.edge.eu-west-1` can only dequeue activities signed by the Go Control Plane for `tenant_id = acme`.
3. **Edge-Local Secret Residency**: Credentials for private client infrastructure reside strictly inside the client's local Kubernetes Secret / External Secrets / local Vault—referenced only by logical secret handle (`edge-secret://argocd-prod-token`) in OpenMSP's control plane. Even if the central MSP control plane were inspected, raw private VPC credentials are physically absent.

---

## 4. Day-1 v1 Connector Packs

OpenMSP v1 ships two tightly integrated connector packs designed for closed-loop GitOps + Observability operations:

### Pack A: Observability & Alarm Ingestion (`TMF642`)
1. **Prometheus & Alertmanager**: Webhook receiver + PromQL read-only MCP diagnostic tools (`prometheus.queryRange`, `prometheus.activeAlerts`), mapping labels (`service`, `namespace`, `cluster`, `severity`) to SID `:Resource` URIs and `TMF642` Alarm states (`RAISED`, `UPDATED`, `CLEARED`).
2. **OpenTelemetry & Grafana**: OTel Alerting / Grafana Unified Alerting webhook ingestion + MCP query tools for Loki logs, Tempo traces, and Mimir metrics during Tier-0 agent root-cause enrichment.
3. **Datadog**: Monitor webhook ingestion (HMAC-verified) + MCP tools (`datadog.getMonitorState`, `datadog.queryLogs`, `datadog.getServiceDependencies`).
4. **Generic CloudEvents 1.0 / TMF642 Adapter**: Schema-mapped webhook endpoint transforming arbitrary third-party JSON/CloudEvents payloads into canonical `TMF642` Alarms via declarative `effect/Schema` transforms.

### Pack B: GitOps, CI/CD & Infrastructure-as-Code (`TMF638/639` & `TMF655`)
1. **GitHub & GitLab**:
   - *Discover*: Repositories, CODEOWNERS (`:OWNED_BY` edges to `:Party` / `:Team`), environments, and service manifests.
   - *Ingest*: Push, Pull/Merge Request merge, Release, and Workflow/Pipeline events recorded as `TMF655` ChangeEvents linked to affected `:Resource` and `:ResourceFacingService` nodes.
   - *Act (MCP)*: `git.getCommitDiff`, `git.correlateRecentMerges`, `git.createRollbackPullRequest`, `git.dispatchWorkflow`.
2. **ArgoCD**:
   - *Discover*: Live Application -> Kubernetes Workload/Service/Ingress dependency tree projected directly into Neo4j `:ResourceFacingService` and `:Resource` nodes.
   - *Ingest*: Sync started/succeeded/failed and health-degraded notifications linked to Git commit SHAs.
   - *Act (MCP)*: `argocd.getAppDiff`, `argocd.syncApplication`, `argocd.rollbackToRevision`.
3. **OpenTofu / Terraform**:
   - *Discover*: State graph parser turning managed cloud resources and cross-resource references into Neo4j `:Resource` nodes and `:DEPENDS_ON` edges with exact IaC provenance (`repo`, `workspace`, `module`).
   - *Ingest*: Plan/Apply run webhooks detecting infrastructure drift and `TMF655` planned/executed changes.
   - *Act (MCP)*: `iac.inspectDrift`, `iac.proposeRevertPlan` (creating speculative revert plans for Tier-2 approval or Tier-3 execution).
