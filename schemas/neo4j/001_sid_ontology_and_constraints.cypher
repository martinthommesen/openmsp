// =============================================================================
// OpenMSP Canonical openCypher / Bolt Graph Schema & Guarded Query Templates
// Target: Neo4j 5.x Community Edition (Default) & Memgraph Compatible
// Ontology: TM Forum SID (Party -> Agreement -> CFS -> RFS -> Resource) +
//           Observability Alarms (TMF642) & GitOps ChangeEvents (TMF655)
// Security: Neo4j Community lacks DB-level RLS; ALL reads/writes execute
//           strictly via Go `internal/graph/cypherguard` enforcing
//           `tenant_id IN $authorized_tenant_ids`.
// =============================================================================

// -----------------------------------------------------------------------------
// 1. Uniqueness Constraints & Composite Tenant Indexes
// -----------------------------------------------------------------------------

CREATE CONSTRAINT sid_node_tenant_uri_unique IF NOT EXISTS
FOR (n:SidNode)
REQUIRE (n.tenant_id, n.sid_uri) IS UNIQUE;

CREATE INDEX sid_node_tenant_layer_idx IF NOT EXISTS
FOR (n:SidNode)
ON (n.tenant_id, n.sid_layer, n.subtype);

CREATE INDEX sid_node_staleness_idx IF NOT EXISTS
FOR (n:SidNode)
ON (n.tenant_id, n.stale_after_epoch_ms);

CREATE INDEX cfs_criticality_idx IF NOT EXISTS
FOR (c:CustomerFacingService)
ON (c.tenant_id, c.environment, c.business_criticality);

CREATE INDEX resource_kind_idx IF NOT EXISTS
FOR (r:Resource)
ON (r.tenant_id, r.subtype, r.external_id);

CREATE INDEX change_event_time_idx IF NOT EXISTS
FOR (ch:ChangeEvent)
ON (ch.tenant_id, ch.occurred_at_epoch_ms);

CREATE INDEX alarm_active_idx IF NOT EXISTS
FOR (a:Alarm)
ON (a.tenant_id, a.alarm_state, a.perceived_severity);

// -----------------------------------------------------------------------------
// 2. Canonical SID Node Labels & Relationship Taxonomy
// -----------------------------------------------------------------------------
// Every node projected from Postgres `graph_assertions` MUST carry base label
// `:SidNode` plus its SID domain label:
//   - (:SidNode:Party)                   -> TMF632 ProviderOrg, TenantOrg, Team
//   - (:SidNode:Identity)                -> Synced Zitadel/Entra/Git User or ServiceAccount
//   - (:SidNode:Agreement)               -> TMF651 SLA Contract (platinum/gold/silver/bronze)
//   - (:SidNode:CustomerFacingService)   -> TMF638 Client-consumed service & SLA boundary
//   - (:SidNode:ResourceFacingService)   -> TMF638 Internal technical capability / ArgoCD App
//   - (:SidNode:Resource)                -> TMF639 K8s Workload, Cloud DB, Repo, IaC Module
//   - (:SidNode:ChangeEvent)             -> TMF655 Git Merge, ArgoCD Sync, OpenTofu Apply
//   - (:SidNode:Alarm)                   -> TMF642 Active/Historical Observability Alarm
//
// Canonical Directed Edges (each carries `tenant_id`, `source_connector`,
// `assertion_id`, `valid_from_epoch_ms`, `valid_to_epoch_ms`, `active`):
//   (:Party)-[:SUBSCRIBES_TO]->(:CustomerFacingService)
//   (:CustomerFacingService)-[:GOVERNED_BY]->(:Agreement)
//   (:CustomerFacingService)-[:REALIZED_BY]->(:ResourceFacingService)
//   (:ResourceFacingService)-[:DEPENDS_ON]->(:ResourceFacingService|:Resource)
//   (:Resource)-[:DEPENDS_ON]->(:Resource)
//   (:Resource)-[:OWNED_BY]->(:Party|:Identity)
//   (:ChangeEvent)-[:MODIFIED]->(:Resource|:ResourceFacingService)
//   (:ChangeEvent)-[:AUTHORED_BY]->(:Identity)
//   (:Alarm)-[:RAISED_ON]->(:Resource|:ResourceFacingService|:CustomerFacingService)

// =============================================================================
// 3. Reference Tenant-Guarded Cypher Templates (Enforced by Go `CypherGuard`)
// =============================================================================

// -----------------------------------------------------------------------------
// TEMPLATE A: Idempotent Outbox Node Upsert (GraphProjector)
// Parameters: $tenant_id, $sid_uri, $sid_layer, $subtype, $display_name,
//             $props, $source_connector, $assertion_id, $stale_after_epoch_ms
// -----------------------------------------------------------------------------
// MERGE (n:SidNode {tenant_id: $tenant_id, sid_uri: $sid_uri})
// ON CREATE SET
//   n.created_at_epoch_ms = timestamp()
// SET
//   n.sid_layer            = $sid_layer,
//   n.subtype              = $subtype,
//   n.display_name         = $display_name,
//   n += $props,
//   n.last_source          = $source_connector,
//   n.last_assertion_id    = $assertion_id,
//   n.stale_after_epoch_ms = $stale_after_epoch_ms,
//   n.active               = true
// RETURN n.sid_uri AS sid_uri;

// -----------------------------------------------------------------------------
// TEMPLATE B: Multi-Hop Blast-Radius & SLA/VIP Impact Score (OPA Policy Input)
// Given target Resource/RFS URIs proposed for an AI Agent MCP action or alarm,
// traverse upstream to find all impacted CustomerFacingServices, SLA tiers,
// and VIP Parties strictly within `$authorized_tenant_ids`.
// Parameters: $authorized_tenant_ids (List<String>), $target_uris (List<String>)
// -----------------------------------------------------------------------------
// MATCH (target:SidNode)
// WHERE target.tenant_id IN $authorized_tenant_ids
//   AND target.sid_uri IN $target_uris
//   AND target.active = true
// OPTIONAL MATCH path = (cfs:CustomerFacingService)-[:REALIZED_BY|DEPENDS_ON*1..6]->(target)
// WHERE cfs.tenant_id IN $authorized_tenant_ids
//   AND cfs.active = true
//   AND ALL(node IN nodes(path) WHERE node.tenant_id IN $authorized_tenant_ids AND node.active = true)
//   AND ALL(rel IN relationships(path) WHERE rel.active = true)
// OPTIONAL MATCH (party:Party)-[sub:SUBSCRIBES_TO {active: true}]->(cfs)
// WHERE party.tenant_id IN $authorized_tenant_ids
// OPTIONAL MATCH (cfs)-[gov:GOVERNED_BY {active: true}]->(sla:Agreement)
// WHERE sla.tenant_id IN $authorized_tenant_ids
// RETURN
//   target.sid_uri AS target_uri,
//   target.environment AS target_environment,
//   collect(DISTINCT {
//     cfs_uri: cfs.sid_uri,
//     cfs_name: cfs.display_name,
//     environment: cfs.environment,
//     criticality: cfs.business_criticality,
//     sla_tier: sla.tier_code,
//     vip_subscriber: coalesce(party.is_vip, false),
//     min_hop_distance: length(path)
//   }) AS impacted_services;

// -----------------------------------------------------------------------------
// TEMPLATE C: Closed-Loop GitOps Root-Cause Change Correlation (Tier-0 Agent)
// Given an alarming Resource, traverse 0..4 downstream dependency hops to find
// recent TMF655 ChangeEvents (ArgoCD syncs, GitHub/GitLab merges, OpenTofu
// applies) within `$window_start_epoch_ms`..`$now_epoch_ms`.
// Parameters: $tenant_id (String), $alarmed_resource_uri (String),
//             $window_start_epoch_ms (Integer), $now_epoch_ms (Integer)
// -----------------------------------------------------------------------------
// MATCH (origin:SidNode {tenant_id: $tenant_id, sid_uri: $alarmed_resource_uri, active: true})
// MATCH depPath = (origin)-[:DEPENDS_ON|REALIZED_BY*0..4]->(dep:SidNode {tenant_id: $tenant_id})
// WHERE ALL(n IN nodes(depPath) WHERE n.tenant_id = $tenant_id)
// MATCH (chg:ChangeEvent {tenant_id: $tenant_id})-[mod:MODIFIED]->(dep)
// WHERE chg.occurred_at_epoch_ms >= $window_start_epoch_ms
//   AND chg.occurred_at_epoch_ms <= $now_epoch_ms
// OPTIONAL MATCH (chg)-[:AUTHORED_BY]->(author:Identity {tenant_id: $tenant_id})
// RETURN
//   chg.sid_uri AS change_uri,
//   chg.subtype AS change_kind,          // 'ArgoCDSync' | 'GitPullRequestMerge' | 'OpenTofuApply'
//   chg.external_ref AS commit_or_run_id,
//   chg.repo_url AS repo_url,
//   chg.rollback_ref AS rollback_target,
//   chg.occurred_at_epoch_ms AS occurred_at_epoch_ms,
//   dep.sid_uri AS modified_node_uri,
//   length(depPath) AS dependency_hops_from_alarm,
//   author.sid_uri AS author_identity_uri
// ORDER BY dependency_hops_from_alarm ASC, chg.occurred_at_epoch_ms DESC
// LIMIT 15;
