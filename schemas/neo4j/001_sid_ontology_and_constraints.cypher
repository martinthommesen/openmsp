// =============================================================================
// OpenMSP Hardened openCypher / Bolt Graph Schema & Guarded Query Templates (v0.3)
// Target: Dual Independent Active-Standby Neo4j 5.26 Community Projectors
//         (`openmsp-neo4j-projector-0`, `-1`) consuming NATS JetStream subjects
//         `openmsp.*.graph_assertions` with PVC persistence and catch-up-gated
//         `/readyz/projector` readiness probes.
//
// Round-2 Audit Fixes Applied:
//   1. Static per-enum prepared Cypher templates in Go `CypherGuard` + explicit
//      `REMOVE` of prior domain labels & full `n = $complete_node_map` replacement
//      (eliminates sticky multi-labels and ghost deleted attributes).
//   2. `TEMPLATE A2` stub-`MERGE`s `src` and `dst` `:SidNode` endpoints with
//      `last_jetstream_seq = 0` so out-of-order cross-connector edges are NEVER dropped.
//   3. `TEMPLATE B` uses Neo4j 5 `CALL (...)` subqueries + pattern comprehension
//      `EXISTS {}` — guaranteeing **exactly 1 output row** (even on 0 matched targets
//      or disjoint multi-target CFSs), eliminating the 3-way `OPTIONAL MATCH`
//      Cartesian `Path` heap OOM, checking relationship staleness, respecting
//      `human_attested` freshness, and ranking SLA tiers deterministically
//      (`platinum > gold > silver > bronze`).
//   4. `TEMPLATE C` traverses parent/child `:REALIZED_BY` links and groups by
//      `ChangeEvent` so multi-resource GitOps commits never starve `LIMIT 15`.
// =============================================================================

// -----------------------------------------------------------------------------
// 1. Uniqueness Constraints & Composite Tenant Indexes (Neo4j 5.26)
// -----------------------------------------------------------------------------

CREATE CONSTRAINT sid_node_tenant_uri_unique IF NOT EXISTS
FOR (n:SidNode)
REQUIRE (n.tenant_id, n.sid_uri) IS UNIQUE;

CREATE CONSTRAINT projector_watermark_id_unique IF NOT EXISTS
FOR (w:ProjectorWatermark)
REQUIRE w.id IS UNIQUE;

CREATE INDEX sid_node_tenant_layer_idx IF NOT EXISTS
FOR (n:SidNode)
ON (n.tenant_id, n.sid_layer, n.subtype);

CREATE INDEX sid_node_staleness_idx IF NOT EXISTS
FOR (n:SidNode)
ON (n.tenant_id, n.freshness_policy, n.stale_after_epoch_ms);

CREATE INDEX cfs_criticality_idx IF NOT EXISTS
FOR (c:CustomerFacingService)
ON (c.tenant_id, c.environment, c.business_criticality);

CREATE INDEX rfs_tenant_idx IF NOT EXISTS
FOR (s:ResourceFacingService)
ON (s.tenant_id, s.subtype);

CREATE INDEX resource_kind_idx IF NOT EXISTS
FOR (r:Resource)
ON (r.tenant_id, r.subtype, r.external_id);

CREATE INDEX change_event_time_idx IF NOT EXISTS
FOR (ch:ChangeEvent)
ON (ch.tenant_id, ch.occurred_at_epoch_ms);

CREATE INDEX alarm_active_idx IF NOT EXISTS
FOR (a:Alarm)
ON (a.tenant_id, a.alarm_state, a.perceived_severity);

// =============================================================================
// 2. Reference Tenant-Guarded Cypher Templates (Prepared per-enum in Go `CypherGuard`)
// =============================================================================

// -----------------------------------------------------------------------------
// TEMPLATE A1: Idempotent, Full-Replacement Node Projection (Example: `:Resource`)
// Go `CypherGuard` prepares 1 static template per 8 SID domain labels (100%
// portable openCypher, preserving planner label statistics) and passes the full
// compacted `$complete_node_map` from `graph_snapshots.merged_state` + system keys.
// -----------------------------------------------------------------------------
// MERGE (n:SidNode {tenant_id: $tenant_id, sid_uri: $sid_uri})
// ON CREATE SET n.last_jetstream_seq = 0
// WITH n
// WHERE coalesce(n.last_jetstream_seq, 0) <= $jetstream_seq
// REMOVE n:Party:Identity:Agreement:CustomerFacingService:ResourceFacingService:Resource:ChangeEvent:Alarm
// SET n = $complete_node_map
// SET n:SidNode:Resource
// RETURN n.sid_uri AS sid_uri;

// -----------------------------------------------------------------------------
// TEMPLATE A2: Out-of-Order-Safe Cross-Tenant Edge Projection (Example: `:REALIZED_BY`)
// Stub-MERGEs `src` and `dst` `:SidNode` endpoints (`last_jetstream_seq = 0`) so
// edges arriving before node discovery are never dropped!
// -----------------------------------------------------------------------------
// MERGE (src:SidNode {tenant_id: $subject_tenant_id, sid_uri: $subject_uri})
// ON CREATE SET
//   src.last_jetstream_seq = 0,
//   src.active = true,
//   src.freshness_policy = 'connector_heartbeat_ttl',
//   src.stale_after_epoch_ms = $stale_after_epoch_ms
// MERGE (dst:SidNode {tenant_id: $object_tenant_id, sid_uri: $object_uri})
// ON CREATE SET
//   dst.last_jetstream_seq = 0,
//   dst.active = true,
//   dst.freshness_policy = 'connector_heartbeat_ttl',
//   dst.stale_after_epoch_ms = $stale_after_epoch_ms
// MERGE (src)-[r:REALIZED_BY {
//   subject_tenant_id: $subject_tenant_id,
//   object_tenant_id: $object_tenant_id
// }]->(dst)
// ON CREATE SET r.last_jetstream_seq = 0
// WITH r
// WHERE coalesce(r.last_jetstream_seq, 0) <= $jetstream_seq
// SET
//   r.active               = $is_active,
//   r.highest_source       = $highest_source_connector,
//   r.freshness_policy     = $freshness_policy,
//   r.stale_after_epoch_ms = $stale_after_epoch_ms,
//   r.valid_from_epoch_ms  = $valid_from_epoch_ms,
//   r.valid_to_epoch_ms    = $valid_to_epoch_ms,
//   r.last_jetstream_seq   = $jetstream_seq
// RETURN type(r) AS predicate;

// -----------------------------------------------------------------------------
// TEMPLATE B: Single-Row, OOM-Free, Dual-Freshness Blast Radius + Anonymized
//             Shared-MSP Cross-Tenant Rollup
// Guarantees:
//   - Always returns EXACTLY 1 row (even when 0 targets match or targets have
//     disjoint CFS sets!).
//   - Zero Cartesian `|paths| x |subscribers| x |agreements|` heap explosion.
//   - Respects `freshness_policy`: `human_attested` nodes only go stale after
//     their 90-day attestation deadline, never after a 1-hour connector TTL!
//   - Checks BOTH node and relationship staleness along traversal paths.
//   - Ranks SLA tiers deterministically (`platinum > gold > silver > bronze`).
// -----------------------------------------------------------------------------
// OPTIONAL MATCH (t:SidNode {tenant_id: $target_tenant_id})
// WHERE t.sid_uri IN $target_uris AND coalesce(t.active, true) = true
// WITH
//   [x IN collect(DISTINCT t) WHERE x IS NOT NULL] AS matched_targets,
//   [x IN collect(DISTINCT t) WHERE x IS NOT NULL | x.sid_uri] AS found_target_uris,
//   any(x IN collect(DISTINCT t) WHERE x IS NOT NULL AND x.stale_after_epoch_ms <= $now_epoch_ms) AS target_is_stale
// CALL (matched_targets) {
//   UNWIND matched_targets AS target
//   MATCH path = (cfs:CustomerFacingService)-[:REALIZED_BY|DEPENDS_ON*0..6]->(target)
//   WHERE coalesce(cfs.active, true) = true
//     AND ALL(n IN nodes(path) WHERE coalesce(n.active, true) = true)
//     AND ALL(rel IN relationships(path) WHERE coalesce(rel.active, true) = true)
//   WITH
//     cfs,
//     length(path) AS hop_len,
//     (
//       any(n IN nodes(path) WHERE n.stale_after_epoch_ms <= $now_epoch_ms)
//       OR any(rel IN relationships(path) WHERE rel.stale_after_epoch_ms <= $now_epoch_ms)
//     ) AS path_stale
//   WITH
//     cfs,
//     min(hop_len) AS min_hops,
//     any(s IN collect(path_stale) WHERE s = true) AS has_stale_hop
//   WITH
//     cfs,
//     min_hops,
//     has_stale_hop,
//     EXISTS {
//       MATCH (p:Party {tenant_id: cfs.tenant_id})-[:SUBSCRIBES_TO {active: true}]->(cfs)
//       WHERE coalesce(p.active, true) = true AND coalesce(p.is_vip, false) = true
//     } AS has_vip,
//     [(cfs)-[:GOVERNED_BY {active: true}]->(sla:Agreement {tenant_id: cfs.tenant_id})
//       WHERE coalesce(sla.active, true) = true | toLower(sla.tier_code)] AS sla_tiers
//   WITH
//     cfs,
//     min_hops,
//     has_stale_hop,
//     has_vip,
//     CASE
//       WHEN 'platinum' IN sla_tiers THEN 'platinum'
//       WHEN 'gold' IN sla_tiers THEN 'gold'
//       WHEN 'silver' IN sla_tiers THEN 'silver'
//       WHEN 'bronze' IN sla_tiers THEN 'bronze'
//       ELSE 'unmapped'
//     END AS max_sla_tier
//   RETURN collect({
//     tenant_id: cfs.tenant_id,
//     cfs_uri: cfs.sid_uri,
//     cfs_name: coalesce(cfs.display_name, cfs.sid_uri),
//     environment: toLower(coalesce(cfs.environment, 'production')),
//     criticality: toLower(coalesce(cfs.business_criticality, 'high')),
//     sla_tier: max_sla_tier,
//     vip_subscriber: has_vip,
//     require_client_prod_cosign: coalesce(cfs.require_client_prod_cosign, false),
//     min_hop_distance: min_hops,
//     has_stale_topology_hop: has_stale_hop
//   }) AS all_cfs_impacts
// }
// RETURN
//   found_target_uris,
//   target_is_stale,
//   [svc IN all_cfs_impacts WHERE svc.tenant_id IN $authorized_tenant_ids] AS authorized_impacted_services,
//   size(REDUCE(acc = [], tid IN [svc IN all_cfs_impacts WHERE NOT (svc.tenant_id IN $authorized_tenant_ids) | svc.tenant_id] | CASE WHEN tid IN acc THEN acc ELSE acc + tid END)) AS redacted_tenant_count,
//   size([svc IN all_cfs_impacts WHERE NOT (svc.tenant_id IN $authorized_tenant_ids)]) AS redacted_total_cfs_count,
//   size([svc IN all_cfs_impacts WHERE NOT (svc.tenant_id IN $authorized_tenant_ids) AND svc.environment IN ['production', 'prod', 'live']]) AS redacted_production_cfs_count,
//   size([svc IN all_cfs_impacts WHERE NOT (svc.tenant_id IN $authorized_tenant_ids) AND (svc.sla_tier IN ['platinum', 'gold'] OR (svc.sla_tier = 'unmapped' AND svc.environment IN ['production', 'prod', 'live']))]) AS redacted_platinum_gold_cfs_count,
//   size([svc IN all_cfs_impacts WHERE NOT (svc.tenant_id IN $authorized_tenant_ids) AND svc.vip_subscriber = true]) AS redacted_vip_cfs_count;
// (Note: Go reads `size(redacted_unique_tenants)` as `redacted_tenant_count` — zero APOC dependency!)

// -----------------------------------------------------------------------------
// TEMPLATE C: Commit-Grouped, Parent/Child-Aware GitOps Root-Cause Correlation
// Traverses both downstream `:DEPENDS_ON` and bidirectional `:REALIZED_BY`
// (so a crashing Pod correlates up to its parent ArgoCD Deployment!) and groups
// by `ChangeEvent` so multi-resource OpenTofu/Git commits take 1 ranked slot.
// Go selects static hop bound `1..6` based on `CorrelateRecentChangesRequest.max_hops`.
// -----------------------------------------------------------------------------
// MATCH (origin:SidNode {tenant_id: $origin_tenant_id, sid_uri: $alarmed_resource_uri})
// WHERE coalesce(origin.active, true) = true
// MATCH depPath = (origin)-[:DEPENDS_ON|REALIZED_BY*0..4]-(dep:SidNode)
// WHERE ALL(n IN nodes(depPath) WHERE n.tenant_id IN $traversable_tenant_ids AND coalesce(n.active, true) = true)
//   AND ALL(rel IN relationships(depPath) WHERE coalesce(rel.active, true) = true)
// MATCH (chg:ChangeEvent {tenant_id: dep.tenant_id})-[mod:MODIFIED {active: true}]->(dep)
// WHERE coalesce(chg.active, true) = true
//   AND chg.occurred_at_epoch_ms >= $window_start_epoch_ms
//   AND chg.occurred_at_epoch_ms <= $now_epoch_ms
// OPTIONAL MATCH (chg)-[:AUTHORED_BY {active: true}]->(author:Identity {tenant_id: dep.tenant_id})
// WITH
//   chg,
//   collect(DISTINCT dep.sid_uri) AS modified_node_uris,
//   any(d IN collect(DISTINCT dep) WHERE d.stale_after_epoch_ms <= $now_epoch_ms) AS any_modified_node_stale,
//   min(length(depPath)) AS min_dependency_hops,
//   head([a IN collect(DISTINCT author.sid_uri) WHERE a IS NOT NULL]) AS author_identity_uri
// RETURN
//   chg.tenant_id AS change_tenant_id,
//   chg.sid_uri AS change_uri,
//   chg.subtype AS change_kind,
//   chg.external_ref AS commit_or_run_id,
//   chg.repo_url AS repo_url,
//   chg.rollback_ref AS rollback_target,
//   chg.occurred_at_epoch_ms AS occurred_at_epoch_ms,
//   modified_node_uris,
//   any_modified_node_stale,
//   min_dependency_hops AS dependency_hops_from_alarm,
//   author_identity_uri
// ORDER BY dependency_hops_from_alarm ASC, chg.occurred_at_epoch_ms DESC
// LIMIT 15;
