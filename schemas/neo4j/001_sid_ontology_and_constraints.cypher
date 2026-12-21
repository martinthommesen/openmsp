// =============================================================================
// OpenMSP Hardened openCypher / Bolt Graph Schema & Guarded Query Templates (v0.2)
// Target: Dual Independent Active-Standby Neo4j 5.26+ Community Projectors
//         (`neo4j-projector-a`, `neo4j-projector-b`) hydrated from Postgres
//         `graph_snapshots` + `outbox_events` with Go health-checked read failover.
//
// Red-Team Fixes Applied:
//   1. Explicit Neo4j 5.26 dynamic domain label assignment `SET n:$($sid_label)`
//      (strictly enum-allowlisted in Go `CypherGuard`) so all SID indexes hit.
//   2. Monotonicity guard (`coalesce(n.last_outbox_seq, 0) <= $outbox_seq`) &
//      reserved-key stripping (`$safe_props` applied BEFORE immutable fields).
//   3. Explicit cross-tenant edge projection (`$subject_tenant_id` -> `$object_tenant_id`)
//      for shared MSP `ResourceFacingService -> Client CustomerFacingService` edges.
//   4. `*0..6` zero-hop blast-radius support, null-safe `cfs` grouping,
//      stale-inclusive outage traversal (`is_stale = true` included, never hidden),
//      and Privileged Anonymized Blast-Radius Rollups so shared-MSP clusters fail
//      closed in OPA without leaking JIT-restricted client identities.
// =============================================================================

// -----------------------------------------------------------------------------
// 1. Uniqueness Constraints & Composite Tenant Indexes (Neo4j 5.26)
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
// 2. Reference Tenant-Guarded Cypher Templates (Executed ONLY via Go `CypherGuard`)
// =============================================================================

// -----------------------------------------------------------------------------
// TEMPLATE A1: Idempotent, Monotonic, Property-Fenced Node Projection
// Go `CypherGuard` resolves `graph_entity_aliases` -> `$sid_uri`, merges ranked
// attributes (`IaC [100] > GitOps [80] > Cloud [70] > Telemetry [40]`) in
// `graph_snapshots`, strips reserved system keys from `$safe_props`, and validates
// `$sid_label` against `{"Party","Identity","Agreement","CustomerFacingService",
// "ResourceFacingService","Resource","ChangeEvent","Alarm"}`.
// -----------------------------------------------------------------------------
// MERGE (n:SidNode {tenant_id: $tenant_id, sid_uri: $sid_uri})
// ON CREATE SET
//   n.created_at_epoch_ms = $now_epoch_ms,
//   n.last_outbox_seq = 0
// WITH n
// WHERE coalesce(n.last_outbox_seq, 0) <= $outbox_seq
// SET n:$($sid_label)
// SET n += $safe_props
// SET
//   n.tenant_id            = $tenant_id,
//   n.sid_uri              = $sid_uri,
//   n.sid_layer            = $sid_layer,
//   n.subtype              = $subtype,
//   n.display_name         = $display_name,
//   n.environment          = $environment,
//   n.business_criticality = $business_criticality,
//   n.highest_source       = $highest_source_connector,
//   n.last_outbox_seq      = $outbox_seq,
//   n.stale_after_epoch_ms = $max_active_stale_after_epoch_ms,
//   n.active               = $is_active
// RETURN n.sid_uri AS sid_uri;

// -----------------------------------------------------------------------------
// TEMPLATE A2: Cross-Tenant-Capable Monotonic Edge Projection
// Supports both intra-tenant edges (`$subject_tenant_id == $object_tenant_id`)
// and explicit shared-MSP edges (`Client CFS -[:REALIZED_BY]-> Provider Root RFS`).
// `$predicate` is strictly enum-validated in Go `CypherGuard`.
// -----------------------------------------------------------------------------
// MATCH (src:SidNode {tenant_id: $subject_tenant_id, sid_uri: $subject_uri})
// MATCH (dst:SidNode {tenant_id: $object_tenant_id, sid_uri: $object_uri})
// MERGE (src)-[r:$($predicate) {
//   subject_tenant_id: $subject_tenant_id,
//   object_tenant_id: $object_tenant_id
// }]->(dst)
// ON CREATE SET r.last_outbox_seq = 0
// WITH r
// WHERE coalesce(r.last_outbox_seq, 0) <= $outbox_seq
// SET
//   r.active               = $is_active,
//   r.highest_source       = $highest_source_connector,
//   r.stale_after_epoch_ms = $max_active_stale_after_epoch_ms,
//   r.valid_from_epoch_ms  = $valid_from_epoch_ms,
//   r.valid_to_epoch_ms    = $valid_to_epoch_ms,
//   r.last_outbox_seq      = $outbox_seq
// RETURN type(r) AS predicate;

// -----------------------------------------------------------------------------
// TEMPLATE B: Zero-Hop-Safe, Stale-Inclusive Blast Radius + Privileged Anonymized
//             Cross-Tenant Rollup (Prevents Shared-MSP Cluster Fail-Open!)
// Parameters:
//   $target_tenant_id      (String — target's owning tenant or provider_root_infra)
//   $target_uris           (List<String>)
//   $authorized_tenant_ids (List<String> — caller's SpiceDB-verified tenant set)
//   $now_epoch_ms          (Integer)
//
// Invariants:
//   1. Returns `found_target_uris` so Go/OPA verifies `len(found) == len(requested)`
//      (preventing unprojected-URI vacuous-truth fail-open!).
//   2. Uses `*0..6` so direct `:CustomerFacingService` targets match at 0 hops.
//   3. Includes TTL-expired nodes (`active = true`) while computing `any_stale_hop`
//      so down client VPCs never vanish mid-outage!
//   4. Splits downstream CFSs into `authorized_cfs` (full details) vs.
//      `redacted_summary` (aggregate counts/flags ONLY for unauthorized/JIT tenants).
// -----------------------------------------------------------------------------
// MATCH (target:SidNode {tenant_id: $target_tenant_id})
// WHERE target.sid_uri IN $target_uris
//   AND target.active = true
// OPTIONAL MATCH path = (cfs:CustomerFacingService)-[:REALIZED_BY|DEPENDS_ON*0..6]->(target)
// WHERE cfs.active = true
//   AND ALL(node IN nodes(path) WHERE node.active = true)
//   AND ALL(rel IN relationships(path) WHERE rel.active = true)
// OPTIONAL MATCH (party:Party)-[sub:SUBSCRIBES_TO {active: true}]->(cfs)
// WHERE party.tenant_id = cfs.tenant_id AND party.active = true
// OPTIONAL MATCH (cfs)-[gov:GOVERNED_BY {active: true}]->(sla:Agreement)
// WHERE sla.tenant_id = cfs.tenant_id AND sla.active = true
// WITH
//   collect(DISTINCT target.sid_uri) AS found_target_uris,
//   any(t IN collect(DISTINCT target) WHERE t.stale_after_epoch_ms <= $now_epoch_ms) AS target_is_stale,
//   cfs,
//   min(length(path)) AS min_hops,
//   any(p IN collect(party) WHERE coalesce(p.is_vip, false)) AS has_vip_subscriber,
//   head(collect(sla.tier_code)) AS sla_tier,
//   any(p_path IN collect(path) WHERE any(n IN nodes(p_path) WHERE n.stale_after_epoch_ms <= $now_epoch_ms)) AS path_has_stale_node
// RETURN
//   found_target_uris,
//   target_is_stale,
//   [row IN collect(
//     CASE WHEN cfs IS NOT NULL AND cfs.tenant_id IN $authorized_tenant_ids THEN {
//       tenant_id: cfs.tenant_id,
//       cfs_uri: cfs.sid_uri,
//       cfs_name: cfs.display_name,
//       environment: coalesce(cfs.environment, 'production'),
//       criticality: coalesce(cfs.business_criticality, 'high'),
//       sla_tier: coalesce(sla_tier, 'standard'),
//       vip_subscriber: has_vip_subscriber,
//       min_hop_distance: min_hops,
//       has_stale_topology_hop: path_has_stale_node
//     } ELSE null END
//   ) WHERE row IS NOT NULL] AS authorized_impacted_services,
//   size([t_id IN collect(DISTINCT CASE WHEN cfs IS NOT NULL AND NOT (cfs.tenant_id IN $authorized_tenant_ids) THEN cfs.tenant_id ELSE null END) WHERE t_id IS NOT NULL]) AS redacted_tenant_count,
//   size([u IN collect(DISTINCT CASE WHEN cfs IS NOT NULL AND NOT (cfs.tenant_id IN $authorized_tenant_ids) THEN cfs.sid_uri ELSE null END) WHERE u IS NOT NULL]) AS redacted_total_cfs_count,
//   size([u IN collect(DISTINCT CASE WHEN cfs IS NOT NULL AND NOT (cfs.tenant_id IN $authorized_tenant_ids) AND coalesce(cfs.environment, 'production') = 'production' THEN cfs.sid_uri ELSE null END) WHERE u IS NOT NULL]) AS redacted_production_cfs_count,
//   size([u IN collect(DISTINCT CASE WHEN cfs IS NOT NULL AND NOT (cfs.tenant_id IN $authorized_tenant_ids) AND sla_tier IN ['platinum', 'gold'] THEN cfs.sid_uri ELSE null END) WHERE u IS NOT NULL]) AS redacted_platinum_gold_cfs_count,
//   size([u IN collect(DISTINCT CASE WHEN cfs IS NOT NULL AND NOT (cfs.tenant_id IN $authorized_tenant_ids) AND has_vip_subscriber THEN cfs.sid_uri ELSE null END) WHERE u IS NOT NULL]) AS redacted_vip_cfs_count;

// -----------------------------------------------------------------------------
// TEMPLATE C: Closed-Loop GitOps Root-Cause Change Correlation
// Traverses 0..4 active dependency hops across `$traversable_tenant_ids`
// (`[$client_tenant_id]` for client actors; `[$client_tenant_id, $provider_root_infra_id]`
// for authorized MSP operators) to correlate TMF655 ChangeEvents.
// -----------------------------------------------------------------------------
// MATCH (origin:SidNode {tenant_id: $origin_tenant_id, sid_uri: $alarmed_resource_uri, active: true})
// MATCH depPath = (origin)-[:DEPENDS_ON|REALIZED_BY*0..4]->(dep:SidNode)
// WHERE ALL(n IN nodes(depPath) WHERE n.tenant_id IN $traversable_tenant_ids AND n.active = true)
//   AND ALL(rel IN relationships(depPath) WHERE rel.active = true)
// MATCH (chg:ChangeEvent {tenant_id: dep.tenant_id, active: true})-[mod:MODIFIED {active: true}]->(dep)
// WHERE chg.occurred_at_epoch_ms >= $window_start_epoch_ms
//   AND chg.occurred_at_epoch_ms <= $now_epoch_ms
// OPTIONAL MATCH (chg)-[:AUTHORED_BY {active: true}]->(author:Identity {tenant_id: dep.tenant_id})
// RETURN
//   chg.tenant_id AS change_tenant_id,
//   chg.sid_uri AS change_uri,
//   chg.subtype AS change_kind,
//   chg.external_ref AS commit_or_run_id,
//   chg.repo_url AS repo_url,
//   chg.rollback_ref AS rollback_target,
//   chg.occurred_at_epoch_ms AS occurred_at_epoch_ms,
//   dep.sid_uri AS modified_node_uri,
//   (dep.stale_after_epoch_ms <= $now_epoch_ms) AS modified_node_is_stale,
//   min(length(depPath)) AS dependency_hops_from_alarm,
//   author.sid_uri AS author_identity_uri
// ORDER BY dependency_hops_from_alarm ASC, chg.occurred_at_epoch_ms DESC
// LIMIT 15;
