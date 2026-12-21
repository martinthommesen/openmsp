package graph

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// ErrAllNeo4jPodsUnavailable indicates every configured Neo4j 5.26 Bolt projector pod
// is either unreachable or lagging beyond `Neo4jMaxReplicationLag`. Callers MUST fail
// closed to PostgreSQL `graph_snapshots` with `ForceStaleBlastRadiusReport` (**M2-Q5**).
var ErrAllNeo4jPodsUnavailable = errors.New("graph: all Neo4j Bolt pods are unreachable or lagging beyond max replication lag")

// ForceStaleBlastRadiusReport forces `TargetIsStale = true` and `HasStaleTopologyHop = true`
// on every impacted service so OPA Rego (`agent_autonomy.rego`) blocks `ALLOW_AUTO` and
// requires human approval whenever Neo4j is degraded or unavailable (**M2-Q5**).
func ForceStaleBlastRadiusReport(r BlastRadiusReport) BlastRadiusReport {
	r.TargetIsStale = true
	for i := range r.AuthorizedImpacted {
		r.AuthorizedImpacted[i].HasStaleTopologyHop = true
	}
	return r
}

func coerceNeo4jPropertyValue(v any) any {
	switch val := v.(type) {
	case nil:
		return nil
	case string, bool, int64, float64, []string, []int64, []float64, []bool:
		return val
	case int:
		return int64(val)
	case int32:
		return int64(val)
	case uint:
		return int64(val)
	case uint32:
		return int64(val)
	case uint64:
		return int64(val)
	case float32:
		return float64(val)
	case []any:
		strs := make([]string, 0, len(val))
		for _, item := range val {
			strs = append(strs, fmt.Sprint(item))
		}
		return strs
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return fmt.Sprint(val)
		}
		return string(b)
	}
}

func boolOrFalse(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

func int64OrDefault(v any, fallback int64) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	default:
		return fallback
	}
}

// BuildCompleteNodePropertyMap builds a Bolt-safe `$complete_node_map` for `TEMPLATE A1`
// after stripping all reserved system keys from untrusted connector attributes.
func BuildCompleteNodePropertyMap(jetstreamSeq uint64, a Assertion) (map[string]any, int64) {
	now := a.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	freshness := strings.TrimSpace(a.FreshnessPolicy)
	if freshness == "" {
		freshness = "connector_heartbeat_ttl"
	}
	ttl := a.TTLSeconds
	if ttl <= 0 {
		ttl = 3600
	}
	if freshness == "human_attested" && ttl < 86400*30 {
		ttl = 86400 * 90
	}
	staleAfterMS := now.Add(time.Duration(ttl) * time.Second).UnixMilli()
	subtype := strings.TrimSpace(a.SubjectSubtype)
	if subtype == "" {
		subtype = "GenericEntity"
	}

	sanitized := SanitizeAttributes(a.Attributes)
	props := make(map[string]any, len(sanitized)+14)
	for k, v := range sanitized {
		if coerced := coerceNeo4jPropertyValue(v); coerced != nil {
			props[k] = coerced
		}
	}

	props["tenant_id"] = a.TenantID
	props["sid_uri"] = a.SubjectURI
	props["sid_layer"] = a.SubjectLayer
	props["subtype"] = subtype
	props["active"] = a.Kind != "node_retire"
	props["last_jetstream_seq"] = int64(jetstreamSeq)
	props["stale_after_epoch_ms"] = staleAfterMS
	props["freshness_policy"] = freshness
	props["display_name"] = strOrDefault(a.Attributes["display_name"], a.SubjectURI)
	props["environment"] = strings.ToLower(strOrDefault(a.Attributes["environment"], "production"))
	props["business_criticality"] = strings.ToLower(strOrDefault(a.Attributes["business_criticality"], "high"))
	props["require_client_prod_cosign"] = boolOrFalse(a.Attributes["require_client_prod_cosign"])
	if _, hasOccurred := props["occurred_at_epoch_ms"]; !hasOccurred {
		props["occurred_at_epoch_ms"] = now.UnixMilli()
	} else {
		props["occurred_at_epoch_ms"] = int64OrDefault(props["occurred_at_epoch_ms"], now.UnixMilli())
	}
	return props, staleAfterMS
}

// BuildBlastRadiusCypher returns the static single-row OOM-free Neo4j 5.26 `TEMPLATE B` query.
func BuildBlastRadiusCypher() string {
	return `OPTIONAL MATCH (t:SidNode {tenant_id: $target_tenant_id})
WHERE t.sid_uri IN $target_uris AND coalesce(t.active, true) = true
WITH collect(DISTINCT t) AS raw_targets
WITH
  [x IN raw_targets WHERE x IS NOT NULL] AS matched_targets,
  [x IN raw_targets WHERE x IS NOT NULL | x.sid_uri] AS found_target_uris,
  any(x IN raw_targets WHERE x IS NOT NULL AND coalesce(x.stale_after_epoch_ms, 0) <= $now_epoch_ms) AS target_is_stale
CALL (matched_targets) {
  UNWIND matched_targets AS target
  MATCH path = (cfs:CustomerFacingService)-[:REALIZED_BY|DEPENDS_ON*0..6]->(target)
  WHERE coalesce(cfs.active, true) = true
    AND ALL(n IN nodes(path) WHERE coalesce(n.active, true) = true)
    AND ALL(rel IN relationships(path) WHERE coalesce(rel.active, true) = true)
  WITH
    cfs,
    length(path) AS hop_len,
    [n IN nodes(path) | n.sid_uri] AS p_uris,
    (
      any(n IN nodes(path) WHERE coalesce(n.stale_after_epoch_ms, 0) <= $now_epoch_ms)
      OR any(rel IN relationships(path) WHERE coalesce(rel.stale_after_epoch_ms, 0) <= $now_epoch_ms)
    ) AS path_stale
  WITH
    cfs,
    min(hop_len) AS min_hops,
    any(s IN collect(path_stale) WHERE s = true) AS has_stale_hop,
    REDUCE(uacc = [], lst IN collect(p_uris) | uacc + [u IN lst WHERE NOT (u IN uacc)]) AS cfs_path_uris
  WITH
    cfs,
    min_hops,
    has_stale_hop,
    cfs_path_uris,
    EXISTS {
      MATCH (p:Party {tenant_id: cfs.tenant_id})-[:SUBSCRIBES_TO {active: true}]->(cfs)
      WHERE coalesce(p.active, true) = true AND coalesce(p.is_vip, false) = true
    } AS has_vip,
    [(cfs)-[:GOVERNED_BY {active: true}]->(sla:Agreement {tenant_id: cfs.tenant_id})
      WHERE coalesce(sla.active, true) = true | toLower(coalesce(sla.tier_code, ''))] AS sla_tiers
  WITH
    cfs,
    min_hops,
    has_stale_hop,
    cfs_path_uris,
    has_vip,
    CASE
      WHEN 'platinum' IN sla_tiers THEN 'platinum'
      WHEN 'gold' IN sla_tiers THEN 'gold'
      WHEN 'silver' IN sla_tiers THEN 'silver'
      WHEN 'bronze' IN sla_tiers THEN 'bronze'
      ELSE 'unmapped'
    END AS max_sla_tier
  RETURN collect({
    tenant_id: cfs.tenant_id,
    cfs_uri: cfs.sid_uri,
    cfs_name: coalesce(cfs.display_name, cfs.sid_uri),
    environment: toLower(coalesce(cfs.environment, 'production')),
    criticality: toLower(coalesce(cfs.business_criticality, 'high')),
    sla_tier: max_sla_tier,
    vip_subscriber: has_vip,
    require_client_prod_cosign: coalesce(cfs.require_client_prod_cosign, false),
    min_hop_distance: min_hops,
    has_stale_topology_hop: has_stale_hop,
    path_uris: cfs_path_uris
  }) AS all_cfs_impacts
}
RETURN
  found_target_uris,
  target_is_stale,
  [svc IN all_cfs_impacts WHERE svc.tenant_id IN $authorized_tenant_ids] AS authorized_impacted_services,
  REDUCE(acc = found_target_uris, svc IN [s IN all_cfs_impacts WHERE s.tenant_id IN $authorized_tenant_ids] | acc + [u IN svc.path_uris WHERE NOT (u IN acc)]) AS visited_subgraph_uris,
  size(REDUCE(acc = [], tid IN [svc IN all_cfs_impacts WHERE NOT (svc.tenant_id IN $authorized_tenant_ids) | svc.tenant_id] | CASE WHEN tid IN acc THEN acc ELSE acc + tid END)) AS redacted_tenant_count,
  size([svc IN all_cfs_impacts WHERE NOT (svc.tenant_id IN $authorized_tenant_ids)]) AS redacted_total_cfs_count,
  size([svc IN all_cfs_impacts WHERE NOT (svc.tenant_id IN $authorized_tenant_ids) AND svc.environment IN ['production', 'prod', 'live']]) AS redacted_production_cfs_count,
  size([svc IN all_cfs_impacts WHERE NOT (svc.tenant_id IN $authorized_tenant_ids) AND (svc.sla_tier IN ['platinum', 'gold'] OR (svc.sla_tier = 'unmapped' AND svc.environment IN ['production', 'prod', 'live']))]) AS redacted_platinum_gold_cfs_count,
  size([svc IN all_cfs_impacts WHERE NOT (svc.tenant_id IN $authorized_tenant_ids) AND svc.vip_subscriber = true]) AS redacted_vip_cfs_count`
}

var staticChangeCorrelationByHop = func() [7]string {
	var arr [7]string
	for hops := 1; hops <= 6; hops++ {
		arr[hops] = fmt.Sprintf(`MATCH (origin:SidNode {tenant_id: $origin_tenant_id, sid_uri: $alarmed_resource_uri})
WHERE coalesce(origin.active, true) = true
MATCH depPath = (origin)-[:DEPENDS_ON|REALIZED_BY*0..%d]-(dep:SidNode)
WHERE ALL(n IN nodes(depPath) WHERE n.tenant_id IN $traversable_tenant_ids AND coalesce(n.active, true) = true)
  AND ALL(rel IN relationships(depPath) WHERE coalesce(rel.active, true) = true)
MATCH (chg:ChangeEvent {tenant_id: dep.tenant_id})-[mod:MODIFIED {active: true}]->(dep)
WHERE coalesce(chg.active, true) = true
  AND coalesce(chg.occurred_at_epoch_ms, 0) >= $window_start_epoch_ms
  AND coalesce(chg.occurred_at_epoch_ms, 0) <= $window_end_epoch_ms
OPTIONAL MATCH (chg)-[:AUTHORED_BY {active: true}]->(author:Identity {tenant_id: dep.tenant_id})
WITH
  chg,
  collect(DISTINCT dep.sid_uri) AS modified_node_uris,
  any(d IN collect(DISTINCT dep) WHERE coalesce(d.stale_after_epoch_ms, 0) <= $now_epoch_ms) AS any_modified_node_stale,
  min(length(depPath)) AS min_dependency_hops,
  head([a IN collect(DISTINCT author.sid_uri) WHERE a IS NOT NULL]) AS author_identity_uri
RETURN
  chg.tenant_id AS change_tenant_id,
  chg.sid_uri AS change_uri,
  coalesce(chg.subtype, '') AS change_kind,
  coalesce(chg.external_ref, chg.sid_uri) AS commit_or_run_id,
  coalesce(chg.repo_url, '') AS repo_url,
  coalesce(chg.rollback_ref, '') AS rollback_target,
  coalesce(chg.occurred_at_epoch_ms, 0) AS occurred_at_epoch_ms,
  modified_node_uris,
  any_modified_node_stale,
  min_dependency_hops AS dependency_hops_from_alarm,
  coalesce(author_identity_uri, coalesce(chg.author_uri, '')) AS author_identity_uri
ORDER BY dependency_hops_from_alarm ASC, occurred_at_epoch_ms DESC
LIMIT 15`, hops)
	}
	return arr
}()

// BuildChangeCorrelationCypher returns one of 6 pre-compiled static `TEMPLATE C` queries (`maxHops` bounded to `1..6`).
func BuildChangeCorrelationCypher(maxHops int) string {
	if maxHops < 1 || maxHops > 6 {
		maxHops = 4
	}
	return staticChangeCorrelationByHop[maxHops]
}

// Neo4jPodClient manages Bolt projection and guarded read queries against a single Neo4j 5.26 pod.
type Neo4jPodClient struct {
	Ordinal       int
	URI           string
	driver        neo4j.DriverWithContext
	appliedSeq    atomic.Uint64
	forcedOffline atomic.Bool
}

func NewNeo4jPodClient(ordinal int, uri, username, password string) (*Neo4jPodClient, error) {
	if strings.TrimSpace(uri) == "" {
		return nil, errors.New("neo4j: Bolt URI is required")
	}
	if strings.TrimSpace(username) == "" {
		username = "neo4j"
	}
	drv, err := neo4j.NewDriverWithContext(uri, neo4j.BasicAuth(username, password, ""), func(cfg *neo4j.Config) {
		cfg.ConnectionAcquisitionTimeout = 2 * time.Second
		cfg.SocketConnectTimeout = 2 * time.Second
		cfg.MaxTransactionRetryTime = 2 * time.Second
	})
	if err != nil {
		return nil, fmt.Errorf("neo4j pod-%d (%s): %w", ordinal, uri, err)
	}
	return &Neo4jPodClient{
		Ordinal: ordinal,
		URI:     uri,
		driver:  drv,
	}, nil
}

func (p *Neo4jPodClient) Close(ctx context.Context) error {
	if p == nil || p.driver == nil {
		return nil
	}
	return p.driver.Close(ctx)
}

func (p *Neo4jPodClient) SetForcedOffline(offline bool) {
	p.forcedOffline.Store(offline)
}

func (p *Neo4jPodClient) AppliedSeq() uint64 {
	return p.appliedSeq.Load()
}

// Watermark verifies live Bolt connectivity and returns the durable `:ProjectorWatermark` sequence stored inside this Neo4j pod.
func (p *Neo4jPodClient) Watermark(ctx context.Context) (uint64, time.Time, error) {
	if p.forcedOffline.Load() {
		return 0, time.Time{}, errors.New("neo4j pod forced offline")
	}
	qCtx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
	defer cancel()

	sess := p.driver.NewSession(qCtx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer func() {
		_ = sess.Close(qCtx)
	}()

	res, err := sess.Run(qCtx, `
		OPTIONAL MATCH (w:ProjectorWatermark {id: 'singleton'})
		RETURN coalesce(w.last_jetstream_seq, 0) AS seq, coalesce(w.updated_epoch_ms, 0) AS updated_ms
	`, nil)
	if err != nil {
		return 0, time.Time{}, err
	}
	rec, err := res.Single(qCtx)
	if err != nil {
		return 0, time.Time{}, err
	}
	seqVal, _ := rec.Get("seq")
	updVal, _ := rec.Get("updated_ms")
	seq := uint64(max(int64(0), int64OrDefault(seqVal, 0)))
	var updatedAt time.Time
	if ms := int64OrDefault(updVal, 0); ms > 0 {
		updatedAt = time.UnixMilli(ms).UTC()
	}
	if seq > p.appliedSeq.Load() {
		p.appliedSeq.Store(seq)
	}
	return seq, updatedAt, nil
}

// ProjectAssertion idempotently projects a SID node or edge assertion (`TEMPLATE A1` / `TEMPLATE A2`)
// and advances `:ProjectorWatermark` atomically inside a single Neo4j write transaction.
func (p *Neo4jPodClient) ProjectAssertion(ctx context.Context, jetstreamSeq uint64, a Assertion) error {
	if p.forcedOffline.Load() {
		return errors.New("neo4j pod forced offline")
	}
	sess := p.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer func() {
		_ = sess.Close(ctx)
	}()

	_, err := sess.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		switch a.Kind {
		case "node_upsert", "node_retire":
			cypher, cErr := BuildNodeProjectionCypher(a.SubjectLayer)
			if cErr != nil {
				return nil, cErr
			}
			nodeMap, _ := BuildCompleteNodePropertyMap(jetstreamSeq, a)
			res, rErr := tx.Run(ctx, cypher, map[string]any{
				"tenant_id":         a.TenantID,
				"sid_uri":           a.SubjectURI,
				"jetstream_seq":     int64(jetstreamSeq),
				"complete_node_map": nodeMap,
			})
			if rErr != nil {
				return nil, rErr
			}
			if _, cErr := res.Consume(ctx); cErr != nil {
				return nil, cErr
			}

		case "edge_upsert", "edge_retire":
			cypher, cErr := BuildEdgeProjectionCypher(a.Predicate)
			if cErr != nil {
				return nil, cErr
			}
			_, staleAfterMS := BuildCompleteNodePropertyMap(jetstreamSeq, a)
			objTenant := strings.TrimSpace(a.ObjectTenantID)
			if objTenant == "" {
				objTenant = a.TenantID
			}
			freshness := strings.TrimSpace(a.FreshnessPolicy)
			if freshness == "" {
				freshness = "connector_heartbeat_ttl"
			}
			srcConn := strings.TrimSpace(a.SourceConnector)
			if srcConn == "" {
				srcConn = "manual"
			}
			res, rErr := tx.Run(ctx, cypher, map[string]any{
				"subject_tenant_id":        a.TenantID,
				"subject_uri":              a.SubjectURI,
				"object_tenant_id":         objTenant,
				"object_uri":               a.ObjectURI,
				"jetstream_seq":            int64(jetstreamSeq),
				"is_active":                a.Kind == "edge_upsert",
				"highest_source_connector": srcConn,
				"freshness_policy":         freshness,
				"stale_after_epoch_ms":     staleAfterMS,
			})
			if rErr != nil {
				return nil, rErr
			}
			if _, cErr := res.Consume(ctx); cErr != nil {
				return nil, cErr
			}

		default:
			return nil, fmt.Errorf("unknown assertion_kind %q", a.Kind)
		}

		wmRes, wmErr := tx.Run(ctx, `
			MERGE (w:ProjectorWatermark {id: 'singleton'})
			ON CREATE SET w.last_jetstream_seq = 0
			WITH w
			WHERE coalesce(w.last_jetstream_seq, 0) <= $seq
			SET w.last_jetstream_seq = $seq,
			    w.updated_epoch_ms = $now_ms
			RETURN w.last_jetstream_seq
		`, map[string]any{
			"seq":    int64(jetstreamSeq),
			"now_ms": time.Now().UTC().UnixMilli(),
		})
		if wmErr != nil {
			return nil, wmErr
		}
		if _, cErr := wmRes.Consume(ctx); cErr != nil {
			return nil, cErr
		}
		return nil, nil
	})
	if err != nil {
		return err
	}
	if jetstreamSeq > p.appliedSeq.Load() {
		p.appliedSeq.Store(jetstreamSeq)
	}
	return nil
}

// ComputeBlastRadius executes `TEMPLATE B` against this Neo4j pod.
func (p *Neo4jPodClient) ComputeBlastRadius(
	ctx context.Context,
	targetTenantID string,
	targetURIs []string,
	authorizedTenants map[string]bool,
	now time.Time,
) (BlastRadiusReport, error) {
	if p.forcedOffline.Load() {
		return BlastRadiusReport{}, errors.New("neo4j pod forced offline")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	dedupTargets := make([]string, 0, len(targetURIs))
	seenTargets := make(map[string]bool, len(targetURIs))
	for _, u := range targetURIs {
		if trimmed := strings.TrimSpace(u); trimmed != "" && !seenTargets[trimmed] {
			seenTargets[trimmed] = true
			dedupTargets = append(dedupTargets, trimmed)
		}
	}
	if len(dedupTargets) == 0 {
		return BlastRadiusReport{}, nil
	}

	authList := make([]string, 0, len(authorizedTenants))
	for tid, ok := range authorizedTenants {
		if ok {
			authList = append(authList, tid)
		}
	}

	sess := p.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer func() {
		_ = sess.Close(ctx)
	}()

	rec, err := neo4j.ExecuteRead(ctx, sess, func(tx neo4j.ManagedTransaction) (*neo4j.Record, error) {
		res, rErr := tx.Run(ctx, BuildBlastRadiusCypher(), map[string]any{
			"target_tenant_id":      targetTenantID,
			"target_uris":           dedupTargets,
			"authorized_tenant_ids": authList,
			"now_epoch_ms":          now.UnixMilli(),
		})
		if rErr != nil {
			return nil, rErr
		}
		return res.Single(ctx)
	})
	if err != nil {
		return BlastRadiusReport{}, err
	}

	var report BlastRadiusReport
	foundURIs := toStringSlice(recordGet(rec, "found_target_uris"))
	report.RedactedSummary.UnresolvedTargetCount = max(0, len(dedupTargets)-len(foundURIs))
	report.TargetIsStale = boolOrFalse(recordGet(rec, "target_is_stale"))
	report.VisitedSubgraphURIs = toStringSlice(recordGet(rec, "visited_subgraph_uris"))
	sort.Strings(report.VisitedSubgraphURIs)

	if rawList, ok := recordGet(rec, "authorized_impacted_services").([]any); ok {
		for _, item := range rawList {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			report.AuthorizedImpacted = append(report.AuthorizedImpacted, ImpactedService{
				TenantID:                strOrDefault(m["tenant_id"], ""),
				CFSURI:                  strOrDefault(m["cfs_uri"], ""),
				CFSName:                 strOrDefault(m["cfs_name"], ""),
				Environment:             strOrDefault(m["environment"], "production"),
				BusinessCriticality:     strOrDefault(m["criticality"], "high"),
				SLATier:                 strOrDefault(m["sla_tier"], "unmapped"),
				VIPSubscriber:           boolOrFalse(m["vip_subscriber"]),
				RequireClientProdCosign: boolOrFalse(m["require_client_prod_cosign"]),
				MinHopDistance:          int(int64OrDefault(m["min_hop_distance"], 0)),
				HasStaleTopologyHop:     boolOrFalse(m["has_stale_topology_hop"]),
			})
		}
	}
	sort.Slice(report.AuthorizedImpacted, func(i, j int) bool {
		return report.AuthorizedImpacted[i].CFSURI < report.AuthorizedImpacted[j].CFSURI
	})

	report.RedactedSummary.RedactedTenantCount = int(int64OrDefault(recordGet(rec, "redacted_tenant_count"), 0))
	report.RedactedSummary.RedactedTotalCFSCount = int(int64OrDefault(recordGet(rec, "redacted_total_cfs_count"), 0))
	report.RedactedSummary.RedactedProductionCFSCount = int(int64OrDefault(recordGet(rec, "redacted_production_cfs_count"), 0))
	report.RedactedSummary.RedactedPlatinumGoldCount = int(int64OrDefault(recordGet(rec, "redacted_platinum_gold_cfs_count"), 0))
	report.RedactedSummary.RedactedVIPCFSCount = int(int64OrDefault(recordGet(rec, "redacted_vip_cfs_count"), 0))
	return report, nil
}

// CorrelateRecentChanges executes `TEMPLATE C` against this Neo4j pod.
func (p *Neo4jPodClient) CorrelateRecentChanges(
	ctx context.Context,
	originTenantID string,
	originURI string,
	traversableTenants map[string]bool,
	lookback time.Duration,
	maxHops int,
	now time.Time,
) ([]CorrelatedChange, error) {
	if p.forcedOffline.Load() {
		return nil, errors.New("neo4j pod forced offline")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if lookback <= 0 {
		lookback = 2 * time.Hour
	}
	travList := make([]string, 0, len(traversableTenants))
	for tid, ok := range traversableTenants {
		if ok {
			travList = append(travList, tid)
		}
	}

	sess := p.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer func() {
		_ = sess.Close(ctx)
	}()

	records, err := neo4j.ExecuteRead(ctx, sess, func(tx neo4j.ManagedTransaction) ([]*neo4j.Record, error) {
		res, rErr := tx.Run(ctx, BuildChangeCorrelationCypher(maxHops), map[string]any{
			"origin_tenant_id":       originTenantID,
			"alarmed_resource_uri":   originURI,
			"traversable_tenant_ids": travList,
			"window_start_epoch_ms":  now.Add(-lookback).UnixMilli(),
			"window_end_epoch_ms":    now.Add(time.Minute).UnixMilli(),
			"now_epoch_ms":           now.UnixMilli(),
		})
		if rErr != nil {
			return nil, rErr
		}
		return res.Collect(ctx)
	})
	if err != nil {
		return nil, err
	}

	out := make([]CorrelatedChange, 0, len(records))
	for _, rec := range records {
		modURIs := toStringSlice(recordGet(rec, "modified_node_uris"))
		sort.Strings(modURIs)
		occMS := int64OrDefault(recordGet(rec, "occurred_at_epoch_ms"), 0)
		out = append(out, CorrelatedChange{
			ChangeTenantID:    strOrDefault(recordGet(rec, "change_tenant_id"), ""),
			ChangeURI:         strOrDefault(recordGet(rec, "change_uri"), ""),
			ChangeKind:        strOrDefault(recordGet(rec, "change_kind"), ""),
			CommitOrRunID:     strOrDefault(recordGet(rec, "commit_or_run_id"), ""),
			RepoURL:           strOrDefault(recordGet(rec, "repo_url"), ""),
			RollbackTarget:    strOrDefault(recordGet(rec, "rollback_target"), ""),
			ModifiedNodeURIs:  modURIs,
			AnyModifiedStale:  boolOrFalse(recordGet(rec, "any_modified_node_stale")),
			MinDependencyHops: int(int64OrDefault(recordGet(rec, "dependency_hops_from_alarm"), 0)),
			AuthorIdentityURI: strOrDefault(recordGet(rec, "author_identity_uri"), ""),
			OccurredAt:        time.UnixMilli(occMS).UTC(),
		})
	}
	return out, nil
}

func recordGet(rec *neo4j.Record, key string) any {
	if rec == nil {
		return nil
	}
	v, _ := rec.Get(key)
	return v
}

func toStringSlice(v any) []string {
	switch s := v.(type) {
	case []string:
		return append([]string(nil), s...)
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok && str != "" {
				out = append(out, str)
			}
		}
		return out
	default:
		return nil
	}
}

// StreamWatermarkFunc returns the latest sequence & publish timestamp on `openmsp.*.graph_assertions`
// so `Neo4jRouter` can detect lagging projector pods before serving blast-radius queries.
type StreamWatermarkFunc func(ctx context.Context) (lastGraphSeq uint64, lastGraphPublishedAt time.Time, ok bool)

// Neo4jRouter routes `GetBlastRadius` (`TEMPLATE B`) and `CorrelateRecentChanges` (`TEMPLATE C`)
// across Active-Standby Neo4j 5.26 pods (`neo4j-0`, `neo4j-1`), automatically failing over to
// a caught-up standby pod when the primary pod is down or lagging beyond `MaxLag`.
type Neo4jRouter struct {
	Pods        []*Neo4jPodClient
	MaxLag      time.Duration
	WatermarkFn StreamWatermarkFunc
}

func NewNeo4jRouter(uris []string, username, password string, maxLag time.Duration, watermarkFn StreamWatermarkFunc) (*Neo4jRouter, error) {
	if len(uris) == 0 {
		return nil, errors.New("neo4j: at least one Bolt URI is required")
	}
	if maxLag <= 0 {
		maxLag = 5 * time.Second
	}
	var pods []*Neo4jPodClient
	for idx, u := range uris {
		pod, err := NewNeo4jPodClient(idx, u, username, password)
		if err != nil {
			for _, existing := range pods {
				_ = existing.Close(context.Background())
			}
			return nil, err
		}
		pods = append(pods, pod)
	}
	return &Neo4jRouter{
		Pods:        pods,
		MaxLag:      maxLag,
		WatermarkFn: watermarkFn,
	}, nil
}

func (r *Neo4jRouter) Close(ctx context.Context) {
	if r == nil {
		return
	}
	for _, pod := range r.Pods {
		_ = pod.Close(ctx)
	}
}

func (r *Neo4jRouter) eligiblePods(ctx context.Context) []*Neo4jPodClient {
	if r == nil || len(r.Pods) == 0 {
		return nil
	}
	var (
		expectedSeq  uint64
		expectedTime time.Time
		hasExpected  bool
	)
	if r.WatermarkFn != nil {
		expectedSeq, expectedTime, hasExpected = r.WatermarkFn(ctx)
	}

	var ready []*Neo4jPodClient
	for _, pod := range r.Pods {
		podSeq, _, err := pod.Watermark(ctx)
		if err != nil {
			continue
		}
		if hasExpected && expectedSeq > 0 && podSeq < expectedSeq {
			// If the projector is behind by less than MaxLag, give in-flight projection a brief 120ms catch-up window.
			if expectedTime.IsZero() || time.Since(expectedTime) <= r.MaxLag {
				deadline := time.Now().Add(120 * time.Millisecond)
				for time.Now().Before(deadline) && podSeq < expectedSeq {
					time.Sleep(20 * time.Millisecond)
					if nextSeq, _, wErr := pod.Watermark(ctx); wErr == nil {
						podSeq = nextSeq
					} else {
						break
					}
				}
			}
			// If still behind and the unprojected graph assertion is older than MaxLag, reject this pod as stale!
			if podSeq < expectedSeq && !expectedTime.IsZero() && time.Since(expectedTime) > r.MaxLag {
				continue
			}
		}
		ready = append(ready, pod)
	}
	return ready
}

func (r *Neo4jRouter) ComputeBlastRadius(
	ctx context.Context,
	targetTenantID string,
	targetURIs []string,
	authorizedTenants map[string]bool,
	now time.Time,
) (BlastRadiusReport, error) {
	pods := r.eligiblePods(ctx)
	if len(pods) == 0 {
		return BlastRadiusReport{}, ErrAllNeo4jPodsUnavailable
	}
	var lastErr error
	for _, pod := range pods {
		rep, err := pod.ComputeBlastRadius(ctx, targetTenantID, targetURIs, authorizedTenants, now)
		if err == nil {
			return rep, nil
		}
		lastErr = err
	}
	return BlastRadiusReport{}, fmt.Errorf("%w: %v", ErrAllNeo4jPodsUnavailable, lastErr)
}

func (r *Neo4jRouter) CorrelateRecentChanges(
	ctx context.Context,
	originTenantID string,
	originURI string,
	traversableTenants map[string]bool,
	lookback time.Duration,
	maxHops int,
	now time.Time,
) ([]CorrelatedChange, error) {
	pods := r.eligiblePods(ctx)
	if len(pods) == 0 {
		return nil, ErrAllNeo4jPodsUnavailable
	}
	var lastErr error
	for _, pod := range pods {
		changes, err := pod.CorrelateRecentChanges(ctx, originTenantID, originURI, traversableTenants, lookback, maxHops, now)
		if err == nil {
			return changes, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("%w: %v", ErrAllNeo4jPodsUnavailable, lastErr)
}
