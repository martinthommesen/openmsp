package graph

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	neo4jconfig "github.com/neo4j/neo4j-go-driver/v5/neo4j/config"
)

const DefaultDeadPodCircuitCooldown = 3 * time.Second

// ErrAllNeo4jPodsUnavailable indicates every configured Neo4j 5.26 Bolt projector pod
// is either unreachable or lagging beyond `Neo4jMaxReplicationLag`. Callers MUST fail
// closed to PostgreSQL `graph_snapshots` with `ForceStaleBlastRadiusReport` (**M2-Q5**).
var ErrAllNeo4jPodsUnavailable = errors.New("graph: all Neo4j Bolt pods are unreachable or lagging beyond max replication lag")

// IsPermanentAssertionError classifies malformed/disallowed SID schema assertions so
// `Neo4jProjector` can route poison messages to DLQ without infinite head-of-line blocking.
func IsPermanentAssertionError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "disallowed sid_layer") ||
		strings.Contains(msg, "disallowed SID predicate") ||
		strings.Contains(msg, "unknown assertion_kind")
}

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
    [n IN nodes(path) WHERE n.tenant_id IN $authorized_tenant_ids | {tenant_id:n.tenant_id, sid_uri:n.sid_uri}] AS path_nodes,
    (
      any(n IN nodes(path) WHERE coalesce(n.stale_after_epoch_ms, 0) <= $now_epoch_ms)
      OR any(rel IN relationships(path) WHERE coalesce(rel.stale_after_epoch_ms, 0) <= $now_epoch_ms)
    ) AS path_stale
  WITH
    cfs,
    min(hop_len) AS min_hops,
    any(s IN collect(path_stale) WHERE s = true) AS has_stale_hop,
    REDUCE(uacc = [], lst IN collect(path_nodes) | uacc + [u IN lst WHERE NOT (u IN uacc)]) AS cfs_path_nodes
  WITH
    cfs,
    min_hops,
    has_stale_hop,
    cfs_path_nodes,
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
    cfs_path_nodes,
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
    path_nodes: cfs_path_nodes
  }) AS all_cfs_impacts
}
RETURN
  found_target_uris,
  target_is_stale,
  [svc IN all_cfs_impacts WHERE svc.tenant_id IN $authorized_tenant_ids] AS authorized_impacted_services,
  REDUCE(acc = [n IN matched_targets | {tenant_id:n.tenant_id, sid_uri:n.sid_uri}], svc IN [s IN all_cfs_impacts WHERE s.tenant_id IN $authorized_tenant_ids] | acc + [u IN svc.path_nodes WHERE NOT (u IN acc)]) AS visited_nodes,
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

var staticSubgraphRootCypherByDepth = func() [7]string {
	var arr [7]string
	for depth := 1; depth <= 6; depth++ {
		arr[depth] = fmt.Sprintf(`MATCH (root:SidNode {tenant_id: $tenant_id, sid_uri: $root_uri})
WHERE coalesce(root.active, true) = true AND root.tenant_id IN $authorized_tenant_ids
MATCH p = (root)-[*0..%d]-(n:SidNode)
WHERE ALL(x IN nodes(p) WHERE coalesce(x.active, true) = true AND x.tenant_id IN $authorized_tenant_ids)
  AND ALL(r IN relationships(p) WHERE coalesce(r.active, true) = true)
RETURN collect(DISTINCT {tenant_id:n.tenant_id,sid_uri:n.sid_uri}) AS refs`, depth)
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

func loadNeo4jTLSConfig(caFile string) (*tls.Config, error) {
	caFile = strings.TrimSpace(caFile)
	if caFile == "" {
		return nil, nil
	}
	pemBytes, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("neo4j: read internal TLS CA file %q: %w", caFile, err)
	}
	pool, sysErr := x509.SystemCertPool()
	if sysErr != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("neo4j: no valid PEM certificates in TLS CA file %q", caFile)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}, nil
}

// Neo4jPodClient manages Bolt projection and guarded read queries against a single Neo4j 5.26 pod.
type Neo4jPodClient struct {
	Ordinal              int
	URI                  string
	driver               neo4j.DriverWithContext
	appliedSeq           atomic.Uint64
	forcedOffline        atomic.Bool
	circuitOpenUntilNano atomic.Int64
}

func NewNeo4jPodClient(ordinal int, uri, username, password string) (*Neo4jPodClient, error) {
	return NewNeo4jPodClientWithTLS(ordinal, uri, username, password, "")
}

func NewNeo4jPodClientWithTLS(ordinal int, uri, username, password, tlsCACertFile string) (*Neo4jPodClient, error) {
	if strings.TrimSpace(uri) == "" {
		return nil, errors.New("neo4j: Bolt URI is required")
	}
	if strings.TrimSpace(username) == "" {
		username = "neo4j"
	}
	tlsCfg, err := loadNeo4jTLSConfig(tlsCACertFile)
	if err != nil {
		return nil, err
	}
	lowerURI := strings.ToLower(strings.TrimSpace(uri))
	usesBoltTLS := strings.HasPrefix(lowerURI, "bolt+s://") ||
		strings.HasPrefix(lowerURI, "bolt+ssc://") ||
		strings.HasPrefix(lowerURI, "neo4j+s://") ||
		strings.HasPrefix(lowerURI, "neo4j+ssc://")
	drv, err := neo4j.NewDriverWithContext(uri, neo4j.BasicAuth(username, password, ""), func(cfg *neo4jconfig.Config) {
		cfg.ConnectionAcquisitionTimeout = 2 * time.Second
		cfg.SocketConnectTimeout = 2 * time.Second
		cfg.MaxTransactionRetryTime = 2 * time.Second
		if tlsCfg != nil && usesBoltTLS {
			cfg.TlsConfig = tlsCfg
		}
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
	if !offline {
		p.circuitOpenUntilNano.Store(0)
	}
}

func (p *Neo4jPodClient) tripCircuit() {
	p.circuitOpenUntilNano.Store(time.Now().Add(DefaultDeadPodCircuitCooldown).UnixNano())
}

func (p *Neo4jPodClient) isCircuitOpen() bool {
	until := p.circuitOpenUntilNano.Load()
	return until > 0 && time.Now().UnixNano() < until
}

func (p *Neo4jPodClient) AppliedSeq() uint64 {
	return p.appliedSeq.Load()
}

// Watermark verifies live Bolt connectivity and returns the durable `:ProjectorWatermark` sequence stored inside this Neo4j pod.
func (p *Neo4jPodClient) Watermark(ctx context.Context) (uint64, time.Time, error) {
	seq, _, upd, err := p.WatermarkWithEpoch(ctx)
	return seq, upd, err
}

func (p *Neo4jPodClient) WatermarkWithEpoch(ctx context.Context) (uint64, string, time.Time, error) {
	if p.forcedOffline.Load() {
		return 0, "", time.Time{}, errors.New("neo4j pod forced offline")
	}
	qCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	sess := p.driver.NewSession(qCtx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer func() {
		_ = sess.Close(qCtx)
	}()

	res, err := sess.Run(qCtx, `
		OPTIONAL MATCH (w:ProjectorWatermark {id: 'singleton'})
		RETURN coalesce(w.last_jetstream_seq, 0) AS seq,
		       coalesce(w.store_epoch_id, '') AS epoch,
		       coalesce(w.updated_epoch_ms, 0) AS updated_ms
	`, nil)
	if err != nil {
		p.tripCircuit()
		return 0, "", time.Time{}, err
	}
	rec, err := res.Single(qCtx)
	if err != nil {
		p.tripCircuit()
		return 0, "", time.Time{}, err
	}
	p.circuitOpenUntilNano.Store(0)
	seqVal, _ := rec.Get("seq")
	epochVal, _ := rec.Get("epoch")
	updVal, _ := rec.Get("updated_ms")
	seq := uint64(max(int64(0), int64OrDefault(seqVal, 0)))
	var updatedAt time.Time
	if ms := int64OrDefault(updVal, 0); ms > 0 {
		updatedAt = time.UnixMilli(ms).UTC()
	}
	if seq > p.appliedSeq.Load() {
		p.appliedSeq.Store(seq)
	}
	return seq, strOrDefault(epochVal, ""), updatedAt, nil
}

func applyAssertionInTx(ctx context.Context, tx neo4j.ManagedTransaction, jetstreamSeq uint64, a Assertion) error {
	switch a.Kind {
	case "node_upsert", "node_retire":
		cypher, cErr := BuildNodeProjectionCypher(a.SubjectLayer)
		if cErr != nil {
			return cErr
		}
		nodeMap, _ := BuildCompleteNodePropertyMap(jetstreamSeq, a)
		res, rErr := tx.Run(ctx, cypher, map[string]any{
			"tenant_id":         a.TenantID,
			"sid_uri":           a.SubjectURI,
			"jetstream_seq":     int64(jetstreamSeq),
			"complete_node_map": nodeMap,
		})
		if rErr != nil {
			return rErr
		}
		_, cErr = res.Consume(ctx)
		return cErr

	case "edge_upsert", "edge_retire":
		cypher, cErr := BuildEdgeProjectionCypher(a.Predicate)
		if cErr != nil {
			return cErr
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
			return rErr
		}
		_, cErr = res.Consume(ctx)
		return cErr

	default:
		return fmt.Errorf("unknown assertion_kind %q", a.Kind)
	}
}

func upsertWatermarkInTx(ctx context.Context, tx neo4j.ManagedTransaction, jetstreamSeq uint64, storeEpochID string, forceOverwrite bool) error {
	query := `
		MERGE (w:ProjectorWatermark {id: 'singleton'})
		ON CREATE SET w.last_jetstream_seq = 0
		WITH w
		WHERE $force = true OR coalesce(w.last_jetstream_seq, 0) <= $seq
		SET w.last_jetstream_seq = $seq,
		    w.store_epoch_id = CASE WHEN $epoch <> '' THEN $epoch ELSE coalesce(w.store_epoch_id, '') END,
		    w.updated_epoch_ms = $now_ms
		RETURN w.last_jetstream_seq
	`
	wmRes, wmErr := tx.Run(ctx, query, map[string]any{
		"seq":    int64(jetstreamSeq),
		"epoch":  strings.TrimSpace(storeEpochID),
		"force":  forceOverwrite,
		"now_ms": time.Now().UTC().UnixMilli(),
	})
	if wmErr != nil {
		return wmErr
	}
	_, err := wmRes.Consume(ctx)
	return err
}

// ProjectAssertion idempotently projects a SID node or edge assertion (`TEMPLATE A1` / `TEMPLATE A2`)
// and advances `:ProjectorWatermark` atomically inside a single Neo4j write transaction.
func (p *Neo4jPodClient) ProjectAssertion(ctx context.Context, jetstreamSeq uint64, a Assertion) error {
	return p.ProjectAssertionWithEpoch(ctx, jetstreamSeq, "", a)
}

func (p *Neo4jPodClient) ProjectAssertionWithEpoch(ctx context.Context, jetstreamSeq uint64, storeEpochID string, a Assertion) error {
	if p.forcedOffline.Load() {
		return errors.New("neo4j pod forced offline")
	}
	sess := p.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer func() {
		_ = sess.Close(ctx)
	}()

	_, err := sess.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		if err := applyAssertionInTx(ctx, tx, jetstreamSeq, a); err != nil {
			return nil, err
		}
		if err := upsertWatermarkInTx(ctx, tx, jetstreamSeq, storeEpochID, false); err != nil {
			return nil, err
		}
		return nil, nil
	})
	if err != nil {
		if !IsPermanentAssertionError(err) {
			p.tripCircuit()
		}
		return err
	}
	p.circuitOpenUntilNano.Store(0)
	if jetstreamSeq > p.appliedSeq.Load() {
		p.appliedSeq.Store(jetstreamSeq)
	}
	return nil
}

// AdvanceWatermarkOnly advances `:ProjectorWatermark` past a permanent DLQ poison message.
func (p *Neo4jPodClient) AdvanceWatermarkOnly(ctx context.Context, jetstreamSeq uint64, storeEpochID string) error {
	if p.forcedOffline.Load() {
		return errors.New("neo4j pod forced offline")
	}
	sess := p.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer func() {
		_ = sess.Close(ctx)
	}()
	_, err := sess.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		return nil, upsertWatermarkInTx(ctx, tx, jetstreamSeq, storeEpochID, false)
	})
	if err == nil && jetstreamSeq > p.appliedSeq.Load() {
		p.appliedSeq.Store(jetstreamSeq)
	}
	return err
}

// SeedCompactedSnapshots bulk-hydrates a cold, wiped, epoch-mismatched, or `FirstSeq`-evicted
// Neo4j pod directly from PostgreSQL `graph_snapshots` (**Hardening-Q4**).
func (p *Neo4jPodClient) SeedCompactedSnapshots(ctx context.Context, storeEpochID string, baselineSeq uint64, wipeExisting bool, assertions []Assertion) error {
	if p.forcedOffline.Load() {
		return errors.New("neo4j pod forced offline")
	}
	sess := p.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer func() {
		_ = sess.Close(ctx)
	}()

	if wipeExisting {
		if _, err := sess.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
			res, rErr := tx.Run(ctx, `MATCH (n:SidNode) DETACH DELETE n`, nil)
			if rErr != nil {
				return nil, rErr
			}
			_, cErr := res.Consume(ctx)
			return nil, cErr
		}); err != nil {
			p.tripCircuit()
			return err
		}
	}

	const batchSize = 150
	for start := 0; start < len(assertions); start += batchSize {
		end := min(len(assertions), start+batchSize)
		chunk := assertions[start:end]
		if _, err := sess.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
			for _, a := range chunk {
				// Project compacted snapshot baseline at seq=0 (or baselineSeq) so subsequent live
				// JetStream events (`seq >= baselineSeq+1`) always satisfy `last_jetstream_seq <= $jetstream_seq`!
				if err := applyAssertionInTx(ctx, tx, baselineSeq, a); err != nil {
					return nil, err
				}
			}
			return nil, nil
		}); err != nil {
			p.tripCircuit()
			return err
		}
	}

	if _, err := sess.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		return nil, upsertWatermarkInTx(ctx, tx, baselineSeq, storeEpochID, true)
	}); err != nil {
		p.tripCircuit()
		return err
	}
	p.circuitOpenUntilNano.Store(0)
	p.appliedSeq.Store(baselineSeq)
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
		p.tripCircuit()
		return BlastRadiusReport{}, err
	}
	p.circuitOpenUntilNano.Store(0)

	var report BlastRadiusReport
	foundURIs := toStringSlice(recordGet(rec, "found_target_uris"))
	report.RedactedSummary.UnresolvedTargetCount = max(0, len(dedupTargets)-len(foundURIs))
	report.TargetIsStale = boolOrFalse(recordGet(rec, "target_is_stale"))
	report.VisitedNodes = toNodeRefs(recordGet(rec, "visited_nodes"))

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
		a, b := report.AuthorizedImpacted[i], report.AuthorizedImpacted[j]
		if a.CFSURI == b.CFSURI {
			return a.TenantID < b.TenantID
		}
		return a.CFSURI < b.CFSURI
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
		p.tripCircuit()
		return nil, err
	}
	p.circuitOpenUntilNano.Store(0)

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

func neo4jPropsToNodeSnapshot(props map[string]any) NodeSnapshot {
	clean := SanitizeAttributes(props)
	occMS := int64OrDefault(props["occurred_at_epoch_ms"], time.Now().UTC().UnixMilli())
	return NodeSnapshot{
		TenantID:                strOrDefault(props["tenant_id"], ""),
		SidURI:                  strOrDefault(props["sid_uri"], ""),
		SidLayer:                strOrDefault(props["sid_layer"], "resource"),
		Subtype:                 strOrDefault(props["subtype"], "GenericEntity"),
		DisplayName:             strOrDefault(props["display_name"], strOrDefault(props["sid_uri"], "")),
		Environment:             strOrDefault(props["environment"], "production"),
		BusinessCriticality:     strOrDefault(props["business_criticality"], "high"),
		RequireClientProdCosign: boolOrFalse(props["require_client_prod_cosign"]),
		FreshnessPolicy:         strOrDefault(props["freshness_policy"], "connector_heartbeat_ttl"),
		StaleAfterEpochMS:       int64OrDefault(props["stale_after_epoch_ms"], 0),
		Active:                  true,
		MergedProperties:        clean,
		UpdatedAt:               time.UnixMilli(occMS).UTC(),
	}
}

func toNodeRefs(value any) []NodeRef {
	rows, _ := value.([]any)
	refs := make([]NodeRef, 0, len(rows))
	for _, raw := range rows {
		fields, _ := raw.(map[string]any)
		ref := NodeRef{TenantID: strOrDefault(fields["tenant_id"], ""), URI: strOrDefault(fields["sid_uri"], "")}
		if ref.URI != "" && ref.TenantID != "" {
			refs = append(refs, ref)
		}
	}
	sortRefs(refs)
	return refs
}

// Include a context hop for impact analysis only. A rooted subgraph is
// already bounded by the requested depth.
func (p *Neo4jPodClient) subgraph(ctx context.Context, authorizedTenants map[string]bool, refs []NodeRef, adjacent bool) ([]NodeSnapshot, []EdgeSnapshot, error) {
	if p.forcedOffline.Load() {
		return nil, nil, errors.New("neo4j pod forced offline")
	}
	if len(refs) == 0 {
		return nil, nil, nil
	}
	authList := make([]string, 0, len(authorizedTenants))
	for tid, ok := range authorizedTenants {
		if ok {
			authList = append(authList, tid)
		}
	}
	if len(authList) == 0 {
		return nil, nil, nil
	}

	sess := p.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer func() {
		_ = sess.Close(ctx)
	}()

	rec, err := neo4j.ExecuteRead(ctx, sess, func(tx neo4j.ManagedTransaction) (*neo4j.Record, error) {
		keys := make([]any, 0, len(refs))
		for _, ref := range refs {
			keys = append(keys, map[string]any{"tenant_id": ref.TenantID, "sid_uri": ref.URI})
		}
		res, rErr := tx.Run(ctx, `
            UNWIND $refs AS ref
            MATCH (base:SidNode {tenant_id:ref.tenant_id, sid_uri:ref.sid_uri})
			WHERE base.tenant_id IN $authorized_tenant_ids
			  AND coalesce(base.active, true) = true
			OPTIONAL MATCH (base)-[adjRel]-(adj:SidNode)
			WHERE $include_adjacent AND coalesce(adjRel.active, true) = true
			  AND coalesce(adj.active, true) = true
			  AND adj.tenant_id IN $authorized_tenant_ids
			  AND (
			    startNode(adjRel) = base
			    OR coalesce(adj.sid_layer, '') IN ['change_event', 'party', 'alarm']
			  )
			WITH collect(DISTINCT base) + [x IN collect(DISTINCT adj) WHERE x IS NOT NULL] AS raw_nodes
			UNWIND raw_nodes AS uNode
			WITH collect(DISTINCT uNode) AS inc_nodes
			CALL (inc_nodes) {
			  UNWIND inc_nodes AS src
			  OPTIONAL MATCH (src)-[r]->(dst:SidNode)
			  WHERE dst IN inc_nodes AND coalesce(r.active, true) = true
			  RETURN [e IN collect(DISTINCT {
			    subject_tenant_id: coalesce(r.subject_tenant_id, src.tenant_id),
			    subject_uri: src.sid_uri,
			    predicate: type(r),
			    object_tenant_id: coalesce(r.object_tenant_id, dst.tenant_id),
			    object_uri: dst.sid_uri,
			    highest_source: coalesce(r.highest_source, 'neo4j'),
			    freshness_policy: coalesce(r.freshness_policy, 'connector_heartbeat_ttl'),
			    stale_after_epoch_ms: coalesce(r.stale_after_epoch_ms, 0)
			  }) WHERE e.predicate IS NOT NULL] AS edge_maps
			}
			RETURN [n IN inc_nodes | properties(n)] AS node_maps, edge_maps
		`, map[string]any{
			"authorized_tenant_ids": authList,
			"refs":                  keys, "include_adjacent": adjacent,
		})
		if rErr != nil {
			return nil, rErr
		}
		records, cErr := res.Collect(ctx)
		if cErr != nil {
			return nil, cErr
		}
		if len(records) == 0 {
			return nil, nil
		}
		return records[0], nil
	})
	if err != nil {
		p.tripCircuit()
		return nil, nil, err
	}
	p.circuitOpenUntilNano.Store(0)
	if rec == nil {
		return nil, nil, nil
	}

	var nodes []NodeSnapshot
	if rawNodes, ok := recordGet(rec, "node_maps").([]any); ok {
		for _, item := range rawNodes {
			if m, ok := item.(map[string]any); ok {
				nodes = append(nodes, neo4jPropsToNodeSnapshot(m))
			}
		}
	}
	var edges []EdgeSnapshot
	if rawEdges, ok := recordGet(rec, "edge_maps").([]any); ok {
		for _, item := range rawEdges {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			pred := strOrDefault(m["predicate"], "")
			if pred == "" {
				continue
			}
			edges = append(edges, EdgeSnapshot{
				SubjectTenantID:   strOrDefault(m["subject_tenant_id"], ""),
				SubjectURI:        strOrDefault(m["subject_uri"], ""),
				Predicate:         pred,
				ObjectTenantID:    strOrDefault(m["object_tenant_id"], ""),
				ObjectURI:         strOrDefault(m["object_uri"], ""),
				HighestSource:     strOrDefault(m["highest_source"], "neo4j"),
				FreshnessPolicy:   strOrDefault(m["freshness_policy"], "connector_heartbeat_ttl"),
				StaleAfterEpochMS: int64OrDefault(m["stale_after_epoch_ms"], 0),
				Active:            true,
			})
		}
	}

	sortSubgraph(nodes, edges)
	return nodes, edges, nil
}

// SubgraphFromRoot traverses up to `maxDepth` (`1..6`) authorized hops around `(tenantID, rootURI)` in Neo4j.
func (p *Neo4jPodClient) SubgraphFromRoot(ctx context.Context, tenantID, rootURI string, authorizedTenants map[string]bool, maxDepth int) ([]NodeSnapshot, []EdgeSnapshot, error) {
	if p.forcedOffline.Load() {
		return nil, nil, errors.New("neo4j pod forced offline")
	}
	if maxDepth < 1 || maxDepth > 6 {
		maxDepth = 4
	}
	authList := make([]string, 0, len(authorizedTenants))
	for tid, ok := range authorizedTenants {
		if ok {
			authList = append(authList, tid)
		}
	}
	if len(authList) == 0 {
		return nil, nil, nil
	}

	sess := p.driver.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer func() {
		_ = sess.Close(ctx)
	}()

	refs, err := neo4j.ExecuteRead(ctx, sess, func(tx neo4j.ManagedTransaction) ([]NodeRef, error) {
		res, rErr := tx.Run(ctx, staticSubgraphRootCypherByDepth[maxDepth], map[string]any{
			"tenant_id":             tenantID,
			"root_uri":              rootURI,
			"authorized_tenant_ids": authList,
		})
		if rErr != nil {
			return nil, rErr
		}
		records, cErr := res.Collect(ctx)
		if cErr != nil || len(records) == 0 {
			return nil, cErr
		}
		return toNodeRefs(recordGet(records[0], "refs")), nil
	})
	if err != nil {
		p.tripCircuit()
		return nil, nil, err
	}
	p.circuitOpenUntilNano.Store(0)
	if len(refs) == 0 {
		return nil, nil, nil
	}
	return p.subgraph(ctx, authorizedTenants, refs, false)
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

// Neo4jRouter routes `GetBlastRadius` (`TEMPLATE B`), `CorrelateRecentChanges` (`TEMPLATE C`),
// `SubgraphForURIs`, and `SubgraphFromRoot` across Active-Standby Neo4j 5.26 pods (`neo4j-0`, `neo4j-1`)
// using lazy primary-first probing and a 3s dead-pod circuit-breaker cooldown.
type Neo4jRouter struct {
	Pods        []*Neo4jPodClient
	MaxLag      time.Duration
	WatermarkFn StreamWatermarkFunc
}

func NewNeo4jRouter(uris []string, username, password string, maxLag time.Duration, watermarkFn StreamWatermarkFunc) (*Neo4jRouter, error) {
	return NewNeo4jRouterWithTLS(uris, username, password, "", maxLag, watermarkFn)
}

func NewNeo4jRouterWithTLS(uris []string, username, password, tlsCACertFile string, maxLag time.Duration, watermarkFn StreamWatermarkFunc) (*Neo4jRouter, error) {
	if len(uris) == 0 {
		return nil, errors.New("neo4j: at least one Bolt URI is required")
	}
	if maxLag <= 0 {
		maxLag = 5 * time.Second
	}
	var pods []*Neo4jPodClient
	for idx, u := range uris {
		pod, err := NewNeo4jPodClientWithTLS(idx, u, username, password, tlsCACertFile)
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

func (r *Neo4jRouter) isPodCaughtUp(ctx context.Context, pod *Neo4jPodClient, expectedSeq uint64, expectedTime time.Time, hasExpected bool) bool {
	if pod.forcedOffline.Load() || pod.isCircuitOpen() {
		return false
	}
	podSeq, _, err := pod.Watermark(ctx)
	if err != nil {
		return false
	}
	if hasExpected && expectedSeq > 0 && podSeq < expectedSeq {
		if expectedTime.IsZero() || time.Since(expectedTime) <= r.MaxLag {
			deadline := time.Now().Add(120 * time.Millisecond)
			for time.Now().Before(deadline) && podSeq < expectedSeq {
				time.Sleep(20 * time.Millisecond)
				if nextSeq, _, wErr := pod.Watermark(ctx); wErr == nil {
					podSeq = nextSeq
				} else {
					return false
				}
			}
		}
		if podSeq < expectedSeq && !expectedTime.IsZero() && time.Since(expectedTime) > r.MaxLag {
			return false
		}
	}
	return true
}

// withHealthyPod probes Neo4j pods LAZILY in ordinal order (`neo4j-0` first, probing `neo4j-1`
// ONLY if `neo4j-0` is circuit-open, offline, lagging, or errors on the query).
func (r *Neo4jRouter) withHealthyPod(ctx context.Context, fn func(pod *Neo4jPodClient) error) error {
	if r == nil || len(r.Pods) == 0 {
		return ErrAllNeo4jPodsUnavailable
	}
	var (
		expectedSeq  uint64
		expectedTime time.Time
		hasExpected  bool
	)
	if r.WatermarkFn != nil {
		expectedSeq, expectedTime, hasExpected = r.WatermarkFn(ctx)
	}

	var lastErr error
	triedAny := false
	for _, pod := range r.Pods {
		if !r.isPodCaughtUp(ctx, pod, expectedSeq, expectedTime, hasExpected) {
			continue
		}
		triedAny = true
		if err := fn(pod); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	if !triedAny || lastErr == nil {
		return ErrAllNeo4jPodsUnavailable
	}
	return fmt.Errorf("%w: %v", ErrAllNeo4jPodsUnavailable, lastErr)
}

func (r *Neo4jRouter) ComputeBlastRadius(
	ctx context.Context,
	targetTenantID string,
	targetURIs []string,
	authorizedTenants map[string]bool,
	now time.Time,
) (BlastRadiusReport, error) {
	var out BlastRadiusReport
	err := r.withHealthyPod(ctx, func(pod *Neo4jPodClient) error {
		var pErr error
		out, pErr = pod.ComputeBlastRadius(ctx, targetTenantID, targetURIs, authorizedTenants, now)
		return pErr
	})
	return out, err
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
	var out []CorrelatedChange
	err := r.withHealthyPod(ctx, func(pod *Neo4jPodClient) error {
		var pErr error
		out, pErr = pod.CorrelateRecentChanges(ctx, originTenantID, originURI, traversableTenants, lookback, maxHops, now)
		return pErr
	})
	return out, err
}

func (r *Neo4jRouter) BlastSubgraph(ctx context.Context, authorizedTenants map[string]bool, refs []NodeRef) ([]NodeSnapshot, []EdgeSnapshot, error) {
	var nodes []NodeSnapshot
	var edges []EdgeSnapshot
	err := r.withHealthyPod(ctx, func(pod *Neo4jPodClient) error {
		var pErr error
		nodes, edges, pErr = pod.subgraph(ctx, authorizedTenants, refs, true)
		return pErr
	})
	return nodes, edges, err
}

func (r *Neo4jRouter) SubgraphFromRoot(ctx context.Context, tenantID, rootURI string, authorizedTenants map[string]bool, maxDepth int) ([]NodeSnapshot, []EdgeSnapshot, error) {
	var nodes []NodeSnapshot
	var edges []EdgeSnapshot
	err := r.withHealthyPod(ctx, func(pod *Neo4jPodClient) error {
		var pErr error
		nodes, edges, pErr = pod.SubgraphFromRoot(ctx, tenantID, rootURI, authorizedTenants, maxDepth)
		return pErr
	})
	return nodes, edges, err
}
