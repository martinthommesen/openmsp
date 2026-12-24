package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
)

type storedGraphMergedState struct {
	Attributes       map[string]any `json:"attributes"`
	Predicate        string         `json:"predicate"`
	ObjectTenantID   string         `json:"object_tenant_id"`
	ObjectLayer      string         `json:"object_layer"`
	ObjectURI        string         `json:"object_uri"`
	HighestSource    string         `json:"highest_source"`
	FreshnessPolicy  string         `json:"freshness_policy"`
	TTLSeconds       int            `json:"ttl_seconds"`
	StaleAfterMS     int64          `json:"stale_after_epoch_ms"`
	LastObservedUnix int64          `json:"last_observed_unix"`
}

func snapshotKeySHA256(isEdge bool, subjectURI, predicate, objectTenantID, objectURI string) string {
	var raw string
	if isEdge {
		raw = fmt.Sprintf("edge|%s|%s|%s|%s", subjectURI, predicate, objectTenantID, objectURI)
	} else {
		raw = fmt.Sprintf("node|%s", subjectURI)
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func decodeStoredActiveSources(raw []byte) (map[string]graph.SourceContribution, error) {
	sources := make(map[string]graph.SourceContribution)
	if len(raw) == 0 {
		return sources, nil
	}
	if err := json.Unmarshal(raw, &sources); err != nil {
		return nil, fmt.Errorf("invalid graph snapshot contributions: %w", err)
	}
	if len(sources) == 0 {
		return nil, errors.New("active graph snapshot has no sources")
	}
	for _, src := range sources {
		if src.SourceConnector == "" || src.AssertionID <= 0 || src.SourcePriority <= 0 || src.StaleAfterEpochMS == 0 {
			return nil, errors.New("incomplete graph snapshot contribution")
		}
	}
	return sources, nil
}

func lockGraphSnapshotKeyTx(ctx context.Context, tx pgx.Tx, tenantID, keySHA string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('graph_snapshot:' || $1::TEXT || ':' || $2, 0))`, tenantID, keySHA)
	if err != nil {
		return fmt.Errorf("lock graph_snapshot key: %w", err)
	}
	return nil
}

func (s *Store) UpsertGraphAssertion(ctx context.Context, sess SessionContext, a graph.Assertion) error {
	_, err := s.AssertTopologyBatch(ctx, sess, []graph.Assertion{a})
	return err
}

func (s *Store) AssertTopologyBatch(ctx context.Context, sess SessionContext, assertions []graph.Assertion) ([]graph.AppliedAssertion, error) {
	var records []graph.AppliedAssertion
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		records, err = applyGraphAssertionsTx(ctx, tx, sess, assertions)
		return err
	})
	if err != nil {
		return nil, err
	}
	return records, nil
}

// Hold the alias sets until commit, then lock canonical snapshot keys in
// stable order. A single writer and a batch must acquire the same locks.
func applyGraphAssertionsTx(ctx context.Context, tx pgx.Tx, sess SessionContext, assertions []graph.Assertion) ([]graph.AppliedAssertion, error) {
	records := make([]graph.AppliedAssertion, len(assertions))
	for i, a := range assertions {
		if sess.ScopeMode == "platform_admin" || sess.ScopeMode == "system_projector" {
			a.CallerIsMSP = true
		}
		if err := a.Prepare(); err != nil {
			return nil, fmt.Errorf("topology batch assertion[%d]: %w", i, err)
		}
		records[i].Assertion = a
	}
	if err := holdAliasSets(ctx, tx, records); err != nil {
		return nil, err
	}
	for i := range records {
		a := &records[i].Assertion
		var err error
		a.SubjectURI, err = resolveAliasURITx(ctx, tx, a.TenantID, a.SubjectURI)
		if err != nil {
			return nil, err
		}
		if a.IsEdge() {
			a.ObjectURI, err = resolveAliasURITx(ctx, tx, a.ObjectTenantID, a.ObjectURI)
			if err != nil {
				return nil, err
			}
		}
	}
	return applyCanonicalBatchTx(ctx, tx, records)
}

func applyCanonicalBatchTx(ctx context.Context, tx pgx.Tx, records []graph.AppliedAssertion) ([]graph.AppliedAssertion, error) {
	type lockTarget struct{ tenant, key string }
	targets := make(map[string]lockTarget, len(records))
	for i := range records {
		a := &records[i].Assertion
		key := snapshotKeySHA256(a.IsEdge(), a.SubjectURI, a.Predicate, a.ObjectTenantID, a.ObjectURI)
		targets[a.TenantID+"|"+key] = lockTarget{a.TenantID, key}
	}
	for _, k := range slices.Sorted(maps.Keys(targets)) {
		lt := targets[k]
		if err := lockGraphSnapshotKeyTx(ctx, tx, lt.tenant, lt.key); err != nil {
			return nil, err
		}
	}
	for i := range records {
		if err := applyLockedGraphAssertionTx(ctx, tx, &records[i]); err != nil {
			return nil, fmt.Errorf("topology batch assertion[%d]: %w", i, err)
		}
	}
	return records, nil
}

func holdAliasSets(ctx context.Context, tx pgx.Tx, items []graph.AppliedAssertion) error {
	tenants := map[string]bool{}
	for _, item := range items {
		tenants[item.TenantID] = true
		if item.IsEdge() {
			tenants[item.ObjectTenantID] = true
		}
	}
	for _, tid := range slices.Sorted(maps.Keys(tenants)) {
		if !id.IsUUID(tid) {
			return fmt.Errorf("%w: invalid tenant ID", graph.ErrInvalidAssertion)
		}
		if err := holdAliasesTx(ctx, tx, tid); err != nil {
			return err
		}
	}
	return nil
}

// The lock was acquired on resolved URIs. Re-reading a mapping here could
// write to a different snapshot than the one protected by the lock.
func applyLockedGraphAssertionTx(ctx context.Context, tx pgx.Tx, record *graph.AppliedAssertion) error {
	a := record.Assertion
	isEdge := a.IsEdge()
	keySHA := snapshotKeySHA256(isEdge, a.SubjectURI, a.Predicate, a.ObjectTenantID, a.ObjectURI)
	attrBytes, err := json.Marshal(graph.SanitizeAttributes(a.Attributes))
	if err != nil {
		return fmt.Errorf("%w: invalid attributes: %v", graph.ErrInvalidAssertion, err)
	}
	var assertionID int64
	err = tx.QueryRow(ctx, `
		INSERT INTO public.graph_assertions (
			tenant_id, assertion_kind, subject_layer, subject_uri, subject_subtype,
			predicate, object_tenant_id, object_layer, object_uri, attributes,
			source_connector, source_priority, freshness_policy, ttl_seconds, valid_from,valid_to,source_binding_id,confidence
		) VALUES (
			$1::UUID, $2, $3::sid_entity_layer, $4, $5,
			$6, $7, $8::sid_entity_layer, $9, $10::JSONB,
			$11, $12, $13, $14, $15, $16, $17, $18
		)
		RETURNING assertion_id
	`,
		a.TenantID, a.Kind, a.SubjectLayer, a.SubjectURI, a.SubjectSubtype,
		nullableString(a.Predicate), nullableUUID(a.ObjectTenantID), nullableString(a.ObjectLayer), nullableString(a.ObjectURI), attrBytes,
		a.SourceConnector, a.SourcePriority, a.FreshnessPolicy, a.TTLSeconds, a.ValidFrom, a.ValidTo, nullableUUID(a.SourceBindingID), a.Confidence,
	).Scan(&assertionID)
	if err != nil {
		return fmt.Errorf("insert graph_assertion: %w", err)
	}

	var raw []byte
	var existingLayer string
	var cosign bool
	err = tx.QueryRow(ctx, `
     SELECT sid_layer::TEXT,require_client_prod_cosign,active_sources
     FROM public.graph_snapshots WHERE tenant_id=$1::UUID AND entity_key_sha256=$2 FOR UPDATE
  `, a.TenantID, keySHA).Scan(&existingLayer, &cosign, &raw)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("lock graph_snapshot: %w", err)
	}
	if existingLayer != "" && existingLayer != a.SubjectLayer {
		return fmt.Errorf("%w: cannot change the layer of an active SID", graph.ErrInvalidAssertion)
	}
	activeSources, err := decodeStoredActiveSources(raw)
	if err != nil {
		return err
	}
	compactedAssertion := a.Merge(activeSources, assertionID, cosign)
	record.ID = assertionID
	record.Active = !compactedAssertion.Retires()
	record.Subtype = compactedAssertion.SubjectSubtype
	obsUTC := a.Now.UTC()

	if len(activeSources) == 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM public.graph_snapshots WHERE tenant_id = $1::UUID AND entity_key_sha256 = $2`, a.TenantID, keySHA); err != nil {
			return err
		}
		if !isEdge {
			if _, pErr := tx.Exec(ctx, `
				UPDATE public.resource_presence_intervals
				   SET retired_at = GREATEST(first_observed_at, $3),
				       last_seen_at = GREATEST(last_seen_at, $3)
				 WHERE tenant_id = $1::UUID
				   AND canonical_uri = $2
				   AND retired_at IS NULL
			`, a.TenantID, a.SubjectURI, obsUTC); pErr != nil {
				return fmt.Errorf("retire resource_presence_interval: %w", pErr)
			}
		}
	} else {
		merged := compactedAssertion
		reqCosign, _ := merged.Attributes["require_client_prod_cosign"].(bool)
		winningSubtype := merged.SubjectSubtype
		mergedBytes, err := json.Marshal(storedGraphMergedState{
			Attributes: merged.Attributes, Predicate: merged.Predicate, ObjectTenantID: merged.ObjectTenantID,
			ObjectLayer: merged.ObjectLayer, ObjectURI: merged.ObjectURI, HighestSource: merged.SourceConnector,
			FreshnessPolicy: merged.FreshnessPolicy, TTLSeconds: merged.TTLSeconds,
			StaleAfterMS: merged.StaleAfterEpochMS, LastObservedUnix: merged.Now.Unix(),
		})
		if err != nil {
			return err
		}
		sourcesBytes, err := json.Marshal(activeSources)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO public.graph_snapshots (
				tenant_id, entity_key_sha256, sid_uri, is_edge, sid_layer, subtype,
				require_client_prod_cosign, merged_state, active_sources, compacted_jetstream_seq
			) VALUES (
				$1::UUID, $2, $3, $4, $5::sid_entity_layer, $6,
				$7, $8::JSONB, $9::JSONB, $10
			)
			ON CONFLICT (tenant_id, entity_key_sha256) DO UPDATE
			   SET subtype = EXCLUDED.subtype,
			       require_client_prod_cosign = EXCLUDED.require_client_prod_cosign,
			       merged_state = EXCLUDED.merged_state,
			       active_sources = EXCLUDED.active_sources,
			       compacted_jetstream_seq = EXCLUDED.compacted_jetstream_seq,
			       updated_at = now()
		`,
			a.TenantID, keySHA, a.SubjectURI, isEdge, a.SubjectLayer, winningSubtype,
			reqCosign, mergedBytes, sourcesBytes, assertionID,
		); err != nil {
			return fmt.Errorf("upsert graph_snapshot: %w", err)
		}

		if !isEdge {
			// A subtype change must preserve the start of the billing interval.
			resKind := firstNonEmptyStr(winningSubtype, a.SubjectLayer)
			tag, pErr := tx.Exec(ctx, `
				UPDATE public.resource_presence_intervals
				   SET resource_kind = $3,
				       last_seen_at = GREATEST(last_seen_at, $4)
				 WHERE tenant_id = $1::UUID
				   AND canonical_uri = $2
				   AND retired_at IS NULL
			`, a.TenantID, a.SubjectURI, resKind, obsUTC)
			if pErr != nil {
				return fmt.Errorf("update resource_presence_interval: %w", pErr)
			}
			if tag.RowsAffected() == 0 {
				if _, iErr := tx.Exec(ctx, `
					INSERT INTO public.resource_presence_intervals (
						tenant_id, canonical_uri, resource_kind, first_observed_at, last_seen_at, retired_at
					) VALUES ($1::UUID, $2, $3, $4, $4, NULL)
					ON CONFLICT (tenant_id, canonical_uri, first_observed_at) DO UPDATE
					   SET resource_kind = EXCLUDED.resource_kind,
					       last_seen_at = GREATEST(public.resource_presence_intervals.last_seen_at, EXCLUDED.last_seen_at),
					       retired_at = NULL
				`, a.TenantID, a.SubjectURI, resKind, obsUTC); iErr != nil {
					return fmt.Errorf("insert resource_presence_interval: %w", iErr)
				}
			}
		}

	}

	walPayload, err := json.Marshal(compactedAssertion)
	if err != nil {
		return err
	}
	_, err = EmitWALRelayEventTx(ctx, tx, WALEventInput{
		TenantID:      a.TenantID,
		NATSSubject:   fmt.Sprintf("openmsp.%s.graph_assertions", a.TenantID),
		Visibility:    v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		EntityType:    "graph_assertion",
		EntityID:      fmt.Sprintf("%d", assertionID),
		EntityVersion: assertionID,
		Operation:     "upsert",
		PayloadJSON:   walPayload,
		CEType:        "io.openmsp.v1.topology.assertion",
	})
	return err
}

func snapshotAssertion(tenant, uri, layer, subtype string, edge, cosign bool, raw []byte) (graph.Assertion, error) {
	var merged storedGraphMergedState
	if err := json.Unmarshal(raw, &merged); err != nil {
		return graph.Assertion{}, fmt.Errorf("decode graph snapshot: %w", err)
	}
	if merged.StaleAfterMS == 0 || merged.LastObservedUnix == 0 || merged.HighestSource == "" {
		return graph.Assertion{}, errors.New("incomplete graph snapshot")
	}
	if merged.Attributes == nil {
		merged.Attributes = make(map[string]any)
	}
	if cosign {
		merged.Attributes["require_client_prod_cosign"] = true
	}
	kind := "node_upsert"
	if edge {
		kind = "edge_upsert"
	}
	return graph.Assertion{
		TenantID: tenant, SubjectURI: uri, SubjectLayer: layer, SubjectSubtype: subtype, Kind: kind,
		Predicate: merged.Predicate, ObjectTenantID: merged.ObjectTenantID, ObjectLayer: merged.ObjectLayer,
		ObjectURI: merged.ObjectURI, Attributes: merged.Attributes, SourceConnector: merged.HighestSource,
		FreshnessPolicy: merged.FreshnessPolicy, TTLSeconds: merged.TTLSeconds, StaleAfterEpochMS: merged.StaleAfterMS,
		CallerIsMSP: true, Now: time.Unix(merged.LastObservedUnix, 0).UTC(),
	}, nil
}

func (s *Store) GetGraphNode(ctx context.Context, sess SessionContext, tenantID, sidURI string) (graph.NodeSnapshot, bool, error) {
	var out graph.NodeSnapshot
	var found bool
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		out, found, err = getGraphNodeTx(ctx, tx, tenantID, sidURI)
		return err
	})
	return out, found, err
}

func getGraphNodeTx(ctx context.Context, tx pgx.Tx, tenantID, sidURI string) (graph.NodeSnapshot, bool, error) {
	uri := strings.TrimSpace(sidURI)
	if uri == "" {
		return graph.NodeSnapshot{}, false, nil
	}
	items, err := inventoryTx(ctx, tx, []string{tenantID}, graph.NodeFilter{URI: uri})
	if err != nil || len(items) == 0 {
		return graph.NodeSnapshot{}, false, err
	}
	return items[0], true, nil
}

func (s *Store) ListGraphNodes(ctx context.Context, sess SessionContext, filter graph.NodeFilter) ([]graph.NodeSnapshot, error) {
	var out []graph.NodeSnapshot
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		out, err = inventoryTx(ctx, tx, sess.AuthorizedTenantIDs, filter)
		return err
	})
	return out, err
}

// Resolve aliases and read the snapshot in a single statement. The explicit
// tenant list narrows RLS scope for callers with a wider administrative role.
func inventoryTx(ctx context.Context, tx pgx.Tx, tenantIDs []string, filter graph.NodeFilter) ([]graph.NodeSnapshot, error) {
	rows, err := tx.Query(ctx, `
        SELECT n.tenant_id::text, n.sid_uri,n.sid_layer::text,n.subtype,n.require_client_prod_cosign,n.merged_state,n.active_sources,n.updated_at
          FROM public.graph_snapshots n
         WHERE n.tenant_id=ANY($1::uuid[]) AND NOT n.is_edge
           AND ($2='' OR n.sid_layer::text=$2)
           AND ($3='' OR n.subtype=$3)
           AND ($4::text='' OR n.sid_uri=COALESCE(
               (SELECT a.canonical_sid_uri FROM public.graph_entity_aliases a
                 WHERE a.tenant_id=n.tenant_id AND a.alias_uri=$4),$4))
         ORDER BY n.tenant_id,n.sid_uri
    `, tenantIDs, filter.Layer, filter.Subtype, filter.URI)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (graph.NodeSnapshot, error) {
		var tenant, uri, layer, subtype string
		var cosign bool
		var merged, sources []byte
		var updated time.Time
		if err := row.Scan(&tenant, &uri, &layer, &subtype, &cosign, &merged, &sources, &updated); err != nil {
			return graph.NodeSnapshot{}, err
		}
		a, err := snapshotAssertion(tenant, uri, layer, subtype, false, cosign, merged)
		if err != nil {
			return graph.NodeSnapshot{}, err
		}
		active, err := decodeStoredActiveSources(sources)
		if err != nil {
			return graph.NodeSnapshot{}, err
		}
		a.Now = updated
		return a.Node(active), nil
	})
}

// Load aliases and snapshots in one statement so they share an MVCC snapshot.
// Incident creation can call this while holding its own graph and alarm locks.
// Opening a second transaction here can exhaust the connection pool.
func visitSnapshots(ctx context.Context, tx pgx.Tx, alias func(string, graph.Alias), visit func(graph.Assertion, map[string]graph.SourceContribution) error) error {
	rows, err := tx.Query(ctx, `
		SELECT tenant_id::text, sid_uri, is_edge, sid_layer::text, subtype,
		       require_client_prod_cosign, merged_state, active_sources,
		       NULL::text AS alias_target, updated_at, entity_key_sha256
		FROM public.graph_snapshots
		UNION ALL
		SELECT tenant_id::text, alias_uri, false, '', '', false, NULL, NULL,
		       canonical_sid_uri, updated_at, ''
		FROM public.graph_entity_aliases
		WHERE $1
		ORDER BY is_edge, updated_at, tenant_id, entity_key_sha256
	`, alias != nil)
	if err != nil {
		return err
	}
	var tenant, uri, layer, subtype string
	var target *string
	var edge, cosign bool
	var merged, sources []byte
	_, err = pgx.ForEachRow(rows, []any{&tenant, &uri, &edge, &layer, &subtype, &cosign, &merged, &sources, &target, nil, nil}, func() error {
		if target != nil {
			alias(tenant, graph.Alias{URI: uri, CanonicalURI: *target})
			return nil
		}
		a, err := snapshotAssertion(tenant, uri, layer, subtype, edge, cosign, merged)
		if err != nil {
			return err
		}
		active, err := decodeStoredActiveSources(sources)
		if err != nil {
			return err
		}
		return visit(a, active)
	})
	return err
}

func (s *Store) LoadAllCompactedGraphAssertions(ctx context.Context) ([]graph.Assertion, error) {
	var out []graph.Assertion
	err := s.WithTx(ctx, SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		return visitSnapshots(ctx, tx, nil, func(a graph.Assertion, _ map[string]graph.SourceContribution) error {
			out = append(out, a)
			return nil
		})
	})
	return out, err
}

func (s *Store) ComputeFallbackBlastRadius(ctx context.Context, sess SessionContext, rootInfraTenantID, originTenantID string, originURIs []string, now time.Time) (graph.BlastRadiusReport, error) {
	authMap := make(map[string]bool, len(sess.AuthorizedTenantIDs))
	for _, tid := range sess.AuthorizedTenantIDs {
		authMap[tid] = true
	}
	if !authMap[originTenantID] {
		return graph.BlastRadiusReport{TargetIsStale: true}, errors.New("unauthorized origin tenant for blast radius")
	}

	// When targeting `root_infra` (or a tenant dependent on `root_infra`), hydrate via
	// `system_projector` ONLY inside memory to compute anonymized `RedactedSummary` counts
	// identically to Neo4j `TEMPLATE B`, while filtering `AuthorizedImpacted` strictly to `authMap`!
	hydrateSess := sess
	if rootInfraTenantID != "" && originTenantID == rootInfraTenantID {
		hydrateSess = SessionContext{ScopeMode: "system_projector", AuthorizedTenantIDs: sess.AuthorizedTenantIDs}
	}
	eng, _, err := s.hydrateAuthorizedSnapshotEngine(ctx, hydrateSess, rootInfraTenantID)
	if err != nil {
		return graph.BlastRadiusReport{TargetIsStale: true}, err
	}
	report := eng.ComputeBlastRadius(originTenantID, originURIs, authMap, now)
	return graph.ForceStaleBlastRadiusReport(report), nil
}

func (s *Store) CorrelateFallbackRecentChanges(ctx context.Context, sess SessionContext, rootInfraTenantID, tenantID, originURI string, lookback time.Duration, maxHops int, now time.Time) ([]graph.CorrelatedChange, error) {
	eng, authMap, err := s.hydrateAuthorizedSnapshotEngine(ctx, sess, rootInfraTenantID)
	if err != nil {
		return nil, err
	}
	return eng.CorrelateRecentChanges(tenantID, originURI, authMap, lookback, maxHops, now), nil
}

func (s *Store) BlastSubgraphFallback(ctx context.Context, sess SessionContext, rootInfraTenantID string, refs []graph.NodeRef, now time.Time) ([]graph.NodeSnapshot, []graph.EdgeSnapshot, error) {
	eng, authMap, err := s.hydrateAuthorizedSnapshotEngine(ctx, sess, rootInfraTenantID)
	if err != nil {
		return nil, nil, err
	}
	nodes, edges := eng.BlastSubgraph(authMap, refs)
	return nodes, edges, nil
}

func (s *Store) SubgraphFromRootFallback(ctx context.Context, sess SessionContext, rootInfraTenantID, tenantID, rootURI string, maxDepth int, now time.Time) ([]graph.NodeSnapshot, []graph.EdgeSnapshot, error) {
	eng, authMap, err := s.hydrateAuthorizedSnapshotEngine(ctx, sess, rootInfraTenantID)
	if err != nil {
		return nil, nil, err
	}
	nodes, edges := eng.SubgraphFromRoot(tenantID, rootURI, authMap, maxDepth)
	return nodes, edges, nil
}

func (s *Store) hydrateAuthorizedSnapshotEngine(ctx context.Context, sess SessionContext, rootInfraTenantID string) (*graph.Engine, map[string]bool, error) {
	eng := graph.NewEngine(rootInfraTenantID)
	authMap := make(map[string]bool, len(sess.AuthorizedTenantIDs))
	for _, tid := range sess.AuthorizedTenantIDs {
		authMap[tid] = true
	}

	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return visitSnapshots(ctx, tx, eng.RestoreAlias, eng.RestoreSnapshot)
	})
	return eng, authMap, err
}

func firstNonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return b
}

// UpsertGraphProjectorCheckpoint records the durable NATS JetStream watermark and health
// of a per-ordinal Neo4j Bolt projector inside PostgreSQL under `system_projector` RLS scope.
func (s *Store) UpsertGraphProjectorCheckpoint(ctx context.Context, projectorID, storeEpochID string, lastSeq uint64, healthy bool) error {
	sess := SessionContext{ScopeMode: "system_projector"}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO public.graph_projector_checkpoints (
				projector_id, store_epoch_id, last_jetstream_seq, healthy, updated_at
			) VALUES ($1, $2::UUID, $3, $4, now())
			ON CONFLICT (projector_id) DO UPDATE
			   SET store_epoch_id = EXCLUDED.store_epoch_id,
			       last_jetstream_seq = CASE
			           WHEN public.graph_projector_checkpoints.store_epoch_id IS DISTINCT FROM EXCLUDED.store_epoch_id
			               THEN EXCLUDED.last_jetstream_seq
			           ELSE GREATEST(public.graph_projector_checkpoints.last_jetstream_seq, EXCLUDED.last_jetstream_seq)
			       END,
			       healthy = EXCLUDED.healthy,
			       updated_at = now()
		`, projectorID, storeEpochID, int64(lastSeq), healthy)
		return err
	})
}

type GraphProjectorCheckpointRecord struct {
	ProjectorID      string
	StoreEpochID     string
	LastJetStreamSeq uint64
	Healthy          bool
	UpdatedAt        time.Time
}

// GetGraphProjectorCheckpoint reads a single projector's persisted JetStream sequence and epoch (`D19`).
func (s *Store) GetGraphProjectorCheckpoint(ctx context.Context, projectorID string) (storeEpochID string, lastSeq uint64, healthy bool, found bool, err error) {
	sess := SessionContext{ScopeMode: "system_projector"}
	var seqSigned int64
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		qErr := tx.QueryRow(ctx, `
			SELECT store_epoch_id::TEXT, last_jetstream_seq, healthy
			  FROM public.graph_projector_checkpoints
			 WHERE projector_id = $1
		`, strings.TrimSpace(projectorID)).Scan(&storeEpochID, &seqSigned, &healthy)
		if errors.Is(qErr, pgx.ErrNoRows) {
			return nil
		}
		if qErr != nil {
			return qErr
		}
		found = true
		if seqSigned > 0 {
			lastSeq = uint64(seqSigned)
		}
		return nil
	})
	return storeEpochID, lastSeq, healthy, found, err
}

// ListGraphProjectorCheckpoints lists all persisted Neo4j projector checkpoints under `system_projector` scope (`D19`).
func (s *Store) ListGraphProjectorCheckpoints(ctx context.Context) ([]GraphProjectorCheckpointRecord, error) {
	sess := SessionContext{ScopeMode: "system_projector"}
	var out []GraphProjectorCheckpointRecord
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT projector_id, store_epoch_id::TEXT, last_jetstream_seq, healthy, updated_at
			  FROM public.graph_projector_checkpoints
			 ORDER BY projector_id ASC
		`)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var rec GraphProjectorCheckpointRecord
			var seqSigned int64
			if sErr := rows.Scan(&rec.ProjectorID, &rec.StoreEpochID, &seqSigned, &rec.Healthy, &rec.UpdatedAt); sErr != nil {
				return sErr
			}
			if seqSigned > 0 {
				rec.LastJetStreamSeq = uint64(seqSigned)
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) PortalServices(ctx context.Context, sess SessionContext, tenantID string) ([]graph.PortalService, error) {
	var services []graph.PortalService
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT sid_uri,display_name FROM app.portal_services($1::uuid)", tenantID)
		if err != nil {
			return err
		}
		services, err = pgx.CollectRows(rows, pgx.RowToStructByPos[graph.PortalService])
		return err
	})
	return services, err
}
