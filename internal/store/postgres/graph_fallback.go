package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/martinthommesen/openmsp/internal/graph"
)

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

// UpsertGraphAssertion persists a SID topology assertion into `graph_assertions`
// (triggering `trg_enforce_cross_tenant_graph_edge` in PostgreSQL!), compacts its
// authoritative read-your-writes state into `graph_snapshots`, and emits a
// `wal_relay_events` row on `openmsp.<tenant_id>.graph_assertions` so Neo4j Bolt
// projectors consume it via NATS JetStream!
func (s *Store) UpsertGraphAssertion(ctx context.Context, sess SessionContext, a graph.Assertion) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return UpsertGraphAssertionTx(ctx, tx, a)
	})
}

func UpsertGraphAssertionTx(ctx context.Context, tx pgx.Tx, a graph.Assertion) error {
	if a.Now.IsZero() {
		a.Now = time.Now().UTC()
	}
	prio := a.SourcePriority
	if prio <= 0 {
		prio = 70
	}
	if prio > 110 {
		prio = 110
	}
	freshness := strings.TrimSpace(a.FreshnessPolicy)
	if freshness == "" {
		freshness = "connector_heartbeat_ttl"
	}
	ttl := a.TTLSeconds
	if ttl <= 0 {
		if freshness == "human_attested" {
			ttl = 86400 * 90
		} else {
			ttl = 3600
		}
	}
	subtype := strings.TrimSpace(a.SubjectSubtype)
	if subtype == "" {
		subtype = "GenericEntity"
	}
	objTenant := strings.TrimSpace(a.ObjectTenantID)
	if objTenant == "" && strings.HasPrefix(a.Kind, "edge_") {
		objTenant = a.TenantID
	}

	var objLayer any
	if strings.TrimSpace(a.ObjectLayer) != "" {
		objLayer = a.ObjectLayer
	}
	attrBytes := marshalJSONOrEmpty(a.Attributes)

	var assertionID int64
	err := tx.QueryRow(ctx, `
		INSERT INTO public.graph_assertions (
			tenant_id, assertion_kind, subject_layer, subject_uri, subject_subtype,
			predicate, object_tenant_id, object_layer, object_uri, attributes,
			source_connector, source_priority, freshness_policy, ttl_seconds, valid_from
		) VALUES (
			$1::UUID, $2, $3::sid_entity_layer, $4, $5,
			$6, $7, $8::sid_entity_layer, $9, $10::JSONB,
			$11, $12, $13, $14, $15
		)
		RETURNING assertion_id
	`,
		a.TenantID, a.Kind, a.SubjectLayer, a.SubjectURI, subtype,
		nullableString(a.Predicate), nullableUUID(objTenant), objLayer, nullableString(a.ObjectURI), attrBytes,
		firstNonEmptyStr(a.SourceConnector, "manual"), prio, freshness, ttl, a.Now,
	).Scan(&assertionID)
	if err != nil {
		return fmt.Errorf("insert graph_assertion: %w", err)
	}

	isEdge := strings.HasPrefix(a.Kind, "edge_")
	keySHA := snapshotKeySHA256(isEdge, a.SubjectURI, a.Predicate, objTenant, a.ObjectURI)

	if strings.HasSuffix(a.Kind, "_retire") {
		if _, err := tx.Exec(ctx, `DELETE FROM public.graph_snapshots WHERE tenant_id = $1::UUID AND entity_key_sha256 = $2`, a.TenantID, keySHA); err != nil {
			return err
		}
	} else {
		reqCosign, _ := a.Attributes["require_client_prod_cosign"].(bool)
		mergedMap := map[string]any{
			"attributes":        a.Attributes,
			"predicate":         a.Predicate,
			"object_tenant_id":  objTenant,
			"object_layer":      a.ObjectLayer,
			"object_uri":        a.ObjectURI,
			"freshness_policy":  freshness,
			"ttl_seconds":       ttl,
			"last_observed_unix": a.Now.Unix(),
		}
		mergedBytes, _ := json.Marshal(mergedMap)
		sourcesBytes, _ := json.Marshal(map[string]any{
			firstNonEmptyStr(a.SourceConnector, "manual"): prio,
		})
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
			a.TenantID, keySHA, a.SubjectURI, isEdge, a.SubjectLayer, subtype,
			reqCosign, mergedBytes, sourcesBytes, assertionID,
		); err != nil {
			return fmt.Errorf("upsert graph_snapshot: %w", err)
		}
	}

	walPayload, _ := json.Marshal(a)
	_, err = EmitWALRelayEventTx(ctx, tx, WALEventInput{
		TenantID:      a.TenantID,
		NATSSubject:   fmt.Sprintf("openmsp.%s.graph_assertions", a.TenantID),
		EntityType:    "graph_assertion",
		EntityID:      fmt.Sprintf("%d", assertionID),
		EntityVersion: assertionID,
		Operation:     "upsert",
		PayloadJSON:   walPayload,
		CEType:        "io.openmsp.v1.topology.assertion",
	})
	return err
}

// ComputeFallbackBlastRadius loads authorized `graph_snapshots` rows directly from
// PostgreSQL 17 under `FORCE ROW LEVEL SECURITY` (bounded to authorized tenants) and
// runs the deterministic bounded-hop blast-radius traversal while forcing
// `HasStaleTopologyHop = true` (**M2-Q5** fail-closed Neo4j outage safety so OPA blocks
// `ALLOW_AUTO` and requires human approval!).
func (s *Store) ComputeFallbackBlastRadius(ctx context.Context, sess SessionContext, rootInfraTenantID, originTenantID string, originURIs []string, now time.Time) (graph.BlastRadiusReport, error) {
	eng, authMap, err := s.hydrateAuthorizedSnapshotEngine(ctx, sess, rootInfraTenantID, now)
	if err != nil {
		return graph.BlastRadiusReport{TargetIsStale: true}, err
	}
	report := eng.ComputeBlastRadius(originTenantID, originURIs, authMap, now)
	// Fail-closed M2-Q5 invariant: when Neo4j projectors are unreachable or lagging,
	// ALWAYS force TargetIsStale = true and HasStaleTopologyHop = true so OPA forbids ALLOW_AUTO!
	report.TargetIsStale = true
	for i := range report.AuthorizedImpacted {
		report.AuthorizedImpacted[i].HasStaleTopologyHop = true
	}
	return report, nil
}

func (s *Store) CorrelateFallbackRecentChanges(ctx context.Context, sess SessionContext, rootInfraTenantID, tenantID, originURI string, lookback time.Duration, maxHops int, now time.Time) ([]graph.CorrelatedChange, error) {
	eng, authMap, err := s.hydrateAuthorizedSnapshotEngine(ctx, sess, rootInfraTenantID, now)
	if err != nil {
		return nil, err
	}
	return eng.CorrelateRecentChanges(tenantID, originURI, authMap, lookback, maxHops, now), nil
}

func (s *Store) hydrateAuthorizedSnapshotEngine(ctx context.Context, sess SessionContext, rootInfraTenantID string, now time.Time) (*graph.Engine, map[string]bool, error) {
	eng := graph.NewEngine(rootInfraTenantID)
	authMap := make(map[string]bool, len(sess.AuthorizedTenantIDs))
	for _, tid := range sess.AuthorizedTenantIDs {
		authMap[tid] = true
	}

	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT tenant_id::TEXT, sid_uri, is_edge, sid_layer::TEXT, subtype, merged_state
			  FROM public.graph_snapshots
			 ORDER BY is_edge ASC
		`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				tenantID, sidURI, layerStr, subtype string
				isEdge                              bool
				mergedRaw                           []byte
			)
			if err := rows.Scan(&tenantID, &sidURI, &isEdge, &layerStr, &subtype, &mergedRaw); err != nil {
				return err
			}
			var merged struct {
				Attributes       map[string]any `json:"attributes"`
				Predicate        string         `json:"predicate"`
				ObjectTenantID   string         `json:"object_tenant_id"`
				ObjectLayer      string         `json:"object_layer"`
				ObjectURI        string         `json:"object_uri"`
				FreshnessPolicy  string         `json:"freshness_policy"`
				TTLSeconds       int            `json:"ttl_seconds"`
				LastObservedUnix int64          `json:"last_observed_unix"`
			}
			_ = json.Unmarshal(mergedRaw, &merged)
			obsAt := now
			if merged.LastObservedUnix > 0 {
				obsAt = time.Unix(merged.LastObservedUnix, 0).UTC()
			}
			kind := "node_upsert"
			if isEdge {
				kind = "edge_upsert"
			}
			_ = eng.ApplyAssertion(graph.Assertion{
				TenantID:        tenantID,
				Kind:            kind,
				SubjectLayer:    layerStr,
				SubjectURI:      sidURI,
				SubjectSubtype:  subtype,
				Predicate:       merged.Predicate,
				ObjectTenantID:  merged.ObjectTenantID,
				ObjectLayer:     merged.ObjectLayer,
				ObjectURI:       merged.ObjectURI,
				Attributes:      merged.Attributes,
				SourceConnector: "postgres-snapshot",
				SourcePriority:  100,
				FreshnessPolicy: merged.FreshnessPolicy,
				TTLSeconds:      merged.TTLSeconds,
				CallerIsMSP:     true,
				Now:             obsAt,
			})
		}
		return rows.Err()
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
			       last_jetstream_seq = GREATEST(public.graph_projector_checkpoints.last_jetstream_seq, EXCLUDED.last_jetstream_seq),
			       healthy = EXCLUDED.healthy,
			       updated_at = now()
		`, projectorID, storeEpochID, int64(lastSeq), healthy)
		return err
	})
}

// GetGraphNode serves single-entity topology reads directly from PostgreSQL `graph_snapshots`
// under `FORCE ROW LEVEL SECURITY` for read-your-writes consistency (**M2-Q5**).
func (s *Store) GetGraphNode(ctx context.Context, sess SessionContext, rootInfraTenantID, tenantID, sidURI string, now time.Time) (graph.NodeSnapshot, bool, error) {
	eng, _, err := s.hydrateAuthorizedSnapshotEngine(ctx, sess, rootInfraTenantID, now)
	if err != nil {
		return graph.NodeSnapshot{}, false, err
	}
	n, ok := eng.GetNode(tenantID, sidURI)
	return n, ok, nil
}

// ListGraphNodes serves filtered node listings directly from PostgreSQL `graph_snapshots`
// under `FORCE ROW LEVEL SECURITY` (**M2-Q5**).
func (s *Store) ListGraphNodes(ctx context.Context, sess SessionContext, rootInfraTenantID, tenantID, layerFilter, subtypeFilter string, now time.Time) ([]graph.NodeSnapshot, error) {
	eng, _, err := s.hydrateAuthorizedSnapshotEngine(ctx, sess, rootInfraTenantID, now)
	if err != nil {
		return nil, err
	}
	return eng.ListNodes(tenantID, layerFilter, subtypeFilter), nil
}

